// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! The way out to the providers: the address is resolved ([`resolve_address`]) and checked for its
//! class, then TLS with the check of pinned certificates, then the request with its response
//! ([`egress_request`], [`egress_request_streaming`]). At the start [`enforce_env_whitelist`] also
//! removes everything from the environment of the process that is not on a fixed list.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::audit::{AuditDecision, AuditEvent, AuditReason, EventKind, RequestBuffer};
use crate::config::{ApiPath, HeaderName, HeaderValue};
use crate::http_client::{ExchangeEnd, Stopping};
use crate::policy_schema::{CheckedDestination, Transport};

// -- Constants (POLICY_SPEC §4.9) --

const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5000;
const DEFAULT_READ_TIMEOUT_MS: u64 = 30000;
/// Hard ceiling for every response body read: the caller's `max_response_bytes` is capped at this
/// value. Prevents OOM from malicious/misconfigured servers.
pub(crate) const MAX_RESPONSE_BYTES_HARD_LIMIT: usize = 10 * 1024 * 1024; // 10 MiB
/// Hard ceiling for one exchange with a destination: from the connect to the
/// end of the response, for a stream to its head. A destination that is silent or
/// trickles its answer ends there instead of holding the worker.
pub(crate) const EXCHANGE_DEADLINE: Duration = Duration::from_secs(600);

/// The end of an exchange that starts now and may take `limit`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "limit is a constant of at most 600 s; the monotonic clock does not reach its end"
)]
fn deadline_after(limit: Duration) -> Instant {
    Instant::now() + limit
}

// -- Response --

/// The HTTP response: status, body and the fingerprint of the leaf certificate of the TLS
/// connection. The headers are not passed on, since nothing in the program reads them; whoever
/// needs one must sanitize it against control bytes. It has `Debug` only under `cfg(test)`: the
/// content belongs in no output.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct EgressResponse {
    pub status: u16,
    pub body: Vec<u8>,
    /// SHA-256 in hex of the leaf certificate of the connection that gave this response: the value
    /// that `cert_fingerprints` expects (`policy_schema.rs::AllowlistEntry`). In the program only
    /// `egress_leaf_fingerprint` reads it.
    ///
    /// ⛔ This field needs NO sanitizing: it is not a text from the other side but made by
    /// `http_client.rs::compute_cert_hashes`, so it is always `[0-9a-f]{64}`. A text from the other
    /// side would need it.
    ///
    /// ⛔ `None` means that there is no certificate (plain text in cells, or the other side has sent
    /// none). It is NOT an empty string: a caller could take `""` for a value and store it as a
    /// pin, while an `Option` makes every caller tell the cases apart.
    pub leaf_cert_sha256: Option<String>,
}

// -- Error --

/// Why a request did not get out or has no usable response; each of these denies it.
#[derive(Debug)]
pub enum EgressError {
    /// An error of TLS: the handshake, the certificate, the configuration.
    TlsError(String),
    /// The certificate of the other side fits no pin of the destination, found by layer 1
    /// (`http_client.rs::PinningServerCertVerifier`) or layer 2 (`verify_pinning_layer2`). The text
    /// begins like that of [`Self::TlsError`]; only the variant tells the caller the class.
    CertPinMismatch(String),
    /// Connecting took too long (kind TimedOut or WouldBlock).
    ConnectTimeout,
    /// Connecting was refused or failed (refused, unreachable, options of the socket), with the
    /// real reason; NOT a timeout.
    ConnectFailed(String),
    /// Reading or writing took too long.
    ReadTimeout,
    /// The request is out, but its answer, for a stream its head, was not there at the end of the
    /// exchange (`EXCHANGE_DEADLINE`, or earlier if the gateway stops).
    AnswerTimeout,
    /// Any other error of the transport (DNS, reading, writing, parsing the response).
    Transport(String),
    /// The body is longer than max_response_bytes. It names only the limit: reading ends behind it,
    /// so the real length is not known.
    ResponseTooLarge { limit: usize },
    /// The resolved address is not publicly routable (`POLICY_SPEC` §4.9, `INVARIANTS` I-24), and
    /// allow_non_public_ips is false.
    NonPublicIp(std::net::IpAddr),
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsError(msg) | Self::CertPinMismatch(msg) => write!(f, "TLS error: {msg}"),
            Self::ConnectTimeout => write!(f, "connect timeout"),
            Self::ConnectFailed(msg) => write!(f, "connect failed: {msg}"),
            Self::ReadTimeout => write!(f, "read timeout"),
            Self::AnswerTimeout => write!(f, "answer timeout: the request was sent"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::ResponseTooLarge { limit } => {
                write!(f, "response too large: exceeds limit of {limit} bytes")
            }
            Self::NonPublicIp(ip) => write!(f, "resolved IP not publicly routable: {ip}"),
        }
    }
}

// -- The environment at the start, before the first thread --

/// The variables that survive the start of the daemon: the three sources of the home.
///
/// ⛔ These too must be read only BEFORE the list is enforced: `cli.rs::run` calls `resolve_home`
/// before `cmd_start`, whose first statement enforces it, and nothing reads them afterwards. For
/// the daemon an empty list would do as well. The three are a margin for a child process that would
/// inherit them, and the daemon starts none (`gateway run` is a process of its own).
///
/// Everything else is removed, and with it every way in which the runtime could read the
/// environment indirectly: RUST_MIN_STACK, the resolver (HOSTALIASES, RES_OPTIONS), LC_* and LANG,
/// MALLOC_*, RUST_BACKTRACE, the 8 proxy variables of the HTTP_PROXY family, and those that nobody
/// knows yet.
///
/// LIMIT: the loader reads LD_PRELOAD and GLIBC_TUNABLES before `main`. Removing them only keeps
/// them from being inherited; what they have already done stays ([`enforce_env_whitelist`]).
const ENV_KEEP_WHITELIST: &[&str] = &["GATEWAY_HOME", "HOME", "USERPROFILE"];

/// The names that are NOT on the list and so are removed. Upper and lower case count ("home" is not
/// "HOME"), and a name that is not UTF-8 fits nothing and is removed too. The names come in as an
/// iterator, so a cell can test this without touching the environment, which all cells share.
fn env_keys_not_whitelisted(
    keys: impl Iterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    keys.filter(|k| {
        let keep = ENV_KEEP_WHITELIST
            .iter()
            .any(|w| k.as_os_str() == std::ffi::OsStr::new(w));
        !keep
    })
    .collect()
}

/// Whether `std::env::remove_var(key)` can remove the name WITHOUT a panic. `unsetenv(2)` refuses
/// (EINVAL) an empty name, one with a '=' and one with a NUL, and `remove_var` then panics.
///
/// `putenv` cannot set such names, since glibc refuses them, but `execve` with an `envp` made by
/// hand can: the kernel copies it as it is, and `vars_os` reads `=x=y` as the name `=x`, since it
/// looks for the first '=' from index 1 on. Without this check such an entry would stop the start
/// with a panic (`THREAT_MODEL` §3, trust boundary 3).
///
/// Such an entry does no harm if it stays: `getenv` with a well-formed name never finds it, since
/// for it the name ends before the first '='.
fn is_removable_env_key(key: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = key.as_bytes();
    !bytes.is_empty() && !bytes.contains(&b'=') && !bytes.contains(&0)
}

/// At the start, removes EVERY variable that is not on the list ([`ENV_KEEP_WHITELIST`]), and
/// returns how many it has removed; the start reports that number. Nothing is ever put back: that
/// would not be safe next to other threads, and what an attacker has put into the environment must
/// not return.
///
/// The connection to a provider does not depend on this: `http_client` connects itself and reads no
/// proxy variables, and the root CAs are compiled in, so no SSL_CERT_* is read.
///
/// LIMIT: what the loader reads before `main` (LD_PRELOAD, GLIBC_TUNABLES) is out of reach here;
/// only an environment that root controls helps against that (I-49).
///
/// # Order
///
/// ⛔ `std::env::remove_var` next to a running thread is a data race on the environment, and so UB.
/// This fn MUST run BEFORE the process starts its first thread: the monitor for signals in I11,
/// then the writer of the output, the door and a worker for each connection in RT1 and RT2.
///
/// Only the place of the call ensures that: it is the first statement of `cli_boot.rs::cmd_start`.
/// If someone moves it, the compiler does not warn.
///
/// The names are collected BEFORE the first one is removed. A name that cannot be removed
/// ([`is_removable_env_key`]) is SKIPPED, so it does not stop the start; the result counts only
/// what was REALLY removed.
// Under `cfg(test)` there is no caller (the call in `cli_boot.rs::cmd_start` is under
// `cfg(not(test))`); cells that start the program show the effect. Every call needs the marker for
// the ban in `clippy.toml`.
#[cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the cells share the process, and removing the environment would hit all of them"
    )
)]
pub(crate) fn enforce_env_whitelist() -> usize {
    let doomed = env_keys_not_whitelisted(std::env::vars_os().map(|(k, _v)| k));
    let mut removed = 0usize;
    for key in &doomed {
        // A name that is empty or has a '=' or a NUL would make remove_var panic; it does no harm
        // if it stays.
        if !is_removable_env_key(key) {
            continue;
        }
        // SAFETY: called only in the main thread, before any thread::spawn; otherwise this is UB (a
        // data race on the environment), see "Order" above.
        // With edition 2024 (see `Cargo.toml`) this call needs an unsafe block. `lib.rs` forbids
        // `unsafe` in `egress`, so the module then needs the ban with a marker instead.
        std::env::remove_var(key);
        removed = removed.saturating_add(1);
    }
    removed
}

// -- TLS configuration --

use std::sync::OnceLock;

/// The TLS configuration with the root CAs of Mozilla. It is built for the first request and used
/// again afterwards, since parsing the root CAs is expensive. An error in building it stays as
/// well: every request then fails in the same way (fail-closed).
fn get_tls_config() -> &'static Result<std::sync::Arc<rustls::ClientConfig>, String> {
    static TLS_CONFIG: OnceLock<Result<std::sync::Arc<rustls::ClientConfig>, String>> =
        OnceLock::new();
    TLS_CONFIG.get_or_init(crate::http_client::tls_config)
}

// -- Resolving the address (IP pin or DNS) --

/// The address of the destination: its first IP pin, or from DNS through the standard library.
/// Fail-closed: an error of DNS is `EgressError::Transport("dns_fail: …")`. Opening a tunnel uses
/// this fn too (`proxy_tunnel.rs`).
pub(crate) fn resolve_address(destination: &CheckedDestination) -> Result<SocketAddr, EgressError> {
    let port = destination.port();
    if let Some(ip) = destination.ip_pins().first() {
        // The first pin; there is no silent switch to another one.
        return Ok(SocketAddr::new(*ip, port));
    }
    // DNS through the standard library.
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (destination.host(), port)
        .to_socket_addrs()
        .map_err(|e| EgressError::Transport(format!("dns_fail: {e}")))?
        .collect();
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| EgressError::Transport("dns_fail: no addresses resolved".into()))
}

// -- From HttpError to EgressError --
//
// The types decide, never a text. `http_client` has already turned TimedOut and WouldBlock in both
// directions into `HttpError::Timeout` or `AnswerTimeout` (`http_client.rs::map_io_error`), so
// `Read` and `Write` never carry a timeout. `Connect` has the raw `io::Error` of connecting, and
// its timeouts are told apart HERE, by the same condition (`is_timeout_kind`).

fn map_http_error(err: &crate::http_client::HttpError) -> EgressError {
    use crate::http_client::HttpError;
    match err {
        HttpError::Connect(e) if crate::http_client::is_timeout_kind(e) => {
            EgressError::ConnectTimeout
        }
        HttpError::Connect(e) => EgressError::ConnectFailed(e.to_string()),
        HttpError::Tls(e) => EgressError::TlsError(e.to_string()),
        // No pin fits in layer 1: the same class as in layer 2 (`verify_pinning_layer2`).
        HttpError::CertPinMismatch(m) => EgressError::CertPinMismatch(m.to_string()),
        HttpError::CertInvalid(e) => EgressError::TlsError(format!("certificate invalid: {e}")),
        HttpError::Timeout => EgressError::ReadTimeout,
        HttpError::AnswerTimeout => EgressError::AnswerTimeout,
        HttpError::Read(e) => EgressError::Transport(format!("read error: {e}")),
        HttpError::Write(e) => EgressError::Transport(format!("write error: {e}")),
        HttpError::HeaderTooLarge(n) => {
            EgressError::Transport(format!("header too large: {n} bytes"))
        }
        HttpError::ParseError(msg) => EgressError::Transport(format!("parse error: {msg}")),
    }
}

// §I-31:no-redirect — no redirect is followed: `http_client` sends exactly one request and reads
// one response. It does not follow a Location header, does not resolve a second name and does not
// connect a second time; it has no code for that.

/// Books an error of the HTTP call, for a whole response (`egress_request_inner`) and for a stream
/// (`egress_stream_inner`). The TYPE of the error gives the reason_code:
/// - no pin fits in layer 1: `CERT_PIN_MISMATCH`, as in layer 2;
/// - the certificate does not pass the CAs, as with a man in the middle and no pin: `CERT_INVALID`;
/// - any other error of TLS: `TLS_HANDSHAKE_ERROR`;
/// - connecting, reading, writing, parsing: `TRANSPORT_ERROR`.
///
/// The `match` names every variant of `HttpError`, so a new one must be decided here and does not
/// silently become an error of the transport.
fn deny_transport(
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    audit_host: &str,
    http_err: &crate::http_client::HttpError,
) -> EgressError {
    use crate::http_client::HttpError;
    let egress_err = map_http_error(http_err);
    let reason_code = match http_err {
        HttpError::CertPinMismatch(_) => AuditReason::CertPinMismatch,
        HttpError::CertInvalid(_) => AuditReason::CertInvalid,
        HttpError::Tls(_) => AuditReason::TlsHandshakeError,
        HttpError::Connect(_)
        | HttpError::Write(_)
        | HttpError::Read(_)
        | HttpError::Timeout
        | HttpError::AnswerTimeout
        | HttpError::HeaderTooLarge(_)
        | HttpError::ParseError(_) => AuditReason::TransportError,
    };
    emit_egress_event(
        audit,
        stamp,
        audit_host,
        EventKind::NetEgressDeny,
        AuditDecision::Deny,
        reason_code,
        &format!("{egress_err}"),
        None,
    );
    egress_err
}

// -- The records of the egress --

/// What every record of a call has: the hash of the policy under which it connects, and the subject
/// for which it does so. Both go through every step as ONE value.
#[derive(Clone, Copy)]
pub(crate) struct EgressStamp<'a> {
    pub policy_hash: &'a str,
    pub subject_id: &'a str,
}

/// Books one event of the egress, with policy and subject from `stamp`. The action is always
/// "net.egress.request"; provider and provider_model_id are empty and the tokens 0. `tls_info` is
/// `None` if the call was denied before it began, if it failed, and for plain text.
#[expect(
    clippy::too_many_arguments,
    reason = "the sink, the stamp and the six fields per egress record"
)]
fn emit_egress_event(
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    host: &str,
    event_kind: EventKind,
    decision: AuditDecision,
    reason_code: AuditReason,
    detail: &str,
    tls_info: Option<crate::audit::TlsAuditInfo<'_>>,
) {
    audit.push(&AuditEvent {
        event_kind,
        policy_hash: stamp.policy_hash,
        subject_id: stamp.subject_id,
        action: "net.egress.request",
        decision,
        reason_code,
        detail,
        resource_ref: host,
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info,
    })
}

// -- Comparing a certificate with the pins --

/// Whether `leaf_hash` is one of the `fingerprints`, in upper or lower case. Without fingerprints
/// it is `true` (nothing is pinned); otherwise an empty `leaf_hash` is `false`, as no loaded pin is
/// empty.
///
/// This is layer 2, after the handshake. It compares in ANOTHER way than layer 1
/// (`http_client.rs::PinningServerCertVerifier`, `eq_ignore_ascii_case`) on purpose: here both
/// sides are in lower case and then compared with `==`, so an error in one layer shows in the
/// other.
fn cert_fingerprint_matches(fingerprints: &[String], leaf_hash: &str) -> bool {
    if fingerprints.is_empty() {
        return true; // Nothing is pinned.
    }
    // leaf_hash is already in lower case (`release.rs::hex_encode`); the fingerprints of the policy
    // can be in either.
    fingerprints
        .iter()
        .any(|fp| fp.to_ascii_lowercase() == leaf_hash)
}

// -- The classifier of IP addresses --

mod ip_class {
    /// Decides whether an address is public, for the check in `egress_gates_to_call_params`. Its
    /// field is private: the program has only `PUBLIC_ROUTABLE`, and only cells build another
    /// (`injected`).
    pub(super) struct IpClassifier(fn(std::net::IpAddr) -> bool);

    impl IpClassifier {
        /// `policy_schema::is_public_routable`; in this module only this constant names it.
        pub(super) const PUBLIC_ROUTABLE: Self = Self(crate::policy_schema::is_public_routable);

        /// Fixture access: another classifier (see `egress_request_with_ip_classifier`).
        #[cfg(test)]
        pub(super) fn injected(is_public: fn(std::net::IpAddr) -> bool) -> Self {
            Self(is_public)
        }

        pub(super) fn is_public(&self, ip: std::net::IpAddr) -> bool {
            (self.0)(ip)
        }
    }
}
use ip_class::IpClassifier;

// -- The certificate pins of a call --

mod pins {
    #[cfg(test)]
    use super::{
        deadline_after, EgressCallParams, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS,
    };
    use super::{
        egress_gates_to_call_params, egress_request_inner, EgressError, EgressParams, EgressStamp,
        IpClassifier, EXCHANGE_DEADLINE,
    };
    use crate::audit::RequestBuffer;
    use crate::config::ApiPath;
    use crate::policy_schema::{CheckedDestination, Transport};

    /// Which certificate pins a call checks, in the TLS configuration and in layer 2, and with that
    /// how long its exchange may take. Its field is private: outside of this module there is only
    /// `OF_DESTINATION`, and only `egress_leaf_fingerprint` uses `LEAF_FETCH` (in cells also its
    /// twin with plain text).
    #[derive(Clone, Copy)]
    pub(super) struct CallPins(Source);

    #[derive(Clone, Copy)]
    enum Source {
        Destination,
        LeafFetch,
    }

    impl CallPins {
        /// The pins of the destination.
        pub(super) const OF_DESTINATION: Self = Self(Source::Destination);

        /// No pins.
        const LEAF_FETCH: Self = Self(Source::LeafFetch);

        /// The pins that a call to `destination` checks; if there are none, nothing is pinned.
        pub(super) fn of(self, destination: &CheckedDestination) -> &[String] {
            match self.0 {
                Source::Destination => destination.cert_fingerprints(),
                Source::LeafFetch => &[],
            }
        }

        /// How long the exchange may take. If only the certificate matters, a person waits for it
        /// and nothing of the response is needed, so it is short.
        pub(super) fn exchange(self) -> std::time::Duration {
            match self.0 {
                Source::Destination => EXCHANGE_DEADLINE,
                Source::LeafFetch => std::time::Duration::from_secs(60),
            }
        }

        /// Fixture access: the calls of `egress_leaf_fingerprint`.
        #[cfg(test)]
        pub(super) fn leaf_fetch_for_test() -> Self {
            Self::LEAF_FETCH
        }
    }

    /// How much of the response is read when only the certificate matters: the response is thrown
    /// away, so this only limits the buffer.
    const LEAF_FETCH_READ_LIMIT: usize = 65536;

    /// The fingerprint of the leaf certificate of the other side. It goes through the same checks
    /// and the same call as every request (destination from the allowlist, class of the IP address,
    /// records), always in the same form: the path `/`, without headers and body.
    ///
    /// The call checks no pins: the CURRENT value is what is wanted, and an old pin would break the
    /// handshake after the certificate was renewed. The chain is still checked against the CAs.
    ///
    /// The status of the response does not matter. Every error of the egress is the error, also a
    /// 2xx response above the limit of reading. `None` means that the connection had no
    /// certificate.
    pub(crate) fn egress_leaf_fingerprint(
        destination: &CheckedDestination,
        transport: Option<&Transport>,
        allow_non_public_ips: bool,
        audit: &mut RequestBuffer,
        stamp: EgressStamp<'_>,
    ) -> Result<Option<String>, EgressError> {
        let root = ApiPath::root();
        let params = EgressParams {
            destination,
            transport,
            path: &root,
            headers: &[],
            body: None,
            max_response_bytes: LEAF_FETCH_READ_LIMIT,
            allow_non_public_ips,
        };
        let call = egress_gates_to_call_params(
            &params,
            audit,
            stamp,
            IpClassifier::PUBLIC_ROUTABLE,
            CallPins::LEAF_FETCH,
        )?;
        egress_request_inner(&call, audit, stamp).map(|response| response.leaf_cert_sha256)
    }

    /// Fixture access: as `egress_leaf_fingerprint`, but in plain text to `addr`: no TLS, nothing
    /// is resolved, and the class of the address is not checked.
    #[cfg(test)]
    pub(super) fn egress_leaf_fingerprint_with_test_agent(
        addr: std::net::SocketAddr,
        destination: &CheckedDestination,
        audit: &mut RequestBuffer,
        stamp: EgressStamp<'_>,
    ) -> Result<Option<String>, EgressError> {
        let root = ApiPath::root();
        let call = EgressCallParams {
            addr,
            destination,
            pins: CallPins::LEAF_FETCH,
            path: &root,
            headers: &[],
            body: None,
            max_response_bytes: LEAF_FETCH_READ_LIMIT,
            connect_timeout: std::time::Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            read_timeout: std::time::Duration::from_millis(DEFAULT_READ_TIMEOUT_MS),
            end: deadline_after(CallPins::LEAF_FETCH.exchange()).into(),
            use_tls: false,
        };
        egress_request_inner(&call, audit, stamp).map(|response| response.leaf_cert_sha256)
    }
}
pub(crate) use pins::egress_leaf_fingerprint;
use pins::CallPins;

// -- egress_request() --

/// The parameters of a request.
pub(crate) struct EgressParams<'a> {
    /// The destination, checked when the policy was loaded.
    pub destination: &'a CheckedDestination,
    pub transport: Option<&'a Transport>,
    /// The checked path (`config.rs::ApiPath`): from the config of the provider, or `/` when only
    /// the certificate matters.
    pub path: &'a ApiPath,
    /// The checked headers (`config.rs::HeaderName`, `HeaderValue`).
    pub headers: &'a [(HeaderName, HeaderValue)],
    pub body: Option<&'a [u8]>,
    /// Maximum bytes to read from the response body.
    /// Prevents OOM from malicious servers. Capped at MAX_RESPONSE_BYTES_HARD_LIMIT.
    pub max_response_bytes: usize,
    /// `POLICY_SPEC` §4.9, `INVARIANTS` I-24. If false, a resolved address that is not public is
    /// denied (NET_EGRESS_DENY with NON_PUBLIC_IP); if true, this is not checked.
    pub allow_non_public_ips: bool,
}

/// Sends an HTTP request and reads the whole response. It is ALWAYS booked, whether it succeeds or
/// fails. In the program every call uses TLS, and its destination comes from the allowlist and was
/// checked when the policy was loaded.
///
/// The class of the address is checked with `IpClassifier::PUBLIC_ROUTABLE`; only cells can use
/// another classifier (`egress_request_with_ip_classifier`). The exchange ends earlier if the
/// gateway stops (`stopping`).
pub(crate) fn egress_request(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    stopping: Stopping,
) -> Result<EgressResponse, EgressError> {
    let public = IpClassifier::PUBLIC_ROUTABLE;
    egress_request_impl(params, audit, stamp, public, Some(stopping))
}

/// Fixture access: as `egress_request`, in a gateway that does not stop.
#[cfg(test)]
pub(crate) fn egress_request_without_stop(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<EgressResponse, EgressError> {
    egress_request_impl(params, audit, stamp, IpClassifier::PUBLIC_ROUTABLE, None)
}

/// Fixture access: as `egress_request`, with another classifier. A cell that needs an address that
/// passes as public has no other way: none is both public and reachable without the network.
///
/// It does NOT exist in the program, so a call there does not compile (as `use_tls` and
/// `post_plaintext`, I-17 layers 3 and 5).
#[cfg(test)]
pub(crate) fn egress_request_with_ip_classifier(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    is_public: fn(std::net::IpAddr) -> bool,
) -> Result<EgressResponse, EgressError> {
    egress_request_impl(
        params,
        audit,
        stamp,
        IpClassifier::injected(is_public),
        None,
    )
}

/// The core of `egress_request`, with the classifier handed in (in the program `PUBLIC_ROUTABLE`).
fn egress_request_impl(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    classifier: IpClassifier,
    stopping: Option<Stopping>,
) -> Result<EgressResponse, EgressError> {
    let mut call_params =
        egress_gates_to_call_params(params, audit, stamp, classifier, CallPins::OF_DESTINATION)?;
    if let Some(stopping) = stopping {
        call_params.end = call_params.end.or_when(stopping);
    }
    egress_request_inner(&call_params, audit, stamp)
}

/// Everything that comes BEFORE the HTTP call, for a whole response (`egress_request_impl`), a
/// stream (`egress_stream_impl`) and the fingerprint of a certificate (`egress_leaf_fingerprint`):
/// it resolves the address, checks its class and sets the timeouts. Whatever is denied here is
/// booked here. The result is the parameters of the call.
///
/// Host, server name and IP pins were checked when the policy was loaded; `pins` says which
/// certificate pins the call checks.
fn egress_gates_to_call_params<'a>(
    params: &'a EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    classifier: IpClassifier,
    pins: CallPins,
) -> Result<EgressCallParams<'a>, EgressError> {
    let destination = params.destination;
    let transport = params.transport;

    let addr = match resolve_address(destination) {
        Ok(a) => a,
        Err(err) => {
            // This comes BEFORE the HTTP call, so it needs a record of its own.
            emit_egress_event(
                audit,
                stamp,
                destination.host(),
                EventKind::NetEgressDeny,
                AuditDecision::Deny,
                AuditReason::TransportError,
                &format!("{err}"),
                None,
            );
            return Err(err);
        }
    };

    // The class of the address, layer 2 (POLICY_SPEC §4.9, `INVARIANTS` I-24): a name can resolve
    // to an address that is not public. The classifier is handed in (in the program always
    // `PUBLIC_ROUTABLE`), and this condition is the same code in the program and in cells: ⛔ there
    // is no cfg at the check.
    if !params.allow_non_public_ips && !classifier.is_public(addr.ip()) {
        emit_egress_event(
            audit,
            stamp,
            destination.host(),
            EventKind::NetEgressDeny,
            AuditDecision::Deny,
            AuditReason::NonPublicIp,
            &format!("resolved IP not publicly routable: {}", addr.ip()),
            None,
        );
        return Err(EgressError::NonPublicIp(addr.ip()));
    }

    let connect_timeout = Duration::from_millis(
        transport
            .map(|t| t.connect_timeout_ms)
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
    );
    let read_timeout = Duration::from_millis(
        transport
            .map(|t| t.read_timeout_ms)
            .unwrap_or(DEFAULT_READ_TIMEOUT_MS),
    );

    let effective_limit = params.max_response_bytes.min(MAX_RESPONSE_BYTES_HARD_LIMIT);
    Ok(EgressCallParams {
        addr,
        destination,
        pins,
        path: params.path,
        headers: params.headers,
        body: params.body,
        max_response_bytes: effective_limit,
        connect_timeout,
        read_timeout,
        end: deadline_after(pins.exchange()).into(),
        #[cfg(test)]
        use_tls: true,
    })
}

/// The parameters of the HTTP call. Host, server name and port come only from `destination`; `pins`
/// says which certificate pins the call checks (those of the destination or none).
struct EgressCallParams<'a> {
    addr: SocketAddr,
    destination: &'a CheckedDestination,
    pins: CallPins,
    path: &'a ApiPath,
    headers: &'a [(HeaderName, HeaderValue)],
    body: Option<&'a [u8]>,
    max_response_bytes: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
    /// The end of the exchange (`EXCHANGE_DEADLINE`, or earlier if the gateway stops): connecting,
    /// the request and the response, for a stream its head, end before it.
    end: ExchangeEnd,
    /// Fixture access: `false` sends plain text.
    ///
    /// ⛔ This field does NOT exist in the program, so nothing there can set it to `false`: that
    /// would not compile. A check at run time would be weaker, and with `panic = "abort"` it would
    /// end the process.
    #[cfg(test)]
    use_tls: bool,
}

/// The TLS configuration of a call, for a whole response and for a stream: one with pins if the
/// call checks pins (`CallPins::of`), otherwise the shared one, which only checks against the CAs.
/// If it cannot be built, `TLS_CONFIG_ERROR` is booked.
fn select_tls_config_for(
    params: &EgressCallParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<std::sync::Arc<rustls::ClientConfig>, EgressError> {
    let cert_fingerprints = params.pins.of(params.destination);
    let config = if cert_fingerprints.is_empty() {
        get_tls_config().clone()
    } else {
        crate::http_client::tls_config_pinned(cert_fingerprints)
    };
    match config {
        Ok(config) => Ok(config),
        Err(e) => {
            emit_egress_event(
                audit,
                stamp,
                params.destination.host(),
                EventKind::NetEgressDeny,
                AuditDecision::Deny,
                AuditReason::TlsConfigError,
                &e,
                None,
            );
            Err(EgressError::TlsError(e))
        }
    }
}

/// Layer 2 of the certificate pins, after the handshake, for a whole response and for a stream.
/// Layer 1 (`PinningServerCertVerifier`) checks DURING the handshake and is what protects. This
/// check gets the certificate in another way (`extract_tls_info`) and would catch an error in
/// layer 1.
///
/// ⛔ For a STREAM it must run BEFORE the first part of the body is delivered.
fn verify_pinning_layer2(
    cert_fingerprints: &[String],
    tls_conn_info: Option<&crate::http_client::TlsConnectionInfo>,
    tls_audit: Option<crate::audit::TlsAuditInfo<'_>>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    audit_host: &str,
) -> Result<(), EgressError> {
    let leaf_hash = tls_conn_info
        .map(|info| info.leaf_cert_sha256.as_str())
        .unwrap_or("");
    if !cert_fingerprint_matches(cert_fingerprints, leaf_hash) {
        emit_egress_event(
            audit,
            stamp,
            audit_host,
            EventKind::NetEgressDeny,
            AuditDecision::Deny,
            AuditReason::CertPinMismatch,
            &format!(
                "leaf cert SHA-256 {} not in cert_fingerprints ({} configured)",
                leaf_hash,
                cert_fingerprints.len()
            ),
            tls_audit,
        );
        return Err(EgressError::CertPinMismatch(
            "certificate fingerprint mismatch".into(),
        ));
    }
    Ok(())
}

/// Makes the HTTP call and reads the whole response. Every HTTP status (2xx, 4xx, 5xx) is a
/// response and no error; [`apply_response_limit`] enforces the limit of its length.
fn egress_request_inner(
    params: &EgressCallParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<EgressResponse, EgressError> {
    let audit_host = params.destination.host();

    let body_bytes = params.body.unwrap_or(&[]);

    let tls_owned = select_tls_config_for(params, audit, stamp)?;
    let tls_ref = &tls_owned;
    // The closure lets program and cells use the SAME call: the branch of the program below is not
    // compiled under `cfg(test)`, so no cell would notice an error in a second copy of the call
    // there.
    let tls_call = || match crate::http_client::post(
        tls_ref,
        params.addr,
        params.destination.server_name(),
        params.destination.port(),
        params.path,
        params.headers,
        body_bytes,
        params.connect_timeout,
        params.read_timeout,
        params.end.clone(),
        params.max_response_bytes,
    ) {
        Ok((resp, info)) => (Ok(resp), Some(info)),
        Err(e) => (Err(e), None),
    };

    // In the program TLS is the ONLY way.
    #[cfg(not(test))]
    let (result, tls_conn_info) = tls_call();

    // Cells also use plain text: no server of theirs has a certificate from a CA of Mozilla.
    #[cfg(test)]
    let (result, tls_conn_info) = if params.use_tls {
        tls_call()
    } else {
        (
            crate::http_client::post_plaintext(
                params.addr,
                params.destination.server_name(),
                params.destination.port(),
                params.path,
                params.headers,
                body_bytes,
                params.connect_timeout,
                params.read_timeout,
                params.end.clone(),
                params.max_response_bytes,
            ),
            None,
        )
    };

    let addr_str = params.addr.to_string();
    let tls_audit = tls_conn_info
        .as_ref()
        .map(|info| crate::audit::TlsAuditInfo {
            cert_chain_sha256: &info.cert_chain_sha256,
            tls_version: &info.tls_version,
            cipher_suite: &info.cipher_suite,
            sni: audit_host,
            peer_addr: &addr_str,
        });

    // Layer 2 of the certificate pins. Layer 1 has already ended the handshake if no pin fits,
    // before any data was sent, and then there is no response here. So this can deny a call only if
    // layer 1 has an error.
    if result.is_ok() {
        verify_pinning_layer2(
            params.pins.of(params.destination),
            tls_conn_info.as_ref(),
            tls_audit,
            audit,
            stamp,
            audit_host,
        )?;
    }

    // The fingerprint of the leaf certificate, for both good ends of `apply_response_limit`.
    //
    // ⛔ It is the SAME value that `cert_fingerprint_matches` has compared above. Do NOT compute it
    // anew: `cert_chain_sha256` (the chain) and `leaf_cert_sha256` (the leaf) are different values
    // and easily confused. An empty hash (no certificate) becomes `None`, see `EgressResponse`.
    let leaf_fingerprint = tls_conn_info
        .as_ref()
        .map(|info| info.leaf_cert_sha256.clone())
        .filter(|hash| !hash.is_empty());

    match result {
        Ok(response) => {
            apply_response_limit(params, response, tls_audit, leaf_fingerprint, audit, stamp)
        }
        Err(http_err) => {
            // There is no TLS information here: post() has failed, and the connection is gone.
            Err(deny_transport(audit, stamp, audit_host, &http_err))
        }
    }
}

/// The response at the limit `max_response_bytes`: a 2xx above it is `ResponseTooLarge`, any other
/// status above it is cut at the limit and passed on, and a response within it is unchanged. Each
/// way out books exactly one record (E9, EA1 and EA2 of `EGRESS_PATH_MATRIX`).
fn apply_response_limit(
    params: &EgressCallParams<'_>,
    response: crate::http_client::HttpResponse,
    tls_audit: Option<crate::audit::TlsAuditInfo<'_>>,
    leaf_fingerprint: Option<String>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<EgressResponse, EgressError> {
    let audit_host = params.destination.host();
    let limit = params.max_response_bytes;
    let status = response.status;
    let mut body = response.body;

    // `http_client` reads one byte beyond the limit if there is one, so `body.len() > limit` means
    // that the response is longer.
    if body.len() > limit {
        if (200..300).contains(&status) {
            // A 2xx that is too long is an error.
            let err = EgressError::ResponseTooLarge { limit };
            emit_egress_event(
                audit,
                stamp,
                audit_host,
                EventKind::NetEgressDeny,
                AuditDecision::Deny,
                AuditReason::ResponseTooLarge,
                &format!(
                    "{}:{} response body exceeds limit {} bytes",
                    audit_host,
                    params.destination.port(),
                    limit
                ),
                tls_audit,
            );
            return Err(err);
        } else {
            // Any other status has a body that explains the error; it is cut.
            body.truncate(limit);
            emit_egress_event(
                audit,
                stamp,
                audit_host,
                EventKind::NetEgressAllow,
                AuditDecision::Allow,
                AuditReason::BodyTruncated,
                &format!(
                    "{}:{} {} body_truncated_to_{}",
                    audit_host,
                    params.destination.port(),
                    status,
                    limit
                ),
                tls_audit,
            );
            // The connection was a real one, so its fingerprint counts here too.
            return Ok(EgressResponse {
                status,
                body,
                leaf_cert_sha256: leaf_fingerprint,
            });
        }
    }

    emit_egress_event(
        audit,
        stamp,
        audit_host,
        EventKind::NetEgressAllow,
        AuditDecision::Allow,
        AuditReason::None,
        &format!("{}:{} {}", audit_host, params.destination.port(), status),
        tls_audit,
    );

    Ok(EgressResponse {
        status,
        body,
        leaf_cert_sha256: leaf_fingerprint,
    })
}

/// Sends a request whose response is read as a STREAM. The checks before the call are THE SAME as
/// in `egress_request` (`egress_gates_to_call_params`), and then `post_streaming` reads only the
/// head.
/// ⛔ Layer 2 of the certificate pins always runs before this fn returns, so no byte gets out
/// unchecked.
///
/// Until the head is there the exchange ends earlier if the gateway stops (`stopping`); after that
/// the pump looks for it (`proxy_ai_routes.rs::ai_stream_pump`).
///
/// NET_EGRESS_ALLOW is booked when the stream has opened, with the same detail as for a whole
/// response ("host:port status"). `proxy_ai_routes.rs::book_stream_result` books its end
/// (AI_REQUEST_RESULT with bytes, duration and reason).
pub(crate) fn egress_request_streaming(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    stopping: Stopping,
) -> Result<crate::http_client::HttpBodyStream, EgressError> {
    egress_stream_impl(
        params,
        audit,
        stamp,
        IpClassifier::PUBLIC_ROUTABLE,
        stopping,
    )
}

/// The core of `egress_request_streaming`, with the classifier handed in, as `egress_request_impl`.
fn egress_stream_impl(
    params: &EgressParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    classifier: IpClassifier,
    stopping: Stopping,
) -> Result<crate::http_client::HttpBodyStream, EgressError> {
    let mut call_params =
        egress_gates_to_call_params(params, audit, stamp, classifier, CallPins::OF_DESTINATION)?;
    call_params.end = call_params.end.or_when(stopping);
    egress_stream_inner(&call_params, audit, stamp)
}

/// As `egress_request_inner`, with the same steps (`select_tls_config_for`,
/// `verify_pinning_layer2`), but the caller gets the body as an `HttpBodyStream`.
fn egress_stream_inner(
    params: &EgressCallParams<'_>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<crate::http_client::HttpBodyStream, EgressError> {
    let audit_host = params.destination.host();

    let body_bytes = params.body.unwrap_or(&[]);

    let tls_owned = select_tls_config_for(params, audit, stamp)?;

    // Reads the head, with TLS or, in cells, in plain text. The closure is there for the same
    // reason as in `egress_request_inner`.
    let tls_call = || match crate::http_client::post_streaming(
        &tls_owned,
        params.addr,
        params.destination.server_name(),
        params.destination.port(),
        params.path,
        params.headers,
        body_bytes,
        params.connect_timeout,
        params.read_timeout,
        params.end.clone(),
    ) {
        Ok((open, info)) => (Ok(open), Some(info)),
        Err(e) => (Err(e), None),
    };

    #[cfg(not(test))]
    let (opened, tls_conn_info) = tls_call();

    #[cfg(test)]
    let (opened, tls_conn_info) = if params.use_tls {
        tls_call()
    } else {
        (
            crate::http_client::post_plaintext_streaming(
                params.addr,
                params.destination.server_name(),
                params.destination.port(),
                params.path,
                params.headers,
                body_bytes,
                params.connect_timeout,
                params.read_timeout,
                params.end.clone(),
            ),
            None,
        )
    };

    let addr_str = params.addr.to_string();
    let tls_audit = tls_conn_info
        .as_ref()
        .map(|info| crate::audit::TlsAuditInfo {
            cert_chain_sha256: &info.cert_chain_sha256,
            tls_version: &info.tls_version,
            cipher_suite: &info.cipher_suite,
            sni: audit_host,
            peer_addr: &addr_str,
        });

    match opened {
        Ok(open) => {
            // Layer 2 BEFORE any of the body is delivered: only the head has been read.
            verify_pinning_layer2(
                params.pins.of(params.destination),
                tls_conn_info.as_ref(),
                tls_audit,
                audit,
                stamp,
                audit_host,
            )?;
            emit_egress_event(
                audit,
                stamp,
                audit_host,
                EventKind::NetEgressAllow,
                AuditDecision::Allow,
                AuditReason::None,
                &format!(
                    "{}:{} {}",
                    audit_host,
                    params.destination.port(),
                    open.status
                ),
                tls_audit,
            );
            Ok(open)
        }
        Err(http_err) => Err(deny_transport(audit, stamp, audit_host, &http_err)),
    }
}

/// Fixture access: as `egress_request`, but in plain text to `addr`: no TLS (the `MockHttpServer`
/// has none), nothing is resolved, and the class of the address is not checked. The call itself is
/// the same inner fn, with a checked destination (`CheckedDestination::for_test`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn egress_request_with_test_agent(
    addr: SocketAddr,
    destination: &CheckedDestination,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: Option<&[u8]>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
) -> Result<EgressResponse, EgressError> {
    egress_request_with_test_agent_limit(
        addr,
        destination,
        path,
        headers,
        body,
        audit,
        stamp,
        MAX_RESPONSE_BYTES_HARD_LIMIT,
    )
}

/// Fixture access: as `egress_request_with_test_agent`, with a chosen `max_response_bytes`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn egress_request_with_test_agent_limit(
    addr: SocketAddr,
    destination: &CheckedDestination,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: Option<&[u8]>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    max_response_bytes: usize,
) -> Result<EgressResponse, EgressError> {
    let effective_limit = max_response_bytes.min(MAX_RESPONSE_BYTES_HARD_LIMIT);
    let params = EgressCallParams {
        addr,
        destination,
        pins: CallPins::OF_DESTINATION,
        path,
        headers,
        body,
        max_response_bytes: effective_limit,
        connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
        read_timeout: Duration::from_millis(DEFAULT_READ_TIMEOUT_MS),
        end: deadline_after(EXCHANGE_DEADLINE).into(),
        use_tls: false,
    };
    egress_request_inner(&params, audit, stamp)
}

/// Fixture access: as `egress_request_streaming`, but in plain text to a local server at `addr`: no
/// TLS, nothing is resolved, and the class of the address is not checked. The destination is a
/// checked one.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn egress_stream_with_test_agent(
    addr: SocketAddr,
    destination: &CheckedDestination,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: Option<&[u8]>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<crate::http_client::HttpBodyStream, EgressError> {
    let params = EgressCallParams {
        addr,
        destination,
        pins: CallPins::OF_DESTINATION,
        path,
        headers,
        body,
        max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
        connect_timeout,
        read_timeout,
        end: deadline_after(EXCHANGE_DEADLINE).into(),
        use_tls: false,
    };
    egress_stream_inner(&params, audit, stamp)
}

/// Fixture access: as `egress_request_with_test_agent_limit`, with chosen timeouts. The exchange
/// may take `read_timeout` too: once the request is out, only its end limits the answer.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn egress_request_with_test_agent_timeouts(
    addr: SocketAddr,
    destination: &CheckedDestination,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: Option<&[u8]>,
    audit: &mut RequestBuffer,
    stamp: EgressStamp<'_>,
    max_response_bytes: usize,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<EgressResponse, EgressError> {
    let effective_limit = max_response_bytes.min(MAX_RESPONSE_BYTES_HARD_LIMIT);
    let params = EgressCallParams {
        addr,
        destination,
        pins: CallPins::OF_DESTINATION,
        path,
        headers,
        body,
        max_response_bytes: effective_limit,
        connect_timeout,
        read_timeout,
        end: deadline_after(read_timeout).into(),
        use_tls: false,
    };
    egress_request_inner(&params, audit, stamp)
}

// -- Tests --

#[cfg(test)]
#[path = "egress_tests.rs"]
mod tests;
