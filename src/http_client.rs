// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! A small HTTP/1.1 client on rustls and httparse. It sends only POST, always with
//! `Connection: close`, and follows no redirect, uses no proxy and knows no cookies.
//!
//! - All heads of a response together are read up to `MAX_HEADER_BYTES`.
//! - The body of a whole response is read up to max_response_bytes + 1. For a stream the receiver
//!   decides when to stop (`stream_body_chunks`).
//! - An exchange ends at its deadline: connecting, request and response, for a stream up to its
//!   head (`DeadlineTcp`), and earlier if the gateway stops ([`ExchangeEnd`]). A single call takes
//!   at most the read timeout or `WRITE_TIMEOUT`; once the request is out, the answer has all of
//!   the time that is left.
//! - A timeout in reading or writing is `HttpError::Timeout`, one in connecting is
//!   `HttpError::Connect`, and an answer that is not there at the deadline is
//!   `HttpError::AnswerTimeout`. The type decides, never a text.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::ClientConfig;
use zeroize::Zeroizing;

use crate::config::{ApiPath, HeaderName, HeaderValue};

// -- Constants --

/// The limit for all heads of a response together, interim responses included; a hostile server
/// cannot use up the memory with them.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// The timeout of a single call that writes, against a connection that hangs; the deadline limits
/// the whole request ([`DeadlineTcp`]).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// The limit for a line with the size of a chunk (hex digits, extensions, CRLF). Without it a
/// server could send extensions without end and never a CRLF, and the buffer would grow without
/// limit. The size itself has at most 16 hex digits (httparse).
const MAX_CHUNK_SIZE_LINE: usize = 1024;

// -- A body with a limit --
//
// A module of its own, so `data` and `limit` are private in the rest of `http_client` too: every
// way to write keeps `len() <= limit`.
mod bounded_body {
    use std::io::{self, Read};

    pub(super) struct BoundedBody {
        data: Vec<u8>,
        limit: usize,
    }

    impl BoundedBody {
        pub(super) fn new(limit: usize) -> Self {
            Self {
                data: Vec::new(),
                limit,
            }
        }

        /// Adds at most `limit - len()` bytes of `src`.
        pub(super) fn extend_bounded(&mut self, src: &[u8]) {
            let budget = self.limit.saturating_sub(self.data.len());
            self.data
                .extend_from_slice(src.get(..budget).unwrap_or(src));
        }

        /// Reads at most `limit - len()` bytes from `reader`.
        pub(super) fn read_from(&mut self, reader: &mut impl Read) -> io::Result<usize> {
            let budget = self.limit.saturating_sub(self.data.len());
            if budget == 0 {
                return Ok(0);
            }
            reader.take(budget as u64).read_to_end(&mut self.data)
        }

        pub(super) fn len(&self) -> usize {
            self.data.len()
        }

        pub(super) fn into_vec(self) -> Vec<u8> {
            self.data
        }
    }
}
use bounded_body::BoundedBody;

// -- Error --

/// No pin fits the certificate (layer 1), as a TYPE of its own: the verifier hands it through the
/// handshake as `rustls::CertificateError::Other`, and `map_io_error` gets it back by downcast,
/// never from the text, in reading as in writing. The egress books it as `CERT_PIN_MISMATCH` and
/// not as an error of the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertPinMismatch {
    /// SHA-256 in hex of the leaf certificate that the other side has shown.
    pub leaf_sha256: String,
    /// How many fingerprints it was compared with.
    pub configured: usize,
}

impl std::fmt::Display for CertPinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cert pin mismatch: leaf SHA-256 {} not in {} configured fingerprint(s)",
            self.leaf_sha256, self.configured
        )
    }
}

impl std::error::Error for CertPinMismatch {}

/// The request is out, and its answer was not there at the deadline, as a TYPE of its own:
/// `DeadlineTcp` reports it, rustls hands it on, and `map_io_error` gets it back by downcast.
#[derive(Debug)]
struct AnswerLate;

impl std::fmt::Display for AnswerLate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the request was sent, and no complete answer came in time"
        )
    }
}

impl std::error::Error for AnswerLate {}

#[derive(Debug)]
pub(crate) enum HttpError {
    /// The TCP connection failed (timeout, refused, unreachable).
    Connect(io::Error),
    /// Any error of rustls that is not about the certificate.
    Tls(rustls::Error),
    /// No pin fits the certificate ([`CertPinMismatch`]).
    CertPinMismatch(CertPinMismatch),
    /// The certificate does not pass the CAs (unknown CA, expired, another name …). Without a pin
    /// this is what a man in the middle ends in.
    CertInvalid(rustls::CertificateError),
    /// Sending the request failed.
    Write(io::Error),
    /// Reading the response failed.
    Read(io::Error),
    /// Reading or writing took too long.
    Timeout,
    /// The request is out, but its answer, for a stream its head, was not there at the deadline.
    AnswerTimeout,
    /// The heads of the response are larger than MAX_HEADER_BYTES.
    HeaderTooLarge(usize),
    /// The response breaks a rule of HTTP: its head, its length or a chunk.
    ParseError(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect error: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            Self::CertPinMismatch(m) => write!(f, "{m}"),
            Self::CertInvalid(e) => write!(f, "certificate invalid: {e}"),
            Self::Write(e) => write!(f, "write error: {e}"),
            Self::Read(e) => write!(f, "read error: {e}"),
            Self::Timeout => write!(f, "timeout"),
            Self::AnswerTimeout => write!(f, "{AnswerLate}"),
            Self::HeaderTooLarge(n) => write!(f, "header too large: {n} bytes"),
            Self::ParseError(msg) => write!(f, "HTTP parse error: {msg}"),
        }
    }
}

// -- Response --

/// It has `Debug` only under `cfg(test)`: the content belongs in no output.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct HttpResponse {
    pub status: u16,
    /// The body, at most max_response_bytes + 1 bytes. The caller compares its length with the
    /// limit and decides whether it is an error or gets cut.
    pub body: Vec<u8>,
}

// -- What is known about a TLS connection --

/// What is known about a TLS connection after its handshake; `post` takes it after the response,
/// `post_streaming` after the head. It has only strings, so no type of rustls leaves this module.
pub(crate) struct TlsConnectionInfo {
    /// SHA-256 in hex over the whole chain of certificates of the other side (DER, one after the
    /// other). It is empty if there are none, which does not happen after a good handshake.
    pub cert_chain_sha256: String,
    /// SHA-256 in hex of the leaf certificate (the first of the chain, DER), to compare with the
    /// pins. It is empty if there are none.
    pub leaf_cert_sha256: String,
    /// The TLS version, for example "TLSv1_3".
    pub tls_version: String,
    /// The cipher suite, for example "TLS13_AES_256_GCM_SHA384".
    pub cipher_suite: String,
}

/// The two hashes of a chain of certificates (SHA-256, hex; [`compute_cert_hashes`]).
struct CertHashes {
    /// Over all certificates, one after the other: it shows any change of the chain.
    chain: String,
    /// Over the first certificate only, to compare with the pins.
    leaf: String,
}

/// Hashes a chain of certificates. It takes the raw DER bytes and no type of rustls, so a cell can
/// hand in its own. Without certificates both hashes are empty.
fn compute_cert_hashes(certs_der: &[&[u8]]) -> CertHashes {
    use sha2::{Digest, Sha256};

    let Some(leaf_der) = certs_der.first() else {
        return CertHashes {
            chain: String::new(),
            leaf: String::new(),
        };
    };

    // The certificates follow each other without a length in between: each carries its own length
    // in its DER, so the same bytes cannot be split into other certificates.
    let mut chain_h = Sha256::new();
    for cert in certs_der {
        chain_h.update(cert);
    }
    let chain = crate::release::hex_encode(&chain_h.finalize());

    // The leaf is the first of the chain.
    let leaf = crate::release::hex_encode(&Sha256::digest(leaf_der));

    CertHashes { chain, leaf }
}

/// What is known about the TLS connection `conn`. ⛔ Call it ONLY after a response was read (its
/// head is enough): only then is the handshake complete.
fn extract_tls_info(conn: &rustls::ClientConnection) -> TlsConnectionInfo {
    let cert_refs: Vec<&[u8]> = conn
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.as_ref()).collect())
        .unwrap_or_default();

    let hashes = compute_cert_hashes(&cert_refs);

    let tls_version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_default();

    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_default();

    TlsConnectionInfo {
        cert_chain_sha256: hashes.chain,
        leaf_cert_sha256: hashes.leaf,
        tls_version,
        cipher_suite,
    }
}

// -- TLS configuration --

// Only TLS 1.3, ensured twice: here and in Cargo.toml, which leaves out the feature `tls12`.
// ⛔ After every update of rustls, even a patch, check again in its source that it refuses
// TLS 1.2.
const ALLOWED_TLS_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The root CAs of Mozilla (`webpki-roots`), built once and then shared by every configuration.
fn shared_root_store() -> Arc<rustls::RootCertStore> {
    static ROOT_STORE: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOT_STORE
        .get_or_init(|| {
            let mut store = rustls::RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(store)
        })
        .clone()
}

/// The crypto provider of every configuration: that of AWS-LC, only with the suites of AES-GCM, the
/// stronger one first. RFC 8446 §9.1 demands `TLS_AES_128_GCM_SHA256` of every implementation, so
/// it is there too.
///
/// The first key exchange is the one that is safe against quantum computers, X25519 together with
/// ML-KEM-768: whoever records the traffic cannot read it as long as one of the two holds. The
/// three classic groups are for servers that do not have it.
///
/// It checks signatures only with [`VERIFIED_SIGNATURES`].
fn client_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    };
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![X25519MLKEM768, SECP384R1, X25519, SECP256R1],
        signature_verification_algorithms: VERIFIED_SIGNATURES,
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// The algorithms with which the client checks signatures, in the chain (`all`) and in the
/// handshake (`mapping`, RFC 8446 §4.2.3): ECDSA on P-256 and P-384 with SHA-256 or SHA-384,
/// Ed25519, and RSA with PSS and with PKCS #1 v1.5.
///
/// What the default of AWS-LC has beyond that (ECDSA on P-521, ECDSA with SHA-512, ML-DSA) is left
/// out: every algorithm on the list is code that a server can reach with its chain, even an invalid
/// one.
static VERIFIED_SIGNATURES: rustls::crypto::WebPkiSupportedAlgorithms = {
    use rustls::SignatureScheme as S;
    use webpki::aws_lc_rs as v;
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[
            v::ECDSA_P256_SHA256,
            v::ECDSA_P256_SHA384,
            v::ECDSA_P384_SHA256,
            v::ECDSA_P384_SHA384,
            v::ED25519,
            v::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            v::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            v::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            v::RSA_PKCS1_2048_8192_SHA256,
            v::RSA_PKCS1_2048_8192_SHA384,
            v::RSA_PKCS1_2048_8192_SHA512,
            v::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            v::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            v::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        mapping: &[
            (
                S::ECDSA_NISTP384_SHA384,
                &[v::ECDSA_P384_SHA384, v::ECDSA_P256_SHA384],
            ),
            (
                S::ECDSA_NISTP256_SHA256,
                &[v::ECDSA_P256_SHA256, v::ECDSA_P384_SHA256],
            ),
            (S::ED25519, &[v::ED25519]),
            (S::RSA_PSS_SHA512, &[v::RSA_PSS_2048_8192_SHA512_LEGACY_KEY]),
            (S::RSA_PSS_SHA384, &[v::RSA_PSS_2048_8192_SHA384_LEGACY_KEY]),
            (S::RSA_PSS_SHA256, &[v::RSA_PSS_2048_8192_SHA256_LEGACY_KEY]),
            (S::RSA_PKCS1_SHA512, &[v::RSA_PKCS1_2048_8192_SHA512]),
            (S::RSA_PKCS1_SHA384, &[v::RSA_PKCS1_2048_8192_SHA384]),
            (S::RSA_PKCS1_SHA256, &[v::RSA_PKCS1_2048_8192_SHA256]),
        ],
    }
};

/// The start of every configuration: `provider` with only TLS 1.3 (`ALLOWED_TLS_VERSIONS`). If the
/// two do not fit together, the error of rustls comes back as a value and never as a panic.
fn client_builder(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, String> {
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(ALLOWED_TLS_VERSIONS)
        .map_err(|e| format!("TLS config failed: {e}"))
}

/// The TLS configuration with the root CAs of Mozilla and without pins (with pins:
/// [`tls_config_pinned`]); the caller builds it once and shares it.
///
/// With this provider and this version it cannot fail: the cell
/// `http_client_tests.rs::tls_config_offers_only_the_aes_gcm_suites_in_client_hello` builds the
/// same configuration. The error stays in the signature because the library gives one
/// (`SECRET_STORE_SPEC` §6.3 class 2); otherwise there would be an `unwrap`, which I-4 forbids
/// (fail-closed).
pub(crate) fn tls_config() -> Result<Arc<ClientConfig>, String> {
    tls_config_with_roots(shared_root_store())
}

/// As [`tls_config`], with given root CAs, so a cell can use its own. No session is resumed: every
/// connection checks the certificate in a full handshake.
fn tls_config_with_roots(
    root_store: Arc<rustls::RootCertStore>,
) -> Result<Arc<ClientConfig>, String> {
    let mut config = client_builder(client_provider())?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

// -- Certificate pins, layer 1: in the handshake --

/// Compares the leaf certificate with the pins DURING the handshake, before the first byte of data.
/// If no pin fits, the handshake ends with an alert, and nothing of the request has been sent.
///
/// The pins come ON TOP: the inner verifier still checks the whole chain against the CAs.
///
/// Layer 2 checks once more after the handshake (`egress.rs::cert_fingerprint_matches`).
#[derive(Debug)]
struct PinningServerCertVerifier {
    /// The verifier of the chain (WebPki with the root CAs).
    inner: Arc<dyn ServerCertVerifier>,
    /// The pins: SHA-256 of the leaf certificate, 64 characters of hex each. One of them must fit.
    /// They are never empty (`tls_config_pinned_with_roots` checks that).
    fingerprints: Vec<String>,
}

impl PinningServerCertVerifier {
    /// `Ok` if the SHA-256 of the leaf certificate (its DER bytes) is one of the pins.
    ///
    /// `CertificateError::Other` carries the error as a TYPE through the handshake. rustls wraps it
    /// in `io::Error(InvalidData, …)`, and `map_io_error` gets it back by downcast, in reading as
    /// in writing. The other side gets the alert `certificate_unknown`, as rustls maps `Other`.
    fn check_leaf_is_pinned(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        use sha2::{Digest, Sha256};
        let leaf_hash = crate::release::hex_encode(&Sha256::digest(end_entity.as_ref()));
        if self
            .fingerprints
            .iter()
            .any(|fp| fp.eq_ignore_ascii_case(&leaf_hash))
        {
            return Ok(());
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(CertPinMismatch {
                leaf_sha256: leaf_hash,
                configured: self.fingerprints.len(),
            }))),
        ))
    }
}

impl ServerCertVerifier for PinningServerCertVerifier {
    // §I-15:pin-verifier-cert-check
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Both must pass, the chain first; if it fails, its error ends the handshake.
        let chain = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.check_leaf_is_pinned(end_entity)?;
        Ok(chain)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// As [`tls_config`], with pins that the handshake checks (`PinningServerCertVerifier`). The root
/// CAs are shared; only the verifier and the configuration are new for each call.
///
/// It fails if:
/// - there are no fingerprints: an error of the caller, who then needs [`tls_config`];
/// - the verifier cannot be built, because of the root CAs;
/// - provider and version do not fit together, which cannot happen here, see [`tls_config`].
///
/// ⛔ NEVER set enable_early_data: 0-RTT sends data BEFORE the handshake is done, and so before the
/// pins are checked.
pub(crate) fn tls_config_pinned(fingerprints: &[String]) -> Result<Arc<ClientConfig>, String> {
    tls_config_pinned_with_roots(fingerprints, shared_root_store())
}

/// As [`tls_config_pinned`], with given root CAs, so a cell can use its own. ⛔ NEVER set
/// enable_early_data here either.
fn tls_config_pinned_with_roots(
    fingerprints: &[String],
    root_store: Arc<rustls::RootCertStore>,
) -> Result<Arc<ClientConfig>, String> {
    if fingerprints.is_empty() {
        return Err("tls_config_pinned called with empty fingerprints - use tls_config()".into());
    }

    // The verifier of the chain, with the same crypto provider as the configuration and not that of
    // the process. build() fails only without root CAs or with invalid CRLs; that is an error here
    // and no panic.
    let provider = client_provider();
    let webpki_verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(root_store, provider.clone())
            .build()
            .map_err(|e| format!("WebPki verifier build failed: {e}"))?;

    let pinning_verifier = PinningServerCertVerifier {
        inner: webpki_verifier,
        fingerprints: fingerprints.to_vec(),
    };

    let mut config = client_builder(provider)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(pinning_verifier))
        .with_no_client_auth();
    // I-15: ⛔ no session is resumed. With a resumed session (PSK) rustls does NOT call
    // verify_server_cert, so the pins would not be checked; but EVERY connection must check them.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

// -- The end of an exchange --

/// The stop of the gateway as an exchange sees it: whether it stops, and how much longer the
/// exchange may take from then on, so that its outcome is booked before the process ends.
#[derive(Clone)]
pub(crate) struct Stopping {
    pub asked: Arc<dyn Fn() -> bool + Send + Sync>,
    pub grace: Duration,
}

/// When an exchange ends at the latest: at its deadline, or earlier if the gateway stops.
#[derive(Clone)]
pub(crate) struct ExchangeEnd {
    deadline: Instant,
    stopping: Option<Stopping>,
}

impl From<Instant> for ExchangeEnd {
    fn from(deadline: Instant) -> Self {
        Self {
            deadline,
            stopping: None,
        }
    }
}

impl ExchangeEnd {
    /// The same end, or earlier if `stopping` says that the gateway stops.
    pub(crate) fn or_when(self, stopping: Stopping) -> Self {
        Self {
            stopping: Some(stopping),
            ..self
        }
    }

    /// The time that is left. The first look after the stop brings the deadline forward to the
    /// grace from then on; a later one cannot put it off, since the earlier end stays.
    pub(crate) fn remaining(&mut self) -> Duration {
        let now = Instant::now();
        if let Some(stopping) = self.stopping.as_ref().filter(|stop| (stop.asked)()) {
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "grace is a constant of the proxy (STOP_GRACE); the monotonic clock does not reach its end"
            )]
            let end = now + stopping.grace;
            self.deadline = self.deadline.min(end);
        }
        self.deadline.saturating_duration_since(now)
    }
}

/// So often a call on the socket looks whether the gateway stops.
pub(crate) const STOP_CHECK: Duration = Duration::from_secs(1);

// -- POST with TLS --

/// The only place in this client where a socket to the outside is made (I-17; a tunnel is opened in
/// `proxy_tunnel.rs`). Connecting ends after `connect_timeout` and at the latest at `end`; if
/// that is over, no connection is made. Every error is `HttpError::Connect`.
///
/// It sets `TCP_NODELAY`: the request is written in ONE piece (`send_request`), and otherwise Nagle
/// would hold back its last segment until the earlier ones are acknowledged.
///
/// [`DeadlineTcp`] sets the timeout of each call that reads or writes.
fn connect_tcp(
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    mut end: ExchangeEnd,
) -> Result<DeadlineTcp, HttpError> {
    let remaining = end.remaining();
    if remaining.is_zero() {
        return Err(HttpError::Connect(deadline_passed()));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "HTTP egress: this fn sets the connect deadline, TCP_NODELAY and the overall deadline, DeadlineTcp the deadline of each call"
    )]
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout.min(remaining))
        .map_err(HttpError::Connect)?;
    tcp.set_nodelay(true).map_err(HttpError::Connect)?;
    Ok(DeadlineTcp {
        tcp,
        read_timeout,
        write_timeout: WRITE_TIMEOUT,
        end,
        phase: Phase::Request,
    })
}

/// The error of a call without any time left: `TimedOut`, a timeout for `is_timeout_kind`.
fn deadline_passed() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the call did not end in its time")
}

/// Where an exchange is: it decides how long a call that reads may take.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The handshake and the request: the read timeout, but not beyond the deadline.
    Request,
    /// The request is out: all of the time until the deadline. The answer is paid for already, and
    /// a shorter limit would only throw it away.
    Answer,
    /// The body of a stream: the read timeout and no deadline.
    Stream,
}

/// The socket to the destination with the end of its exchange. Each call that reads may take as long
/// as its [`Phase`] says, each that writes `write_timeout`, but never longer than the time that is
/// left ([`ExchangeEnd`]); if none is left, the call fails with `TimedOut` and does nothing. In a
/// stream only the read timeout counts.
struct DeadlineTcp {
    tcp: TcpStream,
    read_timeout: Duration,
    write_timeout: Duration,
    end: ExchangeEnd,
    phase: Phase,
}

impl DeadlineTcp {
    /// One call on the socket that may take `limit`: `set` gives the socket its timeout, and `call`
    /// reads or writes. It waits in steps of at most `STOP_CHECK`, so a stop of the gateway is
    /// noticed in the middle of it. A signal does not end it either: a socket with a timeout
    /// reports `Interrupted` even with `SA_RESTART`.
    ///
    /// ⛔ Its error is `TimedOut` and never `WouldBlock`: that is a pause for rustls, which would
    /// give back a handshake in the middle as if it were done (rustls 0.23, `conn.rs::complete_io`,
    /// `blocked_read` with `rdlen > 0`). So a request that has been written has its handshake
    /// behind it, and the answer has [`Phase::Answer`].
    fn within<T>(
        &mut self,
        limit: Duration,
        set: fn(&TcpStream, Option<Duration>) -> io::Result<()>,
        mut call: impl FnMut(&mut TcpStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let started = Instant::now();
        loop {
            let mut left = limit.saturating_sub(started.elapsed());
            if self.phase != Phase::Stream {
                left = left.min(self.end.remaining());
            }
            if left.is_zero() {
                return Err(deadline_passed());
            }
            set(&self.tcp, Some(left.min(STOP_CHECK)))?;
            match call(&mut self.tcp) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted || is_timeout_kind(&e) => {}
                done => return done,
            }
        }
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = match self.phase {
            Phase::Request | Phase::Stream => self.read_timeout,
            Phase::Answer => Duration::MAX,
        };
        let read = self.within(limit, TcpStream::set_read_timeout, |tcp| tcp.read(buf));
        match read {
            Err(e) if self.phase == Phase::Answer && is_timeout_kind(&e) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, AnswerLate))
            }
            read => read,
        }
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let set = TcpStream::set_write_timeout;
        self.within(self.write_timeout, set, |tcp| tcp.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Sends a POST over TLS to a known address and reads the whole response. `server_name` is the name
/// of the other side for TLS, and its text is in the `Host` header.
#[expect(
    clippy::too_many_arguments,
    reason = "TLS, target, request and four limits of a call, each a value of its own"
)]
pub(crate) fn post(
    tls_config: &Arc<ClientConfig>,
    addr: SocketAddr,
    server_name: &ServerName<'static>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
    max_response_bytes: usize,
) -> Result<(HttpResponse, TlsConnectionInfo), HttpError> {
    let tcp = connect_tcp(addr, connect_timeout, read_timeout, end.into())?;
    let tls_conn = rustls::ClientConnection::new(tls_config.clone(), server_name.clone())
        .map_err(HttpError::Tls)?;
    let mut stream = rustls::StreamOwned::new(tls_conn, tcp);
    send_request(&mut stream, server_name, port, path, headers, body)?;
    stream.sock.phase = Phase::Answer;
    let response = read_response(&mut stream, max_response_bytes)?;
    // After the response the handshake is complete. An error before that has no TLS information.
    let tls_info = extract_tls_info(&stream.conn);

    Ok((response, tls_info))
}

// -- POST in plain text, only for cells --

/// Fixture access: as `post`, without TLS, for the `MockHttpServer`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_plaintext(
    addr: SocketAddr,
    server_name: &ServerName<'_>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
    max_response_bytes: usize,
) -> Result<HttpResponse, HttpError> {
    let mut stream = connect_tcp(addr, connect_timeout, read_timeout, end.into())?;
    send_request(&mut stream, server_name, port, path, headers, body)?;
    stream.phase = Phase::Answer;
    read_response(&mut stream, max_response_bytes)
}

// -- Request and response over any stream --

/// Builds the request, head and body, in ONE buffer. It cannot fail: path, host and headers have
/// types (`config.rs::ApiPath`, `ServerName`, `config.rs::HeaderName`, `HeaderValue`) that let no
/// CR, LF or other control character in (I-25).
///
/// The buffer is `Zeroizing`, since the headers carry the API key (I-8). ⛔ Its size is computed
/// exactly before, so it never grows: growing would leave a copy in freed memory that is not
/// zeroed.
fn build_request(
    server_name: &ServerName<'_>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
) -> Zeroizing<Vec<u8>> {
    let path = path.as_str();
    let host = server_name.to_str();

    const REQUEST_LINE_PREFIX: &[u8] = b"POST ";
    const REQUEST_LINE_SUFFIX: &[u8] = b" HTTP/1.1\r\nHost: ";
    const PORT_SEPARATOR: &[u8] = b":";
    const CONTENT_LENGTH_PREFIX: &[u8] = b"\r\nContent-Length: ";
    const CONNECTION_CLOSE: &[u8] = b"\r\nConnection: close\r\n";
    const HEADER_SEPARATOR: &[u8] = b": ";
    const CRLF: &[u8] = b"\r\n";

    let port_text = port.to_string();
    let length_text = body.len().to_string();
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "lengths of owned strings per header (HeaderName, HeaderValue): below the address space"
    )]
    let header_bytes: usize = headers
        .iter()
        .map(|(name, value)| {
            name.as_str().len() + HEADER_SEPARATOR.len() + value.expose().len() + CRLF.len()
        })
        .sum();
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "fixed texts and lengths of separate owned allocations (path, host, headers, body): below the address space"
    )]
    let total = REQUEST_LINE_PREFIX.len()
        + path.len()
        + REQUEST_LINE_SUFFIX.len()
        + host.len()
        + PORT_SEPARATOR.len()
        + port_text.len()
        + CONTENT_LENGTH_PREFIX.len()
        + length_text.len()
        + CONNECTION_CLOSE.len()
        + header_bytes
        + CRLF.len()
        + body.len();

    let mut request = Zeroizing::new(Vec::with_capacity(total));
    request.extend_from_slice(REQUEST_LINE_PREFIX);
    request.extend_from_slice(path.as_bytes());
    request.extend_from_slice(REQUEST_LINE_SUFFIX);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(PORT_SEPARATOR);
    request.extend_from_slice(port_text.as_bytes());
    request.extend_from_slice(CONTENT_LENGTH_PREFIX);
    request.extend_from_slice(length_text.as_bytes());
    request.extend_from_slice(CONNECTION_CLOSE);
    for (name, value) in headers {
        request.extend_from_slice(name.as_str().as_bytes());
        request.extend_from_slice(HEADER_SEPARATOR);
        request.extend_from_slice(value.expose().as_bytes());
        request.extend_from_slice(CRLF);
    }
    request.extend_from_slice(CRLF);
    request.extend_from_slice(body);
    request
}

/// Sends the request that `build_request` has built, in ONE `write_all`: with separate writes Nagle
/// would hold back each segment until the one before it is acknowledged.
fn send_request(
    stream: &mut impl Write,
    server_name: &ServerName<'_>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
) -> Result<(), HttpError> {
    let request = build_request(server_name, port, path, headers, body);
    stream.write_all(&request).map_err(map_write_error)?;
    stream.flush().map_err(map_write_error)
}

fn read_response(
    stream: &mut impl Read,
    max_response_bytes: usize,
) -> Result<HttpResponse, HttpError> {
    // The body is read up to max_response_bytes + 1, so that the caller can see that it is too
    // long. For that this number must exist.
    if max_response_bytes.checked_add(1).is_none() {
        return Err(HttpError::ParseError(
            "max_response_bytes too large for overflow detection".into(),
        ));
    }

    let (header_buf, head) = read_final_head(stream)?;
    #[expect(
        clippy::indexing_slicing,
        reason = "body_start <= header_buf.len(): the end of the head from read_final_head"
    )]
    let already_read = &header_buf[head.body_start..];
    let body = if head.is_chunked {
        read_body_chunked(stream, already_read, max_response_bytes)?
    } else if let Some(cl) = head.content_length {
        read_body_content_length(stream, already_read, cl, max_response_bytes)?
    } else {
        // Neither a length nor chunks: the body ends with the connection.
        read_body_eof(stream, already_read, max_response_bytes)?
    };

    Ok(HttpResponse {
        status: head.status,
        body,
    })
}

// -- The head of a response, for a whole response and for a stream --

/// The head of a response: the status, how its body is read, and where in the buffer it begins.
struct ResponseHead {
    status: u16,
    is_chunked: bool,
    content_length: Option<usize>,
    /// From here on the buffer has bytes of the body that were read with the head.
    body_start: usize,
}

/// Reads the head of the final response. An interim response (1xx) ends with its head and is thrown
/// away (RFC 9110 §15.2); the next head begins where httparse has ended it. A `101` is an error,
/// since this client never asks for another protocol (RFC 9110 §15.2.2).
///
/// All heads are in ONE buffer, and the limit `MAX_HEADER_BYTES` counts for them together
/// ([`read_headers`]). The result is that buffer, with the bytes of the body that were read with
/// the head, and the final head with its `body_start` in the buffer.
fn read_final_head(stream: &mut impl Read) -> Result<(Vec<u8>, ResponseHead), HttpError> {
    let mut buf = Vec::new();
    let mut start = 0;
    loop {
        let end = read_headers(stream, &mut buf, start)?;
        #[expect(
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            reason = "start < end <= buf.len(): the contract of read_headers"
        )]
        let head = parse_response_head(&buf[start..], end - start)?;
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "start + body_start <= end: httparse counts in the head buf[start..end]"
        )]
        let body_start = start + head.body_start;
        match head.status {
            101 => {
                return Err(HttpError::ParseError(
                    "unexpected 101 Switching Protocols (RFC 9110 section 15.2.2)".into(),
                ));
            }
            100..=199 => start = body_start,
            _ => return Ok((buf, ResponseHead { body_start, ..head })),
        }
    }
}

/// Parses ONE head and decides how the body is read:
/// - RFC 7230 §3.2.2: several headers of the same name are one list, so ALL Transfer-Encoding
///   headers are looked at; otherwise a "chunked" in the second one would be missed.
/// - With chunks a Content-Length is ignored.
/// - RFC 7230 §3.3.3: without chunks, several Content-Length headers with different values are an
///   error; with the same value they count as one.
/// - A Content-Length that does not only have digits is an error too ([`content_length_value`]).
/// - RFC 9112 §6.3 rule 1: 204 and 304 end with the head (length 0), whatever headers they have;
///   the headers are checked all the same.
fn parse_response_head(header_buf: &[u8], header_end: usize) -> Result<ResponseHead, HttpError> {
    let mut parsed_headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut parsed_headers);
    #[expect(
        clippy::indexing_slicing,
        reason = "header_end <= header_buf.len(): the contract of read_headers at its only caller read_final_head"
    )]
    let parse_offset = match response.parse(&header_buf[..header_end]) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return Err(HttpError::ParseError("incomplete header".into()));
        }
        Err(e) => {
            return Err(HttpError::ParseError(e.to_string()));
        }
    };

    let status = response
        .code
        .ok_or_else(|| HttpError::ParseError("no status code".into()))?;

    let resp_headers: Vec<(String, String)> = response
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();

    let is_chunked = resp_headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
        .any(|(_, v)| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        });

    let content_length = if is_chunked {
        None
    } else {
        let mut cl_iter = resp_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("content-length"));
        match cl_iter.next() {
            None => None,
            Some((_, first_val)) => {
                let first = first_val.as_str();
                for (_, val) in cl_iter {
                    if val.as_str() != first {
                        return Err(HttpError::ParseError(
                            "duplicate Content-Length with differing values (RFC 7230 section 3.3.3)"
                                .into(),
                        ));
                    }
                }
                Some(content_length_value(first)?)
            }
        }
    };

    if matches!(status, 204 | 304) {
        return Ok(ResponseHead {
            status,
            is_chunked: false,
            content_length: Some(0),
            body_start: parse_offset,
        });
    }
    Ok(ResponseHead {
        status,
        is_chunked,
        content_length,
        body_start: parse_offset,
    })
}

/// The length of a response, by the same rule as for the socket (`wire.rs::parse_content_length`,
/// RFC 9110 §8.6 `1*DIGIT`). Any other value is an error (RFC 9112 §6.3) and never means "until the
/// end of the connection". `as usize` loses nothing: only 64-bit targets are built (`lib.rs`).
fn content_length_value(value: &str) -> Result<usize, HttpError> {
    let length = crate::wire::parse_content_length(value.as_bytes()).map_err(|_| {
        HttpError::ParseError("invalid Content-Length (RFC 9112 section 6.3)".into())
    })?;
    Ok(length as usize)
}

// -- The body as a stream --

/// How a stream has ended. The SINK decides to stop (limit, client gone, kill switch …) and returns
/// its reason as `S`, which is passed on unchanged: limits and reasons are only in the pump
/// (`proxy_ai_routes.rs::ai_stream_pump`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum StreamBodyEnd<S> {
    /// The response is complete: last chunk, Content-Length reached, or end of the connection.
    Completed,
    /// The sink has stopped. Reading ends AT ONCE; dropping the stream closes the connection.
    Stopped(S),
}

/// Hands the body to the sink PIECE BY PIECE, without the framing of the chunks. How it is read is
/// decided as in `read_response`: chunks, then Content-Length, then until the end of the
/// connection. The result is the number of bytes that the sink has taken, and how the stream has
/// ended.
fn stream_body_chunks<S>(
    stream: &mut impl Read,
    already_read: &[u8],
    is_chunked: bool,
    content_length: Option<usize>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), S>,
) -> Result<(u64, StreamBodyEnd<S>), HttpError> {
    let mut delivered: u64 = 0;

    if is_chunked {
        let mut buf = already_read.to_vec();
        loop {
            let ChunkSizeLine { consumed, size } = read_chunk_size(stream, &mut buf)?;
            // `consumed` <= `buf.len()`: httparse counts the bytes of the line, so `drain` stays
            // within the buffer.
            buf.drain(..consumed);
            if size == 0 {
                // The last chunk. Trailers are not read, as in `read_body_chunked`: they mean
                // nothing here, and the connection closes anyway.
                return Ok((delivered, StreamBodyEnd::Completed));
            }
            let mut data_left = size;
            while data_left > 0 {
                if buf.is_empty() {
                    let mut tmp = [0u8; 4096];
                    let n = stream.read(&mut tmp).map_err(map_read_error)?;
                    if n == 0 {
                        return Err(HttpError::Read(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in chunk data",
                        )));
                    }
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "n <= tmp.len(): the contract of Read::read"
                    )]
                    let fresh = &tmp[..n];
                    buf.extend_from_slice(fresh);
                }
                let piece = buf.get(..data_left).unwrap_or(&buf);
                let take = piece.len();
                if let Err(stop) = sink(piece) {
                    return Ok((delivered, StreamBodyEnd::Stopped(stop)));
                }
                delivered = delivered.saturating_add(take as u64);
                // `take` is the length of a part of `buf`, so `drain` stays within the buffer.
                buf.drain(..take);
                data_left = data_left.saturating_sub(take);
            }
            // Skips the CRLF after the chunk. As in `read_body_chunked` only the position counts;
            // which two bytes they are is not checked.
            while buf.len() < 2 {
                let mut tmp = [0u8; 4096];
                let n = stream.read(&mut tmp).map_err(map_read_error)?;
                if n == 0 {
                    return Err(HttpError::Read(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in chunk data",
                    )));
                }
                #[expect(
                    clippy::indexing_slicing,
                    reason = "n <= tmp.len(): the contract of Read::read"
                )]
                let fresh = &tmp[..n];
                buf.extend_from_slice(fresh);
            }
            // After the loop `buf.len() >= 2`, so `drain` stays within the buffer.
            buf.drain(..2);
        }
    }

    if let Some(cl) = content_length {
        // Bytes in already_read beyond the length are ignored, as in `read_body_content_length`:
        // with `Connection: close` nothing valid comes after it.
        let first = already_read.get(..cl).unwrap_or(already_read);
        if !first.is_empty() {
            if let Err(stop) = sink(first) {
                return Ok((delivered, StreamBodyEnd::Stopped(stop)));
            }
            delivered = delivered.saturating_add(first.len() as u64);
        }
        let mut remaining = cl.saturating_sub(first.len());
        let mut tmp = [0u8; 4096];
        while remaining > 0 {
            let want = remaining.min(tmp.len());
            #[expect(clippy::indexing_slicing, reason = "want <= tmp.len(): the min above")]
            let window = &mut tmp[..want];
            let n = stream.read(window).map_err(map_read_error)?;
            if n == 0 {
                return Err(HttpError::Read(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "expected {} body bytes, got {}",
                        cl,
                        cl.saturating_sub(remaining)
                    ),
                )));
            }
            #[expect(
                clippy::indexing_slicing,
                reason = "n <= want <= tmp.len(): the contract of Read::read"
            )]
            let fresh = &tmp[..n];
            if let Err(stop) = sink(fresh) {
                return Ok((delivered, StreamBodyEnd::Stopped(stop)));
            }
            delivered = delivered.saturating_add(n as u64);
            remaining = remaining.saturating_sub(n);
        }
        return Ok((delivered, StreamBodyEnd::Completed));
    }

    // Until the end of the connection.
    if !already_read.is_empty() {
        if let Err(stop) = sink(already_read) {
            return Ok((delivered, StreamBodyEnd::Stopped(stop)));
        }
        delivered = delivered.saturating_add(already_read.len() as u64);
    }
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).map_err(map_read_error)?;
        if n == 0 {
            return Ok((delivered, StreamBodyEnd::Completed));
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "n <= tmp.len(): the contract of Read::read"
        )]
        let fresh = &tmp[..n];
        if let Err(stop) = sink(fresh) {
            return Ok((delivered, StreamBodyEnd::Stopped(stop)));
        }
        delivered = delivered.saturating_add(n as u64);
    }
}

/// An open response: its head has been read, so the status is known, and `stream_to` delivers the
/// body piece by piece. It owns the connection; dropping it closes that.
pub(crate) struct HttpBodyStream {
    pub status: u16,
    reader: Box<dyn Read + Send>,
    header_buf: Vec<u8>,
    body_start: usize,
    is_chunked: bool,
    content_length: Option<usize>,
}

impl HttpBodyStream {
    /// Hands the body to the sink, see `stream_body_chunks`.
    pub(crate) fn stream_to<S>(
        mut self,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), S>,
    ) -> Result<(u64, StreamBodyEnd<S>), HttpError> {
        let already = self.header_buf.split_off(0);
        #[expect(
            clippy::indexing_slicing,
            reason = "body_start <= header_buf.len(): the end of the head from read_final_head"
        )]
        let body = &already[self.body_start..];
        stream_body_chunks(
            &mut self.reader,
            body,
            self.is_chunked,
            self.content_length,
            sink,
        )
    }
}

/// Fixture access: sends the request and reads ONLY the head, for `post_plaintext_streaming`.
/// `post_streaming` does the same with the same two fns, but must read the TLS information BEFORE
/// it boxes the stream.
#[cfg(test)]
fn send_and_open(
    mut stream: DeadlineTcp,
    server_name: &ServerName<'_>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
) -> Result<HttpBodyStream, HttpError> {
    send_request(&mut stream, server_name, port, path, headers, body)?;
    stream.phase = Phase::Answer;
    let (header_buf, head) = read_final_head(&mut stream)?;
    stream.phase = Phase::Stream;
    Ok(HttpBodyStream {
        status: head.status,
        reader: Box::new(stream),
        header_buf,
        body_start: head.body_start,
        is_chunked: head.is_chunked,
        content_length: head.content_length,
    })
}

/// As `post`, but the response is a STREAM: this reads only the head, and
/// `HttpBodyStream::stream_to` delivers the body. The TLS information comes back BEFORE any of the
/// body is delivered, so the caller can check layer 2 of the pins BEFORE a byte reaches the client.
#[expect(
    clippy::too_many_arguments,
    reason = "TLS, target, request and three deadlines of a call, each a value of its own"
)]
pub(crate) fn post_streaming(
    tls_config: &Arc<ClientConfig>,
    addr: SocketAddr,
    server_name: &ServerName<'static>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<(HttpBodyStream, TlsConnectionInfo), HttpError> {
    let tcp = connect_tcp(addr, connect_timeout, read_timeout, end.into())?;

    let tls_conn = rustls::ClientConnection::new(tls_config.clone(), server_name.clone())
        .map_err(HttpError::Tls)?;
    let mut stream = rustls::StreamOwned::new(tls_conn, tcp);

    // The stream is boxed only AFTER the head, because the TLS information is read from it.
    send_request(&mut stream, server_name, port, path, headers, body)?;
    stream.sock.phase = Phase::Answer;
    let (header_buf, head) = read_final_head(&mut stream)?;
    stream.sock.phase = Phase::Stream;
    let tls_info = extract_tls_info(&stream.conn);

    Ok((
        HttpBodyStream {
            status: head.status,
            reader: Box::new(stream),
            header_buf,
            body_start: head.body_start,
            is_chunked: head.is_chunked,
            content_length: head.content_length,
        },
        tls_info,
    ))
}

/// Fixture access: as `post_streaming`, without TLS, for a local server.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_plaintext_streaming(
    addr: SocketAddr,
    server_name: &ServerName<'_>,
    port: u16,
    path: &ApiPath,
    headers: &[(HeaderName, HeaderValue)],
    body: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<HttpBodyStream, HttpError> {
    let tcp = connect_tcp(addr, connect_timeout, read_timeout, end.into())?;
    send_and_open(tcp, server_name, port, path, headers, body)
}

// -- Reading the head --

/// Reads into `buf` until there is a \r\n\r\n after `start`, and returns the position behind it.
/// What is already in the buffer is searched first. Afterwards the buffer can have more bytes (the
/// body or the next head).
///
/// The limit `MAX_HEADER_BYTES` counts for the whole buffer, so for all heads of a response
/// together.
fn read_headers(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    start: usize,
) -> Result<usize, HttpError> {
    let mut tmp = [0u8; 4096];
    loop {
        #[expect(
            clippy::indexing_slicing,
            reason = "start <= buf.len(): 0 or the end of the head before it (read_final_head)"
        )]
        let unread = &buf[start..];
        if let Some(pos) = find_header_end(unread) {
            // pos counts from `start`; +4 for the separator itself.
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "start + pos + 4 <= buf.len(): windows(4) gives pos <= unread.len() - 4"
            )]
            let end = start + pos + 4;
            return Ok(end);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeaderTooLarge(buf.len()));
        }
        let n = stream.read(&mut tmp).map_err(map_read_error)?;
        if n == 0 {
            return Err(HttpError::Read(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before headers complete",
            )));
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "n <= tmp.len(): the contract of Read::read"
        )]
        let fresh = &tmp[..n];
        buf.extend_from_slice(fresh);
    }
}

// -- Reading a body with Content-Length --

fn read_body_content_length(
    stream: &mut impl Read,
    already_read: &[u8],
    content_length: usize,
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    // At most max_response_bytes + 1, so that the caller can see that the body is too long.
    let to_read = content_length.min(max_response_bytes.saturating_add(1));
    // Memory is only taken for what arrives, never for the announced length: first the bytes that
    // came with the head, then `read_to_end` grows with what it reads.
    let mut body = already_read.get(..to_read).unwrap_or(already_read).to_vec();

    let remaining = to_read.saturating_sub(body.len());
    if remaining > 0 {
        let mut take = stream.take(remaining as u64);
        take.read_to_end(&mut body).map_err(map_read_error)?;
    }

    if body.len() < to_read {
        return Err(HttpError::Read(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("expected {} body bytes, got {}", content_length, body.len()),
        )));
    }

    Ok(body)
}

// -- Reading a body until the end of the connection --

fn read_body_eof(
    stream: &mut impl Read,
    already_read: &[u8],
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    // At most max_response_bytes + 1, with the bytes that came with the head.
    let limit = max_response_bytes.saturating_add(1);
    let mut body = Vec::new();
    body.extend_from_slice(already_read.get(..limit).unwrap_or(already_read));

    let remaining_budget = limit.saturating_sub(body.len());
    if remaining_budget > 0 {
        let mut take = stream.take(remaining_budget as u64);
        take.read_to_end(&mut body).map_err(map_read_error)?;
    }

    Ok(body)
}

// -- Reading a body in chunks --

fn read_body_chunked(
    stream: &mut impl Read,
    already_read: &[u8],
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    let mut buf = already_read.to_vec();
    // `BoundedBody` ensures the limit; its fields are private, so there is no way around it.
    let mut body = BoundedBody::new(max_response_bytes.saturating_add(1));

    loop {
        let ChunkSizeLine {
            consumed,
            size: chunk_size,
        } = read_chunk_size(stream, &mut buf)?;

        #[expect(
            clippy::indexing_slicing,
            reason = "consumed <= buf.len(): httparse counts the consumed bytes of the size line"
        )]
        let rest = buf[consumed..].to_vec();
        buf = rest;

        if chunk_size == 0 {
            break;
        }

        // A chunk that does not fit into the limit is read only up to it. `BoundedBody` would cut
        // it anyway, but only after the whole chunk had been read into `buf`, however large it is.
        if body.len().saturating_add(chunk_size) > max_response_bytes.saturating_add(1) {
            body.extend_bounded(buf.get(..chunk_size).unwrap_or(&buf));
            body.read_from(stream).map_err(map_read_error)?;
            return Ok(body.into_vec());
        }

        // The chunk and its CRLF. This overflows only with a limit close to usize::MAX; the program
        // never uses one above `egress.rs::MAX_RESPONSE_BYTES_HARD_LIMIT`.
        let need = match chunk_size.checked_add(2) {
            Some(n) => n,
            None => return Ok(body.into_vec()),
        };
        while buf.len() < need {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).map_err(map_read_error)?;
            if n == 0 {
                return Err(HttpError::Read(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in chunk data",
                )));
            }
            #[expect(
                clippy::indexing_slicing,
                reason = "n <= tmp.len(): the contract of Read::read"
            )]
            let fresh = &tmp[..n];
            buf.extend_from_slice(fresh);
        }

        #[expect(
            clippy::indexing_slicing,
            reason = "buf.len() >= need = chunk_size + 2: the end of the loop above"
        )]
        let (data, rest) = (&buf[..chunk_size], &buf[need..]);
        body.extend_bounded(data);
        buf = rest.to_vec();
    }

    Ok(body.into_vec())
}

// -- Helpers --

/// The line with the size of a chunk ([`read_chunk_size`]).
struct ChunkSizeLine {
    /// The bytes of the line in `buf`, with its CRLF.
    consumed: usize,
    /// The size it gives; 0 is the last chunk.
    size: usize,
}

/// Parses the line with the size of a chunk (RFC 7230 §4.1) and reads more if it is not complete
/// yet; `read_body_chunked` and `stream_body_chunks` use it. It is an error if:
/// - the line has no digit: for a bare `\r\n` httparse gives size 0 with 2 bytes, while the last
///   chunk `0\r\n` has at least 3;
/// - the line does not end within `MAX_CHUNK_SIZE_LINE`;
/// - the connection ends before the line does.
///
/// `size as usize` loses nothing: only 64-bit targets are built (`lib.rs`).
fn read_chunk_size(stream: &mut impl Read, buf: &mut Vec<u8>) -> Result<ChunkSizeLine, HttpError> {
    loop {
        match httparse::parse_chunk_size(buf) {
            Ok(httparse::Status::Complete((consumed, size))) => {
                if size == 0 && consumed == 2 {
                    return Err(HttpError::ParseError(
                        "empty chunk size (RFC 7230 section 4.1: 1*HEXDIG required)".into(),
                    ));
                }
                return Ok(ChunkSizeLine {
                    consumed,
                    size: size as usize,
                });
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() > MAX_CHUNK_SIZE_LINE {
                    return Err(HttpError::ParseError(
                        "chunk size line exceeds limit".into(),
                    ));
                }
                let mut tmp = [0u8; 4096];
                let n = stream.read(&mut tmp).map_err(map_read_error)?;
                if n == 0 {
                    return Err(HttpError::Read(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in chunked body (size line)",
                    )));
                }
                #[expect(
                    clippy::indexing_slicing,
                    reason = "n <= tmp.len(): the contract of Read::read"
                )]
                let fresh = &tmp[..n];
                buf.extend_from_slice(fresh);
            }
            Err(_) => {
                return Err(HttpError::ParseError("invalid chunk size".into()));
            }
        }
    }
}

/// The position of the first \r\n\r\n, which ends a head.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// The error of a call that reads, see [`map_io_error`]; one that fits no class there is `Read`.
fn map_read_error(e: io::Error) -> HttpError {
    map_io_error(e, HttpError::Read)
}

/// The error of a call that writes, see [`map_io_error`]; one that fits no class there is `Write`.
fn map_write_error(e: io::Error) -> HttpError {
    map_io_error(e, HttpError::Write)
}

/// Sorts an error of reading or writing into a class. The type decides, never a text:
/// - the answer was not there in time ([`AnswerLate`]) is `AnswerTimeout`;
/// - any other TimedOut and WouldBlock are `Timeout`;
/// - rustls wraps every error of the handshake in `io::Error(InvalidData, rustls::Error)`: no pin
///   fits is `CertPinMismatch`, any other error of the certificate is `CertInvalid`, the rest is
///   `Tls`;
/// - everything else is `direction`.
///
/// Both directions have every class: rustls runs the handshake in the first write, but whatever it
/// reports in a read is sorted in the same way.
fn map_io_error(e: io::Error, direction: fn(io::Error) -> HttpError) -> HttpError {
    if e.get_ref().is_some_and(|inner| inner.is::<AnswerLate>()) {
        return HttpError::AnswerTimeout;
    }
    if is_timeout_kind(&e) {
        return HttpError::Timeout;
    }
    match rustls_error_in(&e) {
        Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) => {
            match other.0.downcast_ref::<CertPinMismatch>() {
                Some(m) => HttpError::CertPinMismatch(m.clone()),
                None => HttpError::CertInvalid(rustls::CertificateError::Other(other.clone())),
            }
        }
        Some(rustls::Error::InvalidCertificate(ce)) => HttpError::CertInvalid(ce.clone()),
        Some(tls) => HttpError::Tls(tls.clone()),
        None => direction(e),
    }
}

/// Whether the error is a timeout: in reading, in writing, and in connecting
/// (`egress.rs::map_http_error`).
pub(crate) fn is_timeout_kind(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock
}

/// The error of rustls inside an `io::Error`; `None` if it is another one, as from the socket.
fn rustls_error_in(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref()?.downcast_ref::<rustls::Error>()
}

// -- Tests --

#[cfg(test)]
#[path = "http_client_tests.rs"]
pub(crate) mod tests;
