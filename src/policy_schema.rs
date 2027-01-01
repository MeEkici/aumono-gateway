//! The policy file as a type: its form ([`Policy`]) and the checked version by which the gateway
//! decides ([`CheckedPolicy`]), with the rules for destinations, host names and public IP
//! addresses. A § without a document is one of `POLICY_SPEC`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::num::{NonZeroU16, NonZeroU64};
use std::sync::Arc;

use crate::object_form::Object;
use crate::rate_limiter::RateCounters;

// -- The whole policy --

/// The whole policy (`POLICY_SPEC` §4.1). Each struct in it is read only from a JSON object, never
/// from an array (`object_form.rs`); for the root `Policy::parse_validated` sees to that.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_version: String,
    #[serde(deserialize_with = "crate::object_form::object")]
    pub metadata: Metadata,
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub subjects: Vec<Subject>,
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub roles: Vec<Role>,
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub capabilities: Vec<Capability>,
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub bindings: Vec<Binding>,
    #[serde(deserialize_with = "crate::object_form::object")]
    pub network: Network,
    #[serde(deserialize_with = "crate::object_form::object")]
    pub audit: Audit,
}

// -- Metadata (§4.1) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub created_at: String,
}

// -- Subject (§4.2) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub id: String,
    pub is_enabled: bool,
}

// -- Role (§4.3) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub id: String,
    pub capability_refs: Vec<String>,
}

// -- Capability (§4.4) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub action: String,
    /// The form of the scope depends on the action (§4.5); `Policy::checked_kind` checks it.
    pub scope: Value,
    #[serde(deserialize_with = "crate::object_form::object")]
    pub limits: Limits,
    pub ttl_seconds: u64,
}

impl Capability {
    /// The models in the scope of a capability for `ai.request`, unchanged and in their order. No
    /// other action has this key (§4.5), so none has models.
    pub(crate) fn ai_models(&self) -> Option<Vec<String>> {
        Vec::deserialize(self.scope.get("models")?).ok()
    }
}

// -- Limits (§4.6) --

/// The limits of a capability (§4.6): the limit of calls for every action, and three execution
/// limits. `ai.request` and `net.tunnel` require these three, and for `net.egress.request` and
/// `gateway.bind` loading refuses them (`Policy::checked_kind`). A missing key is `None`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_calls_per_minute: u64,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_payload_bytes: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_runtime_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_output_bytes: Option<u64>,
}

/// A limit that is there is a number: loading refuses `null` like everything else that is none.
/// Only a missing key is `None`.
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

/// The execution limits of a capability for `ai.request` or `net.tunnel`, built from [`Limits`]
/// when the policy is loaded (`Policy::exec_limits`). Payload and output are never 0; a
/// `max_runtime_ms` of 0 means no limit.
#[cfg_attr(test, derive(Debug))]
pub struct ExecLimits {
    pub(crate) max_payload_bytes: u64,
    pub(crate) max_runtime_ms: u64,
    pub(crate) max_output_bytes: u64,
}

// -- Binding (§4.7) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub subject_id: String,
    pub role_ids: Vec<String>,
    pub binding_enabled: bool,
}

// -- Network (§4.9) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub offline_mode: bool,
    #[serde(default, deserialize_with = "crate::object_form::optional_object")]
    pub transport: Option<Transport>,
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub allowlist: Vec<AllowlistEntry>,
    /// If true, every allowlist entry MUST have cert_fingerprints, and no capability may have the
    /// action `net.tunnel` (`POLICY_SPEC` §4.9). A policy without the field has false.
    #[serde(default)]
    pub require_cert_fingerprints: bool,

    /// If true, a host that is an IP address and the ip_pins may also be private or reserved
    /// addresses (`POLICY_SPEC` §4.9, `INVARIANTS` I-24). Without the field it is false: public
    /// addresses only.
    #[serde(default)]
    pub allow_non_public_ips: bool,

    /// The check value of the door (`POLICY_SPEC` §4.9). This field alone opens no door: it is
    /// bound only with a `door_port` in the config and if the policy allows the bind. With a
    /// `door_port` but without the check value the start refuses the policy
    /// (`cli_boot.rs::check_door_opt_in`); after a reload without it the bound door lets nobody
    /// through (`POLICY_SPEC` §3.3). A policy without the field is also written back without it.
    #[serde(
        default,
        deserialize_with = "crate::object_form::optional_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub door: Option<DoorAccess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
}

/// The check value of the door: SHA-256 of the port and of the credential that a tool presents at
/// the door ([`door_check_value`]), as 64 hex characters (`is_sha256_hex`). It has no salt, so it
/// need not be kept secret only because nobody can try all credentials: the token has 258 bits of
/// randomness. The token itself stands nowhere in the policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorAccess {
    pub token_sha256: String,
}

/// The check value of the credential `basic` (what follows `Basic` and a space, as it arrives) at
/// the door on `port`: SHA-256 of `<port>:<basic>` in lower-case hex, with the port in decimal as
/// in the proxy setting.
///
/// The door (`door.rs::PresentedCredential::of`, with the port of its listener) and every proxy
/// setting (`cli_door_token.rs::DoorToken::check_value`, with its port) compute it HERE: a token is
/// valid only at the port for which its check value was made.
pub(crate) fn door_check_value(port: NonZeroU16, basic: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(port.to_string())
        .chain_update(b":")
        .chain_update(basic)
        .finalize();
    crate::release::hex_encode(&digest)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub ip_pins: Vec<String>,
    /// SHA-256 fingerprints of the leaf certificate (64 hex characters). If the list is empty, no
    /// certificate is pinned, and the check against the CAs of `webpki-roots` remains. Otherwise
    /// the hash of the leaf certificate must also be in the list.
    #[serde(default)]
    pub cert_fingerprints: Vec<String>,
}

/// The beginning of the id under which a provider has its own allowlist entry.
pub(crate) const PROVIDER_ALLOWLIST_ID_PREFIX: &str = "allow_";

/// The id of a provider's OWN allowlist entry: `allow_<name>` (`POLICY_SPEC` §4.9). Exactly this id
/// ties a provider to its destination, never the host: for its requests host, port, IP pins and
/// certificate pins come from this entry alone. An entry with another id does not count for it,
/// even if it names the same host.
pub(crate) fn provider_allowlist_id(provider: &str) -> String {
    format!("{PROVIDER_ALLOWLIST_ID_PREFIX}{provider}")
}

/// The beginning of the id of a target of the door.
const DOOR_ALLOWLIST_ID_PREFIX: &str = "tunnel_";

pub use destination::CheckedDestination;
pub(crate) use destination::CheckedHost;

/// A module of its own for the checked host and the checked destination, so their fields are
/// private in the rest of `policy_schema` too: only `CheckedHost::checked` builds the one, and only
/// `CheckedDestination::checked` the other.
mod destination {
    use super::{
        check_door_entry_id, hostname_rule, is_ascii_hostname, is_public_routable, is_sha256_hex,
        AllowlistEntry, PolicyError,
    };
    use rustls::pki_types::ServerName;
    use std::net::IpAddr;

    /// A host that obeys the rule for host names, with its TLS server name: only `checked` builds
    /// it, and it makes host and server name from the same text. An id with a host in it and every
    /// checked destination are made only from this type, so no order of calls can skip the check.
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct CheckedHost {
        host: String,
        server_name: ServerName<'static>,
    }

    impl CheckedHost {
        /// The host if it passes `is_ascii_hostname` and rustls accepts it as a server name;
        /// otherwise `None`. For rustls the last label must not be a number: only digits are
        /// allowed there in an IPv4 address in dotted decimal without leading zeros, and never `0x`
        /// or `0X` with any number of hex digits, also none. For such a host the server name is the
        /// same text.
        pub(crate) fn checked(host: &str) -> Option<Self> {
            if !is_ascii_hostname(host) {
                return None;
            }
            let server_name = ServerName::try_from(host.to_owned()).ok()?;
            Some(Self {
                host: host.to_owned(),
                server_name,
            })
        }

        /// The host as it came.
        pub(crate) fn host(&self) -> &str {
            &self.host
        }

        /// The TLS server name of the host.
        pub(super) fn server_name(&self) -> &ServerName<'static> {
            &self.server_name
        }
    }

    /// An allowlist entry that has passed the load (§4.9): id, checked host with its TLS server
    /// name, a port that is not 0, the IP pins as addresses, the certificate pins in the form of
    /// `is_sha256_hex`. In the program the egress reaches it only with TLS, with the host as the
    /// server name; a tunnel passes raw bytes through (`POLICY_SPEC` §11, on the limit of TLS).
    /// Only [`CheckedDestination::checked`] builds it, when the policy is loaded.
    #[cfg_attr(test, derive(Debug))]
    pub struct CheckedDestination {
        id: String,
        host: CheckedHost,
        port: u16,
        ip_pins: Vec<IpAddr>,
        cert_fingerprints: Vec<String>,
    }

    impl CheckedDestination {
        /// Checks `entry` in this order: port, host, id of a target of the door, class of a host
        /// that is an IP address, form and class of each IP pin, certificate pins. Returns the
        /// checked destination, or the first violation as the error.
        pub(super) fn checked(
            entry: &AllowlistEntry,
            allow_non_public_ips: bool,
        ) -> Result<Self, PolicyError> {
            if entry.port == 0 {
                return Err(PolicyError::InvalidValue {
                    field: format!("network.allowlist[id={}].port", entry.id),
                    reason: "must not be 0".into(),
                });
            }
            let Some(host) = CheckedHost::checked(&entry.host) else {
                return Err(PolicyError::InvalidValue {
                    field: format!("network.allowlist[id={}].host", entry.id),
                    reason: format!("must be a hostname: {}", hostname_rule()),
                });
            };
            check_door_entry_id(&entry.id, &host, entry.port)?;
            // The class of a host that is an IP address (layer 1, POLICY_SPEC §4.9, INVARIANTS
            // I-24).
            if let Ok(ip) = entry.host.parse::<IpAddr>() {
                if !allow_non_public_ips && !is_public_routable(ip) {
                    return Err(PolicyError::InvalidValue {
                        field: format!("network.allowlist[id={}].host", entry.id),
                        reason: format!(
                            "not publicly routable: {ip}. Set network.allow_non_public_ips=true to permit non-public IPs, or use a publicly routable host."
                        ),
                    });
                }
            }
            // The IP pins: form and class in one go.
            let ip_pins = entry
                .ip_pins
                .iter()
                .enumerate()
                .map(|(idx, pin)| {
                    // ⛔ The VALUE of the pin does not belong in the message: if it does not parse,
                    // it can be anything (I-26 class 3). `idx` says which one it is.
                    let ip = pin.parse::<IpAddr>().map_err(|_| {
                        PolicyError::InvalidValue {
                            field: format!("network.allowlist[id={}].ip_pins[{idx}]", entry.id),
                            reason: "invalid IP address".into(),
                        }
                    })?;
                    if !allow_non_public_ips && !is_public_routable(ip) {
                        return Err(PolicyError::InvalidValue {
                            field: format!("network.allowlist[id={}].ip_pins[{idx}]", entry.id),
                            reason: format!(
                                "not publicly routable: {ip}. Set network.allow_non_public_ips=true to permit non-public IPs, or use a publicly routable IP."
                            ),
                        });
                    }
                    Ok(ip)
                })
                .collect::<Result<Vec<_>, _>>()?;
            // Each certificate pin is a SHA-256 in hex by the ONE rule that the route for pins uses
            // too (`is_sha256_hex`). Fail-closed: a typing error is a PolicyError and not silently
            // ignored. ⛔ The value does not belong in the message, as with `ip_pins`.
            for (idx, fp) in entry.cert_fingerprints.iter().enumerate() {
                if !is_sha256_hex(fp) {
                    return Err(PolicyError::InvalidValue {
                        field: format!(
                            "network.allowlist[id={}].cert_fingerprints[{idx}]",
                            entry.id
                        ),
                        reason: "must be 64 hex characters (SHA-256)".into(),
                    });
                }
            }
            Ok(Self {
                id: entry.id.clone(),
                host,
                port: entry.port,
                ip_pins,
                cert_fingerprints: entry.cert_fingerprints.clone(),
            })
        }

        /// Fixture access: the checked destination of an entry, also with an address that is not
        /// public. Fixture trap: an entry that the load refuses aborts here.
        #[cfg(test)]
        pub(crate) fn for_test(entry: &AllowlistEntry) -> Self {
            Self::checked(entry, true).expect("fixture: the entry passes the load rule")
        }

        /// The id of the destination.
        pub fn id(&self) -> &str {
            &self.id
        }

        /// The host as it stands in the allowlist.
        pub fn host(&self) -> &str {
            self.host.host()
        }

        /// The TLS server name of the host.
        pub fn server_name(&self) -> &ServerName<'static> {
            self.host.server_name()
        }

        /// The port, never 0.
        pub fn port(&self) -> u16 {
            self.port
        }

        /// The IP pins in the order of the policy; if there are none, DNS gives the address.
        pub fn ip_pins(&self) -> &[IpAddr] {
            &self.ip_pins
        }

        /// The certificate pins (SHA-256 in hex); if there are none, nothing is pinned.
        pub fn cert_fingerprints(&self) -> &[String] {
            &self.cert_fingerprints
        }
    }
}

/// The id of a target of the door: `tunnel_<host>:<port>`, with the host in lower case. An
/// allowlist entry that begins with `tunnel_` has exactly the id of its own target
/// (`check_door_entry_id`), and the door computes the id of a requested target in this way.
pub(crate) fn door_allowlist_id(host: &CheckedHost, port: u16) -> String {
    format!(
        "{DOOR_ALLOWLIST_ID_PREFIX}{}:{port}",
        host.host().to_ascii_lowercase()
    )
}

/// A target of the door in the form `host:port` (RFC 9110 §9.3.6): the host by the rule for host
/// names (`CheckedHost::checked`: a valid TLS server name, so no IPv6 address, no `user@` and no
/// dot at the end), the port by [`decimal_port`]. The door and the commands for it take the same
/// form.
pub(crate) fn door_target(target: &str) -> Option<(CheckedHost, NonZeroU16)> {
    let (host, port) = target.rsplit_once(':')?;
    let port = decimal_port(port)?;
    Some((CheckedHost::checked(host)?, port))
}

/// A port number in decimal: only digits, no leading zero, 1 to 65535.
pub(crate) fn decimal_port(text: &str) -> Option<NonZeroU16> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

// -- Audit (§4.10) --

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    /// What happens at the normal cap of the audit (I-41): with "rotate" the daemon rotates the
    /// audit itself, with "stop" the record is refused and the daemon stops in an orderly way. A
    /// policy without the field has "rotate"; `validate` refuses any other value.
    #[serde(default = "default_cap_regime")]
    pub cap_regime: String,
}

/// `Audit::cap_regime` in a policy without the field (I-41).
fn default_cap_regime() -> String {
    "rotate".to_string()
}

// -- The checked policy (§5, steps 4 and 5) --

pub use checked::CheckedPolicy;

/// A module of its own for the checked policy, so its fields are private in the rest of
/// `policy_schema` too: only `Policy::parse_checked_with` builds it.
mod checked {
    use super::{
        CheckedBinding, CheckedDestination, CheckedKind, Loaded, Policy, PolicyError, RateCounters,
    };
    use crate::decision::{epoch_seconds, ttl_expired};
    use std::sync::Arc;
    use std::time::SystemTime;

    /// A policy that has passed the load. It has its checked allowlist entries, the destinations of
    /// its `net.tunnel` capabilities, when it was created (in seconds of the epoch) and the hash of
    /// the bytes it was loaded from (`policy.rs::HashedPolicyJson`). Its references are resolved:
    /// each binding has its roles, each role its capabilities by kind, each capability for the
    /// network its checked destinations, and each capability its counter of calls out of the table
    /// with which the policy was loaded.
    ///
    /// Only [`Policy::parse_checked_with`] builds it.
    #[cfg_attr(test, derive(Debug))]
    pub struct CheckedPolicy {
        policy: Policy,
        destinations: Vec<Arc<CheckedDestination>>,
        tunnel_destinations: Vec<Arc<CheckedDestination>>,
        bindings: Vec<CheckedBinding>,
        rate_counters: RateCounters,
        created_at: u64,
        hash: String,
    }

    impl CheckedPolicy {
        /// The policy as it stands in the file.
        pub fn policy(&self) -> &Policy {
            &self.policy
        }

        /// `metadata.created_at` in seconds of the epoch: the TTL of every capability begins here
        /// (`POLICY_SPEC` §4.4).
        pub(crate) fn created_at(&self) -> u64 {
            self.created_at
        }

        /// The hash of the bytes the policy was loaded from. The chain knows the policy by it: in
        /// its anchor and in every record made under it.
        pub(crate) fn hash(&self) -> &str {
            &self.hash
        }

        /// The table from which the counters of this policy come: a successor that is loaded with
        /// it goes on with the counter of every id.
        pub(crate) fn rate_counters(&self) -> &RateCounters {
            &self.rate_counters
        }

        /// The checked allowlist entries in the order of the policy.
        pub(crate) fn destinations(&self) -> impl Iterator<Item = &CheckedDestination> {
            self.destinations.iter().map(Arc::as_ref)
        }

        /// The checked destinations that a `net.tunnel` capability names, bound or not: capability
        /// by capability in the order of the policy, each in the order of its scope.
        pub fn tunnel_destinations(&self) -> impl Iterator<Item = &CheckedDestination> {
            self.tunnel_destinations.iter().map(Arc::as_ref)
        }

        /// The bindings in the order of the policy.
        pub fn bindings(&self) -> &[CheckedBinding] {
            &self.bindings
        }

        /// The largest `max_payload_bytes` among the capabilities for `ai.request` that `subject`
        /// may use at `now`: it is enabled, it has them through its enabled bindings, and they have
        /// not expired; `None` without one. It is no decision: that takes the capability of the
        /// request (`decision.rs`) with its own limit.
        pub(crate) fn largest_request(&self, subject: &str, now: SystemTime) -> Option<u64> {
            let mut subjects = self.policy.subjects.iter();
            if !subjects.any(|known| known.id == subject && known.is_enabled) {
                return None;
            }
            let now = epoch_seconds(now);
            self.bindings
                .iter()
                .filter(|binding| binding.enabled() && binding.subject_id() == subject)
                .flat_map(CheckedBinding::roles)
                .flat_map(|role| role.ai())
                .filter(|capability| !ttl_expired(capability.ttl_seconds, self.created_at, now))
                .map(|capability| capability.limits.max_payload_bytes)
                .max()
        }
    }

    impl Policy {
        /// Parses and checks the bytes of `hashed` like [`Policy::parse`]. The result has their
        /// hash and the resolved references ([`CheckedPolicy`]). The counters come from a clone of
        /// `inherited`: an id that is already in there keeps its counter.
        pub(crate) fn parse_checked_with(
            hashed: &crate::policy::HashedPolicyJson<'_>,
            inherited: &RateCounters,
        ) -> Result<CheckedPolicy, PolicyError> {
            let mut rate_counters = inherited.clone();
            let Loaded {
                policy,
                destinations,
                capabilities,
                bindings,
                created_at,
            } = Self::parse_validated(hashed.json(), &mut rate_counters)?;
            let tunnel_destinations = capabilities
                .iter()
                .filter_map(|capability| match capability {
                    CheckedKind::Tunnel(tunnel) => Some(tunnel),
                    _ => None,
                })
                .flat_map(|tunnel| tunnel.scope.destinations.iter().map(Arc::clone))
                .collect();
            Ok(CheckedPolicy {
                policy,
                destinations,
                tunnel_destinations,
                bindings,
                rate_counters,
                created_at,
                hash: hashed.hash().to_owned(),
            })
        }
    }
}

/// A capability with the type of its action: only `ai.request` and `net.tunnel` have execution
/// limits. `Policy::checked_kind` builds it, and the type stays in this module.
enum CheckedKind {
    Ai(Arc<CheckedCapability<AiScope, ExecLimits>>),
    Egress(Arc<CheckedCapability<NetScope<NetEgress>, ()>>),
    Tunnel(Arc<CheckedCapability<NetScope<NetTunnel>, ExecLimits>>),
    Bind(Arc<CheckedCapability<BindScope, ()>>),
}

/// What the load gives: the policy as it stands in the file, its checked allowlist entries, its
/// capabilities with their types and its bindings with their roles, each in the order of the
/// policy, and `metadata.created_at` in seconds of the epoch.
struct Loaded {
    policy: Policy,
    destinations: Vec<Arc<CheckedDestination>>,
    capabilities: Vec<CheckedKind>,
    bindings: Vec<CheckedBinding>,
    created_at: u64,
}

/// What `validate` has checked and hands on: the allowlist entries, and for each capability its
/// limit of calls, which is not 0; both in the order of the policy.
struct Validated {
    destinations: Vec<Arc<CheckedDestination>>,
    calls_per_minute: Vec<NonZeroU64>,
}

/// A binding with its roles, in the order in which it names them.
#[cfg_attr(test, derive(Debug))]
pub struct CheckedBinding {
    subject_id: String,
    enabled: bool,
    roles: Vec<Arc<CheckedRole>>,
}

impl CheckedBinding {
    /// The subject of the binding.
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// `binding_enabled` of the binding.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The roles of the binding, in the order in which it names them.
    pub fn roles(&self) -> &[Arc<CheckedRole>] {
        &self.roles
    }
}

pub use checked_role::CheckedRole;

/// A module of its own for the checked role, so its fields are private in the rest of
/// `policy_schema` too: only `of` builds it.
mod checked_role {
    use super::{
        AiScope, BindScope, CheckedCapability, CheckedKind, ExecLimits, NetEgress, NetScope,
        NetTunnel,
    };
    use std::sync::Arc;

    /// A role: its capabilities, apart by kind, each in the order in which the role names them.
    /// Each role exists once, however many bindings name it. Only `CheckedRole::of` builds it.
    #[cfg_attr(test, derive(Debug))]
    pub struct CheckedRole {
        ai: Vec<Arc<CheckedCapability<AiScope, ExecLimits>>>,
        egress: Vec<Arc<CheckedCapability<NetScope<NetEgress>, ()>>>,
        tunnel: Vec<Arc<CheckedCapability<NetScope<NetTunnel>, ExecLimits>>>,
        bind: Vec<Arc<CheckedCapability<BindScope, ()>>>,
    }

    impl CheckedRole {
        /// The role from the positions of its capabilities in `capabilities`, in the order in which
        /// it names them. Every position must be within `capabilities`.
        pub(super) fn of(positions: &[usize], capabilities: &[CheckedKind]) -> Self {
            let mut role = Self {
                ai: Vec::new(),
                egress: Vec::new(),
                tunnel: Vec::new(),
                bind: Vec::new(),
            };
            for &position in positions {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "every position is within capabilities: the contract of CheckedRole::of"
                )]
                let kind = &capabilities[position];
                match kind {
                    CheckedKind::Ai(capability) => role.ai.push(Arc::clone(capability)),
                    CheckedKind::Egress(capability) => role.egress.push(Arc::clone(capability)),
                    CheckedKind::Tunnel(capability) => role.tunnel.push(Arc::clone(capability)),
                    CheckedKind::Bind(capability) => role.bind.push(Arc::clone(capability)),
                }
            }
            role
        }

        /// The capabilities of the role for `ai.request`.
        pub fn ai(&self) -> &[Arc<CheckedCapability<AiScope, ExecLimits>>] {
            &self.ai
        }

        /// The capabilities of the role for `net.egress.request`.
        pub fn egress(&self) -> &[Arc<CheckedCapability<NetScope<NetEgress>, ()>>] {
            &self.egress
        }

        /// The capabilities of the role for `net.tunnel`.
        pub fn tunnel(&self) -> &[Arc<CheckedCapability<NetScope<NetTunnel>, ExecLimits>>] {
            &self.tunnel
        }

        /// The capabilities of the role for `gateway.bind`.
        pub fn bind(&self) -> &[Arc<CheckedCapability<BindScope, ()>>] {
            &self.bind
        }
    }
}

pub(crate) use checked_capability::CallLimit;
pub use checked_capability::CheckedCapability;

/// A module of its own for the checked capability, so its counter and its limit of calls are
/// private in the rest of `policy_schema` too: only `with_scope` builds it, and only
/// `CallLimit::of` builds the limit, in cells also `CallLimit::for_test`.
mod checked_capability {
    use super::Capability;
    use crate::rate_limiter::{RateCounters, RateLimiter};
    use std::num::{NonZeroU32, NonZeroU64};
    use std::sync::Arc;
    use std::time::Instant;

    /// The limit of calls of a capability, in the width of the counter and never 0. In the program
    /// only `CallLimit::of` builds it, from the limit that `validate` hands on.
    #[derive(Clone, Copy)]
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct CallLimit(NonZeroU32);

    impl CallLimit {
        /// The limit `max_calls_per_minute` if it fits the width of the counter, else `None`.
        pub(super) fn of(max_calls_per_minute: NonZeroU64) -> Option<Self> {
            NonZeroU32::try_from(max_calls_per_minute).ok().map(Self)
        }

        /// The number of calls per minute.
        pub(crate) fn per_minute(self) -> u32 {
            self.0.get()
        }

        /// Fixture access: a limit of `per_minute` calls per minute.
        #[cfg(test)]
        pub(crate) fn for_test(per_minute: u32) -> Self {
            Self(NonZeroU32::new(per_minute).expect("fixture: a call limit is at least 1"))
        }
    }

    /// A capability with its scope in the form of its action (§4.4, §4.5), its execution limits `L`
    /// (`ExecLimits` for `ai.request` and `net.tunnel`, `()` for the others), and its counter of
    /// calls with the limit in the width of that counter. Each capability exists once, however many
    /// roles name it.
    ///
    /// Counter and limit are private: only `CheckedCapability::with_scope` builds a capability,
    /// called by `Policy::checked_kind`.
    #[cfg_attr(test, derive(Debug))]
    pub struct CheckedCapability<S, L> {
        pub id: String,
        pub limits: L,
        pub ttl_seconds: u64,
        pub scope: S,
        /// `limits.max_calls_per_minute`, converted to the width of the counter by the load.
        calls_per_minute: CallLimit,
        rate: Arc<RateLimiter>,
    }

    impl<S, L> CheckedCapability<S, L> {
        /// Id and TTL of the capability with its checked scope, its execution limits, its limit of
        /// calls and the counter of its id from `rate_counters`. This is the ONE place where a
        /// capability gets its counter.
        pub(super) fn with_scope(
            capability: &Capability,
            scope: S,
            limits: L,
            calls_per_minute: CallLimit,
            rate_counters: &mut RateCounters,
        ) -> Self {
            Self {
                id: capability.id.clone(),
                limits,
                ttl_seconds: capability.ttl_seconds,
                scope,
                calls_per_minute,
                rate: rate_counters.counter_for(&capability.id),
            }
        }

        /// Counts a call at `now` on the monotonic clock against the limit of this capability, so
        /// against the policy that decides. The error is that limit, in calls per minute: it is
        /// reached, and the call does not count.
        pub fn try_count_call(&self, now: Instant) -> Result<(), u32> {
            let limit = self.calls_per_minute;
            if self.rate.try_increment(now, limit) {
                Ok(())
            } else {
                Err(limit.per_minute())
            }
        }

        /// Fixture access: the counter of the capability.
        #[cfg(test)]
        pub(super) fn rate_for_test(&self) -> &Arc<RateLimiter> {
            &self.rate
        }
    }
}

/// The entry among the models of a scope that stands for every model.
const ANY_MODEL: &str = "*";

/// The scope of `ai.request`: the providers and the models; [`ANY_MODEL`] among the models stands
/// for every model.
#[cfg_attr(test, derive(Debug))]
pub struct AiScope {
    providers: Vec<String>,
    models: Vec<String>,
}

impl AiScope {
    /// Whether the scope names the provider and the model (or `*`).
    pub fn matches(&self, provider: &str, model: &str) -> bool {
        self.names_provider(provider) && self.models.iter().any(|m| m == ANY_MODEL || m == model)
    }

    /// Whether the scope names the provider, with whatever models.
    pub(crate) fn names_provider(&self, provider: &str) -> bool {
        self.providers.iter().any(|p| p == provider)
    }
}

/// The scope of `net.egress.request` and `net.tunnel`: the checked destinations of the allowlist
/// entries that it names, in its order. Each destination exists once, however many scopes name it.
/// `A` is the action ([`NetEgress`] or [`NetTunnel`]): a capability of one action never fits where
/// one of the other is demanded, whatever limits the two have.
#[cfg_attr(test, derive(Debug))]
pub struct NetScope<A> {
    destinations: Vec<Arc<CheckedDestination>>,
    action: PhantomData<A>,
}

/// The action `net.egress.request` in the scope type of its capabilities.
#[cfg_attr(test, derive(Debug))]
pub enum NetEgress {}

/// The action `net.tunnel` in the scope type of its capabilities.
#[cfg_attr(test, derive(Debug))]
pub enum NetTunnel {}

impl<A> NetScope<A> {
    /// The checked destination if the scope names it.
    pub fn destination(&self, id: &str) -> Option<&CheckedDestination> {
        self.destinations
            .iter()
            .map(Arc::as_ref)
            .find(|destination| destination.id() == id)
    }
}

/// The scope of `gateway.bind`: the address.
#[cfg_attr(test, derive(Debug))]
pub struct BindScope {
    address: String,
}

impl BindScope {
    /// Whether the scope names this address.
    pub fn matches(&self, address: &str) -> bool {
        self.address == address
    }
}

// -- Validation (§3.2) --

impl Policy {
    /// Parses the JSON text and checks form and meaning, as [`Policy::parse_checked_with`] does,
    /// but without a hash; the result is the policy as it stands in the text.
    pub fn parse(json_input: &str) -> Result<Self, PolicyError> {
        Self::parse_validated(json_input, &mut RateCounters::new()).map(|loaded| loaded.policy)
    }

    /// As [`Policy::parse`], with the checked allowlist entries in the order of the policy, for a
    /// way that reads the file but does not activate the policy.
    pub(crate) fn parse_with_destinations(
        json_input: &str,
    ) -> Result<(Self, Vec<Arc<CheckedDestination>>), PolicyError> {
        Self::parse_validated(json_input, &mut RateCounters::new())
            .map(|loaded| (loaded.policy, loaded.destinations))
    }

    /// Fixture access: as [`Policy::parse_checked_with`], with a new table. Fixture trap: broken
    /// JSON cannot be hashed and aborts here instead of coming back as an `Err`.
    #[cfg(test)]
    pub(crate) fn parse_checked(json_input: &str) -> Result<CheckedPolicy, PolicyError> {
        let hashed = crate::policy::HashedPolicyJson::of(json_input)
            .expect("fixture: the policy JSON hashes");
        Self::parse_checked_with(&hashed, &RateCounters::new())
    }

    /// Checks in this order: the form of the JSON, the values (`validate`), the meaning
    /// (`validate_semantic`, which takes the counters from `rate_counters`), when it was created.
    /// ⛔ `metadata.created_at` comes AFTER the meaning: if the policy has another error too, the
    /// load reports the other one.
    fn parse_validated(
        json_input: &str,
        rate_counters: &mut RateCounters,
    ) -> Result<Loaded, PolicyError> {
        let policy = serde_json::from_str::<Object<Policy>>(json_input)
            .map_err(|e| PolicyError::ParseError(format!("{e}")))?
            .into_inner();
        let Validated {
            destinations,
            calls_per_minute,
        } = policy.validate()?;
        let (capabilities, bindings) =
            policy.validate_semantic(&destinations, &calls_per_minute, rate_counters)?;
        let created_at = crate::audit::parse_rfc3339_to_epoch(&policy.metadata.created_at)
            .ok_or_else(|| {
                PolicyError::InvalidValue {
                    field: "metadata.created_at".into(),
                    reason: "must be a UTC time YYYY-MM-DDTHH:MM:SSZ on a calendar date, not before 1970-01-01T00:00:00Z".into(),
                }
            })?;
        Ok(Loaded {
            policy,
            destinations,
            capabilities,
            bindings,
            created_at,
        })
    }

    /// The allowlist entries without `cert_fingerprints`, in the order of the policy (§4.9).
    pub(crate) fn unpinned_entries(&self) -> Vec<&AllowlistEntry> {
        self.network
            .allowlist
            .iter()
            .filter(|e| e.cert_fingerprints.is_empty())
            .collect()
    }

    /// Checks the values of the policy (`POLICY_SPEC` §3.2) and reports the first error. The result
    /// ([`Validated`]) has the checked allowlist entries and the limits of calls. What the parts
    /// say about each other is checked by `validate_semantic`.
    ///
    /// Nothing here limits the number of entries; the maximum size of the file does
    /// (`cli_util.rs::MAX_POLICY_JSON_BYTES`, I-33).
    ///
    /// ⛔ The order matters: the ids come BEFORE every check of this fn that puts one into its
    /// message (I-26 class 3, `POLICY_SPEC` §3.2). This does NOT cover `validate_semantic`: there
    /// references, `action` and scope keys go raw into the messages, and whoever prints one must
    /// sanitize it.
    fn validate(&self) -> Result<Validated, PolicyError> {
        // I-41, fail-closed: a typing error such as "stp" must not silently become "rotate".
        if self.audit.cap_regime != "rotate" && self.audit.cap_regime != "stop" {
            return Err(PolicyError::InvalidValue {
                field: "audit.cap_regime".into(),
                reason: format!(
                    "must be \"rotate\" or \"stop\", got {:?}",
                    self.audit.cap_regime
                ),
            });
        }
        self.check_ids()?;
        let calls_per_minute = self.calls_per_minute()?;
        if self.policy_version != "1" {
            return Err(PolicyError::InvalidValue {
                field: "policy_version".into(),
                reason: "must be \"1\"".into(),
            });
        }
        // §4.9: the check of each entry builds its checked destination.
        let destinations = self
            .network
            .allowlist
            .iter()
            .map(|entry| {
                CheckedDestination::checked(entry, self.network.allow_non_public_ips).map(Arc::new)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if self.network.require_cert_fingerprints {
            self.check_every_target_is_pinned()?;
        }
        check_door_access(self.network.door.as_ref())?;
        if let Some(transport) = &self.network.transport {
            check_timeouts(transport)?;
        }
        Ok(Validated {
            destinations,
            calls_per_minute,
        })
    }

    /// Every id has the right form ([`validate_policy_id`]).
    fn check_ids(&self) -> Result<(), PolicyError> {
        for (i, subject) in self.subjects.iter().enumerate() {
            validate_policy_id("subjects", i, &subject.id)?;
        }
        for (i, role) in self.roles.iter().enumerate() {
            validate_policy_id("roles", i, &role.id)?;
        }
        for (i, cap) in self.capabilities.iter().enumerate() {
            validate_policy_id("capabilities", i, &cap.id)?;
        }
        for (i, entry) in self.network.allowlist.iter().enumerate() {
            validate_policy_id("network.allowlist", i, &entry.id)?;
        }
        Ok(())
    }

    /// The limit of calls of each capability (§4.6), in the order of the policy. 0 is refused, and
    /// `NonZeroU64` carries that on to the counter. The upper limit and the execution limits are
    /// checked when the capability is built (`checked_kind`).
    fn calls_per_minute(&self) -> Result<Vec<NonZeroU64>, PolicyError> {
        self.capabilities
            .iter()
            .map(|cap| {
                NonZeroU64::new(cap.limits.max_calls_per_minute).ok_or_else(|| {
                    PolicyError::InvalidValue {
                        field: format!("capabilities[id={}].limits.max_calls_per_minute", cap.id),
                        reason: "must be > 0".into(),
                    }
                })
            })
            .collect()
    }

    /// What `require_cert_fingerprints` demands (§4.9): no capability for `net.tunnel`, since a
    /// tunnel checks no certificate (§11), and a fingerprint in every entry. A capability for
    /// `net.tunnel` is reported first.
    fn check_every_target_is_pinned(&self) -> Result<(), PolicyError> {
        if let Some(tunnel) = self
            .capabilities
            .iter()
            .find(|cap| cap.action == "net.tunnel")
        {
            return Err(PolicyError::InvalidValue {
                field: format!("capabilities[id={}].action", tunnel.id),
                reason: "require_cert_fingerprints is true but a tunnel checks no certificate: \
                 the tool encrypts end to end"
                    .into(),
            });
        }
        match self
            .network
            .allowlist
            .iter()
            .find(|entry| entry.cert_fingerprints.is_empty())
        {
            Some(entry) => Err(PolicyError::InvalidValue {
                field: format!("network.allowlist[id={}].cert_fingerprints", entry.id),
                reason: "require_cert_fingerprints is true but entry has no fingerprints".into(),
            }),
            None => Ok(()),
        }
    }

    /// Checks what the parts of the policy say about each other, and reports the first error. The
    /// numbers of the steps are fixed ids that the documents use:
    /// - 2: the ids are unique;
    /// - 3: every reference names something that is there;
    /// - 4: `offline_mode` goes with the actions;
    /// - 4b: limits and scope of each capability have the form of its action. An unknown key is
    ///   refused (§4.5), since a typing error would silently have no effect.
    ///
    /// Checking a reference also resolves it. The result is all capabilities with their types and
    /// their counters from `rate_counters`, and the bindings with their roles. `allowlist` and
    /// `calls_per_minute` come from `validate`, in the order of the policy.
    fn validate_semantic(
        &self,
        allowlist: &[Arc<CheckedDestination>],
        calls_per_minute: &[NonZeroU64],
        rate_counters: &mut RateCounters,
    ) -> Result<(Vec<CheckedKind>, Vec<CheckedBinding>), PolicyError> {
        self.check_unique_ids()?;
        let binding_roles = self.binding_role_positions()?;
        let role_capabilities = self.role_capability_positions()?;
        let destinations = self.destination_entries(allowlist)?;
        if self.network.offline_mode {
            self.check_no_network_action()?;
        }
        let capabilities = self
            .capabilities
            .iter()
            .zip(destinations)
            .zip(calls_per_minute)
            .map(|((cap, entries), &calls)| Self::checked_kind(cap, entries, calls, rate_counters))
            .collect::<Result<Vec<_>, _>>()?;
        let bindings = self.checked_bindings(binding_roles, &role_capabilities, &capabilities);
        Ok((capabilities, bindings))
    }

    /// No id is empty, each is unique in its array, and each pair of subject and role stands in the
    /// bindings only once (step 2).
    fn check_unique_ids(&self) -> Result<(), PolicyError> {
        Self::check_unique("subject", self.subjects.iter().map(|s| s.id.as_str()))?;
        Self::check_unique("role", self.roles.iter().map(|r| r.id.as_str()))?;
        Self::check_unique(
            "capability",
            self.capabilities.iter().map(|c| c.id.as_str()),
        )?;
        Self::check_unique(
            "allowlist",
            self.network.allowlist.iter().map(|a| a.id.as_str()),
        )?;
        let mut binding_pairs: HashSet<(&str, &str)> = HashSet::new();
        for binding in &self.bindings {
            for role_id in &binding.role_ids {
                if !binding_pairs.insert((binding.subject_id.as_str(), role_id.as_str())) {
                    return Err(PolicyError::SemanticError(format!(
                        "duplicate binding: subject={}, role={}",
                        binding.subject_id, role_id
                    )));
                }
            }
        }
        Ok(())
    }

    /// No capability has an action that needs the network (step 4), which contradicts
    /// `offline_mode`.
    fn check_no_network_action(&self) -> Result<(), PolicyError> {
        match self.capabilities.iter().find(|cap| {
            matches!(
                cap.action.as_str(),
                "ai.request" | "net.egress.request" | "net.tunnel"
            )
        }) {
            Some(cap) => Err(PolicyError::SemanticError(format!(
                "offline_mode=true but capability {} has action {}: contradictory",
                cap.id, cap.action
            ))),
            None => Ok(()),
        }
    }

    /// The bindings in the order of the policy with their roles, and each role with its
    /// capabilities. Every position comes from counting through `self.roles` or
    /// `self.capabilities`, and the roles here and `capabilities` have exactly one entry for each
    /// of theirs, in the same order.
    #[expect(
        clippy::indexing_slicing,
        reason = "every position comes from counting through self.roles, and roles has the same order"
    )]
    fn checked_bindings(
        &self,
        binding_roles: Vec<Vec<usize>>,
        role_capabilities: &[Vec<usize>],
        capabilities: &[CheckedKind],
    ) -> Vec<CheckedBinding> {
        let roles: Vec<Arc<CheckedRole>> = role_capabilities
            .iter()
            .map(|positions| Arc::new(CheckedRole::of(positions, capabilities)))
            .collect();
        self.bindings
            .iter()
            .zip(binding_roles)
            .map(|(binding, positions)| CheckedBinding {
                subject_id: binding.subject_id.clone(),
                enabled: binding.binding_enabled,
                roles: positions
                    .into_iter()
                    .map(|position| Arc::clone(&roles[position]))
                    .collect(),
            })
            .collect()
    }

    /// The references of the bindings (step 3), in the order of the policy: for each binding first
    /// the subject, then the roles. The result is the positions of the roles.
    fn binding_role_positions(&self) -> Result<Vec<Vec<usize>>, PolicyError> {
        let subject_ids: HashSet<&str> = self.subjects.iter().map(|s| s.id.as_str()).collect();
        let role_positions: HashMap<&str, usize> = self
            .roles
            .iter()
            .enumerate()
            .map(|(position, role)| (role.id.as_str(), position))
            .collect();
        self.bindings
            .iter()
            .map(|binding| {
                if !subject_ids.contains(binding.subject_id.as_str()) {
                    return Err(PolicyError::SemanticError(format!(
                        "binding references nonexistent subject: {}",
                        binding.subject_id
                    )));
                }
                binding
                    .role_ids
                    .iter()
                    .map(|role_id| {
                        role_positions
                            .get(role_id.as_str())
                            .copied()
                            .ok_or_else(|| {
                                PolicyError::SemanticError(format!(
                                    "binding references nonexistent role: {role_id}"
                                ))
                            })
                    })
                    .collect()
            })
            .collect()
    }

    /// The references of the roles (step 3), in the order of the policy. The result is the
    /// positions of the capabilities.
    fn role_capability_positions(&self) -> Result<Vec<Vec<usize>>, PolicyError> {
        let capability_positions: HashMap<&str, usize> = self
            .capabilities
            .iter()
            .enumerate()
            .map(|(position, cap)| (cap.id.as_str(), position))
            .collect();
        self.roles
            .iter()
            .map(|role| {
                role.capability_refs
                    .iter()
                    .map(|cap_ref| {
                        capability_positions
                            .get(cap_ref.as_str())
                            .copied()
                            .ok_or_else(|| {
                                PolicyError::SemanticError(format!(
                                    "role {} references nonexistent capability: {cap_ref}",
                                    role.id
                                ))
                            })
                    })
                    .collect()
            })
            .collect()
    }

    /// The destinations of the capabilities for the network (step 3), in the order of the policy:
    /// the checked destinations from `allowlist` that the scope names as strings in a list
    /// `destinations`. Any other form is reported only by step 4b. Both actions for the network
    /// refer to them in the same way, and each destination exists once for its id.
    fn destination_entries(
        &self,
        allowlist: &[Arc<CheckedDestination>],
    ) -> Result<Vec<Vec<Arc<CheckedDestination>>>, PolicyError> {
        let entries: HashMap<&str, Arc<CheckedDestination>> = allowlist
            .iter()
            .map(|destination| (destination.id(), Arc::clone(destination)))
            .collect();
        self.capabilities
            .iter()
            .map(|cap| {
                if cap.action != "net.egress.request" && cap.action != "net.tunnel" {
                    return Ok(Vec::new());
                }
                let Some(destinations) = cap.scope.get("destinations").and_then(|v| v.as_array())
                else {
                    return Ok(Vec::new());
                };
                destinations
                    .iter()
                    .filter_map(|dest| dest.as_str())
                    .map(|dest_id| {
                        entries.get(dest_id).cloned().ok_or_else(|| {
                            PolicyError::SemanticError(format!(
                                "capability {} scope references nonexistent allowlist: {dest_id}",
                                cap.id
                            ))
                        })
                    })
                    .collect()
            })
            .collect()
    }

    /// No id is empty, and none comes twice.
    fn check_unique<'a>(kind: &str, ids: impl Iterator<Item = &'a str>) -> Result<(), PolicyError> {
        let mut seen = HashSet::new();
        for id in ids {
            if id.is_empty() {
                return Err(PolicyError::SemanticError(format!("empty {kind} id")));
            }
            if !seen.insert(id) {
                return Err(PolicyError::SemanticError(format!(
                    "duplicate {kind} id: {id}"
                )));
            }
        }
        Ok(())
    }

    /// The checked capability with the type of its action. In this order:
    /// - its limit of calls in the width of the counter (§4.6);
    /// - its execution limits: all three for `ai.request` and `net.tunnel`, none for the others
    ///   (§4.6);
    /// - its scope in the form of the action (§4.5): unknown keys, missing keys and wrong types do
    ///   not load;
    /// - only then the counter of its id from `rate_counters`.
    ///
    /// `destinations` are its checked destinations from `destination_entries`: a scope for the
    /// network that has the right form names exactly these, in this order. `max_calls` is its limit
    /// of calls from `validate`, never 0.
    fn checked_kind(
        cap: &Capability,
        destinations: Vec<Arc<CheckedDestination>>,
        max_calls: NonZeroU64,
        rate_counters: &mut RateCounters,
    ) -> Result<CheckedKind, PolicyError> {
        let (action, scope, cap_id) = (cap.action.as_str(), &cap.scope, cap.id.as_str());
        // §4.6: the counter counts in u32 (`rate_limiter.rs::RateLimiter`) and would never reach a
        // higher limit. Such a limit would SILENTLY have no effect, so it does not load.
        let calls_per_minute =
            CallLimit::of(max_calls).ok_or_else(|| PolicyError::InvalidValue {
                field: format!("capabilities[id={cap_id}].limits.max_calls_per_minute"),
                reason: "must be <= 4294967295 (rate limiter mechanism bound)".into(),
            })?;
        let obj = scope.as_object().ok_or_else(|| {
            PolicyError::SemanticError(format!(
                "capability {cap_id}: scope must be an object, got {scope}"
            ))
        })?;

        match action {
            "ai.request" => {
                let limits = Self::exec_limits(cap)?;
                let scope = Self::ai_scope(scope, obj, cap_id)?;
                Ok(CheckedKind::Ai(Arc::new(CheckedCapability::with_scope(
                    cap,
                    scope,
                    limits,
                    calls_per_minute,
                    rate_counters,
                ))))
            }
            // The scopes of net.egress.request and net.tunnel have the same form: ONE fn for both.
            "net.egress.request" => {
                Self::no_exec_limits(cap)?;
                Self::validate_destinations_scope(action, scope, obj, cap_id)?;
                let scope = NetScope {
                    destinations,
                    action: PhantomData,
                };
                Ok(CheckedKind::Egress(Arc::new(
                    CheckedCapability::with_scope(cap, scope, (), calls_per_minute, rate_counters),
                )))
            }
            "net.tunnel" => {
                let limits = Self::exec_limits(cap)?;
                Self::validate_destinations_scope(action, scope, obj, cap_id)?;
                let scope = NetScope {
                    destinations,
                    action: PhantomData,
                };
                Ok(CheckedKind::Tunnel(Arc::new(
                    CheckedCapability::with_scope(
                        cap,
                        scope,
                        limits,
                        calls_per_minute,
                        rate_counters,
                    ),
                )))
            }
            "gateway.bind" => {
                Self::no_exec_limits(cap)?;
                let allowed = ["address"];
                for key in obj.keys() {
                    if !allowed.contains(&key.as_str()) {
                        return Err(PolicyError::SemanticError(format!(
                            "capability {cap_id}: unknown scope key '{key}' \
                             for gateway.bind (allowed: {allowed:?})"
                        )));
                    }
                }
                let addr = scope.get("address").ok_or_else(|| {
                    PolicyError::SemanticError(format!(
                        "capability {cap_id}: gateway.bind scope must have 'address'"
                    ))
                })?;
                let Some(address) = addr.as_str() else {
                    return Err(PolicyError::SemanticError(format!(
                        "capability {cap_id}: scope.address must be a string, got {addr}"
                    )));
                };
                let scope = BindScope {
                    address: address.to_owned(),
                };
                Ok(CheckedKind::Bind(Arc::new(CheckedCapability::with_scope(
                    cap,
                    scope,
                    (),
                    calls_per_minute,
                    rate_counters,
                ))))
            }
            // An unknown action does not load. No kind of request in `decision.rs` has it, so a
            // typing error would show only later, as a denied request without a hint.
            _ => Err(PolicyError::SemanticError(format!(
                "capability {cap_id}: unknown action '{action}' \
                 (known: ai.request, net.egress.request, net.tunnel, gateway.bind)"
            ))),
        }
    }

    /// The execution limits of a capability for `ai.request` or `net.tunnel` (§4.6). Checked in
    /// this order, and the first violation is the error: the payload is there and not 0, the
    /// runtime is there, the output is there and not 0.
    ///
    /// The payload has no upper limit: the socket reads as much as the policy allows the account
    /// (`proxy.rs::admit_action_body`), as long as there is memory for it
    /// (`proxy_accept.rs::BodyRoom`).
    /// ⛔ A `max_runtime_ms` of 0 is valid and means no limit (§4.6,
    /// `rate_limiter.rs::runtime_exceeds_limit`).
    fn exec_limits(cap: &Capability) -> Result<ExecLimits, PolicyError> {
        let field = |name: &str| format!("capabilities[id={}].limits.{name}", cap.id);
        let required = |value: Option<u64>, name: &str| {
            value.ok_or_else(|| PolicyError::InvalidValue {
                field: field(name),
                reason: format!("required for {}", cap.action),
            })
        };
        let max_payload_bytes = required(cap.limits.max_payload_bytes, "max_payload_bytes")?;
        if max_payload_bytes == 0 {
            return Err(PolicyError::InvalidValue {
                field: field("max_payload_bytes"),
                reason: "must be > 0".into(),
            });
        }
        let max_runtime_ms = required(cap.limits.max_runtime_ms, "max_runtime_ms")?;
        let max_output_bytes = required(cap.limits.max_output_bytes, "max_output_bytes")?;
        if max_output_bytes == 0 {
            return Err(PolicyError::InvalidValue {
                field: field("max_output_bytes"),
                reason: "must be > 0".into(),
            });
        }
        Ok(ExecLimits {
            max_payload_bytes,
            max_runtime_ms,
            max_output_bytes,
        })
    }

    /// `net.egress.request` and `gateway.bind` have no execution limits (§4.6): nothing would use
    /// them there, so the load refuses each. The first one that is there is the error.
    fn no_exec_limits(cap: &Capability) -> Result<(), PolicyError> {
        for (name, value) in [
            ("max_payload_bytes", cap.limits.max_payload_bytes),
            ("max_runtime_ms", cap.limits.max_runtime_ms),
            ("max_output_bytes", cap.limits.max_output_bytes),
        ] {
            if value.is_some() {
                return Err(PolicyError::InvalidValue {
                    field: format!("capabilities[id={}].limits.{name}", cap.id),
                    reason: format!("not allowed for {}", cap.action),
                });
            }
        }
        Ok(())
    }

    /// The scope of `ai.request` (§4.5): no foreign keys, and providers and models each as a list
    /// of strings that is not empty.
    fn ai_scope(
        scope: &Value,
        obj: &serde_json::Map<String, Value>,
        cap_id: &str,
    ) -> Result<AiScope, PolicyError> {
        let allowed = ["providers", "models"];
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(PolicyError::SemanticError(format!(
                    "capability {cap_id}: unknown scope key '{key}' \
                     for ai.request (allowed: {allowed:?})"
                )));
            }
        }
        let providers = Self::ai_scope_list(scope, cap_id, "providers")?;
        let models = Self::ai_scope_list(scope, cap_id, "models")?;
        // `AiScope::matches` compares exactly: a pattern would fit no model and silently have no
        // effect, so it does not load.
        if let Some(i) = models
            .iter()
            .position(|m| m != ANY_MODEL && m.contains('*'))
        {
            return Err(PolicyError::InvalidValue {
                field: format!("capabilities[id={cap_id}].scope.models[{i}]"),
                reason: "'*' stands alone for every model, a name must not contain it: \
                 names are compared exactly"
                    .into(),
            });
        }
        Ok(AiScope { providers, models })
    }

    /// The list under `key` in the scope of `ai.request`: it is there, it is not empty, and each
    /// entry is a string in the form of an id, so 1 to `MAX_POLICY_ID_LEN` bytes of printable ASCII
    /// ([`id_flaw`]). Any other name would fit no request, or would be shown in a filtered form.
    /// The message says where the name stands, never the value.
    fn ai_scope_list(scope: &Value, cap_id: &str, key: &str) -> Result<Vec<String>, PolicyError> {
        let values = scope.get(key).and_then(|v| v.as_array()).ok_or_else(|| {
            PolicyError::SemanticError(format!(
                "capability {cap_id}: ai.request scope must have '{key}' array"
            ))
        })?;
        if values.is_empty() {
            return Err(PolicyError::SemanticError(format!(
                "capability {cap_id}: ai.request scope.{key} must not be empty"
            )));
        }
        values
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let name = value.as_str().ok_or_else(|| {
                    PolicyError::SemanticError(format!(
                        "capability {cap_id}: scope.{key}[{i}] must be a string, got {value}"
                    ))
                })?;
                let flaw = if name.is_empty() {
                    Some("must not be empty".to_owned())
                } else {
                    id_flaw(name)
                };
                match flaw {
                    None => Ok(name.to_owned()),
                    Some(reason) => Err(PolicyError::InvalidValue {
                        field: format!("capabilities[id={cap_id}].scope.{key}[{i}]"),
                        reason,
                    }),
                }
            })
            .collect()
    }

    /// Checks the scope of `net.egress.request` and of `net.tunnel`: exactly the key
    /// `destinations`, with an array that is not empty, and each entry is a string.
    fn validate_destinations_scope(
        action: &str,
        scope: &Value,
        obj: &serde_json::Map<String, Value>,
        cap_id: &str,
    ) -> Result<(), PolicyError> {
        let allowed = ["destinations"];
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(PolicyError::SemanticError(format!(
                    "capability {cap_id}: unknown scope key '{key}' \
                     for {action} (allowed: {allowed:?})"
                )));
            }
        }
        let dests = scope
            .get("destinations")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                PolicyError::SemanticError(format!(
                    "capability {cap_id}: {action} scope must have 'destinations' array"
                ))
            })?;
        if dests.is_empty() {
            return Err(PolicyError::SemanticError(format!(
                "capability {cap_id}: {action} scope.destinations must not be empty"
            )));
        }
        for (i, d) in dests.iter().enumerate() {
            if d.as_str().is_none() {
                return Err(PolicyError::SemanticError(format!(
                    "capability {cap_id}: scope.destinations[{i}] must be a string, got {d}"
                )));
            }
        }
        Ok(())
    }
}

// -- Ids --

/// The longest id in a policy, in bytes; the model in a request has the same limit
/// (`proxy_schema.rs::MAX_MODEL_FIELD_BYTES`).
/// ⛔ Do NOT go below 75: the program itself makes ids of `cap_egress_` and the name of a provider
/// with up to 64 characters (`config.rs::validate_provider_name`).
pub(crate) const MAX_POLICY_ID_LEN: usize = 128;

/// Why `text` cannot be an id, or `None`: it has more than `MAX_POLICY_ID_LEN` bytes, or a byte
/// that is no printable ASCII (0x20-0x7E). This is the ONE rule for the four `id` fields
/// ([`validate_policy_id`]) and for the names in the scope of `ai.request`
/// (`Policy::ai_scope_list`).
///
/// ⛔ The reason does not name the VALUE, or this check would itself put it where it must not go.
/// ⛔ An empty text passes here; each caller refuses it itself.
fn id_flaw(text: &str) -> Option<String> {
    // The limit is in bytes, like the limits of the sanitizing (`sanitize.rs::apply_byte_filter`),
    // and `str::len()` is O(1).
    if text.len() > MAX_POLICY_ID_LEN {
        return Some(format!("too long: {} > {MAX_POLICY_ID_LEN}", text.len()));
    }
    let printable = text.bytes().all(|b| (0x20..=0x7E).contains(&b));
    (!printable).then(|| "must be printable ASCII (0x20-0x7E)".to_owned())
}

/// Checks an id of the policy for printable ASCII and its length ([`id_flaw`], `POLICY_SPEC` §3.2,
/// I-26 class 3).
///
/// ⛔ This covers ONLY the four `id` fields. References, `action` and scope keys go raw into the
/// messages of `Policy::validate_semantic`, so whoever prints a [`PolicyError`] must sanitize it.
///
/// The message does not name the value; `idx` says which entry it is. It is a parameter and no
/// finished text, since a text made before the call would allocate for every entry.
///
/// An empty id passes here: `Policy::check_unique` refuses it.
fn validate_policy_id(array: &str, idx: usize, id: &str) -> Result<(), PolicyError> {
    match id_flaw(id) {
        None => Ok(()),
        Some(reason) => Err(PolicyError::InvalidValue {
            field: format!("{array}[{idx}].id"),
            reason,
        }),
    }
}

// -- Host names --

/// The longest host name, in characters (`is_ascii_hostname`).
pub(crate) const MAX_HOSTNAME_LEN: usize = 253;

/// The longest label, in characters (`is_ascii_hostname`).
const MAX_HOSTNAME_LABEL_LEN: usize = 63;

/// The rule of `CheckedHost::checked` in words (`is_ascii_hostname` and the TLS server name), for
/// the messages about the allowlist, in the commands for the door and in
/// `config.rs::validate_hostname`. The two limits come from the same constants as the check; if the
/// rest of the rule changes, this text must change too.
pub(crate) fn hostname_rule() -> String {
    format!(
        "labels of a-z, A-Z, 0-9 and '-' (1-{MAX_HOSTNAME_LABEL_LEN} characters, \
         no '-' at either end), joined by '.', at most {MAX_HOSTNAME_LEN} characters, \
         the last label not a number: not only digits unless the host is an IPv4 \
         address in dotted decimal without leading zeros, and not '0x' or '0X' alone \
         or followed by hex digits; use Punycode for IDN"
    )
}

/// The part of the rule for host names about characters and labels (`CheckedHost::checked` checks
/// the whole rule, with the TLS server name): labels of a-z, A-Z, 0-9 and '-' (1 to
/// `MAX_HOSTNAME_LABEL_LEN` characters, no '-' at either end), joined by '.', together at most
/// `MAX_HOSTNAME_LEN` characters. No label is empty: no "..", no dot at the end, and not "".
///
/// An IPv4 address in dotted decimal passes this part, and an IPv6 address does not (':'). Punycode
/// (xn--...) passes, and everything beyond ASCII is refused.
fn is_ascii_hostname(host: &str) -> bool {
    if host.len() > MAX_HOSTNAME_LEN {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_HOSTNAME_LABEL_LEN {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// The form of a SHA-256 in hex: exactly 64 hex characters, in upper or lower case. This is the ONE
/// rule for the policy (certificate pins, check value of the door), for the fingerprint that the
/// operator hands to the route for pins, and for the shown hash that a confirmation takes. So a
/// wrong value is a bad request at the routes already, and not an error when the changed policy is
/// loaded.
pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// An allowlist entry whose id begins with `tunnel_` has the id of its own target
/// (`door_allowlist_id`). The message names the id, which `validate_policy_id` has checked before,
/// and the expected one, made from the checked host.
fn check_door_entry_id(id: &str, host: &CheckedHost, port: u16) -> Result<(), PolicyError> {
    if !id.starts_with(DOOR_ALLOWLIST_ID_PREFIX) {
        return Ok(());
    }
    let expected = door_allowlist_id(host, port);
    if id == expected {
        return Ok(());
    }
    Err(PolicyError::InvalidValue {
        field: format!("network.allowlist[id={id}].id"),
        reason: format!("a tunnel_ id must name its own host and port: expected {expected}"),
    })
}

/// The check value of the door has the form of a certificate fingerprint (`is_sha256_hex`); the
/// message does not name the value.
fn check_door_access(door: Option<&DoorAccess>) -> Result<(), PolicyError> {
    let Some(access) = door else {
        return Ok(());
    };
    if is_sha256_hex(&access.token_sha256) {
        return Ok(());
    }
    Err(PolicyError::InvalidValue {
        field: "network.door.token_sha256".into(),
        reason: "must be 64 hex characters (SHA-256)".into(),
    })
}

/// Both timeouts of the transport are above 0 (`POLICY_SPEC` §4.9).
fn check_timeouts(transport: &Transport) -> Result<(), PolicyError> {
    for (name, timeout_ms) in [
        ("connect_timeout_ms", transport.connect_timeout_ms),
        ("read_timeout_ms", transport.read_timeout_ms),
    ] {
        if timeout_ms == 0 {
            return Err(PolicyError::InvalidValue {
                field: format!("network.transport.{name}"),
                reason: "must be > 0".into(),
            });
        }
    }
    Ok(())
}

/// Whether an IPv4 address is in a class that is not public: private, loopback, link-local,
/// documentation and multicast from the standard library, CGN (100.64.0.0/10), "this network"
/// (0.0.0.0/8 with 0.0.0.0) and the other reserved ranges below (240.0.0.0/4 with 255.255.255.255).
/// The same classes hold for an IPv4-mapped address.
fn ipv4_non_public_base(m: std::net::Ipv4Addr) -> bool {
    if m.is_private()
        || m.is_loopback()
        || m.is_link_local()
        || m.is_documentation()
        || m.is_multicast()
    {
        return true;
    }
    let o = m.octets();
    // RFC 6598: carrier-grade NAT (100.64.0.0/10).
    if o[0] == 100 && (o[1] & 0xc0) == 0x40 {
        return true;
    }
    // RFC 791: "this network" (0.0.0.0/8), with 0.0.0.0.
    if o[0] == 0 {
        return true;
    }
    // RFC 2544: benchmarks (198.18.0.0/15).
    if o[0] == 198 && (o[1] & 0xfe) == 0x12 {
        return true;
    }
    // RFC 6890: IETF protocol assignments (192.0.0.0/24).
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // RFC 7526: 6to4 relay anycast (192.88.99.0/24, deprecated).
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return true;
    }
    // RFC 1112: reserved for future use (240.0.0.0/4), with 255.255.255.255.
    if (o[0] & 0xf0) == 0xf0 {
        return true;
    }
    false
}

/// Whether an address is publicly routable (`POLICY_SPEC` §4.9, `INVARIANTS` I-24): an IPv4 address
/// that is in no class of `ipv4_non_public_base`, an IPv4-mapped address (`::ffff:0:0/96`) by the
/// IPv4 address that it reaches, and any other IPv6 address by `ipv6_is_public`.
pub(crate) fn is_public_routable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !ipv4_non_public_base(v4),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => !ipv4_non_public_base(v4),
            None => ipv6_is_public(v6),
        },
    }
}

/// Whether a host can lead to a public address, judged by its form: an IP address if it is publicly
/// routable ([`is_public_routable`]), a name if its last label is not `localhost` in upper or lower
/// case (RFC 6761 §6.3: `localhost` and every name below it lead to loopback). The host must have
/// passed `CheckedHost::checked`, so it is no IPv6 address and has no dot at the end. Where any
/// other name leads is checked only when a tunnel is opened and in the egress.
pub(crate) fn is_public_by_form(host: &str) -> bool {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => is_public_routable(ip),
        Err(_) => {
            let last = host.rsplit_once('.').map_or(host, |(_, label)| label);
            !last.eq_ignore_ascii_case("localhost")
        }
    }
}

/// The message about a target whose form is not public while the policy allows only public ones;
/// the commands for the door and `add` use the same.
pub(crate) fn not_public_message(host: &str, port: u16) -> String {
    format!(
        "target {host}:{port} is not public - the policy allows only public targets \
         (allow_non_public_ips)"
    )
}

/// Only `2000::/3` is public, without the blocks in it that are blocked here: the IETF protocol
/// assignments `2001::/23` as a whole, documentation `2001:db8::/32` and `3fff::/20`, and 6to4
/// `2002::/16`. Nothing outside of `2000::/3` is public, also not the IPv4-compatible
/// `::/96`.
fn ipv6_is_public(v6: std::net::Ipv6Addr) -> bool {
    let [first, second, ..] = v6.segments();
    match first {
        0x2001 => second >= 0x0200 && second != 0x0db8,
        0x2002 => false,
        0x3fff => second >= 0x1000,
        _ => (first & 0xe000) == 0x2000,
    }
}

// -- The error --

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The JSON is broken or does not have the form of a policy.
    ParseError(String),
    /// A value is there but not allowed, or a required one is missing.
    InvalidValue { field: String, reason: String },
    /// The parts of the policy do not fit together, or a scope has the wrong form.
    SemanticError(String),
}

/// The class of the error and its reason; that it is about the policy is said by the caller before
/// it.
impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::ParseError(msg) => write!(f, "parse error: {msg}"),
            PolicyError::InvalidValue { field, reason } => {
                write!(f, "validation error: {field} - {reason}")
            }
            PolicyError::SemanticError(msg) => write!(f, "semantic error: {msg}"),
        }
    }
}

#[cfg(test)]
#[path = "policy_schema_ai_scope_tests.rs"]
mod ai_scope_tests;
#[cfg(test)]
#[path = "policy_schema_tests.rs"]
mod tests;
