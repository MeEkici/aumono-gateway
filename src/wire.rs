// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! HTTP/1.1 for the socket of the gateway and for the door, with one request per connection.
//!
//! The reader checks the head against fixed limits: its size, the number of headers, at most one
//! Content-Length, no Transfer-Encoding, method and path as a type, and a query only for the two
//! paths that have one. It checks the length of the body against the limit of the route, and for
//! an action asks the caller, BEFORE it reserves memory. Bytes beyond the announced body are never
//! interpreted.
//!
//! Every response ends the HTTP exchange: with `Connection: close`, or with `101` (on `CONNECT`
//! with `200`), after which the connection carries another protocol.
//!
//! `httparse` parses the heads, as in `http_client.rs`.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

// -- Constants --

/// The limit for an answer of the gateway in bytes (10 MiB), and for the body of an action as long
/// as the policy allows the account no larger request (`proxy.rs::admit_action_body`).
pub(crate) const MAX_MESSAGE_SIZE: u32 = 10 * 1024 * 1024;

/// The limit for a head in bytes: request line, headers and the empty line.
pub(crate) const MAX_HEAD_BYTES: usize = 8192;

/// What the reader reserves before it has read a byte of the body; beyond that the buffer only
/// grows with the bytes that arrive (I-12).
const BODY_FIRST_CAPACITY: usize = 64 * 1024;

// The bytes of the body that came with the head fit into this first step, so adding them never
// makes the buffer grow (I-8).
const _: () = assert!(MAX_HEAD_BYTES <= BODY_FIRST_CAPACITY);

/// The limit for the number of headers; the array for httparse has exactly this size.
pub(crate) const MAX_HEADERS: usize = 32;

/// The path of the actions.
const ACTION_EXECUTE_PATH: &str = "/action/execute";
/// The paths of the administration: only for the UID of the daemon.
const STATUS_PATH: &str = "/status";
const AUDIT_QUERY_PATH: &str = "/audit/query";
const KILL_SWITCH_TRIGGER_PATH: &str = "/admin/kill-switch/trigger";
const KILL_SWITCH_RELEASE_PATH: &str = "/admin/kill-switch/release";
const SESSION_UNLOCK_PATH: &str = "/admin/session/unlock";
/// Routes that only read: for the UID of the daemon, without a session. Those that take a candidate
/// have the limit of the policy file.
const POLICY_SHOW_PATH: &str = "/admin/policy";
const POLICY_VALIDATE_PATH: &str = "/admin/policy/validate";
const POLICY_HASH_PATH: &str = "/admin/policy/hash";
const PROVIDER_LIST_PATH: &str = "/admin/providers";
const PROVIDER_PREVIEW_PATH: &str = "/admin/providers/preview";
const AUDIT_FINGERPRINT_PATH: &str = "/admin/audit/fingerprint";
const AUDIT_ARCHIVES_PATH: &str = "/admin/audit/archives";
/// Only for the UID of the daemon AND with a session. `confirm` takes the hash that was shown,
/// `setting` also a setting, and `verify` a flag; each has a limit of its own.
const POLICY_CONFIRM_PATH: &str = "/admin/policy/confirm";
const POLICY_SETTING_PATH: &str = "/admin/policy/setting";
const AUDIT_ROTATE_PATH: &str = "/admin/audit/rotate";
const AUDIT_VERIFY_PATH: &str = "/admin/audit/verify";
/// Secrets: only for the UID of the daemon AND with a session. Here as everywhere `parse_route`
/// compares the whole path; a common beginning means nothing.
const SECRET_SET_PATH: &str = "/admin/secret/set";
const SECRET_DELETE_PATH: &str = "/admin/secret/delete";
const SECRET_LIST_PATH: &str = "/admin/secrets";
/// Removes a provider: only for the UID of the daemon AND with a session.
const PROVIDER_REMOVE_PATH: &str = "/admin/providers/remove";
/// Adds a provider: only for the UID of the daemon AND with a session. The body carries a secret.
const PROVIDER_ADD_PATH: &str = "/admin/providers/add";
/// The certificate pin of a provider: both routes only for the UID of the daemon AND with a
/// session. `fetch` gets the fingerprint of the leaf certificate from the other side, over the
/// egress like any request, and `pin` stores the value that the operator has confirmed.
const PROVIDER_PIN_FETCH_PATH: &str = "/admin/providers/pin/fetch";
const PROVIDER_PIN_PATH: &str = "/admin/providers/pin";
/// The door and its targets, only for the UID of the daemon: showing them needs no session, while
/// changing the check value, the port or the targets does.
const DOOR_SHOW_PATH: &str = "/admin/door";
const DOOR_TOKEN_PATH: &str = "/admin/door/token";
const DOOR_PORT_PATH: &str = "/admin/door/port";
const TUNNEL_ALLOW_PATH: &str = "/admin/tunnel/allow";
const TUNNEL_REMOVE_PATH: &str = "/admin/tunnel/remove";
/// Passphrase and recovery key: only for the UID of the daemon AND with a session. The body carries
/// the current passphrase.
const PASSPHRASE_CHANGE_PATH: &str = "/admin/passphrase/change";
const RECOVERY_KEY_REPLACE_PATH: &str = "/admin/recovery-key/replace";
/// The limit for the body of the routes of a secret. ⛔ It MUST be above what an ALLOWED value needs
/// (`secret_store::MAX_SECRET_VALUE_LEN`); otherwise the operator would get a 413 for it instead of
/// an answer that explains.
///
/// The largest one has a value of 4096 quotation marks, which JSON escapes with two bytes each
/// (8192 B), a name of 72 B that needs no escape (`secret_store::MAX_SECRET_NAME_LEN`), and the
/// frame `{"name":"","value":""}` (22 B): 8286 B. The cell
/// `wire_tests::read_request_secret_body_cap_bva` measures it.
const MAX_SECRET_BODY_BYTES: u64 = 16_384;
/// The limit for the body with a flag, `{"with_archives": bool}`: at most 23 B, so 233 B are left
/// for white space.
const MAX_ADMIN_FLAGS_BODY_BYTES: u64 = 256;
/// The limit for the body of `POST /admin/policy/confirm`: `{"policy_hash": …}` with exactly 64
/// characters of hex, which need no escape. That is `{"policy_hash":"` (16 B) + 64 + `"}` (2 B) =
/// **82 B**, so 174 B are left for white space. Cell:
/// `wire_tests::read_request_policy_confirm_body_cap_bva`.
const MAX_POLICY_CONFIRM_BODY_BYTES: u64 = 256;
/// The limit for the body `{"name": …}` of `POST /admin/providers/remove` and
/// `POST /admin/providers/pin/fetch`, which one parser reads
/// (`proxy_secret_routes.rs::parse_name_body`). The name has at most 64 characters of `[a-z0-9-]`
/// (`config::ProviderName::parse`), which need no escape. That is `{"name":"` (9 B) + 64 + `"}` (2
/// B) = **75 B**, so 181 B are left for white space. Cells:
/// `wire_tests::read_request_provider_remove_body_cap_bva` and
/// `wire_tests::read_request_provider_pin_fetch_body_cap_bva`.
const MAX_PROVIDER_NAME_BODY_BYTES: u64 = 256;
/// The limit for the body of `POST /admin/providers/pin`:
/// `{"name": …, "fingerprint": …, "replace": …}` with a name of at most 64 characters, a
/// fingerprint of exactly 64 characters of hex, and a bool; none of it needs an escape. That is
/// `{"name":"` (9 B) + 64 + `","fingerprint":"` (17 B) + 64 + `","replace":false}` (18 B) = **172
/// B**, so 84 B are left for white space. Cell:
/// `wire_tests::read_request_provider_pin_body_cap_bva`.
pub(crate) const MAX_PROVIDER_PIN_BODY_BYTES: u64 = 256;
/// The limit for the body of `POST /admin/providers/add`: the name, the key
/// (`secret_store::MAX_SECRET_VALUE_LEN`), the description with five fields of at most
/// `cli_util::MAX_PROMPT_INPUT_BYTES` each, and a fingerprint (64 characters of hex). If JSON
/// escapes every character of key and fields with two bytes, that is less than 50 000 B. Cell:
/// `wire_tests::read_request_provider_add_body_cap_bva`.
pub(crate) const MAX_PROVIDER_ADD_BODY_BYTES: u64 = 65_536;
/// The limit for the body of `POST /admin/tunnel/allow` and `POST /admin/tunnel/remove`:
/// `{"target": "<host>:<port>"}` with a host of at most 253 characters and a port of at most 5
/// digits, which need no escape. That is `{"target":"` (11 B) + 253 + `:` + 5 + `"}` (2 B) = **272
/// B**, so 240 B are left for white space. Cell:
/// `wire_tests::read_request_tunnel_target_body_cap_bva`.
const MAX_TUNNEL_TARGET_BODY_BYTES: u64 = 512;
/// The limit for the body of `POST /admin/door/token`: `{"token_sha256": …}` with a check value of
/// exactly 64 characters of hex, which need no escape. That is `{"token_sha256":"` (17 B) + 64 +
/// `"}` (2 B) = **83 B**, so 173 B are left for white space. Cell:
/// `wire_tests::read_request_door_token_body_cap_bva`.
const MAX_DOOR_TOKEN_BODY_BYTES: u64 = 256;
/// The limit for the body of `POST /admin/door/port`: `{"port": …, "token_sha256": …}` with a port
/// of at most 5 digits and a check value of exactly 64 characters of hex, which need no escape.
/// That is `{"port":` (8 B) + 5 + `,"token_sha256":"` (17 B) + 64 + `"}` (2 B) = **96 B**, so 160 B
/// are left for white space. Cell:
/// `wire_tests::read_request_door_port_body_cap_bva`.
const MAX_DOOR_PORT_BODY_BYTES: u64 = 256;
/// The limit for the body of `POST /admin/session/unlock`: `{"passphrase": …}`. A passphrase has at
/// most `secret_store::MAX_PASSPHRASE_BYTES` (4096 B), and JSON needs at most six bytes for each
/// (`\u00XX`). That is `{"passphrase":"` (15 B) + 24 576 + `"}` (2 B) = **24 593 B**, so 8 175 B
/// are left for white space. Cell:
/// `wire_tests::read_request_session_unlock_body_cap_bva`.
const MAX_SESSION_UNLOCK_BODY_BYTES: u64 = 32_768;
/// The limit for the body of `POST /admin/passphrase/change`, with two passphrases:
/// `{"passphrase":"` (15 B) + 24 576 + `","new_passphrase":"` (20 B) + 24 576 + `"}` (2 B) = **49
/// 189 B**, so 16 347 B are left for white space. Cell:
/// `wire_tests::read_request_passphrase_change_body_cap_bva`.
const MAX_PASSPHRASE_CHANGE_BODY_BYTES: u64 = 65_536;
/// The limit for the body of `POST /admin/recovery-key/replace`, with a passphrase and the recovery
/// key (`key_root::RECOVERY_KEY_SHOWN_LEN` = 55 characters of at most six bytes each):
/// `{"passphrase":"` (15 B) + 24 576 + `","recovery_key":"` (18 B) + 330 + `"}` (2 B) = **24 941
/// B**, so 7 827 B are left for white space. Cell:
/// `wire_tests::read_request_recovery_key_replace_body_cap_bva`.
const MAX_RECOVERY_KEY_REPLACE_BODY_BYTES: u64 = 32_768;

/// The most bytes that a text of `bytes` bytes needs in JSON: each as `\u00XX`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "only the const asserts below call it: an overflow would make the build fail"
)]
const fn json_text_max(bytes: usize) -> u64 {
    6 * bytes as u64
}

// Each limit has room for the largest allowed body of its route. If a limit of the input grows, the
// build fails, and not an allowed input.
const _: () = assert!(
    17 + json_text_max(crate::secret_store::MAX_PASSPHRASE_BYTES) <= MAX_SESSION_UNLOCK_BODY_BYTES
);
const _: () = assert!(
    37 + 2 * json_text_max(crate::secret_store::MAX_PASSPHRASE_BYTES)
        <= MAX_PASSPHRASE_CHANGE_BODY_BYTES
);
const _: () = assert!(
    35 + json_text_max(crate::secret_store::MAX_PASSPHRASE_BYTES)
        + json_text_max(crate::key_root::RECOVERY_KEY_SHOWN_LEN)
        <= MAX_RECOVERY_KEY_REPLACE_BODY_BYTES
);

/// The name of the protocol of a tunnel (RFC 9110 §7.8).
pub(crate) const UPGRADE_TUNNEL: &str = "aumono-tunnel/1";
/// The name of the protocol of a session. After the `101` nothing more is sent: the connection IS
/// the session.
pub(crate) const UPGRADE_SESSION: &str = "aumono-session/1";

/// The limit and the default of `?limit=` for a query of the audit log; neither can be set.
const AUDIT_QUERY_MAX_LIMIT: u32 = 500;
const AUDIT_QUERY_DEFAULT_LIMIT: u32 = 100;

/// The length of a session token in bytes (256 bits; 64 characters of hex in the header).
const SESSION_TOKEN_LEN: usize = 32;

// -- Types --

/// The allowed routes as a TYPE: whatever is not here does not exist for the rest of the program,
/// so an unknown path reaches no handler. Only `AuditQuery` and `ProviderPreview` have a query.
///
/// The routes of the administration are a type of their own (`Admin`): for that type the dispatcher
/// checks the UID (`proxy.rs::authorize_admin`) BEFORE every handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Route {
    /// `POST /action/execute`, with the action as JSON in the body; each action has its own checks.
    ActionExecute,
    /// A route of the administration, behind the check of the UID.
    Admin(AdminRoute),
}

/// The routes of the administration. Those that need a session say so; the others need only the UID
/// of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdminRoute {
    /// `GET /status`.
    Status,
    /// `GET /audit/query?from=<seq>&limit=<n>`.
    AuditQuery { from: u64, limit: u32 },
    /// `POST /admin/kill-switch/trigger` (without a session).
    KillSwitchTrigger,
    /// `POST /admin/kill-switch/release` (needs a session).
    KillSwitchRelease,
    /// `POST /admin/session/unlock`, body `{"passphrase": …}` (limit
    /// `MAX_SESSION_UNLOCK_BODY_BYTES`), with an upgrade to `aumono-session/1`.
    SessionUnlock,
    /// `GET /admin/policy`: the policy file next to the policy in force.
    PolicyShow,
    /// `POST /admin/policy/validate`, with a candidate as the body (limit of the policy file).
    PolicyValidate,
    /// `POST /admin/policy/hash`, with a candidate as the body (limit of the policy file).
    PolicyHash,
    /// `GET /admin/providers`.
    ProviderList,
    /// `GET /admin/providers/preview?name=<provider>`; the name was checked with the head
    /// (`config::ProviderName`).
    ProviderPreview { name: crate::config::ProviderName },
    /// `GET /admin/audit/fingerprint`.
    AuditFingerprint,
    /// `GET /admin/audit/archives`: the archives in the fixed folder, each with the numbers from
    /// the scan with the key.
    AuditArchives,
    /// `POST /admin/policy/confirm` (needs a session), body `{"policy_hash": …}` (limit
    /// `MAX_POLICY_CONFIRM_BODY_BYTES`): anchors the file if it still is the one that was shown.
    PolicyConfirm,
    /// `POST /admin/policy/setting` (needs a session), body
    /// `{"policy_hash": …, "setting": {<name>: <value>}}` (limit of the policy file): writes
    /// exactly this one setting into the file if it still is the one that was shown. The POST is
    /// the confirmation.
    PolicySetting,
    /// `POST /admin/audit/rotate` (needs a session): the operator rotates the audit log.
    AuditRotate,
    /// `POST /admin/audit/verify` (needs a session), body `{"with_archives": bool}` (limit
    /// `MAX_ADMIN_FLAGS_BODY_BYTES`).
    AuditVerify,
    /// `POST /admin/secret/set` (needs a session), body `{"name": …, "value": …}` (limit
    /// `MAX_SECRET_BODY_BYTES`).
    SecretSet,
    /// `POST /admin/secret/delete` (needs a session), body `{"name": …}` (the same limit).
    SecretDelete,
    /// `GET /admin/secrets` (needs a session): the NAMES, never the values.
    SecretList,
    /// `POST /admin/providers/remove` (needs a session), body `{"name": …}` (limit
    /// `MAX_PROVIDER_NAME_BODY_BYTES`). `GET /admin/providers/preview` shows before what will
    /// happen; the POST itself is the confirmation.
    ProviderRemove,
    /// `POST /admin/providers/add` (needs a session), body
    /// `{"name": …, "api_key": …|null, "custom": {…}|null, "fingerprint": "<64 hex>"|null}` (limit
    /// `MAX_PROVIDER_ADD_BODY_BYTES`). The POST itself is the confirmation. A fingerprint becomes
    /// the pin of the entry; nothing is connected for that.
    ///
    /// ⛔ The body carries a secret: no error may put it into the response or into a record.
    ProviderAdd,
    /// `POST /admin/providers/pin/fetch` (needs a session), body `{"name": …}` (limit
    /// `MAX_PROVIDER_NAME_BODY_BYTES`): gets the fingerprint of the leaf certificate from the other
    /// side, over the egress like any request, and writes neither policy nor config. The operator
    /// checks the value in another way and sends it back to pin it.
    ProviderPinFetch,
    /// `POST /admin/providers/pin` (needs a session), body
    /// `{"name": …, "fingerprint": "<64 hex>", "replace": true|false}` (limit
    /// `MAX_PROVIDER_PIN_BODY_BYTES`): stores the value that the operator has confirmed, with
    /// `replace` as the only one. The POST itself is the confirmation; a fetched value is never
    /// stored by itself.
    ProviderPin,
    /// `GET /admin/door`: the door, its targets and the port on which it listens; never a token and
    /// never its check value.
    DoorShow,
    /// `POST /admin/door/token` (needs a session), body `{"token_sha256": …}` (limit
    /// `MAX_DOOR_TOKEN_BODY_BYTES`): sets the check value of a token that `gateway door token` has
    /// made; the token itself never comes here. The POST itself is the confirmation.
    DoorToken,
    /// `POST /admin/door/port` (needs a session), body `{"port": …, "token_sha256": …}` (limit
    /// `MAX_DOOR_PORT_BODY_BYTES`): moves the open door to the port without a restart, with the
    /// check value of a token that `gateway door token --port` has made; the token itself never
    /// comes here. The POST itself is the confirmation.
    DoorPort,
    /// `POST /admin/tunnel/allow` (needs a session), body `{"target": …}` (limit
    /// `MAX_TUNNEL_TARGET_BODY_BYTES`): allows tunnels to the target. The POST itself is the
    /// confirmation, also for going online.
    TunnelAllow,
    /// `POST /admin/tunnel/remove` (needs a session), body `{"target": …}` (the same limit): takes
    /// the target back; without the last one the policy goes offline.
    TunnelRemove,
    /// `POST /admin/passphrase/change` (needs a session), body
    /// `{"passphrase": …, "new_passphrase": …}` (limit `MAX_PASSPHRASE_CHANGE_BODY_BYTES`): locks
    /// the master key under the new passphrase. The POST itself is the confirmation.
    ///
    /// ⛔ The body carries two secrets: no error may put one into the response or into a record.
    PassphraseChange,
    /// `POST /admin/recovery-key/replace` (needs a session), body
    /// `{"passphrase": …, "recovery_key": …}` (limit `MAX_RECOVERY_KEY_REPLACE_BODY_BYTES`): locks
    /// the master key under the new recovery key. The POST itself is the confirmation.
    ///
    /// ⛔ The body carries two secrets, as with `PassphraseChange`.
    RecoveryKeyReplace,
}

impl AdminRoute {
    /// The name of the action, for the field `action` of the records of this route. This is the
    /// only table; the handlers get the value from the dispatcher.
    pub(crate) fn action(&self) -> &'static str {
        match self {
            AdminRoute::Status => "gateway.status",
            AdminRoute::AuditQuery { .. } => "gateway.audit_query",
            AdminRoute::KillSwitchTrigger => "kill_switch.trigger",
            AdminRoute::KillSwitchRelease => "kill_switch.release",
            AdminRoute::SessionUnlock => "session.unlock",
            AdminRoute::PolicyShow => "policy.show",
            AdminRoute::PolicyValidate => "policy.validate",
            AdminRoute::PolicyHash => "policy.hash",
            AdminRoute::ProviderList => "provider.list",
            AdminRoute::ProviderPreview { .. } => "provider.preview",
            AdminRoute::AuditFingerprint => "audit.fingerprint",
            AdminRoute::AuditArchives => "audit.archives",
            AdminRoute::PolicyConfirm => "policy.confirm",
            AdminRoute::PolicySetting => "policy.setting",
            AdminRoute::AuditRotate => "audit.rotate",
            AdminRoute::AuditVerify => "audit.verify",
            AdminRoute::SecretSet => "secret.set",
            AdminRoute::SecretDelete => "secret.delete",
            AdminRoute::SecretList => "secret.list",
            AdminRoute::ProviderRemove => "provider.remove",
            AdminRoute::ProviderAdd => "provider.add",
            AdminRoute::ProviderPinFetch => "provider.pin_fetch",
            AdminRoute::ProviderPin => "provider.pin",
            AdminRoute::DoorShow => "door.show",
            AdminRoute::DoorToken => "door.token",
            AdminRoute::DoorPort => "door.port",
            AdminRoute::TunnelAllow => "tunnel.allow",
            AdminRoute::TunnelRemove => "tunnel.remove",
            AdminRoute::PassphraseChange => "passphrase.change",
            AdminRoute::RecoveryKeyReplace => "recovery_key.replace",
        }
    }
}

/// Whether a route has a body.
/// - `Action`: it needs a `Content-Length`, and the caller of [`read_request`] says whether a body
///   of that length is read, BEFORE memory is reserved.
/// - `Required { max }`: it needs a `Content-Length` of at most `max` bytes; the reader checks that
///   BEFORE it reserves memory.
/// - `None`: `Content-Length` is missing or 0. Anything else is refused, since no handler would
///   read the body.
enum BodyRule {
    Action,
    Required { max: u64 },
    None,
}

impl Route {
    fn body(&self) -> BodyRule {
        match self {
            Route::ActionExecute => BodyRule::Action,
            // Bodies with a passphrase: the build checks that the longest one fits into each limit.
            Route::Admin(AdminRoute::SessionUnlock) => BodyRule::Required {
                max: MAX_SESSION_UNLOCK_BODY_BYTES,
            },
            Route::Admin(AdminRoute::PassphraseChange) => BodyRule::Required {
                max: MAX_PASSPHRASE_CHANGE_BODY_BYTES,
            },
            Route::Admin(AdminRoute::RecoveryKeyReplace) => BodyRule::Required {
                max: MAX_RECOVERY_KEY_REPLACE_BODY_BYTES,
            },
            // A candidate has the limit of the policy file: one that could not be read as a file is
            // not read here either.
            Route::Admin(AdminRoute::PolicyValidate | AdminRoute::PolicyHash) => {
                BodyRule::Required {
                    max: crate::cli_util::MAX_POLICY_JSON_BYTES,
                }
            }
            // A flag (at most 23 B).
            Route::Admin(AdminRoute::AuditVerify) => BodyRule::Required {
                max: MAX_ADMIN_FLAGS_BODY_BYTES,
            },
            // The name of a secret, and its value to set it (at most 8286 B).
            Route::Admin(AdminRoute::SecretSet | AdminRoute::SecretDelete) => BodyRule::Required {
                max: MAX_SECRET_BODY_BYTES,
            },
            // The name of a provider (at most 75 B).
            Route::Admin(AdminRoute::ProviderRemove | AdminRoute::ProviderPinFetch) => {
                BodyRule::Required {
                    max: MAX_PROVIDER_NAME_BODY_BYTES,
                }
            }
            Route::Admin(AdminRoute::ProviderAdd) => BodyRule::Required {
                max: MAX_PROVIDER_ADD_BODY_BYTES,
            },
            // Name, fingerprint and `replace` (at most 172 B).
            Route::Admin(AdminRoute::ProviderPin) => BodyRule::Required {
                max: MAX_PROVIDER_PIN_BODY_BYTES,
            },
            // The hash that was shown (82 B).
            Route::Admin(AdminRoute::PolicyConfirm) => BodyRule::Required {
                max: MAX_POLICY_CONFIRM_BODY_BYTES,
            },
            // The hash that was shown and a setting. The list of models has no limit of its own, so
            // the limit is that of the policy file into which it goes.
            Route::Admin(AdminRoute::PolicySetting) => BodyRule::Required {
                max: crate::cli_util::MAX_POLICY_JSON_BYTES,
            },
            // A target of the door (at most 272 B).
            Route::Admin(AdminRoute::TunnelAllow | AdminRoute::TunnelRemove) => {
                BodyRule::Required {
                    max: MAX_TUNNEL_TARGET_BODY_BYTES,
                }
            }
            // The check value (83 B).
            Route::Admin(AdminRoute::DoorToken) => BodyRule::Required {
                max: MAX_DOOR_TOKEN_BODY_BYTES,
            },
            // Port and check value (at most 96 B).
            Route::Admin(AdminRoute::DoorPort) => BodyRule::Required {
                max: MAX_DOOR_PORT_BODY_BYTES,
            },
            Route::Admin(
                AdminRoute::Status
                | AdminRoute::AuditQuery { .. }
                | AdminRoute::KillSwitchTrigger
                | AdminRoute::KillSwitchRelease
                | AdminRoute::PolicyShow
                | AdminRoute::ProviderList
                | AdminRoute::ProviderPreview { .. }
                | AdminRoute::AuditFingerprint
                | AdminRoute::AuditArchives
                | AdminRoute::AuditRotate
                | AdminRoute::SecretList
                | AdminRoute::DoorShow,
            ) => BodyRule::None,
        }
    }
}

/// The protocol that a request asks to change to, with a complete upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpgradeKind {
    Tunnel,
    Session,
}

impl UpgradeKind {
    fn protocol(self) -> &'static str {
        match self {
            UpgradeKind::Tunnel => UPGRADE_TUNNEL,
            UpgradeKind::Session => UPGRADE_SESSION,
        }
    }
}

pub(crate) use session_token::SessionToken;

/// A module of its own for the session token, so its field is private in the rest of `wire` too:
/// only `generate`, `from_hex` and, in cells, `from_bytes` build it, and only `ct_eq` compares it.
mod session_token {
    use std::fmt;

    use zeroize::Zeroizing;

    use super::SESSION_TOKEN_LEN;

    /// A session token (256 bits). The daemon makes it from its source of random bytes (`generate`;
    /// in the program that of the operating system), or a client sends it in its `Authorization`
    /// header (`from_hex`).
    ///
    /// It has no `PartialEq`, no `Clone` and no access to its bytes: a `==` on a token does not
    /// compile, and `ct_eq` is the only way to compare it. It is `Zeroizing` (I-8), and `Debug`
    /// hides the value.
    pub(crate) struct SessionToken(Zeroizing<[u8; SESSION_TOKEN_LEN]>);

    impl SessionToken {
        /// 32 bytes from `random`, the same source as for the master key and the salts; without
        /// random bytes the error of the source.
        pub(crate) fn generate(
            random: crate::secret_store::RandomSource,
        ) -> Result<Self, getrandom::Error> {
            let mut bytes = Zeroizing::new([0u8; SESSION_TOKEN_LEN]);
            random.fill(&mut bytes[..])?;
            Ok(Self(bytes))
        }

        /// The token from the hex of the header: exactly 64 digits, in upper or lower case,
        /// otherwise `None`. It is decoded straight into the `Zeroizing` value, without a buffer in
        /// between.
        pub(super) fn from_hex(hex: &[u8]) -> Option<Self> {
            if hex.len() != 2 * SESSION_TOKEN_LEN {
                return None;
            }
            let mut out = Zeroizing::new([0u8; SESSION_TOKEN_LEN]);
            let (pairs, _) = hex.as_chunks::<2>();
            for (slot, pair) in out.iter_mut().zip(pairs) {
                *slot = crate::release::hex_pair(pair)?;
            }
            Some(Self(out))
        }

        /// The value of the header `Gateway-Session-Token`: 64 characters of hex in lower case, in
        /// a `Zeroizing` string of exactly that length, which never grows.
        pub(crate) fn to_hex(&self) -> Zeroizing<String> {
            use crate::release::HEX_DIGITS;
            let mut hex = Zeroizing::new(String::with_capacity(2 * SESSION_TOKEN_LEN));
            for byte in self.0.iter() {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "a nibble has four bits, HEX_DIGITS 16 entries"
                )]
                let (high, low) = (
                    HEX_DIGITS[usize::from(byte >> 4)],
                    HEX_DIGITS[usize::from(byte & 0x0F)],
                );
                hex.push(char::from(high));
                hex.push(char::from(low));
            }
            hex
        }

        /// Compares in constant time (`audit::ct_eq`). It is the ONLY way to compare a token.
        pub(crate) fn ct_eq(&self, other: &Self) -> bool {
            crate::audit::ct_eq(&self.0[..], &other.0[..])
        }

        /// Fixture access: a token with known bytes.
        #[cfg(test)]
        pub(crate) fn from_bytes(bytes: [u8; SESSION_TOKEN_LEN]) -> Self {
            Self(Zeroizing::new(bytes))
        }
    }

    impl fmt::Debug for SessionToken {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("SessionToken(..)")
        }
    }

    /// The marker that a cell in `wire_tests.rs` demands of the type. It is true because the ONLY
    /// field is `Zeroizing`. ⛔ A second field would have to be `ZeroizeOnDrop` itself: nothing
    /// checks that, since the marker is written by hand.
    impl zeroize::ZeroizeOnDrop for SessionToken {}
}

/// The checked head of a request. `bearer` is the session token from
/// `Authorization: Bearer <64 hex>`; `proxy_session.rs::authorize_session` compares it, with
/// `SessionToken::ct_eq`.
///
/// It has `Debug` only under `cfg(test)`.
#[cfg_attr(test, derive(Debug))]
pub(crate) struct RequestHead {
    pub(crate) route: Route,
    content_length: u64,
    pub(crate) upgrade: Option<UpgradeKind>,
    pub(crate) bearer: Option<SessionToken>,
}

/// What parsing a head gives. It has `Debug` only under `cfg(test)`, as the heads.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum HeadOutcome<H> {
    /// The head is complete and valid. `consumed` are its bytes with the empty line; the body
    /// begins behind them.
    Complete { head: H, consumed: usize },
    /// There is no empty line in the buffer yet.
    Partial,
}

// -- Error --

/// Why a request or a response could not be read or written. The connection ends with it.
#[derive(Debug)]
pub(crate) enum WireError {
    /// `MAX_HEAD_BYTES` were read without an empty line.
    HeadTooLarge,
    /// More than `MAX_HEADERS` headers.
    TooManyHeaders,
    /// The head breaks a rule; the text names what is wrong.
    HeadInvalid(&'static str),
    /// The path is no route.
    UnsupportedRoute,
    /// The method is not the one that is expected here ([`with_method`]); the variant carries the
    /// expected one, for the header `Allow`.
    MethodNotAllowed(&'static str),
    /// A request has `Transfer-Encoding`.
    TransferEncodingRejected,
    /// More than one `Content-Length`, with the same value or another.
    LengthConflict,
    /// `Content-Length` is missing where a body is needed.
    LengthMissing,
    /// The body is larger than the limit of the route (`BodyRule::Required { max }`), or than that
    /// of an action for an account without a service (`proxy.rs::admit_action_body`), or that of a
    /// response larger than `MAX_MESSAGE_SIZE`.
    MessageTooLarge { size: u64, limit: u64 },
    /// The body of an action has `size` bytes, more than any service of the account allows; the
    /// largest that one allows is `allowed` (`proxy.rs::admit_action_body`).
    AboveEveryService { size: u64, allowed: u64 },
    /// There is no memory for a body of `size` bytes: others hold it, or if `most` is below `size`,
    /// this computer never gives so much to one body (`proxy_accept.rs::BodyRoom`).
    NoRoom { size: u64, most: u64 },
    /// `Content-Length: 0` where a body is needed.
    EmptyMessage,
    /// The upgrade is not complete, or it asks for an unknown protocol.
    UpgradeInvalid(&'static str),
    /// Reading or writing failed, or took too long, or the connection ended after the first byte.
    /// If it ends before that, there was no request, and that is no error: `read_head` gives
    /// `Ok(None)` and `read_request` gives `ReadOutcome::ClosedWithoutRequest`.
    Io(io::Error),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeadTooLarge => write!(f, "request head exceeds {MAX_HEAD_BYTES} bytes"),
            Self::TooManyHeaders => write!(f, "more than {MAX_HEADERS} request headers"),
            Self::HeadInvalid(cause) => write!(f, "invalid request head: {cause}"),
            Self::UnsupportedRoute => write!(f, "unsupported route"),
            Self::MethodNotAllowed(_) => write!(f, "method not allowed"),
            Self::TransferEncodingRejected => {
                write!(f, "transfer-encoding is not accepted in requests")
            }
            Self::LengthConflict => write!(f, "conflicting content-length headers"),
            Self::LengthMissing => write!(f, "content-length required"),
            Self::MessageTooLarge { size, limit } => {
                write!(
                    f,
                    "message too large: {size} bytes exceeds limit of {limit} bytes"
                )
            }
            Self::AboveEveryService { size, allowed } => write!(
                f,
                "the request has {size} bytes, the largest that a service allows is {allowed}"
            ),
            Self::NoRoom { size, most } if size > most => write!(
                f,
                "message {size} bytes exceeds the {most} bytes that the memory of this computer \
                 allows"
            ),
            Self::NoRoom { size, .. } => write!(
                f,
                "no memory free for a message of {size} bytes - send it again later"
            ),
            Self::EmptyMessage => write!(f, "empty message (length 0)"),
            Self::UpgradeInvalid(cause) => write!(f, "invalid upgrade handshake: {cause}"),
            Self::Io(e) => write!(f, "wire io error: {e}"),
        }
    }
}

impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

// -- Parsing a head --

/// The first step for the socket and for the door: httparse over `buf`, with at most
/// `headers.len()` headers. `Ok(None)` means that there is no empty line yet. Any error of httparse
/// other than too many headers is `HeadInvalid("syntax")`.
pub(crate) fn parse_http_head<'h, 'b>(
    buf: &'b [u8],
    headers: &'h mut [httparse::Header<'b>],
) -> Result<Option<(httparse::Request<'h, 'b>, usize)>, WireError> {
    let mut req = httparse::Request::new(headers);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => Ok(Some((req, n))),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(httparse::Error::TooManyHeaders) => Err(WireError::TooManyHeaders),
        Err(_) => Err(WireError::HeadInvalid("syntax")),
    }
}

/// Parses the head of a request from `buf`. It checks in this order:
/// 1. the syntax (httparse) and the version 1.1;
/// 2. the route ([`parse_route`]);
/// 3. the headers: no Transfer-Encoding; at most one Content-Length, only digits; exactly one Host;
///    at most one Authorization, `Bearer` with 64 characters of hex;
/// 4. whether the route has a body ([`BodyRule`]);
/// 5. the upgrade, which must be complete or missing.
///
/// Several `Connection` headers count as ONE list (RFC 9110 §5.3). More than one `Upgrade` header
/// is refused, since it would not be clear what is asked for. The order of the headers never
/// matters.
fn parse_request_head(buf: &[u8]) -> Result<HeadOutcome<RequestHead>, WireError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let Some((req, consumed)) = parse_http_head(buf, &mut headers)? else {
        return Ok(HeadOutcome::Partial);
    };
    if req.version != Some(1) {
        return Err(WireError::HeadInvalid("version"));
    }
    let route = parse_route(req.method, req.path)?;

    let mut content_length: Option<u64> = None;
    let mut has_host = false;
    let mut upgrade_value: Option<&[u8]> = None;
    let mut connection_upgrade = false;
    let mut bearer: Option<SessionToken> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WireError::TransferEncodingRejected);
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(WireError::LengthConflict);
            }
            content_length = Some(parse_content_length(h.value)?);
        } else if h.name.eq_ignore_ascii_case("host") {
            // RFC 9112 §3.2: more than one `Host` is a 400.
            if has_host {
                return Err(WireError::HeadInvalid("host"));
            }
            has_host = true;
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            if upgrade_value.is_some() {
                return Err(WireError::UpgradeInvalid("duplicate upgrade"));
            }
            upgrade_value = Some(h.value);
        } else if h.name.eq_ignore_ascii_case("connection") {
            connection_upgrade |= connection_lists_upgrade(h.value);
        } else if h.name.eq_ignore_ascii_case("authorization") {
            if bearer.is_some() {
                return Err(WireError::HeadInvalid("authorization"));
            }
            bearer = Some(parse_bearer(h.value)?);
        }
    }
    if !has_host {
        return Err(WireError::HeadInvalid("host"));
    }
    let content_length = match (route.body(), content_length) {
        (BodyRule::Action | BodyRule::Required { .. }, Some(n)) => n,
        (BodyRule::Action | BodyRule::Required { .. }, None) => {
            return Err(WireError::LengthMissing);
        }
        (BodyRule::None, None) | (BodyRule::None, Some(0)) => 0,
        (BodyRule::None, Some(_)) => return Err(WireError::HeadInvalid("body not allowed")),
    };
    let upgrade = match (upgrade_value, connection_upgrade) {
        (None, false) => None,
        (None, true) => return Err(WireError::UpgradeInvalid("connection without upgrade")),
        (Some(_), false) => return Err(WireError::UpgradeInvalid("upgrade without connection")),
        (Some(value), true) => {
            let value = value.trim_ascii();
            if value.eq_ignore_ascii_case(UPGRADE_TUNNEL.as_bytes()) {
                Some(UpgradeKind::Tunnel)
            } else if value.eq_ignore_ascii_case(UPGRADE_SESSION.as_bytes()) {
                Some(UpgradeKind::Session)
            } else {
                return Err(WireError::UpgradeInvalid("protocol"));
            }
        }
    };
    Ok(HeadOutcome::Complete {
        head: RequestHead {
            route,
            content_length,
            upgrade,
            bearer,
        },
        consumed,
    })
}

/// The table of the routes, with one line for each path, its method and its route. The path must be
/// the same byte for byte; nothing is normalized, and a slash at the end makes it another path. A
/// known path with another method is a 405.
///
/// The query begins at the FIRST `?`; a second one belongs to its value, where the rule of the path
/// refuses it. Only `/audit/query` and `/admin/providers/preview` have a query, and it is checked
/// after the method; with a query every other path is unknown (404).
///
/// For a complete head httparse always gives a method and a path. If it ever did not, the empty
/// path would be a 404.
fn parse_route(method: Option<&str>, path: Option<&str>) -> Result<Route, WireError> {
    let method = method.unwrap_or("");
    let target = path.unwrap_or("");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if query.is_some() && path != AUDIT_QUERY_PATH && path != PROVIDER_PREVIEW_PATH {
        return Err(WireError::UnsupportedRoute);
    }
    Ok(match path {
        ACTION_EXECUTE_PATH => with_method(method, "POST", Route::ActionExecute)?,
        STATUS_PATH => with_method(method, "GET", Route::Admin(AdminRoute::Status))?,
        AUDIT_QUERY_PATH => {
            let (from, limit) = parse_audit_query(with_method(method, "GET", query)?)?;
            Route::Admin(AdminRoute::AuditQuery { from, limit })
        }
        KILL_SWITCH_TRIGGER_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::KillSwitchTrigger))?
        }
        KILL_SWITCH_RELEASE_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::KillSwitchRelease))?
        }
        SESSION_UNLOCK_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::SessionUnlock))?
        }
        POLICY_SHOW_PATH => with_method(method, "GET", Route::Admin(AdminRoute::PolicyShow))?,
        POLICY_VALIDATE_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::PolicyValidate))?
        }
        POLICY_HASH_PATH => with_method(method, "POST", Route::Admin(AdminRoute::PolicyHash))?,
        PROVIDER_LIST_PATH => with_method(method, "GET", Route::Admin(AdminRoute::ProviderList))?,
        PROVIDER_PREVIEW_PATH => {
            let name = parse_preview_query(with_method(method, "GET", query)?)?;
            Route::Admin(AdminRoute::ProviderPreview { name })
        }
        AUDIT_FINGERPRINT_PATH => {
            with_method(method, "GET", Route::Admin(AdminRoute::AuditFingerprint))?
        }
        AUDIT_ARCHIVES_PATH => with_method(method, "GET", Route::Admin(AdminRoute::AuditArchives))?,
        POLICY_CONFIRM_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::PolicyConfirm))?
        }
        POLICY_SETTING_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::PolicySetting))?
        }
        AUDIT_ROTATE_PATH => with_method(method, "POST", Route::Admin(AdminRoute::AuditRotate))?,
        AUDIT_VERIFY_PATH => with_method(method, "POST", Route::Admin(AdminRoute::AuditVerify))?,
        SECRET_SET_PATH => with_method(method, "POST", Route::Admin(AdminRoute::SecretSet))?,
        SECRET_DELETE_PATH => with_method(method, "POST", Route::Admin(AdminRoute::SecretDelete))?,
        SECRET_LIST_PATH => with_method(method, "GET", Route::Admin(AdminRoute::SecretList))?,
        PROVIDER_REMOVE_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::ProviderRemove))?
        }
        PROVIDER_ADD_PATH => with_method(method, "POST", Route::Admin(AdminRoute::ProviderAdd))?,
        PROVIDER_PIN_FETCH_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::ProviderPinFetch))?
        }
        PROVIDER_PIN_PATH => with_method(method, "POST", Route::Admin(AdminRoute::ProviderPin))?,
        DOOR_SHOW_PATH => with_method(method, "GET", Route::Admin(AdminRoute::DoorShow))?,
        DOOR_TOKEN_PATH => with_method(method, "POST", Route::Admin(AdminRoute::DoorToken))?,
        DOOR_PORT_PATH => with_method(method, "POST", Route::Admin(AdminRoute::DoorPort))?,
        TUNNEL_ALLOW_PATH => with_method(method, "POST", Route::Admin(AdminRoute::TunnelAllow))?,
        TUNNEL_REMOVE_PATH => with_method(method, "POST", Route::Admin(AdminRoute::TunnelRemove))?,
        PASSPHRASE_CHANGE_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::PassphraseChange))?
        }
        RECOVERY_KEY_REPLACE_PATH => {
            with_method(method, "POST", Route::Admin(AdminRoute::RecoveryKeyReplace))?
        }
        _ => return Err(WireError::UnsupportedRoute),
    })
}

/// Passes `value` on if the method is `expected`; the socket uses it for every path, and the door
/// for its only method. `post` is not `POST` (RFC 9110 §9.1). The error carries `expected`.
pub(crate) fn with_method<T>(
    actual: &str,
    expected: &'static str,
    value: T,
) -> Result<T, WireError> {
    if actual == expected {
        Ok(value)
    } else {
        Err(WireError::MethodNotAllowed(expected))
    }
}

/// `?from=<u64>&limit=<u32>`: both can be missing, each comes at most once and has only digits. A
/// `limit` of 0 is refused; one above `AUDIT_QUERY_MAX_LIMIT` is lowered to it and is no error. An
/// unknown key, an empty pair and an empty query are an error of the head (400).
fn parse_audit_query(query: Option<&str>) -> Result<(u64, u32), WireError> {
    let mut from: Option<u64> = None;
    let mut limit: Option<u32> = None;
    if let Some(query) = query {
        if query.is_empty() {
            return Err(WireError::HeadInvalid("query"));
        }
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                return Err(WireError::HeadInvalid("query"));
            };
            let digits = value.as_bytes();
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(WireError::HeadInvalid("query"));
            }
            match key {
                "from" if from.is_none() && digits.len() <= 20 => {
                    from = Some(value.parse().map_err(|_| WireError::HeadInvalid("query"))?);
                }
                "limit" if limit.is_none() && digits.len() <= 10 => {
                    let n: u32 = value.parse().map_err(|_| WireError::HeadInvalid("query"))?;
                    if n == 0 {
                        return Err(WireError::HeadInvalid("query"));
                    }
                    limit = Some(n.min(AUDIT_QUERY_MAX_LIMIT));
                }
                _ => return Err(WireError::HeadInvalid("query")),
            }
        }
    }
    Ok((
        from.unwrap_or(0),
        limit.unwrap_or(AUDIT_QUERY_DEFAULT_LIMIT),
    ))
}

/// `?name=<provider>`: exactly ONE pair, and it must be there. The value must pass
/// `config::ProviderName::parse` (a-z, 0-9, `-`; 1 to 64 characters; no hyphen at either end).
///
/// Nothing is percent-decoded: a valid name needs none, and the rule for names refuses a `%`. It
/// refuses a second pair too, since that is part of the value here. Any other form is an error of
/// the head (400).
fn parse_preview_query(query: Option<&str>) -> Result<crate::config::ProviderName, WireError> {
    let Some(("name", value)) = query.and_then(|q| q.split_once('=')) else {
        return Err(WireError::HeadInvalid("query"));
    };
    crate::config::ProviderName::parse(value).map_err(|_| WireError::HeadInvalid("query"))
}

/// The token from `Authorization: Bearer <64 hex>` (RFC 6750 §2.1; the scheme in upper or lower
/// case, RFC 9110 §11.1). Any other form is an error of the head, since such a token can never be
/// the right one.
///
/// There is no buffer in between: the token is decoded straight into its `Zeroizing` value
/// (`SessionToken::from_hex`).
fn parse_bearer(value: &[u8]) -> Result<SessionToken, WireError> {
    let value = value.trim_ascii();
    let Some((scheme, token)) = value.split_at_checked(7) else {
        return Err(WireError::HeadInvalid("authorization"));
    };
    if !scheme.eq_ignore_ascii_case(b"Bearer ") {
        return Err(WireError::HeadInvalid("authorization"));
    }
    SessionToken::from_hex(token.trim_ascii()).ok_or(WireError::HeadInvalid("authorization"))
}

/// The value of `Content-Length`: `1*DIGIT` (RFC 9110 §8.6), at most 20 digits, as many as
/// `u64::MAX` has. The digits are checked here because `u64::from_str` would accept a leading `+`;
/// a value beyond `u64` is refused. The value of an ASCII digit is its lower half (`b'0'` is
/// `0x30`).
///
/// This is the ONE rule for every length from an HTTP head: a request on the socket
/// ([`read_request`]), a response of the daemon ([`read_response`]) and one of a provider
/// (`http_client.rs::parse_response_head`).
pub(crate) fn parse_content_length(value: &[u8]) -> Result<u64, WireError> {
    let digits = value.trim_ascii();
    if digits.is_empty() || digits.len() > 20 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(WireError::HeadInvalid("content-length"));
    }
    digits
        .iter()
        .try_fold(0u64, |acc, d| {
            acc.checked_mul(10)?.checked_add(u64::from(*d & 0x0F))
        })
        .ok_or(WireError::HeadInvalid("content-length"))
}

/// Whether the list in `Connection` has the token `upgrade`, in upper or lower case; a part of a
/// token does not count.
fn connection_lists_upgrade(value: &[u8]) -> bool {
    value
        .split(|b| *b == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
}

// -- Reading a request, with a deadline --

/// What [`read_request`] gives: a request, or a connection that was closed before its first byte.
/// That is no error: the CLI does exactly this to see whether the daemon runs
/// (`cli_util.rs::is_daemon_running`).
///
/// It has `Debug` only under `cfg(test)`: `body` is the full text of the request, for no output.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum ReadOutcome<H> {
    /// The head is valid, and the body has exactly `Content-Length` bytes (none if the route has no
    /// body). It is `Zeroizing`, since it can carry a passphrase (I-8). `hold` is what the caller
    /// gave for the body of an action; other routes have none.
    Request {
        head: RequestHead,
        body: Zeroizing<Vec<u8>>,
        hold: Option<H>,
    },
    /// The other side has closed the connection, or its sending half, before the first byte.
    ClosedWithoutRequest,
}

/// The stream of a client, for the reader, for refusing a connection without a free place, and for
/// the pump of a tunnel. The shared reference implements it, as with `Read` and `Write` in the
/// standard library.
///
/// It is `Copy` because reader, ACK and pump take it by value, the pump for both directions at
/// once. It is `Sync` because the two threads of the pump share it by reference.
pub(crate) trait ClientStream: Read + Write + Copy + Sync {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()>;
}

/// ⛔ Each method calls that of the socket with its full path: `self.set_read_timeout(dur)` would
/// find the method of the trait here and call itself without end.
impl ClientStream for &UnixStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        UnixStream::set_nonblocking(self, nonblocking)
    }

    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        UnixStream::shutdown(self, how)
    }
}

/// As for the Unix socket: ⛔ each method with its full path.
impl ClientStream for &TcpStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }

    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
}

/// When dropped, sets the read timeout of the stream back to the budget that the handler had set.
struct TimeoutRestore<'a> {
    stream: &'a UnixStream,
    original: Duration,
}

impl Drop for TimeoutRestore<'_> {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a drop cannot report it; if setting fails, the remaining time set last stays (> 0, at most the budget); with a budget of 0 the reader never set a deadline"
        )]
        let _ = self.stream.set_read_timeout(Some(self.original));
    }
}

/// A head and the buffer in which it arrived. It has no `Debug`: the buffer has credentials.
pub(crate) struct HeadRead<H> {
    pub(crate) head: H,
    /// The head and everything that came with it. `Zeroizing` (I-8).
    pub(crate) buf: Zeroizing<Vec<u8>>,
    /// The length of the head in `buf`, with the empty line.
    pub(crate) consumed: usize,
}

/// Reads a head, for the socket and for the door: until the empty line, at most `MAX_HEAD_BYTES`,
/// and until `deadline`. `parse` parses it. If the connection ends before the first byte, the
/// result is `Ok(None)` (no request); if it ends later, `Io(UnexpectedEof)`.
///
/// Afterwards the read timeout is what was left of the deadline; whoever reads on must set it.
pub(crate) fn read_head<C: ClientStream, H>(
    stream: C,
    deadline: Instant,
    parse: impl Fn(&[u8]) -> Result<HeadOutcome<H>, WireError>,
) -> Result<Option<HeadRead<H>>, WireError> {
    // `Zeroizing` (I-8): the head has credentials, and the buffer can also have the first bytes of
    // a body with a passphrase. `MAX_HEAD_BYTES` are reserved at once, and the reader never fills
    // more, so the buffer never grows and leaves no copy that is not zeroed.
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(MAX_HEAD_BYTES));
    loop {
        match parse(&buf)? {
            HeadOutcome::Complete { head, consumed } => {
                return Ok(Some(HeadRead {
                    head,
                    buf,
                    consumed,
                }));
            }
            HeadOutcome::Partial => {}
        }
        let Some(room) = MAX_HEAD_BYTES.checked_sub(buf.len()).filter(|r| *r > 0) else {
            return Err(WireError::HeadTooLarge);
        };
        let n = read_with_deadline(stream, deadline, &mut buf, room)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(WireError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before the request head was complete",
            )));
        }
    }
}

/// Reads exactly ONE request: the head (at most `MAX_HEAD_BYTES`), then exactly `Content-Length`
/// bytes of body. The WHOLE request must arrive within `budget`, not only each read. `budget` comes
/// from the handler and is the read timeout of the stream.
///
/// The length is checked BEFORE any memory is reserved. For a route with a body,
/// `Content-Length: 0` is `EmptyMessage`, and more than the limit of the route
/// (`BodyRule::Required { max }`) is `MessageTooLarge`. For an action `admit` gets the length: its
/// error ends the reading before the body, and what it gives goes along with the request
/// (`ReadOutcome::Request`).
///
/// Bytes that came with the head but lie beyond the body, such as a second request, are thrown away
/// and never interpreted. Nothing is read after the body.
///
/// If the connection ends before the first byte, the result is
/// `Ok(ReadOutcome::ClosedWithoutRequest)`; if it ends later, `Io(UnexpectedEof)`. If the time is
/// over, it is `Io` even without a single byte: `TimedOut` if nothing was left of the budget,
/// `WouldBlock` or `TimedOut` if the socket ended a read.
pub(crate) fn read_request<H>(
    stream: &UnixStream,
    budget: Duration,
    admit: impl FnOnce(u64) -> Result<H, WireError>,
) -> Result<ReadOutcome<H>, WireError> {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "budget comes from the handler (CONNECTION_TIMEOUT, 30 s), never from the peer"
    )]
    let deadline = Instant::now() + budget;
    let _restore = TimeoutRestore {
        stream,
        original: budget,
    };

    let Some(HeadRead {
        head,
        buf,
        consumed,
    }) = read_head(stream, deadline, parse_request_head)?
    else {
        return Ok(ReadOutcome::ClosedWithoutRequest);
    };

    let size = head.content_length;
    let hold = match head.route.body() {
        // The parser of the head has accepted only a length of 0: nothing is read, and bytes that
        // came with the head are thrown away.
        BodyRule::None => None,
        BodyRule::Action | BodyRule::Required { .. } if size == 0 => {
            return Err(WireError::EmptyMessage);
        }
        BodyRule::Required { max } if size > max => {
            return Err(WireError::MessageTooLarge { size, limit: max });
        }
        BodyRule::Required { .. } => None,
        BodyRule::Action => Some(admit(size)?),
    };
    // A length beyond the address space has no room either.
    let want = usize::try_from(size).map_err(|_| WireError::NoRoom { size, most: size })?;
    #[expect(
        clippy::indexing_slicing,
        reason = "consumed <= buf.len(): httparse counts the consumed bytes of the buffer"
    )]
    let already = &buf[consumed..];
    let body = read_body(
        stream,
        deadline,
        already,
        want,
        "connection closed before the request body was complete",
    )?;
    Ok(ReadOutcome::Request { head, body, hold })
}

/// Reads a body of exactly `want` bytes: first those from `first` that came with the head (fewer
/// than `MAX_HEAD_BYTES`), then the rest from the stream until `deadline`. It is `Zeroizing` (I-8),
/// since it can carry a secret (passphrase, recovery key, value for the secret store).
///
/// The buffer grows with the bytes that arrive (I-12): at first at most `BODY_FIRST_CAPACITY`, then
/// each time to twice its size, never above `want`. Only [`grow`] makes it grow: a read never takes
/// more than there is room for.
///
/// If memory cannot be reserved, the result is `NoRoom`; if the connection ends too early,
/// `Io(UnexpectedEof)` with the text `closed`.
fn read_body<C: ClientStream>(
    stream: C,
    deadline: Instant,
    first: &[u8],
    want: usize,
    closed: &'static str,
) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let first = first.get(..want).unwrap_or(first);
    let size = want as u64;
    let no_room = WireError::NoRoom { size, most: size };
    let mut body = Zeroizing::new(Vec::new());
    if !grow(&mut body, grown_capacity(0, want)) {
        return Err(no_room);
    }
    body.extend_from_slice(first);
    while let Some(missing) = want.checked_sub(body.len()).filter(|m| *m > 0) {
        if body.len() == body.capacity() {
            let target = grown_capacity(body.capacity(), want);
            if !grow(&mut body, target) {
                return Err(no_room);
            }
        }
        let room = body.capacity().saturating_sub(body.len());
        let n = read_with_deadline(stream, deadline, &mut body, missing.min(room))?;
        if n == 0 {
            return Err(WireError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                closed,
            )));
        }
    }
    Ok(body)
}

/// Makes `body` grow to `capacity`: it reserves a new buffer, copies into it and drops the old one,
/// which is zeroed as it falls (I-8); a `Vec` that grows by itself would leave a copy that is not
/// zeroed. `false` means that the memory cannot be reserved; `body` then stays as it was.
#[must_use]
fn grow(body: &mut Zeroizing<Vec<u8>>, capacity: usize) -> bool {
    let mut grown = Zeroizing::new(Vec::new());
    if grown.try_reserve_exact(capacity).is_err() {
        return false;
    }
    grown.extend_from_slice(body);
    *body = grown;
    true
}

/// The capacity to which a full buffer with `capacity` grows: twice as much, at least
/// `BODY_FIRST_CAPACITY`, at most `want`.
fn grown_capacity(capacity: usize, want: usize) -> usize {
    capacity
        .saturating_mul(2)
        .max(BODY_FIRST_CAPACITY)
        .min(want)
}

/// One read with the time that is left as its timeout; it adds at most `max` bytes to `into`. If no
/// time is left, it fails with `TimedOut`.
///
/// If a signal interrupts the read, it is repeated with the time that is left then: a socket with a
/// timeout reports `Interrupted` even with `SA_RESTART`.
///
/// ⛔ `max` must be at least 1, as every caller ensures: then `Ok(0)` always is the end of the
/// connection.
fn read_with_deadline<C: ClientStream>(
    mut stream: C,
    deadline: Instant,
    into: &mut Vec<u8>,
    max: usize,
) -> Result<usize, WireError> {
    // `Zeroizing` (I-8): the piece can have a token or a passphrase, and is zeroed as it falls.
    let mut chunk = Zeroizing::new(vec![0u8; max.min(4096)]);
    let n = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WireError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "the message did not arrive within its deadline",
            )));
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut chunk[..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            read => break read?,
        }
    };
    #[expect(
        clippy::indexing_slicing,
        reason = "n <= chunk.len(): the contract of Read::read"
    )]
    let piece = &chunk[..n];
    into.extend_from_slice(piece);
    Ok(n)
}

// -- Writing a response --

/// The reason phrase of a status (RFC 9110 §15); an unknown one has `Status`.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// At most this many bytes the [`DeadlineWriter`] writes in one call, so that no call takes longer
/// than the timeout that it sets for the socket.
const WRITE_PIECE: usize = 16 * 1024;

/// Writes a response to the socket with a deadline, so a client that reads slowly or not at all
/// cannot hold it up for longer. Each call writes at most [`WRITE_PIECE`] bytes, with the time that
/// is left as its timeout. If none is left, it fails with `TimedOut` and writes nothing. It also
/// fails if the timeout cannot be set.
pub(crate) struct DeadlineWriter<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineWriter<'a> {
    pub(crate) fn new(stream: &'a UnixStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }
}

impl Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the message was not taken within its deadline",
            ));
        }
        self.stream.set_write_timeout(Some(remaining))?;
        Write::write(&mut self.stream, buf.get(..WRITE_PIECE).unwrap_or(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Write::flush(&mut self.stream)
    }
}

/// Writes a complete response with JSON as its body: always with `Content-Type`, `Content-Length`
/// and `Connection: close`, and with the headers that the caller adds. The caller then closes it.
pub(crate) fn write_response(
    writer: &mut impl Write,
    status: u16,
    json: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<(), WireError> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        reason_phrase(status),
        json.len()
    );
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    // Whoever sends `Upgrade` names it in `Connection` too (RFC 9110 §7.8).
    head.push_str(
        if extra_headers.iter().any(|(name, _)| *name == "Upgrade") {
            "Connection: upgrade, close\r\n\r\n"
        } else {
            "Connection: close\r\n\r\n"
        },
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(json)?;
    writer.flush()?;
    Ok(())
}

/// Writes the head of a stream (`ai.request` with `stream: true`): `200` without a length, the
/// status of the provider in a header, and `Connection: close`. After it the body comes as it is,
/// until the end of the connection (RFC 9112 §6.3).
pub(crate) fn write_stream_head(
    writer: &mut impl Write,
    provider_status: u16,
) -> Result<(), WireError> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nGateway-Provider-Status: {provider_status}\r\nConnection: close\r\n\r\n"
    );
    writer.write_all(head.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Writes the head of an upgrade (`101`), without a body, with the headers that the caller adds
/// (for a session `Gateway-Session-Token`). After it the connection carries the named protocol.
pub(crate) fn write_upgrade_head(
    writer: &mut impl Write,
    kind: UpgradeKind,
    extra_headers: &[(&str, &str)],
) -> Result<(), WireError> {
    const STATUS: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: ";
    const CONNECTION: &str = "\r\nConnection: upgrade\r\n";
    let protocol = kind.protocol();
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "fixed texts, the name of the protocol and at most the token line of the daemon"
    )]
    let len = STATUS.len()
        + protocol.len()
        + CONNECTION.len()
        + extra_headers
            .iter()
            .map(|(name, value)| name.len() + 2 + value.len() + 2)
            .sum::<usize>()
        + 2;
    // `Zeroizing` (I-8): for a session the head has the token. The length is computed before, so
    // the buffer never grows.
    let mut head = Zeroizing::new(String::with_capacity(len));
    head.push_str(STATUS);
    head.push_str(protocol);
    head.push_str(CONNECTION);
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Writes the answer of the door to `CONNECT` (`200`), without `Content-Length` and without
/// `Transfer-Encoding` (RFC 9110 §9.3.6). After it the connection carries the tunnel.
pub(crate) fn write_connect_head(writer: &mut impl Write) -> Result<(), WireError> {
    writer.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    writer.flush()?;
    Ok(())
}

// -- The side of the client (CLI: stop, reload, kill-switch on, run) --

/// Writes `POST /action/execute` with JSON as its body, for `stop` and `reload`.
pub(crate) fn send_request(writer: &mut impl Write, json: &[u8]) -> Result<(), WireError> {
    let head = format!(
        "POST {ACTION_EXECUTE_PATH} HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json.len()
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(json)?;
    writer.flush()?;
    Ok(())
}

/// Writes `POST /admin/kill-switch/trigger` without a body: the CLI triggers the kill switch
/// through the gateway that runs.
pub(crate) fn send_kill_switch_trigger(writer: &mut impl Write) -> Result<(), WireError> {
    let head = format!(
        "POST {KILL_SWITCH_TRIGGER_PATH} HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n"
    );
    writer.write_all(head.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Writes `GET /admin/door` without a body: `gateway run` asks on which port the door listens.
pub(crate) fn send_door_query(writer: &mut impl Write) -> Result<(), WireError> {
    send_query(writer, DOOR_SHOW_PATH)
}

/// Writes `GET /status` without a body: `gateway status` and `gateway list` ask for the kill
/// switch.
pub(crate) fn send_status_query(writer: &mut impl Write) -> Result<(), WireError> {
    send_query(writer, STATUS_PATH)
}

/// Writes `GET <path>` without a body.
fn send_query(writer: &mut impl Write, path: &str) -> Result<(), WireError> {
    let head = format!("GET {path} HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n");
    writer.write_all(head.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Reads a response of the daemon: the status and the body, which has exactly `Content-Length`
/// bytes; the responses that the CLI reads always have a length. The limits are `MAX_HEAD_BYTES`
/// and `MAX_MESSAGE_SIZE`.
///
/// The WHOLE response must arrive until `deadline`; otherwise the result is `Io(TimedOut)`. If the
/// timeout cannot be set, that is `Io` too.
pub(crate) fn read_response<C: ClientStream>(
    stream: C,
    deadline: Instant,
) -> Result<(u16, Vec<u8>), WireError> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "pos + 4 <= buf.len(): windows(4) gives pos <= buf.len() - 4"
            )]
            let end = pos + 4;
            break end;
        }
        let Some(room) = MAX_HEAD_BYTES.checked_sub(buf.len()).filter(|r| *r > 0) else {
            return Err(WireError::HeadTooLarge);
        };
        let n = read_with_deadline(stream, deadline, &mut buf, room)?;
        if n == 0 {
            return Err(WireError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before the response head was complete",
            )));
        }
    };
    #[expect(
        clippy::indexing_slicing,
        reason = "head_end <= buf.len(): the end of the empty line from windows(4)"
    )]
    let head = &buf[..head_end];
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut headers);
    let consumed = match resp.parse(head) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Err(WireError::HeadInvalid("partial")),
        Err(httparse::Error::TooManyHeaders) => return Err(WireError::TooManyHeaders),
        Err(_) => return Err(WireError::HeadInvalid("syntax")),
    };
    let status = resp.code.ok_or(WireError::HeadInvalid("status"))?;
    let mut content_length: Option<u64> = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(WireError::LengthConflict);
            }
            content_length = Some(parse_content_length(h.value)?);
        }
    }
    let content_length = content_length.ok_or(WireError::LengthMissing)?;
    if content_length > u64::from(MAX_MESSAGE_SIZE) {
        return Err(WireError::MessageTooLarge {
            size: content_length,
            limit: u64::from(MAX_MESSAGE_SIZE),
        });
    }
    let want = content_length as usize;
    #[expect(
        clippy::indexing_slicing,
        reason = "consumed <= head.len() <= buf.len(): httparse counts the consumed bytes of the head"
    )]
    let already = &buf[consumed..];
    let mut body = read_body(
        stream,
        deadline,
        already,
        want,
        "connection closed before the response body was complete",
    )?;
    // These responses have no secret, so the body leaves the zeroing buffer as a plain `Vec`.
    Ok((status, std::mem::take(&mut *body)))
}

// -- Tests --

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
