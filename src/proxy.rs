// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// The connections of the daemon at its socket: the shared state, the handler of a connection and
// the dispatch to the routes and actions.
//
// One request per connection: read the UID of the peer, read, parse, check, route, answer. After
// the answer the connection closes (no pipelining). Every error of a request gives a ProxyResponse.
//
// Nothing here writes to the output directly, in the child modules neither: every line goes through
// `state.output`, the output of the daemon (`report.rs`); `clippy.toml` bars the macros of the
// direct way.
#![deny(clippy::disallowed_macros)]

use std::io::{PipeReader, PipeWriter};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, EventKind, KeyedChain, RequestBuffer};
use crate::caller::{Caller, Connections};
use crate::config::{CheckedConfig, ProviderDescriptor, ProviderRequest};
use crate::connector_ai::{ai_request, AiConnectorError, AiRequestParams};
#[cfg(feature = "mock-connector")]
use crate::connector_mock::{mock_request, MockConnectorError, MockRequestParams};
use crate::decision::{decide, Decision, GatewayCtx, ReasonCode, TunnelAsk};
use crate::egress::EgressResponse;
use crate::kill_switch::{self, KillSwitch};
use crate::listener::{format_peer_uid, peer_pid, peer_uid};
use crate::policy::ShownPolicyHash;
use crate::policy_schema::Policy;
use crate::proxy_schema::{
    parse_request, AiProxyRequest, DeniedCode, ErrorCode, ParsedRequest, ProxyResponse,
    SchemaError, TunnelRequest,
};
use crate::rate_limiter::{runtime_exceeds_limit, RateCounters};
use crate::secret_store::FileSecretStore;
use crate::wire::{
    read_request, write_response, write_upgrade_head, AdminRoute, ClientStream, DeadlineWriter,
    ReadOutcome, Route, SessionToken, UpgradeKind, WireError, MAX_MESSAGE_SIZE,
};
use zeroize::Zeroizing;

// -- The child modules --
//
// One file per task. A child sees the private items of this file through `use super::*`; what this
// file, another child or a cell needs of it is `pub(super)` there, in its inner modules
// `pub(in crate::proxy)`. Both end at `proxy`.

#[path = "proxy_accept.rs"]
mod accept;
#[path = "proxy_admin_routes.rs"]
mod admin_routes;
#[path = "proxy_ai_routes.rs"]
mod ai_routes;
#[path = "proxy_booking.rs"]
mod booking;
#[path = "proxy_reload.rs"]
mod reload;
#[path = "proxy_secret_routes.rs"]
mod secret_routes;
#[path = "proxy_session.rs"]
mod session;
#[path = "proxy_signal.rs"]
mod signal;
#[path = "proxy_tunnel.rs"]
mod tunnel;

pub(crate) use accept::{
    accept_loop, accept_or_wait, accept_until, drain_connections, send_limit_reject,
    spawn_connection, ConnectionGuard, DrainEnd, ShutdownFlag, ShutdownReason,
};
use accept::{BodyHold, BodyRoom};
pub(crate) use reload::KillSwitchReloader;
pub(crate) use session::SessionGranted;
pub(crate) use signal::install_signal_handler;
pub(crate) use tunnel::{serve_door_tunnel, DOOR_SUBJECT_ID};

use admin_routes::{
    admin_listing_files, handle_audit_archives, handle_audit_fingerprint, handle_audit_query,
    handle_audit_rotate, handle_audit_verify, handle_door_show, handle_kill_switch_toggle,
    handle_policy_confirm, handle_policy_hash, handle_policy_show, handle_policy_validate,
    handle_provider_list, handle_provider_preview, handle_status, load_policy_file,
    PolicyFileError,
};
use ai_routes::{handle_ai_stream, route_request};
use booking::{
    audit_failure_stop, audit_proxy_deny, book_proxy_deny, merge_chain_from_disk, merge_temp_audit,
    persist_audit, report_refusal_cause, StopCause, LOCK_FAILED_SENTENCE, PERSIST_FAILED_SENTENCE,
    PREMERGE_NOT_COMPLETED,
};
#[cfg(test)]
use reload::inert_fixture;
use reload::{handle_reload, reload_kill_switch, reload_policy, PolicyReloadOutcome};
use session::{authorize_session, serve_session_lease, unlock_body, with_held_session, Bearer};
use tunnel::handle_tunnel;

/// The deadline of a read or write per connection, at the socket and at the door. A client that
/// connects but never sends, or very slowly (slowloris), does not block its thread for ever. At the
/// socket it also counts for the whole answer, from its first byte on. 30 seconds are generous for
/// local connections (Unix socket, 127.0.0.1).
pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the graceful shutdown waits for open connections. After that it is a forced one: the
/// accept loop of socket or door returns `DrainEnd::Forced`, and `cli_boot_run.rs::boot_rt2_serve`
/// names this deadline in the detail of GATEWAY_STOPPED.
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

// -- The shared state --

/// What decisions are made under: the config of the providers and the policy, both only as proof
/// that they have passed the rule of consistency, the policy with the counters of its capabilities
/// and its hash, and the generation of the activation.
///
/// ⛔ THEY BELONG TOGETHER; the way of a decision needs that. The hash of the policy is in every
/// record of a decision and names the policy under which it was made, and a running tunnel or
/// stream compares the generation. If the fields were kept apart, a request could read them from
/// different states. The hash comes from the policy itself (`CheckedPolicy::hash`), so it cannot
/// name another policy than the one under which the decision is made.
pub(crate) struct ActivePolicy {
    /// The config of the providers and the policy, only as proof of the rule of consistency
    /// (`cli_util::ConsistentConfigPolicy::certify`): there are never values here that this check
    /// has not seen. The reload reads `config.toml` together with `policy.json` and swaps both as
    /// ONE unit, so a request sees providers and policy of the same state, and the gates of the
    /// start run against the config of the file.
    pub(crate) checked: crate::cli_util::ConsistentConfigPolicy,
    /// Counts the activations: 0 at the start, one more with every reload that activates a policy.
    ///
    /// ⛔ A RUNNING tunnel or stream compares it and ends when the policy has changed. Otherwise a
    /// stricter policy would have no effect on an open connection as long as it stands.
    pub(crate) generation: u64,
}

pub(crate) use active_slot::ActiveSlot;

/// A module of its own for the slot of [`ActivePolicy`]: that makes its lock private in the rest of
/// `proxy` too. It is read only as a snapshot through [`ProxyState::active`] and replaced only
/// through [`ProxyState::swap_active`]; both are here. In the test build fixtures change it with
/// `get_mut_for_test` as long as nobody shares it.
mod active_slot {
    use std::sync::{Arc, RwLock};

    use super::{ActivePolicy, ProxyState};

    /// The slot of what is in force, which a reload can swap. Every access holds the lock only for
    /// the clone of the `Arc` or for the swap.
    pub(crate) struct ActiveSlot(RwLock<Arc<ActivePolicy>>);

    impl ActiveSlot {
        /// The slot with `active` in it.
        pub(crate) fn new(active: ActivePolicy) -> Self {
            Self(RwLock::new(Arc::new(active)))
        }

        /// For fixtures: the content of a slot that nobody shares yet, to change it. It takes no
        /// lock, since `&mut self` proves that nobody else has it. `None` as soon as a snapshot
        /// shares the content.
        #[cfg(test)]
        pub(super) fn get_mut_for_test(&mut self) -> Option<&mut ActivePolicy> {
            Arc::get_mut(self.0.get_mut().unwrap_or_else(|e| e.into_inner()))
        }
    }

    impl ProxyState {
        /// A snapshot of what is in force.
        ///
        /// ⛔ Take it ONCE per request and keep it to the end: the decision and what is done after
        /// it must see the same state. `POLICY_SPEC` §12 demands the same for a stream, where the
        /// permission falls BEFORE the first byte is sent and not somewhere in between.
        ///
        /// ⛔ The lock of the slot (`ActiveSlot`) is held ONLY for the clone of the `Arc` and
        /// released at once, so it is NEVER held together with the mutex of the chain or the flock
        /// of the audit. The order of the locks, mutex, then flock (`INVARIANTS` I-41), stays as it
        /// is.
        ///
        /// A poisoned lock does not stop it (`into_inner`), as everywhere here: it must not block
        /// the way of the kill switch.
        pub(crate) fn active(&self) -> Arc<ActivePolicy> {
            Arc::clone(&self.active.0.read().unwrap_or_else(|e| e.into_inner()))
        }

        /// Replaces what is in force; in the program this is the only place that writes to the
        /// slot.
        ///
        /// ⛔ Running requests keep their snapshot (an `Arc` of their own); the new policy is in
        /// force for NEW requests. An open tunnel or stream notices the change by
        /// [`ActivePolicy::generation`].
        pub(super) fn swap_active(&self, next: ActivePolicy) {
            let mut slot = self.active.0.write().unwrap_or_else(|e| e.into_inner());
            *slot = Arc::new(next);
        }

        /// [`ProxyState::swap_active`] for the cells of other modules.
        #[cfg(test)]
        pub(crate) fn swap_active_for_test(&self, next: ActivePolicy) {
            self.swap_active(next);
        }
    }
}

/// The state of the daemon, built at its start and shared by all threads of connections through an
/// `Arc`.
///
/// Every field is Send and Sync; the compiler checks that at `_AssertSendSync`.
pub(crate) struct ProxyState {
    /// A reload can swap it while the daemon runs; the program reads it only as a snapshot through
    /// [`ProxyState::active`].
    ///
    /// ⛔ A request MUST work with ONE state from beginning to end: it takes the snapshot once. The
    /// order of the steps in the request ensures that, not a type.
    pub(crate) active: ActiveSlot,
    pub(crate) kill_switch: KillSwitch,
    pub(crate) secret_store: FileSecretStore,
    /// The key of the secret store, from the start (I2). Its bytes have a fixed address, and I2
    /// locks them in memory, best effort (I-45 (b)). No field of the daemon holds a passphrase.
    pub(crate) store_key: crate::key_root::StoreKey,
    /// The chain of the daemon, with its key since the start (`cli_boot.rs::boot_i4_audit`); the
    /// buffers of the requests are `RequestBuffer`.
    pub(crate) audit: Mutex<KeyedChain>,
    /// The file of the audit, where the chain is saved at the end of every request.
    pub(crate) audit_path: std::path::PathBuf,
    pub(crate) ks_reloader: KillSwitchReloader,
    /// The shutdown flag. Stage 4 of I-3 sets it when the audit cannot be saved (fail-closed); it
    /// is shared with the signal monitor and the accept loops of socket and door.
    pub(crate) shutdown: Arc<ShutdownFlag>,
    /// Where the running daemon writes: the queue of its output (`report::DaemonOutput`, built in
    /// RT1). No thread of the daemon waits for a reader, except in the hook of a panic. Cells hand
    /// in a collector or the direct way.
    pub(crate) output: crate::report::Sink,
    /// The numbers of the connections since the start, one count for socket and door.
    pub(crate) connections: Connections,
    /// The administration over the socket: the signing key, the root file, the lease of the
    /// session, and what is bound (since the start or the last change of the port).
    pub(crate) admin: AdminState,
    /// The gate for mock providers of the build with that feature (I3, `--allow-mock`). The reload
    /// keeps it too: it activates a config with mock providers only if the start has allowed them;
    /// otherwise the reload would be the weaker way.
    #[cfg(feature = "mock-connector")]
    pub(crate) allow_mock: bool,
}

// Compiles only if every field is Send and Sync.
const _: () = {
    struct _AssertSendSync
    where
        ProxyState: Send + Sync;
};

/// The state of the administration: the signing key of the kill switch (I-45 (a); it stays in the
/// process), the ONE lease of a session with the root file that the unlocking opens (which is not
/// secret), the source of tokens and salts, the way to write `key_root.bin`, what is bound with the
/// change of the door, and the notes about certificates and keys of the providers.
///
/// It is a type of its own, so every fixture needs one line for it.
pub(crate) struct AdminState {
    /// The directory of the state files (the intent, kill_switch.json, its .sig, key_root.bin).
    state_dir: PathBuf,
    /// `ZeroizeOnDrop` (the feature `zeroize` of dalek, asserted in
    /// `cli_boot.rs::boot_i6_kill_switch`). After the `ProxyState` is built, its 32 bytes are
    /// locked in memory like the key of the secret store (I-45 (b)).
    pub(crate) ks_signing: ed25519_dalek::SigningKey,
    /// The lease and the root file under ONE lock: opening a session and replacing the root file
    /// exclude each other.
    session: Mutex<SessionSlot>,
    /// Draws the tokens of sessions and the salts of new hulls: in the program always
    /// `RandomSource::os`; only cells set another source.
    random: crate::secret_store::RandomSource,
    /// Writes `key_root.bin`: in the program always `persist.rs::atomic_write`; only cells set
    /// another way.
    write_root: fn(&std::path::Path, &[u8]) -> Result<(), crate::persist::WriteError>,
    /// What is bound, and the listener of a change of the door until its accept loop takes it,
    /// under ONE lock: the port counts as bound once its listener is handed over.
    ///
    /// `GET /admin/policy` compares the file of the config with what is bound, `GET /admin/door`
    /// names its port, and `POST /admin/door/token` demands that the files name that port.
    door: Mutex<DoorSlot>,
    /// The notes about certificates: for each provider whose last request through the secret store
    /// failed at the pin, the generation and the hash of the policy under which that happened
    /// ([`AdminState::note_pin`]). A successful pin removes it ([`AdminState::pin_confirmed`]).
    ///
    /// They live in the process: after a restart the next such request sets them again.
    /// `GET /admin/providers` names the providers that have one under the hash of the policy in
    /// force.
    certificates: Mutex<std::collections::BTreeMap<String, (u64, String)>>,
    /// The notes about keys: for each provider whose key the last request through the secret store
    /// could not load, the reason ([`AdminState::note_key`]).
    ///
    /// They live in the process like the notes about certificates but hold under every policy,
    /// since the secret store does not depend on it. `GET /admin/providers` names these providers.
    keys: Mutex<std::collections::BTreeMap<String, KeyFault>>,
    /// Held by whoever checks the archives or the chain on disk ([`AdminState::one_check`]).
    check: Mutex<()>,
}

/// What the lock of the door guards.
struct DoorSlot {
    /// The group of the socket since the start, the port of the door since the start or the last
    /// change.
    bound: crate::cli_util::Bound,
    /// The listener of the last change, until the accept loop of the door takes it.
    moved: Option<crate::listener::DoorListener>,
}

/// What the lock of the session guards.
struct SessionSlot {
    /// The one lease (V1 has one administrator). `None` means locked.
    lease: Option<SessionLease>,
    /// The root file whose hull of the passphrase the unlocking opens: at first that of the start,
    /// and after a route has changed the passphrase or replaced the recovery key the one it has
    /// written. Otherwise the unlocking would compare two different keys or accept the old
    /// passphrase.
    key_root: crate::key_root::RootFile,
}

/// An unlocked session. The token belongs to the connection that has presented the passphrase; when
/// that connection ends, the lease ends. There is no timer.
///
/// It has no UID: every route behind the gate of the session is behind the gate for the UID of the
/// daemon already (`Route::Admin`, `authorize_admin`), and comparing it a second time would never
/// be false.
struct SessionLease {
    token: SessionToken,
}

impl AdminState {
    pub(crate) fn new(
        state_dir: PathBuf,
        ks_signing: ed25519_dalek::SigningKey,
        key_root: crate::key_root::RootFile,
        bound: crate::cli_util::Bound,
    ) -> Self {
        Self {
            state_dir,
            ks_signing,
            session: Mutex::new(SessionSlot {
                lease: None,
                key_root,
            }),
            random: crate::secret_store::RandomSource::os(),
            write_root: crate::persist::atomic_write,
            door: Mutex::new(DoorSlot { bound, moved: None }),
            certificates: Mutex::new(std::collections::BTreeMap::new()),
            keys: Mutex::new(std::collections::BTreeMap::new()),
            check: Mutex::new(()),
        }
    }

    /// Waits until no other check reads the archives or the chain, and holds that place until the
    /// returned value is dropped. Without it as many scans could run at once as connections are
    /// open.
    ///
    /// ⛔ The ORDER of the locks: take it before the mutex of the chain and the flock of the audit,
    /// never under one of them, or the kill switch would have to wait for the scan.
    fn one_check(&self) -> std::sync::MutexGuard<'_, ()> {
        self.check.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// For cells that check neither the kill switch nor a session: THE SAME directory and the same
    /// seed of the key as in `inert_fixture` (so reloader and signer fit together), a root file
    /// that no passphrase opens, no lease, and a start without a group of the socket and without a
    /// door.
    ///
    /// ⛔ FIXTURE TRAP: the whole process shares that directory, and nobody may change it: switching
    /// the kill switch there would disturb every such reloader. Cells that check the kill switch or
    /// a session build `admin_proxy_state` (with a directory of their own, that of the audit file,
    /// as in the daemon).
    #[cfg(test)]
    pub(crate) fn inert_for_test() -> Self {
        Self::new(
            inert_fixture().0.clone(),
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
            crate::key_root::RootFile::unopenable_for_test(),
            crate::cli_util::Bound::of(&crate::config::GatewayConfig {
                socket_group: None,
                door_port: None,
                providers: Vec::new(),
            }),
        )
    }

    /// Whether a session is open, for the status; the authorization itself goes through
    /// `authorize_session`.
    fn unlocked(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lease
            .is_some()
    }

    /// A copy of the root file that the unlocking opens. The key is derived from it without the
    /// lock, so Argon2 never holds the lock of the session.
    fn key_root_now(&self) -> crate::key_root::RootFile {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .key_root
            .clone()
    }

    /// What is bound: the group of the socket since the start, the port of the door since the start
    /// or the last change.
    fn bound(&self) -> crate::cli_util::Bound {
        self.door
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bound
            .clone()
    }

    /// Hands the listener of a change to the accept loop of the door; from now on its port counts
    /// as bound. One that has not been taken yet is dropped and frees its port.
    fn move_door(&self, listener: crate::listener::DoorListener) {
        let mut slot = self.door.lock().unwrap_or_else(|e| e.into_inner());
        slot.bound.door_moved(listener.port());
        slot.moved = Some(listener);
    }

    /// The listener of a change if one is waiting, for the accept loop of the door (`door.rs`).
    pub(crate) fn take_moved_door(&self) -> Option<crate::listener::DoorListener> {
        self.door
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .moved
            .take()
    }

    /// [`AdminState::move_door`] for the cells of other modules.
    #[cfg(test)]
    pub(crate) fn move_door_for_test(&self, listener: crate::listener::DoorListener) {
        self.move_door(listener);
    }

    /// Notes what a request to `provider` has learnt about the pin of its certificate, under the
    /// `generation` and `policy_hash` of its snapshot: if the pin failed, the provider gets a note
    /// under that state; if it held, the note is removed.
    ///
    /// A note from a later generation stays as it is: a request keeps its snapshot to the end,
    /// across a reload too.
    fn note_pin(&self, provider: &str, (generation, policy_hash): (u64, &str), seen: PinSeen) {
        let mut notes = self.certificates.lock().unwrap_or_else(|e| e.into_inner());
        if notes
            .get(provider)
            .is_some_and(|(noted, _)| generation < *noted)
        {
            return;
        }
        match seen {
            PinSeen::Mismatch => {
                notes.insert(provider.to_owned(), (generation, policy_hash.to_owned()));
            }
            PinSeen::Held => {
                notes.remove(provider);
            }
        }
    }

    /// The operator has set a pin for `provider`, or it was set already
    /// (`POST /admin/providers/pin`): the note is removed. If the next request through the secret
    /// store fails at the pin again, it sets it anew.
    fn pin_confirmed(&self, provider: &str) {
        self.certificates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(provider);
    }

    /// The providers with a note under the hash `policy_hash`, in the order of their names.
    fn certificates_changed_under(&self, policy_hash: &str) -> Vec<String> {
        self.certificates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, (_, hash))| hash.as_str() == policy_hash)
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Notes how loading the key of `provider` ended: if it was loaded, the note is removed,
    /// otherwise it says why. An error of the chain (`SecretStoreError::Audit`) says nothing about
    /// the key, and the note stays as it is.
    ///
    /// ⛔ Call it only under the lock of the chain (`ProxyState::audit`). Saving a key holds that
    /// lock too; without it an earlier failure could overtake the saving.
    fn note_key<T>(
        &self,
        provider: &str,
        loaded: &Result<T, crate::secret_store::SecretStoreError>,
    ) {
        use crate::secret_store::SecretStoreError;
        let fault = match loaded {
            Ok(_) => return self.key_in_place(provider),
            Err(SecretStoreError::Audit(_)) => return,
            Err(SecretStoreError::NotFound(name)) => KeyFault::Missing(name.clone()),
            Err(_) => KeyFault::Vault,
        };
        self.keys_noted().insert(provider.to_owned(), fault);
    }

    /// The key of `provider` is in the secret store, just loaded or stored together with the
    /// provider (`POST /admin/providers/add`): its note is removed.
    fn key_in_place(&self, provider: &str) {
        self.keys_noted().remove(provider);
    }

    /// The secret store has taken a value under `name` (`POST /admin/secret/set`), so it could be
    /// read. The notes that missed this key are removed, and all that were about the store itself.
    fn key_stored(&self, name: &str) {
        self.keys_noted()
            .retain(|_, fault| matches!(fault, KeyFault::Missing(missing) if missing != name));
    }

    /// Whether the key of `provider` could not be loaded the last time.
    fn key_fails(&self, provider: &str) -> bool {
        self.keys_noted().contains_key(provider)
    }

    /// The notes about keys, under their lock.
    fn keys_noted(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, KeyFault>> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Why a key could not be loaded from the secret store.
enum KeyFault {
    /// The store has no key of this name.
    Missing(String),
    /// The store itself could not be read.
    Vault,
}

/// What a request has learnt about the pin of the certificate of its provider.
enum PinSeen {
    /// The certificate matched no pin of the entry.
    Mismatch,
    /// The provider has answered, so the certificate passed the pin.
    Held,
}

/// Notes what a request through the secret store to `provider`, under the snapshot `active`, has
/// learnt about the pin of the certificate ([`AdminState::note_pin`]).
/// - It failed at the pin: the provider gets a note.
/// - The provider has answered (`Ok`, or an answer above the limit, `ResponseTooLarge`): the pin
///   held, and the note is removed.
/// - Every other end leaves the note as it is.
fn note_certificate<T>(
    admin: &AdminState,
    provider: &str,
    active: &ActivePolicy,
    outcome: &Result<T, AiConnectorError>,
) {
    let seen = match outcome {
        Err(AiConnectorError::CertificateChanged) => PinSeen::Mismatch,
        Ok(_) | Err(AiConnectorError::ResponseTooLarge { .. }) => PinSeen::Held,
        Err(_) => return,
    };
    let in_force = (active.generation, active.checked.checked_policy().hash());
    admin.note_pin(provider, in_force, seen);
}

// -- The handler of a connection --

/// The handler of a connection: reads one request, handles it and writes the answer.
/// 1. Sets the deadline of reads and writes. It also is the time for the whole request (the budget
///    of `read_request`) and for the whole answer, from its first byte on.
/// 2. `peer_uid`: the identity from the kernel (SO_PEERCRED).
/// 3. `read_request`: the head and the body, with their limits BEFORE anything is allocated; `room`
///    is the memory that all large bodies share.
/// 4. A route of the administration goes to its handler (`serve_admin_route`); an action is parsed
///    (`parse_request`) and goes to its own (`dispatch_action`).
/// 5. `send_response`: the answer, with `Connection: close`.
///
/// A connection without a single byte (the check of the CLI whether the daemon lives) ends after
/// step 3, without an answer and without a record (`Handled::NoRequest`).
///
/// The stream closes when this fn returns (its drop). If the answer cannot be written, the
/// connection is gone, and nothing can mend that.
fn handle_connection(stream: UnixStream, state: Arc<ProxyState>, room: &BodyRoom) {
    handle_connection_with_timeout(stream, CONNECTION_TIMEOUT, &state, room);
}

/// How a request ended, for the handler of the connection.
enum Handled {
    /// The handler sends this answer.
    Respond(ProxyResponse),
    /// A tunnel or the stream of an ai.request: its own way has written the head, pumped the bytes
    /// and booked. The connection carried raw bytes, and the handler must send NOTHING more.
    TunnelDone,
    /// There was no request: the other side closed before the first byte (the check of the CLI
    /// whether the daemon lives). Nothing is sent and nothing booked.
    NoRequest,
    /// The lease of a session: `101` was sent, the connection WAS the session and has ended, and
    /// SESSION_UNLOCKED and SESSION_LOCKED are booked, or the head could not be written. The
    /// handler must send NOTHING more.
    SessionDone,
}

/// The core of [`handle_connection`]; the deadline is handed in, so cells can use a shorter one.
fn handle_connection_with_timeout(
    stream: UnixStream,
    timeout: Duration,
    state: &ProxyState,
    room: &BodyRoom,
) {
    // EVERY way ends at THE SAME `persist_audit` at the end of this fn: there is no early return
    // and no branch that leads past it.
    let handled = if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        // The UID has not been read yet, so the id is "unknown".
        audit_proxy_deny(
            state,
            "unknown",
            AuditReason::TimeoutSetupFailed,
            "failed to set connection timeout",
        );
        Handled::Respond(ProxyResponse::error(
            ErrorCode::InternalError,
            "failed to set connection timeout",
        ))
    } else {
        process_request(&stream, state, timeout, room)
    };

    match handled {
        Handled::Respond(ref response) => {
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "timeout is CONNECTION_TIMEOUT (30 s) of the handler"
            )]
            let deadline = std::time::Instant::now() + timeout;
            let writer = DeadlineWriter::new(&stream, deadline);
            if let Err(e) = send_response(writer, response) {
                e.report(&state.output);
            }
        }
        Handled::TunnelDone => {}
        Handled::NoRequest => {}
        Handled::SessionDone => {}
    }
    // I-3: the audit is on disk, at ONE place for EVERY way. For an error before any route this is
    // the only save; a way that has saved already (such as route_request, handle_shutdown) has
    // nothing new here.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
}

/// Sends a ProxyResponse over HTTP: the status from `ProxyResponse::http_status`, the JSON as the
/// body, always `Connection: close`, and the header that its code demands
/// (`ProxyResponse::required_header`).
///
/// If the answer is larger than MAX_MESSAGE_SIZE, an error is sent instead. An error in writing
/// goes back to the caller as a value, who reports it ([`ResponseWriteFailed::report`]).
fn send_response(
    mut stream: impl std::io::Write,
    response: &ProxyResponse,
) -> Result<(), ResponseWriteFailed> {
    let bytes = response.to_bytes();

    if bytes.len() > MAX_MESSAGE_SIZE as usize {
        // Above the limit of the wire: an error instead of a cut answer.
        let error = ProxyResponse::error(
            ErrorCode::ResponseTooLarge,
            format!(
                "response {} bytes exceeds wire limit of {} bytes",
                bytes.len(),
                MAX_MESSAGE_SIZE
            ),
        );
        return write_response(&mut stream, error.http_status(), &error.to_bytes(), &[])
            .map_err(ResponseWriteFailed::Oversized);
    }

    write_response(
        &mut stream,
        response.http_status(),
        &bytes,
        response.required_header().as_slice(),
    )
    .map_err(ResponseWriteFailed::Response)
}

/// An answer that could not be written, with its error. `Oversized`: it was the error sent instead
/// of an answer that was too large.
enum ResponseWriteFailed {
    Oversized(WireError),
    Response(WireError),
}

impl ResponseWriteFailed {
    /// Reports the failure as a warning to `output`.
    fn report(&self, output: &crate::report::Sink) {
        match self {
            Self::Oversized(e) => output.diag(format_args!(
                "warning: response write failed (oversized): {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )),
            Self::Response(e) => output.diag(format_args!(
                "warning: response write failed: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )),
        }
    }
}

/// The ONE check of the rights for the administration: only the UID of the daemon may shut it down,
/// reload it and use the routes behind `Route::Admin`; `true` means authorized. The two actions
/// call it, and `authorize_admin` for the routes. A second comparison elsewhere would be a second
/// door.
fn authorize_daemon_uid(peer_uid: u32) -> bool {
    let daemon_uid = crate::cli_util::process_uid();
    peer_uid == daemon_uid
}

// -- The routes of the administration --

/// The check of the rights for the routes of the administration: only the UID of the daemon, by the
/// same fn as for shutdown and reload. The dispatcher calls it exactly ONCE per request, at the
/// type of the route (`Route::Admin`), BEFORE any handler.
///
/// Another UID gives a record with `action`, `UID_MISMATCH` and the program that asked (`who`), and
/// `denied` 403 (`AdminDenied`).
fn authorize_admin(
    uid: u32,
    subject_id: &str,
    action: &str,
    who: &dyn Fn() -> Caller,
    state: &ProxyState,
) -> Result<(), ProxyResponse> {
    if authorize_daemon_uid(uid) {
        return Ok(());
    }
    let detail = who().behind(FOREIGN_UID);
    book_proxy_deny(state, subject_id, action, AuditReason::UidMismatch, &detail);
    Err(ProxyResponse::denied(DeniedCode::AdminDenied, FOREIGN_UID))
}

/// The sentence of a refusal because the other end runs under another account than the daemon.
const FOREIGN_UID: &str = "peer UID does not match daemon UID";

/// The file of the policy, next to that of the audit: the ONE place of this path in the daemon, for
/// the reload and the routes that read it.
fn policy_file_path(state: &ProxyState) -> std::path::PathBuf {
    state
        .audit_path
        .with_file_name(crate::cli_util::POLICY_FILE)
}

/// The file of the config, next to that of the audit: the ONE place of this path in the daemon, for
/// the reload and the routes that read it.
fn config_file_path(state: &ProxyState) -> std::path::PathBuf {
    state
        .audit_path
        .with_file_name(crate::cli_util::CONFIG_FILE)
}

/// The folder of the archives of a rotation in the home: the same as for the rotation at the cap
/// and for the CLI (`cli_util::AUDIT_ARCHIVE_DIR`). No request can name another path.
fn audit_archive_dir(state: &ProxyState) -> std::path::PathBuf {
    state
        .admin
        .state_dir
        .join(crate::cli_util::AUDIT_ARCHIVE_DIR)
}

/// What a read with a deadline gave: bytes, the end, a tick without data, or an error.
enum ReadTick {
    Data(usize),
    Eof,
    /// The deadline passed without a byte, or a signal interrupted the read.
    Idle,
    Failed,
}

/// Sorts the result of a read, for the lease and the pump of a tunnel. A tick without data is
/// `TimedOut` and `WouldBlock` (the deadline without a byte), and `Interrupted` too: a socket with
/// a deadline reports EINTR for a read that a signal or the stopping of the process interrupts,
/// with `SA_RESTART` too (signal(7)).
fn read_tick(read: std::io::Result<usize>) -> ReadTick {
    match read {
        Ok(0) => ReadTick::Eof,
        Ok(n) => ReadTick::Data(n),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted
            ) =>
        {
            ReadTick::Idle
        }
        Err(_) => ReadTick::Failed,
    }
}

/// The handler of `gateway.shutdown`.
///
/// Only the UID of the daemon is authorized. That is enough because the same account can stop the
/// daemon with SIGTERM anyway. The policy is not asked: stopping the daemon is no action under it,
/// as SIGTERM is none.
///
/// If it is allowed:
/// 1. `GATEWAY_SHUTDOWN_REQUESTED` is booked.
/// 2. `persist_audit`: the record is on disk BEFORE the shutdown begins.
/// 3. The shutdown is set with the reason `ShutdownReason::WireShutdown`; an earlier reason stays.
/// 4. The handler of the connection sends the answer `ok`.
/// 5. The accept loops see the flag at their next turn, drain the connections, and
///    `GATEWAY_STOPPED` follows.
///
/// If it is denied:
/// 1. `SHUTDOWN_DENIED` is booked.
/// 2. `persist_audit`: the attempt is on disk at once.
/// 3. The answer is `denied`, and the daemon goes on.
///
/// Both records name the program by `caller`: the stop needs no passphrase, so no record of an
/// unlocking does.
///
/// `active` is the snapshot of the connection (from `process_request`). Its hash is CONTEXT in the
/// record and not the ground of the decision.
fn handle_shutdown(
    peer_uid: u32,
    subject_id: &str,
    caller: &Caller,
    state: &ProxyState,
    active: &ActivePolicy,
) -> ProxyResponse {
    let allowed = authorize_daemon_uid(peer_uid);
    book_shutdown_request(state, active, subject_id, caller, allowed);
    // The audit is on disk BEFORE the shutdown begins. If persist_audit fails, it sets the reason
    // AuditFailure itself (stage 4 of I-3), and the daemon stops all the same.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
    if !allowed {
        return ProxyResponse::denied(DeniedCode::ShutdownDenied, "unauthorized: UID mismatch");
    }
    state.shutdown.trigger(ShutdownReason::WireShutdown);
    ProxyResponse::ok(200, serde_json::json!({"shutdown": "initiated"}))
}

/// Books the request to shut down, allowed or denied. If appending fails, stage 4 of I-3 runs with
/// the reason AuditFailure. It stays on the allowed way too, since the first reason counts; there
/// it only fails if the chain is wedged, above the limit for loading, or out of numbers, because
/// the event is exempt from the cap.
fn book_shutdown_request(
    state: &ProxyState,
    active: &ActivePolicy,
    subject_id: &str,
    caller: &Caller,
    allowed: bool,
) {
    let (event_kind, decision, reason_code, sentence, context) = if allowed {
        (
            EventKind::GatewayShutdownRequested,
            AuditDecision::Allow,
            AuditReason::UidMatch,
            "shutdown requested via UDS",
            "GATEWAY_SHUTDOWN_REQUESTED append",
        )
    } else {
        (
            EventKind::ShutdownDenied,
            AuditDecision::Deny,
            AuditReason::UidMismatch,
            FOREIGN_UID,
            "SHUTDOWN_DENIED append",
        )
    };
    let detail = &caller.behind(sentence);
    let append_err = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind,
                policy_hash: active.checked.checked_policy().hash(),
                subject_id,
                action: "gateway.shutdown",
                decision,
                reason_code,
                detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .err()
    }; // The mutex is free BEFORE the stop (not reentrant).
    if let Some(e) = append_err {
        audit_failure_stop(state, context, &StopCause::Append(e));
    }
}

/// Handles one request and gives its answer.
///
/// Every error gives a ProxyResponse (`error` or `denied`), so the client learns of it. A
/// connection without a single byte is no error: it ends as `Handled::NoRequest`, without a record
/// and without an answer.
///
/// `budget` is the time for the whole request, the same value as the deadline of a read of the
/// stream. A large body holds its part of `room` until the request is over.
fn process_request(
    stream: &UnixStream,
    state: &ProxyState,
    budget: Duration,
    room: &BodyRoom,
) -> Handled {
    let uid = match peer_uid(stream) {
        Ok(uid) => uid,
        Err(e) => {
            // Without a UID there is no subject, but the attempt is booked all the same, at the
            // place for every refusal before a route, with the policy in force as context. The
            // cause goes into the detail of the record; the client gets the fixed sentence and no
            // text of the system.
            audit_proxy_deny(
                state,
                "unknown",
                AuditReason::PeerIdentityFailed,
                &format!("peer_uid() failed - connection rejected: {e}"),
            );
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::PeerIdentityError,
                "peer identity unavailable",
            ));
        }
    };
    let subject_id = format_peer_uid(uid);
    // Who asks, for the records without a session; looked up only when one is booked.
    let who = || caller_at(stream, uid, state);

    // The head against fixed limits, the length of the body BEFORE it is allocated (so memory
    // cannot run out). Every refusal gives one record and one answer.
    let admit = |size| {
        let now = std::time::SystemTime::now();
        admit_action_body(&state.active(), &subject_id, now, room, size)
    };
    let (head, message) = match read_request(stream, budget, admit) {
        Ok(ReadOutcome::Request { head, body, hold }) => (head, Message { body, hold }),
        // The other side closed before the first byte (the check of the CLI whether the daemon
        // lives): no decision, no record, no answer.
        Ok(ReadOutcome::ClosedWithoutRequest) => return Handled::NoRequest,
        Err(e) => return Handled::Respond(reject_wire_error(state, &subject_id, &who(), &e)),
    };

    // ⛔ ONE snapshot for the WHOLE connection, handed on to every handler: the decision and what is
    // done after it must see the same state. It is taken AFTER the request was read: a client that
    // opens connections before the policy gets stricter and sends the bytes after that is judged by
    // the NEW policy. The refusals before this point take the policy in force at that moment as
    // context.
    //
    // A handler that fetched a second one would break the promise at [`ProxyState::active`]; that
    // is why it comes as a parameter.
    let active = state.active();

    // The upgrade depends on the route: that to a tunnel belongs to `net.tunnel` on the route of
    // the actions, that to a session to its own route. Every other route has none (400, booked
    // before the route).
    if head.upgrade.is_some()
        && !matches!(
            head.route,
            Route::ActionExecute | Route::Admin(AdminRoute::SessionUnlock)
        )
    {
        const NOT_HERE: &str = "upgrade is not valid for this route";
        let detail = who().in_front_of(NOT_HERE);
        audit_proxy_deny(state, &subject_id, AuditReason::InvalidHttpHead, &detail);
        return Handled::Respond(ProxyResponse::error(ErrorCode::InvalidRequest, NOT_HERE));
    }

    // The route is a type: a new path needs a new arm here.
    match head.route {
        Route::ActionExecute => dispatch_action(
            uid,
            &subject_id,
            head.upgrade,
            message,
            stream,
            state,
            &active,
        ),
        Route::Admin(route) => {
            // The gate for the UID, at the type of the route: exactly ONE call before the handler,
            // and the handlers have none of their own. Behind it only the UID of the daemon gets
            // on.
            let action = route.action();
            if let Err(resp) = authorize_admin(uid, &subject_id, action, &who, state) {
                return Handled::Respond(resp);
            }
            serve_admin_route(
                route,
                AdminRequest {
                    subject_id: &subject_id,
                    action,
                    upgrade: head.upgrade,
                    bearer: Bearer {
                        token: head.bearer.as_ref(),
                        who: &who,
                    },
                    body: message.body,
                    stream,
                    state,
                    active: &active,
                },
            )
        }
    }
}

/// A request to a route of the administration, behind the gate for the UID.
struct AdminRequest<'a> {
    subject_id: &'a str,
    action: &'static str,
    upgrade: Option<UpgradeKind>,
    bearer: Bearer<'a>,
    /// `Zeroizing`: the body of the unlocking holds the passphrase (I-8).
    body: Zeroizing<Vec<u8>>,
    stream: &'a UnixStream,
    state: &'a ProxyState,
    active: &'a ActivePolicy,
}

/// Hands the request to the handler of its route; a new path needs a new arm. Only the unlocking
/// takes the connection over as a session, every other route answers. ⛔ To be called only behind
/// `authorize_admin`.
fn serve_admin_route(route: AdminRoute, request: AdminRequest<'_>) -> Handled {
    let AdminRequest {
        subject_id,
        action,
        upgrade,
        bearer,
        body,
        stream,
        state,
        active,
    } = request;
    let response = match route {
        AdminRoute::SessionUnlock => {
            let caller = (bearer.who)();
            return secret_routes::handle_session_unlock(
                subject_id, action, upgrade, body, stream, state, &caller,
            );
        }
        AdminRoute::Status => handle_status(state, active),
        AdminRoute::AuditQuery { from, limit } => handle_audit_query(from, limit, state),
        AdminRoute::KillSwitchTrigger => {
            handle_kill_switch_toggle(subject_id, action, true, bearer, state, active)
        }
        AdminRoute::KillSwitchRelease => {
            handle_kill_switch_toggle(subject_id, action, false, bearer, state, active)
        }
        AdminRoute::PolicyShow => handle_policy_show(state, active),
        AdminRoute::PolicyValidate => handle_policy_validate(&body),
        AdminRoute::PolicyHash => handle_policy_hash(&body),
        AdminRoute::ProviderList => handle_provider_list(state),
        AdminRoute::ProviderPreview { name } => handle_provider_preview(&name, subject_id, state),
        AdminRoute::AuditFingerprint => handle_audit_fingerprint(state),
        AdminRoute::AuditArchives => handle_audit_archives(state),
        AdminRoute::PolicyConfirm => {
            handle_policy_confirm(subject_id, action, bearer, &body, state)
        }
        AdminRoute::AuditRotate => handle_audit_rotate(subject_id, action, bearer, state),
        AdminRoute::AuditVerify => handle_audit_verify(subject_id, action, bearer, &body, state),
        AdminRoute::SecretSet => {
            secret_routes::handle_secret_set(subject_id, action, bearer, &body, state)
        }
        AdminRoute::SecretDelete => {
            secret_routes::handle_secret_delete(subject_id, action, bearer, &body, state)
        }
        AdminRoute::SecretList => {
            secret_routes::handle_secret_list(subject_id, action, bearer, state)
        }
        AdminRoute::ProviderRemove => {
            secret_routes::handle_provider_remove(subject_id, action, bearer, &body, state)
        }
        AdminRoute::ProviderAdd => {
            secret_routes::handle_provider_add(subject_id, action, bearer, &body, state)
        }
        AdminRoute::ProviderPinFetch => {
            secret_routes::handle_provider_pin_fetch(subject_id, action, bearer, &body, state)
        }
        AdminRoute::ProviderPin => {
            secret_routes::handle_provider_pin(subject_id, action, bearer, &body, state)
        }
        AdminRoute::DoorShow => handle_door_show(state),
        AdminRoute::DoorToken => {
            secret_routes::handle_door_token(subject_id, action, bearer, &body, state)
        }
        AdminRoute::DoorPort => {
            secret_routes::handle_door_port(subject_id, action, bearer, &body, state, active)
        }
        AdminRoute::TunnelAllow => {
            secret_routes::handle_tunnel_allow(subject_id, action, bearer, &body, state)
        }
        AdminRoute::TunnelRemove => {
            secret_routes::handle_tunnel_remove(subject_id, action, bearer, &body, state)
        }
        AdminRoute::PolicySetting => {
            secret_routes::handle_policy_setting(subject_id, action, bearer, &body, state)
        }
        AdminRoute::PassphraseChange => {
            secret_routes::handle_passphrase_change(subject_id, action, bearer, &body, state)
        }
        AdminRoute::RecoveryKeyReplace => {
            secret_routes::handle_recovery_key_replace(subject_id, action, bearer, &body, state)
        }
    };
    Handled::Respond(response)
}

/// The body of a request, with the room in memory that it holds as long as it or a copy of it is
/// there.
struct Message<'r> {
    body: Zeroizing<Vec<u8>>,
    hold: Option<BodyHold<'r>>,
}

/// What the fields around the body of an `ai.request` may take in the message: the action, the names
/// of provider and model, and the JSON between them.
const ENVELOPE: u64 = 64 * 1024;

/// Whether the body of an action with `size` bytes is read, asked before a byte of it is: with the
/// room that it holds ([`BodyRoom`]), or the refusal.
///
/// The limit is the largest request that the policy allows the account `subject_id` at `now`
/// (`CheckedPolicy::largest_request`) and the fields around it, at least `MAX_MESSAGE_SIZE`: so an
/// account without a permission for more cannot take the memory of the others. The refusal names the
/// limit of the wire only to an account without a service; any other learns the largest limit of its
/// services, the number that the app shows.
///
/// ⛔ It is no decision: that comes after the reading, from the snapshot of the request, with the
/// limit of the capability that it takes.
fn admit_action_body<'r>(
    active: &ActivePolicy,
    subject_id: &str,
    now: std::time::SystemTime,
    room: &'r BodyRoom,
    size: u64,
) -> Result<BodyHold<'r>, WireError> {
    let policy = active.checked.checked_policy();
    let allowed = policy.largest_request(subject_id, now);
    let limit = allowed
        .unwrap_or(0)
        .saturating_add(ENVELOPE)
        .max(u64::from(MAX_MESSAGE_SIZE));
    if size > limit {
        return Err(match allowed {
            Some(allowed) => WireError::AboveEveryService { size, allowed },
            None => WireError::MessageTooLarge { size, limit },
        });
    }
    let most = room.most();
    room.claim(size).ok_or(WireError::NoRoom { size, most })
}

/// `POST /action/execute`: parses the request in two phases ([`parse_request`]; the messages of
/// serde are NOT handed on), checks the upgrade that belongs to a tunnel, and hands the request to
/// the handler of its action.
///
/// ⛔ The body falls right after the parsing: the request has its own copy, and a third one would be
/// there while it is sent (`BodyRoom`). Its room is held until the request is over, but not by a
/// tunnel: that keeps nothing of the body and can stay open for hours.
fn dispatch_action(
    uid: u32,
    subject_id: &str,
    upgrade: Option<UpgradeKind>,
    message: Message<'_>,
    stream: &UnixStream,
    state: &ProxyState,
    active: &ActivePolicy,
) -> Handled {
    let Message { body, hold } = message;
    let parsed = parse_request(&body);
    drop(body);
    // Every refusal before a route names the program in front of its text.
    let refuse = |reason: AuditReason, text: &str| {
        let detail = caller_at(stream, uid, state).in_front_of(text);
        audit_proxy_deny(state, subject_id, reason, &detail);
    };

    // On this route the upgrade belongs ONLY to net.tunnel: without it there is no tunnel (426),
    // with it no other action (400), not with the protocol of the session either. Both are booked
    // as refusals before a route: there is no TUNNEL_OPEN without the complete upgrade.
    match (&parsed, upgrade) {
        (Ok(ParsedRequest::Tunnel(_)), None) => {
            refuse(
                AuditReason::InvalidHttpHead,
                "net.tunnel requires the upgrade handshake",
            );
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::UpgradeRequired,
                "net.tunnel requires Upgrade: aumono-tunnel/1",
            ));
        }
        (Ok(ParsedRequest::Tunnel(_)), Some(UpgradeKind::Tunnel)) => {}
        (Ok(_), Some(_)) => {
            refuse(
                AuditReason::InvalidHttpHead,
                "upgrade is only valid for net.tunnel",
            );
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::InvalidRequest,
                "upgrade is only valid for net.tunnel",
            ));
        }
        (Ok(_), None) | (Err(_), _) => {}
    }

    match parsed {
        // With `stream:true` the handler of the stream takes the connection over; without it the
        // answer is collected.
        Ok(ParsedRequest::Ai(req)) if req.stream => {
            let caller = caller_at(stream, uid, state);
            handle_ai_stream(subject_id, &req, stream, state, active, &caller)
        }
        Ok(ParsedRequest::Ai(req)) => {
            let caller = caller_at(stream, uid, state);
            Handled::Respond(route_request(subject_id, &req, state, active, &caller))
        }
        Ok(ParsedRequest::Shutdown) => {
            let caller = caller_at(stream, uid, state);
            Handled::Respond(handle_shutdown(uid, subject_id, &caller, state, active))
        }
        Ok(ParsedRequest::Reload) => {
            let caller = caller_at(stream, uid, state);
            Handled::Respond(handle_reload(uid, subject_id, &caller, state, active))
        }
        Ok(ParsedRequest::Tunnel(req)) => {
            drop(hold);
            let caller = caller_at(stream, uid, state);
            handle_tunnel(subject_id, &req, stream, state, active, &caller)
        }
        Err(SchemaError::InvalidJson) => {
            refuse(AuditReason::InvalidJson, "invalid JSON or schema mismatch");
            Handled::Respond(ProxyResponse::error(
                ErrorCode::InvalidRequest,
                "request is not valid JSON or does not match expected schema",
            ))
        }
        Err(SchemaError::UnsupportedAction) => {
            refuse(AuditReason::UnsupportedAction, "unsupported action");
            Handled::Respond(ProxyResponse::error(
                ErrorCode::InvalidRequest,
                "unsupported action",
            ))
        }
        Err(SchemaError::EmptyField(ref field)) => {
            let detail = format!("required field is empty: {field}");
            refuse(AuditReason::EmptyField, &detail);
            Handled::Respond(ProxyResponse::error(ErrorCode::InvalidRequest, detail))
        }
    }
}

/// Who is at the other end of `stream`, for the audit log, with the next number of a connection:
/// the account `uid` and the process that the kernel names. If it names none, the process is
/// unknown, and the request goes on.
fn caller_at(stream: &UnixStream, uid: u32, state: &ProxyState) -> Caller {
    let pid = peer_pid(stream).ok().and_then(|pid| pid.try_into().ok());
    Caller::at_the_socket(state.connections.next(), uid, pid)
}

/// The refusal of an error of the wire: the reason for the audit, the code and the detail of the
/// answer. Where it is booked (at the socket), the record has the same detail.
pub(crate) struct WireRejection {
    audit_reason: AuditReason,
    pub(crate) client_code: ErrorCode,
    pub(crate) detail: String,
}

/// The refusal for each error of the wire, for both readers of HTTP (socket and door; only the
/// socket books it, as a refusal before a route). The codes of the answer:
/// - `MessageTooLarge` 413, also for a request above every service of the account; `EmptyMessage`
///   400.
/// - `MemoryLimitReached` 503 for a body without room in memory; the detail says whether it can
///   ever get any.
/// - `ReadError` 400 for every error of reading (the end of the stream, a deadline, the time for
///   the whole request); the client learns no detail of the system.
/// - `UnsupportedRoute` 404 and `MethodNotAllowed` 405 (in the audit `UNSUPPORTED_ROUTE`).
/// - `LengthRequired` 411, `HeadTooLarge` 431, and `InvalidRequest` 400 for every other fault of
///   the head (in the audit `INVALID_HTTP_HEAD`, with the cause in the detail).
pub(crate) fn wire_rejection(err: &WireError) -> WireRejection {
    match err {
        WireError::MessageTooLarge { size, limit } => WireRejection {
            audit_reason: AuditReason::MessageTooLarge,
            client_code: ErrorCode::MessageTooLarge,
            detail: format!("message {size} bytes exceeds limit of {limit} bytes"),
        },
        WireError::AboveEveryService { .. } => WireRejection {
            audit_reason: AuditReason::MessageTooLarge,
            client_code: ErrorCode::MessageTooLarge,
            detail: format!("{err} - {WHO_CHANGES_IT}"),
        },
        WireError::NoRoom { .. } => WireRejection {
            audit_reason: AuditReason::MemoryLimit,
            client_code: ErrorCode::MemoryLimitReached,
            detail: err.to_string(),
        },
        WireError::EmptyMessage => WireRejection {
            audit_reason: AuditReason::EmptyMessage,
            client_code: ErrorCode::EmptyMessage,
            detail: "empty message (length 0)".to_string(),
        },
        WireError::Io(_) => WireRejection {
            audit_reason: AuditReason::WireReadError,
            client_code: ErrorCode::ReadError,
            detail: "wire read failed".to_string(),
        },
        WireError::UnsupportedRoute => WireRejection {
            audit_reason: AuditReason::UnsupportedRoute,
            client_code: ErrorCode::UnsupportedRoute,
            detail: "unsupported route".to_string(),
        },
        WireError::MethodNotAllowed(allowed) => WireRejection {
            audit_reason: AuditReason::UnsupportedRoute,
            client_code: ErrorCode::MethodNotAllowed(allowed),
            detail: "method not allowed".to_string(),
        },
        WireError::LengthMissing => WireRejection {
            audit_reason: AuditReason::InvalidHttpHead,
            client_code: ErrorCode::LengthRequired,
            detail: "content-length required".to_string(),
        },
        WireError::HeadTooLarge | WireError::TooManyHeaders => WireRejection {
            audit_reason: AuditReason::InvalidHttpHead,
            client_code: ErrorCode::HeadTooLarge,
            detail: err.to_string(),
        },
        WireError::HeadInvalid(_)
        | WireError::TransferEncodingRejected
        | WireError::LengthConflict
        | WireError::UpgradeInvalid(_) => WireRejection {
            audit_reason: AuditReason::InvalidHttpHead,
            client_code: ErrorCode::InvalidRequest,
            detail: err.to_string(),
        },
    }
}

/// Books an error of the wire and gives its answer ([`wire_rejection`]). The end of the stream
/// BEFORE the first byte (a connection without a request) never gets here: the reader reports it as
/// `ReadOutcome::ClosedWithoutRequest` and not as a `WireError`; after the first byte it is `Io`.
///
/// The record also names the program by `caller`; the client does not get that.
fn reject_wire_error(
    state: &ProxyState,
    subject_id: &str,
    caller: &Caller,
    err: &WireError,
) -> ProxyResponse {
    let rejection = wire_rejection(err);
    let detail = caller.in_front_of(&rejection.detail);
    audit_proxy_deny(state, subject_id, rejection.audit_reason, &detail);
    ProxyResponse::error(rejection.client_code, rejection.detail)
}

/// Whether the pump of a tunnel may pass on `chunk` more bytes, for BOTH directions: `Some` with
/// the new sum if it does not go above `max` (exactly `max` is allowed), `None` if it would. The
/// caller cuts the tunnel BEFORE it passes that chunk on.
///
/// `saturating_add`: a sum that overflows becomes the largest number and is checked against the
/// limit; it never slips past it.
fn tunnel_byte_budget(current: u64, chunk: usize, max: u64) -> Option<u64> {
    let would_be = current.saturating_add(chunk as u64);
    (would_be <= max).then_some(would_be)
}

/// The moment from which the limit of the runtime and `duration_ms` count, for a stream and for a
/// tunnel: the ACK, the head of the answer after which the connection carries raw bytes
/// (`POLICY_SPEC` §12 S5/S6, §11 R3/R5).
///
/// ⛔ A module of its own with private fields: only the fns here that write such a head create this
/// moment. The pumps take nothing else, and the closing records take only a duration that comes
/// from it (or zero without an ACK). A clock started before the ACK does not compile there.
mod ack {
    use std::time::{Duration, Instant};

    use crate::wire::{UpgradeKind, WireError};

    #[derive(Clone, Copy)]
    pub(super) struct AckInstant(Instant);

    impl AckInstant {
        /// The time since the ACK.
        pub(super) fn elapsed(self) -> Duration {
            self.0.elapsed()
        }

        /// The time since the ACK, as the duration of a closing record.
        pub(super) fn duration(self) -> AckDuration {
            AckDuration(u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX))
        }

        /// For cells that run a pump without a head.
        #[cfg(test)]
        pub(super) fn for_test(at: Instant) -> Self {
            Self(at)
        }
    }

    /// The duration that a closing record names (`duration_ms`): measured from the ACK
    /// ([`AckInstant::duration`]), or [`AckDuration::NO_ACK`] if the connection ended before the
    /// head. There is no other value.
    pub(super) struct AckDuration(u64);

    impl AckDuration {
        /// No ACK was written: the duration is 0.
        pub(super) const NO_ACK: Self = Self(0);

        /// The duration in milliseconds.
        pub(super) fn ms(self) -> u64 {
            self.0
        }
    }

    /// Writes the head of a stream (`wire::write_stream_head`). The moment is taken right before
    /// the write and handed out only after the whole head was written.
    pub(super) fn write_stream_ack(
        writer: &mut impl std::io::Write,
        provider_status: u16,
    ) -> Result<AckInstant, WireError> {
        let at = Instant::now();
        crate::wire::write_stream_head(writer, provider_status)?;
        Ok(AckInstant(at))
    }

    /// Writes the head of a tunnel at the socket (`101`, `wire::write_upgrade_head`); the moment is
    /// taken as in [`write_stream_ack`].
    pub(super) fn write_tunnel_ack(
        writer: &mut impl std::io::Write,
    ) -> Result<AckInstant, WireError> {
        let at = Instant::now();
        crate::wire::write_upgrade_head(writer, UpgradeKind::Tunnel, &[])?;
        Ok(AckInstant(at))
    }

    /// Writes the head of the door (`200` to `CONNECT`, `wire::write_connect_head`); the moment is
    /// taken as in [`write_stream_ack`].
    pub(super) fn write_door_ack(
        writer: &mut impl std::io::Write,
    ) -> Result<AckInstant, WireError> {
        let at = Instant::now();
        crate::wire::write_connect_head(writer)?;
        Ok(AckInstant(at))
    }
}

/// How the denials of a route are worded: the beginning, and what its limit per minute counts.
struct DenialWords {
    denied: &'static str,
    counted: &'static str,
}

/// The words of `ai.request`.
const AI_DENIAL: DenialWords = DenialWords {
    denied: "request denied by policy",
    counted: "requests",
};

/// The words of `net.tunnel`.
const TUNNEL_DENIAL: DenialWords = DenialWords {
    denied: "tunnel denied by policy",
    counted: "connections",
};

/// Who changes a limit or the list of the models, at the end of every answer that names one.
///
/// ⛔ It names neither the rule file nor a command. The reader can be an AI that then changes the
/// file itself: unconfirmed, that keeps the gateway from starting again.
const WHO_CHANGES_IT: &str = "only the user can change it, in the app under Services";

/// The sentence of a refusal by the kill switch, for `ai.request`, `net.tunnel` and the fetch of a
/// certificate (`proxy_secret_routes.rs::refuse_under_kill_switch`).
const KILL_SWITCH_ACTIVE: &str = "kill switch is active";

/// The answer to a client whose request the policy has denied: ONE mapping for `ai.request`
/// (`map_ai_error`, `map_mock_error`) and `net.tunnel` (`serve_tunnel`), with the words of the route.
///
/// SECURITY: a client that may not use the service learns no reason, so it cannot find out whether
/// its account is missing in the policy, the service or the destination; the record of the decision
/// has the full reason. The two reasons with a sentence of their own only come to an account that
/// may use the service, and what they tell it could find out by trying: its own limit, and that the
/// model is not in the list. The kill switch it may know (`KillSwitch`), so that it waits instead of
/// trying again.
fn client_deny_for_reason(reason: ReasonCode, words: &DenialWords) -> ProxyResponse {
    let DenialWords { denied, counted } = words;
    let detail = match reason {
        ReasonCode::KillSwitchActive => {
            return ProxyResponse::denied(DeniedCode::KillSwitch, KILL_SWITCH_ACTIVE);
        }
        ReasonCode::RateLimitExceeded { per_minute } => format!(
            "{denied}: too many {counted}, the limit is {per_minute} per minute - {WHO_CHANGES_IT}"
        ),
        ReasonCode::ModelNotAllowed => {
            format!("{denied}: this model is not allowed - {WHO_CHANGES_IT}")
        }
        ReasonCode::SubjectNotFound
        | ReasonCode::SubjectDisabled
        | ReasonCode::NoMatchingCapability
        | ReasonCode::CapabilityMatched
        | ReasonCode::BindingDisabled
        | ReasonCode::CapabilityTtlExpired => denied.to_string(),
    };
    ProxyResponse::denied(DeniedCode::PolicyDeny, detail)
}

// -- Tests --

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;
