//! Reloading while the daemon runs: the signed file of the kill switch before every decision and in
//! the pulse of a stream or tunnel, policy and config on `gateway.reload`.
//!
//! A child module of `proxy` (`mod reload`), whose private items it sees through `use super::*`;
//! `pub(super)` is what `proxy`, its other children or its cells need, in the inner module
//! `pub(in crate::proxy)`.

use super::*;

// -- The file of the kill switch --

/// The state of the kill switch that was AUTHORIZED last, from the audit chain verified by HMAC
/// (`INVARIANTS.md` I-5, field `ADV-2-B2`).
///
/// ⚠ The caller determines it BEFORE the lock of the reloader and hands it in as a value:
/// `check_and_reload` holds a mutex of its own, and a lock of the audit under it would be a new
/// order of the locks (I-41).
pub(super) enum ChainKsState {
    /// The last event of the kill switch in the chain: (`ks_seq`, `active`).
    Known(u64, bool),
    /// There is no event of the kill switch in the chain: the state after `gateway init` (I-5: init
    /// signs seq=0 WITHOUT an event), across a pivot too.
    Absent,
    /// The chain gives no answer: the merge failed, or the `detail` of a record of the kill switch
    /// or of the pivot of a rotation is corrupted. It carries the cause for the detail of
    /// FAIL_CLOSED, since the operator must be able to tell "cannot be derived" from "not
    /// authorized" (replay).
    Unreadable(String),
}

/// Whether the chain authorizes the state that the file claims (`INVARIANTS.md` I-5, field
/// `ADV-2-B2`).
fn chain_authorizes(chain: &ChainKsState, file_active: bool, file_seq: u64) -> bool {
    let (chain_seq, chain_active) = match chain {
        ChainKsState::Unreadable(_) => return false,
        ChainKsState::Absent => (0, false),
        ChainKsState::Known(seq, active) => (*seq, *active),
    };
    if file_seq > chain_seq {
        // A legitimate lag: the switching is on disk, but the chain does not have it yet. This is
        // the case that REMAINS: `reload_kill_switch` brings the chain up to the state on disk
        // before, so it comes only when that is not possible (such as a busy flock). It MUST take
        // effect without a restart (cell `s6_busy_lock_must_not_fail_closed`).
        true
    } else if file_seq < chain_seq {
        false
    } else {
        file_active == chain_active
    }
}

/// The directory and the key of a validly signed INACTIVE kill switch state for
/// `inert_for_test`, created once per process: every test reloader reads the same files. The
/// directory stands until the process ends (`test_support.rs::fresh_private_dir`).
#[cfg(test)]
pub(super) fn inert_fixture() -> &'static (std::path::PathBuf, ed25519_dalek::VerifyingKey) {
    static F: std::sync::OnceLock<(std::path::PathBuf, ed25519_dalek::VerifyingKey)> =
        std::sync::OnceLock::new();
    F.get_or_init(|| {
        let dir = crate::test_support::fresh_private_dir("gw-inert");
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        kill_switch::save_signed_state(
            &dir.join(crate::cli_util::KILL_SWITCH_FILE),
            &dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE),
            false,
            0,
            &sk,
        )
        .expect("test fixture: signed state");
        (dir, sk.verifying_key())
    })
}

pub(crate) use ks_reloader::KillSwitchReloader;

/// A module of its own for the reloader: that makes its state private in the rest of `proxy` too.
/// Only `check_and_reload` and `OwnToggleGuard::acknowledge` move the anchor, both under the mutex.
mod ks_reloader {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::{chain_authorizes, ChainKsState, ReloadOutcome};
    use crate::kill_switch::{self, KillSwitch};

    /// Reloads the file of the kill switch for every request: load, verify, compare. Fail-closed:
    /// every error switches the kill switch on.
    ///
    /// I-5-Ext (`INVARIANTS.md`): a change is recognized by the SIGNED CONTENT, not by the metadata
    /// of the file. Setting the mtime back must not hide a change of the saved state.
    pub(crate) struct KillSwitchReloader {
        json_path: PathBuf,
        sig_path: PathBuf,
        /// NOT an `Option`: a reloader without a key could check nothing and would silently bypass
        /// the kill switch. With this type no such reloader can be built; the compiler guarantees
        /// it.
        public_key: ed25519_dalek::VerifyingKey,
        /// The mutex guards both fields as one unit. Without it one thread could read the old
        /// number while another writes the new one, and the state would be reloaded twice.
        state: Mutex<ReloaderState>,
    }

    struct ReloaderState {
        /// The anchor against replay for `load_verified_state(MonotonicAnchor)`.
        /// ⚠ It only grows and is NOT set back at an error: otherwise an attacker could destroy the
        /// file, push the anchor to 0 and then play back any old signed state.
        last_seq: u64,
        /// The state REPORTED last: `Some(active)` if it was loaded validly, `None` if the last
        /// load failed. It keeps errors from flooding the audit: a repeated one reports `Unchanged`
        /// instead of one FailClosed event each.
        last_state: Option<bool>,
    }

    impl KillSwitchReloader {
        /// `initial_active` is the state that the start has loaded and verified already. Without it
        /// the first request after every start would report a change and book an event, although
        /// nothing has changed.
        pub fn new(
            json_path: PathBuf,
            sig_path: PathBuf,
            public_key: ed25519_dalek::VerifyingKey,
            initial_seq: u64,
            initial_active: bool,
        ) -> Self {
            Self {
                json_path,
                sig_path,
                public_key,
                state: Mutex::new(ReloaderState {
                    last_seq: initial_seq,
                    last_state: Some(initial_active),
                }),
            }
        }

        /// Begins a switching by the daemon ITSELF: holds the mutex of the reloader while the
        /// signed file is written AND the anchor follows.
        ///
        /// ⛔ Holding it over both is the whole defence. If the anchor followed only AFTER the
        /// release, a `check_and_reload` at the same time would see the new file against the old
        /// anchor and book the OWN switching as a change by someone else (`KILL_SWITCH_RELOAD` with
        /// `FILE_ACTIVATED` or `FILE_DEACTIVATED`), a change of the file that never happened. So
        /// the caller takes it BEFORE `kill_switch::apply_toggle`.
        ///
        /// The order of the locks: audit, then flock, then reloader. `reload_kill_switch` never
        /// holds the audit and the reloader at once (it drops the audit first), and under the mutex
        /// of the reloader `check_and_reload` touches neither the mutex of the audit nor the flock.
        /// So there is no deadlock.
        pub(in crate::proxy) fn begin_own_toggle(&self) -> OwnToggleGuard<'_> {
            OwnToggleGuard {
                state: self.state.lock().unwrap_or_else(|e| e.into_inner()),
            }
        }

        /// A reloader for cells that do NOT check the kill switch: it points to a real, validly
        /// signed INACTIVE state and so reports `Unchanged` without touching the kill switch.
        ///
        /// It goes the REAL way with a really signed state; a `cfg(test)` branch in this gate is
        /// ruled out, since a security gate never depends on a `cfg`.
        #[cfg(test)]
        pub(crate) fn inert_for_test() -> Self {
            let (dir, vk) = super::inert_fixture();
            Self::new(
                dir.join(crate::cli_util::KILL_SWITCH_FILE),
                dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE),
                *vk,
                0,
                false,
            )
        }

        /// The anchor and the state reported last, for cells that watch the anchor follow.
        #[cfg(test)]
        pub(in crate::proxy) fn anchor_for_test(&self) -> (u64, Option<bool>) {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.last_seq, guard.last_state)
        }

        /// The path of the state file, for cells that read its content.
        #[cfg(test)]
        pub(in crate::proxy) fn json_path_for_test(&self) -> &std::path::Path {
            &self.json_path
        }

        /// Loads and verifies the state of the kill switch and reports WHETHER it has changed.
        /// Fail-closed: an error switches it on (`force_active(true)`).
        ///
        /// `force_active` books NOTHING; the caller MUST book the event that the `ReloadOutcome`
        /// asks for.
        ///
        /// The mutex guards `last_seq` and `last_state` as one unit, and the load runs under it
        /// too, since it hands `last_seq` on as the anchor against replay. Without it one thread
        /// could read the old number while another writes the new one, and a valid state would fail
        /// closed.
        pub(in crate::proxy) fn check_and_reload(
            &self,
            ks: &KillSwitch,
            chain: ChainKsState,
        ) -> ReloadOutcome {
            // There is no branch for a missing key: the type guarantees one.
            let vk = &self.public_key;

            // The lock covers the whole check and update. A poisoned mutex does not stop it: it
            // goes on with the inner value.
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

            // ⚠ It ALWAYS loads, without a look at the metadata first: mtime, size or inode can be
            // forged, and `INVARIANTS.md` I-5-Ext forbids exactly that.
            //
            // The anchor in memory may lag behind the CLI (a switching while the daemon runs), so
            // the number must only not go back. At the start it has to match exactly, against a
            // fresh anchor from the audit.
            let verdict = match kill_switch::load_verified_state(
                &self.json_path,
                &self.sig_path,
                vk,
                guard.last_seq,
                kill_switch::KsSeqBinding::MonotonicAnchor,
            ) {
                // ADV-2-B2 (`INVARIANTS.md` I-5): a valid signature does NOT authorize the state;
                // it is checked against the state that the chain of HMACs authorized last.
                Ok((active, new_seq)) if chain_authorizes(&chain, active, new_seq) => {
                    Ok((active, new_seq))
                }
                // Two reasons, two texts: a chain that gives no answer is no suspicion of a replay,
                // and the detail names the cause for the operator.
                Ok((active, new_seq)) => Err(match &chain {
                    ChainKsState::Unreadable(cause) => format!(
                        "kill-switch chain state unreadable ({cause}): file claims seq={new_seq} active={active}"
                    ),
                    _ => format!(
                        "kill-switch state not authorized by audit chain: file claims seq={new_seq} active={active}"
                    ),
                }),
                Err(e) => Err(e.to_string()),
            };

            match verdict {
                Ok((active, new_seq)) => {
                    if guard.last_state == Some(active) && new_seq == guard.last_seq {
                        return ReloadOutcome::Unchanged;
                    }
                    ks.force_active(active);
                    guard.last_seq = new_seq;
                    guard.last_state = Some(active);
                    if active {
                        ReloadOutcome::ActivatedByFile
                    } else {
                        ReloadOutcome::DeactivatedByFile
                    }
                }
                Err(msg) => {
                    // Fail-closed: not verifiable OR not authorized, so everything is denied.
                    ks.force_active(true);
                    // Only the FIRST error reports FailClosed. Otherwise the caller would book one
                    // event per request and fill the cap: the protection against a DoS would be one
                    // itself.
                    if guard.last_state.is_none() {
                        return ReloadOutcome::Unchanged;
                    }
                    guard.last_state = None;
                    // ⚠ `last_seq` stays AS IT IS (see the doc of the field): otherwise an attacker
                    // could push the anchor to 0 by destroying the file.
                    ReloadOutcome::FailClosed(msg)
                }
            }
        }
    }

    /// The mutex of the reloader, held while the daemon itself switches.
    ///
    /// Only `check_and_reload` and [`Self::acknowledge`] move the anchor, both under the mutex:
    /// `ReloaderState` cannot be reached outside this module. So nobody can write code that moves
    /// the anchor after the mutex is released; the type rules that error out.
    pub(in crate::proxy) struct OwnToggleGuard<'a> {
        state: std::sync::MutexGuard<'a, ReloaderState>,
    }

    impl OwnToggleGuard<'_> {
        /// Moves the anchor to the state just signed. Only forward: an older state is never taken,
        /// so the anchor against replay only grows. Consumes the guard; after that the mutex is
        /// free.
        pub(in crate::proxy) fn acknowledge(mut self, seq: u64, active: bool) {
            if seq >= self.state.last_seq {
                self.state.last_seq = seq;
                self.state.last_state = Some(active);
            }
        }
    }
}

/// The result of `check_and_reload`. The caller MUST book an event for every variant except
/// `Unchanged`; `force_active` books none.
#[derive(Debug)]
pub(super) enum ReloadOutcome {
    /// Loaded and verified, but the state is the same; or an error that repeats itself. The caller
    /// books NO event.
    Unchanged,
    /// The file was loaded and verified, and the kill switch is ON now.
    ActivatedByFile,
    /// The file was loaded and verified, and the kill switch is OFF now.
    DeactivatedByFile,
    /// The check failed, so fail-closed: the kill switch is ON.
    FailClosed(String),
}

// -- The action `gateway.reload` --

/// Books a refused reload and saves the chain.
///
/// It uses `PROXY_REQUEST_DENY`; `action` and `reason_code` tell it apart, so there is no kind of
/// event of its own.
fn audit_reload_deny(
    state: &ProxyState,
    active: &ActivePolicy,
    subject_id: &str,
    reason_code: AuditReason,
    detail: &str,
) {
    let append_err = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind: EventKind::ProxyRequestDeny,
                policy_hash: active.checked.checked_policy().hash(),
                subject_id,
                action: "gateway.reload",
                decision: AuditDecision::Deny,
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
    };
    if let Some(e) = append_err {
        audit_failure_stop(state, "reload deny append", &StopCause::Append(e));
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
}

/// The handler of `gateway.reload`: the check of the UID, the reload, the record.
///
/// The authorization is that of `handle_shutdown`: the UID of the peer is that of the daemon.
///
/// ⛔ WHY THAT IS ENOUGH. The reason is ANOTHER one than at the shutdown, where the action does no
/// more than a SIGTERM: this one does NOT decide what is in force. It can only activate a policy
/// whose hash is the youngest anchor of the audit chain already, and to anchor one takes the
/// passphrase (`POLICY_SPEC` §3.4). Whoever reaches the socket without a confirmation at most
/// reloads the state in force.
///
/// The record of a refusal names the program by `caller`. That of an activation does not: its detail
/// belongs to the anchor of the policy, which the operator has confirmed with the passphrase before.
pub(super) fn handle_reload(
    peer_uid: u32,
    subject_id: &str,
    caller: &Caller,
    state: &ProxyState,
    active: &ActivePolicy,
) -> ProxyResponse {
    if !authorize_daemon_uid(peer_uid) {
        audit_reload_deny(
            state,
            active,
            subject_id,
            AuditReason::UidMismatch,
            &caller.behind(FOREIGN_UID),
        );
        return ProxyResponse::denied(DeniedCode::ReloadDenied, "unauthorized: UID mismatch");
    }
    match reload_policy(state, subject_id) {
        PolicyReloadOutcome::Activated => {
            ProxyResponse::ok(200, serde_json::json!({"reload": "activated"}))
        }
        PolicyReloadOutcome::Unchanged => {
            ProxyResponse::ok(200, serde_json::json!({"reload": "unchanged"}))
        }
        PolicyReloadOutcome::Rejected(msg) => {
            audit_reload_deny(
                state,
                active,
                subject_id,
                AuditReason::PolicyReloadRejected,
                &caller.in_front_of(&msg),
            );
            ProxyResponse::denied(DeniedCode::ReloadRejected, msg)
        }
    }
}

// -- Loading and activating --

/// Books a `KILL_SWITCH_RELOAD`.
pub(super) fn emit_ks_reload_audit(state: &ProxyState, reason_code: AuditReason, detail: &str) {
    // An event of the infrastructure: the hash is context, nothing is decided under a policy here.
    let active = state.active();
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let append_err = audit
        .append(&AuditEvent {
            event_kind: EventKind::KillSwitchReload,
            policy_hash: active.checked.checked_policy().hash(),
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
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
        .err();
    drop(audit);
    if let Some(e) = append_err {
        // This event has the normal cap (NOT exempt, since requests can flood it). At the cap in
        // the regime `stop` appending gives `RuntimeCapReached`, and the daemon stops here
        // (fail-closed). In the regime `rotate` it rotates under the mutex (mutex, then flock); if
        // the rotation fails, its error arrives HERE as an `IoError` ("in-process audit rotation
        // failed"). So do a chain that is wedged and numbers that are used up. The limit for
        // loading the file needs no arm of its own: for an event that is not exempt the normal cap
        // always comes first.
        // `drop(audit)` above, since `audit_failure_stop` takes the mutex itself (not reentrant).
        audit_failure_stop(state, "KILL_SWITCH_RELOAD append", &StopCause::Append(e));
    }
}

/// The result of a reload of the policy.
///
/// ⛔ NOT to be mixed up with [`ReloadOutcome`], the result of the reload of the FILE of the kill
/// switch: two different things, two types.
pub(super) enum PolicyReloadOutcome {
    /// The file has the same hash as the policy in force: NOTHING was swapped, and there is NO
    /// event.
    ///
    /// ⛔ This is no optimization but the CONDITION under which the reload may exist at all.
    /// `POLICY_ACTIVATED` is exempt from the cap (`is_cap_exempt` of `audit_record.rs::EventKind`),
    /// so it writes into the reserve at the end, which is kept for the life cycle of the daemon. If
    /// every call booked one, an exempt event could be caused as often as one likes; that is why
    /// `KILL_SWITCH_RELOAD` is not exempt and has the normal cap.
    ///
    /// A change needs a confirmation with the passphrase, so how often it comes depends on what the
    /// operator does and not on requests.
    Unchanged,
    /// A new policy was activated; it is in force from the next request on.
    Activated,
    /// Refused: the policy in force STAYS in force. Fail-closed here means "keep the old policy",
    /// not "stop the daemon".
    Rejected(String),
}

/// Reloads the policy from disk.
///
/// ⛔ It goes through the SAME gate of the activation as the start and the confirmation by the
/// operator (`cli_util::activate_policy_verified`): there is no second way to hash or to compare.
///
/// ⛔ The merge before it is NOT optional: `policy confirm` writes the new anchor into the FILE of
/// the audit, while this daemon holds its chain in MEMORY. Without the merge the reload would not
/// see the anchor just set and would refuse EXACTLY the policy that was confirmed.
///
/// With the policy `config.toml` is read AGAIN, by the same loader as at the start
/// (`config::load_checked`), and both are activated as ONE unit that has passed the rule of
/// consistency (`ActivePolicy::checked`); the gates of the start run against the config of the
/// file. It is read only AFTER the verdict that the policy has changed: a reload without a change
/// neither reads nor activates it.
///
/// ⛔ LIMIT: `config.toml` has no anchor (I-55 binds the policy). It takes effect only through an
/// act with the passphrase, the confirmation of a changed policy or a restart, and never through
/// the reload alone, which needs none.
///
/// `subject_id` names the operator (`uid:<UID>`); `POLICY_SPEC` §3.4 tells the start (`system`)
/// from an activation by the operator that way.
///
/// ⛔ If someone else has confirmed another policy since the merge, the save refuses the activation,
/// or the merge of a rotation at the cap does so while its records are appended
/// (`AuditError::AnchorConflict`). The reload then discards its records and refuses; the old policy
/// stays in force, and the daemon goes on (`POLICY_SPEC` §3.4 »Gleichzeitige Anker«).
pub(super) fn reload_policy(state: &ProxyState, subject_id: &str) -> PolicyReloadOutcome {
    reload_policy_with(
        state,
        subject_id,
        |checked, audit, subject| crate::cli_util::emit_policy_activation(checked, audit, subject),
        |audit, path| audit.merge_and_save(path),
    )
}

/// The refusal of a reload whose activation was overtaken by an anchor of someone else
/// ([`reload_policy`]).
const POLICY_CHANGED_DURING_RELOAD: &str = "policy changed during reload - reload again";

/// [`reload_policy`] with the emission and the save of the activation handed in: in the program
/// `cli_util::emit_policy_activation` and the merge under the flock of the audit; a cell hands in
/// some that save an anchor of someone else first.
pub(super) fn reload_policy_with(
    state: &ProxyState,
    subject_id: &str,
    emit: impl FnOnce(
        &crate::policy_schema::CheckedPolicy,
        &mut KeyedChain,
        &str,
    ) -> Result<(), crate::audit::AuditError>,
    persist: impl FnOnce(&mut KeyedChain, &std::path::Path) -> Result<(), crate::audit::SaveError>,
) -> PolicyReloadOutcome {
    let json = match crate::cli_util::read_file_bounded_string(
        &policy_file_path(state),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(s) => s,
        Err(e) => return PolicyReloadOutcome::Rejected(format!("cannot read policy: {e}")),
    };
    // The order of the locks: the mutex of the chain BEFORE the flock.
    //
    // ⛔ Reading, comparing and swapping are ONE transaction under this mutex: the policy in force
    // is read only UNDER it and swapped still UNDER it. Otherwise two reloads at the same time
    // would both see the old policy and both activate: two exempt `POLICY_ACTIVATED` for one
    // confirmation. Writing to the RwLock under the mutex cannot deadlock: `active()` holds its
    // read lock only for the clone of the `Arc` and never while it waits for the mutex.
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if merge_chain_from_disk(&mut audit, &state.audit_path, &state.output).is_err() {
        return PolicyReloadOutcome::Rejected(format!(
            "{PREMERGE_NOT_COMPLETED} - policy unchanged"
        ));
    }
    let current = state.active();
    let checked = match load_successor(state, &audit, &current, &json) {
        Ok(Some(checked)) => checked,
        Ok(None) => return PolicyReloadOutcome::Unchanged,
        Err(reason) => return PolicyReloadOutcome::Rejected(reason),
    };
    // The destinations with addresses that are not public are shown BEFORE the activation.
    crate::cli_util::report_non_public_ips(
        checked.checked_policy(),
        crate::audit::AuditSink::output(&*audit),
    );
    let mark = audit.mark();
    // ⛔ The anchor and the transparency of `POLICY_SPEC` §4.9 belong together
    // (`cli_util::emit_policy_activation`). If appending fails, the activation would stand
    // INCOMPLETE in memory (the anchor without the events that go with it): the reload discards its
    // unsaved records from the mark on, and no later save writes them.
    //
    // If an anchor of someone else for another policy has overtaken the activation (the merge of a
    // rotation at the cap brings in the disk), it refuses as at the save below. Every other error
    // is stage 4 of I-3, as after every failed append: `GATEWAY_AUDIT_FAILURE` and the shutdown
    // flag, the daemon stops. In both cases the old policy stays in force.
    if let Err(e) = emit(checked.checked_policy(), &mut audit, subject_id) {
        audit.discard_unsaved_from(mark);
        if matches!(e, crate::audit::AuditError::AnchorConflict) {
            return PolicyReloadOutcome::Rejected(POLICY_CHANGED_DURING_RELOAD.to_string());
        }
        let detail = e.to_string();
        drop(audit); // audit_failure_stop takes the mutex itself (not reentrant)
        audit_failure_stop(state, "POLICY_ACTIVATED append", &StopCause::Append(e));
        return PolicyReloadOutcome::Rejected(format!("cannot anchor activation: {detail}"));
    }
    match persist(&mut audit, state.audit_path.as_path()) {
        Ok(()) => {}
        // An anchor of someone else for another policy since the merge: discard the records of the
        // activation from the mark on; the old policy stays, and the daemon goes on.
        Err(crate::audit::SaveError::Unwritten(crate::audit::AuditError::AnchorConflict)) => {
            audit.discard_unsaved_from(mark);
            return PolicyReloadOutcome::Rejected(POLICY_CHANGED_DURING_RELOAD.to_string());
        }
        Err(e) => {
            let detail = e.to_string();
            drop(audit);
            audit_failure_stop(state, "POLICY_ACTIVATED save", &StopCause::Persist(e));
            return PolicyReloadOutcome::Rejected(format!("activation record: {detail}"));
        }
    }
    // I-41: from now on the regime of the ACTIVATED policy governs the chain, from the same source
    // as in `cli_boot.rs::boot_i5_policy`. Only AFTER the save has succeeded: a refused activation
    // leaves the regime as it is.
    audit.set_cap_regime(crate::cli_util::cap_regime_of(checked.policy()));

    state.swap_active(ActivePolicy {
        checked,
        generation: current.generation.saturating_add(1),
    });
    // Only AFTER the swap: the next one reads the policy already swapped under the mutex and
    // answers `Unchanged`.
    drop(audit);
    PolicyReloadOutcome::Activated
}

/// The successor of the state in force `current`, from the policy `json` and the config on disk,
/// through the gates of the start. `None` if the policy has the same hash; the config is then not
/// read. `Err` is the reason of the refusal. It only reads; `audit` is the chain at the state on
/// disk.
fn load_successor(
    state: &ProxyState,
    audit: &KeyedChain,
    current: &ActivePolicy,
    json: &str,
) -> Result<Option<crate::cli_util::ConsistentConfigPolicy>, String> {
    // The successor is loaded with the counters of the policy in force: every id keeps its counter
    // (`rate_limiter.rs::RateCounters`).
    let in_force = current.checked.checked_policy();
    let policy = crate::cli_util::activate_policy_verified(json, audit, in_force.rate_counters())
        .map_err(|e| e.to_string())?;
    if policy.hash() == in_force.hash() {
        return Ok(None);
    }
    // The config WITH the policy, by the same loader as in `cli_boot.rs::boot_i3_config` (bounded,
    // TOML, the check of `config::validate`); if it does not load, both stay as they are.
    let config = crate::config::load_checked(&config_file_path(state))
        .map_err(|e| format!("cannot load config: {e}"))?;
    // The gate for mock providers, as at the start (I3): only if the start has allowed them, and
    // BEFORE the other gates.
    // ⛔ This `cfg` switches NO security gate off: without the feature there is no field `mock`, and
    // `deny_unknown_fields` refuses a config with `[providers.mock]` when `config::load_checked`
    // above parses it. In the release build the case cannot arise.
    #[cfg(feature = "mock-connector")]
    if !state.allow_mock
        && config
            .config()
            .providers
            .iter()
            .any(crate::config::is_mock_provider)
    {
        return Err(
            "config contains mock provider(s) - the daemon was started without --allow-mock"
                .to_string(),
        );
    }
    // The gates of the start that concern the policy (the consistency in I5, the secret store in
    // I8), each by the SAME fn and against the config of the FILE; a reload that left one out would
    // be the weaker way. `POLICY_SPEC` §3.3 declares ONE exception: only the start checks that the
    // door has a check value (`cli_boot.rs::check_door_opt_in`). If the new policy has none, the
    // door lets nobody in, instead of the reload failing. Whether an address may be bound is
    // decided only by a bind (RT1 at the start, `POST /admin/door/port` at a change of the port);
    // the reload does NOT repeat that.
    let checked = crate::cli_util::ConsistentConfigPolicy::certify(config, policy)
        .map_err(|e| format!("config/policy mismatch: {e}"))?;
    crate::cli_util::check_secret_store_present(
        checked.policy().network.offline_mode,
        checked.config(),
        state.secret_store.file_exists(),
    )?;
    Ok(Some(checked))
}

/// Reloads the file of the kill switch and books what has changed. `check_and_reload` loads and
/// checks the signed file at every call, without a look at its metadata first, and at every error
/// switches the kill switch on (fail-closed). ⛔ It must run BEFORE every decision, or that one
/// would see an old state.
///
/// The state AUTHORIZED last comes from the chain of HMACs (`INVARIANTS.md` I-5, field `ADV-2-B2`).
/// It is fetched BEFORE the lock of the reloader, and the mutex of the chain (with the flock taken
/// under it) is released at once: holding both would be a new order of the locks.
///
/// To be called before every decision about an AI request or a tunnel, once a second in the pulse
/// of every running AI stream and tunnel, and before `GET /status` answers: ONE source for all
/// ways. Without the pulse a kill switch switched on through the file would not reach a running
/// stream or tunnel as long as no other request comes.
///
/// BEFORE the verdict the chain is brought up to the state on disk (`merge_chain_from_disk`),
/// because the daemon saves only at the END of a request. Without that `chain_authorizes` would
/// judge by a chain in memory that does not know a switching by the CLI and would authorize an
/// earlier state played back: the kill switch could then be lifted without any key.
pub(super) fn reload_kill_switch(state: &ProxyState) {
    let chain_ks = {
        // The order of the locks in the whole process: the mutex of the chain BEFORE the flock
        // (I-41), as in `persist_audit`.
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        let merged = merge_chain_from_disk(&mut audit, &state.audit_path, &state.output);
        // If the merge does not complete: fail-closed (I-4), whether it has changed the disk
        // already or not. There is NO stage 4 of I-3 here: the save at the end of the request
        // brings it, and here would be a second place that stops, with an order of its own.
        if merged.is_err() {
            ChainKsState::Unreadable(PREMERGE_NOT_COMPLETED.to_string())
        } else {
            match kill_switch::last_kill_switch_state(&audit) {
                Ok(Some((seq, active))) => ChainKsState::Known(seq, active),
                Ok(None) => ChainKsState::Absent,
                Err(e) => ChainKsState::Unreadable(e.to_string()),
            }
        }
    };
    match state
        .ks_reloader
        .check_and_reload(&state.kill_switch, chain_ks)
    {
        ReloadOutcome::Unchanged => {}
        ReloadOutcome::DeactivatedByFile => {
            emit_ks_reload_audit(
                state,
                AuditReason::FileDeactivated,
                "kill-switch deactivated via file reload",
            );
        }
        ReloadOutcome::ActivatedByFile => {
            emit_ks_reload_audit(
                state,
                AuditReason::FileActivated,
                "kill-switch activated via file reload",
            );
        }
        ReloadOutcome::FailClosed(ref reason) => {
            let detail = format!("fail-closed: {reason}");
            emit_ks_reload_audit(state, AuditReason::FailClosed, &detail);
        }
    }
}
