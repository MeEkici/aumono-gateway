//! Booking and saving the chain while the daemon runs: the refusals before any route and at the
//! administration, the merge with the disk, the save, and the stop if one of them fails (stage 4 of
//! I-3, I-41).
//!
//! A child module of `proxy` (`mod booking`), whose private items it sees through `use super::*`;
//! `pub(super)` is what `proxy`, its other children or its cells need.

use super::*;

/// The sentence of the answer and of the line when the audit lock cannot be taken.
pub(super) const LOCK_FAILED_SENTENCE: &str = "audit lock failed";

/// The sentence of the answer and of the line when the save of the chain does not complete.
pub(super) const PERSIST_FAILED_SENTENCE: &str = "audit persist failed";

/// The cause of a stop of stage 4 of I-3, with its error. It decides the `reason_code` of
/// `GATEWAY_AUDIT_FAILURE` and the sentence of the line and of the answer.
///
/// The types keep the causes apart: a `SaveError` can only be booked as a failed save, a
/// `KsSignError` only as the state of the kill switch, a `LockError` only as the lock. Switching
/// the kill switch on without its record before the commit point is [`Self::KillSwitchUnbooked`].
pub(super) enum StopCause {
    /// Appending to the chain failed: a record did not reach it, or behind the buffer of a request
    /// it is above its cap.
    Append(crate::audit::AuditError),
    /// Reading the chain failed, for example the anchor of the secret store when a secret is
    /// loaded.
    Read(crate::audit::AuditError),
    /// The save of the chain did not complete. If it takes the lock itself, a failure of that
    /// belongs here too.
    Persist(crate::audit::SaveError),
    /// The audit lock could not be taken before the core.
    Lock(crate::audit::LockError),
    /// The signed state of the kill switch was not written; the chain is saved.
    KillSwitchState(crate::kill_switch::KsSignError),
    /// Switching the kill switch on was not booked: an open intent blocks it, or its own cannot be
    /// written. There is no record of the kill switch, and the state on disk stays as it was.
    KillSwitchUnbooked(String),
}

impl StopCause {
    /// The `reason_code` of `GATEWAY_AUDIT_FAILURE`.
    fn reason_code(&self) -> AuditReason {
        match self {
            Self::Append(_) => AuditReason::AuditAppendFailed,
            Self::Read(_) => AuditReason::AuditReadFailed,
            Self::Persist(_) => AuditReason::AuditPersistFailed,
            Self::Lock(_) => AuditReason::FlockFailed,
            Self::KillSwitchState(_) | Self::KillSwitchUnbooked(_) => {
                AuditReason::KillSwitchStatePersistFailed
            }
        }
    }

    /// The sentence that the line and the answer name.
    pub(super) fn sentence(&self) -> &'static str {
        match self {
            Self::Append(_) => "audit append failed",
            Self::Read(_) => "audit read failed",
            Self::Persist(_) => PERSIST_FAILED_SENTENCE,
            Self::Lock(_) => LOCK_FAILED_SENTENCE,
            Self::KillSwitchState(_) => "kill-switch state not persisted",
            Self::KillSwitchUnbooked(_) => "kill-switch not recorded",
        }
    }

    /// The message of the error.
    pub(super) fn cause(&self) -> String {
        match self {
            Self::Append(e) | Self::Read(e) => e.to_string(),
            Self::Persist(e) => e.to_string(),
            Self::Lock(e) => e.to_string(),
            Self::KillSwitchState(e) => e.to_string(),
            Self::KillSwitchUnbooked(cause) => cause.clone(),
        }
    }
}

/// Stage 4 of I-3 for every cause outside `persist_audit`: `GATEWAY_AUDIT_FAILURE`, exempt from the
/// cap (I-41), with the `reason_code` of the cause (best effort), then the shutdown with the reason
/// `ShutdownReason::AuditFailure`, then the CRITICAL line with the sentence of the cause. If the
/// record fails too, a second line says so.
///
/// It saves first and reports after that: record and stop stand before a line goes out. The answer
/// of the running request still goes out; on purpose there is no gate here that holds it back.
///
/// ⛔ The caller must NOT hold the mutex of the chain: `std::sync::Mutex` is not reentrant, and this
/// fn takes it itself.
pub(super) fn audit_failure_stop(state: &ProxyState, context: &str, cause: &StopCause) {
    let err_detail = cause.cause();
    let detail = format!("{context}: {err_detail}");
    // An event of the infrastructure, not a decision by the policy: the hash names the policy in
    // force at the moment of the failure. It is context, not the ground of a decision, so it is the
    // CURRENT policy and not the snapshot of a request. The way of a decision (decide, egress,
    // tunnel) does hand its snapshot on.
    let active = state.active();
    let dropped = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind: EventKind::GatewayAuditFailure,
                policy_hash: active.checked.checked_policy().hash(),
                subject_id: "system",
                action: "",
                decision: AuditDecision::Deny,
                reason_code: cause.reason_code(),
                detail: &detail,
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
    state.shutdown.trigger(ShutdownReason::AuditFailure);
    state.output.diag(format_args!(
        "CRITICAL: {} ({}) — shutting down: {}",
        cause.sentence(),
        crate::sanitize::sanitize_cli_echo(context),
        crate::sanitize::sanitize_cli_echo(&err_detail)
    ));
    if let Some(e2) = dropped {
        state.output.diag(format_args!(
            "CRITICAL: audit failure event dropped: {}",
            crate::sanitize::sanitize_cli_echo(&e2.to_string())
        ));
    }
}

/// Books a request that was refused before any route (an error of the wire, the identity of the
/// peer, the schema): `action` is empty, since there is no action yet. Subject, reason and detail
/// come from the caller.
pub(super) fn audit_proxy_deny(
    state: &ProxyState,
    subject_id: &str,
    reason_code: AuditReason,
    detail: &str,
) {
    book_proxy_deny(state, subject_id, "", reason_code, detail);
}

/// The ONE place that books `PROXY_REQUEST_DENY`: for requests refused before any route
/// (`audit_proxy_deny`, `action` empty) and for refused requests of the administration, there WITH
/// `action` (from the one table `wire.rs::AdminRoute::action`). `action` and `reason_code` tell
/// them apart, so there is no kind of event of their own.
pub(super) fn book_proxy_deny(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    reason_code: AuditReason,
    detail: &str,
) {
    // As in `audit_failure_stop`: EVERY reason of these helpers lies BEFORE the policy is
    // evaluated, so there is no snapshot of a request under which this was decided; the hash is
    // context.
    let active = state.active();
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let append_err = audit
        .append(&AuditEvent {
            event_kind: EventKind::ProxyRequestDeny,
            policy_hash: active.checked.checked_policy().hash(),
            subject_id,
            action,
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
        .err();
    drop(audit);
    if let Some(e) = append_err {
        audit_failure_stop(state, "PROXY_REQUEST_DENY append", &StopCause::Append(e));
    }
}

/// The sentence when a merge before the judgement does not complete: in the answer of a route and
/// in the verdict of the reload of the kill switch. It is the same in both arms of
/// [`crate::audit::SaveError`]: such a merge writes no record of its own, the route refuses, and
/// the reload of the kill switch judges fail-closed. A line of the daemon names the cause
/// ([`report_refusal_cause`]).
pub(super) const PREMERGE_NOT_COMPLETED: &str = "audit chain merge did not complete";

/// Reports the cause of a refusal as a line to `output`; the answer itself has only the fixed
/// sentence `sentence`.
pub(super) fn report_refusal_cause(
    output: &crate::report::Sink,
    sentence: &str,
    cause: &dyn std::fmt::Display,
) {
    output.diag(format_args!(
        "error: {sentence}: {}",
        crate::sanitize::sanitize_cli_echo(&cause.to_string())
    ));
}

/// The merge [`merge_chain_from_disk`] did not complete; the output names the cause already. The
/// caller judges fail-closed.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct PremergeFailed;

/// Brings the chain in memory up to the state on disk. `Err` means that the merge did not complete:
/// taking its lock failed, or its save did not complete, whether that has changed the disk already
/// or not ([`crate::audit::SaveError`]). The cause goes to `output`.
///
/// ⛔ ONE source for both reloads (the file of the kill switch and the policy) and for the routes of
/// the administration that judge by the chain. Without it they would judge by a chain in memory
/// that does not know a change by a command of the CLI: the daemon itself saves only at the END of
/// a request.
///
/// It measures TWICE, on purpose. `merge_required` is a gate WITHOUT the lock ("is the flock worth
/// it at all?"); the measurement that counts is the one of `merge_and_save` UNDER the flock, since
/// only there nobody can change the file any more. Without the gate EVERY reload would take the
/// flock (cell `s6_unchanged_file_must_not_touch_audit_on_reload`).
///
/// The flock is taken without waiting (`LOCK_NB`). Busy means that a writer is in the middle of its
/// work, and there is no stable state to fetch at that moment: go on with the chain in memory,
/// because the way of a decision never waits here. Holding the flock for good is no new attack: it
/// stops the save of the requests anyway. If taking it fails for another reason, the merge did not
/// complete.
///
/// ⛔ The caller holds the mutex of the chain already (the order: mutex, then flock, I-41).
pub(super) fn merge_chain_from_disk(
    audit: &mut KeyedChain,
    audit_path: &std::path::Path,
    output: &crate::report::Sink,
) -> Result<(), PremergeFailed> {
    let failed = |cause: &dyn std::fmt::Display| {
        report_refusal_cause(output, PREMERGE_NOT_COMPLETED, cause);
        PremergeFailed
    };
    if !audit.merge_required(audit_path) {
        return Ok(());
    }
    match audit.try_lock(audit_path) {
        Ok(mut held) => held.merge_and_save(audit_path).map_err(|e| failed(&e)),
        Err(crate::audit::TryLockError::Busy) => Ok(()),
        Err(crate::audit::TryLockError::Failed(e)) => Err(failed(&e)),
    }
}

/// Appends the buffer of a request to the shared chain and consumes it
/// ([`KeyedChain::append_buffer`]).
///
/// `seq`, `prev_hash`, `record_hash` and `record_hmac` come from the state of the shared chain.
/// Each event keeps its timestamp, which it got when it went into the buffer; the PID is that of
/// this process, where the buffer lived.
///
/// SECURITY: the mutex of the shared chain is held only while the buffer is appended (at the cap in
/// the regime `rotate` with a rotation, mutex, then flock). The request to the provider runs
/// WITHOUT it.
///
/// Err: the cap is reached (also behind the whole buffer), the rotation failed, the chain is
/// wedged, the numbers are used up (`SequenceExhausted`), or a record could not be serialized. What
/// stands in the chain already stays, and the caller starts the stop of stage 4 (I-3, I-41).
pub(super) fn merge_temp_audit(
    shared: &Mutex<KeyedChain>,
    temp: RequestBuffer,
) -> Result<(), crate::audit::AuditError> {
    let mut store = shared.lock().unwrap_or_else(|e| e.into_inner());
    store.append_buffer(temp)
}

/// Saves the chain to disk; before that it merges records that others have written (such as those
/// of a command that switches the kill switch), where `merge_verdict` asks for it.
///
/// The steps (order of the locks in the whole process: the mutex of the chain BEFORE the flock,
/// I-41):
/// 1. The mutex, which orders the threads of the daemon.
/// 2. The flock, waiting until commands of the CLI are done. If taking it fails, the merge goes on
///    without it (`merge_and_save_without_lock`, as at the stop and when a start is aborted), and a
///    warning says so.
/// 3. `merge_and_save`: new records are appended, and without new ones nothing is written. The file
///    is written anew only if the disk does not have every record in its place.
/// 4. Mutex and flock are released, and only then the lines go out.
///
/// Stage 4 of I-3, fail-closed: if the save fails, the shutdown flag is set. The running request is
/// still answered, no new one is accepted, and the gateway stops: a security system that sees
/// nothing is worse than none.
///
/// Returns `true` if the state in memory is on disk, merged with it, with or without the lock.
/// `false`: the save failed, and stage 4 (`GATEWAY_AUDIT_FAILURE` and the shutdown flag) has been
/// started HERE already, so the caller does NOT call `audit_failure_stop` as well (the event would
/// be booked twice). Whoever needs the record on disk BEFORE a promise (the ACK of a tunnel) checks
/// the value; where the request is answered anyway, it is dropped with `let _ =`.
#[must_use]
pub(super) fn persist_audit(state: &ProxyState) -> bool {
    // The order of the locks in the whole process: the mutex of the chain BEFORE the flock (I-41;
    // the doc of `audit_rotation.rs::rotate_for_cap` names everything that takes them while the
    // daemon runs). `rotate_for_cap` always runs UNDER the mutex (`push_record`, `enforce_cap`) and
    // waits for the flock. If `persist_audit` took the flock first, both threads would wait for
    // each other for ever. The price: the mutex also covers the wait for the flock while a command
    // of the CLI holds it; the work on the disk runs under the mutex anyway.
    //
    // ⛔ The snapshot of the policy BEFORE the mutex: `active()` holds its lock only for the clone
    // of the `Arc` and releases it at once. So it is NEVER held together with mutex or flock, and
    // their order stays as it is.
    let active = state.active();
    // It saves first and reports after that: the lines arise under mutex and flock and go out only
    // when both are free and a stop that is due stands.
    let mut lines = Vec::new();
    let persisted = 'persist: {
        let mut store = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        let lock_error = match store.lock_blocking(&state.audit_path) {
            Ok(mut held) => {
                let saved = held.merge_and_save(&state.audit_path);
                break 'persist stop_unless_saved(saved, &mut held, state, &active, "", &mut lines);
            }
            Err(e) => e,
        };
        lines.push(format!(
            "warning: audit lock failed (continuing best-effort): {}",
            crate::sanitize::sanitize_cli_echo(&lock_error.to_string())
        ));
        let saved = store.merge_and_save_without_lock(&state.audit_path);
        stop_unless_saved(
            saved,
            &mut store,
            state,
            &active,
            " without lock",
            &mut lines,
        )
    };
    for line in &lines {
        state.output.diag(format_args!("{line}"));
    }
    persisted
}

/// The end of [`persist_audit`] on both ways. `saved` is the result of its save: with the lock
/// (`way` empty, `chain` in held mode) or without it (`way` " without lock").
///
/// If it failed, stage 4 of I-3: the CRITICAL line to `lines`, `GATEWAY_AUDIT_FAILURE` best effort
/// into the chain, and the shutdown; line and record name the way. Returns `true` if the state in
/// memory is on disk.
fn stop_unless_saved(
    saved: Result<(), crate::audit::SaveError>,
    chain: &mut KeyedChain,
    state: &ProxyState,
    active: &ActivePolicy,
    way: &str,
    lines: &mut Vec<String>,
) -> bool {
    let Err(e) = saved else {
        return true;
    };
    // Stage 4 of I-3, fail-closed: the save did not complete, so the gateway stops.
    // GATEWAY_AUDIT_FAILURE is best effort: it is only in memory until the save at the shutdown,
    // and a disk that is still full then loses it. That is why the CRITICAL line is the message
    // that counts.
    lines.push(format!(
        "CRITICAL: audit persist{way} — shutting down: {}",
        crate::sanitize::sanitize_cli_echo(&e.to_string())
    ));
    let detail = format!("merge_and_save{way}: {e}");
    // If this record fails too, there is NO `audit_failure_stop` (the mutex is held, and it would
    // come back here): a second line says so, and the shutdown follows at once.
    if let Err(e2) = chain.append(&AuditEvent {
        event_kind: EventKind::GatewayAuditFailure,
        policy_hash: active.checked.checked_policy().hash(),
        subject_id: "system",
        action: "",
        decision: AuditDecision::Deny,
        reason_code: AuditReason::AuditPersistFailed,
        detail: &detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }) {
        lines.push(format!(
            "CRITICAL: audit failure event dropped: {}",
            crate::sanitize::sanitize_cli_echo(&e2.to_string())
        ));
    }
    state.shutdown.trigger(ShutdownReason::AuditFailure);
    false
}
