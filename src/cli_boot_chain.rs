//! The chain at the start (I4): loads it, or archives it as corrupted and begins a new one; detects
//! and records a crash of the predecessor; records a start as root.
//!
//! A child module of `cli` (`mod boot_chain`), whose private items it sees through `use super::*`;
//! `pub(super)` marks what `cli`, its other children or its cells need.

use super::*;

/// Loads the audit chain, or archives it and resets it. A reset is for corruption; in a home that
/// is set up, a chain without HMACs is a manipulation and is handled the same way, and so is a
/// wrong HMAC, since the key comes from the opened hull. An error while reading does not reset
/// anything but ends the start.
///
/// ⛔ It runs under the start-load lock of the caller (`lock`) and takes none itself: the loaded
/// chain and the reset one both come from that lock and are in its held mode;
/// `archive_and_reset_audit` writes with a bare `save_to_file`.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn load_or_reset_audit<'l>(
    lock: &'l mut crate::audit::AuditLock,
    dir: &Path,
    hmac_key: &[u8; 32],
    ks_verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<crate::audit::LockedChain<'l>, i32> {
    let audit = match KeyedChain::load_without_tail_anchor(lock.path(), hmac_key) {
        Ok(store) => lock.hold(store),
        // The corrupted file is archived as `.corrupted.json`, so it can still be examined, and the
        // start goes on with a new chain.
        Err(e) if start_archives_as_corrupted(&e) => {
            match archive_and_reset_audit(lock, dir, hmac_key, ks_verifying_key) {
                Ok(store) => store,
                Err(msg) => {
                    diag!("error: {}", crate::sanitize::sanitize_cli_echo(&msg));
                    return Err(1);
                }
            }
        }
        Err(e) => {
            diag!(
                "error: audit store: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return Err(1);
        }
    };
    Ok(audit)
}

/// The errors of the chain for which the start archives it as corrupted (`load_or_reset_audit`):
/// the ONE source for the start and for the warning of `status`. They are manipulation or
/// corruption, and a record without an HMAC (written without a key, or the field was emptied),
/// since every chain has HMACs from its first record.
///
/// `HmacMismatch` means a change too (`THREAT_MODEL` T12): only the opened hull of the root file
/// gives the key, and a wrong passphrase ends in I2 already. Without a key (`status`) it never
/// occurs.
pub(super) fn start_archives_as_corrupted(error: &crate::audit::AuditError) -> bool {
    matches!(
        error,
        crate::audit::AuditError::SequenceMismatch { .. }
            | crate::audit::AuditError::PrevHashMismatch { .. }
            | crate::audit::AuditError::RecordHashMismatch { .. }
            | crate::audit::AuditError::HmacMissing { .. }
            | crate::audit::AuditError::HmacPresenceMismatch { .. }
            | crate::audit::AuditError::HmacMismatch { .. }
    )
}

/// The remedy for a chain that cannot be read; the start does not archive it.
const CHAIN_UNREADABLE_REMEDY: &str =
    "if audit.json is damaged, do not delete the gateway home, restore it from your backup";

/// The remedy for a chain that the start archives ([`start_archives_as_corrupted`]).
pub(super) const CHAIN_ARCHIVED_REMEDY: &str = "'gateway start' archives this chain and deletes \
                                                the kill-switch state - back up the gateway home \
                                                first";

/// What to do about a chain that does not load with the error `error`: the ONE source for the start
/// and every command. `None` if the text of the error has a remedy of its own (the tail anchor,
/// `cli_util.rs::verify_tail_anchor_at`), and for an error that loading does not give.
pub(crate) fn chain_remedy(error: &crate::audit::AuditError) -> Option<&'static str> {
    match error {
        crate::audit::AuditError::IoError(_) => Some(CHAIN_UNREADABLE_REMEDY),
        error if start_archives_as_corrupted(error) => Some(CHAIN_ARCHIVED_REMEDY),
        _ => None,
    }
}

/// Reports the remedy for `error` ([`chain_remedy`]), below the line with the error itself.
pub(crate) fn report_chain_remedy(error: &crate::audit::AuditError) {
    if let Some(remedy) = chain_remedy(error) {
        diag!("hint:  {remedy}");
    }
}

/// The text of `error` with its remedy ([`chain_remedy`]), for a caller that hands on one text.
/// ⛔ Only for the operator: a record has the text of `error` itself.
pub(crate) fn chain_fault(error: &crate::audit::AuditError) -> String {
    match chain_remedy(error) {
        Some(remedy) => format!("{error}; {remedy}"),
        None => error.to_string(),
    }
}

/// Detects from the chain that the predecessor did not end cleanly (a GATEWAY_STARTED without a
/// GATEWAY_STOPPED), appends `GATEWAY_CRASH_DETECTED` with what the PID file, the last record and
/// the reported reason say, saves at once and warns the operator.
///
/// The reason comes only from a note of that run (`abort.rs`; it is bound to the seq of its
/// `GATEWAY_STARTED`). Such a note stays until the next run replaces it, so if this start fails,
/// the next one names the same reason. A note of another run or in the wrong form is removed after
/// the record; a note without an unfinished run is removed with a warning and without a record.
///
/// ⛔ The chain decides whether there was a crash and not the note: it covers SIGKILL, lack of
/// memory and a power failure too, which leave no note.
///
/// ⛔ It runs under the start-load lock of the caller and takes none itself; it saves with a bare
/// `save_to_file`.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn detect_crash_at_boot(
    audit: &mut KeyedChain,
    audit_path: &Path,
    dir: &Path,
    crashed_pid_info: Option<(u32, u64)>,
) -> Result<(), i32> {
    // Fail-closed: if the anchor in the pivot cannot be read, the start ends HERE. "Cannot be found
    // out" never means "no crash", and the error belongs here and not to the later check of the
    // origin (I5), which reads the same pivot only for some chains.
    let unfinished = match audit.unfinished_run() {
        Ok(run) => run,
        Err(e) => {
            diag!(
                "error: audit crash detection: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return Err(1);
        }
    };
    let note = match crate::abort::read_note(dir) {
        Ok(note) => note,
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return Err(1);
        }
    };
    let Some(run) = unfinished else {
        return clear_stray_abort_note(dir, &note);
    };
    let reported = match &note {
        crate::abort::NoteFile::Valid(note) if note.belongs_to(run) => Some(note),
        _ => None,
    };
    // The last saved record is where the gap begins: what happened after it can be missing. Each
    // entrance (socket and door) runs up to `proxy_accept.rs::MAX_CONNECTIONS` requests at the same
    // time.
    let (last_seq, last_ts) = audit
        .records()
        .last()
        .map(|r| (r.seq, r.ts.clone()))
        .unwrap_or((0, "unknown".to_string()));
    let detail = crash_detail(crashed_pid_info, last_seq, &last_ts, reported);
    if let Err(e) = audit.append(&AuditEvent {
        event_kind: EventKind::GatewayCrashDetected,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id: "system",
        action: "start",
        decision: AuditDecision::None,
        reason_code: AuditReason::UngracefulShutdown,
        detail: &detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }) {
        // I-41: the start fails closed. The event is exempt from the cap, so what can fail is
        // serializing, the end of the sequence numbers or the absolute limit.
        diag!(
            "error: cannot append GATEWAY_CRASH_DETECTED: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return Err(1);
    }
    // It is saved at once, so the event is not lost if one of the phases I5 to I10 fails; a note
    // that is not bound to the run is removed only after that.
    if let Err(e) = audit.save_to_file(audit_path) {
        diag!(
            "CRITICAL: crash detection event: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return Err(1);
    }
    announce_crash(last_seq, &last_ts, reported);
    if reported.is_none() {
        remove_abort_note(dir)?;
    }
    Ok(())
}

/// The `detail` of `GATEWAY_CRASH_DETECTED`: PID and start time from the PID file that was left
/// behind (`no_pid_info` without one), the last saved record, and the reported reason
/// (`reported:none` without a note of that run).
fn crash_detail(
    crashed_pid_info: Option<(u32, u64)>,
    last_seq: u64,
    last_ts: &str,
    reported: Option<&crate::abort::AbortNote>,
) -> String {
    let run = match crashed_pid_info {
        Some((pid, epoch)) => format!("crashed_pid:{pid};started_at:{epoch}"),
        None => "no_pid_info".to_string(),
    };
    let reason = match reported {
        Some(note) => format!(
            "reported:internal_error;at:{};reported_at:{}",
            note.place(),
            note.time()
        ),
        None => "reported:none".to_string(),
    };
    format!("{run};last_audit_seq:{last_seq};last_audit_ts:{last_ts};{reason}")
}

/// Warns the operator that the predecessor did not end cleanly: the reported reason or that none
/// was recorded, the window from the last saved record on, and what to do.
fn announce_crash(last_seq: u64, last_ts: &str, reported: Option<&crate::abort::AbortNote>) {
    let last_ts = crate::sanitize::sanitize_cli_echo(last_ts);
    diag!("WARNING: previous daemon did not shut down cleanly");
    match reported {
        Some(note) => diag!(
            "  reason: internal error (at {}), {}",
            note.place(),
            note.time()
        ),
        None => diag!(
            "  reason: not recorded (ended from outside, out of memory, power loss, a failed start, or a fault it could not report)"
        ),
    }
    diag!("  last audit record: seq={last_seq} ts={last_ts}");
    diag!("  audit events between {last_ts} and crash may be missing");
    diag!("  action: check provider logs for unrecorded requests in this window");
}

/// Removes a note for which the chain shows no unfinished run, with a warning and without a
/// record.
fn clear_stray_abort_note(dir: &Path, note: &crate::abort::NoteFile) -> Result<(), i32> {
    if matches!(note, crate::abort::NoteFile::Absent) {
        return Ok(());
    }
    diag!("WARNING: abort note without an unfinished run in the audit trail - removed");
    remove_abort_note(dir)
}

/// Removes the note; if that fails, the start ends here with the cause.
fn remove_abort_note(dir: &Path) -> Result<(), i32> {
    crate::abort::remove_note(dir).map_err(|e| {
        diag!(
            "error: cannot remove {}: {}",
            crate::abort::NOTE_FILE,
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        1
    })
}

/// Records a start as root: if one of the UIDs of the process in `resuids` (real, effective, saved;
/// the caller reads them with `boot::read_resuids`) is 0, `--allow-root` was given, since otherwise
/// `boot::run_process` refuses root. It appends `GATEWAY_ROOT_OVERRIDE` and saves at once. If the
/// UIDs could not be read (`resuids` is an `Err`), the daemon does not start.
///
/// ⛔ It runs under the start-load lock of the caller and takes none itself; it saves with a bare
/// `save_to_file`.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn book_root_override(
    audit: &mut KeyedChain,
    audit_path: &Path,
    resuids: Result<crate::boot::Resuids, String>,
) -> Result<(), i32> {
    // I4, I-49 (1): `boot::run_process` is the only public entry and refuses root BEFORE
    //     `cli::run`, so a UID of 0 here means that --allow-root was given. The event is saved at
    //     once, as in `detect_crash_at_boot`, so it is not lost if the start fails later. (The
    //     anchor for I-49 is at `boot.rs::enforce_refuse_root`, only once in `src`:
    //     MATRIX_RULES §V.13.)
    match resuids {
        Ok(uids) => {
            if uids.any_zero() {
                let detail = format!(
                    "uid_real:{};uid_effective:{};uid_saved:{}",
                    uids.real, uids.effective, uids.saved
                );
                if let Err(e) = audit.append(&AuditEvent {
                    event_kind: EventKind::GatewayRootOverride,
                    policy_hash: crate::audit::POLICY_HASH_NONE,
                    subject_id: "system",
                    action: "start",
                    decision: AuditDecision::None,
                    reason_code: AuditReason::AllowRootFlag,
                    detail: &detail,
                    resource_ref: "",
                    provider: "",
                    provider_model_id: "",
                    token_in: 0,
                    token_out: 0,
                    token_total: 0,
                    tls_info: None,
                }) {
                    diag!(
                        "error: cannot append GATEWAY_ROOT_OVERRIDE: {}",
                        crate::sanitize::sanitize_cli_echo(&e.to_string())
                    );
                    return Err(1);
                }
                if let Err(e) = audit.save_to_file(audit_path) {
                    diag!(
                        "CRITICAL: root override event: {}",
                        crate::sanitize::sanitize_cli_echo(&e.to_string())
                    );
                    return Err(1);
                }
            }
        }
        Err(e) => {
            // Fail-closed: without knowing the UIDs the daemon does not start.
            diag!(
                "error: {} — cannot verify process privileges",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return Err(1);
        }
    }
    Ok(())
}

/// What the state file of the kill switch said at the reset, in the words of the note
/// ([`ks_state_label`]).
struct KsStateLabel {
    active: String,
    seq: String,
}

/// The state and the number in the state file as a label; `unknown` and `none` if it cannot be
/// verified. The anchor is 0, since only the chain that is dropped here could say whether the file
/// is the newest one; what the state proves is for `audit_anchor.rs::OpenReset::from_before` to
/// judge. ⛔ Do NOT let this end the reset.
fn ks_state_label(dir: &Path, vk: &ed25519_dalek::VerifyingKey) -> KsStateLabel {
    match kill_switch::load_verified_state(
        &dir.join(KILL_SWITCH_FILE),
        &dir.join(KILL_SWITCH_SIG_FILE),
        vk,
        0,
        kill_switch::KsSeqBinding::MonotonicAnchor,
    ) {
        Ok((active, seq)) => KsStateLabel {
            active: active.to_string(),
            seq: seq.to_string(),
        },
        Err(_) => KsStateLabel {
            active: "unknown".to_string(),
            seq: "none".to_string(),
        },
    }
}

/// Archives the corrupted audit file of the lock `lock` as `audit.corrupted.json` and begins a new
/// chain, which comes from the lock and is in its held mode.
///
/// The corrupted file has both names (`persist.rs::add_name`) until the new chain replaces it; if
/// the run ends before that, the next one finishes the reset.
///
/// The state of the kill switch is deleted, since its anchor against replay (the last number) is
/// lost with the audit. If that fails, it is an `Err` (fail-closed).
///
/// ⛔ The tail anchor (E7) survives the reset: `persist_tail_anchor` keeps the highest value and
/// never lowers it (`AUDIT_HMAC_SPEC` §7). The reset chain has ONE record, so if the old one had
/// more, it is BELOW the anchor, and this very start ends at the check of the tail anchor
/// (`boot_i4_audit`), as does every load with the key in a command, until `gateway audit reanchor`
/// certifies the state. If the old chain had only one record too, the start ends in I5, since no
/// record anchors the policy any more (`POLICY_SPEC` §3.4).
///
/// ⛔ The previous state of the kill switch is read BEFORE it is deleted; after that it cannot be
/// found out any more.
///
/// ⛔ The note is written ALSO if there was nothing to delete. A second reset, after the archive was
/// removed, archives the chain with the first note in it and finds no files of the kill switch;
/// without a note the new chain would say nothing, and `off` would be allowed again.
pub(super) fn archive_and_reset_audit<'l>(
    lock: &'l mut crate::audit::AuditLock,
    dir: &Path,
    hmac_key: &[u8; 32],
    ks_verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<crate::audit::LockedChain<'l>, String> {
    const RESET_INFO: &str = "CRITICAL: corrupted audit file archived (chain verification failed)";
    let audit_path = lock.path().to_path_buf();
    let archive = crate::audit::corrupted_audit_path(&audit_path);
    use crate::persist::{add_name, NameError};
    add_name(&audit_path, &archive).map_err(|e| match e {
        NameError::Taken => crate::sanitize::sanitize_cli_echo(&format!(
            "archive already exists: {} - move it out of the gateway home, then start again",
            sanitize_path_display(&archive)
        )),
        NameError::Failed(e) => crate::sanitize::sanitize_cli_echo(&format!("archive audit: {e}")),
    })?;
    // The archive becomes read-only, as a further barrier. A failure does not end the reset, since
    // the integrity comes from the HMACs and the chain and not from the mode (as in
    // `build_and_persist_rotation`), but it is NEVER silent: a warning, and a note in the event.
    let mut archive_readonly_label = String::from("ok");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o400)) {
            archive_readonly_label = format!("failed:{e}");
            diag!(
                "warning: cannot set archive read-only (0o400): {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
        }
    }
    diag!("info: {RESET_INFO}: {}", sanitize_path_display(&archive));
    let before = ks_state_label(dir, ks_verifying_key);
    let ks_deleted = crate::cli_kill_switch::delete_kill_switch_state_at_audit_reset(dir)?;
    let mut store = lock.hold(KeyedChain::new(hmac_key));
    // I-5: a change of the state of the kill switch has to be in the audit. The first record of the
    // new chain tells of the reset, whatever its reason was; otherwise there would only be the line
    // on stderr, which does not last.
    {
        let detail = format!(
            "{}{};ks_seq_before={};\
             archive_readonly={archive_readonly_label};{RESET_INFO}: {}",
            crate::audit::KS_BEFORE_PREFIX,
            before.active,
            before.seq,
            sanitize_path_display(&archive)
        );
        if let Err(e) = store.append(&AuditEvent {
            event_kind: EventKind::KillSwitchResetOnAuditReset,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: "system",
            action: "audit-reset",
            decision: AuditDecision::None,
            reason_code: AuditReason::CorruptionArchived,
            detail: &detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        }) {
            return Err(format!("cannot append reset audit event: {e}"));
        }
        // ⛔ It is saved at once, as in `detect_crash_at_boot`: if the start ends later, for example
        // at the check of the kill switch after the reset, there would be no trace otherwise.
        if let Err(e) = store.save_to_file(&audit_path) {
            return Err(format!("reset audit event: {e}"));
        }
        // The operator reads the same previous state here as later at the gate for the reset.
        let previous = crate::audit::OpenReset::from_before(&before.active).label();
        if ks_deleted {
            diag!(
                "info: kill-switch state deleted (audit reset; previous state: \
                 {previous}) — re-establish it deliberately before use"
            );
        } else {
            diag!(
                "info: no kill-switch state present at audit reset (previous state: \
                 {previous}) — re-establish it deliberately before use"
            );
        }
    }
    Ok(store)
}
