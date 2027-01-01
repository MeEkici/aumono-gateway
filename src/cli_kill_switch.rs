//! The commands of the kill switch and the recovery of one that was interrupted.

use std::path::Path;

use crate::audit::{AuditDecision, AuditEvent, AuditLock, AuditReason, EventKind, KeyedChain};
use crate::cli_util::{open_root_interactive, AUDIT_FILE, KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE};
use crate::kill_switch::{self, KillSwitch, KsGate, KsToggleError, INTENT_FILE};
use crate::report::{diag, out};
use crate::sanitize::sanitize_path_display;

/// Deletes the state of the kill switch when a corrupted audit chain is reset
/// (`cli_boot_chain.rs::archive_and_reset_audit`). If that fails, it is an `Err` (fail-closed),
/// since the protection against replay depends on it.
///
/// It removes the files directly, without checking `exists()` before, which would be a race; a file
/// that is not there is fine. After that it syncs the directory, as
/// `kill_switch.rs::save_signed_state` does: otherwise a power failure right after the removal
/// could bring the old state back.
///
/// `Ok(true)` if something was deleted, `Ok(false)` if nothing was there; the caller records and
/// reports it.
pub(crate) fn delete_kill_switch_state_at_audit_reset(state_dir: &Path) -> Result<bool, String> {
    let ks_json = state_dir.join(KILL_SWITCH_FILE);
    let ks_sig = state_dir.join(KILL_SWITCH_SIG_FILE);
    let mut deleted = false;
    match std::fs::remove_file(&ks_json) {
        Ok(()) => deleted = true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot delete kill-switch json during audit reset: {e} - \
                 anti-replay protection compromised"
            ));
        }
    }
    match std::fs::remove_file(&ks_sig) {
        Ok(()) => deleted = true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot delete kill-switch sig during audit reset: {e} - \
                 anti-replay protection compromised"
            ));
        }
    }
    if deleted {
        crate::persist::fsync_dir(&ks_json).map_err(|e| {
            format!(
                "cannot fsync state dir after kill-switch delete: {e} - \
                 durability not guaranteed"
            )
        })?;
    }
    Ok(deleted)
}

// The gates and the intent file are in the core `kill_switch.rs`: the commands and the daemon
// switch in ONE way (`kill_switch::apply_toggle`).

/// Recovers a switch of the kill switch that was interrupted.
///
/// ⛔ The intent file has neither a signature nor an HMAC. Its values must NOT get into
/// `save_signed_state`: the operator would sign, with the passphrase, whatever an attacker wrote
/// into the file (`INVARIANTS.md` I-5).
///
/// The rule: the intent file decides only **WHETHER** an operation is open (as in
/// `SECRET_STORE_SPEC §6.2`). **WHAT** is restored comes only from the audit chain, whose HMACs are
/// verified, and HOW FAR the operation got follows from comparing the number in the chain with the
/// one in the signed state file ([`state_behind_the_chain`]). The form of the fields in the intent
/// is checked strictly ([`check_intent_form`]), but their values decide nothing.
///
/// It runs under the audit lock of the caller (`lock`): every chain that it loads comes from that
/// lock and is in its held mode. `Ok` is the dropped line that its load has reported, so the later
/// load of the command does not report it again.
fn recover_pending_ks_op(
    lock: &mut AuditLock,
    dir: &Path,
    keys: &crate::key_root::DerivedKeys,
) -> Result<Option<crate::audit::NamedLine>, String> {
    recover_pending_ks_op_with(lock, dir, keys, crate::persist::remove_if_present)
}

/// [`recover_pending_ks_op`] with the removal of the intent handed in; the program calls it only
/// with `persist::remove_if_present`.
///
/// I-45 (a): both keys come from ONE root and are handed over together (`keys`); two parameters of
/// the same type `&[u8; 32]` could be mixed up at every call.
///
/// The intent is removed LAST: if it stays, the error names the cause, and the next run starts
/// over.
/// ⛔ The message tells the REAL result and never a value from the intent file, which would show the
/// operator what an attacker wrote into it.
fn recover_pending_ks_op_with(
    lock: &mut AuditLock,
    dir: &Path,
    keys: &crate::key_root::DerivedKeys,
    remove_intent: fn(&Path) -> Result<(), std::io::Error>,
) -> Result<Option<crate::audit::NamedLine>, String> {
    let intent_path = dir.join(INTENT_FILE);
    let Some(text) = read_pending_intent(&intent_path)? else {
        return Ok(None);
    };
    if let Err(malformed) = check_intent_form(&text) {
        emit_recovery_failed_audit(lock, &malformed.record, &keys.audit_hmac);
        return Err(unusable_intent(&malformed.cause, &intent_path));
    }

    let audit_path = lock.path().to_path_buf();
    let mut audit = lock.load(&keys.audit_hmac).map_err(|ae| {
        format!(
            "recovery: audit corrupted: {}",
            crate::cli::chain_fault(&ae)
        )
    })?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing);
    let behind = state_behind_the_chain(dir, &audit, &signing_key.verifying_key())?;
    match behind {
        Some((seq, active)) => kill_switch::save_signed_state(
            &dir.join(KILL_SWITCH_FILE),
            &dir.join(KILL_SWITCH_SIG_FILE),
            active,
            seq,
            &signing_key,
        )
        .map_err(|e| {
            format!(
                "recovery: cannot save signed kill-switch: {e} - fix the cause, then re-run \
                 the command"
            )
        })?,
        None => record_cleared_intent(&mut audit, &audit_path),
    }

    remove_intent(&intent_path).map_err(|e| {
        crate::sanitize::sanitize_cli_echo(&format!(
            "pending kill-switch intent not removed: {e} - re-run the command once it can be \
             removed (path: {})",
            sanitize_path_display(&intent_path)
        ))
    })?;
    if behind.is_some() {
        diag!(
            "info: recovered pending kill-switch operation \
             (state re-derived from audit chain)"
        );
    } else {
        diag!(
            "info: cleared pending kill-switch intent without recovery \
             (re-run the command if the operation is still wanted)"
        );
    }
    Ok(audit.named_line())
}

/// What is wrong with the form of an intent.
struct MalformedIntent {
    /// The `detail` of the `RECOVERY_FAILED`.
    record: String,
    /// The cause in the message for the operator.
    cause: String,
}

/// Checks the form of the intent `text`: JSON with the three fields in their types.
///
/// ⛔ Only the FORM: no value leaves this function, so none can decide anything by accident
/// (`INVARIANTS.md` I-5, cell `recovery_derives_state_from_audit_not_intent`). It fails closed:
/// `write_intent_file` ALWAYS writes all fields, so an incomplete intent is a sign of manipulation
/// or corruption.
fn check_intent_form(text: &str) -> Result<(), MalformedIntent> {
    use serde_json::Value;
    let intent: Value = serde_json::from_str(text).map_err(|e| MalformedIntent {
        record: format!("malformed intent JSON: {e}"),
        cause: format!("intent file corrupted: {e}"),
    })?;
    let is_number = |field: &str| intent.get(field).is_some_and(Value::is_u64);
    for (field, is_wellformed) in [
        (
            "activate",
            intent.get("activate").is_some_and(Value::is_boolean),
        ),
        ("audit_seq_before", is_number("audit_seq_before")),
        ("ks_seq", is_number("ks_seq")),
    ] {
        if !is_wellformed {
            return Err(MalformedIntent {
                record: format!("intent file missing '{field}' field"),
                cause: format!("intent file invalid: missing '{field}'"),
            });
        }
    }
    Ok(())
}

/// What the chain says and the signed state in `dir` does not show yet, as (number, active): a
/// crash after T2, when the record is in the chain, and before T3, when the state is signed. `None`
/// if the state is not behind the chain.
///
/// The number AND the state come from the last record of the kill switch in the verified chain; the
/// pivot of a rotation gives them like such a record. A corrupted `detail` is an `Err` and not a
/// state that is guessed.
///
/// ⛔ It compares the numbers of the kill switch and NOT how many records there are: a cap rotation
/// starts counting the records anew, while the number goes on across it (I-5).
///
/// The state is read VERIFIED, with `MonotonicAnchor` and the anchor 0: only its number matters
/// here, and the signature proves that it is genuine. If it is missing, invalid or cannot be read,
/// it counts as behind the chain.
fn state_behind_the_chain(
    dir: &Path,
    audit: &KeyedChain,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<Option<(u64, bool)>, String> {
    let in_chain =
        kill_switch::last_kill_switch_state(audit).map_err(|e| format!("recovery: {e}"))?;
    let in_state = kill_switch::load_verified_state(
        &dir.join(KILL_SWITCH_FILE),
        &dir.join(KILL_SWITCH_SIG_FILE),
        verifying_key,
        0,
        kill_switch::KsSeqBinding::MonotonicAnchor,
    )
    .ok()
    .map(|(_, seq)| seq);
    Ok(in_chain.filter(|(seq, _)| in_state.is_none_or(|s| *seq > s)))
}

/// Leaves a trace of an intent that is dropped without a recovery: `RECOVERY_DISCARDED` in the
/// verified chain `audit`.
///
/// Two cases end here and cannot be told apart, since chain and state agree in both. Either the
/// operation never got into the audit (a crash after T1); then nothing is authorized any more, and
/// the operator repeats the command. Or it was complete, and only the removal of the intent (T4)
/// was missing. Only the `ks_seq` of the intent could tell them apart, and that counts for nothing
/// (I-5): using it would let an attacker decide whether the attempt is recorded. So the words say
/// only what is true in every case, also for a state that is ahead of the chain, and claim NO
/// manipulation.
///
/// Without the trace an intent planted by somebody would disappear unnoticed: the file has neither
/// a signature nor an HMAC, and an insider with the same UID can put it there (`THREAT_MODEL` §0).
///
/// ⛔ It is NO `KILL_SWITCH_*` event, since the operation did NOT take place (I-5), and its decision
/// is `AuditDecision::None` (»Informativ«, MATRIX_RULES §Terminale-Pfade), since dropping the
/// intent is the normal case and no failure. It uses the normal cap: the trace arises only from
/// something the operator did, so requests cannot flood it, and it needs no reserve (I-41).
///
/// Best effort: the intent is dropped either way; if the trace fails, that is reported as
/// CRITICAL.
fn record_cleared_intent(audit: &mut KeyedChain, audit_path: &Path) {
    if let Err(e) = audit.append(&AuditEvent {
        event_kind: EventKind::RecoveryDiscarded,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id: "system",
        action: "kill-switch-recovery",
        decision: AuditDecision::None,
        reason_code: AuditReason::IntentClearedNoRecovery,
        detail: "pending kill-switch intent cleared without recovery: \
                 the audit chain required no state update",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }) {
        diag!(
            "CRITICAL: audit append failed for discard trace: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return;
    }
    if let Err(e) = audit.save_to_file(audit_path) {
        diag!(
            "CRITICAL: discard trace: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
    }
}

/// The text of the intent at `intent_path`; `None` if there is no entry.
///
/// Whether there is one is judged as by the gate in `kill_switch.rs::apply_toggle`
/// (`cli_util.rs::file_present_fail_closed`): a link without a target is an entry, and a place that
/// cannot be examined never counts as missing. After that it is read by the rule of I-33;
/// `NotFound` then means that the entry leads to no file.
fn read_pending_intent(intent_path: &Path) -> Result<Option<String>, String> {
    if !crate::cli_util::file_present_fail_closed(intent_path)
        .map_err(|e| format!("cannot read intent file: {e}"))?
    {
        return Ok(None);
    }
    match crate::cli_util::read_file_bounded_string(
        intent_path,
        crate::cli_util::MAX_KS_INTENT_BYTES,
    ) {
        Ok(text) => Ok(Some(text)),
        Err(crate::cli_util::ReadError::NotFound) => Err(unusable_intent(
            "cannot read intent file: the entry exists but leads to no file",
            intent_path,
        )),
        Err(e) => Err(unusable_intent(
            &format!("cannot read intent file: {e}"),
            intent_path,
        )),
    }
}

/// The refusal of an intent that cannot be used: the cause and what to do. Deleting the file loses
/// nothing: what is restored comes only from the chain, and a state that is behind it is refused by
/// the start, which names `gateway kill-switch on`.
fn unusable_intent(cause: &str, intent_path: &Path) -> String {
    crate::sanitize::sanitize_cli_echo(&format!(
        "{cause} - delete the file, then run the command again: {}",
        sanitize_path_display(intent_path)
    ))
}

/// Appends a RECOVERY_FAILED if the audit can be loaded. This is best effort: the caller returns an
/// `Err` right after it, so `cmd_kill_switch` ends with exit 1 in any case; an error here is
/// reported as CRITICAL and is never the reason for that.
fn emit_recovery_failed_audit(lock: &mut AuditLock, detail: &str, hmac_key: &[u8; 32]) {
    let audit_path = lock.path().to_path_buf();
    if let Ok(mut audit) = lock.load(hmac_key) {
        // I-41: RECOVERY_FAILED is NOT exempt from the cap, so the append can fail there. The store
        // is unchanged then, and there is nothing to save; it is reported as CRITICAL, like an
        // error of the save below.
        if let Err(e) = audit.append(&AuditEvent {
            event_kind: EventKind::RecoveryFailed,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: "system",
            action: "kill-switch-recovery",
            decision: AuditDecision::Error,
            reason_code: AuditReason::IntentCorrupt,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        }) {
            diag!(
                "CRITICAL: audit append failed during recovery-failed event: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return;
        }
        if let Err(e) = audit.save_to_file(&audit_path) {
            diag!(
                "CRITICAL: recovery-failed event: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
        }
    }
}

/// The `policy_hash` for the record of a switch in a command: the policy anchor IN FORCE in the
/// verified chain (`POLICY_SPEC` §3.4/§6; `audit_anchor.rs::last_policy_anchor`), the same value
/// that a switch in the daemon carries as the hash of the policy in force.
///
/// It is NOT taken from the last record, which can be one without a policy (`RECOVERY_DISCARDED`
/// has "none" there). Without an anchor (a reset chain before the first confirmation) it is "none";
/// if the anchor cannot be read because of the form of the pivot, it is an `Err` and never a guess,
/// as in `proxy_admin_routes.rs::handle_status`.
fn toggle_policy_hash(audit: &KeyedChain) -> Result<String, String> {
    match crate::audit::last_policy_anchor(audit) {
        Ok(Some(anchor)) => Ok(anchor),
        Ok(None) => Ok(crate::audit::POLICY_HASH_NONE.to_string()),
        Err(e) => Err(format!("policy anchor not readable: {e}")),
    }
}

/// The way out if the chain has a change that the signed state does not show yet: the next command
/// that asks for the passphrase writes the state from the chain.
const CHANGE_RECORDED_HINT: &str = "hint:  the change is recorded in the audit chain - once the \
                                    cause is fixed, the next 'gateway kill-switch' command that \
                                    asks for the passphrase writes the state from the chain first";

/// Reports that saving the switch failed, and the way out:
/// - `Unwritten`: the chain does not have the change; the recovery in the next command drops the
///   intent, and the command has to be given again.
/// - `Unfinished`: the chain has it, and the next command that asks for the passphrase writes the
///   state from it.
fn report_toggle_save_failure(e: &crate::audit::SaveError) {
    diag!(
        "error: {}",
        crate::sanitize::sanitize_cli_echo(&e.to_string())
    );
    match e {
        crate::audit::SaveError::Unwritten(_) => diag!(
            "hint:  the change is not recorded - once the cause is fixed, run the command again"
        ),
        crate::audit::SaveError::Unfinished(_) => diag!("{CHANGE_RECORDED_HINT}"),
    }
}

/// The hint before the way with the passphrase, if no gateway answers on its socket: that way
/// writes the files; a running gateway reads them before its next decision, a stopped one at its
/// start.
const NO_GATEWAY_HINT: &str = "hint:  no gateway answered on its socket - the passphrase \
     records the kill-switch; a gateway reads it before its next decision or at its next start";

/// How long the whole answer of the gateway to the trigger may take.
const TRIGGER_ANSWER: std::time::Duration = std::time::Duration::from_secs(10);

/// `gateway kill-switch on`. If a gateway answers on its socket, it switches itself, without a
/// passphrase and without the root file. Otherwise it is the way with the passphrase: first the
/// root file is checked (with the error and what helps, as for every command that needs it), then
/// comes the hint, then [`cmd_kill_switch`].
pub(crate) fn cmd_kill_switch_on(home: &crate::cli_util::VerifiedHome<'_>) -> i32 {
    match crate::cli_util::connect_running_daemon(home.absolute()) {
        Ok(stream) => trigger_running_daemon(stream, TRIGGER_ANSWER),
        Err(_) => match crate::cli_util::examine_initialization(home)
            .and_then(crate::cli_util::Initialization::into_rooted)
        {
            Ok(rooted) => {
                diag!("{NO_GATEWAY_HINT}");
                cmd_kill_switch(&rooted, true)
            }
            Err(fault) => {
                crate::cli_util::report_home_fault(home.path(), &fault);
                1
            }
        },
    }
}

/// Why the gateway does not confirm that the kill switch is on.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum TriggerRefused {
    /// `AuditFailure`: the gateway could not record it, blocks everything and stops.
    NotRecorded(String),
    /// Any other answer, no answer in time, or an answer against the protocol.
    Other(String),
}

/// Triggers the kill switch at the connected gateway and reports the verdict ([`trigger_verdict`]);
/// the whole answer has to arrive within `answer`.
fn trigger_running_daemon(
    mut stream: std::os::unix::net::UnixStream,
    answer: std::time::Duration,
) -> i32 {
    match ask_to_trigger(&mut stream, answer) {
        Ok(ks_seq) => {
            out!("kill_switch: ON (ks_seq {ks_seq}) - switched by the running gateway");
            0
        }
        Err(TriggerRefused::NotRecorded(detail)) => {
            diag!(
                "error: kill-switch trigger: {} - the gateway blocks everything and stops",
                crate::sanitize::sanitize_cli_echo(&detail)
            );
            diag!(
                "hint:  once it has stopped, run 'gateway kill-switch on' - the passphrase \
                 records the kill-switch for its next start"
            );
            1
        }
        Err(TriggerRefused::Other(detail)) => {
            diag!(
                "error: kill-switch trigger: {}",
                crate::sanitize::sanitize_cli_echo(&detail)
            );
            diag!(
                "hint:  the kill-switch is not confirmed - to end all traffic, stop the gateway: \
                 'gateway stop'"
            );
            1
        }
    }
}

/// Sends the trigger and judges the answer.
fn ask_to_trigger(
    stream: &mut std::os::unix::net::UnixStream,
    answer: std::time::Duration,
) -> Result<u64, TriggerRefused> {
    crate::wire::send_kill_switch_trigger(stream)
        .map_err(|e| TriggerRefused::Other(format!("send: {e}")))?;
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets answer (TRIGGER_ANSWER, 10 s), never the gateway"
    )]
    let deadline = std::time::Instant::now() + answer;
    let (_http_status, body) = crate::wire::read_response(&*stream, deadline)
        .map_err(|e| TriggerRefused::Other(format!("answer: {e}")))?;
    let resp: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| TriggerRefused::Other(format!("invalid answer: {e}")))?;
    trigger_verdict(&resp)
}

/// Judges the answer of the gateway (`proxy_schema.rs::ProxyResponse`): `ok` with `active: true`
/// and a `ks_seq` means that it is on; `error` with `AuditFailure` means that it is not recorded,
/// and the gateway blocks everything and stops; any other answer confirms nothing. An `ok` without
/// that state is against the protocol and no success.
fn trigger_verdict(resp: &serde_json::Value) -> Result<u64, TriggerRefused> {
    let detail = || {
        resp.get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
            .to_string()
    };
    let field = |name: &str| resp.get("body").and_then(|body| body.get(name));
    match (
        resp.get("status").and_then(serde_json::Value::as_str),
        resp.get("reason_code").and_then(serde_json::Value::as_str),
    ) {
        (Some("ok"), _) => match (
            field("active").and_then(serde_json::Value::as_bool),
            field("ks_seq").and_then(serde_json::Value::as_u64),
        ) {
            (Some(true), Some(ks_seq)) => Ok(ks_seq),
            _ => Err(TriggerRefused::Other(
                "the gateway answered ok without the switched state".to_string(),
            )),
        },
        (Some("error"), Some("AuditFailure")) => Err(TriggerRefused::NotRecorded(detail())),
        _ => Err(TriggerRefused::Other(detail())),
    }
}

/// Reports `e` as an error; returns the exit code 1.
fn report_error(e: &impl std::fmt::Display) -> i32 {
    diag!(
        "error: {}",
        crate::sanitize::sanitize_cli_echo(&e.to_string())
    );
    1
}

/// The way with the passphrase for `gateway kill-switch on|off`: `on` takes it through
/// [`cmd_kill_switch_on`] if no gateway answers on its socket, `off` always takes it (for that the
/// dispatch asks for a home that is set up). This function needs only the proof that the root file
/// is read.
///
/// ⛔ Both keys come from ONE opening of the root (I-45 (a)): one prompt for the passphrase, one
/// Argon2id computation. The audit lock is taken BEFORE the recovery, which loads and writes the
/// chain, and held until the end; a running gateway saves under it too, so the command tries for a
/// while to get it (`AuditLock::acquire_soon`). The policy anchor is known BEFORE the switch
/// ([`toggle_policy_hash`]). The old state is never loaded without its signature: only `activate`
/// decides the new one.
///
/// The switch itself is the same as in the daemon (`kill_switch::apply_toggle`).
pub(crate) fn cmd_kill_switch(home: &crate::cli_util::RootedHome<'_>, activate: bool) -> i32 {
    let switch = || -> Result<i32, i32> {
        let dir = home.path();
        let keys = open_root_interactive(home)
            .and_then(|root| {
                root.audit_and_ks_keys()
                    .map_err(|e| format!("key derivation: {e}"))
            })
            .map_err(|e| report_error(&e))?;
        let audit_path = dir.join(AUDIT_FILE);
        let mut audit_lock = AuditLock::acquire_soon(&audit_path).map_err(|e| {
            let code = report_error(&e);
            crate::cli::report_lock_remedy(&e);
            code
        })?;
        let named =
            recover_pending_ks_op(&mut audit_lock, dir, &keys).map_err(|e| report_error(&e))?;
        let mut audit = audit_lock
            .load_after(&keys.audit_hmac, named)
            .map_err(|e| {
                diag!(
                    "error: audit chain corrupted: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                );
                crate::cli::report_chain_remedy(&e);
                1
            })?;
        let policy_hash = toggle_policy_hash(&audit).map_err(|e| report_error(&e))?;

        // The seq of the record that the core has just appended, taken before the save, which can
        // put a note behind it. `last()` is `Some` there, and the 0 is never used.
        let mut switch_seq = 0;
        let ks_seq = kill_switch::apply_toggle(
            dir,
            &mut audit,
            &KillSwitch::new(),
            &ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing),
            activate,
            crate::cli_provider::operator_id().as_str(),
            &policy_hash,
            |store| {
                switch_seq = store.records().last().map_or(0, |r| r.seq);
                store.save_to_file(&audit_path)
            },
        )
        .map_err(|e| report_toggle_failure(&e))?;

        let status = if activate { "ON" } else { "OFF" };
        // The seq of the record and NOT its position in the file: after a rotation the live file
        // begins with the pivot, whose seq is greater than 0 (I-39).
        out!("kill_switch: {status} (audit seq {switch_seq}, ks_seq {ks_seq})");
        Ok(0)
    };
    switch().unwrap_or_else(|code| code)
}

/// Reports why the switch failed and what the operator can do; returns the exit code
/// 1.
fn report_toggle_failure(failure: &KsToggleError) -> i32 {
    match failure {
        KsToggleError::Blocked { gate, detail } => {
            for line in blocked_lines(gate, detail) {
                diag!("{line}");
            }
        }
        KsToggleError::Seq(e) => {
            report_error(e);
        }
        KsToggleError::Intent(e) => diag!(
            "error: cannot write intent: {}",
            crate::sanitize::sanitize_cli_echo(e)
        ),
        KsToggleError::Audit(e) => diag!(
            "error: audit append failed: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ),
        KsToggleError::Persist(e) => report_toggle_save_failure(e),
        KsToggleError::Sign(e) => {
            diag!(
                "error: cannot save signed kill-switch: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            diag!("{CHANGE_RECORDED_HINT}");
        }
    }
    1
}

/// The remedy if the state of the kill switch is missing or not usable. Only `on` is named: it works
/// with every unusable state, while `kill_switch.rs::ks_state_gap` can refuse `off`.
pub(crate) const STATE_LOST_HINT: &str = "run 'gateway kill-switch on' to re-establish it";

/// The hint of two gates: only a deliberate `on` establishes the kill switch again.
const REESTABLISH_HINT: &str = "hint:  run 'gateway kill-switch on' to re-establish it first";

/// The two lines for a switch that a gate blocks: the reason and the way out. The text of the gate
/// goes through `sanitize_cli_echo`; at the gate for the reset it is the fixed name of the previous
/// state.
///
/// The command gets to `IntentPending` and `ChainGap` only if something changes between the
/// recovery or the load of the chain and the gate: the recovery removes an intent or ends itself,
/// and the tail anchor
/// (E7) refuses a chain that was deleted.
fn blocked_lines(gate: &KsGate, detail: &str) -> [String; 2] {
    let cause = || format!("error: {}", crate::sanitize::sanitize_cli_echo(detail));
    match gate {
        KsGate::IntentPending => [
            cause(),
            "hint:  check the state directory permissions, then re-run the command".to_string(),
        ],
        KsGate::ResetUnresolved => [
            format!(
                "error: kill-switch state was reset with the audit chain \
                 (previous state: {detail}) — deactivation is blocked"
            ),
            REESTABLISH_HINT.to_string(),
        ],
        KsGate::ChainGap => [
            cause(),
            "hint:  restore the audit chain from your backup - do not delete the gateway home"
                .to_string(),
        ],
        KsGate::StateGap => [cause(), REESTABLISH_HINT.to_string()],
    }
}

#[cfg(test)]
#[path = "cli_kill_switch_tests.rs"]
mod tests;
