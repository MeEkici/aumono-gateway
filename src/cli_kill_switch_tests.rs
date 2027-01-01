//! The tests of `cli_kill_switch`, included via `#[path]` in `cli_kill_switch.rs` (`mod tests`;
//! `super::` = `cli_kill_switch`).

use super::*;
use crate::audit::{AuditSink, AuditStore, KeyedChain};
use crate::cli_util::{AUDIT_FILE, KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE};
use crate::kill_switch::{self, ks_chain_gap, ks_state_gap, write_intent_file, KillSwitch};

/// Builds a `DerivedKeys` WITHOUT a real Argon2 computation.
///
/// The signing key is ANOTHER value than the HMAC key on purpose: with equal ones nobody would
/// notice if the fields were mixed up.
fn test_derived_keys(hmac: [u8; 32]) -> crate::key_root::DerivedKeys {
    crate::key_root::DerivedKeys {
        audit_hmac: zeroize::Zeroizing::new(hmac),
        ks_signing: zeroize::Zeroizing::new([0x5a; 32]),
    }
}

/// The audit lock of the home `dir`, which `cmd_kill_switch` takes before the
/// recovery.
fn audit_lock(dir: &Path) -> AuditLock {
    AuditLock::try_acquire(&dir.join(AUDIT_FILE)).expect("fixture: the audit lock is free")
}

/// The detail in the trace of an intent that is dropped without a recovery.
const CLEARED_TRACE: &str = "pending kill-switch intent cleared without recovery: the audit chain \
                             required no state update";

/// The refusal of the intent `{invalid}` in the directory `dir`.
fn corrupt_intent_error(dir: &Path) -> String {
    format!(
        "intent file corrupted: key must be a string at line 1 column 2{}",
        delete_and_repeat(dir)
    )
}

/// What to do about an intent in the directory `dir` that cannot be used.
fn delete_and_repeat(dir: &Path) -> String {
    format!(
        " - delete the file, then run the command again: {}",
        dir.join(INTENT_FILE).display()
    )
}

/// Appends a record; for `toggle_policy_hash` only `event_kind`, `policy_hash` and `detail` matter
/// (`audit_anchor.rs::last_policy_anchor` reads them).
fn seed_record(store: &mut dyn AuditSink, kind: EventKind, policy_hash: &str, detail: &str) {
    store
        .append(&AuditEvent {
            event_kind: kind,
            policy_hash,
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: record appends");
}

/// Creates the chain of a home that is set up: one record, made with the key and saved with its
/// tail anchor, as `init` leaves it.
/// Fixture trap: without a record or without a key there is no tail anchor, and the recovery
/// refuses the chain before it writes anything.
fn seed_initialized_chain(dir: &Path, key: &[u8; 32]) {
    let mut chain = KeyedChain::new(key);
    seed_record(&mut chain, EventKind::GatewayInit, "hash-init", "");
    chain
        .save_to_file(&dir.join(AUDIT_FILE))
        .expect("fixture: the chain saves with its tail anchor");
}

/// The switch takes the NEWEST anchor of the chain and not the value of the last record: here the
/// anchor in `GATEWAY_INIT` before the trace of a dropped intent, and then a later one in
/// `POLICY_UPDATED`, which replaces it.
#[test]
fn toggle_policy_hash_takes_the_latest_anchor_not_the_last_record() {
    let mut store = KeyedChain::new(&[0x11; 32]);
    seed_record(&mut store, EventKind::GatewayInit, "hash-init", "");
    seed_record(&mut store, EventKind::RecoveryDiscarded, "none", "");
    assert_eq!(
        toggle_policy_hash(&store).as_deref(),
        Ok("hash-init"),
        "the anchor wins over the neighbouring lifecycle record"
    );
    seed_record(&mut store, EventKind::PolicyUpdated, "hash-updated", "");
    seed_record(&mut store, EventKind::RecoveryDiscarded, "none", "");
    assert_eq!(
        toggle_policy_hash(&store).as_deref(),
        Ok("hash-updated"),
        "the LATEST anchor wins, not the first one"
    );
}

/// Without an event that carries an anchor the switch says "none", also if the last record has a
/// hash (`"seeded"`), and for an empty chain.
#[test]
fn toggle_policy_hash_without_anchor_is_none() {
    let empty = KeyedChain::new(&[0x11; 32]);
    assert_eq!(toggle_policy_hash(&empty).as_deref(), Ok("none"));
    let mut store = KeyedChain::new(&[0x11; 32]);
    seed_record(&mut store, EventKind::GatewayStarted, "seeded", "");
    seed_record(&mut store, EventKind::GatewayStopped, "seeded", "");
    assert_eq!(
        toggle_policy_hash(&store).as_deref(),
        Ok("none"),
        "no anchor ⟹ none — never a neighbour's value"
    );
}

/// If the detail of a pivot cannot be parsed, the anchor cannot be READ: an `Err` with that error,
/// not a guess and not "none".
#[test]
fn toggle_policy_hash_fails_closed_on_unreadable_pivot() {
    let mut store = KeyedChain::new(&[0x11; 32]);
    seed_record(
        &mut store,
        EventKind::AuditRotationPivot,
        "",
        "garbage-not-key-value",
    );
    let err = toggle_policy_hash(&store).expect_err("unreadable anchor must not yield a value");
    assert_eq!(
        err,
        "policy anchor not readable: rotation pivot record has malformed anchor snapshot in \
         detail: \"garbage-not-key-value\""
    );
}

/// `operator_id` asks the kernel for the UID and does not read $USER or $LOGNAME.
///
/// LIMIT: that getuid() cannot be forged is a promise of the kernel, which the cell does not check.
#[test]
fn t9_operator_id_kernel_uid_not_env() {
    let _lock = crate::test_support::env_lock();

    // SAFETY: getuid() has no preconditions and cannot fail.
    let real_uid = unsafe { libc::getuid() };
    let expected = format!("uid:{real_uid}");

    // The owner of /proc/self is an independent source for the same UID.
    {
        use std::os::unix::fs::MetadataExt;
        let proc_uid = std::fs::metadata("/proc/self")
            .expect("/proc/self must be readable")
            .uid();
        assert_eq!(
            real_uid, proc_uid,
            "libc::getuid() must match /proc/self owner UID"
        );
    }

    // Keep the variables.
    let orig_user = std::env::var("USER").ok();
    let orig_logname = std::env::var("LOGNAME").ok();

    // The attack: another name in both.
    std::env::set_var("USER", "attacker");
    std::env::set_var("LOGNAME", "attacker");

    let result = crate::cli_provider::operator_id();

    // Put the variables back.
    match orig_user {
        Some(v) => std::env::set_var("USER", v),
        None => std::env::remove_var("USER"),
    }
    match orig_logname {
        Some(v) => std::env::set_var("LOGNAME", v),
        None => std::env::remove_var("LOGNAME"),
    }

    // The result is the UID in the form `uid:<N>`.
    assert_eq!(
        result, expected,
        "operator_id() must return kernel UID uid:{real_uid}, got: {result}"
    );
    // The value of the attacker does not matter.
    assert_ne!(
        result, "attacker",
        "T9: USER env var must not influence operator_id"
    );
}

/// `INVARIANTS.md` I-5 (3), window W1: if the audit does NOT have the event of the kill switch, the
/// intent is DROPPED and the operation is NOT carried out.
///
/// ⛔ Do not turn this into making up for the operation: its values would come from the UNPROTECTED
/// intent file, there would be records for an operation that never took effect, and the signed
/// state would be what an attacker wrote into the file, for example `activate=false`. An operation
/// that never got into the audit is not authorized any more; the operator repeats the command.
#[test]
fn recovery_window1_discards_intent_without_executing() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let intent_path = dir.path().join(INTENT_FILE);
    seed_initialized_chain(dir.path(), &key);

    // There is an intent, and the audit has NO event of the kill switch.
    write_intent_file(&intent_path, true, 0, 1).unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();

    // (1) There is NO `KILL_SWITCH_*` event, since the operation did not take place, and exactly
    //     ONE new record, the trace `RECOVERY_DISCARDED`. The number of records alone would not
    //     tell the two apart.
    let audit_path = dir.path().join(AUDIT_FILE);
    let audit = AuditStore::load_from_file(&audit_path, Some(&key))
        .expect("the discard trace must exist and verify");
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("KILL_SWITCH_")),
        "W1 must not book the operation as if it had happened"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "RECOVERY_DISCARDED")
            .count(),
        1,
        "exactly one discard trace (tamper-evidence, THREAT_MODEL §0-2)"
    );
    let trace = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "RECOVERY_DISCARDED")
        .expect("discard trace present");
    assert_eq!(
        trace.policy_hash, "none",
        "the trace is a lifecycle record without policy context (POLICY_SPEC §6)"
    );

    // (2) There is NO signed state, since the intent decides nothing.
    assert!(
        !dir.path().join(KILL_SWITCH_FILE).exists(),
        "W1 must not write a signed state from intent values"
    );

    // (3) The intent is gone, or the same would happen again at every following
    //     operation.
    assert!(!intent_path.exists(), "intent must be discarded");
}

/// If the intent cannot be deleted after the recovery, the recovery fails with the cause and does
/// not say that the intent is cleared.
///
/// ⛔ Fixture: the removal handed in fails instead of deleting, so the intent stays on the disk.
#[test]
fn recovery_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let key = [7u8; 32];
    let intent_path = dir.path().join(INTENT_FILE);
    seed_initialized_chain(dir.path(), &key);
    write_intent_file(&intent_path, true, 0, 1).expect("fixture: the intent");

    let err = recover_pending_ks_op_with(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
        |_| Err(std::io::Error::other("fixture: not removable")),
    )
    .expect_err("an intent that stays fails the recovery");

    assert_eq!(
        err,
        format!(
            "pending kill-switch intent not removed: fixture: not removable - re-run the command \
             once it can be removed (path: {})",
            intent_path.display()
        )
    );
    assert!(intent_path.exists(), "fixture: the intent stays");
}

/// `INVARIANTS.md` I-5 (3), window W2: if the audit has the event of the kill switch and the state
/// is behind it, the signed state is made from the LAST record of the kill switch.
///
/// ⚠ Keep this cell apart from the ones about a dropped intent: if `recover_pending_ks_op` always
/// dropped the intent, those would ALL stay green.
///
/// ⛔ FIXTURE TRAP: the record has `ks_seq={n}` in its `detail`, as `kill_switch.rs::trigger` ALWAYS
/// writes it. One without it is corrupted and gives an `Err`, so the cell would be about a case
/// that the program never makes.
#[test]
fn recovery_window2_audit_saved_ks_stale() {
    // A crash after the audit was saved and before the state was written.
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];

    // The audit has ARMED and TRIGGERED, with HMACs.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchArmed,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            // As `kill_switch.rs::trigger` writes it.
            detail: "ks_seq=3",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();

    // There is no state, and the intent has the number 3.
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 3).unwrap();

    // The recovery.
    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();

    // The audit is unchanged, and the kill switch is active.
    let audit_after = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    assert_eq!(audit_after.len(), 2, "audit must not get duplicate records");
    assert!(audit_after.verify_chain().is_ok());

    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(ks.is_active(), "kill-switch must be active after recovery");
    assert!(!intent_path.exists());
}

/// `INVARIANTS.md` I-5 (2): the fields of the intent decide NOTHING. The recovery HAS to take
/// `activate` and `ks_seq` from the audit chain, whose HMACs are verified, and NOT from the
/// unprotected intent file.
///
/// The attack: an insider with the same UID writes an intent file with values of their own. At the
/// next operation of the kill switch the operator types the passphrase, and the recovery would sign
/// those values: a genuine signature for a state that somebody else has chosen.
///
/// The audit says TRIGGERED with the number 5, the intent the OPPOSITE (activate=false) with the
/// number 99, so a state that follows the intent differs in BOTH fields.
#[test]
fn recovery_derives_state_from_audit_not_intent() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];

    // The audit: TRIGGERED with the number 5, as `kill_switch.rs::trigger` writes it.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=5",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();

    // The intent of the attacker contradicts the audit in BOTH fields.
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, false, 0, 99).unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();

    // The state HAS to follow the chain.
    let json = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE))
        .expect("recovery must have written a signed state");
    assert_eq!(
        json, r#"{"active":true,"seq":5}"#,
        "state and seq must follow the AUDIT, not the intent (activate=false, ks_seq=99)"
    );
}

/// Dropping an intent HAS to be visible in the audit (`THREAT_MODEL.md` §0, `INVARIANTS.md`
/// I-5 (3)).
///
/// The intent file has neither a signature nor an HMAC, so an insider with the same UID can put one
/// there. That does not decide the state, whose values come from the chain, but without a trace the
/// operator would never learn that somebody has planted an intent.
///
/// There is no `KILL_SWITCH_*` event, since the operation did NOT take place. `RECOVERY_DISCARDED`
/// is no more exempt from the cap than `RECOVERY_FAILED` (I-41).
#[test]
fn recovery_discard_leaves_audit_trace() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);

    // There is an intent, and the audit has NO event of the kill switch.
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 1).unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();

    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).expect(
        "the discard must leave a verifiable audit trail — tamper-evidence \
         (THREAT_MODEL §0-2)",
    );
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_DISCARDED"),
        "discarding an intent must be visible in the audit, got kinds: {:?}",
        audit
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>()
    );
    // The operation itself did not take place: there is NO KILL_SWITCH_* event.
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("KILL_SWITCH_")),
        "a discarded operation must not be booked as if it had happened"
    );
    assert!(
        audit.verify_chain().is_ok(),
        "trace must keep the chain intact"
    );
}

/// If the audit AND the signed state have the same number, the operation was COMPLETE: the crash
/// came after T3 (`INVARIANTS.md` I-5), only T4 is missing, and the intent file was left behind.
/// The recovery does not touch the state then, and the trace states the FACT and claims no
/// manipulation.
///
/// ⛔ The trace has to stay: this case cannot be told from an intent whose operation never got into
/// the audit (W1), since chain and state agree in both. Only the `ks_seq` of the intent differs,
/// and using that would let an attacker decide whether the attempt is recorded. An attack that
/// nobody sees is worse than a trace too many.
///
/// `recovery_idempotent` is about a second call WITHOUT an intent.
#[test]
fn recovery_complete_operation_leaves_factual_trace_not_tamper_claim() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let keys = test_derived_keys(key);

    // The audit has the event with the number 4 …
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=4",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();
    let len_before = audit.len();

    // … AND the signed state has the same number, so only the removal of the intent was
    // missing.
    let sk = ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing);
    kill_switch::save_signed_state(
        &dir.path().join(KILL_SWITCH_FILE),
        &dir.path().join(KILL_SWITCH_SIG_FILE),
        true,
        4,
        &sk,
    )
    .unwrap();

    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 4).unwrap();

    recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys).unwrap();

    // (1) The signed state is the same, since there is nothing to restore.
    let json = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert_eq!(
        json, r#"{"active":true,"seq":4}"#,
        "a complete operation must not be rewritten"
    );

    // (2) There is EXACTLY ONE trace, and its words claim NO manipulation.
    let after = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    let traces: Vec<&str> = after
        .records()
        .iter()
        .filter(|r| r.event_kind == "RECOVERY_DISCARDED")
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(traces.len(), 1, "exactly one factual trace");
    assert_eq!(
        crate::cli::test_helpers::behind_the_writer(traces[0]),
        CLEARED_TRACE,
        "the trace must state the fact, not claim tampering"
    );
    assert_eq!(after.len(), len_before + 1, "exactly one added record");
    assert!(
        !intent_path.exists(),
        "the stale intent is still cleaned up"
    );
}

/// `INVARIANTS.md` I-5 (2) and (3): a signed state that is AHEAD of the chain is not rolled back;
/// the intent is dropped.
///
/// ⚠ FIXTURE TRAP: the recovery treats this like an audit without an event of the kill switch (W1),
/// so a chain without one would be green too, for another reason. So the fixture asserts what the
/// chain says, and it uses `KILL_SWITCH_RELEASED`, since ARMED has NO `ks_seq`
/// (`audit_anchor.rs::ks_seq_from_record`). Chain `(4, false)` and state `(true, 9)` differ in both
/// fields.
#[test]
fn recovery_state_ahead_of_chain_discards_without_downgrade() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let keys = test_derived_keys(key);

    // The chain: the last record of the kill switch is RELEASED with the number 4, as
    // `kill_switch.rs::book_release` writes it.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchReleased,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=4",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();
    let len_before = audit.len();

    assert_eq!(
        kill_switch::last_kill_switch_state(&audit).unwrap(),
        Some((4, false)),
        "fixture must establish 'state ahead of chain', not plain W1"
    );

    // The state is AHEAD: signed, active, with the number 9.
    let sk = ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing);
    kill_switch::save_signed_state(
        &dir.path().join(KILL_SWITCH_FILE),
        &dir.path().join(KILL_SWITCH_SIG_FILE),
        true,
        9,
        &sk,
    )
    .unwrap();

    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, false, 0, 4).unwrap();

    recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys).unwrap();

    let json = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert_eq!(
        json, r#"{"active":true,"seq":9}"#,
        "a state ahead of the chain must never be rolled back"
    );

    let after = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    assert_eq!(after.len(), len_before + 1, "exactly one added record");
    let traces: Vec<&str> = after
        .records()
        .iter()
        .filter(|r| r.event_kind == "RECOVERY_DISCARDED")
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(traces.len(), 1, "exactly one factual trace");

    assert_eq!(
        crate::cli::test_helpers::behind_the_writer(traces[0]),
        CLEARED_TRACE,
        "the trace must state the fact, not claim consistency"
    );
    assert!(!intent_path.exists(), "the stale intent is cleaned up");
}

/// `INVARIANTS.md` I-5 (3), window W2: the state is restored from the chain also if there IS one
/// and it is old; the other cells about W2 start without a state file.
///
/// ⚠ FIXTURE TRAP: the state has to EXIST and to be OLD, which the fixture asserts; without the
/// file the cell would only repeat the other ones. State `(false, 3)` and chain `(7, true)` differ
/// in both fields.
#[test]
fn recovery_window2_updates_existing_stale_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let keys = test_derived_keys(key);

    // The chain has the event: TRIGGERED with the number 7.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=7",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();
    let len_before = audit.len();

    // The state EXISTS and is OLD: number 3.
    let sk = ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing);
    let ks_path = dir.path().join(KILL_SWITCH_FILE);
    kill_switch::save_signed_state(
        &ks_path,
        &dir.path().join(KILL_SWITCH_SIG_FILE),
        false,
        3,
        &sk,
    )
    .unwrap();

    let before = std::fs::read_to_string(&ks_path).unwrap();
    assert_eq!(
        before, r#"{"active":false,"seq":3}"#,
        "fixture must start from an EXISTING stale state"
    );

    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 7).unwrap();

    recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys).unwrap();

    let after_json = std::fs::read_to_string(&ks_path).unwrap();
    assert_eq!(
        after_json, r#"{"active":true,"seq":7}"#,
        "W2 must update an existing stale state from the chain"
    );

    // The recovery appends no event of its own (I-5), and nothing was dropped, so there is no
    // `RECOVERY_DISCARDED`.
    let after = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    assert_eq!(after.len(), len_before, "W2 must not append audit records");
    assert!(
        !after
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_DISCARDED"),
        "a successful restore is not a discard"
    );
    assert!(
        !intent_path.exists(),
        "the intent is cleared after recovery"
    );
}

/// `INVARIANTS.md` I-5 (2): the numbers of the kill switch decide how far an operation got, and NOT
/// the number of records compared with `audit_seq_before`. That value is in a file that every
/// process with the same UID can write, so a forged one must not decide anything.
///
/// The audit has NO event of the kill switch but one other record. A recovery that compared the
/// number of records with the forged `audit_seq_before=0` would take it for W2 and write a signed
/// state from the values of the intent; by the numbers of the kill switch it is W1, and the intent
/// is dropped.
#[test]
fn recovery_window_choice_ignores_forged_audit_seq_before() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];

    // An audit with one record that is no event of the kill switch.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::GatewayStarted,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();

    // The intent of the attacker says audit_seq_before=0.
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 42).unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();

    assert!(
        !dir.path().join(KILL_SWITCH_FILE).exists(),
        "no KS event in the chain ⟹ W1 (discard); a forged audit_seq_before \
             must not steer the window choice into writing a signed state"
    );
    let after = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    // The record that was there and the trace of the dropped intent.
    assert_eq!(after.len(), 2, "exactly one trace added, no KS record");
    assert!(
        !after
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("KILL_SWITCH_")),
        "a forged audit_seq_before must not produce a KS record"
    );
}

/// If the last anchor of the kill switch is the pivot of a rotation with a broken form, here with a
/// `ks_seq` but without a state, the recovery HAS to fail closed instead of guessing `active`: a
/// wrong `false` would silently turn the kill switch off.
#[test]
fn recovery_rotation_pivot_fails_closed_no_guessed_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];

    // An audit whose only anchor of the kill switch is the pivot.
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            // It has `ks_seq` but NOT the parts `policy_hash`, `ks_active` and `ks_reset`, which
            // breaks the form.
            detail: "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();

    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, false, 0, 8).unwrap();

    let err = recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .expect_err("pivot-only chain must fail closed, not guess a state");
    assert_eq!(
        err,
        "recovery: verification failed: rotation pivot record has malformed anchor snapshot in \
         detail: \"archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;\
         started_seq=none\"",
        "no advice that changes nothing (the pivot stays the anchor)"
    );
    // The text goes to the operator through `sanitize_cli_echo`, which must not change it.
    assert_eq!(
        crate::sanitize::sanitize_cli_echo(&err),
        err,
        "the diagnosis of the pivot must be safe for the sanitizer: {err}"
    );
    assert!(
        !dir.path().join(KILL_SWITCH_FILE).exists(),
        "no state may be written when `active` is not derivable"
    );
    assert!(
        intent_path.exists(),
        "intent must remain for the retry — fail-closed does not silently discard"
    );
}

/// The counterpart: a pivot with the state (`ks_active`) is as good as a record of the kill switch.
/// The recovery makes the signed state from it (W2), with the state AND the number from the pivot
/// and never from the intent.
#[test]
fn recovery_restores_state_from_pivot_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];

    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "none",
            subject_id: "system",
            action: "audit-rotation",
            decision: AuditDecision::None,
            reason_code: AuditReason::AuditRotationCap,
            detail: "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=none",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).unwrap();

    let intent_path = dir.path().join(INTENT_FILE);
    // The values of the intent, `false` and 8, must NOT get into the state.
    write_intent_file(&intent_path, false, 0, 8).unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .expect("pivot with state: W2 restores, no guess");
    let json = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE))
        .expect("W2: state written from the pivot");
    assert_eq!(
        json, r#"{"active":true,"seq":7}"#,
        "W2: state and seq come from the pivot, not from the intent"
    );
    assert!(
        dir.path().join(KILL_SWITCH_SIG_FILE).exists(),
        "W2: signed state carries its signature"
    );
    assert!(!intent_path.exists(), "intent cleared after the restore");
}

#[test]
fn recovery_no_intent_noop() {
    let dir = crate::test_support::tempdir().unwrap();
    // Without an intent there is nothing to do, and that is no error.
    assert!(recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys([7u8; 32])
    )
    .is_ok());
    // Neither an audit nor a state is created.
    assert!(!dir.path().join(AUDIT_FILE).exists());
    assert!(!dir.path().join(KILL_SWITCH_FILE).exists());
}

#[test]
fn recovery_malformed_intent_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let intent_path = dir.path().join(INTENT_FILE);
    std::fs::write(&intent_path, "corrupted garbage!!!").unwrap();

    let result = recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys([7u8; 32]),
    );
    assert!(result.is_err(), "corrupt intent must return Err");
    let msg = result.unwrap_err();
    // The whole message.
    assert_eq!(
        msg,
        format!(
            "intent file corrupted: expected value at line 1 column 1{}",
            delete_and_repeat(dir.path())
        )
    );
}

#[test]
fn recovery_corrupt_intent_audit_event() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let audit_path = dir.path().join(AUDIT_FILE);
    seed_initialized_chain(dir.path(), &key);

    // A corrupted intent file.
    let intent_path = dir.path().join(INTENT_FILE);
    std::fs::write(&intent_path, "{invalid}").unwrap();

    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .expect_err("a corrupt intent fails the recovery");

    // RECOVERY_FAILED has to be in the audit, behind the first record.
    let audit = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    assert_eq!(
        audit.len(),
        2,
        "the seed record plus exactly one failure trace"
    );
    assert_eq!(audit.records()[1].event_kind, "RECOVERY_FAILED");
    assert_eq!(audit.records()[1].reason_code, "INTENT_CORRUPT");
    assert_eq!(
        audit.records()[1].policy_hash,
        "none",
        "the failure trace is a lifecycle record without policy context (POLICY_SPEC §6)"
    );
    assert!(audit.verify_chain().is_ok());
}

/// The kinds of the records of the chain in `dir` on the disk.
fn saved_kinds(dir: &Path, key: &[u8; 32]) -> Vec<String> {
    AuditStore::load_from_file(&dir.join(AUDIT_FILE), Some(key))
        .expect("the saved chain loads")
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

/// The line about a save of the chain whose directory cannot be synced after the rename.
fn unsynced_save(context: &str) -> (crate::report::Stream, String) {
    (
        crate::report::Stream::Stderr,
        format!(
            "{context}: audit chain written, not completed: I/O error: fsync dir failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        ),
    )
}

/// If the directory cannot be synced after the trace of a dropped intent is saved, a CRITICAL line
/// names the unfinished save; the intent is dropped all the same, the trace is in the file, and the
/// intent file is gone.
/// ⛔ Fixture: the removal of the intent that is handed in does not sync the directory, or it would
/// fail already.
#[test]
fn recovery_names_a_discard_trace_whose_save_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 1).expect("fixture: the intent");
    let mut lock = audit_lock(dir.path());

    let (result, lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| {
            recover_pending_ks_op_with(&mut lock, dir.path(), &test_derived_keys(key), |path| {
                std::fs::remove_file(path)
            })
        })
    });

    assert_eq!(result, Ok(None));
    assert_eq!(
        lines,
        [
            unsynced_save("CRITICAL: discard trace"),
            (
                crate::report::Stream::Stderr,
                "info: cleared pending kill-switch intent without recovery \
                 (re-run the command if the operation is still wanted)"
                    .to_string()
            ),
        ]
    );
    assert_eq!(
        saved_kinds(dir.path(), &key),
        ["GATEWAY_INIT", "RECOVERY_DISCARDED"],
        "the trace is in the file"
    );
    assert!(!intent_path.exists(), "the intent is cleared");
}

/// If the directory cannot be synced after the trace of a corrupted intent is saved, a CRITICAL
/// line names the unfinished save; the recovery fails because of the intent as it does otherwise,
/// and the trace is in the file.
#[test]
fn recovery_names_a_failure_trace_whose_save_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);
    std::fs::write(dir.path().join(INTENT_FILE), "{invalid}").expect("fixture: the intent");
    let mut lock = audit_lock(dir.path());

    let (result, lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| {
            recover_pending_ks_op(&mut lock, dir.path(), &test_derived_keys(key))
        })
    });

    let err = result.expect_err("a corrupt intent fails the recovery");
    assert_eq!(err, corrupt_intent_error(dir.path()));
    assert_eq!(lines, [unsynced_save("CRITICAL: recovery-failed event")]);
    assert_eq!(
        saved_kinds(dir.path(), &key),
        ["GATEWAY_INIT", "RECOVERY_FAILED"],
        "the trace is in the file"
    );
}

/// If the chain of a switch cannot be written to the disk, the command says so and names the way
/// out: the chain does not have the change, and the command has to be given again once the cause is
/// fixed. The intent stays for the recovery, and the chain on the disk is unchanged.
///
/// ⛔ Fixture: the limit of the file size is the size of the saved chain, so the intent fits and the
/// longer chain does not; the passphrase comes on stdin (`test_support::with_stdin`).
#[test]
fn the_toggle_names_an_unwritten_chain_and_the_way_out() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    crate::cli::test_helpers::write_init_files(dir.path());
    let keys = crate::cli::test_helpers::derive_test_root(
        dir.path(),
        crate::secret_store::tests::TEST_PASS,
    )
    .audit_and_ks_keys()
    .expect("fixture: the keys of the test home");
    seed_initialized_chain(dir.path(), &keys.audit_hmac);
    let audit_path = dir.path().join(AUDIT_FILE);
    let chain_before = std::fs::read(&audit_path).expect("fixture: read the chain");
    let home = crate::cli::test_helpers::rooted(dir.path());
    let passphrase = [crate::secret_store::tests::TEST_PASS, b"\n"].concat();

    let (code, lines) = crate::test_support::with_stdin(&passphrase, || {
        crate::test_support::with_file_size_limit(chain_before.len() as u64, || {
            crate::report::capture_direct(|| cmd_kill_switch(&home, true))
        })
    });

    assert_eq!(code, 1);
    assert_eq!(
        lines,
        [
            (
                crate::report::Stream::Stderr,
                format!(
                    "error: audit chain not written: I/O error: {}",
                    std::io::Error::from_raw_os_error(libc::EFBIG)
                )
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  the change is not recorded - once the cause is fixed, run the command \
                 again"
                    .to_string()
            ),
        ]
    );
    assert!(
        dir.path().join(INTENT_FILE).exists(),
        "the intent stays for the recovery"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the chain"),
        chain_before,
        "the chain on disk is unchanged"
    );
}

/// The way out after a save of the switch that did not finish: if the chain does not have the
/// change, the command has to be given again; if it does, the next command that asks for the
/// passphrase writes the state from it.
#[test]
fn a_toggle_save_that_does_not_complete_names_the_way_out_per_arm() {
    let cause = || crate::audit::AuditError::IoError("disk full".to_string());
    let ((), unwritten) = crate::report::capture_direct(|| {
        report_toggle_save_failure(&crate::audit::SaveError::Unwritten(cause()))
    });
    assert_eq!(
        unwritten,
        [
            (
                crate::report::Stream::Stderr,
                "error: audit chain not written: I/O error: disk full".to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  the change is not recorded - once the cause is fixed, run the command \
                 again"
                    .to_string()
            ),
        ]
    );
    let ((), unfinished) = crate::report::capture_direct(|| {
        report_toggle_save_failure(&crate::audit::SaveError::Unfinished(cause()))
    });
    assert_eq!(
        unfinished,
        [
            (
                crate::report::Stream::Stderr,
                "error: audit chain written, not completed: I/O error: disk full".to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  the change is recorded in the audit chain - once the cause is fixed, the \
                 next 'gateway kill-switch' command that asks for the passphrase writes the \
                 state from the chain first"
                    .to_string()
            ),
        ]
    );
}

#[test]
fn recovery_idempotent() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = [7u8; 32];
    let intent_path = dir.path().join(INTENT_FILE);
    seed_initialized_chain(dir.path(), &key);

    // An intent file for `on` with the number 1.
    write_intent_file(&intent_path, true, 0, 1).unwrap();

    // The first recovery.
    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();
    let audit1 = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    let len1 = audit1.len();

    // The intent is gone, so the second recovery does nothing.
    assert!(!intent_path.exists());
    recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys(key),
    )
    .unwrap();
    let audit2 = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    assert_eq!(audit2.len(), len1, "second recovery must not add records");
}

/// Nothing is recovered from a chain that does not verify with the key: the recovery ends before it
/// writes anything, the intent stays, there is no state of the kill switch, and the chain keeps
/// every byte.
/// Fixture trap: the chain is made without a key and is consistent (it loads without a key), or it
/// would fail because of a broken chain and not because of the key.
#[test]
fn recovery_refuses_a_chain_that_does_not_verify_and_keeps_the_intent() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut chain = AuditStore::new();
    seed_record(&mut chain, EventKind::GatewayInit, "hash-init", "");
    chain.save_to_file(&audit_path).unwrap();
    AuditStore::load_from_file(&audit_path, None)
        .expect("fixture: the chain is consistent without a key");
    let chain_before = std::fs::read(&audit_path).unwrap();
    let intent_path = dir.path().join(INTENT_FILE);
    write_intent_file(&intent_path, true, 0, 1).unwrap();

    let err = recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys([7u8; 32]),
    )
    .expect_err("a chain that does not verify must not carry a recovery");

    assert_eq!(
        err,
        "recovery: audit corrupted: hmac_present mismatch at seq 0 - HMAC key added or removed \
         since last write; 'gateway start' archives this chain and deletes the kill-switch state - \
         back up the gateway home first"
    );
    assert!(
        intent_path.exists(),
        "the intent must stay: nothing was recovered"
    );
    assert!(
        !dir.path().join(KILL_SWITCH_FILE).exists(),
        "no kill-switch state may appear"
    );
    assert_eq!(
        std::fs::read(&audit_path).unwrap(),
        chain_before,
        "the chain must stay byte-identical"
    );
}

/// For a corrupted intent the recovery writes its trace only into a chain that verifies with the
/// key; any other one keeps every byte.
/// Fixture trap: the chain is made without a key and is consistent; because of the corrupted intent
/// the recovery gets to the trace before it loads the chain itself.
#[test]
fn recovery_writes_no_failure_trace_into_a_chain_that_does_not_verify() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut chain = AuditStore::new();
    seed_record(&mut chain, EventKind::GatewayInit, "hash-init", "");
    chain.save_to_file(&audit_path).unwrap();
    AuditStore::load_from_file(&audit_path, None)
        .expect("fixture: the chain is consistent without a key");
    let chain_before = std::fs::read(&audit_path).unwrap();
    std::fs::write(dir.path().join(INTENT_FILE), "{invalid}").unwrap();

    let err = recover_pending_ks_op(
        &mut audit_lock(dir.path()),
        dir.path(),
        &test_derived_keys([7u8; 32]),
    )
    .expect_err("a corrupt intent must fail");

    assert_eq!(err, corrupt_intent_error(dir.path()));
    assert_eq!(
        std::fs::read(&audit_path).unwrap(),
        chain_before,
        "no failure trace may be written into a chain that does not verify"
    );
}

#[test]
fn delete_kill_switch_state_at_audit_reset_deletes_files() {
    let dir = crate::test_support::tempdir().unwrap();
    let ks_json = dir.path().join(KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(KILL_SWITCH_SIG_FILE);

    // The files of the kill switch.
    std::fs::write(&ks_json, r#"{"active":true,"seq":5}"#).unwrap();
    std::fs::write(&ks_sig, "aa".repeat(64)).unwrap();
    assert!(ks_json.exists());
    assert!(ks_sig.exists());

    // `Ok(true)` if something was deleted.
    let returned = delete_kill_switch_state_at_audit_reset(dir.path()).unwrap();
    assert!(returned, "must return Ok(true) when files were deleted");

    // Both files have to be gone.
    assert!(
        !ks_json.exists(),
        "kill-switch.json must be deleted at the audit reset"
    );
    assert!(
        !ks_sig.exists(),
        "kill-switch.sig must be deleted at the audit reset"
    );
}

#[test]
fn delete_kill_switch_state_at_audit_reset_no_files_ok() {
    let dir = crate::test_support::tempdir().unwrap();
    // Without files of the kill switch it has to be `Ok(false)`.
    let returned = delete_kill_switch_state_at_audit_reset(dir.path()).unwrap();
    assert!(
        !returned,
        "must return Ok(false) when nothing was deleted (the caller then books nothing)"
    );
}

#[test]
fn delete_kill_switch_state_at_audit_reset_partial_files() {
    let dir = crate::test_support::tempdir().unwrap();
    let ks_json = dir.path().join(KILL_SWITCH_FILE);

    // Only the state and no signature.
    std::fs::write(&ks_json, r#"{"active":false,"seq":0}"#).unwrap();

    let returned = delete_kill_switch_state_at_audit_reset(dir.path()).unwrap();
    assert!(
        returned,
        "must return Ok(true) when at least one file was deleted"
    );

    assert!(!ks_json.exists(), "kill-switch.json must be deleted");
}

/// If the files cannot be deleted, it is an `Err` (fail-closed).
#[test]
fn reset_kill_switch_deletion_failure_is_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let ks_json = dir.path().join(KILL_SWITCH_FILE);

    // A file of the kill switch.
    std::fs::write(&ks_json, r#"{"active":true,"seq":5}"#).unwrap();

    // In a read-only directory `remove_file` fails.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

    let result = delete_kill_switch_state_at_audit_reset(dir.path());
    assert!(result.is_err(), "deletion failure must return Err");
    assert_eq!(
        result.unwrap_err(),
        "cannot delete kill-switch json during audit reset: Permission denied (os error 13) - \
         anti-replay protection compromised"
    );

    // So the directory can be removed.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// If a file of the kill switch cannot be deleted, the error names the reset of the chain, for the
/// state and for the signature.
/// Fixture trap: a DIRECTORY with the name of the file makes `remove_file` fail without changing
/// any mode; for the signature the state is missing, or that would fail first.
#[test]
fn the_reset_names_itself_when_a_kill_switch_file_cannot_be_deleted() {
    let mut failures: Vec<String> = Vec::new();
    for (file, expected) in [
        (
            KILL_SWITCH_FILE,
            "cannot delete kill-switch json during audit reset: Is a directory (os error 21) - anti-replay protection compromised",
        ),
        (
            KILL_SWITCH_SIG_FILE,
            "cannot delete kill-switch sig during audit reset: Is a directory (os error 21) - anti-replay protection compromised",
        ),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(file))
            .expect("fixture: a directory under the file name");
        match delete_kill_switch_state_at_audit_reset(dir.path()) {
            Err(e) if e == expected => {}
            other => failures.push(format!("{file}: {other:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "the reset must name itself:\n{}",
        failures.join("\n")
    );
}

/// After a reset of the chain there is no kill-switch.json, so `load_verified_state` fails and with
/// it a start of the daemon.
#[test]
fn after_audit_reset_load_verified_state_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    // A fixed key, since the cell is about the deletion and not about where the key comes from.
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let vk = sk.verifying_key();

    let ks_json = dir.path().join(KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(KILL_SWITCH_SIG_FILE);

    // A state with a valid signature.
    kill_switch::save_signed_state(&ks_json, &ks_sig, true, 5, &sk).unwrap();
    // Before the reset it verifies.
    assert!(kill_switch::load_verified_state(
        &ks_json,
        &ks_sig,
        &vk,
        0,
        kill_switch::KsSeqBinding::MonotonicAnchor
    )
    .is_ok());

    // The reset deletes the state.
    delete_kill_switch_state_at_audit_reset(dir.path()).unwrap();

    // After that it HAS to fail, here as a start asks for it.
    let err = kill_switch::load_verified_state(
        &ks_json,
        &ks_sig,
        &vk,
        0,
        kill_switch::KsSeqBinding::ExactAudit,
    );
    assert!(
        err.is_err(),
        "load_verified_state must fail after the audit reset"
    );
}

// -- `emit_recovery_failed_audit` sanitizes its detail (I-26, class 5; I-44; AUDIT_HMAC_SPEC §6) --

#[test]
fn emit_recovery_failed_audit_sanitizes_ansi_escape_in_detail() {
    // An escape sequence in the detail must not be stored raw.
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);

    emit_recovery_failed_audit(
        &mut audit_lock(dir.path()),
        "\x1b[31mEvil-Intent\x1b[0m",
        &key,
    );

    let audit = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "RECOVERY_FAILED")
        .expect("RECOVERY_FAILED audit event must exist");
    assert_eq!(
        evt.detail,
        crate::cli::test_helpers::written_here("0x1b[31mEvil-Intent0x1b[0m")
    );
}

#[test]
fn emit_recovery_failed_audit_at_cap_printable_preserved() {
    // 512 characters with the command in front fit exactly and stay as they are (P6,
    // `MATRIX_RULES` §V.16.12).
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);

    let input = "M".repeat(512 - crate::cli::test_helpers::written_here("").len() - 1);
    emit_recovery_failed_audit(&mut audit_lock(dir.path()), &input, &key);

    let audit = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "RECOVERY_FAILED")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(
        evt.detail,
        crate::cli::test_helpers::written_here(&input),
        "P6: identity at cap"
    );
}

#[test]
fn emit_recovery_failed_audit_over_cap_truncated_with_marker() {
    // More than 512 characters are cut off with a mark, at the end: the command stays whole.
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);

    let input = "N".repeat(600);
    emit_recovery_failed_audit(&mut audit_lock(dir.path()), &input, &key);

    let audit = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "RECOVERY_FAILED")
        .expect("event must exist");
    let whole = crate::cli::test_helpers::written_here(&input);
    assert_eq!(evt.detail, format!("{}...", &whole[..512]));
}

#[test]
fn emit_recovery_failed_audit_chain_remains_verifiable_after_sanitize() {
    // The chain verifies also after a detail that was sanitized.
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let key = [7u8; 32];
    seed_initialized_chain(dir.path(), &key);

    emit_recovery_failed_audit(
        &mut audit_lock(dir.path()),
        "\x1b[31m\x07Attack\x1b[0m",
        &key,
    );

    let audit = AuditStore::load_from_file(&audit_path, Some(&key)).unwrap();
    // Without the trace the chain would be valid anyway, and the cell would say nothing.
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_FAILED"),
        "the sanitized failure trace must be in the chain"
    );
    audit
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}

/// If one of the three fields of the intent is missing or has another type, the recovery ends with
/// the name of the field; no value is guessed, since `write_intent_file` ALWAYS writes all of them.
/// That comes BEFORE the chain is loaded, so the home needs none.
#[test]
fn the_recovery_refuses_an_intent_with_a_missing_or_mistyped_field() {
    let keys = test_derived_keys([7u8; 32]);
    for (field, fields) in [
        ("activate", r#""audit_seq_before":3,"ks_seq":5"#),
        (
            "activate",
            r#""activate":"true","audit_seq_before":3,"ks_seq":5"#,
        ),
        (
            "activate",
            r#""activate":1,"audit_seq_before":3,"ks_seq":5"#,
        ),
        ("audit_seq_before", r#""activate":true,"ks_seq":5"#),
        (
            "audit_seq_before",
            r#""activate":true,"audit_seq_before":"3","ks_seq":5"#,
        ),
        (
            "audit_seq_before",
            r#""activate":true,"audit_seq_before":-1,"ks_seq":5"#,
        ),
        ("ks_seq", r#""activate":true,"audit_seq_before":3"#),
        (
            "ks_seq",
            r#""activate":true,"audit_seq_before":3,"ks_seq":null"#,
        ),
        (
            "ks_seq",
            r#""activate":true,"audit_seq_before":3,"ks_seq":5.5"#,
        ),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let intent_path = dir.path().join(INTENT_FILE);
        std::fs::write(&intent_path, format!(r#"{{"op":"kill-switch",{fields}}}"#)).unwrap();
        let refused = recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys);
        assert_eq!(
            refused.expect_err(fields),
            format!(
                "intent file invalid: missing '{field}'{}",
                delete_and_repeat(dir.path())
            ),
            "{fields}"
        );
        assert!(intent_path.exists(), "{fields}: the intent stays");
    }
}

/// Whether there is an intent is judged as by the gate in `kill_switch::apply_toggle`: only without
/// an entry is there nothing to do; an entry that leads to no file ends with the reason and the
/// place, and it stays.
#[test]
fn the_recovery_finds_no_intent_only_where_the_gate_finds_no_entry() {
    let keys = test_derived_keys([7u8; 32]);
    let dir = crate::test_support::tempdir().unwrap();
    let intent_path = dir.path().join(INTENT_FILE);
    let shown = intent_path.to_str().expect("fixture: a UTF-8 path");
    assert_eq!(
        crate::sanitize::sanitize_path_display(&intent_path),
        shown,
        "fixture: the path shows as itself"
    );

    assert_eq!(
        recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys),
        Ok(None),
        "no entry, nothing to do"
    );

    std::os::unix::fs::symlink("gone", &intent_path).expect("fixture: a link without target");
    assert_eq!(
        recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys),
        Err(format!(
            "cannot read intent file: the entry exists but leads to no file{}",
            delete_and_repeat(dir.path())
        )),
        "a link without target is an entry"
    );
    assert!(intent_path.symlink_metadata().is_ok(), "the entry stays");
}

/// The recovery names an intent that it cannot read, or whose place it cannot examine, with the
/// reason; it never counts as missing.
///
/// ⛔ FIXTURE TRAP: the loop is in the directory. An intent that points to itself would be an entry
/// whose place can be examined.
#[test]
fn the_recovery_names_an_intent_it_cannot_read_or_measure() {
    let keys = test_derived_keys([7u8; 32]);
    let dir = crate::test_support::tempdir().unwrap();

    std::fs::create_dir(dir.path().join(INTENT_FILE)).expect("fixture: a directory");
    assert_eq!(
        recover_pending_ks_op(&mut audit_lock(dir.path()), dir.path(), &keys),
        Err(format!(
            "cannot read intent file: not a regular file (FIFO/device/directory rejected){}",
            delete_and_repeat(dir.path())
        )),
        "the reason of the reader"
    );

    let looped = dir.path().join("loop");
    std::os::unix::fs::symlink("loop", &looped).expect("fixture: a self-referential link");
    let measured = crate::cli_util::file_present_fail_closed(&looped.join(INTENT_FILE))
        .expect_err("fixture: the place is not measurable");
    assert_eq!(
        measured,
        format!(
            "cannot determine whether the path exists: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::ELOOP),
            looped.join(INTENT_FILE).display()
        )
    );
    assert_eq!(
        recover_pending_ks_op(&mut audit_lock(dir.path()), &looped, &keys),
        Err(format!("cannot read intent file: {measured}")),
        "the reason of the measure"
    );
}

/// All outcomes of [`ks_chain_gap`].
///
/// That a key is there is ensured by the type: `kill_switch::apply_toggle`, which asks this gate,
/// takes the `SigningKey` (the cells `apply_toggle_*` in `kill_switch_toggle_tests.rs`).
#[test]
fn ks_chain_gap_covers_all_outcomes() {
    assert!(
        ks_chain_gap(Ok(true)).is_none(),
        "normal operation: key and chain are there"
    );
    // The exact texts.
    assert_eq!(
        ks_chain_gap(Ok(false)),
        Some(
            "audit chain file is missing while a key is configured - the kill-switch \
             state cannot be attested, deactivation is blocked"
                .to_string()
        ),
        "the key is configured, the chain is gone: this MUST block"
    );
    assert_eq!(
        ks_chain_gap(Err("eloop".to_string())),
        Some(
            "audit chain file is missing or unreadable (eloop) - the kill-switch \
             state cannot be attested, deactivation is blocked"
                .to_string()
        ),
        "a chain that cannot be measured must NOT look as if it were there"
    );
}

/// All outcomes of [`ks_state_gap`]: no genuine state, and genuine states below, at and above the
/// number of the chain, against everything the chain can say. `sanitize_cli_echo` changes none of
/// the texts.
///
/// ⛔ A genuine state does NOT block if it cannot be found out what the chain says:
/// `last_kill_switch_seq` has an error of its own for that.
#[test]
fn ks_state_gap_covers_all_outcomes() {
    type State = Result<(bool, u64), String>;
    type Chain = Result<Option<(u64, bool)>, String>;
    let unusable: fn() -> State = || Err("cause".to_string());
    let underivable: fn() -> Chain = || Err("pivot detail malformed".to_string());
    let [on, off]: [fn() -> Chain; 2] = [|| Ok(Some((7, true))), || Ok(Some((7, false)))];
    let blocked = |why: &str| Some(format!("kill-switch state {why} - deactivation is blocked"));
    let says = |state: &str, chain: &str| {
        let records = "while the audit chain records the switch as";
        blocked(&format!("says {state} {records} {chain}"))
    };
    let cases: [(State, Chain, Option<String>); 20] = [
        (
            unusable(),
            on(),
            blocked("is not usable (cause) while the audit chain records the switch as ACTIVE"),
        ),
        (
            unusable(),
            underivable(),
            blocked("is not usable (cause) and the chain state is not derivable (pivot detail malformed)"),
        ),
        (unusable(), off(), None),
        (unusable(), Ok(None), None),
        (Ok((false, 6)), on(), says("inactive under ks_seq=6", "ACTIVE under ks_seq=7")),
        (Ok((false, 7)), on(), says("inactive under ks_seq=7", "ACTIVE under ks_seq=7")),
        (Ok((false, 8)), on(), says("inactive under ks_seq=8", "ACTIVE under ks_seq=7")),
        (Ok((true, 6)), on(), says("active under ks_seq=6", "ACTIVE under ks_seq=7")),
        (Ok((true, 7)), on(), None),
        (Ok((true, 8)), on(), says("active under ks_seq=8", "ACTIVE under ks_seq=7")),
        (Ok((false, 6)), off(), None),
        (Ok((false, 7)), off(), None),
        (Ok((false, 8)), off(), None),
        (Ok((true, 6)), off(), None),
        (Ok((true, 7)), off(), None),
        (Ok((true, 8)), off(), says("active under ks_seq=8", "INACTIVE under ks_seq=7")),
        (Ok((false, 0)), Ok(None), None),
        (Ok((true, 1)), Ok(None), says("active under ks_seq=1", "INACTIVE under ks_seq=0")),
        (Ok((false, 7)), underivable(), None),
        (Ok((true, 7)), underivable(), None),
    ];
    for (state, chain, expected) in cases {
        let case = format!("{state:?} / {chain:?}");
        let reason = ks_state_gap(state, chain);
        assert_eq!(reason, expected, "{case}");
        let shown = reason.as_deref().map(crate::sanitize::sanitize_cli_echo);
        assert_eq!(shown, reason, "{case}");
    }
}

/// For each gate `gateway kill-switch off` names the reason and the way out in exactly two lines.
/// The text of the gate is sanitized: a control character appears as `0x` and two hex digits. At
/// the gate for the reset it is the fixed name of the previous state.
#[test]
fn a_blocked_toggle_names_its_cause_and_the_way_out_per_gate() {
    let intent_way = "hint:  check the state directory permissions, then re-run the command";
    let chain_way =
        "hint:  restore the audit chain from your backup - do not delete the gateway home";
    let reestablish = "hint:  run 'gateway kill-switch on' to re-establish it first";
    let cases: [(KsGate, &str, [&str; 2]); 7] = [
        (
            KsGate::IntentPending,
            "a pending kill-switch operation awaits recovery",
            [
                "error: a pending kill-switch operation awaits recovery",
                intent_way,
            ],
        ),
        (
            KsGate::IntentPending,
            "intent\x1b[31m",
            ["error: intent0x1b[31m", intent_way],
        ),
        (
            KsGate::ResetUnresolved,
            "true",
            [
                "error: kill-switch state was reset with the audit chain (previous state: true) — deactivation is blocked",
                reestablish,
            ],
        ),
        (
            KsGate::ChainGap,
            "audit chain file is missing",
            ["error: audit chain file is missing", chain_way],
        ),
        (
            KsGate::ChainGap,
            "chain\x1b[31m",
            ["error: chain0x1b[31m", chain_way],
        ),
        (
            KsGate::StateGap,
            "kill-switch state is not usable",
            ["error: kill-switch state is not usable", reestablish],
        ),
        (
            KsGate::StateGap,
            "state\x1b[31m",
            ["error: state0x1b[31m", reestablish],
        ),
    ];
    for (gate, detail, expected) in cases {
        assert_eq!(
            blocked_lines(&gate, detail),
            expected.map(str::to_owned),
            "{gate:?} with {detail:?}"
        );
    }
}

/// The gateway has switched: `ok` with `active: true` and a `ks_seq` gives the number of the kill
/// switch.
#[test]
fn a_switched_answer_yields_the_kill_switch_seq() {
    let resp = serde_json::json!({
        "status": "ok",
        "http_status": 200,
        "body": { "active": true, "ks_seq": 7 },
    });
    assert_eq!(trigger_verdict(&resp), Ok(7));
}

/// An `ok` without the state is against the protocol and no success: `active` is false or missing,
/// `ks_seq` is missing or no number, or there is no `body`.
#[test]
fn an_ok_without_the_switched_state_is_no_success() {
    let broken =
        || TriggerRefused::Other("the gateway answered ok without the switched state".to_string());
    for body in [
        serde_json::json!({ "active": false, "ks_seq": 7 }),
        serde_json::json!({ "ks_seq": 7 }),
        serde_json::json!({ "active": true }),
        serde_json::json!({ "active": true, "ks_seq": -1 }),
        serde_json::json!({ "active": true, "ks_seq": "7" }),
    ] {
        let resp = serde_json::json!({ "status": "ok", "http_status": 200, "body": body });
        assert_eq!(trigger_verdict(&resp), Err(broken()), "{resp}");
    }
    assert_eq!(
        trigger_verdict(&serde_json::json!({ "status": "ok", "http_status": 200 })),
        Err(broken())
    );
}

/// `error` with `AuditFailure` means that it is not recorded and that the gateway blocks everything
/// and stops, with its sentence, or "unknown" without one. Another code, or another `status` with
/// the same code, does not mean that.
#[test]
fn only_an_audit_failure_error_means_not_recorded() {
    let answer = |status: &str, code: &str| serde_json::json!({ "status": status, "reason_code": code, "detail": "the sentence" });
    assert_eq!(
        trigger_verdict(&answer("error", "AuditFailure")),
        Err(TriggerRefused::NotRecorded("the sentence".to_string()))
    );
    assert_eq!(
        trigger_verdict(&answer("error", "InternalError")),
        Err(TriggerRefused::Other("the sentence".to_string()))
    );
    assert_eq!(
        trigger_verdict(&answer("denied", "AuditFailure")),
        Err(TriggerRefused::Other("the sentence".to_string()))
    );
    assert_eq!(
        trigger_verdict(&serde_json::json!({ "status": "error", "reason_code": "AuditFailure" })),
        Err(TriggerRefused::NotRecorded("unknown".to_string()))
    );
}

/// A denial and an answer without a `status` do not confirm the switch.
#[test]
fn a_denial_or_an_answer_without_status_switches_nothing() {
    assert_eq!(
        trigger_verdict(&serde_json::json!({
            "status": "denied",
            "reason_code": "AdminDenied",
            "detail": "peer UID does not match daemon UID",
        })),
        Err(TriggerRefused::Other(
            "peer UID does not match daemon UID".to_string()
        ))
    );
    assert_eq!(
        trigger_verdict(&serde_json::json!({ "detail": "no status" })),
        Err(TriggerRefused::Other("no status".to_string()))
    );
}

/// If the other side is gone before the request is sent, nothing is confirmed, and the message
/// names the sending.
#[test]
fn a_gateway_gone_before_the_request_switches_nothing() {
    let (mut cli, peer) = std::os::unix::net::UnixStream::pair().expect("fixture: socket pair");
    drop(peer);
    assert_eq!(
        ask_to_trigger(&mut cli, std::time::Duration::from_secs(1)),
        Err(TriggerRefused::Other(format!(
            "send: wire io error: {}",
            std::io::Error::from_raw_os_error(libc::EPIPE)
        )))
    );
}

/// If the other side closes without an answer, nothing is confirmed, and the message names the
/// answer. The other side stays open for reading until the question ends, or the sending would fail
/// already.
#[test]
fn a_gateway_that_closes_without_an_answer_switches_nothing() {
    let (mut cli, peer) = std::os::unix::net::UnixStream::pair().expect("fixture: socket pair");
    peer.shutdown(std::net::Shutdown::Write)
        .expect("fixture: the peer sends nothing more");
    assert_eq!(
        ask_to_trigger(&mut cli, std::time::Duration::from_secs(1)),
        Err(TriggerRefused::Other(
            "answer: wire io error: connection closed before the response head was complete"
                .to_string()
        ))
    );
    drop(peer);
}

/// If the other side is silent, the question ends after the time `answer` and not later, and
/// nothing is confirmed. The question runs in a thread with a time limit of its own, since without
/// `answer` it would hang as long as the other side stays open.
#[test]
fn a_gateway_silent_past_the_deadline_switches_nothing() {
    let (mut cli, peer) = std::os::unix::net::UnixStream::pair().expect("fixture: socket pair");
    let answer = std::time::Duration::from_millis(300);
    let asked = std::thread::spawn(move || ask_to_trigger(&mut cli, answer));
    let got = crate::test_support::finished_within(
        asked,
        std::time::Duration::from_secs(5),
        "ask_to_trigger with a silent gateway",
    );
    assert_eq!(
        got,
        Err(TriggerRefused::Other(format!(
            "answer: wire io error: {}",
            std::io::Error::from_raw_os_error(libc::EAGAIN)
        )))
    );
    drop(peer);
}

/// An answer whose body is no JSON confirms nothing, and the message says what is wrong with the
/// answer.
#[test]
fn an_answer_that_is_not_json_switches_nothing() {
    use std::io::Write;
    let (mut cli, mut peer) = std::os::unix::net::UnixStream::pair().expect("fixture: socket pair");
    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
        .expect("fixture: the answer waits in the socket");
    assert_eq!(
        ask_to_trigger(&mut cli, std::time::Duration::from_secs(1)),
        Err(TriggerRefused::Other(
            "invalid answer: expected value at line 1 column 1".to_string()
        ))
    );
    drop(peer);
}
