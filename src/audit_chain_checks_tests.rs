//! More checks of the store: a broken own state (`last_saved_len`) is never silent, appending keeps
//! the chain whole, `ct_eq` tells equal from different, `unfinished_run` finds the open run, and
//! the conversion into `EventText` loses no field.
//! Included via `#[path]` in `audit_tests.rs` (`mod chain_checks`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── A broken `last_saved_len` ────────────────────────────────

/// If `last_saved_len` > `records.len()`, a bug inside the gateway, `merge_from_disk` returns an
/// error that names it, instead of panicking. This check comes BEFORE any verdict on the disk: with
/// the broken measure the comparison would blame a foreign writer.
#[test]
fn f13_last_saved_len_overflow_returns_err_not_panic() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // 10 records of another chain on disk.
    let mut disk_store = AuditStore::new();
    for i in 0..10 {
        disk_store
            .append_text(&format!("DISK_{i}"), "ph")
            .expect("test: unexpected audit error");
    }
    disk_store.save_to_file(&path).unwrap();

    // 3 records in memory, but `last_saved_len` is set to 5.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");
    daemon.last_saved_len = 5; // BUG: 5 > 3

    // The own state is checked before `last_saved_len` serves as a measure.
    let result = daemon.merge_from_disk(&path);
    let err = result.expect_err("last_saved_len > records.len() must return Err, not panic");
    assert_eq!(
        err.to_string(),
        "I/O error: internal invariant violated: last_saved_len (5) > records.len() (3)"
    );
}

/// With a right `last_saved_len` the merge goes on as usual.
#[test]
fn f13_normal_merge_unaffected() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();

    // The CLI writes.
    let mut cli = AuditStore::load_from_file(&path, None).unwrap();
    cli.append_text("CLI1", "ph")
        .expect("test: unexpected audit error");
    cli.save_to_file(&path).unwrap();

    // The daemon appends a record.
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");

    // The merge puts the record of the CLI before it.
    daemon.merge_from_disk(&path).unwrap();
    assert_eq!(daemon.len(), 4); // D1, D2, CLI1, D3
    daemon.verify_chain().unwrap();
}

/// `append_new_records` finds a broken `last_saved_len` too. Otherwise new records would pile up in
/// memory and silently never reach the disk.
/// Fixture trap: the file is unchanged, so saving appends and does not merge.
#[test]
fn f13_fast_path_overflow_detected() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // 3 records are saved: `last_saved_len` is 3.
    let mut store = AuditStore::new();
    store
        .append_text("E1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("E2", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("E3", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // The bug.
    store.last_saved_len = 5;

    // One more record.
    store
        .append_text("NEW", "ph")
        .expect("test: unexpected audit error");
    // Now there are 4 records, and `last_saved_len` is 5.

    // An error, instead of silently writing nothing.
    let result = store.merge_and_save(&path);
    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(
            "internal invariant violated: last_saved_len (5) > records.len() (4)".to_string()
        ))),
        "the fast path detects last_saved_len > records.len() before it writes"
    );
}

// ── Appending to the file ────────────────────────────────────

/// If the file is unchanged, `merge_and_save` only appends the new records. The file then has the
/// whole chain, and it verifies.
#[test]
fn f3_append_fast_path_produces_correct_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The first save writes the whole file and notes its size.
    let mut store = AuditStore::new();
    store
        .append_text("INIT_1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("INIT_2", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();
    assert_eq!(store.len(), 2);

    // New records; no CLI writes in between.
    store
        .append_text("NEW_1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("NEW_2", "ph")
        .expect("test: unexpected audit error");

    // The size of the file is unchanged, so this appends.
    store.merge_and_save(&path).unwrap();
    assert_eq!(store.len(), 4);

    // The file has every record in its order, and the chain verifies.
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded.len(), 4);
    assert_eq!(reloaded.records()[0].event_kind, "INIT_1");
    assert_eq!(reloaded.records()[1].event_kind, "INIT_2");
    assert_eq!(reloaded.records()[2].event_kind, "NEW_1");
    assert_eq!(reloaded.records()[3].event_kind, "NEW_2");
    reloaded.verify_chain().unwrap();
}

/// If the CLI writes between two saves, the size of the file differs, and saving merges.
#[test]
fn f3_cli_write_triggers_merge_path() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // Daemon: 2 records saved.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();

    // CLI: 1 more record, so the size differs.
    let mut cli = AuditStore::load_from_file(&path, None).unwrap();
    cli.append_text("CLI1", "ph")
        .expect("test: unexpected audit error");
    cli.save_to_file(&path).unwrap();

    // Daemon: 1 new record in memory.
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");

    // The size differs, so this merges.
    daemon.merge_and_save(&path).unwrap();

    // D1, D2, CLI1, D3: the record of the CLI comes before the new one of the daemon.
    assert_eq!(daemon.len(), 4);
    assert_eq!(daemon.records()[2].event_kind, "CLI1");
    assert_eq!(daemon.records()[3].event_kind, "D3");
    daemon.verify_chain().unwrap();

    // The same on disk.
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded.len(), 4);
    reloaded.verify_chain().unwrap();
}

/// A torn last line, as a crash while appending leaves it, is discarded; those before it stay.
#[test]
fn f3_truncated_last_line_recovery() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // 2 valid records.
    let mut store = AuditStore::new();
    store
        .append_text("OK_1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("OK_2", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // A crash while appending: an unfinished line.
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    f.write_all(b"{\"seq\":2,\"ts\":\"2026-01-01T00:00:00Z\",\"event_ki")
        .unwrap();
    f.sync_all().unwrap();

    // Loading takes the 2 whole records and leaves the torn line out.
    let recovered = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(
        recovered.len(),
        2,
        "crash recovery: 2 intact records, the truncated line is ignored"
    );
    recovered.verify_chain().unwrap();
}

/// A broken line in the MIDDLE is an error: a crash while appending can only tear the last one.
#[test]
fn f3_corrupt_middle_line_is_not_tolerated() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // 3 valid records.
    let mut store = AuditStore::new();
    store
        .append_text("OK_1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("OK_2", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("OK_3", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Replace the second line with garbage.
    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3);
    let corrupted = format!("{}\nNOT_VALID_JSON\n{}\n", lines[0], lines[2]);
    std::fs::write(&path, corrupted).unwrap();

    // Nothing is discarded here: loading fails.
    let result = AuditStore::load_from_file(&path, None);
    assert!(
        result.is_err(),
        "Corrupt middle line must cause error, not silent recovery"
    );
}

/// Appending again and again, as the daemon does while no CLI writes: the file stays right.
#[test]
fn f3_repeated_append_cycles_correct() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    // The first save.
    store
        .append_text("BOOT", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // 5 rounds: append a record and save.
    for i in 0..5 {
        store
            .append_text(&format!("REQ_{i}"), "ph")
            .expect("test: unexpected audit error");
        store.merge_and_save(&path).unwrap();
    }

    assert_eq!(store.len(), 6); // 1 BOOT + 5 REQ_*
    store.verify_chain().unwrap();

    // The same on disk.
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded.len(), 6);
    reloaded.verify_chain().unwrap();
    assert_eq!(reloaded.records()[0].event_kind, "BOOT");
    assert_eq!(reloaded.records()[5].event_kind, "REQ_4");
}

// ── `ct_eq` ─────────────────────────────────────────────────

/// Equal inputs are equal.
#[test]
fn ct_eq_identical_returns_true() {
    assert!(ct_eq(b"hello", b"hello"));
    assert!(ct_eq(b"", b""));
    // 64 characters, like a SHA-256 in hex: this is what it is used for.
    let hash = b"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    assert!(ct_eq(hash, hash));
}

/// Different inputs are not equal, wherever the difference is.
#[test]
fn ct_eq_different_returns_false() {
    // The first byte.
    assert!(!ct_eq(b"ahello", b"bhello"));
    // The last byte.
    assert!(!ct_eq(b"helloa", b"hellob"));
    // A byte in the middle.
    assert!(!ct_eq(b"heXlo", b"heYlo"));
    // All bytes.
    assert!(!ct_eq(b"aaaa", b"zzzz"));
    // One bit.
    assert!(!ct_eq(&[0b1111_1111], &[0b1111_1110]));
}

/// Inputs of different length are not equal.
#[test]
fn ct_eq_different_length_returns_false() {
    assert!(!ct_eq(b"hello", b"hell"));
    assert!(!ct_eq(b"", b"a"));
    assert!(!ct_eq(b"a", b""));
    assert!(!ct_eq(b"short", b"longer_string"));
}

/// LIMIT: an attacker without the HMAC key empties all HMACs and computes the chain anew with
/// `hmac_present` = false. Without the key that chain verifies. So the start and every command that
/// has the key check the chain with it, and they do not run without having read the root file
/// (`cli_util.rs::examine_initialization`). With the key the chain of the attacker fails.
#[test]
fn sim_attacker_hmac_stripping_chain_recalculation() {
    // 1. A chain with HMACs.
    let key = [0x42u8; 32];
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "hash2"))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
    assert!(
        !store.records()[0].record_hmac.is_empty(),
        "precondition: HMAC must be set"
    );
    assert!(
        store.records()[0].hmac_present,
        "precondition: hmac_present must be true"
    );

    // 2. The attacker makes a chain of the same events WITHOUT a key.
    let mut attacker_store = AuditStore::new();
    // Without `set_hmac_key`, `hmac_present` is false and the HMAC empty.
    for rec in store.records() {
        assert!(rec.tls_info.is_none(), "fixture: records without TLS");
        attacker_store
            .append_external_record(&EventText::from(rec), now_rfc3339(), std::process::id())
            .expect("test: unexpected audit error");
    }

    // 3. Without the key this chain verifies.
    assert!(
        attacker_store.verify_chain().is_ok(),
        "attacker chain without key must verify (known limitation)"
    );
    assert!(
        attacker_store.records()[0].record_hmac.is_empty(),
        "attacker stripped HMACs"
    );

    // 4. With the key it fails at its first record.
    attacker_store.set_hmac_key(key);
    let err = attacker_store.verify_chain().unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "with key: the attacker chain must fail at its first record, got: {err}"
    );
}

/// An attacker changes record 1 and computes its hash anew. Up to there the chain verifies, but the
/// original record 2 no longer fits behind it: a changed record takes a new chain from there on.
#[test]
fn sim_attacker_tamper_record_detected_by_ct_eq_verify() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "hash2"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyDeny, "hash3"))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());

    // The attacker builds the chain up to record 1 anew.
    let records = store.records().to_vec();
    let mut tampered = AuditStore::new();
    // Record 0 with the same content.
    assert!(
        records[0].tls_info.is_none(),
        "fixture: records without TLS"
    );
    tampered
        .append_external_record(
            &EventText::from(&records[0]),
            now_rfc3339(),
            std::process::id(),
        )
        .expect("test: unexpected audit error");
    // Record 1 with CHANGED content.
    assert!(
        records[1].tls_info.is_none(),
        "fixture: records without TLS"
    );
    tampered
        .append_external_record(
            &EventText {
                decision: "allow",
                detail: "TAMPERED_BY_ATTACKER",
                ..EventText::from(&records[1])
            },
            now_rfc3339(),
            std::process::id(),
        )
        .expect("test: unexpected audit error");
    // Up to here every hash is computed anew and fits.
    assert!(
        tampered.verify_chain().is_ok(),
        "tampered chain (re-computed) must verify"
    );
    assert_ne!(
        tampered.records()[1].record_hash,
        records[1].record_hash,
        "tampered record must have different hash"
    );
    assert_ne!(
        tampered.records()[1].detail,
        records[1].detail,
        "tampered detail must differ"
    );

    // The `prev_hash` of the original record 2 is the hash of the original record 1.
    tampered.records.push(records[2].clone());
    let err = tampered.verify_chain().unwrap_err();
    assert!(
        matches!(err, AuditError::PrevHashMismatch { seq: 2 }),
        "the original record 2 must not fit behind the changed record 1, got: {err}"
    );
}

// ── unfinished_run ─────────────────────────────────────

/// An empty chain has no open run (first start, or after a reset).
#[test]
fn crash_detect_empty_store_no_crash() {
    let store = AuditStore::new();
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "empty store must not report crash"
    );
}

/// `GATEWAY_STARTED` without `GATEWAY_STOPPED`: the run that began at record 0 is open.
#[test]
fn crash_detect_started_without_stopped() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph1"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        Some(0),
        "STARTED without STOPPED must report crash"
    );
}

/// `GATEWAY_STARTED` and then `GATEWAY_STOPPED`: no open run.
#[test]
fn crash_detect_started_then_stopped_no_crash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyActivated, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStopped, "ph1"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "STARTED + STOPPED must not report crash"
    );
}

/// Two runs: STARTED (0), STOPPED (2), STARTED (3). The first has ended, the second is open.
#[test]
fn crash_detect_second_cycle_crashed() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyActivated, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStopped, "ph1"))
        .expect("test: unexpected audit error");
    // The second start, without a stop.
    store
        .append(&test_event(EventKind::GatewayStarted, "ph2"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyActivated, "ph2"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        Some(3),
        "second STARTED without STOPPED must report crash"
    );
}

/// Two runs that have both ended: none is open.
#[test]
fn crash_detect_two_clean_cycles_no_crash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStopped, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStarted, "ph2"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStopped, "ph2"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "two clean cycles must not report crash"
    );
}

/// Events that a CLI writes after the crash, such as the kill switch, change nothing.
#[test]
fn crash_detect_cli_events_after_crash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::SecretStoreWrite, "ph1"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        Some(0),
        "CLI events after crash must not mask crash detection"
    );
}

/// `GATEWAY_STOPPED` without a start before it: no open run.
#[test]
fn crash_detect_stopped_without_started_no_crash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStopped, "ph1"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "STOPPED without STARTED must not report crash (no evidence)"
    );
}

/// Only events that are neither start nor stop: no open run.
#[test]
fn crash_detect_only_policy_events_no_crash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "ph1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph1"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "non-lifecycle events must not trigger crash detection"
    );
}

/// A pivot that cannot be read is an error if the answer depends on it, never a silent result
/// (`SECRET_STORE_SPEC` §6.2 point 4).
#[test]
fn crash_detect_malformed_pivot_must_fail_closed() {
    let mut store = AuditStore::new();
    let mut ev = test_event(EventKind::AuditRotationPivot, "ph");
    ev.detail = "garbage-not-key-value";
    store.append(&ev).expect("test: unexpected audit error");
    let err = store
        .unfinished_run()
        .expect_err("an unreadable pivot must be Err, never a silent result");
    assert_eq!(
        err.to_string(),
        "I/O error: rotation pivot record has malformed anchor snapshot in detail: \
         \"garbage-not-key-value\""
    );
}

/// With a start behind the pivot the answer does not depend on the pivot: it is not read, and that
/// it cannot be read changes nothing.
#[test]
fn crash_detect_malformed_pivot_with_live_started_stays_lazy_ok() {
    let mut store = AuditStore::new();
    let mut ev = test_event(EventKind::AuditRotationPivot, "ph");
    ev.detail = "garbage-not-key-value";
    store.append(&ev).expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("crash query with live STARTED must not consult the pivot"),
        Some(1),
        "live STARTED without STOPPED must report crash (pivot irrelevant)"
    );
}

/// A pivot with `run_active=true` but `started_seq=none`: the run counts as open from the pivot on,
/// and a stop behind the pivot ends it. The rotation never writes this pair, but it can be made by
/// hand.
/// Fixture trap: every required field must be readable, or the answer is an error.
#[test]
fn crash_detect_pivot_run_active_without_started_seq_falls_back_to_pivot_seq() {
    let mut store = AuditStore::new();
    let mut ev = test_event(EventKind::AuditRotationPivot, "ph");
    ev.detail = "archive=a-0.json;records=3;prev=x;ks_seq=0;ss_counter=none;run_active=true;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none";
    store.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("well-formed pivot detail must parse (fixture self-check)"),
        Some(0),
        "run_active=true with started_seq=none must fall back to the pivot seq \
         and report the open run"
    );

    // A stop behind the pivot ends the run.
    store
        .append(&test_event(EventKind::GatewayStopped, "ph"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store
            .unfinished_run()
            .expect("well-formed chain must stay parseable"),
        None,
        "a live STOPPED after the pivot must clear the fallback-anchored suspicion"
    );
}

// ── The conversion into `EventText` ──────────────────────────────────
//
// The check of a record (`verify_record_step`) and `audit_save.rs::merge_from_disk` go through
// `EventText::from`; here the conversion is tested by itself.

#[test]
fn event_text_from_record_preserves_all_fields() {
    // All 13 values of the event and `tls_info`, each with a value of its own.
    let record = AuditRecord {
        seq: 42,
        ts: "2026-04-14T12:00:00Z".to_string(),
        event_kind: "EK_FROM".to_string(),
        policy_hash: "ph_from".to_string(),
        subject_id: "subj_from".to_string(),
        process_pid: 12345,
        action: "act_from".to_string(),
        decision: "dec_from".to_string(),
        reason_code: "rc_from".to_string(),
        detail: "det_from".to_string(),
        resource_ref: "rr_from".to_string(),
        provider: "prov_from".to_string(),
        provider_model_id: "pmid_from".to_string(),
        token_in: 100,
        token_out: 200,
        token_total: 300,
        prev_hash: "prev_hash_from".to_string(),
        record_hash: "record_hash_from".to_string(),
        record_hmac: "".to_string(),
        hmac_present: false,
        tls_info: Some(TlsAuditRecord {
            cert_chain_sha256: "sha_from".to_string(),
            tls_version: "tv_from".to_string(),
            cipher_suite: "cs_from".to_string(),
            sni: "sni_from".to_string(),
            peer_addr: "pa_from".to_string(),
        }),
    };

    let event = EventText::from(&record);

    assert_eq!(event.event_kind, "EK_FROM");
    assert_eq!(event.policy_hash, "ph_from");
    assert_eq!(event.subject_id, "subj_from");
    assert_eq!(event.action, "act_from");
    assert_eq!(event.decision, "dec_from");
    assert_eq!(event.reason_code, "rc_from");
    assert_eq!(event.detail, "det_from");
    assert_eq!(event.resource_ref, "rr_from");
    assert_eq!(event.provider, "prov_from");
    assert_eq!(event.provider_model_id, "pmid_from");
    assert_eq!(event.token_in, 100);
    assert_eq!(event.token_out, 200);
    assert_eq!(event.token_total, 300);

    let tls = event
        .tls_info
        .expect("tls_info must survive From::from conversion");
    assert_eq!(tls.cert_chain_sha256, "sha_from");
    assert_eq!(tls.tls_version, "tv_from");
    assert_eq!(tls.cipher_suite, "cs_from");
    assert_eq!(tls.sni, "sni_from");
    assert_eq!(tls.peer_addr, "pa_from");
}

#[test]
fn event_text_from_record_preserves_none_tls() {
    // Without TLS it stays without TLS.
    let record = AuditRecord {
        seq: 0,
        ts: "2026-04-14T12:00:00Z".to_string(),
        event_kind: "EK_NONE".to_string(),
        policy_hash: "".to_string(),
        subject_id: "".to_string(),
        process_pid: 0,
        action: "".to_string(),
        decision: "".to_string(),
        reason_code: "".to_string(),
        detail: "".to_string(),
        resource_ref: "".to_string(),
        provider: "".to_string(),
        provider_model_id: "".to_string(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: "".to_string(),
        record_hash: "".to_string(),
        record_hmac: "".to_string(),
        hmac_present: false,
        tls_info: None,
    };

    let event = EventText::from(&record);
    assert!(
        event.tls_info.is_none(),
        "None tls_info must stay None through From"
    );
}

#[test]
fn tls_audit_info_from_record_preserves_all_fields() {
    // Each field has a value of its own, so a swap of two fields shows.
    let record = TlsAuditRecord {
        cert_chain_sha256: "A_cert".to_string(),
        tls_version: "B_ver".to_string(),
        cipher_suite: "C_suite".to_string(),
        sni: "D_sni".to_string(),
        peer_addr: "E_addr".to_string(),
    };

    let info = TlsAuditInfo::from(&record);

    assert_eq!(info.cert_chain_sha256, "A_cert");
    assert_eq!(info.tls_version, "B_ver");
    assert_eq!(info.cipher_suite, "C_suite");
    assert_eq!(info.sni, "D_sni");
    assert_eq!(info.peer_addr, "E_addr");
}
