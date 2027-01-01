//! Merging and saving: foreign records do not get lost, the measured size says whether to merge, a
//! failed save leaves no record twice, and appending never creates the file and follows no symlink;
//! also appending and saving under the mutex.
//! Included via `#[path]` in `audit_tests.rs` (`mod merge_persist`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── One chain for several threads, under a mutex ──────────

#[test]
fn audit_store_concurrent_append() {
    // Several threads append to one chain.
    use std::sync::{Arc, Mutex};

    let store = Arc::new(Mutex::new(AuditStore::new()));
    let num_threads = 8;
    let records_per_thread = 10;

    let handles: Vec<_> = (0..num_threads)
        .map(|t| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                for i in 0..records_per_thread {
                    let label = format!("THREAD_{t}_EVENT_{i}");
                    let event = AuditEvent {
                        event_kind: EventKind::PolicyAllow,
                        policy_hash: "test-hash",
                        subject_id: &format!("uid:{t}"),
                        action: "test.action",
                        decision: AuditDecision::Allow,
                        reason_code: AuditReason::None,
                        detail: &label,
                        resource_ref: "",
                        provider: "",
                        provider_model_id: "",
                        token_in: 0,
                        token_out: 0,
                        token_total: 0,
                        tls_info: None,
                    };
                    let mut s = store.lock().unwrap();
                    s.append(&event).expect("test: unexpected audit error");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread panicked");
    }

    let s = store.lock().unwrap();
    // Every record is there.
    assert_eq!(s.len(), num_threads * records_per_thread);
    // The chain verifies.
    s.verify_chain()
        .expect("hash chain must be valid after concurrent appends");
    // The numbers have no gap.
    for (i, rec) in s.records().iter().enumerate() {
        assert_eq!(
            rec.seq, i as u64,
            "sequence number mismatch at position {i}"
        );
    }
}

#[test]
fn audit_store_concurrent_append_and_save() {
    // Several threads append and save.
    use std::sync::{Arc, Mutex};

    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("concurrent_audit.json");
    let store = Arc::new(Mutex::new(AuditStore::new()));
    let num_threads = 4;
    let records_per_thread = 5;

    let handles: Vec<_> = (0..num_threads)
        .map(|t| {
            let store = Arc::clone(&store);
            let path = path.clone();
            std::thread::spawn(move || {
                for i in 0..records_per_thread {
                    let label = format!("SAVE_THREAD_{t}_EVENT_{i}");
                    let event = AuditEvent {
                        event_kind: EventKind::PolicyAllow,
                        policy_hash: "test-hash",
                        subject_id: &format!("uid:{t}"),
                        action: "test.action",
                        decision: AuditDecision::Allow,
                        reason_code: AuditReason::None,
                        detail: &label,
                        resource_ref: "",
                        provider: "",
                        provider_model_id: "",
                        token_in: 0,
                        token_out: 0,
                        token_total: 0,
                        tls_info: None,
                    };
                    let mut s = store.lock().unwrap();
                    s.append(&event).expect("test: unexpected audit error");
                    s.save_to_file(&path)
                        .expect("save_to_file must succeed under Mutex");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread panicked");
    }

    // The file has every record, and its chain verifies.
    let loaded = AuditStore::load_from_file(&path, None).expect("must load saved file");
    assert_eq!(loaded.len(), num_threads * records_per_thread);
    loaded
        .verify_chain()
        .expect("hash chain must be valid after concurrent save");
}

// ── Merging and saving ─────────────────────────────────────

/// The merge takes over the records that the CLI has written to disk.
#[test]
fn merge_from_disk_picks_up_external_records() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The daemon saves 2 records.
    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();
    assert_eq!(daemon_store.len(), 2);

    // The CLI loads the file, appends 2 and saves.
    let mut cli_store = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(cli_store.len(), 2);
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store
        .append(&test_event(EventKind::KillSwitchArmed, "ph"))
        .expect("test: unexpected audit error");
    cli_store.save_to_file(&path).unwrap();
    // Now there are 4 records on disk, and 2 in the daemon.

    // The daemon merges.
    daemon_store.merge_from_disk(&path).unwrap();

    // It has all 4.
    assert_eq!(daemon_store.len(), 4);
    assert_eq!(
        daemon_store.records()[2].event_kind,
        "KILL_SWITCH_TRIGGERED"
    );
    assert_eq!(daemon_store.records()[3].event_kind, "KILL_SWITCH_ARMED");

    // The chain verifies.
    daemon_store.verify_chain().unwrap();
}

/// Without a merge `save_to_file` overwrites the records of the CLI; with `merge_and_save` they
/// stay.
#[test]
fn without_merge_cli_events_are_lost() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The daemon saves 2 records.
    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();

    // The CLI appends one.
    let mut cli_store = AuditStore::load_from_file(&path, None).unwrap();
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store.save_to_file(&path).unwrap();
    // 3 records on disk.

    // The daemon saves WITHOUT a merge: 2 records, the one of the CLI is gone.
    daemon_store.save_to_file(&path).unwrap();
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded.len(), 2, "CLI event lost without merge");

    // The same WITH `merge_and_save`.
    let mut daemon_store2 = AuditStore::new();
    daemon_store2
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store2
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store2.save_to_file(&path).unwrap();

    let mut cli_store2 = AuditStore::load_from_file(&path, None).unwrap();
    cli_store2
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store2.save_to_file(&path).unwrap();

    // The daemon merges and saves.
    daemon_store2.merge_and_save(&path).unwrap();
    let reloaded2 = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded2.len(), 3, "CLI event preserved with merge");
    assert_eq!(reloaded2.records()[2].event_kind, "KILL_SWITCH_TRIGGERED");
}

/// If the disk has no foreign records, the merge takes over nothing.
#[test]
fn merge_from_disk_noop_when_memory_ahead() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();
    daemon_store
        .append_text("PROXY_REQUEST_2", "ph")
        .expect("test: unexpected audit error");
    // 3 records in memory, 2 on disk.

    daemon_store.merge_from_disk(&path).unwrap();
    assert_eq!(daemon_store.len(), 3, "no extra records merged");
    daemon_store.verify_chain().unwrap();
}

/// A second `merge_and_save` takes over nothing twice.
#[test]
fn merge_and_save_idempotent() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();

    let mut cli_store = AuditStore::load_from_file(&path, None).unwrap();
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store.save_to_file(&path).unwrap();

    // The first one takes over the record of the CLI.
    daemon_store.merge_and_save(&path).unwrap();
    assert_eq!(daemon_store.len(), 2);

    // The second one takes over nothing.
    daemon_store.merge_and_save(&path).unwrap();
    assert_eq!(daemon_store.len(), 2, "idempotent — no duplicate merge");
    daemon_store.verify_chain().unwrap();
}

// ── Whether to merge (`merge_verdict`) ───────────────────────
//
// ⛔ TRAP: a file that is there but cannot be measured is not to be had reliably through
// `merge_and_save`: the measurement would have to fail just while the file exists. So the cells of
// the verdict call the pure fn, and only the last one goes the whole way.

/// The measured size against that of the last own save: equal, one byte more, one byte less, and 0,
/// which is a valid size.
#[test]
fn s5_merge_verdict_compares_the_measured_size() {
    assert!(
        !merge_verdict(Some(4096), 4096),
        "G1: the same size ⟹ nobody has written ⟹ fast path"
    );
    assert!(
        merge_verdict(Some(4097), 4096),
        "G2a: one byte more ⟹ the CLI has written ⟹ merge path"
    );
    assert!(
        merge_verdict(Some(4095), 4096),
        "G2b: one byte less ⟹ somebody else intervened ⟹ merge path"
    );
    assert!(
        !merge_verdict(Some(0), 0),
        "G1b: a fresh store, an empty file ⟹ 0 == 0 ⟹ fast path (0 is a VALID measurement)"
    );
}

/// Without a measurement (the file is missing or cannot be measured) saving merges: only writing
/// the whole chain creates a missing file, and an unknown state never leads to the cheaper way
/// (I-4).
/// Fixture trap: only the first case, with `last_saved_file_bytes == 0`, tells a missing
/// measurement from one that is taken for 0, since 0 is a valid size (an empty file).
#[test]
fn s5_merge_verdict_without_a_measurement_takes_the_merge_path() {
    assert!(
        merge_verdict(None, 0),
        "nothing saved and no measurement: the merge path writes the file"
    );
    assert!(
        merge_verdict(None, 4096),
        "saved before and no measurement: the merge path writes the file"
    );
}

/// The whole way: if the file was deleted, the next save writes it again with every record and a
/// note behind them.
#[test]
fn s5_merge_and_save_recreates_deleted_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();
    // Fixture trap: without a file before, this would be a first save.
    assert!(path.exists(), "fixture: the file exists after save_to_file");

    std::fs::remove_file(&path).unwrap();
    assert!(!path.exists(), "fixture: the file is deleted");

    store
        .merge_and_save(&path)
        .expect("G7: the merge path must create the deleted file anew");
    assert!(path.exists(), "G7: the file is there again");

    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(
        reloaded
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["D1", "AUDIT_FILE_RESTORED"],
        "G7: the record is kept, nothing lost, and the note comes after it"
    );
    reloaded.verify_chain().unwrap();
}

/// A merged record keeps the PID it was written with.
#[test]
fn merge_preserves_original_pid() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();

    let mut cli_store = AuditStore::load_from_file(&path, None).unwrap();
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    let cli_pid = cli_store.records()[1].process_pid;
    cli_store.save_to_file(&path).unwrap();

    daemon_store.merge_from_disk(&path).unwrap();
    let merged_record = &daemon_store.records()[1];
    assert_eq!(
        merged_record.process_pid, cli_pid,
        "PID must be preserved from CLI, not overwritten by daemon"
    );
    daemon_store.verify_chain().unwrap();
}

/// With a key every record has its HMAC after a merge, and the chain verifies.
#[test]
fn merge_from_disk_with_hmac_chain_intact() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    let hmac_key = [42u8; 32];

    let mut daemon_store = AuditStore::new();
    daemon_store.set_hmac_key(hmac_key);
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();

    let mut cli_store = AuditStore::load_from_file(&path, Some(&hmac_key)).unwrap();
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store.save_to_file(&path).unwrap();

    daemon_store.merge_from_disk(&path).unwrap();
    assert_eq!(daemon_store.len(), 3);

    for record in daemon_store.records() {
        assert!(
            !record.record_hmac.is_empty(),
            "seq {} must have HMAC",
            record.seq
        );
    }
    daemon_store.verify_chain().unwrap();
}

/// Without a file and without a saved state the merge changes nothing.
#[test]
fn merge_from_disk_missing_file_is_noop() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("nonexistent.json");

    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    store.merge_from_disk(&path).unwrap();
    assert_eq!(store.len(), 1);
}

/// The record of the CLI stays on disk, and the new one of the daemon stands behind it.
#[test]
fn merge_and_save_preserves_cli_events_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon_store = AuditStore::new();
    daemon_store
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("test: unexpected audit error");
    daemon_store.save_to_file(&path).unwrap();

    let mut cli_store = AuditStore::load_from_file(&path, None).unwrap();
    cli_store
        .append(&test_event(EventKind::KillSwitchTriggered, "ph"))
        .expect("test: unexpected audit error");
    cli_store.save_to_file(&path).unwrap();

    daemon_store
        .append_text("PROXY_REQUEST", "ph")
        .expect("test: unexpected audit error");
    daemon_store.merge_and_save(&path).unwrap();

    let final_store = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(final_store.len(), 3);
    assert_eq!(final_store.records()[0].event_kind, "GATEWAY_STARTED");
    assert_eq!(final_store.records()[1].event_kind, "KILL_SWITCH_TRIGGERED");
    assert_eq!(final_store.records()[2].event_kind, "PROXY_REQUEST");
    final_store.verify_chain().unwrap();
}

/// `save_to_file` writes only what is in memory and does not read the disk: records that the CLI
/// has written since are overwritten. `merge_and_save` keeps them.
#[test]
fn f2_save_without_merge_does_not_read_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // Daemon: 5 records saved.
    let mut daemon = AuditStore::new();
    for i in 0..5 {
        daemon
            .append_text(&format!("DAEMON_{i}"), "ph")
            .expect("test: unexpected audit error");
    }
    daemon.save_to_file(&path).unwrap();

    // CLI: 3 more on disk.
    let mut cli = AuditStore::load_from_file(&path, None).unwrap();
    cli.append_text("CLI_EVENT_1", "ph")
        .expect("test: unexpected audit error");
    cli.append_text("CLI_EVENT_2", "ph")
        .expect("test: unexpected audit error");
    cli.append_text("CLI_EVENT_3", "ph")
        .expect("test: unexpected audit error");
    cli.save_to_file(&path).unwrap();
    // 8 records on disk.

    // Daemon: 2 new records in memory.
    daemon
        .append_text("DAEMON_5", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("DAEMON_6", "ph")
        .expect("test: unexpected audit error");
    // 7 records in memory, 8 on disk.

    // Save WITHOUT a merge.
    daemon.save_to_file(&path).unwrap();

    // On disk are exactly the 7 of the daemon.
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(
        reloaded.len(),
        7,
        "save_to_file must write only in-memory records (no merge from disk)"
    );
    assert!(
        !reloaded
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("CLI_")),
        "save_to_file must NOT include CLI events (no disk read = no race)"
    );
    reloaded.verify_chain().unwrap();

    // The same with `merge_and_save`: a new daemon with the same 5 records.
    let mut daemon2 = AuditStore::new();
    for i in 0..5 {
        daemon2
            .append_text(&format!("DAEMON_{i}"), "ph")
            .expect("test: unexpected audit error");
    }
    daemon2.save_to_file(&path).unwrap();

    // CLI: one more on disk.
    let mut cli2 = AuditStore::load_from_file(&path, None).unwrap();
    cli2.append_text("CLI_EVENT_1", "ph")
        .expect("test: unexpected audit error");
    cli2.save_to_file(&path).unwrap();

    // The daemon merges and saves.
    daemon2
        .append_text("DAEMON_5", "ph")
        .expect("test: unexpected audit error");
    daemon2.merge_and_save(&path).unwrap();

    let reloaded2 = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(
        reloaded2.len(),
        7,
        "merge_and_save must include CLI events (5 + 1 cli + 1 daemon)"
    );
    assert!(
        reloaded2
            .records()
            .iter()
            .any(|r| r.event_kind == "CLI_EVENT_1"),
        "merge_and_save must preserve CLI events (the counterpart to save_to_file)"
    );
    reloaded2.verify_chain().unwrap();
}

/// After a save `last_saved_len` counts every record, so a merge takes no own record for a foreign
/// one.
/// The value is checked directly, since the merge also finds own records on disk by their hash.
#[test]
fn f3_last_saved_len_correct_after_save() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_1", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_2", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_3", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();
    assert_eq!(store.len(), 3);
    assert_eq!(
        store.last_saved_len, 3,
        "the save books every record as saved"
    );

    // A merge right after the save changes nothing.
    store.merge_from_disk(&path).unwrap();
    assert_eq!(
        store.len(),
        3,
        "merge_from_disk after save_to_file must create no duplicates (last_saved_len must be == \
         records.len())"
    );
    store.verify_chain().unwrap();

    // The same after more records.
    store
        .append_text("EVENT_4", "ph")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_5", "ph")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();
    assert_eq!(
        store.last_saved_len, 5,
        "the second save books every record as saved"
    );
    store.merge_from_disk(&path).unwrap();
    assert_eq!(
        store.len(),
        5,
        "no duplicate after the second round of save and merge"
    );
    store.verify_chain().unwrap();

    // A store that has saved nothing yet takes the records on disk for foreign ones, except those
    // with the same `record_hash` at the same place.
    // Fixture trap: time and PID are fixed; a timestamp has whole seconds, so the same events of
    // two stores would be equal or not by chance.
    let events = ["EVENT_1", "EVENT_2", "EVENT_3"];
    store_at_fixed_time(&events, FIXED_TS)
        .save_to_file(&path)
        .unwrap();

    let mut equal = store_at_fixed_time(&events, FIXED_TS);
    equal.merge_from_disk(&path).unwrap();
    assert_eq!(
        equal.len(),
        3,
        "records equal to those on disk count as saved"
    );

    let mut differing = store_at_fixed_time(&events, "2026-01-01T00:00:01Z");
    differing.merge_from_disk(&path).unwrap();
    assert_eq!(
        differing.len(),
        6,
        "control: a wrong last_saved_len leads to duplicates (3 own + 3 of the disk)"
    );
}

/// If the merge succeeds and the save after it fails, the store goes back to its state before the
/// merge; otherwise the next save would take over the records of the CLI a second time.
/// Fixture trap: the lock file must be there before the directory becomes read-only, or taking the
/// lock already fails; for root the directory stays writable (the cell checks the message). The
/// third record is saved by appending, so `fast_saves_since_verify` is 1 before the merge; the
/// merge sets it to 0, and only the rollback brings the 1 back.
#[test]
fn merge_and_save_rollback_prevents_duplication_on_save_failure() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The daemon saves 3 records, the third by appending.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");
    daemon.merge_and_save(&path).unwrap();
    assert_eq!(daemon.len(), 3);

    // The CLI writes 2.
    let mut cli = AuditStore::load_from_file(&path, None).unwrap();
    cli.append_text("CLI1", "ph")
        .expect("test: unexpected audit error");
    cli.append_text("CLI2", "ph")
        .expect("test: unexpected audit error");
    cli.save_to_file(&path).unwrap();
    // 5 records on disk.

    // The daemon has a new one.
    daemon
        .append_text("D4", "ph")
        .expect("test: unexpected audit error");
    // 4 records in memory, 5 on disk, `last_saved_len` is 3.
    let rollback_set = |store: &AuditStore| {
        (
            store
                .records
                .iter()
                .map(|r| r.record_hash.clone())
                .collect::<Vec<_>>(),
            store.last_saved_len,
            store.last_saved_file_bytes,
            store.total_bytes,
            store.fast_saves_since_verify,
        )
    };
    let before = rollback_set(&daemon);

    // A read-only directory: the merge succeeds, and the save fails.
    let disk_before = std::fs::read(&path).unwrap();
    std::fs::write(path.with_extension("json.lock"), b"").expect("fixture: the lock file");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

    let result = daemon.merge_and_save(&path);

    // The rights return.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EACCES).to_string()
        ))),
        "the save fails at the tmp"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        disk_before,
        "the file stays as it was"
    );

    // The store is as before the merge.
    assert_eq!(
        rollback_set(&daemon),
        before,
        "rollback: the records and all four counters are as before the call"
    );

    // The next save succeeds, with no record twice.
    daemon.merge_and_save(&path).unwrap();
    assert_eq!(
        daemon.len(),
        6,
        "after rollback and retry: 3 daemon + 2 CLI + 1 daemon_new = 6, no duplicates"
    );
    // The order: D1, D2, D3, CLI1, CLI2, D4.
    assert_eq!(daemon.records()[3].event_kind, "CLI1");
    assert_eq!(daemon.records()[4].event_kind, "CLI2");
    assert_eq!(daemon.records()[5].event_kind, "D4");
    daemon.verify_chain().unwrap();

    // The same 6 on disk.
    let final_disk = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(final_disk.len(), 6);
    final_disk.verify_chain().unwrap();
}

/// If saving fails only after the rename, the books follow the new file, and after the next save no
/// record is in the chain twice.
/// Fixture trap: under `test_support::with_unsyncable_dir` lock, merge, temp file and rename
/// succeed, and only the sync of the directory fails.
#[test]
fn a_save_failing_after_the_rename_leaves_no_record_twice() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let path = sub.join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon
        .save_to_file(&path)
        .expect("fixture: the daemon save");
    let mut cli = AuditStore::load_from_file(&path, None).expect("fixture: the cli load");
    cli.append_text("CLI1", "ph").expect("fixture: CLI1");
    cli.save_to_file(&path).expect("fixture: the cli save");
    daemon.append_text("D2", "ph").expect("fixture: D2");

    let first = crate::test_support::with_unsyncable_dir(&sub, || daemon.merge_and_save(&path));

    assert_eq!(
        first,
        Err(SaveError::Unfinished(AuditError::IoError(format!(
            "fsync dir failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )))),
        "the save fails after the rename"
    );
    let file_bytes = std::fs::metadata(&path).expect("the file").len();
    assert_eq!(
        (
            daemon.last_saved_len,
            daemon.last_saved_file_bytes,
            daemon.total_bytes
        ),
        (3, file_bytes, file_bytes),
        "the bookkeeping follows the replaced file"
    );
    daemon
        .merge_and_save(&path)
        .expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, None),
        ["D1", "CLI1", "D2"],
        "no record twice"
    );
}

/// If appending stops within the second of three new records, another try on the still full disk
/// writes nothing, and after the next save every record is in the chain exactly once, with a note
/// about the discarded bytes behind them.
/// Fixture trap: `test_support::with_file_size_limit` stops the writing ten bytes into the second
/// new record, and the cell checks that the file ends there. Under the same limit the second try,
/// which writes the whole chain, already fails at its temp file.
#[test]
fn an_append_failing_after_one_record_leaves_no_record_twice() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");
    store.save_to_file(&path).expect("fixture: the first save");
    for kind in ["N1", "N2", "N3"] {
        store
            .append_text(kind, "ph")
            .expect("fixture: a new record");
    }
    let saved = std::fs::metadata(&path).expect("fixture: the file").len();
    let first = record_jsonl_bytes(&store.records()[1]).expect("fixture: the line of N1");

    let result = crate::test_support::with_file_size_limit(saved + first + 10, || {
        store.merge_and_save(&path)
    });

    assert_eq!(
        result,
        Err(SaveError::Unfinished(AuditError::IoError(format!(
            "append write failed: {}",
            std::io::Error::from_raw_os_error(libc::EFBIG)
        )))),
        "the append fails after one record"
    );
    assert_eq!(
        std::fs::metadata(&path).expect("the file").len(),
        saved + first + 10,
        "fixture: the file ends ten bytes into the second new record"
    );
    let torn = std::fs::read(&path).expect("the file reads");
    let retry = crate::test_support::with_file_size_limit(saved + first + 10, || {
        store.merge_and_save(&path)
    });
    assert_eq!(
        retry,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EFBIG).to_string()
        ))),
        "a retry on the still full disk writes nothing"
    );
    assert_eq!(
        std::fs::read(&path).expect("the file reads"),
        torn,
        "the retry leaves the file as it was"
    );
    store.merge_and_save(&path).expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, None),
        ["D1", "N1", "N2", "N3", "AUDIT_FILE_RESTORED"],
        "no record twice, the restore behind them"
    );
    assert_eq!(
        last_reason_and_detail(&path, None),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:10".to_string()
        ),
        "the restore names the ten bytes of the torn record"
    );
}

/// If appending fails before any new record is written, the file stays unchanged, and the next save
/// writes each new record exactly once.
/// Fixture trap: the limit of `with_file_size_limit` is the size of the file before that save.
#[test]
fn an_append_failing_before_any_record_leaves_the_file_unchanged() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");
    store.save_to_file(&path).expect("fixture: the first save");
    for kind in ["N1", "N2", "N3"] {
        store
            .append_text(kind, "ph")
            .expect("fixture: a new record");
    }
    let before = std::fs::read(&path).expect("fixture: the file");

    let result = crate::test_support::with_file_size_limit(before.len() as u64, || {
        store.merge_and_save(&path)
    });

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(format!(
            "append write failed: {}",
            std::io::Error::from_raw_os_error(libc::EFBIG)
        )))),
        "the append fails before any record"
    );
    assert_eq!(
        std::fs::read(&path).expect("the file reads"),
        before,
        "the file is unchanged"
    );
    store.merge_and_save(&path).expect("the next save succeeds");
    assert_eq!(kinds_on_disk(&path, None), ["D1", "N1", "N2", "N3"]);
}

/// An entry at the name of the temp file of `save_to_file`, such as a symlink, is neither followed
/// nor written to; the chain becomes a file of its own.
/// Fixture trap: the symlink has the name of the FIRST temp file of this process
/// (`<file>.tmp.<pid>.0`, `persist::atomic_write`), so the cell runs alone in its process and no
/// write before it takes a name. If the entry is still there afterwards, the save took another
/// name, and the cell fails.
#[test]
fn save_to_file_neither_follows_nor_writes_an_entry_at_its_tmp_name() {
    crate::test_support::assert_alone_in_process();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"victim").expect("fixture: the victim");
    let planted = dir
        .path()
        .join(format!("audit.json.tmp.{}.0", std::process::id()));
    std::os::unix::fs::symlink(&victim, &planted).expect("fixture: the planted symlink");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");

    store.save_to_file(&path).expect("the save succeeds");

    assert_eq!(
        std::fs::read(&victim).expect("the victim reads"),
        b"victim",
        "the symlink target stays untouched"
    );
    assert_eq!(
        planted.symlink_metadata().err().map(|e| e.kind()),
        Some(std::io::ErrorKind::NotFound),
        "fixture: the save took the planted name"
    );
    let meta = path.symlink_metadata().expect("the chain exists");
    assert!(meta.file_type().is_file(), "the chain is a regular file");
    assert_eq!(kinds_on_disk(&path, None), ["D1"]);
}

/// If saving fails only at the tail anchor, after the rename, no record is in the chain twice after
/// the next save.
/// Fixture trap: an anchor of 72 bytes without a valid MAC is refused; before the next save the
/// valid one is back.
#[test]
fn a_save_failing_at_the_tail_anchor_leaves_no_record_twice() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let key = [0x51u8; 32];
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon
        .save_to_file(&path)
        .expect("fixture: the daemon save");
    let mut cli = AuditStore::load_from_file(&path, Some(&key)).expect("fixture: the cli load");
    cli.append_text("CLI1", "ph").expect("fixture: CLI1");
    cli.save_to_file(&path).expect("fixture: the cli save");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    let anchor = path.with_file_name(AUDIT_ANCHOR_FILE);
    let valid = std::fs::read(&anchor).expect("fixture: the valid anchor");
    std::fs::write(&anchor, [b'x'; AUDIT_ANCHOR_LEN]).expect("fixture: an invalid anchor");

    let first = daemon.merge_and_save(&path);
    std::fs::write(&anchor, valid).expect("fixture: the valid anchor is back");

    assert_eq!(
        first,
        Err(SaveError::Unfinished(AuditError::IoError(
            "audit tail anchor invalid - refusing to overwrite it".to_string()
        ))),
        "the anchor refuses after the chain is written"
    );
    daemon
        .merge_and_save(&path)
        .expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "CLI1", "D2"],
        "no record twice"
    );
}

/// If appending stops right before the line end of the second new record, which is then complete
/// but without its `\n`, every record is in the chain exactly once after the next save.
/// Fixture trap: the limit of `with_file_size_limit` leaves out exactly that line end, and the cell
/// checks that the file ends there.
#[test]
fn an_append_ending_before_a_line_end_leaves_no_record_twice() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");
    store.save_to_file(&path).expect("fixture: the first save");
    for kind in ["N1", "N2", "N3"] {
        store
            .append_text(kind, "ph")
            .expect("fixture: a new record");
    }
    let saved = std::fs::metadata(&path).expect("fixture: the file").len();
    let first = record_jsonl_bytes(&store.records()[1]).expect("fixture: the line of N1");
    let second = record_jsonl_bytes(&store.records()[2]).expect("fixture: the line of N2");
    let limit = saved + first + second - 1;

    let result = crate::test_support::with_file_size_limit(limit, || store.merge_and_save(&path));

    assert_eq!(
        result,
        Err(SaveError::Unfinished(AuditError::IoError(format!(
            "append write failed: {}",
            std::io::Error::from_raw_os_error(libc::EFBIG)
        )))),
        "the append fails before the line end"
    );
    assert_eq!(
        std::fs::metadata(&path).expect("the file").len(),
        limit,
        "fixture: the file ends before the line end of the second new record"
    );
    store.merge_and_save(&path).expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, None),
        ["D1", "N1", "N2", "N3"],
        "no record twice"
    );
}

/// If the file ends with a torn line, loading counts only the whole lines as saved, and the next
/// save does not continue the torn one: the new record is in the chain, and behind it the note
/// about the discarded line.
/// Fixture trap: the torn line is appended by hand, as a crash in the middle of appending leaves
/// it.
#[test]
fn a_save_after_a_torn_last_line_keeps_the_new_record() {
    use std::io::Write;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut writer = AuditStore::new();
    writer.append_text("D1", "ph").expect("fixture: D1");
    writer.save_to_file(&path).expect("fixture: the first save");
    let saved = std::fs::metadata(&path).expect("fixture: the file").len();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut file| file.write_all(b"{\"seq\":1,\"t"))
        .expect("fixture: the torn line");
    let mut store = AuditStore::load_from_file(&path, None).expect("the chain loads");
    assert_eq!(store.len(), 1, "fixture: the torn line loads as no record");
    assert_eq!(
        store.last_saved_file_bytes, saved,
        "only the complete lines count as saved"
    );

    store.append_text("N1", "ph").expect("fixture: N1");
    store.merge_and_save(&path).expect("the save succeeds");

    assert_eq!(
        kinds_on_disk(&path, None),
        ["D1", "N1", "AUDIT_FILE_RESTORED"],
        "the new record, the restore behind it"
    );
    assert_eq!(
        last_reason_and_detail(&path, None),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:1;saved:1;rest_bytes:11".to_string()
        ),
        "the restore names the bytes of the torn line"
    );
}

/// If the file ends with a record without a line end, the next save does not continue its line:
/// both records are in the chain.
/// Fixture trap: the only `\n` of the file is removed, as if appending to an empty file had stopped
/// right before the line end.
#[test]
fn a_save_after_a_last_record_without_line_end_keeps_both_records() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut writer = AuditStore::new();
    writer.append_text("D1", "ph").expect("fixture: D1");
    writer.save_to_file(&path).expect("fixture: the first save");
    let mut bytes = std::fs::read(&path).expect("fixture: the file");
    assert_eq!(
        bytes.pop(),
        Some(b'\n'),
        "fixture: the file ends with a line end"
    );
    assert!(!bytes.contains(&b'\n'), "fixture: no line end is left");
    std::fs::write(&path, &bytes).expect("fixture: the line end is gone");
    let mut store = AuditStore::load_from_file(&path, None).expect("the chain loads");
    assert_eq!(
        store.len(),
        1,
        "fixture: the record loads without its line end"
    );

    store.append_text("N1", "ph").expect("fixture: N1");
    store.merge_and_save(&path).expect("the save succeeds");

    assert_eq!(kinds_on_disk(&path, None), ["D1", "N1"]);
}

/// If the merge archives a corrupted file and the save after it fails, the file is still in its
/// place, and the store is as before; the next save replaces it, and the chain has the note about
/// the archive once.
/// Fixture trap: the changed record breaks the chain AND changes the size of the file: at the same
/// size, saving would append without loading. A limit of 1 byte (`with_file_size_limit`) stops the
/// temp file, while archiving makes no file grow.
#[test]
fn a_save_failing_after_archiving_a_corrupt_file_leaves_it_and_books_the_archive_once() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the first save");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    let chain = std::fs::read_to_string(&path).expect("fixture: the chain");
    assert_eq!(chain.matches("\"D1\"").count(), 1, "fixture: one record D1");
    let corrupt = chain.replace("\"D1\"", "\"D1X\"");
    std::fs::write(&path, &corrupt).expect("fixture: a broken record");
    let archive = path.with_extension("corrupted.json");
    let text = |file: &std::path::Path| std::fs::read_to_string(file).ok();

    let first = crate::test_support::with_file_size_limit(1, || daemon.merge_and_save(&path));

    assert_eq!(
        first,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EFBIG).to_string()
        ))),
        "the save fails after archiving, the chain is not written"
    );
    assert_eq!(text(&archive).as_ref(), Some(&corrupt), "it is archived");
    assert_eq!(text(&path).as_ref(), Some(&corrupt), "it stays in place");
    assert_eq!(daemon.len(), 2, "the store is as before: D1 and D2");
    daemon
        .merge_and_save(&path)
        .expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, None),
        ["D1", "D2", "AUDIT_MERGE_SKIPPED"],
        "the archive record is in the chain, once"
    );
    assert_eq!(text(&archive).as_ref(), Some(&corrupt), "the archive stays");
}

/// The first save creates the file and then syncs its directory: if that fails, the save reports
/// it, although the chain is written.
#[test]
fn a_first_save_whose_directory_cannot_be_synced_fails() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");

    let result =
        crate::test_support::with_unsyncable_dir(dir.path(), || store.merge_and_save(&path));

    assert_eq!(
        result,
        Err(SaveError::Unfinished(AuditError::IoError(format!(
            "fsync dir failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )))),
        "the save reports the unsynced directory"
    );
    assert_eq!(kinds_on_disk(&path, None), ["D1"], "the chain is written");
}

/// If appending succeeds and the tail anchor fails after it, the record is in the file, and the
/// books follow it.
/// Fixture trap: an anchor of 72 bytes without a valid MAC is refused. The books are checked
/// directly, since the next merge would make up for them.
#[test]
fn an_append_whose_tail_anchor_fails_books_the_appended_records() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let key = [0x52u8; 32];
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    store.append_text("D1", "ph").expect("fixture: D1");
    store.save_to_file(&path).expect("fixture: the first save");
    store.append_text("N1", "ph").expect("fixture: N1");
    std::fs::write(
        path.with_file_name(AUDIT_ANCHOR_FILE),
        [b'x'; AUDIT_ANCHOR_LEN],
    )
    .expect("fixture: an invalid anchor");

    let result = store.merge_and_save(&path);

    assert_eq!(
        result,
        Err(SaveError::Unfinished(AuditError::IoError(
            "audit tail anchor invalid - refusing to overwrite it".to_string()
        ))),
        "the anchor refuses after the append"
    );
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "N1"],
        "the appended record is in the file"
    );
    let file_bytes = std::fs::metadata(&path).expect("the file").len();
    assert_eq!(
        (store.last_saved_len, store.last_saved_file_bytes),
        (2, file_bytes),
        "the appended record is booked as saved"
    );
}

/// Appending never creates the file: if it is missing, appending fails and leaves nothing behind;
/// only writing the whole chain creates it and syncs the directory.
/// Fixture trap: the cell calls `append_new_records` itself, since `merge_and_save` merges if the
/// file is missing.
#[test]
fn an_append_never_creates_the_file() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");

    let result = store.append_new_records(&path);

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(format!(
            "open for append failed: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )))),
        "the append finds no file"
    );
    assert!(!path.exists(), "the append leaves no file behind");
    assert_eq!(store.last_saved_len, 0, "nothing is booked as saved");
}

/// Appending follows no symlink at the path: it fails, and the target of the link stays untouched.
/// Fixture trap: the cell calls `append_new_records` itself, since `merge_and_save` gets there only
/// if the file at the path has the saved size.
#[test]
fn an_append_never_follows_a_symlink_at_its_path() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let target = dir.path().join("elsewhere.json");
    std::fs::write(&target, b"untouched\n").expect("fixture: the link target");
    std::os::unix::fs::symlink(&target, &path).expect("fixture: a symlink at the path");
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");

    let result = store.append_new_records(&path);

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(format!(
            "open for append failed: {}",
            std::io::Error::from_raw_os_error(libc::ELOOP)
        )))),
        "the append refuses the symlink"
    );
    assert_eq!(
        std::fs::read(&target).expect("the target reads"),
        b"untouched\n",
        "the link target stays as it was"
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
    assert_eq!(store.last_saved_len, 0, "nothing is booked as saved");
}

/// Appending does not wait at a FIFO that nobody reads: it fails at once, and nothing is booked as
/// saved.
/// Fixture trap: the cell calls `append_new_records` itself, since a merge refuses the FIFO while
/// reading; an open that waits never returns, and `without_hanging` ends the cell then.
#[test]
fn an_append_does_not_wait_at_a_fifo() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    crate::persist::tests::put_fifo(&path);
    let mut store = AuditStore::new();
    store.append_text("D1", "ph").expect("fixture: D1");

    let (result, saved) = crate::persist::tests::without_hanging("the append", move || {
        let result = store.append_new_records(&path);
        (result, store.last_saved_len)
    });

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(format!(
            "open for append failed: {}",
            std::io::Error::from_raw_os_error(libc::ENXIO)
        )))),
        "the append refuses the FIFO"
    );
    assert_eq!(saved, 0, "nothing is booked as saved");
}

/// The time of the records from [`store_at_fixed_time`].
const FIXED_TS: &str = "2026-01-01T00:00:00Z";

/// A store with records of these kinds at the time `ts` and with a fixed PID: the same records of
/// two such stores have the same `record_hash`.
fn store_at_fixed_time(kinds: &[&str], ts: &str) -> AuditStore {
    let mut store = AuditStore::new();
    for kind in kinds {
        store
            .append_external_record(&text_event(kind, "ph"), ts.to_string(), 4242)
            .expect("fixture: a record at a fixed time");
    }
    store
}

/// The records behind `last_saved_len` count as saved as long as they are the same on disk: up to
/// the first that differs, and up to the end of the memory.
#[test]
fn adopting_counts_the_equal_prefix() {
    let mut own = store_at_fixed_time(&["A", "B", "C"], FIXED_TS);
    own.adopt_own_records_on_disk(store_at_fixed_time(&["A", "B", "X"], FIXED_TS).records());
    assert_eq!(
        own.last_saved_len, 2,
        "the first differing record ends the prefix"
    );

    let mut shorter = store_at_fixed_time(&["A", "B"], FIXED_TS);
    shorter.adopt_own_records_on_disk(store_at_fixed_time(&["A", "B", "C"], FIXED_TS).records());
    assert_eq!(
        shorter.last_saved_len, 2,
        "the end of the store ends the prefix"
    );
}
