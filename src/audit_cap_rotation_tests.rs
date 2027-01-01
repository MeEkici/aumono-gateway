//! The rotation at the cap and by the operator: what goes into the archive, which anchors the pivot
//! carries, the lock, what a failure leaves, and when the chain does not rotate.
//! Included via `#[path]` in `audit_cap_tests.rs` (`mod cap_rotation`). ⛔ PATH TRAP: `super::` is
//! `audit::tests::cap` here, NOT `audit`.

use super::*;

/// 41.4: at the cap under the regime `rotate`, with a rotation context, the chain rotates EXACTLY
/// once instead of refusing. The record that caused it stands BEHIND the pivot in the new file
/// (TW-3), the counter is the size of the new file and this record, and the warning steps begin
/// again.
#[test]
fn push_record_normal_at_cap_under_rotate_rotates() {
    let dir = crate::test_support::tempdir().expect("41.4: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, Some(ROT_TEST_KEY));

    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    // The warning about the number of records is given once per RUN, not per file: unlike those of
    // the cap, the rotation must NOT arm it again.
    store.capacity_warned = true;
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.4: Rotate+ctx at the cap MUST rotate instead of failing");

    let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&archive_dir)
        .expect("41.4: the archive dir exists")
        .collect::<Result<_, _>>()
        .expect("41.4: read_dir");
    assert_eq!(entries.len(), 1, "41.4: exactly ONE archive");
    let archived = AuditStore::load_from_file(&entries[0].path(), Some(&ROT_TEST_KEY))
        .expect("41.4: the archive loads and verifies");
    assert_eq!(
        archived.records().len(),
        2,
        "41.4: both records from before are archived"
    );

    assert_eq!(store.records().len(), 2, "41.4: RAM == [Pivot, Trigger]");
    assert_eq!(
        store.records()[0].event_kind,
        "AUDIT_ROTATION_PIVOT",
        "41.4: record 0 is the pivot"
    );
    assert_eq!(
        store.records()[0].seq,
        2,
        "41.4: Pivot.seq == last of the archive + 1 (monotonic)"
    );
    assert_eq!(
        store.records()[1].event_kind,
        "PROXY_REQUEST_DENY",
        "41.4: the record that triggered it comes AFTER the pivot (nothing lost)"
    );
    assert_eq!(store.records()[1].seq, 3, "41.4: seq continues");

    let live_bytes = std::fs::metadata(&audit_path)
        .expect("41.4: live stat")
        .len();
    // The probe has number 0 and this record number 3, both one digit, and every `prev_hash` has 64
    // characters: the same bytes.
    assert_eq!(
        store.total_bytes,
        live_bytes + actual,
        "41.4: total == live bytes of pivot + trigger (rebased from report.live_bytes)"
    );
    assert!(
        !store.warned_80 && !store.warned_90,
        "41.4: the flags of the warning steps are reset: a new file warns again (M-1)"
    );
    assert!(
        store.capacity_warned,
        "41.4: capacity_warned stays (per run, not per generation)"
    );
}

/// At the normal cap the chain rotates before it appends. If the merge of that rotation finds a
/// foreign policy anchor for another policy while an own one is not saved yet, the caller gets
/// exactly this error (`AuditError::AnchorConflict`): no rotation takes place, the record is not
/// appended, and memory and disk stay as they were.
#[test]
fn a_cap_rotation_hands_an_anchor_conflict_to_the_caller() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 0, Some(ROT_TEST_KEY));
    store
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("fixture: append init");
    store.save_to_file(&audit_path).expect("fixture: save");
    store
        .append(&test_event(EventKind::PolicyActivated, "hash_own"))
        .expect("fixture: the own anchor, unsaved");
    let mut foreign = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("fixture: load the foreign chain");
    foreign
        .append(&test_event(EventKind::PolicyActivated, "hash_foreign"))
        .expect("fixture: the foreign anchor");
    foreign
        .save_to_file(&audit_path)
        .expect("fixture: save the foreign anchor");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    let records_before = record_hashes(&store);
    let disk_before = std::fs::read(&audit_path).expect("fixture: read the disk");

    let result = store.append_with_ts(
        &test_event(EventKind::ProxyRequestDeny, ""),
        CAP_FIXED_TS.to_string(),
    );

    assert_eq!(
        result,
        Err(AuditError::AnchorConflict),
        "the conflict reaches the caller as such"
    );
    assert_eq!(
        record_hashes(&store),
        records_before,
        "memory stays as it was"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the disk"),
        disk_before,
        "the disk stays byte-identical"
    );
    assert!(!archive_dir.exists(), "no rotation takes place");
}

/// If the merge of that rotation fails for another reason, such as a live file that cannot be read,
/// the append reports the error of the rotation and its step; no rotation takes place. Fixture
/// trap: a directory stands in place of the live file: the lock next to it is taken, and only the
/// reading fails.
#[test]
fn a_cap_rotation_names_a_merge_it_cannot_do() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 0, Some(ROT_TEST_KEY));
    store
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("fixture: append init");
    store.save_to_file(&audit_path).expect("fixture: save");
    std::fs::remove_file(&audit_path).expect("fixture: remove the live file");
    std::fs::create_dir(&audit_path).expect("fixture: the live path is a directory");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);

    let result = store.append_with_ts(
        &test_event(EventKind::ProxyRequestDeny, ""),
        CAP_FIXED_TS.to_string(),
    );

    let shown = format!("{result:?}");
    let Err(AuditError::IoError(msg)) = result else {
        panic!("a failed merge of the rotation must be an I/O error, got {shown}");
    };
    assert_eq!(
        msg,
        "in-process audit rotation failed: I/O error: rotation ram-to-live save: audit chain not \
         written: I/O error: read failed: not a regular file (FIFO/device/directory rejected)"
    );
    assert!(!archive_dir.exists(), "no rotation takes place");
}

/// If the lock for that rotation cannot be opened, the append reports the cause and does not claim
/// that someone holds it; no rotation takes place. Fixture trap: a directory stands in place of the
/// lock file.
#[test]
fn a_cap_rotation_names_a_lock_it_cannot_open() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 0, Some(ROT_TEST_KEY));
    store
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("fixture: append init");
    store.save_to_file(&audit_path).expect("fixture: save");
    std::fs::create_dir(audit_path.with_extension("json.lock"))
        .expect("fixture: the lock path is a directory");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);

    let result = store.append_with_ts(
        &test_event(EventKind::ProxyRequestDeny, ""),
        CAP_FIXED_TS.to_string(),
    );

    assert_eq!(
        result,
        Err(AuditError::IoError(format!(
            "in-process audit rotation failed: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        ))),
        "the rotation names the cause, not a holder"
    );
    assert!(!archive_dir.exists(), "no rotation takes place");
}

/// 39.15: the rotation at the cap FIRST saves the memory and then renames the live file, so the
/// archive has ALL records, also those not saved before (TW-3). In memory are the pivot and the
/// record behind it, and the chain across archive and live file verifies back to genesis.
#[test]
fn rotate_in_process_under_rotate_continues_records() {
    let dir = crate::test_support::tempdir().expect("39.15: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");

    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.15: fixture save");
    store
        .append_with_ts(
            &test_event(EventKind::PolicyDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("39.15: the third record is ONLY in RAM (not persisted)");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("39.15: the push at the cap rotates");

    let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&archive_dir)
        .expect("39.15: archive dir")
        .collect::<Result<_, _>>()
        .expect("39.15: read_dir");
    assert_eq!(entries.len(), 1, "39.15: one archive");
    let archived = AuditStore::load_from_file(&entries[0].path(), Some(&ROT_TEST_KEY))
        .expect("39.15: the archive loads");
    assert_eq!(
        archived.records().len(),
        3,
        "39.15: the third record is in the archive (save RAM→live BEFORE the rename = TW-3)"
    );

    assert_eq!(store.records().len(), 2, "39.15: RAM == [Pivot, Trigger]");
    assert_eq!(
        store.records()[0].seq,
        3,
        "39.15: Pivot.seq == 3 (after records 0..=2)"
    );
    assert_eq!(
        store.records()[0].prev_hash,
        archived.records()[2].record_hash,
        "39.15: Pivot.prev == last record_hash of the archive (chain continuity)"
    );

    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.15: the live file loads (brake C2)");
    assert_eq!(
        live.records().len(),
        1,
        "39.15: live on disk == [pivot] (the trigger only in RAM)"
    );
    let report =
        verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
            .expect("39.15: the whole chain archive+live up to genesis");
    assert_eq!(report.archives_verified, 1, "39.15: 1 archive linked");
    assert_eq!(report.era_segments, 1, "39.15: one era, no reset");
}

/// TWO rotations at the cap one after the other: the second pivot takes the anchors (kill switch,
/// secret store, open run) from the FIRST one, since no other record in the file carries them any
/// more. A third rotation, on the way of the CLI, does the same.
#[test]
fn cascade_double_rotation_preserves_anchors() {
    let dir = crate::test_support::tempdir().expect("cascade: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");

    let mut store = build_rotation_store(
        &[
            ("GATEWAY_STARTED", ""),
            ("KILL_SWITCH_TRIGGERED", "ks_seq=7"),
            ("SECRET_STORE_WRITE", "ss_counter:5"),
        ],
        0,
        Some(ROT_TEST_KEY),
    );
    let started_seq = store
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .map(|r| r.seq)
        .expect("cascade: the fixture carries STARTED");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);

    // Rotation 1, at the cap.
    arm_at_cap(&mut store);
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("cascade: rotation 1");
    let p1_detail = store.records()[0].detail.clone();
    let anchors = format!(
        ";ks_seq=7;ss_counter=5;run_active=true;started_seq={started_seq};policy_hash=none;\
         ks_active=true;ks_reset=none"
    );
    assert!(
        p1_detail.ends_with(&anchors),
        "cascade: pivot 1 has the anchors of the live file, got: {p1_detail}"
    );

    // Rotation 2: the anchors can only come from pivot 1.
    arm_at_cap(&mut store);
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("cascade: rotation 2");
    let p2_detail = store.records()[0].detail.clone();
    assert!(
        p2_detail.ends_with(&anchors),
        "cascade: pivot 2 MUST carry the anchors of pivot 1 on, got: {p2_detail}"
    );

    // The readers of the anchors find them in pivot 2.
    let chain = KeyedChain::from_store_for_test(store);
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&chain).expect("cascade: the ks anchor parses"),
        7,
        "cascade: the anti-replay anchor survives 2 rotations (NOT 0)"
    );
    assert_eq!(
        chain.last_secret_store_counter(),
        Ok(Some(5)),
        "cascade: the anchor of the SS counter survives 2 rotations (NOT None)"
    );
    assert_eq!(
        chain
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        Some(started_seq),
        "cascade: an open run (STARTED without STOPPED) stays recognizable over 2 rotations"
    );

    // Rotation 3, on the way of the CLI: the live file has only pivot 2.
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("cascade: rotation 3, by scan");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("cascade: live after R3");
    let p3_detail = &live.records()[0].detail;
    assert!(
        p3_detail.ends_with(&anchors),
        "cascade: the way of the scan carries the anchors of the pivot on too, got: {p3_detail}"
    );
}

/// E5(b), E19: the pivot says what caused the rotation: `AUDIT_ROTATION_MANUAL` with the id of the
/// operator, or `AUDIT_ROTATION_CAP` with `system` at the cap. The words are written out here, as
/// in 39.3.
#[test]
fn rotation_pivot_names_its_trigger() {
    let dir = crate::test_support::tempdir().expect("trigger: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("trigger: fixture save");
    crate::audit::rotate_audit_for_cap(
        &audit_path,
        &archive_dir,
        &ROT_TEST_KEY,
        || None,
        RotationTrigger::Manual {
            subject_id: "uid:7",
        },
    )
    .expect("trigger: manual rotation");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("trigger: live");
    let pivot = &live.records()[0];
    assert_eq!(pivot.event_kind, "AUDIT_ROTATION_PIVOT");
    assert_eq!(
        pivot.reason_code, "AUDIT_ROTATION_MANUAL",
        "rotation by the operator: trigger"
    );
    assert_eq!(pivot.subject_id, "uid:7", "rotation by the operator: name");

    // At the cap.
    let cap_path = dir.path().join("cap.json");
    let cap_dir = dir.path().join("cap-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&cap_path)
        .expect("trigger: cap fixture save");
    set_test_rotation_ctx(&mut store, &cap_path, &cap_dir);
    arm_at_cap(&mut store);
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("trigger: cap push rotates");
    let pivot = &store.records()[0];
    assert_eq!(pivot.event_kind, "AUDIT_ROTATION_PIVOT");
    assert_eq!(
        pivot.reason_code, "AUDIT_ROTATION_CAP",
        "rotation at the cap: trigger"
    );
    assert_eq!(pivot.subject_id, "system", "rotation at the cap: name");
}

/// If the daemon runs, the rotation by the CLI stops before it takes the lock: `DaemonRunning` with
/// the PID of the daemon. The live file stays untouched, and no archive folder is made. Fixture
/// trap: the cell holds the lock: if the rotation took it before it looks for the daemon, the error
/// would be `LockHeld`.
#[test]
fn cli_rotation_stops_at_a_running_daemon_before_the_lock() {
    let dir = crate::test_support::tempdir().expect("probe: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("probe: fixture save");
    let live_before = std::fs::read(&audit_path).expect("probe: live bytes");
    let _held = AuditLock::try_acquire(&audit_path).expect("probe: the cell holds the lock");

    let err = crate::audit::rotate_audit_for_cap(
        &audit_path,
        &archive_dir,
        &ROT_TEST_KEY,
        || Some(4242),
        RotationTrigger::Manual {
            subject_id: "uid:7",
        },
    )
    .expect_err("probe: a running daemon stops the rotation");

    assert!(
        matches!(err, RotateError::DaemonRunning { pid: 4242 }),
        "the probe decides before the lock, got: {err:?}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("probe: live bytes after"),
        live_before,
        "the live file stays untouched"
    );
    assert!(!archive_dir.exists(), "no archive directory");
}

/// `rotate_now` takes the audit lock ITSELF and WAITS for it, so it never overtakes a command of
/// the CLI that is writing. While the cell holds the lock, the call must not end within 1 s; after
/// the release it succeeds in time. If its merge took the lock once more, it would hang.
#[test]
fn rotate_now_waits_for_the_audit_flock() {
    let dir = crate::test_support::tempdir().expect("flock: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("flock: fixture save");
    let mut chain = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("flock: chain load");

    let guard = AuditLock::acquire_blocking(&audit_path).expect("flock: test holds the lock first");
    let path = audit_path.clone();
    let archive = archive_dir.clone();
    let worker = std::thread::spawn(move || {
        let report = chain.rotate_now(&path, &archive, "uid:9");
        (chain, report)
    });
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(
        !worker.is_finished(),
        "flock: rotate_now MUST wait for the held audit flock"
    );
    drop(guard);
    let (chain, report) = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(60),
        "rotate_now after the release of the lock",
    );
    let report = report.expect("flock: rotation after the lock is free");
    assert_eq!(report.records_archived, 2);
    assert_eq!(chain.records().len(), 1, "RAM == [Pivot]");
    assert_eq!(chain.records()[0].reason_code, "AUDIT_ROTATION_MANUAL");
    assert_eq!(chain.records()[0].subject_id, "uid:9");
}

/// The rotation at the cap also archives the records that the CLI has written since the last merge,
/// instead of overwriting them from memory. The pivot follows the record of the CLI and carries its
/// kill switch anchor, and the whole chain verifies.
#[test]
fn cap_rotation_archives_cli_records_written_since_the_last_merge() {
    let dir = crate::test_support::tempdir().expect("F1: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("F1: fixture save");

    // The CLI writes a third record, with a store of its own on the same file.
    let cli_hash = {
        let mut cli =
            AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("F1: cli load");
        let mut ev = test_event(EventKind::KillSwitchTriggered, "ph");
        ev.detail = "ks_seq=1";
        cli.append(&ev).expect("F1: cli append");
        cli.save_to_file(&audit_path).expect("F1: cli save");
        cli.records()
            .last()
            .expect("cli record")
            .record_hash
            .clone()
    };

    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("F1: cap push rotates");

    let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&archive_dir)
        .expect("rotation: archive dir")
        .collect::<Result<_, _>>()
        .expect("rotation: read_dir");
    assert_eq!(entries.len(), 1, "rotation: one archive");
    let archived = AuditStore::load_from_file(&entries[0].path(), Some(&ROT_TEST_KEY))
        .expect("rotation: the archive loads");
    assert_eq!(
        archived.len(),
        3,
        "rotation: the record of the CLI is in the archive, not overwritten"
    );
    assert_eq!(archived.records()[2].record_hash, cli_hash);
    assert_eq!(
        store.records()[0].prev_hash,
        cli_hash,
        "rotation: the pivot hangs on the record of the CLI"
    );
    assert_eq!(store.records()[0].seq, 3);
    let chain = KeyedChain::from_store_for_test(store);
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&chain).expect("F1: ks anchor"),
        1,
        "rotation: the kill switch anchor of the CLI record survives in the pivot"
    );
    verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect("rotation: the whole chain archive + live");
}

/// If a merge at the cap archives a corrupted file, its note must not start a rotation: in the
/// middle of the merge that would leave a half-done store. The cell takes the lock through the
/// chain and merges in held mode, as every caller that holds the lock. That it ends in time shows
/// that nothing waits for the own lock, and that there is no archive folder shows that nothing
/// rotated.
#[test]
fn merge_at_cap_with_a_corrupt_file_under_the_flock_does_not_deadlock() {
    let dir = crate::test_support::tempdir().expect("F2: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("F2: fixture save");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);

    // The corrupted file is LARGER than the saved one, so the save reads it, and its chain does not
    // verify (RecordHashMismatch).
    let text = std::fs::read_to_string(&audit_path).expect("F2: read");
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let marker = "\"detail\":\"\"";
    let pos = lines[1].find(marker).expect("F2: detail field of record 1");
    lines[1].replace_range(
        pos..pos + marker.len(),
        "\"detail\":\"tampered-and-longer\"",
    );
    std::fs::write(&audit_path, lines.join("\n") + "\n").expect("F2: write tampered");

    let mut chain = KeyedChain::from_store_for_test(store);
    let path = audit_path.clone();
    let worker = std::thread::spawn(move || {
        let result = chain
            .lock_blocking(&path)
            .map(|mut held| held.merge_and_save(&path));
        (chain, result)
    });
    let (chain, result) = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(5),
        "F2: merge_and_save under the caller's flock",
    );
    result
        .expect("the caller takes the flock")
        .expect("F2: merge_and_save must succeed after archiving the corrupt file");
    assert!(
        audit_path.with_extension("corrupted.json").is_file(),
        "corrupt: the corrupt file is put aside"
    );
    let skipped = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "AUDIT_MERGE_SKIPPED")
        .expect("corrupt: the note is in RAM");
    assert_eq!(skipped.reason_code, "CORRUPTION_ARCHIVED");
    assert!(
        !archive_dir.exists(),
        "corrupt: no attempt to rotate under the flock"
    );
}

/// In held mode the chain rotates at the cap without taking the lock again, and the record stands
/// behind the pivot. The cell runs this in a thread with a deadline, since taking the lock again
/// would hang and not fail.
#[test]
fn cap_rotation_under_the_held_lock_completes() {
    let dir = crate::test_support::tempdir().expect("held cap: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("held cap: fixture save");
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    let mut chain = KeyedChain::from_store_for_test(store);
    let path = audit_path.clone();

    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = chain
            .lock_blocking(&path)
            .map_err(|e| e.to_string())
            .and_then(|mut held| {
                held.append(&test_event(EventKind::ProxyRequestDeny, ""))
                    .map_err(|e| e.to_string())
            });
        tx.send(result).expect("the cell waits");
        chain
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("SELF-DEADLOCK: the rotation at the cap takes the lock it already holds");
    let chain = worker.join().expect("held cap: worker");

    result.expect("the append behind the rotation succeeds");
    assert_eq!(
        chain.records()[0].event_kind,
        "AUDIT_ROTATION_PIVOT",
        "the chain rotated"
    );
    assert_eq!(
        chain.records()[1].event_kind,
        "PROXY_REQUEST_DENY",
        "the record stands behind the pivot"
    );
    assert!(archive_dir.is_dir(), "the live file was archived");
}

/// A wedged store (`rotation_wedged`) refuses every way to write, and no file appears:
/// `push_record`, `save_to_file`, `merge_and_save` and `append_new_records`. Otherwise a later save
/// would write records a second time that a half-done rotation has already archived. The program
/// reaches `append_new_records` only through `merge_and_save`, which refuses before it; the cell
/// calls it directly.
#[test]
fn wedged_store_rejects_all_four_write_entrances() {
    let dir = crate::test_support::tempdir().expect("wedged: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 1, None);
    store.rotation_wedged = true;

    let e1 = store
        .append_with_ts(
            &test_event(EventKind::PolicyDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("wedged: push_record MUST refuse");
    assert_eq!(
        e1.to_string(),
        "I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
    );
    let e2 = store
        .save_to_file(&path)
        .expect_err("wedged: save_to_file MUST refuse");
    let e3 = store
        .merge_and_save(&path)
        .expect_err("wedged: merge_and_save MUST refuse");
    let e4 = store
        .append_new_records(&path)
        .expect_err("wedged: append_new_records MUST refuse");
    // All three say the same.
    for e in [&e2, &e3, &e4] {
        assert_eq!(
            e.to_string(),
            "audit chain not written: I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        );
    }
    assert!(
        !path.exists(),
        "wedged: NO write effect: no entry point created the file"
    );
}

/// A kill switch record whose number cannot be read stops the rotation at the cap: an error that
/// says so, the memory unchanged, no archive and no temp file. The anchor against a replay is never
/// guessed.
#[test]
fn rotate_for_cap_fails_closed_on_malformed_ks_detail() {
    let dir = crate::test_support::tempdir().expect("ks-malformed: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(
        &[("KILL_SWITCH_TRIGGERED", "garbage")],
        1,
        Some(ROT_TEST_KEY),
    );
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    let records_before = store.records().len();
    let err = store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("ks-malformed: the rotation MUST refuse fail-closed");
    assert_eq!(
        err.to_string(),
        "I/O error: in-process audit rotation failed: audit file corrupted (chain verification \
         failed): I/O error: kill-switch audit record missing ks_seq in detail: \"garbage\""
    );
    assert_eq!(
        store.records().len(),
        records_before,
        "ks-malformed: RAM unchanged (the trigger is not committed)"
    );
    assert!(
        !store.rotation_wedged,
        "ks-malformed: Err BEFORE phase 1 ⟹ not wedged"
    );
    assert!(
        !archive_dir.exists()
            || std::fs::read_dir(&archive_dir)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true),
        "ks-malformed: no artifact of an archive"
    );
    assert!(
        !rotate_tmp_path(&audit_path).exists(),
        "ks-malformed: no rotate-tmp artifact"
    );
}

// ── Regime, class and rotation context together ────────────────────────

/// Under the regime `stop` the chain does NOT rotate, although it has a rotation context: the start
/// gives one to every daemon (`cli_boot.rs::boot_i4_audit`) and sets the regime after it
/// (`cli_boot.rs::boot_i5_policy`).
#[test]
fn push_record_at_cap_under_stop_with_ctx_rejects_no_rotation() {
    let dir = crate::test_support::tempdir().expect("stop+ctx: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    // Fixture trap: ONE record: a rotation would leave two, the pivot and the record behind it.
    // With two here their number would show nothing.
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    store.set_cap_regime(AuditCapRegime::Stop);
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    arm_at_cap(&mut store);
    let records_before = store.records().len();
    let total_before = store.total_bytes;
    // The traces of a rotation are checked first and the result last: a rotation would succeed, and
    // the cell is to name the rotation and not only the missing error.
    let result = store.append_with_ts(
        &test_event(EventKind::ProxyRequestDeny, ""),
        CAP_FIXED_TS.to_string(),
    );
    assert!(
        !audit_path.exists(),
        "stop+ctx: NO live file (rotate_for_cap→save_to_file is never called)"
    );
    assert!(
        !archive_dir.exists(),
        "stop+ctx: NO archive is created (Stop never rotates)"
    );
    assert_eq!(
        store.records().len(),
        records_before,
        "stop+ctx: the records in RAM are unchanged (a rotation would have [Pivot,Trigger]=2)"
    );
    assert_eq!(
        store.total_bytes, total_before,
        "stop+ctx: total_bytes unchanged (a rotation would have rebased it to live_bytes)"
    );
    assert!(
        matches!(result, Err(AuditError::RuntimeCapReached)),
        "stop+ctx: a daemon with Stop at the cap MUST give Err(RuntimeCapReached), got: {result:?}"
    );
}

/// Above MAX an exempt kind is refused and never rotates, also with a rotation context.
#[test]
fn exempt_over_max_with_ctx_still_rejects_no_rotation() {
    let dir = crate::test_support::tempdir().expect("exempt>MAX+ctx: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    // Fixture trap: ONE record, as in the cell above.
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    // As in the daemon: the regime `rotate`, which is the default, and a rotation context.
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    store.warned_80 = true;
    store.warned_90 = true;
    store.total_bytes = MAX_AUDIT_FILE_BYTES + 1; // the terminal reserve is used up
    let records_before = store.records().len();
    let total_before = store.total_bytes;
    // First the traces of a rotation, as above.
    let result = store.append_with_ts(
        &test_event(EventKind::GatewayStarted, ""),
        CAP_FIXED_TS.to_string(),
    );
    assert!(
        !audit_path.exists(),
        "exempt>MAX+ctx: NO live file (never rotated)"
    );
    assert!(
        !archive_dir.exists(),
        "exempt>MAX+ctx: NO archive (an exempt event is never rotated)"
    );
    assert_eq!(
        store.records().len(),
        records_before,
        "exempt>MAX+ctx: the number of records in RAM is unchanged (a rotation would have 2)"
    );
    assert_eq!(
        store.total_bytes, total_before,
        "exempt>MAX+ctx: total_bytes unchanged"
    );
    assert!(
        matches!(result, Err(AuditError::RuntimeCapReached)),
        "exempt>MAX+ctx: exempt above MAX MUST give Err(RuntimeCapReached), got: {result:?}"
    );
}

/// Inside the reserve an exempt kind is written and does not rotate, also with a rotation context,
/// as in the daemon.
#[test]
fn exempt_with_ctx_in_reserve_writes_no_rotation() {
    let dir = crate::test_support::tempdir().expect("exempt+ctx+reserve: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    set_test_rotation_ctx(&mut store, &audit_path, &archive_dir);
    store.warned_80 = true;
    store.warned_90 = true;
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES + 1; // inside the reserve
    let records_before = store.records().len();
    store
        .append_with_ts(
            &test_event(EventKind::GatewayStopped, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("exempt+ctx+reserve: exempt writes into the reserve");
    assert_eq!(
        store.records().len(),
        records_before + 1,
        "exempt+ctx+reserve: committed (it fits, no rotation)"
    );
    assert!(
        !archive_dir.exists(),
        "exempt+ctx+reserve: NO rotation although there is a ctx"
    );
    assert!(
        !audit_path.exists(),
        "exempt+ctx+reserve: no live file (not rotated)"
    );
}
