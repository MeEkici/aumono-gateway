//! The core of the rotation: archive and pivot continue the chain, a head without a pivot is
//! refused, a crash between the phases is recovered, every phase names what it failed at, and the
//! daemon goes on writing only after a failure before the archive rename. Also how the buffer of a
//! request is booked at the cap and at the limit for loading.
//! Included via `#[path]` in `audit_tests.rs` (`mod rotation_core`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── The rotation (I-39, `PLAN_SPEC` §0.P.2) ────────────────────────
//
// The head truncation brake (§0.M.4) accepts record 0 if its `prev_hash` is genesis (C1) or it is a
// pivot (C2):
//   C1 and C2: `rotate_empty_uses_genesis`
//   only C1:   every chain without a rotation, such as in `chain_valid_after_appends`
//   only C2:   `rotate_preserves_chain`
//   neither:   `head_truncation_without_pivot_rejected`

/// 39.1: archive and pivot are one chain: the `prev_hash` of the pivot is the last `record_hash` of
/// the archive, and its number is the last one + 1, NOT 0. The archive has every record and
/// verifies with the key.
#[test]
fn rotate_preserves_chain() {
    let dir = crate::test_support::tempdir().expect("39.1: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.1: fixture save must succeed");
    let last = store
        .records()
        .last()
        .expect("39.1: fixture non-empty")
        .clone();
    let first_seq = store.records()[0].seq;

    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("39.1: rotation must succeed on a valid signed chain");

    let archived = AuditStore::load_from_file(&report.archive_path, Some(&ROT_TEST_KEY))
        .expect("39.1: archive must load + verify with key");
    assert_eq!(
        archived.len(),
        5,
        "39.1: archive must hold ALL pre-rotation records"
    );
    assert_eq!(
        archived
            .records()
            .last()
            .expect("archive non-empty")
            .record_hash,
        last.record_hash,
        "39.1: archive last record_hash unchanged by rotation"
    );
    assert_eq!(report.records_archived, 5, "39.1: report.records_archived");
    assert_eq!(
        report.last_record_hash, last.record_hash,
        "39.1: report anchor == archive last record_hash"
    );
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.1: live chain loads after rotation");
    assert_eq!(
        live.records()[0].event_kind,
        "AUDIT_ROTATION_PIVOT",
        "39.1: record 0 of the live chain is the pivot"
    );
    assert_eq!(
        live.records()[0].policy_hash,
        "none",
        "39.1: the pivot record carries the placeholder (MATRIX_RULES pivot schema)"
    );
    // The name ends with the first number of the archive (R.10).
    let archive_name = report
        .archive_path
        .file_name()
        .expect("39.1: archive file name")
        .to_str()
        .expect("39.1: archive name UTF-8");
    assert!(
        archive_name.ends_with(&format!("-{first_seq}.json")),
        "39.1: archive name carries first_seq suffix (R.10), got {archive_name}"
    );

    // The brake accepts the pivot, although its `prev_hash` is not genesis.
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.1: the rotated live file must load and verify (brake at the head C2-accept)");
    assert_eq!(live.len(), 1, "39.1: live holds exactly the pivot");
    let pivot = &live.records()[0];
    assert_eq!(
        pivot.seq,
        last.seq + 1,
        "39.1: pivot seq == archive_last + 1 (MONOTONIC, no reset of seq)"
    );
    assert_eq!(
        pivot.prev_hash, last.record_hash,
        "39.1: pivot prev_hash == last record_hash of the archive (no reset to genesis)"
    );
}

/// The archive of a rotation is read-only, and the new live file is writable for its owner, as the
/// archived one was before.
#[test]
fn a_rotation_leaves_its_archive_read_only_and_the_live_writable() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &std::path::Path| {
        let meta = std::fs::metadata(path).expect("the file is there");
        meta.permissions().mode() & 0o7777
    };
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("fixture: the live");
    assert_eq!(mode(&audit_path), 0o600, "FIXTURE TRAP: writable before");

    let archive_dir = dir.path().join("audit-archive");
    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("rotates");

    assert_eq!(mode(&report.archive_path), 0o400, "the archive");
    assert_eq!(mode(&audit_path), 0o600, "the new live");
}

/// 39.3: the words in the pivot of a rotation by the operator; those of a rotation at the cap are
/// in `rotation_pivot_names_its_trigger`. They are written out here and NOT taken from the program,
/// so a changed word fails here.
#[test]
fn rotate_pivot_record_has_correct_event_kind() {
    let dir = crate::test_support::tempdir().expect("39.3: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("39.3: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.3: rotation must succeed");
    let live =
        AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("39.3: live load");
    let pivot = &live.records()[0];
    assert_eq!(
        pivot.event_kind, "AUDIT_ROTATION_PIVOT",
        "39.3: pivot event_kind (Literal-Pin)"
    );
    assert_eq!(
        pivot.reason_code, "AUDIT_ROTATION_MANUAL",
        "39.3: the reason_code of the pivot of a rotation by the operator (literal pin)"
    );
    assert_eq!(pivot.subject_id, "uid:test", "39.3: pivot subject_id");
    assert_eq!(pivot.action, "audit-rotation", "39.3: pivot action");
}

/// 39.4: the anchors in the `detail` of the pivot (§0.M.4), compared as a WHOLE: this exact form is
/// what the readers of the pivot parse.
#[test]
fn rotate_pivot_carries_anchor_snapshot() {
    let dir = crate::test_support::tempdir().expect("39.4: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[
            ("GATEWAY_STARTED", ""),
            ("KILL_SWITCH_TRIGGERED", "ks_seq=7"),
            ("SECRET_STORE_WRITE", "ss_counter:5"),
        ],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("39.4: fixture save");
    let last_hash = store
        .records()
        .last()
        .expect("39.4: fixture non-empty")
        .record_hash
        .clone();

    let report = rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.4: rotation must succeed");

    let archive_name = report
        .archive_path
        .file_name()
        .expect("39.4: archive has file name")
        .to_str()
        .expect("39.4: archive name is UTF-8")
        .to_string();
    let live =
        AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("39.4: live load");
    let pivot = &live.records()[0];
    // GATEWAY_STARTED is record 0, and no stop follows: the run is open. No record here carries a
    // policy anchor (`POLICY_ANCHOR_EVENT_KINDS`), so `policy_hash` is none.
    let expected_detail = format!(
        "archive={archive_name};records=5;prev={last_hash};ks_seq=7;ss_counter=5;run_active=true;started_seq=0;policy_hash=none;ks_active=true;ks_reset=none"
    );
    assert_eq!(
        pivot.detail, expected_detail,
        "39.4: the detail of the pivot carries the EXACT snapshot of the anchors (pin of the \
         producer format)"
    );
}

/// 39.8: an attacker removes the first two records and leaves the rest byte for byte. The new head
/// keeps its `prev_hash`, which is not genesis, and is no pivot. What is left is consistent in
/// itself, so ONLY the brake finds it.
#[test]
fn head_truncation_without_pivot_rejected() {
    let dir = crate::test_support::tempdir().expect("39.8: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 5, None);
    let cut = serialize_records_jsonl(&store.records()[2..])
        .expect("39.8: prod serialization of the cut tail");
    std::fs::write(&audit_path, cut).expect("39.8: write manipulated file");

    let err = AuditStore::load_from_file(&audit_path, None)
        .expect_err("39.8: head-cut chain MUST be rejected");
    assert_eq!(
        err,
        AuditError::PrevHashMismatch {
            seq: store.records()[2].seq
        },
        "39.8: rejected as a prev violation at the pseudo head (seq names the place)"
    );
}

/// 39.9: an empty file gives a pivot with number 0 behind genesis, and the archive is empty.
#[test]
fn rotate_empty_uses_genesis() {
    let dir = crate::test_support::tempdir().expect("39.9: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, b"").expect("39.9: touch empty audit file");

    let report = rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.9: rotation of empty file must succeed");
    assert_eq!(report.records_archived, 0, "39.9: nothing archived");
    assert_eq!(report.pivot_seq, 0, "39.9: genesis pivot seq via report");
    let archive_len = std::fs::metadata(&report.archive_path)
        .expect("39.9: archive must exist")
        .len();
    assert_eq!(
        archive_len, 0,
        "39.9: archive is the empty original (0 bytes)"
    );

    let live =
        AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("39.9: live load");
    assert_eq!(live.len(), 1, "39.9: live holds exactly the pivot");
    let pivot = &live.records()[0];
    assert_eq!(pivot.seq, 0, "39.9: genesis pivot seq == 0");
    assert_eq!(
        pivot.prev_hash,
        genesis_prev_hash(),
        "39.9: genesis pivot prev == genesis_prev_hash()"
    );
}

/// 39.10: the pivot is appended on the way of `push_record`, which gives a record its HMAC and
/// `hmac_present`.
#[test]
fn rotate_pivot_via_push_record() {
    let dir = crate::test_support::tempdir().expect("39.10: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.10: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.10: rotation must succeed");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.10: live load + verify (the hash chain is consistent with the key)");
    let pivot = &live.records()[0];
    assert!(
        pivot.hmac_present,
        "39.10: hmac_present=true (the key was set when the pivot was built)"
    );
    assert!(
        !pivot.record_hmac.is_empty(),
        "39.10: the pivot carries an HMAC (done by push_record, no bare push)"
    );
}

/// 39.11: the HMAC of the pivot, computed here again with the key.
#[test]
fn rotate_chain_hmac_continuity_with_key() {
    let dir = crate::test_support::tempdir().expect("39.11: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.11: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.11: rotation must succeed");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.11: live load + HMAC verify");
    let pivot = &live.records()[0];
    assert_eq!(
        pivot.record_hmac,
        compute_record_hmac(&pivot.record_hash, &ROT_TEST_KEY),
        "39.11: pivot HMAC == HMAC-SHA256(record_hash, key): the chain HMAC goes on over the \
         border of the file"
    );
}

/// 39.13: the recovery completes a rotation that crashed between phase 2 and 3 (the live file is
/// missing, the temp file is there). The state is a real one: a whole rotation, and then the rename
/// of phase 3 undone.
#[test]
fn rotate_crash_before_phase3_recovered() {
    let dir = crate::test_support::tempdir().expect("39.13: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.13: fixture save");
    let last_seq = store.records().last().expect("non-empty").seq;
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.13: rotation must succeed");
    // The crash: the live file becomes the temp file again.
    let tmp = rotate_tmp_path(&audit_path);
    crate::persist::rename(&audit_path, &tmp).expect("39.13: simulate pre-phase-3 state");
    assert!(!audit_path.exists(), "39.13: precondition — live missing");

    // Loading does not recover: it fails and does NOT give an empty chain.
    let load_err = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect_err("39.13: reader must fail-closed on pending rotation state");
    // The operator sees this text in `gateway status`.
    assert_eq!(
        load_err.to_string(),
        "I/O error: pending audit rotation detected (audit file missing, rotate-tmp present) - \
         start the daemon or run 'gateway audit rotate' to complete recovery"
    );

    let lock = AuditLock::try_acquire(&audit_path).expect("39.13: take the audit lock");
    let action =
        recover_pending_rotation(&lock, &ROT_TEST_KEY).expect("39.13: recovery must succeed");
    drop(lock);
    assert_eq!(
        action,
        RotationRecovery::CompletedPendingRotation,
        "39.13: recovery completes the rotation"
    );
    assert!(!tmp.exists(), "39.13: tmp consumed by recovery");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("39.13: recovered live must load + verify");
    assert_eq!(live.len(), 1, "39.13: recovered live == pivot only");
    assert_eq!(
        live.records()[0].seq,
        last_seq + 1,
        "39.13: the recovered pivot keeps a monotonic seq (NO reset to genesis)"
    );
}

/// 39.14: a crash before phase 2 leaves the live file and the temp file: the temp file is discarded
/// without a check, since nothing of it is taken over, and the live file stays byte for byte.
#[test]
fn rotate_crash_before_phase2_discards_tmp() {
    let dir = crate::test_support::tempdir().expect("39.14: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("39.14: fixture save");
    let tmp = rotate_tmp_path(&audit_path);
    std::fs::write(&tmp, b"stale-partial-rotation").expect("39.14: plant stale tmp");
    let before = std::fs::read(&audit_path).expect("39.14: read live before");

    let lock = AuditLock::try_acquire(&audit_path).expect("39.14: take the audit lock");
    let action =
        recover_pending_rotation(&lock, &ROT_TEST_KEY).expect("39.14: discard must succeed");
    drop(lock);
    assert_eq!(
        action,
        RotationRecovery::DiscardedStaleTmp,
        "39.14: stale tmp discarded"
    );
    assert!(!tmp.exists(), "39.14: tmp removed");
    let after = std::fs::read(&audit_path).expect("39.14: read live after");
    assert_eq!(
        before, after,
        "39.14: the live file is unchanged byte for byte"
    );
}

/// Nothing can follow a record with the number u64::MAX: an error.
/// Fixture trap: the next record has the number 0, which an addition that wraps around would expect
/// and accept.
#[test]
fn verify_seq_overflow_fails_closed() {
    let mut store = build_rotation_store(&[], 0, Some(ROT_TEST_KEY));
    store.initial_seq = u64::MAX; // the number of the first record
    store
        .append(&test_event(EventKind::PolicyDeny, "ph"))
        .expect("test: unexpected audit error");
    let r0 = store.records()[0].clone();

    // The next record, with a right hash and HMAC: only its number is wrong.
    let ev = test_event(EventKind::PolicyDeny, "ph");
    let ts = now_rfc3339();
    let record_hash = compute_record_hash(0, &ts, &EventText::from(&ev), 42, &r0.record_hash, true);
    let record_hmac = compute_record_hmac(&record_hash, &ROT_TEST_KEY);
    let r1 = AuditRecord {
        seq: 0,
        ts,
        event_kind: "POLICY_DENY".to_string(),
        policy_hash: "ph".to_string(),
        subject_id: String::new(),
        process_pid: 42,
        action: String::new(),
        decision: String::new(),
        reason_code: String::new(),
        detail: String::new(),
        resource_ref: String::new(),
        provider: String::new(),
        provider_model_id: String::new(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: r0.record_hash.clone(),
        record_hash,
        record_hmac,
        hmac_present: true,
        tls_info: None,
    };
    let dir = crate::test_support::tempdir().expect("overflow: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(
        &audit_path,
        serialize_records_jsonl(&[r0, r1]).expect("overflow: serialize"),
    )
    .expect("overflow: write");

    let err = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect_err("overflow: seq==MAX predecessor MUST fail-closed, not wrap");
    assert_eq!(
        err,
        AuditError::SequenceMismatch {
            expected: u64::MAX,
            got: 0
        },
        "overflow: the checked_add arm (expected=MAX marker); a wrap would have accepted 0"
    );
}

/// The rotation of a chain whose last number is u64::MAX fails before phase 1, so there is no temp
/// file.
#[test]
fn rotate_seq_space_exhausted_fails_closed() {
    let dir = crate::test_support::tempdir().expect("exhaust: tempdir");
    let audit_path = dir.path().join("audit.json");
    let anchors = RotationAnchorSnapshot {
        ks_seq: 0,
        ks_active: crate::audit::KsActiveAnchor::Absent,
        ks_reset: None,
        ss_counter: None,
        run_active: false,
        started_seq: None,
        policy_hash: None,
    };
    let err = build_and_persist_rotation(
        &audit_path,
        &dir.path().join("audit-archive"),
        ArchivedSegment {
            last: Some((u64::MAX, "deadbeef")),
            first_seq: Some(0),
            records: 1,
        },
        &anchors,
        &AuditKey::new(&ROT_TEST_KEY),
        RotationTrigger::Cap,
        &Sink::Direct,
    )
    .expect_err("exhaust: seq space exhausted MUST err");
    let RotationFailure::LiveIntact(err) = err else {
        panic!("exhaust: the live file is not renamed yet");
    };
    assert_eq!(
        err.to_string(),
        "I/O error: archive last seq is u64::MAX - sequence space exhausted"
    );
    assert!(
        !rotate_tmp_path(&audit_path).exists(),
        "exhaust: no tmp artifact (the error comes before phase 1)"
    );
}

/// If in phase 1 only the sync of the folder fails, after the rename, the error says that the temp
/// file is written; the live file stays unchanged.
/// Fixture trap: only the folder of the live file runs under `test_support::with_unsyncable_dir`;
/// the archive lies outside it.
#[test]
fn rotation_names_a_rotate_tmp_written_before_the_directory_sync_failed() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let audit_path = sub.join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("fixture: the live");
    let live = std::fs::read(&audit_path).expect("fixture: the live reads");

    let result = crate::test_support::with_unsyncable_dir(&sub, || {
        rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
    });

    let err = result.expect_err("the directory sync fails");
    let expected = format!(
        "rotation phase 1 (tmp written, directory sync failed) - audit file intact: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(
        matches!(&err, RotateError::IoError(m) if m.as_str() == expected),
        "{err}"
    );
    assert_eq!(std::fs::read(&audit_path).expect("the live reads"), live);
    let pivot =
        std::fs::read_to_string(rotate_tmp_path(&audit_path)).expect("the rotate-tmp reads");
    let lines: Vec<&str> = pivot.lines().collect();
    assert_eq!(lines.len(), 1, "the rotate-tmp holds one record: {pivot}");
    let record: serde_json::Value = serde_json::from_str(lines[0]).expect("the record is JSON");
    assert_eq!(
        record["event_kind"], "AUDIT_ROTATION_PIVOT",
        "the rotate-tmp is the pivot"
    );
}

/// If the temp file cannot be written in phase 1, the error says so; the live file and the entry at
/// the name of the temp file stay.
/// Fixture trap: a folder has the name of the temp file, so the rename onto it fails with `EISDIR`.
#[test]
fn rotation_names_a_rotate_tmp_it_could_not_write() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("fixture: the live");
    let live = std::fs::read(&audit_path).expect("fixture: the live reads");
    std::fs::create_dir(rotate_tmp_path(&audit_path))
        .expect("fixture: a directory at the rotate-tmp name");

    let err = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect_err("phase 1 fails");

    let expected = format!(
        "rotation phase 1 (tmp write) failed - audit file intact: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert!(
        matches!(&err, RotateError::IoError(m) if m.as_str() == expected),
        "{err}"
    );
    assert_eq!(std::fs::read(&audit_path).expect("the live reads"), live);
    assert!(rotate_tmp_path(&audit_path).is_dir(), "the entry stays");
}

/// If the rename of the live file to the archive fails in phase 2 (not with `EXDEV`), the error
/// names phase 2; the live file stays, the temp file is removed, and there is no archive.
/// Fixture trap: the path of the archive folder has 4066 to 4095 characters: it can be created
/// below PATH_MAX (4096), but the archive in it, with its name of 29 characters, is too long
/// (`ENAMETOOLONG`). An entry at the name of the archive would already fail as `ArchiveExists`, and
/// a folder that cannot be written would fail the check for 0700.
#[test]
fn rotation_names_a_failed_archive_rename_and_keeps_the_live() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut archive_dir = dir.path().to_path_buf();
    while archive_dir.as_os_str().len() + 201 <= 4095 {
        archive_dir.push("a".repeat(200));
    }
    let len = archive_dir.as_os_str().len();
    if len < 4066 {
        archive_dir.push("b".repeat(4080 - len - 1));
    }
    assert!(
        (4066..4096).contains(&archive_dir.as_os_str().len()),
        "FIXTURE TRAP: the archive dir fits, the archive path does not"
    );
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("fixture: the live");
    let live = std::fs::read(&audit_path).expect("fixture: the live reads");

    let err = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect_err("phase 2 fails");

    let expected = format!(
        "rotation phase 2 (archive rename) failed - audit file intact: {}",
        std::io::Error::from_raw_os_error(libc::ENAMETOOLONG)
    );
    assert!(
        matches!(&err, RotateError::IoError(m) if m.as_str() == expected),
        "{err}"
    );
    assert_eq!(std::fs::read(&audit_path).expect("the live reads"), live);
    assert!(
        !rotate_tmp_path(&audit_path).exists(),
        "the rotate-tmp is removed"
    );
    assert_eq!(
        std::fs::read_dir(&archive_dir)
            .expect("the archive dir reads")
            .count(),
        0,
        "no archive"
    );
}

// ── A rotation inside the daemon that fails before or after the archive rename ──

/// What an append to a wedged store says.
const WEDGED: &str =
    "I/O error: audit store wedged after failed rotation - restart the daemon to run recovery";

/// A step that a cell runs at one certain directory sync of a rotation.
type AtSync = Box<dyn FnMut() -> std::io::Result<()>>;

/// The error of a sync that fails.
fn eio() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::EIO)
}

/// A chain of the daemon with three saved records; what it reports goes into the collector.
fn saved_chain(audit_path: &std::path::Path) -> (KeyedChain, crate::report::Collected) {
    let (sink, lines) = crate::report::collector();
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.output = sink;
    store.save_to_file(audit_path).expect("fixture: the live");
    (KeyedChain::from_store_for_test(store), lines)
}

/// Rotates as the operator does and runs `step` at the directory sync number `nth`.
/// The rotation syncs four times: 1 behind the temp file, 2 the folder of the archive and 3 that of
/// the live file behind the archive rename, 4 behind the rename of the temp file to the live file.
/// Fixture trap: every record is saved before, or the save would sync first and shift the numbers;
/// the exact text of the error shows which step failed.
fn rotate_with_step(
    chain: &mut KeyedChain,
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    nth: usize,
    mut step: AtSync,
) -> Result<RotationReport, String> {
    let mut syncs = 0;
    let hook = move |_: &std::path::Path| {
        syncs += 1;
        if syncs == nth {
            step()
        } else {
            Ok(())
        }
    };
    crate::persist::with_dir_sync_hook(hook, || chain.rotate_now(audit_path, archive_dir, "uid:9"))
        .map_err(|e| e.to_string())
}

/// Appends one record and saves it, as the daemon does for a request.
fn book_next(chain: &mut KeyedChain, audit_path: &std::path::Path) -> Result<(), String> {
    chain
        .append(&test_event(EventKind::PolicyDeny, "ph"))
        .map_err(|e| e.to_string())?;
    chain.merge_and_save(audit_path).map_err(|e| e.to_string())
}

/// What the next start finds: recovers, verifies the chain over the archives and the live file, and
/// loads the live file.
fn restarted(audit_path: &std::path::Path, archive_dir: &std::path::Path) -> AuditStore {
    let lock = AuditLock::try_acquire(audit_path).expect("the lock is free");
    recover_pending_rotation(&lock, &ROT_TEST_KEY).expect("the recovery succeeds");
    drop(lock);
    verify_chain_with_archives(audit_path, archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect("the chain over archives and live file verifies");
    AuditStore::load_from_file(audit_path, Some(&ROT_TEST_KEY)).expect("the live file loads")
}

/// The one line that names a wedged store and the error `cause` of its rotation.
fn wedged_line(cause: &str) -> Vec<(crate::report::Stream, String)> {
    vec![(
        crate::report::Stream::Stderr,
        format!(
            "CRITICAL: audit rotation failed mid-persist — store wedged fail-closed (no further \
             audit writes this run); restart the daemon to complete recovery: {cause}"
        ),
    )]
}

/// If a rotation fails after the live file became the archive, the store refuses every write and
/// says so once, whichever step failed; the disk stays as the rotation left it, and after a restart
/// the chain verifies with the pivot alone in the live file.
#[test]
fn a_rotation_that_fails_after_the_archive_rename_stops_every_write() {
    let pending = "pending recovery completes on next daemon start or 'gateway audit rotate'";
    let cases = [
        (
            2,
            false,
            format!(
                "I/O error: rotation phase 2 fsync (archive dir) failed: {} - {pending}",
                eio()
            ),
        ),
        (
            3,
            false,
            format!(
                "I/O error: rotation phase 2 fsync (audit dir) failed: {} - {pending}",
                eio()
            ),
        ),
        (
            3,
            true,
            format!(
                "I/O error: rotation phase 3 (tmp to live rename) failed: {} - {pending}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ),
        ),
        (
            4,
            false,
            format!(
                "I/O error: rotation phase 3 fsync failed (rotation complete on disk, durability \
                 uncertain): {}",
                eio()
            ),
        ),
    ];
    for (nth, folder_in_the_way, expected) in cases {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let audit_path = dir.path().join("audit.json");
        let archive_dir = dir.path().join("audit-archive");
        let (mut chain, lines) = saved_chain(&audit_path);
        let blocked = audit_path.clone();
        let step: AtSync = if folder_in_the_way {
            Box::new(move || std::fs::create_dir(&blocked))
        } else {
            Box::new(|| Err(eio()))
        };

        let err = rotate_with_step(&mut chain, &audit_path, &archive_dir, nth, step)
            .expect_err("the rotation fails");

        assert_eq!(err, expected);
        assert_eq!(*lines.lock().expect("the lines"), wedged_line(&expected));
        let left = std::fs::read(&audit_path).ok();
        assert_eq!(
            book_next(&mut chain, &audit_path),
            Err(WEDGED.to_string()),
            "no record is appended: {expected}"
        );
        assert_eq!(
            chain
                .merge_and_save(&audit_path)
                .expect_err("a wedged store does not save")
                .to_string(),
            format!("audit chain not written: {WEDGED}")
        );
        assert_eq!(
            std::fs::read(&audit_path).ok(),
            left,
            "the disk stays as the rotation left it: {expected}"
        );
        if folder_in_the_way {
            std::fs::remove_dir(&audit_path).expect("fixture: the way is free again");
        }
        let live = restarted(&audit_path, &archive_dir);
        assert_eq!(kinds_of(&live), ["AUDIT_ROTATION_PIVOT"], "{expected}");
        assert_eq!(live.records()[0].seq, 3, "{expected}");
    }
}

/// The store stops as well if the new live file has the size of the old one: after two rotations
/// without a record in between the live file is a pivot alone, and so is the next one.
#[test]
fn a_failed_rotation_stops_every_write_although_the_new_live_has_the_old_size() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let size = || std::fs::metadata(&audit_path).expect("the live file").len();
    let (mut chain, lines) = saved_chain(&audit_path);
    for _ in 0..2 {
        chain
            .rotate_now(&audit_path, &archive_dir, "uid:9")
            .expect("fixture: a rotation without a record in between");
    }
    let before = size();

    let err = rotate_with_step(
        &mut chain,
        &audit_path,
        &archive_dir,
        4,
        Box::new(|| Err(eio())),
    )
    .expect_err("the rotation fails");

    assert_eq!(
        size(),
        before,
        "FIXTURE TRAP: only a new live file of the same size tells the two apart"
    );
    let booked = book_next(&mut chain, &audit_path);
    let live = restarted(&audit_path, &archive_dir);
    assert_eq!(kinds_of(&live), ["AUDIT_ROTATION_PIVOT"]);
    assert_eq!(live.records()[0].seq, 5, "the third pivot is the live file");
    assert_eq!(booked, Err(WEDGED.to_string()));
    assert_eq!(*lines.lock().expect("the lines"), wedged_line(&err));
}

/// If a rotation fails before the live file became the archive, the store goes on writing, also if
/// someone else has changed the file meanwhile: the next save merges their record.
#[test]
fn a_rotation_that_fails_before_the_archive_rename_leaves_the_store_writable() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let phase_1 = format!(
        "I/O error: rotation phase 1 (tmp written, directory sync failed) - audit file intact: {}",
        eio()
    );
    let phase_2 = format!(
        "I/O error: rotation phase 2 (archive rename) failed - audit file intact: {}",
        std::io::Error::from_raw_os_error(libc::ENOENT)
    );
    let deny = "POLICY_DENY";
    let foreign = "NET_EGRESS_DENY";

    let home = |name: &str| {
        let home = dir.path().join(name);
        // Fixture trap: the parents of the archive dir must be private, whatever the umask is.
        crate::test_support::create_dir_all_private(&home)
            .expect("fixture: a folder for each case");
        (home.join("audit.json"), home.join("audit-archive"))
    };
    let (plain_live, plain_archive) = home("plain");
    let (shared_live, shared_archive) = home("shared");
    let (gone_live, gone_archive) = home("gone");
    let written_by_another = shared_live.clone();
    let removed = gone_archive.clone();
    let cases: [(_, _, AtSync, _, Vec<&str>); 3] = [
        (
            plain_live,
            plain_archive,
            Box::new(|| Err(eio())),
            &phase_1,
            vec![deny; 4],
        ),
        (
            shared_live,
            shared_archive,
            Box::new(move || {
                let mut other =
                    AuditStore::load_from_file(&written_by_another, Some(&ROT_TEST_KEY))
                        .expect("fixture: another writer loads");
                other
                    .append(&test_event(EventKind::NetEgressDeny, "ph"))
                    .expect("fixture: its record");
                other
                    .save_to_file(&written_by_another)
                    .expect("fixture: its save");
                Err(eio())
            }),
            &phase_1,
            vec![deny, deny, deny, foreign, deny],
        ),
        (
            gone_live,
            gone_archive,
            Box::new(move || std::fs::remove_dir(&removed)),
            &phase_2,
            vec![deny; 4],
        ),
    ];
    for (audit_path, archive_dir, step, expected, kinds) in cases {
        let (mut chain, lines) = saved_chain(&audit_path);

        let err = rotate_with_step(&mut chain, &audit_path, &archive_dir, 1, step)
            .expect_err("the rotation fails");

        assert_eq!(&err, expected);
        assert_eq!(
            book_next(&mut chain, &audit_path),
            Ok(()),
            "the store goes on writing: {audit_path:?}"
        );
        assert_eq!(*lines.lock().expect("the lines"), [], "{audit_path:?}");
        let live = restarted(&audit_path, &archive_dir);
        assert_eq!(kinds_of(&live), kinds, "{audit_path:?}");
    }
}

/// Rotates as the operator does and runs `step` right before the archive rename, with the path of
/// the archive to come.
fn rotate_with_archive_step(
    chain: &mut KeyedChain,
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    mut step: impl FnMut(&std::path::Path) + 'static,
) -> Result<RotationReport, String> {
    let live = audit_path.to_path_buf();
    let hook = move |from: &std::path::Path, to: &std::path::Path| {
        if from == live {
            step(to);
        }
    };
    crate::persist::with_rename_hook(hook, || chain.rotate_now(audit_path, archive_dir, "uid:9"))
        .map_err(|e| e.to_string())
}

/// If the archive rename reports an error although it happened, as a network file system can, the
/// rotation goes on; the archive holds every record, and the next one stands behind the pivot.
#[test]
fn an_archive_rename_that_happened_counts_although_it_reports_an_error() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let (mut chain, lines) = saved_chain(&audit_path);
    let live = audit_path.clone();
    let step = move |archive: &std::path::Path| {
        crate::persist::rename(&live, archive).expect("fixture: the rename whose answer gets lost");
    };

    let report = rotate_with_archive_step(&mut chain, &audit_path, &archive_dir, step)
        .expect("the rotation goes on");

    assert_eq!(report.records_archived, 3);
    assert_eq!(book_next(&mut chain, &audit_path), Ok(()));
    assert_eq!(*lines.lock().expect("the lines"), []);
    let archived = archives_in(&archive_dir);
    assert_eq!(archived.len(), 1, "one archive");
    assert_eq!(kinds_of(&archived[0]), ["POLICY_DENY"; 3]);
    let live = restarted(&audit_path, &archive_dir);
    assert_eq!(kinds_of(&live), ["AUDIT_ROTATION_PIVOT", "POLICY_DENY"]);
}

/// Neither another entry at the name of the archive nor a missing live file counts as a rename that
/// happened: the rotation fails, and no record gets lost.
#[test]
fn an_archive_rename_that_did_not_happen_loses_no_record() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let failed = |errno: i32| {
        format!(
            "I/O error: rotation phase 2 (archive rename) failed - audit file intact: {}",
            std::io::Error::from_raw_os_error(errno)
        )
    };

    // A folder at the name of the archive, and the live file in its place.
    let (mut chain, lines) = saved_chain(&audit_path);
    let saved = std::fs::read(&audit_path).expect("the live file reads");
    let step = |archive: &std::path::Path| {
        std::fs::create_dir(archive).expect("fixture: a folder in the way");
    };
    let err = rotate_with_archive_step(&mut chain, &audit_path, &archive_dir, step)
        .expect_err("the rotation fails");
    assert_eq!(err, failed(libc::EISDIR));
    assert_eq!(
        std::fs::read(&audit_path).expect("the live file reads"),
        saved,
        "the pivot does not take the place of the live file"
    );
    assert_eq!(*lines.lock().expect("the lines"), []);
    let blocked = std::fs::read_dir(&archive_dir)
        .expect("the archive dir reads")
        .next()
        .expect("the folder of the cell")
        .expect("its entry");
    std::fs::remove_dir(blocked.path()).expect("fixture: the way is free again");

    // The live file removed by someone else, and no archive.
    let live = audit_path.clone();
    let step = move |_: &std::path::Path| {
        std::fs::remove_file(&live).expect("fixture: the live file away");
    };
    let err = rotate_with_archive_step(&mut chain, &audit_path, &archive_dir, step)
        .expect_err("the rotation fails");
    assert_eq!(err, failed(libc::ENOENT));
    assert_eq!(book_next(&mut chain, &audit_path), Ok(()));
    assert_eq!(
        *lines.lock().expect("the lines"),
        [(
            crate::report::Stream::Stderr,
            "CRITICAL: audit file missing - restored from memory (saved: 3)".to_string()
        )]
    );
    let mut restored = vec!["POLICY_DENY"; 4];
    restored.push("AUDIT_FILE_RESTORED");
    assert_eq!(
        kinds_of(&restarted(&audit_path, &archive_dir)),
        restored,
        "the next save writes every record again"
    );
}

// ── The buffer of a request at the chain ─────────────────────────────────

/// `KeyedChain::append_buffer` appends the events of a buffer in their order, each with its time
/// from the buffer, and the chain verifies.
#[test]
fn append_buffer_keeps_order_fields_and_time_of_each_event() {
    let mut buffer = RequestBuffer::new();
    buffer.push_at_for_test(
        &test_event(EventKind::NetEgressDeny, "ph_a"),
        "2001-02-03T04:05:06Z",
    );
    buffer.push_at_for_test(
        &test_event(EventKind::NetEgressAllow, "ph_b"),
        "2001-02-03T04:05:07Z",
    );
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);

    chain
        .append_buffer(buffer)
        .expect("a fresh chain takes the buffer");

    let got: Vec<(&str, &str, &str)> = chain
        .records()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.policy_hash.as_str(), r.ts.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("NET_EGRESS_DENY", "ph_a", "2001-02-03T04:05:06Z"),
            ("NET_EGRESS_ALLOW", "ph_b", "2001-02-03T04:05:07Z"),
        ]
    );
    chain.verify_chain().expect("the chain verifies");
}

/// Two events of a request with a fixed time; neither is exempt from the cap.
fn two_request_events() -> RequestBuffer {
    let mut buffer = RequestBuffer::new();
    for kind in [EventKind::NetEgressDeny, EventKind::AiRequestResult] {
        buffer.push_at_for_test(&test_event(kind, "ph"), "2001-02-03T04:05:06Z");
    }
    buffer
}

/// A chain with one record whose warnings at 80 and 90 % are already out; otherwise a warning
/// record would join those of a buffer.
fn warned_chain() -> KeyedChain {
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayStarted, "ph"))
        .expect("fixture: a fresh chain takes a record");
    chain.store.warned_80 = true;
    chain.store.warned_90 = true;
    chain
}

/// How many bytes [`two_request_events`] take behind the record of [`warned_chain`].
fn two_request_events_bytes() -> u64 {
    let mut probe = warned_chain();
    let before = probe.total_bytes();
    probe
        .append_buffer(two_request_events())
        .expect("fixture: far below the cap");
    probe.total_bytes() - before
}

fn kinds_of(store: &AuditStore) -> Vec<&str> {
    store
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect()
}

/// The archives in `dir`, loaded with the key of the cells.
fn archives_in(dir: &std::path::Path) -> Vec<AuditStore> {
    std::fs::read_dir(dir)
        .expect("the archive folder reads")
        .map(|entry| {
            let path = entry.expect("the archive folder lists").path();
            AuditStore::load_from_file(&path, Some(&ROT_TEST_KEY)).expect("the archive loads")
        })
        .collect()
}

/// A buffer at a full chain: every event is in the chain afterwards, whatever its kind, and only
/// then does `append_buffer` report the cap. This holds without a rotation context, as in the CLI,
/// and under the regime `stop` with one too, where no archive appears.
#[test]
fn append_buffer_at_the_cap_books_every_event_and_names_the_cap() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let archive_dir = dir.path().join("audit-archive");
    for (regime, rotates) in [
        (AuditCapRegime::Rotate, false),
        (AuditCapRegime::Stop, false),
        (AuditCapRegime::Stop, true),
    ] {
        let case = format!("{regime:?}, with a rotation context: {rotates}");
        let mut chain = warned_chain();
        chain.set_cap_regime(regime);
        if rotates {
            chain.set_rotation_ctx(dir.path().join("audit.json"), archive_dir.clone());
        }
        chain.set_total_bytes_for_test(AUDIT_NORMAL_CAP_BYTES);

        let ended = chain.append_buffer(two_request_events());

        assert_eq!(
            kinds_of(&chain),
            ["GATEWAY_STARTED", "NET_EGRESS_DENY", "AI_REQUEST_RESULT"],
            "{case}: every event is booked"
        );
        assert!(
            matches!(ended, Err(AuditError::RuntimeCapReached)),
            "{case}: {ended:?}"
        );
        chain.verify_chain().expect("the chain verifies");
    }
    assert!(!archive_dir.exists(), "`stop` never rotates");
}

/// The cap counts for the whole buffer: a chain that ends exactly on it with the buffer has not
/// passed it, one that ends a byte above it has. The buffer is booked whole both times.
#[test]
fn append_buffer_may_end_on_the_cap_but_not_one_byte_over_it() {
    let bytes = two_request_events_bytes();
    for (over, capped) in [(0, false), (1, true)] {
        let mut chain = warned_chain();
        chain.set_total_bytes_for_test(AUDIT_NORMAL_CAP_BYTES - bytes + over);

        let ended = chain.append_buffer(two_request_events());

        assert_eq!(chain.len(), 3, "{over} over the cap: every event is booked");
        assert_eq!(
            matches!(ended, Err(AuditError::RuntimeCapReached)),
            capped,
            "{over} over the cap: {ended:?}"
        );
    }
}

/// Without a rotation a buffer never lifts the chain above the limit for loading a file: an event
/// that ends exactly on it is in the chain, one that would end a byte above it is not.
#[test]
fn append_buffer_never_passes_the_load_limit_without_a_rotation() {
    let bytes = two_request_events_bytes();
    for (over, booked) in [(0, 3), (1, 2)] {
        let mut chain = warned_chain();
        chain.set_total_bytes_for_test(MAX_AUDIT_FILE_BYTES - bytes + over);

        let ended = chain.append_buffer(two_request_events());

        assert_eq!(chain.len(), booked, "{over} over the load limit");
        assert!(
            matches!(ended, Err(AuditError::RuntimeCapReached)),
            "{over} over the load limit: {ended:?}"
        );
        assert!(
            chain.total_bytes() <= MAX_AUDIT_FILE_BYTES,
            "{over} over the load limit: the file stays loadable"
        );
    }
}

/// If a buffer lifts the chain above its cap under the regime `rotate`, there is exactly one
/// archive, with every event of the buffer; the new chain has only the pivot, and both verify
/// together.
#[test]
fn append_buffer_over_the_cap_rotates_once_with_every_event_in_the_archive() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut chain = warned_chain();
    chain.set_rotation_ctx(audit_path.clone(), archive_dir.clone());
    chain.set_total_bytes_for_test(AUDIT_NORMAL_CAP_BYTES);

    chain
        .append_buffer(two_request_events())
        .expect("the chain rotates and goes on");

    assert_eq!(kinds_of(&chain), ["AUDIT_ROTATION_PIVOT"]);
    let archives = archives_in(&archive_dir);
    assert_eq!(archives.len(), 1, "exactly one archive");
    assert_eq!(
        kinds_of(&archives[0]),
        ["GATEWAY_STARTED", "NET_EGRESS_DENY", "AI_REQUEST_RESULT"]
    );
    verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect("archive and chain verify together");
}

/// If an event under the regime `rotate` does not even fit below the limit for loading, the chain
/// rotates before it: the events before it are in the archive, the event itself stands behind the
/// pivot, and none is missing.
#[test]
fn append_buffer_over_the_load_limit_rotates_between_its_events() {
    let bytes = two_request_events_bytes();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut chain = warned_chain();
    chain.set_rotation_ctx(audit_path.clone(), archive_dir.clone());
    chain.set_total_bytes_for_test(MAX_AUDIT_FILE_BYTES - bytes + 1);

    chain
        .append_buffer(two_request_events())
        .expect("the chain rotates and goes on");

    assert_eq!(
        kinds_of(&chain),
        ["AUDIT_ROTATION_PIVOT", "AI_REQUEST_RESULT"]
    );
    let archives = archives_in(&archive_dir);
    assert_eq!(archives.len(), 1, "exactly one archive");
    assert_eq!(
        kinds_of(&archives[0]),
        ["GATEWAY_STARTED", "NET_EGRESS_DENY"]
    );
    chain
        .save_to_file(&audit_path)
        .expect("the chain saves behind its pivot");
    verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect("archive and chain verify together");
}

/// With the largest value in every part, the pivot of a rotation by the command still has all of them
/// whole, and the command at its end: nothing is cut at the limit of a field (I-44), after which no
/// start could read the anchors any more. It fills the field to the last byte.
#[test]
fn the_largest_pivot_of_a_command_is_whole() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, "a live file\n").expect("fixture: the live file");
    let hash = "f".repeat(64);
    let anchors = RotationAnchorSnapshot {
        ks_seq: u64::MAX,
        ks_active: crate::audit::KsActiveAnchor::Known(false),
        ks_reset: Some(crate::audit::OpenReset::Unknown),
        ss_counter: Some(u64::MAX),
        run_active: false,
        started_seq: Some(u64::MAX),
        policy_hash: Some(hash.clone()),
    };
    let known = "uid=4294967295;pid=4294967295;program=gateway;parents=";
    let room = crate::caller::MAX_PIVOT_FIELDS - known.len();
    let who = format!("{known}{}", "p".repeat(room));
    let (_, store) = build_and_persist_rotation(
        &audit_path,
        &dir.path().join("audit-archive"),
        ArchivedSegment {
            last: Some((u64::MAX - 1, &hash)),
            first_seq: Some(u64::MAX),
            records: usize::MAX,
        },
        &anchors,
        &AuditKey::new(&ROT_TEST_KEY),
        RotationTrigger::Command {
            subject_id: "uid:4294967295",
            who: &who,
        },
        &Sink::Direct,
    )
    .unwrap_or_else(|_| panic!("the rotation fails"));
    let detail = &store.records()[0].detail;
    assert!(detail.ends_with(&format!(";{who}")), "{detail}");
    assert_eq!(detail.len(), 512, "exactly the limit of a field: {detail}");
    let read = rotation::parse_pivot_anchors(detail).expect("the pivot is readable");
    assert_eq!(
        (read.ss_counter, read.started_seq, read.policy_hash),
        (Some(u64::MAX), Some(u64::MAX), Some(hash))
    );
}
