//! The verification of the whole chain across the archives back to genesis: the form of the archive
//! names, the verdict on a seam with overflow and new era, the text for a gap, the chain across two
//! archives and the live file, valid special cases, and states in which the verification fails.
//! Included via `#[path]` in `audit_tests.rs` (`mod cross_archive`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── The chain across the archives (I-39, 39.2, `PLAN_SPEC` §0.M.4) ─

/// Extends the live chain: loads it with the key, appends `n` records and saves it.
fn extend_live_records(path: &std::path::Path, key: &[u8; 32], n: usize) {
    let mut store =
        AuditStore::load_from_file(path, Some(key)).expect("extend_live: load must succeed");
    for _ in 0..n {
        store
            .append(&test_event(EventKind::PolicyDeny, "ph"))
            .expect("test: unexpected audit error");
    }
    store
        .save_to_file(path)
        .expect("extend_live: save must succeed");
}

/// The archives in `dir` with the number `first_seq` in the name, the oldest first.
fn archives_from(dir: &std::path::Path, first_seq: u64) -> Vec<std::path::PathBuf> {
    let suffix = format!("-{first_seq}.json");
    crate::test_support::entry_names(dir)
        .iter()
        .filter(|name| name.to_string_lossy().ends_with(&suffix))
        .map(|name| dir.join(name))
        .collect()
}

/// Waits until the second changes: two archives with the SAME number in the name need different
/// timestamps, or the names collide (`ArchiveExists`). Only the difference counts, so a clock set
/// back does no harm.
fn wait_fresh_second() {
    let t0 = now_rfc3339();
    while now_rfc3339() == t0 {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// U1: only names of exactly the form `audit-{timestamp}-{u64}.json` that the rotation writes count
/// as archives (foreign files claim no place in the chain); the number has no sign and no leading
/// zero. The cell collects all deviations before it judges.
#[test]
fn archive_name_parse_accepts_producer_pattern_only() {
    // Names of the form, written out here instead of built by the program.
    assert_eq!(
        parse_archive_first_seq("audit-20260723T120000Z-42.json"),
        Some(42),
        "U1: the pattern of the producer must parse"
    );
    assert_eq!(
        parse_archive_first_seq("audit-9-0.json"),
        Some(0),
        "U1: a minimal alnum ts (1 character) fits the pattern"
    );
    // Every deviation is `None`.
    let mut parsed: Vec<String> = Vec::new();
    for (name, why) in [
        (
            "audit.corrupted.json",
            "archive of a reset (the with_extension class)",
        ),
        ("notes.txt", "a foreign file"),
        ("audit--5.json", "an empty ts part"),
        ("audit-12345.json", "no '-' in the stem (no seq suffix, R3)"),
        ("audit-2026_x-5.json", "ts with a non-alnum (_)"),
        ("audit-20260723T120000Z-.json", "an empty seq part"),
        (
            "audit-20260723T120000Z-99999999999999999999.json",
            "seq > u64::MAX",
        ),
        ("audit-20260723T120000Z-5.json.bak", "a wrong suffix"),
        (
            "audit-20260723T120000Z-5.JSON",
            "the suffix is case-sensitive",
        ),
        ("audit-20260723T120000Z-007.json", "a leading zero"),
        ("audit-20260723T120000Z-+5.json", "a sign"),
    ] {
        if let Some(seq) = parse_archive_first_seq(name) {
            parsed.push(format!("{name} ({why}) parses as {seq}"));
        }
    }
    assert!(parsed.is_empty(), "U1: must NOT parse: {parsed:?}");
}

/// U2: the three verdicts on a seam, the overflow, and the new era BEFORE the overflow: an era
/// after a reset is valid even behind a chain that ends at u64::MAX.
#[test]
fn check_seam_verdicts_including_overflow_and_new_era() {
    let g = "GEN";
    assert_eq!(
        check_seam(5, "h", 6, "h", g),
        ChainSeam::Continues,
        "U2: seq+1 AND prev==hash ⟹ Continues"
    );
    assert_eq!(
        check_seam(5, "h", 7, "h", g),
        ChainSeam::Gap { expected: Some(6) },
        "U2: a jump in seq ⟹ Gap, expected 6"
    );
    assert_eq!(
        check_seam(5, "h", 6, "x", g),
        ChainSeam::Gap { expected: Some(6) },
        "U2: a prev mismatch ⟹ Gap although the seq is right"
    );
    assert_eq!(
        check_seam(5, "h", 0, g, g),
        ChainSeam::NewEra,
        "U2: Genesis-prev ⟹ NewEra (#9-(B))"
    );
    assert_eq!(
        check_seam(u64::MAX, "h", 0, "y", g),
        ChainSeam::Gap { expected: None },
        "U2: the one before has seq=MAX ⟹ Gap{{None}} (the range of seq is exhausted, no wrap)"
    );
    assert_eq!(
        check_seam(u64::MAX, "h", 7, g, g),
        ChainSeam::NewEra,
        "U2: genesis is recognized BEFORE the overflow arm (a reset after a chain up to MAX is \
         legitimate)"
    );
}

/// U3: the text for a gap names the file and tells two cases apart: a broken seam with the number
/// expected, the one found and the one before, or numbers used up at u64::MAX.
#[test]
fn gap_detail_discriminates_exhausted_from_mismatch() {
    let p = std::path::Path::new("/tmp/audit-x-7.json");
    let mismatch = gap_detail(p, 7, 5, Some(6));
    assert_eq!(
        mismatch.as_str(),
        "chain gap before /tmp/audit-x-7.json: expected first seq=6 continuing the previous \
         chain part (last seq=5) with matching prev hash, found first seq=7 - an archive is \
         missing or a file was tampered"
    );
    let exhausted = gap_detail(p, 0, u64::MAX, None);
    assert_eq!(
        exhausted.as_str(),
        "chain gap before /tmp/audit-x-7.json: previous chain part ends at seq=u64::MAX \
         (sequence space exhausted) - no further chained file can be legitimate"
    );
}

/// 39.2 (§0.P.2): two rotations and a filled live file are ONE chain without a gap back to genesis.
/// Every value of the report is compared with numbers worked out by hand, `P` being a pivot:
/// records 0 to 4, rotation, archive 1; live P5 and three more, rotation, archive 2 with P5, 6, 7,
/// 8; live P9, 10, 11.
#[test]
fn verify_continuity_cross_archive() {
    let dir = crate::test_support::tempdir().expect("39.2: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("39.2: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("39.2: rotation 1");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 3);
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("39.2: rotation 2");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 2);

    let report =
        verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
            .expect("39.2: full chain across 2 archives + live MUST verify");
    assert_eq!(report.archives_verified, 2, "39.2: both archives linked");
    assert_eq!(report.empty_archives, 0, "39.2: no empty archive");
    assert_eq!(
        report.era_segments, 1,
        "39.2: ONE era up to the original genesis"
    );
    assert_eq!(
        report.total_records, 12,
        "39.2: 5 + 4 (P5,6,7,8) + 3 (P9,10,11) Records"
    );
    assert_eq!(
        report.live_last_seq,
        Some(11),
        "39.2: the last live seq after the chain 0..11"
    );
}

/// K2: without the oldest archive the chain begins with a pivot whose link before it is missing: an
/// error, so deleted history never passes. The file has the mode 0400 and can still be deleted,
/// since that depends on the rights of the folder: an insider can do it.
#[test]
fn verify_archives_oldest_missing_head_pivot_rejected() {
    let dir = crate::test_support::tempdir().expect("K2: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K2: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K2: rotation 1");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 3);
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K2: rotation 2");

    let oldest = archives_from(&archive_dir, 0).remove(0);
    std::fs::remove_file(&oldest).expect("K2: delete oldest archive");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K2: missing oldest archive MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: oldest archive {} starts with a rotation \
             pivot (first seq=5) - the preceding archive is missing (deleted or moved); full \
             chain to genesis not provable",
            archives_from(&archive_dir, 5).remove(0).display()
        )
    );
}

/// K3: a link in the middle is missing: the error names the file of the link after it.
#[test]
fn verify_archives_middle_gap_rejected() {
    let dir = crate::test_support::tempdir().expect("K3: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K3: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K3: rotation 1");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 3);
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K3: rotation 2");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 2);
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K3: rotation 3");

    let middle = archives_from(&archive_dir, 5).remove(0);
    std::fs::remove_file(&middle).expect("K3: delete middle archive");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K3: missing middle archive MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: chain gap before {}: expected first seq=5 \
             continuing the previous chain part (last seq=4) with matching prev hash, found first \
             seq=9 - an archive is missing or a file was tampered",
            archives_from(&archive_dir, 9).remove(0).display()
        )
    );
}

/// K4: the youngest archive is missing: the pivot of the live file points to the deleted link, and
/// the error names `audit.json`.
#[test]
fn verify_archives_live_disconnected_rejected() {
    let dir = crate::test_support::tempdir().expect("K4: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K4: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K4: rotation 1");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 3);
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K4: rotation 2");

    let newest = archives_from(&archive_dir, 5).remove(0);
    std::fs::remove_file(&newest).expect("K4: delete newest archive");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K4: disconnected live MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: chain gap before {}: expected first seq=5 \
             continuing the previous chain part (last seq=4) with matching prev hash, found first \
             seq=9 - an archive is missing or a file was tampered",
            audit_path.display()
        )
    );
}

/// K5: an archive of the old era and a live file that begins with genesis after a reset are valid
/// and count as two eras (#9-(B)); each is verified by itself.
#[test]
fn verify_archives_live_reset_era_counted() {
    let dir = crate::test_support::tempdir().expect("K5: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K5: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K5: rotation 1");
    // Stands for a reset: the live file goes, and a new chain begins with genesis (era 2).
    std::fs::remove_file(&audit_path).expect("K5: drop live");
    let mut era2 = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    era2.save_to_file(&audit_path).expect("K5: era2 save");

    let report =
        verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
            .expect("K5: reset era MUST verify (per era)");
    assert_eq!(
        report.archives_verified, 1,
        "K5: the archive of the old era is verified"
    );
    assert_eq!(
        report.era_segments, 2,
        "K5: 2 segments (old era + live from genesis)"
    );
    assert_eq!(report.total_records, 8, "K5: 5 (archive) + 3 (live)");
    assert_eq!(
        report.live_last_seq,
        Some(2),
        "K5: the chain of era 2 is 0..2"
    );
}

/// K5b, LIMIT: archives of two eras in THE SAME folder, both beginning with number 0, are an error
/// that tells the operator what to do, never a verdict that depends on the order.
#[test]
fn verify_archives_two_era_duplicate_first_seq_rejected() {
    let dir = crate::test_support::tempdir().expect("K5b: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K5b: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K5b: rotation 1");
    std::fs::remove_file(&audit_path).expect("K5b: drop live (reset)");
    let mut era2 = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    era2.save_to_file(&audit_path).expect("K5b: era2 save");
    wait_fresh_second(); // The number in the name is the same, so the timestamp must differ.
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K5b: rotation 2");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K5b: two eras sharing one dir MUST fail closed (deterministic)");
    let eras = archives_from(&archive_dir, 0);
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: duplicate archive first_seq 0 ({} and {}) - \
             archives from before a reset of the chain or a foreign copy share this directory; \
             move each era's archives into a distinct directory",
            eras[0].display(),
            eras[1].display()
        )
    );
}

/// K6: an empty archive (39.9), named with number 0, and a real one whose first record is 0 are a
/// valid history of one era. Comparing the numbers in the NAMES instead of the contents would raise
/// a false alarm here.
#[test]
fn verify_archives_empty_archive_skipped_no_false_duplicate() {
    let dir = crate::test_support::tempdir().expect("K6: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    std::fs::write(&audit_path, b"").expect("K6: touch empty live (39.9)");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K6: empty rotation");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 3);
    wait_fresh_second(); // The number in the name is 0 again, so the timestamp must differ.
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K6: rotation 2");
    extend_live_records(&audit_path, &ROT_TEST_KEY, 1);

    let report =
        verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
            .expect("K6: empty archive must NOT trigger a false duplicate");
    assert_eq!(
        report.empty_archives, 1,
        "K6: the empty archive of 39.9 is named"
    );
    assert_eq!(report.archives_verified, 1, "K6: one linked archive");
    assert_eq!(
        report.era_segments, 1,
        "K6: one era (its head is the genesis pivot)"
    );
    assert_eq!(report.total_records, 6, "K6: 4 (P0,1,2,3) + 2 (P4,5)");
    assert_eq!(report.live_last_seq, Some(5), "K6: chain 0..5");
}

/// K7: an empty live file next to chained archives is an error: the pivot of the rotation is
/// missing (tampering or an incomplete restore).
#[test]
fn verify_archives_empty_live_next_to_archives_rejected() {
    let dir = crate::test_support::tempdir().expect("K7: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K7: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K7: rotation");
    std::fs::write(&audit_path, b"").expect("K7: truncate live to 0 bytes");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K7: empty live next to archives MUST fail closed");
    assert_eq!(
        err.to_string(),
        "cross-archive chain verification failed: live audit file is empty but chained archives \
         exist - the rotation pivot record is missing (tampering or incomplete manual restore)"
    );
}

/// K8: an interrupted rotation (the live file is missing, the temp file is there): the error names
/// the way to recover, and the verification itself recovers nothing.
#[test]
fn verify_archives_pending_rotation_diagnosed_not_recovered() {
    let dir = crate::test_support::tempdir().expect("K8: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K8: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K8: rotation");
    let tmp = rotate_tmp_path(&audit_path);
    crate::persist::rename(&audit_path, &tmp).expect("K8: simulate crash before phase 3");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K8: pending rotation MUST fail closed");
    assert_eq!(
        err.to_string(),
        "I/O error: pending audit rotation detected (audit file missing, rotate-tmp present) - \
         start the daemon or run 'gateway audit rotate' to complete recovery, then verify"
    );
    assert!(
        tmp.exists() && !audit_path.exists(),
        "K8: the query recovered NOTHING (the tmp stays, the live file stays gone)"
    );
}

/// K10: a changed record in an archive: the scan of the file itself fails, before any seam is
/// judged. An insider with the same UID can lift the mode 0400 with chmod, as the cell does.
#[test]
fn verify_archives_tampered_archive_fails_in_scan() {
    let dir = crate::test_support::tempdir().expect("K10: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K10: fixture save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K10: rotation");

    let archive = archives_from(&archive_dir, 0).remove(0);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600))
            .expect("K10: same-UID chmod");
    }
    let content = std::fs::read_to_string(&archive).expect("K10: read archive");
    // The target is `policy_hash`, which the fixture sets to "ph"; the check below shows that the
    // replacement took place.
    let tampered = content.replacen("\"policy_hash\":\"ph\"", "\"policy_hash\":\"pX\"", 1);
    assert_ne!(content, tampered, "K10: the manipulation must take hold");
    std::fs::write(&archive, tampered).expect("K10: write tampered archive");

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("K10: tampered archive MUST fail closed");
    assert!(
        matches!(
            &err,
            RotateError::ArchiveCorrupt { path, fault: AuditError::RecordHashMismatch { seq: 0 } }
                if path == &archive
        ),
        "K10: a hash break at the manipulated record 0, got: {err}"
    );
}

/// K11a: without the archive folder, a live file that begins with genesis is valid.
#[test]
fn verify_archives_no_dir_genesis_live_ok() {
    let dir = crate::test_support::tempdir().expect("K11a: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K11a: save");

    let report = verify_chain_with_archives(
        &audit_path,
        &dir.path().join("no-such-dir"),
        &ROT_TEST_KEY,
        &Sink::Direct,
    )
    .expect("K11a: genesis live without archives MUST verify");
    assert_eq!(report.archives_verified, 0, "K11a: 0 Archive");
    assert_eq!(
        report.era_segments, 1,
        "K11a: 1 segment (its head is the live genesis)"
    );
    assert_eq!(report.total_records, 3, "K11a: Live-Records");
    assert_eq!(report.live_last_seq, Some(2), "K11a: chain 0..2");
}

/// K11b: without the archive folder, a live file that begins with a pivot is an error: its history
/// claims archives, and none are there.
#[test]
fn verify_archives_no_dir_pivot_live_rejected() {
    let dir = crate::test_support::tempdir().expect("K11b: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 5, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("K11b: save");
    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY).expect("K11b: rotation");

    let err = verify_chain_with_archives(
        &audit_path,
        &dir.path().join("wrong-dir"),
        &ROT_TEST_KEY,
        &Sink::Direct,
    )
    .expect_err("K11b: pivot live without any archive MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: live audit file starts with a rotation pivot \
             (first seq=5) but no matching archive was found in {} - archives missing (deleted or \
             moved); full chain to genesis not provable",
            dir.path().join("wrong-dir").display()
        )
    );
}

/// K13a: an empty live file without archives is valid, and the report has only zeros.
#[test]
fn verify_archives_all_empty_zero_report() {
    let dir = crate::test_support::tempdir().expect("K13a: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, b"").expect("K13a: touch empty live");

    let report = verify_chain_with_archives(
        &audit_path,
        &dir.path().join("no-such-dir"),
        &ROT_TEST_KEY,
        &Sink::Direct,
    )
    .expect("K13a: empty live without archives is a valid 0-state");
    assert_eq!(
        (
            report.archives_verified,
            report.empty_archives,
            report.era_segments,
            report.total_records,
            report.live_last_seq
        ),
        (0, 0, 0, 0, None),
        "K13a: a report of 0 without a claim about a chain"
    );
}

/// K13b: a missing live file is an error. This verification is STRICTER than loading, which takes a
/// missing file for an empty chain.
#[test]
fn verify_archives_missing_live_fails_closed() {
    let dir = crate::test_support::tempdir().expect("K13b: tempdir");
    let audit_path = dir.path().join("audit.json");

    let err = verify_chain_with_archives(
        &audit_path,
        &dir.path().join("no-such-dir"),
        &ROT_TEST_KEY,
        &Sink::Direct,
    )
    .expect_err("K13b: missing live MUST fail closed in with-archives mode");
    assert!(
        matches!(&err, RotateError::AuditNotFound { path } if path == &audit_path),
        "K13b: AuditNotFound names the live file, got: {err}"
    );
}
