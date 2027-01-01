//! More branches of the scan: another key against tampering, at the first and at a later record,
//! also across a rotation; a broken chain, a kill switch number that cannot be read, an open run,
//! forms of lines, the limits of reading, and a temp file of a rotation that is too large.
//! Included via `#[path]` in `audit_tests.rs` (`mod scan_branches`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── Another key or tampering (I-39) ────────────────────────────────

/// A signed file and ANOTHER key: the scan fails at the FIRST record. `AuditCorrupt` has the HMAC
/// as cause, without an earlier verified record, and the message claims no tampering.
#[test]
fn scan_with_another_key_fails_the_first_record_as_corrupt() {
    let dir = crate::test_support::tempdir().expect("WP: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("WP: fixture save");
    let other_key = [9u8; 32];
    let err = scan_audit_file_streaming(&audit_path, &other_key, &Sink::Direct)
        .expect_err("WP: another key on a signed file MUST err");
    assert!(
        matches!(
            err,
            RotateError::AuditCorrupt(AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            })
        ),
        "WP: the first record without a verified predecessor, got: {err}"
    );
    assert!(
        !format!("{err}").contains("TAMPERING"),
        "WP: at the first record the message claims no manipulation; got: {err}"
    );
}

/// Tampering with a LATER record is reported as tampering: an earlier record has passed with the
/// same key, so the key is right. Counterpart to
/// `scan_with_another_key_fails_the_first_record_as_corrupt`.
/// Fixture trap: ONLY the `record_hmac` of the later record is changed. Number and hashes still
/// fit, or the scan would already fail at them and never reach the HMAC.
#[test]
fn scan_tampered_later_record_is_not_reported_as_wrong_passphrase() {
    let dir = crate::test_support::tempdir().expect("TP: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("TP: fixture save");

    // Flip one hex digit of the HMAC in record 1.
    let text = std::fs::read_to_string(&audit_path).expect("TP: read fixture");
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    assert!(lines.len() >= 2, "TP: the fixture needs >= 2 records");
    let marker = "\"record_hmac\":\"";
    let start = lines[1].find(marker).expect("TP: HMAC field in record 1") + marker.len();
    let first = lines[1].as_bytes()[start] as char;
    // An empty HMAC (a store without a key) would have the closing quote here: the change would
    // break the JSON, and the cell would test a read error instead of the HMAC.
    assert!(
        first.is_ascii_hexdigit(),
        "TP fixture: record 1 MUST have a filled HMAC (was the store built with a key?), found: \
         {first:?}"
    );
    let flipped = if first == 'f' { '0' } else { 'f' };
    lines[1].replace_range(start..start + 1, &flipped.to_string());
    std::fs::write(&audit_path, lines.join("\n") + "\n").expect("TP: write tampered");

    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("TP: a manipulated HMAC MUST fail");

    assert!(
        matches!(
            err,
            RotateError::AuditCorrupt(AuditError::HmacMismatch {
                seq: 1,
                earlier_verified: true
            })
        ),
        "the class MUST be corruption, with the HMAC as the reason at record 1 behind a verified \
         predecessor; got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "audit file corrupted (chain verification failed): HMAC mismatch at seq 1 - all earlier \
         records verified with this key: TAMPERING"
    );
}

/// After a rotation the live file begins with the pivot, whose number is above 0. ANOTHER key fails
/// there at the FIRST record checked, and the message must not claim tampering because of the
/// number.
/// Fixture trap: the pivot must have a number above 0, or the cell tests no rotation at all.
#[test]
fn rotated_chain_wrong_key_is_not_reported_as_tampering() {
    let dir = crate::test_support::tempdir().expect("RW: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("RW: fixture save");
    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("RW: rotation on a valid signed chain must succeed");
    assert!(
        report.pivot_seq > 0,
        "RW fixture: the pivot MUST have seq > 0, got {}",
        report.pivot_seq
    );

    let wrong_key = [9u8; 32];
    let err = AuditStore::load_from_file(&audit_path, Some(&wrong_key))
        .expect_err("RW: wrong key on the rotated live file MUST err");
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch { seq, earlier_verified: false } if seq == report.pivot_seq
        ),
        "RW: the error arises at the pivot (seq {}) WITHOUT a verified predecessor, got: {err}",
        report.pivot_seq
    );
    assert_eq!(
        err.to_string(),
        format!(
            "HMAC mismatch at seq {} - first record checked, chain hashes are intact: the chain was \
             altered from this record on, or it is not the chain of this home",
            report.pivot_seq
        )
    );
}

/// After a rotation, with the RIGHT key, the HMAC of the first record BEHIND the pivot is changed.
/// The pivot has passed with this key, so the key is right, and the message says tampering. With
/// the cell above: what decides is whether an earlier record of THIS file has passed, not the
/// number.
#[test]
fn rotated_chain_tampered_record_after_pivot_is_tampering() {
    let dir = crate::test_support::tempdir().expect("RT: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("RT: fixture save");
    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("RT: rotation must succeed");
    assert!(report.pivot_seq > 0, "RT fixture: pivot_seq MUST be > 0");

    // Append a record behind the pivot, with the right key.
    let mut live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("RT: rotated live file loads with the right key");
    live.append(&test_event(EventKind::PolicyDeny, "ph"))
        .expect("RT: append behind the pivot");
    live.save_to_file(&audit_path).expect("RT: save");

    // Line 1 is the first record behind the pivot.
    flip_first_hmac_hex_digit(&audit_path, 1, 2);

    let err = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect_err("RT: a manipulated HMAC MUST fail");
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch { seq, earlier_verified: true } if seq == report.pivot_seq + 1
        ),
        "RT: the error arises at the record after the pivot WITH a verified predecessor, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "HMAC mismatch at seq {} - all earlier records verified with this key: TAMPERING",
            report.pivot_seq + 1
        )
    );
}

/// Flips the first hex digit of `record_hmac` in line `line_idx` of the saved file, which must have
/// `expected_lines` lines. Number and hashes still fit, so the check reaches the HMAC; it does not
/// go into `record_hash`, so this needs no key.
fn flip_first_hmac_hex_digit(audit_path: &std::path::Path, line_idx: usize, expected_lines: usize) {
    let text = std::fs::read_to_string(audit_path).expect("flip: read live");
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    assert_eq!(lines.len(), expected_lines, "flip fixture: number of lines");
    let marker = "\"record_hmac\":\"";
    let start = lines[line_idx].find(marker).expect("flip: HMAC field") + marker.len();
    let first = lines[line_idx].as_bytes()[start] as char;
    assert!(
        first.is_ascii_hexdigit(),
        "flip fixture: line {line_idx} MUST have a filled HMAC, got {first:?}"
    );
    let flipped = if first == 'f' { '0' } else { 'f' };
    lines[line_idx].replace_range(start..start + 1, &flipped.to_string());
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("flip: write tampered");
}

/// LIMIT: with the RIGHT key, a changed HMAC at the FIRST record checked looks the same as another
/// key, because no earlier record has passed. The message names both cases, claims no tampering,
/// and does not say that the whole chain was written anew: a single digit is enough (`record_hmac`
/// does NOT go into `record_hash`).
#[test]
fn first_record_hmac_flip_with_right_key_names_both_causes() {
    let dir = crate::test_support::tempdir().expect("FR: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("FR: fixture save");
    let lines = std::fs::read_to_string(&audit_path)
        .expect("FR: read")
        .lines()
        .count();
    AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("FR fixture: unchanged, the file loads with the right key");
    flip_first_hmac_hex_digit(&audit_path, 0, lines);

    let err = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect_err("FR: a flipped HMAC at the first record MUST fail");
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "FR: the first record checked has no verified predecessor, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "HMAC mismatch at seq 0 - first record checked, chain hashes are intact: the chain was \
         altered from this record on, or it is not the chain of this home",
        "a single flipped byte is enough: the message does not speak of the whole chain"
    );
}

/// The scan of a rotated file with the RIGHT key and a changed HMAC behind the pivot:
/// `AuditCorrupt` with `HmacMismatch { earlier_verified: true }`, and the message says tampering.
/// Counterpart to `scan_rotated_chain_with_another_key_fails_the_pivot_as_corrupt`.
#[test]
fn scan_rotated_chain_tampered_record_after_pivot_is_audit_corrupt() {
    let dir = crate::test_support::tempdir().expect("RTS: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("RTS: fixture save");
    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("RTS: rotation must succeed");
    assert!(report.pivot_seq > 0, "RTS fixture: pivot_seq MUST be > 0");
    let mut live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("RTS: rotated live file loads with the right key");
    live.append(&test_event(EventKind::PolicyDeny, "ph"))
        .expect("RTS: append behind the pivot");
    live.save_to_file(&audit_path).expect("RTS: save");
    flip_first_hmac_hex_digit(&audit_path, 1, 2);

    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("RTS: a flipped HMAC after the pivot MUST fail");
    assert!(
        matches!(
            err,
            RotateError::AuditCorrupt(AuditError::HmacMismatch {
                seq,
                earlier_verified: true
            }) if seq == report.pivot_seq + 1
        ),
        "RTS: THE CORE: with a verified pivot it is manipulation; got: {err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "audit file corrupted (chain verification failed): HMAC mismatch at seq {} - all \
             earlier records verified with this key: TAMPERING",
            report.pivot_seq + 1
        )
    );
}

/// The scan of a rotated file with another key fails at the pivot, the FIRST record checked, whose
/// number is above 0; the message claims no tampering. With number 0:
/// `scan_with_another_key_fails_the_first_record_as_corrupt`.
#[test]
fn scan_rotated_chain_with_another_key_fails_the_pivot_as_corrupt() {
    let dir = crate::test_support::tempdir().expect("RS: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("RS: fixture save");
    let report = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("RS: rotation must succeed");
    assert!(report.pivot_seq > 0, "RS fixture: pivot_seq MUST be > 0");

    let other_key = [9u8; 32];
    let err = scan_audit_file_streaming(&audit_path, &other_key, &Sink::Direct)
        .expect_err("RS: another key on the rotated live file MUST err");
    assert!(
        matches!(
            err,
            RotateError::AuditCorrupt(AuditError::HmacMismatch {
                seq,
                earlier_verified: false
            }) if seq == report.pivot_seq
        ),
        "THE CORE: the pivot fails as the first record checked; got: {err}"
    );
    assert!(
        !format!("{err}").contains("TAMPERING"),
        "RS: at the first record the message claims no manipulation; got: {err}"
    );
}

/// The records can be read, but the CHAIN is broken (the number of the one in the middle is
/// changed): `AuditCorrupt` with the `SequenceMismatch` of `verify_record_step`.
#[test]
fn scan_broken_chain_reports_audit_corrupt() {
    let dir = crate::test_support::tempdir().expect("AC: tempdir");
    let audit_path = dir.path().join("audit.json");
    // A valid signed chain; then the number of the second record becomes 99, and its hash stays.
    let store = build_rotation_store(&[], 3, Some(ROT_TEST_KEY));
    let mut lines: Vec<String> = serialize_records_jsonl(store.records())
        .expect("AC: serialize")
        .lines()
        .map(|s| s.to_string())
        .collect();
    lines[1] = lines[1].replace("\"seq\":1,", "\"seq\":99,");
    std::fs::write(&audit_path, lines.join("\n") + "\n").expect("AC: write tampered");

    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("AC: broken seq-chain MUST err");
    assert!(
        matches!(
            &err,
            RotateError::AuditCorrupt(AuditError::SequenceMismatch {
                expected: 1,
                got: 99
            })
        ),
        "AC: a break in verify_record_step → AuditCorrupt(SequenceMismatch), got: {err}"
    );
}

/// A kill switch record whose number cannot be read stops the scan: the anchor against a replay
/// must not be guessed.
#[test]
fn scan_malformed_ks_seq_fails_closed() {
    let dir = crate::test_support::tempdir().expect("KsErr: tempdir");
    let audit_path = dir.path().join("audit.json");
    // Sanitizing leaves "ks_seq=notanumber" as it is: all of it is printable.
    let mut store = build_rotation_store(
        &[("KILL_SWITCH_TRIGGERED", "ks_seq=notanumber")],
        0,
        Some(ROT_TEST_KEY),
    );
    store
        .save_to_file(&audit_path)
        .expect("KsErr: fixture save");
    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("KsErr: unparseable ks_seq MUST fail closed in the scan");
    assert_eq!(
        err.to_string(),
        "I/O error: kill-switch audit record has unparseable ks_seq: \"ks_seq=notanumber\": \
         invalid digit found in string"
    );
}

/// `GATEWAY_STOPPED` (0) BEFORE `GATEWAY_STARTED` (1): the last start is younger than the last
/// stop, so the run is still open.
#[test]
fn scan_stopped_then_started_is_run_active() {
    let dir = crate::test_support::tempdir().expect("RA: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("GATEWAY_STOPPED", ""), ("GATEWAY_STARTED", "")],
        0,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("RA: fixture save");
    let scan = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect("RA: scan must succeed");
    assert!(
        scan.anchors.run_active,
        "RA: STOPPED(0), then STARTED(1) → run_active=true (started>stopped)"
    );
}

/// A line that is valid JSON but NOT an object (`42`) is a read error at that line.
#[test]
fn scan_rejects_non_object_json_at_its_line() {
    let dir = crate::test_support::tempdir().expect("NonObj: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("NonObj: serialize");
    data.push_str("42\n"); // valid JSON, not an object
    std::fs::write(&audit_path, &data).expect("NonObj: write");
    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("NonObj: non-object JSON MUST be rejected");
    assert_eq!(
        err.to_string(),
        "audit file corrupted (chain verification failed): I/O error: JSONL parse failed at line \
         2: invalid type: integer `42`, expected a map of named fields at line 1 column 2"
    );
}

/// An empty line BETWEEN two records is skipped, by the scan as well as by loading.
#[test]
fn scan_blank_line_between_records_skipped() {
    let dir = crate::test_support::tempdir().expect("Blank: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    let serialized = serialize_records_jsonl(store.records()).expect("Blank: serialize");
    let lines: Vec<&str> = serialized.lines().collect();
    std::fs::write(&audit_path, format!("{}\n\n{}\n", lines[0], lines[1]))
        .expect("Blank: write with interior blank");
    let scan = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect("Blank: scan must succeed");
    assert_eq!(scan.records_count, 2, "Blank: interior blank line skipped");
    let loaded =
        AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("Blank: load mirror");
    assert_eq!(loaded.len(), 2, "Blank: load mirrors (D3)");
}

/// After a line that cannot be read, the scan reads one more to see whether anything follows. The
/// length limit holds for that line too, or one without an end would fill the memory.
#[test]
fn scan_probe_read_is_capped() {
    let dir = crate::test_support::tempdir().expect("ProbeCap: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("ProbeCap: serialize");
    data.push_str("{junk\n"); // a short broken line, after which the scan reads one more
    data.push_str(&"y".repeat(1024 * 1024 + 2)); // over the limit, without a line end
    std::fs::write(&audit_path, &data).expect("ProbeCap: write");
    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("ProbeCap: oversized probe line MUST be rejected bounded");
    assert_eq!(
        err.to_string(),
        "audit file corrupted (chain verification failed): I/O error: audit line 3 exceeds \
         1048576 bytes (line length cap)"
    );
}

/// `read_capped_line` limits what it READS, not only what it accepts: of a line of 4 MiB without an
/// end, at most two bytes more than the limit come into the buffer. The length of `line` after the
/// error shows it.
#[test]
fn read_capped_line_bounds_allocation() {
    use std::io::BufReader;
    let dir = crate::test_support::tempdir().expect("Take: tempdir");
    let path = dir.path().join("huge.txt");
    let huge = 4 * 1024 * 1024; // 4 MiB, without a line end
    std::fs::write(&path, "x".repeat(huge)).expect("Take: write huge line");
    let file = std::fs::File::open(&path).expect("Take: open");
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let r = read_capped_line(&mut reader, &mut line, 1);
    assert!(
        matches!(r, Err(RotateError::AuditCorrupt(_))),
        "Take: oversized line → cap Err"
    );
    assert!(
        line.len() <= 1024 * 1024 + 2,
        "Take: the take adapter bounds the ALLOCATION: line.len()={} must be <= cap+2 (without \
         take read_line would read all 4 MiB)",
        line.len()
    );
}

/// The live file is missing, and the temp file of the rotation is far larger than the one pivot it
/// should have: the recovery refuses it BEFORE loading, and the live file is not restored.
#[test]
fn recover_oversized_tmp_refused_before_load() {
    let dir = crate::test_support::tempdir().expect("TmpCap: tempdir");
    let audit_path = dir.path().join("audit.json");
    // The live file was never made: only the temp file is there.
    let tmp = rotate_tmp_path(&audit_path);
    std::fs::write(&tmp, "z".repeat(2 * 1024 * 1024)).expect("TmpCap: write oversized tmp");
    let lock = AuditLock::try_acquire(&audit_path).expect("TmpCap: take the audit lock");
    let err = recover_pending_rotation(&lock, &ROT_TEST_KEY)
        .expect_err("TmpCap: oversized tmp MUST be refused");
    drop(lock);
    assert_eq!(
        err.to_string(),
        "I/O error: rotation tmp too large (2097152 bytes > 1048576) - refusing unbounded recovery \
         load (a single pivot record is expected)"
    );
    assert!(
        !audit_path.exists(),
        "TmpCap: the live file is NOT restored (fail-closed)"
    );
}
