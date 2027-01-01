//! What rotation and scan refuse: an existing archive, a magic path, a folder or a FIFO in place of
//! the chain, lines in the wrong form or over the limit, an archive folder that is magic, a
//! symlink, open or foreign; also the tolerance for a torn last line, and new folders with 0700.
//! Included via `#[path]` in `audit_tests.rs` (`mod rotation_refusals`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── What the rotation and the scan refuse (I-39, `PLAN_SPEC` §0.P.5) ─

/// Scan and load refuse the file with the same read error `cause`.
fn assert_scan_and_load_refuse(audit_path: &std::path::Path, cause: &str) {
    let scan = scan_audit_file_streaming(audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("the scan must refuse the file");
    assert_eq!(
        scan.to_string(),
        format!("audit file corrupted (chain verification failed): I/O error: {cause}")
    );
    let load = AuditStore::load_from_file(audit_path, Some(&ROT_TEST_KEY))
        .expect_err("load must refuse the file");
    assert_eq!(load.to_string(), format!("I/O error: {cause}"));
}

/// R.8: if the archive exists already, the rotation fails with `ArchiveExists`. Archive and live
/// file stay byte for byte, and there is no temp file, since this check comes before phase 1.
/// The cell waits for a new second, builds the name of the archive itself, puts a file there and
/// rotates. If the second changes meanwhile, the result says nothing, and the cell tries again, at
/// most three times.
/// Fixture trap: the archive folder is private (0700); the rotation refuses an open one, and the
/// cell would test that check instead.
#[test]
fn rotate_archive_exists_fails_closed() {
    let mut attempts = 0;
    loop {
        attempts += 1;
        assert!(
            attempts <= 3,
            "R.8: second boundary crossed 3x during ms-scale rotation calls — clock anomaly"
        );
        let dir = crate::test_support::tempdir().expect("R.8: tempdir");
        let audit_path = dir.path().join("audit.json");
        let archive_dir = dir.path().join("audit-archive");
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&archive_dir)
                .expect("R.8: create archive dir");
            assert_eq!(
                std::fs::metadata(&archive_dir)
                    .expect("R.8: stat archive dir")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "R.8 fixture: the archive dir is private, otherwise the cell would measure the \
                 check of the dir and not the collision"
            );
        }
        let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
        store.save_to_file(&audit_path).expect("R.8: fixture save");
        let live_before = std::fs::read(&audit_path).expect("R.8: read live before");

        // A new second leaves the most time until the next one.
        let t0 = now_rfc3339();
        let ts = loop {
            let t = now_rfc3339();
            if t != t0 {
                break t;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // The name, built here and NOT by the program (§0.M.6): letters and digits of the
        // timestamp, then the first number, which is 0 here.
        let compact: String = ts.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let collision = archive_dir.join(format!("audit-{compact}-0.json"));
        std::fs::write(&collision, b"pre-existing archive").expect("R.8: plant collision file");

        let result = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY);
        if now_rfc3339() != ts {
            continue; // The second has changed meanwhile: try again.
        }
        let err = result.expect_err("R.8: rotation onto existing archive MUST fail closed");
        match &err {
            RotateError::ArchiveExists { path } => {
                assert_eq!(
                    path.file_name(),
                    collision.file_name(),
                    "R.8: Err names exactly the file that collides"
                );
            }
            other => panic!("R.8: expected ArchiveExists, got: {other}"),
        }
        assert_eq!(
            err.to_string(),
            format!(
                "archive already exists at {} - try again in a second",
                collision.display()
            )
        );
        assert_eq!(
            std::fs::read(&collision).expect("R.8: read collision file"),
            b"pre-existing archive",
            "R.8: the existing archive is unchanged byte for byte (NEVER overwritten)"
        );
        assert_eq!(
            std::fs::read(&audit_path).expect("R.8: read live after"),
            live_before,
            "R.8: the live file is unchanged byte for byte (the error comes before phase 2)"
        );
        assert!(
            !rotate_tmp_path(&audit_path).exists(),
            "R.8: no tmp artifact (the check for existence comes BEFORE phase 1)"
        );
        break;
    }
}

/// R.10: `audit.json` is a symlink to /proc/self/status. The resolved path is magic, and the scan
/// refuses it BEFORE opening. That target counts as a regular file, so the check of the kind of
/// file would not stop it.
#[test]
fn scan_magic_path_symlink_rejected() {
    let dir = crate::test_support::tempdir().expect("R.10: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::os::unix::fs::symlink("/proc/self/status", &audit_path)
        .expect("R.10: create symlink into /proc");
    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("R.10: /proc target MUST be rejected");
    assert_eq!(
        err.to_string(),
        format!(
            "magic path rejected: /proc/{}/status (use proper file system path)",
            std::process::id()
        )
    );
}

/// R.10: a FOLDER in place of the audit file can be opened for reading, but it is no regular file:
/// `MagicPathRejected`.
#[test]
fn scan_directory_audit_path_rejected() {
    let dir = crate::test_support::tempdir().expect("R.10b: tempdir");
    let sub = dir.path().join("audit.json"); // a folder of this name
    std::fs::create_dir(&sub).expect("R.10b: create dir at audit path");
    let err = scan_audit_file_streaming(&sub, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("R.10b: directory audit path MUST be rejected");
    assert!(
        matches!(&err, RotateError::MagicPathRejected { .. }),
        "R.10b: non-regular file → MagicPathRejected, got: {err}"
    );
}

/// R.13: a line that is a JSON array is the same read error at its line for scan and load; an empty
/// line before it only moves the number of the line.
#[test]
fn scan_and_load_reject_a_json_array_at_its_line() {
    let dir = crate::test_support::tempdir().expect("R.13: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, b"\n[]\n").expect("R.13: write an array file");

    assert_scan_and_load_refuse(
        &audit_path,
        "JSONL parse failed at line 2: invalid type: sequence, expected a map of named fields \
         at line 1 column 0",
    );
}

/// S1: a torn LAST line behind whole records is tolerated. The scan counts only the whole records
/// and ends at the last of them, the pivot continues that one, and `load_from_file` treats the same
/// file alike.
#[test]
fn scan_tolerates_truncated_last_line_only() {
    let dir = crate::test_support::tempdir().expect("S1: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    let last_valid_hash = store.records()[1].record_hash.clone();
    let mut data = serialize_records_jsonl(store.records()).expect("S1: serialize fixture");
    data.push_str("{\"seq\":2,\"ts\":\"2026-07-23T"); // a crash while appending, no line end
    std::fs::write(&audit_path, &data).expect("S1: write truncated file");

    let scan = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect("S1: truncated last line with intact predecessors MUST be tolerated");
    assert_eq!(scan.records_count, 2, "S1: only complete records count");
    let (last_seq, last_hash) = scan.last.as_ref().expect("S1: last anchor present");
    assert_eq!(
        *last_seq, 1,
        "S1: seq of the last anchor == last valid record"
    );
    assert_eq!(
        last_hash, &last_valid_hash,
        "S1: hash of the last anchor == last valid record_hash (not garbage)"
    );

    // Loading tolerates it alike, with the same number of records.
    let loaded = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("S1: load mirrors the scan tolerance (D3)");
    assert_eq!(loaded.len(), 2, "S1: the same as load: 2 intact records");

    // The pivot continues the last VALID record.
    let report = rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("S1: rotation over truncated tail must succeed");
    assert_eq!(
        report.last_record_hash, last_valid_hash,
        "S1: anchor of the rotation == last valid hash"
    );
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("S1: rotated live loads");
    assert_eq!(
        live.records()[0].prev_hash,
        last_valid_hash,
        "S1: pivot.prev == last valid record_hash"
    );
}

/// Every struct in an audit record loads only as an object, for BOTH readers of the file
/// (`AuditStore::load_from_file` and the scan of the rotation): valid JSON in another form is
/// tampering, not a crash. Hash and HMAC are over the values of the fields and not over the text,
/// so the same values written by position would pass the chain.
/// Fixture trap: the record has `tls_info`, or the second struct would be missing; the list of the
/// paths shows it.
#[test]
fn every_struct_position_of_an_audit_record_loads_only_as_an_object() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let tls = TlsAuditInfo {
        cert_chain_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "api.example.com",
        peer_addr: "203.0.113.7:443",
    };
    store
        .append(&AuditEvent {
            tls_info: Some(tls),
            ..test_event(EventKind::AiRequestResult, "ph")
        })
        .expect("test: unexpected audit error");
    let data = serialize_records_jsonl(store.records()).expect("fixture: serialize");
    let lines: Vec<&str> = data.lines().collect();
    assert_eq!(lines.len(), 2, "fixture: two records");
    std::fs::write(&audit_path, &data).expect("fixture: write");
    AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
        .expect("fixture: the object form loads");
    scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect("fixture: the object form scans");

    let variants = crate::test_support::positional_variants(lines[1], &[]);
    let paths: Vec<&str> = variants.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        ["$", "$.tls_info"],
        "fixture: the record fills every struct position"
    );
    let expected = "JSONL parse failed at line 2: invalid type: sequence, \
                    expected a map of named fields at line 1 column ";
    let mut failures = Vec::new();
    for (path, line) in &variants {
        std::fs::write(&audit_path, format!("{}\n{line}\n", lines[0])).expect("fixture: write");
        match AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)) {
            Err(AuditError::IoError(m)) if m.starts_with(expected) => {}
            other => failures.push(format!("load {path}: {:?}", other.map(|s| s.len()))),
        }
        match scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct) {
            Err(RotateError::AuditCorrupt(AuditError::IoError(m))) if m.starts_with(expected) => {}
            other => failures.push(format!(
                "scan {path}: {:?}",
                other.map(|scan| scan.records_count)
            )),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// S2: a broken line with any line BEHIND it, even an empty one, is no torn end but corruption: an
/// error with the number of the line, for scan and load alike.
#[test]
fn scan_rejects_junk_followed_by_line() {
    let dir = crate::test_support::tempdir().expect("S2: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("S2: serialize fixture");
    data.push_str("{broken-json\n\n"); // a broken line, then an empty one
    std::fs::write(&audit_path, &data).expect("S2: write junk-then-line file");

    assert_scan_and_load_refuse(
        &audit_path,
        "JSONL parse failed at line 2: key must be a string at line 1 column 2",
    );
}

/// S3: a broken line that is ALL there is, with no whole record before it, is not tolerated, for
/// scan and load alike.
#[test]
fn scan_rejects_junk_only_file() {
    let dir = crate::test_support::tempdir().expect("S3: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, b"{broken-json").expect("S3: write junk-only file");

    assert_scan_and_load_refuse(
        &audit_path,
        "JSONL parse failed at line 1: key must be a string at line 1 column 2",
    );
}

/// S4: a JSON object without required fields is a read error at its line, for scan and load alike.
#[test]
fn scan_and_load_reject_a_record_with_missing_fields() {
    let dir = crate::test_support::tempdir().expect("S4: tempdir");
    let audit_path = dir.path().join("audit.json");
    let short = b"{\"seq\":0,\"ts\":\"t\",\"event_kind\":\"e\",\"record_hash\":\"h\"}\n";
    std::fs::write(&audit_path, short).expect("S4: write a record with missing fields");

    assert_scan_and_load_refuse(
        &audit_path,
        &format!(
            "JSONL parse failed at line 1: missing field `policy_hash` at line 1 column {}",
            short.len() - 1
        ),
    );
}

/// S5, the counterpart to S1: VALID JSON of another schema is not tolerated even as the LAST line;
/// it is tampering, not a crash. So for scan and load alike.
#[test]
fn scan_rejects_valid_json_wrong_schema_last_line() {
    let dir = crate::test_support::tempdir().expect("S5: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("S5: serialize fixture");
    data.push_str("{\"foo\":1}"); // valid JSON, but no record; the last line
    std::fs::write(&audit_path, &data).expect("S5: write wrong-schema tail");

    assert_scan_and_load_refuse(
        &audit_path,
        &format!(
            "JSONL parse failed at line 2: {}",
            unknown_field_cause("{\"foo\":1}", "foo")
        ),
    );
}

/// R.10 (TW-10): a FIFO in place of the audit file: a blocking `open` would hang for ever. With
/// `O_NONBLOCK` it returns at once, and the check of the kind of file refuses the FIFO.
/// The scan runs in a thread with a deadline: without `O_NONBLOCK` the cell fails instead of
/// hanging the whole run.
#[test]
fn scan_fifo_audit_path_rejected() {
    use std::os::unix::ffi::OsStrExt;
    let dir = crate::test_support::tempdir().expect("R.10c: tempdir");
    let fifo_path = dir.path().join("audit.json");
    let path_c = std::ffi::CString::new(fifo_path.as_os_str().as_bytes())
        .expect("R.10c: tempdir path has no NUL");
    // SAFETY: `path_c` ends with NUL and lives across the call (std has no mkfifo).
    let rc = unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "R.10c: mkfifo must succeed in tempdir");

    let (tx, rx) = std::sync::mpsc::channel();
    let probe_path = fifo_path.clone();
    std::thread::spawn(move || {
        let r = scan_audit_file_streaming(&probe_path, &ROT_TEST_KEY, &Sink::Direct);
        tx.send(matches!(r, Err(RotateError::MagicPathRejected { .. })))
            .expect("the cell waits");
    });
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(is_reject) => assert!(
            is_reject,
            "R.10c: FIFO audit path → MagicPathRejected (is_file of the fd after an O_NONBLOCK \
             open)"
        ),
        Err(_) => {
            panic!("R.10c: scan HUNG on FIFO — O_NONBLOCK missing (termination anchor fired)")
        }
    }
}

/// A line over the limit `MAX_AUDIT_LINE_BYTES` is refused. One of exactly that length is treated
/// as usual: broken and last, it is tolerated as a torn end. That the scan does not even READ more
/// is shown by `read_capped_line_bounds_allocation`.
#[test]
fn scan_oversized_line_rejected_bounded() {
    let dir = crate::test_support::tempdir().expect("cap: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("cap: serialize fixture");
    data.push_str(&"x".repeat(1024 * 1024 + 2)); // over the limit, without a line end
    std::fs::write(&audit_path, &data).expect("cap: write oversized line");

    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("cap: oversized line MUST be rejected bounded");
    assert_eq!(
        err.to_string(),
        "audit file corrupted (chain verification failed): I/O error: audit line 2 exceeds \
         1048576 bytes (line length cap)"
    );

    // Exactly at the limit: a broken last line behind a valid record.
    let audit_path_bva = dir.path().join("audit-bva.json");
    let mut data_bva = serialize_records_jsonl(store.records()).expect("cap: serialize bva");
    data_bva.push_str(&"x".repeat(1024 * 1024)); // at the limit, without a line end
    std::fs::write(&audit_path_bva, &data_bva).expect("cap: write bva file");
    let scan = scan_audit_file_streaming(&audit_path_bva, &ROT_TEST_KEY, &Sink::Direct)
        .expect("cap-BVA: at-cap line falls through to normal tolerance");
    assert_eq!(
        scan.records_count, 1,
        "cap-BVA: the valid record is counted, the artifact at the cap is tolerated"
    );
}

/// R.11: an archive folder whose path is magic by its text is refused BEFORE anything is created,
/// so nothing is written there. This is the only check for a magic path: without it the rotation
/// would create the folder.
#[test]
fn rotate_archive_dir_magic_prefix_rejected_before_mkdir() {
    let dir = crate::test_support::tempdir().expect("R.11a: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("R.11a: fixture save");
    let magic_dir = std::path::PathBuf::from(format!(
        "/dev/shm/gateway-r11-nomkdir-{}",
        std::process::id()
    ));
    assert!(
        !magic_dir.exists(),
        "R.11a: precondition — magic target must not pre-exist"
    );

    let err = rotate_via_scan(&audit_path, &magic_dir, &ROT_TEST_KEY)
        .expect_err("R.11a: lexical magic archive_dir MUST be rejected");
    assert!(
        matches!(&err, RotateError::MagicPathRejected { path } if path == &magic_dir),
        "R.11a: MagicPathRejected names the path of the parameter, got: {err}"
    );
    assert!(
        !magic_dir.exists(),
        "R.11a: NO write effect: the directory was not created"
    );
}

/// R.11: an archive folder that is a symlink to /proc is refused as a symlink, with the remedy.
/// Nothing at the target is changed, not even as root.
#[test]
fn rotate_archive_dir_symlink_to_proc_rejected() {
    let dir = crate::test_support::tempdir().expect("R.11b: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("R.11b: fixture save");
    let link = dir.path().join("archive-link");
    std::os::unix::fs::symlink("/proc", &link).expect("R.11b: symlink to /proc");

    let err = rotate_via_scan(&audit_path, &link, &ROT_TEST_KEY)
        .expect_err("R.11b: /proc symlink archive_dir MUST be rejected");
    assert_eq!(
        err.to_string(),
        format!(
            "archive_dir setup failed: is a symbolic link - give the real path of the archive \
             dir (path: {})",
            link.display()
        )
    );
}

/// R.11: a symlink to a folder in /dev/shm that belongs to the account and has 0700. The text of
/// the path is not magic, and the folder itself would pass, so only the check for a symlink stops
/// the rotation. The cell creates that folder and removes it BEFORE its checks, so that nothing
/// stays behind even if one fails.
#[test]
fn rotate_archive_dir_symlink_magic_target_rejected() {
    let dir = crate::test_support::tempdir().expect("R.11c: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 1, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("R.11c: fixture save");
    let shm_dir =
        std::path::PathBuf::from(format!("/dev/shm/gateway-r11-magic-{}", std::process::id()));
    assert!(
        !shm_dir.exists(),
        "R.11c: precondition — shm target must not pre-exist"
    );
    std::fs::create_dir(&shm_dir).expect("R.11c: create shm dir");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shm_dir, std::fs::Permissions::from_mode(0o700))
            .expect("R.11c: chmod 0700 own shm dir");
    }
    let link = dir.path().join("archive-link");
    std::os::unix::fs::symlink(&shm_dir, &link).expect("R.11c: symlink to shm dir");

    let result = rotate_via_scan(&audit_path, &link, &ROT_TEST_KEY);
    // Before the checks, so the folder goes even if one fails.
    let cleanup = std::fs::remove_dir_all(&shm_dir);

    let err = result.expect_err("R.11c: a symlinked archive dir MUST be rejected");
    assert_eq!(
        err.to_string(),
        format!(
            "archive_dir setup failed: is a symbolic link - give the real path of the archive \
             dir (path: {})",
            link.display()
        )
    );
    cleanup.expect("R.11c: cleanup of own shm dir");
}

/// An EXISTING archive folder with open rights is not adjusted: the rotation fails with
/// `ArchiveDirSetup`, names the rights and the remedy, and leaves folder and live file as they
/// were, without a temp file.
/// Fixture trap: the cell sets 0755 itself and checks it, since a new folder follows the umask.
#[test]
fn rotate_refuses_an_existing_open_archive_dir_and_leaves_it_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let mode_of = |p: &std::path::Path| {
        std::fs::metadata(p)
            .expect("OPEN: stat")
            .permissions()
            .mode()
            & 0o777
    };
    let dir = crate::test_support::tempdir().expect("OPEN: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("OPEN: fixture save");
    let archive_dir = dir.path().join("open");
    std::fs::create_dir(&archive_dir).expect("OPEN: create archive dir");
    std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o755))
        .expect("OPEN: chmod 0755");
    assert_eq!(
        mode_of(&archive_dir),
        0o755,
        "OPEN fixture: the dir has 0755"
    );
    let live_before = std::fs::read(&audit_path).expect("OPEN: read live before");

    let err = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect_err("OPEN: an existing open archive dir must be refused, not adjusted");
    assert_eq!(
        err.to_string(),
        format!(
            "archive_dir setup failed: mode 0755, expected 0700 - restrict it to its owner with \
             chmod 700 (path: {})",
            archive_dir.display()
        )
    );
    assert_eq!(
        mode_of(&archive_dir),
        0o755,
        "OPEN: the mode stays unchanged"
    );
    assert_eq!(
        std::fs::read_dir(&archive_dir)
            .expect("OPEN: read archive dir")
            .count(),
        0,
        "OPEN: no archive created"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("OPEN: read live after"),
        live_before,
        "OPEN: the live file is unchanged byte for byte"
    );
    assert!(
        !rotate_tmp_path(&audit_path).exists(),
        "OPEN: no tmp artifact"
    );
}

/// The same rule inside the daemon (`rotate_now`, which shares its end with the rotation at the
/// cap): an existing open folder is refused and not adjusted, and the chain in memory gets no
/// pivot.
/// Fixture trap: as above, the cell sets the rights itself and checks them.
#[test]
fn rotate_now_refuses_an_existing_open_archive_dir_and_leaves_it_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let mode_of = |p: &std::path::Path| {
        std::fs::metadata(p)
            .expect("OPEN-D: stat")
            .permissions()
            .mode()
            & 0o777
    };
    let dir = crate::test_support::tempdir().expect("OPEN-D: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store
        .save_to_file(&audit_path)
        .expect("OPEN-D: fixture save");
    let mut chain = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("OPEN-D: chain load");
    let archive_dir = dir.path().join("open");
    std::fs::create_dir(&archive_dir).expect("OPEN-D: create archive dir");
    std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o755))
        .expect("OPEN-D: chmod 0755");
    assert_eq!(
        mode_of(&archive_dir),
        0o755,
        "OPEN-D fixture: the dir has 0755"
    );

    let err = chain
        .rotate_now(&audit_path, &archive_dir, "uid:9")
        .expect_err("OPEN-D: an existing open archive dir must be refused, not adjusted");
    assert_eq!(
        err.to_string(),
        format!(
            "archive_dir setup failed: mode 0755, expected 0700 - restrict it to its owner with \
             chmod 700 (path: {})",
            archive_dir.display()
        )
    );
    assert_eq!(
        mode_of(&archive_dir),
        0o755,
        "OPEN-D: the mode stays unchanged"
    );
    assert_eq!(
        std::fs::read_dir(&archive_dir)
            .expect("OPEN-D: read archive dir")
            .count(),
        0,
        "OPEN-D: no archive created"
    );
    assert!(
        chain
            .records()
            .iter()
            .all(|r| r.event_kind != "AUDIT_ROTATION_PIVOT"),
        "OPEN-D: no pivot in memory"
    );
}

/// The rotation creates missing folders as private ones: the archive folder and a parent created
/// with it have 0700, also under an open umask.
#[test]
fn rotate_creates_missing_archive_dirs_with_0700() {
    use std::os::unix::fs::PermissionsExt;
    crate::persist::tests::open_umask();
    let mode_of = |p: &std::path::Path| {
        std::fs::metadata(p)
            .expect("NEW: stat")
            .permissions()
            .mode()
            & 0o777
    };
    let dir = crate::test_support::tempdir().expect("NEW: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("NEW: fixture save");
    let parent = dir.path().join("new");
    let archive_dir = parent.join("archive");
    assert!(!parent.exists(), "NEW fixture: the parent dir is missing");

    rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect("NEW: rotation into a missing archive dir must succeed");
    assert_eq!(
        mode_of(&archive_dir),
        0o700,
        "NEW: the archive directory has 0700"
    );
    assert_eq!(
        mode_of(&parent),
        0o700,
        "NEW: the parent dir created with it has 0700"
    );
}

/// The owner BEFORE the rights, each condition by itself: own and 0700 is accepted, own and 0755
/// fails at the rights, and foreign fails at the owner, with 0700 as well as with 0755.
/// Fixture trap: "foreign" is the expected UID and not the folder, so the cell needs no root.
#[test]
fn archive_dir_check_names_the_owner_before_the_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("OWN: tempdir");
    let own = crate::cli_util::process_uid();
    let foreign = own.wrapping_add(1);
    let private = dir.path().join("private");
    let open = dir.path().join("open");
    for (path, mode) in [(&private, 0o700), (&open, 0o755)] {
        std::fs::create_dir(path).expect("OWN: create dir");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("OWN: chmod");
    }
    let verdict = |path: &std::path::Path, uid: u32| match verify_archive_dir(path, uid) {
        Ok(()) => "ok".to_string(),
        Err(RotateError::ArchiveDirSetup { msg }) => msg.as_str().to_string(),
        Err(other) => panic!("OWN: expected ArchiveDirSetup, got: {other}"),
    };
    let owner_fault = |path: &std::path::Path| {
        format!(
            "owned by uid {own}, expected uid {foreign} - the archive dir must belong to the \
             account that rotates (path: {})",
            path.display()
        )
    };
    let mode_fault = format!(
        "mode 0755, expected 0700 - restrict it to its owner with chmod 700 (path: {})",
        open.display()
    );
    let mut wrong = Vec::new();
    for (label, path, uid, want) in [
        ("own + 0700", &private, own, "ok".to_string()),
        ("own + 0755", &open, own, mode_fault),
        ("foreign + 0700", &private, foreign, owner_fault(&private)),
        ("foreign + 0755", &open, foreign, owner_fault(&open)),
    ] {
        let got = verdict(path.as_path(), uid);
        if got != want {
            wrong.push(format!("{label}: {got}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "OWN: the owner comes BEFORE the mode, violated: {wrong:?}"
    );
}

/// Only exactly 0700 is accepted: any other mode within 0o777 fails, a narrower one too.
#[test]
fn archive_dir_check_accepts_exactly_0700() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("BVA: tempdir");
    let own = crate::cli_util::process_uid();
    let probe = dir.path().join("probe");
    std::fs::create_dir(&probe).expect("BVA: create dir");
    let mut wrong = Vec::new();
    for mode in [
        0o700, 0o701, 0o710, 0o740, 0o750, 0o755, 0o770, 0o777, 0o600, 0o500, 0o300,
    ] {
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(mode))
            .expect("BVA: chmod");
        let verdict = verify_archive_dir(&probe, own);
        let fine = match (&verdict, mode == 0o700) {
            (Ok(()), true) => true,
            (Err(RotateError::ArchiveDirSetup { msg }), false) => {
                msg.as_str()
                    == format!(
                        "mode {mode:04o}, expected 0700 - restrict it to its owner with chmod \
                         700 (path: {})",
                        probe.display()
                    )
            }
            _ => false,
        };
        if !fine {
            wrong.push(format!("{mode:04o}: {verdict:?}"));
        }
    }
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700))
        .expect("BVA: restore 0700");
    assert!(wrong.is_empty(), "BVA: modes judged wrongly: {wrong:?}");
}
