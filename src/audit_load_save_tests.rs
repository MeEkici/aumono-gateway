//! Loading and saving the chain: a missing file is an empty chain; loading refuses foreign JSON, an
//! unknown or missing field and a changed record; a failed save leaves no temp file behind, and the
//! file has the mode 0600.
//! Included via `#[path]` in `audit_tests.rs` (`mod load_save`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── Loading and saving ────────────────────────────────────────

#[test]
fn load_nonexistent_returns_empty() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    let store = AuditStore::load_from_file(&path, None).unwrap();
    assert!(store.is_empty());
    assert!(store.verify_chain().is_ok());
}

#[test]
fn save_and_load_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "hash1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "hash1"))
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    let loaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(loaded.len(), 3);
    assert!(loaded.verify_chain().is_ok());
    assert_eq!(loaded.records()[0].event_kind, "POLICY_ACTIVATED");
    assert_eq!(loaded.records()[2].event_kind, "POLICY_ALLOW");
}

#[test]
fn load_corrupted_json_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    std::fs::write(&path, "not valid json!!!").unwrap();

    let err = AuditStore::load_from_file(&path, None).unwrap_err();
    assert!(matches!(err, AuditError::IoError(_)));
}

#[test]
fn load_tampered_chain_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "hash1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "hash1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Tamper with the file: change `event_kind` in the first record.
    let data = std::fs::read_to_string(&path).unwrap();
    let tampered = data.replace("EVENT_A", "TAMPERED");
    std::fs::write(&path, tampered).unwrap();

    let err = AuditStore::load_from_file(&path, None).unwrap_err();
    assert!(matches!(err, AuditError::RecordHashMismatch { seq: 0 }));
}

// ── I/O errors of a save ───────────────────────────────────

/// If saving cannot create the missing file, the disk stays unchanged, and the merge reports
/// `Unwritten`.
/// Fixture trap: the lock file must be there before the directory becomes read-only, or taking the
/// lock already fails.
#[test]
fn save_to_readonly_dir_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");

    std::fs::write(path.with_extension("json.lock"), b"").expect("fixture: the lock file");
    // A read-only directory: writing fails.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

    let result = store.merge_and_save(&path);
    // Before the checks: the rights return, or removing the temp directory would fail.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EACCES).to_string()
        ))),
        "a read-only directory refuses the temporary file"
    );
    assert!(!path.exists(), "the file stays absent");
}

/// tmp file must not remain after save_to_file failure.
#[test]
fn save_to_file_cleans_tmp_on_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    let tmp_entries = || -> Vec<String> {
        std::fs::read_dir(dir.path())
            .expect("the directory reads")
            .map(|entry| {
                entry
                    .expect("an entry reads")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with("audit.json.tmp"))
            .collect()
    };

    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");

    // Make dir read-only → create tmp fails → tmp must not remain
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o444)).unwrap();
    let saved = store.save_to_file(&path);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        saved,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EACCES).to_string()
        ))),
        "a read-only dir fails the save"
    );
    assert_eq!(
        tmp_entries(),
        Vec::<String>::new(),
        "tmp file must not remain after error"
    );

    // Now test rename failure: create tmp successfully, then block rename
    // by creating target as a directory (rename file→dir fails on Linux)
    std::fs::create_dir_all(&path).unwrap();
    let result = store.save_to_file(&path);
    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::IoError(
            std::io::Error::from_raw_os_error(libc::EISDIR).to_string()
        ))),
        "rename to dir must fail"
    );
    assert_eq!(
        tmp_entries(),
        Vec::<String>::new(),
        "tmp file must be cleaned up after rename failure"
    );

    // Cleanup: remove dir so tempdir drop works
    std::fs::remove_dir_all(&path).unwrap();
}

/// audit.json must be created with 0600 permissions (not umask-default).
#[test]
fn save_to_file_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "hash1"))
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    let meta = std::fs::metadata(&path).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "audit.json must be 0600, got {mode:o}");
}

// ── The JSONL format ────────────────────────────────────────

#[test]
fn save_produces_jsonl_not_array() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    let data = std::fs::read_to_string(&path).unwrap();
    // JSONL: no '[' at the beginning, every line is a JSON object of its own.
    assert!(
        !data.trim_start().starts_with('['),
        "save_to_file must produce JSONL, not JSON array"
    );
    let lines: Vec<&str> = data.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2, "2 records = 2 lines");
    // Every line parses by itself.
    for (i, line) in lines.iter().enumerate() {
        let _: AuditRecord = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line {i} must be valid JSON: {e}"));
    }
}

/// A file that is a JSON array is a read error at line 1, indented or compact.
#[test]
fn load_rejects_a_json_array_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    for (label, data) in [
        (
            "pretty",
            serde_json::to_string_pretty(&store.records).unwrap(),
        ),
        ("compact", serde_json::to_string(&store.records).unwrap()),
    ] {
        assert!(
            data.starts_with('['),
            "fixture {label}: the file must be a JSON array"
        );
        std::fs::write(&path, &data).unwrap();
        assert_eq!(
            AuditStore::load_from_file(&path, None).unwrap_err(),
            AuditError::IoError(
                "JSONL parse failed at line 1: invalid type: sequence, expected a map of named \
                 fields at line 1 column 0"
                    .to_string()
            ),
            "{label}"
        );
    }
}

#[test]
fn jsonl_empty_lines_skipped() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Insert empty lines.
    let data = std::fs::read_to_string(&path).unwrap();
    let with_blanks = format!("\n{}\n\n", data.trim());
    std::fs::write(&path, with_blanks).unwrap();

    let loaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded.verify_chain().is_ok());
}

/// A record with a field that `AuditRecord` does not know is a read error at its line
/// (`deny_unknown_fields`).
#[test]
fn load_rejects_a_record_with_an_injected_field() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let json_with_extra = r#"{"seq":0,"ts":"2026-01-01T00:00:00Z","event_kind":"TEST","policy_hash":"h","subject_id":"","process_pid":0,"action":"","decision":"","reason_code":"","detail":"","resource_ref":"","provider":"","provider_model_id":"","token_in":0,"token_out":0,"token_total":0,"prev_hash":"","record_hash":"","record_hmac":"","hmac_present":false,"injected_field":"malicious"}"#;
    std::fs::write(&path, format!("{json_with_extra}\n")).unwrap();

    assert_eq!(
        AuditStore::load_from_file(&path, None).unwrap_err(),
        AuditError::IoError(format!(
            "JSONL parse failed at line 1: {}",
            unknown_field_cause(json_with_extra, "injected_field")
        ))
    );
}

/// A record without the required field `process_pid` is a read error at its line.
#[test]
fn load_rejects_a_record_without_process_pid() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let without_pid = r#"{"seq":0,"ts":"2026-01-01T00:00:00Z","event_kind":"TEST","policy_hash":"h","subject_id":"","action":"","decision":"","reason_code":"","detail":"","resource_ref":"","provider":"","provider_model_id":"","token_in":0,"token_out":0,"token_total":0,"prev_hash":"","record_hash":"","record_hmac":""}"#;
    std::fs::write(&path, format!("{without_pid}\n")).unwrap();

    assert_eq!(
        AuditStore::load_from_file(&path, None).unwrap_err(),
        AuditError::IoError(format!(
            "JSONL parse failed at line 1: missing field `process_pid` at line 1 column {}",
            without_pid.len()
        ))
    );
}

#[test]
fn jsonl_invalid_line_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Append a broken line.
    let mut data = std::fs::read_to_string(&path).unwrap();
    let broken = "{\"broken\": true}";
    data.push_str(&format!("{broken}\n"));
    std::fs::write(&path, data).unwrap();

    assert_eq!(
        AuditStore::load_from_file(&path, None).unwrap_err(),
        AuditError::IoError(format!(
            "JSONL parse failed at line 2: {}",
            unknown_field_cause(broken, "broken")
        ))
    );
}
