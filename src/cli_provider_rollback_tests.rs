//! The rollback of a change of config and policy, and the backups it restores them from.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod rollback`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// `rollback_config_policy` records PROVIDER_ROLLBACK with all its fields (POLICY_SPEC_v11 §6.3).
/// Both files are restored, so it prints nothing.
#[test]
fn rollback_config_policy_emits_provider_rollback_with_strict_fields() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // The passphrase of `run_init`, which opens the root file with the key of the chain (I-45 (a)).
    let passphrase: &[u8] = crate::secret_store::tests::TEST_PASS;
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);

    backup_file(&config_path, crate::cli_util::MAX_CONFIG_TOML_BYTES).expect("backup config");
    backup_file(&policy_path, crate::cli_util::MAX_POLICY_JSON_BYTES).expect("backup policy");

    let hmac_key = crate::cli::test_helpers::derive_test_root(d, passphrase)
        .audit_hmac()
        .expect("derive must succeed");
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    // ⛔ This save WRITES, as the one of the command does, since the cell reads the record from the
    // disk after that.
    let mut persist = super::file_persist(&audit_path);
    super::rollback_config_policy(
        &super::ChangePaths::of(d),
        super::Touched {
            config: true,
            policy: true,
        },
        &mut audit,
        &mut persist,
        "uid:9999",
        &super::ChangeRecord::of_provider("gateway.add", "provider_added", "test-provider"),
        crate::audit::AuditReason::StoreFailed,
    );
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        Vec::<(crate::report::Stream, String)>::new(),
        "a rollback that restores both files reports nothing"
    );

    let verified = crate::audit::AuditStore::load_from_file(&audit_path, Some(&*hmac_key)).unwrap();

    // There is exactly 1 PROVIDER_ROLLBACK.
    let count = verified
        .records()
        .iter()
        .filter(|r| r.event_kind == "PROVIDER_ROLLBACK")
        .count();
    assert_eq!(
        count, 1,
        "exactly 1 PROVIDER_ROLLBACK per call of the helper"
    );

    let rollback = verified
        .records()
        .iter()
        .find(|r| r.event_kind == "PROVIDER_ROLLBACK")
        .expect("PROVIDER_ROLLBACK must be persisted in audit");

    assert_eq!(rollback.event_kind, "PROVIDER_ROLLBACK");
    assert_eq!(rollback.action, "gateway.add");
    assert_eq!(rollback.subject_id, "uid:9999");
    assert_eq!(rollback.decision, "error");
    assert_eq!(rollback.reason_code, "STORE_FAILED");
    assert_eq!(rollback.detail, "provider=test-provider");
    assert_eq!(rollback.resource_ref, "test-provider");
    assert_eq!(rollback.provider, "test-provider");
    assert_eq!(rollback.policy_hash, "none");
    assert_eq!(rollback.token_in, 0);
    assert_eq!(rollback.token_out, 0);
    assert_eq!(rollback.token_total, 0);
    assert_eq!(rollback.provider_model_id, "");
    assert!(
        rollback.tls_info.is_none(),
        "PROVIDER_ROLLBACK is an event without TLS"
    );
}

/// The same for another action ("gateway.remove") and another reason (POLICY_WRITE_FAILED), and
/// only the config was touched. It is restored, so nothing is printed.
#[test]
fn rollback_config_policy_remove_path_only_config_restored() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // The passphrase of `run_init`, which opens the root file with the key of the chain (I-45 (a)).
    let passphrase: &[u8] = crate::secret_store::tests::TEST_PASS;
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);

    backup_file(&config_path, crate::cli_util::MAX_CONFIG_TOML_BYTES).expect("backup config");

    let hmac_key = crate::cli::test_helpers::derive_test_root(d, passphrase)
        .audit_hmac()
        .expect("derive must succeed");
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    // ⛔ This save WRITES, as in the cell before.
    let mut persist = super::file_persist(&audit_path);
    super::rollback_config_policy(
        &super::ChangePaths::of(d),
        super::Touched {
            config: true,
            policy: false,
        },
        &mut audit,
        &mut persist,
        "uid:1234",
        &super::ChangeRecord::of_provider("gateway.remove", "provider_removed", "test-provider-rm"),
        crate::audit::AuditReason::PolicyWriteFailed,
    );
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        Vec::<(crate::report::Stream, String)>::new(),
        "a rollback that restores its file reports nothing"
    );

    let verified = crate::audit::AuditStore::load_from_file(&audit_path, Some(&*hmac_key)).unwrap();

    let count = verified
        .records()
        .iter()
        .filter(|r| r.event_kind == "PROVIDER_ROLLBACK")
        .count();
    assert_eq!(
        count, 1,
        "exactly 1 PROVIDER_ROLLBACK per call of the helper"
    );

    let rollback = verified
        .records()
        .iter()
        .find(|r| r.event_kind == "PROVIDER_ROLLBACK")
        .expect("PROVIDER_ROLLBACK must be persisted in audit");

    assert_eq!(rollback.event_kind, "PROVIDER_ROLLBACK");
    assert_eq!(rollback.action, "gateway.remove");
    assert_eq!(rollback.subject_id, "uid:1234");
    assert_eq!(rollback.decision, "error");
    assert_eq!(rollback.reason_code, "POLICY_WRITE_FAILED");
    assert_eq!(rollback.detail, "provider=test-provider-rm");
    assert_eq!(rollback.resource_ref, "test-provider-rm");
    assert_eq!(rollback.provider, "test-provider-rm");
    assert_eq!(rollback.policy_hash, "none");
    assert_eq!(rollback.token_in, 0);
    assert_eq!(rollback.token_out, 0);
    assert_eq!(rollback.token_total, 0);
    assert_eq!(rollback.provider_model_id, "");
    assert!(
        rollback.tls_info.is_none(),
        "PROVIDER_ROLLBACK is an event without TLS"
    );
}

/// If the file is restored and only the sync of the directory fails, the message does not point to
/// the `.bak`, which has become the file by the rename.
///
/// ⛔ Fixture: `test_support::with_unsyncable_dir` for the home.
#[test]
fn a_rollback_whose_directory_cannot_be_synced_reports_the_restored_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    let passphrase: &[u8] = crate::secret_store::tests::TEST_PASS;
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let mut bak = config_path.clone().into_os_string();
    bak.push(".bak");
    let bak = std::path::PathBuf::from(bak);
    let before = std::fs::read(&config_path).expect("fixture: config.toml");
    backup_file(&config_path, crate::cli_util::MAX_CONFIG_TOML_BYTES).expect("fixture: the backup");
    assert!(bak.exists(), "fixture: the backup exists");
    std::fs::write(&config_path, b"changed").expect("fixture: the change to roll back");

    let hmac_key = crate::cli::test_helpers::derive_test_root(d, passphrase)
        .audit_hmac()
        .expect("fixture: the key");
    let mut audit = crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key)
        .expect("fixture: the chain");
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);
    let mut persist = super::file_persist(&audit_path);

    crate::test_support::with_unsyncable_dir(d, || {
        super::rollback_config_policy(
            &super::ChangePaths::of(d),
            super::Touched {
                config: true,
                policy: false,
            },
            &mut audit,
            &mut persist,
            "uid:9999",
            &super::ChangeRecord::of_provider("gateway.add", "provider_added", "test-provider"),
            crate::audit::AuditReason::StoreFailed,
        )
    });

    assert_eq!(
        std::fs::read(&config_path).expect("config.toml"),
        before,
        "the file is restored"
    );
    assert!(!bak.exists(), "the backup is renamed into the file");
    let lines = lines.lock().expect("fixture: collector lock");
    let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        *lines,
        [
            (
                crate::report::Stream::Stderr,
                format!("warning: config restored, directory sync failed: {eacces}")
            ),
            (
                crate::report::Stream::Stderr,
                format!(
                    "CRITICAL: rollback record: audit chain written, not completed: I/O error: \
                     fsync dir failed: {eacces}"
                )
            ),
        ],
        "the restored file is named without a manual restore"
    );
}

/// If the directory cannot be synced after the records of the egress are saved, ONE warning names
/// the unfinished save, and the records are in the file.
#[test]
fn persist_after_egress_names_an_unfinished_save() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(crate::cli_util::AUDIT_FILE);
    let key = [7u8; 32];
    let mut audit = crate::audit::KeyedChain::new(&key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::NetEgressDeny,
            policy_hash: "ph",
            subject_id: "uid:9999",
            action: "net.egress.request",
            decision: crate::audit::AuditDecision::Deny,
            reason_code: crate::audit::AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: a record of the egress");

    let ((), lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| super::persist_after_egress(&mut audit, &path))
    });

    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            format!(
                "warning: egress records: audit chain written, not completed: I/O error: fsync \
                 dir failed: {}",
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )]
    );
    assert_eq!(
        crate::audit::AuditStore::load_from_file(&path, Some(&key))
            .expect("the chain loads")
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["NET_EGRESS_DENY"],
        "the records are in the file"
    );
}

/// If the rename of the `.bak` fails, the file and the `.bak` stay as they are: the message names
/// how to restore it by hand from the `.bak`, and the rollback counts as incomplete, for the policy
/// and for the config. A file that the operation did not touch is not restored, also not from a
/// `.bak` that is next to it.
///
/// ⛔ Fixture: one file is touched in each case, the policy as by `pin` and the config as after a
/// write that failed. A directory is in its place, so the rename to it fails with `EISDIR`, and
/// next to the other file there is an old `.bak`.
#[test]
fn a_rollback_whose_rename_fails_names_the_manual_restore() {
    let (config_file, policy_file) = (crate::cli_util::CONFIG_FILE, crate::cli_util::POLICY_FILE);
    for (label, failing, max_bytes, other, touched, record, reason) in [
        (
            "policy",
            policy_file,
            crate::cli_util::MAX_POLICY_JSON_BYTES,
            config_file,
            super::Touched {
                config: false,
                policy: true,
            },
            super::ChangeRecord::of_provider("gateway.pin", "cert_pin_added", "test-provider"),
            crate::audit::AuditReason::AnchorFailed,
        ),
        (
            "config",
            config_file,
            crate::cli_util::MAX_CONFIG_TOML_BYTES,
            policy_file,
            super::Touched {
                config: true,
                policy: false,
            },
            super::ChangeRecord::of_provider("gateway.add", "provider_added", "test-provider"),
            crate::audit::AuditReason::ConfigWriteFailed,
        ),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        run_init(d);

        let passphrase: &[u8] = crate::secret_store::tests::TEST_PASS;
        let audit_path = d.join(crate::cli_util::AUDIT_FILE);
        let failing_path = d.join(failing);
        let other_path = d.join(other);
        let mut bak = failing_path.clone().into_os_string();
        bak.push(".bak");
        let bak = std::path::PathBuf::from(bak);
        backup_file(&failing_path, max_bytes).expect("fixture: the backup");
        std::fs::remove_file(&failing_path).expect("fixture: the file goes");
        std::fs::create_dir(&failing_path).expect("fixture: a directory at the file");
        let mut stale = other_path.clone().into_os_string();
        stale.push(".bak");
        std::fs::write(&stale, b"stale").expect("fixture: a stale backup of the other file");
        let other_before = std::fs::read(&other_path).expect("fixture: the other file");

        let hmac_key = crate::cli::test_helpers::derive_test_root(d, passphrase)
            .audit_hmac()
            .expect("fixture: the key");
        let mut audit = crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key)
            .expect("fixture: the chain");
        let (sink, lines) = crate::report::collector();
        audit.set_output(sink);
        let mut persist = super::file_persist(&audit_path);

        super::rollback_config_policy(
            &super::ChangePaths::of(d),
            touched,
            &mut audit,
            &mut persist,
            "uid:9999",
            &record,
            reason,
        );

        assert!(bak.exists(), "{label}: the backup stays");
        assert_eq!(
            std::fs::read(&other_path).expect("the other file"),
            other_before,
            "{label}: the file the operation did not touch stays"
        );
        let shown = crate::sanitize::sanitize_path_display(&failing_path);
        let lines = lines.lock().expect("fixture: collector lock");
        assert_eq!(
            *lines,
            [
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "CRITICAL: {label} rollback failed: {}",
                        std::io::Error::from_raw_os_error(libc::EISDIR)
                    )
                ),
                (
                    crate::report::Stream::Stderr,
                    format!("  manual restore: cp {shown}.bak {shown}")
                ),
                (
                    crate::report::Stream::Stderr,
                    "CRITICAL: automatic rollback incomplete — check .bak files manually"
                        .to_string()
                ),
            ],
            "{label}: the failed rename names the manual restore"
        );
    }
}

// -- Making and restoring a backup --

/// T5: `backup_path` appends ".bak", so "config.toml" gives "config.toml.bak"; `with_extension`
/// would REPLACE the extension.
#[test]
fn t5_backup_path_appends_not_replaces_extension() {
    let p = std::path::Path::new("/tmp/config.toml");
    let bak = backup_path(p);
    assert_eq!(
        bak,
        std::path::Path::new("/tmp/config.toml.bak"),
        "backup_path must APPEND .bak, not replace the extension"
    );

    // What `with_extension` would give.
    let wrong = p.with_extension("bak");
    assert_eq!(
        wrong,
        std::path::Path::new("/tmp/config.bak"),
        "with_extension replaces the extension: WRONG for this purpose"
    );
    assert_ne!(bak, wrong);

    // The same for .json.
    let p2 = std::path::Path::new("/tmp/policy.json");
    assert_eq!(
        backup_path(p2),
        std::path::Path::new("/tmp/policy.json.bak")
    );
}

/// T6: `backup_file` makes a copy with the same content and the mode 0600, and the original stays.
/// For a file that does not exist it is an `Err` (fail-closed).
#[test]
fn t6_backup_file_content_permissions_original_intact() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("config.toml");
    let data = b"[providers]\nname = \"anthropic\"\n";

    // The original, with the mode 0600.
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let mut f = opts.open(&target).unwrap();
        f.write_all(data).unwrap();
    }

    backup_file(&target, crate::cli_util::MAX_CONFIG_TOML_BYTES).unwrap();

    let bak = backup_path(&target);

    // The same content.
    let bak_content = std::fs::read(&bak).unwrap();
    assert_eq!(
        bak_content, data,
        "the content of the backup must be identical"
    );

    // The mode 0600.
    let mode = std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the backup must have 0600, was: {mode:o}");

    // The original is still there.
    assert!(target.exists(), "the original must exist after the backup");
    let orig = std::fs::read(&target).unwrap();
    assert_eq!(orig, data, "the content of the original must not change");

    // A file that does not exist.
    let missing = dir.path().join("nope.toml");
    assert!(
        backup_file(&missing, crate::cli_util::MAX_CONFIG_TOML_BYTES).is_err(),
        "a backup of a file that does not exist must be Err"
    );
}

/// If somebody has put a FIFO in the place of the file, the backup is refused WITHOUT waiting.
///
/// `std::fs::copy` would HANG here, since `open(2)` does not return for a FIFO that nobody writes
/// to; so the cell has a time limit.
#[test]
fn backup_file_rejects_fifo_without_hanging() {
    use std::os::unix::ffi::OsStrExt;
    let dir = crate::test_support::tempdir().unwrap();
    let fifo = dir.path().join("config.toml");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid string with a NUL at its end and lives until after the call; std has
    // no mkfifo. The result is checked at once.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo must succeed in tempdir");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(backup_file(&fifo, crate::cli_util::MAX_CONFIG_TOML_BYTES).is_err())
            .expect("the cell waits");
    });
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(is_err) => assert!(is_err, "a FIFO as the source of a backup must give Err"),
        Err(_) => panic!("backup_file HUNG on a FIFO: it copies like fs::copy again"),
    }
}

/// A file above `max_bytes` is refused and not copied without a limit, and no part of a backup is
/// left.
#[test]
fn backup_file_rejects_oversized_source() {
    let dir = crate::test_support::tempdir().unwrap();
    let big = dir.path().join("policy.json");
    std::fs::write(&big, vec![b'x'; 101]).unwrap();
    assert!(
        backup_file(&big, 100).is_err(),
        "a source above the cap must be rejected"
    );
    assert!(
        !backup_path(&big).exists(),
        "a rejection must leave no partial backup behind"
    );
}

/// T7: `restore_backup` renames the `.bak` to the file, so the content is back and the `.bak` is
/// gone. Without a `.bak` it is an `Err` (fail-closed).
#[test]
fn t7_restore_backup_renames_and_removes_bak() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("policy.json");
    let bak = backup_path(&target);

    // The `.bak` has the old content.
    std::fs::write(&bak, b"OLD_CONTENT").unwrap();
    // The file has the new one.
    std::fs::write(&target, b"NEW_CONTENT").unwrap();

    restore_backup(&target).unwrap();

    // The file has the old content again.
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"OLD_CONTENT",
        "restore must bring the content of .bak back"
    );

    // The `.bak` is gone.
    assert!(
        !bak.exists(),
        ".bak must be gone after the restore (rename)"
    );

    // Without a `.bak`.
    assert!(
        restore_backup(&target).is_err(),
        "restore without .bak must be Err (fail-closed)"
    );
}

/// T8: `cleanup_backup` removes the `.bak`, and a second call without one is no error.
#[test]
fn t8_cleanup_backup_removes_and_is_idempotent() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("config.toml");
    let bak = backup_path(&target);

    std::fs::write(&bak, b"backup-data").unwrap();
    assert!(bak.exists(), "precondition: .bak exists");

    cleanup_backup(&target);
    assert!(!bak.exists(), ".bak must be gone after the cleanup");

    // Once more.
    cleanup_backup(&target);
}

/// If `cleanup_backup` cannot remove a `.bak`, the next backup fails with the cause; the original
/// stays, and no temp file is left.
///
/// ⛔ Fixture: the `.bak` is a directory with content; the expected kind of the error comes from a
/// `rename` of a file to that directory.
#[test]
fn a_backup_entry_cleanup_cannot_remove_fails_the_next_backup() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("config.toml");
    std::fs::write(&target, b"original").expect("fixture: the original");
    let bak = dir.path().join("config.toml.bak");
    std::fs::create_dir(&bak).expect("fixture: the backup path as a directory");
    std::fs::write(bak.join("entry"), b"x").expect("fixture: content in it");
    let probe = dir.path().join("probe");
    std::fs::write(&probe, b"p").expect("fixture: a file to rename");
    let cause = crate::persist::rename(&probe, &bak).expect_err("fixture: it resists a rename");
    std::fs::remove_file(&probe).expect("fixture: the probe is removed");

    cleanup_backup(&target);
    let err = backup_file(&target, 1024).expect_err("the next backup fails");

    assert_eq!(err.kind(), cause.kind(), "{err}");
    assert_eq!(
        std::fs::read(&target).expect("the original reads"),
        b"original"
    );
    assert_eq!(
        crate::test_support::entry_names(dir.path()),
        ["config.toml", "config.toml.bak"],
        "no tmp remains"
    );
}

/// If the directory cannot be synced after the backup, the backup fails with the kind of the cause
/// and a message that says it was written; the `.bak` is there, and the original stays.
///
/// ⛔ Fixture: `test_support::with_unsyncable_dir`.
#[test]
fn a_backup_whose_directory_cannot_be_synced_fails_naming_the_written_backup() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let target = sub.join("config.toml");
    std::fs::write(&target, b"original").expect("fixture: the original");

    let result = crate::test_support::with_unsyncable_dir(&sub, || backup_file(&target, 1024));

    let err = result.expect_err("the backup fails");
    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(err.kind(), cause.kind(), "{err}");
    assert_eq!(
        err.to_string(),
        format!("written, directory sync failed: {cause}")
    );
    assert_eq!(
        std::fs::read(sub.join("config.toml.bak")).expect("the backup reads"),
        b"original"
    );
    assert_eq!(
        std::fs::read(&target).expect("the original reads"),
        b"original"
    );
}

/// T9: the way of a change that fails: `backup_file` makes a copy, `atomic_write` overwrites the
/// file, and `restore_backup` brings the original back.
#[test]
fn t9_backup_restore_roundtrip_simulates_rollback() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("data.json");
    let old = b"OLD_CRITICAL_DATA";
    let new = b"NEW_FAILED_DATA";

    // The original.
    crate::persist::atomic_write(&target, old).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), old);

    // The backup.
    backup_file(&target, crate::cli_util::MAX_CONFIG_TOML_BYTES).unwrap();

    // The file is overwritten.
    crate::persist::atomic_write(&target, new).unwrap();
    // It has the new content.
    assert_eq!(
        std::fs::read(&target).unwrap(),
        new,
        "precondition: the original was overwritten"
    );

    // The rollback.
    restore_backup(&target).unwrap();
    assert_eq!(
        std::fs::read(&target).unwrap(),
        old,
        "after the restore the original must be back"
    );

    // The `.bak` is gone.
    let bak = backup_path(&target);
    assert!(!bak.exists(), ".bak must be gone after the restore");
}
