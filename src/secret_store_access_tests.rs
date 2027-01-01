//! Storing, loading, deleting and listing: value, counter, records, lock and mode of the file, and
//! the key of a provider for the daemon.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod access`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- FileSecretStore (§12) --

#[test]
fn roundtrip_store_load() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();
    let value = SecretValue::new("sk-secret-123".to_string());

    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_string(), "sk-secret-123".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    // Manually add audit event so counter check works
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "API_KEY",
    )
    .expect("test: unexpected audit error");

    let loaded = store
        .load("API_KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    assert_eq!(loaded.value().expose(), value.expose());
}

#[test]
fn a_wrong_key_fails_the_load_closed() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    // Two DIFFERENT keys: the cell depends on the second one not decrypting the file.
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let err = store
        .load(
            "KEY",
            &StoreKey::for_test([0xa5; 32]),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
    // The failure is booked (§8).
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_DECRYPT_FAIL"),
        "DECRYPT_FAIL audit event must be emitted on a wrong key"
    );
}

#[test]
fn delete_removes_secret() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    store
        .delete("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    let gone = store.load("KEY", &key, &mut audit, TEST_SUBJECT_ID);
    assert_eq!(refusal(gone), "secret 'KEY' not found");
}

#[test]
fn delete_preserves_others() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "val-a".to_string());
    secrets.insert("B".to_string(), "val-b".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "A",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    store
        .delete("A", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    let loaded = store.load("B", &key, &mut audit, TEST_SUBJECT_ID).unwrap();
    assert_eq!(loaded.value().expose(), "val-b");
}

#[test]
fn delete_increments_counter() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    store
        .delete("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();

    // Counter should have incremented to 2
    let header = read_header_only(&dir.path().join(SECRET_STORE_FILE)).unwrap();
    assert_eq!(header.counter, 2);

    // Audit should contain DELETE with counter 2
    let last = audit.records().last().unwrap();
    assert_eq!(last.event_kind, "SECRET_STORE_DELETE");
    assert_eq!(last.detail, "ss_counter:2");
}

#[test]
fn audit_no_secret_value() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();
    let secret_val = "super-secret-value-12345";

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), secret_val.to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    store
        .load("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .map(drop)
        .expect("the load runs its path");
    store
        .delete("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .expect("the delete runs its path");

    // No audit record should contain the secret value
    for record in audit.records() {
        assert!(
            !record.detail.contains(secret_val),
            "secret value leaked in detail: {}",
            record.detail
        );
        assert!(
            !record.resource_ref.contains(secret_val),
            "secret value leaked in resource_ref"
        );
    }
}

#[test]
fn audit_events_emitted() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    store
        .load("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .map(drop)
        .expect("the load succeeds");
    let read_event = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_READ");
    assert!(read_event.is_some(), "SECRET_STORE_READ event missing");
}

#[test]
fn load_emits_read_audit_event_in_memory() {
    // load() does not save the chain: the event goes into the store that the caller hands in, and
    // saving is left to the caller.
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    let _ = store
        .load("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();

    // The event is in memory …
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_READ"),
        "SECRET_STORE_READ must be in in-memory audit after load()"
    );
    // … and not on disk.
    let reloaded =
        AuditStore::load_from_file(&dir.path().join("audit.json"), Some(&TEST_CHAIN_KEY)).unwrap();
    assert!(
        !reloaded
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_READ"),
        "load() must NOT save to disk (F1: would destroy audit in daemon context)"
    );
}

/// `load()` leaves the chain on disk as it is, as the daemon needs it:
/// 1. the daemon saves 20 records;
/// 2. the CLI appends 3 more (23 on disk);
/// 3. the daemon loads a secret with its shared chain: the READ event stays in memory, and there
///    are still 23 records on disk.
///
/// FIXTURE TRAP: the store that is handed in MUST hold the chain. A fresh one has no anchor against
/// a rollback, so `load` would end there, and the cell would say nothing about the disk.
#[test]
fn f1_daemon_simulation_load_does_not_destroy_audit_history() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join("audit.json");

    // Step 1: the daemon has 20 records and saves them.
    let mut daemon_audit = KeyedChain::new(&TEST_CHAIN_KEY);
    for i in 0..20 {
        emit_secret_audit(
            &mut daemon_audit,
            TEST_SUBJECT_ID,
            EventKind::PolicyAllow,
            &format!("req:{i}"),
            "",
        )
        .expect("test: unexpected audit error");
    }
    daemon_audit.save_to_file(&audit_path).unwrap();
    let disk_before = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).unwrap();
    assert_eq!(disk_before.len(), 20);

    // Step 2: the CLI appends 3 records.
    let mut cli_audit = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).unwrap();
    emit_secret_audit(
        &mut cli_audit,
        TEST_SUBJECT_ID,
        EventKind::KillSwitchTriggered,
        "switch",
        "",
    )
    .expect("test: unexpected audit error");
    emit_secret_audit(
        &mut cli_audit,
        TEST_SUBJECT_ID,
        EventKind::KillSwitchArmed,
        "armed",
        "",
    )
    .expect("test: unexpected audit error");
    emit_secret_audit(
        &mut cli_audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    cli_audit.save_to_file(&audit_path).unwrap();
    let disk_after_cli = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).unwrap();
    assert_eq!(disk_after_cli.len(), 23);

    // Step 3: the daemon loads with its shared chain.
    let store = FileSecretStore::new(dir.path());
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let mut shared_audit =
        KeyedChain::load_without_tail_anchor(&audit_path, &TEST_CHAIN_KEY).unwrap();
    assert_eq!(
        shared_audit.len(),
        23,
        "setup: the shared store has the whole history"
    );
    assert_eq!(
        shared_audit.last_secret_store_counter(),
        Ok(Some(1)),
        "setup: the anchor MUST come from the chain: without it the test would check the branch of \
         the rollback and not that the disk is untouched"
    );

    let _ = store
        .load("KEY", &key, &mut shared_audit, TEST_SUBJECT_ID)
        .unwrap();
    assert_eq!(
        shared_audit.len(),
        24,
        "the READ event MUST go into the store in RAM"
    );

    // The disk is unchanged: 23 records, not 24.
    let disk_after_load = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).unwrap();
    assert_eq!(
        disk_after_load.len(),
        23,
        "the disk must have 23 records, not {}: load() must NOT write to the disk",
        disk_after_load.len()
    );
    disk_after_load.verify_chain().unwrap();
}

#[test]
fn list_names_persists_read_audit_event() {
    // list_names() must persist SECRET_STORE_READ to disk
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    let _ = store.list_names(&key, &mut audit, TEST_SUBJECT_ID).unwrap();

    let reloaded =
        AuditStore::load_from_file(&dir.path().join("audit.json"), Some(&TEST_CHAIN_KEY)).unwrap();
    assert!(
        reloaded
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_READ"),
        "SECRET_STORE_READ must be persisted to disk after list_names()"
    );
}

/// The counter is read from a `detail` of exactly `ss_counter:N`, and from ALL FOUR kinds that
/// carry the anchor (§5.6, §6.2 point 3).
///
/// FIXTURE TRAP: each kind has its OWN chain. In a shared one the highest counter alone would give
/// the result, and the cell would say nothing about the other kinds.
#[test]
fn audit_counter_format() {
    for (i, kind) in [
        EventKind::SecretStoreWrite,
        EventKind::SecretStoreDelete,
        EventKind::SecretStoreRecoveryGap,
        EventKind::SecretStoreReanchored,
    ]
    .into_iter()
    .enumerate()
    {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let counter = 7 + i as u64;
        emit_secret_audit(
            &mut audit,
            TEST_SUBJECT_ID,
            kind,
            &format!("ss_counter:{counter}"),
            "KEY",
        )
        .expect("test: unexpected audit error");
        assert_eq!(
            audit.last_secret_store_counter(),
            Ok(Some(counter)),
            "{} MUST carry the anchor (§6.2 point 3)",
            kind.as_str()
        );
    }
}

#[test]
fn missing_file_no_audit_empty_store() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let names = store
        .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    assert!(names.is_empty());
}

#[test]
fn counter_overflow_fail_closed() {
    // Counter at u64::MAX → store() must fail with CounterOverflow
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    // Create file with counter = u64::MAX
    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, u64::MAX).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        &format!("ss_counter:{}", u64::MAX),
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();

    // store() tries checked_add(1) on u64::MAX → overflow → fail-closed
    let value = SecretValue::new("new-val".to_string());
    let err = store
        .store("OTHER", &value, &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(
        matches!(err, SecretStoreError::CounterOverflow),
        "expected CounterOverflow, got: {err:?}"
    );

    // delete() also tries checked_add(1) → same overflow
    let err2 = store
        .delete("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(
        matches!(err2, SecretStoreError::CounterOverflow),
        "expected CounterOverflow on delete, got: {err2:?}"
    );
}

/// A lock that someone else holds says so; the text has the class `lock:`.
#[test]
fn a_held_store_lock_names_itself() {
    let dir = crate::test_support::tempdir().unwrap();
    let file_path = dir.path().join(SECRET_STORE_FILE);
    let _held = acquire_lock(&file_path).unwrap();
    assert_eq!(refusal(acquire_lock(&file_path)), LOCK_HELD);
}

/// store() takes the lock BEFORE it reads the file: if someone else holds it, store() ends at the
/// lock.
/// Fixture trap: the chain has no anchor, so a store() that read first would end as
/// `RollbackDetected`; with an anchor both orders would end at the lock.
#[test]
fn store_lock_covers_read_modify_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    // Create initial store
    let mut secrets = BTreeMap::new();
    secrets.insert("K".to_string(), "V".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    // Hold external lock
    let file_path = dir.path().join(SECRET_STORE_FILE);
    let _ext_lock = acquire_lock(&file_path).unwrap();

    // The empty chain is the trap above.
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let result = store.store(
        "NEW",
        &SecretValue::new("val".into()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    );
    assert_eq!(refusal(result), LOCK_HELD);
}

/// delete() takes the lock BEFORE it reads the file, with the same fixture trap as
/// `store_lock_covers_read_modify_write`.
#[test]
fn delete_lock_covers_read_modify_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("K".to_string(), "V".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let file_path = dir.path().join(SECRET_STORE_FILE);
    let _ext_lock = acquire_lock(&file_path).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let result = store.delete("K", &key, &mut audit, TEST_SUBJECT_ID);
    assert_eq!(refusal(result), LOCK_HELD);
}

/// If the lock file cannot be created, there is no lock.
#[test]
fn lock_failure_fail_closed() {
    let dir = crate::test_support::tempdir().unwrap();
    let file_path = dir.path().join("missing").join(SECRET_STORE_FILE);
    assert_eq!(
        refusal(acquire_lock(&file_path)),
        format!(
            "lock: cannot open secrets.gwss.lock: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
}

/// What is no regular file in the place of the lock file is refused at once and named; where a
/// symlink leads, nothing appears and nothing changes.
/// Fixture trap: an open that waits at a FIFO never returns; `without_hanging` ends the cell then.
#[test]
fn the_store_lock_refuses_what_is_no_regular_file() {
    use crate::persist::tests::{beside, no_regular_file, without_hanging, NO_REGULAR_FILES};
    for (what, put) in NO_REGULAR_FILES {
        let dir = crate::test_support::tempdir().unwrap();
        let file_path = dir.path().join(SECRET_STORE_FILE);
        let lock_file = lock_path(&file_path);
        put(&lock_file);
        let target_before = std::fs::read(beside(&lock_file)).ok();

        let refused = without_hanging(what, move || refusal(acquire_lock(&file_path)));

        let reason = no_regular_file(&lock_file);
        assert_eq!(
            refused,
            format!("lock: cannot open secrets.gwss.lock: {reason}"),
            "{what}"
        );
        assert_eq!(
            std::fs::read(beside(&lock_file)).ok(),
            target_before,
            "{what}: the target of a symlink stays"
        );
    }
}

#[test]
fn secret_file_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let meta = std::fs::metadata(dir.path().join(SECRET_STORE_FILE)).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secrets.gwss must be 0600, got {mode:o}");
}

#[test]
fn lock_file_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let file_path = dir.path().join(SECRET_STORE_FILE);
    let _lock = acquire_lock(&file_path).unwrap();

    let lock_path = file_path.with_extension("gwss.lock");
    let meta = std::fs::metadata(&lock_path).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "lock file must be 0600, got {mode:o}");
}

/// `SECRET_STORE_READ` says how the load REALLY ended, as `SECRET_STORE_SPEC` §8 demands.
///
/// Fixture trap: the file decrypts, and ONLY the entry is missing. An "ok" would then be about the
/// FILE, and the operator would see "ok" next to a failure.
#[test]
fn load_missing_entry_must_not_report_ok() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let val = SecretValue::new("v".to_string());
    store
        .store("present", &val, &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("precondition: an entry must exist");

    let before = audit.len();
    let absent = store.load("absent", &test_key(), &mut audit, TEST_SUBJECT_ID);
    assert_eq!(refusal(absent), "secret 'absent' not found");

    let [read] = &audit.records()[before..] else {
        panic!("one record of the load: {:?}", audit.records());
    };
    assert_secret_store_audit_schema(
        read,
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_READ",
            detail: "not_found",
            resource_ref: "absent",
        },
    );
}

/// What is in `sink`: kind, detail and name of each event.
fn buffered(sink: &RequestBuffer) -> Vec<(&str, &str, &str)> {
    sink.events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.detail.as_str(),
                r.resource_ref.as_str(),
            )
        })
        .collect()
}

/// `load_provider_secret` keeps the source of the anchor and the sink of the events apart. (a) The
/// anchor is in the chain, the sink is empty: the load succeeds, the READ goes into the SINK, and
/// the chain stays as it is. (b) The chain is EMPTY, the sink has an anchor: `RollbackDetected`.
/// The sink NEVER counts as an anchor, or an event in the buffer of a request could take the place
/// of the anchor in the chain (§5.6).
#[test]
fn load_provider_secret_reads_anchor_from_chain_and_writes_events_to_sink() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store_provider_secret(
            "anthropic",
            &SecretValue::new("sk-1".to_string()),
            &test_key(),
            &mut chain,
            TEST_SUBJECT_ID,
        )
        .expect("precondition: the secret of the provider is stored (anchor in the chain)");
    assert_eq!(
        chain.last_secret_store_counter(),
        Ok(Some(1)),
        "fixture: the chain has the anchor"
    );
    let chain_len = chain.len();

    // (a) The anchor from the chain, the events into the sink.
    let mut sink = RequestBuffer::new();
    let value = store
        .load_provider_secret("anthropic", &test_key(), &chain, &mut sink, TEST_SUBJECT_ID)
        .expect("(a) the load with an anchor in the chain must succeed");
    assert_eq!(value.value().expose(), "sk-1");
    assert_eq!(
        chain.len(),
        chain_len,
        "(a) the chain gets NO event of the load"
    );
    assert_eq!(
        buffered(&sink),
        [("SECRET_STORE_READ", "ok", "anthropic-api-key")],
        "(a) the READ gets into the sink"
    );

    // (b) The sink has the anchor, and the chain does not: a rollback, fail-closed.
    let empty_chain = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut sink_with_anchor = RequestBuffer::new();
    let Ok(()) = emit_secret_audit(
        &mut sink_with_anchor,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "anthropic-api-key",
    );
    let result = store.load_provider_secret(
        "anthropic",
        &test_key(),
        &empty_chain,
        &mut sink_with_anchor,
        TEST_SUBJECT_ID,
    );
    assert_eq!(
        refusal(result),
        "rollback detected",
        "(b) the sink must NEVER count as an anchor"
    );
    assert_eq!(
        buffered(&sink_with_anchor),
        [
            ("SECRET_STORE_WRITE", "ss_counter:1", "anthropic-api-key"),
            (
                "SECRET_STORE_ROLLBACK_DETECTED",
                "counter regression",
                "anthropic-api-key"
            ),
        ],
        "(b) the trace of the rollback gets into the sink, after the anchor of the setup"
    );
}

/// I-54: what was written between two loads is there AT ONCE at the next load. Every load reads the
/// file; only the key is kept, never a value.
#[test]
fn a_write_between_two_loads_is_visible_at_once() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();
    let mut sink = RequestBuffer::new();
    store
        .store_provider_secret(
            "anthropic",
            &SecretValue::new("sk-old".to_string()),
            &key,
            &mut chain,
            TEST_SUBJECT_ID,
        )
        .expect("precondition: the first value is stored");
    let before = store
        .load_provider_secret("anthropic", &key, &chain, &mut sink, TEST_SUBJECT_ID)
        .expect("load before the write");
    assert_eq!(before.value().expose(), "sk-old");

    store
        .store_provider_secret(
            "anthropic",
            &SecretValue::new("sk-new".to_string()),
            &key,
            &mut chain,
            TEST_SUBJECT_ID,
        )
        .expect("the new value is stored");
    let after = store
        .load_provider_secret("anthropic", &key, &chain, &mut sink, TEST_SUBJECT_ID)
        .expect("load after the write");
    assert_eq!(
        after.value().expose(),
        "sk-new",
        "the new value is there at once at the next load: no cache of values"
    );
}

/// The errors of a load in the daemon: each leaves its trace in the SINK and the chain as it is.
///
/// - (c) a wrong key: `Decryption` and DECRYPT_FAIL;
/// - (d) the entry is missing: `NotFound` and READ "not_found";
/// - (e) no anchor in the chain NOR in the sink: `RollbackDetected`, fail-closed, and "counter
///   regression";
/// - (f) a record in the chain whose anchor cannot be read: the error of the audit with its reason,
///   and SECRET_STORE_FAILED.
#[test]
fn load_provider_secret_error_paths_write_to_sink_and_read_anchor_from_chain() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store_provider_secret(
            "anthropic",
            &SecretValue::new("sk-1".to_string()),
            &test_key(),
            &mut chain,
            TEST_SUBJECT_ID,
        )
        .expect("precondition: the secret of the provider is stored (anchor in the chain)");
    let chain_len = chain.len();

    // (c) A wrong key.
    let mut sink = RequestBuffer::new();
    let result = store.load_provider_secret(
        "anthropic",
        &StoreKey::for_test([0xa5; 32]),
        &chain,
        &mut sink,
        TEST_SUBJECT_ID,
    );
    assert_eq!(refusal(result), "decryption failed", "(c)");
    assert_eq!(
        buffered(&sink),
        [(
            "SECRET_STORE_DECRYPT_FAIL",
            "decryption failed",
            "anthropic-api-key"
        )],
        "(c) the trace gets into the sink"
    );
    assert_eq!(chain.len(), chain_len, "(c) the chain stays untouched");

    // (d) The entry is missing.
    let mut sink = RequestBuffer::new();
    let result =
        store.load_provider_secret("openai", &test_key(), &chain, &mut sink, TEST_SUBJECT_ID);
    assert_eq!(refusal(result), "secret 'openai-api-key' not found", "(d)");
    assert_eq!(
        buffered(&sink),
        [("SECRET_STORE_READ", "not_found", "openai-api-key")],
        "(d) the READ in the sink has the result"
    );
    assert_eq!(chain.len(), chain_len, "(d) the chain stays untouched");

    // (e) No anchor anywhere.
    let empty_chain = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut empty_sink = RequestBuffer::new();
    let result = store.load_provider_secret(
        "anthropic",
        &test_key(),
        &empty_chain,
        &mut empty_sink,
        TEST_SUBJECT_ID,
    );
    assert_eq!(refusal(result), "rollback detected", "(e)");
    assert_eq!(
        buffered(&empty_sink),
        [(
            "SECRET_STORE_ROLLBACK_DETECTED",
            "counter regression",
            "anthropic-api-key"
        )],
        "(e) the trace of the rollback with its reason gets into the sink"
    );

    // (f) A record in the chain whose anchor cannot be read: an error of the audit (stage 4 of
    //     I-3).
    let mut broken_chain = KeyedChain::new(&TEST_CHAIN_KEY);
    broken_chain
        .append(&AuditEvent {
            event_kind: EventKind::SecretStoreWrite,
            policy_hash: "",
            subject_id: "system",
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ss_counter:notanumber",
            resource_ref: "anthropic-api-key",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: an unreadable anchor record");
    let unreadable = unreadable_counter("notanumber");
    let mut sink = RequestBuffer::new();
    let result = store.load_provider_secret(
        "anthropic",
        &test_key(),
        &broken_chain,
        &mut sink,
        TEST_SUBJECT_ID,
    );
    assert_eq!(refusal(result), unreadable, "(f)");
    assert_eq!(
        buffered(&sink),
        [(
            "SECRET_STORE_FAILED",
            unreadable.as_str(),
            "anthropic-api-key"
        )],
        "(f) the arm that collects the rest books the error of the pipeline into the sink"
    );
}
