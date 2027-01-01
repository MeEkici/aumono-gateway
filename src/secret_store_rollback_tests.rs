//! Against a file that was put back or deleted: the anchor in the chain, also in the chain on disk,
//! an anchor that cannot be read, and the way back after a reset of the chain.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod rollback`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

#[test]
fn missing_file_with_audit_rollback() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    // The chain knows of a write, but the file is gone.
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let err = store
        .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(matches!(err, SecretStoreError::RollbackDetected));
    // The refusal is booked (§6.3, §8).
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "ROLLBACK_DETECTED audit event must be emitted when file missing"
    );
}

#[test]
fn rollback_old_file_detected() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    // Write version 1
    let mut s1 = BTreeMap::new();
    s1.insert("KEY".to_string(), "v1".to_string());
    write_store_file(dir.path(), &s1, &key, 1).unwrap();
    let old_file = std::fs::read(dir.path().join(SECRET_STORE_FILE)).unwrap();

    // Write version 2
    let mut s2 = BTreeMap::new();
    s2.insert("KEY".to_string(), "v2".to_string());
    write_store_file(dir.path(), &s2, &key, 2).unwrap();

    // The old file is put back.
    std::fs::write(dir.path().join(SECRET_STORE_FILE), &old_file).unwrap();

    // The chain has the counter 2, the file 1.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:2",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let store = FileSecretStore::new(dir.path());
    let err = store
        .load("KEY", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(matches!(err, SecretStoreError::RollbackDetected));
    // The refusal is booked (§5.6, §8).
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "ROLLBACK_DETECTED audit event must be emitted on counter regression"
    );
}

/// A file that was put back is refused even if the chain has NO anchor of the store.
///
/// FIXTURE TRAP: the chain is EMPTY and not damaged; a reset of the chain leaves one without this
/// anchor. `rollback_old_file_detected` is the counterpart with an anchor.
///
/// The cell first looks at the EFFECT, whether the old value can be read, and then at the error.
#[test]
fn rollback_replay_with_empty_chain_is_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    // Version 1: the value that the attacker wants back, for example a revoked API key.
    let mut s1 = BTreeMap::new();
    s1.insert("KEY".to_string(), "revoked-v1".to_string());
    write_store_file(dir.path(), &s1, &key, 1).unwrap();
    let old_file = std::fs::read(dir.path().join(SECRET_STORE_FILE)).unwrap();

    // Version 2: the current state.
    let mut s2 = BTreeMap::new();
    s2.insert("KEY".to_string(), "current-v2".to_string());
    write_store_file(dir.path(), &s2, &key, 2).unwrap();

    // First the attacker puts the old file back.
    std::fs::write(dir.path().join(SECRET_STORE_FILE), &old_file).unwrap();
    // Then the chain has no anchor of the store any more.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let store = FileSecretStore::new(dir.path());

    // The setup really is a rollback without an anchor.
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        1,
        "precondition: the file that was put back has counter 1"
    );
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "precondition: the chain has NO anchor of the secret store"
    );

    let result = store.load("KEY", &key, &mut audit, TEST_SUBJECT_ID);

    // First the effect.
    let rolled_back = matches!(&result, Ok(v) if v.value().expose() == "revoked-v1");
    assert!(
        !rolled_back,
        "the rollback succeeded: load() gives the value of the earlier version that was put back \
         instead of failing closed (§5.6)"
    );
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "expected RollbackDetected (§5.6), was: {result:?}"
    );
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "the event ROLLBACK_DETECTED MUST be emitted (§8)"
    );
}

/// The chain in the file `audit_path`, loaded as the CLI does it: under the audit lock, with key
/// and tail anchor. It is returned without the lock.
fn chain_on_disk(audit_path: &Path) -> KeyedChain {
    let mut lock =
        crate::audit::AuditLock::acquire_blocking(audit_path).expect("fixture: the audit lock");
    lock.load(&TEST_CHAIN_KEY)
        .expect("fixture: the chain on disk loads")
        .into_chain()
}

/// Two writers at one store: C stores K1 (counter 1), then D loads the chain and stores K2 (counter
/// 2), and the file is put back to counter 1. Returns (directory, store, the chain of C, the bytes
/// at counter 1).
///
/// Fixture trap: the chain of C does not know the counter 2; only the chain on disk has it.
fn stale_chain_and_rolled_back_file() -> (tempfile::TempDir, FileSecretStore, KeyedChain, Vec<u8>) {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let store = FileSecretStore::new(dir.path());
    let mut writer_c = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "K1",
            &SecretValue::new("v1".to_string()),
            &key,
            &mut writer_c,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: C stores K1");
    let counter_1 = std::fs::read(&store.file_path).unwrap();

    let mut writer_d = chain_on_disk(&store.audit_path);
    store
        .store(
            "K2",
            &SecretValue::new("v2".to_string()),
            &key,
            &mut writer_d,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: D stores K2");
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        2,
        "fixture: D wrote counter 2"
    );

    std::fs::write(&store.file_path, &counter_1).unwrap();
    assert_eq!(
        writer_c.last_secret_store_counter(),
        Ok(Some(1)),
        "fixture: the chain of C knows counter 1 only"
    );
    (dir, store, writer_c, counter_1)
}

/// `store` checks the file against the chain on disk: the counter that another writer has booked
/// there counts, even if its own chain is out of date.
#[test]
fn store_checks_the_file_against_the_chain_on_disk() {
    let (_dir, store, mut writer_c, counter_1) = stale_chain_and_rolled_back_file();
    let result = store.store(
        "K3",
        &SecretValue::new("v3".to_string()),
        &test_key(),
        &mut writer_c,
        TEST_SUBJECT_ID,
    );
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the rolled-back file is refused: {result:?}"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
    assert!(
        writer_c
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "the refusal is booked"
    );
}

/// `delete` checks the file against the chain on disk.
#[test]
fn delete_checks_the_file_against_the_chain_on_disk() {
    let (_dir, store, mut writer_c, counter_1) = stale_chain_and_rolled_back_file();
    let result = store.delete("K1", &test_key(), &mut writer_c, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the rolled-back file is refused: {result:?}"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
    assert!(
        writer_c
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "the refusal is booked"
    );
}

/// The recovery compares the file with the chain on disk: if the file was put back, the intent is
/// not discarded but stays.
#[test]
fn recovery_classifies_against_the_chain_on_disk() {
    let (_dir, store, mut writer_c, counter_1) = stale_chain_and_rolled_back_file();
    write_secret_intent(&store.intent_path, "set", "K9", 2).expect("fixture: an open intent");
    let result = store.recover_pending_secret_op(&test_key(), &mut writer_c, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the rolled-back file is refused: {result:?}"
    );
    assert!(
        store.intent_path.exists(),
        "the intent stays for the next run"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
    assert!(
        writer_c
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "the refusal is booked"
    );
}

/// Two writers, and the first knows no anchor: C has a chain without a record of the store, then D
/// stores K1 (counter 1, with its anchor on disk), and the file is deleted. Returns (directory,
/// store, the chain of C).
///
/// Fixture trap: only the chain on disk has the anchor; without it this would look like the time
/// before the first write.
fn chain_without_anchor_and_deleted_file() -> (tempfile::TempDir, FileSecretStore, KeyedChain) {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let writer_c = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut writer_d = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "K1",
            &SecretValue::new("v1".to_string()),
            &test_key(),
            &mut writer_d,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: D stores K1");
    std::fs::remove_file(&store.file_path).unwrap();
    assert_eq!(
        writer_c.last_secret_store_counter(),
        Ok(None),
        "fixture: the chain of C carries no anchor"
    );
    (dir, store, writer_c)
}

/// `store` notices a deleted file by the chain on disk: with an anchor there this is no first
/// write, and no fresh store takes the place of the deleted one.
#[test]
fn store_sees_a_deleted_file_through_the_chain_on_disk() {
    let (_dir, store, mut writer_c) = chain_without_anchor_and_deleted_file();
    let result = store.store(
        "K2",
        &SecretValue::new("v2".to_string()),
        &test_key(),
        &mut writer_c,
        TEST_SUBJECT_ID,
    );
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the deleted file is refused: {result:?}"
    );
    assert!(
        !store.file_path.exists(),
        "no fresh store takes the place of the deleted one"
    );
}

/// `delete` notices a deleted file by the chain on disk: this is a rollback, not a missing entry.
#[test]
fn delete_sees_a_deleted_file_through_the_chain_on_disk() {
    let (_dir, store, mut writer_c) = chain_without_anchor_and_deleted_file();
    let result = store.delete("K1", &test_key(), &mut writer_c, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the deleted file is refused, not reported as missing: {result:?}"
    );
}

/// The recovery notices a deleted file by the chain on disk: the intent stays.
#[test]
fn recovery_sees_a_deleted_file_through_the_chain_on_disk() {
    let (_dir, store, mut writer_c) = chain_without_anchor_and_deleted_file();
    write_secret_intent(&store.intent_path, "set", "K9", 2).expect("fixture: an open intent");
    let result = store.recover_pending_secret_op(&test_key(), &mut writer_c, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the deleted file is refused: {result:?}"
    );
    assert!(
        store.intent_path.exists(),
        "the intent stays for the next run"
    );
}

/// If the chain on disk already has the counter of the file, the recovery has nothing to add: no
/// second gap event.
///
/// Fixture trap: the chain of the caller does not know the counter 2; without the chain on disk
/// this would look like a gap.
#[test]
fn recovery_adds_no_second_gap_for_a_counter_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let store = FileSecretStore::new(dir.path());
    let mut writer_c = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "K1",
            &SecretValue::new("v1".to_string()),
            &key,
            &mut writer_c,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: C stores K1");
    let mut writer_d = chain_on_disk(&store.audit_path);
    store
        .store(
            "K2",
            &SecretValue::new("v2".to_string()),
            &key,
            &mut writer_d,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: D stores K2");
    write_secret_intent(&store.intent_path, "set", "K2", 2)
        .expect("fixture: an intent left behind");

    let result = store.recover_pending_secret_op(&key, &mut writer_c, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "the recovery classifies the intent: {result:?}"
    );
    assert!(
        !writer_c
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP"),
        "no second gap for a counter the disk already carries"
    );
    assert!(
        writer_c
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_DISCARDED"),
        "the intent is discarded"
    );
    assert!(!store.intent_path.exists(), "the intent is cleared");
}

/// A writer takes the highest counter of its own chain and the chain on disk: its own anchor that
/// is not saved yet counts too, even if another writer has changed the disk.
///
/// Fixture trap: the own anchor is only in memory, as after saving has failed; then the disk gets a
/// record of someone else without an anchor: it has changed, but its highest counter is still 1.
#[test]
fn store_checks_the_file_against_its_own_and_the_disk_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let store = FileSecretStore::new(dir.path());
    let mut own = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "K1",
            &SecretValue::new("v1".to_string()),
            &key,
            &mut own,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: K1 is stored");
    let counter_1 = std::fs::read(&store.file_path).unwrap();

    emit_secret_audit(
        &mut own,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:2",
        "K2",
    )
    .expect("fixture: the own unsaved anchor");
    let mut secrets = BTreeMap::new();
    secrets.insert("K1".to_string(), "v1".to_string());
    secrets.insert("K2".to_string(), "v2".to_string());
    write_store_file(dir.path(), &secrets, &key, 2).unwrap();

    let mut other = chain_on_disk(&store.audit_path);
    emit_secret_audit(
        &mut other,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreRead,
        "list",
        "",
    )
    .expect("fixture: a record without an anchor");
    other
        .merge_and_save(&store.audit_path)
        .expect("fixture: the other writer changes the disk");
    assert_eq!(
        other.last_secret_store_counter(),
        Ok(Some(1)),
        "fixture: the disk carries counter 1 at most"
    );

    std::fs::write(&store.file_path, &counter_1).unwrap();
    let result = store.store(
        "K3",
        &SecretValue::new("v3".to_string()),
        &key,
        &mut own,
        TEST_SUBJECT_ID,
    );
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the own unsaved anchor counts: {result:?}"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
}

/// If saving the chain fails after a write, the record is only in memory. A second writer closes
/// the gap and writes on, and then the first one saves its record. The anchor is still the counter
/// of the file, so putting the file back to the state of the first writer is noticed.
///
/// Fixture trap: the limit of the file size is above the store file and the intent and below the
/// chain, so only appending to the chain fails, and none of it reaches the disk.
#[test]
fn a_store_record_saved_late_after_a_failed_persist_reopens_no_rollback() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let store = FileSecretStore::new(dir.path());
    let mut writer_a = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "A1",
            &SecretValue::new("a1".to_string()),
            &key,
            &mut writer_a,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: A stores A1");

    let limit = 256;
    assert!(
        std::fs::metadata(&store.audit_path).unwrap().len() > limit,
        "fixture: the chain lies above the limit"
    );
    let failed = crate::test_support::with_file_size_limit(limit, || {
        store.store(
            "A2",
            &SecretValue::new("a2".to_string()),
            &key,
            &mut writer_a,
            TEST_SUBJECT_ID,
        )
    });
    assert_eq!(
        refusal(failed),
        format!(
            "io: audit chain not written: I/O error: append write failed: {}; the secret file is \
             already written - the operation is committed on disk",
            std::io::Error::from_raw_os_error(libc::EFBIG)
        ),
        "fixture: the file is written, the chain is not"
    );
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        2,
        "fixture: the file carries counter 2"
    );
    assert!(store.intent_path.exists(), "fixture: the intent stays");
    let counter_2 = std::fs::read(&store.file_path).unwrap();

    let mut writer_b = chain_on_disk(&store.audit_path);
    store
        .store(
            "B3",
            &SecretValue::new("b3".to_string()),
            &key,
            &mut writer_b,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: B stores B3");
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        3,
        "fixture: B wrote counter 3"
    );

    writer_a
        .merge_and_save(&store.audit_path)
        .expect("fixture: the late persist of A");
    let anchors: Vec<&str> = writer_a
        .records()
        .iter()
        .map(|r| r.detail.as_str())
        .filter(|detail| detail.starts_with("ss_counter:"))
        .collect();
    // B has loaded the chain as a command does, so its records name it behind the number.
    let of_b = |number| crate::caller::Writer::of_this_process().behind(number);
    assert_eq!(
        anchors,
        [
            "ss_counter:1",
            &of_b("ss_counter:2"),
            &of_b("ss_counter:3"),
            "ss_counter:2"
        ],
        "fixture: the record of A stands behind those of B"
    );

    std::fs::write(&store.file_path, &counter_2).unwrap();
    assert_eq!(
        writer_a.last_secret_store_counter(),
        Ok(Some(3)),
        "the anchor is the counter of the file"
    );
    let result = store.load("A2", &key, &mut writer_a, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the rolled-back file is refused"
    );
}

/// `store` reads the chain on disk under the audit lock: if it does not get the lock, it stops
/// before it writes anything and books the error with its class.
///
/// Fixture trap: `store` reads the disk only if the chain there is not the one it has saved; here
/// the file is missing. A directory stands in the place of the lock file.
#[test]
fn store_reads_the_chain_on_disk_under_the_audit_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("K1".to_string(), "v1".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "K1",
    )
    .expect("fixture: the own anchor");
    std::fs::create_dir(dir.path().join("audit.json.lock"))
        .expect("fixture: the lock path is a directory");
    assert!(!store.audit_path.exists(), "fixture: no chain on disk");
    let counter_1 = std::fs::read(&store.file_path).unwrap();

    let result = store.store(
        "K2",
        &SecretValue::new("v2".to_string()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    );

    let cause = format!(
        "cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert!(
        matches!(
            &result,
            Err(SecretStoreError::Audit(crate::audit::AuditError::IoError(m))) if *m == cause
        ),
        "the writer stops at the audit lock: {result:?}"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
    assert!(!store.intent_path.exists(), "no intent is written");
    assert!(
        !store.audit_path.exists(),
        "nothing reaches the chain on disk"
    );
    let expected = format!("audit: I/O error: {cause}");
    let booked: Vec<&str> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_FAILED" && r.resource_ref == "K2")
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(
        booked,
        [expected.as_str()],
        "the failure is booked with its class"
    );
}

/// `delete` refuses a chain on disk that does not verify with the key of its own chain, and does
/// not take it for one without an anchor.
///
/// Fixture trap: the store file is missing, and the own chain has no anchor; if the error were
/// dropped, the result would be `NotFound`.
#[test]
fn delete_refuses_a_chain_on_disk_that_fails_verification() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut foreign = KeyedChain::new(&[0x5cu8; 32]);
    emit_secret_audit(
        &mut foreign,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "K1",
    )
    .expect("fixture: a record under a foreign key");
    foreign
        .save_to_file(&store.audit_path)
        .expect("fixture: the foreign chain on disk");
    assert!(
        matches!(
            AuditStore::load_from_file(&store.audit_path, Some(&TEST_CHAIN_KEY)),
            Err(crate::audit::AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            })
        ),
        "fixture: the chain on disk fails with the key of the own chain"
    );
    let on_disk = std::fs::read(&store.audit_path).unwrap();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let result = store.delete("K1", &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert!(
        matches!(
            result,
            Err(SecretStoreError::Audit(
                crate::audit::AuditError::HmacMismatch {
                    seq: 0,
                    earlier_verified: false
                }
            ))
        ),
        "the chain on disk is refused, not read as no anchor: {result:?}"
    );
    assert!(!store.file_path.exists(), "no file is written");
    assert_eq!(
        std::fs::read(&store.audit_path).unwrap(),
        on_disk,
        "the chain on disk stays as it is"
    );
}

/// The recovery refuses an anchor on disk that it cannot read: intent and file stay.
///
/// Fixture trap: only the disk has the broken anchor, the own chain has none. If the error were
/// dropped, the file would count as the first write, and the recovery would close a gap.
#[test]
fn recovery_refuses_an_unreadable_anchor_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("K1".to_string(), "v1".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut other = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut other,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:x",
        "K1",
    )
    .expect("fixture: an unreadable anchor");
    other
        .save_to_file(&store.audit_path)
        .expect("fixture: the chain on disk");
    write_secret_intent(&store.intent_path, "set", "K1", 1).expect("fixture: an open intent");
    let counter_1 = std::fs::read(&store.file_path).unwrap();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    let parse_error = "x".parse::<u64>().unwrap_err();
    let cause = format!(
        "secret-store audit record has unparseable ss_counter: \"ss_counter:x\": {parse_error}"
    );
    assert!(
        matches!(
            &result,
            Err(SecretStoreError::Audit(crate::audit::AuditError::IoError(m))) if *m == cause
        ),
        "the unreadable anchor on disk stops the recovery: {result:?}"
    );
    assert!(
        store.intent_path.exists(),
        "the intent stays for the next run"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
}

/// A chain whose record with the anchor has a counter that cannot be read.
fn chain_with_unreadable_anchor() -> KeyedChain {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:x",
        "K1",
    )
    .expect("fixture: an unreadable anchor");
    audit
}

/// Why reading this anchor fails.
fn unreadable_anchor_cause() -> String {
    let parse_error = "x".parse::<u64>().unwrap_err();
    format!("secret-store audit record has unparseable ss_counter: \"ss_counter:x\": {parse_error}")
}

/// The details of the `SECRET_STORE_FAILED` in `records`, in their order.
fn failed_details(records: &[crate::audit::AuditRecord]) -> Vec<String> {
    records
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_FAILED")
        .map(|r| r.detail.clone())
        .collect()
}

/// Whether `result` is the error of reading this anchor.
fn is_unreadable_anchor<T>(result: &Result<T, SecretStoreError>) -> bool {
    matches!(
        result,
        Err(SecretStoreError::Audit(crate::audit::AuditError::IoError(m)))
            if *m == unreadable_anchor_cause()
    )
}

/// If the store file is missing and the anchor cannot be read, `store` books that like an error of
/// reading the file: one `SECRET_STORE_FAILED` with class and reason.
#[test]
fn store_books_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();

    let result = store.store(
        "K1",
        &SecretValue::new("v1".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    );

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    assert_eq!(
        failed_details(audit.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the failure is booked with its class"
    );
}

/// `load` books the same error, in its sink.
#[test]
fn load_books_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();

    let result = store.load("K1", &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    assert_eq!(
        failed_details(audit.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the failure is booked with its class"
    );
}

/// `delete` books the same error.
#[test]
fn delete_books_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();

    let result = store.delete("K1", &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    assert_eq!(
        failed_details(audit.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the failure is booked with its class"
    );
}

/// `list_names` books the same error.
#[test]
fn list_names_books_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();

    let result = store.list_names(&test_key(), &mut audit, TEST_SUBJECT_ID);

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    assert_eq!(
        failed_details(audit.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the failure is booked with its class"
    );
}

/// `reanchor` books an anchor that cannot be read, before it reads the store file.
#[test]
fn reanchor_books_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("K1".to_string(), "v1".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();

    let result = store.reanchor(&key, &mut audit, TEST_SUBJECT_ID);

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    assert_eq!(
        failed_details(audit.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the failure is booked with its class"
    );
}

/// The recovery books an anchor that cannot be read like its other errors of reading: the event is
/// on disk, and the intent stays.
#[test]
fn recovery_books_an_unreadable_anchor_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("K1".to_string(), "v1".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());
    chain_with_unreadable_anchor()
        .save_to_file(&store.audit_path)
        .expect("fixture: the unreadable anchor on disk");
    write_secret_intent(&store.intent_path, "set", "K1", 1).expect("fixture: an open intent");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    assert!(is_unreadable_anchor(&result), "the read fails: {result:?}");
    let disk = AuditStore::load_from_file(&store.audit_path, Some(&TEST_CHAIN_KEY))
        .expect("the chain on disk loads");
    assert_eq!(
        failed_details(disk.records()),
        [format!("audit: I/O error: {}", unreadable_anchor_cause())],
        "the trace is on disk"
    );
    assert!(
        store.intent_path.exists(),
        "the intent stays for the next run"
    );
}

/// If the chain refuses the event of an anchor that cannot be read, `store` returns the reason of
/// the chain, and there is no record.
///
/// FIXTURE TRAP: the chain is at its cap and cannot rotate: it refuses a record that is not exempt.
#[test]
fn store_returns_the_refusal_of_the_event_of_an_unreadable_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = chain_with_unreadable_anchor();
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let result = store.store(
        "K1",
        &SecretValue::new("v1".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    );

    assert!(
        matches!(
            result,
            Err(SecretStoreError::Audit(
                crate::audit::AuditError::RuntimeCapReached
            ))
        ),
        "the refusal comes back: {result:?}"
    );
    assert_eq!(
        audit.records().len(),
        1,
        "the chain refused the record, the anchor stays alone"
    );
}

/// If the chain already holds the audit lock (held mode, as in the CLI), the writer reads the disk
/// without taking the lock a second time, and checks against it.
#[test]
fn a_held_chain_reads_the_disk_without_a_second_lock() {
    let (_dir, store, mut writer_c, counter_1) = stale_chain_and_rolled_back_file();
    let result = {
        let mut held = writer_c
            .lock_blocking(&store.audit_path)
            .expect("fixture: the chain holds the audit lock");
        store.store(
            "K3",
            &SecretValue::new("v3".to_string()),
            &test_key(),
            &mut held,
            TEST_SUBJECT_ID,
        )
    };
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "the rolled-back file is refused: {result:?}"
    );
    assert_eq!(
        std::fs::read(&store.file_path).unwrap(),
        counter_1,
        "the file stays as it is"
    );
}

/// ALL FOUR operations refuse a file without an anchor in the chain, not only `load`
/// (`rollback_replay_with_empty_chain_is_rejected`).
///
/// FIXTURE TRAP: each operation runs in its OWN directory, since one that succeeded would leave an
/// anchor for the others. The file is at counter 2, so this cannot be the first write. The cell
/// checks the variant of the error AND the event: `is_err()` would not do, since `load` and
/// `delete` can also fail for another reason (`NotFound`).
#[test]
fn empty_chain_rollback_guard_covers_all_regular_consumers() {
    let key = test_key();
    let consumers = ["store", "load", "delete", "list_names"];

    let outcome = |which: &str| -> (String, String) {
        let dir = crate::test_support::tempdir().unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("key_a".to_string(), "val_a".to_string());
        write_store_file(dir.path(), &secrets, &key, 2).unwrap();

        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        let r = match which {
            "store" => store.store(
                "key_b",
                &SecretValue::new("v".to_string()),
                &key,
                &mut audit,
                TEST_SUBJECT_ID,
            ),
            "load" => store
                .load("key_a", &key, &mut audit, TEST_SUBJECT_ID)
                .map(|_| ()),
            "delete" => store.delete("key_a", &key, &mut audit, TEST_SUBJECT_ID),
            _ => store
                .list_names(&key, &mut audit, TEST_SUBJECT_ID)
                .map(|_| ()),
        };
        let rollback = matches!(r, Err(SecretStoreError::RollbackDetected));
        let event = audit
            .records()
            .iter()
            .any(|x| x.event_kind == "SECRET_STORE_ROLLBACK_DETECTED");
        (
            which.to_string(),
            format!("rollback={rollback};event={event}"),
        )
    };

    let actual: Vec<(String, String)> = consumers.iter().map(|c| outcome(c)).collect();
    let expected: Vec<(String, String)> = consumers
        .iter()
        .map(|c| ((*c).to_string(), "rollback=true;event=true".to_string()))
        .collect();

    assert_eq!(
        actual, expected,
        "with a file there and a chain without an anchor EVERY regular consumer MUST fail closed \
         AND emit the event (§5.6, §8)"
    );
}

/// §6.2 point 2: with an EMPTY chain only the very first write leaves a gap. Three cases show that
/// both conditions count, an empty chain and a file beyond `FIRST_WRITE_COUNTER`:
///   (a) empty chain, file at 1: a gap
///   (b) empty chain, file at 2: a rollback
///   (c) anchor 1, file at 2: a gap
///
/// FIXTURE TRAP: all three run BEFORE the assert, since the claim is how they differ. The result
/// names the error AND the event, so a rollback without a record does not pass.
#[test]
fn empty_chain_gap_only_for_first_write_counter() {
    fn observe(file_counter: u64, anchor: Option<u64>) -> (String, bool) {
        let dir = crate::test_support::tempdir().unwrap();
        let key = test_key();
        let mut secrets = BTreeMap::new();
        secrets.insert("key_a".to_string(), "val_a".to_string());
        write_store_file(dir.path(), &secrets, &key, file_counter).unwrap();

        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        if let Some(a) = anchor {
            emit_secret_audit(
                &mut audit,
                TEST_SUBJECT_ID,
                EventKind::SecretStoreWrite,
                &format!("ss_counter:{a}"),
                "key_a",
            )
            .expect("test: unexpected audit error");
        }
        write_secret_intent(&store.intent_path, "set", "key_a", 1).unwrap();

        let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
        let has = |kind: &str| audit.records().iter().any(|r| r.event_kind == kind);
        let class = match &result {
            Err(SecretStoreError::RollbackDetected) if has("SECRET_STORE_ROLLBACK_DETECTED") => {
                "ROLLBACK+EVENT"
            }
            Err(SecretStoreError::RollbackDetected) => "ROLLBACK_WITHOUT_EVENT",
            Ok(()) if has("SECRET_STORE_RECOVERY_GAP") => "GAP",
            Ok(()) if has("RECOVERY_DISCARDED") => "DISCARD",
            Ok(()) => "OK_WITHOUT_TRACE",
            Err(_) => "OTHER_ERROR",
        };
        (class.to_string(), store.intent_path.exists())
    }

    let a = observe(1, None);
    let b = observe(2, None);
    let c = observe(2, Some(1));

    assert_eq!(
        (&a, &b, &c),
        (
            &("GAP".to_string(), false),
            &("ROLLBACK+EVENT".to_string(), true),
            &("GAP".to_string(), false),
        ),
        "(a) chain empty + file 1 ⟹ gap, intent cleared · (b) chain empty + file 2 ⟹ rollback WITH \
         an event, the intent STAYS (§6.2 P5) · (c) anchor 1 + file 2 ⟹ gap; measured a={a:?} \
         b={b:?} c={c:?}"
    );
}

#[test]
fn store_file_missing_with_audit_rollback() {
    // store() without a file, although the chain has a counter: a rollback, which is booked.
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    // The chain knows of a write, but the file is gone.
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let value = SecretValue::new("val".to_string());
    let err = store
        .store("KEY", &value, &test_key(), &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(matches!(err, SecretStoreError::RollbackDetected));
    // The refusal is booked (§6.3, §8).
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "ROLLBACK_DETECTED audit event must be emitted on store() file-missing rollback"
    );
}

#[test]
fn delete_file_missing_with_audit_rollback() {
    // delete() without a file, although the chain has a counter: a rollback, which is booked.
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let err = store
        .delete("KEY", &test_key(), &mut audit, TEST_SUBJECT_ID)
        .unwrap_err();
    assert!(matches!(err, SecretStoreError::RollbackDetected));
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "ROLLBACK_DETECTED audit event must be emitted on delete() file-missing rollback"
    );
}

/// `store` saves its chain under the audit lock, also if the caller does not hold it, as in the
/// routes of the daemon. If it does not get the lock, the store file is already written, and the
/// error says so (`WrittenAuditIncomplete`, SECRET_STORE_SPEC §6.2).
///
/// ⛔ FIXTURE TRAP: the lock file is a directory: whoever takes the lock fails to open it, and
/// whoever does not take it writes the chain. The chain is saved before; otherwise `store` would
/// read the disk first and fail at the lock before it writes the store file.
#[test]
fn store_takes_the_audit_lock_for_its_own_persist() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreRead,
        "list",
        "",
    )
    .expect("fixture: a record without an anchor");
    audit
        .save_to_file(&store.audit_path)
        .expect("fixture: the chain on the disk");
    let saved = std::fs::read(&store.audit_path).unwrap();
    std::fs::create_dir(dir.path().join("audit.json.lock"))
        .expect("fixture: the path of the lock as a directory");

    let result = store.store(
        "KEY",
        &SecretValue::new("value".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    );

    assert_eq!(
        refusal(result),
        format!(
            "io: audit chain not written: I/O error: cannot open audit.json.lock: {}; the secret file \
             is already written - the operation is committed on disk",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )
    );
    assert_eq!(
        std::fs::read(&store.audit_path).unwrap(),
        saved,
        "the chain must not have reached the disk"
    );
}

/// The way back after a reset of the chain, with the file at counter 2 and NO anchor in the chain:
/// `reanchor` decrypts the file with the key of the store, which is the proof, and books EXACTLY
/// one `SECRET_STORE_REANCHORED` with the counter as the anchor. Before that listing ends as
/// "rollback detected"; afterwards listing and loading work again.
#[test]
fn reanchor_restores_the_store_anchor_after_a_chain_reset() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "value-a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 2).unwrap();
    assert!(
        matches!(
            store.list_names(&test_key(), &mut audit, TEST_SUBJECT_ID),
            Err(SecretStoreError::RollbackDetected)
        ),
        "FIXTURE CHECKS ITSELF: without an anchor the store is locked"
    );
    let before = audit.len();

    assert_eq!(
        store
            .reanchor(&test_key(), &mut audit, "uid:9")
            .expect("reanchor succeeds with the right key"),
        Some(2),
        "the counter of the file is attested"
    );
    let new: Vec<_> = audit.records()[before..].iter().collect();
    assert_eq!(new.len(), 1, "EXACTLY one record: {new:?}");
    assert_eq!(new[0].event_kind, "SECRET_STORE_REANCHORED");
    assert_eq!(new[0].detail, "ss_counter:2");
    assert_eq!(new[0].subject_id, "uid:9", "the operator attests");
    assert_eq!(new[0].action, "secret_store");
    assert_eq!(new[0].resource_ref, "");
    assert_eq!(new[0].decision, "");
    assert_eq!(new[0].reason_code, "");
    assert_eq!(audit.last_secret_store_counter(), Ok(Some(2)));
    assert_eq!(
        store
            .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
            .expect("after the remedy the store is readable"),
        vec!["A"]
    );
    assert_eq!(
        store
            .load("A", &test_key(), &mut audit, TEST_SUBJECT_ID)
            .expect("the way of the load is open")
            .value()
            .expose(),
        "value-a"
    );
}

/// An anchor that is THERE and matches the file (both 2) is not replaced: no record, no error. The
/// counterpart of the cell above.
#[test]
fn reanchor_leaves_a_matching_anchor_alone() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "value-a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 2).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:2",
        "A",
    )
    .expect("test: unexpected audit error");
    let before = audit.len();
    assert_eq!(
        store
            .reanchor(&test_key(), &mut audit, "uid:9")
            .expect("no error"),
        None
    );
    assert_eq!(audit.len(), before, "no record");
}

/// An anchor that is THERE and above the counter of the file (2 and 1) is a real rollback:
/// `reanchor` leaves it alone, without a record and without an error, and loading still reports it.
#[test]
fn reanchor_never_whitewashes_a_rolled_back_store() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "value-a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:2",
        "A",
    )
    .expect("test: unexpected audit error");
    let before = audit.len();
    assert_eq!(
        store
            .reanchor(&test_key(), &mut audit, "uid:9")
            .expect("no error"),
        None
    );
    assert_eq!(audit.len(), before, "no record");
    assert!(
        matches!(
            store.load("A", &test_key(), &mut audit, TEST_SUBJECT_ID),
            Err(SecretStoreError::RollbackDetected)
        ),
        "the rollback is still detected"
    );
}

/// Without the proof nothing is attested: with a wrong key the decryption fails, which is booked as
/// `SECRET_STORE_DECRYPT_FAIL`, and the chain still has no anchor.
#[test]
fn reanchor_needs_the_right_store_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "value-a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 2).unwrap();
    let before = audit.len();

    let wrong = StoreKey::for_test([0xa5; 32]);
    assert!(matches!(
        store.reanchor(&wrong, &mut audit, "uid:9"),
        Err(SecretStoreError::Decryption)
    ));
    let new: Vec<_> = audit.records()[before..].iter().collect();
    assert_eq!(new.len(), 1, "exactly the record of the failure: {new:?}");
    assert_eq!(new[0].event_kind, "SECRET_STORE_DECRYPT_FAIL");
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_REANCHORED"),
        "no attestation without a proof"
    );
    assert_eq!(audit.last_secret_store_counter(), Ok(None));
}

/// Without a store file there is nothing to attest: no record, no error.
#[test]
fn reanchor_without_a_store_file_is_a_no_op() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    assert_eq!(
        store
            .reanchor(&test_key(), &mut audit, "uid:9")
            .expect("without a file no error"),
        None
    );
    assert_eq!(audit.len(), 0);
}
