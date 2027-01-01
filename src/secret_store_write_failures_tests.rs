//! Writes that do not finish: an intent that stays, a directory that is not synced, a chain whose
//! saving ends at the anchor.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod write_failures`). ⛔ PATH TRAP: `super::`
//! is `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

/// Fails to delete the intent and leaves it where it is.
fn removal_fails(_: &Path) -> Result<(), std::io::Error> {
    Err(std::io::Error::other("fixture: not removable"))
}

/// The warning about the intent that stayed, with the cause from [`removal_fails`].
fn assert_intent_warning(lines: &crate::report::Collected) {
    let lines = lines.lock().expect("fixture: collector lock");
    assert!(
        lines.iter().any(|(_, line)| {
            line == "warning: secret-store intent not removed: fixture: not removable - the \
                     next write to the secret store clears it"
        }),
        "a line names the intent and the cause: {lines:?}"
    );
}

/// If the intent cannot be deleted after storing, storing is still a success, and a warning names
/// the cause (`SECRET_STORE_SPEC` §6.2 point 7).
#[test]
fn store_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path()).with_intent_removal(removal_fails);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("the write succeeds");

    assert!(store.intent_path.exists(), "fixture: the intent stays");
    assert_intent_warning(&lines);
}

/// If storing deletes its intent, there is no line; the counterpart of
/// [`store_reports_an_intent_it_cannot_remove`].
#[test]
fn store_that_removes_its_intent_reports_nothing() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("the write succeeds");

    assert!(!store.intent_path.exists(), "the intent is gone");
    let lines = lines.lock().expect("fixture: collector lock");
    assert!(lines.is_empty(), "no line: {lines:?}");
}

/// As [`store_reports_an_intent_it_cannot_remove`], for deleting a secret.
///
/// ⛔ FIXTURE TRAP: the secret is stored with the normal way to delete the intent; only the delete
/// of the secret runs with the one that fails.
#[test]
fn delete_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    FileSecretStore::new(dir.path())
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: the secret is stored");
    let store = FileSecretStore::new(dir.path()).with_intent_removal(removal_fails);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    store
        .delete("key_a", &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("the delete succeeds");

    assert!(store.intent_path.exists(), "fixture: the intent stays");
    assert_intent_warning(&lines);
}

/// If the intent cannot be deleted after the recovery has closed the gap, the anchor still stands,
/// and a warning names the cause.
///
/// ⛔ FIXTURE TRAP: this is a gap only with an empty chain and a file at counter 1, as in
/// `secret_store_recovery_tests.rs::ak_p5_i_gap_anchor_must_come_from_file_counter`.
#[test]
fn recovery_gap_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).expect("fixture: the store file");
    let store = FileSecretStore::new(dir.path()).with_intent_removal(removal_fails);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);
    write_secret_intent(&store.intent_path, "set", "key_a", 1).expect("fixture: the intent");

    store
        .recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("the gap is recovered");

    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "the gap anchor stands"
    );
    assert!(store.intent_path.exists(), "fixture: the intent stays");
    assert_intent_warning(&lines);
}

/// As [`recovery_gap_reports_an_intent_it_cannot_remove`], for an intent that is discarded.
///
/// ⛔ FIXTURE TRAP: it is discarded only if the anchor already has the counter of the file (1 == 1),
/// see `secret_store_recovery_tests.rs::ak_p5_j_discard_must_leave_factual_trace`.
#[test]
fn recovery_discard_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).expect("fixture: the store file");
    let store = FileSecretStore::new(dir.path()).with_intent_removal(removal_fails);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "key_a",
    )
    .expect("fixture: the anchor");
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);
    write_secret_intent(&store.intent_path, "delete", "key_b", 1).expect("fixture: the intent");

    store
        .recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("the discard succeeds");

    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_DISCARDED"),
        "the discard leaves its trace"
    );
    assert!(store.intent_path.exists(), "fixture: the intent stays");
    assert_intent_warning(&lines);
}

/// Writes the store file and then reports that syncing the directory failed (`EACCES`).
fn write_then_unsynced(path: &Path, data: &[u8]) -> Result<(), crate::persist::WriteError> {
    crate::persist::atomic_write(path, data).expect("fixture: the file is written");
    Err(crate::persist::WriteError::Replaced(
        std::io::Error::from_raw_os_error(libc::EACCES),
    ))
}

/// Fails to write the store file and writes nothing (`EACCES`).
fn write_refused(_: &Path, _: &[u8]) -> Result<(), crate::persist::WriteError> {
    Err(crate::persist::WriteError::Unchanged(
        std::io::Error::from_raw_os_error(libc::EACCES),
    ))
}

/// If the store file has its new state after the rename but the directory is not synced, storing
/// ends as `WrittenAuditIncomplete`: no anchor is booked, and the intent stays. The recovery then
/// books the anchor from the file.
#[test]
fn store_reports_a_file_written_before_the_directory_sync_failed() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path()).with_file_write(write_then_unsynced);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let err = store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect_err("the store reports the unsynced directory");

    let expected = format!(
        "atomic write: written, directory sync failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(
        matches!(&err, SecretStoreError::WrittenAuditIncomplete { cause }
            if matches!(cause.as_ref(), SecretStoreError::Io(m) if *m == expected)),
        "{err:?}"
    );
    assert_eq!(
        read_header_only(&store.file_path)
            .expect("the file reads")
            .counter,
        1,
        "the file carries the new state"
    );
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "no anchor is booked"
    );
    FileSecretStore::new(dir.path())
        .recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("the recovery completes");
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "the recovery books the anchor of the written file"
    );
    assert!(
        !store.intent_path.exists(),
        "the recovery removes the intent"
    );
}

/// As [`store_reports_a_file_written_before_the_directory_sync_failed`], for deleting a secret: no
/// anchor of the delete is booked, and the intent stays.
///
/// ⛔ FIXTURE TRAP: the secret is stored with the normal way to write; only the delete runs with the
/// other one.
#[test]
fn delete_reports_a_file_written_before_the_directory_sync_failed() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    FileSecretStore::new(dir.path())
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: the secret is stored");
    let store = FileSecretStore::new(dir.path()).with_file_write(write_then_unsynced);

    let err = store
        .delete("key_a", &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect_err("the delete reports the unsynced directory");

    let expected = format!(
        "atomic write: written, directory sync failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(
        matches!(&err, SecretStoreError::WrittenAuditIncomplete { cause }
            if matches!(cause.as_ref(), SecretStoreError::Io(m) if *m == expected)),
        "{err:?}"
    );
    assert_eq!(
        read_header_only(&store.file_path)
            .expect("the file reads")
            .counter,
        2,
        "the file carries the new state"
    );
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "no delete anchor is booked"
    );
}

/// Puts an anchor of 72 bytes without a valid MAC next to the chain of `store`: the next time the
/// chain is saved, the step for the anchor, which comes after the rename, refuses.
fn plant_an_invalid_anchor(store: &FileSecretStore) {
    std::fs::write(
        store
            .audit_path
            .with_file_name(crate::audit::AUDIT_ANCHOR_FILE),
        [b'x'; crate::audit::AUDIT_ANCHOR_LEN],
    )
    .expect("fixture: an invalid anchor");
}

/// The cause if saving the chain does not finish because of the anchor from
/// [`plant_an_invalid_anchor`].
const UNFINISHED_AT_THE_ANCHOR: &str = "audit chain written, not completed: I/O error: audit tail \
                                        anchor invalid - refusing to overwrite it";

/// The kind of the last record in the chain of `store` on disk.
fn last_saved_kind(store: &FileSecretStore) -> Option<String> {
    AuditStore::load_from_file(&store.audit_path, Some(&TEST_CHAIN_KEY))
        .expect("the chain loads")
        .records()
        .last()
        .map(|r| r.event_kind.clone())
}

/// If saving the chain ends at the tail anchor after the rename, `store` says that the store file
/// is written, and its cause says where the chain stands. It does not claim that the record is
/// missing, since the record is in the file of the chain. The intent stays.
#[test]
fn store_names_a_chain_save_that_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    plant_an_invalid_anchor(&store);

    let err = store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect_err("the store reports the unfinished save");

    assert!(
        matches!(err, SecretStoreError::WrittenAuditIncomplete { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "io: {UNFINISHED_AT_THE_ANCHOR}; the secret file is already written - the operation \
             is committed on disk"
        )
    );
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        last_saved_kind(&store).as_deref(),
        Some("SECRET_STORE_WRITE"),
        "the record is in the file"
    );
}

/// As [`store_names_a_chain_save_that_does_not_complete`], for deleting.
///
/// ⛔ FIXTURE TRAP: the secret is stored before the anchor is planted; only the delete meets it.
#[test]
fn delete_names_a_chain_save_that_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: the secret is stored");
    plant_an_invalid_anchor(&store);

    let err = store
        .delete("key_a", &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect_err("the delete reports the unfinished save");

    assert!(
        matches!(err, SecretStoreError::WrittenAuditIncomplete { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "io: {UNFINISHED_AT_THE_ANCHOR}; the secret file is already written - the operation \
             is committed on disk"
        )
    );
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        last_saved_kind(&store).as_deref(),
        Some("SECRET_STORE_DELETE"),
        "the record is in the file"
    );
}

/// `list_names` saves the record of its read itself: if saving does not finish, the error says so,
/// and the record is in the file.
///
/// ⛔ FIXTURE TRAP: the secret is stored before the anchor is planted; only the listing meets it.
#[test]
fn list_reports_a_chain_save_that_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("fixture: the secret is stored");
    plant_an_invalid_anchor(&store);

    let err = store
        .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect_err("the list reports the unfinished save");

    assert!(matches!(err, SecretStoreError::Io(_)), "{err:?}");
    assert_eq!(err.to_string(), format!("io: {UNFINISHED_AT_THE_ANCHOR}"));
    assert_eq!(
        last_saved_kind(&store).as_deref(),
        Some("SECRET_STORE_READ"),
        "the record is in the file"
    );
}

/// If saving the record of a gap does not finish, the recovery fails and says so; the record is in
/// the file, and the intent stays.
///
/// ⛔ FIXTURE TRAP: a gap, as in [`recovery_gap_reports_an_intent_it_cannot_remove`].
#[test]
fn recovery_gap_names_a_chain_save_that_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).expect("fixture: the store file");
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    write_secret_intent(&store.intent_path, "set", "key_a", 1).expect("fixture: the intent");
    plant_an_invalid_anchor(&store);

    let err = store
        .recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect_err("the recovery reports the unfinished save");

    assert!(
        matches!(err, SecretStoreError::RecoveryFailed(_)),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!("recovery: {UNFINISHED_AT_THE_ANCHOR}")
    );
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        last_saved_kind(&store).as_deref(),
        Some("SECRET_STORE_RECOVERY_GAP"),
        "the record is in the file"
    );
}

/// If the directory cannot be synced after the trace of a recovery was saved, ONE CRITICAL line
/// says so. The recovery still fails because of the intent, and the trace is in the file.
#[test]
fn recovery_names_a_trace_whose_save_does_not_complete() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path());
    std::fs::write(&store.intent_path, b"{corrupt").expect("fixture: a corrupt intent");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    let err = crate::test_support::with_unsyncable_dir(dir.path(), || {
        store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
    })
    .expect_err("a corrupt intent fails the recovery");

    let cause = serde_json::from_str::<serde_json::Value>("{corrupt").expect_err("no JSON");
    assert_eq!(
        err.to_string(),
        format!(
            "recovery: corrupt intent file: {cause} - delete the file, then run the command again: \
             {}",
            store.intent_path.display()
        )
    );
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [(
            crate::report::Stream::Stderr,
            format!(
                "CRITICAL: recovery trace: audit chain written, not completed: I/O error: fsync \
                 dir failed: {}",
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )]
    );
    assert_eq!(
        AuditStore::load_from_file(&store.audit_path, Some(&TEST_CHAIN_KEY))
            .expect("the chain loads")
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["RECOVERY_FAILED"],
        "the trace is in the file"
    );
}

/// If writing the store file fails before the rename, storing ends with the cause: no file, no
/// anchor, and the intent stays.
#[test]
fn store_reports_a_file_it_could_not_write() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path()).with_file_write(write_refused);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let err = store
        .store(
            "key_a",
            &SecretValue::new("val_a".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect_err("the store fails");

    let expected = format!(
        "atomic write: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert!(
        matches!(&err, SecretStoreError::Io(m) if *m == expected),
        "{err:?}"
    );
    assert!(!store.file_path.exists(), "no file is written");
    assert!(store.intent_path.exists(), "the intent stays");
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "no anchor is booked"
    );
}
