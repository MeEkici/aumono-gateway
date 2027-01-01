//! The records of the secret store by `SECRET_STORE_SPEC` §8.1: their form and subject on each way,
//! and the trace of a read that failed.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod audit`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- The form of the records (§8.1) --

/// Storing, a refused value, loading, listing and deleting each book one record in the form of
/// §8.1, as §12 demands; all 14 fields are checked.
#[test]
fn audit_event_schema_uniform_secret_store() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let key = test_key();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // 1: store() books SECRET_STORE_WRITE.
    let val = SecretValue::new("api-key-value".to_string());
    store
        .store("KEY1", &val, &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();

    // 2: store() refuses an empty value: SECRET_STORE_REJECTED.
    let empty = SecretValue::new("".to_string());
    store
        .store("KEY_BAD", &empty, &key, &mut audit, TEST_SUBJECT_ID)
        .expect_err("an empty value is rejected");

    // 3: load() books SECRET_STORE_READ.
    let _ = store
        .load("KEY1", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();

    // 4: list_names() books SECRET_STORE_READ with "list".
    let _ = store.list_names(&key, &mut audit, TEST_SUBJECT_ID).unwrap();

    // 5: delete() books SECRET_STORE_DELETE.
    store
        .delete("KEY1", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();

    let records = audit.records();
    assert_eq!(
        records.len(),
        5,
        "expected 5 records, has {}",
        records.len()
    );

    // 1: the first write.
    assert_secret_store_audit_schema(
        &records[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_WRITE",
            detail: "ss_counter:1",
            resource_ref: "KEY1",
        },
    );

    // 2: the refused value.
    assert_secret_store_audit_schema(
        &records[1],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_REJECTED",
            detail: "invalid secret value: secret value must not be empty",
            resource_ref: "KEY_BAD",
        },
    );

    // 3: the load.
    assert_secret_store_audit_schema(
        &records[2],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_READ",
            detail: "ok",
            resource_ref: "KEY1",
        },
    );

    // 4: the listing.
    assert_secret_store_audit_schema(
        &records[3],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_READ",
            detail: "list",
            resource_ref: "",
        },
    );

    // 5: the delete.
    assert_secret_store_audit_schema(
        &records[4],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_DELETE",
            detail: "ss_counter:2",
            resource_ref: "KEY1",
        },
    );
}

/// store(), load(), list_names() and delete() book the subject of their caller unchanged (§8.1,
/// §12). Three different subjects, so a fixed one fails. The recovery has a cell of its own.
#[test]
fn audit_subject_id_caller_propagation() {
    fn iterate(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let val = SecretValue::new("v".to_string());

        // The four operations, one after the other.
        store
            .store("K", &val, &key, &mut audit, subject_id)
            .unwrap();
        let _ = store.load("K", &key, &mut audit, subject_id).unwrap();
        let _ = store.list_names(&key, &mut audit, subject_id).unwrap();
        store.delete("K", &key, &mut audit, subject_id).unwrap();

        // EXACTLY one record each.
        let records = audit.records();
        assert_eq!(
            records.len(),
            4,
            "round '{}': expected 4 records, has {}",
            subject_id,
            records.len()
        );

        // store()
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_WRITE",
                detail: "ss_counter:1",
                resource_ref: "K",
            },
        );
        // load()
        assert_secret_store_audit_schema(
            &records[1],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_READ",
                detail: "ok",
                resource_ref: "K",
            },
        );
        // list_names()
        assert_secret_store_audit_schema(
            &records[2],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_READ",
                detail: "list",
                resource_ref: "",
            },
        );
        // delete()
        assert_secret_store_audit_schema(
            &records[3],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_DELETE",
                detail: "ss_counter:2",
                resource_ref: "K",
            },
        );
    }

    // Two subjects as the callers give them, and a free text: the store does not check it (§4.2).
    iterate("uid:9999");
    iterate("uid:42");
    iterate("request-subject-12345");
}

/// `recover_pending_secret_op` books the subject of its caller (§8.1), here when it discards an
/// intent. Two different subjects, so a fixed one fails.
#[test]
fn audit_subject_id_recover_internal_propagation() {
    fn run_iteration(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        // Setup: a stored secret with its anchor.
        let val = SecretValue::new("recover-val".to_string());
        store
            .store("REC_KEY", &val, &key, &mut audit, subject_id)
            .unwrap();

        // Setup: the intent of a delete that ended before it wrote the file.
        let intent_path = dir.path().join("pending-secret-op.json");
        let intent_json = serde_json::json!({
            "op": "delete",
            "name": "REC_KEY",
            "expected_counter": 2_u64
        });
        std::fs::write(&intent_path, intent_json.to_string()).unwrap();

        store
            .recover_pending_secret_op(&key, &mut audit, subject_id)
            .unwrap();

        // EXACTLY 2 records.
        let records = audit.records();
        assert_eq!(
            records.len(),
            2,
            "round '{}': expected 2 records, has {}",
            subject_id,
            records.len()
        );

        // The write of the setup.
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_WRITE",
                detail: "ss_counter:1",
                resource_ref: "REC_KEY",
            },
        );

        // The discarded intent (§6.2 point 6).
        assert_secret_store_audit_schema(
            &records[1],
            &ExpectedAudit {
                subject_id,
                event_kind: "RECOVERY_DISCARDED",
                detail: "intent cleared without recovery",
                resource_ref: "REC_KEY",
            },
        );
    }

    run_iteration("uid:7777");

    run_iteration("uid:42");
}

/// A chain loads and verifies whatever its subjects are: "system", as records from before §8.1 have
/// it, `uid:<UID>`, and free text (§12).
#[test]
fn audit_event_schema_mixed_log_pre_post_compatible() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join("audit.json");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // Two records with "system".
    emit_secret_audit(
        &mut audit,
        "system",
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "OLD_KEY",
    )
    .expect("test: unexpected audit error");
    emit_secret_audit(
        &mut audit,
        "system",
        EventKind::SecretStoreDelete,
        "ss_counter:2",
        "OLD_KEY",
    )
    .expect("test: unexpected audit error");

    // One with `uid:<UID>` and one with free text.
    emit_secret_audit(
        &mut audit,
        "uid:1000",
        EventKind::SecretStoreWrite,
        "ss_counter:3",
        "NEW_KEY",
    )
    .expect("test: unexpected audit error");
    emit_secret_audit(
        &mut audit,
        "request-subject-abc",
        EventKind::SecretStoreRead,
        "ok",
        "NEW_KEY",
    )
    .expect("test: unexpected audit error");

    audit.save_to_file(&audit_path).unwrap();

    // Loading with the key also verifies the chain.
    let reloaded = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).unwrap();
    assert_eq!(
        reloaded.records().len(),
        4,
        "mixed log: all 4 records must be loaded"
    );

    let recs = reloaded.records();

    assert_secret_store_audit_schema(
        &recs[0],
        &ExpectedAudit {
            subject_id: "system",
            event_kind: "SECRET_STORE_WRITE",
            detail: "ss_counter:1",
            resource_ref: "OLD_KEY",
        },
    );

    assert_secret_store_audit_schema(
        &recs[1],
        &ExpectedAudit {
            subject_id: "system",
            event_kind: "SECRET_STORE_DELETE",
            detail: "ss_counter:2",
            resource_ref: "OLD_KEY",
        },
    );

    assert_secret_store_audit_schema(
        &recs[2],
        &ExpectedAudit {
            subject_id: "uid:1000",
            event_kind: "SECRET_STORE_WRITE",
            detail: "ss_counter:3",
            resource_ref: "NEW_KEY",
        },
    );

    assert_secret_store_audit_schema(
        &recs[3],
        &ExpectedAudit {
            subject_id: "request-subject-abc",
            event_kind: "SECRET_STORE_READ",
            detail: "ok",
            resource_ref: "NEW_KEY",
        },
    );
}

// -- A store file that cannot be read --
//
// A read that fails with `Io` is booked as SECRET_STORE_FAILED (§6.3, §8). There are no cells for
// `JsonParse`, since reading never gives it: a plaintext in another form is `Decryption`, without a
// hint (§9.3, `json_to_secrets`). There are none for `KeyDerivation` either, since the derivation
// does not fail with the fixed lengths of the program.

/// store() cannot read the file (mode 000): exactly one record SECRET_STORE_FAILED, and anchor and
/// file stay as they were. Three different subjects, so a fixed one fails; the cells for load(),
/// delete(), the recovery and list_names() below have the same form.
#[test]
fn store_io_emits_audit_failed() {
    if skip_if_root() {
        return;
    }

    fn run_case(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let val = SecretValue::new("v".to_string());

        // Setup: a valid file without a record in the chain.
        write_store_file(
            dir.path(),
            &BTreeMap::from([("setup-key".to_string(), "setup-val".to_string())]),
            &key,
            1,
        )
        .unwrap();

        let file_path = dir.path().join(SECRET_STORE_FILE);
        let pre_bytes = std::fs::read(&file_path).unwrap();
        let pre_counter = audit.last_secret_store_counter();
        let pre_records_count = audit.records().len();

        chmod_zero(&file_path);

        let result = store.store("test-key", &val, &key, &mut audit, subject_id);

        chmod_restore(&file_path);

        let refused = unreadable_store(&file_path);
        assert_eq!(refusal(result), refused);

        // EXACTLY one new record.
        let records = audit.records();
        assert_eq!(
            records.len(),
            pre_records_count + 1,
            "V4: exactly 1 new SECRET_STORE_FAILED record expected (subject_id='{}')",
            subject_id
        );

        assert_secret_store_audit_schema(
            records.last().unwrap(),
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_FAILED",
                detail: &refused,
                resource_ref: "test-key",
            },
        );

        // The anchor stays.
        assert_eq!(
            audit.last_secret_store_counter(),
            pre_counter,
            "V9: the counter MUST be unchanged after the FAILED path (subject_id='{}')",
            subject_id
        );

        // The file stays; nothing was written.
        let post_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(
            pre_bytes, post_bytes,
            "V10: the bytes of the file MUST be unchanged after the FAILED path (subject_id='{}')",
            subject_id
        );
    }

    run_case("uid:9999");
    run_case("uid:42");
    run_case("uid:1000");
}

/// load() cannot read the file: SECRET_STORE_FAILED.
#[test]
fn load_io_emits_audit_failed() {
    if skip_if_root() {
        return;
    }

    fn run_case(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        write_store_file(
            dir.path(),
            &BTreeMap::from([("test-key".to_string(), "test-val".to_string())]),
            &key,
            1,
        )
        .unwrap();

        let file_path = dir.path().join(SECRET_STORE_FILE);
        let pre_bytes = std::fs::read(&file_path).unwrap();
        let pre_counter = audit.last_secret_store_counter();
        let pre_records_count = audit.records().len();

        chmod_zero(&file_path);
        let result = store.load("test-key", &key, &mut audit, subject_id);
        chmod_restore(&file_path);

        let refused = unreadable_store(&file_path);
        assert_eq!(refusal(result), refused);

        let records = audit.records();
        assert_eq!(records.len(), pre_records_count + 1);
        assert_secret_store_audit_schema(
            records.last().unwrap(),
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_FAILED",
                detail: &refused,
                resource_ref: "test-key",
            },
        );

        assert_eq!(audit.last_secret_store_counter(), pre_counter);
        let post_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(pre_bytes, post_bytes);
    }

    run_case("uid:9999");
    run_case("uid:42");
    run_case("uid:1000");
}

/// delete() cannot read the file: SECRET_STORE_FAILED.
#[test]
fn delete_io_emits_audit_failed() {
    if skip_if_root() {
        return;
    }

    fn run_case(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        write_store_file(
            dir.path(),
            &BTreeMap::from([("test-key".to_string(), "test-val".to_string())]),
            &key,
            1,
        )
        .unwrap();

        let file_path = dir.path().join(SECRET_STORE_FILE);
        let pre_bytes = std::fs::read(&file_path).unwrap();
        let pre_counter = audit.last_secret_store_counter();
        let pre_records_count = audit.records().len();

        chmod_zero(&file_path);
        let result = store.delete("test-key", &key, &mut audit, subject_id);
        chmod_restore(&file_path);

        let refused = unreadable_store(&file_path);
        assert_eq!(refusal(result), refused);

        let records = audit.records();
        assert_eq!(records.len(), pre_records_count + 1);
        assert_secret_store_audit_schema(
            records.last().unwrap(),
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_FAILED",
                detail: &refused,
                resource_ref: "test-key",
            },
        );

        assert_eq!(audit.last_secret_store_counter(), pre_counter);
        let post_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(pre_bytes, post_bytes);
    }

    run_case("uid:9999");
    run_case("uid:42");
    run_case("uid:1000");
}

/// The recovery cannot read the file: `SECRET_STORE_FAILED` with the class `io:` (§8), and the
/// intent STAYS (§6.2 point 5). This error comes from reading the file, before it is decrypted; a
/// file that cannot be read is not taken for a missing one (§6.2 point 2).
#[test]
fn recover_io_emits_audit_failed() {
    if skip_if_root() {
        return;
    }

    fn run_case(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let key = test_key();

        // Setup: a valid store with "key_a".
        let mut secrets = BTreeMap::new();
        secrets.insert("key_a".to_string(), "val_a".to_string());
        write_store_file(dir.path(), &secrets, &key, 1).unwrap();

        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        // The intent: delete "key_a", with 2 as the next counter.
        write_secret_intent(&store.intent_path, "delete", "key_a", 2).unwrap();
        assert!(store.intent_path.exists(), "intent must exist pre-recover");

        let pre_bytes = std::fs::read(&store.file_path).unwrap();
        let pre_counter = audit.last_secret_store_counter();
        let pre_records_count = audit.records().len();

        chmod_zero(&store.file_path);
        let result = store.recover_pending_secret_op(&key, &mut audit, subject_id);
        chmod_restore(&store.file_path);

        // The error is `Io` itself, not `RecoveryFailed` (§6.2 point 5).
        let refused = unreadable_store(&store.file_path);
        assert_eq!(refusal(result), refused);

        let records = audit.records();
        assert_eq!(records.len(), pre_records_count + 1);
        assert_secret_store_audit_schema(
            records.last().unwrap(),
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_FAILED",
                detail: &refused,
                resource_ref: "key_a",
            },
        );

        assert_eq!(audit.last_secret_store_counter(), pre_counter);
        let post_bytes = std::fs::read(&store.file_path).unwrap();
        assert_eq!(pre_bytes, post_bytes);

        // §6.2 point 5: after an error the intent stays.
        assert!(
            store.intent_path.exists(),
            "the intent file MUST be kept after an Io error (§6.2 point 5, subject_id='{}')",
            subject_id
        );
        assert!(
            store.audit_path.exists(),
            "audit.json MUST be written to the disk (subject_id='{}')",
            subject_id
        );
    }

    run_case("uid:9999");
    run_case("uid:42");
    run_case("uid:1000");
}

/// list_names() cannot read the file: SECRET_STORE_FAILED, with an empty resource_ref, since a
/// listing asks for no name.
#[test]
fn list_names_io_emits_audit_failed() {
    if skip_if_root() {
        return;
    }

    fn run_case(subject_id: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        write_store_file(
            dir.path(),
            &BTreeMap::from([("test-key".to_string(), "test-val".to_string())]),
            &key,
            1,
        )
        .unwrap();

        let file_path = dir.path().join(SECRET_STORE_FILE);
        let pre_bytes = std::fs::read(&file_path).unwrap();
        let pre_counter = audit.last_secret_store_counter();
        let pre_records_count = audit.records().len();

        chmod_zero(&file_path);
        let result = store.list_names(&key, &mut audit, subject_id);
        chmod_restore(&file_path);

        let refused = unreadable_store(&file_path);
        assert_eq!(refusal(result), refused);

        let records = audit.records();
        assert_eq!(records.len(), pre_records_count + 1);
        assert_secret_store_audit_schema(
            records.last().unwrap(),
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_FAILED",
                detail: &refused,
                resource_ref: "",
            },
        );

        assert_eq!(audit.last_secret_store_counter(), pre_counter);
        let post_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(pre_bytes, post_bytes);
    }

    run_case("uid:9999");
    run_case("uid:42");
    run_case("uid:1000");
}

/// The chain still verifies after several records SECRET_STORE_FAILED, from a load, a listing and a
/// delete that cannot read the file.
#[test]
fn audit_chain_intact_after_ft_l_failed_events() {
    if skip_if_root() {
        return;
    }

    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let key = test_key();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_store_file(
        dir.path(),
        &BTreeMap::from([("k".to_string(), "v".to_string())]),
        &key,
        1,
    )
    .unwrap();

    let file_path = dir.path().join(SECRET_STORE_FILE);
    chmod_zero(&file_path);

    // Three operations that fail, each with another subject.
    store
        .load("k", &key, &mut audit, "uid:1")
        .map(drop)
        .expect_err("an unreadable store fails the load");
    store
        .list_names(&key, &mut audit, "uid:2")
        .map(drop)
        .expect_err("an unreadable store fails the listing");
    store
        .delete("k", &key, &mut audit, "uid:3")
        .expect_err("an unreadable store fails the delete");

    chmod_restore(&file_path);

    // One record each.
    let records = audit.records();
    let failed_count = records
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_FAILED")
        .count();
    assert_eq!(
        failed_count, 3,
        "V12: 3 FAILED records expected (load/list_names/delete through Io)"
    );

    // `verify_chain` checks prev_hash, record_hash and, with the key of the chain, the HMAC.
    audit
        .verify_chain()
        .expect("V12: the chain of the prev_hash MUST be intact after the FAILED events");
}

/// A delete() that fails while reading the file gives the lock back (§13 no. 26): the next delete()
/// succeeds. If the lock were still held, that one would fail at once with `LockFailed`;
/// `acquire_lock` never waits.
///
/// The cell does NOT show that the lock is held during the operation: a delete() that let go of it
/// too early would pass here.
#[test]
fn delete_io_v11_lock_released_after_failed() {
    if skip_if_root() {
        return;
    }

    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let key = test_key();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "v".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    // FIXTURE TRAP: the SECOND delete can read the file and gets to the check for a rollback;
    // without this anchor it would end there.
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");

    let file_path = dir.path().join(SECRET_STORE_FILE);

    // The first delete cannot read the file.
    chmod_zero(&file_path);
    let result1 = store.delete("KEY", &key, &mut audit, TEST_SUBJECT_ID);
    chmod_restore(&file_path);

    assert_eq!(refusal(result1), unreadable_store(&file_path), "fixture");

    // The second one gets the lock and succeeds.
    let result2 = store.delete("KEY", &key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        result2.is_ok(),
        "V11: the second delete after the Io FAILED MUST give Ok (no deadlock), got {:?}",
        result2
    );
}
