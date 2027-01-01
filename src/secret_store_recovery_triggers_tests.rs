//! When the recovery runs and what comes before it: errors before it decides anything, a write at
//! the cap of the chain, and the calls in `store` and `delete`.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod recovery_triggers`). ⛔ PATH TRAP:
//! `super::` is `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those
//! names on.

use super::*;

/// A broken header: `SECRET_STORE_DECRYPT_FAIL`, and the intent STAYS (§6.2 point 5). The read ends
/// as `Decryption` before the recovery decides anything (§6.2 point 2).
///
/// FIXTURE TRAP: there are TWO sizes, since the reader has two ways to `Decryption`: 0 bytes cannot
/// be split into header and tag (`decrypt_file_bytes`), while 69 bytes can and fail at the magic in
/// `SecretFileHeader::from_bytes`.
#[test]
fn recover_pre_window_corrupt_header_emits_decrypt_fail() {
    fn run_case(file_size: usize) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        // Setup: a file that consists only of zeros.
        std::fs::write(&store.file_path, vec![0u8; file_size]).unwrap();
        write_secret_intent(&store.intent_path, "delete", "key_a", 1).unwrap();
        assert!(
            store.intent_path.exists(),
            "setup: the intent must exist before the recovery (file_size={})",
            file_size
        );
        assert!(
            store.file_path.exists(),
            "setup: the file must exist (file_size={})",
            file_size
        );
        assert!(
            !store.audit_path.exists(),
            "setup: audit.json must NOT exist before (otherwise the assert about it says nothing, \
             file_size={})",
            file_size
        );
        assert_eq!(
            audit.records().len(),
            0,
            "setup: the audit MUST be empty (file_size={})",
            file_size
        );

        let pre_records_count = audit.records().len();
        let pre_bytes = std::fs::read(&store.file_path).unwrap();

        let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);

        // The error of the read comes back.
        assert!(
            matches!(result, Err(SecretStoreError::Decryption)),
            "a decryption that fails before the window MUST give Err(Decryption) (file_size={}, \
             got {:?})",
            file_size,
            result
        );

        // The file stays as it was.
        let post_bytes = std::fs::read(&store.file_path).unwrap();
        assert_eq!(
            pre_bytes, post_bytes,
            "V10: the file MUST be unchanged after the failed decryption (file_size={})",
            file_size
        );

        // EXACTLY 1 record DECRYPT_FAIL.
        let records = audit.records();
        let decrypt_fail_records: Vec<_> = records
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_DECRYPT_FAIL")
            .collect();
        assert_eq!(
            decrypt_fail_records.len(),
            1,
            "V4: EXACTLY 1 DECRYPT_FAIL record expected (file_size={}), found {}",
            file_size,
            decrypt_fail_records.len()
        );

        assert_secret_store_audit_schema(
            decrypt_fail_records[0],
            &ExpectedAudit {
                subject_id: TEST_SUBJECT_ID,
                event_kind: "SECRET_STORE_DECRYPT_FAIL",
                detail: "decryption failed",
                resource_ref: "key_a",
            },
        );

        // §6.2 point 5: after an error the intent stays.
        assert!(
            store.intent_path.exists(),
            "the intent file MUST be kept after the error of the decryption (§6.2 point 5, \
             file_size={})",
            file_size
        );
        assert!(
            store.audit_path.exists(),
            "audit.json MUST be written to the disk (file_size={})",
            file_size
        );

        // There is no other record.
        assert_eq!(
            records.len(),
            pre_records_count + 1,
            "V4: EXACTLY +1 record expected (file_size={}), got {}",
            file_size,
            records.len() - pre_records_count
        );
    }

    run_case(0); // Splitting into header and tag, in `decrypt_file_bytes`.
    run_case(69); // The magic, in `from_bytes`.
}

/// The read finds a rollback: `SECRET_STORE_ROLLBACK_DETECTED`, and the intent STAYS
/// (§6.2 point 5).
///
/// FIXTURE TRAP: the anchor MUST be ABOVE the counter of the file (chain 2, file 1); if both were
/// equal, the intent would be discarded. The `expected_counter` of the intent has no say
/// (§6.2 point 1).
#[test]
fn recovery_rollback_detected_intent_kept() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The chain is one step ahead of the file.
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:2",
        "key_a",
    )
    .expect("test: unexpected audit error");

    // The counter must be there, but its value decides nothing (§6.2 point 1).
    write_secret_intent(&store.intent_path, "delete", "key_a", 3).unwrap();

    // The setup is as the cell needs it.
    assert!(
        store.file_path.exists(),
        "setup: secrets.gwss must exist before the recovery (counter of the file = 1)"
    );
    assert!(
        store.intent_path.exists(),
        "setup: pending-secret-op.json must exist before the recovery (expected=3)"
    );
    assert!(
        !store.audit_path.exists(),
        "setup: audit.json must NOT exist before (otherwise the assert about it says nothing)"
    );
    assert_eq!(
        audit.records().len(),
        1,
        "setup: EXACTLY 1 WRITE record (made by hand, counter=2)"
    );
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(2)),
        "setup: counter 2 of the audit > counter 1 of the file ⟹ the verified read gives \
         RollbackDetected before the window is chosen (§6.2 point 2)"
    );

    let pre_records_count = audit.records().len();
    let pre_counter = audit.last_secret_store_counter();
    let pre_bytes = std::fs::read(&store.file_path).unwrap();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    // The error of the read comes back.
    assert!(
        matches!(result, Err(SecretStoreError::RollbackDetected)),
        "a rollback MUST give Err(RollbackDetected), got {:?}",
        result
    );

    // The file stays as it was.
    let post_bytes = std::fs::read(&store.file_path).unwrap();
    assert_eq!(
        pre_bytes, post_bytes,
        "V10: the bytes of the file MUST stay unchanged after the rollback"
    );

    // So does the anchor: ROLLBACK_DETECTED carries no counter.
    assert_eq!(
        audit.last_secret_store_counter(),
        pre_counter,
        "V9: the counter is unchanged after ROLLBACK_DETECTED is emitted"
    );

    // EXACTLY 1 new record, and it is ROLLBACK_DETECTED.
    let records = audit.records();
    let rollback_records: Vec<_> = records
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED")
        .collect();
    assert_eq!(
        rollback_records.len(),
        1,
        "V4: EXACTLY 1 ROLLBACK_DETECTED record expected, found {}",
        rollback_records.len()
    );
    assert_eq!(
        records.len(),
        pre_records_count + 1,
        "V4: EXACTLY +1 record expected, got {}",
        records.len() - pre_records_count
    );

    assert_secret_store_audit_schema(
        rollback_records[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_ROLLBACK_DETECTED",
            detail: "counter regression",
            resource_ref: "key_a",
        },
    );

    // §6.2 point 5: after an error the intent stays.
    assert!(
        store.intent_path.exists(),
        "the intent file MUST be kept after the rollback (§6.2 point 5)"
    );
    assert!(
        store.audit_path.exists(),
        "audit.json MUST be written to the disk"
    );
}

// -- A write whose record is refused at the cap (I-41) --
//
// `secret_store_recovery_tests.rs::recovery_gap_emits_single_event_store_untouched` writes file and
// intent by hand and shows how a gap is CLOSED. The next cell shows how one ARISES in the program:
// `store()` has written the secret when the chain refuses its record. That is what the intent file
// is for (§6.2): it is deleted only after the record is booked, so here it stays.
//
// The chain refuses because SECRET_STORE_WRITE is not exempt from the cap (`is_cap_exempt` in
// `audit_record.rs`), so the normal cap applies, and because a chain without the context for a
// rotation, as in the commands of the CLI, cannot rotate (`audit_append.rs::cap_verdict`).

#[test]
fn secret_write_at_cap_leaves_intent_then_recovery_completes() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let key = test_key();
    let file_path = dir.path().join(SECRET_STORE_FILE);
    let intent_path = dir.path().join("pending-secret-op.json");

    // The chain is at the normal cap and cannot rotate: it refuses a record that is not exempt.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let val = SecretValue::new("sk-gap4-value".to_string());
    let result = store.store("GAP4_KEY", &val, &key, &mut audit, TEST_SUBJECT_ID);

    // (A) The error says that the file is already written (`WrittenAuditIncomplete`,
    //     SECRET_STORE_SPEC §6.2), and its cause is the cap.
    match &result {
        Err(SecretStoreError::WrittenAuditIncomplete { cause })
            if matches!(
                **cause,
                SecretStoreError::Audit(crate::audit::AuditError::RuntimeCapReached)
            ) => {}
        other => {
            panic!(
                "A: store() at the cap must fail with \
                 WrittenAuditIncomplete(Audit(RuntimeCapReached)), was: {other:?}"
            )
        }
    }

    // (B) The secret is on disk.
    assert!(
        file_path.exists(),
        "B: the file of the secrets must be written (atomic_write runs before the emit)"
    );
    let header = read_header_only(&file_path).expect("B: the head is readable");
    assert_eq!(
        header.counter, 1,
        "B: ss_counter must be raised: the write succeeded"
    );

    // (C) The intent stays.
    assert!(
        intent_path.exists(),
        "C: the intent file MUST stay behind, otherwise the write would leave no trace and could \
         not be recovered"
    );

    // (D) The record is missing: the chain has refused it.
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_WRITE"),
        "D: at the cap there must be NO SECRET_STORE_WRITE record"
    );

    // The chain has room again, as after a rotation, and the recovery closes the gap.
    audit.set_total_bytes_for_test(0);
    let recovered = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        recovered.is_ok(),
        "E: the recovery must carry out the gap, was: {recovered:?}"
    );

    // (E) The intent is gone.
    assert!(
        !intent_path.exists(),
        "E: the intent file must be removed after the successful recovery"
    );

    // (F) A gap event, not the event of the operation (§6.2, points 2 and 3).
    let gap: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .collect();
    assert_eq!(
        gap.len(),
        1,
        "F: exactly ONE SECRET_STORE_RECOVERY_GAP (§6.2 point 3), records: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (&r.event_kind, &r.detail))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        gap[0].detail, "ss_counter:1",
        "F: detail MUST have ss_counter:<file_counter> (§6.2 point 3)"
    );
    assert_eq!(
        gap[0].resource_ref, "",
        "F: resource_ref MUST be empty (§6.2 point 3)"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_WRITE"),
        "F: no SECRET_STORE_WRITE when the gap is carried out (§6.2 point 3)"
    );

    // (G) The chain verifies.
    audit
        .verify_chain()
        .expect("G: the hash chain must be valid after the late record");
}

// -- Where the recovery runs (SECRET_STORE_SPEC §6.2 point 9) --

/// Makes a gap in the way the program does: `store()` writes the file, the chain refuses the record
/// at its cap, and the intent stays.
///
/// FIXTURE TRAP: the chain is put to its cap only for this call and back afterwards, or it would
/// refuse the later records of the cell too.
fn ak_p7_make_gap_via_cap(store: &FileSecretStore, audit: &mut KeyedChain, name: &str) {
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let val = SecretValue::new("gap-value".to_string());
    let result = store.store(name, &val, &test_key(), audit, TEST_SUBJECT_ID);
    // The error says both: the file is written, and the record was refused at the cap.
    assert!(
        matches!(
            &result,
            Err(SecretStoreError::WrittenAuditIncomplete { cause })
                if matches!(
                    **cause,
                    SecretStoreError::Audit(crate::audit::AuditError::RuntimeCapReached)
                )
        ),
        "fixture: store() at the cap must fail with \
         WrittenAuditIncomplete(Audit(RuntimeCapReached)), was: {result:?}"
    );
    assert!(
        store.intent_path.exists(),
        "fixture: the intent must stay behind as the COMMIT POINT"
    );
    audit.set_total_bytes_for_test(0);
}

/// store() runs the recovery BEFORE it takes the lock: it closes the gap of the first write
/// (§6.2 point 2: empty chain, file at `FIRST_WRITE_COUNTER`) and then stores the new value.
///
/// FIXTURE TRAP: without the recovery the second `store()` would end as `RollbackDetected`, since
/// the chain has no anchor.
#[test]
fn ak_p7_a_store_runs_recovery_gap_before_locking() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    ak_p7_make_gap_via_cap(&store, &mut audit, "K1");

    let val2 = SecretValue::new("second-value".to_string());
    let result = store.store("K2", &val2, &test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "R1: store() MUST run the recovery BEFORE it takes the lock; without it the check of the \
         anchor meets the empty chain (RollbackDetected), was: {result:?}"
    );

    let gap: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .collect();
    assert_eq!(
        gap.len(),
        1,
        "R1: exactly ONE gap event for the lost operation, records: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (&r.event_kind, &r.detail))
            .collect::<Vec<_>>()
    );
    assert_eq!(gap[0].detail, "ss_counter:1", "R1: §6.2 P3 detail-Format");
    assert_eq!(gap[0].resource_ref, "", "R1: §6.2 P3 resource_ref is empty");

    assert_eq!(
        audit.last_secret_store_counter().unwrap(),
        Some(2),
        "R1: after the gap is carried out AND the new write the anchor has the value 2: what is \
         measured is the anchor, not the number of events"
    );
    audit
        .verify_chain()
        .expect("R1: the chain must be intact after gap + write");
}

/// store() discards an open intent if the counters are equal, and leaves a record (§6.2 point 2).
///
/// FIXTURE TRAP: the intent is written by hand, since the way through the cap always leaves a gap.
#[test]
fn ak_p7_b_store_runs_recovery_discard_and_leaves_trace() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let val0 = SecretValue::new("first".to_string());
    store
        .store("K0", &val0, &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("fixture: the first store() must succeed");
    assert_eq!(
        audit.last_secret_store_counter().unwrap(),
        Some(1),
        "fixture: anchor == file_counter == 1"
    );

    write_secret_intent(&store.intent_path, "set", "K0", 1).unwrap();

    let val1 = SecretValue::new("second".to_string());
    store
        .store("K1", &val1, &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("R1: store() must go through as usual after the discarding");

    assert_eq!(
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
            .count(),
        0,
        "R1: with file == audit there must be NO gap event (§6.2 P2)"
    );
    let discarded: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "RECOVERY_DISCARDED")
        .collect();
    assert_eq!(
        discarded.len(),
        1,
        "R1: the discarding MUST leave a trace (§6.2 P6): without it store() would overwrite the \
         foreign intent in silence"
    );
    assert_eq!(
        discarded[0].detail, "intent cleared without recovery",
        "R1: §6.2 P6 the fixed detail"
    );
    assert_eq!(
        discarded[0].policy_hash, "none",
        "R1: the same placeholder as on the side of the kill switch (POLICY_SPEC §6)"
    );
    audit
        .verify_chain()
        .expect("R1: the chain must be intact after discarding + write");
}

/// delete() runs the recovery in the same way, by a call of its own.
#[test]
fn ak_p7_c_delete_runs_recovery_before_locking() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    ak_p7_make_gap_via_cap(&store, &mut audit, "K1");

    let result = store.delete("K1", &test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "R1: delete() MUST run the recovery BEFORE it takes the lock, was: {result:?}"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
            .count(),
        1,
        "R1: the gap is carried out on the path of delete too"
    );
    assert_eq!(
        audit.last_secret_store_counter().unwrap(),
        Some(2),
        "R1: the anchor after the gap is carried out + DELETE"
    );
    audit.verify_chain().expect("R1: the chain is intact");
}

/// `load` must NOT run the recovery (§6.2 point 9 (c)): the gap event is exempt from the cap and
/// must not arise with every request.
#[test]
fn ak_p7_d_load_must_not_run_recovery() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let val = SecretValue::new("payload".to_string());
    store
        .store("K0", &val, &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("fixture: store() must succeed");
    write_secret_intent(&store.intent_path, "set", "K0", 1).unwrap();

    let loaded = store.load("K0", &test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(loaded.is_ok(), "fixture: load() must succeed");

    assert!(
        store.intent_path.exists(),
        "load() must NOT start the recovery: the intent must stay untouched, otherwise every \
         request would make the gap event, which is exempt from the cap"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "RECOVERY_DISCARDED"
                || r.event_kind == "SECRET_STORE_RECOVERY_GAP")
            .count(),
        0,
        "R3: no event of a recovery on the path of load"
    );
}

/// The gap event carries the anchor and is exempt from the normal cap (§6.2 point 3).
///
/// FIXTURE TRAP: the chain is put to its cap again for the recovery, since
/// [`ak_p7_make_gap_via_cap`] puts it back.
#[test]
fn ak_p7_e_recovery_gap_event_is_cap_exempt() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    ak_p7_make_gap_via_cap(&store, &mut audit, "K1");

    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "R5: carrying out the gap MUST succeed at the normal cap (reserve), was: {result:?}"
    );

    let gap: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .collect();
    assert_eq!(gap.len(), 1, "R5: exactly ONE gap event");
    assert_eq!(gap[0].detail, "ss_counter:1", "R5: §6.2 P3 detail-Format");
    assert_eq!(
        audit.last_secret_store_counter().unwrap(),
        Some(1),
        "R5: the anchor MUST be raised: what is measured is the anchor, not the event"
    );
}
