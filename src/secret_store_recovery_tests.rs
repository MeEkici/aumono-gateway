//! The recovery of an operation that was interrupted (`SECRET_STORE_SPEC` §6.2): file and chain
//! decide what happens, never the intent.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod recovery`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- Recovery (§6.2, §12) --

#[test]
fn recovery_no_intent_noop() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(result.is_ok(), "no intent → noop");
}

// -- An intent that cannot be used --

/// The recovery ends at the intent of `store` with `message` and what to do: only
/// `RECOVERY_FAILED` is booked, with `record` and `name`, in the chain and on disk, and the intent
/// stays.
fn assert_intent_refused(store: &FileSecretStore, name: &str, record: &str, message: &str) {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);

    assert_eq!(
        refusal(result),
        format!("recovery: {message}{}", delete_and_repeat(store))
    );
    let on_disk = AuditStore::load_from_file(&store.audit_path, Some(&TEST_CHAIN_KEY))
        .expect("the trace is on disk");
    for (place, records) in [("chain", audit.records()), ("disk", on_disk.records())] {
        let [failed] = records else {
            panic!("one record in the {place}: {records:?}");
        };
        assert_secret_store_audit_schema(
            failed,
            &ExpectedAudit {
                subject_id: TEST_SUBJECT_ID,
                event_kind: "RECOVERY_FAILED",
                detail: record,
                resource_ref: name,
            },
        );
    }
    assert!(store.intent_path.exists(), "the intent stays");
}

/// As [`assert_intent_refused`], for an intent with the content `intent`.
fn assert_intent_text_refused(intent: &str, name: &str, record: &str, message: &str) {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    std::fs::write(&store.intent_path, intent).unwrap();
    assert_intent_refused(&store, name, record, message);
}

/// A directory in the place of the intent cannot be read.
#[test]
fn recovery_intent_cannot_read_intent_emits_audit() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    std::fs::create_dir(&store.intent_path).unwrap();

    let cause = "not a regular file (FIFO/device/directory rejected)";
    assert_intent_refused(
        &store,
        "",
        &format!("cannot read intent: {cause}"),
        &format!("cannot read intent file: {cause}"),
    );
}

#[test]
fn recovery_intent_missing_op_emits_audit() {
    for intent in [
        r#"{"name":"x","expected_counter":1}"#,
        r#"{"op":1,"name":"x","expected_counter":1}"#,
    ] {
        let missing = "intent missing 'op'";
        assert_intent_text_refused(intent, "", missing, missing);
    }
}

#[test]
fn recovery_intent_missing_name_emits_audit() {
    for intent in [
        r#"{"op":"set","expected_counter":1}"#,
        r#"{"op":"set","name":null,"expected_counter":1}"#,
    ] {
        let missing = "intent missing 'name'";
        assert_intent_text_refused(intent, "", missing, missing);
    }
}

#[test]
fn recovery_intent_missing_expected_counter_emits_audit() {
    for intent in [
        r#"{"op":"set","name":"valid_name"}"#,
        r#"{"op":"set","name":"valid_name","expected_counter":"1"}"#,
        r#"{"op":"set","name":"valid_name","expected_counter":-1}"#,
    ] {
        let missing = "intent missing 'expected_counter'";
        assert_intent_text_refused(intent, "valid_name", missing, missing);
    }
}

#[test]
fn recovery_missing_file_empty_chain_discards() {
    // No file and an empty chain: the intent is discarded (§6.2 point 2).
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // An intent without a store file.
    write_secret_intent(&store.intent_path, "set", "api_key", 1).unwrap();

    let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "the discarding MUST succeed (§6.2 point 2): {result:?}"
    );

    // §6.2 point 6: exactly ONE record of the discard.
    let discarded: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "RECOVERY_DISCARDED")
        .collect();
    assert_eq!(
        discarded.len(),
        1,
        "exactly ONE RECOVERY_DISCARDED expected, records: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (&r.event_kind, &r.detail))
            .collect::<Vec<_>>()
    );
    assert_secret_store_audit_schema(
        discarded[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "RECOVERY_DISCARDED",
            detail: "intent cleared without recovery",
            resource_ref: "api_key",
        },
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_FAILED"),
        "no RECOVERY_FAILED: the discarding is no error (§6.2 point 2)"
    );
    assert!(
        !store.intent_path.exists(),
        "the intent MUST be removed after the discarding (§6.2 point 5)"
    );
}

/// An intent that someone has planted deletes NO secret.
///
/// FIXTURE TRAP: the empty chain makes this a gap (§6.2 point 2). The `expected_counter` of the
/// intent has no say in that; it only has to be there (point 1).
#[test]
fn ak_p5_b_forged_intent_must_not_delete_foreign_secret() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    secrets.insert("key_b".to_string(), "val_b".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The attacker plants an intent without knowing the passphrase. Target and counter are free to
    // choose, and no operation was ever interrupted.
    write_secret_intent(&store.intent_path, "delete", "key_b", 2).unwrap();

    // What the cell needs. Each of these has its own message, so that a failure HERE is not taken
    // for a successful attack.
    assert!(
        store.intent_path.exists(),
        "precondition: the intent must be there before the recovery"
    );
    // `RecoveryGap`, since the chain is still empty, as it will be for the recovery; `Strict` would
    // refuse to read here.
    let (before, hdr_before) = read_and_decrypt(
        &store.file_path,
        &key,
        AnchorSource::Chain(&audit),
        AnchorPolicy::RecoveryGap,
    )
    .expect("precondition: the store must be readable before the recovery");
    assert!(
        before.inner().contains_key("key_b"),
        "precondition: key_b must exist before the recovery"
    );
    assert_eq!(
        hdr_before.counter, 1,
        "precondition: counter 1 in the file (otherwise another window takes hold)"
    );
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "precondition: the audit chain is empty"
    );
    drop(before);

    // The operator types the passphrase for any command on secrets.
    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    // Without these two the cell would also pass if the recovery ended early, for example at a
    // wrong key, and key_b was still there only because of that.
    assert!(
        result.is_ok(),
        "not vacuous: the recovery must go through, otherwise the test checks nothing; was: \
         {result:?}"
    );
    assert!(
        !store.intent_path.exists(),
        "not vacuous: a classified window removes the intent"
    );

    // `Strict`: the gap is closed, so the store MUST be readable in the normal way again.
    let (after, _) = read_and_decrypt(
        &store.file_path,
        &key,
        AnchorSource::Chain(&audit),
        AnchorPolicy::Strict,
    )
    .expect("the store must stay readable after the recovery");
    assert!(
        after.inner().contains_key("key_b"),
        "a planted intent must delete NO secret, but key_b is missing after the recovery (§6.2)"
    );
    assert!(
        after.inner().contains_key("key_a"),
        "key_a must not disappear either"
    );
}

/// An intent that someone has planted does not get its counter into the anchor.
///
/// FIXTURE TRAP: the counter of the intent MUST differ from that of the file, or an anchor taken
/// from the intent would be right by chance. It is `u64::MAX`, so that such an anchor would also
/// end the next operation at its `checked_add`: the cell sees the damage and not only a wrong
/// number.
#[test]
fn ak_p5_c_forged_intent_must_not_poison_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, "delete", "key_a", u64::MAX).unwrap();

    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "precondition: the audit chain is empty"
    );
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        1,
        "precondition: counter 1 in the file"
    );

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    assert!(
        result.is_ok(),
        "not vacuous: the recovery must go through, otherwise the test checks nothing; was: \
         {result:?}"
    );
    assert!(
        !store.intent_path.exists(),
        "not vacuous: a classified window removes the intent"
    );

    // First the anchor itself: it comes only from a source that is authenticated.
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "the anchor has the counter of the file, not the one of the intent"
    );

    // Then the effect: the store can still be used, and the counter does not overflow.
    let value = SecretValue::new("val_c".to_string());
    let follow = store.store("key_c", &value, &key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        follow.is_ok(),
        "after the recovery the store must still be usable, was: {follow:?}"
    );
}

/// Recovers a gap (file at 1, empty chain) with the given `op` in the intent, and returns ALL
/// records as (event_kind, resource_ref, detail).
///
/// FIXTURE TRAP: this fn itself checks that the recovery has run through, or an empty list from an
/// early end would look like a result. It filters nothing, so one record too many shows.
fn gap_recovery_all_audit_records(op: &str) -> Vec<(String, String, String)> {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, op, "key_a", 1).unwrap();

    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "precondition ({op}): the audit chain is empty ⟹ a gap by §6.2 P2"
    );
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        1,
        "precondition ({op}): counter 1 in the file (otherwise another window takes hold)"
    );

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "not vacuous ({op}): the recovery must go through, otherwise the test checks nothing; was: \
         {result:?}"
    );
    assert!(
        !store.intent_path.exists(),
        "not vacuous ({op}): a classified window removes the intent"
    );

    audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.clone(),
                r.resource_ref.clone(),
                r.detail.clone(),
            )
        })
        .collect()
}

/// The `op` of the intent does not decide what is booked.
///
/// FIXTURE TRAP: both runs come BEFORE the first assert: the claim is that they give the same.
#[test]
fn ak_p5_a_forged_intent_op_must_not_choose_event_kind() {
    let set_records = gap_recovery_all_audit_records("set");
    let delete_records = gap_recovery_all_audit_records("delete");

    assert_eq!(
        set_records, delete_records,
        "`op` decides what is in the audit"
    );
    assert_eq!(
        set_records,
        vec![(
            "SECRET_STORE_RECOVERY_GAP".to_string(),
            String::new(),
            "ss_counter:1".to_string()
        )],
        "a gap MUST be exactly ONE RECOVERY_GAP with an empty resource_ref"
    );
}

/// A discarded intent MUST leave a record.
///
/// FIXTURE TRAP: before the recovery the anchor must have the counter of the file (1 == 1); with an
/// empty chain this would be a gap and no discard.
#[test]
fn ak_p5_j_discard_must_leave_factual_trace() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "key_a",
    )
    .unwrap();

    // `key_b` is not in the store: the record names what is in the INTENT.
    write_secret_intent(&store.intent_path, "delete", "key_b", 1).unwrap();

    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "precondition: anchor == 1"
    );
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        1,
        "precondition: counter of the file == 1 ⟹ file == audit ⟹ the case of the discarding"
    );
    let records_before = audit.records().len();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    assert!(
        result.is_ok(),
        "not vacuous: the discarding is a classified window; was: {result:?}"
    );
    assert!(
        !store.intent_path.exists(),
        "not vacuous: a classified window removes the intent"
    );

    let added = &audit.records()[records_before..];
    assert_eq!(
        added.len(),
        1,
        "the discarding MUST leave exactly ONE trace; emitted: {added:?}"
    );
    assert_secret_store_audit_schema(
        &added[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "RECOVERY_DISCARDED",
            detail: "intent cleared without recovery",
            resource_ref: "key_b",
        },
    );
}

/// The anchor that closes a gap comes from the counter of the file, not from the intent.
///
/// FIXTURE TRAP: `expected_counter` (3) MUST differ from the counter of the file (1), or the anchor
/// would be right by chance. The file must be at 1: with an empty chain only the VERY FIRST write
/// leaves a gap, and anything higher is a rollback
/// (`empty_chain_gap_only_for_first_write_counter`).
#[test]
fn ak_p5_i_gap_anchor_must_come_from_file_counter() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, "set", "key_a", 3).unwrap();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "not vacuous: the recovery must go through; was: {result:?}"
    );
    assert!(
        !store.intent_path.exists(),
        "not vacuous: a classified window removes the intent"
    );

    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "the anchor MUST be at the authenticated file_counter, not at the value 3 of the intent"
    );

    // The effect: with the 3 of the intent as the anchor, the store with its file at 1 would be
    // locked from now on.
    assert!(
        read_and_decrypt(
            &store.file_path,
            &key,
            AnchorSource::Chain(&audit),
            AnchorPolicy::Strict
        )
        .is_ok(),
        "an anchor taken from the intent locks the own store"
    );
}

/// If the store file is missing, the anchor decides: with a counter in the chain it is a rollback
/// and the intent stays, without one the intent is discarded.
///
/// FIXTURE TRAP: there must be NO store file. The two parts differ only in the anchor of the chain.
#[test]
fn ak_p5_d_missing_file_cells_must_split_by_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "key_a",
    )
    .unwrap();
    write_secret_intent(&store.intent_path, "delete", "key_a", 1).unwrap();
    let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);
    assert_eq!(refusal(result), "rollback detected");
    let [_, missing] = audit.records() else {
        panic!("one record behind the fixture: {:?}", audit.records());
    };
    assert_secret_store_audit_schema(
        missing,
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_ROLLBACK_DETECTED",
            detail: "file missing",
            resource_ref: "key_a",
        },
    );
    assert!(store.intent_path.exists(), "the intent stays");

    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    write_secret_intent(&store.intent_path, "delete", "key_a", 1).unwrap();
    store
        .recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect("without an anchor the intent is discarded");
    let [discarded] = audit.records() else {
        panic!("one record: {:?}", audit.records());
    };
    assert_secret_store_audit_schema(
        discarded,
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "RECOVERY_DISCARDED",
            detail: "intent cleared without recovery",
            resource_ref: "key_a",
        },
    );
    assert!(!store.intent_path.exists(), "the intent is gone");
}

/// A `detail` that cannot be read does not lower the anchor.
///
/// FIXTURE TRAP: there MUST be an older valid event, so that a reader that skipped the broken one
/// would find an anchor that is too low. A reader that finds none at all is the subject of
/// `ak_p5_f`.
#[test]
fn ak_p5_g_malformed_detail_must_not_lower_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    // An older file was put back (counter 1); the chain has the counter 2.
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());

    let chain = |last_detail: &str| {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        emit_secret_audit(
            &mut audit,
            TEST_SUBJECT_ID,
            EventKind::SecretStoreWrite,
            "ss_counter:1",
            "key_a",
        )
        .unwrap();
        emit_secret_audit(
            &mut audit,
            TEST_SUBJECT_ID,
            EventKind::SecretStoreWrite,
            last_detail,
            "key_a",
        )
        .unwrap();
        audit
    };

    let intact = chain("ss_counter:2");
    let broken = chain("ss_counter:abc");
    let read = |chain: &KeyedChain| {
        read_and_decrypt(
            &store.file_path,
            &key,
            AnchorSource::Chain(chain),
            AnchorPolicy::Strict,
        )
    };

    assert_eq!(refusal(read(&intact)), "rollback detected", "fixture");
    assert_eq!(refusal(read(&broken)), unreadable_counter("abc"));
}

/// A chain whose only record is a pivot with the counter `ss_counter`.
fn pivot_chain(ss_counter: &str) -> KeyedChain {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: TEST_SUBJECT_ID,
            action: "audit_rotation",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: &pivot_detail(ss_counter),
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .unwrap();
    audit
}

fn pivot_detail(ss_counter: &str) -> String {
    format!(
        "ks_seq=0;ss_counter={ss_counter};run_active=false;started_seq=none;policy_hash=none;\
         ks_active=none;ks_reset=none"
    )
}

/// The text of the error for a pivot whose counter `ss_counter` is not a number.
fn unreadable_pivot(ss_counter: &str) -> String {
    format!(
        "audit: I/O error: rotation pivot record has malformed anchor snapshot in detail: {:?}",
        pivot_detail(ss_counter)
    )
}

/// A pivot that cannot be read does not switch off the check for a rollback.
///
/// FIXTURE TRAP: the pivot MUST be the ONLY record, so that a reader that skipped it would find no
/// anchor at all. With an older valid event it would find one that is too low (`ak_p5_g`). The two
/// chains differ in exactly one value.
#[test]
fn ak_p5_f_malformed_pivot_must_not_disable_rollback_check() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    // An older file was put back (counter 1); the pivot has the counter 2.
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    let store = FileSecretStore::new(dir.path());

    let read = |chain: &KeyedChain| {
        read_and_decrypt(
            &store.file_path,
            &key,
            AnchorSource::Chain(chain),
            AnchorPolicy::Strict,
        )
    };

    let intact = read(&pivot_chain("2"));
    assert_eq!(refusal(intact), "rollback detected", "fixture");
    let broken = read(&pivot_chain("abc"));
    assert_eq!(refusal(broken), unreadable_pivot("abc"));
}

/// A forged counter in the header does not decide what the recovery does.
///
/// FIXTURE TRAP: the cell checks the forgery BEFORE the recovery, since at a wrong place it would
/// show nothing. Magic and version stay intact, so that parsing the header alone would let it pass.
#[test]
fn ak_p5_e_forged_header_counter_must_not_choose_window() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The counter is in the bytes 21..29, in little endian (`SecretFileHeader::from_bytes`).
    let mut raw = std::fs::read(&store.file_path).unwrap();
    raw[21..29].copy_from_slice(&9u64.to_le_bytes());
    std::fs::write(&store.file_path, &raw).unwrap();

    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        9,
        "fixture: the forgery MUST take hold and differ from the real counter (1)"
    );

    write_secret_intent(&store.intent_path, "set", "key_a", 1).unwrap();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    assert_eq!(refusal(result), "decryption failed");
    let [failed] = audit.records() else {
        panic!("one record: {:?}", audit.records());
    };
    assert_secret_store_audit_schema(
        failed,
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_DECRYPT_FAIL",
            detail: "decryption failed",
            resource_ref: "key_a",
        },
    );
    assert!(store.intent_path.exists(), "the intent stays");
}

/// If the store file is missing, every operation asks the chain whether there ever was one. If the
/// anchor there cannot be read, each of them says so, and none takes the chain for an empty one.
///
/// FIXTURE TRAP: each operation runs in its OWN directory: a store() that succeeds makes the file,
/// and the others would no longer find it missing. The empty and the intact chain are the
/// counterparts.
#[test]
fn ak_p5_h_unreadable_chain_must_fail_closed_in_existence_consumers() {
    let key = test_key();
    let outcome = |mut audit: KeyedChain, which: &str| -> String {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let value = SecretValue::new("val_a".to_string());
        let result = match which {
            "store" => store.store("key_a", &value, &key, &mut audit, TEST_SUBJECT_ID),
            "load" => store
                .load("key_a", &key, &mut audit, TEST_SUBJECT_ID)
                .map(drop),
            "delete" => store.delete("key_a", &key, &mut audit, TEST_SUBJECT_ID),
            _ => store
                .list_names(&key, &mut audit, TEST_SUBJECT_ID)
                .map(drop),
        };
        result.map_or_else(|e| e.to_string(), |()| "ok".to_string())
    };

    let not_found = "secret 'key_a' not found";
    for (which, without_anchor) in [
        ("store", "ok"),
        ("load", not_found),
        ("delete", not_found),
        ("list_names", "ok"),
    ] {
        let empty = outcome(KeyedChain::new(&TEST_CHAIN_KEY), which);
        assert_eq!(empty, without_anchor, "{which}: empty chain");
        let anchored = outcome(pivot_chain("2"), which);
        assert_eq!(anchored, "rollback detected", "{which}: anchored chain");
        let unreadable = outcome(pivot_chain("abc"), which);
        assert_eq!(unreadable, unreadable_pivot("abc"), "{which}: unreadable");
    }
}

/// A second recovery does not raise the anchor again.
///
/// FIXTURE TRAP: after the first run the SAME intent is put back, as after a crash between raising
/// the anchor and deleting the intent. Only the events that carry an anchor are counted: the second
/// run MUST also leave a record of the discard (§6.2 point 6), and that is no second anchor.
#[test]
fn ak_p5_k_repeated_recovery_must_not_raise_anchor_twice() {
    let anchor_events = |a: &AuditStore| -> usize {
        a.records()
            .iter()
            .filter(|r| {
                r.event_kind == "SECRET_STORE_WRITE"
                    || r.event_kind == "SECRET_STORE_DELETE"
                    || r.event_kind == "SECRET_STORE_RECOVERY_GAP"
                    || r.event_kind == "SECRET_STORE_REANCHORED"
            })
            .count()
    };

    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, "set", "key_a", 1).unwrap();
    store
        .recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID)
        .expect("not vacuous: run 1 must go through");
    let after_first = anchor_events(&audit);
    assert_eq!(
        after_first, 1,
        "not vacuous: run 1 MUST create exactly one event that carries the anchor"
    );

    write_secret_intent(&store.intent_path, "set", "key_a", 1).unwrap();
    store
        .recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID)
        .expect("not vacuous: run 2 must go through");

    assert_eq!(
        anchor_events(&audit),
        after_first,
        "the second run must not raise the anchor again"
    );
}

/// A case of `ak_p5_l`: (label, counter of the file, anchor, `op`, `expected_counter`).
type LockCase = (&'static str, Option<u64>, Option<u64>, &'static str, u64);

/// The recovery takes the lock BEFORE it decides anything: if someone else holds it, all four cases
/// end there, and the intent stays. Without the lock they would end differently: counters that are
/// equal (discarded), an empty chain with a file beyond the first write (rollback), an empty chain
/// with the first write (gap), no file (discarded).
///
/// FIXTURE TRAP: the cell checks that the foreign lock really holds. It also runs ALL cases before
/// the assert, so that a failure shows every one of them.
#[test]
fn ak_p5_l_recovery_must_hold_lock_before_window_choice() {
    fn observe(file: Option<u64>, anchor: Option<u64>, op: &str, expected: u64) -> (String, bool) {
        let dir = crate::test_support::tempdir().unwrap();
        let key = test_key();
        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        if let Some(fc) = file {
            let mut secrets = BTreeMap::new();
            secrets.insert("key_a".to_string(), "val_a".to_string());
            write_store_file(dir.path(), &secrets, &key, fc).unwrap();
        }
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
        write_secret_intent(&store.intent_path, op, "key_a", expected).unwrap();

        // The foreign lock; a second attempt shows that it holds.
        let _ext_lock = acquire_lock(&store.file_path).unwrap();
        assert_eq!(
            refusal(acquire_lock(&store.file_path)),
            LOCK_HELD,
            "not vacuous: the foreign lock does not take hold"
        );

        let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
        (refusal(result), store.intent_path.exists())
    }

    let cases: [LockCase; 4] = [
        ("file == anchor", Some(2), Some(2), "delete", 2),
        ("file > anchor, chain empty", Some(2), None, "set", 2),
        ("expected > file", Some(1), None, "set", 2),
        ("the file is missing", None, None, "delete", 1),
    ];

    let actual: Vec<(&str, (String, bool))> = cases
        .iter()
        .map(|(label, file, anchor, op, expected)| (*label, observe(*file, *anchor, op, *expected)))
        .collect();
    let expected: Vec<(&str, (String, bool))> = cases
        .iter()
        .map(|(label, ..)| (*label, (LOCK_HELD.to_string(), true)))
        .collect();

    assert_eq!(
        actual, expected,
        "every case MUST fail at the lock (§6.2 P8) and keep the intent (§6.2 P5)"
    );
}

#[test]
fn recovery_gap_emits_single_event_store_untouched() {
    // The file is written, and the chain has no event of the store: a gap (§6.2 point 2).
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("mykey".to_string(), "myval".to_string());
    // The file was written before the crash.
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, "set", "mykey", 1).unwrap();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "carrying out the gap MUST succeed: {result:?}"
    );

    assert!(
        !store.intent_path.exists(),
        "the intent MUST be removed after the gap is carried out (§6.2 point 5)"
    );

    // §6.2 points 2 and 3: exactly ONE event.
    let gap: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .collect();
    assert_eq!(
        gap.len(),
        1,
        "exactly ONE SECRET_STORE_RECOVERY_GAP expected, records: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (&r.event_kind, &r.detail))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        gap[0].detail, "ss_counter:1",
        "detail MUST have the file_counter (§6.2 point 3)"
    );
    assert_eq!(
        gap[0].resource_ref, "",
        "resource_ref MUST be empty (§6.2 point 3)"
    );
    assert_eq!(
        gap[0].policy_hash, "none",
        "the gap event has the placeholder (§8.1, POLICY_SPEC §6)"
    );

    // The chain is saved.
    let audit_path = dir.path().join("audit.json");
    assert!(audit_path.exists(), "audit must be saved to disk");

    // The recovery has not touched the store file.
    let (after, hdr) = read_and_decrypt(
        &store.file_path,
        &key,
        AnchorSource::Chain(&audit),
        AnchorPolicy::Strict,
    )
    .expect("the store must stay readable after the recovery");
    assert!(
        after
            .inner()
            .get("mykey")
            .is_some_and(|v| v.as_str() == "myval"),
        "the content of the store MUST stay unchanged"
    );
    assert_eq!(after.inner().len(), 1, "no entry may be added or disappear");
    assert_eq!(hdr.counter, 1, "the file must not be written anew");
}

/// With the gap event in it, the saved chain still loads and verifies with its key (§6.2 point 3).
#[test]
fn recovery_gap_event_survives_audit_disk_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let chain_key = [0x42u8; 32];
    let mut secrets = BTreeMap::new();
    secrets.insert("mykey".to_string(), "myval".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let audit_path = dir.path().join("audit.json");

    let mut audit = KeyedChain::new(&chain_key);
    audit.save_to_file(&audit_path).unwrap();

    write_secret_intent(&store.intent_path, "set", "mykey", 1).unwrap();
    store
        .recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID)
        .expect("carrying out the gap MUST succeed");

    let reloaded = KeyedChain::load_without_tail_anchor(&audit_path, &chain_key)
        .expect("the chain MUST stay verifiable after the gap event");
    assert_eq!(
        reloaded.last_secret_store_counter(),
        Ok(Some(1)),
        "the anchor MUST survive the roundtrip over the disk"
    );
}

/// `file_counter == audit_counter`: the intent is discarded, with a record (§6.2, points 2 and 6).
///
/// FIXTURE TRAP: the name in the intent IS in the store; in `ak_p5_j` it is not. Both are needed:
/// the record is about the INTENT and must not depend on whether the store has that name.
#[test]
fn recovery_discard_leaves_trace_for_known_name() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();
    let mut secrets = BTreeMap::new();
    secrets.insert("mykey".to_string(), "myval".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The anchor is at 1, like the file.
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "mykey",
    )
    .expect("test: unexpected audit error");

    // As after a crash between booking the event and deleting the intent.
    write_secret_intent(&store.intent_path, "set", "mykey", 1).unwrap();

    // Without an anchor this would be a gap, and the cell would be about something else.
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "precondition: anchor == 1"
    );
    assert_eq!(
        read_header_only(&store.file_path).unwrap().counter,
        1,
        "precondition: counter of the file == 1 ⟹ file == audit ⟹ the case of the discarding"
    );
    let records_before = audit.records().len();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(result.is_ok(), "the discarding MUST succeed: {result:?}");
    assert!(
        !store.intent_path.exists(),
        "the intent MUST be removed after the discarding (§6.2 point 5)"
    );

    // §6.2 point 6: EVERY discard leaves exactly ONE record.
    let added = &audit.records()[records_before..];
    assert_eq!(
        added.len(),
        1,
        "the discarding MUST leave exactly ONE trace; emitted: {added:?}"
    );
    assert_secret_store_audit_schema(
        &added[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "RECOVERY_DISCARDED",
            detail: "intent cleared without recovery",
            resource_ref: "mykey",
        },
    );
}

#[test]
fn recovery_corrupt_intent_fail_closed() {
    let garbage = "not valid json {{{";
    let cause = serde_json::from_str::<serde_json::Value>(garbage).expect_err("fixture: no JSON");
    assert_intent_text_refused(
        garbage,
        "",
        &format!("corrupt intent: {cause}"),
        &format!("corrupt intent file: {cause}"),
    );
}

// -- Errors on the way, and an intent that decides nothing --

/// A wrong key: `SECRET_STORE_DECRYPT_FAIL`, and the intent stays (§6.2 point 5, §13 #25).
#[test]
fn recovery_with_a_wrong_key_emits_decrypt_fail_intent_kept() {
    let dir = crate::test_support::tempdir().unwrap();
    // Two DIFFERENT keys: the cell depends on the second one not decrypting the file.
    let correct_key = test_key();
    let wrong_key = StoreKey::for_test([0xa5; 32]);

    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &correct_key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    write_secret_intent(&store.intent_path, "delete", "key_a", 2).unwrap();

    let result = store.recover_pending_secret_op(&wrong_key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::Decryption)),
        "a wrong key MUST give Err(Decryption), got {result:?}"
    );

    // Exactly one record, in the form of §8.1.
    let decrypt_fail_records: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_DECRYPT_FAIL")
        .collect();
    assert_eq!(
        decrypt_fail_records.len(),
        1,
        "EXACTLY 1 DECRYPT_FAIL record expected, found {}",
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
        "the intent file MUST be kept after DECRYPT_FAIL (§6.2 point 5)"
    );
    assert!(
        store.audit_path.exists(),
        "audit.json MUST be written to the disk"
    );
}

/// If the chain refuses the event of a read that failed, the recovery returns the reason of the
/// chain, saves no trace and leaves the intent where it is (§6.2 point 5).
///
/// FIXTURE TRAP: the chain is at its cap and cannot rotate, so it refuses the next record that is
/// not exempt. The wrong key makes the decryption fail, and the chain refuses the event of that
/// error.
#[test]
fn recovery_returns_the_refusal_of_the_event_of_a_failed_read_without_a_trace() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    let store = FileSecretStore::new(dir.path());
    write_secret_intent(&store.intent_path, "delete", "key_a", 2).unwrap();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let wrong_key = StoreKey::for_test([0xa5; 32]);
    let result = store.recover_pending_secret_op(&wrong_key, &mut audit, TEST_SUBJECT_ID);

    assert!(
        matches!(
            result,
            Err(SecretStoreError::Audit(
                crate::audit::AuditError::RuntimeCapReached
            ))
        ),
        "{result:?}"
    );
    assert!(audit.records().is_empty(), "the chain refused the record");
    assert!(!store.audit_path.exists(), "no trace on disk");
    assert!(store.intent_path.exists(), "the intent stays");
}

/// §6.2 point 1: the `name` in the intent decides nothing. A name that is not in the store changes
/// neither what the recovery does nor how it ends.
#[test]
fn recovery_unknown_intent_name_has_no_authority() {
    let dir = crate::test_support::tempdir().unwrap();
    let key = test_key();

    // The store has only "key_a".
    let mut secrets = BTreeMap::new();
    secrets.insert("key_a".to_string(), "val_a".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();

    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The intent names another entry.
    write_secret_intent(&store.intent_path, "delete", "nonexistent_key", 2).unwrap();

    let pre_bytes = std::fs::read(&store.file_path).unwrap();
    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);
    assert!(
        result.is_ok(),
        "the name in the intent must not decide the result (§6.2 point 1): {result:?}"
    );

    // §6.2 points 2 and 3: the gap is closed, and the name stays out of the record.
    let gap: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .collect();
    assert_eq!(
        gap.len(),
        1,
        "exactly ONE SECRET_STORE_RECOVERY_GAP expected, records: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (&r.event_kind, &r.detail))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        gap[0].detail, "ss_counter:1",
        "detail MUST come from the verified read (§6.2 point 3)"
    );
    assert_eq!(
        gap[0].resource_ref, "",
        "resource_ref MUST be empty (§6.2 point 3)"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "RECOVERY_FAILED"),
        "no RECOVERY_FAILED: the unknown name decides nothing (§6.2 point 1)"
    );

    // §6.2 point 3: closing the gap does not write the file.
    let post_bytes = std::fs::read(&store.file_path).unwrap();
    assert_eq!(
        pre_bytes, post_bytes,
        "the store file MUST stay unchanged when the gap is carried out"
    );

    assert!(
        !store.intent_path.exists(),
        "the intent MUST be removed after the gap is carried out (§6.2 point 5)"
    );
}

/// §6.2 point 1: an intent with an invalid name is refused as `InvalidName` with what to do, BEFORE
/// the lock and the store file: it is a sign of tampering. Each refusal leaves one record, with the
/// reason alone and without the name, and the intent stays (point 5).
///
/// Without this check such a name could get into the `resource_ref` of a discard (§6.2 point 6),
/// and only the sanitizing in `push_record` (I-44) would stand against it.
#[test]
fn recovery_invalid_name_in_intent_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut refusals = 0;

    // Valid JSON with invalid names; `op` decides nothing.
    for (bad_name, reason) in [
        ("", "must not be empty"),
        ("foo bar", "contains invalid character: 0x20"),
        ("foo\x00bar", "contains invalid character: 0x00"),
        ("..", "must not be '.' or '..'"),
        ("foo\\bar", "contains invalid character: 0x5c"),
    ] {
        for op in ["set", "delete"] {
            let intent = serde_json::json!({
                "op": op,
                "name": bad_name,
                "expected_counter": 1
            });
            std::fs::write(&store.intent_path, intent.to_string().as_bytes()).unwrap();

            let result = store.recover_pending_secret_op(&test_key(), &mut audit, TEST_SUBJECT_ID);
            assert!(
                matches!(result, Err(SecretStoreError::InvalidName(_))),
                "op {op}, name {bad_name:?}: {result:?}"
            );
            assert_eq!(
                refusal(result),
                format!("invalid secret name: {reason}{}", delete_and_repeat(&store)),
                "op {op}, name {bad_name:?}"
            );
            refusals += 1;
            assert_eq!(
                audit.records().len(),
                refusals,
                "one record each, op {op}, name {bad_name:?}"
            );
            assert_secret_store_audit_schema(
                &audit.records()[refusals - 1],
                &ExpectedAudit {
                    subject_id: TEST_SUBJECT_ID,
                    event_kind: "SECRET_STORE_REJECTED",
                    detail: &format!("invalid secret name: {reason}"),
                    resource_ref: "",
                },
            );
            assert!(
                store.intent_path.exists(),
                "the intent stays, op {op}, name {bad_name:?}"
            );
        }
    }
}
