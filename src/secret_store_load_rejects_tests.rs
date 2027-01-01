//! The rule for reading: a value in the file that is not allowed blocks every way that decrypts the
//! file, and never stands in the message (I-25 layer 2).
//! Included via `#[path]` in `secret_store_tests.rs` (`mod load_rejects`). ⛔ PATH TRAP: `super::`
//! is `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// `write_store_file` goes past the rule for writing and puts the values straight into the encrypted
// file, as someone who has the key could do.

/// A store in `dir` with `entries`, past the rule for writing; its chain with the anchor is on
/// disk.
fn store_holding(dir: &Path, entries: &[(&str, &str)]) -> (FileSecretStore, KeyedChain) {
    let secrets: BTreeMap<String, String> = entries
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    write_store_file(dir, &secrets, &test_key(), 1).unwrap();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        entries[0].0,
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.join("audit.json")).unwrap();
    (FileSecretStore::new(dir), audit)
}

/// `result` fails at the entry `name` because of `reason`, and behind the record of the setup only
/// this refusal is booked. Both texts are compared as a whole, so no part of the value is in them.
fn assert_entry_refused<T>(
    result: Result<T, SecretStoreError>,
    audit: &KeyedChain,
    name: &str,
    reason: &str,
) {
    assert_eq!(
        refusal(result),
        format!("loaded invalid secret value for '{name}': {reason}")
    );
    let [_, rejected] = audit.records() else {
        panic!(
            "one record behind the fixture for '{reason}': {:?}",
            audit.records()
        );
    };
    assert_secret_store_audit_schema(
        rejected,
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_LOAD_REJECTED",
            detail: reason,
            resource_ref: name,
        },
    );
}

/// Each class of the rule for reading blocks the load. A value with a character beyond ASCII and a
/// control character is refused as not ASCII.
#[test]
fn load_rejects_invalid_value_with_its_reason() {
    for (value, reason) in [
        ("", "must not be empty"),
        ("naïve-key", "must be ASCII"),
        ("é\r", "must be ASCII"),
        (
            "sk-DEADBEEF-secret\r\nX-Inject: badness",
            "contains control character: 0x0d",
        ),
        ("x\r", "contains control character: 0x0d"),
        ("x\n", "contains control character: 0x0a"),
        ("x\x00y", "contains control character: 0x00"),
        ("x\ty", "contains control character: 0x09"),
        ("x\x0by", "contains control character: 0x0b"),
        ("x\x0cy", "contains control character: 0x0c"),
        ("x\x7fy", "contains control character: 0x7f"),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let (store, mut audit) = store_holding(dir.path(), &[("API_KEY", value)]);

        let result = store.load("API_KEY", &test_key(), &mut audit, TEST_SUBJECT_ID);

        let reason = format!("secret value {reason}");
        assert_entry_refused(result, &audit, "API_KEY", &reason);
    }
}

/// Of two invalid entries every load names the first one in the order of the map, no matter which
/// one is asked for.
#[test]
fn load_first_invalid_in_btreemap_order() {
    let dir = crate::test_support::tempdir().unwrap();
    let entries = [("ZZZ_KEY", "non-ASCII-é"), ("AAA_KEY", "control-\r-byte")];
    let (store, mut audit) = store_holding(dir.path(), &entries);
    let reason = "secret value contains control character: 0x0d";

    for asked in ["AAA_KEY", "ZZZ_KEY"] {
        let result = store.load(asked, &test_key(), &mut audit, TEST_SUBJECT_ID);
        assert_eq!(
            refusal(result),
            format!("loaded invalid secret value for 'AAA_KEY': {reason}"),
            "asked for {asked}"
        );
    }

    let booked: Vec<(&str, &str, &str)> = audit.records()[1..]
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.detail.as_str(),
                r.resource_ref.as_str(),
            )
        })
        .collect();
    assert_eq!(
        booked,
        [("SECRET_STORE_LOAD_REJECTED", reason, "AAA_KEY"); 2]
    );
}

#[test]
fn load_accepts_clean_value() {
    // The counterpart: clean ASCII is not refused.
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_string(), "sk-clean-ascii-123".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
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
        .expect("clean must load");
    assert_eq!(loaded.value().expose(), "sk-clean-ascii-123");

    // Nothing is booked as refused.
    let recs = audit.records();
    assert!(
        !recs
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_LOAD_REJECTED"),
        "no LOAD_REJECTED for clean value"
    );
}

/// The rule for reading checks EVERY entry: an invalid one behind a valid one blocks the store, and
/// loading the valid one fails too, with the name of the invalid one. Fixture trap: the valid entry
/// comes before the invalid one in the order of the map.
#[test]
fn load_rejects_an_invalid_entry_behind_a_valid_one() {
    let dir = crate::test_support::tempdir().unwrap();
    let entries = [("AAA_KEY", "sk-clean"), ("ZZZ_KEY", "x\ry")];
    let (store, mut audit) = store_holding(dir.path(), &entries);

    let result = store.load("AAA_KEY", &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert_entry_refused(
        result,
        &audit,
        "ZZZ_KEY",
        "secret value contains control character: 0x0d",
    );
}

/// Loading returns the value of the entry that was NAMED, also among several valid ones. Fixture
/// trap: the three values differ, and the cell does not load them in the order of the map.
#[test]
fn load_returns_the_value_of_the_named_entry_among_several() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("A".to_string(), "val-a".to_string());
    secrets.insert("B".to_string(), "val-b".to_string());
    secrets.insert("C".to_string(), "val-c".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "A",
    )
    .expect("test: unexpected audit error");

    for (name, value) in [("B", "val-b"), ("C", "val-c"), ("A", "val-a")] {
        let loaded = store
            .load(name, &key, &mut audit, TEST_SUBJECT_ID)
            .unwrap_or_else(|e| panic!("{name} must load: {e}"));
        assert_eq!(loaded.value().expose(), value, "the value of {name}");
    }
}

/// An invalid entry also blocks deleting another one, and the file stays as it was.
#[test]
fn delete_rejects_when_existing_invalid_value() {
    let dir = crate::test_support::tempdir().unwrap();
    let entries = [("BAD_KEY", "old\r\nbad"), ("OTHER", "clean")];
    let (store, mut audit) = store_holding(dir.path(), &entries);
    let before = std::fs::read(&store.file_path).unwrap();

    let result = store.delete("OTHER", &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert_entry_refused(
        result,
        &audit,
        "BAD_KEY",
        "secret value contains control character: 0x0d",
    );
    assert!(std::fs::read(&store.file_path).unwrap() == before);
    assert!(!store.intent_path.exists(), "no intent");
}

#[test]
fn list_names_rejects_when_existing_invalid_value() {
    let dir = crate::test_support::tempdir().unwrap();
    let (store, mut audit) = store_holding(dir.path(), &[("BAD_KEY", "")]);

    let result = store.list_names(&test_key(), &mut audit, TEST_SUBJECT_ID);

    assert_entry_refused(result, &audit, "BAD_KEY", "secret value must not be empty");
}

/// An invalid entry also blocks storing a new one, and the file stays as it was.
#[test]
fn store_rejects_when_existing_invalid_value() {
    let dir = crate::test_support::tempdir().unwrap();
    let (store, mut audit) = store_holding(dir.path(), &[("BAD_KEY", "non-ASCII-é")]);
    let before = std::fs::read(&store.file_path).unwrap();

    let value = SecretValue::new("sk-clean-new-123".to_string());
    let result = store.store("NEW_KEY", &value, &test_key(), &mut audit, TEST_SUBJECT_ID);

    assert_entry_refused(result, &audit, "BAD_KEY", "secret value must be ASCII");
    assert!(std::fs::read(&store.file_path).unwrap() == before);
    assert!(!store.intent_path.exists(), "no intent");
}

/// An invalid value in the store ends the recovery (I-25 layer 2): `SECRET_STORE_LOAD_REJECTED` is
/// booked, and the intent STAYS (§6.2 point 5). The value is refused when the file is read
/// (§6.2 point 2), before anything is decided about the intent.
///
/// FIXTURE TRAP: audit.json must NOT exist before; otherwise the assert on it would find the file
/// of the setup and not the one that the recovery saves.
///
/// FIXTURE TRAP: the intent names ANOTHER entry than the refused one. With the same name the cell
/// could not tell whether `resource_ref` comes from the entry or from the intent.
#[test]
fn recover_load_invalid_value_emits_load_rejected_intent_kept() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    let mut secrets = BTreeMap::new();
    secrets.insert("BAD_KEY".to_string(), "control-\x01-byte".to_string());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "BAD_KEY",
    )
    .expect("test: unexpected audit error");
    // The chain is NOT saved here: audit.json can come only from the recovery.

    // The required fields of the intent; their values decide nothing (§6.2 point 1).
    let intent_path = dir.path().join("pending-secret-op.json");
    let intent = serde_json::json!({
        "op": "delete",
        "name": "OTHER_KEY",
        "expected_counter": 2u64,
    });
    std::fs::write(&intent_path, serde_json::to_vec(&intent).unwrap()).unwrap();

    // The setup is as the cell needs it.
    assert!(
        store.file_path.exists(),
        "setup: secrets.gwss must exist before the recovery (with BAD_KEY=control-byte)"
    );
    assert!(
        store.intent_path.exists(),
        "setup: pending-secret-op.json must exist before the recovery"
    );
    assert!(
        !store.audit_path.exists(),
        "setup: audit.json must NOT exist before (otherwise the assert about it says nothing)"
    );
    assert_eq!(
        audit.records().len(),
        1,
        "setup: EXACTLY 1 WRITE record in memory (the anchor at the start)"
    );
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(Some(1)),
        "setup: anchor 1 == counter 1 of the file; the LoadInvalid reject comes in the verified \
         read, so before the window is chosen"
    );

    let pre_records_count = audit.records().len();
    let pre_counter = audit.last_secret_store_counter();
    let pre_bytes = std::fs::read(&store.file_path).unwrap();

    let result = store.recover_pending_secret_op(&key, &mut audit, TEST_SUBJECT_ID);

    assert_eq!(
        refusal(result),
        "loaded invalid secret value for 'BAD_KEY': secret value contains control character: 0x01"
    );

    // The file stays as it was.
    let post_bytes = std::fs::read(&store.file_path).unwrap();
    assert_eq!(
        pre_bytes, post_bytes,
        "V10: the bytes of the file MUST stay unchanged"
    );

    // So does the anchor: LOAD_REJECTED carries no counter.
    assert_eq!(
        audit.last_secret_store_counter(),
        pre_counter,
        "V9: the counter is unchanged after LOAD_REJECTED is emitted"
    );

    // EXACTLY 1 new record, and it is LOAD_REJECTED.
    let records = audit.records();
    let load_rejected_records: Vec<_> = records
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_LOAD_REJECTED")
        .collect();
    assert_eq!(
        load_rejected_records.len(),
        1,
        "V4: EXACTLY 1 LOAD_REJECTED record expected, found {}",
        load_rejected_records.len()
    );
    assert_eq!(
        records.len(),
        pre_records_count + 1,
        "V4: EXACTLY +1 record expected, got {}",
        records.len() - pre_records_count
    );

    assert_secret_store_audit_schema(
        load_rejected_records[0],
        &ExpectedAudit {
            subject_id: TEST_SUBJECT_ID,
            event_kind: "SECRET_STORE_LOAD_REJECTED",
            detail: "secret value contains control character: 0x01",
            resource_ref: "BAD_KEY",
        },
    );

    // §6.2 point 5: after an error the intent stays.
    assert!(
        store.intent_path.exists(),
        "the intent file MUST be kept after LoadInvalidValue (§6.2 point 5)"
    );
    assert!(
        store.audit_path.exists(),
        "audit.json MUST be written to the disk"
    );
}
