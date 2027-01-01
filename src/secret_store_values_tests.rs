//! Names and values: the rules for writing, the maximum length, and every refusal with its record.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod values`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- Names (§9.4) --

#[test]
fn valid_names_accepted() {
    assert!(validate_secret_name("API_KEY").is_ok());
    assert!(validate_secret_name("my.secret").is_ok());
    assert!(validate_secret_name("test-key-1").is_ok());
    assert!(validate_secret_name("a").is_ok());
    // The upper limit: 72 = the longest name of a provider (64) + `-api-key` (8).
    assert!(validate_secret_name(&"x".repeat(72)).is_ok());
    // Dots are allowed in a name, but not `.` and `..` as the whole name.
    for name in ["...", ".a", "a."] {
        assert!(validate_secret_name(name).is_ok(), "{name}");
    }
}

/// The longest allowed name of a provider gives an allowed name of a secret: the limit of the store
/// is tied to the rule for providers (§9.4, §9.6).
///
/// FIXTURE TRAP: the name MUST pass the rule for providers, or the cell would be about a case that
/// does not exist.
#[test]
fn longest_provider_name_yields_a_valid_secret_name() {
    let provider = "a".repeat(64);
    crate::config::validate_provider_name(&provider)
        .expect("FIXTURE CHECKS ITSELF: 64 characters are the longest name allowed for a provider");
    let secret_name = provider_secret_name(&provider);
    assert_eq!(secret_name.len(), 72, "64 + `-api-key`");
    validate_secret_name(&secret_name)
        .expect("the secret name of the longest provider name MUST be allowed");
}

/// Every reason to refuse a name, with its whole message.
#[test]
fn invalid_name_rejected() {
    // One above the limit.
    let over = "x".repeat(73);
    for (name, reason) in [
        ("", "must not be empty"),
        (".", "must not be '.' or '..'"),
        ("..", "must not be '.' or '..'"),
        (over.as_str(), "too long: 73 > 72"),
        ("foo\x00bar", "contains invalid character: 0x00"),
        ("foo\nbar", "contains invalid character: 0x0a"),
        ("foo\tbar", "contains invalid character: 0x09"),
        ("foo bar", "contains invalid character: 0x20"),
        ("foo\"bar", "contains invalid character: 0x22"),
        ("foo/bar", "contains invalid character: 0x2f"),
        ("foo\\bar", "contains invalid character: 0x5c"),
        ("foo{bar", "contains invalid character: 0x7b"),
        ("foo}bar", "contains invalid character: 0x7d"),
    ] {
        assert_eq!(
            refusal(validate_secret_name(name)),
            format!("invalid secret name: {reason}"),
            "{name:?}"
        );
    }
}

// -- A refused name is booked (store, load, delete, recovery) --
//
// Each of the four books SECRET_STORE_REJECTED before it touches the store file, with the reason
// and without the name: someone can have typed the key in its place. The cells take every reason:
// empty, `.` or `..`, too long, a character that is not allowed. The subjects differ, so a fixed
// one fails.

/// A name that is refused comes before a value that is refused: with both, the record has the
/// reason of the name and still no name.
#[test]
fn store_invalid_name_emits_audit_rejected() {
    fn run_case(subject_id: &str, name: &str, value: &str, expected_detail: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let val = SecretValue::new(value.to_string());

        let result = store.store(name, &val, &key, &mut audit, subject_id);
        assert_eq!(refusal(result), expected_detail, "{name:?}");

        let records = audit.records();
        assert_eq!(
            records.len(),
            1,
            "expected 1 SECRET_STORE_REJECTED record for the InvalidName reject (name='{name}')"
        );
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_REJECTED",
                detail: expected_detail,
                resource_ref: "",
            },
        );
    }

    run_case(
        "uid:9999",
        "",
        "v",
        "invalid secret name: must not be empty",
    );
    run_case(
        "uid:42",
        ".",
        "v",
        "invalid secret name: must not be '.' or '..'",
    );
    run_case(
        "uid:1000",
        "..",
        "v",
        "invalid secret name: must not be '.' or '..'",
    );
    let too_long = "x".repeat(73);
    run_case(
        "uid:7777",
        &too_long,
        "v",
        "invalid secret name: too long: 73 > 72",
    );
    run_case(
        "request-subj-12345",
        "foo bar",
        "v",
        "invalid secret name: contains invalid character: 0x20",
    );
    run_case(
        "uid:4711",
        "foo/bar",
        "",
        "invalid secret name: contains invalid character: 0x2f",
    );
}

#[test]
fn load_invalid_name_emits_audit_rejected() {
    fn run_case(subject_id: &str, name: &str, expected_detail: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        let result = store.load(name, &key, &mut audit, subject_id);
        assert_eq!(refusal(result), expected_detail, "{name:?}");

        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_REJECTED",
                detail: expected_detail,
                resource_ref: "",
            },
        );
    }

    run_case("uid:9999", "", "invalid secret name: must not be empty");
    run_case(
        "uid:42",
        ".",
        "invalid secret name: must not be '.' or '..'",
    );
    let too_long = "x".repeat(73);
    run_case(
        "uid:7777",
        &too_long,
        "invalid secret name: too long: 73 > 72",
    );
    run_case(
        "request-subj-12345",
        "foo\tbar",
        "invalid secret name: contains invalid character: 0x09",
    );
}

#[test]
fn delete_invalid_name_emits_audit_rejected() {
    fn run_case(subject_id: &str, name: &str, expected_detail: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        let result = store.delete(name, &key, &mut audit, subject_id);
        assert_eq!(refusal(result), expected_detail, "{name:?}");

        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_REJECTED",
                detail: expected_detail,
                resource_ref: "",
            },
        );
    }

    run_case("uid:9999", "", "invalid secret name: must not be empty");
    run_case(
        "uid:42",
        ".",
        "invalid secret name: must not be '.' or '..'",
    );
    let too_long = "x".repeat(73);
    run_case(
        "uid:7777",
        &too_long,
        "invalid secret name: too long: 73 > 72",
    );
    run_case(
        "request-subj-12345",
        "foo\nbar",
        "invalid secret name: contains invalid character: 0x0a",
    );
}

#[test]
fn recover_invalid_name_emits_audit_rejected() {
    fn run_case(subject_id: &str, name: &str, expected_detail: &str) {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let key = test_key();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

        // Setup: an intent with an invalid name, as after tampering.
        let intent_path = dir.path().join("pending-secret-op.json");
        let intent_json = serde_json::json!({
            "op": "delete",
            "name": name,
            "expected_counter": 1_u64,
        });
        std::fs::write(&intent_path, intent_json.to_string()).unwrap();

        let result = store.recover_pending_secret_op(&key, &mut audit, subject_id);
        assert_eq!(
            refusal(result),
            format!("{expected_detail}{}", delete_and_repeat(&store)),
            "{name:?}"
        );

        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_secret_store_audit_schema(
            &records[0],
            &ExpectedAudit {
                subject_id,
                event_kind: "SECRET_STORE_REJECTED",
                detail: expected_detail,
                resource_ref: "",
            },
        );
    }

    run_case("uid:9999", "", "invalid secret name: must not be empty");
    run_case(
        "uid:42",
        ".",
        "invalid secret name: must not be '.' or '..'",
    );
    let too_long = "x".repeat(73);
    run_case(
        "uid:7777",
        &too_long,
        "invalid secret name: too long: 73 > 72",
    );
    run_case(
        "request-subj-12345",
        "foo}bar",
        "invalid secret name: contains invalid character: 0x7d",
    );
}

/// If the recovery refuses the name in an intent, its `SECRET_STORE_REJECTED` outlives the process:
/// the recovery saves it itself, as with its other errors (SECRET_STORE_SPEC §9.4b). The cell above
/// looks at the record in memory, this one at the disk.
///
/// ⛔ FIXTURE TRAP: the chain is loaded with `TEST_CHAIN_KEY`, the key of the chain in this cell;
/// the name has a '/', which is not allowed.
#[test]
fn recover_intent_invalid_name_persists_rejected_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let intent_path = dir.path().join("pending-secret-op.json");
    let intent_json = serde_json::json!({
        "op": "delete",
        "name": "bad/name",
        "expected_counter": 1_u64,
    });
    std::fs::write(&intent_path, intent_json.to_string()).unwrap();

    let result = store.recover_pending_secret_op(&test_key(), &mut audit, "uid:9999");
    let refused = "invalid secret name: contains invalid character: 0x2f";
    assert_eq!(
        refusal(result),
        format!("{refused}{}", delete_and_repeat(&store))
    );

    // The trace is on DISK and not only in memory.
    let audit_path = dir.path().join("audit.json");
    let loaded = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY)).expect(
        "audit.json MUST be on the disk after the reject: the REJECTED is the trace that the \
         intent file was manipulated and must not be lost with the end of the process",
    );
    let [rejected] = loaded.records() else {
        panic!("one record on disk: {:?}", loaded.records());
    };
    assert_secret_store_audit_schema(
        rejected,
        &ExpectedAudit {
            subject_id: "uid:9999",
            event_kind: "SECRET_STORE_REJECTED",
            detail: refused,
            resource_ref: "",
        },
    );

    // §6.2 point 5: the intent stays, and with it the name that the record leaves out.
    assert_eq!(
        std::fs::read_to_string(&intent_path).expect("the intent stays"),
        intent_json.to_string()
    );
}

// -- The rule for reading a value (I-25 layer 2) --
//
// It stops CR, LF, other control characters and everything beyond ASCII, both before a value goes
// into the encrypted store and when it comes out of it. After that the key goes out as a header
// value without another check (`http_client.rs::build_request`).

#[test]
fn validate_value_accepts_clean_ascii() {
    assert!(validate_secret_value("sk-test-1234567890").is_ok());
    assert!(validate_secret_value("Bearer eyJhbGciOiJIUzI1NiJ9").is_ok());
    assert!(validate_secret_value("a").is_ok());
    assert!(validate_secret_value("!@#$%^&*()_+-=[]{}|;':,./?").is_ok());
    // The printable characters 0x20 to 0x7e, at both ends.
    assert!(validate_secret_value(" ").is_ok());
    assert!(validate_secret_value("~").is_ok());
}

/// Each class of the rule with its whole message: it names the class or the first control byte,
/// never the value. A value with a character beyond ASCII and a control character is refused as not
/// ASCII.
#[test]
fn validate_value_rejects_each_class_with_its_reason() {
    for (value, reason) in [
        ("", "must not be empty"),
        ("aébc", "must be ASCII"),
        ("é\r", "must be ASCII"),
        (
            "Bearer x\r\nX-Inject: y",
            "contains control character: 0x0d",
        ),
        ("a\rb", "contains control character: 0x0d"),
        ("a\nb", "contains control character: 0x0a"),
        ("a\0b", "contains control character: 0x00"),
        ("a\tb", "contains control character: 0x09"),
        ("a\x0Bb", "contains control character: 0x0b"),
        ("a\x0Cb", "contains control character: 0x0c"),
        ("a\x1Fb", "contains control character: 0x1f"),
        ("a\x7Fb", "contains control character: 0x7f"),
    ] {
        let InvalidSecretValue(message) =
            validate_secret_value(value).expect_err("the value is refused");
        assert_eq!(message, format!("secret value {reason}"), "{value:?}");
    }
}

/// store() refuses each class before the lock and before writing: only the refusal is booked, and
/// there is no file in the directory.
#[test]
fn store_rejects_invalid_value_emits_audit_no_write() {
    for (value, reason) in [
        ("", "must not be empty"),
        ("aébc", "must be ASCII"),
        (
            "Bearer abc\r\nX-Inject: 1",
            "contains control character: 0x0d",
        ),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let value = SecretValue::new(value.to_string());

        let refused = refusal(store.store("k", &value, &test_key(), &mut audit, TEST_SUBJECT_ID));

        assert_eq!(
            refused,
            format!("invalid secret value: secret value {reason}")
        );
        let [rejected] = audit.records() else {
            panic!("one record for '{reason}': {:?}", audit.records());
        };
        assert_secret_store_audit_schema(
            rejected,
            &ExpectedAudit {
                subject_id: TEST_SUBJECT_ID,
                event_kind: "SECRET_STORE_REJECTED",
                detail: &refused,
                resource_ref: "k",
            },
        );
        let files = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(files, 0, "no file for '{reason}'");
    }
}

#[test]
fn large_secret_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    // A value of 1 MiB.
    let large_value = "x".repeat(1024 * 1024);
    let mut secrets = BTreeMap::new();
    secrets.insert("BIG".to_string(), large_value.clone());
    write_store_file(dir.path(), &secrets, &key, 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "BIG",
    )
    .expect("test: unexpected audit error");

    let loaded = store
        .load("BIG", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    assert_eq!(loaded.value().expose(), large_value);
}

/// The maximum length of a value applies when WRITING, checked on both sides of the limit.
/// ⛔ The message names the LIMIT and NOT the value: quoting the value would leak a secret (I-8).
#[test]
fn secret_value_over_the_limit_is_rejected_on_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // ⛔ The limit is a LITERAL here and not `MAX_SECRET_VALUE_LEN`: with the constant the cell
    // would go along with any change of it.
    let at_limit = SecretValue::new("z".repeat(4096));
    store
        .store(
            "AT_LIMIT",
            &at_limit,
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect("exactly at the limit must go through");

    let over = SecretValue::new("z".repeat(4097));
    let refused = refusal(store.store("OVER", &over, &test_key(), &mut audit, TEST_SUBJECT_ID));
    assert_eq!(refused, "invalid secret value: too long: 4097 > 4096");
    assert_eq!(
        store
            .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
            .expect("list"),
        vec!["AT_LIMIT"],
        "the rejected value must not have reached the file"
    );
}

/// The rule for writing checks the characters and then the length: (a) 4096 bytes of ASCII pass;
/// (b) 4097 are refused for their length; (c) a short value with a control byte is refused for that
/// byte; (d) so are 4097 bytes WITH a control byte, since the characters come first; (e) an empty
/// value is refused.
///
/// Only `check` builds a `WriteReadySecret`, and it holds exactly the value that was checked.
/// ⛔ The limit is a LITERAL, as in `secret_value_over_the_limit_is_rejected_on_write`.
#[test]
fn write_ready_secret_checks_charset_then_length() {
    // `WriteReadySecret` holds a secret and has no `Debug`, hence a `match` and no `expect_err`.
    fn rejected(value: String, what: &str) -> String {
        match WriteReadySecret::check(SecretValue::new(value)) {
            Ok(_) => panic!("{what}: the value must fail"),
            Err(SecretStoreError::InvalidValue(reason)) => reason,
            Err(other) => panic!("{what}: expected InvalidValue, got: {other:?}"),
        }
    }

    let checked = match WriteReadySecret::check(SecretValue::new("z".repeat(4096))) {
        Ok(checked) => checked,
        Err(e) => panic!("(a) exactly at the limit passes: {e}"),
    };
    assert_eq!(
        checked.value().expose().len(),
        4096,
        "the type carries the value"
    );

    assert_eq!(
        rejected("z".repeat(4097), "(b) one byte above"),
        "too long: 4097 > 4096",
        "(b) the message names length and limit"
    );
    assert_eq!(
        rejected("sk-bad\x1bkey".to_string(), "(c) a control byte"),
        "secret value contains control character: 0x1b",
        "(c)"
    );
    let mut long_and_bad = "z".repeat(4096);
    long_and_bad.push('\x1b');
    assert_eq!(
        rejected(long_and_bad, "(d) long and with a control byte"),
        "secret value contains control character: 0x1b",
        "(d) the class is checked BEFORE the length"
    );
    assert_eq!(
        rejected(String::new(), "(e) empty"),
        "secret value must not be empty",
        "(e)"
    );
}

/// ⛔ A value above the maximum length that is already stored stays READABLE. The check of the
/// length must NEVER move into `validate_secret_value`, which also runs when reading (I-25 layer 2,
/// strictly fail-closed): there one value that is too long would block the WHOLE store.
///
/// This cell is about `list_names`; `large_secret_roundtrip` is about `load`.
#[test]
fn a_value_stored_before_the_limit_stays_listable() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // Straight into the file, past the rule for writing.
    let mut secrets = BTreeMap::new();
    secrets.insert("LEGACY".to_string(), "y".repeat(8192));
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "LEGACY",
    )
    .expect("test: unexpected audit error");

    assert_eq!(
        store
            .list_names(&test_key(), &mut audit, TEST_SUBJECT_ID)
            .expect("an existing value above the limit MUST stay readable"),
        vec!["LEGACY"]
    );
}
