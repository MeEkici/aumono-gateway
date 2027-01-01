//! The key of a provider in the secret store: `add` stores it, `remove` deletes it, the chain
//! records both, and neither of them locks itself out.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod secrets`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

// -- Secret store and chain after `add` --

/// The secret store and the chain with the steps of an `add`: the API key is stored and can be read
/// again (I-8), the audit has a SECRET_STORE_WRITE and a POLICY_UPDATED (I-3), and all records have
/// an HMAC and verify (I-11). With another HMAC key the audit does not load (I-11), and with
/// another key of the store the secret does not decrypt (I-8).
///
/// The cell calls the store itself and appends the POLICY_UPDATED itself; for the command see
/// [`b8b_remove_deletes_the_secret_add_created`].
#[test]
fn e2e_add_secret_store_and_audit_integration() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    let audit_path = d.join(crate::cli_util::AUDIT_FILE);

    // The HMAC key and the key of the store, from the root file of `run_init`, which TEST_PASS
    // opens (I-45 (a)).
    let root = crate::cli::test_helpers::derive_test_root(d, crate::secret_store::tests::TEST_PASS);
    let hmac_key = root.audit_hmac().expect("derive must succeed");
    let store_key = root.store_key().expect("derive must succeed");

    // The chain.
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    // After `init` it has ONLY GATEWAY_INIT and none of the events below.
    assert_eq!(audit.len(), 1, "control: only the GATEWAY_INIT anchor");
    assert_eq!(audit.records()[0].event_kind, "GATEWAY_INIT");

    // The secret is stored.
    let store = crate::secret_store::FileSecretStore::new(d);
    let api_key_value = "sk-test-e2e-anthropic-key-12345";
    let secret = crate::secret::SecretValue::new(api_key_value.to_string());
    store
        .store_provider_secret("anthropic", &secret, &store_key, &mut audit, "uid:9999")
        .expect("store secret must succeed");
    // The store makes the name of the secret and records the write.

    // The POLICY_UPDATED. Its policy_hash is the one of the policy of `init`, which this cell does
    // not change; `add` enters the one of the new policy.
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let policy_hash = crate::policy::policy_hash(&policy_json).unwrap();
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyUpdated,
            policy_hash: &policy_hash,
            subject_id: &subject_id,
            action: "gateway.add",
            decision: crate::audit::AuditDecision::Allow,
            reason_code: crate::audit::AuditReason::CliUpdate,
            detail: "provider_added=anthropic",
            resource_ref: "anthropic",
            provider: "anthropic",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).expect("audit save");

    // The audit from the disk; loading it verifies the hashes and the HMACs (I-11).
    let verified = crate::audit::AuditStore::load_from_file(&audit_path, Some(&*hmac_key)).unwrap();

    // There are at least the 2 events.
    assert!(
        verified.len() >= 2,
        "the audit must have at least 2 events, has: {}",
        verified.len()
    );

    let events: Vec<&str> = verified
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        events.contains(&"SECRET_STORE_WRITE"),
        "SECRET_STORE_WRITE is missing in the audit: {events:?}"
    );
    assert!(
        events.contains(&"POLICY_UPDATED"),
        "POLICY_UPDATED is missing in the audit: {events:?}"
    );

    // POLICY_UPDATED names the provider.
    let pu = verified
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_UPDATED")
        .unwrap();
    assert_eq!(pu.provider, "anthropic");
    assert_eq!(pu.action, "gateway.add");
    assert_eq!(pu.subject_id, subject_id);
    assert!(!pu.policy_hash.is_empty(), "policy_hash must not be empty");

    // ALL records have an HMAC (I-11).
    for record in verified.records() {
        assert!(
            record.hmac_present,
            "record seq={} has no HMAC: I-11 is violated",
            record.seq
        );
        assert!(
            !record.record_hmac.is_empty(),
            "record seq={} has an empty HMAC",
            record.seq
        );
    }

    // The secret can be read again (I-8). The chain from the disk has the anchor of the store, and
    // the records go into a buffer, as in the daemon.
    let load_audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();
    let mut load_sink = crate::audit::RequestBuffer::new();
    let loaded = store
        .load_provider_secret(
            "anthropic",
            &store_key,
            &load_audit,
            &mut load_sink,
            "uid:9999",
        )
        .expect("load secret must succeed");
    assert_eq!(
        loaded.value().expose(),
        api_key_value,
        "the API key must be identical after store and load"
    );

    // Another HMAC key (I-11).
    let wrong_key: [u8; 32] = [0xFFu8; 32];
    let wrong_result = crate::audit::AuditStore::load_from_file(&audit_path, Some(&wrong_key));
    assert!(
        wrong_result.is_err(),
        "control: the audit with the wrong HMAC key MUST fail"
    );

    // Another key of the store (I-8).
    let control_audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();
    let mut control_sink = crate::audit::RequestBuffer::new();
    let decrypt_result = store.load_provider_secret(
        "anthropic",
        &crate::secret_store::tests::test_key(),
        &control_audit,
        &mut control_sink,
        "uid:9999",
    );
    assert!(
        decrypt_result.is_err(),
        "control: the secret with the wrong store key MUST fail"
    );
}

/// `gateway remove` deletes the secret that `gateway add` has stored.
///
/// ⛔ The cell does NOT make the name of the secret itself: it uses only `gateway add` and
/// `gateway secret list`.
///
/// ⛔ Fixture: `add` and `remove` run at a terminal, `init` and `secret list` with a pipe. The input
/// has the order of the questions: for `add` going online, allowing the host, the passphrase and
/// the API key, and for `remove` one question and the passphrase.
#[test]
fn b8b_remove_deletes_the_secret_add_created() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    // The store is empty before. The end is compared with THIS output and not with a name;
    // `secret list` prints only names.
    let (code, empty_before, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list before add: {stderr}");
    assert_eq!(
        empty_before.lines().count(),
        0,
        "precondition: after `init` the store is empty: {empty_before}"
    );

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{pass}\nsk-b8b-key\n"),
    );
    assert_eq!(code, 0, "precondition: add must go through: {stderr}");

    let (code, after_add, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after add: {stderr}");
    assert_eq!(
        after_add.lines().count(),
        1,
        "precondition: after `add` there is EXACTLY ONE entry in the store: {after_add}"
    );

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["remove", "anthropic"], &format!("y\n{pass}\n"));
    assert_eq!(code, 0, "remove must go through: {stderr}");

    let (code, after_remove, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after remove: {stderr}");
    assert_eq!(
        after_remove, empty_before,
        "B8b: `remove` MUST restore the initial state, but the store still has: {after_remove}"
    );
    let key =
        crate::cli::test_helpers::derive_test_hmac_key(d, crate::secret_store::tests::TEST_PASS);
    let chain =
        crate::audit::AuditStore::load_from_file(&d.join(crate::cli_util::AUDIT_FILE), Some(&key))
            .expect("the chain on disk loads");
    let uid = unsafe { libc::getuid() };
    for kind in ["SECRET_STORE_WRITE", "SECRET_STORE_DELETE"] {
        let record = chain
            .records()
            .iter()
            .find(|r| r.event_kind == kind)
            .unwrap_or_else(|| panic!("the {kind} record"));
        assert_eq!(
            record.subject_id,
            format!("uid:{uid}"),
            "{kind} names the operator of the command"
        );
    }
}

// -- Secret store and chain after `remove` --

/// The secret store and the chain with the steps of an `add` and a `remove`: the API key is gone
/// (I-8), the audit has a SECRET_STORE_DELETE and a second POLICY_UPDATED with `provider_removed`
/// (I-3), all records have an HMAC and verify (I-11), and with another HMAC key the audit does not
/// load.
///
/// The cell calls the store itself and appends both POLICY_UPDATED itself; for the command see
/// [`b8b_remove_deletes_the_secret_add_created`].
#[test]
fn e2e_remove_secret_store_and_audit_integration() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // The passphrase of `run_init`, which opens the root file (I-45 (a)).
    let passphrase: &[u8] = crate::secret_store::tests::TEST_PASS;
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let store = crate::secret_store::FileSecretStore::new(d);

    // The HMAC key and the key of the store.
    let root = crate::cli::test_helpers::derive_test_root(d, passphrase);
    let hmac_key = root.audit_hmac().expect("derive must succeed");
    let store_key = root.store_key().expect("derive must succeed");

    // The steps of an `add`.
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    let api_key_value = "sk-remove-test-key-67890";
    let secret = crate::secret::SecretValue::new(api_key_value.to_string());
    store
        .store_provider_secret("anthropic", &secret, &store_key, &mut audit, "uid:9999")
        .expect("store secret must succeed");

    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyUpdated,
            policy_hash: "add-hash",
            subject_id: &subject_id,
            action: "gateway.add",
            decision: crate::audit::AuditDecision::Allow,
            reason_code: crate::audit::AuditReason::CliUpdate,
            detail: "provider_added=anthropic",
            resource_ref: "anthropic",
            provider: "anthropic",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    audit.save_to_file(&audit_path).expect("audit save add");

    // Before the removal the secret is there.
    let control_audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();
    let mut control_sink = crate::audit::RequestBuffer::new();
    let loaded = store.load_provider_secret(
        "anthropic",
        &store_key,
        &control_audit,
        &mut control_sink,
        "uid:9999",
    );
    assert!(
        loaded.is_ok(),
        "control: the secret must exist BEFORE remove"
    );
    assert_eq!(loaded.unwrap().value().expose(), api_key_value);

    let events_before = control_audit.len();
    assert!(
        events_before >= 2,
        "control: at least 2 events before remove (WRITE+UPDATED), has: {events_before}"
    );

    // The steps of a `remove`.
    let mut remove_audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    // The POLICY_UPDATED.
    remove_audit
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyUpdated,
            policy_hash: "remove-hash",
            subject_id: &subject_id,
            action: "gateway.remove",
            decision: crate::audit::AuditDecision::Allow,
            reason_code: crate::audit::AuditReason::CliUpdate,
            detail: "provider_removed=anthropic",
            resource_ref: "anthropic",
            provider: "anthropic",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    remove_audit
        .save_to_file(&audit_path)
        .expect("audit save remove");

    // The secret is deleted.
    store
        .delete_provider_secret("anthropic", &store_key, &mut remove_audit, "uid:9999")
        .expect("delete secret must succeed");

    // The state after that.

    // 1. The secret cannot be read any more (I-8).
    let verify_audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();
    let mut verify_sink = crate::audit::RequestBuffer::new();
    let load_after = store.load_provider_secret(
        "anthropic",
        &store_key,
        &verify_audit,
        &mut verify_sink,
        "uid:9999",
    );
    assert!(
        load_after.is_err(),
        "the secret MUST be NotFound after remove"
    );

    // 2. The audit verifies when it is loaded (I-11).
    let final_audit =
        crate::audit::AuditStore::load_from_file(&audit_path, Some(&*hmac_key)).unwrap();

    // 3. The events are there.
    let event_kinds: Vec<&str> = final_audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        event_kinds.contains(&"SECRET_STORE_WRITE"),
        "SECRET_STORE_WRITE is missing: {event_kinds:?}"
    );
    assert!(
        event_kinds.contains(&"SECRET_STORE_DELETE"),
        "SECRET_STORE_DELETE is missing: {event_kinds:?}"
    );

    // POLICY_UPDATED is there TWICE.
    let pu_count = event_kinds
        .iter()
        .filter(|&&k| k == "POLICY_UPDATED")
        .count();
    assert_eq!(
        pu_count, 2,
        "exactly 2 POLICY_UPDATED events (add+remove), has: {pu_count}"
    );

    // 4. The fields of the one for the removal.
    let remove_pu = final_audit
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_UPDATED" && r.detail == "provider_removed=anthropic")
        .expect("there must be a POLICY_UPDATED with provider_removed");
    assert_eq!(remove_pu.action, "gateway.remove");
    assert_eq!(remove_pu.provider, "anthropic");
    assert_eq!(remove_pu.subject_id, subject_id);

    // 5. ALL records have an HMAC (I-11).
    for record in final_audit.records() {
        assert!(
            record.hmac_present,
            "record seq={} has no HMAC: I-11 is violated",
            record.seq
        );
    }

    // Another HMAC key (I-11).
    let wrong_key: [u8; 32] = [0xAAu8; 32];
    let wrong_result = crate::audit::AuditStore::load_from_file(&audit_path, Some(&wrong_key));
    assert!(
        wrong_result.is_err(),
        "control: the audit with the wrong HMAC key MUST fail"
    );
}

// -- `add` and `remove` do not lock themselves out --
//
// ⛔ These cells have a time limit of their own, since a process that waits for itself does not fail
// but hangs.
//
// `add` and `remove` hold the lock of the audit while they write and call the secret store under
// it, whose save takes the lock unless the chain is in held mode; without that mode the process
// would wait for itself.

/// `gateway add` stores the secret of a provider and HAS to return. The time limit is generous,
/// since the command computes Argon2id: it is about hanging and not about speed.
#[test]
fn add_with_api_key_must_not_deadlock_on_the_audit_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    let stdin = format!(
        "{}\nsk-deadlock-probe-key\n",
        String::from_utf8_lossy(crate::secret_store::tests::TEST_PASS)
    );
    let outcome = crate::cli::test_helpers::run_cli_within(
        d,
        &["add", "anthropic", "--confirm"],
        &stdin,
        std::time::Duration::from_secs(90),
    );
    let (code, _stdout, stderr) = outcome.expect(
        "SELF-DEADLOCK: `gateway add` does not return: the audit flock is held AND asked for again \
         by the save of the store",
    );
    assert_eq!(code, 0, "add must succeed; stderr: {stderr}");
}

/// The same for `gateway remove`, which deletes the secret under the lock that it holds.
#[test]
fn remove_with_secret_must_not_deadlock_on_the_audit_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let pass = String::from_utf8_lossy(crate::secret_store::tests::TEST_PASS).to_string();

    let added = crate::cli::test_helpers::run_cli_within(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-deadlock-probe-key\n"),
        std::time::Duration::from_secs(90),
    );
    let (code, _, stderr) = added.expect("fixture: add must not hang");
    assert_eq!(code, 0, "fixture: add must succeed; stderr: {stderr}");

    let outcome = crate::cli::test_helpers::run_cli_within(
        d,
        &["remove", "anthropic", "--confirm"],
        &format!("{pass}\n"),
        std::time::Duration::from_secs(90),
    );
    let (code, _stdout, stderr) = outcome.expect(
        "SELF-DEADLOCK: `gateway remove` does not return: the same lock is held and asked for \
         again by the save of the store",
    );
    assert_eq!(code, 0, "remove must succeed; stderr: {stderr}");
}

/// Whether the cell runs as root, for whom a mode means nothing: a file with 0400 can be
/// written.
fn skipped_as_root() -> bool {
    if unsafe { libc::getuid() } == 0 {
        eprintln!("test skipped — running as root, file permissions are ignored");
        return true;
    }
    false
}

fn chmod(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .expect("fixture: metadata")
        .permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms).expect("fixture: chmod");
}

/// If the secret store has written its file and the chain cannot be appended to, `store()` fails
/// AFTER the write. The command HAS to say that the key IS stored, or the operator would store it a
/// second time.
///
/// ⛔ Fixture: `audit.json` has the mode 0400. It can be read, the lock is a file of its OWN
/// (`audit.json.lock`), and the backups and the file of the store are in a directory that can be
/// written to, so only appending the `SECRET_STORE_WRITE` fails. The rollback after that replaces
/// `audit.json` but does not touch the store and its intent.
///
/// ⛔ The hint is TRUE: after that `gateway secret list` shows the entry, and its recovery completes
/// the pending intent.
#[test]
fn add_names_the_stored_key_when_the_chain_cannot_record_it() {
    if skipped_as_root() {
        return;
    }
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let config_before = std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let policy_before = std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    chmod(&d.join(crate::cli_util::AUDIT_FILE), 0o400);

    let outcome = crate::cli::test_helpers::run_cli_within(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-unrecorded-key\n"),
        std::time::Duration::from_secs(90),
    );
    let (code, _, stderr) =
        outcome.expect("`gateway add` must not hang at a chain that cannot be written");
    assert_eq!(code, 1, "the part that writes fails: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: store API key: io: audit chain not written: I/O error: open for append \
             failed: {}; the secret file is already written - the operation is committed on disk",
            std::io::Error::from_raw_os_error(libc::EACCES)
        ),
    );
    // The file of the store is there, the intent is pending, and config and policy are restored.
    assert!(
        d.join("secrets.gwss").exists(),
        "the store file IS written, and exactly that is what the command must say"
    );
    assert!(
        d.join("pending-secret-op.json").exists(),
        "the intent stays behind"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap(),
        config_before,
        "config.toml is rolled back"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap(),
        policy_before,
        "policy.json is rolled back"
    );
    // The hint.
    assert_line(
        &stderr,
        "hint:  the api key IS stored - 'gateway secret list' shows it; remove it with 'gateway \
         secret delete <name>'",
    );

    // The hint is true.
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    if std::fs::metadata(&audit_path).is_ok() {
        chmod(&audit_path, 0o600);
    }
    let (code, listed, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after the failure: {stderr}");
    assert_eq!(listed, "anthropic-api-key\n", "the key is in the store");
    assert!(
        !d.join("pending-secret-op.json").exists(),
        "the recovery of the next command clears the intent"
    );
}
