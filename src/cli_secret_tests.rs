//! The tests of `cli_secret`, included via `#[path]` in `cli_secret.rs` (`mod tests`; `super::` =
//! `cli_secret`).

use super::*;
use crate::audit::{AuditDecision, AuditReason, AuditStore, EventKind, KeyedChain};
use crate::cli::test_helpers::{
    derive_test_hmac_key, derive_test_store_key, initialized, private_tempdir, write_init_files,
};
use crate::cli_util::AUDIT_FILE;
use crate::key_root::StoreKey;
use crate::secret::SecretValue;
use crate::secret_store::tests::test_key;
use crate::secret_store::{FileSecretStore, PassphraseRule, SecretStoreError};

/// Another key of the secret store than [`test_key`], for the cells that need a wrong one.
fn other_key() -> StoreKey {
    StoreKey::for_test([0xa5; 32])
}

/// A subject in the form of `SECRET_STORE_SPEC` §8.1, `uid:<UID>`, and not the one of the real
/// account.
const TEST_SUBJECT_ID: &str = "uid:9999";

/// The key of the chains in cells whose home is not set up; any value will do, since a chain is
/// only made with a key and only loads with the same one.
const TEST_CHAIN_KEY: [u8; 32] = [0x3au8; 32];

/// The passphrase of `secret_store_tests`, so that another minimum length needs a change in ONE
/// place only.
use crate::secret_store::tests::TEST_PASS;

#[test]
fn cmd_secret_list_empty_store() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let result = secret_list_inner(&store, &test_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(result.is_ok());
    assert!(result.unwrap().is_empty());
}

#[test]
fn cmd_secret_set_first_use() {
    // First set on empty store (no file) must succeed
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();
    let val = SecretValue::new("first-value".to_string());

    let result = secret_set_inner(&store, "first_key", &val, &key, &mut audit, TEST_SUBJECT_ID);
    assert!(result.is_ok(), "first set on empty store must succeed");

    // Verify it's readable
    let names = secret_list_inner(&store, &key, &mut audit, TEST_SUBJECT_ID).unwrap();
    assert_eq!(names, vec!["first_key"]);
}

#[test]
fn cmd_secret_delete_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    // Set two secrets
    secret_set_inner(
        &store,
        "key_a",
        &SecretValue::new("val_a".to_string()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap();
    secret_set_inner(
        &store,
        "key_b",
        &SecretValue::new("val_b".to_string()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap();

    // Delete key_a
    secret_delete_inner(&store, "key_a", &key, &mut audit, TEST_SUBJECT_ID).unwrap();

    // List → only key_b remains
    let names = secret_list_inner(&store, &key, &mut audit, TEST_SUBJECT_ID).unwrap();
    assert_eq!(names, ["key_b"]);
}

#[test]
fn cmd_secret_list_with_a_wrong_key_fails_decryption() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    secret_set_inner(
        &store,
        "k",
        &SecretValue::new("v".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap();

    let result = secret_list_inner(&store, &other_key(), &mut audit, TEST_SUBJECT_ID);
    assert!(
        matches!(result, Err(SecretStoreError::Decryption)),
        "a wrong key must yield Decryption"
    );
}

#[test]
fn cmd_secret_invalid_name() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();

    // Empty name
    let result = secret_set_inner(
        &store,
        "",
        &SecretValue::new("v".to_string()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    );
    assert_eq!(
        result.map_err(|e| e.to_string()),
        Err("invalid secret name: must not be empty".to_string())
    );

    // Name with special characters
    let result = secret_set_inner(
        &store,
        "bad/name",
        &SecretValue::new("v".to_string()),
        &key,
        &mut audit,
        TEST_SUBJECT_ID,
    );
    assert_eq!(
        result.map_err(|e| e.to_string()),
        Err("invalid secret name: contains invalid character: 0x2f".to_string())
    );
}

/// With a wrong key the secret store ends with `Decryption`; after that the right one works as
/// before.
#[test]
fn a_wrong_key_fails_decryption_and_leaves_the_store_usable() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    secret_set_inner(
        &store,
        "k",
        &SecretValue::new("v".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap();

    // A wrong key is `Decryption`.
    let err = secret_set_inner(
        &store,
        "k",
        &SecretValue::new("v2".to_string()),
        &other_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap_err();
    assert!(
        matches!(err, SecretStoreError::Decryption),
        "a wrong key must yield Decryption"
    );

    // The right key works as before.
    secret_set_inner(
        &store,
        "k",
        &SecretValue::new("v2".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .unwrap();
}

thread_local! {
    /// The rule that [`reader_breaking_one_rule`] breaks: 0 too short, 1 too long, 2 an unassigned
    /// character, 3 no UTF-8.
    static BROKEN_RULE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How often a reader of these cells was asked.
    static READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A source of the passphrase that always refuses with the rule in `BROKEN_RULE` and counts how
/// often it is asked.
fn reader_breaking_one_rule(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, SecretStoreError> {
    READS.with(|reads| reads.set(reads.get() + 1));
    let rule = match BROKEN_RULE.with(std::cell::Cell::get) {
        0 => PassphraseRule::TooShort,
        1 => PassphraseRule::TooLong,
        2 => PassphraseRule::Unassigned,
        _ => PassphraseRule::NotUtf8,
    };
    Err(SecretStoreError::PassphraseRejected(rule))
}

/// Whichever rule a passphrase breaks, it can be typed again: at a terminal `set`, `delete` and
/// `list` ask three times and then give up, and with a pipe once.
#[test]
fn every_rule_of_the_passphrase_is_retried_at_the_terminal() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let home = initialized(dir.path());
    let name = "k".to_string();
    let reader: crate::cli::PassphraseReader = reader_breaking_one_rule;
    let commands: [(&str, &dyn Fn(bool) -> i32); 3] = [
        ("set", &|tty| {
            cmd_secret_set(&home, Some(&name), reader, tty)
        }),
        ("delete", &|tty| {
            cmd_secret_delete(&home, Some(&name), reader, tty)
        }),
        ("list", &|tty| cmd_secret_list(&home, reader, tty)),
    ];
    for (command, run) in commands {
        for rule in 0..4 {
            BROKEN_RULE.with(|broken| broken.set(rule));
            for (is_tty, attempts) in [(true, 3), (false, 1)] {
                READS.with(|reads| reads.set(0));
                assert_eq!(run(is_tty), 1, "{command}, rule {rule}, terminal {is_tty}");
                assert_eq!(
                    READS.with(std::cell::Cell::get),
                    attempts,
                    "{command}, rule {rule}, terminal {is_tty}: attempts"
                );
            }
        }
    }
}

/// A source with a passphrase that passes every rule but does not open the hull of the root file;
/// it counts how often it is asked.
fn reader_with_a_passphrase_that_opens_nothing(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, SecretStoreError> {
    READS.with(|reads| reads.set(reads.get() + 1));
    crate::secret_store::stabilize_passphrase(b"a-valid-passphrase-that-opens-nothing")
        .map_err(SecretStoreError::PassphraseRejected)
}

/// A source with the passphrase of the fixture; it counts how often it is asked.
fn reader_with_the_test_passphrase(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, SecretStoreError> {
    READS.with(|reads| reads.set(reads.get() + 1));
    crate::secret_store::stabilize_passphrase(crate::secret_store::tests::TEST_PASS)
        .map_err(SecretStoreError::PassphraseRejected)
}

/// A passphrase that does not open the hull of the root file can be typed again just like one that
/// breaks a rule: at a terminal `set`, `delete` and `list` ask three times and then give up, and
/// with a pipe once.
/// Fixture trap: the passphrase passes every rule, or the rule would answer and not the
/// hull.
#[test]
fn a_passphrase_that_does_not_open_the_root_is_retried_at_the_terminal() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let home = initialized(dir.path());
    let name = "k".to_string();
    let reader: crate::cli::PassphraseReader = reader_with_a_passphrase_that_opens_nothing;
    let commands: [(&str, &dyn Fn(bool) -> i32); 3] = [
        ("set", &|tty| {
            cmd_secret_set(&home, Some(&name), reader, tty)
        }),
        ("delete", &|tty| {
            cmd_secret_delete(&home, Some(&name), reader, tty)
        }),
        ("list", &|tty| cmd_secret_list(&home, reader, tty)),
    ];
    for (command, run) in commands {
        for (is_tty, attempts) in [(true, 3), (false, 1)] {
            READS.with(|reads| reads.set(0));
            assert_eq!(run(is_tty), 1, "{command}, terminal {is_tty}");
            assert_eq!(
                READS.with(std::cell::Cell::get),
                attempts,
                "{command}, terminal {is_tty}: attempts"
            );
        }
    }
}

/// If the passphrase opens the hull and the chain does not verify all the same, the chain was
/// altered, and nobody mistyped: `set`, `delete` and `list` ask exactly once, also at a terminal.
/// Fixture trap: `write_init_files` creates neither a chain nor an anchor, so the home is set up
/// with `init`. After that the HMAC of the first record is changed; without that `set` would
/// succeed.
#[test]
fn a_chain_that_does_not_verify_is_not_retried_at_the_terminal() {
    let dir = private_tempdir();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        dir.path(),
        &["init"],
        &crate::cli::test_helpers::init_stdin(),
    );
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let home = initialized(dir.path());
    crate::cli::test_helpers::flip_record_hmac_hex_digit(
        &dir.path().join(crate::cli_util::AUDIT_FILE),
        0,
    );
    let name = "k".to_string();
    let reader: crate::cli::PassphraseReader = reader_with_the_test_passphrase;
    let commands: [(&str, &dyn Fn(bool) -> i32); 3] = [
        ("set", &|tty| {
            cmd_secret_set(&home, Some(&name), reader, tty)
        }),
        ("delete", &|tty| {
            cmd_secret_delete(&home, Some(&name), reader, tty)
        }),
        ("list", &|tty| cmd_secret_list(&home, reader, tty)),
    ];
    for (command, run) in commands {
        READS.with(|reads| reads.set(0));
        assert_eq!(run(true), 1, "{command}: the chain does not verify");
        assert_eq!(
            READS.with(std::cell::Cell::get),
            1,
            "{command}: a chain that does not verify is not retried"
        );
    }
}

/// If the directory cannot be synced after the records of a failed operation are saved, ONE warning
/// names the unfinished save, and the records are in the file.
#[test]
fn save_audit_best_effort_names_an_unfinished_save() {
    let dir = private_tempdir();
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::SecretStoreDecryptFail,
            policy_hash: "none",
            subject_id: TEST_SUBJECT_ID,
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "decryption failed",
            resource_ref: "k",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: a record of the failed operation");

    let ((), lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| save_audit_best_effort(&mut audit, &audit_path))
    });

    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            format!(
                "warning: secret store records: audit chain written, not completed: I/O error: \
                 fsync dir failed: {}",
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )]
    );
    assert_eq!(
        AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY))
            .expect("the chain loads")
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["SECRET_STORE_DECRYPT_FAIL"],
        "the records are in the file"
    );
}

/// `Display` sanitizes the text and leaves a message whole that is longer than the 256 characters
/// of a detail in a record, since what helps is at its end.
#[test]
fn secret_prep_error_display_fatal_sanitizes() {
    let rest = "a".repeat(300);
    assert_eq!(
        SecretPrepError::Fatal(format!("path \x1b[31m{rest}")).to_string(),
        format!("path 0x1b[31m{rest}")
    );
}

#[test]
fn secret_prep_error_display_wrong_passphrase_static() {
    // The exact words, which are the ones that the commands print.
    let err = SecretPrepError::WrongPassphrase;
    assert_eq!(
        format!("{err}"),
        "key_root.bin does not open with this passphrase"
    );
}

/// `Debug` is written by hand and not derived: `{:?}` sanitizes too.
#[test]
fn secret_prep_error_debug_fatal_sanitizes() {
    let err = SecretPrepError::Fatal("path \x1b[31mfoo".to_string());
    assert_eq!(format!("{err:?}"), "Fatal(\"path 0x1b[31mfoo\")");
}

#[test]
fn secret_prep_error_debug_wrong_passphrase_static() {
    // The name of the variant and nothing else.
    let err = SecretPrepError::WrongPassphrase;
    assert_eq!(format!("{err:?}"), "WrongPassphrase");
}

// -- `Retryable`: the words and the next try --
//
// The cells about `Display` and `Debug` are about the WORDS. Every `SecretStoreError` sanitizes its
// own text, so no control character gets that far, and there is no cell about it here.

#[test]
fn secret_prep_error_display_retryable_passthrough() {
    // What the commands print before they ask again.
    let err = SecretPrepError::Retryable(SecretStoreError::PassphraseRejected(
        PassphraseRule::TooShort,
    ));
    assert_eq!(
        format!("{err}"),
        "passphrase too short (minimum 15 characters)"
    );
}

#[test]
fn secret_prep_error_debug_retryable_passthrough() {
    let err = SecretPrepError::Retryable(SecretStoreError::PassphraseRejected(
        PassphraseRule::TooShort,
    ));
    assert_eq!(
        format!("{err:?}"),
        "Retryable(\"passphrase too short (minimum 15 characters)\")"
    );
}

use std::cell::Cell;

thread_local! {
    /// How often [`short_then_valid_reader`] was asked in this test thread; to be reset BEFORE each
    /// use.
    static READER_CALLS: Cell<usize> = const { Cell::new(0) };
}

/// A source of the passphrase that answers as `secret_store::read_passphrase`: the first time as
/// after an input that is too short, `Err(PassphraseRejected(TooShort))`, and then always with
/// TEST_PASS.
fn short_then_valid_reader(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, SecretStoreError> {
    let n = READER_CALLS.with(|c| {
        let v = c.get() + 1;
        c.set(v);
        v
    });
    if n == 1 {
        Err(SecretStoreError::PassphraseRejected(
            PassphraseRule::TooShort,
        ))
    } else {
        Ok(crate::secret_store::tests::test_stable_pass())
    }
}

#[test]
fn cmd_secret_list_retries_short_passphrase_at_tty() {
    // At a terminal the first try fails and the second one succeeds.
    // Fixture trap: the command loads the chain with its tail anchor (E7), so without a chain made
    // with the key the second try would fail because of the anchor.
    let dir = private_tempdir();
    write_init_files(dir.path());
    let mut chain = KeyedChain::new(&derive_test_hmac_key(dir.path(), TEST_PASS));
    chain
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::GatewayInit,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: TEST_SUBJECT_ID,
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: append the init record");
    chain
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: save the chain with its tail anchor");
    READER_CALLS.with(|c| c.set(0));
    let code =
        crate::cli_secret::cmd_secret_list(&initialized(dir.path()), short_then_valid_reader, true);
    assert_eq!(code, 0, "TTY: try 2 MUST carry the operation");
    assert_eq!(
        READER_CALLS.with(|c| c.get()),
        2,
        "exactly two calls of the reader: the failed try and the success"
    );
}

#[test]
fn cmd_secret_delete_retries_short_passphrase_at_tty() {
    // The same for `delete`.
    // Fixture trap: chain and secret store are made with the keys of the home, or the command would
    // refuse the chain or not open the store.
    let dir = private_tempdir();
    write_init_files(dir.path());
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&derive_test_hmac_key(dir.path(), TEST_PASS));
    secret_set_inner(
        &store,
        "k_del",
        &SecretValue::new("v".to_string()),
        &derive_test_store_key(dir.path()),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .expect("setup: set must succeed");

    READER_CALLS.with(|c| c.set(0));
    let code = crate::cli_secret::cmd_secret_delete(
        &initialized(dir.path()),
        Some(&"k_del".to_string()),
        short_then_valid_reader,
        true,
    );
    assert_eq!(code, 0, "TTY: try 2 MUST carry the operation");
    assert_eq!(
        READER_CALLS.with(|c| c.get()),
        2,
        "exactly two calls of the reader"
    );
}

#[test]
fn cmd_secret_delete_short_passphrase_no_retry_in_pipe() {
    // Without a terminal `delete` has ONE try. There is no store, since the passphrase is read
    // before.
    let dir = private_tempdir();
    write_init_files(dir.path());
    READER_CALLS.with(|c| c.set(0));
    let code = crate::cli_secret::cmd_secret_delete(
        &initialized(dir.path()),
        Some(&"k".to_string()),
        short_then_valid_reader,
        false,
    );
    assert_eq!(code, 1, "without a TTY the failed try ends the command");
    assert_eq!(
        READER_CALLS.with(|c| c.get()),
        1,
        "without a TTY there must be no second call of the reader"
    );
}

#[test]
fn cmd_secret_list_short_passphrase_no_retry_in_pipe() {
    // Without a terminal `list` has exactly ONE try too.
    let dir = private_tempdir();
    write_init_files(dir.path());
    READER_CALLS.with(|c| c.set(0));
    let code = crate::cli_secret::cmd_secret_list(
        &initialized(dir.path()),
        short_then_valid_reader,
        false,
    );
    assert_eq!(code, 1, "without a TTY the failed try ends the command");
    assert_eq!(
        READER_CALLS.with(|c| c.get()),
        1,
        "without a TTY there must be no second call of the reader"
    );
}

// -- The chain belongs to everybody who writes to it --

/// A record that another process writes into the file between the load and the save HAS to survive
/// the save of the secret store.
///
/// The store saves the chain itself and MERGES (`merge_and_save` under the lock of the audit, which
/// it takes unless the caller has it in held mode, as `cmd_secret_set` does). Writing the chain in
/// memory over the file would lose what others have written since the load.
///
/// ⛔ Fixture: nothing merges between the foreign record and the second save, so only that save can
/// keep it.
#[test]
fn secret_set_merges_a_record_written_meanwhile() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    // The first save creates store and chain.
    secret_set_inner(
        &store,
        "first_key",
        &SecretValue::new("val-first".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .expect("fixture: the first write");

    // SOMEBODY ELSE appends to the FILE, as a daemon that runs at the same time would, and the
    // `audit` in memory does not know.
    let mut foreign = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY))
        .expect("fixture: load the chain");
    let before = foreign.len();
    foreign
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "none",
            subject_id: "uid:9999",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "foreign writer",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: a foreign record");
    foreign
        .save_to_file(&audit_path)
        .expect("fixture: save the foreign chain");
    assert_eq!(
        AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY))
            .expect("fixture: control")
            .len(),
        before + 1,
        "FIXTURE CHECKS ITSELF: the foreign record really is on the disk"
    );

    // The second save with what is in memory, which is OUT OF DATE.
    secret_set_inner(
        &store,
        "second_key",
        &SecretValue::new("val-second".to_string()),
        &test_key(),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .expect("the second write");

    let disk = AuditStore::load_from_file(&audit_path, Some(&TEST_CHAIN_KEY))
        .expect("the chain after the write");
    let kinds: Vec<&str> = disk
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "SECRET_STORE_WRITE",
            "KILL_SWITCH_TRIGGERED",
            "SECRET_STORE_WRITE"
        ],
        "the foreign record is between the two own ones"
    );
}

// -- The commands do not lock themselves out --
//
// ⛔ These cells have a time limit, since a process that waits for itself does not fail but HANGS.
// The commands hold the lock of the audit while they load, recover and write, with the chain in
// held mode; if a save in there took the lock once more, the process would wait for itself. The
// limit is generous, since the commands compute Argon2id and other cells run at the same time: it
// is about hanging and not about speed.

/// The source of the passphrase in this section: `TEST_PASS`.
fn test_pass_reader(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, SecretStoreError> {
    Ok(crate::secret_store::tests::test_stable_pass())
}

/// `gateway secret set` stores the value and returns: the chain is saved in held mode under the
/// lock of the command. It runs as a process of its own, since the command reads the value from
/// stdin.
#[test]
fn secret_set_must_not_deadlock_on_the_audit_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    let pass = std::str::from_utf8(TEST_PASS).expect("TEST_PASS is ASCII");

    let outcome = crate::cli::test_helpers::run_cli_within(
        d,
        &["secret", "set", "deadlock_probe"],
        &format!("{pass}\nprobe-value\n"),
        std::time::Duration::from_secs(90),
    );
    let (code, _stdout, stderr) = outcome.expect(
        "SELF-DEADLOCK: `gateway secret set` does not return: the lock of the audit is held AND \
         asked for again by the save of the core",
    );
    assert_eq!(code, 0, "set must succeed; stderr: {stderr}");
}

/// If somebody else holds the lock of the audit for longer than the command waits,
/// `gateway secret list` ends, says so and names what helps.
#[test]
fn secret_list_names_an_audit_lock_held_by_another_process() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    let _guard = crate::audit::AuditLock::try_acquire(&d.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the test takes the audit lock first");
    let pass = std::str::from_utf8(TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr,
        "error: audit lock held by another process - run the command again when the other process \
         has finished\n"
    );
}

/// If somebody else holds the lock of the audit only for a while, as a gateway does that is saving,
/// `gateway secret list` waits for it and lists, without a word about the lock.
/// Fixture trap: the lock is held for longer than the command needs to get to it.
#[test]
fn secret_list_waits_for_an_audit_lock_that_is_held_for_a_while() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let d = dir.path();
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    let pass = std::str::from_utf8(TEST_PASS).expect("TEST_PASS is ASCII");
    let holder =
        crate::cli::test_helpers::hold_audit_lock_for(d, std::time::Duration::from_secs(3));

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    holder.join().expect("fixture: the holder ends");

    assert_eq!(
        (code, stderr.as_str()),
        (0, ""),
        "the command waits for the lock"
    );
}

/// `cmd_secret_delete` deletes and returns: the chain is saved in held mode under the lock of the
/// command. It runs in a thread with a time limit.
/// ⛔ FIXTURE TRAP: chain and secret store are made with the keys of the home, or the command would
/// fail at one of them before it deletes.
#[test]
fn secret_delete_completes_under_its_own_lock() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&derive_test_hmac_key(dir.path(), TEST_PASS));
    secret_set_inner(
        &store,
        "k_del",
        &SecretValue::new("v".to_string()),
        &derive_test_store_key(dir.path()),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .expect("fixture: set the secret");
    let home = dir.path().to_path_buf();
    let worker = std::thread::spawn(move || {
        crate::cli_secret::cmd_secret_delete(
            &initialized(&home),
            Some(&"k_del".to_string()),
            test_pass_reader,
            false,
        )
    });
    let code = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(180),
        "cmd_secret_delete",
    );
    assert_eq!(code, 0, "delete must succeed");
}

/// `cmd_secret_list` lists and returns: `list_names` records the read and saves the chain in held
/// mode under the lock of the command. It runs in a thread with a time limit.
/// ⛔ FIXTURE TRAP: without a file of the store `list_names` returns an empty list and saves
/// nothing.
#[test]
fn secret_list_completes_under_its_own_lock() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&derive_test_hmac_key(dir.path(), TEST_PASS));
    secret_set_inner(
        &store,
        "k_list",
        &SecretValue::new("v".to_string()),
        &derive_test_store_key(dir.path()),
        &mut audit,
        TEST_SUBJECT_ID,
    )
    .expect("fixture: set the secret");
    let home = dir.path().to_path_buf();
    let worker = std::thread::spawn(move || {
        crate::cli_secret::cmd_secret_list(&initialized(&home), test_pass_reader, false)
    });
    let code = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(180),
        "cmd_secret_list",
    );
    assert_eq!(code, 0, "list must succeed");
}

/// A pending intent is completed while the command loads: the recovery saves in held mode under the
/// lock of the load and returns, and then the command lists. It runs in a thread with a time limit.
/// ⛔ Fixture: the intent is there as after a crash: at the cap `store()` writes the file with the
/// key of the home and then fails to append the record. After that the chain is saved with the key
/// of the home and its tail anchor.
#[test]
fn secret_recovery_at_load_completes_an_open_intent_under_the_load_lock() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let key = derive_test_hmac_key(dir.path(), TEST_PASS);
    let mut audit = KeyedChain::new(&key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::GatewayInit,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: TEST_SUBJECT_ID,
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: the init record");
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let store = FileSecretStore::new(dir.path());
    let refused = store.store(
        "LOADKEY",
        &SecretValue::new("load-intent".to_string()),
        &derive_test_store_key(dir.path()),
        &mut audit,
        TEST_SUBJECT_ID,
    );
    assert!(refused.is_err(), "fixture: store() fails at the cap");
    assert!(
        dir.path().join("pending-secret-op.json").exists(),
        "fixture: the intent stays"
    );
    audit.set_total_bytes_for_test(0);
    audit
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: the chain with its tail anchor");
    let home = dir.path().to_path_buf();
    let worker = std::thread::spawn(move || {
        crate::cli_secret::cmd_secret_list(&initialized(&home), test_pass_reader, false)
    });
    let code = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(180),
        "cmd_secret_list with an open intent",
    );
    assert_eq!(code, 0, "the recovery and the list succeed");
    assert!(
        !dir.path().join("pending-secret-op.json").exists(),
        "the recovery completes the intent"
    );
    let uid = unsafe { libc::getuid() };
    let chain = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("the chain on disk loads");
    let gap = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .expect("the gap record");
    assert_eq!(
        gap.subject_id,
        format!("uid:{uid}"),
        "the recovery names the operator of the command"
    );
}
