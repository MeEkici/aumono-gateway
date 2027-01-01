//! The chain with HMACs in commands, with the built program: `kill-switch` and `secret` write
//! records with an HMAC; a wrong passphrase fails at the hull of the root file and is never called
//! tampering, and an altered chain is never called a wrong passphrase.
//! Included via `#[path]` in `cli_tests.rs` (`mod hmac_chain`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;
use crate::config::tests::BEARER_ANSWERS;

// -- `kill-switch` and `secret` write records with an HMAC and refuse a wrong passphrase first --

#[test]
fn e2e_bug1_kill_switch_on_hmac_chain_valid() {
    // `kill-switch on` writes records with an HMAC.
    let dir = crate::test_support::tempdir().unwrap();

    // 1. `init` creates the root file.
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    assert!(
        dir.path().join(KEY_ROOT_FILE).exists(),
        "the root file must exist after init"
    );

    // 2. `kill-switch on` with the passphrase.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");

    // 3. With the derived key the chain has to be valid.
    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("the audit chain must load with the right key");

    // 4. There are events of the kill switch.
    assert!(
            audit
                .records()
                .iter()
                .any(|r| r.event_kind == "KILL_SWITCH_ARMED"
                    || r.event_kind == "KILL_SWITCH_TRIGGERED"),
            "there must be kill switch events"
        );

    // 5. ALL records have an HMAC.
    assert_all_records_have_hmac(&audit);
}

/// The state that a command signs verifies with a key derived by somebody else.
///
/// No file has the signing key (I-45 (a)): `init` (process 1) and `kill-switch on` (process 2) each
/// derive it themselves, and this cell derives it a THIRD time and checks the signature. If the
/// domain, the salt or a parameter of the KDF differed between them, no state would verify any
/// more.
///
/// `last_seq = 0`, since the cell is only about the SIGNATURE and not about replay (I-5).
///
/// ⚠ LIMIT: all three use the same code (`key_root.rs`, `canonical_payload`), so a value that is
/// wrong there goes unnoticed HERE. The cells with values computed outside notice it:
/// `key_root_tests.rs::the_keys_match_the_external_oracle`,
/// `kill_switch_tests.rs::sign_ks_state_known_answer_external_oracle` and, for the whole way,
/// `cli_ks_toggle_tests.rs::e2e_kill_switch_on_chain_known_answer_external_oracle`.
///
/// That a running daemon accepts the state of a command is checked by
/// `cli_ks_daemon_tests.rs::e2e_kill_switch_cli_toggle_during_daemon`.
#[test]
fn e2e_kill_switch_state_verifies_with_independently_derived_key() {
    let dir = crate::test_support::tempdir().unwrap();

    // Process 1: `init` writes the first signed state.
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // Process 2: `kill-switch on` derives the key itself and signs a NEW state.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");

    let ks_json = dir.path().join(KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(KILL_SWITCH_SIG_FILE);
    assert!(
        ks_json.exists() && ks_sig.exists(),
        "setup check: without both files the test would not check the signature at all"
    );

    // Process 3: the key derived from the root file, opened with the passphrase.
    let vk = derive_test_ks_signing_key(dir.path()).verifying_key();

    // The signature verifies.
    let (active, _seq) = crate::kill_switch::load_verified_state(
        &ks_json,
        &ks_sig,
        &vk,
        0,
        crate::kill_switch::KsSeqBinding::MonotonicAnchor,
    )
    .expect("the vk derived independently MUST accept the signature of the CLI");
    assert!(active, "after `kill-switch on` the state must be active");

    // ANOTHER key must NOT be accepted; without this the cell would also be green if
    // `load_verified_state` accepted every signature.
    let foreign_vk = ed25519_dalek::SigningKey::from_bytes(&[0x5c; 32]).verifying_key();
    assert!(
        crate::kill_switch::load_verified_state(
            &ks_json,
            &ks_sig,
            &foreign_vk,
            0,
            crate::kill_switch::KsSeqBinding::MonotonicAnchor
        )
        .is_err(),
        "control: a foreign verifying key MUST be rejected"
    );
}

#[test]
fn e2e_bug1_kill_switch_wrong_passphrase_is_refused_at_the_key_root() {
    // The wrong passphrase does not open the root file: the command refuses BEFORE the chain, and
    // state and chain stay untouched.
    let dir = crate::test_support::tempdir().unwrap();
    // `init` with the passphrase that is the right one here.
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin_for("correct-passphrase"));
    assert_eq!(code, 0);

    // Records with the right passphrase.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "correct-passphrase\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    let before = home_snapshot(dir.path());

    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "off", "--confirm"],
        "wrong-passphrase-x\n",
    );
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "{stdout}"
    );
    assert_eq!(home_snapshot(dir.path()), before, "nothing written");
}

#[test]
fn e2e_bug1_secret_set_hmac_chain_valid() {
    // `secret set` writes records with an HMAC.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0);

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "mykey"],
        "test-passphrase-ok\nmy-value\n",
    );
    assert_eq!(code, 0, "secret set failed: {stderr}");

    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("the chain must load with the key");

    // There is a SECRET_STORE_WRITE.
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_WRITE"),
        "there must be a SECRET_STORE_WRITE event"
    );
    let uid = unsafe { libc::getuid() };
    let write = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_WRITE")
        .expect("the write record");
    assert_eq!(
        write.subject_id,
        format!("uid:{uid}"),
        "the record names the operator of the command"
    );
    assert_all_records_have_hmac(&audit);
}

#[test]
fn e2e_bug1_secret_set_wrong_passphrase_is_refused_at_the_key_root() {
    // With a wrong passphrase the root file does not open, and `secret set` refuses BEFORE the
    // chain and the secret store.
    let dir = crate::test_support::tempdir().unwrap();
    // `init` with the passphrase that is the right one here.
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin_for("correct-passphrase"));
    assert_eq!(code, 0);

    // The first secret with the right passphrase.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "key1"],
        "correct-passphrase\nval1\n",
    );
    assert_eq!(code, 0, "first set failed: {stderr}");
    let before = home_snapshot(dir.path());

    // The second one with a wrong passphrase: its value is never read.
    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "key2"],
        "wrong-passphrase-x\nval2\n",
    );
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "{stdout}"
    );
    assert_eq!(home_snapshot(dir.path()), before, "nothing written");
}

#[test]
fn e2e_bug1_secret_delete_hmac_chain_valid() {
    // `secret delete` writes records with an HMAC.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0);

    // A secret is created.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "delkey"],
        "test-passphrase-ok\nval\n",
    );
    assert_eq!(code, 0, "set failed: {stderr}");

    // It is deleted.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "delete", "delkey"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "delete failed: {stderr}");

    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("the chain must load with the key");

    // There is a SECRET_STORE_DELETE.
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_DELETE"),
        "there must be a SECRET_STORE_DELETE event"
    );
    let uid = unsafe { libc::getuid() };
    let delete = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_DELETE")
        .expect("the delete record");
    assert_eq!(
        delete.subject_id,
        format!("uid:{uid}"),
        "the record names the operator of the command"
    );
    assert_all_records_have_hmac(&audit);
}

#[test]
fn e2e_bug1_secret_delete_wrong_passphrase_is_refused_at_the_key_root() {
    // With a wrong passphrase the root file does not open, and `secret delete` refuses BEFORE the
    // chain and the secret store.
    let dir = crate::test_support::tempdir().unwrap();
    // `init` with the passphrase that is the right one here.
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin_for("correct-passphrase"));
    assert_eq!(code, 0);

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "delkey"],
        "correct-passphrase\nval\n",
    );
    assert_eq!(code, 0, "set failed: {stderr}");
    let before = home_snapshot(dir.path());

    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "delete", "delkey"],
        "wrong-passphrase-x\n",
    );
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "{stdout}"
    );
    assert_eq!(home_snapshot(dir.path()), before, "nothing written");
}

#[test]
fn e2e_bug1_secret_list_hmac_chain_valid() {
    // `secret list` verifies the chain and writes a record with an HMAC.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0);

    // A secret is created.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "listkey"],
        "test-passphrase-ok\nval\n",
    );
    assert_eq!(code, 0, "set failed: {stderr}");

    // The list.
    let (code, stdout, stderr) = run_cli(dir.path(), &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "list failed: {stderr}");
    assert_eq!(stdout, "listkey\n");

    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("the chain must load with the key");

    // There is a SECRET_STORE_READ, since the list is recorded too.
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_READ"),
        "there must be a SECRET_STORE_READ event after list"
    );
    let uid = unsafe { libc::getuid() };
    let read = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_READ")
        .expect("the read record");
    assert_eq!(
        read.subject_id,
        format!("uid:{uid}"),
        "the record names the operator of the command"
    );
    assert_all_records_have_hmac(&audit);
}

#[test]
fn e2e_bug1_secret_list_wrong_passphrase_is_refused_at_the_key_root() {
    // With a wrong passphrase the root file does not open, and `secret list` refuses BEFORE the
    // chain and before it decrypts the secret store.
    let dir = crate::test_support::tempdir().unwrap();
    // `init` with the passphrase that is the right one here.
    let (code, _, _) = run_cli(dir.path(), &["init"], &init_stdin_for("correct-passphrase"));
    assert_eq!(code, 0);

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "listkey"],
        "correct-passphrase\nval\n",
    );
    assert_eq!(code, 0, "set failed: {stderr}");
    let before = home_snapshot(dir.path());

    let (code, stdout, stderr) = run_cli(dir.path(), &["secret", "list"], "wrong-passphrase-x\n");
    // The one line also means that nothing was decrypted: the hull refuses
    // before.
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "{stdout}"
    );
    assert_eq!(home_snapshot(dir.path()), before, "nothing written");
}

/// Falsifies ONLY the `record_hmac` of the second record. seq, prev_hash and record_hash stay
/// consistent, so the check does get to the HMAC and does not end before with a RecordHashMismatch.
fn tamper_later_record_hmac(audit_path: &std::path::Path) {
    let text = std::fs::read_to_string(audit_path).expect("tamper: read audit");
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    assert!(
        lines.len() >= 2,
        "fixture: the chain needs a second record (found: {})",
        lines.len()
    );
    let marker = "\"record_hmac\":\"";
    let start = lines[1].find(marker).expect("tamper: HMAC field") + marker.len();
    let first = lines[1].as_bytes()[start] as char;
    // The fixture asserts that there is a hex digit: with an empty field the change would hit the
    // closing quotation mark, and the cell would be about broken JSON.
    assert!(
        first.is_ascii_hexdigit(),
        "fixture: record 1 MUST have a filled HMAC, found: {first:?}"
    );
    let flipped = if first == 'f' { '0' } else { 'f' };
    lines[1].replace_range(start..start + 1, &flipped.to_string());
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("tamper: write");
}

/// A chain that was tampered with must not be called a wrong passphrase by any of these commands,
/// and even less may they ask to type it again: whoever reads that types the passphrase again and
/// gives up, instead of raising the alarm.
///
/// `secret list`, `add` and `remove` run with the RIGHT passphrase here, so a message about the
/// passphrase would be false.
///
/// For the other way round, a wrong passphrase that does not open the root file, see
/// `cli_secret_cmd_tests.rs::e2e_secret_wrong_passphrase` and
/// `cli_provider_unlock_tests.rs::add_wrong_passphrase_after_rotation_retries_at_tty`.
#[test]
fn e2e_tampered_audit_is_never_reported_as_wrong_passphrase() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "setup: init must run; stderr: {stderr}");
    // `init` writes exactly ONE record, and the cell needs a LATER one, since the message for the
    // first record is another one. An `add` with the RIGHT passphrase appends more. It also creates
    // the provider for `remove` below, which would otherwise end before it asks for the passphrase.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-setup-key\n"),
    );
    assert_eq!(code, 0, "setup: add must run; stderr: {stderr}");

    tamper_later_record_hmac(&dir.path().join(AUDIT_FILE));

    // With `--confirm` `add` and `remove` need no terminal, and the answers come as lines on stdin.
    // `add` takes a name that is NOT there yet, or it would end because of that; the name has no
    // template, so the answers of the dialog come before the passphrase. `remove` takes the
    // provider from above.
    let cases: [(&str, Vec<&str>, String); 3] = [
        ("secret list", vec!["secret", "list"], format!("{pass}\n")),
        (
            "add",
            vec!["add", "openai", "--confirm"],
            format!("{BEARER_ANSWERS}{pass}\nsk-test-key\n"),
        ),
        (
            "remove",
            vec!["remove", "anthropic", "--confirm"],
            format!("{pass}\n"),
        ),
    ];

    for (name, args_v, stdin) in cases {
        let (code, _, stderr) = run_cli(dir.path(), &args_v, &stdin);
        assert_ne!(code, 0, "{name}: a manipulated chain MUST be rejected");
        assert!(
            !stderr.contains("does not open with this passphrase"),
            "{name}: THE CORE: with the RIGHT passphrase it is not the cause; naming the \
             passphrase would play down a manipulation; stderr: {stderr}"
        );
        assert_line(
            &stderr,
            &format!(
                "error: {}: HMAC mismatch at seq 1 - all earlier records verified with this key: \
                 TAMPERING{}",
                chain_error_stage(name),
                remedy_in_the_line(name)
            ),
        );
    }
}

/// The other way round, with an intact chain and a wrong passphrase: after `gateway audit rotate`
/// the live chain begins with the pivot, whose seq is greater than 0. The WRONG passphrase fails at
/// the hull of the root file before the chain is read, and all three commands HAVE to say so and
/// not "TAMPERING".
#[test]
fn e2e_rotated_audit_wrong_passphrase_is_not_reported_as_tampering() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let wrong = "definitely-not-the-passphrase";
    assert_ne!(wrong, pass);
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "setup: init must run; stderr: {stderr}");
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-setup-key\n"),
    );
    assert_eq!(code, 0, "setup: add must run; stderr: {stderr}");

    // A rotation with the command; no daemon runs.
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], &format!("{pass}\n"));
    assert_eq!(code, 0, "setup: rotate must run; stderr: {stderr}");
    // The fixture asserts that the live file does not begin with seq 0 any more.
    let live = std::fs::read_to_string(dir.path().join(AUDIT_FILE)).expect("live audit");
    let first_line = live.lines().next().expect("the live audit has a pivot");
    let first: serde_json::Value = serde_json::from_str(first_line).expect("the pivot is JSON");
    let pivot_seq = first["seq"].as_u64().expect("the pivot has seq");
    assert!(
        pivot_seq > 0,
        "fixture: after the rotation the live file MUST begin at seq > 0, got {pivot_seq}"
    );

    let cases: [(&str, Vec<&str>, String); 3] = [
        ("secret list", vec!["secret", "list"], format!("{wrong}\n")),
        (
            "add",
            vec!["add", "openai", "--confirm"],
            format!("{BEARER_ANSWERS}{wrong}\nsk-test-key\n"),
        ),
        (
            "remove",
            vec!["remove", "anthropic", "--confirm"],
            format!("{wrong}\n"),
        ),
    ];
    for (name, args_v, stdin) in cases {
        let (code, _, stderr) = run_cli(dir.path(), &args_v, &stdin);
        assert_ne!(code, 0, "{name}: a wrong passphrase MUST be rejected");
        assert!(
            !stderr.contains("TAMPERING"),
            "{name}: THE CORE: the chain is intact, only the passphrase is wrong; to announce \
             TAMPERING would be a false claim (pivot seq {pivot_seq}); stderr: {stderr}"
        );
        assert_line(
            &stderr,
            "error: key_root.bin does not open with this passphrase",
        );
    }
}

/// If a byte of the HMAC of the FIRST record is changed and the passphrase is RIGHT, `secret list`,
/// `add`, `remove` and `audit rotate` all HAVE to say that the chain was altered and must NOT name
/// the passphrase as the cause, also without the file of the tail anchor. With a WRONG passphrase
/// the hull does not open, and the same chain is not read at all.
#[test]
fn e2e_first_record_hmac_tamper_with_right_passphrase_is_reported_as_tampering() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let wrong = "definitely-not-the-passphrase";
    assert_ne!(wrong, pass);
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "setup: init must run; stderr: {stderr}");
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-setup-key\n"),
    );
    assert_eq!(code, 0, "setup: add must run; stderr: {stderr}");
    let audit_path = dir.path().join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    assert!(
        anchor_path.exists(),
        "fixture: the anchor MUST be there after the way that writes"
    );
    // The fixture asserts that the chain loads with the right passphrase before the
    // change.
    let (code, _, stderr) = run_cli(dir.path(), &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(
        code, 0,
        "fixture: intact chain + right passphrase; stderr: {stderr}"
    );
    flip_record_hmac_hex_digit(&audit_path, 0);

    let cases: [(&str, Vec<&str>, String); 4] = [
        ("secret list", vec!["secret", "list"], format!("{pass}\n")),
        (
            "add",
            vec!["add", "openai", "--confirm"],
            format!("{BEARER_ANSWERS}{pass}\nsk-test-key\n"),
        ),
        (
            "remove",
            vec!["remove", "anthropic", "--confirm"],
            format!("{pass}\n"),
        ),
        ("audit rotate", vec!["audit", "rotate"], format!("{pass}\n")),
    ];
    for (name, args_v, stdin) in cases {
        let (code, _, stderr) = run_cli(dir.path(), &args_v, &stdin);
        assert_ne!(code, 0, "{name}: a manipulated chain MUST be rejected");
        assert_line(&stderr, &altered_from_the_first_record(name));
        assert!(
            !stderr.contains("does not open with this passphrase"),
            "{name}: the passphrase must NOT be named as the cause; stderr: {stderr}"
        );
    }

    // With a wrong passphrase the hull does not open.
    let (code, _, stderr) = run_cli(dir.path(), &["secret", "list"], &format!("{wrong}\n"));
    assert_ne!(code, 0);
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    assert!(
        !stderr.contains("altered"),
        "PAIR: the wrong passphrase fails before the chain; stderr: {stderr}"
    );
    // Without the file of the tail anchor it says the same, since the chain is checked before the
    // anchor.
    std::fs::remove_file(&anchor_path).unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["secret", "list"], &format!("{pass}\n"));
    assert_ne!(code, 0);
    assert_line(&stderr, &altered_from_the_first_record("secret list"));
    assert!(
        !stderr.contains("does not open with this passphrase"),
        "without the anchor the answer is still the changed chain; stderr: {stderr}"
    );
}

/// The words that a command puts before the error of its chain.
fn chain_error_stage(command: &str) -> &'static str {
    match command {
        "secret list" => "audit corrupted",
        "audit rotate" => "audit file corrupted (chain verification failed)",
        "add" | "remove" => "audit",
        other => panic!("fixture: no stage for {other:?}"),
    }
}

/// What `command` puts behind the error of its chain in the same line: `secret` has the remedy
/// there, the others have it in the next line.
fn remedy_in_the_line(command: &str) -> String {
    match command {
        "secret list" => format!("; {}", test_helpers::START_ARCHIVES_IT),
        _ => String::new(),
    }
}

/// The message of `command` about a chain whose first record is altered.
fn altered_from_the_first_record(command: &str) -> String {
    format!(
        "error: {}: HMAC mismatch at seq 0 - first record checked, chain hashes are intact: the \
         chain was altered from this record on, or it is not the chain of this home{}",
        chain_error_stage(command),
        remedy_in_the_line(command)
    )
}
