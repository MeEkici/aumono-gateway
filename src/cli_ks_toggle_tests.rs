//! The command `kill-switch` with the built program: on and off, the lock of the chain, the
//! recovery of an open intent, the policy anchor in the records, the signature against an external
//! oracle, and the line that names the seq of the record.
//! Included via `#[path]` in `cli_tests.rs` (`mod ks_toggle`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// If somebody else holds the lock of the audit for longer than the command waits,
/// `gateway kill-switch on` ends, says so and names what helps.
#[test]
fn e2e_kill_switch_names_an_audit_lock_held_by_another_process() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let _guard = AuditLock::try_acquire(&dir.path().join(AUDIT_FILE))
        .expect("fixture: the test takes the audit lock first");

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");

    assert_eq!(code, 1, "a held audit lock stops the command: {stderr}");
    assert!(
        stderr.ends_with(test_helpers::LOCK_HELD_LINES),
        "the holder, and below it what helps: {stderr}"
    );
}

/// If somebody else holds the lock of the audit only for a while, as a gateway does that is saving,
/// `gateway kill-switch on` waits for it and switches, without a word about the lock.
/// Fixture trap: the lock is held for longer than the command needs to get to it.
#[test]
fn e2e_kill_switch_waits_for_an_audit_lock_that_is_held_for_a_while() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let holder = test_helpers::hold_audit_lock_for(dir.path(), std::time::Duration::from_secs(3));

    let (code, stdout, stderr) =
        run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    holder.join().expect("fixture: the holder ends");

    assert_eq!(code, 0, "the command waits for the lock: {stderr}");
    assert!(stdout.starts_with("kill_switch: ON "), "{stdout}");
    assert!(!stderr.contains("audit lock"), "{stderr}");
}

/// If the lock of the audit cannot be opened, nobody holds it: `gateway kill-switch on` ends with
/// the cause as its last line, without the advice to try again.
/// Fixture trap: the lock path is a directory.
#[test]
fn e2e_kill_switch_names_no_second_try_for_an_audit_lock_that_cannot_be_opened() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    std::fs::create_dir(dir.path().join("audit.json.lock"))
        .expect("fixture: the lock path as a directory");

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");

    assert_eq!(code, 1, "{stderr}");
    let cause = format!(
        "error: I/O error: cannot open audit.json.lock: {}\n",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert!(stderr.ends_with(&cause), "{stderr}");
}

#[test]
fn e2e_kill_switch_on_off_cycle() {
    // `gateway init` creates what the commands with a key need: the root file, `config.toml`
    // (`cli_util.rs::examine_initialization`) and a signed chain.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // ON, with the passphrase on stdin.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");

    // The state is active.
    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(ks.is_active());

    // The chain is valid and has 3 events: GATEWAY_INIT is record 0 (I-45 (a)), ARMED and TRIGGERED
    // follow.
    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    assert_eq!(audit.len(), 3);
    assert_eq!(audit.records()[0].event_kind, "GATEWAY_INIT");
    assert_eq!(audit.records()[1].event_kind, "KILL_SWITCH_ARMED");
    assert_eq!(audit.records()[2].event_kind, "KILL_SWITCH_TRIGGERED");

    // OFF
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off failed: {stderr}");

    // The state is inactive.
    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(!ks.is_active());

    // The chain is valid and has 4 events (INIT, ARMED, TRIGGERED, RELEASED), all with an HMAC.
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    assert_eq!(audit.len(), 4);
    assert_eq!(audit.records()[3].event_kind, "KILL_SWITCH_RELEASED");
    assert!(audit.verify_chain().is_ok());
    assert_all_records_have_hmac(&audit);

    // Every record of a switch names the account that gave the command, compared here with the
    // owner of /proc/self. Record [0] is GATEWAY_INIT and has "system". LIMIT: creating the home
    // does not record the operator.
    use std::os::unix::fs::MetadataExt as _;
    let own = std::fs::metadata("/proc/self").expect("fixture: /proc/self");
    let operator = format!("uid:{}", own.uid());
    for record in &audit.records()[1..] {
        assert_eq!(record.subject_id, operator, "{}", record.event_kind);
    }
}

/// The counterpart: `kill-switch off` WITHOUT --confirm is refused if there is no terminal.
#[test]
fn e2e_kill_switch_off_without_confirm_rejected_non_interactive() {
    // stdin is a pipe and no terminal, so the command has to refuse BEFORE it reads a passphrase;
    // an empty stdin is enough.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // First ON.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");

    // OFF without --confirm has to fail.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "off"], "");
    assert_eq!(
        code, 1,
        "kill-switch off without --confirm must fail in non-interactive mode"
    );
    assert_eq!(
        stderr,
        "error: kill-switch off requires --confirm flag in non-interactive mode\n"
    );

    // The kill switch has to be active still.
    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(
        ks.is_active(),
        "kill-switch must remain active after rejected release"
    );
}

/// At a terminal `kill-switch off` asks before the passphrase: a no ends the command without it,
/// and the kill switch stays active; only after a yes comes the passphrase, and the kill switch is
/// released.
#[test]
fn e2e_kill_switch_off_asks_at_the_terminal_before_the_passphrase() {
    const QUESTION: &str = "Really deactivate kill-switch? [y/N] ";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    let answered = |answer: &'static str| PtyStep {
        marker: QUESTION,
        answer: Box::new(move |_| format!("{answer}\n")),
    };
    let is_active = || {
        KillSwitch::load_from_file(&home.join(KILL_SWITCH_FILE))
            .expect("the state file of the kill switch")
            .is_active()
    };

    let (code, stdout, stderr) =
        run_cli_pty_dialog(home, &["kill-switch", "off"], "", vec![answered("n")]);
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (1, "", format!("{QUESTION}kill-switch release aborted.\n"))
    );
    assert!(is_active(), "a no keeps the kill switch active");

    let passphrase = PtyStep {
        marker: "Passphrase: ",
        answer: Box::new(|_| "test-passphrase-ok\n".to_string()),
    };
    let (code, _, stderr) = run_cli_pty_dialog(
        home,
        &["kill-switch", "off"],
        "",
        vec![answered("y"), passphrase],
    );
    assert_eq!(code, 0, "a yes and the passphrase release: {stderr}");
    assert!(!is_active(), "the kill switch is released");
}

// -- The intent file and the recovery --

#[test]
fn e2e_kill_switch_roundtrip_no_intent_remains() {
    // No intent is left after a switch that succeeded.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    assert!(
        !dir.path().join(crate::kill_switch::INTENT_FILE).exists(),
        "intent file must be cleaned up after successful operation"
    );

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off failed: {stderr}");
    assert!(!dir.path().join(crate::kill_switch::INTENT_FILE).exists());

    // Both switches did take place: the kill switch is inactive again.
    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(!ks.is_active(), "kill-switch must be inactive after off");
}

/// If the signed state cannot be written after the chain is saved, the command names the cause and
/// the way out: the next command first writes the state from the chain. If that fails too, the
/// recovery names the way out; once the cause is fixed, the next command succeeds.
///
/// ⛔ Fixture: a directory is in the place of the signature, so the rename to it fails, and the
/// chain is saved before. The `off` after the failed `on` succeeds only if the recovery has written
/// the state from the chain: without a state that can be used the gate would block it.
#[test]
fn e2e_kill_switch_state_write_failure_names_the_recorded_change_and_the_way_out() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let sig = dir.path().join(KILL_SWITCH_SIG_FILE);
    std::fs::remove_file(&sig).expect("fixture: the signature of init");
    std::fs::create_dir(&sig).expect("fixture: a directory at the signature path");
    let cause = std::io::Error::from_raw_os_error(libc::EISDIR);

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error: cannot save signed kill-switch: I/O error: write sig failed: {cause}\n"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "hint:  the change is recorded in the audit chain - once the cause is fixed, the \
             next 'gateway kill-switch' command that asks for the passphrase writes the \
             state from the chain first\n"
        ),
        "{stderr}"
    );
    assert!(
        dir.path().join(crate::kill_switch::INTENT_FILE).exists(),
        "the intent stays"
    );

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error: recovery: cannot save signed kill-switch: I/O error: write sig failed: \
             {cause} - fix the cause, then re-run the command\n"
        )),
        "{stderr}"
    );

    std::fs::remove_dir(&sig).expect("fixture: the directory is removed");
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "the next command completes: {stderr}");
    assert!(
        !dir.path().join(crate::kill_switch::INTENT_FILE).exists(),
        "the intent is cleared"
    );
    let ks =
        KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).expect("the state reads");
    assert!(!ks.is_active(), "the switch is off");
}

/// The REAL program computes the whole way from the passphrase on stdin and the root file:
/// Argon2id, AES-KW, HKDF(KS_SIGNING_DOMAIN), Ed25519, hex, file. The `kill-switch.sig` it writes
/// HAS to be byte for byte the value computed outside, by pynacl/libsodium and by openssl pkeyutl,
/// which agree.
///
/// The values of the fixture are the ones of
/// `key_root_tests.rs::the_keys_match_the_external_oracle`: the passphrase
/// `aumono-gateway-kdf-oracle-2026` and a salt of 16 bytes 0x42. The root file was made outside too
/// (Python `cryptography`): its hull opens only if the Argon2id of the program gives exactly the
/// right key. The chain of the fixture is written with the external value of the HMAC key and NOT
/// with one derived in the test process: if the program derives another one, it refuses the chain
/// and ends with exit 1.
///
/// Only this cell checks the BYTES of the saved signature (`hex_decode` accepts capital letters
/// too), and only this one checks the way AS A WHOLE against something outside. A cell that derives
/// the keys with the same code, as `e2e_kill_switch_state_verifies_with_independently_derived_key`
/// does, cannot notice an error that both sides have.
///
/// LIMIT: it checks ONE input. The state that `init` writes (off, number 0) cannot be fixed here,
/// since `init` takes the master key and the salts from random bytes;
/// `canonical_payload_pins_prefix_and_layout_literally` covers its payload.
///
/// FIXTURE TRAP: the root file HAS to be 0600, which `read_key_root` checks. `kill-switch on` does
/// not need the config.toml (`cli_util.rs::Initialization::into_rooted`); it is there so the home
/// looks as after `init`.
///
/// ⛔ IF THIS CELL IS RED, do NOT adjust the expected values: signatures of existing homes would not
/// verify any more, and the signature has no field for a version. First comes a decision and a plan
/// for the migration, and only THEN new values from outside.
#[test]
fn e2e_kill_switch_on_chain_known_answer_external_oracle() {
    let dir = private_tempdir();
    write_init_marker(dir.path());
    let root_file = crate::release::hex_decode(concat!(
        "41474b5201",
        "42424242424242424242424242424242",
        "69191873f26130157a0af30dbe7bd337d5e7e1724cd761eff3f4e2281bffcfa7588a3a353d1f538d",
        "24242424242424242424242424242424",
        "c89e6cdc17fa1c2a49887ee510b02b7279575706f359936f79860aab93196a42fccf524680a5bec9"
    ))
    .expect("oracle literal is valid hex");
    write_file_0600(&dir.path().join(KEY_ROOT_FILE), &root_file)
        .expect("fixture: write the key root file 0600");

    let hmac_key: [u8; 32] = crate::release::hex_decode(
        "740365e57d869bdac0348a0b69d0a037012a09fc85a0797c7ca6d64fe370b410",
    )
    .expect("oracle literal is valid hex")
    .try_into()
    .expect("oracle literal is 32 bytes");
    let mut store = AuditStore::new();
    store.set_hmac_key(hmac_key);
    store
        .append(&test_event_basic(EventKind::GatewayInit))
        .expect("test: unexpected audit error");
    store
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: save audit");

    // There are no files of the kill switch before the run, so the signature can only come from
    // this computation.
    assert!(
        !dir.path().join(KILL_SWITCH_FILE).exists(),
        "setup: no KS state before the run"
    );
    assert!(
        !dir.path().join(KILL_SWITCH_SIG_FILE).exists(),
        "setup: no KS signature before the run"
    );

    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "on"],
        "aumono-gateway-kdf-oracle-2026\n",
    );
    assert_eq!(
        code, 0,
        "kill-switch on must accept the fixture of the oracle (an audit_hmac that differs from the \
         literal would make it reject the chain here): {stderr}"
    );
    assert_eq!(stdout, "kill_switch: ON (audit seq 2, ks_seq 1)\n");

    let sig = std::fs::read(dir.path().join(KILL_SWITCH_SIG_FILE))
        .expect("kill-switch.sig must exist after `on`");
    assert_eq!(
        String::from_utf8(sig).expect("the sig file is ASCII hex"),
        "9329ff45e1493b03a330e9d9f00e8d7d4b8deab82bc351a2ebc0655b03e198c5\
             97f224f489d11675c6ea7abcab72f41c63246d1d5a814e9097d79b3f35c7db0b",
        "kill-switch.sig differs from the external Ed25519 oracle (chain: passphrase on stdin -> \
         root file -> Argon2id -> AES-KW -> HKDF -> Ed25519 -> hex -> file)"
    );
    let json = std::fs::read(dir.path().join(KILL_SWITCH_FILE))
        .expect("kill-switch.json must exist after `on`");
    assert_eq!(
        json.as_slice(),
        br#"{"active":true,"seq":1}"#,
        "kill-switch.json differs from the pinned form in which it is saved"
    );
}

#[test]
fn e2e_recovery_window1_discards_pending_deactivate() {
    // Window W1 of I-5: a crash after the intent of an `off` and before the audit and the state
    // were written. The next command (`kill-switch on`) HAS to handle that intent FIRST, under the
    // lock of the audit, and only then do its own work. Since the audit never got the operation,
    // handling it means DROPPING it. The same in the test process:
    // `cli_kill_switch::tests::recovery_window1_discards_intent_without_executing`.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // First ON: 3 events (INIT, ARMED, TRIGGERED), number 1.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    let seq_before = audit.len(); // 3

    // The intent of an `off` with the number 2, as if the crash came before the audit and the state
    // were written.
    let intent_path = dir.path().join(crate::kill_switch::INTENT_FILE);
    crate::kill_switch::write_intent_file(&intent_path, false, seq_before, 2).unwrap();

    // The next operation starts with the recovery.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(
        code, 0,
        "kill-switch on with pending intent failed: {stderr}"
    );
    // ⚠ A pending `off` is DROPPED and not made up for (I-5-Ext (3)): it never got into the audit,
    // so it was never authorized, and its values would come from the unprotected intent file. That
    // errs on the safe side: the kill switch stays ON instead of going off silently.
    assert_line(
        &stderr,
        "info: cleared pending kill-switch intent without recovery (re-run the command if the \
         operation is still wanted)",
    );
    assert!(
        !stderr.contains("activate="),
        "stderr must not echo intent values back to the operator, got: {stderr}"
    );

    // 6 events: [0] INIT, [1] ARMED and [2] TRIGGERED (the first `on`), [3] RECOVERY_DISCARDED (the
    // trace of the dropped operation), [4] ARMED and [5] TRIGGERED (the second `on`). There is NO
    // RELEASED, since the dropped `off` is not recorded.
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    assert_eq!(
        audit.len(),
        6,
        "discard leaves exactly one trace, and no KS record"
    );
    assert_eq!(audit.records()[3].event_kind, "RECOVERY_DISCARDED");
    assert_eq!(audit.records()[4].event_kind, "KILL_SWITCH_ARMED");
    assert_eq!(audit.records()[5].event_kind, "KILL_SWITCH_TRIGGERED");
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_RELEASED"),
        "a never-audited deactivation must not be reconstructed"
    );
    assert!(audit.verify_chain().is_ok());
    assert_all_records_have_hmac(&audit);

    // In the end the new operation has won (active), and the intent is gone.
    let ks = KillSwitch::load_from_file(&dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert!(ks.is_active(), "new ON must win after recovered deactivate");
    assert!(!intent_path.exists());
}

/// An entry in the place of the intent that leads to no file is not a missing intent: `off` ends in
/// the recovery with the reason and the place, before any gate, and changes nothing.
#[test]
fn e2e_kill_switch_off_names_an_intent_entry_that_leads_to_no_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let intent_path = home.join(crate::kill_switch::INTENT_FILE);
    std::os::unix::fs::symlink("gone", &intent_path).expect("fixture: a link without target");
    let shown = intent_path.to_str().expect("fixture: a UTF-8 path");
    assert_eq!(
        crate::sanitize::sanitize_path_display(&intent_path),
        shown,
        "fixture: the path shows as itself"
    );
    let chain = std::fs::read(home.join(AUDIT_FILE)).expect("fixture: the chain");
    let state = std::fs::read(home.join(KILL_SWITCH_FILE)).expect("fixture: the state");

    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 1, "stderr: {stderr}");
    assert!(
        stderr.contains(&format!(
            "error: cannot read intent file: the entry exists but leads to no file - \
             delete the file, then run the command again: {shown}\n"
        )),
        "the recovery names the entry and its place; stderr: {stderr}"
    );
    assert!(
        !stderr.contains("awaits recovery"),
        "no gate speaks; stderr: {stderr}"
    );
    assert!(intent_path.symlink_metadata().is_ok(), "the entry stays");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("the chain"),
        chain,
        "the chain stays as it was"
    );
    assert_eq!(
        std::fs::read(home.join(KILL_SWITCH_FILE)).expect("the state"),
        state,
        "the state stays as it was"
    );
}

/// A switch in a command has the policy anchor IN FORCE in the chain
/// (`audit_anchor.rs::last_policy_anchor`, POLICY_SPEC §6/§3.4) and not the `policy_hash` of
/// whatever record is the last one. After a dropped intent `RECOVERY_DISCARDED` with `"none"` comes
/// right before the switch, and ARMED and TRIGGERED have to have the anchor from `GATEWAY_INIT` all
/// the same, as a switch in the daemon has the hash of the policy in force.
#[test]
fn e2e_kill_switch_toggle_after_discard_recovery_carries_the_policy_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    let seq_before = audit.len();
    // Window W1, the same state as in `e2e_recovery_window1_discards_pending_deactivate`.
    let intent_path = dir.path().join(crate::kill_switch::INTENT_FILE);
    crate::kill_switch::write_intent_file(&intent_path, false, seq_before, 2).unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on after discard failed: {stderr}");

    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "GATEWAY_INIT",
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED",
            "RECOVERY_DISCARDED",
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED",
        ],
        "fixture: the live shape must be reproduced exactly"
    );
    let anchor = audit.records()[0].policy_hash.clone();
    assert_eq!(
        anchor.len(),
        64,
        "GATEWAY_INIT carries the default-policy hash"
    );
    assert_eq!(
        audit.records()[3].policy_hash,
        "none",
        "the recovery trace is a lifecycle record without policy context"
    );
    for idx in [1, 2, 4, 5] {
        assert_eq!(
            audit.records()[idx].policy_hash,
            anchor,
            "record {idx} ({}) must carry the policy anchor, not its neighbour's value",
            audit.records()[idx].event_kind
        );
    }
    assert!(audit.verify_chain().is_ok());
}

/// In a chain WITHOUT an event that carries an anchor (a reset chain before the first confirmation)
/// the switch has `"none"`. The records of the fixture have ANOTHER value on purpose, `"seeded"`: a
/// switch that copied the last record would write that.
#[test]
fn e2e_kill_switch_toggle_without_policy_anchor_records_none() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    let key = derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS);
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    for (kind, decision) in [
        (EventKind::GatewayStarted, AuditDecision::Allow),
        (EventKind::GatewayStopped, AuditDecision::None),
    ] {
        store
            .append(&AuditEvent {
                event_kind: kind,
                policy_hash: "seeded",
                subject_id: "system",
                action: "start",
                decision,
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
            .expect("test: unexpected audit error");
    }
    store
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: save anchorless chain");

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    let triggered = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_TRIGGERED")
        .expect("TRIGGERED present");
    assert_eq!(
        triggered.policy_hash, "none",
        "without an anchor the toggle must say so — never copy a neighbour"
    );
}

/// If the anchor cannot be READ (record 0 is a pivot whose detail cannot be parsed, as in
/// `e2e_start_malformed_pivot_fails_closed_at_crash_detection`), the command ends with that error
/// BEFORE the switch: never a guess, no record, and the state is unchanged, as in
/// `proxy_admin_routes.rs::handle_status` and `cli_status.rs::cmd_status`.
#[test]
fn e2e_kill_switch_toggle_with_unreadable_policy_anchor_fails_closed() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    let key = derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS);
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    store
        .append(&AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: "system",
            action: "audit-rotation",
            decision: AuditDecision::None,
            reason_code: AuditReason::AuditRotationCap,
            detail: "garbage-not-key-value",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    store
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: save malformed-pivot chain");
    let audit_before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();
    let ks_before = std::fs::read(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    let sig_before = std::fs::read(dir.path().join(KILL_SWITCH_SIG_FILE)).unwrap();

    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "unreadable anchor must fail closed: {stderr}");
    assert_line(
        &stderr,
        "error: policy anchor not readable: rotation pivot record has malformed anchor snapshot \
         in detail: \"garbage-not-key-value\"",
    );
    assert_eq!(
        audit_before,
        std::fs::read(dir.path().join(AUDIT_FILE)).unwrap(),
        "no record may be written on an unreadable anchor"
    );
    assert_eq!(
        ks_before,
        std::fs::read(dir.path().join(KILL_SWITCH_FILE)).unwrap()
    );
    assert_eq!(
        sig_before,
        std::fs::read(dir.path().join(KILL_SWITCH_SIG_FILE)).unwrap()
    );
}

#[test]
fn e2e_recovery_malformed_intent_no_state_change() {
    // A corrupted intent blocks the next operation of the kill switch: its state keeps every byte,
    // the intent stays so somebody can look at it, and the try is recorded as a RECOVERY_FAILED
    // with an HMAC.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // The kill switch is active, and the chain has 3 events.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on failed: {stderr}");
    let ks_before = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();

    // A corrupted intent file.
    let intent_path = dir.path().join(crate::kill_switch::INTENT_FILE);
    std::fs::write(&intent_path, "not json!!!").unwrap();

    // The next operation HAS to fail in the recovery, before any change of the state.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 1, "operation on corrupt intent must fail");
    assert_line(
        &stderr,
        &format!(
            "error: intent file corrupted: expected ident at line 1 column 2 - \
             delete the file, then run the command again: {}",
            intent_path.display()
        ),
    );

    // The state on the disk is unchanged.
    let ks_after = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert_eq!(
        ks_before, ks_after,
        "kill-switch must not change on corrupt intent"
    );

    // The intent file stays; the operator has to deal with it.
    assert!(
        intent_path.exists(),
        "corrupt intent file must remain for manual inspection"
    );

    // The try is recorded: the last event is RECOVERY_FAILED with INTENT_CORRUPT and an HMAC.
    let key = derive_test_hmac_key(dir.path(), b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key)).unwrap();
    assert_eq!(audit.len(), 4);
    assert_eq!(audit.records()[3].event_kind, "RECOVERY_FAILED");
    assert_eq!(audit.records()[3].reason_code, "INTENT_CORRUPT");
    assert_all_records_have_hmac(&audit);
}

/// The message of the switch names the SEQ of its record and not the position in the file; in a
/// rotated chain, whose pivot has a seq greater than 0, these are different numbers.
#[test]
fn e2e_kill_switch_toggle_after_rotation_reports_the_record_seq() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "setup: init must run; stderr: {stderr}");
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], &format!("{pass}\n"));
    assert_eq!(code, 0, "setup: rotate must run; stderr: {stderr}");
    // The fixture asserts that the seq of the pivot is greater than 0, or position and seq would be
    // the same.
    let live = std::fs::read_to_string(dir.path().join(AUDIT_FILE)).expect("live audit");
    let first: serde_json::Value =
        serde_json::from_str(live.lines().next().expect("the live audit has a pivot"))
            .expect("the pivot is JSON");
    let pivot_seq = first["seq"].as_u64().expect("the pivot has seq");
    assert!(
        pivot_seq > 0,
        "fixture: the pivot is at seq > 0, got {pivot_seq}"
    );

    let (code, stdout, stderr) = run_cli(dir.path(), &["kill-switch", "on"], &format!("{pass}\n"));
    assert_eq!(code, 0, "kill-switch on must run; stderr: {stderr}");
    // ARMED and TRIGGERED follow the pivot; the message names the seq of the last one.
    assert_eq!(
        stdout,
        format!("kill_switch: ON (audit seq {}, ks_seq 1)\n", pivot_seq + 2)
    );
}

/// If no gateway answers on its socket, `kill-switch on` checks the root file, prints the hint
/// about the way with the passphrase and switches that way; the output is the one of that way.
#[test]
fn e2e_kill_switch_on_without_a_running_gateway_names_the_passphrase_way() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, stdout, stderr) =
        run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");

    assert_eq!(code, 0, "kill-switch on: {stderr}");
    assert_eq!(stdout, "kill_switch: ON (audit seq 2, ks_seq 1)\n");
    assert_eq!(stderr.matches(NO_GATEWAY_HINT).count(), 1, "{stderr}");
}

/// If the load dropped the last line of the chain, the save puts a note behind the record of the
/// kill switch; the message still names the seq of the record of the switch and not the one of the
/// note.
#[test]
fn e2e_kill_switch_toggle_after_a_discarded_line_reports_the_switch_record() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut chain = std::fs::read(&audit_path).expect("fixture: read the chain");
    chain.extend_from_slice(b"garbage\n");
    std::fs::write(&audit_path, &chain).expect("fixture: a line that is no record");

    let (code, stdout, stderr) =
        run_cli(dir.path(), &["kill-switch", "on"], "test-passphrase-ok\n");

    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let kinds: Vec<(u64, String)> = std::fs::read_to_string(&audit_path)
        .expect("read the chain")
        .lines()
        .map(|line| {
            let record: serde_json::Value = serde_json::from_str(line).expect("a record");
            (
                record["seq"].as_u64().expect("the record carries its seq"),
                record["event_kind"]
                    .as_str()
                    .expect("the record carries its kind")
                    .to_string(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (0, "GATEWAY_INIT".to_string()),
            (1, "KILL_SWITCH_ARMED".to_string()),
            (2, "KILL_SWITCH_TRIGGERED".to_string()),
            (3, "AUDIT_FILE_RESTORED".to_string()),
        ],
        "fixture: the restore follows the switch"
    );
    assert_eq!(
        stdout, "kill_switch: ON (audit seq 2, ks_seq 1)\n",
        "the line names the switch record, not the restore"
    );
}

/// If the recovery restores the state from the chain without writing the chain (here the state has
/// lost its signature), the command does not name a dropped line a second time.
#[test]
fn e2e_kill_switch_after_a_state_recovery_names_a_discarded_line_once() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let records = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("fixture: the chain loads")
        .len();
    std::fs::remove_file(home.join(crate::cli_util::KILL_SWITCH_SIG_FILE))
        .expect("fixture: the state loses its signature");
    crate::kill_switch::write_intent_file(
        &home.join(crate::kill_switch::INTENT_FILE),
        true,
        records,
        1,
    )
    .expect("fixture: a pending intent");
    crate::cli::test_helpers::append_a_line_that_is_no_record(home);

    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 0, "kill-switch off: {stderr}");
    assert_eq!(
        crate::cli::test_helpers::discarded_line_warnings(&stderr),
        [format!(
            "warning: last line of the audit file (line {}) is not valid JSON - discarded",
            records.saturating_add(1)
        )],
        "the recovery and the command name the line once: {stderr}"
    );
}
