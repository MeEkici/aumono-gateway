//! The command `secret` with the built program: the grammar, `set`, `delete` and `list` with chain
//! and secret store, the passphrase (minimum length, empty input, the tries at a terminal and with
//! a pipe, also for `start`), and failed decryptions, which are never tried again.
//! Included via `#[path]` in `cli_tests.rs` (`mod secret_cmd`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The grammar --

#[test]
fn cmd_secret_set_missing_name() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    assert_refusal(
        dir.path(),
        &["secret", "set"],
        "",
        "error: missing name argument\nusage: gateway secret set <name>",
    );
}

#[test]
fn cmd_secret_delete_missing_name() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    assert_refusal(
        dir.path(),
        &["secret", "delete"],
        "",
        "error: missing name argument\nusage: gateway secret delete <name>",
    );
}

#[test]
fn cmd_secret_usage() {
    // The home is open to others, as in the cell for `audit`: the grammar answers before the check
    // of the home.
    let dir = open_tempdir();
    assert_refusal(
        dir.path(),
        &["secret"],
        "",
        "usage: gateway secret set <name>|delete <name>|list",
    );
}

// -- The commands with the built program --
//
// With a pipe (`SECRET_STORE_SPEC` §9.2) line 1 is the passphrase and line 2 the value for `set`;
// there is one try and no prompt.

/// The minimum length of a passphrase counts for `gateway secret set` too: 14 characters HAVE to be
/// refused when they are read, and 15 HAVE to pass. The 15 characters are not the passphrase of the
/// home, so they fail at the hull of the root file then and not because of their length.
///
/// With a pipe there is ONE try; for the terminal see
/// [`e2e_secret_set_short_passphrase_retries_at_tty`].
#[test]
fn e2e_secret_set_rejects_short_passphrase_at_the_boundary() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init must run, stderr: {stderr}");

    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "k"],
        "abcdefghijklmn\nval\n", // 14 characters ('a' to 'n')
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr,
        format!("{TOO_SHORT}\n"),
        "the rule refuses at the input, not only in the derivation"
    );
    // No secret store is created.
    assert!(
        !dir.path().join("secrets.gwss").exists(),
        "a rejected passphrase must leave no store file behind"
    );

    // 15 characters pass.
    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "k"],
        "abcdefghijklmno\nval\n", // 15 characters ('a' to 'o')
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr,
        format!("{DOES_NOT_OPEN}\n"),
        "15 characters pass the rule and fail only at the hull"
    );
}

/// Before the refusal of an EMPTY input, no line at all or only Enter, comes a line with the cause,
/// so that a script shows that no passphrase arrived; for one that is only too short there is no
/// such line. What matters is 0 or 1 byte and not the 15 characters of the rule.
#[test]
fn e2e_empty_passphrase_names_the_missing_input() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let missing = "hint:  no passphrase provided (empty input)\n";
    for (case, input, before) in [
        ("no line", "", missing),
        ("an empty line", "\nval\n", missing),
        ("one character", "a\nval\n", ""),
        ("14 characters", "abcdefghijklmn\nval\n", ""),
    ] {
        let (code, stdout, stderr) = run_cli(dir.path(), &["secret", "set", "k"], input);
        assert_eq!((code, stdout.as_str()), (1, ""), "{case}: {stderr}");
        assert_eq!(stderr, format!("{before}{TOO_SHORT}\n"), "{case}");
    }
}

/// SECRET_STORE_SPEC §9.3 and §13 #36: at a terminal a passphrase that is too short
/// (`PassphraseRule::TooShort`) can be typed again like one that does not open the hull of the root
/// file; the 3 tries count for BOTH.
///
/// ⛔ Fixture: stdin decides whether it is a terminal, so `secret set` runs at one, and `init` and
/// `secret list` have a pipe.
#[test]
fn e2e_secret_set_short_passphrase_retries_at_tty() {
    let dir = crate::test_support::tempdir().unwrap();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    // Try 1 has 14 characters, try 2 is TEST_PASS, and then comes the value.
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty(
        dir.path(),
        &["secret", "set", "k"],
        &format!("abcdefghijklmn\n{pass}\nval-retry\n"),
    );
    assert_eq!(
        (code, stdout.as_str()),
        (0, "secret 'k' stored\n"),
        "TTY: after the passphrase that is too short a second try MUST run (§9.3 max 3); stderr: \
         {stderr}"
    );
    assert_eq!(
        stderr,
        format!("Passphrase: \n{TOO_SHORT}\nPassphrase: \nValue: \n"),
        "two tries, then the value; no input is in the output"
    );

    // The entry is in the store.
    let (code, listed, stderr) = run_cli(dir.path(), &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after the set with a retry: {stderr}");
    assert_eq!(
        listed.lines().collect::<Vec<_>>(),
        vec!["k"],
        "exactly the one entry from the retry"
    );
    assert_eq!(
        stored_secret(dir.path(), "k"),
        "val-retry",
        "the value is the line after the accepted passphrase"
    );
}

/// At a terminal the command gives up after three failed tries (`SECRET_STORE_SPEC` §9.3): exit 1
/// and EXACTLY three messages. The fourth line, which is long enough, must NOT be read any more.
#[test]
fn e2e_secret_set_three_short_attempts_exhaust_at_tty() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        dir.path(),
        &["secret", "set", "k"],
        "abcdefghijklmn\nabcdefghijklmn\nabcdefghijklmn\nabcdefghijklmno\n",
    );
    assert_eq!(
        code, 1,
        "three failed tries MUST be all there is: exit 0 would mean that the valid fourth line ran \
         as a fourth try; stderr: {stderr}"
    );
    assert_eq!(
        stderr,
        format!("Passphrase: \n{TOO_SHORT}\n").repeat(3),
        "EXACTLY three failed tries; no input is in the output"
    );
}

/// With a pipe there is EXACTLY ONE try (SECRET_STORE_SPEC §9.3). The number of messages matters
/// and not only the exit code, which is 1 after more tries too.
#[test]
fn e2e_secret_set_pipe_single_attempt_on_short_passphrase() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    // Line 2 is too short too ON PURPOSE: a second try would read it and print a second
    // message.
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "k"],
        "abcdefghijklmn\nabcdefghijklmn\nval\n",
    );
    assert_eq!(
        (code, stderr),
        (1, format!("{TOO_SHORT}\n")),
        "without a TTY it MUST end after the first failed try: more than one message means that \
         the loop of the retry ran in the pipe"
    );
}

/// The passphrase has opened the hull of the root file, so a failed decryption in the recovery is
/// NO typing error: somebody has changed the secret store. The command ends and does NOT ask again.
///
/// ⛔ Fixture: the secret store is the one of ANOTHER home with another passphrase, next to the
/// intact chain of this home. Both passphrases have at least 15 characters, or they would be
/// refused when they are read.
#[test]
fn e2e_secret_set_recovery_decrypt_fail_with_hmac_stays_fatal() {
    let dir_a = crate::test_support::tempdir().unwrap();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let (code, _, stderr) = run_cli(dir_a.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    // The other home, set up with ANOTHER passphrase, and one entry in its store.
    let dir_b = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(
        dir_b.path(),
        &["init"],
        &init_stdin_for("other-pass-B-16chr"),
    );
    assert_eq!(
        code, 0,
        "precondition: the foreign init must succeed: {stderr}"
    );
    let (code, _, stderr) = run_cli(
        dir_b.path(),
        &["secret", "set", "k1"],
        "other-pass-B-16chr\nv1\n",
    );
    assert_eq!(
        code, 0,
        "precondition: the foreign store must be created: {stderr}"
    );

    std::fs::copy(
        dir_b.path().join("secrets.gwss"),
        dir_a.path().join("secrets.gwss"),
    )
    .expect("tamper setup: put the foreign file in place");
    std::fs::write(
        dir_a.path().join("pending-secret-op.json"),
        r#"{"op":"set","name":"k1","expected_counter":1}"#,
    )
    .expect("write intent");
    let tampered_bytes =
        std::fs::read(dir_a.path().join("secrets.gwss")).expect("read tampered store");

    // The passphrase comes twice, and the second one must NOT be read.
    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        dir_a.path(),
        &["secret", "set", "k1"],
        &format!("{pass}\n{pass}\nv2\n"),
    );
    assert_eq!(
        (code, stderr),
        (
            1,
            format!("Passphrase: \nerror: {}\n", test_helpers::STORE_DAMAGED)
        ),
        "EXACTLY ONE prompt: a second one would mean that the tampering gets a retry like a typing \
         error; no input is in the output"
    );
    // NOTHING is written: the store keeps every byte, and the intent stays
    // (`SECRET_STORE_SPEC` §6.2 point 5).
    assert_eq!(
        std::fs::read(dir_a.path().join("secrets.gwss")).expect("re-read store"),
        tampered_bytes,
        "the fatal abort must not touch the store"
    );
    assert!(
        dir_a.path().join("pending-secret-op.json").exists(),
        "an error before the classified window ⟹ the intent stays"
    );
}

/// `cli_boot.rs::boot_i2_credentials` checks the passphrase when it is read, BEFORE a key is
/// derived or something is loaded, so stderr has only the refusal by the rule. The config is
/// invalid on purpose: a passphrase of 15 characters passes and fails only at the config (I3), so
/// it is the LENGTH that decides.
///
/// No run can go on for ever, since none gets past the config.
#[test]
fn e2e_start_rejects_short_passphrase_before_config_load() {
    let dir = private_tempdir();
    // Fixture trap: the home HAS to be set up (root file and `config.toml`), or `start` refuses
    // BEFORE it reads the passphrase (I1). The passphrase of 15 characters opens the root file, or
    // that run would end in I2; it is no plain sequence, which would be refused for a new root
    // file.
    std::fs::write(dir.path().join(CONFIG_FILE), b"not = [valid\n")
        .expect("fixture: invalid config.toml");
    let (root_file, _) = crate::key_root::RootFile::create(
        &crate::passphrase::approve(
            crate::secret_store::stabilize_passphrase(b"abcdefghijklmnz")
                .expect("fixture: 15 characters pass every rule"),
        )
        .expect("fixture: 15 characters out of order pass the check of a new passphrase"),
        &crate::key_root::RecoveryKey::parse(TEST_RECOVERY_KEY.as_bytes())
            .expect("fixture: the test recovery key passes its check"),
        crate::secret_store::RandomSource::os(),
    )
    .expect("fixture: a new key root");
    write_file_0600(&dir.path().join(KEY_ROOT_FILE), &root_file.to_bytes())
        .expect("fixture: key root file 0600");

    let too_short = "error: passphrase: passphrase too short (minimum 15 characters)\n";
    // 14 characters ('a' to 'n').
    let (code, _, stderr) = run_cli(dir.path(), &["start"], "abcdefghijklmn\n");
    assert_eq!((code, stderr.as_str()), (1, too_short), "14 characters");
    assert!(
        !dir.path().join(crate::cli_util::PID_FILE).exists(),
        "a rejected passphrase must leave no artifact of the daemon behind"
    );

    // An EMPTY input, as after Enter alone or with an empty pipe.
    let (code, _, stderr) = run_cli(dir.path(), &["start"], "\n");
    assert_eq!(
        (code, stderr),
        (
            1,
            format!("hint:  no passphrase provided (empty input)\n{too_short}")
        ),
        "empty is the special case of 0 characters and gets the same refusal as 14"
    );

    // 15 characters.
    let (code, _, stderr) = run_cli(dir.path(), &["start"], "abcdefghijklmnz\n");
    assert_eq!(
        (code, stderr),
        (1, unloadable_config("not = [valid\n")),
        "15 characters pass the boundary and fail only at the config"
    );
}

/// `secret set` stores the line as it was typed, without its end but with every character before
/// that, also white space at both ends, quotation marks and a backslash, up to the longest line of
/// 4096 bytes. `secret list` then prints only the name. The chain has a record for the write and
/// one for the read and no other: without a pending intent the recovery records nothing.
#[test]
fn e2e_secret_set_list_roundtrip() {
    const START: &str = " my \"secret\"\\value=";
    let value = format!("{START}{} ", "x".repeat(4095 - START.len()));
    assert_eq!(value.len(), 4096, "fixture: the longest line");
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let after_init = load_test_audit(dir.path()).len();

    // Pipe: line1=passphrase, line2=value
    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "mykey"],
        &format!("test-passphrase-ok\n{value}\n"),
    );
    assert_eq!(
        (code, stdout.as_str()),
        (0, "secret 'mykey' stored\n"),
        "set must succeed, stderr: {stderr}"
    );

    // List with same passphrase
    let (code, stdout, stderr) = run_cli(dir.path(), &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(
        (code, stdout.as_str()),
        (0, "mykey\n"),
        "list names the entry alone, stderr: {stderr}"
    );

    let stored = stored_secret(dir.path(), "mykey");
    assert!(
        stored == value,
        "the value on disk is the line as typed: {} bytes, {:?}…{:?}",
        stored.len(),
        stored.get(..START.len()),
        stored.chars().last()
    );

    assert_eq!(
        records_since(dir.path(), after_init),
        [
            ("SECRET_STORE_WRITE".to_string(), "mykey".to_string()),
            ("SECRET_STORE_READ".to_string(), String::new()),
        ]
    );
}

/// The kind and the secret of each record in the chain of `home`, without the first `from`.
fn records_since(home: &Path, from: usize) -> Vec<(String, String)> {
    load_test_audit(home)
        .records()
        .iter()
        .skip(from)
        .map(|r| (r.event_kind.clone(), r.resource_ref.clone()))
        .collect()
}

#[test]
fn e2e_secret_delete_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // Set key_a and key_b
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "key_a"],
        "test-passphrase-ok\nval_a\n",
    );
    assert_eq!(code, 0, "set key_a failed: {stderr}");

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "key_b"],
        "test-passphrase-ok\nval_b\n",
    );
    assert_eq!(code, 0, "set key_b failed: {stderr}");

    // Delete key_a
    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["secret", "delete", "key_a"],
        "test-passphrase-ok\n",
    );
    assert_eq!(
        (code, stdout.as_str()),
        (0, "secret 'key_a' deleted\n"),
        "delete failed: {stderr}"
    );

    // List → only key_b
    let (code, stdout, stderr) = run_cli(dir.path(), &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!((code, stdout.as_str()), (0, "key_b\n"), "{stderr}");
}

/// Someone types the API key where the name belongs. `secret set` and `secret delete` refuse it as a
/// name; each refusal is recorded with its reason, and the key is in no file of the home and in no
/// output. The key has more than 72 characters, like one of Anthropic, or is short and has a
/// character that no name can have.
/// Fixture traps: the search must find what is there, so a name that is stored is its control. The
/// detail of a command names its program first and has the reason behind the last `;`.
#[test]
fn e2e_an_api_key_typed_as_the_name_gets_into_no_file() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let pass = "test-passphrase-ok\n";
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["secret", "set", "mykey"], &format!("{pass}val\n"));
    assert_eq!(code, 0, "fixture: set: {stderr}");
    let before = load_test_audit(home).len();

    let long = format!("sk-ant-api03-{}", "aB3_".repeat(24));
    let short = "sk-aB3/xY9+zQ7=";
    let too_long = "invalid secret name: too long: 109 > 72";
    let slash = "invalid secret name: contains invalid character: 0x2f";
    for (form, key, reason) in [
        ("set", long.as_str(), too_long),
        ("set", short, slash),
        ("delete", long.as_str(), too_long),
        ("delete", short, slash),
    ] {
        let input = format!("{pass}val\n");
        let (code, stdout, stderr) = run_cli(home, &["secret", form, key], &input);
        assert_eq!(
            (code, stdout.as_str(), stderr),
            (1, "", format!("error: {reason}\n")),
            "{form}"
        );
    }

    let chain = load_test_audit(home);
    let refused: Vec<(&str, &str, &str)> = chain.records()[before..]
        .iter()
        .map(|r| {
            let reason = r.detail.rsplit(';').next().unwrap_or_default();
            (r.event_kind.as_str(), reason, r.resource_ref.as_str())
        })
        .collect();
    let kind = "SECRET_STORE_REJECTED";
    assert_eq!(
        refused,
        [
            (kind, too_long, ""),
            (kind, slash, ""),
            (kind, too_long, ""),
            (kind, slash, ""),
        ]
    );
    let files_with = |text: &str| files_below_with(home, text);
    assert_eq!(files_with("mykey"), [home.join(AUDIT_FILE)], "the control");
    for key in [long.as_str(), short] {
        assert_eq!(files_with(key), Vec::<std::path::PathBuf>::new());
    }
}

/// The files below `dir` whose content has `text`.
fn files_below_with(dir: &Path, text: &str) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(at) = open.pop() {
        for entry in std::fs::read_dir(&at).expect("the home lists") {
            let path = entry.expect("an entry of the home").path();
            if path.is_dir() {
                open.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("a file of the home reads");
                if bytes
                    .windows(text.len())
                    .any(|part| part == text.as_bytes())
                {
                    found.push(path);
                }
            }
        }
    }
    found
}

/// With a pipe a passphrase that does not open the hull of the root file ends the command after one
/// try, and there is NO record (`SECRET_STORE_SPEC` §9.3), since chain and store are not loaded
/// yet. For what a failed decryption of the store records see
/// [`e2e_secret_decryption_failure_is_not_retried_at_the_terminal`].
#[test]
fn e2e_secret_wrong_passphrase() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // Set with correct passphrase
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "mykey"],
        "test-passphrase-ok\nval\n",
    );
    assert_eq!(code, 0, "set failed: {stderr}");
    let chain_before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();

    // List with wrong passphrase (pipe = 1 attempt, no retry): the key root
    // refuses it, the store is never read, nothing is written
    let (code, _stdout, stderr) = run_cli(dir.path(), &["secret", "list"], "wrong-passphrase-x\n");
    assert_eq!(
        (code, stderr),
        (1, format!("{DOES_NOT_OPEN}\n")),
        "the key root refuses, the store is not reached"
    );
    assert_eq!(
        std::fs::read(dir.path().join(AUDIT_FILE)).unwrap(),
        chain_before,
        "a failed attempt at the chain writes no event"
    );
}

/// If the passphrase has opened the hull of the root file, a failed decryption of the secret store
/// means that the file is altered or damaged and not that somebody mistyped. `secret set`, `delete`
/// and `list` do not ask again then, also not at a terminal: EXACTLY ONE prompt for the passphrase,
/// "decryption failed" with the way out, and exit 1. Each of the three records it as
/// `SECRET_STORE_DECRYPT_FAIL`.
///
/// Fixture traps: the file of the store comes from a second home with another passphrase. This home
/// writes an entry before, so its chain has an anchor of the store; without one a store that is
/// there counts as a rollback (`SECRET_STORE_SPEC` §5.6). Each command gets the passphrase three
/// times, so another try would show as another prompt.
#[test]
fn e2e_secret_decryption_failure_is_not_retried_at_the_terminal() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init failed: {stderr}");
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["secret", "set", "mykey"],
        "test-passphrase-ok\nval\n",
    );
    assert_eq!(code, 0, "fixture: set failed: {stderr}");
    let foreign = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(
        foreign.path(),
        &["init"],
        &init_stdin_for("other-pass-B-16chr"),
    );
    assert_eq!(code, 0, "fixture: foreign init failed: {stderr}");
    let (code, _, stderr) = run_cli(
        foreign.path(),
        &["secret", "set", "mykey"],
        "other-pass-B-16chr\nval\n",
    );
    assert_eq!(code, 0, "fixture: foreign set failed: {stderr}");
    std::fs::copy(
        foreign.path().join("secrets.gwss"),
        dir.path().join("secrets.gwss"),
    )
    .expect("fixture: install the foreign store file");

    let before = load_test_audit(dir.path()).len();

    let pass = "test-passphrase-ok";
    let forms: [(&[&str], String, &str); 3] = [
        (
            &["secret", "set", "mykey"],
            format!("{pass}\nv\n{pass}\nv\n{pass}\nv\n"),
            "Passphrase: \nValue: \n",
        ),
        (
            &["secret", "delete", "mykey"],
            format!("{pass}\n{pass}\n{pass}\n"),
            "Passphrase: \n",
        ),
        (
            &["secret", "list"],
            format!("{pass}\n{pass}\n{pass}\n"),
            "Passphrase: \n",
        ),
    ];
    for (form, input, prompts) in &forms {
        let (code, stdout, stderr) = run_cli_pty(dir.path(), form, input);
        assert_eq!((code, stdout.as_str()), (1, ""), "{form:?}: {stderr}");
        assert_eq!(
            stderr,
            format!("{prompts}error: {}\n", test_helpers::STORE_DAMAGED),
            "{form:?}"
        );
    }
    let failed = |name: &str| ("SECRET_STORE_DECRYPT_FAIL".to_string(), name.to_string());
    assert_eq!(
        records_since(dir.path(), before),
        [failed("mykey"), failed("mykey"), failed("")],
        "set, delete, list: one record each"
    );
}

/// If the recovery of a pending intent of the secret store fails, each of the three commands ends
/// with the cause while it loads: exit 1, EXACTLY ONE prompt for the passphrase also at a terminal,
/// and the intent stays.
/// Fixture trap: only `secret list` shows that it happens while loading, since `set` and `delete`
/// run the recovery again when they write and would fail there for the same reason.
#[test]
fn e2e_secret_commands_end_at_a_recovery_that_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let pass = "test-passphrase-ok";
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init failed: {stderr}");
    let set = ["secret", "set", "mykey"];
    let (code, _, stderr) = run_cli(dir.path(), &set, &format!("{pass}\nval\n"));
    assert_eq!(code, 0, "fixture: set failed: {stderr}");
    let intent = dir.path().join("pending-secret-op.json");
    std::fs::write(&intent, r#"{"name":"mykey"}"#).expect("fixture: an intent without its op");

    let forms: [&[&str]; 3] = [&["secret", "list"], &set, &["secret", "delete", "mykey"]];
    for form in forms {
        let input = format!("{pass}\n{pass}\n{pass}\n");
        let (code, stdout, stderr) = run_cli_pty(dir.path(), form, &input);
        assert_eq!((code, stdout.as_str()), (1, ""), "{form:?}: {stderr}");
        assert_eq!(
            stderr,
            format!(
                "Passphrase: \nerror: recovery: intent missing 'op' - delete the file, then run \
                 the command again: {}\n",
                intent.display()
            ),
            "{form:?}"
        );
        assert!(intent.exists(), "{form:?}: the intent stays");
    }
}

/// If somebody else holds the lock of the secret store, every command that takes it ends without
/// waiting and names what helps, and so does the start at a pending intent; the record of the start
/// has only the reason. If the lock cannot be opened, nobody holds it, and there is no such advice.
/// Fixture traps: `delete` takes the lock only with an entry in the store, and the start only with
/// a pending intent.
#[test]
fn e2e_a_held_lock_of_the_secret_store_names_the_way_out() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let input = "test-passphrase-ok\nval\n";
    let (code, _, stderr) = run_cli(home, &["secret", "set", "first"], input);
    assert_eq!(code, 0, "fixture: set: {stderr}");
    let refused_with = |form: &[&str], line: &str| {
        let (code, _, stderr) = run_cli(home, form, input);
        assert_eq!(code, 1, "{form:?}: {stderr}");
        assert_line(&stderr, line);
    };
    let forms: [(&[&str], &str); 3] = [
        (&["secret", "set", "second"], "error: "),
        (&["secret", "delete", "first"], "error: "),
        (&["add", "anthropic", "--confirm"], "error: store API key: "),
    ];

    let path = home.join("secrets.gwss.lock");
    let held = std::fs::File::open(&path).expect("fixture: the lock file is there");
    held.try_lock().expect("fixture: the cell takes the lock");
    let reason = "lock: secret store lock held by another process";
    let told = format!("{reason} - run the command again when the other process has finished");
    for (form, begin) in forms {
        refused_with(form, &format!("{begin}{told}"));
    }
    let intent = home.join("pending-secret-op.json");
    let pending = r#"{"op":"set","name":"second","expected_counter":2}"#;
    std::fs::write(&intent, pending).expect("fixture: a pending intent");
    let line = format!("error: secret-store recovery at boot: {told}");
    refused_with(&["start"], &line);
    drop(held);
    std::fs::remove_file(&intent).expect("fixture: the intent goes");
    let chain = load_test_audit(home);
    let details: Vec<&str> = chain
        .records()
        .iter()
        .filter(|record| record.event_kind == "SECRET_STORE_FAILED")
        .map(|record| record.detail.as_str())
        .collect();
    assert_eq!(
        details,
        [reason],
        "the record of the start, only the reason"
    );
    let on_disk = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the chain is readable");
    assert!(
        !on_disk.contains("run the command again"),
        "no record has the advice"
    );

    std::fs::remove_file(&path).expect("fixture: the lock file goes");
    std::fs::create_dir(&path).expect("fixture: a directory in its place");
    let refused = std::io::Error::from_raw_os_error(libc::EISDIR);
    for (form, begin) in forms {
        let line = format!("{begin}lock: cannot open secrets.gwss.lock: {refused}");
        refused_with(form, &line);
    }
}

/// If the store file is lost or damaged, or an older one is in its place, every command that needs
/// the store ends with the same line, which names the way out, and nothing gives way; `audit reanchor` has
/// nothing to do. The way out holds: with the current file back everything works again.
/// Fixture trap: with a pending intent the recovery meets the state first, also in the start.
#[test]
fn e2e_a_lost_or_older_secret_store_names_the_way_out() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    let pass = "test-passphrase-ok\n";
    let run = |form: &[&str], input: &str| {
        let (code, stdout, stderr) = run_cli(home, form, &format!("{pass}{input}"));
        assert_eq!(code, 0, "{form:?}: {stderr}");
        stdout
    };
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let store = home.join(crate::secret_store::SECRET_STORE_FILE);
    let intent = home.join("pending-secret-op.json");
    run(&["secret", "set", "first"], "val\n");
    let older = std::fs::read(&store).expect("fixture: the store after one write");
    run(&["secret", "set", "second"], "val\n");
    let current = std::fs::read(&store).expect("fixture: the store after two writes");

    let mut damaged = current.clone();
    *damaged.last_mut().expect("fixture: the store has bytes") ^= 1;

    let (lost, broken) = (test_helpers::ROLLBACK_DETECTED, test_helpers::STORE_DAMAGED);
    let pending = r#"{"op":"set","name":"third","expected_counter":3}"#;
    for (what, left, waits, told) in [
        ("an older file", Some(&older), false, lost),
        ("no file", None, false, lost),
        ("no file and a pending intent", None, true, lost),
        ("a damaged file", Some(&damaged), false, broken),
        (
            "a damaged file and a pending intent",
            Some(&damaged),
            true,
            broken,
        ),
    ] {
        match left {
            Some(bytes) => std::fs::write(&store, bytes).expect("fixture: the older file"),
            None => std::fs::remove_file(&store).expect("fixture: the file goes"),
        }
        if waits {
            std::fs::write(&intent, pending).expect("fixture: a pending intent");
        }
        let forms: [(&[&str], &str); 4] = [
            (&["secret", "list"], "error: "),
            (&["secret", "set", "third"], "error: "),
            (&["secret", "delete", "first"], "error: "),
            (&["add", "anthropic", "--confirm"], "error: store API key: "),
        ];
        for (form, begin) in forms {
            let (code, _, stderr) = run_cli(home, form, &format!("{pass}val\n"));
            assert_eq!(code, 1, "{what}: {form:?}: {stderr}");
            assert_line(&stderr, &format!("{begin}{told}"));
        }
        if waits {
            let (code, _, stderr) = run_cli(home, &["start"], pass);
            assert_eq!(code, 1, "{what}: {stderr}");
            assert_line(
                &stderr,
                &format!("error: secret-store recovery at boot: {told}"),
            );
        }
        let nothing = run(&["audit", "reanchor", "--confirm"], "");
        assert!(nothing.contains("nothing to do"), "{what}: {nothing}");
        std::fs::write(&store, &current).expect("fixture: the current file is back");
    }
    assert_eq!(run(&["secret", "list"], ""), "first\nsecond\n");
    let chain = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the chain is readable");
    for kind in [
        "SECRET_STORE_ROLLBACK_DETECTED",
        "SECRET_STORE_DECRYPT_FAIL",
    ] {
        assert!(chain.contains(kind), "control: {kind} is recorded");
    }
    assert!(
        !chain.contains("your backup"),
        "a record has only the reason"
    );
}
