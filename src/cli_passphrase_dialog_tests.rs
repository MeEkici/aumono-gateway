//! Module tests of the passphrase and the input at a terminal with the built program: the check of
//! a new passphrase in `init`, `passphrase change` and `passphrase recover`, the dialog of `init`,
//! the limit of a line at the terminal and its echo, and replacing and checking the recovery key.
//! Included via `#[path]` in `cli_tests.rs` (`mod passphrase_dialog`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The check of a new passphrase, and the dialog of `init` --

/// With a new passphrase that is in the list, also with different upper and lower case, that only
/// repeats itself or that is a sequence, `init` sets up nothing: exit 1, only the refusal on
/// stderr, and no home.
/// Fixture trap: `manchesterunited` is in the list and is no pattern; the three patterns are not in
/// the list.
#[test]
fn e2e_init_refuses_a_weak_passphrase_and_writes_nothing() {
    const CASES: [(&str, &str); 5] = [
        (
            "manchesterunited",
            "error: weak passphrase - commonly used\n",
        ),
        (
            "ManchesterUnited",
            "error: weak passphrase - commonly used\n",
        ),
        ("abcabcabcabcabc", "error: weak passphrase\n"),
        ("abcdefghijklmno", "error: weak passphrase\n"),
        ("234567890123456", "error: weak passphrase\n"),
    ];
    let dir = private_tempdir();
    for (index, (passphrase, refusal)) in CASES.into_iter().enumerate() {
        let home = dir.path().join(format!("home-{index}"));
        assert_eq!(
            run_cli(&home, &["init"], &init_stdin_for(passphrase)),
            (1, String::new(), refusal.to_string()),
            "{passphrase}"
        );
        assert!(
            !home.exists(),
            "{passphrase}: a weak passphrase creates no home"
        );
    }
}

/// With a new passphrase that is in the list, `passphrase change` and `passphrase recover` replace
/// nothing: exit 1, only the refusal on stderr, and the root file keeps every byte.
/// Fixture trap: `init` sets up the home with `TEST_PASS` and `TEST_RECOVERY_KEY`; the pipe has
/// first the current passphrase or the key and then the new passphrase twice.
#[test]
fn e2e_a_listed_new_passphrase_is_neither_changed_to_nor_recovered_to() {
    let dir = private_tempdir();
    let home = dir.path().join("home");
    let (code, _stdout, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let root_path = home.join(crate::cli_util::KEY_ROOT_FILE);
    let root = std::fs::read(&root_path).expect("fixture: the key root file after init");
    let current =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    for (args, first) in [
        (&["passphrase", "change", "--confirm"][..], current),
        (
            &["passphrase", "recover", "--confirm"][..],
            crate::cli::test_helpers::TEST_RECOVERY_KEY,
        ),
    ] {
        let stdin = format!("{first}\nmanchesterunited\nmanchesterunited\n");
        assert_eq!(
            run_cli(&home, args, &stdin),
            (
                1,
                String::new(),
                "error: weak passphrase - commonly used\n".to_string()
            ),
            "{args:?}"
        );
        assert_eq!(
            std::fs::read(&root_path).expect("the key root file"),
            root,
            "{args:?}: the key root file stays"
        );
    }
}

/// `passphrase propose` and the flag `--own-passphrase` with `init`, `passphrase change` and
/// `passphrase recover` are no forms: they only show the usage, end with exit 1 and create no home.
#[test]
fn e2e_the_proposal_and_its_switch_show_the_usage() {
    const PASSPHRASE_USAGE: &str =
        "usage: gateway passphrase change [--confirm]|recover [--confirm]\n";
    let dir = private_tempdir();
    let home = dir.path().join("home");
    for (args, usage) in [
        (&["passphrase", "propose"][..], PASSPHRASE_USAGE),
        (&["init", "--own-passphrase"][..], "usage: gateway init\n"),
        (
            &["passphrase", "change", "--own-passphrase", "--confirm"][..],
            PASSPHRASE_USAGE,
        ),
        (
            &["passphrase", "recover", "--own-passphrase", "--confirm"][..],
            PASSPHRASE_USAGE,
        ),
    ] {
        assert_eq!(
            run_cli(&home, args, &init_stdin()),
            (1, String::new(), usage.to_string()),
            "{args:?}"
        );
        assert!(!home.exists(), "{args:?}: no home");
    }
}

/// With a new passphrase that has characters outside ASCII, `init` sets up the home and then notes
/// that another way of typing may produce the same characters differently. ASCII goes up to U+007F;
/// a passphrase with only such characters gets no note.
#[test]
fn e2e_init_with_an_own_passphrase_outside_ascii_notes_the_input_way() {
    const NOTE: &str = "note: the passphrase contains characters outside ASCII - another \
                        keyboard or input method may produce them differently";
    const CASES: [(&[&str], &str, bool); 3] = [
        (
            &["init"],
            "a-z\u{00FC}rich-caf\u{00E9}-by-the-\u{00E5}ngstr\u{00F6}m",
            true,
        ),
        (&["init"], "fifteen-ascii-ok\u{0080}", true),
        (&["init"], "fifteen-ascii-ok\u{007F}", false),
    ];
    let dir = private_tempdir();
    for (index, (args, passphrase, noted)) in CASES.into_iter().enumerate() {
        let home = dir.path().join(format!("home-{index}"));
        let (code, _stdout, stderr) = run_cli(&home, args, &init_stdin_for(passphrase));
        assert_eq!(code, 0, "{args:?}: {stderr}");
        assert_eq!(
            stderr.lines().any(|line| line == NOTE),
            noted,
            "{args:?} {passphrase:?}: the note as a line of its own: {stderr}"
        );
    }
}

/// Every character of a passphrase counts, up to the longest line of 4096 bytes: `init` sets up the
/// home with it, and `audit verify` opens the root file with it and not with one that differs only
/// in its last character.
/// Fixture trap: cutting the passphrase when it is read or before the derivation would hit both
/// inputs in the same way; only the different one makes that visible. The beginning is no
/// repetition, so `init` would not refuse the passphrase as weak even if it were cut.
#[test]
fn e2e_every_character_of_the_longest_passphrase_counts() {
    const START: &str = "My old cat likes to eat blue tomatoes ";
    let stem = format!("{START}{}", "x".repeat(4095 - START.len()));
    let (own, other) = (format!("{stem}a"), format!("{stem}b"));
    assert_eq!(own.len(), 4096, "fixture: the longest line");
    let dir = private_tempdir();
    let home = dir.path().join("home");
    let (code, _stdout, stderr) = run_cli(&home, &["init"], &init_stdin_for(&own));
    assert_eq!(code, 0, "init: {stderr}");

    let (code, _stdout, stderr) = run_cli(&home, &["audit", "verify"], &format!("{other}\n"));
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "the last character differs"
    );
    let (code, _stdout, stderr) = run_cli(&home, &["audit", "verify"], &format!("{own}\n"));
    assert_eq!(code, 0, "the passphrase of the home opens it: {stderr}");
}

/// `init` with an unknown argument only shows the usage and creates no home, so a typo in a flag
/// does not silently run as `init`.
#[test]
fn e2e_init_with_an_unknown_argument_shows_the_usage_and_writes_nothing() {
    let dir = private_tempdir();
    let home = dir.path().join("home");
    assert_eq!(
        run_cli(&home, &["init", "--bogus"], &init_stdin()),
        (1, String::new(), "usage: gateway init\n".to_string())
    );
    assert!(!home.exists(), "a wrong argument creates no home");
}

/// At a terminal, `init` proposes no passphrase: stderr has only the two prompts and, for a
/// passphrase from the list, the refusal; exit 1, and no home.
/// Fixture trap: the input is in the terminal before the start.
#[test]
fn e2e_init_at_a_terminal_shows_no_proposal_and_refuses_a_listed_passphrase() {
    const LISTED: &str = "manchesterunited";
    let dir = private_tempdir();
    let home = dir.path().join("home");
    let (code, stdout, stderr) = run_cli_pty(&home, &["init"], &format!("{LISTED}\n{LISTED}\n"));
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "Passphrase: ",
            "Repeat passphrase: ",
            "error: weak passphrase - commonly used",
        ]
    );
    assert!(!home.exists(), "nothing written");
}

/// The line after `lead` in `stderr`.
fn line_after(stderr: &str, lead: &str) -> String {
    stderr
        .lines()
        .skip_while(|line| *line != lead)
        .nth(1)
        .unwrap_or_else(|| panic!("fixture: a line follows {lead:?}: {stderr}"))
        .to_string()
}

/// At a terminal, `init` sets up the home with a passphrase of one's own and the copy of the shown
/// recovery key: exit 0 and the report on stdout. stderr has the key exactly once and never the
/// passphrase. The root file opens with the shown key and not with another one, and the chain of
/// the new home passes `audit verify` with this passphrase and not with another one.
/// Fixture trap: the copy is made from stderr, since the key is random and not known before the
/// start.
#[test]
fn e2e_init_at_a_terminal_takes_its_passphrase_and_the_shown_key() {
    const OWN: &str = "My old cat likes to eat blue tomatoes";
    const KEY_LEAD: &str =
        "recovery key - write it down on paper, keep it safe and apart from the passphrase:";
    let dir = private_tempdir();
    let home = dir.path().join("home");
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        &home,
        &["init"],
        "",
        vec![
            crate::cli::test_helpers::PtyStep {
                marker: "Passphrase: ",
                answer: Box::new(|_| format!("{OWN}\n{OWN}\n")),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "Recovery key: ",
                answer: Box::new(|shown| format!("{}\n", line_after(shown, KEY_LEAD))),
            },
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_line(&stdout, &format!("initialized: {}", home.display()));
    let key = line_after(&stderr, KEY_LEAD);
    assert!(
        !stderr.contains(OWN),
        "the passphrase never shows: {stderr}"
    );
    assert_eq!(stderr.matches(key.as_str()).count(), 1, "{stderr}");
    let root_file = crate::key_root::RootFile::parse(
        &std::fs::read(home.join(crate::cli_util::KEY_ROOT_FILE)).expect("the key root file"),
    )
    .expect("the key root file parses");
    let parse_key =
        |text: &str| crate::key_root::RecoveryKey::parse(text.as_bytes()).expect("the key parses");
    assert!(
        root_file.open_to_recover(&parse_key(&key)).is_ok(),
        "the shown key opens the key root file"
    );
    assert!(
        matches!(
            root_file.open_to_recover(&parse_key(crate::cli::test_helpers::TEST_RECOVERY_KEY)),
            Err(crate::key_root::OpenError::DoesNotOpen)
        ),
        "another key does not open it"
    );

    let (code, _, stderr) = run_cli(&home, &["audit", "verify"], "another-passphrase-of-mine\n");
    assert_eq!(code, 1, "audit verify with another passphrase: {stderr}");
    let (code, _, stderr) = run_cli(&home, &["audit", "verify"], &format!("{OWN}\n"));
    assert_eq!(code, 0, "audit verify with its passphrase: {stderr}");
}

/// At a terminal, `init` sets up no passphrase that was cut: of a line over its buffer the kernel
/// delivers only 4095 bytes, and `init` refuses a line at this limit with exit 1 and names the
/// limit; there is no root file.
/// Fixture trap: the dialog has only the step at the first prompt; if `init` accepted the line, it
/// would wait at the prompt for the repetition until the time limit of the dialog.
#[test]
fn e2e_init_at_a_terminal_refuses_a_passphrase_line_at_the_kernel_limit() {
    let dir = private_tempdir();
    let home = dir.path().join("home");
    let (code, _stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        &home,
        &["init"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "Passphrase: ",
            answer: Box::new(|_| format!("{}\n", "x".repeat(5000))),
        }],
    );
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(
        stderr,
        "Passphrase: \nerror: passphrase: io: read stdin: line reaches the terminal limit of \
         4095 bytes and may be cut\n"
    );
    assert!(
        !home.join(crate::cli_util::KEY_ROOT_FILE).exists(),
        "no key root file"
    );
}

/// [`home_snapshot`] without the lock files (`*.lock`), which a command creates empty when it first
/// needs them and which hold no state.
fn state_snapshot(home: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut snapshot = home_snapshot(home);
    snapshot.retain(|name, _| !name.ends_with(".lock"));
    snapshot
}

/// At a terminal, `secret set` stores no value that was cut: of a line over its buffer the kernel
/// delivers only 4095 bytes, and the reader refuses a line at this limit with exit 1 and names the
/// limit; the home stays as it was.
/// Fixture trap: only the passphrase is in the terminal before the start; the value follows its
/// prompt, since the terminal could not take a line over the buffer before the start.
#[test]
fn e2e_secret_set_at_a_terminal_refuses_a_value_line_at_the_kernel_limit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let before = state_snapshot(home);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        home,
        &["secret", "set", "k"],
        &format!("{}\n", test_pass_text()),
        vec![crate::cli::test_helpers::PtyStep {
            marker: "Value: ",
            answer: Box::new(|_| format!("{}\n", "x".repeat(5000))),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "Passphrase: \nValue: \nerror: io: read stdin: line reaches the terminal limit of \
             4095 bytes and may be cut\n"
        )
    );
    assert_eq!(state_snapshot(home), before, "nothing written");
}

/// At a terminal, `add` takes no API key that was cut: the reader refuses a line at the limit of
/// the kernel with exit 1 and names the limit, before the stop of a daemon and before any file.
/// Fixture trap: the answers and the passphrase are in the terminal before the start; the key
/// follows its prompt.
#[test]
fn e2e_add_at_a_terminal_refuses_an_api_key_line_at_the_kernel_limit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let before = state_snapshot(home);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        home,
        &["add", "anthropic"],
        &format!("y\ny\n{}\n", test_pass_text()),
        vec![crate::cli::test_helpers::PtyStep {
            marker: "API key for anthropic: ",
            answer: Box::new(|_| format!("{}\n", "x".repeat(5000))),
        }],
    );

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr.ends_with(
            "API key for anthropic: \nerror: read API key: line reaches the terminal limit of \
             4095 bytes and may be cut\n"
        ),
        "{stderr}"
    );
    assert_eq!(state_snapshot(home), before, "nothing written");
}

/// The new passphrase of the cells that change it with the built program.
const CHANGED_PASSPHRASE: &str = "a fresh passphrase for the binary";

/// The kinds of the records in the chain of the home, verified with the key that `passphrase` opens
/// in the root file.
fn chain_kinds(home: &Path, passphrase: &str) -> Vec<String> {
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads with its key")
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

/// A running daemon ends before `passphrase change` records the change and replaces the root file.
/// After that the old passphrase starts no daemon, and the new one verifies the chain with the same
/// key. The message names how to start again.
/// Fixture trap: the daemon starts with `TEST_PASS`; the reaper shows that it ended, and the chain
/// has `GATEWAY_STOPPED` before the change. The exit code is checked before the reaper, and the
/// cell waits for the reaper with a time limit: if the command ended before the stop, the daemon
/// would go on, and a wait without a limit would hang until the limit of the test run.
#[test]
fn e2e_passphrase_change_stops_a_running_daemon_and_the_old_passphrase_starts_none() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);

    let (code, stdout, stderr) = run_cli(
        home,
        &["passphrase", "change", "--confirm"],
        &format!(
            "{}\n{CHANGED_PASSPHRASE}\n{CHANGED_PASSPHRASE}\n",
            test_pass_text()
        ),
    );

    assert_eq!(code, 0, "{stderr}");
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the stopped daemon",
        )
        .expect("daemon wait");
    assert!(status.success(), "the daemon ends in order: {status:?}");
    assert!(stderr.lines().any(|l| l == "daemon stopped."), "{stderr}");
    assert_eq!(
        stdout,
        "passphrase changed - the recovery key stays valid\n\
         next: gateway start   (with the new passphrase)\n"
    );
    let kinds = chain_kinds(home, CHANGED_PASSPHRASE);
    assert_eq!(
        kinds[kinds.len().saturating_sub(2)..],
        ["GATEWAY_STOPPED", "PASSPHRASE_CHANGED"],
        "{kinds:?}"
    );

    let (code, stderr) = spawn_start_until_exit(home, test_pass_text());
    assert_eq!(code, Some(1), "{stderr}");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    let (code, _, stderr) = run_cli(
        home,
        &["audit", "verify"],
        &format!("{CHANGED_PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "audit verify with the new passphrase: {stderr}");
}

/// A home with `TEST_PASS` below the directory `dir`, set up by `init` through a pipe.
fn home_for_a_terminal(dir: &Path) -> std::path::PathBuf {
    let home = dir.join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    home
}

/// The new passphrase in the dialogs at the terminal.
const NEW_AT_A_TERMINAL: &str = "a new passphrase typed at the terminal";

/// The question before the passphrase is changed: it names what the old one still opens.
const CHANGE_QUESTION: &str = "Change the passphrase? The old one then opens only earlier copies \
     of key_root.bin. A running daemon is stopped first. [y/N] ";

/// The dialog of `passphrase change` at a terminal: the current passphrase, [`NEW_AT_A_TERMINAL`]
/// twice, then `answer` at the question.
fn change_dialog_at_a_terminal(home: &Path, answer: &'static str) -> (i32, String, String) {
    crate::cli::test_helpers::run_cli_pty_dialog(
        home,
        &["passphrase", "change"],
        "",
        vec![
            crate::cli::test_helpers::PtyStep {
                marker: "Passphrase: ",
                answer: Box::new(|_| format!("{}\n", test_pass_text())),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "New passphrase: ",
                answer: Box::new(|_| format!("{NEW_AT_A_TERMINAL}\n{NEW_AT_A_TERMINAL}\n")),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "[y/N] ",
                answer: Box::new(move |_| format!("{answer}\n")),
            },
        ],
    )
}

/// At a terminal, `passphrase change` asks for the current passphrase, takes the new one twice
/// without proposing any, and replaces the passphrase after `y`: then the new one verifies the
/// chain, and the old one no longer does.
#[test]
fn e2e_passphrase_change_at_a_terminal_takes_the_new_passphrase_after_yes() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stdout, stderr) = change_dialog_at_a_terminal(&home, "y");

    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains(CHANGE_QUESTION), "{stderr}");
    assert_eq!(
        stdout,
        "passphrase changed - the recovery key stays valid\n"
    );
    let (code, _, stderr) = run_cli(
        &home,
        &["audit", "verify"],
        &format!("{NEW_AT_A_TERMINAL}\n"),
    );
    assert_eq!(code, 0, "audit verify with the new passphrase: {stderr}");
    let (code, _, stderr) = run_cli(
        &home,
        &["audit", "verify"],
        &format!("{}\n", test_pass_text()),
    );
    assert_eq!(code, 1, "audit verify with the old passphrase: {stderr}");
}

/// If the operator says no at the terminal, everything stays: exit 1 with the message about it, and
/// the root file and the chain keep every byte.
/// Fixture trap: stderr is a pipe and the echo of the answer goes to the terminal, so the message
/// follows the prompt on the same line.
#[test]
fn e2e_passphrase_change_at_a_terminal_changes_nothing_on_no() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());
    let files = || {
        (
            std::fs::read(home.join(crate::cli_util::KEY_ROOT_FILE)).expect("the key root file"),
            std::fs::read(home.join(AUDIT_FILE)).expect("the chain"),
        )
    };
    let before = files();

    let (code, stdout, stderr) = change_dialog_at_a_terminal(&home, "n");

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "{CHANGE_QUESTION}aborted - passphrase unchanged\n"
        )),
        "{stderr}"
    );
    assert_eq!(files(), before);
}

/// A running daemon ends before `passphrase recover` records the recovery and replaces the root
/// file. After that the forgotten passphrase starts no daemon, and the new one verifies the chain
/// with the same key. The message names how to start again.
/// Fixture trap: the daemon starts with `TEST_PASS`; the reaper shows that it ended, and the chain
/// has `GATEWAY_STOPPED` before the recovery; the cell waits for the reaper with a time limit.
#[test]
fn e2e_passphrase_recover_stops_a_running_daemon_and_the_forgotten_passphrase_starts_none() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);

    let (code, stdout, stderr) = run_cli(
        home,
        &["passphrase", "recover", "--confirm"],
        &format!("{TEST_RECOVERY_KEY}\n{CHANGED_PASSPHRASE}\n{CHANGED_PASSPHRASE}\n"),
    );

    assert_eq!(code, 0, "{stderr}");
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the stopped daemon",
        )
        .expect("daemon wait");
    assert!(status.success(), "the daemon ends in order: {status:?}");
    assert!(stderr.lines().any(|l| l == "daemon stopped."), "{stderr}");
    assert_eq!(
        stdout,
        "passphrase set with the recovery key - the recovery key stays valid\n\
         next: gateway start   (with the new passphrase)\n"
    );
    let kinds = chain_kinds(home, CHANGED_PASSPHRASE);
    assert_eq!(
        kinds[kinds.len().saturating_sub(2)..],
        ["GATEWAY_STOPPED", "PASSPHRASE_RECOVERED"],
        "{kinds:?}"
    );

    let (code, stderr) = spawn_start_until_exit(home, test_pass_text());
    assert_eq!(code, Some(1), "{stderr}");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    let (code, _, stderr) = run_cli(
        home,
        &["audit", "verify"],
        &format!("{CHANGED_PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "audit verify with the new passphrase: {stderr}");
}

/// `recovery-key check`: the key of the home opens the root file (exit 0, stdout), another one does
/// not (exit 1, stderr); the home stays as it was.
#[test]
fn e2e_recovery_key_check_judges_the_key_and_writes_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let before = state_snapshot(home);

    let (code, stdout, stderr) = run_cli(
        home,
        &["recovery-key", "check"],
        &format!("{TEST_RECOVERY_KEY}\n"),
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "the recovery key opens key_root.bin\n", "")
    );
    let (code, stdout, stderr) = run_cli(
        home,
        &["recovery-key", "check"],
        "000000-000000-000000-000000-000000-000000-000000-000000\n",
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: key_root.bin does not open with this recovery key\n"
        )
    );
    assert_eq!(state_snapshot(home), before, "nothing written");
}

/// The dialog of `passphrase recover` at a terminal: the recovery key, [`NEW_AT_A_TERMINAL`] twice,
/// then `answer` at the question.
fn recover_dialog_at_a_terminal(home: &Path, answer: &'static str) -> (i32, String, String) {
    crate::cli::test_helpers::run_cli_pty_dialog(
        home,
        &["passphrase", "recover"],
        "",
        vec![
            crate::cli::test_helpers::PtyStep {
                marker: "Recovery key: ",
                answer: Box::new(|_| format!("{TEST_RECOVERY_KEY}\n")),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "New passphrase: ",
                answer: Box::new(|_| format!("{NEW_AT_A_TERMINAL}\n{NEW_AT_A_TERMINAL}\n")),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "[y/N] ",
                answer: Box::new(move |_| format!("{answer}\n")),
            },
        ],
    )
}

/// At a terminal, `passphrase recover` asks for the recovery key, takes the new passphrase twice
/// without proposing any, and replaces the passphrase after `y`: then the new one verifies the
/// chain.
#[test]
fn e2e_passphrase_recover_at_a_terminal_takes_the_new_passphrase_after_yes() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stdout, stderr) = recover_dialog_at_a_terminal(&home, "y");

    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stdout,
        "passphrase set with the recovery key - the recovery key stays valid\n"
    );
    let (code, _, stderr) = run_cli(
        &home,
        &["audit", "verify"],
        &format!("{NEW_AT_A_TERMINAL}\n"),
    );
    assert_eq!(code, 0, "audit verify with the new passphrase: {stderr}");
}

/// If the operator says no to the recovery at the terminal, everything stays: exit 1 with the
/// message about it, and the root file and the chain keep every byte.
/// Fixture trap: stderr is a pipe and the echo of the answer goes to the terminal, so the message
/// follows the prompt on the same line.
#[test]
fn e2e_passphrase_recover_at_a_terminal_changes_nothing_on_no() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());
    let files = || {
        (
            std::fs::read(home.join(crate::cli_util::KEY_ROOT_FILE)).expect("the key root file"),
            std::fs::read(home.join(AUDIT_FILE)).expect("the chain"),
        )
    };
    let before = files();

    let (code, stdout, stderr) = recover_dialog_at_a_terminal(&home, "n");

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr.ends_with("[y/N] aborted - passphrase unchanged\n"),
        "{stderr}"
    );
    assert_eq!(files(), before);
}

/// The message after replacing the recovery key.
const KEY_REPLACED: &str =
    "recovery key replaced - the old one no longer opens key_root.bin, the passphrase stays valid\n";

/// The line in front of the new recovery key at the terminal.
const NEW_KEY_LEAD: &str =
    "new recovery key - write it down on paper, keep it safe and apart from the passphrase:";

/// The question before the recovery key is replaced.
const REPLACE_QUESTION: &str = "Replace the recovery key? The old one then opens only earlier \
     copies of key_root.bin. A running daemon is stopped first. [y/N] ";

/// A running daemon ends before `recovery-key replace` records the replacement and replaces the
/// root file. After that the old key no longer opens the file and the new one does, and the
/// passphrase verifies the chain as before. The message names how to start again.
/// Fixture trap: the daemon starts with `TEST_PASS`; the reaper shows that it ended, and the chain
/// has `GATEWAY_STOPPED` before the replacement; the cell waits for the reaper with a time limit.
#[test]
fn e2e_recovery_key_replace_stops_a_running_daemon_and_the_old_key_opens_nothing() {
    const NEW_KEY: &str = "000000-000000-000000-000000-000000-000000-000000-000000";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);

    let (code, stdout, stderr) = run_cli(
        home,
        &["recovery-key", "replace", "--confirm"],
        &format!("{}\n{NEW_KEY}\n", test_pass_text()),
    );

    assert_eq!(code, 0, "{stderr}");
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the stopped daemon",
        )
        .expect("daemon wait");
    assert!(status.success(), "the daemon ends in order: {status:?}");
    assert!(stderr.lines().any(|l| l == "daemon stopped."), "{stderr}");
    assert_eq!(stdout, format!("{KEY_REPLACED}next: gateway start\n"));
    let kinds = chain_kinds(home, test_pass_text());
    assert_eq!(
        kinds[kinds.len().saturating_sub(2)..],
        ["GATEWAY_STOPPED", "RECOVERY_KEY_REPLACED"],
        "{kinds:?}"
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["recovery-key", "check"],
        &format!("{TEST_RECOVERY_KEY}\n"),
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: key_root.bin does not open with this recovery key\n"
        )
    );
    let (code, stdout, stderr) = run_cli(home, &["recovery-key", "check"], &format!("{NEW_KEY}\n"));
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "the recovery key opens key_root.bin\n", "")
    );
    let (code, _, stderr) = run_cli(
        home,
        &["audit", "verify"],
        &format!("{}\n", test_pass_text()),
    );
    assert_eq!(code, 0, "audit verify with the passphrase: {stderr}");
}

/// The dialog of `recovery-key replace` at a terminal: the current passphrase, the copy of the
/// shown key, then `answer` at the question.
fn replace_dialog_at_a_terminal(home: &Path, answer: &'static str) -> (i32, String, String) {
    crate::cli::test_helpers::run_cli_pty_dialog(
        home,
        &["recovery-key", "replace"],
        "",
        vec![
            crate::cli::test_helpers::PtyStep {
                marker: "Passphrase: ",
                answer: Box::new(|_| format!("{}\n", test_pass_text())),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "New recovery key: ",
                answer: Box::new(|shown| format!("{}\n", line_after(shown, NEW_KEY_LEAD))),
            },
            crate::cli::test_helpers::PtyStep {
                marker: "[y/N] ",
                answer: Box::new(move |_| format!("{answer}\n")),
            },
        ],
    )
}

/// At a terminal, `recovery-key replace` asks for the passphrase, shows the new key, takes its copy
/// and replaces the key after `y`: then the shown key opens the root file and the old one does not.
/// Fixture trap: the copy is made from stderr, since the key is random and not known before the
/// start.
#[test]
fn e2e_recovery_key_replace_at_a_terminal_takes_the_shown_key_after_yes() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stdout, stderr) = replace_dialog_at_a_terminal(&home, "y");

    assert_eq!((code, stdout.as_str()), (0, KEY_REPLACED), "{stderr}");
    assert!(stderr.contains(REPLACE_QUESTION), "{stderr}");
    let key = line_after(&stderr, NEW_KEY_LEAD);
    assert_eq!(stderr.matches(key.as_str()).count(), 1, "{stderr}");
    let (code, _, stderr) = run_cli(&home, &["recovery-key", "check"], &format!("{key}\n"));
    assert_eq!(code, 0, "the shown key opens: {stderr}");
    let (code, _, stderr) = run_cli(
        &home,
        &["recovery-key", "check"],
        &format!("{TEST_RECOVERY_KEY}\n"),
    );
    assert_eq!(code, 1, "the old key opens nothing: {stderr}");
}

/// If the operator says no to the replacement at the terminal, everything stays: exit 1 with the
/// message about it, and the root file and the chain keep every byte.
/// Fixture trap: stderr is a pipe and the echo of the answer goes to the terminal, so the message
/// follows the prompt on the same line.
#[test]
fn e2e_recovery_key_replace_at_a_terminal_changes_nothing_on_no() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());
    let files = || {
        (
            std::fs::read(home.join(crate::cli_util::KEY_ROOT_FILE)).expect("the key root file"),
            std::fs::read(home.join(AUDIT_FILE)).expect("the chain"),
        )
    };
    let before = files();

    let (code, stdout, stderr) = replace_dialog_at_a_terminal(&home, "n");

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "{REPLACE_QUESTION}aborted - recovery key unchanged\n"
        )),
        "{stderr}"
    );
    assert_eq!(files(), before);
}

// -- Input that is not shown --

/// Whether the terminal shows what is typed, read at its master.
fn the_terminal_echoes(master: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd;

    // SAFETY: a `termios` of zeros is valid; tcgetattr writes only into this struct, and the result
    // is checked.
    let mode = unsafe {
        let mut mode: libc::termios = std::mem::zeroed();
        let rc = libc::tcgetattr(master.as_raw_fd(), &mut mode);
        assert_eq!(rc, 0, "fixture: tcgetattr");
        mode
    };
    mode.c_lflag & libc::ECHO != 0
}

/// A pipe that takes nothing more: whoever writes into it waits until somebody reads. Returns both
/// ends and the number of bytes in it.
fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter, usize) {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    let (reader, mut writer) = std::io::pipe().expect("fixture: pipe");
    let set_flags = |fd: libc::c_int, flags: libc::c_int| {
        // SAFETY: F_SETFL takes an open fd and flags and no pointer; the result is
        // checked.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
        assert_eq!(rc, 0, "fixture: F_SETFL");
    };
    set_flags(writer.as_raw_fd(), libc::O_NONBLOCK);
    let mut held = 0;
    let end = loop {
        match writer.write(&[b'.'; libc::PIPE_BUF]) {
            Ok(written) => held += written,
            Err(e) => break e,
        }
    };
    assert_eq!(end.kind(), std::io::ErrorKind::WouldBlock, "fixture: full");
    set_flags(writer.as_raw_fd(), 0);
    (reader, writer, held)
}

/// The question for a passphrase only appears once the terminal shows nothing any more, so what the
/// operator types after it is never on the screen.
/// Fixture trap: stderr is a full pipe, so `init` waits while it writes the question; the pipe is
/// read only after the end of `init`, or it would go on.
#[test]
fn e2e_a_secret_question_appears_only_once_the_terminal_shows_nothing() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = private_tempdir();
    let (master, slave) = crate::test_support::open_pty();
    assert!(the_terminal_echoes(&master), "fixture: it echoes first");
    let (mut reader, writer, held) = full_pipe();
    let mut child = Command::new(gateway_bin())
        .args(["init"])
        .env("GATEWAY_HOME", dir.path().join("home"))
        .env("HOME", "/nonexistent")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::null())
        .stderr(Stdio::from(writer))
        .spawn()
        .expect("fixture: init starts");

    let deadline = Instant::now() + Duration::from_secs(30);
    while the_terminal_echoes(&master) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let hidden = !the_terminal_echoes(&master);
    crate::test_support::kill_and_reap(&mut child);
    let mut seen = Vec::new();
    reader
        .read_to_end(&mut seen)
        .expect("fixture: stderr reads to its end");

    assert_eq!(seen.len(), held, "fixture: the question never got through");
    assert!(hidden, "the terminal still echoes while the question waits");
}

/// Runs `args` at a terminal as a dialog: `first` is in it before the start, and each answer
/// follows its question. Returns the exit code, stderr and what the terminal showed.
/// Fixture trap: stdout and stderr of the command do not go to the terminal, so it only shows the
/// echo of what is typed.
fn dialog_and_echo(
    home: &Path,
    args: &[&str],
    first: &str,
    steps: Vec<(&'static str, String)>,
) -> (Option<i32>, String, String) {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let (master, slave) = crate::test_support::pty_with_input(first.as_bytes());
    let mut child = Command::new(gateway_bin())
        .args(args)
        .env("GATEWAY_HOME", home)
        .env("HOME", "/nonexistent")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("fixture: the command starts");
    let mut stderr = child.stderr.take().expect("fixture: stderr is piped");
    let typist = crate::test_support::Watched::spawn(move || {
        let mut seen = Vec::new();
        let mut byte = [0u8; 1];
        for (question, answer) in steps {
            while !seen.ends_with(question.as_bytes()) {
                stderr
                    .read_exact(&mut byte)
                    .expect("fixture: the question comes");
                seen.push(byte[0]);
            }
            crate::test_support::type_at(&master, answer.as_bytes());
        }
        stderr
            .read_to_end(&mut seen)
            .expect("fixture: stderr reads to its end");
        (seen, master)
    });
    let code = crate::test_support::output_of(child, &format!("gateway {args:?}"))
        .status
        .code();
    let (seen, master) = typist
        .join("the typist at the terminal")
        .expect("fixture: the typist ends");
    let mut echo = Vec::new();
    let end = std::fs::File::from(master).read_to_end(&mut echo);
    assert_eq!(
        end.err().and_then(|e| e.raw_os_error()),
        Some(libc::EIO),
        "fixture: the echo reads until the terminal is closed"
    );
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("fixture: UTF-8");
    (code, text(seen), text(echo))
}

/// The terminal shows nothing of the passphrases of a change, and all of the answer to the question
/// after them.
#[test]
fn e2e_passphrase_change_shows_no_passphrase_at_the_terminal() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stderr, echo) = dialog_and_echo(
        &home,
        &["passphrase", "change"],
        "",
        vec![
            ("Passphrase: ", format!("{}\n", test_pass_text())),
            ("New passphrase: ", format!("{NEW_AT_A_TERMINAL}\n")),
            ("Repeat new passphrase: ", format!("{NEW_AT_A_TERMINAL}\n")),
            ("[y/N] ", "y\n".to_string()),
        ],
    );

    assert_eq!((code, echo.as_str()), (Some(0), "y\r\n"), "{stderr}");
}

/// The terminal does not show the value of `secret set`.
/// Fixture trap: the passphrase is in the terminal before the start and therefore appears, which
/// shows that the cell would see an echo.
#[test]
fn e2e_secret_set_shows_no_value_at_the_terminal() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stderr, echo) = dialog_and_echo(
        &home,
        &["secret", "set", "k"],
        &format!("{}\n", test_pass_text()),
        vec![("Value: ", "a value typed at the terminal\n".to_string())],
    );

    assert_eq!(
        (code, echo),
        (Some(0), format!("{}\r\n", test_pass_text())),
        "{stderr}"
    );
}

/// The terminal does not show the API key of `add`.
/// Fixture trap: the answers and the passphrase are in the terminal before the start and therefore
/// appear, which shows that the cell would see an echo.
#[test]
fn e2e_add_shows_no_api_key_at_the_terminal() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());

    let (code, stderr, echo) = dialog_and_echo(
        &home,
        &["add", "anthropic"],
        &format!("y\ny\n{}\n", test_pass_text()),
        vec![(
            "API key for anthropic: ",
            "sk-typed-at-the-terminal\n".to_string(),
        )],
    );

    assert_eq!(
        (code, echo),
        (Some(0), format!("y\r\ny\r\n{}\r\n", test_pass_text())),
        "{stderr}"
    );
}

/// The terminal does not show the check value of `door move`, but it does show the answer to the
/// question after it, which shows that the cell would see an echo.
#[test]
fn e2e_door_move_shows_no_check_value_at_the_terminal() {
    let dir = private_tempdir();
    let home = home_for_a_terminal(dir.path());
    let (code, _, stderr) = run_cli(
        &home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{}\n", test_pass_text()),
    );
    assert_eq!(code, 0, "fixture: door on: {stderr}");

    let (code, stderr, echo) = dialog_and_echo(
        &home,
        &["door", "move", "--port", "18081"],
        "",
        vec![
            (
                "Check value of the new token: ",
                format!("{}\n", "0123456789abcdef".repeat(4)),
            ),
            ("Move the door? [y/N] ", "n\n".to_string()),
        ],
    );

    assert_eq!((code, echo.as_str()), (Some(1), "n\r\n"), "{stderr}");
}
