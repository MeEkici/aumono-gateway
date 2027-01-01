//! The commands about the recovery key: `propose` shows a new one, `check` judges one, and `replace`
//! replaces its hull.
//! Included via `#[path]` in `cli_init_tests.rs` (`mod recovery_key`). ⛔ PATH TRAP: `super::` is
//! `cli_init::tests` here, NOT `cli_init`.

use super::*;

/// The hint of `recovery-key propose` on stderr.
const PROPOSE_HINT: &str =
    "recovery key proposal - 128 bits, shown only now; the gateway keeps no copy";

/// `recovery-key propose` shows the key exactly once on stdout, and after it the hint on stderr.
#[test]
fn recovery_key_propose_shows_the_key_once_and_then_the_hint() {
    let (code, lines) = crate::report::capture_direct(|| cmd_recovery_key_propose(zeros()));
    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                (crate::report::Stream::Stdout, ZERO_RECOVERY_KEY.to_string()),
                (crate::report::Stream::Stderr, PROPOSE_HINT.to_string()),
            ]
        )
    );
}

/// Without randomness `recovery-key propose` shows no key: exit 1 and one line with the reason on
/// stderr.
#[test]
fn recovery_key_propose_without_randomness_shows_no_key() {
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_recovery_key_propose(crate::test_support::failing_random())
    });
    assert_eq!(
        (code, lines),
        (
            1,
            vec![(
                crate::report::Stream::Stderr,
                format!(
                    "error: random source: {}",
                    crate::test_support::random_failure()
                )
            )]
        )
    );
}

/// `recovery-key propose` prints exactly one line: eight groups of six digits, separated by `-`,
/// each group 11 * v with v < 65536. stderr has only the hint, no home is created, and every call
/// draws a new key.
#[test]
fn e2e_recovery_key_propose_prints_eight_checked_groups() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(&home, &["recovery-key", "propose"], "");
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stderr, format!("{PROPOSE_HINT}\n"));
    assert!(!home.exists(), "recovery-key propose creates no home");
    let (code, again, stderr) =
        crate::cli::test_helpers::run_cli(&home, &["recovery-key", "propose"], "");
    assert_eq!(code, 0, "second call: {stderr}");
    assert_ne!(again, stdout, "each call draws anew");
    let line = stdout
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("one line: {stdout:?}"));
    let groups: Vec<&str> = line.split('-').collect();
    assert_eq!(groups.len(), 8, "{line}");
    for group in groups {
        assert!(
            group.len() == 6 && group.bytes().all(|b| b.is_ascii_digit()),
            "{group}"
        );
        let value: u32 = group.parse().expect("six digits");
        assert_eq!(value % 11, 0, "{group}");
        assert!(value / 11 < 65_536, "{group}");
    }
}

/// If the key of `recovery-key propose` does not get to stdout, the command ends with exit 1, never
/// with 0, and names the reason in the last line on stderr; no home is created. The fixture checks
/// itself: `/dev/full` refuses every write with ENOSPC.
#[test]
fn e2e_recovery_key_propose_on_a_full_stdout_ends_with_exit_1_and_the_reason() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("fixture: open /dev/full");
    let probe = (&full)
        .write_all(b"x")
        .expect_err("fixture: /dev/full must refuse the write");
    assert_eq!(probe.raw_os_error(), Some(libc::ENOSPC), "fixture: {probe}");

    let out = crate::test_support::output_of(
        Command::new(crate::cli::test_helpers::gateway_bin())
            .args(["recovery-key", "propose"])
            .env("GATEWAY_HOME", &home)
            .stdin(Stdio::null())
            .stdout(full)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gateway recovery-key propose"),
        "gateway recovery-key propose",
    );
    assert_eq!(
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned()
        ),
        (
            Some(1),
            format!(
                "{PROPOSE_HINT}\nerror: cannot write to stdout: No space left on device (os \
                 error 28)\n"
            )
        )
    );
    assert!(!home.exists(), "recovery-key propose creates no home");
}

/// `recovery-key check` judges the key and writes nothing: the key of the home opens (exit 0, on
/// stdout), another one does not, and an input of the wrong form and an error while reading name
/// their reason (each exit 1). Root file and chain keep every byte, and there is no new entry in
/// the home.
#[test]
fn a_recovery_key_check_judges_the_key_and_writes_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    let names_before = crate::test_support::entry_names(home);
    let before = root_and_chain(home);
    for (reader, expected) in [
        (
            test_line_reader as crate::cli::SecretLineReader,
            (0, vec![on_stdout("the recovery key opens key_root.bin")]),
        ),
        (
            zero_key_line_reader,
            (1, vec![on_stderr(KEY_DOES_NOT_OPEN)]),
        ),
        (
            misshapen_line_reader,
            (1, vec![on_stderr(KEY_OF_WRONG_FORM)]),
        ),
        (broken_line_reader, (1, vec![on_stderr(&key_read_error())])),
    ] {
        let found = crate::report::capture_direct(|| cmd_recovery_key_check(&rooted(home), reader));
        assert_eq!(found, expected);
        assert_eq!(crate::test_support::entry_names(home), names_before);
        assert_eq!(root_and_chain(home), before);
    }
}

/// The message after the recovery key is replaced.
const REPLACED: &str =
    "recovery key replaced - the old one no longer opens key_root.bin, the passphrase stays valid";

/// The hint before the new recovery key at a terminal.
const REPLACE_LEAD: &str =
    "new recovery key - write it down on paper, keep it safe and apart from the passphrase:";

/// The passphrase of the cells at the prompt for the current one.
fn current_reader(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
    assert_eq!(
        prompt, "Passphrase: ",
        "fixture: only the current one is asked"
    );
    Ok(crate::secret_store::tests::test_stable_pass())
}

/// [`ZERO_RECOVERY_KEY`] at the prompt for the new recovery key; at a terminal that is the key from
/// [`zeros`] typed in again.
fn new_key_line_reader(prompt: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, SecretStoreError> {
    assert_eq!(
        prompt, "New recovery key: ",
        "fixture: the prompt names the new key"
    );
    Ok(zeroize::Zeroizing::new(
        ZERO_RECOVERY_KEY.as_bytes().to_vec(),
    ))
}

/// `recovery-key replace` on the checked home `home`; returns the exit code and the lines of the
/// direct output.
fn replace_on(
    home: &crate::cli_util::InitializedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
    read_line: crate::cli::SecretLineReader,
    random: RandomSource,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> (i32, Vec<(crate::report::Stream, String)>) {
    crate::report::capture_direct(|| {
        cmd_recovery_key_replace(
            home, read_pass, read_line, random, is_tty, write_root, confirm,
        )
    })
}

/// [`replace_on`] in a pipe with `--confirm`, the randomness of the system, the passphrase from
/// [`current_reader`] and the home `dir`, checked just now.
fn replace_in(
    dir: &Path,
    read_line: crate::cli::SecretLineReader,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
) -> (i32, Vec<(crate::report::Stream, String)>) {
    replace_on(
        &measured(dir),
        current_reader,
        read_line,
        RandomSource::os(),
        false,
        write_root,
        true,
    )
}

/// The key of the chain, from the hull for the recovery key in the root file of the home, if `key`
/// opens it; otherwise `None`.
fn hmac_key_by_recovery_key(home: &Path, key: &str) -> Option<[u8; 32]> {
    let file = RootFile::parse(&root_and_chain(home).0).expect("the key root file parses");
    let key = RecoveryKey::parse(key.as_bytes()).expect("fixture: the key passes its check");
    match file.open_to_recover(&key) {
        Ok(opened) => Some(*opened.root().audit_hmac().expect("fixture: derivation")),
        Err(OpenError::DoesNotOpen) => None,
        Err(OpenError::Failed(e)) => panic!("fixture: derivation: {e}"),
    }
}

/// Replaces the root file only if the last record of the chain on the disk is the replacement
/// already; otherwise it fails without writing.
fn writer_after_the_replace_record(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    let home = path
        .parent()
        .expect("fixture: the key root file lies in the home");
    match chain_of(home, crate::secret_store::tests::TEST_PASS).pop() {
        Some(record) if record.event_kind == "RECOVERY_KEY_REPLACED" => {
            crate::persist::atomic_write(path, bytes)
        }
        _ => Err(WriteError::Unchanged(std::io::Error::other(
            "the replacement is not on disk",
        ))),
    }
}

/// In a pipe `recovery-key replace --confirm` replaces the hull for the recovery key: the new key
/// opens the root file to the same master key, the old one does not, and the hull for the
/// passphrase keeps every byte. The record of the replacement is on the disk before the file is
/// replaced. Fixture trap: the writer replaces the file only behind the record on the disk. The
/// hull for the passphrase is in the bytes from 5 up to 61, the one for the recovery key in those
/// from 61 up to 117.
#[test]
fn a_recovery_key_replacement_books_it_before_it_replaces_the_key_root_file() {
    let dir = changeable_home();
    let home = dir.path();
    let key_before =
        crate::cli::test_helpers::derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = replace_in(home, new_key_line_reader, writer_after_the_replace_record);

    assert_eq!((code, lines), (0, vec![on_stdout(REPLACED)]));
    assert_eq!(
        hmac_key_by_recovery_key(home, ZERO_RECOVERY_KEY),
        Some(key_before),
        "the new key opens the same master key"
    );
    assert_eq!(
        hmac_key_by_recovery_key(home, crate::cli::test_helpers::TEST_RECOVERY_KEY),
        None,
        "the old key opens nothing"
    );
    let (root_after, _) = root_and_chain(home);
    assert_eq!(
        root_after[5..61],
        root_before[5..61],
        "the passphrase hull stays"
    );
    assert_ne!(
        root_after[61..],
        root_before[61..],
        "the recovery hull is new"
    );
    let chain = chain_of(home, crate::secret_store::tests::TEST_PASS);
    assert_eq!(
        chain.len(),
        records_before + 1,
        "exactly the record of the replacement"
    );
    let operator = operator(home);
    assert_eq!(
        fields(chain.last().expect("the chain carries records")),
        [
            "RECOVERY_KEY_REPLACED",
            "recovery-key",
            operator.as_str(),
            "none",
            "",
            "",
            "",
            ""
        ]
    );
}

/// If replacing the root file fails and leaves it unchanged, the old recovery key applies: exit 1
/// with the reason, and behind the replacement the chain has its failure with the cause.
#[test]
fn a_replacement_whose_key_root_file_stays_unchanged_books_the_failure() {
    let dir = changeable_home();
    let home = dir.path();
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = replace_in(home, new_key_line_reader, failing_writer);

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: cannot replace key_root.bin: injected - the recovery key is unchanged"
            )]
        )
    );
    assert_eq!(
        root_and_chain(home).0,
        root_before,
        "the key root file is unchanged"
    );
    let chain = chain_of(home, crate::secret_store::tests::TEST_PASS);
    assert_eq!(
        chain.len(),
        records_before + 2,
        "the replacement and its failure"
    );
    let operator = operator(home);
    let op = operator.as_str();
    assert_eq!(
        [
            fields(&chain[chain.len() - 2]),
            fields(&chain[chain.len() - 1])
        ],
        [
            [
                "RECOVERY_KEY_REPLACED",
                "recovery-key",
                op,
                "none",
                "",
                "",
                "",
                ""
            ],
            [
                "RECOVERY_KEY_REPLACE_FAILED",
                "recovery-key",
                op,
                "none",
                "",
                "",
                "cannot replace key_root.bin: injected",
                ""
            ],
        ]
    );
}

/// If the root file is replaced but its directory is not synced, the new recovery key applies: exit
/// 1 with the reason and the hint to run the replacement again; the chain has only the replacement.
#[test]
fn a_replacement_whose_key_root_file_is_replaced_without_a_directory_sync_names_the_new_key() {
    let dir = changeable_home();
    let home = dir.path();
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = replace_in(home, new_key_line_reader, replacing_writer);

    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr("error: key_root.bin replaced, directory sync failed: injected"),
                on_stderr(
                    "hint:  the new recovery key applies - after a power loss the old one can \
                     apply again, so run 'gateway recovery-key replace' again"
                ),
            ]
        )
    );
    assert!(
        hmac_key_by_recovery_key(home, ZERO_RECOVERY_KEY).is_some(),
        "the new key applies"
    );
    let chain = chain_of(home, crate::secret_store::tests::TEST_PASS);
    assert_eq!(
        chain.len(),
        records_before + 1,
        "the replacement and no failure"
    );
    assert_eq!(
        chain.last().map(|r| r.event_kind.as_str()),
        Some("RECOVERY_KEY_REPLACED")
    );
}

/// Without a terminal and without `--confirm` the replacement ends before any input and any lock:
/// exit 1 with the demand for the switch; root file and chain keep every byte, and there is no new
/// entry in the home.
#[test]
fn a_replacement_without_a_terminal_needs_confirm_before_any_input() {
    let dir = changeable_home();
    let home = dir.path();
    let names_before = crate::test_support::entry_names(home);
    let before = root_and_chain(home);

    let (code, lines) = replace_on(
        &measured(home),
        |_| panic!("fixture: no input without --confirm"),
        unreached_line_reader,
        RandomSource::os(),
        false,
        unreached_writer,
        false,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: gateway recovery-key replace requires --confirm in non-interactive mode"
            )]
        )
    );
    assert_eq!(crate::test_support::entry_names(home), names_before);
    assert_eq!(root_and_chain(home), before);
}

/// If the current passphrase does not open the root file, nothing is replaced: in a pipe after one
/// try, at a terminal after three, each with the message about it; the command never makes or reads
/// a new key. Fixture trap: drawing from the source of randomness would fail, and the source of the
/// line with the key panics as soon as it is called.
#[test]
fn a_wrong_passphrase_replaces_no_key_after_one_attempt_in_a_pipe_and_three_at_a_terminal() {
    fn wrong_reader(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        assert_eq!(
            prompt, "Passphrase: ",
            "fixture: only the current one is asked"
        );
        Ok(stable(b"not the passphrase of this home"))
    }
    for (is_tty, attempts) in [(false, 1), (true, 3)] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = replace_on(
            &measured(home),
            wrong_reader,
            unreached_line_reader,
            crate::test_support::failing_random(),
            is_tty,
            unreached_writer,
            true,
        );

        let expected: Vec<_> = std::iter::repeat_with(|| on_stderr(DOES_NOT_OPEN))
            .take(attempts)
            .collect();
        assert_eq!((code, lines), (1, expected), "terminal {is_tty}");
        assert_eq!(root_and_chain(home), before, "terminal {is_tty}");
    }
}

/// At a terminal the replacement shows the new key after the passphrase and takes only that one
/// typed in again; with another one the message names `gateway recovery-key replace` for a new try,
/// and nothing changes. Fixture trap: the source [`zeros`] gives [`ZERO_RECOVERY_KEY`]; the other
/// key typed in is `TEST_RECOVERY_KEY`, the current one. `--confirm` takes the place of the
/// question, which is asked only at a real terminal.
#[test]
fn a_replacement_at_a_terminal_shows_the_new_key_and_takes_only_its_transcription() {
    let dir = changeable_home();
    let home = dir.path();
    let (code, lines) = replace_on(
        &measured(home),
        current_reader,
        new_key_line_reader,
        zeros(),
        true,
        crate::persist::atomic_write,
        true,
    );
    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                on_stderr(REPLACE_LEAD),
                on_stderr(ZERO_RECOVERY_KEY),
                on_stdout(REPLACED)
            ]
        )
    );
    assert!(
        hmac_key_by_recovery_key(home, ZERO_RECOVERY_KEY).is_some(),
        "the shown key applies"
    );

    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);
    let (code, lines) = replace_on(
        &measured(home),
        current_reader,
        test_line_reader,
        zeros(),
        true,
        unreached_writer,
        true,
    );
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(REPLACE_LEAD),
                on_stderr(ZERO_RECOVERY_KEY),
                on_stderr(
                    "error: the entered recovery key is not the one shown - nothing written; \
                     run 'gateway recovery-key replace' again for a new key"
                ),
            ]
        )
    );
    assert_eq!(root_and_chain(home), before);
}

/// If the new recovery key is the current one, nothing is replaced, or the old one would stay
/// valid: exit 1 with the reason, no record, and the file stays.
#[test]
fn a_new_recovery_key_equal_to_the_current_one_replaces_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);

    let (code, lines) = replace_in(home, test_line_reader, unreached_writer);

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: the new recovery key is the current one - nothing written"
            )]
        )
    );
    assert_eq!(root_and_chain(home), before);
}

/// If the line for the new recovery key is no key or cannot be read, nothing is replaced: exit 1
/// with the reason, and the file stays.
#[test]
fn a_new_recovery_key_of_the_wrong_form_or_a_read_error_replaces_nothing() {
    for (reader, expected) in [
        (
            misshapen_line_reader as crate::cli::SecretLineReader,
            KEY_OF_WRONG_FORM.to_string(),
        ),
        (broken_line_reader, key_read_error()),
    ] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = replace_in(home, reader, unreached_writer);

        assert_eq!((code, lines), (1, vec![on_stderr(&expected)]));
        assert_eq!(root_and_chain(home), before);
    }
}

/// Without randomness nothing is replaced: at a terminal the command ends before it shows a new
/// key, in a pipe before it seals the new hull. Exit 1 with the reason, and nothing changes.
#[test]
fn a_replacement_without_randomness_seals_nothing() {
    for (is_tty, read_line) in [
        (true, unreached_line_reader as crate::cli::SecretLineReader),
        (false, new_key_line_reader),
    ] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = replace_on(
            &measured(home),
            current_reader,
            read_line,
            crate::test_support::failing_random(),
            is_tty,
            unreached_writer,
            true,
        );

        let refusal = format!(
            "error: random source: {}",
            crate::test_support::random_failure()
        );
        assert_eq!(
            (code, lines),
            (1, vec![on_stderr(&refusal)]),
            "terminal {is_tty}"
        );
        assert_eq!(root_and_chain(home), before, "terminal {is_tty}");
    }
}

/// The passphrase is checked against the root file that is there under the lock, not against the
/// one of the check of the home before: if the file is another one by then, the earlier passphrase
/// opens nothing: exit 1, and the other file stays. Fixture trap: the home is checked before the
/// file is swapped; the other file has a master key of its own under another passphrase.
#[test]
fn the_passphrase_of_a_replacement_is_checked_against_the_key_root_file_under_the_lock() {
    let dir = changeable_home();
    let path = dir.path();
    let home = measured(path);
    let (other, _root) = RootFile::create(
        &crate::passphrase::approve(stable(b"the passphrase that replaced it"))
            .expect("fixture: the other passphrase passes the check of a new passphrase"),
        &test_recovery_key(),
        RandomSource::os(),
    )
    .expect("fixture: another key root file");
    crate::persist::atomic_write(&path.join(KEY_ROOT_FILE), &other.to_bytes())
        .expect("fixture: swap the key root file");
    let before = root_and_chain(path);

    let (code, lines) = replace_on(
        &home,
        current_reader,
        unreached_line_reader,
        RandomSource::os(),
        false,
        unreached_writer,
        true,
    );

    assert_eq!((code, lines), (1, vec![on_stderr(DOES_NOT_OPEN)]));
    assert_eq!(root_and_chain(path), before);
}

/// If saving the record of the replacement does not complete, the root file stays: exit 1 with the
/// reason and the statement that the recovery key is unchanged. Fixture trap: the home is checked
/// before it can no longer be synced; the chain is in the file after that.
#[test]
fn a_replacement_whose_record_is_not_saved_keeps_the_key_root_file() {
    let dir = changeable_home();
    let path = dir.path();
    let home = measured(path);
    let (root_before, _) = root_and_chain(path);

    let (code, lines) = crate::test_support::with_unsyncable_dir(path, || {
        replace_on(
            &home,
            current_reader,
            new_key_line_reader,
            RandomSource::os(),
            false,
            unreached_writer,
            true,
        )
    });

    let refusal = format!(
        "error: cannot save RECOVERY_KEY_REPLACED: audit chain written, not completed: I/O \
         error: fsync dir failed: {} - the recovery key is unchanged",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(
        root_and_chain(path).0,
        root_before,
        "the key root file stays"
    );
}

/// If `gateway.lock` cannot be opened, the replacement ends before any input: exit 1 with the
/// reason, and root file and chain stay. Fixture trap: there is a directory in the place of
/// `gateway.lock`.
#[test]
fn a_gateway_lock_that_does_not_open_ends_the_replacement_before_any_input() {
    let dir = changeable_home();
    let home = dir.path();
    std::fs::create_dir(home.join("gateway.lock")).expect("fixture: a directory at the lock");
    let before = root_and_chain(home);

    let (code, lines) = replace_on(
        &measured(home),
        |_| panic!("fixture: no input without the lock"),
        unreached_line_reader,
        RandomSource::os(),
        false,
        unreached_writer,
        true,
    );

    let refusal = format!(
        "error: cannot open gateway.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(root_and_chain(home), before);
}

/// If a running daemon does not stop, the replacement ends before any write: exit 1 with the answer
/// of the daemon, its PID and the way to end it all the same; root file and chain keep every byte.
/// Fixture trap: the fake daemon ([`fake_daemon_that_refuses_to_stop`]) runs in the test process,
/// so the PID in the message is that of the test.
#[test]
fn a_daemon_that_does_not_stop_ends_the_replacement_before_any_write() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);
    let fake = fake_daemon_that_refuses_to_stop(home);

    let (code, lines) = replace_in(home, new_key_line_reader, unreached_writer);

    let pid = std::process::id();
    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(&format!(
                "error: daemon error on shutdown: connection limit reached (daemon pid {pid}; \
                 to stop it anyway: kill -TERM {pid})"
            ))]
        )
    );
    crate::test_support::finished_within(
        fake,
        std::time::Duration::from_secs(30),
        "the fake daemon",
    );
    assert_eq!(root_and_chain(home), before);
}
