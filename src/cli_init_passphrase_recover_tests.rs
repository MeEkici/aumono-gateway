//! `passphrase recover`: a new passphrase with the recovery key, and every way on which nothing
//! changes.
//! Included via `#[path]` in `cli_init_tests.rs` (`mod passphrase_recover`). ⛔ PATH TRAP:
//! `super::` is `cli_init::tests` here, NOT `cli_init`.

use super::*;

/// The message after the recovery.
const RECOVERED: &str = "passphrase set with the recovery key - the recovery key stays valid";

/// [`NEW_PASS`] at the two prompts for the new passphrase.
fn recover_reader(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
    match prompt {
        "New passphrase: " | "Repeat new passphrase: " => Ok(stable(NEW_PASS)),
        other => panic!("fixture: unexpected prompt {other:?}"),
    }
}

/// `passphrase recover` with the home `dir`, checked just now, and the randomness of the system;
/// returns the exit code and the lines of the direct output.
fn recover_in(
    dir: &Path,
    read_line: crate::cli::SecretLineReader,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> (i32, Vec<(crate::report::Stream, String)>) {
    let home = measured(dir);
    crate::report::capture_direct(|| {
        cmd_passphrase_recover(
            &home,
            read_line,
            read_pass,
            RandomSource::os(),
            is_tty,
            write_root,
            confirm,
        )
    })
}

/// Replaces the root file only if the last record of the chain on the disk is the recovery already;
/// otherwise it fails without writing. Fixture trap: the chain is loaded with the key from the root
/// file, which is still the old one.
fn writer_after_the_recovery_record(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    let home = path
        .parent()
        .expect("fixture: the key root file lies in the home");
    match chain_of(home, crate::secret_store::tests::TEST_PASS).pop() {
        Some(record) if record.event_kind == "PASSPHRASE_RECOVERED" => {
            crate::persist::atomic_write(path, bytes)
        }
        _ => Err(WriteError::Unchanged(std::io::Error::other(
            "the recovery is not on disk",
        ))),
    }
}

/// In a pipe `passphrase recover --confirm` sets a new passphrase with the recovery key: it opens
/// the root file to the same master key, the forgotten one does not, and the hull for the recovery
/// key keeps every byte. The record of the recovery is on the disk before the file is replaced.
/// Fixture trap: the writer replaces the file only behind the record on the disk.
#[test]
fn a_recovery_books_the_recovery_before_it_replaces_the_key_root_file() {
    let dir = changeable_home();
    let home = dir.path();
    let key_before =
        crate::cli::test_helpers::derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = recover_in(
        home,
        test_line_reader,
        recover_reader,
        false,
        writer_after_the_recovery_record,
        CONFIRMED,
    );

    assert_eq!((code, lines), (0, vec![on_stdout(RECOVERED)]));
    assert!(
        !opens(home, crate::secret_store::tests::TEST_PASS),
        "the forgotten passphrase opens nothing"
    );
    assert_eq!(
        crate::cli::test_helpers::derive_test_hmac_key(home, NEW_PASS),
        key_before,
        "the new passphrase opens the same master key"
    );
    let (root_after, _) = root_and_chain(home);
    assert_eq!(
        root_after[61..],
        root_before[61..],
        "the recovery hull stays"
    );
    let chain = chain_of(home, NEW_PASS);
    assert_eq!(
        chain.len(),
        records_before + 1,
        "exactly the record of the recovery"
    );
    let operator = operator(home);
    assert_eq!(
        fields(chain.last().expect("the chain carries records")),
        [
            "PASSPHRASE_RECOVERED",
            "passphrase",
            operator.as_str(),
            "none",
            "",
            "",
            "",
            ""
        ]
    );
}

/// If replacing the root file fails and leaves it unchanged, the old passphrase applies: exit 1
/// with the reason, and behind the recovery the chain has its failure with the cause.
#[test]
fn a_recovery_whose_key_root_file_stays_unchanged_books_the_failure() {
    let dir = changeable_home();
    let home = dir.path();
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = recover_in(
        home,
        test_line_reader,
        recover_reader,
        false,
        failing_writer,
        CONFIRMED,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: cannot replace key_root.bin: injected - the passphrase is unchanged"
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
        "the recovery and its failure"
    );
    let (recovery, failure) = (&chain[chain.len() - 2], &chain[chain.len() - 1]);
    assert_eq!(
        [
            recovery.event_kind.as_str(),
            failure.event_kind.as_str(),
            crate::cli::test_helpers::behind_the_writer(&failure.detail)
        ],
        [
            "PASSPHRASE_RECOVERED",
            "PASSPHRASE_RECOVERY_FAILED",
            "cannot replace key_root.bin: injected"
        ]
    );
}

/// If the root file is replaced but its directory is not synced, the new passphrase applies: exit 1
/// with the reason and the hint to run the recovery again; the chain has only the recovery.
#[test]
fn a_recovery_whose_key_root_file_is_replaced_without_a_directory_sync_names_the_new_passphrase() {
    let dir = changeable_home();
    let home = dir.path();
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = recover_in(
        home,
        test_line_reader,
        recover_reader,
        false,
        replacing_writer,
        CONFIRMED,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr("error: key_root.bin replaced, directory sync failed: injected"),
                on_stderr(
                    "hint:  the new passphrase applies - after a power loss the old one can \
                     apply again, so run 'gateway passphrase recover' again"
                ),
            ]
        )
    );
    assert!(opens(home, NEW_PASS), "the new passphrase applies");
    let chain = chain_of(home, NEW_PASS);
    assert_eq!(
        chain.len(),
        records_before + 1,
        "the recovery and no failure"
    );
    assert_eq!(
        chain.last().map(|r| r.event_kind.as_str()),
        Some("PASSPHRASE_RECOVERED")
    );
}

/// If the recovery key does not open the root file, nothing changes: in a pipe after one try, at a
/// terminal after three, each with the message about it; the command never asks for the new
/// passphrase.
#[test]
fn a_wrong_recovery_key_changes_nothing_after_one_attempt_in_a_pipe_and_three_at_a_terminal() {
    for (is_tty, attempts) in [(false, 1), (true, 3)] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = recover_in(
            home,
            zero_key_line_reader,
            |_| panic!("fixture: no new passphrase without the key"),
            is_tty,
            unreached_writer,
            CONFIRMED,
        );

        let expected: Vec<_> = std::iter::repeat_with(|| on_stderr(KEY_DOES_NOT_OPEN))
            .take(attempts)
            .collect();
        assert_eq!((code, lines), (1, expected), "terminal {is_tty}");
        assert_eq!(root_and_chain(home), before, "terminal {is_tty}");
    }
}

/// A recovery key of the wrong form counts as a try: at a terminal three, each with the reason. An
/// error while reading ends the command at once.
#[test]
fn a_recovery_key_of_the_wrong_form_counts_as_an_attempt_and_a_read_error_ends_at_once() {
    for (reader, expected) in [
        (
            misshapen_line_reader as crate::cli::SecretLineReader,
            vec![on_stderr(KEY_OF_WRONG_FORM); 3],
        ),
        (broken_line_reader, vec![on_stderr(&key_read_error())]),
    ] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = recover_in(
            home,
            reader,
            |_| panic!("fixture: no new passphrase without the key"),
            true,
            unreached_writer,
            CONFIRMED,
        );

        assert_eq!((code, lines), (1, expected));
        assert_eq!(root_and_chain(home), before);
    }
}

/// Without a terminal and without `--confirm` the recovery ends before any input and any lock: exit
/// 1 with the demand for the switch; root file and chain keep every byte, and there is no new entry
/// in the home.
#[test]
fn a_recovery_without_a_terminal_needs_confirm_before_any_input() {
    let dir = changeable_home();
    let home = dir.path();
    let names_before = crate::test_support::entry_names(home);
    let before = root_and_chain(home);

    let (code, lines) = recover_in(
        home,
        unreached_line_reader,
        |_| panic!("fixture: no input without --confirm"),
        false,
        unreached_writer,
        false,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: gateway passphrase recover requires --confirm in non-interactive mode"
            )]
        )
    );
    assert_eq!(crate::test_support::entry_names(home), names_before);
    assert_eq!(root_and_chain(home), before);
}

/// The recovery key is checked against the root file under the lock, not against the one of the
/// check of the home before: if the file is another one by then, the key opens nothing: exit 1, and
/// the other file stays. Fixture trap: the home is checked before the file is swapped; the other
/// file has a master key of its own under another recovery key.
#[test]
fn the_recovery_key_is_checked_against_the_key_root_file_under_the_lock() {
    let dir = changeable_home();
    let path = dir.path();
    let home = measured(path);
    let other_key = RecoveryKey::parse(ZERO_RECOVERY_KEY.as_bytes())
        .expect("fixture: the zero key passes its check");
    let (other, _root) = RootFile::create(&test_approved_pass(), &other_key, RandomSource::os())
        .expect("fixture: another key root file");
    crate::persist::atomic_write(&path.join(KEY_ROOT_FILE), &other.to_bytes())
        .expect("fixture: swap the key root file");
    let before = root_and_chain(path);

    let (code, lines) = crate::report::capture_direct(|| {
        cmd_passphrase_recover(
            &home,
            test_line_reader,
            |_| panic!("fixture: no new passphrase without the key"),
            RandomSource::os(),
            false,
            unreached_writer,
            CONFIRMED,
        )
    });

    assert_eq!((code, lines), (1, vec![on_stderr(KEY_DOES_NOT_OPEN)]));
    assert_eq!(root_and_chain(path), before);
}

/// At a terminal the recovery takes the new passphrase as `init` does, without a proposal: exit 0
/// with only the message, and the new one applies. Fixture trap: `--confirm` takes the place of the
/// question, which is asked only at a real terminal.
#[test]
fn a_recovery_at_a_terminal_takes_the_new_passphrase_without_a_proposal() {
    let dir = changeable_home();
    let home = dir.path();
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_passphrase_recover(
            &measured(home),
            test_line_reader,
            recover_reader,
            zeros(),
            true,
            crate::persist::atomic_write,
            CONFIRMED,
        )
    });
    assert_eq!((code, lines), (0, vec![on_stdout(RECOVERED)]));
    assert!(opens(home, NEW_PASS), "the new passphrase applies");
}

/// A weak new passphrase is not set, at a terminal and in a pipe: exit 1 with only the reason, no
/// record, and the file stays. Fixture trap: `manchesterunited` is in the list, `abcdefghijklmno`
/// is a sequence.
#[test]
fn a_weak_new_passphrase_recovers_nothing() {
    fn listed(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Ok(stable(b"manchesterunited"))
    }
    fn sequence(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Ok(stable(b"abcdefghijklmno"))
    }
    let cases: [(crate::cli::PassphraseReader, &str); 2] = [
        (listed, "error: weak passphrase - commonly used"),
        (sequence, "error: weak passphrase"),
    ];
    for is_tty in [true, false] {
        for (read_pass, refusal) in cases {
            let dir = changeable_home();
            let home = dir.path();
            let before = root_and_chain(home);
            let (code, lines) = recover_in(
                home,
                test_line_reader,
                read_pass,
                is_tty,
                unreached_writer,
                CONFIRMED,
            );
            assert_eq!(
                (code, lines),
                (1, vec![on_stderr(refusal)]),
                "{refusal} at a terminal: {is_tty}"
            );
            assert_eq!(root_and_chain(home), before, "{refusal}");
        }
    }
}
