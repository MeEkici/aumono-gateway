//! `passphrase change`: the record before the file, the hulls that stay and the one that is new, and
//! every way on which nothing changes.
//! Included via `#[path]` in `cli_init_tests.rs` (`mod passphrase_change`). ⛔ PATH TRAP: `super::`
//! is `cli_init::tests` here, NOT `cli_init`.

use super::*;

/// The message after the change.
const CHANGED: &str = "passphrase changed - the recovery key stays valid";

/// The input of a change: the passphrase of the cells at the prompt for the current one, and
/// [`NEW_PASS`] at the two prompts for the new one.
fn change_reader(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
    match prompt {
        "Passphrase: " => Ok(crate::secret_store::tests::test_stable_pass()),
        "New passphrase: " | "Repeat new passphrase: " => Ok(stable(NEW_PASS)),
        other => panic!("fixture: unexpected prompt {other:?}"),
    }
}

/// `passphrase change` on the checked home `home`; returns the exit code and the lines of the
/// direct output.
fn change_on(
    home: &crate::cli_util::InitializedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
    random: RandomSource,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> (i32, Vec<(crate::report::Stream, String)>) {
    crate::report::capture_direct(|| {
        cmd_passphrase_change(home, read_pass, random, is_tty, write_root, confirm)
    })
}

/// [`change_on`] with the home `dir`, checked just now, and the randomness of the system.
fn change_in(
    dir: &Path,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> (i32, Vec<(crate::report::Stream, String)>) {
    change_on(
        &measured(dir),
        read_pass,
        RandomSource::os(),
        is_tty,
        write_root,
        confirm,
    )
}

/// Replaces the root file only if the last record of the chain on the disk is the change already;
/// otherwise it fails without writing. Fixture trap: the chain is loaded with the key from the root
/// file, which is still the old one.
fn writer_after_the_record(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    let home = path
        .parent()
        .expect("fixture: the key root file lies in the home");
    match chain_of(home, crate::secret_store::tests::TEST_PASS).pop() {
        Some(record) if record.event_kind == "PASSPHRASE_CHANGED" => {
            crate::persist::atomic_write(path, bytes)
        }
        _ => Err(WriteError::Unchanged(std::io::Error::other(
            "the change is not on disk",
        ))),
    }
}

/// In a pipe `passphrase change --confirm` replaces the hull for the passphrase: the new one opens
/// the root file to the same master key, the old one does not, and the hull for the recovery key
/// keeps every byte. The record of the change is on the disk before the file is replaced. Fixture
/// trap: the writer replaces the file only behind the record on the disk. The hull for the
/// passphrase is in the bytes from 5 up to 61, the one for the recovery key in those from 61 up
/// to 117.
#[test]
fn a_passphrase_change_books_the_change_before_it_replaces_the_key_root_file() {
    let dir = changeable_home();
    let home = dir.path();
    let key_before =
        crate::cli::test_helpers::derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = change_in(
        home,
        change_reader,
        false,
        writer_after_the_record,
        CONFIRMED,
    );

    assert_eq!((code, lines), (0, vec![on_stdout(CHANGED)]));
    assert!(
        !opens(home, crate::secret_store::tests::TEST_PASS),
        "the old passphrase opens nothing"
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
    assert_ne!(
        root_after[5..61],
        root_before[5..61],
        "the passphrase hull is new"
    );
    let chain = chain_of(home, NEW_PASS);
    assert_eq!(
        chain.len(),
        records_before + 1,
        "exactly the record of the change"
    );
    let operator = operator(home);
    assert_eq!(
        fields(chain.last().expect("the chain carries records")),
        [
            "PASSPHRASE_CHANGED",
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
/// with the reason, and behind the change the chain has its failure with the cause.
#[test]
fn a_key_root_file_that_stays_unchanged_books_the_failure_and_keeps_the_old_passphrase() {
    let dir = changeable_home();
    let home = dir.path();
    let (root_before, _) = root_and_chain(home);
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = change_in(home, change_reader, false, failing_writer, CONFIRMED);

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
        "the change and its failure"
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
                "PASSPHRASE_CHANGED",
                "passphrase",
                op,
                "none",
                "",
                "",
                "",
                ""
            ],
            [
                "PASSPHRASE_CHANGE_FAILED",
                "passphrase",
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

/// If the root file is replaced but its directory is not synced, the new passphrase applies: exit 1
/// with the reason and the hint to run the change again; the chain has only the change.
#[test]
fn a_key_root_file_replaced_without_a_directory_sync_names_the_new_passphrase() {
    let dir = changeable_home();
    let home = dir.path();
    let records_before = chain_of(home, crate::secret_store::tests::TEST_PASS).len();

    let (code, lines) = change_in(home, change_reader, false, replacing_writer, CONFIRMED);

    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr("error: key_root.bin replaced, directory sync failed: injected"),
                on_stderr(
                    "hint:  the new passphrase applies - after a power loss the old one can \
                     apply again, so run 'gateway passphrase change' again"
                ),
            ]
        )
    );
    assert!(opens(home, NEW_PASS), "the new passphrase applies");
    let chain = chain_of(home, NEW_PASS);
    assert_eq!(chain.len(), records_before + 1, "the change and no failure");
    assert_eq!(
        chain.last().map(|r| r.event_kind.as_str()),
        Some("PASSPHRASE_CHANGED")
    );
}

/// Without a terminal and without `--confirm` the change ends before any input and any lock: exit 1
/// with the demand for the switch; root file and chain keep every byte, and there is no new entry
/// in the home.
#[test]
fn a_passphrase_change_without_a_terminal_needs_confirm_before_any_input() {
    let dir = changeable_home();
    let home = dir.path();
    let names_before = crate::test_support::entry_names(home);
    let before = root_and_chain(home);

    let (code, lines) = change_in(
        home,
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
                "error: gateway passphrase change requires --confirm in non-interactive mode"
            )]
        )
    );
    assert_eq!(crate::test_support::entry_names(home), names_before);
    assert_eq!(root_and_chain(home), before);
}

/// If the current passphrase does not open the root file, nothing changes: in a pipe after one try,
/// at a terminal after three, each with the message about it; the command never asks for the new
/// one.
#[test]
fn a_wrong_current_passphrase_changes_nothing_after_one_attempt_in_a_pipe_and_three_at_a_terminal()
{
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

        let (code, lines) = change_in(home, wrong_reader, is_tty, unreached_writer, CONFIRMED);

        let expected: Vec<_> = std::iter::repeat_with(|| on_stderr(DOES_NOT_OPEN))
            .take(attempts)
            .collect();
        assert_eq!((code, lines), (1, expected), "terminal {is_tty}");
        assert_eq!(root_and_chain(home), before, "terminal {is_tty}");
    }
}

/// A current passphrase that breaks a rule counts as a try: at a terminal three, each with the
/// rule. An error while reading ends the command at once.
#[test]
fn a_current_passphrase_against_a_rule_counts_as_an_attempt_and_a_read_error_ends_at_once() {
    fn short_reader(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Err(SecretStoreError::PassphraseRejected(
            crate::secret_store::PassphraseRule::TooShort,
        ))
    }
    fn broken_reader(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Err(SecretStoreError::Io("read stdin: injected".to_string()))
    }
    let read_error = format!(
        "error: {}",
        SecretStoreError::Io("read stdin: injected".to_string())
    );
    for (reader, expected) in [
        (
            short_reader as crate::cli::PassphraseReader,
            vec![on_stderr("error: passphrase too short (minimum 15 characters)"); 3],
        ),
        (broken_reader, vec![on_stderr(&read_error)]),
    ] {
        let dir = changeable_home();
        let home = dir.path();
        let before = root_and_chain(home);

        let (code, lines) = change_in(home, reader, true, unreached_writer, CONFIRMED);

        assert_eq!((code, lines), (1, expected));
        assert_eq!(root_and_chain(home), before);
    }
}

/// The current passphrase is checked against the root file that is there under the lock, not
/// against the one of the check of the home before: if the file is another one by then, the earlier
/// passphrase opens nothing: exit 1, and the other file stays. Fixture trap: the home is checked
/// before the file is swapped; the other file has a master key of its own under another passphrase.
#[test]
fn the_current_passphrase_is_checked_against_the_key_root_file_under_the_lock() {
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

    let (code, lines) = change_on(
        &home,
        change_reader,
        RandomSource::os(),
        false,
        unreached_writer,
        CONFIRMED,
    );

    assert_eq!((code, lines), (1, vec![on_stderr(DOES_NOT_OPEN)]));
    assert_eq!(root_and_chain(path), before);
}

/// If the new passphrase is the current one, nothing changes: exit 1 with the reason, no record,
/// and the file stays.
#[test]
fn a_new_passphrase_equal_to_the_current_one_changes_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);

    let (code, lines) = change_in(
        home,
        |_| Ok(crate::secret_store::tests::test_stable_pass()),
        false,
        unreached_writer,
        CONFIRMED,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: the new passphrase is the current one - nothing written"
            )]
        )
    );
    assert_eq!(root_and_chain(home), before);
}

/// At a terminal the change takes the new passphrase as `init` does, without a proposal: exit 0
/// with only the message, and the new one applies. Fixture trap: `--confirm` takes the place of the
/// question, which is asked only at a real terminal.
#[test]
fn a_change_at_a_terminal_takes_the_new_passphrase_without_a_proposal() {
    let dir = changeable_home();
    let home = dir.path();
    let (code, lines) = change_on(
        &measured(home),
        change_reader,
        zeros(),
        true,
        crate::persist::atomic_write,
        CONFIRMED,
    );
    assert_eq!((code, lines), (0, vec![on_stdout(CHANGED)]));
    assert!(opens(home, NEW_PASS), "the new passphrase applies");
}

/// A weak new passphrase changes nothing, at a terminal and in a pipe: exit 1 with only the reason,
/// no record, and the file stays. Fixture trap: `manchesterunited` is in the list,
/// `abcdefghijklmno` is a sequence.
#[test]
fn a_weak_new_passphrase_changes_nothing() {
    fn listed(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        match prompt {
            "Passphrase: " => Ok(crate::secret_store::tests::test_stable_pass()),
            _ => Ok(stable(b"manchesterunited")),
        }
    }
    fn sequence(prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        match prompt {
            "Passphrase: " => Ok(crate::secret_store::tests::test_stable_pass()),
            _ => Ok(stable(b"abcdefghijklmno")),
        }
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
            let (code, lines) = change_in(home, read_pass, is_tty, unreached_writer, CONFIRMED);
            assert_eq!(
                (code, lines),
                (1, vec![on_stderr(refusal)]),
                "{refusal} at a terminal: {is_tty}"
            );
            assert_eq!(root_and_chain(home), before, "{refusal}");
        }
    }
}

/// If `gateway.lock` cannot be opened, the change ends before any input: exit 1 with the reason,
/// and root file and chain stay. Fixture trap: there is a directory in the place of `gateway.lock`.
#[test]
fn a_gateway_lock_that_does_not_open_ends_the_change_before_any_input() {
    let dir = changeable_home();
    let home = dir.path();
    std::fs::create_dir(home.join("gateway.lock")).expect("fixture: a directory at the lock");
    let before = root_and_chain(home);

    let (code, lines) = change_in(
        home,
        |_| panic!("fixture: no input without the lock"),
        false,
        unreached_writer,
        CONFIRMED,
    );

    let refusal = format!(
        "error: cannot open gateway.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(root_and_chain(home), before);
}

/// If the root file cannot be read under the lock, the change ends before any input with the
/// diagnosis; nothing changes. Fixture trap: the home is checked before the file gets the
/// mode 0644.
#[test]
fn a_key_root_file_unreadable_under_the_lock_ends_the_change_before_any_input() {
    use std::os::unix::fs::PermissionsExt;
    let dir = changeable_home();
    let path = dir.path();
    let home = measured(path);
    std::fs::set_permissions(
        path.join(KEY_ROOT_FILE),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("fixture: chmod 0644");
    let before = root_and_chain(path);

    let (code, lines) = change_on(
        &home,
        |_| panic!("fixture: no input without the key root file"),
        RandomSource::os(),
        false,
        unreached_writer,
        CONFIRMED,
    );

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(
                "error: key_root.bin file has permissions 0644, expected 0600"
            )]
        )
    );
    assert_eq!(root_and_chain(path), before);
}

/// Without randomness there is no new hull: exit 1 with the reason, and nothing changes.
#[test]
fn a_change_without_randomness_seals_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);

    let (code, lines) = change_on(
        &measured(home),
        change_reader,
        crate::test_support::failing_random(),
        false,
        unreached_writer,
        CONFIRMED,
    );

    let refusal = format!(
        "error: random source: {}",
        crate::test_support::random_failure()
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(root_and_chain(home), before);
}

/// If the audit lock cannot be taken, the change writes nothing: exit 1 with the reason.
/// Fixture trap: there is a directory in the place of `audit.json.lock`.
#[test]
fn an_audit_lock_that_does_not_open_writes_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    std::fs::create_dir(home.join("audit.json.lock"))
        .expect("fixture: a directory at the audit lock");
    let before = root_and_chain(home);

    let (code, lines) = change_in(home, change_reader, false, unreached_writer, CONFIRMED);

    let refusal = format!(
        "error: audit lock: I/O error: cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(root_and_chain(home), before);
}

/// If the chain does not load, the change writes nothing: exit 1 with the reason. Fixture trap: the
/// chain is emptied, and its tail anchor names the state before that; the check of the home does
/// not read the chain.
#[test]
fn a_chain_that_does_not_load_writes_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    std::fs::write(home.join(AUDIT_FILE), b"").expect("fixture: empty the chain");
    let key =
        crate::cli::test_helpers::derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    let load_error = AuditLock::acquire_blocking(&home.join(AUDIT_FILE))
        .expect("fixture: the audit lock")
        .load(&key)
        .err()
        .expect("fixture: the emptied chain does not load")
        .to_string();
    let before = root_and_chain(home);

    let (code, lines) = change_in(home, change_reader, false, unreached_writer, CONFIRMED);

    let refusal = format!("error: audit load: {load_error}");
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(root_and_chain(home), before);
}

/// If saving the record of the change does not complete, the root file stays: exit 1 with the
/// reason and the statement that the passphrase is unchanged. Fixture trap: the home is checked
/// before it can no longer be synced; the chain is in the file after that.
#[test]
fn a_change_whose_record_is_not_saved_keeps_the_key_root_file() {
    let dir = changeable_home();
    let path = dir.path();
    let home = measured(path);
    let (root_before, _) = root_and_chain(path);

    let (code, lines) = crate::test_support::with_unsyncable_dir(path, || {
        change_on(
            &home,
            change_reader,
            RandomSource::os(),
            false,
            unreached_writer,
            CONFIRMED,
        )
    });

    let refusal = format!(
        "error: cannot save PASSPHRASE_CHANGED: audit chain written, not completed: I/O error: \
         fsync dir failed: {} - the passphrase is unchanged",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!((code, lines), (1, vec![on_stderr(&refusal)]));
    assert_eq!(
        root_and_chain(path).0,
        root_before,
        "the key root file stays"
    );
}

/// If replacing the root file fails and that failure cannot be booked either, the change warns of
/// the record that had no effect and names the reason; the root file stays. Fixture trap: before it
/// fails, the writer takes away the permission without which the home cannot be synced; the cell
/// gives it back after that.
#[test]
fn a_failure_that_cannot_be_booked_warns_of_the_record_without_effect() {
    fn failing_writer_that_blocks_the_chain(path: &Path, _bytes: &[u8]) -> Result<(), WriteError> {
        use std::os::unix::fs::PermissionsExt;
        let home = path
            .parent()
            .expect("fixture: the key root file lies in the home");
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o300))
            .expect("fixture: write and search only");
        Err(WriteError::Unchanged(std::io::Error::other("injected")))
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = changeable_home();
    let home = dir.path();
    let (root_before, _) = root_and_chain(home);

    let (code, lines) = change_in(
        home,
        change_reader,
        false,
        failing_writer_that_blocks_the_chain,
        CONFIRMED,
    );
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");

    let warning = format!(
        "warning: the audit chain records a change that did not take place: cannot save \
         PASSPHRASE_CHANGE_FAILED: audit chain written, not completed: I/O error: fsync dir \
         failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(&warning),
                on_stderr(
                    "error: cannot replace key_root.bin: injected - the passphrase is unchanged"
                ),
            ]
        )
    );
    assert_eq!(
        root_and_chain(home).0,
        root_before,
        "the key root file stays"
    );
}

/// If a running daemon does not stop, the change ends before any write: exit 1 with the answer of
/// the daemon, its PID and the way to end it all the same; root file and chain keep every byte.
/// Fixture trap: the fake daemon ([`fake_daemon_that_refuses_to_stop`]) runs in the test process,
/// so the PID in the message is that of the test.
#[test]
fn a_daemon_that_does_not_stop_ends_the_change_before_any_write() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);
    let fake = fake_daemon_that_refuses_to_stop(home);

    let (code, lines) = change_in(home, change_reader, false, unreached_writer, CONFIRMED);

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

/// If the chain does not take the record, the error names its kind and the cause, and nothing of it
/// is on the disk. Fixture trap: only the counter of the chain is put to the end of the reserve; a
/// chain of that size would have about 100 MiB on the disk.
#[test]
fn a_record_the_chain_refuses_names_its_kind_and_reaches_no_disk() {
    let dir = changeable_home();
    let home = dir.path();
    let before = root_and_chain(home);
    let key =
        crate::cli::test_helpers::derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    let mut lock =
        AuditLock::acquire_blocking(&home.join(AUDIT_FILE)).expect("fixture: the audit lock");
    let mut chain = lock.load(&key).expect("fixture: the chain loads");
    chain.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let mut ledger = ChangeLedger::of(chain, home.join(AUDIT_FILE), PASSPHRASE_HULL.action);

    assert_eq!(
        ledger.book(crate::audit::EventKind::PassphraseChanged, ""),
        Err(
            "cannot append PASSPHRASE_CHANGED: audit runtime cap reached, run 'gateway audit rotate'"
                .to_string()
        )
    );
    assert_eq!(root_and_chain(home), before);
}
