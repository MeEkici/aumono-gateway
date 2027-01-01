//! What comes before every change by `add`, `remove` and `pin`: the rule for names, `gateway.lock`,
//! the lock of the audit and the passphrase with its tries.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod unlock`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// Without a terminal there is ONE try for the passphrase: after a wrong one the next line on
/// stdin, the API key, must NOT be read as a second try.
/// Fixture trap: the wrong passphrase needs at least 15 characters, or its length would be refused
/// before the hull of the root file.
#[test]
fn e2e_b2_wrong_passphrase_noninteractive_single_attempt() {
    let passphrase = "b2-confirm-wrongpass-base";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["init"],
        &crate::cli::test_helpers::init_stdin_for(passphrase),
    );
    assert_eq!(code, 0, "init: {stderr}");
    crate::cli::test_helpers::e2e_confirm_policy(d, passphrase);

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        "a-wrong-passphrase-b2-long\nsk-b2-line-of-the-key\n",
    );
    assert_eq!(code, 1, "wrong passphrase must fail: {stderr}");
    assert_eq!(
        stderr.matches("does not open with this passphrase").count(),
        1,
        "without a TTY there must be EXACTLY ONE try: the line of the key is no second passphrase: \
         {stderr}"
    );
}

/// If somebody else holds the lock of the audit, `gateway add` ends when it checks the passphrase
/// and says so.
#[test]
fn e2e_add_names_an_audit_lock_held_by_another_process() {
    let passphrase = "b2-held-lock-add-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["init"],
        &crate::cli::test_helpers::init_stdin_for(passphrase),
    );
    assert_eq!(code, 0, "init: {stderr}");
    crate::cli::test_helpers::e2e_confirm_policy(d, passphrase);
    let _guard = crate::audit::AuditLock::try_acquire(&d.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the test takes the audit lock first");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{passphrase}\nsk-held-lock-add-key\n"),
    );

    assert_eq!(code, 1, "a held audit lock stops add: {stderr}");
    assert!(
        stderr.contains(crate::cli::test_helpers::LOCK_HELD_LINES),
        "{stderr}"
    );
}

/// If somebody else holds the lock of the audit, `gateway remove` ends when it checks the
/// passphrase and says so.
#[test]
fn e2e_remove_names_an_audit_lock_held_by_another_process() {
    let passphrase = "b2-held-lock-remove-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["init"],
        &crate::cli::test_helpers::init_stdin_for(passphrase),
    );
    assert_eq!(code, 0, "init: {stderr}");
    crate::cli::test_helpers::e2e_confirm_policy(d, passphrase);
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{passphrase}\nsk-held-lock-remove-key\n"),
    );
    assert_eq!(code, 0, "fixture: add: {stderr}");
    let _guard = crate::audit::AuditLock::try_acquire(&d.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the test takes the audit lock first");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["remove", "anthropic", "--confirm"],
        &format!("{passphrase}\n"),
    );

    assert_eq!(code, 1, "a held audit lock stops remove: {stderr}");
    assert!(
        stderr.contains(crate::cli::test_helpers::LOCK_HELD_LINES),
        "{stderr}"
    );
}

/// SECRET_STORE_SPEC §9.3 and §13 #36: in `cli_provider.rs::unlock_provider_change`, which `add`
/// and `remove` use, a passphrase that is too short (`PassphraseRule::TooShort`) can be typed again
/// like one that does not open the hull of the root file.
///
/// ⛔ Fixture: the input has the order of the questions at a terminal: going online, allowing the
/// host, THEN the passphrases, THEN the API key.
#[test]
fn add_short_passphrase_retries_at_tty() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\nabcdefghijklmn\n{pass}\nsk-retry-key\n"),
    );
    assert_line(&stderr, TOO_SHORT);
    assert_eq!(
        code, 0,
        "TTY: after the passphrase that is too short phase B MUST make a second try (§9.3 max 3); \
         stderr: {stderr}"
    );

    // No passphrase is in the output (I-8).
    assert!(
        !stderr.contains(pass) && !stderr.contains("abcdefghijklmn"),
        "passphrases must never be in the output"
    );

    // The API key is in the store.
    let (code, listed, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after the add with a retry: {stderr}");
    assert_eq!(
        listed.lines().count(),
        1,
        "exactly the one key of the provider from the retry: {listed}"
    );
}

/// Whichever rule a passphrase breaks, it can be typed again before a change: three tries at a
/// terminal and one with a pipe. The line after that is still there for the next read.
/// FIXTURE TRAP: on stdin a line breaks `TooLong` only because NFC makes it longer (U+0958), since
/// a raw line above 4096 bytes is refused by the reader already, as an error of the read.
#[test]
fn every_rule_of_the_passphrase_is_retried_when_unlocking_a_change() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "FIXTURE: init: {stderr}");
    let uid = crate::cli_util::process_uid();
    let verified = crate::cli_util::VerifiedHome::check(crate::cli::test_helpers::abs(d), uid)
        .expect("FIXTURE: the home passes the gate");
    let home = crate::cli_util::examine_initialization(&verified)
        .and_then(crate::cli_util::Initialization::into_initialized)
        .expect("FIXTURE: the home is initialized");
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let too_short = b"short".to_vec();
    let too_long = "\u{0958}".repeat(683).into_bytes();
    let unassigned = "fifteen-ascii-ok\u{0378}".as_bytes().to_vec();
    let not_utf8 = vec![0xFF; 20];
    let runs = [
        (true, vec![&too_short, &too_long, &too_short]),
        (true, vec![&unassigned, &not_utf8, &too_short]),
        (false, vec![&unassigned]),
    ];
    for (is_tty, lines) in runs {
        let mut input = Vec::new();
        for line in &lines {
            input.extend_from_slice(line);
            input.push(b'\n');
        }
        input.extend_from_slice(b"sentinel\n");
        let (refused, next) = crate::test_support::with_stdin(&input, || {
            let unlocked = super::unlock_provider_change(home.rooted(), "{}", &audit_path, is_tty);
            (
                matches!(unlocked, Err(1)),
                crate::secret_store::read_stdin_line(),
            )
        });
        assert!(refused, "terminal {is_tty}: the change stays locked");
        assert_eq!(
            &next.expect("the line after the attempts")[..],
            b"sentinel",
            "terminal {is_tty}: every attempt read one line, no more"
        );
    }
}

/// At a terminal a wrong passphrase, which does not open the hull of the root file, HAS to be
/// followed by a second try (SECRET_STORE_SPEC §9.3), and with the right one that HAS to succeed,
/// also with a rotated chain, whose pivot has a seq greater than 0. For the message with a pipe see
/// `cli_hmac_chain_tests.rs::e2e_rotated_audit_wrong_passphrase_is_not_reported_as_tampering`.
///
/// ⛔ Fixture: the input has the order of the questions at a terminal: going online, allowing the
/// host, THEN the passphrases, THEN the API key. The wrong passphrase needs at least 15 characters,
/// or its length would be refused before the hull.
#[test]
fn add_wrong_passphrase_after_rotation_retries_at_tty() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let wrong = "definitely-not-the-passphrase";
    assert_ne!(wrong, pass);

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["audit", "rotate"], &format!("{pass}\n"));
    assert_eq!(code, 0, "precondition: rotate must succeed: {stderr}");
    // The fixture asserts that the live file begins with the pivot, whose seq is greater than 0.
    let live = std::fs::read_to_string(d.join(crate::cli_util::AUDIT_FILE)).expect("live audit");
    let first: serde_json::Value =
        serde_json::from_str(live.lines().next().expect("Pivot")).expect("the pivot is JSON");
    assert!(
        first["seq"].as_u64().expect("the pivot has seq") > 0,
        "fixture: after the rotation the live file MUST begin at seq > 0"
    );

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{wrong}\n{pass}\nsk-retry-key\n"),
    );
    assert_eq!(
        stderr
            .matches("error: key_root.bin does not open with this passphrase")
            .count(),
        1,
        "try 1 MUST visibly be rejected as an error of the passphrase (EXACTLY once): {stderr}"
    );
    assert!(
        !stderr.contains("TAMPERING"),
        "the chain is intact, only the passphrase was wrong: {stderr}"
    );
    assert_eq!(
        code, 0,
        "TTY: after the wrong passphrase a second try MUST run and succeed: {stderr}"
    );
    // No passphrase is in the output (I-8).
    assert!(
        !stderr.contains(pass) && !stderr.contains(wrong),
        "passphrases must never be in the output"
    );

    // The API key is in the store.
    let (code, listed, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after the add with a retry: {stderr}");
    assert_eq!(
        listed.lines().count(),
        1,
        "exactly the one key of the provider from the retry: {listed}"
    );
}

/// If the passphrase is RIGHT, so it opens the hull of the root file, and the HMAC of the FIRST
/// record is changed, `add` HAS to end AT ONCE, also at a terminal: there is no second try, the
/// message about the altered chain comes EXACTLY once, and the passphrase is not named as the
/// cause.
#[test]
fn add_first_record_hmac_tamper_at_tty_aborts_without_retry() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    assert!(
        audit_path
            .with_file_name(crate::audit::AUDIT_ANCHOR_FILE)
            .exists(),
        "fixture: the anchor MUST be there after init"
    );
    crate::cli::test_helpers::flip_record_hmac_hex_digit(&audit_path, 0);

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{pass}\n{pass}\nsk-never-stored\n"),
    );
    assert_eq!(
        code, 1,
        "the changed chain MUST abort the operation: {stderr}"
    );
    assert_eq!(
        stderr
            .matches("\nerror: audit: HMAC mismatch at seq 0 - first record checked, chain hashes are intact: the chain was altered from this record on, or it is not the chain of this home\n")
            .count(),
        1,
        "EXACTLY one message: a second try would be a retry on a manipulation: {stderr}"
    );
    assert!(
        !stderr.contains("does not open with this passphrase"),
        "the passphrase is proven right and must not be named: {stderr}"
    );
    assert!(
        !stderr.contains(pass),
        "passphrases must never be in the output"
    );
}

/// With a pipe `add` has ONE try, and the message comes EXACTLY once: another try would read the
/// next line on stdin as a passphrase and print it again.
#[test]
fn add_short_passphrase_no_retry_in_pipe() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    // Line 1 is the passphrase that is too short. Line 2 would be the API key and must NOT be
    // read.
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        "abcdefghijklmn\nsk-never-read\n",
    );
    assert_ne!(code, 0, "without a TTY the failed try ends the command");
    assert_eq!(
        stderr.matches("passphrase too short").count(),
        1,
        "EXACTLY one message: a second one would mean that the flow went on unverified; got: \
         {stderr}"
    );
    // NOTHING comes after the refusal, so the command did not go on and end later with ANOTHER
    // message.
    assert_eq!(
        stderr.lines().last(),
        Some(TOO_SHORT),
        "the refusal MUST be the last thing: more output would mean that the flow went on after \
         phase B; got: {stderr}"
    );
}

/// The same for `remove`.
#[test]
fn remove_short_passphrase_no_retry_in_pipe() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{pass}\nsk-in-use\n"),
    );
    assert_eq!(code, 0, "precondition: add must go through: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["remove", "anthropic", "--confirm"],
        "abcdefghijklmn\n",
    );
    assert_ne!(code, 0, "without a TTY the failed try ends the command");
    assert_eq!(
        stderr.matches("passphrase too short").count(),
        1,
        "EXACTLY one message; got: {stderr}"
    );
    // NOTHING comes after the refusal.
    assert_eq!(
        stderr.lines().last(),
        Some(TOO_SHORT),
        "the refusal MUST be the last thing; got: {stderr}"
    );
}

/// At a terminal `remove` too asks again after a passphrase that is too short.
#[test]
fn remove_short_passphrase_retries_at_tty() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let d = dir.path();
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{pass}\nsk-remove-retry\n"),
    );
    assert_eq!(code, 0, "precondition: add must go through: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["remove", "anthropic"],
        &format!("y\nabcdefghijklmn\n{pass}\n"),
    );
    assert_line(&stderr, TOO_SHORT);
    assert_eq!(
        code, 0,
        "TTY: after the passphrase that is too short phase B MUST make a second try; stderr: \
         {stderr}"
    );

    // No passphrase is in the output (I-8).
    assert!(
        !stderr.contains(pass) && !stderr.contains("abcdefghijklmn"),
        "passphrases must never be in the output"
    );

    // The key of the provider is gone.
    let (code, listed, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(
        code, 0,
        "secret list after the remove with a retry: {stderr}"
    );
    assert_eq!(
        listed.lines().count(),
        0,
        "the run with the retry MUST have deleted the secret: {listed}"
    );
}

/// `add` and `remove` check the name BEFORE they take a lock or touch a file: in a home that is set
/// up but has no chain, no policy and no secret store, the rule for names is the only line, and
/// there is none about a file.
#[test]
fn e2e_add_and_remove_reject_an_invalid_name_before_any_file() {
    let rule = match crate::config::ProviderName::parse("Bad_Name") {
        Err(e) => e.to_string(),
        Ok(_) => panic!("fixture: Bad_Name breaks the name rule"),
    };
    for cmd in ["add", "remove"] {
        let dir = crate::cli::test_helpers::private_tempdir();
        crate::cli::test_helpers::write_init_files(dir.path());
        let (code, _, stderr) =
            crate::cli::test_helpers::run_cli(dir.path(), &[cmd, "Bad_Name", "--confirm"], "");
        assert_eq!(
            (code, stderr),
            (1, format!("error: {rule}\n")),
            "{cmd}: the name rule is the only diagnosis"
        );
    }
}

/// `acquire_gateway_lock_blocking` waits: it does not return while somebody else holds
/// `gateway.lock`, and it returns `Ok` as soon as the lock is free. The holder is ANOTHER
/// descriptor of the same file, since `flock` counts for each descriptor, also within one process.
///
/// ⛔ While the holder is there, the channel stays empty for 300 ms, with `Timeout` and not
/// `Disconnected`, which a worker that has crashed would give. After `drop(held)` the worker sends
/// `Ok` within 5 s. A function that did not wait would return AT ONCE with an `Err`.
#[test]
fn acquire_gateway_lock_blocking_waits_for_the_holder_and_proceeds_after_release() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path().to_path_buf();
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(d.join("gateway.lock"))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_dir = d.clone();
    let worker = std::thread::spawn(move || {
        let outcome = super::acquire_gateway_lock_blocking(&worker_dir).map(|_lock| ());
        tx.send(outcome).expect("the cell waits");
    });
    assert!(
        matches!(
            rx.recv_timeout(std::time::Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "the waiting call must not return as long as the holder has the lock"
    );
    drop(held);
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("after the release the call returns");
    worker.join().expect("worker thread");
    assert_eq!(
        outcome,
        Ok(()),
        "the call holds the lock as soon as it is free"
    );
}

/// The wait for the lock announces itself exactly once, before it begins and only if somebody else
/// holds the lock; if the lock is free, it says nothing. The holder is another descriptor of the
/// same file, as in the cell before.
/// Fixture: the cell frees the lock only after the announcement, so the order depends on no clock;
/// only the wait itself is measured for 300 ms.
#[test]
fn the_waiting_grip_announces_itself_once_before_it_waits_and_a_free_grip_stays_silent() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path().to_path_buf();

    let mut said = 0;
    let free = super::gateway_lock::wait_for_gateway_lock_in_a_cell(&d, || said += 1).map(drop);
    assert_eq!((free, said), (Ok(()), 0), "a free lock: no message");

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(d.join("gateway.lock"))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");

    let (announce, announced) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_dir = d.clone();
    let worker = std::thread::spawn(move || {
        let outcome = super::gateway_lock::wait_for_gateway_lock_in_a_cell(&worker_dir, || {
            announce.send(()).expect("the cell waits for the report");
        })
        .map(|_lock| ());
        tx.send(outcome).expect("the cell waits");
    });
    announced
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the call reports as soon as it finds the lock held");
    assert!(
        matches!(
            rx.recv_timeout(std::time::Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "after the message the call waits as long as the holder has the lock"
    );
    drop(held);
    let outcome = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("after the release the call returns");
    worker.join().expect("worker thread");
    assert_eq!(
        outcome,
        Ok(()),
        "the call holds the lock as soon as it is free"
    );
    assert!(
        matches!(
            announced.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ),
        "exactly one message"
    );
}

/// Both ways to take `gateway.lock` refuse at once what is no regular file in its place, and name
/// it; where a symlink leads, nothing appears and nothing changes. The way that waits does not say
/// that somebody else holds the lock.
/// Fixture trap: an open that waits at a FIFO never returns; `without_hanging` ends the cell then.
#[test]
fn both_ways_to_the_gateway_lock_refuse_what_is_no_regular_file() {
    use crate::persist::tests::{beside, no_regular_file, without_hanging, NO_REGULAR_FILES};
    for (what, put) in NO_REGULAR_FILES {
        for waits in [false, true] {
            let dir = crate::test_support::tempdir().unwrap();
            let home = dir.path().to_path_buf();
            let lock_path = home.join("gateway.lock");
            put(&lock_path);
            let target_before = std::fs::read(beside(&lock_path)).ok();

            let refused = without_hanging(what, move || {
                if waits {
                    super::gateway_lock::wait_for_gateway_lock_in_a_cell(&home, || {
                        panic!("nobody holds the lock")
                    })
                    .map(drop)
                } else {
                    super::try_acquire_gateway_lock(&home).map(drop)
                }
            });

            let reason = no_regular_file(&lock_path);
            assert_eq!(
                refused,
                Err(format!("cannot open gateway.lock: {reason}")),
                "{what}, waits: {waits}"
            );
            assert_eq!(
                std::fs::read(beside(&lock_path)).ok(),
                target_before,
                "{what}, waits: {waits}: the target of a symlink stays"
            );
        }
    }
}

/// `gateway add` waits while somebody else holds `gateway.lock` and says so in its first line. It
/// reads config and policy only after that, holds the lock while it asks for the passphrase, and
/// then adds the provider.
#[test]
fn e2e_add_waits_for_the_gateway_lock_reads_after_it_and_holds_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");

    let (held, (code, stdout, stderr)) = crate::test_support::run_cli_pty_behind_the_gateway_lock(
        d,
        &["add", "anthropic", "--confirm"],
        "Passphrase: ",
        &format!("{pass}\nsk-lock-wait-key\n"),
    );

    assert!(held, "add holds gateway.lock at the passphrase: {stderr}");
    assert_eq!(
        stderr.lines().next(),
        Some(crate::test_support::LOCK_WAIT_NOTICE),
        "{stderr}"
    );
    assert_eq!(
        (code, stdout.as_str(), last_lines(&stderr, 2)),
        (
            0,
            "",
            vec![
                "provider 'anthropic' added.",
                "start daemon with: gateway start",
            ]
        ),
        "{stderr}"
    );
}

/// `gateway remove` waits while somebody else holds `gateway.lock` and says so in its first line.
/// It reads config and policy only after that and holds the lock at its question; Enter alone, the
/// default of the question, ends it without a change to a file.
/// Fixture trap: the three empty lines after it would end a command that went on to the passphrase,
/// so such a command fails the cell and does not hang.
#[test]
fn e2e_remove_waits_for_the_gateway_lock_reads_after_it_and_holds_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, policy, _cap_ai, _cap_egress) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy);
    let before = config_policy_and_chain(d);

    let (held, (code, stdout, stderr)) = crate::test_support::run_cli_pty_behind_the_gateway_lock(
        d,
        &["remove", "anthropic"],
        "Remove provider 'anthropic'? [y/N] ",
        "\n\n\n\n",
    );

    assert!(held, "remove holds gateway.lock at its question: {stderr}");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    let first = format!(
        "{}\nProvider 'anthropic':\n",
        crate::test_support::LOCK_WAIT_NOTICE
    );
    assert!(
        stderr.starts_with(&first)
            && stderr.ends_with("\nRemove provider 'anthropic'? [y/N] aborted.\n"),
        "{stderr}"
    );
    assert_eq!(config_policy_and_chain(d), before);
}

/// `gateway pin` waits while somebody else holds `gateway.lock` and says so in its first line. It
/// reads the policy only after that and holds the lock while it asks for the passphrase; three
/// empty inputs end it without a change to a file.
/// Fixture: the host is under `.invalid`, so the command would reach nobody if it got past the
/// passphrase.
#[test]
fn e2e_pin_waits_for_the_gateway_lock_reads_after_it_and_holds_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, mut policy, _cap_ai, _cap_egress) = apply_add_mutations(d, "anthropic");
    let entry = policy
        .network
        .allowlist
        .iter_mut()
        .find(|entry| entry.id == "allow_anthropic")
        .expect("fixture: the entry of anthropic");
    entry.host = "pin-lock.invalid".to_string();
    crate::test_support::assert_reserved_host(&entry.host);
    write_policy(d, &policy);
    let before = config_policy_and_chain(d);

    let (held, (code, stdout, stderr)) = crate::test_support::run_cli_pty_behind_the_gateway_lock(
        d,
        &["pin", "anthropic"],
        "Passphrase: ",
        "\n\n\n",
    );

    assert!(held, "pin holds gateway.lock at the passphrase: {stderr}");
    let attempts = "Passphrase: \nhint:  no passphrase provided (empty input)\nerror: passphrase \
                    too short (minimum 15 characters)\n"
        .repeat(3);
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!("{}\n{attempts}", crate::test_support::LOCK_WAIT_NOTICE)
        )
    );
    assert_eq!(config_policy_and_chain(d), before);
}

/// If `gateway.lock` cannot be opened, `add`, `remove` and `pin` end with exit 1 and the reason on
/// stderr before they change a file.
#[test]
fn e2e_add_remove_and_pin_end_with_exit_1_when_the_gateway_lock_does_not_open() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    std::fs::create_dir(d.join("gateway.lock")).expect("fixture: the lock as a directory");
    let before = config_policy_and_chain(d);
    let refused = (
        1,
        String::new(),
        format!(
            "error: cannot open gateway.lock: {}\n",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        ),
    );

    let mut seen = Vec::new();
    for args in [
        ["add", "anthropic", "--confirm"],
        ["remove", "anthropic", "--confirm"],
    ] {
        let outcome = crate::cli::test_helpers::run_cli(d, &args, "");
        seen.push((outcome, config_policy_and_chain(d) == before));
    }
    let outcome = crate::cli::test_helpers::run_cli_pty(d, &["pin", "anthropic"], "");
    seen.push((outcome, config_policy_and_chain(d) == before));

    assert_eq!(seen, vec![(refused, true); 3]);
}
