//! `gateway start` with the built program: a state of the kill switch that is behind or ahead of
//! the chain, contradicts it or is not genuine; and `gateway.lock`: the start waits for it and says
//! so, and of two starts one runs.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod start`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

// -- A state that does not fit the chain at the start --

/// The command that the start names as the remedy.
const ON: &[&str] = &["kill-switch", "on"];

/// Switching off, without a question.
const OFF: &[&str] = &["kill-switch", "off", "--confirm"];

/// The start in `home` ends with exit 1 and the line `refusal`; after `remedy` it comes up and ends
/// with `gateway stop`. The messages of the cell name `case`.
fn the_start_refuses_until_the_remedy_ran(
    home: &std::path::Path,
    pass: &str,
    refusal: &str,
    remedy: &[&str],
    case: &str,
) {
    let refused = crate::cli::test_helpers::run_cli_within(
        home,
        &["start"],
        &format!("{pass}\n"),
        std::time::Duration::from_secs(120),
    );
    let (code, _, stderr) = refused.unwrap_or_else(|| panic!("{case}: the start ends"));
    assert_eq!(code, 1, "{case}: the start refuses: {stderr}");
    assert!(
        stderr.lines().any(|line| line == refusal),
        "{case}: the refusal names the remedy: {stderr}"
    );

    let (code, _, stderr) = run_cli(home, remedy, &format!("{pass}\n"));
    assert_eq!(code, 0, "{case}: the remedy: {stderr}");

    let (_daemon, reaper) = start_daemon_for_test(home);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "{case}: stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{case}: {status:?}");
}

/// If the signed state file is older than the chain, the start ends and names
/// `gateway kill-switch on`; after that it comes up. The named way works with and without the
/// intent of the toggle that a crash between the chain and the state leaves behind; with the
/// intent, `off --confirm` works too, since the recovery first restores the state from the chain.
/// Fixture trap: the state file is the signed one of `init`; a missing or damaged one would end
/// with a different message.
#[test]
fn e2e_start_names_the_remedy_for_a_state_behind_the_chain_and_the_remedy_works() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let refusal = "error: kill-switch: verification failed: kill-switch seq replay: seq=0 < \
                   last_seq=1 - state older than audit chain (state not usable - run 'gateway \
                   kill-switch on' to re-establish it)";
    for (intent, remedy) in [(false, ON), (true, ON), (true, OFF)] {
        let case = format!("intent {intent}, {remedy:?}");
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        put_the_state_of_init_beside_an_active_chain(home, pass);
        if intent {
            std::fs::write(
                home.join(crate::kill_switch::INTENT_FILE),
                r#"{"op":"kill-switch","activate":true,"audit_seq_before":1,"ks_seq":1}"#,
            )
            .expect("fixture: the intent of the change");
        }
        the_start_refuses_until_the_remedy_ran(home, pass, refusal, remedy, &case);
    }
}

/// After a reset of the chain the state file of `init` (OFF, number 0) is genuine and has the number
/// that a chain without a toggle expects, but it says nothing about the state that was lost: here
/// the switch was ON. If it lies there again, the start ends and names `gateway kill-switch on`,
/// whether the note of the reset proves the ON (`proven`) or not, and also behind a rotation; after
/// that it comes up.
/// Fixture trap: the file goes back AFTER the reset, which deletes it; the tail anchor and the
/// policy are attested before, or the start would end at one of them. The note proves the ON only
/// with the current state file at the reset, so another `on` writes one.
#[test]
fn e2e_start_refuses_the_state_of_init_after_a_reset_until_the_remedy_ran() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let refusal = "error: kill-switch: the state was lost with an earlier audit chain (state not \
                   usable - run 'gateway kill-switch on' to re-establish it)";
    let attest: [&[&str]; 2] = [
        &["audit", "reanchor", "--confirm"],
        &["policy", "confirm", "--confirm"],
    ];
    let rotate = Some(&["audit", "rotate"][..]);
    for (proven, rotation) in [(false, None), (true, None), (false, rotate)] {
        let case = format!("proven {proven}, rotation {rotation:?}");
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let state = [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE].map(|name| home.join(name));
        put_the_state_of_init_beside_an_active_chain(home, pass);
        let of_init = state
            .each_ref()
            .map(|path| std::fs::read(path).expect("fixture: the state of init reads"));
        if proven {
            let (code, _, stderr) = run_cli(home, ON, &format!("{pass}\n"));
            assert_eq!(code, 0, "fixture: {case}: kill-switch on: {stderr}");
        }
        corrupt_last_audit_record(home);
        let (code, _, stderr) = run_cli(home, &["start"], &format!("{pass}\n"));
        assert_eq!(
            code, 1,
            "fixture: {case}: the start resets the chain: {stderr}"
        );
        assert!(
            !state[0].exists(),
            "fixture: {case}: the reset deletes the state"
        );
        let previous = if proven { "true" } else { "unknown" };
        assert!(
            stderr.contains(&format!("previous state: {previous})")),
            "fixture: {case}: the note of the reset: {stderr}"
        );
        for command in attest.into_iter().chain(rotation) {
            let (code, _, stderr) = run_cli(home, command, &format!("{pass}\n"));
            assert_eq!(code, 0, "fixture: {case}: {command:?}: {stderr}");
        }
        for (path, bytes) in state.iter().zip(of_init) {
            std::fs::write(path, bytes).expect("fixture: the state of init goes back");
        }

        the_start_refuses_until_the_remedy_ran(home, pass, refusal, ON, &case);
    }
}

/// Creates the state at which the start ends because the signed state file has a toggle of the kill
/// switch that the chain does not know: the chain and the tail anchor are those from before the
/// toggle.
/// Fixture trap: the tail anchor goes back together with the chain, or the start would end at it,
/// before the kill switch.
fn leave_the_state_ahead_of_the_chain(home: &std::path::Path, pass: &str) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let chain = [AUDIT_FILE, crate::audit::AUDIT_ANCHOR_FILE].map(|name| {
        let path = home.join(name);
        let before = std::fs::read(&path).expect("fixture: the chain of init reads");
        (path, before)
    });
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{pass}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    for (path, before) in chain {
        std::fs::write(path, before).expect("fixture: the chain goes back");
    }
}

/// If the signed state file has an ON that the chain does not know, the start ends and names the
/// same remedy: `off --confirm` is blocked there, and after `kill-switch on` the start comes up.
/// Fixture trap: the state file is the signed one of the toggle; a missing or damaged one would end
/// with a different message.
#[test]
fn e2e_start_names_the_remedy_for_a_state_ahead_of_the_chain_and_the_remedy_works() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    leave_the_state_ahead_of_the_chain(home, pass);

    let (code, _, stderr) = run_cli(home, OFF, &format!("{pass}\n"));
    assert_eq!(code, 1, "`off` is blocked: {stderr}");
    assert_line(
        &stderr,
        "error: kill-switch state says active under ks_seq=1 while the audit chain records the \
         switch as INACTIVE under ks_seq=0 - deactivation is blocked",
    );
    the_start_refuses_until_the_remedy_ran(
        home,
        pass,
        "error: kill-switch: verification failed: kill-switch state/audit mismatch: seq=1 > \
         last_seq=0 - state newer than audit chain (state not usable - run 'gateway kill-switch \
         on' to re-establish it)",
        ON,
        "ahead of the chain",
    );
}

/// If the signature does not cover the content of the state file, the start ends and names
/// `gateway kill-switch on`; after that it comes up. The one named way works in both cases: when
/// the chain knows no toggle yet, and when it says ON.
/// Fixture trap: only the content is foreign, and its number is that of the chain; a different
/// number with a genuine signature would end with a different message.
#[test]
fn e2e_start_names_the_way_for_a_state_that_is_not_genuine() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let refusal = "error: kill-switch: verification failed: signature verification failed (state \
                   not usable - run 'gateway kill-switch on' to re-establish it)";
    for switched_on in [false, true] {
        let case = format!("switched on: {switched_on}");
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "fixture: init: {stderr}");
        if switched_on {
            let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{pass}\n"));
            assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
        }
        std::fs::write(
            home.join(crate::cli_util::KILL_SWITCH_FILE),
            format!(
                r#"{{"active":{},"seq":{}}}"#,
                !switched_on,
                u8::from(switched_on)
            ),
        )
        .expect("fixture: forge the state");
        the_start_refuses_until_the_remedy_ran(home, pass, refusal, ON, &case);
    }
}

/// If a genuine state contradicts the chain under the same number, the start ends instead of taking
/// over what the file says, and names `gateway kill-switch on`; after that it comes up. Both
/// directions: the chain says ON and the file says OFF, and the other way round.
/// Fixture trap: the signature is genuine, and the number is that of the chain; anything else would
/// end with a different message.
#[test]
fn e2e_start_refuses_a_genuine_state_that_contradicts_the_chain() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    for (toggles, active, seq, refusal) in [
        (
            &[ON][..],
            false,
            1,
            "error: kill-switch: state says inactive under ks_seq=1 while the audit chain records \
             the switch as ACTIVE under ks_seq=1 (state not usable - run 'gateway kill-switch on' \
             to re-establish it)",
        ),
        (
            &[ON, OFF][..],
            true,
            2,
            "error: kill-switch: state says active under ks_seq=2 while the audit chain records \
             the switch as INACTIVE under ks_seq=2 (state not usable - run 'gateway kill-switch \
             on' to re-establish it)",
        ),
    ] {
        let case = format!("the state says active={active}");
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "fixture: init: {stderr}");
        for toggle in toggles {
            let (code, _, stderr) = run_cli(home, toggle, &format!("{pass}\n"));
            assert_eq!(code, 0, "fixture: {toggle:?}: {stderr}");
        }
        crate::kill_switch::save_signed_state(
            &home.join(crate::cli_util::KILL_SWITCH_FILE),
            &home.join(crate::cli_util::KILL_SWITCH_SIG_FILE),
            active,
            seq,
            &crate::cli::test_helpers::derive_test_ks_signing_key(home),
        )
        .expect("fixture: a genuine state");
        the_start_refuses_until_the_remedy_ran(home, pass, refusal, ON, &case);
    }
}

// -- gateway.lock at the start --

/// Puts a directory in the place of the PID file: a start ends at it right behind `gateway.lock`
/// and the check for a daemon, before the passphrase, with a line of its own. A start that waits
/// for the lock or fails at it does not get that far.
fn plant_a_directory_at_the_pid_file(home: &std::path::Path) -> std::path::PathBuf {
    let planted = home.join(crate::cli_util::PID_FILE);
    std::fs::create_dir(&planted).expect("fixture: the pid path as a directory");
    planted
}

/// Runs `gateway start` in `home` under the guard of the daemon; stdin, stdout and stderr are pipes
/// to the test.
fn spawn_start(home: &std::path::Path) -> DaemonGuard {
    DaemonGuard::spawn(
        std::process::Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    )
}

/// Waits until `start` holds the `gateway.lock` of `home`: taking it without waiting then fails. If
/// the start ends before that or does not hold it after 60 s, the cell fails.
/// Fixture trap: apart from the start, nobody else takes the lock. If the attempt here gets it, it
/// frees it at once; if the start meets this moment, it waits for it to pass and says so on stderr.
fn wait_until_the_start_holds_the_gateway_lock(start: &DaemonGuard, home: &std::path::Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while crate::cli_provider::try_acquire_gateway_lock(home)
        .expect("fixture: gateway.lock opens")
        .is_some()
    {
        if let Some(status) = start.try_wait().expect("try_wait") {
            let stderr = start
                .take_stderr()
                .map(|mut pipe| crate::test_support::diagnostic_text(&mut pipe))
                .unwrap_or_default();
            panic!("the start ended before it held gateway.lock: {status:?}\n{stderr}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the start did not hold gateway.lock within 60 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Waits until `child` waits for `gateway.lock`: its first line on stderr is the line about the
/// lock. Returns the thread that reads the rest of stderr to its end.
/// Fixture trap: if the child writes no line for 30 s, the cell fails, so a child that waits
/// silently is caught by this time limit.
fn wait_until_it_waits_at_the_gateway_lock(child: &DaemonGuard) -> std::thread::JoinHandle<String> {
    use std::io::{BufRead, Read};

    let mut stderr = std::io::BufReader::new(child.take_stderr().expect("stderr is piped"));
    let (said, first) = std::sync::mpsc::channel();
    let rest = std::thread::spawn(move || {
        let mut line = String::new();
        let read = stderr.read_line(&mut line).map(|_| line);
        drop(said.send(read));
        let mut rest = String::new();
        stderr
            .read_to_string(&mut rest)
            .expect("fixture: the child's stderr reads to the end");
        rest
    });
    let line = first
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the child writes a line on stderr within 30 s")
        .expect("fixture: the child's stderr reads");
    assert_eq!(line, format!("{}\n", crate::test_support::LOCK_WAIT_NOTICE));
    rest
}

/// If another run holds `gateway.lock`, `gateway start` says so with its first line on stderr and
/// waits without touching the home; once the lock is free, it starts.
/// Fixture trap: the cell holds the lock for another second after the line. A start that waits
/// silently is caught by the time limit for the line, and one that does not wait after the line has
/// ended at the directory by then. The directory is removed before the cell frees the lock.
#[test]
fn e2e_start_says_that_it_waits_for_the_gateway_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let planted = plant_a_directory_at_the_pid_file(home);
    let held = crate::cli_provider::acquire_gateway_lock_blocking(home)
        .expect("fixture: the test takes gateway.lock first");

    let start = spawn_start(home);
    if let Some(mut stdin) = start.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let rest = wait_until_it_waits_at_the_gateway_lock(&start);
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(
        start.try_wait().expect("try_wait").is_none(),
        "the start waits while another run holds gateway.lock"
    );
    std::fs::remove_dir(&planted).expect("the start leaves the home as it was");
    drop(held);

    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !crate::test_support::listens_at(&socket) {
        assert!(
            start.try_wait().expect("try_wait").is_none(),
            "the start ended before it listened at its socket"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the start did not listen at its socket within 60 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let reaper = start.reaper();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    rest.join()
        .expect("the reader ends with the start's stderr");
}

/// If `gateway.lock` cannot be opened, `gateway start` ends with exit 1 and the reason and leaves
/// the home as it was.
/// Fixture trap: a start that checks the PID file before the lock would end at the directory, with
/// a different line.
#[test]
fn e2e_start_ends_with_exit_1_when_the_gateway_lock_does_not_open() {
    use std::io::Read;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    std::fs::create_dir(home.join("gateway.lock")).expect("fixture: the lock as a directory");
    let planted = plant_a_directory_at_the_pid_file(home);
    let files =
        || [CONFIG_FILE, POLICY_FILE, AUDIT_FILE].map(|name| std::fs::read(home.join(name)).ok());
    let before = files();
    assert!(
        before.iter().all(Option::is_some),
        "fixture: every file reads"
    );

    let start = spawn_start(home);
    if let Some(mut stdin) = start.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = start.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            !home.join(crate::cli_util::SOCKET_FILE).exists(),
            "the start must not run without gateway.lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the start did not end within 60 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let mut stdout = String::new();
    start
        .take_stdout()
        .expect("stdout is piped")
        .read_to_string(&mut stdout)
        .expect("fixture: the child's stdout reads to the end");
    let mut stderr = String::new();
    start
        .take_stderr()
        .expect("stderr is piped")
        .read_to_string(&mut stderr)
        .expect("fixture: the child's stderr reads to the end");

    assert_eq!(
        (status.code(), stderr),
        (
            Some(1),
            format!(
                "error: cannot open gateway.lock: {}\n",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            )
        )
    );
    assert!(
        stdout.lines().count() == 1 && stdout.starts_with("info: env whitelist applied ("),
        "{stdout}"
    );
    assert_eq!(files(), before, "the start leaves the home as it was");
    assert!(planted.is_dir(), "the start leaves the home as it was");
    assert!(!home.join(crate::cli_util::SOCKET_FILE).exists());
}

/// Two starts at the same time: the second says that it waits for `gateway.lock`, waits until the
/// first is up, and ends with exit 1 at the check for a running daemon; the first stays reachable
/// and is the only one that runs.
/// Fixture trap: the first holds the lock when the second begins, and does not get past the
/// passphrase: it gets it only when the second has written its line. Which of the two ends is
/// decided by the program and not by the cell.
#[test]
fn e2e_a_second_start_waits_for_the_first_and_ends_while_the_first_stays_reachable() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let first = spawn_start(home);
    let mut first_stdin = first.take_stdin().expect("stdin is piped");
    wait_until_the_start_holds_the_gateway_lock(&first, home);

    let second = spawn_start(home);
    if let Some(mut stdin) = second.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let second_stderr = wait_until_it_waits_at_the_gateway_lock(&second);
    crate::test_support::feed_stdin(&mut first_stdin, b"test-passphrase-ok\n");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let (ended, status) = loop {
        if let Some(status) = second.try_wait().expect("try_wait") {
            break ("second", status);
        }
        if let Some(status) = first.try_wait().expect("try_wait") {
            break ("first", status);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "one of the two starts must end within 120 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    assert!(
        crate::cli_util::is_daemon_running(abs(home)),
        "a daemon must answer once one of two starts ended ({ended} ended: {status:?})"
    );
    assert_eq!(ended, "second", "{status:?}");
    let after_the_wait = second_stderr
        .join()
        .expect("the reader ends with the second start's stderr");
    assert_eq!(
        (status.code(), after_the_wait.as_str()),
        (
            Some(1),
            "error: daemon already running (socket responsive)\n"
        )
    );
    let reaper = first.reaper();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let started = stopped_chain(home)
        .records()
        .iter()
        .filter(|record| record.event_kind == "GATEWAY_STARTED")
        .count();
    assert_eq!(started, 1, "exactly one of the two starts ran");
}

/// A command that takes `gateway.lock` and begins during a start says that it waits for the lock,
/// waits until the daemon is up, finds it running and stops it.
/// Fixture trap, as with the two starts: the start holds the lock when the command begins, and it
/// gets its passphrase only when the command has written its line.
#[test]
fn e2e_a_writing_command_waits_for_a_start_and_stops_the_daemon() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let start = spawn_start(home);
    let mut start_stdin = start.take_stdin().expect("stdin is piped");
    wait_until_the_start_holds_the_gateway_lock(&start, home);
    let reaper = start.reaper();

    let writer = DaemonGuard::spawn(
        std::process::Command::new(gateway_bin())
            .args(["tunnel", "allow", "a.example:443", "--confirm"])
            .env("GATEWAY_HOME", home)
            // A HOME that does not exist, as in `run_cli`.
            .env("HOME", "/nonexistent")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    );
    if let Some(mut stdin) = writer.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let writer_stderr = wait_until_it_waits_at_the_gateway_lock(&writer);
    crate::test_support::feed_stdin(&mut start_stdin, b"test-passphrase-ok\n");
    let output = writer.wait_with_output();
    let code = output.status.code();
    let stderr = writer_stderr
        .join()
        .expect("the reader ends with the command's stderr");

    let lines: Vec<&str> = stderr.lines().collect();
    let running = lines
        .iter()
        .position(|line| *line == "  daemon:       running - will be stopped");
    let stopped = lines.iter().position(|line| *line == "daemon stopped.");
    assert!(
        matches!((running, stopped), (Some(r), Some(s)) if r < s),
        "the command finds the daemon running and stops it: {stderr}"
    );
    assert_eq!(
        (code, lines.last().copied()),
        (
            Some(0),
            Some("daemon was stopped. restart with: gateway start")
        ),
        "{stderr}"
    );
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
}

/// For a command that does not end (here a start that waits for `gateway.lock` as long as the cell
/// holds it), `run_cli_within` returns `None` after the time limit of its caller.
/// Fixture trap: the cell holds the lock until the outcome is there; if it freed it earlier, the
/// start would come up. The upper bound of the duration tells the time limit of the caller from
/// that of the helper `run_cli`.
#[test]
fn e2e_a_command_that_does_not_end_is_ended_at_the_deadline_of_its_caller() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let lock = crate::cli_provider::acquire_gateway_lock_blocking(home)
        .expect("fixture: the cell takes gateway.lock");
    let started = std::time::Instant::now();

    let outcome = run_cli_within(
        home,
        &["start"],
        "test-passphrase-ok\n",
        std::time::Duration::from_secs(2),
    );

    let waited = started.elapsed();
    drop(lock);
    assert_eq!(
        outcome, None,
        "a start that waits at gateway.lock does not end"
    );
    assert!(
        waited < std::time::Duration::from_secs(60),
        "the deadline of the caller ends the wait: {waited:?}"
    );
}
