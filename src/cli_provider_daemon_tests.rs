//! Stopping and reloading the daemon from a command: the wait for its end, what its answers mean,
//! and what each failure tells the operator.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod daemon`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

// -- `wait_until_gone` --
//
// Probe, clock and tick come in as functions, so these cells need no process, no sleep and no real
// clock.

/// If the process is alive twice and then gone, it is true after exactly 2 ticks; the clock stands
/// still.
#[test]
fn wait_until_gone_observes_death_and_ticks_exactly() {
    let base = std::time::Instant::now();
    let deadline = base + std::time::Duration::from_secs(35);
    let mut alive_calls = 0u32;
    let mut ticks = 0u32;
    let gone = super::wait_until_gone(
        || {
            alive_calls += 1;
            alive_calls <= 2
        },
        || base,
        deadline,
        || ticks += 1,
    );
    assert!(gone, "the end of the probe MUST be reported as gone");
    assert_eq!(alive_calls, 3, "the probe: 2x alive + 1x dead");
    assert_eq!(ticks, 2, "exactly one tick per answer that says alive");
}

/// If the process is gone AT ONCE, it is true without a tick and without a look at the clock.
#[test]
fn wait_until_gone_immediate_death_needs_no_tick() {
    let base = std::time::Instant::now();
    let mut ticks = 0u32;
    let gone = super::wait_until_gone(
        || false,
        || unreachable!("the clock must never be read when the probe is dead at once"),
        base,
        || ticks += 1,
    );
    assert!(gone);
    assert_eq!(ticks, 0, "no ticks when the probe is dead at once");
}

/// If the process never ends, it is false after the deadline: at `now == deadline` the wait goes
/// on, and it ends only at `now > deadline`.
#[test]
fn wait_until_gone_deadline_boundary_exact_runs_over_breaks() {
    let base = std::time::Instant::now();
    let deadline = base + std::time::Duration::from_millis(100);
    let clock_calls = std::cell::Cell::new(0u32);
    let ticks = std::cell::Cell::new(0u32);
    let gone = super::wait_until_gone(
        || true,
        || {
            let c = clock_calls.get();
            clock_calls.set(c + 1);
            if c == 0 {
                deadline
            } else {
                deadline + std::time::Duration::from_nanos(1)
            }
        },
        deadline,
        || ticks.set(ticks.get() + 1),
    );
    assert!(!gone, "a probe that never dies MUST end at the deadline");
    assert_eq!(
        clock_calls.get(),
        2,
        "now==deadline goes on (BVA of the > limit), only above it the abort"
    );
    assert_eq!(ticks.get(), 1, "exactly the one tick between the readings");
}

/// The own process is alive. A number of 0 or below means no single process and is never alive, and
/// neither is one above every `pid_max` of the kernel (at most 2^22).
#[test]
fn own_process_lives_for_the_own_process_and_never_for_a_group() {
    use crate::cli_provider::stop::own_process_lives;
    let own = i32::try_from(std::process::id()).expect("fixture: the own pid fits i32");
    assert!(own_process_lives(own));
    for pid in [0, -1, i32::MIN, i32::MAX] {
        assert!(!own_process_lives(pid), "{pid}");
    }
}

/// Only the lock of its PID file says whether the daemon is alive, never the content. If it is
/// held, the daemon is alive, also with a content that names no number or is above every cap. If it
/// is free, the daemon is gone, with its number and the time of its start if they can be read, also
/// while another probe runs. Without a file and with a directory in its place there is none.
/// Fixture trap: the content is written into the same file, since a new one would not have the
/// lock.
#[test]
fn the_lock_of_the_pid_file_alone_says_whether_its_daemon_lives() {
    use crate::cli_provider::DaemonOfPidFile::{Gone, Runs};
    use crate::cli_provider::{daemon_of_pid_file, write_pid_file};
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let dir = dir.path();
    let path = dir.join(crate::cli_util::PID_FILE);
    let holds = |content: &str| std::fs::write(&path, content).expect("fixture: the content");
    assert_eq!(daemon_of_pid_file(dir), Gone(None), "no file");

    let held = write_pid_file(dir).expect("fixture: the pid file");
    assert_eq!(
        daemon_of_pid_file(dir),
        Runs(Some(std::process::id())),
        "held: the daemon that wrote it"
    );
    for content in ["not a pid", "", &"7".repeat(4096)] {
        holds(content);
        assert_eq!(daemon_of_pid_file(dir), Runs(None), "held: {content:.9}");
    }
    drop(held);
    assert_eq!(
        daemon_of_pid_file(dir),
        Gone(None),
        "free, without a number"
    );
    let own = std::process::id();
    holds(&format!("{own} 77\n"));
    assert_eq!(
        daemon_of_pid_file(dir),
        Gone(Some((own, 77))),
        "free: gone, although a living process has its number"
    );

    let probe = std::fs::File::open(&path).expect("fixture: a second probe");
    probe.lock_shared().expect("fixture: it holds the file");
    assert_eq!(
        daemon_of_pid_file(dir),
        Gone(Some((own, 77))),
        "another probe at the same moment is no daemon"
    );
    drop(probe);

    std::fs::remove_file(&path).expect("fixture: remove the file");
    std::fs::create_dir(&path).expect("fixture: a directory in its place");
    assert_eq!(daemon_of_pid_file(dir), Gone(None), "a directory");
}

/// If a probe holds the PID file at the moment in which the daemon locks it, the daemon waits and
/// does not end its start.
/// Fixture: the probe of the cell runs before the file is there and takes the lock as soon as it
/// appears; if it is too late, the round does not count.
#[test]
fn a_probe_at_the_moment_of_the_lock_does_not_end_the_start() {
    let mut met = 0;
    for _ in 0..50 {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join(crate::cli_util::PID_FILE);
        let (ready, started) = std::sync::mpsc::channel();
        let probe = std::thread::spawn(move || {
            ready.send(()).expect("fixture: the cell waits");
            let file = loop {
                if let Ok(file) = std::fs::File::open(&path) {
                    break file;
                }
                std::hint::spin_loop();
            };
            let met = file.try_lock_shared().is_ok();
            std::thread::sleep(std::time::Duration::from_millis(5));
            met
        });
        started.recv().expect("fixture: the probe runs");
        let held = crate::cli_provider::write_pid_file(dir.path());
        assert!(held.is_ok(), "{:?}", held.err());
        met += u32::from(probe.join().expect("the probe ends"));
    }
    assert!(met > 0, "fixture: no probe met the moment");
}

// -- `shutdown_running_daemon` and the answer --

/// An answer that is neither `ok` nor `denied`, for example an error because there are too many
/// connections, HAS to be an error AT ONCE, with its `detail`, the PID and what helps, since the
/// daemon goes on. Waiting for the end of the process would only give "did not stop within 35s" and
/// hide the cause.
///
/// ⚠ Fixture: the listener is in the TEST PROCESS, so the PID in the message is the own one, and a
/// stop that waited for its end would fail only after the 35 s. [`shutdown_response_verdict_cells`]
/// checks the answers without a process.
#[test]
fn shutdown_error_response_fails_fast_with_detail() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    // The socket in the home, by its name.
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(crate::cli_util::SOCKET_FILE)).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("fake daemon: accept");
        // A client that speaks no HTTP must not hold this thread for ever, or the join would
        // hang.
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut s).expect("fake daemon: read the request");
        let resp = br#"{"status":"error","reason_code":"ConnectionLimitReached","detail":"connection limit reached"}"#;
        crate::test_support::http_write_response(&mut s, 503, resp).expect("fake daemon: write");
    });

    let checked = crate::test_support::checked_home(&dir);
    let err = super::shutdown_running_daemon(checked, super::STOP_DEADLINES)
        .expect_err("an error response must NOT count as success");
    fake.join().expect("fake daemon thread");

    let pid = std::process::id();
    assert_eq!(
        err,
        format!(
            "daemon error on shutdown: connection limit reached (daemon pid {pid}; to stop it \
             anyway: kill -TERM {pid})"
        ),
        "the diagnosis names the response and the way out, not the timeout of the poll"
    );
}

/// The deadlines for these cells: one second each, the shortest possible.
fn short_stop_deadlines() -> super::StopDeadlines {
    super::StopDeadlines {
        answer_secs: std::num::NonZeroU64::MIN,
        exit_secs: std::num::NonZeroU64::MIN,
    }
}

/// If the daemon does not answer within its deadline, the error names its PID and how to end it
/// anyway, in one line of ASCII that the sanitizer does not change.
/// ⚠ Fixture: the listener is in the TEST PROCESS, so the PID in the message is the own one
/// (SO_PEERCRED).
#[test]
fn shutdown_without_an_answer_names_the_pid_and_the_kill() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(crate::cli_util::SOCKET_FILE)).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("fake daemon: accept");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut s).expect("fake daemon: read the request");
        // There is no answer: read until the client closes after its deadline.
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut s, &mut rest).expect("fake daemon: the client closes");
    });

    let checked = crate::test_support::checked_home(&dir);
    let err = super::shutdown_running_daemon(checked, short_stop_deadlines())
        .expect_err("without an answer the stop must not count as success");
    fake.join().expect("fake daemon thread");

    let pid = std::process::id();
    assert!(
        err.starts_with("shutdown response: wire io error: "),
        "the read error stays named: {err}"
    );
    assert!(
        err.ends_with(&format!(
            " (daemon pid {pid}; to stop it anyway: kill -TERM {pid})"
        )),
        "PID and remedy: {err}"
    );
    assert_eq!(
        crate::sanitize::sanitize_cli_echo(&err),
        err,
        "the message reaches the operator unchanged"
    );
}

/// If the daemon does not end after `ok` within the deadline, the error names its PID and how to
/// end it anyway.
/// ⚠ Fixture: the listener is in the TEST PROCESS, so `kill(pid, 0)` finds a living process, and
/// the deadline always passes.
#[test]
fn shutdown_without_an_exit_names_the_pid_and_the_kill() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(crate::cli_util::SOCKET_FILE)).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("fake daemon: accept");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut s).expect("fake daemon: read the request");
        crate::test_support::http_write_response(&mut s, 200, br#"{"status":"ok"}"#)
            .expect("fake daemon: write");
    });

    let checked = crate::test_support::checked_home(&dir);
    let err = super::shutdown_running_daemon(checked, short_stop_deadlines())
        .expect_err("a daemon that goes on running after ok must not count as stopped");
    fake.join().expect("fake daemon thread");

    let pid = std::process::id();
    assert_eq!(
        err,
        format!("daemon did not stop within 1s (pid {pid}; to stop it anyway: kill -TERM {pid})")
    );
    assert_eq!(
        crate::sanitize::sanitize_cli_echo(&err),
        err,
        "the message reaches the operator unchanged"
    );
}

/// An answer that comes byte by byte ends at the deadline, which counts for the whole answer and
/// not for each read; the error names the PID and what helps.
/// ⚠ Fixture: the listener is in the TEST PROCESS, so the PID in the message is the own one
/// (SO_PEERCRED). If the deadline counted for each read, the stop would read the whole `ok` and
/// then wait for the end of this process.
#[test]
fn shutdown_cuts_a_trickling_answer_at_the_answer_deadline() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(crate::cli_util::SOCKET_FILE)).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("fake daemon: accept");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut s).expect("fake daemon: read the request");
        // One byte every 100 ms, so no single read waits for a second.
        for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}" {
            if std::io::Write::write_all(&mut s, &[*byte]).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });

    let checked = crate::test_support::checked_home(&dir);
    let started = std::time::Instant::now();
    let err = super::shutdown_running_daemon(checked, short_stop_deadlines())
        .expect_err("a trickling answer must not count as a stop");
    let elapsed = started.elapsed();
    fake.join().expect("fake daemon thread");

    let pid = std::process::id();
    assert!(
        err.starts_with("shutdown response: wire io error: "),
        "the answer deadline cuts the trickle: {err}"
    );
    assert!(
        err.ends_with(&format!(
            " (daemon pid {pid}; to stop it anyway: kill -TERM {pid})"
        )),
        "the message names the way to stop it anyway: {err}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the answer deadline of 1 s governs the whole answer, took {elapsed:?}"
    );
}

/// If the answer is no JSON, the error names the PID and what helps, since nobody knows whether the
/// daemon has begun to stop.
/// ⚠ Fixture: the listener is in the TEST PROCESS, so the PID in the message is the own one
/// (SO_PEERCRED).
#[test]
fn shutdown_with_an_unreadable_answer_names_the_pid_and_the_kill() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.join(crate::cli_util::SOCKET_FILE)).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("fake daemon: accept");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut s).expect("fake daemon: read the request");
        crate::test_support::http_write_response(&mut s, 200, b"not json")
            .expect("fake daemon: write");
    });

    let checked = crate::test_support::checked_home(&dir);
    let err = super::shutdown_running_daemon(checked, short_stop_deadlines())
        .expect_err("an unreadable answer must not count as a stop");
    fake.join().expect("fake daemon thread");

    let pid = std::process::id();
    let cause = serde_json::from_slice::<serde_json::Value>(b"not json").expect_err("no JSON");
    assert_eq!(
        err,
        format!(
            "invalid shutdown response: {cause} (daemon pid {pid}; to stop it anyway: kill -TERM \
             {pid})"
        )
    );
    assert_eq!(
        crate::sanitize::sanitize_cli_echo(&err),
        err,
        "the message reaches the operator unchanged"
    );
}

/// If a command fails after the stop, at the lock of the audit or when it loads the chain, it names
/// the reason and, if a daemon was running, how to restart it; for the chain what helps as well.
#[test]
fn the_stop_helpers_name_the_cause_and_the_way_to_restart() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(crate::cli_util::AUDIT_FILE);
    std::fs::write(&audit_path, "{not a chain").expect("fixture: a chain that does not load");
    let unloadable = {
        let mut lock =
            crate::audit::AuditLock::acquire_blocking(&audit_path).expect("fixture: the lock");
        let cause = lock
            .load(&[0u8; 32])
            .err()
            .expect("fixture: the chain does not load");
        format!("error: audit load: {cause}")
    };
    let remedy = format!("hint:  {}", crate::cli::test_helpers::RESTORE_THE_HOME);

    for daemon_was_running in [false, true] {
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        let held = crate::audit::AuditLock::acquire_blocking(&audit_path)
            .expect("fixture: another holder");
        let (locked, lines) = crate::report::capture_direct(|| {
            super::lock_audit(&audit_path, daemon_was_running).err()
        });
        drop(held);
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(
            (locked, texts),
            (
                Some(1),
                [
                    &["error: audit lock: audit lock held by another process"][..],
                    restart,
                    &["hint:  run the command again when the other process has finished"]
                ]
                .concat()
            ),
            "lock, daemon running: {daemon_was_running}"
        );

        let mut lock =
            crate::audit::AuditLock::acquire_blocking(&audit_path).expect("fixture: the lock");
        let reload = super::ChainReload {
            hmac_key: zeroize::Zeroizing::new([0u8; 32]),
            named: None,
        };
        let (loaded, lines) = crate::report::capture_direct(|| {
            super::load_locked(&mut lock, &reload, daemon_was_running).err()
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(
            (loaded, texts),
            (
                Some(1),
                [&[unloadable.as_str()][..], restart, &[remedy.as_str()]].concat()
            ),
            "load, daemon running: {daemon_was_running}"
        );
    }
}

/// If somebody else holds the lock of the audit only for a while, both helpers wait for it and
/// report nothing: the one that loads the chain while the gateway can still run and save, and the
/// one after its stop.
#[test]
fn the_lock_helpers_wait_for_an_audit_lock_that_is_held_for_a_while() {
    const WHILE: std::time::Duration = std::time::Duration::from_millis(300);
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join(crate::cli_util::AUDIT_FILE);
    super::run_init(dir.path());
    let (chain, key) = super::load_test_audit(dir.path());
    let records = chain.records().len();

    let holder = crate::cli::test_helpers::hold_audit_lock_for(dir.path(), WHILE);
    let (loaded, lines) = crate::report::capture_direct(|| {
        super::load_chain_briefly(&audit_path, &key).map(|chain| chain.records().len())
    });
    holder.join().expect("fixture: the holder ends");
    assert_eq!(
        (loaded, lines.len()),
        (Ok(records), 0),
        "the load: {lines:?}"
    );

    let holder = crate::cli::test_helpers::hold_audit_lock_for(dir.path(), WHILE);
    let (locked, lines) =
        crate::report::capture_direct(|| super::lock_audit(&audit_path, true).map(drop));
    holder.join().expect("fixture: the holder ends");
    assert_eq!((locked, lines.len()), (Ok(()), 0), "the lock: {lines:?}");
}

/// What every answer means: `ok`, `denied`, `error`, and anything else, also without a status or
/// with one that is no text. All but `ok` and `denied` name the PID and what helps.
#[test]
fn shutdown_response_verdict_cells() {
    use serde_json::json;
    let hint = " (daemon pid 4242; to stop it anyway: kill -TERM 4242)";
    // Only `ok` means that it stops.
    assert_eq!(
        super::shutdown_response_verdict(&json!({"status":"ok"}), 4242),
        Ok(())
    );
    // `denied` has words of its own with the `detail`, and nothing about what helps.
    assert_eq!(
        super::shutdown_response_verdict(
            &json!({"status":"denied","detail":"unauthorized: UID mismatch"}),
            4242
        ),
        Err("daemon denied shutdown: unauthorized: UID mismatch".to_string())
    );
    // `error` is an error with the `detail` and what helps.
    assert_eq!(
        super::shutdown_response_verdict(
            &json!({"status":"error","detail":"connection limit reached"}),
            4242
        ),
        Err(format!(
            "daemon error on shutdown: connection limit reached{hint}"
        ))
    );
    // Another status, no status and one that is no text are errors too; without a `detail` it says
    // "unknown".
    for resp in [
        json!({"status":"weird"}),
        json!({"shutdown":"initiated"}),
        json!({"status":42}),
    ] {
        assert_eq!(
            super::shutdown_response_verdict(&resp, 4242),
            Err(format!("daemon error on shutdown: unknown{hint}")),
            "{resp}"
        );
    }
}

/// If no daemon can be reached, stop and reload end with the error of the connection.
#[test]
fn the_stop_and_the_reload_name_a_daemon_they_cannot_reach() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let unreachable = "cannot connect to daemon: No such file or directory (os error 2)";
    assert_eq!(
        super::shutdown_running_daemon(
            crate::test_support::checked_home(&dir),
            short_stop_deadlines()
        ),
        Err(unreachable.to_string())
    );
    assert_eq!(
        super::reload_running_daemon(crate::test_support::checked_home(&dir)),
        Err(unreachable.to_string())
    );
}

/// Before the answer the stop ends with the cause: without a PID from the kernel, here because it
/// is no socket, before it sends anything, and with a closed other side when it sends.
#[test]
fn the_stop_names_each_failure_before_the_answer() {
    assert_eq!(
        super::shutdown_connected_daemon(
            crate::test_support::not_a_socket(),
            short_stop_deadlines()
        ),
        Err("cannot determine daemon pid: peer identity error: Socket operation on non-socket (os error 88)".to_string())
    );
    let (cli_end, daemon_end) =
        std::os::unix::net::UnixStream::pair().expect("fixture: a connected pair");
    drop(daemon_end);
    assert_eq!(
        super::shutdown_connected_daemon(cli_end, short_stop_deadlines()),
        Err("shutdown send: wire io error: Broken pipe (os error 32)".to_string())
    );
}

/// The reload names the cause wherever its exchange fails: when it sends to a closed other side,
/// without an answer, and with one that is no JSON. A whole answer gives its outcome.
#[test]
fn the_reload_names_each_failure_of_its_exchange() {
    let answer = std::time::Duration::from_secs(5);
    let connected = || std::os::unix::net::UnixStream::pair().expect("fixture: a connected pair");

    let (cli_end, daemon_end) = connected();
    drop(daemon_end);
    assert_eq!(
        super::reload_connected_daemon(cli_end, answer),
        Err("reload send: wire io error: Broken pipe (os error 32)".to_string())
    );

    let (cli_end, daemon_end) = connected();
    daemon_end
        .shutdown(std::net::Shutdown::Write)
        .expect("fixture: the daemon answers nothing");
    assert_eq!(
        super::reload_connected_daemon(cli_end, answer),
        Err("reload response: wire io error: connection closed before the response head was complete".to_string())
    );
    drop(daemon_end);

    let (cli_end, mut daemon_end) = connected();
    crate::test_support::http_write_response(&mut daemon_end, 200, b"not json")
        .expect("fixture: the answer");
    assert_eq!(
        super::reload_connected_daemon(cli_end, answer),
        Err("invalid reload response: expected ident at line 1 column 2".to_string())
    );
    drop(daemon_end);

    let (cli_end, mut daemon_end) = connected();
    crate::test_support::http_write_response(
        &mut daemon_end,
        200,
        br#"{"status":"ok","body":{"reload":"activated"}}"#,
    )
    .expect("fixture: the answer");
    assert_eq!(
        super::reload_connected_daemon(cli_end, answer),
        Ok("activated".to_string())
    );
    drop(daemon_end);
}

/// For the reload too, an answer that comes byte by byte ends at the deadline, which counts for the
/// whole answer and not for each read.
#[test]
fn the_reload_cuts_a_trickling_answer_at_its_deadline() {
    let (cli_end, daemon_end) =
        std::os::unix::net::UnixStream::pair().expect("fixture: a connected pair");
    let daemon = std::thread::spawn(move || {
        // One byte every 100 ms, so no single read waits for a second.
        for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\n{\"status\":\"ok\",\"body\":{\"reload\":\"activated\"}}" {
            if std::io::Write::write_all(&mut &daemon_end, &[*byte]).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });
    let started = std::time::Instant::now();
    let err = super::reload_connected_daemon(cli_end, std::time::Duration::from_secs(1))
        .expect_err("a trickling answer must not count as a reload outcome");
    let elapsed = started.elapsed();
    daemon.join().expect("fixture daemon thread");
    assert!(err.starts_with("reload response: wire io error: "), "{err}");
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the deadline of 1 s governs the whole answer, took {elapsed:?}"
    );
}

/// What every answer to a reload means: `ok` with an outcome; `ok` without one (no body, no
/// `reload`, or a `reload` that is no text), which is against the protocol and no success;
/// `denied`; and anything else. Without a `detail`, or with one that is no text, it says "unknown".
#[test]
fn reload_response_verdict_cells() {
    use serde_json::json;
    assert_eq!(
        super::reload_response_verdict(&json!({"status":"ok","body":{"reload":"activated"}})),
        Ok("activated".to_string())
    );
    for resp in [
        json!({"status":"ok"}),
        json!({"status":"ok","body":{}}),
        json!({"status":"ok","body":{"reload":42}}),
    ] {
        assert_eq!(
            super::reload_response_verdict(&resp),
            Err("daemon returned ok without a reload outcome".to_string()),
            "{resp}"
        );
    }
    assert_eq!(
        super::reload_response_verdict(&json!({"status":"denied","detail":"policy not confirmed"})),
        Err("daemon denied reload: policy not confirmed".to_string())
    );
    assert_eq!(
        super::reload_response_verdict(&json!({"status":"denied","detail":7})),
        Err("daemon denied reload: unknown".to_string())
    );
    for resp in [
        json!({"status":"error","detail":"connection limit reached"}),
        json!({"status":"weird","detail":"connection limit reached"}),
        json!({"status":42,"detail":"connection limit reached"}),
    ] {
        assert_eq!(
            super::reload_response_verdict(&resp),
            Err("daemon error on reload: connection limit reached".to_string()),
            "{resp}"
        );
    }
    assert_eq!(
        super::reload_response_verdict(&json!({})),
        Err("daemon error on reload: unknown".to_string())
    );
}

/// The hint to confirm the policy follows a refused reload exactly for the two causes that a
/// confirmation mends (`cli_util_policy_anchor.rs::PolicyActivationError::is_unconfirmed_source`),
/// and only as the answer `denied` of the daemon.
#[test]
fn a_refused_reload_hints_at_the_confirmation_only_if_the_policy_is_unconfirmed() {
    use crate::cli_util::PolicyActivationError as Cause;
    let causes = [
        Cause::Hash("nested too deep".to_string()),
        Cause::AnchorUnreadable("empty anchor".to_string()),
        Cause::NoAnchor,
        Cause::AnchorMismatch {
            anchor: "a".repeat(64),
            actual: "b".repeat(64),
        },
        Cause::Invalid(crate::policy_schema::PolicyError::ParseError(
            "no policy anchor in the audit chain ".to_string(),
        )),
        Cause::Audit(crate::audit::AuditError::RuntimeCapReached),
    ];
    for cause in causes {
        let expected = cause
            .is_unconfirmed_source()
            .then_some("hint:  run 'gateway policy confirm' first");
        assert_eq!(
            super::confirm_hint(&format!("daemon denied reload: {cause}")),
            expected,
            "{cause}"
        );
        for other in ["daemon error on reload: ", "reload response: ", ""] {
            assert_eq!(
                super::confirm_hint(&format!("{other}{cause}")),
                None,
                "{other}{cause}"
            );
        }
    }
}
