//! Failed writes to stdout and stderr with the real daemon: if nobody reads or the disk is full, it
//! runs and stops as usual. Lines that a full disk refuses are counted; lines without a reader are
//! lost. Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod output`). ⛔ PATH TRAP: `super::`
//! is `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// A request to the socket of the daemon whose answer nobody can read: the client shuts its read
/// side BEFORE it sends. The stream stays open as long as the caller holds it.
/// ⛔ FIXTURE TRAP: that writing the answer then fails is shown only by
/// `e2e_unreadable_response_is_reported_as_a_warning`; the cell without a reader for stderr does
/// not see it.
fn request_with_the_read_side_shut(home: &std::path::Path) -> std::os::unix::net::UnixStream {
    use std::io::Write;
    let client = crate::test_support::unix_client(
        &home.join(crate::cli_util::SOCKET_FILE),
        std::time::Duration::from_secs(10),
    );
    client
        .shutdown(std::net::Shutdown::Read)
        .expect("fixture: shut the read side of the client");
    (&client)
        .write_all(&crate::test_support::http_request(
            "GET",
            "/status",
            &[],
            b"",
        ))
        .expect("fixture: send the request");
    client
}

/// If nobody reads the stdout of the daemon, its lines are lost silently, without a line that
/// counts them, and nothing else happens: the daemon starts, answers a request and stops with exit
/// 0, stderr stays empty, and the chain ends with GATEWAY_STOPPED.
#[test]
fn e2e_daemon_without_a_stdout_reader_serves_and_stops_cleanly() {
    use std::io::Read;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.stdout(stdio_without_reader());
    });

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    let mut daemon_stderr = String::new();
    if let Some(mut pipe) = daemon.take_stderr() {
        pipe.read_to_string(&mut daemon_stderr)
            .expect("fixture: the daemon's stderr reads to the end");
    }
    assert!(
        status.success(),
        "the daemon must stop with exit 0, got {status}: {daemon_stderr}"
    );
    assert_eq!(
        daemon_stderr, "",
        "lines a reader gave up on are dropped silently: no panic, no count"
    );
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
}

/// If stdout accepts no line (disk full), the daemon counts every lost line and reports the number
/// on stderr, the line about the env whitelist at the beginning of the start included: the reported
/// numbers add up to exactly the lost lines. Meanwhile the daemon runs and stops as usual.
/// ⛔ FIXTURE TRAP: stdout is `/dev/full`, where every write gives ENOSPC. The home from `init` is
/// offline, without a door and with the kill switch off, so the report of the start has exactly 9
/// lines, and 1 + 9 + 1 ("gateway stopped") are lost. How the number is spread over the messages
/// depends on the pace of the thread that writes; the sum does not.
#[test]
fn e2e_daemon_counts_every_line_its_stdout_does_not_accept() {
    use std::io::Read;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("fixture: /dev/full");
    let mut probe = full.try_clone().expect("fixture: duplicate /dev/full");
    let err = std::io::Write::write_all(&mut probe, b"x")
        .expect_err("fixture: /dev/full accepts nothing");
    assert_eq!(err.raw_os_error(), Some(libc::ENOSPC), "fixture: {err}");
    let (daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.stdout(full);
    });

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    let mut daemon_stderr = String::new();
    if let Some(mut pipe) = daemon.take_stderr() {
        pipe.read_to_string(&mut daemon_stderr)
            .expect("fixture: the daemon's stderr reads to the end");
    }
    assert!(
        status.success(),
        "the daemon must stop with exit 0, got {status}: {daemon_stderr}"
    );
    let counts: Vec<u64> = daemon_stderr
        .lines()
        .map(|line| {
            line.strip_prefix("warning: ")
                .and_then(|rest| {
                    rest.strip_suffix(" output lines dropped (stdout/stderr did not accept them)")
                })
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("only count lines on stderr, got: {line:?}"))
        })
        .collect();
    assert!(
        counts.iter().all(|&n| n > 0),
        "a count line names at least one line: {counts:?}"
    );
    assert_eq!(
        counts.iter().sum::<u64>(),
        11,
        "every lost line is counted once: {daemon_stderr}"
    );
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
}

/// If nobody reads the stderr of the daemon, its warnings are lost and nothing else.
/// `RLIMIT_MEMLOCK=0` forces warnings at the start (mlock of the passphrase, then of the signing
/// key). The fixture checks itself: the report of the start says `swap_protect: unavailable`; only
/// then were there warnings.
#[test]
fn e2e_daemon_without_a_stderr_reader_serves_and_stops_cleanly() {
    use std::io::Read;
    use std::os::unix::process::CommandExt;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.stderr(stdio_without_reader());
        // SAFETY (pre_exec): runs in the child between fork and exec; setrlimit is
        // async-signal-safe and concerns only the child.
        unsafe {
            cmd.pre_exec(|| {
                let lim = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    });

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    let mut daemon_stdout = String::new();
    if let Some(mut pipe) = daemon.take_stdout() {
        pipe.read_to_string(&mut daemon_stdout)
            .expect("fixture: the daemon's stdout reads to the end");
    }
    assert!(
        status.success(),
        "the daemon must stop with exit 0, got {status}: {daemon_stdout}"
    );
    assert!(
        daemon_stdout.contains("swap_protect:   unavailable"),
        "fixture: RLIMIT_MEMLOCK=0 must defeat mlock: {daemon_stdout}"
    );
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
}

/// If a client can no longer read the answer and nobody reads stderr, the warning about the failed
/// answer is lost and nothing else: the daemon keeps running and stops with exit 0, and the chain
/// ends with GATEWAY_STOPPED.
#[test]
fn e2e_unreadable_response_without_a_stderr_reader_leaves_the_daemon_running() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.stderr(stdio_without_reader());
    });

    let client = request_with_the_read_side_shut(home);
    let (code, _, stop_stderr) = run_cli(home, &["stop"], "");
    // If the stop fails, the daemon is killed here; otherwise the reaper would wait for a process
    // that keeps running.
    if code != 0 {
        daemon.kill().expect("the daemon is killed");
    }
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    drop(client);
    assert!(
        status.success(),
        "the daemon must outlive the unreadable response and stop with exit 0, got {status}; stop: exit {code}, {stop_stderr}"
    );
    assert_eq!(code, 0, "stop: {stop_stderr}");
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
}

/// If a client can no longer read the answer, the daemon reports exactly one warning on stderr and
/// keeps running; apart from that, a run without a fault writes nothing to stderr.
/// This also checks the fixture: if the client shuts its read side before it sends, writing the
/// answer fails with EPIPE.
#[test]
fn e2e_unreadable_response_is_reported_as_a_warning() {
    use std::io::Read;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (daemon, reaper) = start_daemon_for_test(home);

    let client = request_with_the_read_side_shut(home);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    drop(client);
    let mut daemon_stderr = String::new();
    if let Some(mut pipe) = daemon.take_stderr() {
        pipe.read_to_string(&mut daemon_stderr)
            .expect("fixture: the daemon's stderr reads to the end");
    }
    assert!(
        status.success(),
        "the daemon must stop with exit 0, got {status}: {daemon_stderr}"
    );
    assert_eq!(
        daemon_stderr,
        "warning: response write failed: wire io error: Broken pipe (os error 32)\n"
    );
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
}
