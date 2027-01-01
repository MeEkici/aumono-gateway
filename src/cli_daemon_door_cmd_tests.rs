//! The commands of the door with a real daemon: `door on` and `tunnel allow`, `run`,
//! `door new-token` and `door move`, each up to a connection that gets through or not.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod door_cmd`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// The door as the operator opens it: `door on` shows the proxy line, and `tunnel allow` allows the
/// target. The door of the started daemon lets the login `gateway:<token>` in, encoded as a tool
/// does it but by the cells themselves, and opens a tunnel to the target; another token gets 407.
/// Neither token nor login is in the output of the daemon or in the chain.
#[test]
fn e2e_the_door_opened_by_the_operating_path_admits_its_token_and_reaches_an_allowed_target() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server();
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);

    let port = door_port.to_string();
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &port, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "door on: {stderr}");
    let token = shown_door_token(&stdout, door_port);
    let target = format!("127.0.0.1:{echo_port}");
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", &target, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();

    let credential = door_credential(&token);
    let other = if token.starts_with('A') { 'B' } else { 'A' };
    let other_credential = door_credential(&format!("{other}{}", &token[1..]));
    let answer = door_answers(
        door_port,
        &door_connect_head(echo_port, &other_credential),
        1,
    )
    .remove(0);
    assert_eq!(answer.status, 407, "another token gets 407");

    let mut tunnel = open_door_tunnels(door_port, echo_port, &credential, 1).remove(0);
    tunnel.write_all(b"ping").expect("send through the tunnel");
    let mut echo = [0u8; 4];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"ping");
    drop(tunnel);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let daemon_stderr = stderr_r.join().expect("stderr reader joins");

    let tunnel_id = format!("tunnel_{target}");
    let opened: Vec<(String, String, String)> = stopped_chain(home)
        .records()
        .iter()
        .filter(|r| r.event_kind == "TUNNEL_OPEN")
        .map(|r| {
            (
                r.decision.clone(),
                r.subject_id.clone(),
                r.resource_ref.clone(),
            )
        })
        .collect();
    assert_eq!(
        opened,
        [("allow".to_string(), "proxy".to_string(), tunnel_id)],
        "exactly one tunnel opened, under proxy; the refused token booked none"
    );
    let raw = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the audit file reads");
    for secret in [token.as_str(), credential.as_str()] {
        assert!(!daemon_stdout.contains(secret), "the daemon's stdout");
        assert!(!daemon_stderr.contains(secret), "the daemon's stderr");
        assert!(!raw.contains(secret), "the audit file");
    }
}

/// `gateway run` starts the program while the gateway holds the door at the port of the stored
/// setting. After the stop it starts nothing any more and names the reason.
#[test]
fn e2e_run_starts_the_program_only_while_the_gateway_holds_the_door() {
    const NOT_RUNNING: &str = "error: the gateway is not running - start it first, so that the proxy setting goes only to the gateway\n";
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let port = door_port.to_string();
    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", &port, "--keep", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "door on --keep: {stderr}");
    let elsewhere = crate::test_support::tempdir().unwrap();
    let marker = elsewhere.path().join("started");
    let touch = [
        "run",
        "touch",
        marker.to_str().expect("fixture: the marker path"),
    ];

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (code, stdout, stderr) = run_cli(home, &touch, "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "", ""),
        "the gateway holds the door"
    );
    assert!(marker.exists(), "the program started");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    drop(stdout_r.join());
    drop(stderr_r.join());
    std::fs::remove_file(&marker).expect("fixture: the marker away");

    let (code, stdout, stderr) = run_cli(home, &touch, "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", NOT_RUNNING),
        "after the stop"
    );
    assert!(!marker.exists(), "after the stop nothing started");
}

/// `door new-token` while the door runs: the plan names the stop of the daemon, and the command
/// stops it and shows the new proxy setting. After the next start the door lets only the new token
/// in.
/// Fixture trap: the door is only ready when the PID file is there, and the socket is there
/// before.
#[test]
fn e2e_door_new_token_stops_the_daemon_and_after_the_next_start_admits_only_the_new_token() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(2);
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let port = door_port.to_string();
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &port, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "door on: {stderr}");
    let old_token = shown_door_token(&stdout, door_port);
    let target = format!("127.0.0.1:{echo_port}");
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", &target, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    let echo_through = |token: &str, bytes: &[u8]| {
        let mut tunnel =
            open_door_tunnels(door_port, echo_port, &door_credential(token), 1).remove(0);
        tunnel.write_all(bytes).expect("send through the tunnel");
        let mut echo = vec![0u8; bytes.len()];
        tunnel.read_exact(&mut echo).expect("the echo comes back");
        assert_eq!(echo, bytes);
    };

    let (first_daemon, first_stdout, first_stderr) = spawn_daemon_capturing_output(home);
    let first_reaper = first_daemon.reaper();
    echo_through(&old_token, b"one");
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "new-token", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "door new-token: {stderr}");
    let new_token = shown_door_token(&stdout, door_port);
    assert_ne!(new_token, old_token);
    let positions: Vec<usize> = [
        "  daemon:       running - will be stopped",
        "replacing the door token (--confirm)",
        "daemon stopped.",
        "door token replaced.",
        "daemon was stopped. restart with: gateway start",
    ]
    .iter()
    .map(|line| {
        stderr
            .lines()
            .position(|l| l == *line)
            .unwrap_or_else(|| panic!("stderr names `{line}`: {stderr}"))
    })
    .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "stderr names the lines in this order: {stderr}"
    );
    let status = first_reaper
        .join()
        .expect("reaper join")
        .expect("daemon wait");
    assert!(status.success(), "{status:?}");
    first_stdout.join().expect("stdout reader joins");
    first_stderr.join().expect("stderr reader joins");

    let (second_daemon, second_stdout, second_stderr) = spawn_daemon_capturing_output(home);
    let second_reaper = second_daemon.reaper();
    let answer = door_answers(
        door_port,
        &door_connect_head(echo_port, &door_credential(&old_token)),
        1,
    )
    .remove(0);
    assert_eq!(answer.status, 407, "the old token no longer passes");
    echo_through(&new_token, b"two");
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = second_reaper
        .join()
        .expect("reaper join")
        .expect("daemon wait");
    assert!(status.success(), "{status:?}");
    second_stdout.join().expect("stdout reader joins");
    second_stderr.join().expect("stderr reader joins");
}

/// `door move` while the door runs: the plan names the stop of the daemon, and the command stops it
/// and changes port and check value. After `door keep` and the next start the door listens on the
/// new port and lets only the new token in.
/// Fixture trap: the door is only ready when the PID file is there, and the socket is there
/// before.
#[test]
fn e2e_door_move_stops_the_daemon_and_then_only_the_new_token_passes_at_the_new_port() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(2);
    let (old_port, new_port) = (free_door_port(), free_door_port());
    assert_ne!(old_port, new_port, "fixture: two ports");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let old = old_port.to_string();
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &old, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "door on: {stderr}");
    let old_token = shown_door_token(&stdout, old_port);
    let target = format!("127.0.0.1:{echo_port}");
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", &target, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    let echo_through = |door_port: u16, token: &str, bytes: &[u8]| {
        let mut tunnel =
            open_door_tunnels(door_port, echo_port, &door_credential(token), 1).remove(0);
        tunnel.write_all(bytes).expect("send through the tunnel");
        let mut echo = vec![0u8; bytes.len()];
        tunnel.read_exact(&mut echo).expect("the echo comes back");
        assert_eq!(echo, bytes);
    };

    let (first_daemon, first_stdout, first_stderr) = spawn_daemon_capturing_output(home);
    let first_reaper = first_daemon.reaper();
    echo_through(old_port, &old_token, b"one");
    let new = new_port.to_string();
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", &new, "--keep"], "");
    assert_eq!(code, 0, "door token --port --keep: {stderr}");
    let check = stdout
        .strip_prefix("token_sha256=")
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("the check value: {stdout}"))
        .to_string();
    let (code, _, stderr) = run_cli(
        home,
        &["door", "move", "--port", &new, "--confirm"],
        &format!("{check}\ntest-passphrase-ok\n"),
    );
    assert_eq!(code, 0, "door move: {stderr}");
    let positions: Vec<usize> = [
        "  daemon:       running - will be stopped",
        "moving the door (--confirm)",
        "daemon stopped.",
        "door moved.",
    ]
    .iter()
    .map(|line| {
        stderr
            .lines()
            .position(|l| l == *line)
            .unwrap_or_else(|| panic!("stderr names `{line}`: {stderr}"))
    })
    .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "stderr names the lines in this order: {stderr}"
    );
    let status = first_reaper
        .join()
        .expect("reaper join")
        .expect("daemon wait");
    assert!(status.success(), "{status:?}");
    first_stdout.join().expect("stdout reader joins");
    first_stderr.join().expect("stderr reader joins");

    let (code, _, stderr) = run_cli(home, &["door", "keep"], "");
    assert_eq!(code, 0, "door keep: {stderr}");
    let stored = std::fs::read_to_string(home.join(crate::cli_provider::door::STORED_SETTING_FILE))
        .expect("the stored setting reads");
    let new_token = stored
        .strip_prefix("HTTPS_PROXY=http://gateway:")
        .and_then(|rest| rest.split_once(&format!("@127.0.0.1:{new_port}\n")))
        .map(|(token, _)| token.to_string())
        .unwrap_or_else(|| panic!("the stored setting names the new port: {stored:?}"));
    assert_ne!(new_token, old_token);

    let (second_daemon, second_stdout, second_stderr) = spawn_daemon_capturing_output(home);
    let second_reaper = second_daemon.reaper();
    let answer = door_answers(
        new_port,
        &door_connect_head(echo_port, &door_credential(&old_token)),
        1,
    )
    .remove(0);
    assert_eq!(
        answer.status, 407,
        "the old token does not pass the new port"
    );
    echo_through(new_port, &new_token, b"two");
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = second_reaper
        .join()
        .expect("reaper join")
        .expect("daemon wait");
    assert!(status.success(), "{status:?}");
    second_stdout.join().expect("stdout reader joins");
    second_stderr.join().expect("stderr reader joins");
}

/// A wrong passphrase for `door on` is refused before the running daemon is stopped: it goes on,
/// and no file changes. If after that, with the right passphrase, the write fails, the daemon is
/// stopped, both files are as before, and the message names how to restart it.
///
/// Fixture traps: the wrong passphrase needs at least 15 characters, or the rule about the length
/// would answer and not the hull. The limit of the file size is one byte above the policy, so its
/// backup fits and the new one does not.
#[test]
fn e2e_door_on_at_a_running_daemon_unlocks_before_the_stop_and_names_the_restart_after_a_failure() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (daemon, reaper) = start_daemon_for_test(home);
    let files = || {
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml reads"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json reads"),
        )
    };
    let before = files();

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        "a-wrong-passphrase-for-the-door\n",
    );
    let running = daemon.try_wait().expect("fixture: try_wait").is_none();
    assert!(running, "the daemon must keep running: {stderr}");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    for line in [
        "  daemon:       running - will be stopped",
        "error: key_root.bin does not open with this passphrase",
    ] {
        assert!(
            stderr.lines().any(|l| l == line),
            "stderr names `{line}`: {stderr}"
        );
    }
    assert!(!stderr.contains("daemon stopped."), "{stderr}");
    assert_eq!(files(), before);

    let (code, stdout, stderr) =
        crate::test_support::with_file_size_limit(before.1.len() as u64 + 1, || {
            run_cli(
                home,
                &["door", "on", "--port", "18080", "--confirm"],
                "test-passphrase-ok\n",
            )
        });
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(stderr.lines().any(|l| l == "daemon stopped."), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let failure = format!(
        "error: write policy: {}",
        std::io::Error::from_raw_os_error(libc::EFBIG)
    );
    assert_eq!(
        lines[lines.len().saturating_sub(2)..],
        [
            failure.as_str(),
            "hint:  restart daemon with 'gateway start'"
        ],
        "{stderr}"
    );
    assert_eq!(files(), before);
}
