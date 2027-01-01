//! Door and targets over the routes of a running daemon: a target, the limits of a tunnel with its
//! calls per minute and a check value count only after the reload, the port changes without a
//! restart, and a check value counts only at the port that it was computed for.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod door_routes`). ⛔ PATH TRAP: `super::`
//! is `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// Asserts that the door has ended `tunnel`: instead of a byte comes its end or a reset of the
/// connection. If the read runs into its deadline, the door still holds the tunnel, and the cell
/// fails with `what`.
fn assert_the_tunnel_ended(tunnel: &mut std::net::TcpStream, what: &str) {
    use std::io::{ErrorKind, Read};

    let mut byte = [0u8; 1];
    match tunnel.read(&mut byte) {
        Ok(0) => {}
        Ok(_) => panic!("{what}: the tunnel still carries a byte"),
        Err(e) => assert!(
            !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{what}: the tunnel is still open at the read deadline: {e}"
        ),
    }
}

/// A target that `POST /admin/tunnel/allow` allows in a running daemon counts only after `reload`:
/// before that the door refuses the tunnel to it, and after that it opens one, without a stop of
/// the daemon.
///
/// `GET /status` says when the door was used last: never after a connection without a valid login,
/// then the time of the refused tunnel, then the one of the open tunnel.
#[test]
fn e2e_a_target_allowed_over_the_route_passes_the_door_after_a_reload() {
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
    let credential = door_credential(&shown_door_token(&stdout, door_port));
    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (session, token) = open_daemon_session(home);
    let target = format!("127.0.0.1:{echo_port}");

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/tunnel/allow",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(r#"{{"target":"{target}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "tunnel allow: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["body"]["reload_required"], true);
    let shown = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/door", &[], b""),
    );
    assert_eq!(
        shown.status,
        200,
        "door show: {}",
        String::from_utf8_lossy(&shown.body)
    );
    assert_eq!(
        shown.json()["body"],
        serde_json::json!({
            "door": "on",
            "door_port": door_port,
            "bound_port": door_port,
            "offline_mode": false,
            "tunnel_setup": "complete",
            "tunnel_limits": {
                "max_calls_per_minute": 600,
                "max_payload_bytes": 10_000_000_000_u64,
                "max_runtime_ms": 0,
                "max_output_bytes": 10_000_000_000_u64,
            },
            "targets": [{ "host": "127.0.0.1", "port": echo_port }],
        }),
        "the read route names the target and the limits from the files"
    );
    let door_use = || {
        let status = admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/status", &[], b""),
        );
        status.json()["body"]["audit"]["door_use"].clone()
    };
    let stranger = door_credential(&"A".repeat(43));
    let unknown = door_answers(door_port, &door_connect_head(echo_port, &stranger), 1).remove(0);
    assert_eq!(unknown.status, 407, "fixture: a login the door refuses");
    assert_eq!(
        door_use(),
        serde_json::json!({ "state": "never" }),
        "a connection without a valid login is no use"
    );
    let refused = door_answers(door_port, &door_connect_head(echo_port, &credential), 1).remove(0);
    assert_eq!(
        refused.status, 403,
        "before the reload the door refuses the target"
    );
    let after_refusal = door_use();

    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(
        (code, stdout.as_str()),
        (0, "policy reloaded — the new rules are in effect.\n"),
        "{stderr}"
    );
    let mut tunnel = open_door_tunnels(door_port, echo_port, &credential, 1).remove(0);
    tunnel.write_all(b"ping").expect("send through the tunnel");
    let mut echo = [0u8; 4];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"ping");
    let while_open = door_use();
    drop(tunnel);
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");

    let tunnel_id = format!("tunnel_{target}");
    let chain = stopped_chain(home);
    let opened: Vec<(&str, &str, serde_json::Value)> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind == "TUNNEL_OPEN")
        .map(|r| {
            let used = serde_json::json!({ "state": "used", "ts": r.ts });
            (r.decision.as_str(), r.resource_ref.as_str(), used)
        })
        .collect();
    assert_eq!(
        opened,
        [
            ("deny", tunnel_id.as_str(), after_refusal),
            ("allow", tunnel_id.as_str(), while_open)
        ],
        "refused before the reload, opened after it; each is the last use of the door"
    );
}

/// Limits for tunnels that `POST /admin/policy/setting` sets in a running daemon count only after
/// `reload`: before that a tunnel takes more bytes than the new limit, and after that the door cuts
/// it at the first byte above (`LIMIT_BYTES_IN`), without a stop of the daemon. `GET /admin/policy`
/// names the hash that was shown, and `GET /admin/door` the limits of the file already before the
/// reload.
#[test]
fn e2e_policy_setting_tunnel_limits_cut_a_tunnel_only_after_a_reload() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(3);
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
    let credential = door_credential(&shown_door_token(&stdout, door_port));
    let target = format!("127.0.0.1:{echo_port}");
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", &target, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (session, token) = open_daemon_session(home);
    let echoed = |bytes: &[u8]| {
        let mut tunnel = open_door_tunnels(door_port, echo_port, &credential, 1).remove(0);
        tunnel.write_all(bytes).expect("send through the tunnel");
        let mut echo = vec![0u8; bytes.len()];
        tunnel.read_exact(&mut echo).expect("the echo comes back");
        assert_eq!(echo, bytes);
        tunnel
    };
    drop(echoed(b"ping!"));

    let shown = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/policy", &[], b""),
    )
    .json()["body"]["file"]["hash"]
        .as_str()
        .expect("the file hash")
        .to_string();
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(
                r#"{{"policy_hash":"{shown}","setting":{{"tunnel_limits":{{"sent_bytes":4,"received_bytes":1048576,"calls_per_minute":600}}}}}}"#
            )
            .as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "policy setting: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["body"]["reload_required"], true);
    let listed = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/door", &[], b""),
    );
    assert_eq!(
        listed.json()["body"]["tunnel_limits"],
        serde_json::json!({
            "max_calls_per_minute": 600,
            "max_payload_bytes": 4,
            "max_runtime_ms": 0,
            "max_output_bytes": 1_048_576,
        }),
        "the read route names the new limits of the file, before the reload"
    );
    drop(echoed(b"ping!"));

    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(
        (code, stdout.as_str()),
        (0, "policy reloaded — the new rules are in effect.\n"),
        "{stderr}"
    );
    let mut cut = echoed(b"ping");
    cut.write_all(b"!").expect("send the byte over the limit");
    assert_the_tunnel_ended(&mut cut, "at the byte over the limit");
    drop(cut);
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");

    let closed: Vec<String> = stopped_chain(home)
        .records()
        .iter()
        .filter(|r| r.event_kind == "TUNNEL_CLOSE")
        .map(|r| r.reason_code.clone())
        .collect();
    assert_eq!(closed.len(), 3, "three tunnels: {closed:?}");
    assert_eq!(
        (
            closed.iter().position(|reason| reason == "LIMIT_BYTES_IN"),
            closed
                .iter()
                .filter(|reason| *reason == "LIMIT_BYTES_IN")
                .count()
        ),
        (Some(2), 1),
        "only the tunnel after the reload meets the limit: {closed:?}"
    );
}

/// The calls per minute that `POST /admin/policy/setting` sets for the tunnels in a running daemon
/// count only after `reload`, and the counter goes on across it: with 4 calls the third and the
/// fourth tunnel of the minute open, and the fifth is refused with `RATE_LIMIT_EXCEEDED`, although
/// two of them came before the reload. Fixture trap: all five fall into the first minute of the
/// counter, which begins with the first tunnel.
#[test]
fn e2e_policy_setting_calls_per_minute_hold_after_a_reload_and_count_on() {
    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(4);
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
    let credential = door_credential(&shown_door_token(&stdout, door_port));
    let target = format!("127.0.0.1:{echo_port}");
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", &target, "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (session, token) = open_daemon_session(home);
    drop(open_door_tunnels(door_port, echo_port, &credential, 1));

    let shown = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/policy", &[], b""),
    )
    .json()["body"]["file"]["hash"]
        .as_str()
        .expect("the file hash")
        .to_string();
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(
                r#"{{"policy_hash":"{shown}","setting":{{"tunnel_limits":{{"sent_bytes":9,"received_bytes":9,"calls_per_minute":4}}}}}}"#
            )
            .as_bytes(),
        ),
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    drop(open_door_tunnels(door_port, echo_port, &credential, 1));
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload: {stderr}");
    drop(open_door_tunnels(door_port, echo_port, &credential, 2));
    let fifth = door_answers(door_port, &door_connect_head(echo_port, &credential), 1);
    assert_eq!(fifth[0].status, 403, "the fifth of the minute");
    assert_eq!(
        fifth[0].json()["detail"],
        "tunnel denied by policy: too many connections, the limit is 4 per minute - only the user \
         can change it, in the app under Services",
        "the limit in force, not the one of the start"
    );
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");
    let opened: Vec<(String, String)> = stopped_chain(home)
        .records()
        .iter()
        .filter(|r| r.event_kind == "TUNNEL_OPEN")
        .map(|r| (r.decision.clone(), r.reason_code.clone()))
        .collect();
    let refused: Vec<usize> = (0..opened.len())
        .filter(|&i| opened[i].0 == "deny")
        .collect();
    assert_eq!((opened.len(), refused), (5, vec![4]), "{opened:?}");
    assert_eq!(opened[4].1, "RATE_LIMIT_EXCEEDED");
}

/// A check value that `POST /admin/door/token` sets in a running daemon counts only after `reload`:
/// before that the door lets only the old token in, and after that only the new one. Its token is
/// made by `gateway door token` and never by the daemon, and it is neither in the output of the
/// daemon nor in the chain.
#[test]
fn e2e_a_check_value_set_over_the_route_admits_only_the_new_token_after_a_reload() {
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
    let door_status = |token: &str| {
        door_answers(
            door_port,
            &door_connect_head(echo_port, &door_credential(token)),
            1,
        )
        .remove(0)
        .status
    };

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (code, stdout, stderr) = run_cli(home, &["door", "token"], "");
    assert_eq!(code, 0, "door token: {stderr}");
    let new_token = shown_door_token(&stdout, door_port);
    let check = stdout
        .lines()
        .nth(2)
        .and_then(|line| line.strip_prefix("token_sha256="))
        .unwrap_or_else(|| panic!("the check value: {stdout}"))
        .to_string();
    let (session, token) = open_daemon_session(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/door/token",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(r#"{{"token_sha256":"{check}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "door token route: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        door_status(&new_token),
        407,
        "before the reload the new token does not pass"
    );
    echo_through(&old_token, b"one");

    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(
        (code, stdout.as_str()),
        (0, "policy reloaded — the new rules are in effect.\n"),
        "{stderr}"
    );
    assert_eq!(
        door_status(&old_token),
        407,
        "after the reload the old token no longer passes"
    );
    echo_through(&new_token, b"two");
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let daemon_stderr = stderr_r.join().expect("stderr reader joins");
    let raw = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the audit file reads");
    let credential = door_credential(&new_token);
    for secret in [new_token.as_str(), credential.as_str()] {
        assert!(!daemon_stdout.contains(secret), "the daemon's stdout");
        assert!(!daemon_stderr.contains(secret), "the daemon's stderr");
        assert!(!raw.contains(secret), "the audit file");
    }
}

/// If somebody has changed the port in `config.toml` by hand while the daemon runs, the proxy
/// setting of `gateway door token` names that port, and `POST /admin/door/token` refuses its check
/// value: also after `reload` the door at the bound port lets only the previous token in and not
/// the new one.
#[test]
fn e2e_the_check_value_route_refuses_while_the_config_names_another_port() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(1);
    let (door_port, other_port) = (free_door_port(), free_door_port());
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &door_port.to_string(), "--confirm"],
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

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let config = crate::config::load(&config_path).expect("fixture: config.toml loads");
    std::fs::write(
        &config_path,
        crate::config::to_toml(&crate::config::GatewayConfig {
            door_port: std::num::NonZeroU16::new(other_port),
            ..config
        }),
    )
    .expect("fixture: config.toml names another port");
    let (code, stdout, stderr) = run_cli(home, &["door", "token"], "");
    assert_eq!(code, 0, "door token: {stderr}");
    let new_token = shown_door_token(&stdout, other_port);
    let check = stdout
        .lines()
        .nth(2)
        .and_then(|line| line.strip_prefix("token_sha256="))
        .unwrap_or_else(|| panic!("the check value: {stdout}"))
        .to_string();
    let (session, token) = open_daemon_session(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/door/token",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(r#"{{"token_sha256":"{check}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        (
            resp.status,
            resp.json()["detail"].as_str().map(str::to_owned)
        ),
        (
            403,
            Some(format!(
                "the door listens on port {door_port}, config.toml names port {other_port} \
                 - restart the gateway and then renew the token, or undo the change"
            ))
        ),
        "door token route: {}",
        String::from_utf8_lossy(&resp.body)
    );

    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload: {stderr}");
    let new_status = door_answers(
        door_port,
        &door_connect_head(echo_port, &door_credential(&new_token)),
        1,
    )
    .remove(0)
    .status;
    assert_eq!(new_status, 407, "the new token does not pass");
    let mut tunnel =
        open_door_tunnels(door_port, echo_port, &door_credential(&old_token), 1).remove(0);
    tunnel.write_all(b"one").expect("send through the tunnel");
    let mut echo = [0u8; 3];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"one", "the previous token passes");
    drop(tunnel);
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");
}

/// `POST /admin/door/token` also sets the check value of a proxy setting for another port
/// (`gateway door token --port`). After `reload` the door at its port lets neither the token of
/// that setting in, since its check value is for the other port, nor the previous one.
#[test]
fn e2e_a_check_value_for_another_port_admits_no_token_at_the_door() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(1);
    let (door_port, other_port) = (free_door_port(), free_door_port());
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &door_port.to_string(), "--confirm"],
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

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "token", "--port", &other_port.to_string()],
        "",
    );
    assert_eq!(code, 0, "door token --port: {stderr}");
    let new_token = shown_door_token(&stdout, other_port);
    let check = stdout
        .lines()
        .nth(2)
        .and_then(|line| line.strip_prefix("token_sha256="))
        .unwrap_or_else(|| panic!("the check value: {stdout}"))
        .to_string();
    let (session, token) = open_daemon_session(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/door/token",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(r#"{{"token_sha256":"{check}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "door token route: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let mut tunnel =
        open_door_tunnels(door_port, echo_port, &door_credential(&old_token), 1).remove(0);
    tunnel.write_all(b"one").expect("send through the tunnel");
    let mut echo = [0u8; 3];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"one", "before the reload the previous token passes");
    drop(tunnel);

    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload: {stderr}");
    let door_status = |token: &str| {
        door_answers(
            door_port,
            &door_connect_head(echo_port, &door_credential(token)),
            1,
        )
        .remove(0)
        .status
    };
    assert_eq!(
        door_status(&new_token),
        407,
        "the token of a setting for another port does not pass"
    );
    assert_eq!(
        door_status(&old_token),
        407,
        "the previous token no longer passes"
    );
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");
}

/// If somebody has changed the port in `config.toml` by hand, the next start binds the door there,
/// and it does not let the previous token in, whose check value is for the port before.
#[test]
fn e2e_a_door_port_changed_by_hand_admits_no_previous_token_after_the_restart() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(1);
    let (door_port, other_port) = (free_door_port(), free_door_port());
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &door_port.to_string(), "--confirm"],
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

    let (first_daemon, first_stdout, first_stderr) = spawn_daemon_capturing_output(home);
    let first_reaper = first_daemon.reaper();
    let mut tunnel = open_door_tunnels(door_port, echo_port, &door_credential(&token), 1).remove(0);
    tunnel.write_all(b"one").expect("send through the tunnel");
    let mut echo = [0u8; 3];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"one", "the token passes at its port");
    drop(tunnel);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = first_reaper
        .join()
        .expect("reaper join")
        .expect("daemon wait");
    assert!(status.success(), "{status:?}");
    first_stdout.join().expect("stdout reader joins");
    first_stderr.join().expect("stderr reader joins");

    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let config = crate::config::load(&config_path).expect("fixture: config.toml loads");
    std::fs::write(
        &config_path,
        crate::config::to_toml(&crate::config::GatewayConfig {
            door_port: std::num::NonZeroU16::new(other_port),
            ..config
        }),
    )
    .expect("fixture: config.toml names another port");

    let (second_daemon, second_stdout, second_stderr) = spawn_daemon_capturing_output(home);
    let second_reaper = second_daemon.reaper();
    let answer = door_answers(
        other_port,
        &door_connect_head(echo_port, &door_credential(&token)),
        1,
    )
    .remove(0);
    assert_eq!(
        answer.status, 407,
        "the previous token does not pass at the new port"
    );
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

/// `POST /admin/door/port` moves the door of a running daemon to a new port without a restart, with
/// the check value of `gateway door token --port`. After that the new port lets only the new token
/// in, the old one accepts nothing any more, a tunnel that was open before ends, and
/// `GET /admin/policy` names no change. The new token is neither in the output of the daemon nor in
/// the chain.
#[test]
fn e2e_the_door_moves_to_a_new_port_without_a_restart() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(2);
    let (old_port, new_port) = (free_door_port(), free_door_port());
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    home_for_local_targets(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", &old_port.to_string(), "--confirm"],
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

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let mut opened =
        open_door_tunnels(old_port, echo_port, &door_credential(&old_token), 1).remove(0);
    opened.write_all(b"one").expect("send through the tunnel");
    let mut echo = [0u8; 3];
    opened.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"one");

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "token", "--port", &new_port.to_string()],
        "",
    );
    assert_eq!(code, 0, "door token --port: {stderr}");
    let new_token = shown_door_token(&stdout, new_port);
    let check = stdout
        .lines()
        .nth(2)
        .and_then(|line| line.strip_prefix("token_sha256="))
        .unwrap_or_else(|| panic!("the check value: {stdout}"))
        .to_string();
    let (session, token) = open_daemon_session(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/door/port",
            &[("Authorization", &format!("Bearer {token}"))],
            format!(r#"{{"port":{new_port},"token_sha256":"{check}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "door port route: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["body"]["door_port"], new_port);

    assert_the_tunnel_ended(&mut opened, "opened before the move");
    crate::test_support::wait_until_refused(
        std::net::SocketAddr::from(([127, 0, 0, 1], old_port)),
        std::time::Duration::from_secs(5),
    );
    let mut moved =
        open_door_tunnels(new_port, echo_port, &door_credential(&new_token), 1).remove(0);
    moved.write_all(b"two").expect("send through the tunnel");
    moved.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"two");
    assert_eq!(
        door_answers(
            new_port,
            &door_connect_head(echo_port, &door_credential(&old_token)),
            1
        )
        .remove(0)
        .status,
        407,
        "the old token does not pass the new port"
    );
    let policy = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/policy", &[], b""),
    );
    assert_eq!(
        policy.json()["body"]["changes"],
        serde_json::json!([]),
        "{}",
        String::from_utf8_lossy(&policy.body)
    );
    drop(session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let daemon_stderr = stderr_r.join().expect("stderr reader joins");
    let raw = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the audit file reads");
    let credential = door_credential(&new_token);
    for secret in [new_token.as_str(), credential.as_str()] {
        assert!(!daemon_stdout.contains(secret), "the daemon's stdout");
        assert!(!daemon_stderr.contains(secret), "the daemon's stderr");
        assert!(!raw.contains(secret), "the audit file");
    }
}
