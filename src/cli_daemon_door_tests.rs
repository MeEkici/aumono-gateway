//! The door of a real daemon: start, report and stop, what its bind needs, a full door next to the
//! kill switch, the reload that decides who gets through, and which threads, sockets and memory are
//! left after many connections.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod door`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// The time limit for a start that has to fail: that takes seconds, and one that runs instead never
/// ends by itself.
const START_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// The `detail` of a bind to the socket of `home` that succeeded.
fn socket_bound(home: &std::path::Path) -> String {
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    format!("status:success;type:unix;path:{}", socket.display())
}

/// A connection between two addresses on 127.0.0.1 in `/proc/net/tcp`: the ports, `tx` as the bytes
/// that are sent and not acknowledged, `rx` as the ones that are received and not read, and the
/// inode of the socket, which is 0 once no descriptor holds it any more.
struct LoopbackSocket {
    local: u16,
    remote: u16,
    tx: u64,
    rx: u64,
    inode: u64,
}

/// The connections between addresses on 127.0.0.1 in `/proc/net/tcp`; sockets that listen (remote
/// address 0) are not among them.
/// ⛔ FIXTURE TRAP: `/proc/net/tcp` has the IPv4 address in the byte order of the computer, so
/// `0100007F` is only right on a little-endian one.
fn loopback_sockets() -> Vec<LoopbackSocket> {
    let table = std::fs::read_to_string("/proc/net/tcp").expect("fixture: read /proc/net/tcp");
    let loopback_port = |field: &str| -> Option<u16> {
        let (addr, port) = field.split_once(':')?;
        if addr != "0100007F" {
            return None;
        }
        u16::from_str_radix(port, 16).ok()
    };
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (tx, rx) = fields.get(4)?.split_once(':')?;
            Some(LoopbackSocket {
                local: loopback_port(fields.get(1)?)?,
                remote: loopback_port(fields.get(2)?)?,
                tx: u64::from_str_radix(tx, 16).ok()?,
                rx: u64::from_str_radix(rx, 16).ok()?,
                inode: fields.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// The queues `(tx, rx)` of the connection from `local` to `remote` on 127.0.0.1; `None` if there
/// is none.
fn loopback_queues(local: u16, remote: u16) -> Option<(u64, u64)> {
    loopback_sockets()
        .into_iter()
        .find(|s| s.local == local && s.remote == remote)
        .map(|s| (s.tx, s.rx))
}

/// The number of connections on 127.0.0.1 with this local and this remote port (`None` means any)
/// whose socket is still held by a descriptor.
/// ⛔ FIXTURE TRAP: a socket that is fully closed for TCP is not in the table any more, also if a
/// descriptor still holds it, so only open and half-closed connections are counted.
fn held_sockets(local: Option<u16>, remote: Option<u16>) -> usize {
    loopback_sockets()
        .iter()
        .filter(|s| s.inode != 0)
        .filter(|s| local.is_none_or(|p| s.local == p) && remote.is_none_or(|p| s.remote == p))
        .count()
}

/// The number of threads of the daemon in `/proc/<pid>/status`.
/// ⛔ FIXTURE TRAP: `status` can be read for a process that is not dumpable too, but its directory
/// `fd` cannot, so `held_sockets` counts through `/proc/net/tcp`.
fn daemon_threads(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("fixture: read /proc/<pid>/status of the daemon");
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .expect("fixture: /proc/<pid>/status names the threads")
}

/// The anonymous memory of the daemon in kB from `/proc/<pid>/status`: `RssAnon` plus `VmSwap`.
/// ⛔ FIXTURE TRAP: if the computer swaps out pages of the daemon, they leave `RssAnon` and count in
/// `VmSwap` (proc(5); this is not checked here), so without the sum a leak could look like a
/// decrease.
fn daemon_anon_memory_kb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("fixture: read /proc/<pid>/status of the daemon");
    let kb = |field: &str| -> u64 {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .and_then(|value| value.trim().strip_suffix(" kB"))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or_else(|| panic!("fixture: /proc/<pid>/status names {field} in kB"))
    };
    kb("RssAnon:") + kb("VmSwap:")
}

/// Waits until the daemon has read what `client` has sent to the door: first everything is
/// acknowledged, so the send queue of the client is empty, and then the receive queue on the side
/// of the door is empty. Only a read by the daemon does that, so it has accepted the connection.
fn wait_until_the_door_read(client: &std::net::TcpStream, door_port: u16) {
    use std::time::{Duration, Instant};

    let client_port = client.local_addr().expect("fixture: client address").port();
    let deadline = Instant::now() + Duration::from_secs(5);
    let queues = |local: u16, remote: u16| {
        loopback_queues(local, remote).expect("fixture: the door connection is in /proc/net/tcp")
    };
    while queues(client_port, door_port).0 != 0 {
        assert!(
            Instant::now() < deadline,
            "HANG: the door has not acknowledged what the client sent"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    while queues(door_port, client_port).1 != 0 {
        assert!(
            Instant::now() < deadline,
            "HANG: the door has not read what the client sent"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Waits up to 10 s until `ready` is true; after that the cell fails with `what`.
fn poll_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready() {
        assert!(
            std::time::Instant::now() < deadline,
            "HANG: {what} not within 10 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A daemon with a door. When the PID file is there, the records of the bind of the door are the
/// last ones on the disk, behind the ones of the socket. A wrong login gets 407, and the right one
/// a tunnel to the target.
///
/// `gateway stop` cuts the open tunnel, whose TUNNEL_CLOSE comes before GATEWAY_STOPPED. The report
/// of the start names the bound door and its destination as one for a tunnel, without a promise
/// about TLS. Neither login is in stdout, stderr or the audit file.
#[test]
fn e2e_door_reports_its_address_tunnels_and_closes_before_the_daemon_stops() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server();
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(
        home,
        &door_policy_json(echo_port, true, Some(&check)),
        door_port,
    );
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();

    let door_bound = format!("status:success;type:tcp;addr:127.0.0.1:{door_port}");
    let on_disk = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads while the daemon runs");
    let last = on_disk.records().last().expect("the chain is not empty");
    assert_eq!(
        (last.event_kind.as_str(), last.detail.as_str()),
        ("BIND_RESULT", door_bound.as_str()),
        "the door's bind records must be on disk before the pid file"
    );

    let answer = door_answers(
        door_port,
        &door_connect_head(echo_port, DOOR_WRONG_CREDENTIAL),
        1,
    )
    .remove(0);
    assert_eq!(answer.status, 407, "a wrong credential gets 407");

    let mut tunnel = open_door_tunnels(door_port, echo_port, DOOR_CREDENTIAL, 1).remove(0);
    tunnel.write_all(b"ping").expect("send through the tunnel");
    let mut echo = [0u8; 4];
    tunnel.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"ping");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let stdout = stdout_r.join().expect("stdout reader joins");
    let stderr = stderr_r.join().expect("stderr reader joins");

    assert!(
        stdout.contains(&format!("\n  door:           127.0.0.1:{door_port}\n")),
        "the report names the bound door: {stdout}"
    );
    assert!(
        stdout.contains("\n  destinations:   1 (tunnel)\n"),
        "the report names the tunnel destination without a TLS promise: {stdout}"
    );

    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads after the stop");
    let records = chain.records();
    let socket_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_RESULT" && r.detail == socket_bound(home))
        .expect("the socket is bound");
    let door_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_RESULT" && r.detail == door_bound)
        .expect("the door is bound");
    assert!(socket_at < door_at, "the door binds after the socket");
    let tunnel_id = format!("tunnel_127.0.0.1:{echo_port}");
    let opened = records
        .iter()
        .position(|r| {
            r.event_kind == "TUNNEL_OPEN"
                && r.decision == "allow"
                && r.subject_id == "proxy"
                && r.resource_ref == tunnel_id
        })
        .expect("the tunnel opened");
    let closed = records
        .iter()
        .position(|r| {
            r.event_kind == "TUNNEL_CLOSE"
                && r.reason_code == "GATEWAY_SHUTDOWN"
                && r.resource_ref == tunnel_id
        })
        .expect("the stop cut the tunnel");
    let stopped = records.len() - 1;
    assert_eq!(
        records[stopped].event_kind, "GATEWAY_STOPPED",
        "the chain ends with GATEWAY_STOPPED"
    );
    assert!(
        opened < closed && closed < stopped,
        "the tunnel closes before the daemon stops: open {opened}, close {closed}, stopped {stopped}"
    );

    let raw = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the audit file reads");
    for credential in [DOOR_CREDENTIAL, DOOR_WRONG_CREDENTIAL] {
        assert!(!stdout.contains(credential), "a credential in stdout");
        assert!(!stderr.contains(credential), "a credential in stderr");
        assert!(!raw.contains(credential), "a credential in the audit file");
    }
}

/// GATEWAY_STOPPED gets into the chain only after the connections of the door have ended. A
/// connection whose head is not complete sees no flag and holds up the stop: while it is open,
/// there is no GATEWAY_STOPPED on the disk, and after it is closed, the daemon ends in order and
/// the chain with GATEWAY_STOPPED, without running into the time limit.
///
/// ⛔ FIXTURE TRAPS:
/// - The stop comes only after the daemon has read what the connection sends
///   (`wait_until_the_door_read`). If it were still in the queue, the door would have nothing to
///   wait for, and GATEWAY_STOPPED would come at once. `/proc/<pid>/fd` is of no use here: the
///   daemon is not dumpable (`PR_SET_DUMPABLE` 0), and the kernel refuses the read to the own
///   account too.
/// - The 1.5 s only decide whether the cell notices the error: a daemon that did not wait for the
///   door would record GATEWAY_STOPPED within a fraction of a second. Under load that may be too
///   short, and then the cell would stay green. With a daemon that waits it is green as long as the
///   head of the held connection does not run into its time limit (`CONNECTION_TIMEOUT` from the
///   moment it was accepted).
#[test]
fn e2e_daemon_books_stopped_only_after_its_door_has_drained() {
    use std::io::Write;
    use std::time::Duration;

    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().to_path_buf();
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(&home, &door_policy_json(9, true, Some(&check)), door_port);
    let key = derive_test_hmac_key(&home, b"test-passphrase-ok");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(&home);
    let reaper = daemon.reaper();

    let mut held = door_client(door_port);
    held.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\n")
        .expect("send a head without its end");
    wait_until_the_door_read(&held, door_port);

    let stop_home = home.clone();
    let stopper = std::thread::spawn(move || run_cli(&stop_home, &["stop"], ""));
    std::thread::sleep(Duration::from_millis(1500));
    let during = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads while the door drains");
    assert!(
        during
            .records()
            .iter()
            .all(|r| r.event_kind != "GATEWAY_STOPPED"),
        "GATEWAY_STOPPED is on disk while a door connection is still open"
    );

    drop(held);
    let (code, _, stderr) = stopper.join().expect("the stop thread joins");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");

    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads after the stop");
    let last = chain.records().last().expect("the chain is not empty");
    assert_eq!(
        (last.event_kind.as_str(), last.detail.as_str()),
        ("GATEWAY_STOPPED", "graceful shutdown")
    );
}

/// With a REAL daemon `GET /admin/policy` compares the port of the door in the config with the
/// bound one, here the one of the start. The same port is no change, and another one gives exactly
/// one entry, which takes effect only with the restart.
#[test]
fn e2e_policy_show_compares_the_door_port_with_the_start() {
    let (door_port, next_port) = (free_door_port(), free_door_port());
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);
    let (_daemon, reaper) = start_daemon_for_test(home);
    let show = || {
        let request = crate::test_support::http_request("GET", "/admin/policy", &[], b"");
        admin_exchange(home, &request).json()
    };

    let shown = show();
    assert_eq!(shown["body"]["changes"], serde_json::json!([]), "{shown}");

    let path = home.join(CONFIG_FILE);
    let mut cfg = crate::config::load(&path).expect("fixture: config must load");
    cfg.door_port = std::num::NonZeroU16::new(next_port);
    crate::persist::atomic_write(&path, crate::config::to_toml(&cfg).as_bytes())
        .expect("fixture: config must be written");
    let shown = show();
    let want = serde_json::json!([{
        "kind": "changed",
        "path": ["config", "door_port"],
        "old": door_port.to_string(),
        "new": next_port.to_string(),
        "effect": "restart",
    }]);
    assert_eq!(shown["body"]["changes"], want, "{shown}");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// If the policy does not allow `127.0.0.1`, a start with `door_port` fails at the door: the socket
/// is bound already, the door gets a BIND_DENY with its address, it is exit 1, and neither the PID
/// file nor the socket file is left.
#[test]
fn e2e_door_port_without_the_loopback_capability_stops_the_start_at_the_bind() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, false, Some(&check)), door_port);

    let Some((code, _, stderr)) =
        run_cli_within(home, &["start"], "test-passphrase-ok\n", START_DEADLINE)
    else {
        panic!("the start must end on its own, it ran past {START_DEADLINE:?}");
    };
    assert_eq!(code, 1, "the start must fail at the door: {stderr}");
    assert_line(&stderr, "error: door: denied: NO_MATCHING_CAPABILITY");

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let chain =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("the chain loads");
    let records = chain.records();
    let socket_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_RESULT" && r.detail == socket_bound(home))
        .expect("the socket was bound first");
    let reference = format!("tcp:127.0.0.1:{door_port}");
    let denied_at = records
        .iter()
        .position(|r| {
            r.event_kind == "BIND_DENY"
                && r.reason_code == "NO_MATCHING_CAPABILITY"
                && r.resource_ref == reference
        })
        .expect("BIND_DENY for the door");
    assert!(
        socket_at < denied_at,
        "the door is denied after the socket was bound"
    );
    assert!(
        !home.join(crate::cli_util::PID_FILE).exists(),
        "no pid file"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "the socket file is gone again"
    );
}

/// If the port of the door is in use, the start fails: the records of the bind of the socket come
/// before the BIND_INTENT of the door and its BIND_RESULT `io_error`, it is exit 1 with the port
/// and what helps, and the socket file that was there already is gone.
#[test]
fn e2e_busy_door_port_stops_the_start_and_removes_the_socket_file() {
    let holder =
        std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: a listener holds the port");
    let door_port = holder.local_addr().expect("fixture: holder address").port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);

    let Some((code, _, stderr)) =
        run_cli_within(home, &["start"], "test-passphrase-ok\n", START_DEADLINE)
    else {
        panic!("the start must end on its own, it ran past {START_DEADLINE:?}");
    };
    assert_eq!(code, 1, "the start must fail at the busy door: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: door: port {door_port} is in use by another program - stop that program, or \
             move the door: 'gateway door token --port <N>', then 'gateway door move --port <N>'"
        ),
    );

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let chain =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("the chain loads");
    let records = chain.records();
    let socket_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_RESULT" && r.detail == socket_bound(home))
        .expect("the socket was bound first");
    let intent = format!("type:tcp;addr:127.0.0.1:{door_port}");
    let intent_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_INTENT" && r.detail == intent)
        .expect("BIND_INTENT for the door");
    let failed = format!(
        "status:io_error;type:tcp;{}",
        std::io::Error::from_raw_os_error(libc::EADDRINUSE)
    );
    let failed_at = records
        .iter()
        .position(|r| r.event_kind == "BIND_RESULT" && r.detail == failed)
        .expect("BIND_RESULT io_error for the door");
    assert!(
        socket_at < intent_at && intent_at < failed_at,
        "socket {socket_at}, door intent {intent_at}, door result {failed_at}"
    );
    assert!(
        !home.join(crate::cli_util::PID_FILE).exists(),
        "no pid file"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "the socket file is gone again"
    );
    drop(holder);
}

/// A start with `door_port` whose policy has no check value (`network.door`) ends when config and
/// policy are compared, before any bind: exit 1 with the message, a GATEWAY_START_REJECTED
/// `CONFIG_POLICY_MISMATCH` with the same text as its detail, no record of a bind, and neither a
/// PID file nor a socket file.
#[test]
fn e2e_door_port_without_a_door_check_value_is_refused_at_start() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_door(home, &door_policy_json(9, true, None), door_port);

    let Some((code, _, stderr)) =
        run_cli_within(home, &["start"], "test-passphrase-ok\n", START_DEADLINE)
    else {
        panic!("the start must end on its own, it ran past {START_DEADLINE:?}");
    };
    assert_eq!(code, 1, "the start must be refused: {stderr}");
    let message = "config/policy mismatch: door_port is set, but the policy has no network.door";
    assert_line(&stderr, &format!("error: {message}"));
    assert_line(
        &stderr,
        "hint:  run 'gateway door off'; 'gateway door on --port <N>' then opens the door again",
    );

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let chain =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("the chain loads");
    let last = chain.records().last().expect("the chain is not empty");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            behind_the_writer(&last.detail)
        ),
        ("GATEWAY_START_REJECTED", "CONFIG_POLICY_MISMATCH", message)
    );
    assert!(
        chain
            .records()
            .iter()
            .all(|r| !r.event_kind.starts_with("BIND_")),
        "no bind before the refusal"
    );
    assert!(
        !home.join(crate::cli_util::PID_FILE).exists(),
        "no pid file"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "no socket file"
    );
}

/// Without `door_port` the daemon opens no TCP port: the chain has exactly one BIND_INTENT, the one
/// of the socket, and every bind records one before. The report of the start names no door.
#[test]
fn e2e_daemon_without_a_door_port_binds_no_tcp_port() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let stdout = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");

    let chain =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("the chain loads");
    let intents: Vec<&str> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind == "BIND_INTENT")
        .map(|r| r.detail.as_str())
        .collect();
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    assert_eq!(intents, [format!("type:unix;path:{}", socket.display())]);
    assert!(
        !stdout.contains("door:"),
        "the report names no door: {stdout}"
    );
}

/// If the door is full, the socket can still be reached: the 65th connection of the door gets a
/// `503`, and the kill switch over the route of the socket works all the same and cuts every open
/// tunnel of the door with `KILL_SWITCH_ACTIVE`.
/// ⛔ FIXTURE TRAP: the 65th connection sends nothing, since with unread bytes the kernel would send
/// RST and not FIN at the close and drop the `503`.
#[test]
fn e2e_a_full_door_keeps_the_socket_reachable_and_the_kill_switch_cuts_every_door_tunnel() {
    use std::io::Read;

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(64);
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(
        home,
        &door_policy_json(echo_port, true, Some(&check)),
        door_port,
    );
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();

    let mut tunnels = open_door_tunnels(door_port, echo_port, DOOR_CREDENTIAL, 64);
    let full = door_answers(door_port, b"", 1).remove(0);
    assert_eq!(
        full.status, 503,
        "the 65th door connection finds the door full"
    );

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("POST", "/admin/kill-switch/trigger", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "the socket answers while the door is full: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["body"]["active"], true);
    for tunnel in &mut tunnels {
        let mut byte = [0u8; 1];
        let read = tunnel
            .read(&mut byte)
            .expect("the kill switch cuts the door tunnel");
        assert_eq!(read, 0, "a cut door tunnel ends without a byte");
    }
    drop(tunnels);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");

    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads after the stop");
    let records = chain.records();
    let tunnel_id = format!("tunnel_127.0.0.1:{echo_port}");
    let triggered = records
        .iter()
        .position(|r| r.event_kind == "KILL_SWITCH_TRIGGERED")
        .expect("the kill switch is booked");
    let opened: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.event_kind == "TUNNEL_OPEN" && r.decision == "allow" && r.resource_ref == tunnel_id
        })
        .map(|(at, _)| at)
        .collect();
    let closed: Vec<(usize, &str)> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.event_kind == "TUNNEL_CLOSE" && r.resource_ref == tunnel_id)
        .map(|(at, r)| (at, r.reason_code.as_str()))
        .collect();
    assert_eq!(opened.len(), 64, "every door tunnel opened");
    assert!(
        opened.iter().all(|&at| at < triggered),
        "the door tunnels opened before the kill switch"
    );
    assert_eq!(closed.len(), 64, "every door tunnel closed");
    assert!(
        closed
            .iter()
            .all(|&(at, reason)| at > triggered && reason == "KILL_SWITCH_ACTIVE"),
        "the kill switch cut every door tunnel: {closed:?}"
    );
}

/// `gateway reload` decides at once who gets through the door, and the door stays bound: with a new
/// check value the new login gets through and the old one does not any more, and an open tunnel
/// ends with `POLICY_CHANGED`. A policy without `network.door` is activated too, and after that
/// every login gets a `407`.
/// ⛔ FIXTURE TRAP: the cell waits until the second tunnel is closed before the next reload, or that
/// would end it with `POLICY_CHANGED` and not with `CLIENT_CLOSED`.
#[test]
fn e2e_a_reload_decides_at_once_who_passes_the_door_and_the_door_stays_bound() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(2);
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let first = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(
        home,
        &door_policy_json(echo_port, true, Some(&first)),
        door_port,
    );
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let reload_to = |policy_json: &str| {
        std::fs::write(home.join("policy.json"), policy_json).expect("fixture: write the policy");
        e2e_confirm_policy(home, "test-passphrase-ok");
        let (code, stdout, stderr) = run_cli(home, &["reload"], "");
        assert_eq!(code, 0, "reload: {stderr}");
        assert_eq!(stdout, POLICY_RELOADED);
    };
    let status_for = |credential: &str| {
        door_answers(door_port, &door_connect_head(echo_port, credential), 1)
            .remove(0)
            .status
    };

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();

    let mut kept = open_door_tunnels(door_port, echo_port, DOOR_CREDENTIAL, 1).remove(0);
    assert_eq!(
        status_for(DOOR_NEXT_CREDENTIAL),
        407,
        "the next credential before the reload"
    );

    let next = door_check_value(door_port, DOOR_NEXT_CREDENTIAL);
    reload_to(&door_policy_json(echo_port, true, Some(&next)));
    let mut byte = [0u8; 1];
    let read = kept
        .read(&mut byte)
        .expect("the reload cuts the open door tunnel");
    assert_eq!(read, 0, "a cut door tunnel ends without a byte");
    assert_eq!(
        status_for(DOOR_CREDENTIAL),
        407,
        "the old credential after the reload"
    );
    let mut second = open_door_tunnels(door_port, echo_port, DOOR_NEXT_CREDENTIAL, 1).remove(0);
    second.write_all(b"ping").expect("send through the tunnel");
    let mut echo = [0u8; 4];
    second.read_exact(&mut echo).expect("the echo comes back");
    assert_eq!(&echo, b"ping");
    drop(second);
    poll_until("the door closes the second tunnel", || {
        held_sockets(Some(door_port), None) == 0
    });

    reload_to(&door_policy_json(echo_port, true, None));
    assert_eq!(
        status_for(DOOR_NEXT_CREDENTIAL),
        407,
        "a door without a check value lets nobody through"
    );
    drop(kept);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");

    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads after the stop");
    let tunnel_id = format!("tunnel_127.0.0.1:{echo_port}");
    let tunnel: Vec<(&str, &str)> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("TUNNEL_") && r.resource_ref == tunnel_id)
        .map(|r| match r.event_kind.as_str() {
            "TUNNEL_OPEN" => ("TUNNEL_OPEN", r.decision.as_str()),
            kind => (kind, r.reason_code.as_str()),
        })
        .collect();
    assert_eq!(
        tunnel,
        [
            ("TUNNEL_OPEN", "allow"),
            ("TUNNEL_CLOSE", "POLICY_CHANGED"),
            ("TUNNEL_OPEN", "allow"),
            ("TUNNEL_CLOSE", "CLIENT_CLOSED"),
        ]
    );
}

/// After 200 refused and 50 whole connections of the door the daemon has no thread and no socket
/// more than before, and a refusal before the login is not in the chain.
///
/// ⛔ FIXTURE TRAPS:
/// - The number of idle threads is taken after a first answer of the door, since its thread may be
///   missing before, and it is the smallest of 20 samples, so the thread of that first connection
///   does not count. A single lost thread is only noticed if it is not in that number already.
/// - A batch has 25 connections, so two that overlap stay below the 64 places of the door.
/// - The daemon closes the sockets of a tunnel before it records its end, so the records are
///   counted only when the threads of the connections have ended, after which nothing is recorded
///   any more, and the expected number is there. If the number of idle threads had a passing one in
///   it, the wait for the threads would end too early.
#[test]
fn e2e_the_door_returns_to_its_idle_threads_and_sockets_after_250_connections() {
    use std::io::{Read, Write};

    let (echo_port, _echo) = crate::test_support::spawn_echo_server_for(50);
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(
        home,
        &door_policy_json(echo_port, true, Some(&check)),
        door_port,
    );

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let pid = daemon.id();
    let refused = door_connect_head(echo_port, DOOR_WRONG_CREDENTIAL);
    let door_sockets = || held_sockets(Some(door_port), None);
    let target_sockets = || held_sockets(None, Some(echo_port));

    let warm_up = door_answers(door_port, &refused, 1).remove(0);
    assert_eq!(warm_up.status, 407, "the warm-up gets 407");
    poll_until("the door closes the warm-up connection", || {
        door_sockets() == 0
    });
    let idle = (0..20)
        .map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            daemon_threads(pid)
        })
        .min()
        .expect("fixture: twenty samples");
    let records = live_records(home);

    for _ in 0..8 {
        let answers = door_answers(door_port, &refused, 25);
        assert!(
            answers.iter().all(|answer| answer.status == 407),
            "a wrong credential gets 407"
        );
        poll_until("the door closes the refused connections", || {
            door_sockets() == 0
        });
    }
    assert_eq!(
        live_records(home),
        records,
        "a refusal before the credential books no record"
    );

    for _ in 0..2 {
        let mut tunnels = open_door_tunnels(door_port, echo_port, DOOR_CREDENTIAL, 25);
        for tunnel in &mut tunnels {
            tunnel.write_all(b"ping").expect("send through the tunnel");
            let mut echo = [0u8; 4];
            tunnel.read_exact(&mut echo).expect("the echo comes back");
            assert_eq!(&echo, b"ping");
        }
        drop(tunnels);
        poll_until("the door closes the whole connections", || {
            door_sockets() == 0 && target_sockets() == 0
        });
    }
    poll_until("the door returns to its idle threads", || {
        daemon_threads(pid) <= idle
    });
    poll_until(
        "the daemon books a decision, an open and a close for each whole connection",
        || live_records(home) >= records + 150,
    );
    assert_eq!(
        live_records(home),
        records + 150,
        "a decision, an open and a close for each whole connection"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");
}

/// Refused connections of the door leave no memory in the daemon: after the warm-up its anonymous
/// memory grows by at most 512 kB over 1000 more refusals. Half of them get a `407` (a wrong login,
/// as any program of the computer could send) and half a `405` (another method, such as the `GET`
/// of a web page): the first ones have a parsed head, and the others end at an error of the parser.
/// LIMIT: a leak below about 1 KiB for each connection of one kind is not noticed.
///
/// ⛔ FIXTURE TRAP: also without a leak the daemon grows during the first refused connections and
/// not after that, so the cell measures only after the warm-up (64 rounds). Each batch of 25
/// connections of one kind ends only when the door has closed its sockets and the daemon is back at
/// its idle threads, taken as in
/// [`e2e_the_door_returns_to_its_idle_threads_and_sockets_after_250_connections`], so batches do
/// not overlap, and the daemon is idle at each measurement.
#[test]
fn e2e_refused_door_connections_leave_no_memory_in_the_daemon() {
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let pid = daemon.id();
    let wrong_credential = door_connect_head(9, DOOR_WRONG_CREDENTIAL);
    let other_method = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let door_sockets = || held_sockets(Some(door_port), None);

    let warm_up = door_answers(door_port, &wrong_credential, 1).remove(0);
    assert_eq!(warm_up.status, 407, "fixture: the warm-up gets 407");
    poll_until("the door closes the warm-up connection", || {
        door_sockets() == 0
    });
    let idle = (0..20)
        .map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            daemon_threads(pid)
        })
        .min()
        .expect("fixture: twenty samples");
    let batch = |request: &[u8], status: u16| {
        let answers = door_answers(door_port, request, 25);
        assert!(
            answers.iter().all(|answer| answer.status == status),
            "fixture: every connection of the batch gets {status}"
        );
        poll_until("the door closes the refused connections", || {
            door_sockets() == 0
        });
        poll_until("the door returns to its idle threads", || {
            daemon_threads(pid) <= idle
        });
    };
    let round = || {
        batch(&wrong_credential, 407);
        batch(other_method, 405);
    };

    for _ in 0..64 {
        round();
    }
    let before = daemon_anon_memory_kb(pid);
    for _ in 0..20 {
        round();
    }
    let after = daemon_anon_memory_kb(pid);
    let limit_kb = 512;
    assert!(
        after <= before + limit_kb,
        "refused door connections leave no memory in the daemon: {before} kB after the warm-up, {after} kB after 1000 more refusals, limit +{limit_kb} kB"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");
}

/// Door and socket take a connection as soon as it waits, not only at the next look of their loop:
/// twenty connections one after another take less than 100 ms each on average.
/// Fixture trap: each connection comes right after the answer to the one before it, so the loop has
/// just found none waiting. A loop that looks only every 200 ms makes each of them wait almost that
/// long, twice the bound.
#[test]
fn e2e_door_and_socket_take_a_connection_as_soon_as_it_waits() {
    use std::io::Write as _;

    const CONNECTIONS: u32 = 20;
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(home, &door_policy_json(9, true, Some(&check)), door_port);
    let (_daemon, reaper) = start_daemon_for_test(home);

    let request = b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let at_the_door = || door_answers(door_port, request, 1).remove(0).status;
    let at_the_socket = || {
        let mut stream =
            std::os::unix::net::UnixStream::connect(home.join(crate::cli_util::SOCKET_FILE))
                .expect("the socket takes the connection");
        stream.write_all(request).expect("the request is sent");
        crate::test_support::http_read_response(&mut stream)
            .expect("the socket answers")
            .status
    };
    let entrances: [(&str, u16, &dyn Fn() -> u16); 2] =
        [("door", 405, &at_the_door), ("socket", 200, &at_the_socket)];
    for (entrance, status, connect) in entrances {
        assert_eq!(connect(), status, "fixture: the {entrance} answers");
        let started = std::time::Instant::now();
        for _ in 0..CONNECTIONS {
            assert_eq!(connect(), status, "{entrance}");
        }
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_millis(100) * CONNECTIONS,
            "{entrance}: {CONNECTIONS} connections one after another took {took:?}"
        );
    }

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}
