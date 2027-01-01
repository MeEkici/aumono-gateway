//! `door_bind`: the door on 127.0.0.1, its records, a denial, and a port it does not get.
//! Included via `#[path]` in `listener_tests.rs` (`mod door`). ⛔ PATH TRAP: `super::` is
//! `listener::tests` here, NOT `listener`.

use super::*;
use std::net::TcpListener;

/// With a capability for `127.0.0.1` the door is on 127.0.0.1:`port`, names this address, does not
/// block in `accept` and books POLICY_ALLOW, BIND_INTENT and BIND_RESULT.
#[test]
fn door_bind_binds_127_0_0_1_on_its_port_and_books_the_trail() {
    use std::io::ErrorKind;
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    let door = door_bind("u_admin", port, &ctx, &mut audit).expect("the door must bind");

    let expected = std::net::SocketAddr::from(([127, 0, 0, 1], port.get()));
    assert_eq!(
        door.listener().local_addr().expect("local address"),
        expected,
        "the kernel holds the door on 127.0.0.1"
    );
    assert_eq!(
        std::net::SocketAddr::V4(door.addr()),
        expected,
        "the door names the address it holds"
    );

    let at = format!("127.0.0.1:{port}");
    let intent = format!("type:tcp;addr:{at}");
    let reference = format!("tcp:{at}");
    let result = format!("status:success;type:tcp;addr:{at}");
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_ALLOW",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "allow",
                "CAPABILITY_MATCHED",
                "capability:cap_bind",
                "",
            ],
            [
                "BIND_INTENT",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "",
                "",
                intent.as_str(),
                reference.as_str(),
            ],
            [
                "BIND_RESULT",
                policy.hash(),
                "",
                "gateway.bind",
                "",
                "",
                result.as_str(),
                "",
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());

    // SAFETY: fcntl(F_GETFL) only reads the status flags of an open descriptor of our own; no
    // pointer, and the returned value is checked.
    let flags = unsafe { libc::fcntl(door.listener().as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "test: F_GETFL failed");
    assert_ne!(
        flags & libc::O_NONBLOCK,
        0,
        "the door must not block in accept"
    );
    match door.listener().accept() {
        Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock),
        Ok(_) => panic!("no connection was pending"),
    }

    let client = crate::test_support::tcp_client(expected, Duration::from_secs(10));
    let deadline = Instant::now() + Duration::from_secs(2);
    let peer = loop {
        match door.listener().accept() {
            Ok((_, peer)) => break peer,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("the door must accept the client: {e}"),
        }
    };
    assert_eq!(
        peer,
        client.local_addr().expect("client address"),
        "the door accepts the client that connected"
    );
}

/// Without a capability for `127.0.0.1` (only for `unix`) the door is denied, with the reason of
/// the policy. The records: POLICY_DENY and BIND_DENY with the address of the door, no BIND_INTENT.
/// The port stays free.
#[test]
fn door_bind_without_the_loopback_capability_is_denied_and_binds_nothing() {
    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    match door_bind("u_admin", port, &ctx, &mut audit) {
        Err(ListenerError::Denied(reason)) => assert_eq!(reason, "NO_MATCHING_CAPABILITY"),
        other => panic!("expected a policy deny, got {other:?}"),
    }
    let reference = format!("tcp:127.0.0.1:{port}");
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "",
                "",
            ],
            [
                "BIND_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "step:decide;NO_MATCHING_CAPABILITY",
                reference.as_str(),
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());
    TcpListener::bind(("127.0.0.1", port.get())).expect("a denied door leaves its port free");
}

/// A port that is taken: BIND_RESULT `io_error` with the reason of the kernel, and `PortInUse` with
/// the port. Its text names the port and what to do.
#[test]
fn door_bind_on_a_busy_port_books_the_io_error_and_fails() {
    let holder = TcpListener::bind("127.0.0.1:0").expect("fixture: a listener holds the port");
    let held = holder
        .local_addr()
        .expect("fixture: the holder's address")
        .port();
    let port = NonZeroU16::new(held).expect("fixture: the kernel never assigns port 0");
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    let in_use = std::io::Error::from_raw_os_error(libc::EADDRINUSE);
    match door_bind("u_admin", port, &ctx, &mut audit) {
        Err(error @ ListenerError::PortInUse(at)) => {
            assert_eq!(at, port);
            assert_eq!(
                error.to_string(),
                format!(
                    "port {port} is in use by another program - stop that program, or move the \
                     door: 'gateway door token --port <N>', then 'gateway door move --port <N>'"
                )
            );
        }
        other => panic!("expected the io error of a busy port, got {other:?}"),
    }
    let at = format!("127.0.0.1:{port}");
    let intent = format!("type:tcp;addr:{at}");
    let reference = format!("tcp:{at}");
    let result = format!("status:io_error;type:tcp;{in_use}");
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_ALLOW",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "allow",
                "CAPABILITY_MATCHED",
                "capability:cap_bind",
                "",
            ],
            [
                "BIND_INTENT",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "",
                "",
                intent.as_str(),
                reference.as_str(),
            ],
            [
                "BIND_RESULT",
                policy.hash(),
                "",
                "gateway.bind",
                "",
                "",
                result.as_str(),
                "",
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());
}

/// A port below `ip_unprivileged_port_start` without the right to it: BIND_RESULT `io_error` with
/// the reason of the kernel, and `IoError` with the address and the reason. It is no `PortInUse`.
///
/// Fixture trap: for root, or with a start of the unprivileged ports below 2, port 1 can be bound.
/// The cell checks both first and then fails loudly.
#[test]
fn door_bind_below_the_unprivileged_ports_books_the_io_error_and_fails() {
    let start: u16 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .expect("fixture: the unprivileged port start reads")
        .trim()
        .parse()
        .expect("fixture: the unprivileged port start is a port");
    assert!(
        start > 1 && crate::cli_util::process_uid() != 0,
        "fixture: port 1 needs a right this process lacks (start {start})"
    );
    let port = NonZeroU16::new(1).expect("fixture: port 1");
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    let denied = std::io::Error::from_raw_os_error(libc::EACCES);
    match door_bind("u_admin", port, &ctx, &mut audit) {
        Err(ListenerError::IoError(msg)) => assert_eq!(msg, format!("127.0.0.1:1: {denied}")),
        other => panic!("expected the io error of a port below the limit, got {other:?}"),
    }
    assert_eq!(
        trail_kinds(&audit),
        ["POLICY_ALLOW", "BIND_INTENT", "BIND_RESULT"]
    );
    assert_eq!(
        audit.records()[2].detail,
        format!("status:io_error;type:tcp;{denied}")
    );
}

/// While the kill switch is active the door binds like the socket: it does not govern
/// `gateway.bind` (`decision.rs::BindAsk`).
#[test]
fn door_bind_is_not_governed_by_the_kill_switch() {
    let port = free_port();
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the loopback bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");
    let ctx = test_ctx(&policy, &ks);

    let door = door_bind("u_admin", port, &ctx, &mut audit)
        .expect("the door bind must not be governed by the kill switch");

    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "KILL_SWITCH_TRIGGERED",
            "POLICY_ALLOW",
            "BIND_INTENT",
            "BIND_RESULT"
        ],
        "the door's bind trail is complete and carries no deny"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.reason_code == "KILL_SWITCH_ACTIVE"),
        "no KILL_SWITCH_ACTIVE record may be booked for the door's bind"
    );
    assert!(audit.verify_chain().is_ok());
    drop(door);
}
