//! The tunnel (`net.tunnel`, `POLICY_SPEC` §11) from end to end, as module tests: opening and
//! denying, the limits per direction and of the runtime, kill switch and stop while it runs, the
//! gate before the ACK, and the failures of the audit before it. Included via `#[path]` in
//! `proxy_tests.rs` (`mod tunnel`).
//! ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

/// A ProxyState with two capabilities for `net.tunnel` and two destinations on 127.0.0.1, in this
/// order: `cap_dead` covers only `dst_dead` (port 1, where nothing listens) and permits 1 byte per
/// direction; `cap_tunnel` covers `dst_echo` (`port`) with limits that are enough for an echo.
///
/// Fixture trap: the destination that is asked for comes second. Code that took the first
/// destination or the first capability would open the dead port or cut after one byte.
fn tunnel_proxy_state_two_destinations(port: u16) -> ProxyState {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_t", "capability_refs": ["cap_dead", "cap_tunnel"] }}],
        "capabilities": [
            {{ "id": "cap_dead", "action": "net.tunnel",
               "scope": {{ "destinations": ["dst_dead"] }},
               "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1, "max_runtime_ms": 30000, "max_output_bytes": 1 }},
               "ttl_seconds": 0 }},
            {{ "id": "cap_tunnel", "action": "net.tunnel",
               "scope": {{ "destinations": ["dst_echo"] }},
               "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
               "ttl_seconds": 0 }}
        ],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_t"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "dst_dead", "host": "127.0.0.1", "port": 1, "ip_pins": [], "cert_fingerprints": [] }},
            {{ "id": "dst_echo", "host": "127.0.0.1", "port": {port}, "ip_pins": [], "cert_fingerprints": [] }}
        ] }},
        "audit": {{}}
    }}"#
    );
    tunnel_state_with_policy(&json, "gw-tunnel-two")
}

/// Asks for the tunnel to `dst_echo` over `client` (HTTP with the handshake of the upgrade) and
/// reads the head of the answer. After `101 Switching Protocols` the connection carries raw bytes.
///
/// Returns `status` = "ok" ONLY for a head with 101; `http_status`, `upgrade` and `connection` are
/// the values that were read. For every other head, such as a denial, it returns the JSON of the
/// body unchanged, so the cell sees the real `status` and `reason_code`.
///
/// ⛔ FIXTURE TRAP: `client` has its deadline from `test_support::unix_pair`; without one a handler
/// that does not answer would stop the cell for ever.
fn tunnel_open(client: &UnixStream) -> serde_json::Value {
    tunnel_open_with(
        client,
        br#"{"action":"net.tunnel","destination":"dst_echo"}"#,
    )
}

/// [`tunnel_open`] with the request `req`.
fn tunnel_open_with(client: &UnixStream, req: &[u8]) -> serde_json::Value {
    (&*client)
        .write_all(&crate::test_support::http_post_upgrade(
            req,
            "aumono-tunnel/1",
        ))
        .expect("tunnel open write");
    let (head, rest) =
        crate::test_support::http_read_head(&mut &*client).expect("tunnel response head");
    if head.status != 101 {
        let mut full = head;
        let mut body = rest;
        if let Some(cl) = full.header("content-length") {
            let want: usize = cl.parse().expect("content-length numeric");
            while body.len() < want {
                let mut chunk = vec![0u8; want - body.len()];
                let n = std::io::Read::read(&mut &*client, &mut chunk).expect("body read");
                assert!(n > 0, "EOF inside deny body");
                body.extend_from_slice(&chunk[..n]);
            }
        }
        full.body = body;
        return full.json();
    }
    assert!(
        rest.is_empty(),
        "a 101 head carries no body; bytes after the head: {rest:02x?}"
    );
    serde_json::json!({
        "status": "ok",
        "http_status": head.status,
        "upgrade": head.header("upgrade"),
        "connection": head.header("connection"),
    })
}

/// The kind, account, decision and reason of each record in the chain.
fn trail_of(audit: &AuditStore) -> Vec<[&str; 4]> {
    audit
        .records()
        .iter()
        .map(|r| [&r.event_kind, &r.subject_id, &r.decision, &r.reason_code].map(String::as_str))
        .collect()
}

#[test]
fn tunnel_echo_roundtrip_and_audit_chain() {
    // The tunnel opens, bytes flow unchanged to the echo server and back, OPEN(allow) and
    // CLOSE(CLIENT_CLOSED) are in a valid chain of HMACs, and NO content is in the audit
    // (`POLICY_SPEC` §11 R2 and R5).
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "tunnel must open: {ack}");
    // The change of the protocol IS the ACK (RFC 9110 §7.8).
    assert_eq!(ack["http_status"], 101, "{ack}");
    assert_eq!(ack["upgrade"], "aumono-tunnel/1", "{ack}");
    assert_eq!(
        ack["connection"].as_str().map(str::to_ascii_lowercase),
        Some("upgrade".to_string()),
        "{ack}"
    );

    // Raw bytes from here on, without a frame.
    let payload = b"hello tunnel 123";
    (&client).write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(&got, payload, "bytes must pass 1:1 through the tunnel");

    // The client closes, and the handler returns.
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    audit.verify_chain().expect("tunnel audit chain valid");
    // `MATRIX_RULES` §12.5, connection: the decision and `TUNNEL_OPEN` stand next to each other,
    // both under one account.
    let me = format!("uid:{}", own_uid());
    assert_eq!(
        trail_of(&audit),
        [
            ["POLICY_ALLOW", &me, "allow", "CAPABILITY_MATCHED"],
            ["TUNNEL_OPEN", &me, "allow", ""],
            ["TUNNEL_CLOSE", &me, "", "CLIENT_CLOSED"],
        ]
    );
    assert_eq!(audit.records()[1].resource_ref, "dst_echo");
    // The bytes that went through are NOWHERE in the audit.
    for r in audit.records() {
        assert!(
            !r.detail.contains("hello tunnel"),
            "content must never appear in audit: {}",
            r.detail
        );
    }
}

/// An open tunnel holds no room in memory: the request that opened it, here blown up with spaces
/// above 1 MiB so that it needs all of the room, is over once the tunnel stands.
#[test]
fn an_open_tunnel_gives_the_room_of_its_request_back() {
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let length = 1_048_577;
    let room = BodyRoom::new(2 * length);
    let mut req = br#"{"action":"net.tunnel","destination":"dst_echo""#.to_vec();
    req.resize(length as usize - 1, b' ');
    req.push(b'}');
    std::thread::scope(|scope| {
        let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
        let (state, room) = (&state, &room);
        let handler = scope.spawn(move || {
            handle_connection_with_timeout(server, Duration::from_secs(10), state, room);
        });
        let ack = tunnel_open_with(&client, &req);
        assert_eq!(ack["http_status"], 101, "{ack}");
        assert!(room.claim(length).is_some(), "the whole room is free");
        assert!(!handler.is_finished(), "the tunnel still stands");
        client
            .shutdown(std::net::Shutdown::Both)
            .expect("the client closes");
    });
    echo.join().expect("fixture: the echo server ends");
}

/// The tunnel opens the destination that was asked for, with the limits of its own capability.
/// There are two of each here; the bytes flow to the one asked for, and `TUNNEL_OPEN` names its
/// host and port, the address it was connected to, and the process at the other end of the socket.
#[test]
fn tunnel_opens_the_requested_of_two_destinations() {
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state_two_destinations(port));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "tunnel must open: {ack}");
    let payload = b"two destinations";
    (&client).write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(&got, payload, "bytes must pass 1:1 through the tunnel");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let opens: Vec<(&str, &str, &str)> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "TUNNEL_OPEN")
        .map(|r| {
            (
                r.decision.as_str(),
                r.resource_ref.as_str(),
                r.detail.as_str(),
            )
        })
        .collect();
    let [(decision, destination, detail)] = opens[..] else {
        panic!("exactly one tunnel opened: {opens:?}");
    };
    assert_eq!((decision, destination), ("allow", "dst_echo"));
    let expected = format!(
        "host:127.0.0.1;port:{port};ip:127.0.0.1;conn:1;uid:{};pid:{};program:",
        own_uid(),
        std::process::id()
    );
    assert!(detail.starts_with(&expected), "{detail}");
}

/// `TUNNEL_OPEN` names the address that the gateway connected to, not the name of the host again: the
/// address of the connection as the destination itself sees it.
///
/// Fixture trap: `localhost` has an address of either family, depending on the system, and only the
/// one of IPv4 has a listener here; a system that resolves to IPv6 ends at the connecting, and its
/// record names that address.
#[test]
fn tunnel_open_names_the_address_and_not_the_host() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: bind");
    let port = listener.local_addr().expect("fixture: address").port();
    let state = Arc::new(tunnel_proxy_state_at(
        "localhost",
        true,
        port,
        1_048_576,
        1_048_576,
        30_000,
    ));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    let answer = tunnel_open(&client);
    let seen = (answer["status"] == "ok").then(|| {
        let (accepted, _) = listener.accept().expect("fixture: accept");
        accepted.local_addr().expect("fixture: address").ip()
    });
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN present");
    let who = this_process(1);
    let expected = match seen {
        Some(ip) => format!("host:localhost;port:{port};ip:{ip};{who}"),
        None => format!("step:connect;ip:::1;{who}"),
    };
    assert_eq!(open.detail, expected);
}

/// A handler decides by ITS snapshot of the policy and not by the one in force, which may have been
/// swapped in the meantime.
///
/// ⛔ The snapshot permits LESS than the state on purpose. If the handler read `state.active()`, the
/// request would be ALLOWED instead of denied, and the cell would see it.
///
/// In the program this is a reload between `process_request` and the handler. The decision and what
/// follows from it MUST go by the same policy (`POLICY_SPEC` §11 R1, as §12 S2 for a stream).
#[test]
fn a_handler_decides_by_its_snapshot_not_the_live_state() {
    // In force is a policy WITH a capability for net.tunnel, which would allow the request.
    let state = Arc::new(tunnel_proxy_state(1, 1_048_576, 1_048_576, 0));
    // The snapshot has a policy WITHOUT it. Its subject exists and is enabled, so the denial comes
    // from the missing capability and not from an unknown subject.
    let restrictive = tunnel_state_without_tunnel_cap();
    let snapshot = restrictive.active();

    let (client, server) = UnixStream::pair().unwrap();
    let req = parsed_tunnel_request();
    let uid = unsafe { libc::getuid() };
    let handled = serve_tunnel(
        &format!("uid:{uid}"),
        DestinationId(&req.destination),
        &server,
        &state,
        &snapshot,
        &some_caller(),
    );

    let Handled::Respond(resp) = handled else {
        panic!("a denied tunnel must yield a Respond, never a raw byte mode");
    };
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "denied",
        "the SNAPSHOT decides, not the live state: {v}"
    );
    assert_eq!(
        v["reason_code"], "PolicyDeny",
        "the client sees the policy class, never the decide reason: {v}"
    );
    drop(client);
    // The AUDIT has the reason, which the client does not learn: `decide()` denied under the policy
    // of the SNAPSHOT.
    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN(deny) present");
    assert_eq!(open.decision, "deny");
    assert_eq!(
        open.reason_code, "NO_MATCHING_CAPABILITY",
        "the deny must come from the decide gate under the snapshot policy"
    );
}

#[test]
fn tunnel_without_capability_is_denied() {
    // The subject EXISTS and is enabled, but the policy has NO capability for net.tunnel, so the
    // default is to deny (`POLICY_SPEC` §11 R1). This comes BEFORE any connection to the
    // destination. So there is no server here; waiting for one would never end.
    let state = Arc::new(tunnel_state_without_tunnel_cap());
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["status"], "denied", "no capability ⟹ deny: {v}");
    // The client gets the general `PolicyDeny` with the fixed text of the route. The reason of the
    // decision is only in the audit (below).
    assert_eq!(v["reason_code"], "PolicyDeny", "{v}");
    assert_eq!(v["detail"], "tunnel denied by policy", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let audit = state.audit.lock().unwrap();
    let me = format!("uid:{}", own_uid());
    assert_eq!(
        trail_of(&audit),
        [
            ["POLICY_DENY", &me, "deny", "NO_MATCHING_CAPABILITY"],
            ["TUNNEL_OPEN", &me, "deny", "NO_MATCHING_CAPABILITY"],
        ],
        "a denied tunnel opens and closes nothing"
    );
}

/// A subject that the policy does not know gets the same answer for a tunnel as for `ai.request`:
/// `PolicyDeny` with the fixed text of the route. The reason (`SUBJECT_NOT_FOUND`) is only in the
/// audit (`POLICY_DENY` and `TUNNEL_OPEN` with deny). So a user who may open the socket but is not
/// in the policy does not learn whether that is the cause or the destination.
#[test]
fn tunnel_unknown_subject_is_denied_without_naming_the_reason() {
    let state = Arc::new(tunnel_proxy_state(1, 1_048_576, 1_048_576, 0));
    let snapshot = state.active();
    let (client, server) = UnixStream::pair().unwrap();
    let req = parsed_tunnel_request();
    let handled = serve_tunnel(
        "u_unknown",
        DestinationId(&req.destination),
        &server,
        &state,
        &snapshot,
        &some_caller(),
    );
    let Handled::Respond(resp) = handled else {
        panic!("a denied tunnel must yield a Respond, never a raw byte mode");
    };
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(
        v["reason_code"], "PolicyDeny",
        "the client must not learn the decide reason: {v}"
    );
    assert_eq!(v["detail"], "tunnel denied by policy", "{v}");
    drop(client);

    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN(deny) present");
    assert_eq!(open.decision, "deny");
    assert_eq!(
        open.reason_code, "SUBJECT_NOT_FOUND",
        "the real reason lives in the audit, not at the client"
    );
    assert!(
        audit.records().iter().any(|r| r.event_kind == "POLICY_DENY"
            && r.reason_code == "SUBJECT_NOT_FOUND"
            && r.subject_id == "u_unknown"),
        "decide books the unknown subject: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
            .collect::<Vec<_>>()
    );
}

/// Above the limit of connections the client learns that limit and that only the user changes it, in
/// the app; the record of the decision has the limit too.
///
/// Fixture trap: the permitted tunnel ends at port 1, where nothing listens, but it counts.
#[test]
fn a_tunnel_above_its_rate_names_the_limit_and_who_changes_it() {
    let state = with_policy(tunnel_proxy_state(1, 1_048_576, 1_048_576, 0), |policy| {
        policy["capabilities"][0]["limits"]["max_calls_per_minute"] = 1.into()
    });
    let request = parsed_tunnel_request();
    let answer = || {
        let (_client, server) = UnixStream::pair().expect("fixture: a pair of sockets");
        let handled = serve_tunnel(
            &format!("uid:{}", own_uid()),
            DestinationId(&request.destination),
            &server,
            &state,
            &state.active(),
            &some_caller(),
        );
        let Handled::Respond(answer) = handled else {
            panic!("no tunnel opens here");
        };
        serde_json::from_slice::<serde_json::Value>(&answer.to_bytes()).expect("JSON")
    };
    assert_eq!(answer()["reason_code"], "ConnectError", "fixture");
    assert_eq!(
        answer(),
        serde_json::json!({
            "status": "denied",
            "reason_code": "PolicyDeny",
            "detail": "tunnel denied by policy: too many connections, the limit is 1 per minute - \
                       only the user can change it, in the app under Services"
        })
    );
    let audit = state.audit.lock().expect("audit lock");
    let denied = audit
        .records()
        .iter()
        .find(|record| record.event_kind == "POLICY_DENY")
        .expect("the decision is booked");
    assert_eq!(
        (denied.reason_code.as_str(), denied.detail.as_str()),
        (
            "RATE_LIMIT_EXCEEDED",
            "capability:cap_tunnel;limit_per_minute:1"
        )
    );
}

/// With the kill switch on, the client learns exactly that. `proxy.rs::client_deny_for_reason` tells
/// it on purpose, for a tunnel as for `ai.request`: the code is `KillSwitch`, and there is no 101. In
/// the audit `TUNNEL_OPEN` with deny has the reason `KILL_SWITCH_ACTIVE`.
#[test]
fn tunnel_denied_under_active_kill_switch_names_only_the_kill_switch() {
    let state = tunnel_proxy_state(1, 1_048_576, 1_048_576, 0);
    {
        let mut audit = state.audit.lock().unwrap();
        state
            .kill_switch
            .trigger(&mut *audit, "tunnel_hash", "test", 1)
            .expect("test: unexpected audit error");
    }
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(
        v["reason_code"], "KillSwitch",
        "the kill switch is the one deliberate disclosure, as a class code: {v}"
    );
    assert_eq!(v["detail"], "kill switch is active", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN(deny) present");
    assert_eq!(open.decision, "deny");
    assert_eq!(open.reason_code, "KILL_SWITCH_ACTIVE");
}

#[test]
fn tunnel_non_public_destination_denied_without_flag() {
    // With allow_non_public_ips=false a destination whose name resolves to loopback is refused by
    // the gate for the class of the address (`POLICY_SPEC` §11 R2). The loading only refuses
    // literal addresses and pins outside public networks; a name reaches the gate only after it was
    // resolved.
    //
    // Fixture trap: `localhost` must resolve to loopback, or the cell ends at the resolving. The
    // refusal comes BEFORE the connection, so the listener only provides a valid port and accepts
    // nothing.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(tunnel_proxy_state_at(
        "localhost",
        false,
        port,
        1_048_576,
        1_048_576,
        30_000,
    ));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["reason_code"], "NonPublicIp", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    drop(listener);

    // The record names the address that the name resolved to, and who asked. `localhost` can be the
    // address of either family, depending on the system.
    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN(deny) present");
    assert_eq!(open.reason_code, "NON_PUBLIC_IP");
    let refused = |ip: &str| format!("step:ip_class;ip:{ip};{}", this_process(1));
    assert!(
        [refused("127.0.0.1"), refused("::1")].contains(&open.detail),
        "{}",
        open.detail
    );
}

#[test]
fn tunnel_byte_limit_in_cuts_and_audits() {
    // With a small max_payload_bytes the direction from the client to the destination is cut, with
    // LIMIT_BYTES_IN in CLOSE (`POLICY_SPEC` §11 R3).
    use std::io::Write;
    let (port, echo) = spawn_echo_server();
    // 8 bytes towards the destination, plenty for the way back.
    let state = Arc::new(tunnel_proxy_state(port, 8, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    // 64 bytes are more than 8.
    (&client)
        .write_all(&[0x41u8; 64])
        .expect("the client writes");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(
        close.reason_code, "LIMIT_BYTES_IN",
        "close detail: {}",
        close.detail
    );
}

#[test]
fn tunnel_kill_switch_cuts_running_tunnel() {
    // The kill switch cuts a tunnel that is already RUNNING, with KILL_SWITCH_ACTIVE in CLOSE: the
    // pump checks it again and again (`POLICY_SPEC` §11 R4).
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    // The tunnel is open and silent, and nobody has closed it. Switch the kill switch on.
    state.kill_switch.force_active(true);
    // The pump sees it within one tick of its reads (about 200 ms), and the handler returns.
    handle.join().expect("handler returns after kill-switch");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "KILL_SWITCH_ACTIVE");
}

#[test]
fn tunnel_shutdown_cuts_running_tunnel() {
    // The stop of the daemon cuts a RUNNING tunnel too, with GATEWAY_SHUTDOWN in CLOSE
    // (`POLICY_SPEC` §11 R4). Otherwise every long tunnel would hold up the stop until the deadline
    // of the drain (30 s) ends it by force.
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    state.shutdown.trigger(ShutdownReason::Signal);
    handle.join().expect("handler returns after shutdown");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "GATEWAY_SHUTDOWN");
}

#[test]
fn tunnel_byte_limit_out_cuts() {
    // The way back: with a small max_output_bytes the direction from the destination to the client
    // is cut, with LIMIT_BYTES_OUT in CLOSE (`POLICY_SPEC` §11 R3). The 4 bytes sent are below the
    // limit of their direction, and the 4 that the echo returns are above that of the way back, 2.
    use std::io::Write;
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 2, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    (&client).write_all(b"ABCD").expect("the client writes");
    handle.join().expect("handler returns after out-limit");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "LIMIT_BYTES_OUT");
    assert_eq!(
        tunnel_bytes(&close.detail),
        Some((4, 0)),
        "the very first echo chunk rips the limit — nothing may be forwarded: {}",
        close.detail
    );
}

/// The numbers in the detail of `TUNNEL_CLOSE`: the bytes to the destination and those to the
/// client; `None` if the detail has another form. Who asked for the tunnel comes after them.
fn tunnel_bytes(detail: &str) -> Option<(u64, u64)> {
    let (bytes_in, rest) = detail.strip_prefix("bytes_in:")?.split_once(';')?;
    let (bytes_out, rest) = rest.strip_prefix("bytes_out:")?.split_once(';')?;
    let (duration, who) = rest.strip_prefix("duration_ms:")?.split_once(';')?;
    duration.parse::<u64>().ok()?;
    who.strip_prefix("conn:")?;
    Some((bytes_in.parse().ok()?, bytes_out.parse().ok()?))
}

#[test]
fn tunnel_byte_limit_bva_exact_boundary() {
    // EXACTLY max_payload_bytes pass, and the whole echo comes back; the next byte cuts the tunnel
    // (LIMIT_BYTES_IN). The pieces are smaller than the buffer of the pump, so here the limit is
    // exact to the byte.
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let limit: u64 = 8;
    let state = Arc::new(tunnel_proxy_state(port, limit, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    // Exactly 8 bytes: all of them go out and come back.
    (&client).write_all(b"12345678").unwrap();
    let mut got = [0u8; 8];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(&got, b"12345678", "exactly-at-limit must pass");
    // The ninth byte is above the limit and is not handed on.
    (&client).write_all(b"9").expect("the client writes");
    handle.join().expect("handler returns after in-limit");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "LIMIT_BYTES_IN");
    assert_eq!(
        tunnel_bytes(&close.detail),
        Some((8, 8)),
        "exactly the limit must have been forwarded, not the 9th byte: {}",
        close.detail
    );
}

#[test]
fn tunnel_byte_budget_bva() {
    // The decision itself: exactly the limit passes, one more does not. A sum that would overflow
    // stays at u64::MAX, so it is above every smaller limit; with max = u64::MAX nothing is above
    // it, and the counter stays there.
    assert_eq!(tunnel_byte_budget(0, 8, 8), Some(8));
    assert_eq!(tunnel_byte_budget(7, 1, 8), Some(8));
    assert_eq!(tunnel_byte_budget(8, 1, 8), None);
    assert_eq!(tunnel_byte_budget(0, 9, 8), None);
    assert_eq!(tunnel_byte_budget(0, 0, 0), Some(0));
    assert_eq!(tunnel_byte_budget(1, 0, 0), None);
    assert_eq!(tunnel_byte_budget(u64::MAX - 1, 10, u64::MAX - 1), None);
    assert_eq!(
        tunnel_byte_budget(u64::MAX - 1, 10, u64::MAX),
        Some(u64::MAX)
    );
}

#[test]
fn tunnel_byte_limit_out_bva_exact_boundary() {
    // The same for max_output_bytes on the way back: EXACTLY the limit passes. The echo of the
    // ninth byte would be above it, so the tunnel is cut BEFORE that byte is handed on
    // (LIMIT_BYTES_OUT), and the client never gets it.
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let limit: u64 = 8;
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, limit, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    (&client).write_all(b"12345678").unwrap();
    let mut got = [0u8; 8];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(&got, b"12345678", "exactly-at-out-limit must pass");
    (&client).write_all(b"9").expect("the client writes");
    handle.join().expect("handler returns after out-limit");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "LIMIT_BYTES_OUT");
    assert_eq!(
        tunnel_bytes(&close.detail),
        Some((9, 8)),
        "exactly the limit must have been forwarded back, not the 9th echo: {}",
        close.detail
    );
}

#[test]
fn tunnel_unresolvable_host_denied_with_resolve_failed() {
    // A name that does not resolve (RFC 6761: `.invalid` never does): the client gets the error
    // ResolveError without a detail of the system or of DNS (`THREAT_MODEL` §10, F-PROXY-14), and
    // the record is OPEN(deny, RESOLVE_FAILED). The host passes the loading and fails only here,
    // BEFORE any connection, so there is no server.
    let state = Arc::new(tunnel_proxy_state_at(
        "x.invalid",
        true,
        443,
        1_048_576,
        1_048_576,
        30_000,
    ));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ResolveError", "{v}");
    assert_eq!(v["detail"], "cannot resolve destination", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN(deny) present");
    assert_eq!(open.decision, "deny");
    assert_eq!(open.reason_code, "RESOLVE_FAILED");
    assert_eq!(
        open.detail,
        format!("step:resolve;{}", this_process(1)),
        "there is no address yet"
    );
}

#[test]
fn tunnel_target_close_ends_tunnel() {
    // If the DESTINATION closes first, the tunnel ends with TARGET_CLOSED.
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // The destination reads ONE byte and THEN closes, so its end arrives as such for certain. If it
    // closed at once, the byte of the client could still be on its way, and the end would arrive as
    // a reset (RST) instead.
    let target_thread = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut b = [0u8; 1];
            conn.read_exact(&mut b)
                .expect("fixture: the target reads the byte");
        }
    });
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    (&client).write_all(b"x").expect("the client writes");
    handle.join().expect("handler returns after target close");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    target_thread.join().expect("fixture: the target ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(
        close.reason_code, "TARGET_CLOSED",
        "deterministic target EOF must map to TARGET_CLOSED"
    );
}

#[test]
fn tunnel_opaque_binary_multiround_pingpong() {
    // A binary protocol that goes back and forth passes unchanged (`POLICY_SPEC` §11 R2): eight
    // rounds with 1 byte up to more than the buffer of the pump (16384), then a block with ALL 256
    // values of a byte, an escape sequence and JSON like that of the gateway. Nothing of it may be
    // read, changed or written to the audit. TLS through the tunnel is no other case: its records
    // are such bytes, sent back and forth.
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 10_000_000, 10_000_000, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");

    let lens = [1usize, 3, 255, 256, 4096, 16385, 700, 2];
    for (round, len) in lens.iter().enumerate() {
        let payload: Vec<u8> = (0..*len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(round as u8))
            .collect();
        (&client).write_all(&payload).unwrap();
        let mut got = vec![0u8; payload.len()];
        (&client).read_exact(&mut got).unwrap();
        assert_eq!(
            got, payload,
            "round {round} (len {len}) must echo byte-identical"
        );
    }
    let mut full: Vec<u8> = (0u8..=255).collect();
    full.extend_from_slice(b"\x00\x1b[2J{\"status\":\"ok\"}\r\n\xff\xfe");
    (&client).write_all(&full).unwrap();
    let mut got = vec![0u8; full.len()];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(
        got, full,
        "all 256 byte values incl. magic patterns pass 1:1"
    );

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    audit
        .verify_chain()
        .expect("chain valid after opaque traffic");
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "CLIENT_CLOSED");
    for r in audit.records() {
        assert!(
            !r.detail.contains("status\":\"ok"),
            "payload must never leak into audit: {}",
            r.detail
        );
        assert!(
            !r.detail.contains("[2J"),
            "escape payload must never leak into audit: {}",
            r.detail
        );
    }
}

#[test]
fn tunnel_client_half_close_cuts_both_directions() {
    // The end of ONE direction cuts BOTH: the tunnel does NOT hand on a half close. A client that
    // closes only its writing side and still wants to read loses a later answer of the destination,
    // and the tunnel ends with CLIENT_CLOSED.
    //
    // ⚠ Fixture: the destination answers after 600 ms, while the cut follows the end of the client
    // at once. The join comes BEFORE the client reads, so the check itself does not depend on a
    // time.
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let target_thread = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut b = [0u8; 1];
            conn.read_exact(&mut b)
                .expect("fixture: the target reads the byte");
            std::thread::sleep(std::time::Duration::from_millis(600));
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the late answer meets a connection that was cut, so its outcome is open; the cell judges at the client"
            )]
            let _ = conn.write_all(b"late reply");
        }
    });
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    (&client).write_all(b"q").unwrap();
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("the client closes its write side");
    handle
        .join()
        .expect("handler must return on client write-shutdown");
    let mut rest = Vec::new();
    (&client)
        .read_to_end(&mut rest)
        .expect("the client reads to the end");
    assert!(
        rest.is_empty(),
        "no relay after EOF: the late reply must NOT arrive, got {rest:?}"
    );
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    target_thread.join().expect("fixture: the target ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(
        close.reason_code, "CLIENT_CLOSED",
        "write-side EOF must map to CLIENT_CLOSED (no half-close relay)"
    );
}

#[test]
fn tunnel_large_transfer_multi_chunk_integrity_and_cap() {
    // Many bytes close to the limit of 100_000, in two steps:
    // 1. 99_000 bytes go out and ALL come back unchanged, over at least seven rounds of the buffer
    //    of the pump (16384).
    // 2. One more piece of 16384 would be above the limit and is dropped as a WHOLE, so bytes_in
    //    stays at EXACTLY 99_000. That is how finely the pump cuts (`POLICY_SPEC` §11 R3).
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let limit: u64 = 100_000;
    let state = Arc::new(tunnel_proxy_state(port, limit, 10_000_000, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");

    let payload: Vec<u8> = (0..99_000u32).map(|i| (i % 251) as u8).collect();
    (&client).write_all(&payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(
        got, payload,
        "phase 1: multi-chunk roundtrip must be byte-identical"
    );

    let overflow = [0xAAu8; 16384];
    (&client).write_all(&overflow).expect("the client writes");
    handle.join().expect("handler returns after cap");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "LIMIT_BYTES_IN");
    assert_eq!(
        tunnel_bytes(&close.detail),
        Some((99_000, 99_000)),
        "the tearing chunk must be discarded whole — exactly phase 1 forwarded: {}",
        close.detail
    );
}

#[test]
fn tunnel_connect_failure_is_denied_with_audit() {
    // Nobody listens on the port of the destination: the client gets an ordinary error and no ACK,
    // and the record is TUNNEL_OPEN(deny, CONNECT_FAILED).
    let port = crate::test_support::reserved_loopback_port().get();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ConnectError", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let audit = state.audit.lock().unwrap();
    let open = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_OPEN")
        .expect("TUNNEL_OPEN present");
    assert_eq!(open.decision, "deny");
    assert_eq!(open.reason_code, "CONNECT_FAILED");
    assert_eq!(
        open.detail,
        format!("step:connect;ip:127.0.0.1;{}", this_process(1)),
        "the address that was tried, and who asked"
    );
}

/// The socket to the destination has TCP_NODELAY: the pump hands on the segments of others, and
/// Nagle would hold each small one back until the one before is acknowledged. The connecting sets
/// NO timeouts; that is up to the pump (`proxy_tunnel.rs::PUMP_READ_RASTER`).
#[test]
fn connect_tunnel_target_sets_nodelay_and_leaves_timeouts_to_pump() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = connect_tunnel_target(addr, Duration::from_secs(5)).expect("connect");
    assert!(
        target.nodelay().expect("nodelay readable"),
        "TCP_NODELAY must be set"
    );
    assert_eq!(
        target.read_timeout().expect("read timeout readable"),
        None,
        "the read timeout belongs to the pump"
    );
    assert_eq!(
        target.write_timeout().expect("write timeout readable"),
        None,
        "the write timeout belongs to the pump"
    );
    drop(listener);
}

/// A refused connection is an error with the kind of the system. That it ends as a denial with
/// CONNECT_FAILED is checked by `tunnel_connect_failure_is_denied_with_audit`.
#[test]
fn connect_tunnel_target_refused_is_err() {
    let addr = std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        crate::test_support::reserved_loopback_port().get(),
    ));
    let err = connect_tunnel_target(addr, Duration::from_secs(5)).expect_err("nobody listens");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

#[test]
fn tunnel_runtime_limit_cuts() {
    // With a small max_runtime_ms a silent tunnel is cut when the time is over, with LIMIT_RUNTIME
    // in CLOSE (`POLICY_SPEC` §11 R3).
    let (port, echo) = spawn_echo_server();
    // 300 ms; the tunnel stays silent, since the echo only answers.
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 300));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    handle.join().expect("handler returns after runtime limit");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "LIMIT_RUNTIME");
}

#[test]
fn tunnel_runtime_zero_means_unlimited() {
    // max_runtime_ms = 0 means no limit (`POLICY_SPEC` §4.6 and §11 R3), by the same fn as
    // everywhere (`rate_limiter.rs::runtime_exceeds_limit`). The tunnel MUST live on over several
    // ticks of the pump and NEVER ends with LIMIT_RUNTIME. The counterpart with 300 ms is
    // `tunnel_runtime_limit_cuts`.
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 0));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "runtime=0 tunnel must open: {ack}");
    // ⛔ FIXTURE TRAP: the pump checks the runtime once per tick of its reads (200 ms), in WHOLE
    // milliseconds. An exchange at once would be over at 0 ms, where a check that took 0 for a
    // limit would not cut either. Only after waiting for two ticks would such a pump have cut, and
    // the exchange fails.
    std::thread::sleep(Duration::from_millis(500));
    let payload = b"unlimited runtime";
    (&client).write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    (&client)
        .read_exact(&mut got)
        .expect("runtime=0 tunnel must survive the roundtrip (0 = no threshold)");
    assert_eq!(&got, payload);

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(
        close.reason_code, "CLIENT_CLOSED",
        "runtime=0 must never cut with LIMIT_RUNTIME: {}",
        close.detail
    );
}

/// Each of the ten reasons for the end of a tunnel has exactly ITS code from the fixed list in
/// `POLICY_SPEC` §11 R5. The type has no other value.
#[test]
fn tunnel_end_code_maps_every_cell_exactly() {
    for (end, code) in [
        (TunnelEnd::ClientClosed, "CLIENT_CLOSED"),
        (TunnelEnd::TargetClosed, "TARGET_CLOSED"),
        (TunnelEnd::LimitIn, "LIMIT_BYTES_IN"),
        (TunnelEnd::LimitOut, "LIMIT_BYTES_OUT"),
        (TunnelEnd::Runtime, "LIMIT_RUNTIME"),
        (TunnelEnd::KillSwitch, "KILL_SWITCH_ACTIVE"),
        (TunnelEnd::Shutdown, "GATEWAY_SHUTDOWN"),
        (TunnelEnd::IoError, "IO_ERROR"),
        (TunnelEnd::Idle, "IDLE_TIMEOUT"),
        (TunnelEnd::PolicyChanged, "POLICY_CHANGED"),
    ] {
        assert_eq!(AuditReason::from(end).as_str(), code);
    }
}

// -- The gate before the ACK (`POLICY_SPEC` §11 R5) --
//
// The ACK is only sent once TUNNEL_OPEN(allow) is on disk. If the save fails, the client gets the
// same error AuditFailure as after a failed append or merge, and no raw bytes flow.
//
// How the cells make a save fail, without changing permissions (root would ignore them):
// - The path of the audit is a DIRECTORY: reading and appending both fail with EISDIR, while the
//   flock next to it works.
// - The path of the lock is a directory: the save goes without the lock. Under a limit for the size
//   of a file it fails too; without that limit it succeeds, and the promise about the disk is kept.

#[test]
fn tunnel_open_persist_failure_suppresses_ack() {
    // The path of the audit cannot be written: there is NO ACK, no raw bytes flow, and the daemon
    // stops (stage 4 of I-3). The checks at the end show that the save had its lock: PERSIST_FAILED
    // is booked, and there is no warning about the lock.
    //
    // ⚠ THE DENIAL COMES ONE STEP EARLIER than the gate before the ACK: `reload_kill_switch` brings
    // the chain up to the state on disk BEFORE the decision, so the reload already meets the broken
    // path and switches the kill switch on (I-4; `INVARIANTS.md` I-5, field `ADV-2-B2` (4)). So the
    // tunnel is never opened, and there is no OPEN(allow).
    //
    // The gate itself, with an OPEN(allow) before it, is checked by
    // `tunnel_open_persist_failure_without_lock_or_save_suppresses_ack`: there the chain is on disk
    // before, no merge is due, and the reload passes.
    //
    // ⚠ `set_rotation_wedged_for_test` could NOT replace this fixture: it would block the append of
    // GATEWAY_AUDIT_FAILURE as well.
    use std::io::Read;
    let (port, echo) = spawn_echo_server();
    let (sink, lines) = crate::report::collector();
    let mut state = tunnel_proxy_state(port, 1_048_576, 1_048_576, 0);
    state.output = sink;
    std::fs::create_dir_all(&state.audit_path).expect("fixture: audit_path as directory");
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_ne!(
        v["status"], "ok",
        "THE CORE: an audit path that cannot be written must NEVER give an ACK with ok: {v}"
    );
    assert_eq!(
        v["status"], "denied",
        "the reload recognizes the broken path before the decision on the tunnel: {v}"
    );
    // The kill switch is the one reason that the client learns, as for `ai.request`.
    assert_eq!(v["reason_code"], "KillSwitch", "{v}");

    handle.join().expect("handler returns");
    // ⚠ The denial comes BEFORE any connection to the destination. The echo server waits for
    // exactly one, so the cell opens a connection of its own; without it the join below would never
    // return.
    tcp_connect(("127.0.0.1", port)).expect("fixture: the throwaway connection");
    echo.join().expect("fixture: the echo server ends");

    // No raw bytes flow: after the answer the connection is closed.
    let mut buf = [0u8; 8];
    let n = (&client).read(&mut buf).expect("post-response read");
    assert_eq!(n, 0, "no raw byte mode after suppressed ACK");

    assert!(
        state.shutdown.is_triggered(),
        "stage-4 stop chain must be triggered by the failed persist"
    );
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .all(|r| !(r.event_kind == "TUNNEL_OPEN" && r.decision == "allow")),
        "the reload blocks BEFORE the decision on the tunnel, so there must be no OPEN(allow) at \
         all"
    );
    assert!(
        audit
            .records()
            .iter()
            .all(|r| r.event_kind != "TUNNEL_CLOSE"),
        "no tunnel ran, so no TUNNEL_CLOSE"
    );
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.reason_code == "AUDIT_PERSIST_FAILED"),
        "merge_and_save-Err arm must record GATEWAY_AUDIT_FAILURE"
    );
    assert!(
        lines
            .lock()
            .expect("fixture: collector lock")
            .iter()
            .all(|(_, line)| !line.starts_with("warning: audit lock failed")),
        "the lock succeeded — this fixture must hit the locked way, not the way without the lock"
    );
}

#[test]
fn tunnel_open_persist_failure_without_lock_or_save_suppresses_ack() {
    // The lock AND the save fail: the daemon stops (stage 4 of I-3), and there is no ACK, even
    // after an OPEN(allow). That the save went without the lock is seen in the warning about the
    // lock AND in the detail of PERSIST_FAILED; `tunnel_open_persist_failure_suppresses_ack` is the
    // case with the lock.
    //
    // ⛔ FIXTURE TRAP: the chain is on disk before, with one record. So no merge is due, the reload
    // passes, and the file is already above the limit for its size, so not a single byte can be
    // appended. The path of the lock is a directory.
    use std::io::Read;
    let (port, echo) = spawn_echo_server();
    let (sink, lines) = crate::report::collector();
    let mut state = tunnel_proxy_state(port, 1_048_576, 1_048_576, 0);
    state.output = sink;
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .append(&admin_test_event(
                EventKind::KillSwitchArmed,
                "on disk before the tunnel",
            ))
            .expect("fixture: a seed record");
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: the chain on disk");
    }
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);

    let v = crate::test_support::with_file_size_limit(1, || {
        let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
        let v = tunnel_open_expect_denied(&client);
        handle.join().expect("handler returns");
        v
    });
    assert_eq!(
        v["status"], "error",
        "a failed save without the lock must suppress the ok-ACK: {v}"
    );
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    echo.join().expect("fixture: the echo server ends");

    let mut buf = [0u8; 8];
    let n = (&client).read(&mut buf).expect("post-response read");
    assert_eq!(n, 0, "no raw byte mode after suppressed ACK");

    assert!(state.shutdown.is_triggered());
    let critical = format!(
        "CRITICAL: audit persist without lock — shutting down: {}",
        append_over_the_limit()
    );
    let lines = lines.lock().expect("fixture: collector lock");
    assert_eq!(
        lines
            .iter()
            .take(2)
            .map(|(_, line)| line.clone())
            .collect::<Vec<_>>(),
        [lock_file_is_a_directory(), critical],
        "the persist before the ACK names the lock, then the failed save without it: {lines:?}"
    );
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE"
                && r.reason_code == "AUDIT_PERSIST_FAILED"
                && r.detail == format!("merge_and_save without lock: {}", append_over_the_limit())),
        "the failed save without the lock is booked as such"
    );
    assert!(audit
        .records()
        .iter()
        .all(|r| r.event_kind != "TUNNEL_CLOSE"));
}

#[test]
fn tunnel_open_flock_degraded_save_still_opens() {
    // If only the lock fails, the save without it still keeps the promise about the disk: the
    // tunnel opens as usual, and the daemon does not stop.
    //
    // ⛔ FIXTURE TRAP: the chain is on disk before. Otherwise a merge would be due that cannot
    // complete at the broken lock, and the reload would switch the kill switch on. The path of the
    // lock is a directory, so it cannot be opened.
    use std::io::{Read, Write};
    let (port, echo) = spawn_echo_server();
    let (sink, lines) = crate::report::collector();
    let mut state = tunnel_proxy_state(port, 1_048_576, 1_048_576, 0);
    state.output = sink;
    state
        .audit
        .lock()
        .unwrap()
        .save_to_file(&state.audit_path)
        .expect("fixture: the chain on disk");
    std::fs::create_dir_all(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(
        ack["status"], "ok",
        "flock-degraded save keeps the disk promise — tunnel must open: {ack}"
    );
    assert_eq!(ack["http_status"], 101, "{ack}");

    let payload = b"degraded but alive";
    (&client).write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    (&client).read_exact(&mut got).unwrap();
    assert_eq!(&got, payload);

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");

    assert!(
        !state.shutdown.is_triggered(),
        "degraded save is no stage-4 failure"
    );
    let warning = lock_file_is_a_directory();
    let lines = lines.lock().expect("fixture: collector lock");
    let warnings: Vec<&String> = lines
        .iter()
        .map(|(_, line)| line)
        .filter(|line| line.starts_with("warning: audit"))
        .collect();
    assert!(
        !warnings.is_empty() && warnings.iter().all(|line| **line == warning),
        "way anchor: the persists took the way without the lock and named it: {lines:?}"
    );
    let on_disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("the chain on disk loads");
    assert!(
        on_disk
            .records()
            .iter()
            .any(|r| r.event_kind == "TUNNEL_OPEN" && r.decision == "allow"),
        "OPEN is on disk, written without the lock"
    );
    let audit = state.audit.lock().unwrap();
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "TUNNEL_CLOSE" && r.reason_code == "CLIENT_CLOSED"));
}

// -- Failures of the audit and of the ACK, and the order on disk --
//
// A merge of OPEN that fails comes from a chain that is wedged on purpose, a failed write of the
// ACK from calling `serve_tunnel` directly. Neither depends on timing or permissions.

/// The TunnelRequest as the REAL parser makes it: `_action` is private, and what the parser checks
/// is part of the fixture.
fn parsed_tunnel_request() -> TunnelRequest {
    match parse_request(br#"{"action":"net.tunnel","destination":"dst_echo"}"#) {
        Ok(ParsedRequest::Tunnel(t)) => t,
        other => panic!("fixture: tunnel request must parse, got {other:?}"),
    }
}

#[test]
fn tunnel_open_merge_audit_error_responds_audit_failure() {
    // With a wedged chain the decision and OPEN go into the buffer of the request, but merging it
    // into the chain fails: the client gets AuditFailure instead of the ACK. Booking that failure
    // fails in the wedged chain too, which gives a second CRITICAL line, and the daemon stops all
    // the same.
    //
    // ⛔ FIXTURE TRAP: memory and disk agree BEFORE the chain is wedged. Otherwise the merge of the
    // reload would meet the wedged chain and switch the kill switch on, and the tunnel would be
    // denied before it comes to its own merge.
    let (port, echo) = spawn_echo_server();
    let state = tunnel_proxy_state(port, 1_048_576, 1_048_576, 0);
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .merge_and_save(&state.audit_path)
            .expect("fixture: memory and disk agree before the wedge");
        audit.set_rotation_wedged_for_test();
    }
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");
    assert!(state.shutdown.is_triggered());
    // The wedged chain took NOTHING, not even TUNNEL_OPEN.
    assert!(state.audit.lock().unwrap().is_empty());
}

#[test]
fn tunnel_ack_write_failure_records_io_error_close() {
    // The client has closed BEFORE the call: decision, OPEN and save succeed, and writing the ACK
    // ends as BrokenPipe. The result is TunnelDone, and CLOSE is booked with IO_ERROR and 0 bytes.
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 0));
    let (client, server) = UnixStream::pair().unwrap();
    drop(client);
    let uid = unsafe { libc::getuid() };
    let req = parsed_tunnel_request();
    let handled = serve_tunnel(
        &format!("uid:{uid}"),
        DestinationId(&req.destination),
        &server,
        &state,
        &state.active(),
        &some_caller(),
    );
    assert!(
        matches!(handled, Handled::TunnelDone),
        "ack failure must end as TunnelDone"
    );
    let audit = state.audit.lock().unwrap();
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "TUNNEL_OPEN" && r.decision == "allow"));
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "IO_ERROR");
    assert_eq!(
        close.detail,
        format!(
            "bytes_in:0;bytes_out:0;duration_ms:0;conn:1;uid:{uid};pid:unknown;program:unknown;parents:unknown"
        )
    );
    drop(audit);
    // The chain was saved BEFORE the ACK was tried.
    assert!(std::fs::metadata(&state.audit_path).is_ok());
    echo.join().expect("fixture: the echo server ends");
}

/// `TUNNEL_CLOSE` names the duration from the `101` on. The client closes only after it has read
/// the head and waited for `WAIT_MS`, so the booked duration lies between `WAIT_MS` and the time
/// the cell takes.
///
/// Fixture trap: the moment of the ACK is taken right before the head is written (`proxy.rs::ack`).
/// Only reading the head first puts it before the waiting for certain.
#[test]
fn tunnel_close_books_its_duration_from_the_ack() {
    const WAIT_MS: u64 = 20;
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let begin = std::time::Instant::now();
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    std::thread::sleep(Duration::from_millis(WAIT_MS));
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("the client closes its write side");
    handle
        .join()
        .expect("the handler returns on the client's end");
    let elapsed = begin.elapsed();
    echo.join().expect("fixture: the echo server ends");

    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "CLIENT_CLOSED");
    let duration_ms: u64 = close
        .detail
        .strip_prefix("bytes_in:0;bytes_out:0;duration_ms:")
        .and_then(|rest| rest.split_once(";conn:1;"))
        .and_then(|(ms, _)| ms.parse().ok())
        .unwrap_or_else(|| panic!("the close names bytes and duration: {}", close.detail));
    assert!(
        duration_ms >= WAIT_MS && u128::from(duration_ms) <= elapsed.as_millis(),
        "the duration counts from the 101: {duration_ms} ms, waited {WAIT_MS} ms, the cell ran {elapsed:?}"
    );
}

#[test]
fn tunnel_open_is_on_disk_before_any_byte_flows() {
    // After the ACK and before any byte was sent, TUNNEL_OPEN(allow) is already ON DISK, since the
    // ACK comes only AFTER the save (`POLICY_SPEC` §11 R5).
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 0));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let ack = tunnel_open(&client);
    assert_eq!(ack["status"], "ok", "{ack}");
    let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("audit.json must exist and verify after the ACK");
    assert!(
        disk.records()
            .iter()
            .any(|r| r.event_kind == "TUNNEL_OPEN" && r.decision == "allow"),
        "TUNNEL_OPEN(allow) must be on disk before any tunnel byte"
    );
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");
}
