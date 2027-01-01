//! The door and its destinations in the daemon, as module tests: `/admin/tunnel/allow` and
//! `remove`, `/admin/door/token` and `port`, and `GET /admin/door`, which shows them. What each
//! route writes and anchors, and when it refuses to change the port or the check value.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod door`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- The door and its destinations in the daemon --
//
// The requests are literal HTTP. The cells look at the disk, at the files and at the chain on it.
// Each builds the policy it expects by itself and not with the code of the program, and compares it
// with the bytes that the daemon has written.

/// `POST /admin/tunnel/allow` allows tunnels to a destination without stopping the daemon. The
/// policy on disk has, byte for byte, the form that the CLI writes, with the host in lower case;
/// the config does not change; and the anchor names the operation as a change by the session.
///
/// Anchored does not mean in force (`POLICY_SPEC` §3.3): the policy in force stays, and the answer
/// says `reload_required`.
#[test]
fn admin_tunnel_allow_allows_the_target_and_anchors_it_as_a_session_update() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let (config_before, _) = s4_files(&state);
    let active_before = state.active().checked.checked_policy().hash().to_owned();
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/allow",
        &[("Authorization", &bearer)],
        br#"{"target":"API.Example.com:443"}"#,
    );
    let body = admin_ok_body(&resp, "tunnel allow");

    let (config_after, policy_json) = s4_files(&state);
    let mut expected = s4b_init_form_policy();
    with_tunnel_target(&mut expected, "api.example.com", 443);
    assert_eq!(
        policy_json,
        s1_policy_bytes(&expected),
        "the policy has the target in the form of the way of the operator"
    );
    assert_eq!(
        config_after, config_before,
        "the config stays byte-identical"
    );
    let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
    assert_eq!(
        body,
        serde_json::json!({
            "tunnel": "allowed",
            "policy_hash": file_hash.as_str(),
            "reload_required": true,
            "warnings": [],
        })
    );
    assert_eq!(
        anchors_on_disk(&state),
        [[
            "gateway.tunnel".to_string(),
            "tunnel_allowed=tunnel_api.example.com:443".to_string(),
            "SESSION_UPDATE".to_string(),
            "tunnel_api.example.com:443".to_string(),
            format!("uid:{}", own_uid()),
            file_hash,
        ]],
        "exactly one anchor, and it names the operation and the file"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before + 1,
        "the delta is the anchor"
    );
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        active_before,
        "anchoring does not put it in force"
    );
}

/// If `POST /admin/tunnel/remove` takes back the last destination, the setup of the subject `proxy`
/// goes too, and the policy goes offline: the file has the bytes of the policy without a
/// destination again. The anchor names the operation as a change by the session.
#[test]
fn admin_tunnel_remove_takes_back_the_last_target_and_switches_the_policy_offline() {
    let mut allowed = s4b_init_form_policy();
    with_tunnel_target(&mut allowed, "api.example.com", 443);
    let state = s4b_state(&allowed, &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let (config_before, _) = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/remove",
        &[("Authorization", &bearer)],
        br#"{"target":"api.example.com:443"}"#,
    );
    let body = admin_ok_body(&resp, "tunnel remove");

    let (config_after, policy_json) = s4_files(&state);
    assert_eq!(
        policy_json,
        s1_policy_bytes(&s4b_init_form_policy()),
        "the policy has the bytes without a target, offline"
    );
    assert_eq!(
        config_after, config_before,
        "the config stays byte-identical"
    );
    let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
    assert_eq!(
        body,
        serde_json::json!({
            "tunnel": "removed",
            "policy_hash": file_hash.as_str(),
            "reload_required": true,
            "warnings": [],
        })
    );
    assert_eq!(
        anchors_on_disk(&state),
        [[
            "gateway.tunnel".to_string(),
            "tunnel_removed=tunnel_api.example.com:443".to_string(),
            "SESSION_UPDATE".to_string(),
            "tunnel_api.example.com:443".to_string(),
            format!("uid:{}", own_uid()),
            file_hash,
        ]],
        "exactly one anchor, and it names the operation and the file"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before + 1,
        "the delta is the anchor"
    );
}

/// `POST /admin/door/token` only sets the check value of the open door: the policy on disk is the
/// old one with the new value, the config does not change, and the anchor names the operation as a
/// change by the session.
#[test]
fn admin_door_token_sets_the_check_value_of_the_open_door_and_nothing_else() {
    let (old, new) = ("a".repeat(64), "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &old);
    let state = s4b_state(&open, &door_config());
    bind_as_started(&state, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let (config_before, _) = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/token",
        &[("Authorization", &bearer)],
        format!(r#"{{"token_sha256":"{new}"}}"#).as_bytes(),
    );
    let body = admin_ok_body(&resp, "door token");

    let (config_after, policy_json) = s4_files(&state);
    let mut expected = s4b_init_form_policy();
    with_door(&mut expected, &new);
    assert_eq!(
        policy_json,
        s1_policy_bytes(&expected),
        "only the check value is another one"
    );
    assert_eq!(
        config_after, config_before,
        "the config stays byte-identical"
    );
    let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
    assert_eq!(
        body,
        serde_json::json!({
            "door": "token_renewed",
            "policy_hash": file_hash.as_str(),
            "reload_required": true,
            "warnings": [],
        })
    );
    assert_eq!(
        anchors_on_disk(&state),
        [[
            "gateway.door".to_string(),
            "door_token_renewed".to_string(),
            "SESSION_UPDATE".to_string(),
            "door".to_string(),
            format!("uid:{}", own_uid()),
            file_hash,
        ]],
        "exactly one anchor, and it names the operation and the file"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before + 1,
        "the delta is the anchor"
    );
}

/// `POST /admin/door/port` moves the open door to the new port. The policy on disk is the old one
/// with the new check value, the config only has the new port, and the anchor names the operation
/// as a change by the session.
///
/// What was written is in force (the generation goes up by 1, with one `POLICY_ACTIVATED` under the
/// operator), and the listener of the port waits until the door takes it. After that
/// `GET /admin/policy` shows no difference and `GET /admin/door` the new port. The answer does not
/// have the check value.
#[test]
fn admin_door_port_moves_the_open_door_to_the_new_port() {
    let (old, new) = ("a".repeat(64), "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &old);
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let generation = state.active().generation;
    let activations_before = activations_on_disk(&state).len();
    let port = crate::test_support::reserved_loopback_port();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/port",
        &[("Authorization", &bearer)],
        format!(r#"{{"port":{port},"token_sha256":"{new}"}}"#).as_bytes(),
    );
    let body = admin_ok_body(&resp, "door port");

    let (config_after, policy_json) = s4_files(&state);
    let mut expected = s4b_init_form_policy();
    with_door(&mut expected, &new);
    assert_eq!(
        policy_json,
        s1_policy_bytes(&expected),
        "only the check value is another one"
    );
    assert_eq!(
        config_after,
        crate::config::to_toml(&GatewayConfig {
            door_port: Some(port),
            ..door_config()
        }),
        "the config names only the new port"
    );
    let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
    assert_eq!(
        body,
        serde_json::json!({
            "door": "port_changed",
            "door_port": port.get(),
            "policy_hash": file_hash.as_str(),
            "warnings": [],
        })
    );
    assert!(
        !String::from_utf8_lossy(&resp.body).contains(&new),
        "never the check value"
    );
    let me = format!("uid:{}", own_uid());
    assert_eq!(
        anchors_on_disk(&state),
        [[
            "gateway.door".to_string(),
            format!("door_moved={port}"),
            "SESSION_UPDATE".to_string(),
            "door".to_string(),
            me.clone(),
            file_hash.clone(),
        ]],
        "exactly one anchor, and it names the operation and the file"
    );
    let active = state.active();
    assert_eq!(
        active.checked.checked_policy().hash(),
        file_hash,
        "the written set is in force"
    );
    assert_eq!(active.generation, generation + 1);
    assert_eq!(
        activations_on_disk(&state)[activations_before..],
        [[me, file_hash.clone()]],
        "one activation under the operator"
    );
    let moved = state
        .admin
        .take_moved_door()
        .expect("the listener of the move waits for the door");
    assert_eq!(moved.port(), port);
    assert_eq!(
        admin_ok_body(
            &s3_request(&state, "GET", "/admin/policy", &[], b""),
            "policy show"
        )["changes"],
        serde_json::json!([])
    );
    assert_eq!(
        admin_ok_body(
            &s3_request(&state, "GET", "/admin/door", &[], b""),
            "door show"
        )["door_port"],
        port.get()
    );
}

/// The activations on disk (`POLICY_ACTIVATED`), each with its subject and the hash of its
/// policy.
fn activations_on_disk(state: &Arc<ProxyState>) -> Vec<[String; 2]> {
    s3_chain_on_disk(state)
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_ACTIVATED")
        .map(|r| [r.subject_id.clone(), r.policy_hash.clone()])
        .collect()
}

/// If another program holds the port, the route answers 409 `DoorPortInUse`. The chain only has the
/// records of the bind in addition, with the `BIND_RESULT` `io_error` on disk; both files, what is
/// in force and what is bound stay as they are, and no listener waits.
#[test]
fn admin_door_port_on_a_busy_port_answers_409_and_changes_nothing() {
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let port = crate::test_support::reserved_loopback_port();
    let _holder = std::net::TcpListener::bind(("127.0.0.1", port.get()))
        .expect("fixture: another program holds the port");
    let files_before = s4_files(&state);
    let (hash, generation) = {
        let active = state.active();
        (
            active.checked.checked_policy().hash().to_string(),
            active.generation,
        )
    };
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/port",
        &[("Authorization", &bearer)],
        format!(r#"{{"port":{port},"token_sha256":"{}"}}"#, "b".repeat(64)).as_bytes(),
    );
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("error"),
            Some("DoorPortInUse"),
            Some("the port is in use")
        )
    );
    let kinds: Vec<String> = door_records_since(&state, before)
        .into_iter()
        .map(|[kind, ..]| kind)
        .collect();
    assert_eq!(
        kinds,
        ["POLICY_ALLOW", "BIND_INTENT", "BIND_RESULT"],
        "only the trace of the bind"
    );
    let on_disk = s3_chain_on_disk(&state);
    let last = on_disk.records().last().expect("records on disk");
    assert_eq!(last.event_kind, "BIND_RESULT");
    assert_eq!(
        last.detail,
        format!(
            "status:io_error;type:tcp;{}",
            std::io::Error::from_raw_os_error(libc::EADDRINUSE)
        )
    );
    assert_eq!(s4_files(&state), files_before, "no file");
    let active = state.active();
    assert_eq!(
        (active.checked.checked_policy().hash(), active.generation),
        (hash.as_str(), generation)
    );
    assert!(state.admin.take_moved_door().is_none(), "no listener waits");
    assert_eq!(
        admin_ok_body(
            &s3_request(&state, "GET", "/admin/policy", &[], b""),
            "policy show"
        )["changes"],
        serde_json::json!([]),
        "what is bound stays the old port"
    );
}

/// If a file differs from what is in force or from what is bound, the route refuses before it
/// binds: 403 `DoorOpRejected` with exactly one record, the files as they were, and the port still
/// free. Otherwise the activation would put a change of someone else into force too.
#[test]
fn admin_door_port_refuses_files_that_differ_from_the_active_set() {
    const DIFFER: &str =
        "config.toml or policy.json carry changes that are not active - activate or undo them first";
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    std::fs::write(
        state.admin.state_dir.join(crate::cli_util::CONFIG_FILE),
        crate::config::to_toml(&GatewayConfig {
            door_port: std::num::NonZeroU16::new(18082),
            ..door_config()
        }),
    )
    .expect("fixture: config.toml names another port");
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let port = crate::test_support::reserved_loopback_port();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/port",
        &[("Authorization", &bearer)],
        format!(r#"{{"port":{port},"token_sha256":"{}"}}"#, "b".repeat(64)).as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (Some("denied"), Some("DoorOpRejected"), Some(DIFFER))
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "DOOR_OP_REJECTED".to_string(),
            "door.port".to_string(),
            DIFFER.to_string(),
        ]]
    );
    assert_eq!(s4_files(&state), files_before, "no file");
    std::net::TcpListener::bind(("127.0.0.1", port.get())).expect("the port stays free");
}

/// If the config names another port than the bound one, `POST /admin/door/token` refuses: 403
/// `DoorOpRejected` with exactly one record; the message names both ports, and the files stay.
/// Otherwise the new token would be valid at the door while its proxy setting names a port without
/// one.
///
/// If the config names the bound port again, the route takes the check value.
#[test]
fn admin_door_token_refuses_while_the_config_names_another_port_than_the_bound_one() {
    const OTHER_PORT: &str = "the door listens on port 18080, config.toml names port 18082 \
                              - restart the gateway and then renew the token, or undo the change";
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let config_path = state.admin.state_dir.join(crate::cli_util::CONFIG_FILE);
    std::fs::write(
        &config_path,
        crate::config::to_toml(&GatewayConfig {
            door_port: std::num::NonZeroU16::new(18082),
            ..door_config()
        }),
    )
    .expect("fixture: config.toml names another port");
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let body = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let set_check_value = || {
        s3_request(
            &state,
            "POST",
            "/admin/door/token",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        )
    };

    let resp = set_check_value();
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (Some("denied"), Some("DoorOpRejected"), Some(OTHER_PORT))
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "DOOR_OP_REJECTED".to_string(),
            "door.token".to_string(),
            OTHER_PORT.to_string(),
        ]]
    );
    assert_eq!(s4_files(&state), files_before, "no file");

    std::fs::write(&config_path, crate::config::to_toml(&door_config()))
        .expect("fixture: config.toml names the bound port again");
    let resp = set_check_value();
    assert_eq!(
        resp.status,
        200,
        "the bound port: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

/// If no door listens while the files say that it is open, `POST /admin/door/token` refuses too:
/// 403 `DoorOpRejected` with exactly one record, and the files stay. That happens if someone edits
/// the files of a daemon that was started without a door; `door on` stops a running daemon.
#[test]
fn admin_door_token_refuses_while_no_door_listens() {
    const NOT_YET: &str = "the door does not listen yet, config.toml names port 18080 \
                           - restart the gateway and then renew the token, or undo the change";
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = s4b_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/token",
        &[("Authorization", &bearer)],
        format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64)).as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (Some("denied"), Some("DoorOpRejected"), Some(NOT_YET))
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "DOOR_OP_REJECTED".to_string(),
            "door.token".to_string(),
            NOT_YET.to_string(),
        ]]
    );
    assert_eq!(s4_files(&state), files_before, "no file");
}

/// If the door is closed, only partly set up, or on that port already, the files do not allow the
/// change: a refused operation (403 `DoorOpRejected`) with exactly one record, whose detail is the
/// message of the plan. No file changes, there is no anchor, and no listener waits.
#[test]
fn admin_door_port_refuses_what_the_state_does_not_give() {
    let mut allowed = s4b_init_form_policy();
    with_tunnel_target(&mut allowed, "api.example.com", 443);
    let mut open = allowed.clone();
    with_door(&mut open, &"a".repeat(64));
    let moved = |port: u16| format!(r#"{{"port":{port},"token_sha256":"{}"}}"#, "b".repeat(64));
    let cases = [
        (
            "door closed",
            &allowed,
            s4b_no_provider_config(),
            moved(18081),
            "the door is off - 'gateway door on --port <N>' opens it",
        ),
        (
            "door partial",
            &allowed,
            door_config(),
            moved(18081),
            "the door is partially configured - run 'gateway door off' first",
        ),
        (
            "the same port",
            &open,
            door_config(),
            moved(18080),
            "the door already listens on port 18080",
        ),
    ];
    for (name, policy, config, body, detail) in cases {
        let state = started_state(policy, &config);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/door/port",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("DoorOpRejected"), Some(detail)),
            "{name}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "DOOR_OP_REJECTED".to_string(),
                "door.port".to_string(),
                detail.to_string(),
            ]],
            "{name}"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
        assert!(!door_anchor_in_memory(&state), "{name}: no anchor");
        assert!(
            state.admin.take_moved_door().is_none(),
            "{name}: no listener waits"
        );
    }
}

/// If the records of the bind cannot be appended, the daemon stops (stage 4 of I-3): 503
/// `AuditFailure`, the shutdown is triggered, both files stay as they are, the port is free, and no
/// listener waits.
///
/// Fixture trap: the chain is at its absolute maximum, so there is no room even for the decision
/// about the bind.
#[test]
fn admin_door_port_stops_the_daemon_when_the_bind_cannot_be_booked() {
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let port = crate::test_support::reserved_loopback_port();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/door/port",
        &[("Authorization", &bearer)],
        format!(r#"{{"port":{port},"token_sha256":"{}"}}"#, "b".repeat(64)).as_bytes(),
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (v["reason_code"].as_str(), v["detail"].as_str()),
        (Some("AuditFailure"), Some("cannot append the bind record"))
    );
    assert!(state.shutdown.is_triggered(), "stage 4: the daemon stops");
    assert_eq!(s4_files(&state), files_before, "no file");
    assert!(state.admin.take_moved_door().is_none(), "no listener waits");
    std::net::TcpListener::bind(("127.0.0.1", port.get())).expect("the port is free");
}

/// If something else than what was written is in force after the writing, since the activation
/// refuses or says `Unchanged`, the listener is dropped and the port is free, no listener waits,
/// what was in force stays, and the answer is 500 `DoorOpFailed` with the leftover `door_moved`.
///
/// If a reload in between has put what was written into force, the listener is handed
/// over.
#[test]
fn a_door_move_hands_over_its_listener_only_when_the_written_set_is_active() {
    use crate::proxy::PolicyReloadOutcome;
    let new = "b".repeat(64);
    let moved_state = || {
        let mut open = s4b_init_form_policy();
        with_door(&mut open, &"a".repeat(64));
        started_state(&open, &door_config())
    };
    let me = format!("uid:{}", own_uid());
    let check = || crate::cli_provider::door::CheckValue::parse(&new).expect("fixture: 64 hex");
    type Activate = fn(&ProxyState, &str) -> PolicyReloadOutcome;
    let refusing: [(&str, Activate, &str); 2] = [
        (
            "rejected",
            |_, _| PolicyReloadOutcome::Rejected("refused for the cell".to_string()),
            "the door move is written, not active: refused for the cell",
        ),
        (
            "unchanged",
            |_, _| PolicyReloadOutcome::Unchanged,
            "the door move is written, another policy is active",
        ),
    ];
    let movable = |port: std::num::NonZeroU16| {
        crate::cli_provider::door::MovablePort::parse(u64::from(port.get()))
            .expect("fixture: a reserved port above 1023")
    };
    for (name, activate, detail) in refusing {
        let state = moved_state();
        let (hash, generation) = {
            let active = state.active();
            (
                active.checked.checked_policy().hash().to_string(),
                active.generation,
            )
        };
        let port = crate::test_support::reserved_loopback_port();
        let granted = crate::proxy::SessionGranted::for_test(&me);
        let refused = crate::proxy::secret_routes::move_door_port(
            "door.port",
            &granted,
            &state,
            &state.active(),
            movable(port),
            check(),
            activate,
        )
        .err()
        .unwrap_or_else(|| panic!("{name}: the move must fail"));
        let v: serde_json::Value =
            serde_json::from_slice(&refused.to_bytes()).expect("the answer is JSON");
        assert_eq!(refused.http_status(), 500, "{name}: {v}");
        assert_eq!(
            (
                v["reason_code"].as_str(),
                v["detail"].as_str(),
                v["leftovers"].clone()
            ),
            (
                Some("DoorOpFailed"),
                Some(detail),
                serde_json::json!(["door_moved"])
            ),
            "{name}"
        );
        assert!(
            state.admin.take_moved_door().is_none(),
            "{name}: no listener waits"
        );
        std::net::TcpListener::bind(("127.0.0.1", port.get()))
            .unwrap_or_else(|e| panic!("{name}: the port is free again: {e}"));
        let active = state.active();
        assert_eq!(
            (active.checked.checked_policy().hash(), active.generation),
            (hash.as_str(), generation),
            "{name}: the old set stays in force"
        );
    }

    let state = moved_state();
    let port = crate::test_support::reserved_loopback_port();
    let granted = crate::proxy::SessionGranted::for_test(&me);
    let written = crate::proxy::secret_routes::move_door_port(
        "door.port",
        &granted,
        &state,
        &state.active(),
        movable(port),
        check(),
        |state, subject| {
            assert!(
                matches!(
                    crate::proxy::reload_policy(state, subject),
                    PolicyReloadOutcome::Activated
                ),
                "fixture: a reload in between activates the written set"
            );
            PolicyReloadOutcome::Unchanged
        },
    )
    .unwrap_or_else(|refused| panic!("the move goes through: {:?}", refused.to_bytes()));
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        written.policy_hash
    );
    let moved = state
        .admin
        .take_moved_door()
        .expect("the listener is handed over");
    assert_eq!(moved.port(), port);
}

/// The answer when the bind of a change fails, by the kind of the error: 409 `DoorPortInUse` if the
/// port is in use, 403 `DoorOpRejected` if the policy denies it, and 500 `DoorOpFailed` for every
/// other error, all without a stop. A record that could not be appended stops the daemon (stage 4
/// of I-3) and gives 503 `AuditFailure`.
#[test]
fn a_failed_bind_of_a_move_answers_by_its_kind() {
    use crate::listener::ListenerError;
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let answers = |state: &ProxyState, refused: ListenerError| {
        let resp = crate::proxy::secret_routes::bind_refusal(state, refused);
        let v: serde_json::Value =
            serde_json::from_slice(&resp.to_bytes()).expect("the answer is JSON");
        (
            resp.http_status(),
            v["reason_code"].as_str().map(str::to_owned),
            v["detail"].as_str().map(str::to_owned),
        )
    };
    let cases = [
        (
            ListenerError::PortInUse(
                std::num::NonZeroU16::new(18081).expect("fixture: a port other than 0"),
            ),
            409,
            "DoorPortInUse",
            "the port is in use",
        ),
        (
            ListenerError::Denied("rate_limited".to_string()),
            403,
            "DoorOpRejected",
            "bind denied: rate_limited",
        ),
        (
            ListenerError::IoError("127.0.0.1:18081: refused".to_string()),
            500,
            "DoorOpFailed",
            "io error: 127.0.0.1:18081: refused",
        ),
        (
            ListenerError::PermissionDenied("the directory".to_string()),
            500,
            "DoorOpFailed",
            "permission denied: the directory",
        ),
    ];
    for (refused, status, code, detail) in cases {
        assert_eq!(
            answers(&state, refused),
            (status, Some(code.to_string()), Some(detail.to_string()))
        );
        assert!(!state.shutdown.is_triggered(), "{code}: no stop");
    }
    assert_eq!(
        answers(
            &state,
            ListenerError::Audit(crate::audit::AuditError::AnchorConflict)
        ),
        (
            503,
            Some("AuditFailure".to_string()),
            Some("cannot append the bind record".to_string())
        )
    );
    assert!(state.shutdown.is_triggered(), "stage 4: the daemon stops");
}

/// `GET /admin/door` needs no session and shows whether the door is open, its port in the config,
/// the bound one (here none, since `s4b_state` binds nothing), whether the policy is offline, the
/// setup of the subject `proxy` and the destinations, but never the check value.
#[test]
fn admin_door_show_names_the_door_its_port_the_mode_the_setup_and_the_targets() {
    let closed = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    assert_eq!(
        admin_ok_body(
            &s3_request(&closed, "GET", "/admin/door", &[], b""),
            "door show, closed"
        ),
        serde_json::json!({
            "door": "off",
            "door_port": null,
            "bound_port": null,
            "offline_mode": true,
            "tunnel_setup": "absent",
            "tunnel_limits": null,
            "targets": [],
        })
    );

    let check = "0123456789abcdef".repeat(4);
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &check);
    let state = s4b_state(&open, &door_config());
    let resp = s3_request(&state, "GET", "/admin/door", &[], b"");
    assert_eq!(
        admin_ok_body(&resp, "door show, open"),
        serde_json::json!({
            "door": "on",
            "door_port": 18080,
            "bound_port": null,
            "offline_mode": false,
            "tunnel_setup": "complete",
            "tunnel_limits": {
                "max_calls_per_minute": 600,
                "max_payload_bytes": 10_000_000_000_u64,
                "max_runtime_ms": 0,
                "max_output_bytes": 10_000_000_000_u64,
            },
            "targets": [{ "host": "api.example.com", "port": 443 }],
        })
    );
    assert!(
        !String::from_utf8_lossy(&resp.body).contains(&check),
        "never the check value"
    );
}

/// The largest answer of `GET /admin/door` is within the limit up to which the user interface reads
/// it: here the policy is full of destinations of the door up to its limit for reading.
#[test]
fn admin_door_show_answers_its_largest_file_within_the_reader_of_the_surface() {
    let mut base = s4b_init_form_policy();
    with_tunnel_target(&mut base, "h0.invalid", 1);
    let (_, json) = crate::test_support::policy_at_the_read_limit(base, |policy, n| {
        let host = format!("h{}.invalid", n + 1);
        let id = format!("tunnel_{host}:1");
        policy
            .network
            .allowlist
            .push(crate::policy_schema::AllowlistEntry {
                id: id.clone(),
                host,
                port: 1,
                ip_pins: Vec::new(),
                cert_fingerprints: Vec::new(),
            });
        policy
            .capabilities
            .iter_mut()
            .find(|capability| capability.id == "cap_tunnel_proxy")
            .and_then(|capability| capability.scope["destinations"].as_array_mut())
            .expect("fixture: the right of the door names its targets")
            .push(id.into());
    });
    let state = s4b_state(&s4b_init_form_policy(), &door_config());
    std::fs::write(
        state.admin.state_dir.join(crate::cli_util::POLICY_FILE),
        &json,
    )
    .expect("fixture: policy.json");

    let resp = s3_request(&state, "GET", "/admin/door", &[], b"");

    let body = admin_ok_body(&resp, "largest");
    assert_eq!(body["tunnel_setup"], "complete", "fixture: {body}");
    let targets = body["targets"].as_array().map_or(0, Vec::len);
    assert!(targets > 1, "fixture: the file names many targets");
    assert!(
        resp.body.len() <= crate::test_support::SURFACE_FILES_BODY_MAX,
        "{} bytes, {targets} targets",
        resp.body.len()
    );
}

/// `GET /admin/door` shows the bound port next to that in the config: none without a door, the same
/// after the start, and still the bound one after someone has edited the config.
///
/// If one of the two files does not load, the bound port is next to the finding: the answer has
/// exactly `state`, `detail` and `bound_port`.
#[test]
fn admin_door_show_names_the_bound_port_beside_the_port_of_the_files() {
    let closed = started_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    assert_eq!(
        admin_ok_body(
            &s3_request(&closed, "GET", "/admin/door", &[], b""),
            "door show, closed"
        ),
        serde_json::json!({
            "door": "off",
            "door_port": null,
            "bound_port": null,
            "offline_mode": true,
            "tunnel_setup": "absent",
            "tunnel_limits": null,
            "targets": [],
        })
    );

    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let ports = |name: &str| {
        let body = admin_ok_body(&s3_request(&state, "GET", "/admin/door", &[], b""), name);
        (body["door_port"].clone(), body.get("bound_port").cloned())
    };
    assert_eq!(
        ports("door show, started"),
        (serde_json::json!(18080), Some(serde_json::json!(18080)))
    );
    std::fs::write(
        state.admin.state_dir.join(crate::cli_util::CONFIG_FILE),
        crate::config::to_toml(&GatewayConfig {
            door_port: std::num::NonZeroU16::new(18082),
            ..door_config()
        }),
    )
    .expect("fixture: config.toml names another port");
    assert_eq!(
        ports("door show, config changed by hand"),
        (serde_json::json!(18082), Some(serde_json::json!(18080)))
    );

    let finding = |name: &str| {
        let body = admin_ok_body(&s3_request(&state, "GET", "/admin/door", &[], b""), name);
        let keys: std::collections::BTreeSet<String> = body
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default();
        (body["state"].clone(), keys, body.get("bound_port").cloned())
    };
    let three: std::collections::BTreeSet<String> =
        ["bound_port", "detail", "state"].map(String::from).into();
    std::fs::write(
        state.admin.state_dir.join(crate::cli_util::POLICY_FILE),
        b"{ not json",
    )
    .expect("fixture: policy.json does not load");
    assert_eq!(
        finding("door show, the policy does not load"),
        (
            serde_json::json!("invalid"),
            three.clone(),
            Some(serde_json::json!(18080))
        )
    );
    std::fs::remove_file(state.admin.state_dir.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: config.toml removed");
    assert_eq!(
        finding("door show, the config is missing"),
        (
            serde_json::json!("unreadable"),
            three,
            Some(serde_json::json!(18080))
        )
    );
}

/// `GET /admin/door` says so if the door is only partly set up, and if the setup of the subject
/// `proxy` is one of someone else, which it shows without destinations. A file that does not load
/// or is missing is a state (200 with `state`, `detail` and `bound_port`, here `null`, since
/// `s4b_state` binds nothing).
#[test]
fn admin_door_show_names_a_partial_door_a_foreign_setup_and_a_file_that_does_not_load() {
    let partial = s4b_state(&s4b_init_form_policy(), &door_config());
    assert_eq!(
        admin_ok_body(
            &s3_request(&partial, "GET", "/admin/door", &[], b""),
            "partial"
        ),
        serde_json::json!({
            "door": "partial",
            "door_port": 18080,
            "bound_port": null,
            "offline_mode": true,
            "tunnel_setup": "absent",
            "tunnel_limits": null,
            "targets": [],
        })
    );

    let mut foreign = s4b_init_form_policy();
    with_tunnel_target(&mut foreign, "api.example.com", 443);
    for binding in foreign
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    let state = s4b_state(&foreign, &s4b_no_provider_config());
    assert_eq!(
        admin_ok_body(
            &s3_request(&state, "GET", "/admin/door", &[], b""),
            "foreign"
        ),
        serde_json::json!({
            "door": "off",
            "door_port": null,
            "bound_port": null,
            "offline_mode": false,
            "tunnel_setup": "foreign",
            "tunnel_limits": null,
            "targets": [],
        })
    );

    std::fs::write(s2_policy_path(&state), b"{ not json").expect("fixture: policy.json");
    let body = admin_ok_body(
        &s3_request(&state, "GET", "/admin/door", &[], b""),
        "does not load",
    );
    assert_eq!(body["state"], "invalid", "{body}");
    assert_eq!(body["detail"], policy_not_loaded("{ not json"), "{body}");
    let unbound = |body: &serde_json::Value| {
        let keys: std::collections::BTreeSet<String> = body
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default();
        (keys, body.get("bound_port").cloned())
    };
    let three: std::collections::BTreeSet<String> =
        ["bound_port", "detail", "state"].map(String::from).into();
    assert_eq!(
        unbound(&body),
        (three.clone(), Some(serde_json::Value::Null)),
        "does not load: {body}"
    );
    std::fs::remove_file(s2_policy_path(&state)).expect("fixture: policy.json removed");
    let body = admin_ok_body(
        &s3_request(&state, "GET", "/admin/door", &[], b""),
        "missing",
    );
    assert_eq!(body["state"], "unreadable", "{body}");
    assert_eq!(
        unbound(&body),
        (three, Some(serde_json::Value::Null)),
        "missing: {body}"
    );
}
