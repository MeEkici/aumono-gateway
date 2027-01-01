//! The routes of the door at their gates and in their failures, as module tests: session, body,
//! what the files allow, lock, anchor and writing, each with the answer of the route, and the open
//! descriptors after many rounds.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod door_gates`). ⛔ PATH TRAP: `super::`
//! is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

/// Without a session (no lease, no bearer, or a wrong token) the four routes of the door that write
/// refuse: 403 `SessionRequired` with exactly one record `SESSION_REQUIRED` and the `action` of the
/// route, and both files stay as they are. The files would allow each of the four operations.
#[test]
fn admin_door_routes_require_a_session() {
    let good_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes(S3_TOKEN).to_hex().as_str()
    );
    let bad_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes([0x43u8; 32]).to_hex().as_str()
    );
    type Case<'a> = (&'a str, Option<[u8; 32]>, Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        ("no bearer, no lease", None, None),
        ("bearer without lease", None, Some(&good_bearer)),
        ("lease without bearer", Some(S3_TOKEN), None),
        ("wrong token", Some(S3_TOKEN), Some(&bad_bearer)),
    ];
    let token_body = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let port_body = format!(r#"{{"port":18081,"token_sha256":"{}"}}"#, "b".repeat(64));
    let routes: [(&str, &str, &[u8]); 4] = [
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            br#"{"target":"b.example:443"}"#,
        ),
        (
            "/admin/tunnel/remove",
            "tunnel.remove",
            br#"{"target":"api.example.com:443"}"#,
        ),
        ("/admin/door/token", "door.token", token_body.as_bytes()),
        ("/admin/door/port", "door.port", port_body.as_bytes()),
    ];
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, action, body) in routes {
        for (name, lease, bearer) in cases {
            let state = started_state(&open, &door_config());
            let before = state.audit.lock().unwrap().len();
            let files_before = s4_files(&state);
            if let Some(token) = lease {
                set_lease(&state, token);
            }
            let headers: Vec<(&str, &str)> = bearer
                .map(|b| vec![("Authorization", b)])
                .unwrap_or_default();
            let resp = s3_request(&state, "POST", path, &headers, body);
            assert_eq!(
                resp.status,
                403,
                "{path}, {name}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["status"], "denied", "{path}, {name}: {v}");
            assert_eq!(v["reason_code"], "SessionRequired", "{path}, {name}: {v}");
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{path}, {name}: exactly one record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(
                (
                    last.event_kind.as_str(),
                    last.reason_code.as_str(),
                    last.action.as_str()
                ),
                ("PROXY_REQUEST_DENY", "SESSION_REQUIRED", action),
                "{path}, {name}"
            );
            drop(audit);
            assert_eq!(
                s4_files(&state),
                files_before,
                "{path}, {name}: the gate holds before any file"
            );
        }
    }
}

/// The rule for a destination of the door, as the routes say it.
fn door_target_rule() -> String {
    format!(
        "invalid target - expected <host>:<port>; host: {}; port: 1-65535 without leading zero",
        crate::policy_schema::hostname_rule()
    )
}

/// A body, a destination, a port or a check value that is not in the form is an invalid request
/// (400 `InvalidRequest`) with exactly one record `INVALID_JSON`, whose detail names the rule and
/// never the value. It ends before any lock, so `gateway.lock` is not created, and both files stay
/// as they are.
///
/// A token in place of the check value is neither in the answer nor in a record.
#[test]
fn admin_door_routes_reject_a_bad_body_or_input_before_the_lock() {
    const TUNNEL_SHAPE: &str = "tunnel body must be {\"target\": ...}";
    const DOOR_SHAPE: &str = "door body must be {\"token_sha256\": ...}";
    const DOOR_PORT_SHAPE: &str = "door port body must be {\"port\": ..., \"token_sha256\": ...}";
    const PORT_RULE: &str = "port must be a number from 1024 to 65535";
    const CHECK_RULE: &str = "token_sha256 must be 64 hex characters (SHA-256)";
    let token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
    assert_eq!(token.len(), 43, "fixture: a token has 43 characters");
    let rule = door_target_rule();
    let check = |value: &str| format!(r#"{{"token_sha256":"{value}"}}"#);
    let good = "b".repeat(64);
    let moved = |port: &str, value: &str| format!(r#"{{"port":{port},"token_sha256":"{value}"}}"#);
    let cases: [(&str, &str, String, &str); 24] = [
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            "{not json".into(),
            TUNNEL_SHAPE,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"a.example:443","x":1}"#.into(),
            TUNNEL_SHAPE,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":7}"#.into(),
            TUNNEL_SHAPE,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"["a.example:443"]"#.into(),
            TUNNEL_SHAPE,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"a.example"}"#.into(),
            &rule,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"a.example:0"}"#.into(),
            &rule,
        ),
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"[::1]:443"}"#.into(),
            &rule,
        ),
        (
            "/admin/tunnel/remove",
            "tunnel.remove",
            "{}".into(),
            TUNNEL_SHAPE,
        ),
        (
            "/admin/tunnel/remove",
            "tunnel.remove",
            r#"{"target":"user@a.example:443"}"#.into(),
            &rule,
        ),
        (
            "/admin/door/token",
            "door.token",
            r#"{"token":"x"}"#.into(),
            DOOR_SHAPE,
        ),
        (
            "/admin/door/token",
            "door.token",
            format!(r#"{{"token_sha256":"{}","x":1}}"#, "b".repeat(64)),
            DOOR_SHAPE,
        ),
        (
            "/admin/door/token",
            "door.token",
            check(&"a".repeat(63)),
            CHECK_RULE,
        ),
        (
            "/admin/door/token",
            "door.token",
            check(&"g".repeat(64)),
            CHECK_RULE,
        ),
        ("/admin/door/token", "door.token", check(token), CHECK_RULE),
        (
            "/admin/door/port",
            "door.port",
            r#"{"port":18081}"#.into(),
            DOOR_PORT_SHAPE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("\"18081\"", &good),
            DOOR_PORT_SHAPE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("-1", &good),
            DOOR_PORT_SHAPE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("4000.5", &good),
            DOOR_PORT_SHAPE,
        ),
        (
            "/admin/door/port",
            "door.port",
            format!(r#"{{"port":18081,"token_sha256":"{good}","x":1}}"#),
            DOOR_PORT_SHAPE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("0", &good),
            PORT_RULE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("1023", &good),
            PORT_RULE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("65536", &good),
            PORT_RULE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("18081", &"a".repeat(63)),
            CHECK_RULE,
        ),
        (
            "/admin/door/port",
            "door.port",
            moved("18081", token),
            CHECK_RULE,
        ),
    ];
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, action, body, detail) in cases {
        let state = s4b_state(&open, &door_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        let text = String::from_utf8_lossy(&resp.body).to_string();
        assert_eq!(resp.status, 400, "{path} {body}: {text}");
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("InvalidRequest"), Some(detail)),
            "{path} {body}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "INVALID_JSON".to_string(),
                action.to_string(),
                detail.to_string(),
            ]],
            "{path} {body}"
        );
        assert!(
            !text.contains(token),
            "{path} {body}: the token in the answer"
        );
        assert!(
            !s4_lock_path(&state).exists(),
            "{path} {body}: the input fails before the lock"
        );
        assert_eq!(s4_files(&state), files_before, "{path} {body}");
    }
}

/// If the files do not allow the operation, it is refused (403 `DoorOpRejected`) with exactly one
/// record `DOOR_OP_REJECTED`, whose detail is the message that the CLI gives too. No file changes,
/// and there is no anchor.
///
/// If the files do not say that the door is open, the route for the check value refuses even while
/// a door is bound.
#[test]
fn admin_door_routes_refuse_what_the_state_does_not_give() {
    const FOREIGN: &str = "the tunnel setup in policy.json is not in the form the gateway \
         writes (subject proxy, role role_proxy, its binding, cap_tunnel_proxy) - fix it by hand";
    let mut allowed = s4b_init_form_policy();
    with_tunnel_target(&mut allowed, "api.example.com", 443);
    let mut pinned = s4b_init_form_policy();
    pinned.network.require_cert_fingerprints = true;
    let mut foreign = allowed.clone();
    for binding in foreign
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let cases = [
        (
            "already allowed",
            &allowed,
            s4b_no_provider_config(),
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"api.example.com:443"}"#,
            "tunnel target api.example.com:443 is already allowed",
        ),
        (
            "pins required",
            &pinned,
            s4b_no_provider_config(),
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"api.example.com:443"}"#,
            "the policy requires certificate pins for every target \
             (require_cert_fingerprints) - a tunnel target carries none: the tool encrypts \
             end to end",
        ),
        (
            "not allowed",
            &allowed,
            s4b_no_provider_config(),
            "/admin/tunnel/remove",
            "tunnel.remove",
            r#"{"target":"c.example:443"}"#,
            "tunnel target c.example:443 is not allowed",
        ),
        (
            "foreign setup, allow",
            &foreign,
            s4b_no_provider_config(),
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"b.example:443"}"#,
            FOREIGN,
        ),
        (
            "foreign setup, remove",
            &foreign,
            s4b_no_provider_config(),
            "/admin/tunnel/remove",
            "tunnel.remove",
            r#"{"target":"api.example.com:443"}"#,
            FOREIGN,
        ),
        (
            "door closed",
            &allowed,
            s4b_no_provider_config(),
            "/admin/door/token",
            "door.token",
            check.as_str(),
            "the door is off - 'gateway door on --port <N>' opens it",
        ),
        (
            "door partial",
            &allowed,
            door_config(),
            "/admin/door/token",
            "door.token",
            check.as_str(),
            "the door is partially configured - run 'gateway door off' first",
        ),
    ];
    let bound_cases = [
        (
            "door closed, a door bound",
            &allowed,
            s4b_no_provider_config(),
            "/admin/door/token",
            "door.token",
            check.as_str(),
            "the door is off - 'gateway door on --port <N>' opens it",
        ),
        (
            "door partial, a door bound",
            &allowed,
            door_config(),
            "/admin/door/token",
            "door.token",
            check.as_str(),
            "the door is partially configured - run 'gateway door off' first",
        ),
    ];
    let unbound = cases.into_iter().map(|case| (case, false));
    let bound = bound_cases.into_iter().map(|case| (case, true));
    for ((name, policy, config, path, action, body, detail), door_bound) in unbound.chain(bound) {
        let state = s4b_state(policy, &config);
        if door_bound {
            bind_as_started(&state, &door_config());
        }
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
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
                action.to_string(),
                detail.to_string(),
            ]],
            "{name}"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
        assert!(!door_anchor_in_memory(&state), "{name}: no anchor");
    }
}

/// While the policy only allows public destinations, `POST /admin/tunnel/allow` refuses one that is
/// not public by its form: 403 `NonPublicIp` with a message that names the destination and the
/// rule, exactly one record with that message, no change of a file, and no anchor.
#[test]
fn admin_tunnel_allow_refuses_a_target_not_public_by_its_form() {
    let policy = s4b_init_form_policy();
    assert!(
        !policy.network.allow_non_public_ips,
        "fixture: only public targets"
    );
    for target in ["localhost:443", "10.0.0.1:443"] {
        let state = s4b_state(&policy, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let body = format!(r#"{{"target":"{target}"}}"#);

        let resp = s3_request(
            &state,
            "POST",
            "/admin/tunnel/allow",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{target}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let detail = format!(
            "target {target} is not public - the policy allows only public targets \
             (allow_non_public_ips)"
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("NonPublicIp"), Some(detail.as_str())),
            "{target}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "NON_PUBLIC_IP".to_string(),
                "tunnel.allow".to_string(),
                detail.clone(),
            ]],
            "{target}"
        );
        assert_eq!(s4_files(&state), files_before, "{target}: no file");
        assert!(!door_anchor_in_memory(&state), "{target}: no anchor");
    }
}

/// If the planned state would break the consistency of config and policy or a rule of the loading,
/// or be larger than the limit for reading, the files do not allow the operation: 403 with exactly
/// one record, and no file changes.
///
/// Fixture trap: the rule of the loading is broken by another capability that names the removed
/// destination, so the policy before loads and the planned one does not.
#[test]
fn admin_door_routes_answer_a_failed_stage_by_its_kind() {
    let descriptor = crate::config::anthropic_descriptor();
    let consistency = format!(
        "config/policy mismatch: provider 'anthropic' ({}:{}) has no allowlist entry \
         'allow_anthropic'",
        descriptor.host, descriptor.port
    );
    let mut with_provider = s4b_no_provider_config();
    with_provider.providers.push(descriptor);
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let mut filled = s4b_init_form_policy();
    crate::test_support::fill_policy_to(&mut filled, limit - 16);
    let file_size = format!(
        "file too large: {} exceeds the read limit of {limit} bytes",
        crate::cli_util::POLICY_FILE
    );
    for (name, policy, config, detail) in [
        (
            "consistency",
            s4b_init_form_policy(),
            with_provider,
            consistency,
        ),
        (
            "limit of the reading",
            filled,
            s4b_no_provider_config(),
            file_size,
        ),
    ] {
        let state = s4b_state(&policy, &config);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/tunnel/allow",
            &[("Authorization", &bearer)],
            br#"{"target":"api.example.com:443"}"#,
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("DoorOpRejected"), Some(detail.as_str())),
            "{name}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "DOOR_OP_REJECTED".to_string(),
                "tunnel.allow".to_string(),
                detail.clone(),
            ]],
            "{name}"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
    }

    let mut referenced = s4b_init_form_policy();
    with_tunnel_target(&mut referenced, "api.example.com", 443);
    referenced
        .capabilities
        .push(crate::policy_schema::Capability {
            id: "cap_x".into(),
            action: "net.egress.request".into(),
            scope: serde_json::json!({ "destinations": ["tunnel_api.example.com:443"] }),
            limits: crate::policy_schema::Limits {
                max_calls_per_minute: 60,
                max_payload_bytes: None,
                max_runtime_ms: None,
                max_output_bytes: None,
            },
            ttl_seconds: 0,
        });
    referenced.roles[0].capability_refs.push("cap_x".into());
    let state = s4b_state(&referenced, &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/remove",
        &[("Authorization", &bearer)],
        br#"{"target":"api.example.com:443"}"#,
    );
    assert_eq!(
        resp.status,
        403,
        "loading: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let text = "policy: semantic error: capability cap_x scope references nonexistent \
                allowlist: tunnel_api.example.com:443";
    let v = resp.json();
    assert_eq!(
        (v["reason_code"].as_str(), v["detail"].as_str()),
        (Some("DoorOpRejected"), Some(text)),
        "loading: {v}"
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "DOOR_OP_REJECTED".to_string(),
            "tunnel.remove".to_string(),
            text.to_string(),
        ]],
        "loading: exactly one record with the message"
    );
    assert_eq!(s4_files(&state), files_before, "no file");
}

/// If another run holds `gateway.lock`, the four routes answer 409 `GatewayLockHeld` at once, with
/// exactly one record `GATEWAY_LOCK_HELD` and the `action` of the route, without waiting and
/// without touching a file.
///
/// Fixture trap: `flock` is not reentrant across two descriptors of the same process, so the one of
/// the cell works against the handler. The request runs in a thread with a deadline, so the cell
/// fails if the handler waits.
#[test]
fn admin_door_routes_are_409_while_the_lock_is_held() {
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let port_body = format!(r#"{{"port":18081,"token_sha256":"{}"}}"#, "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, action, body) in [
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            br#"{"target":"b.example:443"}"#.to_vec(),
        ),
        (
            "/admin/tunnel/remove",
            "tunnel.remove",
            br#"{"target":"api.example.com:443"}"#.to_vec(),
        ),
        (
            "/admin/door/token",
            "door.token",
            check.clone().into_bytes(),
        ),
        (
            "/admin/door/port",
            "door.port",
            port_body.clone().into_bytes(),
        ),
    ] {
        let state = s4b_state(&open, &door_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(false);
        let held = opts
            .open(s4_lock_path(&state))
            .expect("fixture: gateway.lock");
        held.lock().expect("fixture: the lock is free");

        let (tx, rx) = std::sync::mpsc::channel();
        let worker_state = Arc::clone(&state);
        let worker_bearer = bearer.clone();
        let handle = std::thread::spawn(move || {
            let resp = s3_request(
                &worker_state,
                "POST",
                path,
                &[("Authorization", &worker_bearer)],
                &body,
            );
            tx.send((resp.status, resp.json())).expect("the cell waits");
        });
        let (status, v) = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("{path}: the handler waits for the lock"));
        handle.join().expect("worker thread");
        assert_eq!(status, 409, "{path}: {v}");
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (
                Some("error"),
                Some("GatewayLockHeld"),
                Some("gateway lock held by another operation")
            ),
            "{path}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "GATEWAY_LOCK_HELD".to_string(),
                action.to_string(),
                "gateway lock held by another operation".to_string(),
            ]],
            "{path}"
        );
        assert_eq!(s4_files(&state), files_before, "{path}: no file");
        drop(held);
    }
}

/// If `gateway.lock` cannot be opened, here since it is a directory, that is a failure of the
/// operation (500 `DoorOpFailed`) and no 409, without a record and without a change of a file.
#[test]
fn admin_door_routes_report_an_unopenable_lock_as_a_door_failure() {
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let port_body = format!(r#"{{"port":18081,"token_sha256":"{}"}}"#, "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, body) in [
        ("/admin/tunnel/allow", r#"{"target":"b.example:443"}"#),
        (
            "/admin/tunnel/remove",
            r#"{"target":"api.example.com:443"}"#,
        ),
        ("/admin/door/token", check.as_str()),
        ("/admin/door/port", port_body.as_str()),
    ] {
        let state = s4b_state(&open, &door_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        std::fs::create_dir(s4_lock_path(&state)).expect("fixture: gateway.lock as a directory");

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "DoorOpFailed", "{path}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(
            detail,
            lock_not_openable(),
            "{path}: the cause is the opening"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
        assert_eq!(s4_files(&state), files_before, "{path}: no file");
    }
}

/// For the routes of the door that write, a file that does not load is a failure (500
/// `DoorOpFailed`) whose reason names the file, and no state with 200 as at the route that reads.
/// The cell covers three of the four, without `/admin/door/port`.
#[test]
fn admin_door_routes_report_a_file_that_does_not_load_as_a_door_failure() {
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, body) in [
        ("/admin/tunnel/allow", r#"{"target":"b.example:443"}"#),
        (
            "/admin/tunnel/remove",
            r#"{"target":"api.example.com:443"}"#,
        ),
        ("/admin/door/token", check.as_str()),
    ] {
        let state = s4b_state(&open, &door_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        std::fs::write(s2_policy_path(&state), b"{ not json").expect("fixture: policy.json");

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "DoorOpFailed", "{path}: {v}");
        let detail = v["detail"].as_str().expect("detail is a text");
        assert_eq!(
            detail,
            policy_not_loaded("{ not json"),
            "{path}: the reason names the file"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
    }
}

/// If the policy that was read is not the one confirmed last (`POLICY_SPEC` §3.4), since the file
/// was changed after the anchoring or the chain has no anchor, the three routes refuse: 403
/// `DoorOpRejected` with the message of the check and exactly one record `DOOR_OP_REJECTED`. No
/// file changes, there is no anchor and no kill switch.
#[test]
fn admin_door_routes_reject_an_unanchored_policy_file() {
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, action, body) in [
        (
            "/admin/tunnel/allow",
            "tunnel.allow",
            r#"{"target":"b.example:443"}"#,
        ),
        (
            "/admin/tunnel/remove",
            "tunnel.remove",
            r#"{"target":"api.example.com:443"}"#,
        ),
        ("/admin/door/token", "door.token", check.as_str()),
    ] {
        for (variant, anchored) in [
            ("file changed after the anchoring", true),
            ("chain without an anchor", false),
        ] {
            let state = if anchored {
                s4b_state(&open, &door_config())
            } else {
                s4_unanchored_state(&open, &door_config())
            };
            let refused = s4_unconfirmed(&state, anchored);
            bind_as_started(&state, &door_config());
            let bearer = set_lease(&state, S3_TOKEN);
            let files_before = s4_files(&state);
            let before = state.audit.lock().unwrap().len();

            let resp = s3_request(
                &state,
                "POST",
                path,
                &[("Authorization", &bearer)],
                body.as_bytes(),
            );
            assert_eq!(
                resp.status,
                403,
                "{path}, {variant}: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["reason_code"], "DoorOpRejected", "{path}, {variant}: {v}");
            let detail = v["detail"].as_str().expect("detail");
            assert_eq!(
                detail, refused,
                "{path}, {variant}: the message of the boundary"
            );
            let records = door_records_since(&state, before);
            assert_eq!(
                records
                    .iter()
                    .map(|[k, r, a, _]| (k.as_str(), r.as_str(), a.as_str()))
                    .collect::<Vec<_>>(),
                [("PROXY_REQUEST_DENY", "DOOR_OP_REJECTED", action)],
                "{path}, {variant}"
            );
            assert_eq!(
                records[0][3], detail,
                "{path}, {variant}: record and answer"
            );
            assert_eq!(s4_files(&state), files_before, "{path}, {variant}");
            assert!(
                !door_anchor_in_memory(&state),
                "{path}, {variant}: no anchor"
            );
            assert!(
                !state.shutdown.is_triggered(),
                "{path}, {variant}: no shutdown"
            );
        }
    }
}

/// If the chain on disk is broken, the merge fails: 503 `AuditFailure` with the sentence of the
/// merge, and no file changes although the plan is made already.
#[test]
fn admin_door_change_fails_closed_when_the_chain_is_not_mergeable() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/allow",
        &[("Authorization", &bearer)],
        br#"{"target":"api.example.com:443"}"#,
    );
    assert_eq!(
        resp.status,
        503,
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
            Some("AuditFailure"),
            Some("audit chain merge did not complete")
        )
    );
    assert_eq!(s4_files(&state), files_before, "no file");
}

/// If the chain at its absolute maximum does not take the anchor, the core undoes the change: 500
/// `DoorOpFailed` with the step and the reason `(ANCHOR_FAILED)`, both files as they were, neither
/// an anchor nor a record about the undoing on disk, and no kill switch.
///
/// Fixture trap: the counter survives the merge, since the fixture has anchored and saved the
/// chain: memory and disk are the same, and the merge finds nothing new.
#[test]
fn admin_door_change_names_the_rollback_reason_when_the_anchor_fails() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/allow",
        &[("Authorization", &bearer)],
        br#"{"target":"api.example.com:443"}"#,
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "DoorOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail, ANCHOR_AT_THE_MAXIMUM,
        "the stage and the reason of the rollback"
    );
    assert_eq!(s4_files(&state), files_before, "both files are rolled back");
    let kinds: Vec<String> = s3_chain_on_disk(&state)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        !kinds
            .iter()
            .any(|k| k == "POLICY_UPDATED" || k == "PROVIDER_ROLLBACK"),
        "neither an anchor nor a record of the rollback on the disk: {kinds:?}"
    );
    assert!(!state.shutdown.is_triggered(), "no shutdown");
}

/// However often the routes of the door run, they leave no descriptor open into the directory of
/// the state: neither `gateway.lock` nor config, policy or chain.
///
/// Fixture trap: the first round creates `gateway.lock`, and only after it does the zero tell
/// something about whole rounds. The rounds put the files back themselves (allow, remove, new check
/// value).
#[test]
fn admin_door_routes_leave_no_open_descriptors_over_repetition() {
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = s4b_state(&open, &door_config());
    bind_as_started(&state, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let round = |i: usize| {
        let check = format!(
            r#"{{"token_sha256":"{}"}}"#,
            if i.is_multiple_of(2) { "b" } else { "c" }.repeat(64)
        );
        for (method, path, body) in [
            ("GET", "/admin/door", String::new()),
            (
                "POST",
                "/admin/tunnel/allow",
                r#"{"target":"api.example.com:443"}"#.to_string(),
            ),
            (
                "POST",
                "/admin/tunnel/remove",
                r#"{"target":"api.example.com:443"}"#.to_string(),
            ),
            ("POST", "/admin/door/token", check),
        ] {
            let resp = s3_request(
                &state,
                method,
                path,
                &[("Authorization", &bearer)],
                body.as_bytes(),
            );
            assert_eq!(
                resp.status,
                200,
                "round {i}, {path}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
    };

    round(0);
    assert!(
        s4_lock_path(&state).is_file(),
        "FIXTURE CHECKS ITSELF: the first run creates gateway.lock"
    );
    assert_eq!(
        descriptors_into(&dir),
        0,
        "FIXTURE CHECKS ITSELF: after a complete run the state holds no descriptor into its \
         directory"
    );
    for i in 1..=20 {
        round(i);
    }
    assert_eq!(
        descriptors_into(&dir),
        0,
        "twenty rounds leave no descriptor into the directory behind"
    );
}

/// However often the door moves back and forth, neither a descriptor into the directory of the
/// state nor a socket is left: the listener of a move replaces the one that waits, and that one is
/// dropped.
///
/// Fixture trap: as no door takes it, the last listener stays in the state. The first two rounds
/// fill that place, and only after them does the cell count.
#[test]
fn door_port_moves_back_and_forth_hold_no_descriptor_over_repetition() {
    let mut open = s4b_init_form_policy();
    with_door(&mut open, &"a".repeat(64));
    let state = started_state(&open, &door_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let ports = [
        crate::test_support::reserved_loopback_port(),
        crate::test_support::reserved_loopback_port(),
    ];
    let round = |i: usize| {
        let check = if i.is_multiple_of(2) { "b" } else { "c" }.repeat(64);
        let port = ports[i % 2];
        let resp = s3_request(
            &state,
            "POST",
            "/admin/door/port",
            &[("Authorization", &bearer)],
            format!(r#"{{"port":{port},"token_sha256":"{check}"}}"#).as_bytes(),
        );
        assert_eq!(
            resp.status,
            200,
            "round {i}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    };
    let sockets = || {
        std::fs::read_dir("/proc/self/fd")
            .expect("the descriptors of the process")
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.to_string_lossy().starts_with("socket:"))
            .count()
    };

    round(0);
    round(1);
    let before = (descriptors_into(&dir), sockets());
    for i in 2..22 {
        round(i);
    }
    assert_eq!(
        (descriptors_into(&dir), sockets()),
        before,
        "twenty changes leave no descriptor and no socket behind"
    );
}

/// If only the save of the anchor fails, the change is written (200), and the answer names exactly
/// `audit_save_failed`.
///
/// Fixture trap: the first destination saves the chain, so memory and disk are the same. Only then
/// is the file made read-only, so that only the save with the new anchor fails.
#[test]
fn admin_door_change_reports_a_failed_persist_in_its_warnings() {
    if s4_skipped_as_root() {
        return;
    }
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    admin_ok_body(
        &s3_request(
            &state,
            "POST",
            "/admin/tunnel/allow",
            &[("Authorization", &bearer)],
            br#"{"target":"a.example:443"}"#,
        ),
        "fixture: the first target",
    );
    s4_chmod(&state.audit_path, 0o400);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/allow",
        &[("Authorization", &bearer)],
        br#"{"target":"b.example:443"}"#,
    );
    s4_chmod(&state.audit_path, 0o600);
    let body = admin_ok_body(&resp, "tunnel allow with a read-only chain");
    assert_eq!(
        (&body["tunnel"], &body["warnings"]),
        (
            &serde_json::json!("allowed"),
            &serde_json::json!(["audit_save_failed"])
        ),
        "{body}"
    );
    let (_, policy_json) = s4_files(&state);
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy loads");
    assert!(
        policy
            .network
            .allowlist
            .iter()
            .any(|e| e.id == "tunnel_b.example:443"),
        "the policy is written although the chain could not be written"
    );
}

/// If the anchor cannot be derived, here since a pivot of a rotation with a broken `detail` follows
/// it, that is a failure at the three routes (500 `DoorOpFailed`) with the message of the check and
/// without a record. No file changes, there is no anchor and no kill switch.
#[test]
fn admin_door_routes_report_an_unreadable_anchor_as_a_door_failure() {
    let check = format!(r#"{{"token_sha256":"{}"}}"#, "b".repeat(64));
    let mut open = s4b_init_form_policy();
    with_tunnel_target(&mut open, "api.example.com", 443);
    with_door(&mut open, &"a".repeat(64));
    for (path, body) in [
        ("/admin/tunnel/allow", r#"{"target":"b.example:443"}"#),
        (
            "/admin/tunnel/remove",
            r#"{"target":"api.example.com:443"}"#,
        ),
        ("/admin/door/token", check.as_str()),
    ] {
        let state = s4b_state(&open, &door_config());
        bind_as_started(&state, &door_config());
        let bearer = set_lease(&state, S3_TOKEN);
        state
            .audit
            .lock()
            .unwrap()
            .append(&admin_test_event(
                crate::audit::EventKind::AuditRotationPivot,
                "garbage",
            ))
            .expect("fixture: pivot record");
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "DoorOpFailed", "{path}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(
            detail,
            anchor_unreadable("garbage"),
            "{path}: the message of the boundary"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
        assert_eq!(s4_files(&state), files_before, "{path}: no file");
        assert!(!door_anchor_in_memory(&state), "{path}: no anchor");
        assert!(!state.shutdown.is_triggered(), "{path}: no shutdown");
    }
}

/// If the backup of the policy fails, the writing ends BEFORE any change: 500 `DoorOpFailed` with
/// the step and WITHOUT a reason about undoing (nothing in parentheses at the end), the files as
/// they were, no record and no anchor.
#[test]
fn admin_door_change_fails_before_any_change_when_the_policy_backup_fails() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_backup_of(&state, crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json.bak as a directory");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/tunnel/allow",
        &[("Authorization", &bearer)],
        br#"{"target":"api.example.com:443"}"#,
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "DoorOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail,
        policy_backup_failed(),
        "the stage without a reason of a rollback"
    );
    assert_eq!(s4_files(&state), files_before, "no file changed");
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
    assert!(!door_anchor_in_memory(&state), "no anchor");
}

/// The answer to a refused plan of the door goes by its kind. If the files do not allow the
/// operation, it is 403 `DoorOpRejected` with EXACTLY one record
/// `PROXY_REQUEST_DENY`/`DOOR_OP_REJECTED` and the message; if the computation would give an
/// invalid state, it is 500 `DoorOpFailed` without a record.
#[test]
fn door_plan_rejections_book_a_refusal_and_answer_a_failure_without_a_record() {
    use crate::cli_provider::door::DoorRejected;
    let state = Arc::new(test_proxy_state());

    let before = state.audit.lock().unwrap().len();
    let resp = secret_routes::reject_door(
        &state,
        "uid:7",
        "tunnel.remove",
        DoorRejected::Refused("policy: the rule".to_string()),
    );
    assert_eq!(resp.http_status(), 403);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("denied"),
            Some("DoorOpRejected"),
            Some("policy: the rule")
        )
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "DOOR_OP_REJECTED".to_string(),
            "tunnel.remove".to_string(),
            "policy: the rule".to_string(),
        ]]
    );

    let before = state.audit.lock().unwrap().len();
    let resp = secret_routes::reject_door(
        &state,
        "uid:7",
        "tunnel.remove",
        DoorRejected::Failed("policy hash: not computable".to_string()),
    );
    assert_eq!(resp.http_status(), 500);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("error"),
            Some("DoorOpFailed"),
            Some("policy hash: not computable")
        )
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}
