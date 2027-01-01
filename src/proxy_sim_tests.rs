//! Simulations of the running daemon as module tests: the reloader of the kill switch, requests
//! over real sockets, `persist_audit` when writing fails, and attacks on the reloading of the kill
//! switch. Included via `#[path]` in `proxy_tests.rs` (`mod sim`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.
//! The reload of the kill switch, and `persist_audit` when writing fails, are in modules of their own
//! (`ks_reload`, `save_failure`).

use super::*;

// -- Switching the kill switch between two requests --

#[cfg(feature = "mock-connector")]
#[test]
fn route_request_during_kill_switch_activation() {
    // After the kill switch was switched on the next request is denied, and after the release it
    // goes through again.
    // ⚠ Fixture trap (ADV-2-B2, INVARIANTS I-5): the state file and the chain MUST change together,
    // as `cmd_kill_switch` writes the audit (T2) BEFORE the state (T3). With only the chain changed
    // there would be a state that does not come about in operation, and it would rightly fail
    // closed.
    let dir = crate::test_support::tempdir().expect("test: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let ks_json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    kill_switch::save_signed_state(&ks_json, &ks_sig, false, 0, &sk).expect("test: init state");
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.ks_reloader = KillSwitchReloader::new(
        ks_json.clone(),
        ks_sig.clone(),
        sk.verifying_key(),
        0,
        false,
    );

    // The first request goes through.
    let body = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let req = AiProxyRequest::parse(body).unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok", "first request must succeed");

    // The kill switch goes on between two requests.
    {
        let mut audit = state.audit.lock().unwrap();
        state
            .kill_switch
            .trigger(&mut *audit, "mock_hash", "admin", 1)
            .expect("test: unexpected audit error");
    }
    kill_switch::save_signed_state(&ks_json, &ks_sig, true, 1, &sk).expect("test: state on");
    assert!(state.kill_switch.is_active());

    // The second request is denied.
    let req2 = AiProxyRequest::parse(body).unwrap();
    let resp2 = route_request("u_admin", &req2, &state, &state.active());
    let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
    assert_eq!(
        v2["status"], "denied",
        "request after KS activation must be denied"
    );
    assert_eq!(
        v2["reason_code"], "KillSwitch",
        "reason_code must be KillSwitch, not PolicyDeny"
    );

    // The release, in the order of the core `apply_toggle`: book RELEASED, save the state, and only
    // THEN switch.
    {
        let mut audit = state.audit.lock().unwrap();
        state
            .kill_switch
            .book_release(&mut *audit, "mock_hash", "admin", 2)
            .expect("test: unexpected audit error");
    }
    kill_switch::save_signed_state(&ks_json, &ks_sig, false, 2, &sk).expect("test: state off");
    state.kill_switch.force_active(false);
    assert!(!state.kill_switch.is_active());

    let req3 = AiProxyRequest::parse(body).unwrap();
    let resp3 = route_request("u_admin", &req3, &state, &state.active());
    let v3: serde_json::Value = serde_json::from_slice(&resp3.to_bytes()).unwrap();
    assert_eq!(v3["status"], "ok", "request after KS release must succeed");
}

// -- The answers over the socket --

/// Starts `accept_loop`, sends `request_bytes` as a body over the socket, and returns the body of
/// the answer.
#[cfg(feature = "mock-connector")]
fn sim_e2e_roundtrip(state: ProxyState, request_bytes: &[u8]) -> Vec<u8> {
    let dir = crate::test_support::fresh_private_dir("gw-sim");
    let sock_path = dir.join("sim.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(state);
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state, shutdown2);
    });

    let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));

    let response =
        crate::test_support::http_exchange(&client, &crate::test_support::http_post(request_bytes))
            .expect("HTTP response")
            .body;

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
    response
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_mock_ok_response() {
    // The whole way of a request that succeeds: socket, HTTP, parsing, decision, route, mock
    // connector, answer.
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["http_status"], 200);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_mock_error_response() {
    // An error of the provider reaches the client as an error that names the status of the
    // provider.
    let state = mock_proxy_state_real_uid(MockMode::Error, 500);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ProviderError", "{v}");
    assert_eq!(v["detail"], "provider returned HTTP 500", "{v}");
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_unknown_provider_denied() {
    // An unknown provider is denied (I-1).
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"ai.request","provider":"nonexistent","model":"x","body":{}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(
        v["status"], "denied",
        "unknown provider must be denied: {v}"
    );
    assert_eq!(v["reason_code"], "ProviderUnavailable", "{v}");
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_kill_switch_denies_request() {
    // While the kill switch is on, a request is denied (I-5).
    //
    // ⛔ The cell also checks the `reason_code`: a denial for ANY other reason (policy, provider,
    // limit) has the same `status`.
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    state.kill_switch.force_active(true);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "denied", "kill-switch must deny: {v}");
    assert_eq!(
        v["reason_code"], "KillSwitch",
        "the denial must come FROM THE KILL SWITCH, not from another source: {v}"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_invalid_json_error() {
    // A body that is no JSON gives an error and does not crash anything.
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(state, b"not json at all!!!");
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "error", "invalid JSON must produce error: {v}");
    assert_eq!(v["reason_code"], "InvalidRequest");
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_e2e_extra_fields_rejected() {
    // A field that the schema does not know is refused and not ignored.
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"evil":"payload"}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "error", "extra fields must be rejected: {v}");
    assert_eq!(v["reason_code"], "InvalidRequest");
}

// -- Many connections at once --

#[cfg(feature = "mock-connector")]
#[test]
fn sim_concurrent_32_connections_all_succeed() {
    // 32 clients at once, each with one request: all of them get their answer, and the chain is
    // valid.
    use std::sync::Barrier;

    let dir = crate::test_support::fresh_private_dir("gw-sim-conc");
    let sock_path = dir.join("conc.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let n_clients = 32;
    let barrier = Arc::new(Barrier::new(n_clients));
    let ok_count = Arc::new(AtomicU64::new(0));

    let client_handles: Vec<_> = (0..n_clients)
        .map(|_| {
            let sp = sock_path.clone();
            let b = Arc::clone(&barrier);
            let cnt = Arc::clone(&ok_count);
            std::thread::spawn(move || {
                b.wait(); // All start at once
                let client = crate::test_support::unix_client(&sp, Duration::from_secs(30));
                let req =
                    br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
                let v = crate::test_support::http_exchange(
                    &client,
                    &crate::test_support::http_post(&req[..]),
                )
                .unwrap()
                .json();
                if v["status"] == "ok" {
                    cnt.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
        })
        .collect();

    for h in client_handles {
        h.join().expect("client thread must not panic");
    }

    let ok = ok_count.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        ok, n_clients as u64,
        "all {n_clients} clients must get ok response, got {ok}"
    );

    // The chain after 32 requests at once.
    let audit = state.audit.lock().unwrap();
    audit
        .verify_chain()
        .expect("hash chain must be valid after 32 concurrent requests");
    // Each request has 3 records: decision, intent and result.
    assert!(
        audit.records().len() >= n_clients * 3,
        "expected at least {} audit records, got {}",
        n_clients * 3,
        audit.records().len()
    );

    drop(audit);
    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_connection_limit_enforced_real_sockets() {
    // 80 clients at once, more than MAX_CONNECTIONS (64, I-13): each of them gets an answer or an
    // error, at least one is served, and at most 10 % get an error other than
    // ConnectionLimitReached.
    //
    // ⛔ LIMIT: the cell does not show that the limit is ever reached. The requests are short, so
    // that depends on the timing. `accept_loop_at_limit_rejects_next_connection_deterministically`
    // shows it for certain.
    use std::sync::Barrier;

    let dir = crate::test_support::fresh_private_dir("gw-sim-limit");
    let sock_path = dir.join("limit.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let n_clients: usize = 80;
    let barrier = Arc::new(Barrier::new(n_clients));
    let ok_count = Arc::new(AtomicU64::new(0));
    let limit_count = Arc::new(AtomicU64::new(0));
    let error_count = Arc::new(AtomicU64::new(0));

    let client_handles: Vec<_> = (0..n_clients)
        .map(|_| {
            let sp = sock_path.clone();
            let b = Arc::clone(&barrier);
            let ok = Arc::clone(&ok_count);
            let lim = Arc::clone(&limit_count);
            let err = Arc::clone(&error_count);
            std::thread::spawn(move || {
                b.wait();
                let client =
                    match crate::test_support::try_unix_client(&sp, Duration::from_secs(30)) {
                        Ok(c) => c,
                        Err(_) => {
                            err.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            return;
                        }
                    };
                let req =
                    br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
                match crate::test_support::http_exchange(
                    &client,
                    &crate::test_support::http_post(&req[..]),
                ) {
                    Ok(resp) => {
                        let v = resp.json();
                        if v["status"] == "ok" {
                            ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else if v["reason_code"] == "ConnectionLimitReached" {
                            lim.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            // Denied, or another error.
                            err.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        err.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();

    for h in client_handles {
        h.join().expect("client thread must not panic");
    }

    let ok = ok_count.load(std::sync::atomic::Ordering::Relaxed);
    let lim = limit_count.load(std::sync::atomic::Ordering::Relaxed);
    let err = error_count.load(std::sync::atomic::Ordering::Relaxed);
    let total = ok + lim + err;

    assert_eq!(
        total, n_clients as u64,
        "all {n_clients} clients must get a result: ok={ok} limit={lim} err={err}"
    );
    // At least one is served.
    assert!(
        ok > 0,
        "at least some requests must succeed: ok={ok} limit={lim} err={err}"
    );
    // Under load connecting can fail since the backlog of the system is full, so 10 % of errors are
    // allowed.
    let max_errors = (n_clients as u64) / 10;
    assert!(
        err <= max_errors,
        "too many unexpected errors (max {max_errors}): ok={ok} limit={lim} err={err}"
    );

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_audit_persistence_under_load() {
    // 10 requests at once: after that every record is in the file of the audit, and the chain in it
    // is valid.
    use std::sync::Barrier;

    let dir = crate::test_support::fresh_private_dir("gw-sim-persist");
    let sock_path = dir.join("persist.sock");
    let audit_path = dir.join("audit.json");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let mut state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    state.audit_path = audit_path.clone();
    let state = Arc::new(state);
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let n_clients: usize = 10;
    let barrier = Arc::new(Barrier::new(n_clients));

    let client_handles: Vec<_> = (0..n_clients)
        .map(|_| {
            let sp = sock_path.clone();
            let b = Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                let client = crate::test_support::unix_client(&sp, Duration::from_secs(30));
                let req =
                    br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
                let _resp = crate::test_support::http_exchange(
                    &client,
                    &crate::test_support::http_post(&req[..]),
                )
                .unwrap();
            })
        })
        .collect();

    for h in client_handles {
        h.join().expect("client thread must not panic");
    }

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");

    // The file on disk.
    assert!(audit_path.exists(), "audit file must exist after requests");
    let content = std::fs::read_to_string(&audit_path).expect("audit file must be readable");
    // Each line is JSON.
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        lines.len() >= n_clients * 3,
        "expected at least {} JSONL lines (3 per request), got {}",
        n_clients * 3,
        lines.len()
    );
    for (i, line) in lines.iter().enumerate() {
        let _: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line {i} is not valid JSON: {e}"));
    }

    // The chain in the file is valid.
    let loaded = AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("audit file must load without error");
    loaded
        .verify_chain()
        .expect("persisted audit hash chain must be valid");

    crate::test_support::remove_fixture_dir(&dir);
}

// -- Malformed requests --

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_empty_message() {
    // A request with the length 0 gives the error EmptyMessage and does not crash anything.
    let dir = crate::test_support::fresh_private_dir("gw-sim-empty");
    let sock_path = dir.join("empty.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(5));
    // `Content-Length: 0`: the server MUST answer 400 EmptyMessage and not just close, or the
    // client would not know why.
    let resp = crate::test_support::http_exchange(&client, &http_post_with_length("0", b""))
        .expect("empty message must get an HTTP response");
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(
        v["status"], "error",
        "empty message must produce error: {v}"
    );
    assert_eq!(v["reason_code"], "EmptyMessage");

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_oversized_header() {
    // An announced length above MAX_MESSAGE_SIZE gives the error MessageTooLarge; the check comes
    // BEFORE any allocation.
    let dir = crate::test_support::fresh_private_dir("gw-sim-oversize");
    let sock_path = dir.join("oversize.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(5));
    // `Content-Length` is 10 MiB and 1 byte, and only 100 bytes follow: the server MUST answer 413
    // MessageTooLarge without waiting for the rest.
    let too_large = (MAX_MESSAGE_SIZE as u64 + 1).to_string();
    let resp = crate::test_support::http_exchange(
        &client,
        &http_post_with_length(&too_large, &[0u8; 100]),
    )
    .expect("oversized message must get an HTTP response");
    assert_eq!(resp.status, 413, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error", "oversized must produce error: {v}");
    assert_eq!(v["reason_code"], "MessageTooLarge");

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_truncated_header() {
    // A head that breaks off gives the error ReadError, and the gateway does not hang.
    let dir = crate::test_support::fresh_private_dir("gw-sim-trunc");
    let sock_path = dir.join("trunc.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let mut client = crate::test_support::unix_client(&sock_path, Duration::from_secs(5));
    // The first line without its end (no CRLFCRLF).
    client
        .write_all(b"POST /action/exec")
        .expect("the client writes");
    // The client closes its write side, so the stream of the server ends within the head.
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("the client closes its write side");
    // The server MUST answer.
    let resp = crate::test_support::http_read_response(&mut &client)
        .expect("truncated head must get an HTTP response");
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(
        v["status"], "error",
        "truncated head must produce error: {v}"
    );
    assert_eq!(v["reason_code"], "ReadError");

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_valid_json_wrong_schema() {
    // Valid JSON with the wrong fields is refused.
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(state, br#"{"completely":"wrong","schema":true}"#);
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "InvalidRequest");
}

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_unsupported_action() {
    // An action that the schema does not know is refused (InvalidRequest).
    let state = mock_proxy_state_real_uid(MockMode::Ok, 200);
    let response = sim_e2e_roundtrip(
        state,
        br#"{"action":"admin.delete_all","provider":"test","model":"x","body":{}}"#,
    );
    let v: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "InvalidRequest");
}

// -- A client that sends too slowly (slowloris) --

#[cfg(feature = "mock-connector")]
#[test]
fn sim_attack_slowloris_timeout() {
    // A client that sends one byte and then waits gets 400 ReadError when the deadline is over, and
    // does not hold its connection for ever.
    //
    // The deadline here is 2 s and not CONNECTION_TIMEOUT (30 s), so that the cell is quick; the
    // way is the same.
    let dir = crate::test_support::fresh_private_dir("gw-sim-slow");
    let sock_path = dir.join("slow.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let state2 = Arc::clone(&state);

    // The server accepts and handles the connection with a deadline of 2 s.
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        handle_connection_with_timeout(stream, Duration::from_secs(2), &state2, &room());
    });

    let mut client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));

    // Only one byte, which is no whole head.
    client.write_all(b"P").expect("the client writes");

    let start = std::time::Instant::now();
    let resp = crate::test_support::http_read_response(&mut &client)
        .expect("the server answers when the deadline is over");
    let elapsed = start.elapsed();

    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error", "slowloris must produce error: {v}");
    assert_eq!(v["reason_code"], "ReadError", "{v}");
    // It was the deadline and no refusal at once.
    assert!(
        elapsed >= Duration::from_secs(1),
        "timeout must take effect (elapsed: {elapsed:?})"
    );

    handle
        .join()
        .expect("server thread must return after timeout");
    crate::test_support::remove_fixture_dir(&dir);
}

// -- The kill switch between two requests over the socket --

#[cfg(feature = "mock-connector")]
#[test]
fn sim_kill_switch_activates_between_requests() {
    // The kill switch holds from the next request on (I-5).
    let dir = crate::test_support::fresh_private_dir("gw-sim-ks");
    let sock_path = dir.join("ks.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let state2 = Arc::clone(&state);

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state2, shutdown2);
    });

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;

    // The first request goes through.
    {
        let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(&req[..]))
                .unwrap()
                .json();
        assert_eq!(v["status"], "ok", "first request must succeed: {v}");
    }

    // The kill switch goes on.
    state.kill_switch.force_active(true);

    // The second request is denied.
    {
        let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(&req[..]))
                .unwrap()
                .json();
        assert_eq!(
            v["status"], "denied",
            "request after KS activation must be denied: {v}"
        );
        // ⛔ The reason too: without it any other denial would pass.
        assert_eq!(
            v["reason_code"], "KillSwitch",
            "the denial must come from the kill switch: {v}"
        );
    }

    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

// -- The reload of the kill switch --

#[path = "proxy_sim_ks_reload_tests.rs"]
mod ks_reload;

// -- `persist_audit` when writing fails --

#[path = "proxy_sim_save_failure_tests.rs"]
mod save_failure;
