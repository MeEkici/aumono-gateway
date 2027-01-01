//! A module test under load with the built program: more than a thousand requests, some in parallel
//! and some malformed, without a crash; the chain with its HMACs has no gap, the kill switch works
//! after hundreds of requests, and the daemon stops cleanly; and large requests, after which it
//! gives their memory back. Only with the feature
//! `mock-connector`. Included via `#[path]` in `cli_tests.rs` (`mod long_run`). ⛔ PATH TRAP:
//! `super::` is `cli::tests` here, NOT `cli`.

use super::*;

// -- More than 1000 requests --
//
// What the cell shows:
//   1. The chain with its HMACs has no gap over more than 1000 records.
//   2. Decision, wire and accept loop stay stable under load.
//   3. The kill switch works after more than 600 requests.
//   4. The accept loop takes 500 requests in parallel (5 threads with 100 each).
//   5. Malformed messages do not crash the gateway.
//   6. The shutdown after the load is clean.
//
// The counterparts: with an empty policy all 50 requests are denied, so those of phase A are
// allowed because of the policy; and with a wrong passphrase `audit verify` fails.
//
// LIMIT: the provider is a mock without a network, the load lasts seconds and not hours, and the
// disk is never full.

#[test]
fn long_run_1000_requests_engine_stability() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    let passphrase = "long-run-proof-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // -- Setup --
    eprintln!("[LR] Setup: init + config + policy + secret");

    // `gateway init`.
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "gateway init must succeed: {stderr}");
    assert!(
        home.join(KEY_ROOT_FILE).exists(),
        "the key root file must exist after init"
    );

    // The config.
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();

    // The policy, with a high limit of 10000 calls a minute.
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();

    // The anchor (`POLICY_SPEC` §3.4) for the policy just written.
    e2e_confirm_policy(home, passphrase);

    // The secret.
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-long-run-key\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    // -- Start --
    eprintln!("[LR] Starting daemon...");
    let child = start_daemon_with_socket(home, passphrase);
    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    eprintln!("[LR] Daemon ready.");

    let ok_request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let denied_request =
        br#"{"action":"ai.request","provider":"nonexistent","model":"x","body":{}}"#;

    // -- Phase A: 400 allowed requests, one after the other --
    eprintln!("[LR] Phase A: 400 allowed requests one after the other...");
    for i in 0..400 {
        let v = send_request_over_socket(&sock_path, ok_request);
        assert_eq!(v["status"], "ok", "Phase A request {i} must succeed: {v}");
        if (i + 1) % 100 == 0 {
            eprintln!("[LR]   Phase A: {}/400", i + 1);
        }
    }

    // -- Phase B: 200 denied requests, one after the other --
    eprintln!("[LR] Phase B: 200 denied requests one after the other...");
    for i in 0..200 {
        let v = send_request_over_socket(&sock_path, denied_request);
        assert_eq!(
            v["status"], "denied",
            "Phase B request {i} must be denied: {v}"
        );
        if (i + 1) % 100 == 0 {
            eprintln!("[LR]   Phase B: {}/200", i + 1);
        }
    }

    // -- Phase C: 10 malformed messages, then a good one --
    eprintln!("[LR] Phase C: 10 malformed Wire Messages...");

    // Five empty requests (`Content-Length: 0`, `EmptyMessage`): the gateway answers each with an
    // error and does not crash.
    for i in 0..5 {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(2));
        let resp = crate::test_support::http_exchange(
            &client,
            b"POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert!(
            resp.is_ok(),
            "Phase C empty msg {i}: server must send error response, got read error"
        );
        let v = resp.unwrap().json();
        assert_eq!(
            v["status"], "error",
            "Phase C empty msg {i}: response must be error: {v}"
        );
    }

    // Three requests that announce a body of `MAX_MESSAGE_SIZE` + 1 bytes: the gateway answers each
    // with an error and does not crash.
    for i in 0..3 {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(2));
        let too_large = format!(
            "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            crate::wire::MAX_MESSAGE_SIZE as u64 + 1
        );
        // The answer is an error (`MessageTooLarge`, 413).
        let resp = crate::test_support::http_exchange(&client, too_large.as_bytes());
        assert!(
            resp.is_ok(),
            "Phase C oversized {i}: server must send error response, got read error"
        );
        let v = resp.unwrap().json();
        assert_eq!(
            v["status"], "error",
            "Phase C oversized {i}: response must be error: {v}"
        );
    }

    // Two connections with two bytes that are no HTTP head, closed by the client right after. The
    // gateway refuses the bytes, and its answer finds the other side closed; that error stays in
    // this connection and does not reach the accept loop.
    for i in 0..2 {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(2));
        std::io::Write::write_all(&mut &client, &[0u8, 5]).expect("the client writes");
        // Close the connection at once.
        drop(client);
        eprintln!("[LR]     Truncated header {i}: connection dropped, server must survive");
    }
    // A short wait, so the gateway gets to the closed connections.
    std::thread::sleep(std::time::Duration::from_millis(200));

    // After that a good request HAS to work.
    let v = send_request_over_socket(&sock_path, ok_request);
    assert_eq!(
        v["status"], "ok",
        "Recovery request after malformed must succeed: {v}"
    );
    eprintln!("[LR]   Phase C: 10 malformed + 1 recovery OK");

    // -- Phase D: the kill switch, with 20 requests --
    eprintln!("[LR] Phase D: Kill-Switch toggle...");

    // Kill switch ON: the running gateway switches it itself.
    let (ks_on_code, ks_on_out, ks_on_err) = run_cli(home, &["kill-switch", "on"], "");
    assert_eq!(
        (ks_on_code, ks_on_out.as_str(), ks_on_err.as_str()),
        (0, SWITCHED_BY_THE_GATEWAY, "")
    );

    // Ten requests, which all HAVE to be denied.
    for i in 0..10 {
        let v = send_request_over_socket(&sock_path, ok_request);
        assert_eq!(
            v["status"], "denied",
            "Phase D request {i} must be denied (kill-switch ON): {v}"
        );
        // The reason shows that it is the kill switch that denies.
        assert_eq!(
            v["reason_code"], "KillSwitch",
            "Phase D request {i}: the denial must come from the kill switch: {v}"
        );
    }
    eprintln!("[LR]   Kill-Switch ON: 10/10 denied ✓");

    // Kill switch OFF.
    let (ks_off_code, _, ks_off_err) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(ks_off_code, 0, "kill-switch off must succeed: {ks_off_err}");

    // Ten requests, which all HAVE to succeed.
    for i in 0..10 {
        let v = send_request_over_socket(&sock_path, ok_request);
        assert_eq!(
            v["status"], "ok",
            "Phase D request {i} must succeed (kill-switch OFF): {v}"
        );
    }
    eprintln!("[LR]   Kill-Switch OFF: 10/10 ok ✓");

    // -- Phase E: 500 requests in parallel, 5 threads with 100 each --
    eprintln!("[LR] Phase E: 500 parallel requests (5 threads)...");
    let n_threads = 5;
    let requests_per_thread = 100;
    let ok_per_thread = 80;
    let barrier = Arc::new(Barrier::new(n_threads));
    let ok_count = Arc::new(AtomicU64::new(0));
    let denied_count = Arc::new(AtomicU64::new(0));
    let error_count = Arc::new(AtomicU64::new(0));

    let handles: Vec<_> = (0..n_threads)
            .map(|t| {
                let barrier = Arc::clone(&barrier);
                let ok_count = Arc::clone(&ok_count);
                let denied_count = Arc::clone(&denied_count);
                let error_count = Arc::clone(&error_count);
                let sock = sock_path.clone();

                std::thread::Builder::new()
                    .name(format!("lz-client-{t}"))
                    .spawn(move || {
                        barrier.wait();
                        for i in 0..requests_per_thread {
                            let req = if i < ok_per_thread {
                                // 80 allowed requests.
                                br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#.as_slice()
                            } else {
                                // 20 denied requests, for a provider that does not exist.
                                br#"{"action":"ai.request","provider":"nonexistent","model":"x","body":{}}"#.as_slice()
                            };

                            let client = match crate::test_support::try_unix_client(
                                &sock,
                                std::time::Duration::from_secs(10),
                            ) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[LR]   Thread {t} request {i} connect error: {e}");
                                    error_count.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            };

                            match crate::test_support::http_exchange(
                                &client,
                                &crate::test_support::http_post(req),
                            ) {
                                Ok(resp) => {
                                    if let Ok(v) =
                                        serde_json::from_slice::<serde_json::Value>(&resp.body)
                                    {
                                        match v["status"].as_str() {
                                            Some("ok") => {
                                                ok_count.fetch_add(1, Ordering::Relaxed);
                                            }
                                            Some("denied") => {
                                                denied_count.fetch_add(1, Ordering::Relaxed);
                                            }
                                            _ => {
                                                error_count.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                                Err(_) => {
                                    error_count.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    })
                    .expect("spawn client thread")
            })
            .collect();

    for h in handles {
        h.join().expect("client thread must not panic");
    }

    let final_ok = ok_count.load(Ordering::Relaxed);
    let final_denied = denied_count.load(Ordering::Relaxed);
    let final_errors = error_count.load(Ordering::Relaxed);
    eprintln!("[LR]   Phase E: ok={final_ok}, denied={final_denied}, errors={final_errors}");

    // 5 threads with 80 allowed requests make 400, and with 20 denied ones 100.
    assert_eq!(final_errors, 0, "Phase E must have 0 errors");
    assert_eq!(final_ok, 400, "Phase E: expected 400 ok, got {final_ok}");
    assert_eq!(
        final_denied, 100,
        "Phase E: expected 100 denied, got {final_denied}"
    );

    // -- Shutdown --
    eprintln!("[LR] Shutdown...");
    stop_daemon_with_sigterm(&child);
    eprintln!("[LR] Daemon stopped.");

    // -- The chain --
    eprintln!("[LR] Verification: audit chain + HMAC...");

    // Loaded with the HMAC key.
    let hmac_key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load with correct HMAC key");

    // Every record has an HMAC.
    assert_all_records_have_hmac(&audit);

    // The chain is intact.
    audit
        .verify_chain()
        .expect("HMAC chain must verify over 1000+ records");

    // The kinds of the records.
    let event_kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    // `GATEWAY_STARTED` is there.
    assert!(
        event_kinds.contains(&"GATEWAY_STARTED"),
        "GATEWAY_STARTED must exist"
    );

    // The last record is `GATEWAY_STOPPED`.
    let last = audit.records().last().expect("audit must not be empty");
    assert_eq!(
        last.event_kind, "GATEWAY_STOPPED",
        "last event must be GATEWAY_STOPPED, got: {}",
        last.event_kind
    );

    // Every request that succeeds has both an intent and a result; an intent without a result would
    // mean that a request hung or that the chain lacks a record.
    let intent_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_INTENT")
        .count();
    let result_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_RESULT")
        .count();
    assert_eq!(
        intent_count, result_count,
        "INTENT and RESULT count must match: {intent_count} vs {result_count}"
    );

    // At least 400 (phase A) + 10 (phase D after OFF) + 400 (phase E) = 810 intents.
    assert!(
        intent_count >= 810,
        "expected >= 810 MOCK_REQUEST_INTENT, got {intent_count}"
    );

    // `PROXY_REQUEST_DENY` for the provider that does not exist: 200 (phase B) + 100 (phase E)
    // = 300. The denials by the kill switch in phase D go through `decide()` and have another kind.
    let proxy_deny_count = event_kinds
        .iter()
        .filter(|k| **k == "PROXY_REQUEST_DENY")
        .count();
    assert!(
        proxy_deny_count >= 300,
        "expected >= 300 PROXY_REQUEST_DENY, got {proxy_deny_count}"
    );

    // `MOCK_REQUEST_DENY` for the denials by the kill switch: `decide()` denies, and the mock books
    // it.
    let mock_deny_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_DENY")
        .count();
    // At least 10 from phase D.
    assert!(
        mock_deny_count >= 10,
        "expected >= 10 MOCK_REQUEST_DENY (Kill-Switch denials), got {mock_deny_count}"
    );

    // The records of the kill switch.
    let ks_events: Vec<&&str> = event_kinds
        .iter()
        .filter(|k| k.contains("KILL_SWITCH"))
        .collect();
    assert!(
        !ks_events.is_empty(),
        "KILL_SWITCH events must exist in audit"
    );

    // All records.
    eprintln!(
        "[LR]   Audit: {} Records, {} Intents, {} Proxy-Denies, {} Mock-Denies, {} KS-Events",
        audit.records().len(),
        intent_count,
        proxy_deny_count,
        mock_deny_count,
        ks_events.len()
    );
    // The total number; what counts are the numbers of each kind above and the check of the chain.
    assert!(
        audit.records().len() >= 1000,
        "expected >= 1000 audit records, got {}",
        audit.records().len()
    );

    // `gateway audit verify` with the right passphrase.
    let (verify_code, verify_out, verify_err) =
        run_cli(home, &["audit", "verify"], &format!("{passphrase}\n"));
    assert_eq!(verify_code, 0, "audit verify must succeed: {verify_err}");
    assert!(
        verify_out.contains("HMAC verified"),
        "audit verify must confirm HMAC: {verify_out}"
    );

    // The counterpart: with a wrong passphrase it HAS to fail.
    let (bad_code, _, _) = run_cli(home, &["audit", "verify"], "a-wrong-passphrase\n");
    assert_ne!(bad_code, 0, "audit verify with wrong passphrase must fail");

    eprintln!("[LR] The main proof HOLDS.");

    // -- The counterpart with an empty policy --
    // A second daemon, which denies every request.
    eprintln!("[LR] Control: empty policy...");

    let control_dir = crate::test_support::tempdir().unwrap();
    let control_home = control_dir.path();

    // The setup with an empty policy.
    let (control_init_code, _, control_init_err) =
        run_cli(control_home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(
        control_init_code, 0,
        "GP init must succeed: {control_init_err}"
    );

    std::fs::write(control_home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(
        control_home.join(POLICY_FILE),
        long_run_empty_policy_for_real_uid(),
    )
    .unwrap();
    // The anchor (`POLICY_SPEC` §3.4) for the SECOND policy of this cell, in a home of its own.
    e2e_confirm_policy(control_home, passphrase);

    let (control_sec_code, _, control_sec_err) = run_cli(
        control_home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-control-key\n"),
    );
    assert_eq!(
        control_sec_code, 0,
        "GP secret set must succeed: {control_sec_err}"
    );

    // The start.
    let control_child = start_daemon_with_socket(control_home, passphrase);
    let control_sock = control_home.join(crate::cli_util::SOCKET_FILE);

    // 50 requests, which all HAVE to be denied.
    for i in 0..50 {
        let v = send_request_over_socket(&control_sock, ok_request);
        assert_eq!(
            v["status"], "denied",
            "control request {i} must be denied (empty policy): {v}"
        );
    }
    eprintln!("[LR]   Control: 50/50 denied ✓");

    // The shutdown.
    stop_daemon_with_sigterm(&control_child);

    // The chain is intact, and every record has an HMAC.
    let control_hmac_key = derive_test_hmac_key(control_home, passphrase.as_bytes());
    let control_audit =
        AuditStore::load_from_file(&control_home.join(AUDIT_FILE), Some(&control_hmac_key))
            .expect("GP audit must load");
    assert_all_records_have_hmac(&control_audit);
    control_audit
        .verify_chain()
        .expect("GP audit chain must verify");

    let control_event_kinds: Vec<&str> = control_audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    // There is no `MOCK_REQUEST_INTENT`: no request got through.
    let control_intent = control_event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_INTENT")
        .count();
    assert_eq!(
        control_intent, 0,
        "control: 0 MOCK_REQUEST_INTENT expected (empty policy), got {control_intent}"
    );

    eprintln!("[LR] The control HOLDS.");
    eprintln!("[LR] === LONG RUN COMPLETE ===");
}

/// The memory of the daemon in bytes, from `/proc/<pid>/status`: resident and swapped out. Fixture
/// trap: pages that the computer swaps out would otherwise look as if they had come back.
fn memory_of(daemon: &DaemonGuard) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", daemon.id()));
    let status = status.expect("fixture: the status of the daemon reads");
    let bytes = |field: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(field));
        let kib = line.and_then(|rest| rest.trim().strip_suffix(" kB"));
        let kib = kib.and_then(|kib| kib.trim().parse::<u64>().ok());
        kib.expect("fixture: the field in kB") * 1024
    };
    bytes("VmRSS:") + bytes("VmSwap:")
}

/// Large requests do not stay in the memory of the daemon: after two rounds of six at once, 12 MB
/// each, it takes hardly more than before (`boot.rs::return_large_blocks`). Fixture trap: the
/// allocator only keeps blocks once it has seen some come back, so the first round alone would show
/// little; and a thread gives its memory back a moment after its answer.
#[test]
fn large_requests_do_not_stay_in_the_memory_of_the_daemon() {
    const MB: u64 = 1_000_000;
    let passphrase = "long-run-proof-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    let mut policy: serde_json::Value =
        serde_json::from_str(&long_run_policy_for_real_uid()).expect("fixture: the policy is JSON");
    let rights = policy["capabilities"]
        .as_array_mut()
        .expect("fixture: rights");
    for right in rights
        .iter_mut()
        .filter(|right| right["action"] == "ai.request")
    {
        right["limits"]["max_payload_bytes"] = (40 * MB).into();
    }
    std::fs::write(home.join(POLICY_FILE), policy.to_string()).unwrap();
    e2e_confirm_policy(home, passphrase);
    let daemon = start_daemon_with_socket(home, passphrase);
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let memory = || memory_of(&daemon);
    let request = |bytes: usize| {
        let filler = "a".repeat(bytes);
        format!(
            r#"{{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{{"model":"mock-1","x":"{filler}"}}}}"#
        )
    };
    let send = |request: &str| {
        let client = crate::test_support::unix_client(&socket, std::time::Duration::from_secs(60));
        let answer = crate::test_support::http_exchange(
            &client,
            &crate::test_support::http_post(request.as_bytes()),
        );
        let answer = answer.expect("the daemon answers").json();
        assert_eq!(answer["status"], "ok", "{answer}");
    };
    send(&request(1));
    let before = memory();
    let large = request(12_000_000);
    for _ in 0..2 {
        std::thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| send(&large));
            }
        });
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut more = memory().saturating_sub(before);
    while more > 10 * MB && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
        more = memory().saturating_sub(before);
    }
    assert!(
        more <= 10 * MB,
        "{} MB stay after 144 MB of requests",
        more / MB
    );
    let reaper = daemon.reaper();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
}

/// Merges do not stay in the memory of the daemon. A writer beside it makes the next connection
/// load the whole chain, in the thread of that connection; after twelve of them the daemon holds
/// hardly more than after the first (`boot.rs::share_one_arena`). Fixture trap: threads get arenas
/// of their own only while they run at the same time, so eight connections come at once.
#[test]
fn merges_do_not_stay_in_the_memory_of_the_daemon() {
    let passphrase = "long-run-proof-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, passphrase);
    let path = home.join(AUDIT_FILE);
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let mut beside = AuditStore::load_from_file(&path, Some(&key)).expect("fixture: the chain");
    let long = "a".repeat(500);
    let write_beside = |beside: &mut AuditStore, count: usize| {
        for _ in 0..count {
            beside
                .append(&AuditEvent {
                    event_kind: EventKind::PolicyDeny,
                    policy_hash: "ph",
                    subject_id: "",
                    action: "",
                    decision: AuditDecision::Deny,
                    reason_code: AuditReason::None,
                    detail: &long,
                    resource_ref: "",
                    provider: "",
                    provider_model_id: "",
                    token_in: 0,
                    token_out: 0,
                    token_total: 0,
                    tls_info: None,
                })
                .expect("fixture: a record beside the daemon");
        }
        beside
            .merge_and_save(&path)
            .expect("fixture: a save beside the daemon");
    };
    write_beside(&mut beside, 6000);
    let file = std::fs::metadata(&path).expect("fixture: metadata").len();

    let daemon = start_daemon_with_socket(home, passphrase);
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let denied = br#"{"action":"ai.request","provider":"nonexistent","model":"x","body":{}}"#;
    let mut after = Vec::new();
    for _ in 0..12 {
        write_beside(&mut beside, 1);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let answer = send_request_over_socket(&socket, denied);
                    assert_eq!(answer["status"], "denied", "{answer}");
                });
            }
        });
        after.push(memory_of(&daemon));
    }
    let more = after[11].saturating_sub(after[0]);
    assert!(
        more <= 2 * file,
        "{more} bytes more after eleven merges of a file of {file}: {after:?}"
    );
    stop_daemon_with_sigterm(&daemon);
}
