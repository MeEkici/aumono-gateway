//! Module tests of the full stack with the built program: `init`, a secret, the start, requests
//! over the socket, a denied request, the stop by a signal and the chain with its HMACs at the end;
//! and the start with the policy of `init` and without a mock.
//! Included via `#[path]` in `cli_tests.rs` (`mod full_stack`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The full stack --
// The whole wiring of the start (`cli_boot.rs::cmd_start`, I1 to RT2): the cell starts the built
// program as a process, connects over a real Unix socket, sends a real request, checks the answer,
// sends SIGTERM and checks the chain at the end. The built program has no `#[cfg(test)]` path; the
// other cells test parts of it.

#[cfg(feature = "mock-connector")]
#[test]
fn e2e_s12_full_stack_start_request_shutdown_audit() {
    // -- Setup --
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // `gateway init`.
    let (code, _stdout, _stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "gateway init must succeed");

    // The root file stays; without it the check of the setup would refuse the start.

    // The config with the mock and a policy with the real UID.
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();

    // The anchor (`POLICY_SPEC` §3.4) for the policy just written.
    e2e_confirm_policy(home, "test-passphrase-ok");

    // A dummy secret: the mock does not use it, but the start demands `secrets.gwss` when the
    // policy is online.
    let (sec_code, _sec_out, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        "test-passphrase-ok\nsk-dummy\n",
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);

    // -- Start --
    let child = start_daemon_with_socket(home, "test-passphrase-ok");

    // -- Request --
    // The client connects over a real Unix socket.
    let client = crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));

    // A real request, HTTP over the socket.
    let request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let response =
        crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
            .expect("HTTP roundtrip must succeed");

    // The answer.
    assert_eq!(response.status, 200, "HTTP status: {response:?}");
    let v = response.json();
    assert_eq!(v["status"], "ok", "response status must be 'ok', got: {v}");
    assert_eq!(v["http_status"], 200, "mock must return 200");

    // Close the connection.
    drop(client);

    // -- Shutdown --
    // SIGTERM, then the graceful shutdown with the last record.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }

    // Wait for the exit, at most 10 s.
    let start = std::time::Instant::now();
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit within 10s after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait error: {e}"),
        }
    };
    assert_eq!(
        exit_status.code(),
        Some(0),
        "gateway must exit with code 0 after SIGTERM"
    );

    // -- The chain --
    // Loaded WITH the HMAC key from the root file.
    let hmac_key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load");

    // `GATEWAY_STARTED` is there.
    let started = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED");
    assert!(
        started.is_some(),
        "GATEWAY_STARTED event must exist in audit"
    );

    // `MOCK_PROVIDER_ACTIVE` is there, which every start with a mock books.
    let mock_active = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "MOCK_PROVIDER_ACTIVE");
    assert!(
        mock_active.is_some(),
        "MOCK_PROVIDER_ACTIVE event must exist in audit"
    );

    // The records of the request: `decide()` books the decision, the mock books the intent and the
    // result.
    let event_kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    // `decide()` books `POLICY_ALLOW` when it allows and `POLICY_DENY` when it denies: here once
    // for the bind and once for the request.
    let policy_allow_count = event_kinds.iter().filter(|k| **k == "POLICY_ALLOW").count();
    assert!(
            policy_allow_count >= 2,
            "at least 2 POLICY_ALLOW events expected (bind + ai.request), got {policy_allow_count}: {event_kinds:?}"
        );

    // `MOCK_REQUEST_INTENT`: the mock accepted the request.
    assert!(
        event_kinds.contains(&"MOCK_REQUEST_INTENT"),
        "MOCK_REQUEST_INTENT must exist, got: {event_kinds:?}"
    );

    // `MOCK_REQUEST_RESULT`: the mock gave an answer.
    assert!(
        event_kinds.contains(&"MOCK_REQUEST_RESULT"),
        "MOCK_REQUEST_RESULT must exist, got: {event_kinds:?}"
    );

    // `verify_chain()` checks that the numbers have no gap AND computes every hash again; comparing
    // only `prev_hash` would not show whether a `record_hash` itself is right.
    audit
        .verify_chain()
        .expect("audit hash chain must verify — seq + hash correctness");

    // The last record is `GATEWAY_STOPPED` with the reason of the signal: the shutdown was
    // graceful.
    let last = audit.records().last().expect("audit must not be empty");
    assert_eq!(
        (last.event_kind.as_str(), last.reason_code.as_str()),
        ("GATEWAY_STOPPED", "SIGNAL"),
        "last audit event must be GATEWAY_STOPPED after SIGTERM"
    );

    // At least the expected number of records.
    assert!(
            audit.records().len() >= 5,
            "audit must have >= 5 records (STARTED + MOCK_ACTIVE + DECISION + INTENT + RESULT + STOPPED), got {}",
            audit.records().len()
        );
}

// -- `init`, then `start` with the policy of `init` --
// `gateway init` writes a policy with which `gateway start` really starts, without a mock and
// without overwriting the policy: the id of the subject fits, the capability `gateway.bind` works,
// and the chain is set up correctly.

#[test]
fn e2e_init_then_start_default_policy() {
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // `gateway init` writes its policy, which is offline.
    let (code, _stdout, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "gateway init must succeed: {stderr}");

    // `policy.json` is there and valid.
    let policy_json = std::fs::read_to_string(home.join(POLICY_FILE)).unwrap();
    let policy =
        crate::policy_schema::Policy::parse(&policy_json).expect("default policy must be valid");
    assert!(
        policy.network.offline_mode,
        "default policy must be offline"
    );

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);

    // `gateway start` as a process, with the policy of `init` and without `--allow-mock`.
    let child = DaemonGuard::spawn(
        Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );

    // The passphrase through the pipe.
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }

    // The socket shows that `gateway.bind` was allowed for the subject of this account. `try_wait`
    // notices at once if the daemon ends, instead of waiting for 60 s.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if sock_path.exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr_buf = String::new();
                if let Some(mut stderr) = child.take_stderr() {
                    stderr_buf = crate::test_support::diagnostic_text(&mut stderr);
                }
                panic!(
                    "daemon exited before creating socket\nexit={:?}\nstderr:\n{stderr_buf}",
                    status.code()
                );
            }
            Ok(None) => {}
            Err(e) => panic!("wait error: {e}"),
        }
        if std::time::Instant::now() >= deadline {
            child.kill().expect("the daemon is killed");
            let output = child.wait_with_output();
            let stderr = String::from_utf8_lossy(&output.stderr);
            panic!("gateway.sock not created within 60s\nstderr:\n{stderr}",);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // SIGTERM, then the graceful shutdown.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start = std::time::Instant::now();
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit within 10s after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait error: {e}"),
        }
    };
    assert_eq!(
        exit_status.code(),
        Some(0),
        "gateway must exit cleanly after SIGTERM"
    );

    // The chain, with the HMAC key that the passphrase opens in the root file.
    let hmac_key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load after shutdown");

    let event_kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    // `GATEWAY_STARTED` is there.
    assert!(
        event_kinds.contains(&"GATEWAY_STARTED"),
        "GATEWAY_STARTED must exist, got: {event_kinds:?}"
    );

    // `POLICY_ACTIVATED`: the policy was loaded.
    assert!(
        event_kinds.contains(&"POLICY_ACTIVATED"),
        "POLICY_ACTIVATED must exist, got: {event_kinds:?}"
    );

    // `POLICY_ALLOW` for `gateway.bind`.
    let bind_allow = audit
        .records()
        .iter()
        .any(|r| r.event_kind == "POLICY_ALLOW" && r.action == "gateway.bind");
    assert!(
            bind_allow,
            "POLICY_ALLOW for gateway.bind must exist — proves decide() accepted default policy subject. Events: {event_kinds:?}"
        );

    // The last record is `GATEWAY_STOPPED`: the shutdown was graceful.
    let last = audit.records().last().expect("audit must not be empty");
    assert_eq!(
        last.event_kind, "GATEWAY_STOPPED",
        "last event must be GATEWAY_STOPPED, got: {}",
        last.event_kind
    );

    // The chain is intact.
    audit.verify_chain().expect("audit hash chain must verify");

    // Every record has an HMAC, since the root file was there.
    assert_all_records_have_hmac(&audit);
}

// -- The full stack with a denied request --
// A request for a provider that does not exist is denied AND the denial is in the
// chain.

#[cfg(feature = "mock-connector")]
#[test]
fn e2e_s12_deny_wrong_provider() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // The setup as in the cell above that succeeds: `init`, config, policy, secret.
    let (code, _, _) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0);
    // The root file stays; without it the check of the setup would refuse the start.
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, "test-passphrase-ok");
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        "test-passphrase-ok\nsk-dummy\n",
    );
    assert_eq!(sec_code, 0, "secret set: {sec_err}");

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);

    // The start.
    let child = start_daemon_with_socket(home, "test-passphrase-ok");

    // A request for a provider that does not exist has to be denied.
    let client = crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));

    let bad_request = br#"{"action":"ai.request","provider":"NONEXISTENT","model":"x","body":{}}"#;
    let response =
        crate::test_support::http_exchange(&client, &crate::test_support::http_post(bad_request))
            .expect("HTTP roundtrip");
    assert_eq!(response.status, 403, "denied = 403: {response:?}");
    let v = response.json();
    assert_eq!(
        v["status"], "denied",
        "wrong provider must be denied, got: {v}"
    );
    drop(client);

    // The shutdown, then the chain.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait: {e}"),
        }
    }

    // Loaded WITH the HMAC key: the root file is there, and the daemon writes HMACs.
    let hmac_key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load");

    // `PROXY_REQUEST_DENY` is there.
    let deny_event = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY");
    assert!(
        deny_event.is_some(),
        "PROXY_REQUEST_DENY must exist for wrong provider"
    );

    // The chain is intact after a denial too.
    audit
        .verify_chain()
        .expect("audit chain must verify even after deny");
}

// -- The whole life of a home, with HMACs --
//
// `init`, `secret set`, `start`, two requests that succeed and one that is denied, the shutdown,
// and `audit verify` as a real command, with the right passphrase and with a wrong one. Every
// record has an HMAC, and the chain is valid with the key. The root file stays in this home; the
// commands that need a key refuse a home without one (`cli_home_gate_tests.rs`).
//
// LIMIT: the provider is a mock, so there is no HTTPS call, no TLS handshake and no key in a
// header.

#[cfg(feature = "mock-connector")]
#[test]
fn whole_stack_full_lifecycle_with_hmac() {
    let passphrase = "whole-stack-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // -- `gateway init` --
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init must succeed: {stderr}");

    // The root file is there, so the chain has HMACs.
    assert!(
        home.join(KEY_ROOT_FILE).exists(),
        "the key root file must exist after init"
    );

    // -- Config with the mock, and policy --
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();

    // -- The anchor (`POLICY_SPEC` §3.4) for the policy just written --
    e2e_confirm_policy(home, passphrase);

    // -- `gateway secret set` --
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-mock-secret-key\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    // The file of the secret store is there.
    assert!(
        home.join("secrets.gwss").exists(),
        "secrets.gwss must exist after secret set"
    );

    // -- `gateway start` --
    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = start_daemon_with_socket(home, passphrase);

    // -- Request 1: the mock answers --
    let request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip req 1")
                .json();
        assert_eq!(v["status"], "ok", "request 1 must succeed: {v}");
        assert_eq!(v["http_status"], 200);
    }

    // -- Request 2: the daemon still answers --
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip req 2")
                .json();
        assert_eq!(v["status"], "ok", "request 2 must succeed: {v}");
    }

    // -- Request 3: a provider that does not exist is denied --
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let bad_req = br#"{"action":"ai.request","provider":"nonexistent","model":"x","body":{}}"#;
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(bad_req))
                .expect("roundtrip req 3")
                .json();
        assert_eq!(
            v["status"], "denied",
            "unknown provider must be denied: {v}"
        );
    }

    // -- SIGTERM, then the graceful shutdown --
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start_wait = std::time::Instant::now();
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start_wait.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit within 10s after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait error: {e}"),
        }
    };
    assert_eq!(
        exit_status.code(),
        Some(0),
        "gateway must exit with code 0 after SIGTERM"
    );

    // -- `gateway audit verify` with the right passphrase --
    let (verify_code, verify_out, verify_err) =
        run_cli(home, &["audit", "verify"], &format!("{passphrase}\n"));
    assert_eq!(verify_code, 0, "audit verify must succeed: {verify_err}");
    let on_disk = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the chain on disk");
    assert_eq!(
        verify_out,
        format!(
            "audit: chain valid + HMAC verified ({} records)\n",
            on_disk.lines().count()
        )
    );

    // -- `gateway audit verify` with a WRONG passphrase has to fail --
    let (bad_code, _, _) = run_cli(home, &["audit", "verify"], "wrong-passphrase\n");
    assert_ne!(bad_code, 0, "audit verify with wrong passphrase must fail");

    // -- The chain, loaded by the cell --
    let hmac_key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load with correct HMAC key");

    // EVERY record has an HMAC.
    assert_all_records_have_hmac(&audit);

    // The chain is intact.
    audit
        .verify_chain()
        .expect("hash chain must verify with HMAC");

    // The expected records.
    let event_kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    assert!(
        event_kinds.contains(&"GATEWAY_STARTED"),
        "GATEWAY_STARTED must exist: {event_kinds:?}"
    );
    assert!(
        event_kinds.contains(&"MOCK_PROVIDER_ACTIVE"),
        "MOCK_PROVIDER_ACTIVE must exist: {event_kinds:?}"
    );

    // At least two `POLICY_ALLOW`, for the bind and for `ai.request`.
    let policy_allow = event_kinds.iter().filter(|k| **k == "POLICY_ALLOW").count();
    assert!(
        policy_allow >= 2,
        "at least 2 POLICY_ALLOW expected, got {policy_allow}: {event_kinds:?}"
    );

    // `MOCK_REQUEST_INTENT` and `MOCK_REQUEST_RESULT` for EACH of the two requests that succeeded.
    let intent_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_INTENT")
        .count();
    let result_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_RESULT")
        .count();
    assert!(
            intent_count >= 2,
            "at least 2 MOCK_REQUEST_INTENT expected (2 ok requests), got {intent_count}: {event_kinds:?}"
        );
    assert_eq!(
        intent_count, result_count,
        "INTENT and RESULT count must match: {intent_count} vs {result_count}"
    );

    // `PROXY_REQUEST_DENY` for the provider that does not exist.
    assert!(
        event_kinds.contains(&"PROXY_REQUEST_DENY"),
        "PROXY_REQUEST_DENY must exist (wrong provider): {event_kinds:?}"
    );

    // The last record is `GATEWAY_STOPPED`.
    let last = audit.records().last().expect("audit must not be empty");
    assert_eq!(
        last.event_kind, "GATEWAY_STOPPED",
        "last event must be GATEWAY_STOPPED, got: {}",
        last.event_kind
    );

    // At least the expected number: the records of the start and of the bind, three for each of the
    // two requests that succeeded, the denial and the stop.
    assert!(
        audit.records().len() >= 10,
        "expected >= 10 audit records, got {}: {event_kinds:?}",
        audit.records().len()
    );
}
