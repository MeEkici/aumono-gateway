//! The kill switch with a running daemon: deleting the state file or only its signature blocks
//! every request, the command turns the kill switch on and off, and the start refuses a state that
//! does not match the chain.
//! Included via `#[path]` in `cli_tests.rs` (`mod ks_daemon`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The state file is deleted --

/// If the signed state file is deleted, the running daemon fails closed and denies every request,
/// without a passphrase and without a command.
/// `proxy_sim_ks_reload_tests::n2_attack_file_deletion_after_load` covers the reloader alone, which
/// the start builds in RT1; here it is the process.
///
/// ⚠ LIMIT: the record about it has the subject "system" (`proxy_reload.rs::emit_ks_reload_audit`),
/// so it does NOT say WHO deleted the file; a switch with the command names the operator.
///
/// No sleep is needed: the daemon checks the signed content before each decision, and a missing
/// file is always an error.
#[test]
fn e2e_kill_switch_file_deletion_fails_closed_on_running_daemon() {
    let passphrase = "ks-delete-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-dummy\n"),
    );
    assert_eq!(sec_code, 0, "secret set: {sec_err}");

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = start_daemon_with_socket(home, passphrase);
    let request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;

    // Before that the request succeeds.
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip pre-delete")
                .json();
        assert_eq!(v["status"], "ok", "pre-delete request must succeed: {v}");
    }

    // The signed state file is deleted.
    std::fs::remove_file(home.join(KILL_SWITCH_FILE)).expect("remove ks state file");

    // The next request is denied.
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip post-delete")
                .json();
        assert_eq!(
            v["status"], "denied",
            "deleting the state file must deny-all: {v}"
        );
        assert_eq!(
            v["reason_code"], "KillSwitch",
            "the denial must come from the fail-closed kill switch: {v}"
        );
    }

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start_wait = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start_wait.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait: {e}"),
        }
    }
}

// -- Only the signature is deleted --

/// The daemon checks the signed CONTENT and not the time of the `.json`, so deleting only the
/// signature is enough to block every request.
///
/// ⚠ Step 1 has to stay: without a request that succeeds before, step 2 could be denied for another
/// reason (the daemon is not ready, the policy, a secret).
#[test]
fn e2e_kill_switch_sig_only_deletion_fails_closed() {
    let passphrase = "ks-sig-only-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-dummy\n"),
    );
    assert_eq!(sec_code, 0, "secret set: {sec_err}");

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = start_daemon_with_socket(home, passphrase);
    let request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;

    let send = |label: &str| -> serde_json::Value {
        let client =
            crate::test_support::try_unix_client(&sock_path, std::time::Duration::from_secs(10))
                .unwrap_or_else(|e| panic!("connect {label}: {e}"));
        crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
            .unwrap_or_else(|e| panic!("roundtrip {label}: {e}"))
            .json()
    };

    // 1. The request succeeds.
    let v1 = send("pre");
    assert_eq!(v1["status"], "ok", "pre-delete request must succeed: {v1}");

    // 2. ONLY the signature is deleted; the state file stays.
    std::fs::remove_file(home.join(KILL_SWITCH_SIG_FILE)).expect("remove sig file");
    assert!(
        home.join(KILL_SWITCH_FILE).exists(),
        "precondition: the state file must still be there"
    );
    let v2 = send("post-sig-delete");
    assert_eq!(
        v2["status"], "denied",
        "deleting the sig MUST trigger fail-closed: {v2}"
    );
    assert_eq!(
        v2["reason_code"], "KillSwitch",
        "the denial must come from the fail-closed kill switch: {v2}"
    );

    // 3. After the state file is deleted too, every request is still denied.
    std::fs::remove_file(home.join(KILL_SWITCH_FILE)).expect("remove ks state file");
    let v3 = send("post-json-delete");
    assert_eq!(
        v3["status"], "denied",
        "deleting the state file MUST trigger deny-all: {v3}"
    );
    assert_eq!(
        v3["reason_code"], "KillSwitch",
        "the denial must come from the fail-closed kill switch: {v3}"
    );

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start_wait = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start_wait.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait: {e}"),
        }
    }
}

/// At the start the signed state of the kill switch has to match the chain exactly (I-5-Ext). If
/// the two differ, the start ends in either direction with exit 1 and the word for that direction,
/// "mismatch" or "replay". Other checks of the start give exit 1 too, so the word decides. The
/// cells that start a daemon show that a matching state does start.
///
/// The states come from commands and copies of their files.
/// Fixture trap: config, policy and its anchor are there before the copies, and the tail anchor
/// goes back together with the chain, or the start would end at another check. If the start got
/// past the kill switch, it would not end by itself; so there is a time limit.
#[test]
fn e2e_kill_switch_boot_rejects_state_audit_desync() {
    let passphrase = "ks-desync-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    // Config, policy and its anchor (`POLICY_SPEC` §3.4) come BEFORE the copies: the anchor has to
    // be in a0 AND in a1, or the start would fail because of the policy.
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, passphrase);

    // The copies of a chain without an event of the kill switch and a state with the number 0.
    // ⚠ Fixture trap: the tail anchor (E7) is copied and put back TOO, or it would end the start
    // BEFORE the kill switch.
    let a0 = home.join("audit.json.a0");
    let k0 = home.join("audit.anchor.a0");
    let s0_json = home.join("ks.json.s0");
    let s0_sig = home.join("ks.sig.s0");
    std::fs::copy(home.join(AUDIT_FILE), &a0).unwrap();
    std::fs::copy(home.join(crate::audit::AUDIT_ANCHOR_FILE), &k0).unwrap();
    std::fs::copy(home.join(KILL_SWITCH_FILE), &s0_json).unwrap();
    std::fs::copy(home.join(KILL_SWITCH_SIG_FILE), &s0_sig).unwrap();

    // `kill-switch on`: the chain and the state have the number 1.
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let a1 = home.join("audit.json.a1");
    let k1 = home.join("audit.anchor.a1");
    std::fs::copy(home.join(AUDIT_FILE), &a1).unwrap();
    std::fs::copy(home.join(crate::audit::AUDIT_ANCHOR_FILE), &k1).unwrap();

    let start = |case: &str| {
        test_helpers::run_cli_within(
            home,
            test_helpers::START,
            &format!("{passphrase}\n"),
            START_REFUSAL_DEADLINE,
        )
        .unwrap_or_else(|| panic!("{case}: the start must end on its own - the child was killed"))
    };

    // -- The state is NEWER than the chain: the chain goes back to a0 --
    // The state has the number 1, the chain 0.
    std::fs::copy(&a0, home.join(AUDIT_FILE)).unwrap();
    std::fs::copy(&k0, home.join(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    let (code, _, stderr) = start("state newer than the chain");
    assert_eq!(
        code, 1,
        "a boot with state>audit must abort fail-closed: {stderr}"
    );
    assert_line(
        &stderr,
        "error: kill-switch: verification failed: kill-switch state/audit mismatch: seq=1 > \
         last_seq=0 - state newer than audit chain (state not usable - run 'gateway kill-switch \
         on' to re-establish it)",
    );

    // -- The state is OLDER than the chain: the state goes back to s0 --
    // The chain has the number 1 (a1), the state 0.
    std::fs::copy(&a1, home.join(AUDIT_FILE)).unwrap();
    std::fs::copy(&k1, home.join(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    std::fs::copy(&s0_json, home.join(KILL_SWITCH_FILE)).unwrap();
    std::fs::copy(&s0_sig, home.join(KILL_SWITCH_SIG_FILE)).unwrap();
    let (code, _, stderr) = start("state older than the chain");
    assert_eq!(
        code, 1,
        "a boot with state<audit must abort fail-closed: {stderr}"
    );
    assert_line(
        &stderr,
        "error: kill-switch: verification failed: kill-switch seq replay: seq=0 < last_seq=1 \
         - state older than audit chain (state not usable - run 'gateway kill-switch on' to \
         re-establish it)",
    );
}

/// The command with a running gateway: ON is switched by the gateway itself, without a passphrase;
/// OFF goes through the signed file, which the gateway reads before its next decision.
#[test]
fn e2e_kill_switch_cli_toggle_during_daemon() {
    let passphrase = "ks-toggle-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // 1. `init`, config, policy and secret.
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-dummy\n"),
    );
    assert_eq!(sec_code, 0, "secret set: {sec_err}");

    // 2. The daemon starts.
    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = start_daemon_with_socket(home, passphrase);

    let request =
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;

    // 3. A request BEFORE the kill switch has to succeed.
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip pre-ks")
                .json();
        assert_eq!(v["status"], "ok", "pre-KS request must succeed: {v}");
    }

    // 4. ON with the command: the running gateway switches itself.
    let (ks_on_code, ks_on_out, ks_on_err) = run_cli(home, &["kill-switch", "on"], "");
    assert_eq!(
        (ks_on_code, ks_on_out.as_str(), ks_on_err.as_str()),
        (0, SWITCHED_BY_THE_GATEWAY, "")
    );

    // 5. A request AFTER that has to be denied.
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip post-ks-on")
                .json();
        assert_eq!(
            v["status"], "denied",
            "request after kill-switch ON must be denied: {v}"
        );
        // The reason matters too: without it any other cause of a denial would
        // pass.
        assert_eq!(
            v["reason_code"], "KillSwitch",
            "the denial must come from the kill switch: {v}"
        );
    }

    // 6. OFF with the command.
    let (ks_off_code, _, ks_off_err) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(ks_off_code, 0, "kill-switch off must succeed: {ks_off_err}");

    // 7. A request after that has to succeed again.
    {
        let client =
            crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
        let v =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
                .expect("roundtrip post-ks-off")
                .json();
        assert_eq!(
            v["status"], "ok",
            "request after kill-switch OFF must succeed: {v}"
        );
    }

    // 8. The daemon is stopped.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start_wait = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start_wait.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait: {e}"),
        }
    }

    // 9. The audit.
    let hmac_key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load with HMAC");

    let event_kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();

    // Request 2 was denied: there is a POLICY_DENY.
    let deny_count = event_kinds.iter().filter(|k| k.contains("DENY")).count();
    assert!(
        deny_count >= 1,
        "at least 1 DENY event expected (kill-switch denied request): {event_kinds:?}"
    );

    // Requests 1 and 3 succeeded: there are two MOCK_REQUEST_RESULT.
    let result_count = event_kinds
        .iter()
        .filter(|k| **k == "MOCK_REQUEST_RESULT")
        .count();
    assert!(
        result_count >= 2,
        "at least 2 MOCK_REQUEST_RESULT expected (req 1 + req 3): {event_kinds:?}"
    );

    // The records of the command are merged into the chain of the daemon at its next save; the
    // whole chain verifies with its HMACs.
    assert_all_records_have_hmac(&audit);
    audit
        .verify_chain()
        .expect("audit chain must verify after KS toggle");
}

/// A FIFO in the place of the audit lock holds up neither the kill switch nor the end of a running
/// daemon. ON cannot be recorded: the command says so, and the daemon blocks everything and ends by
/// itself (stage 4 of I-3); SIGTERM ends it as well. Its last lines name the file, and the chain
/// ends with the reason. Without the FIFO, ON is recorded, as the command said.
///
/// Fixture trap: an open that waits at the FIFO never returns, so the command and the end of the
/// daemon have a time limit.
#[test]
fn e2e_a_fifo_at_the_audit_lock_holds_up_neither_the_kill_switch_nor_the_end() {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
    for (on_command, reason) in [(true, "AUDIT_FAILURE"), (false, "SIGNAL")] {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "init: {stderr}");
        let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
        let lock = home.join("audit.json.lock");
        std::fs::remove_file(&lock).expect("fixture: the daemon has made its lock file");
        crate::persist::tests::put_fifo(&lock);

        if on_command {
            let on = test_helpers::run_cli_within(home, &["kill-switch", "on"], "", LIMIT);
            let told = "error: kill-switch trigger: audit lock failed - the gateway blocks \
                        everything and stops\n\
                        hint:  once it has stopped, run 'gateway kill-switch on' - the \
                        passphrase records the kill-switch for its next start\n";
            assert_eq!(on, Some((1, String::new(), told.to_string())));
        } else {
            // SAFETY: kill(2) for the PID of the child that this cell has started and not reaped.
            let sent = unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) };
            assert_eq!(sent, 0, "fixture: the signal is delivered");
        }

        let status = daemon
            .reaper()
            .finished_within(LIMIT, "the daemon beside a FIFO")
            .expect("the daemon is reaped");
        let stdout = stdout_r.join().expect("stdout reader joins");
        let stderr = stderr_r.join().expect("stderr reader joins");
        assert_eq!(status.code(), Some(0), "{reason}: {stderr}");
        assert_line(&stdout, "gateway stopped");
        assert_line(
            &stderr,
            &format!(
                "warning: audit lock failed (continuing best-effort): I/O error: cannot open \
                 audit.json.lock: {}",
                crate::persist::tests::no_regular_file(&lock)
            ),
        );
        let events = || -> Vec<(String, String)> {
            let key = derive_test_hmac_key(home, b"test-passphrase-ok");
            let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
                .expect("the chain loads");
            chain.verify_chain().expect("the chain verifies");
            let records = chain.records().iter();
            records
                .map(|r| (r.event_kind.clone(), r.reason_code.clone()))
                .collect()
        };
        let switched_on = |events: &[(String, String)]| {
            let mut kinds = events.iter().map(|(kind, _)| kind);
            kinds.any(|kind| kind == "KILL_SWITCH_TRIGGERED")
        };
        let at_the_end = events();
        assert_eq!(
            at_the_end.last(),
            Some(&("GATEWAY_STOPPED".to_string(), reason.to_string()))
        );
        assert!(!switched_on(&at_the_end), "{reason}: nothing is recorded");

        std::fs::remove_file(&lock).expect("fixture: the FIFO goes");
        let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
        assert_eq!(code, 0, "{reason}: {stderr}");
        assert!(switched_on(&events()), "{reason}: now it is recorded");
    }
}
