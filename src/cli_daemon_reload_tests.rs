//! The running daemon: the stop with an open session, the stop after a failed save, and the reload
//! without a change, with an unconfirmed policy and with a confirmed one.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod reload`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// A stop with an OPEN session ends cleanly; the session does not hold up the shutdown, since it
/// checks for one before each read: `GATEWAY_STOPPED` with `graceful shutdown` (a shutdown that was
/// held up would give the forced form), `SESSION_LOCKED` with `reason:shutdown`, and the socket of
/// the session ends without a byte.
#[test]
fn e2e_session_lease_survives_daemon_stop_cleanly() {
    use std::io::Read;
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, _token) = open_daemon_session(home);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop with an open lease: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "daemon must exit gracefully");

    let mut buf = [0u8; 8];
    let read = (&session)
        .read(&mut buf)
        .expect("the session socket reads to its end");
    assert_eq!(read, 0, "the session socket ends without a byte");

    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(kinds.contains(&"SESSION_UNLOCKED"), "{kinds:?}");
    let locked = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SESSION_LOCKED")
        .expect("LOCKED");
    assert_eq!(
        field(&locked.detail, "reason"),
        Some("shutdown"),
        "{locked:?}"
    );
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
    assert_eq!(
        audit.records().last().map(|r| r.detail.as_str()),
        Some("graceful shutdown"),
        "the open lease must not hold up the drain"
    );
}

/// If a save fails while the daemon runs, it stops with `AUDIT_FAILURE` and exit 1;
/// `GATEWAY_AUDIT_FAILURE` and `GATEWAY_STOPPED` are in the chain.
/// ⚠ Fixture trap: the tail anchor is falsified only after the PID file is there, since the start
/// writes the anchor before that; and it is made invalid instead of missing, since a save would
/// write a missing one anew.
#[test]
fn e2e_a_failing_save_stops_the_daemon_with_audit_failure_in_the_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    std::fs::write(
        home.join(crate::audit::AUDIT_ANCHOR_FILE),
        [0xAAu8; crate::audit::AUDIT_ANCHOR_LEN],
    )
    .expect("fixture: an invalid tail anchor");

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/unsupported", &[], b""),
    );
    assert_eq!(resp.status, 404, "{}", String::from_utf8_lossy(&resp.body));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = daemon.try_wait().expect("daemon wait") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "HANG: the daemon does not end within 30 s after the failed save"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let _ = stdout_r.join().expect("stdout reader joins");
    let stderr = stderr_r.join().expect("stderr reader joins");
    assert_eq!(status.code(), Some(1), "{stderr}");
    let unfinished = "audit chain written, not completed: I/O error: \
                      audit tail anchor invalid - refusing to overwrite it";
    assert_line(
        &stderr,
        &format!("CRITICAL: audit persist — shutting down: {unfinished}"),
    );
    assert_line(&stderr, &format!("error: final audit save: {unfinished}"));

    let chain = stopped_chain(home);
    let tail: Vec<(&str, &str)> = chain
        .records()
        .iter()
        .rev()
        .take(3)
        .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
        .collect();
    assert_eq!(
        tail,
        [
            ("GATEWAY_STOPPED", "AUDIT_FAILURE"),
            ("GATEWAY_AUDIT_FAILURE", "AUDIT_PERSIST_FAILED"),
            ("PROXY_REQUEST_DENY", "UNSUPPORTED_ROUTE"),
        ],
        "the stop is booked after the failed save, and both reach the disk"
    );
}

/// With the real daemon: a reload without a change of the policy books no record of any kind, not
/// even when it is repeated.
///
/// ⛔ This is the condition for having a reload command at all, and no optimization:
/// `POLICY_ACTIVATED` is exempt from the cap (`is_cap_exempt` of `audit_record.rs::EventKind`) and
/// writes into the reserve that is kept for the start and the end of the daemon. With a record for
/// each call, anyone could cause an exempt record as often as they like; that is the reason why
/// `KILL_SWITCH_RELOAD` is not exempt (I-41).
///
/// Hence TWO calls: a single one could not show that repeating it books nothing.
/// ⛔ FIXTURE TRAP: what is counted is the chain in the daemon (`live_records`) and not the file; a
/// record that is booked but not saved yet would be missing on the disk.
#[test]
fn e2e_reload_without_change_writes_no_audit_record() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);

    let before = live_records(home);
    for round in 1..=2 {
        let (code, stdout, stderr) = run_cli(home, &["reload"], "");
        assert_eq!(code, 0, "reload {round} must succeed: {stderr}");
        assert_eq!(
            stdout, "policy unchanged — nothing to reload.\n",
            "round {round}"
        );
        assert_eq!(
            live_records(home),
            before,
            "round {round}: an unchanged reload books no record"
        );
    }

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// With the real daemon, fail-closed: a policy that was changed but NOT confirmed is refused, and
/// the old one stays IN FORCE.
///
/// ⛔ What shows this is the audit and not the message: the record of a refusal has the
/// `policy_hash` of the policy IN FORCE. If a record written AFTER the refusal still has the old
/// hash, the daemon goes on under the old policy. The exit code and the message alone would leave
/// open whether the policy was replaced after all.
#[test]
fn e2e_reload_rejects_unconfirmed_policy_and_keeps_the_old_one() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let last_hash = || {
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
            .expect("audit must load and verify")
            .records()
            .last()
            .map(|r| r.policy_hash.clone())
            .expect("chain must not be empty")
    };

    // Nothing has changed yet, so this reload books nothing; the start has saved its records
    // already.
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "warm-up reload: {stderr}");
    let hash_before = last_hash();

    // Change the content of the policy, but do NOT confirm it.
    let policy_path = home.join("policy.json");
    let raw = std::fs::read_to_string(&policy_path).expect("policy readable");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("policy is json");
    let limit = &mut doc["capabilities"][0]["limits"]["max_calls_per_minute"];
    assert_eq!(
        *limit, 60,
        "fixture: init sets the call limit of cap_bind to 60"
    );
    *limit = serde_json::json!(61);
    let changed = serde_json::to_string_pretty(&doc).expect("serialize");
    std::fs::write(&policy_path, &changed).expect("policy writable");

    // ⛔ The fixture checks itself: the changed file HAS to stay valid. If it were broken, the
    // reload would refuse it for that instead of the missing anchor, and the cell would be green
    // for the wrong reason.
    let (code, _, stderr) = run_cli(home, &["policy", "validate"], "");
    assert_eq!(
        code, 0,
        "fixture: the modified policy must stay schema-valid, else this cell \
         measures the wrong rejection reason: {stderr}"
    );

    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 1, "an unconfirmed policy must be rejected: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: daemon denied reload: {}",
            anchor_mismatch(&raw, &changed)
        ),
    );
    assert_line(&stderr, "hint:  run 'gateway policy confirm' first");

    // The daemon goes on under the OLD policy.
    //
    // ⛔ What is measured is a record from a SECOND, NEW request. The record of the first refusal
    // has the snapshot that `process_request` took BEFORE the attempt, so it shows the old hash
    // even if the policy had been replaced after that, and cannot prove anything. Only the next
    // request takes a fresh snapshot.
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(
        code, 1,
        "the second attempt must be rejected as well: {stderr}"
    );
    assert_eq!(
        last_hash(),
        hash_before,
        "after a rejected reload the daemon MUST still run the old policy"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// With the real daemon, the intended way: change the policy, `policy confirm` with the passphrase,
/// `gateway reload`; then the new rule is in force WITHOUT a restart and without a second
/// passphrase.
///
/// ⛔ The cell also covers the merge before the reload: `policy confirm` writes the new anchor into
/// the audit FILE, while the running daemon has its chain in MEMORY. Without the merge in
/// `proxy_reload.rs::reload_policy` the reload would not see the new anchor and would refuse
/// exactly the policy that was confirmed.
#[test]
fn e2e_reload_applies_confirmed_policy_without_restart() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let last_hash = || {
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
            .expect("audit must load and verify")
            .records()
            .last()
            .map(|r| r.policy_hash.clone())
            .expect("chain must not be empty")
    };

    // Nothing has changed yet, so this reload books nothing; the start has saved its records
    // already.
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "warm-up reload: {stderr}");
    let hash_before = last_hash();

    // Step 1: change a rule.
    let policy_path = home.join("policy.json");
    let raw = std::fs::read_to_string(&policy_path).expect("policy readable");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("policy is json");
    let limit = &mut doc["capabilities"][0]["limits"]["max_calls_per_minute"];
    assert_eq!(
        *limit, 60,
        "fixture: init sets the call limit of cap_bind to 60"
    );
    *limit = serde_json::json!(61);
    let changed = serde_json::to_string_pretty(&doc).expect("serialize");
    std::fs::write(&policy_path, &changed).expect("policy writable");
    let hash = crate::policy::policy_hash(&changed).expect("fixture: the file hashes");

    // Step 2: confirm it with the passphrase, while the daemon keeps running. The confirmation then
    // names `gateway reload`, since anchored does not mean in force (POLICY_SPEC §3.3).
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm must succeed: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "policy confirmed and anchored ({hash:.16}…)\nhint:  a daemon is running — run \
             'gateway reload' to make it effective\n"
        )
    );

    // Step 3: put it in force, WITHOUT a restart and without a second passphrase.
    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "a confirmed policy must reload: {stderr}");
    assert_eq!(stdout, POLICY_RELOADED);

    // A second reload compares the file with the policy in force: "unchanged" shows that the first
    // one replaced it. If only the record were booked, this one would activate the policy once
    // more.
    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "second reload: {stderr}");
    assert_eq!(stdout, "policy unchanged — nothing to reload.\n");
    let hash_after = last_hash();
    assert_ne!(
        hash_after, hash_before,
        "the daemon MUST run the new policy after the reload"
    );

    // ⛔ And it is EXACTLY the confirmed policy: the hash in the record of the activation has to be
    // that of the file (`policy hash`).
    let (code, hash_out, stderr) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("utf-8 path")],
        "",
    );
    assert_eq!(code, 0, "policy hash: {stderr}");
    assert_eq!(
        hash_out,
        format!("policy_hash: {hash_after}\n"),
        "the active hash must be the one of the confirmed file"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}
