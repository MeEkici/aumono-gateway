//! The reload of the kill switch: the reloader alone, the reload and its booking within a request,
//! and attacks on it.
//! Included via `#[path]` in `proxy_sim_tests.rs` (`mod ks_reload`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::sim` here, NOT `proxy`.

use super::*;

// -- The reloader of the kill switch --

#[test]
fn ks_reloader_detects_file_change_and_activates() {
    // The reloader sees that the file has changed and switches the kill switch.
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    assert!(!ks.is_active(), "KillSwitch must start inactive");

    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    // Without a file: fail-closed, so the kill switch is on.
    reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        ks.is_active(),
        "missing KS file must trigger fail-closed (active)"
    );

    // Off again for the next step.
    ks.force_active(false);

    // The file says on, with seq 1.
    kill_switch::save_signed_state(&json_path, &sig_path, true, 1, &sk).unwrap();

    reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        ks.is_active(),
        "after writing active=true state, KillSwitch must be active"
    );

    // The file says off, with seq 2.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 2, &sk).unwrap();
    reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        !ks.is_active(),
        "after writing active=false state, KillSwitch must be inactive"
    );
}

#[test]
fn ks_reloader_invalid_signature_triggers_fail_closed() {
    // A manipulated signature is fail-closed; with the valid one before it the kill switch stays
    // off.
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    // A valid state with seq 1.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);
    reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        !ks.is_active(),
        "valid state with active=false must not trigger KillSwitch"
    );

    // Only the signature is manipulated; the json stays as it is.
    std::fs::write(&sig_path, b"deadbeef").unwrap();

    reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        ks.is_active(),
        "invalid signature must trigger fail-closed (active)"
    );
}

// -- The reload and its booking within a request --
//
// These cells run the reload of the file with its booking through `route_request`. Other cells
// below call `reload_kill_switch` directly, or `check_and_reload`, which books nothing, and the
// cells `emit_ks_reload_*` call `emit_ks_reload_audit`.
//
// They need no sleep: a change is recognized by the signed CONTENT and not by the metadata of the
// file, so the resolution of its timestamps does not matter.

#[cfg(feature = "mock-connector")]
#[test]
fn route_request_ks_file_activated_emits_reload_and_denies_same_request() {
    // All in ONE `route_request`: the file says on, `check_and_reload` gives `ActivatedByFile`,
    // FILE_ACTIVATED is booked BEFORE any decision (seq 0), the decision sees the kill switch
    // (POLICY_DENY), the answer is denied with `KillSwitch`, and both records are on disk.
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");
    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = dir.path().join("audit.json");
    state.ks_reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    assert!(
        !state.kill_switch.is_active(),
        "precondition: KS inactive before the request"
    );
    kill_switch::save_signed_state(&json_path, &sig_path, true, 1, &sk).unwrap();

    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());

    // The kill switch is on, and this same request is denied already.
    assert!(
        state.kill_switch.is_active(),
        "file reload must activate KS within the same request"
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied", "request must be denied: {v}");
    assert_eq!(v["reason_code"], "KillSwitch");

    // Exactly one KILL_SWITCH_RELOAD, with seq 0: `prepare_ai_provider` reloads BEFORE any
    // decision.
    let audit = state.audit.lock().unwrap();
    let reloads: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .collect();
    assert_eq!(
        reloads.len(),
        1,
        "route_request must emit exactly 1 KILL_SWITCH_RELOAD, got {}",
        reloads.len()
    );
    assert_eq!(reloads[0].reason_code, "FILE_ACTIVATED");
    assert_eq!(reloads[0].subject_id, "system");
    assert_eq!(
        reloads[0].seq, 0,
        "RELOAD must be the first event (before any decision), got seq={}",
        reloads[0].seq
    );
    assert!(
        audit.records().iter().any(|r| r.event_kind == "POLICY_DENY"
            && r.reason_code == "KILL_SWITCH_ACTIVE"
            && r.seq > 0),
        "deny caused by the reloaded KS must follow the RELOAD event"
    );
    audit
        .verify_chain()
        .expect("chain must be valid after reload + deny");
    drop(audit);

    // The record is on disk.
    assert_eq!(
        persisted_records(&state.audit_path)[0]["event_kind"],
        "KILL_SWITCH_RELOAD"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_request_ks_file_deactivated_emits_reload_once_then_unchanged() {
    // The first request loads the file, which says off: FILE_DEACTIVATED (seq 0), and the request
    // goes through. For the second one the file has NOT changed, so it is `Unchanged`, and there is
    // NO other record.
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");
    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = dir.path().join("audit.json");
    state.ks_reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();

    let body = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let req1 = AiProxyRequest::parse(body).unwrap();
    let resp1 = route_request("u_admin", &req1, &state, &state.active());
    let v1: serde_json::Value = serde_json::from_slice(&resp1.to_bytes()).unwrap();
    assert_eq!(v1["status"], "ok", "deactivated KS must not block: {v1}");

    // The guard MUST be gone before the second `route_request`, which takes the mutex of the chain
    // itself; otherwise there would be a deadlock.
    {
        let audit = state.audit.lock().unwrap();
        let reloads: Vec<_> = audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
            .collect();
        assert_eq!(reloads.len(), 1, "first request must emit exactly 1 RELOAD");
        assert_eq!(reloads[0].reason_code, "FILE_DEACTIVATED");
        assert_eq!(
            reloads[0].seq, 0,
            "RELOAD must precede the request events (seq 0)"
        );
    }

    let req2 = AiProxyRequest::parse(body).unwrap();
    let resp2 = route_request("u_admin", &req2, &state, &state.active());
    let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
    assert_eq!(v2["status"], "ok", "second request must succeed: {v2}");

    let audit = state.audit.lock().unwrap();
    let reload_count = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .count();
    assert_eq!(
        reload_count, 1,
        "Unchanged (same file generation) must NOT emit a second RELOAD"
    );
    audit
        .verify_chain()
        .expect("chain must be valid after two requests");
    drop(audit);

    let disk_reloads = persisted_records(&state.audit_path)
        .iter()
        .filter(|r| r["event_kind"] == "KILL_SWITCH_RELOAD")
        .count();
    assert_eq!(disk_reloads, 1, "disk must carry exactly 1 RELOAD event");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_request_ks_reload_fail_closed_emits_reload_and_denies() {
    // The json is there and its signature is missing, so the state cannot be verified: FAIL_CLOSED
    // is booked, the kill switch is on, and the request is denied.
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");
    // A key that never signs anything, as there is NO signature on purpose.
    let vk = crate::test_support::random_signing_key().verifying_key();

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = dir.path().join("audit.json");
    state.ks_reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    assert!(
        !state.kill_switch.is_active(),
        "precondition: KS inactive before the request"
    );
    std::fs::write(&json_path, br#"{"active":false,"seq":1}"#).unwrap();
    assert!(
        !sig_path.exists(),
        "precondition: the sig file must not exist"
    );

    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());

    assert!(
        state.kill_switch.is_active(),
        "fail-closed reload must activate KS (deny-all)"
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied", "request must be denied: {v}");
    assert_eq!(v["reason_code"], "KillSwitch");

    let audit = state.audit.lock().unwrap();
    let reloads: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .collect();
    assert_eq!(reloads.len(), 1, "exactly 1 RELOAD event expected");
    assert_eq!(reloads[0].reason_code, "FAIL_CLOSED");
    assert_eq!(reloads[0].seq, 0, "RELOAD must precede the request events");
    assert_eq!(
        reloads[0].detail,
        "fail-closed: verification failed: cannot read kill-switch sig: file not found"
    );
    audit
        .verify_chain()
        .expect("chain must be valid after fail-closed reload");
    drop(audit);

    assert_eq!(
        persisted_records(&state.audit_path)[0]["reason_code"],
        "FAIL_CLOSED"
    );
}

// -- Attacks on the reload of the kill switch --
//
// The reload and its booking are not one atomic step. These cells try to have a change booked
// twice, to hide a change, and to flood the audit.

/// One change of the file with 10 threads at once: exactly one of them gets a result other than
/// `Unchanged`. Without the mutex of the reloader several threads could see the same change. The
/// counterpart is `n2_counterproof_no_change_no_reload`.
#[test]
fn n2_attack_concurrent_reload_exactly_one_outcome() {
    use std::sync::{Arc, Barrier};
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    // The reloader comes FIRST, before there is a file.
    let ks = Arc::new(KillSwitch::new());
    let reloader = Arc::new(KillSwitchReloader::new(
        json_path.clone(),
        sig_path.clone(),
        vk,
        0,
        false,
    ));

    // Off, with seq 1.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();

    // The first load.
    let outcome = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(outcome, ReloadOutcome::DeactivatedByFile),
        "the first reload must be DeactivatedByFile, not {outcome:?}"
    );

    // On, with seq 2.
    kill_switch::save_signed_state(&json_path, &sig_path, true, 2, &sk).unwrap();

    // 10 threads wait at the barrier and then call `check_and_reload` at once.
    let thread_count = 10;
    let barrier = Arc::new(Barrier::new(thread_count));
    let non_unchanged = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let handles: Vec<_> = (0..thread_count)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let ks = Arc::clone(&ks);
            let reloader = Arc::clone(&reloader);
            let counter = Arc::clone(&non_unchanged);
            std::thread::spawn(move || {
                barrier.wait();
                let outcome = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
                if !matches!(outcome, ReloadOutcome::Unchanged) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let count = non_unchanged.load(Ordering::SeqCst);
    assert_eq!(
        count, 1,
        "EXACTLY 1 thread may get something other than Unchanged (mutex), was: {count}"
    );
    // The reload has really happened.
    assert!(
        ks.is_active(),
        "the kill switch must be active after the reload (control)"
    );
}

/// `test_proxy_state` with a reloader for the files of the kill switch in `dir` (anchor 0, off).
/// Also returns both paths and the key with which the cell signs the file.
///
/// ⚠ Fixture trap: the chain has no event of the kill switch (`ChainKsState::Absent`), so every seq
/// above 0 in the file is authorized. A `KILL_SWITCH_RELOAD` does not change that.
fn ks_file_reload_state(
    dir: &std::path::Path,
) -> (
    ProxyState,
    std::path::PathBuf,
    std::path::PathBuf,
    ed25519_dalek::SigningKey,
) {
    let json_path = dir.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[17u8; 32]);
    let mut state = test_proxy_state();
    state.ks_reloader = KillSwitchReloader::new(
        json_path.clone(),
        sig_path.clone(),
        sk.verifying_key(),
        0,
        false,
    );
    (state, json_path, sig_path, sk)
}

/// Ten threads wait at a barrier and then call `reload_kill_switch` for the same state at once.
fn reload_from_ten_threads(state: &Arc<ProxyState>) {
    use std::sync::Barrier;

    let barrier = Arc::new(Barrier::new(10));
    let handles: Vec<_> = (0..10)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let state = Arc::clone(state);
            std::thread::spawn(move || {
                barrier.wait();
                reload_kill_switch(&state);
            })
        })
        .collect();
    for h in handles {
        h.join().expect("reload thread joins");
    }
}

/// The reasons of the records `KILL_SWITCH_RELOAD`, in the order of the chain.
fn reload_codes(state: &ProxyState) -> Vec<String> {
    state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| r.reason_code.clone())
        .collect()
}

/// One change of the file with 10 threads at once in `reload_kill_switch`: exactly one record
/// `KILL_SWITCH_RELOAD`. The mutex of the reloader reports the change to exactly one caller, and
/// the others see `Unchanged`.
#[test]
fn n2_attack_concurrent_audit_exactly_one_event() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let (state, json_path, sig_path, sk) = ks_file_reload_state(dir.path());
    let state = Arc::new(state);

    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    reload_kill_switch(&state);
    kill_switch::save_signed_state(&json_path, &sig_path, true, 2, &sk).unwrap();
    reload_from_ten_threads(&state);

    assert_eq!(
        reload_codes(&state),
        ["FILE_DEACTIVATED", "FILE_ACTIVATED"],
        "EXACTLY 1 audit event per change of the file"
    );
    assert!(
        state.kill_switch.is_active(),
        "the reload of the file must activate the kill switch"
    );
}

/// A missing file is only reported once. Otherwise EVERY request would book a FailClosed, and that
/// would flood the audit (`INVARIANTS.md` I-5, field »Aenderungserkennung«).
#[test]
fn n2_attack_missing_file_no_infinite_fail_closed_spam() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json"); // does NOT exist
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path, sig_path, vk, 0, false);

    // The first call: FailClosed, since the error is new.
    let o1 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o1, ReloadOutcome::FailClosed(_)),
        "the first call without a file must be FailClosed, was: {o1:?}"
    );
    assert!(ks.is_active(), "fail-closed must activate KS");

    // The second call: `Unchanged`, since it is the same error.
    let o2 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o2, ReloadOutcome::Unchanged),
        "the second call must be Unchanged (against a flood), was: {o2:?}"
    );

    // 100 more calls: all `Unchanged`.
    for i in 0..100 {
        let o = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
        assert!(
            matches!(o, ReloadOutcome::Unchanged),
            "call {i} must be Unchanged, was: {o:?}"
        );
    }

    // When the file APPEARS, the reloader sees it.
    kill_switch::save_signed_state(
        &dir.path().join("kill-switch.json"),
        &dir.path().join("kill-switch.sig"),
        false,
        1,
        &sk,
    )
    .unwrap();
    let o_new = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_new, ReloadOutcome::DeactivatedByFile),
        "after the file appears it must be DeactivatedByFile, was: {o_new:?}"
    );
}

/// Two changes of the file one right after the other are both recognized. ⛔ What counts is the
/// signed CONTENT and not the mtime, so the resolution of the mtime does not matter, and the cell
/// needs no sleep between the two writes.
#[test]
fn n2_sequential_write_always_detected() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    // Off, with seq 1.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    let o1 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(matches!(o1, ReloadOutcome::DeactivatedByFile));
    assert!(!ks.is_active());

    // On, with seq 2, WITHOUT a sleep.
    kill_switch::save_signed_state(&json_path, &sig_path, true, 2, &sk).unwrap();
    let o2 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o2, ReloadOutcome::ActivatedByFile),
        "a later write must be recognized, was: {o2:?}"
    );
    assert!(ks.is_active(), "KS must be active after this write");

    // Without another write: `Unchanged`.
    let o3 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o3, ReloadOutcome::Unchanged),
        "without a write it must be Unchanged, was: {o3:?}"
    );
}

/// The same seq with another state is a change: the reloader switches to the authorized state of
/// the file and books that. Another reload without a write is `Unchanged`.
///
/// ⚠ Fixture trap: on with seq 1 after off with seq 1 is only authorized since the chain has no
/// event of the kill switch (see `ks_file_reload_state`).
#[test]
fn n2_same_seq_other_state_detected() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let (state, json_path, sig_path, sk) = ks_file_reload_state(dir.path());

    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    reload_kill_switch(&state);
    assert_eq!(
        reload_codes(&state),
        ["FILE_DEACTIVATED"],
        "a higher seq is a change"
    );
    assert!(
        !state.kill_switch.is_active(),
        "precondition: kill switch off"
    );

    kill_switch::save_signed_state(&json_path, &sig_path, true, 1, &sk).unwrap();
    reload_kill_switch(&state);
    assert_eq!(
        reload_codes(&state),
        ["FILE_DEACTIVATED", "FILE_ACTIVATED"],
        "the same seq with another state is a change"
    );
    assert!(
        state.kill_switch.is_active(),
        "the reloader follows the state of the file"
    );

    reload_kill_switch(&state);
    assert_eq!(
        reload_codes(&state),
        ["FILE_DEACTIVATED", "FILE_ACTIVATED"],
        "the same seq with the same state is no change"
    );
    assert!(state.kill_switch.is_active(), "the kill switch stays on");
}

/// Sets the mtime back, as an insider can do with `utimensat`.
fn force_mtime(path: &std::path::Path, t: std::time::SystemTime) {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap();
    let ts = libc::timespec {
        tv_sec: d.as_secs() as libc::time_t,
        tv_nsec: d.subsec_nanos() as i64,
    };
    let times = [ts, ts];
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: `c_path` is a string that ends with NUL, and `times` has the two entries that
    // utimensat reads. Both live until the call returns.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(
        rc, 0,
        "utimensat must succeed for the test to be meaningful"
    );
}

/// `INVARIANTS.md` I-5, field »Aenderungserkennung«: setting the mtime back must not hide a change
/// of the state.
///
/// ⚠ DO NOT SIMPLIFY THE FIXTURE: setting the mtime back IS the test. Without it the cell would
/// also pass with a reloader that looks at the mtime.
#[test]
fn ak_p4_a_mtime_rollback_must_not_hide_state_change() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    // At first: off, with seq 1, loaded by the reloader.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    let o1 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o1, ReloadOutcome::DeactivatedByFile),
        "precondition: the initial state must be loaded, was: {o1:?}"
    );
    assert!(!ks.is_active(), "precondition: KS is inactive at first");

    let mtime_before = std::fs::metadata(&json_path).unwrap().modified().unwrap();

    // THE ATTACK: the operator switches the kill switch ON (seq 2), and the insider sets the mtime
    // of the json back.
    kill_switch::save_signed_state(&json_path, &sig_path, true, 2, &sk).unwrap();
    force_mtime(&json_path, mtime_before);
    assert_eq!(
        std::fs::metadata(&json_path).unwrap().modified().unwrap(),
        mtime_before,
        "precondition: the mtime MUST be set back, otherwise the test checks nothing"
    );

    // The change is recognized all the same.
    let o2 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o2, ReloadOutcome::ActivatedByFile),
        "an mtime set back must not hide that KS was activated, was: {o2:?}"
    );
    assert!(
        ks.is_active(),
        "the kill switch MUST take effect also when the mtime is held"
    );
}

/// `INVARIANTS.md` I-5, field »Aenderungserkennung«, fail-closed: with a state that cannot be
/// verified everything MUST be denied.
///
/// ⚠ DO NOT SIMPLIFY THE FIXTURE: only the signature is removed. Without the json too the cell
/// would check the missing json and not the signature; that is also why it checks the whole
/// message.
#[test]
fn ak_p4_c_sig_deletion_must_fail_closed() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    let o1 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o1, ReloadOutcome::DeactivatedByFile),
        "precondition: the initial state must be loaded, was: {o1:?}"
    );
    assert!(!ks.is_active(), "precondition: KS is inactive at first");

    // THE ATTACK: ONLY the signature is removed.
    std::fs::remove_file(&sig_path).unwrap();
    assert!(
        json_path.exists() && !sig_path.exists(),
        "precondition: only the sig may be missing"
    );

    // Fail-closed, and the message says that it is THE SIGNATURE.
    let o2 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    match o2 {
        ReloadOutcome::FailClosed(msg) => assert_eq!(
            msg,
            "verification failed: cannot read kill-switch sig: file not found"
        ),
        other => panic!("a deleted signature must trigger fail-closed, was: {other:?}"),
    }
    assert!(
        ks.is_active(),
        "a state that cannot be verified MUST mean deny-all"
    );
}

/// `INVARIANTS.md` I-5, field »Aenderungserkennung«: an error does not set the anchor against
/// replay back. Otherwise an attacker could destroy the file and then play back an old state.
///
/// ⚠ DO NOT SIMPLIFY THE FIXTURE: the steps 2 and 4 are the test. Without 2 it would only check a
/// usual replay, and without 4 it would also pass if the reloader never loaded again after an
/// error.
#[test]
fn ak_p4_d_anchor_survives_error_no_replay() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    // 1. The anchor goes up to 5, with the kill switch on.
    kill_switch::save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();
    let o1 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o1, ReloadOutcome::ActivatedByFile),
        "precondition: the anchor must be at 5, was: {o1:?}"
    );
    assert!(ks.is_active(), "precondition: the kill switch is active");

    // 2. An error.
    std::fs::remove_file(&sig_path).unwrap();
    let o2 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o2, ReloadOutcome::FailClosed(_)),
        "precondition: the step with the error must be FailClosed, was: {o2:?}"
    );

    // 3. THE ATTACK: an old state with a VALID signature, off with seq 2, below the anchor 5.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 2, &sk).unwrap();
    let o3 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        !matches!(o3, ReloadOutcome::DeactivatedByFile),
        "an old state must not be accepted after an error, was: {o3:?}"
    );
    assert!(
        ks.is_active(),
        "the anchor MUST survive the error, otherwise a replay deactivates the kill switch"
    );

    // 4. A NEWER state is accepted.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 6, &sk).unwrap();
    let o4 = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o4, ReloadOutcome::DeactivatedByFile),
        "a seq above the anchor must still take hold, was: {o4:?}"
    );
    assert!(
        !ks.is_active(),
        "a valid new state deactivates the kill switch"
    );
}

/// The counterpart of `n2_attack_concurrent_reload_exactly_one_outcome`: WITHOUT a change of the
/// file all 10 threads get `Unchanged`.
#[test]
fn n2_counterproof_no_change_no_reload() {
    use std::sync::{Arc, Barrier};
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();

    let ks = Arc::new(KillSwitch::new());
    let reloader = Arc::new(KillSwitchReloader::new(json_path, sig_path, vk, 0, false));

    // The first load.
    reloader.check_and_reload(&ks, chain_mirrors(&reloader));

    // 10 threads at once, and NO change of the file.
    let thread_count = 10;
    let barrier = Arc::new(Barrier::new(thread_count));
    let non_unchanged = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let handles: Vec<_> = (0..thread_count)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let ks = Arc::clone(&ks);
            let reloader = Arc::clone(&reloader);
            let counter = Arc::clone(&non_unchanged);
            std::thread::spawn(move || {
                barrier.wait();
                let outcome = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
                if !matches!(outcome, ReloadOutcome::Unchanged) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let count = non_unchanged.load(Ordering::SeqCst);
    assert_eq!(
        count, 0,
        "WITHOUT a change of the file every thread must get Unchanged, others: {count}"
    );
}

/// Deleting the files after a valid load, one step after the other:
/// 1. Only the signature is gone: `FailClosed`, and everything is denied.
/// 2. The json is gone too: `Unchanged`, as the error goes on, and the kill switch stays on.
/// 3. 50 more calls: `Unchanged`, so the audit is not flooded.
/// 4. A new file with a seq above the anchor: recognized, and the kill switch is off.
/// 5. Both files are gone after a valid load: `FailClosed`.
#[test]
fn n2_attack_file_deletion_after_load() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join("kill-switch.sig");

    let sk = crate::test_support::random_signing_key();
    let vk = sk.verifying_key();

    // The reloader comes FIRST, before there is a file.
    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json_path.clone(), sig_path.clone(), vk, 0, false);

    // A valid load: off, with seq 1.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 1, &sk).unwrap();
    let o_init = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_init, ReloadOutcome::DeactivatedByFile),
        "the first load must be DeactivatedByFile"
    );
    assert!(!ks.is_active());

    // 1. ONLY the signature is deleted.
    std::fs::remove_file(&sig_path).unwrap();
    let o_sig_only = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_sig_only, ReloadOutcome::FailClosed(_)),
        "deleting the sig must trigger fail-closed, was: {o_sig_only:?}"
    );
    assert!(ks.is_active(), "a state that cannot be verified → deny-all");

    // 2. The json too: the error goes on.
    std::fs::remove_file(&json_path).unwrap();
    let o_json_del = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_json_del, ReloadOutcome::Unchanged),
        "the next error reports Unchanged (against a flood), was: {o_json_del:?}"
    );
    assert!(ks.is_active(), "KS stays active");

    // 3. The audit is not flooded.
    for i in 0..50 {
        let o = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
        assert!(
            matches!(o, ReloadOutcome::Unchanged),
            "later call {i} must be Unchanged (against a flood), was: {o:?}"
        );
    }

    // 4. The operator writes a new file. Its seq 2 is above that of the last valid
    // load.
    kill_switch::save_signed_state(&json_path, &sig_path, false, 2, &sk).unwrap();
    let o_recovery = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_recovery, ReloadOutcome::DeactivatedByFile),
        "the recovery must be DeactivatedByFile, was: {o_recovery:?}"
    );
    assert!(!ks.is_active(), "after the recovery: KS inactive (control)");

    // 5. BOTH files at once.
    std::fs::remove_file(&sig_path).unwrap();
    std::fs::remove_file(&json_path).unwrap();
    let o_both = reloader.check_and_reload(&ks, chain_mirrors(&reloader));
    assert!(
        matches!(o_both, ReloadOutcome::FailClosed(_)),
        "both files deleted: FailClosed, was: {o_both:?}"
    );
    assert!(ks.is_active(), "both deleted → deny-all");
}

/// Three changes of the file one after the other (on, off, on), each with 10 threads at once in
/// `reload_kill_switch`: each change has exactly one record `KILL_SWITCH_RELOAD`, in the order of
/// the changes, and the kill switch follows the file.
#[test]
fn n2_attack_triple_change_concurrent_stress() {
    use tempfile::TempDir;

    let dir = TempDir::new().unwrap();
    let (state, json_path, sig_path, sk) = ks_file_reload_state(dir.path());
    let state = Arc::new(state);

    let waves: [(bool, u64, &[&str]); 3] = [
        (true, 1, &["FILE_ACTIVATED"]),
        (false, 2, &["FILE_ACTIVATED", "FILE_DEACTIVATED"]),
        (
            true,
            3,
            &["FILE_ACTIVATED", "FILE_DEACTIVATED", "FILE_ACTIVATED"],
        ),
    ];
    for (active, seq, codes) in waves {
        kill_switch::save_signed_state(&json_path, &sig_path, active, seq, &sk).unwrap();
        reload_from_ten_threads(&state);
        assert_eq!(
            reload_codes(&state),
            codes,
            "seq={seq}: exactly 1 audit event per change of the file, in the order of the chain"
        );
        assert_eq!(
            state.kill_switch.is_active(),
            active,
            "seq={seq}: the kill switch must follow the file"
        );
    }
}

// -- A poisoned mutex of the reloader: no cell --
//
// `check_and_reload` goes on with the inner value if the mutex is poisoned. No cell shows that,
// since nothing under the mutex panics, so no cell can poison it without changing the program:
// `kill_switch.rs::load_verified_state` returns every error, and after it there are only
// assignments, `force_active` and the text of an error.
