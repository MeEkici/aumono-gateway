//! The kill switch through the administration, as module tests: on without a session, off with one,
//! the gates of the release, the order of `ks_seq` next to the CLI, the stop of the daemon when
//! lock, chain, state or intent fail, and the anchor of the reloader. Included via `#[path]` in
//! `proxy_tests.rs` (`mod kill_switch_routes`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT
//! `proxy`; the code of the program is under `super::super::`.

use super::*;

/// Reads the signed state with a key that is made HERE and not by the daemon, bound to exactly
/// `expect_seq`.
fn verified_ks_state(state: &Arc<ProxyState>, expect_seq: u64) -> (bool, u64) {
    crate::kill_switch::load_verified_state(
        &state
            .admin
            .state_dir
            .join(crate::cli_util::KILL_SWITCH_FILE),
        &state
            .admin
            .state_dir
            .join(crate::cli_util::KILL_SWITCH_SIG_FILE),
        &admin_signing_key().verifying_key(),
        expect_seq,
        crate::kill_switch::KsSeqBinding::ExactAudit,
    )
    .expect("signed state verifies")
}

/// Switching the kill switch ON needs no session. The daemon books ARMED and TRIGGERED with the id
/// of the peer, the hash of the policy and the next `ks_seq`, denies everything from then on, saves
/// the chain, signs the state and removes the intent.
///
/// It also moves the anchor of the reloader on, so the next request books NO `KILL_SWITCH_RELOAD`;
/// it is denied by the kill switch. Switching on again is a new step with `ks_seq` 2.
#[test]
fn admin_kill_switch_trigger_without_session_activates() {
    let state = Arc::new(admin_proxy_state());
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["body"]["active"], true, "{v}");
    assert_eq!(v["body"]["ks_seq"], 1, "{v}");
    assert!(
        state.kill_switch.is_active(),
        "trigger must switch to deny-all"
    );
    {
        let audit = state.audit.lock().unwrap();
        let kinds: Vec<&str> = audit
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect();
        assert_eq!(kinds, ["KILL_SWITCH_ARMED", "KILL_SWITCH_TRIGGERED"]);
        assert_eq!(
            audit.records()[0].detail,
            this_process(1),
            "the first of the two names the program that switches"
        );
        let trig = &audit.records()[1];
        assert_eq!(trig.subject_id, format!("uid:{}", own_uid()));
        assert_eq!(
            trig.policy_hash,
            state.active().checked.checked_policy().hash()
        );
        assert_eq!(trig.detail, "ks_seq=1");
    }
    assert_eq!(verified_ks_state(&state, 1), (true, 1));
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "the intent is deleted after the success"
    );
    // The chain is on disk with both records.
    let on_disk = std::fs::read_to_string(&state.audit_path).expect("chain persisted");
    assert_eq!(on_disk.lines().count(), 2, "{on_disk}");

    // The next request: the reloader sees the OWN file, so there is no KILL_SWITCH_RELOAD, and the
    // kill switch denies it.
    let follow = roundtrip_raw_with_state(
        &crate::test_support::http_post(
            br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m","messages":[]}}"#,
        ),
        Arc::clone(&state),
    );
    assert_eq!(
        follow.json()["reason_code"],
        "KillSwitch",
        "{}",
        String::from_utf8_lossy(&follow.body)
    );
    let codes = record_codes(&state);
    assert!(
        codes.iter().all(|(k, _)| k != "KILL_SWITCH_RELOAD"),
        "own toggle must not be booked as a file reload: {codes:?}"
    );

    // Every switching on has a new ks_seq.
    let again = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        again.json()["body"]["ks_seq"],
        2,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(verified_ks_state(&state, 2), (true, 2));
}

/// Switching the kill switch OFF with a session books RELEASED, releases the switch, signs the
/// state with the next `ks_seq` and moves the anchor of the reloader on, so the next request books
/// no `KILL_SWITCH_RELOAD`.
#[test]
fn admin_kill_switch_release_with_session_deactivates() {
    let state = Arc::new(admin_proxy_state());
    assert_eq!(
        admin_post(&state, "/admin/kill-switch/trigger", &[]).status,
        200
    );
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", &bearer)],
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["active"], false, "{v}");
    assert_eq!(v["body"]["ks_seq"], 2, "{v}");
    assert!(!state.kill_switch.is_active());
    assert_eq!(verified_ks_state(&state, 2), (false, 2));
    let codes = record_codes(&state);
    assert_eq!(
        codes.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        [
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED",
            "KILL_SWITCH_RELEASED"
        ]
    );
    let follow = roundtrip_raw_with_state(
        &crate::test_support::http_post(
            br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m","messages":[]}}"#,
        ),
        Arc::clone(&state),
    );
    assert_ne!(
        follow.json()["reason_code"],
        "KillSwitch",
        "switch released"
    );
    assert!(
        record_codes(&state)
            .iter()
            .all(|(k, _)| k != "KILL_SWITCH_RELOAD"),
        "own release must not be booked as a file reload"
    );
}

/// The gate of the session: a lease, a bearer and the right token are needed. If one of them is
/// missing, the answer is 403 `SessionRequired` with a record `SESSION_REQUIRED` and its `action`;
/// the switch and the state stay as they are, and there is no intent.
///
/// The counterpart with all three is `admin_kill_switch_release_with_session_deactivates`.
#[test]
fn admin_kill_switch_release_without_session_is_denied() {
    let good_token = [0x42u8; 32];
    let good_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes(good_token).to_hex().as_str()
    );
    let bad_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes([0x43u8; 32]).to_hex().as_str()
    );
    // The name of the case, the token of the lease, the header with the bearer.
    type Case<'a> = (&'a str, Option<[u8; 32]>, Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        ("no bearer, no lease", None, None),
        ("bearer without lease", None, Some(&good_bearer)),
        ("lease without bearer", Some(good_token), None),
        ("wrong token", Some(good_token), Some(&bad_bearer)),
    ];
    for (name, lease, bearer) in cases {
        let state = Arc::new(admin_proxy_state());
        state.kill_switch.force_active(true);
        if let Some(token) = lease {
            set_lease(&state, token);
        }
        let headers: Vec<(&str, &str)> = bearer
            .map(|b| vec![("Authorization", b)])
            .unwrap_or_default();
        let resp = admin_post(&state, "/admin/kill-switch/release", &headers);
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{name}: {v}");
        assert_eq!(v["reason_code"], "SessionRequired", "{name}: {v}");
        assert!(
            state.kill_switch.is_active(),
            "{name}: a denied release must not touch the switch"
        );
        assert_eq!(
            record_codes(&state),
            [(
                "PROXY_REQUEST_DENY".to_string(),
                "SESSION_REQUIRED".to_string()
            )],
            "{name}"
        );
        assert_eq!(
            state.audit.lock().unwrap().records()[0].action,
            "kill_switch.release",
            "{name}"
        );
        assert_eq!(
            verified_ks_state(&state, 0),
            (false, 0),
            "{name}: state untouched"
        );
        assert!(
            !state
                .admin
                .state_dir
                .join(crate::kill_switch::INTENT_FILE)
                .exists(),
            "{name}"
        );
    }
}

/// The gate for a reset of the chain reads the pivot too: a reset that is not resolved and that a
/// rotation has carried into the pivot blocks the release despite the session. The answer is 409
/// `KillSwitchBlocked` with the state before the reset; the switch and the state stay as they are,
/// and there is no intent.
#[test]
fn admin_kill_switch_release_blocked_by_reset_carried_in_the_pivot() {
    let state = Arc::new(admin_proxy_state());
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(
            EventKind::AuditRotationPivot,
            "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=true",
        ))
        .expect("test: append");
    state.kill_switch.force_active(true);
    let bearer = set_lease(&state, [0x43u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", &bearer)],
    );
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "KillSwitchBlocked", "{v}");
    assert_eq!(v["detail"], reset_blocks_the_release("true"), "{v}");
    assert!(state.kill_switch.is_active());
    assert_eq!(verified_ks_state(&state, 0), (false, 0), "state untouched");
    assert!(!state
        .admin
        .state_dir
        .join(crate::kill_switch::INTENT_FILE)
        .exists());
}

/// The refusal of a release while a reset of the chain is not resolved; `previous` names the state
/// before it.
fn reset_blocks_the_release(previous: &str) -> String {
    format!(
        "kill-switch state was reset with the audit chain (previous state: {previous}) - \
         deactivation is blocked"
    )
}

/// A reset of the chain that is not resolved blocks the release in the daemon too, despite the
/// session: 409 `KillSwitchBlocked` and a record `KILL_SWITCH_BLOCKED` with its `action`; the
/// switch and the state stay as they are, and there is no intent. Switching ON is still possible
/// and resolves the reset.
///
/// A note that says the switch was OFF before the reset blocks as well, as unknown.
#[test]
fn admin_kill_switch_release_blocked_by_unresolved_reset() {
    for (before, previous) in [("true", "true"), ("false", "unknown")] {
        assert_an_unresolved_reset_blocks_the_release(before, previous);
    }
}

fn assert_an_unresolved_reset_blocks_the_release(before: &str, previous: &str) {
    let state = Arc::new(admin_proxy_state());
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(
            EventKind::KillSwitchResetOnAuditReset,
            &format!("ks_active_before={before};ks_seq_before=3;archive_readonly=true;x: y"),
        ))
        .expect("test: append");
    state.kill_switch.force_active(true);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", &bearer)],
    );
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "KillSwitchBlocked", "{v}");
    assert_eq!(v["detail"], reset_blocks_the_release(previous), "{v}");
    assert!(state.kill_switch.is_active());
    assert_eq!(verified_ks_state(&state, 0), (false, 0), "state untouched");
    assert!(!state
        .admin
        .state_dir
        .join(crate::kill_switch::INTENT_FILE)
        .exists());
    let codes = record_codes(&state);
    assert_eq!(
        codes[1],
        (
            "PROXY_REQUEST_DENY".to_string(),
            "KILL_SWITCH_BLOCKED".to_string()
        ),
        "{codes:?}"
    );
    assert_eq!(
        state.audit.lock().unwrap().records()[1].action,
        "kill_switch.release"
    );
    // Switching on resolves the reset; after that the release succeeds.
    assert_eq!(
        admin_post(&state, "/admin/kill-switch/trigger", &[]).status,
        200
    );
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", &bearer)],
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(!state.kill_switch.is_active());
}

/// The `event_kind` of every record in the chain on disk, in their order.
fn disk_kinds(state: &Arc<ProxyState>) -> Vec<String> {
    AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("test: disk chain loads")
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

/// The `detail` of every record `KILL_SWITCH_TRIGGERED` in a chain.
fn triggered_details(store: &AuditStore) -> Vec<String> {
    store
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_TRIGGERED")
        .map(|r| r.detail.clone())
        .collect()
}

/// The CLI holds the flock of the audit when the request to switch on arrives. The daemon WAITS for
/// it (under the mutex of the chain, I-41), then merges the chain on disk, where the CLI has
/// switched on with ks_seq 1, and takes 2. In memory AND on disk there is exactly one `ks_seq=1`
/// and one `ks_seq=2`.
///
/// Fixture: the chain in the memory of the daemon is empty at first.
#[test]
fn admin_kill_switch_toggle_waits_for_the_lock_holder_and_continues_the_seq() {
    let state = Arc::new(admin_proxy_state());
    {
        let mut cli = KeyedChain::new(&DAEMON_AUDIT_KEY);
        cli.append(&admin_test_event(EventKind::KillSwitchArmed, ""))
            .expect("test: append");
        cli.append(&admin_test_event(
            EventKind::KillSwitchTriggered,
            "ks_seq=1",
        ))
        .expect("test: append");
        cli.save_to_file(&state.audit_path).expect("test: save");
        crate::kill_switch::save_signed_state(
            &state
                .admin
                .state_dir
                .join(crate::cli_util::KILL_SWITCH_FILE),
            &state
                .admin
                .state_dir
                .join(crate::cli_util::KILL_SWITCH_SIG_FILE),
            true,
            1,
            &admin_signing_key(),
        )
        .expect("test: signed state");
    }
    let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
    let lock_path = state.audit_path.clone();
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let holder_released = Arc::clone(&released);
    let holder = std::thread::spawn(move || {
        let guard = AuditLock::acquire_blocking(&lock_path).expect("test: flock");
        locked_tx.send(()).expect("test: signal");
        std::thread::sleep(std::time::Duration::from_millis(600));
        holder_released.store(true, Ordering::SeqCst);
        drop(guard);
    });
    locked_rx.recv().expect("test: holder owns the lock");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    let answered_after_release = released.load(Ordering::SeqCst);
    holder.join().expect("test: holder thread");
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(
        answered_after_release,
        "the daemon waits for the holder of the lock instead of running past it"
    );
    assert_eq!(
        resp.json()["body"]["ks_seq"],
        2,
        "{}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(verified_ks_state(&state, 2), (true, 2));
    assert_eq!(
        triggered_details(&state.audit.lock().unwrap()),
        ["ks_seq=1", "ks_seq=2"],
        "memory: no seq twice"
    );
    let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("test: disk chain loads");
    assert_eq!(
        triggered_details(&disk),
        ["ks_seq=1", "ks_seq=2"],
        "disk: no seq twice"
    );
}

/// `(subject_id, action, reason_code)` of every denial in memory.
fn denials(state: &Arc<ProxyState>) -> Vec<(String, String, String)> {
    state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .filter(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .map(|r| {
            (
                r.subject_id.clone(),
                r.action.clone(),
                r.reason_code.clone(),
            )
        })
        .collect()
}

/// The one denial for a switching on that the daemon cannot book: the account of the peer, the
/// action and `reason`.
fn trigger_denial(reason: &str) -> [(String, String, String); 1] {
    [(
        format!("uid:{}", own_uid()),
        "kill_switch.trigger".to_string(),
        reason.to_string(),
    )]
}

/// If the lock cannot be taken (the path `audit.json.lock` is a directory), the daemon cannot book
/// that the switch goes on. The switch is ON all the same, the denial names the account, and the
/// daemon stops (stage 4 of I-3): 503 `AuditFailure` with the sentence about the lock, and the line
/// names it. There is no intent, and the state on disk does not change.
#[test]
fn admin_kill_switch_trigger_lock_failure_forces_active_and_stops_before_the_commit_point() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("test: lock path as directory");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit lock failed");
    assert!(
        state.shutdown.is_triggered(),
        "stage 4: the shutdown is triggered"
    );
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "before the commit point: no intent"
    );
    assert!(
        state.kill_switch.is_active(),
        "the switch is on although nothing is booked"
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    // The save at the end of the connection merges without the lock.
    assert_eq!(
        record_codes(&state),
        [
            ("PROXY_REQUEST_DENY".to_string(), "FLOCK_FAILED".to_string()),
            (
                "GATEWAY_AUDIT_FAILURE".to_string(),
                "FLOCK_FAILED".to_string()
            )
        ],
        "no trace of ARMED/TRIGGERED"
    );
    assert_eq!(denials(&state), trigger_denial("FLOCK_FAILED"));
    assert_eq!(
        stderr_lines_with(&seen, "CRITICAL:"),
        [format!(
            "CRITICAL: audit lock failed (kill-switch flock) — shutting down: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// If the lock cannot be taken for a release (the path is a directory), the daemon stops (stage 4
/// of I-3) as when it is switched on, but without a denial and without switching: 503
/// `AuditFailure` with the sentence about the lock, and only a record `GATEWAY_AUDIT_FAILURE` with
/// `FLOCK_FAILED`. There is no intent, and the switch stays as it was.
#[test]
fn admin_kill_switch_release_lock_failure_stops_without_switching() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("test: lock path as directory");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit lock failed");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "before the commit point: no intent"
    );
    assert!(!state.kill_switch.is_active(), "the switch stays as it was");
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    assert_eq!(
        record_codes(&state),
        [(
            "GATEWAY_AUDIT_FAILURE".to_string(),
            "FLOCK_FAILED".to_string()
        )],
        "no denial, no trace of RELEASED"
    );
    assert_eq!(
        stderr_lines_with(&seen, "CRITICAL:"),
        [format!(
            "CRITICAL: audit lock failed (kill-switch flock) — shutting down: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// If saving the chain fails after the intent was written, here since the file of the audit is
/// read-only, the switch stays ON: the release is only booked, and it takes effect only after the
/// chain and the state are on disk. The answer is 503 `AuditFailure`, and the daemon stops (stage 4
/// of I-3).
///
/// The intent stays for the recovery, the chain on disk has no RELEASED, and the state on disk is
/// that before the release.
///
/// There are two records `GATEWAY_AUDIT_FAILURE` with `AUDIT_PERSIST_FAILED`: the second one comes
/// from the save at the end of the request (`persist_audit`), which fails in the same way. Each
/// names its save and what failed, and the line has the sentence of the save.
#[test]
fn admin_kill_switch_release_persist_failure_forces_active_and_stops() {
    use std::os::unix::fs::PermissionsExt;
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    assert_eq!(
        admin_post(&state, "/admin/kill-switch/trigger", &[]).status,
        200
    );
    let bearer = set_lease(&state, [0x42u8; 32]);
    std::fs::set_permissions(&state.audit_path, std::fs::Permissions::from_mode(0o400))
        .expect("test: chmod audit file");
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit persist failed");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        state.kill_switch.is_active(),
        "an error of the save after release ⟹ the switch stays active"
    );
    assert!(
        state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "the intent stays ⟹ recovery"
    );
    assert_eq!(
        verified_ks_state(&state, 1),
        (true, 1),
        "the state = as before the operation"
    );
    assert_eq!(
        disk_kinds(&state),
        ["KILL_SWITCH_ARMED", "KILL_SWITCH_TRIGGERED"],
        "the disk without RELEASED"
    );
    assert_eq!(
        record_codes(&state),
        [
            ("KILL_SWITCH_ARMED".to_string(), String::new()),
            ("KILL_SWITCH_TRIGGERED".to_string(), String::new()),
            ("KILL_SWITCH_RELEASED".to_string(), String::new()),
            (
                "GATEWAY_AUDIT_FAILURE".to_string(),
                "AUDIT_PERSIST_FAILED".to_string()
            ),
            (
                "GATEWAY_AUDIT_FAILURE".to_string(),
                "AUDIT_PERSIST_FAILED".to_string()
            ),
        ]
    );
    let unwritten = format!(
        "audit chain not written: I/O error: open for append failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!(
        state
            .audit
            .lock()
            .expect("fixture: chain lock")
            .records()
            .iter()
            .filter(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
            .map(|r| r.detail.clone())
            .collect::<Vec<_>>(),
        [
            format!("kill-switch persist: {unwritten}"),
            format!("merge_and_save: {unwritten}"),
        ],
        "each booking names its persist and the arm"
    );
    assert_eq!(
        stderr_lines_with(&seen, "CRITICAL: audit persist failed"),
        [format!(
            "CRITICAL: audit persist failed (kill-switch persist) — shutting down: {unwritten}"
        )]
    );
}

/// The gate for the state blocks a release in the daemon too: if the chain says ON and someone
/// without the key has written OFF into the file of the state, the reason is its signature.
#[test]
fn admin_kill_switch_release_blocked_by_a_tampered_state() {
    assert_the_state_blocks_the_release(
        |[json, _]| {
            std::fs::write(json, r#"{"active":false,"seq":1}"#).expect("fixture: forge the state");
        },
        "kill-switch state is not usable (verification failed: signature verification failed) \
         while the audit chain records the switch as ACTIVE - deactivation is blocked",
    );
}

/// So does the genuine state from before the switching on, put back next to a chain that says ON:
/// the reason names both numbers.
#[test]
fn admin_kill_switch_release_blocked_by_an_older_genuine_state() {
    assert_the_state_blocks_the_release(
        |[json, sig]| {
            crate::kill_switch::save_signed_state(json, sig, false, 0, &admin_signing_key())
                .expect("fixture: the state before the trigger");
        },
        "kill-switch state says inactive under ks_seq=0 while the audit chain records the switch \
         as ACTIVE under ks_seq=1 - deactivation is blocked",
    );
}

/// Next to a chain that says ON, `plant` writes the state and its signature. The release then gives
/// 409 `KillSwitchBlocked` with the reason `expected` despite the session, and the denial is
/// booked. The switch and the files stay as they are, there is no intent, and the daemon goes on.
///
/// Switching on writes the state anew; after that the same release
/// succeeds.
fn assert_the_state_blocks_the_release(plant: impl FnOnce([&std::path::Path; 2]), expected: &str) {
    let state = Arc::new(admin_proxy_state());
    assert_eq!(
        admin_post(&state, "/admin/kill-switch/trigger", &[]).status,
        200
    );
    let [json, sig] = [
        crate::cli_util::KILL_SWITCH_FILE,
        crate::cli_util::KILL_SWITCH_SIG_FILE,
    ]
    .map(|name| state.admin.state_dir.join(name));
    plant([&json, &sig]);
    let files = || [&json, &sig].map(|path| std::fs::read(path).expect("the state reads"));
    let planted = files();
    let bearer = set_lease(&state, [0x44u8; 32]);
    let release = || {
        admin_post(
            &state,
            "/admin/kill-switch/release",
            &[("Authorization", bearer.as_str())],
        )
    };

    let resp = release();
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "KillSwitchBlocked", "{v}");
    assert_eq!(v["detail"], expected, "{v}");
    assert!(state.kill_switch.is_active(), "the switch stays");
    assert!(!state.shutdown.is_triggered(), "no stop");
    assert_eq!(files(), planted, "the refusal keeps the trace");
    assert!(!state
        .admin
        .state_dir
        .join(crate::kill_switch::INTENT_FILE)
        .exists());
    {
        let audit = state.audit.lock().unwrap();
        let last = audit.records().last().expect("the refusal is booked");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
        assert_eq!(last.reason_code, "KILL_SWITCH_BLOCKED");
        assert_eq!(last.action, "kill_switch.release");
        assert_eq!(last.detail, expected);
    }

    assert_eq!(
        admin_post(&state, "/admin/kill-switch/trigger", &[]).status,
        200
    );
    assert_eq!(verified_ks_state(&state, 2), (true, 2));
    assert_eq!(release().status, 200);
    assert_eq!(verified_ks_state(&state, 3), (false, 3));
    assert!(!state.kill_switch.is_active());
}

/// If the chain is saved and the signed state then cannot be written (the path of the signature is
/// a directory), the daemon stops as well (stage 4 of I-3): the switch stays ON, since a release
/// takes effect only after the state, the answer is 503 `AuditFailure`, and the intent stays.
///
/// The chain on disk then has RELEASED with `ks_seq=1`, and the state on disk is still the old one,
/// since the signature is written FIRST. With the two apart the daemon must not go on. The record
/// of the stop has `KILL_SWITCH_STATE_PERSIST_FAILED`; answer and line have the sentence about the
/// state.
///
/// ⛔ FIXTURE TRAP: the switch is on, as the reloader sets it after a destroyed signature, and the
/// chain has no event of the kill switch. If the chain said ON, the gate for the state would block
/// the release before anything is written.
#[test]
fn admin_kill_switch_release_sign_failure_forces_active_and_stops() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    state.kill_switch.force_active(true);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let sig_path = state
        .admin
        .state_dir
        .join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    std::fs::remove_file(&sig_path).expect("test: remove sig");
    std::fs::create_dir(&sig_path).expect("test: sig path as directory");
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "kill-switch state not persisted");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        state.kill_switch.is_active(),
        "an error of the signing ⟹ the switch stays active"
    );
    assert!(
        state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "the intent stays ⟹ recovery"
    );
    assert!(sig_path.is_dir(), "the path of the signature is unchanged");
    assert_eq!(
        std::fs::read_to_string(
            state
                .admin
                .state_dir
                .join(crate::cli_util::KILL_SWITCH_FILE)
        )
        .expect("test: json"),
        r#"{"active":false,"seq":0}"#,
        "the state on the disk = old"
    );
    // The record of the stop reaches the disk with the save at the end of the request
    // (`persist_audit`); the chain itself can be written.
    assert_eq!(
        disk_kinds(&state),
        ["KILL_SWITCH_RELEASED", "GATEWAY_AUDIT_FAILURE"],
        "the chain is saved"
    );
    let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("test: disk chain loads");
    assert_eq!(disk.records()[0].detail, "ks_seq=1");
    assert_eq!(
        record_codes(&state)[1],
        (
            "GATEWAY_AUDIT_FAILURE".to_string(),
            "KILL_SWITCH_STATE_PERSIST_FAILED".to_string()
        )
    );
    assert_eq!(
        stderr_lines_with(&seen, "CRITICAL:"),
        [format!(
            "CRITICAL: kill-switch state not persisted (kill-switch sign) — shutting down: I/O error: write sig failed: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// If the append fails after the intent was written (the chain is wedged, which refuses every
/// record), `trigger` has not switched yet, since it does so only after its append. The handler
/// then switches the kill switch ON itself: 503 `AuditFailure`, the daemon stops (stage 4 of I-3),
/// and the intent stays. The record of the stop cannot be booked either, so only the output has it,
/// and the state is not signed.
///
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the chain is wedged. Otherwise the merge of the
/// handler would meet the wedged chain and refuse before the append.
#[test]
fn admin_kill_switch_trigger_append_failure_forces_active_and_stops() {
    let state = Arc::new(admin_proxy_state());
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .merge_and_save(&state.audit_path)
            .expect("fixture: memory and disk agree before the wedge");
        audit.set_rotation_wedged_for_test();
    }
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit append failed");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        state.kill_switch.is_active(),
        "an error of the append after the commit point ⟹ the safe direction is forced"
    );
    assert!(
        state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "the intent stays ⟹ recovery"
    );
    assert!(
        record_codes(&state).is_empty(),
        "a wedged store accepts nothing"
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0), "not signed");
}

/// With a corrupted `ks_seq` in the chain the next number cannot be derived, so the daemon cannot
/// book that the switch goes on, BEFORE an intent is written. The switch is ON all the same, the
/// denial names the account, and the daemon stops (stage 4 of I-3): 503 `AuditFailure` with the
/// sentence about the state. There is no intent, and the state on disk does not change.
#[test]
fn admin_kill_switch_trigger_seq_error_forces_active_and_stops() {
    let state = Arc::new(admin_proxy_state());
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(
            EventKind::KillSwitchTriggered,
            "ks_seq=not_a_number",
        ))
        .expect("test: append");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "kill-switch state not persisted");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "no intent"
    );
    assert!(
        state.kill_switch.is_active(),
        "the switch is on although nothing is booked"
    );
    let state_not_persisted = "KILL_SWITCH_STATE_PERSIST_FAILED".to_string();
    assert_eq!(
        record_codes(&state)[1..],
        [
            (
                "PROXY_REQUEST_DENY".to_string(),
                state_not_persisted.clone()
            ),
            ("GATEWAY_AUDIT_FAILURE".to_string(), state_not_persisted)
        ],
        "after the record of the fixture: the denial, then stage 4"
    );
    assert_eq!(
        denials(&state),
        trigger_denial("KILL_SWITCH_STATE_PERSIST_FAILED")
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
}

/// For a release a number that cannot be derived stops nothing: 500 `InternalError` with a fixed
/// sentence, and the cause is in one line at the output of the daemon. There is no record and no
/// intent, and the switch does not change.
#[test]
fn admin_kill_switch_release_seq_error_is_500_and_keeps_running() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(
            EventKind::KillSwitchTriggered,
            "ks_seq=not_a_number",
        ))
        .expect("test: append");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InternalError");
    assert_eq!(resp.json()["detail"], "kill-switch state not writable");
    assert!(!state.shutdown.is_triggered(), "no stop");
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "no intent"
    );
    assert!(!state.kill_switch.is_active(), "the switch stays as it was");
    assert_eq!(
        record_codes(&state).len(),
        1,
        "only the record of the fixture"
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    let cause = "verification failed: kill-switch audit record has unparseable ks_seq: \
                 \"ks_seq=not_a_number\": invalid digit found in string";
    assert_eq!(
        stderr_lines_with(&seen, "error: kill-switch"),
        [format!("error: kill-switch kill_switch.release: {cause}")]
    );
}

/// If the intent cannot be written, the daemon cannot book that the switch goes on. The switch is
/// ON all the same, the denial names the account, and the daemon stops (stage 4 of I-3): 503
/// `AuditFailure` with the sentence "not recorded". The save at the end of the connection fails at
/// the same folder and books a record of its own.
///
/// Fixture: the folder of the state is read-only (0o500). The chain and the file of the lock are
/// there before, or already the merge would fail. The permissions are restored BEFORE the checks,
/// so the folder can be removed even after a cell that fails.
#[test]
fn admin_kill_switch_trigger_intent_write_failure_forces_active_and_stops() {
    use std::os::unix::fs::PermissionsExt;
    let state = Arc::new(admin_proxy_state());
    state
        .audit
        .lock()
        .unwrap()
        .merge_and_save(&state.audit_path)
        .expect("fixture: memory and disk agree before the chmod");
    let dir = state.admin.state_dir.clone();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).expect("test: chmod");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("test: chmod back");
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "kill-switch not recorded");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        !dir.join(crate::kill_switch::INTENT_FILE).exists(),
        "no intent"
    );
    assert!(
        state.kill_switch.is_active(),
        "the switch is on although nothing is booked"
    );
    let state_not_persisted = "KILL_SWITCH_STATE_PERSIST_FAILED".to_string();
    assert_eq!(
        record_codes(&state),
        [
            (
                "PROXY_REQUEST_DENY".to_string(),
                state_not_persisted.clone()
            ),
            ("GATEWAY_AUDIT_FAILURE".to_string(), state_not_persisted),
            (
                "GATEWAY_AUDIT_FAILURE".to_string(),
                "AUDIT_PERSIST_FAILED".to_string()
            )
        ]
    );
    assert_eq!(
        denials(&state),
        trigger_denial("KILL_SWITCH_STATE_PERSIST_FAILED")
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
}

/// For a release an intent that cannot be written stops nothing: 500 `InternalError` with a fixed
/// sentence, and the cause is in one line at the output of the daemon. There is no record, and the
/// switch stays as it was.
///
/// Fixture: as in `admin_kill_switch_trigger_intent_write_failure_forces_active_and_stops`.
#[test]
fn admin_kill_switch_release_intent_write_failure_is_500_and_keeps_running() {
    use std::os::unix::fs::PermissionsExt;
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    state
        .audit
        .lock()
        .unwrap()
        .merge_and_save(&state.audit_path)
        .expect("fixture: memory and disk agree before the chmod");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let dir = state.admin.state_dir.clone();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).expect("test: chmod");
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("test: chmod back");
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InternalError");
    assert_eq!(resp.json()["detail"], "kill-switch intent not writable");
    assert!(!state.shutdown.is_triggered(), "no stop");
    assert!(
        !dir.join(crate::kill_switch::INTENT_FILE).exists(),
        "no intent"
    );
    assert!(!state.kill_switch.is_active(), "the switch stays as it was");
    assert!(record_codes(&state).is_empty(), "no record");
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    assert_eq!(
        stderr_lines_with(&seen, "error: kill-switch"),
        [format!(
            "error: kill-switch kill_switch.release: write intent: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )]
    );
}

/// If the chain on disk cannot be merged, the daemon cannot book that the switch goes on. The
/// switch is ON all the same, the denial names the account, and the daemon stops (stage 4 of I-3)
/// with the sentence of the save and the cause of the merge in the line. The save at the end of the
/// connection fails in the same way and books a record of its own. There is no intent and no record
/// of the kill switch.
#[test]
fn admin_kill_switch_trigger_fails_closed_when_chain_not_mergeable() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::write(&state.audit_path, b"[not json").expect("test: foreign chain");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit persist failed");
    assert_eq!(
        stderr_lines_with(
            &seen,
            "CRITICAL: audit persist failed (kill-switch trigger)"
        ),
        [format!(
            "CRITICAL: audit persist failed (kill-switch trigger) — shutting down: {}",
            premerge_cause(&state.audit_path)
        )]
    );
    assert!(
        stderr_lines_with(&seen, "error: audit chain merge").is_empty(),
        "the cause is only in the line of stage 4"
    );
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "no intent"
    );
    assert!(
        state.kill_switch.is_active(),
        "the switch is on although nothing is booked"
    );
    let persist_failure = (
        "GATEWAY_AUDIT_FAILURE".to_string(),
        "AUDIT_PERSIST_FAILED".to_string(),
    );
    assert_eq!(
        record_codes(&state),
        [
            (
                "PROXY_REQUEST_DENY".to_string(),
                "AUDIT_PERSIST_FAILED".to_string()
            ),
            persist_failure.clone(),
            persist_failure
        ],
        "the denial, stage 4 in the handler, stage 4 at the end of the connection"
    );
    assert_eq!(denials(&state), trigger_denial("AUDIT_PERSIST_FAILED"));
}

/// If the chain on disk cannot be merged, a release gives 503 `AuditFailure` before anything else:
/// no intent, no record of the kill switch, and no switching. The cause of the merge is in one line
/// at the output of the daemon.
///
/// The handler itself does not stop the daemon. That does the save at the end of the SAME request,
/// which fails in the same way and books a `GATEWAY_AUDIT_FAILURE`.
#[test]
fn admin_kill_switch_release_fails_closed_when_chain_not_mergeable() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::write(&state.audit_path, b"[not json").expect("test: foreign chain");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit chain merge did not complete");
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
    assert!(
        state.shutdown.is_triggered(),
        "stop by the save at the end of the connection"
    );
    assert!(
        !state
            .admin
            .state_dir
            .join(crate::kill_switch::INTENT_FILE)
            .exists(),
        "no intent"
    );
    assert!(!state.kill_switch.is_active());
    assert_eq!(
        record_codes(&state),
        [(
            "GATEWAY_AUDIT_FAILURE".to_string(),
            "AUDIT_PERSIST_FAILED".to_string()
        )],
        "no record of the kill switch, one record of stage 4"
    );
}

/// The anchor of the reloader only moves FORWARD, since it protects against a state played back: at
/// 1 the seq 0 is ignored, 1 takes over the state, and 2 moves it on.
#[test]
fn kill_switch_reloader_acknowledge_moves_only_forward() {
    let reloader = KillSwitchReloader::inert_for_test();
    let snapshot = |r: &KillSwitchReloader| r.anchor_for_test();
    assert_eq!(snapshot(&reloader), (0, Some(false)));
    reloader.begin_own_toggle().acknowledge(1, true);
    assert_eq!(snapshot(&reloader), (1, Some(true)));
    reloader.begin_own_toggle().acknowledge(0, false);
    assert_eq!(
        snapshot(&reloader),
        (1, Some(true)),
        "an older state is never accepted"
    );
    reloader.begin_own_toggle().acknowledge(1, false);
    assert_eq!(
        snapshot(&reloader),
        (1, Some(false)),
        "the limit: an equal seq takes the state over"
    );
    reloader.begin_own_toggle().acknowledge(2, true);
    assert_eq!(snapshot(&reloader), (2, Some(true)));
}

/// Switching through the daemon is NOT booked as a change of the file by someone else: the anchor
/// of the reloader moves on under the same lock as the writing of the signed file, so the next
/// reload says `Unchanged`.
///
/// ⛔ LIMIT: the cell only sees whether the anchor moves on at all. A second thread that gets the
/// mutex between the file and the anchor cannot be forced here. The type prevents that: only
/// `check_and_reload` and `OwnToggleGuard::acknowledge` set the anchor, each under the mutex.
#[test]
fn own_toggle_leaves_no_file_reload_trace() {
    let state = Arc::new(admin_proxy_state());
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        200,
        "the path is right: the toggle must have gone through, body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(
        state.kill_switch.is_active(),
        "the path is right: the switch is on"
    );
    // As every request after it does.
    reload_kill_switch(&state);
    let reloads: Vec<String> = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| r.reason_code.clone())
        .collect();
    assert!(
        reloads.is_empty(),
        "the own toggle must not show as a change of the file: {reloads:?}"
    );
}

/// With the intent of an earlier operation that was interrupted the daemon cannot book that the
/// switch goes on, since only the CLI recovers it. The switch is ON all the same, the denial names
/// the account (`KILL_SWITCH_BLOCKED`), and the daemon stops (stage 4 of I-3): 503 `AuditFailure`
/// with the sentence "not recorded". The intent and the state on disk do not change.
#[test]
fn admin_kill_switch_trigger_with_a_pending_intent_forces_active_and_stops() {
    let state = Arc::new(admin_proxy_state());
    let intent_path = state.admin.state_dir.join(crate::kill_switch::INTENT_FILE);
    std::fs::write(&intent_path, b"{\"op\":\"kill-switch\"}").expect("test: intent");
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "kill-switch not recorded");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(
        state.kill_switch.is_active(),
        "the switch is on although nothing is booked"
    );
    assert_eq!(
        std::fs::read(&intent_path).unwrap(),
        b"{\"op\":\"kill-switch\"}"
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    assert_eq!(
        record_codes(&state),
        [
            (
                "PROXY_REQUEST_DENY".to_string(),
                "KILL_SWITCH_BLOCKED".to_string()
            ),
            (
                "GATEWAY_AUDIT_FAILURE".to_string(),
                "KILL_SWITCH_STATE_PERSIST_FAILED".to_string()
            )
        ]
    );
    assert_eq!(denials(&state), trigger_denial("KILL_SWITCH_BLOCKED"));
}

/// With the intent of an earlier operation that was interrupted the daemon refuses a release (409
/// `KillSwitchBlocked` with a record), since only the CLI recovers it; the answer names the command
/// that does. The intent, the switch and the state stay as they are, and the daemon goes on.
#[test]
fn admin_kill_switch_release_refuses_while_an_intent_is_pending() {
    let state = Arc::new(admin_proxy_state());
    let intent_path = state.admin.state_dir.join(crate::kill_switch::INTENT_FILE);
    std::fs::write(&intent_path, b"{\"op\":\"kill-switch\"}").expect("test: intent");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(
        &state,
        "/admin/kill-switch/release",
        &[("Authorization", bearer.as_str())],
    );
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "KillSwitchBlocked");
    assert_eq!(
        resp.json()["detail"],
        "a pending kill-switch operation awaits recovery - the next 'gateway kill-switch' \
         command that asks for the passphrase recovers it"
    );
    assert!(!state.kill_switch.is_active());
    assert!(!state.shutdown.is_triggered(), "no stop");
    assert_eq!(
        std::fs::read(&intent_path).unwrap(),
        b"{\"op\":\"kill-switch\"}"
    );
    assert_eq!(verified_ks_state(&state, 0), (false, 0));
    assert_eq!(
        record_codes(&state),
        [(
            "PROXY_REQUEST_DENY".to_string(),
            "KILL_SWITCH_BLOCKED".to_string()
        )]
    );
}

/// If the CLI has switched on and the daemon has not merged that yet, so that the records and the
/// signed state with seq 1 are only on disk, the daemon reads it BEFORE its own switching and takes
/// seq 2 and not 1 again.
#[test]
fn admin_kill_switch_trigger_after_cli_toggle_continues_the_seq() {
    let state = Arc::new(admin_proxy_state());
    {
        let mut cli = KeyedChain::new(&DAEMON_AUDIT_KEY);
        cli.append(&admin_test_event(EventKind::KillSwitchArmed, ""))
            .expect("test: append");
        cli.append(&admin_test_event(
            EventKind::KillSwitchTriggered,
            "ks_seq=1",
        ))
        .expect("test: append");
        cli.save_to_file(&state.audit_path).expect("test: save");
        crate::kill_switch::save_signed_state(
            &state
                .admin
                .state_dir
                .join(crate::cli_util::KILL_SWITCH_FILE),
            &state
                .admin
                .state_dir
                .join(crate::cli_util::KILL_SWITCH_SIG_FILE),
            true,
            1,
            &admin_signing_key(),
        )
        .expect("test: signed state");
    }
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "the memory does not know the toggle of the CLI"
    );
    let resp = admin_post(&state, "/admin/kill-switch/trigger", &[]);
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.json()["body"]["ks_seq"],
        2,
        "{}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(verified_ks_state(&state, 2), (true, 2));
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED",
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED"
        ]
    );
    assert_eq!(audit.records()[3].detail, "ks_seq=2");
}
