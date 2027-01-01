//! Reloading the kill switch before a decision, as module tests: a state played back against the
//! chain, the pivot after a rotation, a chain in memory that is behind the disk (S6), the lock and
//! the merge, and the order of the mutex and the flock. Included via `#[path]` in `proxy_tests.rs`
//! (`mod ks_reload`).
//! ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

/// For the cells about `ADV-2-B2` (INVARIANTS I-5): the reloader stands at `anchor`, the chain has
/// KILL_SWITCH_TRIGGERED with `chain_ks_seq`, and the file of the state is validly signed with
/// (`file_active`, `file_seq`).
///
/// ⚠ Fixture trap: the mock provider answers 200, so `status == "ok"` means that the kill switch
/// had NO effect. The caller MUST keep the TempDir, or both files are gone before the reload.
#[cfg(feature = "mock-connector")]
fn ks_replay_fixture(
    file_active: bool,
    file_seq: u64,
    chain_ks_seq: u64,
    anchor: u64,
) -> (ProxyState, tempfile::TempDir) {
    let dir = crate::test_support::tempdir().expect("ks replay fixture: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    crate::kill_switch::save_signed_state(&json, &sig, file_active, file_seq, &sk)
        .expect("ks replay fixture: signed state");
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), anchor, false);
    let detail = format!("ks_seq={chain_ks_seq}");
    {
        let mut audit = state.audit.lock().expect("ks replay fixture: audit lock");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::KillSwitchTriggered,
                policy_hash: "mock_hash",
                subject_id: "u_admin",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("ks replay fixture: append");
    }
    (state, dir)
}

#[cfg(feature = "mock-connector")]
fn ks_replay_request() -> AiProxyRequest {
    AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .expect("ks replay: request parse")
}

/// Way B of `ADV-2-B2` (INVARIANTS I-5): the file is the same as the state in memory (seq and
/// active), but the chain has a younger switching by the operator.
#[cfg(feature = "mock-connector")]
#[test]
fn ks_replay_same_seq_must_not_keep_switch_off() {
    let (state, _dir) = ks_replay_fixture(false, 1, 2, 1);
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert!(
        state.kill_switch.is_active(),
        "ADV-2-B2 way B: the chain has ks_seq=2 (TRIGGERED), the file was put back to seq=1/OFF: \
         the kill switch of the operator MUST take effect. response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "ADV-2-B2 way B: the request must not go through. response: {v}"
    );
}

/// `ADV-2-B2` (6) (INVARIANTS I-5): a LEGITIMATE switching must go on working. A file with a higher
/// seq than the chain means that the operator has switched and the chain does not have it yet. In
/// the daemon this remains when the merge before the verdict could not bring the chain up to the
/// state on disk.
#[cfg(feature = "mock-connector")]
#[test]
fn ks_toggle_ahead_of_chain_must_stay_effective() {
    // The file: seq=3, OFF, just switched. The chain: ks_seq=2, TRIGGERED.
    // ⚠ Fixture trap: `active` MUST differ between file and chain. The seq alone decides here, and
    // a check that compared only `active` would authorize two equal ones without looking at the
    // seq.
    let (state, _dir) = ks_replay_fixture(false, 3, 2, 1);
    let _resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    // ⚠ Fixture trap: `is_active()` alone does not say WHY. The cause is in the reason_code:
    // FILE_ACTIVATED or FILE_DEACTIVATED if the state of the file was taken over, FAIL_CLOSED if it
    // was refused.
    let reasons: Vec<String> = {
        let audit = state.audit.lock().expect("test: audit lock");
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
            .map(|r| r.reason_code.clone())
            .collect()
    };
    assert!(
        reasons.iter().any(|r| r == "FILE_DEACTIVATED"),
        "ADV-2-B2 (6): the toggle of the operator that is not merged yet MUST BE TAKEN OVER \
         (FILE_DEACTIVATED), not blocked fail-closed. reasons: {reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "ADV-2-B2 (6): no fail-closed for a legitimate toggle ahead of the chain. reasons: \
         {reasons:?}"
    );
    assert!(
        !state.kill_switch.is_active(),
        "the effect: the state that the operator switched to (OFF) MUST be taken over"
    );
}

/// `ADV-2-B2` (4) (INVARIANTS I-5): a chain that gives no answer authorizes nothing. `Unreadable`
/// carries the cause: a failed merge, or a corrupted detail in a record of the kill switch or in a
/// pivot. A valid pivot is no such case (`reload_after_rotation_authorizes_pivot_state`).
#[test]
fn ks_unreadable_chain_must_fail_closed() {
    let dir = crate::test_support::tempdir().expect("test: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    kill_switch::save_signed_state(&json, &sig, false, 1, &sk).expect("test: signed state");
    let ks = KillSwitch::new();
    let reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);
    let outcome = reloader.check_and_reload(
        &ks,
        ChainKsState::Unreadable("test: chain not readable".to_string()),
    );
    assert!(
        matches!(outcome, ReloadOutcome::FailClosed(_)),
        "ADV-2-B2 (4): an unreadable chain must authorize no state, got {outcome:?}"
    );
    assert!(
        ks.is_active(),
        "ADV-2-B2 (4): an unreadable chain MUST trigger deny-all"
    );
}

/// For the cells about `ADV-2-B2` after a rotation: the live chain begins with a pivot (record 0,
/// whose detail is the snapshot), the file of the state is validly signed with (`file_active`,
/// `file_seq`), and the reloader stands at `anchor` with `file_active`, as after a start.
///
/// ⚠ As in `ks_replay_fixture`: the mock answers 200, so `status == "ok"` means that the kill
/// switch had NO effect, and the caller keeps the TempDir.
#[cfg(feature = "mock-connector")]
fn pivot_chain_fixture(
    pivot_detail: &str,
    file_active: bool,
    file_seq: u64,
    anchor: u64,
) -> (ProxyState, tempfile::TempDir) {
    let dir = crate::test_support::tempdir().expect("pivot fixture: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    crate::kill_switch::save_signed_state(&json, &sig, file_active, file_seq, &sk)
        .expect("pivot fixture: signed state");
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), anchor, file_active);
    {
        let mut audit = state.audit.lock().expect("pivot fixture: audit lock");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::AuditRotationPivot,
                policy_hash: "none",
                subject_id: "system",
                action: "audit-rotation",
                decision: AuditDecision::None,
                reason_code: AuditReason::AuditRotationCap,
                detail: pivot_detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("pivot fixture: append");
    }
    (state, dir)
}

/// The `reason_code` and `detail` of every record `KILL_SWITCH_RELOAD` in the chain.
#[cfg(feature = "mock-connector")]
fn ks_reload_records(state: &ProxyState) -> Vec<(String, String)> {
    let audit = state.audit.lock().expect("test: audit lock");
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| (r.reason_code.clone(), r.detail.clone()))
        .collect()
}

/// After a rotation the pivot has the state authorized last, and a file that matches it is
/// authorized: the request passes, NOTHING fails closed, and there is NO record of a reload.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_after_rotation_authorizes_pivot_state() {
    let (state, _dir) = pivot_chain_fixture(
        "archive=a.json;records=568;prev=ff;ks_seq=30;ss_counter=1;run_active=false;started_seq=555;policy_hash=none;ks_active=false;ks_reset=none",
        false,
        30,
        30,
    );
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "the pivot authorizes the matching state: {v}"
    );
    assert!(
        !state.kill_switch.is_active(),
        "no fail-closed after a rotation the chain accounts for"
    );
    let reloads = ks_reload_records(&state);
    assert!(
        reloads.is_empty(),
        "no reload record: the file matches the chain; got {reloads:?}"
    );
}

/// A state played back across the pivot: the chain (its pivot) says ON at seq 30, the file claims
/// OFF at the same seq. That is not authorized, so the kill switch is on (fail-closed). A rotation
/// does not weaken `ADV-2-B2`.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_after_rotation_rejects_replayed_state() {
    let (state, _dir) = pivot_chain_fixture(
        "archive=a.json;records=568;prev=ff;ks_seq=30;ss_counter=1;run_active=false;started_seq=555;policy_hash=none;ks_active=true;ks_reset=none",
        false,
        30,
        30,
    );
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_ne!(
        v["status"], "ok",
        "a replayed OFF against a pivot that says ON must not pass: {v}"
    );
    assert!(
        state.kill_switch.is_active(),
        "the chain (pivot) says ON — the switch MUST be effective"
    );
    let reloads = ks_reload_records(&state);
    assert_eq!(
        reloads.len(),
        1,
        "exactly one fail-closed reload: {reloads:?}"
    );
    assert_eq!(reloads[0].0, "FAIL_CLOSED");
}

/// A pivot without the segments `ks_active` and `ks_reset` breaks the format: nothing is authorized
/// (fail-closed), and the detail in the audit names this CAUSE and not a state played back ("not
/// authorized"), so the operator sees what to do.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_after_old_pivot_stays_fail_closed_and_names_the_cause() {
    let old_pivot = "archive=a.json;records=568;prev=ff;ks_seq=30;ss_counter=1;run_active=false;started_seq=555;policy_hash=none";
    let (state, _dir) = pivot_chain_fixture(old_pivot, false, 30, 30);
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_ne!(
        v["status"], "ok",
        "old pivot: state not derivable ⟹ deny: {v}"
    );
    assert!(state.kill_switch.is_active(), "old pivot: deny-all");
    assert_eq!(
        ks_reload_records(&state),
        [(
            "FAIL_CLOSED".to_string(),
            format!(
                "fail-closed: kill-switch chain state unreadable (verification failed: rotation \
                 pivot record has malformed anchor snapshot in detail: {old_pivot:?}): file claims seq=30 \
                 active=false"
            )
        )],
        "exactly one fail-closed reload, no replay claim for a merely underivable chain"
    );
}

/// In the regime `rotate`, the default (I-41), the running daemon rotates at the cap, and the new
/// pivot carries the state of the kill switch on. So the next reload authorizes the unchanged file,
/// and the daemon goes on: a rotation is how a flood of records is meant to be handled, and it
/// stops nothing.
#[cfg(feature = "mock-connector")]
#[test]
fn in_process_rotation_keeps_the_kill_switch_state() {
    let dir = crate::test_support::tempdir().expect("in-process: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    crate::kill_switch::save_signed_state(&json, &sig, false, 2, &sk)
        .expect("in-process: signed state");
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 2, false);
    let archive_dir = dir.path().join("audit-archive");
    {
        let mut audit = state.audit.lock().expect("in-process: audit lock");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::KillSwitchReleased,
                policy_hash: "mock_hash",
                subject_id: "u_admin",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "ks_seq=2",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("in-process: seed");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    // This record goes above the cap and rotates the chain: after it the memory has the pivot and
    // the denial.
    audit_proxy_deny(&state, "u_seed", AuditReason::InvalidJson, "cap probe");
    {
        let audit = state.audit.lock().expect("in-process: audit lock");
        assert_eq!(
            audit.records()[0].event_kind,
            "AUDIT_ROTATION_PIVOT",
            "fixture: the rotation MUST have taken place"
        );
    }

    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "after the in-process rotation the pivot carries the state — no deny: {v}"
    );
    assert!(
        !state.kill_switch.is_active(),
        "the auto-rotation must not lock the daemon"
    );
    let reloads = ks_reload_records(&state);
    assert!(
        reloads.is_empty(),
        "no fail-closed reload after the auto-rotation: {reloads:?}"
    );
}

/// A pivot that the daemon has written itself also refuses a state played back: the chain has
/// TRIGGERED, the rotation writes a pivot with `ks_active=true`, and a file that claims OFF at the
/// same seq is NOT authorized after it either (fail-closed), so the kill switch is on.
///
/// The counterpart is `in_process_rotation_keeps_the_kill_switch_state`: the same steps, but there
/// the chain and the file agree.
#[cfg(feature = "mock-connector")]
#[test]
fn in_process_rotation_keeps_the_replay_defense() {
    let dir = crate::test_support::tempdir().expect("in-process replay: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[14u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    // The file claims OFF at seq 2, the chain says ON at seq 2.
    crate::kill_switch::save_signed_state(&json, &sig, false, 2, &sk)
        .expect("in-process replay: signed state");
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);
    let archive_dir = dir.path().join("audit-archive");
    {
        let mut audit = state.audit.lock().expect("in-process replay: audit lock");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::KillSwitchTriggered,
                policy_hash: "mock_hash",
                subject_id: "u_admin",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "ks_seq=2",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("in-process replay: seed");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    audit_proxy_deny(&state, "u_seed", AuditReason::InvalidJson, "cap probe");
    {
        let audit = state.audit.lock().expect("in-process replay: audit lock");
        assert_eq!(
            audit.records()[0].event_kind,
            "AUDIT_ROTATION_PIVOT",
            "fixture: the rotation MUST have taken place"
        );
    }

    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_ne!(
        v["status"], "ok",
        "the produced pivot says ON — a replayed OFF must not pass: {v}"
    );
    assert!(
        state.kill_switch.is_active(),
        "the chain (produced pivot) says ON — the switch MUST be effective"
    );
    assert_eq!(
        ks_reload_records(&state),
        [(
            "FAIL_CLOSED".to_string(),
            "fail-closed: kill-switch state not authorized by audit chain: file claims seq=2 \
             active=false"
                .to_string()
        )],
        "exactly one fail-closed reload: a contradicting state is a replay claim"
    );
}

/// Way A of `ADV-2-B2` (INVARIANTS I-5): the file has a higher seq than the reloader but
/// contradicts the chain, which has TRIGGERED at the same seq.
#[cfg(feature = "mock-connector")]
#[test]
fn ks_replay_higher_seq_must_not_cancel_switch() {
    let (state, _dir) = ks_replay_fixture(false, 2, 2, 1);
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert!(
        state.kill_switch.is_active(),
        "ADV-2-B2 way A: the chain has ks_seq=2 (TRIGGERED), the file claims seq=2/OFF: the kill \
         switch of the operator MUST take effect. response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "ADV-2-B2 way A: the request must not go through. response: {v}"
    );
}

/// S6, the case of an EQUAL seq (`ADV-2-B2`, INVARIANTS I-5): the merge before the verdict must
/// bring the chain in memory up to the state on disk.
///
/// The operator has switched the kill switch on (`ks_seq=2` is on DISK), but the memory of the
/// daemon only knows the state before (`ks_seq=1`, RELEASED), since the daemon saves only at the
/// END of a request. In this window an attacker of stage (b) puts back the earlier state, which the
/// operator signed THEMSELVES.
///
/// Without the merge `chain_authorizes` would compare equal with equal and authorize it, and
/// `check_and_reload` would report `Unchanged`: no `force_active` and no record. The kill switch
/// would NEVER reach the daemon, and there would be NO trace.
///
/// ⚠ FIXTURE TRAP 1: the younger chain MUST come through the FILE and not through the memory. In
/// `ks_replay_same_seq_must_not_keep_switch_off` the memory gets it DIRECTLY, so it is never behind
/// the disk, and that cell passes without the merge. For the second writer see
/// `persist_audit_merge_err_over_max_double_fault_stops_without_trace` as well.
///
/// ⚠ FIXTURE TRAP 2: `active` MUST be the same in the file and in the memory (both `false`). If it
/// differed, the state would be refused without the merge as well.
///
/// ⚠ FIXTURE TRAP 3: the second writer has the key of the daemon (`DAEMON_AUDIT_KEY`). A chain with
/// records under different keys does not verify.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_stale_chain_must_not_authorize_replayed_state() {
    let dir = crate::test_support::tempdir().expect("s6: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let audit_path = dir.path().join("audit.json");

    // (1) What the daemon knows: the kill switch is OFF at ks_seq=1.
    let mut store = KeyedChain::new(&DAEMON_AUDIT_KEY);
    store
        .append(&s6_ks_event(EventKind::KillSwitchReleased, "ks_seq=1"))
        .expect("s6: store append");
    store.save_to_file(&audit_path).expect("s6: store save");

    // (2) The operator switches it on: the CLI writes ONLY to disk.
    {
        let mut cli =
            AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY)).expect("s6: cli load");
        cli.append(&s6_ks_event(EventKind::KillSwitchTriggered, "ks_seq=2"))
            .expect("s6: cli append");
        cli.save_to_file(&audit_path).expect("s6: cli save");
    }

    // The fixture checks itself: memory and disk differ in exactly this.
    assert_eq!(
        kill_switch::last_kill_switch_state(&store).expect("s6: store chain"),
        Some((1, false)),
        "fixture: the store MUST have the OLD state"
    );
    let on_disk = KeyedChain::load_without_tail_anchor(&audit_path, &DAEMON_AUDIT_KEY)
        .expect("s6: disk load");
    assert_eq!(
        kill_switch::last_kill_switch_state(&on_disk).expect("s6: disk chain"),
        Some((2, true)),
        "fixture: the FILE MUST have the kill switch of the operator"
    );

    // (3) The attack: the earlier state, signed by the operator, goes back to disk. This needs
    //     neither a key nor the passphrase.
    kill_switch::save_signed_state(&json, &sig, false, 1, &sk).expect("s6: replay state");

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = audit_path.clone();
    state.audit = Mutex::new(store);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);

    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();

    // The kill switch of the operator MUST take effect.
    assert!(
        state.kill_switch.is_active(),
        "S6: the chain on the disk has ks_seq=2 (TRIGGERED); a state put back to seq=1/OFF must \
         NOT release the kill switch only because the store of the daemon has not merged the \
         toggle yet. response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "S6: the request must not go through. response: {v}"
    );

    // The refused attack MUST leave a trace (THREAT_MODEL §0, point 2); the outcome `Unchanged`
    // would write nothing at all.
    let reasons: Vec<String> = {
        let audit = state.audit.lock().expect("s6: audit lock");
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
            .map(|r| r.reason_code.clone())
            .collect()
    };
    assert!(
        reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "S6: the defence MUST be in the audit as FAIL_CLOSED: without a trace the operator would \
         not see the attempt. reasons: {reasons:?}"
    );
}

/// The attack of `s6_stale_chain_must_not_authorize_replayed_state` with a lock that cannot be
/// opened: the merge does not complete, and the verdict is fail-closed. So the state played back
/// does not lift the kill switch, and the request does not pass. The save at its end merges without
/// the lock: the disk keeps the kill switch of the operator, and a second request does not pass
/// either.
///
/// ⛔ FIXTURE TRAP: as in that cell, the younger chain comes through the FILE, the file and the
/// memory both have `active=false`, and both writers have the key of the daemon. Besides, the path
/// of the lock is a directory.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_stale_chain_with_an_unopenable_lock_must_not_authorize_replayed_state() {
    let dir = crate::test_support::tempdir().expect("s6: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let audit_path = dir.path().join("audit.json");

    let mut store = KeyedChain::new(&DAEMON_AUDIT_KEY);
    store
        .append(&s6_ks_event(EventKind::KillSwitchReleased, "ks_seq=1"))
        .expect("s6: store append");
    store.save_to_file(&audit_path).expect("s6: store save");
    {
        let mut cli =
            AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY)).expect("s6: cli load");
        cli.append(&s6_ks_event(EventKind::KillSwitchTriggered, "ks_seq=2"))
            .expect("s6: cli append");
        cli.save_to_file(&audit_path).expect("s6: cli save");
    }
    assert_eq!(
        kill_switch::last_kill_switch_state(&store).expect("s6: store chain"),
        Some((1, false)),
        "fixture: the store carries the old state"
    );
    let on_disk = KeyedChain::load_without_tail_anchor(&audit_path, &DAEMON_AUDIT_KEY)
        .expect("s6: disk load");
    assert_eq!(
        kill_switch::last_kill_switch_state(&on_disk).expect("s6: disk chain"),
        Some((2, true)),
        "fixture: the file carries the operator's kill switch"
    );
    kill_switch::save_signed_state(&json, &sig, false, 1, &sk).expect("s6: replay state");
    std::fs::create_dir(audit_path.with_extension("json.lock"))
        .expect("s6: lock path as directory");

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = audit_path.clone();
    state.audit = Mutex::new(store);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);

    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();

    assert!(
        state.kill_switch.is_active(),
        "the replayed state must not lift the kill switch while the merge cannot run. \
         response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "the request must not pass. response: {v}"
    );
    let reasons = s6_reload_reasons(&state);
    assert!(
        reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "the refusal is booked as FAIL_CLOSED. reasons: {reasons:?}"
    );
    let on_disk = KeyedChain::load_without_tail_anchor(&audit_path, &DAEMON_AUDIT_KEY)
        .expect("s6: disk load after the first request");
    assert_eq!(
        kill_switch::last_kill_switch_state(&on_disk)
            .expect("s6: disk chain after the first request"),
        Some((2, true)),
        "the persist of the first request keeps the operator's kill switch on disk"
    );

    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert!(
        state.kill_switch.is_active(),
        "the second request must not lift the kill switch either. response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "the second request must not pass. response: {v}"
    );
}

/// With a lock that cannot be opened the daemon refuses only the first request after a foreign
/// record: the save at its end merges without the lock, the disk keeps the foreign record, and the
/// next request passes.
///
/// ⛔ FIXTURE TRAP: the foreign record does not switch the kill switch; the file and the chain both
/// have `active=false` with `ks_seq=1`. The path of the lock is a directory.
#[cfg(feature = "mock-connector")]
#[test]
fn an_unopenable_lock_refuses_only_the_first_request_after_a_foreign_record() {
    let dir = crate::test_support::tempdir().expect("s6: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let audit_path = dir.path().join("audit.json");

    let mut store = KeyedChain::new(&DAEMON_AUDIT_KEY);
    store
        .append(&s6_ks_event(EventKind::KillSwitchReleased, "ks_seq=1"))
        .expect("s6: store append");
    store.save_to_file(&audit_path).expect("s6: store save");
    {
        let mut cli =
            AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY)).expect("s6: cli load");
        cli.append(&s6_ks_event(EventKind::KillSwitchArmed, "foreign"))
            .expect("s6: cli append");
        cli.save_to_file(&audit_path).expect("s6: cli save");
    }
    assert!(
        store.merge_required(&audit_path),
        "fixture: the foreign record is due for a merge"
    );
    kill_switch::save_signed_state(&json, &sig, false, 1, &sk).expect("s6: state");
    std::fs::create_dir(audit_path.with_extension("json.lock"))
        .expect("s6: lock path as directory");

    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.audit_path = audit_path.clone();
    state.audit = Mutex::new(store);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);

    let first = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&first.to_bytes()).unwrap();
    assert_ne!(
        v["status"], "ok",
        "the first request after the foreign record is refused. response: {v}"
    );
    let on_disk = AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("s6: disk load after the first request");
    assert!(
        on_disk
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_ARMED"),
        "the persist of the first request keeps the foreign record on disk"
    );

    let second = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&second.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok", "the next request passes. response: {v}");
    assert!(
        !state.kill_switch.is_active(),
        "the kill switch is off again"
    );
}

/// The chain in memory behind the disk (S6): the memory of the daemon knows the chain up to
/// `store_events`, and the FILE has `disk_extra` besides, as the CLI writes it, directly into the
/// file under the flock. The running daemon learns of it only when it merges.
///
/// ⚠ Fixture trap 1: the further events must go into the FILE through a SECOND chain; an `append`
/// to `state.audit` would not make memory and disk differ.
/// ⚠ Fixture trap 2: the mock provider answers 200, so `status == "ok"` means that the kill switch
/// had NO effect.
/// ⚠ Fixture trap 3: both chains have the key of the daemon (`DAEMON_AUDIT_KEY`), or the second one
/// could not load the file of the first.
#[cfg(feature = "mock-connector")]
fn s6_fixture(
    store_events: &[(EventKind, u64)],
    disk_extra: &[(EventKind, u64)],
    file_active: bool,
    file_seq: u64,
    anchor_seq: u64,
    anchor_active: bool,
) -> (ProxyState, tempfile::TempDir) {
    ks_files_on(
        mock_proxy_state(MockMode::Ok, 200),
        store_events,
        disk_extra,
        file_active,
        file_seq,
        anchor_seq,
        anchor_active,
    )
}

/// The `reason_code` of every record `KILL_SWITCH_RELOAD`. ⚠ `is_active()` alone does not say WHY
/// the kill switch is on: both the fail-closed way and a switching that was taken over set it. The
/// CAUSE is in the reason_code.
fn s6_reload_reasons(state: &ProxyState) -> Vec<String> {
    let audit = state.audit.lock().expect("s6: audit lock");
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| r.reason_code.clone())
        .collect()
}

/// `GET /status` names the kill switch as the next decision will apply it, even if another process
/// has changed it in the file: the first query takes it over and books exactly one record, the
/// second one books no other, and the record is on disk after the answer.
///
/// Fixture trap: the memory and the reloader stand at the anchor, the file and the chain one step
/// further, as the CLI writes them.
#[test]
fn status_names_the_kill_switch_a_toggle_from_outside_has_set() {
    for (before, toggle, active, reason) in [
        (
            EventKind::KillSwitchReleased,
            EventKind::KillSwitchTriggered,
            true,
            "FILE_ACTIVATED",
        ),
        (
            EventKind::KillSwitchTriggered,
            EventKind::KillSwitchReleased,
            false,
            "FILE_DEACTIVATED",
        ),
    ] {
        let (state, _dir) = ks_files_on(
            test_proxy_state(),
            &[(before, 1)],
            &[(toggle, 2)],
            active,
            2,
            1,
            !active,
        );
        let state = Arc::new(state);
        assert_eq!(
            state.kill_switch.is_active(),
            !active,
            "fixture: the anchor"
        );

        for query in 1..=2 {
            let b = status_body(&state);
            assert_eq!(b["kill_switch"]["active"], active, "query {query}: {b}");
            assert_eq!(b["kill_switch"]["ks_seq"], 2, "query {query}: {b}");
            assert_eq!(s6_reload_reasons(&state), [reason], "query {query}");
        }
        let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
            .expect("the chain on disk loads");
        let on_disk = disk
            .records()
            .iter()
            .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
            .count();
        assert_eq!(on_disk, 1, "the record of the change is on disk");
    }
}

/// S6, the case of a HIGHER seq in the file, with the same cause.
///
/// The chain on disk has THREE steps, on, off and on again, and the memory of the daemon knows only
/// the first. The attacker puts back the state in between, seq=2 and OFF, which is validly signed.
/// Compared with the memory it is ahead (2 > 1) and would be authorized WITHOUT a further
/// condition; compared with the disk it is a step back (2 < 3).
#[cfg(feature = "mock-connector")]
#[test]
fn s6_stale_chain_must_not_authorize_older_higher_seq_state() {
    let (state, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[
            (EventKind::KillSwitchReleased, 2),
            (EventKind::KillSwitchTriggered, 3),
        ],
        false,
        2,
        1,
        true,
    );
    let resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert!(
        state.kill_switch.is_active(),
        "S6-G2: the chain ends at ks_seq=3 (TRIGGERED); a state put back to seq=2/OFF must NOT \
         release the kill switch. response: {v}"
    );
    assert_ne!(
        v["status"], "ok",
        "S6-G2: the request must not go through. response: {v}"
    );
    let reasons = s6_reload_reasons(&state);
    assert!(
        reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "S6-G2: the defence MUST be in the audit. reasons: {reasons:?}"
    );
}

/// S6 and `ADV-2-B2` (6): the merge must not break a LEGITIMATE switching.
///
/// ⛔ The counterpart of `s6_stale_chain_must_not_authorize_older_higher_seq_state`: the same anchor
/// and the same file. The ONLY difference is how far the chain on disk goes, up to seq=2 instead of
/// seq=3. So it decides alone, and a reload that always refused would fail here.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_merge_must_not_break_legitimate_toggle() {
    let (state, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[(EventKind::KillSwitchReleased, 2)],
        false,
        2,
        1,
        true,
    );
    let _resp = route_request("u_admin", &ks_replay_request(), &state, &state.active());
    let reasons = s6_reload_reasons(&state);
    assert!(
        reasons.iter().any(|r| r == "FILE_DEACTIVATED"),
        "ADV-2-B2 (6): the REAL toggle of the operator MUST be taken over although the store did \
         not know it yet. reasons: {reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "ADV-2-B2 (6): no fail-closed for a legitimate toggle. reasons: {reasons:?}"
    );
    assert!(
        !state.kill_switch.is_active(),
        "ADV-2-B2 (6): the state that the operator switched to (OFF) MUST be in force"
    );
}

/// S6 and `ADV-2-B2` (7), the cost: if nobody else has written, there is NO merge and NO write. The
/// size of the file shows it: a record that is only in memory would be written by a merge as well
/// as by a mere append.
///
/// Without this cell nobody would notice a reload that always merges. It would take the flock at
/// EVERY request and every pulse.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_unchanged_file_must_not_touch_audit_on_reload() {
    let (state, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[],
        true,
        1,
        1,
        true,
    );
    {
        // ⚠ On purpose NO event of the kill switch (the helper only builds the event): the record
        // must not change what the chain says. It is only there because a write that is not allowed
        // would show in it.
        let mut audit = state.audit.lock().expect("s6: audit lock");
        audit
            .append(&s6_ks_event(EventKind::PolicyAllow, "ram-only"))
            .expect("s6: ram append");
    }
    let before = std::fs::metadata(&state.audit_path)
        .expect("s6: metadata before")
        .len();
    reload_kill_switch(&state);
    let after = std::fs::metadata(&state.audit_path)
        .expect("s6: metadata after")
        .len();
    assert_eq!(
        before, after,
        "S6-G4: an unchanged file ⟹ the reload must not touch it (the record in RAM belongs only \
         to the save at the end of the request)"
    );
}

/// S6 and `ADV-2-B2` (4): a chain that cannot be brought up to the disk authorizes NOTHING.
///
/// ⛔ The counterpart of `s6_merge_must_not_break_legitimate_toggle`: the same file and the same
/// anchor, only the chain on disk is destroyed. There the switching is taken over
/// (`FILE_DEACTIVATED`), here it is refused (`FAIL_CLOSED`). So the cause is the failed MERGE:
/// without the branch for its error this cell would end in `FILE_DEACTIVATED`.
///
/// It calls `reload_kill_switch` directly and not `route_request`: with the broken file the save at
/// the end of the request would fail too (stage 4 of I-3), a second error in the same run.
///
/// ⚠ TWO FIXTURE TRAPS: the record must still be booked (a), and the merge must hand its error on
/// (b).
/// (a) `set_rotation_wedged_for_test` does NOT do: a wedged chain also refuses the record
///     `KILL_SWITCH_RELOAD`, on which this cell depends.
/// (b) A last line cut off by a crash does NOT do: `load_from_file` DISCARDS it with a warning and
///     returns `Ok`. Neither do the four kinds of a chain that does not verify: `merge_from_disk`
///     puts such a file aside and returns `Ok`.
///
/// So the file of the audit is replaced by a DIRECTORY: its size differs, so a merge is due, and
/// reading it fails whatever the parser does.
///
/// The cause of the failed merge is in one line at the output of the daemon.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_merge_failure_must_fail_closed() {
    let (built, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[(EventKind::KillSwitchReleased, 2)],
        false,
        2,
        1,
        true,
    );
    let (state, seen) = state_seeing_each_line(|| built);
    std::fs::remove_file(&state.audit_path).expect("s6: remove audit file");
    std::fs::create_dir(&state.audit_path).expect("s6: replace audit with directory");
    // The fixture checks itself: the chain on disk really cannot be read.
    assert!(
        AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY)).is_err(),
        "fixture: the replaced audit file MUST be unreadable"
    );
    reload_kill_switch(&state);
    let reasons = s6_reload_reasons(&state);
    assert!(
        reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "S6-G5: a failed merge means that the chain cannot be measured, and that MUST lead to \
         fail-closed, not to going on with the old state. reasons: {reasons:?}"
    );
    assert!(
        state.kill_switch.is_active(),
        "S6-G5: fail-closed MUST trigger deny-all"
    );
    let details: Vec<String> = state
        .audit
        .lock()
        .expect("fixture: audit lock")
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| r.detail.clone())
        .collect();
    assert_eq!(
        details,
        ["fail-closed: kill-switch chain state unreadable (audit chain merge did not complete): \
          file claims seq=2 active=false"],
        "the record names why the chain authorizes nothing"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
}

/// If the lock cannot be opened, the merge does not complete, which counts as a failed one: the
/// kill switch is on (fail-closed), the record names the reason, and one line the cause. If someone
/// else holds the lock, however, the verdict goes by the chain in memory
/// (`s6_busy_lock_must_not_fail_closed`).
///
/// ⛔ FIXTURE TRAP: the path of the lock is a directory, while the chain on disk is sound; only the
/// lock may fail.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_unopenable_lock_must_fail_closed() {
    let (built, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[(EventKind::KillSwitchReleased, 2)],
        false,
        2,
        1,
        true,
    );
    let (state, seen) = state_seeing_each_line(|| built);
    assert!(
        state
            .audit
            .lock()
            .expect("s6: fixture lock")
            .merge_required(&state.audit_path),
        "fixture: a merge is due"
    );
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("s6: lock path as directory");
    reload_kill_switch(&state);
    let reasons = s6_reload_reasons(&state);
    assert!(
        reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "a lock that cannot be opened fails the merge and must fail closed. \
         reasons: {reasons:?}"
    );
    assert!(state.kill_switch.is_active(), "fail-closed means deny-all");
    let details: Vec<String> = state
        .audit
        .lock()
        .expect("fixture: audit lock")
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .map(|r| r.detail.clone())
        .collect();
    assert_eq!(
        details,
        ["fail-closed: kill-switch chain state unreadable (audit chain merge did not complete): \
          file claims seq=2 active=false"],
        "the record names why the chain authorizes nothing"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// S6: a lock that someone else HOLDS is no error.
///
/// It means that a writer is at work, NOT that the chain cannot be read. If the kill switch went on
/// because of it, every command of the CLI at the same time would block the service. So the verdict
/// goes by the chain in memory, and the next pulse or request catches up.
///
/// ⚠ If the merge waited for the lock instead (without LOCK_NB), this cell would not fail but HANG,
/// since it holds the lock itself.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_busy_lock_must_not_fail_closed() {
    let (state, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[(EventKind::KillSwitchReleased, 2)],
        false,
        2,
        1,
        true,
    );
    let _held = AuditLock::try_acquire(&state.audit_path).expect("s6: hold foreign lock");
    reload_kill_switch(&state);
    let reasons = s6_reload_reasons(&state);
    assert!(
        !reasons.iter().any(|r| r == "FAIL_CLOSED"),
        "S6-G7: a lock that is taken must NOT lead to deny-all. reasons: {reasons:?}"
    );
    assert!(
        !state.kill_switch.is_active(),
        "S6-G7: the state in force goes on: the branch for a toggle ahead of the chain authorizes \
         the state of the file as before the merge"
    );
}

/// S6, the ORDER of the locks (INVARIANTS I-41): the merge of the reload runs UNDER the mutex of
/// the chain, and the flock is taken UNDER that.
///
/// The other way round, first the flock and then the mutex, is forbidden: against `persist_audit`,
/// which takes the mutex first, both could wait for each other for ever.
///
/// How the cell sees it: while it holds the mutex, a reload in the right order does not come to the
/// flock, so the flock MUST be free. In the other order the reload would have taken it and would
/// wait for the mutex.
///
/// ⚠ Fixture trap: without a merge that is DUE the reload would never take a flock, and the cell
/// would show nothing. So someone else has written, and the cell checks that.
/// ⛔ LIMIT: the cell depends on a wait of 200 ms and does not prove the order; it follows from the
/// order of the lines in `reload_kill_switch`.
#[cfg(feature = "mock-connector")]
#[test]
fn s6_reload_takes_store_mutex_before_flock() {
    let (state, _dir) = s6_fixture(
        &[(EventKind::KillSwitchTriggered, 1)],
        &[(EventKind::KillSwitchReleased, 2)],
        false,
        2,
        1,
        true,
    );
    {
        let audit = state.audit.lock().expect("s6-g8: fixture lock");
        assert!(
            audit.merge_required(&state.audit_path),
            "fixture: without a merge that is due the reload never takes a flock, and the cell \
             would measure nothing"
        );
    }
    // ⚠ First look and clean up, THEN judge. A panic inside the scope would skip `drop(guard)`, and
    // the scope would wait for the thread at the mutex: with a real defect the cell would HANG
    // instead of failing.
    let flock_was_free = std::thread::scope(|s| {
        let guard = state.audit.lock().expect("s6-g8: hold store mutex");
        let handle = s.spawn(|| reload_kill_switch(&state));
        std::thread::sleep(Duration::from_millis(200));
        let flock = AuditLock::try_acquire(&state.audit_path);
        let free = flock.is_ok();
        drop(flock);
        drop(guard);
        handle.join().expect("s6-g8: reload thread joins");
        free
    });
    assert!(
        flock_was_free,
        "S6-G8: the reload holds the flock although the mutex of the store is taken ⟹ the order \
         flock→mutex ⟹ a deadlock with persist_audit is possible"
    );
    // ⛔ The reload must have merged. Otherwise it took no flock at all, and the check above would
    // say nothing about the order. After a merge the memory is up to the disk, so nothing is due
    // any more.
    let audit = state.audit.lock().expect("s6-g8: verify lock");
    assert!(
        !audit.merge_required(&state.audit_path),
        "S6-G8: the reload MUST have merged, otherwise this cell measures the order of the locks \
         on a path that never ran"
    );
}
