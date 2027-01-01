//! The stop of the daemon by `gateway.shutdown`, as module tests: the gate for the UID in the
//! handler with its counterparts, the records of both ends, the whole way over a connection, the
//! stop with the kill switch on, and the simulated attacks S1 to S4. Included via `#[path]` in
//! `proxy_tests.rs` (`mod shutdown`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`;
//! the code of the program is under `super::super::`.

use super::*;

// -- B2: the handler of gateway.shutdown --

// B2.1: the UID of the daemon may stop it.
//   1. The answer is ok with {"shutdown": "initiated"}.
//   2. The ShutdownFlag is set.

#[test]
fn b2_1_same_uid_triggers_shutdown() {
    let state = Arc::new(test_proxy_state());
    let uid = unsafe { libc::getuid() };
    let subject_id = format_peer_uid(uid);

    assert!(!state.shutdown.is_triggered(), "flag must start as false");

    let resp = handle_shutdown(uid, &subject_id, &some_caller(), &state, &state.active());
    let bytes = resp.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(v["status"], "ok", "same UID must yield ok response");
    assert_eq!(v["body"]["shutdown"], "initiated");
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::WireShutdown),
        "ShutdownFlag must carry the wire reason after same-UID shutdown"
    );
}

// The counterpart to B2.1: without gateway.shutdown the flag is not set, so it is `handle_shutdown`
// that sets it.
#[test]
fn b2_1_counterproof_flag_stays_false_without_shutdown() {
    let state = Arc::new(test_proxy_state());
    assert!(
        !state.shutdown.is_triggered(),
        "ShutdownFlag must be false without shutdown request"
    );
}

// B2.2: another UID is denied. Its counterpart is `b2_1_same_uid_triggers_shutdown`.
//   1. The answer is denied with "ShutdownDenied".
//   2. The ShutdownFlag is NOT set.

#[test]
fn b2_2_wrong_uid_denied() {
    let state = Arc::new(test_proxy_state());
    let daemon_uid = unsafe { libc::getuid() };
    // A made-up UID that is never that of the daemon.
    let wrong_uid = if daemon_uid == 0 { 1 } else { 0 };
    let subject_id = format_peer_uid(wrong_uid);

    let resp = handle_shutdown(
        wrong_uid,
        &subject_id,
        &some_caller(),
        &state,
        &state.active(),
    );
    let bytes = resp.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(
        v["status"], "denied",
        "wrong UID must yield denied response"
    );
    assert_eq!(v["reason_code"], "ShutdownDenied");
    assert!(
        !state.shutdown.is_triggered(),
        "ShutdownFlag must NOT be triggered after wrong-UID shutdown"
    );
}

// B2.5: `handle_shutdown` books both ends (I-3).
//   Allowed: GATEWAY_SHUTDOWN_REQUESTED
//   Denied: SHUTDOWN_DENIED

#[test]
fn b2_5_audit_event_on_allow() {
    let state = Arc::new(test_proxy_state());
    let uid = unsafe { libc::getuid() };
    let subject_id = format_peer_uid(uid);

    handle_shutdown(uid, &subject_id, &some_caller(), &state, &state.active());

    let audit = state.audit.lock().unwrap();
    let records = audit.records();
    assert!(
        !records.is_empty(),
        "audit must contain at least one record after shutdown"
    );
    let last = records.last().unwrap();
    assert_eq!(
        last.event_kind, "GATEWAY_SHUTDOWN_REQUESTED",
        "allow path must produce GATEWAY_SHUTDOWN_REQUESTED event"
    );
    assert_eq!(last.action, "gateway.shutdown");
    assert_eq!(last.decision, "allow");
    assert_eq!(last.reason_code, "UID_MATCH");
    assert_eq!(last.subject_id, subject_id);
    assert_eq!(
        last.detail,
        some_caller().behind("shutdown requested via UDS"),
        "the stop needs no passphrase, so its record names the program"
    );
}

#[test]
fn b2_5_audit_event_on_deny() {
    let state = Arc::new(test_proxy_state());
    let daemon_uid = unsafe { libc::getuid() };
    let wrong_uid = if daemon_uid == 0 { 1 } else { 0 };
    let subject_id = format_peer_uid(wrong_uid);

    handle_shutdown(
        wrong_uid,
        &subject_id,
        &some_caller(),
        &state,
        &state.active(),
    );

    let audit = state.audit.lock().unwrap();
    let records = audit.records();
    assert!(
        !records.is_empty(),
        "audit must contain at least one record after denied shutdown"
    );
    let last = records.last().unwrap();
    assert_eq!(
        last.event_kind, "SHUTDOWN_DENIED",
        "deny path must produce SHUTDOWN_DENIED event"
    );
    assert_eq!(last.action, "gateway.shutdown");
    assert_eq!(last.decision, "deny");
    assert_eq!(last.reason_code, "UID_MISMATCH");
    assert_eq!(last.subject_id, subject_id);
    assert_eq!(
        last.detail,
        some_caller().behind("peer UID does not match daemon UID"),
        "the record names the program of the other account"
    );
}

/// Both ends are on disk when the handler returns: the allowed one before the daemon shuts down,
/// the denied one at once.
///
/// ⛔ FIXTURE TRAP: the handler is called directly. Over a connection the cell would see the second
/// save at the end of every request.
#[test]
fn both_outcomes_of_a_shutdown_request_are_on_the_disk_when_it_returns() {
    let daemon_uid = crate::cli_util::process_uid();
    for (uid, kind) in [
        (daemon_uid, "GATEWAY_SHUTDOWN_REQUESTED"),
        (daemon_uid ^ 1, "SHUTDOWN_DENIED"),
    ] {
        let state = test_proxy_state();
        handle_shutdown(
            uid,
            &format_peer_uid(uid),
            &some_caller(),
            &state,
            &state.active(),
        );
        let disk =
            crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                .expect("the chain on the disk loads");
        let kinds: Vec<&str> = disk
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect();
        assert_eq!(kinds, [kind]);
    }
}

/// If the record of a request to stop cannot be appended, the daemon stops with an audit failure as
/// its reason, on the allowed way too: the first reason stays.
///
/// Fixture: in the regime `Stop` the cap refuses the record of a denial; the exempt record of an
/// allowed request is refused only above the largest size, where the record of the failure does not
/// fit any more either. It runs in a thread of its own with a deadline: if this way took the mutex
/// of the chain twice, it would hang.
#[test]
fn a_shutdown_request_that_cannot_be_booked_stops_the_daemon_as_an_audit_failure() {
    use crate::audit::{AuditCapRegime, AUDIT_NORMAL_CAP_BYTES, MAX_AUDIT_FILE_BYTES};
    let daemon_uid = crate::cli_util::process_uid();
    let cases: [(u32, u64, &[&str]); 2] = [
        (
            daemon_uid ^ 1,
            AUDIT_NORMAL_CAP_BYTES,
            &["GATEWAY_AUDIT_FAILURE"],
        ),
        (daemon_uid, MAX_AUDIT_FILE_BYTES + 1, &[]),
    ];
    for (uid, total_bytes, booked) in cases {
        let worker = std::thread::spawn(move || {
            let state = test_proxy_state();
            {
                let mut audit = state.audit.lock().expect("fixture: the chain");
                audit.set_cap_regime(AuditCapRegime::Stop);
                audit.set_total_bytes_for_test(total_bytes);
            }
            handle_shutdown(
                uid,
                &format_peer_uid(uid),
                &some_caller(),
                &state,
                &state.active(),
            );
            let audit = state.audit.lock().expect("the chain");
            let kinds: Vec<String> = audit
                .records()
                .iter()
                .map(|r| r.event_kind.clone())
                .collect();
            (state.shutdown.reason(), kinds)
        });
        let (reason, kinds) = crate::test_support::finished_within(
            worker,
            std::time::Duration::from_secs(60),
            "handle_shutdown",
        );
        assert_eq!(reason, Some(ShutdownReason::AuditFailure), "{total_bytes}");
        assert_eq!(kinds, booked, "{total_bytes}");
    }
}

// The counterpart to B2.5: without `handle_shutdown` there is NO such record.
#[test]
fn b2_5_counterproof_no_audit_without_shutdown() {
    let state = Arc::new(test_proxy_state());
    let audit = state.audit.lock().unwrap();
    let records = audit.records();
    assert!(records.is_empty(), "fresh state must have no audit records");
}

// B2.1 over a connection: the client sends {"action":"gateway.shutdown"} and gets ok. At a
// `UnixStream::pair` the UID of the peer is the own one, so it passes the check.
#[test]
fn b2_1_shutdown_roundtrip_e2e() {
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_with_state(br#"{"action":"gateway.shutdown"}"#, Arc::clone(&state));
    assert_eq!(resp["status"], "ok", "shutdown via wire must succeed");
    assert_eq!(resp["body"]["shutdown"], "initiated");
    assert!(
        state.shutdown.is_triggered(),
        "ShutdownFlag must be triggered after wire shutdown"
    );
}

/// With the kill switch on the daemon accepts the stop over a connection: the kill switch blocks
/// requests, never the stop.
#[test]
fn gateway_shutdown_passes_an_active_kill_switch() {
    let state = Arc::new(s4_order_state("anthropic", true, None));
    state.kill_switch.force_active(true);
    let request = roundtrip_with_state(S4_AI_REQUEST, Arc::clone(&state));
    assert_eq!(
        request["reason_code"], "KillSwitch",
        "fixture: the kill switch denies a request: {request}"
    );

    let resp = roundtrip_with_state(br#"{"action":"gateway.shutdown"}"#, Arc::clone(&state));
    assert_eq!(resp["status"], "ok", "{resp}");
    assert_eq!(resp["body"]["shutdown"], "initiated", "{resp}");
    assert_eq!(state.shutdown.reason(), Some(ShutdownReason::WireShutdown));
}

// -- B2: simulated attacks on gateway.shutdown --
//
// The attacker reaches the socket on this machine but has ANOTHER UID than the daemon, and wants to
// stop it.

// S1: several wrong UIDs. ALL are denied, and the flag is NEVER set.
#[test]
fn attacker_sim_uid_brute_force() {
    let state = Arc::new(test_proxy_state());
    let daemon_uid = unsafe { libc::getuid() };

    // Five UIDs, none of them that of the daemon.
    let fake_uids: Vec<u32> = (0..5)
        .map(|i| {
            let candidate = 60000 + i;
            if candidate == daemon_uid {
                candidate + 100
            } else {
                candidate
            }
        })
        .collect();

    for &uid in &fake_uids {
        assert_ne!(uid, daemon_uid, "test setup: fake UID must differ");
        let subject_id = format_peer_uid(uid);
        let resp = handle_shutdown(uid, &subject_id, &some_caller(), &state, &state.active());
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
        assert_eq!(
            v["status"], "denied",
            "UID {uid} must be denied, got {:?}",
            v["status"]
        );
    }

    assert!(
        !state.shutdown.is_triggered(),
        "ShutdownFlag must NOT be triggered after brute-force with 5 wrong UIDs"
    );

    // The counterpart: the right UID after that is allowed at once.
    let subject_id = format_peer_uid(daemon_uid);
    let resp = handle_shutdown(
        daemon_uid,
        &subject_id,
        &some_caller(),
        &state,
        &state.active(),
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "correct UID after brute-force must succeed"
    );
    assert!(state.shutdown.is_triggered());
}

// S2: more fields in the JSON. deny_unknown_fields refuses EVERY kind: objects, arrays, null,
// numbers and booleans, not only strings. A second field `action` is the case of
// `proxy_schema_tests.rs::fuzz_duplicate_action_keys_consistent`.
#[test]
fn attacker_sim_json_injection_variants() {
    let injections = [
        // A nested object.
        br#"{"action":"gateway.shutdown","__proto__":{"admin":true}}"#.as_slice(),
        // An array.
        br#"{"action":"gateway.shutdown","cmd":["rm","-rf"]}"#.as_slice(),
        // null.
        br#"{"action":"gateway.shutdown","exploit":null}"#.as_slice(),
        // A number.
        br#"{"action":"gateway.shutdown","uid":0}"#.as_slice(),
        // A boolean.
        br#"{"action":"gateway.shutdown","force":true}"#.as_slice(),
        // An empty name.
        br#"{"action":"gateway.shutdown","":"empty-key"}"#.as_slice(),
    ];

    for (i, payload) in injections.iter().enumerate() {
        let result = crate::proxy_schema::parse_request(payload);
        assert!(
            result.is_err(),
            "injection variant {i} must be rejected: {:?}",
            std::str::from_utf8(payload).unwrap_or("(invalid utf8)")
        );
    }
}

// S3: other spellings of the action. Only the exact string counts: no prefix, suffix, upper case,
// look-alike character or white space gets past the check.
#[test]
fn attacker_sim_action_string_manipulation() {
    let manipulations: &[&[u8]] = &[
        // Something behind it.
        b"{\"action\":\"gateway.shutdown.admin\"}",
        // A space at the end.
        b"{\"action\":\"gateway.shutdown \"}",
        // A space at the beginning.
        b"{\"action\":\" gateway.shutdown\"}",
        // Upper case.
        b"{\"action\":\"Gateway.Shutdown\"}",
        b"{\"action\":\"GATEWAY.SHUTDOWN\"}",
        b"{\"action\":\"gateway.SHUTDOWN\"}",
        // A null byte, an attempt to end the string.
        b"{\"action\":\"gateway.shutdown\\u0000\"}",
        // A look-alike character: the full-width full stop (U+FF0E).
        "{\"action\":\"gateway\u{FF0E}shutdown\"}".as_bytes(),
        // A colon instead of the dot.
        b"{\"action\":\"gateway:shutdown\"}",
        // An empty string.
        b"{\"action\":\"\"}",
    ];

    for (i, payload) in manipulations.iter().enumerate() {
        let result = crate::proxy_schema::parse_request(payload);
        if let Ok(crate::proxy_schema::ParsedRequest::Shutdown) = result {
            panic!(
                "manipulation {i} must NOT parse as Shutdown: {}",
                std::str::from_utf8(payload).unwrap_or("(invalid)")
            );
        }
    }
}

// S4: the reason is not overwritten. After a stop over the socket (WireShutdown) a later failure of
// the audit or a signal sets nothing; the first reason stays.
#[test]
fn attacker_sim_reason_not_overwritable() {
    let flag = ShutdownFlag::new();

    // The first reason: WireShutdown.
    flag.trigger(ShutdownReason::WireShutdown);
    assert_eq!(flag.reason(), Some(ShutdownReason::WireShutdown));

    // An attempt to overwrite it: AuditFailure.
    flag.trigger(ShutdownReason::AuditFailure);
    assert_eq!(
        flag.reason(),
        Some(ShutdownReason::WireShutdown),
        "first reason must be preserved — a later trigger sets nothing"
    );

    // Signal cannot overwrite it either.
    flag.trigger(ShutdownReason::Signal);
    assert_eq!(
        flag.reason(),
        Some(ShutdownReason::WireShutdown),
        "a later Signal must not overwrite the existing reason"
    );
}
