//! The routes that read the chain, as module tests: `GET /status`, `GET /audit/query` and
//! `GET /admin/audit/fingerprint` with their fields and limits. Besides, how the reading routes
//! fail with a chain that cannot be merged, a lock that cannot be opened, and anchors that cannot
//! be derived. Included via `#[path]` in `proxy_tests.rs` (`mod status`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

/// `GET /status` names the checked state: the policy, the kill switch, the chain and the session.
/// It books NO record, since requests could flood the audit.
#[test]
fn admin_status_answers_200_with_verified_state() {
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_request("GET", "/status", &[], b""),
        Arc::clone(&state),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(
        v["body"]["policy"]["hash"],
        state.active().checked.checked_policy().hash(),
        "{v}"
    );
    assert_eq!(v["body"]["kill_switch"]["active"], false, "{v}");
    assert_eq!(v["body"]["session"]["unlocked"], false, "{v}");
    assert!(v["body"]["audit"]["records"].is_u64(), "{v}");
    assert!(
        state.audit.lock().unwrap().records().is_empty(),
        "a status read must not book a record"
    );
}

/// `GET /audit/query?from=<seq>&limit=<n>` gives the records from `from` on, at most `limit`, and
/// `next` is the seq after them. The query itself books no record.
#[test]
fn admin_audit_query_pages_records_from_seq() {
    let state = Arc::new(test_proxy_state());
    {
        let mut audit = state.audit.lock().unwrap();
        for i in 0..3 {
            audit
                .append(&admin_test_event(
                    EventKind::GatewayStarted,
                    &format!("n{i}"),
                ))
                .expect("test: unexpected audit error");
        }
    }
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_request("GET", "/audit/query?from=1&limit=1", &[], b""),
        Arc::clone(&state),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    let records = v["body"]["records"].as_array().expect("records array");
    assert_eq!(records.len(), 1, "{v}");
    assert_eq!(records[0]["seq"], 1, "{v}");
    assert_eq!(records[0]["detail"], "n1", "{v}");
    assert_eq!(v["body"]["next"], 2, "{v}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        3,
        "a query must not book a record"
    );
}

/// A record that is an anchor of the policy with `policy_hash`, for `anchor_matches`.
fn anchor_event(policy_hash: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind: EventKind::PolicyActivated,
        policy_hash,
        subject_id: "system",
        action: "",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// The body of `GET /audit/query{query}`, which must succeed.
fn audit_query_body(state: &Arc<ProxyState>, query: &str) -> serde_json::Value {
    let path = format!("/audit/query{query}");
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_request("GET", &path, &[], b""),
        Arc::clone(state),
    );
    assert_eq!(
        resp.status,
        200,
        "{query}: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.json()["body"].clone()
}

/// The keys of a JSON object, sorted.
fn sorted_keys(v: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
    keys.sort();
    keys
}

/// `GET /status` has EXACTLY these fields, and every value follows its source:
/// - `anchor_matches` is false without an anchor and with that of another policy, true with the one
///   that matches.
/// - `active` of the kill switch is the state in memory, `ks_seq` that of the last record of the
///   kill switch.
/// - The chain names its number of records, its last seq (`null` if it is empty), the counter of
///   the cap and the normal cap.
/// - `unlocked` says whether there is a lease.
///
/// A call books no record.
#[test]
fn admin_status_fields_follow_their_sources_exactly() {
    let state = Arc::new(test_proxy_state());
    let b = status_body(&state);
    assert_eq!(
        sorted_keys(&b),
        ["audit", "kill_switch", "pid", "policy", "session"],
        "{b}"
    );
    assert_eq!(
        sorted_keys(&b["policy"]),
        [
            "anchor_matches",
            "cap_regime",
            "generation",
            "hash",
            "offline_mode"
        ],
        "{b}"
    );
    assert_eq!(sorted_keys(&b["kill_switch"]), ["active", "ks_seq"], "{b}");
    assert_eq!(
        sorted_keys(&b["audit"]),
        [
            "door_use",
            "last_seq",
            "normal_cap_bytes",
            "records",
            "total_bytes",
            "verified"
        ],
        "{b}"
    );
    assert_eq!(sorted_keys(&b["session"]), ["unlocked"], "{b}");
    assert_eq!(b["pid"], std::process::id(), "{b}");
    assert_eq!(
        b["policy"]["hash"],
        state.active().checked.checked_policy().hash(),
        "{b}"
    );
    assert_eq!(b["policy"]["generation"], 0, "{b}");
    assert_eq!(b["policy"]["offline_mode"], false, "{b}");
    assert_eq!(b["policy"]["cap_regime"], "rotate", "{b}");
    assert_eq!(
        b["policy"]["anchor_matches"], false,
        "empty store: no anchor"
    );
    assert_eq!(b["kill_switch"]["active"], false, "{b}");
    assert_eq!(b["kill_switch"]["ks_seq"], 0, "{b}");
    assert_eq!(b["audit"]["records"], 0, "{b}");
    assert!(b["audit"]["last_seq"].is_null(), "{b}");
    assert_eq!(b["audit"]["verified"], true, "{b}");
    assert_eq!(b["audit"]["total_bytes"], 0, "{b}");
    assert_eq!(b["audit"]["normal_cap_bytes"], 103_809_024u64, "{b}");
    assert_eq!(b["session"]["unlocked"], false, "{b}");

    // The anchor of another policy does not match.
    state
        .audit
        .lock()
        .unwrap()
        .append(&anchor_event("other_hash"))
        .expect("test: append");
    assert_eq!(
        status_body(&state)["policy"]["anchor_matches"],
        false,
        "a foreign anchor"
    );

    assert_eq!(
        state.audit.lock().unwrap().len(),
        1,
        "the calls of the status book no record"
    );

    // An anchor that matches, a record of the kill switch, the switch on, a lease.
    // Fixture trap: file, chain and memory have the same state of the kill switch; otherwise the
    // reload of this route would switch it on (fail-closed).
    let (state, _dir) = ks_files_on(
        test_proxy_state(),
        &[(EventKind::KillSwitchTriggered, 5)],
        &[],
        true,
        5,
        5,
        true,
    );
    let state = Arc::new(state);
    state
        .audit
        .lock()
        .unwrap()
        .append(&anchor_event(
            state.active().checked.checked_policy().hash(),
        ))
        .expect("test: append");
    state.admin.session.lock().unwrap().lease = Some(SessionLease {
        token: SessionToken::from_bytes([1u8; 32]),
    });
    for _ in 0..2 {
        let b = status_body(&state);
        assert_eq!(b["policy"]["anchor_matches"], true, "{b}");
        assert_eq!(b["kill_switch"]["active"], true, "{b}");
        assert_eq!(b["kill_switch"]["ks_seq"], 5, "{b}");
        assert_eq!(b["audit"]["records"], 2, "{b}");
        assert_eq!(b["audit"]["last_seq"], 1, "{b}");
        assert_eq!(b["session"]["unlocked"], true, "{b}");
    }
    assert_eq!(
        state.audit.lock().unwrap().len(),
        2,
        "the calls of the status book no record"
    );
}

/// Under `audit`, `GET /status` names the counter by which the cap decides (`total_bytes`) and the
/// normal cap (`normal_cap_bytes`). After a save the counter is the size of the file; after that
/// every value is named as it is, at the cap and above it too.
///
/// Fixture trap: as long as there is no file, the first call merges and saves (`merge_required` of
/// `audit.rs::AuditStore`); only after that a counter that the cell sets
/// stays.
#[test]
fn admin_status_reports_the_counter_of_the_cap() {
    const NORMAL_CAP: u64 = 103_809_024;
    let state = Arc::new(test_proxy_state());
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(EventKind::GatewayStarted, "n0"))
        .expect("test: append");
    let b = status_body(&state);
    let on_disk = std::fs::metadata(&state.audit_path)
        .expect("fixture: the first status read writes the chain")
        .len();
    assert!(on_disk > 0, "fixture: one record on disk");
    assert_eq!(b["audit"]["total_bytes"], on_disk, "{b}");
    assert_eq!(b["audit"]["normal_cap_bytes"], NORMAL_CAP, "{b}");
    for total in [12_345, NORMAL_CAP, NORMAL_CAP + 1] {
        state.audit.lock().unwrap().set_total_bytes_for_test(total);
        let b = status_body(&state);
        assert_eq!(b["audit"]["total_bytes"], total, "{b}");
        assert_eq!(b["audit"]["normal_cap_bytes"], NORMAL_CAP, "{b}");
    }
}

/// An entry of the kind `event_kind` for `subject_id` with the action of the tunnel; the rest is as
/// in [`admin_test_event`].
fn tunnel_event(
    event_kind: EventKind,
    subject_id: &'static str,
    decision: AuditDecision,
) -> AuditEvent<'static> {
    AuditEvent {
        subject_id,
        action: "net.tunnel",
        decision,
        ..admin_test_event(event_kind, "")
    }
}

/// Under `audit`, `GET /status` names when a tool last used the door (`door_use`): the time of the
/// youngest `TUNNEL_OPEN` of `proxy`, allowed or denied, whatever came after it. A tunnel at the
/// socket (`uid:<N>`), a `TUNNEL_CLOSE` and another entry of `proxy` do not count.
///
/// Without such an entry it is `never` only if the chain begins with the setup; after an archive,
/// after a reset and with an empty chain it is `not_in_chain`. A call books no record.
///
/// Fixture trap: the buffer sets the time of each entry (`push_at_for_test`). The pivot has the
/// form of its snapshot, or the route would fail at the anchor of the policy.
#[test]
fn admin_status_names_when_the_door_was_last_used() {
    const PIVOT: &str = "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none";
    const RESET: &str = "ks_active_before=false;ks_seq_before=0";
    use AuditDecision::{Allow, Deny};
    use EventKind::{GatewayStarted, TunnelClose, TunnelOpen};
    let init = || admin_test_event(EventKind::GatewayInit, "");
    let pivot = || admin_test_event(EventKind::AuditRotationPivot, PIVOT);
    let reset = || admin_test_event(EventKind::KillSwitchResetOnAuditReset, RESET);
    let socket = || tunnel_event(TunnelOpen, "uid:1000", Allow);
    let close = || tunnel_event(TunnelClose, "proxy", AuditDecision::None);
    let other = || tunnel_event(GatewayStarted, "proxy", AuditDecision::None);
    let door = |decision| tunnel_event(TunnelOpen, "proxy", decision);
    let at = |index: usize| format!("2026-12-18T10:00:0{index}Z");
    let never = serde_json::json!({ "state": "never" });
    let not_in_chain = serde_json::json!({ "state": "not_in_chain" });
    let used = |index| serde_json::json!({ "state": "used", "ts": at(index) });
    for (case, events, want) in [
        ("empty", vec![], not_in_chain.clone()),
        ("only set up", vec![init()], never.clone()),
        (
            "none counts",
            vec![init(), socket(), close(), other()],
            never,
        ),
        (
            "after an archive",
            vec![pivot(), socket()],
            not_in_chain.clone(),
        ),
        ("after a reset", vec![reset()], not_in_chain),
        (
            "allowed, then something else",
            vec![init(), door(Allow), close(), socket()],
            used(1),
        ),
        ("denied", vec![init(), door(Deny)], used(1)),
        (
            "the newest",
            vec![init(), door(Allow), door(Deny), door(Allow)],
            used(3),
        ),
        ("also after an archive", vec![pivot(), door(Allow)], used(1)),
    ] {
        let state = test_proxy_state();
        let records = events.len();
        let mut buffer = RequestBuffer::new();
        for (index, event) in events.iter().enumerate() {
            buffer.push_at_for_test(event, &at(index));
        }
        state
            .audit
            .lock()
            .expect("fixture: chain lock")
            .append_buffer(buffer)
            .expect("fixture: the records");
        let state = Arc::new(state);
        let body = status_body(&state);
        assert_eq!(body["audit"]["door_use"], want, "{case}: {body}");
        assert_eq!(
            state.audit.lock().expect("chain lock").len(),
            records,
            "{case}: no record"
        );
    }
}

/// `GET /status` filters the time of the last use: a control character in it arrives as hex and
/// never raw.
#[test]
fn admin_status_filters_the_time_of_the_last_use_of_the_door() {
    let state = test_proxy_state();
    let mut buffer = RequestBuffer::new();
    buffer.push_at_for_test(
        &tunnel_event(EventKind::TunnelOpen, "proxy", AuditDecision::Allow),
        "2026-12-18T10:00:00Z\u{1b}[2J",
    );
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append_buffer(buffer)
        .expect("fixture: the record");
    let body = status_body(&Arc::new(state));
    assert_eq!(
        body["audit"]["door_use"],
        serde_json::json!({ "state": "used", "ts": "2026-12-18T10:00:00Z0x1b[2J" }),
        "{body}"
    );
}

/// The bounds of `from`, `limit` and `next`. Without a query everything from 0 on, with the default
/// limit. With `from` at the last seq there is exactly one record, after it none, at u64::MAX none.
/// If `limit` is what is left, `next` is null; if it is less, `next` is the first seq not
/// delivered.
///
/// A record has exactly the form that serde gives the record of the chain. A query books no record.
#[test]
fn admin_audit_query_bva_from_limit_next() {
    let state = Arc::new(test_proxy_state());
    {
        let mut audit = state.audit.lock().unwrap();
        for i in 0..5 {
            audit
                .append(&admin_test_event(
                    EventKind::GatewayStarted,
                    &format!("n{i}"),
                ))
                .expect("test: append");
        }
    }
    let seqs = |b: &serde_json::Value| -> Vec<u64> {
        b["records"]
            .as_array()
            .expect("records array")
            .iter()
            .map(|r| r["seq"].as_u64().expect("seq"))
            .collect()
    };
    let b = audit_query_body(&state, "");
    assert_eq!(seqs(&b), [0, 1, 2, 3, 4], "{b}");
    assert!(b["next"].is_null(), "{b}");
    let expected0 = serde_json::to_value(&state.audit.lock().unwrap().records()[0]).unwrap();
    assert_eq!(
        b["records"][0], expected0,
        "the form of serde is byte-identical"
    );

    let b = audit_query_body(&state, "?from=4");
    assert_eq!(seqs(&b), [4], "{b}");
    assert!(b["next"].is_null(), "{b}");

    let b = audit_query_body(&state, "?from=5");
    assert_eq!(seqs(&b), [] as [u64; 0], "{b}");
    assert!(b["next"].is_null(), "{b}");

    let b = audit_query_body(&state, "?from=3&limit=2");
    assert_eq!(seqs(&b), [3, 4], "{b}");
    assert!(
        b["next"].is_null(),
        "limit == what is left: no further record: {b}"
    );

    let b = audit_query_body(&state, "?from=0&limit=2");
    assert_eq!(seqs(&b), [0, 1], "{b}");
    assert_eq!(b["next"], 2, "{b}");

    let b = audit_query_body(&state, "?from=18446744073709551615");
    assert_eq!(seqs(&b), [] as [u64; 0], "{b}");
    assert!(b["next"].is_null(), "{b}");

    assert_eq!(
        state.audit.lock().unwrap().len(),
        5,
        "six queries book no record"
    );
}

/// A record that only the CLI has written to disk is visible: the query first brings the chain up
/// to the state on disk (`merge_chain_from_disk`).
#[test]
fn admin_audit_query_sees_records_written_by_the_cli() {
    let state = Arc::new(test_proxy_state());
    {
        let mut cli = KeyedChain::new(&DAEMON_AUDIT_KEY);
        cli.append(&admin_test_event(EventKind::GatewayStarted, "cli-only"))
            .expect("test: append");
        cli.save_to_file(&state.audit_path).expect("test: save");
    }
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "the memory does not know it"
    );
    let b = audit_query_body(&state, "");
    let records = b["records"].as_array().expect("records array");
    assert_eq!(records.len(), 1, "{b}");
    assert_eq!(records[0]["detail"], "cli-only", "{b}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        1,
        "after the merge the memory knows the record of the CLI"
    );
}

/// With a chain on disk that cannot be merged, EVERY route that reads the chain gives 503
/// `AuditFailure` with the sentence of the merge, so none answers by a state in memory that
/// contradicts the disk. The cause is in one line at the output of the daemon.
///
/// `/admin/policy` fails like this WITHOUT a `policy.json` too: the merge comes before the
/// file.
#[test]
fn admin_read_routes_fail_closed_when_chain_not_mergeable() {
    for path in [
        "/status",
        "/audit/query",
        "/admin/policy",
        "/admin/audit/fingerprint",
    ] {
        let (state, seen) = state_seeing_each_line(test_proxy_state);
        std::fs::write(&state.audit_path, b"{not a chain").expect("test: write");
        let resp = roundtrip_raw_with_state(
            &crate::test_support::http_request("GET", path, &[], b""),
            Arc::clone(&state),
        );
        assert_eq!(
            resp.status,
            503,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "error", "{path}: {v}");
        assert_eq!(v["reason_code"], "AuditFailure", "{path}: {v}");
        assert_eq!(
            v["detail"], "audit chain merge did not complete",
            "{path}: {v}"
        );
        assert_eq!(
            stderr_lines_with(&seen, "error: audit chain merge"),
            [format!(
                "error: audit chain merge did not complete: {}",
                premerge_cause(&state.audit_path)
            )],
            "{path}"
        );
        assert!(!state.kill_switch.is_active(), "{path}: nothing moved");
    }
}

/// If the lock cannot be opened, every route that reads the chain fails as with a chain that cannot
/// be merged: 503 `AuditFailure` with the sentence of the merge, and the cause in one line.
///
/// ⛔ FIXTURE TRAP: a record that is only on disk makes a merge due; without it no lock is taken.
/// The path of the lock is a directory.
#[test]
fn admin_read_routes_fail_closed_when_the_audit_lock_cannot_be_opened() {
    for path in [
        "/status",
        "/audit/query",
        "/admin/policy",
        "/admin/audit/fingerprint",
    ] {
        let (state, seen) = state_seeing_each_line(test_proxy_state);
        {
            let mut cli = KeyedChain::new(&DAEMON_AUDIT_KEY);
            cli.append(&admin_test_event(EventKind::GatewayStarted, "cli-only"))
                .expect("fixture: append");
            cli.save_to_file(&state.audit_path).expect("fixture: save");
        }
        assert!(
            state
                .audit
                .lock()
                .expect("fixture: audit lock")
                .merge_required(&state.audit_path),
            "{path}: fixture: a merge is due"
        );
        std::fs::create_dir(state.audit_path.with_extension("json.lock"))
            .expect("fixture: lock path as directory");
        let resp = roundtrip_raw_with_state(
            &crate::test_support::http_request("GET", path, &[], b""),
            Arc::clone(&state),
        );
        assert_eq!(
            resp.status,
            503,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "AuditFailure", "{path}: {v}");
        assert_eq!(
            v["detail"], "audit chain merge did not complete",
            "{path}: {v}"
        );
        assert_eq!(
            stderr_lines_with(&seen, "error: audit chain merge"),
            [format!(
                "error: audit chain merge did not complete: I/O error: cannot open audit.json.lock: {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            )],
            "{path}"
        );
        assert!(!state.kill_switch.is_active(), "{path}: nothing moved");
    }
}

/// An anchor that cannot be derived is an error with a fixed sentence (500) and never a guess:
/// - With the pivot of a rotation in a broken format that is the anchor of the policy, at `/status`
///   AND at `/admin/policy`, which derives it BEFORE it reads a file (there is none here).
/// - With a record of the kill switch whose `ks_seq` is broken it is the anchor of the kill switch,
///   which only `/status` derives.
#[test]
fn admin_status_reports_internal_error_for_underivable_anchors() {
    for (kind, detail, want, paths) in [
        (
            EventKind::AuditRotationPivot,
            "garbage",
            "policy anchor unreadable",
            &["/status", "/admin/policy"][..],
        ),
        (
            EventKind::KillSwitchTriggered,
            "ks_seq=abc",
            "kill-switch anchor unreadable",
            &["/status"][..],
        ),
    ] {
        let name = kind.as_str();
        for path in paths {
            let state = Arc::new(test_proxy_state());
            state
                .audit
                .lock()
                .unwrap()
                .append(&admin_test_event(kind, detail))
                .expect("test: append");
            let resp = roundtrip_raw_with_state(
                &crate::test_support::http_request("GET", path, &[], b""),
                Arc::clone(&state),
            );
            assert_eq!(
                resp.status,
                500,
                "{name} / {path}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["reason_code"], "InternalError", "{name} / {path}: {v}");
            assert_eq!(v["detail"], want, "{name} / {path}: {v}");
        }
    }
}

/// `GET /admin/audit/fingerprint` names the LAST record (seq, record_hash, ts) and the number of
/// records, and nothing else, so no HMAC. For an empty chain `records` is 0 and the fields of the
/// record are null. The call books no record.
#[test]
fn admin_audit_fingerprint_reports_the_last_verified_record() {
    let state = Arc::new(test_proxy_state());
    let body = admin_ok_body(&admin_get(&state, "/admin/audit/fingerprint"), "empty");
    assert_eq!(
        body,
        serde_json::json!({
            "seq": null,
            "record_hash": null,
            "ts": null,
            "records": 0
        }),
        "{body}"
    );

    let state = test_proxy_state();
    let last = {
        let mut audit = state.audit.lock().unwrap();
        audit
            .append(&admin_test_event(EventKind::KillSwitchArmed, "first"))
            .expect("test: append");
        audit
            .append(&admin_test_event(EventKind::KillSwitchArmed, "second"))
            .expect("test: append");
        audit.records().last().expect("two records").clone()
    };
    let state = Arc::new(state);
    let body = admin_ok_body(&admin_get(&state, "/admin/audit/fingerprint"), "two");
    assert_eq!(
        body,
        serde_json::json!({
            "seq": last.seq,
            "record_hash": last.record_hash,
            "ts": last.ts,
            "records": 2
        }),
        "{body}"
    );
    assert_eq!(last.seq, 1, "the last record is the second one");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        2,
        "no record on a success"
    );
}

/// Records that only the CLI has written to disk are visible: the route first brings the chain up
/// to the state on disk, as in `admin_audit_query_sees_records_written_by_the_cli`. There are two
/// of them, so that the last one differs from the first.
#[test]
fn admin_audit_fingerprint_sees_records_written_by_the_cli() {
    let state = Arc::new(test_proxy_state());
    let want = {
        let mut cli = KeyedChain::new(&DAEMON_AUDIT_KEY);
        cli.append(&admin_test_event(EventKind::GatewayStarted, "cli-only-1"))
            .expect("test: append");
        cli.append(&admin_test_event(EventKind::GatewayStarted, "cli-only-2"))
            .expect("test: append");
        cli.save_to_file(&state.audit_path).expect("test: save");
        cli.records().last().expect("two records").clone()
    };
    assert_eq!(want.seq, 1, "fixture: the last one is the second one");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "the memory does not know them"
    );
    let body = admin_ok_body(&admin_get(&state, "/admin/audit/fingerprint"), "cli");
    assert_eq!(
        body,
        serde_json::json!({
            "seq": 1,
            "record_hash": want.record_hash,
            "ts": want.ts,
            "records": 2
        }),
        "{body}"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        2,
        "after the merge the memory knows the records of the CLI"
    );
}

/// The route filters the time of the last entry: a control character in it arrives as hex and never
/// raw.
///
/// Fixture trap: the chain does not check the time of an entry; the buffer sets it
/// (`push_at_for_test`), and `append_buffer` takes it as it is.
#[test]
fn admin_audit_fingerprint_filters_the_time_of_the_last_record() {
    let state = test_proxy_state();
    let mut buffer = RequestBuffer::new();
    buffer.push_at_for_test(
        &admin_test_event(EventKind::PolicyDeny, ""),
        "2026-12-11T19:18:11Z\u{1b}[2J",
    );
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append_buffer(buffer)
        .expect("fixture: the record");
    let state = Arc::new(state);

    let body = admin_ok_body(&admin_get(&state, "/admin/audit/fingerprint"), "filtered");

    let ts = body["ts"].as_str().expect("the fingerprint names its time");
    assert!(!ts.contains('\u{1b}'), "never raw: {ts:?}");
    assert_eq!(ts, "2026-12-11T19:18:11Z0x1b[2J", "{body}");
}
