//! `route_request` with a mock provider, which collects the answer, as module tests: the gate for
//! the model, answer and denial, the records and their merge into the chain, and the mapping of an
//! answer or error of the egress to the answer to the client. Included via `#[path]` in
//! `proxy_tests.rs` (`mod route`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the
//! code of the program is under `super::super::`.

use super::*;

#[cfg(feature = "mock-connector")]
#[test]
fn route_body_model_smuggle_is_denied() {
    // The field `model` of the request is "mock-1", which scope.models permits, but the body has
    // ANOTHER model that is not listed. The gate ties the two together, so this is denied. Without
    // it only the FIELD would be compared with the scope (`AiScope::matches`), and the provider
    // would run the model smuggled in through the body.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"EVIL-UNLISTED"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "denied",
        "body-smuggled model must be denied, not silently accepted: {v}"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_model_gate_uses_configured_field_name() {
    // `route_request` hands the name of the field from the config of the provider to the gate. For
    // a provider with another model_field_name the gate reads THAT field, and a field "model" in
    // the body is one of many others. A fixed "model" in the route would be noticed here.
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    let checked = &mut active_mut(&mut state).checked;
    let mut config = checked.config().clone();
    config.providers[0].meta.model_field_name = "model_id".to_string();
    checked.replace_config_for_test(config);

    // The body has the CONFIGURED field: ok.
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model_id":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "configured field must satisfy the gate: {v}"
    );

    // The body has only "model", which means nothing under this config: denied.
    let req2 = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp2 = route_request("u_admin", &req2, &state, &state.active());
    let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
    assert_eq!(v2["status"], "denied", "{v2}");
    assert_eq!(v2["reason_code"], "ModelFieldRejected", "{v2}");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_ok_returns_proxy_ok() {
    // With a mock that answers ok, the client gets ok with the status 200 and the body.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["http_status"], 200);
    // The body has `usage`, always the same from `mock_ok_response`.
    assert_eq!(v["body"]["usage"]["input_tokens"], 10);
    assert_eq!(v["body"]["usage"]["output_tokens"], 5);
    assert_eq!(v["body"]["model"], "mock-1");
}

/// After `route_request` the file of the audit is on disk with the records of the request. Without
/// its `persist_audit` they would only be in memory here.
#[cfg(feature = "mock-connector")]
#[test]
fn route_request_persists_audit_to_disk() {
    let state = mock_proxy_state(MockMode::Ok, 200);
    // There must be NO file before the request.
    assert!(
        !state.audit_path.exists(),
        "audit file must not exist before request"
    );
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let _resp = route_request("u_admin", &req, &state, &state.active());
    // After it the file must be on disk.
    assert!(
        state.audit_path.exists(),
        "audit file must exist after request (persist_audit)"
    );
    // One line per record.
    let content = std::fs::read_to_string(&state.audit_path).unwrap();
    let line_count = content.lines().count();
    assert!(
        line_count >= 3,
        "audit file must contain at least 3 records (INTENT + decide + RESULT), got {line_count}"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_error_returns_proxy_error() {
    // The mock answers with an error: the client gets `error`.
    let state = mock_proxy_state(MockMode::Error, 503);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ProviderError");
    assert_eq!(v["detail"], "provider returned HTTP 503");
}

/// If the records of a request to the mock provider cannot be merged into the chain, the answer of
/// the provider goes out all the same, and the daemon stops (stage 4 of I-3). The line names the
/// place and the cause, and the disk stays as it was.
#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_stops_the_daemon_when_its_trail_cannot_be_merged() {
    let (sink, lines) = crate::report::collector();
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.output = sink;
    save_a_chain_then_wedge(&state);
    let disk_before = persisted_records(&state.audit_path).len();
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .expect("fixture: the request parses");

    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the stop reason must name the audit failure"
    );
    let lines = lines.lock().expect("fixture: collector lock");
    let appends: Vec<&str> = lines
        .iter()
        .map(|(_, line)| line.as_str())
        .filter(|line| line.starts_with("CRITICAL: audit append failed"))
        .collect();
    assert_eq!(
        appends,
        [
            "CRITICAL: audit append failed (temp-audit merge (mock path)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
    assert_eq!(
        persisted_records(&state.audit_path).len(),
        disk_before,
        "nothing reaches the disk"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_timeout_returns_proxy_error() {
    // The mock runs into its deadline: the client gets `error`.
    let state = mock_proxy_state(MockMode::Timeout, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ProviderTimeout");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_kill_switch_denies_mock_request() {
    // With the kill switch on the request is denied; `decide()` checks it.
    let state = mock_proxy_state(MockMode::Ok, 200);
    {
        let mut audit = state.audit.lock().unwrap();
        state
            .kill_switch
            .trigger(&mut *audit, "mock_hash", "test", 1)
            .expect("test: unexpected audit error");
    }
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(
        v["reason_code"], "KillSwitch",
        "kill switch must be detected: {v}"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_unknown_provider_denied() {
    // The provider "nonexistent" is not in the config.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"nonexistent","model":"m","body":{}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "ProviderUnavailable");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_unknown_provider_creates_audit_event() {
    // An attempt to find out which providers there are MUST be in the audit.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"nonexistent","model":"m","body":{}}"#,
    )
    .unwrap();
    let _resp = route_request("u_admin", &req, &state, &state.active());
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist for unknown provider");
    assert_eq!(deny.reason_code, "PROVIDER_UNAVAILABLE");
    assert_eq!(
        deny.detail,
        format!("{};step:provider_lookup", some_caller().fields())
    );
    assert_eq!(deny.provider, "nonexistent");
    assert_eq!(deny.subject_id, "u_admin");
    // The chain is valid after it.
    audit
        .verify_chain()
        .expect("chain valid after provider deny");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_unknown_subject_denied_by_policy() {
    // The policy does not know the subject "u_unknown", so `decide()` denies.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_unknown", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "PolicyDeny");
    // SECURITY: the fixed sentence, which does not name the reason of the denial.
    assert_eq!(v["detail"], "request denied by policy");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_audit_has_intent_and_result() {
    // After a request that succeeded the audit has MOCK_REQUEST_INTENT and MOCK_REQUEST_RESULT.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let _resp = route_request("u_admin", &req, &state, &state.active());
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        kinds.contains(&"MOCK_REQUEST_INTENT"),
        "audit must have INTENT: {kinds:?}"
    );
    assert!(
        kinds.contains(&"MOCK_REQUEST_RESULT"),
        "audit must have RESULT: {kinds:?}"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_mock_audit_chain_valid() {
    // The chain verifies after `route_request`.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let _resp = route_request("u_admin", &req, &state, &state.active());
    let audit = state.audit.lock().unwrap();
    audit
        .verify_chain()
        .expect("audit chain must be valid after mock route");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_multiple_requests_merge_sequential_and_chain_valid() {
    // After several requests, each with a buffer of its own, the numbers go up without a gap AND
    // the chain of hashes is valid. If the merge did NOT compute the seq in the shared chain, there
    // would be seq 0 several times, or gaps.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let body = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;

    // Three requests, each with a decision, an intent and a result.
    for _ in 0..3 {
        let req = AiProxyRequest::parse(body).unwrap();
        let resp = route_request("u_admin", &req, &state, &state.active());
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
        assert_eq!(v["status"], "ok", "all requests must succeed");
    }

    let audit = state.audit.lock().unwrap();
    let records = audit.records();

    // That makes nine records.
    assert_eq!(records.len(), 9, "3 requests × 3 audit events = 9 records");

    // The numbers go from 0 to 8 without a gap.
    for (i, rec) in records.iter().enumerate() {
        assert_eq!(rec.seq, i as u64, "seq[{i}] must be {i}, got {}", rec.seq);
    }

    // The chain of hashes is valid, so the merge sets prev_hash right.
    audit
        .verify_chain()
        .expect("hash chain must be valid after 3 merged requests");

    // The timestamps never go back.
    for w in records.windows(2) {
        assert!(
            w[0].ts <= w[1].ts,
            "timestamps must be non-decreasing: {} > {}",
            w[0].ts,
            w[1].ts
        );
    }
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_merge_with_hmac_key_produces_valid_hmacs() {
    // The chain of the daemon has its key, so merged records must have valid HMACs: not empty, and
    // `verify_chain` checks them.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let body = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let req = AiProxyRequest::parse(body).unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok", "request must succeed");

    let audit = state.audit.lock().unwrap();
    // No record has an empty HMAC.
    for rec in audit.records() {
        assert!(
            !rec.record_hmac.is_empty(),
            "record seq={} must have HMAC after merge with key",
            rec.seq
        );
    }
    // `verify_chain` checks hash and HMAC.
    audit
        .verify_chain()
        .expect("chain with HMAC must be valid after merge");
}

// -- What the client learns, and the mapping --

#[cfg(feature = "mock-connector")]
#[test]
fn route_kill_switch_deny_is_not_generic_policy_deny() {
    // A denial by the kill switch is "KillSwitch" and NOT "PolicyDeny": the client may know that it
    // is on (`client_deny_for_reason`).
    let state = mock_proxy_state(MockMode::Ok, 200);
    {
        let mut audit = state.audit.lock().unwrap();
        state
            .kill_switch
            .trigger(&mut *audit, "mock_hash", "test", 1)
            .expect("test: unexpected audit error");
    }
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_ne!(
        v["reason_code"], "PolicyDeny",
        "KillSwitch deny must not be masked as generic PolicyDeny"
    );
    assert_eq!(v["reason_code"], "KillSwitch");
}

#[cfg(feature = "mock-connector")]
#[test]
fn route_policy_deny_does_not_leak_reason() {
    // The client gets the general answer and not the reason of the decision, here
    // SUBJECT_NOT_FOUND. That every reason gives the same answer is checked by
    // `client_deny_for_reason_maps_every_decide_reason_like_ai_request`.
    let state = mock_proxy_state(MockMode::Ok, 200);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp1 = route_request("u_unknown", &req, &state, &state.active());
    let v1: serde_json::Value = serde_json::from_slice(&resp1.to_bytes()).unwrap();
    assert_eq!(v1["reason_code"], "PolicyDeny");
    assert_eq!(v1["detail"], "request denied by policy");
}

/// The answer to an `ai.request` of `subject_id` for `anthropic` with `model` and the JSON `body`:
/// its status and its JSON. It is the same with a stream and without one, so both are asked, and the
/// request counts twice.
fn answer_to(
    state: &ProxyState,
    subject_id: &str,
    model: &str,
    body: &str,
) -> (u16, serde_json::Value) {
    let ask = |stream: bool| {
        let request = format!(
            r#"{{"action":"ai.request","provider":"anthropic","model":"{model}","body":{body},"stream":{stream}}}"#
        );
        let request =
            AiProxyRequest::parse(request.as_bytes()).expect("fixture: the request parses");
        let answer = if stream {
            let (_client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
            let caller = some_caller();
            let active = state.active();
            match handle_ai_stream(subject_id, &request, &server, state, &active, &caller) {
                Handled::Respond(answer) => answer,
                _ => panic!("no stream opens here"),
            }
        } else {
            route_request(subject_id, &request, state, &state.active())
        };
        let json = serde_json::from_slice(&answer.to_bytes()).expect("the answer is JSON");
        (answer.http_status(), json)
    };
    let (whole, streamed) = (ask(false), ask(true));
    assert_eq!(whole, streamed, "with a stream as without one");
    whole
}

/// The answer to a denial by the policy with the sentence `detail`, as a whole.
fn policy_denial(detail: &str) -> (u16, serde_json::Value) {
    let json =
        serde_json::json!({ "status": "denied", "reason_code": "PolicyDeny", "detail": detail });
    (403, json)
}

/// Kind and reason of the last record of the chain in `state`.
fn last_booked(state: &ProxyState) -> (String, String) {
    let audit = state.audit.lock().expect("audit lock");
    let last = audit.records().last().expect("something is booked");
    (last.event_kind.clone(), last.reason_code.clone())
}

/// `s4_order_state` with the limit `limit` of its capability `capability` at `value`: 0 is that of the
/// AI, 1 that of the net.
fn limited(capability: usize, limit: &str, value: u64) -> ProxyState {
    with_policy(s4_order_state("anthropic", false, None), |policy| {
        policy["capabilities"][capability]["limits"][limit] = value.into();
    })
}

/// The body of the cells about a denial that has a reason: 25 bytes, but only 24 characters.
const UMLAUT_BODY: &str = r#"{"model":"m","text":"ä"}"#;

/// What every denial that has a reason ends with. It names the user and the app, and neither a file
/// nor a command: a program that changed the rule file itself would only keep the gateway from
/// starting again.
const WHO_CHANGES_IT: &str = "only the user can change it, in the app under Services";

/// Above the limit of requests per minute the client learns that limit, whichever of the two
/// capabilities reaches it first; the last permitted request is the one at the limit.
///
/// Fixture trap: a permitted request ends at its key, which is missing, but it counts.
#[test]
fn a_denial_by_the_rate_names_the_limit_and_who_changes_it() {
    let me = format!("uid:{}", own_uid());
    for capability in [0, 1] {
        let state = limited(capability, "max_calls_per_minute", 2);
        let (_, permitted) = answer_to(&state, &me, "m", UMLAUT_BODY);
        assert_eq!(permitted["reason_code"], "SecretLoadError", "{permitted}");
        assert_eq!(
            answer_to(&state, &me, "m", UMLAUT_BODY),
            policy_denial(&format!(
                "request denied by policy: too many requests, the limit is 2 per minute - \
                 {WHO_CHANGES_IT}"
            )),
            "capability {capability}"
        );
        let booked = ("AI_REQUEST_DENY".into(), "RATE_LIMIT_EXCEEDED".into());
        assert_eq!(last_booked(&state), booked, "capability {capability}");
    }
}

/// Above the limit of its body the client learns the size in bytes, not in characters, and the
/// limit; a body at the limit is permitted.
#[test]
fn a_denial_by_the_size_names_both_numbers_and_who_changes_it() {
    let me = format!("uid:{}", own_uid());
    let state = limited(0, "max_payload_bytes", 25);
    let (_, permitted) = answer_to(&state, &me, "m", UMLAUT_BODY);
    assert_eq!(permitted["reason_code"], "SecretLoadError", "{permitted}");
    let state = limited(0, "max_payload_bytes", 24);
    assert_eq!(
        answer_to(&state, &me, "m", UMLAUT_BODY),
        policy_denial(&format!(
            "request denied by policy: the body has 25 bytes, the limit is 24 - {WHO_CHANGES_IT}"
        ))
    );
    let booked = ("PAYLOAD_TOO_LARGE".into(), "PAYLOAD_TOO_LARGE".into());
    assert_eq!(last_booked(&state), booked);
}

/// For a model that is not in the list the client learns that, and not which ones are. The decision
/// comes before the limit of the body.
#[test]
fn a_denial_by_the_model_says_so_without_the_list_and_who_changes_it() {
    let me = format!("uid:{}", own_uid());
    for state in [
        s4_order_state("anthropic", false, None),
        limited(0, "max_payload_bytes", 1),
    ] {
        assert_eq!(
            answer_to(&state, &me, "other", r#"{"model":"other"}"#),
            policy_denial(&format!(
                "request denied by policy: this model is not allowed - {WHO_CHANGES_IT}"
            ))
        );
        let booked = ("AI_REQUEST_DENY".into(), "MODEL_NOT_ALLOWED".into());
        assert_eq!(last_booked(&state), booked);
    }
}

/// With the kill switch on, the client learns only that, whatever else would deny the request.
#[test]
fn the_kill_switch_comes_before_every_other_reason() {
    let me = format!("uid:{}", own_uid());
    // Two requests are permitted, one of each kind; the next one would be above the limit.
    let spent = limited(0, "max_calls_per_minute", 2);
    let (_, permitted) = answer_to(&spent, &me, "m", UMLAUT_BODY);
    assert_eq!(permitted["reason_code"], "SecretLoadError", "{permitted}");
    for (case, state, model) in [
        ("rate", spent, "m"),
        ("size", limited(0, "max_payload_bytes", 1), "m"),
        ("model", s4_order_state("anthropic", false, None), "other"),
    ] {
        let mut audit = state.audit.lock().expect("audit lock");
        let triggered = state.kill_switch.trigger(&mut *audit, "hash", "test", 1);
        triggered.expect("fixture: the kill switch is on");
        drop(audit);
        let body = format!(r#"{{"model":"{model}"}}"#);
        let json = serde_json::json!({
            "status": "denied", "reason_code": "KillSwitch", "detail": "kill switch is active"
        });
        assert_eq!(answer_to(&state, &me, model, &body), (403, json), "{case}");
    }
}

/// Whoever may not use a service learns nothing but the denial, always in the same words, with a
/// model that is in the list as with another one and with a body above the limit: an account that
/// the policy does not know or has disabled, one whose binding is off, one without a capability for
/// the provider, and one whose capability has expired. So nobody finds out by asking whether the
/// account is missing or the service.
#[test]
fn a_denial_without_a_permission_for_the_service_names_no_reason() {
    let me = format!("uid:{}", own_uid());
    let state = |provider: &str, change: fn(&mut serde_json::Value)| {
        with_policy(s4_order_state(provider, false, None), |policy| {
            policy["capabilities"][0]["limits"]["max_payload_bytes"] = 1.into();
            change(policy);
        })
    };
    let unchanged: fn(&mut serde_json::Value) = |_| {};
    for (case, state, subject) in [
        (
            "unknown account",
            state("anthropic", unchanged),
            "u_unknown",
        ),
        (
            "disabled account",
            state("anthropic", |p| {
                p["subjects"][0]["is_enabled"] = false.into()
            }),
            &me,
        ),
        (
            "binding off",
            state("anthropic", |p| {
                p["bindings"][0]["binding_enabled"] = false.into()
            }),
            &me,
        ),
        ("another provider", state("other", unchanged), &me),
        (
            "expired",
            state("anthropic", |p| {
                p["capabilities"][0]["ttl_seconds"] = 1.into()
            }),
            &me,
        ),
    ] {
        for model in ["m", "other"] {
            assert_eq!(
                answer_to(&state, subject, model, &format!(r#"{{"model":"{model}"}}"#)),
                policy_denial("request denied by policy"),
                "{case}, model {model}"
            );
        }
    }
}

/// The answer of a provider above the limit does not get through: the client learns the limit, that
/// the request went out all the same, and that only the user changes the limit, in the app. An
/// answer that is collected ends at 10 MiB, whatever the service allows: then the client learns that
/// and not that a setting would help.
#[test]
fn an_answer_above_its_limit_names_the_limit_and_what_helps() {
    let _lock = crate::test_support::env_lock();
    let sent = "the request was sent, but the provider response exceeds";
    let of_the_service = format!("{sent} the limit of 299999 bytes - {WHO_CHANGES_IT}");
    let of_every_one = format!("{sent} 10485760 bytes - without streaming none can be longer");
    let request = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .expect("fixture: the request parses");
    let handlers: [fn(std::net::TcpStream) -> std::io::Result<()>; 2] = [
        crate::test_support::handler_large_body,
        crate::test_support::handler_body_above_ten_mebibytes,
    ];
    for (allowed, handler, sentence) in [
        (299_999, handlers[0], of_the_service),
        (20_000_000, handlers[1], of_every_one),
    ] {
        let server = crate::test_support::MockHttpServer::new(handler);
        let (state, tmp) = real_provider_secret_state("answer-limit");
        let state = with_policy(state, |policy| {
            policy["capabilities"][0]["limits"]["max_output_bytes"] = allowed.into();
        });
        let answer = route_request_with(
            &format!("uid:{}", own_uid()),
            &request,
            &state,
            &state.active(),
            &some_caller(),
            |params, ctx, audit| {
                crate::connector_ai::ai_request_with_test_agent(server.addr(), params, ctx, audit)
            },
        );
        let json: serde_json::Value = serde_json::from_slice(&answer.to_bytes()).expect("JSON");
        assert_eq!(answer.http_status(), 500, "{json}");
        assert_eq!(
            json,
            serde_json::json!({
                "status": "error", "reason_code": "ResponseTooLarge", "detail": sentence
            }),
            "allowed: {allowed}"
        );
        crate::test_support::remove_fixture_dir(&tmp);
    }
}

#[test]
fn map_egress_response_preserves_body_exactly() {
    // The content of a JSON body arrives unchanged.
    let body_json =
        serde_json::json!({"id": "msg_123", "content": [{"type": "text", "text": "Hello"}]});
    let body_bytes = serde_json::to_vec(&body_json).unwrap();
    let egress = EgressResponse {
        status: 200,
        body: body_bytes,
        leaf_cert_sha256: None,
    };
    let resp = map_egress_response(egress);
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["body"], body_json);
}

#[test]
fn map_egress_response_non_json_wrapped_as_string() {
    // A body of the provider that is no JSON becomes a JSON string.
    let egress = EgressResponse {
        status: 200,
        body: b"not json at all".to_vec(),
        leaf_cert_sha256: None,
    };
    let resp = map_egress_response(egress);
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["body"], "not json at all");
}

#[test]
fn map_ai_error_denied_does_not_leak_reason_code() {
    // A denial of an account that may not use the service becomes the general "PolicyDeny".
    for reason in [
        ReasonCode::SubjectNotFound,
        ReasonCode::SubjectDisabled,
        ReasonCode::NoMatchingCapability,
        ReasonCode::BindingDisabled,
    ] {
        let resp = map_ai_error(AiConnectorError::Denied(reason));
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
        assert_eq!(v["reason_code"], "PolicyDeny", "reason {reason:?} leaked");
        assert_eq!(v["detail"], "request denied by policy", "{reason:?}");
    }
}

/// The client learns that the answer was above the limit or did not come in time, each with a code
/// and a sentence of its own, since the request went out. Every other error of the egress stays
/// general.
#[test]
fn map_ai_error_names_the_response_limit_and_a_late_answer_and_keeps_egress_generic() {
    // One byte below the ceiling of a collected answer the limit is still that of the service.
    for (limit, sentence) in [
        (
            10_485_759,
            "the request was sent, but the provider response exceeds the limit of 10485759 bytes - \
             only the user can change it, in the app under Services",
        ),
        (
            10_485_760,
            "the request was sent, but the provider response exceeds 10485760 bytes - without \
             streaming none can be longer",
        ),
    ] {
        let above = map_ai_error(AiConnectorError::ResponseTooLarge { limit });
        let v: serde_json::Value = serde_json::from_slice(&above.to_bytes()).unwrap();
        assert_eq!(above.http_status(), 500);
        assert_eq!(v["reason_code"], "ResponseTooLarge");
        assert_eq!(v["detail"], sentence);
    }
    let late = map_ai_error(AiConnectorError::AnswerTimeout);
    let v: serde_json::Value = serde_json::from_slice(&late.to_bytes()).unwrap();
    assert_eq!(late.http_status(), 504);
    assert_eq!(v["reason_code"], "ProviderTimeout");
    assert_eq!(
        v["detail"],
        "no complete answer from the provider in time - the request was sent"
    );
    let egress = map_ai_error(AiConnectorError::Egress);
    let v: serde_json::Value = serde_json::from_slice(&egress.to_bytes()).unwrap();
    assert_eq!(egress.http_status(), 502);
    assert_eq!(v["reason_code"], "EgressError");
    assert_eq!(v["detail"], "provider request failed");
}

/// For a certificate that failed at the pin the client gets the same answer as for any other error
/// of the egress, without a detail about TLS. Only the administration names the changed
/// certificate.
#[test]
fn map_ai_error_answers_a_changed_certificate_like_any_egress_error() {
    let changed = map_ai_error(AiConnectorError::CertificateChanged);
    let egress = map_ai_error(AiConnectorError::Egress);
    assert_eq!(
        (changed.http_status(), changed.to_bytes()),
        (egress.http_status(), egress.to_bytes())
    );
}

#[test]
fn map_ai_error_kill_switch_not_masked() {
    // A denial by the kill switch is NOT hidden as PolicyDeny.
    let resp = map_ai_error(AiConnectorError::Denied(ReasonCode::KillSwitchActive));
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["reason_code"], "KillSwitch");
}

/// ONE mapping from the reason of a decision to the answer, for `ai.request` and `net.tunnel`, each
/// with its own words. The client learns the kill switch, its own limit and that the model is not in
/// the list; every other reason becomes `PolicyDeny` with the fixed text of the route, and the
/// internal code is nowhere in the answer.
///
/// The `match` below names EVERY `ReasonCode`, so a new one does not compile until it is placed.
/// The list `ALL` is kept by hand: whoever adds to the `match` adds it there too.
#[test]
fn client_deny_for_reason_maps_every_decide_reason_like_ai_request() {
    const ALL: [ReasonCode; 9] = [
        ReasonCode::KillSwitchActive,
        ReasonCode::SubjectNotFound,
        ReasonCode::SubjectDisabled,
        ReasonCode::NoMatchingCapability,
        ReasonCode::CapabilityMatched,
        ReasonCode::BindingDisabled,
        ReasonCode::RateLimitExceeded { per_minute: 7 },
        ReasonCode::CapabilityTtlExpired,
        ReasonCode::ModelNotAllowed,
    ];
    for (words, route_detail, counted) in [
        (TUNNEL_DENIAL, "tunnel denied by policy", "connections"),
        (AI_DENIAL, "request denied by policy", "requests"),
    ] {
        for code in ALL {
            let (want_code, want_detail) = match code {
                ReasonCode::KillSwitchActive => ("KillSwitch", "kill switch is active".to_owned()),
                ReasonCode::SubjectNotFound
                | ReasonCode::SubjectDisabled
                | ReasonCode::NoMatchingCapability
                | ReasonCode::CapabilityMatched
                | ReasonCode::BindingDisabled
                | ReasonCode::CapabilityTtlExpired => ("PolicyDeny", route_detail.to_owned()),
                ReasonCode::RateLimitExceeded { .. } => (
                    "PolicyDeny",
                    format!(
                        "{route_detail}: too many {counted}, the limit is 7 per minute - \
                         {WHO_CHANGES_IT}"
                    ),
                ),
                ReasonCode::ModelNotAllowed => (
                    "PolicyDeny",
                    format!("{route_detail}: this model is not allowed - {WHO_CHANGES_IT}"),
                ),
            };
            let bytes = client_deny_for_reason(code, &words).to_bytes();
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["status"], "denied", "{code:?}: {v}");
            assert_eq!(v["reason_code"], want_code, "{code:?}: {v}");
            assert_eq!(v["detail"], want_detail, "{code:?}: {v}");
            let text = String::from_utf8(bytes).unwrap();
            assert!(
                !text.contains(code.as_str()),
                "internal reason {} leaked to the client: {text}",
                code.as_str()
            );
        }
    }
}

/// For an error of the egress the client gets the fixed answer, checked as a whole. The variant has
/// no detail that could get through.
#[test]
fn map_ai_error_egress_does_not_leak_details() {
    let resp = map_ai_error(AiConnectorError::Egress);
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "status": "error",
            "reason_code": "EgressError",
            "detail": "provider request failed"
        })
    );
}

/// The client NEVER chooses the destination: `proxy_schema::parse_request` refuses an ai.request
/// with a field `destination_id`, which is unknown (`deny_unknown_fields`). The same request
/// without it parses, so only the field is refused. The destination comes only from the own entry
/// of the provider in the allowlist (`find_destination_id`).
#[test]
fn destination_id_not_client_controlled() {
    let smuggled = br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{},"destination_id":"allow_attacker"}"#;
    assert!(
        matches!(
            crate::proxy_schema::parse_request(smuggled),
            Err(crate::proxy_schema::SchemaError::InvalidJson)
        ),
        "a client-supplied destination_id must be rejected"
    );
    assert!(
        crate::proxy_schema::parse_request(
            br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{}}"#
        )
        .is_ok(),
        "the same request without the field is valid"
    );
}
