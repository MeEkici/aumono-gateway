//! The tests of `connector_mock`, included via `#[path]` in `connector_mock.rs` (`mod tests`;
//! `super::` = `connector_mock`).

use super::*;
use crate::config::{MockConfig, MockMode};
use crate::decision::GatewayCtx;
use crate::kill_switch::KillSwitch;
use crate::policy_schema::{CheckedPolicy, Policy};

// -- Fixtures --

fn mock_config(mode: MockMode, status_code: u16, latency_ms: u32) -> MockConfig {
    MockConfig {
        mode,
        status_code,
        latency_ms,
    }
}

fn test_policy_json() -> String {
    r#"{
            "policy_version": "1",
            "metadata": { "created_at": "2026-01-01T00:00:00Z" },
            "subjects": [
                { "id": "u_admin", "is_enabled": true }
            ],
            "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai"] }],
            "capabilities": [
                {
                    "id": "cap_ai",
                    "action": "ai.request",
                    "scope": { "providers": ["test-mock"], "models": ["mock-1"] },
                    "limits": { "max_calls_per_minute": 100, "max_payload_bytes": 10000, "max_runtime_ms": 30000, "max_output_bytes": 50000 },
                    "ttl_seconds": 0
                }
            ],
            "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
            "network": {
                "offline_mode": false,
                "allowlist": []
            },
            "audit": {}
        }"#.to_string()
}

fn test_ctx<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch) -> GatewayCtx<'a> {
    GatewayCtx::at(policy, ks, crate::test_support::decision_time())
}

fn do_mock_request(
    mc: &MockConfig,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> Result<EgressResponse, MockConnectorError> {
    mock_request(
        MockRequestParams {
            subject_id: "u_admin",
            provider: "test-mock",
            model: "mock-1",
            request_body: b"{}",
            mock_config: mc,
        },
        ctx,
        audit,
    )
}

// -- Mode ok --

#[test]
fn mock_ok_returns_200_with_usage() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);
    let mut audit = RequestBuffer::new();

    let result = do_mock_request(&mc, &ctx, &mut audit);
    let response = result.expect("mock ok must succeed");
    assert_eq!(response.status, 200);

    // The body is valid JSON with usage.
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["usage"]["input_tokens"], 10);
    assert_eq!(body["usage"]["output_tokens"], 5);
    assert_eq!(body["model"], "mock-1");
}

// -- Mode error --

#[test]
fn mock_error_returns_status_code() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Error, 503, 0);
    let mut audit = RequestBuffer::new();

    let err = do_mock_request(&mc, &ctx, &mut audit).unwrap_err();
    assert!(matches!(
        err,
        MockConnectorError::MockError { status_code: 503 }
    ));
}

// -- Mode timeout --

#[test]
fn mock_timeout_returns_timeout_error() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Timeout, 200, 1);
    let mut audit = RequestBuffer::new();

    let err = do_mock_request(&mc, &ctx, &mut audit).unwrap_err();
    assert!(matches!(err, MockConnectorError::Timeout { timeout_ms: 1 }));
}

// -- Denied: the policy counts for the mock too --

#[test]
fn mock_deny_kill_switch() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    ks.trigger(
        &mut crate::audit::AuditStore::new(),
        "ph_mock",
        "test_operator",
        1,
    )
    .expect("test: unexpected audit error");
    let mut audit = RequestBuffer::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);

    let err = do_mock_request(&mc, &ctx, &mut audit).unwrap_err();
    assert!(
        matches!(
            err,
            MockConnectorError::Denied(ReasonCode::KillSwitchActive)
        ),
        "{err:?}"
    );
    // `decide` denies because of the kill switch; the mock books its reason and the step.
    let trail: Vec<(&str, &str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        trail,
        vec![
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE", ""),
            (
                "MOCK_REQUEST_DENY",
                "deny",
                "KILL_SWITCH_ACTIVE",
                "step:ai_decide"
            ),
        ]
    );
}

#[test]
fn mock_deny_wrong_subject() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);
    let mut audit = RequestBuffer::new();

    // An unknown subject.
    let err = mock_request(
        MockRequestParams {
            subject_id: "u_unknown",
            provider: "test-mock",
            model: "mock-1",
            request_body: b"{}",
            mock_config: &mc,
        },
        &ctx,
        &mut audit,
    )
    .unwrap_err();
    assert!(
        matches!(err, MockConnectorError::Denied(ReasonCode::SubjectNotFound)),
        "{err:?}"
    );
    // `decide` denies; the mock books its reason and the step.
    let trail: Vec<(&str, &str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        trail,
        vec![
            ("POLICY_DENY", "deny", "SUBJECT_NOT_FOUND", ""),
            (
                "MOCK_REQUEST_DENY",
                "deny",
                "SUBJECT_NOT_FOUND",
                "step:ai_decide"
            ),
        ]
    );
}

// -- The records --

#[test]
fn mock_audit_chain_valid() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);
    let mut audit = RequestBuffer::new();

    do_mock_request(&mc, &ctx, &mut audit)
        .map(drop)
        .expect("the mock request succeeds");
    let chain = crate::test_support::chained(audit);
    assert_eq!(chain.len(), 3, "POLICY_ALLOW + INTENT + RESULT");
    chain
        .verify_chain()
        .expect("audit chain must be valid after mock request");
}

#[test]
fn mock_audit_records_contain_intent_and_result() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);
    let mut audit = RequestBuffer::new();

    do_mock_request(&mc, &ctx, &mut audit)
        .map(drop)
        .expect("the mock request succeeds");

    let records = audit.events();
    let kinds: Vec<&str> = records.iter().map(|r| r.event_kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["POLICY_ALLOW", "MOCK_REQUEST_INTENT", "MOCK_REQUEST_RESULT"]
    );
}

#[test]
fn mock_audit_intent_contains_mode_details() {
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Error, 503, 0);
    let mut audit = RequestBuffer::new();

    let outcome = do_mock_request(&mc, &ctx, &mut audit);
    assert!(
        matches!(
            outcome,
            Err(MockConnectorError::MockError { status_code: 503 })
        ),
        "the error mode fails with its status"
    );

    let intent = audit
        .events()
        .iter()
        .find(|r| r.event_kind.as_str() == "MOCK_REQUEST_INTENT")
        .expect("INTENT record must exist");
    assert_eq!(
        intent.detail,
        "provider:test-mock;model:mock-1;mode:error;status_code:503;latency_ms:0"
    );
}

#[test]
fn mock_deny_produces_deny_audit_event() {
    let ks = KillSwitch::new();
    ks.trigger(
        &mut crate::audit::AuditStore::new(),
        "ph_mock",
        "test_operator",
        1,
    )
    .expect("test: unexpected audit error");
    let mut audit = RequestBuffer::new();
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);

    do_mock_request(&mc, &ctx, &mut audit)
        .map(drop)
        .expect_err("the kill switch denies the request");

    let records = audit.events();
    let deny = records
        .iter()
        .find(|r| r.event_kind.as_str() == "MOCK_REQUEST_DENY")
        .expect("DENY record must exist");
    assert_eq!(deny.decision.as_str(), "deny");
    // Chain valid even after deny
    crate::test_support::chained(audit)
        .verify_chain()
        .expect("chain valid after deny");
}

// -- Denied: the body is too large (I-3) --

#[test]
fn mock_payload_too_large_denied_and_audited() {
    // decide() does NOT look at the size of the body. mock_request() checks it AFTER the grant and
    // books the denial itself.
    let policy = Policy::parse_checked(&test_policy_json()).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mc = mock_config(MockMode::Ok, 200, 0);
    let mut audit = RequestBuffer::new();

    // One byte above max_payload_bytes (10000).
    let big_body = vec![b'{'; 10001];
    let result = mock_request(
        MockRequestParams {
            subject_id: "u_admin",
            provider: "test-mock",
            model: "mock-1",
            request_body: &big_body,
            mock_config: &mc,
        },
        &ctx,
        &mut audit,
    );

    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            MockConnectorError::RequestTooLarge {
                bytes: 10_001,
                limit: 10_000
            }
        ),
        "payload > max must deny: {err:?}"
    );

    let deny = audit
        .events()
        .iter()
        .find(|r| r.reason_code.as_str() == "PAYLOAD_TOO_LARGE")
        .expect("PAYLOAD_TOO_LARGE audit record must exist");
    assert_eq!(deny.event_kind.as_str(), "PAYLOAD_TOO_LARGE");
    assert_eq!(deny.decision.as_str(), "deny");
    assert_eq!(
        deny.detail,
        "capability:cap_ai;observed_bytes:10001;limit_bytes:10000;side_effect:none"
    );
}

// -- The records of MockAuditCtx are sanitized in the chain --
//
// I-26 class 5, I-44 (`push_record`), AUDIT_HMAC_SPEC §6.

#[test]
fn mock_emit_sanitizes_ansi_escape_in_detail() {
    let mut audit = RequestBuffer::new();
    let ctx = MockAuditCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        provider: "mock",
        model: "mock-1",
    };
    ctx.emit(
        &mut audit,
        EventKind::MockRequestDeny,
        AuditDecision::Deny,
        AuditReason::NoMatchingCapability,
        "\x1b[31mEvil-Mock\x1b[0m",
        0,
        0,
        0,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "MOCK_REQUEST_DENY")
        .expect("MOCK_REQUEST_DENY audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mEvil-Mock0x1b[0m");
}

#[test]
fn mock_emit_at_cap_printable_preserved() {
    // Exactly at the limit of a field, 512.
    let mut audit = RequestBuffer::new();
    let ctx = MockAuditCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        provider: "mock",
        model: "mock-1",
    };
    let input = "O".repeat(512);
    ctx.emit(
        &mut audit,
        EventKind::MockRequestResult,
        AuditDecision::None,
        AuditReason::None,
        &input,
        0,
        0,
        0,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "MOCK_REQUEST_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap");
}

#[test]
fn mock_emit_over_cap_truncated_with_marker() {
    // Above the limit of a field: 600.
    let mut audit = RequestBuffer::new();
    let ctx = MockAuditCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        provider: "mock",
        model: "mock-1",
    };
    let input = "P".repeat(600);
    ctx.emit(
        &mut audit,
        EventKind::MockRequestResult,
        AuditDecision::None,
        AuditReason::None,
        &input,
        0,
        0,
        0,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "MOCK_REQUEST_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail, format!("{}...", "P".repeat(512)));
}

#[test]
fn mock_emit_chain_remains_verifiable_after_sanitize() {
    // The hash is over the sanitized text.
    let mut audit = RequestBuffer::new();
    let ctx = MockAuditCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        provider: "mock",
        model: "mock-1",
    };
    ctx.emit(
        &mut audit,
        EventKind::MockRequestDeny,
        AuditDecision::Deny,
        AuditReason::NoMatchingCapability,
        "\x1b[31m\x07Attack\x1b[0m",
        0,
        0,
        0,
    );
    let chain = crate::test_support::chained(audit);
    assert_eq!(chain.len(), 1, "fixture: the record reaches the chain");
    chain
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}
