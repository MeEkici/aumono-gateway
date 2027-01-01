//! What the records of a request carry: the intent with the `key_hash`, never the key itself, the
//! hash of the policy, the fields of `AiOpCtx`, and sanitized texts.
//! Included via `#[path]` in `connector_ai_tests.rs` (`mod records`). ⛔ PATH TRAP: `super::` is
//! `connector_ai::tests` here, NOT `connector_ai`.

use super::*;

// -- The key never gets into a record --

#[test]
fn ai_request_secret_not_in_audit() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            // ⛔ The loader MUST give exactly the key for which the cell searches below; with
            // another one it could never fail.
            api_key_loader: Some(&|_: &mut RequestBuffer| {
                Ok(loaded_key("sk-ULTRA-SECRET-KEY-999"))
            }),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .map(drop)
    .expect("the request runs the full path");

    // The whole record, as `audit_save.rs::serialize_records_jsonl` writes it, so every field is
    // searched, also a new one.
    let chain = crate::test_support::chained(audit);
    for record in chain.records() {
        let record_str = serde_json::to_string(record).expect("record serializes");
        assert!(
            !record_str.contains("sk-ULTRA-SECRET-KEY-999"),
            "API key leaked into audit record: {}",
            record.event_kind
        );
    }
}

// ── Computed policy hash flows through to audit ───────────

#[test]
fn audit_records_contain_computed_policy_hash() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let computed_hash = crate::policy::policy_hash(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    // Deny path (wrong provider, no egress); the context carries no hash of its own
    super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "openai",
            model: "gpt-4",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .map(drop)
    .expect_err("the wrong provider is denied");

    // All audit records must carry the computed policy hash
    assert!(!audit.events().is_empty());
    for record in audit.events() {
        assert_eq!(
            record.policy_hash,
            computed_hash,
            "audit record '{}' has wrong policy_hash",
            record.event_kind.as_str()
        );
    }
    // Hash must be a valid 64-char hex string (SHA-256)
    assert_eq!(computed_hash.len(), 64);
    assert!(computed_hash.chars().all(|c| c.is_ascii_hexdigit()));
}

// -- The chain stays valid with mixed outcomes --

#[test]
fn ai_request_audit_chain_valid_mixed() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let ctx = GatewayCtx::at(&policy, &ks, crate::test_support::decision_time());

    let mut ask = |provider, model, destination_id| {
        let params = AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider,
            model,
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id,
            request: &test_request(),
        };
        super::ai_request_with_test_agent(server.addr(), params, &ctx, &mut audit).map(drop)
    };
    ask("anthropic", "claude-3-5-sonnet", "dst_other")
        .expect_err("a destination outside the capability is denied");
    ask("anthropic", "claude-3-5-sonnet", "dst_mock")
        .expect("the allowed request succeeds against the mock");
    ask("openai", "gpt-4", "dst_mock").expect_err("the wrong provider is denied");

    let booked: Vec<(&str, &str)> = audit
        .events()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
        .collect();
    assert_eq!(
        booked,
        [
            ("POLICY_ALLOW", "CAPABILITY_MATCHED"),
            ("POLICY_DENY", "NO_MATCHING_CAPABILITY"),
            ("AI_REQUEST_DENY", "NO_MATCHING_CAPABILITY"),
            ("POLICY_ALLOW", "CAPABILITY_MATCHED"),
            ("POLICY_ALLOW", "CAPABILITY_MATCHED"),
            ("AI_REQUEST_INTENT", ""),
            ("NET_EGRESS_ALLOW", ""),
            ("AI_REQUEST_RESULT", ""),
            ("POLICY_DENY", "NO_MATCHING_CAPABILITY"),
            ("AI_REQUEST_DENY", "NO_MATCHING_CAPABILITY"),
        ]
    );
    assert!(crate::test_support::chained(audit).verify_chain().is_ok());
}

/// I-8: the key is in NO record of a request that fails either. As
/// `ai_request_secret_not_in_audit`, but here the egress books its error too (NET_EGRESS_DENY).
#[test]
fn ai_request_error_path_secret_not_in_any_audit_record() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_drop_mid_body);
    let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let secret_raw = "sk-ULTRA-SECRET-KEY-ERROR-PATH-42";

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            // ⛔ The loader MUST give exactly `secret_raw`, for which the cell searches below.
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(loaded_key(secret_raw))),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    assert!(
        matches!(result, Err(AiConnectorError::Egress)),
        "expected Egress error, got: {result:?}"
    );

    // The whole record, as `audit_save.rs::serialize_records_jsonl` writes it, so every field is
    // searched, also a new one.
    let chain = crate::test_support::chained(audit);
    for record in chain.records() {
        let record_str = serde_json::to_string(record).expect("record serializes");
        assert!(
            !record_str.contains(secret_raw),
            "I-8 VIOLATION: Secret leaked into audit record on error path: event={}",
            record.event_kind
        );
    }
}

// -- The fields of AiOpCtx --
//
// `AiOpCtx::audit` puts each of its fields into the right field of the record.

#[test]
fn ai_deny_audit_fields_via_opctx_are_correct() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    // Unknown subject → DENY at the first decide (triggers AiOpCtx::audit path)
    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_ghost",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(result.is_err());
    let deny_records: Vec<_> = audit
        .events()
        .iter()
        .filter(|r| r.event_kind.as_str() == "AI_REQUEST_DENY")
        .collect();
    assert_eq!(deny_records.len(), 1, "exactly one deny record");
    for record in &deny_records {
        // From `AiOpCtx`.
        assert_eq!(
            record.policy_hash,
            crate::policy::policy_hash(POLICY_MOCK_STANDARD).unwrap(),
            "policy_hash"
        );
        assert_eq!(record.action, "ai.request", "action");
        assert_eq!(record.subject_id, "u_ghost", "subject_id");
        assert_eq!(
            record.resource_ref, "dst_mock",
            "resource_ref = destination_id"
        );
        assert_eq!(record.provider, "anthropic", "provider");
        assert_eq!(
            record.provider_model_id, "claude-3-5-sonnet",
            "provider_model_id = model"
        );
        // Always 0.
        assert_eq!(record.token_in, 0, "token_in");
        assert_eq!(record.token_out, 0, "token_out");
        assert_eq!(record.token_total, 0, "token_total");
        // From the call.
        assert_eq!(record.decision.as_str(), "deny", "decision");
        assert_eq!(
            record.reason_code.as_str(),
            "SUBJECT_NOT_FOUND",
            "reason_code"
        );
        assert_eq!(record.detail, format!("{WHO};step:ai_decide"), "detail");
    }
}

// -- The record of the intent --

/// The record of the intent has the `key_hash` of the LOADED key, made with the key of the audit
/// log, for each key in `KEY_HASH_VECTORS`. It comes BEFORE `NET_EGRESS_ALLOW`, which names subject
/// and policy.
#[test]
fn ai_request_intent_record_carries_the_keyed_hash_of_the_loaded_key() {
    let _lock = crate::test_support::env_lock();
    for (input, expected, _) in KEY_HASH_VECTORS {
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
        let ks = KillSwitch::new();
        let mut audit = RequestBuffer::new();

        let result = super::ai_request_with_test_agent(
            server.addr(),
            AiRequestParams {
                subject_id: "u_admin",
                who: WHO,
                provider: "anthropic",
                model: "claude-3-5-sonnet",
                request_body: b"{}",
                api_key_loader: Some(&|_: &mut RequestBuffer| Ok(loaded_key(input))),
                destination_id: "dst_mock",
                request: &test_request(),
            },
            &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
            &mut audit,
        );
        assert!(
            result.is_ok(),
            "not vacuous: the request must reach the egress: {result:?}"
        );

        let i = assert_intent_record_pinned(&audit, policy.hash(), expected);
        let egress = audit
            .events()
            .iter()
            .position(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
            .expect("not vacuous: the egress was booked");
        assert!(
            i < egress,
            "the INTENT ({i}) MUST come BEFORE NET_EGRESS_ALLOW ({egress})"
        );
        let record = &audit.events()[egress];
        assert_eq!(
            (
                record.subject_id.as_str(),
                record.action.as_str(),
                record.policy_hash.as_str()
            ),
            ("u_admin", "net.egress.request", policy.hash()),
            "the egress record names the subject of the request and the state"
        );
    }
}

/// No record has the plain SHA-256 of the loaded key, for each key in `KEY_HASH_VECTORS`: with it,
/// whoever reads the chain could check a key that they suspect.
#[test]
fn ai_request_records_never_carry_the_plain_sha256_of_the_key() {
    let _lock = crate::test_support::env_lock();
    for (input, _, plain_sha256) in KEY_HASH_VECTORS {
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
        let ks = KillSwitch::new();
        let mut audit = RequestBuffer::new();

        let result = super::ai_request_with_test_agent(
            server.addr(),
            AiRequestParams {
                subject_id: "u_admin",
                who: WHO,
                provider: "anthropic",
                model: "claude-3-5-sonnet",
                request_body: b"{}",
                api_key_loader: Some(&|_: &mut RequestBuffer| Ok(loaded_key(input))),
                destination_id: "dst_mock",
                request: &test_request(),
            },
            &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
            &mut audit,
        );
        assert!(
            result.is_ok(),
            "not vacuous: the request must reach the egress: {result:?}"
        );

        let intent = audit
            .events()
            .iter()
            .find(|r| r.event_kind.as_str() == "AI_REQUEST_INTENT")
            .expect("not vacuous: the intent was booked");
        let key_hash = intent
            .detail
            .split_once(";key_hash:")
            .and_then(|(_, rest)| rest.split(';').next())
            .expect("the intent has the field key_hash");
        assert_eq!(key_hash.len(), 64, "64 hex characters: {key_hash}");
        for record in audit.events() {
            assert!(
                !record.detail.contains(plain_sha256),
                "the bare SHA-256 of the key is in no record: {}",
                record.detail
            );
        }
    }
}

/// The record of the intent is the same if the transport fails afterwards. Then come
/// `NET_EGRESS_DENY` with TRANSPORT_ERROR and, as the LAST record, exactly one `AI_REQUEST_RESULT`.
#[test]
fn ai_request_intent_record_is_pinned_on_the_transport_error_path() {
    let _lock = crate::test_support::env_lock();
    let (input, expected, _) = KEY_HASH_VECTORS[0];
    let server = MockHttpServer::new(crate::test_support::handler_drop_mid_body);
    let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(loaded_key(input))),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );
    assert!(
        matches!(result, Err(AiConnectorError::Egress)),
        "not vacuous: a transport error is expected, got: {result:?}"
    );

    let i = assert_intent_record_pinned(&audit, policy.hash(), expected);
    let deny = audit
        .events()
        .iter()
        .position(|r| {
            r.event_kind.as_str() == "NET_EGRESS_DENY"
                && r.reason_code.as_str() == "TRANSPORT_ERROR"
        })
        .expect("the egress books NET_EGRESS_DENY TRANSPORT_ERROR");
    let results: Vec<usize> = audit
        .events()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .map(|(idx, _)| idx)
        .collect();
    assert_eq!(results.len(), 1, "exactly ONE AI_REQUEST_RESULT");
    let r = results[0];
    assert_eq!(r, audit.events().len() - 1, "RESULT is the LAST record");
    assert!(
        i < deny && deny < r,
        "the order INTENT ({i}) < NET_EGRESS_DENY ({deny}) < RESULT ({r})"
    );
    assert_eq!(audit.events()[r].detail, RESULT_OF_A_CUT_BODY);
}

// -- The records of AiOpCtx are sanitized in the chain --
//
// I-26 class 5, AUDIT_HMAC_SPEC §6.

#[test]
fn ai_audit_sanitizes_ansi_escape_in_detail() {
    let mut audit = RequestBuffer::new();
    let op = AiOpCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        who: WHO,
        destination_id: "dest",
        provider: "anthropic",
        model: "claude-3",
    };
    op.audit(
        &mut audit,
        EventKind::AiRequestDeny,
        AuditDecision::Deny,
        AuditReason::SubjectNotFound,
        "\x1b[31mEvil-AI\x1b[0m",
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "AI_REQUEST_DENY")
        .expect("AI_REQUEST_DENY audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mEvil-AI0x1b[0m");
}

#[test]
fn ai_audit_at_cap_printable_preserved() {
    // Exactly at the limit of a field, 512.
    let mut audit = RequestBuffer::new();
    let op = AiOpCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        who: WHO,
        destination_id: "dest",
        provider: "anthropic",
        model: "claude-3",
    };
    let input = "Q".repeat(512);
    op.audit(
        &mut audit,
        EventKind::AiRequestResult,
        AuditDecision::None,
        AuditReason::None,
        &input,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap");
}

#[test]
fn ai_audit_over_cap_truncated_with_marker() {
    // Above the limit of a field: 600.
    let mut audit = RequestBuffer::new();
    let op = AiOpCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        who: WHO,
        destination_id: "dest",
        provider: "anthropic",
        model: "claude-3",
    };
    let input = "R".repeat(600);
    op.audit(
        &mut audit,
        EventKind::AiRequestResult,
        AuditDecision::None,
        AuditReason::None,
        &input,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail, format!("{}...", "R".repeat(512)));
}

#[test]
fn ai_audit_chain_remains_verifiable_after_sanitize() {
    // The hash is over the sanitized text.
    let mut audit = RequestBuffer::new();
    let op = AiOpCtx {
        policy_hash: "ph",
        subject_id: "u_test",
        who: WHO,
        destination_id: "dest",
        provider: "anthropic",
        model: "claude-3",
    };
    op.audit(
        &mut audit,
        EventKind::AiRequestDeny,
        AuditDecision::Deny,
        AuditReason::SubjectNotFound,
        "\x1b[31m\x07Attack\x1b[0m",
    );
    let chain = crate::test_support::chained(audit);
    assert_eq!(chain.len(), 1, "fixture: the record reaches the chain");
    chain
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}
