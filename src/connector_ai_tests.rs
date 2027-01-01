//! The tests of `connector_ai`, included via `#[path]` in `connector_ai.rs` (`mod tests`;
//! `super::` = `connector_ai`).

use super::*;
use crate::config::{ProviderDescriptor, ProviderMeta, ProviderRequest};
use crate::kill_switch::KillSwitch;
use crate::policy_schema::{CheckedPolicy, Policy};

fn test_meta() -> ProviderMeta {
    ProviderMeta {
        api_version: "2026-10-21".to_string(),
        content_type: "application/json".to_string(),
        api_path: "/v1/messages".to_string(),
        auth_header_name: "x-api-key".to_string(),
        auth_header_prefix: String::new(),
        version_header_name: "anthropic-version".to_string(),
        model_field_name: "model".to_string(),
    }
}

/// Path and headers for `meta`, through the check of the config (`config.rs::validate_descriptor`).
/// Fixture trap: if that check refuses `meta`, the cell fails.
fn request_with(meta: ProviderMeta) -> ProviderRequest {
    crate::config::validate_descriptor(&ProviderDescriptor {
        name: "anthropic".to_string(),
        host: "mock.local".to_string(),
        port: 443,
        meta,
        #[cfg(feature = "mock-connector")]
        mock: None,
    })
    .expect("fixture: the descriptor passes the check")
}

/// Path and headers for [`test_meta`].
fn test_request() -> ProviderRequest {
    request_with(test_meta())
}

// -- Fixtures --
//
// ⛔ Fixture trap: every destination here is local. No cell calls `ai_request`, which uses the real
// egress; the test agent only connects to the address that the cell gives it. If a denial is ever
// missing, the request reaches the mock and never a real provider.

/// Who asks, as the fields for the records (`caller.rs::Caller::fields`).
const WHO: &str = "conn:7;uid:1000;pid:42;program:git;parents:bash,claude";

/// The key of the audit log here: `loaded_key` makes the `key_hash` with it.
const AUDIT_KEY: [u8; 32] = [7u8; 32];

/// The loaded key `value` with its `key_hash` under `AUDIT_KEY`, as the loader of the daemon gives
/// it (`proxy_ai_routes.rs::provider_key_loader`).
fn loaded_key(value: &str) -> LoadedKey {
    let secret = LoadedSecret::for_test(value);
    let key_hash = crate::audit::KeyedChain::new(&AUDIT_KEY).key_hash(secret.value());
    LoadedKey { secret, key_hash }
}

fn test_api_key() -> LoadedKey {
    loaded_key("sk-test-key-1234567890")
}

/// Keys for the cells about the intent: two vectors of FIPS 180-4, and a key with white space at
/// its ends, upper and lower case and digits (nothing may be trimmed or normalized). Each has the
/// expected `key_hash` under `AUDIT_KEY` and the plain SHA-256 of the key, which no record may
/// carry. The values come from an external oracle (`sha256sum` of coreutils and
/// `openssl dgst -mac HMAC`), not from the libraries of the program.
const KEY_HASH_VECTORS: [(&str, &str, &str); 3] = [
    (
        "abc",
        "c54153a261697bd0cd4386f80fb6ae577fcd8c8d93437369fa48f05cc11d2d05",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "ce69962fe1ef7a82a392b92725cd75c9543ec177794aa895fe54c4ad8fe91442",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        " Sk-Ant-API03 Zz09 ",
        "7dc6e3e57d62423a70ae1d6e0ce75bf25f79d24365fbe51940e0c6e6b025d783",
        "b026aeb3ea10865ed78012af6a58312c28bf00ee72998a753539d8c30d2f7645",
    ),
];

/// There is exactly ONE `AI_REQUEST_INTENT`, with exactly this detail and every field from
/// `AiOpCtx::audit`, and it comes after the last `POLICY_ALLOW`. Returns its index, so the caller
/// can check the order.
fn assert_intent_record_pinned(audit: &RequestBuffer, policy_hash: &str, key_hash: &str) -> usize {
    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    let intents: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter(|(_, k)| **k == "AI_REQUEST_INTENT")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(intents.len(), 1, "exactly ONE AI_REQUEST_INTENT: {kinds:?}");
    let i = intents[0];
    let intent = &audit.events()[i];
    assert_eq!(
        intent.detail,
        format!(
            "{WHO};key_hash:{key_hash};provider:anthropic;model:claude-3-5-sonnet;destination:dst_mock"
        ),
        "INTENT detail"
    );
    assert_eq!(intent.policy_hash, policy_hash, "policy_hash");
    assert_eq!(intent.subject_id, "u_admin", "subject_id");
    assert_eq!(intent.action, "ai.request", "action");
    assert_eq!(intent.decision.as_str(), "", "decision");
    assert_eq!(intent.reason_code.as_str(), "", "reason_code");
    assert_eq!(
        intent.resource_ref, "dst_mock",
        "resource_ref = destination_id"
    );
    assert_eq!(intent.provider, "anthropic", "provider");
    assert_eq!(
        intent.provider_model_id, "claude-3-5-sonnet",
        "provider_model_id = model"
    );
    assert_eq!(intent.token_in, 0, "token_in");
    assert_eq!(intent.token_out, 0, "token_out");
    assert_eq!(intent.token_total, 0, "token_total");
    assert!(intent.tls_info.is_none(), "tls_info");
    let last_allow = kinds
        .iter()
        .rposition(|k| *k == "POLICY_ALLOW")
        .expect("fixture: both POLICY_ALLOW come before the INTENT");
    assert!(
        last_allow < i,
        "the INTENT ({i}) MUST come after the last POLICY_ALLOW ({last_allow}): {kinds:?}"
    );
    i
}

fn test_ctx<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch) -> GatewayCtx<'a> {
    GatewayCtx::at(policy, ks, crate::test_support::decision_time())
}

/// The loader of a request that must end before the key is loaded.
fn key_must_not_load(_: &mut RequestBuffer) -> Result<LoadedKey, SecretStoreError> {
    panic!("the key is loaded before the request is granted")
}

// -- Denied: another provider --

#[test]
fn ai_request_deny_wrong_provider() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "openai",
            model: "gpt-4",
            request_body: b"{}",
            api_key_loader: Some(&key_must_not_load),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    let none = ReasonCode::NoMatchingCapability;
    assert!(
        matches!(result, Err(AiConnectorError::Denied(reason)) if reason == none),
        "{result:?}"
    );

    // The scope of the capability is anthropic and the request asks for openai: the decision and
    // the connector each book their denial.
    let events: Vec<(&str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"),
            ("AI_REQUEST_DENY", "deny", "NO_MATCHING_CAPABILITY"),
        ],
    );
}

// -- Denied: the key cannot be loaded --

/// The secret store cannot give the key: the request was granted until then, and it ends with an
/// `AI_REQUEST_DENY` that names step and cause, after the last grant and without an INTENT. Without
/// it the records would end with the grants of a request that never went out.
#[test]
fn ai_request_books_a_deny_record_when_the_secret_load_fails() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result =
        super::ai_request_with_test_agent(
            server.addr(),
            AiRequestParams {
                subject_id: "u_admin",
                who: WHO,
                provider: "anthropic",
                model: "claude-3-5-sonnet",
                request_body: b"{}",
                api_key_loader: Some(&|_: &mut RequestBuffer| -> Result<
                    LoadedKey,
                    crate::secret_store::SecretStoreError,
                > {
                    Err(crate::secret_store::SecretStoreError::NotFound(
                        "anthropic-api-key".to_string(),
                    ))
                }),
                destination_id: "dst_mock",
                request: &test_request(),
            },
            &test_ctx(&policy, &ks),
            &mut audit,
        );
    assert!(
        matches!(result, Err(AiConnectorError::SecretLoad)),
        "the error of the store stays one (no error of the audit, no type of a denial)"
    );

    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    let last_allow = kinds
        .iter()
        .rposition(|k| *k == "POLICY_ALLOW")
        .expect("fixture: the request is allowed, there are allows");
    let deny = kinds
        .iter()
        .position(|k| *k == "AI_REQUEST_DENY")
        .expect("the failed load has a deny record");
    assert!(
        deny > last_allow,
        "the deny comes after the last allow: {kinds:?}"
    );
    assert_eq!(
        deny,
        kinds.len() - 1,
        "the deny ends the request: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"AI_REQUEST_INTENT"),
        "without a key there is no INTENT: {kinds:?}"
    );
    let record = &audit.events()[deny];
    assert_eq!(
        (
            record.event_kind.as_str(),
            record.decision.as_str(),
            record.reason_code.as_str()
        ),
        ("AI_REQUEST_DENY", "deny", "SECRET_LOAD_FAILED")
    );
    assert_eq!(
        record.detail,
        format!("{WHO};step:secret_load;cause:secret 'anthropic-api-key' not found"),
        "who asked, step and cause, never a value"
    );
    assert_eq!(
        record.policy_hash,
        crate::policy::policy_hash(POLICY_MOCK_STANDARD).unwrap()
    );
    assert_eq!(record.action, "ai.request");
    assert_eq!(record.subject_id, "u_admin");
    assert_eq!(record.resource_ref, "dst_mock");
}

/// The counterpart: if the AUDIT LOG fails while the key is loaded (the anchor of the chain cannot
/// be read), that is `AiConnectorError::Audit` (stage 4 of I-3) and NOT a denial. No denial is
/// booked, and the buffer ends with the grants.
#[test]
fn ai_request_maps_an_audit_error_inside_the_secret_load_without_a_deny_record() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result =
        super::ai_request_with_test_agent(
            server.addr(),
            AiRequestParams {
                subject_id: "u_admin",
                who: WHO,
                provider: "anthropic",
                model: "claude-3-5-sonnet",
                request_body: b"{}",
                api_key_loader: Some(&|_: &mut RequestBuffer| -> Result<
                    LoadedKey,
                    crate::secret_store::SecretStoreError,
                > {
                    Err(crate::secret_store::SecretStoreError::Audit(
                        crate::audit::AuditError::IoError("malformed anchor".to_string()),
                    ))
                }),
                destination_id: "dst_mock",
                request: &test_request(),
            },
            &test_ctx(&policy, &ks),
            &mut audit,
        );
    assert!(
        matches!(
            result,
            Err(AiConnectorError::Audit(crate::audit::AuditError::IoError(ref m)))
                if m == "malformed anchor"
        ),
        "an error of the audit in the load is an error of the audit, not of the secret"
    );
    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        !kinds.contains(&"AI_REQUEST_DENY"),
        "no deny record for an error of the audit: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"AI_REQUEST_INTENT"),
        "no INTENT: {kinds:?}"
    );
    assert_eq!(
        kinds.last().copied(),
        Some("POLICY_ALLOW"),
        "the buffer ends at the allow: {kinds:?}"
    );
}

// -- Denied: ai.request is allowed, net.egress.request is not --

#[test]
fn ai_request_deny_net_egress_denied() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    // ai.request fits, but the destination is outside of cap_net_req.
    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&key_must_not_load),
            destination_id: "dst_other",
            request: &test_request(),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    let none = ReasonCode::NoMatchingCapability;
    assert!(
        matches!(result, Err(AiConnectorError::Denied(reason)) if reason == none),
        "{result:?}"
    );

    // The first decision allows, the second one denies.
    let events: Vec<(&str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("POLICY_ALLOW", "allow", "CAPABILITY_MATCHED"),
            ("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"),
            ("AI_REQUEST_DENY", "deny", "NO_MATCHING_CAPABILITY"),
        ],
    );
    // The denial comes from the decision about the net.
    assert_eq!(
        audit.events()[2].detail,
        format!("{WHO};step:net_decide;reason:NO_MATCHING_CAPABILITY")
    );
}

// -- Denied: the kill switch --

#[test]
fn ai_request_deny_kill_switch() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    ks.trigger(
        &mut crate::audit::AuditStore::new(),
        "ph",
        "test_operator",
        1,
    )
    .expect("test: unexpected audit error");
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&key_must_not_load),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    let active = ReasonCode::KillSwitchActive;
    assert!(
        matches!(result, Err(AiConnectorError::Denied(reason)) if reason == active),
        "{result:?}"
    );
    let events: Vec<(&str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
            ("AI_REQUEST_DENY", "deny", "KILL_SWITCH_ACTIVE"),
        ],
    );
}

// -- What the records of a request carry --

#[path = "connector_ai_records_tests.rs"]
mod records;

// -- Denied: the body is too large --

/// A body above `max_payload_bytes` ends with `PAYLOAD_TOO_LARGE` before anything is sent, without
/// an INTENT. ⛔ Fixture trap: the destination is the local mock, so without the check the request
/// would reach the mock and no real provider.
#[test]
fn ai_request_deny_payload_too_large() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    // max_payload_bytes is 10.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_MOCK_STANDARD).unwrap();
    v["capabilities"][0]["limits"]["max_payload_bytes"] = serde_json::json!(10);
    let policy = policy_with_port(&v.to_string(), server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    // 20 bytes.
    let body = b"01234567890123456789";
    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: body,
            api_key_loader: Some(&key_must_not_load),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(
        matches!(
            result,
            Err(AiConnectorError::RequestTooLarge {
                bytes: 20,
                limit: 10
            })
        ),
        "expected the size and the limit, got: {result:?}"
    );

    // After the two grants there is only the denial: no INTENT and no HTTP call.
    let events: Vec<(&str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.reason_code.as_str(), &*r.detail))
        .collect();
    let detail =
        format!("{WHO};capability:cap_ai_req;observed_bytes:20;limit_bytes:10;side_effect:none");
    let refused = ("PAYLOAD_TOO_LARGE", "PAYLOAD_TOO_LARGE", &*detail);
    assert_eq!(events[2..], [refused], "{events:?}");
}

// -- Requests to the mock server --

use crate::test_support::MockHttpServer;

/// A policy with a very short limit of the run time (100 ms).
const POLICY_SHORT_RUNTIME: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true }
    ],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_req", "cap_net_req"] }],
    "capabilities": [
        {
            "id": "cap_ai_req",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["claude-3-5-sonnet"] },
            "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 65536, "max_runtime_ms": 100, "max_output_bytes": 262144 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net_req",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_mock"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [{ "id": "dst_mock", "host": "mock.local", "port": 9999, "ip_pins": [] }]
    },
    "audit": {}
}"#;

/// For the cells at the limit of the response; `policy_with_output_limit` sets that of `cap_ai_req`
/// for each of them.
const POLICY_OUTPUT_LIMIT: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true }
    ],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_req", "cap_net_req"] }],
    "capabilities": [
        {
            "id": "cap_ai_req",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["claude-3-5-sonnet"] },
            "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 65536, "max_runtime_ms": 20000, "max_output_bytes": 50 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net_req",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_mock"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [{ "id": "dst_mock", "host": "mock.local", "port": 9999, "ip_pins": [] }]
    },
    "audit": {}
}"#;

/// A policy that allows the request to the mock server.
const POLICY_MOCK_STANDARD: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true }
    ],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_req", "cap_net_req"] }],
    "capabilities": [
        {
            "id": "cap_ai_req",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["claude-3-5-sonnet"] },
            "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 65536, "max_runtime_ms": 20000, "max_output_bytes": 262144 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net_req",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_mock"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [{ "id": "dst_mock", "host": "mock.local", "port": 9999, "ip_pins": [] }]
    },
    "audit": {}
}"#;

/// Two capabilities each for `ai.request` and `net.egress.request`, and two destinations.
/// `cap_ai_other` covers another model and allows a body of 1 byte, and `cap_net_dead` covers only
/// `dst_dead` (`dead.example`); `cap_ai_req` and `cap_net_req` are as in `POLICY_MOCK_STANDARD`.
///
/// Fixture trap: what the request needs always comes second. Code that takes the first capability
/// or the first destination denies the body or books `dead.example`.
const POLICY_TWO_DESTINATIONS: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true }
    ],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_other", "cap_ai_req", "cap_net_dead", "cap_net_req"] }],
    "capabilities": [
        {
            "id": "cap_ai_other",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["claude-other"] },
            "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 1, "max_runtime_ms": 20000, "max_output_bytes": 262144 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_ai_req",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["claude-3-5-sonnet"] },
            "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 65536, "max_runtime_ms": 20000, "max_output_bytes": 262144 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net_dead",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_dead"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net_req",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_mock"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [
            { "id": "dst_dead", "host": "dead.example", "port": 443, "ip_pins": [] },
            { "id": "dst_mock", "host": "mock.local", "port": 9999, "ip_pins": [] }
        ]
    },
    "audit": {}
}"#;

/// The policy `json` with the port of the mock server at `dst_mock`, loaded as in the program.
fn policy_with_port(json: &str, port: u16) -> CheckedPolicy {
    let mut policy = Policy::parse(json).unwrap();
    for entry in &mut policy.network.allowlist {
        if entry.id == "dst_mock" {
            entry.port = port;
        }
    }
    crate::test_support::checked_policy(&policy)
}

/// `POLICY_OUTPUT_LIMIT` with `max_output_bytes` = `limit` at `cap_ai_req` and the port of the mock
/// server, loaded as in the program.
fn policy_with_output_limit(limit: u64, port: u16) -> CheckedPolicy {
    let mut v: serde_json::Value =
        serde_json::from_str(POLICY_OUTPUT_LIMIT).expect("fixture: the policy is JSON");
    let capability = v["capabilities"]
        .as_array_mut()
        .expect("fixture: the capabilities are a list")
        .iter_mut()
        .find(|capability| capability["id"] == "cap_ai_req")
        .expect("fixture: the policy names cap_ai_req");
    capability["limits"]["max_output_bytes"] = serde_json::json!(limit);
    policy_with_port(&v.to_string(), port)
}

/// A run time above the limit, and NO response arrives: the caller gets the error of the transport,
/// and the run time is booked all the same. ⛔ This is about the RECORD and not about a denial,
/// since `max_runtime_ms` only observes here (`POLICY_SPEC` §4.6). For a response that does arrive
/// see `ai_request_runtime_exceeded_must_not_discard_the_answer`.
#[test]
fn ai_request_runtime_exceeded_on_transport_error_still_audits() {
    let _lock = crate::test_support::env_lock();
    // handler_hang never answers, so the egress waits until the end of the exchange (500 ms),
    // while max_runtime_ms is 100.
    let server = MockHttpServer::new(crate::test_support::handler_hang);
    let policy = policy_with_port(POLICY_SHORT_RUNTIME, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent_timeouts(
        server.addr(),
        std::time::Duration::from_millis(5000),
        std::time::Duration::from_millis(500),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    // There is no response that could be passed on. The run time is checked whatever the outcome of
    // the call is.
    assert!(
        matches!(result, Err(AiConnectorError::AnswerTimeout)),
        "without an answer that arrives, the transport error comes through, got: {result:?}"
    );

    let rt_event = audit
        .events()
        .iter()
        .find(|r| r.event_kind.as_str() == "RUNTIME_EXCEEDED");
    assert!(rt_event.is_some(), "must have RUNTIME_EXCEEDED audit event");
    let rt = rt_event.unwrap();
    assert_eq!(rt.reason_code.as_str(), "RUNTIME_EXCEEDED");
    assert_eq!(
        rt.decision.as_str(),
        "",
        "a value that is observed, no rejection (MATRIX_RULES §V.12)"
    );
    assert_over_the_runtime(&rt.detail, 100);
}

/// `detail` is that of `RUNTIME_EXCEEDED` at `cap_ai_req`, with a measured time above `limit_ms`.
fn assert_over_the_runtime(detail: &str, limit_ms: u64) {
    let elapsed = detail
        .strip_prefix("capability:cap_ai_req;elapsed_ms:")
        .and_then(|rest| {
            rest.strip_suffix(&format!(";limit_ms:{limit_ms};side_effect:request_sent"))
        })
        .and_then(|ms| ms.parse::<u64>().ok());
    assert!(elapsed.is_some_and(|ms| ms > limit_ms), "{detail}");
}

/// A 2xx response one byte above `max_output_bytes` (300000 bytes from `handler_large_body`) is
/// refused by the egress with `RESPONSE_TOO_LARGE`. The request ends with `AI_REQUEST_RESULT`
/// transport_error, and the caller gets the class of its own for this limit.
#[test]
fn ai_request_output_too_large_denies() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_body);
    let port = server.addr().port();
    let policy = policy_with_output_limit(299_999, port);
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
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    assert!(
        matches!(
            result,
            Err(AiConnectorError::ResponseTooLarge { limit: 299_999 })
        ),
        "an answer over the limit ends in its own class, got (status, body length): {:?}",
        result
            .as_ref()
            .map(|response| (response.status, response.body.len()))
    );
    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "POLICY_ALLOW",
            "POLICY_ALLOW",
            "AI_REQUEST_INTENT",
            "NET_EGRESS_DENY",
            "AI_REQUEST_RESULT"
        ]
    );
    let deny = &audit.events()[3];
    let deny_detail = format!("mock.local:{port} response body exceeds limit 299999 bytes");
    assert_eq!(
        (
            deny.decision.as_str(),
            deny.reason_code.as_str(),
            deny.detail.as_str()
        ),
        ("deny", "RESPONSE_TOO_LARGE", deny_detail.as_str())
    );
    assert_eq!(
        audit.events()[4].detail,
        "status:transport_error;provider:anthropic;model:claude-3-5-sonnet;\
         error:response too large: exceeds limit of 299999 bytes"
    );
}

/// A 2xx response of exactly `max_output_bytes` (300000 bytes, `handler_large_body`) gets through.
#[test]
fn ai_request_admits_an_answer_exactly_at_the_output_limit() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_body);
    let policy = policy_with_output_limit(300_000, server.addr().port());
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
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    let response = result.expect("an answer exactly at the limit passes");
    assert_eq!((response.status, response.body.len()), (200, 300_000));
    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "POLICY_ALLOW",
            "POLICY_ALLOW",
            "AI_REQUEST_INTENT",
            "NET_EGRESS_ALLOW",
            "AI_REQUEST_RESULT"
        ]
    );
    assert_eq!(
        audit.events()[4].detail,
        "status:success;http_status:200;provider:anthropic;model:claude-3-5-sonnet"
    );
}

#[test]
fn ai_request_success_full_audit_chain() {
    let _lock = crate::test_support::env_lock();
    // A 200 with the numbers of tokens, and every record of the request.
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
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    let resp = result.expect("should succeed");
    assert_eq!(resp.status, 200);

    let kinds: Vec<_> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "POLICY_ALLOW",
            "POLICY_ALLOW",
            "AI_REQUEST_INTENT",
            "NET_EGRESS_ALLOW",
            "AI_REQUEST_RESULT"
        ],
        "ai, net, the way out and its result"
    );

    // The body has usage {input_tokens: 10, output_tokens: 20}.
    let result_rec = &audit.events()[4];
    assert_eq!(
        result_rec.detail,
        "status:success;http_status:200;provider:anthropic;model:claude-3-5-sonnet"
    );
    assert_eq!(result_rec.token_in, 10);
    assert_eq!(result_rec.token_out, 20);
    assert_eq!(result_rec.token_total, 30);

    // The key is in no record.
    for record in audit.events() {
        let all = format!(
            "{} {} {}",
            record.detail,
            record.reason_code.as_str(),
            record.event_kind.as_str()
        );
        assert!(!all.contains("sk-test-key"), "secret leaked into audit");
    }
}

/// For the caller, a certificate that fits no pin is `CertificateChanged`, the limit of the
/// response is `ResponseTooLarge`, an answer that did not come in time is `AnswerTimeout`, and any
/// other error of the egress is `Egress`, also one of TLS with the same text and a read timeout.
#[test]
fn a_pin_mismatch_is_a_changed_certificate_and_every_other_egress_error_stays_apart() {
    use crate::egress::EgressError;
    let of = |err| super::connector_error_of(&err);
    let message = "certificate fingerprint mismatch";
    let pin = of(EgressError::CertPinMismatch(message.into()));
    assert!(matches!(pin, AiConnectorError::CertificateChanged));
    let tls = of(EgressError::TlsError(message.into()));
    assert!(matches!(tls, AiConnectorError::Egress));
    let length = of(EgressError::ResponseTooLarge { limit: 7 });
    assert!(matches!(
        length,
        AiConnectorError::ResponseTooLarge { limit: 7 }
    ));
    let late = of(EgressError::AnswerTimeout);
    assert!(matches!(late, AiConnectorError::AnswerTimeout));
    let read = of(EgressError::ReadTimeout);
    assert!(matches!(read, AiConnectorError::Egress));
}

// -- An error of the transport --

#[test]
fn ai_request_transport_error_via_mock() {
    let _lock = crate::test_support::env_lock();
    // handler_drop_mid_body announces 10000 bytes and sends 5.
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
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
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

    let kinds: Vec<_> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "POLICY_ALLOW",
            "POLICY_ALLOW",
            "AI_REQUEST_INTENT",
            "NET_EGRESS_DENY",
            "AI_REQUEST_RESULT"
        ]
    );
    assert_eq!(audit.events()[4].detail, RESULT_OF_A_CUT_BODY);
}

/// The result if the server closes in the middle of the body (`handler_drop_mid_body`); it has no
/// key and no header of the request.
const RESULT_OF_A_CUT_BODY: &str =
    "status:transport_error;provider:anthropic;model:claude-3-5-sonnet;error:transport error: read error: expected 10000 body bytes, got 5";

/// I-8: every header value of a request is in a `Zeroizing<String>`, which is zeroed when dropped.
/// The compiler checks this, as in
/// `http_client_requests_tests.rs::request_buffer_is_zeroize_on_drop`: with a plain `String` the
/// cell does not compile. The cells in `secret_tests.rs` show that `Zeroizing<String>` really is
/// zeroed. Fixture trap: the auth value must carry the key itself.
#[test]
fn request_header_values_are_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let key = LoadedSecret::for_test("sk-pin-secret");
    let headers = test_request().headers(Some(&key));
    for (_, value) in &headers {
        pin(value.buffer());
    }
    assert!(
        headers
            .iter()
            .any(|(_, value)| value.expose() == "sk-pin-secret"),
        "FIXTURE TRAP: the auth value must carry the key"
    );
}

/// `ProviderRequest::headers` gives exactly these headers in this order: the auth header with
/// prefix and key, `Content-Type`, and the version if there is one. The auth header needs both a
/// name and a key; with only one of them there is none.
#[test]
fn request_headers_carry_auth_content_type_and_optional_version() {
    fn pairs(request: &ProviderRequest, key: Option<&LoadedSecret>) -> Vec<(String, String)> {
        request
            .headers(key)
            .iter()
            .map(|(name, value)| (name.as_str().to_string(), value.expose().to_string()))
            .collect()
    }
    let header = |name: &str, value: &str| (name.to_string(), value.to_string());
    let key = LoadedSecret::for_test("sk-content-secret");
    let bearer = request_with(ProviderMeta {
        auth_header_prefix: "Bearer ".to_string(),
        ..test_meta()
    });

    assert_eq!(
        pairs(&bearer, Some(&key)),
        vec![
            header("x-api-key", "Bearer sk-content-secret"),
            header("Content-Type", "application/json"),
            header("anthropic-version", "2026-10-21"),
        ]
    );
    assert_eq!(
        pairs(&bearer, None),
        vec![
            header("Content-Type", "application/json"),
            header("anthropic-version", "2026-10-21"),
        ]
    );

    // Without a name for the auth header a loaded key gives none.
    let no_auth = request_with(ProviderMeta {
        auth_header_name: String::new(),
        ..test_meta()
    });
    assert_eq!(
        pairs(&no_auth, Some(&key)),
        vec![
            header("Content-Type", "application/json"),
            header("anthropic-version", "2026-10-21"),
        ]
    );

    // Without a version (name and value empty) there is no header for it.
    let no_version = request_with(ProviderMeta {
        version_header_name: String::new(),
        api_version: String::new(),
        ..test_meta()
    });
    assert_eq!(
        pairs(&no_version, None),
        vec![header("Content-Type", "application/json")]
    );
}

// -- The tokens of an answer --

#[path = "connector_ai_tokens_tests.rs"]
mod tokens;

// -- A provider without a key --

/// A request to a provider that needs no key gets through: its intent has key_hash:none, and its
/// result is a success. The counterpart with a key:
/// `ai_request_intent_record_carries_the_keyed_hash_of_the_loaded_key`.
#[test]
fn ai_request_no_auth_provider_succeeds() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = policy_with_port(POLICY_MOCK_STANDARD, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    // Neither an auth header nor one for the version.
    let no_auth_meta = ProviderMeta {
        api_version: String::new(),
        content_type: "application/json".to_string(),
        api_path: "/v1/data".to_string(),
        auth_header_name: String::new(),
        auth_header_prefix: String::new(),
        version_header_name: String::new(),
        model_field_name: "model".to_string(),
    };

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: None,
            destination_id: "dst_mock",
            request: &request_with(no_auth_meta),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    assert!(result.is_ok(), "no-auth provider must succeed: {result:?}");

    assert_intent_record_pinned(&audit, policy.hash(), "none");

    let result_rec = audit
        .events()
        .iter()
        .find(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .expect("RESULT event must exist for no-auth request");
    assert_eq!(
        result_rec.detail,
        "status:success;http_status:200;provider:anthropic;model:claude-3-5-sonnet"
    );
}

/// The counterpart: a request without a key is denied like any other if no capability fits.
#[test]
fn ai_request_no_auth_still_denied_without_a_capability() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let policy = Policy::parse_checked(POLICY_MOCK_STANDARD).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let no_auth_meta = ProviderMeta {
        api_version: String::new(),
        content_type: "application/json".to_string(),
        api_path: "/v1/data".to_string(),
        auth_header_name: String::new(),
        auth_header_prefix: String::new(),
        version_header_name: String::new(),
        model_field_name: "model".to_string(),
    };

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "public-api",
            model: "none",
            request_body: b"{}",
            api_key_loader: None,
            destination_id: "dst_public",
            request: &request_with(no_auth_meta),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );

    let none = ReasonCode::NoMatchingCapability;
    assert!(
        matches!(result, Err(AiConnectorError::Denied(reason)) if reason == none),
        "no-auth without a capability must be denied: {result:?}"
    );
    let events: Vec<(&str, &str, &str)> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"),
            ("AI_REQUEST_DENY", "deny", "NO_MATCHING_CAPABILITY"),
        ],
    );
}

/// `max_runtime_ms` only OBSERVES a whole response (`POLICY_SPEC` §4.6): one that arrives late is
/// passed on, and the run time is booked. Without a response see
/// `ai_request_runtime_exceeded_on_transport_error_still_audits`.
///
/// ⛔ Fixture traps:
/// - The run time is measured in WHOLE milliseconds, and a local call takes 0, which is above no
///   limit. So the handler must wait; `max_runtime_ms` = 1 alone is not enough.
/// - That is why the cell first checks that there is a `RUNTIME_EXCEEDED` at all.
/// - The handler answers with `usage`, which gives the 30 tokens.
#[test]
fn ai_request_runtime_exceeded_must_not_discard_the_answer() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_slow_ok_200_json);
    let mut v: serde_json::Value = serde_json::from_str(POLICY_SHORT_RUNTIME).unwrap();
    v["capabilities"][0]["limits"]["max_runtime_ms"] = serde_json::json!(1);
    let policy = policy_with_port(&v.to_string(), server.addr().port());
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
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    // FIRST: the run time really was above the limit.
    let rt = audit
        .events()
        .iter()
        .find(|r| r.event_kind.as_str() == "RUNTIME_EXCEEDED")
        .expect("not vacuous: the time limit MUST have taken hold");
    assert_over_the_runtime(&rt.detail, 1);

    // The response is passed on.
    let resp = result.expect(
        "POLICY_SPEC §4.6: max_runtime_ms is a value that is observed: the answer that arrived \
         must not be thrown away",
    );
    assert_eq!(resp.status, 200, "the status of the provider is kept");

    // Its tokens are in the RESULT.
    let res = audit
        .events()
        .iter()
        .find(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .expect("without a RESULT record the costs are not recorded");
    assert_eq!(
        res.token_total, 30,
        "the real tokens of the provider belong in the chain"
    );
}

// -- `ai.request` as a stream --

#[path = "connector_ai_stream_tests.rs"]
mod stream;

// -- The destination, the request line and the headers of the provider --

/// Destination and limits come from the grants: with two destinations and two capabilities each,
/// the request goes to the one it asked for, under the limits of the capability that covers it.
#[test]
fn ai_request_egresses_to_the_requested_of_two_destinations() {
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let port = server.addr().port();
    let policy = policy_with_port(POLICY_TWO_DESTINATIONS, port);
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &ctx,
        &mut audit,
    );
    assert!(
        result.is_ok(),
        "the request reaches its destination: {result:?}"
    );
    let expected = format!("mock.local:{port} 200");
    let allows: Vec<(&str, &str)> = audit
        .events()
        .iter()
        .filter(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
        .map(|r| (r.resource_ref.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(allows, vec![("mock.local", expected.as_str())]);
}

/// The request line has the path of the provider, and the `Host` header the host and the port of
/// the destination. The mock sends back the head that it has received
/// (`handler_echo_request_head`).
#[test]
fn ai_request_writes_the_request_line_of_the_provider() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_echo_request_head);
    let port = server.addr().port();
    let policy = policy_with_port(POLICY_MOCK_STANDARD, port);
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let meta = ProviderMeta {
        api_path: "/v1/data".to_string(),
        auth_header_name: String::new(),
        ..test_meta()
    };

    let response = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: None,
            destination_id: "dst_mock",
            request: &request_with(meta),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .expect("the echo answers 200");
    assert_eq!(
        String::from_utf8_lossy(&response.body),
        head_without_auth(port)
    );
}

/// The head of a request to `/v1/data` without a key, for the destination at `port`.
fn head_without_auth(port: u16) -> String {
    format!(
        "POST /v1/data HTTP/1.1\r\nHost: mock.local:{port}\r\nContent-Length: 2\r\n\
         Connection: close\r\nContent-Type: application/json\r\n\
         anthropic-version: 2026-10-21\r\n"
    )
}

/// The headers of the provider come behind those of the gateway, in this order: auth with prefix
/// and key, `Content-Type`, version.
#[test]
fn ai_request_writes_the_headers_of_the_provider() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_echo_request_head);
    let port = server.addr().port();
    let policy = policy_with_port(POLICY_MOCK_STANDARD, port);
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let meta = ProviderMeta {
        auth_header_name: "Authorization".to_string(),
        auth_header_prefix: "Bearer ".to_string(),
        ..test_meta()
    };

    let response = super::ai_request_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &request_with(meta),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .expect("the echo answers 200");
    let head = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: mock.local:{port}\r\nContent-Length: 2\r\n\
         Connection: close\r\nAuthorization: Bearer sk-test-key-1234567890\r\n\
         Content-Type: application/json\r\nanthropic-version: 2026-10-21\r\n"
    );
    assert_eq!(String::from_utf8_lossy(&response.body), head.as_str());
}
