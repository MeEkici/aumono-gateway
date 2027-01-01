//! The tests of `decision`, included via `#[path]` in `decision.rs` (`mod tests`; `super::` =
//! `decision`): the policies and helpers that several child modules use, the child modules, and the
//! cells about the types, what a grant carries, whose capabilities count and in which order, and
//! the properties of every decision.
//!
//! E3 stands for level 3 of MATRIX_RULES §V.9: the fields of the record are checked.

use super::*;
use crate::audit::AuditStore;
use crate::kill_switch::KillSwitch;
use crate::policy_schema::{CheckedDestination, CheckedPolicy, Policy};
use serde_json::{json, Value};
use std::time::SystemTime;

// -- Policies and helpers --

const POLICY_OFFLINE: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true },
        { "id": "u_disabled", "is_enabled": false }
    ],
    "roles": [{ "id": "r_admin", "capability_refs": ["cap_bind"] }],
    "capabilities": [{
        "id": "cap_bind",
        "action": "gateway.bind",
        "scope": { "address": "127.0.0.1" },
        "limits": { "max_calls_per_minute": 60 },
        "ttl_seconds": 0
    }],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_admin"], "binding_enabled": true }],
    "network": { "offline_mode": true, "allowlist": [] },
    "audit": {}
}"#;

const POLICY_EGRESS: &str = r#"{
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
            "scope": { "destinations": ["dst_anthropic_443"] },
            "limits": { "max_calls_per_minute": 20 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [{ "id": "dst_anthropic_443", "host": "api.anthropic.com", "port": 443, "ip_pins": [] }]
    },
    "audit": {}
}"#;

/// The context of a cell at `test_support::decision_time`.
fn test_ctx<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch) -> GatewayCtx<'a> {
    GatewayCtx::at(policy, ks, crate::test_support::decision_time())
}

/// The reason why it is denied; if it is allowed, the cell fails.
#[track_caller]
fn denied<G: std::fmt::Debug>(decision: Decision<G>) -> ReasonCode {
    match decision {
        Decision::Deny(reason) => reason,
        Decision::Allow(grant) => panic!("expected a deny, got an allow: {grant:?}"),
    }
}

/// The grant; if it is denied, the cell fails.
#[track_caller]
fn allowed<G>(decision: Decision<G>) -> G {
    match decision {
        Decision::Allow(grant) => grant,
        Decision::Deny(reason) => panic!("expected an allow, got {reason:?}"),
    }
}

/// `POLICY_OFFLINE` with the limit of calls `max` at `cap_bind`.
fn offline_policy_with_limit(max: u64) -> String {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = json!(max);
    v.to_string()
}

// -- The kill switch --

#[path = "decision_kill_switch_tests.rs"]
mod kill_switch;

// -- The scope of a capability --

#[path = "decision_scopes_tests.rs"]
mod scopes;

// -- The limit of calls, the TTL and the time of a decision --

#[path = "decision_limits_tests.rs"]
mod limits;

// -- The records of a decision --

#[path = "decision_records_tests.rs"]
mod records;

// -- The types --

/// Every variant exactly once. `reason_code_index` has no wildcard arm: with a new or removed
/// variant this does not compile, and one that is missing in the list leaves a gap in the indices.
const EVERY_REASON_CODE: [ReasonCode; 9] = [
    ReasonCode::KillSwitchActive,
    ReasonCode::SubjectNotFound,
    ReasonCode::SubjectDisabled,
    ReasonCode::NoMatchingCapability,
    ReasonCode::CapabilityMatched,
    ReasonCode::BindingDisabled,
    ReasonCode::RateLimitExceeded { per_minute: 1 },
    ReasonCode::CapabilityTtlExpired,
    ReasonCode::ModelNotAllowed,
];

fn reason_code_index(code: ReasonCode) -> usize {
    match code {
        ReasonCode::KillSwitchActive => 0,
        ReasonCode::SubjectNotFound => 1,
        ReasonCode::SubjectDisabled => 2,
        ReasonCode::NoMatchingCapability => 3,
        ReasonCode::CapabilityMatched => 4,
        ReasonCode::BindingDisabled => 5,
        ReasonCode::RateLimitExceeded { .. } => 6,
        ReasonCode::CapabilityTtlExpired => 7,
        ReasonCode::ModelNotAllowed => 8,
    }
}

/// The words of the decisions in the audit, from a fixed list (`POLICY_SPEC` §6).
#[test]
fn reason_code_as_str_deterministic() {
    let mut indices: Vec<usize> = EVERY_REASON_CODE
        .iter()
        .map(|code| reason_code_index(*code))
        .collect();
    indices.sort_unstable();
    assert_eq!(
        indices,
        (0..EVERY_REASON_CODE.len()).collect::<Vec<_>>(),
        "every variant exactly once"
    );
    let wire: Vec<&str> = EVERY_REASON_CODE.iter().map(|code| code.as_str()).collect();
    assert_eq!(
        wire,
        vec![
            "KILL_SWITCH_ACTIVE",
            "SUBJECT_NOT_FOUND",
            "SUBJECT_DISABLED",
            "NO_MATCHING_CAPABILITY",
            "CAPABILITY_MATCHED",
            "BINDING_DISABLED",
            "RATE_LIMIT_EXCEEDED",
            "CAPABILITY_TTL_EXPIRED",
            "MODEL_NOT_ALLOWED",
        ]
    );
}

/// `GatewayCtx` always has a checked policy, and `decide` reads it only there: a decision without a
/// policy cannot be written.
#[test]
fn gateway_ctx_and_decide_take_a_present_policy() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).expect("fixture: the offline policy loads");
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let held: &CheckedPolicy = ctx.policy();
    assert!(std::ptr::eq(held, &policy));
    let mut audit = AuditStore::new();
    let decision = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &ctx,
        &mut audit,
    )
    .expect("fixture: the audit takes the record");
    assert!(std::ptr::eq(
        allowed(decision).capability(),
        policy.bindings()[0].roles()[0].bind()[0].as_ref()
    ));
}

/// Two destinations; the capability for the network allows both.
const POLICY_TWO_DESTINATIONS: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [{ "id": "r_net", "capability_refs": ["cap_net"] }],
    "capabilities": [{
        "id": "cap_net",
        "action": "net.egress.request",
        "scope": { "destinations": ["dst_first", "dst_second"] },
        "limits": { "max_calls_per_minute": 60 },
        "ttl_seconds": 0
    }],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_net"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [
            { "id": "dst_first", "host": "first.example.com", "port": 443, "ip_pins": [] },
            { "id": "dst_second", "host": "second.example.com", "port": 443, "ip_pins": [] }
        ]
    },
    "audit": {}
}"#;

/// Two capabilities for `ai.request` with different limits; the second one allows `openai`.
const POLICY_TWO_AI_CAPABILITIES: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_first", "cap_ai_second", "cap_net"] }],
    "capabilities": [
        {
            "id": "cap_ai_first",
            "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["*"] },
            "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1024, "max_runtime_ms": 1000, "max_output_bytes": 1024 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_ai_second",
            "action": "ai.request",
            "scope": { "providers": ["openai"], "models": ["*"] },
            "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 2048, "max_runtime_ms": 1000, "max_output_bytes": 1024 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_net",
            "action": "net.egress.request",
            "scope": { "destinations": ["dst_first"] },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [
            { "id": "dst_first", "host": "first.example.com", "port": 443, "ip_pins": [] }
        ]
    },
    "audit": {}
}"#;

/// A grant for the network has the allowlist entry of its destination, the one from the scope of
/// its capability: nobody looks it up again afterwards.
#[test]
fn a_destination_grant_carries_its_allowlist_entry() {
    let policy = Policy::parse_checked(POLICY_TWO_DESTINATIONS)
        .expect("fixture: the two-destination policy loads");
    let ks = KillSwitch::new();
    let ctx = GatewayCtx::at(&policy, &ks, crate::test_support::decision_time());
    let mut audit = AuditStore::new();
    let decision = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_second",
        },
        &ctx,
        &mut audit,
    )
    .expect("fixture: the audit takes the record");
    let grant = match decision {
        Decision::Allow(grant) => grant,
        Decision::Deny(reason) => panic!("expected an allow, got {reason:?}"),
    };
    let capability: &CheckedCapability<NetScope<NetEgress>, ()> = grant.capability();
    let resolved = &policy.bindings()[0].roles()[0].egress()[0];
    assert!(std::ptr::eq(capability, resolved.as_ref()));
    let destination: &CheckedDestination = grant.destination();
    assert_eq!(
        (destination.id(), destination.host()),
        ("dst_second", "second.example.com")
    );
    assert!(std::ptr::eq(
        destination,
        resolved
            .scope
            .destination("dst_second")
            .expect("fixture: the scope names dst_second")
    ));
}

/// A grant has the capability that matched, so the caller reads its limits there.
#[test]
fn a_capability_grant_carries_the_matched_capability() {
    let policy = Policy::parse_checked(POLICY_TWO_AI_CAPABILITIES)
        .expect("fixture: the two-capability policy loads");
    let ks = KillSwitch::new();
    let ctx = GatewayCtx::at(&policy, &ks, crate::test_support::decision_time());
    let mut audit = AuditStore::new();
    let decision = decide(
        "u_admin",
        &AiAsk {
            provider: "openai",
            model: "gpt-4",
        },
        &ctx,
        &mut audit,
    )
    .expect("fixture: the audit takes the record");
    let grant = match decision {
        Decision::Allow(grant) => grant,
        Decision::Deny(reason) => panic!("expected an allow, got {reason:?}"),
    };
    let capability: &CheckedCapability<AiScope, ExecLimits> = grant.capability();
    assert!(std::ptr::eq(
        capability,
        policy.bindings()[0].roles()[0].ai()[1].as_ref()
    ));
    assert_eq!(capability.limits.max_payload_bytes, 2048);
}

/// A capability allows only its own action: egress and tunnel have the same form of scope, and only
/// the action tells them apart.
#[test]
fn a_capability_grants_only_its_own_action() {
    let egress_only = Policy::parse_checked(POLICY_TWO_DESTINATIONS)
        .expect("fixture: the two-destination policy loads");
    let mut v: serde_json::Value = serde_json::from_str(POLICY_TWO_DESTINATIONS).unwrap();
    v["capabilities"][0]["action"] = json!("net.tunnel");
    // Fixture trap: `net.tunnel` requires the three execution limits.
    v["capabilities"][0]["limits"] = json!({
        "max_calls_per_minute": 60,
        "max_payload_bytes": 1024,
        "max_runtime_ms": 1000,
        "max_output_bytes": 1024
    });
    let tunnel_only =
        Policy::parse_checked(&v.to_string()).expect("fixture: the tunnel variant loads");
    let ks = KillSwitch::new();
    let egress = EgressAsk {
        destination_id: "dst_first",
    };
    let tunnel = TunnelAsk {
        destination_id: "dst_first",
    };
    let mut audit = AuditStore::new();

    // The same destination in the scope of the other action: no capability fits.
    let d = decide("u_admin", &tunnel, &test_ctx(&egress_only, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let d = decide("u_admin", &egress, &test_ctx(&tunnel_only, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);

    // The counterpart: with its own action the capability allows it.
    let d = decide("u_admin", &egress, &test_ctx(&egress_only, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert!(std::ptr::eq(
        allowed(d).capability(),
        egress_only.bindings()[0].roles()[0].egress()[0].as_ref()
    ));
    let d = decide("u_admin", &tunnel, &test_ctx(&tunnel_only, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert!(std::ptr::eq(
        allowed(d).capability(),
        tunnel_only.bindings()[0].roles()[0].tunnel()[0].as_ref()
    ));
}

// -- Subject and binding --

#[test]
fn subject_not_found_denies() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "ghost",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::SubjectNotFound);
    // E3 (§V.9): exactly this record is booked.
    let events: Vec<_> = audit
        .records()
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
        events,
        vec![("POLICY_DENY", "deny", "SUBJECT_NOT_FOUND", "")]
    );
}

#[test]
fn subject_disabled_denies() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_disabled",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::SubjectDisabled);
    // E3 (§V.9): exactly this record is booked.
    let events: Vec<_> = audit
        .records()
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
        events,
        vec![("POLICY_DENY", "deny", "SUBJECT_DISABLED", "")]
    );
}

#[test]
fn no_binding_denies() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["subjects"].as_array_mut().unwrap().push(json!({
        "id": "u_nobinding", "is_enabled": true
    }));
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let d = decide(
        "u_nobinding",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::BindingDisabled);
    // E3 (§V.9): exactly this record is booked.
    let events: Vec<_> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(events, vec![("POLICY_DENY", "deny", "BINDING_DISABLED")]);
}

#[test]
fn binding_disabled_denies() {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["bindings"][0]["binding_enabled"] = json!(false);
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::BindingDisabled);
    // E3 (§V.9): exactly this record is booked.
    let events: Vec<_> = audit
        .records()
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
        events,
        vec![("POLICY_DENY", "deny", "BINDING_DISABLED", "")]
    );
}

/// Two enabled subjects, each with its own role and its own capability for a bind.
const POLICY_TWO_SUBJECTS: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_a", "is_enabled": true },
        { "id": "u_b", "is_enabled": true }
    ],
    "roles": [
        { "id": "r_a", "capability_refs": ["cap_a"] },
        { "id": "r_b", "capability_refs": ["cap_b"] }
    ],
    "capabilities": [
        {
            "id": "cap_a",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_b",
            "action": "gateway.bind",
            "scope": { "address": "unix" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [
        { "subject_id": "u_a", "role_ids": ["r_a"], "binding_enabled": true },
        { "subject_id": "u_b", "role_ids": ["r_b"], "binding_enabled": true }
    ],
    "network": { "offline_mode": true, "allowlist": [] },
    "audit": {}
}"#;

/// A subject gets only the capabilities from the roles of ITS bindings (`POLICY_SPEC` §5 step 4),
/// never those of another subject: each may bind to its own address, not to that of the other.
#[test]
fn a_subject_never_gets_another_subjects_capability() {
    let policy =
        Policy::parse_checked(POLICY_TWO_SUBJECTS).expect("fixture: the two-subject policy loads");
    let ks = KillSwitch::new();
    for (subject, own, own_capability, foreign) in [
        ("u_a", "127.0.0.1", "cap_a", "unix"),
        ("u_b", "unix", "cap_b", "127.0.0.1"),
    ] {
        let mut audit = AuditStore::new();
        let d = decide(
            subject,
            &BindAsk { address: own },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            allowed(d).capability().id,
            own_capability,
            "{subject} on its own address"
        );
        let d = decide(
            subject,
            &BindAsk { address: foreign },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            denied(d),
            ReasonCode::NoMatchingCapability,
            "{subject} on the other subject's address"
        );
    }
}

/// Three capabilities to bind to the same address. The policy has them in the order x, y, z; the
/// role r_1 names x, and r_2 names y and z.
const POLICY_THREE_MATCHING_CAPABILITIES: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [
        { "id": "r_1", "capability_refs": ["cap_x"] },
        { "id": "r_2", "capability_refs": ["cap_y", "cap_z"] }
    ],
    "capabilities": [
        {
            "id": "cap_x",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_y",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_z",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_2", "r_1"], "binding_enabled": true }],
    "network": { "offline_mode": true, "allowlist": [] },
    "audit": {}
}"#;

/// If several capabilities fit, the first one allows the request: in the order in which the binding
/// names its roles, and then in which the role names its capabilities. The order of the
/// capabilities in the policy does not count.
#[test]
fn the_first_matching_capability_wins() {
    let ks = KillSwitch::new();
    let base: Value = serde_json::from_str(POLICY_THREE_MATCHING_CAPABILITIES).unwrap();
    for (role_ids, second_role_refs, first) in [
        (json!(["r_2", "r_1"]), json!(["cap_y", "cap_z"]), "cap_y"),
        (json!(["r_1", "r_2"]), json!(["cap_y", "cap_z"]), "cap_x"),
        (json!(["r_2", "r_1"]), json!(["cap_z", "cap_y"]), "cap_z"),
    ] {
        let mut v = base.clone();
        v["bindings"][0]["role_ids"] = role_ids;
        v["roles"][1]["capability_refs"] = second_role_refs;
        let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the variant loads");
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(allowed(d).capability().id, first);
    }
}

/// Three bindings of the same subject, the first one disabled. The policy has roles and
/// capabilities in the reverse order of the bindings.
const POLICY_THREE_BINDINGS: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [
        { "id": "r_2", "capability_refs": ["cap_2", "cap_unix"] },
        { "id": "r_1", "capability_refs": ["cap_1"] },
        { "id": "r_off", "capability_refs": ["cap_off"] }
    ],
    "capabilities": [
        {
            "id": "cap_unix",
            "action": "gateway.bind",
            "scope": { "address": "unix" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_2",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_1",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        },
        {
            "id": "cap_off",
            "action": "gateway.bind",
            "scope": { "address": "127.0.0.1" },
            "limits": { "max_calls_per_minute": 60 },
            "ttl_seconds": 0
        }
    ],
    "bindings": [
        { "subject_id": "u_admin", "role_ids": ["r_off"], "binding_enabled": false },
        { "subject_id": "u_admin", "role_ids": ["r_1"], "binding_enabled": true },
        { "subject_id": "u_admin", "role_ids": ["r_2"], "binding_enabled": true }
    ],
    "network": { "offline_mode": true, "allowlist": [] },
    "audit": {}
}"#;

/// The bindings of a subject count in the order of the policy, and a disabled one does not count
/// (`POLICY_SPEC` §5 step 4). If several fit, the capability of the first enabled one allows the
/// request; what only a later one has is allowed by that one.
#[test]
fn the_bindings_of_a_subject_count_in_policy_order_and_a_disabled_one_is_skipped() {
    let policy = Policy::parse_checked(POLICY_THREE_BINDINGS)
        .expect("fixture: the three-binding policy loads");
    let ks = KillSwitch::new();
    for (address, first) in [("127.0.0.1", "cap_1"), ("unix", "cap_unix")] {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &BindAsk { address },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(allowed(d).capability().id, first, "{address}");
    }
}

/// The id of a subject counts only as a whole: `u_ab` begins with `u_a`, and neither of the two
/// gets the capability of the other (`POLICY_SPEC` §5 step 4).
#[test]
fn a_subject_id_extending_another_gets_none_of_its_capabilities() {
    let mut v: Value = serde_json::from_str(POLICY_TWO_SUBJECTS).unwrap();
    v["subjects"][1]["id"] = json!("u_ab");
    v["bindings"][1]["subject_id"] = json!("u_ab");
    let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the prefix variant loads");
    let ks = KillSwitch::new();
    for (subject, address, granted) in [
        ("u_a", "127.0.0.1", Some("cap_a")),
        ("u_a", "unix", None),
        ("u_ab", "unix", Some("cap_b")),
        ("u_ab", "127.0.0.1", None),
    ] {
        let mut audit = AuditStore::new();
        let d = decide(
            subject,
            &BindAsk { address },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        match granted {
            Some(capability) => assert_eq!(
                allowed(d).capability().id,
                capability,
                "{subject} on {address}"
            ),
            None => assert_eq!(
                denied(d),
                ReasonCode::NoMatchingCapability,
                "{subject} on {address}"
            ),
        }
    }
}

// -- No capability of the kind --

#[test]
fn no_matching_capability_ai_request_denies() {
    // D13 (`DECIDE_PATH_MATRIX`): POLICY_OFFLINE has a capability only for gateway.bind, so
    // ai.request is denied by default. An offline policy with a capability for ai.request does not
    // load.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    assert_eq!(audit.len(), 1);
    let rec = &audit.records()[0];
    assert_eq!(rec.event_kind, "POLICY_DENY");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "NO_MATCHING_CAPABILITY");
}

#[test]
fn no_matching_capability_net_egress_denies() {
    // D13 (`DECIDE_PATH_MATRIX`): POLICY_OFFLINE has a capability only for gateway.bind, so
    // net.egress.request is denied by default.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let d = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_anthropic_443",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    assert_eq!(audit.len(), 1);
    let rec = &audit.records()[0];
    assert_eq!(rec.event_kind, "POLICY_DENY");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "NO_MATCHING_CAPABILITY");
}

// -- Fail-closed --

#[test]
fn fail_closed_no_bindings() {
    // Without bindings the subject has no capabilities.
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["bindings"] = json!([]);
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::BindingDisabled);
}

#[test]
fn determinism_same_inputs_same_output() {
    let ask = BindAsk {
        address: "127.0.0.1",
    };

    // 100 runs with the same result; each loads the policy anew, so its counter begins at 0.
    for _ in 0..100 {
        let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        let d = decide("u_admin", &ask, &test_ctx(&policy, &ks), &mut audit)
            .expect("decide: audit append failed");
        assert_eq!(allowed(d).capability().id, "cap_bind");
    }
}

#[test]
fn i1_allow_always_carries_capability_id() {
    // I-1, I-2: a grant always has its capability; the type allows none without one.
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();

    // Allowed: the scope fits.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let allow_d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        allowed(allow_d).capability().id,
        "cap_bind",
        "the allow must carry the right capability id"
    );

    // The counterpart: these are denied, each with its reason.
    for (subj, address, reason) in [
        ("u_admin", "10.0.0.1", ReasonCode::NoMatchingCapability),
        ("ghost", "127.0.0.1", ReasonCode::SubjectNotFound),
    ] {
        let mut deny_audit = AuditStore::new();
        let deny_d = decide(
            subj,
            &BindAsk { address },
            &test_ctx(&policy, &ks),
            &mut deny_audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            denied(deny_d),
            reason,
            "the scenario ({subj}, {address}) must be Deny"
        );
    }
    let mut deny_audit = AuditStore::new();
    let deny_d = decide(
        "u_admin",
        &AiAsk {
            provider: "x",
            model: "y",
        },
        &test_ctx(&policy, &ks),
        &mut deny_audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        denied(deny_d),
        ReasonCode::NoMatchingCapability,
        "without an ai capability ai.request must be Deny"
    );
}

#[test]
fn i2_allow_carries_correct_capability_id() {
    // I-2, P2b: a grant has the RIGHT capability. For three of the four actions: with the right
    // scope the request is allowed by the expected capability, and with a wrong one it is denied,
    // so decide() does not simply take any capability of the action.
    //
    // `Ask::grant` builds the grant from the capability of its own action whose scope fits.

    let ks = KillSwitch::new();

    // ai.request: cap_ai_req.
    let policy_e = Policy::parse_checked(POLICY_EGRESS).unwrap();
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &AiAsk {
                provider: "anthropic",
                model: "claude-3-5-sonnet",
            },
            &test_ctx(&policy_e, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            allowed(d).capability().id,
            "cap_ai_req",
            "I-2: the allow of ai.request must carry cap_ai_req"
        );
    }
    // Another provider: denied.
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &AiAsk {
                provider: "openai",
                model: "gpt-4",
            },
            &test_ctx(&policy_e, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            denied(d),
            ReasonCode::NoMatchingCapability,
            "ai.request with the wrong provider must be Deny"
        );
    }

    // net.egress.request: cap_net_req.
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &EgressAsk {
                destination_id: "dst_anthropic_443",
            },
            &test_ctx(&policy_e, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            allowed(d).capability().id,
            "cap_net_req",
            "I-2: the allow of net.egress must carry cap_net_req"
        );
    }
    // Another destination: denied.
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &EgressAsk {
                destination_id: "evil_server",
            },
            &test_ctx(&policy_e, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            denied(d),
            ReasonCode::NoMatchingCapability,
            "net.egress with the wrong destination must be Deny"
        );
    }

    // gateway.bind: cap_bind.
    let policy_o = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy_o, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            allowed(d).capability().id,
            "cap_bind",
            "I-2: the allow of gateway.bind must carry cap_bind"
        );
    }
    // Another address: denied.
    {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &BindAsk {
                address: "10.0.0.1",
            },
            &test_ctx(&policy_o, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(
            denied(d),
            ReasonCode::NoMatchingCapability,
            "gateway.bind with the wrong address must be Deny"
        );
    }
}

// -- Properties of every decision --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// A kind of request. A new kind gets to these properties only with an entry here, in `action`,
    /// in `decide_kind` and in `arb_kind`.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Kind {
        Ai,
        Egress,
        Tunnel,
        Bind,
    }

    impl Kind {
        fn action(self) -> &'static str {
            match self {
                Kind::Ai => AiAsk::ACTION,
                Kind::Egress => EgressAsk::ACTION,
                Kind::Tunnel => TunnelAsk::ACTION,
                Kind::Bind => BindAsk::ACTION,
            }
        }
    }

    /// `decide` for a kind with fixed fields: provider and model `test`, destination `dst_test`,
    /// bind `127.0.0.1`. `Ok` if it is allowed, otherwise the reason.
    fn decide_kind(
        kind: Kind,
        subject_id: &str,
        ctx: &GatewayCtx<'_>,
        audit: &mut AuditStore,
    ) -> Result<(), ReasonCode> {
        fn outcome<G>(decision: Decision<G>) -> Result<(), ReasonCode> {
            match decision {
                Decision::Allow(_) => Ok(()),
                Decision::Deny(reason) => Err(reason),
            }
        }
        let decided = match kind {
            Kind::Ai => decide(
                subject_id,
                &AiAsk {
                    provider: "test",
                    model: "test",
                },
                ctx,
                audit,
            )
            .map(outcome),
            Kind::Egress => decide(
                subject_id,
                &EgressAsk {
                    destination_id: "dst_test",
                },
                ctx,
                audit,
            )
            .map(outcome),
            Kind::Tunnel => decide(
                subject_id,
                &TunnelAsk {
                    destination_id: "dst_test",
                },
                ctx,
                audit,
            )
            .map(outcome),
            Kind::Bind => decide(
                subject_id,
                &BindAsk {
                    address: "127.0.0.1",
                },
                ctx,
                audit,
            )
            .map(outcome),
        };
        decided.expect("decide: audit append failed")
    }

    /// Every kind.
    fn arb_kind() -> impl Strategy<Value = Kind> {
        prop::sample::select(vec![Kind::Ai, Kind::Egress, Kind::Tunnel, Kind::Bind])
    }

    // Nothing is allowed without a capability: if a policy has none, decide() denies every kind of
    // request. The cases are drawn from the four kinds, with one subject.
    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(10_000))]

        #[test]
        fn invariant_no_capability_always_denies(kind in arb_kind()) {
            // A subject with a role, but NO capabilities.
            let policy_json = serde_json::json!({
                "policy_version": "1",
                "metadata": { "created_at": "2026-01-01T00:00:00Z" },
                "subjects": [{ "id": "u_test", "is_enabled": true }],
                "roles": [{ "id": "r_test", "capability_refs": [] }],
                "capabilities": [],
                "bindings": [{ "subject_id": "u_test", "role_ids": ["r_test"], "binding_enabled": true }],
                "network": { "offline_mode": false, "allowlist": [] },
                "audit": {}
            });
            let policy = Policy::parse_checked(&policy_json.to_string()).unwrap();
            let ks = crate::kill_switch::KillSwitch::new();
            let mut audit = AuditStore::new();

            let outcome = decide_kind(kind, "u_test", &test_ctx(&policy, &ks), &mut audit);
            prop_assert_eq!(outcome, Err(ReasonCode::NoMatchingCapability),
                "Policy without capabilities must ALWAYS deny (action={})", kind.action());
        }
    }

    // Every decision has a record, whether it is allowed or denied. The cases are drawn from the
    // four kinds, each with and without an active kill switch.
    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(10_000))]

        #[test]
        fn invariant_decide_always_produces_audit(
            kind in arb_kind(),
            kill_switch_active in any::<bool>(),
        ) {
            let ks = crate::kill_switch::KillSwitch::new();
            if kill_switch_active {
                let mut ks_audit = AuditStore::new();
                ks.trigger(&mut ks_audit, "ph", "test_operator", 1).expect("test: unexpected audit error");
            }

            let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();

            let mut audit = AuditStore::new();

            let before = audit.records().len();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "allowed or denied: the invariant holds for every outcome, only the growth of the chain is measured"
            )]
            let _ = decide_kind(kind, "u_admin", &test_ctx(&policy, &ks), &mut audit);
            let after = audit.records().len();

            prop_assert!(after > before,
                "decide() must ALWAYS produce at least 1 audit record (before={}, after={})", before, after);
        }
    }

    // I-5: the kill switch blocks every kind of request before the policy is asked, except
    // gateway.bind.
    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(10_000))]

        #[test]
        fn prop_kill_switch_always_denies(kind in arb_kind()) {
            let ks = crate::kill_switch::KillSwitch::new();
            let mut ks_audit = AuditStore::new();
            ks.trigger(&mut ks_audit, "ph", "test_operator", 1).expect("test: unexpected audit error");

            // This policy allows only the bind.
            let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
            let mut audit = AuditStore::new();

            let outcome = decide_kind(kind, "u_admin", &test_ctx(&policy, &ks), &mut audit);
            if kind == Kind::Bind {
                // The kill switch does not block the start of the daemon: the policy decides, and
                // no KILL_SWITCH_ACTIVE is booked.
                prop_assert_eq!(outcome, Ok(()),
                    "gateway.bind must not be governed by the kill switch");
                prop_assert!(!audit.records().iter().any(|r| r.reason_code == "KILL_SWITCH_ACTIVE"),
                    "no KILL_SWITCH_ACTIVE record may be booked for the bind");
            } else {
                prop_assert_eq!(outcome, Err(ReasonCode::KillSwitchActive),
                    "kill-switch active must ALWAYS deny requests (action={})", kind.action());
            }
        }
    }
}
