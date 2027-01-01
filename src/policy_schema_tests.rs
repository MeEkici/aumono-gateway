//! The tests of `policy_schema`, included via `#[path]` in `policy_schema.rs` (`mod tests`;
//! `super::` = `policy_schema`): the example policies and helpers that several child modules use,
//! the child modules, and the cells about the policy as a whole: what loads, values, unknown fields,
//! duplicates, references, offline, ids, ports, the door, and the order of the errors.

use super::*;

// -- Two example policies (POLICY_SPEC §9) and helpers --

const POLICY_OFFLINE_ONLY: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [{ "id": "r_admin", "capability_refs": ["cap_bind"] }],
    "capabilities": [{
        "id": "cap_bind",
        "action": "gateway.bind",
        "scope": { "address": "unix" },
        "limits": { "max_calls_per_minute": 60 },
        "ttl_seconds": 0
    }],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_admin"], "binding_enabled": true }],
    "network": { "offline_mode": true, "allowlist": [] },
    "audit": {}
}"#;

const POLICY_EGRESS_ANTHROPIC: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [{ "id": "u_admin", "is_enabled": true }],
    "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai_req","cap_net_req"] }],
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

/// A semantic error with exactly this text.
fn semantic(text: &str) -> PolicyError {
    PolicyError::SemanticError(text.into())
}

/// The policy `json` does not load, for exactly the semantic reason `text`.
#[track_caller]
fn assert_semantic(json: &str, text: &str) {
    assert_eq!(Policy::parse(json).unwrap_err(), semantic(text));
}

/// An error of the field `field` in the allowlist entry of [`POLICY_EGRESS_ANTHROPIC`].
fn bad_entry(field: &str, reason: &str) -> PolicyError {
    PolicyError::InvalidValue {
        field: format!("network.allowlist[id=dst_anthropic_443].{field}"),
        reason: reason.into(),
    }
}

/// Why the address `ip`, which is not public, is refused as `kind` (IP or host).
fn not_public(ip: &str, kind: &str) -> String {
    format!(
        "not publicly routable: {ip}. Set network.allow_non_public_ips=true to permit non-public \
         IPs, or use a publicly routable {kind}."
    )
}

/// A small valid policy as a `serde_json::Value`.
fn base_policy_value() -> serde_json::Value {
    serde_json::from_str(POLICY_OFFLINE_ONLY).unwrap()
}

/// A small policy with one capability for net.tunnel to `dest_id`.
fn tunnel_policy_json(dest_id: &str, allowlist_id: &str) -> String {
    format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "u", "is_enabled": true }}],
        "roles": [{{ "id": "r", "capability_refs": ["cap_t"] }}],
        "capabilities": [{{
            "id": "cap_t", "action": "net.tunnel",
            "scope": {{ "destinations": ["{dest_id}"] }},
            "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
            "ttl_seconds": 0
        }}],
        "bindings": [{{ "subject_id": "u", "role_ids": ["r"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "{allowlist_id}", "host": "127.0.0.1", "port": 9, "ip_pins": [], "cert_fingerprints": [] }}
        ] }},
        "audit": {{}}
    }}"#
    )
}

/// A valid policy with one capability for each action, in this order: `cap_ai_req` (`ai.request`),
/// `cap_net_req` (`net.egress.request`), `cap_tunnel` (`net.tunnel`), `cap_bind` (`gateway.bind`).
fn four_action_policy() -> Value {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let exec_limits = v["capabilities"][0]["limits"].clone();
    let call_limit = v["capabilities"][1]["limits"].clone();
    let capabilities = v["capabilities"].as_array_mut().unwrap();
    capabilities.push(serde_json::json!({
        "id": "cap_tunnel", "action": "net.tunnel",
        "scope": { "destinations": ["dst_anthropic_443"] },
        "limits": exec_limits, "ttl_seconds": 0
    }));
    capabilities.push(serde_json::json!({
        "id": "cap_bind", "action": "gateway.bind",
        "scope": { "address": "unix" },
        "limits": call_limit, "ttl_seconds": 0
    }));
    v
}

/// The message of the first semantic error of a policy; with any other answer the cell fails.
fn first_semantic_error(v: &Value) -> String {
    match Policy::parse(&v.to_string()) {
        Err(PolicyError::SemanticError(msg)) => msg,
        other => panic!("expected a semantic error, got: {other:?}"),
    }
}

// -- Host names --

#[path = "policy_schema_hosts_tests.rs"]
mod hosts;

// -- Classes of IP addresses (POLICY_SPEC §4.9, I-24) --

#[path = "policy_schema_address_classes_tests.rs"]
mod address_classes;

// -- Pins of an allowlist entry: IP addresses and certificate fingerprints --

#[path = "policy_schema_pins_tests.rs"]
mod pins;

// -- Scope and limits of a capability --

#[path = "policy_schema_capabilities_tests.rs"]
mod capabilities;

// -- The checked policy: its references resolved, and the counters --

#[path = "policy_schema_checked_policy_tests.rs"]
mod checked_policy;

// -- Policies that load --

#[test]
fn parse_offline_only_policy() {
    let policy = Policy::parse(POLICY_OFFLINE_ONLY).unwrap();
    assert_eq!(policy.policy_version, "1");
    assert_eq!(policy.metadata.created_at, "2026-01-28T00:00:00Z");
    assert_eq!(policy.subjects.len(), 1);
    assert!(policy.subjects[0].is_enabled);
    assert!(policy.network.offline_mode);
    assert!(policy.network.allowlist.is_empty());
}

#[test]
fn parse_egress_anthropic_policy() {
    let policy = Policy::parse(POLICY_EGRESS_ANTHROPIC).unwrap();
    assert_eq!(policy.metadata.created_at, "2026-01-28T00:00:00Z");
    assert_eq!(policy.capabilities.len(), 2);
    assert!(!policy.network.offline_mode);
    assert!(policy.network.transport.is_some());
    assert_eq!(policy.network.allowlist.len(), 1);
    assert_eq!(policy.network.allowlist[0].host, "api.anthropic.com");
}

#[test]
fn policy_hash_works_on_parsed_policy() {
    // A policy that was parsed and written again can be hashed.
    let policy = Policy::parse(POLICY_OFFLINE_ONLY).unwrap();
    let re_serialized = serde_json::to_string(&policy).unwrap();
    let hash = crate::policy::policy_hash(&re_serialized).unwrap();
    assert_eq!(hash.len(), 64); // SHA-256 in hex.
}

/// A checked policy has the hash of EXACTLY the bytes it was loaded from
/// (`policy.rs::policy_hash`); two different policies have each their own.
#[test]
fn a_checked_policy_carries_the_hash_of_its_bytes() {
    let offline = Policy::parse_checked(POLICY_OFFLINE_ONLY).expect("fixture: the policy loads");
    let egress = Policy::parse_checked(POLICY_EGRESS_ANTHROPIC).expect("fixture: the policy loads");
    assert_eq!(
        offline.hash(),
        crate::policy::policy_hash(POLICY_OFFLINE_ONLY).unwrap()
    );
    assert_eq!(
        egress.hash(),
        crate::policy::policy_hash(POLICY_EGRESS_ANTHROPIC).unwrap()
    );
    assert_ne!(
        offline.hash(),
        egress.hash(),
        "fixture: two different policies"
    );
}

// -- Broken JSON and missing fields --

#[test]
fn invalid_json_fails() {
    let err = Policy::parse("not json").unwrap_err();
    assert!(matches!(err, PolicyError::ParseError(_)));
}

#[test]
fn missing_required_field_fails() {
    // There is no metadata.
    let json = r#"{
        "policy_version": "1",
        "subjects": [],
        "roles": [],
        "capabilities": [],
        "bindings": [],
        "network": { "offline_mode": true, "allowlist": [] },
        "audit": {}
    }"#;
    let err = Policy::parse(json).unwrap_err();
    // Fixture trap: the message must name the missing field, since an unknown field in the fixture
    // would make the load fail too.
    assert!(
        matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("missing field `metadata` at line ")),
        "the missing field must be named, got: {err:?}"
    );
}

// -- Values that are not allowed --

#[test]
fn wrong_policy_version_fails() {
    let json =
        POLICY_OFFLINE_ONLY.replace("\"policy_version\": \"1\"", "\"policy_version\": \"2\"");
    let err = Policy::parse(&json).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "policy_version".into(),
            reason: "must be \"1\"".into()
        }
    );
}

#[test]
fn connect_timeout_zero_fails() {
    let json = POLICY_EGRESS_ANTHROPIC
        .replace("\"connect_timeout_ms\": 5000", "\"connect_timeout_ms\": 0");
    let err = Policy::parse(&json).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.transport.connect_timeout_ms".into(),
            reason: "must be > 0".into()
        }
    );
}

#[test]
fn read_timeout_zero_fails() {
    let json =
        POLICY_EGRESS_ANTHROPIC.replace("\"read_timeout_ms\": 30000", "\"read_timeout_ms\": 0");
    let err = Policy::parse(&json).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.transport.read_timeout_ms".into(),
            reason: "must be > 0".into()
        }
    );
}

/// No way to write zero gets around the limit of `connect_timeout_ms`: a number with a fraction or
/// an exponent, and also `-0`, is no whole number for this field and does not load.
#[test]
fn timeout_zero_serde_edge_cases() {
    Policy::parse(POLICY_EGRESS_ANTHROPIC).expect("fixture: the policy loads");
    for written in ["0.0", "0e0", "-0", "0.0000", "1e-300"] {
        let json = POLICY_EGRESS_ANTHROPIC.replace(
            "\"connect_timeout_ms\": 5000",
            &format!("\"connect_timeout_ms\": {written}"),
        );
        let alone = serde_json::from_str::<u64>(written).expect_err("fixture: no whole number");
        let alone = alone.to_string();
        let (why, _) = alone.split_once(" at line ").expect("fixture: a position");
        let refused = Policy::parse(&json).expect_err(written).to_string();
        assert!(
            refused.starts_with(&format!("parse error: {why} at line ")),
            "{written}: {refused}"
        );
    }
}

// -- Cap regime and duplicates --

/// `audit.cap_regime` takes `rotate` and `stop`, and without it `rotate` applies. No other value
/// loads, also not `verfuegbar` and `streng`; the message names the two that do.
#[test]
fn cap_regime_takes_rotate_and_stop_with_rotate_by_default() {
    for (value, loads) in [
        ("rotate", true),
        ("stop", true),
        ("verfuegbar", false),
        ("streng", false),
    ] {
        let mut v = base_policy_value();
        v["audit"] = serde_json::json!({ "cap_regime": value });
        assert_eq!(Policy::parse(&v.to_string()).is_ok(), loads, "{value}");
    }
    let by_default = Policy::parse(POLICY_OFFLINE_ONLY).expect("fixture: the policy loads");
    assert_eq!(by_default.audit.cap_regime, "rotate");
    let mut v = base_policy_value();
    v["audit"] = serde_json::json!({ "cap_regime": "strict" });
    let err = Policy::parse(&v.to_string()).expect_err("an unknown regime does not load");
    assert_eq!(
        err.to_string(),
        r#"validation error: audit.cap_regime - must be "rotate" or "stop", got "strict""#
    );
}

#[test]
fn duplicate_subject_id_fails() {
    let mut v = base_policy_value();
    let subj = v["subjects"][0].clone();
    v["subjects"].as_array_mut().unwrap().push(subj);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, semantic("duplicate subject id: u_admin"));
}

#[test]
fn duplicate_role_id_fails() {
    let mut v = base_policy_value();
    let role = v["roles"][0].clone();
    v["roles"].as_array_mut().unwrap().push(role);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, semantic("duplicate role id: r_admin"));
}

#[test]
fn duplicate_capability_id_fails() {
    let mut v = base_policy_value();
    let cap = v["capabilities"][0].clone();
    v["capabilities"].as_array_mut().unwrap().push(cap);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, semantic("duplicate capability id: cap_bind"));
}

#[test]
fn duplicate_allowlist_id_fails() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let entry = v["network"]["allowlist"][0].clone();
    v["network"]["allowlist"]
        .as_array_mut()
        .unwrap()
        .push(entry);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, semantic("duplicate allowlist id: dst_anthropic_443"));
}

#[test]
fn duplicate_binding_role_combo_fails() {
    let mut v = base_policy_value();
    let binding = v["bindings"][0].clone();
    v["bindings"].as_array_mut().unwrap().push(binding);
    assert_semantic(
        &v.to_string(),
        "duplicate binding: subject=u_admin, role=r_admin",
    );
}

// -- References --

#[test]
fn binding_references_nonexistent_subject_fails() {
    let mut v = base_policy_value();
    v["bindings"][0]["subject_id"] = serde_json::json!("ghost");
    assert_semantic(
        &v.to_string(),
        "binding references nonexistent subject: ghost",
    );
}

#[test]
fn binding_references_nonexistent_role_fails() {
    let mut v = base_policy_value();
    v["bindings"][0]["role_ids"] = serde_json::json!(["ghost_role"]);
    assert_semantic(
        &v.to_string(),
        "binding references nonexistent role: ghost_role",
    );
}

#[test]
fn role_references_nonexistent_capability_fails() {
    let mut v = base_policy_value();
    v["roles"][0]["capability_refs"] = serde_json::json!(["ghost_cap"]);
    assert_semantic(
        &v.to_string(),
        "role r_admin references nonexistent capability: ghost_cap",
    );
}

#[test]
fn net_egress_references_nonexistent_allowlist_fails() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    // cap_net_req names an id that is not in the allowlist.
    for cap in v["capabilities"].as_array_mut().unwrap() {
        if cap["action"] == "net.egress.request" {
            cap["scope"]["destinations"] = serde_json::json!(["ghost_dest"]);
        }
    }
    assert_semantic(
        &v.to_string(),
        "capability cap_net_req scope references nonexistent allowlist: ghost_dest",
    );
}

#[test]
fn valid_references_pass() {
    // The references of both example policies are right.
    assert!(Policy::parse(POLICY_OFFLINE_ONLY).is_ok());
    assert!(Policy::parse(POLICY_EGRESS_ANTHROPIC).is_ok());
}

// -- Offline and online --

#[test]
fn offline_mode_with_ai_request_fails() {
    let mut v = base_policy_value();
    // A capability for ai.request in an offline policy.
    v["capabilities"].as_array_mut().unwrap().push(serde_json::json!({
        "id": "cap_ai",
        "action": "ai.request",
        "scope": { "providers": ["anthropic"], "models": ["claude-3-5-sonnet"] },
        "limits": { "max_calls_per_minute": 10, "max_payload_bytes": 65536, "max_runtime_ms": 20000, "max_output_bytes": 262144 },
        "ttl_seconds": 0
    }));
    v["roles"][0]["capability_refs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("cap_ai"));
    assert_semantic(
        &v.to_string(),
        "offline_mode=true but capability cap_ai has action ai.request: contradictory",
    );
}

#[test]
fn offline_mode_with_net_egress_fails() {
    let mut v = base_policy_value();
    v["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "cap_net",
            "action": "net.egress.request",
            "scope": { "destinations": [] },
            "limits": { "max_calls_per_minute": 10 },
            "ttl_seconds": 0
        }));
    v["roles"][0]["capability_refs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("cap_net"));
    assert_semantic(
        &v.to_string(),
        "offline_mode=true but capability cap_net has action net.egress.request: contradictory",
    );
}

#[test]
fn online_with_valid_allowlist_passes() {
    // POLICY_EGRESS_ANTHROPIC is online and has a valid allowlist.
    let policy = Policy::parse(POLICY_EGRESS_ANTHROPIC).unwrap();
    assert!(!policy.network.offline_mode);
    assert_eq!(policy.network.allowlist.len(), 1);
}

#[test]
fn offline_mode_with_net_tunnel_fails() {
    // POLICY_SPEC §4.9: step 4 of validate_semantic refuses net.tunnel in an offline policy, like
    // the two other actions that need the network.
    //
    // Fixture trap: online this policy loads (`tunnel_scope_destination_must_reference_allowlist`),
    // and its destination IS in the allowlist. So the error can come ONLY from offline_mode, not
    // from the references (step 3) or the form of the scope (step 4b).
    let json = tunnel_policy_json("dst_real", "dst_real")
        .replace("\"offline_mode\": false", "\"offline_mode\": true");
    assert_semantic(
        &json,
        "offline_mode=true but capability cap_t has action net.tunnel: contradictory",
    );
}

// -- Egress without a destination --

/// With an empty allowlist no capability for net.egress.request loads: its destination is missing.
#[test]
fn empty_allowlist_with_egress_destination_fails() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    // The capabilities still name dst_anthropic_443.
    v["network"]["allowlist"] = serde_json::json!([]);
    assert_semantic(
        &v.to_string(),
        "capability cap_net_req scope references nonexistent allowlist: dst_anthropic_443",
    );
}

/// A scope with an empty list of destinations does not load. Otherwise every request would be
/// denied later, without a hint.
#[test]
fn empty_destinations_scope_rejected_by_schema() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    for cap in v["capabilities"].as_array_mut().unwrap() {
        if cap["action"] == "net.egress.request" {
            cap["scope"]["destinations"] = serde_json::json!([]);
        }
    }
    assert_semantic(
        &v.to_string(),
        "capability cap_net_req: net.egress.request scope.destinations must not be empty",
    );
}

// -- Empty ids --

#[test]
fn empty_subject_id_rejected() {
    let mut v = base_policy_value();
    v["subjects"][0]["id"] = serde_json::json!("");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, PolicyError::SemanticError("empty subject id".into()));
}

#[test]
fn empty_role_id_rejected() {
    let mut v = base_policy_value();
    v["roles"][0]["id"] = serde_json::json!("");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, PolicyError::SemanticError("empty role id".into()));
}

#[test]
fn empty_capability_id_rejected() {
    let mut v = base_policy_value();
    v["capabilities"][0]["id"] = serde_json::json!("");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::SemanticError("empty capability id".into())
    );
}

#[test]
fn empty_allowlist_id_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, PolicyError::SemanticError("empty allowlist id".into()));
}

// -- Ports --

#[test]
fn allowlist_port_zero_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["port"] = serde_json::json!(0);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("port", "must not be 0"));
}

#[test]
fn allowlist_port_one_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["port"] = serde_json::json!(1);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "port 1 must be accepted"
    );
}

#[test]
fn allowlist_port_max_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["port"] = serde_json::json!(65535);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "port 65535 (u16::MAX) must be accepted"
    );
}

// -- Unknown fields (C-1 of `INVARIANTS` I-9) and dates --

/// C-1: an unknown field at the top of the policy does not load; it would otherwise be ignored
/// silently.
///
/// Fixture trap: the message must name the field, since a base with another unknown field would not
/// load anyway.
#[test]
fn unknown_field_in_policy_rejected() {
    let mut v = base_policy_value();
    v["typo_field"] = serde_json::json!("should be rejected");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert!(
        matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("unknown field `typo_field`, expected one of `policy_version`, ")),
        "unknown top-level field must cause ParseError naming it, got: {err:?}"
    );
}

/// C-1: an unknown field inside `metadata` does not load.
///
/// Fixture trap: as in `unknown_field_in_policy_rejected`.
#[test]
fn unknown_field_in_metadata_rejected() {
    let mut v = base_policy_value();
    v["metadata"]["extra"] = serde_json::json!("unknown");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert!(
        matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("unknown field `extra`, expected `created_at` at line 1 column ")),
        "unknown field in metadata must cause ParseError naming it, got: {err:?}"
    );
}

/// `metadata.created_at` loads only as a UTC time YYYY-MM-DDTHH:MM:SSZ on a calendar date from
/// 1970-01-01T00:00:00Z on. Another form, a day beyond the end of its month, a sign in the place of
/// a digit, a time outside of the day and a time before the epoch are all refused with the same
/// message, which does not name the value.
#[test]
fn a_created_at_off_the_utc_form_or_the_calendar_does_not_load() {
    for created_at in [
        "not-a-date",
        "2026-01-01",
        "2026-02-29T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-+1-01T00:00:00Z",
        "2026-01-+1T00:00:00Z",
        "2026-01-01T+1:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "1969-12-31T23:59:59Z",
    ] {
        let mut v = base_policy_value();
        v["metadata"]["created_at"] = serde_json::json!(created_at);
        let Err(err) = Policy::parse(&v.to_string()) else {
            panic!("{created_at} must not load");
        };
        assert_eq!(
            err.to_string(),
            "validation error: metadata.created_at - must be a UTC time YYYY-MM-DDTHH:MM:SSZ on a calendar date, not before 1970-01-01T00:00:00Z",
            "{created_at}"
        );
    }
}

/// `metadata.created_at` loads at the edges of form and calendar: the beginning of the epoch, 29
/// February in a leap year and in a century that divides by 400, the last day of February and of a
/// month with 30 days, and the last second of a day, of a year and of the form.
#[test]
fn a_created_at_at_the_edges_of_the_utc_form_and_the_calendar_loads() {
    for created_at in [
        "1970-01-01T00:00:00Z",
        "2000-02-29T00:00:00Z",
        "2024-02-29T23:59:59Z",
        "2026-02-28T00:00:00Z",
        "2026-04-30T00:00:00Z",
        "2026-12-31T23:59:59Z",
        "9999-12-31T23:59:59Z",
    ] {
        let mut v = base_policy_value();
        v["metadata"]["created_at"] = serde_json::json!(created_at);
        if let Err(err) = Policy::parse(&v.to_string()) {
            panic!("{created_at} must load: {err}");
        }
    }
}

/// A `created_at` that is not on the calendar is reported after every other error: a value that is
/// not allowed or a semantic error comes first.
#[test]
fn a_created_at_off_the_calendar_reports_after_every_other_load_error() {
    let load_dated_2026_02_30 = |change: fn(&mut serde_json::Value)| {
        let mut v = base_policy_value();
        v["metadata"]["created_at"] = serde_json::json!("2026-02-30T00:00:00Z");
        change(&mut v);
        Policy::parse(&v.to_string()).expect_err("a policy dated 2026-02-30 must not load")
    };
    assert_eq!(
        load_dated_2026_02_30(|v| v["policy_version"] = serde_json::json!("2")),
        PolicyError::InvalidValue {
            field: "policy_version".into(),
            reason: "must be \"1\"".into()
        }
    );
    let err =
        load_dated_2026_02_30(|v| v["bindings"][0]["subject_id"] = serde_json::json!("ghost"));
    assert_eq!(
        err,
        semantic("binding references nonexistent subject: ghost")
    );
    assert_eq!(
        load_dated_2026_02_30(|_| {}),
        PolicyError::InvalidValue {
            field: "metadata.created_at".into(),
            reason: "must be a UTC time YYYY-MM-DDTHH:MM:SSZ on a calendar date, not before 1970-01-01T00:00:00Z"
                .into()
        }
    );
}

/// The three arms of `PolicyError` have their prefix, with " - " between field and reason. All of
/// it is printable ASCII: the filters of console and audit would show any other character as a hex
/// code.
#[test]
fn a_policy_error_reads_as_printable_ascii_in_each_arm() {
    for (error, text) in [
        (PolicyError::ParseError("p".into()), "parse error: p"),
        (
            PolicyError::InvalidValue {
                field: "f".into(),
                reason: "r".into(),
            },
            "validation error: f - r",
        ),
        (PolicyError::SemanticError("s".into()), "semantic error: s"),
    ] {
        let shown = error.to_string();
        assert_eq!(shown, text);
        assert!(
            shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "{shown:?}"
        );
    }
}

/// C-1: an unknown field deep inside, in `limits`, does not load. Whoever writes "max_concurrent"
/// would otherwise believe that it is enforced.
///
/// Fixture trap: as in `unknown_field_in_policy_rejected`.
#[test]
fn unknown_field_in_limits_rejected() {
    let mut v = base_policy_value();
    v["capabilities"][0]["limits"]["max_concurrent"] = serde_json::json!(10);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert!(
        matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("unknown field `max_concurrent`, expected one of `max_calls_per_minute`, ")),
        "unknown field in limits must cause ParseError naming it, got: {err:?}"
    );
}

/// A key `gates` at the top is not part of the format: it does not load, and the message names it.
#[test]
fn a_gates_key_is_rejected_naming_the_field() {
    let mut v = base_policy_value();
    v["gates"] = serde_json::json!([]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert!(
        matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("unknown field `gates`, expected one of `policy_version`, ")),
        "a gates key must cause ParseError naming it, got: {err:?}"
    );
}

/// The counterpart: the same policy without `gates` loads.
#[test]
fn a_policy_without_gates_loads() {
    let mut v = base_policy_value();
    v.as_object_mut().expect("fixture: object").remove("gates");
    Policy::parse(&v.to_string()).expect("a policy without gates loads");
}

/// A key `requires_gate` in a capability does not belong to the format, whatever its value: it does
/// not load, and the message names it.
#[test]
fn a_requires_gate_key_is_rejected_naming_the_field() {
    for value in [false, true] {
        let mut v = base_policy_value();
        v["capabilities"][0]["requires_gate"] = serde_json::json!(value);
        let err = Policy::parse(&v.to_string()).unwrap_err();
        assert!(
            matches!(&err, PolicyError::ParseError(msg) if msg.starts_with("unknown field `requires_gate`, expected one of `id`, `action`, ")),
            "requires_gate={value} must cause ParseError naming it, got: {err:?}"
        );
    }
}

/// The counterpart: the same capability without `requires_gate` loads.
#[test]
fn a_capability_without_requires_gate_loads() {
    let mut v = base_policy_value();
    v["capabilities"][0]
        .as_object_mut()
        .expect("fixture: object")
        .remove("requires_gate");
    Policy::parse(&v.to_string()).expect("a capability without requires_gate loads");
}

/// A key that would have no effect does not belong to the format: with it the policy does not load,
/// and the message names it; without it the same policy loads.
#[test]
fn a_key_without_effect_is_rejected_naming_it() {
    Policy::parse(POLICY_EGRESS_ANTHROPIC).expect("fixture: the policy without the keys loads");
    let base: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).expect("fixture: JSON");
    for (at, key, value) in [
        ("", "defaults", serde_json::json!({ "decision": "deny" })),
        ("", "safety", serde_json::json!({})),
        ("/metadata", "name", serde_json::json!("egress-anthropic")),
        ("/metadata", "created_by", serde_json::json!("admin")),
        ("/subjects/0", "kind", serde_json::json!("user")),
        ("/subjects/0", "display_name", serde_json::json!("Admin")),
        ("/roles/0", "display_name", serde_json::json!("AI")),
        ("/audit", "enabled", serde_json::json!(true)),
        ("/audit", "store_mode", serde_json::json!("append_only")),
        ("/audit", "telemetry", serde_json::json!(false)),
        ("/audit", "store_chain_of_thought", serde_json::json!(false)),
        (
            "/audit",
            "store_fulltext_in_audit",
            serde_json::json!(false),
        ),
        ("/audit", "log_secrets", serde_json::json!(false)),
        ("/audit", "log_content", serde_json::json!(false)),
        (
            "/audit",
            "required_events",
            serde_json::json!(["POLICY_ACTIVATED"]),
        ),
        ("/network/transport", "redirects_max", serde_json::json!(0)),
        (
            "/network/transport",
            "ignore_proxy_env",
            serde_json::json!(true),
        ),
        (
            "/network/allowlist/0",
            "tls_required",
            serde_json::json!(true),
        ),
        (
            "/network/allowlist/0",
            "sni",
            serde_json::json!("api.anthropic.com"),
        ),
    ] {
        let mut v = base.clone();
        v.pointer_mut(at)
            .and_then(Value::as_object_mut)
            .expect("fixture: an object at the place of the key")
            .insert(key.into(), value);
        let err = Policy::parse(&v.to_string()).expect_err(key);
        assert!(
            matches!(&err, PolicyError::ParseError(msg) if msg.starts_with(&format!("unknown field `{key}`, expected "))),
            "{at}/{key} must be named as an unknown field, got: {err:?}"
        );
    }
    let mut v = base;
    v["capabilities"][0]["scope"]["provider_model_id"] =
        serde_json::json!("anthropic:claude-3-5-sonnet");
    assert_eq!(
        Policy::parse(&v.to_string()).expect_err("provider_model_id"),
        PolicyError::SemanticError(
            "capability cap_ai_req: unknown scope key 'provider_model_id' for ai.request (allowed: [\"providers\", \"models\"])".into()
        )
    );
}

/// C-1, the counterpart: a valid policy without unknown fields loads.
#[test]
fn valid_policy_without_unknown_fields_accepted() {
    let v = base_policy_value();
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "valid policy must parse successfully"
    );
}

/// Each struct in the policy loads only as an object: the policy with every field loads, and if
/// exactly ONE object is replaced by the list of its values (the form by position, which
/// serde_derive would accept too), `Policy::parse` refuses it. The values stay the same: the
/// refusal is about the form.
///
/// ⛔ Fixture trap: the cell only sees places that the fixture fills. The list of paths and the
/// check for `null` make sure that it fills all; a new struct changes the list.
#[test]
fn every_struct_position_of_the_policy_loads_only_as_an_object() {
    let hex64 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["door"] = serde_json::json!({ "token_sha256": hex64 });
    let policy = Policy::parse(&v.to_string()).expect("fixture: the object form loads");
    let text = serde_json::to_string(&policy).expect("fixture: the policy serializes");
    assert!(
        !crate::test_support::json_has_null(&text),
        "fixture: every optional position is filled: {text}"
    );
    let variants = crate::test_support::positional_variants(&text, &["scope"]);
    let paths: std::collections::BTreeSet<&str> =
        variants.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        std::collections::BTreeSet::from([
            "$",
            "$.audit",
            "$.bindings[]",
            "$.capabilities[]",
            "$.capabilities[].limits",
            "$.metadata",
            "$.network",
            "$.network.allowlist[]",
            "$.network.door",
            "$.network.transport",
            "$.roles[]",
            "$.subjects[]",
        ]),
        "fixture: the policy fills every struct position"
    );
    let loading: Vec<&str> = variants
        .iter()
        .filter(|(_, variant)| Policy::parse(variant).is_ok())
        .map(|(path, _)| path.as_str())
        .collect();
    assert!(
        loading.is_empty(),
        "the positional form loads at: {loading:?}"
    );
    for (path, variant) in &variants {
        match Policy::parse(variant) {
            Err(PolicyError::ParseError(msg)) => assert!(
                msg.starts_with(
                    "invalid type: sequence, expected a map of named fields at line 1 column "
                ),
                "{path}: {msg}"
            ),
            other => panic!("{path}: expected a parse error, got: {other:?}"),
        }
    }
}

// -- The order of the errors --

/// If a policy has several errors, the load names the first one in a fixed order: unique ids,
/// unique pairs in the bindings, for each binding its subject and then its roles, the references of
/// the roles, the destinations of the capabilities for the network, offline, and then for each
/// capability its limit of calls, its execution limits and the form of its scope. Among bindings,
/// roles, destinations and capabilities it is the first in the order of the policy.
///
/// Each case has exactly two semantic errors, and without the first one the load names the second:
/// only that shows that the second is really in the policy.
///
/// Where the limit of calls stands is shown by
/// `the_call_limit_bound_reports_after_offline_and_before_the_scope_form`, and the execution limits
/// by `an_execution_limit_error_reports_after_offline_and_before_the_scope_form`.
#[test]
fn load_errors_keep_their_order() {
    let base = || -> Value { serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap() };
    Policy::parse(&base().to_string()).expect("fixture: the base policy loads");

    let duplicate_subject = |v: &mut Value| {
        let subject = v["subjects"][0].clone();
        v["subjects"].as_array_mut().unwrap().push(subject);
    };
    let duplicate_pair =
        |v: &mut Value| v["bindings"][0]["role_ids"] = serde_json::json!(["r_ai", "r_ai"]);
    let ghost_subject =
        |v: &mut Value| v["bindings"][0]["subject_id"] = serde_json::json!("u_ghost");
    let second_ghost_subject = |v: &mut Value| {
        v["bindings"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(
                { "subject_id": "u_ghost_b", "role_ids": ["r_ai"], "binding_enabled": true }
            ))
    };
    let ghost_role = |v: &mut Value| v["bindings"][0]["role_ids"] = serde_json::json!(["r_ghost"]);
    let ghost_capability = |v: &mut Value| {
        v["roles"][0]["capability_refs"] =
            serde_json::json!(["cap_ai_req", "cap_net_req", "cap_ghost"])
    };
    let second_ghost_role = |v: &mut Value| {
        v["roles"].as_array_mut().unwrap().push(serde_json::json!(
            { "id": "r_b", "capability_refs": ["cap_ghost_b"] }
        ))
    };
    let ghost_destination = |v: &mut Value| {
        v["capabilities"][1]["scope"]["destinations"][0] = serde_json::json!("dst_ghost")
    };
    let second_ghost_destination = |v: &mut Value| {
        let limits = v["capabilities"][1]["limits"].clone();
        v["capabilities"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "cap_net_b", "action": "net.egress.request",
                "scope": { "destinations": ["dst_ghost_b"] },
                "limits": limits, "ttl_seconds": 0
            }))
    };
    let number_destination = |v: &mut Value| {
        v["capabilities"][1]["scope"]["destinations"] = serde_json::json!(["dst_anthropic_443", 42])
    };
    let offline = |v: &mut Value| v["network"]["offline_mode"] = serde_json::json!(true);
    let net_typo = |v: &mut Value| {
        v["capabilities"][1]["scope"] = serde_json::json!({ "typo": ["dst_anthropic_443"] })
    };
    let ai_typo = |v: &mut Value| v["capabilities"][0]["scope"]["typo"] = serde_json::json!(1);

    let ghost_subject_msg = "binding references nonexistent subject: u_ghost";
    let ghost_role_msg = "binding references nonexistent role: r_ghost";
    let ghost_capability_msg = "role r_ai references nonexistent capability: cap_ghost";
    let ghost_destination_msg =
        "capability cap_net_req scope references nonexistent allowlist: dst_ghost";
    let offline_msg =
        "offline_mode=true but capability cap_ai_req has action ai.request: contradictory";
    let net_typo_msg = "capability cap_net_req: unknown scope key 'typo' for net.egress.request \
                        (allowed: [\"destinations\"])";
    let ai_typo_msg = "capability cap_ai_req: unknown scope key 'typo' for ai.request \
                       (allowed: [\"providers\", \"models\"])";

    // (first error, second error, message of the first, message of the second). The first is
    // applied after the second and may overwrite it.
    type Mutation<'f> = &'f dyn Fn(&mut Value);
    let cases: [(Mutation<'_>, Mutation<'_>, &str, &str); 13] = [
        (
            &duplicate_subject,
            &duplicate_pair,
            "duplicate subject id: u_admin",
            "duplicate binding: subject=u_admin, role=r_ai",
        ),
        (
            &duplicate_pair,
            &ghost_subject,
            "duplicate binding: subject=u_ghost, role=r_ai",
            ghost_subject_msg,
        ),
        (
            &ghost_subject,
            &ghost_role,
            ghost_subject_msg,
            ghost_role_msg,
        ),
        (
            &ghost_subject,
            &second_ghost_subject,
            ghost_subject_msg,
            "binding references nonexistent subject: u_ghost_b",
        ),
        (
            &ghost_role,
            &second_ghost_subject,
            ghost_role_msg,
            "binding references nonexistent subject: u_ghost_b",
        ),
        (
            &ghost_role,
            &ghost_capability,
            ghost_role_msg,
            ghost_capability_msg,
        ),
        (
            &ghost_capability,
            &second_ghost_role,
            ghost_capability_msg,
            "role r_b references nonexistent capability: cap_ghost_b",
        ),
        (
            &ghost_capability,
            &ghost_destination,
            ghost_capability_msg,
            ghost_destination_msg,
        ),
        (
            &ghost_destination,
            &second_ghost_destination,
            ghost_destination_msg,
            "capability cap_net_b scope references nonexistent allowlist: dst_ghost_b",
        ),
        (
            &ghost_destination,
            &offline,
            ghost_destination_msg,
            offline_msg,
        ),
        (
            &ghost_destination,
            &number_destination,
            ghost_destination_msg,
            "capability cap_net_req: scope.destinations[1] must be a string, got 42",
        ),
        (&offline, &net_typo, offline_msg, net_typo_msg),
        (&ai_typo, &net_typo, ai_typo_msg, net_typo_msg),
    ];
    for (first, second, first_msg, second_msg) in cases {
        let mut second_only = base();
        second(&mut second_only);
        assert_eq!(
            first_semantic_error(&second_only),
            second_msg,
            "fixture: the second error alone"
        );
        let mut both = second_only;
        first(&mut both);
        assert_eq!(
            first_semantic_error(&both),
            first_msg,
            "the first of two errors, before: {second_msg}"
        );
    }

    // An error is reported as what it is: a role whose capability fails at the form of its scope is
    // no error of a reference, and neither is a binding whose role fails at a reference.
    let mut v = base();
    ai_typo(&mut v);
    assert_eq!(first_semantic_error(&v), ai_typo_msg);
    let mut v = base();
    v["roles"][0]["capability_refs"] = serde_json::json!(["cap_ghost"]);
    assert_eq!(first_semantic_error(&v), ghost_capability_msg);
}

// -- Characters and length of an id (KB-12, I-26 class 3) --
//
// ⚠ Fixture trap: a new id breaks the references to the old one. validate() checks the characters
// BEFORE validate_semantic() reads the references, so a SemanticError here means that this order is
// broken. The cells whose id is accepted change the reference too.

#[test]
fn policy_id_129_chars_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("a".repeat(129));
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "too long: 129 > 128".into()
        }
    );
}

#[test]
fn policy_id_128_chars_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let id = "a".repeat(128);
    v["network"]["allowlist"][0]["id"] = serde_json::json!(id);
    v["capabilities"][1]["scope"]["destinations"] = serde_json::json!([id]);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "128 chars is the accepted boundary"
    );
}

#[test]
fn policy_id_0x1f_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{1f}x");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_0x20_space_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst a");
    v["capabilities"][1]["scope"]["destinations"] = serde_json::json!(["dst a"]);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "0x20 is the lower accepted boundary"
    );
}

#[test]
fn policy_id_0x7e_tilde_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst~a");
    v["capabilities"][1]["scope"]["destinations"] = serde_json::json!(["dst~a"]);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "0x7E is the upper accepted boundary"
    );
}

#[test]
fn policy_id_0x7f_del_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{7f}x");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_esc_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{1b}[2J");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_non_ascii_rlo_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{202e}x");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn subject_id_esc_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["subjects"][0]["id"] = serde_json::json!("u\u{1b}admin");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "subjects[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn role_id_esc_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["roles"][0]["id"] = serde_json::json!("r\u{1b}ai");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "roles[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn capability_id_esc_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["id"] = serde_json::json!("cap\u{1b}ai");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn capability_id_esc_at_index_1_rejected() {
    // The message names the right index: `capability_id_esc_rejected` is about index 0 and would
    // not notice a fixed one.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][1]["id"] = serde_json::json!("cap\u{1b}net");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[1].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_esc_at_first_byte_rejected() {
    // The first byte is checked too.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("\u{1b}dst");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_esc_at_last_byte_rejected() {
    // The last byte is checked too.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{1b}");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "must be printable ASCII (0x20-0x7E)".into()
        }
    );
}

#[test]
fn policy_id_length_counts_bytes_not_chars() {
    // The length counts in bytes (`POLICY_SPEC` §3.2): 65 times 'a' (1 byte) and 32 times U+00E4 (2
    // bytes) are 97 characters, but 129 bytes. Counted in characters, the reason would be another.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let id = format!("{}{}", "a".repeat(65), "\u{e4}".repeat(32));
    v["network"]["allowlist"][0]["id"] = serde_json::json!(id);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "too long: 129 > 128".into()
        }
    );
}

#[test]
fn policy_id_length_checked_before_charset() {
    // The length comes first, so an id that is too long is not read any further.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let id = format!("{}\u{1b}", "a".repeat(129));
    v["network"]["allowlist"][0]["id"] = serde_json::json!(id);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[0].id".into(),
            reason: "too long: 130 > 128".into()
        }
    );
}

// The message itself must not carry the value; a cell that only looks for an error would miss that.

#[test]
fn policy_id_error_does_not_leak_value() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["id"] = serde_json::json!("dst\u{1b}[2Jx");
    // ⚠ Fixture trap: port 0 fails at the first check that puts the id into its message. Without a
    // second error like this one no message would have the id anyway.
    v["network"]["allowlist"][0]["port"] = serde_json::json!(0);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    let text = err.to_string();
    assert!(
        !text.contains('\u{1b}'),
        "error must not carry the raw id: {text:?}"
    );
}

#[test]
fn ip_pin_error_does_not_leak_value() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["bad\u{1b}[2J"]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    let text = err.to_string();
    assert!(
        !text.contains('\u{1b}'),
        "error must not carry the raw pin: {text:?}"
    );
}

// -- The door: its check value, and the ids of its targets --

/// A policy with a check value of the door (`network.door.token_sha256`) in the right form loads;
/// the field is optional.
///
/// Fixture trap: the same policy also loads without the field, so a failure is about the field.
#[test]
fn a_policy_with_a_door_check_value_loads() {
    let mut v = base_policy_value();
    Policy::parse(&v.to_string()).expect("fixture: the base policy loads");
    v["network"]["door"] = serde_json::json!({
        "token_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    });
    Policy::parse(&v.to_string()).expect("a policy with a door check value must load");
}

/// A check value in the wrong form does not load; the message names field and rule, not the value.
#[test]
fn a_malformed_door_check_value_is_rejected_by_its_rule() {
    let mut v = base_policy_value();
    v["network"]["door"] = serde_json::json!({ "token_sha256": "not-hex" });
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.door.token_sha256".into(),
            reason: "must be 64 hex characters (SHA-256)".into()
        }
    );
}

/// Both parts of the rule count when loading: 64 hex characters load in upper and lower case; 64
/// characters with one that is no hex, and 63 and 65 hex characters, are refused with field and
/// rule. The cases differ only in the value, so each refusal is about it.
#[test]
fn a_door_check_value_loads_only_as_64_hex_digits_in_either_case() {
    let hex64 = "0123456789abcdef".repeat(4);
    let with_value = |value: &str| {
        let mut v = base_policy_value();
        v["network"]["door"] = serde_json::json!({ "token_sha256": value });
        Policy::parse(&v.to_string())
    };
    let rejected = PolicyError::InvalidValue {
        field: "network.door.token_sha256".into(),
        reason: "must be 64 hex characters (SHA-256)".into(),
    };

    with_value(&hex64).expect("64 hex digits in lower case load");
    with_value(&hex64.to_ascii_uppercase()).expect("64 hex digits in upper case load");
    assert_eq!(
        with_value(&format!("{}g", &hex64[..63]))
            .expect_err("64 characters with one that is not a hex digit do not load"),
        rejected
    );
    assert_eq!(
        with_value(&hex64[..63]).expect_err("63 hex digits do not load"),
        rejected
    );
    assert_eq!(
        with_value(&format!("{hex64}0")).expect_err("65 hex digits do not load"),
        rejected
    );
}

/// An allowlist entry whose id begins with `tunnel_` has the id of its own target
/// (`tunnel_<host>:<port>`); if the id names another target, the policy does not load. With the
/// right id the same entry loads, so the refusal is about the id.
#[test]
fn a_tunnel_entry_whose_id_names_another_host_is_rejected() {
    let with_entry = |id: &str, host: &str| {
        let mut v = base_policy_value();
        v["network"]["allowlist"] = serde_json::json!([{
            "id": id, "host": host, "port": 443, "ip_pins": [], "cert_fingerprints": []
        }]);
        Policy::parse(&v.to_string())
    };

    with_entry("tunnel_a.example:443", "a.example")
        .expect("fixture: a tunnel entry with its own id loads");
    let err = with_entry("tunnel_a.example:443", "b.example").unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "network.allowlist[id=tunnel_a.example:443].id".into(),
            reason: "a tunnel_ id must name its own host and port: expected tunnel_b.example:443"
                .into()
        }
    );
}

/// The rule for the id of a tunnel: the port counts, and the host counts in lower case (a host in
/// upper case has the id in lower case, and an id in upper case is refused). The rule does not
/// touch an id that does not begin with exactly `tunnel_`.
#[test]
fn a_tunnel_entry_id_counts_the_port_and_the_host_in_lower_case() {
    let with_entry = |id: &str, host: &str, port: u16| {
        let mut v = base_policy_value();
        v["network"]["allowlist"] = serde_json::json!([{
            "id": id, "host": host, "port": port, "ip_pins": [], "cert_fingerprints": []
        }]);
        Policy::parse(&v.to_string())
    };

    assert_eq!(
        with_entry("tunnel_a.example:443", "a.example", 8443).unwrap_err(),
        PolicyError::InvalidValue {
            field: "network.allowlist[id=tunnel_a.example:443].id".into(),
            reason: "a tunnel_ id must name its own host and port: expected tunnel_a.example:8443"
                .into()
        }
    );
    with_entry("tunnel_a.example:443", "A.Example", 443)
        .expect("a host in upper case carries the lower-case id");
    assert_eq!(
        with_entry("tunnel_A.example:443", "a.example", 443).unwrap_err(),
        PolicyError::InvalidValue {
            field: "network.allowlist[id=tunnel_A.example:443].id".into(),
            reason: "a tunnel_ id must name its own host and port: expected tunnel_a.example:443"
                .into()
        }
    );
    for id in [
        "Tunnel_a.example:443",
        "tunnela.example:443",
        "tunnel-a.example:443",
    ] {
        with_entry(id, "b.example", 443)
            .unwrap_or_else(|e| panic!("{id} is outside the door prefix and must load: {e}"));
    }
}

/// The block of the door has exactly one field: without it or with a foreign one the policy does
/// not load, and the message names the field.
#[test]
fn a_door_block_without_its_value_or_with_a_foreign_field_is_rejected() {
    let hex64 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let with_door = |door: serde_json::Value| {
        let mut v = base_policy_value();
        v["network"]["door"] = door;
        Policy::parse(&v.to_string())
    };

    with_door(serde_json::json!({ "token_sha256": hex64 }))
        .expect("fixture: a door block with its value loads");
    match with_door(serde_json::json!({})) {
        Err(PolicyError::ParseError(msg)) => assert!(
            msg.starts_with("missing field `token_sha256` at line 1 column "),
            "a door block without its value must name the missing field: {msg}"
        ),
        other => panic!("a door block without its value must not load: {other:?}"),
    }
    match with_door(serde_json::json!({ "token_sha256": hex64, "port": 18080 })) {
        Err(PolicyError::ParseError(msg)) => assert!(
            msg.starts_with("unknown field `port`, expected `token_sha256` at line 1 column "),
            "a foreign field in the door block must be named: {msg}"
        ),
        other => panic!("a foreign field in the door block must not load: {other:?}"),
    }
}

/// The check value of the door survives when a policy is written back as the program does it
/// (`serde_json::to_string_pretty`); a policy without it does not get a field `door`.
#[test]
fn a_door_check_value_survives_a_policy_rewrite_and_its_absence_stays_absent() {
    let hex64 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let mut v = base_policy_value();
    v["network"]["door"] = serde_json::json!({ "token_sha256": hex64 });
    let with_door =
        Policy::parse(&v.to_string()).expect("fixture: a policy with a door check value loads");
    let rewritten = serde_json::to_string_pretty(&with_door).expect("serialize");
    let reread = Policy::parse(&rewritten).expect("the rewritten policy loads");
    assert_eq!(
        reread.network.door.map(|d| d.token_sha256).as_deref(),
        Some(hex64),
        "the door check value must survive a rewrite"
    );

    let without =
        Policy::parse(&base_policy_value().to_string()).expect("fixture: the base policy loads");
    let rewritten = serde_json::to_string_pretty(&without).expect("serialize");
    let value: serde_json::Value = serde_json::from_str(&rewritten).expect("json");
    assert!(
        value["network"].get("door").is_none(),
        "a policy without a door check value must not gain the field: {rewritten}"
    );
}

/// `"door": null` counts as a missing field: no door. The case with a value shows that the helper
/// really sets the field.
#[test]
fn a_door_value_of_null_loads_as_no_door() {
    let hex64 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let with_door = |door: serde_json::Value| {
        let mut v = base_policy_value();
        v["network"]["door"] = door;
        Policy::parse(&v.to_string())
    };

    let with_value = with_door(serde_json::json!({ "token_sha256": hex64 }))
        .expect("fixture: the same policy with a door check value loads");
    assert!(
        with_value.network.door.is_some(),
        "fixture: the helper sets the door field"
    );
    let with_null = with_door(serde_json::Value::Null).expect("a door value of null must load");
    assert!(
        with_null.network.door.is_none(),
        "a door value of null means no door"
    );
}

// -- Property tests --
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        // For any input the load ends with `Ok` or `Err` and does not panic. Random text gets as
        // far as the JSON parser. `four_action_policy` with a random JSON value in the place of one
        // node gets to the check of the type at every place and, if the value passes, to the rules
        // behind it.
        #[test]
        fn fuzz_policy_parse_never_panics(
            input in prop_oneof![
                "\\PC*",
                (
                    prop::sample::select(json_pointers(&four_action_policy())),
                    a_json_value(),
                )
                    .prop_map(|(pointer, value)| {
                        let mut policy = four_action_policy();
                        *policy
                            .pointer_mut(&pointer)
                            .expect("fixture: a pointer of the base") = value;
                        policy.to_string()
                    }),
            ]
        ) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fuzz: only that the check does not panic is measured; accepting and rejecting are both valid"
            )]
            let _ = Policy::parse(&input);
        }
    }

    /// The JSON pointers of all nodes of `v`, with the root. Fixture trap: no key may have a `/` or
    /// a `~` in it.
    fn json_pointers(v: &Value) -> Vec<String> {
        let mut pointers = vec![String::new()];
        let mut next = 0;
        while let Some(at) = pointers.get(next).cloned() {
            match v.pointer(&at) {
                Some(Value::Object(map)) => {
                    pointers.extend(map.keys().map(|key| format!("{at}/{key}")));
                }
                Some(Value::Array(items)) => {
                    pointers.extend((0..items.len()).map(|index| format!("{at}/{index}")));
                }
                _ => {}
            }
            next += 1;
        }
        pointers
    }

    /// A JSON value of any kind: a leaf (`null`, a boolean, a whole number with and without a sign,
    /// a number with a fraction, a text), or a flat list or object of leaves. Leaves count six
    /// times, since only a value that passes the check of the type at its place gets to the rules
    /// behind it.
    fn a_json_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            any::<f64>().prop_map(Value::from),
            "\\PC{0,20}".prop_map(Value::from),
        ];
        prop_oneof![
            6 => leaf.clone(),
            1 => prop::collection::vec(leaf.clone(), 0..4).prop_map(Value::Array),
            1 => prop::collection::btree_map("[a-z_]{0,8}", leaf, 0..4)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    }
}
