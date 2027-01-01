//! What a capability carries: the form of its scope for each action, and its limits with their
//! values, their need for each action and their place in the order of the errors.
//! Included via `#[path]` in `policy_schema_tests.rs` (`mod capabilities`). ⛔ PATH TRAP: `super::`
//! is `policy_schema::tests` here, NOT `policy_schema`.

use super::*;

// -- The depth of a scope --

/// A nested JSON object of the given depth.
fn nested_object(depth: usize) -> serde_json::Value {
    let mut val = serde_json::json!("leaf");
    for _ in 0..depth {
        val = serde_json::json!({"nested": val});
    }
    val
}

/// A scope in the form of its action is at most two levels deep: a deeper one fails at its form,
/// with the message for that.
#[test]
fn a_deep_capability_scope_fails_at_its_form() {
    let mut v = base_policy_value();
    v["capabilities"][0]["scope"] = nested_object(9);
    assert_eq!(
        first_semantic_error(&v),
        "capability cap_bind: unknown scope key 'nested' for gateway.bind (allowed: [\"address\"])"
    );
}

// -- The form of a scope --
//
// Typing errors, missing keys and wrong types are found when the policy is loaded; the decision
// sees only a scope with its type.

#[test]
fn scope_ai_request_typo_key_rejected() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    // A typing error: "providerz".
    v["capabilities"][0]["scope"] =
        serde_json::json!({"providerz": ["anthropic"], "models": ["claude-3-5-sonnet"]});
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert_semantic(&v.to_string(), "capability cap_ai_req: unknown scope key 'providerz' for ai.request (allowed: [\"providers\", \"models\"])");
}

#[test]
fn scope_ai_request_missing_providers_rejected() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    // There are models, but no providers.
    v["capabilities"][0]["scope"] = serde_json::json!({"models": ["claude-3-5-sonnet"]});
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert_semantic(
        &v.to_string(),
        "capability cap_ai_req: ai.request scope must have 'providers' array",
    );
}

#[test]
fn scope_ai_request_missing_models_rejected() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["scope"] = serde_json::json!({"providers": ["anthropic"]});
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert_semantic(
        &v.to_string(),
        "capability cap_ai_req: ai.request scope must have 'models' array",
    );
}

#[test]
fn scope_ai_request_empty_providers_rejected() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["scope"] =
        serde_json::json!({"providers": [], "models": ["claude-3-5-sonnet"]});
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert_semantic(
        &v.to_string(),
        "capability cap_ai_req: ai.request scope.providers must not be empty",
    );
}

#[test]
fn scope_ai_request_non_string_provider_rejected() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["scope"] =
        serde_json::json!({"providers": [42], "models": ["claude-3-5-sonnet"]});
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert_semantic(
        &v.to_string(),
        "capability cap_ai_req: scope.providers[0] must be a string, got 42",
    );
}

#[test]
fn scope_gateway_bind_missing_address_rejected() {
    let mut v = base_policy_value();
    v["capabilities"][0]["scope"] = serde_json::json!({});
    assert_semantic(
        &v.to_string(),
        "capability cap_bind: gateway.bind scope must have 'address'",
    );
}

#[test]
fn scope_unknown_action_rejected() {
    let mut v = base_policy_value();
    v["capabilities"][0]["action"] = serde_json::json!("ai.requets");
    assert_semantic(&v.to_string(), "capability cap_bind: unknown action 'ai.requets' (known: ai.request, net.egress.request, net.tunnel, gateway.bind)");
}

#[test]
fn scope_valid_ai_request_accepted() {
    // The counterpart: a right scope loads.
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["scope"] = serde_json::json!({
        "providers": ["anthropic"], "models": ["claude-3-5-sonnet"]
    });
    v["capabilities"][0]["action"] = serde_json::json!("ai.request");
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "valid ai.request scope must be accepted"
    );
}

#[test]
fn tunnel_scope_destination_must_reference_allowlist() {
    // The destinations of net.tunnel must be in the allowlist, as with net.egress.request.
    let bad = tunnel_policy_json("dst_missing", "dst_real");
    assert_semantic(
        &bad,
        "capability cap_t scope references nonexistent allowlist: dst_missing",
    );
    // The counterpart: with the right reference it loads.
    let good = tunnel_policy_json("dst_real", "dst_real");
    Policy::parse(&good).expect("valid tunnel policy must parse");
}

#[test]
fn tunnel_scope_shape_validated_like_egress() {
    // The same check as for net.egress.request: a foreign key in the scope is refused.
    let json = tunnel_policy_json("dst_real", "dst_real").replace(
        r#""destinations": ["dst_real"]"#,
        r#""hosts": ["dst_real"]"#,
    );
    assert_semantic(
        &json,
        "capability cap_t: unknown scope key 'hosts' for net.tunnel (allowed: [\"destinations\"])",
    );
}

// -- The messages about a scope with destinations --
//
// Both actions share ONE check; the cell compares the whole messages.

fn destinations_scope_parse(action: &str, scope: serde_json::Value) -> Result<Policy, PolicyError> {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][1]["action"] = serde_json::json!(action);
    if action == "net.tunnel" {
        // Fixture trap: `net.tunnel` requires the three execution limits.
        v["capabilities"][1]["limits"] = v["capabilities"][0]["limits"].clone();
    }
    v["capabilities"][1]["scope"] = scope;
    Policy::parse(&v.to_string())
}

fn destinations_scope_err(action: &str, scope: serde_json::Value) -> String {
    match destinations_scope_parse(action, scope) {
        Ok(_) => panic!("expected SemanticError for {action}, got Ok"),
        Err(PolicyError::SemanticError(msg)) => msg,
        Err(other) => panic!("expected SemanticError for {action}, got {other:?}"),
    }
}

#[test]
fn destinations_scope_messages_pinned_byte_exact() {
    // With a right scope the policy loads for both actions, so each message below can come ONLY
    // from the check of the scope.
    for action in ["net.egress.request", "net.tunnel"] {
        destinations_scope_parse(
            action,
            serde_json::json!({ "destinations": ["dst_anthropic_443"] }),
        )
        .expect("fixture base must parse");
    }
    assert_eq!(
        destinations_scope_err(
            "net.egress.request",
            serde_json::json!({ "typo": ["dst_anthropic_443"] })
        ),
        "capability cap_net_req: unknown scope key 'typo' for net.egress.request (allowed: [\"destinations\"])"
    );
    assert_eq!(
        destinations_scope_err(
            "net.tunnel",
            serde_json::json!({ "typo": ["dst_anthropic_443"] })
        ),
        "capability cap_net_req: unknown scope key 'typo' for net.tunnel (allowed: [\"destinations\"])"
    );
    assert_eq!(
        destinations_scope_err("net.egress.request", serde_json::json!({})),
        "capability cap_net_req: net.egress.request scope must have 'destinations' array"
    );
    assert_eq!(
        destinations_scope_err("net.tunnel", serde_json::json!({})),
        "capability cap_net_req: net.tunnel scope must have 'destinations' array"
    );
    assert_eq!(
        destinations_scope_err(
            "net.egress.request",
            serde_json::json!({ "destinations": [] })
        ),
        "capability cap_net_req: net.egress.request scope.destinations must not be empty"
    );
    assert_eq!(
        destinations_scope_err("net.tunnel", serde_json::json!({ "destinations": [] })),
        "capability cap_net_req: net.tunnel scope.destinations must not be empty"
    );
    assert_eq!(
        destinations_scope_err(
            "net.egress.request",
            serde_json::json!({ "destinations": [42] })
        ),
        "capability cap_net_req: scope.destinations[0] must be a string, got 42"
    );
    assert_eq!(
        destinations_scope_err("net.tunnel", serde_json::json!({ "destinations": [42] })),
        "capability cap_net_req: scope.destinations[0] must be a string, got 42"
    );
}

/// For each capability of `four_action_policy`, at the same index, its action and the keys that
/// this action knows in its scope.
const SCOPE_KEYS: [(&str, &[&str]); 4] = [
    ("ai.request", &["providers", "models"]),
    ("net.egress.request", &["destinations"]),
    ("net.tunnel", &["destinations"]),
    ("gateway.bind", &["address"]),
];

/// A key that the action does not know loads for none of the four actions; the message names the
/// capability, the key and the allowed keys. Without it the same policy loads.
#[test]
fn an_unknown_scope_key_is_rejected_for_every_action() {
    Policy::parse(&four_action_policy().to_string())
        .expect("fixture: the policy loads without the key");
    for (index, expected) in [
        "capability cap_ai_req: unknown scope key 'x' for ai.request \
         (allowed: [\"providers\", \"models\"])",
        "capability cap_net_req: unknown scope key 'x' for net.egress.request \
         (allowed: [\"destinations\"])",
        "capability cap_tunnel: unknown scope key 'x' for net.tunnel (allowed: [\"destinations\"])",
        "capability cap_bind: unknown scope key 'x' for gateway.bind (allowed: [\"address\"])",
    ]
    .into_iter()
    .enumerate()
    {
        let mut v = four_action_policy();
        v["capabilities"][index]["scope"]["x"] = serde_json::json!(1);
        assert_eq!(first_semantic_error(&v), expected);
    }
}

mod scope_key_proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        // No key that the action does not know loads, for each of the four actions, and the message
        // names the key. Upper case and digits are in the pattern: a key that differs from a known
        // one only in them is unknown.
        #[test]
        fn an_unknown_scope_key_never_loads(
            index in 0usize..4,
            key in "[A-Za-z0-9_]{1,30}",
        ) {
            let (action, known) = SCOPE_KEYS[index];
            prop_assume!(!known.contains(&key.as_str()));
            let mut v = four_action_policy();
            v["capabilities"][index]["scope"][&key] = serde_json::json!("injected");
            let cap = v["capabilities"][index]["id"].as_str().expect("fixture: an id");
            let want = format!(
                "capability {cap}: unknown scope key '{key}' for {action} (allowed: {known:?})"
            );
            match Policy::parse(&v.to_string()) {
                Err(PolicyError::SemanticError(msg)) => prop_assert_eq!(msg, want),
                other => prop_assert!(
                    false,
                    "the key '{}' must not load for {}: {:?}",
                    key,
                    action,
                    other
                ),
            }
        }
    }
}

// -- The execution limits for each action --

/// A capability for `net.egress.request` or `gateway.bind` has only the limit of calls: each of the
/// three execution limits is refused there, with field and action. Without them the policy loads.
#[test]
fn an_execution_limit_at_egress_or_bind_is_rejected_naming_it() {
    for (fixture, position, cap_id, action) in [
        (
            POLICY_EGRESS_ANTHROPIC,
            1,
            "cap_net_req",
            "net.egress.request",
        ),
        (POLICY_OFFLINE_ONLY, 0, "cap_bind", "gateway.bind"),
    ] {
        Policy::parse(fixture).expect("fixture: the policy loads");
        let base: Value = serde_json::from_str(fixture).expect("fixture: JSON");
        assert_eq!(base["capabilities"][position]["id"], cap_id, "fixture");
        for field in ["max_payload_bytes", "max_runtime_ms", "max_output_bytes"] {
            let mut v = base.clone();
            v["capabilities"][position]["limits"][field] = serde_json::json!(1024);
            assert_eq!(
                Policy::parse(&v.to_string()).expect_err(field),
                PolicyError::InvalidValue {
                    field: format!("capabilities[id={cap_id}].limits.{field}"),
                    reason: format!("not allowed for {action}")
                }
            );
        }
    }
}

/// `ai.request` and `net.tunnel` require the three execution limits: if one is missing, the message
/// names field and action. With all three the policy loads.
#[test]
fn ai_and_tunnel_require_each_execution_limit() {
    let ai: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).expect("fixture: JSON");
    let mut tunnel = ai.clone();
    tunnel["capabilities"][1]["action"] = serde_json::json!("net.tunnel");
    tunnel["capabilities"][1]["limits"] = ai["capabilities"][0]["limits"].clone();
    for (base, position, cap_id, action) in [
        (ai, 0, "cap_ai_req", "ai.request"),
        (tunnel, 1, "cap_net_req", "net.tunnel"),
    ] {
        Policy::parse(&base.to_string()).expect("fixture: the policy with all three limits loads");
        for field in ["max_payload_bytes", "max_runtime_ms", "max_output_bytes"] {
            let mut v = base.clone();
            v["capabilities"][position]["limits"]
                .as_object_mut()
                .expect("fixture: a limits object")
                .remove(field);
            assert_eq!(
                Policy::parse(&v.to_string()).expect_err(field),
                PolicyError::InvalidValue {
                    field: format!("capabilities[id={cap_id}].limits.{field}"),
                    reason: format!("required for {action}")
                }
            );
        }
    }
}

/// A limit that is there is a number: `null` in an execution limit is refused and not read as a
/// missing key, for `ai.request` as for `net.egress.request`.
#[test]
fn a_null_execution_limit_does_not_load() {
    for (position, cap_id) in [(0, "cap_ai_req"), (1, "cap_net_req")] {
        let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).expect("fixture: JSON");
        assert_eq!(v["capabilities"][position]["id"], cap_id, "fixture");
        v["capabilities"][position]["limits"]["max_payload_bytes"] = Value::Null;
        match Policy::parse(&v.to_string()) {
            Err(PolicyError::ParseError(msg)) => assert!(
                msg.starts_with("invalid type: null, expected u64 at line 1 column "),
                "{cap_id}: {msg}"
            ),
            other => panic!("{cap_id}: a null limit must not load, got: {other:?}"),
        }
    }
}

// -- The values of the limits (POLICY_SPEC §4.6) --
//
// max_calls_per_minute must be above 0, and so must max_payload_bytes and max_output_bytes for
// `ai.request` and `net.tunnel`. A max_runtime_ms of 0 means no limit and loads. The upper limit of
// max_calls_per_minute is that of the counter, which counts in u32
// (`rate_limiter.rs::RateLimiter`): it would never reach a higher one, which would SILENTLY have no
// effect.

#[test]
fn limits_zero_calls_rejected_and_one_accepted() {
    let mut v = base_policy_value();
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(0);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_bind].limits.max_calls_per_minute".into(),
            reason: "must be > 0".into()
        }
    );
    // The counterpart: 1 is the lowest value that is accepted.
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(1);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "max_calls_per_minute=1 must be accepted"
    );
}

#[test]
fn limits_zero_payload_rejected_and_one_accepted() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["limits"]["max_payload_bytes"] = serde_json::json!(0);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_ai_req].limits.max_payload_bytes".into(),
            reason: "must be > 0".into()
        }
    );
    v["capabilities"][0]["limits"]["max_payload_bytes"] = serde_json::json!(1);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "max_payload_bytes=1 must be accepted"
    );
}

#[test]
fn limits_zero_output_rejected_and_one_accepted() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["limits"]["max_output_bytes"] = serde_json::json!(0);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_ai_req].limits.max_output_bytes".into(),
            reason: "must be > 0".into()
        }
    );
    v["capabilities"][0]["limits"]["max_output_bytes"] = serde_json::json!(1);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "max_output_bytes=1 must be accepted"
    );
}

#[test]
fn limits_runtime_zero_stays_loadable() {
    // `POLICY_SPEC` §4.6: here 0 means no limit (`rate_limiter.rs::runtime_exceeds_limit`), so the
    // rule that refuses 0 in the other limits must not apply to max_runtime_ms.
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["limits"]["max_runtime_ms"] = serde_json::json!(0);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "max_runtime_ms=0 (no threshold, §4.6) must stay loadable"
    );
}

#[test]
fn limits_calls_above_u32_max_rejected_at_boundary() {
    // The counter counts in u32, so u32::MAX is the highest value that is accepted: it would never
    // reach a higher limit, which would silently have no effect.
    let mut v = base_policy_value();
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(4_294_967_295u64);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "max_calls_per_minute=u32::MAX must be accepted"
    );
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(4_294_967_296u64);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_bind].limits.max_calls_per_minute".into(),
            reason: "must be <= 4294967295 (rate limiter mechanism bound)".into()
        }
    );
}

/// A limit of calls of 0 is reported before every semantic error.
#[test]
fn a_zero_call_limit_reports_before_every_semantic_error() {
    let mut v = base_policy_value();
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(0);
    v["bindings"][0]["subject_id"] = serde_json::json!("ghost");
    assert_eq!(
        Policy::parse(&v.to_string()).unwrap_err(),
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_bind].limits.max_calls_per_minute".into(),
            reason: "must be > 0".into()
        }
    );
}

#[test]
fn limits_payload_has_no_upper_bound_for_ai_request_and_net_tunnel() {
    // The socket reads as much as the policy allows, so every value above 0 loads, also one above
    // `wire.rs::MAX_MESSAGE_SIZE`.
    let frame = u64::from(crate::wire::MAX_MESSAGE_SIZE);
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    assert_eq!(
        v["capabilities"][0]["action"], "ai.request",
        "fixture: capability 0 is the ai.request capability"
    );
    v["capabilities"][1]["action"] = serde_json::json!("net.tunnel");
    // Fixture trap: `net.tunnel` requires the three execution limits.
    v["capabilities"][1]["limits"] = v["capabilities"][0]["limits"].clone();
    for bytes in [1, frame, frame + 1, u64::MAX] {
        for capability in [0, 1] {
            v["capabilities"][capability]["limits"]["max_payload_bytes"] = serde_json::json!(bytes);
        }
        assert!(Policy::parse(&v.to_string()).is_ok(), "{bytes}");
    }
}

// -- The place of the limits in the order of the errors --

/// A limit of calls above u32::MAX is reported when its capability is built: after offline and
/// before the form of its own scope.
#[test]
fn the_call_limit_bound_reports_after_offline_and_before_the_scope_form() {
    let base = || -> Value { serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap() };
    let over_bound = |v: &mut Value| {
        v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(4_294_967_296u64)
    };

    let mut v = base();
    over_bound(&mut v);
    v["network"]["offline_mode"] = serde_json::json!(true);
    assert_eq!(
        first_semantic_error(&v),
        "offline_mode=true but capability cap_ai_req has action ai.request: contradictory",
        "offline is reported before the call limit bound"
    );

    let mut v = base();
    over_bound(&mut v);
    v["capabilities"][0]["scope"]["typo"] = serde_json::json!(1);
    assert_eq!(
        Policy::parse(&v.to_string()).unwrap_err(),
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_ai_req].limits.max_calls_per_minute".into(),
            reason: "must be <= 4294967295 (rate limiter mechanism bound)".into()
        },
        "the call limit bound is reported before the scope form of its capability"
    );
}

/// For a capability with an unknown action and a limit of calls above u32::MAX the load reports the
/// limit: it is converted before the action is checked.
#[test]
fn the_call_limit_bound_reports_before_an_unknown_action() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["capabilities"][0]["action"] = serde_json::json!("ai.requets");
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(4_294_967_296u64);
    assert_eq!(
        Policy::parse(&v.to_string()).unwrap_err(),
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_ai_req].limits.max_calls_per_minute".into(),
            reason: "must be <= 4294967295 (rate limiter mechanism bound)".into()
        },
        "the call limit bound is reported before the unknown action"
    );
}

/// An error of the execution limits is reported when its capability is built: after the references,
/// after offline and after its limit of calls, and before the form of its scope. This holds for all
/// four actions, each by its rule: for `ai.request` and `net.tunnel` a limit is missing, and for
/// `net.egress.request` and `gateway.bind` there is one.
#[test]
fn an_execution_limit_error_reports_after_offline_and_before_the_scope_form() {
    let without_payload = |v: &mut Value| {
        v["capabilities"][0]["limits"]
            .as_object_mut()
            .expect("fixture: a limits object")
            .remove("max_payload_bytes");
    };

    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    without_payload(&mut v);
    v["bindings"][0]["subject_id"] = serde_json::json!("u_ghost");
    assert_eq!(
        first_semantic_error(&v),
        "binding references nonexistent subject: u_ghost",
        "the references are reported before the execution limits"
    );

    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    without_payload(&mut v);
    v["network"]["offline_mode"] = serde_json::json!(true);
    assert_eq!(
        first_semantic_error(&v),
        "offline_mode=true but capability cap_ai_req has action ai.request: contradictory",
        "offline is reported before the execution limits"
    );

    let mut v: Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    without_payload(&mut v);
    v["capabilities"][0]["limits"]["max_calls_per_minute"] = serde_json::json!(4_294_967_296u64);
    assert_eq!(
        Policy::parse(&v.to_string()).unwrap_err(),
        PolicyError::InvalidValue {
            field: "capabilities[id=cap_ai_req].limits.max_calls_per_minute".into(),
            reason: "must be <= 4294967295 (rate limiter mechanism bound)".into()
        },
        "the call limit bound is reported before the execution limits"
    );

    for (index, cap_id, action, rule) in [
        (0, "cap_ai_req", "ai.request", "required"),
        (1, "cap_net_req", "net.egress.request", "not allowed"),
        (2, "cap_tunnel", "net.tunnel", "required"),
        (3, "cap_bind", "gateway.bind", "not allowed"),
    ] {
        let mut v = four_action_policy();
        assert_eq!(v["capabilities"][index]["id"], cap_id, "fixture");
        let limits = v["capabilities"][index]["limits"]
            .as_object_mut()
            .expect("fixture: a limits object");
        if limits.remove("max_payload_bytes").is_none() {
            limits.insert("max_payload_bytes".into(), serde_json::json!(1024));
        }
        v["capabilities"][index]["scope"]["x"] = serde_json::json!(1);
        assert_eq!(
            Policy::parse(&v.to_string()).unwrap_err(),
            PolicyError::InvalidValue {
                field: format!("capabilities[id={cap_id}].limits.max_payload_bytes"),
                reason: format!("{rule} for {action}")
            },
            "{action}: the execution limits are reported before the scope form"
        );
    }
}
