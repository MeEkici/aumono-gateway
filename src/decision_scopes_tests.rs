//! The scope of a capability: what fits it, what only comes close, and `*` among the models. For E3
//! see `decision_tests.rs`.
//! Included via `#[path]` in `decision_tests.rs` (`mod scopes`). ⛔ PATH TRAP: `super::` is
//! `decision::tests` here, NOT `decision`.

use super::*;

// -- Capabilities and scopes --

#[test]
fn no_matching_capability_denies() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    // u_admin may bind to 127.0.0.1, but not to 10.0.0.1:9999.
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "10.0.0.1:9999",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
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
    assert_eq!(
        events,
        vec![("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY")]
    );
}

#[test]
fn ai_request_scope_matches() {
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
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
    allowed(d);
}

#[test]
fn ai_request_wrong_provider_denies() {
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "openai",
            model: "gpt-4",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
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
    assert_eq!(
        events,
        vec![("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY")]
    );
}

/// A model that is not in the list has a reason of its own, but only for an account that may use the
/// provider at this moment: a capability of ITS bindings names the provider and has not expired. In
/// every other case the reason stays that no capability matches, so it does not tell an account
/// that a service is there. The decision and its last record have the same reason.
#[test]
fn a_model_outside_the_list_has_its_own_reason_only_for_a_provider_in_use() {
    const MATCHED: &str = "CAPABILITY_MATCHED";
    const MODEL: &str = "MODEL_NOT_ALLOWED";
    const NONE: &str = "NO_MATCHING_CAPABILITY";
    const EXPIRED: &str = "CAPABILITY_TTL_EXPIRED";
    // `first` is the TTL of the capability of `u_admin` for `anthropic` with the model "one", and
    // `second` that of another one with the model "two". `u_other` may only use the provider
    // "foreign", with the model "one".
    let policy = |first: u64, second: Option<u64>| {
        let mut policy: Value = serde_json::from_str(POLICY_EGRESS).expect("fixture: JSON");
        let ai = |id: &str, provider: &str, model: &str, ttl: u64| {
            json!({
                "id": id, "action": "ai.request",
                "scope": { "providers": [provider], "models": [model] },
                "limits": { "max_calls_per_minute": 20, "max_payload_bytes": 1, "max_runtime_ms": 1, "max_output_bytes": 1 },
                "ttl_seconds": ttl
            })
        };
        let mut capabilities = vec![
            ai("cap_first", "anthropic", "one", first),
            ai("cap_foreign", "foreign", "one", 0),
        ];
        let mut refs = vec!["cap_first"];
        if let Some(ttl) = second {
            capabilities.push(ai("cap_second", "anthropic", "two", ttl));
            refs.push("cap_second");
        }
        policy["capabilities"] = json!(capabilities);
        policy["roles"] = json!([
            { "id": "r_admin", "capability_refs": refs },
            { "id": "r_other", "capability_refs": ["cap_foreign"] }
        ]);
        policy["subjects"] = json!([
            { "id": "u_admin", "is_enabled": true }, { "id": "u_other", "is_enabled": true }
        ]);
        policy["bindings"] = json!([
            { "subject_id": "u_admin", "role_ids": ["r_admin"], "binding_enabled": true },
            { "subject_id": "u_other", "role_ids": ["r_other"], "binding_enabled": true }
        ]);
        Policy::parse_checked(&policy.to_string()).expect("fixture: the policy loads")
    };
    // The TTL of `cap_first` and of `cap_second`, who asks, provider, model, and the reasons.
    type Case<'a> = (u64, Option<u64>, &'a str, &'a str, &'a str, &'a [&'a str]);
    let cases: [Case<'_>; 11] = [
        (0, None, "u_admin", "anthropic", "one", &[MATCHED]),
        (0, None, "u_admin", "anthropic", "two", &[MODEL]),
        (0, None, "u_admin", "foreign", "one", &[NONE]),
        (0, None, "u_other", "anthropic", "two", &[NONE]),
        (1, None, "u_admin", "anthropic", "two", &[NONE]),
        (1, None, "u_admin", "anthropic", "one", &[EXPIRED, NONE]),
        (0, Some(0), "u_admin", "anthropic", "two", &[MATCHED]),
        (0, Some(1), "u_admin", "anthropic", "two", &[EXPIRED, MODEL]),
        (1, Some(0), "u_admin", "anthropic", "three", &[MODEL]),
        (0, Some(1), "u_admin", "anthropic", "three", &[MODEL]),
        (1, Some(1), "u_admin", "anthropic", "three", &[NONE]),
    ];
    for (first, second, subject, provider, model, reasons) in cases {
        let case = format!("TTL {first} and {second:?}, {subject}, {provider}/{model}");
        let policy = policy(first, second);
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        let ask = AiAsk { provider, model };
        let decision = decide(subject, &ask, &test_ctx(&policy, &ks), &mut audit).expect("booked");
        let booked = audit.records().iter();
        let booked: Vec<&str> = booked.map(|record| record.reason_code.as_str()).collect();
        assert_eq!(booked, reasons, "{case}");
        let reason = match decision {
            Decision::Allow(_) => MATCHED,
            Decision::Deny(reason) => reason.as_str(),
        };
        assert_eq!(Some(&reason), reasons.last(), "{case}: the decision");
    }
}

#[test]
fn net_egress_scope_matches() {
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_anthropic_443",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    allowed(d);
}

#[test]
fn net_egress_wrong_destination_denies() {
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "evil_server",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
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
    assert_eq!(
        events,
        vec![("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY")]
    );
}

#[test]
fn capability_match_allows() {
    // Action and scope of the capability fit: allowed.
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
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
    allowed(d);
}

#[test]
fn i1_near_miss_always_denies() {
    // I-1: `BindScope::matches` compares the whole text. This is only a second layer: the address
    // of a bind is set by the daemon itself and never by a request (`listener.rs::BindTarget`:
    // "unix" for the socket, "127.0.0.1" for the door).
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();

    // Texts that are close to "127.0.0.1". An address that is missing or no text cannot be written
    // as a `BindAsk`.
    let near_misses = [
        ("trailing_space", "127.0.0.1 "),
        ("null_byte", "127.0.0.1\u{0000}"),
        ("string_extension", "127.0.0.10"),
        ("path_append", "127.0.0.1/admin"),
        ("last_octet_off", "127.0.0.2"),
        ("ipv6_loopback", "::1"),
        ("with_port", "127.0.0.1:8080"),
        ("shorter_prefix", "127.0.0."),
        ("empty", ""),
    ];

    for (vector_name, address) in near_misses {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &BindAsk { address },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert!(
            matches!(d, Decision::Deny(_)),
            "NEAR-MISS '{vector_name}' was NOT Deny: the border of the scope leaks"
        );
        // E3 (§V.9): exactly this record is booked for each.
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
        assert_eq!(
            events,
            vec![("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY")],
            "NEAR-MISS '{vector_name}' the record of the audit differs"
        );
    }

    // The counterpart: the exact text is allowed, so decide() does not simply deny everything.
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
    assert!(
        matches!(d, Decision::Allow(_)),
        "control: an exact match of the scope must be Allow"
    );
}

#[test]
fn i1_ai_request_near_miss_always_denies() {
    // I-1: `AiScope::matches` compares provider and model as whole texts. BOTH come from the
    // request, so an attacker chooses them. The scope here is "anthropic" with "claude-3-5-sonnet".
    //
    // A comparison with `contains`, in either direction, or one that ignores upper and lower case
    // would let at least one of these through.
    //
    // Only the exact name of the provider gives the reason that is about the model; one that comes
    // close to it does not say that the provider is there.
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();

    let listed = "claude-3-5-sonnet";
    let (none, not_listed) = (
        ReasonCode::NoMatchingCapability,
        ReasonCode::ModelNotAllowed,
    );
    let near_misses = [
        // The provider.
        ("provider_trailing_space", "anthropic ", listed, none),
        ("provider_leading_space", " anthropic", listed, none),
        ("provider_case", "Anthropic", listed, none),
        ("provider_cyrillic_a", "\u{0430}nthropic", listed, none),
        ("provider_null_byte", "anthropic\u{0000}", listed, none),
        ("provider_partial", "anthrop", listed, none),
        ("provider_extended", "anthropic-evil", listed, none),
        // The model.
        (
            "model_trailing_space",
            "anthropic",
            "claude-3-5-sonnet ",
            not_listed,
        ),
        ("model_partial", "anthropic", "claude-3-5", not_listed),
        ("model_case", "anthropic", "CLAUDE-3-5-SONNET", not_listed),
        // "*" stands for everything ONLY among the models, not among the providers …
        ("wildcard_as_provider", "*", listed, none),
        // … and only in the policy: a "*" in the request fits only a "*" of the policy.
        ("wildcard_as_model", "anthropic", "*", not_listed),
        // Both come close: the provider alone decides what is said.
        ("both", "anthropic ", "claude-3-5", none),
    ];

    for (vector_name, provider, model, reason) in near_misses {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &AiAsk { provider, model },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(denied(d), reason, "NEAR-MISS '{vector_name}'");
        // E3 (§V.9): exactly this record is booked for each.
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
        assert_eq!(
            events,
            vec![("POLICY_DENY", "deny", reason.as_str())],
            "NEAR-MISS '{vector_name}' the record of the audit differs"
        );
    }

    // The counterpart: the exact texts are allowed.
    let mut audit = AuditStore::new();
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
    assert!(
        matches!(d, Decision::Allow(_)),
        "control: an exact match of ai.request must be Allow"
    );
}

#[test]
fn i1_net_egress_near_miss_always_denies() {
    // I-1: `NetScope::destination` compares the id as a whole text. The client does not send this
    // id; the daemon makes it (`proxy_ai_routes.rs::find_destination_id`). A comparison with
    // `contains` would let "partial" or "extended" through.
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();

    // An id that is missing or no text cannot be written as an `EgressAsk`.
    let near_misses = [
        ("trailing_space", "dst_anthropic_443 "),
        ("leading_space", " dst_anthropic_443"),
        ("case", "DST_ANTHROPIC_443"),
        ("null_byte", "dst_anthropic_443\u{0000}"),
        ("partial", "dst_anthropic_44"),
        ("extended", "dst_anthropic_4430"),
    ];

    for (vector_name, destination_id) in near_misses {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &EgressAsk { destination_id },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert!(
            matches!(d, Decision::Deny(ReasonCode::NoMatchingCapability)),
            "NEAR-MISS '{vector_name}': {d:?}"
        );
    }

    // The counterpart: the exact id is allowed.
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_anthropic_443",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert!(
        matches!(d, Decision::Allow(_)),
        "control: an exact match of net.egress must be Allow"
    );
}

/// The provider fits, but the model does not: denied.
#[test]
fn ai_request_right_provider_wrong_model_denies() {
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "gpt-4",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::ModelNotAllowed);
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
    assert_eq!(events, vec![("POLICY_DENY", "deny", "MODEL_NOT_ALLOWED")]);
}

// -- "models": ["*"] stands for every model --
//
// With it any model is allowed, and without it an unknown one is denied. It does not get around
// the provider.

/// `POLICY_EGRESS`, loaded with these models in the scope of `ai.request`.
fn egress_policy_with_models(models: Value) -> CheckedPolicy {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS).unwrap();
    v["capabilities"][0]["scope"]["models"] = models;
    Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads")
}

#[test]
fn wildcard_model_allows_any() {
    let policy = egress_policy_with_models(json!(["*"]));
    let scope = &policy.bindings()[0].roles()[0].ai()[0].scope;
    assert!(scope.matches("anthropic", "any-model-xyz"));
}

#[test]
fn wildcard_model_counterproof_without_wildcard_denies() {
    // Without "*" an unknown model does not fit.
    let policy = egress_policy_with_models(json!(["claude-3-5-sonnet"]));
    let scope = &policy.bindings()[0].roles()[0].ai()[0].scope;
    assert!(!scope.matches("anthropic", "any-model-xyz"));
}

#[test]
fn wildcard_model_does_not_bypass_provider() {
    // "*" among the models does not get around the provider.
    let policy = egress_policy_with_models(json!(["*"]));
    let scope = &policy.bindings()[0].roles()[0].ai()[0].scope;
    assert!(!scope.matches("evil-provider", "claude-3-5-sonnet"));
}

/// `*` stands for everything only among the models: among the providers it is a name like any other
/// and allows no other provider.
#[test]
fn wildcard_model_does_not_extend_to_providers() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS).unwrap();
    v["capabilities"][0]["scope"]["providers"] = json!(["*"]);
    let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads");
    let scope = &policy.bindings()[0].roles()[0].ai()[0].scope;
    assert!(!scope.matches("anthropic", "claude-3-5-sonnet"));
    assert!(scope.matches("*", "claude-3-5-sonnet"));
}

#[test]
fn wildcard_model_integration_parse_and_decide() {
    // The whole way with "*", from the JSON through the load to the decision: allowed.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS).unwrap();
    v["capabilities"][0]["scope"]["models"] = json!(["*"]);
    let policy = Policy::parse_checked(&v.to_string())
        .expect("Policy with models: [\"*\"] must pass validation");
    let mut audit = AuditStore::new();
    let ks = KillSwitch::new();

    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "any-model-xyz",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_ai_req");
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
    assert_eq!(
        events,
        vec![("POLICY_ALLOW", "allow", "CAPABILITY_MATCHED")]
    );
}

#[test]
fn wildcard_model_integration_counterproof_exact_denies_unknown() {
    // The same way WITHOUT "*" and with the same unknown model: denied.
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let mut audit = AuditStore::new();
    let ks = KillSwitch::new();

    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "any-model-xyz",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::ModelNotAllowed);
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
    assert_eq!(events, vec![("POLICY_DENY", "deny", "MODEL_NOT_ALLOWED")]);
}

/// A scope of `ai.request` allows every provider that it names with every model that it names,
/// wherever they stand in their lists (`POLICY_SPEC` §4.5). Any other provider or model is denied.
#[test]
fn an_ai_scope_covers_every_listed_provider_and_model() {
    let mut v: Value = serde_json::from_str(POLICY_EGRESS).unwrap();
    v["capabilities"][0]["scope"]["providers"] = json!(["anthropic", "openai"]);
    v["capabilities"][0]["scope"]["models"] = json!(["claude-3-5-sonnet", "gpt-4"]);
    let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads");
    let ks = KillSwitch::new();
    let (none, not_listed) = (
        ReasonCode::NoMatchingCapability,
        ReasonCode::ModelNotAllowed,
    );
    for (provider, model, refused) in [
        ("anthropic", "claude-3-5-sonnet", None),
        ("anthropic", "gpt-4", None),
        ("openai", "claude-3-5-sonnet", None),
        ("openai", "gpt-4", None),
        ("mistral", "gpt-4", Some(none)),
        ("openai", "mistral-large", Some(not_listed)),
    ] {
        let mut audit = AuditStore::new();
        let d = decide(
            "u_admin",
            &AiAsk { provider, model },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        if let Some(reason) = refused {
            assert_eq!(denied(d), reason, "{provider}/{model}");
        } else {
            assert_eq!(
                allowed(d).capability().id,
                "cap_ai_req",
                "{provider}/{model}"
            );
        }
    }
}
