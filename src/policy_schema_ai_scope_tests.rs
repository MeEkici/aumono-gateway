//! The scope of `ai.request` when a policy is loaded: the lists `providers` and `models` and the
//! form of their names (`POLICY_SPEC` §4.5).
//!
//! Included via `#[path]` in `policy_schema.rs` (`mod ai_scope_tests`; `super::` =
//! `policy_schema`).

use super::*;

/// What the load says about a policy whose only capability `cap_ai`, for `ai.request`, has the
/// scope `scope`: nothing if it loads, otherwise the message.
fn loads(scope: Value) -> Result<(), String> {
    let policy = serde_json::json!({
        "policy_version": "1",
        "metadata": { "created_at": "2026-01-01T00:00:00Z" },
        "subjects": [{ "id": "u", "is_enabled": true }],
        "roles": [{ "id": "r", "capability_refs": ["cap_ai"] }],
        "capabilities": [{
            "id": "cap_ai",
            "action": "ai.request",
            "scope": scope,
            "limits": {
                "max_calls_per_minute": 1,
                "max_payload_bytes": 1,
                "max_runtime_ms": 0,
                "max_output_bytes": 1
            },
            "ttl_seconds": 0
        }],
        "bindings": [{ "subject_id": "u", "role_ids": ["r"], "binding_enabled": true }],
        "network": { "offline_mode": false, "allowlist": [] },
        "audit": {}
    });
    Policy::parse(&policy.to_string())
        .map(drop)
        .map_err(|error| error.to_string())
}

/// A name in `providers` and `models` has the form of an id: 1 to 128 bytes of printable ASCII. No
/// other loads; the message says in which list and where it stands, never the value.
///
/// Fixture trap: the name in question is the second one, behind a valid one.
#[test]
fn a_name_in_an_ai_scope_has_the_form_of_an_id() {
    const ASCII: &str = "must be printable ASCII (0x20-0x7E)";
    let mut wrong = Vec::new();
    for key in ["providers", "models"] {
        let load = |name: &str| {
            let mut scope = serde_json::json!({ "providers": ["p"], "models": ["m"] });
            scope[key] = serde_json::json!(["first", name]);
            loads(scope)
        };
        let longest = "m".repeat(128);
        for name in [
            "a",
            " ",
            "~",
            "meta-llama/Llama-3.1-8B:latest",
            longest.as_str(),
        ] {
            if let Err(said) = load(name) {
                wrong.push(format!("{key} {name:?} does not load: {said}"));
            }
        }
        let too_long = "m".repeat(129);
        for (name, reason) in [
            ("", "must not be empty"),
            (too_long.as_str(), "too long: 129 > 128"),
            ("a\u{1f}b", ASCII),
            ("a\u{7f}b", ASCII),
            ("model-ä", ASCII),
            ("a\u{202e}b", ASCII),
        ] {
            let want =
                format!("validation error: capabilities[id=cap_ai].scope.{key}[1] - {reason}");
            let said = load(name);
            if said != Err(want.clone()) {
                wrong.push(format!("{key} {name:?}: {said:?} instead of {want:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Among the models an entry `*` stands for every model, also next to names. A name with a `*` in
/// it does not load: names are compared exactly, so it would fit no model.
#[test]
fn a_star_stands_alone_among_the_models() {
    let load = |models: Value| loads(serde_json::json!({ "providers": ["p"], "models": models }));
    for models in [
        serde_json::json!(["*"]),
        serde_json::json!(["*", "claude-a"]),
        serde_json::json!(["claude-a", "*"]),
    ] {
        assert_eq!(load(models.clone()), Ok(()), "{models}");
    }
    let mut wrong = Vec::new();
    for name in ["claude-*", "*-mini", "**", "* "] {
        let said = load(serde_json::json!(["claude-a", name]));
        let want = "validation error: capabilities[id=cap_ai].scope.models[1] - '*' stands \
                    alone for every model, a name must not contain it: names are compared exactly";
        if said != Err(want.to_owned()) {
            wrong.push(format!("{name:?}: {said:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `models` is a list with at least one string: if it is missing, no list, empty, or has anything
/// else in it, the policy does not load, each with its reason.
#[test]
fn the_models_are_a_list_with_at_least_one_string() {
    const NO_LIST: &str = "ai.request scope must have 'models' array";
    for (scope, reason) in [
        (serde_json::json!({ "providers": ["p"] }), NO_LIST),
        (
            serde_json::json!({ "providers": ["p"], "models": "m" }),
            NO_LIST,
        ),
        (
            serde_json::json!({ "providers": ["p"], "models": [] }),
            "ai.request scope.models must not be empty",
        ),
        (
            serde_json::json!({ "providers": ["p"], "models": ["m", 42] }),
            "scope.models[1] must be a string, got 42",
        ),
    ] {
        let want = format!("semantic error: capability cap_ai: {reason}");
        assert_eq!(loads(scope.clone()), Err(want), "{scope}");
    }
}
