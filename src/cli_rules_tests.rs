//! The tests of `cli_rules`, included via `#[path]` in `cli_rules.rs` (`mod tests`; `super::` =
//! `cli_rules`), as far as the route does not reach the plans: the kinds of refusal and a scope
//! that is no object.

use super::*;

/// The refusal of a setting keeps the kind and the message of the stage that failed.
#[test]
fn a_rule_rejection_keeps_the_class_and_the_message_of_the_stage() {
    let class_of = |rejected: RuleRejected| match rejected {
        RuleRejected::Refused(message) => ("refused", message),
        RuleRejected::Failed(message) => ("failed", message),
    };
    assert_eq!(
        class_of(RuleRejected::from(ChangeRejected::Refused(
            "the rule".to_string()
        ))),
        ("refused", "the rule".to_string())
    );
    assert_eq!(
        class_of(RuleRejected::from(ChangeRejected::Failed(
            "the hash".to_string()
        ))),
        ("failed", "the hash".to_string())
    );
}

/// In a scope that is an object the models replace only `models` and leave every other key; a scope
/// that is no object becomes one with only the models.
#[test]
fn models_replace_only_the_models_of_a_scope_and_make_an_object_of_any_other() {
    let models = ["claude-a".to_string(), "claude-b".to_string()];
    assert_eq!(
        with_models(
            serde_json::json!({ "providers": ["anthropic"], "models": ["*"] }),
            &models
        ),
        serde_json::json!({ "providers": ["anthropic"], "models": ["claude-a", "claude-b"] })
    );
    assert_eq!(
        with_models(serde_json::json!("not an object"), &models),
        serde_json::json!({ "models": ["claude-a", "claude-b"] })
    );
}
