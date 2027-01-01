//! The checked policy: bindings, roles and capabilities with their references resolved, each once,
//! and the counters of the calls, which go on in a successor.
//! Included via `#[path]` in `policy_schema_tests.rs` (`mod checked_policy`). ⛔ PATH TRAP:
//! `super::` is `policy_schema::tests` here, NOT `policy_schema`.

use super::*;

/// In a checked policy each binding has its roles and each role its capabilities, apart by kind,
/// and a capability for the network has its checked destinations itself. Each role and each
/// capability exists once, however many refer to it.
#[test]
fn a_checked_policy_resolves_bindings_roles_and_capabilities() {
    fn ids<S, L>(capabilities: &[std::sync::Arc<CheckedCapability<S, L>>]) -> Vec<&str> {
        capabilities.iter().map(|c| c.id.as_str()).collect()
    }
    let mut v = four_action_policy();
    v["roles"][0]["capability_refs"] =
        serde_json::json!(["cap_bind", "cap_net_req", "cap_ai_req", "cap_tunnel"]);
    v["roles"].as_array_mut().unwrap().push(serde_json::json!(
        { "id": "r_net", "capability_refs": ["cap_net_req"] }
    ));
    v["subjects"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            { "id": "u_second", "is_enabled": true }
        ));
    v["bindings"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            { "subject_id": "u_second", "role_ids": ["r_ai", "r_net"], "binding_enabled": false }
        ));
    let checked = Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads");

    let [first, second] = checked.bindings() else {
        panic!("two bindings in policy order")
    };
    assert_eq!((first.subject_id(), first.enabled()), ("u_admin", true));
    assert_eq!((second.subject_id(), second.enabled()), ("u_second", false));
    let [r_ai] = first.roles() else {
        panic!("u_admin holds one role")
    };
    let [r_ai_again, r_net] = second.roles() else {
        panic!("u_second holds two roles")
    };
    assert!(
        std::sync::Arc::ptr_eq(r_ai, r_ai_again),
        "a role exists once"
    );

    assert_eq!(ids(r_ai.ai()), ["cap_ai_req"]);
    assert_eq!(ids(r_ai.egress()), ["cap_net_req"]);
    assert_eq!(ids(r_ai.tunnel()), ["cap_tunnel"]);
    assert_eq!(ids(r_ai.bind()), ["cap_bind"]);
    assert_eq!(ids(r_net.egress()), ["cap_net_req"]);
    assert!(r_net.ai().is_empty() && r_net.tunnel().is_empty() && r_net.bind().is_empty());
    assert!(
        std::sync::Arc::ptr_eq(&r_ai.egress()[0], &r_net.egress()[0]),
        "a capability exists once"
    );

    let egress = &r_ai.egress()[0];
    let destination = egress
        .scope
        .destination("dst_anthropic_443")
        .expect("the capability carries the checked destination");
    assert_eq!(
        (destination.host(), destination.port()),
        ("api.anthropic.com", 443)
    );
    assert!(egress.scope.destination("dst_other").is_none());
    assert!(r_ai.ai()[0].scope.matches("anthropic", "claude-3-5-sonnet"));
    assert!(!r_ai.ai()[0].scope.matches("anthropic", "gpt-4"));
    assert!(r_ai.bind()[0].scope.matches("unix"));
    assert!(!r_ai.bind()[0].scope.matches("127.0.0.1"));
}

/// The counter of the capability `id`, of any kind, that a role of a binding names.
fn counter_of(
    policy: &CheckedPolicy,
    id: &str,
) -> std::sync::Arc<crate::rate_limiter::RateLimiter> {
    let rate = policy
        .bindings()
        .iter()
        .flat_map(|binding| binding.roles())
        .find_map(|role| {
            role.ai()
                .iter()
                .map(|c| (c.id.as_str(), c.rate_for_test()))
                .chain(
                    role.egress()
                        .iter()
                        .map(|c| (c.id.as_str(), c.rate_for_test())),
                )
                .chain(
                    role.tunnel()
                        .iter()
                        .map(|c| (c.id.as_str(), c.rate_for_test())),
                )
                .chain(
                    role.bind()
                        .iter()
                        .map(|c| (c.id.as_str(), c.rate_for_test())),
                )
                .find_map(|(cap_id, rate)| (cap_id == id).then_some(rate))
        })
        .expect("fixture: a role of a binding names the capability");
    std::sync::Arc::clone(rate)
}

/// `four_action_policy` with its four capabilities in the role of `u_admin`: `counter_of` finds a
/// counter only through the roles.
fn four_bound_actions_policy() -> Value {
    let mut v = four_action_policy();
    v["roles"][0]["capability_refs"] =
        serde_json::json!(["cap_ai_req", "cap_net_req", "cap_tunnel", "cap_bind"]);
    v
}

/// How many calls the capability `id`, of any kind, admits at `now` until it reaches its limit.
fn calls_admitted(policy: &CheckedPolicy, id: &str, now: std::time::Instant) -> u32 {
    fn admitted<S, L>(capability: &CheckedCapability<S, L>, now: std::time::Instant) -> u32 {
        let mut calls = 0;
        while capability.try_count_call(now).is_ok() {
            calls += 1;
        }
        calls
    }
    policy
        .bindings()
        .iter()
        .flat_map(|binding| binding.roles())
        .find_map(|role| {
            role.ai()
                .iter()
                .find(|c| c.id == id)
                .map(|c| admitted(c.as_ref(), now))
                .or_else(|| {
                    role.egress()
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| admitted(c.as_ref(), now))
                })
                .or_else(|| {
                    role.tunnel()
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| admitted(c.as_ref(), now))
                })
                .or_else(|| {
                    role.bind()
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| admitted(c.as_ref(), now))
                })
        })
        .expect("fixture: a role of a binding names the capability")
}

/// Each capability counts against its own limit of calls: four capabilities of the four kinds with
/// the limits 1 to 4 each admit exactly that many calls.
#[test]
fn each_capability_counts_against_its_own_call_limit() {
    let limits = [1u32, 2, 3, 4];
    let mut v = four_bound_actions_policy();
    for (position, limit) in limits.into_iter().enumerate() {
        v["capabilities"][position]["limits"]["max_calls_per_minute"] = serde_json::json!(limit);
    }
    let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads");
    let now = crate::test_support::decision_instant();
    for (position, limit) in limits.into_iter().enumerate() {
        let id = v["capabilities"][position]["id"]
            .as_str()
            .expect("fixture: every capability has an id");
        assert_eq!(calls_admitted(&policy, id, now), limit, "{id}");
    }
}

/// A successor that is loaded with the table of its predecessor goes on with THE SAME counter for
/// each id of every kind. An id that is new in it gets a counter of its own, and the table of the
/// predecessor stays as it was. Loaded with a new table, the same policy shares no counter with it.
#[test]
fn the_counters_carry_each_count_by_id_into_a_successor() {
    const EVERY_KIND: [&str; 4] = ["cap_ai_req", "cap_net_req", "cap_tunnel", "cap_bind"];
    let mut v = four_bound_actions_policy();
    let first = Policy::parse_checked(&v.to_string()).expect("fixture: the policy loads");
    let mut new_capability = v["capabilities"][0].clone();
    new_capability["id"] = serde_json::json!("cap_ai_second");
    v["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(new_capability);
    v["roles"][0]["capability_refs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("cap_ai_second"));
    let successor = v.to_string();
    let hashed_successor = crate::policy::HashedPolicyJson::of(&successor).unwrap();

    let second = Policy::parse_checked_with(&hashed_successor, first.rate_counters())
        .expect("fixture: the successor loads");
    for id in EVERY_KIND {
        assert!(
            std::sync::Arc::ptr_eq(&counter_of(&first, id), &counter_of(&second, id)),
            "{id}: the successor must count on with the same counter"
        );
    }
    let new_counter = counter_of(&second, "cap_ai_second");
    for id in EVERY_KIND {
        assert!(
            !std::sync::Arc::ptr_eq(&new_counter, &counter_of(&second, id)),
            "the new id must get its own counter, not the one of {id}"
        );
    }
    let again = Policy::parse_checked_with(&hashed_successor, first.rate_counters())
        .expect("fixture: the successor loads");
    assert!(
        !std::sync::Arc::ptr_eq(&new_counter, &counter_of(&again, "cap_ai_second")),
        "loading a successor must leave the table of its predecessor unchanged"
    );

    let fresh = Policy::parse_checked(&successor).expect("fixture: the successor loads");
    for id in EVERY_KIND {
        assert!(
            !std::sync::Arc::ptr_eq(&counter_of(&first, id), &counter_of(&fresh, id)),
            "{id}: a new table must share no counter"
        );
    }
}

/// An id that is missing in a version in between keeps its counter: the table hands it on unused.
#[test]
fn an_id_a_state_in_between_does_not_carry_keeps_its_counter() {
    let with_both = four_bound_actions_policy().to_string();
    let first = Policy::parse_checked(&with_both).expect("fixture: the policy loads");
    let hashed_between = crate::policy::HashedPolicyJson::of(POLICY_EGRESS_ANTHROPIC).unwrap();
    let hashed_with_both = crate::policy::HashedPolicyJson::of(&with_both).unwrap();
    let between = Policy::parse_checked_with(&hashed_between, first.rate_counters())
        .expect("fixture: the policy loads");
    let again = Policy::parse_checked_with(&hashed_with_both, between.rate_counters())
        .expect("fixture: the policy loads");
    for id in ["cap_tunnel", "cap_bind"] {
        assert!(
            std::sync::Arc::ptr_eq(&counter_of(&first, id), &counter_of(&again, id)),
            "{id}: a state in between without the id must not reset its counter"
        );
    }
}
