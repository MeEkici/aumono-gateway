//! The plans of `add` and `remove`: every state that config and policy can have, the cap for
//! reading, the role binding, the port and the preview.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod plans`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// `add` writes only keys that have an effect: the own entry without a field for TLS or SNI, the
/// transport with the two time limits, the capability for the egress with only the limit of calls,
/// and the one for `ai.request` with all four limits; its runtime is that of an answer without
/// streaming.
#[test]
fn add_writes_no_field_without_effect() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let plan = plan_add_from_dir(d, "anthropic");
    let v: serde_json::Value =
        serde_json::from_str(add_plan_policy(&plan)).expect("the planned policy is JSON");
    assert_eq!(
        v["network"]["transport"],
        serde_json::json!({ "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }),
        "{v}"
    );
    let entry = v["network"]["allowlist"]
        .as_array()
        .expect("allowlist")
        .iter()
        .find(|e| e["id"] == "allow_anthropic")
        .expect("the own entry");
    assert_eq!(
        entry,
        &serde_json::json!({
            "id": "allow_anthropic",
            "host": "api.anthropic.com",
            "port": 443,
            "ip_pins": [],
            "cert_fingerprints": []
        }),
        "{v}"
    );
    let limits_of = |id: &str| {
        v["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|c| c["id"] == id)
            .expect("the capability")["limits"]
            .clone()
    };
    assert_eq!(
        limits_of("cap_egress_anthropic"),
        serde_json::json!({ "max_calls_per_minute": 10 }),
        "{v}"
    );
    assert_eq!(
        limits_of("cap_ai_anthropic"),
        serde_json::json!({
            "max_calls_per_minute": 10,
            "max_payload_bytes": 1_000_000,
            "max_runtime_ms": 600_000,
            "max_output_bytes": 10_000_000
        }),
        "{v}"
    );
}

// -- The plan of `remove` --

/// `provider_remove_plan` decides EVERY state. The eight cases change the same beginning:
/// everything is there, an unknown provider, only some entries, only the config, a second
/// destination in the allowlist, only the policy, a provider left without an entry of its own,
/// already offline.
///
/// A plan needs NEITHER a daemon NOR the passphrase.
#[test]
fn provider_remove_plan_decides_every_state() {
    let dir = crate::test_support::tempdir().unwrap();
    run_init(dir.path());
    let fresh_policy = {
        let json = std::fs::read_to_string(dir.path().join(crate::cli_util::POLICY_FILE))
            .expect("fixture: policy.json");
        crate::policy_schema::Policy::parse(&json).expect("fixture: the policy of init is valid")
    };
    seed_provider(dir.path(), "anthropic");
    let (config, policy, cap_ai_id, cap_egress_id) = apply_add_mutations(dir.path(), "anthropic");
    let anthropic = crate::config::ProviderName::parse("anthropic").expect("fixture: Name");
    let openai = crate::config::ProviderName::parse("openai").expect("fixture: Name");

    // The fixture asserts the beginning of all cases.
    assert!(
        crate::config::find_provider(&config, "anthropic").is_some(),
        "fixture: the provider is in the config"
    );
    assert_eq!(
        policy.network.allowlist.len(),
        1,
        "fixture: exactly ONE target: the offline case depends on it"
    );
    assert!(
        !policy.network.offline_mode,
        "fixture: the policy is online"
    );

    // (1) Everything is there: config and policy change, and the last destination goes.
    let plan = match super::provider_remove_plan(&config, &policy, &anthropic) {
        Ok(p) => p,
        Err(_) => panic!("configured completely ⟹ there is a plan"),
    };
    assert!(
        plan.change().config_toml().is_some(),
        "the provider is in the config"
    );
    assert!(
        plan.change().policy().is_some(),
        "all three entries of the policy are there"
    );
    assert!(plan.switches_offline(), "the last target goes");
    let after = crate::policy_schema::Policy::parse(
        plan.change().policy().expect("the policy changes").json(),
    )
    .expect("the plan carries a valid policy");
    assert!(
        !after
            .capabilities
            .iter()
            .any(|c| c.id == cap_ai_id || c.id == cap_egress_id),
        "both capabilities are gone"
    );
    assert!(after.network.allowlist.is_empty(), "the target is gone");
    assert!(
        after.network.offline_mode,
        "without a target the policy is offline"
    );
    assert!(
        !after
            .roles
            .iter()
            .any(|r| r.capability_refs.contains(&cap_ai_id)
                || r.capability_refs.contains(&cap_egress_id)),
        "no role points to a deleted capability"
    );
    // ⛔ The entry of `init` and the reference to it in the role HAVE to stay, or removing
    // everything would pass too.
    assert!(
        after.capabilities.iter().any(|c| c.id == "cap_bind"),
        "cap_bind survives the removal"
    );
    assert!(
        after
            .roles
            .iter()
            .any(|r| r.capability_refs.contains(&"cap_bind".to_string())),
        "the reference to cap_bind survives"
    );
    assert!(
        plan.change()
            .policy()
            .is_some_and(|planned| !planned.hash().is_empty()),
        "the anchor arises in the part that computes"
    );

    // (2) An unknown provider: there is no plan.
    match super::provider_remove_plan(&config, &policy, &openai) {
        Err(super::RemoveRejected::NotFound) => {}
        Ok(_) => panic!("an unknown provider gives no plan"),
        Err(_) => panic!("the reason is NotFound, no other"),
    }

    // (3) Only some entries: the refusal says WHICH are there, for the line of the command and the
    // answer of the daemon.
    let mut partial = policy.clone();
    partial.capabilities.retain(|c| c.id != cap_ai_id);
    for role in &mut partial.roles {
        role.capability_refs.retain(|r| r != &cap_ai_id);
    }
    match super::provider_remove_plan(&config, &partial, &anthropic) {
        Err(super::RemoveRejected::Partial { present }) => {
            assert!(!present.cap_ai(), "cap_ai is missing");
            assert!(present.cap_egress(), "cap_egress is there");
            assert!(present.allowlist(), "the target is there");
        }
        _ => panic!("a partial set is rejected, with what was found"),
    }

    // (4) Only the config: the plan changes the config and not the policy.
    let plan = match super::provider_remove_plan(&config, &fresh_policy, &anthropic) {
        Ok(p) => p,
        Err(_) => panic!("an entry in the config alone can be removed"),
    };
    assert!(plan.change().config_toml().is_some(), "the config has it");
    assert!(
        plan.change().policy().is_none(),
        "without entries in the policy the policy does not change"
    );
    assert!(
        !plan.switches_offline(),
        "without an entry in the policy no target goes"
    );

    // (5) A second destination: the allowlist is not empty, and the policy stays online.
    let mut two_targets = policy.clone();
    two_targets
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_openai".into(),
            host: "api.openai.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let plan = match super::provider_remove_plan(&config, &two_targets, &anthropic) {
        Ok(p) => p,
        Err(_) => panic!("with two targets remove is still possible"),
    };
    assert!(
        !plan.switches_offline(),
        "one target stays: no switch to offline"
    );
    let after = crate::policy_schema::Policy::parse(
        plan.change().policy().expect("the policy changes").json(),
    )
    .expect("the plan carries a valid policy");
    assert!(!after.network.offline_mode, "the policy stays online");
    assert_eq!(after.network.allowlist.len(), 1, "the foreign target stays");

    // (6) ONLY the policy: `gateway list` calls these entries `orphaned`, and they can be
    // removed.
    let mut config_without = config.clone();
    config_without.providers.clear();
    let plan = match super::provider_remove_plan(&config_without, &policy, &anthropic) {
        Ok(p) => p,
        Err(_) => panic!("an orphaned entry in the policy can be removed"),
    };
    assert!(
        plan.change().config_toml().is_none(),
        "the config does not have it"
    );
    assert!(plan.change().policy().is_some(), "the policy does");
    assert!(plan.switches_offline(), "here too the last target goes");

    // (7) A provider would be left without an entry of its own, so the new state would NOT be
    // consistent. The plan is refused with the step.
    //
    // ⛔ Fixture trap: the second destination has to be there. Without it the allowlist would be
    // empty and the policy offline, for which the check of the consistency returns Ok at once.
    let mut config_two = config.clone();
    config_two
        .providers
        .push(crate::config::tests::bearer_provider());
    let mut policy_two = policy.clone();
    policy_two
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_foreign".into(),
            host: "api.example.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    match super::provider_remove_plan(&config_two, &policy_two, &anthropic) {
        Err(super::RemoveRejected::Invalid { stage, detail }) => {
            assert_eq!(
                stage,
                super::RemoveStage::Consistency,
                "the consistency fails, not the roundtrip"
            );
            assert_eq!(
                detail,
                "provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'"
            );
        }
        Ok(_) => panic!("a provider without an entry of its own must not be written"),
        Err(_) => panic!("the reason is the consistency, no other"),
    }

    // (8) Already offline: if capabilities without the network have the two ids, all entries of the
    // provider can be in an offline policy. `remove` takes the last destination away and switches
    // nothing.
    //
    // ⛔ Fixture trap: `Policy::parse` refuses `ai.request` and `net.egress.request` in an offline
    // policy, so it is `gateway.bind`.
    let bind = fresh_policy
        .capabilities
        .iter()
        .find(|c| c.action == "gateway.bind")
        .expect("fixture: init enters a gateway.bind capability")
        .clone();
    let mut offline = fresh_policy.clone();
    for id in [&cap_ai_id, &cap_egress_id] {
        offline.capabilities.push(crate::policy_schema::Capability {
            id: id.clone(),
            ..bind.clone()
        });
    }
    offline.network.allowlist = policy.network.allowlist.clone();
    assert!(
        offline.network.offline_mode,
        "fixture: the policy is offline"
    );
    let offline = crate::policy_schema::Policy::parse(
        &serde_json::to_string(&offline).expect("fixture: the policy serializes"),
    )
    .expect("fixture: the offline policy with the three names is valid");
    let plan = match super::provider_remove_plan(&config, &offline, &anthropic) {
        Ok(p) => p,
        Err(_) => panic!("configured completely ⟹ there is a plan"),
    };
    assert!(
        !plan.switches_offline(),
        "the policy is offline already: no switch"
    );
}

/// While the policy allows only public destinations, the plan of `add` refuses a provider of one's
/// own whose host is not public by its form, `localhost` in any case or a non-public address, with
/// a message about destination and rule; that is no bad request. Another name passes, and with
/// `allow_non_public_ips` those two pass too. The plan has the host as it was given.
#[test]
fn add_plan_refuses_a_custom_host_not_public_by_its_form_while_the_policy_allows_only_public_ones()
{
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: the config loads");
    let policy = home_policy(d);
    assert!(
        !policy.network.allow_non_public_ips,
        "fixture: init allows only public targets"
    );
    let provider = pname("example");
    let subject_id = format!("uid:{}", crate::cli_util::process_uid());
    let plan = |rules: &crate::policy_schema::Policy, host: &str| {
        let prepared = match super::provider_add_prepare(&config, rules, &provider) {
            Ok(prepared) => prepared,
            Err(rejected) => panic!("fixture: add must be possible: {}", rejected.message()),
        };
        prepared.plan(Some(custom_without_auth(host)), None, &subject_id)
    };
    for host in ["LocalHost", "10.0.0.1"] {
        match plan(&policy, host) {
            Ok(_) => panic!("{host}: the plan must be refused"),
            Err(rejected) => {
                assert_eq!(
                    rejected.message(),
                    format!(
                        "target {host}:443 is not public - the policy allows only public \
                         targets (allow_non_public_ips)"
                    ),
                    "{host}"
                );
                assert!(!rejected.is_bad_request(), "{host}: not a bad request");
            }
        }
    }
    let mut open = policy.clone();
    open.network.allow_non_public_ips = true;
    for (rules, host) in [
        (&policy, "api.example.org"),
        (&open, "LocalHost"),
        (&open, "10.0.0.1"),
    ] {
        let planned = match plan(rules, host) {
            Ok(planned) => planned,
            Err(rejected) => panic!("{host}: {}", rejected.message()),
        };
        let json = planned
            .change()
            .policy()
            .expect("the plan writes the policy")
            .json();
        let written = crate::policy_schema::Policy::parse(json).expect("the planned policy loads");
        assert_eq!(
            written
                .network
                .allowlist
                .iter()
                .find(|entry| entry.id == "allow_example")
                .map(|entry| entry.host.as_str()),
            Some(host),
            "{host}"
        );
    }
}

/// Of the steps of a plan, parsing the new policy again, the consistency and the cap for reading
/// are refusals: what is there does not allow the operation. If writing it as JSON or its hash
/// fails, that is an error of the program.
#[test]
fn load_rules_consistency_and_file_size_are_the_rejection_stages() {
    use super::RemoveStage;
    for (stage, rejection) in [
        (RemoveStage::PolicySerialization, false),
        (RemoveStage::PolicyRoundtrip, true),
        (RemoveStage::Consistency, true),
        (RemoveStage::PolicyHash, false),
        (RemoveStage::FileSize, true),
    ] {
        assert_eq!(stage.is_rejection(), rejection, "{stage:?}");
    }
}

/// The plan of `add` for a config and a policy in memory, without a file and without the dialog; a
/// refusal comes back as its variant.
fn plan_add_in_memory(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    name: &str,
    subject_id: &str,
) -> Result<super::AddPlan, super::AddRejected> {
    let provider = pname(name);
    let prepared = super::provider_add_prepare(config, policy, &provider)?;
    prepared.plan(None, None, subject_id)
}

/// There is a plan of `add` only if the new policy can be read again: exactly the cap for reading
/// works, and one byte more is refused at the step for the size.
/// Fixture: how much the plan adds is measured with a policy that is filled in the same way, so the
/// bytes of the filling count the same in every case.
#[test]
fn add_plan_writes_a_policy_up_to_the_read_limit_and_not_beyond() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: the config loads");
    let source = home_policy(d);
    let subject_id = format!("uid:{}", crate::cli_util::process_uid());
    let planned = |target: usize| {
        let mut filled = source.clone();
        crate::test_support::fill_policy_to(&mut filled, target);
        plan_add_in_memory(&config, &filled, "anthropic", &subject_id)
            .map(|plan| add_plan_policy(&plan).len())
            .map_err(|rejected| rejected.message())
    };
    let limit = policy_read_limit();
    let probe = limit - 4096;
    let growth = planned(probe).expect("fixture: the probe plan exists") - probe;

    assert_eq!(
        planned(limit - growth),
        Ok(limit),
        "exactly the limit works"
    );
    assert_eq!(
        planned(limit - growth + 1),
        Err(policy_over_the_read_limit()),
        "one byte above, the step that checks the size rejects it"
    );
}

/// `remove` writes the policy with `to_string_pretty`, so the plan can be larger than a file that
/// was written in compact form. The cap for reading counts then too: exactly the cap works, and one
/// byte more is refused at the step for the size. The fixture asserts that the file in compact form
/// is below the cap, so it could be read.
#[test]
fn remove_plan_writes_a_policy_up_to_the_read_limit_and_not_beyond() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config, added, _, _) = apply_add_mutations(d, "anthropic");
    let anthropic = pname("anthropic");
    let limit = policy_read_limit();
    let planned = |target: usize| {
        let mut filled = added.clone();
        crate::test_support::fill_policy_to(&mut filled, target);
        let compact = serde_json::to_string(&filled).expect("fixture: the policy serializes");
        assert!(
            compact.len() <= limit,
            "fixture: the compact source is readable"
        );
        match super::provider_remove_plan(&config, &filled, &anthropic) {
            Ok(plan) => Ok(plan
                .change()
                .policy()
                .expect("fixture: remove rewrites the policy")
                .json()
                .len()),
            Err(super::RemoveRejected::Invalid { stage, detail }) => {
                Err(super::remove_invalid_message(stage, &detail))
            }
            Err(_) => panic!("fixture: the provider is fully configured"),
        }
    };
    let probe = limit - 4096;
    let shrink = probe - planned(probe).expect("fixture: the probe plan exists");

    assert_eq!(
        planned(limit + shrink),
        Ok(limit),
        "exactly the limit works"
    );
    assert_eq!(
        planned(limit + shrink + 1),
        Err(policy_over_the_read_limit()),
        "one byte above, the step that checks the size rejects it"
    );
}

/// `read_limits::plan` compares every file that changes with its cap for reading, by the rule of
/// the read (`cli_util_bounded_read.rs::read_file_bounded`): exactly the cap works, and one byte
/// more is refused with the name of the file. A file that stays (`None`) does not count. If both
/// are too large, the config is named, which comes first.
#[test]
fn a_plan_holds_the_read_limit_of_each_file_it_changes() {
    let config_limit =
        usize::try_from(crate::cli_util::MAX_CONFIG_TOML_BYTES).expect("fixture: the limit fits");
    let policy_limit = policy_read_limit();
    let config = |len: usize| Some("a".repeat(len));
    let policy = |len: usize| {
        let json = format!("{{\"x\":\"{}\"}}", "a".repeat(len - 8));
        assert_eq!(json.len(), len, "fixture: the policy has the length");
        Some(crate::policy::HashedPolicyJson::of(json).expect("fixture: the policy hashes"))
    };
    let plan = |config_toml: Option<String>,
                policy: Option<crate::policy::HashedPolicyJson<'static>>| {
        super::read_limits::plan(
            config_toml,
            policy,
            super::WriteOrder::PolicyLast,
            super::ChangeRecord::of_resource(
                "gateway.door",
                "door_opened=18080".to_string(),
                "door",
            ),
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    let config_over = format!(
        "{} exceeds the read limit of {config_limit} bytes",
        crate::cli_util::CONFIG_FILE
    );
    let policy_over = format!(
        "{} exceeds the read limit of {policy_limit} bytes",
        crate::cli_util::POLICY_FILE
    );

    assert_eq!(plan(None, None), Ok(()), "no file changes");
    assert_eq!(
        plan(config(config_limit), None),
        Ok(()),
        "config exactly at the limit"
    );
    assert_eq!(
        plan(config(config_limit + 1), None),
        Err(config_over.clone()),
        "config one byte above"
    );
    assert_eq!(
        plan(None, policy(policy_limit)),
        Ok(()),
        "policy exactly at the limit"
    );
    assert_eq!(
        plan(None, policy(policy_limit + 1)),
        Err(policy_over),
        "policy one byte above"
    );
    assert_eq!(
        plan(config(config_limit), policy(policy_limit)),
        Ok(()),
        "both exactly at the limit"
    );
    assert_eq!(
        plan(config(config_limit + 1), policy(policy_limit + 1)),
        Err(config_over),
        "above both limits the plan names the config"
    );
}

/// Without an ACTIVE role binding of the subject there is no plan, so nothing is written. TWO
/// things have to be true, `subject_id` matches AND `binding_enabled`; one is false in each of the
/// first two cases. In the third one the roles of the active binding get both capabilities.
#[test]
fn add_plan_rejects_a_subject_without_an_active_role_binding() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: the config loads");
    let policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
            .expect("fixture: policy.json"),
    )
    .expect("fixture: the policy is valid");
    let own = format!("uid:{}", unsafe { libc::getuid() });
    assert!(
        policy
            .bindings
            .iter()
            .any(|b| b.subject_id == own && b.binding_enabled),
        "FIXTURE CHECKS ITSELF: init binds the own uid actively"
    );

    // Another subject, with the same bindings.
    assert!(
        matches!(
            plan_add_in_memory(&config, &policy, "anthropic", "uid:424242"),
            Err(super::AddRejected::Plan(
                super::AddPlanRejected::NoRoleBinding
            ))
        ),
        "a foreign subject without a binding"
    );

    // The own uid with a binding that is disabled.
    let mut disabled = policy.clone();
    for binding in &mut disabled.bindings {
        if binding.subject_id == own {
            binding.binding_enabled = false;
        }
    }
    assert!(
        matches!(
            plan_add_in_memory(&config, &disabled, "anthropic", &own),
            Err(super::AddRejected::Plan(
                super::AddPlanRejected::NoRoleBinding
            ))
        ),
        "a deactivated binding does not count"
    );

    // Both are true: there is a plan, and the roles have the capabilities.
    let plan = match plan_add_in_memory(&config, &policy, "anthropic", &own) {
        Ok(plan) => plan,
        Err(rejected) => panic!("an active binding: {}", rejected.message()),
    };
    let planned = crate::policy_schema::Policy::parse(add_plan_policy(&plan))
        .expect("the planned policy parses");
    let ids = super::ProviderIds::of("anthropic");
    let bound_roles: Vec<&String> = planned
        .bindings
        .iter()
        .filter(|b| b.subject_id == own && b.binding_enabled)
        .flat_map(|b| b.role_ids.iter())
        .collect();
    assert!(!bound_roles.is_empty(), "fixture: the binding names roles");
    let mut checked = 0;
    for role in planned
        .roles
        .iter()
        .filter(|r| bound_roles.contains(&&r.id))
    {
        assert!(
            role.capability_refs.contains(&ids.cap_ai)
                && role.capability_refs.contains(&ids.cap_egress),
            "role {} has both new refs",
            role.id
        );
        checked += 1;
    }
    assert_eq!(
        checked,
        bound_roles.len(),
        "every bound role exists and was checked"
    );
}

/// If the config has a provider with a port of its own, `add` takes that port into the allowlist
/// and not silently the default.
#[test]
fn add_plan_takes_the_port_of_a_config_descriptor() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).expect("fixture: the config loads");
    let mut acme = crate::config::anthropic_descriptor();
    acme.name = "acme".to_string();
    acme.host = "api.acme.test".to_string();
    acme.port = 8443;
    config.providers.push(acme);
    write_config(d, &config);
    let reloaded = crate::config::load(&config_path).expect("fixture: the config loads again");
    assert!(
        crate::config::find_provider(&reloaded, "acme").is_some(),
        "fixture: acme is in the config"
    );

    let plan = plan_add_from_dir(d, "acme");
    let planned =
        crate::policy_schema::Policy::parse(add_plan_policy(&plan)).expect("the plan is a policy");
    let entry = planned
        .network
        .allowlist
        .iter()
        .find(|e| e.id == "allow_acme")
        .expect("the plan has the own entry");
    assert_eq!(
        (entry.host.as_str(), entry.port),
        ("api.acme.test", 8443),
        "the entry takes over the target of the config"
    );
}

/// The preview names the port that `add` would enter, so for a provider in the config the one from
/// there.
#[test]
fn preview_port_comes_from_the_config_descriptor() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let mut config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: the config loads");
    let policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
            .expect("fixture: policy.json"),
    )
    .expect("fixture: the policy is valid");
    let mut acme = crate::config::anthropic_descriptor();
    acme.name = "acme".to_string();
    acme.host = "api.acme.test".to_string();
    acme.port = 8443;
    config.providers.push(acme);

    let subject_id = format!("uid:{}", crate::cli_util::process_uid());
    let preview = serde_json::to_value(super::provider_preview(
        &config,
        &policy,
        &pname("acme"),
        &subject_id,
    ))
    .expect("the preview serializes");
    assert_eq!(
        preview["add"]["host"], "api.acme.test",
        "fixture: the preview knows the entry of the config: {preview}"
    );
    assert_eq!(
        preview["add"]["port"], 8443,
        "the preview names the port of the config: {preview}"
    );
}

/// `add` writes the whole config anew, and the port of the door stays.
#[test]
fn an_add_plan_keeps_the_door_port() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    std::fs::write(
        d.join(crate::cli_util::CONFIG_FILE),
        "door_port = 18080\nproviders = []\n",
    )
    .expect("fixture: config.toml");

    let (config, _, _, _) = apply_add_mutations(d, "anthropic");
    assert!(
        crate::config::find_provider(&config, "anthropic").is_some(),
        "fixture: the plan adds the provider"
    );
    assert_eq!(
        config.door_port.map(|p| p.to_string()).as_deref(),
        Some("18080"),
        "the add plan must keep the door port"
    );
}

/// `remove` writes the whole config anew, and the port of the door stays.
#[test]
fn a_remove_plan_keeps_the_door_port() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    std::fs::write(
        d.join(crate::cli_util::CONFIG_FILE),
        "door_port = 18080\nproviders = []\n",
    )
    .expect("fixture: config.toml");
    seed_provider(d, "anthropic");
    let (_, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy_added);

    let (config_removed, _) = plan_state(d, &remove_plan_from_dir(d, "anthropic"));
    assert!(
        config_removed.providers.is_empty(),
        "fixture: the plan removes the provider"
    );
    assert_eq!(
        config_removed.door_port.map(|p| p.to_string()).as_deref(),
        Some("18080"),
        "the remove plan must keep the door port"
    );
}
