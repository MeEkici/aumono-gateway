//! `gateway remove` with the built program and with its functions: what goes, what stays, the
//! summary, and every refusal before the first question.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod remove`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// `gateway remove` refuses a policy that is not the one confirmed last, after the passphrase and
/// before it writes anything: exit 1 with the reason and the way out, both files keep every byte,
/// the secret of the provider is still in the store, and the chain has no second `POLICY_UPDATED`.
///
/// The provider comes from `gateway add` with its files, its secret and its anchor; somebody else
/// changes the policy after that.
#[test]
fn e2e_remove_refuses_an_unanchored_policy_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    run_init(d);
    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "anthropic"],
        &format!("y\ny\n{pass}\nsk-v4-remove-key\n"),
    );
    assert_eq!(code, 0, "fixture: add must go through: {stderr}");
    let confirmed =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    let tampered = tamper_policy_file(d);
    let config_before = std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).expect("config.toml");
    let policy_before = std::fs::read(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["remove", "anthropic"], &format!("y\n{pass}\n"));
    assert_eq!(
        code, 1,
        "a state of the files that is not confirmed MUST be rejected: {stderr}"
    );
    assert!(
        stderr.ends_with(&format!(
            "error: {}\nhint:  run 'gateway policy confirm' first\n",
            anchor_mismatch(&confirmed, &tampered)
        )),
        "the message names the reason of the boundary and the way out: {stderr}"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).expect("config.toml"),
        config_before,
        "config.toml stays as it was"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
        policy_before,
        "policy.json stays as it was"
    );
    let (code, names, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list: {stderr}");
    assert_eq!(
        names.lines().count(),
        1,
        "the secret of the provider is still in the store: {names}"
    );
    let (audit_after, _key) = load_test_audit(d);
    assert_eq!(
        audit_after
            .records()
            .iter()
            .filter(|r| r.event_kind == "POLICY_UPDATED")
            .count(),
        1,
        "only the anchor of `add`: none for the state that is not confirmed"
    );
}

/// `remove <name> --confirm` works without a terminal with only the passphrase as input: provider
/// and secret are gone. Before that comes the summary with both files, the ids in the policy, the
/// key and the switch to OFFLINE.
#[test]
fn e2e_b2_remove_with_confirm_flag_runs_noninteractive() {
    let passphrase = "b2-confirm-remove-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["init"],
        &crate::cli::test_helpers::init_stdin_for(passphrase),
    );
    assert_eq!(code, 0, "init: {stderr}");
    crate::cli::test_helpers::e2e_confirm_policy(d, passphrase);
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{passphrase}\nsk-b2-remove-key\n"),
    );
    assert_eq!(code, 0, "setup add: {stderr}");

    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["remove", "anthropic", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        code, 0,
        "remove --confirm must run non-interactively: {stderr}"
    );
    let lines: Vec<&str> = stderr.lines().collect();
    let head = lines
        .iter()
        .position(|line| *line == "Provider 'anthropic':")
        .unwrap_or_else(|| panic!("the summary names the provider: {stderr}"));
    assert_eq!(
        lines.get(head..head + 7),
        Some(
            &[
                "Provider 'anthropic':",
                "  config.toml:   will be removed",
                "  policy.json:   cap_ai_anthropic, cap_egress_anthropic, allow_anthropic",
                "  secret store:  API key will be deleted (if stored)",
                "  network mode:  last provider — will switch to OFFLINE",
                "",
                "removing provider 'anthropic' (--confirm)",
            ][..]
        ),
        "{stderr}"
    );

    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "secret list after remove: {stderr}");
    assert!(
        !stdout.contains("anthropic-api-key"),
        "remove --confirm must delete the secret add created (B8b): {stdout}"
    );
}

/// The summary of `remove` names the provider of the plan, whether each file changes, the ids in
/// the policy, a running daemon and the switch to OFFLINE. For each of these there are two cases
/// that differ only in it, and there is a plan for a second provider.
#[test]
fn remove_summary_names_each_file_the_ids_the_daemon_and_the_switch_to_offline() {
    let dir = crate::test_support::tempdir().unwrap();
    run_init(dir.path());
    let fresh_policy = {
        let json = std::fs::read_to_string(dir.path().join(crate::cli_util::POLICY_FILE))
            .expect("fixture: policy.json");
        crate::policy_schema::Policy::parse(&json).expect("fixture: the init policy is valid")
    };
    seed_provider(dir.path(), "anthropic");
    let (config, policy, _, _) = apply_add_mutations(dir.path(), "anthropic");
    let anthropic = crate::config::ProviderName::parse("anthropic").expect("fixture: name");
    let plan_of = |config: &crate::config::GatewayConfig, policy: &crate::policy_schema::Policy| {
        match super::provider_remove_plan(config, policy, &anthropic) {
            Ok(plan) => plan,
            Err(_) => panic!("fixture: the plan exists"),
        }
    };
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
    let mut without_provider = config.clone();
    without_provider.providers.clear();
    let both = plan_of(&config, &policy);
    let config_only = plan_of(&config, &fresh_policy);
    let not_last = plan_of(&config, &two_targets);
    let policy_only = plan_of(&without_provider, &policy);

    let head = "Provider 'anthropic':";
    let config_line = "  config.toml:   will be removed";
    let no_config = "  config.toml:   not found (nothing to remove)";
    let policy_line = "  policy.json:   cap_ai_anthropic, cap_egress_anthropic, allow_anthropic";
    let no_policy = "  policy.json:   not found (nothing to remove)";
    let secret = "  secret store:  API key will be deleted (if stored)";
    let daemon = "  daemon:        running — will be stopped";
    let offline = "  network mode:  last provider — will switch to OFFLINE";
    assert_eq!(
        super::remove_summary(&both, false),
        [head, config_line, policy_line, secret, offline]
    );
    assert_eq!(
        super::remove_summary(&policy_only, false),
        [head, no_config, policy_line, secret, offline]
    );
    assert_eq!(
        super::remove_summary(&not_last, false),
        [head, config_line, policy_line, secret]
    );
    assert_eq!(
        super::remove_summary(&config_only, false),
        [head, config_line, no_policy, secret]
    );
    assert_eq!(
        super::remove_summary(&both, true),
        [head, config_line, policy_line, secret, daemon, offline]
    );

    let other = crate::test_support::tempdir().unwrap();
    run_init(other.path());
    seed_provider(other.path(), "openai");
    let (openai_config, openai_policy, _, _) = apply_add_mutations(other.path(), "openai");
    let openai = crate::config::ProviderName::parse("openai").expect("fixture: name");
    let openai_plan = match super::provider_remove_plan(&openai_config, &openai_policy, &openai) {
        Ok(plan) => plan,
        Err(_) => panic!("fixture: the plan exists"),
    };
    assert_eq!(
        super::remove_summary(&openai_plan, false),
        [
            "Provider 'openai':",
            config_line,
            "  policy.json:   cap_ai_openai, cap_egress_openai, allow_openai",
            secret,
            offline,
        ]
    );
}

// -- The only provider --

/// Removing the only provider gives back the state after `init`: no provider, offline, and an empty
/// allowlist. `cap_bind`, the capability for `gateway.bind`, must NOT be removed.
#[test]
fn e2e_remove_sole_provider_restores_init_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // anthropic is in the config (`init` enters none, `CORE_CHARTA` §4).
    seed_provider(d, "anthropic");

    // The state after `add anthropic`.
    let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy_added);
    // The config does not change, since anthropic is in it already.

    // The state before.
    assert!(
        !policy_added.network.offline_mode,
        "control: online after add"
    );
    assert_eq!(
        policy_added.network.allowlist.len(),
        1,
        "control: 1 entry in the allowlist after add"
    );
    assert!(
        policy_added
            .capabilities
            .iter()
            .any(|c| c.action == "ai.request"),
        "control: an ai.request capability after add"
    );
    assert!(
        crate::config::find_provider(&config_added, "anthropic").is_some(),
        "control: anthropic in the config after add"
    );

    // The plan of `remove`. There is one only if the new policy can be parsed (I-9) and is
    // consistent with the config, so the cell does not check that again.
    let plan = remove_plan_from_dir(d, "anthropic");
    assert!(
        plan.switches_offline(),
        "the plan reports the switch to OFFLINE"
    );
    let (config_removed, roundtrip) = plan_state(d, &plan);

    // The state is the one after `init`.
    assert!(config_removed.providers.is_empty(), "config: no providers");
    assert!(roundtrip.network.offline_mode, "offline_mode must be true");
    assert!(
        roundtrip.network.allowlist.is_empty(),
        "the allowlist must be empty"
    );
    assert!(
        !roundtrip
            .capabilities
            .iter()
            .any(|c| c.action == "ai.request"),
        "no ai.request capability"
    );
    assert!(
        !roundtrip
            .capabilities
            .iter()
            .any(|c| c.action == "net.egress.request"),
        "no net.egress.request capability"
    );

    // `cap_bind` HAS to stay.
    assert!(
        roundtrip.capabilities.iter().any(|c| c.id == "cap_bind"),
        "cap_bind must NOT be removed"
    );
    let owner = roundtrip.roles.iter().find(|r| r.id == "r_owner").unwrap();
    assert!(
        owner.capability_refs.contains(&"cap_bind".to_string()),
        "r_owner must keep cap_bind"
    );
    assert_eq!(
        owner.capability_refs.len(),
        1,
        "r_owner has ONLY cap_bind (the AI refs are removed)"
    );

    // The time limits of `add` go with the last destination.
    assert!(
        roundtrip.network.transport.is_none(),
        "transport goes with the last target"
    );
}

// -- One of two providers --

/// If one of two providers is removed, the other one stays as it was, and the policy stays
/// online.
#[test]
fn e2e_remove_one_of_two_providers_keeps_other_intact() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // anthropic is in the config (`init` enters none, `CORE_CHARTA` §4).
    seed_provider(d, "anthropic");

    // The state after `add` for anthropic and openai.
    let (_, policy1, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy1);
    // The first `add` does not change the config, since anthropic is in it already.
    let (config2, policy2, _, _) = apply_add_mutations(d, "openai");
    write_policy(d, &policy2);
    write_config(d, &config2);

    // The state before.
    assert_eq!(config2.providers.len(), 2, "control: 2 providers");
    assert_eq!(
        policy2.network.allowlist.len(),
        2,
        "control: 2 entries in the allowlist"
    );

    // The plan that removes anthropic.
    let plan = remove_plan_from_dir(d, "anthropic");
    assert!(
        !plan.switches_offline(),
        "one target stays: no switch to OFFLINE"
    );
    let (config_after, p) = plan_state(d, &plan);

    // Everything of anthropic is gone.
    assert!(
        crate::config::find_provider(&config_after, "anthropic").is_none(),
        "anthropic is no longer in the config"
    );
    assert!(
        !p.capabilities.iter().any(|c| c.id == "cap_ai_anthropic"),
        "cap_ai_anthropic is removed"
    );
    assert!(
        !p.capabilities
            .iter()
            .any(|c| c.id == "cap_egress_anthropic"),
        "cap_egress_anthropic is removed"
    );
    assert!(
        !p.network
            .allowlist
            .iter()
            .any(|a| a.id == "allow_anthropic"),
        "allow_anthropic is removed"
    );

    // Everything of openai is there.
    assert!(
        crate::config::find_provider(&config_after, "openai").is_some(),
        "openai stays in the config"
    );
    assert!(
        p.capabilities.iter().any(|c| c.id == "cap_ai_openai"),
        "cap_ai_openai is kept"
    );
    assert!(
        p.capabilities.iter().any(|c| c.id == "cap_egress_openai"),
        "cap_egress_openai is kept"
    );
    assert!(
        p.network.allowlist.iter().any(|a| a.id == "allow_openai"),
        "allow_openai is kept"
    );

    // The policy stays online.
    assert!(!p.network.offline_mode, "offline_mode stays false");

    // The role of the owner has only `cap_bind` and the two of openai.
    let owner = p.roles.iter().find(|r| r.id == "r_owner").unwrap();
    assert!(
        !owner
            .capability_refs
            .contains(&"cap_ai_anthropic".to_string()),
        "the AI ref of anthropic is removed from r_owner"
    );
    assert!(
        owner.capability_refs.contains(&"cap_ai_openai".to_string()),
        "the AI ref of openai is kept in r_owner"
    );
    assert_eq!(
        owner.capability_refs.len(),
        3,
        "cap_bind + cap_ai_openai + cap_egress_openai"
    );
}

// -- The references in all roles --

/// `remove` takes the references to the capabilities out of ALL roles and not only out of the one
/// of the owner.
#[test]
fn e2e_remove_cleans_refs_from_all_roles() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // The state after `add anthropic`.
    let (_, mut policy, _, _) = apply_add_mutations(d, "anthropic");

    // A second role with the references of anthropic.
    policy.roles.push(crate::policy_schema::Role {
        id: "r_agent".into(),
        capability_refs: vec!["cap_ai_anthropic".into(), "cap_egress_anthropic".into()],
    });
    write_policy(d, &policy);

    // The state before.
    let agent_role = policy.roles.iter().find(|r| r.id == "r_agent").unwrap();
    assert_eq!(
        agent_role.capability_refs.len(),
        2,
        "control: r_agent has 2 refs of anthropic"
    );

    // The policy after `remove`.
    let (_, policy_after) = plan_state(d, &remove_plan_from_dir(d, "anthropic"));

    // `r_agent` has none any more.
    let agent_after = policy_after
        .roles
        .iter()
        .find(|r| r.id == "r_agent")
        .unwrap();
    assert!(
        agent_after.capability_refs.is_empty(),
        "r_agent: all refs of anthropic are removed"
    );

    // `r_owner` has only `cap_bind`.
    let owner_after = policy_after
        .roles
        .iter()
        .find(|r| r.id == "r_owner")
        .unwrap();
    assert!(
        !owner_after
            .capability_refs
            .contains(&"cap_ai_anthropic".to_string()),
        "r_owner: the AI ref of anthropic is removed"
    );
    assert!(
        owner_after
            .capability_refs
            .contains(&"cap_bind".to_string()),
        "r_owner: cap_bind is kept"
    );
}

// -- An unknown provider --

/// `remove` refuses a provider that is neither in the config nor in the policy.
#[test]
fn e2e_remove_unknown_provider_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // Another provider is there, since in an EMPTY config nothing can be found anyway.
    seed_provider(d, "anthropic");

    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let policy = crate::policy_schema::Policy::parse(&policy_json).unwrap();
    let unknown = crate::config::ProviderName::parse("nonexistent").expect("fixture: Name");

    // The name is not in the config.
    assert!(
        crate::config::find_provider(&config, "nonexistent").is_none(),
        "fixture: nonexistent is not in the config"
    );

    // The plan is refused with that reason.
    match super::provider_remove_plan(&config, &policy, &unknown) {
        Err(super::RemoveRejected::NotFound) => {}
        Ok(_) => panic!("an unknown provider gives no plan"),
        Err(_) => panic!("the reason is NotFound, no other"),
    }
}

// -- Only some entries in the policy --

/// If only one of the three entries is in the policy, `remove` refuses and names which ones are
/// there.
#[test]
fn e2e_remove_partial_policy_detected() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // The state after `add anthropic`.
    let (_, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy_added);

    // `cap_egress` and the destination go, and `cap_ai` stays.
    //
    // ⛔ Fixture trap: the reference to `cap_egress` in the role has to go TOO, or `Policy::parse`
    // would refuse the policy, and the command would name an error while loading and not "partially
    // configured".
    let mut policy = policy_added.clone();
    policy
        .capabilities
        .retain(|c| c.id != "cap_egress_anthropic");
    policy
        .network
        .allowlist
        .retain(|a| a.id != "allow_anthropic");
    for role in &mut policy.roles {
        role.capability_refs.retain(|r| r != "cap_egress_anthropic");
    }
    // The plan takes the policy from memory, so it is not written to the disk.
    let edited_json = serde_json::to_string_pretty(&policy).unwrap();

    // The fixture asserts that this policy is valid.
    let policy = crate::policy_schema::Policy::parse(&edited_json)
        .expect("fixture: the partial policy MUST pass the boundary");
    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let anthropic = crate::config::ProviderName::parse("anthropic").expect("fixture: Name");

    // The refusal names WHAT is still there.
    match super::provider_remove_plan(&config, &policy, &anthropic) {
        Err(super::RemoveRejected::Partial { present }) => {
            assert!(present.cap_ai(), "cap_ai is still there");
            assert!(!present.cap_egress(), "cap_egress is gone");
            assert!(!present.allowlist(), "the target is gone");
        }
        Ok(_) => panic!("a partial set must give no plan"),
        Err(_) => panic!("the reason is Partial, no other"),
    }
}

/// `gateway remove` refuses an unknown provider and one with only some entries with exit 1 and
/// lines that name it, before the question and without a change to a file. For an unknown one it
/// names the commands for an API key that an interrupted `remove` has left.
/// Fixture trap: the reference to `cap_egress` in the role is gone too, or loading the policy would
/// fail already.
#[test]
fn e2e_remove_names_an_unknown_and_a_partial_provider_in_its_lines() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");

    let before = config_policy_and_chain(d);
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["remove", "nonexistent", "--confirm"], "");
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: provider 'nonexistent' not found\n\
             hint:  'gateway secret list' shows whether its API key is still stored; remove it \
             with 'gateway secret delete <name>'\n"
        )
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "unknown: config, policy and chain are byte-identical"
    );

    let (_, mut policy, _, _) = apply_add_mutations(d, "anthropic");
    policy
        .capabilities
        .retain(|c| c.id != "cap_egress_anthropic");
    policy
        .network
        .allowlist
        .retain(|a| a.id != "allow_anthropic");
    for role in &mut policy.roles {
        role.capability_refs.retain(|r| r != "cap_egress_anthropic");
    }
    write_policy(d, &policy);
    let before = config_policy_and_chain(d);
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["remove", "anthropic", "--confirm"], "");
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: provider 'anthropic' is partially configured in policy\n  \
             found: cap_ai=true cap_egress=false allowlist=false\n  \
             fix: repair policy.json manually, then retry\n"
        )
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "partial: config, policy and chain are byte-identical"
    );
}

/// The passphrase of `run_init` as text.
fn init_pass() -> &'static str {
    std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII")
}

/// Runs `gateway add <name> --confirm` with passphrase and key from a pipe. `openai` has no
/// template, so the answers of the dialog come first.
fn add_with_key(d: &std::path::Path, name: &str) {
    let answers = if name == "openai" {
        crate::config::tests::BEARER_ANSWERS
    } else {
        ""
    };
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", name, "--confirm"],
        &format!("{answers}{}\nsk-a-key-for-the-test\n", init_pass()),
    );
    assert_eq!(code, 0, "add {name}: {stderr}");
}

/// Runs `gateway remove <name> --confirm` with the passphrase from a pipe.
fn remove_provider(d: &std::path::Path, name: &str) {
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["remove", name, "--confirm"],
        &format!("{}\n", init_pass()),
    );
    assert_eq!(code, 0, "remove {name}: {stderr}");
}

/// `network.transport` in the policy of the home as JSON.
fn transport_of(d: &std::path::Path) -> serde_json::Value {
    let policy = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: the policy reads");
    let policy: serde_json::Value = serde_json::from_str(&policy).expect("fixture: JSON");
    policy["network"]["transport"].clone()
}

/// After the only provider was added and removed, the policy is byte for byte as it was.
#[test]
fn e2e_adding_and_removing_a_provider_leaves_the_policy_as_it_was() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let path = d.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read(&path).expect("fixture: the policy");

    add_with_key(d, "anthropic");
    assert!(
        !transport_of(d).is_null(),
        "fixture: add sets the transport"
    );
    remove_provider(d, "anthropic");

    assert_eq!(
        String::from_utf8_lossy(&std::fs::read(&path).expect("the policy")),
        String::from_utf8_lossy(&before)
    );
}

/// The transport stays as long as there is a provider.
#[test]
fn e2e_remove_keeps_the_transport_of_the_remaining_provider() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    add_with_key(d, "anthropic");
    add_with_key(d, "openai");

    remove_provider(d, "openai");

    assert!(!transport_of(d).is_null(), "anthropic still needs it");
}

/// `remove` only takes back the transport that `add` has entered; if a single value differs, the
/// transport stays.
#[test]
fn e2e_remove_keeps_transport_values_of_its_own() {
    for (field, added) in [("connect_timeout_ms", 5000), ("read_timeout_ms", 30000)] {
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        run_init(d);
        add_with_key(d, "anthropic");
        let path = d.join(crate::cli_util::POLICY_FILE);
        let policy = std::fs::read_to_string(&path).expect("fixture: the policy");
        let line = format!("\"{field}\": {added}");
        assert!(
            policy.contains(&line),
            "fixture: the value add writes: {policy}"
        );
        std::fs::write(&path, policy.replace(&line, &format!("\"{field}\": 1234")))
            .expect("fixture: own values");
        let (code, _, stderr) = crate::cli::test_helpers::run_cli(
            d,
            &["policy", "confirm", "--confirm"],
            &format!("{}\n", init_pass()),
        );
        assert_eq!(code, 0, "fixture: confirm: {stderr}");

        remove_provider(d, "anthropic");

        assert_eq!(transport_of(d)[field], 1234, "{field}");
    }
}

/// The transport also stays without a provider if there is another destination; it goes with the
/// last one, also if that is one for the tunnel.
#[test]
fn e2e_the_transport_falls_with_the_last_target_on_either_way() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    add_with_key(d, "anthropic");
    let tunnel = |verb: &str| {
        let (code, _, stderr) = crate::cli::test_helpers::run_cli(
            d,
            &["tunnel", verb, "a.example:443", "--confirm"],
            &format!("{}\n", init_pass()),
        );
        assert_eq!(code, 0, "tunnel {verb}: {stderr}");
    };
    tunnel("allow");

    remove_provider(d, "anthropic");
    assert!(
        !transport_of(d).is_null(),
        "the tunnel target still needs it"
    );

    tunnel("remove");
    assert!(transport_of(d).is_null(), "the last target takes it along");
}

/// If the anchor of `remove` cannot be written to the disk, it is exit 1: the provider is gone from
/// the policy, and the chain on the disk does not have the anchor. The output names the error, the
/// way out and that the provider was removed.
///
/// ⛔ Fixture: the long chain, the limit and the build before it are the ones of
/// `e2e_add_whose_anchor_save_is_unwritten_ends_with_exit_1`. The provider without an auth header
/// has no key, so `remove` deletes nothing in the secret store; it is the only one, so the policy
/// goes OFFLINE.
#[test]
fn e2e_remove_whose_anchor_save_is_unwritten_ends_with_exit_1() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "noauth-ai", "--confirm"],
        &format!("api.noauth-ai.de\n\n/v1/chat\n4\n\n\n{pass}\n"),
    );
    assert_eq!(code, 0, "fixture: the provider is added: {stderr}");
    pad_chain(d, 64);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let chain_before = std::fs::read(&audit_path).expect("fixture: read the chain");

    let (code, _, stderr) =
        crate::test_support::with_file_size_limit(chain_before.len() as u64, || {
            crate::cli::test_helpers::run_cli(
                d,
                &["remove", "noauth-ai", "--confirm"],
                &format!("{pass}\n"),
            )
        });

    let unwritten = format!(
        "error: policy anchor: audit chain not written: I/O error: {}",
        std::io::Error::from_raw_os_error(libc::EFBIG)
    );
    assert_eq!(
        (code, last_lines(&stderr, 4)),
        (
            1,
            vec![
                unwritten.as_str(),
                "hint:  policy is newer than the audit chain — run 'gateway policy confirm'",
                "provider 'noauth-ai' removed.",
                "network mode set to OFFLINE.",
            ]
        ),
        "{stderr}"
    );
    let policy =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("read policy");
    assert!(
        !policy.contains("allow_noauth-ai"),
        "the provider is out of the policy: {policy}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the chain"),
        chain_before,
        "the chain on disk is unchanged"
    );
}

/// If a provider in the config would be left without an entry of its own in the allowlist, `remove`
/// refuses and prints step and cause BEFORE any question and before the passphrase. The chain keeps
/// every byte: before the passphrase there is no key for a record.
///
/// ⛔ Fixture traps:
/// - The second destination (`allow_foreign`) has to be there, or the policy would go offline, for
///   which the check of the consistency returns Ok at once.
/// - stdin is EMPTY, so a question for the passphrase before the plan would show in the output
///   (`hint:  no passphrase provided (empty input)`); with a passphrase on stdin nobody would
///   notice it.
#[test]
fn e2e_remove_reports_an_inconsistent_result_before_asking_anything() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config_added, mut policy_added, _, _) = apply_add_mutations(d, "anthropic");
    policy_added
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_foreign".into(),
            host: "api.example.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    write_policy(d, &policy_added);
    let mut config = config_added;
    config
        .providers
        .push(crate::config::tests::bearer_provider());
    write_config(d, &config);
    // The fixture asserts that the plan fails because of the consistency.
    let anthropic = crate::config::ProviderName::parse("anthropic").expect("fixture: Name");
    match super::provider_remove_plan(&config, &policy_added, &anthropic) {
        Err(super::RemoveRejected::Invalid { stage, .. }) => {
            assert_eq!(stage, super::RemoveStage::Consistency, "fixture: the stage")
        }
        _ => panic!("fixture: the set must fail at the consistency"),
    }
    let files_before = config_policy_and_chain(d);

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["remove", "anthropic", "--confirm"], "");
    assert_eq!(code, 1, "an inconsistent state is not written: {stderr}");
    assert!(
        !stderr.contains("assphrase"),
        "the plan fails BEFORE the passphrase: {stderr}"
    );
    assert_line(
        &stderr,
        "error: consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'",
    );
    assert!(
        !stderr.contains("removing provider"),
        "the plan fails BEFORE the confirmation: {stderr}"
    );
    assert_eq!(
        config_policy_and_chain(d),
        files_before,
        "config, policy and chain are byte-identical"
    );
}

/// If the policy cannot be parsed, `remove` says so with the same line as the commands of the door
/// and ends with exit 1; config, policy and chain keep every byte.
#[test]
fn e2e_remove_names_an_unparsable_policy_like_the_door() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    std::fs::write(d.join(crate::cli_util::POLICY_FILE), "{")
        .expect("fixture: a policy that does not parse");
    let before = config_policy_and_chain(d);

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["remove", "anthropic", "--confirm"], "");

    assert_eq!(
        code, 1,
        "a policy that does not parse ends with exit 1: {stderr}"
    );
    assert_eq!(
        stderr,
        unloadable_policy("{"),
        "exactly one error line, and it names the policy as the door does"
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "config, policy and chain are byte-identical"
    );
}
