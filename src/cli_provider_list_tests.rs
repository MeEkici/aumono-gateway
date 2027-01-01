//! `gateway list` and `policy show`: the state of each provider, entries that differ or belong to
//! nobody, sizes, and what the output does not promise.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod list`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// `gateway list` shows a provider that is ONLY in the config as "config only" and not as "ready".
/// Everything else is as after `init`: offline, no daemon, and `r_owner` with `cap_bind`.
#[test]
fn e2e_list_shows_config_only_for_provider_without_policy_entries() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // The provider is in the config, and the policy has NO entry of it.
    seed_provider(d, "anthropic");

    let (code, stdout, _stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "gateway list must give exit 0");

    let only_configured = "\n  anthropic\n    \
         host:      api.anthropic.com:443 (config only, no own allowlist entry)\n    \
         auth:      x-api-key (secret required)\n    \
         status:    config only (run 'gateway add' to activate)\n";
    assert_eq!(stdout, listing("offline", only_configured, "cap_bind"));
}

/// The whole output of `gateway list` without a daemon: the network, if online the transport, the
/// section of the providers with the warnings, what `r_owner` may do, and the binding of the own
/// account.
fn listing(network: &str, providers: &str, owner_refs: &str) -> String {
    let transport = match network {
        "online" => "── Transport ───────────────────────────────────────\n  connect:     5s\n  read:        30s\n\n",
        _ => "",
    };
    format!(
        "gateway v{}\n\n── System ──────────────────────────────────────────\n  network:     {network}\n  daemon:      not running\n  kill-switch: present (not verifiable without passphrase)\n\n{transport}── Providers ───────────────────────────────────────\n{providers}\n── Access Control ──────────────────────────────────\n\n  Roles:\n    r_owner        {owner_refs}\n\n  Bindings:\n    uid:{} -> r_owner (active)\n",
        crate::cli_util::VERSION,
        crate::cli_util::process_uid()
    )
}

/// The section of `anthropic` with the lines `target`, `limits` and `status`.
fn anthropic_block(target: &str, limits: &str, status: &str) -> String {
    format!(
        "\n  anthropic\n{target}    auth:      x-api-key (secret required)\n{limits}    status:    {status}\n"
    )
}

/// The destination in the own entry of `anthropic`.
const OWN_TARGET: &str = "    host:      api.anthropic.com:443 tls=required\n";

/// The same if the config names the port 8443.
const OTHER_TARGET: &str = "    host:      api.anthropic.com:443 tls=required\n    config:    api.anthropic.com:8443 (differs from the allowlist entry)\n";

/// The limits that `add` enters.
const ADDED_LIMITS: &str = "    ai:        10/min, 1 MB payload, 600s timeout (streaming only), 10 MB response\n    egress:    10/min\n";

/// What `r_owner` may do after `add`.
const ADDED_REFS: &str = "cap_bind, cap_ai_anthropic, cap_egress_anthropic";

/// `gateway list` claims no state of the kill switch, since it cannot verify one without the
/// passphrase: a file that says "active" or "inactive" does not change the line. If the signature
/// is missing, the line says so.
#[test]
fn e2e_list_names_the_kill_switch_only_as_present() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let state_path = d.join(crate::cli_util::KILL_SWITCH_FILE);
    let intact = std::fs::read(&state_path).expect("fixture: the state");

    for forged in [r#"{"active":false}"#, r#"{"active":true}"#, "no json"] {
        std::fs::write(&state_path, forged).expect("fixture: the state forged");
        let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
        assert_eq!(code, 0, "{forged}: {stderr}");
        assert!(
            stdout.contains("  kill-switch: present (not verifiable without passphrase)\n"),
            "{forged}: {stdout}"
        );
    }

    std::fs::write(&state_path, &intact).expect("fixture: the state back");
    std::fs::remove_file(d.join(crate::cli_util::KILL_SWITCH_SIG_FILE))
        .expect("fixture: the signature away");
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("  kill-switch: missing (kill-switch.sig)\n"),
        "{stdout}"
    );

    std::fs::remove_file(&state_path).expect("fixture: the state away");
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("  kill-switch: missing (kill-switch.json, kill-switch.sig)\n"),
        "{stdout}"
    );
}

/// `gateway list` validates the config also without any provider: an invalid `socket_group` is
/// named once as `config validation`, BEFORE the policy is read (there is no `policy.json` in the
/// directory).
#[test]
fn e2e_list_reports_config_validation_before_policy_for_empty_providers() {
    let dir = crate::cli::test_helpers::private_tempdir();
    std::fs::write(
        dir.path().join(crate::cli_util::CONFIG_FILE),
        "socket_group = \"Bad\"\nproviders = []\n",
    )
    .unwrap();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(dir.path(), &["list"], "");
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: config validation: socket_group must start with a-z or '_' (allowed: a-z, \
             0-9, '-', '_')\nhint:  correct config.toml or restore it from your backup\n"
        )
    );
}

/// After `add` `gateway list` shows the whole state online: the transport, the provider as ready
/// with its limits and TLS, and `r_owner` with `cap_bind` and the two capabilities of the provider.
#[test]
fn e2e_list_after_add_shows_ready_with_details() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // anthropic is in the config (`init` enters none, `CORE_CHARTA` §4).
    seed_provider(d, "anthropic");

    // The policy of `add` goes to the disk; the config does not change.
    let (_, policy) = {
        let (c, p, _, _) = apply_add_mutations(d, "anthropic");
        write_policy(d, &p);
        (c, p)
    };
    let _ = policy; // only needed for the write

    let (code, stdout, _stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "gateway list must give exit 0");

    let ready = anthropic_block(OWN_TARGET, ADDED_LIMITS, "ready");
    assert_eq!(stdout, listing("online", &ready, ADDED_REFS));
}

/// `gateway list` shows a limit of `ai.request` as it applies (`POLICY_SPEC` §4.6): the highest
/// number of calls and a runtime of 0 are no limit, and any other runtime only ends a stream. An
/// answer above 10 485 760 B or after 600 s is only possible as a stream; exactly these values
/// apply with and without streaming, so nothing is added to them.
#[test]
fn e2e_list_names_a_limit_only_as_it_applies() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_, policy, cap_ai, _) = apply_add_mutations(d, "anthropic");

    for (calls, runtime_ms, output_bytes, line) in [
        (
            4_294_967_295,
            0,
            10_000_000,
            "unlimited/min, 1 MB payload, no timeout (600s without streaming), 10 MB response",
        ),
        (
            4_294_967_294,
            600_000,
            10_000_000,
            "4294967294/min, 1 MB payload, 600s timeout (streaming only), 10 MB response",
        ),
        (
            10,
            600_001,
            10_000_000,
            "10/min, 1 MB payload, 600001ms timeout (600s without streaming), 10 MB response",
        ),
        (
            10,
            1,
            10_485_760,
            "10/min, 1 MB payload, 1ms timeout (streaming only), 10485760 B response",
        ),
        (
            10,
            30_000,
            10_485_761,
            "10/min, 1 MB payload, 30s timeout (streaming only), \
             10485761 B response (10485760 B without streaming)",
        ),
        (
            10,
            1_000,
            2_000_000_000,
            "10/min, 1 MB payload, 1s timeout (streaming only), \
             2 GB response (10485760 B without streaming)",
        ),
    ] {
        let mut policy = policy.clone();
        let right = policy
            .capabilities
            .iter_mut()
            .find(|c| c.id == cap_ai)
            .expect("fixture: the right of the provider");
        right.limits.max_calls_per_minute = calls;
        right.limits.max_runtime_ms = Some(runtime_ms);
        right.limits.max_output_bytes = Some(output_bytes);
        write_policy(d, &policy);

        let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
        assert_eq!(code, 0, "{runtime_ms} ms, {output_bytes} B: {stderr}");
        let shown: Vec<&str> = stdout
            .lines()
            .filter_map(|l| l.strip_prefix("    ai:        "))
            .collect();
        assert_eq!(shown, [line], "{runtime_ms} ms, {output_bytes} B");
    }
}

/// `gateway list` shows sizes in SI units: whole multiples of 10^9 B as GB, of 10^6 B as MB, and
/// everything else in bytes.
#[test]
fn list_sizes_are_si_units_for_whole_multiples_only() {
    let rows: [(u64, &str); 13] = [
        (0, "0 GB"),
        (999_999, "999999 B"),
        (1_000, "1000 B"),
        (1_024, "1024 B"),
        (1_000_000, "1 MB"),
        (1_048_576, "1048576 B"),
        (10_000_000, "10 MB"),
        (999_000_000, "999 MB"),
        (1_000_000_000, "1 GB"),
        (1_500_000_000, "1500 MB"),
        (10_000_000_000, "10 GB"),
        (10_737_418_240, "10737418240 B"),
        (u64::MAX, "18446744073709551615 B"),
    ];
    let wrong: Vec<(u64, String)> = rows
        .into_iter()
        .filter_map(|(bytes, expected)| {
            let shown = super::fmt_bytes(bytes);
            (shown != expected).then_some((bytes, shown))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// `policy show` names id, address and the numbers of pins for each destination and promises no
/// TLS, since the gateway checks none for a target of the door.
#[test]
fn policy_show_names_each_target_without_a_tls_claim() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_, policy, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["policy", "show"], "");
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains(
            "  targets:\n    allow_anthropic api.anthropic.com:443 ip-pins=0 cert-pins=0\n"
        ),
        "{stdout}"
    );
}

/// If the config names another destination for a provider than its own entry in the allowlist,
/// `gateway list` shows both: with all three entries under the status `TARGET MISMATCH`, and with
/// one missing under `INCOMPLETE` with a line about which entries there are. If they are the same,
/// the status is `ready` without such a line.
///
/// ⛔ FIXTURE TRAP: for `INCOMPLETE` the capability `ai` AND the reference to it in the role go, or
/// `list` would fail when it loads the policy.
#[test]
fn e2e_list_names_both_targets_when_the_config_differs_from_the_entry() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (mut config, policy, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy);
    assert_eq!(
        config.providers[0].name, "anthropic",
        "fixture: the first entry of the config is the provider"
    );

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    let ready = anthropic_block(OWN_TARGET, ADDED_LIMITS, "ready");
    assert_eq!(stdout, listing("online", &ready, ADDED_REFS));

    config.providers[0].port = 8443;
    write_config(d, &config);
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    let mismatch = anthropic_block(
        OTHER_TARGET,
        ADDED_LIMITS,
        "TARGET MISMATCH (config and allowlist entry name different targets)",
    );
    assert_eq!(stdout, listing("online", &mismatch, ADDED_REFS));

    let mut incomplete = policy;
    incomplete
        .capabilities
        .retain(|c| c.id != "cap_ai_anthropic");
    for role in &mut incomplete.roles {
        role.capability_refs.retain(|r| r != "cap_ai_anthropic");
    }
    crate::policy_schema::Policy::parse(&serde_json::to_string(&incomplete).unwrap())
        .expect("fixture: the incomplete policy is valid");
    write_policy(d, &incomplete);
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    let partial = anthropic_block(
        OTHER_TARGET,
        "    egress:    10/min\n",
        "INCOMPLETE\n               cap_ai=false cap_egress=true allowlist=true",
    );
    assert_eq!(
        stdout,
        listing("online", &partial, "cap_bind, cap_egress_anthropic")
    );
}

/// With only targets of the door `gateway list` says that there is no provider, as on a fresh home:
/// an empty section would leave open whether something is missing.
#[test]
fn e2e_list_says_that_there_is_no_provider_beside_targets_of_the_door() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let none = "\n  No providers configured.\n";
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout, listing("offline", none, "cap_bind"));

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["tunnel", "allow", "a.example.com:443", "--confirm"],
        &format!("{pass}\n"),
    );
    assert_eq!(code, 0, "fixture: tunnel allow: {stderr}");
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "{stderr}");
    let section =
        format!("── Providers ───────────────────────────────────────\n{none}\n── Access Control");
    assert!(stdout.contains(&section), "{stdout}");
}

/// `gateway list` warns about entries in the policy for "ghost", a provider that is not in the
/// config.
#[test]
fn e2e_list_detects_orphaned_policy_entries() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    // anthropic is in the config, or its entries would belong to nobody TOO.
    seed_provider(d, "anthropic");

    // The policy after `add anthropic`, which is online.
    let (_, policy_added, _, _) = apply_add_mutations(d, "anthropic");

    // The entries for "ghost".
    let mut policy = policy_added;
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_ai_ghost".into(),
        action: "ai.request".into(),
        scope: serde_json::json!({"providers": ["ghost"], "models": ["*"]}),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 10,
            max_payload_bytes: Some(1_048_576),
            max_runtime_ms: Some(30_000),
            max_output_bytes: Some(10_485_760),
        },
        ttl_seconds: 0,
    });
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_ghost".into(),
            host: "api.ghost.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    write_policy(d, &policy);

    let (code, stdout, _stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0);

    let orphaned = anthropic_block(OWN_TARGET, ADDED_LIMITS, "ready")
        + "\n── Warnings ────────────────────────────────────────\n  \
           orphaned: cap_ai_ghost (capability - no config provider 'ghost')\n  \
           orphaned: allow_ghost (allowlist api.ghost.com:443 - no config provider 'ghost')\n";
    assert_eq!(stdout, listing("online", &orphaned, ADDED_REFS));
}

/// If the destination in the config differs from the own entry of the provider, in the host or in
/// the port, the listing says `target_differs` and names both, whatever the status is:
/// `target_mismatch` with all three entries, and `incomplete` if one is missing. If they are the
/// same, the provider is ready, and `target_differs` is false also when it is incomplete.
///
/// ⛔ FIXTURE TRAP: for `incomplete` the capability `ai` AND the reference to it in the role go, or
/// the policy would be invalid, which the fixture checks.
#[test]
fn listing_flags_a_config_target_that_differs_from_its_entry() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config, policy, _, _) = apply_add_mutations(d, "anthropic");
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|a| a.id == "allow_anthropic")
        .expect("fixture: the own entry is in the policy");
    assert_eq!(
        (entry.host.as_str(), entry.port),
        ("api.anthropic.com", 443),
        "fixture: the entry has the target of the template"
    );
    let mut incomplete = policy.clone();
    incomplete
        .capabilities
        .retain(|c| c.id != "cap_ai_anthropic");
    for role in &mut incomplete.roles {
        role.capability_refs.retain(|r| r != "cap_ai_anthropic");
    }
    crate::policy_schema::Policy::parse(&serde_json::to_string(&incomplete).unwrap())
        .expect("fixture: the incomplete policy is valid");
    let view_of = |config: &crate::config::GatewayConfig, policy: &crate::policy_schema::Policy| {
        let listing = serde_json::to_value(super::provider_listing(config, policy, false))
            .expect("the listing serializes");
        listing["providers"]
            .as_array()
            .and_then(|providers| providers.iter().find(|p| p["name"] == "anthropic"))
            .cloned()
            .expect("anthropic is in the listing")
    };
    let ready = view_of(&config, &policy);
    assert_eq!(
        ready["status"], "ready",
        "control: equal targets are ready: {ready}"
    );
    assert_eq!(ready["target_differs"], false, "{ready}");
    let incomplete_same = view_of(&config, &incomplete);
    assert_eq!(
        incomplete_same["status"], "incomplete",
        "fixture: {incomplete_same}"
    );
    assert_eq!(
        incomplete_same["target_differs"], false,
        "control: incomplete with equal targets: {incomplete_same}"
    );

    type TargetChange = (
        &'static str,
        fn(&mut crate::config::ProviderDescriptor),
        serde_json::Value,
    );
    let cases: [TargetChange; 2] = [
        (
            "host",
            |p| p.host = "api.openai.com".to_string(),
            serde_json::json!({ "host": "api.openai.com", "port": 443 }),
        ),
        (
            "port",
            |p| p.port = 8443,
            serde_json::json!({ "host": "api.anthropic.com", "port": 8443 }),
        ),
    ];
    for (what, change, config_target) in cases {
        let mut changed = config.clone();
        change(
            changed
                .providers
                .iter_mut()
                .find(|p| p.name == "anthropic")
                .expect("fixture: anthropic is in the config"),
        );
        let view = view_of(&changed, &policy);
        assert_eq!(view["status"], "target_mismatch", "{what}: {view}");
        assert_eq!(view["target_differs"], true, "{what}: {view}");
        assert_eq!(
            view["config_target"], config_target,
            "{what}: the output names the target of the config: {view}"
        );
        assert_eq!(
            view["target"]["host"], "api.anthropic.com",
            "{what}: the output names the target of the entry: {view}"
        );
        assert_eq!(view["target"]["port"], 443, "{what}: {view}");
        let partial = view_of(&changed, &incomplete);
        assert_eq!(
            partial["status"], "incomplete",
            "{what}: without all three entries the status stays: {partial}"
        );
        assert_eq!(
            partial["target_differs"], true,
            "{what}: the difference applies in every status: {partial}"
        );
    }
}
