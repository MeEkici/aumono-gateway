//! `gateway add` with the built program and with its functions: the template, a provider of one's
//! own, a policy that requires the fingerprint, providers that are there already, the lines and
//! questions of each step, and every refusal before the first question.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod add`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// `add <name> --confirm` works without a terminal: the flag replaces the questions, and passphrase
/// and API key come as lines on stdin, as for `secret set`. After that the secret is there as
/// `<name>-api-key`, and `gateway list` shows the provider as ready.
#[test]
fn e2e_b2_add_with_confirm_flag_runs_noninteractive() {
    let passphrase = "b2-confirm-add-passphrase";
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
        &format!("{passphrase}\nsk-b2-noninteractive-key\n"),
    );
    assert_eq!(
        code, 0,
        "add --confirm must run non-interactively: {stderr}"
    );

    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "secret list: {stderr}");
    assert_eq!(
        stdout, "anthropic-api-key\n",
        "add --confirm must store the secret under the B8 convention"
    );

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0, "list: {stderr}");
    assert_line(&stdout, "    status:    ready");
}

// -- `add anthropic` with the provider in the config --

/// After `init` the policy is offline and has NO capability `ai.request` and NO allowlist. `add`
/// makes a valid policy that is online and has both.
///
/// I-9: it can be written and parsed again, and it is consistent with the
/// config.
#[test]
fn e2e_add_anthropic_after_init_produces_valid_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // anthropic HAS to be in the config before (`init` enters none, `CORE_CHARTA` §4), or the cell
    // would be about the OTHER case, a new provider, and still be green.
    seed_provider(d, "anthropic");

    // The state before.
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let orig = crate::policy_schema::Policy::parse(&policy_json).unwrap();
    assert!(orig.network.offline_mode, "control: init is offline");
    assert!(
        !orig.capabilities.iter().any(|c| c.action == "ai.request"),
        "control: init has NO ai.request"
    );
    assert!(
        orig.network.allowlist.is_empty(),
        "control: init has an empty allowlist"
    );

    // The state that `add` makes.
    let (config, policy, cap_ai_id, cap_egress_id) = apply_add_mutations(d, "anthropic");

    // The config is unchanged, since the provider is in it already.
    crate::config::validate(&config).expect("config validate");
    assert_eq!(
        config.providers.len(),
        1,
        "the config is unchanged (provider_in_config)"
    );

    // The policy can be written and parsed again (I-9).
    let new_json = serde_json::to_string_pretty(&policy).unwrap();
    let roundtrip = crate::policy_schema::Policy::parse(&new_json);
    assert!(
        roundtrip.is_ok(),
        "the roundtrip of the policy MUST pass: {:?}",
        roundtrip.err()
    );

    // Config and policy are consistent.
    crate::cli_util::check_config_policy_consistency(&config, &policy).expect("consistency check");

    // The policy is online and has the provider.
    let p = roundtrip.unwrap();
    assert!(!p.network.offline_mode, "must be online");
    assert!(p.network.transport.is_some(), "transport must be set");
    assert_eq!(p.network.allowlist.len(), 1);
    assert_eq!(p.network.allowlist[0].host, "api.anthropic.com");
    assert!(p.capabilities.iter().any(|c| c.id == cap_ai_id));
    assert!(p.capabilities.iter().any(|c| c.id == cap_egress_id));

    // The role of the owner has the new capabilities and still `cap_bind`.
    let owner = p.roles.iter().find(|r| r.id == "r_owner").unwrap();
    assert!(owner.capability_refs.contains(&cap_ai_id));
    assert!(owner.capability_refs.contains(&cap_egress_id));
    assert!(
        owner.capability_refs.contains(&"cap_bind".to_string()),
        "cap_bind must be kept"
    );

    // It can be read back from the disk.
    write_policy(d, &policy);
    let reloaded_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    crate::policy_schema::Policy::parse(&reloaded_json).expect("reloaded policy must parse");
}

// -- The guided setup of a provider of one's own --

/// For a name without a template that is not in the config the guided setup makes the descriptor
/// from the lines on stdin, in this order: host, port (empty means 443), api_path, auth choice (2
/// means x-api-key), name of the version header (empty means none), model field (empty means
/// model).
///
/// After that it is written like any other: the descriptor is in the config with exactly that host
/// and port, the policy has the three ids, `list` says "ready", and there is a POLICY_UPDATED.
#[test]
fn e2e_add_unknown_name_builds_custom_provider_from_guided_input() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let stdin = format!("api.example-ai.de\n\n/v1/chat\n2\n\n\n{pass}\nsk-custom-test-key\n");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "example-ai", "--confirm"], &stdin);
    assert_eq!(code, 0, "a custom add MUST succeed: {stderr}");
    assert!(
        !stderr.contains("unknown provider"),
        "an unknown name goes into the guided way, never into an unknown error: {stderr}"
    );
    assert_line(
        &stderr,
        "allowing network access to api.example-ai.de:443 (--confirm)",
    );

    // 1. The config has the descriptor.
    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let p = crate::config::find_provider(&config, "example-ai")
        .expect("the provider must be in the config");
    assert_eq!(p.host, "api.example-ai.de");
    assert_eq!(p.port, 443);
    assert_eq!(p.meta.api_path, "/v1/chat");
    assert_eq!(p.meta.auth_header_name, "x-api-key");
    assert_eq!(p.meta.auth_header_prefix, "");
    assert_eq!(p.meta.version_header_name, "");
    assert_eq!(p.meta.api_version, "");
    assert_eq!(p.meta.model_field_name, "model");

    // 2. The policy has the three ids.
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let policy = crate::policy_schema::Policy::parse(&policy_json).unwrap();
    assert!(policy
        .capabilities
        .iter()
        .any(|c| c.id == "cap_ai_example-ai"));
    assert!(policy
        .capabilities
        .iter()
        .any(|c| c.id == "cap_egress_example-ai"));
    assert!(policy
        .network
        .allowlist
        .iter()
        .any(|a| a.id == "allow_example-ai" && a.host == "api.example-ai.de" && a.port == 443));

    // 3. `list` shows the provider as ready.
    let (code, stdout, _) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0);
    assert_line(&stdout, "  example-ai");
    assert_line(&stdout, "    status:    ready");

    // 4. The new policy is anchored with POLICY_UPDATED.
    let hmac_key =
        crate::cli::test_helpers::derive_test_root(d, crate::secret_store::tests::TEST_PASS)
            .audit_hmac()
            .expect("derive");
    let audit = crate::audit::AuditStore::load_from_file(
        &d.join(crate::cli_util::AUDIT_FILE),
        Some(&*hmac_key),
    )
    .expect("audit load");
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_UPDATED"
                && crate::cli::test_helpers::behind_the_writer(&r.detail)
                    == "provider_added=example-ai"),
        "the anchor MUST carry the custom add"
    );
}

/// Sets up the home `d` with a confirmed policy that requires pins for every destination; returns
/// the path of the policy.
fn init_with_required_pins(d: &std::path::Path) -> std::path::PathBuf {
    run_init(d);
    let path = d.join(crate::cli_util::POLICY_FILE);
    let mut policy =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    policy.network.require_cert_fingerprints = true;
    write_policy(d, &policy);
    confirm_policy(d);
    path
}

/// If the policy requires pins for every destination, `gateway add` asks for the fingerprint before
/// the passphrase; without a terminal it is the first line on stdin. The new entry has the value in
/// small letters.
#[test]
fn e2e_add_under_required_pins_reads_the_fingerprint_before_the_passphrase() {
    const PIN: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let path = init_with_required_pins(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{PIN}\n{pass}\nsk-pinned-at-add\n"),
    );
    assert_eq!(
        code, 0,
        "add with pins required succeeds with the value: {stderr}"
    );
    let written =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        written
            .network
            .allowlist
            .iter()
            .map(|entry| (entry.id.as_str(), entry.cert_fingerprints.clone()))
            .collect::<Vec<_>>(),
        vec![("allow_anthropic", vec![PIN.to_ascii_lowercase()])]
    );
}

/// If pins are required and the value is out of form, `gateway add` ends before the passphrase:
/// exit 1 with the rule and never the value, and both files stay as they were.
#[test]
fn e2e_add_under_required_pins_refuses_a_fingerprint_out_of_form_before_the_passphrase() {
    const OUT_OF_FORM: &str = "sha256-not-in-form";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let path = init_with_required_pins(d);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let before = (
        std::fs::read(&path).unwrap(),
        std::fs::read(&config_path).unwrap(),
    );

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{OUT_OF_FORM}\n{pass}\nsk-never-read\n"),
    );
    assert_eq!(
        (code, stderr.as_str()),
        (1, format!("error: {}\n", super::PIN_RULE).as_str()),
        "the rule, never the value"
    );
    let after = (
        std::fs::read(&path).unwrap(),
        std::fs::read(&config_path).unwrap(),
    );
    assert_eq!(after, before, "config and policy are byte-identical");
}

/// A provider of one's own if pins are required: first come the answers of the guided setup, then
/// the fingerprint, then passphrase and key; its entry has the value.
#[test]
fn e2e_add_custom_under_required_pins_reads_the_fingerprint_after_the_answers() {
    let pin = "ab".repeat(32);
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let path = init_with_required_pins(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let stdin = format!("api.example-ai.de\n\n/v1/chat\n2\n\n\n{pin}\n{pass}\nsk-custom-pin\n");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "example-ai", "--confirm"], &stdin);
    assert_eq!(code, 0, "{stderr}");
    let written =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pins = written
        .network
        .allowlist
        .iter()
        .find(|entry| entry.id == "allow_example-ai")
        .map(|entry| entry.cert_fingerprints.clone());
    assert_eq!(pins, Some(vec![pin]));
}

/// If pins are required, `gateway add` at a terminal asks for the fingerprint after the answers
/// about a provider of one's own and before its preview. It says that pins are required and names
/// the destination with its port and the command for the second path. A value out of form gives the
/// rule and the question again and never the value. The entry has the value in small letters.
///
/// Fixture trap: the echo of the terminal does not get to stderr, so a question is right before the
/// next output there.
#[test]
fn e2e_add_custom_under_required_pins_at_the_terminal_names_the_command_and_asks_again() {
    const PIN: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const OUT_OF_FORM: &str = "sha256-not-in-form";
    const ASK: &str = "certificate fingerprint (64 hex characters, without colons): ";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let path = init_with_required_pins(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let answers = "api.example-ai.de\n8443\n/v1/chat\n2\n\n\n";
    let input = format!("{answers}{OUT_OF_FORM}\n{PIN}\ny\ny\ny\n{pass}\nsk-terminal-pin\n");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["add", "example-ai"], &input);
    assert_eq!(code, 0, "{stderr}");
    let asked = format!(
        "model body field [model]: \
         the policy requires a pinned certificate for every destination\n\
         get the fingerprint of api.example-ai.de:8443 over a second path, \
         e.g. from another network:\n  \
         openssl s_client -connect api.example-ai.de:8443 \
         -servername api.example-ai.de </dev/null 2>/dev/null \
         | openssl x509 -fingerprint -sha256 -noout\n\
         {ASK}error: {rule}\n{ASK}custom provider preview:\n",
        rule = super::PIN_RULE
    );
    assert!(stderr.contains(&asked), "{stderr}");
    assert!(!stderr.contains(OUT_OF_FORM), "never the value: {stderr}");
    let written =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pins = written
        .network
        .allowlist
        .iter()
        .find(|entry| entry.id == "allow_example-ai")
        .map(|entry| entry.cert_fingerprints.clone());
    assert_eq!(pins, Some(vec![PIN.to_ascii_lowercase()]));
}

/// If pins are required, `gateway add` at a terminal names the destination in the config with its
/// port, which comes before the template, and asks for the fingerprint before any other question;
/// the entry has port and value.
///
/// Fixture trap: the echo of the terminal does not get to stderr, so the question is right before
/// the next output there.
#[test]
fn e2e_add_under_required_pins_at_the_terminal_names_the_target_of_the_config_entry() {
    const PIN: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let path = init_with_required_pins(d);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).unwrap();
    let mut entry = crate::config::anthropic_descriptor();
    entry.port = 8443;
    config.providers.push(entry);
    write_config(d, &config);
    assert_eq!(
        crate::config::find_provider(&crate::config::load(&config_path).unwrap(), "anthropic")
            .map(|entry| entry.port),
        Some(8443),
        "fixture: the config names anthropic on port 8443"
    );

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let input = format!("{PIN}\ny\ny\n{pass}\nsk-config-pin\n");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(d, &["add", "anthropic"], &input);
    assert_eq!(code, 0, "{stderr}");
    let asked = "the policy requires a pinned certificate for every destination\n\
         get the fingerprint of api.anthropic.com:8443 over a second path, \
         e.g. from another network:\n  \
         openssl s_client -connect api.anthropic.com:8443 \
         -servername api.anthropic.com </dev/null 2>/dev/null \
         | openssl x509 -fingerprint -sha256 -noout\n\
         certificate fingerprint (64 hex characters, without colons): \
         Network mode is OFFLINE. Switch to ONLINE? [y/N] ";
    assert!(stderr.starts_with(asked), "{stderr}");
    let written =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pinned = written
        .network
        .allowlist
        .iter()
        .find(|entry| entry.id == "allow_anthropic")
        .map(|entry| (entry.port, entry.cert_fingerprints.clone()));
    assert_eq!(pinned, Some((8443, vec![PIN.to_ascii_lowercase()])));
}

/// `gateway add` works with the longest name of a provider (64 characters) AND a key: the name of
/// its secret has 72 bytes, and the limit for names in the secret store follows the rule for
/// providers (`SECRET_STORE_SPEC` §9.4/§9.6). The guided setup is the one of
/// [`e2e_add_unknown_name_builds_custom_provider_from_guided_input`].
///
/// The fixture asserts that the name passes the rule for providers.
#[test]
fn e2e_add_longest_provider_name_with_key_succeeds() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let name = "a".repeat(64);
    crate::config::ProviderName::parse(&name)
        .expect("FIXTURE CHECKS ITSELF: 64 characters are the longest name allowed for a provider");

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let stdin = format!("api.example.com\n\n/v1/chat\n2\n\n\n{pass}\nsk-longest-name-key\n");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", name.as_str(), "--confirm"], &stdin);
    assert_eq!(
        code, 0,
        "add with the name of 64 characters MUST succeed: {stderr}"
    );
    assert!(
        !stderr.contains("too long"),
        "no rejection for the length on this way: {stderr}"
    );

    let config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    assert!(
        crate::config::find_provider(&config, &name).is_some(),
        "the config has the provider"
    );

    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list: {stderr}");
    let secret_name = format!("{name}-api-key");
    assert_eq!(secret_name.len(), 72, "64 + `-api-key`");
    assert_eq!(
        stdout,
        format!("{secret_name}\n"),
        "the key is stored under the name of 72 bytes"
    );
}

// -- A second provider --

/// After anthropic a second provider (openai) can be added: the config gets it too, each has its
/// own entry in the allowlist, and config and policy are consistent.
#[test]
fn e2e_add_openai_after_anthropic_both_consistent() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // anthropic is in the config before (`init` enters none).
    seed_provider(d, "anthropic");

    // The first `add`: anthropic.
    let (config1, policy1, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy1);
    // The config is not written, since it does not change.

    // The state before the second `add`.
    assert_eq!(config1.providers.len(), 1, "control: still 1 provider");
    assert_eq!(
        policy1.network.allowlist.len(),
        1,
        "control: still 1 entry in the allowlist"
    );

    // The second `add`: openai, which is NOT in the config.
    let (config2, policy2, cap_ai_id, cap_egress_id) = apply_add_mutations(d, "openai");

    // Both are valid and consistent.
    crate::config::validate(&config2).expect("config validate with 2 providers");
    let json2 = serde_json::to_string_pretty(&policy2).unwrap();
    crate::policy_schema::Policy::parse(&json2).expect("policy roundtrip with 2 providers");
    crate::cli_util::check_config_policy_consistency(&config2, &policy2)
        .expect("consistency with 2 providers — each with its own allowlist entry");

    // Both providers are there.
    assert_eq!(config2.providers.len(), 2, "the config now has 2 providers");
    assert_eq!(config2.providers[0].name, "anthropic");
    assert_eq!(config2.providers[1].name, "openai");
    assert_eq!(policy2.network.allowlist.len(), 2);

    let hosts: Vec<&str> = policy2
        .network
        .allowlist
        .iter()
        .map(|a| a.host.as_str())
        .collect();
    assert!(hosts.contains(&"api.anthropic.com"));
    assert!(hosts.contains(&"api.openai.com"));

    assert!(policy2.capabilities.iter().any(|c| c.id == cap_ai_id));
    assert!(policy2.capabilities.iter().any(|c| c.id == cap_egress_id));

    // The role of the owner has ALL 5: `cap_bind`, two for anthropic and two for openai.
    let owner = policy2.roles.iter().find(|r| r.id == "r_owner").unwrap();
    assert_eq!(
        owner.capability_refs.len(),
        5,
        "cap_bind + cap_ai_anthropic + cap_egress_anthropic + cap_ai_openai + cap_egress_openai"
    );
}

// -- A provider that is there already --

/// A provider with ALL its entries in the policy is refused with the line "is already fully
/// configured", and one with only SOME of them with "is partially configured in policy" and the
/// lines `found:` and `fix:`. Both come BEFORE any question and before the passphrase, and config
/// and policy keep every byte.
#[test]
fn e2e_duplicate_detection_full_and_partial() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let name = "anthropic";
    let ids = super::ProviderIds::of(name);
    let files = || {
        (
            std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap(),
            std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap(),
        )
    };

    // Before that none of the three ids is there.
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let policy = crate::policy_schema::Policy::parse(&policy_json).unwrap();
    assert!(!policy.capabilities.iter().any(|c| c.id == ids.cap_ai));
    assert!(!policy.capabilities.iter().any(|c| c.id == ids.cap_egress));
    assert!(!policy.network.allowlist.iter().any(|a| a.id == ids.allow));

    // All three ids are on the disk.
    let (config_added, mut policy_added, _, _) = apply_add_mutations(d, name);
    write_config(d, &config_added);
    write_policy(d, &policy_added);
    let before = files();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(d, &["add", name, "--confirm"], "");
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: provider 'anthropic' is already fully configured\n"
        ),
        "complete, BEFORE any question"
    );
    assert_eq!(files(), before, "config and policy are byte-identical");

    // Only some: `cap_egress` and the destination are gone, with the reference in the role, which
    // `Policy::parse` would refuse otherwise, and `cap_ai` stays.
    policy_added.capabilities.retain(|c| c.id != ids.cap_egress);
    policy_added.network.allowlist.retain(|a| a.id != ids.allow);
    for role in &mut policy_added.roles {
        role.capability_refs.retain(|r| r != &ids.cap_egress);
    }
    crate::policy_schema::Policy::parse(&serde_json::to_string_pretty(&policy_added).unwrap())
        .expect("FIXTURE CHECKS ITSELF: the partial policy MUST pass the boundary");
    write_policy(d, &policy_added);
    let before = files();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(d, &["add", name, "--confirm"], "");
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: provider 'anthropic' is partially configured in policy\n  \
             found: cap_ai=true cap_egress=false allowlist=false\n  \
             fix: remove partial entries from policy.json, then retry\n"
        ),
        "partial: the three lines, BEFORE any question"
    );
    assert_eq!(files(), before, "config and policy are byte-identical");
}

/// At a terminal a no to the PREVIEW ends `add` BEFORE it asks for the passphrase, about going
/// online or about the destination, and config and policy keep every byte. The assertion about the
/// question behind the preview shows that the command got that far.
#[test]
fn e2e_add_custom_preview_reject_stops_before_passphrase() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let config_before = std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let policy_before = std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap();

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "example-ai"],
        "api.example-ai.de\n\n/v1/chat\n2\n\n\nn\n",
    );
    assert_eq!(code, 1, "a preview that is declined MUST abort: {stderr}");
    assert!(
        stderr.ends_with("\nConfigure this provider? [y/N] aborted.\n"),
        "the question after the preview MUST have been reached: {stderr}"
    );
    assert!(
        !stderr.contains("assphrase"),
        "NO question for the passphrase after the preview is declined: {stderr}"
    );
    assert!(
        !stderr.contains("Allow network access") && !stderr.contains("Network mode"),
        "D1/D2 must not run after the preview is declined: {stderr}"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap(),
        config_before,
        "the config stays unchanged byte for byte"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap(),
        policy_before,
        "the policy stays unchanged byte for byte"
    );
}

/// At a terminal a provider of one's own whose host is not public by its form ends after the
/// answers with exit 1 and a message with destination and rule, before preview and passphrase;
/// config and policy keep every byte.
#[test]
fn e2e_add_custom_with_a_host_not_public_by_its_form_ends_before_the_preview() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    assert!(
        !home_policy(d).network.allow_non_public_ips,
        "fixture: init allows only public targets"
    );
    let config_before = std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap();
    let policy_before = std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap();

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "local"],
        "localhost\n\n/v1/chat\n2\n\n\n",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.ends_with(
            "error: target localhost:443 is not public - the policy allows only public targets \
             (allow_non_public_ips)\n"
        ),
        "the message made of target and rule: {stderr}"
    );
    assert!(
        !stderr.contains("custom provider preview:") && !stderr.contains("assphrase"),
        "before the preview and the passphrase: {stderr}"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::CONFIG_FILE)).unwrap(),
        config_before,
        "the config stays unchanged byte for byte"
    );
    assert_eq!(
        std::fs::read(d.join(crate::cli_util::POLICY_FILE)).unwrap(),
        policy_before,
        "the policy stays unchanged byte for byte"
    );
}

/// For a provider WITHOUT an auth header (auth choice 4) `gateway add` reads NO key and stores NO
/// secret. The provider is ready all the same, the policy is anchored, and the chain has no
/// `SECRET_STORE_WRITE`.
///
/// ⛔ Fixture: nothing comes after the passphrase, so a command that read a key would refuse the
/// empty one and end with exit 1.
#[test]
fn e2e_add_without_auth_header_reads_no_key_and_stores_no_secret() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    // The dialog: host, port (empty means 443), API path, auth choice 4, version header (empty),
    // model field (empty). THEN the passphrase and nothing else.
    let stdin = format!("api.noauth-ai.de\n\n/v1/chat\n4\n\n\n{pass}\n");
    assert_eq!(
        stdin.matches('\n').count(),
        7,
        "fixture: six lines of the dialog + passphrase, NO line for the key"
    );

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "noauth-ai", "--confirm"], &stdin);
    assert_eq!(code, 0, "add without auth MUST succeed: {stderr}");
    assert_line(&stderr, "provider 'noauth-ai' added.");

    let (code, listed, stderr) =
        crate::cli::test_helpers::run_cli(d, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list: {stderr}");
    assert_eq!(
        listed.lines().count(),
        0,
        "without an auth header no secret is stored: {listed}"
    );

    let (code, stdout, _) = crate::cli::test_helpers::run_cli(d, &["list"], "");
    assert_eq!(code, 0);
    for line in ["  noauth-ai", "    auth:      none", "    status:    ready"] {
        assert_line(&stdout, line);
    }

    let audit = loaded_audit_with_key(d);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_UPDATED"
                && crate::cli::test_helpers::behind_the_writer(&r.detail)
                    == "provider_added=noauth-ai"),
        "the anchor carries the provider: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"SECRET_STORE_WRITE"),
        "no secret, no WRITE: {kinds:?}"
    );
}

/// If the anchor of `add` cannot be written to the disk, it is exit 1: the policy has the provider,
/// and the chain on the disk does not have the anchor. The output names the error, the way out and
/// that the provider was added, and the way out works: `policy confirm` anchors the policy after
/// that.
///
/// ⛔ Fixture: the chain is made longer than any file that `add` writes before it, and the limit of
/// the file size is its size, so only writing the chain with the anchor goes over it. The child of
/// `run_cli` inherits the limit and the ignored signal; `run_init` calls `gateway_bin`, which
/// builds the program once for each process, before the limit is set. Without an auth header `add`
/// stores no key, so the secret store is not saved before either.
#[test]
fn e2e_add_whose_anchor_save_is_unwritten_ends_with_exit_1() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    pad_chain(d, 64);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let chain_before = std::fs::read(&audit_path).expect("fixture: read the chain");
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let stdin = format!("api.noauth-ai.de\n\n/v1/chat\n4\n\n\n{pass}\n");

    let (code, _, stderr) =
        crate::test_support::with_file_size_limit(chain_before.len() as u64, || {
            crate::cli::test_helpers::run_cli(d, &["add", "noauth-ai", "--confirm"], &stdin)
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
                "provider 'noauth-ai' added.",
                "start daemon with: gateway start",
            ]
        ),
        "{stderr}"
    );
    let policy =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("read policy");
    assert!(
        policy.contains("\"id\": \"allow_noauth-ai\""),
        "the policy carries the provider: {policy}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the chain"),
        chain_before,
        "the chain on disk is unchanged"
    );
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["policy", "confirm", "--confirm"],
        &format!("{pass}\n"),
    );
    assert_eq!(code, 0, "the way out anchors the policy: {stderr}");
    let hash = crate::policy::policy_hash(&policy).expect("the written policy hashes");
    assert_eq!(
        stdout,
        format!("policy confirmed and anchored ({hash:.16}…)\n")
    );
}

/// The preview shows, line by line, the descriptor that WOULD be written. It comes from the plan
/// and not from the dialog, so every line is compared.
///
/// Port 8443 instead of 443 and a version header: port, host and version are not the ones that an
/// empty answer would give.
///
/// Fixture trap: the echo of the terminal does not get to stderr, so the last question of the
/// dialog is right before the head of the preview there.
#[test]
fn e2e_add_custom_preview_lines_mirror_the_descriptor_that_would_be_written() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);

    let (code, _, stderr) = crate::cli::test_helpers::run_cli_pty(
        d,
        &["add", "example-ai"],
        "api.example-ai.de\n8443\n/v1/chat\n2\nx-api-version\n2026-01-01\n\nn\n",
    );
    assert_eq!(code, 1, "a preview that is declined aborts: {stderr}");
    assert!(
        stderr.ends_with(
            "model body field [model]: custom provider preview:\n  \
             name:      example-ai\n  \
             host:      api.example-ai.de:8443\n  \
             api_path:  /v1/chat\n  \
             auth:      x-api-key\n  \
             version:   x-api-version: 2026-01-01\n  \
             model key: model\n\
             Configure this provider? [y/N] aborted.\n"
        ),
        "the preview line by line, the question, the abort: {stderr}"
    );
}

/// If the plan of `add` gave a policy above the cap for reading, the command prints step and cause
/// BEFORE any question and before the passphrase, and config, policy and chain keep every byte.
///
/// ⛔ Fixture: stdin is EMPTY, so a question for the passphrase before the plan would fail in the
/// output; with a passphrase on stdin nobody would notice it.
#[test]
fn e2e_add_reports_a_policy_over_the_read_limit_before_asking_anything() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let mut policy = home_policy(d);
    crate::test_support::fill_policy_to(&mut policy, policy_read_limit() - 16);
    write_policy(d, &policy);
    let files_before = config_policy_and_chain(d);

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "anthropic", "--confirm"], "");
    assert_eq!(code, 1, "a policy above the limit is not written: {stderr}");
    assert!(
        !stderr.contains("assphrase"),
        "the plan fails BEFORE the passphrase: {stderr}"
    );
    assert_line(&stderr, &format!("error: {}", policy_over_the_read_limit()));
    assert!(
        !stderr.contains("allowing network access"),
        "the plan fails BEFORE the confirmation: {stderr}"
    );
    assert_eq!(
        config_policy_and_chain(d),
        files_before,
        "config, policy and chain are byte-identical"
    );
}

/// The refusals of the plan, here a missing role binding and a state that is not consistent, come
/// BEFORE any question and BEFORE the passphrase (stdin is empty). Config, policy and chain keep
/// every byte: before the passphrase there is no key for a record.
#[test]
fn e2e_add_prints_the_plan_rejections_before_any_prompt() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let own_uid = unsafe { libc::getuid() };

    // (1) The provider is in the config, but the own binding is disabled.
    let mut config = crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).expect("fixture");
    config.providers.push(crate::config::anthropic_descriptor());
    write_config(d, &config);
    let mut policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("fixture"),
    )
    .expect("fixture");
    let own = format!("uid:{own_uid}");
    for binding in &mut policy.bindings {
        if binding.subject_id == own {
            binding.binding_enabled = false;
        }
    }
    write_policy(d, &policy);
    let before = config_policy_and_chain(d);
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "anthropic", "--confirm"], "");
    assert_eq!(code, 1, "without an active binding: {stderr}");
    assert_line(
        &stderr,
        &format!("error: no active role binding for {own} in policy"),
    );
    assert!(
        !stderr.contains("assphrase") && !stderr.contains("Allow network access"),
        "BEFORE any question: {stderr}"
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "config, policy and chain are byte-identical"
    );

    // (2) The binding is active again, but another provider in the config has no entry of its own,
    //     so the new state is not consistent.
    for binding in &mut policy.bindings {
        if binding.subject_id == own {
            binding.binding_enabled = true;
        }
    }
    write_policy(d, &policy);
    config.providers.clear();
    config
        .providers
        .push(crate::config::tests::bearer_provider());
    write_config(d, &config);
    let before = config_policy_and_chain(d);
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "anthropic", "--confirm"], "");
    assert_eq!(code, 1, "an inconsistent state: {stderr}");
    assert_line(
        &stderr,
        "error: consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'",
    );
    assert!(
        !stderr.contains("assphrase") && !stderr.contains("Allow network access"),
        "BEFORE any question: {stderr}"
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "config, policy and chain are byte-identical"
    );
}

/// If the policy cannot be parsed, `add` says so with the same line as the commands of the door and
/// ends with exit 1; config, policy and chain keep every byte.
#[test]
fn e2e_add_names_an_unparsable_policy_like_the_door() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    std::fs::write(d.join(crate::cli_util::POLICY_FILE), "{")
        .expect("fixture: a policy that does not parse");
    let before = config_policy_and_chain(d);

    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(d, &["add", "anthropic", "--confirm"], "");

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

/// With `--confirm` and without a terminal `gateway add` asks nothing and prints each step in its
/// exact words: for a template going ONLINE, allowing the destination and the result, and for a
/// provider of one's own without an auth header before that its preview with `auth: none` and the
/// line that confirms it.
#[test]
fn e2e_add_names_each_step_with_confirm_in_its_wording() {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let cases = [
        (
            "anthropic",
            format!("{pass}\nsk-steps-in-wording\n"),
            "network mode: switching to ONLINE (--confirm)\n\
             allowing network access to api.anthropic.com:443 (--confirm)\n\
             provider 'anthropic' added.\n\
             start daemon with: gateway start\n",
        ),
        (
            "noauth-ai",
            format!("api.noauth-ai.de\n\n/v1/chat\n4\n\n\n{pass}\n"),
            "custom provider preview:\n  \
             name:      noauth-ai\n  \
             host:      api.noauth-ai.de:443\n  \
             api_path:  /v1/chat\n  \
             auth:      none\n  \
             model key: model\n\
             configuring this provider (--confirm)\n\
             network mode: switching to ONLINE (--confirm)\n\
             allowing network access to api.noauth-ai.de:443 (--confirm)\n\
             provider 'noauth-ai' added.\n\
             start daemon with: gateway start\n",
        ),
    ];
    for (name, stdin, expected) in cases {
        let dir = crate::test_support::tempdir().unwrap();
        run_init(dir.path());
        let (code, _, stderr) =
            crate::cli::test_helpers::run_cli(dir.path(), &["add", name, "--confirm"], &stdin);
        assert_eq!((code, stderr.as_str()), (0, expected), "{name}");
    }
}

/// At a terminal `gateway add` asks before each change; an "n" ends it with exit 1 and `aborted.`,
/// before the passphrase and without a change to a file, at the question about ONLINE and at the
/// one about the destination.
///
/// Fixture trap: the echo of the terminal does not get to stderr, so a question is right before the
/// next output there.
#[test]
fn e2e_add_asks_before_each_change_and_a_no_ends_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let before = config_policy_and_chain(d);
    let online = "Network mode is OFFLINE. Switch to ONLINE? [y/N] ";
    let target = "Allow network access to api.anthropic.com:443? [y/N] ";
    for (input, expected) in [
        ("n\n", format!("{online}aborted.\n")),
        ("y\nn\n", format!("{online}{target}aborted.\n")),
    ] {
        let (code, _, stderr) =
            crate::cli::test_helpers::run_cli_pty(d, &["add", "anthropic"], input);
        assert_eq!((code, stderr), (1, expected), "{input:?}");
        assert_eq!(
            config_policy_and_chain(d),
            before,
            "config, policy and chain are byte-identical"
        );
    }
}

/// `gateway add` refuses an empty line as the key with exit 1, after the passphrase and before it
/// writes a file or creates the secret store.
#[test]
fn e2e_add_refuses_an_empty_api_key_before_any_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let before = config_policy_and_chain(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        d,
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\n\n"),
    );
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "network mode: switching to ONLINE (--confirm)\n\
             allowing network access to api.anthropic.com:443 (--confirm)\n\
             error: API key must not be empty\n"
        )
    );
    assert_eq!(
        config_policy_and_chain(d),
        before,
        "config, policy and chain are byte-identical"
    );
    assert!(!d.join("secrets.gwss").exists(), "no store is created");
}

/// If the dialog about a provider of one's own ends before the last answer, or if the check at the
/// end refuses the descriptor, `gateway add` names the reason in one line `error: <reason>` and
/// ends with exit 1, before preview and passphrase and without a change to a file.
#[test]
fn e2e_add_names_an_ended_dialog_and_a_refused_descriptor_in_its_line() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let before = config_policy_and_chain(d);
    for (input, expected) in [
        ("api.x.de\n", "error: custom setup aborted: end of input\n"),
        (
            "api.x.de\n\n/v1\n4\n\nbad\x1bmodel\n",
            "error: config validation: provider 'example-ai': model_field_name must be ASCII \
             without control characters\n",
        ),
    ] {
        let (code, _, stderr) =
            crate::cli::test_helpers::run_cli(d, &["add", "example-ai", "--confirm"], input);
        assert_eq!((code, stderr.as_str()), (1, expected), "{input:?}");
        assert_eq!(
            config_policy_and_chain(d),
            before,
            "config, policy and chain are byte-identical"
        );
    }
}
