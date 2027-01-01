//! The providers through the administration, as module tests: `GET /admin/providers` and
//! `GET /admin/providers/preview`, which say the same as `gateway list`, `add` and `remove`, their
//! largest answer, what they say about files that do not load, and an error of the TOML in one
//! line, at the routes that write too. Included via `#[path]` in `proxy_tests.rs`
//! (`mod providers`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the
//! program is under `super::super::`.

use super::admin::{s3_request, s4b_state, S3_TOKEN};
use super::*;

/// `policy` with an active binding of the subject that asks in [`admin_get`] (`uid:<own UID>`); the
/// plan of `add` needs one to bind the new capabilities to a role.
fn with_own_binding(mut policy: crate::policy_schema::Policy) -> crate::policy_schema::Policy {
    let subject_id = format!("uid:{}", own_uid());
    policy.subjects.push(crate::policy_schema::Subject {
        id: subject_id.clone(),
        is_enabled: true,
    });
    policy.bindings.push(crate::policy_schema::Binding {
        subject_id,
        role_ids: vec![policy.roles[0].id.clone()],
        binding_enabled: true,
    });
    policy
}

/// [`s1_policy`] with the binding of the subject that asks ([`with_own_binding`]).
fn s1_bound_policy_json() -> String {
    s1_policy_bytes(&with_own_binding(s1_policy()))
}

/// The largest answer of `GET /admin/providers` is within the limit up to which the user interface
/// reads it: the config is full of providers, and the policy is as large as it may be, with one
/// kind of entry after the other.
///
/// Fixture trap: the ids of the allowlist and of the capabilities look like those of a provider
/// that is not in the config; otherwise the list would not name them.
#[test]
fn admin_provider_list_answers_its_largest_files_within_the_reader_of_the_surface() {
    let toml = crate::test_support::providers_toml_at_the_read_limit("b");
    let sizes: Vec<(Filling, usize)> = Filling::ALL
        .into_iter()
        .map(|filling| {
            let prefix = match filling {
                Filling::Allowlist => "allow_x",
                Filling::Capabilities => "cap_ai_x",
                Filling::Subjects | Filling::Roles | Filling::Bindings => "x",
            };
            let (_, json) = filling.policy(prefix);
            let state = admin_files_state(&json);
            write_config_text(&state, &toml);
            let resp = admin_get_reading_meanwhile(&state, "/admin/providers");
            let body = admin_ok_body(&resp, "largest");
            assert!(
                body["providers"]
                    .as_array()
                    .is_some_and(|all| all.len() > 1),
                "fixture: {filling:?}: the config names many providers"
            );
            if matches!(filling, Filling::Allowlist | Filling::Capabilities) {
                assert!(
                    body["orphaned"].as_array().is_some_and(|all| all.len() > 1),
                    "fixture: {filling:?}: the list names the entries as orphaned"
                );
            }
            (filling, resp.body.len())
        })
        .collect();
    assert!(
        sizes
            .iter()
            .all(|(_, size)| *size <= crate::test_support::SURFACE_FILES_BODY_MAX),
        "{sizes:?}"
    );
}

/// If one of the two files does not load, `GET /admin/providers` names, besides what is wrong, the
/// providers of the config IN FORCE that take their key from the secret store (they have a header
/// for it, as `auth` in the list), in the order of that config and never those of the files. If
/// both files load, the field is not there.
///
/// Even with a config in force as large as it may be, every provider with a header and the longest
/// name, the answer is within the limit up to which the user interface reads it.
///
/// Fixture trap: the config in force is made without the rule of consistency
/// (`replace_config_for_test`); the file of the config only names `anthropic`.
#[test]
fn admin_provider_list_names_the_keyed_services_of_the_active_set_beside_a_file_finding() {
    let provider = |name: &str, keyed: bool| {
        let mut descriptor = crate::config::anthropic_descriptor();
        descriptor.name = name.to_owned();
        descriptor.host = format!("{name}.invalid");
        if !keyed {
            descriptor.meta.auth_header_name.clear();
            descriptor.meta.auth_header_prefix.clear();
        }
        descriptor
    };
    let answer = |set: Vec<crate::config::ProviderDescriptor>, policy: &str| {
        let mut state = test_proxy_state();
        active_mut(&mut state)
            .checked
            .replace_config_for_test(GatewayConfig {
                socket_group: None,
                door_port: None,
                providers: set,
            });
        let dir = state
            .audit_path
            .parent()
            .expect("fixture: audit path has a parent")
            .to_path_buf();
        std::fs::write(dir.join(crate::cli_util::POLICY_FILE), policy)
            .expect("fixture: policy.json");
        std::fs::write(
            dir.join(crate::cli_util::CONFIG_FILE),
            crate::config::to_toml(&test_config()),
        )
        .expect("fixture: config.toml");
        admin_get(&Arc::new(state), "/admin/providers")
    };
    let mixed = || {
        vec![
            provider("kb", true),
            provider("ka", false),
            provider("kc", true),
        ]
    };

    let body = admin_ok_body(&answer(mixed(), "{ not json"), "does not load");
    assert_eq!(body["state"], "invalid", "{body}");
    assert_eq!(
        body["active_keyed"],
        serde_json::json!(["kb", "kc"]),
        "{body}"
    );

    let body = admin_ok_body(&answer(mixed(), &s1_policy_json()), "in force");
    assert!(
        body["providers"]
            .as_array()
            .is_some_and(|all| !all.is_empty()),
        "fixture: the list of the files: {body}"
    );
    assert_eq!(body.get("active_keyed"), None, "in force: {body}");

    let limit = usize::try_from(crate::cli_util::MAX_CONFIG_TOML_BYTES)
        .expect("fixture: the read limit fits usize");
    let mut toml = String::new();
    for n in 0_u32.. {
        let entry = format!(
            "[[providers]]\nname=\"{n:064}\"\nhost=\"h.invalid\"\nport=1\n\
             [providers.meta]\napi_path=\"/\"\nauth_header_name=\"k\"\n"
        );
        if toml.len() + entry.len() > limit {
            break;
        }
        toml.push_str(&entry);
    }
    let full = crate::config::parse_toml(&toml).expect("fixture: the providers parse");
    crate::config::validate(&full).expect("fixture: the providers pass the check");
    let count = full.providers.len();
    assert!(count > 1, "fixture: the set names many providers");
    let resp = answer(full.providers, "{ not json");
    let body = admin_ok_body(&resp, "limit of the reading");
    assert_eq!(
        body["active_keyed"].as_array().map(Vec::len),
        Some(count),
        "every provider of the set"
    );
    assert!(
        resp.body.len() <= crate::test_support::SURFACE_FILES_BODY_MAX,
        "{} bytes, {count} providers",
        resp.body.len()
    );
}

/// `GET /admin/providers` says the same about `config.toml` and `policy.json` as `gateway list`:
/// - A: a provider in the config without the three ids of `add` is `config_only`, with the
///   destination of the config.
/// - B: one in the form of `add` is `ready`, with its destination, header, limits and transport.
/// - C: entries of the policy without a provider in the config are `orphaned`, the capabilities
///   before the allowlist.
///
/// The daemon says that it runs and does NOT read the kill switch from its file; `/status` has the
/// verified state. No record.
#[test]
fn admin_provider_list_mirrors_the_files_and_the_cli_status_arms() {
    let state = admin_files_state(&s1_policy_json());
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "A");
    assert_eq!(
        body["system"],
        serde_json::json!({
            "offline_mode": false,
            "daemon_running": true
        }),
        "{body}"
    );
    assert!(body["transport"].is_null(), "{body}");
    assert_eq!(
        body["providers"],
        serde_json::json!([{
            "name": "anthropic",
            "mock": false,
            "config_target": { "host": "api.anthropic.com", "port": 443 },
            "target": null,
            "target_differs": false,
            "auth": { "header": "x-api-key", "prefix": "" },
            "ai_limits": null,
            "ai_models": null,
            "egress_limits": null,
            "status": "config_only",
            "present": { "cap_ai": false, "cap_egress": false, "allowlist": false }
        }]),
        "{body}"
    );
    assert_eq!(body["orphaned"], serde_json::json!([]), "{body}");
    assert_eq!(
        body["roles"],
        serde_json::json!([{ "id": "r_admin", "capability_refs": ["cap_ai"] }]),
        "{body}"
    );
    assert_eq!(
        body["bindings"],
        serde_json::json!([{ "subject_id": "u_admin", "role_ids": ["r_admin"], "enabled": true }]),
        "{body}"
    );
    assert!(body.get("gates").is_none(), "{body}");
    assert_eq!(state.audit.lock().unwrap().len(), 0, "A: no record");

    let state = admin_files_state(&s1_policy_bytes(&s1_add_form_policy()));
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "B");
    assert_eq!(
        body["transport"],
        serde_json::json!({
            "connect_timeout_ms": 5000,
            "read_timeout_ms": 30000
        }),
        "{body}"
    );
    let ai_limits = serde_json::json!({
        "max_calls_per_minute": 10,
        "max_payload_bytes": 1_048_576,
        "max_runtime_ms": 30_000,
        "max_output_bytes": 10_485_760
    });
    let egress_limits = serde_json::json!({ "max_calls_per_minute": 20 });
    assert_ne!(ai_limits, egress_limits, "fixture: the limits must differ");
    assert_eq!(
        body["providers"],
        serde_json::json!([{
            "name": "anthropic",
            "mock": false,
            "config_target": { "host": "api.anthropic.com", "port": 443 },
            "target": {
                "host": "api.anthropic.com",
                "port": 443,
                "ip_pins": []
            },
            "target_differs": false,
            "auth": { "header": "x-api-key", "prefix": "" },
            "ai_limits": ai_limits,
            "ai_models": ["*"],
            "egress_limits": egress_limits,
            "status": "ready",
            "present": { "cap_ai": true, "cap_egress": true, "allowlist": true }
        }]),
        "{body}"
    );
    assert_eq!(
        body["roles"][0]["capability_refs"],
        serde_json::json!(["cap_ai_anthropic", "cap_egress_anthropic"]),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "B: no record");

    let mut policy = s1_add_form_policy();
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_ai_ghost".into(),
        action: "ai.request".into(),
        scope: serde_json::json!({"providers": ["ghost"], "models": ["*"]}),
        limits: policy.capabilities[0].limits.clone(),
        ttl_seconds: 0,
    });
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_ghost".into(),
            host: "ghost.example".into(),
            port: 8443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let state = admin_files_state(&s1_policy_bytes(&policy));
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "C");
    assert_eq!(
        body["orphaned"],
        serde_json::json!([
            { "id": "cap_ai_ghost", "kind": "capability", "provider": "ghost" },
            { "id": "allow_ghost", "kind": "allowlist", "provider": "ghost", "host": "ghost.example", "port": 8443 }
        ]),
        "{body}"
    );
    assert_eq!(body["providers"][0]["status"], "ready", "{body}");
    assert_eq!(state.audit.lock().unwrap().len(), 0, "C: no record");
}

/// `GET /admin/providers` has the models of the capability `cap_ai_<name>` as `ai_models`, each
/// name unchanged and in the order of the file. Without that capability, or if it is for another
/// action, it is `null`.
#[test]
fn admin_provider_list_names_the_models_of_each_provider() {
    let models_of = |policy: &crate::policy_schema::Policy, what: &str| {
        let state = admin_files_state(&s1_policy_bytes(policy));
        let body = admin_ok_body(&admin_get(&state, "/admin/providers"), what);
        let provider = body["providers"][0].clone();
        assert!(
            provider
                .as_object()
                .is_some_and(|fields| fields.contains_key("ai_models")),
            "{what}: the field ai_models is missing: {provider}"
        );
        provider["ai_models"].clone()
    };
    let mut named = s1_add_form_policy();
    let models = serde_json::json!(["meta-llama/Llama-3.1 \"8B\"", "claude-b", "claude-a"]);
    named.capabilities[0].scope["models"] = models.clone();
    assert_eq!(models_of(&named, "names"), models);

    let mut without = s1_add_form_policy();
    without.capabilities.remove(0);
    without.roles[0].capability_refs.remove(0);
    assert!(models_of(&without, "without an allow").is_null());

    let mut other = s1_add_form_policy();
    let egress = other.capabilities[1].clone();
    other.capabilities[0].action = egress.action;
    other.capabilities[0].scope = egress.scope;
    other.capabilities[0].limits = egress.limits;
    assert!(models_of(&other, "another action").is_null());
}

/// `GET /admin/providers/preview?name=` gives the state that `add` and `remove` find, and what
/// their plans say:
/// - absent, with a template and in the config: `add` is possible, and `remove` only takes it out
///   of the config.
/// - complete: `add` is refused; `remove` takes it out of the config and the policy and switches to
///   offline, since it is the only destination.
/// - partial: neither is possible.
/// - offline without capabilities: `add` switches to online.
/// - custom, without a template and not in the config: the guided way, whose destination is not
///   known yet. `add` is not possible, since `anthropic` is in the config without an entry of its
///   own in the online policy, and there is nothing to remove.
///
/// No record.
///
/// ⛔ FIXTURE TRAP: the policies bind the subject that asks. Without that every `add` would end at
/// the binding to a role, and `possible` would say nothing about the state.
#[test]
fn admin_provider_preview_states_absent_complete_partial_and_custom() {
    let ids = serde_json::json!({
        "cap_ai": "cap_ai_anthropic",
        "cap_egress": "cap_egress_anthropic",
        "allow": "allow_anthropic"
    });
    let preview = |state: &Arc<ProxyState>, name: &str| {
        admin_ok_body(
            &admin_get(state, &format!("/admin/providers/preview?name={name}")),
            name,
        )
    };

    let state = admin_files_state(&s1_bound_policy_json());
    let body = preview(&state, "anthropic");
    assert_eq!(body["name"], "anthropic", "{body}");
    assert_eq!(body["template"], "anthropic", "{body}");
    assert_eq!(body["in_config"], true, "{body}");
    assert_eq!(body["ids"], ids, "{body}");
    assert_eq!(
        body["present"],
        serde_json::json!({ "cap_ai": false, "cap_egress": false, "allowlist": false }),
        "{body}"
    );
    assert_eq!(body["state"], "absent", "{body}");
    assert_eq!(
        body["add"],
        serde_json::json!({
            "possible": true,
            "custom_required": false,
            "host": "api.anthropic.com",
            "port": 443,
            "needs_api_key": true,
            "switches_online": false,
            "pin_required": false
        }),
        "{body}"
    );
    assert_eq!(
        body["remove"],
        serde_json::json!({
            "possible": true,
            "policy_removed": false,
            "switches_offline": false
        }),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "absent: no record");

    let state = admin_files_state(&s1_policy_bytes(&s1_add_form_policy()));
    let body = preview(&state, "anthropic");
    assert_eq!(
        body["present"],
        serde_json::json!({ "cap_ai": true, "cap_egress": true, "allowlist": true }),
        "{body}"
    );
    assert_eq!(body["state"], "complete", "{body}");
    assert_eq!(body["add"]["possible"], false, "{body}");
    assert_eq!(body["add"]["host"], "api.anthropic.com", "{body}");
    assert_eq!(
        body["remove"],
        serde_json::json!({
            "possible": true,
            "policy_removed": true,
            "switches_offline": true
        }),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "complete: no record");

    let mut partial = s1_add_form_policy();
    partial.capabilities.clear();
    partial.roles[0].capability_refs.clear();
    let state = admin_files_state(&s1_policy_bytes(&partial));
    let body = preview(&state, "anthropic");
    assert_eq!(
        body["present"],
        serde_json::json!({ "cap_ai": false, "cap_egress": false, "allowlist": true }),
        "{body}"
    );
    assert_eq!(body["state"], "partial", "{body}");
    assert_eq!(body["add"]["possible"], false, "{body}");
    assert_eq!(
        body["remove"],
        serde_json::json!({
            "possible": false,
            "policy_removed": false,
            "switches_offline": false
        }),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "partial: no record");

    // Offline without capabilities, since an offline policy must not have those for the network
    // (step 4 of `Policy::validate_semantic`): absent, and `add` is possible and switches to
    // online.
    let mut offline = s1_policy_without_the_add_ids();
    offline.capabilities.clear();
    offline.roles[0].capability_refs.clear();
    offline.network.offline_mode = true;
    let state = admin_files_state(&s1_policy_bytes(&with_own_binding(offline)));
    let body = preview(&state, "anthropic");
    assert_eq!(body["state"], "absent", "{body}");
    assert_eq!(body["add"]["possible"], true, "{body}");
    assert_eq!(body["add"]["switches_online"], true, "{body}");
    assert_eq!(state.audit.lock().unwrap().len(), 0, "offline: no record");

    let state = admin_files_state(&s1_bound_policy_json());
    let body = preview(&state, "foo");
    assert_eq!(body["name"], "foo", "{body}");
    assert!(body["template"].is_null(), "{body}");
    assert_eq!(body["in_config"], false, "{body}");
    assert_eq!(
        body["ids"],
        serde_json::json!({
            "cap_ai": "cap_ai_foo",
            "cap_egress": "cap_egress_foo",
            "allow": "allow_foo"
        }),
        "{body}"
    );
    assert_eq!(body["state"], "absent", "{body}");
    assert_eq!(
        body["add"],
        serde_json::json!({
            "possible": false,
            "custom_required": true,
            "host": null,
            "port": null,
            "needs_api_key": null,
            "switches_online": false,
            "pin_required": false
        }),
        "{body}"
    );
    assert_eq!(
        body["remove"],
        serde_json::json!({
            "possible": false,
            "policy_removed": false,
            "switches_offline": false
        }),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "custom: no record");
}

/// The preview goes by the config BEFORE the template, and by EACH part in the policy:
/// - (a) If the config has another destination than the template, host AND port come from the
///   config.
/// - (b) Complete with a second entry in the allowlist: `remove` does NOT switch to offline.
/// - (c) Complete without the config: `remove` only takes it out of the policy, and `add` is
///   refused.
/// - (d) Partial with the capability for the egress and the entry: the three parts are named one by
///   one.
/// - (e) Partial without the config: neither `add` nor `remove`.
/// - (f) Only `anthropic` has a template, so `openai` goes the guided way. `add` is not possible,
///   since `anthropic` is in the config without an entry of its own in the online policy.
///
/// No record.
///
/// ⛔ FIXTURE TRAP: the port in (a) is not 443 on purpose; with 443 the cell would also pass if the
/// route named the default instead of the port of the config. The policies of (a) and (f) bind the
/// subject that asks, or `add` would end at the binding to a role.
#[test]
fn admin_provider_preview_decides_from_config_before_template_and_from_each_policy_part() {
    let preview = |state: &Arc<ProxyState>, name: &str| {
        let body = admin_ok_body(
            &admin_get(state, &format!("/admin/providers/preview?name={name}")),
            name,
        );
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{name}: no record");
        body
    };
    let no_providers = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    };

    // (a) Host AND port come from the config.
    let mut edited = test_config();
    edited.providers[0].host = "api.anthropic.example".into();
    edited.providers[0].port = 8443;
    let state = admin_files_state_with(&edited, &s1_bound_policy_json());
    let body = preview(&state, "anthropic");
    assert_eq!(body["template"], "anthropic", "{body}");
    assert_eq!(body["in_config"], true, "{body}");
    assert_eq!(
        body["add"],
        serde_json::json!({
            "possible": true,
            "custom_required": false,
            "host": "api.anthropic.example",
            "port": 8443,
            "needs_api_key": true,
            "switches_online": false,
            "pin_required": false
        }),
        "{body}"
    );

    // (b) Complete with a second entry in the allowlist.
    let mut two_targets = s1_add_form_policy();
    let mut second = two_targets.network.allowlist[0].clone();
    second.id = "allow_other".into();
    second.host = "other.example".into();
    two_targets.network.allowlist.push(second);
    let state = admin_files_state(&s1_policy_bytes(&two_targets));
    let body = preview(&state, "anthropic");
    assert_eq!(body["state"], "complete", "{body}");
    assert_eq!(
        body["remove"],
        serde_json::json!({ "possible": true, "policy_removed": true, "switches_offline": false }),
        "{body}"
    );

    // (c) Complete without the config.
    let state = admin_files_state_with(&no_providers, &s1_policy_bytes(&s1_add_form_policy()));
    let body = preview(&state, "anthropic");
    assert_eq!(body["in_config"], false, "{body}");
    assert_eq!(body["state"], "complete", "{body}");
    assert_eq!(body["add"]["possible"], false, "{body}");
    assert_eq!(body["add"]["custom_required"], false, "{body}");
    assert_eq!(
        body["remove"],
        serde_json::json!({ "possible": true, "policy_removed": true, "switches_offline": true }),
        "{body}"
    );

    // (d) Partial: `cap_ai` is missing.
    let mut egress_only = s1_add_form_policy();
    egress_only
        .capabilities
        .retain(|c| c.id == "cap_egress_anthropic");
    egress_only.roles[0].capability_refs = vec!["cap_egress_anthropic".into()];
    let state = admin_files_state(&s1_policy_bytes(&egress_only));
    let body = preview(&state, "anthropic");
    assert_eq!(
        body["present"],
        serde_json::json!({ "cap_ai": false, "cap_egress": true, "allowlist": true }),
        "{body}"
    );
    assert_eq!(body["state"], "partial", "{body}");
    assert_eq!(body["add"]["possible"], false, "{body}");
    assert_eq!(body["remove"]["possible"], false, "{body}");

    // (e) Partial without the config.
    let mut allow_only = s1_add_form_policy();
    allow_only.capabilities.clear();
    allow_only.roles[0].capability_refs.clear();
    let state = admin_files_state_with(&no_providers, &s1_policy_bytes(&allow_only));
    let body = preview(&state, "anthropic");
    assert_eq!(body["in_config"], false, "{body}");
    assert_eq!(body["state"], "partial", "{body}");
    assert_eq!(body["add"]["possible"], false, "{body}");
    assert_eq!(body["remove"]["possible"], false, "{body}");

    // (f) A name without a template.
    let state = admin_files_state(&s1_bound_policy_json());
    let body = preview(&state, "openai");
    assert_eq!(body["template"], serde_json::Value::Null, "{body}");
    assert_eq!(body["in_config"], false, "{body}");
    assert_eq!(body["state"], "absent", "{body}");
    assert_eq!(
        body["add"],
        serde_json::json!({
            "possible": false,
            "custom_required": true,
            "host": null,
            "port": null,
            "needs_api_key": null,
            "switches_online": false,
            "pin_required": false
        }),
        "{body}"
    );
    assert_eq!(body["remove"]["possible"], false, "{body}");
}

/// If `config.toml` or `policy.json` cannot be read or is invalid, both routes answer with a
/// finding about the file (200): `state` and the filtered `detail`, which begins with the file, and
/// nothing from the files. The list adds the providers in force that have a header for their key
/// (`active_keyed`), the preview nothing.
///
/// There is a case for each step of the loading: reading, parsing and checking the config, reading
/// and parsing the policy. They book no record.
#[test]
fn admin_provider_routes_report_unreadable_or_invalid_files_as_state() {
    /// What happens to one of the two files before the request.
    #[derive(Clone, Copy)]
    enum File<'a> {
        Keep,
        Remove,
        Write(&'a str),
        WriteBytes(&'a [u8]),
    }
    let mut port_zero = test_config();
    port_zero.providers[0].port = 0;
    let port_zero_toml = crate::config::to_toml(&port_zero);
    let esc = s1_esc_candidate();
    let esc_refusal = format!("policy: {}", s1_esc_refusal());
    let no_toml = format!(
        "config: {}",
        crate::test_support::toml_parse_error_line("= not toml")
    );
    let no_schema = format!(
        "policy: {}",
        crate::policy_schema::Policy::parse(r#"{"a": 1}"#).expect_err("fixture: no policy")
    );
    // (case, config.toml, policy.json, state, detail)
    let cases = [
        (
            "config is missing",
            File::Remove,
            File::Keep,
            "unreadable",
            "config: file not found",
        ),
        (
            "config is no TOML",
            File::Write("= not toml"),
            File::Keep,
            "invalid",
            no_toml.as_str(),
        ),
        (
            "config violates the validation",
            File::Write(port_zero_toml.as_str()),
            File::Keep,
            "invalid",
            "config validation: provider 'anthropic': port must be a number from 1 to 65535",
        ),
        // An empty list of providers is valid; `config.rs::validate` checks the `socket_group` all
        // the same.
        (
            "config without a provider with an invalid socket_group",
            File::Write("socket_group = \"Bad\"\nproviders = []\n"),
            File::Keep,
            "invalid",
            "config validation: socket_group must start with a-z or '_' (allowed: a-z, 0-9, '-', '_')",
        ),
        (
            "policy is missing",
            File::Keep,
            File::Remove,
            "unreadable",
            "policy: file not found",
        ),
        (
            "policy is no schema",
            File::Keep,
            File::Write("{\"a\": 1}"),
            "invalid",
            no_schema.as_str(),
        ),
        // The config is read first: if both are missing, it is the one that is named.
        (
            "both files are missing",
            File::Remove,
            File::Remove,
            "unreadable",
            "config: file not found",
        ),
        (
            "policy is no UTF-8",
            File::Keep,
            File::WriteBytes(&[0xff, 0xfe]),
            "unreadable",
            "policy: invalid UTF-8",
        ),
        (
            "policy with ESC in the name of a field",
            File::Keep,
            File::WriteBytes(esc.as_bytes()),
            "invalid",
            esc_refusal.as_str(),
        ),
    ];
    let apply = |path: std::path::PathBuf, what: File<'_>| match what {
        File::Keep => {}
        File::Remove => std::fs::remove_file(path).expect("test: remove file"),
        File::Write(text) => std::fs::write(path, text).expect("test: write file"),
        File::WriteBytes(bytes) => std::fs::write(path, bytes).expect("test: write file"),
    };
    for path in [
        "/admin/providers",
        "/admin/providers/preview?name=anthropic",
    ] {
        for (what, config, policy, want_state, want_detail) in cases.iter().copied() {
            let state = admin_files_state(&s1_policy_json());
            apply(
                state
                    .audit_path
                    .with_file_name(crate::cli_util::CONFIG_FILE),
                config,
            );
            apply(
                state
                    .audit_path
                    .with_file_name(crate::cli_util::POLICY_FILE),
                policy,
            );
            let body = admin_ok_body(&admin_get(&state, path), what);
            assert_eq!(body["state"], want_state, "{path} / {what}: {body}");
            assert_eq!(body["detail"], want_detail, "{path} / {what}");
            let keys: std::collections::BTreeSet<String> = body
                .as_object()
                .map(|object| object.keys().cloned().collect())
                .unwrap_or_default();
            let (want_keys, keyed) = if path == "/admin/providers" {
                (
                    ["active_keyed", "detail", "state"].as_slice(),
                    Some(serde_json::json!(["anthropic"])),
                )
            } else {
                (["detail", "state"].as_slice(), None)
            };
            assert_eq!(
                keys,
                want_keys.iter().map(|key| (*key).to_owned()).collect(),
                "{path} / {what}: beside what was found only what is in force: {body}"
            );
            assert_eq!(
                body.get("active_keyed").cloned(),
                keyed,
                "{path} / {what}: the services of the set in force"
            );
            assert_eq!(
                state.audit.lock().unwrap().len(),
                0,
                "{path} / {what}: no record"
            );
        }
    }
}

/// An error of the TOML in `config.toml` arrives as ONE line at the routes of the providers:
/// `GET /admin/providers` and the preview have the `state` `invalid` with `config: <line>`, `add`
/// and `remove` give 500 `ProviderOpFailed` with the same detail. It has neither the line of the
/// file nor a line break, not even as `0x0a`.
#[test]
fn admin_provider_routes_report_a_toml_parse_error_on_one_line() {
    const MARKER: &str = "marker-old-form";
    let toml =
        format!("[[providers]]\nname = \"anthropic\"\nbase_url = \"https://{MARKER}.example\"\n");
    let want = format!(
        "config: {}",
        crate::test_support::toml_parse_error_line(&toml)
    );
    let check = |what: &str, detail: &str| {
        assert_eq!(detail, want, "{what}");
        assert!(
            !detail.contains('\n') && !detail.contains("0x0a") && !detail.contains(MARKER),
            "{what}: no source line, no line break: {detail:?}"
        );
    };

    for path in [
        "/admin/providers",
        "/admin/providers/preview?name=anthropic",
    ] {
        let state = admin_files_state(&s1_policy_json());
        std::fs::write(
            state
                .audit_path
                .with_file_name(crate::cli_util::CONFIG_FILE),
            &toml,
        )
        .expect("fixture: config.toml");
        let body = admin_ok_body(&admin_get(&state, path), path);
        assert_eq!(body["state"], "invalid", "{path}: {body}");
        check(path, body["detail"].as_str().expect("detail string"));
    }

    for path in ["/admin/providers/add", "/admin/providers/remove"] {
        let state = s4b_state(&s1_add_form_policy(), &test_config());
        let bearer = set_lease(&state, S3_TOKEN);
        std::fs::write(
            state
                .audit_path
                .with_file_name(crate::cli_util::CONFIG_FILE),
            &toml,
        )
        .expect("fixture: config.toml");
        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            br#"{"name":"anthropic"}"#,
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "ProviderOpFailed", "{path}: {v}");
        check(path, v["detail"].as_str().expect("detail string"));
    }
}
