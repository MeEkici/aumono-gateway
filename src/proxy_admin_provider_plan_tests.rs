//! The verdict of the plan for `add` and `remove`, as module tests: the preview says the same as
//! the core for the same files, a state outside the rules is refused with its step, a fingerprint
//! pins the new entry, and the list names the providers whose certificate has changed.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod provider_plan`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

/// If `remove` left a provider in the config without an entry of its own in the allowlist, the new
/// state would be INCONSISTENT, so the files do not allow the operation: 403 `ProviderOpRejected`
/// with step and cause, EXACTLY one record `PROXY_REQUEST_DENY`/`PROVIDER_OP_REJECTED` with the
/// `action` `provider.remove` and the same text, and config and policy stay as they are.
///
/// ⛔ The second destination (`allow_foreign`) is needed: without it the policy would go offline,
/// and the check for consistency would have nothing to check, as in case (7) of
/// `provider_remove_plan_decides_every_state`.
#[test]
fn admin_provider_remove_books_an_inconsistent_result_as_a_rejection() {
    let mut policy = s1_add_form_policy();
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_foreign".into(),
            host: "api.example.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![
            crate::config::anthropic_descriptor(),
            crate::config::tests::bearer_provider(),
        ],
    };
    let state = s4b_state(&policy, &config);
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ProviderOpRejected", "{v}");
    let text =
        "consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'";
    assert_eq!(
        v["detail"], text,
        "the stage and the cause of the check of the consistency: {v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "EXACTLY one record");
    let last = audit.records().last().expect("the record of the rejection");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
            last.action.as_str(),
            last.detail.as_str(),
        ),
        (
            "PROXY_REQUEST_DENY",
            "deny",
            "PROVIDER_OP_REJECTED",
            "provider.remove",
            text,
        ),
    );
}

/// The first `add` switches the policy online, and then EVERY provider in the config needs an entry
/// of its own. Here `openai` is in the config already and has none, so the files do not allow the
/// operation: 403 `ProviderOpRejected` with step and cause, EXACTLY one record
/// `PROXY_REQUEST_DENY`/`PROVIDER_OP_REJECTED` with the `action` `provider.add`.
///
/// Config and policy stay as they are, there is NO file of the secret store although a key came
/// with the request, since the plan fails BEFORE anything is written, and the key is in no field of
/// the record.
#[test]
fn admin_provider_add_books_an_inconsistent_result_as_a_rejection() {
    const KEY: &str = "sk-s4b-inconsistent";
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::tests::bearer_provider()],
    };
    let state = s4b_state(&s4b_init_form_policy(), &config);
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"anthropic","api_key":"{KEY}"}}"#).as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ProviderOpRejected", "{v}");
    let text =
        "consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'";
    assert_eq!(
        v["detail"], text,
        "the stage and the cause of the check of the consistency: {v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(
        !s4b_secret_file(&state).exists(),
        "no secret stored: the plan fails before the part that writes"
    );
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "EXACTLY one record");
    let last = audit.records().last().expect("the record of the rejection");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
            last.action.as_str(),
            last.detail.as_str(),
        ),
        (
            "PROXY_REQUEST_DENY",
            "deny",
            "PROVIDER_OP_REJECTED",
            "provider.add",
            text,
        ),
    );
    let record = serde_json::to_string(last).expect("test: the record serializes");
    assert!(
        !record.contains(KEY),
        "the key is in no field of the record: {record}"
    );
}

/// The preview for a provider through the route, asked for by the subject of the cell
/// (`uid:<own UID>`).
fn preview_of(state: &Arc<ProxyState>, name: &str) -> serde_json::Value {
    admin_ok_body(
        &admin_get(state, &format!("/admin/providers/preview?name={name}")),
        name,
    )
}

/// `add.possible` in the preview is the verdict of the plan. If `add` would switch the policy
/// online while another provider in the config has no entry of its own, it is not possible, and the
/// core refuses it for the same files with the same step; without that provider it is possible.
#[test]
fn admin_provider_preview_and_add_agree_on_the_consistency_of_the_new_state() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let body = preview_of(&state, "anthropic");
    assert_eq!(
        body["add"]["possible"], true,
        "without another provider: {body}"
    );

    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::tests::bearer_provider()],
    };
    let state = s4b_state(&s4b_init_form_policy(), &config);
    let body = preview_of(&state, "anthropic");
    assert_eq!(body["state"], "absent", "{body}");
    assert_eq!(
        body["add"]["possible"], false,
        "openai without an entry of its own: {body}"
    );
    let bearer = set_lease(&state, S3_TOKEN);
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-preview-consistency"}"#,
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.json()["detail"],
        "consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'"
    );
}

/// For a provider without a known description the preview judges what does not depend on that
/// description. If `add` would switch the policy online while another provider in the config has no
/// entry of its own, it is not possible, and the core refuses the block for the same files with the
/// same step; without that provider it is possible.
#[test]
fn admin_provider_preview_and_add_agree_on_the_consistency_for_an_unknown_provider() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let body = preview_of(&state, "foo");
    assert_eq!(body["add"]["custom_required"], true, "{body}");
    assert_eq!(
        body["add"]["possible"], true,
        "without another provider: {body}"
    );

    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::tests::bearer_provider()],
    };
    let state = s4b_state(&s4b_init_form_policy(), &config);
    let body = preview_of(&state, "foo");
    assert_eq!(
        body["add"]["possible"], false,
        "openai without an entry of its own: {body}"
    );
    let bearer = set_lease(&state, S3_TOKEN);
    let body_bytes = format!(
        r#"{{"name":"foo","api_key":"sk-preview-custom","custom":{}}}"#,
        s4b_custom_block("api.foo.example", 443, "x-api-key")
    );
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.json()["detail"],
        "consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'"
    );
}

/// If the subject that asks has no active role binding, the preview says that `add` is not
/// possible, with a known description and without one, and the core refuses it for the same files.
#[test]
fn admin_provider_preview_and_add_agree_without_a_role_binding() {
    let mut policy = s4b_init_form_policy();
    for binding in &mut policy.bindings {
        binding.binding_enabled = false;
    }
    let state = s4b_state(&policy, &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let custom = format!(
        r#"{{"name":"foo","api_key":"sk-preview-binding","custom":{}}}"#,
        s4b_custom_block("api.foo.example", 443, "x-api-key")
    );
    for (name, body_bytes) in [
        (
            "anthropic",
            r#"{"name":"anthropic","api_key":"sk-preview-binding"}"#.to_string(),
        ),
        ("foo", custom),
    ] {
        let body = preview_of(&state, name);
        assert_eq!(body["state"], "absent", "{name}: {body}");
        assert_eq!(body["add"]["possible"], false, "{name}: {body}");
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_bytes.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(
            resp.json()["detail"],
            "no active role binding for this subject",
            "{name}"
        );
    }
}

/// If the policy would be larger than its limit for reading after `add`, the preview says that
/// `add` is not possible, with a known description and without one, and the core refuses it for the
/// same files at that limit.
#[test]
fn admin_provider_preview_and_add_agree_on_the_read_limit() {
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let mut policy = s4b_init_form_policy();
    crate::test_support::fill_policy_to(&mut policy, limit - 16);
    let state = s4b_state(&policy, &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let custom = format!(
        r#"{{"name":"foo","api_key":"sk-preview-limit","custom":{}}}"#,
        s4b_custom_block("api.foo.example", 443, "x-api-key")
    );
    for (name, body_bytes) in [
        (
            "anthropic",
            r#"{"name":"anthropic","api_key":"sk-preview-limit"}"#.to_string(),
        ),
        ("foo", custom),
    ] {
        let body = preview_of(&state, name);
        assert_eq!(body["state"], "absent", "{name}: {body}");
        assert_eq!(body["add"]["possible"], false, "{name}: {body}");
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_bytes.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(
            resp.json()["detail"],
            format!(
                "file too large: {} exceeds the read limit of {limit} bytes",
                crate::cli_util::POLICY_FILE
            ),
            "{name}"
        );
    }
}

/// If the policy requires pins at every destination, the preview says so and calls `add` possible,
/// with a known description and without one.
///
/// Without a fingerprint the core refuses it for the same files: 403 `ProviderOpRejected` with the
/// rule of the loading, EXACTLY one record, config and policy as they were. With a fingerprint it
/// adds the provider, and its entry is pinned.
#[test]
fn admin_provider_preview_and_add_agree_on_required_cert_fingerprints() {
    const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut policy = s4b_init_form_policy();
    policy.network.require_cert_fingerprints = true;
    let state = s4b_state(&policy, &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let block = s4b_custom_block("api.foo.example", 443, "x-api-key");
    for (name, custom) in [("anthropic", None), ("foo", Some(block.as_str()))] {
        let body_with = |fingerprint: Option<&str>| {
            let custom = custom.map_or_else(String::new, |b| format!(r#","custom":{b}"#));
            let pin = fingerprint.map_or_else(String::new, |f| format!(r#","fingerprint":"{f}""#));
            format!(r#"{{"name":"{name}","api_key":"sk-preview-pins"{custom}{pin}}}"#)
        };
        let body = preview_of(&state, name);
        assert_eq!(body["state"], "absent", "{name}: {body}");
        assert_eq!(
            (&body["add"]["possible"], &body["add"]["pin_required"]),
            (&serde_json::json!(true), &serde_json::json!(true)),
            "{name}: {body}"
        );
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_with(None).as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let text = format!(
            "policy roundtrip failed: validation error: \
             network.allowlist[id=allow_{name}].cert_fingerprints - \
             require_cert_fingerprints is true but entry has no fingerprints"
        );
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("ProviderOpRejected"), Some(text.as_str())),
            "{name}"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: config and policy are byte-identical"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{name}: EXACTLY one record");
        let last = audit.records().last().expect("the record of the rejection");
        assert_eq!(
            (
                last.event_kind.as_str(),
                last.decision.as_str(),
                last.reason_code.as_str(),
                last.action.as_str(),
                last.detail.as_str(),
            ),
            (
                "PROXY_REQUEST_DENY",
                "deny",
                "PROVIDER_OP_REJECTED",
                "provider.add",
                text.as_str(),
            ),
            "{name}"
        );
        drop(audit);
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_with(Some(PIN)).as_bytes(),
        );
        let added = admin_ok_body(&resp, name);
        assert_eq!(added["provider"], "added", "{name}: {added}");
        let (_, policy_json) = s4_files(&state);
        let written =
            crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
        let pins = written
            .network
            .allowlist
            .iter()
            .find(|entry| entry.id == format!("allow_{name}"))
            .map(|entry| entry.cert_fingerprints.clone());
        assert_eq!(pins, Some(vec![PIN.to_owned()]), "{name}");
    }
}

/// `add` takes a fingerprint without connecting: whether pins are required or not, the new entry
/// has exactly this value in lower case. The body has it in upper case.
#[test]
fn admin_provider_add_takes_a_fingerprint_and_pins_the_new_entry() {
    const SENT: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    for required in [false, true] {
        let mut policy = s4b_init_form_policy();
        policy.network.require_cert_fingerprints = required;
        let state = s4b_state(&policy, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            format!(r#"{{"name":"anthropic","api_key":"sk-pin-at-add","fingerprint":"{SENT}"}}"#)
                .as_bytes(),
        );
        let body = admin_ok_body(&resp, "add");
        assert_eq!(body["provider"], "added", "requirement {required}: {body}");
        let (_, policy_json) = s4_files(&state);
        let written =
            crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
        assert_eq!(
            written
                .network
                .allowlist
                .iter()
                .map(|entry| (entry.id.as_str(), entry.cert_fingerprints.clone()))
                .collect::<Vec<_>>(),
            vec![("allow_anthropic", vec![SENT.to_ascii_lowercase()])],
            "requirement {required}"
        );
    }
}

/// A fingerprint that is not in the form ends before any lock: 400 with the rule of the route for
/// pins, exactly one record `INVALID_JSON` with the same rule, config and policy as they were, and
/// no secret stored.
///
/// The cell holds `gateway.lock`, so a value in the form reaches the lock and ends with 409.
#[test]
fn admin_provider_add_refuses_a_fingerprint_out_of_form_before_any_lock() {
    const RULE: &str = "fingerprint must be 64 hex characters (SHA-256)";
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let _held = crate::cli_provider::try_acquire_gateway_lock(&state.admin.state_dir)
        .expect("fixture: the lock opens")
        .expect("fixture: the lock is free");
    let body_with = |fingerprint: &str| {
        format!(r#"{{"name":"anthropic","api_key":"sk-pin-form","fingerprint":"{fingerprint}"}}"#)
    };
    let short = "a".repeat(63);
    let long = "a".repeat(65);
    let foreign = format!("{}g", "a".repeat(63));
    let empty = String::new();
    let cases = [
        ("63", &short),
        ("65", &long),
        ("no hex", &foreign),
        ("empty", &empty),
    ];
    for (case, value) in cases {
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_with(value).as_bytes(),
        );
        assert_eq!(
            resp.status,
            400,
            "{case}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("InvalidRequest"), Some(RULE)),
            "{case}"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{case}: config and policy are byte-identical"
        );
        assert!(
            !s4b_secret_file(&state).exists(),
            "{case}: no secret stored"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{case}: EXACTLY one record");
        let last = audit.records().last().expect("the record of the rejection");
        assert_eq!(
            (
                last.reason_code.as_str(),
                last.action.as_str(),
                last.detail.as_str()
            ),
            ("INVALID_JSON", "provider.add", RULE),
            "{case}"
        );
    }
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_with(&"a".repeat(64)).as_bytes(),
    );
    assert_eq!(
        (resp.status, resp.json()["detail"].as_str()),
        (409, Some(LOCK_HELD)),
        "a value in the right form reaches the held lock"
    );
}

/// `GET /admin/providers` gives, next to what the files say, as `certificate_changed` the names of
/// the providers with a note that their pin did not match. Without such a failure the list is
/// empty.
#[test]
fn admin_provider_list_names_the_services_whose_certificate_changed() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "list");
    assert_eq!(body["certificate_changed"], serde_json::json!([]), "{body}");
}

/// The list only has the notes under the hash of the policy in force, sorted by name. If a file
/// does not load, the answer has no notes: only `state`, `detail` and `active_keyed`.
#[test]
fn admin_provider_list_names_only_the_notes_under_the_state_in_force() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let hash = state.active().checked.checked_policy().hash().to_owned();
    use crate::proxy::PinSeen;
    state
        .admin
        .note_pin("example-ai", (0, &hash), PinSeen::Mismatch);
    state
        .admin
        .note_pin("anthropic", (0, &hash), PinSeen::Mismatch);
    state
        .admin
        .note_pin("other", (0, "a-different-state"), PinSeen::Mismatch);
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "list");
    assert_eq!(
        body["certificate_changed"],
        serde_json::json!(["anthropic", "example-ai"]),
        "{body}"
    );

    let policy = state.admin.state_dir.join(crate::cli_util::POLICY_FILE);
    std::fs::write(&policy, "{not json").expect("fixture: a broken policy.json");
    let body = admin_ok_body(&admin_get(&state, "/admin/providers"), "list");
    let mut keys: Vec<&str> = body
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    assert_eq!(keys, ["active_keyed", "detail", "state"], "{body}");
}

/// `remove.possible` in the preview is the verdict of the plan. If the removing would leave a
/// provider in the config without an entry of its own while the policy is online, it is not
/// possible, and the core refuses it for the same files with the same step.
///
/// ⛔ FIXTURE TRAP: the second destination (`allow_foreign`) keeps the policy online after the
/// removing; without it the policy would go offline, and the new state would be consistent.
#[test]
fn admin_provider_preview_and_remove_agree_on_the_consistency_of_the_new_state() {
    let mut policy = s1_add_form_policy();
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_foreign".into(),
            host: "api.example.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![
            crate::config::anthropic_descriptor(),
            crate::config::tests::bearer_provider(),
        ],
    };
    let state = s4b_state(&policy, &config);
    let body = preview_of(&state, "anthropic");
    assert_eq!(body["state"], "complete", "{body}");
    assert_eq!(body["remove"]["possible"], false, "{body}");
    let bearer = set_lease(&state, S3_TOKEN);
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.json()["detail"],
        "consistency: provider 'openai' (api.openai.com:443) has no allowlist entry 'allow_openai'"
    );
}

/// If `add` would make the policy larger than its limit for reading, the files do not allow the
/// operation: 403 `ProviderOpRejected` with step and cause, EXACTLY one record
/// `PROXY_REQUEST_DENY`/`PROVIDER_OP_REJECTED` with the `action` `provider.add`, config and policy
/// as they were, and NO file of the secret store although a key came with the request, since the
/// plan fails BEFORE anything is written.
#[test]
fn admin_provider_add_books_a_policy_over_the_read_limit_as_a_rejection() {
    const KEY: &str = "sk-s4b-over-the-read-limit";
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let mut policy = s4b_init_form_policy();
    crate::test_support::fill_policy_to(&mut policy, limit - 16);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    };
    let state = s4b_state(&policy, &config);
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"anthropic","api_key":"{KEY}"}}"#).as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    let text = format!(
        "file too large: {} exceeds the read limit of {limit} bytes",
        crate::cli_util::POLICY_FILE
    );
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("denied"),
            Some("ProviderOpRejected"),
            Some(text.as_str())
        ),
        "{v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(
        !s4b_secret_file(&state).exists(),
        "no secret stored: the plan fails before the part that writes"
    );
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "EXACTLY one record");
    let last = audit.records().last().expect("the record of the rejection");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
            last.action.as_str(),
            last.detail.as_str(),
        ),
        (
            "PROXY_REQUEST_DENY",
            "deny",
            "PROVIDER_OP_REJECTED",
            "provider.add",
            text.as_str(),
        ),
    );
}

/// Checks how ONE of the fns answers a refused plan: the steps `PolicyRoundtrip`, `Consistency` and
/// `FileSize` give 403 `ProviderOpRejected` with EXACTLY one record, another step (`PolicyHash`)
/// gives 500 `ProviderOpFailed` without a record.
fn assert_plan_rejection_by_stage(
    action: &'static str,
    reject: impl Fn(&ProxyState, crate::cli_provider::RemoveStage, &str) -> ProxyResponse,
) {
    use crate::cli_provider::RemoveStage;
    let state = test_proxy_state();
    let records = |state: &ProxyState| state.audit.lock().unwrap().len();

    for (stage, cause, text) in [
        (
            RemoveStage::PolicyRoundtrip,
            "validation error: x",
            "policy roundtrip failed: validation error: x",
        ),
        (
            RemoveStage::Consistency,
            "provider 'x' (x.example:443) has no allowlist entry 'allow_x'",
            "consistency: provider 'x' (x.example:443) has no allowlist entry 'allow_x'",
        ),
        (
            RemoveStage::FileSize,
            "policy.json exceeds the read limit of 65536 bytes",
            "file too large: policy.json exceeds the read limit of 65536 bytes",
        ),
    ] {
        let before = records(&state);
        let resp = reject(&state, stage, cause);
        assert_eq!(resp.http_status(), 403, "{action} {stage:?}");
        let v: serde_json::Value =
            serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("ProviderOpRejected"), Some(text)),
            "{action} {stage:?}"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(
            audit.len(),
            before + 1,
            "{action} {stage:?}: EXACTLY one record"
        );
        let last = audit.records().last().expect("the record of the rejection");
        assert_eq!(
            (
                last.event_kind.as_str(),
                last.decision.as_str(),
                last.reason_code.as_str(),
                last.action.as_str(),
                last.detail.as_str(),
            ),
            (
                "PROXY_REQUEST_DENY",
                "deny",
                "PROVIDER_OP_REJECTED",
                action,
                text
            ),
            "{action} {stage:?}"
        );
    }

    let before = records(&state);
    let resp = reject(&state, RemoveStage::PolicyHash, "not computable");
    assert_eq!(resp.http_status(), 500, "{action}");
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("error"),
            Some("ProviderOpFailed"),
            Some("policy hash failed: not computable")
        ),
        "{action}"
    );
    assert_eq!(records(&state), before, "{action}: no record");
}

/// A refused plan is answered by its step, for `remove` as for `add`. If the planned state would
/// break a rule of the loading or of consistency, or be larger than the limit for reading a file,
/// the files do not allow the operation (403 and a record). If it cannot be serialized or hashed,
/// that is a failure (500 without a record).
#[test]
fn plan_rejections_book_the_load_rule_consistency_and_file_size_stages() {
    use crate::cli_provider::{AddPlanRejected, AddRejected, RemoveRejected};
    assert_plan_rejection_by_stage("provider.remove", |state, stage, detail| {
        secret_routes::reject_remove(
            state,
            "uid:7",
            "provider.remove",
            &RemoveRejected::Invalid {
                stage,
                detail: detail.to_string(),
            },
        )
    });
    assert_plan_rejection_by_stage("provider.add", |state, stage, detail| {
        secret_routes::reject_add(
            state,
            "uid:7",
            "provider.add",
            &AddRejected::Plan(AddPlanRejected::Invalid {
                stage,
                detail: detail.to_string(),
            }),
        )
    });
}
