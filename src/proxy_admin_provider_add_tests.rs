//! `POST /admin/providers/add` as module tests: with a session a provider goes into config, policy
//! and secret store, from the template, the config or the block in the body. The rules for name,
//! block and key refuse before any file, and nothing repeats a broken body.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod provider_add`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- Adding a provider over the socket --
//
// ⛔ `add` does NOT start from the same policy as `remove`, so the fixture is another one: `remove`
// needs a policy that HAS the provider and `add` one that does NOT have it. `add` also needs an
// active role binding for the own uid (see `s4b_init_form_policy`).

/// The gate of the session at `POST /admin/providers/add`: a lease, a bearer and the right token
/// are needed. If one of them is missing, the answer is 403 `SessionRequired` with exactly one
/// record `SESSION_REQUIRED` and the `action` `provider.add`.
///
/// ⛔ Unlike at `remove` the body has a SECRET here. So the cell also checks that the key does not
/// reach the secret store: a request that is refused and stores the key all the same would be a
/// silent success.
#[test]
fn admin_provider_add_requires_a_session() {
    let good_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes(S3_TOKEN).to_hex().as_str()
    );
    let bad_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes([0x43u8; 32]).to_hex().as_str()
    );
    type Case<'a> = (&'a str, Option<[u8; 32]>, Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        ("no bearer, no lease", None, None),
        ("bearer without lease", None, Some(&good_bearer)),
        ("lease without bearer", Some(S3_TOKEN), None),
        ("wrong token", Some(S3_TOKEN), Some(&bad_bearer)),
    ];
    for (name, lease, bearer) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let before = state.audit.lock().unwrap().len();
        let files_before = s4_files(&state);
        if let Some(token) = lease {
            set_lease(&state, token);
        }
        let headers: Vec<(&str, &str)> = bearer
            .map(|b| vec![("Authorization", b)])
            .unwrap_or_default();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &headers,
            br#"{"name":"anthropic","api_key":"sk-s4b-gate"}"#,
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{name}: {v}");
        assert_eq!(v["reason_code"], "SessionRequired", "{name}: {v}");
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{name}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{name}");
        assert_eq!(last.reason_code, "SESSION_REQUIRED", "{name}");
        assert_eq!(last.action, "provider.add", "{name}");
        drop(audit);
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: the gate holds BEFORE any file"
        );
        assert!(
            !s4b_secret_file(&state).exists(),
            "{name}: the gate holds BEFORE the secret: the store must never have seen the key"
        );
    }
}

/// `POST /admin/providers/add` writes the provider into BOTH files, stores its secret and saves the
/// anchor.
///
/// ⛔ The cell looks at FIVE PLACES: the files, the chain on disk, the exact number of new records
/// and the policy IN FORCE, which stays as it is, all as at `remove`, and the key: a SECOND store
/// can read it, and it is the value that was sent. That there is an entry would not show that the
/// value is right.
#[test]
fn admin_provider_add_adds_the_provider_and_persists_the_record() {
    const SENT_KEY: &str = "sk-s4b-fixture-value";
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let active_before = state.active().checked.checked_policy().hash().to_owned();
    let before = state.audit.lock().unwrap().len();

    // The fixture checks itself: the provider is REALLY not there yet. Otherwise the cell would
    // check an entry that had been there before.
    assert!(
        crate::config::find_provider(&s4_config(&state), "anthropic").is_none(),
        "fixture: the provider must NOT be in the config before"
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"anthropic","api_key":"{SENT_KEY}"}}"#).as_bytes(),
    );
    let body = admin_ok_body(&resp, "add");
    assert_eq!(body["provider"], "added", "{body}");
    assert_eq!(body["reload_required"], true, "{body}");

    // Both files, each read by ITS loader.
    let (_, policy_json) = s4_files(&state);
    let config = s4_config(&state);
    let descriptor = crate::config::find_provider(&config, "anthropic")
        .expect("the provider is now in the config");
    assert_eq!(
        descriptor,
        &crate::config::anthropic_descriptor(),
        "the template is taken over UNCHANGED"
    );
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    // ⛔ EXACTLY these entries are added and the other one STAYS; a check that the list contains
    // `cap_ai_anthropic` would also pass if the list had been written anew.
    assert_eq!(
        policy
            .capabilities
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        vec!["cap_bind", "cap_ai_anthropic", "cap_egress_anthropic"],
        "the two capabilities come AFTER the foreign one, and that one stays"
    );
    assert_eq!(
        policy
            .network
            .allowlist
            .iter()
            .map(|a| (a.id.as_str(), a.host.as_str(), a.port))
            .collect::<Vec<_>>(),
        vec![("allow_anthropic", "api.anthropic.com", 443u16)],
        "exactly ONE target, with the port of the template"
    );
    assert!(
        !policy.network.offline_mode,
        "the first target is there ⟹ the policy goes online"
    );
    assert!(
        policy.network.transport.is_some(),
        "an online policy has transport values"
    );
    assert_eq!(
        policy.roles[0].capability_refs,
        vec![
            "cap_bind".to_string(),
            "cap_ai_anthropic".to_string(),
            "cap_egress_anthropic".to_string()
        ],
        "the role of the OWN uid gets both refs, the foreign one stays"
    );
    assert_eq!(
        body["policy_hash"],
        crate::policy::policy_hash(&policy_json).expect("hash of the written file"),
        "the answer names the hash OF THE FILE"
    );

    // The chain on DISK.
    let disk = s3_chain_on_disk(&state);
    let updates: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_UPDATED")
        .collect();
    assert_eq!(updates.len(), 1, "exactly one anchor on the disk");
    assert_eq!(updates[0].action, "gateway.add");
    assert_eq!(updates[0].reason_code, "SESSION_UPDATE");
    assert_eq!(updates[0].subject_id, format!("uid:{}", own_uid()));
    assert_eq!(
        updates[0].policy_hash,
        body["policy_hash"].as_str().unwrap()
    );
    let writes: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_WRITE")
        .collect();
    assert_eq!(
        writes.len(),
        1,
        "exactly one write to the store on the disk"
    );
    assert_eq!(
        writes[0].resource_ref, "anthropic-api-key",
        "what is stored is THE secret of this provider, not just any"
    );

    // In memory EXACTLY two records more: the anchor and the stored key.
    assert_eq!(state.audit.lock().unwrap().len(), before + 2);

    // The policy in force is UNCHANGED (`POLICY_SPEC` §3.3).
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        active_before,
        "entering it does not put it in force: for that the way is still `reload`"
    );

    // The key is there AND it is the one that was sent.
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key").expect("the key is readable"),
        SENT_KEY,
        "the stored value is the one that was sent"
    );
}

/// The longest valid name of a provider (64 characters) WITH a header for a key, and a key: the
/// name of its secret has 72 bytes, and the store MUST accept it. The limit of the store for names
/// is tied to the rule for providers (`SECRET_STORE_SPEC` §9.4 and §9.6).
///
/// The fixture checks itself: the name passes the rule for providers, or the cell would check a
/// case that cannot happen.
#[test]
fn admin_provider_add_accepts_the_longest_provider_name_with_a_key() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let name = "a".repeat(64);
    crate::config::ProviderName::parse(&name)
        .expect("FIXTURE CHECKS ITSELF: 64 characters are the longest name allowed for a provider");
    let body_bytes = format!(
        r#"{{"name":"{name}","api_key":"sk-longest-name","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "x-api-key")
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
    );
    let body = admin_ok_body(&resp, "add with the longest provider name");
    assert_eq!(body["provider"], "added", "{body}");
    assert_eq!(body["warnings"], serde_json::json!([]), "{body}");
    assert!(
        crate::config::find_provider(&s4_config(&state), &name).is_some(),
        "the config has the provider"
    );
    let secret_name = format!("{name}-api-key");
    assert_eq!(secret_name.len(), 72, "64 + `-api-key`");
    assert_eq!(
        s3_read_back(&state, &secret_name).expect("the key is stored under the name of 72 bytes"),
        "sk-longest-name"
    );
}

/// If the provider is in the CONFIG already but nowhere in the policy (`config_only`), `add` does
/// NOT touch the config. Only the policy gets new entries, and the one for the destination takes it
/// from the config.
///
/// ⛔ The port in the config is 8443 on purpose. With 443, the default for HTTPS, the cell would
/// also pass if the port of the config were dropped.
#[test]
fn admin_provider_add_activates_a_config_only_provider_without_touching_the_config() {
    let mut config = test_config();
    config.providers[0].port = 8443;
    let state = s4b_state(&s4b_init_form_policy(), &config);
    let bearer = set_lease(&state, S3_TOKEN);
    let (config_before, _) = s4_files(&state);

    // The fixture checks itself: the provider is in the config and not in the
    // policy.
    assert!(
        crate::config::find_provider(&s4_config(&state), "anthropic").is_some(),
        "fixture: the provider MUST be in the config before"
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-config-only"}"#,
    );
    let body = admin_ok_body(&resp, "add config_only");
    assert_eq!(body["provider"], "added", "{body}");

    let (config_after, policy_json) = s4_files(&state);
    assert_eq!(
        config_after, config_before,
        "the config is NOT written anew: it has the provider already"
    );
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert!(
        policy
            .capabilities
            .iter()
            .any(|c| c.id == "cap_ai_anthropic"),
        "the policy grows by the capabilities"
    );
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == "allow_anthropic")
        .expect("the policy has the own entry");
    assert_eq!(
        (entry.host.as_str(), entry.port),
        ("api.anthropic.com", 8443),
        "the own entry takes over the target of the config"
    );
}

/// An unknown provider WITHOUT a description. At the terminal a dialog asks for it, and at the
/// socket there is none: 400, and the message MUST say that the description is missing, or the
/// operator would look for the error in the name.
#[test]
fn admin_provider_add_rejects_an_unknown_provider_without_a_descriptor() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"example","api_key":"sk-s4b-nodesc"}"#,
    );
    assert_eq!(
        resp.status,
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "InvalidRequest", "{v}");
    assert_eq!(
        v["detail"], "unknown provider - a descriptor is required",
        "the message MUST name the missing description, otherwise the operator looks at the name: \
         {v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(!s4b_secret_file(&state).exists(), "and no secret stored");
}

/// The description in the body makes the provider as the dialog would: its host and port are in the
/// config, and the port in the allowlist is the one that was SENT and not 443.
///
/// ⛔ The port is 8443 on purpose. With 443, the default, the cell would also pass if the port that
/// was sent were dropped.
#[test]
fn admin_provider_add_builds_a_custom_provider_from_the_body() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let body_bytes = format!(
        r#"{{"name":"example","api_key":"sk-s4b-custom","custom":{}}}"#,
        s4b_custom_block("api.example.com", 8443, "x-api-key")
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
    );
    let body = admin_ok_body(&resp, "add custom");
    assert_eq!(body["provider"], "added", "{body}");

    let descriptor = s4_config(&state)
        .providers
        .iter()
        .find(|p| p.name == "example")
        .cloned()
        .expect("the provider is in the config");
    assert_eq!(
        (descriptor.host.as_str(), descriptor.port),
        ("api.example.com", 8443),
        "the descriptor has the host and the port of the block"
    );
    assert_eq!(descriptor.meta.content_type, "application/json", "fest");
    assert_eq!(descriptor.meta.auth_header_name, "x-api-key");

    let (_, policy_json) = s4_files(&state);
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert_eq!(
        policy.network.allowlist[0].port, 8443,
        "the port that was SENT is in the target, not the default"
    );
}

/// A description for a provider that has a template or is in the config already: 400, and the
/// message says that it must not be sent. With two descriptions of the same provider the core would
/// have to guess which one holds.
#[test]
fn admin_provider_add_rejects_a_descriptor_next_to_a_template_or_config_entry() {
    let cases: [(&str, GatewayConfig); 2] = [
        ("template", s4b_no_provider_config()),
        ("config entry", test_config()),
    ];
    for (name, config) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &config);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let body_bytes = format!(
            r#"{{"name":"anthropic","api_key":"sk-s4b-dup","custom":{}}}"#,
            s4b_custom_block("api.anthropic.com", 443, "x-api-key")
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
            400,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{name}");
        assert_eq!(
            v["detail"], "provider is known here - a descriptor must not be supplied",
            "{name}: the message names the block as too much"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: config and policy are byte-identical"
        );
    }
}

/// The key belongs to the provider in BOTH directions. If a header needs it and it is missing: 400.
/// If none needs it and it is sent: 400 too, and it is NOT silently dropped, or the operator would
/// think that the secret was stored.
///
/// Each direction names its reason and gives exactly one record. Each of the two cases differs from
/// one that succeeds in the key alone.
#[test]
fn admin_provider_add_couples_the_key_to_the_provider_in_both_directions() {
    // A header needs the key, and it is missing.
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let records_before = state.audit.lock().unwrap().len();
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":null}"#,
    );
    assert_eq!(
        resp.status,
        400,
        "the key is missing: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InvalidRequest");
    assert_eq!(resp.json()["detail"], "this provider needs an api key");
    {
        let audit = state.audit.lock().unwrap();
        assert_eq!(
            audit.len(),
            records_before + 1,
            "the key is missing: EXACTLY one record"
        );
        let last = audit.records().last().expect("one record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
        assert_eq!(last.reason_code, "INVALID_JSON");
        assert_eq!(last.action, "provider.add");
    }
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );

    // No header needs a key, and one is sent.
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let records_before = state.audit.lock().unwrap().len();
    let body_bytes = format!(
        r#"{{"name":"example","api_key":"sk-s4b-unwanted","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "")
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
        400,
        "the key is too much: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InvalidRequest");
    assert_eq!(
        resp.json()["detail"],
        "this provider takes no api key - none must be supplied"
    );
    {
        let audit = state.audit.lock().unwrap();
        assert_eq!(
            audit.len(),
            records_before + 1,
            "the key is too much: EXACTLY one record"
        );
        let last = audit.records().last().expect("one record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
        assert_eq!(last.reason_code, "INVALID_JSON");
        assert_eq!(last.action, "provider.add");
    }
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(
        !s4b_secret_file(&state).exists(),
        "a key that is too much is NOT stored and not dropped in silence: it is rejected"
    );
}

/// If the files do not allow the adding, since the provider is there in full or in part, that is a
/// REFUSED OPERATION (403 and a record). An invalid name is an INVALID REQUEST (400, BEFORE any
/// file and any lock).
#[test]
fn admin_provider_add_rejects_existing_partial_and_invalid_names() {
    // The name of the case, the policy, the body, then status, code and detail of the answer and
    // the reason in the record.
    //
    // ⛔ The DETAIL matters: the policies bind another subject, so if the state of the provider were
    // not checked, the same request would fail at the role binding, with the same status and code.
    type Case<'a> = (
        &'a str,
        crate::policy_schema::Policy,
        &'a [u8],
        u16,
        &'a str,
        &'a str,
        &'a str,
    );
    let cases: [Case<'_>; 3] = [
        (
            "complete",
            s1_add_form_policy(),
            br#"{"name":"anthropic","api_key":"sk-x"}"#,
            403,
            "ProviderOpRejected",
            "provider is already fully configured",
            "PROVIDER_OP_REJECTED",
        ),
        (
            "partial",
            s4_partial_policy(),
            br#"{"name":"anthropic","api_key":"sk-x"}"#,
            403,
            "ProviderOpRejected",
            "provider is partially configured in policy",
            "PROVIDER_OP_REJECTED",
        ),
        (
            "invalid name",
            s4b_init_form_policy(),
            br#"{"name":"../escape","api_key":"sk-x"}"#,
            400,
            "InvalidRequest",
            "invalid provider name",
            "INVALID_JSON",
        ),
    ];
    for (name, policy, body, want_status, want_code, want_detail, want_reason) in cases {
        let state = s4b_state(&policy, &test_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let records_before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body,
        );
        assert_eq!(
            resp.status,
            want_status,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], want_code, "{name}");
        assert_eq!(
            v["detail"], want_detail,
            "{name}: the exact words of the reason"
        );
        {
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                records_before + 1,
                "{name}: EXACTLY one record"
            );
            let last = audit.records().last().expect("one record");
            assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{name}");
            assert_eq!(last.reason_code, want_reason, "{name}");
            assert_eq!(last.action, "provider.add", "{name}");
        }
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: config and policy are byte-identical"
        );
        assert!(
            !s4b_secret_file(&state).exists(),
            "{name}: and no secret stored"
        );
    }
}

/// Unknown fields are refused at BOTH levels, in the body and in `custom` inside it. Otherwise a
/// field that the route does not know would be dropped silently, although whoever sent it relies on
/// it.
///
/// ⛔ FIXTURE TRAP: the inner case has ALL EIGHT required fields too. Without one of them it would
/// be refused for the missing field and not for the unknown one, and the cell would show nothing.
#[test]
fn admin_provider_add_rejects_unknown_fields_on_both_levels() {
    let inner_with_all_required = format!(
        r#"{{"name":"example","api_key":"sk-s4b-unknown","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "x-api-key").replace(
            r#""model_field_name":"model""#,
            r#""model_field_name":"model","bogus":1"#
        )
    );
    let cases: [(&str, String); 2] = [
        (
            "the outer level",
            r#"{"name":"anthropic","api_key":"sk-s4b-unknown","bogus":1}"#.to_string(),
        ),
        ("the inner level", inner_with_all_required),
    ];
    for (name, body) in cases {
        // The fixture checks itself: the inner case has nine fields, the eight required ones PLUS
        // the unknown one.
        if name == "the inner level" {
            let v: serde_json::Value =
                serde_json::from_str(&body).expect("fixture: the case is valid JSON");
            assert_eq!(
                v["custom"].as_object().map(serde_json::Map::len),
                Some(9),
                "fixture: eight required fields PLUS the foreign one"
            );
        }
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            400,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], "InvalidRequest", "{name}");
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: config and policy are byte-identical"
        );
    }
}

/// The key in the body reaches neither the answer nor a record (I-8).
///
/// ⛔ At `remove` the body has a NAME, at `add` a KEY. If an error put bytes of the body into the
/// answer or into a record, the key would be in a file that is not made for it. And a chain cannot
/// be changed: a secret in it stays in it.
///
/// Here the key is in a BROKEN body, since there a message of serde that is passed on could repeat
/// the value. The cell checks the answer AND the fields of every record.
#[test]
fn admin_provider_add_never_echoes_the_request_body() {
    const MARKER: &str = "sk-MUST-NOT-LEAK-4711";
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    // Cut off after the key: up to there it is valid JSON, and then there is a syntax error, where
    // parsers like to show the context.
    let broken = format!(r#"{{"name":"anthropic","api_key":"{MARKER}","#);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        broken.as_bytes(),
    );
    // The status first: an answer that does not know the route never has the key either, and the
    // cell would pass without showing anything.
    assert_eq!(
        resp.status,
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let answer = String::from_utf8_lossy(&resp.body).to_string();
    assert!(
        !answer.contains(MARKER),
        "the answer echoes the key: {answer}"
    );
    let audit = state.audit.lock().unwrap();
    for record in audit.records() {
        for (field, value) in [
            ("event_kind", record.event_kind.as_str()),
            ("action", record.action.as_str()),
            ("reason_code", record.reason_code.as_str()),
            ("subject_id", record.subject_id.as_str()),
            ("detail", record.detail.as_str()),
            ("resource_ref", record.resource_ref.as_str()),
            ("provider", record.provider.as_str()),
            ("policy_hash", record.policy_hash.as_str()),
        ] {
            assert!(
                !value.contains(MARKER),
                "the key is in the field {field} of the record: {value}"
            );
        }
    }
}

/// A key that is not ASCII. A string in JSON is UTF-8, so what refuses it is the rule for values of
/// the secret store (`secret_store::validate_secret_value`, `SECRET_STORE_SPEC` §9.4b), and that
/// MUST come BEFORE any lock is taken and any backup is made.
#[test]
fn admin_provider_add_rejects_a_non_ascii_key_before_any_file() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        "{\"name\":\"anthropic\",\"api_key\":\"sk-z\u{00fc}rich-key\"}".as_bytes(),
    );
    assert_eq!(
        resp.status,
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InvalidRequest");
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(!s4b_secret_file(&state).exists(), "and no secret stored");
}

/// The LENGTH of the key is checked BEFORE any lock is taken and any file is made too: 4096 bytes
/// are stored, and 4097 are an invalid request (400 with exactly one denial) and no failure that
/// must be undone.
///
/// ⛔ The limit is a LITERAL here and not the constant of the program, as in
/// `secret_value_over_the_limit_is_rejected_on_write`.
#[test]
fn admin_provider_add_rejects_an_overlong_key_before_any_file_and_accepts_the_limit() {
    // One byte above the limit: 400 and one denial, no file changes, and there is no secret.
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let over = format!(r#"{{"name":"anthropic","api_key":"{}"}}"#, "k".repeat(4097));

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        over.as_bytes(),
    );
    assert_eq!(
        resp.status,
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "InvalidRequest", "{v}");
    assert_eq!(
        v["detail"], "invalid secret value: too long: 4097 > 4096",
        "the message names length and limit, never the value: {v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(!s4b_secret_file(&state).exists(), "and no secret stored");
    {
        let audit = state.audit.lock().unwrap();
        assert_eq!(
            audit.len(),
            before + 1,
            "EXACTLY one deny record: no reject of the store, no rollback"
        );
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
        assert_eq!(last.reason_code, "INVALID_JSON");
        assert_eq!(last.action, "provider.add");
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "PROVIDER_ROLLBACK"),
            "a bad request does not reach the core that writes"
        );
    }

    // Exactly at the limit: added, and the whole key is stored.
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let at_limit = "k".repeat(4096);
    let body_bytes = format!(r#"{{"name":"anthropic","api_key":"{at_limit}"}}"#);
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
    );
    let body = admin_ok_body(&resp, "add with a key exactly at the limit");
    assert_eq!(body["provider"], "added", "{body}");
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key").expect("the key is in the store"),
        at_limit,
        "a value exactly at the limit is entered unchanged"
    );
}

/// If the host in the description is invalid, the message names the rule and never the value: for a
/// wrong character, an empty host, and 254 characters, one above the limit. No file changes, and
/// each gives exactly one record with the message of the answer.
#[test]
fn admin_provider_add_names_the_host_rule_for_an_invalid_custom_host() {
    let too_long = "a".repeat(254);
    let cases: [(&str, &str, &str); 3] = [
        (
            "a space in the host",
            "bad host",
            "descriptor: config validation: provider 'example': hostname invalid: labels of \
             a-z, A-Z, 0-9 and '-' (1-63 characters, no '-' at either end), joined by '.', \
             at most 253 characters, the last label not a number: not only digits unless the \
             host is an IPv4 address in dotted decimal without leading zeros, and not '0x' or \
             '0X' alone or followed by hex digits; use Punycode for IDN",
        ),
        (
            "an empty host",
            "",
            "descriptor: config validation: provider 'example': hostname empty",
        ),
        (
            "254 characters",
            too_long.as_str(),
            "descriptor: config validation: provider 'example': hostname too long: 254 > 253",
        ),
    ];
    for (what, host, expected) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let body_bytes = format!(
            r#"{{"name":"example","api_key":"sk-s4b-host","custom":{}}}"#,
            s4b_custom_block(host, 443, "x-api-key")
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
            400,
            "{what}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{what}: {v}");
        assert_eq!(
            v["detail"], expected,
            "{what}: the message names the rule of the host, not the address that was built: {v}"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{what}: config and policy are byte-identical"
        );
        assert!(
            !s4b_secret_file(&state).exists(),
            "{what}: and no secret stored"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{what}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.reason_code, "INVALID_JSON", "{what}");
        assert_eq!(last.action, "provider.add", "{what}");
        assert_eq!(
            last.detail, expected,
            "{what}: the record has the message of the answer"
        );
    }
}

/// The port 0 in the description breaks the rule for ports (`config::validate_port`, called by
/// `config::validate_descriptor`), and the message names it. No file changes, there is no secret,
/// and there is exactly one record with the message of the answer.
///
/// ⛔ LIMIT: the cell ONLY checks the invalid 0. The valid ports are in
/// `config::tests::validate_port_bounds` (1 and 65535) and in
/// `admin_provider_add_builds_a_custom_provider_from_the_body` (8443).
#[test]
fn admin_provider_add_rejects_port_zero_at_the_descriptor_rule() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let body_bytes = format!(
        r#"{{"name":"example","api_key":"sk-s4b-port","custom":{}}}"#,
        s4b_custom_block("api.example.com", 0, "x-api-key")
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
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "InvalidRequest", "{v}");
    assert_eq!(
        v["detail"],
        "descriptor: config validation: provider 'example': port must be a number from 1 to 65535",
        "the message names the rule of the port: {v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(!s4b_secret_file(&state).exists(), "no secret stored");
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "exactly one deny record");
    let last = audit.records().last().expect("deny record");
    assert_eq!(last.reason_code, "INVALID_JSON");
    assert_eq!(last.action, "provider.add");
    assert_eq!(
        last.detail,
        "descriptor: config validation: provider 'example': port must be a number from 1 to 65535",
        "the record has the message of the answer"
    );
}

/// While the policy only allows public destinations, `POST /admin/providers/add` refuses a
/// described provider whose host is not public by its form: 403 `NonPublicIp` with a message that
/// names the destination and the rule, exactly one record with that message, no change of a file,
/// no secret and no anchor.
#[test]
fn admin_provider_add_refuses_a_custom_host_not_public_by_its_form() {
    let policy = s4b_init_form_policy();
    assert!(
        !policy.network.allow_non_public_ips,
        "fixture: only public targets"
    );
    for host in ["localhost", "10.0.0.1"] {
        let state = s4b_state(&policy, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let body_bytes = format!(
            r#"{{"name":"example","api_key":"sk-s4b-host","custom":{}}}"#,
            s4b_custom_block(host, 443, "x-api-key")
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
            "{host}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let detail = format!(
            "target {host}:443 is not public - the policy allows only public targets \
             (allow_non_public_ips)"
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("NonPublicIp"), Some(detail.as_str())),
            "{host}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "NON_PUBLIC_IP".to_string(),
                "provider.add".to_string(),
                detail.clone(),
            ]],
            "{host}"
        );
        assert_eq!(s4_files(&state), files_before, "{host}: no file");
        assert!(!s4b_secret_file(&state).exists(), "{host}: no secret");
        assert!(!door_anchor_in_memory(&state), "{host}: no anchor");
    }
}

/// While someone else holds `gateway.lock`, the route answers 409 instead of waiting.
///
/// ⛔ The request runs in a thread with a deadline: a handler that waited for the lock would never
/// answer, so without the deadline the cell would hang instead of failing.
#[test]
fn admin_provider_add_is_409_while_the_lock_is_held() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let before = state.audit.lock().unwrap().len();
    let files_before = s4_files(&state);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(s4_lock_path(&state))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_state = Arc::clone(&state);
    let worker_bearer = bearer.clone();
    let handle = std::thread::spawn(move || {
        let resp = s3_request(
            &worker_state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &worker_bearer)],
            br#"{"name":"anthropic","api_key":"sk-s4b-busy"}"#,
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the handler WAITS for the lock held by another instead of answering 409");
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "exactly one deny record");
    let last = audit.records().last().expect("deny record");
    assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
    assert_eq!(last.reason_code, "GATEWAY_LOCK_HELD");
    assert_eq!(last.detail, "gateway lock held by another operation");
    assert_eq!(last.action, "provider.add");
    drop(audit);
    assert_eq!(s4_files(&state), files_before, "no file touched");
    assert!(
        !s4b_secret_file(&state).exists(),
        "and the key does not reach the store"
    );
    drop(held);
}

/// If the chain on DISK is broken, the merge fails, the route answers 503, and it touches NEITHER
/// of the two files. The cause is in one line at the output of the daemon.
#[test]
fn admin_provider_add_fails_closed_when_the_chain_is_not_mergeable() {
    let (state, seen) = state_seeing_each_line(|| {
        Arc::try_unwrap(s4b_state(
            &s4b_init_form_policy(),
            &s4b_no_provider_config(),
        ))
        .ok()
        .expect("fixture: the state has one owner")
    });
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-broken-chain"}"#,
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(
        s4_files(&state),
        files_before,
        "a chain that cannot be merged must change no file"
    );
    assert!(
        !s4b_secret_file(&state).exists(),
        "and it must not store a secret at all: the first part comes BEFORE the part that writes"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
    // The OPERATION has done nothing: there is no anchor (`POLICY_UPDATED`) and no stored key
    // (`SECRET_STORE_WRITE`).
    //
    // The ONE record there is does NOT come from the handler but from the save at the end of the
    // connection (`proxy_booking.rs::persist_audit`, after EVERY request): `GATEWAY_AUDIT_FAILURE`.
    // That save finds the same broken file and triggers stage 4 of I-3, so the daemon stops.
    //
    // The cell does not check the stop, since it does not depend on what this handler
    // does.
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .skip(before)
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        vec!["GATEWAY_AUDIT_FAILURE"],
        "the route rejects without anchoring and without storing: the only growth is the note of \
         the failure from the save at the end of the connection"
    );
}
