//! `POST /admin/policy/setting` as module tests: each setting only writes its own fields and
//! anchors them, and what the route does not accept changes no file.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod policy_setting`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- Settings of the policy in the daemon --
//
// The requests are literal HTTP, and the cells look at the disk. Each builds the policy it expects
// by itself and not with the code of the program. The hash that was shown is that of the file on
// disk, which `GET /admin/policy` gives as `file.hash`.

/// The body of `POST /admin/policy/setting`: the hash that was shown, and the
/// setting.
fn setting_body(hash: &str, setting: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "policy_hash": hash, "setting": setting }))
        .expect("fixture: the body serializes")
}

/// The hash of the policy on disk, which is what a client shows.
fn shown_hash(state: &Arc<ProxyState>) -> String {
    crate::policy::policy_hash(&s4_files(state).1).expect("fixture: the file hashes")
}

/// A change to a policy of the cells.
type PolicyEdit = fn(&mut crate::policy_schema::Policy);

/// For each switch `POST /admin/policy/setting` writes exactly its field: the policy on disk is,
/// byte for byte, the old one with the new value, also if that was the value already. The config
/// does not change, and the anchor names the setting and its value as a change by the session.
///
/// Anchored does not mean in force (`POLICY_SPEC` §3.3): the policy in force stays, and the answer
/// says `reload_required`.
///
/// The hash that was shown may be in upper or lower case.
#[test]
fn admin_policy_setting_writes_each_switch_and_anchors_it_as_a_session_update() {
    type Case = (
        &'static str,
        PolicyEdit,
        serde_json::Value,
        PolicyEdit,
        &'static str,
        bool,
    );
    let lan: PolicyEdit = |p| p.network.allow_non_public_ips = true;
    let pins: PolicyEdit = |p| p.network.require_cert_fingerprints = true;
    let strict: PolicyEdit = |p| p.audit.cap_regime = "stop".into();
    let none: PolicyEdit = |_| {};
    let cases: [Case; 7] = [
        (
            "allow_non_public_ips",
            none,
            serde_json::json!({ "allow_non_public_ips": true }),
            lan,
            "allow_non_public_ips=true",
            false,
        ),
        (
            "allow_non_public_ips",
            lan,
            serde_json::json!({ "allow_non_public_ips": false }),
            none,
            "allow_non_public_ips=false",
            false,
        ),
        (
            "require_cert_fingerprints",
            none,
            serde_json::json!({ "require_cert_fingerprints": true }),
            pins,
            "require_cert_fingerprints=true",
            false,
        ),
        (
            "require_cert_fingerprints",
            pins,
            serde_json::json!({ "require_cert_fingerprints": false }),
            none,
            "require_cert_fingerprints=false",
            false,
        ),
        (
            "cap_regime",
            none,
            serde_json::json!({ "cap_regime": "stop" }),
            strict,
            "cap_regime=stop",
            true,
        ),
        (
            "cap_regime",
            strict,
            serde_json::json!({ "cap_regime": "rotate" }),
            none,
            "cap_regime=rotate",
            false,
        ),
        (
            "cap_regime",
            none,
            serde_json::json!({ "cap_regime": "rotate" }),
            none,
            "cap_regime=rotate",
            false,
        ),
    ];
    for (name, start, setting, end, detail, upper) in cases {
        let mut policy = s4b_init_form_policy();
        start(&mut policy);
        let state = s4b_state(&policy, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let (config_before, _) = s4_files(&state);
        let active_before = state.active().checked.checked_policy().hash().to_owned();
        let before = state.audit.lock().unwrap().len();
        let shown = shown_hash(&state);
        let shown = if upper {
            shown.to_ascii_uppercase()
        } else {
            shown
        };

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(&shown, setting),
        );
        let body = admin_ok_body(&resp, detail);

        let (config_after, policy_json) = s4_files(&state);
        let mut expected = s4b_init_form_policy();
        end(&mut expected);
        assert_eq!(
            policy_json,
            s1_policy_bytes(&expected),
            "{detail}: exactly the field of the setting"
        );
        assert_eq!(
            config_after, config_before,
            "{detail}: the config stays byte-identical"
        );
        let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
        assert_eq!(
            body,
            serde_json::json!({
                "setting": name,
                "policy_hash": file_hash.as_str(),
                "reload_required": true,
                "warnings": [],
            }),
            "{detail}"
        );
        assert_eq!(
            anchors_on_disk(&state),
            [[
                "gateway.policy".to_string(),
                detail.to_string(),
                "SESSION_UPDATE".to_string(),
                name.to_string(),
                format!("uid:{}", own_uid()),
                file_hash,
            ]],
            "{detail}: exactly one anchor, and it names setting, value and file"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before + 1,
            "{detail}: the delta is the anchor"
        );
        assert_eq!(
            state.active().checked.checked_policy().hash(),
            active_before,
            "{detail}: anchoring does not put it in force"
        );
    }
}

/// The limits of the tunnels go into the capability `cap_tunnel_proxy`: sent is
/// `max_payload_bytes`, from the tool to the destination, received is `max_output_bytes`, and the
/// calls are `max_calls_per_minute`. The limit for the runtime and the config stay, and the anchor
/// names all three values. The bytes 1 and `u64::MAX` are valid, and the calls 1 and `u32::MAX`.
#[test]
fn admin_policy_setting_writes_the_tunnel_limits_into_the_tunnel_right() {
    for (sent, received, calls) in [
        (1_048_576_u64, 2_097_152_u64, 1_u64),
        (1, u64::MAX, u64::from(u32::MAX)),
    ] {
        let mut allowed = s4b_init_form_policy();
        with_tunnel_target(&mut allowed, "api.example.com", 443);
        let state = s4b_state(&allowed, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let (config_before, _) = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let detail = format!("tunnel_limits=sent:{sent},received:{received},per_minute:{calls}");

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(
                &shown_hash(&state),
                serde_json::json!({
                    "tunnel_limits": {
                        "sent_bytes": sent,
                        "received_bytes": received,
                        "calls_per_minute": calls,
                    }
                }),
            ),
        );
        let body = admin_ok_body(&resp, &detail);

        let (config_after, policy_json) = s4_files(&state);
        let mut expected = allowed.clone();
        let right = expected
            .capabilities
            .iter_mut()
            .find(|c| c.id == "cap_tunnel_proxy")
            .expect("fixture: the tunnel right");
        right.limits.max_payload_bytes = Some(sent);
        right.limits.max_output_bytes = Some(received);
        right.limits.max_calls_per_minute = calls;
        assert_eq!(
            policy_json,
            s1_policy_bytes(&expected),
            "{detail}: only the three limits"
        );
        assert_eq!(
            config_after, config_before,
            "{detail}: the config stays byte-identical"
        );
        let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
        assert_eq!(
            body,
            serde_json::json!({
                "setting": "tunnel_limits",
                "policy_hash": file_hash.as_str(),
                "reload_required": true,
                "warnings": [],
            }),
            "{detail}"
        );
        assert_eq!(
            anchors_on_disk(&state),
            [[
                "gateway.policy".to_string(),
                detail.clone(),
                "SESSION_UPDATE".to_string(),
                "tunnel_limits".to_string(),
                format!("uid:{}", own_uid()),
                file_hash,
            ]],
            "{detail}: exactly one anchor"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before + 1,
            "{detail}: the delta is the anchor"
        );
    }
}

/// The limits and models of a provider go into its capability `cap_ai_<name>`: the request is
/// `max_payload_bytes`, the answer `max_output_bytes`, the runtime `max_runtime_ms`, and the models
/// are `scope.models`. The calls are `max_calls_per_minute` of it and of `cap_egress_<name>`, which
/// changes in nothing else. The config stays, and the anchor names the provider.
///
/// The runtime 0 (no limit, `POLICY_SPEC` §4.6) and the highest number for every other limit are
/// valid.
#[test]
fn admin_policy_setting_writes_the_limits_and_models_of_a_provider() {
    type CapEdit = fn(&mut crate::policy_schema::Capability);
    let cases: [(&str, serde_json::Value, CapEdit, Option<u64>); 3] = [
        (
            "provider_limits",
            serde_json::json!({ "provider_limits": {
                "provider": "anthropic",
                "request_bytes": 2_097_152,
                "response_bytes": 4_194_304,
                "runtime_ms": 60_000,
                "calls_per_minute": 250,
            } }),
            |c| {
                c.limits.max_payload_bytes = Some(2_097_152);
                c.limits.max_output_bytes = Some(4_194_304);
                c.limits.max_runtime_ms = Some(60_000);
            },
            Some(250),
        ),
        (
            "provider_limits",
            serde_json::json!({ "provider_limits": {
                "provider": "anthropic",
                "request_bytes": u64::MAX,
                "response_bytes": u64::MAX,
                "runtime_ms": 0,
                "calls_per_minute": 4_294_967_295_u64,
            } }),
            |c| {
                c.limits.max_payload_bytes = Some(u64::MAX);
                c.limits.max_output_bytes = Some(u64::MAX);
                c.limits.max_runtime_ms = Some(0);
            },
            Some(u64::from(u32::MAX)),
        ),
        (
            "provider_models",
            serde_json::json!({ "provider_models": {
                "provider": "anthropic",
                "models": ["claude-a", "claude-b"],
            } }),
            |c| {
                c.scope = serde_json::json!({
                    "providers": ["anthropic"],
                    "models": ["claude-a", "claude-b"],
                });
            },
            None,
        ),
    ];
    for (name, setting, edit, calls) in cases {
        let state = s4b_state(&s1_add_form_policy(), &test_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let (config_before, _) = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let label = setting.to_string();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(&shown_hash(&state), setting),
        );
        let body = admin_ok_body(&resp, &label);

        let (config_after, policy_json) = s4_files(&state);
        let mut expected = s1_add_form_policy();
        for right in &mut expected.capabilities {
            if right.id == "cap_ai_anthropic" {
                edit(right);
            }
            if ["cap_ai_anthropic", "cap_egress_anthropic"].contains(&right.id.as_str()) {
                right.limits.max_calls_per_minute =
                    calls.unwrap_or(right.limits.max_calls_per_minute);
            }
        }
        assert_eq!(
            policy_json,
            s1_policy_bytes(&expected),
            "{label}: only the capabilities of the provider"
        );
        assert_eq!(
            config_after, config_before,
            "{label}: the config stays byte-identical"
        );
        let file_hash = crate::policy::policy_hash(&policy_json).expect("can be hashed");
        assert_eq!(
            body,
            serde_json::json!({
                "setting": name,
                "policy_hash": file_hash.as_str(),
                "reload_required": true,
                "warnings": [],
            }),
            "{label}"
        );
        assert_eq!(
            anchors_on_disk(&state),
            [[
                "gateway.policy".to_string(),
                format!("{name}=anthropic"),
                "SESSION_UPDATE".to_string(),
                "cap_ai_anthropic".to_string(),
                format!("uid:{}", own_uid()),
                file_hash,
            ]],
            "{label}: exactly one anchor, and it names the provider"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before + 1,
            "{label}: the delta is the anchor"
        );
    }
}

/// Without a session (no lease, no bearer, or a wrong token) `POST /admin/policy/setting` refuses:
/// 403 `SessionRequired` with exactly one record `SESSION_REQUIRED` and `policy.setting`, and both
/// files stay as they are. The body is valid, and the files would allow the setting.
#[test]
fn admin_policy_setting_requires_a_session() {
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
        let body = setting_body(
            &shown_hash(&state),
            serde_json::json!({ "cap_regime": "stop" }),
        );
        let resp = s3_request(&state, "POST", "/admin/policy/setting", &headers, &body);
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (v["status"].as_str(), v["reason_code"].as_str()),
            (Some("denied"), Some("SessionRequired")),
            "{name}: {v}"
        );
        assert_eq!(
            door_records_since(&state, before)
                .iter()
                .map(|[k, r, a, _]| (k.as_str(), r.as_str(), a.as_str()))
                .collect::<Vec<_>>(),
            [("PROXY_REQUEST_DENY", "SESSION_REQUIRED", "policy.setting")],
            "{name}: exactly one record"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: the gate holds before any file"
        );
    }
}

/// A body that is not in the form is an invalid request (400 `InvalidRequest`) with exactly one
/// record `INVALID_JSON`, whose detail names the rule and never the value. It ends before any lock,
/// so `gateway.lock` is not created, and both files stay as they are.
///
/// Whatever has fields must be an object, and a fixed word must be a text. A name that breaks the
/// rule for providers is an invalid request too.
#[test]
fn admin_policy_setting_rejects_a_bad_body_before_the_lock() {
    const SHAPE: &str =
        "setting body must be {\"policy_hash\": \"<64 hex>\", \"setting\": {<name>: <value>}}";
    const BAD_NAME: &str = "invalid provider name";
    let mut allowed = s4b_init_form_policy();
    with_tunnel_target(&mut allowed, "api.example.com", 443);
    let h =
        crate::policy::policy_hash(&s1_policy_bytes(&allowed)).expect("fixture: it can be hashed");
    let with = |setting: &str| format!(r#"{{"policy_hash":"{h}","setting":{setting}}}"#);
    let regime = r#"{"cap_regime":"stop"}"#;
    let cases: Vec<(String, &str)> = vec![
        ("{not json".into(), SHAPE),
        (format!(r#"["{h}",{regime}]"#), SHAPE),
        (format!(r#"{{"setting":{regime}}}"#), SHAPE),
        (format!(r#"{{"policy_hash":"{h}"}}"#), SHAPE),
        (
            format!(r#"{{"policy_hash":"{h}","setting":{regime},"x":1}}"#),
            SHAPE,
        ),
        (
            format!(r#"{{"policy_hash":"{h}","policy_hash":"{h}","setting":{regime}}}"#),
            SHAPE,
        ),
        (
            format!(r#"{{"policy_hash":"{}","setting":{regime}}}"#, &h[..63]),
            SHAPE,
        ),
        (
            format!(
                r#"{{"policy_hash":"{}","setting":{regime}}}"#,
                "g".repeat(64)
            ),
            SHAPE,
        ),
        (with("{}"), SHAPE),
        (with("null"), SHAPE),
        (with(r#""cap_regime""#), SHAPE),
        (
            with(r#"{"cap_regime":"stop","allow_non_public_ips":true}"#),
            SHAPE,
        ),
        (with(r#"{"offline_mode":true}"#), SHAPE),
        (with(r#"{"allow_non_public_ips":"true"}"#), SHAPE),
        (with(r#"{"cap_regime":"locker"}"#), SHAPE),
        (with(r#"{"cap_regime":"streng"}"#), SHAPE),
        (with(r#"{"cap_regime":{"stop":null}}"#), SHAPE),
        (with(r#"{"tunnel_limits":[1,1]}"#), SHAPE),
        (with(r#"{"provider_limits":["anthropic",1,1,0]}"#), SHAPE),
        (with(r#"{"provider_models":["anthropic",["m"]]}"#), SHAPE),
        (
            with(r#"{"tunnel_limits":{"sent_bytes":-1,"received_bytes":1,"calls_per_minute":1}}"#),
            SHAPE,
        ),
        (
            with(r#"{"tunnel_limits":{"sent_bytes":1.5,"received_bytes":1,"calls_per_minute":1}}"#),
            SHAPE,
        ),
        (
            with(
                r#"{"tunnel_limits":{"sent_bytes":18446744073709551616,"received_bytes":1,"calls_per_minute":1}}"#,
            ),
            SHAPE,
        ),
        (
            with(r#"{"tunnel_limits":{"sent_bytes":1,"calls_per_minute":1}}"#),
            SHAPE,
        ),
        (
            with(r#"{"tunnel_limits":{"sent_bytes":1,"received_bytes":1}}"#),
            SHAPE,
        ),
        (
            with(
                r#"{"tunnel_limits":{"sent_bytes":1,"received_bytes":1,"calls_per_minute":1,"x":1}}"#,
            ),
            SHAPE,
        ),
        (
            with(
                r#"{"provider_limits":{"provider":"anthropic","request_bytes":1,"response_bytes":1,"calls_per_minute":1}}"#,
            ),
            SHAPE,
        ),
        (
            with(
                r#"{"provider_limits":{"provider":"anthropic","request_bytes":1,"response_bytes":1,"runtime_ms":0}}"#,
            ),
            SHAPE,
        ),
        (
            with(r#"{"provider_models":{"provider":"anthropic","models":"claude"}}"#),
            SHAPE,
        ),
        (
            with(r#"{"provider_models":{"provider":"anthropic","models":[1]}}"#),
            SHAPE,
        ),
        (
            with(
                r#"{"provider_limits":{"provider":"Anthropic","request_bytes":1,"response_bytes":1,"runtime_ms":0,"calls_per_minute":1}}"#,
            ),
            BAD_NAME,
        ),
        (
            with(r#"{"provider_models":{"provider":"a b","models":["m"]}}"#),
            BAD_NAME,
        ),
    ];
    for (body, detail) in cases {
        let state = s4b_state(&allowed, &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        let text = String::from_utf8_lossy(&resp.body).to_string();
        assert_eq!(resp.status, 400, "{body}: {text}");
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("InvalidRequest"), Some(detail)),
            "{body}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "INVALID_JSON".to_string(),
                "policy.setting".to_string(),
                detail.to_string(),
            ]],
            "{body}"
        );
        assert!(
            !s4_lock_path(&state).exists(),
            "{body}: the input fails before the lock"
        );
        assert_eq!(s4_files(&state), files_before, "{body}");
    }
}

/// If the file is not the one that was shown, the route refuses before it plans: 403
/// `PolicySettingRejected` with exactly one record `POLICY_SETTING_REJECTED`. No file changes, and
/// there is no anchor.
///
/// An old hash comes first even with a setting that the files would not allow.
#[test]
fn admin_policy_setting_refuses_a_policy_that_changed_since_it_was_shown() {
    const CHANGED: &str = "policy changed since it was shown - show it again";
    let cases: [(&str, bool, serde_json::Value); 3] = [
        (
            "foreign hash",
            false,
            serde_json::json!({ "cap_regime": "stop" }),
        ),
        (
            "file changed since it was shown",
            true,
            serde_json::json!({ "cap_regime": "stop" }),
        ),
        (
            "outdated hash before the plan",
            true,
            serde_json::json!({ "provider_limits": {
                "provider": "anthropic",
                "request_bytes": 1,
                "response_bytes": 1,
                "runtime_ms": 0,
                "calls_per_minute": 1,
            } }),
        ),
    ];
    for (name, other_writer, setting) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let shown = if other_writer {
            let shown = shown_hash(&state);
            admin_ok_body(
                &s3_request(
                    &state,
                    "POST",
                    "/admin/tunnel/allow",
                    &[("Authorization", &bearer)],
                    br#"{"target":"api.example.com:443"}"#,
                ),
                "fixture: another writer changes the file",
            );
            shown
        } else {
            "0".repeat(64)
        };
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(&shown, setting),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("PolicySettingRejected"), Some(CHANGED)),
            "{name}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "POLICY_SETTING_REJECTED".to_string(),
                "policy.setting".to_string(),
                CHANGED.to_string(),
            ]],
            "{name}: exactly one record, no anchor"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
    }
}

/// If the planned policy would break a rule of the loading, the files do not allow the setting: 403
/// `PolicySettingRejected` with the reason of the loading and exactly one record
/// `POLICY_SETTING_REJECTED` with the same message. No file changes.
#[test]
fn admin_policy_setting_refuses_a_setting_the_policy_does_not_load_with() {
    let mut tunnel = s4b_init_form_policy();
    with_tunnel_target(&mut tunnel, "api.example.com", 443);
    let mut lan = s4b_init_form_policy();
    with_tunnel_target(&mut lan, "10.0.0.1", 443);
    lan.network.allow_non_public_ips = true;
    let provider = s1_add_form_policy();
    let validation =
        |field: &str, reason: &str| format!("policy: validation error: {field} - {reason}");
    let limits = |request: u64, response: u64, calls: u64| {
        serde_json::json!({ "provider_limits": {
            "provider": "anthropic",
            "request_bytes": request,
            "response_bytes": response,
            "runtime_ms": 1,
            "calls_per_minute": calls,
        } })
    };
    let tunnel_limits = |sent: u64, received: u64, calls: u64| {
        serde_json::json!({ "tunnel_limits": {
            "sent_bytes": sent,
            "received_bytes": received,
            "calls_per_minute": calls,
        } })
    };
    let cases = [
        (
            "pins required",
            &tunnel,
            s4b_no_provider_config(),
            serde_json::json!({ "require_cert_fingerprints": true }),
            validation(
                "capabilities[id=cap_tunnel_proxy].action",
                "require_cert_fingerprints is true but a tunnel checks no certificate: \
                 the tool encrypts end to end",
            ),
        ),
        (
            "local network",
            &lan,
            s4b_no_provider_config(),
            serde_json::json!({ "allow_non_public_ips": false }),
            validation(
                "network.allowlist[id=tunnel_10.0.0.1:443].host",
                "not publicly routable: 10.0.0.1. Set network.allow_non_public_ips=true to \
                 permit non-public IPs, or use a publicly routable host.",
            ),
        ),
        (
            "empty models",
            &provider,
            test_config(),
            serde_json::json!({ "provider_models": { "provider": "anthropic", "models": [] } }),
            "policy: semantic error: capability cap_ai_anthropic: ai.request \
             scope.models must not be empty"
                .to_string(),
        ),
        (
            "model with an asterisk",
            &provider,
            test_config(),
            serde_json::json!({ "provider_models": {
                "provider": "anthropic", "models": ["claude-a", "claude-*"]
            } }),
            validation(
                "capabilities[id=cap_ai_anthropic].scope.models[1]",
                "'*' stands alone for every model, a name must not contain it: names are compared \
                 exactly",
            ),
        ),
        (
            "model without a name",
            &provider,
            test_config(),
            serde_json::json!({ "provider_models": { "provider": "anthropic", "models": [""] } }),
            validation(
                "capabilities[id=cap_ai_anthropic].scope.models[0]",
                "must not be empty",
            ),
        ),
        (
            "sent 0",
            &tunnel,
            s4b_no_provider_config(),
            tunnel_limits(0, 1, 1),
            validation(
                "capabilities[id=cap_tunnel_proxy].limits.max_payload_bytes",
                "must be > 0",
            ),
        ),
        (
            "received 0",
            &tunnel,
            s4b_no_provider_config(),
            tunnel_limits(1, 0, 1),
            validation(
                "capabilities[id=cap_tunnel_proxy].limits.max_output_bytes",
                "must be > 0",
            ),
        ),
        (
            "calls of the tunnel 0",
            &tunnel,
            s4b_no_provider_config(),
            tunnel_limits(1, 1, 0),
            validation(
                "capabilities[id=cap_tunnel_proxy].limits.max_calls_per_minute",
                "must be > 0",
            ),
        ),
        (
            "calls of the tunnel above the counter",
            &tunnel,
            s4b_no_provider_config(),
            tunnel_limits(1, 1, 4_294_967_296),
            validation(
                "capabilities[id=cap_tunnel_proxy].limits.max_calls_per_minute",
                "must be <= 4294967295 (rate limiter mechanism bound)",
            ),
        ),
        (
            "calls of the provider 0",
            &provider,
            test_config(),
            limits(1, 1, 0),
            validation(
                "capabilities[id=cap_ai_anthropic].limits.max_calls_per_minute",
                "must be > 0",
            ),
        ),
        (
            "calls of the provider above the counter",
            &provider,
            test_config(),
            limits(1, 1, 4_294_967_296),
            validation(
                "capabilities[id=cap_ai_anthropic].limits.max_calls_per_minute",
                "must be <= 4294967295 (rate limiter mechanism bound)",
            ),
        ),
        (
            "request 0",
            &provider,
            test_config(),
            limits(0, 1, 1),
            validation(
                "capabilities[id=cap_ai_anthropic].limits.max_payload_bytes",
                "must be > 0",
            ),
        ),
        (
            "answer 0",
            &provider,
            test_config(),
            limits(1, 0, 1),
            validation(
                "capabilities[id=cap_ai_anthropic].limits.max_output_bytes",
                "must be > 0",
            ),
        ),
    ];
    for (name, policy, config, setting, detail) in cases {
        let state = s4b_state(policy, &config);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(&shown_hash(&state), setting),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (
                Some("denied"),
                Some("PolicySettingRejected"),
                Some(detail.as_str())
            ),
            "{name}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "POLICY_SETTING_REJECTED".to_string(),
                "policy.setting".to_string(),
                detail.clone(),
            ]],
            "{name}"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
    }
}

/// If the provider is missing or only partly in the policy, or the tunnels are not set up or not in
/// the form that the gateway writes, the files do not allow the setting: a refused operation (403
/// `PolicySettingRejected`) with exactly one record, whose detail is the message. No file changes.
#[test]
fn admin_policy_setting_refuses_what_the_state_does_not_give() {
    const FOREIGN: &str = "the tunnel setup in policy.json is not in the form the gateway \
         writes (subject proxy, role role_proxy, its binding, cap_tunnel_proxy) - fix it by hand";
    let mut partial = s1_add_form_policy();
    partial.capabilities.retain(|c| c.id != "cap_ai_anthropic");
    partial.roles[0]
        .capability_refs
        .retain(|r| r != "cap_ai_anthropic");
    let mut foreign = s4b_init_form_policy();
    with_tunnel_target(&mut foreign, "api.example.com", 443);
    for binding in foreign
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    let tunnel_limits = serde_json::json!({ "tunnel_limits": {
            "sent_bytes": 1, "received_bytes": 1, "calls_per_minute": 1
        } });
    let cases = [
        (
            "provider missing",
            s4b_init_form_policy(),
            s4b_no_provider_config(),
            serde_json::json!({ "provider_limits": {
                "provider": "anthropic",
                "request_bytes": 1,
                "response_bytes": 1,
                "runtime_ms": 0,
                "calls_per_minute": 1,
            } }),
            "provider not found",
        ),
        (
            "provider partial",
            partial,
            test_config(),
            serde_json::json!({ "provider_models": { "provider": "anthropic", "models": ["m"] } }),
            "provider is partially configured in policy",
        ),
        (
            "tunnel missing",
            s4b_init_form_policy(),
            s4b_no_provider_config(),
            tunnel_limits.clone(),
            "the tunnel is not set up - 'gateway tunnel allow <host>:<port>' sets it up",
        ),
        (
            "tunnel foreign",
            foreign,
            s4b_no_provider_config(),
            tunnel_limits,
            FOREIGN,
        ),
    ];
    for (name, policy, config, setting, detail) in cases {
        let state = s4b_state(&policy, &config);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(&shown_hash(&state), setting),
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (
                v["status"].as_str(),
                v["reason_code"].as_str(),
                v["detail"].as_str()
            ),
            (Some("denied"), Some("PolicySettingRejected"), Some(detail)),
            "{name}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY".to_string(),
                "POLICY_SETTING_REJECTED".to_string(),
                "policy.setting".to_string(),
                detail.to_string(),
            ]],
            "{name}"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
    }
}

/// If another run holds `gateway.lock`, the route answers 409 `GatewayLockHeld` at once, with
/// exactly one record `GATEWAY_LOCK_HELD` and `policy.setting`, without waiting and without
/// touching a file.
///
/// Fixture trap: `flock` is not reentrant across two descriptors of the same process, so the one of
/// the cell works against the handler. The request runs in a thread with a deadline, so the cell
/// fails if the handler waits.
#[test]
fn admin_policy_setting_is_409_while_the_lock_is_held() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let body = setting_body(
        &shown_hash(&state),
        serde_json::json!({ "cap_regime": "stop" }),
    );
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(s4_lock_path(&state))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock is free");

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_state = Arc::clone(&state);
    let handle = std::thread::spawn(move || {
        let resp = s3_request(
            &worker_state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &body,
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("the handler waits for the lock"));
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("error"),
            Some("GatewayLockHeld"),
            Some("gateway lock held by another operation")
        )
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "GATEWAY_LOCK_HELD".to_string(),
            "policy.setting".to_string(),
            "gateway lock held by another operation".to_string(),
        ]]
    );
    assert_eq!(s4_files(&state), files_before, "no file");
    drop(held);
}

/// If `gateway.lock` cannot be opened, the policy does not load, the anchor cannot be derived, or
/// the chain at its maximum does not take the new one, that is a failure of the setting: 500
/// `PolicySettingFailed` with the message of the step and without a record.
///
/// No file changes, there is no anchor and no kill switch.
#[test]
fn admin_policy_setting_reports_a_failed_write_path_as_its_own_failure() {
    type Spoil = fn(&Arc<ProxyState>);
    let cases: [(&str, Spoil, String); 4] = [
        (
            "lock as a directory",
            |state| {
                std::fs::create_dir(s4_lock_path(state))
                    .expect("fixture: gateway.lock as a directory");
            },
            lock_not_openable(),
        ),
        (
            "the file does not load",
            |state| {
                std::fs::write(s2_policy_path(state), b"{ not json").expect("fixture: policy.json");
            },
            policy_not_loaded("{ not json"),
        ),
        (
            "the anchor cannot be measured",
            |state| {
                state
                    .audit
                    .lock()
                    .unwrap()
                    .append(&admin_test_event(
                        crate::audit::EventKind::AuditRotationPivot,
                        "garbage",
                    ))
                    .expect("fixture: pivot record");
            },
            anchor_unreadable("garbage"),
        ),
        (
            "anchor at the maximum of the chain",
            |state| {
                state
                    .audit
                    .lock()
                    .unwrap()
                    .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
            },
            ANCHOR_AT_THE_MAXIMUM.to_string(),
        ),
    ];
    for (name, spoil, expected) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let body = setting_body(
            &shown_hash(&state),
            serde_json::json!({ "cap_regime": "stop" }),
        );
        spoil(&state);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &body,
        );
        assert_eq!(
            resp.status,
            500,
            "{name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "PolicySettingFailed", "{name}: {v}");
        assert_eq!(v["detail"], expected, "{name}: the message of the stage");
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{name}: no record"
        );
        assert_eq!(s4_files(&state), files_before, "{name}: no file");
        assert!(!door_anchor_in_memory(&state), "{name}: no anchor");
        assert!(!state.shutdown.is_triggered(), "{name}: no shutdown");
    }
}

/// If the policy that was read is not the one confirmed last (`POLICY_SPEC` §3.4), since the file
/// was changed after the anchoring or the chain has no anchor, the route refuses: 403
/// `PolicySettingRejected` with the message of the check and exactly one record
/// `POLICY_SETTING_REJECTED`. No file changes, there is no anchor and no kill switch.
///
/// The hash that was shown is that of the changed file.
#[test]
fn admin_policy_setting_rejects_an_unanchored_policy_file() {
    for (variant, anchored) in [
        ("file changed after the anchoring", true),
        ("chain without an anchor", false),
    ] {
        let state = if anchored {
            s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config())
        } else {
            s4_unanchored_state(&s4b_init_form_policy(), &s4b_no_provider_config())
        };
        let refused = s4_unconfirmed(&state, anchored);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(
                &shown_hash(&state),
                serde_json::json!({ "cap_regime": "stop" }),
            ),
        );
        assert_eq!(
            resp.status,
            403,
            "{variant}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "PolicySettingRejected", "{variant}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(detail, refused, "{variant}: the message of the boundary");
        let records = door_records_since(&state, before);
        assert_eq!(
            records
                .iter()
                .map(|[k, r, a, _]| (k.as_str(), r.as_str(), a.as_str()))
                .collect::<Vec<_>>(),
            [(
                "PROXY_REQUEST_DENY",
                "POLICY_SETTING_REJECTED",
                "policy.setting"
            )],
            "{variant}"
        );
        assert_eq!(records[0][3], detail, "{variant}: record and answer");
        assert_eq!(s4_files(&state), files_before, "{variant}");
        assert!(!door_anchor_in_memory(&state), "{variant}: no anchor");
        assert!(!state.shutdown.is_triggered(), "{variant}: no shutdown");
    }
}

/// However often the route runs, it leaves no descriptor open into the directory of the state:
/// neither `gateway.lock` nor config, policy or chain.
///
/// Fixture trap: the first round creates `gateway.lock`, and only after it does the zero tell
/// something about whole rounds. The rounds change the value, so each of them writes.
#[test]
fn admin_policy_setting_leaves_no_open_descriptors_over_repetition() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let round = |i: usize| {
        let regime = if i.is_multiple_of(2) {
            "stop"
        } else {
            "rotate"
        };
        let resp = s3_request(
            &state,
            "POST",
            "/admin/policy/setting",
            &[("Authorization", &bearer)],
            &setting_body(
                &shown_hash(&state),
                serde_json::json!({ "cap_regime": regime }),
            ),
        );
        assert_eq!(
            resp.status,
            200,
            "round {i}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    };

    round(0);
    assert!(
        s4_lock_path(&state).is_file(),
        "FIXTURE CHECKS ITSELF: the first run creates gateway.lock"
    );
    assert_eq!(
        descriptors_into(&dir),
        0,
        "FIXTURE CHECKS ITSELF: after a complete run the state holds no descriptor into its \
         directory"
    );
    for i in 1..=20 {
        round(i);
    }
    assert_eq!(
        descriptors_into(&dir),
        0,
        "twenty rounds leave no descriptor into the directory behind"
    );
}

/// The answer to a refused plan of a setting goes by its kind, as for the door. If the files do not
/// allow the setting, it is 403 `PolicySettingRejected` with EXACTLY one record
/// `PROXY_REQUEST_DENY`/`POLICY_SETTING_REJECTED` and the message; if the computation would give an
/// invalid state, it is 500 `PolicySettingFailed` without a record.
#[test]
fn rule_plan_rejections_book_a_refusal_and_answer_a_failure_without_a_record() {
    use crate::cli_provider::rules::RuleRejected;
    let state = Arc::new(test_proxy_state());

    let before = state.audit.lock().unwrap().len();
    let resp = secret_routes::reject_rule(
        &state,
        "uid:7",
        "policy.setting",
        RuleRejected::Refused("policy: the rule".to_string()),
    );
    assert_eq!(resp.http_status(), 403);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("denied"),
            Some("PolicySettingRejected"),
            Some("policy: the rule")
        )
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY".to_string(),
            "POLICY_SETTING_REJECTED".to_string(),
            "policy.setting".to_string(),
            "policy: the rule".to_string(),
        ]]
    );

    let before = state.audit.lock().unwrap().len();
    let resp = secret_routes::reject_rule(
        &state,
        "uid:7",
        "policy.setting",
        RuleRejected::Failed("policy hash: not computable".to_string()),
    );
    assert_eq!(resp.http_status(), 500);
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
            Some("PolicySettingFailed"),
            Some("policy hash: not computable")
        )
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}
