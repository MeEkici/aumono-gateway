//! Whether config and policy fit each other: offline they always do; online every provider needs
//! its own entry with exactly its id, its host and its port; `ConsistentConfigPolicy::certify`
//! takes exactly the checked values and refuses as the rule does.
//! Included via `#[path]` in `cli_tests.rs` (`mod consistency`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

#[test]
fn check_consistency_offline_always_ok() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let policy = crate::policy_schema::Policy::parse(test_offline_policy()).unwrap();
    assert!(
        check_config_policy_consistency(&config, &policy).is_ok(),
        "offline mode must not check consistency"
    );
}

#[test]
fn check_consistency_online_without_the_own_entry_fails() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    // An online policy with only a foreign entry for another host.
    let bad = test_offline_policy()
            .replace("\"offline_mode\": true", "\"offline_mode\": false")
            .replace(
                "\"allowlist\": []",
                r#""transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }, "allowlist": [{ "id": "x", "host": "other.com", "port": 443, "ip_pins": [] }]"#,
            );
    let policy = crate::policy_schema::Policy::parse(&bad).unwrap();
    let msg = check_config_policy_consistency(&config, &policy)
        .expect_err("a provider without its own allowlist entry must fail");
    assert_eq!(
        msg,
        "provider 'anthropic' (api.anthropic.com:443) has no allowlist entry 'allow_anthropic'"
    );
}

#[test]
fn check_consistency_online_with_the_own_entry_ok() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let policy = crate::policy_schema::Policy::parse(&test_online_policy()).unwrap();
    assert!(
        check_config_policy_consistency(&config, &policy).is_ok(),
        "the own entry with the same host and port must pass consistency"
    );
}

/// Online a foreign entry with the same host is not enough: a provider needs its OWN entry, or it
/// would connect through the destination of another one.
#[test]
fn check_consistency_online_foreign_entry_with_the_same_host_fails() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let foreign = test_offline_policy()
        .replace("\"offline_mode\": true", "\"offline_mode\": false")
        .replace(
            "\"allowlist\": []",
            r#""transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }, "allowlist": [{ "id": "x", "host": "api.anthropic.com", "port": 443, "ip_pins": [] }]"#,
        );
    let policy = crate::policy_schema::Policy::parse(&foreign).unwrap();
    assert!(
        policy
            .network
            .allowlist
            .iter()
            .all(|a| a.id != "allow_anthropic")
            && policy
                .network
                .allowlist
                .iter()
                .any(|a| a.host == "api.anthropic.com"),
        "fixture: only a foreign entry has the host of the provider"
    );
    let msg = check_config_policy_consistency(&config, &policy)
        .expect_err("a foreign entry with the same host does not make the state consistent");
    assert_eq!(
        msg,
        "provider 'anthropic' (api.anthropic.com:443) has no allowlist entry 'allow_anthropic'"
    );
}

/// Online the port of the own entry has to fit the config too, or the gateway would connect to
/// another port than the config names.
#[test]
fn check_consistency_online_port_mismatch_fails() {
    let mut acme = crate::config::anthropic_descriptor();
    acme.name = "acme".to_string();
    acme.host = "api.acme.test".to_string();
    acme.port = 8443;
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![acme],
    };
    crate::config::validate(&config).expect("fixture: config must be valid");
    let json = test_offline_policy()
        .replace("\"offline_mode\": true", "\"offline_mode\": false")
        .replace(
            "\"allowlist\": []",
            r#""transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }, "allowlist": [{ "id": "allow_acme", "host": "api.acme.test", "port": 443, "ip_pins": [] }]"#,
        );
    let policy = crate::policy_schema::Policy::parse(&json).unwrap();
    let msg = check_config_policy_consistency(&config, &policy)
        .expect_err("the config names port 8443, its own entry 443: that is not consistent");
    assert_eq!(
        msg,
        "provider 'acme' targets api.acme.test:8443 but its allowlist entry 'allow_acme' allows api.acme.test:443"
    );
}

/// Online the own entry has to have the same host as the config too: here the port is the same and
/// the host is another one.
#[test]
fn check_consistency_online_host_mismatch_fails() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let json = test_offline_policy()
        .replace("\"offline_mode\": true", "\"offline_mode\": false")
        .replace(
            "\"allowlist\": []",
            r#""transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }, "allowlist": [{ "id": "allow_anthropic", "host": "api.other.test", "port": 443, "ip_pins": [] }]"#,
        );
    let policy = crate::policy_schema::Policy::parse(&json).unwrap();
    let msg = check_config_policy_consistency(&config, &policy)
        .expect_err("the same port, another host: that is not consistent");
    assert_eq!(
        msg,
        "provider 'anthropic' targets api.anthropic.com:443 but its allowlist entry 'allow_anthropic' allows api.other.test:443"
    );
}

/// The id is compared EXACTLY: a shorter or longer one, another case, or a space before or behind
/// it does not count as the own entry, although each of them is the only entry for the destination
/// of the provider. The counterpart:
/// `check_consistency_online_with_the_own_entry_ok`.
#[test]
fn check_consistency_online_takes_only_the_exact_own_id() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let own = test_online_policy();
    for neighbor in [
        "allow_anthropi",
        "allow_anthropic-2",
        "Allow_anthropic",
        " allow_anthropic",
        "allow_anthropic ",
    ] {
        let json = own.replace(
            "\"id\": \"allow_anthropic\"",
            &format!("\"id\": \"{neighbor}\""),
        );
        assert_ne!(json, own, "fixture: the name is replaced ({neighbor:?})");
        let policy = crate::policy_schema::Policy::parse(&json)
            .unwrap_or_else(|e| panic!("fixture: {neighbor:?} is a valid name: {e}"));
        let msg = check_config_policy_consistency(&config, &policy)
            .err()
            .unwrap_or_else(|| panic!("{neighbor:?} must not count as the own entry"));
        assert_eq!(
            msg,
            "provider 'anthropic' (api.anthropic.com:443) has no allowlist entry 'allow_anthropic'",
            "{neighbor:?}"
        );
    }
}

/// `ConsistentConfigPolicy::certify` takes exactly the checked values and returns them unchanged; a
/// refusal has the message of the rule word for word, both without an own entry and with another
/// destination.
#[test]
fn certify_keeps_the_checked_values_and_passes_the_rule_message_through() {
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let json = test_online_policy();
    let policy = crate::policy_schema::Policy::parse(&json).unwrap();
    let checked = crate::cli_util::ConsistentConfigPolicy::certify(
        crate::config::CheckedConfig::check(config.clone()).expect("fixture: a valid config"),
        crate::policy_schema::Policy::parse_checked(&json).unwrap(),
    )
    .unwrap_or_else(|e| panic!("fixture: the own entry with the same target must pass: {e}"));
    assert_eq!(checked.config(), &config, "the certified config");
    assert_eq!(
        serde_json::to_value(checked.policy()).unwrap(),
        serde_json::to_value(&policy).unwrap(),
        "the certified policy"
    );

    let foreign =
        test_online_policy().replace("\"id\": \"allow_anthropic\"", "\"id\": \"dst_other\"");
    let mut other_port = config.clone();
    other_port.providers[0].port = 8443;
    for (what, config, json) in [
        ("foreign entry", config, foreign),
        ("other port", other_port, json),
    ] {
        let policy = crate::policy_schema::Policy::parse_checked(&json).unwrap();
        let want = check_config_policy_consistency(&config, policy.policy())
            .err()
            .unwrap_or_else(|| panic!("fixture ({what}): the rule must refuse"));
        let config = crate::config::CheckedConfig::check(config).expect("fixture: a valid config");
        match crate::cli_util::ConsistentConfigPolicy::certify(config, policy) {
            Err(got) => assert_eq!(got, want, "{what}"),
            Ok(_) => panic!("{what}: certify must refuse what the rule refuses"),
        }
    }
}
