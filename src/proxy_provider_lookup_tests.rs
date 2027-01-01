//! The choice of the provider and its destination, as module tests: `lookup_provider` and
//! `find_destination_id` take only the own entry and give the same answer to every failure.
//! Included via `#[path]` in `proxy_tests.rs` (`mod provider_lookup`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

/// [`test_config`] after the check of the config, the form that `lookup_provider` reads.
fn test_checked_config() -> CheckedConfig {
    CheckedConfig::check(test_config()).expect("fixture: the test config passes the check")
}

#[test]
fn lookup_provider_found() {
    let config = test_checked_config();
    let result = lookup_provider(&config, "anthropic");
    assert!(result.is_ok());
    let (provider, request) = result.unwrap();
    assert_eq!(provider.name, "anthropic");
    assert_eq!(provider.meta.api_path, "/v1/messages");
    assert_eq!(request.path().as_str(), "/v1/messages");
}

#[test]
fn lookup_provider_not_found_returns_denied() {
    let config = test_checked_config();
    let result = lookup_provider(&config, "openai");
    assert!(result.is_err());
    let resp = result.unwrap_err();
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "ProviderUnavailable");
    // SECURITY: the fixed sentence, neither the providers there are nor the reason (not configured,
    // or not in the allowlist).
    assert_eq!(v["detail"], "the specified provider is not available");
}

#[test]
fn lookup_provider_case_sensitive() {
    // "Anthropic" is not "anthropic": upper and lower case count.
    let config = test_checked_config();
    assert!(lookup_provider(&config, "Anthropic").is_err());
    assert!(lookup_provider(&config, "ANTHROPIC").is_err());
}

#[test]
fn lookup_provider_empty_name_returns_denied() {
    let config = test_checked_config();
    assert!(lookup_provider(&config, "").is_err());
}

#[test]
fn find_destination_id_found() {
    let config = test_config();
    let policy = test_policy();
    let provider = find_provider(&config, "anthropic").unwrap();
    let result = find_destination_id(provider, &policy);
    assert!(result.is_ok());
    let dest_id = result.unwrap();
    assert_eq!(dest_id, "allow_anthropic");
}

#[test]
fn find_destination_id_no_match_returns_denied() {
    let config = test_config();
    let mut policy = test_policy();
    // Without an entry in the allowlist the provider has none of its own.
    policy.network.allowlist.clear();
    let provider = find_provider(&config, "anthropic").unwrap();
    let result = find_destination_id(provider, &policy);
    assert!(result.is_err());
    let resp = result.unwrap_err();
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    // SECURITY: the same reason_code as in the error of `lookup_provider`.
    assert_eq!(v["reason_code"], "ProviderUnavailable");
}

/// The choice of the destination takes only the OWN entry: one with another id does not count, even
/// if it is on the host of the provider. The answer is the same as for every other failure of the
/// choice.
#[test]
fn find_destination_id_ignores_a_foreign_entry_on_the_same_host() {
    let set = test_config_policy();
    let provider = find_provider(set.config(), "anthropic").unwrap();
    let mut policy = set.policy().clone();
    for entry in &mut policy.network.allowlist {
        entry.id = "dst_foreign".to_string();
    }
    assert!(
        policy
            .network
            .allowlist
            .iter()
            .any(|e| e.host == provider.host),
        "fixture: a foreign entry has the host of the provider"
    );
    let resp = find_destination_id(provider, &policy).unwrap_err();
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "ProviderUnavailable");
    assert_eq!(v["detail"].as_str().unwrap(), PROVIDER_UNAVAILABLE_DETAIL);
}

/// The choice of the destination does not read the host in the config: it takes the own entry even
/// if the config names another host. The gateway connects by the entry; whether the two fit is
/// checked when the policy is activated.
#[test]
fn find_destination_id_selects_the_own_entry_whatever_the_config_host() {
    let mut config = test_config();
    config.providers[0].host = "wrong.example".to_string();
    let policy = test_policy();
    let provider = &config.providers[0];
    assert_eq!(
        find_destination_id(provider, &policy).unwrap(),
        "allow_anthropic"
    );
}

/// The choice of the destination compares the id EXACTLY. Neighbours of the own id do not count,
/// although all are on the destination of the provider: a prefix, a longer one (the own id of a
/// provider `anthropic-2`), another spelling, a space before or after it. The counterpart: if the
/// own id stands behind them, it is taken.
#[test]
fn find_destination_id_takes_only_the_exact_own_id() {
    let config = test_config();
    let provider = find_provider(&config, "anthropic").unwrap();
    let mut policy = test_policy();
    let own = policy.network.allowlist[0].clone();
    assert_eq!(own.id, "allow_anthropic", "fixture: the own entry");
    policy.network.allowlist = [
        "allow_anthropi",
        "allow_anthropic-2",
        "Allow_anthropic",
        " allow_anthropic",
        "allow_anthropic ",
    ]
    .into_iter()
    .map(|id| crate::policy_schema::AllowlistEntry {
        id: id.to_string(),
        ..own.clone()
    })
    .collect();
    let resp = find_destination_id(provider, &policy).unwrap_err();
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ProviderUnavailable", "{v}");
    assert_eq!(v["detail"].as_str().unwrap(), PROVIDER_UNAVAILABLE_DETAIL);

    policy.network.allowlist.push(own);
    assert_eq!(
        find_destination_id(provider, &policy).unwrap(),
        "allow_anthropic"
    );
}

#[test]
fn api_path_from_provider_meta() {
    // api_path belongs to the ProviderDescriptor; the client does not choose it.
    let config = test_config();
    let provider = find_provider(&config, "anthropic").unwrap();
    assert_eq!(provider.meta.api_path, "/v1/messages");
}

// -- What the answers do not reveal --

#[test]
fn lookup_provider_does_not_leak_provider_list() {
    // Different providers that do not exist get THE SAME general message.
    let config = test_checked_config();
    let r1 = lookup_provider(&config, "openai").unwrap_err();
    let r2 = lookup_provider(&config, "google").unwrap_err();
    let v1: serde_json::Value = serde_json::from_slice(&r1.to_bytes()).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&r2.to_bytes()).unwrap();
    assert_eq!(
        v1["detail"], v2["detail"],
        "different unknown providers must get identical error detail"
    );
}

#[test]
fn provider_lookup_and_destination_lookup_return_identical_responses() {
    // SECURITY: the client CANNOT tell these two apart; both give the same reason_code AND detail:
    //   (a) the provider is not in the config (`lookup_provider` fails);
    //   (b) the provider has no entry of its own in the allowlist (`find_destination_id` fails).
    let config = test_config();
    let mut policy = test_policy();
    policy.network.allowlist.clear(); // no entry at all

    // Case (a): the provider does not exist.
    let resp_a = lookup_provider(&test_checked_config(), "nonexistent").unwrap_err();
    let va: serde_json::Value = serde_json::from_slice(&resp_a.to_bytes()).unwrap();

    // Case (b): the provider exists but has no entry of its own.
    let provider = find_provider(&config, "anthropic").unwrap();
    let resp_b = find_destination_id(provider, &policy).unwrap_err();
    let vb: serde_json::Value = serde_json::from_slice(&resp_b.to_bytes()).unwrap();

    // They MUST be the same, or a client could find out which providers are configured.
    assert_eq!(va["status"], vb["status"], "status must be identical");
    assert_eq!(
        va["reason_code"], vb["reason_code"],
        "reason_code must be identical"
    );
    assert_eq!(va["detail"], vb["detail"], "detail must be identical");
}
