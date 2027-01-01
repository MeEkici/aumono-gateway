//! The mock provider at the start: refused without `--allow-mock`, accepted with it, its record
//! `MOCK_PROVIDER_ACTIVE`, a real provider that is never a mock, a mock provider that needs no
//! allowlist entry of its own, and the release, in which a config with a mock does not load.
//! Included via `#[path]` in `cli_tests.rs` (`mod mock_guard`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- A mock provider only with `--allow-mock` --

/// A home whose config has a mock provider.
#[cfg(feature = "mock-connector")]
fn setup_mock_start_dir(policy_json: &str) -> tempfile::TempDir {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    // ⚠ The root file STAYS (I-45 (a), see `setup_start_dir`).
    // The config with the mock provider.
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), policy_json).unwrap();
    // The anchor (`POLICY_SPEC` §3.4), as in `setup_start_dir`.
    let mut audit = load_test_audit(home);
    crate::cli_util::anchor_policy(policy_json, &mut audit, "uid:9999")
        .expect("fixture: policy must be anchorable");
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: audit save");
    dir
}

/// A program built without the mock connector refuses a config with a mock provider. This cell uses
/// the built program; `config::tests::release_build_rejects_mock_config` checks only the parsing.
///
/// ⚠ It uses `list` and not `start`, although both load the config with `config::load`: if the
/// config loaded, `start` would go on as a daemon, and the cell would end only at the time limit of
/// `run_cli` without the reason. LIMIT: so the cell does NOT cover the order of the steps in a
/// start.
///
/// ⚠ FIXTURE TRAP: that the exit code is not 0 would say nothing alone; the text on stderr has to
/// name the unknown field `mock`. The second part, with the same config WITHOUT that section, shows
/// that the fixture itself loads.
#[cfg(not(feature = "mock-connector"))]
#[test]
fn release_binary_rejects_mock_config_at_load() {
    const PROVIDER: &str = r#"
[[providers]]
name = "test-mock"
host = "mock.local"
port = 443

[providers.meta]
api_version = ""
content_type = "application/json"
api_path = "/v1/mock"
auth_header_name = "x-api-key"
auth_header_prefix = ""
version_header_name = ""
model_field_name = "model"
"#;

    // ⚠ The config of `init` has `providers` already, so appending would give the wrong error,
    // `duplicate key`; the file is REPLACED.
    let with_mock = {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "fixture: init must succeed; stderr: {stderr}");
        let toml = format!(
            "{PROVIDER}\n[providers.mock]\nmode = \"ok\"\nstatus_code = 200\nlatency_ms = 0\n"
        );
        std::fs::write(home.join(CONFIG_FILE), toml).expect("write config");
        let (code, _, stderr) = run_cli(home, &["list"], &init_stdin());
        assert_ne!(code, 0, "release binary must refuse a mock config");
        stderr
    };
    assert_eq!(
        with_mock,
        "error: config parse: TOML parse error at line 16, column 12: unknown field `mock`, \
         expected one of `name`, `host`, `port`, `meta`\nhint:  correct config.toml or restore it \
         from your backup\n"
    );

    // Without that section the same fixture loads, so the error above comes from the section.
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed; stderr: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), PROVIDER).expect("write config");
    let (_, _, clean) = run_cli(home, &["list"], &init_stdin());
    assert!(
        !clean.contains("unknown field"),
        "without the mock section the config must load; got: {clean}"
    );
}

/// ⚠ This cell exists ONLY with the feature: without it a `start` fails already when it parses the
/// config, and never gets to the check for `--allow-mock`;
/// `config::tests::release_build_rejects_mock_config` is about that.
#[cfg(feature = "mock-connector")]
#[test]
fn start_mock_without_flag_rejected() {
    let dir = setup_mock_start_dir(test_offline_policy());
    let (code, _, stderr) = start_within_deadline(dir.path());
    assert_eq!(code, 1, "mock without --allow-mock must fail: {stderr}");
    assert_line(
        &stderr,
        "error: config contains mock provider(s) — use --allow-mock to allow",
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn start_mock_with_flag_accepted() {
    let dir = setup_mock_start_dir(test_offline_policy());
    let result = run_start_init(
        &args(&["gateway", "start", "--allow-mock"]),
        dir.path(),
        test_pass_reader,
    );
    assert_eq!(result, 0, "mock with --allow-mock must succeed");
}

#[cfg(feature = "mock-connector")]
#[test]
fn start_real_provider_ignores_allow_mock_flag() {
    let dir = setup_start_dir(test_offline_policy());
    // `--allow-mock` changes nothing for a real provider.
    let result = run_start_init(
        &args(&["gateway", "start", "--allow-mock"]),
        dir.path(),
        test_pass_reader,
    );
    assert_eq!(result, 0, "--allow-mock with real provider must succeed");
    // The exit code ALONE says little: with the flag it would be 0 also if `is_mock_provider` took
    // every provider for a mock. This assert shows that the real one is NOT taken for one.
    let audit = load_test_audit(dir.path());
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "MOCK_PROVIDER_ACTIVE"),
        "a real provider must NOT run as a mock"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn start_mock_active_audit_event() {
    let dir = setup_mock_start_dir(test_offline_policy());
    let result = run_start_init(
        &args(&["gateway", "start", "--allow-mock"]),
        dir.path(),
        test_pass_reader,
    );
    assert_eq!(result, 0);
    let audit = load_test_audit(dir.path());
    let mock_event = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "MOCK_PROVIDER_ACTIVE")
        .expect("MOCK_PROVIDER_ACTIVE event must exist");
    assert_eq!(
        mock_event.detail,
        "provider:test-mock;mode:ok;status_code:200;latency_ms:0"
    );
    assert_eq!(mock_event.provider, "test-mock");
}

/// Online a mock provider needs no allowlist entry of its own, since it has no destination in the
/// network. The same descriptor without `mock` does not fit the same policy, so only that field
/// decides.
#[cfg(feature = "mock-connector")]
#[test]
fn consistency_check_skips_mock_provider() {
    let mock_provider = crate::config::ProviderDescriptor {
        name: "test-mock".to_string(),
        host: "mock.local".to_string(),
        port: 443,
        meta: crate::config::ProviderMeta {
            api_version: "2026-10-21".to_string(),
            content_type: "application/json".to_string(),
            api_path: "/v1/mock".to_string(),
            auth_header_name: "x-api-key".to_string(),
            auth_header_prefix: String::new(),
            version_header_name: "anthropic-version".to_string(),
            model_field_name: "model".to_string(),
        },
        mock: Some(crate::config::MockConfig {
            mode: crate::config::MockMode::Ok,
            status_code: 200,
            latency_ms: 0,
        }),
    };
    // An online policy with only the own entry of `anthropic`.
    let policy = crate::policy_schema::Policy::parse(&test_online_policy()).unwrap();
    let config_with = |provider: crate::config::ProviderDescriptor| crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![provider],
    };
    assert!(
        check_config_policy_consistency(&config_with(mock_provider.clone()), &policy).is_ok(),
        "mock provider must be skipped in consistency check"
    );
    let mut real = mock_provider;
    real.mock = None;
    let msg = check_config_policy_consistency(&config_with(real), &policy)
        .expect_err("without the mock marker the same descriptor needs its own entry");
    assert_eq!(
        msg,
        "provider 'test-mock' (mock.local:443) has no allowlist entry 'allow_test-mock'"
    );
}
