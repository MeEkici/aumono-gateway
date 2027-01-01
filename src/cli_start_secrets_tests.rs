//! Whether the start needs secrets: the decision `config_requires_secret_store`, each condition
//! alone, with and without the mock connector; a start with only tunnels and no secret store; and a
//! provider with a key and no secret store, which ends the start with the message about the
//! credentials. Included via `#[path]` in `cli_tests.rs` (`mod start_secrets`). ⛔ PATH TRAP:
//! `super::` is `cli::tests` here, NOT `cli`.

use super::*;

// -- Whether a secret store is needed --

/// Each condition of the decision alone: offline, a mock provider and an auth header; and one
/// provider among several is enough.
#[cfg(feature = "mock-connector")]
#[test]
fn config_requires_secret_store_cells() {
    use crate::config::{GatewayConfig, MockConfig, MockMode, ProviderDescriptor};
    let auth = crate::config::anthropic_descriptor();
    let mut no_auth = crate::config::anthropic_descriptor();
    no_auth.meta.auth_header_name = String::new();
    no_auth.meta.auth_header_prefix = String::new();
    let mut mock_no_auth = crate::config::anthropic_descriptor();
    mock_no_auth.mock = Some(MockConfig {
        mode: MockMode::Ok,
        status_code: 200,
        latency_ms: 0,
    });
    mock_no_auth.meta.auth_header_name = String::new();
    mock_no_auth.meta.auth_header_prefix = String::new();
    let mut mock_with_auth = crate::config::anthropic_descriptor();
    mock_with_auth.mock = Some(MockConfig {
        mode: MockMode::Ok,
        status_code: 200,
        latency_ms: 0,
    });
    let cfg = |providers: Vec<ProviderDescriptor>| GatewayConfig {
        socket_group: None,
        door_port: None,
        providers,
    };

    // Offline always wins, also with a provider that has an auth header.
    assert!(!crate::cli_util::config_requires_secret_store(
        true,
        &cfg(vec![auth.clone()])
    ));
    // Online without a provider needs no store (only tunnels, POLICY_SPEC §11).
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![])
    ));
    // Online with a mock provider without an auth header: the mock never loads a secret.
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![mock_no_auth.clone()])
    ));
    // Online with a mock provider WITH an auth header: being a mock is enough.
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![mock_with_auth.clone()])
    ));
    // Online with a real provider WITHOUT an auth header needs no secret.
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![no_auth.clone()])
    ));
    // Online with a real provider with an auth header: the store is required.
    assert!(crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![auth.clone()])
    ));
    // ONE provider that needs a secret is enough among others that do not.
    assert!(crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![mock_with_auth, no_auth, auth])
    ));
}

/// The same decision as it is in the RELEASE, without the mock connector: only offline and the auth
/// header matter there. Without this cell no test would cover the variant that is delivered.
#[cfg(not(feature = "mock-connector"))]
#[test]
fn config_requires_secret_store_cells_without_mock() {
    use crate::config::{GatewayConfig, ProviderDescriptor};
    let auth = crate::config::anthropic_descriptor();
    let mut no_auth = crate::config::anthropic_descriptor();
    no_auth.meta.auth_header_name = String::new();
    no_auth.meta.auth_header_prefix = String::new();
    let cfg = |providers: Vec<ProviderDescriptor>| GatewayConfig {
        socket_group: None,
        door_port: None,
        providers,
    };

    // Offline always wins, also with a provider that has an auth header.
    assert!(!crate::cli_util::config_requires_secret_store(
        true,
        &cfg(vec![auth.clone()])
    ));
    // Online without a provider needs no store (only tunnels, POLICY_SPEC §11).
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![])
    ));
    // Online with a real provider WITHOUT an auth header needs no secret.
    assert!(!crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![no_auth.clone()])
    ));
    // Online with a real provider with an auth header: the store is required.
    assert!(crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![auth.clone()])
    ));
    // ONE provider that needs a secret is enough among others that do not.
    assert!(crate::cli_util::config_requires_secret_store(
        false,
        &cfg(vec![no_auth, auth])
    ));
}

/// Prepares the home ([`seed_anchored_start_home`]) and spawns a `start` under a [`DaemonGuard`],
/// with the passphrase on stdin; stderr can be read for the messages.
fn spawn_start_after_anchored_policy(
    home: &Path,
    policy_json: &str,
    config_toml: Option<&str>,
) -> DaemonGuard {
    use std::io::Write;
    use std::process::{Command, Stdio};
    seed_anchored_start_home(home, policy_json, config_toml);
    let child = DaemonGuard::spawn(
        Command::new(test_helpers::gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
    );
    {
        let mut si = child.take_stdin().expect("start stdin");
        si.write_all(crate::secret_store::tests::TEST_PASS).unwrap();
        si.write_all(b"\n").unwrap();
    }
    child
}

#[test]
fn e2e_start_tunnel_only_online_without_secret_store_succeeds() {
    // Online with a capability for `net.tunnel` and no provider, the start needs NO secrets.gwss
    // (POLICY_SPEC §11: nothing ever loads a secret). If it fails all the same, the check with
    // `try_wait` below prints stderr.
    // The fixture checks that the policy parses.
    crate::policy_schema::Policy::parse(&online_start_policy(true))
        .expect("fixture: tunnel-only policy must parse");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    // Only tunnels means NO providers: the config has the empty list, which `config::load` accepts.
    let child = spawn_start_after_anchored_policy(
        home,
        &online_start_policy(true),
        Some("providers = []\n"),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut es) = child.take_stderr() {
                err = crate::test_support::diagnostic_text(&mut es);
            }
            panic!(
                "start must keep running without a secret store, exited {status:?}; stderr: {err}"
            );
        }
        if home.join(crate::cli_util::SOCKET_FILE).exists() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon socket did not appear within 20s"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // SAFETY: SIGTERM for the own child (its PID is from `child.id()`).
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let out = child.wait_with_output();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "graceful stop must exit 0; stderr: {stderr}"
    );
    let audit = load_test_audit(home);
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "GATEWAY_STARTED"));
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "GATEWAY_STOPPED"));
}

/// Online with a real provider that has an auth header and without a secret store, the start ends
/// in I8: exit 1 and exactly this line, which names the REAL condition, that credentials are
/// needed. The hint covers both cases, a key that was never stored and a store that is lost. With
/// this fixture config and policy fit each other (I5); the counterpart is
/// `e2e_start_config_policy_mismatch_fails_names_the_boundary`.
#[test]
fn e2e_start_auth_provider_without_store_fails_names_credentials() {
    let policy = online_start_policy(false);
    crate::policy_schema::Policy::parse(&policy).expect("fixture: online policy must parse");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    seed_anchored_start_home(home, &policy, Some(&anthropic_start_config(443)));
    let (code, _, stderr) = start_within_deadline(home);
    assert_eq!(code, 1, "must fail-closed without store; stderr: {stderr}");
    assert!(
        stderr.ends_with(
            "error: provider requiring credentials configured but no secrets found\n\
             hint:  run 'gateway secret set <provider>-api-key'  (e.g. anthropic-api-key); if \
             secrets.gwss was lost, restore the gateway home from your backup\n"
        ),
        "the message line must name the credentials condition: {stderr}"
    );
}
