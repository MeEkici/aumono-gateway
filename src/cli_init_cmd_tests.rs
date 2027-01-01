//! The command `init`: the directory, `config.toml`, the policy and the root file with their modes,
//! no second `init` on the same home, the output that names every file it creates, a state that is
//! also consistent online, and the secret store in the same home.
//! Included via `#[path]` in `cli_tests.rs` (`mod init_cmd`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- `gateway init` --

#[test]
fn init_creates_home_dir_and_config() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    let result = dispatch_with_passphrase(
        &args(&["gateway", "init"]),
        abs(&home),
        test_pass_reader,
        test_line_reader,
    );
    assert_eq!(result, 0, "init must succeed");
    assert!(home.exists(), "home dir must exist");
    let config_path = home.join("config.toml");
    assert!(config_path.exists(), "config.toml must exist");
    // The config loads.
    let config = crate::config::load(&config_path).expect("config must be valid");
    // `CORE_CHARTA` §4: `init` enters NO provider. An external one is only used after
    // `gateway add`, where the operator allows its host.
    assert!(
        config.providers.is_empty(),
        "init must not enter a provider in advance, found: {:?}",
        config
            .providers
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
    );
    // The audit is NOT empty: its only record is GATEWAY_INIT with an HMAC, so the chain needs the
    // key from the beginning (I-45 (a)).
    let audit_path = home.join("audit.json");
    assert!(audit_path.exists(), "audit.json must exist");
    let audit = load_test_audit(&home);
    assert_eq!(
        audit.len(),
        1,
        "audit must contain exactly the GATEWAY_INIT anchor after init"
    );
}

#[test]
fn init_refuses_overwrite_existing_config() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    // The first `init`.
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    // The second one has to fail, since the home is not empty any more.
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        1
    );
}

#[test]
fn init_config_permissions_0600() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(home.join("config.toml")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn init_home_dir_permissions_0700() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&home).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }
}

#[test]
fn init_creates_policy_json() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    assert!(
        home.join(POLICY_FILE).exists(),
        "init must create policy.json"
    );
}

#[test]
fn init_policy_roundtrip_valid() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let json = std::fs::read_to_string(home.join(POLICY_FILE)).unwrap();
    let policy = crate::policy_schema::Policy::parse(&json)
        .expect("init-generated policy must pass validation");
    assert_eq!(policy.policy_version, "1");
    assert!(policy.network.offline_mode);
    assert_eq!(policy.capabilities.len(), 1);
    assert_eq!(policy.capabilities[0].action, "gateway.bind");
}

#[test]
fn init_policy_subject_matches_uid() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let json = std::fs::read_to_string(home.join(POLICY_FILE)).unwrap();
    let policy = crate::policy_schema::Policy::parse(&json).unwrap();
    let uid = unsafe { libc::getuid() };
    let expected = format!("uid:{uid}");
    assert_eq!(policy.subjects[0].id, expected);
    assert_eq!(policy.bindings[0].subject_id, expected);
}

#[test]
fn init_policy_permissions_0600() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(home.join(POLICY_FILE)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}

// -- The secret store after `init` --

#[test]
fn init_then_secret_set_uses_same_dir() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("integration");
    // 1. `init`.
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    assert!(home.join("config.toml").exists());
    assert!(home.join("audit.json").exists());
    // 2. The secret store in the same home, with the key from its root file.
    let store = crate::secret_store::FileSecretStore::new(&home);
    let mut audit = load_test_audit(&home);
    let key = derive_test_store_key(&home);
    let val = crate::secret::SecretValue::new("test-api-key-value".to_string());
    store
        .store("api-key", &val, &key, &mut audit, "uid:9999")
        .unwrap();
    // 3. The secret can be read again, and the audit has records.
    let loaded = store.load("api-key", &key, &mut audit, "uid:9999").unwrap();
    assert_eq!(loaded.value().expose(), "test-api-key-value");
    assert!(!audit.is_empty(), "audit must have events after secret set");
    // 4. The chain is valid.
    assert!(audit.verify_chain().is_ok(), "audit chain must be valid");
}

// -- The state after `init` is consistent online too --

/// `CORE_CHARTA` §4 (an external provider is only used after the user has allowed it): after `init`
/// the config must NOT have a provider that the policy does not know.
///
/// This cell is about the state that `init` leaves; [`e2e_add_openai_on_fresh_home_succeeds`] then
/// runs `add` on it. The start checks the same consistency (`cli_boot.rs::boot_i5_policy`), so a
/// provider without an entry in the policy would not only stop `add`.
#[test]
fn init_leaves_no_provider_without_policy_entry() {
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

    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("config must load");
    let policy_json =
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy must be readable");
    let mut policy = crate::policy_schema::Policy::parse(&policy_json).expect("policy must parse");

    // ⛔ `cli_util::check_config_policy_consistency` returns Ok AT ONCE for an offline policy, so
    // the cell has to switch it online.
    assert!(
        policy.network.offline_mode,
        "precondition: init MUST write offline_mode=true"
    );
    policy.network.offline_mode = false;

    if let Err(msg) = check_config_policy_consistency(&config, &policy) {
        panic!(
            "the state of init MUST be consistent online too: a provider entered by init without \
             an entry in the allowlist blocks the first 'gateway add': {msg}"
        );
    }
}

/// In a home right after `init`, `gateway add openai` HAS to succeed, with the guided setup as for
/// every name without a template, and has to create exactly the provider that was described.
///
/// `add` switches the policy online and then checks ALL providers of the config
/// (`cli_add.rs::AddDescribed::plan`, `check_config_policy_consistency`), so one without an entry
/// in the allowlist would make it fail, also if it has nothing to do with the new one.
///
/// ⛔ It needs a terminal, since `cmd_add` asks its questions there unless `--confirm` is given. The
/// input has the order of the questions: the dialog (`config_tests.rs::BEARER_ANSWERS`), the
/// preview, going online, allowing the host, the passphrase and the API key.
#[test]
fn e2e_add_openai_on_fresh_home_succeeds() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, _, stderr) = run_cli_pty(
        home,
        &["add", "openai"],
        &format!(
            "{}y\ny\ny\ntest-passphrase-ok\nsk-test-openai-key\n",
            crate::config::tests::BEARER_ANSWERS
        ),
    );
    assert_eq!(
        code, 0,
        "'add openai' MUST go through on a fresh home: {stderr}"
    );

    // The provider is in the config with the answers, AND its own entry is in the allowlist with
    // their destination.
    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("config must load");
    assert_eq!(
        crate::config::find_provider(&config, "openai"),
        Some(&crate::config::tests::bearer_provider()),
        "openai MUST be in the config with the answers after 'add'"
    );
    let policy_json =
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy must be readable");
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("policy must parse");
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|a| a.id == "allow_openai")
        .expect("the own entry of openai MUST be in the allowlist");
    assert_eq!(
        (entry.host.as_str(), entry.port),
        ("api.openai.com", 443),
        "the own entry MUST have the target that was answered"
    );
    // The state is consistent as a whole.
    assert!(
        check_config_policy_consistency(&config, &policy).is_ok(),
        "the state after 'add' MUST be consistent"
    );
}

// -- The output of `init` tells the operator which files there are --

/// What `cli_init.rs::cmd_init` prints at the end HAS to name EVERY file that `init` creates, since
/// the operator makes the backup by that list.
///
/// Two files are easily forgotten. Without the tail anchor there is no start
/// (`AUDIT_HMAC_SPEC` §7 »Pruefen«), and it is never made anew silently: the operator has to do
/// that with the passphrase. Without `kill-switch.sig` a running daemon denies every request
/// (`e2e_kill_switch_sig_only_deletion_fails_closed`), and while the kill switch is on,
/// `kill_switch.rs::ks_state_gap` refuses `off`.
///
/// ⛔ The expected names come from the DIRECTORY and not from a list here, so a file that is added
/// later makes this cell fail if the output does not name it.
#[test]
fn init_output_names_every_created_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    // The two files are there; no line of `init` itself writes them, but the save of the chain
    // (`audit_save.rs::persist_tail_anchor`) and the one of the kill switch
    // (`kill_switch::save_signed_state`).
    for f in [
        crate::audit::AUDIT_ANCHOR_FILE,
        crate::cli_util::KILL_SWITCH_SIG_FILE,
    ] {
        assert!(
            home.join(f).exists(),
            "precondition: init MUST create '{f}'"
        );
    }

    let mut missing: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(home).expect("home must be readable") {
        let name = entry.expect("dir entry").file_name();
        let name = name.to_string_lossy().to_string();
        let path = format!(" {}", home.join(&name).display());
        if !stdout.lines().any(|line| line.ends_with(&path)) {
            missing.push(name);
        }
    }
    missing.sort();
    assert!(
        missing.is_empty(),
        "the output of init MUST name every file it created, missing: {missing:?}\n--- stdout \
         ---\n{stdout}"
    );
}

// -- The root file --

#[test]
fn init_creates_the_key_root_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let root_path = home.join(KEY_ROOT_FILE);
    assert!(
        root_path.exists(),
        "the key root file must exist after init"
    );
    let data = std::fs::read(&root_path).unwrap();
    assert_eq!(
        data.len(),
        117,
        "the key root file must be 117 bytes: mark 4, version 1, per wrap salt 16 and wrap 40"
    );
    // There is nothing under the old names `audit_hmac.salt` and `key_root.salt`.
    assert!(
        !home.join("audit_hmac.salt").exists() && !home.join("key_root.salt").exists(),
        "init writes the key root under one name only"
    );
}

#[test]
fn init_key_root_file_permissions_0600() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(home.join(KEY_ROOT_FILE)).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the key root file must be 0600"
        );
    }
}

/// The operator makes the backup by the output of `init`, so it names the root file with its name
/// and its path.
#[test]
fn init_output_names_the_key_root_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    let (code, stdout, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    assert_line(
        &stdout,
        &format!("  key-root: {}", home.join("key_root.bin").display()),
    );
    assert!(!stdout.contains("salt"), "stdout: {stdout}");
}

#[test]
fn init_key_root_file_not_overwritten_on_second_init() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("gw-home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let root1 = std::fs::read(home.join(KEY_ROOT_FILE)).unwrap();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        1,
        "a second init refuses the home that is not empty"
    );
    let root2 = std::fs::read(home.join(KEY_ROOT_FILE)).unwrap();
    assert_eq!(
        root1, root2,
        "the key root file must not change on second init"
    );
}
