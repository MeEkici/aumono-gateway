//! `gateway add` and `gateway pin` next to the running daemon: what they refuse before they stop
//! it, a key exactly at the limit, and a plan that a confirmation overtakes.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod provider_cmd`). ⛔ PATH TRAP: `super::`
//! is `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// With the real daemon: `gateway add` reads the chain at its passphrase step and refuses a policy
/// file that is not the last confirmed one THERE, before it asks for the key and before it stops
/// the daemon. Afterwards the daemon still answers, both files keep every byte, no secret is in the
/// store, and the chain has neither `POLICY_UPDATED` nor `SECRET_STORE_WRITE`.
///
/// ⛔ The daemon starts with the ANCHORED state, since its start checks the anchor itself; the file
/// is changed only afterwards.
#[test]
fn e2e_add_refuses_an_unanchored_policy_file_before_stopping_the_daemon() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let confirmed = std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json");
    let changed = tamper_policy_file(home);
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );

    let (code, _, stderr) = run_cli_pty(
        home,
        &["add", "anthropic"],
        "y\ny\ntest-passphrase-ok\nsk-v4-never-stored\n",
    );
    assert_eq!(
        code, 1,
        "a state of the files that is not confirmed MUST be rejected: {stderr}"
    );
    assert!(
        stderr.ends_with(&format!(
            "error: {}\nhint:  run 'gateway policy confirm' first\n",
            anchor_mismatch(&confirmed, &changed)
        )),
        "the message names the reason of the boundary and the way out: {stderr}"
    );

    // The refusal came BEFORE the daemon was stopped: it still answers.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "the daemon MUST still run: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "the key must never have reached the store"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    let kinds: Vec<String> = stopped_chain(home)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        !kinds
            .iter()
            .any(|k| k == "POLICY_UPDATED" || k == "SECRET_STORE_WRITE"),
        "neither an anchor nor a secret for the state that is not confirmed: {kinds:?}"
    );
}

/// With the real daemon: `gateway add` refuses a key that is not allowed before it stops the
/// daemon, makes backup copies or calls the writing core. Two cases against the same running
/// daemon: a line one byte over the limit fails at the reader of stdin, a character outside ASCII
/// at the store's rule for writing; each message names the rule and never the value. Afterwards the
/// daemon still answers, both files keep every byte, no secret is in the store, and the chain has
/// neither `SECRET_STORE_REJECTED` nor `PROVIDER_ROLLBACK`.
/// ⛔ Without a terminal and with `--confirm`: a PTY in canonical mode delivers at most 4095 bytes
/// of a line
/// (`test_support_terminal_tests.rs::a_terminal_line_over_the_kernel_buffer_reaches_the_reader_cut`),
/// so the 4097 bytes would never arrive there as one line, and the cell would measure the terminal
/// instead of the reader.
/// ⛔ The limit is a literal here and not the constant of the program.
#[test]
fn e2e_add_rejects_a_bad_key_before_stopping_the_daemon() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );

    let cases: [(&str, String, &str, &str); 2] = [
        (
            "4097 Bytes",
            "k".repeat(4097),
            "error: read API key: line longer than 4096 bytes",
            "kkkkkkkk",
        ),
        (
            "not ASCII",
            "sk-z\u{fc}rich-key".to_string(),
            "error: API key: invalid secret value: secret value must be ASCII",
            "rich-key",
        ),
    ];
    for (what, key, expected, piece) in &cases {
        assert!(
            key.contains(piece),
            "fixture: {what}: the piece comes from the value"
        );
        let stdin = format!("test-passphrase-ok\n{key}\n");
        let (code, _, stderr) = run_cli(home, &["add", "anthropic", "--confirm"], &stdin);
        assert_eq!(
            code, 1,
            "{what}: a key that is not allowed MUST be rejected: {stderr}"
        );
        assert_line(&stderr, expected);
        assert!(
            !stderr.contains(piece),
            "{what}: the rejected value is not in the message: {stderr}"
        );
        assert!(
            !stderr.contains("daemon stopped"),
            "{what}: the daemon is not stopped for a wrong input: {stderr}"
        );
        assert!(
            !stderr.contains("store API key"),
            "{what}: the rejection comes BEFORE the core that writes, not in it: {stderr}"
        );
    }

    // The refusal came BEFORE the daemon was stopped: it still answers.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "the daemon MUST still run: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "config and policy are byte-identical"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "no key has reached the store"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    let kinds: Vec<String> = stopped_chain(home)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        !kinds.iter().any(|k| k == "SECRET_STORE_REJECTED"
            || k == "PROVIDER_ROLLBACK"
            || k == "POLICY_UPDATED"
            || k == "SECRET_STORE_WRITE"),
        "neither a reject of the store nor a rollback nor an anchor for a wrong input: {kinds:?}"
    );
}

/// The counterpart with the real daemon: a key exactly at the limit is accepted. The daemon is
/// stopped, the provider is added, the whole secret is under its name, and the chain has
/// `SECRET_STORE_WRITE` and `POLICY_UPDATED`; the last lines name the stop, what was done, and how
/// to start again.
#[test]
fn e2e_add_accepts_a_key_exactly_at_the_limit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);

    let at_limit = "k".repeat(4096);
    let stdin = format!("test-passphrase-ok\n{at_limit}\n");
    let (code, _, stderr) = run_cli(home, &["add", "anthropic", "--confirm"], &stdin);
    assert_eq!(
        code, 0,
        "a key exactly at the limit MUST be accepted: {stderr}"
    );
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(
        lines.first(),
        Some(&"  daemon:       running - will be stopped"),
        "the stop is named before anything is agreed to: {stderr}"
    );
    assert_eq!(
        lines.get(lines.len().saturating_sub(3)..),
        Some(
            &[
                "daemon stopped.",
                "provider 'anthropic' added.",
                "daemon was stopped. restart with: gateway start",
            ][..]
        ),
        "the part that writes stops the daemon, enters the provider and names the restart: {stderr}"
    );
    reaper.join().expect("reaper join").expect("daemon wait");

    let kinds: Vec<String> = stopped_chain(home)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        kinds.iter().any(|k| k == "SECRET_STORE_WRITE"),
        "the secret is written: {kinds:?}"
    );
    assert!(
        kinds.iter().any(|k| k == "POLICY_UPDATED"),
        "the state is anchored: {kinds:?}"
    );
    let stored = stored_secret(home, "anthropic-api-key");
    assert!(
        stored == at_limit,
        "the key is stored in full under its name: {} bytes",
        stored.len()
    );
}

/// The proof from the passphrase step is bound to the state that `add` READ. If the file is changed
/// AND confirmed (`gateway policy confirm`) between the passphrase and the input of the key, the
/// writing core refuses the outdated plan: the file keeps the confirmed state, the last anchor is
/// its `POLICY_ACTIVATED`, and there is no `POLICY_UPDATED` and no secret in the store. Without
/// this binding the plan would overwrite a state that was just confirmed, and anchor its own.
#[test]
fn e2e_add_refuses_a_plan_whose_source_was_reanchored_meanwhile() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let home_owned = home.to_path_buf();
    let source = std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json");
    let mut confirmed = String::new();

    let (code, _, stderr) = run_cli_pty_staged(
        home,
        &["add", "anthropic"],
        "y\ny\ntest-passphrase-ok\n",
        "API key for anthropic",
        || {
            confirmed = tamper_policy_file(&home_owned);
            // With a time limit: if `add` held a lock while it waits for input, this confirmation
            // would fail with a message instead of stopping the suite.
            let (code, _, stderr) = run_cli_within(
                &home_owned,
                &["policy", "confirm", "--confirm"],
                "test-passphrase-ok\n",
                std::time::Duration::from_secs(120),
            )
            .expect("fixture: confirming the changed state ends within 120 s");
            assert_eq!(code, 0, "fixture: confirm of the changed state: {stderr}");
        },
        "sk-v4-never-stored\n",
    );
    assert_eq!(code, 1, "an outdated plan MUST be rejected: {stderr}");
    assert!(
        stderr.ends_with(&format!(
            "error: policy anchor: {}\n",
            anchor_mismatch(&confirmed, &source)
        )),
        "the rejection comes from the core that writes and names the reason: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json"),
        confirmed,
        "the file still has the confirmed state: the outdated plan did not overwrite it"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "the key must never have reached the store"
    );
    let audit = stopped_chain(home);
    assert_eq!(
        crate::audit::last_policy_anchor(&audit).expect("the anchor is readable"),
        Some(crate::policy::policy_hash(&confirmed).expect("can be hashed")),
        "the newest anchor is the confirmation of the changed state"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_UPDATED"),
        "no anchor for the outdated plan"
    );
}

// -- `pin` next to the running daemon --

/// The provider of the two cells for `pin`.
const PIN_PROVIDER: &str = "pin-ai";

/// Sets up `home` with the provider [`PIN_PROVIDER`], added through the guided setup of the
/// operator (a provider of one's own with a key), and starts a daemon on it. No step reaches the
/// network.
/// Fixture trap: without a terminal, `add` takes one line for each question of the dialog (host,
/// port, path, auth, version, model field), then the passphrase and the key.
fn home_with_a_provider_and_a_daemon(home: &std::path::Path) -> (DaemonGuard, Reaper) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", PIN_PROVIDER, "--confirm"],
        "pin-ai.invalid\n\n/v1/messages\n2\n\n\ntest-passphrase-ok\nsk-pin-daemon-fixture-key\n",
    );
    assert_eq!(code, 0, "fixture: add: {stderr}");
    let policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(home.join(POLICY_FILE)).expect("fixture: the policy reads"),
    )
    .expect("fixture: the policy loads");
    let allow_id = crate::policy_schema::provider_allowlist_id(PIN_PROVIDER);
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == allow_id)
        .expect("fixture: the entry of the provider");
    crate::test_support::assert_reserved_host(&entry.host);
    start_daemon_for_test(home)
}

/// Stops the daemon of a cell with `gateway stop` and returns the kinds of the records of its
/// chain.
fn stop_and_list_kinds(home: &std::path::Path, reaper: Reaper) -> Vec<String> {
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stopped_chain(home)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

/// A wrong passphrase for `pin` fails at the hull of the root file before the daemon is stopped: it
/// keeps running, and nothing was fetched.
/// Fixture trap: the wrong passphrase needs at least 15 characters, or the rule for its length
/// would answer instead of the hull; at a terminal `pin` asks three times, so the input has it
/// three times.
#[test]
fn e2e_pin_with_a_wrong_passphrase_leaves_the_running_daemon_running() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (daemon, reaper) = home_with_a_provider_and_a_daemon(home);

    let (code, _, stderr) = run_cli_pty(
        home,
        &["pin", PIN_PROVIDER],
        &"a-wrong-passphrase-for-pin\n".repeat(3),
    );
    let running = daemon.try_wait().expect("fixture: try_wait").is_none();
    assert!(running, "the daemon must keep running: {stderr}");
    assert_eq!(code, 1, "pin: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "error: key_root.bin does not open with this passphrase"),
        "{stderr}"
    );
    assert!(!stderr.contains("daemon stopped."), "{stderr}");
    let announced = stderr.find("  daemon:       running - will be stopped");
    let asked = stderr.find("Passphrase: ");
    assert!(
        announced.is_some() && announced < asked,
        "the stop is named before the passphrase: {stderr}"
    );

    let kinds = stop_and_list_kinds(home, reaper);
    assert!(
        !kinds.iter().any(|k| k.starts_with("NET_EGRESS")),
        "no fetch took place: {kinds:?}"
    );
}

/// While the kill switch is on, `pin` ends before the daemon is stopped: it keeps running, nothing
/// was fetched, and the message names the way out.
/// Fixture trap: at a terminal every prompt waits for input; the two "n" behind the passphrase end
/// every further prompt for one.
#[test]
fn e2e_pin_under_the_kill_switch_leaves_the_running_daemon_running() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (daemon, reaper) = home_with_a_provider_and_a_daemon(home);
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "");
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");

    let (code, _, stderr) = run_cli_pty(home, &["pin", PIN_PROVIDER], "test-passphrase-ok\nn\nn\n");
    let running = daemon.try_wait().expect("fixture: try_wait").is_none();
    assert!(running, "the daemon must keep running: {stderr}");
    assert_eq!(code, 1, "pin: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "error: kill switch is active - run 'gateway kill-switch off' first"),
        "{stderr}"
    );
    assert!(!stderr.contains("daemon stopped."), "{stderr}");

    let kinds = stop_and_list_kinds(home, reaper);
    assert!(
        kinds.iter().any(|k| k == "KILL_SWITCH_TRIGGERED"),
        "fixture: the kill switch was on: {kinds:?}"
    );
    assert!(
        !kinds.iter().any(|k| k.starts_with("NET_EGRESS")),
        "no fetch took place: {kinds:?}"
    );
}

/// `pin` refuses a policy file that is not the last confirmed one before the daemon is stopped: it
/// keeps running, and the message names the way out.
/// Fixture trap: at a terminal every prompt waits for input; the two "n" behind the passphrase end
/// every further prompt for one.
#[test]
fn e2e_pin_on_an_unconfirmed_policy_leaves_the_running_daemon_running() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (daemon, reaper) = home_with_a_provider_and_a_daemon(home);
    let policy_path = home.join(POLICY_FILE);
    let confirmed = std::fs::read_to_string(&policy_path).expect("fixture: the policy reads");
    let mut policy: serde_json::Value =
        serde_json::from_str(&confirmed).expect("fixture: the policy is JSON");
    policy["metadata"]["created_at"] = serde_json::json!("2026-01-02T00:00:00Z");
    let changed = serde_json::to_string_pretty(&policy).expect("fixture: the policy serializes");
    crate::policy_schema::Policy::parse(&changed).expect("fixture: the changed policy loads");
    assert_ne!(
        crate::policy::policy_hash(&changed).expect("fixture: the changed policy hashes"),
        crate::policy::policy_hash(&confirmed).expect("fixture: the confirmed policy hashes"),
        "fixture: the change moves the hash"
    );
    crate::persist::atomic_write(&policy_path, changed.as_bytes())
        .expect("fixture: write the changed policy");

    let (code, _, stderr) = run_cli_pty(home, &["pin", PIN_PROVIDER], "test-passphrase-ok\nn\nn\n");
    let running = daemon.try_wait().expect("fixture: try_wait").is_none();
    assert!(running, "the daemon must keep running: {stderr}");
    assert_eq!(code, 1, "pin: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "hint:  run 'gateway policy confirm' first"),
        "{stderr}"
    );
    assert!(!stderr.contains("daemon stopped."), "{stderr}");

    let kinds = stop_and_list_kinds(home, reaper);
    assert!(
        !kinds.iter().any(|k| k.starts_with("NET_EGRESS")),
        "no fetch took place: {kinds:?}"
    );
}
