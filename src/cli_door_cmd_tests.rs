//! `door on`, `door off`, `door show` and `tunnel allow`, `remove`, `list` with the built program:
//! the output, the files and the anchor, the questions at a terminal, the lock, and the reasons for
//! which a command ends before it writes.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod cmd`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// If the load dropped the last line of the chain, `door on` names it once, although it loads the
/// chain again under the short lock before the stop and when it writes.
#[test]
fn e2e_door_on_names_a_discarded_line_once() {
    let dir = initialized_home();
    let home = dir.path();
    let line = std::fs::read_to_string(home.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: read the chain")
        .lines()
        .count()
        .saturating_add(1);
    crate::cli::test_helpers::append_a_line_that_is_no_record(home);

    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );

    assert_eq!(code, 0, "door on: {stderr}");
    assert_eq!(
        crate::cli::test_helpers::discarded_line_warnings(&stderr),
        [format!(
            "warning: last line of the audit file (line {line}) is not valid JSON - discarded"
        )],
        "the command names the line once: {stderr}"
    );
}

/// `door on` shows the proxy setting exactly once: stdout has only the two lines for the tool, and
/// the policy has only the check value of the credential `gateway:<token>`. stderr has exactly the
/// lines of the plan and of what was done; no daemon runs here, so none is about stopping it. The
/// token is in no file of the home and not on stderr. The anchor names the operation and the
/// written policy.
#[test]
fn e2e_door_on_prints_the_proxy_setting_once_and_stores_only_its_check_value() {
    let dir = initialized_home();
    let home = dir.path();

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "door on: {stderr}");

    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "stdout carries exactly two lines: {stdout}");
    let token = lines[0]
        .strip_prefix("HTTPS_PROXY=http://gateway:")
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18080"))
        .unwrap_or_else(|| panic!("the first line is the proxy setting: {}", lines[0]));
    assert_eq!(token.len(), 43, "the token has 43 characters: {token}");
    assert!(
        token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "the token uses the base64url alphabet: {token}"
    );
    assert_eq!(lines[1], "NO_PROXY=127.0.0.1,localhost");

    let expected = [
        "door on 127.0.0.1:18080",
        "  config.toml:  door_port = 18080",
        "  policy.json:  cap_bind_loopback, network.door (new check value)",
        "what this trades:",
        "  - every program of this user account can reach the door",
        "  - whoever holds the token reaches the allowed targets",
        "  - no protection against an AI under your own account",
        "opening the door (--confirm)",
        "door configured.",
        "proxy setting - shown only now, the gateway keeps no copy:",
        "token lost: gateway door new-token",
        "start daemon with: gateway start",
    ];
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        expected,
        "stderr carries exactly these lines"
    );
    assert!(!stderr.contains(token), "the token is not on stderr");

    let config =
        crate::config::load(&home.join(crate::cli_util::CONFIG_FILE)).expect("the config loads");
    assert_eq!(config.door_port.map(std::num::NonZeroU16::get), Some(18080));

    let policy_json =
        std::fs::read_to_string(home.join(crate::cli_util::POLICY_FILE)).expect("the policy reads");
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy loads");
    let credential = crate::test_support::reference_base64(format!("gateway:{token}").as_bytes());
    assert_eq!(
        credential.len(),
        68,
        "51 bytes encode to 68 characters without padding"
    );
    assert_eq!(
        policy.network.door.as_ref().map(|d| d.token_sha256.clone()),
        Some(sha256_hex(format!("18080:{credential}").as_bytes())),
        "the policy carries the check value of the port and of `gateway:<token>`"
    );
    let cap = policy
        .capabilities
        .iter()
        .find(|c| c.id == "cap_bind_loopback")
        .expect("the bind right exists");
    assert_eq!(cap.action, "gateway.bind");
    assert_eq!(cap.scope, serde_json::json!({ "address": "127.0.0.1" }));
    assert_eq!(cap.limits.max_calls_per_minute, 60);
    let owner = policy
        .roles
        .iter()
        .find(|r| r.id == "r_owner")
        .expect("the owner role exists");
    assert!(
        owner
            .capability_refs
            .iter()
            .any(|r| r == "cap_bind_loopback"),
        "the owner role carries the bind right"
    );

    for (path, bytes) in home_files(home) {
        assert!(
            !contains(&bytes, token),
            "the token stands in {}",
            path.display()
        );
        assert!(
            !contains(&bytes, &credential),
            "the credential stands in {}",
            path.display()
        );
    }

    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.door".to_string(),
            "door_opened=18080".to_string(),
            "CLI_UPDATE".to_string(),
            "door".to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );
}

/// With the first target, `tunnel allow` adds the four parts of the subject `proxy` and the target
/// and switches the policy to online; `tunnel remove` of the last target takes all of it back, and
/// the policy has the same bytes as before. Upper and lower case in the host do not matter.
#[test]
fn e2e_tunnel_allow_then_remove_restores_the_policy_bytes() {
    let dir = initialized_home();
    let home = dir.path();
    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read(&policy_path).expect("fixture: the policy reads");
    let id = "tunnel_api.example.com:443";

    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", "API.Example.com:443", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "network mode: switching to ONLINE (--confirm)"),
        "stderr names the switch to online: {stderr}"
    );

    let allowed = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(&policy_path).expect("the policy reads"),
    )
    .expect("the policy loads");
    assert!(!allowed.network.offline_mode, "the policy is online");
    let entry = allowed
        .network
        .allowlist
        .iter()
        .find(|e| e.id == id)
        .expect("the target is allowed");
    assert_eq!(
        (
            entry.host.as_str(),
            entry.port,
            entry.ip_pins.len(),
            entry.cert_fingerprints.len()
        ),
        ("api.example.com", 443, 0, 0)
    );
    assert!(allowed
        .subjects
        .iter()
        .any(|s| s.id == "proxy" && s.is_enabled));
    assert!(allowed
        .roles
        .iter()
        .any(|r| r.id == "role_proxy" && r.capability_refs == ["cap_tunnel_proxy"]));
    assert!(allowed
        .bindings
        .iter()
        .any(|b| b.subject_id == "proxy" && b.role_ids == ["role_proxy"] && b.binding_enabled));
    let cap = allowed
        .capabilities
        .iter()
        .find(|c| c.id == "cap_tunnel_proxy")
        .expect("the tunnel right exists");
    assert_eq!(cap.action, "net.tunnel");
    assert_eq!(cap.scope, serde_json::json!({ "destinations": [id] }));
    assert_eq!(
        (
            cap.limits.max_calls_per_minute,
            cap.limits.max_payload_bytes,
            cap.limits.max_runtime_ms,
            cap.limits.max_output_bytes
        ),
        (600, Some(10_000_000_000), Some(0), Some(10_000_000_000))
    );
    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.tunnel".to_string(),
            format!("tunnel_allowed={id}"),
            "CLI_UPDATE".to_string(),
            id.to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );

    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "remove", "api.example.com:443", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "tunnel remove: {stderr}");
    assert!(
        stderr.lines().any(|l| l == "network mode set to OFFLINE."),
        "stderr names the switch to offline: {stderr}"
    );
    assert_eq!(
        std::fs::read(&policy_path).expect("the policy reads"),
        before,
        "allow then remove leaves the policy bytes as they were"
    );
    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.tunnel".to_string(),
            format!("tunnel_removed={id}"),
            "CLI_UPDATE".to_string(),
            id.to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );
}

/// The lines of the plan of `door on --port 18080`.
const DOOR_ON_PLAN_18080: [&str; 7] = [
    "door on 127.0.0.1:18080",
    "  config.toml:  door_port = 18080",
    "  policy.json:  cap_bind_loopback, network.door (new check value)",
    "what this trades:",
    "  - every program of this user account can reach the door",
    "  - whoever holds the token reaches the allowed targets",
    "  - no protection against an AI under your own account",
];

/// `door off` after `door on` restores the config and the policy to the bytes from before and
/// anchors the operation; a second `door off` first checks the passphrase and the state and then
/// has nothing to do.
#[test]
fn e2e_door_off_after_door_on_restores_both_files_and_a_second_off_unlocks_before_nothing_to_do() {
    let dir = initialized_home();
    let home = dir.path();
    let before = config_and_policy(home);
    let passphrase = format!("{PASSPHRASE}\n");

    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &passphrase,
    );
    assert_eq!(code, 0, "door on: {stderr}");
    let (code, stdout, stderr) = run_cli(home, &["door", "off", "--confirm"], &passphrase);
    assert_eq!(code, 0, "door off: {stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "door off",
            "  config.toml:  door_port removed",
            "  policy.json:  cap_bind_loopback, network.door removed",
            "closing the door (--confirm)",
            "door closed.",
            "start daemon with: gateway start",
        ],
        "stderr carries exactly these lines"
    );
    assert_eq!(config_and_policy(home), before);
    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.door".to_string(),
            "door_closed".to_string(),
            "CLI_UPDATE".to_string(),
            "door".to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "off", "--confirm"],
        "a-wrong-passphrase-for-the-door\n",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "error: key_root.bin does not open with this passphrase"),
        "{stderr}"
    );
    assert!(!stderr.contains("nothing to change"), "{stderr}");

    let (code, stdout, stderr) = run_cli(home, &["door", "off", "--confirm"], &passphrase);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "", "the door is already off - nothing to change.\n")
    );
}

/// If the parts of the door are missing in files that nobody confirmed, `door off` reports the
/// unconfirmed state instead of "nothing to change".
#[test]
fn e2e_door_off_on_unconfirmed_files_without_the_door_refuses_instead_of_reporting_nothing_to_do() {
    let dir = initialized_home();
    let home = dir.path();
    let passphrase = format!("{PASSPHRASE}\n");
    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &passphrase,
    );
    assert_eq!(code, 0, "door on: {stderr}");

    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).expect("fixture: the config loads");
    config.door_port = None;
    crate::persist::atomic_write(&config_path, crate::config::to_toml(&config).as_bytes())
        .expect("fixture: a config without the door port");
    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    let confirmed = std::fs::read_to_string(&policy_path).expect("fixture: the policy reads");
    let mut policy =
        crate::policy_schema::Policy::parse(&confirmed).expect("fixture: the policy loads");
    for role in &mut policy.roles {
        role.capability_refs.retain(|r| r != "cap_bind_loopback");
    }
    policy.capabilities.retain(|c| c.id != "cap_bind_loopback");
    policy.network.door = None;
    crate::persist::atomic_write(&policy_path, json(&policy).as_bytes())
        .expect("fixture: a policy without the door, not confirmed");
    let before = config_and_policy(home);

    let (code, stdout, stderr) = run_cli(home, &["door", "off", "--confirm"], &passphrase);
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.ends_with(&format!(
            "error: {}\nhint:  run 'gateway policy confirm' first\n",
            anchor_mismatch(&confirmed, &json(&policy))
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("nothing to change"), "{stderr}");
    assert_eq!(config_and_policy(home), before);
}

/// `door show` names the state of the door and its parts, `tunnel list` the allowed targets;
/// neither ever names the token or the check value.
#[test]
fn e2e_door_show_and_tunnel_list_name_the_state_and_never_the_token() {
    let dir = initialized_home();
    let home = dir.path();
    let passphrase = format!("{PASSPHRASE}\n");
    let show = || run_cli(home, &["door", "show"], "");
    let list = || run_cli(home, &["tunnel", "list"], "");

    assert_eq!(
        show(),
        (
            0,
            "door: off\n  door_port:          not set\n  network.door:       not set\n  \
             cap_bind_loopback:  not set\n"
                .to_string(),
            String::new()
        )
    );
    assert_eq!(
        list(),
        (0, "tunnel targets: none\n".to_string(), String::new())
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &passphrase,
    );
    assert_eq!(code, 0, "door on: {stderr}");
    let token = shown_token(&stdout);
    let (code, shown, stderr) = show();
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert_eq!(
        shown,
        "door: on\n  door_port:          18080\n  network.door:       set\n  \
         cap_bind_loopback:  set\n  proxy setting:      \
         HTTPS_PROXY=http://gateway:<token>@127.0.0.1:18080\n  stored setting:     no\n"
    );
    let basic = crate::test_support::reference_base64(format!("gateway:{token}").as_bytes());
    let check_value = sha256_hex(format!("18080:{basic}").as_bytes());
    assert!(!shown.contains(&token) && !shown.contains(&check_value));

    for target in ["a.example:443", "b.example:8443"] {
        let (code, _, stderr) =
            run_cli(home, &["tunnel", "allow", target, "--confirm"], &passphrase);
        assert_eq!(code, 0, "tunnel allow {target}: {stderr}");
    }
    assert_eq!(
        list(),
        (
            0,
            "tunnel targets:\n  a.example:443\n  b.example:8443\n".to_string(),
            String::new()
        )
    );

    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).expect("fixture: the config loads");
    config.door_port = None;
    crate::persist::atomic_write(&config_path, crate::config::to_toml(&config).as_bytes())
        .expect("fixture: a config without the door port");
    assert_eq!(
        show(),
        (
            0,
            "door: partially configured\n  door_port:          not set\n  network.door:       \
             set\n  cap_bind_loopback:  set\n"
                .to_string(),
            "hint:  the door is partially configured - run 'gateway door off' first\n".to_string()
        )
    );

    config.door_port = std::num::NonZeroU16::new(18080);
    crate::persist::atomic_write(&config_path, crate::config::to_toml(&config).as_bytes())
        .expect("fixture: the door port back");
    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    let mut policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(&policy_path).expect("fixture: the policy reads"),
    )
    .expect("fixture: the policy loads");
    for role in &mut policy.roles {
        role.capability_refs.retain(|r| r != "cap_bind_loopback");
    }
    policy.capabilities.retain(|c| c.id != "cap_bind_loopback");
    crate::persist::atomic_write(&policy_path, json(&policy).as_bytes())
        .expect("fixture: a policy without the bind right");
    assert_eq!(
        show(),
        (
            0,
            "door: partially configured\n  door_port:          18080\n  network.door:       \
             set\n  cap_bind_loopback:  not set\n"
                .to_string(),
            "hint:  the door is partially configured - run 'gateway door off' first\n".to_string()
        )
    );
}

/// Without a terminal and without `--confirm`, every command that writes ends before it reads or
/// creates a file.
/// Fixture trap: both files contain `{}`, which is neither a config nor a policy; a command that
/// reads one of them first would end at it and not with the message.
#[test]
fn e2e_each_writing_command_needs_a_terminal_or_confirm_before_any_file() {
    let dir = initialized_home();
    let home = dir.path();
    for file in [crate::cli_util::CONFIG_FILE, crate::cli_util::POLICY_FILE] {
        std::fs::write(home.join(file), "{}").expect("fixture: a file that does not load");
    }
    assert!(
        crate::config::load(&home.join(crate::cli_util::CONFIG_FILE)).is_err()
            && crate::policy_schema::Policy::parse("{}").is_err(),
        "fixture: `{{}}` is neither a config nor a policy"
    );
    let before = (crate::test_support::entry_names(home), state_files(home));
    for (form, command) in [
        (&["door", "on", "--port", "18080"][..], "gateway door on"),
        (&["door", "off"][..], "gateway door off"),
        (&["door", "new-token"][..], "gateway door new-token"),
        (
            &["door", "move", "--port", "18081"][..],
            "gateway door move",
        ),
        (
            &["tunnel", "allow", "a.example:443"][..],
            "gateway tunnel allow",
        ),
        (
            &["tunnel", "remove", "a.example:443"][..],
            "gateway tunnel remove",
        ),
    ] {
        let (code, stdout, stderr) = run_cli(home, form, &format!("{PASSPHRASE}\n"));
        assert_eq!(
            (code, stdout.as_str(), stderr),
            (
                1,
                "",
                format!("error: {command} requires --confirm in non-interactive mode\n")
            ),
            "{form:?}"
        );
        assert_eq!(
            (crate::test_support::entry_names(home), state_files(home)),
            before,
            "{form:?}"
        );
    }
}

/// At a terminal, `door on` shows the plan and asks; an "n" ends it before it reads a passphrase or
/// changes a file.
#[test]
fn e2e_at_a_terminal_door_on_asks_and_a_no_aborts_before_the_passphrase() {
    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli_pty(
        home,
        &["door", "on", "--port", "18080"],
        &format!("n\n{WRONG_PASSPHRASES}"),
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    let mut expected = DOOR_ON_PLAN_18080.to_vec();
    expected.push("Open the door? [y/N] aborted.");
    assert_eq!(stderr.lines().collect::<Vec<_>>(), expected);
    assert_eq!(state_files(home), before);
}

/// At a terminal, with a policy that is offline, `tunnel allow` first asks whether to switch to
/// online; an "n" ends it without the second question.
#[test]
fn e2e_at_a_terminal_tunnel_allow_asks_to_go_online_first_and_a_no_aborts() {
    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli_pty(
        home,
        &["tunnel", "allow", "a.example:443"],
        &format!("n\n{WRONG_PASSPHRASES}"),
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "tunnel allow a.example:443",
            "  policy.json:  allowlist tunnel_a.example:443, cap_tunnel_proxy (with subject proxy, \
             role role_proxy, binding)",
            "Network mode is OFFLINE. Switch to ONLINE? [y/N] aborted.",
        ]
    );
    assert_eq!(state_files(home), before);
}

/// At a terminal, `tunnel allow` takes both answers and the passphrase from the input and writes
/// the plan.
#[test]
fn e2e_at_a_terminal_tunnel_allow_takes_both_yes_and_the_passphrase_and_writes() {
    let dir = initialized_home();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli_pty(
        home,
        &["tunnel", "allow", "a.example:443"],
        &format!("y\ny\n{PASSPHRASE}\n"),
    );
    assert_eq!((code, stdout.as_str()), (0, ""), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "tunnel allow a.example:443",
            "  policy.json:  allowlist tunnel_a.example:443, cap_tunnel_proxy (with subject proxy, \
             role role_proxy, binding)",
            "Network mode is OFFLINE. Switch to ONLINE? [y/N] Allow tunnels to a.example:443? \
             [y/N] Passphrase: ",
            "tunnel target a.example:443 allowed.",
            "start daemon with: gateway start",
        ]
    );
    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.tunnel".to_string(),
            "tunnel_allowed=tunnel_a.example:443".to_string(),
            "CLI_UPDATE".to_string(),
            "tunnel_a.example:443".to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );
}

/// If the lock, the files or the plan refuse a command that writes, it ends with exit 1 and the
/// reason on stderr before it changes a file.
#[test]
fn e2e_a_writing_command_ends_with_exit_1_and_its_reason_when_lock_files_or_plan_refuse() {
    let passphrase = format!("{PASSPHRASE}\n");

    let dir = initialized_home();
    let home = dir.path();
    std::fs::create_dir(home.join("gateway.lock")).expect("fixture: the lock as a directory");
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &passphrase,
    );
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot open gateway.lock: {}\n",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            )
        )
    );
    assert_eq!(state_files(home), before);

    let dir = initialized_home();
    let home = dir.path();
    std::fs::write(home.join(crate::cli_util::POLICY_FILE), b"{}")
        .expect("fixture: a policy that does not load");
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &passphrase,
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{}"));
    assert_eq!(state_files(home), before);

    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["tunnel", "remove", "a.example:443", "--confirm"],
        &passphrase,
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", "error: tunnel target a.example:443 is not allowed\n")
    );
    assert_eq!(state_files(home), before);
}

/// If a plan would give a policy over the limit for reading it, the command ends with exit 1 and
/// the reason, before the question, the passphrase and the stop of the daemon; no file changes.
/// ⛔ stdin stays EMPTY, so the cell would notice a command that asks for the passphrase before the
/// plan.
#[test]
fn e2e_a_door_plan_over_the_read_limit_ends_with_exit_1_before_asking_anything() {
    let dir = initialized_home();
    let home = dir.path();
    let mut policy = match super::load_files(home) {
        Ok((_, _, policy)) => policy,
        Err(code) => panic!("fixture: the files of init load, exit {code}"),
    };
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    crate::test_support::fill_policy_to(&mut policy, limit - 16);
    crate::persist::atomic_write(
        &home.join(crate::cli_util::POLICY_FILE),
        json(&policy).as_bytes(),
    )
    .expect("fixture: policy.json");
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["tunnel", "allow", "api.example.com:443", "--confirm"],
        "",
    );
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: file too large: {} exceeds the read limit of {limit} bytes\n",
                crate::cli_util::POLICY_FILE
            )
        )
    );
    assert_eq!(state_files(home), before);
}

/// `gateway tunnel allow` with a target whose form already shows that it is not public ends with
/// exit 1 before any question; the message names the target and the rule, and no file changes.
#[test]
fn e2e_tunnel_allow_of_a_target_not_public_by_its_form_ends_with_exit_1() {
    let dir = initialized_home();
    let home = dir.path();
    match super::load_files(home) {
        Ok((_, _, policy)) => assert!(
            !policy.network.allow_non_public_ips,
            "fixture: init allows only public targets"
        ),
        Err(code) => panic!("fixture: the files of init load, exit {code}"),
    }
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli(
        home,
        &["tunnel", "allow", "localhost:443", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: target localhost:443 is not public - the policy allows only public targets \
             (allow_non_public_ips)\n"
        )
    );
    assert_eq!(state_files(home), before);
}

/// A command that writes waits as long as another one holds `gateway.lock` and says so with its
/// first line; it reads the config and the policy only after that and holds the lock at its
/// question; an "n" ends it without changing a file.
#[test]
fn e2e_a_writing_command_waits_for_the_gateway_lock_reads_after_it_and_holds_it() {
    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);

    let (held, (code, stdout, stderr)) = crate::test_support::run_cli_pty_behind_the_gateway_lock(
        home,
        &["tunnel", "allow", "a.example:443"],
        "Network mode is OFFLINE. Switch to ONLINE? [y/N] ",
        "n\n",
    );

    assert!(
        held,
        "tunnel allow holds gateway.lock at its question: {stderr}"
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            crate::test_support::LOCK_WAIT_NOTICE,
            "tunnel allow a.example:443",
            "  policy.json:  allowlist tunnel_a.example:443, cap_tunnel_proxy (with subject proxy, \
             role role_proxy, binding)",
            "Network mode is OFFLINE. Switch to ONLINE? [y/N] aborted.",
        ]
    );
    assert_eq!(state_files(home), before);
}

/// With a wrong passphrase no file changes, and no proxy setting is shown.
/// Fixture trap: the wrong passphrase needs at least 15 characters, or the rule for its length
/// would answer instead of the hull of the root file.
#[test]
fn e2e_a_wrong_passphrase_changes_no_file() {
    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        "a-wrong-passphrase-for-the-door\n",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let mut expected = DOOR_ON_PLAN_18080.to_vec();
    expected.extend([
        "opening the door (--confirm)",
        "error: key_root.bin does not open with this passphrase",
    ]);
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        expected,
        "stderr carries exactly these lines"
    );
    assert_eq!(state_files(home), before);
}

/// If a daemon runs, the plan names its stop before the question. If the daemon refuses to stop,
/// the command ends before it changes a file, without a proxy setting and without a hint about a
/// restart, since nothing was stopped.
/// Fixture trap: the daemon is a socket of this cell. A connection without a request is a check for
/// a daemon, and the first request is the stop. It accepts without waiting and ends with the
/// command, even if no request came.
#[test]
fn e2e_a_daemon_that_refuses_to_stop_leaves_every_file_unchanged() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = initialized_home();
    let home = dir.path();
    let before = state_files(home);
    let listener = std::os::unix::net::UnixListener::bind(home.join(crate::cli_util::SOCKET_FILE))
        .expect("fixture: the socket of the daemon");
    listener
        .set_nonblocking(true)
        .expect("fixture: the daemon accepts without waiting");
    let ended = std::sync::Arc::new(AtomicBool::new(false));
    let command_ended = std::sync::Arc::clone(&ended);
    let daemon = std::thread::spawn(move || {
        while !command_ended.load(Ordering::SeqCst) {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                Err(e) => panic!("fixture daemon: accept: {e}"),
            };
            stream
                .set_nonblocking(false)
                .expect("fixture daemon: a blocking stream");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("fixture daemon: read timeout");
            if crate::test_support::http_read_request(&mut stream).is_ok() {
                crate::test_support::http_write_response(
                    &mut stream,
                    409,
                    br#"{"status":"denied","detail":"kill switch is active"}"#,
                )
                .expect("fixture daemon: the answer");
                return;
            }
        }
    });

    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    ended.store(true, Ordering::SeqCst);
    daemon.join().expect("fixture daemon ends");
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let mut expected = DOOR_ON_PLAN_18080.to_vec();
    expected.extend([
        "  daemon:       running - will be stopped",
        "opening the door (--confirm)",
        "error: daemon denied shutdown: kill switch is active",
    ]);
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        expected,
        "stderr carries exactly these lines"
    );
    assert_eq!(state_files(home), before);
}

/// `door show` ends with exit 1 and the reason on stderr if the config does not load, or the policy
/// cannot be read or does not load: exactly this line and the way out each time, and nothing on
/// stdout.
#[test]
fn e2e_door_show_ends_with_exit_1_and_the_reason_when_a_file_does_not_load() {
    let dir = initialized_home();
    let home = dir.path();
    let (config, policy) = config_and_policy(home);
    for (file, bytes, refused) in [
        (
            crate::cli_util::CONFIG_FILE,
            &b"not toml"[..],
            unloadable_config("not toml"),
        ),
        (
            crate::cli_util::POLICY_FILE,
            &b"\xff"[..],
            format!("error: cannot read policy: invalid UTF-8\nhint:  {CORRECT_POLICY}\n"),
        ),
        (
            crate::cli_util::POLICY_FILE,
            &b"{}"[..],
            unloadable_policy("{}"),
        ),
    ] {
        std::fs::write(home.join(crate::cli_util::CONFIG_FILE), &config)
            .expect("fixture: the config");
        std::fs::write(home.join(crate::cli_util::POLICY_FILE), &policy)
            .expect("fixture: the policy");
        std::fs::write(home.join(file), bytes).expect("fixture: a file that does not load");
        let (code, stdout, stderr) = run_cli(home, &["door", "show"], "");
        assert_eq!((code, stdout.as_str()), (1, ""), "{file}: {stderr}");
        assert_eq!(stderr, refused, "{file}");
    }
}

/// `tunnel list` ends with exit 1 and the reason on stderr if the policy does not load: exactly
/// this line and the way out, and nothing on stdout.
#[test]
fn e2e_tunnel_list_ends_with_exit_1_and_the_reason_when_the_policy_does_not_load() {
    let dir = initialized_home();
    let home = dir.path();
    std::fs::write(home.join(crate::cli_util::POLICY_FILE), b"{}")
        .expect("fixture: a policy that does not load");
    let (code, stdout, stderr) = run_cli(home, &["tunnel", "list"], "");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{}"));
}

/// If the subject `proxy` is not set up in the form that the commands write, `tunnel list` names no
/// targets but ends with exit 1 and the message about it.
#[test]
fn e2e_tunnel_list_refuses_a_foreign_setup_with_its_reason() {
    let dir = initialized_home();
    let home = dir.path();
    let (code, _, stderr) = run_cli(
        home,
        &["tunnel", "allow", "a.example:443", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "tunnel allow: {stderr}");
    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    let mut policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(&policy_path).expect("fixture: the policy reads"),
    )
    .expect("fixture: the policy loads");
    for binding in policy
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    crate::persist::atomic_write(&policy_path, json(&policy).as_bytes())
        .expect("fixture: a foreign setup that loads");

    let (code, stdout, stderr) = run_cli(home, &["tunnel", "list"], "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: the tunnel setup in policy.json is not in the form the gateway writes \
             (subject proxy, role role_proxy, its binding, cap_tunnel_proxy) - fix it by hand\n"
        )
    );
}

/// Without randomness, `door on`, `door new-token` and `door token` end with exit 1 and one line
/// with the reason before they touch the lock or a file: the home keeps every byte.
#[test]
fn the_door_commands_without_randomness_touch_nothing() {
    let dir = crate::cli::test_helpers::private_tempdir();
    crate::cli::test_helpers::write_init_files(dir.path());
    let home = crate::cli::test_helpers::initialized(dir.path());
    let before = home_files(dir.path());
    let random = crate::test_support::failing_random();
    let port = std::num::NonZeroU16::new(8080).expect("fixture: a port");
    let door_on = || super::cmd_door_on(&home, port, false, true, random);
    let new_token = || super::cmd_door_new_token(&home, false, true, random);
    let token = || super::cmd_door_token(dir.path(), random, None, false);
    let commands: [&dyn Fn() -> i32; 3] = [&door_on, &new_token, &token];

    for command in commands {
        let (code, lines) = crate::report::capture_direct(command);
        assert_eq!(
            (code, lines),
            (
                1,
                vec![(
                    crate::report::Stream::Stderr,
                    format!(
                        "error: random source: {}",
                        crate::test_support::random_failure()
                    )
                )]
            )
        );
        assert_eq!(home_files(dir.path()), before, "the home stays as it was");
    }
}
