//! `door token` and `door move` with the built program: a new token for this port or another one
//! without writing a file, and the change of the port, which sets only the port and the check
//! value. Included via `#[path]` in `cli_door_tests.rs` (`mod token_cmd`). ⛔ PATH TRAP: `super::`
//! is `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// With an open door, `door token` shows a new token exactly once and its check value: stdout has
/// only the three lines and stderr exactly the two hints. It writes no file and asks for no
/// passphrase, and the token is in no file of the home. The check value is the SHA-256 in lower
/// case hex of `<port>:<Basic value>` with the port of the door, computed with the encoder of the
/// cells.
/// Fixture trap: stdin stays empty, so the cell would notice a command that asks for the
/// passphrase.
#[test]
fn e2e_door_token_shows_a_new_token_and_its_check_value_and_writes_nothing() {
    let dir = initialized_home();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: door on: {stderr}");
    let old = shown_token(&stdout);
    let before = (crate::test_support::entry_names(home), state_files(home));

    let (code, stdout, stderr) = run_cli(home, &["door", "token"], "");
    assert_eq!(code, 0, "door token: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "stdout carries exactly three lines: {stdout}"
    );
    let token = shown_token(&stdout);
    assert_eq!(token.len(), 43, "the token has 43 characters: {token}");
    assert!(
        token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "the token uses the base64url alphabet: {token}"
    );
    assert_ne!(token, old, "a new token");
    assert_eq!(lines[1], "NO_PROXY=127.0.0.1,localhost");
    let credential = crate::test_support::reference_base64(format!("gateway:{token}").as_bytes());
    assert_eq!(
        lines[2],
        format!(
            "token_sha256={}",
            sha256_hex(format!("18080:{credential}").as_bytes())
        ),
        "the third line carries the check value of the port and of `gateway:<token>`"
    );
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "proxy setting - shown only now, the gateway keeps no copy:",
            "the token is inactive until its check value is set (POST /admin/door/token) and the \
             gateway reloads",
        ],
        "stderr carries exactly these lines"
    );
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "door token writes nothing"
    );
    for (path, bytes) in home_files(home) {
        assert!(
            !contains(&bytes, &token),
            "the token stands in {}",
            path.display()
        );
        assert!(
            !contains(&bytes, &credential),
            "the credential stands in {}",
            path.display()
        );
    }
}

/// With a door that is closed or only partially set up, `door token` ends with exit 1 and the
/// message about it, without a token on stdout and without changing a file.
#[test]
fn e2e_door_token_at_a_closed_or_partial_door_ends_with_exit_1_and_writes_nothing() {
    let dir = initialized_home();
    let home = dir.path();
    let token = || run_cli(home, &["door", "token"], "");
    let before = (crate::test_support::entry_names(home), state_files(home));
    assert_eq!(
        token(),
        (
            1,
            String::new(),
            "error: the door is off - 'gateway door on --port <N>' opens it\n".to_string()
        )
    );
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "a closed door: nothing written"
    );

    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).expect("fixture: the config loads");
    config.door_port = Some(port());
    crate::persist::atomic_write(&config_path, crate::config::to_toml(&config).as_bytes())
        .expect("fixture: a door port without the rest of the door");
    let before = (crate::test_support::entry_names(home), state_files(home));
    assert_eq!(
        token(),
        (
            1,
            String::new(),
            "error: the door is partially configured - run 'gateway door off' first\n".to_string()
        )
    );
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "a partial door: nothing written"
    );
}

/// `door token` ends with exit 1 and the reason on stderr if the policy does not load: exactly this
/// one line, no token on stdout, and no file changed.
#[test]
fn e2e_door_token_ends_with_exit_1_and_the_reason_when_the_policy_does_not_load() {
    let dir = initialized_home();
    let home = dir.path();
    std::fs::write(home.join(crate::cli_util::POLICY_FILE), b"{}")
        .expect("fixture: a policy that does not load");
    let before = (crate::test_support::entry_names(home), state_files(home));

    let (code, stdout, stderr) = run_cli(home, &["door", "token"], "");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{}"));
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "door token writes nothing"
    );
}

/// `door token --port <N>` shows the proxy setting for N and its check value and writes no file:
/// stdout has only the three lines and stderr exactly the two hints, the second of which names the
/// route for the port. With the port of the open door it ends with exit 1 and the reason, without a
/// token.
#[test]
fn e2e_door_token_with_a_port_shows_the_setting_for_that_port_and_writes_nothing() {
    let dir = initialized_home();
    let home = dir.path();
    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: door on: {stderr}");
    let before = (crate::test_support::entry_names(home), state_files(home));

    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "18081"], "");
    assert_eq!(code, 0, "door token --port: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "stdout carries exactly three lines: {stdout}"
    );
    let token = lines[0]
        .strip_prefix("HTTPS_PROXY=http://gateway:")
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18081"))
        .unwrap_or_else(|| panic!("the proxy setting names port 18081: {stdout}"));
    assert_eq!(token.len(), 43, "the token has 43 characters: {token}");
    assert_eq!(lines[1], "NO_PROXY=127.0.0.1,localhost");
    let credential = crate::test_support::reference_base64(format!("gateway:{token}").as_bytes());
    assert_eq!(
        lines[2],
        format!(
            "token_sha256={}",
            sha256_hex(format!("18081:{credential}").as_bytes())
        ),
        "the third line carries the check value of port 18081 and of `gateway:<token>`"
    );
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "proxy setting - shown only now, the gateway keeps no copy:",
            "the token is inactive until the door moves to port 18081 (POST /admin/door/port or gateway door move)",
        ],
        "stderr carries exactly these lines"
    );
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "door token --port writes nothing"
    );

    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "18080"], "");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, "error: the door already listens on port 18080\n");
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "the refused form writes nothing"
    );
}

/// With a stopped gateway, `door move` sets the port in the config and the check value that
/// `door token --port` gave, and nothing else. It shows the plan before it writes, anchors the
/// operation as `door_moved=<port>` and leaves the stored setting; after that `door keep` takes
/// over the prepared setting for the new port. With the port and the check value that the door
/// already has, there is nothing to change. The port of the door with a different check value, a
/// wrong passphrase and a closed door end with exit 1 and their reason. None of these changes a
/// file.
#[test]
fn e2e_door_move_sets_the_port_and_the_check_value_of_door_token_and_nothing_else() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let passphrase = format!("{PASSPHRASE}\n");
    let stored = std::fs::read(home.join(STORED_SETTING)).expect("fixture: the stored setting");
    let (config_before, policy_before) = config_and_policy(home);
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "18081", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --port --keep: {stderr}");
    let check = prepared_check_value(&stdout);
    let move_with = |port: &str, value: &str, phrase: &str| {
        run_cli(
            home,
            &["door", "move", "--port", port, "--confirm"],
            &format!("{value}\n{phrase}"),
        )
    };
    let move_to = |port: &str, phrase: &str| move_with(port, &check, phrase);

    let (code, stdout, stderr) = move_to("18081", &passphrase);
    assert_eq!(code, 0, "door move: {stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "door move 127.0.0.1:18081",
            "  config.toml:  door_port = 18081",
            "  policy.json:  network.door (new check value)",
            "moving the door (--confirm)",
            "door moved.",
            "align the stored proxy setting with: gateway door keep",
            "start daemon with: gateway start",
        ],
        "stderr carries exactly these lines"
    );
    let (config, policy) = config_and_policy(home);
    let parse = |bytes: &[u8]| {
        crate::config::parse_toml(std::str::from_utf8(bytes).expect("the config is UTF-8"))
            .expect("the config parses")
    };
    let mut moved = parse(&config);
    assert_eq!(moved.door_port, std::num::NonZeroU16::new(18081));
    moved.door_port = parse(&config_before).door_port;
    assert_eq!(
        crate::config::to_toml(&moved),
        crate::config::to_toml(&parse(&config_before)),
        "the config changes only in its port"
    );
    let json = |bytes: &[u8]| -> serde_json::Value {
        serde_json::from_slice(bytes).expect("the policy parses")
    };
    let mut expected = json(&policy_before);
    expected["network"]["door"]["token_sha256"] = serde_json::json!(check);
    assert_eq!(
        json(&policy),
        expected,
        "the policy changes only in its check value"
    );
    assert_eq!(
        last_record(home),
        [
            "POLICY_UPDATED".to_string(),
            "gateway.door".to_string(),
            "door_moved=18081".to_string(),
            "CLI_UPDATE".to_string(),
            "door".to_string(),
            policy_file_hash(home),
            operator(home),
        ]
    );
    assert_eq!(
        std::fs::read(home.join(STORED_SETTING)).expect("the stored setting reads"),
        stored,
        "the stored setting stays"
    );
    assert!(
        home.join("proxy-setting.next").exists(),
        "the prepared setting stays"
    );

    let (code, stdout, stderr) = run_cli(home, &["door", "keep"], "");
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (0, "", format!("{SETTING_STORED}\n"))
    );
    let kept =
        std::fs::read_to_string(home.join(STORED_SETTING)).expect("the stored setting reads");
    let token = kept
        .strip_prefix("HTTPS_PROXY=http://gateway:")
        .and_then(|rest| rest.split_once("@127.0.0.1:18081\n"))
        .map(|(token, _)| token)
        .unwrap_or_else(|| panic!("the stored setting names port 18081: {kept:?}"));
    let credential = crate::test_support::reference_base64(format!("gateway:{token}").as_bytes());
    assert_eq!(
        sha256_hex(format!("18081:{credential}").as_bytes()),
        check,
        "the stored setting belongs to the check value of the door"
    );

    let before = (crate::test_support::entry_names(home), state_files(home));
    let (code, stdout, stderr) = move_to("18081", &passphrase);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            0,
            "",
            "the door is already on this port with this check value - nothing to change.\n"
        )
    );
    let other = "f".repeat(64);
    let (code, stdout, stderr) = move_with("18081", &other, &passphrase);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", "error: the door already listens on port 18081\n")
    );
    let (code, stdout, stderr) = move_to("18082", "a-wrong-passphrase-for-the-door\n");
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l == "error: key_root.bin does not open with this passphrase"),
        "{stderr}"
    );
    assert_eq!(
        (crate::test_support::entry_names(home), state_files(home)),
        before,
        "the refused forms change nothing"
    );

    let closed = initialized_home();
    let before = state_files(closed.path());
    let (code, stdout, stderr) = run_cli(
        closed.path(),
        &["door", "move", "--port", "18081", "--confirm"],
        &format!("{check}\n{passphrase}"),
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: the door is off - 'gateway door on --port <N>' opens it\n"
        )
    );
    assert_eq!(
        state_files(closed.path()),
        before,
        "a closed door changes no file"
    );
}

/// At a terminal, `door move` asks for the check value, shows the plan without it and asks whether
/// to go on; an "n" ends it before it reads a passphrase or changes a file. What the terminal shows
/// meanwhile is measured by
/// `cli_passphrase_dialog_tests.rs::e2e_door_move_shows_no_check_value_at_the_terminal`.
#[test]
fn e2e_at_a_terminal_door_move_asks_for_the_check_value_and_a_no_aborts() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "18081", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --port --keep: {stderr}");
    let check = prepared_check_value(&stdout);
    let before = state_files(home);
    let (code, stdout, stderr) = run_cli_pty(
        home,
        &["door", "move", "--port", "18081"],
        &format!("{check}\nn\n{WRONG_PASSPHRASES}"),
    );
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "Check value of the new token: ",
            "door move 127.0.0.1:18081",
            "  config.toml:  door_port = 18081",
            "  policy.json:  network.door (new check value)",
            "Move the door? [y/N] aborted.",
        ]
    );
    assert!(!stderr.contains(&check), "the check value is not on stderr");
    assert_eq!(state_files(home), before);
}

/// Every file below `dir` with the hash of its content, sorted by path and without `gateway.lock`,
/// which every command that writes creates empty.
/// Fixture trap: only the hash and never the content, since the stored setting has a token and a
/// cell that fails prints both sides.
fn every_file(dir: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut files = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(at) = open.pop() {
        for entry in std::fs::read_dir(&at).expect("the home lists") {
            let path = entry.expect("an entry of the home").path();
            if path.is_dir() {
                open.push(path);
            } else if path.file_name() != Some(std::ffi::OsStr::new("gateway.lock")) {
                let bytes = std::fs::read(&path).expect("a file of the home reads");
                files.push((path, sha256_hex(&bytes)));
            }
        }
    }
    files.sort();
    files
}

/// `door move` with a port below 1024 is not a form of the command; with a check value out of form,
/// and with a door that is only partially set up, it ends with exit 1 and its reason. After each
/// refusal every file of the home keeps every byte, and the lock is empty. After the change of the
/// port, the config differs only in the line of the port.
#[test]
fn e2e_door_move_refuses_without_a_trace_and_rewrites_only_the_port_line() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let passphrase = format!("{PASSPHRASE}\n");
    let (code, stdout, stderr) = run_cli(home, &["door", "token", "--port", "18081", "--keep"], "");
    assert_eq!(code, 0, "fixture: door token --port --keep: {stderr}");
    let check = prepared_check_value(&stdout);
    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let config_before = std::fs::read_to_string(&config_path).expect("fixture: the config");
    let before = every_file(home);
    let empty_lock = |home: &Path| {
        assert_eq!(
            std::fs::read(home.join("gateway.lock")).expect("the lock exists"),
            Vec::<u8>::new(),
            "the lock stays empty"
        );
    };

    let usage =
        "usage: gateway door on --port <1-65535> [--keep] [--confirm]|off [--confirm]|show|\
         new-token [--keep] [--confirm]|token [--port <1024-65535>] [--keep]|move --port \
         <1024-65535> [--confirm]|keep\n";
    let move_to = |home: &Path, port: &str, value: &str| {
        run_cli(
            home,
            &["door", "move", "--port", port, "--confirm"],
            &format!("{value}\n{passphrase}"),
        )
    };
    assert_eq!(
        move_to(home, "1023", &check),
        (1, String::new(), usage.to_string()),
        "port 1023"
    );
    assert_eq!(every_file(home), before, "port 1023: nothing written");
    let rule = "error: the check value must be 64 hex digits, as 'gateway door token --port <N>' \
         names it\n";
    assert_eq!(
        move_to(home, "18081", "xyz"),
        (1, String::new(), rule.to_string()),
        "a check value out of form"
    );
    assert_eq!(
        every_file(home),
        before,
        "a check value out of form: nothing written"
    );
    empty_lock(home);

    let partial = initialized_home();
    let partial_home = partial.path();
    let partial_config = partial_home.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&partial_config).expect("fixture: the config loads");
    config.door_port = Some(port());
    crate::persist::atomic_write(&partial_config, crate::config::to_toml(&config).as_bytes())
        .expect("fixture: a door port without the rest of the door");
    let partial_before = every_file(partial_home);
    assert_eq!(
        move_to(partial_home, "18081", &check),
        (1, String::new(), DOOR_IS_PARTIAL.to_string()),
        "a partial door"
    );
    assert_eq!(
        every_file(partial_home),
        partial_before,
        "a partial door: nothing written"
    );
    empty_lock(partial_home);

    let (code, _, stderr) = move_to(home, "18081", &check);
    assert_eq!(code, 0, "door move: {stderr}");
    let config_after = std::fs::read_to_string(&config_path).expect("the config reads");
    assert_ne!(
        config_after, config_before,
        "control: the move rewrote the config"
    );
    assert_eq!(
        config_after,
        config_before.replace("door_port = 18080\n", "door_port = 18081\n"),
        "the config differs only in the line of the port"
    );
}
