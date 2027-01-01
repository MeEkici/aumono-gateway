//! Cells with the built program: no raw control bytes on the terminal from an id in the policy, the
//! config or a message of the semantic check; the hardened socket with a second start and with an
//! unknown group; the cause in the message despite a long path; and secrets over the socket of the
//! running daemon. Included via `#[path]` in `cli_tests.rs` (`mod terminal_socket`). ⛔ PATH TRAP:
//! `super::` is `cli::tests` here, NOT `cli`.

use super::*;

// -- I-26 class 3: nothing from the files reaches the terminal raw --
// The first cell covers the way of an id from `policy.json` through `Policy::parse` and `diag!` to
// stderr.
// LIMIT: it does not cover the names of unknown fields, which `Policy::parse` reports before
// `validate()` (`SPEC_DEVIATIONS` KB-12).

#[test]
fn e2e_policy_id_escape_never_reaches_terminal() {
    // ⚠ Fixture trap: port 0 forces the first check whose message has the id in it. Without it, a
    // program without the check of the id would have the id in NO message (the policy of `init`
    // refers to the allowlist nowhere, so no reference breaks either), and the assert on ESC could
    // not fail.
    let dir = crate::test_support::tempdir().unwrap();
    let (init_code, _, init_err) =
        run_cli(dir.path(), &["init"], &init_stdin_for("test-passphrase"));
    assert_eq!(init_code, 0, "init must succeed: {init_err}");

    let policy_path = dir.path().join(POLICY_FILE);
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&policy_path).unwrap()).unwrap();
    v["network"]["allowlist"] = serde_json::json!([{
        "id": "dst\u{1b}[2Jx",
        "host": "api.example.com",
        "port": 0,
        "ip_pins": []
    }]);
    std::fs::write(&policy_path, v.to_string()).unwrap();

    let (code, stdout, stderr) = run_cli(dir.path(), &["list"], "");
    assert_eq!(code, 1, "manipulated policy must be rejected: {stderr}");
    // ⚠ Without this assert the cell would also be green if `list` ended earlier with exit 1,
    // because the config is missing or the policy cannot be read, and never got to the check of the
    // id.
    assert_line(
        &stderr,
        "error: policy: validation error: network.allowlist[0].id - must be printable ASCII (0x20-0x7E)",
    );
    assert!(
        !stderr.contains('\u{1b}'),
        "raw ESC must not reach stderr: {stderr:?}"
    );
    assert!(
        !stdout.contains('\u{1b}'),
        "raw ESC must not reach stdout: {stdout:?}"
    );
}

#[test]
fn e2e_list_validates_config_and_does_not_leak() {
    // `cmd_list` calls `config::validate`. Without that call the name and the host of a provider
    // would go to stdout unchecked, and with exit 0, not in an error message.
    let dir = crate::test_support::tempdir().unwrap();
    let (init_code, _, init_err) =
        run_cli(dir.path(), &["init"], &init_stdin_for("test-passphrase"));
    assert_eq!(init_code, 0, "init must succeed: {init_err}");
    // The provider to be poisoned is declared here, since `init` adds none (`CORE_CHARTA` §4).
    // Without it the replacement below would do nothing, which the `assert_ne!` catches.
    seed_config_provider(dir.path(), crate::config::anthropic_descriptor());

    let config_path = dir.path().join(CONFIG_FILE);
    let original = std::fs::read_to_string(&config_path).unwrap();
    let poisoned = original.replace("name = \"anthropic\"", "name = \"anthro\\u001Bpic\"");
    // ⚠ Fixture trap: if the replacement does nothing, the cell checks nothing.
    assert_ne!(poisoned, original, "fixture: name pattern must match");
    std::fs::write(&config_path, poisoned).unwrap();

    let (code, stdout, stderr) = run_cli(dir.path(), &["list"], "");
    assert_eq!(code, 1, "invalid config must be rejected: {stderr}");
    let cause = crate::config::load(&config_path)
        .expect_err("fixture: the poisoned config is refused")
        .to_string();
    assert_line(
        &stderr,
        &format!("error: {}", crate::sanitize::sanitize_cli_echo(&cause)),
    );
    assert!(!stdout.contains('\u{1b}'), "raw ESC on stdout: {stdout:?}");
    assert!(!stderr.contains('\u{1b}'), "raw ESC on stderr: {stderr:?}");
}

// -- Terminal, socket and secrets --

/// I-26 class 3 (`SPEC_DEVIATIONS` KB-12): what goes to the terminal HAS to show control bytes as
/// hex. The way here: a reference with an ESC (`bindings[0].subject_id`) fails at
/// `validate_semantic`, whose message has the value raw, and `cmd_list` prints that message to
/// stderr. ESC (0x1b) is valid UTF-8 and survives `from_utf8_lossy`, so the cell can compare text.
#[test]
fn e2e_kb12_list_stderr_carries_no_raw_esc_from_semantic_error() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _out, err) =
        super::test_helpers::run_cli(home, &["init"], &super::test_helpers::init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed; stderr: {err}");

    // Fixture: a valid structure with a dangling reference that has an ESC.
    let policy_path = home.join(POLICY_FILE);
    let raw = std::fs::read_to_string(&policy_path).expect("fixture: read the policy of init");
    let mut v: serde_json::Value =
        serde_json::from_str(&raw).expect("fixture: the policy of init is JSON");
    v["bindings"][0]["subject_id"] = serde_json::Value::String("u\u{1b}[2Jx".into());
    let evil = serde_json::to_string_pretty(&v).expect("fixture: serialize");

    // The fixture checks itself: the text HAS to fail at the semantic check, and that message HAS
    // to have the raw ESC; otherwise the cell would test a different way.
    let parse_err = crate::policy_schema::Policy::parse(&evil)
        .expect_err("fixture: a dangling reference must give SemanticError");
    let msg = format!("{parse_err}");
    assert!(
        msg.contains('\u{1b}'),
        "fixture: the way that is meant has ESC in its source; msg: {msg:?}"
    );

    std::fs::write(&policy_path, evil).expect("fixture: write the policy");

    let (code, out, err) = super::test_helpers::run_cli(home, &["list"], "");
    assert_ne!(code, 0, "list must fail at the policy; stderr: {err}");
    assert_line(
        &err,
        &format!(
            "error: policy: {}",
            crate::sanitize::sanitize_cli_echo(&msg)
        ),
    );
    // No raw ESC reaches the terminal, neither on stderr nor on stdout.
    assert!(
        !err.contains('\u{1b}') && !out.contains('\u{1b}'),
        "I-26 K3: a raw ESC must not reach the terminal; stderr: {err:?}"
    );
}

/// The whole start in the hardened mode (I-16): the socket is in the directory `<home>.sock.d/`
/// next to the home (0750 and the group) and has 0660 and the group. A SECOND `start` ends at the
/// check for a daemon
/// (I1) and leaves the living socket alone, which the inode shows, since `bind_unix` removes a
/// stale socket. SIGTERM ends the daemon cleanly, and the chain can be verified.
///
/// The group is the primary group of the account of the test (`id -gn`). LIMIT (I-16): connecting
/// from another account would need root.
/// ⚠ Fixture trap: `socket_group` HAS to come BEFORE the `[[providers]]` tables; a value at the top
/// level that follows a table belongs to that table and is refused as an unknown field.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i16_hardened_start_second_start_blocked_socket_intact() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    let tmp = crate::test_support::tempdir().unwrap();
    let home_buf = tmp.path().join("home");
    std::fs::create_dir(&home_buf).unwrap();
    let home = home_buf.as_path();

    let (code, _stdout, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");

    let group = crate::test_support::primary_group_name();

    std::fs::write(
        home.join(CONFIG_FILE),
        format!("socket_group = \"{group}\"\n{}", mock_config_toml()),
    )
    .unwrap();
    std::fs::write(home.join(POLICY_FILE), e2e_mock_policy_for_real_uid(home)).unwrap();
    e2e_confirm_policy(home, "test-passphrase-ok");
    let (sec_code, _sec_out, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        "test-passphrase-ok\nsk-dummy\n",
    );
    assert_eq!(sec_code, 0, "fixture: secret set must succeed: {sec_err}");

    let sock_dir = tmp.path().join("home.sock.d");
    let sock_path = sock_dir.join(crate::cli_util::SOCKET_FILE);

    // Start and wait for the socket NEXT TO the home; `start_daemon_with_socket` waits for the one
    // in the home, which never appears here.
    let child = DaemonGuard::spawn(
        std::process::Command::new(gateway_bin())
            .args(["start", "--allow-mock"])
            .env("GATEWAY_HOME", home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    );
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    wait_until_it_listens(&child, &sock_path);

    // The owner connects and sends a request over the hardened socket.
    // Fixture trap: the socket is created with the mode of the umask, and the start sets the group
    // and 0660 only after it listens; only an answer means that both are set.
    let v = send_request_over_socket(
            &sock_path,
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
        );
    assert_eq!(v["status"], "ok", "request via hardened socket, got: {v}");

    // The directory has 0750 and the group, the socket 0660 and the same group, and there is NO
    // socket in the home: the group reaches ONLY the socket (THREAT_MODEL §0).
    let dmeta = std::fs::metadata(&sock_dir).expect("sibling dir must exist");
    assert_eq!(
        dmeta.permissions().mode() & 0o777,
        0o750,
        "sibling dir must be 0750"
    );
    let smeta = std::fs::metadata(&sock_path).expect("hardened socket must exist");
    assert_eq!(
        smeta.permissions().mode() & 0o777,
        0o660,
        "hardened socket must be 0660"
    );
    assert_eq!(
        smeta.gid(),
        dmeta.gid(),
        "socket must carry the socket group"
    );
    assert!(
        !home.join(crate::cli_util::SOCKET_FILE).exists(),
        "no socket may appear in the state_dir in hardened mode"
    );

    // A second `start` ends at the check for a daemon (I1); the living socket keeps its
    // inode.
    let inode_before = std::fs::metadata(&sock_path).expect("socket").ino();
    let (code2, out2) = spawn_start_until_exit(home, "test-passphrase-ok");
    assert_eq!(code2, Some(1), "second start must abort: {out2}");
    assert_eq!(out2, "error: daemon already running (socket responsive)\n");
    let inode_after = std::fs::metadata(&sock_path).expect("socket").ino();
    assert_eq!(
        inode_before, inode_after,
        "the living socket must stay untouched by the second start"
    );

    stop_daemon_with_sigterm(&child);
    // After the stop the socket next to the home is gone too; the directory stays (T-26).
    assert!(
        !sock_path.exists(),
        "hardened socket file must be gone after a clean stop"
    );

    let hmac_key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&hmac_key))
        .expect("audit must load");
    audit.verify_chain().expect("chain must verify");
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(kinds.contains(&"GATEWAY_STARTED"), "STARTED: {kinds:?}");
    assert_eq!(
        audit.records().last().expect("non-empty").event_kind,
        "GATEWAY_STOPPED",
        "graceful stop must be the last record"
    );
}

/// The start with a group whose name is allowed but which does NOT EXIST, such as a typo, ends at
/// `resolve_bind_target` (RT1). Whether the group exists is a state of the system at run time, so
/// it is not `config::validate` that checks it but `resolve_group_gid`. The expected line covers
/// both parts: `error: socket_group:` comes from the wiring, `does not exist` from the lookup.
/// ⚠ Fixture trap: `providers = []` (tunnels only, `POLICY_SPEC` §11); with a provider that needs a
/// key, the start would end at the check of the secrets (I8), BEFORE the bind.
#[test]
fn e2e_i16_start_with_unknown_socket_group_fails_named() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _stdout, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");

    let cfg_path = home.join(CONFIG_FILE);
    std::fs::write(
        &cfg_path,
        "socket_group = \"gw-no-such-group-xyzzy\"\nproviders = []\n",
    )
    .unwrap();
    // The fixture checks itself: this config HAS to load, or the start would end in I3 and not at
    // the bind in RT1.
    crate::config::load(&cfg_path).expect("fixture: prepared config must load");

    let (code, out) = spawn_start_until_exit(home, "test-passphrase-ok");
    assert_eq!(code, Some(1), "start must abort on unknown group: {out}");
    assert_line(
        &out,
        "error: socket_group: permission denied: socket group does not exist",
    );
}

/// The CAUSE reaches the operator even if the path alone is longer than a message may
/// be.
///
/// ⛔ The cell does not check that stderr is ASCII: `cli_list.rs` sanitizes every message anyway, so
/// that would be true whatever the source of the message does. What shows is only the ORDER: if the
/// path came first, it would push the cause out of the message at 1024 characters; if the cause
/// comes first, it stays.
///
/// ⛔ The cell checks that the command really fails at READING the config.
#[test]
fn e2e_long_path_keeps_the_cause_in_the_operator_message() {
    // ⛔ The HOME itself has to be long, since the message has the path of the CONFIG
    // (`<home>/config.toml`) and not the target of a symlink; with a short home and a long target
    // the path would NEVER reach the limit.
    let dir = crate::test_support::tempdir().unwrap();
    let mut home = dir.path().join(crate::test_support::UMLAUT_DIR);
    for _ in 0..6 {
        home.push("x".repeat(200));
    }
    crate::test_support::create_dir_all_private(&home)
        .expect("fixture: create a deep home with an umlaut");
    let cfg = home.join(CONFIG_FILE);
    assert!(
        cfg.as_os_str().len() > 1024,
        "fixture: the path of the CONFIG MUST fill the cap, otherwise the cell tells nothing apart"
    );
    let (code, _out, err) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed; stderr: {err}");

    // The config becomes a symlink to itself, which gives ELOOP at THIS path.
    std::fs::remove_file(&cfg).expect("fixture: remove the config of init");
    std::os::unix::fs::symlink(&cfg, &cfg).expect("fixture: a symlink to itself");

    let (code, _out, stderr) = run_cli(&home, &["list"], "");
    assert_ne!(
        code, 0,
        "list must fail at reading the config; stderr: {stderr}"
    );
    let cause = format!(
        "error: cannot read config: canonicalize: {} (path: \"",
        std::io::Error::from_raw_os_error(libc::ELOOP)
    );
    assert!(
        stderr.starts_with(&cause),
        "the CAUSE must survive the cap and reach the operator; stderr: {stderr}"
    );
}

/// Secrets over the socket of the REAL daemon: set, list, delete. ⛔ Only this cell shows that the
/// command SEES what the daemon stores: both work on the same store with the same counter, and that
/// breaks if one of them overwrites the chain of the other.
///
/// After the stop the chain loads WITH its HMACs (`stopped_chain`), WRITE comes before DELETE, and
/// the value is not in the raw bytes of the file.
#[test]
fn e2e_secret_set_list_delete_over_socket() {
    const MARKER: &str = "sk-e2e-MARKER-8c1d4f-canary";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];

    // The daemon stores the secret.
    let body = format!(r#"{{"name":"E2E_KEY","value":"{MARKER}"}}"#);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("POST", "/admin/secret/set", &auth, body.as_bytes()),
    );
    assert_eq!(
        resp.status,
        200,
        "set: {}",
        String::from_utf8_lossy(&resp.body)
    );

    // ⛔ THE COMMAND SEES THE SAME, which is the point of this cell.
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "secret list: {stderr}");
    assert_eq!(
        stdout, "E2E_KEY\n",
        "the CLI must see what the daemon has stored"
    );
    assert!(
        !stdout.contains(MARKER),
        "I-8: `secret list` prints names, never values: {stdout}"
    );

    // The daemon lists it too and names no value.
    let listed = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/secrets", &auth, b""),
    );
    // The status comes FIRST; otherwise a 403 would fail at the assert on the names and look like
    // an empty list.
    assert_eq!(
        listed.status,
        200,
        "list: {}",
        String::from_utf8_lossy(&listed.body)
    );
    assert_eq!(
        listed.json()["body"]["names"],
        serde_json::json!(["E2E_KEY"])
    );
    assert!(!String::from_utf8_lossy(&listed.body).contains(MARKER));

    // Deleting it leaves the list empty again.
    let del = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/secret/delete",
            &auth,
            br#"{"name":"E2E_KEY"}"#,
        ),
    );
    assert_eq!(
        del.status,
        200,
        "delete: {}",
        String::from_utf8_lossy(&del.body)
    );
    let empty = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/secrets", &auth, b""),
    );
    assert_eq!(
        empty.json()["body"]["names"],
        serde_json::json!([]),
        "after the deletion the list is empty: {}",
        String::from_utf8_lossy(&empty.body)
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The chain, loaded WITH its HMACs: both records in their order.
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .filter(|k| *k == "SECRET_STORE_WRITE" || *k == "SECRET_STORE_DELETE")
        .collect();
    assert_eq!(
        kinds,
        vec!["SECRET_STORE_WRITE", "SECRET_STORE_DELETE"],
        "WRITE before DELETE, both exactly once"
    );
    let raw = std::fs::read(home.join(AUDIT_FILE)).expect("the audit file");
    assert!(
        !String::from_utf8_lossy(&raw).contains(MARKER),
        "I-8: the value must never reach the chain"
    );

    // And after all this the chain is still valid.
    let (code, stdout, stderr) = run_cli(home, &["audit", "verify"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "audit verify: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "audit: chain valid + HMAC verified ({} records)\n",
            audit.records().len()
        )
    );
}
