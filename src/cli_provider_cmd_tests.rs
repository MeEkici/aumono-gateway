//! The commands `add` and `remove` with the built program: never without `--confirm` if there is no
//! terminal, their usage at a terminal without a name, a refusal before any input if the root file
//! is missing after `init`, and `remove` stops a running daemon without a PID file and says so;
//! also `kill-switch on`, which refuses a missing root file and changes nothing.
//! Included via `#[path]` in `cli_tests.rs` (`mod provider_cmd`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

#[test]
fn e2e_kill_switch_rejects_a_key_root_file_missing_after_init() {
    // An attacker has deleted the root file after `init`: `kill-switch on` refuses without reading
    // any input, and the state of the kill switch and the chain keep every byte.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    std::fs::remove_file(dir.path().join(KEY_ROOT_FILE)).unwrap();

    // The state that `init` has written, off and signed.
    let ks_before = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    // The chain as BYTES, since without the root file there is no key to load it with (I-45 (a)).
    let audit_before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();

    // stdin is empty: if no gateway answers, the command refuses before any input
    // (`cli_kill_switch.rs::cmd_kill_switch_on`), and it names the way with the passphrase only
    // after that check.
    let (code, _, stderr) = run_cli(dir.path(), &["kill-switch", "on"], "");
    assert_eq!(
        code, 1,
        "kill-switch on must reject when the key root file is deleted after init"
    );
    assert_eq!(
        stderr,
        key_root_missing(dir.path()),
        "no passphrase way before the refusal"
    );
    // State and chain are the same.
    let ks_after = std::fs::read_to_string(dir.path().join(KILL_SWITCH_FILE)).unwrap();
    assert_eq!(
        ks_before, ks_after,
        "kill-switch state must not change on reject"
    );
    let audit_after = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();
    assert_eq!(
        audit_before, audit_after,
        "no audit byte may change on the refusal"
    );
}

#[test]
fn e2e_provider_add_remove_pipe_without_confirm_rejected() {
    // `add` and `remove` ask FIRST whether there is a terminal (`terminal_or_confirm`). With a pipe
    // and WITHOUT `--confirm` they end and get neither to the passphrase nor to the files. A home
    // without a root file is refused BEFORE that, in the dispatch
    // ([`e2e_provider_add_remove_reject_a_key_root_file_missing_after_init_pty`]).
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let config_before = std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap();
    let policy_before = std::fs::read_to_string(dir.path().join(POLICY_FILE)).unwrap();

    let (code, _, stderr) = run_cli(dir.path(), &["add", "anthropic"], "y\n");
    assert_eq!(
        code, 1,
        "add via pipe without --confirm must be rejected at A0"
    );
    assert_eq!(
        stderr, "error: gateway add requires --confirm in non-interactive mode\n",
        "stderr names the --confirm requirement and nothing else"
    );

    let (code, _, stderr) = run_cli(dir.path(), &["remove", "anthropic"], "y\n");
    assert_eq!(
        code, 1,
        "remove via pipe without --confirm must be rejected at A0"
    );
    assert_eq!(
        stderr, "error: gateway remove requires --confirm in non-interactive mode\n",
        "stderr names the --confirm requirement and nothing else"
    );

    // Config and policy keep every byte.
    let config_after = std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap();
    let policy_after = std::fs::read_to_string(dir.path().join(POLICY_FILE)).unwrap();
    assert_eq!(
        config_before, config_after,
        "config must not change at TTY gate"
    );
    assert_eq!(
        policy_before, policy_after,
        "policy must not change at TTY gate"
    );
}

/// At a terminal and without a name `add` and `remove` print their usage and end with exit 1
/// without a change to a file; `add` names the templates too.
/// Fixture: nothing should read the input "n\n"; a run that got to a question would end with it
/// instead of waiting at the terminal.
#[test]
fn e2e_provider_add_and_remove_without_a_name_print_their_usage_at_a_terminal() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let files = || {
        (
            std::fs::read(dir.path().join(CONFIG_FILE)).unwrap(),
            std::fs::read(dir.path().join(POLICY_FILE)).unwrap(),
        )
    };
    let before = files();
    for (cmd, usage) in [
        (
            "add",
            "usage: gateway add <provider> [--confirm]\n  template: anthropic\n",
        ),
        ("remove", "usage: gateway remove <provider> [--confirm]\n"),
    ] {
        let (code, _, stderr) = run_cli_pty(dir.path(), &[cmd], "n\n");
        assert_eq!((code, stderr.as_str()), (1, usage), "{cmd}");
        assert_eq!(
            files(),
            before,
            "{cmd}: config and policy are byte-identical"
        );
    }
}

#[test]
fn e2e_provider_add_remove_reject_a_key_root_file_missing_after_init_pty() {
    // The root file was deleted after `init`: at a terminal `add` and `remove` refuse BEFORE any
    // question and before the passphrase, since the dispatch checks the setup of the home before
    // the command (`cli_command.rs::dispatch_with_passphrase`).
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    std::fs::remove_file(dir.path().join(KEY_ROOT_FILE)).unwrap();
    let config_before = std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap();
    let policy_before = std::fs::read_to_string(dir.path().join(POLICY_FILE)).unwrap();

    // Fixture: nothing should read the input "n\n"; a run that got to a question would end with it
    // instead of waiting at the terminal.
    let (code, _, stderr) = run_cli_pty(dir.path(), &["add", "anthropic"], "n\n");
    assert_eq!(
        code, 1,
        "add must reject when the key root file is deleted after init"
    );
    assert_eq!(stderr, key_root_missing(dir.path()));

    let (code, _, stderr) = run_cli_pty(dir.path(), &["remove", "anthropic"], "n\n");
    assert_eq!(
        code, 1,
        "remove must reject when the key root file is deleted after init"
    );
    assert_eq!(stderr, key_root_missing(dir.path()));

    // Config and policy keep every byte.
    let config_after = std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap();
    let policy_after = std::fs::read_to_string(dir.path().join(POLICY_FILE)).unwrap();
    assert_eq!(
        config_before, config_after,
        "config must not change on the refusal"
    );
    assert_eq!(
        policy_before, policy_after,
        "policy must not change on the refusal"
    );
}

/// `remove` stops a running daemon and waits for the REAL end of its process, whose PID comes from
/// the kernel (`cli_stop.rs::shutdown_running_daemon`), so it works WITHOUT a PID file too and does
/// not guess a time. It returns only when the process HAS ENDED: right after that `kill(pid, 0)`
/// fails, and the chain has GATEWAY_STOPPED of the daemon and POLICY_UPDATED of `remove` and
/// verifies as ONE chain.
///
/// The summary names the running daemon, and the end of the output the restart.
///
/// FIXTURE TRAPS:
/// - The daemon is a CHILD OF THE TEST, and a zombie counts as alive for `kill(pid, 0)`, so a
///   thread reaps it.
/// - The provider is ONLY in the config, which is the shortest way through the command.
///   `seed_config_provider` enters it, since `init` enters none (`CORE_CHARTA` §4).
#[test]
fn e2e_provider_remove_stops_running_daemon_without_pid_file() {
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    // The provider is ONLY in the config.
    seed_config_provider(home, crate::config::anthropic_descriptor());

    // Start the daemon with the policy of `init`.
    // ⚠ Fixture trap: the cell waits for the PID FILE with the PID of the child and not for the
    // socket, since it deletes that file next. The socket is there from the bind on (RT1), and the
    // PID file only after the records of the bind are saved (`bind_and_persist`,
    // `write_pid_file_fail_closed`).
    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = DaemonGuard::spawn(
        Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let own_pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if matches!(crate::cli_util::read_pid_file(home), Ok((pid, _)) if pid == own_pid) {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr_buf = String::new();
                if let Some(mut stderr) = child.take_stderr() {
                    stderr_buf = crate::test_support::diagnostic_text(&mut stderr);
                }
                panic!(
                    "daemon exited before writing its pid file\nexit={:?}\nstderr:\n{stderr_buf}",
                    status.code()
                );
            }
            Ok(None) => {}
            Err(e) => panic!("wait error: {e}"),
        }
        if std::time::Instant::now() >= deadline {
            panic!("pid file of the daemon not written within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let daemon_pid = child.id();
    // Reaps the child, which would count as alive otherwise.
    let reaper = child.reaper();

    // The PID file is gone, and the daemon is alive.
    std::fs::remove_file(home.join(crate::cli_util::PID_FILE))
        .expect("pid file must exist while daemon runs");
    assert!(
        std::os::unix::net::UnixStream::connect(&sock_path).is_ok(),
        "Setup: daemon must be running after pid-file removal"
    );

    // At the terminal the question ("y") comes BEFORE the passphrase.
    let (code, _, stderr) = run_cli_pty(home, &["remove", "anthropic"], "y\ntest-passphrase-ok\n");
    assert_eq!(
        code, 0,
        "remove must stop the running daemon without a pid file and \
             succeed: {stderr}"
    );
    let lines: Vec<&str> = stderr.lines().collect();
    let head = lines
        .iter()
        .position(|line| *line == "Provider 'anthropic':")
        .unwrap_or_else(|| panic!("the summary names the provider: {stderr}"));
    assert_eq!(
        lines.get(head..head + 6),
        Some(
            &[
                "Provider 'anthropic':",
                "  config.toml:   will be removed",
                "  policy.json:   not found (nothing to remove)",
                "  secret store:  API key will be deleted (if stored)",
                "  daemon:        running — will be stopped",
                "",
            ][..]
        ),
        "the summary names the running daemon: {stderr}"
    );
    assert_eq!(
        lines.get(lines.len().saturating_sub(3)..),
        Some(
            &[
                "daemon stopped.",
                "provider 'anthropic' removed.",
                "daemon was stopped. restart with: gateway start",
            ][..]
        ),
        "the stop, the removal and the restart hint end the output: {stderr}"
    );

    // The process is GONE when the command returns.
    assert_ne!(
        unsafe { libc::kill(daemon_pid as i32, 0) },
        0,
        "daemon process must be gone when remove returns"
    );
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "daemon must exit gracefully (code 0)");

    // Both have written into ONE valid chain.
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("audit must load and verify after remove");
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        kinds.contains(&"GATEWAY_STOPPED"),
        "daemon shutdown must be in the chain, got: {kinds:?}"
    );
    assert!(
        kinds.contains(&"POLICY_UPDATED"),
        "remove must be in the chain, got: {kinds:?}"
    );

    // The provider is gone from the config.
    let cfg = std::fs::read_to_string(home.join(CONFIG_FILE)).unwrap();
    assert!(
        !cfg.contains("anthropic"),
        "provider must be removed from config"
    );
}
