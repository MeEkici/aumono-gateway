//! The start up to the bind, with the built program: with an active kill switch the daemon listens,
//! denies requests and still needs the capability to bind; the records of the bind and the number
//! in the start report come before the PID file; "ready" comes only after a bind that succeeded;
//! the guard ends the daemon of a cell that aborts.
//! Included via `#[path]` in `cli_tests.rs` (`mod boot_bind`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The start up to the bind: kill switch, records, report and guard --

/// With an active kill switch the daemon starts, binds and listens, and does not end with "bind:
/// denied: KILL_SWITCH_ACTIVE". The start report says so, every request is denied with
/// `KillSwitch`, and the status shows the state. The release goes through the session; after it the
/// policy decides again (the offline policy gives `PolicyDeny`, and the kill switch is no reason
/// any more).
#[test]
fn e2e_start_with_active_kill_switch_listens_and_denies_requests() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on: {stderr}");

    let (child, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = child.reaper();

    // The request is a `net.tunnel`, which is decided BEFORE any destination is looked up. With the
    // offline default policy an `ai.request` would end in `ProviderUnavailable` at that lookup,
    // before the kill switch judges.
    let request = crate::test_support::http_post_upgrade(
        br#"{"action":"net.tunnel","destination":"dst_x"}"#,
        "aumono-tunnel/1",
    );
    let resp = admin_exchange(home, &request);
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "KillSwitch", "{v}");
    assert_eq!(v["detail"], "kill switch is active", "{v}");

    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(st["body"]["kill_switch"]["active"], true, "{st}");

    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/kill-switch/release",
            &[("Authorization", &bearer)],
            b"",
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["body"]["active"], false);
    drop(session);

    let v = admin_exchange(home, &request).json();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(
        v["reason_code"], "PolicyDeny",
        "after the release the policy decides again, not the kill switch: {v}"
    );
    assert_eq!(v["detail"], "tunnel denied by policy", "{v}");

    let (code, stdout, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    assert_eq!(stdout, "daemon stopped.\n");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let daemon_stderr = stderr_r.join().expect("stderr reader joins");
    assert_line(&daemon_stdout, "  kill_switch:    ACTIVE");
    assert_line(
        &daemon_stdout,
        "WARNING: kill-switch is ACTIVE — all requests will be denied",
    );
    assert!(
        !daemon_stderr.contains("bind: denied"),
        "the bind must not be denied by the kill switch: {daemon_stderr}"
    );

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("chain loads");
    let started = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .expect("STARTED present");
    assert!(
        started
            .detail
            .split(' ')
            .any(|field| field == "kill_switch=active"),
        "{}",
        started.detail
    );
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "POLICY_ALLOW" && r.action == "gateway.bind"));
    assert!(audit
        .records()
        .iter()
        .any(|r| r.event_kind == "BIND_RESULT"));
    assert!(!audit.records().iter().any(|r| r.event_kind == "BIND_DENY"));
    assert!(
        audit.records().iter().any(|r| r.event_kind == "POLICY_DENY"
            && r.reason_code == "KILL_SWITCH_ACTIVE"
            && r.action == "net.tunnel"),
        "the request deny is booked"
    );
}

/// Rewrites the rules of the home for the account with the next number and confirms them, as they
/// are in a copy from a computer where the account has another number. Returns the subject of the
/// process and the one in the rules.
fn rules_of_another_account(home: &std::path::Path) -> (String, String) {
    let own = crate::cli_provider::operator_id();
    let other = format!("uid:{}", crate::cli_util::process_uid() + 1);
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    swap_in_the_rules(home, &own, &other);
    (own, other)
}

/// Replaces `from` with `to` everywhere in the rule file and confirms it.
fn swap_in_the_rules(home: &std::path::Path, from: &str, to: &str) {
    let path = home.join(POLICY_FILE);
    let rules = std::fs::read_to_string(&path).expect("the rule file reads");
    assert!(
        rules.contains(from),
        "fixture: the rules name {from}: {rules}"
    );
    std::fs::write(&path, rules.replace(from, to)).expect("the rule file is written");
    e2e_confirm_policy(home, "test-passphrase-ok");
}

/// What the gateway says if the rules are for the account `other` and it runs as `own`.
fn way_from(other: &str, own: &str) -> String {
    format!(
        "hint:  the rules are for another account - replace {other} with {own} everywhere in \
         policy.json, then run 'gateway policy confirm'"
    )
}

/// The rules name another account, as in a backup from a computer where the account has another
/// number: the start ends with the reason, and below it stands the way out with both numbers. After
/// exactly these steps it comes up.
#[test]
fn e2e_start_with_the_rules_of_another_account_names_the_way_and_the_way_works() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (own, other) = rules_of_another_account(home);

    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start must fail at the bind: {stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let error = lines
        .iter()
        .position(|line| *line == "error: bind: denied: SUBJECT_NOT_FOUND")
        .unwrap_or_else(|| panic!("the reason: {stderr}"));
    assert_eq!(
        lines.get(error + 1).copied(),
        Some(way_from(&other, &own).as_str()),
        "the way out right below it: {stderr}"
    );

    swap_in_the_rules(home, &other, &own);
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
}

/// The two commands that need a role of the own account name the same way out below their refusal,
/// and change nothing.
#[test]
fn e2e_add_and_door_on_with_the_rules_of_another_account_name_the_way() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (own, other) = rules_of_another_account(home);
    let rules = std::fs::read(home.join(POLICY_FILE)).expect("the rule file reads");
    for (command, stdin) in [
        (
            &["add", "anthropic", "--confirm"][..],
            "test-passphrase-ok\nsk-never-stored\n",
        ),
        (
            &["door", "on", "--port", "3128", "--confirm"][..],
            "test-passphrase-ok\n",
        ),
    ] {
        let (code, _, stderr) = run_cli(home, command, stdin);
        assert_eq!(code, 1, "{command:?}: {stderr}");
        assert_line(
            &stderr,
            &format!("error: no active role binding for {own} in policy"),
        );
        assert_line(&stderr, &way_from(&other, &own));
        assert_eq!(
            std::fs::read(home.join(POLICY_FILE)).expect("the rule file reads"),
            rules,
            "{command:?}: the rules stay as they are"
        );
    }
}

/// The counterpart: the kill switch does NOT free the bind from the policy. With a confirmed policy
/// that has no binding for the UID of the daemon, the start fails at the bind, with the reason of
/// the POLICY and not with KILL_SWITCH_ACTIVE.
#[test]
fn e2e_start_with_active_kill_switch_still_needs_the_bind_capability() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let policy = std::fs::read_to_string(home.join(POLICY_FILE)).unwrap();
    let unbound = policy.replace("\"binding_enabled\": true", "\"binding_enabled\": false");
    assert_ne!(
        unbound, policy,
        "fixture: the default policy carries a binding switch"
    );
    crate::policy_schema::Policy::parse(&unbound).expect("fixture: policy stays valid");
    std::fs::write(home.join(POLICY_FILE), &unbound).unwrap();
    e2e_confirm_policy(home, "test-passphrase-ok");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on: {stderr}");

    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "start must fail at the bind: {stderr}");
    assert_line(&stderr, "error: bind: denied: BINDING_DISABLED");
    assert_line(&stderr, &format!("hint:  {}", test_helpers::CORRECT_POLICY));
    assert!(
        !stderr.contains("KILL_SWITCH_ACTIVE"),
        "the kill switch must not be the bind's reason: {stderr}"
    );
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("chain loads");
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "BIND_DENY")
        .expect("BIND_DENY present");
    assert_eq!(deny.reason_code, "BINDING_DISABLED");
    assert!(!home.join(crate::cli_util::PID_FILE).exists());
}

/// The records of the bind (POLICY_ALLOW for gateway.bind, BIND_INTENT, BIND_RESULT) are on the
/// disk as soon as the daemon has written its PID file, BEFORE the first request. Without that save
/// the chain on the disk would end with POLICY_ACTIVATED.
#[test]
fn e2e_boot_persists_bind_records_before_ready() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let (child, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = child.reaper();

    let on_disk = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads while the daemon runs");
    let kinds: Vec<&str> = on_disk
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds.last().copied(),
        Some("BIND_RESULT"),
        "the bind records must be persisted before the pid file: {kinds:?}"
    );
    assert!(
        on_disk
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_ALLOW" && r.action == "gateway.bind"),
        "{kinds:?}"
    );
    assert!(
        on_disk
            .records()
            .iter()
            .any(|r| r.event_kind == "BIND_INTENT"),
        "{kinds:?}"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let _ = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");
}

/// If a cell aborts between the spawn and `gateway stop`, its daemon must not outlive it: the guard
/// in the scope of the cell kills and reaps it. `kill(pid, 0) != 0` (ESRCH) needs BOTH: no process
/// and no zombie.
#[test]
fn e2e_daemon_guard_kills_the_daemon_when_the_cell_unwinds() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let pid_slot = std::sync::Mutex::new(0u32);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (daemon, _stdout_r, _stderr_r) = spawn_daemon_capturing_output(home);
        *pid_slot.lock().unwrap() = daemon.id();
        panic!("test-internal: the cell aborts between spawn and stop");
    }));
    assert!(outcome.is_err(), "fixture: the cell body must unwind");
    let pid = *pid_slot.lock().unwrap();
    assert_ne!(pid, 0, "fixture: the daemon was spawned");
    // SAFETY: kill(pid, 0) sends no signal; the PID comes from the own child.
    let alive = unsafe { libc::kill(pid as libc::pid_t, 0) };
    assert_ne!(
        alive, 0,
        "daemon {pid} survived the unwinding cell (nothing killed and reaped it)"
    );
}

/// The number `audit_records:` in the start report is the number of records on the disk when it is
/// printed (`bind_and_persist` comes before the report and the PID file, RT1) and not the one
/// before the bind. The cell reads the disk once the PID file is there; both come after
/// `bind_and_persist`, and without a request nobody writes in between.
#[test]
fn e2e_ready_report_audit_count_matches_the_persisted_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let (child, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = child.reaper();
    let on_disk = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads while the daemon runs")
        .records()
        .len();
    assert!(
        on_disk >= 6,
        "fixture: boot chain incl. bind records, got {on_disk}"
    );

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let _ = stderr_r.join().expect("stderr reader joins");

    let lines: Vec<&str> = daemon_stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("audit_records:"))
        .collect();
    assert_eq!(lines.len(), 1, "exactly one report line: {daemon_stdout}");
    let reported: usize = lines[0]
        .split(':')
        .nth(1)
        .expect("value after the colon")
        .trim()
        .parse()
        .expect("audit_records is a number");
    assert_eq!(
        reported, on_disk,
        "the ready report must name the persisted count: {daemon_stdout}"
    );
}

/// "ready" and the report appear only AFTER the bind: the line about the environment (the first
/// statement of `start`, before the bind) comes BEFORE the line with "ready" on stdout, and
/// `listening:` belongs to the report behind it.
///
/// Once the handler is installed, SIGTERM is a graceful stop, so RT2 closes the output of the
/// daemon and waits until the report is written; there is no race about the report.
#[test]
fn e2e_b6_ready_reported_only_after_successful_bind() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let passphrase = "b6-ready-order-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    e2e_confirm_policy(home, passphrase);

    let child = DaemonGuard::spawn(
        Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    child
        .take_stdin()
        .expect("stdin")
        .write_all(format!("{passphrase}\n").as_bytes())
        .expect("write passphrase");

    let sock = home.join(crate::cli_util::SOCKET_FILE);
    let start = std::time::Instant::now();
    loop {
        if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("daemon must reach accept, exited: {st:?}");
        }
        if start.elapsed().as_secs() > 60 {
            panic!("daemon did not come up within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // SAFETY: kill(pid, SIGTERM) for the own child.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let out = child.wait_with_output();
    let stdout = String::from_utf8_lossy(&out.stdout);

    let ready_line = format!("gateway v{VERSION} ready");
    let listening = format!("  listening:      unix:{}", sock.display());
    let place = |what: &str, is_it: &dyn Fn(&str) -> bool| {
        stdout
            .lines()
            .position(is_it)
            .unwrap_or_else(|| panic!("no line {what:?} in:\n{stdout}"))
    };
    let p_env = place("env whitelist", &|line| {
        line.starts_with("info: env whitelist applied (") && line.ends_with(" vars removed)")
    });
    let p_ready = place(&ready_line, &|line| line == ready_line);
    let p_listen = place(&listening, &|line| line == listening);
    assert!(
        p_env < p_ready,
        "ready may be reported only AFTER the bind: the env line (the first statement of start, \
         before the bind) must come BEFORE ready in stdout: {stdout}"
    );
    assert!(
        p_ready < p_listen,
        "listening belongs to the report after the head with ready: {stdout}"
    );
}

/// A bind that fails (the path of the socket is longer than SUN_LEN) gives exit 1 and
/// `error: bind:` with the path, and NO "ready" and NO `listening:` on stdout.
/// Fixture trap: the long path matters for the SOCKET and not for `init`, which only writes files
/// and succeeds with the long home.
#[test]
fn e2e_b6_bind_failure_must_not_report_ready() {
    let passphrase = "b6-bind-fail-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let long_home = dir.path().join("x".repeat(120));
    std::fs::create_dir_all(&long_home).expect("create long home");

    let (code, _, stderr) = run_cli(&long_home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init on long path: {stderr}");
    e2e_confirm_policy(&long_home, passphrase);

    let (code, stdout, stderr) = run_cli(&long_home, &["start"], &format!("{passphrase}\n"));
    assert_eq!(code, 1, "bind failure must exit 1: {stderr}");
    let socket = long_home.join(crate::cli_util::SOCKET_FILE);
    let refused = std::os::unix::net::UnixListener::bind(&socket)
        .expect_err("fixture: the socket path is too long");
    assert_line(
        &stderr,
        &format!("error: bind: io error: {}: {refused}", socket.display()),
    );
    let ready_line = format!("gateway v{VERSION} ready");
    assert!(
        !stdout.contains(&ready_line),
        "a boot that breaks off before the bind must not report ready: {stdout}"
    );
    assert!(
        !stdout.contains("listening:"),
        "no listening line without a successful bind: {stdout}"
    );
}
