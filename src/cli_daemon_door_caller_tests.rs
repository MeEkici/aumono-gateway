//! Who is at the other end: what the records of a real daemon say about the program that connects,
//! and those of a real command about the one that has started it.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod door_caller`). ⛔ PATH TRAP: `super::`
//! is `cli::tests::daemon_e2e` here, NOT `cli`.

use std::io::Write as _;

use super::*;

/// What a bash said about itself and about the answer of the door.
struct BashAtTheDoor {
    pid: String,
    answer: String,
}

/// A bash that connects to the door at `door_port`, asks for a tunnel to `127.0.0.1:<target>`,
/// prints its own PID and the first line of the answer, and ends.
///
/// The PID is the one that bash itself names (`$$`), so it does not come from the code under test.
fn bash_at_the_door(door_port: u16, target: u16) -> BashAtTheDoor {
    const SCRIPT: &str = r#"exec 3<>"/dev/tcp/127.0.0.1/$1"
printf 'CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nProxy-Authorization: Basic %s\r\n\r\n' "$2" "$2" "$3" >&3
IFS= read -r line <&3
printf '%s\n%s\n' "$$" "$line""#;
    let child = std::process::Command::new("bash")
        .args(["-c", SCRIPT, "bash"])
        .args([door_port.to_string(), target.to_string()])
        .arg(DOOR_CREDENTIAL)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("fixture: bash");
    let output = crate::test_support::output_of(child, "bash at the door");
    assert!(output.status.success(), "fixture: {output:?}");
    let said = String::from_utf8(output.stdout).expect("fixture: bash prints ASCII");
    let mut lines = said.lines();
    let mut next = || lines.next().expect("fixture: two lines").trim().to_string();
    BashAtTheDoor {
        pid: next(),
        answer: next(),
    }
}

/// A program at the door is named in its records: account, process, program and the one that started
/// it, for a tunnel that opens and for one that is refused.
#[test]
fn e2e_a_tunnel_through_the_door_names_the_program_that_opened_it() {
    let (echo_port, _echo) = crate::test_support::spawn_echo_server();
    let door_port = free_door_port();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let check = door_check_value(door_port, DOOR_CREDENTIAL);
    seed_door(
        home,
        &door_policy_json(echo_port, true, Some(&check)),
        door_port,
    );
    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();

    let allowed = bash_at_the_door(door_port, echo_port);
    assert_eq!(allowed.answer, "HTTP/1.1 200 Connection established");
    let refused = bash_at_the_door(door_port, 9);
    assert_eq!(refused.answer, "HTTP/1.1 403 Forbidden");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    stdout_r.join().expect("stdout reader joins");
    stderr_r.join().expect("stderr reader joins");

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads after the stop");
    let details = |kind: &str| -> Vec<&str> {
        let of_kind = chain.records().iter().filter(|r| r.event_kind == kind);
        of_kind.map(|r| r.detail.as_str()).collect()
    };
    let opened = details("TUNNEL_OPEN");
    assert_eq!(opened.len(), 2, "one allowed, one refused: {opened:?}");
    let uid = crate::cli_util::process_uid().to_string();
    for (detail, bash) in [(opened[0], &allowed), (opened[1], &refused)] {
        assert_eq!(field(detail, "pid"), Some(bash.pid.as_str()), "{detail}");
        assert_eq!(field(detail, "uid"), Some(uid.as_str()), "{detail}");
        assert_eq!(field(detail, "program"), Some("bash"), "{detail}");
        let parents = field(detail, "parents").unwrap_or_default();
        assert_eq!(
            parents.split(',').next(),
            Some(own_name().as_str()),
            "{detail}"
        );
    }
    let closed = details("TUNNEL_CLOSE");
    assert_eq!(
        closed.len(),
        1,
        "only the allowed tunnel closes: {closed:?}"
    );
    assert_eq!(
        field(closed[0], "pid"),
        Some(allowed.pid.as_str()),
        "{closed:?}"
    );
    let number = field(opened[0], "conn");
    assert!(number.is_some(), "{opened:?}");
    assert_eq!(field(closed[0], "conn"), number, "open and close belong");
    assert_ne!(field(opened[1], "conn"), number, "another connection");
}

/// Who has written a record, by its `detail`: account, process, program, and the nearest parent. In
/// the pivot of a rotation the fields have the form `a=1`, since its reader takes no other.
fn writer(detail: &str) -> Option<[String; 4]> {
    let field = |name: &str| {
        detail.split(';').find_map(|part| {
            let value = part.strip_prefix(name)?;
            value.strip_prefix(':').or_else(|| value.strip_prefix('='))
        })
    };
    let nearest = field("parents")?.split(',').next()?;
    let fields = [field("uid")?, field("pid")?, field("program")?, nearest];
    Some(fields.map(str::to_string))
}

/// A bash that becomes the command, so the command has the PID that bash names, and this process as
/// its parent.
const BECOMES_IT: &str = r#"echo "pid $$" >&2; exec "$@""#;
/// A bash that starts the command as its child, and names the PID of that.
const STARTS_IT: &str = r#"exec 3<&0; "$@" <&3 & echo "pid $!" >&2; wait "$!""#;

/// Runs the command `args` through the bash script `script`: the exit code, the PID of the command,
/// and stderr. The PID comes from bash, so not from the code under test.
fn run_through_bash(
    home: &std::path::Path,
    script: &str,
    args: &[&str],
    input: &str,
) -> (i32, String, String) {
    let mut child = std::process::Command::new("bash")
        .args(["-c", script, "bash"])
        .arg(test_helpers::gateway_bin())
        .args(args)
        .env("GATEWAY_HOME", home)
        .env("HOME", "/nonexistent")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("fixture: bash");
    let mut stdin = child.stdin.take().expect("fixture: stdin");
    // A command that refuses before it reads has closed its end.
    if let Err(e) = stdin.write_all(input.as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "fixture: {e}");
    }
    drop(stdin);
    let output = crate::test_support::output_of(child, &format!("{args:?} through bash"));
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let pid = stderr.lines().find_map(|line| line.strip_prefix("pid "));
    let pid = pid.expect("fixture: bash names the PID").to_string();
    (output.status.code().unwrap_or(-1), pid, stderr)
}

/// A command that writes into the chain itself names in each of its records who it is and what has
/// started it; so does the start of the gateway, also one that is rejected. The records that the
/// running gateway writes have nothing of that, and a command that is refused writes none.
///
/// The cell runs every command that writes, except `pin`, which only works at a terminal and has a
/// cell of its own. The numbers in the details of the kill switch, of the secret store
/// and of the pivot are read by the next commands and by the start, so it also shows that these go
/// on, and at the end that the chain is valid across its archive.
#[test]
fn e2e_a_command_names_the_program_that_started_it() {
    const NEW_KEY: &str = "000000-000000-000000-000000-000000-000000-000000-000000";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = home.join(AUDIT_FILE);
    let (port, new_port) = (free_door_port(), free_door_port());
    let check = door_check_value(new_port, DOOR_CREDENTIAL);
    let (port, new_port) = (port.to_string(), new_port.to_string());
    let pass = "test-passphrase-ok\n";
    let other = "another-passphrase-ok\n";
    let moving = format!("{check}\n{pass}");
    let with_value = format!("{pass}a-value\n");
    let replacing = format!("{pass}{NEW_KEY}\n");
    let changing = format!("{pass}{other}{other}");
    let recovering = format!("{NEW_KEY}\n{pass}{pass}");
    let init = init_stdin();

    let uid = crate::cli_util::process_uid().to_string();
    let named = |r: &crate::audit::AuditRecord, pid: &str, starter: &str| {
        let expected = [&uid, pid, "gateway", starter].map(str::to_string);
        r.process_pid.to_string() == pid && writer(&r.detail) == Some(expected)
    };
    let chain = || {
        let key = derive_test_hmac_key(home, b"test-passphrase-ok");
        AuditStore::load_from_file(&audit_path, Some(&key)).expect("the chain loads")
    };
    let other_policy = || {
        let path = home.join(POLICY_FILE);
        let text = std::fs::read_to_string(&path).expect("fixture: the policy");
        let mut policy: serde_json::Value = serde_json::from_str(&text).expect("fixture: JSON");
        policy["audit"] = serde_json::json!({"cap_regime": "stop"});
        std::fs::write(&path, policy.to_string()).expect("fixture: another policy");
    };

    // The arguments, the input, the exit code, and the last record that the command writes.
    let commands: [(&[&str], &str, i32, &str); 22] = [
        (&["init"], &init, 0, "GATEWAY_INIT"),
        (
            &["door", "on", "--port", &port, "--confirm"],
            pass,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["tunnel", "allow", "a.example:443", "--confirm"],
            pass,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["tunnel", "allow", "b.example:443", "--confirm"],
            pass,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["tunnel", "remove", "b.example:443", "--confirm"],
            pass,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["door", "new-token", "--confirm"],
            pass,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["door", "move", "--port", &new_port, "--confirm"],
            &moving,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["add", "anthropic", "--confirm"],
            &with_value,
            0,
            "POLICY_UPDATED",
        ),
        (
            &["remove", "anthropic", "--confirm"],
            pass,
            0,
            "SECRET_STORE_DELETE",
        ),
        (
            &["secret", "set", "k"],
            &with_value,
            0,
            "SECRET_STORE_WRITE",
        ),
        (&["secret", "delete", "k"], pass, 0, "SECRET_STORE_DELETE"),
        (&["start"], pass, 1, "GATEWAY_START_REJECTED"),
        (
            &["policy", "confirm", "--confirm"],
            pass,
            0,
            "POLICY_UNPINNED_ENTRY",
        ),
        (&["kill-switch", "on"], pass, 0, "KILL_SWITCH_TRIGGERED"),
        (
            &["kill-switch", "off", "--confirm"],
            pass,
            0,
            "KILL_SWITCH_RELEASED",
        ),
        (&["audit", "rotate"], pass, 0, "AUDIT_ROTATION_PIVOT"),
        (&["door", "off", "--confirm"], pass, 0, "POLICY_UPDATED"),
        (
            &["recovery-key", "replace", "--confirm"],
            &replacing,
            0,
            "RECOVERY_KEY_REPLACED",
        ),
        (
            &["passphrase", "change", "--confirm"],
            &changing,
            0,
            "PASSPHRASE_CHANGED",
        ),
        (
            &["passphrase", "recover", "--confirm"],
            &recovering,
            0,
            "PASSPHRASE_RECOVERED",
        ),
        (
            &["secret", "set", "k"],
            &with_value,
            0,
            "SECRET_STORE_WRITE",
        ),
        (&["secret", "list"], pass, 0, "SECRET_STORE_READ"),
    ];
    let mut nameless: Vec<String> = Vec::new();
    let mut seen: Option<u64> = None;
    for (number, (args, input, exit, last)) in commands.iter().enumerate() {
        if args[0] == "start" {
            other_policy();
        }
        // Every second command has a bash as its parent.
        let own = own_name();
        let (script, starter) = if number % 2 == 0 {
            (BECOMES_IT, own.as_str())
        } else {
            (STARTS_IT, "bash")
        };
        let (code, pid, stderr) = run_through_bash(home, script, args, input);
        assert_eq!(code, *exit, "{args:?}: {stderr}");
        let after_change = args[0] == "passphrase" && args[1] == "change";
        let chain = if after_change {
            let key = derive_test_hmac_key(home, b"another-passphrase-ok");
            AuditStore::load_from_file(&audit_path, Some(&key)).expect("the chain loads")
        } else {
            chain()
        };
        let new = |r: &&crate::audit::AuditRecord| seen.is_none_or(|seq| r.seq > seq);
        let written: Vec<_> = chain.records().iter().filter(new).collect();
        assert_eq!(
            written.last().map(|r| r.event_kind.as_str()),
            Some(*last),
            "fixture: {args:?}: {written:?}"
        );
        let without = written.iter().filter(|r| !named(r, &pid, starter));
        nameless.extend(without.map(|r| format!("{args:?} {pid}: {} {}", r.event_kind, r.detail)));
        seen = written.last().map(|r| r.seq);
    }
    assert!(nameless.is_empty(), "without who wrote it: {nameless:#?}");

    let before = std::fs::read(&audit_path).expect("the chain");
    let refused: [&[&str]; 4] = [
        &["secret", "set", "k"],
        &["kill-switch", "on"],
        &["audit", "rotate"],
        &["policy", "confirm", "--confirm"],
    ];
    for args in refused {
        let (code, _, stderr) =
            run_through_bash(home, BECOMES_IT, args, "a-wrong-passphrase-here\nx\n");
        assert_eq!(code, 1, "{args:?}: {stderr}");
        let after = std::fs::read(&audit_path).expect("the chain");
        assert_eq!(after, before, "{args:?}: a refused command writes nothing");
    }

    let (daemon, reaper) = start_daemon_for_test(home);
    let daemon_pid = daemon.id().to_string();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "{stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let chain_after = chain();
    let of_the_daemon: Vec<_> = (chain_after.records().iter())
        .filter(|r| Some(r.seq) > seen)
        .collect();
    let (started, others): (Vec<_>, Vec<_>) =
        (of_the_daemon.iter()).partition(|r| r.event_kind == "GATEWAY_STARTED");
    assert_eq!(started.len(), 1, "fixture: {of_the_daemon:?}");
    assert!(
        named(started[0], &daemon_pid, &own_name()),
        "{}",
        started[0].detail
    );
    assert!(others.len() > 3, "fixture: {others:?}");
    for r in others.iter().filter(|r| !r.detail.contains("conn:")) {
        assert_eq!(writer(&r.detail), None, "{}: {}", r.event_kind, r.detail);
    }
    let (code, _, stderr) = run_cli(home, &["audit", "verify", "--with-archives"], pass);
    assert_eq!(code, 0, "{stderr}");

    // The chain is damaged and archived; its successor gets the anchor of the store anew.
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], pass);
    assert_eq!(code, 1, "fixture: the start after the damage: {stderr}");
    let (code, pid, stderr) =
        run_through_bash(home, STARTS_IT, &["audit", "reanchor", "--confirm"], pass);
    assert_eq!(code, 0, "{stderr}");
    let healed = chain();
    let last = healed.records().last().expect("fixture: a record");
    assert_eq!(last.event_kind, "SECRET_STORE_REANCHORED");
    assert!(named(last, &pid, "bash"), "{}", last.detail);
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], pass);
    assert_eq!((code, stdout.trim()), (0, "k"), "{stderr}");
}

/// `pin` books its connection in a buffer, before it has anything to anchor. That record names the
/// command too: here the connection fails, since nothing listens at the port.
/// Fixture trap: the port is one that the system has just given out and that is closed again; the
/// policy has to allow the address of this computer.
#[test]
fn e2e_the_connection_of_pin_names_the_program_that_started_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let pass = "test-passphrase-ok\n";
    let run = |args: &[&str], input: &str| {
        let (code, _, stderr) = run_cli(home, args, input);
        assert_eq!(code, 0, "fixture: {args:?}: {stderr}");
    };
    run(&["init"], &init_stdin());
    let path = home.join(POLICY_FILE);
    let text = std::fs::read_to_string(&path).expect("fixture: the policy");
    let mut policy: serde_json::Value = serde_json::from_str(&text).expect("fixture: JSON");
    policy["network"]["allow_non_public_ips"] = serde_json::json!(true);
    std::fs::write(&path, policy.to_string()).expect("fixture: another policy");
    run(&["policy", "confirm", "--confirm"], pass);
    let port = free_door_port();
    let answers = format!("127.0.0.1\n{port}\n/v1/messages\n2\n\n\n{pass}sk-key\n");
    run(&["add", "local-ai", "--confirm"], &answers);

    let (code, _, stderr) = run_cli_pty(home, &["pin", "local-ai"], &format!("{pass}n\nn\n"));
    assert_eq!(code, 1, "nothing listens there: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let chain =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("the chain loads");
    let last = chain.records().last().expect("fixture: a record");
    assert_eq!(
        last.event_kind, "NET_EGRESS_DENY",
        "{}: {stderr}",
        last.detail
    );
    let expected = [
        crate::cli_util::process_uid().to_string(),
        last.process_pid.to_string(),
        "gateway".to_string(),
        own_name(),
    ];
    assert_eq!(writer(&last.detail), Some(expected), "{}", last.detail);
}
