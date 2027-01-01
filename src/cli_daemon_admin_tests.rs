//! The administration of a running daemon over the socket: status and query of the chain, the kill
//! switch with `kill-switch on` without a passphrase, archives, confirming, rotating and verifying,
//! and replacing the passphrase and the recovery key.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod admin`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// `GET /status` and `GET /audit/query` with a REAL daemon over the socket: the status is a
/// verified one (the anchor matches, the chain verifies, the counter of the cap is the size of the
/// file), the page has a `next`, and both reads record NOTHING.
#[test]
fn e2e_admin_status_and_audit_query_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    let body = &v["body"];
    assert_eq!(
        body["policy"]["hash"].as_str().map(str::len),
        Some(64),
        "{v}"
    );
    assert_eq!(body["policy"]["anchor_matches"], true, "{v}");
    assert_eq!(body["kill_switch"]["active"], false, "{v}");
    assert_eq!(body["kill_switch"]["ks_seq"], 0, "{v}");
    assert_eq!(body["session"]["unlocked"], false, "{v}");
    assert_eq!(body["audit"]["verified"], true, "{v}");
    let records = body["audit"]["records"].as_u64().expect("records");
    assert!(records >= 2, "{v}");
    assert_eq!(body["audit"]["last_seq"], records - 1, "{v}");
    let on_disk = std::fs::metadata(home.join(AUDIT_FILE))
        .expect("audit file")
        .len();
    assert_eq!(body["audit"]["total_bytes"], on_disk, "{v}");
    assert_eq!(body["audit"]["normal_cap_bytes"], 103_809_024u64, "{v}");

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/audit/query?from=0&limit=2", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    let page = v["body"]["records"].as_array().expect("records array");
    assert_eq!(page.len(), 2, "{v}");
    assert_eq!(page[0]["seq"], 0, "{v}");
    assert_eq!(page[1]["seq"], 1, "{v}");
    assert_eq!(v["body"]["next"], 2, "{v}");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    let audit = stopped_chain(home);
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        !kinds.contains(&"PROXY_REQUEST_DENY"),
        "reads book nothing: {kinds:?}"
    );
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
    assert_eq!(
        audit.len() as u64,
        records + 2,
        "the stop books REQUESTED + STOPPED: {kinds:?}"
    );
}

/// With a REAL daemon `gateway status` prints `daemon:        running` right after `home:`, and
/// `daemon:        not running` after the stop; the probe records nothing in the daemon, and the
/// exit code stays 0.
#[test]
fn e2e_status_names_whether_the_daemon_runs() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);
    let records = |home: &std::path::Path| {
        admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/status", &[], b""),
        )
        .json()["body"]["audit"]["records"]
            .as_u64()
            .expect("records")
    };
    let before = records(home);

    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_eq!(
        stdout.lines().nth(2),
        Some("daemon:        running"),
        "{stdout}"
    );
    assert_eq!(records(home), before, "the probe books nothing");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_eq!(
        stdout.lines().nth(2),
        Some("daemon:        not running"),
        "{stdout}"
    );
}

/// With a REAL daemon `gateway status` and `gateway list` name its kill switch without a passphrase
/// and without a record: inactive, `ACTIVE` once it is on, and inactive after the release. Without
/// a daemon both say only that the state is there.
#[test]
fn e2e_status_and_list_name_the_kill_switch_of_the_running_gateway() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let records = || {
        admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/status", &[], b""),
        )
        .json()["body"]["audit"]["records"]
            .as_u64()
            .expect("records")
    };
    let both_name = |state: &str| {
        for (command, line) in [
            ("status", format!("kill_switch:   {state}")),
            ("list", format!("  kill-switch: {state}")),
        ] {
            let (code, stdout, stderr) = run_cli(home, &[command], "");
            assert_eq!(code, 0, "{command}: {stderr}");
            assert_line(&stdout, &line);
        }
    };
    let running_names = |state: &str| {
        let before = records();
        both_name(state);
        assert_eq!(records(), before, "asking books nothing");
    };

    running_names("inactive (from the running gateway)");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "");
    assert_eq!(code, 0, "kill-switch on: {stderr}");
    running_names("ACTIVE (from the running gateway)");
    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off: {stderr}");
    running_names("inactive (from the running gateway)");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    both_name("present (not verifiable without passphrase)");
}

/// A missing file of the kill switch is named beside a running daemon too, and `status` ends with
/// exit 1: the next start refuses, so the answer of the daemon must not hide it.
#[test]
fn e2e_status_names_a_missing_kill_switch_file_beside_a_running_gateway() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    std::fs::remove_file(home.join(crate::cli_util::KILL_SWITCH_SIG_FILE))
        .expect("fixture: the signature away");

    let (code, stdout, _) = run_cli(home, &["status"], "");
    assert_eq!(code, 1, "{stdout}");
    assert_line(&stdout, "daemon:        running");
    assert_line(&stdout, "kill_switch:   missing (kill-switch.sig)");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// With a REAL daemon the kill switch goes ON without a session and OFF only with one, whose token
/// is worth nothing after its lease has ended. After the stop the signed state verifies with the
/// key that a command derives and matches the chain, and `gateway status` works.
#[test]
fn e2e_kill_switch_via_daemon_on_without_session_off_with_session() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("POST", "/admin/kill-switch/trigger", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["active"], true, "{v}");
    assert_eq!(v["body"]["ks_seq"], 1, "{v}");

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("POST", "/admin/kill-switch/release", &[], b""),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");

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
    let v = resp.json();
    assert_eq!(v["body"]["active"], false, "{v}");
    assert_eq!(v["body"]["ks_seq"], 2, "{v}");

    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(st["body"]["kill_switch"]["active"], false, "{st}");
    assert_eq!(st["body"]["kill_switch"]["ks_seq"], 2, "{st}");
    assert_eq!(st["body"]["session"]["unlocked"], true, "{st}");

    // The lease ends, and the token is worth nothing.
    drop(session);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let st = admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/status", &[], b""),
        )
        .json();
        if st["body"]["session"]["unlocked"] == false {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "lease must end after EOF: {st}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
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
        403,
        "stale token: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The state matches the chain with a key that this process derives ITSELF, the records name the
    // account of the peer, and `gateway status` works.
    let audit = stopped_chain(home);
    assert_eq!(crate::kill_switch::last_kill_switch_seq(&audit).unwrap(), 2);
    let sk = derive_test_ks_signing_key(home);
    let state = crate::kill_switch::load_verified_state(
        &home.join(KILL_SWITCH_FILE),
        &home.join(KILL_SWITCH_SIG_FILE),
        &sk.verifying_key(),
        2,
        crate::kill_switch::KsSeqBinding::ExactAudit,
    )
    .expect("signed state verifies with the CLI key");
    assert_eq!(state, (false, 2));
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    for want in [
        "KILL_SWITCH_ARMED",
        "KILL_SWITCH_TRIGGERED",
        "SESSION_UNLOCKED",
        "KILL_SWITCH_RELEASED",
        "SESSION_LOCKED",
    ] {
        assert!(kinds.contains(&want), "{want} missing: {kinds:?}");
    }
    assert_eq!(kinds.last(), Some(&"GATEWAY_STOPPED"), "{kinds:?}");
    let uid = unsafe { libc::getuid() };
    let first = |kind: &str| {
        let mut of_kind = audit.records().iter().filter(|r| r.event_kind == kind);
        of_kind.next().unwrap_or_else(|| panic!("{kind} missing"))
    };
    let trig = first("KILL_SWITCH_TRIGGERED");
    assert_eq!(trig.subject_id, format!("uid:{uid}"));
    assert_eq!(trig.detail, "ks_seq=1", "the next start reads the number");
    // This process is the one that connects: it switches on, unlocks and closes the session.
    let own_pid = std::process::id().to_string();
    for kind in ["KILL_SWITCH_ARMED", "SESSION_UNLOCKED", "SESSION_LOCKED"] {
        let named = field(&first(kind).detail, "pid");
        assert_eq!(named, Some(own_pid.as_str()), "{:?}", first(kind));
    }
    let (unlocked, locked) = (first("SESSION_UNLOCKED"), first("SESSION_LOCKED"));
    assert_eq!(field(&locked.detail, "reason"), Some("eof"), "{locked:?}");
    let number = field(&unlocked.detail, "conn");
    assert!(number.is_some(), "{unlocked:?}");
    assert_eq!(field(&locked.detail, "conn"), number, "{locked:?}");
    assert!(
        !kinds.contains(&"KILL_SWITCH_RELOAD"),
        "own toggles must not be booked as file reloads: {kinds:?}"
    );
    let (code, _, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status after daemon toggles: {stderr}");
}

/// While the gateway runs, `kill-switch on` needs no passphrase and goes through the gateway: its
/// chain has the record with the id of the account, and it switches itself and not through the
/// file.
#[test]
fn e2e_kill_switch_on_goes_through_the_running_gateway_without_a_passphrase() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);

    let (code, stdout, stderr) = run_cli(home, &["kill-switch", "on"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, SWITCHED_BY_THE_GATEWAY, "")
    );
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(st["body"]["kill_switch"]["active"], true, "{st}");
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    let audit = stopped_chain(home);
    let uid = crate::cli_util::process_uid();
    let triggered = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_TRIGGERED")
        .expect("the gateway books the trigger");
    assert_eq!(triggered.subject_id, format!("uid:{uid}"));
    // The command is a process of its own, started by this one, and the record in front of the
    // trigger names both.
    let mut armed = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "KILL_SWITCH_ARMED");
    let who = &armed.next().expect("the record before the trigger").detail;
    assert_eq!(field(who, "uid"), Some(uid.to_string().as_str()), "{who}");
    assert_eq!(field(who, "program"), Some("gateway"), "{who}");
    let parents = field(who, "parents").unwrap_or_default();
    assert_eq!(
        parents.split(',').next(),
        Some(own_name().as_str()),
        "{who}"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_RELOAD"),
        "the gateway switches itself, not through the file"
    );
}

/// If the root file is missing while the gateway runs, `kill-switch on` works all the same, since
/// the way through the gateway does not need it.
#[test]
fn e2e_kill_switch_on_needs_no_key_root_file_while_the_gateway_runs() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    std::fs::remove_file(home.join(crate::cli_util::KEY_ROOT_FILE))
        .expect("fixture: the key root file");

    let (code, stdout, stderr) = run_cli(home, &["kill-switch", "on"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, SWITCHED_BY_THE_GATEWAY, "")
    );
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// If the running gateway does not answer on its socket, here because the socket file is gone,
/// `kill-switch on` takes the way with the passphrase and says so; the gateway reads the state from
/// the file before its next decision.
/// Fixture: the socket file is only moved, so the cell still reaches the gateway at the new place,
/// and it comes back before the stop.
#[test]
fn e2e_kill_switch_on_reaches_a_running_gateway_whose_socket_file_is_gone() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let aside = crate::test_support::tempdir().unwrap();
    let moved = aside.path().join(crate::cli_util::SOCKET_FILE);
    crate::persist::rename(&socket, &moved).expect("fixture: move the socket file aside");

    let (code, stdout, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");

    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let seq = stopped_chain(home)
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "KILL_SWITCH_TRIGGERED")
        .expect("the switch is booked")
        .seq;
    assert_eq!(
        stdout,
        format!("kill_switch: ON (audit seq {seq}, ks_seq 1)\n")
    );
    assert_eq!(stderr.matches(NO_GATEWAY_HINT).count(), 1, "{stderr}");
    let client = crate::test_support::unix_client(&moved, ADMIN_EXCHANGE_DEADLINE);
    let st = crate::test_support::http_exchange(
        &client,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .expect("the gateway answers at the moved socket")
    .json();
    assert_eq!(st["body"]["kill_switch"]["active"], true, "{st}");
    crate::persist::rename(&moved, &socket).expect("fixture: the socket file returns");
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
    assert!(
        stopped_chain(home)
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_RELOAD" && r.reason_code == "FILE_ACTIVATED"),
        "the gateway takes the state from the file"
    );
}

/// If the running gateway cannot record the switch, here because of a pending intent, it blocks
/// everything and stops; `kill-switch on` says so and names what to do for the next start. The
/// chain has the denial with the account.
#[test]
fn e2e_kill_switch_on_that_the_gateway_cannot_record_stops_the_gateway() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    std::fs::write(
        home.join(crate::kill_switch::INTENT_FILE),
        b"{\"op\":\"kill-switch\"}",
    )
    .expect("fixture: an open intent");

    let (code, stdout, stderr) = run_cli(home, &["kill-switch", "on"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: kill-switch trigger: kill-switch not recorded - the gateway blocks \
             everything and stops\nhint:  once it has stopped, run 'gateway kill-switch on' - \
             the passphrase records the kill-switch for its next start\n"
        )
    );
    reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the gateway that could not record the kill-switch",
        )
        .expect("daemon wait");
    let uid = crate::cli_util::process_uid();
    assert!(
        stopped_chain(home).records().iter().any(|r| {
            r.event_kind == "PROXY_REQUEST_DENY"
                && r.action == "kill_switch.trigger"
                && r.subject_id == format!("uid:{uid}")
        }),
        "the chain names the account"
    );
}

/// If something answers on the socket that does not switch, here with a denial, `kill-switch on`
/// ends with exit 1 and names the answer and `gateway stop`. After it has connected it does not
/// take the way with the passphrase, although a valid one is on stdin.
/// Fixture: the other side is a socket of the cell and no gateway; it reads the request up to the
/// end of its head before it answers. If the command did not connect, that would wait for ever, so
/// the cell has a time limit.
#[test]
fn e2e_kill_switch_on_names_a_refusing_answer_and_takes_no_passphrase_way() {
    use std::io::{Read, Write};
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let checked = crate::test_support::checked_home(home);
    let listener =
        std::os::unix::net::UnixListener::bind(crate::cli_util::SocketPath::simple(checked).path())
            .expect("fixture: a socket that answers in place of the gateway");
    let answering = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("fixture: the command connects");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream
                .read_exact(&mut byte)
                .expect("fixture: the head of the request");
            head.push(byte[0]);
        }
        let body = br#"{"status":"denied","reason_code":"AdminDenied","detail":"peer UID does not match daemon UID"}"#;
        write!(
            stream,
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        )
        .expect("fixture: the head of the answer");
        stream
            .write_all(body)
            .expect("fixture: the body of the answer");
        head
    });

    let (code, stdout, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");

    let head = crate::test_support::finished_within(
        answering,
        std::time::Duration::from_secs(30),
        "the socket of the cell",
    );
    assert!(
        head.starts_with(b"POST /admin/kill-switch/trigger HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: kill-switch trigger: peer UID does not match daemon UID\n\
             hint:  the kill-switch is not confirmed - to end all traffic, stop the gateway: \
             'gateway stop'\n"
        )
    );
}

/// With a real daemon `GET /admin/audit/archives` needs no session. It names no archive before the
/// first rotation, and after a rotation over the socket exactly the new one, with the numbers that
/// the fingerprint had before and with the size of the file.
#[test]
fn e2e_audit_archives_names_the_archive_of_a_rotation_over_the_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);
    let list = || {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/admin/audit/archives", &[], b""),
        );
        assert_eq!(
            resp.status,
            200,
            "archives: {}",
            String::from_utf8_lossy(&resp.body)
        );
        resp.json()["body"].clone()
    };
    assert_eq!(list(), serde_json::json!({ "archives": [] }));
    // Fixture trap: opening the session adds a record, so the fingerprint comes after that.
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let fp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/audit/fingerprint", &[], b""),
    )
    .json();
    let records_before = fp["body"]["records"].as_u64().expect("records");
    let last_seq_before = fp["body"]["seq"].as_u64().expect("seq");
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/audit/rotate",
            &[("Authorization", &bearer)],
            b"",
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "rotate: {}",
        String::from_utf8_lossy(&resp.body)
    );
    drop(session);
    let archive = std::path::PathBuf::from(
        resp.json()["body"]["archive"]
            .as_str()
            .expect("archive path"),
    );
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .expect("archive file name")
        .to_string();
    let size = std::fs::metadata(home.join("audit-archive").join(&name))
        .expect("archive metadata")
        .len();

    let body = list();

    let entries = body["archives"].as_array().expect("archives");
    assert_eq!(entries.len(), 1, "{body}");
    let entry = &entries[0];
    assert_eq!(
        (entry["name"].as_str(), entry["state"].as_str()),
        (Some(name.as_str()), Some("valid")),
        "{body}"
    );
    assert_eq!(
        (
            entry["first_seq"].as_u64(),
            entry["last_seq"].as_u64(),
            entry["records"].as_u64(),
            entry["size_bytes"].as_u64()
        ),
        (
            Some(last_seq_before + 1 - records_before),
            Some(last_seq_before),
            Some(records_before),
            Some(size)
        ),
        "{body}"
    );
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// With a REAL daemon, as the GUI does it: confirm a policy, reload, rotate and verify over the
/// socket.
///
/// - Without a session it is a 403. The confirmation names the hash that was shown (`file.hash` in
///   `GET /admin/policy`, the same as from `policy hash`); one that is out of date is a 403
///   `ConfirmRejected`.
/// - After `reload` with the command `/status` shows the new hash with an anchor that matches.
/// - `rotate` archives into `<home>/audit-archive`, and `verify` judges the live chain and the one
///   across the archives.
/// - After the stop the live chain begins with the pivot `AUDIT_ROTATION_MANUAL` with the id of the
///   operator, and the command verifies the whole chain to genesis.
#[test]
fn e2e_admin_confirm_rotate_verify_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "warm-up reload: {stderr}");
    // The hash that a client has shown before the change.
    let stale_hash = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/policy", &[], b""),
    )
    .json()["body"]["file"]["hash"]
        .as_str()
        .expect("file hash")
        .to_string();

    // Another valid policy with another hash.
    let policy_path = home.join(POLICY_FILE);
    let raw = std::fs::read_to_string(&policy_path).expect("policy readable");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("policy is json");
    let limit = &mut doc["capabilities"][0]["limits"]["max_calls_per_minute"];
    assert_eq!(
        *limit, 60,
        "fixture: init sets the call limit of cap_bind to 60"
    );
    *limit = serde_json::json!(61);
    std::fs::write(
        &policy_path,
        serde_json::to_string_pretty(&doc).expect("serialize"),
    )
    .expect("policy writable");
    let (code, _, stderr) = run_cli(home, &["policy", "validate"], "");
    assert_eq!(
        code, 0,
        "fixture: the modified policy must stay schema-valid: {stderr}"
    );
    let (code, hash_out, stderr) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("utf-8 path")],
        "",
    );
    assert_eq!(code, 0, "policy hash: {stderr}");
    let file_hash = hash_out
        .trim()
        .strip_prefix("policy_hash: ")
        .unwrap_or_else(|| panic!("policy hash stdout: {hash_out:?}"))
        .to_string();
    let shown = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/policy", &[], b""),
    )
    .json();
    assert_eq!(shown["body"]["file"]["hash"], file_hash.as_str(), "{shown}");
    assert_ne!(stale_hash, file_hash, "fixture: the edit changes the hash");
    let stale_body = format!(r#"{{"policy_hash":"{stale_hash}"}}"#);
    let shown_body = format!(r#"{{"policy_hash":"{file_hash}"}}"#);

    // Without a session.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/confirm",
            &[],
            shown_body.as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");

    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];
    // A hash that is out of date anchors nothing.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/confirm",
            &auth,
            stale_body.as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "ConfirmRejected");
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/confirm",
            &auth,
            shown_body.as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["confirm"], "anchored", "{v}");
    assert_eq!(v["body"]["policy_hash"], file_hash.as_str(), "{v}");

    // The command makes the policy active.
    let (code, stdout, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload: {stderr}");
    assert_eq!(stdout, POLICY_RELOADED);
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(st["body"]["policy"]["hash"], file_hash.as_str(), "{st}");
    assert_eq!(st["body"]["policy"]["anchor_matches"], true, "{st}");
    assert_eq!(st["body"]["policy"]["generation"], 1, "{st}");

    // The number of records and the last seq BEFORE the rotation come from ANOTHER route and are
    // compared with the answer of the rotation.
    let fp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/audit/fingerprint", &[], b""),
    )
    .json();
    let records_before = fp["body"]["records"].as_u64().expect("records");
    let last_seq_before = fp["body"]["seq"].as_u64().expect("seq");
    assert!(records_before >= 1, "fixture: the chain is not empty: {fp}");

    // The rotation over the socket.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("POST", "/admin/audit/rotate", &auth, b""),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let r = resp.json();
    let archive = std::path::PathBuf::from(r["body"]["archive"].as_str().expect("archive path"));
    let archive_name = archive.file_name().expect("archive file name");
    assert!(
        home.join("audit-archive").join(archive_name).is_file(),
        "the archive is under <home>/audit-archive: {r}"
    );
    assert_eq!(
        r["body"]["records_archived"].as_u64().expect("count"),
        records_before,
        "the rotation archives EXACTLY the chain that the fingerprint counted: {r}"
    );
    let pivot_seq = r["body"]["pivot_seq"].as_u64().expect("pivot seq");
    assert_eq!(
        pivot_seq,
        last_seq_before + 1,
        "the pivot continues seq monotonically: {r}"
    );

    // The verdict over the socket, about the whole chain and about the live one.
    for (body, want_archives) in [
        (&br#"{"with_archives":true}"#[..], Some(1)),
        (&br#"{"with_archives":false}"#[..], None),
    ] {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request("POST", "/admin/audit/verify", &auth, body),
        );
        assert_eq!(
            resp.status,
            200,
            "body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["body"]["verdict"], "valid", "{v}");
        if let Some(n) = want_archives {
            assert_eq!(v["body"]["archives_verified"], n, "{v}");
        }
    }

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The live chain begins with the pivot of the operator, and the command verifies the whole
    // chain to genesis.
    let audit = stopped_chain(home);
    let pivot = &audit.records()[0];
    assert_eq!(pivot.event_kind, "AUDIT_ROTATION_PIVOT");
    assert_eq!(pivot.reason_code, "AUDIT_ROTATION_MANUAL");
    assert_eq!(pivot.seq, pivot_seq);
    let uid = unsafe { libc::getuid() };
    assert_eq!(pivot.subject_id, format!("uid:{uid}"));
    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "verify", "--with-archives"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "audit verify --with-archives: {stderr}");
    let last_seq = audit.records().last().expect("the live chain").seq;
    assert_eq!(
        stdout,
        format!(
            "audit: full chain valid to genesis across 1 archive(s) + live ({} records total, \
             last seq={last_seq}) + HMAC verified\n",
            last_seq + 1
        )
    );
}

/// Waits until the daemon has no session any more (`GET /status`).
fn wait_until_no_session(home: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let status = admin_exchange(
            home,
            &crate::test_support::http_request("GET", "/status", &[], b""),
        );
        if status.json()["body"]["session"]["unlocked"] == false {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lease ends after its stream closes"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// A passphrase and a recovery key that were replaced over the routes of a running daemon count at
/// once and after a restart. The old passphrase opens neither a session nor a start, and the new
/// one both; the new recovery key opens `key_root.bin` and the old one does not; the chain verifies
/// with the new passphrase and has both events. No passphrase and no key is in the output of the
/// daemon or in the chain.
///
/// Fixture: the new passphrase has the greatest length, 4096 bytes, so if a route cut it off, the
/// whole one would not open the home at the start.
#[test]
fn e2e_passphrase_and_recovery_key_replaced_over_the_routes_hold_now_and_after_a_restart() {
    const OLD: &str = "test-passphrase-ok";
    const NEW_START: &str = "My old cat likes to eat blue tomatoes ";
    const NEW_KEY: &str = "000099-000110-000121-000132-000143-000154-000165-000176";
    let new = format!("{NEW_START}{}", "x".repeat(4096 - NEW_START.len()));
    let new = new.as_str();
    let old_key = crate::cli::test_helpers::TEST_RECOVERY_KEY;
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");

    let (daemon, stdout_r, stderr_r) = spawn_daemon_capturing_output(home);
    let reaper = daemon.reaper();
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let change = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/passphrase/change",
            &[("Authorization", &bearer)],
            format!(r#"{{"passphrase":"{OLD}","new_passphrase":"{new}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        change.status,
        200,
        "passphrase change: {}",
        String::from_utf8_lossy(&change.body)
    );
    let replace = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/recovery-key/replace",
            &[("Authorization", &bearer)],
            format!(r#"{{"passphrase":"{new}","recovery_key":"{NEW_KEY}"}}"#).as_bytes(),
        ),
    );
    assert_eq!(
        replace.status,
        200,
        "recovery key replace: {}",
        String::from_utf8_lossy(&replace.body)
    );
    drop(session);
    let (old_try, head) = unlock_daemon(home, OLD);
    assert_eq!(
        head.status, 403,
        "the old passphrase opens no session: {head:?}"
    );
    drop(old_try);
    wait_until_no_session(home);
    let (new_session, head) = unlock_daemon(home, new);
    assert_eq!(
        head.status, 101,
        "the new passphrase opens the session: {head:?}"
    );
    drop(new_session);

    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "{status:?}");
    let daemon_stdout = stdout_r.join().expect("stdout reader joins");
    let daemon_stderr = stderr_r.join().expect("stderr reader joins");

    let (code, _, stderr) = run_cli(home, &["start"], &format!("{OLD}\n"));
    assert_eq!(code, 1, "the old passphrase starts nothing: {stderr}");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    let (_restarted, restarted) = start_daemon_fed(home, format!("{new}\n").as_bytes(), |_| {});
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop after the restart: {stderr}");
    let status = restarted
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the restarted daemon",
        )
        .expect("daemon wait");
    assert!(
        status.success(),
        "the restarted daemon ends in order: {status:?}"
    );

    let (code, stdout, stderr) = run_cli(home, &["recovery-key", "check"], &format!("{NEW_KEY}\n"));
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "the recovery key opens key_root.bin\n", "")
    );
    let (code, stdout, stderr) = run_cli(home, &["recovery-key", "check"], &format!("{old_key}\n"));
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: key_root.bin does not open with this recovery key\n"
        )
    );
    let key = derive_test_hmac_key(home, new.as_bytes());
    let chain = crate::audit::KeyedChain::load_without_tail_anchor(&home.join(AUDIT_FILE), &key)
        .expect("the chain verifies with the key the new passphrase opens");
    let changes: Vec<[&str; 3]> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind == "PASSPHRASE_CHANGED" || r.event_kind == "RECOVERY_KEY_REPLACED")
        .map(|r| {
            [
                r.event_kind.as_str(),
                r.action.as_str(),
                r.reason_code.as_str(),
            ]
        })
        .collect();
    assert_eq!(
        changes,
        [
            ["PASSPHRASE_CHANGED", "passphrase", "SESSION_UPDATE"],
            ["RECOVERY_KEY_REPLACED", "recovery-key", "SESSION_UPDATE"],
        ]
    );
    let raw = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("the audit file reads");
    for secret in [OLD, NEW_START, NEW_KEY, old_key] {
        assert!(
            !daemon_stdout.contains(secret),
            "{secret}: the daemon's stdout"
        );
        assert!(
            !daemon_stderr.contains(secret),
            "{secret}: the daemon's stderr"
        );
        assert!(!raw.contains(secret), "{secret}: the audit file");
    }
}
