//! From the bind to the stop, in the test process: bind, target of the socket, reloader, output,
//! PID file and door save the chain before a failure ends the start; I11 installs the signals; RT2
//! records the stop with its reason and its drain, saves before every line and returns only after
//! that.
//! Included via `#[path]` in `cli_tests.rs` (`mod boot_runtime`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;
use crate::proxy::DrainEnd;

/// If the bind succeeds, `bind_and_persist` saves the records that it appended before it returns
/// the listener, without a message; the bind runs under the id `uid:<UID>` of the process.
#[test]
fn bind_and_persist_binds_as_the_process_uid_and_saves_the_records_of_the_bind() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut subject_of_the_bind = String::new();
    let mut lines: Vec<String> = Vec::new();

    let result = bind_and_persist(
        "bind",
        |subject, audit| {
            subject_of_the_bind = subject.to_string();
            append_boot_started(audit);
            Ok(())
        },
        &|_, _| None,
        &mut audit,
        &path,
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result, Ok(()));
    assert!(lines.is_empty(), "no line on the way through: {lines:?}");
    // SAFETY: getuid(2) takes no arguments, writes no memory and cannot fail.
    let process_subject = format!("uid:{}", unsafe { libc::getuid() });
    assert_eq!(
        subject_of_the_bind, process_subject,
        "the bind runs under the uid of the process"
    );
    let saved =
        AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY)).expect("the saved chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_STARTED"],
        "the records of the bind are on disk before the start goes on"
    );
}

/// If the records of the bind cannot be saved, the start ends with exit 1, one line names the
/// failed save, and the listener is dropped.
///
/// ⛔ FIXTURE TRAP: the path is below a plain FILE, so the lock fails already, whether directories
/// would be created or not.
#[test]
fn bind_and_persist_drops_the_listener_and_ends_with_exit_1_when_the_save_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let listener = std::sync::Arc::new(());
    let handed_out = std::sync::Arc::clone(&listener);
    let mut lines: Vec<String> = Vec::new();

    let result = bind_and_persist(
        "bind",
        move |_, _| Ok(handed_out),
        &|_, _| None,
        &mut audit,
        &blocker.join(AUDIT_FILE),
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [format!(
            "error: audit lock for boot persist: {}",
            lock_refusal(libc::ENOTDIR)
        )]
    );
    assert_eq!(
        std::sync::Arc::strong_count(&listener),
        1,
        "the listener falls with the refused start"
    );
}

/// If the bind and the save both fail, the start ends with exit 1; the lines name the error of the
/// bind, right below it what helps for the subject and this error, and then the lost trace.
///
/// ⛔ FIXTURE TRAP: the path is below a plain FILE, so the lock fails already, whether directories
/// would be created or not.
#[test]
fn bind_and_persist_ends_with_exit_1_when_the_bind_and_the_save_both_fail() {
    let dir = crate::test_support::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut lines: Vec<String> = Vec::new();

    let result: Result<(), i32> = bind_and_persist(
        "door",
        |_, _| {
            Err(crate::listener::ListenerError::IoError(
                "fixture".to_string(),
            ))
        },
        &|subject, error| Some(format!("for {subject}: {error}")),
        &mut audit,
        &blocker.join(AUDIT_FILE),
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [
            "error: door: io error: fixture".to_string(),
            format!(
                "hint:  for {}: io error: fixture",
                crate::cli_provider::operator_id()
            ),
            lost_boot_save()
        ]
    );
}

/// Only a denial by the rules gets a remedy: the account to replace if they are for another one,
/// otherwise to correct them. An error at the directory, an I/O error, a port in use and an error of
/// the chain get none, even beside rules of another account.
#[test]
fn only_a_denied_bind_gets_a_remedy() {
    use crate::listener::ListenerError as E;
    let own = "uid:1000";
    let rules = |account: &str| {
        let mut policy = crate::policy_schema::Policy::parse(&confirm_policy_json(|_| {}))
            .expect("fixture: the policy loads");
        for subject in &mut policy.subjects {
            subject.id = account.to_owned();
        }
        for binding in &mut policy.bindings {
            binding.subject_id = account.to_owned();
        }
        policy
    };
    let denied = E::Denied("X".to_owned());
    assert_eq!(
        denied_remedy(&rules("uid:1001"), own, &denied),
        Some(
            "the rules are for another account - replace uid:1001 with uid:1000 everywhere in \
             policy.json, then run 'gateway policy confirm'"
                .to_owned()
        )
    );
    assert_eq!(
        denied_remedy(&rules(own), own, &denied).as_deref(),
        Some(test_helpers::CORRECT_POLICY)
    );
    let port = std::num::NonZeroU16::new(3128).expect("fixture: a port");
    for error in [
        E::PermissionDenied("x".to_owned()),
        E::IoError("x".to_owned()),
        E::PortInUse(port),
        E::Audit(crate::audit::AuditError::SequenceExhausted),
    ] {
        assert_eq!(
            denied_remedy(&rules("uid:1001"), own, &error),
            None,
            "{error}"
        );
    }
}

/// If the bind fails and the save succeeds, the start ends with exit 1: exactly one line names the
/// error of the bind, sanitized, and none the save; what the bind has recorded is on the disk.
///
/// ⛔ FIXTURE TRAP: the text of the error contains a control character (ESC); without it the line
/// would look the same with and without sanitizing.
#[test]
fn bind_and_persist_names_the_failed_bind_once_and_saves_what_the_bind_booked() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mut lines: Vec<String> = Vec::new();

    let result: Result<(), i32> = bind_and_persist(
        "bind",
        |_, audit| {
            append_boot_started(audit);
            Err(crate::listener::ListenerError::IoError(
                "fixture\u{1b}[2J".to_string(),
            ))
        },
        &|_, _| None,
        &mut audit,
        &path,
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result, Err(1));
    assert!(
        lines.iter().all(|line| !line.contains('\u{1b}')),
        "no raw control byte reaches the printer: {lines:?}"
    );
    assert_eq!(
        lines,
        [format!(
            "error: bind: {}",
            crate::sanitize::sanitize_cli_echo("io error: fixture\u{1b}[2J")
        )],
        "exactly the bind error, and no line about the save"
    );
    let saved =
        AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY)).expect("the saved chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_STARTED"],
        "what the bind booked is on disk"
    );
}

/// The message for a lock file that the system refuses to open with `errno`.
fn lock_refusal(errno: i32) -> String {
    format!(
        "I/O error: cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(errno)
    )
}

/// The line that names the lost trace of the start if the lock of the audit file fails already
/// (`persist_boot_audit`, [`unsaveable_audit_path`]).
fn lost_boot_save() -> String {
    format!(
        "CRITICAL: error exit: audit lock for boot persist: {}",
        lock_refusal(libc::ENOTDIR)
    )
}

/// The two lines of `save_chain_before_exit` for a path below a plain FILE: the lock that failed,
/// then the lost trace.
fn lost_exit_save() -> [String; 2] {
    [
        format!("{LOCK_WARNING}{}", lock_refusal(libc::ENOTDIR)),
        format!(
            "{LOST_EXIT_SAVE}audit chain not written: I/O error: {}",
            std::io::Error::from_raw_os_error(libc::ENOTDIR)
        ),
    ]
}

/// Asserts the lines of a start that ended: the reason `expected` and, only if the chain could not
/// be saved, the lost trace. If it was saved, the file `path` has the records `kinds`.
#[track_caller]
fn assert_refusal_and_save(
    lines: &[String],
    expected: &str,
    saves: bool,
    path: &Path,
    kinds: &[&str],
) {
    if saves {
        assert_eq!(lines, [expected]);
        assert_eq!(saved_kinds(path), kinds);
    } else {
        assert_eq!(lines, [expected, lost_boot_save().as_str()]);
    }
}

/// A path below a plain FILE, at which the lock of the audit file fails already, whether
/// directories would be created or not.
fn unsaveable_audit_path(dir: &Path) -> PathBuf {
    let blocker = dir.join("blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    blocker.join(AUDIT_FILE)
}

/// The name of the primary group of the process, which can surely be resolved.
fn own_group_name() -> String {
    // SAFETY: getgid(2) takes no arguments and cannot fail.
    let gid = unsafe { libc::getgid() };
    // SAFETY: `libc::group` consists of raw pointers and a gid_t, so all zeros are a valid value;
    // getgrgid_r fills the struct before it is read.
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 8192];
    let mut found: *mut libc::group = std::ptr::null_mut();
    // SAFETY: `group` and `buf` are local, the length of `buf` is passed, the call sets `found`,
    // and the return value is checked.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut group,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut found,
        )
    };
    assert!(
        rc == 0 && !found.is_null(),
        "fixture: the primary group of the process has a name (rc {rc})"
    );
    // SAFETY: after a success `gr_name` points to a text in `buf` that ends with NUL, and `buf`
    // lives until here.
    unsafe { std::ffi::CStr::from_ptr(group.gr_name) }
        .to_str()
        .expect("fixture: utf-8 group name")
        .to_string()
}

/// Runs `resolve_bind_target` once with a chain that can be saved and once with one that cannot,
/// and asserts exit 1 and the lines of each run: the line `expected`, and only in the second run
/// the lost trace after it; in the first run the chain is on the disk.
fn assert_resolve_bind_target_refuses(state_dir: &Path, group: &str, expected: &str) {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let config = crate::config::GatewayConfig {
        socket_group: Some(group.to_string()),
        door_port: None,
        providers: vec![],
    };
    let saveable = dir.path().join(AUDIT_FILE);
    for (path, saves) in [
        (saveable.clone(), true),
        (unsaveable_audit_path(dir.path()), false),
    ] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_boot_started(&mut audit);
        let mut lines: Vec<String> = Vec::new();
        let home = crate::cli_util::AbsolutePath::new(state_dir, "fixture state dir")
            .expect("fixture: the state dir is absolute");
        let result = resolve_bind_target(home, &config, &mut audit, &path, &mut |line: &str| {
            lines.push(line.to_string())
        });
        assert_eq!(result.err(), Some(1));
        assert_refusal_and_save(&lines, expected, saves, &saveable, &["GATEWAY_STARTED"]);
    }
}

/// A group for the socket that cannot be resolved ends the start: the line names the reason, and
/// the chain is saved.
#[test]
fn resolve_bind_target_reports_an_unresolvable_group() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    assert_resolve_bind_target_refuses(
        dir.path(),
        "bad\0name",
        "error: socket_group: permission denied: socket group name contains NUL",
    );
}

/// A home without a name (`/`) has no hardened directory for the socket.
#[test]
fn resolve_bind_target_reports_an_underivable_socket_dir() {
    assert_resolve_bind_target_refuses(
        Path::new("/"),
        &own_group_name(),
        "error: hardened socket dir not derivable from the home path (the path has no name)",
    );
}

/// If the hardened directory for the socket cannot be examined, the start ends.
/// ⛔ FIXTURE TRAP: the home is below a plain FILE, so the check of the directory fails already
/// (ENOTDIR) and not only its creation.
#[test]
fn resolve_bind_target_reports_an_unusable_socket_dir() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let blocker = dir.path().join("home-blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    let home = blocker.join("home");
    let sock_dir = blocker.join("home.sock.d");
    let shown = sock_dir.to_str().expect("fixture: utf-8 path");
    assert!(
        shown.bytes().all(|b| (0x20..=0x7e).contains(&b)),
        "fixture: a printable path passes the filters unchanged: {shown}"
    );
    assert_resolve_bind_target_refuses(
        &home,
        &own_group_name(),
        &format!(
            "error: socket dir: io error: cannot inspect socket dir: {} (path: {shown})",
            std::io::Error::from_raw_os_error(libc::ENOTDIR)
        ),
    );
}

/// If the number of the kill switch cannot be read from the chain, no reloader is built: the line
/// names the reason, and the chain is saved; if it cannot be saved, a second line names the loss.
#[test]
fn build_ks_reloader_reports_an_unreadable_anchor_and_a_lost_save() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let chain = || {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_boot_started(&mut audit);
        audit
            .append(&AuditEvent {
                event_kind: EventKind::KillSwitchTriggered,
                policy_hash: "ph1",
                subject_id: "op",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "ks_seq=not_a_number",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: append the corrupt anchor");
        audit
    };
    let cause = crate::kill_switch::last_kill_switch_seq(&chain())
        .expect_err("fixture: the anchor is unreadable");
    let expected = format!(
        "error: kill-switch seq from audit (reloader): {}",
        crate::sanitize::sanitize_cli_echo(&cause.to_string())
    );
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let saveable = dir.path().join(AUDIT_FILE);
    for (path, saves) in [
        (saveable.clone(), true),
        (unsaveable_audit_path(dir.path()), false),
    ] {
        let mut audit = chain();
        let mut lines: Vec<String> = Vec::new();
        let result = build_ks_reloader(
            dir.path(),
            key,
            &KillSwitch::new(),
            &mut audit,
            &path,
            &mut |line: &str| lines.push(line.to_string()),
        );
        assert_eq!(result.err(), Some(1));
        assert_refusal_and_save(
            &lines,
            &expected,
            saves,
            &saveable,
            &["GATEWAY_STARTED", "KILL_SWITCH_TRIGGERED"],
        );
    }
}

/// If the thread of the output starts, `start_output_fail_closed` returns the output, without a
/// line and without a save.
#[test]
fn start_output_fail_closed_hands_back_the_output_without_a_line() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let output = quiet_output();
    let handed = std::sync::Arc::clone(&output);
    let mut lines: Vec<String> = Vec::new();
    let result =
        start_output_fail_closed(move || Ok(handed), &mut audit, &path, &mut |line: &str| {
            lines.push(line.to_string())
        });
    let started = result.expect("the output starts");
    assert!(
        std::sync::Arc::ptr_eq(&started, &output),
        "the started output is handed back"
    );
    assert!(lines.is_empty(), "no line on the way through: {lines:?}");
    assert!(!path.exists(), "no save on the way through");
}

/// If the thread of the output does not start, the start ends with exit 1: one line names the
/// reason, sanitized; the chain is saved, and if it cannot be saved, a second line names the loss.
///
/// ⛔ FIXTURE TRAP: the text of the error contains a control character (ESC); without it the line
/// would look the same with and without sanitizing.
#[test]
fn start_output_fail_closed_ends_with_exit_1_when_the_output_does_not_start() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let expected = format!(
        "error: output thread: {}",
        crate::sanitize::sanitize_cli_echo("fixture\u{1b}[2J")
    );
    let saveable = dir.path().join(AUDIT_FILE);
    for (path, saves) in [
        (saveable.clone(), true),
        (unsaveable_audit_path(dir.path()), false),
    ] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_boot_started(&mut audit);
        let mut lines: Vec<String> = Vec::new();
        let result = start_output_fail_closed(
            || Err(std::io::Error::other("fixture\u{1b}[2J")),
            &mut audit,
            &path,
            &mut |line: &str| lines.push(line.to_string()),
        );
        assert_eq!(result.err(), Some(1));
        assert!(
            lines.iter().all(|line| !line.contains('\u{1b}')),
            "no raw control byte reaches the printer: {lines:?}"
        );
        assert_refusal_and_save(&lines, &expected, saves, &saveable, &["GATEWAY_STARTED"]);
    }
}

/// If the PID file fails, the start ends with exit 1: one line names the reason, and the chain in
/// the state is saved. If the lock and the save fail there, two more lines name both, in this
/// order.
///
/// ⛔ FIXTURE TRAP: the PID file exists already, and `write_pid_file` creates it exclusively
/// (O_EXCL).
#[test]
fn write_pid_file_fail_closed_reports_the_pid_file_and_the_save() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    crate::cli_provider::write_pid_file(dir.path()).expect("fixture: the pid file exists");
    let saved_dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let blocker = saved_dir.path().join("state-blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    for (state_dir, saves) in [(saved_dir.path().to_path_buf(), true), (blocker, false)] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_boot_started(&mut audit);
        let state = door_start_state(&state_dir, audit, crate::report::Sink::Direct);
        let mut lines: Vec<String> = Vec::new();
        let result = write_pid_file_fail_closed(dir.path(), &state, &mut |line: &str| {
            lines.push(line.to_string())
        });
        assert_eq!(result.map(drop), Err(1));
        let refused = format!(
            "error: pid file: open: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EEXIST),
            dir.path().join(crate::cli_util::PID_FILE).display()
        );
        if saves {
            assert_eq!(lines, [refused]);
            assert_eq!(
                saved_kinds(&state_dir.join(AUDIT_FILE)),
                ["GATEWAY_STARTED"]
            );
        } else {
            let [lock, save] = lost_exit_save();
            assert_eq!(lines, [refused, lock, save]);
        }
    }
}

/// If the thread of the door does not start and the chain cannot be saved, two lines after the
/// reason name the lock that failed and the lost trace; the PID file is gone all the same.
#[test]
fn start_door_fail_closed_reports_a_lost_save_after_the_door() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    crate::cli_provider::write_pid_file(dir.path()).expect("fixture: the pid file of the start");
    let blocker = dir.path().join("state-blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(&blocker, audit, crate::report::Sink::Direct);
    let mut lines: Vec<String> = Vec::new();
    let result = start_door_fail_closed(
        dir.path(),
        crate::listener::DoorListener::bound_for_test(),
        &state,
        |_, _| Err(std::io::Error::other("fixture")),
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result.err(), Some(1));
    let [lock, save] = lost_exit_save();
    assert_eq!(
        lines,
        ["error: door thread: fixture".to_string(), lock, save]
    );
    assert!(
        !dir.path().join(crate::cli_util::PID_FILE).exists(),
        "the pid file is gone"
    );
}

/// `persist_boot_audit` saves the chain of the start under its own lock: the chain is in held mode
/// there, so the merge does not take the lock again. It runs in a thread with a time limit, since
/// taking the lock again would hang and not fail.
#[test]
fn persist_boot_audit_saves_without_taking_its_lock_again() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let saved_to = path.clone();
    let worker = std::thread::spawn(move || {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_boot_started(&mut audit);
        persist_boot_audit(&mut audit, &saved_to).is_ok()
    });
    let saved = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(60),
        "persist_boot_audit",
    );
    assert!(saved, "the boot chain is saved");
    assert_eq!(saved_kinds(&path), ["GATEWAY_STARTED"]);
}

/// `save_chain_before_exit` saves the chain in the state under its own lock in held mode, without a
/// line. It runs in a thread with a time limit, since taking the lock again would hang and not
/// fail.
#[test]
fn save_chain_before_exit_saves_without_taking_its_lock_again() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    let worker = std::thread::spawn(move || {
        let mut lines: Vec<String> = Vec::new();
        save_chain_before_exit(&state, &mut |line: &str| lines.push(line.to_string()));
        lines
    });
    let lines = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(60),
        "save_chain_before_exit",
    );
    assert!(
        lines.is_empty(),
        "no line about a save that succeeded: {lines:?}"
    );
    assert_eq!(
        saved_kinds(&dir.path().join(AUDIT_FILE)),
        ["GATEWAY_STARTED"]
    );
}

/// If the lock fails, `save_chain_before_exit` saves the chain all the same, without the lock, and
/// names only the lock that failed.
/// ⛔ FIXTURE TRAP: a DIRECTORY is in the place of the lock file, so the lock fails when it is
/// opened, and the save itself succeeds.
#[test]
fn save_chain_before_exit_saves_without_the_lock_when_the_lock_fails() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    std::fs::create_dir(path.with_extension("json.lock"))
        .expect("fixture: a directory where the lock file goes");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    let mut lines: Vec<String> = Vec::new();
    save_chain_before_exit(&state, &mut |line: &str| lines.push(line.to_string()));
    assert_eq!(
        lines,
        [format!("{LOCK_WARNING}{}", lock_refusal(libc::EISDIR))]
    );
    assert_eq!(saved_kinds(&path), ["GATEWAY_STARTED"]);
}

/// If the lock fails and the directory cannot be synced after the save without the lock,
/// `save_chain_before_exit` names the unfinished save after the lock that failed; the chain is in
/// the file.
/// ⛔ FIXTURE TRAP: a DIRECTORY is in the place of the lock file, so the lock fails when it is
/// opened, and the save without the lock writes.
#[test]
fn save_chain_before_exit_names_an_unfinished_save_without_the_lock() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    std::fs::create_dir(path.with_extension("json.lock"))
        .expect("fixture: a directory where the lock file goes");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    let mut lines: Vec<String> = Vec::new();
    crate::test_support::with_unsyncable_dir(dir.path(), || {
        save_chain_before_exit(&state, &mut |line: &str| lines.push(line.to_string()))
    });
    assert_eq!(
        lines,
        [
            format!("{LOCK_WARNING}{}", lock_refusal(libc::EISDIR)),
            unsynced_save_line("CRITICAL: error exit"),
        ]
    );
    assert_eq!(
        saved_kinds(&path),
        ["GATEWAY_STARTED"],
        "the chain is in the file"
    );
}

/// If the signal handler cannot be installed, the start ends with exit 1: one line names the
/// reason, sanitized; the chain is saved, and if it cannot be saved, a second line names the loss.
///
/// ⛔ FIXTURE TRAP: the text of the error contains a control character (ESC); without it the line
/// would look the same with and without sanitizing.
#[test]
fn boot_i11_signals_reports_a_failed_handler_install_and_a_lost_save() {
    fn refusing(_: std::sync::Arc<crate::proxy::ShutdownFlag>) -> Result<(), std::io::Error> {
        Err(std::io::Error::other("fixture\u{1b}[2J"))
    }
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let expected = format!(
        "error: signal handler setup failed: {}",
        crate::sanitize::sanitize_cli_echo("fixture\u{1b}[2J")
    );
    let saveable = dir.path().join(AUDIT_FILE);
    for (path, saves) in [
        (saveable.clone(), true),
        (unsaveable_audit_path(dir.path()), false),
    ] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let mark = audit.mark();
        append_boot_started(&mut audit);
        let mut lines: Vec<String> = Vec::new();
        let result = boot_i11_signals(&mut audit, &path, mark, refusing, &mut |line: &str| {
            lines.push(line.to_string())
        });
        assert_eq!(result.err(), Some(1));
        assert!(
            lines.iter().all(|line| !line.contains('\u{1b}')),
            "no raw control byte reaches the printer: {lines:?}"
        );
        assert_refusal_and_save(&lines, &expected, saves, &saveable, &["GATEWAY_STARTED"]);
    }
}

/// With the handler installed, I11 saves the chain of the start and returns the shutdown flag
/// unset, without a line. If the save fails, the start ends with exit 1, and one line names the
/// reason.
#[test]
fn boot_i11_signals_saves_the_chain_after_the_install() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let saveable = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mark = audit.mark();
    append_boot_started(&mut audit);
    let mut lines: Vec<String> = Vec::new();
    let shutdown = boot_i11_signals(
        &mut audit,
        &saveable,
        mark,
        no_signal_handler,
        &mut |line: &str| lines.push(line.to_string()),
    )
    .expect("the start goes on");
    assert!(!shutdown.is_triggered(), "the flag leaves I11 unset");
    assert!(lines.is_empty(), "no line on the way through: {lines:?}");
    assert_eq!(saved_kinds(&saveable), ["GATEWAY_STARTED"]);

    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mark = audit.mark();
    append_boot_started(&mut audit);
    let mut lines: Vec<String> = Vec::new();
    let result = boot_i11_signals(
        &mut audit,
        &unsaveable_audit_path(dir.path()),
        mark,
        no_signal_handler,
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result.err(), Some(1));
    assert_eq!(
        lines,
        [format!(
            "error: audit lock for boot persist: {}",
            lock_refusal(libc::ENOTDIR)
        )]
    );
}

/// If the signal handler cannot be installed and the save after that refuses the activation, since
/// a foreign anchor for another policy has overtaken it, the start is rejected as without the error
/// of the handler: after the reason of the failure one line names the overtaken policy, the records
/// of the start are dropped, and the rejection is recorded.
#[test]
fn boot_i11_signals_refuses_an_overtaken_activation_after_a_failed_install() {
    fn refusing(_: std::sync::Arc<crate::proxy::ShutdownFlag>) -> Result<(), std::io::Error> {
        Err(std::io::Error::other("fixture"))
    }
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut audit, "uid:9999")
        .expect("fixture: the policy confirmed before the start");
    audit.save_to_file(&path).expect("fixture: save");
    let mark = audit.mark();
    append_boot_started(&mut audit);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut audit, "system")
        .expect("fixture: the activation of the start");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &TEST_CHAIN_KEY)
        .expect("fixture: load the foreign chain");
    crate::cli_util::anchor_policy(
        &policy_confirmed_in_the_start_window(),
        &mut foreign,
        "uid:9998",
    )
    .expect("fixture: the other confirmation");
    foreign
        .save_to_file(&path)
        .expect("fixture: save the other confirmation");

    let mut lines: Vec<String> = Vec::new();
    let result = boot_i11_signals(&mut audit, &path, mark, refusing, &mut |line: &str| {
        lines.push(line.to_string())
    });

    assert_eq!(result.err(), Some(1));
    assert_eq!(
        lines,
        [
            "error: signal handler setup failed: fixture",
            "error: policy changed during start - start again",
        ]
    );
    assert_overtaken_start_booked(&path, &audit);
}

/// A `ProxyState` for the cells of `start_door_fail_closed`, of the PID file and of RT2: the chain
/// `audit` with its file in `dir`, the sink `output`, the offline policy, and fixtures without
/// effect for the kill switch and the administration.
fn door_start_state(
    dir: &Path,
    audit: KeyedChain,
    output: crate::report::Sink,
) -> std::sync::Arc<crate::proxy::ProxyState> {
    let policy = crate::policy_schema::Policy::parse_checked(test_offline_policy())
        .expect("fixture: the offline policy passes the boundary");
    std::sync::Arc::new(crate::proxy::ProxyState {
        active: crate::proxy::ActiveSlot::new(crate::proxy::ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                crate::config::GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![],
                },
                policy,
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: crate::secret_store::FileSecretStore::new(dir),
        store_key: crate::secret_store::tests::test_key(),
        audit: std::sync::Mutex::new(audit),
        audit_path: dir.join(AUDIT_FILE),
        ks_reloader: crate::proxy::KillSwitchReloader::inert_for_test(),
        admin: crate::proxy::AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(crate::proxy::ShutdownFlag::new()),
        output,
        connections: crate::caller::Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    })
}

/// If the thread of the door starts, `start_door_fail_closed` returns the door, without a line and
/// without a save, and the PID file stays.
#[test]
fn start_door_fail_closed_hands_back_the_door_and_leaves_the_pid_file() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    crate::cli_provider::write_pid_file(dir.path()).expect("fixture: the pid file of the start");
    let mut lines: Vec<String> = Vec::new();

    let run = start_door_fail_closed(
        dir.path(),
        crate::listener::DoorListener::bound_for_test(),
        &state,
        |listener, state| {
            let accounts = crate::door::DoorAccounts::Only(crate::cli_util::process_uid());
            crate::door::DoorRun::start(listener, state, accounts)
        },
        &mut |line: &str| lines.push(line.to_string()),
    )
    .expect("the door starts");
    // ⛔ FIXTURE TRAP: the door ends before the asserts, or its thread would go on in the test
    // process after a red one. Only the shutdown flag ends it, and `finish` just waits for that, as
    // RT2 does after the accept loop of the socket. `finish` runs with a time limit, so a stop that
    // does not work ends red and does not hang.
    state.shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done_tx.send(run.finish()).expect("the cell waits");
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("HANG: the door did not finish within 5 s");
    assert!(lines.is_empty(), "no line on the way through: {lines:?}");
    assert!(!path.exists(), "no save on the way through");
    assert!(
        dir.path().join(crate::cli_util::PID_FILE).exists(),
        "the pid file stays"
    );
}

/// If the thread of the door does not start, the start ends with exit 1: one line names the reason,
/// sanitized; the chain in the state is on the disk, and the PID file is gone.
///
/// ⛔ FIXTURE TRAP: the text of the error contains a control character (ESC); without it the line
/// would look the same with and without sanitizing.
#[test]
fn start_door_fail_closed_ends_with_exit_1_when_the_door_thread_does_not_start() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    crate::cli_provider::write_pid_file(dir.path()).expect("fixture: the pid file of the start");
    let mut lines: Vec<String> = Vec::new();

    let result = start_door_fail_closed(
        dir.path(),
        crate::listener::DoorListener::bound_for_test(),
        &state,
        |_, _| Err(std::io::Error::other("fixture\u{1b}[2J")),
        &mut |line: &str| lines.push(line.to_string()),
    );
    assert_eq!(result.err(), Some(1));
    assert!(
        lines.iter().all(|line| !line.contains('\u{1b}')),
        "no raw control byte reaches the printer: {lines:?}"
    );
    assert_eq!(
        lines,
        [format!(
            "error: door thread: {}",
            crate::sanitize::sanitize_cli_echo("fixture\u{1b}[2J")
        )]
    );
    let saved =
        AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY)).expect("the saved chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_STARTED"],
        "the chain of the state is on disk"
    );
    assert!(
        !dir.path().join(crate::cli_util::PID_FILE).exists(),
        "the pid file is gone"
    );
}

/// If the PID file cannot be removed when the door fails, a second line names the cause; the exit
/// code stays 1.
///
/// Fixture: the PID file is a directory with content, so it cannot be
/// removed.
#[test]
fn start_door_fail_closed_reports_a_pid_file_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(dir.path(), audit, crate::report::Sink::Direct);
    let pid_path = dir.path().join(crate::cli_util::PID_FILE);
    std::fs::create_dir(&pid_path).expect("fixture: the pid path as a directory");
    std::fs::write(pid_path.join("entry"), b"x").expect("fixture: content in it");
    let cause = std::fs::remove_file(&pid_path).expect_err("fixture: the pid path resists removal");
    let mut lines: Vec<String> = Vec::new();

    let result = start_door_fail_closed(
        dir.path(),
        crate::listener::DoorListener::bound_for_test(),
        &state,
        |_, _| Err(std::io::Error::other("fixture")),
        &mut |line: &str| lines.push(line.to_string()),
    );

    assert_eq!(result.err(), Some(1));
    assert_eq!(
        lines,
        [
            "error: door thread: fixture".to_string(),
            format!("warning: cannot remove the pid file: {cause}"),
        ],
        "the door line, then the pid line with its cause"
    );
}

/// An output of the daemon that drops every line, for cells that do not read
/// them.
fn quiet_output() -> std::sync::Arc<crate::report::DaemonOutput> {
    crate::report::DaemonOutput::with(8, Box::new(std::io::sink()), Box::new(std::io::sink()))
        .expect("fixture: output thread")
}

/// Runs RT2 in the test process, with a bound socket, a state whose chain is `GATEWAY_STARTED`, the
/// sink from `sink` (which gets the path of the audit file) and the door from `door`; RT2 closes
/// `output`. Returns the exit code and, if a saved chain is on the disk, kind, reason and detail of
/// its last record.
///
/// ⛔ FIXTURE TRAP: the shutdown flag is set BEFORE the call (reason: signal), or the accept loop
/// would accept until the time limit; so it ends without a connection, and its drain ends at once
/// and is not forced.
fn rt2_after_shutdown(
    door: impl FnOnce(&std::sync::Arc<crate::proxy::ProxyState>) -> Option<crate::door::DoorRun>,
    sink: impl FnOnce(&Path) -> crate::report::Sink,
    output: std::sync::Arc<crate::report::DaemonOutput>,
) -> (i32, Option<(String, String, String)>) {
    rt2_after_shutdown_serving(crate::proxy::accept_loop, door, sink, output)
}

/// Like [`rt2_after_shutdown`], with `socket` serving the socket instead of `proxy::accept_loop`.
fn rt2_after_shutdown_serving(
    socket: impl FnOnce(
            crate::listener::BoundListener,
            std::sync::Arc<crate::proxy::ProxyState>,
            std::sync::Arc<crate::proxy::ShutdownFlag>,
        ) -> (crate::proxy::ShutdownReason, DrainEnd)
        + Send
        + 'static,
    door: impl FnOnce(&std::sync::Arc<crate::proxy::ProxyState>) -> Option<crate::door::DoorRun>,
    sink: impl FnOnce(&Path) -> crate::report::Sink,
    output: std::sync::Arc<crate::report::DaemonOutput>,
) -> (i32, Option<(String, String, String)>) {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path().to_path_buf();
    let path = home.join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let state = door_start_state(&home, audit, sink(&path));
    let bound = crate::listener::BoundListener::bound_for_test(&home.join("rt2.sock"));
    state.shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let door = door(&state);
    let shutdown = std::sync::Arc::clone(&state.shutdown);
    let audit_path = path.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done_tx
            .send(boot_rt2_serve(
                &home,
                &audit_path,
                move |state, shutdown| socket(bound, state, shutdown),
                state,
                shutdown,
                door,
                output,
            ))
            .expect("the cell waits");
    });
    let code = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("HANG: RT2 did not return within 10 s");
    let last = AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY))
        .ok()
        .and_then(|saved| {
            saved.records().last().map(|r| {
                (
                    r.event_kind.clone(),
                    r.reason_code.clone(),
                    r.detail.clone(),
                )
            })
        });
    (code, last)
}

/// Runs RT2 in the home `home` and returns the exit code and the lines that the output of the state
/// got.
///
/// ⛔ FIXTURE TRAP: the shutdown flag is set before the call, as in [`rt2_after_shutdown`].
fn rt2_stop_lines(home: &Path) -> (i32, Vec<String>) {
    let home = home.to_path_buf();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let (sink, lines) = crate::report::collector();
    let state = door_start_state(&home, audit, sink);
    let bound = crate::listener::BoundListener::bound_for_test(&home.join("rt2.sock"));
    state.shutdown.trigger(crate::proxy::ShutdownReason::Signal);
    let shutdown = std::sync::Arc::clone(&state.shutdown);
    let audit_path = home.join(AUDIT_FILE);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let code = boot_rt2_serve(
            &home,
            &audit_path,
            move |state, shutdown| crate::proxy::accept_loop(bound, state, shutdown),
            state,
            shutdown,
            None,
            quiet_output(),
        );
        done_tx
            .send(code)
            .expect("fixture: the cell waits for the exit code");
    });
    let code = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("HANG: RT2 did not return within 10 s");
    let lines = lines.lock().expect("fixture: collector lock");
    (code, lines.iter().map(|(_, line)| line.clone()).collect())
}

/// If the PID file cannot be removed at the end of RT2, a warning names the cause; the stop is
/// still a clean one (exit 0).
///
/// Fixture: the PID file is a directory with content.
#[test]
fn rt2_reports_a_pid_file_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let pid_path = dir.path().join(crate::cli_util::PID_FILE);
    std::fs::create_dir(&pid_path).expect("fixture: the pid path as a directory");
    std::fs::write(pid_path.join("entry"), b"x").expect("fixture: content in it");
    let cause = std::fs::remove_file(&pid_path).expect_err("fixture: the pid path resists removal");

    let (code, lines) = rt2_stop_lines(dir.path());

    assert_eq!(code, 0, "the stop stays orderly");
    assert_eq!(
        lines,
        [
            format!("warning: cannot remove the pid file: {cause}"),
            "gateway stopped".to_string(),
        ]
    );
}

/// If RT2 removes the PID file, there is no warning. The counterpart of
/// [`rt2_reports_a_pid_file_it_cannot_remove`].
#[test]
fn rt2_removes_the_pid_file_without_a_warning() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let pid_path = dir.path().join(crate::cli_util::PID_FILE);
    std::fs::write(&pid_path, b"x").expect("fixture: the pid file");

    let (code, lines) = rt2_stop_lines(dir.path());

    assert_eq!(code, 0, "the stop stays orderly");
    assert_eq!(lines, ["gateway stopped"]);
    assert!(!pid_path.exists(), "the pid file is gone");
}

/// The detail of GATEWAY_STOPPED names a forced stop if one of the two drains was forced. If the
/// door reports a forced drain, RT2 records the forced stop with the time limit; without a door and
/// with a drained one it is the graceful stop. In all three cases the socket ends without a
/// connection, so not forced, and with the reason of the flag (signal).
#[test]
fn rt2_books_a_forced_stop_when_the_door_reports_forced_and_a_graceful_stop_otherwise() {
    let stopped = |detail: &str| {
        (
            0,
            Some((
                "GATEWAY_STOPPED".to_string(),
                "SIGNAL".to_string(),
                detail.to_string(),
            )),
        )
    };
    let direct = |_: &Path| crate::report::Sink::Direct;
    assert_eq!(
        rt2_after_shutdown(|_| None, direct, quiet_output()),
        stopped("graceful shutdown"),
        "without a door"
    );
    assert_eq!(
        rt2_after_shutdown(
            |_| Some(crate::door::DoorRun::with_thread_for_test(|| {
                DrainEnd::Graceful
            })),
            direct,
            quiet_output()
        ),
        stopped("graceful shutdown"),
        "a door that drained in time"
    );
    assert_eq!(
        rt2_after_shutdown(
            |_| Some(crate::door::DoorRun::with_thread_for_test(|| {
                DrainEnd::Forced
            })),
            direct,
            quiet_output()
        ),
        stopped("forced shutdown (30s drain timeout)"),
        "a door whose drain was forced"
    );
}

/// If the socket reports a forced drain, RT2 records the forced stop with the time limit, without a
/// door and next to a drained one.
#[test]
fn rt2_books_a_forced_stop_when_the_socket_reports_forced() {
    for with_door in [false, true] {
        assert_eq!(
            rt2_after_shutdown_serving(
                |_, _, _| (crate::proxy::ShutdownReason::Signal, DrainEnd::Forced),
                |_| {
                    with_door
                        .then(|| crate::door::DoorRun::with_thread_for_test(|| DrainEnd::Graceful))
                },
                |_| crate::report::Sink::Direct,
                quiet_output()
            ),
            (
                0,
                Some((
                    "GATEWAY_STOPPED".to_string(),
                    "SIGNAL".to_string(),
                    "forced shutdown (30s drain timeout)".to_string()
                ))
            ),
            "with a door: {with_door}"
        );
    }
}

/// GATEWAY_STOPPED has the reason with which the accept loop ended, each with its code
/// (`MATRIX_RULES`, row »Allow«).
/// ⛔ FIXTURE TRAP: the flag of the helper is set to signal, and the accept loop reports another
/// reason here; only so it shows if RT2 records a reason of its own.
#[test]
fn rt2_books_the_reason_the_socket_ended_with() {
    for (reason, code) in [
        (crate::proxy::ShutdownReason::WireShutdown, "WIRE_SHUTDOWN"),
        (crate::proxy::ShutdownReason::AuditFailure, "AUDIT_FAILURE"),
    ] {
        assert_eq!(
            rt2_after_shutdown_serving(
                move |_, _, _| (reason, DrainEnd::Graceful),
                |_| None,
                |_| crate::report::Sink::Direct,
                quiet_output()
            ),
            (
                0,
                Some((
                    "GATEWAY_STOPPED".to_string(),
                    code.to_string(),
                    "graceful shutdown".to_string()
                ))
            ),
            "{code}"
        );
    }
}

/// GATEWAY_STOPPED comes after the end of the door: when the accept loop has ended, it is not in
/// the chain as long as the door runs; after that it is the last record on the disk.
/// ⛔ FIXTURE TRAP: the door looks only 300 ms after the end of the accept loop. An RT2 that does
/// not wait for the door would have recorded the stop until then; looking at once could miss that.
#[test]
fn rt2_books_stopped_only_after_the_door_has_finished() {
    let (socket_done_tx, socket_done_rx) = std::sync::mpsc::channel();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (code, last) = rt2_after_shutdown_serving(
        move |_, _, _| {
            socket_done_tx.send(()).expect("the door waits");
            (crate::proxy::ShutdownReason::Signal, DrainEnd::Graceful)
        },
        |state| {
            let state = std::sync::Arc::clone(state);
            Some(crate::door::DoorRun::with_thread_for_test(move || {
                socket_done_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("HANG: the socket did not end within 5 s");
                std::thread::sleep(std::time::Duration::from_millis(300));
                let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
                let booked = audit
                    .records()
                    .iter()
                    .any(|r| r.event_kind == "GATEWAY_STOPPED");
                seen_tx.send(booked).expect("the cell waits");
                DrainEnd::Graceful
            }))
        },
        |_| crate::report::Sink::Direct,
        quiet_output(),
    );
    assert_eq!(
        seen_rx.try_recv(),
        Ok(false),
        "GATEWAY_STOPPED must not be in the chain while the door runs"
    );
    assert_eq!(
        (code, last.map(|(kind, _, _)| kind)),
        (0, Some("GATEWAY_STOPPED".to_string()))
    );
}

/// RT2 saves first and reports after that: the lines about the end come when `GATEWAY_STOPPED` is
/// on the disk, the warning about the lock that failed as well as "gateway stopped".
/// ⛔ FIXTURE TRAP: a DIRECTORY is in the place of the lock file, so the lock fails (EISDIR) and the
/// save succeeds.
#[test]
fn rt2_reports_only_after_the_final_save() {
    type Seen =
        std::sync::Arc<std::sync::Mutex<Vec<(crate::report::Stream, String, Option<String>)>>>;
    let seen = Seen::default();
    let sink = {
        let seen = std::sync::Arc::clone(&seen);
        move |path: &Path| {
            std::fs::create_dir(path.with_extension("json.lock"))
                .expect("fixture: a directory where the lock file goes");
            let path = path.to_path_buf();
            crate::report::Sink::Collect(std::sync::Arc::new(
                move |stream: crate::report::Stream, text: &str| {
                    let last = AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY))
                        .ok()
                        .and_then(|saved| saved.records().last().map(|r| r.event_kind.clone()));
                    seen.lock()
                        .expect("fixture: seen lock")
                        .push((stream, text.to_string(), last));
                },
            ))
        }
    };
    let (code, last) = rt2_after_shutdown(|_| None, sink, quiet_output());
    assert_eq!(
        (code, last.map(|(kind, _, _)| kind)),
        (0, Some("GATEWAY_STOPPED".to_string())),
        "a failed lock does not stop the save"
    );
    let seen = seen.lock().expect("fixture: seen lock");
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].0, crate::report::Stream::Stderr);
    assert_eq!(
        seen[0].1,
        format!(
            "warning: audit lock failed (continuing best-effort): {}",
            crate::audit::AuditError::IoError(format!(
                "cannot open audit.json.lock: {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ))
        )
    );
    assert_eq!(
        (seen[1].0, seen[1].1.as_str()),
        (crate::report::Stream::Stdout, "gateway stopped")
    );
    for (_, line, last) in seen.iter() {
        assert_eq!(
            last.as_deref(),
            Some("GATEWAY_STOPPED"),
            "the final save stands before the line: {line}"
        );
    }
}

/// If only recording the stop fails, RT2 saves the chain all the same and ends with exit 1; the
/// next start then calls the run unfinished.
/// Fixture trap: the hook of the door fills the chain up to its limit, so it accepts no record any
/// more, not even one about the run itself.
#[test]
fn rt2_ends_with_exit_1_when_only_the_stop_booking_fails() {
    let (code, last) = rt2_after_shutdown(
        |state| {
            let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
            audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
            None
        },
        |_| crate::report::Sink::Direct,
        quiet_output(),
    );
    let last = last.expect("the chain is saved");
    assert_eq!((code, last.0.as_str()), (1, "GATEWAY_STARTED"));
}

/// If recording and saving the stop both fail, two lines name both, and RT2 ends with exit 1 and
/// without "gateway stopped". Each line comes when the chain is free again.
///
/// ⛔ FIXTURE TRAP: a wedged chain accepts no record and saves nothing, so not the disk shows when a
/// line comes but the lock of the chain; the hook of the door hands over the state.
#[test]
fn rt2_names_a_lost_stop_booking_and_a_failed_save_and_ends_with_exit_1() {
    type Seen = std::sync::Arc<std::sync::Mutex<Vec<(crate::report::Stream, String, bool)>>>;
    let seen = Seen::default();
    let rt2_state = std::sync::Arc::new(std::sync::OnceLock::<
        std::sync::Weak<crate::proxy::ProxyState>,
    >::new());
    let sink = {
        let seen = std::sync::Arc::clone(&seen);
        let rt2_state = std::sync::Arc::clone(&rt2_state);
        crate::report::Sink::Collect(std::sync::Arc::new(
            move |stream: crate::report::Stream, text: &str| {
                let chain_free = rt2_state
                    .get()
                    .and_then(std::sync::Weak::upgrade)
                    .is_some_and(|state| state.audit.try_lock().is_ok());
                seen.lock().expect("fixture: seen lock").push((
                    stream,
                    text.to_string(),
                    chain_free,
                ));
            },
        ))
    };
    let (code, last) = rt2_after_shutdown(
        |state| {
            state
                .audit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set_rotation_wedged_for_test();
            rt2_state
                .set(std::sync::Arc::downgrade(state))
                .expect("fixture: the hook runs once");
            None
        },
        move |_| sink,
        quiet_output(),
    );
    assert_eq!((code, last), (1, None), "nothing reached the disk");
    let wedged = crate::audit::AuditError::IoError(
        "audit store wedged after failed rotation - restart the daemon to run recovery".to_string(),
    );
    assert_eq!(
        *seen.lock().expect("fixture: seen lock"),
        [
            (
                crate::report::Stream::Stderr,
                format!("error: cannot append GATEWAY_STOPPED to audit chain: {wedged}"),
                true
            ),
            (
                crate::report::Stream::Stderr,
                format!("error: final audit save: audit chain not written: {wedged}"),
                true
            ),
        ],
        "each line comes when the chain is free again"
    );
}

/// RT2 returns only when the output of the daemon is written, also with a slow reader, as long as
/// the time limit is not over.
/// ⛔ FIXTURE TRAP: the writer needs 200 ms for each write; if RT2 returned without waiting,
/// "gateway stopped" would not be in the buffer yet.
#[test]
fn rt2_returns_after_the_output_is_written() {
    struct Slow(Captured);
    impl std::io::Write for Slow {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_millis(200));
            self.0
                .lock()
                .expect("fixture: capture lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let stdout = Captured::default();
    let output = crate::report::DaemonOutput::with(
        8,
        Box::new(Slow(std::sync::Arc::clone(&stdout))),
        Box::new(std::io::sink()),
    )
    .expect("fixture: output thread");
    let sink = crate::report::Sink::Daemon(std::sync::Arc::clone(&output));
    let (code, _) = rt2_after_shutdown(|_| None, move |_| sink, output);
    assert_eq!(code, 0, "RT2 ends cleanly");
    assert_eq!(
        captured_text(&stdout),
        "gateway stopped\n",
        "RT2 returns only after the output is written"
    );
}
