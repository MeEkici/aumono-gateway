//! How a start detects a crash, with the built program: a SIGKILL and what the PID file says, a run
//! without an end in the chain that is recorded before a later failure, the abort note, and a panic
//! in the daemon with and without a watchdog.
//! Included via `#[path]` in `cli_tests.rs` (`mod crash_at_boot`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The detection of a crash (`cli_boot_chain.rs::detect_crash_at_boot`, I4) --

/// Appends a record about the run of the daemon as `cli_boot.rs::boot_i10_emission` (STARTED) and
/// `cli_boot_run.rs::book_gateway_stopped` (STOPPED) do. The detection reads only `event_kind`,
/// `seq` and `ts`; the rest are placeholders.
fn seed_lifecycle_record(store: &mut AuditStore, kind: EventKind, policy_hash: &str) {
    let (action, reason_code, detail) = match kind {
        EventKind::GatewayStarted => (
            "start",
            AuditReason::BootOk,
            "config_ok=true policy_ok=true",
        ),
        EventKind::GatewayStopped => ("stop", AuditReason::Signal, "graceful shutdown"),
        other => panic!("fixture: no lifecycle template for {}", other.as_str()),
    };
    store
        .append(&AuditEvent {
            event_kind: kind,
            policy_hash,
            subject_id: "system",
            action,
            decision: AuditDecision::Allow,
            reason_code,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: lifecycle record appends");
}

/// Asserts that `output` contains the whole warning about the crash of the run before.
#[track_caller]
fn assert_crash_warned(output: &str, reason: &str, seq: u64, ts: &str) {
    let want = crash_warning_lines(reason, seq, ts);
    let lines: Vec<&str> = output.lines().collect();
    assert!(
        lines.windows(want.len()).any(|block| *block == want),
        "no warning {want:?} in:\n{output}"
    );
}

/// The place and the time in the note that a panic of the mock connector leaves in the run `run`:
/// the note is exactly its one line, and the place is a position in `src/connector_mock.rs`.
#[cfg(feature = "mock-connector")]
#[track_caller]
fn mock_panic_note(home: &Path, run: u64) -> (String, String) {
    let text = std::fs::read_to_string(home.join("gateway.abort")).expect("the abort note");
    let Ok(crate::abort::NoteFile::Valid(note)) = crate::abort::read_note(home) else {
        panic!("the next start must be able to use the note: {text}");
    };
    let (place, time) = (note.place().to_string(), note.time().to_string());
    assert_eq!(
        text,
        format!("run:{run};kind:internal_error;at:{place};time:{time}\n")
    );
    let position: Option<Vec<u32>> = place
        .strip_prefix("src/connector_mock.rs:")
        .and_then(|rest| rest.split(':').map(|number| number.parse().ok()).collect());
    assert_eq!(
        position.map(|numbers| numbers.len()),
        Some(2),
        "line and column of the mock: {place}"
    );
    (place, time)
}

/// A real crash: no handler sees a SIGKILL, so there is no GATEWAY_STOPPED, and the PID file and
/// the socket file stay. The next start appends GATEWAY_CRASH_DETECTED BEFORE its own
/// GATEWAY_STARTED, with what the PID file says and the last SAVED record as the beginning of the
/// window. It warns the operator on stderr without a reason, since a SIGKILL leaves no note, binds
/// in spite of the old socket file and stops cleanly.
///
/// FIXTURE TRAP: the killed daemon HAS to be reaped before run 2 starts, so nothing of it is left
/// when the start looks for the daemon of the PID file (I1).
#[test]
fn e2e_sigkill_crash_is_detected_at_next_start_with_pid_forensics() {
    use std::os::unix::process::ExitStatusExt;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    // Run 1: a real daemon, then SIGKILL.
    let (child, stdout_1, stderr_1) = spawn_daemon_capturing_output(home);
    let pid = child.id();
    let (_, epoch) = crate::cli_util::read_pid_file(home).expect("pid file readable");
    // SAFETY: kill(2) for the PID of the child that this test has spawned and not reaped yet, so
    // the PID cannot be in use again.
    assert_eq!(
        unsafe { libc::kill(pid as i32, libc::SIGKILL) },
        0,
        "SIGKILL must be delivered"
    );
    let status = child.wait_with_output().status;
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "run 1 must die by SIGKILL: {status:?}"
    );
    let _ = stdout_1.join().expect("stdout reader joins");
    let _ = stderr_1.join().expect("stderr reader joins");
    assert!(
        home.join(crate::cli_util::PID_FILE).exists(),
        "SIGKILL leaves the pid file behind"
    );
    assert!(
        home.join(crate::cli_util::SOCKET_FILE).exists(),
        "SIGKILL leaves the socket file behind"
    );

    // The window begins with the last record that was on the disk BEFORE the crash.
    let before = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain of run 1 loads");
    let (last_seq, last_ts) = before
        .records()
        .last()
        .map(|r| (r.seq, r.ts.clone()))
        .expect("run 1 persisted its boot");
    // The records of the bind are on the disk BEFORE the crash, so the window begins with the bind.
    assert_eq!(
        before.records().last().map(|r| r.event_kind.as_str()),
        Some("BIND_RESULT"),
        "the bind records must be persisted before the crash"
    );
    assert!(
        before
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STARTED"),
        "run 1 persisted GATEWAY_STARTED"
    );
    assert!(
        !before
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STOPPED"),
        "a killed daemon writes no GATEWAY_STOPPED"
    );

    // Run 2: the detection, then a clean stop. The thread that reaps comes BEFORE the stop:
    // `gateway stop` waits for the end with `kill(pid, 0)`, for which a zombie counts as alive.
    let (child2, stdout_2, stderr_2) = spawn_daemon_capturing_output(home);
    let reaper = child2.reaper();
    let (code, stdout, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    assert_eq!(stdout, "daemon stopped.\n");
    let status2 = reaper.join().expect("reaper join").expect("reap run 2");
    assert!(status2.success(), "run 2 must stop cleanly: {status2:?}");
    let _ = stdout_2.join().expect("stdout reader joins");
    let stderr_2 = stderr_2.join().expect("stderr reader joins");
    assert_crash_warned(&stderr_2, NOT_RECORDED_LINE, last_seq, &last_ts);

    let after = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain of run 2 loads");
    assert!(after.verify_chain().is_ok());
    let kinds: Vec<&str> = after
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    let crashes: Vec<usize> = after
        .records()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.event_kind == "GATEWAY_CRASH_DETECTED")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(crashes.len(), 1, "exactly one crash record, got {kinds:?}");
    let i = crashes[0];
    let crash = &after.records()[i];
    assert_eq!(
        crash.seq,
        last_seq + 1,
        "the crash record follows the last persisted record of run 1: {kinds:?}"
    );
    assert_eq!(crash.policy_hash, "none");
    assert_eq!(crash.subject_id, "system");
    assert_eq!(crash.action, "start");
    assert_eq!(crash.decision, "");
    assert_eq!(crash.reason_code, "UNGRACEFUL_SHUTDOWN");
    assert_eq!(
        crash.detail,
        format!(
            "crashed_pid:{pid};started_at:{epoch};last_audit_seq:{last_seq};last_audit_ts:{last_ts};reported:none"
        )
    );
    assert_eq!(
        after.records()[i + 1].event_kind,
        "GATEWAY_STARTED",
        "run 2 boots AFTER booking the crash: {kinds:?}"
    );
    assert_eq!(
        after.records().last().map(|r| r.event_kind.as_str()),
        Some("GATEWAY_STOPPED"),
        "run 2 ends cleanly: {kinds:?}"
    );
}

/// A chain with a STARTED and no STOPPED and NO PID file (`no_pid_info`), then a start that fails
/// AFTER the detection (I4), in I5, since there is no `policy.json`: the record about the crash is
/// on the disk all the same, since the detection saves AT ONCE, before a later phase can fail. The
/// tail anchor follows it, and the warning names where the window begins.
#[test]
fn e2e_start_after_unclean_chain_persists_crash_record_before_a_later_boot_failure() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let mut store =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("init chain loads");
    let anchor = store.records()[0].policy_hash.clone();
    seed_lifecycle_record(&mut store, EventKind::GatewayStarted, &anchor);
    store
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: save unclean chain");
    let last_ts = store.records()[1].ts.clone();

    std::fs::remove_file(home.join(POLICY_FILE)).unwrap();
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "start must fail at the policy load (I5) without a policy: {stderr}"
    );
    // The start fails when it loads the policy (I5), AFTER the detection of the crash (I4).
    assert_line(&stderr, "error: cannot read policy: file not found");
    assert_crash_warned(&stderr, NOT_RECORDED_LINE, 1, &last_ts);

    let after = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads after the aborted boot");
    assert!(after.verify_chain().is_ok());
    let kinds: Vec<&str> = after
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        ["GATEWAY_INIT", "GATEWAY_STARTED", "GATEWAY_CRASH_DETECTED"],
        "the crash record is on disk although the boot failed later"
    );
    let crash = &after.records()[2];
    assert_eq!(crash.seq, 2);
    assert_eq!(crash.policy_hash, "none");
    assert_eq!(crash.subject_id, "system");
    assert_eq!(crash.action, "start");
    assert_eq!(crash.decision, "");
    assert_eq!(crash.reason_code, "UNGRACEFUL_SHUTDOWN");
    assert_eq!(
        crash.detail,
        format!("no_pid_info;last_audit_seq:1;last_audit_ts:{last_ts};reported:none")
    );
    // The save takes the tail anchor along (AUDIT_HMAC_SPEC §7).
    let raw = std::fs::read(home.join(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    assert_eq!(
        crate::audit::decode_anchor(&raw, &key),
        Some(2),
        "the tail anchor follows the persisted crash record"
    );
    assert!(!home.join(crate::cli_util::PID_FILE).exists());
}

/// The counterpart: a chain with a STARTED AND a STOPPED and the same failure in I5 give no record
/// about a crash and no warning, and the chain keeps every byte.
#[test]
fn e2e_start_after_clean_chain_writes_no_crash_record() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");

    let mut store =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("init chain loads");
    let anchor = store.records()[0].policy_hash.clone();
    seed_lifecycle_record(&mut store, EventKind::GatewayStarted, &anchor);
    seed_lifecycle_record(&mut store, EventKind::GatewayStopped, &anchor);
    store
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: save clean chain");
    let bytes_before = std::fs::read(home.join(AUDIT_FILE)).unwrap();

    std::fs::remove_file(home.join(POLICY_FILE)).unwrap();
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "start must fail at stage 5 without a policy: {stderr}"
    );
    assert_line(&stderr, "error: cannot read policy: file not found");
    assert!(
        !stderr.contains("previous daemon did not shut down cleanly"),
        "a clean chain must not raise the crash warning: {stderr}"
    );
    assert_eq!(
        bytes_before,
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        "no record may be written for a clean chain"
    );
}

/// The note and the PID file of the unfinished run outlast every start that fails before its own
/// run: one with a wrong passphrase ends before the detection (I4) and leaves both; each one that
/// fails after it (I5, no `policy.json`) names and records the PID, the start time and the reason.
#[test]
fn e2e_what_the_unfinished_run_left_outlives_failed_starts_and_is_named_at_each() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let mut store =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("init chain loads");
    let anchor = store.records()[0].policy_hash.clone();
    seed_lifecycle_record(&mut store, EventKind::GatewayStarted, &anchor);
    store
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: save unclean chain");
    write_abort_note(home, store.records()[1].seq);
    std::fs::write(
        home.join(crate::cli_util::PID_FILE),
        "2147483647 1700000000\n",
    )
    .expect("fixture: the pid file of the run");

    let (code, _, stderr) = run_cli(home, &["start"], "not-the-passphrase\n");
    assert_eq!(code, 1, "a wrong passphrase ends the start: {stderr}");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    assert!(
        home.join(crate::cli_util::PID_FILE).exists(),
        "the pid file stays"
    );
    assert!(home.join("gateway.abort").exists(), "the note stays");

    std::fs::remove_file(home.join(POLICY_FILE)).unwrap();
    for attempt in 1..=2 {
        let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
        assert_eq!(
            code, 1,
            "attempt {attempt}: the start fails at the policy load (I5): {stderr}"
        );
        assert_line(&stderr, &reported_line());
        assert!(
            home.join("gateway.abort").exists(),
            "attempt {attempt}: the bound note stays"
        );
    }
    let after = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads after the failed starts");
    let crashes: Vec<_> = after
        .records()
        .windows(2)
        .filter(|pair| pair[1].event_kind == "GATEWAY_CRASH_DETECTED")
        .collect();
    assert_eq!(crashes.len(), 2, "one record per failed start");
    for pair in crashes {
        assert_eq!(
            pair[1].detail,
            format!(
                "crashed_pid:2147483647;started_at:1700000000;last_audit_seq:{};last_audit_ts:{};reported:internal_error;at:{NOTE_PLACE};reported_at:{NOTE_TIME}",
                pair[0].seq, pair[0].ts
            )
        );
    }
}

/// If a run fails after its `GATEWAY_STARTED` and before its own PID file, the next start names no
/// PID for it: the file that was there belonged to the run before and is removed before the new one
/// records anything.
/// Fixture trap: a directory with content is in the place of the socket, so the bind fails, which
/// is in RT1 after the end of I11.
#[test]
fn e2e_a_run_that_fails_after_its_start_record_is_not_named_with_the_number_of_the_run_before() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let mut store =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("init chain loads");
    let anchor = store.records()[0].policy_hash.clone();
    seed_lifecycle_record(&mut store, EventKind::GatewayStarted, &anchor);
    store
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: save unclean chain");
    let pid_file = home.join(crate::cli_util::PID_FILE);
    std::fs::write(&pid_file, "2147483647 1700000000\n").expect("fixture: the pid file of the run");
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    std::fs::create_dir(&socket).expect("fixture: the socket path as a directory");
    std::fs::write(socket.join("entry"), b"x").expect("fixture: content in it");

    for attempt in 1..=2 {
        let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
        assert_eq!(code, 1, "attempt {attempt}: the bind fails: {stderr}");
        assert!(!pid_file.exists(), "attempt {attempt}: the pid file fell");
    }

    let after = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads after the failed runs");
    let told: Vec<(&str, &str)> = after
        .records()
        .iter()
        .filter_map(|r| match r.event_kind.as_str() {
            "GATEWAY_STARTED" => Some(("started", "")),
            "GATEWAY_CRASH_DETECTED" => Some(("crashed", r.detail.split(";last_").next()?)),
            _ => None,
        })
        .collect();
    assert_eq!(
        told,
        [
            ("started", ""),
            ("crashed", "crashed_pid:2147483647;started_at:1700000000"),
            ("started", ""),
            ("crashed", "no_pid_info"),
            ("started", ""),
        ]
    );
}

/// A panic in the running daemon names its reason: at once in two lines without the text of the
/// panic, in the home in the note `gateway.abort`, bound to the `GATEWAY_STARTED` of this run, and
/// at the next start in the warning and in `GATEWAY_CRASH_DETECTED`. `gateway status` shows the
/// note as long as it is there, and the next run replaces it. The mode `panic` of the mock
/// connector causes the panic.
///
/// Fixture trap: in a debug build a panic alone would only end its thread; the time limit of 30 s
/// tells an end of the daemon from one that goes on.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_a_panic_in_the_daemon_names_its_reason_now_at_the_next_start_and_in_status() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;

    let passphrase = "abort-note-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(
        home.join(CONFIG_FILE),
        mock_config_toml().replace("mode = \"ok\"", "mode = \"panic\""),
    )
    .unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (code, _, stderr) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-abort-note-key\n"),
    );
    assert_eq!(code, 0, "secret set: {stderr}");

    /// Waits up to 60 s for the PID file with `pid` and returns its start time.
    /// Fixture trap: the socket file of an aborted run stays, so it does not show that the next one
    /// is up.
    fn own_pid_file_epoch(home: &Path, pid: u32) -> u64 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            if let Ok((own, epoch)) = crate::cli_util::read_pid_file(home) {
                if own == pid {
                    return epoch;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the pid file of {pid} must appear within 60 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    // Run 1: the request to the mock panics in the thread of the request.
    let child = start_daemon_with_socket(home, passphrase);
    let pid = child.id();
    let epoch = own_pid_file_epoch(home, pid);
    let client = crate::test_support::unix_client(
        &home.join(crate::cli_util::SOCKET_FILE),
        std::time::Duration::from_secs(10),
    );
    let request =
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the request ends when the daemon aborts; the cell judges by its end, output and note"
    )]
    let _ = crate::test_support::http_exchange(&client, &crate::test_support::http_post(request));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while matches!(child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if matches!(child.try_wait(), Ok(None)) {
        child
            .kill()
            .expect("the daemon that kept running is killed");
    }
    let output = child.wait_with_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGABRT),
        "run 1 must end by itself after the panic (SIGABRT): {:?}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        !stderr.contains("mock-panic-marker") && !stderr.contains("panicked at"),
        "the text of the panic must not reach stderr: {stderr}"
    );
    let note_path = home.join("gateway.abort");
    let mode = std::fs::metadata(&note_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the abort note is 0600");
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain of run 1 loads");
    let last = chain.records().last().expect("run 1 booked records");
    let run = chain
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .map(|r| r.seq)
        .expect("run 1 booked its start");
    let (place, time) = mock_panic_note(home, run);
    assert_line(
        &stderr,
        &format!("fatal: the gateway stopped after an internal error (at {place})"),
    );
    assert_line(
        &stderr,
        "hint:  report this location; 'gateway start' starts it again",
    );
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_line(
        &stdout,
        &format!("last_abort:    internal error (at {place}), {time}"),
    );

    // Run 2: the next start names and records the reason, and its run replaces the
    // note.
    let child = start_daemon_with_socket(home, passphrase);
    own_pid_file_epoch(home, child.id());
    let reaper = child.reaper();
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    let status = reaper
        .join()
        .expect("reaper joins")
        .expect("run 2 is reaped");
    assert!(status.success(), "run 2 stops cleanly: {status:?}");
    let output = child.wait_with_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_crash_warned(
        &stderr,
        &format!("  reason: internal error (at {place}), {time}"),
        last.seq,
        &last.ts,
    );
    assert!(!note_path.exists(), "run 2 replaces the abort note");
    let chain_2 = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain of run 2 loads");
    let crash = chain_2
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_CRASH_DETECTED")
        .expect("run 2 books the crash");
    assert_eq!(
        crash.detail,
        format!(
            "crashed_pid:{pid};started_at:{epoch};last_audit_seq:{};last_audit_ts:{};reported:internal_error;at:{place};reported_at:{time}",
            last.seq, last.ts
        )
    );
    let (_, stdout, _) = run_cli(home, &["status"], "");
    assert!(!stdout.contains("last_abort:"), "{stdout}");
}

/// If nobody reads stderr, a panic in the running daemon still ends it: its message waits at the
/// full pipe, and the time limit of the hook ends the process with SIGABRT, not before 2 s and
/// before 10 s; the note is written before the lines.
///
/// Fixture trap: a second descriptor that does not block fills the pipe (`/proc/self/fd`);
/// `O_NONBLOCK` at the shared end for writing would keep the daemon from waiting too. The pipe is
/// filled only when the daemon serves, or it would hold up the start already. The upper limit is
/// the one of the requirement and not of the fixture: without an abort the request would return
/// only after its own time limit for reading (10 s).
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_a_panic_with_a_stalled_stderr_reader_ends_the_daemon_at_the_deadline() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::ExitStatusExt;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(
        home.join(CONFIG_FILE),
        mock_config_toml().replace("mode = \"ok\"", "mode = \"panic\""),
    )
    .unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, "test-passphrase-ok");
    let (code, _, stderr) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        "test-passphrase-ok\nsk-stalled-reader-key\n",
    );
    assert_eq!(code, 0, "secret set: {stderr}");

    let (reader, writer) = std::io::pipe().expect("fixture: pipe");
    let mut filler = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", writer.as_raw_fd()))
        .expect("fixture: a second, non-blocking write end of the pipe");
    let (_daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.arg("--allow-mock").stderr(writer);
    });
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let serving = crate::test_support::http_exchange(
        &crate::test_support::unix_client(&socket, std::time::Duration::from_secs(10)),
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .expect("fixture: the daemon answers");
    assert_eq!(serving.status, 200, "fixture: the daemon serves");
    loop {
        match filler.write(b"x") {
            Ok(written) => assert_eq!(written, 1, "fixture: one byte at a time"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("fixture: filling the pipe: {e}"),
        }
    }

    let client = crate::test_support::unix_client(&socket, std::time::Duration::from_secs(10));
    let request =
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let started = std::time::Instant::now();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the request ends when the daemon aborts; the cell judges by its end and note"
    )]
    let _ = crate::test_support::http_exchange(&client, &crate::test_support::http_post(request));
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the daemon whose stderr reader stalls",
        )
        .expect("the daemon is reaped");
    let elapsed = started.elapsed();

    assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?}");
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "the report waits at the full pipe until the deadline: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "the deadline ends the process, not a timeout of the fixture: {elapsed:?}"
    );
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let run = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain of the run loads")
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .map(|r| r.seq)
        .expect("the run booked its start");
    mock_panic_note(home, run);
    drop(reader);
}

/// If no watchdog can be started for a panic, it reports nothing and ends the daemon at once:
/// SIGABRT before the time limit of 2 s, no note and no line `fatal:`. Without a watchdog the end
/// would depend on the message.
///
/// Fixture trap: the limit `RLIMIT_NPROC` is lowered only when the thread of the connection runs (a
/// thread id under `/proc/<pid>/task` that is new after `GET /status`), or that thread would not
/// start at all; as root the limit has no effect.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_a_panic_without_a_watchdog_reports_nothing_and_ends_the_daemon_at_once() {
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;

    /// The thread ids of the daemon in `/proc/<pid>/task`.
    fn thread_ids(pid: u32) -> std::collections::BTreeSet<u32> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .expect("fixture: read /proc/<pid>/task of the daemon")
            .map(|entry| {
                entry
                    .expect("fixture: an entry of /proc/<pid>/task")
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse().ok())
                    .expect("fixture: a thread id")
            })
            .collect()
    }

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(
        home.join(CONFIG_FILE),
        mock_config_toml().replace("mode = \"ok\"", "mode = \"panic\""),
    )
    .unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, "test-passphrase-ok");
    let (code, _, stderr) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        "test-passphrase-ok\nsk-no-watchdog-key\n",
    );
    assert_eq!(code, 0, "secret set: {stderr}");

    let (daemon, reaper) = start_daemon_configured(home, |cmd| {
        cmd.arg("--allow-mock");
    });
    let pid = daemon.id();
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    let serving = crate::test_support::http_exchange(
        &crate::test_support::unix_client(&socket, std::time::Duration::from_secs(10)),
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .expect("fixture: the daemon answers");
    assert_eq!(serving.status, 200, "fixture: the daemon serves");
    let before = thread_ids(pid);
    let client = crate::test_support::unix_client(&socket, std::time::Duration::from_secs(10));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while thread_ids(pid).is_subset(&before) {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture: the thread of the connection must start within 10 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: prlimit(2) reads `limit` only during the call and writes nothing back (`old_limit` is
    // null); `pid` belongs to the child that this test has started and not reaped yet, so it cannot
    // be in use again.
    let rc = unsafe {
        libc::prlimit(
            pid as libc::pid_t,
            libc::RLIMIT_NPROC,
            &limit,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(
        rc,
        0,
        "fixture: RLIMIT_NPROC of the daemon: {}",
        std::io::Error::last_os_error()
    );

    let request =
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    let started = std::time::Instant::now();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the request ends when the daemon aborts; the cell judges by its end, note and output"
    )]
    let _ = crate::test_support::http_exchange(&client, &crate::test_support::http_post(request));
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the daemon whose panic has no watchdog",
        )
        .expect("the daemon is reaped");
    let elapsed = started.elapsed();

    assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?}");
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "without a watchdog the panic ends the process at once: {elapsed:?}"
    );
    assert!(
        !home.join("gateway.abort").exists(),
        "without a watchdog the panic writes no note"
    );
    let mut stderr = String::new();
    daemon
        .take_stderr()
        .expect("fixture: stderr of the daemon")
        .read_to_string(&mut stderr)
        .expect("fixture: read stderr of the daemon");
    assert!(
        !stderr.contains("fatal:"),
        "without a watchdog the panic writes no line: {stderr}"
    );
}
