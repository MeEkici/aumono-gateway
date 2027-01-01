//! What the start saves, in the test process: an activation overtaken during the start, the record
//! of the start, the detection of a crash with its note, the root override, and saves after which
//! the directory cannot be synced, also for `policy confirm` and `audit reanchor`.
//! Included via `#[path]` in `cli_tests.rs` (`mod boot_persist`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

thread_local! {
    /// The home in which [`confirm_another_policy_in_the_start_window`] confirms; a
    /// [`SignalInstaller`] is an `fn` pointer and holds no state.
    static START_WINDOW_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The installer of a cell, in which a second operator confirms another policy during the start. It
/// runs in I11 before the save (`boot_i11_signals`), so after the check of the anchor in I5 and the
/// activation in I10. It writes the file and anchors it as `policy confirm` does
/// (`cli_util::anchor_policy`), saved under the lock of the audit. It installs no signal handler.
fn confirm_another_policy_in_the_start_window(
    _: std::sync::Arc<crate::proxy::ShutdownFlag>,
) -> Result<(), std::io::Error> {
    let home = START_WINDOW_HOME
        .with(|h| h.borrow().clone())
        .expect("fixture: the cell names its home");
    let json = policy_confirmed_in_the_start_window();
    std::fs::write(home.join(POLICY_FILE), &json).expect("fixture: write policy.json");
    let mut chain = load_test_audit(&home);
    crate::cli_util::anchor_policy(&json, &mut chain, "uid:9998")
        .expect("fixture: the other policy anchors");
    let audit_path = home.join(AUDIT_FILE);
    let mut lock = AuditLock::acquire_blocking(&audit_path).expect("fixture: audit lock");
    lock.hold(chain)
        .save_to_file(&audit_path)
        .expect("fixture: the confirmation is saved");
    Ok(())
}

/// If a second operator confirms another policy during the start, after the check of the anchor in
/// I5 and before the save in I11, the start does not put its anchor behind that: it drops the
/// records that are not saved, records the rejection and ends with exit 1. The confirmation stays
/// the newest anchor, no `GATEWAY_STARTED` is on the disk, and the next start runs with the
/// confirmed policy.
#[test]
fn start_refuses_when_another_policy_was_confirmed_in_its_window() {
    let dir = setup_start_dir(test_offline_policy());
    let home = dir.path();
    START_WINDOW_HOME.with(|h| *h.borrow_mut() = Some(home.to_path_buf()));

    #[cfg(feature = "mock-connector")]
    let init = boot_init(
        abs(home),
        false,
        test_pass_reader,
        confirm_another_policy_in_the_start_window,
    );
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(
        abs(home),
        test_pass_reader,
        confirm_another_policy_in_the_start_window,
    );
    let code = match init {
        Ok(_state) => 0,
        Err(code) => code,
    };
    assert_eq!(
        code, 1,
        "the start must not anchor behind the newer confirmation"
    );

    let confirmed = crate::policy::policy_hash(&policy_confirmed_in_the_start_window())
        .expect("fixture: the confirmed policy hashes");
    let audit = load_test_audit(home);
    assert_eq!(
        crate::audit::last_policy_anchor(&audit)
            .expect("the anchor is readable")
            .as_deref(),
        Some(confirmed.as_str()),
        "the confirmation stays the youngest anchor"
    );
    let last = audit.records().last().expect("the chain carries records");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
            last.subject_id.as_str(),
            last.policy_hash.as_str(),
            last.detail.as_str(),
        ),
        (
            "GATEWAY_START_REJECTED",
            "start",
            "deny",
            "POLICY_NOT_CONFIRMED",
            "system",
            "none",
            written_here("policy changed during start - start again").as_str(),
        ),
        "the refused start is booked as the last record"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STARTED"),
        "the refused start leaves no GATEWAY_STARTED on disk"
    );

    assert_eq!(
        run_start_init(&args(&["gateway", "start"]), home, test_pass_reader),
        0,
        "the next start runs with the confirmed policy"
    );
}

/// If the save in I11 refuses the activation, the start names the reason in ONE line, drops its
/// records from the mark on and records the rejection behind the foreign anchor; after that memory
/// and disk agree.
#[test]
fn persist_boot_started_names_and_books_an_overtaken_activation() {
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
    let result = persist_boot_started(&mut audit, &path, mark, &mut |line: &str| {
        lines.push(line.to_string())
    });

    assert_eq!(result, Err(1));
    assert_eq!(lines, ["error: policy changed during start - start again"]);
    let disk =
        KeyedChain::load_without_tail_anchor(&path, &TEST_CHAIN_KEY).expect("the chain reloads");
    let confirmed = crate::policy::policy_hash(&policy_confirmed_in_the_start_window())
        .expect("fixture: the confirmed policy hashes");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("the anchor is readable")
            .as_deref(),
        Some(confirmed.as_str()),
        "the other confirmation stays the youngest anchor"
    );
    let last = disk.records().last().expect("the chain carries records");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            last.policy_hash.as_str(),
            last.detail.as_str(),
        ),
        (
            "GATEWAY_START_REJECTED",
            "POLICY_NOT_CONFIRMED",
            "none",
            written_here("policy changed during start - start again").as_str(),
        )
    );
    assert!(
        !disk
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STARTED"),
        "the records of the start behind the mark are discarded"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .map(|r| r.record_hash.clone())
            .collect::<Vec<_>>(),
        disk.records()
            .iter()
            .map(|r| r.record_hash.clone())
            .collect::<Vec<_>>(),
        "memory and disk agree"
    );
}

/// If the save in I11 fails because of the disk and not because of a foreign anchor, the start ends
/// with exit 1, and ONE line names the stage before the cause. Only a conflict of anchors drops
/// records and records a rejection.
///
/// ⛔ FIXTURE TRAP: the path of the chain is a DIRECTORY; the lock next to it succeeds, only the
/// save fails.
#[test]
fn persist_boot_started_names_a_save_the_disk_refuses() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    std::fs::create_dir(&path).expect("fixture: the chain path is a directory");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mark = audit.mark();
    append_boot_started(&mut audit);

    let mut lines: Vec<String> = Vec::new();
    let result = persist_boot_started(&mut audit, &path, mark, &mut |line: &str| {
        lines.push(line.to_string())
    });

    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        ["error: audit chain not written: I/O error: read failed: not a regular file (FIFO/device/directory rejected)"]
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_STARTED"],
        "nothing is discarded, nothing is booked"
    );
}

/// If the save in I11 refuses the activation and the rejection cannot be saved either, the start
/// names both, the reason and the lost trace; the disk stays as the second operator wrote it.
///
/// ⛔ FIXTURE TRAP: `test_support::with_file_size_limit` (1 byte): the merge refuses the anchor
/// before it writes, and only saving the rejection makes a file grow.
#[test]
fn persist_boot_started_names_a_refusal_the_disk_does_not_keep() {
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
    let disk_before = std::fs::read(&path).expect("fixture: read the disk");

    let mut lines: Vec<String> = Vec::new();
    let result = crate::test_support::with_file_size_limit(1, || {
        persist_boot_started(&mut audit, &path, mark, &mut |line: &str| {
            lines.push(line.to_string())
        })
    });

    assert_eq!(result, Err(1));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "error: policy changed during start - start again");
    assert_eq!(
        lines[1],
        format!(
            "{LOST_EXIT_SAVE}audit chain not written: I/O error: {}",
            std::io::Error::from_raw_os_error(libc::EFBIG)
        ),
        "{lines:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        disk_before,
        "the disk stays as the other operator wrote it"
    );
}

/// If the directory cannot be synced after the save in I11, the start ends with exit 1, and ONE
/// line says that the chain is written but the save is not finished.
#[test]
fn persist_boot_started_names_an_unfinished_save() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let mark = audit.mark();
    append_boot_started(&mut audit);

    let mut lines: Vec<String> = Vec::new();
    let result = crate::test_support::with_unsyncable_dir(dir.path(), || {
        persist_boot_started(&mut audit, &path, mark, &mut |line: &str| {
            lines.push(line.to_string())
        })
    });

    assert_eq!(result, Err(1));
    assert_eq!(lines, [unsynced_save_line("error")]);
    assert_eq!(
        saved_kinds(&path),
        ["GATEWAY_STARTED"],
        "the chain is written"
    );
}

/// If the directory cannot be synced after the event about a crash is saved, the start ends, and
/// ONE line names the unfinished save; the event is in the file.
#[test]
fn detect_crash_at_boot_names_an_unfinished_save_of_the_event() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);

    let (result, lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None))
    });

    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            unsynced_save_line("CRITICAL: crash detection event")
        )]
    );
    assert_eq!(
        saved_kinds(&path),
        ["GATEWAY_STARTED", "GATEWAY_CRASH_DETECTED"],
        "the event is in the file"
    );
}

/// After a crash without a note the warning says that no reason was recorded and names the window
/// from the last saved record on. It names no upper limit of lost requests, since each entrance
/// runs up to `proxy_accept.rs::MAX_CONNECTIONS` at the same time.
#[test]
fn detect_crash_at_boot_warns_with_the_window_and_no_request_bound() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    let ts = audit.records()[0].ts.clone();

    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));

    assert_eq!(result, Ok(()));
    let stderr = |line: String| (crate::report::Stream::Stderr, line);
    assert_eq!(
        lines,
        [
            stderr("WARNING: previous daemon did not shut down cleanly".to_string()),
            stderr(NOT_RECORDED_LINE.to_string()),
            stderr(format!("  last audit record: seq=0 ts={ts}")),
            stderr(format!(
                "  audit events between {ts} and crash may be missing"
            )),
            stderr(
                "  action: check provider logs for unrecorded requests in this window".to_string(),
            ),
        ]
    );
}

/// Appends a record of the kind `kind`; the detection reads only kind and seq.
fn append_record(audit: &mut KeyedChain, kind: EventKind) {
    audit
        .append(&AuditEvent {
            event_kind: kind,
            policy_hash: "none",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: the record appends");
}

/// A chain whose unfinished run begins at seq 1 and whose last record has seq 2, so the two are
/// different.
fn chain_with_an_unfinished_run_at_seq_1() -> KeyedChain {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_record(&mut audit, EventKind::PolicyDeny);
    append_boot_started(&mut audit);
    append_record(&mut audit, EventKind::PolicyDeny);
    audit
}

/// The warning about a detected crash: the line `reason` with the reason and the last saved record
/// `seq`/`ts`.
fn crash_warning(reason: &str, seq: u64, ts: &str) -> Vec<(crate::report::Stream, String)> {
    crash_warning_lines(reason, seq, ts)
        .into_iter()
        .map(|line| (crate::report::Stream::Stderr, line))
        .collect()
}

/// The `detail` of each `GATEWAY_CRASH_DETECTED` on the disk.
fn saved_crash_details(path: &Path) -> Vec<String> {
    AuditStore::load_from_file(path, Some(&TEST_CHAIN_KEY))
        .expect("the saved chain loads")
        .records()
        .iter()
        .filter(|r| r.event_kind == "GATEWAY_CRASH_DETECTED")
        .map(|r| r.detail.clone())
        .collect()
}

/// A note bound to the unfinished run of the chain names its reason also without a PID file: the
/// warning and `GATEWAY_CRASH_DETECTED` name it, and the note stays until the next run replaces it.
#[test]
fn detect_crash_at_boot_names_the_reason_of_a_note_bound_to_the_unfinished_run() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = chain_with_an_unfinished_run_at_seq_1();
    let ts = audit.records()[2].ts.clone();
    write_abort_note(dir.path(), 1);

    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));

    assert_eq!(result, Ok(()));
    assert_eq!(lines, crash_warning(&reported_line(), 2, &ts));
    assert_eq!(
        saved_crash_details(&path),
        [format!(
            "no_pid_info;last_audit_seq:2;last_audit_ts:{ts};reported:internal_error;at:{NOTE_PLACE};reported_at:{NOTE_TIME}"
        )]
    );
    assert!(
        dir.path().join("gateway.abort").exists(),
        "a bound note stays until the next run replaces it"
    );
}

/// If the start fails after the record, the next one detects the same run again and names and
/// records the same reason, since the bound note is still there.
#[test]
fn detect_crash_at_boot_names_the_same_reason_again_while_the_run_stays_unfinished() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = chain_with_an_unfinished_run_at_seq_1();
    write_abort_note(dir.path(), 1);

    let mut expected = Vec::new();
    for attempt in 1..=2 {
        let (seq, ts) = audit
            .records()
            .last()
            .map(|r| (r.seq, r.ts.clone()))
            .expect("fixture: the chain has records");
        let (result, lines) = crate::report::capture_direct(|| {
            detect_crash_at_boot(&mut audit, &path, dir.path(), None)
        });
        assert_eq!(result, Ok(()), "attempt {attempt}");
        assert_eq!(
            lines,
            crash_warning(&reported_line(), seq, &ts),
            "attempt {attempt}"
        );
        expected.push(format!(
            "no_pid_info;last_audit_seq:{seq};last_audit_ts:{ts};reported:internal_error;at:{NOTE_PLACE};reported_at:{NOTE_TIME}"
        ));
    }
    assert_eq!(saved_crash_details(&path), expected);
    assert!(dir.path().join("gateway.abort").exists());
}

/// A note of another run, also one with the seq of the last record, or in the wrong form gives no
/// reason: the warning says that none was recorded, the chain has `reported:none`, and the note is
/// removed after the record.
#[test]
fn detect_crash_at_boot_books_no_reason_for_a_note_of_another_run_or_out_of_form_and_removes_it() {
    let cases = [
        (
            "another run",
            format!("run:2;kind:internal_error;at:{NOTE_PLACE};time:{NOTE_TIME}\n"),
        ),
        (
            "another kind",
            format!("run:1;kind:other;at:{NOTE_PLACE};time:{NOTE_TIME}\n"),
        ),
    ];
    for (case, note) in cases {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join(AUDIT_FILE);
        let mut audit = chain_with_an_unfinished_run_at_seq_1();
        let ts = audit.records()[2].ts.clone();
        std::fs::write(dir.path().join("gateway.abort"), note).expect("fixture: the note");

        let (result, lines) = crate::report::capture_direct(|| {
            detect_crash_at_boot(&mut audit, &path, dir.path(), None)
        });

        assert_eq!(result, Ok(()), "{case}");
        assert_eq!(lines, crash_warning(NOT_RECORDED_LINE, 2, &ts), "{case}");
        assert_eq!(
            saved_crash_details(&path),
            [format!(
                "no_pid_info;last_audit_seq:2;last_audit_ts:{ts};reported:none"
            )],
            "{case}"
        );
        assert!(
            !dir.path().join("gateway.abort").exists(),
            "{case}: the note falls"
        );
    }
}

/// If the chain shows no unfinished run, a note that is there is removed with a warning, and
/// nothing is recorded; without a note nothing is printed.
#[test]
fn detect_crash_at_boot_removes_a_note_without_an_unfinished_run_and_books_nothing() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    append_record(&mut audit, EventKind::GatewayStopped);

    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));
    assert_eq!(result, Ok(()));
    assert!(lines.is_empty(), "{lines:?}");

    write_abort_note(dir.path(), 0);
    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));
    assert_eq!(result, Ok(()));
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "WARNING: abort note without an unfinished run in the audit trail - removed"
                .to_string()
        )]
    );
    assert!(!dir.path().join("gateway.abort").exists());
    assert_eq!(audit.records().len(), 2, "nothing is booked");
    assert!(!path.exists(), "nothing is saved");
}

/// A note that cannot be read ends the start with its cause before anything is recorded; it never
/// counts as missing. One that cannot be removed (a directory in its place) ends the start after
/// the record and the warning.
/// Fixture trap: as root the mode has no effect, and the read succeeds.
#[test]
fn detect_crash_at_boot_ends_with_exit_1_when_the_note_cannot_be_read_or_removed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = chain_with_an_unfinished_run_at_seq_1();
    write_abort_note(dir.path(), 1);
    std::fs::set_permissions(
        dir.path().join("gateway.abort"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("fixture: an unreadable note");
    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));
    assert_eq!(result, Err(1));
    let note = std::fs::canonicalize(dir.path().join("gateway.abort")).expect("fixture: the note");
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            format!(
                "error: abort note: open: {} (path: {})",
                std::io::Error::from_raw_os_error(libc::EACCES),
                note.display()
            )
        )]
    );
    assert!(!path.exists(), "nothing is booked before the note is read");

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = chain_with_an_unfinished_run_at_seq_1();
    let ts = audit.records()[2].ts.clone();
    std::fs::create_dir(dir.path().join("gateway.abort")).expect("fixture: a directory");
    let (result, lines) =
        crate::report::capture_direct(|| detect_crash_at_boot(&mut audit, &path, dir.path(), None));
    assert_eq!(result, Err(1));
    let mut expected = crash_warning(NOT_RECORDED_LINE, 2, &ts);
    expected.push((
        crate::report::Stream::Stderr,
        format!(
            "error: cannot remove gateway.abort: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        ),
    ));
    assert_eq!(lines, expected);
    assert_eq!(
        saved_crash_details(&path),
        [format!(
            "no_pid_info;last_audit_seq:2;last_audit_ts:{ts};reported:none"
        )],
        "the crash is booked before the note falls"
    );
}

/// The PID file of the previous run is removed without a line, and a missing one is fine too. An
/// entry that cannot be removed (a directory in its place) ends the start with the cause and what
/// helps.
#[test]
fn remove_pid_file_of_last_run_names_an_entry_that_stays() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(crate::cli_util::PID_FILE);
    let remove = || crate::report::capture_direct(|| remove_pid_file_of_last_run(dir.path()));

    std::fs::write(&path, "2147483647 1700000000\n").expect("fixture: a pid file");
    for what in ["lying", "missing"] {
        let (result, lines) = remove();
        assert_eq!(result, Ok(()), "{what}");
        assert!(lines.is_empty(), "{what}: {lines:?}");
        assert!(!path.exists(), "{what}");
    }

    std::fs::create_dir(&path).expect("fixture: a directory");
    let (result, lines) = remove();
    assert_eq!(result, Err(1));
    let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
    assert_eq!(
        texts,
        [
            format!(
                "error: cannot remove the stale pid file: {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ),
            format!("hint:  remove {} by hand, then start again", path.display()),
        ]
    );
}

/// At the beginning of RT1 the run removes the note of an earlier one, without a line.
#[test]
fn arm_abort_note_fail_closed_removes_the_note_of_an_earlier_run() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    write_abort_note(dir.path(), 9);

    let mut lines: Vec<String> = Vec::new();
    let result = arm_abort_note_fail_closed(dir.path(), &audit, &mut |line: &str| {
        lines.push(line.to_string())
    });

    assert_eq!(result, Ok(()));
    assert!(lines.is_empty(), "{lines:?}");
    assert!(
        !dir.path().join("gateway.abort").exists(),
        "the note of the earlier run falls"
    );
}

/// If the chain names no unfinished run, or the earlier note cannot be removed, the start ends in
/// RT1 with exit 1 and the reason.
#[test]
fn arm_abort_note_fail_closed_ends_with_exit_1_without_a_run_or_a_removable_note() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    append_record(&mut audit, EventKind::GatewayStopped);
    write_abort_note(dir.path(), 0);
    let mut lines: Vec<String> = Vec::new();
    let result = arm_abort_note_fail_closed(dir.path(), &audit, &mut |line: &str| {
        lines.push(line.to_string())
    });
    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        ["error: abort note: the audit trail does not name the run of this start"]
    );
    assert!(
        dir.path().join("gateway.abort").exists(),
        "without a run nothing is removed"
    );

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    std::fs::create_dir(dir.path().join("gateway.abort")).expect("fixture: a directory");
    let mut lines: Vec<String> = Vec::new();
    let result = arm_abort_note_fail_closed(dir.path(), &audit, &mut |line: &str| {
        lines.push(line.to_string())
    });
    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [format!(
            "error: cannot remove gateway.abort: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// The three UIDs in the order of getresuid(2): real, effective, saved.
fn resuids(real: u32, effective: u32, saved: u32) -> crate::boot::Resuids {
    crate::boot::Resuids {
        real,
        effective,
        saved,
    }
}

/// The root override: if one of the three UIDs is 0, the start appends `GATEWAY_ROOT_OVERRIDE` with
/// the three and saves at once, without a line; without a 0 it records and saves nothing; if the
/// UIDs could not be read, it ends with the cause.
/// ⛔ Fixture: the three UIDs are different, since equal ones would hide that the record mixes them
/// up.
#[test]
fn book_root_override_books_a_zero_uid_and_refuses_without_privilege_view() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (result, lines) = crate::report::capture_direct(|| {
        book_root_override(&mut audit, &path, Ok(resuids(1001, 0, 1002)))
    });
    assert_eq!(result, Ok(()));
    assert!(lines.is_empty(), "{lines:?}");
    let saved =
        AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY)).expect("the saved chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str()
            ))
            .collect::<Vec<_>>(),
        [(
            "GATEWAY_ROOT_OVERRIDE",
            "ALLOW_ROOT_FLAG",
            "uid_real:1001;uid_effective:0;uid_saved:1002"
        )]
    );

    let other = dir.path().join("other.json");
    let mut quiet = KeyedChain::new(&TEST_CHAIN_KEY);
    let (result, lines) = crate::report::capture_direct(|| {
        book_root_override(&mut quiet, &other, Ok(resuids(1000, 1000, 1000)))
    });
    assert_eq!(result, Ok(()));
    assert!(lines.is_empty(), "{lines:?}");
    assert!(
        quiet.records().is_empty(),
        "without a zero uid nothing is booked"
    );
    assert!(!other.exists(), "without a zero uid nothing is saved");

    let (result, lines) = crate::report::capture_direct(|| {
        book_root_override(&mut quiet, &other, Err("getresuid failed".to_string()))
    });
    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: getresuid failed — cannot verify process privileges".to_string()
        )]
    );
    assert!(
        quiet.records().is_empty(),
        "without a privilege view nothing is booked"
    );
}

/// If the directory cannot be synced after the root override is saved, the start ends, and ONE line
/// names the unfinished save; the event is in the file.
#[test]
fn book_root_override_names_an_unfinished_save_of_the_event() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let (result, lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| {
            book_root_override(&mut audit, &path, Ok(resuids(0, 0, 0)))
        })
    });

    assert_eq!(result, Err(1));
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            unsynced_save_line("CRITICAL: root override event")
        )]
    );
    assert_eq!(
        saved_kinds(&path),
        ["GATEWAY_ROOT_OVERRIDE"],
        "the event is in the file"
    );
}

/// `policy confirm`: if the directory cannot be synced after the anchor is saved, the command ends
/// with exit 1, its last line names the unfinished save, and it reports no confirmation; the anchor
/// is in the file.
/// ⛔ Fixture: the passphrase comes on stdin (`test_support::with_stdin`), and the proof of the home
/// is made before the directory loses the right to be read.
#[test]
fn policy_confirm_names_an_unfinished_save_of_the_anchor() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let anchored_by_init = crate::policy::policy_hash(
        &std::fs::read_to_string(home.join(POLICY_FILE)).expect("fixture: the policy of init"),
    )
    .expect("fixture: the hash of the policy of init");
    let confirmed = crate::policy::policy_hash(test_offline_policy())
        .expect("fixture: the hash of the other policy");
    assert_ne!(
        confirmed, anchored_by_init,
        "fixture: the other policy is not anchored yet"
    );
    std::fs::write(home.join(POLICY_FILE), test_offline_policy()).expect("fixture: write it");
    let initialized = initialized(home);
    let passphrase = [crate::secret_store::tests::TEST_PASS, b"\n"].concat();

    let (code, lines) = crate::test_support::with_unsyncable_dir(home, || {
        crate::test_support::with_stdin(&passphrase, || {
            crate::report::capture_direct(|| cmd_policy_confirm(&initialized, None, true))
        })
    });

    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(
        lines.last(),
        Some(&(
            crate::report::Stream::Stderr,
            unsynced_save_line("error: policy anchor")
        ))
    );
    assert!(
        !lines
            .iter()
            .any(|(_, line)| line.starts_with("policy confirmed")),
        "{lines:?}"
    );
    assert_eq!(
        crate::audit::last_policy_anchor(&load_test_audit(home)),
        Ok(Some(confirmed)),
        "the anchor is in the file"
    );
}

/// `audit reanchor`: if the directory cannot be synced after the anchor of the store is saved, the
/// command ends with exit 1, and its last two lines name the unfinished save and the way out; the
/// anchor is in the file.
/// ⛔ Fixture: the store file is made with the key of the home in a second directory with a chain of
/// its own, so the chain of the home has no anchor of the store; the passphrase comes on stdin.
#[test]
fn audit_reanchor_names_an_unfinished_save_of_the_store_anchor() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    crate::secret_store::FileSecretStore::new(elsewhere.path())
        .store(
            "k",
            &crate::secret::SecretValue::new("v".to_string()),
            &derive_test_store_key(home),
            &mut KeyedChain::new(&TEST_CHAIN_KEY),
            "uid:9999",
        )
        .expect("fixture: the store file");
    std::fs::copy(
        elsewhere.path().join("secrets.gwss"),
        home.join("secrets.gwss"),
    )
    .expect("fixture: the store file in the home");
    let initialized = initialized(home);
    let passphrase = [crate::secret_store::tests::TEST_PASS, b"\n"].concat();

    let (code, lines) = crate::test_support::with_unsyncable_dir(home, || {
        crate::test_support::with_stdin(&passphrase, || {
            crate::report::capture_direct(|| cmd_audit_reanchor(&initialized, true))
        })
    });

    assert_eq!(code, 1, "{lines:?}");
    assert!(lines.len() >= 2, "{lines:?}");
    assert_eq!(
        lines[lines.len() - 2..],
        [
            (
                crate::report::Stream::Stderr,
                unsynced_save_line("error: secret store anchor")
            ),
            (
                crate::report::Stream::Stderr,
                "hint:  re-run 'gateway audit reanchor --confirm'".to_string()
            ),
        ]
    );
    assert_eq!(
        load_test_audit(home).last_secret_store_counter(),
        Ok(Some(1)),
        "the store anchor is in the file"
    );
}
