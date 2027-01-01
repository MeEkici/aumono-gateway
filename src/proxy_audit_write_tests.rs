//! How the daemon writes its records, as module tests: the filtering of the `detail` from
//! `audit_proxy_deny`, `emit_ks_reload_audit` and a failed `persist_audit`, the limit of the chain
//! (I-41) in the daemon and with requests, the warning at 80 %, and a rotation next to a save.
//! Included via `#[path]` in `proxy_tests.rs` (`mod audit_write`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

// -- audit_proxy_deny: its detail is filtered --
//
// `AUDIT_HMAC_SPEC` §6 (a record shown raw in a terminal), `INVARIANTS` I-26 class 5 and I-44 (one
// place filters the 11 text fields).
//
// `audit_proxy_deny` hands its detail on raw; only `audit_append.rs::push_record` filters it, with
// `sanitize::apply_byte_filter`: bytes that are not printable, the largest length, and the mark
// after a cut.

#[test]
fn audit_proxy_deny_sanitizes_ansi_escape_in_detail() {
    // An ANSI escape, which could take over a terminal, becomes hex text.
    let state = test_proxy_state();
    audit_proxy_deny(
        &state,
        "u_test",
        AuditReason::InvalidJson,
        "\x1b[31mEvil\x1b[0m",
    );
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist");
    assert_eq!(deny.detail, "0x1b[31mEvil0x1b[0m");
}

#[test]
fn audit_proxy_deny_sanitizes_terminal_bell_in_detail() {
    // The bell of a terminal (0x07) as well.
    let state = test_proxy_state();
    audit_proxy_deny(&state, "u_test", AuditReason::InvalidJson, "\x07ALERT");
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist");
    assert_eq!(deny.detail, "0x07ALERT");
}

#[test]
fn audit_proxy_deny_empty_detail_remains_empty() {
    // An empty detail stays empty (P3, `MATRIX_RULES` §V.16.12).
    let state = test_proxy_state();
    audit_proxy_deny(&state, "u_test", AuditReason::InvalidJson, "");
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist");
    assert_eq!(deny.detail, "", "empty input must yield empty output");
}

#[test]
fn audit_proxy_deny_at_cap_printable_preserved() {
    // 512 printable bytes, exactly `sanitize::MAX_AUDIT_FIELD_LEN`, stay as they are
    // (P6, `MATRIX_RULES` §V.16.12).
    let state = test_proxy_state();
    let input = "A".repeat(512);
    audit_proxy_deny(&state, "u_test", AuditReason::InvalidJson, &input);
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist");
    assert_eq!(deny.detail.len(), 512, "at-cap length preserved");
    assert_eq!(
        deny.detail, input,
        "P6: printable input identical to output at cap"
    );
}

#[test]
fn audit_proxy_deny_over_cap_truncated_with_marker() {
    // 600 printable bytes are cut to 512, with "..." after them.
    let state = test_proxy_state();
    let input = "B".repeat(600);
    audit_proxy_deny(&state, "u_test", AuditReason::InvalidJson, &input);
    let audit = state.audit.lock().unwrap();
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY")
        .expect("PROXY_REQUEST_DENY audit event must exist");
    assert_eq!(deny.detail, format!("{}...", "B".repeat(512)));
}

#[test]
fn audit_proxy_deny_chain_remains_verifiable_after_sanitize() {
    // Filtering does NOT break the chain: the hash of a record is computed from the filtered
    // detail, so the chain verifies.
    let state = test_proxy_state();
    audit_proxy_deny(
        &state,
        "u_test",
        AuditReason::InvalidJson,
        "\x1b[31m\x07Evil\x1b[0m",
    );
    let audit = state.audit.lock().unwrap();
    audit
        .verify_chain()
        .expect("chain valid after sanitize-write with adversarial detail");
}

// -- emit_ks_reload_audit: its detail is filtered --
//
// As above (`INVARIANTS` I-26 class 5, `AUDIT_HMAC_SPEC` §6) and in the same place,
// `audit_append.rs::push_record`. The filter itself is checked in `sanitize_tests.rs`.

#[test]
fn emit_ks_reload_audit_sanitizes_ansi_escape_in_detail() {
    // A record KILL_SWITCH_RELOAD with an ANSI escape in its detail.
    let state = test_proxy_state();
    emit_ks_reload_audit(
        &state,
        AuditReason::FailClosed,
        "\x1b[31mFile-Modified-By-Attacker\x1b[0m",
    );
    let audit = state.audit.lock().unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .expect("KILL_SWITCH_RELOAD audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mFile-Modified-By-Attacker0x1b[0m");
}

#[test]
fn emit_ks_reload_audit_at_cap_printable_preserved() {
    // 512 printable bytes stay as they are (P6, `MATRIX_RULES` §V.16.12).
    //
    // ⛔ "at_cap" means the largest length of a field HERE (I-44, 512 bytes) and NOT the cap of the
    // chain (I-41), whose cells come below: the same name for two different limits.
    let state = test_proxy_state();
    let input = "C".repeat(512);
    emit_ks_reload_audit(&state, AuditReason::FileActivated, &input);
    let audit = state.audit.lock().unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .expect("KILL_SWITCH_RELOAD audit event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap for printable");
}

#[test]
fn emit_ks_reload_audit_over_cap_truncated_with_marker() {
    // 600 printable bytes are cut to 512, with "..." after them.
    let state = test_proxy_state();
    let input = "D".repeat(600);
    emit_ks_reload_audit(&state, AuditReason::FileActivated, &input);
    let audit = state.audit.lock().unwrap();
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RELOAD")
        .expect("KILL_SWITCH_RELOAD audit event must exist");
    assert_eq!(evt.detail, format!("{}...", "D".repeat(512)));
}

#[test]
fn emit_ks_reload_audit_chain_remains_verifiable_after_sanitize() {
    // The hash is computed from the filtered detail, so the chain verifies.
    let state = test_proxy_state();
    emit_ks_reload_audit(&state, AuditReason::FailClosed, "\x1b[31m\x07Attack\x1b[0m");
    let audit = state.audit.lock().unwrap();
    audit
        .verify_chain()
        .expect("chain valid after sanitize-write with adversarial detail");
}

// -- The detail after a failed persist_audit --
//
// It is the text of the error (`AuditError`), which can name a path. This one is printable, so it
// arrives unchanged. Whatever else an error may name is filtered in `audit_append.rs::push_record`,
// as every detail (`audit_tests.rs::i44_central_sanitize`).

#[test]
fn proxy_b_persist_audit_detail_identity_post_sanitize() {
    // The folder exists, so the lock is taken, but the audit.json is no chain: the merge fails, the
    // detail is "merge_and_save: <error>", and the disk stays as it is. The text of this error is
    // printable, so it must arrive unchanged.
    let tmp = crate::test_support::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.json");
    std::fs::write(&audit_path, "this is not valid json or jsonl content")
        .expect("write corrupt audit file");

    let shutdown = std::sync::Arc::new(ShutdownFlag::new());
    let state = ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: test_config_policy(),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(tmp.path()),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: audit_path.clone(),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::clone(&shutdown),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    };

    {
        let mut store = state.audit.lock().unwrap();
        store
            .append(&crate::audit::AuditEvent {
                event_kind: EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "test",
                decision: AuditDecision::Allow,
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
            .expect("test: unexpected audit error");
    }

    assert!(
        !persist_audit(&state),
        "persist_audit reports that the state is not on disk"
    );

    let store = state.audit.lock().unwrap();
    let failure = store
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
        .expect("GATEWAY_AUDIT_FAILURE event must exist");

    assert_eq!(
        failure.detail,
        format!("merge_and_save: {}", premerge_cause(&audit_path))
    );
}

#[test]
fn proxy_b_hash_chain_valid_post_sanitize_persist_audit() {
    // As in the cell above; here the chain must verify after the record of the failure.
    let tmp = crate::test_support::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.json");
    std::fs::write(&audit_path, "this is not valid json or jsonl content")
        .expect("write corrupt audit file");

    let shutdown = std::sync::Arc::new(ShutdownFlag::new());
    let state = ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: test_config_policy(),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(tmp.path()),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path,
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::clone(&shutdown),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    };

    {
        let mut store = state.audit.lock().unwrap();
        store
            .append(&crate::audit::AuditEvent {
                event_kind: EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "test",
                decision: AuditDecision::Allow,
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
            .expect("test: unexpected audit error");
    }

    assert!(
        !persist_audit(&state),
        "persist_audit reports that the state is not on disk"
    );

    let store = state.audit.lock().unwrap();
    store
        .verify_chain()
        .expect("hash chain valid post-sanitize persist_audit");
    assert!(store.len() >= 2, "POLICY_ALLOW + GATEWAY_AUDIT_FAILURE");
}

// -- The cap of the chain in the daemon (I-41) --
//
// The cells `emit_ks_reload_audit_at_cap_*` ABOVE check the largest length of a field (I-44) and
// NOT this cap: the same name for two different limits.
//
// KILL_SWITCH_RELOAD has the normal cap (PP-1 in `INVARIANTS` I-41; `is_cap_exempt` of
// `audit_record.rs::EventKind`), since requests can cause it. So at the cap, with the mutex of the
// chain held, the chain MUST rotate (`Rotate` with a rotation context) or the daemon must stop
// (`Stop`, stage 4 of I-3). It never silently writes into the reserve.
//
// The cells set the counter to `audit::AUDIT_NORMAL_CAP_BYTES` itself (`set_total_bytes_for_test`)
// and do not compute it again. The value of that constant is checked in the cells of `audit`.

#[test]
fn emit_ks_reload_at_byte_cap_under_rotate_rotates_daemon_path() {
    // PP-1 in the regime `Rotate`: at the cap the chain rotates under the mutex already held (the
    // mutex, then the flock, I-41). There is an archive and a pivot, and the record comes AFTER the
    // pivot in the new chain. The daemon does NOT stop: a rotation is how a flood of records is
    // meant to be handled.
    let state = test_proxy_state();
    // ⛔ The archives go into a TempDir of their OWN. The folder of the state is not removed after
    // the run, and with a PID used again the archives of an earlier run would be counted here.
    let tmp_archive = crate::test_support::tempdir().expect("T4: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    assert!(
        !archive_dir.exists(),
        "T4 precondition: archive_dir does not exist before the act"
    );
    // One record, so that the rotation has something to archive.
    audit_proxy_deny(
        &state,
        "u_seed",
        AuditReason::InvalidJson,
        "pre-rotation record",
    );
    {
        let mut audit = state.audit.lock().expect("test: audit lock");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }

    emit_ks_reload_audit(&state, AuditReason::FailClosed, "byte-cap probe");

    // It rotates and does not stop.
    assert!(
        !state.shutdown.is_triggered(),
        "Rotate+ctx at the cap rotates: audit_failure_stop must NOT fire"
    );
    // Exactly ONE archive. Every entry of the folder MUST have the name of an archive, so that
    // another file is not counted silently.
    let archives: Vec<String> = std::fs::read_dir(&archive_dir)
        .expect("archive dir created by rotation")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for name in &archives {
        assert!(
            name.starts_with("audit-") && name.ends_with(".json"),
            "T4: a foreign entry in archive_dir: {name:?}"
        );
    }
    assert_eq!(archives.len(), 1, "exactly one archive: {archives:?}");
    // The memory has the pivot and the record.
    let audit = state.audit.lock().expect("test: audit lock");
    assert_eq!(
        audit.len(),
        2,
        "RAM after the rotation = pivot + new RELOAD"
    );
    let records = audit.records();
    assert_eq!(
        records[0].event_kind, "AUDIT_ROTATION_PIVOT",
        "record 0 of the new generation is the pivot"
    );
    assert_eq!(
        records[1].event_kind, "KILL_SWITCH_RELOAD",
        "the RELOAD that triggered it comes AFTER the pivot (39.15)"
    );
    assert_eq!(records[1].reason_code, "FAIL_CLOSED");
    audit
        .verify_chain()
        .expect("the live chain is valid after the rotation");
    drop(audit);
    // Save the record to the FILE before the whole chain is checked. Otherwise that check would
    // only cover the archive and the pivot, which are valid alone. The file is looked at as well,
    // since a save that did nothing would not show there.
    assert!(
        persist_audit(&state),
        "persist_audit reports the state on disk"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "persist_audit after the rotation must succeed"
    );
    let on_disk =
        crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
            .expect("T5: the live file loads");
    assert_eq!(
        on_disk.records().len(),
        2,
        "T5: the file has the pivot and the RELOAD"
    );
    assert_eq!(
        on_disk.records()[1].event_kind,
        "KILL_SWITCH_RELOAD",
        "T5: the RELOAD is in the chain of the file"
    );
    // The whole chain from its beginning on, across the archive and the pivot.
    crate::audit::verify_chain_with_archives(
        &state.audit_path,
        &archive_dir,
        &DAEMON_AUDIT_KEY,
        &crate::report::Sink::Direct,
    )
    .expect("the chain across the archive is valid after the rotation by the daemon");
}

#[test]
fn emit_ks_reload_at_byte_cap_under_stop_stops_via_audit_failure() {
    // PP-1 in the regime `Stop`: at the cap the record is refused BEFORE anything is changed, and
    // the daemon stops (stage 4 of I-3). GATEWAY_AUDIT_FAILURE is exempt and goes into the reserve.
    //
    // The cell sets a rotation context, since the start ALWAYS does (`cli_boot.rs::boot_i4_audit`).
    // Without one the regime `Rotate` would stop the daemon TOO, and the cell would not show that
    // `Stop` never rotates. The folder of the archives shows it: a rotation would have created it.
    //
    // ⛔ The cell runs in a thread with a deadline. If the mutex were not released before
    // `audit_failure_stop`, which takes it again, the thread would wait for itself for ever, since
    // the mutex is not reentrant; so the cell fails with a message instead of hanging. The deadline
    // says nothing about how fast it is.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    // A folder of the archives that does NOT exist yet, in a TempDir of its own.
    let tmp = crate::test_support::tempdir().expect("T1: tempdir");
    let archive_dir = tmp.path().join("audit-archive-stop");
    assert!(
        !archive_dir.exists(),
        "T1 precondition: archive_dir must not exist before the act"
    );

    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let archive_dir_probe = archive_dir.clone();
    let worker = std::thread::spawn(move || {
        let state = test_proxy_state();
        audit_proxy_deny(&state, "u_seed", AuditReason::InvalidJson, "pre-cap record");
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            audit.set_cap_regime(crate::audit::AuditCapRegime::Stop);
            audit.set_rotation_ctx(state.audit_path.clone(), archive_dir_probe.clone());
            audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
        }

        emit_ks_reload_audit(&state, AuditReason::FileActivated, "byte-cap probe");

        assert!(
            state.shutdown.is_triggered(),
            "Stop at the cap MUST set off stage 4 (despite ctx)"
        );
        assert_eq!(
            state.shutdown.reason(),
            Some(ShutdownReason::AuditFailure),
            "the reason of the stop is the error of the audit append"
        );
        let audit = state.audit.lock().expect("test: audit lock");
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "KILL_SWITCH_RELOAD"),
            "the RELOAD record must NOT be pushed (Err BEFORE any mutation)"
        );
        let failure = audit
            .records()
            .iter()
            .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
            .expect("the exempt GATEWAY_AUDIT_FAILURE must get into the reserve");
        assert_eq!(failure.reason_code, "AUDIT_APPEND_FAILED");
        assert_eq!(
            failure.detail,
            "KILL_SWITCH_RELOAD append: audit runtime cap reached, run 'gateway audit rotate'"
        );
        audit
            .verify_chain()
            .expect("the chain stays valid after the reject and the event of the failure");
        drop(audit);
        assert!(
            !archive_dir_probe.exists(),
            "Stop NEVER rotates: archive_dir must not have been created"
        );
        tx.send(()).expect("T1: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "HANG: the way to the stop under Stop is not done within {THREAD_TIMEOUT:?}: a \
             self-deadlock is suspected (is drop(audit) missing before audit_failure_stop? the \
             mutex is not reentrant)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let payload = worker
                .join()
                .expect_err("the worker ended without a send ⟹ a panic is expected");
            std::panic::resume_unwind(payload);
        }
    }
}

#[test]
fn emit_ks_reload_over_max_under_stop_stops_without_store_trace() {
    // Above the maximum the reserve is used up as well. The daemon only gets there if the start
    // loads a file that someone else has made larger, since loading sets the counter to the size of
    // the file.
    //
    // KILL_SWITCH_RELOAD is refused, and GATEWAY_AUDIT_FAILURE TOO, although it is exempt ("audit
    // failure event dropped"). What must hold:
    // - The daemon stops ALL THE SAME: that does not depend on the record of the failure.
    // - There is NO record of the failure in the chain. At the cap, in the cell above, it still
    //   fits into the reserve.
    //
    // One byte above the maximum is enough: every record adds at least one more.
    //
    // ⛔ A thread with a deadline, as in the cell above.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let tmp = crate::test_support::tempdir().expect("T6: tempdir");
    let archive_dir = tmp.path().join("audit-archive-over-max");
    assert!(
        !archive_dir.exists(),
        "T6 precondition: archive_dir must not exist before the act"
    );

    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let archive_dir_probe = archive_dir.clone();
    let worker = std::thread::spawn(move || {
        let state = test_proxy_state();
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "pre-over-max record",
        );
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            audit.set_cap_regime(crate::audit::AuditCapRegime::Stop);
            audit.set_rotation_ctx(state.audit_path.clone(), archive_dir_probe.clone());
            audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES + 1);
        }
        assert!(
            !state.shutdown.is_triggered(),
            "T6 precondition: the setup must not have set the trigger: the stop below MUST come \
             from the act (anchor of the causality)"
        );

        emit_ks_reload_audit(&state, AuditReason::FileActivated, "over-max probe");

        assert!(
            state.shutdown.is_triggered(),
            "the stop MUST come despite the double error: the trigger does not depend on the \
             record of the failure"
        );
        assert_eq!(
            state.shutdown.reason(),
            Some(ShutdownReason::AuditFailure),
            "the reason of the stop is the error of the audit append"
        );
        let audit = state.audit.lock().expect("test: audit lock");
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "KILL_SWITCH_RELOAD"),
            "RELOAD must NOT be pushed (Err BEFORE any mutation)"
        );
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE"),
            "above MAX the exempt append of the FAILURE is rejected too: a stop WITHOUT a trace in \
             the store (a pinned gap of the forensics; in the twin at the cap the FAILURE is \
             booked)"
        );
        assert_eq!(
            audit.len(),
            1,
            "the store is EXACTLY unchanged = only the seed (no half state)"
        );
        assert_eq!(
            audit.records()[0].event_kind,
            "PROXY_REQUEST_DENY",
            "record 0 is the seed"
        );
        audit
            .verify_chain()
            .expect("the chain stays valid after the double reject");
        drop(audit);
        assert!(
            !archive_dir_probe.exists(),
            "no rotation (the RELOAD is rejected under Stop; exempt knows no RotateFirst)"
        );
        tx.send(()).expect("T6: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "HANG: the way to the stop above MAX is not done within {THREAD_TIMEOUT:?}: a \
             self-deadlock is suspected (is drop(audit) missing before audit_failure_stop? the \
             mutex is not reentrant)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let payload = worker
                .join()
                .expect_err("the worker ended without a send ⟹ a panic is expected");
            std::panic::resume_unwind(payload);
        }
    }
}

#[test]
fn emit_ks_reload_rotation_err_stops_via_audit_failure_io_class() {
    // The rotation fails: the folder of the archives would lie UNDER a regular file, so creating it
    // gives ENOTDIR (`audit_rotation.rs::ensure_archive_dir`). That comes before anything is moved,
    // so the rotation leaves nothing on disk, neither a temporary file nor an archive, and the
    // chain is not wedged.
    //
    // The error arrives as "in-process audit rotation failed", and the daemon stops (stage 4 of
    // I-3). The record of the failure IS booked, since the save before the rotation has set the
    // counter to the size of the file.
    //
    // What the cell checks: the stop, a detail that names the folder and not the cap, and a further
    // record, which a wedged chain would refuse.
    //
    // ⛔ A thread with a deadline, as in the cells above.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let tmp = crate::test_support::tempdir().expect("T7: tempdir");
    let blocker = tmp.path().join("blocker-file");
    std::fs::write(&blocker, b"not a dir").expect("T7: create the blocker");
    let archive_dir = blocker.join("audit-archive");
    assert!(
        blocker.is_file(),
        "T7 precondition: the blocker MUST be a regular file (it causes ENOTDIR every time)"
    );
    assert!(
        !archive_dir.exists(),
        "T7 precondition: archive_dir must not exist before the act"
    );

    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let blocker_probe = blocker.clone();
    let archive_dir_probe = archive_dir.clone();
    let worker = std::thread::spawn(move || {
        let state = test_proxy_state();
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "pre-rotation-err record",
        );
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            // The regime stays `Rotate`, the default: only there the record causes a rotation.
            audit.set_rotation_ctx(state.audit_path.clone(), archive_dir_probe.clone());
            audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
        }
        assert!(
            !state.shutdown.is_triggered(),
            "T7 precondition: the setup must not have set the trigger: the stop below MUST come \
             from the act (anchor of the causality)"
        );

        emit_ks_reload_audit(&state, AuditReason::FailClosed, "rotation-err probe");

        assert!(
            state.shutdown.is_triggered(),
            "an Err of the rotation MUST end in stage 4 (the Err goes push_record → emit → \
             audit_failure_stop)"
        );
        assert_eq!(
            state.shutdown.reason(),
            Some(ShutdownReason::AuditFailure),
            "the reason of the stop is the error of the audit append"
        );
        {
            let audit = state.audit.lock().expect("test: audit lock");
            assert!(
                !audit
                    .records()
                    .iter()
                    .any(|r| r.event_kind == "KILL_SWITCH_RELOAD"),
                "RELOAD must NOT be pushed (Err of the rotation BEFORE the commit)"
            );
            assert!(
                !audit
                    .records()
                    .iter()
                    .any(|r| r.event_kind == "AUDIT_ROTATION_PIVOT"),
                "no pivot in RAM: the rotation did not take place"
            );
            let failure = audit
                .records()
                .iter()
                .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
                .expect(
                    "the exempt record of the FAILURE must be booked (the counter is healed, the \
                     reserve is free)",
                );
            assert_eq!(failure.reason_code, "AUDIT_APPEND_FAILED");
            assert_eq!(
                failure.detail,
                format!(
                    "KILL_SWITCH_RELOAD append: {}",
                    rotation_without_a_folder(&archive_dir_probe)
                )
            );
            assert_eq!(audit.len(), 2, "store = seed + FAILURE, nothing half");
            audit
                .verify_chain()
                .expect("the chain stays valid after the Err of the rotation");
        }
        // The chain is not wedged: a further record is accepted. A wedged chain would refuse it and
        // stay at two records.
        audit_proxy_deny(
            &state,
            "u_post",
            AuditReason::InvalidJson,
            "store usable after early rotation err",
        );
        {
            let audit = state.audit.lock().expect("test: audit lock");
            assert_eq!(
                audit.len(),
                3,
                "the next push succeeds: the Err of ensure does NOT wedge the store"
            );
        }
        // The rotation has left NOTHING on disk.
        assert!(
            !archive_dir_probe.exists(),
            "archive_dir must not have been created (ensure failed)"
        );
        assert!(
            blocker_probe.is_file(),
            "the blocker is still a file (nothing was rebuilt in silence)"
        );
        let rotate_tmp = state.audit_path.with_extension("json.rotate-tmp");
        assert!(
            !rotate_tmp.exists(),
            "no .rotate-tmp artifact: step a of the core comes BEFORE phase 1 (the path is derived \
             as in audit_rotation::rotate_tmp_path)"
        );
        let on_disk =
            crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                .expect("the live file loads (the save before the core wrote it)");
        assert_eq!(
            on_disk.records().len(),
            1,
            "live = exactly the seed (the FAILURE only in RAM, no save after it)"
        );
        assert_eq!(
            on_disk.records()[0].event_kind,
            "PROXY_REQUEST_DENY",
            "live record 0 is the seed"
        );
        tx.send(()).expect("T7: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "HANG: the way to the stop after the Err of the rotation is not done within \
             {THREAD_TIMEOUT:?}: a self-deadlock is suspected (is drop(audit) missing before \
             audit_failure_stop? the mutex is not reentrant)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let payload = worker
                .join()
                .expect_err("the worker ended without a send ⟹ a panic is expected");
            std::panic::resume_unwind(payload);
        }
    }
}

// -- The cap of the chain with requests (I-41) --
//
// A buffer collects what a request books, and it goes into the chain as a whole
// (`merge_temp_audit`). If the chain is above its cap after that, it rotates (`rotate`), or the
// daemon stops (`stop`).

/// Asks `state` for a tunnel that the policy does not permit, and checks that the client gets its
/// denial.
fn request_a_denied_tunnel(state: &ProxyState) {
    let (_client, server) = UnixStream::pair().expect("fixture: socket pair");
    let handled = serve_tunnel(
        &format!("uid:{}", own_uid()),
        DestinationId("dst_echo"),
        &server,
        state,
        &state.active(),
        &some_caller(),
    );
    let Handled::Respond(resp) = handled else {
        panic!("a denied tunnel answers, it never turns raw");
    };
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["reason_code"], "PolicyDeny", "{v}");
}

/// The daemon of `state` stops at the cap: after `trail` the chain has only GATEWAY_AUDIT_FAILURE,
/// which names `place` and the cause.
fn assert_stopped_at_the_cap(state: &ProxyState, trail: &[&str], place: &str) {
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the daemon stops"
    );
    let audit = state.audit.lock().expect("chain lock");
    let (failure, before) = audit.records().split_last().expect("the failure is booked");
    let before: Vec<&str> = before.iter().map(|r| r.event_kind.as_str()).collect();
    assert_eq!(before, trail, "the whole trail is booked");
    assert_eq!(
        (
            failure.event_kind.as_str(),
            failure.reason_code.as_str(),
            failure.detail.clone()
        ),
        (
            "GATEWAY_AUDIT_FAILURE",
            "AUDIT_APPEND_FAILED",
            format!("{place}: audit runtime cap reached, run 'gateway audit rotate'")
        )
    );
}

/// If a denied tunnel lifts the chain above its cap in the regime `rotate`, all of its records are
/// in exactly one archive, the new chain begins with the pivot, and the daemon goes on.
#[test]
fn a_denied_tunnel_over_the_cap_rotates_and_the_daemon_goes_on() {
    let state = tunnel_state_without_tunnel_cap();
    let archive_dir = fill_to_the_cap(&state, crate::audit::AuditCapRegime::Rotate);

    request_a_denied_tunnel(&state);

    assert_eq!(
        kinds_in(&state.audit.lock().expect("chain lock")),
        ["AUDIT_ROTATION_PIVOT"],
        "the chain begins anew"
    );
    let archives: Vec<std::path::PathBuf> = std::fs::read_dir(&archive_dir)
        .expect("the archive folder reads")
        .map(|entry| entry.expect("the archive folder lists").path())
        .collect();
    assert_eq!(archives.len(), 1, "exactly one archive: {archives:?}");
    let archived = AuditStore::load_from_file(&archives[0], Some(&DAEMON_AUDIT_KEY))
        .expect("the archive loads");
    assert_eq!(kinds_in(&archived), ["POLICY_DENY", "TUNNEL_OPEN"]);
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
}

/// If a denied tunnel lifts the chain above its cap in the regime `stop`, the daemon stops: after
/// all records of the tunnel GATEWAY_AUDIT_FAILURE names the place and the cause, and there is no
/// archive.
#[test]
fn a_denied_tunnel_over_the_cap_stops_the_daemon_in_the_regime_stop() {
    let state = tunnel_state_without_tunnel_cap();
    let archive_dir = fill_to_the_cap(&state, crate::audit::AuditCapRegime::Stop);

    request_a_denied_tunnel(&state);

    assert_stopped_at_the_cap(
        &state,
        &["POLICY_DENY", "TUNNEL_OPEN"],
        "tunnel temp-audit merge (deny)",
    );
    assert!(!archive_dir.exists(), "`stop` never rotates");
}

/// If the rotation that a denied tunnel causes fails, the daemon stops: after all records of the
/// tunnel GATEWAY_AUDIT_FAILURE names the place and the cause.
///
/// Fixture trap: the folder of the archives would lie under a file, so it cannot be created.
#[test]
fn a_denied_tunnel_over_the_cap_stops_the_daemon_when_its_rotation_fails() {
    let state = tunnel_state_without_tunnel_cap();
    fill_to_the_cap(&state, crate::audit::AuditCapRegime::Rotate);
    let no_folder = state.audit_path.with_file_name("no-folder");
    std::fs::write(&no_folder, b"").expect("fixture: a file in place of the folder");
    let archive_dir = no_folder.join("audit-archive");
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());

    request_a_denied_tunnel(&state);

    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the daemon stops"
    );
    let audit = state.audit.lock().expect("chain lock");
    assert_eq!(
        kinds_in(&audit),
        ["POLICY_DENY", "TUNNEL_OPEN", "GATEWAY_AUDIT_FAILURE"]
    );
    let failure = audit.records().last().expect("the failure is booked");
    assert_eq!(
        failure.detail,
        format!(
            "tunnel temp-audit merge (deny): {}",
            rotation_without_a_folder(&archive_dir)
        )
    );
}

/// The cause of a failed rotation whose folder of the archives, `archive_dir`, would lie under a
/// file.
fn rotation_without_a_folder(archive_dir: &std::path::Path) -> String {
    format!(
        "I/O error: in-process audit rotation failed: archive_dir setup failed: create: {} (path: \
         {})",
        std::io::Error::from_raw_os_error(libc::ENOTDIR),
        archive_dir.display()
    )
}

/// If a permitted tunnel lifts the chain above its cap in the regime `stop`, it does not open: the
/// client gets `AuditFailure` instead of the `101`, and the daemon stops. The decision and the
/// reason are on disk.
#[test]
fn an_allowed_tunnel_over_the_cap_does_not_open_in_the_regime_stop() {
    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 0));
    fill_to_the_cap(&state, crate::audit::AuditCapRegime::Stop);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let v = tunnel_open_expect_denied(&client);

    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    handle.join().expect("handler returns");
    echo.join().expect("fixture: the echo server ends");
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the daemon stops"
    );
    let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("the chain on disk loads");
    assert_eq!(
        kinds_in(&disk),
        ["POLICY_ALLOW", "TUNNEL_OPEN", "GATEWAY_AUDIT_FAILURE"]
    );
}

/// If an AI request lifts the chain above its cap in the regime `stop`, the client gets its answer,
/// and the daemon stops. The disk has the same records as below the cap, and after them the reason.
///
/// Fixture trap: the port of the provider is closed, so the request ends at the egress, after the
/// decision, the key and AI_REQUEST_INTENT.
#[test]
fn an_ai_request_over_the_cap_is_answered_and_stops_the_daemon_in_the_regime_stop() {
    let ask = |state: &ProxyState| {
        let req = AiProxyRequest::parse(
            br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
        )
        .expect("fixture: the request parses");
        let subject_id = format!("uid:{}", own_uid());
        let resp = route_request(&subject_id, &req, state, &state.active());
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
        assert_eq!(v["reason_code"], "EgressError", "{v}");
    };
    let (below, below_dir) = real_provider_secret_state("ai-below-the-cap");
    ask(&below);
    let (state, dir) = real_provider_secret_state("ai-at-the-cap");
    fill_to_the_cap(&state, crate::audit::AuditCapRegime::Stop);

    ask(&state);

    let below = below.audit.lock().expect("fixture: chain lock");
    let trail = kinds_in(&below);
    assert!(
        trail.contains(&"AI_REQUEST_INTENT"),
        "fixture: the request reaches the provider: {trail:?}"
    );
    assert_stopped_at_the_cap(&state, &trail, "temp-audit merge (ai path)");
    let disk = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("the chain on disk loads");
    assert_eq!(
        kinds_in(&disk),
        kinds_in(&state.audit.lock().expect("chain lock")),
        "the disk carries the chain"
    );
    for dir in [below_dir, dir] {
        crate::test_support::remove_fixture_dir(&dir);
    }
}

/// If the end of a tunnel lifts the chain above its cap in the regime `stop`, its TUNNEL_CLOSE is
/// in the chain, and the daemon stops.
#[test]
fn the_end_of_a_tunnel_over_the_cap_stops_the_daemon_in_the_regime_stop() {
    let state = tunnel_state_without_tunnel_cap();
    fill_to_the_cap(&state, crate::audit::AuditCapRegime::Stop);

    book_tunnel_close(
        &state,
        &state.active(),
        "proxy",
        "dst_echo",
        TunnelEnd::ClientClosed,
        &tunnel_close_detail(TunnelBytes::NONE, ack::AckDuration::NO_ACK, "conn:1"),
        "tunnel close merge",
    );

    assert_stopped_at_the_cap(&state, &["TUNNEL_CLOSE"], "tunnel close merge");
}

/// If the end of a stream lifts the chain above its cap in the regime `stop`, its AI_REQUEST_RESULT
/// is in the chain, and the daemon stops.
#[test]
fn the_end_of_a_stream_over_the_cap_stops_the_daemon_in_the_regime_stop() {
    let state = test_proxy_state();
    fill_to_the_cap(&state, crate::audit::AuditCapRegime::Stop);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"},"stream":true}"#,
    )
    .expect("fixture: the request parses");

    book_stream_result(
        &state,
        &state.active(),
        Asker {
            subject_id: "proxy",
            who: "conn:1",
        },
        &req,
        "allow_anthropic",
        StreamClose {
            http_status: 200,
            bytes_out: 0,
            duration: ack::AckDuration::NO_ACK,
            reason: StreamEnd::Completed,
        },
    );

    assert_stopped_at_the_cap(&state, &["AI_REQUEST_RESULT"], "stream result merge");
}

/// Requests cause the warning too: if a buffer lifts the chain above 80 % of its cap, there is one
/// warning after it, and no second one after the next buffer.
#[test]
fn merge_temp_audit_warns_once_at_80_percent_of_the_cap() {
    let mut chain = KeyedChain::new(&DAEMON_AUDIT_KEY);
    chain.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES / 100 * 85);
    let shared = Mutex::new(chain);

    for _ in 0..2 {
        let mut temp = RequestBuffer::new();
        temp.push(&admin_test_event(EventKind::NetEgressDeny, ""));
        super::merge_temp_audit(&shared, temp).expect("below the cap");
    }

    let chain = shared.lock().expect("chain lock");
    let warnings: Vec<&str> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind == "AUDIT_CAP_WARN")
        .map(|r| r.reason_code.as_str())
        .collect();
    assert_eq!(warnings, ["AUDIT_CAP_WARN_80"]);
}

#[test]
fn sim_cap_rotation_vs_persist_audit_no_deadlock() {
    // A rotation and a save at the same time do not wait for each other for ever, since both take
    // the mutex of the chain first and the flock after it (I-41). One thread rotates again and
    // again: a record at the cap makes `rotate_for_cap` wait for the flock under the mutex. The
    // other one saves with `persist_audit` meanwhile. If that took the flock first, both would be
    // stuck.
    //
    // ⛔ LIMIT: the order follows from the order of the lines in the code; the cell only notices
    // when it is broken. It waits with a deadline, so it then fails with a message instead of
    // hanging.
    //
    // Setting the counter and appending happen under ONE lock, so no save can set the counter back
    // in between: EVERY round rotates, and the number of archives is known EXACTLY.
    //
    // The saving thread runs until the rotating one has ended, so the two overlap all the time. How
    // many rounds it manages depends on the scheduler and is only shown in the message.
    const ROTATOR_ITERS: usize = 16;
    // Far more than the cell needs; the deadline says nothing about how fast it is.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

    let state = std::sync::Arc::new(test_proxy_state());
    // A TempDir of its own, as in `emit_ks_reload_at_byte_cap_under_rotate_rotates_daemon_path`.
    let tmp_archive = crate::test_support::tempdir().expect("T4: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    assert!(
        !archive_dir.exists(),
        "T4 precondition: archive_dir does not exist before the act"
    );
    audit_proxy_deny(
        &state,
        "u_seed",
        AuditReason::InvalidJson,
        "pre-rotation record",
    );
    {
        let mut audit = state.audit.lock().expect("test: audit lock");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
    }

    // One rotation before the threads start: it shows that a record at the cap really rotates.
    {
        let mut audit = state.audit.lock().expect("test: audit lock");
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    audit_proxy_deny(
        &state,
        "u_pre",
        AuditReason::InvalidJson,
        "deterministic first rotation",
    );
    // Only archives are in the folder, exactly one.
    let warmup_archives: Vec<String> = std::fs::read_dir(&archive_dir)
        .expect("archive dir created by warmup rotation")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for name in &warmup_archives {
        assert!(
            name.starts_with("audit-") && name.ends_with(".json"),
            "T4: a foreign entry in archive_dir: {name:?}"
        );
    }
    assert_eq!(
        warmup_archives.len(),
        1,
        "the warmup rotates exactly once: {warmup_archives:?}"
    );

    // Both threads say through the channel that they have ended. The two counters only name in the
    // message how far each of them came; nothing is synchronized through them, so `Relaxed` is
    // enough.
    let rotator_progress = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let persister_progress = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Says that the rotating thread has ended. It is set by a drop, after a PANIC too; otherwise
    // the saving thread would run on for ever, and the cell would wrongly report a deadlock.
    let rotator_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    struct SetOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let (tx, rx) = std::sync::mpsc::channel::<&'static str>();
    let rotator = {
        let state = std::sync::Arc::clone(&state);
        let progress = std::sync::Arc::clone(&rotator_progress);
        let done = std::sync::Arc::clone(&rotator_done);
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _done_guard = SetOnDrop(done);
            for i in 0..ROTATOR_ITERS {
                // Setting the counter and appending under ONE lock, so every round is at the cap.
                // The append is called directly for that, since `audit_proxy_deny` takes the lock
                // itself; from there on both go the same way.
                let mut audit = state.audit.lock().expect("rotator: audit lock");
                audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
                audit
                    .append(&AuditEvent {
                        event_kind: EventKind::ProxyRequestDeny,
                        policy_hash: state.active().checked.checked_policy().hash(),
                        subject_id: "u_rotator",
                        action: "",
                        decision: AuditDecision::Deny,
                        reason_code: AuditReason::InvalidJson,
                        detail: &format!("concurrent rotation iteration {i}"),
                        resource_ref: "",
                        provider: "",
                        provider_model_id: "",
                        token_in: 0,
                        token_out: 0,
                        token_total: 0,
                        tls_info: None,
                    })
                    .expect("rotator: the push at the cap must rotate and succeed");
                drop(audit);
                progress.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            tx.send("rotator").expect("test: channel send");
        })
    };
    let persister = {
        let state = std::sync::Arc::clone(&state);
        let progress = std::sync::Arc::clone(&persister_progress);
        let done = std::sync::Arc::clone(&rotator_done);
        let tx = tx.clone();
        std::thread::spawn(move || {
            // As long as the other thread rotates.
            while !done.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    persist_audit(&state),
                    "every persist under concurrency keeps the state on disk"
                );
                progress.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::thread::yield_now();
            }
            tx.send("persister").expect("test: channel send");
        })
    };
    drop(tx);

    let mut finished: Vec<&'static str> = Vec::new();
    let mut worker_gone = false;
    for _ in 0..2 {
        if worker_gone {
            break;
        }
        match rx.recv_timeout(THREAD_TIMEOUT) {
            Ok(label) => finished.push(label),
            // Disconnected is no deadlock: a thread has ended WITHOUT its message, so it has
            // panicked. The joins below hand on its own panic.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => worker_gone = true,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
                "DEADLOCK SUSPECTED: after {THREAD_TIMEOUT:?} only {finished:?} done (rotator \
                 {}/{ROTATOR_ITERS}, persister {} rounds): it hangs at one of the TWO edges of the \
                 locks: rotate_for_cap waits for the flock under the mutex OR persist_audit holds \
                 them the other way round; is the order mutex→flock (I-41) violated?",
                rotator_progress.load(std::sync::atomic::Ordering::Relaxed),
                persister_progress.load(std::sync::atomic::Ordering::Relaxed)
            ),
        }
    }
    // A panic of a thread is handed on, so the cell fails with the message of that
    // thread.
    if let Err(payload) = rotator.join() {
        std::panic::resume_unwind(payload);
    }
    if let Err(payload) = persister.join() {
        std::panic::resume_unwind(payload);
    }
    // Disconnected without a panic cannot happen, since both senders live until their message. If
    // it did, the cell itself would be broken, and it says so.
    assert!(
        !worker_gone,
        "a fault of the cell itself: the channel is disconnected, but both workers ended without a \
         panic"
    );

    // Exactly one archive from the rotation before and ROTATOR_ITERS from the threads: every append
    // in the loop is at the cap and rotates exactly once, and a save never rotates. Fewer means
    // that a rotation was silently left out, more that one came twice.
    //
    // Counted AFTER the joins, when no temporary file of a rotation is there any more.
    let concurrency_archives: Vec<String> = std::fs::read_dir(&archive_dir)
        .expect("the archive dir exists since the warmup")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for name in &concurrency_archives {
        assert!(
            name.starts_with("audit-") && name.ends_with(".json"),
            "T4: a foreign entry in archive_dir: {name:?}"
        );
    }
    assert_eq!(
        concurrency_archives.len(),
        1 + ROTATOR_ITERS,
        "T3: exactly warmup + {ROTATOR_ITERS} rotations of the threads expected"
    );

    // The daemon has not stopped ...
    assert!(
        !state.shutdown.is_triggered(),
        "no audit_failure_stop while the threads run (reason={:?})",
        state.shutdown.reason()
    );
    // ... a further record is accepted, so the chain is not wedged ...
    audit_proxy_deny(
        &state,
        "u_post",
        AuditReason::InvalidJson,
        "store writable after concurrency",
    );
    assert!(
        !state.shutdown.is_triggered(),
        "the next push after the threads must succeed (the store is not wedged)"
    );
    // ... and the chain is valid, alone and across ALL archives.
    {
        let audit = state.audit.lock().expect("test: audit lock");
        audit
            .verify_chain()
            .expect("the live chain is valid after the threads");
    }
    assert!(
        persist_audit(&state),
        "persist_audit reports the state on disk"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "the final persist_audit must succeed"
    );
    crate::audit::verify_chain_with_archives(
        &state.audit_path,
        &archive_dir,
        &DAEMON_AUDIT_KEY,
        &crate::report::Sink::Direct,
    )
    .expect("the chain across the archives is valid after the threads");
}
