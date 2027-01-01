//! `persist_audit` when writing fails: the shutdown it triggers, the record of the failure, and the
//! merge without the lock.
//! Included via `#[path]` in `proxy_sim_tests.rs` (`mod save_failure`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::sim` here, NOT `proxy`.

use super::*;

// -- Stage 4 of I-3: fail-closed when the audit cannot be saved --

#[test]
fn persist_audit_triggers_shutdown_on_save_failure() {
    // If `persist_audit` cannot write to the disk, the shutdown MUST be triggered, so the gateway
    // stops. Otherwise an attacker could fill the disk, and the gateway would go on without an
    // audit.
    //
    // Here the directory of the audit does not exist, so neither the lock can be taken nor the file
    // be written.
    let tmp = crate::test_support::fresh_private_dir("gw-s4-test");

    let shutdown = std::sync::Arc::new(ShutdownFlag::new());
    let state = ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: test_config_policy(),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        // The directory does not exist.
        audit_path: std::path::PathBuf::from("/nonexistent/directory/audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::clone(&shutdown),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    };

    // Not triggered before.
    assert!(
        !shutdown.is_triggered(),
        "shutdown must NOT be triggered before persist"
    );

    // One record, so that there is something to save.
    {
        let mut store = state.audit.lock().unwrap();
        store
            .append(&crate::audit::AuditEvent {
                event_kind: crate::audit::EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "test",
                decision: crate::audit::AuditDecision::Allow,
                reason_code: crate::audit::AuditReason::None,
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

    // The save fails.
    assert!(
        !persist_audit(&state),
        "persist_audit reports that the state is not on disk"
    );

    // Now it is triggered.
    assert!(
        shutdown.is_triggered(),
        "shutdown MUST be triggered after persist failure (stage 4, fail-closed)"
    );

    // The failure is booked in memory.
    let store = state.audit.lock().unwrap();
    let failure_event = store
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE");
    assert!(
        failure_event.is_some(),
        "GATEWAY_AUDIT_FAILURE event must exist in memory"
    );
    assert_eq!(
        failure_event.unwrap().reason_code,
        "AUDIT_PERSIST_FAILED",
        "reason_code must be AUDIT_PERSIST_FAILED"
    );
}

#[test]
fn persist_audit_no_shutdown_on_success() {
    // The counterpart: if `persist_audit` succeeds, the shutdown must NOT be triggered.
    let tmp = crate::test_support::tempdir().unwrap();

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
        // A directory that can be written.
        audit_path: tmp.path().join("audit.json"),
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
                event_kind: crate::audit::EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "test",
                decision: crate::audit::AuditDecision::Allow,
                reason_code: crate::audit::AuditReason::None,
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
        persist_audit(&state),
        "persist_audit reports the state on disk"
    );

    // Not triggered.
    assert!(
        !shutdown.is_triggered(),
        "shutdown must NOT be triggered on successful persist (control)"
    );
}

// -- `persist_audit` with and without the lock --
//
// Every decision MUST be booked (I-3). `persist_audit` can take the lock or not, and the save can
// succeed or not. The two cells above cover "lock and save" and "neither"; the next one saves
// without the lock, and the one after it has the lock and cannot save.

#[test]
fn persist_audit_merges_without_the_lock_when_the_lock_fails() {
    // If the lock cannot be taken, `persist_audit` merges the disk without it: the record of
    // another writer stays on disk, the own one follows it, and the shutdown is NOT triggered.
    //
    // ⛔ FIXTURE TRAP: the path of the lock (audit.json.lock) is a DIRECTORY, so opening it fails
    // with EISDIR, while the file of the audit next to it can be written. The record of the other
    // writer has the key of the daemon.
    let tmp = crate::test_support::tempdir().unwrap();
    let audit_path = tmp.path().join("audit.json");
    {
        let mut other = KeyedChain::new(&DAEMON_AUDIT_KEY);
        other
            .append(&crate::audit::AuditEvent {
                event_kind: crate::audit::EventKind::KillSwitchArmed,
                policy_hash: "test_hash",
                subject_id: "uid:1000",
                action: "",
                decision: crate::audit::AuditDecision::None,
                reason_code: crate::audit::AuditReason::None,
                detail: "written by another writer",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: the other writer appends");
        other
            .save_to_file(&audit_path)
            .expect("fixture: the other writer saves");
    }
    std::fs::create_dir(tmp.path().join("audit.json.lock")).unwrap();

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
                event_kind: crate::audit::EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "ai.request",
                decision: crate::audit::AuditDecision::Allow,
                reason_code: crate::audit::AuditReason::CapabilityMatched,
                detail: "request-before-flock-fail",
                resource_ref: "",
                provider: "test",
                provider_model_id: "test-1",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("test: unexpected audit error");
    }

    assert!(
        persist_audit(&state),
        "the merge without the lock keeps the state on disk"
    );
    assert!(
        !shutdown.is_triggered(),
        "a merge without the lock stops nothing"
    );
    let disk_store = AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY)).unwrap();
    assert_eq!(
        disk_store
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["KILL_SWITCH_ARMED", "POLICY_ALLOW"],
        "the record of the other writer stays on disk, the own one follows it"
    );
    disk_store
        .verify_chain()
        .expect("the chain on disk verifies after the merge without the lock");
}

#[test]
fn persist_audit_flock_ok_merge_err_triggers_shutdown() {
    // If the lock is taken but the save fails, the shutdown MUST be triggered too (stage 4 of I-3).
    //
    // The files of the lock and of the audit are made first, and then the directory is read-only.
    // So the lock can be opened and the chain be merged. But the own record comes after that on
    // disk, so the file has to be written anew, and the temporary file for that cannot be made.
    use std::os::unix::fs::PermissionsExt;

    let tmp = crate::test_support::tempdir().unwrap();
    let dir = tmp.path();
    let audit_path = dir.join("audit.json");
    let lock_path = dir.join("audit.json.lock");

    // A chain with one record on disk, under the key of the daemon: without that key the merge
    // would fail already, and not the directory.
    {
        let mut seed = KeyedChain::new(&DAEMON_AUDIT_KEY);
        seed.append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::KillSwitchArmed,
            policy_hash: "test_hash",
            subject_id: "system",
            action: "test",
            decision: crate::audit::AuditDecision::None,
            reason_code: crate::audit::AuditReason::None,
            detail: "seed for merge",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
        seed.save_to_file(&audit_path).unwrap();
    }

    // The file of the lock must exist, so that it can be opened in a read-only directory.
    std::fs::write(&lock_path, b"").unwrap();

    // Read-only: no new files, but those that are there can be read and written.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    let (sink, lines) = crate::report::collector();
    let shutdown = std::sync::Arc::new(ShutdownFlag::new());
    let state = ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: test_config_policy(),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(dir),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: audit_path.clone(),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::clone(&shutdown),
        output: sink,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    };

    {
        let mut store = state.audit.lock().unwrap();
        store
            .append(&crate::audit::AuditEvent {
                event_kind: crate::audit::EventKind::PolicyAllow,
                policy_hash: "test_hash",
                subject_id: "test",
                action: "test",
                decision: crate::audit::AuditDecision::Allow,
                reason_code: crate::audit::AuditReason::None,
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

    let persisted = persist_audit(&state);

    // Writable again, so that the TempDir can be removed.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        !persisted,
        "persist_audit reports that the state is not on disk"
    );

    // Stage 4 of I-3.
    assert!(
        shutdown.is_triggered(),
        "shutdown MUST be triggered when flock OK but merge_and_save fails"
    );

    // The failure is booked in memory.
    let store = state.audit.lock().unwrap();
    let failure = store
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE");
    assert!(
        failure.is_some(),
        "GATEWAY_AUDIT_FAILURE event must exist in memory"
    );
    let failure = failure.unwrap();
    assert_eq!(
        failure.reason_code, "AUDIT_PERSIST_FAILED",
        "reason_code must be AUDIT_PERSIST_FAILED"
    );

    // The record names the way with the lock and not the one without it, and there is no warning
    // about the lock.
    let cause = format!(
        "audit chain not written: I/O error: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!(failure.detail, format!("merge_and_save: {cause}"));
    let lines = lines.lock().expect("fixture: collector lock");
    assert_eq!(
        lines
            .iter()
            .map(|(_, line)| line.clone())
            .collect::<Vec<_>>(),
        [format!("CRITICAL: audit persist — shutting down: {cause}")]
    );
}
