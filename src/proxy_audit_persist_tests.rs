//! Merging and saving the records of the daemon and the stop after a failure, as module tests: the
//! buffer of a request in the chain, the ends of `persist_audit` where even the record of the
//! failure is lost, the order of saving and reporting, and the lock that a merge does not take
//! again. Included via `#[path]` in `proxy_tests.rs` (`mod audit_persist`). ⛔ PATH TRAP: `super::`
//! is `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

#[cfg(feature = "mock-connector")]
#[test]
fn merge_temp_audit_concurrent_requests_chain_valid() {
    // Several threads run `route_request` with a mock provider at the same time. After that the
    // numbers have no gap, and the chain of hashes is valid.
    //
    // Nobody gets to the chain without its mutex, or it would not compile. What the cell checks is
    // that each merge computes seq and prev_hash in the shared chain; otherwise seq 0 would come
    // several times, or the chain would not verify.
    use std::sync::Arc;

    let state = Arc::new(mock_proxy_state(MockMode::Ok, 200));
    let n_threads = 8;
    let requests_per_thread = 3;

    let handles: Vec<_> = (0..n_threads)
        .map(|_| {
            let s = Arc::clone(&state);
            std::thread::spawn(move || {
                for _ in 0..requests_per_thread {
                    let body =
                        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
                    let req = AiProxyRequest::parse(body).unwrap();
                    let resp = route_request("u_admin", &req, &s, &s.active());
                    let v: serde_json::Value =
                        serde_json::from_slice(&resp.to_bytes()).unwrap();
                    assert_eq!(v["status"], "ok", "concurrent request must succeed");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread must not panic");
    }

    let audit = state.audit.lock().unwrap();
    let records = audit.records();

    // Each request books a decision, an intent and a result.
    let expected = n_threads * requests_per_thread * 3;
    assert_eq!(
        records.len(),
        expected,
        "expected {expected} audit records from {n_threads}×{requests_per_thread} requests"
    );

    // The numbers begin at 0 and have no gap.
    for (i, rec) in records.iter().enumerate() {
        assert_eq!(
            rec.seq, i as u64,
            "seq[{i}] must be {i}, got {} — concurrent merge corrupted sequence",
            rec.seq
        );
    }

    // The chain of hashes is valid.
    audit
        .verify_chain()
        .expect("hash chain must be valid after concurrent merge");
}

#[test]
fn merge_temp_audit_preserves_all_fields() {
    // On its way into the chain a record is converted by `BufferedEvent::new` and
    // `AuditEvent::from(&BufferedEvent)` in `audit_sink.rs` and by `EventText::from(&AuditEvent)`
    // in `audit_record.rs`, which writes kind, decision and reason in their wording.
    //
    // A new field in `AuditEvent` OR `BufferedEvent` does not compile there until it is converted
    // (they are taken apart without `..`). The cell checks that each field gets its OWN value:
    // every field has another one, those of the TLS info too.
    let mut temp = RequestBuffer::new();
    temp.push_at_for_test(
        &AuditEvent {
            event_kind: EventKind::AiRequestResult,
            policy_hash: "ph_test",
            subject_id: "subj_test",
            action: "act_test",
            decision: AuditDecision::Deny,
            reason_code: AuditReason::TransportError,
            detail: "det_test",
            resource_ref: "rr_test",
            provider: "prov_test",
            provider_model_id: "pmid_test",
            token_in: 111,
            token_out: 222,
            token_total: 333,
            tls_info: Some(crate::audit::TlsAuditInfo {
                cert_chain_sha256: "sha_test",
                tls_version: "tv_test",
                cipher_suite: "cs_test",
                sni: "sni_test",
                peer_addr: "pa_test",
            }),
        },
        "2001-02-03T04:05:06Z",
    );

    let shared = std::sync::Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY));
    super::merge_temp_audit(&shared, temp).expect("test: unexpected audit error");

    let store = shared.lock().unwrap();
    assert_eq!(
        store.records().len(),
        1,
        "exactly one record must be merged"
    );
    let rec = &store.records()[0];

    assert_eq!(rec.event_kind, "AI_REQUEST_RESULT");
    assert_eq!(rec.policy_hash, "ph_test");
    assert_eq!(rec.subject_id, "subj_test");
    assert_eq!(rec.action, "act_test");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "TRANSPORT_ERROR");
    assert_eq!(rec.detail, "det_test");
    assert_eq!(rec.resource_ref, "rr_test");
    assert_eq!(rec.provider, "prov_test");
    assert_eq!(rec.provider_model_id, "pmid_test");
    assert_eq!(rec.token_in, 111);
    assert_eq!(rec.token_out, 222);
    assert_eq!(rec.token_total, 333);
    assert_eq!(
        rec.ts, "2001-02-03T04:05:06Z",
        "ts must be preserved from temp (not regenerated)"
    );
    assert_eq!(
        rec.process_pid,
        std::process::id(),
        "process_pid must be set to daemon pid"
    );
    assert!(
        rec.hmac_present,
        "hmac_present must be true (the chain carries its key)"
    );

    // The fields of the chain, besides `verify_chain` below.
    assert_eq!(rec.seq, 0, "first merged record must have seq=0");
    assert_eq!(
        rec.prev_hash.len(),
        64,
        "prev_hash must be 64 hex chars (exact Genesis value pinned in audit_tests::genesis_hash_pinned_value)"
    );
    assert!(
        !rec.record_hash.is_empty(),
        "record_hash must be set by append"
    );
    assert!(
        !rec.record_hmac.is_empty(),
        "record_hmac must be set by append (the chain carries its key)"
    );

    let tls = rec
        .tls_info
        .as_ref()
        .expect("tls_info must survive merge — K1/K3: AuditEvent::from (audit_sink.rs)");
    assert_eq!(tls.cert_chain_sha256, "sha_test");
    assert_eq!(tls.tls_version, "tv_test");
    assert_eq!(tls.cipher_suite, "cs_test");
    assert_eq!(tls.sni, "sni_test");
    assert_eq!(tls.peer_addr, "pa_test");

    store
        .verify_chain()
        .expect("hash chain must be valid after merge");
}

#[test]
fn merge_temp_audit_preserves_tls_info_none() {
    // A record without TLS stays without it; it does not get an empty TLS info.
    let mut temp = RequestBuffer::new();
    temp.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: "ph_test",
        subject_id: "subj_test",
        action: "act_test",
        decision: AuditDecision::Deny,
        reason_code: AuditReason::TransportError,
        detail: "det_test",
        resource_ref: "rr_test",
        provider: "prov_test",
        provider_model_id: "pmid_test",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    });

    let shared = std::sync::Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY));
    super::merge_temp_audit(&shared, temp).expect("test: unexpected audit error");

    let store = shared.lock().unwrap();
    let rec = &store.records()[0];
    assert!(rec.tls_info.is_none(), "None must stay None through merge");
    store.verify_chain().expect("hash chain must be valid");
}

#[test]
fn merge_temp_audit_preserves_mixed_records_order() {
    // Several records, some with TLS and some without: each keeps its own TLS info, not only the
    // first one, and none gets that of another record.
    let mut temp = RequestBuffer::new();
    temp.push(&AuditEvent {
        event_kind: EventKind::PolicyAllow,
        policy_hash: "ph",
        subject_id: "s",
        action: "a",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "d0",
        resource_ref: "r",
        provider: "p",
        provider_model_id: "pm",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: Some(crate::audit::TlsAuditInfo {
            cert_chain_sha256: "sha0",
            tls_version: "tv0",
            cipher_suite: "cs0",
            sni: "sni0",
            peer_addr: "pa0",
        }),
    });
    temp.push(&AuditEvent {
        event_kind: EventKind::AiRequestIntent,
        policy_hash: "ph",
        subject_id: "s",
        action: "a",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "d1",
        resource_ref: "r",
        provider: "p",
        provider_model_id: "pm",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    });
    temp.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: "ph",
        subject_id: "s",
        action: "a",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "d2",
        resource_ref: "r",
        provider: "p",
        provider_model_id: "pm",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: Some(crate::audit::TlsAuditInfo {
            cert_chain_sha256: "sha2",
            tls_version: "tv2",
            cipher_suite: "cs2",
            sni: "sni2",
            peer_addr: "pa2",
        }),
    });

    let shared = std::sync::Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY));
    super::merge_temp_audit(&shared, temp).expect("test: unexpected audit error");

    let store = shared.lock().unwrap();
    let recs = store.records();
    assert_eq!(recs.len(), 3, "all three records must be merged");

    // The order stays.
    assert_eq!(recs[0].event_kind, "POLICY_ALLOW");
    assert_eq!(recs[1].event_kind, "AI_REQUEST_INTENT");
    assert_eq!(recs[2].event_kind, "AI_REQUEST_RESULT");

    // The numbers have no gap.
    assert_eq!(recs[0].seq, 0);
    assert_eq!(recs[1].seq, 1);
    assert_eq!(recs[2].seq, 2);

    // Each record has the hash of the one before, checked here besides `verify_chain`.
    assert_eq!(
        recs[0].prev_hash.len(),
        64,
        "R0.prev_hash must be 64 hex chars (the genesis value is pinned in audit_tests)"
    );
    assert_eq!(
        recs[1].prev_hash, recs[0].record_hash,
        "R1.prev_hash must chain to R0.record_hash"
    );
    assert_eq!(
        recs[2].prev_hash, recs[1].record_hash,
        "R2.prev_hash must chain to R1.record_hash"
    );

    // No two records have the same hash.
    assert!(!recs[0].record_hash.is_empty());
    assert_ne!(recs[0].record_hash, recs[1].record_hash);
    assert_ne!(recs[1].record_hash, recs[2].record_hash);
    assert_ne!(recs[0].record_hash, recs[2].record_hash);

    // The first one has its own TLS info.
    let t0 = recs[0].tls_info.as_ref().expect("R0 tls_info must survive");
    assert_eq!(t0.cert_chain_sha256, "sha0");
    assert_eq!(t0.peer_addr, "pa0");

    // The second one has none.
    assert!(recs[1].tls_info.is_none(), "R1 None must stay None");

    // The third one has its own and not that of the first.
    let t2 = recs[2].tls_info.as_ref().expect("R2 tls_info must survive");
    assert_eq!(t2.cert_chain_sha256, "sha2");
    assert_eq!(t2.peer_addr, "pa2");
    assert_ne!(t2.cert_chain_sha256, "sha0", "R2 must not bleed R0 values");

    store.verify_chain().expect("hash chain must be valid");
}

#[test]
fn merge_temp_audit_computes_hmac_in_shared_store() {
    // The buffer of a request has no key; the HMAC is computed in the chain with the key of the
    // daemon. After the merge the record says that it has one, it has 64 hex digits, and
    // `verify_chain` accepts it.
    //
    // A record without an HMAC would fail at both checks.
    let key = [0x5au8; 32]; // not zero, so that a missing key would show

    let mut temp = RequestBuffer::new();
    temp.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: "ph_k4",
        subject_id: "subj_k4",
        action: "act_k4",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "d_k4",
        resource_ref: "r_k4",
        provider: "p_k4",
        provider_model_id: "pm_k4",
        token_in: 10,
        token_out: 20,
        token_total: 30,
        tls_info: None,
    });

    let shared = std::sync::Mutex::new(KeyedChain::new(&key));

    super::merge_temp_audit(&shared, temp).expect("test: unexpected audit error");

    let store = shared.lock().unwrap();
    assert_eq!(store.records().len(), 1, "exactly one record merged");
    let rec = &store.records()[0];

    assert!(
        rec.hmac_present,
        "hmac_present must be true when shared has HMAC key"
    );
    assert!(
        !rec.record_hmac.is_empty(),
        "record_hmac must be computed when key is present"
    );
    assert_eq!(
        rec.record_hmac.len(),
        64,
        "HMAC-SHA256 hex must be 64 chars"
    );

    store
        .verify_chain()
        .expect("chain + HMAC must verify after merge_temp_audit");
}

#[test]
fn merge_temp_audit_hmac_tampering_detected_via_key_mismatch() {
    // Records merged under one key do not verify under another: loading the same chain with key2
    // fails, since the saved HMACs were computed with key1. An HMAC that was tampered with fails in
    // the same way: it is not the one that the key gives.
    let key1 = [0x5au8; 32];
    let key2 = [0xa5u8; 32]; // not key1

    let mut temp = RequestBuffer::new();
    temp.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: "ph",
        subject_id: "s",
        action: "a",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "det",
        resource_ref: "r",
        provider: "p",
        provider_model_id: "pm",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    });

    let shared = std::sync::Mutex::new(KeyedChain::new(&key1));

    super::merge_temp_audit(&shared, temp).expect("test: unexpected audit error");

    // With key1 it verifies.
    let dir = crate::test_support::tempdir().expect("test: tempdir");
    let path = dir.path().join("audit.json");
    {
        let mut store = shared.lock().unwrap();
        store
            .verify_chain()
            .expect("chain must verify with original key1");
        store.save_to_file(&path).expect("test: save");
    }

    // With key2 the hash of the record is right, since it only says THAT there is a key; its HMAC
    // is not.
    let result = AuditStore::load_from_file(&path, Some(&key2));
    assert!(
        matches!(
            result,
            Err(crate::audit::AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            })
        ),
        "verify_chain MUST fail when key changes after HMAC is computed: {result:?}"
    );
}

// -- persist_audit when the record of the failure is lost too --
//
// If a save fails, `persist_audit` books GATEWAY_AUDIT_FAILURE. Here even that append fails
// ("CRITICAL: audit failure event dropped"), once after a save with the lock and once after one
// without it. A third cell is the save without the lock above the maximum, which succeeds.
//
// Where the record of the failure is booked is checked in `proxy_sim_save_failure_tests.rs`:
// - `persist_audit_flock_ok_merge_err_triggers_shutdown`
// - `persist_audit_merges_without_the_lock_when_the_lock_fails` (here the save succeeds)
// - `persist_audit_triggers_shutdown_on_save_failure`
//
// How the cells cause this: a DIRECTORY in place of the lock file (opening it for writing gives
// EISDIR), a limit for the size of a file (`test_support::with_file_size_limit`) for the save, and
// a counter above the maximum (`set_total_bytes_for_test`), where even an exempt record is refused.
//
// Each cell runs in a thread with a deadline: if `audit_failure_stop` were called while the mutex
// is still held, it would wait for itself for ever, since the mutex is not reentrant.

#[test]
fn persist_audit_merge_err_over_max_double_fault_stops_without_trace() {
    // The merge succeeds and the save after it fails: a second writer, the CLI, has changed the
    // size of the file, so a merge is due, and an own new record makes writing necessary, which
    // fails at the limit for the size of a file BEFORE the rename. Taking the merge back restores
    // the counter as well, which is above the maximum, so GATEWAY_AUDIT_FAILURE is refused TOO,
    // although it is exempt.
    //
    // What must hold then:
    // 1. The daemon stops all the same: that does not depend on the record of the failure.
    // 2. There is no such record in the chain.
    // 3. The record of the CLI that was merged is taken back.
    // 4. The file stays as the CLI wrote it, since the save failed BEFORE the rename.
    //
    // In `persist_audit_flock_ok_merge_err_triggers_shutdown` the same save fails, and the record
    // of the failure is booked.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let (sink, lines) = crate::report::collector();
        let mut state = test_proxy_state();
        state.output = sink;
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "pre-merge-err record",
        );
        assert!(
            persist_audit(&state),
            "persist_audit reports the state on disk"
        );
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: persist#1 (it creates the file and the lock file) must succeed"
        );
        let seed_bytes = std::fs::metadata(&state.audit_path)
            .expect("precondition: the live file exists after persist#1")
            .len();
        // The CLI as a second writer: a real second chain that writes the same file whole. Its size
        // changes, so a merge is due.
        {
            let mut cli = crate::audit::AuditStore::load_from_file(
                &state.audit_path,
                Some(&DAEMON_AUDIT_KEY),
            )
            .expect("second writer, the CLI: the live file loads");
            cli.append(&AuditEvent {
                event_kind: EventKind::KillSwitchArmed,
                policy_hash: state.active().checked.checked_policy().hash(),
                subject_id: "u_cli",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "external cli event for merge",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("second writer, the CLI: append must succeed (total is small)");
            cli.save_to_file(&state.audit_path)
                .expect("second writer, the CLI: save must succeed");
        }
        let cli_bytes = std::fs::metadata(&state.audit_path)
            .expect("precondition: the live file exists after the save of the CLI")
            .len();
        assert_ne!(
            seed_bytes, cli_bytes,
            "precondition of the merge path: the save of the CLI MUST change the size of the file"
        );
        // Fixture trap: without an own new record the disk would have every record after the merge,
        // and the save would write nothing.
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "own record after the cli write",
        );
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES + 1);
        }
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: the setup must not have set the trigger: the stop below MUST come from \
             the act (anchor of the causality)"
        );

        assert!(
            !crate::test_support::with_file_size_limit(1, || persist_audit(&state)),
            "persist_audit reports that the state is not on disk"
        );

        assert!(
            state.shutdown.is_triggered(),
            "the stop MUST come despite the double error: the trigger does not depend on the \
             record of the failure"
        );
        assert_eq!(
            state.shutdown.reason(),
            Some(ShutdownReason::AuditFailure),
            "the reason of the stop is the error of the audit save"
        );
        {
            let lines = lines.lock().expect("fixture: collector lock");
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert_eq!(
                lines[0],
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "CRITICAL: audit persist — shutting down: audit chain not written: I/O \
                         error: {}",
                        std::io::Error::from_raw_os_error(libc::EFBIG)
                    )
                ),
                "the failed save is named"
            );
            assert_eq!(
                lines[1],
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "CRITICAL: audit failure event dropped: {}",
                        crate::audit::AuditError::RuntimeCapReached
                    )
                ),
                "the lost booking is named"
            );
        }
        let audit = state.audit.lock().expect("test: audit lock");
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE"),
            "above MAX the exempt append of the FAILURE is rejected too: a stop WITHOUT a trace in \
             the store (a pinned gap of the forensics)"
        );
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "KILL_SWITCH_ARMED"),
            "the rollback takes the merged record of the CLI back"
        );
        assert_eq!(
            audit.len(),
            2,
            "the store is EXACTLY as before the save = the seed and the own new record (no half \
             state of a merge)"
        );
        assert_eq!(
            audit.records()[0].event_kind,
            "PROXY_REQUEST_DENY",
            "record 0 is the seed"
        );
        assert_eq!(
            audit.records()[1].detail,
            "own record after the cli write",
            "record 1 is the own new record"
        );
        audit
            .verify_chain()
            .expect("the chain stays valid after the rollback and the double reject");
        drop(audit);
        let on_disk =
            crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                .expect("the live file loads (the failed save did not change it)");
        assert_eq!(
            on_disk.records().len(),
            2,
            "live file == what the CLI wrote (seed + ARMED): the failed save did not touch it"
        );
        assert_eq!(
            on_disk.records()[1].event_kind,
            "KILL_SWITCH_ARMED",
            "the external record of the CLI is unchanged in the file"
        );
        tx.send(()).expect("T11a: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "HANG: the way to the stop after the merge error is not done within \
             {THREAD_TIMEOUT:?}: a self-deadlock is suspected (audit_failure_stop under a held \
             guard? the mutex is not reentrant)"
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
fn persist_audit_without_the_lock_over_max_still_saves_and_heals_the_counter() {
    // If the lock fails while the counter is above the maximum, the save without the lock appends
    // the record that was not saved yet and sets the counter to the size of the file. The daemon
    // does not stop, the warning comes after the save, and the next record is accepted.
    //
    // ⛔ FIXTURE TRAP: the path of the lock becomes a directory only after the first save, whose
    // lock file is removed for that. The counter is set above the maximum only after the record
    // that is not saved.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let (state, seen) = state_seeing_each_line(test_proxy_state);
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "pre-over-max record",
        );
        assert!(
            persist_audit(&state),
            "persist_audit reports the state on disk"
        );
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: persist#1 must succeed"
        );
        audit_proxy_deny(
            &state,
            "u_second",
            AuditReason::InvalidHttpHead,
            "ram-only before flock err",
        );
        let lock_blocker = state.audit_path.with_extension("json.lock");
        std::fs::remove_file(&lock_blocker)
            .expect("preparation: remove the lock file that is there");
        std::fs::create_dir(&lock_blocker).expect("T11: create the blocker of the lock");
        assert!(
            lock_blocker.is_dir(),
            "precondition: the blocker of the lock MUST be a directory"
        );
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES + 1);
        }
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: the setup must not have set the trigger"
        );

        assert!(
            persist_audit(&state),
            "the merge without the lock keeps the state on disk"
        );

        assert!(
            !state.shutdown.is_triggered(),
            "above MAX the save without the lock does not fail: NO stop"
        );
        {
            let seen = seen.lock().expect("fixture: seen lock");
            assert_eq!(
                seen.iter()
                    .map(|at| (at.stream, at.line.clone()))
                    .collect::<Vec<_>>(),
                [(
                    crate::report::Stream::Stderr,
                    format!(
                        "warning: audit lock failed (continuing best-effort): {}",
                        crate::audit::AuditError::IoError(format!(
                            "cannot open audit.json.lock: {}",
                            std::io::Error::from_raw_os_error(libc::EISDIR)
                        ))
                    )
                )],
                "the save without the lock is named"
            );
            for at in seen.iter() {
                assert_eq!(
                    at.on_disk.as_deref(),
                    Some(
                        &[
                            "PROXY_REQUEST_DENY".to_string(),
                            "PROXY_REQUEST_DENY".to_string()
                        ][..]
                    ),
                    "the save stands on disk before each line: {at:?}"
                );
            }
        }
        {
            let audit = state.audit.lock().expect("test: audit lock");
            assert_eq!(audit.len(), 2, "RAM = Seed + u_second");
            audit
                .verify_chain()
                .expect("the chain stays valid after the save without the lock");
        }
        let on_disk =
            crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                .expect("the live file loads after the save without the lock");
        assert_eq!(
            on_disk.records().len(),
            2,
            "the save without the lock wrote what is in RAM"
        );
        // The save has set the counter to the size of the file, so the next record must be
        // accepted. Otherwise every further one would be refused as above the maximum.
        audit_proxy_deny(
            &state,
            "u_post",
            AuditReason::InvalidJson,
            "store usable after persist heals counter",
        );
        assert!(
            !state.shutdown.is_triggered(),
            "the next push after the counter is healed must succeed"
        );
        {
            let audit = state.audit.lock().expect("test: audit lock");
            assert_eq!(
                audit.len(),
                3,
                "the next push is committed: the point of the save has healed total"
            );
        }
        assert!(lock_blocker.is_dir(), "the blocker is still a directory");
        tx.send(()).expect("T11c: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("HANG: the save without the lock is not done within {THREAD_TIMEOUT:?}")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let payload = worker
                .join()
                .expect_err("the worker ended without a send ⟹ a panic is expected");
            std::panic::resume_unwind(payload);
        }
    }
}

#[test]
fn persist_audit_flock_and_save_err_over_max_stops_without_trace() {
    // The lock AND the save fail while the counter is above the maximum: appending fails at the
    // limit for the size of a file, and GATEWAY_AUDIT_FAILURE is refused, although it is exempt.
    // The daemon stops WITHOUT a record of the failure, both losses are named, and the file stays
    // as the first save left it.
    //
    // ⛔ FIXTURE TRAP: the record that is not saved is booked BEFORE the counter is set above the
    // maximum. The file is above the limit for its size since the first save, so not a single byte
    // can be appended.
    const THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let (sink, lines) = crate::report::collector();
        let mut state = test_proxy_state();
        state.output = sink;
        audit_proxy_deny(
            &state,
            "u_seed",
            AuditReason::InvalidJson,
            "pre-double-err record",
        );
        assert!(
            persist_audit(&state),
            "persist_audit reports the state on disk"
        );
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: persist#1 must succeed"
        );
        audit_proxy_deny(
            &state,
            "u_second",
            AuditReason::InvalidHttpHead,
            "ram-only before the double fault",
        );
        let lock_blocker = state.audit_path.with_extension("json.lock");
        std::fs::remove_file(&lock_blocker)
            .expect("preparation: remove the lock file that is there");
        std::fs::create_dir(&lock_blocker).expect("T11: create the blocker of the lock");
        assert!(
            lock_blocker.is_dir(),
            "precondition: the blocker of the lock MUST be a directory"
        );
        {
            let mut audit = state.audit.lock().expect("test: audit lock");
            audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES + 1);
        }
        assert!(
            !state.shutdown.is_triggered(),
            "precondition: the setup must not have set the trigger: the stop below MUST come from \
             the act (anchor of the causality)"
        );

        assert!(
            !crate::test_support::with_file_size_limit(1, || persist_audit(&state)),
            "persist_audit reports that the state is not on disk"
        );

        assert!(
            state.shutdown.is_triggered(),
            "the stop MUST come despite the double error (Err of the save ⟹ stage 4): the trigger \
             does not depend on the record of the failure"
        );
        let eisdir = || std::io::Error::from_raw_os_error(libc::EISDIR);
        assert_eq!(
            *lines.lock().expect("fixture: collector lock"),
            [
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "warning: audit lock failed (continuing best-effort): {}",
                        crate::audit::AuditError::IoError(format!(
                            "cannot open audit.json.lock: {}",
                            eisdir()
                        ))
                    )
                ),
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "CRITICAL: audit persist without lock — shutting down: audit chain not \
                         written: I/O error: append write failed: {}",
                        std::io::Error::from_raw_os_error(libc::EFBIG)
                    )
                ),
                (
                    crate::report::Stream::Stderr,
                    format!(
                        "CRITICAL: audit failure event dropped: {}",
                        crate::audit::AuditError::RuntimeCapReached
                    )
                ),
            ],
            "each loss is named, in the order of its arm"
        );
        assert_eq!(
            state.shutdown.reason(),
            Some(ShutdownReason::AuditFailure),
            "the reason of the stop is the error of the audit save"
        );
        let audit = state.audit.lock().expect("test: audit lock");
        assert!(
            !audit
                .records()
                .iter()
                .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE"),
            "above MAX the exempt append of the FAILURE is rejected too: a stop WITHOUT a trace in \
             the store (a pinned gap of the forensics)"
        );
        assert_eq!(
            audit.len(),
            2,
            "store = seed + u_second, no record of the FAILURE"
        );
        assert_eq!(
            audit.records()[0].event_kind,
            "PROXY_REQUEST_DENY",
            "record 0 is the seed"
        );
        audit
            .verify_chain()
            .expect("the chain stays valid after the double error");
        drop(audit);
        let on_disk =
            crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                .expect("the live file loads (the failed save did not change it)");
        assert_eq!(
            on_disk.records().len(),
            1,
            "live file == what persist#1 wrote (only the seed): untouched"
        );
        assert_eq!(
            on_disk.records()[0].event_kind,
            "PROXY_REQUEST_DENY",
            "live record 0 is the seed"
        );
        assert!(
            lock_blocker.is_dir(),
            "the blocker of the lock is still a directory"
        );
        tx.send(()).expect("T11d: result channel");
    });
    match rx.recv_timeout(THREAD_TIMEOUT) {
        Ok(()) => worker
            .join()
            .expect("the worker ended cleanly after the send"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
            "HANG: the way to the stop after the double error is not done within \
             {THREAD_TIMEOUT:?}: a self-deadlock is suspected (audit_failure_stop under a held \
             guard? the mutex is not reentrant)"
        ),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let payload = worker
                .join()
                .expect_err("the worker ended without a send ⟹ a panic is expected");
            std::panic::resume_unwind(payload);
        }
    }
}

// -- First save, then report --

/// A record that the chain accepts unless it is wedged.
fn plain_event() -> crate::audit::AuditEvent<'static> {
    crate::audit::AuditEvent {
        event_kind: EventKind::PolicyAllow,
        policy_hash: "test_hash",
        subject_id: "test",
        action: "ai.request",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// Every cause books `GATEWAY_AUDIT_FAILURE` with its own `reason_code` and "<context>: <cause>".
/// The CRITICAL line has the sentence of the cause and comes only once the record is booked and the
/// stop is set. A control character in the cause is hex text in the record and in the line.
#[test]
fn audit_failure_stop_books_and_reports_each_cause_by_its_class() {
    let cases = [
        (
            StopCause::Append(crate::audit::AuditError::IoError("append\u{1b}".into())),
            "AUDIT_APPEND_FAILED",
            "fixture: I/O error: append0x1b",
            "CRITICAL: audit append failed (fixture) — shutting down: I/O error: append0x1b",
        ),
        (
            StopCause::Persist(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::IoError("persist\u{1b}".into()),
            )),
            "AUDIT_PERSIST_FAILED",
            "fixture: audit chain not written: I/O error: persist0x1b",
            "CRITICAL: audit persist failed (fixture) — shutting down: audit chain not written: \
             I/O error: persist0x1b",
        ),
        (
            StopCause::Lock(crate::audit::LockError::for_test("lock\u{1b}")),
            "FLOCK_FAILED",
            "fixture: I/O error: lock0x1b",
            "CRITICAL: audit lock failed (fixture) — shutting down: I/O error: lock0x1b",
        ),
        (
            StopCause::KillSwitchState(crate::kill_switch::KsSignError::Io("sign\u{1b}".into())),
            "KILL_SWITCH_STATE_PERSIST_FAILED",
            "fixture: I/O error: sign0x1b",
            "CRITICAL: kill-switch state not persisted (fixture) — shutting down: I/O error: \
             sign0x1b",
        ),
        (
            StopCause::KillSwitchUnbooked("intent\x1b".into()),
            "KILL_SWITCH_STATE_PERSIST_FAILED",
            "fixture: intent0x1b",
            "CRITICAL: kill-switch not recorded (fixture) — shutting down: intent0x1b",
        ),
    ];
    for (cause, code, detail, line) in cases {
        let (state, seen) = state_seeing_each_line(test_proxy_state);
        audit_failure_stop(&state, "fixture", &cause);
        let seen = seen.lock().expect("fixture: seen lock");
        assert_eq!(seen.len(), 1, "{code}: {seen:?}");
        assert_eq!(seen[0].stream, crate::report::Stream::Stderr, "{code}");
        assert_eq!(seen[0].line, line);
        assert!(seen[0].stopped, "{code}: the stop stands before the line");
        assert_eq!(
            seen[0].booked,
            Some(true),
            "{code}: the booking stands before the line"
        );
        let audit = state.audit.lock().expect("fixture: chain lock");
        let booked = audit.records().last().expect("the stop is booked");
        assert_eq!(
            (
                booked.event_kind.as_str(),
                booked.reason_code.as_str(),
                booked.detail.as_str()
            ),
            ("GATEWAY_AUDIT_FAILURE", code, detail)
        );
    }
}

/// If the booking fails too, a second line names the loss; both lines come only after the stop is
/// set.
#[test]
fn audit_failure_stop_reports_a_lost_booking_after_the_stop() {
    let wedged = || {
        let state = test_proxy_state();
        state
            .audit
            .lock()
            .expect("fixture: chain lock")
            .set_rotation_wedged_for_test();
        state
    };
    let lost = wedged()
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect_err("fixture: a wedged chain refuses every record")
        .to_string();
    let (state, seen) = state_seeing_each_line(wedged);
    audit_failure_stop(
        &state,
        "fixture",
        &StopCause::Append(crate::audit::AuditError::IoError("cause".into())),
    );
    let seen = seen.lock().expect("fixture: seen lock");
    let lines: Vec<&str> = seen.iter().map(|s| s.line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "CRITICAL: audit append failed (fixture) — shutting down: I/O error: cause".to_string(),
            format!(
                "CRITICAL: audit failure event dropped: {}",
                crate::sanitize::sanitize_cli_echo(&lost)
            ),
        ]
    );
    for at in seen.iter() {
        assert_eq!(at.stream, crate::report::Stream::Stderr);
        assert!(at.stopped, "the stop stands before each line: {at:?}");
        assert_eq!(at.booked, Some(false), "nothing was booked: {at:?}");
    }
}

/// If the save fails, the CRITICAL line of `persist_audit` comes only once the failure is booked in
/// memory and the stop is set.
///
/// ⛔ FIXTURE TRAP: `test_support::with_file_size_limit` (1 byte) makes the save fail.
#[test]
fn persist_audit_reports_a_failed_save_after_the_stop() {
    let (state, seen) = state_seeing_each_line(test_proxy_state);
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a record to save");
    assert!(persist_audit(&state), "fixture: the first save succeeds");
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a record to save");
    assert!(
        !crate::test_support::with_file_size_limit(1, || persist_audit(&state)),
        "the save fails"
    );
    let seen = seen.lock().expect("fixture: seen lock");
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].stream, crate::report::Stream::Stderr);
    assert_eq!(
        seen[0].line,
        format!(
            "CRITICAL: audit persist — shutting down: {}",
            append_over_the_limit()
        )
    );
    assert!(seen[0].stopped, "the stop stands before the line");
    assert_eq!(
        seen[0].booked,
        Some(true),
        "the booking stands before the line"
    );
}

/// If the lock fails and the save without it succeeds, the warning comes only once the chain is on
/// disk, and the daemon does not stop.
///
/// ⛔ FIXTURE TRAP: there is a DIRECTORY in place of the lock file (EISDIR), while the save itself
/// succeeds.
#[test]
fn persist_audit_warns_about_the_lock_after_the_save() {
    let (state, seen) = state_seeing_each_line(|| {
        let state = test_proxy_state();
        std::fs::create_dir(state.audit_path.with_extension("json.lock"))
            .expect("fixture: a directory where the lock file goes");
        state
    });
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a record to save");
    assert!(persist_audit(&state), "the save succeeds without the lock");
    let seen = seen.lock().expect("fixture: seen lock");
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].stream, crate::report::Stream::Stderr);
    assert_eq!(seen[0].line, lock_file_is_a_directory());
    assert!(!seen[0].stopped, "a save without the lock stops nothing");
    assert_eq!(
        seen[0].on_disk.as_deref(),
        Some(&["POLICY_ALLOW".to_string()][..]),
        "the saved state is on disk before the line"
    );
}

/// If the lock fails and the folder cannot be synced after the save without it, the daemon stops
/// (stage 4 of I-3). The line and the record in memory say that the save went without the lock, and
/// the chain is in the file.
///
/// ⛔ FIXTURE: there is a DIRECTORY in place of the lock file (EISDIR).
#[test]
fn persist_audit_names_an_unfinished_save_without_the_lock() {
    let (sink, lines) = crate::report::collector();
    let mut state = test_proxy_state();
    state.output = sink;
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: a directory where the lock file goes");
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a record to save");
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: the state dir")
        .to_path_buf();

    assert!(
        !crate::test_support::with_unsyncable_dir(&dir, || persist_audit(&state)),
        "the save does not complete"
    );

    assert!(state.shutdown.is_triggered(), "stage 4: the daemon stops");
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [
            (
                crate::report::Stream::Stderr,
                format!(
                    "warning: audit lock failed (continuing best-effort): I/O error: cannot open \
                     audit.json.lock: {}",
                    std::io::Error::from_raw_os_error(libc::EISDIR)
                )
            ),
            (
                crate::report::Stream::Stderr,
                format!(
                    "CRITICAL: audit persist without lock — shutting down: audit chain written, \
                     not completed: I/O error: fsync dir failed: {}",
                    std::io::Error::from_raw_os_error(libc::EACCES)
                )
            ),
        ]
    );
    let booked = format!(
        "merge_and_save without lock: audit chain written, not completed: I/O error: fsync dir \
         failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!(
        state
            .audit
            .lock()
            .expect("fixture: chain lock")
            .records()
            .iter()
            .filter(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
            .map(|r| [r.reason_code.as_str(), r.detail.as_str()])
            .collect::<Vec<_>>(),
        [["AUDIT_PERSIST_FAILED", booked.as_str()]],
        "the booking in memory names the save without the lock"
    );
    assert_eq!(
        AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
            .expect("the chain loads")
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["POLICY_ALLOW"],
        "the chain is in the file"
    );
}

/// If the disk does not continue the saved chain, the daemon does not overwrite it: the merge
/// refuses, `persist_audit` stops the daemon (stage 4 of I-3), the disk stays as the other writer
/// left it, and the record of the stop names the difference.
///
/// ⛔ FIXTURE: the other writer loads the chain BEFORE the last save of the daemon and writes it
/// whole after that. Its record is longer than that of the daemon, so the size differs and a merge
/// is due.
#[test]
fn persist_audit_stops_on_a_disk_that_diverges_from_the_saved_chain() {
    let state = test_proxy_state();
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a first record");
    assert!(persist_audit(&state), "fixture: the first save succeeds");
    let mut foreign = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("fixture: a second writer loads the chain");
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a second record");
    assert!(persist_audit(&state), "fixture: the second save succeeds");
    let mut longer = plain_event();
    longer.detail = "a record of the second writer, longer than the one of the daemon";
    foreign
        .append(&longer)
        .expect("fixture: the second writer appends");
    foreign
        .save_to_file(&state.audit_path)
        .expect("fixture: the second writer rewrites the disk");
    let disk_before = std::fs::read(&state.audit_path).expect("fixture: read disk");
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append(&plain_event())
        .expect("fixture: a record to save");

    assert!(!persist_audit(&state), "the save is refused");

    assert!(state.shutdown.is_triggered(), "stage 4: the daemon stops");
    assert_eq!(
        std::fs::read(&state.audit_path).expect("read disk"),
        disk_before,
        "the disk stays as the second writer left it"
    );
    let audit = state.audit.lock().expect("chain lock");
    let failure = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
        .expect("the stop is booked in memory");
    assert_eq!(failure.reason_code, "AUDIT_PERSIST_FAILED");
    assert_eq!(
        failure.detail,
        format!(
            "merge_and_save: audit chain not written: {}",
            crate::audit::AuditError::DiskDiverged
        )
    );
}

/// `POST /admin/audit/verify` answers under its own lock: the merge runs in held mode and does not
/// take the lock again. The request runs in a thread with a deadline, since taking the lock again
/// would hang instead of failing.
#[test]
fn admin_audit_verify_answers_without_taking_its_lock_again() {
    let state = Arc::new(admin_proxy_state());
    s2_seed_signed_chain(&state);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let worker_state = Arc::clone(&state);
    let worker = std::thread::spawn(move || {
        s2_post(
            &worker_state,
            "/admin/audit/verify",
            &[("Authorization", bearer.as_str())],
            br#"{"with_archives":false}"#,
        )
        .status
    });
    let status =
        crate::test_support::finished_within(worker, Duration::from_secs(60), "the verify route");
    assert_eq!(status, 200);
}

/// Switching the kill switch in the daemon answers under its own lock: merge and save run in held
/// mode and do not take the lock again. The request runs in a thread with a deadline.
#[test]
fn admin_kill_switch_trigger_answers_without_taking_its_lock_again() {
    let state = Arc::new(admin_proxy_state());
    let worker_state = Arc::clone(&state);
    let worker = std::thread::spawn(move || {
        admin_post(&worker_state, "/admin/kill-switch/trigger", &[]).status
    });
    let status = crate::test_support::finished_within(
        worker,
        Duration::from_secs(60),
        "the kill-switch toggle",
    );
    assert_eq!(status, 200);
    assert!(state.kill_switch.is_active(), "the switch is on");
}

/// `merge_chain_from_disk` merges in held mode under the lock that it took without waiting, and
/// does not take it again. A merge that completes writes no line. It runs in a thread with a
/// deadline, since taking the lock again would hang instead of failing.
///
/// ⛔ FIXTURE TRAP: a second writer changes the file; without a merge that is due the fn takes no
/// lock at all.
#[test]
fn merge_chain_from_disk_merges_without_taking_its_lock_again() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut chain = KeyedChain::new(&DAEMON_AUDIT_KEY);
    chain
        .append(&admin_test_event(EventKind::KillSwitchArmed, "one"))
        .expect("fixture: append");
    chain.save_to_file(&path).expect("fixture: save");
    let mut second = AuditStore::load_from_file(&path, Some(&DAEMON_AUDIT_KEY))
        .expect("fixture: the second writer loads the chain");
    second
        .append(&admin_test_event(
            EventKind::KillSwitchArmed,
            "written by the cli",
        ))
        .expect("fixture: the second writer appends");
    second
        .save_to_file(&path)
        .expect("fixture: the second writer saves");
    assert!(chain.merge_required(&path), "fixture: a merge is due");
    let (output, lines) = crate::report::collector();
    let worker = std::thread::spawn(move || {
        let merged = merge_chain_from_disk(&mut chain, &path, &output);
        (merged, chain.len())
    });
    let (merged, len) = crate::test_support::finished_within(
        worker,
        Duration::from_secs(60),
        "merge_chain_from_disk",
    );
    assert_eq!(merged, Ok(()), "the merge succeeds");
    assert_eq!(len, 2, "the record of the second writer is in the chain");
    assert!(
        lines.lock().expect("fixture: lines lock").is_empty(),
        "a merge that completes names no cause"
    );
}

/// If the lock cannot be opened, the merge does not complete: it fails, merges nothing and names
/// the cause in exactly one line. If someone else holds the lock, however, it is no error, and the
/// chain in memory counts.
///
/// ⛔ FIXTURE TRAP: a second writer changes the file; without a merge that is due the fn takes no
/// lock at all. The path of the lock is a directory, so opening it fails.
#[test]
fn merge_chain_from_disk_fails_closed_when_its_lock_cannot_be_opened() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut chain = KeyedChain::new(&DAEMON_AUDIT_KEY);
    chain
        .append(&admin_test_event(EventKind::KillSwitchArmed, "one"))
        .expect("fixture: append");
    chain.save_to_file(&path).expect("fixture: save");
    let mut second = AuditStore::load_from_file(&path, Some(&DAEMON_AUDIT_KEY))
        .expect("fixture: the second writer loads the chain");
    second
        .append(&admin_test_event(
            EventKind::KillSwitchArmed,
            "written by the cli",
        ))
        .expect("fixture: the second writer appends");
    second
        .save_to_file(&path)
        .expect("fixture: the second writer saves");
    assert!(chain.merge_required(&path), "fixture: a merge is due");
    std::fs::create_dir(path.with_extension("json.lock")).expect("fixture: lock path as directory");
    let (output, lines) = crate::report::collector();
    let worker = std::thread::spawn(move || {
        let merged = merge_chain_from_disk(&mut chain, &path, &output);
        (merged, chain.len())
    });
    let (merged, len) = crate::test_support::finished_within(
        worker,
        Duration::from_secs(60),
        "merge_chain_from_disk",
    );
    assert!(
        merged.is_err(),
        "a lock that cannot be opened fails the merge"
    );
    assert_eq!(len, 1, "nothing of the second writer is merged");
    assert_eq!(
        *lines.lock().expect("fixture: lines lock"),
        [(
            crate::report::Stream::Stderr,
            format!(
                "error: audit chain merge did not complete: I/O error: cannot open audit.json.lock: {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            )
        )]
    );
}

/// The cause of a refusal reaches the output of the daemon as printable ASCII: in place of a
/// control character there is hex text.
#[test]
fn a_refusal_cause_reaches_the_daemon_output_as_printable_ascii() {
    let (output, lines) = crate::report::collector();
    report_refusal_cause(&output, "the sentence", &"the \u{1b}[2Jcause");
    assert_eq!(
        *lines.lock().expect("fixture: lines lock"),
        [(
            crate::report::Stream::Stderr,
            "error: the sentence: the 0x1b[2Jcause".to_string()
        )]
    );
}
