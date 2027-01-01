//! An open intent of the secret store at the start: `recover_secret_intent_at_boot` completes it
//! under the held start-load lock, and ends with a trace if somebody else holds the lock of the
//! store; `boot_i4_audit` hands it the chain without taking the lock again. Also what a change
//! leaves for that while it writes: the lock, and what is in the intent.
//! Included via `#[path]` in `cli_tests.rs` (`mod intent_at_boot`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The recovery at the start (SECRET_STORE_SPEC §6.2 point 9 (b)/(d)) --

/// A chain with its key, as in the start (`cli_boot.rs::boot_i4_audit`), and an open intent in
/// `dir`.
/// FIXTURE TRAP: the size is reset AFTER the intent is made, or completing it would fail at the
/// same cap.
fn ak_p7_boot_gap_fixture(dir: &std::path::Path) -> crate::audit::KeyedChain {
    let store = crate::secret_store::FileSecretStore::new(dir);
    let mut audit = crate::audit::KeyedChain::new(&[7u8; 32]);
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let val = crate::secret::SecretValue::new("boot-gap".to_string());
    let r = store.store(
        "BOOTKEY",
        &val,
        &crate::secret_store::tests::test_key(),
        &mut audit,
        "uid:9999",
    );
    assert!(r.is_err(), "fixture: store() must fail at the cap");
    assert!(
        dir.join("pending-secret-op.json").exists(),
        "fixture: the intent must stay behind"
    );
    audit.set_total_bytes_for_test(0);
    audit
}

/// Setting and deleting hold the lock of the store until the intent is deleted, and while the file
/// is written, the intent names the operation, the name and the counter: if the run ends there, the
/// recovery finds exactly that.
///
/// Fixture trap: the functions handed in hold no state; what they see they write into the file
/// `seen` next to the store.
#[test]
fn a_change_holds_the_store_lock_while_its_intent_names_it() {
    use crate::secret_store::{lock_path, FileSecretStore, INTENT_FILE, SECRET_STORE_FILE};
    use std::io::Write as _;

    /// Writes the step `step` into `seen`, and behind it whether somebody else would get the lock
    /// of the store at this moment.
    fn note(beside: &Path, step: &str) {
        let dir = beside.parent().expect("the directory of the store");
        let lock = std::fs::File::open(lock_path(&dir.join(SECRET_STORE_FILE)))
            .expect("the lock file is there");
        let state = match lock.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => "held",
            Ok(()) | Err(std::fs::TryLockError::Error(_)) => "free",
        };
        let mut seen = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("seen"))
            .expect("open the notes");
        writeln!(seen, "{step} {state}").expect("write a note");
    }
    fn write_noted(path: &Path, bytes: &[u8]) -> Result<(), crate::persist::WriteError> {
        let intent = std::fs::read(path.with_file_name(INTENT_FILE)).expect("the intent is there");
        let intent: serde_json::Value = serde_json::from_slice(&intent).expect("valid JSON");
        let [op, name, counter] = ["op", "name", "expected_counter"].map(|f| &intent[f]);
        note(path, &format!("write {op} {name} {counter}"));
        crate::persist::atomic_write(path, bytes)
    }
    fn remove_noted(path: &Path) -> Result<(), std::io::Error> {
        note(path, "clear");
        crate::persist::remove_if_present(path)
    }

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let store = FileSecretStore::new(dir.path())
        .with_file_write(write_noted)
        .with_intent_removal(remove_noted);
    let mut audit = crate::audit::KeyedChain::new(&[7u8; 32]);
    let key = crate::secret_store::tests::test_key();
    let value = crate::secret::SecretValue::new("a-value".to_string());

    store
        .store("K1", &value, &key, &mut audit, "uid:1")
        .expect("the secret is set");
    store
        .delete("K1", &key, &mut audit, "uid:1")
        .expect("the secret is deleted");

    assert_eq!(
        std::fs::read_to_string(dir.path().join("seen")).expect("the notes"),
        "write \"set\" \"K1\" 1 held\nclear held\nwrite \"delete\" \"K1\" 2 held\nclear held\n"
    );
}

#[test]
fn ak_p7_f_boot_recovery_completes_open_gap() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(super::AUDIT_FILE);
    let chain = ak_p7_boot_gap_fixture(dir.path());
    let mut start_load_lock =
        AuditLock::acquire_blocking(&audit_path).expect("Fixture: Start-Load-Lock");
    let mut audit = start_load_lock.hold(chain);

    super::recover_secret_intent_at_boot(
        dir.path(),
        &crate::secret_store::tests::test_key(),
        &mut audit,
        &audit_path,
    )
    .expect("the recovery of the boot must carry out the open gap");

    assert!(
        !dir.path().join("pending-secret-op.json").exists(),
        "the intent must be cleared after it is carried out"
    );
    assert_eq!(
        audit.last_secret_store_counter().unwrap(),
        Some(1),
        "the anchor MUST be raised: what is measured is the anchor"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
            .count(),
        1,
        "exactly ONE gap event"
    );
    let uid = unsafe { libc::getuid() };
    let gap = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_RECOVERY_GAP")
        .expect("the gap record");
    assert_eq!(
        gap.subject_id,
        format!("uid:{uid}"),
        "the boot recovery names the operator of the start"
    );
}

/// If somebody else holds the lock of the store, the start fails closed and leaves a trace.
/// LIMIT: the cell holds the `flock` in the SAME process, through a second open file description.
/// For `flock` that is the same, but the cell does NOT run two processes.
#[test]
fn ak_p7_g_boot_recovery_fails_closed_when_store_lock_held() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join(super::AUDIT_FILE);
    let audit = ak_p7_boot_gap_fixture(dir.path());

    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.path().join("secrets.gwss.lock"))
        .expect("fixture: open the lock file");
    lock_file.try_lock().expect("fixture: a flock from outside");
    let mut start_load_lock =
        AuditLock::acquire_blocking(&audit_path).expect("Fixture: Start-Load-Lock");
    let mut audit = start_load_lock.hold(audit);

    let result = super::recover_secret_intent_at_boot(
        dir.path(),
        &crate::secret_store::tests::test_key(),
        &mut audit,
        &audit_path,
    );
    assert!(
        result.is_err(),
        "a store flock held by another MUST abort the start fail-closed"
    );

    let traces: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_FAILED")
        .collect();
    assert_eq!(traces.len(), 1, "exactly ONE trace before the abort");
    assert!(
        traces[0].detail.starts_with("lock: "),
        "the trace MUST have the prefix `lock:` of its class, was: {:?}",
        traces[0].detail
    );
    assert_eq!(
        traces[0].policy_hash, "none",
        "the trace of the boot has the placeholder (POLICY_SPEC §6)"
    );
    assert!(
        dir.path().join("pending-secret-op.json").exists(),
        "the intent stays (SECRET_STORE_SPEC §6.2 point 5)"
    );
}

/// If the directory cannot be synced after the trace about the lock is saved, a CRITICAL line names
/// the unfinished save; the start ends as it does otherwise, and the trace is in the file.
/// The lock of the store is held as in
/// `ak_p7_g_boot_recovery_fails_closed_when_store_lock_held`.
#[test]
fn boot_recovery_names_an_unfinished_save_of_the_lock_trace() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join(super::AUDIT_FILE);
    let audit = ak_p7_boot_gap_fixture(dir.path());
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.path().join("secrets.gwss.lock"))
        .expect("fixture: open the lock file");
    lock_file.try_lock().expect("fixture: a foreign flock");
    let mut start_load_lock =
        AuditLock::acquire_blocking(&audit_path).expect("fixture: the start-load lock");
    let mut audit = start_load_lock.hold(audit);

    let (result, lines) = crate::test_support::with_unsyncable_dir(dir.path(), || {
        crate::report::capture_direct(|| {
            super::recover_secret_intent_at_boot(
                dir.path(),
                &crate::secret_store::tests::test_key(),
                &mut audit,
                &audit_path,
            )
        })
    });

    let err = result.expect_err("a held store flock fails the start");
    assert!(err.starts_with("lock: "), "{err}");
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            unsynced_save_line("CRITICAL: secret-store lock trace")
        )]
    );
    let saved = crate::audit::AuditStore::load_from_file(&audit_path, Some(&[7u8; 32]))
        .expect("the chain loads");
    assert_eq!(
        saved.records().last().map(|r| r.event_kind.as_str()),
        Some("SECRET_STORE_FAILED"),
        "the trace is in the file"
    );
}

/// The trace of a failed recovery at the start survives a normal cap that is reached only with a
/// context for the rotation: its kinds are NOT exempt from the cap, and without the context
/// `cap_verdict` refuses the record instead of rotating. So the start sets the context BEFORE the
/// recovery.
///
/// ⛔ FIXTURE TRAP 1: the record is `SECRET_STORE_FAILED`, which is not exempt; the event about the
/// gap is exempt and would say nothing about the cap.
/// ⛔ FIXTURE TRAP 2: the fixture sets the size to 0 after it has made the intent; here it is raised
/// to the normal cap AGAIN, or the cell would check the good case and not the cap.
#[test]
fn boot_recovery_error_trace_survives_the_cap_only_with_a_rotation_context() {
    fn wedge_store_lock(dir: &std::path::Path) -> std::fs::File {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join("secrets.gwss.lock"))
            .expect("fixture: open the lock file");
        f.try_lock().expect("fixture: a flock from outside");
        f
    }
    fn failed_traces(audit: &crate::audit::AuditStore) -> usize {
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_FAILED")
            .count()
    }

    // (a) WITH the context and under the start-load lock, which the start holds in I4: the chain
    //     rotates, the trace stays, and the recovery returns. It runs in a thread with a time
    //     limit, since waiting for itself would hang and not fail; if the time is over, the thread
    //     stays until the end of the process.
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let dir = crate::test_support::tempdir().unwrap();
        let audit_path = dir.path().join(super::AUDIT_FILE);
        let mut audit = ak_p7_boot_gap_fixture(dir.path());
        audit
            .save_to_file(&audit_path)
            .expect("fixture: the chain on disk");
        let _held = wedge_store_lock(dir.path());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
        audit.set_rotation_ctx(
            audit_path.clone(),
            dir.path().join(crate::cli_util::AUDIT_ARCHIVE_DIR),
        );
        let mut start_load_lock =
            AuditLock::acquire_blocking(&audit_path).expect("Fixture: Start-Load-Lock");
        let mut audit = start_load_lock.hold(audit);
        let r = super::recover_secret_intent_at_boot(
            dir.path(),
            &crate::secret_store::tests::test_key(),
            &mut audit,
            &audit_path,
        );
        tx.send((r.is_err(), failed_traces(&audit)))
            .expect("the cell waits");
    });
    let (failed, traces) = rx.recv_timeout(std::time::Duration::from_secs(60)).expect(
        "SELF-DEADLOCK at the START of the daemon: at the cap the recovery does not return under \
         the held start-load lock",
    );
    worker.join().expect("worker thread");
    assert!(failed, "the path is right: the held store flock aborts");
    assert_eq!(
        traces, 1,
        "with the context the trace of the error MUST be in the chain although the cap is reached"
    );

    // (b) The counterpart without the context: the same state, and the cap refuses.
    let dir_b = crate::test_support::tempdir().unwrap();
    let audit_path_b = dir_b.path().join(super::AUDIT_FILE);
    let mut audit_b = ak_p7_boot_gap_fixture(dir_b.path());
    audit_b
        .save_to_file(&audit_path_b)
        .expect("fixture: the chain on disk");
    let _held_b = wedge_store_lock(dir_b.path());
    audit_b.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let mut start_load_lock_b =
        AuditLock::acquire_blocking(&audit_path_b).expect("Fixture: Start-Load-Lock");
    let mut audit_b = start_load_lock_b.hold(audit_b);
    let r_b = super::recover_secret_intent_at_boot(
        dir_b.path(),
        &crate::secret_store::tests::test_key(),
        &mut audit_b,
        &audit_path_b,
    );
    assert!(
        r_b.is_err(),
        "the path is right: without the context the start aborts too"
    );
    assert_eq!(
        failed_traces(&audit_b),
        0,
        "without the context the trace of the error is lost at the cap: this is what the context \
         prevents"
    );
}

/// The recovery at the start runs under the HELD start-load lock, as
/// `SECRET_STORE_SPEC` §6.2 point 9 (b) demands and `guard-25` checks. If it took the same lock
/// again for its saves, the start would wait for itself, and after a crash with an open intent the
/// daemon could not start any more.
///
/// ⛔ `ak_p7_g_boot_recovery_fails_closed_when_store_lock_held` holds the lock of the STORE and
/// checks that the start fails closed. This cell holds the lock of the AUDIT, which the start
/// really holds, and checks that the recovery returns. One does not replace the other.
///
/// It runs in a thread with a time limit, since a deadlock hangs and does not fail. If the time is
/// over, the thread stays until the end of the process.
#[test]
fn boot_recovery_must_not_deadlock_under_the_start_load_lock() {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let dir = crate::test_support::tempdir().expect("tempdir");
        let audit_path = dir.path().join(AUDIT_FILE);
        let chain = ak_p7_boot_gap_fixture(dir.path());
        // Exactly the lock that `cli_boot.rs::boot_i4_audit` holds.
        let mut start_load_lock =
            AuditLock::acquire_blocking(&audit_path).expect("fixture: Start-Load-Lock");
        let mut audit = start_load_lock.hold(chain);
        let outcome = super::recover_secret_intent_at_boot(
            dir.path(),
            &crate::secret_store::tests::test_key(),
            &mut audit,
            &audit_path,
        );
        tx.send(outcome.is_ok()).expect("the cell waits");
    });
    let ok = rx.recv_timeout(std::time::Duration::from_secs(60)).expect(
        "SELF-DEADLOCK at the START of the daemon: the recovery does not return under the held \
         start-load lock",
    );
    handle.join().expect("worker thread");
    assert!(ok, "the recovery must carry out the open intent");
}

/// The start completes an open intent of the secret store under the start-load lock that it holds
/// in I4: `boot_i4_audit` hands the chain in held mode to the recovery, whose save does not take
/// the lock again. It runs in a thread with a time limit, since taking the lock again would hang
/// and not fail.
///
/// ⛔ FIXTURE TRAP: the intent arises as after an interruption: at the cap `store()` writes the file
/// and fails at the append. After that the chain is on the disk with its tail anchor; without it I4
/// would refuse the chain before the recovery.
#[test]
fn boot_i4_completes_an_open_intent_under_the_start_load_lock() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = dir.path().to_path_buf();
    let key = [7u8; 32];
    let mut audit = KeyedChain::new(&key);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::GatewayInit,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: "uid:9999",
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
        .expect("fixture: the init record");
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    let store = crate::secret_store::FileSecretStore::new(&home);
    let refused = store.store(
        "BOOTKEY",
        &crate::secret::SecretValue::new("boot-intent".to_string()),
        &crate::secret_store::tests::test_key(),
        &mut audit,
        "uid:9999",
    );
    assert!(refused.is_err(), "fixture: store() fails at the cap");
    assert!(
        home.join("pending-secret-op.json").exists(),
        "fixture: the intent stays"
    );
    audit.set_total_bytes_for_test(0);
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: the chain with its tail anchor");
    let ks_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key();
    let worker = std::thread::spawn(move || {
        let store_key = crate::secret_store::tests::test_key();
        boot_i4_audit(&home, &key, &ks_key, None, &store_key).map(|_| ())
    });
    let outcome = crate::test_support::finished_within(
        worker,
        std::time::Duration::from_secs(60),
        "boot_i4_audit",
    );
    assert_eq!(outcome, Ok(()), "the start establishes its chain");
    assert!(
        !dir.path().join("pending-secret-op.json").exists(),
        "the recovery completes the intent"
    );
}
