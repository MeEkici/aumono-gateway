//! The session as module tests: `POST /admin/session/unlock` with its handshake, passphrase,
//! derivation and the save before the `101`, the lease until the client closes or the daemon stops,
//! and the gate for the UID. Included via `#[path]` in `proxy_tests.rs` (`mod session`). ⛔ PATH
//! TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

/// Unlocking without a handshake gives 426 with the protocol of the session in `Upgrade`, as for
/// the tunnel.
#[test]
fn admin_session_unlock_without_upgrade_gets_426() {
    let resp = roundtrip_raw(&crate::test_support::http_request(
        "POST",
        "/admin/session/unlock",
        &[],
        br#"{"passphrase":"irrelevant"}"#,
    ));
    assert_eq!(
        resp.status,
        426,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionUpgradeRequired");
    assert_eq!(
        (resp.header("upgrade"), resp.header("connection")),
        (Some("aumono-session/1"), Some("upgrade, close"))
    );
}

/// `(event_kind, detail)` of the records of the session.
fn session_records(state: &Arc<ProxyState>) -> Vec<(String, String)> {
    state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("SESSION_"))
        .map(|r| (r.event_kind.clone(), r.detail.clone()))
        .collect()
}

/// What [`session_records`] gives for the end of the first session of a daemon, opened by this
/// process: the reason, then the same fields as at the unlocking.
fn locked_because(reason: &str) -> (String, String) {
    (
        "SESSION_LOCKED".to_string(),
        format!("reason:{reason};{}", this_process(1)),
    )
}

/// The right passphrase with the handshake gives `101` with `Upgrade: aumono-session/1`,
/// `Connection: upgrade` and a token (64 hex digits) that IS that of the lease. The record
/// `SESSION_UNLOCKED` is on disk BEFORE the `101` (I-3).
/// If the client closes, the lease ends within 2 s, and the record is
/// `SESSION_LOCKED reason:eof`.
#[test]
fn admin_session_unlock_returns_101_with_token() {
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    assert_eq!(head.header("upgrade"), Some("aumono-session/1"), "{head:?}");
    assert_eq!(head.header("connection"), Some("upgrade"), "{head:?}");
    let token_hex = head
        .header("gateway-session-token")
        .expect("token header")
        .to_string();
    assert_eq!(
        token_hex.len(),
        64,
        "token must be 256 bit hex: {token_hex}"
    );
    assert!(
        token_hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{token_hex}"
    );
    let token_bytes: [u8; 32] = crate::release::hex_decode(&token_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    {
        let slot = state.admin.session.lock().unwrap();
        let lease = slot
            .lease
            .as_ref()
            .expect("lease open while the client holds the connection");
        assert!(
            lease.token.ct_eq(&SessionToken::from_bytes(token_bytes)),
            "the token in the head is the token of the lease"
        );
    }
    assert!(state.admin.unlocked());
    assert!(
        persisted_records(&state.audit_path)
            .iter()
            .any(|r| r["event_kind"] == "SESSION_UNLOCKED"),
        "UNLOCKED is on the disk BEFORE the 101"
    );
    assert_eq!(
        session_records(&state),
        [("SESSION_UNLOCKED".to_string(), this_process(1))],
        "the record names the program that unlocks"
    );

    drop(client);
    assert_lease_ends_within(&state, Duration::from_secs(2));
    join_within(handle, THREAD_ENDS);
    let records = session_records(&state);
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[1], locked_because("eof"));
    let subject = state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .find(|r| r.event_kind == "SESSION_LOCKED")
        .map(|r| r.subject_id.clone())
        .unwrap();
    assert_eq!(subject, format!("uid:{}", own_uid()));
}

/// A wrong passphrase, the empty one too, gives 403 `PassphraseRejected` and a record
/// `PASSPHRASE_REJECTED` with its `action`, but no lease and no UNLOCKED. The fixed sentence says
/// nothing about the derivation.
#[test]
fn admin_session_unlock_wrong_passphrase_is_denied() {
    for wrong in ["test-passphrase-no", ""] {
        let state = Arc::new(unlock_proxy_state());
        let resp = roundtrip_raw_with_state(&unlock_request(wrong), Arc::clone(&state));
        assert_eq!(
            resp.status,
            403,
            "{wrong:?}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{v}");
        assert_eq!(v["reason_code"], "PassphraseRejected", "{v}");
        assert_eq!(v["detail"], "passphrase rejected", "{v}");
        assert!(!state.admin.unlocked(), "{wrong:?}: no lease");
        assert_eq!(
            record_codes(&state),
            [(
                "PROXY_REQUEST_DENY".to_string(),
                "PASSPHRASE_REJECTED".to_string()
            )],
            "{wrong:?}"
        );
        let audit = state.audit.lock().unwrap();
        let refused = &audit.records()[0];
        assert_eq!(refused.action, "session.unlock");
        assert_eq!(
            refused.detail,
            format!("passphrase rejected;{}", this_process(1)),
            "the record names the program that tried; the answer above does not"
        );
    }
}

/// If the hull opens but its main key gives another signing key than that of the start: 403
/// `PassphraseRejected` and a record `PASSPHRASE_REJECTED`, no lease. So a hull that a wrong key
/// opens by chance (probability 2^-64) is not accepted either.
///
/// Fixture trap: the root file opens with `UNLOCK_PASSPHRASE`; otherwise the check would end at the
/// hull with the same answer.
#[test]
fn admin_session_unlock_with_a_root_of_another_signing_key_is_denied() {
    let root_file = || {
        crate::key_root::RootFile::parse(&unlock_root().0)
            .expect("fixture: the key root file parses")
    };
    let pass = crate::secret_store::stabilize_passphrase(UNLOCK_PASSPHRASE.as_bytes())
        .expect("fixture: the passphrase passes every rule");
    assert!(
        root_file().open(&pass).is_ok(),
        "FIXTURE TRAP: the key root file opens with the passphrase"
    );
    assert!(
        admin_signing_key().verifying_key() != unlock_signing_key().verifying_key(),
        "FIXTURE TRAP: the key of the boot is not the key of the root"
    );
    let mut state = unlock_proxy_state();
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    state.admin = AdminState::new(
        dir,
        admin_signing_key(),
        root_file(),
        crate::cli_util::Bound::of(state.active().checked.config()),
    );
    let state = Arc::new(state);
    let resp = roundtrip_raw_with_state(&unlock_request(UNLOCK_PASSPHRASE), Arc::clone(&state));
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "PassphraseRejected", "{v}");
    assert_eq!(v["detail"], "passphrase rejected", "{v}");
    assert!(!state.admin.unlocked(), "no lease");
    assert_eq!(
        record_codes(&state),
        [(
            "PROXY_REQUEST_DENY".to_string(),
            "PASSPHRASE_REJECTED".to_string()
        )]
    );
}

/// If the source of randomness fails after the passphrase was accepted: 500 `InternalError` with a
/// fixed sentence and one line with the cause; no lease, no record.
#[test]
fn admin_session_unlock_without_randomness_is_500_without_a_lease() {
    let mut state = unlock_proxy_state();
    state.admin.random = crate::test_support::failing_random();
    let state = Arc::new(state);

    let (resp, lines) = crate::report::capture_direct(|| {
        roundtrip_raw_with_state(&unlock_request(UNLOCK_PASSPHRASE), Arc::clone(&state))
    });

    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "InternalError", "{v}");
    assert_eq!(v["detail"], "random source failed", "{v}");
    assert_eq!(
        lines,
        vec![(
            crate::report::Stream::Stderr,
            format!(
                "error: session unlock: random source: {}",
                crate::test_support::random_failure()
            )
        )]
    );
    assert!(!state.admin.unlocked(), "no lease");
    assert!(record_codes(&state).is_empty(), "no record");
}

/// If there is not enough memory for the derivation: 500 `InternalError` with a fixed sentence and
/// one line with the cause; no lease, no record.
#[test]
fn admin_session_unlock_without_memory_is_500_without_a_lease() {
    let state = Arc::new(unlock_proxy_state());

    let (resp, lines) = crate::test_support::with_address_space_headroom(
        crate::test_support::LESS_THAN_A_KDF,
        || {
            crate::report::capture_direct(|| {
                roundtrip_raw_with_state(&unlock_request(UNLOCK_PASSPHRASE), Arc::clone(&state))
            })
        },
    );

    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "InternalError", "{v}");
    assert_eq!(v["detail"], "key derivation failed", "{v}");
    let reason = crate::secret_store::SecretStoreError::KeyDerivation(
        "argon2 failed: out of memory".to_string(),
    );
    assert_eq!(
        lines,
        vec![(
            crate::report::Stream::Stderr,
            format!("error: session unlock: key derivation: {reason}")
        )]
    );
    assert!(!state.admin.unlocked(), "no lease");
    assert!(record_codes(&state).is_empty(), "no record");
}

/// With an open lease a second unlocking gives 409 `SessionActive` and a record `SESSION_ACTIVE`;
/// the first lease stays and is not taken over.
///
/// With a wrong passphrase it is still 403: the lease is only checked AFTER the derivation, so
/// nobody without the passphrase learns whether a session is open.
#[test]
fn admin_session_unlock_while_active_is_409_and_never_an_oracle() {
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    let second = roundtrip_raw_with_state(&unlock_request(UNLOCK_PASSPHRASE), Arc::clone(&state));
    assert_eq!(
        second.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&second.body)
    );
    assert_eq!(second.json()["reason_code"], "SessionActive");
    assert_eq!(second.json()["detail"], "a session is already unlocked");
    let refused = {
        let audit = state.audit.lock().unwrap();
        let mut refused = audit
            .records()
            .iter()
            .filter(|r| r.reason_code == "SESSION_ACTIVE");
        refused.next().map(|r| r.detail.clone())
    };
    assert_eq!(
        refused,
        Some(format!("a session is already unlocked;{}", this_process(2))),
        "the record names the program of the second connection"
    );
    let wrong = roundtrip_raw_with_state(&unlock_request("test-passphrase-no"), Arc::clone(&state));
    assert_eq!(
        wrong.status,
        403,
        "no oracle: body: {}",
        String::from_utf8_lossy(&wrong.body)
    );
    assert_eq!(wrong.json()["reason_code"], "PassphraseRejected");
    assert!(state.admin.unlocked(), "the first lease stays");
    let codes = record_codes(&state);
    assert!(
        codes.contains(&(
            "PROXY_REQUEST_DENY".to_string(),
            "SESSION_ACTIVE".to_string()
        )),
        "{codes:?}"
    );
    assert!(
        codes.contains(&(
            "PROXY_REQUEST_DENY".to_string(),
            "PASSPHRASE_REJECTED".to_string()
        )),
        "{codes:?}"
    );
    assert_eq!(session_records(&state).len(), 1, "only ONE UNLOCKED");
    drop(client);
    join_within(handle, THREAD_ENDS);
}

/// Silence does not end the lease: it lives through several ticks of 1 s, which replace the
/// deadline of the connection (30 s). Bytes that the client sends are thrown away and do not end it
/// either; only the end of the connection does.
#[test]
fn admin_session_lease_survives_silence_and_discards_bytes() {
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    std::thread::sleep(Duration::from_millis(2500));
    assert!(
        state.admin.unlocked(),
        "after 2.5 s of silence (> 2 ticks) the lease lives"
    );
    assert!(!handle.is_finished());
    (&client).write_all(b"junk bytes on the lease\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        state.admin.unlocked(),
        "bytes that are sent do not end the lease"
    );
    assert!(!handle.is_finished());
    drop(client);
    join_within(handle, THREAD_ENDS);
    assert_eq!(session_records(&state)[1], locked_because("eof"));
}

/// If the daemon stops, an open lease ends within 2 s, since the shutdown is checked before every
/// read; so the drain does not wait for the lease. The record is `SESSION_LOCKED reason:shutdown`,
/// and the client sees the end of the connection.
#[test]
fn admin_session_lease_ends_on_shutdown() {
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_lease_ends_within(&state, Duration::from_secs(2));
    join_within(handle, THREAD_ENDS);
    assert_eq!(session_records(&state)[1], locked_because("shutdown"));
    let mut buf = [0u8; 8];
    use std::io::Read as _;
    assert_eq!((&client).read(&mut buf).unwrap(), 0, "the client sees EOF");
}

/// A client that sends bytes all the time (every 50 ms, so no read of 1 s runs out) does NOT hold
/// the lease beyond the stop: the shutdown is checked at the head of the loop, not only after a
/// read that ran out. The lease ends within 2 s with `reason:shutdown`.
#[test]
fn admin_session_lease_ends_on_shutdown_despite_byte_flood() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    let stop = Arc::new(AtomicBool::new(false));
    let flooder = {
        let stop = Arc::clone(&stop);
        let client = client.try_clone().expect("test: clone client stream");
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if (&client).write_all(&[0x2eu8; 64]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    assert!(state.admin.unlocked(), "the lease lives under the flood");
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_lease_ends_within(&state, Duration::from_secs(2));
    join_within(handle, THREAD_ENDS);
    stop.store(true, Ordering::SeqCst);
    flooder.join().expect("test: flooder thread");
    assert_eq!(session_records(&state)[1], locked_because("shutdown"));
    drop(client);
}

/// The length of the padded body in [`the_unlock_body_falls_zeroed_before_the_session_opens`]. No
/// other block of the run has it: the buffer of the head has 8192 B, a piece of the reader at most
/// 4096 B.
const PADDED_UNLOCK_BODY_LEN: usize = 1777;

/// I-8: the body of the unlocking is zeroed as it falls, before the session begins. While the
/// session is open, the daemon has no block with the body.
///
/// ⛔ FIXTURE TRAP: the probe counts in the whole process. So the body is padded with spaces to a
/// length that no other block of the run has, and the buffer of the reader has exactly this length
/// (`wire.rs::read_body`). Head and body go out in one write and arrive in one read; otherwise the
/// probe would also count a piece of the reader with the length of the body.
#[test]
fn the_unlock_body_falls_zeroed_before_the_session_opens() {
    let state = Arc::new(unlock_proxy_state());
    let core = format!(r#"{{"passphrase":"{UNLOCK_PASSPHRASE}"}}"#);
    let body = format!(
        "{core}{}",
        " ".repeat(PADDED_UNLOCK_BODY_LEN.saturating_sub(core.len()))
    );
    assert_eq!(
        body.len(),
        PADDED_UNLOCK_BODY_LEN,
        "fixture: the padded body"
    );
    let watch = crate::test_support::ZeroedFalls::start(PADDED_UNLOCK_BODY_LEN);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    (&client)
        .write_all(&crate::test_support::http_upgrade_request(
            "/admin/session/unlock",
            "aumono-session/1",
            body.as_bytes(),
        ))
        .expect("fixture: the request is written");
    let (head, _rest) = crate::test_support::http_read_head(&mut &client).expect("response head");
    assert_eq!(head.status, 101, "{head:?}");
    let fallen = watch.count();
    assert!(state.admin.unlocked(), "the session is open");
    assert_eq!(fallen, 1, "the body fell zeroed before the 101");
    drop(client);
    join_within(handle, THREAD_ENDS);
    drop(watch);
}

/// A signal during the read does not end the lease: a socket with a deadline reports the
/// interrupted read as `Interrupted` (EINTR), and the lease goes on reading. Only the end of the
/// connection ends it.
#[test]
fn a_signal_does_not_end_the_session_lease() {
    use std::os::unix::thread::JoinHandleExt as _;
    let state = Arc::new(unlock_proxy_state());
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 101, "{head:?}");
    crate::test_support::interrupt_thread(handle.as_pthread_t(), 10, Duration::from_millis(30));
    assert!(state.admin.unlocked(), "the lease lives after the signals");
    assert!(!handle.is_finished(), "the lease thread still reads");
    drop(client);
    join_within(handle, THREAD_ENDS);
    assert_eq!(session_records(&state)[1], locked_because("eof"));
}

/// The lease ends with its `LeaseGuard`, so a panic that unwinds between setting and clearing
/// leaves no session open. Here it is caught with `catch_unwind`; in the program a panic ends the
/// process (`abort.rs`).
#[test]
fn session_lease_guard_clears_on_unwind() {
    let state = Arc::new(unlock_proxy_state());
    let st = Arc::clone(&state);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        st.admin.session.lock().unwrap().lease = Some(SessionLease {
            token: SessionToken::from_bytes([0x51u8; 32]),
        });
        let _guard = LeaseGuard { state: &st };
        assert!(st.admin.unlocked(), "the lease is set, the guard holds it");
        panic!("unwind while the lease is held");
    }));
    assert!(outcome.is_err(), "the panic is what is tested");
    assert!(
        !state.admin.unlocked(),
        "the drop of the guard clears the lease"
    );
}

/// I-3 for the unlocking: if the save fails AFTER the record `SESSION_UNLOCKED` was appended, there
/// is no `101` but 503 `AuditFailure`, and the daemon stops (stage 4 of I-3). The lease is free
/// again before the answer, and there is no record LOCKED, since it was never opened.
///
/// Fixture: the path of the audit is a directory.
#[test]
fn admin_session_unlock_persist_failure_frees_the_lease_and_stops() {
    let state = Arc::new(unlock_proxy_state());
    std::fs::create_dir(&state.audit_path).expect("test: audit path as directory");
    let resp = roundtrip_raw_with_state(&unlock_request(UNLOCK_PASSPHRASE), Arc::clone(&state));
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "AuditFailure");
    assert_eq!(resp.json()["detail"], "audit persist failed");
    assert!(state.shutdown.is_triggered(), "stage 4");
    assert!(!state.admin.unlocked(), "the lease is free");
    assert_eq!(
        session_records(&state),
        [("SESSION_UNLOCKED".to_string(), this_process(1))],
        "no LOCKED: the lease was never opened"
    );
}

/// If the client closes before the head of the `101` is written, writing it fails (EPIPE on the
/// pair of sockets), and the lease ends with `reason:error`. UNLOCKED is in the chain, since it is
/// saved BEFORE the head, and the session is closed again.
#[test]
fn admin_session_unlock_head_write_failure_locks_with_reason_error() {
    let state = Arc::new(unlock_proxy_state());
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    (&client)
        .write_all(&unlock_request(UNLOCK_PASSPHRASE))
        .unwrap();
    drop(client);
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    join_within(handle, Duration::from_secs(20));
    assert!(!state.admin.unlocked());
    assert_eq!(
        session_records(&state),
        [
            ("SESSION_UNLOCKED".to_string(), this_process(1)),
            locked_because("error"),
        ]
    );
}

/// The gate for the UID itself, with eleven actions of the administration. A foreign UID gives 403
/// `AdminDenied` and a record `UID_MISMATCH` with exactly this `action`; the own one passes without
/// a record.
///
/// The gate is called directly, since a pair of sockets always has the own UID as its
/// peer.
#[test]
fn authorize_admin_denies_a_foreign_uid_with_action() {
    let foreign = own_uid().wrapping_add(1);
    for action in [
        "gateway.status",
        "gateway.audit_query",
        "kill_switch.trigger",
        "kill_switch.release",
        "session.unlock",
        "policy.show",
        "policy.validate",
        "policy.hash",
        "provider.list",
        "provider.preview",
        "audit.fingerprint",
    ] {
        let state = Arc::new(admin_proxy_state());
        let denied = authorize_admin(foreign, "uid:x", action, &some_caller, &state)
            .expect_err("foreign uid is denied");
        let v: serde_json::Value = serde_json::from_slice(&denied.to_bytes()).unwrap();
        assert_eq!(v["status"], "denied", "{action}: {v}");
        assert_eq!(v["reason_code"], "AdminDenied", "{action}: {v}");
        {
            let audit = state.audit.lock().unwrap();
            assert_eq!(audit.len(), 1, "{action}");
            let r = &audit.records()[0];
            assert_eq!(
                (
                    r.event_kind.as_str(),
                    r.reason_code.as_str(),
                    r.action.as_str()
                ),
                ("PROXY_REQUEST_DENY", "UID_MISMATCH", action)
            );
            let sentence = "peer UID does not match daemon UID";
            assert_eq!(v["detail"], sentence, "{action}: the answer names nobody");
            assert_eq!(r.detail, some_caller().behind(sentence), "{action}");
        }
        assert!(
            authorize_admin(own_uid(), "uid:x", action, &some_caller, &state).is_ok(),
            "{action}: the own UID passes"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            1,
            "{action}: no record for the success"
        );
    }
}

/// Unlocks `state` with `passphrase` in a thread of its own; the answer comes through the channel.
fn unlock_in_background(
    state: &Arc<ProxyState>,
    passphrase: &'static str,
) -> std::sync::mpsc::Receiver<crate::test_support::HttpTestResponse> {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let st = Arc::clone(state);
    std::thread::spawn(move || {
        done_tx
            .send(roundtrip_raw_with_state(&unlock_request(passphrase), st))
            .expect("the cell waits");
    });
    done_rx
}

/// A passphrase below `secret_store_passphrase.rs::MIN_PASSPHRASE_CHARS` (15) is refused before any
/// derivation. The cell holds the one slot for derivations (I-54,
/// `key_root.rs::lock_kdf_slot_for_test`): 14 characters are refused all the same, 15 wrong ones
/// wait for the slot and are answered only after it is free.
/// Both get the same: 403, the fixed sentence, one record, no session.
///
/// ⛔ FIXTURE TRAP: the slot is taken only after the fixtures, which derive themselves and would
/// otherwise wait for the cell. It is given back before anything is checked, so a case that fails
/// leaves no thread waiting for it.
#[test]
fn admin_session_unlock_short_passphrase_is_rejected_without_kdf_cost() {
    const SHORT: &str = "abcdefghijklmn";
    const WRONG: &str = "abcdefghijklmno";
    assert_eq!(SHORT.chars().count(), 14);
    assert_eq!(WRONG.chars().count(), 15);
    let short_state = Arc::new(unlock_proxy_state());
    let wrong_state = Arc::new(unlock_proxy_state());

    let slot = crate::key_root::lock_kdf_slot_for_test();
    let short = unlock_in_background(&short_state, SHORT).recv_timeout(Duration::from_secs(10));
    let wrong = unlock_in_background(&wrong_state, WRONG);
    let wrong_while_held = wrong.recv_timeout(Duration::from_millis(300));
    drop(slot);

    let short = short.expect("14 characters are refused while the KDF slot is held");
    assert!(
        wrong_while_held.is_err(),
        "15 characters wait for the KDF slot: {wrong_while_held:?}"
    );
    let wrong = wrong
        .recv_timeout(Duration::from_secs(60))
        .expect("after the release the derivation runs");
    for (passphrase, state, resp) in [(SHORT, &short_state, short), (WRONG, &wrong_state, wrong)] {
        assert_eq!(
            resp.status,
            403,
            "{passphrase:?}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(
            resp.json()["detail"],
            "passphrase rejected",
            "{passphrase:?}"
        );
        assert_eq!(
            record_codes(state),
            [(
                "PROXY_REQUEST_DENY".to_string(),
                "PASSPHRASE_REJECTED".to_string()
            )],
            "{passphrase:?}"
        );
        assert!(!state.admin.unlocked(), "{passphrase:?}");
    }
}

/// The other rules of the passphrase refuse in the same way as "too short": an unassigned code
/// point and a passphrase of more than 4 096 bytes are answered while the cell holds the slot for
/// derivations (I-54), so nothing is derived. 403, the fixed sentence, one record, no session.
///
/// ⛔ FIXTURE TRAP: the slot is taken only after the fixtures and given back before anything is
/// checked.
#[test]
fn admin_session_unlock_rejects_every_rule_of_the_passphrase_without_kdf_cost() {
    let too_long: &'static str = Box::leak("x".repeat(4097).into_boxed_str());
    let cases = [
        ("unassigned", "fifteen-ascii-ok\u{0378}"),
        ("too long", too_long),
    ];
    let states = [
        Arc::new(unlock_proxy_state()),
        Arc::new(unlock_proxy_state()),
    ];

    let slot = crate::key_root::lock_kdf_slot_for_test();
    let responses: Vec<_> = cases
        .iter()
        .zip(&states)
        .map(|((_, passphrase), state)| {
            unlock_in_background(state, passphrase).recv_timeout(Duration::from_secs(10))
        })
        .collect();
    drop(slot);

    for (((case, _), state), resp) in cases.iter().zip(&states).zip(responses) {
        let resp = resp.expect("a broken rule is refused while the KDF slot is held");
        assert_eq!(
            resp.status,
            403,
            "{case}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["detail"], "passphrase rejected", "{case}");
        assert_eq!(
            record_codes(state),
            [(
                "PROXY_REQUEST_DENY".to_string(),
                "PASSPHRASE_REJECTED".to_string()
            )],
            "{case}"
        );
        assert!(!state.admin.unlocked(), "{case}");
    }
}

/// I-3: the record is on disk BEFORE the `101`, checked without a race. The cell holds the flock of
/// the audit. Once the lease is set and the mutex of the chain stays taken (20 checks, 10 ms apart,
/// longer than any booking), the handler waits for the flock in `persist_audit`; it is not still
/// deriving, since the lease is set only after that.
///
/// At this point NO byte of the head may be on the socket of the client, and the `101` comes only
/// after the flock is free. With the other order, the head BEFORE the save, it would be on the
/// socket already.
#[test]
fn admin_session_unlock_writes_101_only_after_the_record_is_persisted() {
    use std::io::Read as _;
    let state = Arc::new(unlock_proxy_state());
    let flock = AuditLock::acquire_blocking(&state.audit_path).expect("test: flock");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    (&client)
        .write_all(&unlock_request(UNLOCK_PASSPHRASE))
        .unwrap();
    let started = Instant::now();
    let mut streak = 0u32;
    while streak < 20 {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "handler did not reach the persist within 20 s"
        );
        std::thread::sleep(Duration::from_millis(10));
        let busy = matches!(
            state.audit.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        if state.admin.unlocked() && busy {
            streak += 1;
        } else {
            streak = 0;
        }
    }
    client
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut probe = [0u8; 1];
    let peeked = (&client).read(&mut probe);
    assert!(
        matches!(
            peeked,
            Err(ref e) if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
        ),
        "no byte of the head as long as the save is not done: {peeked:?}"
    );
    drop(flock);
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let (head, _rest) = crate::test_support::http_read_head(&mut &client).expect("response head");
    assert_eq!(head.status, 101, "{head:?}");
    drop(client);
    join_within(handle, THREAD_ENDS);
}

/// I-54: the derivation of the unlocking takes the slot for derivations. The cell holds it ITSELF,
/// so the unlocking waits and goes on only when it is free. Only measuring times at the slot would
/// show nothing: the whole process shares it, and other cells derive too.
///
/// The waiting unlocking does NOT hold the mutex of the AUDIT: the cell takes it meanwhile. If it
/// did, one attempt would block the chain, and every request that books at the same time, for the
/// whole derivation.
///
/// ⛔ The time to wait is MEASURED, since how long Argon2 takes depends on the machine and the
/// build. If it were shorter than a derivation, "not done yet" would be true without the slot as
/// well. So first an unlocking with a FREE slot is timed, and the cell waits twice as long. The
/// slot is taken only after the fixture, which derives itself and would otherwise wait for the
/// cell.
#[test]
fn admin_session_unlock_waits_on_the_kdf_slot_not_the_audit_mutex() {
    let reference = {
        let state = Arc::new(unlock_proxy_state());
        let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
        let st = Arc::clone(&state);
        let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
        let started = Instant::now();
        (&client)
            .write_all(&unlock_request(UNLOCK_PASSPHRASE))
            .unwrap();
        while started.elapsed() < Duration::from_secs(60) && !state.admin.unlocked() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let took = started.elapsed();
        assert!(state.admin.unlocked(), "a reference unlock within 60 s");
        drop(client);
        join_within(handle, THREAD_ENDS);
        took
    };
    let state = Arc::new(unlock_proxy_state());
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    let st = Arc::clone(&state);
    let slot = crate::key_root::lock_kdf_slot_for_test();
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    (&client)
        .write_all(&unlock_request(UNLOCK_PASSPHRASE))
        .unwrap();

    std::thread::sleep(2 * reference);
    let waits_on_the_slot = !state.admin.unlocked();
    let audit_deadline = Instant::now() + Duration::from_secs(10);
    let audit_free = loop {
        match state.audit.try_lock() {
            Ok(guard) => {
                drop(guard);
                break true;
            }
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < audit_deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(std::sync::TryLockError::WouldBlock) => break false,
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("poisoned"),
        }
    };
    drop(slot);

    assert!(
        waits_on_the_slot,
        "the unlock must hang at the KDF slot as long as the cell holds it (reference \
         {reference:?})"
    );
    assert!(
        audit_free,
        "the unlock that waits must not hold the mutex of the audit"
    );
    let released = Instant::now();
    while released.elapsed() < Duration::from_secs(60) && !state.admin.unlocked() {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        state.admin.unlocked(),
        "after the release of the slot the same unlock goes through"
    );
    drop(client);
    join_within(handle, THREAD_ENDS);
}

/// After this time the thread of a session counts as stuck. It saves the chain before its end, so
/// the time of the disk is part of it.
const THREAD_ENDS: Duration = Duration::from_secs(60);

/// The lease ends within `limit`. It is cleared before its end is booked and saved, so the time of
/// the disk is not part of it.
fn assert_lease_ends_within(state: &ProxyState, limit: Duration) {
    let deadline = Instant::now() + limit;
    while state.admin.unlocked() {
        assert!(
            Instant::now() < deadline,
            "the lease is open after {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A body with an extra field, without JSON or without the field `passphrase` gives 400
/// `InvalidRequest` and a record `INVALID_JSON`. The handshake of the tunnel on this route gives
/// 400 and a record `INVALID_HTTP_HEAD`. There is no lease in any of these cases.
#[test]
fn admin_session_unlock_rejects_malformed_body_and_foreign_upgrade() {
    for (name, body) in [
        ("extra field", br#"{"passphrase":"x","extra":1}"#.as_slice()),
        ("not json", b"passphrase=x".as_slice()),
        ("missing field", br#"{"pass":"x"}"#.as_slice()),
    ] {
        let state = Arc::new(unlock_proxy_state());
        let resp = roundtrip_raw_with_state(
            &crate::test_support::http_upgrade_request(
                "/admin/session/unlock",
                "aumono-session/1",
                body,
            ),
            Arc::clone(&state),
        );
        assert_eq!(
            resp.status,
            400,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], "InvalidRequest", "{name}");
        assert_eq!(
            record_codes(&state),
            [("PROXY_REQUEST_DENY".to_string(), "INVALID_JSON".to_string())],
            "{name}"
        );
        assert!(!state.admin.unlocked(), "{name}");
    }
    let state = Arc::new(unlock_proxy_state());
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_upgrade_request(
            "/admin/session/unlock",
            "aumono-tunnel/1",
            br#"{"passphrase":"test-passphrase-ok"}"#,
        ),
        Arc::clone(&state),
    );
    assert_eq!(
        resp.status,
        400,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "InvalidRequest");
    assert_eq!(
        record_codes(&state),
        [(
            "PROXY_REQUEST_DENY".to_string(),
            "INVALID_HTTP_HEAD".to_string()
        )]
    );
    assert!(!state.admin.unlocked());
}

/// Without an opened session no record of an unlocking names the program. So the record of such a
/// request names it itself: the stop, a request that is refused before any route, one to the
/// administration without a session, and an unlocking out of form. The client never gets that.
///
/// The program stands behind a sentence that is always the same. Before a route the text depends on
/// the request, so there it stands in front.
#[test]
fn a_record_without_a_session_names_the_program_itself() {
    use crate::test_support::{http_request, http_upgrade_request};
    let execute = |body: &[u8]| http_request("POST", "/action/execute", &[], body);
    let post = |path: &str, body: &[u8]| http_request("POST", path, &[], body);
    let who = this_process(1);
    let behind = |sentence: &str| format!("{sentence};{who}");
    let before = |text: &str| format!("{who};{text}");
    let (stop, unlock) = (
        br#"{"action":"gateway.shutdown"}"#.as_slice(),
        "/admin/session/unlock",
    );
    let no_session = "a valid session lease is required";
    for (request, action, reason, detail) in [
        (
            execute(stop),
            "gateway.shutdown",
            "UID_MATCH",
            behind("shutdown requested via UDS"),
        ),
        (
            http_request("GET", "/nowhere", &[], b""),
            "",
            "UNSUPPORTED_ROUTE",
            before("unsupported route"),
        ),
        (
            execute(b"x"),
            "",
            "INVALID_JSON",
            before("invalid JSON or schema mismatch"),
        ),
        (
            execute(br#"{"action":"x"}"#),
            "",
            "UNSUPPORTED_ACTION",
            before("unsupported action"),
        ),
        (
            execute(br#"{"action":"net.tunnel","destination":"d"}"#),
            "",
            "INVALID_HTTP_HEAD",
            before("net.tunnel requires the upgrade handshake"),
        ),
        (
            http_upgrade_request("/action/execute", "aumono-tunnel/1", stop),
            "",
            "INVALID_HTTP_HEAD",
            before("upgrade is only valid for net.tunnel"),
        ),
        (
            http_upgrade_request("/admin/kill-switch/trigger", "aumono-session/1", b""),
            "",
            "INVALID_HTTP_HEAD",
            before("upgrade is not valid for this route"),
        ),
        (
            http_request("GET", "/admin/secrets", &[], b""),
            "secret.list",
            "SESSION_REQUIRED",
            behind(no_session),
        ),
        (
            post("/admin/tunnel/allow", br#"{"target":"a.org:443"}"#),
            "tunnel.allow",
            "SESSION_REQUIRED",
            behind(no_session),
        ),
        (
            post("/admin/kill-switch/release", b""),
            "kill_switch.release",
            "SESSION_REQUIRED",
            behind(no_session),
        ),
        (
            post(unlock, br#"{"passphrase":"x"}"#),
            "session.unlock",
            "INVALID_HTTP_HEAD",
            behind("session unlock requires the upgrade handshake"),
        ),
        (
            http_upgrade_request(unlock, "aumono-tunnel/1", br#"{"passphrase":"x"}"#),
            "session.unlock",
            "INVALID_HTTP_HEAD",
            behind("upgrade protocol does not match the route"),
        ),
        (
            http_upgrade_request(unlock, "aumono-session/1", b"x"),
            "session.unlock",
            "INVALID_JSON",
            behind("invalid JSON or schema mismatch"),
        ),
    ] {
        let state = Arc::new(unlock_proxy_state());
        let answer = roundtrip_raw_with_state(&request, Arc::clone(&state));
        let answer = String::from_utf8_lossy(&answer.body).into_owned();
        assert!(!answer.contains("conn:"), "{action} {reason}: {answer}");
        let audit = state.audit.lock().unwrap();
        let booked: Vec<_> = (audit.records().iter())
            .map(|r| (r.action.as_str(), r.reason_code.as_str(), r.detail.as_str()))
            .collect();
        assert_eq!(booked, [(action, reason, detail.as_str())]);
    }
}

/// A reload that is refused names the program that asked for it, in front of the reason, which
/// depends on the file.
#[test]
fn a_refused_reload_names_the_program() {
    let state = Arc::new(unlock_proxy_state());
    let answer = roundtrip_with_state(br#"{"action":"gateway.reload"}"#, Arc::clone(&state));
    assert_eq!(answer["reason_code"], "ReloadRejected", "fixture: {answer}");
    let reason = answer["detail"].as_str().expect("fixture: a reason");
    assert!(!reason.contains("conn:"), "{reason}");
    let audit = state.audit.lock().unwrap();
    let booked: Vec<_> = (audit.records().iter())
        .map(|r| (r.reason_code.as_str(), r.detail.as_str()))
        .collect();
    let expected = format!("{};{reason}", this_process(1));
    assert_eq!(booked, [("POLICY_RELOAD_REJECTED", expected.as_str())]);
}
