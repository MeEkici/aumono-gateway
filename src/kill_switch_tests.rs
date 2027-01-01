//! The tests of `kill_switch`, included via `#[path]` in `kill_switch.rs` (`mod tests`;
//! `super::` = `kill_switch`).

use super::*;
use crate::audit::AuditStore;

/// The key of the chains for `apply_toggle` and for the functions that read the chain. Any value
/// does, but a saved chain loads only with the same one.
const TEST_CHAIN_KEY: [u8; 32] = [0x3au8; 32];

/// An Ed25519 key from a fixed seed, for cells that need a key but do not check where it comes
/// from. So every run is the same.
///
/// Different values of `seed` give different seeds. The cells with a foreign key check with
/// `assert_ne!` that the keys differ too. Every `u8` works, 0 included.
fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

const SIGNATURE_FAILED: &str = "signature verification failed";

/// The refusal with the reason `cause`.
fn refused(cause: &str) -> KsSignError {
    KsSignError::VerifyFailed(cause.to_string())
}

// -- The switch and its records --

#[test]
fn default_is_inactive() {
    let ks = KillSwitch::new();
    assert!(!ks.is_active());
}

#[test]
fn trigger_activates() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "test_operator", 1)
        .expect("test: unexpected audit error");
    assert!(ks.is_active());
    assert_eq!(audit.records()[0].event_kind, "KILL_SWITCH_TRIGGERED");
}

/// `book_release` books RELEASED and leaves the switch ON; `apply_toggle` switches it off once the
/// chain and the state are saved.
#[test]
fn book_release_records_without_flipping() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "test_operator", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "test_operator", 2)
        .expect("test: unexpected audit error");
    assert!(ks.is_active(), "booking does not switch");
    assert_eq!(audit.records()[1].event_kind, "KILL_SWITCH_RELEASED");
    assert_eq!(audit.records()[1].detail, "ks_seq=2");
}

#[test]
fn arm_emits_event() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.arm(&mut audit, "ph1", "test_operator")
        .expect("test: unexpected audit error");
    assert!(!ks.is_active(), "arm must not change active state");
    assert_eq!(audit.records()[0].event_kind, "KILL_SWITCH_ARMED");
    assert_eq!(audit.records()[0].subject_id, "test_operator");
}

#[test]
fn full_lifecycle_armed_triggered_released() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    ks.arm(&mut audit, "ph1", "test_operator")
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "test_operator", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "test_operator", 2)
        .expect("test: unexpected audit error");

    assert!(audit.verify_chain().is_ok());
    assert_eq!(audit.len(), 3);
    assert_eq!(audit.records()[0].event_kind, "KILL_SWITCH_ARMED");
    assert_eq!(audit.records()[1].event_kind, "KILL_SWITCH_TRIGGERED");
    assert_eq!(audit.records()[2].event_kind, "KILL_SWITCH_RELEASED");
}

#[test]
fn audit_chain_valid_after_kill_switch_cycle() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    ks.trigger(&mut audit, "ph1", "test_operator", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "test_operator", 2)
        .expect("test: unexpected audit error");

    assert!(audit.verify_chain().is_ok());
    assert_eq!(audit.len(), 2);
}

// -- `save_to_file` and `load_from_file`: a state without a signature, only in test builds --

#[test]
fn load_nonexistent_returns_inactive() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");
    let ks = KillSwitch::load_from_file(&path).unwrap();
    assert!(!ks.is_active());
}

#[test]
fn save_and_load_active_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");

    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "test_operator", 1)
        .expect("test: unexpected audit error");
    ks.save_to_file(&path).unwrap();

    let loaded = KillSwitch::load_from_file(&path).unwrap();
    assert!(loaded.is_active());
}

#[test]
fn save_and_load_inactive_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");

    let ks = KillSwitch::new();
    ks.save_to_file(&path).unwrap();

    let loaded = KillSwitch::load_from_file(&path).unwrap();
    assert!(!loaded.is_active());
}

#[test]
fn load_malformed_json_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");
    std::fs::write(&path, "this is not json!!!").unwrap();

    let err = KillSwitch::load_from_file(&path).unwrap_err();
    assert_eq!(
        err,
        "kill-switch file malformed JSON: expected ident at line 1 column 2"
    );
}

// ⚠ `load_from_file` exists only in test builds. For `load_verified_state` the same is checked by
// `load_verified_json_missing_or_non_boolean_active_fails`.
#[test]
fn load_without_a_boolean_active_field_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");
    for state in [r#"{"status":"on"}"#, r#"{"active":"yes"}"#] {
        std::fs::write(&path, state).unwrap();
        assert_eq!(
            KillSwitch::load_from_file(&path).unwrap_err(),
            "kill-switch file missing or non-boolean 'active' field",
            "{state}"
        );
    }
}

/// Saving from 8 threads at once does not corrupt the file. This checks `persist.rs::atomic_write`:
/// each call has a temporary file of its own, and the rename replaces the file at once, so a reader
/// sees the old OR the new one and never half of one.
#[test]
fn concurrent_save_no_corruption() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 8;
    const ITER_PER_THREAD: usize = 20;
    const TOTAL: u64 = (THREADS * ITER_PER_THREAD) as u64;

    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");
    let ks = Arc::new(KillSwitch::new());
    let barrier = Arc::new(Barrier::new(THREADS));

    let mut handles = Vec::new();
    for i in 0..THREADS {
        let ks_clone = Arc::clone(&ks);
        let path_clone = path.clone();
        let barrier_clone = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier_clone.wait();
            let mut save_ok = 0u64;
            let mut load_ok = 0u64;
            for k in 0..ITER_PER_THREAD {
                let val = (i + k) % 2 == 0;
                ks_clone
                    .active
                    .store(val, std::sync::atomic::Ordering::SeqCst);
                if ks_clone.save_to_file(&path_clone).is_ok() {
                    save_ok += 1;
                }
                if KillSwitch::load_from_file(&path_clone).is_ok() {
                    load_ok += 1;
                }
            }
            (save_ok, load_ok)
        }));
    }

    let mut total_save_ok = 0u64;
    let mut total_load_ok = 0u64;
    for h in handles {
        let (save_ok, load_ok) = h.join().unwrap();
        total_save_ok += save_ok;
        total_load_ok += load_ok;
    }

    // (a) Every save succeeds: with a shared temporary file they would get in each other's way.
    assert_eq!(
        total_save_ok, TOTAL,
        "all {TOTAL} saves must succeed under concurrency, got {total_save_ok}"
    );
    // (b) Every load succeeds: without the rename a reader could find half a file.
    assert_eq!(
        total_load_ok, TOTAL,
        "all {TOTAL} loads must succeed (atomic rename, no torn write), got {total_load_ok}"
    );
    // (c) The file that stays loads.
    KillSwitch::load_from_file(&path).expect("final state must be loadable after concurrent saves");
}

// -- Errors and permissions of `save_to_file`; who did it in the records --

#[test]
fn save_to_readonly_dir_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");

    let ks = KillSwitch::new();
    ks.active.store(true, std::sync::atomic::Ordering::SeqCst);

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o444)).unwrap();
    let result = ks.save_to_file(&path);
    assert!(result.is_err(), "save_to_file must fail on read-only dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn save_to_file_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");

    let ks = KillSwitch::new();
    ks.save_to_file(&path).unwrap();

    let meta = std::fs::metadata(&path).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "kill-switch.json must be 0600, got {mode:o}");
}

#[test]
fn save_to_file_cleans_tmp_on_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("kill-switch.json");

    let ks = KillSwitch::new();
    ks.active.store(true, std::sync::atomic::Ordering::SeqCst);

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o444)).unwrap();
    let saved = ks.save_to_file(&path);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(saved.is_err(), "a read-only dir fails the save");
    let tmp_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        tmp_files.is_empty(),
        "no tmp files must remain after open failure"
    );

    std::fs::create_dir_all(&path).unwrap();
    let result = ks.save_to_file(&path);
    assert!(result.is_err(), "rename to dir must fail");
    let tmp_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        tmp_files.is_empty(),
        "tmp file must be cleaned up after rename failure"
    );

    std::fs::remove_dir_all(&path).unwrap();
}

#[test]
fn operator_id_recorded_in_all_events() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    ks.arm(&mut audit, "ph1", "admin_alice")
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "admin_alice", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "admin_bob", 2)
        .expect("test: unexpected audit error");

    assert_eq!(audit.records()[0].subject_id, "admin_alice");
    assert_eq!(audit.records()[1].subject_id, "admin_alice");
    assert_eq!(audit.records()[2].subject_id, "admin_bob");

    assert!(audit.verify_chain().is_ok());
}

#[test]
fn recovery_operator_id_in_audit() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    ks.trigger(&mut audit, "ph1", "recovery", 1)
        .expect("test: unexpected audit error");
    assert_eq!(audit.records()[0].subject_id, "recovery");

    ks.book_release(&mut audit, "ph1", "recovery", 2)
        .expect("test: unexpected audit error");
    assert_eq!(audit.records()[1].subject_id, "recovery");
}

// -- The number in the detail of the records --

#[test]
fn trigger_records_ks_seq_in_detail() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 42)
        .expect("test: unexpected audit error");
    assert_eq!(audit.records()[0].detail, "ks_seq=42");
}

#[test]
fn release_records_ks_seq_in_detail() {
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 2)
        .expect("test: unexpected audit error");
    assert_eq!(audit.records()[1].detail, "ks_seq=2");
}

// -- The signed bytes --

#[test]
fn canonical_payload_deterministic() {
    let p1 = canonical_payload(true, 42);
    let p2 = canonical_payload(true, 42);
    assert_eq!(p1, p2);
}

#[test]
fn canonical_payload_active_vs_inactive_differs() {
    let p_active = canonical_payload(true, 1);
    let p_inactive = canonical_payload(false, 1);
    assert_ne!(p_active, p_inactive);
}

#[test]
fn canonical_payload_different_seq_differs() {
    let p1 = canonical_payload(true, 1);
    let p2 = canonical_payload(true, 2);
    assert_ne!(p1, p2);
}

#[test]
fn canonical_payload_structure() {
    let p = canonical_payload(false, 0x0102030405060708);
    assert!(p.starts_with(KS_DOMAIN_PREFIX));
    let rest = &p[KS_DOMAIN_PREFIX.len()..];
    assert_eq!(rest.len(), 9); // 1 byte active + 8 bytes seq
    assert_eq!(rest[0], 0x00); // inactive
    assert_eq!(&rest[1..], &0x0102030405060708u64.to_le_bytes());
}

/// Pins ALL signed bytes as a LITERAL, on purpose WITHOUT the constant `KS_DOMAIN_PREFIX`:
/// `canonical_payload_structure` compares with the constant and would follow each change of it. The
/// cell of the signature below notices a change too, but it does not show WHERE the bytes differ.
///
/// ⛔ If this cell fails, NEVER adapt the literal: a change makes every existing `kill-switch.sig`
/// invalid, so the start ends and the reloader denies everything. It takes a design for the
/// migration, as at `key_root_tests.rs::the_keys_match_the_external_oracle`.
#[test]
fn canonical_payload_pins_prefix_and_layout_literally() {
    assert_eq!(
        canonical_payload(true, 1).as_slice(),
        b"gateway-kill-switch-v1:\x01\x01\x00\x00\x00\x00\x00\x00\x00",
        "canonical_payload differs from the pinned literal of the bytes (a drift of the prefix or \
         the layout breaks every existing signature)"
    );
}

/// The Ed25519 signature against an EXTERNAL oracle. Ed25519 is deterministic (RFC 8032): the
/// verifying key follows from the seed alone, and the signature from the seed and the signed bytes.
/// There is one assert for each.
///
/// The cells that sign and verify are blind to a change that hits both alike: they would agree with
/// each other, while every signature on disk became invalid. So whether a new version of
/// `ed25519_dalek` signs the same way is checked here. The cell runs in the suite, not in the
/// pre-commit hook.
///
/// Two separate implementations computed the values and agree: pynacl/libsodium
/// (`SigningKey(seed).sign`) and openssl (`pkeyutl -sign -rawin` with the raw seed in PKCS#8). The
/// seed is that of `test_signing_key(0x42)`, the signed bytes are `canonical_payload(true, 1)`.
///
/// LIMIT: it pins ONE point; the cells that sign and verify cover the rest.
/// ⛔ If this cell fails, NEVER adapt the values: take the change back or migrate on purpose
/// (`key_root_tests.rs::the_keys_match_the_external_oracle`).
#[test]
fn sign_ks_state_known_answer_external_oracle() {
    let sk = test_signing_key(0x42);
    assert_eq!(
        hex_encode(sk.verifying_key().as_bytes()),
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
        "the derivation of the Ed25519 verifying key differs from the external oracle"
    );
    let sig = sign_ks_state(true, 1, &sk);
    assert_eq!(
        hex_encode(sig.to_bytes().as_slice()),
        "b88513f93fb25227611c679e89d0ddc782ff785e27bfafcfbcb6705201bdad61\
         d891306b5f7688fb0ac36a14d2f404772afba40306c0e6fba91d8b7473ce3d03",
        "the Ed25519 signature differs from the external oracle (a drift of the crate would \
         invalidate every existing signature)"
    );
}

// -- Sign and verify --

#[test]
fn sign_and_verify_roundtrip() {
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let sig = sign_ks_state(true, 1, &sk);
    assert!(verify_ks_signature(true, 1, &sig, &vk).is_ok());
}

#[test]
fn verify_wrong_active_fails() {
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let sig = sign_ks_state(true, 1, &sk);
    let err = verify_ks_signature(false, 1, &sig, &vk).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

#[test]
fn verify_wrong_seq_fails() {
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let sig = sign_ks_state(true, 1, &sk);
    let err = verify_ks_signature(true, 2, &sig, &vk).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

#[test]
fn verify_wrong_key_fails() {
    let sk1 = test_signing_key(0x42);
    let vk2 = test_signing_key(0x43).verifying_key();
    assert_ne!(sk1.verifying_key(), vk2, "setup: the two keys must differ");

    let sig = sign_ks_state(true, 1, &sk1);
    let err = verify_ks_signature(true, 1, &sig, &vk2).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

/// The key and R are the neutral element and s is 0, so the equation -[k]A + [s]B = R holds for
/// every message. Only the strict check refuses a point of small order.
#[test]
fn a_signature_of_small_order_is_refused() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let vk = VerifyingKey::from_bytes(&identity).expect("FIXTURE: the point decodes");
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(&identity);
    let sig = Signature::from_bytes(&bytes);

    let err = verify_ks_signature(true, 1, &sig, &vk).unwrap_err();

    assert_eq!(
        err,
        KsSignError::VerifyFailed("signature verification failed".to_string())
    );
}

// -- Property tests: sign and verify any state --

use proptest::prelude::*;

proptest! {
    /// What is signed also verifies, for any state and any number.
    #[test]
    fn prop_sign_verify_roundtrip(active in any::<bool>(), seq in any::<u64>()) {
        let sk = test_signing_key(0x42);
        let vk = sk.verifying_key();

        let sig = sign_ks_state(active, seq, &sk);
        prop_assert!(
            verify_ks_signature(active, seq, &sig, &vk).is_ok(),
            "roundtrip failed for active={}, seq={}", active, seq
        );
    }

    /// The counterpart: with the other state it does not verify.
    #[test]
    fn prop_tamper_active_detected(seq in any::<u64>()) {
        let sk = test_signing_key(0x42);
        let vk = sk.verifying_key();

        let sig = sign_ks_state(true, seq, &sk);
        let err = verify_ks_signature(false, seq, &sig, &vk);
        prop_assert!(err.is_err(), "flipped active not detected at seq={}", seq);
    }

    /// The counterpart: with another number it does not verify.
    #[test]
    fn prop_tamper_seq_detected(
        active in any::<bool>(),
        seq in any::<u64>(),
        wrong_seq in any::<u64>(),
    ) {
        prop_assume!(seq != wrong_seq);
        let sk = test_signing_key(0x42);
        let vk = sk.verifying_key();

        let sig = sign_ks_state(active, seq, &sk);
        let err = verify_ks_signature(active, wrong_seq, &sig, &vk);
        prop_assert!(
            err.is_err(),
            "tampered seq not detected: signed={}, verified={}", seq, wrong_seq
        );
    }
}

// -- The next number --

#[test]
fn next_seq_increments() {
    assert_eq!(next_seq(0).unwrap(), 1);
    assert_eq!(next_seq(41).unwrap(), 42);
}

#[test]
fn next_seq_overflow_fails() {
    let err = next_seq(u64::MAX).unwrap_err();
    assert!(matches!(err, KsSignError::SeqExhausted));
}

// -- last_kill_switch_seq --

#[test]
fn last_kill_switch_seq_empty_audit() {
    let audit = KeyedChain::new(&TEST_CHAIN_KEY);
    assert_eq!(last_kill_switch_seq(&audit).unwrap(), 0);
}

#[test]
fn last_kill_switch_seq_from_triggered() {
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    ks.trigger(&mut audit, "ph1", "op", 5)
        .expect("test: unexpected audit error");
    assert_eq!(last_kill_switch_seq(&audit).unwrap(), 5);
}

#[test]
fn last_kill_switch_seq_from_released() {
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    ks.trigger(&mut audit, "ph1", "op", 5)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 6)
        .expect("test: unexpected audit error");
    assert_eq!(last_kill_switch_seq(&audit).unwrap(), 6);
}

#[test]
fn last_kill_switch_seq_ignores_armed() {
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    ks.arm(&mut audit, "ph1", "op")
        .expect("test: unexpected audit error");
    assert_eq!(last_kill_switch_seq(&audit).unwrap(), 0);
}

#[test]
fn last_kill_switch_seq_multiple_cycles() {
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 2)
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "op", 3)
        .expect("test: unexpected audit error");
    assert_eq!(last_kill_switch_seq(&audit).unwrap(), 3);
}

// -- last_kill_switch_seq: a detail out of form --

#[test]
fn last_kill_switch_seq_corrupt_detail_fails() {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&crate::audit::AuditEvent {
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
        .expect("test: unexpected audit error");
    let err = last_kill_switch_seq(&audit).unwrap_err();
    assert_eq!(
        err,
        refused(
            "kill-switch audit record has unparseable ks_seq: \"ks_seq=not_a_number\": invalid \
             digit found in string"
        )
    );
}

#[test]
fn last_kill_switch_seq_missing_prefix_fails() {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash: "ph1",
            subject_id: "op",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "wrong_prefix=5",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    let err = last_kill_switch_seq(&audit).unwrap_err();
    assert_eq!(
        err,
        refused("kill-switch audit record missing ks_seq in detail: \"wrong_prefix=5\"")
    );
}

#[test]
fn last_kill_switch_seq_empty_detail_fails() {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::KillSwitchReleased,
            policy_hash: "ph1",
            subject_id: "op",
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
        .expect("test: unexpected audit error");
    let err = last_kill_switch_seq(&audit).unwrap_err();
    assert_eq!(
        err,
        refused("kill-switch audit record missing ks_seq in detail: \"\"")
    );
}

// -- last_kill_switch_state: the pivot of a rotation (I-5 (3), I-39 (a) and (d)) --

/// Appends a pivot with the fields of the program and this `detail`, which
/// `audit_rotation.rs::parse_pivot_anchors` reads.
fn append_pivot(audit: &mut dyn AuditSink, detail: &str) {
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "none",
            subject_id: "system",
            action: "audit-rotation",
            decision: AuditDecision::None,
            reason_code: AuditReason::AuditRotationCap,
            detail,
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

/// A pivot that carries the state of the kill switch gives the number and the state, for ON and for
/// OFF.
#[test]
fn last_kill_switch_state_reads_known_state_from_pivot() {
    for (segment, want) in [("true", true), ("false", false)] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_pivot(
            &mut audit,
            &format!(
                "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active={segment};ks_reset=none"
            ),
        );
        assert_eq!(
            last_kill_switch_state(&audit).expect("pivot with state is derivable"),
            Some((7, want)),
            "ks_active={segment}: state and seq come from the pivot"
        );
    }
}

/// `ks_active=none` says that no earlier file had a record of the kill switch. The answer is that
/// of a chain without one, as after `init`.
#[test]
fn last_kill_switch_state_reads_absent_from_pivot() {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_pivot(
        &mut audit,
        "archive=a.json;records=9;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none",
    );
    assert_eq!(
        last_kill_switch_state(&audit).expect("pivot without any KS event is derivable"),
        None
    );
}

/// A pivot out of form is an error that says so, and nothing is guessed:
/// - a segment that is not `key=value`
/// - a value of `ks_active` or `ks_reset` that does not exist (`unknown` does not belong to
///   `ks_active`)
/// - a missing segment, also with `ks_seq=0`
#[test]
fn last_kill_switch_state_malformed_pivot_reports_malformed() {
    for detail in [
        "garbage-not-key-value",
        "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=weird;ks_reset=none",
        "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=weird",
        "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none",
        "archive=a.json;records=9;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none",
        "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=unknown;ks_reset=none",
    ] {
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        append_pivot(&mut audit, detail);
        let err = last_kill_switch_state(&audit).expect_err("malformed pivot must fail closed");
        assert_eq!(
            err,
            refused(&format!(
                "rotation pivot record has malformed anchor snapshot in detail: {detail:?}"
            ))
        );
    }
}

/// A record of the kill switch AFTER the pivot counts, not the pivot.
#[test]
fn last_kill_switch_state_live_event_after_pivot_wins() {
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_pivot(
        &mut audit,
        "archive=a.json;records=9;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=none",
    );
    ks.book_release(&mut audit, "ph1", "op", 9)
        .expect("test: unexpected audit error");
    assert_eq!(
        last_kill_switch_state(&audit).expect("live event is derivable"),
        Some((9, false))
    );
}

// -- The detail of the records passes the filter of the chain unchanged --
//
// `ks_seq=` and the digits of a `u64` are at most 27 bytes, all printable, so
// `audit_append.rs::push_record` changes nothing. The cells check the smallest and the largest
// number.

#[test]
fn ks_trig_hash_chain_valid_post_sanitize() {
    // Three records in a chain that verifies; `verify_chain` does not notice a detail changed
    // before its hash.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "op", 2)
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "op", 3)
        .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("hash chain valid post-sanitize (trigger sequence)");
}

#[test]
fn ks_trig_identity_u64_max() {
    // The longest detail.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", u64::MAX)
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records()[0].detail,
        "ks_seq=18446744073709551615",
        "u64::MAX Identity post-sanitize"
    );
}

#[test]
fn ks_trig_identity_u64_zero() {
    // The smallest number.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 0)
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records()[0].detail,
        "ks_seq=0",
        "u64=0 Identity post-sanitize (BVA-lower)"
    );
}

#[test]
fn ks_rel_hash_chain_valid_post_sanitize() {
    // Triggers and releases in turn, in a chain that verifies.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 2)
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "ph1", "op", 3)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 4)
        .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("hash chain valid post-sanitize (mixed trigger+release)");
}

#[test]
fn ks_rel_identity_u64_max() {
    // The longest detail, for `book_release`.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", u64::MAX)
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records()[1].detail,
        "ks_seq=18446744073709551615",
        "u64::MAX Identity post-sanitize (release)"
    );
}

#[test]
fn ks_rel_identity_u64_zero() {
    // The smallest number, for `book_release`.
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph1", "op", 1)
        .expect("test: unexpected audit error");
    ks.book_release(&mut audit, "ph1", "op", 0)
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records()[1].detail,
        "ks_seq=0",
        "u64=0 Identity post-sanitize (release, BVA-lower)"
    );
}

// -- The signed state on disk --

#[path = "kill_switch_signed_state_tests.rs"]
mod signed_state;

// -- apply_toggle --

#[path = "kill_switch_toggle_tests.rs"]
mod toggle;
