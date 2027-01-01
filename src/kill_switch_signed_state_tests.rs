//! The signed state on disk: writing and reading it, tampering, replays, the binding to the chain,
//! and files out of form.
//! Included via `#[path]` in `kill_switch_tests.rs` (`mod signed_state`). ⛔ PATH TRAP: `super::` is
//! `kill_switch::tests` here, NOT `kill_switch`.

use super::*;

const ACTIVE_FIELD: &str = "kill-switch json missing or non-boolean 'active' field";
const SEQ_FIELD: &str = "kill-switch json missing or non-integer 'seq' field";

/// The refusal of a genuine state that is older than the chain at the start.
fn replayed_at_boot(seq: u64, last_seq: u64) -> KsSignError {
    refused(&format!(
        "kill-switch seq replay: seq={seq} < last_seq={last_seq} - state older than audit chain"
    ))
}

/// The refusal of a genuine state that is newer than the chain at the start.
fn newer_at_boot(seq: u64, last_seq: u64) -> KsSignError {
    refused(&format!(
        "kill-switch state/audit mismatch: seq={seq} > last_seq={last_seq} - state newer than \
         audit chain"
    ))
}

// -- The signed state on disk --

#[test]
fn save_and_load_signed_state_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();

    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap();
    assert!(!active);
    assert_eq!(seq, 0);
}

/// If only the sync of the directory fails after the signature was renamed into place, the error
/// says that the signature is written. The state file is not written any more.
///
/// Fixture: `test_support::with_unsyncable_dir`. The cell writes the state file itself afterwards,
/// so that `load_verified_state` can check the signature.
#[test]
fn save_signed_state_names_a_signature_written_before_the_directory_sync_failed() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let sk = test_signing_key(0x42);
    let json_path = sub.join("kill-switch.json");
    let sig_path = sub.join(KS_SIG_FILE);

    let result = crate::test_support::with_unsyncable_dir(&sub, || {
        save_signed_state(&json_path, &sig_path, true, 1, &sk)
    });

    assert_eq!(
        result,
        Err(KsSignError::Io(format!(
            "sig written, directory sync failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )))
    );
    assert!(!json_path.exists(), "the state file is not written");
    std::fs::write(&json_path, r#"{"active":true,"seq":1}"#)
        .expect("fixture: the state file next to the signature");
    let state = load_verified_state(
        &json_path,
        &sig_path,
        &sk.verifying_key(),
        1,
        KsSeqBinding::ExactAudit,
    );
    assert_eq!(state, Ok((true, 1)), "the new signature is written");
}

/// Like [`save_signed_state_names_a_signature_written_before_the_directory_sync_failed`], for the
/// state file after the signature: both files carry the new state, and it verifies.
///
/// Fixture: the signature is in an ordinary directory; only that of the state file runs under
/// `test_support::with_unsyncable_dir`.
#[test]
fn save_signed_state_names_a_state_file_written_before_the_directory_sync_failed() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let sk = test_signing_key(0x42);
    let json_path = sub.join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    let result = crate::test_support::with_unsyncable_dir(&sub, || {
        save_signed_state(&json_path, &sig_path, true, 1, &sk)
    });

    assert_eq!(
        result,
        Err(KsSignError::Io(format!(
            "json written, directory sync failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )))
    );
    let state = load_verified_state(
        &json_path,
        &sig_path,
        &sk.verifying_key(),
        1,
        KsSeqBinding::ExactAudit,
    );
    assert_eq!(state, Ok((true, 1)), "the written state verifies");
}

/// If the signature cannot be created, the error says that writing it failed, and there is no file.
///
/// Fixture trap: the directory allows reading and searching but no writing; for root the
/// permissions do not hold, which the cell checks.
#[test]
fn save_signed_state_names_a_signature_it_could_not_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("readonly");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let sk = test_signing_key(0x42);
    let json_path = sub.join("kill-switch.json");
    let sig_path = sub.join(KS_SIG_FILE);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500))
        .expect("fixture: read and search only");
    let refusal = std::fs::File::create(sub.join("probe"))
        .err()
        .and_then(|e| e.raw_os_error());
    let result = save_signed_state(&json_path, &sig_path, true, 1, &sk);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");

    assert_eq!(
        refusal,
        Some(libc::EACCES),
        "fixture: the directory refuses new entries"
    );
    assert_eq!(
        result,
        Err(KsSignError::Io(format!(
            "write sig failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )))
    );
    assert_eq!(
        std::fs::read_dir(&sub)
            .expect("the directory reads")
            .count(),
        0,
        "no file is written"
    );
}

#[test]
fn signed_state_active_true_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();

    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::MonotonicAnchor).unwrap();
    assert!(active);
    assert_eq!(seq, 5);
}

#[test]
fn load_verified_json_missing_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // ⛔ Keep the signature here and compare the whole message. Every error of this function is a
    // `VerifyFailed`: with both files missing and only the variant checked, the cell could not tell
    // which file it failed at.
    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    std::fs::remove_file(&json_path).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused("cannot read kill-switch json: file not found"));
}

#[test]
fn load_verified_sig_missing_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // Only the state is there.
    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    std::fs::remove_file(&sig_path).unwrap();

    // ⛔ Compare the whole message: an empty text instead of an error would fail later, at the
    // length of the signature, with the same variant.
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused("cannot read kill-switch sig: file not found"));
}

#[test]
fn load_verified_tampered_json_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();

    // Tamper: change active to true
    std::fs::write(&json_path, r#"{"active":true,"seq":0}"#).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

#[test]
fn load_verified_tampered_seq_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();

    // Tamper: change seq
    std::fs::write(&json_path, r#"{"active":true,"seq":99}"#).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    // The refusal MUST come from the signature: without that check the state would fail at the
    // exact binding too (99 > 0).
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

#[test]
fn load_verified_tampered_sig_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();

    // Tamper sig
    std::fs::write(&sig_path, "00".repeat(64)).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

#[test]
fn load_verified_wrong_key_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk1 = test_signing_key(0x42);
    let vk2 = test_signing_key(0x43).verifying_key();
    assert_ne!(sk1.verifying_key(), vk2, "setup: the two keys must differ");

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 1, &sk1).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk2, 0, KsSeqBinding::ExactAudit).unwrap_err();
    // The refusal MUST come from the signature: without that check the state would fail at the
    // exact binding too (1 > 0).
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

/// The state is not genuine AND too old: the refusal MUST name the signature and NOT a replay, or
/// the operator and the record would get the wrong cause.
#[test]
fn load_verified_invalid_sig_with_stale_seq_fails_as_signature() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk_owner = test_signing_key(0x42);
    let vk = sk_owner.verifying_key();
    // A foreign key signs a state with an OLD number (2 < 5). The signature is in form, so it
    // reaches the check of Ed25519.
    let sk_alien = test_signing_key(0x43);

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);
    save_signed_state(&json_path, &sig_path, true, 2, &sk_alien).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 5, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED));
}

// -- Replays and the binding to the chain --

#[test]
fn load_verified_replay_seq_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 3, &sk).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 5, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, replayed_at_boot(3, 5));
}

/// At the start the refusal of a state that differs from the chain says on which side it is; the
/// reloader of the running daemon keeps the short text. Both read the older state against the same
/// number, so only the binding makes the difference.
#[test]
fn a_state_beside_the_chain_names_its_side_at_boot_and_stays_terse_for_the_reloader() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();
    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);
    let refusal = |seq, binding| {
        save_signed_state(&json_path, &sig_path, true, seq, &sk).unwrap();
        load_verified_state(&json_path, &sig_path, &vk, 5, binding)
            .unwrap_err()
            .to_string()
    };

    assert_eq!(
        refusal(3, KsSeqBinding::ExactAudit),
        "verification failed: kill-switch seq replay: seq=3 < last_seq=5 - state older than audit \
         chain",
        "boot, the state is older"
    );
    assert_eq!(
        refusal(7, KsSeqBinding::ExactAudit),
        "verification failed: kill-switch state/audit mismatch: seq=7 > last_seq=5 - state newer \
         than audit chain",
        "boot, the state is newer"
    );
    assert_eq!(
        refusal(3, KsSeqBinding::MonotonicAnchor),
        "verification failed: kill-switch seq replay: seq=3 < last_seq=5",
        "running daemon"
    );
}

#[test]
fn load_verified_same_seq_nonzero_ok() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 3, &sk).unwrap();

    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::ExactAudit).unwrap();
    assert!(active);
    assert_eq!(seq, 3);
}

#[test]
fn load_verified_initial_seq_zero_ok() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // The state after `init`.
    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap();
    assert!(!active);
    assert_eq!(seq, 0);
}

#[test]
fn load_verified_seq_increases_ok() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();

    // The reloader: the CLI may be ahead of what the daemon remembers.
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::MonotonicAnchor).unwrap();
    assert!(active);
    assert_eq!(seq, 5);
}

#[test]
fn load_verified_exact_audit_rejects_state_newer_than_audit() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // The state the reloader takes in the cell above MUST fail at the start: nothing in the program
    // leaves one that is newer than the chain (`KsSeqBinding::ExactAudit`).
    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, newer_at_boot(5, 3));

    // Newer by one.
    save_signed_state(&json_path, &sig_path, true, 4, &sk).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, newer_at_boot(4, 3));

    // The counterpart: the same number is valid at the start.
    save_signed_state(&json_path, &sig_path, true, 3, &sk).unwrap();
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::ExactAudit).unwrap();
    assert!(active);
    assert_eq!(seq, 3);

    // For the reloader an older state is a replay too: only a newer one may differ.
    save_signed_state(&json_path, &sig_path, false, 2, &sk).unwrap();
    let err = load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::MonotonicAnchor)
        .unwrap_err();
    assert_eq!(err, refused("kill-switch seq replay: seq=2 < last_seq=3"));

    // For the reloader the same number is valid, as at every reload without a change.
    save_signed_state(&json_path, &sig_path, false, 3, &sk).unwrap();
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 3, KsSeqBinding::MonotonicAnchor).unwrap();
    assert!(!active);
    assert_eq!(seq, 3);
}

// -- An attacker who wants to switch the kill switch off --

/// The kill switch is ON. The attacker can read and write the files and has old signed states, but
/// NOT the signing key. Every attack MUST end in an error, which means: deny everything.
///
/// Fixture: the cell signs the old states itself; in attack 8 a foreign key signs.
#[test]
fn elite_attacker_downgrade_simulation() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // The kill switch is ON with the number 5.
    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::MonotonicAnchor).unwrap();
    assert!(active && seq == 5, "the setup failed");

    // The chain says the same number.
    let last_seq: u64 = 5;

    // Attack 1, the most dangerous one: an old OFF with the number 2 and its genuine signature.
    save_signed_state(&json_path, &sig_path, false, 2, &sk).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(err, replayed_at_boot(2, 5), "attack 1");

    // Attack 2: the state after `init`, with the number 0.
    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(err, replayed_at_boot(0, 5), "attack 2");

    // Attack 3: older by one.
    save_signed_state(&json_path, &sig_path, false, 4, &sk).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(err, replayed_at_boot(4, 5), "attack 3");

    // Attack 4: OFF in the state file, next to the signature for ON.
    save_signed_state(&json_path, &sig_path, true, 5, &sk).unwrap();
    std::fs::write(&json_path, r#"{"active":false,"seq":5}"#).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED), "attack 4");

    // Attack 5: OFF with a higher number, next to the same signature.
    std::fs::write(&json_path, r#"{"active":false,"seq":99}"#).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    // Not from the exact binding (99 > 5).
    assert_eq!(err, refused(SIGNATURE_FAILED), "attack 5");

    // Attack 6: both files are deleted.
    std::fs::remove_file(&json_path).expect("fixture: the attacker deletes the state");
    std::fs::remove_file(&sig_path).expect("fixture: the attacker deletes the signature");
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(
        err,
        refused("cannot read kill-switch json: file not found"),
        "attack 6"
    );

    // Attack 7: both files are empty.
    std::fs::write(&json_path, "").unwrap();
    std::fs::write(&sig_path, "").unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    assert_eq!(
        err,
        refused("kill-switch json malformed: EOF while parsing a value at line 1 column 0"),
        "attack 7"
    );

    // Attack 8: OFF with the next number, signed with a key of the attacker.
    let sk2 = test_signing_key(0x43);
    save_signed_state(&json_path, &sig_path, false, 6, &sk2).unwrap();
    let err = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::ExactAudit,
    )
    .unwrap_err();
    // Not from the exact binding (6 > 5).
    assert_eq!(err, refused(SIGNATURE_FAILED), "attack 8");

    // The counterpart: the operator releases it with the right key and the next number.
    save_signed_state(&json_path, &sig_path, false, 6, &sk).unwrap();
    let (active, seq) = load_verified_state(
        &json_path,
        &sig_path,
        &vk,
        last_seq,
        KsSeqBinding::MonotonicAnchor,
    )
    .unwrap();
    assert!(!active, "a legitimate deactivation must work");
    assert_eq!(seq, 6);

    // The counterpart at the start: the chain has followed to the number 6, and the exact binding
    // takes the state.
    let (active, seq) =
        load_verified_state(&json_path, &sig_path, &vk, 6, KsSeqBinding::ExactAudit).unwrap();
    assert!(!active, "ExactAudit must accept the consistent state");
    assert_eq!(seq, 6);
}

// -- The files: their form and their mode --

#[test]
fn sig_file_is_hex_128_chars() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();

    let sig_content = std::fs::read_to_string(&sig_path).unwrap();
    assert_eq!(
        sig_content.len(),
        128,
        "Ed25519 sig = 64 bytes = 128 hex chars"
    );
    assert!(sig_content.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn json_file_contains_seq() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 42, &sk).unwrap();

    let content = std::fs::read_to_string(&json_path).unwrap();
    let val: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(val["active"], true);
    assert_eq!(val["seq"], 42);
}

#[test]
fn sig_file_permissions_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();

    let meta = std::fs::metadata(&sig_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

// -- A signature out of form --

#[test]
fn load_verified_sig_not_hex_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    std::fs::write(&sig_path, "not hex at all!!!").unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(
        err,
        refused("kill-switch sig invalid hex: odd-length hex string")
    );
}

#[test]
fn load_verified_sig_wrong_length_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, false, 0, &sk).unwrap();
    // 32 bytes hex instead of 64
    std::fs::write(&sig_path, "aa".repeat(32)).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused("kill-switch sig must be exactly 64 bytes"));
}

// -- A state file out of form --

#[test]
fn load_verified_json_not_json_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let vk = test_signing_key(0x42).verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    std::fs::write(&json_path, "not json").unwrap();
    std::fs::write(&sig_path, "aa".repeat(64)).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(
        err,
        refused("kill-switch json malformed: expected ident at line 1 column 2")
    );
}

#[test]
fn load_verified_json_missing_seq_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let vk = test_signing_key(0x42).verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // The signature is false in every round; it would only be checked after the fields.
    std::fs::write(&sig_path, "aa".repeat(64)).unwrap();

    // `seq` is missing.
    std::fs::write(&json_path, r#"{"active":false}"#).unwrap();

    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SEQ_FIELD), "seq is missing");

    // `seq` is no integer. A float, a negative number and one above `u64::MAX` come out the same
    // way in serde_json (`as_u64`), which no cell here checks.
    std::fs::write(&json_path, r#"{"active":false,"seq":"5"}"#).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SEQ_FIELD), "seq is a string");

    // The counterpart: only `seq` differs and is valid now, and the refusal comes from the
    // signature.
    std::fs::write(&json_path, r#"{"active":false,"seq":0}"#).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED), "seq is valid");
}

/// `load_verified_state` refuses an `active` that is missing or no bool. The cell
/// `load_without_a_boolean_active_field_fails` checks this only for `load_from_file`, in test
/// builds.
#[test]
fn load_verified_json_missing_or_non_boolean_active_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let vk = test_signing_key(0x42).verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    // The signature is false in every round; it would only be checked after the fields.
    std::fs::write(&sig_path, "aa".repeat(64)).unwrap();

    // `active` is missing.
    std::fs::write(&json_path, r#"{"seq":0}"#).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(ACTIVE_FIELD), "active is missing");

    // `active` is no bool. A number, `null`, an object and an array come out the same way in
    // serde_json (`as_bool`), which no cell here checks.
    std::fs::write(&json_path, r#"{"active":"yes","seq":0}"#).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(ACTIVE_FIELD), "active is a string");

    // The counterpart: only `active` differs and is valid now, and the refusal comes from the
    // signature.
    std::fs::write(&json_path, r#"{"active":true,"seq":0}"#).unwrap();
    let err =
        load_verified_state(&json_path, &sig_path, &vk, 0, KsSeqBinding::ExactAudit).unwrap_err();
    assert_eq!(err, refused(SIGNATURE_FAILED), "active is valid");
}

/// The signature binds the two values and not the bytes of the file: with a further field the state
/// still loads, with another value it never does.
#[test]
fn load_verified_takes_an_extra_field_and_binds_both_values() {
    let dir = crate::test_support::tempdir().unwrap();
    let sk = test_signing_key(0x42);
    let vk = sk.verifying_key();

    let json_path = dir.path().join("kill-switch.json");
    let sig_path = dir.path().join(KS_SIG_FILE);

    save_signed_state(&json_path, &sig_path, true, 1, &sk).unwrap();
    for (json, loaded) in [
        (r#"{"active":true,"seq":1,"extra":"x"}"#, Some((true, 1))),
        (r#"{"active":false,"seq":1,"extra":"x"}"#, None),
        (r#"{"active":true,"seq":2,"extra":"x"}"#, None),
    ] {
        std::fs::write(&json_path, json).unwrap();
        let binding = KsSeqBinding::MonotonicAnchor;
        let state = load_verified_state(&json_path, &sig_path, &vk, 0, binding);
        assert_eq!(state.ok(), loaded, "{json}");
    }
}
