//! `apply_toggle`: the order of intent, chain and state, what an error leaves, and the gates before
//! `off`.
//! Included via `#[path]` in `kill_switch_tests.rs` (`mod toggle`). ⛔ PATH TRAP: `super::` is
//! `kill_switch::tests` here, NOT `kill_switch`.

use super::*;

/// Appends a record of any kind, with a fixed policy hash.
fn append_kind(audit: &mut dyn AuditSink, event_kind: EventKind, detail: &str) {
    audit
        .append(&AuditEvent {
            event_kind,
            policy_hash: "ph",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: append");
}

/// Saves the chain as the CLI does.
fn save_chain(
    audit_path: &Path,
) -> impl FnOnce(&mut KeyedChain) -> Result<(), crate::audit::SaveError> + '_ {
    move |store: &mut KeyedChain| store.save_to_file(audit_path)
}

/// `on` and then `off`: the records (ARMED and TRIGGERED, then RELEASED) carry the operator, the
/// policy hash and the next `ks_seq`. The switch follows, the intent is gone after each, and the
/// signed state verifies with the exact binding.
#[test]
fn apply_toggle_on_then_off_writes_chain_state_and_clears_intent() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x11);
    let vk = sk.verifying_key();
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let json_path = d.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = d.join(KS_SIG_FILE);

    let seq = apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        true,
        "uid:7",
        "ph-on",
        save_chain(&audit_path),
    )
    .expect("on");
    assert_eq!(seq, 1);
    assert!(ks.is_active());
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds, ["KILL_SWITCH_ARMED", "KILL_SWITCH_TRIGGERED"]);
    assert_eq!(audit.records()[1].detail, "ks_seq=1");
    assert_eq!(audit.records()[1].subject_id, "uid:7");
    assert_eq!(audit.records()[1].policy_hash, "ph-on");
    assert!(
        !d.join(INTENT_FILE).exists(),
        "the intent is deleted after the success"
    );
    assert!(audit_path.exists(), "persist ran");
    assert_eq!(
        load_verified_state(&json_path, &sig_path, &vk, 1, KsSeqBinding::ExactAudit).unwrap(),
        (true, 1)
    );

    let seq = apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        false,
        "uid:7",
        "ph-off",
        save_chain(&audit_path),
    )
    .expect("off");
    assert_eq!(seq, 2);
    assert!(!ks.is_active());
    assert_eq!(audit.records()[2].event_kind, "KILL_SWITCH_RELEASED");
    assert_eq!(audit.records()[2].detail, "ks_seq=2");
    assert_eq!(audit.records()[2].policy_hash, "ph-off");
    assert!(!d.join(INTENT_FILE).exists());
    assert_eq!(
        load_verified_state(&json_path, &sig_path, &vk, 2, KsSeqBinding::ExactAudit).unwrap(),
        (false, 2)
    );
}

/// If the intent cannot be removed after the toggle, the toggle still holds, and a warning names
/// the cause.
///
/// Fixture: the step that saves the chain replaces the intent by a directory with a file in it,
/// which cannot be removed.
#[test]
fn a_toggle_reports_an_intent_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let d = dir.path();
    let sk = test_signing_key(0x13);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let intent_path = d.join(INTENT_FILE);

    let seq = apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        true,
        "uid:7",
        "ph-on",
        |store: &mut KeyedChain| {
            std::fs::remove_file(&intent_path).expect("fixture: remove the intent");
            std::fs::create_dir(&intent_path).expect("fixture: the intent as a directory");
            std::fs::write(intent_path.join("entry"), b"x").expect("fixture: content in it");
            store.save_to_file(&audit_path)
        },
    )
    .expect("the toggle takes effect");

    assert_eq!(seq, 1);
    assert!(ks.is_active(), "the toggle takes effect");
    let cause =
        std::fs::remove_file(&intent_path).expect_err("fixture: the intent resists removal");
    let expected = format!(
        "warning: kill-switch intent not removed: {cause} - the next 'gateway kill-switch' \
         command that asks for the passphrase clears it"
    );
    let lines = lines.lock().expect("fixture: collector lock");
    assert!(
        lines.iter().any(|(_, line)| *line == expected),
        "a line names the intent and its cause: {lines:?}"
    );
}

/// The counterpart of [`a_toggle_reports_an_intent_it_cannot_remove`]: a toggle that removes its
/// intent writes no line.
#[test]
fn a_toggle_that_removes_its_intent_reports_nothing() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let d = dir.path();
    let sk = test_signing_key(0x13);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let (sink, lines) = crate::report::collector();
    audit.set_output(sink);

    let seq = apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        true,
        "uid:7",
        "ph-on",
        save_chain(&d.join(crate::cli_util::AUDIT_FILE)),
    )
    .expect("the toggle takes effect");

    assert_eq!(seq, 1);
    assert!(ks.is_active(), "the toggle takes effect");
    assert!(!d.join(INTENT_FILE).exists(), "the intent is gone");
    let lines = lines.lock().expect("fixture: collector lock");
    assert!(lines.is_empty(), "no line: {lines:?}");
}

/// The order, seen from inside the closure that saves the chain:
/// - The intent is there and carries the state BEFORE the records (`audit_seq_before` 0, `ks_seq`
///   1).
/// - The records are appended, and the switch is on.
/// - The signed state is NOT written yet, not even the signature.
#[test]
fn apply_toggle_order_intent_before_mutation_persist_before_sign() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x12);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let intent_path = d.join(INTENT_FILE);
    let json_path = d.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = d.join(KS_SIG_FILE);
    let observed = std::cell::Cell::new(false);
    let persist = |store: &mut KeyedChain| {
        let intent = std::fs::read_to_string(&intent_path).expect("intent exists at persist time");
        assert_eq!(
            intent,
            r#"{"op":"kill-switch","activate":true,"audit_seq_before":0,"ks_seq":1}"#
        );
        assert_eq!(store.len(), 2, "ARMED + TRIGGERED before the save");
        assert!(
            ks.is_active(),
            "the switch is flipped before the save (audit BEFORE state)"
        );
        assert!(
            !json_path.exists() && !sig_path.exists(),
            "no state before the chain is saved"
        );
        observed.set(true);
        Ok(())
    };
    apply_toggle(d, &mut audit, &ks, &sk, true, "uid:7", "ph", persist).expect("on");
    assert!(observed.get(), "the closure of the save MUST have run");
    assert!(json_path.exists() && sig_path.exists());
}

/// If the chain cannot be saved, the intent stays for the recovery, and no state is written; the
/// records are in memory already, and the switch is on (I-41).
///
/// That holds for both errors of saving. The error goes unchanged to the caller, who draws the
/// consequence (the CLI ends with exit 1 and the way out, the daemon stops: stage 4 of I-3).
#[test]
fn apply_toggle_persist_error_leaves_intent_and_no_state() {
    let arms: [fn(crate::audit::AuditError) -> crate::audit::SaveError; 2] = [
        crate::audit::SaveError::Unwritten,
        crate::audit::SaveError::Unfinished,
    ];
    for arm in arms {
        let disk_full = || arm(crate::audit::AuditError::IoError("disk full".to_string()));
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        let sk = test_signing_key(0x13);
        let ks = KillSwitch::new();
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let err = apply_toggle(d, &mut audit, &ks, &sk, true, "uid:7", "ph", |_| {
            Err(disk_full())
        })
        .unwrap_err();
        assert!(
            matches!(&err, KsToggleError::Persist(e) if *e == disk_full()),
            "{err:?}"
        );
        assert!(d.join(INTENT_FILE).exists(), "the intent stays ⟹ recovery");
        assert!(!d.join(crate::cli_util::KILL_SWITCH_FILE).exists());
        assert!(!d.join(KS_SIG_FILE).exists());
        assert_eq!(audit.len(), 2);
        assert!(ks.is_active());
    }
}

/// The same for OFF: if the chain cannot be saved after RELEASED is booked, the switch stays ON,
/// the intent stays, and the state on disk is the old one (ON, number 1). The chain in memory has
/// RELEASED; the caller draws the consequence (stage 4 of I-3).
#[test]
fn apply_toggle_off_persist_error_keeps_the_switch_active() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x19);
    let vk = sk.verifying_key();
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let json_path = d.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = d.join(KS_SIG_FILE);
    apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        true,
        "uid:7",
        "ph",
        save_chain(&audit_path),
    )
    .expect("on");
    let disk_full = || {
        crate::audit::SaveError::Unwritten(crate::audit::AuditError::IoError(
            "disk full".to_string(),
        ))
    };
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| {
        Err(disk_full())
    })
    .unwrap_err();
    assert!(
        matches!(&err, KsToggleError::Persist(e) if *e == disk_full()),
        "{err:?}"
    );
    assert!(
        ks.is_active(),
        "OFF takes effect only after chain and state"
    );
    assert!(d.join(INTENT_FILE).exists(), "the intent stays ⟹ recovery");
    assert_eq!(audit.records()[2].event_kind, "KILL_SWITCH_RELEASED");
    assert_eq!(
        load_verified_state(&json_path, &sig_path, &vk, 1, KsSeqBinding::ExactAudit).unwrap(),
        (true, 1),
        "the state on the disk = old"
    );
}

/// If the signature cannot be written (its path is a directory), the chain is saved already and the
/// intent stays. The state file comes after the signature, so it is not there.
#[test]
fn apply_toggle_sign_error_leaves_intent_after_persisted_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x14);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    std::fs::create_dir(d.join(KS_SIG_FILE)).unwrap();
    let err = apply_toggle(
        d,
        &mut audit,
        &ks,
        &sk,
        true,
        "uid:7",
        "ph",
        save_chain(&audit_path),
    )
    .unwrap_err();
    assert!(
        matches!(err, KsToggleError::Sign(KsSignError::Io(_))),
        "{err:?}"
    );
    assert!(d.join(INTENT_FILE).exists());
    assert!(audit_path.exists(), "the chain is saved BEFORE the signing");
    assert!(
        !d.join(crate::cli_util::KILL_SWITCH_FILE).exists(),
        "json only after the sig"
    );
}

/// The gate for a reset reads the pivot too: an open note that a rotation moved there blocks `off`
/// like the record of the reset itself, BEFORE the gate for a missing chain. `on` closes it, and
/// then `off` works.
#[test]
fn apply_toggle_off_blocked_by_reset_carried_in_the_pivot() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x16);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    append_kind(
        &mut audit,
        EventKind::AuditRotationPivot,
        "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=true",
    );
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, KsToggleError::Blocked { gate: KsGate::ResetUnresolved, ref detail } if detail == "true"),
        "{err:?}"
    );
    assert!(!d.join(INTENT_FILE).exists(), "a gate writes no intent");
    assert_eq!(audit.len(), 1, "a gate changes nothing");
    assert!(!ks.is_active());

    assert_eq!(
        apply_toggle(
            d,
            &mut audit,
            &ks,
            &sk,
            true,
            "uid:7",
            "ph",
            save_chain(&audit_path)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        apply_toggle(
            d,
            &mut audit,
            &ks,
            &sk,
            false,
            "uid:7",
            "ph",
            save_chain(&audit_path)
        )
        .unwrap(),
        2
    );
    assert!(!ks.is_active(), "after a deliberate `on`, `off` runs");
}

/// A pivot out of form is NO note for the gate of a reset, which says nothing about it. The toggle
/// ends at the next number instead, with the diagnosis of the form.
#[test]
fn apply_toggle_off_on_malformed_pivot_fails_with_the_format_diagnosis() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x17);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    append_kind(
        &mut audit,
        EventKind::AuditRotationPivot,
        "garbage-not-key-value",
    );
    // With the chain on disk and a genuine state next to it no gate blocks, so the number MUST
    // report the form.
    audit.save_to_file(&audit_path).unwrap();
    save_signed_state(
        &d.join(crate::cli_util::KILL_SWITCH_FILE),
        &d.join(crate::cli_util::KILL_SWITCH_SIG_FILE),
        false,
        0,
        &sk,
    )
    .unwrap();
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, KsToggleError::Seq(ref e) if *e == refused(
            "rotation pivot record has malformed anchor snapshot in detail: \"garbage-not-key-value\"")),
        "{err:?}"
    );
    assert!(
        !d.join(INTENT_FILE).exists(),
        "no intent before seq is determined"
    );
}

/// An open note of a reset blocks `off`. Without a chain on disk it still comes first, before the
/// gate for the missing chain. It writes no intent and changes nothing.
///
/// `on` is free and closes the note, and then `off` is allowed.
#[test]
fn apply_toggle_off_gates_block_in_order_and_on_resolves_reset() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x15);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    append_kind(
        &mut audit,
        EventKind::KillSwitchResetOnAuditReset,
        "ks_active_before=true;ks_seq_before=3;archive_readonly=true;x: y",
    );
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, KsToggleError::Blocked { gate: KsGate::ResetUnresolved, ref detail } if detail == "true"),
        "{err:?}"
    );
    assert!(!d.join(INTENT_FILE).exists(), "a gate writes no intent");
    assert_eq!(audit.len(), 1, "a gate changes nothing");
    assert!(!ks.is_active());

    assert_eq!(
        apply_toggle(
            d,
            &mut audit,
            &ks,
            &sk,
            true,
            "uid:7",
            "ph",
            save_chain(&audit_path)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        apply_toggle(
            d,
            &mut audit,
            &ks,
            &sk,
            false,
            "uid:7",
            "ph",
            save_chain(&audit_path)
        )
        .unwrap(),
        2
    );
    assert!(!ks.is_active());
}

/// The two other gates for `off`. The chain in memory says ON: if it is missing on disk, that is
/// `ChainGap`; if it is there but both state files are missing, that is `StateGap`, which names the
/// first one. No intent is written, and nothing changes.
#[test]
fn apply_toggle_off_chain_gap_then_state_gap() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x16);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    append_kind(&mut audit, EventKind::KillSwitchTriggered, "ks_seq=1");
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(
            err,
            KsToggleError::Blocked {
                gate: KsGate::ChainGap,
                ..
            }
        ),
        "{err:?}"
    );
    audit.save_to_file(&audit_path).unwrap();
    let err = apply_toggle(d, &mut audit, &ks, &sk, false, "uid:7", "ph", |_| Ok(())).unwrap_err();
    match err {
        KsToggleError::Blocked {
            gate: KsGate::StateGap,
            detail,
        } => assert_eq!(
            detail,
            "kill-switch state is not usable (verification failed: cannot read kill-switch json: \
             file not found) while the audit chain records the switch as ACTIVE - deactivation is \
             blocked"
        ),
        other => panic!("unexpected {other:?}"),
    }
    assert!(!d.join(INTENT_FILE).exists());
    assert_eq!(audit.len(), 1);
}

/// An earlier toggle that is still OPEN blocks `on` AND `off` (I-5 (7)): its commit point is never
/// overwritten, and the recovery belongs to the CLI. Nothing changes, and the intent stays as it
/// is.
#[test]
fn apply_toggle_refuses_while_an_intent_is_pending() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x18);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let intent_path = d.join(INTENT_FILE);
    std::fs::write(&intent_path, b"{\"op\":\"kill-switch\"}").unwrap();
    for activate in [true, false] {
        let err =
            apply_toggle(d, &mut audit, &ks, &sk, activate, "uid:7", "ph", |_| Ok(())).unwrap_err();
        assert!(
            matches!(
                err,
                KsToggleError::Blocked {
                    gate: KsGate::IntentPending,
                    ..
                }
            ),
            "{activate}: {err:?}"
        );
        assert_eq!(audit.len(), 0, "{activate}: nothing changed");
        assert!(!ks.is_active(), "{activate}");
        assert_eq!(
            std::fs::read(&intent_path).unwrap(),
            b"{\"op\":\"kill-switch\"}",
            "{activate}: the foreign intent stays untouched"
        );
    }
    assert!(!d.join(crate::cli_util::KILL_SWITCH_FILE).exists());
}

/// If the last number cannot be derived, as the detail of its record is out of form, that is `Seq`,
/// BEFORE the intent: nothing is written, and nothing changes.
#[test]
fn apply_toggle_seq_error_writes_no_intent() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x17);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_kind(
        &mut audit,
        EventKind::KillSwitchTriggered,
        "ks_seq=not_a_number",
    );
    let err = apply_toggle(d, &mut audit, &ks, &sk, true, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, KsToggleError::Seq(ref e) if *e == refused(
            "kill-switch audit record has unparseable ks_seq: \"ks_seq=not_a_number\": invalid \
             digit found in string")),
        "{err:?}"
    );
    assert!(!d.join(INTENT_FILE).exists());
    assert_eq!(audit.len(), 1);
    assert!(!ks.is_active());
}

/// If the chain has the highest number there is (`u64::MAX`), that is `Seq(SeqExhausted)`, BEFORE
/// the intent: nothing is written, and nothing changes.
#[test]
fn apply_toggle_seq_exhaustion_writes_no_intent() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x1a);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_kind(
        &mut audit,
        EventKind::KillSwitchTriggered,
        "ks_seq=18446744073709551615",
    );
    let err = apply_toggle(d, &mut audit, &ks, &sk, true, "uid:7", "ph", |_| Ok(())).unwrap_err();
    assert!(
        matches!(err, KsToggleError::Seq(KsSignError::SeqExhausted)),
        "{err:?}"
    );
    assert!(!d.join(INTENT_FILE).exists());
    assert_eq!(audit.len(), 1);
    assert!(!ks.is_active());
}

/// If it CANNOT be told whether the intent is there (a loop of symlinks, ELOOP), the gate blocks
/// both directions as if it were (I-5): `IntentPending` with the reason. Nothing changes.
#[test]
fn apply_toggle_refuses_when_the_intent_is_not_measurable() {
    let dir = crate::test_support::tempdir().unwrap();
    let looped = dir.path().join("loop");
    std::os::unix::fs::symlink("loop", &looped).expect("test: self-referential symlink");
    let sk = test_signing_key(0x1b);
    let ks = KillSwitch::new();
    let cause = crate::cli_util::file_present_fail_closed(&looped.join(INTENT_FILE))
        .expect_err("fixture: the place is not measurable");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    for activate in [true, false] {
        let err = apply_toggle(
            &looped,
            &mut audit,
            &ks,
            &sk,
            activate,
            "uid:7",
            "ph",
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                KsToggleError::Blocked {
                    gate: KsGate::IntentPending,
                    ref detail
                } if *detail == format!("pending kill-switch intent not measurable: {cause}")
            ),
            "{activate}: {err:?}"
        );
        assert_eq!(audit.len(), 0, "{activate}: nothing changed");
        assert!(!ks.is_active(), "{activate}");
    }
}

/// If the intent cannot be written (the home has mode 0500), that is `Intent`, BEFORE any change:
/// no record, no switch, no state. The cell sets the permissions back BEFORE it checks.
#[test]
fn apply_toggle_intent_write_failure_mutates_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let sk = test_signing_key(0x1c);
    let ks = KillSwitch::new();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o500)).expect("test: chmod");
    let result = apply_toggle(d, &mut audit, &ks, &sk, true, "uid:7", "ph", |_| Ok(()));
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("test: chmod back");
    let err = result.unwrap_err();
    assert!(
        matches!(err, KsToggleError::Intent(ref e) if e == "write intent: Permission denied (os error 13)"),
        "{err:?}"
    );
    assert_eq!(audit.len(), 0, "no record");
    assert!(!ks.is_active());
    assert!(!d.join(INTENT_FILE).exists());
    assert!(!d.join(crate::cli_util::KILL_SWITCH_FILE).exists());
}
