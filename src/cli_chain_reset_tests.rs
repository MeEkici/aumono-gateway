//! The reset of a broken chain at the start: `archive_and_reset_audit` archives the chain, deletes
//! the state of the kill switch and notes its previous state; with the built program a wrong
//! passphrase never resets an intact chain, and a real break does.
//! Included via `#[path]` in `cli_tests.rs` (`mod chain_reset`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;
use test_helpers::{RESTORE_THE_HOME, START_ARCHIVES_IT};

/// In a home that is set up, the start treats a chain without HMACs as corrupted
/// (`cli_boot_chain.rs::load_or_reset_audit`), and this reset deletes the state of the kill switch.
#[test]
fn e2e_start_reset_of_a_keyless_chain_deletes_kill_switch_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // 1. `init` creates the root file and the first signed state of the kill switch
    //    (I-45 (a)).
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );

    // 2. The policy.
    std::fs::write(home.join(POLICY_FILE), test_offline_policy()).unwrap();

    // 3. An audit file WITHOUT HMACs, which is a manipulation in a home that is set up. The root
    //    file stays, so the start derives the key and checks the chain with it.
    {
        let mut audit = AuditStore::new();
        // NO `set_hmac_key`, so the records have no HMAC.
        audit
            .append(&crate::audit::AuditEvent {
                event_kind: EventKind::GatewayStarted,
                policy_hash: "test",
                subject_id: "system",
                action: "",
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
        audit.save_to_file(&home.join(AUDIT_FILE)).unwrap();
    }

    // 4. The state of the kill switch with the number 5, signed with the key from the root file
    //    that TEST_PASS opens, as in the start below.
    let sk = derive_test_ks_signing_key(home);
    let ks_json = home.join(KILL_SWITCH_FILE);
    let ks_sig = home.join(KILL_SWITCH_SIG_FILE);
    kill_switch::save_signed_state(&ks_json, &ks_sig, true, 5, &sk).unwrap();
    assert!(ks_json.exists(), "precondition: ks_json must exist");
    assert!(ks_sig.exists(), "precondition: ks_sig must exist");

    // 5. A start with the passphrase of `init`: the chain has no HMACs and there is a key, so it is
    //    reset with the state of the kill switch.
    let (code, _stdout, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");

    // 6. The files of the kill switch are deleted.
    assert!(
        !ks_json.exists(),
        "kill-switch.json must be deleted by the reset — \
             code={code}, stderr={stderr}"
    );
    assert!(
        !ks_sig.exists(),
        "kill-switch.sig must be deleted by the reset — \
             code={code}, stderr={stderr}"
    );
}

/// I-3 (F-4): if the chain is corrupted at a `start`, `archive_and_reset_audit` archives it as
/// `audit.corrupted.json` (0o400).
///
/// ⛔ The cell is about the ARCHIVE and not about a start that goes on: after the reset the start
/// ends at the check of the tail anchor, so the exit code is no assert here on purpose.
#[test]
fn e2e_start_archives_a_corrupted_audit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // 1. `init` creates the config and the root file, from which the key of the kill switch follows
    //    (I-45 (a)).
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );

    // 2. The policy.
    std::fs::write(home.join(POLICY_FILE), test_offline_policy()).unwrap();

    // 3. An audit file with 2 valid records WITH HMACs, made with the key that the start derives
    //    from TEST_PASS. So the check fails with `RecordHashMismatch` and not with
    //    `HmacPresenceMismatch`.
    {
        let hmac_key = derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
        let mut audit = AuditStore::new();
        audit.set_hmac_key(hmac_key);
        audit
            .append(&crate::audit::AuditEvent {
                event_kind: EventKind::GatewayStarted,
                policy_hash: "test",
                subject_id: "system",
                action: "",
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
        audit
            .append(&crate::audit::AuditEvent {
                event_kind: EventKind::PolicyDeny,
                policy_hash: "test",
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
            .expect("test: unexpected audit error");
        audit.save_to_file(&home.join(AUDIT_FILE)).unwrap();
    }

    // 4. A falsified hash in record 2: valid JSON, broken chain.
    let audit_path = home.join(AUDIT_FILE);
    let content = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2);
    let line2 = lines[1].to_string();
    let marker = "\"record_hash\":\"";
    let pos = line2.find(marker).expect("record_hash must exist");
    let insert_at = pos + marker.len();
    let corrupted_line = format!("{}X{}", &line2[..insert_at], &line2[insert_at..]);
    let corrupted = format!("{}\n{}\n", lines[0], corrupted_line);
    std::fs::write(&audit_path, corrupted).unwrap();

    // 5. A start with the passphrase: the check of the hashes fails before the one of the HMACs,
    //    the chain is archived and reset, and the start ends at the check of the tail anchor.
    let (code, _stdout, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");

    // 6. The corrupted file is archived.
    let corrupted_archive = audit_path.with_extension("corrupted.json");
    assert!(
        corrupted_archive.exists(),
        "corrupted audit must be archived as .corrupted.json — \
             code={code}, stderr={stderr}"
    );

    // 7. The archived file is read-only.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&corrupted_archive)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400, "corrupted archive must be readonly (0o400)");
    }
}

/// The fixture for the cells about a wrong passphrase: an `init` with TEST_PASS, the offline
/// policy, a valid chain of 2 records WITH HMACs and its tail anchor, and the files of the kill
/// switch signed by `init`. It asserts all of that itself.
fn pass_reset_fixture(home: &Path) -> std::path::PathBuf {
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    std::fs::write(home.join(POLICY_FILE), test_offline_policy()).unwrap();
    {
        let hmac_key = derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
        let mut audit = AuditStore::new();
        audit.set_hmac_key(hmac_key);
        for kind in [EventKind::GatewayStarted, EventKind::PolicyDeny] {
            audit
                .append(&crate::audit::AuditEvent {
                    event_kind: kind,
                    policy_hash: "test",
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
                .expect("test: unexpected audit error");
        }
        audit.save_to_file(&home.join(AUDIT_FILE)).unwrap();
    }
    let audit_path = home.join(AUDIT_FILE);
    assert!(
        audit_path
            .with_file_name(crate::audit::AUDIT_ANCHOR_FILE)
            .exists(),
        "precondition: save_to_file must have written the anchor"
    );
    assert!(
        home.join(KILL_SWITCH_FILE).exists() && home.join(KILL_SWITCH_SIG_FILE).exists(),
        "precondition: init must have created the kill-switch files"
    );
    audit_path
}

/// A WRONG passphrase at a `start` must NOT touch an intact chain: no archive, no deleted kill
/// switch and no new chain. It fails at the hull of the root file (I2), before the chain is read.
#[test]
fn e2e_start_wrong_passphrase_must_not_reset_audit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = pass_reset_fixture(home);
    let chain_before = std::fs::read(&audit_path).unwrap();

    let (code, _stdout, stderr) = run_cli(home, &["start"], "wrong-passphrase-zz\n");

    assert_eq!(code, 1, "wrong passphrase must fail the boot: {stderr}");
    assert!(
        !audit_path.with_extension("corrupted.json").exists(),
        "wrong passphrase must NOT archive the intact chain — stderr={stderr}"
    );
    assert!(
        home.join(KILL_SWITCH_FILE).exists() && home.join(KILL_SWITCH_SIG_FILE).exists(),
        "wrong passphrase must NOT delete the kill-switch state — stderr={stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).unwrap(),
        chain_before,
        "audit.json must stay byte-identical after the failed boot"
    );
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
}

/// The counterpart: with the RIGHT passphrase, for which the hull of the root file opens, a REAL
/// manipulation of an HMAC does cause the reset, so the mitigation of `THREAT_MODEL` T12 stays. It
/// is a pure `HmacMismatch`: ONE hex character in the field `record_hmac` is changed; `record_hash`
/// does not cover that field (`audit_hash.rs::compute_record_hash`) and stays valid.
#[test]
fn e2e_start_real_hmac_break_with_correct_passphrase_still_resets() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = pass_reset_fixture(home);

    let content = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2);
    let line2 = lines[1];
    let marker = "\"record_hmac\":\"";
    let pos = line2.find(marker).expect("record_hmac must exist");
    let at = pos + marker.len();
    let flipped = if &line2[at..at + 1] == "0" { "1" } else { "0" };
    let tampered = format!("{}{}{}", &line2[..at], flipped, &line2[at + 1..]);
    std::fs::write(&audit_path, format!("{}\n{}\n", lines[0], tampered)).unwrap();

    let (_code, _stdout, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");

    assert!(
        audit_path.with_extension("corrupted.json").exists(),
        "real HMAC tampering with the correct key must still archive+reset — stderr={stderr}"
    );
    assert!(
        !home.join(KILL_SWITCH_FILE).exists(),
        "the reset path must keep deleting the kill-switch state"
    );
}

/// The remedy follows the kind of the error: one while reading leads to the backup, each one for
/// which the start archives the chain to what the start does with it. The tail anchor has a remedy
/// in its own text, and an error that loading does not give has none. In one text the remedy
/// follows the error; without one it is the error alone.
#[test]
fn the_remedy_follows_the_kind_of_the_error() {
    use crate::audit::AuditError as E;
    let earlier_verified = false;
    let cases = [
        (E::IoError("x".into()), Some(RESTORE_THE_HOME)),
        (
            E::SequenceMismatch {
                expected: 1,
                got: 2,
            },
            Some(START_ARCHIVES_IT),
        ),
        (E::PrevHashMismatch { seq: 1 }, Some(START_ARCHIVES_IT)),
        (E::RecordHashMismatch { seq: 1 }, Some(START_ARCHIVES_IT)),
        (E::HmacMissing { seq: 1 }, Some(START_ARCHIVES_IT)),
        (
            E::HmacPresenceMismatch {
                seq: 1,
                earlier_verified,
            },
            Some(START_ARCHIVES_IT),
        ),
        (
            E::HmacMismatch {
                seq: 1,
                earlier_verified,
            },
            Some(START_ARCHIVES_IT),
        ),
        (E::TailAnchor("x".into()), None),
        (E::RuntimeCapReached, None),
        (E::SequenceExhausted, None),
        (E::AnchorConflict, None),
        (E::KillSwitchConflict, None),
        (E::DiskDiverged, None),
    ];
    for (error, remedy) in cases {
        let (_, lines) = crate::report::capture_direct(|| super::report_chain_remedy(&error));
        let lines: Vec<String> = lines.into_iter().map(|(_, line)| line).collect();
        let hint: Vec<String> = remedy.iter().map(|text| format!("hint:  {text}")).collect();
        assert_eq!(lines, hint, "{error}");
        let whole = remedy.map_or(error.to_string(), |text| format!("{error}; {text}"));
        assert_eq!(super::chain_fault(&error), whole);
    }
}

/// Every command that loads the chain names the way out if it does not load: for one that cannot be
/// read the backup, for one that was changed what the next start does with it. The way is the last
/// line, for `secret` the end of it; the chain stays as it is. An intact chain gets no such advice.
/// Fixture: record 1 is no JSON, or one digit of the HMAC of record 2 is changed. Without the key
/// `status` cannot see the second.
#[test]
fn e2e_every_command_at_a_broken_chain_names_the_way_out() {
    let pass = "test-passphrase-ok\n";
    let new_pass = format!("{pass}another-passphrase-ok\nanother-passphrase-ok\n");
    let forms: [(&[&str], &str); 14] = [
        (&["status"], ""),
        (&["audit", "verify"], pass),
        (&["audit", "verify", "--with-archives"], pass),
        (&["audit", "fingerprint"], pass),
        (&["audit", "reanchor", "--confirm"], pass),
        (&["audit", "rotate"], pass),
        (&["kill-switch", "on"], pass),
        (&["kill-switch", "off", "--confirm"], pass),
        (&["secret", "list"], pass),
        (&["policy", "confirm", "--confirm"], pass),
        (&["tunnel", "allow", "example.org:443", "--confirm"], pass),
        (&["door", "off", "--confirm"], pass),
        (&["passphrase", "change", "--confirm"], &new_pass),
        (&["start"], pass),
    ];
    let unreadable = |chain: &Path| {
        let text = std::fs::read_to_string(chain).expect("fixture: the chain");
        let (_, rest) = text.split_once('\n').expect("fixture: two records");
        std::fs::write(chain, format!("no record\n{rest}")).expect("fixture: record 1");
    };
    let changed = |chain: &Path| test_helpers::flip_record_hmac_hex_digit(chain, 1);
    type Case<'a> = (&'a str, fn(&Path), &'a str, &'a [&'a str]);
    let cases: [Case; 2] = [
        ("unreadable", unreadable, RESTORE_THE_HOME, &[]),
        ("changed", changed, START_ARCHIVES_IT, &["status", "start"]),
    ];
    for (what, break_it, way_out, not_here) in cases {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let audit_path = pass_reset_fixture(home);
        for form in [["audit", "verify"].as_slice(), &["status"]] {
            let (code, _, stderr) = run_cli(home, form, pass);
            assert_eq!(code, 0, "{form:?}: {stderr}");
            assert!(!stderr.contains(way_out), "{form:?}: intact: {stderr}");
        }
        break_it(&audit_path);
        let broken = std::fs::read(&audit_path).expect("fixture: the broken chain");
        for (form, input) in forms
            .iter()
            .filter(|(form, _)| !not_here.contains(&form[0]))
        {
            let (code, _, stderr) = run_cli(home, form, input);
            assert_eq!(code, 1, "{what}: {form:?}: {stderr}");
            let last = stderr.lines().last().unwrap_or_default();
            if form[0] == "secret" {
                assert!(last.ends_with(&format!("; {way_out}")), "{what}: {last}");
            } else {
                assert_eq!(last, format!("hint:  {way_out}"), "{what}: {form:?}");
            }
            assert_eq!(
                std::fs::read(&audit_path).expect("the chain reads"),
                broken,
                "{what}: {form:?}: the chain stays"
            );
        }
    }
}

/// WITHOUT a tail anchor too, a wrong passphrase does not reset an intact chain: it fails at the
/// hull of the root file (I2), and the chain is never read. No archive, no deleted kill switch, and
/// the chain keeps every byte.
#[test]
fn e2e_start_wrong_passphrase_without_anchor_does_not_reset() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = pass_reset_fixture(home);
    std::fs::remove_file(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    let chain_before = std::fs::read(&audit_path).unwrap();

    let (code, _stdout, stderr) = run_cli(home, &["start"], "wrong-passphrase-zz\n");

    assert_eq!(code, 1, "wrong passphrase must fail the boot: {stderr}");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    assert!(
        !audit_path.with_extension("corrupted.json").exists(),
        "without an anchor the wrong passphrase must NOT archive the chain — stderr={stderr}"
    );
    assert!(
        home.join(KILL_SWITCH_FILE).exists() && home.join(KILL_SWITCH_SIG_FILE).exists(),
        "the kill-switch state must stay — stderr={stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).unwrap(),
        chain_before,
        "audit.json must stay byte-identical after the failed boot"
    );
}

/// The change of the state of the kill switch at a reset of the chain is recorded in the NEW chain
/// (I-5).
#[test]
fn archive_and_reset_audit_emits_ks_reset_when_ks_files_exist() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join("audit.json");
    // An audit file with minimal content; the reset gives it a second name
    // (`persist.rs::add_name`).
    std::fs::write(&audit_path, "[]").unwrap();

    // Files of the kill switch, so there is something to delete.
    let ks_json = dir.path().join(KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(KILL_SWITCH_SIG_FILE);
    std::fs::write(&ks_json, r#"{"active":false,"seq":0}"#).unwrap();
    std::fs::write(&ks_sig, "aa".repeat(64)).unwrap();

    let key = [7u8; 32];
    let vk = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let mut lock = AuditLock::try_acquire(&audit_path).expect("fixture: audit lock");
    let store = super::archive_and_reset_audit(&mut lock, dir.path(), &key, &vk).unwrap();
    assert!(
        dir.path().join("audit.corrupted.json").exists(),
        "the old chain must be archived as audit.corrupted.json"
    );

    // I-5: the note about the reset has to be there. Kind, action and reason name the cause, the
    // archived corrupted chain; they are literals here and not the constants of the program.
    let records = store.records();
    let ks_reset = records
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RESET_ON_AUDIT_RESET");
    assert!(
        ks_reset.is_some(),
        "KILL_SWITCH_RESET_ON_AUDIT_RESET must be emitted (I-5 audit-coverage)"
    );
    let event = ks_reset.unwrap();
    assert_eq!(event.subject_id, "system");
    assert_eq!(event.action, "audit-reset");
    assert_eq!(event.reason_code, "CORRUPTION_ARCHIVED");
    assert_eq!(
        event.policy_hash, "none",
        "reset record carries the placeholder (POLICY_SPEC §6)"
    );
    assert_eq!(event.detail, reset_note("unknown", "none", &audit_path));

    // audit.json has to be saved AT ONCE after the append, or the event would be lost if a later
    // phase (I5 to I10) fails.
    assert!(
        audit_path.exists(),
        "audit.json MUST be persisted after the reset (saved at once, as in I4)"
    );
    let loaded = crate::audit::AuditStore::load_from_file(&audit_path, Some(&key))
        .expect("audit.json must be loadable");
    let loaded_event = loaded
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RESET_ON_AUDIT_RESET");
    assert!(
        loaded_event.is_some(),
        "audit.json MUST contain KILL_SWITCH_RESET_ON_AUDIT_RESET (it has to be persisted)"
    );

    // The files of the kill switch have to be gone.
    assert!(!ks_json.exists());
    assert!(!ks_sig.exists());
}

/// An attacker who forces the reset more than once does not get further:
/// `cli_boot_chain.rs::archive_and_reset_audit` fails if the archive exists already, and says that
/// it has to be moved out of the home.
#[test]
fn archive_and_reset_audit_rejects_a_second_reset_while_the_archive_exists() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, "[]").unwrap();

    let ks_json = dir.path().join(KILL_SWITCH_FILE);
    let ks_sig = dir.path().join(KILL_SWITCH_SIG_FILE);
    std::fs::write(&ks_json, r#"{"active":false,"seq":0}"#).unwrap();
    std::fs::write(&ks_sig, "aa".repeat(64)).unwrap();

    // The first reset succeeds.
    let key = [7u8; 32];
    let vk = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let mut lock = AuditLock::try_acquire(&audit_path).expect("fixture: audit lock");
    super::archive_and_reset_audit(&mut lock, dir.path(), &key, &vk)
        .expect("first reset must succeed");

    // audit.json is new and has the event.
    assert!(audit_path.exists());

    // The attacker corrupts audit.json again.
    std::fs::write(&audit_path, "[]").unwrap();

    // The second reset HAS to fail, since the archive `audit.corrupted.json` exists.
    let err = super::archive_and_reset_audit(&mut lock, dir.path(), &key, &vk)
        .err()
        .expect("second reset must fail (DOS-protection via archive-existence check)");
    assert_eq!(
        err,
        format!(
            "archive already exists: {} - move it out of the gateway home, then start again",
            dir.path().join("audit.corrupted.json").display()
        )
    );
}

/// The note is written also if there are no files of the kill switch. It HAS to name the previous
/// state, here `unknown`, and to be saved: a reset without a note would be the way around the
/// block, which a double reset could use (`ks_off_must_stay_blocked_after_double_reset`).
#[test]
fn archive_and_reset_audit_records_unknown_when_no_ks_files() {
    let dir = crate::test_support::tempdir().unwrap();
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, "[]").unwrap();

    // NO files of the kill switch, so there is nothing to delete.
    let key = [7u8; 32];
    let vk = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let mut lock = AuditLock::try_acquire(&audit_path).expect("fixture: audit lock");
    let store = super::archive_and_reset_audit(&mut lock, dir.path(), &key, &vk).unwrap();

    let ev = store
        .records()
        .iter()
        .find(|r| r.event_kind == "KILL_SWITCH_RESET_ON_AUDIT_RESET")
        .expect("the note MUST be emitted without KS files too");
    assert_eq!(ev.detail, reset_note("unknown", "none", &audit_path));
    assert!(
        audit_path.exists(),
        "the note MUST be persisted at once, otherwise the next reset loses it"
    );
}

/// If the directory cannot be synced after the note about the reset is saved, the reset ends and
/// names the unfinished save; the note is in the new file.
/// ⛔ Fixture: there are no files of the kill switch, since deleting them would sync the directory
/// and fail before the save.
#[test]
fn archive_and_reset_audit_names_an_unfinished_save_of_the_reset_event() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, "[]").expect("fixture: a corrupt chain");
    let key = [7u8; 32];
    let vk = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let mut lock = AuditLock::try_acquire(&audit_path).expect("fixture: audit lock");

    let err = crate::test_support::with_unsyncable_dir(dir.path(), || {
        super::archive_and_reset_audit(&mut lock, dir.path(), &key, &vk).err()
    });

    assert_eq!(err, Some(unsynced_save_line("reset audit event")));
    let saved = crate::audit::AuditStore::load_from_file(&audit_path, Some(&key))
        .expect("the new chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["KILL_SWITCH_RESET_ON_AUDIT_RESET"],
        "the reset event is in the new file"
    );
}

/// A reset of the chain `audit_path` with fixed keys; `Ok` is the kind and the detail of each
/// record of the new chain.
fn reset_once(audit_path: &Path) -> Result<Vec<(String, String)>, String> {
    let home = audit_path.parent().expect("fixture: the home");
    let vk = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let mut lock = AuditLock::try_acquire(audit_path).expect("fixture: audit lock");
    super::archive_and_reset_audit(&mut lock, home, &[7u8; 32], &vk).map(|store| {
        store
            .records()
            .iter()
            .map(|r| (r.event_kind.clone(), r.detail.clone()))
            .collect()
    })
}

/// Interrupts a reset with `interrupt`, which ends with `reason`, after the state of the kill
/// switch is deleted and before the new chain: the corrupted one is still `audit.json`. The next
/// reset finishes it, with one note whose previous state cannot be found out any more, and with the
/// corrupted chain unchanged in the archive.
fn assert_the_next_reset_finishes(
    interrupt: impl FnOnce(&Path) -> Result<Vec<(String, String)>, String>,
    reason: &str,
) {
    use std::os::unix::fs::PermissionsExt;
    const CORRUPT: &[u8] = b"[]";
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    std::fs::write(&audit_path, CORRUPT).expect("fixture: a corrupt chain");
    let ks_files = [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE].map(|name| dir.path().join(name));
    for file in &ks_files {
        std::fs::write(file, "{}").expect("fixture: a kill switch file");
    }
    let mode = |path: &Path| {
        let meta = std::fs::symlink_metadata(path).expect("the file");
        meta.permissions().mode() & 0o777
    };

    assert_eq!(interrupt(&audit_path), Err(reason.to_string()));
    assert!(
        ks_files.iter().all(|file| !file.exists()),
        "fixture: it ended behind the deletion"
    );
    assert_eq!(
        std::fs::read(&audit_path).ok().as_deref(),
        Some(CORRUPT),
        "the corrupt chain stays in place until the new one replaces it"
    );

    let records = reset_once(&audit_path).expect("the next reset finishes");
    let [(kind, detail)] = records.as_slice() else {
        panic!("one record, got {records:?}");
    };
    assert_eq!(kind, "KILL_SWITCH_RESET_ON_AUDIT_RESET");
    assert_eq!(*detail, reset_note("unknown", "none", &audit_path));
    let archive = audit_path.with_extension("corrupted.json");
    assert_eq!(std::fs::read(&archive).expect("the archive"), CORRUPT);
    let saved = crate::audit::AuditStore::load_from_file(&audit_path, Some(&[7u8; 32]))
        .expect("the new chain loads");
    assert_eq!(saved.len(), 1, "the new chain is in place");
    assert_eq!((mode(&archive), mode(&audit_path)), (0o400, 0o600));
}

/// If the reset fails while it deletes the state of the kill switch, the next one finishes it.
/// ⛔ Fixture: `test_support::with_unsyncable_dir`: the files are gone, and their directory cannot
/// be synced.
#[test]
fn a_reset_that_ends_at_the_kill_switch_state_is_finished_by_the_next_one() {
    assert_the_next_reset_finishes(
        |audit_path| {
            let home = audit_path.parent().expect("fixture: the home");
            crate::test_support::with_unsyncable_dir(home, || reset_once(audit_path))
        },
        "cannot fsync state dir after kill-switch delete: Permission denied (os error 13) - \
         durability not guaranteed",
    );
}

/// If the reset fails while it writes the new chain, for example because the disk is full, the next
/// one finishes it.
/// ⛔ Fixture: `test_support::with_file_size_limit` (1 byte) makes the write fail; the second name
/// of the corrupted file makes no file grow.
#[test]
fn a_reset_that_ends_at_its_save_is_finished_by_the_next_one() {
    let refused = crate::audit::SaveError::Unwritten(crate::audit::AuditError::IoError(
        std::io::Error::from_raw_os_error(libc::EFBIG).to_string(),
    ));
    assert_the_next_reset_finishes(
        |audit_path| crate::test_support::with_file_size_limit(1, || reset_once(audit_path)),
        &format!("reset audit event: {refused}"),
    );
}
