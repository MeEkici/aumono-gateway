//! The tail anchor of the chain (`AUDIT_HMAC_SPEC` §7): a chain that was cut at its end or deleted
//! ends the start, also after saves that only append; the anchor never goes down, and one that
//! cannot be used is refused; commands with the key refuse a chain that was cut.
//! Included via `#[path]` in `cli_tests.rs` (`mod tail_anchor`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- E7: the tail anchor (AUDIT_HMAC_SPEC §7) --

/// Appends `n` records without an anchor to the chain and saves it.
///
/// ⚠ Fixture trap: it has to be `POLICY_DENY`. If a record were cut off that another check of the
/// start looks for (`GATEWAY_INIT`, `POLICY_*`, `KILL_SWITCH_*`, `SECRET_STORE_*`,
/// `GATEWAY_STARTED`, `GATEWAY_STOPPED`), that check could end the start instead.
fn append_neutral_records(home: &Path, passphrase: &str, n: usize) {
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit_path = home.join(AUDIT_FILE);
    let mut audit =
        AuditStore::load_from_file(&audit_path, Some(&key)).expect("fixture: audit must load");
    audit.set_hmac_key(key);
    for i in 0..n {
        let detail = format!("e7-filler-{i}");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::PolicyDeny,
                policy_hash: "",
                subject_id: "system",
                action: "ai.request",
                decision: AuditDecision::Deny,
                reason_code: AuditReason::NoMatchingCapability,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: append");
    }
    audit
        .save_to_file(&audit_path)
        .expect("fixture: audit save");
}

/// Removes the last `k` lines of `audit.json`, which `verify_chain` does NOT notice, since every
/// `prev_hash` stays valid. Returns the number of lines BEFORE and AFTER.
fn truncate_audit_tail(home: &Path, k: usize) -> (usize, usize) {
    let audit_path = home.join(AUDIT_FILE);
    let content = std::fs::read_to_string(&audit_path).expect("fixture: read audit");
    let lines: Vec<&str> = content.lines().collect();
    let before = lines.len();
    assert!(before > k, "fixture: too few lines to cut");
    let kept = lines[..before - k].join("\n");
    std::fs::write(&audit_path, format!("{kept}\n")).expect("fixture: write audit");
    (before, before - k)
}

/// `AUDIT_HMAC_SPEC` §7: a chain whose last records are cut off HAS to end the start.
///
/// ⛔ The message matters and not only the exit code, since the start could also fail because of the
/// anchor of the policy (`INVARIANTS` I-55), the kill switch or the config.
///
/// With `spawn_start_until_exit` the cell ends after a time limit if the start does not end by
/// itself.
#[test]
fn e7_truncated_chain_must_abort_start() {
    let passphrase = "e7-truncate-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    append_neutral_records(home, passphrase, 3);
    let (before, after) = truncate_audit_tail(home, 2);
    assert_eq!(after, before - 2, "fixture: the cut MUST have taken hold");

    // The fixture asserts that the cut chain is VALID by itself, or the cell would be about the
    // check of the hashes and not about the tail anchor.
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let truncated = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the shortened chain MUST stay valid by itself");
    assert_eq!(truncated.records().len(), after, "lines == records");

    let (code, stderr_buf) = spawn_start_until_exit(home, passphrase);
    assert_eq!(
        code,
        Some(1),
        "a shortened chain MUST refuse the start: {stderr_buf}"
    );
    // The whole line, which the start sends through `sanitize_cli_echo`.
    assert_line(
        &stderr_buf,
        &format!("error: {}", chain_behind_its_tail_anchor(1, 3)),
    );
}

/// `AUDIT_HMAC_SPEC` §7 »leere Kette«: a DELETED `audit.json` HAS to end the start with the message
/// about the TAIL ANCHOR.
///
/// ⛔ The message is what matters: an empty chain would end the start anyway, since it has no policy
/// anchor (`INVARIANTS` I-55).
#[test]
fn e7_deleted_chain_must_abort_with_tail_anchor_diagnosis() {
    let passphrase = "e7-deleted-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    append_neutral_records(home, passphrase, 2);

    std::fs::remove_file(home.join(AUDIT_FILE)).expect("fixture: delete audit");

    let (code, stderr_buf) = spawn_start_until_exit(home, passphrase);
    assert_eq!(
        code,
        Some(1),
        "a deleted chain MUST refuse the start: {stderr_buf}"
    );
    assert_line(
        &stderr_buf,
        &format!("error: {}", empty_chain_behind_its_tail_anchor(2)),
    );
}

/// `AUDIT_HMAC_SPEC` §7 »Schreiben«: records that were ONLY appended are protected just the same.
///
/// ⛔ `merge_and_save` mostly writes with `append_new_records` and NOT with `save_to_file`. If only
/// the latter wrote the anchor, it would stay where `init` left it, and cutting the chain back to
/// that point would go unnoticed.
///
/// Fixture trap: `merge_and_save` only appends if the size of the file is the one of the last save,
/// so nobody else writes between the load and the save.
#[test]
fn e7_fast_path_records_are_anchored_too() {
    let passphrase = "e7-fastpath-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit_path = home.join(AUDIT_FILE);
    let mut audit =
        AuditStore::load_from_file(&audit_path, Some(&key)).expect("fixture: audit must load");
    audit.set_hmac_key(key);
    let before_len = audit.records().len();
    for i in 0..3 {
        let detail = format!("e7-fastpath-{i}");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::PolicyDeny,
                policy_hash: "",
                subject_id: "system",
                action: "ai.request",
                decision: AuditDecision::Deny,
                reason_code: AuditReason::NoMatchingCapability,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: append");
    }
    // Nobody has touched the file since the load, so this goes through `append_new_records`.
    audit
        .merge_and_save(&audit_path)
        .expect("fixture: merge_and_save");
    drop(audit);

    // Cut off exactly the records that were only appended.
    let (_, after) = truncate_audit_tail(home, 3);
    assert_eq!(after, before_len, "fixture: back to the state of init");

    let (code, stderr_buf) = spawn_start_until_exit(home, passphrase);
    assert_eq!(
        code,
        Some(1),
        "records of the fast path MUST be covered by the anchor: {stderr_buf}"
    );
    assert_line(
        &stderr_buf,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 3)),
    );
}

/// Creates a chain of `records` records with a valid anchor in `dir`. Returns the path of the
/// audit, the key and the last seq.
fn anchor_fixture(dir: &Path, records: usize) -> (std::path::PathBuf, [u8; 32], u64) {
    let key = [7u8; 32];
    let audit_path = dir.join(AUDIT_FILE);
    let mut audit = AuditStore::new();
    audit.set_hmac_key(key);
    for i in 0..records {
        let detail = format!("anchor-fixture-{i}");
        audit
            .append(&AuditEvent {
                event_kind: EventKind::PolicyDeny,
                policy_hash: "",
                subject_id: "system",
                action: "ai.request",
                decision: AuditDecision::Deny,
                reason_code: AuditReason::NoMatchingCapability,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: append");
    }
    audit.save_to_file(&audit_path).expect("fixture: save");
    let last = audit.records().last().expect("fixture: records").seq;
    (audit_path, key, last)
}

/// The anchor NEVER goes down, also when a shorter chain is saved to the same path, as after a
/// reset.
#[test]
fn tail_anchor_must_never_move_backwards() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 3);
    assert_eq!(
        read_anchor_seq(&audit_path),
        last,
        "fixture: the anchor is there"
    );

    let mut short = AuditStore::new();
    short.set_hmac_key(key);
    short
        .append(&AuditEvent {
            event_kind: EventKind::PolicyDeny,
            policy_hash: "",
            subject_id: "system",
            action: "ai.request",
            decision: AuditDecision::Deny,
            reason_code: AuditReason::NoMatchingCapability,
            detail: "shorter-chain",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("append");
    short.save_to_file(&audit_path).expect("save");

    assert_eq!(
        read_anchor_seq(&audit_path),
        last,
        "a shorter chain must NOT lower the anchor"
    );
}

/// A save does NOT silently overwrite a falsified anchor, or the next save of the daemon would hide
/// the manipulation.
#[test]
fn tail_anchor_persist_fails_closed_on_tampered_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, _) = anchor_fixture(dir.path(), 2);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let mut raw = std::fs::read(&anchor_path).expect("read anchor");
    raw[10] ^= 0x01;
    std::fs::write(&anchor_path, &raw).expect("write anchor");

    let mut store = AuditStore::load_from_file(&audit_path, Some(&key)).expect("load");
    store.set_hmac_key(key);
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyDeny,
            policy_hash: "",
            subject_id: "system",
            action: "ai.request",
            decision: AuditDecision::Deny,
            reason_code: AuditReason::NoMatchingCapability,
            detail: "after-tamper",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("append");

    assert!(
        store.save_to_file(&audit_path).is_err(),
        "a save onto a falsified anchor MUST end fail-closed"
    );
}

/// A save also fails if the anchor is too short or cannot be read.
#[test]
fn tail_anchor_persist_fails_closed_on_unusable_anchor() {
    use std::os::unix::fs::PermissionsExt;
    let append_one = |store: &mut AuditStore| {
        store
            .append(&AuditEvent {
                event_kind: EventKind::PolicyDeny,
                policy_hash: "",
                subject_id: "system",
                action: "ai.request",
                decision: AuditDecision::Deny,
                reason_code: AuditReason::NoMatchingCapability,
                detail: "unusable-anchor",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("append");
    };

    // Case 1: the file of the anchor is too short.
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, _) = anchor_fixture(dir.path(), 2);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let good = std::fs::read(&anchor_path).expect("read anchor");
    std::fs::write(&anchor_path, &good[..good.len() - 1]).expect("truncate anchor");
    let mut store = AuditStore::load_from_file(&audit_path, Some(&key)).expect("load");
    store.set_hmac_key(key);
    append_one(&mut store);
    assert!(
        store.save_to_file(&audit_path).is_err(),
        "a truncated anchor MUST end fail-closed"
    );

    // Case 2: the file of the anchor cannot be read.
    // ⚠ Not as root, for whom chmod 000 has no effect.
    assert_ne!(
        unsafe { libc::getuid() },
        0,
        "case 2 needs a run that is not root"
    );
    let dir2 = crate::test_support::tempdir().unwrap();
    let (audit_path2, key2, _) = anchor_fixture(dir2.path(), 2);
    let anchor_path2 = audit_path2.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    std::fs::set_permissions(&anchor_path2, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let mut store2 = AuditStore::load_from_file(&audit_path2, Some(&key2)).expect("load");
    store2.set_hmac_key(key2);
    append_one(&mut store2);
    let result = store2.save_to_file(&audit_path2);
    // Put the mode back BEFORE the assertion, so the directory can be removed in any case.
    std::fs::set_permissions(&anchor_path2, std::fs::Permissions::from_mode(0o600))
        .expect("chmod back");
    assert!(
        result.is_err(),
        "an unreadable anchor (chmod 000) MUST end fail-closed and not go through in silence"
    );
}

/// The counterpart: an unchanged chain HAS to pass, and the check returns its last record. Without
/// this the cells about a refusal would also be green if EVERYTHING were refused.
#[test]
fn e7_intact_anchor_accepted() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 3);
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let tail = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect("an unchanged state MUST be accepted");
    assert_eq!(tail.seq, last, "E7 gives the last record of the chain");
}

/// An anchor BEHIND the chain is allowed: the chain is written first, so a crash before the anchor
/// is written leaves exactly that. The check returns the last record of the chain and not the one
/// that the anchor names.
#[test]
fn e7_anchor_may_lag_behind_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 3);
    crate::audit::write_anchor(&audit_path, last - 1, &key).expect("write the old anchor");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let tail = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect("an anchor that lags behind MUST be allowed");
    assert_eq!(
        tail.seq, last,
        "E7 gives the last record of the chain, not the one of the anchor"
    );
}

/// An anchor whose HMAC is falsified is refused.
#[test]
fn e7_tampered_anchor_mac_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, _) = anchor_fixture(dir.path(), 2);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let mut raw = std::fs::read(&anchor_path).expect("read anchor");
    raw[10] ^= 0x01;
    std::fs::write(&anchor_path, &raw).expect("write anchor");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a falsified MAC MUST be rejected");
    assert_eq!(
        err,
        format!("audit tail anchor invalid - signature does not match; {TAIL_ANCHOR_HEAL}")
    );
}

/// An anchor made with ANOTHER key is refused: it is well formed and consistent, only the key is
/// wrong.
#[test]
fn e7_anchor_from_foreign_key_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 2);
    let foreign = [9u8; 32];
    crate::audit::write_anchor(&audit_path, last, &foreign).expect("a foreign anchor");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a foreign key MUST be rejected");
    assert_eq!(
        err,
        format!("audit tail anchor invalid - signature does not match; {TAIL_ANCHOR_HEAL}")
    );
}

/// The anchor has exactly 72 bytes: 0, 3, 71 and 73 are refused.
#[test]
fn e7_anchor_wrong_length_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, _) = anchor_fixture(dir.path(), 2);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let good = std::fs::read(&anchor_path).expect("read anchor");
    assert_eq!(
        good.len(),
        crate::audit::AUDIT_ANCHOR_LEN,
        "the length of the fixture"
    );
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");

    // ⛔ 3 bytes are less than the field of the seq, so the length HAS to be checked before that is
    // read.
    let malformed = |len: usize| {
        format!("audit tail anchor malformed: {len} bytes, expected 72; {TAIL_ANCHOR_HEAL}")
    };
    for (label, bytes, want) in [
        ("empty", Vec::new(), malformed(0)),
        ("shorter than the seq field", vec![1u8, 2, 3], malformed(3)),
        ("too short", good[..good.len() - 1].to_vec(), malformed(71)),
        (
            "too long",
            [good.clone(), vec![0u8]].concat(),
            format!(
                "audit tail anchor not readable: file exceeds limit of 72 bytes; {TAIL_ANCHOR_HEAL}"
            ),
        ),
    ] {
        std::fs::write(&anchor_path, &bytes).expect("write anchor");
        let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
            .expect_err("a wrong length MUST be rejected");
        assert_eq!(err, want, "{label}");
    }
}

/// `AUDIT_HMAC_SPEC` §7 »Entstehung + Fehlen«: a MISSING anchor is refused although the CHAIN is
/// intact. It is not made anew silently, or whoever cuts the chain would only have to delete the
/// anchor; `gateway audit reanchor` is for that.
#[test]
fn e7_missing_anchor_file_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, _) = anchor_fixture(dir.path(), 2);
    std::fs::remove_file(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .expect("remove anchor");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a missing anchor MUST be rejected");
    assert_eq!(
        err,
        format!(
            "audit tail anchor missing - the chain cannot prove its own length; {TAIL_ANCHOR_HEAL}"
        )
    );
}

/// An anchor AHEAD of the chain is refused, and the message names both numbers. The same in a
/// start: [`e7_truncated_chain_must_abort_start`]. The equal case is in
/// [`e7_intact_anchor_accepted`].
#[test]
fn e7_anchor_ahead_of_chain_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 3);
    crate::audit::write_anchor(&audit_path, last + 5, &key).expect("an anchor ahead");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key).expect("load");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("an anchor ahead of the chain MUST be rejected");
    assert_eq!(err, chain_behind_its_tail_anchor(last, last + 5));
}

/// `AUDIT_HMAC_SPEC` §7 »leere Kette«: an empty chain next to an anchor is refused. It has no last
/// seq that could be compared.
#[test]
fn e7_empty_chain_with_anchor_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 2);
    let empty = crate::audit::KeyedChain::new(&key);
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &empty, &key)
        .expect_err("an empty chain with an anchor set MUST be rejected");
    assert_eq!(err, empty_chain_behind_its_tail_anchor(last));
}

/// The EXACT messages about the anchor. They go to the operator through `sanitize_cli_echo`, where
/// a typographic dash would appear as "0xe20x800x94". Each names what helps:
/// `gateway audit reanchor --confirm` only if the cause is known, and the backup otherwise; for an
/// empty chain only the backup, since `audit reanchor` refuses that.
///
/// One fixture for each: mismatch, empty chain, invalid, length, missing.
#[test]
fn e7_diagnoses_reach_the_operator_unhexed() {
    let dir = crate::test_support::tempdir().unwrap();
    let (audit_path, key, last) = anchor_fixture(dir.path(), 3);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let audit = crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key)
        .expect("fixture: load");
    let heal = "if you know the cause and trust the current chain (for example after the \
                gateway archived a corrupted chain at start), accept it with 'gateway audit \
                reanchor --confirm' - otherwise do not delete the gateway home, restore it \
                from your backup";
    let restore = "do not delete the gateway home, restore it from your backup";

    // mismatch: the anchor is ahead of the chain.
    crate::audit::write_anchor(&audit_path, last + 5, &key).expect("fixture: an anchor ahead");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("an anchor ahead of the chain MUST be rejected");
    assert_eq!(
        err,
        format!(
            "audit tail anchor mismatch: chain ends at seq {last} but the anchor records {} \
             - records were removed from the end; {heal}",
            last + 5
        )
    );

    // An empty chain next to an anchor.
    let empty = crate::audit::KeyedChain::new(&key);
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &empty, &key)
        .expect_err("an empty chain with an anchor set MUST be rejected");
    assert_eq!(
        err,
        format!(
            "audit tail anchor mismatch: chain is empty but the anchor records seq {} \
             - the chain was deleted or reset; {restore}",
            last + 5
        )
    );

    // invalid: another key.
    crate::audit::write_anchor(&audit_path, last, &[9u8; 32]).expect("fixture: a foreign anchor");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a foreign key MUST be rejected");
    assert_eq!(
        err,
        format!("audit tail anchor invalid - signature does not match; {heal}")
    );

    // The length: one byte too short.
    std::fs::write(&anchor_path, [0u8; 71]).expect("fixture: a short anchor");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a wrong length MUST be rejected");
    assert_eq!(
        err,
        format!("audit tail anchor malformed: 71 bytes, expected 72; {heal}")
    );

    // missing: there is no file.
    std::fs::remove_file(&anchor_path).expect("fixture: remove anchor");
    let err = crate::cli_util::verify_tail_anchor(&audit_path, &audit, &key)
        .expect_err("a missing anchor MUST be rejected");
    assert_eq!(
        err,
        format!("audit tail anchor missing - the chain cannot prove its own length; {heal}")
    );
}

/// Sets up a home, appends three records and cuts off the last one: the chain is valid by itself
/// and ends below the tail anchor. Returns the bytes of the cut chain.
fn init_and_cut_the_last_record(home: &Path, passphrase: &str) -> Vec<u8> {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    append_neutral_records(home, passphrase, 3);
    truncate_audit_tail(home, 1);
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("fixture: the cut chain stays valid on its own");
    std::fs::read(home.join(AUDIT_FILE)).expect("fixture: read the cut chain")
}

/// `kill-switch on` refuses a chain that was cut, before there is a new record: appending would
/// fill the gap up to the number of the anchor, and nobody would notice the cut any more.
#[test]
fn kill_switch_on_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-ks-on-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let cut = init_and_cut_the_last_record(home, passphrase);
    let state = std::fs::read(home.join(KILL_SWITCH_FILE)).expect("fixture: state file");

    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 1, "the cut chain must be refused: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: audit chain corrupted: {}",
            chain_behind_its_tail_anchor(2, 3)
        ),
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        cut,
        "no record may be appended to the cut chain"
    );
    assert_eq!(
        std::fs::read(home.join(KILL_SWITCH_FILE)).unwrap(),
        state,
        "the state file stays untouched"
    );

    let (code, stdout, stderr) = run_cli(home, &["audit", "verify"], &format!("{passphrase}\n"));
    assert_eq!(code, 1, "verify must still report the cut: {stdout}");
    assert_line(
        &stderr,
        &format!("audit: INVALID — {}", chain_behind_its_tail_anchor(2, 3)),
    );
}

/// `audit rotate` checks the tail anchor before it writes the pivot: the pivot has the next seq and
/// would fill the gap of one record.
#[test]
fn audit_rotate_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-rotate-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let cut = init_and_cut_the_last_record(home, passphrase);

    let (code, stdout, stderr) = run_cli(home, &["audit", "rotate"], &format!("{passphrase}\n"));
    assert_eq!(
        code, 1,
        "the cut chain must not be rotated: {stdout}{stderr}"
    );
    assert_line(
        &stderr,
        &format!(
            "error: audit file corrupted (chain verification failed): {}",
            chain_behind_its_tail_anchor(2, 3)
        ),
    );
    assert!(stdout.is_empty(), "no archive path is reported: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        cut,
        "the live chain stays untouched"
    );
    let archived = match std::fs::read_dir(home.join(crate::cli_util::AUDIT_ARCHIVE_DIR)) {
        Ok(entries) => entries.count(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => panic!("fixture: read the archive dir: {e}"),
    };
    assert_eq!(archived, 0, "no archive is written");
}

/// The same for `secret set`: on a chain that was cut it writes neither a record nor the secret
/// store.
#[test]
fn secret_set_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-secret-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let cut = init_and_cut_the_last_record(home, passphrase);

    let (code, _, stderr) = run_cli(
        home,
        &["secret", "set", "cut_chain_key"],
        &format!("{passphrase}\ncut-chain-value\n"),
    );
    assert_eq!(code, 1, "the cut chain must be refused: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: audit corrupted: {}",
            chain_behind_its_tail_anchor(2, 3)
        ),
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        cut,
        "no record may be appended to the cut chain"
    );
    assert!(
        !crate::secret_store::FileSecretStore::new(home).file_exists(),
        "no secret store may be written"
    );
}

/// The same for `policy confirm`: it does not judge a chain that was cut.
#[test]
fn policy_confirm_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-policy-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let cut = init_and_cut_the_last_record(home, passphrase);

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 1, "the cut chain must be refused: {stdout}{stderr}");
    assert_line(
        &stderr,
        &format!("audit: INVALID — {}", chain_behind_its_tail_anchor(2, 3)),
    );
    assert!(stdout.is_empty(), "no verdict on a cut chain: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        cut,
        "no record may be appended to the cut chain"
    );
}

/// The same for `audit fingerprint`: there is no fingerprint of a chain that was cut.
#[test]
fn audit_fingerprint_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-fingerprint-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    init_and_cut_the_last_record(home, passphrase);

    let (code, stdout, stderr) =
        run_cli(home, &["audit", "fingerprint"], &format!("{passphrase}\n"));
    assert_eq!(code, 1, "the cut chain must be refused: {stdout}{stderr}");
    assert_line(
        &stderr,
        &format!("audit: INVALID — {}", chain_behind_its_tail_anchor(2, 3)),
    );
    assert!(stdout.is_empty(), "no fingerprint of a cut chain: {stdout}");
}

/// The same for `add`: on a chain that was cut it writes neither the config nor the policy nor a
/// record.
///
/// ⛔ It needs a terminal, since `cmd_add` asks its two questions there unless `--confirm` is
/// given.
#[test]
fn add_refuses_a_chain_cut_below_its_tail_anchor() {
    let passphrase = "cut-chain-add-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let cut = init_and_cut_the_last_record(home, passphrase);
    let config = std::fs::read(home.join(CONFIG_FILE)).expect("fixture: config");
    let policy = std::fs::read(home.join(POLICY_FILE)).expect("fixture: policy");

    let (code, _, stderr) = run_cli_pty(
        home,
        &["add", "anthropic"],
        &format!("y\ny\n{passphrase}\nsk-test-key\n"),
    );
    assert_eq!(code, 1, "the cut chain must be refused: {stderr}");
    assert_line(
        &stderr,
        &format!("error: audit: {}", chain_behind_its_tail_anchor(2, 3)),
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        cut,
        "no record may be appended to the cut chain"
    );
    assert_eq!(
        std::fs::read(home.join(CONFIG_FILE)).unwrap(),
        config,
        "the config stays untouched"
    );
    assert_eq!(
        std::fs::read(home.join(POLICY_FILE)).unwrap(),
        policy,
        "the policy stays untouched"
    );
}
