//! The merge refuses a disk whose records differ from the saved chain, before it changes anything;
//! one that was only cut off at the end it heals. Also the verdict on policy anchors of both sides,
//! with each condition switched by itself.
//! Included via `#[path]` in `audit_tests.rs` (`mod disk_merge`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

/// If another record stands where the last saved one of the own chain was, the merge refuses before
/// it changes anything: memory and disk stay as they were.
/// Fixture trap: the foreign chain loads BEFORE the last save of the own one and then writes the
/// whole file; its record is longer than the own one, so the size differs and the merge runs.
#[test]
fn merge_refuses_a_disk_that_diverges_from_the_saved_chain() {
    let dir = crate::test_support::tempdir().expect("diverged: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("diverged: append init");
    own.append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("diverged: append started");
    own.save_to_file(&path).expect("diverged: save");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY)
        .expect("diverged: load the foreign chain");
    own.append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("diverged: append own record");
    own.merge_and_save(&path)
        .expect("diverged: own save before the foreign rewrite");
    foreign
        .append(&test_event(
            EventKind::KillSwitchTriggered,
            "hash_of_the_foreign_record",
        ))
        .expect("diverged: append foreign record");
    foreign
        .save_to_file(&path)
        .expect("diverged: the foreign chain rewrites the disk");
    own.append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("diverged: append own unsaved record");
    let records_before = record_hashes(&own.store);
    let disk_before = std::fs::read(&path).expect("diverged: read disk");

    let err = own
        .merge_and_save(&path)
        .expect_err("a disk that does not continue the saved chain must be refused");

    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::DiskDiverged),
        "the refusal names the divergence"
    );
    assert_eq!(
        err.to_string(),
        "audit chain not written: audit file does not continue the saved chain - another \
         writer replaced it, nothing was overwritten",
        "the refusal reads as the operator sees it"
    );
    assert_eq!(
        record_hashes(&own.store),
        records_before,
        "memory stays as it was"
    );
    assert_eq!(
        std::fs::read(&path).expect("diverged: read disk"),
        disk_before,
        "the disk stays byte-identical"
    );
}

/// The same if the foreign chain is longer than the saved one: what follows behind the own length
/// is not taken as foreign records if the part before it differs.
#[test]
fn merge_refuses_a_longer_disk_with_a_diverged_prefix() {
    let dir = crate::test_support::tempdir().expect("diverged longer: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("diverged longer: append init");
    own.append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("diverged longer: append started");
    own.save_to_file(&path).expect("diverged longer: save");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY)
        .expect("diverged longer: load the foreign chain");
    own.append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("diverged longer: append own record");
    own.merge_and_save(&path)
        .expect("diverged longer: own save before the foreign rewrite");
    foreign
        .append(&test_event(
            EventKind::KillSwitchTriggered,
            "hash_of_the_foreign_record",
        ))
        .expect("diverged longer: append first foreign record");
    foreign
        .append(&test_event(
            EventKind::KillSwitchReleased,
            "hash_of_the_foreign_record",
        ))
        .expect("diverged longer: append second foreign record");
    foreign
        .save_to_file(&path)
        .expect("diverged longer: the foreign chain rewrites the disk");
    own.append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("diverged longer: append own unsaved record");
    let records_before = record_hashes(&own.store);
    let disk_before = std::fs::read(&path).expect("diverged longer: read disk");

    let err = own
        .merge_and_save(&path)
        .expect_err("a longer disk with a diverged prefix must be refused");

    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::DiskDiverged),
        "the refusal names the divergence"
    );
    assert_eq!(
        record_hashes(&own.store),
        records_before,
        "memory stays as it was"
    );
    assert_eq!(
        std::fs::read(&path).expect("diverged longer: read disk"),
        disk_before,
        "the disk stays byte-identical"
    );
}

/// A disk that is a true prefix of the saved chain (cut off at the end, every record left is the
/// same) heals: the merge finds no foreign record, notes the cut and writes the whole own chain
/// with the note.
/// Fixture trap: the file itself is cut, line by line, as a foreign writer without the key can do.
#[test]
fn merge_heals_a_disk_that_is_a_prefix_of_the_saved_chain() {
    let dir = crate::test_support::tempdir().expect("prefix: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("prefix: append init");
    own.append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("prefix: append started");
    own.append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("prefix: append allow");
    own.save_to_file(&path).expect("prefix: save");
    let text = std::fs::read_to_string(&path).expect("prefix: read disk");
    let kept: String = text
        .lines()
        .take(2)
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, kept).expect("prefix: cut the last record off the disk");
    own.append(&test_event(EventKind::PolicyDeny, "hash_init"))
        .expect("prefix: append own unsaved record");

    own.merge_and_save(&path)
        .expect("a disk that is a prefix of the saved chain heals");

    let disk = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("prefix: reload");
    assert_eq!(
        disk.records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        [
            "GATEWAY_INIT",
            "GATEWAY_STARTED",
            "POLICY_ALLOW",
            "POLICY_DENY",
            "AUDIT_FILE_RESTORED"
        ],
        "the full own chain is on the disk again, the restore behind it"
    );
}

/// If the chain has saved nothing yet, every record on disk is foreign: the merge puts them all
/// before the own ones.
#[test]
fn merge_takes_every_disk_record_when_nothing_was_saved_yet() {
    let dir = crate::test_support::tempdir().expect("fresh: tempdir");
    let path = dir.path().join("audit.json");
    let mut foreign = KeyedChain::new(&ROT_TEST_KEY);
    foreign
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("fresh: append foreign record");
    foreign
        .save_to_file(&path)
        .expect("fresh: save foreign chain");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("fresh: append own record");

    own.merge_and_save(&path)
        .expect("a chain that saved nothing takes the disk records as foreign");

    let disk = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("fresh: reload");
    assert_eq!(
        disk.records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_INIT", "GATEWAY_STARTED"],
        "the foreign record first, the own one behind it"
    );
}

/// Records of the given kinds and policy hashes, built with `append` of a chain.
fn anchor_table_records(entries: &[(EventKind, &str)]) -> Vec<AuditRecord> {
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    for (kind, hash) in entries {
        chain
            .append(&test_event(*kind, hash))
            .expect("anchor table: append");
    }
    chain.records().to_vec()
}

/// A conflict exactly if BOTH sides have a policy anchor and the youngest ones do not mean the same
/// valid policy. Each row switches one condition: a foreign anchor · an own anchor · the same or
/// another hash · the youngest decides, an older one does not · an empty hash on one side · every
/// kind that is an anchor · a record with a hash whose kind is none.
#[test]
fn anchor_conflict_needs_two_anchors_on_different_policies() {
    use EventKind::{
        GatewayInit, GatewayStarted, PolicyActivated, PolicyAllow, PolicyDeny, PolicyUpdated,
    };
    type Side = &'static [(EventKind, &'static str)];
    let rows: [(&str, Side, Side, bool); 14] = [
        (
            "no anchor on either side",
            &[(PolicyAllow, "h_x")],
            &[(GatewayStarted, "h_a")],
            false,
        ),
        (
            "only the foreign side anchors",
            &[(PolicyActivated, "h_b")],
            &[(GatewayStarted, "h_a")],
            false,
        ),
        (
            "only the own side anchors",
            &[(PolicyAllow, "h_x")],
            &[(PolicyActivated, "h_a")],
            false,
        ),
        (
            "both anchor the same policy",
            &[(PolicyActivated, "h_a")],
            &[(PolicyUpdated, "h_a")],
            false,
        ),
        (
            "both anchor different policies",
            &[(PolicyActivated, "h_b")],
            &[(PolicyActivated, "h_a")],
            true,
        ),
        (
            "an older foreign anchor on another policy does not decide",
            &[(PolicyActivated, "h_b"), (PolicyUpdated, "h_a")],
            &[(PolicyActivated, "h_a")],
            false,
        ),
        (
            "the youngest foreign anchor on another policy decides",
            &[(PolicyActivated, "h_a"), (PolicyUpdated, "h_b")],
            &[(PolicyActivated, "h_a")],
            true,
        ),
        (
            "an older own anchor on another policy does not decide",
            &[(PolicyActivated, "h_b")],
            &[(PolicyUpdated, "h_x"), (PolicyActivated, "h_b")],
            false,
        ),
        (
            "the youngest own anchor on another policy decides",
            &[(PolicyActivated, "h_b")],
            &[(PolicyActivated, "h_b"), (PolicyUpdated, "h_x")],
            true,
        ),
        (
            "an empty foreign hash names no policy",
            &[(PolicyUpdated, "")],
            &[(PolicyActivated, "h_a")],
            true,
        ),
        (
            "an empty own hash names no policy",
            &[(PolicyActivated, "h_b")],
            &[(PolicyUpdated, "")],
            true,
        ),
        (
            "GATEWAY_INIT anchors as well",
            &[(GatewayInit, "h_b")],
            &[(PolicyActivated, "h_a")],
            true,
        ),
        (
            "a record with a hash but no anchor kind does not decide",
            &[(PolicyActivated, "h_a"), (PolicyDeny, "h_b")],
            &[(PolicyActivated, "h_a")],
            false,
        ),
        (
            "a foreign anchor behind its decision records decides",
            &[(PolicyUpdated, "h_b"), (PolicyAllow, "h_b")],
            &[(PolicyActivated, "h_a"), (GatewayStarted, "h_a")],
            true,
        ),
    ];
    for (what, external, own, conflict) in rows {
        assert_eq!(
            anchor_conflict(&anchor_table_records(external), &anchor_table_records(own)),
            conflict,
            "{what}"
        );
    }
}
