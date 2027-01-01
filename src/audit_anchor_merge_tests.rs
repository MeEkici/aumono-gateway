//! The policy anchor of the chain: the youngest record that is one, never an empty hash. The merge
//! refuses, before it changes anything, an own policy anchor behind a newer foreign one on another
//! policy, and an own kill switch record that is not above every foreign one. If the tail anchor is
//! above everything that disk and memory know, saving notes the loss.
//! Included via `#[path]` in `audit_tests.rs` (`mod anchor_merge`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::disk_resilience::{a_store_loaded_over, assert_untouched, collected, file_stamp};
use super::*;

// ── The policy anchor (`POLICY_SPEC` §3.4) ───────────────────────────────

/// An empty chain has no anchor, and that is not an error.
#[test]
fn policy_anchor_empty_chain_is_none() {
    let store = KeyedChain::new(&ROT_TEST_KEY);
    assert_eq!(last_policy_anchor(&store).expect("anchor: no error"), None);
}

/// `GATEWAY_INIT` is an anchor: there is one from `init` on.
#[test]
fn policy_anchor_from_gateway_init() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    store
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("anchor: append init");
    assert_eq!(
        last_policy_anchor(&store).expect("anchor: no error"),
        Some("hash_init".to_string())
    );
}

/// The YOUNGEST record that is an anchor wins.
#[test]
fn policy_anchor_youngest_wins() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    for (kind, hash) in [
        (EventKind::GatewayInit, "hash_a"),
        (EventKind::PolicyUpdated, "hash_b"),
        (EventKind::PolicyActivated, "hash_c"),
    ] {
        store
            .append(&test_event(kind, hash))
            .expect("anchor: append");
    }
    assert_eq!(
        last_policy_anchor(&store).expect("anchor: no error"),
        Some("hash_c".to_string())
    );
}

/// Kinds that are no anchor are skipped, although they have a `policy_hash`.
#[test]
fn policy_anchor_skips_non_anchor_kinds() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    for (kind, hash) in [
        (EventKind::PolicyActivated, "hash_anchor"),
        (EventKind::PolicyDeny, "hash_decision"),
        (EventKind::GatewayStarted, "hash_boot"),
    ] {
        store
            .append(&test_event(kind, hash))
            .expect("anchor: append");
    }
    assert_eq!(
        last_policy_anchor(&store).expect("anchor: no error"),
        Some("hash_anchor".to_string()),
        "only GATEWAY_INIT/POLICY_ACTIVATED/POLICY_UPDATED carry an anchor"
    );
}

/// An EMPTY `policy_hash` in an anchor violates the format (the gateway never writes one): an error
/// that names the cause, neither an empty anchor nor the one before.
#[test]
fn policy_anchor_empty_hash_is_malformed() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    store
        .append(&test_event(EventKind::PolicyActivated, "hash_old"))
        .expect("anchor: append old");
    store
        .append(&test_event(EventKind::PolicyUpdated, ""))
        .expect("anchor: append empty");
    let err = last_policy_anchor(&store).expect_err("an empty anchor must not be read as a value");
    assert_eq!(
        err,
        "policy anchor record POLICY_UPDATED at seq 1 has an empty policy_hash"
    );
}

/// An EMPTY `policy_hash` before the last row with the same hash is an error for the confirmation
/// too, never the end of the row: who confirmed could not be told apart from a start. The youngest
/// anchor does not depend on it. Behind another policy nobody asks for it any more.
#[test]
fn policy_confirmation_refuses_an_empty_hash_at_its_row() {
    let chain_of = |hashes: &[&str]| {
        let mut store = KeyedChain::new(&ROT_TEST_KEY);
        for hash in hashes {
            store
                .append(&test_event(EventKind::PolicyActivated, hash))
                .expect("anchor: append");
        }
        store
    };
    let at_the_row = chain_of(&["", "hash_a", "hash_a"]);
    let err = policy_confirmation(&at_the_row)
        .err()
        .expect("an empty anchor must not end the row");
    assert_eq!(
        err,
        "policy anchor record POLICY_ACTIVATED at seq 0 has an empty policy_hash"
    );
    assert_eq!(
        last_policy_anchor(&at_the_row).expect("anchor: no error"),
        Some("hash_a".to_string())
    );

    let behind = chain_of(&["", "hash_a", "hash_b", "hash_b"]);
    let Ok(Some(Confirmation::Recorded(record))) = policy_confirmation(&behind) else {
        panic!("the first anchor of the last row");
    };
    assert_eq!((record.seq, record.policy_hash.as_str()), (2, "hash_b"));
}

/// The merge does not put an own anchor that is not saved yet behind a foreign one on ANOTHER
/// policy that came to disk since the last save: it refuses before it changes anything. Memory and
/// disk stay as they were, and the foreign anchor stays the youngest on disk.
#[test]
fn merge_refuses_an_own_anchor_behind_a_newer_foreign_one() {
    let dir = crate::test_support::tempdir().expect("anchor merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("anchor merge: append init");
    own.save_to_file(&path).expect("anchor merge: save");
    own.append(&test_event(EventKind::PolicyActivated, "hash_own"))
        .expect("anchor merge: append own anchor");
    let own_before: Vec<(u64, String)> = own
        .records()
        .iter()
        .map(|r| (r.seq, r.record_hash.clone()))
        .collect();

    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY)
        .expect("anchor merge: load the foreign chain");
    foreign
        .append(&test_event(EventKind::PolicyActivated, "hash_foreign"))
        .expect("anchor merge: append foreign anchor");
    foreign
        .save_to_file(&path)
        .expect("anchor merge: save the foreign chain");
    let disk_before = std::fs::read(&path).expect("anchor merge: read disk");

    let result = own.merge_and_save(&path);

    assert_eq!(
        result,
        Err(SaveError::Unwritten(AuditError::AnchorConflict)),
        "the merge must refuse an own anchor behind a newer foreign one"
    );
    assert_eq!(
        own.records()
            .iter()
            .map(|r| (r.seq, r.record_hash.clone()))
            .collect::<Vec<_>>(),
        own_before,
        "memory stays as it was"
    );
    assert_eq!(
        std::fs::read(&path).expect("anchor merge: read disk"),
        disk_before,
        "the disk stays byte-identical"
    );
    let disk =
        KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("anchor merge: reload");
    assert_eq!(
        last_policy_anchor(&disk).expect("anchor merge: anchor readable"),
        Some("hash_foreign".to_string()),
        "the foreign anchor stays the youngest"
    );
}

/// The merge refuses BEFORE it cuts the records, measured at the merge itself, without the rollback
/// of `merge_and_save`: records and counter are as before.
#[test]
fn merge_from_disk_refuses_before_it_truncates() {
    let dir = crate::test_support::tempdir().expect("anchor merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("anchor merge: append init");
    own.save_to_file(&path).expect("anchor merge: save");
    own.append(&test_event(EventKind::PolicyActivated, "hash_own"))
        .expect("anchor merge: append own anchor");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY)
        .expect("anchor merge: load the foreign chain");
    foreign
        .append(&test_event(EventKind::PolicyActivated, "hash_foreign"))
        .expect("anchor merge: append foreign anchor");
    foreign
        .save_to_file(&path)
        .expect("anchor merge: save the foreign chain");
    let records_before = record_hashes(&own.store);
    let bytes_before = own.store.total_bytes;

    let result = own.store.merge_from_disk(&path);

    assert_eq!(result, Err(AuditError::AnchorConflict));
    assert_eq!(
        record_hashes(&own.store),
        records_before,
        "the records stay untouched"
    );
    assert_eq!(
        own.store.total_bytes, bytes_before,
        "the counter stays untouched"
    );
}

/// The state at the last save of a daemon whose toggle stayed unsaved, after a CLI toggled while
/// the daemon was shutting down: toggle 4 is saved, behind it on disk are the foreign records, and
/// in memory the own ones not saved yet (each as kind and detail).
/// Fixture trap: own and foreign records have different policy hashes, since the same record at the
/// same place counts as already saved (`adopt_own_records_on_disk`), and the merge would see no own
/// one.
fn kill_switch_merge_fixture(
    path: &std::path::Path,
    foreign: &[(EventKind, &str)],
    own: &[(EventKind, &str)],
) -> KeyedChain {
    let mut own_chain = KeyedChain::new(&ROT_TEST_KEY);
    let mut saved = test_event(EventKind::KillSwitchTriggered, "ph");
    saved.detail = "ks_seq=4";
    own_chain
        .append(&saved)
        .expect("ks merge: the saved toggle");
    own_chain.save_to_file(path).expect("ks merge: save");
    for &(kind, detail) in own {
        let mut event = test_event(kind, "own");
        event.detail = detail;
        own_chain.append(&event).expect("ks merge: an own record");
    }
    let mut foreign_chain = KeyedChain::load_without_tail_anchor(path, &ROT_TEST_KEY)
        .expect("ks merge: load the foreign chain");
    for &(kind, detail) in foreign {
        let mut event = test_event(kind, "foreign");
        event.detail = detail;
        foreign_chain
            .append(&event)
            .expect("ks merge: a foreign record");
    }
    foreign_chain
        .save_to_file(path)
        .expect("ks merge: save the foreign chain");
    own_chain
}

/// The text with which the merge refuses an own kill switch record.
const KILL_SWITCH_CONFLICT: &str =
    "audit chain not written: kill-switch conflict - another kill-switch toggle was written meanwhile";

/// The numbers of the kill switch records on disk, in their order.
fn kill_switch_numbers_on_disk(path: &std::path::Path) -> Vec<u64> {
    KeyedChain::load_without_tail_anchor(path, &ROT_TEST_KEY)
        .expect("ks merge: reload")
        .records()
        .iter()
        .filter_map(ks_seq_from_record)
        .map(|number| number.expect("ks merge: a readable number"))
        .collect()
}

/// An own kill switch record not saved yet does not go behind a foreign one with a higher number:
/// the merge refuses before it changes anything. Memory and disk stay, and the highest number stays
/// the anchor on disk.
#[test]
fn merge_refuses_an_own_kill_switch_record_below_a_foreign_one() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[
            (EventKind::KillSwitchTriggered, "ks_seq=5"),
            (EventKind::KillSwitchReleased, "ks_seq=6"),
        ],
        &[(EventKind::KillSwitchTriggered, "ks_seq=5")],
    );
    let own_before = record_hashes(&own.store);
    let disk_before = std::fs::read(&path).expect("ks merge: read disk");

    let result = own.merge_and_save(&path).map_err(|e| e.to_string());

    assert_eq!(
        result,
        Err(KILL_SWITCH_CONFLICT.to_string()),
        "the merge must refuse an own record below a foreign one"
    );
    assert_eq!(
        record_hashes(&own.store),
        own_before,
        "memory stays as it was"
    );
    assert_eq!(
        std::fs::read(&path).expect("ks merge: read disk"),
        disk_before,
        "the disk stays byte-identical"
    );
    let disk =
        KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("ks merge: reload");
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&disk).expect("ks merge: anchor readable"),
        6,
        "the highest number stays the anchor"
    );
}

/// Equal to the highest foreign number is not above it: the merge refuses here too.
#[test]
fn merge_refuses_an_own_kill_switch_record_equal_to_the_highest_foreign_one() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[
            (EventKind::KillSwitchTriggered, "ks_seq=5"),
            (EventKind::KillSwitchReleased, "ks_seq=6"),
        ],
        &[(EventKind::KillSwitchTriggered, "ks_seq=6")],
    );

    let result = own.merge_and_save(&path).map_err(|e| e.to_string());

    assert_eq!(
        result,
        Err(KILL_SWITCH_CONFLICT.to_string()),
        "the merge must refuse an own record equal to the highest foreign one"
    );
    assert_eq!(
        kill_switch_numbers_on_disk(&path),
        vec![4, 5, 6],
        "the disk keeps the foreign numbers"
    );
}

/// If the own number is above the highest foreign one, both are merged as usual: first the foreign
/// records, then the own one, which is the anchor.
#[test]
fn merge_keeps_an_own_kill_switch_record_above_the_foreign_ones() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[
            (EventKind::KillSwitchTriggered, "ks_seq=5"),
            (EventKind::KillSwitchReleased, "ks_seq=6"),
        ],
        &[(EventKind::KillSwitchTriggered, "ks_seq=7")],
    );

    assert_eq!(
        own.merge_and_save(&path),
        Ok(()),
        "an own record above the foreign ones merges"
    );
    assert_eq!(
        kill_switch_numbers_on_disk(&path),
        vec![4, 5, 6, 7],
        "the foreign records first, the own one after them"
    );
    let disk =
        KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("ks merge: reload");
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&disk).expect("ks merge: anchor readable"),
        7,
        "the own number is the anchor"
    );
}

/// Without a foreign kill switch record the own one is above everything that came to disk since the
/// last save: both are merged.
#[test]
fn merge_keeps_an_own_kill_switch_record_without_foreign_ones() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[(EventKind::GatewayStarted, "")],
        &[(EventKind::KillSwitchTriggered, "ks_seq=5")],
    );

    assert_eq!(
        own.merge_and_save(&path),
        Ok(()),
        "a foreign record without a number does not conflict"
    );
    assert_eq!(kill_switch_numbers_on_disk(&path), vec![4, 5]);
}

/// Without an own kill switch record there is nothing to refuse: both are merged.
#[test]
fn merge_keeps_foreign_kill_switch_records_without_an_own_one() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[(EventKind::KillSwitchTriggered, "ks_seq=5")],
        &[(EventKind::GatewayStarted, "")],
    );

    assert_eq!(
        own.merge_and_save(&path),
        Ok(()),
        "an own record without a number does not conflict"
    );
    assert_eq!(kill_switch_numbers_on_disk(&path), vec![4, 5]);
}

/// A foreign number that cannot be read has no place in the order: the merge refuses instead of
/// guessing.
#[test]
fn merge_refuses_an_own_kill_switch_record_behind_an_unreadable_foreign_number() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[(EventKind::KillSwitchReleased, "ks_seq=x")],
        &[(EventKind::KillSwitchTriggered, "ks_seq=5")],
    );

    let result = own.merge_and_save(&path).map_err(|e| e.to_string());

    assert_eq!(
        result,
        Err(KILL_SWITCH_CONFLICT.to_string()),
        "an unreadable foreign number must not let the own record pass"
    );
}

/// An own number that cannot be read has no place in the order either: the merge refuses.
#[test]
fn merge_refuses_an_unreadable_own_kill_switch_number() {
    let dir = crate::test_support::tempdir().expect("ks merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = kill_switch_merge_fixture(
        &path,
        &[(EventKind::KillSwitchTriggered, "ks_seq=5")],
        &[(EventKind::KillSwitchReleased, "ks_seq=x")],
    );

    let result = own.merge_and_save(&path).map_err(|e| e.to_string());

    assert_eq!(
        result,
        Err(KILL_SWITCH_CONFLICT.to_string()),
        "an unreadable own number must not pass"
    );
}

/// If both anchors mean the same policy, both are merged as usual: first the foreign record, then
/// the own one, both on disk.
#[test]
fn merge_keeps_both_anchors_on_the_same_policy() {
    let dir = crate::test_support::tempdir().expect("anchor merge: tempdir");
    let path = dir.path().join("audit.json");
    let mut own = KeyedChain::new(&ROT_TEST_KEY);
    own.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("anchor merge: append init");
    own.save_to_file(&path).expect("anchor merge: save");
    own.append(&test_event(EventKind::PolicyUpdated, "hash_same"))
        .expect("anchor merge: append own anchor");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY)
        .expect("anchor merge: load the foreign chain");
    foreign
        .append(&test_event(EventKind::PolicyActivated, "hash_same"))
        .expect("anchor merge: append foreign anchor");
    foreign
        .save_to_file(&path)
        .expect("anchor merge: save the foreign chain");

    own.merge_and_save(&path)
        .expect("one policy on both sides is no conflict");

    let disk =
        KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("anchor merge: reload");
    assert_eq!(
        disk.records()
            .iter()
            .map(|r| (r.event_kind.as_str(), r.policy_hash.as_str()))
            .collect::<Vec<_>>(),
        [
            ("GATEWAY_INIT", "hash_init"),
            ("POLICY_ACTIVATED", "hash_same"),
            ("POLICY_UPDATED", "hash_same"),
        ],
        "the foreign record first, the own one behind it"
    );
}

// ── The tail anchor (`AUDIT_HMAC_SPEC` §7): records gone before they were read ──

/// A store with D1 on disk and the records `own` still in memory. Behind D1 someone else wrote
/// `foreign` records (CLI1, CLI2, …), then the file was cut to its first `kept` lines. The tail
/// anchor has the number of the last foreign record, `foreign`.
fn a_store_before_cut_foreign_records(
    path: &std::path::Path,
    key: &[u8; 32],
    own: &[&str],
    foreign: u64,
    kept: usize,
) -> (AuditStore, crate::report::Collected) {
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(*key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(path).expect("fixture: the daemon save");
    let mut cli = AuditStore::load_from_file(path, Some(key)).expect("fixture: the cli load");
    for i in 1..=foreign {
        cli.append_text(&format!("CLI{i}"), "ph")
            .expect("fixture: a foreign record");
    }
    cli.save_to_file(path).expect("fixture: the cli save");
    for kind in own {
        daemon
            .append_text(kind, "ph")
            .expect("fixture: an own record");
    }
    let whole = std::fs::read_to_string(path).expect("fixture: read");
    let cut: String = whole.split_inclusive('\n').take(kept).collect();
    std::fs::write(path, cut).expect("fixture: the foreign records cut");
    assert_eq!(
        anchored_on_disk(path, key),
        Some(foreign),
        "FIXTURE TRAP: the anchor knows every foreign record"
    );
    (daemon, lines)
}

/// The number in the tail anchor next to `path`.
fn anchored_on_disk(path: &std::path::Path, key: &[u8; 32]) -> Option<u64> {
    let raw = std::fs::read(path.with_file_name(AUDIT_ANCHOR_FILE)).expect("read the anchor");
    decode_anchor(&raw, key)
}

/// Foreign records that vanish from disk before this store has read them are noted as lost by the
/// next save: exactly one note has the last number known and that of the tail anchor, and one line
/// says so. This holds also if the file then has exactly the size of the last own save, and without
/// a new own record. The same anchor is never noted twice, not even while the chain is still below
/// it.
#[test]
fn foreign_records_cut_before_they_were_read_are_booked_as_lost_once() {
    let key = [0x51u8; 32];
    const LOST: &str = "AUDIT_RECORDS_LOST";
    // Own new records, foreign ones, lines kept, last number known, the chain.
    type Case<'a> = (&'a [&'a str], u64, usize, u64, &'a [&'a str]);
    let cases: [Case<'_>; 4] = [
        (&["D2"], 2, 2, 1, &["D1", "CLI1", "D2", LOST]),
        (&[], 2, 2, 1, &["D1", "CLI1", LOST]),
        (&["D2"], 2, 1, 0, &["D1", "D2", LOST]),
        (&["D2"], 5, 1, 0, &["D1", "D2", LOST]),
    ];
    for (own, foreign, kept, last_seq, expected) in cases {
        let case = format!("own {own:?}, foreign {foreign}, kept {kept}");
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join("audit.json");
        let (mut daemon, lines) =
            a_store_before_cut_foreign_records(&path, &key, own, foreign, kept);
        let same_size =
            std::fs::metadata(&path).expect("the file").len() == daemon.last_saved_file_bytes;
        assert_eq!(same_size, kept == 1, "FIXTURE TRAP: {case}");

        daemon.merge_and_save(&path).expect("the save goes on");

        assert_eq!(kinds_on_disk(&path, Some(&key)), expected, "{case}");
        assert_eq!(
            last_reason_and_detail(&path, Some(&key)),
            (
                "AUDIT_RECORDS_MISSING".to_string(),
                format!("last_seq:{last_seq};anchored:{foreign}")
            ),
            "{case}"
        );
        assert_eq!(
            collected(&lines),
            [format!(
                "CRITICAL: audit records lost - the chain ends at seq {last_seq}, the tail \
                 anchor records {foreign}"
            )],
            "{case}"
        );

        daemon.append_text("D3", "ph").expect("fixture: D3");
        daemon
            .merge_and_save(&path)
            .expect("the next save succeeds");
        let after: Vec<&str> = expected.iter().copied().chain(["D3"]).collect();
        assert_eq!(kinds_on_disk(&path, Some(&key)), after, "{case}: once");
        let last = daemon.records().last().expect("the chain is not empty").seq;
        assert_eq!(
            anchored_on_disk(&path, &key),
            Some(last.max(foreign)),
            "{case}: the anchor never sinks"
        );
    }
}

/// If the whole file is missing and the tail anchor knew more than this store, the chain has both
/// notes: what was restored, and after it what is lost.
#[test]
fn a_missing_file_with_unread_foreign_records_books_the_restore_and_the_loss() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let (mut daemon, lines) = a_store_before_cut_foreign_records(&path, &key, &["D2"], 2, 1);
    std::fs::remove_file(&path).expect("fixture: the file removed");

    daemon.merge_and_save(&path).expect("the save goes on");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED", "AUDIT_RECORDS_LOST"]
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_RECORDS_MISSING".to_string(),
            "last_seq:0;anchored:2".to_string()
        )
    );
    assert_eq!(
        collected(&lines),
        [
            "CRITICAL: audit file missing - restored from memory (saved: 1)",
            "CRITICAL: audit records lost - the chain ends at seq 0, the tail anchor records 2",
        ]
    );
}

/// If the note about the loss cannot be appended, saving fails: disk and memory stay as before, and
/// no line names the loss.
#[test]
fn a_loss_that_cannot_be_booked_stops_the_save() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let (mut daemon, lines) = a_store_before_cut_foreign_records(&path, &key, &["D2"], 2, 1);
    let before = file_stamp(&path);
    // Fixture trap: behind the highest number every further append fails.
    daemon.records[1].seq = u64::MAX;

    let err = daemon
        .merge_and_save(&path)
        .expect_err("the save stops when the loss cannot be booked");

    assert_eq!(err, SaveError::Unwritten(AuditError::SequenceExhausted));
    assert_untouched(&path, &before, "the disk");
    assert_eq!(daemon.len(), 2, "the store falls back to its state before");
    assert!(collected(&lines).is_empty(), "no line names the loss");
}

/// If saving fails without changing the disk, the rollback drops the note about the loss; the next
/// save notes it exactly once.
#[test]
fn a_failed_save_drops_the_loss_and_the_next_books_it_once() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let (mut daemon, _) = a_store_before_cut_foreign_records(&path, &key, &["D2"], 5, 1);

    let failed = crate::test_support::with_file_size_limit(1, || daemon.merge_and_save(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the save fails without touching the disk: {failed:?}"
    );
    assert_eq!(daemon.len(), 2, "the rollback drops the loss");

    daemon
        .merge_and_save(&path)
        .expect("the next save succeeds");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_RECORDS_LOST"]
    );
}

/// If the tail anchor vanishes after this store has written it, the store does not make a new one:
/// the chain is written and saving reports the anchor, whether it appends or writes the whole file.
#[test]
fn a_vanished_tail_anchor_is_not_made_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let anchor = path.with_file_name(AUDIT_ANCHOR_FILE);
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the first save");
    std::fs::remove_file(&anchor).expect("fixture: the anchor removed");
    let refused = || {
        Err(SaveError::Unfinished(AuditError::IoError(
            "audit tail anchor missing - refusing to create a new one".to_string(),
        )))
    };

    daemon.append_text("D2", "ph").expect("fixture: D2");
    assert_eq!(daemon.merge_and_save(&path), refused(), "appended");
    daemon.append_text("D3", "ph").expect("fixture: D3");
    assert_eq!(daemon.save_to_file(&path), refused(), "written whole");

    assert_eq!(kinds_on_disk(&path, Some(&key)), ["D1", "D2", "D3"]);
    assert!(!anchor.exists(), "no new anchor");
}

/// A store that has never written the tail anchor makes it; otherwise `audit reanchor` could not
/// save the chain after the anchor is lost.
#[test]
fn a_store_that_never_wrote_the_tail_anchor_makes_it() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"");
    std::fs::remove_file(path.with_file_name(AUDIT_ANCHOR_FILE)).expect("fixture: no anchor");

    store.append_text("N1", "ph").expect("fixture: N1");
    store
        .save_to_file(&path)
        .expect("the save makes the anchor");

    assert_eq!(anchored_on_disk(&path, &key), Some(2));
}
