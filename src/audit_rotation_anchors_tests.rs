//! The rotation keeps the anchors: the pivot carries the policy anchor, the state of the kill
//! switch, the open proof of a reset, the counter of the secret store and the open run; the anchor
//! of the secret store is the highest counter in any order. What cannot be read is an error, never
//! guessed; a file without HMACs is corrupt.
//! Included via `#[path]` in `audit_tests.rs` (`mod rotation_anchors`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

/// The pivot carries the policy anchor over to the new file, where its reader finds it.
/// Fixture trap: NO `detail` made by hand: the form under test is the one that
/// `build_and_persist_rotation` writes.
#[test]
fn policy_anchor_survives_rotation_roundtrip() {
    let dir = crate::test_support::tempdir().expect("roundtrip: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.set_hmac_key(ROT_TEST_KEY);
    store
        .append(&test_event(
            EventKind::PolicyActivated,
            "hash_before_rotation",
        ))
        .expect("roundtrip: append anchor");
    store
        .save_to_file(&audit_path)
        .expect("roundtrip: fixture save");

    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("roundtrip: rotation must succeed");

    let live = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("roundtrip: rotated live must load");
    assert_eq!(live.len(), 1, "roundtrip: live == Pivot only");
    assert_eq!(
        last_policy_anchor(&live).expect("roundtrip: no error"),
        Some("hash_before_rotation".to_string()),
        "the anchor MUST survive the rotation, otherwise the next start blocks"
    );
}

/// A pivot WITHOUT the segment `policy_hash` (nor `ks_active` and `ks_reset`) violates the format:
/// an error, not "no anchor".
/// Fixture trap: every other required field in the `detail` is valid, so only the missing segments
/// count.
#[test]
fn policy_anchor_old_pivot_without_segment_is_malformed() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    let mut ev = test_event(EventKind::AuditRotationPivot, "");
    ev.detail = "archive=a.json;records=1;prev=ff;ks_seq=7;ss_counter=none;\
                 run_active=false;started_seq=none";
    store.append(&ev).expect("old pivot: append");
    let err = last_policy_anchor(&store).expect_err("a pivot without the segment must not parse");
    assert_eq!(
        err,
        format!(
            "rotation pivot record has malformed anchor snapshot in detail: {:?}",
            ev.detail
        )
    );
}

/// The rotation goes through the records forwards, the reader of the anchor backwards: both MUST
/// find the same one, the youngest.
/// Fixture trap: THREE records carry an anchor; with only one the order would not be tested.
#[test]
fn policy_anchor_rotation_keeps_youngest_of_many() {
    let dir = crate::test_support::tempdir().expect("many: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.set_hmac_key(ROT_TEST_KEY);
    for hash in ["hash_first", "hash_middle", "hash_last"] {
        store
            .append(&test_event(EventKind::PolicyUpdated, hash))
            .expect("many: append");
    }
    store.save_to_file(&audit_path).expect("many: fixture save");

    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("many: rotation must succeed");

    let live = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("many: rotated live must load");
    assert_eq!(
        last_policy_anchor(&live).expect("many: no error"),
        Some("hash_last".to_string()),
        "the pivot MUST carry the newest anchor, not the first one"
    );
}

/// The rotation refuses a chain with an EMPTY `policy_hash` in a record that carries the anchor: it
/// is never guessed, neither as "no anchor" nor as an empty value in the pivot. The live file stays
/// byte for byte, and there is no archive.
#[test]
fn rotation_refuses_an_empty_policy_anchor() {
    let dir = crate::test_support::tempdir().expect("empty anchor: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    let mut store = AuditStore::new();
    store.set_hmac_key(ROT_TEST_KEY);
    store
        .append(&test_event(EventKind::PolicyActivated, "hash_before"))
        .expect("empty anchor: append anchor");
    store
        .append(&test_event(EventKind::PolicyUpdated, ""))
        .expect("empty anchor: append empty anchor");
    store
        .save_to_file(&audit_path)
        .expect("empty anchor: fixture save");
    let live_before = std::fs::read(&audit_path).expect("empty anchor: read live before");

    let err = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
        .expect_err("a chain with an empty anchor must not rotate");
    assert_eq!(
        err.to_string(),
        "I/O error: policy anchor record POLICY_UPDATED at seq 1 has an empty policy_hash"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("empty anchor: read live after"),
        live_before,
        "the live chain stays byte-identical"
    );
    assert!(!archive_dir.exists(), "no archive dir is created");
}

/// A pivot whose `detail` cannot be read is an error, never a guessed anchor.
#[test]
fn policy_anchor_malformed_pivot_detail_errs() {
    let mut store = KeyedChain::new(&ROT_TEST_KEY);
    let mut ev = test_event(EventKind::AuditRotationPivot, "");
    ev.detail = "ks_seq=notanumber;ss_counter=none;run_active=false;started_seq=none";
    store.append(&ev).expect("malformed: append");
    assert!(
        last_policy_anchor(&store).is_err(),
        "a corrupt detail of the pivot MUST be fail-closed"
    );
}

/// The scan checks every record with the key: a file written without one is corrupt and fails at
/// its first record with `HmacPresenceMismatch`.
/// Fixture trap: the file is consistent in itself (it loads without a key), or the scan would fail
/// at a broken chain instead.
#[test]
fn scan_rejects_an_unsigned_file_as_corrupt() {
    let dir = crate::test_support::tempdir().expect("unsigned: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(&[], 2, None);
    store
        .save_to_file(&audit_path)
        .expect("unsigned: fixture save");
    AuditStore::load_from_file(&audit_path, None)
        .expect("unsigned-fixture: the file is consistent without a key");
    let err = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("unsigned: a file without HMAC must not pass the keyed scan");
    assert!(
        matches!(
            err,
            RotateError::AuditCorrupt(AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false
            })
        ),
        "unsigned: corrupt at the first record, got: {err}"
    );
}

/// 39.5: the anchor against a replay of the kill switch survives the rotation (I-39 (a) and (d),
/// V24): `last_kill_switch_seq` gives the number from the pivot and NOT 0, with which an old signed
/// state would count again and lift the kill switch without a key. A younger event behind the pivot
/// wins.
#[test]
fn rotate_preserves_ks_anti_replay() {
    let dir = crate::test_support::tempdir().expect("39.5: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("KILL_SWITCH_TRIGGERED", "ks_seq=7")],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("39.5: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.5: rotation must succeed");

    let mut live =
        KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY).expect("39.5: live load");
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&live).expect("39.5: anchor must parse"),
        7,
        "39.5: ks_seq of the snapshot survives the rotation (NOT 0)"
    );

    // A younger event behind the pivot.
    let mut ev = test_event(EventKind::KillSwitchReleased, "ph");
    ev.detail = "ks_seq=9";
    live.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        crate::kill_switch::last_kill_switch_seq(&live).expect("39.5: anchor must parse"),
        9,
        "39.5: a live event after the rotation wins (max(snapshot, live))"
    );
}

/// 39.5b: the pivot carries the STATE of the last kill switch event (`ks_active`), not only its
/// number: on is `true`, off is `false`, and without an event it is `none` (with `ks_seq=0`).
/// Compared is the end of the `detail`, in the form that its readers parse.
#[test]
fn rotate_pivot_ks_active_follows_last_ks_event() {
    for (events, want) in [
        (
            vec![("KILL_SWITCH_TRIGGERED", "ks_seq=7")],
            ";ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=none",
        ),
        (
            vec![
                ("KILL_SWITCH_TRIGGERED", "ks_seq=7"),
                ("KILL_SWITCH_RELEASED", "ks_seq=8"),
            ],
            ";ks_seq=8;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=false;ks_reset=none",
        ),
        (
            vec![],
            ";ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none",
        ),
    ] {
        let dir = crate::test_support::tempdir().expect("39.5b: tempdir");
        let audit_path = dir.path().join("audit.json");
        let mut store = build_rotation_store(&events, 2, Some(ROT_TEST_KEY));
        store.save_to_file(&audit_path).expect("39.5b: fixture save");
        rotate_via_scan(
            &audit_path,
            &dir.path().join("audit-archive"),
            &ROT_TEST_KEY,
        )
        .expect("39.5b: rotation must succeed");
        let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
            .expect("39.5b: live load");
        let detail = &live.records()[0].detail;
        assert!(
            detail.ends_with(want),
            "39.5b: events {events:?}: detail {detail:?} must end with {want:?}"
        );
    }
}

/// 39.5d: from the pivot that the rotation writes, `last_kill_switch_state` reads the state (on,
/// number 7); the daemon asks it before every decision (`proxy_reload.rs::reload_kill_switch`). A
/// younger event behind the pivot wins.
#[test]
fn rotate_preserves_ks_state_for_the_reloader() {
    let dir = crate::test_support::tempdir().expect("39.5d: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("KILL_SWITCH_TRIGGERED", "ks_seq=7")],
        2,
        Some(ROT_TEST_KEY),
    );
    store
        .save_to_file(&audit_path)
        .expect("39.5d: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.5d: rotation must succeed");
    let mut live =
        KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY).expect("39.5d: live load");
    assert_eq!(
        crate::kill_switch::last_kill_switch_state(&live).expect("39.5d: state derivable"),
        Some((7, true)),
        "39.5d: the pivot that was made carries the state for the one that reloads"
    );
    let mut ev = test_event(EventKind::KillSwitchReleased, "ph");
    ev.detail = "ks_seq=9";
    live.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        crate::kill_switch::last_kill_switch_state(&live).expect("39.5d: state derivable"),
        Some((9, false)),
        "39.5d: a live event after the rotation wins"
    );
}

/// 39.5c: the next pivot takes over what the one in the ARCHIVED file says: its value stays if no
/// kill switch event follows it, otherwise the event wins. A pivot without the segment is refused
/// (`rotation_refuses_a_pivot_that_lacks_a_segment`).
#[test]
fn rotate_pivot_ks_active_cascades_through_generations() {
    const PIVOT: &str = "archive=a.json;records=3;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=none";
    for (events, want) in [
        (
            vec![("AUDIT_ROTATION_PIVOT", PIVOT)],
            ";ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true;ks_reset=none",
        ),
        (
            vec![
                ("AUDIT_ROTATION_PIVOT", PIVOT),
                ("KILL_SWITCH_RELEASED", "ks_seq=9"),
            ],
            ";ks_seq=9;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=false;ks_reset=none",
        ),
    ] {
        let dir = crate::test_support::tempdir().expect("39.5c: tempdir");
        let audit_path = dir.path().join("audit.json");
        let mut store = build_rotation_store(&events, 2, Some(ROT_TEST_KEY));
        store.save_to_file(&audit_path).expect("39.5c: fixture save");
        rotate_via_scan(
            &audit_path,
            &dir.path().join("audit-archive"),
            &ROT_TEST_KEY,
        )
        .expect("39.5c: rotation must succeed");
        let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
            .expect("39.5c: live load");
        let detail = &live.records()[0].detail;
        assert!(
            detail.ends_with(want),
            "39.5c: events {events:?}: detail {detail:?} must end with {want:?}"
        );
    }
}

/// 39.5e: the pivot carries the open proof of a reset (`ks_reset`): `true` if the kill switch was
/// on before the reset, `none` without a reset or with a kill switch event after it. Everything
/// else is `unknown`: that it was off before, since an old genuine file says the same as a current
/// one; a `detail` without the prefix; a foreign label, which must not make the next pivot
/// unreadable; and every reset under the second name, which the gateway reads but never writes.
#[test]
fn rotate_pivot_ks_reset_follows_the_chain() {
    const RESET: &str = "KILL_SWITCH_RESET_ON_AUDIT_RESET";
    const OPEN: &str = "ks_active_before=true;ks_seq_before=1;archive_readonly=ok;x: y";
    for (events, want) in [
        (
            vec![(RESET, OPEN)],
            ";policy_hash=none;ks_active=none;ks_reset=true",
        ),
        (
            vec![(RESET, OPEN), ("KILL_SWITCH_TRIGGERED", "ks_seq=1")],
            ";policy_hash=none;ks_active=true;ks_reset=none",
        ),
        (
            vec![(
                RESET,
                "ks_active_before=false;ks_seq_before=4;archive_readonly=ok;x: y",
            )],
            ";policy_hash=none;ks_active=none;ks_reset=unknown",
        ),
        (vec![], ";policy_hash=none;ks_active=none;ks_reset=none"),
        (
            vec![(RESET, "audit archived: /x")],
            ";policy_hash=none;ks_active=none;ks_reset=unknown",
        ),
        (
            vec![(RESET, "ks_active_before=weird;rest")],
            ";policy_hash=none;ks_active=none;ks_reset=unknown",
        ),
        (
            vec![(
                "KILL_SWITCH_RESET_ON_MIGRATION",
                "ks_active_before=false;ks_seq_before=none;archive_readonly=ok;x: y",
            )],
            ";policy_hash=none;ks_active=none;ks_reset=unknown",
        ),
    ] {
        let dir = crate::test_support::tempdir().expect("39.5e: tempdir");
        let audit_path = dir.path().join("audit.json");
        let mut store = build_rotation_store(&events, 2, Some(ROT_TEST_KEY));
        store
            .save_to_file(&audit_path)
            .expect("39.5e: fixture save");
        rotate_via_scan(
            &audit_path,
            &dir.path().join("audit-archive"),
            &ROT_TEST_KEY,
        )
        .expect("39.5e: rotation must succeed");
        let live =
            AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("39.5e: live load");
        let detail = &live.records()[0].detail;
        assert!(
            detail.ends_with(want),
            "39.5e: events {events:?}: detail {detail:?} must end with {want:?}"
        );
    }
}

/// 39.5f: the proof of a reset across generations: the value of a pivot stays if nothing follows
/// it, a kill switch event closes it, and a reset opens it again.
#[test]
fn rotate_pivot_ks_reset_cascades_through_generations() {
    const PIVOT_OPEN: &str = "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=true";
    const PIVOT_CLEAR: &str = "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none";
    for (events, want) in [
        (
            vec![("AUDIT_ROTATION_PIVOT", PIVOT_OPEN)],
            ";policy_hash=none;ks_active=none;ks_reset=true",
        ),
        (
            vec![
                ("AUDIT_ROTATION_PIVOT", PIVOT_OPEN),
                ("KILL_SWITCH_RELEASED", "ks_seq=9"),
            ],
            ";ks_seq=9;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=false;ks_reset=none",
        ),
        (
            vec![
                ("AUDIT_ROTATION_PIVOT", PIVOT_CLEAR),
                (
                    "KILL_SWITCH_RESET_ON_AUDIT_RESET",
                    "ks_active_before=true;ks_seq_before=1;archive_readonly=ok;x: y",
                ),
            ],
            ";policy_hash=none;ks_active=none;ks_reset=true",
        ),
    ] {
        let dir = crate::test_support::tempdir().expect("39.5f: tempdir");
        let audit_path = dir.path().join("audit.json");
        let mut store = build_rotation_store(&events, 2, Some(ROT_TEST_KEY));
        store.save_to_file(&audit_path).expect("39.5f: fixture save");
        rotate_via_scan(
            &audit_path,
            &dir.path().join("audit-archive"),
            &ROT_TEST_KEY,
        )
        .expect("39.5f: rotation must succeed");
        let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY))
            .expect("39.5f: live load");
        let detail = &live.records()[0].detail;
        assert!(
            detail.ends_with(want),
            "39.5f: events {events:?}: detail {detail:?} must end with {want:?}"
        );
    }
}

/// A pivot that lacks one of the segments `policy_hash`, `ks_active` and `ks_reset` violates the
/// format: the rotation fails and says so instead of guessing a state, also with `ks_seq=0`. The
/// live file stays byte for byte, and there is no archive.
#[test]
fn rotation_refuses_a_pivot_that_lacks_a_segment() {
    for detail in [
        "archive=a.json;records=3;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none",
        "archive=a.json;records=3;prev=ff;ks_seq=0;ss_counter=none;run_active=false;started_seq=none",
        "archive=a.json;records=3;prev=ff;ks_seq=7;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=true",
    ] {
        let dir = crate::test_support::tempdir().expect("segment: tempdir");
        let audit_path = dir.path().join("audit.json");
        let archive_dir = dir.path().join("audit-archive");
        let mut store =
            build_rotation_store(&[("AUDIT_ROTATION_PIVOT", detail)], 2, Some(ROT_TEST_KEY));
        store
            .save_to_file(&audit_path)
            .expect("segment: fixture save");
        let live_before = std::fs::read(&audit_path).expect("segment: read live before");

        let err = rotate_via_scan(&audit_path, &archive_dir, &ROT_TEST_KEY)
            .expect_err("a pivot without a segment must not rotate");
        assert_eq!(
            err.to_string(),
            format!(
                "I/O error: rotation pivot record has malformed anchor snapshot in detail: {detail:?}"
            )
        );
        assert_eq!(
            std::fs::read(&audit_path).expect("segment: read live after"),
            live_before,
            "{detail}: the live chain stays byte-identical"
        );
        assert!(!archive_dir.exists(), "{detail}: no archive dir is created");
    }
}

/// 39.5g: in the pivot that the rotation writes, `unresolved_ks_reset` finds the open proof of a
/// reset; a kill switch event after the rotation closes it.
#[test]
fn rotate_preserves_ks_reset_for_the_gate() {
    let dir = crate::test_support::tempdir().expect("39.5g: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[(
            "KILL_SWITCH_RESET_ON_AUDIT_RESET",
            "ks_active_before=true;ks_seq_before=1;archive_readonly=ok;x: y",
        )],
        2,
        Some(ROT_TEST_KEY),
    );
    store
        .save_to_file(&audit_path)
        .expect("39.5g: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.5g: rotation must succeed");
    let mut live =
        KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY).expect("39.5g: live load");
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&live),
        Some(crate::audit::OpenReset::WasActive),
        "39.5g: the pivot that was made carries the open evidence"
    );
    let mut ev = test_event(EventKind::KillSwitchTriggered, "ph");
    ev.detail = "ks_seq=1";
    live.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        crate::kill_switch::unresolved_ks_reset(&live),
        None,
        "39.5g: a deliberate event after the rotation resolves it"
    );
}

/// 39.6: the counter by which an old secret store put back is found (`SECRET_STORE_SPEC` §5.6)
/// survives the rotation; a higher one behind the pivot counts.
#[test]
fn rotate_preserves_secret_counter() {
    let dir = crate::test_support::tempdir().expect("39.6: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("SECRET_STORE_WRITE", "ss_counter:5")],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("39.6: fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("39.6: rotation must succeed");

    let mut live =
        AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("39.6: live load");
    assert_eq!(
        live.last_secret_store_counter(),
        Ok(Some(5)),
        "39.6: ss_counter of the snapshot survives the rotation (NOT None)"
    );

    let mut ev = test_event(EventKind::SecretStoreDelete, "ph");
    ev.detail = "ss_counter:8";
    live.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        live.last_secret_store_counter(),
        Ok(Some(8)),
        "39.6: a higher live counter after the rotation applies"
    );
}

/// The attestation by the operator after a reset of the chain (`SECRET_STORE_REANCHORED`) is an
/// anchor of the secret store like a write, a delete and a closed gap: its counter is read, an
/// unusable `detail` is an error and not "no anchor", and the pivot carries the value into the next
/// file.
#[test]
fn reanchored_record_is_an_anchor_for_the_counter_and_the_pivot() {
    let mut chain = AuditStore::new();
    let mut ev = test_event(EventKind::SecretStoreReanchored, "");
    ev.detail = "ss_counter:5";
    chain.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        chain.last_secret_store_counter(),
        Ok(Some(5)),
        "the record is an anchor"
    );

    let mut bad = AuditStore::new();
    let mut ev = test_event(EventKind::SecretStoreReanchored, "");
    ev.detail = "ss_counter:notanumber";
    bad.append(&ev).expect("test: unexpected audit error");
    assert!(
        bad.last_secret_store_counter().is_err(),
        "an unusable detail is an error, not None"
    );

    let dir = crate::test_support::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("SECRET_STORE_REANCHORED", "ss_counter:5")],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("rotation must succeed");
    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("live load");
    assert_eq!(
        live.last_secret_store_counter(),
        Ok(Some(5)),
        "the pivot carries the attested counter"
    );
}

/// The anchor of the secret store is the highest counter of the records that carry one, whatever
/// their order in the chain.
/// Fixture trap: the last order arises if an own record is saved late, behind foreign ones: first
/// the gap and the write of the other writer, then the own, lower counter.
#[test]
fn the_store_anchor_is_the_highest_counter_in_any_order() {
    let orders: [&[(&str, &str)]; 4] = [
        &[
            ("SECRET_STORE_WRITE", "ss_counter:2"),
            ("SECRET_STORE_WRITE", "ss_counter:3"),
        ],
        &[
            ("SECRET_STORE_WRITE", "ss_counter:3"),
            ("SECRET_STORE_WRITE", "ss_counter:2"),
        ],
        &[
            ("SECRET_STORE_WRITE", "ss_counter:3"),
            ("SECRET_STORE_DELETE", "ss_counter:3"),
        ],
        &[
            ("SECRET_STORE_RECOVERY_GAP", "ss_counter:2"),
            ("SECRET_STORE_WRITE", "ss_counter:3"),
            ("SECRET_STORE_WRITE", "ss_counter:2"),
        ],
    ];
    for events in orders {
        let chain = build_rotation_store(events, 0, None);
        assert_eq!(
            chain.last_secret_store_counter(),
            Ok(Some(3)),
            "the anchor is the highest counter of {events:?}"
        );
    }
}

/// A record that carries this anchor but cannot be read is an error, even if a younger one can be
/// read: without it the highest counter is unknown.
#[test]
fn an_unreadable_store_anchor_behind_a_readable_one_is_an_error() {
    let chain = build_rotation_store(
        &[
            ("SECRET_STORE_WRITE", "ss_counter:x"),
            ("SECRET_STORE_WRITE", "ss_counter:5"),
        ],
        0,
        None,
    );
    let result = chain.last_secret_store_counter();
    assert_eq!(
        result,
        Err(AuditError::IoError(
            "secret-store audit record has unparseable ss_counter: \"ss_counter:x\": invalid digit \
             found in string"
                .to_string()
        ))
    );
}

/// A counter behind the pivot that is lower than the one in it does not lower the anchor: the pivot
/// carries the highest counter of the generations before.
#[test]
fn a_live_counter_below_the_pivot_keeps_the_store_anchor() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[("SECRET_STORE_WRITE", "ss_counter:7")],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("rotation must succeed");
    let mut live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("live load");
    assert_eq!(
        live.last_secret_store_counter(),
        Ok(Some(7)),
        "fixture: the pivot carries counter 7"
    );

    let mut ev = test_event(EventKind::SecretStoreWrite, "ph");
    ev.detail = "ss_counter:6";
    live.append(&ev).expect("test: unexpected audit error");
    assert_eq!(
        live.last_secret_store_counter(),
        Ok(Some(7)),
        "a live counter below the pivot keeps the anchor"
    );
}

/// The pivot carries the highest counter of the secret store in the archived file, not the
/// youngest.
#[test]
fn the_pivot_carries_the_highest_store_counter_of_its_generation() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut store = build_rotation_store(
        &[
            ("SECRET_STORE_WRITE", "ss_counter:3"),
            ("SECRET_STORE_WRITE", "ss_counter:2"),
        ],
        2,
        Some(ROT_TEST_KEY),
    );
    store.save_to_file(&audit_path).expect("fixture save");
    rotate_via_scan(
        &audit_path,
        &dir.path().join("audit-archive"),
        &ROT_TEST_KEY,
    )
    .expect("rotation must succeed");

    let live = AuditStore::load_from_file(&audit_path, Some(&ROT_TEST_KEY)).expect("live load");
    let pivot = live
        .records()
        .first()
        .expect("fixture: the live file is not empty");
    assert_eq!(
        pivot.event_kind,
        EventKind::AuditRotationPivot.as_str(),
        "fixture: the live file starts with the pivot"
    );
    assert_eq!(
        rotation::parse_pivot_anchors(&pivot.detail).map(|anchors| anchors.ss_counter),
        Some(Some(3)),
        "the pivot carries the highest counter: {}",
        pivot.detail
    );
    assert_eq!(live.last_secret_store_counter(), Ok(Some(3)));
}

/// If a process saves its record of the secret store only after another writer has saved a gap and
/// a write, it stands behind them; the anchor stays the highest counter.
/// Fixture trap: the own record is in memory and not saved yet, as `merge_and_save` leaves it after
/// `SaveError::Unwritten`.
#[test]
fn a_late_own_store_record_behind_foreign_ones_keeps_the_highest_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    let key = [42u8; 32];
    let anchor_event = |kind: EventKind, detail: &'static str| {
        let mut ev = test_event(kind, "ph");
        ev.detail = detail;
        ev
    };

    let mut own = AuditStore::new();
    own.set_hmac_key(key);
    own.append(&anchor_event(EventKind::SecretStoreWrite, "ss_counter:1"))
        .expect("test: unexpected audit error");
    own.save_to_file(&path).unwrap();
    own.append(&anchor_event(EventKind::SecretStoreWrite, "ss_counter:2"))
        .expect("test: unexpected audit error");

    let mut other = AuditStore::load_from_file(&path, Some(&key)).unwrap();
    other
        .append(&anchor_event(
            EventKind::SecretStoreRecoveryGap,
            "ss_counter:2",
        ))
        .expect("test: unexpected audit error");
    other
        .append(&anchor_event(EventKind::SecretStoreWrite, "ss_counter:3"))
        .expect("test: unexpected audit error");
    other.save_to_file(&path).unwrap();

    own.merge_and_save(&path).unwrap();
    let anchors: Vec<(&str, &str)> = own
        .records()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(
        anchors,
        [
            ("SECRET_STORE_WRITE", "ss_counter:1"),
            ("SECRET_STORE_RECOVERY_GAP", "ss_counter:2"),
            ("SECRET_STORE_WRITE", "ss_counter:3"),
            ("SECRET_STORE_WRITE", "ss_counter:2"),
        ],
        "fixture: the own record stands behind the foreign ones"
    );
    assert_eq!(own.last_secret_store_counter(), Ok(Some(3)));
}

/// 39.7: the crash state survives the rotation (I-14):
/// (a) a run that has ended gives no suspicion of a crash;
/// (b) an OPEN run stays open, although its start is now in the archive;
/// (c) a stop behind the pivot ends it.
#[test]
fn rotate_preserves_crash_pending() {
    // (a) Started and stopped before the rotation.
    let dir_a = crate::test_support::tempdir().expect("39.7a: tempdir");
    let path_a = dir_a.path().join("audit.json");
    let mut closed = build_rotation_store(
        &[("GATEWAY_STARTED", ""), ("GATEWAY_STOPPED", "")],
        1,
        Some(ROT_TEST_KEY),
    );
    closed.save_to_file(&path_a).expect("39.7a: fixture save");
    rotate_via_scan(&path_a, &dir_a.path().join("audit-archive"), &ROT_TEST_KEY)
        .expect("39.7a: rotation must succeed");
    let live_a =
        AuditStore::load_from_file(&path_a, Some(&ROT_TEST_KEY)).expect("39.7a: live load");
    assert_eq!(
        live_a
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "39.7a: a closed run is rotated → no suspicion of a crash"
    );

    // (b) Started and not stopped: the answer is the number of the start in the archive.
    let dir_b = crate::test_support::tempdir().expect("39.7b: tempdir");
    let path_b = dir_b.path().join("audit.json");
    let mut open = build_rotation_store(&[("GATEWAY_STARTED", "")], 1, Some(ROT_TEST_KEY));
    let started_seq = open
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .map(|r| r.seq)
        .expect("39.7b: the fixture carries STARTED");
    open.save_to_file(&path_b).expect("39.7b: fixture save");
    rotate_via_scan(&path_b, &dir_b.path().join("audit-archive"), &ROT_TEST_KEY)
        .expect("39.7b: rotation must succeed");
    let mut live_b =
        AuditStore::load_from_file(&path_b, Some(&ROT_TEST_KEY)).expect("39.7b: live load");
    assert_eq!(
        live_b
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        Some(started_seq),
        "39.7b: an open run is rotated into the archive → the crash stays recognizable (run_active \
         of the pivot)"
    );

    // (c) A stop behind the pivot.
    live_b
        .append(&test_event(EventKind::GatewayStopped, ""))
        .expect("test: unexpected audit error");
    assert_eq!(
        live_b
            .unfinished_run()
            .expect("crash query on well-formed chain"),
        None,
        "39.7c: live STOPPED after the rotation → ended cleanly, no suspicion"
    );
}

/// A pivot with a BROKEN `detail` as record 0, behind genesis and signed with the key; a writer
/// without the key does not get this far, since loading fails (`HmacPresenceMismatch`). The readers
/// of the kill switch, of the secret store and of the crash state all give an error: no panic and
/// no guessed value.
#[test]
fn pivot_malformed_detail_anchor_behavior() {
    let mut ev = test_event(EventKind::AuditRotationPivot, "ph");
    ev.detail = "garbage-not-key-value";
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain.append(&ev).expect("malformed: append");
    let dir = crate::test_support::tempdir().expect("malformed: tempdir");
    let audit_path = dir.path().join("audit.json");
    chain.save_to_file(&audit_path).expect("malformed: save");

    let live = KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY)
        .expect("malformed: keyed load must pass (C1 genesis accept)");
    assert!(
        crate::kill_switch::last_kill_switch_seq(&live).is_err(),
        "malformed: the ks anchor gives a fail-closed Err (never guesses)"
    );
    assert!(
        live.last_secret_store_counter().is_err(),
        "malformed: the ss anchor gives a fail-closed Err (§6.2 point 4), not None"
    );
    assert!(
        live.unfinished_run().is_err(),
        "malformed: the crash anchor gives a fail-closed Err, no silent result"
    );
}

/// The numbers of the kill switch and of the secret store are read alone and with the writer of the
/// record behind them. Every other rest behind a number is an error, as before: such a detail is not
/// one that the gateway writes, and an anchor is never guessed.
#[test]
fn a_number_is_read_with_its_writer_behind_it_and_with_no_other_rest() {
    let writer = "uid:1000;pid:7;program:gateway;parents:bash,claude,...";
    let with = |detail: &str, kind: EventKind| {
        let mut chain = KeyedChain::new(&ROT_TEST_KEY);
        chain
            .append_text_for_test(kind.as_str(), detail)
            .expect("fixture: a record");
        chain
    };
    let switch =
        |detail: &str, kind| crate::kill_switch::last_kill_switch_state(&with(detail, kind));
    let store = |detail: &str, kind| with(detail, kind).last_secret_store_counter();
    for (kind, active) in [
        (EventKind::KillSwitchTriggered, true),
        (EventKind::KillSwitchReleased, false),
    ] {
        for detail in ["ks_seq=5".to_string(), format!("ks_seq=5;{writer}")] {
            assert_eq!(
                switch(&detail, kind).ok(),
                Some(Some((5, active))),
                "{detail}"
            );
        }
    }
    for kind in [
        EventKind::SecretStoreWrite,
        EventKind::SecretStoreDelete,
        EventKind::SecretStoreRecoveryGap,
        EventKind::SecretStoreReanchored,
    ] {
        for detail in ["ss_counter:5".to_string(), format!("ss_counter:5;{writer}")] {
            assert_eq!(store(&detail, kind), Ok(Some(5)), "{detail}");
        }
    }
    for rest in [
        ";", "; ", ";x", ";uid", ";uid=1", ";pid:7", " ", ",", ";;uid:1", "x;uid:1", ";6",
    ] {
        let detail = format!("ks_seq=5{rest}");
        assert!(
            switch(&detail, EventKind::KillSwitchReleased).is_err(),
            "{detail:?}"
        );
        let detail = format!("ss_counter:5{rest}");
        assert!(
            store(&detail, EventKind::SecretStoreWrite).is_err(),
            "{detail:?}"
        );
    }
    for number in ["", "-1", "5.0", "18446744073709551616"] {
        let detail = format!("ks_seq={number};{writer}");
        assert!(
            switch(&detail, EventKind::KillSwitchTriggered).is_err(),
            "{detail:?}"
        );
        let detail = format!("ss_counter:{number};{writer}");
        assert!(
            store(&detail, EventKind::SecretStoreDelete).is_err(),
            "{detail:?}"
        );
    }
}

/// Each record that the chain of a command appends names the command: behind the number of every kind
/// with which its detail has to begin, so that the readers still find it, and in front of every other
/// detail, also an empty one. The chain of the gateway changes no detail.
#[test]
fn the_chain_of_a_command_names_it_in_each_record_and_keeps_the_numbers_readable() {
    let writer = crate::caller::Writer::of_this_process();
    let mut command = KeyedChain::new(&ROT_TEST_KEY).of_this_command();
    let mut gateway = KeyedChain::new(&ROT_TEST_KEY);
    let mut booked = |kind: EventKind, detail: &'static str| {
        let mut event = test_event(kind, "ph");
        event.detail = detail;
        for chain in [&mut command, &mut gateway] {
            chain.append(&event).expect("a record");
        }
        let last = |chain: &KeyedChain| chain.records().last().map(|r| r.detail.clone());
        assert_eq!(last(&gateway).as_deref(), Some(detail), "{}", kind.as_str());
        let switch = crate::kill_switch::last_kill_switch_state(&command).ok();
        let store = command.last_secret_store_counter();
        (last(&command).expect("a record"), switch, store)
    };
    for (kind, detail, state) in [
        (EventKind::KillSwitchTriggered, "ks_seq=1", (1, true)),
        (EventKind::KillSwitchReleased, "ks_seq=2", (2, false)),
    ] {
        let (written, switch, _) = booked(kind, detail);
        assert_eq!(written, writer.behind(detail));
        assert_eq!(switch, Some(Some(state)), "{written}");
    }
    for (kind, detail, counter) in [
        (EventKind::SecretStoreWrite, "ss_counter:1", 1),
        (EventKind::SecretStoreDelete, "ss_counter:2", 2),
        (EventKind::SecretStoreRecoveryGap, "ss_counter:3", 3),
        (EventKind::SecretStoreReanchored, "ss_counter:4", 4),
    ] {
        let (written, _, store) = booked(kind, detail);
        assert_eq!(written, writer.behind(detail));
        assert_eq!(store, Ok(Some(counter)), "{written}");
    }
    for (kind, detail) in [
        (
            EventKind::PolicyUpdated,
            "tunnel_allowed=tunnel_a.example:443",
        ),
        (EventKind::ProviderRollback, "stage;program:git;text"),
        (EventKind::SecretStoreFailed, "io: x"),
        (EventKind::PassphraseChanged, ""),
    ] {
        assert_eq!(booked(kind, detail).0, writer.in_front_of(detail));
    }
}

/// At a full chain a command can still book what is exempt from the cap, above all the kill switch,
/// although its records are longer than those of the gateway; what is not exempt is refused as
/// before.
#[test]
fn at_a_full_chain_a_command_can_still_book_what_is_exempt() {
    let mut chain = KeyedChain::new(&ROT_TEST_KEY).of_this_command();
    chain.set_total_bytes_for_test(AUDIT_NORMAL_CAP_BYTES);
    for (kind, detail) in [
        (EventKind::KillSwitchArmed, ""),
        (EventKind::KillSwitchTriggered, "ks_seq=1"),
        (EventKind::KillSwitchReleased, "ks_seq=2"),
        (EventKind::PolicyUpdated, "door_closed"),
        (EventKind::PolicyActivated, "x"),
        (EventKind::PassphraseChanged, ""),
    ] {
        let mut event = test_event(kind, "ph");
        event.detail = detail;
        assert_eq!(chain.append(&event), Ok(()), "{}", kind.as_str());
    }
    let before = chain.len();
    let mut event = test_event(EventKind::SecretStoreWrite, "ph");
    event.detail = "ss_counter:1";
    assert_eq!(chain.append(&event), Err(AuditError::RuntimeCapReached));
    assert_eq!(chain.len(), before);
}

/// The records of a buffer name the command as well once its chain takes them in; in the chain of
/// the gateway they stay as they are. The buffer itself knows nobody.
#[test]
fn a_command_names_itself_in_the_records_of_a_buffer_too() {
    let buffer = || {
        let mut buffer = RequestBuffer::new();
        for (kind, detail) in [
            (EventKind::NetEgressDeny, "connect failed"),
            (EventKind::SecretStoreWrite, "ss_counter:7"),
        ] {
            let mut event = test_event(kind, "ph");
            event.detail = detail;
            buffer.push(&event);
        }
        buffer
    };
    let details = |mut chain: KeyedChain| -> Vec<String> {
        chain.append_buffer(buffer()).expect("the buffer");
        chain.records().iter().map(|r| r.detail.clone()).collect()
    };
    let writer = crate::caller::Writer::of_this_process();
    let command = KeyedChain::new(&ROT_TEST_KEY).of_this_command();
    assert_eq!(
        details(command),
        [
            writer.in_front_of("connect failed"),
            writer.behind("ss_counter:7")
        ]
    );
    let gateway = KeyedChain::new(&ROT_TEST_KEY);
    assert_eq!(details(gateway), ["connect failed", "ss_counter:7"]);
}
