//! Discarding behind a mark: exactly the unsaved records go, saved ones stay, the counter is back
//! where it was at the mark, and a warning step that these records had crossed is armed again: at
//! the threshold itself, but not one byte above it.
//! Included via `#[path]` in `audit_tests.rs` (`mod discard_unsaved`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

/// Exactly the unsaved records behind the mark go: the unsaved one BEFORE it stays, `total_bytes`
/// is back where it was at the mark, and the chain goes on without a gap. Without a record behind
/// the mark nothing changes.
#[test]
fn discard_drops_exactly_the_unsaved_records_behind_the_mark() {
    let dir = crate::test_support::tempdir().expect("discard: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.save_to_file(&path).expect("discard: save");
    store
        .append(&test_event(EventKind::PolicyAllow, "h0"))
        .expect("discard: append before the mark");

    let idle = store.mark();
    let before_idle = (record_hashes(&store), store.total_bytes);
    store.discard_unsaved_from(idle);
    assert_eq!(
        (record_hashes(&store), store.total_bytes),
        before_idle,
        "nothing behind the mark, nothing dropped"
    );

    let kept = record_hashes(&store);
    let bytes_at_mark = store.total_bytes;
    let mark = store.mark();
    store
        .append(&test_event(EventKind::GatewayStarted, "h0"))
        .expect("discard: append behind the mark");
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: append behind the mark");
    assert!(
        store.total_bytes > bytes_at_mark,
        "fixture: the pushes count their bytes"
    );

    store.discard_unsaved_from(mark);

    assert_eq!(
        record_hashes(&store),
        kept,
        "exactly the records behind the mark"
    );
    assert_eq!(
        store.total_bytes, bytes_at_mark,
        "the counter drops by their bytes"
    );
    let last_seq = store.records().last().expect("records remain").seq;
    store
        .append(&test_event(EventKind::GatewayStarted, "h0"))
        .expect("discard: append after the discard");
    assert_eq!(
        store.records().last().expect("the new record").seq,
        last_seq + 1,
        "the chain goes on behind the kept records"
    );
    store.verify_chain().expect("the chain stays intact");
}

/// A record behind the mark that is already saved stays: only unsaved ones go, and memory and disk
/// agree afterwards.
#[test]
fn discard_keeps_records_saved_behind_the_mark() {
    let dir = crate::test_support::tempdir().expect("discard: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.save_to_file(&path).expect("discard: save");
    let mark = store.mark();
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: append behind the mark");
    store
        .save_to_file(&path)
        .expect("discard: save behind the mark");
    let saved = record_hashes(&store);
    let bytes_saved = store.total_bytes;
    store
        .append(&test_event(EventKind::PolicyAllow, "h1"))
        .expect("discard: append unsaved");

    store.discard_unsaved_from(mark);

    assert_eq!(
        record_hashes(&store),
        saved,
        "the saved record behind the mark stays"
    );
    assert_eq!(store.total_bytes, bytes_saved);
    let disk = AuditStore::load_from_file(&path, None).expect("discard: reload");
    assert_eq!(
        record_hashes(&disk),
        record_hashes(&store),
        "memory and disk agree"
    );
}

/// If the discarded records crossed a warning step, it is armed again: its warning record goes
/// with them, and the next crossing warns again. Boundary: exactly AT the threshold it is armed
/// again (a warning takes more than the threshold).
#[test]
fn discard_rearms_the_80_stage_its_records_crossed() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.total_bytes = AUDIT_WARN_80_BYTES;
    let mark = store.mark();
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: crossing push");
    assert!(store.warned_80, "fixture: the push crosses the 80 % stage");
    assert_eq!(
        store.records().last().expect("records").event_kind,
        "AUDIT_CAP_WARN",
        "fixture: the stage books its warning"
    );

    store.discard_unsaved_from(mark);

    assert_eq!(
        store.total_bytes, AUDIT_WARN_80_BYTES,
        "back at the threshold"
    );
    assert!(!store.warned_80, "the stage is armed again");
    assert!(
        !store
            .records()
            .iter()
            .any(|r| r.event_kind == "AUDIT_CAP_WARN"),
        "its warning record is gone with the discarded records"
    );
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: crossing push again");
    assert!(
        store
            .records()
            .iter()
            .any(|r| r.event_kind == "AUDIT_CAP_WARN"),
        "the next crossing warns again"
    );
}

/// The 90 % step on its own: if the count ends above the 80 % threshold, the 80 % step stays done
/// and the 90 % step is armed again.
#[test]
fn discard_rearms_the_90_stage_and_keeps_the_80_stage_above_its_threshold() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.total_bytes = AUDIT_WARN_90_BYTES;
    store.warned_80 = true;
    let mark = store.mark();
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: crossing push");
    assert!(store.warned_90, "fixture: the push crosses the 90 % stage");

    store.discard_unsaved_from(mark);

    assert_eq!(store.total_bytes, AUDIT_WARN_90_BYTES);
    assert!(!store.warned_90, "the 90 % stage is armed again");
    assert!(store.warned_80, "above 80 % its stage stays handled");
}

/// Boundary of the 80 % step from above: if discarding ends ONE byte above the threshold, the step
/// stays done; only at the threshold itself is it armed again.
#[test]
fn discard_keeps_the_80_stage_handled_one_byte_above_its_threshold() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.total_bytes = AUDIT_WARN_80_BYTES + 1;
    store.warned_80 = true;
    let mark = store.mark();
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: push behind the mark");

    store.discard_unsaved_from(mark);

    assert_eq!(store.total_bytes, AUDIT_WARN_80_BYTES + 1);
    assert!(
        store.warned_80,
        "one byte above its threshold the 80 % stage stays handled"
    );
}

/// Boundary of the 90 % step from above, like the 80 % step.
#[test]
fn discard_keeps_the_90_stage_handled_one_byte_above_its_threshold() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append init");
    store.total_bytes = AUDIT_WARN_90_BYTES + 1;
    store.warned_80 = true;
    store.warned_90 = true;
    let mark = store.mark();
    store
        .append(&test_event(EventKind::PolicyActivated, "h1"))
        .expect("discard: push behind the mark");

    store.discard_unsaved_from(mark);

    assert_eq!(store.total_bytes, AUDIT_WARN_90_BYTES + 1);
    assert!(
        store.warned_90,
        "one byte above its threshold the 90 % stage stays handled"
    );
}

/// A mark at the empty chain discards everything unsaved; the chain then starts again at its
/// beginning.
#[test]
fn discard_behind_an_empty_mark_drops_every_unsaved_record() {
    let mut store = AuditStore::new();
    let mark = store.mark();
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append");
    store
        .append(&test_event(EventKind::PolicyActivated, "h0"))
        .expect("discard: append");

    store.discard_unsaved_from(mark);

    assert!(store.records().is_empty(), "every unsaved record is gone");
    assert_eq!(store.total_bytes, 0);
    store
        .append(&test_event(EventKind::GatewayInit, "h0"))
        .expect("discard: append after the discard");
    assert_eq!(
        store.records().first().expect("the first record").seq,
        0,
        "the chain starts again at its beginning"
    );
}
