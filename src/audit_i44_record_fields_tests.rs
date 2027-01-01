//! I-44 at the record: kind, action, decision and reason, the limit of 512 bytes, the records that
//! a merge takes over from a foreign file, and all 11 fields of class S in one record.
//! Included via `#[path]` in `audit_tests.rs` (`mod i44_record_fields`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── Kind, action, decision, reason: sanitized (`INVARIANTS` I-44, `AUDIT_HMAC_SPEC` §6 (9)-(12))
//
// The gateway writes these four itself as fixed words; other text gets in only with foreign records
// (`EventText`). That the chain verifies shows only that hash and record have the same text; what
// shows the sanitizing is the comparison of the field.

/// I-44: `event_kind` is sanitized, and a clean one stays as it is.
#[test]
fn i44_plus4_event_kind_sanitized_and_chain_valid() {
    let mut store = AuditStore::new();
    store
        .append_text("EVIL\x1b[31mKIND\x07", "ph")
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, "EVIL0x1b[31mKIND0x07");
    assert!(store.verify_chain().is_ok());
    store
        .append(&test_event(EventKind::PolicyDeny, "ph"))
        .expect("test: unexpected audit error");
    assert_eq!(store.records()[1].event_kind, "POLICY_DENY");
}

/// I-44: the same for `action`.
#[test]
fn i44_plus4_action_sanitized_and_chain_valid() {
    let mut store = AuditStore::new();
    let mut ev = test_event(EventKind::PolicyDeny, "ph");
    ev.action = "ai.req\x1buest";
    store.append(&ev).expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.action, "ai.req0x1buest");
    assert!(store.verify_chain().is_ok());
    let mut ok = test_event(EventKind::PolicyDeny, "ph");
    ok.action = "ai.request";
    store.append(&ok).expect("test: unexpected audit error");
    assert_eq!(store.records()[1].action, "ai.request");
}

/// I-44: the same for `decision`.
#[test]
fn i44_plus4_decision_sanitized_and_chain_valid() {
    let mut store = AuditStore::new();
    let mut ev = text_event("POLICY_DENY", "ph");
    ev.decision = "deny\x07";
    store
        .append_external_record(&ev, now_rfc3339(), std::process::id())
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.decision, "deny0x07");
    assert!(store.verify_chain().is_ok());
    let mut ok = test_event(EventKind::PolicyDeny, "ph");
    ok.decision = AuditDecision::Deny;
    store.append(&ok).expect("test: unexpected audit error");
    assert_eq!(store.records()[1].decision, "deny");
}

/// I-44: the same for `reason_code`.
#[test]
fn i44_plus4_reason_code_sanitized_and_chain_valid() {
    let mut store = AuditStore::new();
    let mut ev = text_event("POLICY_DENY", "ph");
    ev.reason_code = "NO\x00CAP";
    store
        .append_external_record(&ev, now_rfc3339(), std::process::id())
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.reason_code, "NO0x00CAP");
    assert!(store.verify_chain().is_ok());
    let mut ok = test_event(EventKind::PolicyDeny, "ph");
    ok.reason_code = AuditReason::NoMatchingCapability;
    store.append(&ok).expect("test: unexpected audit error");
    assert_eq!(store.records()[1].reason_code, "NO_MATCHING_CAPABILITY");
}

/// I-44: `event_kind` has the limit of 512 bytes: of 513 printable ones 512 stay, with "..."
/// behind.
#[test]
fn i44_plus4_event_kind_cap_bva_513() {
    let long = "A".repeat(513);
    let mut store = AuditStore::new();
    store
        .append_text(&long, "ph")
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, format!("{}...", "A".repeat(512)));
    assert!(store.verify_chain().is_ok());
}

/// I-44: the four fields of a foreign record are sanitized when it is appended (`EventText::from`,
/// then `push_record`). A real merge does so in `i44_plus4_merge_path_raw_disk_is_sanitized`.
/// LIMIT: only records that a merge takes over come this way; what `load_from_file` loads does NOT
/// go through `push_record` (I-44 (ii), (iii)).
#[test]
fn i44_plus4_from_record_path_sanitizes_all_four() {
    let raw = AuditRecord {
        seq: 7,
        ts: "2026-01-01T00:00:00Z".into(),
        event_kind: "K\x1bX".into(),
        policy_hash: "ph".into(),
        subject_id: "s".into(),
        process_pid: 1,
        action: "a\x07b".into(),
        decision: "d\x1b".into(),
        reason_code: "R\x00C".into(),
        detail: String::new(),
        resource_ref: String::new(),
        provider: String::new(),
        provider_model_id: String::new(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: "x".into(),
        record_hash: "y".into(),
        record_hmac: String::new(),
        hmac_present: false,
        tls_info: None,
    };
    let mut store = AuditStore::new();
    store
        .append_external_record(&EventText::from(&raw), now_rfc3339(), std::process::id())
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, "K0x1bX");
    assert_eq!(r.action, "a0x07b");
    assert_eq!(r.decision, "d0x1b");
    assert_eq!(r.reason_code, "R0x00C");
    assert!(store.verify_chain().is_ok());
}

/// I-44: a file has RAW control bytes and a chain that is valid OVER THEM, as malware with the same
/// UID can write it (THREAT_MODEL §0). After `merge_and_save` neither the memory nor the new file
/// has one of them. Fixture trap: the chain made by hand must be hashed with
/// `hmac_present = false`, since the verification takes this value from the presence of the key and
/// not from the record.
#[test]
fn i44_plus4_merge_path_raw_disk_is_sanitized() {
    let dir = crate::test_support::tempdir().expect("test: tempdir");
    let path = dir.path().join("audit.json");

    let raw_ev = EventText {
        event_kind: "K\x1bX",
        policy_hash: "ph",
        subject_id: "s",
        action: "a\x07b",
        decision: "d\x1b",
        reason_code: "R\x00C",
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    };
    let ts1 = "2026-01-01T00:00:00Z";
    let h1 = compute_record_hash(1, ts1, &raw_ev, 1, &genesis_prev_hash(), false);
    let r1 = AuditRecord {
        seq: 1,
        ts: ts1.into(),
        event_kind: "K\x1bX".into(),
        policy_hash: "ph".into(),
        subject_id: "s".into(),
        process_pid: 1,
        action: "a\x07b".into(),
        decision: "d\x1b".into(),
        reason_code: "R\x00C".into(),
        detail: String::new(),
        resource_ref: String::new(),
        provider: String::new(),
        provider_model_id: String::new(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: genesis_prev_hash(),
        record_hash: h1.clone(),
        record_hmac: String::new(),
        hmac_present: false,
        tls_info: None,
    };
    let ok_ev = EventText {
        event_kind: "OK_KIND",
        ..raw_ev
    };
    let ts2 = "2026-01-01T00:00:01Z";
    let h2 = compute_record_hash(2, ts2, &ok_ev, 1, &h1, false);
    let r2 = AuditRecord {
        seq: 2,
        ts: ts2.into(),
        event_kind: "OK_KIND".into(),
        prev_hash: h1,
        record_hash: h2,
        ..r1.clone()
    };
    let jsonl = serialize_records_jsonl(&[r1, r2]).expect("test: serialize");
    std::fs::write(&path, jsonl).expect("test: write");
    let before = std::fs::read_to_string(&path).expect("test: read");
    assert!(
        before.contains("\\u001b"),
        "fixture must carry the raw (JSON-escaped) control byte"
    );

    let mut store = AuditStore::new();
    store.merge_and_save(&path).expect("test: merge_and_save");
    assert_eq!(store.records().len(), 2);
    let m = &store.records()[0];
    assert_eq!(m.event_kind, "K0x1bX");
    assert_eq!(m.action, "a0x07b");
    assert_eq!(m.decision, "d0x1b");
    assert_eq!(m.reason_code, "R0x00C");
    assert_eq!(store.records()[1].event_kind, "OK_KIND");
    assert!(store.verify_chain().is_ok());

    let after = std::fs::read_to_string(&path).expect("test: read");
    assert!(after.contains("\"event_kind\":\"K0x1bX\""));
    assert!(!after.contains("\\u001b"));
    assert!(!after.contains("\\u0007"));
    assert!(!after.contains("\\u0000"));
}

/// I-44: `action`, `decision` and `reason_code` have the limit of 512 bytes too, that of
/// `sanitize_audit_field`, not the 256 of `sanitize_failed_detail`, which has the same signature.
#[test]
fn i44_plus4_cap_binding_action_decision_reason_513() {
    let long_b = "B".repeat(513);
    let long_c = "C".repeat(513);
    let long_d = "D".repeat(513);
    let mut ev = text_event("POLICY_DENY", "ph");
    ev.action = &long_b;
    ev.decision = &long_c;
    ev.reason_code = &long_d;
    let mut store = AuditStore::new();
    store
        .append_external_record(&ev, now_rfc3339(), std::process::id())
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    for (field, ch) in [(&r.action, "B"), (&r.decision, "C"), (&r.reason_code, "D")] {
        assert_eq!(*field, format!("{}...", ch.repeat(512)));
    }
    assert!(store.verify_chain().is_ok());
}

/// I-44: exactly 512 printable bytes stay as they are.
#[test]
fn i44_plus4_cap_512_exact_identity() {
    let exact = "A".repeat(512);
    let mut store = AuditStore::new();
    store
        .append_text(&exact, "ph")
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, exact);
    assert_eq!(r.event_kind.len(), 512);
    assert!(!r.event_kind.ends_with("..."));
    assert!(store.verify_chain().is_ok());
}

/// I-44: behind 511 printable bytes the 4 characters for an ESC do not fit any more: a space fills
/// the place, and "..." follows.
#[test]
fn i44_plus4_padding_bad_zone_511_printable_plus_esc() {
    let mut input = "A".repeat(511);
    input.push('\x1b');
    let mut store = AuditStore::new();
    store
        .append_text(&input, "ph")
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, format!("{} ...", "A".repeat(511)));
    assert!(store.verify_chain().is_ok());
}

/// I-44: `policy_hash` is class V and is NOT changed when it is appended, so that a check of its
/// format could still see a wrong one. LIMIT: such a check does not exist, so a control byte
/// passes; with one, this cell must expect a refusal instead.
#[test]
fn i44_policy_hash_not_transformed_class_v_guard() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "p\x1bh"))
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(
        r.policy_hash, "p\x1bh",
        "class V must pass untransformed today"
    );
    assert!(store.verify_chain().is_ok());
}

/// I-44: all 11 fields of class S in ONE record, each with a text and a control byte of its own,
/// among them DEL and U+009B, which has two bytes in UTF-8. The fields of class V (`policy_hash`
/// and three of TLS) and the numbers stay as they are.
#[test]
fn i44_all_class_s_fields_pairwise_distinct_sanitized() {
    let tls = TlsAuditInfo {
        sni: "SN\x06sn",
        peer_addr: "PA\x08pa",
        cert_chain_sha256: "certC",
        tls_version: "TLSv1_3",
        cipher_suite: "SUITE_X",
    };
    let ev = EventText {
        event_kind: "EK\x1bek",
        policy_hash: "ph",
        subject_id: "SU\x05su",
        action: "AC\x07ac",
        decision: "DE\x00de",
        reason_code: "RC\x7frc",
        detail: "DT\u{9b}dt",
        resource_ref: "RR\x01rr",
        provider: "PV\x02pv",
        provider_model_id: "PM\x03pm",
        token_in: 1,
        token_out: 2,
        token_total: 3,
        tls_info: Some(tls),
    };
    let mut store = AuditStore::new();
    store
        .append_external_record(&ev, now_rfc3339(), std::process::id())
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, "EK0x1bek");
    assert_eq!(r.action, "AC0x07ac");
    assert_eq!(r.decision, "DE0x00de");
    assert_eq!(r.reason_code, "RC0x7frc");
    assert_eq!(r.detail, "DT0xc20x9bdt");
    assert_eq!(r.resource_ref, "RR0x01rr");
    assert_eq!(r.provider, "PV0x02pv");
    assert_eq!(r.provider_model_id, "PM0x03pm");
    assert_eq!(r.subject_id, "SU0x05su");
    let rt = r.tls_info.as_ref().expect("tls_info");
    assert_eq!(rt.sni, "SN0x06sn");
    assert_eq!(rt.peer_addr, "PA0x08pa");
    assert_eq!(rt.cert_chain_sha256, "certC");
    assert_eq!(rt.tls_version, "TLSv1_3");
    assert_eq!(rt.cipher_suite, "SUITE_X");
    assert_eq!((r.token_in, r.token_out, r.token_total), (1, 2, 3));
    assert!(store.verify_chain().is_ok());
}
