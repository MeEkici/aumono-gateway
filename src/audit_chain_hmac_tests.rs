//! The HMACs of the chain: a changed record, a wrong or missing key, and emptied HMACs with a chain
//! computed anew are found; the message tells a foreign chain from tampering; a record without
//! `hmac_present` is a read error.
//! Included via `#[path]` in `audit_tests.rs` (`mod chain_hmac`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── The HMAC of each record ────────────────────────────────

#[test]
fn hmac_valid_chain() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_C", "h1")
        .expect("test: unexpected audit error");
    assert_eq!(store.len(), 3);
    assert!(store.verify_chain().is_ok());
    // Every record has an HMAC.
    for r in store.records() {
        assert!(!r.record_hmac.is_empty(), "HMAC must be set");
        assert_eq!(r.record_hmac.len(), 64, "HMAC-SHA256 = 64 hex chars");
    }
}

#[test]
fn hmac_tamper_record_detected() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    // Change `record_hash`: the HMAC no longer fits either.
    store.records[1].record_hash = "tampered".to_string();

    // The check of the hash fails first, before that of the HMAC.
    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(err, AuditError::RecordHashMismatch { seq: 1 }),
        "tampered record_hash must fail: {err}"
    );
}

#[test]
fn hmac_tamper_hmac_field_detected() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    // Change the HMAC itself; `record_hash` stays right.
    store.records[1].record_hmac = "0".repeat(64);

    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch {
                seq: 1,
                earlier_verified: true
            }
        ),
        "tampered HMAC must fail: {err}"
    );
}

#[test]
fn hmac_append_forged_record_detected() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");

    // An attacker appends a record without a valid HMAC.
    let fake = AuditRecord {
        seq: 1,
        ts: "2026-01-01T00:00:00Z".to_string(),
        event_kind: "FORGED".to_string(),
        policy_hash: "h1".to_string(),
        subject_id: "".to_string(),
        process_pid: 0,
        action: "".to_string(),
        decision: "".to_string(),
        reason_code: "".to_string(),
        detail: "".to_string(),
        resource_ref: "".to_string(),
        provider: "".to_string(),
        provider_model_id: "".to_string(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: store.records()[0].record_hash.clone(),
        record_hash: "fake_hash".to_string(),
        record_hmac: "fake_hmac".to_string(),
        hmac_present: false,
        tls_info: None,
    };
    store.records.push(fake);

    let err = store.verify_chain().unwrap_err();
    // "fake_hash" is not the hash of the record.
    assert!(
        matches!(err, AuditError::RecordHashMismatch { seq: 1 }),
        "forged append must fail with RecordHashMismatch at seq 1: {err}"
    );
}

#[test]
fn hmac_wrong_key_fails() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    // Verify with another key.
    store.set_hmac_key(WRONG_HMAC_KEY);
    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "wrong key must fail at first record: {err}"
    );
}

#[test]
fn hmac_missing_on_record_with_key_fails() {
    let mut store = AuditStore::new();
    // Without a key the record has no HMAC, and `hmac_present` = false goes into its hash.
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");

    // With a key the verification computes the hash with `hmac_present` = true. The hash with false
    // fits, so the error names exactly this field.
    store.set_hmac_key(TEST_HMAC_KEY);
    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "record without key loaded with key must fail with hmac_present mismatch: {err}"
    );
}

#[test]
fn no_key_no_hmac_ok() {
    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    // Without a key an empty HMAC is right.
    assert!(store.verify_chain().is_ok());
    for r in store.records() {
        assert!(r.record_hmac.is_empty(), "HMAC must be empty without key");
    }
}

#[test]
fn hmac_deterministic() {
    // The same hash and the same key give the same HMAC.
    let hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let hmac1 = compute_record_hmac(hash, &TEST_HMAC_KEY);
    let hmac2 = compute_record_hmac(hash, &TEST_HMAC_KEY);
    assert_eq!(hmac1, hmac2, "same input must produce same HMAC");
    assert_eq!(hmac1.len(), 64, "HMAC-SHA256 = 64 hex chars");

    // Another hash gives another HMAC.
    let other_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let hmac3 = compute_record_hmac(other_hash, &TEST_HMAC_KEY);
    assert_ne!(hmac1, hmac3, "different input must produce different HMAC");

    // Another key gives another HMAC.
    let hmac4 = compute_record_hmac(hash, &WRONG_HMAC_KEY);
    assert_ne!(hmac1, hmac4, "different key must produce different HMAC");
}

#[test]
fn hmac_invalid_hex_rejected() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");

    // An HMAC that is not hex.
    store.records[0].record_hmac = "xyz_not_hex_at_all!!".to_string();

    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "invalid hex HMAC must fail: {err}"
    );
}

#[test]
fn hmac_save_load_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit_hmac.json");

    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Loading with the right key; the store keeps it for `verify_chain`.
    let loaded = AuditStore::load_from_file(&path, Some(&TEST_HMAC_KEY)).unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(loaded.verify_chain().is_ok());

    // Loading with a wrong key fails.
    let err = AuditStore::load_from_file(&path, Some(&WRONG_HMAC_KEY)).unwrap_err();
    assert!(matches!(err, AuditError::HmacMismatch { .. }));
}

/// The message tells a chain of another home from tampering. Whoever gets to know the alarm as a
/// harmless mix-up takes it for one in a real attack.
///
/// `earlier_verified` makes the difference (`verify_record_step`): if an earlier record of THE SAME
/// file has passed with THIS key, it is tampering. At the first record checked the message names
/// both cases and claims neither. The number does not decide: after a rotation the file begins with
/// a pivot above 0 (cells `rotated_chain_*`). No message names the passphrase, since the key always
/// comes from the opened root file. A chain that begins with records without an HMAC fails with
/// `HmacPresenceMismatch`, never here.
#[test]
fn hmac_mismatch_message_separates_wrong_key_from_tampering() {
    let at_zero = format!(
        "{}",
        AuditError::HmacMismatch {
            seq: 0,
            earlier_verified: false
        }
    );
    assert_eq!(
        at_zero,
        "HMAC mismatch at seq 0 - first record checked, chain hashes are intact: the chain was \
         altered from this record on, or it is not the chain of this home",
        "the message names both cases, claims neither and never names the passphrase"
    );

    let at_five = format!(
        "{}",
        AuditError::HmacMismatch {
            seq: 5,
            earlier_verified: true
        }
    );
    assert_eq!(
        at_five,
        "HMAC mismatch at seq 5 - all earlier records verified with this key: TAMPERING"
    );
    // The same number WITHOUT an earlier verified record, as after a rotation, is not called
    // tampering: the flag decides, not the number.
    let at_five_first = format!(
        "{}",
        AuditError::HmacMismatch {
            seq: 5,
            earlier_verified: false
        }
    );
    assert_eq!(
        at_five_first,
        "HMAC mismatch at seq 5 - first record checked, chain hashes are intact: the chain was \
         altered from this record on, or it is not the chain of this home"
    );
}

// ── A signed chain without the key ───────────────────────

/// Records with an HMAC do not load without a key: `hmac_present` = true went into their hash, and
/// without a key the verification takes false. The hash with true fits, so the error names exactly
/// this field.
#[test]
fn hmac_reverse_downgrade_detected_when_no_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // A chain with a key: `hmac_present` = true goes into the hash.
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append(&test_event(EventKind::GatewayStarted, "h1"))
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Without a key, as only `status` loads.
    let err = AuditStore::load_from_file(&path, None).unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "HMAC records loaded without key must fail with hmac_present mismatch: {err}"
    );
}

// ── `hmac_present`: stripping the HMACs ──────────────────

/// An attacker empties the HMACs, sets `hmac_present` to false and computes the chain anew. Loading
/// with the key finds it (`HmacPresenceMismatch`), because the verification takes `hmac_present`
/// from the presence of the key and not from the record.
#[test]
fn hmac_stripping_detected_with_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // 1. A chain with a key: `hmac_present` is true, and the HMACs are there.
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // 2. The attacker reads the file, empties the HMACs, sets `hmac_present` to false, computes the
    //    whole chain anew and saves it.
    let data = std::fs::read_to_string(&path).unwrap();
    let mut records: Vec<serde_json::Value> = data
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // No HMACs, and no mark that there were any.
    for r in &mut records {
        r["record_hmac"] = serde_json::json!("");
        r["hmac_present"] = serde_json::json!(false);
    }

    // The chain anew: the algorithm is known, and all fields are visible.
    let genesis = genesis_prev_hash();
    let mut prev = genesis;
    for r in &mut records {
        r["prev_hash"] = serde_json::json!(prev);
        // The hash with `hmac_present` = false.
        let event = EventText {
            event_kind: r["event_kind"].as_str().unwrap(),
            policy_hash: r["policy_hash"].as_str().unwrap(),
            subject_id: r["subject_id"].as_str().unwrap(),
            action: r["action"].as_str().unwrap(),
            decision: r["decision"].as_str().unwrap(),
            reason_code: r["reason_code"].as_str().unwrap(),
            detail: r["detail"].as_str().unwrap(),
            resource_ref: r["resource_ref"].as_str().unwrap(),
            provider: r["provider"].as_str().unwrap(),
            provider_model_id: r["provider_model_id"].as_str().unwrap(),
            token_in: r["token_in"].as_u64().unwrap(),
            token_out: r["token_out"].as_u64().unwrap(),
            token_total: r["token_total"].as_u64().unwrap(),
            tls_info: None,
        };
        let new_hash = compute_record_hash(
            r["seq"].as_u64().unwrap(),
            r["ts"].as_str().unwrap(),
            &event,
            r["process_pid"].as_u64().unwrap() as u32,
            &prev,
            false, // `hmac_present`
        );
        r["record_hash"] = serde_json::json!(new_hash);
        prev = new_hash;
    }

    // Save the file.
    let mut out = String::new();
    for r in &records {
        out.push_str(&serde_json::to_string(r).unwrap());
        out.push('\n');
    }
    std::fs::write(&path, &out).unwrap();

    // 3. With the key the verification takes `hmac_present` = true. Only the hash with false fits,
    //    so the error names this field.
    let err = AuditStore::load_from_file(&path, Some(&TEST_HMAC_KEY)).unwrap_err();
    assert!(
        matches!(
            err,
            AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false
            }
        ),
        "HMAC-stripping must be detected with key present: {err}"
    );
}

/// A chain written without a key has `hmac_present` = false everywhere and loads without a key.
#[test]
fn hmac_present_false_without_key_ok() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    store.save_to_file(&path).unwrap();

    // Loading without a key.
    let loaded = AuditStore::load_from_file(&path, None).unwrap();
    assert!(loaded.verify_chain().is_ok());
    for r in loaded.records() {
        assert!(!r.hmac_present, "hmac_present must be false without key");
        assert!(r.record_hmac.is_empty(), "HMAC must be empty without key");
    }
}

/// A chain written with a key has `hmac_present` = true everywhere and verifies with it.
#[test]
fn hmac_present_true_with_key_ok() {
    let mut store = AuditStore::new();
    store.set_hmac_key(TEST_HMAC_KEY);
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
    for r in store.records() {
        assert!(r.hmac_present, "hmac_present must be true with key");
    }
}

/// A record without the required field `hmac_present` is a read error at its line.
#[test]
fn load_rejects_a_record_without_hmac_present() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let record = serde_json::json!({
        "seq": 0,
        "ts": "2026-01-01T00:00:00Z",
        "event_kind": "TEST",
        "policy_hash": "h1",
        "subject_id": "",
        "process_pid": 0,
        "action": "",
        "decision": "",
        "reason_code": "",
        "detail": "",
        "resource_ref": "",
        "provider": "",
        "provider_model_id": "",
        "token_in": 0,
        "token_out": 0,
        "token_total": 0,
        "prev_hash": "fake",
        "record_hash": "fake",
        "record_hmac": ""
    });
    let line = serde_json::to_string(&record).unwrap();
    std::fs::write(&path, format!("{line}\n")).unwrap();

    assert_eq!(
        AuditStore::load_from_file(&path, None).unwrap_err(),
        AuditError::IoError(format!(
            "JSONL parse failed at line 1: missing field `hmac_present` at line 1 column {}",
            line.len()
        ))
    );
}
