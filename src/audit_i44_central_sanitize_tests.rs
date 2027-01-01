//! The one sanitizing in `push_record`: at seven fields foreign bytes, printable text, the length
//! limit and the hash over the sanitized value; also the three ways to append and the decisions of
//! `push_record`.
//! Included via `#[path]` in `audit_tests.rs` (`mod i44_central_sanitize`). ⛔ PATH TRAP: `super::`
//! is `audit::tests` here, NOT `audit`.

use super::*;

// ── Sanitizing in `push_record` (`INVARIANTS` I-44, `AUDIT_HMAC_SPEC` §6, `MATRIX_RULES` §V.16.12)
//
// Seven of the eleven fields of class S, each by itself: `detail`, `resource_ref`, `provider`,
// `provider_model_id`, `subject_id`, `tls.sni`, `tls.peer_addr`. All eleven in one record:
// `audit_i44_record_fields_tests.rs::i44_all_class_s_fields_pairwise_distinct_sanitized`.

/// Bytes that control a terminal: ESC (0x1B) with a color sequence, and the bell (0x07).
const ADVERSARIAL: &str = "\x1b[31m\x07";

/// [`ADVERSARIAL`] sanitized: each control byte is `0x` with two digits, and the printable text
/// between them is unchanged.
const ADVERSARIAL_SANITIZED: &str = "0x1b[31m0x07";

/// Printable ASCII, which sanitizing leaves as it is (P6 of `MATRIX_RULES.md` §V.16.12).
const IDENTITY: &str = "abc123_XYZ";

/// 513 printable bytes, one more than the limit: 512 stay, with "..." behind them.
fn bva_input() -> String {
    "a".repeat(513)
}

/// An event with `value` in the field `field` and fixed values elsewhere; the fields of TLS are set
/// with [`event_with_tls`].
fn event_with<'a>(field: &str, value: &'a str) -> AuditEvent<'a> {
    let mut ev = AuditEvent {
        event_kind: EventKind::PolicyAllow,
        policy_hash: "0xabc",
        subject_id: "",
        action: "test_action",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    };
    match field {
        "detail" => ev.detail = value,
        "resource_ref" => ev.resource_ref = value,
        "provider" => ev.provider = value,
        "provider_model_id" => ev.provider_model_id = value,
        "subject_id" => ev.subject_id = value,
        _ => {
            panic!("event_with: unknown field '{field}' (use event_with_tls for sni/peer_addr)")
        }
    }
    ev
}

/// An event with `tls` and fixed values elsewhere.
fn event_with_tls<'a>(tls: &'a TlsAuditInfo<'a>) -> AuditEvent<'a> {
    AuditEvent {
        event_kind: EventKind::PolicyAllow,
        policy_hash: "0xabc",
        subject_id: "",
        action: "test_action",
        decision: AuditDecision::Allow,
        reason_code: AuditReason::CapabilityMatched,
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: Some(*tls),
    }
}

/// The value of the field `field` in the record.
fn record_field(record: &AuditRecord, field: &str) -> String {
    match field {
        "detail" => record.detail.clone(),
        "resource_ref" => record.resource_ref.clone(),
        "provider" => record.provider.clone(),
        "provider_model_id" => record.provider_model_id.clone(),
        "subject_id" => record.subject_id.clone(),
        "sni" => record.tls_info.as_ref().expect("tls_info").sni.clone(),
        "peer_addr" => record
            .tls_info
            .as_ref()
            .expect("tls_info")
            .peer_addr
            .clone(),
        _ => panic!("record_field: unknown field '{field}'"),
    }
}

// ── Field `detail`: control bytes, printable text, length limit, hash

#[test]
fn i44_detail_adversarial_sanitized() {
    // Control bytes become printable.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let detail = record_field(&store.records()[0], "detail");
    assert_eq!(detail, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_detail_identity_unchanged() {
    // Printable text stays as it is.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", IDENTITY))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "detail"), IDENTITY);
}

#[test]
fn i44_detail_bva_cap_truncated() {
    // Of 513 bytes 512 stay, with "..." behind them.
    let mut store = AuditStore::new();
    let input = bva_input();
    store
        .append(&event_with("detail", &input))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "detail");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_detail_hash_chain_verifies() {
    // The hash is over the sanitized value that the record has; over the raw one the chain would
    // not verify.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", ADVERSARIAL))
        .expect("test: unexpected audit error");
    assert!(
        store.verify_chain().is_ok(),
        "the hash chain over detail: verify_chain fails after the adversarial sanitizing"
    );
}

// ── Field `resource_ref`

#[test]
fn i44_resource_ref_adversarial_sanitized() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("resource_ref", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "resource_ref");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_resource_ref_identity_unchanged() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("resource_ref", IDENTITY))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "resource_ref"), IDENTITY);
}

#[test]
fn i44_resource_ref_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    store
        .append(&event_with("resource_ref", &input))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "resource_ref");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_resource_ref_hash_chain_verifies() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("resource_ref", ADVERSARIAL))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── Field `provider`

#[test]
fn i44_provider_adversarial_sanitized() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "provider");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_provider_identity_unchanged() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider", IDENTITY))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "provider"), IDENTITY);
}

#[test]
fn i44_provider_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    store
        .append(&event_with("provider", &input))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "provider");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_provider_hash_chain_verifies() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider", ADVERSARIAL))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── Field `provider_model_id`

#[test]
fn i44_provider_model_id_adversarial_sanitized() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider_model_id", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "provider_model_id");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_provider_model_id_identity_unchanged() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider_model_id", IDENTITY))
        .expect("test: unexpected audit error");
    assert_eq!(
        record_field(&store.records()[0], "provider_model_id"),
        IDENTITY
    );
}

#[test]
fn i44_provider_model_id_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    store
        .append(&event_with("provider_model_id", &input))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "provider_model_id");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_provider_model_id_hash_chain_verifies() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("provider_model_id", ADVERSARIAL))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── Field `subject_id`

#[test]
fn i44_subject_id_adversarial_sanitized() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("subject_id", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "subject_id");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_subject_id_identity_unchanged() {
    // An account as the gateway writes it: `uid:` and its number.
    let mut store = AuditStore::new();
    store
        .append(&event_with("subject_id", "uid:1000"))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "subject_id"), "uid:1000");
}

#[test]
fn i44_subject_id_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    store
        .append(&event_with("subject_id", &input))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "subject_id");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_subject_id_hash_chain_verifies() {
    let mut store = AuditStore::new();
    store
        .append(&event_with("subject_id", ADVERSARIAL))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── Field `sni` of TLS

#[test]
fn i44_sni_adversarial_sanitized() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: ADVERSARIAL,
        peer_addr: "1.2.3.4:443",
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "sni");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_sni_identity_unchanged() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: IDENTITY,
        peer_addr: "1.2.3.4:443",
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "sni"), IDENTITY);
}

#[test]
fn i44_sni_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: &input,
        peer_addr: "1.2.3.4:443",
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "sni");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_sni_hash_chain_verifies() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: ADVERSARIAL,
        peer_addr: "1.2.3.4:443",
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── Field `peer_addr` of TLS

#[test]
fn i44_peer_addr_adversarial_sanitized() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "example.com",
        peer_addr: ADVERSARIAL,
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "peer_addr");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_peer_addr_identity_unchanged() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "example.com",
        peer_addr: IDENTITY,
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    assert_eq!(record_field(&store.records()[0], "peer_addr"), IDENTITY);
}

#[test]
fn i44_peer_addr_bva_cap_truncated() {
    let mut store = AuditStore::new();
    let input = bva_input();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "example.com",
        peer_addr: &input,
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    let out = record_field(&store.records()[0], "peer_addr");
    assert_eq!(out, format!("{}...", "a".repeat(512)));
}

#[test]
fn i44_peer_addr_hash_chain_verifies() {
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "example.com",
        peer_addr: ADVERSARIAL,
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    assert!(store.verify_chain().is_ok());
}

// ── The ways to append
//
// `append`, `append_with_ts` and `append_external_record` all go through `push_record`; each is
// tested by itself.

#[test]
fn i44_append_sanitizes_via_push_record() {
    // `append` takes the time and the PID itself.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", ADVERSARIAL))
        .expect("test: unexpected audit error");
    let v = record_field(&store.records()[0], "detail");
    assert_eq!(v, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_append_with_ts_sanitizes_via_push_record() {
    // `append_with_ts` is given the time and takes the PID itself.
    let mut store = AuditStore::new();
    let fixed_ts = "2026-05-22T12:00:00Z".to_string();
    store
        .append_with_ts(&event_with("detail", ADVERSARIAL), fixed_ts.clone())
        .expect("test: unexpected audit error");
    let record = &store.records()[0];
    assert_eq!(record.ts, fixed_ts);
    assert_eq!(record.detail, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_append_external_record_sanitizes_via_push_record() {
    // `append_external_record` is given the time and the PID.
    let mut store = AuditStore::new();
    let fixed_ts = "2026-05-22T12:00:00Z".to_string();
    let external_pid: u32 = 99999;
    store
        .append_external_record(
            &EventText::from(&event_with("detail", ADVERSARIAL)),
            fixed_ts.clone(),
            external_pid,
        )
        .expect("test: unexpected audit error");
    let record = &store.records()[0];
    assert_eq!(record.ts, fixed_ts);
    assert_eq!(record.process_pid, external_pid);
    assert_eq!(record.detail, ADVERSARIAL_SANITIZED);
}

// ── The decisions on the way through `push_record`, each condition by itself
//
// D1, the warning about the number of records: `records.len() >= MAX && !capacity_warned`
// D2, `prev_hash`: with a record before it or without
// D4, `record_hmac`: with a key or without
// D5, `tls_info`: with TLS or without

/// A record that only fills the store for D1.
/// Fixture trap: its hashes are made up, so a chain with it does not verify.
fn dummy_record(seq: u64) -> AuditRecord {
    AuditRecord {
        seq,
        ts: "1970-01-01T00:00:00Z".to_string(),
        event_kind: "dummy".to_string(),
        policy_hash: "0x0".to_string(),
        subject_id: String::new(),
        process_pid: 0,
        action: String::new(),
        decision: String::new(),
        reason_code: String::new(),
        detail: String::new(),
        resource_ref: String::new(),
        provider: String::new(),
        provider_model_id: String::new(),
        token_in: 0,
        token_out: 0,
        token_total: 0,
        prev_hash: "0".repeat(64),
        record_hash: "0".repeat(64),
        record_hmac: String::new(),
        hmac_present: false,
        tls_info: None,
    }
}

// D1: the warning about the number of records

#[test]
fn i44_mcdc_d1_at_max_first_warn_capacity_warned_set() {
    // At the limit and not warned yet: one warning to the sink.
    let mut store = AuditStore::new();
    let (sink, lines) = crate::report::collector();
    store.output = sink;
    for i in 0..100_000_u64 {
        store.records.push(dummy_record(i));
    }
    assert_eq!(store.records.len(), 100_000);
    assert!(!store.capacity_warned, "Pre-Cond B: capacity_warned=false");
    store
        .append(&event_with("detail", "post-cap"))
        .expect("test: unexpected audit error");
    assert!(
        store.capacity_warned,
        "D1 A=T,B=T: capacity_warned must be set"
    );
    assert_eq!(
        store.records.len(),
        100_001,
        "the record is written ALTHOUGH there is a warning"
    );
    assert_eq!(
        *lines.lock().unwrap_or_else(|e| e.into_inner()),
        [(
            crate::report::Stream::Stderr,
            "warning: audit store reached 100000 records — consider restarting the daemon \
             to avoid excessive memory usage"
                .to_string()
        )],
        "exactly the capacity warning reaches the sink"
    );
}

#[test]
fn i44_mcdc_d1_at_max_already_warned_no_repeat() {
    // At the limit but already warned: no second warning.
    let mut store = AuditStore::new();
    let (sink, lines) = crate::report::collector();
    store.output = sink;
    for i in 0..100_000_u64 {
        store.records.push(dummy_record(i));
    }
    store.capacity_warned = true; // already warned
    store
        .append(&event_with("detail", "second-attempt"))
        .expect("test: unexpected audit error");
    assert!(store.capacity_warned, "D1 A=T,B=F: stays true");
    assert_eq!(
        store.records.len(),
        100_001,
        "the record is written (the branch without a warning)"
    );
    assert_eq!(
        *lines.lock().unwrap_or_else(|e| e.into_inner()),
        Vec::new(),
        "no second warning reaches the sink"
    );
}

#[test]
fn i44_mcdc_d1_under_max_no_warn() {
    // Below the limit and not warned yet: no warning.
    let mut store = AuditStore::new();
    assert_eq!(store.records.len(), 0);
    store
        .append(&event_with("detail", "small-store"))
        .expect("test: unexpected audit error");
    assert!(
        !store.capacity_warned,
        "D1 A=F,B=T: capacity_warned stays false"
    );
    assert_eq!(store.records.len(), 1);
}

// D2: `prev_hash`

#[test]
fn i44_mcdc_d2_some_existing_chain() {
    // Behind a record: the hash of that one.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", "first"))
        .expect("test: unexpected audit error");
    let first_hash = store.records()[0].record_hash.clone();
    store
        .append(&event_with("detail", "second"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store.records()[1].prev_hash,
        first_hash,
        "D2 Some: prev_hash = last.record_hash"
    );
}

#[test]
fn i44_mcdc_d2_none_genesis() {
    // In an empty store: SHA-256("GENESIS").
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", "first"))
        .expect("test: unexpected audit error");
    assert_eq!(
        store.records()[0].prev_hash,
        genesis_prev_hash(),
        "D2 None: prev_hash = SHA-256(\"GENESIS\")"
    );
}

// D4: `record_hmac`

#[test]
fn i44_mcdc_d4_some_hmac_key() {
    // With a key: an HMAC.
    let mut store = AuditStore::new();
    store.set_hmac_key([0xAB; 32]);
    store
        .append(&event_with("detail", "with-hmac"))
        .expect("test: unexpected audit error");
    let record = &store.records()[0];
    assert!(record.hmac_present, "D4 Some: hmac_present=true");
    assert!(
        !record.record_hmac.is_empty(),
        "D4 Some: record_hmac is set"
    );
    assert_eq!(
        record.record_hmac.len(),
        64,
        "D4 Some: SHA-256-HMAC hex=64 chars"
    );
}

#[test]
fn i44_mcdc_d4_none_hmac_key() {
    // Without a key: empty.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", "no-hmac"))
        .expect("test: unexpected audit error");
    let record = &store.records()[0];
    assert!(!record.hmac_present, "D4 None: hmac_present=false");
    assert!(
        record.record_hmac.is_empty(),
        "D4 None: record_hmac is empty"
    );
}

// D5: `tls_info`

#[test]
fn i44_mcdc_d5_some_tls_sanitizes_both() {
    // With TLS: `sni` and `peer_addr` are both sanitized.
    let mut store = AuditStore::new();
    let tls = TlsAuditInfo {
        cert_chain_sha256: "deadbeef",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: ADVERSARIAL,
        peer_addr: ADVERSARIAL,
    };
    store
        .append(&event_with_tls(&tls))
        .expect("test: unexpected audit error");
    let record_tls = store.records()[0]
        .tls_info
        .as_ref()
        .expect("D5 Some: tls_info must be set");
    assert_eq!(record_tls.sni, ADVERSARIAL_SANITIZED);
    assert_eq!(record_tls.peer_addr, ADVERSARIAL_SANITIZED);
}

#[test]
fn i44_mcdc_d5_none_tls_skips_sanitize() {
    // Without TLS the record has none either.
    let mut store = AuditStore::new();
    store
        .append(&event_with("detail", IDENTITY))
        .expect("test: unexpected audit error");
    assert!(
        store.records()[0].tls_info.is_none(),
        "D5 None: tls_info stays None"
    );
}
