//! The tests of `audit`, included via `#[path]` in `audit.rs` (`mod tests`; `super::` = `audit`).

use super::*;
use super::{anchor::*, append::*, chain::*, hash::*, record::*, save::*};
use crate::report::Sink;

/// A simple event: kind and policy hash, everything else empty.
fn test_event(event_kind: EventKind, policy_hash: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind,
        policy_hash,
        subject_id: "",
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
    }
}

/// The same fields as text, with a free kind.
fn text_event<'a>(event_kind: &'a str, policy_hash: &'a str) -> EventText<'a> {
    EventText {
        event_kind,
        policy_hash,
        subject_id: "",
        action: "",
        decision: "",
        reason_code: "",
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

impl AuditStore {
    /// Appends a record with a free kind, on the way of a foreign record and so without a verdict
    /// on the cap; the cells that use it lie far below the cap.
    fn append_text(&mut self, event_kind: &str, policy_hash: &str) -> Result<(), AuditError> {
        self.append_external_record(
            &text_event(event_kind, policy_hash),
            now_rfc3339(),
            std::process::id(),
        )
    }
}

#[test]
fn empty_store_verifies() {
    let store = AuditStore::new();
    assert!(store.verify_chain().is_ok());
    assert!(store.is_empty());
}

/// The message about an invalid anchor is plain ASCII: `sanitize_cli_echo` would turn any other
/// character into the codes of its bytes.
#[test]
fn anchor_refusal_message_is_ascii() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.set_hmac_key([7u8; 32]);
    store
        .append(&test_event(EventKind::GatewayStarted, "test"))
        .expect("test: unexpected audit error");
    // An anchor that cannot be read: 72 bytes of garbage.
    std::fs::write(path.with_file_name(AUDIT_ANCHOR_FILE), [0xAAu8; 72]).unwrap();
    let err = store
        .save_to_file(&path)
        .expect_err("invalid anchor must refuse the overwrite");
    assert_eq!(
        err.to_string(),
        "audit chain written, not completed: I/O error: audit tail anchor invalid - refusing to \
         overwrite it"
    );
}

#[test]
fn chain_valid_after_appends() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyDeny, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "abc123"))
        .expect("test: unexpected audit error");
    assert_eq!(store.len(), 3);
    assert!(store.verify_chain().is_ok());
}

#[test]
fn genesis_record_has_defined_prev_hash() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "abc123"))
        .expect("test: unexpected audit error");
    assert_eq!(store.records()[0].prev_hash, genesis_prev_hash());
    assert_eq!(store.records()[0].seq, 0);
}

/// Pin the exact genesis hash value to detect accidental changes.
/// SHA-256("GENESIS") must always produce this exact hash.
#[test]
fn genesis_hash_pinned_value() {
    let expected = "901131d838b17aac0f7885b81e03cbdc9f5157a00343d30ab22083685ed1416a";
    assert_eq!(
        genesis_prev_hash(),
        expected,
        "genesis hash changed — this is a breaking change to the audit chain"
    );
}

#[test]
fn structured_fields_stored_correctly() {
    let mut store = AuditStore::new();
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyDeny,
            policy_hash: "ph1",
            subject_id: "alice",
            action: "fs.read",
            decision: AuditDecision::Deny,
            reason_code: AuditReason::SubjectNotFound,
            detail: "path:/tmp/secret",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.event_kind, "POLICY_DENY");
    assert_eq!(r.policy_hash, "ph1");
    assert_eq!(r.subject_id, "alice");
    assert_eq!(r.action, "fs.read");
    assert_eq!(r.decision, "deny");
    assert_eq!(r.reason_code, "SUBJECT_NOT_FOUND");
    assert_eq!(r.detail, "path:/tmp/secret");
}

#[test]
fn structured_fields_v12_stored_correctly() {
    let mut store = AuditStore::new();
    store
        .append(&AuditEvent {
            event_kind: EventKind::AiRequestResult,
            policy_hash: "ph_ai",
            subject_id: "alice",
            action: "ai.request",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "status:success",
            resource_ref: "",
            provider: "anthropic",
            provider_model_id: "anthropic:claude-3-5-sonnet",
            token_in: 150,
            token_out: 300,
            token_total: 450,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.provider, "anthropic");
    assert_eq!(r.provider_model_id, "anthropic:claude-3-5-sonnet");
    assert_eq!(r.token_in, 150);
    assert_eq!(r.token_out, 300);
    assert_eq!(r.token_total, 450);
    assert!(store.verify_chain().is_ok());
}

fn hash_base_event() -> EventText<'static> {
    EventText {
        event_kind: "TEST",
        policy_hash: "ph",
        subject_id: "alice",
        action: "fs.read",
        decision: "deny",
        reason_code: "NO_POLICY",
        detail: "d",
        resource_ref: "",
        provider: "prov",
        provider_model_id: "prov:model",
        token_in: 10,
        token_out: 20,
        token_total: 30,
        tls_info: None,
    }
}

/// Five fields of the event; the other fields have cells of their own below.
#[test]
fn record_hash_includes_subject_action_decision_reason_and_detail() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    let mut e = hash_base_event();
    e.subject_id = "bob";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "subject_id"
    );

    let mut e = hash_base_event();
    e.action = "ai.request";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "action"
    );

    let mut e = hash_base_event();
    e.decision = "allow";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "decision"
    );

    let mut e = hash_base_event();
    e.reason_code = "OTHER";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "reason_code"
    );

    let mut e = hash_base_event();
    e.detail = "other";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "detail"
    );
}

#[test]
fn record_hash_includes_process_pid() {
    let base = hash_base_event();
    let hash_pid0 = compute_record_hash(0, "ts", &base, 0, "prev", false);
    let hash_pid1 = compute_record_hash(0, "ts", &base, 1, "prev", false);
    let hash_pid_max = compute_record_hash(0, "ts", &base, u32::MAX, "prev", false);
    assert_ne!(
        hash_pid0, hash_pid1,
        "different PID must produce different hash"
    );
    assert_ne!(hash_pid0, hash_pid_max, "PID u32::MAX must differ from 0");
    assert_ne!(hash_pid1, hash_pid_max, "each PID must produce unique hash");
}

#[test]
fn append_sets_process_pid_automatically() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyDeny, "h1"))
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(
        r.process_pid,
        std::process::id(),
        "process_pid must be auto-filled"
    );
    assert!(store.verify_chain().is_ok());
}

#[test]
fn tamper_process_pid_fails_verification() {
    let mut store = AuditStore::new();
    store
        .append_text("EVENT_A", "h1")
        .expect("test: unexpected audit error");
    store
        .append_text("EVENT_B", "h1")
        .expect("test: unexpected audit error");

    // Change `process_pid`: the `record_hash` no longer fits.
    store.records[0].process_pid = store.records[0].process_pid.wrapping_add(1);

    let err = store.verify_chain().unwrap_err();
    assert!(
        matches!(err, AuditError::RecordHashMismatch { seq: 0 }),
        "tampered process_pid must break hash: {err}"
    );
}

#[test]
fn record_hash_includes_resource_ref() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    let mut e = hash_base_event();
    e.resource_ref = "/tmp/file.txt";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "resource_ref"
    );
}

#[test]
fn structured_fields_resource_ref_stored() {
    let mut store = AuditStore::new();
    store
        .append(&AuditEvent {
            event_kind: EventKind::BindIntent,
            policy_hash: "ph1",
            subject_id: "alice",
            action: "fs.read",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "/data/report.csv",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    let r = &store.records()[0];
    assert_eq!(r.resource_ref, "/data/report.csv");
    assert!(store.verify_chain().is_ok());
}

fn hash_base_event_v12() -> EventText<'static> {
    EventText {
        event_kind: "TEST",
        policy_hash: "ph",
        subject_id: "alice",
        action: "ai.request",
        decision: "deny",
        reason_code: "RC",
        detail: "d",
        resource_ref: "",
        provider: "anthropic",
        provider_model_id: "anthropic:claude",
        token_in: 100,
        token_out: 200,
        token_total: 300,
        tls_info: None,
    }
}

#[test]
fn record_hash_includes_v12_fields() {
    let base = hash_base_event_v12();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    let mut e = hash_base_event_v12();
    e.provider = "openai";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "provider"
    );

    let mut e = hash_base_event_v12();
    e.provider_model_id = "anthropic:gpt4";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "provider_model_id"
    );

    let mut e = hash_base_event_v12();
    e.token_in = 999;
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "token_in"
    );

    let mut e = hash_base_event_v12();
    e.token_out = 999;
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "token_out"
    );

    let mut e = hash_base_event_v12();
    e.token_total = 999;
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "token_total"
    );
}

#[test]
fn record_hash_includes_policy_hash() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    let mut e = hash_base_event();
    e.policy_hash = "ph2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "policy_hash"
    );
}

#[test]
fn record_hash_includes_ts() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts2", &base, 0, "prev", false),
        "ts"
    );
}

#[test]
fn record_hash_includes_seq() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    assert_ne!(
        base_hash,
        compute_record_hash(1, "ts", &base, 0, "prev", false),
        "seq"
    );
}

#[test]
fn record_hash_includes_prev_hash() {
    let base = hash_base_event();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &base, 0, "prev2", false),
        "prev_hash"
    );
}

fn hash_base_event_with_tls() -> EventText<'static> {
    let mut e = hash_base_event();
    e.tls_info = Some(TlsAuditInfo {
        cert_chain_sha256: "sha",
        tls_version: "tv",
        cipher_suite: "cs",
        sni: "sni",
        peer_addr: "addr",
    });
    e
}

#[test]
fn record_hash_includes_tls_presence() {
    let base_none = hash_base_event();
    let base_none_hash = compute_record_hash(0, "ts", &base_none, 0, "prev", false);

    let base_some = hash_base_event_with_tls();
    let base_some_hash = compute_record_hash(0, "ts", &base_some, 0, "prev", false);

    assert_ne!(base_none_hash, base_some_hash, "tls_presence None vs Some");
}

#[test]
fn record_hash_includes_tls_fields() {
    let base = hash_base_event_with_tls();
    let base_hash = compute_record_hash(0, "ts", &base, 0, "prev", false);

    let mut e = hash_base_event_with_tls();
    e.tls_info.as_mut().unwrap().cert_chain_sha256 = "sha2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "cert_chain_sha256"
    );

    let mut e = hash_base_event_with_tls();
    e.tls_info.as_mut().unwrap().tls_version = "tv2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "tls_version"
    );

    let mut e = hash_base_event_with_tls();
    e.tls_info.as_mut().unwrap().cipher_suite = "cs2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "cipher_suite"
    );

    let mut e = hash_base_event_with_tls();
    e.tls_info.as_mut().unwrap().sni = "sni2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "sni"
    );

    let mut e = hash_base_event_with_tls();
    e.tls_info.as_mut().unwrap().peer_addr = "addr2";
    assert_ne!(
        base_hash,
        compute_record_hash(0, "ts", &e, 0, "prev", false),
        "peer_addr"
    );
}

// ── Every text field goes into the hash with its length and its bytes ──
//
// `compute_record_hash` writes each text field with `hash_str!`: its length, then its bytes. The
// next four cells check both at EVERY text field, not at one for all:
// - Only the bytes tell two texts of the same length apart
//   (`record_hash_macro_content_reflected_at_equal_length`, `…_tls`).
// - Only the length shows where a field ends and the next one begins
//   (`record_hash_macro_length_prevents_field_boundary_collision`, `…_tls`).
//
// Without one of them, whoever can write the audit file but has no key could change a record and
// keep its hash.

#[test]
fn record_hash_macro_content_reflected_at_equal_length() {
    // The 12 text fields outside TLS: `ts`, `prev_hash` and 10 of the event. The other fields have
    // a fixed width and are written without a length.

    // The two texts must have the same length.
    const _: () = assert!("AB".len() == "CD".len());

    let mut failures: Vec<&'static str> = Vec::new();

    // Parameter: ts
    {
        let v = hash_base_event();
        if compute_record_hash(0, "AB", &v, 0, "prev", false)
            == compute_record_hash(0, "CD", &v, 0, "prev", false)
        {
            failures.push("ts");
        }
    }

    // Parameter: prev_hash
    {
        let v = hash_base_event();
        if compute_record_hash(0, "ts", &v, 0, "AB", false)
            == compute_record_hash(0, "ts", &v, 0, "CD", false)
        {
            failures.push("prev_hash");
        }
    }

    // Struct: event_kind
    {
        let mut v1 = hash_base_event();
        v1.event_kind = "AB";
        let mut v2 = hash_base_event();
        v2.event_kind = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("event_kind");
        }
    }

    // Struct: policy_hash
    {
        let mut v1 = hash_base_event();
        v1.policy_hash = "AB";
        let mut v2 = hash_base_event();
        v2.policy_hash = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("policy_hash");
        }
    }

    // Struct: subject_id
    {
        let mut v1 = hash_base_event();
        v1.subject_id = "AB";
        let mut v2 = hash_base_event();
        v2.subject_id = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("subject_id");
        }
    }

    // Struct: action
    {
        let mut v1 = hash_base_event();
        v1.action = "AB";
        let mut v2 = hash_base_event();
        v2.action = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("action");
        }
    }

    // Struct: decision
    {
        let mut v1 = hash_base_event();
        v1.decision = "AB";
        let mut v2 = hash_base_event();
        v2.decision = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("decision");
        }
    }

    // Struct: reason_code
    {
        let mut v1 = hash_base_event();
        v1.reason_code = "AB";
        let mut v2 = hash_base_event();
        v2.reason_code = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("reason_code");
        }
    }

    // Struct: detail
    {
        let mut v1 = hash_base_event();
        v1.detail = "AB";
        let mut v2 = hash_base_event();
        v2.detail = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("detail");
        }
    }

    // Struct: resource_ref
    {
        let mut v1 = hash_base_event();
        v1.resource_ref = "AB";
        let mut v2 = hash_base_event();
        v2.resource_ref = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("resource_ref");
        }
    }

    // Struct: provider
    {
        let mut v1 = hash_base_event();
        v1.provider = "AB";
        let mut v2 = hash_base_event();
        v2.provider = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("provider");
        }
    }

    // Struct: provider_model_id
    {
        let mut v1 = hash_base_event();
        v1.provider_model_id = "AB";
        let mut v2 = hash_base_event();
        v2.provider_model_id = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("provider_model_id");
        }
    }

    assert!(
        failures.is_empty(),
        "the content does not count for fields: {failures:?}. The hash over the bytes in hash_str! \
         is missing for at least one of these fields."
    );
}

#[test]
fn record_hash_macro_length_prevents_field_boundary_collision() {
    // The 9 pairs of text fields outside TLS that stand next to each other in the hash:
    //   A) ts ↔ event_kind
    //   B) event_kind ↔ policy_hash
    //   C) policy_hash ↔ subject_id
    //   D) action ↔ decision
    //   E) decision ↔ reason_code
    //   F) reason_code ↔ detail
    //   G) detail ↔ resource_ref
    //   H) resource_ref ↔ provider
    //   I) provider ↔ provider_model_id
    // Between the other text fields stands one of fixed width (`process_pid`, `token_*`). In each
    // pair both variants have the same bytes together, and only the boundary between the two fields
    // differs.

    let mut failures: Vec<&'static str> = Vec::new();

    // Pair A: ts ↔ event_kind
    {
        let mut v1 = hash_base_event();
        v1.event_kind = "CD";
        let mut v2 = hash_base_event();
        v2.event_kind = "";
        assert_eq!(
            format!("{}{}", "AB", v1.event_kind),
            format!("{}{}", "ABCD", v2.event_kind),
            "A precondition: ts+event_kind byte-identical"
        );
        if compute_record_hash(0, "AB", &v1, 0, "prev", false)
            == compute_record_hash(0, "ABCD", &v2, 0, "prev", false)
        {
            failures.push("A: ts/event_kind");
        }
    }

    // Pair B: event_kind ↔ policy_hash
    {
        let mut v1 = hash_base_event();
        v1.event_kind = "AB";
        v1.policy_hash = "CD";
        let mut v2 = hash_base_event();
        v2.event_kind = "ABCD";
        v2.policy_hash = "";
        assert_eq!(
            format!("{}{}", v1.event_kind, v1.policy_hash),
            format!("{}{}", v2.event_kind, v2.policy_hash),
            "B precondition: event_kind+policy_hash byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("B: event_kind/policy_hash");
        }
    }

    // Pair C: policy_hash ↔ subject_id
    {
        let mut v1 = hash_base_event();
        v1.policy_hash = "AB";
        v1.subject_id = "CD";
        let mut v2 = hash_base_event();
        v2.policy_hash = "ABCD";
        v2.subject_id = "";
        assert_eq!(
            format!("{}{}", v1.policy_hash, v1.subject_id),
            format!("{}{}", v2.policy_hash, v2.subject_id),
            "C precondition: policy_hash+subject_id byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("C: policy_hash/subject_id");
        }
    }

    // Pair D: action ↔ decision
    {
        let mut v1 = hash_base_event();
        v1.action = "ai";
        v1.decision = "request";
        let mut v2 = hash_base_event();
        v2.action = "airequest";
        v2.decision = "";
        assert_eq!(
            format!("{}{}", v1.action, v1.decision),
            format!("{}{}", v2.action, v2.decision),
            "D precondition: action+decision byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("D: action/decision");
        }
    }

    // Pair E: decision ↔ reason_code
    {
        let mut v1 = hash_base_event();
        v1.decision = "AB";
        v1.reason_code = "CD";
        let mut v2 = hash_base_event();
        v2.decision = "ABCD";
        v2.reason_code = "";
        assert_eq!(
            format!("{}{}", v1.decision, v1.reason_code),
            format!("{}{}", v2.decision, v2.reason_code),
            "E precondition: decision+reason_code byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("E: decision/reason_code");
        }
    }

    // Pair F: reason_code ↔ detail
    {
        let mut v1 = hash_base_event();
        v1.reason_code = "AB";
        v1.detail = "CD";
        let mut v2 = hash_base_event();
        v2.reason_code = "ABCD";
        v2.detail = "";
        assert_eq!(
            format!("{}{}", v1.reason_code, v1.detail),
            format!("{}{}", v2.reason_code, v2.detail),
            "F precondition: reason_code+detail byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("F: reason_code/detail");
        }
    }

    // Pair G: detail ↔ resource_ref
    {
        let mut v1 = hash_base_event();
        v1.detail = "AB";
        v1.resource_ref = "CD";
        let mut v2 = hash_base_event();
        v2.detail = "ABCD";
        v2.resource_ref = "";
        assert_eq!(
            format!("{}{}", v1.detail, v1.resource_ref),
            format!("{}{}", v2.detail, v2.resource_ref),
            "G precondition: detail+resource_ref byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("G: detail/resource_ref");
        }
    }

    // Pair H: resource_ref ↔ provider
    {
        let mut v1 = hash_base_event();
        v1.resource_ref = "AB";
        v1.provider = "CD";
        let mut v2 = hash_base_event();
        v2.resource_ref = "ABCD";
        v2.provider = "";
        assert_eq!(
            format!("{}{}", v1.resource_ref, v1.provider),
            format!("{}{}", v2.resource_ref, v2.provider),
            "H precondition: resource_ref+provider byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("H: resource_ref/provider");
        }
    }

    // Pair I: provider ↔ provider_model_id
    {
        let mut v1 = hash_base_event();
        v1.provider = "AB";
        v1.provider_model_id = "CD";
        let mut v2 = hash_base_event();
        v2.provider = "ABCD";
        v2.provider_model_id = "";
        assert_eq!(
            format!("{}{}", v1.provider, v1.provider_model_id),
            format!("{}{}", v2.provider, v2.provider_model_id),
            "I precondition: provider+provider_model_id byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("I: provider/provider_model_id");
        }
    }

    assert!(
        failures.is_empty(),
        "the length does not count for pairs: {failures:?}. The length prefix of hash_str! is \
         missing for at least one of the listed pairs."
    );
}

#[test]
fn record_hash_macro_content_reflected_at_equal_length_tls() {
    // The 5 fields of TLS, all of them text.

    const _: () = assert!("AB".len() == "CD".len());

    let mut failures: Vec<&'static str> = Vec::new();

    // TLS: cert_chain_sha256
    {
        let mut v1 = hash_base_event_with_tls();
        v1.tls_info.as_mut().unwrap().cert_chain_sha256 = "AB";
        let mut v2 = hash_base_event_with_tls();
        v2.tls_info.as_mut().unwrap().cert_chain_sha256 = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("cert_chain_sha256");
        }
    }

    // TLS: tls_version
    {
        let mut v1 = hash_base_event_with_tls();
        v1.tls_info.as_mut().unwrap().tls_version = "AB";
        let mut v2 = hash_base_event_with_tls();
        v2.tls_info.as_mut().unwrap().tls_version = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("tls_version");
        }
    }

    // TLS: cipher_suite
    {
        let mut v1 = hash_base_event_with_tls();
        v1.tls_info.as_mut().unwrap().cipher_suite = "AB";
        let mut v2 = hash_base_event_with_tls();
        v2.tls_info.as_mut().unwrap().cipher_suite = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("cipher_suite");
        }
    }

    // TLS: sni
    {
        let mut v1 = hash_base_event_with_tls();
        v1.tls_info.as_mut().unwrap().sni = "AB";
        let mut v2 = hash_base_event_with_tls();
        v2.tls_info.as_mut().unwrap().sni = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("sni");
        }
    }

    // TLS: peer_addr
    {
        let mut v1 = hash_base_event_with_tls();
        v1.tls_info.as_mut().unwrap().peer_addr = "AB";
        let mut v2 = hash_base_event_with_tls();
        v2.tls_info.as_mut().unwrap().peer_addr = "CD";
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("peer_addr");
        }
    }

    assert!(
        failures.is_empty(),
        "the content does not count for TLS fields: {failures:?}. The hash over the bytes in \
         hash_str! is missing for at least one of these TLS fields."
    );
}

#[test]
fn record_hash_macro_length_prevents_field_boundary_collision_tls() {
    // The 4 pairs of TLS fields that stand next to each other in the hash:
    //   T1) cert_chain_sha256 ↔ tls_version
    //   T2) tls_version ↔ cipher_suite
    //   T3) cipher_suite ↔ sni
    //   T4) sni ↔ peer_addr

    let mut failures: Vec<&'static str> = Vec::new();

    // Pair T1: cert_chain_sha256 ↔ tls_version
    {
        let mut v1 = hash_base_event_with_tls();
        {
            let t = v1.tls_info.as_mut().unwrap();
            t.cert_chain_sha256 = "AB";
            t.tls_version = "CD";
        }
        let mut v2 = hash_base_event_with_tls();
        {
            let t = v2.tls_info.as_mut().unwrap();
            t.cert_chain_sha256 = "ABCD";
            t.tls_version = "";
        }
        assert_eq!(
            format!(
                "{}{}",
                v1.tls_info.as_ref().unwrap().cert_chain_sha256,
                v1.tls_info.as_ref().unwrap().tls_version
            ),
            format!(
                "{}{}",
                v2.tls_info.as_ref().unwrap().cert_chain_sha256,
                v2.tls_info.as_ref().unwrap().tls_version
            ),
            "T1 precondition: cert+version byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("T1: cert_chain_sha256/tls_version");
        }
    }

    // Pair T2: tls_version ↔ cipher_suite
    {
        let mut v1 = hash_base_event_with_tls();
        {
            let t = v1.tls_info.as_mut().unwrap();
            t.tls_version = "AB";
            t.cipher_suite = "CD";
        }
        let mut v2 = hash_base_event_with_tls();
        {
            let t = v2.tls_info.as_mut().unwrap();
            t.tls_version = "ABCD";
            t.cipher_suite = "";
        }
        assert_eq!(
            format!(
                "{}{}",
                v1.tls_info.as_ref().unwrap().tls_version,
                v1.tls_info.as_ref().unwrap().cipher_suite
            ),
            format!(
                "{}{}",
                v2.tls_info.as_ref().unwrap().tls_version,
                v2.tls_info.as_ref().unwrap().cipher_suite
            ),
            "T2 precondition: version+suite byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("T2: tls_version/cipher_suite");
        }
    }

    // Pair T3: cipher_suite ↔ sni
    {
        let mut v1 = hash_base_event_with_tls();
        {
            let t = v1.tls_info.as_mut().unwrap();
            t.cipher_suite = "AB";
            t.sni = "CD";
        }
        let mut v2 = hash_base_event_with_tls();
        {
            let t = v2.tls_info.as_mut().unwrap();
            t.cipher_suite = "ABCD";
            t.sni = "";
        }
        assert_eq!(
            format!(
                "{}{}",
                v1.tls_info.as_ref().unwrap().cipher_suite,
                v1.tls_info.as_ref().unwrap().sni
            ),
            format!(
                "{}{}",
                v2.tls_info.as_ref().unwrap().cipher_suite,
                v2.tls_info.as_ref().unwrap().sni
            ),
            "T3 precondition: suite+sni byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("T3: cipher_suite/sni");
        }
    }

    // Pair T4: sni ↔ peer_addr
    {
        let mut v1 = hash_base_event_with_tls();
        {
            let t = v1.tls_info.as_mut().unwrap();
            t.sni = "AB";
            t.peer_addr = "CD";
        }
        let mut v2 = hash_base_event_with_tls();
        {
            let t = v2.tls_info.as_mut().unwrap();
            t.sni = "ABCD";
            t.peer_addr = "";
        }
        assert_eq!(
            format!(
                "{}{}",
                v1.tls_info.as_ref().unwrap().sni,
                v1.tls_info.as_ref().unwrap().peer_addr
            ),
            format!(
                "{}{}",
                v2.tls_info.as_ref().unwrap().sni,
                v2.tls_info.as_ref().unwrap().peer_addr
            ),
            "T4 precondition: sni+peer_addr byte-identical"
        );
        if compute_record_hash(0, "ts", &v1, 0, "prev", false)
            == compute_record_hash(0, "ts", &v2, 0, "prev", false)
        {
            failures.push("T4: sni/peer_addr");
        }
    }

    assert!(
        failures.is_empty(),
        "the length does not count for TLS pairs: {failures:?}. The length prefix of hash_str! is \
         missing for at least one of these pairs of TLS fields."
    );
}

#[test]
fn tamper_old_record_fails_verification() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyDeny, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "abc123"))
        .expect("test: unexpected audit error");

    // Change the first record.
    store.records[0].event_kind = "TAMPERED".to_string();

    let err = store.verify_chain().unwrap_err();
    assert!(matches!(err, AuditError::RecordHashMismatch { seq: 0 }));
}

#[test]
fn deny_unknown_fields_rejects_extra_field() {
    // An unknown field is refused, so an extra one cannot come in unseen.
    let json = r#"[{
        "seq": 0, "ts": "2026-01-01T00:00:00Z",
        "event_kind": "TEST", "policy_hash": "h",
        "subject_id": "", "process_pid": 0,
        "action": "", "decision": "", "reason_code": "",
        "detail": "", "resource_ref": "", "provider": "", "provider_model_id": "",
        "token_in": 0, "token_out": 0, "token_total": 0,
        "prev_hash": "", "record_hash": "", "record_hmac": "",
        "hmac_present": false,
        "injected_field": "malicious"
    }]"#;
    let result: Result<Vec<AuditRecord>, _> = serde_json::from_str(json);
    assert!(
        result.is_err(),
        "an unknown field must be rejected (deny_unknown_fields)"
    );
    let err = result.unwrap_err().to_string();
    assert!(
        err.starts_with("unknown field `injected_field`, expected one of `seq`, `ts`, "),
        "the error message must name the unknown field, got: {err}"
    );
}

/// A complete record as JSON, without `tls_info`.
fn record_json_value() -> serde_json::Value {
    serde_json::json!({
        "seq": 0, "ts": "2026-01-01T00:00:00Z",
        "event_kind": "TEST", "policy_hash": "h",
        "subject_id": "", "process_pid": 0,
        "action": "", "decision": "", "reason_code": "",
        "detail": "", "resource_ref": "", "provider": "", "provider_model_id": "",
        "token_in": 0, "token_out": 0, "token_total": 0,
        "prev_hash": "", "record_hash": "", "record_hmac": "",
        "hmac_present": false
    })
}

/// `approved_by_subject_id` is no field of a record: reading refuses a record that has it, and the
/// message names the field.
#[test]
fn a_record_with_approved_by_subject_id_is_rejected_naming_the_field() {
    let mut v = record_json_value();
    v["approved_by_subject_id"] = serde_json::json!("");
    let err = serde_json::from_value::<AuditRecord>(v)
        .unwrap_err()
        .to_string();
    assert!(
        err.starts_with("unknown field `approved_by_subject_id`, expected one of `seq`, `ts`, "),
        "the removed field must be named as unknown, got: {err}"
    );
}

/// Counterpart: the same record without the field is read.
#[test]
fn the_same_record_without_approved_by_subject_id_parses() {
    serde_json::from_value::<AuditRecord>(record_json_value())
        .expect("a record without approved_by_subject_id parses");
}

#[test]
fn remove_record_fails_verification() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyDeny, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "abc123"))
        .expect("test: unexpected audit error");

    // Remove the record in the middle.
    store.records.remove(1);

    let err = store.verify_chain().unwrap_err();
    // Number 1 is expected, but the record has number 2.
    assert!(matches!(err, AuditError::SequenceMismatch { .. }));
}

#[test]
fn insert_record_fails_verification() {
    let mut store = AuditStore::new();
    store
        .append(&test_event(EventKind::PolicyActivated, "abc123"))
        .expect("test: unexpected audit error");
    store
        .append(&test_event(EventKind::PolicyAllow, "abc123"))
        .expect("test: unexpected audit error");

    // Insert a forged record in the middle.
    let fake = AuditRecord {
        seq: 1,
        ts: "2026-01-01T00:00:00Z".to_string(),
        event_kind: "FAKE".to_string(),
        policy_hash: "abc123".to_string(),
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
        prev_hash: store.records[0].record_hash.clone(),
        record_hash: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        record_hmac: String::new(),
        hmac_present: false,
        tls_info: None,
    };
    store.records.insert(1, fake);

    let err = store.verify_chain().unwrap_err();
    assert!(matches!(
        err,
        AuditError::RecordHashMismatch { .. } | AuditError::PrevHashMismatch { .. }
    ));
}

#[test]
fn record_hash_is_deterministic() {
    let e = EventText {
        event_kind: "TEST",
        policy_hash: "ph",
        subject_id: "sid",
        action: "act",
        decision: "deny",
        reason_code: "rc",
        detail: "det",
        resource_ref: "",
        provider: "prov",
        provider_model_id: "pm",
        token_in: 10,
        token_out: 20,
        token_total: 30,
        tls_info: None,
    };
    let hash1 = compute_record_hash(0, "2026-01-01T00:00:00Z", &e, 0, "prev", false);
    let hash2 = compute_record_hash(0, "2026-01-01T00:00:00Z", &e, 0, "prev", false);
    assert_eq!(hash1, hash2);
    assert_eq!(hash1.len(), 64);
}

// What `compute_record_hash` must give, computed with another SHA-256 (`sha256sum` of coreutils)
// over the bytes of `AUDIT_HMAC_SPEC` §2.1: never adapt these values to the code. Every text field
// has a value of its own that is not empty, and `resource_ref` has a character of two bytes, since
// the length counts bytes. The two cases cover both values of `hmac_present` and a record with and
// without TLS.
const KAT_PREV_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const KAT_RECORD_HASH_WITHOUT_TLS: &str =
    "5348e96e60242f82cc53e8ccac99a5d6a039e367f401ba20a8b7117169f954a3";
const KAT_RECORD_HASH_WITH_TLS: &str =
    "35bed32f91f47c40d1f90387954a0e2235f336a26f1e46269ec2e9ad1b9ea396";

fn kat_event(tls_info: Option<TlsAuditInfo<'static>>) -> EventText<'static> {
    EventText {
        event_kind: "KAT_EVENT",
        policy_hash: "ph-kat",
        subject_id: "uid:4242",
        action: "ai.request",
        decision: "allow",
        reason_code: "CAPABILITY_MATCHED",
        detail: "capability:cap_kat",
        resource_ref: "dst_kät",
        provider: "anthropic",
        provider_model_id: "anthropic:claude-kat",
        token_in: 11,
        token_out: 22,
        token_total: 33,
        tls_info,
    }
}

#[test]
fn record_hash_known_answer_without_tls() {
    let hash = compute_record_hash(
        7,
        "2026-10-01T12:34:56Z",
        &kat_event(None),
        4321,
        KAT_PREV_HASH,
        true,
    );
    assert_eq!(hash, KAT_RECORD_HASH_WITHOUT_TLS);
}

#[test]
fn record_hash_known_answer_with_tls() {
    let tls = TlsAuditInfo {
        cert_chain_sha256: "certsha-kat",
        tls_version: "TLSv1.3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "api.kat.example",
        peer_addr: "203.0.113.7:443",
    };
    let hash = compute_record_hash(
        7,
        "2026-10-01T12:34:56Z",
        &kat_event(Some(tls)),
        4321,
        KAT_PREV_HASH,
        false,
    );
    assert_eq!(hash, KAT_RECORD_HASH_WITH_TLS);
}

// ── Loading and saving the chain ─────────────────────────────────

#[path = "audit_load_save_tests.rs"]
mod load_save;

// ── Reading and writing timestamps ───────────────────────────────

#[path = "audit_timestamps_tests.rs"]
mod timestamps;

// ── HMAC: tampering, a wrong key and stripping ───────────────────

#[path = "audit_chain_hmac_tests.rs"]
mod chain_hmac;

/// The HMAC key of the cells.
const TEST_HMAC_KEY: [u8; 32] = [0xAA; 32];
const WRONG_HMAC_KEY: [u8; 32] = [0xBB; 32];

// ── Property tests ───────────────────────────────────────
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // An input that is read has exactly 20 bytes, ends with 'Z' and has the right separators,
        // and reading it again gives the same.
        #[test]
        fn fuzz_parse_rfc3339_postconditions(input in "\\PC*") {
            match parse_rfc3339_to_epoch(&input) {
                Some(epoch) => {
                    prop_assert_eq!(input.len(), 20,
                        "Some returned for non-20-byte input: {:?}", input);
                    prop_assert!(input.ends_with('Z'),
                        "Some returned for non-Z input: {:?}", input);
                    let b = input.as_bytes();
                    prop_assert_eq!(b[4], b'-', "separator mismatch at pos 4");
                    prop_assert_eq!(b[7], b'-', "separator mismatch at pos 7");
                    prop_assert_eq!(b[10], b'T', "separator mismatch at pos 10");
                    prop_assert_eq!(b[13], b':', "separator mismatch at pos 13");
                    prop_assert_eq!(b[16], b':', "separator mismatch at pos 16");
                    // The same again.
                    prop_assert_eq!(parse_rfc3339_to_epoch(&input), Some(epoch),
                        "non-deterministic for input: {:?}", input);
                }
                None => {
                    // Nothing to check here; what counts is that no input panics.
                }
            }
        }

        // Every instant of the years 1900 to 2400 reads as the sum of its days, a second method
        // next to the algorithm of Hinnant: the years since 1970, the months before it and the days
        // before it. A day behind the end of its month and a year before 1970 are no instant.
        // Fixture trap: the days go up to 31 in every month, so such days do occur.
        #[test]
        fn parse_rfc3339_agrees_with_a_sum_of_days(
            year in 1900u64..=2400,
            month in 1usize..=12,
            day in 1u64..=31,
            hour in 0u64..=23,
            minute in 0u64..=59,
            second in 0u64..=59,
        ) {
            let leap = |y: u64| {
                y.is_multiple_of(400) || (y.is_multiple_of(4) && !y.is_multiple_of(100))
            };
            let month_days = |y: u64| -> [u64; 12] {
                [31, if leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            };
            let s = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
            let expected = (year >= 1970 && day <= month_days(year)[month - 1]).then(|| {
                let days = (1970..year).map(|y| if leap(y) { 366 } else { 365 }).sum::<u64>()
                    + month_days(year)[..month - 1].iter().sum::<u64>()
                    + (day - 1);
                days * 86_400 + hour * 3600 + minute * 60 + second
            });
            prop_assert_eq!(parse_rfc3339_to_epoch(&s), expected, "{}", s);
        }

        // `release.rs::hex_decode`: the result has half the length of the input and gives it back.
        #[test]
        fn fuzz_hex_to_bytes_invariant(input in "\\PC*") {
            if let Ok(bytes) = crate::release::hex_decode(&input) {
                prop_assert_eq!(bytes.len(), input.len() / 2,
                    "hex_decode output length mismatch for input len {}", input.len());
                let re_encoded: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                prop_assert_eq!(re_encoded, input.to_ascii_lowercase(),
                    "hex_decode value roundtrip mismatch");
            }
        }

        // The same input gives the same hash.
        #[test]
        fn prop_compute_record_hash_deterministic(
            seq in any::<u64>(),
            ts in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
            kind in "[a-zA-Z_]{1,20}",
            detail in "\\PC{0,50}",
            prev_hash in "[a-f0-9]{64}",
            pid in any::<u32>(),
        ) {
            let event = EventText {
                event_kind: &kind,
                policy_hash: "ph",
                subject_id: "test-sub",
                action: "test-act",
                decision: "allow",
                reason_code: "",
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            };
            let h1 = compute_record_hash(seq, &ts, &event, pid, &prev_hash, false);
            let h2 = compute_record_hash(seq, &ts, &event, pid, &prev_hash, false);
            prop_assert_eq!(&h1, &h2, "compute_record_hash not deterministic");
            // SHA-256 in hex has 64 characters.
            prop_assert_eq!(h1.len(), 64, "hash length must be 64 hex chars");
            prop_assert!(h1.chars().all(|c| c.is_ascii_hexdigit()),
                "hash contains non-hex chars: {h1}");
        }

        /// An HMAC verifies with the key that made it, for any input.
        #[test]
        fn prop_hmac_roundtrip(
            hash in "[a-f0-9]{64}",
            key in proptest::collection::vec(any::<u8>(), 32..=32)
        ) {
            let key_arr: [u8; 32] = key.try_into().unwrap();
            let hmac_hex = compute_record_hmac(&hash, &key_arr);
            assert!(verify_record_hmac(&hash, &hmac_hex, &key_arr),
                "HMAC roundtrip failed for hash={hash}");
        }

        /// With another key it does not verify.
        #[test]
        fn prop_hmac_wrong_key_rejects(
            hash in "[a-f0-9]{64}",
            key1 in proptest::collection::vec(any::<u8>(), 32..=32),
            key2 in proptest::collection::vec(any::<u8>(), 32..=32)
        ) {
            prop_assume!(key1 != key2);
            let k1: [u8; 32] = key1.try_into().unwrap();
            let k2: [u8; 32] = key2.try_into().unwrap();
            let hmac_hex = compute_record_hmac(&hash, &k1);
            assert!(!verify_record_hmac(&hash, &hmac_hex, &k2),
                "Wrong key should not verify");
        }
    }
}

// ── Merging, saving and appending to the file ────────────────────

#[path = "audit_merge_persist_tests.rs"]
mod merge_persist;

/// The `event_kind` of each record of the chain in `path`, in their order.
fn kinds_on_disk(path: &std::path::Path, key: Option<&[u8; 32]>) -> Vec<String> {
    AuditStore::load_from_file(path, key)
        .expect("the chain loads")
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

// ── A corrupt file, the full check and restoring the file ────────

#[path = "audit_disk_resilience_tests.rs"]
mod disk_resilience;

/// Reason and detail of the last record of the chain in `path`.
fn last_reason_and_detail(path: &std::path::Path, key: Option<&[u8; 32]>) -> (String, String) {
    let disk = AuditStore::load_from_file(path, key).expect("the chain loads");
    let last = disk.records().last().expect("the chain carries a record");
    (last.reason_code.clone(), last.detail.clone())
}

// ── Appending, invariants, `ct_eq`, the open run and conversion ──

#[path = "audit_chain_checks_tests.rs"]
mod chain_checks;

// ── I-44: the sanitizing in `push_record` ────────────────────────

#[path = "audit_i44_central_sanitize_tests.rs"]
mod i44_central_sanitize;

// ── I-44: the fields of a record, and a foreign file ─────────────

#[path = "audit_i44_record_fields_tests.rs"]
mod i44_record_fields;

// ── The core of the rotation and the buffer of a request ─────────

#[path = "audit_rotation_core_tests.rs"]
mod rotation_core;

// These are visible only inside `audit`.
use super::rotation::{
    build_and_persist_rotation, check_seam, gap_detail, parse_archive_first_seq, read_capped_line,
    rotate_scanned, rotate_tmp_path, scan_audit_file_streaming, verify_archive_dir,
    verify_chain_with_archives, ArchivedSegment, ChainSeam, RotateError, RotationAnchorSnapshot,
    RotationFailure, RotationRecovery, RotationReport,
};

/// The HMAC key of the rotation cells (I-39); its value does not matter.
const ROT_TEST_KEY: [u8; 32] = [7u8; 32];

/// Builds a store in memory: first `events` (kind, detail) as text, on the way of foreign records
/// (`append_external_record`), so that a kind which is only read works too, then `filler` records
/// of the kind `POLICY_DENY`. Nothing is written to disk.
fn build_rotation_store(
    events: &[(&str, &str)],
    filler: usize,
    key: Option<[u8; 32]>,
) -> AuditStore {
    let mut store = AuditStore::new();
    if let Some(k) = key {
        store.set_hmac_key(k);
    }
    for (kind, detail) in events {
        let mut ev = text_event(kind, "ph");
        ev.detail = detail;
        store
            .append_external_record(&ev, now_rfc3339(), std::process::id())
            .expect("test: unexpected audit error");
    }
    for _ in 0..filler {
        store
            .append(&test_event(EventKind::PolicyDeny, "ph"))
            .expect("test: unexpected audit error");
    }
    store
}

/// The text with which serde refuses a line because of the unknown field `field`, taken from the
/// record itself and not on the way the gateway reads a file.
fn unknown_field_cause(line: &str, field: &str) -> String {
    let cause = serde_json::from_str::<AuditRecord>(line)
        .expect_err("fixture: the line carries an unknown field")
        .to_string();
    let want = format!("unknown field `{field}`, expected one of `seq`, `ts`, ");
    assert!(cause.starts_with(&want), "fixture: {cause}");
    cause
}

/// Scan and core of the rotation by the CLI, joined as in `rotate_audit_for_cap`
/// (`rotate_scanned`), but without its check for a daemon, its lock, its recovery and its check of
/// the tail anchor: so the core also gets chains that the CLI refuses before it (empty, or cut off
/// at the end). Those four steps have cells of their own that go the way of the program. The pivot
/// names the operator `uid:test`.
fn rotate_via_scan(
    path: &std::path::Path,
    archive_dir: &std::path::Path,
    key: &[u8; 32],
) -> Result<RotationReport, RotateError> {
    let scan = scan_audit_file_streaming(path, key, &Sink::Direct)?;
    rotate_scanned(
        path,
        archive_dir,
        &scan,
        key,
        RotationTrigger::Manual {
            subject_id: "uid:test",
        },
    )
}

// ── The policy anchor and what the merge refuses ─────────────────

#[path = "audit_anchor_merge_tests.rs"]
mod anchor_merge;

// ── The audit lock and held mode ─────────────────────────────────

#[path = "audit_lock_modes_tests.rs"]
mod lock_modes;

// ── Merging with a different disk, and conflicts of anchors ──────

#[path = "audit_disk_merge_tests.rs"]
mod disk_merge;

/// The `record_hash` of each record in their order, which tells the records apart.
fn record_hashes(store: &AuditStore) -> Vec<String> {
    store
        .records()
        .iter()
        .map(|r| r.record_hash.clone())
        .collect()
}

// ── Discarding what is unsaved behind a mark ─────────────────────

#[path = "audit_discard_unsaved_tests.rs"]
mod discard_unsaved;

// ── The rotation keeps the anchors ───────────────────────────────

#[path = "audit_rotation_anchors_tests.rs"]
mod rotation_anchors;

// ── What rotation and scan refuse: file, line and folder ─────────

#[path = "audit_rotation_refusals_tests.rs"]
mod rotation_refusals;

// ── Another key, tampering and more branches of the scan ─────────

#[path = "audit_scan_branches_tests.rs"]
mod scan_branches;

// ── The chain across the archives back to genesis ────────────────

#[path = "audit_cross_archive_tests.rs"]
mod cross_archive;

// ── The types of the records ──────────────────────────────────────

/// Every kind exactly once, the four of the feature last. `event_kind_index` has no catch-all arm,
/// so a new or removed variant breaks the build; a variant that is missing in this list leaves a
/// gap in the indexes, or a wording of the chain without a variant.
fn every_event_kind() -> Vec<EventKind> {
    [
        &[
            EventKind::GatewayInit,
            EventKind::GatewayStarted,
            EventKind::GatewayStopped,
            EventKind::GatewayCrashDetected,
            EventKind::GatewayAuditFailure,
            EventKind::GatewayShutdownRequested,
            EventKind::GatewayStartRejected,
            EventKind::GatewayRootOverride,
            EventKind::ShutdownDenied,
            EventKind::SelfIntegrityFailed,
            EventKind::PolicyActivated,
            EventKind::PolicyUpdated,
            EventKind::PolicyAllow,
            EventKind::PolicyDeny,
            EventKind::PolicyUnpinnedEntry,
            EventKind::PolicyNonPublicIpsAllowed,
            EventKind::ProviderRollback,
            EventKind::KillSwitchArmed,
            EventKind::KillSwitchTriggered,
            EventKind::KillSwitchReleased,
            EventKind::KillSwitchReload,
            EventKind::KillSwitchResetOnAuditReset,
            EventKind::RecoveryFailed,
            EventKind::RecoveryDiscarded,
            EventKind::PassphraseChanged,
            EventKind::PassphraseChangeFailed,
            EventKind::PassphraseRecovered,
            EventKind::PassphraseRecoveryFailed,
            EventKind::RecoveryKeyReplaced,
            EventKind::RecoveryKeyReplaceFailed,
            EventKind::SecretStoreRead,
            EventKind::SecretStoreWrite,
            EventKind::SecretStoreDelete,
            EventKind::SecretStoreFailed,
            EventKind::SecretStoreRejected,
            EventKind::SecretStoreDecryptFail,
            EventKind::SecretStoreLoadRejected,
            EventKind::SecretStoreRollbackDetected,
            EventKind::SecretStoreRecoveryGap,
            EventKind::SecretStoreReanchored,
            EventKind::AuditRotationPivot,
            EventKind::AuditCapWarn,
            EventKind::AuditMergeSkipped,
            EventKind::ProxyRequestDeny,
            EventKind::AiRequestIntent,
            EventKind::AiRequestResult,
            EventKind::AiRequestDeny,
            EventKind::PayloadTooLarge,
            EventKind::RuntimeExceeded,
            EventKind::NetEgressAllow,
            EventKind::NetEgressDeny,
            EventKind::TunnelOpen,
            EventKind::TunnelClose,
            EventKind::BindIntent,
            EventKind::BindResult,
            EventKind::BindDeny,
            EventKind::SessionUnlocked,
            EventKind::SessionLocked,
            EventKind::AuditFileRestored,
            EventKind::AuditRecordsLost,
        ][..],
        #[cfg(feature = "mock-connector")]
        &[
            EventKind::MockProviderActive,
            EventKind::MockRequestIntent,
            EventKind::MockRequestResult,
            EventKind::MockRequestDeny,
        ][..],
    ]
    .concat()
}

fn event_kind_index(kind: EventKind) -> usize {
    match kind {
        EventKind::GatewayInit => 0,
        EventKind::GatewayStarted => 1,
        EventKind::GatewayStopped => 2,
        EventKind::GatewayCrashDetected => 3,
        EventKind::GatewayAuditFailure => 4,
        EventKind::GatewayShutdownRequested => 5,
        EventKind::GatewayStartRejected => 6,
        EventKind::GatewayRootOverride => 7,
        EventKind::ShutdownDenied => 8,
        EventKind::SelfIntegrityFailed => 9,
        EventKind::PolicyActivated => 10,
        EventKind::PolicyUpdated => 11,
        EventKind::PolicyAllow => 12,
        EventKind::PolicyDeny => 13,
        EventKind::PolicyUnpinnedEntry => 14,
        EventKind::PolicyNonPublicIpsAllowed => 15,
        EventKind::ProviderRollback => 16,
        EventKind::KillSwitchArmed => 17,
        EventKind::KillSwitchTriggered => 18,
        EventKind::KillSwitchReleased => 19,
        EventKind::KillSwitchReload => 20,
        EventKind::KillSwitchResetOnAuditReset => 21,
        EventKind::RecoveryFailed => 22,
        EventKind::RecoveryDiscarded => 23,
        EventKind::PassphraseChanged => 24,
        EventKind::PassphraseChangeFailed => 25,
        EventKind::PassphraseRecovered => 26,
        EventKind::PassphraseRecoveryFailed => 27,
        EventKind::RecoveryKeyReplaced => 28,
        EventKind::RecoveryKeyReplaceFailed => 29,
        EventKind::SecretStoreRead => 30,
        EventKind::SecretStoreWrite => 31,
        EventKind::SecretStoreDelete => 32,
        EventKind::SecretStoreFailed => 33,
        EventKind::SecretStoreRejected => 34,
        EventKind::SecretStoreDecryptFail => 35,
        EventKind::SecretStoreLoadRejected => 36,
        EventKind::SecretStoreRollbackDetected => 37,
        EventKind::SecretStoreRecoveryGap => 38,
        EventKind::SecretStoreReanchored => 39,
        EventKind::AuditRotationPivot => 40,
        EventKind::AuditCapWarn => 41,
        EventKind::AuditMergeSkipped => 42,
        EventKind::ProxyRequestDeny => 43,
        EventKind::AiRequestIntent => 44,
        EventKind::AiRequestResult => 45,
        EventKind::AiRequestDeny => 46,
        EventKind::PayloadTooLarge => 47,
        EventKind::RuntimeExceeded => 48,
        EventKind::NetEgressAllow => 49,
        EventKind::NetEgressDeny => 50,
        EventKind::TunnelOpen => 51,
        EventKind::TunnelClose => 52,
        EventKind::BindIntent => 53,
        EventKind::BindResult => 54,
        EventKind::BindDeny => 55,
        EventKind::SessionUnlocked => 56,
        EventKind::SessionLocked => 57,
        EventKind::AuditFileRestored => 58,
        EventKind::AuditRecordsLost => 59,
        #[cfg(feature = "mock-connector")]
        EventKind::MockProviderActive => 60,
        #[cfg(feature = "mock-connector")]
        EventKind::MockRequestIntent => 61,
        #[cfg(feature = "mock-connector")]
        EventKind::MockRequestResult => 62,
        #[cfg(feature = "mock-connector")]
        EventKind::MockRequestDeny => 63,
    }
}

// ── The wording of the types in the chain ────────────────────────

#[path = "audit_record_types_tests.rs"]
mod record_types;

// ── The cap and its hardening ────────────────────────────────────

#[path = "audit_cap_tests.rs"]
mod cap;
