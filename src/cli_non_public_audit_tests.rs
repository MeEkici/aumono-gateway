//! The records about non-public addresses when a policy is activated: one for each destination with
//! its id, its host and the addresses outside the public space, an IP as host before the pins, also
//! IPv6; none without such an address; the chain stays valid, and a long detail is cut off.
//! Included via `#[path]` in `cli_tests.rs` (`mod non_public_audit`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- `emit_non_public_ips_audits` (I-24) --

/// The checked policy of `confirm_policy_json` with the change `mutation`; if it does not load, the
/// fixture fails here.
fn h11_policy(
    mutation: impl FnOnce(&mut serde_json::Value),
) -> crate::policy_schema::CheckedPolicy {
    crate::policy_schema::Policy::parse_checked(&confirm_policy_json(mutation))
        .expect("fixture: the policy loads")
}

#[test]
fn h11_emit_non_public_ips_private_pin_emits_with_detail() {
    // A non-public pin gives 1 record with the hash of the policy and the entry, the host and the
    // pin.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["127.0.0.1"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(audit.records().len(), 1);
    let rec = &audit.records()[0];
    assert_eq!(rec.event_kind, "POLICY_NON_PUBLIC_IPS_ALLOWED");
    assert_eq!(rec.policy_hash, policy.hash());
    assert_eq!(rec.subject_id, "system");
    assert_eq!(rec.action, "policy.activate");
    assert!(
        rec.detail.contains("pin:127.0.0.1"),
        "detail must contain pin:127.0.0.1, got: {}",
        rec.detail
    );
    assert!(
        rec.detail.contains("entry_id:dst_test"),
        "detail must contain entry_id:dst_test, got: {}",
        rec.detail
    );
    assert!(
        rec.detail.contains("host:api.example.com"),
        "detail must contain host:api.example.com"
    );
}

#[test]
fn h11_emit_non_public_ips_public_only_no_emit() {
    // Only public addresses give no record.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["8.8.8.8"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records().len(),
        0,
        "public IPs with flag=true must not emit audit"
    );
}

#[test]
fn h11_emit_non_public_ips_host_literal_emits() {
    // A non-public IP as host gives a record with "host:<ip>".
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["host"] = serde_json::json!("127.0.0.1");
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(audit.records().len(), 1);
    // Fixture trap: `host:` is in the detail as the field of the entry too, so only the whole
    // detail shows the IP in the list.
    assert_eq!(
        audit.records()[0].detail,
        "entry_id:dst_test host:127.0.0.1 non_public:[host:127.0.0.1]"
    );
}

#[test]
fn h11_emit_non_public_ips_mixed_host_and_pin_single_audit() {
    // If both the host and a pin are non-public, there is 1 record for the entry with both in its
    // detail.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["host"] = serde_json::json!("127.0.0.1");
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["10.0.0.1"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(
        audit.records().len(),
        1,
        "exactly one audit record per entry"
    );
    // Fixture trap: `host:` is in the detail as the field of the entry too, so only the whole
    // detail shows both addresses in the list, the host first.
    assert_eq!(
        audit.records()[0].detail,
        "entry_id:dst_test host:127.0.0.1 non_public:[host:127.0.0.1,pin:10.0.0.1]"
    );
}

#[test]
fn emit_non_public_ips_lists_an_ipv6_pin_outside_the_public_space() {
    // One site-local and one public IPv6 pin give a record that names only the site-local one.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["ip_pins"] =
            serde_json::json!(["fec0::1", "2001:4860:4860::8888"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    let details: Vec<&str> = audit.records().iter().map(|r| r.detail.as_str()).collect();
    assert_eq!(
        details,
        ["entry_id:dst_test host:api.example.com non_public:[pin:fec0::1]"]
    );
}

#[test]
fn h11_emit_non_public_ips_empty_allowlist_no_op() {
    // An empty allowlist gives no record.
    // Fixture trap: a capability for the network needs a list of destinations, so the policy has
    // none.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"] = serde_json::json!([]);
        v["capabilities"] = serde_json::json!([]);
        v["roles"][0]["capability_refs"] = serde_json::json!([]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(audit.records().len(), 0, "empty allowlist → no audit");
}

#[test]
fn h11_emit_non_public_ips_multiple_entries_per_entry_audit() {
    // 2 entries with non-public addresses give 2 records, each with its own entry_id.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"] = serde_json::json!([
            { "id": "dst_a", "host": "api.example.com", "port": 443, "ip_pins": ["127.0.0.1"], "cert_fingerprints": [] },
            { "id": "dst_b", "host": "api2.example.com", "port": 443, "ip_pins": ["10.0.0.1"], "cert_fingerprints": [] }
        ]);
        v["capabilities"][0]["scope"]["destinations"] = serde_json::json!(["dst_a", "dst_b"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    assert_eq!(audit.records().len(), 2, "2 Entries non-public → 2 Audits");
    assert!(audit.records()[0].detail.contains("entry_id:dst_a"));
    assert!(audit.records()[1].detail.contains("entry_id:dst_b"));
}

// The records are sanitized in `audit_append.rs::push_record` (I-44, AUDIT_HMAC_SPEC §6). Id and
// host are checked when the policy is loaded (`policy_schema.rs::validate_policy_id`,
// `CheckedHost`); the detail gets longer with each pin.

#[test]
fn h11_emit_non_public_ips_chain_remains_verifiable() {
    // The chain verifies, and the detail is the expected one.
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["127.0.0.1"]);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("chain valid after sanitize with normal entry");
    let rec = &audit.records()[0];
    assert_eq!(
        rec.detail,
        "entry_id:dst_test host:api.example.com non_public:[pin:127.0.0.1]"
    );
}

#[test]
fn h11_emit_non_public_ips_caps_a_detail_of_many_pins() {
    // A detail that is too long for a field of a record is cut off: its first 512 bytes, which are
    // all printable here, and "...".
    let pins: Vec<String> = (1..=40).map(|n| format!("10.0.0.{n}")).collect();
    let policy = h11_policy(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(pins);
    });
    let mut audit = AuditStore::new();
    crate::cli_util::emit_non_public_ips_audits(&policy, &mut audit, "system")
        .expect("test: unexpected audit error");
    let full = format!(
        "entry_id:dst_test host:api.example.com non_public:[{}]",
        pins.iter()
            .map(|pin| format!("pin:{pin}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(full.len() > 512, "fixture: the detail exceeds the cap");
    assert_eq!(audit.records().len(), 1);
    assert_eq!(audit.records()[0].detail, format!("{}...", &full[..512]));
}
