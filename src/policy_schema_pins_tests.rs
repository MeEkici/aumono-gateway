//! The pins of an allowlist entry: IP addresses and certificate fingerprints, which entries have
//! none, and what `require_cert_fingerprints` demands.
//! Included via `#[path]` in `policy_schema_tests.rs` (`mod pins`). ⛔ PATH TRAP: `super::` is
//! `policy_schema::tests` here, NOT `policy_schema`.

use super::*;

// -- IP pins --

#[test]
fn allowlist_invalid_ip_pin_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["not-an-ip"]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("ip_pins[0]", "invalid IP address"));
}

#[test]
fn allowlist_empty_ip_pin_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!([""]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("ip_pins[0]", "invalid IP address"));
}

#[test]
fn allowlist_valid_ipv4_pin_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["1.2.3.4"]);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "valid IPv4 pin must be accepted"
    );
}

// -- Certificate fingerprints --

/// A fingerprint in the wrong form does not load: 64 characters of which the last is no hex, 63 and
/// 65 characters. The message names entry, place and rule, never the value.
///
/// Fixture trap: a valid one comes first, so the wrong one is at place 1.
#[test]
fn a_fingerprint_out_of_form_names_its_place_and_never_its_value() {
    let hex = "abcdef0123456789".repeat(4);
    let short = hex[..63].to_string();
    for wrong in [format!("{short}g"), short, format!("{hex}0")] {
        let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
        v["network"]["allowlist"][0]["cert_fingerprints"] = serde_json::json!([hex, wrong]);
        let error = Policy::parse(&v.to_string()).expect_err("out of form");
        assert_eq!(
            error.to_string(),
            "validation error: network.allowlist[id=dst_anthropic_443].cert_fingerprints[1] - \
             must be 64 hex characters (SHA-256)",
            "{wrong}"
        );
    }
}

#[test]
fn allowlist_valid_cert_fingerprint_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    v["network"]["allowlist"][0]["cert_fingerprints"] = serde_json::json!([fp]);
    let policy =
        Policy::parse(&v.to_string()).expect("valid 64-char hex fingerprint must be accepted");
    assert_eq!(
        policy.network.allowlist[0].cert_fingerprints,
        vec![fp],
        "parsed fingerprint must match input — a serde bug silently dropping \
         the field would make this test RED"
    );
}

#[test]
fn allowlist_empty_cert_fingerprints_accepted() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["cert_fingerprints"] = serde_json::json!([]);
    let policy = Policy::parse(&v.to_string())
        .expect("empty cert_fingerprints must be accepted (no pinning)");
    assert!(
        policy.network.allowlist[0].cert_fingerprints.is_empty(),
        "explicit empty array must result in empty vec in struct"
    );
}

#[test]
fn allowlist_missing_cert_fingerprints_defaults_to_empty() {
    // Without the field the list is empty, and nothing is pinned.
    let v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let policy = Policy::parse(&v.to_string()).unwrap();
    assert!(
        policy.network.allowlist[0].cert_fingerprints.is_empty(),
        "missing cert_fingerprints must default to empty vec"
    );
}

// -- unpinned_entries() --
#[test]
fn unpinned_entries_returns_only_unpinned() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    // The first entry has no fingerprints, the second has one.
    let pinned_entry = serde_json::json!({
        "id": "dst_pinned",
        "host": "pinned.example.com",
        "port": 443,
        "ip_pins": [],
        "cert_fingerprints": ["a".repeat(64)]
    });
    v["network"]["allowlist"]
        .as_array_mut()
        .unwrap()
        .push(pinned_entry);
    let policy = Policy::parse(&v.to_string()).unwrap();

    let unpinned = policy.unpinned_entries();
    assert_eq!(
        unpinned.len(),
        1,
        "exactly 1 entry without cert_fingerprints, got {}",
        unpinned.len()
    );
    assert_eq!(unpinned[0].id, "dst_anthropic_443", "unpinned entry ID");
    assert_eq!(unpinned[0].host, "api.anthropic.com", "unpinned entry host");
}

#[test]
fn unpinned_entries_empty_when_all_pinned() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["cert_fingerprints"] = serde_json::json!(["a".repeat(64)]);
    let policy = Policy::parse(&v.to_string()).unwrap();

    let unpinned = policy.unpinned_entries();
    assert!(
        unpinned.is_empty(),
        "all entries pinned → unpinned_entries must be empty, got {:?}",
        unpinned
    );
}

// -- require_cert_fingerprints --
#[test]
fn require_cert_fingerprints_rejects_unpinned_entry() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["require_cert_fingerprints"] = serde_json::json!(true);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        bad_entry(
            "cert_fingerprints",
            "require_cert_fingerprints is true but entry has no fingerprints"
        )
    );
}

#[test]
fn require_cert_fingerprints_accepts_all_pinned() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    let fp = "a".repeat(64);
    v["network"]["require_cert_fingerprints"] = serde_json::json!(true);
    v["network"]["allowlist"][0]["cert_fingerprints"] = serde_json::json!([&fp]);
    let policy =
        Policy::parse(&v.to_string()).expect("all entries pinned + require=true must be accepted");
    assert!(
        policy.network.require_cert_fingerprints,
        "require_cert_fingerprints must be true in parsed struct"
    );
    assert_eq!(
        policy.network.allowlist[0].cert_fingerprints,
        vec![fp],
        "fingerprint must survive parse round-trip into struct"
    );
}

#[test]
fn require_cert_fingerprints_false_allows_unpinned() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["require_cert_fingerprints"] = serde_json::json!(false);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "require=false must accept unpinned entries"
    );
}

/// If pins are required, no capability for `net.tunnel` loads, since a tunnel checks no
/// certificate. This holds even if its destination has pins, put there by hand or because a service
/// uses the same destination. The message names the first such capability in the order of the
/// policy, before any entry without pins. Without the requirement each of these policies loads.
#[test]
fn require_cert_fingerprints_rejects_every_tunnel() {
    let pin = serde_json::json!(["a".repeat(64)]);
    let tunnel = || -> serde_json::Value {
        serde_json::from_str(&tunnel_policy_json("dst", "dst")).expect("fixture: JSON")
    };
    let mut pinned_tunnel = tunnel();
    pinned_tunnel["network"]["allowlist"][0]["cert_fingerprints"] = pin.clone();
    let mut shared: serde_json::Value =
        serde_json::from_str(POLICY_EGRESS_ANTHROPIC).expect("fixture: JSON");
    shared["network"]["allowlist"][0]["cert_fingerprints"] = pin;
    shared["roles"][0]["capability_refs"]
        .as_array_mut()
        .expect("fixture: the role names its capabilities")
        .push("cap_t".into());
    shared["capabilities"]
        .as_array_mut()
        .expect("fixture: the capabilities are a list")
        .push(serde_json::json!({
            "id": "cap_t", "action": "net.tunnel",
            "scope": { "destinations": ["dst_anthropic_443"] },
            "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1048576,
                        "max_runtime_ms": 30000, "max_output_bytes": 1048576 },
            "ttl_seconds": 0
        }));
    let mut two_tunnels = tunnel();
    let second = two_tunnels["capabilities"][0].clone();
    two_tunnels["capabilities"]
        .as_array_mut()
        .expect("fixture: the capabilities are a list")
        .push(serde_json::json!({ "id": "cap_u", "action": "net.tunnel",
            "scope": second["scope"], "limits": second["limits"], "ttl_seconds": 0 }));
    two_tunnels["roles"][0]["capability_refs"]
        .as_array_mut()
        .expect("fixture: the role names its capabilities")
        .push("cap_u".into());
    let reason = "require_cert_fingerprints is true but a tunnel checks no certificate: \
                  the tool encrypts end to end";
    let mut wrong = Vec::new();
    for (label, mut policy) in [
        ("target of a tunnel with pins", pinned_tunnel),
        ("service target with pins, named by the tunnel too", shared),
        ("target of a tunnel without pins", tunnel()),
        ("two tunnels, the first one is named", two_tunnels),
    ] {
        assert!(
            Policy::parse(&policy.to_string()).is_ok(),
            "fixture: without the requirement {label} loads"
        );
        policy["network"]["require_cert_fingerprints"] = serde_json::json!(true);
        match Policy::parse(&policy.to_string()).map(|_| ()) {
            Err(PolicyError::InvalidValue { field, reason: why })
                if field == "capabilities[id=cap_t].action" && why == reason => {}
            other => wrong.push(format!("{label}: {other:?}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The ONE rule for a SHA-256 in hex, shared by the policy, the route for pins and the
/// confirmation: exactly 64 hex characters, in upper or lower case. Refused are 63 and 65
/// characters, one at the end that is no hex, and an empty text.
#[test]
fn is_sha256_hex_bva() {
    let hex64 = "0123456789abcdef".repeat(4);
    assert_eq!(hex64.len(), 64, "fixture");
    assert!(super::is_sha256_hex(&hex64), "64 hex in lower case");
    assert!(
        super::is_sha256_hex(&hex64.to_ascii_uppercase()),
        "64 hex in upper case is the same sequence of bytes"
    );
    assert!(!super::is_sha256_hex(&hex64[..63]), "63: one too short");
    assert!(
        !super::is_sha256_hex(&format!("{hex64}0")),
        "65: one too long"
    );
    assert!(
        !super::is_sha256_hex(&format!("{}g", &hex64[..63])),
        "64 characters with one that is not hex"
    );
    assert!(!super::is_sha256_hex(""), "empty");
}
