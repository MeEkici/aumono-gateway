//! The class of the address (E11, POLICY_SPEC §4.9, `INVARIANTS` I-24): a request goes only to an
//! address that is public, unless the policy allows others.
//! Included via `#[path]` in `egress_tests.rs` (`mod address`). ⛔ PATH TRAP: `super::` is
//! `egress::tests` here, NOT `egress`.

use super::*;

// `CheckedDestination::for_test` accepts a destination with ip_pins=["127.0.0.1"], since it allows
// addresses that are not public; the check of the call follows `allow_non_public_ips` of the
// request.
//
// Fixture trap: the host is under `.invalid`; without the pin it could not even be resolved, while
// a real name would go out to the net.

#[test]
fn egress_non_public_resolved_denies() {
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_runtime_e11".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["127.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_without_stop(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
    );
    // The address is 127.0.0.1, from the pin.
    let err = result.unwrap_err();
    assert!(
        matches!(err, EgressError::NonPublicIp(_)),
        "expected NonPublicIp, got: {err:?}"
    );
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "NON_PUBLIC_IP");
    assert_stamped(&audit);
}

#[test]
fn egress_non_public_with_flag_passes() {
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_runtime_e11_flag".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["127.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_without_stop(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: true,
        },
        &mut audit,
        TEST_STAMP,
    );
    // The request allows the address, so the call begins and fails in connecting or in TLS.
    assert!(
        result.is_err(),
        "connect to 127.0.0.1:443 must fail (no service)"
    );
    let err = result.unwrap_err();
    assert!(
        !matches!(err, EgressError::NonPublicIp(_)),
        "flag=true must not trigger E11, got: {err:?}"
    );
    assert!(
        audit
            .events()
            .iter()
            .all(|r| r.reason_code.as_str() != "NON_PUBLIC_IP"),
        "no NON_PUBLIC_IP audit with flag=true"
    );
    // The call really did begin: its failure is booked.
    assert!(
        audit
            .events()
            .iter()
            .any(|r| r.event_kind.as_str() == "NET_EGRESS_DENY"
                && r.reason_code.as_str() != "NON_PUBLIC_IP"),
        "with the flag the pipeline must go on (e.g. TRANSPORT_ERROR), got audit: {:?}",
        audit
            .events()
            .iter()
            .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
            .collect::<Vec<_>>()
    );
}

/// A classifier for which exactly 127.0.0.1 is public. It names the address (and is not
/// `|_| true`), so it also shows that the check looks at the RESOLVED address: any other one would
/// be denied.
fn classify_loopback_as_public(ip: std::net::IpAddr) -> bool {
    ip == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

/// `INVARIANTS` I-24, layer 2: an address that counts as public passes the check although the
/// request does not allow others, and the call goes on until it fails in connecting. ⛔ ONLY this
/// cell notices a check that ignores the classifier and denies every address: for 127.0.0.1
/// `egress_non_public_resolved_denies` expects a denial anyway, and with the flag the classifier is
/// never asked.
///
/// The pin is 127.0.0.1, so connecting fails LOCALLY and nothing leaves the computer.
#[test]
fn egress_public_classified_ip_strict_passes_gate() {
    // The classifier itself is right.
    assert!(classify_loopback_as_public("127.0.0.1".parse().unwrap()));
    assert!(!classify_loopback_as_public("10.0.0.1".parse().unwrap()));

    // Nothing listens on this port, so connecting to it fails.
    let closed_port = crate::test_support::reserved_loopback_port().get();
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_e11_pass".into(),
        host: "api.example.invalid".into(),
        port: closed_port,
        ip_pins: vec!["127.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_with_ip_classifier(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
        classify_loopback_as_public,
    );
    // The check has asked the classifier and let the address pass.
    let err = result.expect_err("connect to closed local port must fail");
    assert!(
        !matches!(err, EgressError::NonPublicIp(_)),
        "strict + public-classified IP must pass the E11 gate, got: {err:?}"
    );
    // The call really did go on until it failed in connecting.
    let events: Vec<_> = audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(events, vec![("NET_EGRESS_DENY", "deny", "TRANSPORT_ERROR")]);
}

/// The counterpart: with a classifier for which no address is public the same request is denied.
/// That the program uses is_public_routable shows `egress_non_public_resolved_denies`.
#[test]
fn egress_classifier_non_public_strict_denies() {
    fn classify_none_public(_ip: std::net::IpAddr) -> bool {
        false
    }
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_e11_di_deny".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["127.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_with_ip_classifier(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
        classify_none_public,
    );
    let err = result.unwrap_err();
    assert!(
        matches!(err, EgressError::NonPublicIp(_)),
        "expected NonPublicIp, got: {err:?}"
    );
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "NON_PUBLIC_IP");
}

/// The address of a destination with several IP pins is the first of them. Fixture trap: neither
/// pin is public and the request does not allow that, so it is denied before anything is connected;
/// the host is under `.invalid`, so without the pins it could not even be resolved.
#[test]
fn egress_resolves_a_destination_to_its_first_ip_pin() {
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_two_pins".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["127.0.0.2".into(), "10.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_without_stop(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
    );
    let first: std::net::IpAddr = "127.0.0.2".parse().expect("fixture: an address");
    assert!(
        matches!(result, Err(EgressError::NonPublicIp(ip)) if ip == first),
        "the gate names the first pin, got: {result:?}"
    );
    let details: Vec<&str> = audit.events().iter().map(|r| r.detail.as_str()).collect();
    assert_eq!(details, ["resolved IP not publicly routable: 127.0.0.2"]);
}

/// An IPv6 address that is not public is denied like one of IPv4, and the record names it. Fixture
/// trap: the host is under `.invalid`, so without the pin it could not even be resolved; the
/// request is denied before anything is connected.
#[test]
fn egress_ipv6_pin_outside_the_public_space_denies() {
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_site_local".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["fec0::1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let result = egress_request_without_stop(
        &EgressParams {
            destination: &dest,
            transport: None,
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
    );
    let pin: std::net::IpAddr = "fec0::1".parse().expect("fixture: an address");
    assert!(
        matches!(result, Err(EgressError::NonPublicIp(ip)) if ip == pin),
        "the gate denies the IPv6 pin, got: {result:?}"
    );
    let records: Vec<(&str, &str)> = audit
        .events()
        .iter()
        .map(|r| (r.reason_code.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(
        records,
        [(
            "NON_PUBLIC_IP",
            "resolved IP not publicly routable: fec0::1"
        )]
    );
}
