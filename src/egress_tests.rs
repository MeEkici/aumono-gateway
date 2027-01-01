//! The tests of `egress`, included via `#[path]` in `egress.rs` (`mod tests`; `super::` =
//! `egress`).
//!
//! The numbers E5 to E11, EA1 and EA2 are those of `EGRESS_PATH_MATRIX`.

use super::*;
use crate::policy_schema::AllowlistEntry;
use std::io;

/// A path, through the rule of the config.
fn api_path(path: &str) -> ApiPath {
    ApiPath::parse(path, "test").expect("fixture: the path passes the rule")
}

/// Policy and subject of every record in these cells.
const TEST_STAMP: EgressStamp<'static> = EgressStamp {
    policy_hash: "ph",
    subject_id: "uid:4242",
};

/// Every record of the buffer has policy and subject from `TEST_STAMP`.
fn assert_stamped(audit: &RequestBuffer) {
    let stamps: Vec<(&str, &str)> = audit
        .events()
        .iter()
        .map(|r| (r.policy_hash.as_str(), r.subject_id.as_str()))
        .collect();
    assert!(!stamps.is_empty(), "fixture: a record is booked");
    assert!(
        stamps
            .iter()
            .all(|stamp| *stamp == (TEST_STAMP.policy_hash, TEST_STAMP.subject_id)),
        "every record carries the stamp: {stamps:?}"
    );
}

// -- EgressResponse --

#[test]
fn egress_response_can_be_constructed() {
    let resp = EgressResponse {
        status: 200,
        body: b"{}".to_vec(),
        leaf_cert_sha256: None,
    };
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"{}");
    // Without TLS there is no fingerprint.
    assert_eq!(resp.leaf_cert_sha256, None);
}

// -- The texts of the errors --

/// A certificate that fits no pin has the text of an error of TLS.
#[test]
fn a_pin_mismatch_reads_like_a_tls_error() {
    let pin = EgressError::CertPinMismatch("certificate fingerprint mismatch".into());
    let tls = EgressError::TlsError("certificate fingerprint mismatch".into());
    assert_eq!(
        format!("{pin}"),
        "TLS error: certificate fingerprint mismatch"
    );
    assert_eq!(format!("{pin}"), format!("{tls}"));
}

/// Each of these variants has a text of its own; a certificate that fits no pin does not, on
/// purpose (the cell before this one).
#[test]
fn error_variants_are_distinct() {
    let errors: Vec<EgressError> = vec![
        EgressError::TlsError("x".into()),
        EgressError::ConnectTimeout,
        EgressError::ConnectFailed("x".into()),
        EgressError::ReadTimeout,
        EgressError::AnswerTimeout,
        EgressError::Transport("x".into()),
        EgressError::ResponseTooLarge { limit: 1024 },
    ];
    let displays: Vec<String> = errors.iter().map(|e| format!("{e}")).collect();
    for (i, a) in displays.iter().enumerate() {
        for (j, b) in displays.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "variants {i} and {j} have same display");
            }
        }
    }
}

// -- The texts of the timeouts and of a failed connection --

#[test]
fn display_output_deterministic() {
    assert_eq!(
        format!("{}", EgressError::ConnectTimeout),
        "connect timeout"
    );
    assert_eq!(
        format!(
            "{}",
            EgressError::ConnectFailed("connection refused".into())
        ),
        "connect failed: connection refused"
    );
    assert_eq!(format!("{}", EgressError::ReadTimeout), "read timeout");
    assert_eq!(
        format!("{}", EgressError::AnswerTimeout),
        "answer timeout: the request was sent"
    );
}

// -- Constants --

#[test]
fn default_constants_match_spec() {
    assert_eq!(DEFAULT_CONNECT_TIMEOUT_MS, 5000);
    assert_eq!(DEFAULT_READ_TIMEOUT_MS, 30000);
}

// -- egress_request --
//
// No request gets out here: these cells are about the checks before the call and about the records.

/// The raw entry for the destination `host`; `CheckedDestination::for_test` checks it as when a
/// policy is loaded.
fn test_destination(host: &str) -> AllowlistEntry {
    crate::test_support::assert_reserved_host(host);
    AllowlistEntry {
        id: "dst_test".into(),
        host: host.into(),
        port: 443,
        ip_pins: vec![],
        cert_fingerprints: vec![],
    }
}

#[test]
fn egress_transport_error_audits_deny() {
    // E5 (`EGRESS_PATH_MATRIX`): the host does not exist, so it cannot be resolved.
    let _lock = crate::test_support::env_lock();
    let entry = test_destination("nonexistent.invalid");
    let dest = CheckedDestination::for_test(&entry);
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
    assert!(result.is_err());
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "TRANSPORT_ERROR");
    assert_stamped(&audit);
}

/// E10: the TYPE gives the reason_code. A certificate that fits no pin is `CERT_PIN_MISMATCH` and
/// `CertPinMismatch`; an ordinary error of writing is `TRANSPORT_ERROR` and `Transport`. A whole
/// response and a stream both use this fn.
#[test]
fn deny_transport_books_pin_mismatch_by_type_and_transport_otherwise() {
    use crate::http_client::{CertPinMismatch, HttpError};
    let leaf = "ab".repeat(32);
    let mut audit = RequestBuffer::new();
    let pin = HttpError::CertPinMismatch(CertPinMismatch {
        leaf_sha256: leaf.clone(),
        configured: 2,
    });
    let err = deny_transport(&mut audit, TEST_STAMP, "api.example", &pin);
    assert!(
        matches!(err, EgressError::CertPinMismatch(_)),
        "a pin mismatch is a class of its own as in layer 2, got: {err}"
    );
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(
        rec.reason_code.as_str(),
        "CERT_PIN_MISMATCH",
        "THE CORE: whoever filters by reason_code MUST see the alarm of the pin"
    );
    assert_eq!(
        rec.detail,
        format!(
            "TLS error: cert pin mismatch: leaf SHA-256 {leaf} not in 2 configured fingerprint(s)"
        )
    );
    assert_eq!(rec.resource_ref, "api.example");

    // The counterpart: an ordinary error of writing.
    let write = HttpError::Write(io::Error::new(io::ErrorKind::BrokenPipe, "b"));
    let err = deny_transport(&mut audit, TEST_STAMP, "api.example", &write);
    assert!(
        matches!(err, EgressError::Transport(_)),
        "a write error stays transport, got: {err}"
    );
    assert_eq!(audit.events().len(), 2);
    assert_eq!(audit.events()[1].reason_code.as_str(), "TRANSPORT_ERROR");
    assert_eq!(audit.events()[1].decision.as_str(), "deny");
}

/// E10: a certificate that does not pass the CAs is `CERT_INVALID`, any other error of TLS is
/// `TLS_HANDSHAKE_ERROR`; both are a `TlsError` and neither is `TRANSPORT_ERROR`. The counterpart:
/// a connection that fails is `TRANSPORT_ERROR`.
#[test]
fn deny_transport_books_tls_classes_not_as_transport() {
    use crate::http_client::HttpError;
    let cases: [(HttpError, &str); 2] = [
        (
            HttpError::CertInvalid(rustls::CertificateError::UnknownIssuer),
            "CERT_INVALID",
        ),
        (
            HttpError::Tls(rustls::Error::General("handshake broke".into())),
            "TLS_HANDSHAKE_ERROR",
        ),
    ];
    for (http_err, expected) in cases {
        let mut audit = RequestBuffer::new();
        let err = deny_transport(&mut audit, TEST_STAMP, "api.example", &http_err);
        assert!(
            matches!(err, EgressError::TlsError(_)),
            "{expected}: the class of the egress is TlsError, got: {err}"
        );
        assert_eq!(audit.events().len(), 1);
        let rec = &audit.events()[0];
        assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
        assert_eq!(rec.decision.as_str(), "deny");
        assert_eq!(
            rec.reason_code.as_str(),
            expected,
            "THE CORE: the class has its own code, not TRANSPORT_ERROR"
        );
    }
    // The counterpart: `ConnectFailed` with its cause.
    let mut audit = RequestBuffer::new();
    let refused = HttpError::Connect(io::Error::new(io::ErrorKind::ConnectionRefused, "r"));
    let err = deny_transport(&mut audit, TEST_STAMP, "api.example", &refused);
    assert!(
        matches!(&err, EgressError::ConnectFailed(cause) if cause == "r"),
        "a refused connection is ConnectFailed with its cause, got: {err}"
    );
    assert_eq!(audit.events()[0].reason_code.as_str(), "TRANSPORT_ERROR");
}

/// The real way out, with TLS and the root CAs of the program, to a local server whose CA is not
/// one of them, and without a pin: the record must name the certificate and not an error of the
/// transport.
#[test]
fn egress_unknown_ca_books_certificate_class_not_transport() {
    let _lock = crate::test_support::env_lock();
    let (listener, server_config) = crate::http_client::tests::make_tls_test_server();
    let addr = listener.local_addr().expect("addr");
    let server_handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("fixture: read timeout");
        let conn = rustls::ServerConnection::new(server_config).expect("server connection");
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 4096];
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the client aborts the handshake at the unknown CA (what is tested); the server only reads up to there"
        )]
        let _ = std::io::Read::read(&mut stream, &mut buf);
    });

    let mut audit = RequestBuffer::new();
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_tls".into(),
        host: "pinning-test.local".into(),
        port: addr.port(),
        ip_pins: vec![],
        cert_fingerprints: vec![],
    });
    let params = EgressCallParams {
        addr,
        destination: &dest,
        pins: CallPins::OF_DESTINATION,
        path: &api_path("/v1/messages"),
        headers: &[],
        body: Some(b"{}"),
        max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        end: deadline_after(EXCHANGE_DEADLINE).into(),
        use_tls: true,
    };
    let err =
        egress_request_inner(&params, &mut audit, TEST_STAMP).expect_err("unknown CA MUST deny");
    server_handle.join().expect("server thread");
    assert!(
        !matches!(err, EgressError::Transport(_)),
        "THE CORE: the error of the CA is no transport class, got: {err}"
    );
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_ne!(
        rec.reason_code.as_str(),
        "TRANSPORT_ERROR",
        "THE CORE: a MITM without a pin must not look like a network problem in the audit"
    );
    assert_ne!(
        rec.reason_code.as_str(),
        "CERT_PIN_MISMATCH",
        "fixture: without a pin the CA path fails, not the check of the pin"
    );
    assert_eq!(rec.reason_code.as_str(), "CERT_INVALID");
    assert!(matches!(err, EgressError::TlsError(_)), "{err}");
    assert_eq!(
        rec.detail,
        format!(
            "TLS error: certificate invalid: {}",
            rustls::CertificateError::UnknownIssuer
        )
    );
}

/// E10: "connection refused" is no timeout. A closed port
/// (`test_support.rs::reserved_loopback_port`) refuses the connection; neither the error nor the
/// detail may speak of a timeout, and the reason_code is `TRANSPORT_ERROR`.
#[test]
fn egress_connect_refused_is_not_reported_as_timeout() {
    let _lock = crate::test_support::env_lock();
    let closed = std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        crate::test_support::reserved_loopback_port().get(),
    ));
    let dest = mock_destination(closed.port());
    let mut audit = RequestBuffer::new();
    let err = egress_request_with_test_agent_timeouts(
        closed,
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        MAX_RESPONSE_BYTES_HARD_LIMIT,
        Duration::from_millis(2000),
        Duration::from_millis(2000),
    )
    .expect_err("closed port MUST fail");
    assert!(
        !matches!(err, EgressError::ConnectTimeout),
        "THE CORE: a refused connection is no timeout, got: {err}"
    );
    assert!(
        matches!(err, EgressError::ConnectFailed(_)),
        "the class names the setup of the connection, got: {err}"
    );
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.reason_code.as_str(), "TRANSPORT_ERROR");
    assert_eq!(
        rec.detail,
        format!(
            "connect failed: {}",
            io::Error::from_raw_os_error(libc::ECONNREFUSED)
        ),
        "detail names the real reason, no timeout"
    );
}

/// `Connect` with TimedOut or WouldBlock is `ConnectTimeout`; with any other kind it is
/// `ConnectFailed`, and its text has the real reason.
#[test]
fn map_http_error_splits_connect_by_timeout_kind() {
    use crate::http_client::HttpError;
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
        let err = map_http_error(&HttpError::Connect(io::Error::new(kind, "t")));
        assert!(
            matches!(err, EgressError::ConnectTimeout),
            "{kind:?} is the timeout class, got: {err}"
        );
    }
    let refused = map_http_error(&HttpError::Connect(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "connection refused",
    )));
    match refused {
        EgressError::ConnectFailed(msg) => assert_eq!(msg, "connection refused"),
        other => panic!("refused MUST be ConnectFailed, got: {other}"),
    }
}

/// The chain stays valid after a denial. It comes from the check of the address: the pin 127.0.0.1
/// is not public, and the request does not allow that, so nothing gets out. Fixture trap: the host
/// is under `.invalid`; without the pin it could not even be resolved, while a real name would go
/// out to the net.
#[test]
fn egress_audit_chain_valid_after_deny() {
    let mut entry = test_destination("api.example.invalid");
    entry.ip_pins = vec!["127.0.0.1".into()];
    let dest = CheckedDestination::for_test(&entry);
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
    assert!(
        matches!(result, Err(EgressError::NonPublicIp(_))),
        "fixture: the class gate denies, got: {result:?}"
    );
    assert_eq!(audit.events().len(), 1, "fixture: the deny is booked");
    assert_eq!(audit.events()[0].reason_code.as_str(), "NON_PUBLIC_IP");
    crate::test_support::chained(audit)
        .verify_chain()
        .expect("the chain stays valid after the deny");
}

// -- The class of the address --

#[path = "egress_address_tests.rs"]
mod address;

/// The deadline of a call is 600 s after the checks before it, and 60 s if only the certificate is
/// wanted. Fixture trap: the pin is not public but the request allows that, so the checks pass
/// without resolving a name and without the net.
#[test]
fn the_gate_sets_the_exchange_deadline_600_s_ahead() {
    let dest = CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_deadline".into(),
        host: "api.example.invalid".into(),
        port: 443,
        ip_pins: vec!["127.0.0.1".into()],
        cert_fingerprints: vec![],
    });
    let mut audit = RequestBuffer::new();
    let params = EgressParams {
        destination: &dest,
        transport: None,
        path: &ApiPath::root(),
        headers: &[],
        body: None,
        max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
        allow_non_public_ips: true,
    };
    for (pins, seconds) in [
        (CallPins::OF_DESTINATION, 600),
        (CallPins::leaf_fetch_for_test(), 60),
    ] {
        let public = IpClassifier::PUBLIC_ROUTABLE;
        let mut call = egress_gates_to_call_params(&params, &mut audit, TEST_STAMP, public, pins)
            .expect("fixture: the gates pass");
        let left = call.end.remaining();
        let whole = Duration::from_secs(seconds);
        assert!(
            left <= whole && left > whole - Duration::from_secs(5),
            "the deadline lies {seconds} s after the gate, not {left:?}"
        );
    }
}

/// A destination at `port` without a pin, for a TLS server that stays silent.
fn silent_tls_destination(port: u16) -> CheckedDestination {
    CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_silent".into(),
        host: "pinning-test.local".into(),
        port,
        ip_pins: vec![],
        cert_fingerprints: vec![],
    })
}

/// A TLS call to `addr` with a read timeout of 30 s and a deadline in 300 ms. Fixture trap: the
/// server reads the ClientHello and stays silent, so the handshake waits in reading, where the
/// shorter of the two counts.
fn silent_tls_call<'a>(
    addr: SocketAddr,
    destination: &'a CheckedDestination,
    path: &'a ApiPath,
) -> EgressCallParams<'a> {
    EgressCallParams {
        addr,
        destination,
        pins: CallPins::OF_DESTINATION,
        path,
        headers: &[],
        body: Some(b"{}"),
        max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(30),
        end: crate::http_client::tests::deadline_in(Duration::from_millis(300)).into(),
        use_tls: true,
    }
}

/// A request to a server that stays silent ends at its deadline and not only at the read timeout.
#[test]
fn the_collector_ends_a_silent_tls_destination_at_its_deadline() {
    let _lock = crate::test_support::env_lock();
    let (addr, server) = crate::http_client::tests::silent_server(Duration::from_secs(40));
    let dest = silent_tls_destination(addr.port());
    let path = api_path("/v1/messages");
    let mut audit = RequestBuffer::new();
    let start = std::time::Instant::now();
    let result = egress_request_inner(&silent_tls_call(addr, &dest, &path), &mut audit, TEST_STAMP);
    let elapsed = start.elapsed();
    server.join().expect("fixture: the server ends");
    assert!(
        matches!(result, Err(EgressError::ReadTimeout)),
        "the deadline ends the exchange, got: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the read timeout is 30 s"
    );
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_DENY", "deny", "TRANSPORT_ERROR", "read timeout")]
    );
    assert_stamped(&audit);
}

/// The same for a stream, before its head.
#[test]
fn the_stream_ends_a_silent_tls_destination_at_its_deadline() {
    let _lock = crate::test_support::env_lock();
    let (addr, server) = crate::http_client::tests::silent_server(Duration::from_secs(40));
    let dest = silent_tls_destination(addr.port());
    let path = api_path("/v1/messages");
    let mut audit = RequestBuffer::new();
    let start = std::time::Instant::now();
    let err =
        egress_stream_inner(&silent_tls_call(addr, &dest, &path), &mut audit, TEST_STAMP).err();
    let elapsed = start.elapsed();
    server.join().expect("fixture: the server ends");
    assert!(
        matches!(err, Some(EgressError::ReadTimeout)),
        "the deadline ends the head, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the read timeout is 30 s"
    );
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_DENY", "deny", "TRANSPORT_ERROR", "read timeout")]
    );
    assert_stamped(&audit);
}

// -- From the decision to the egress --
//
// No request gets out here.

use crate::decision::{decide, Decision, EgressAsk, GatewayCtx, ReasonCode};
use crate::kill_switch::KillSwitch;
use crate::policy_schema::{CheckedPolicy, Policy};

/// The `GatewayCtx` of these cells.
fn ctx_int<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch) -> GatewayCtx<'a> {
    GatewayCtx::at(policy, ks, crate::test_support::decision_time())
}

/// Fixture trap: the host is under `.invalid` (RFC 6761 §6.4), so it can never be resolved and no
/// cell connects; a real name would go out to the net.
const POLICY_EGRESS_JSON: &str = r#"{
    "policy_version": "1",
    "metadata": { "created_at": "2026-01-28T00:00:00Z" },
    "subjects": [
        { "id": "u_admin", "is_enabled": true }
    ],
    "roles": [{ "id": "r_net", "capability_refs": ["cap_net_req"] }],
    "capabilities": [{
        "id": "cap_net_req",
        "action": "net.egress.request",
        "scope": { "destinations": ["dst_api_443"] },
        "limits": { "max_calls_per_minute": 20 },
        "ttl_seconds": 0
    }],
    "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_net"], "binding_enabled": true }],
    "network": {
        "offline_mode": false,
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
        "allowlist": [{ "id": "dst_api_443", "host": "api.example.invalid", "port": 443, "ip_pins": [] }]
    },
    "audit": {}
}"#;

/// The grant carries the checked destination, and egress_request takes it; the `.invalid` host
/// cannot be resolved.
#[test]
fn integration_decide_allow_provides_allowlist_entry_for_egress() {
    let _lock = crate::test_support::env_lock();
    let policy = Policy::parse_checked(POLICY_EGRESS_JSON).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let Ok(decision) = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_api_443",
        },
        &ctx_int(&policy, &ks),
        &mut audit,
    );

    // The checked destination from the grant.
    let entry = match decision {
        Decision::Allow(grant) => grant.destination(),
        Decision::Deny(reason) => panic!("expected an allow, got {reason:?}"),
    };
    let capability = &policy.bindings()[0].roles()[0].egress()[0];
    let resolved = capability
        .scope
        .destination("dst_api_443")
        .expect("fixture: the scope names the destination");
    assert!(std::ptr::eq(entry, resolved));
    assert_eq!(entry.host(), "api.example.invalid");
    assert_eq!(entry.port(), 443);

    let result = egress_request_without_stop(
        &EgressParams {
            destination: entry,
            transport: policy.policy().network.transport.as_ref(),
            path: &api_path("/v1/test"),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
    );
    let err = result.expect_err("the DNS resolution of the fixture host fails");
    assert!(
        matches!(err, EgressError::Transport(ref msg) if msg.starts_with("dns_fail")),
        "the error is the DNS error of the resolution: {err}"
    );

    // The decision and the failed egress are booked.
    assert!(audit.events().len() >= 2, "at least decision and egress");
}

/// A destination outside of the scope is denied.
#[test]
fn integration_decide_wrong_destination_denies() {
    let policy = Policy::parse_checked(POLICY_EGRESS_JSON).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let Ok(decision) = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "evil_server_666",
        },
        &ctx_int(&policy, &ks),
        &mut audit,
    );
    assert!(
        matches!(decision, Decision::Deny(ReasonCode::NoMatchingCapability)),
        "unexpected decision: {decision:?}"
    );
}

/// With an active kill switch there is no egress, whatever is asked.
#[test]
fn integration_kill_switch_blocks_egress() {
    let policy = Policy::parse_checked(POLICY_EGRESS_JSON).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let ph = "integration_ph";

    ks.trigger(&mut crate::audit::AuditStore::new(), ph, "test_operator", 1)
        .expect("test: unexpected audit error");
    assert!(ks.is_active());

    // Scope and allowlist do fit.
    let Ok(decision) = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "dst_api_443",
        },
        &ctx_int(&policy, &ks),
        &mut audit,
    );
    assert!(
        matches!(decision, Decision::Deny(ReasonCode::KillSwitchActive)),
        "unexpected decision: {decision:?}"
    );

    for record in audit.events() {
        assert!(
            !record.event_kind.as_str().starts_with("NET_EGRESS"),
            "with the kill switch there must be no NET_EGRESS event"
        );
    }
}

/// The chain stays valid over decision, egress and decision.
#[test]
fn integration_audit_chain_valid_across_decision_and_egress() {
    let _lock = crate::test_support::env_lock();
    let policy = Policy::parse_checked(POLICY_EGRESS_JSON).unwrap();
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let ph = "integration_ph";

    let ctx = ctx_int(&policy, &ks);

    // 1. A destination outside of the scope is denied.
    let Ok(d1) = decide(
        "u_admin",
        &EgressAsk {
            destination_id: "evil_server_666",
        },
        &ctx,
        &mut audit,
    );
    assert!(
        matches!(d1, Decision::Deny(ReasonCode::NoMatchingCapability)),
        "unexpected decision: {d1:?}"
    );

    // 2. The second decision allows.
    let ask = EgressAsk {
        destination_id: "dst_api_443",
    };
    let Ok(d2) = decide("u_admin", &ask, &ctx, &mut audit);
    let entry = match d2 {
        Decision::Allow(grant) => grant.destination(),
        Decision::Deny(reason) => panic!("expected an allow, got {reason:?}"),
    };

    // 3. The egress fails in DNS.
    egress_request_without_stop(
        &EgressParams {
            destination: entry,
            transport: policy.policy().network.transport.as_ref(),
            path: &ApiPath::root(),
            headers: &[],
            body: None,
            max_response_bytes: MAX_RESPONSE_BYTES_HARD_LIMIT,
            allow_non_public_ips: false,
        },
        &mut audit,
        TEST_STAMP,
    )
    .map(drop)
    .expect_err("the egress fails at the resolution of an .invalid host");

    // 4. The kill switch denies.
    ks.trigger(&mut crate::audit::AuditStore::new(), ph, "test_operator", 1)
        .expect("test: unexpected audit error");
    let Ok(d3) = decide("u_admin", &ask, &ctx, &mut audit);
    assert!(
        matches!(d3, Decision::Deny(ReasonCode::KillSwitchActive)),
        "unexpected decision: {d3:?}"
    );

    // Exactly these events, in this order.
    let events: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        events,
        [
            "POLICY_DENY",
            "POLICY_ALLOW",
            "NET_EGRESS_DENY",
            "POLICY_DENY"
        ],
        "deny, allow, failed resolution, kill switch"
    );

    assert!(
        crate::test_support::chained(audit).verify_chain().is_ok(),
        "Audit hash chain must be valid across all events"
    );
}

// -- Requests to the mock server --

use crate::test_support::MockHttpServer;

/// The destination of these cells, checked as when a policy is loaded; the test agent connects in
/// plain text, since the MockHttpServer has no TLS.
fn mock_destination(port: u16) -> CheckedDestination {
    CheckedDestination::for_test(&AllowlistEntry {
        id: "dst_mock".into(),
        host: "mock.local".into(),
        port,
        ip_pins: vec![],
        cert_fingerprints: vec![],
    })
}

#[test]
fn egress_http_200_success_returns_body_and_audits() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    );

    let resp = result.expect("should succeed with 200");
    assert_eq!(resp.status, 200);
    assert_eq!(
        String::from_utf8_lossy(&resp.body),
        r#"{"id":"msg_test","content":"hello","usage":{"input_tokens":10,"output_tokens":20}}"#
    );

    assert_eq!(audit.events().len(), 1);
    assert_eq!(audit.events()[0].event_kind.as_str(), "NET_EGRESS_ALLOW");
    assert_eq!(audit.events()[0].decision.as_str(), "allow");
    assert_stamped(&audit);
}

/// I-31: the gateway does NOT follow a 301. Otherwise an allowed server could send the body and the
/// API key on to a destination that is not allowed.
///
/// The caller gets the 301 with its own body, and there is exactly one record, so there was no
/// second request. The headers of the response are not passed on.
#[test]
fn egress_redirect_301_not_followed() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_redirect_301);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    );

    let resp = result.expect("301 is a valid HTTP response, must be Ok");
    assert_eq!(
        resp.status, 301,
        "redirect must not be followed — status must be 301"
    );

    // The body is that of the 301.
    assert_eq!(
        String::from_utf8_lossy(&resp.body),
        r#"{"error":"moved permanently"}"#,
        "body must be from original 301 response, not from redirect target"
    );

    assert_eq!(
        audit.events().len(),
        1,
        "exactly 1 audit event — no second request"
    );
    assert_eq!(audit.events()[0].event_kind.as_str(), "NET_EGRESS_ALLOW");
    assert_eq!(audit.events()[0].decision.as_str(), "allow");
    assert_eq!(
        audit.events()[0].detail,
        format!("mock.local:{} 301", server.addr().port())
    );
}

#[test]
fn egress_http_500_returns_status_and_audits() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_status_500);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    );

    let resp = result.expect("HTTP 500 is still Ok(EgressResponse)");
    assert_eq!(resp.status, 500);
    assert_eq!(
        String::from_utf8_lossy(&resp.body),
        r#"{"error":"internal server error"}"#
    );

    // EA2 (`EGRESS_PATH_MATRIX`): allowed, with an empty reason_code.
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_ALLOW");
    assert_eq!(rec.decision.as_str(), "allow");
    assert_eq!(rec.reason_code.as_str(), "");
}

#[test]
fn egress_body_read_error_audits_deny() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_drop_mid_body);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    );

    let err = result.expect_err("should fail with body read error");
    assert!(
        matches!(
            err,
            EgressError::Transport(_) | EgressError::ReadTimeout | EgressError::ConnectTimeout
        ),
        "unexpected error: {err}"
    );

    // E10 (`EGRESS_PATH_MATRIX`).
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "TRANSPORT_ERROR");
    assert_stamped(&audit);
}

#[test]
fn egress_answer_timeout_audits_deny() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_hang);
    // handler_hang never answers.
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    // 5000 ms for connecting and 500 ms for the exchange. If the two were swapped, this would take
    // about 5 s, and the check of the time below would fail.
    let start = std::time::Instant::now();
    let result = egress_request_with_test_agent_timeouts(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        MAX_RESPONSE_BYTES_HARD_LIMIT,
        Duration::from_millis(5000),
        Duration::from_millis(500),
    );
    let elapsed = start.elapsed();

    let err = result.expect_err("should fail with timeout");
    assert!(matches!(err, EgressError::AnswerTimeout), "{err}");

    assert!(
        elapsed < Duration::from_secs(3),
        "timeout took {elapsed:?} — the exchange and connect_timeout possibly swapped"
    );

    // E10 (`EGRESS_PATH_MATRIX`).
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "TRANSPORT_ERROR");
}

// -- The responses --

#[path = "egress_responses_tests.rs"]
mod responses;

/// The records of the buffer as (event, decision, reason, detail).
fn record_tuples(audit: &RequestBuffer) -> Vec<(&str, &str, &str, &str)> {
    audit
        .events()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            )
        })
        .collect()
}

// -- Certificate pins --

mod cert_pinning {
    use super::*;

    /// As `mock_destination`, with a certificate pin.
    fn pinned_mock_destination(port: u16) -> CheckedDestination {
        CheckedDestination::for_test(&AllowlistEntry {
            id: "dst_mock".into(),
            host: "mock.local".into(),
            port,
            ip_pins: vec![],
            cert_fingerprints: vec![
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
            ],
        })
    }

    // -- Layer 2 in a request --

    /// If the destination has a pin and the connection has no certificate (plain text), the request
    /// is denied (fail-closed) and booked as CERT_PIN_MISMATCH.
    #[test]
    fn cert_pinning_no_tls_cert_denies() {
        let _lock = crate::test_support::env_lock();
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let mut audit = RequestBuffer::new();
        let dest = pinned_mock_destination(server.addr().port());

        let result = egress_request_with_test_agent(
            server.addr(),
            &dest,
            &api_path("/v1/messages"),
            &[],
            Some(b"{}"),
            &mut audit,
            TEST_STAMP,
        );

        assert!(result.is_err(), "pinning with no TLS cert must deny");
        let err = result.unwrap_err();
        assert!(
            matches!(&err, EgressError::CertPinMismatch(msg) if msg == "certificate fingerprint mismatch"),
            "{err:?}"
        );

        // E8 (`EGRESS_PATH_MATRIX`): exactly this one record is booked.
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
        assert_eq!(
            events,
            vec![("NET_EGRESS_DENY", "deny", "CERT_PIN_MISMATCH")]
        );
        assert_stamped(&audit);
    }

    /// Without fingerprints nothing is pinned, and the request gets through.
    #[test]
    fn cert_pinning_empty_fingerprints_allows() {
        let _lock = crate::test_support::env_lock();
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let mut audit = RequestBuffer::new();
        let dest = mock_destination(server.addr().port()); // cert_fingerprints: vec![]

        let result = egress_request_with_test_agent(
            server.addr(),
            &dest,
            &api_path("/v1/messages"),
            &[],
            Some(b"{}"),
            &mut audit,
            TEST_STAMP,
        );

        assert!(
            result.is_ok(),
            "empty cert_fingerprints must not trigger pinning: {result:?}"
        );
    }

    /// The same for a stream: it is checked before it is returned, so the caller does not even get
    /// the head.
    #[test]
    fn cert_pinning_no_tls_cert_denies_the_stream() {
        let _lock = crate::test_support::env_lock();
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let dest = pinned_mock_destination(server.addr().port());
        let mut audit = RequestBuffer::new();
        let err = egress_stream_with_test_agent(
            server.addr(),
            &dest,
            &api_path("/v1/messages"),
            &[],
            Some(b"{}"),
            &mut audit,
            TEST_STAMP,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .err()
        .expect("a pinned target without a certificate must not open the stream");
        assert_eq!(
            err.to_string(),
            "TLS error: certificate fingerprint mismatch"
        );
        assert_eq!(
            record_tuples(&audit),
            [(
                "NET_EGRESS_DENY",
                "deny",
                "CERT_PIN_MISMATCH",
                "leaf cert SHA-256  not in cert_fingerprints (1 configured)"
            )]
        );
        assert_stamped(&audit);
    }

    /// Fetching the fingerprint checks no pins: the same destination answers, and without a
    /// certificate there is no value.
    #[test]
    fn the_leaf_fetch_checks_no_pins() {
        let _lock = crate::test_support::env_lock();
        let server = MockHttpServer::new(crate::test_support::handler_ok_200_json);
        let port = server.addr().port();
        let dest = pinned_mock_destination(port);
        let mut audit = RequestBuffer::new();
        let got = pins::egress_leaf_fingerprint_with_test_agent(
            server.addr(),
            &dest,
            &mut audit,
            TEST_STAMP,
        )
        .map_err(|e| e.to_string());
        assert_eq!(got, Ok(None));
        let allowed = format!("mock.local:{port} 200");
        assert_eq!(
            record_tuples(&audit),
            [("NET_EGRESS_ALLOW", "allow", "", allowed.as_str())]
        );
    }

    // -- cert_fingerprint_matches --

    /// Without fingerprints every certificate fits.
    #[test]
    fn fingerprint_match_empty_list_allows() {
        assert!(
            cert_fingerprint_matches(&[], "any_hash"),
            "empty fingerprints must allow (no pinning)"
        );
    }

    /// The same fingerprint fits.
    #[test]
    fn fingerprint_match_exact_match_allows() {
        let fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(
            cert_fingerprint_matches(&[fp.to_string()], fp),
            "exact match must allow"
        );
    }

    /// One that differs only in its last character does not fit.
    #[test]
    fn fingerprint_match_near_miss_denies() {
        let configured = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let actual = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456788";
        assert!(
            !cert_fingerprint_matches(&[configured.to_string()], actual),
            "1-char difference must deny"
        );
    }

    /// No certificate (an empty hash) does not fit (fail-closed).
    #[test]
    fn fingerprint_match_empty_hash_denies() {
        let fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(
            !cert_fingerprint_matches(&[fp.to_string()], ""),
            "empty leaf hash must deny (fail-closed)"
        );
    }

    /// A fingerprint in upper case fits the hash in lower case.
    #[test]
    fn fingerprint_match_case_insensitive() {
        let fp_upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let hash_lower = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(
            cert_fingerprint_matches(&[fp_upper.to_string()], hash_lower),
            "case-insensitive match must allow"
        );
    }

    /// Every fingerprint of the list is compared, not only the first.
    #[test]
    fn fingerprint_match_second_in_list_allows() {
        let fp_wrong = "0000000000000000000000000000000000000000000000000000000000000000";
        let fp_right = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(
            cert_fingerprint_matches(&[fp_wrong.to_string(), fp_right.to_string()], fp_right,),
            "match on second fingerprint must allow"
        );
    }

    /// If none of several fits, the certificate does not fit.
    #[test]
    fn fingerprint_match_none_in_list_denies() {
        let fp_a = "0000000000000000000000000000000000000000000000000000000000000000";
        let fp_b = "1111111111111111111111111111111111111111111111111111111111111111";
        let actual = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(
            !cert_fingerprint_matches(&[fp_a.to_string(), fp_b.to_string()], actual,),
            "no match in list must deny"
        );
    }
}

// -- The records of emit_egress_event are sanitized in the chain --
//
// I-26 class 5, AUDIT_HMAC_SPEC §6.

#[test]
fn emit_egress_event_sanitizes_ansi_escape_in_detail() {
    let mut audit = RequestBuffer::new();
    emit_egress_event(
        &mut audit,
        TEST_STAMP,
        "example.com",
        EventKind::NetEgressDeny,
        AuditDecision::Deny,
        AuditReason::TransportError,
        "\x1b[31mEvil-Host\x1b[0m",
        None,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "NET_EGRESS_DENY")
        .expect("NET_EGRESS_DENY audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mEvil-Host0x1b[0m");
}

#[test]
fn emit_egress_event_at_cap_printable_preserved() {
    // Exactly at the limit of a field, 512, the text stays as it is (P6, `MATRIX_RULES` §V.16.12).
    let mut audit = RequestBuffer::new();
    let input = "K".repeat(512);
    emit_egress_event(
        &mut audit,
        TEST_STAMP,
        "example.com",
        EventKind::NetEgressAllow,
        AuditDecision::Allow,
        AuditReason::None,
        &input,
        None,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap for printable");
}

#[test]
fn emit_egress_event_over_cap_truncated_with_marker() {
    // Above the limit of a field: 600.
    let mut audit = RequestBuffer::new();
    let input = "L".repeat(600);
    emit_egress_event(
        &mut audit,
        TEST_STAMP,
        "example.com",
        EventKind::NetEgressAllow,
        AuditDecision::Allow,
        AuditReason::None,
        &input,
        None,
    );
    let chain = crate::test_support::chained(audit);
    let evt = chain
        .records()
        .iter()
        .find(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
        .expect("event must exist");
    assert_eq!(evt.detail, format!("{}...", "L".repeat(512)));
}

#[test]
fn emit_egress_event_chain_remains_verifiable_after_sanitize() {
    // The hash is over the sanitized text.
    let mut audit = RequestBuffer::new();
    emit_egress_event(
        &mut audit,
        TEST_STAMP,
        "example.com",
        EventKind::NetEgressDeny,
        AuditDecision::Deny,
        AuditReason::TransportError,
        "\x1b[31m\x07Attack\x1b[0m",
        None,
    );
    let chain = crate::test_support::chained(audit);
    assert_eq!(chain.len(), 1, "fixture: the record reaches the chain");
    chain
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}

// -- The environment at the start --

#[path = "egress_environment_tests.rs"]
mod environment;
