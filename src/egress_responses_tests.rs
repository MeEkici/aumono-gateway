//! The responses: the limit of the body, an invalid length, an interim response, and one without a
//! body, for a whole response and for a stream.
//! Included via `#[path]` in `egress_tests.rs` (`mod responses`). ⛔ PATH TRAP: `super::` is
//! `egress::tests` here, NOT `egress`.

use super::*;

#[test]
fn bounded_read_2xx_rejects_oversized_response() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent_limit(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        1024, // limit: 1024 bytes, server sends 300_000
    );

    let err = result
        .map(|response| (response.status, response.body.len()))
        .expect_err("300KB body must be rejected at 1024 limit, got (status, body length)");
    assert!(
        matches!(err, EgressError::ResponseTooLarge { limit: 1024, .. }),
        "expected ResponseTooLarge with limit 1024, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "response too large: exceeds limit of 1024 bytes"
    );

    // E9 (`EGRESS_PATH_MATRIX`).
    assert_eq!(audit.events().len(), 1);
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "RESPONSE_TOO_LARGE");
    assert_eq!(
        rec.detail,
        format!("mock.local:{port} response body exceeds limit 1024 bytes")
    );
    assert_stamped(&audit);
}

#[test]
fn bounded_read_2xx_accepts_at_exact_limit() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_body);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    // handler_large_body sends 300_000 bytes, which is exactly the limit.
    let result = egress_request_with_test_agent_limit(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        300_000,
    );

    let resp = result.expect("body exactly at limit must succeed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.len(), 300_000, "body must be exactly 300KB");
    assert_eq!(audit.events()[0].event_kind.as_str(), "NET_EGRESS_ALLOW");
}

#[test]
fn bounded_read_2xx_rejects_one_byte_over_limit() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_body);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();

    let result = egress_request_with_test_agent_limit(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        299_999, // 1 byte under actual body size
    );

    let err = result
        .map(|response| (response.status, response.body.len()))
        .expect_err("1 byte over limit must be rejected, got (status, body length)");
    assert!(
        matches!(err, EgressError::ResponseTooLarge { limit: 299_999, .. }),
        "expected ResponseTooLarge with limit 299999, got: {err}"
    );
    // E9 (`EGRESS_PATH_MATRIX`).
    let rec = &audit.events()[0];
    assert_eq!(rec.event_kind.as_str(), "NET_EGRESS_DENY");
    assert_eq!(rec.decision.as_str(), "deny");
    assert_eq!(rec.reason_code.as_str(), "RESPONSE_TOO_LARGE");
}

#[test]
fn bounded_read_new_error_variant_display() {
    // It names only the limit: reading ends behind it, so the real length is not known.
    let err = EgressError::ResponseTooLarge { limit: 100 };
    assert_eq!(
        err.to_string(),
        "response too large: exceeds limit of 100 bytes"
    );
}

/// A `Content-Length` that is no number is an error of the head, for a whole response and for a
/// stream (E10, `TRANSPORT_ERROR`); the body is never read until the end of the connection instead.
#[test]
fn egress_rejects_an_invalid_content_length_on_both_paths() {
    let _lock = crate::test_support::env_lock();
    let expected = "transport error: parse error: invalid Content-Length (RFC 9112 section 6.3)";

    let server = MockHttpServer::new(crate::test_support::handler_invalid_content_length);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();
    let err = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    )
    .map(|response| (response.status, response.body))
    .expect_err("the collector must reject the head, got (status, body)");
    assert_eq!(err.to_string(), expected);
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_DENY", "deny", "TRANSPORT_ERROR", expected)]
    );
    assert_stamped(&audit);

    let server = MockHttpServer::new(crate::test_support::handler_invalid_content_length);
    let dest = mock_destination(server.addr().port());
    let mut audit = RequestBuffer::new();
    let err = egress_stream_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(5),
    )
    .err()
    .expect("the stream must reject the head");
    assert_eq!(err.to_string(), expected);
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_DENY", "deny", "TRANSPORT_ERROR", expected)]
    );
    assert_stamped(&audit);
}

/// A 5xx response above the limit is cut at the limit and passed on (EA1, `BODY_TRUNCATED`); the
/// detail names only the limit.
#[test]
fn egress_truncates_an_oversized_error_body_and_books_it() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_large_error_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let mut audit = RequestBuffer::new();

    let resp = egress_request_with_test_agent_limit(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        1024,
    )
    .expect("an oversized error answer passes truncated");
    assert_eq!(resp.status, 500);
    assert_eq!(resp.body.len(), 1024);
    let detail = format!("mock.local:{port} 500 body_truncated_to_1024");
    assert_eq!(
        record_tuples(&audit),
        [(
            "NET_EGRESS_ALLOW",
            "allow",
            "BODY_TRUNCATED",
            detail.as_str()
        )]
    );
    assert_stamped(&audit);
}

/// An interim response before the final one is thrown away (RFC 9110 §15.2), for a whole response
/// and for a stream: status, body and record are those of the final one.
#[test]
fn egress_skips_an_informational_response_on_both_paths() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_continue_then_large_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let allowed = format!("mock.local:{port} 200");
    let mut audit = RequestBuffer::new();
    let resp = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    )
    .unwrap_or_else(|e| panic!("the collector reads the final answer: {e}"));
    assert_eq!((resp.status, resp.body.len()), (200, 300_000));
    assert!(
        resp.body.iter().all(|&b| b == b'x'),
        "the body is the final one"
    );
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_ALLOW", "allow", "", allowed.as_str())]
    );
    assert_stamped(&audit);

    let server = MockHttpServer::new(crate::test_support::handler_continue_then_large_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let allowed = format!("mock.local:{port} 200");
    let mut audit = RequestBuffer::new();
    let open = egress_stream_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(5),
    )
    .unwrap_or_else(|e| panic!("the stream opens on the final answer: {e}"));
    assert_eq!(open.status, 200);
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) = open.stream_to(&mut sink).expect("the body streams");
    assert_eq!(
        (bytes, end),
        (300_000, crate::http_client::StreamBodyEnd::Completed)
    );
    assert!(
        got.iter().all(|&b| b == b'x'),
        "the stream is the final body"
    );
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_ALLOW", "allow", "", allowed.as_str())]
    );
    assert_stamped(&audit);
}

/// A 2xx response above the limit is an error (E9) also after an interim response, and is not cut
/// (EA1): the status of the final one counts.
#[test]
fn egress_denies_an_oversized_success_after_an_informational_response() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_continue_then_large_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let mut audit = RequestBuffer::new();
    let err = egress_request_with_test_agent_limit(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        1024,
    )
    .map(|response| (response.status, response.body.len()))
    .expect_err("the oversized success must be denied, got (status, body length)");
    assert_eq!(
        err.to_string(),
        "response too large: exceeds limit of 1024 bytes"
    );
    let detail = format!("mock.local:{port} response body exceeds limit 1024 bytes");
    assert_eq!(
        record_tuples(&audit),
        [(
            "NET_EGRESS_DENY",
            "deny",
            "RESPONSE_TOO_LARGE",
            detail.as_str()
        )]
    );
}

/// A `204` has no body, whatever its headers say (RFC 9112 §6.3 rule 1), for a whole response and
/// for a stream; bytes behind the head never reach the client.
#[test]
fn egress_reads_no_body_for_a_no_content_answer_on_both_paths() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_no_content_with_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let allowed = format!("mock.local:{port} 204");
    let mut audit = RequestBuffer::new();
    let resp = egress_request_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
    )
    .unwrap_or_else(|e| panic!("the collector reads the head: {e}"));
    assert_eq!((resp.status, resp.body), (204, Vec::new()));
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_ALLOW", "allow", "", allowed.as_str())]
    );
    assert_stamped(&audit);

    let server = MockHttpServer::new(crate::test_support::handler_no_content_with_body);
    let port = server.addr().port();
    let dest = mock_destination(port);
    let allowed = format!("mock.local:{port} 204");
    let mut audit = RequestBuffer::new();
    let open = egress_stream_with_test_agent(
        server.addr(),
        &dest,
        &api_path("/v1/messages"),
        &[],
        Some(b"{}"),
        &mut audit,
        TEST_STAMP,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(5),
    )
    .unwrap_or_else(|e| panic!("the stream opens on the head: {e}"));
    assert_eq!(open.status, 204);
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) = open.stream_to(&mut sink).expect("the empty body ends");
    assert_eq!(
        (bytes, end),
        (0, crate::http_client::StreamBodyEnd::Completed)
    );
    assert!(got.is_empty(), "no byte after the head reaches the client");
    assert_eq!(
        record_tuples(&audit),
        [("NET_EGRESS_ALLOW", "allow", "", allowed.as_str())]
    );
    assert_stamped(&audit);
}

/// Only a 2xx above the limit is an error (E9); with any other status the body is cut at the limit
/// (EA1). Both edges of the class are tested.
#[test]
fn apply_response_limit_splits_the_2xx_class_at_both_edges() {
    let dest = mock_destination(443);
    let params = EgressCallParams {
        addr: SocketAddr::from(([127, 0, 0, 1], 443)),
        destination: &dest,
        pins: CallPins::OF_DESTINATION,
        path: &api_path("/v1/messages"),
        headers: &[],
        body: None,
        max_response_bytes: 4,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        end: deadline_after(EXCHANGE_DEADLINE).into(),
        use_tls: false,
    };
    let denied = "mock.local:443 response body exceeds limit 4 bytes";
    for (status, denies) in [(199, false), (200, true), (299, true), (300, false)] {
        let mut audit = RequestBuffer::new();
        let response = crate::http_client::HttpResponse {
            status,
            body: b"12345".to_vec(),
        };
        let got = apply_response_limit(&params, response, None, None, &mut audit, TEST_STAMP)
            .map(|r| (r.status, r.body))
            .map_err(|e| e.to_string());
        let truncated = format!("mock.local:443 {status} body_truncated_to_4");
        let (want, record) = if denies {
            (
                Err("response too large: exceeds limit of 4 bytes".to_string()),
                ("NET_EGRESS_DENY", "deny", "RESPONSE_TOO_LARGE", denied),
            )
        } else {
            (
                Ok((status, b"1234".to_vec())),
                (
                    "NET_EGRESS_ALLOW",
                    "allow",
                    "BODY_TRUNCATED",
                    truncated.as_str(),
                ),
            )
        };
        assert_eq!(got, want, "{status}");
        assert_eq!(record_tuples(&audit), [record], "{status}");
    }
}
