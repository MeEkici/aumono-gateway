//! `ai.request` as a stream: the gates before it opens, its destination, what is on the wire, and a
//! stream that does not open.
//! Included via `#[path]` in `connector_ai_tests.rs` (`mod stream`). ⛔ PATH TRAP: `super::` is
//! `connector_ai::tests` here, NOT `connector_ai`.

use super::*;

/// Everything is decided BEFORE the stream opens: INTENT and NET_EGRESS_ALLOW, with the status of
/// the provider, are booked before a byte of the body is delivered. Then the stream delivers it
/// byte for byte.
#[test]
fn ai_request_stream_connector_opens_after_gates() {
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        std::time::Duration::from_millis(10),
        true,
    );
    let policy_json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "u_s", "is_enabled": true }}],
        "roles": [{{ "id": "r_s", "capability_refs": ["cap_ai", "cap_egress"] }}],
        "capabilities": [
            {{ "id": "cap_ai", "action": "ai.request",
               "scope": {{ "providers": ["p_s"], "models": ["m_s"] }},
               "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 0, "max_output_bytes": 1048576 }},
               "ttl_seconds": 0 }},
            {{ "id": "cap_egress", "action": "net.egress.request",
               "scope": {{ "destinations": ["dst_s"] }},
               "limits": {{ "max_calls_per_minute": 60 }},
               "ttl_seconds": 0 }}
        ],
        "bindings": [{{ "subject_id": "u_s", "role_ids": ["r_s"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "dst_s", "host": "127.0.0.1", "port": {port}, "ip_pins": [], "cert_fingerprints": [] }}
        ] }},
        "audit": {{}}
    }}"#
    );
    let policy =
        Policy::parse_checked(&policy_json).expect("fixture: stream policy passes the boundary");
    let ks = KillSwitch::new();
    let ctx = GatewayCtx::at(&policy, &ks, crate::test_support::decision_time());
    let meta = ProviderMeta {
        api_version: String::new(),
        content_type: "application/json".to_string(),
        api_path: "/v1".to_string(),
        auth_header_name: String::new(),
        auth_header_prefix: String::new(),
        version_header_name: String::new(),
        model_field_name: "model".to_string(),
    };
    let mut audit = RequestBuffer::new();
    let params = AiRequestParams {
        subject_id: "u_s",
        who: WHO,
        provider: "p_s",
        model: "m_s",
        request_body: b"{}",
        api_key_loader: None,
        destination_id: "dst_s",
        request: &request_with(meta),
    };
    let opened = ai_request_stream_with_test_agent(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        params,
        &ctx,
        &mut audit,
    )
    .expect("stream must open after gates");
    assert_eq!(opened.open.status, 200);
    assert_eq!(opened.limits.max_output_bytes, 1_048_576);

    // Nothing of the body has been read yet.
    assert!(
        audit
            .events()
            .iter()
            .any(|r| r.event_kind.as_str() == "AI_REQUEST_INTENT"),
        "INTENT before the stream"
    );
    assert!(
        audit
            .events()
            .iter()
            .any(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW"
                && r.detail == format!("127.0.0.1:{port} 200")),
        "the egress ALLOW has the target and the status of the provider"
    );
    // The connector books NO RESULT for an open stream; the proxy books its end
    // (POLICY_SPEC §12 S6). The counterpart:
    // `ai_request_stream_egress_failure_books_transport_error_result`.
    assert!(
        !audit
            .events()
            .iter()
            .any(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT"),
        "connector must not book a RESULT for an opened stream"
    );

    // Now the body, byte for byte.
    let mut got = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) = opened.open.stream_to(&mut sink).expect("stream body");
    assert_eq!(got, b"WXYZ");
    assert_eq!(bytes, 4);
    assert_eq!(end, crate::http_client::StreamBodyEnd::Completed);
    srv.join().expect("fixture: the source ends");
}

/// As in `ai_request_intent_record_carries_the_keyed_hash_of_the_loaded_key`: the record of the
/// intent has the `key_hash` of the LOADED key and comes BEFORE `NET_EGRESS_ALLOW`, which names
/// subject and policy.
#[test]
fn ai_request_stream_intent_record_carries_the_keyed_hash_of_the_loaded_key() {
    let (input, expected, _) = KEY_HASH_VECTORS[0];
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        std::time::Duration::from_millis(10),
        true,
    );
    let policy = policy_with_port(POLICY_MOCK_STANDARD, port);
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let opened = super::ai_request_stream_with_test_agent(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(loaded_key(input))),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .expect("not vacuous: the stream must open after the gates");
    assert_eq!(opened.open.status, 200);

    let i = assert_intent_record_pinned(&audit, policy.hash(), expected);
    let egress = audit
        .events()
        .iter()
        .position(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
        .expect("not vacuous: the egress of the stream was booked");
    assert!(
        i < egress,
        "the INTENT ({i}) MUST come BEFORE NET_EGRESS_ALLOW ({egress})"
    );
    let record = &audit.events()[egress];
    assert_eq!(
        (
            record.subject_id.as_str(),
            record.action.as_str(),
            record.policy_hash.as_str()
        ),
        ("u_admin", "net.egress.request", policy.hash()),
        "the egress record names the subject of the request and the state"
    );

    // Reads the stream to its end: the response does arrive, and the thread of the server ends.
    let mut sink = |_: &[u8]| -> Result<(), std::convert::Infallible> { Ok(()) };
    let (bytes, end) = opened.open.stream_to(&mut sink).expect("stream body");
    assert_eq!(bytes, 4);
    assert_eq!(end, crate::http_client::StreamBodyEnd::Completed);
    srv.join().expect("fixture: the source ends");
}

/// As in `ai_request_egresses_to_the_requested_of_two_destinations`: of two destinations the stream
/// opens the requested one.
#[test]
fn ai_request_stream_opens_the_requested_of_two_destinations() {
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        std::time::Duration::from_millis(10),
        true,
    );
    let policy = policy_with_port(POLICY_TWO_DESTINATIONS, port);
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);
    let mut audit = RequestBuffer::new();

    let opened = ai_request_stream_with_test_agent(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &test_request(),
        },
        &ctx,
        &mut audit,
    )
    .expect("the stream opens at its destination");
    let expected = format!("mock.local:{port} 200");
    let allows: Vec<(&str, &str)> = audit
        .events()
        .iter()
        .filter(|r| r.event_kind.as_str() == "NET_EGRESS_ALLOW")
        .map(|r| (r.resource_ref.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(allows, vec![("mock.local", expected.as_str())]);

    let mut got = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    opened.open.stream_to(&mut sink).expect("stream body");
    assert_eq!(got, b"WXYZ");
    srv.join().expect("fixture: the source ends");
}

/// As in `ai_request_writes_the_request_line_of_the_provider`: the path of the provider, and the
/// host and the port of the destination.
#[test]
fn ai_request_stream_writes_the_request_line_of_the_provider() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_echo_request_head);
    let port = server.addr().port();
    let policy = policy_with_port(POLICY_MOCK_STANDARD, port);
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let meta = ProviderMeta {
        api_path: "/v1/data".to_string(),
        auth_header_name: String::new(),
        ..test_meta()
    };

    let opened = ai_request_stream_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: None,
            destination_id: "dst_mock",
            request: &request_with(meta),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .expect("the echo answers 200");
    let mut head = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        head.extend_from_slice(c);
        Ok(())
    };
    opened.open.stream_to(&mut sink).expect("stream body");
    assert_eq!(String::from_utf8_lossy(&head), head_without_auth(port));
}

/// As in `ai_request_writes_the_headers_of_the_provider`, here with an auth header without a prefix,
/// and without a version.
#[test]
fn ai_request_stream_writes_the_headers_of_the_provider() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_echo_request_head);
    let port = server.addr().port();
    let policy = policy_with_port(POLICY_MOCK_STANDARD, port);
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();
    let meta = ProviderMeta {
        version_header_name: String::new(),
        api_version: String::new(),
        ..test_meta()
    };

    let opened = ai_request_stream_with_test_agent(
        server.addr(),
        AiRequestParams {
            subject_id: "u_admin",
            who: WHO,
            provider: "anthropic",
            model: "claude-3-5-sonnet",
            request_body: b"{}",
            api_key_loader: Some(&|_: &mut RequestBuffer| Ok(test_api_key())),
            destination_id: "dst_mock",
            request: &request_with(meta),
        },
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    )
    .expect("the echo answers 200");
    let mut head = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        head.extend_from_slice(c);
        Ok(())
    };
    opened.open.stream_to(&mut sink).expect("stream body");
    let expected = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: mock.local:{port}\r\nContent-Length: 2\r\n\
         Connection: close\r\nx-api-key: sk-test-key-1234567890\r\n\
         Content-Type: application/json\r\n"
    );
    assert_eq!(String::from_utf8_lossy(&head), expected.as_str());
}

/// If the egress of a stream fails BEFORE the ACK, the request ends like one without a stream: with
/// `AI_REQUEST_RESULT status:transport_error` as its LAST record (`INVARIANTS` I-3, P3c). The port
/// is closed (`test_support.rs::reserved_loopback_port`); the operating system gives the text of
/// the error.
#[test]
fn ai_request_stream_egress_failure_books_transport_error_result() {
    let port = crate::test_support::reserved_loopback_port().get();
    let policy_json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "u_s", "is_enabled": true }}],
        "roles": [{{ "id": "r_s", "capability_refs": ["cap_ai", "cap_egress"] }}],
        "capabilities": [
            {{ "id": "cap_ai", "action": "ai.request",
               "scope": {{ "providers": ["p_s"], "models": ["m_s"] }},
               "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 0, "max_output_bytes": 1048576 }},
               "ttl_seconds": 0 }},
            {{ "id": "cap_egress", "action": "net.egress.request",
               "scope": {{ "destinations": ["dst_s"] }},
               "limits": {{ "max_calls_per_minute": 60 }},
               "ttl_seconds": 0 }}
        ],
        "bindings": [{{ "subject_id": "u_s", "role_ids": ["r_s"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "dst_s", "host": "127.0.0.1", "port": {port}, "ip_pins": [], "cert_fingerprints": [] }}
        ] }},
        "audit": {{}}
    }}"#
    );
    let policy =
        Policy::parse_checked(&policy_json).expect("fixture: stream policy passes the boundary");
    let ks = KillSwitch::new();
    let ctx = GatewayCtx::at(&policy, &ks, crate::test_support::decision_time());
    let meta = ProviderMeta {
        api_version: String::new(),
        content_type: "application/json".to_string(),
        api_path: "/v1".to_string(),
        auth_header_name: String::new(),
        auth_header_prefix: String::new(),
        version_header_name: String::new(),
        model_field_name: "model".to_string(),
    };
    let mut audit = RequestBuffer::new();
    let params = AiRequestParams {
        subject_id: "u_s",
        who: WHO,
        provider: "p_s",
        model: "m_s",
        request_body: b"{}",
        api_key_loader: None,
        destination_id: "dst_s",
        request: &request_with(meta),
    };
    let err = ai_request_stream_with_test_agent(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        params,
        &ctx,
        &mut audit,
    )
    .err()
    .expect("a closed port must not open a stream");
    assert!(
        matches!(err, AiConnectorError::Egress),
        "closed port must surface as Egress, got: {err:?}"
    );

    let kinds: Vec<&str> = audit
        .events()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    let intent_at = kinds
        .iter()
        .position(|k| *k == "AI_REQUEST_INTENT")
        .expect("INTENT comes before the attempt of the egress");
    let deny_at = audit
        .events()
        .iter()
        .position(|r| {
            r.event_kind.as_str() == "NET_EGRESS_DENY"
                && r.reason_code.as_str() == "TRANSPORT_ERROR"
        })
        .expect("the egress books NET_EGRESS_DENY TRANSPORT_ERROR");

    // EXACTLY one RESULT, as the LAST record.
    let result_count = audit
        .events()
        .iter()
        .filter(|r| r.event_kind.as_str() == "AI_REQUEST_RESULT")
        .count();
    assert_eq!(
        result_count, 1,
        "exactly ONE AI_REQUEST_RESULT, got: {kinds:?}"
    );
    let last = audit.events().last().expect("the buffer is not empty");
    assert_eq!(
        last.event_kind.as_str(),
        "AI_REQUEST_RESULT",
        "AI_REQUEST_RESULT must be the last record, got: {kinds:?}"
    );
    assert_eq!(
        last.detail,
        format!(
            "status:transport_error;provider:p_s;model:m_s;error:connect failed: {}",
            std::io::Error::from_raw_os_error(libc::ECONNREFUSED)
        ),
        "the detail of RESULT must have the format of the way that collects the answer"
    );
    assert_eq!(
        last.decision.as_str(),
        "",
        "POLICY_SPEC §12 S6: decision is empty"
    );
    assert_eq!(
        last.reason_code.as_str(),
        "",
        "POLICY_SPEC §12 S6: reason_code is empty"
    );
    assert_eq!(last.resource_ref, "dst_s");
    assert_eq!(last.provider, "p_s");
    assert_eq!(last.provider_model_id, "m_s");
    assert_eq!(last.token_total, 0, "no token without an answer");
    let result_at = audit.events().len() - 1;
    assert!(
        intent_at < deny_at && deny_at < result_at,
        "the order INTENT < NET_EGRESS_DENY < RESULT, got: {kinds:?}"
    );
}
