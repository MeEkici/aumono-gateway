//! The module tests of `proxy_schema`, included via `#[path]` in `proxy_schema.rs` (`mod tests`;
//! `super::` is `proxy_schema`).

use super::*;
use serde_json::json;

// -- Requests that parse --

#[test]
fn parse_valid_request() {
    let data = br#"{"action":"ai.request","provider":"anthropic","model":"claude-sonnet-4-20250514","body":{"messages":[]}}"#;
    let req = AiProxyRequest::parse(data).unwrap();
    // `action` is private (it is there only for deny_unknown_fields); that `parse` returns Ok shows
    // that it was "ai.request".
    assert_eq!(req.provider, "anthropic");
    assert_eq!(req.model, "claude-sonnet-4-20250514");
    // A RawValue: the body is the raw JSON and not read into a tree.
    let body: serde_json::Value = serde_json::from_str(req.body.get()).unwrap();
    assert!(body.is_object());
}

#[test]
fn parse_body_is_opaque_object() {
    // The body can be any JSON object; the schema does not look into it.
    let data = br#"{"action":"ai.request","provider":"p","model":"m","body":{"nested":{"deep":true},"array":[1,2,3]}}"#;
    let req = AiProxyRequest::parse(data).unwrap();
    let body: serde_json::Value = serde_json::from_str(req.body.get()).unwrap();
    assert_eq!(body["nested"]["deep"], json!(true));
    assert_eq!(body["array"][1], json!(2));
}

#[test]
fn parse_body_is_opaque_non_object() {
    // The SCHEMA accepts every valid JSON value as the body. That it must be an object is demanded
    // only by the gate for the model in the route (`verify_body_model`: InvalidShape, denied).
    for body_str in &["42", "\"string\"", "null", "[1,2,3]", "true"] {
        let data =
            format!(r#"{{"action":"ai.request","provider":"p","model":"m","body":{body_str}}}"#);
        let req = AiProxyRequest::parse(data.as_bytes()).unwrap();
        // The RawValue holds the JSON; its content is checked.
        let body: serde_json::Value = serde_json::from_str(req.body.get()).unwrap();
        assert!(!body.is_object() || body_str == &"{}");
    }
}

#[test]
fn parse_body_preserved_exactly() {
    // The body must be handed on exactly; the RawValue keeps its bytes.
    let body_str =
        r#"{"temperature":0.7,"max_tokens":1024,"messages":[{"role":"user","content":"hello"}]}"#;
    let data = format!(r#"{{"action":"ai.request","provider":"p","model":"m","body":{body_str}}}"#);
    let req = AiProxyRequest::parse(data.as_bytes()).unwrap();
    assert_eq!(req.body.get(), body_str);
}

// -- Requests that are refused --

#[test]
fn parse_invalid_json_rejected() {
    let data = b"not json at all";
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_empty_bytes_rejected() {
    let err = AiProxyRequest::parse(b"").unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_unknown_field_rejected() {
    // deny_unknown_fields: the client may send no other fields.
    let data = br#"{"action":"ai.request","provider":"p","model":"m","body":{},"extra":"field"}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_missing_action_rejected() {
    let data = br#"{"provider":"p","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_missing_provider_rejected() {
    let data = br#"{"action":"ai.request","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_missing_model_rejected() {
    let data = br#"{"action":"ai.request","provider":"p","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_missing_body_rejected() {
    let data = br#"{"action":"ai.request","provider":"p","model":"m"}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_unsupported_action_rejected() {
    let data = br#"{"action":"fs.read","provider":"p","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::UnsupportedAction));
}

#[test]
fn parse_empty_action_rejected() {
    let data = br#"{"action":"","provider":"p","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::UnsupportedAction));
}

#[test]
fn parse_empty_provider_rejected() {
    let data = br#"{"action":"ai.request","provider":"","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::EmptyField("provider")));
}

#[test]
fn parse_empty_model_rejected() {
    let data = br#"{"action":"ai.request","provider":"p","model":"","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::EmptyField("model")));
}

#[test]
fn parse_action_case_sensitive() {
    // "AI.REQUEST" is NOT "ai.request": upper and lower case count.
    let data = br#"{"action":"AI.REQUEST","provider":"p","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::UnsupportedAction));
}

#[test]
fn parse_null_fields_rejected() {
    // `action: null` is no string.
    let data = br#"{"action":null,"provider":"p","model":"m","body":{}}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

// -- The schema of net.tunnel --

#[test]
fn parse_tunnel_valid() {
    let data = br#"{"action":"net.tunnel","destination":"dst_echo"}"#;
    match parse_request(data).unwrap() {
        ParsedRequest::Tunnel(t) => assert_eq!(t.destination, "dst_echo"),
        other => panic!("expected Tunnel, got {other:?}"),
    }
}

#[test]
fn parse_tunnel_empty_destination_rejected() {
    let data = br#"{"action":"net.tunnel","destination":""}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::EmptyField("destination")));
}

#[test]
fn parse_tunnel_missing_destination_rejected() {
    let data = br#"{"action":"net.tunnel"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_tunnel_unknown_field_rejected() {
    // deny_unknown_fields: nobody can smuggle in a field, such as a host or port of their own past
    // the allowlist.
    let data = br#"{"action":"net.tunnel","destination":"d","host":"evil.example"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

// -- The gate for the model in the body (verify_body_model) --

fn raw(body: &str) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(body.to_string())
        .expect("test body must be valid JSON")
}

#[test]
fn body_model_gate_accepts_matching_field() {
    // The field is there, a string, within the limit and equal to the claimed one.
    let b = raw(r#"{"model":"claude-x","messages":[{"role":"user","content":"hi"}]}"#);
    assert_eq!(verify_body_model(&b, "model", "claude-x"), Ok(()));
}

#[test]
fn body_model_gate_rejects_missing_field() {
    let b = raw(r#"{"messages":[]}"#);
    assert_eq!(
        verify_body_model(&b, "model", "claude-x"),
        Err(BodyModelError::FieldMissing)
    );
}

#[test]
fn body_model_gate_rejects_mismatch() {
    let b = raw(r#"{"model":"EVIL"}"#);
    assert_eq!(
        verify_body_model(&b, "model", "claude-x"),
        Err(BodyModelError::Mismatch)
    );
}

#[test]
fn body_model_gate_rejects_duplicate_field() {
    // Two parsers may read different values of a field that is there twice. So the second one is
    // refused as such, even if BOTH values equal the claimed one.
    let b = raw(r#"{"model":"m","model":"m"}"#);
    assert_eq!(
        verify_body_model(&b, "model", "m"),
        Err(BodyModelError::Duplicate)
    );
    // The first value is right, a later one smuggles in another.
    let b2 = raw(r#"{"model":"m","x":1,"model":"EVIL"}"#);
    assert_eq!(
        verify_body_model(&b2, "model", "m"),
        Err(BodyModelError::Duplicate)
    );
}

#[test]
fn body_model_gate_rejects_non_string_value() {
    let b = raw(r#"{"model":123}"#);
    assert_eq!(
        verify_body_model(&b, "model", "123"),
        Err(BodyModelError::InvalidShape)
    );
}

#[test]
fn body_model_gate_rejects_non_object_body() {
    for body in [r#"[1,2,3]"#, r#""just a string""#, "42", "null", "true"] {
        let b = raw(body);
        assert_eq!(
            verify_body_model(&b, "model", "m"),
            Err(BodyModelError::InvalidShape),
            "non-object body must be rejected: {body}"
        );
    }
}

#[test]
fn body_model_gate_length_bva_at_128() {
    // The limit MAX_MODEL_FIELD_BYTES: exactly 128 bytes pass, 129 are TooLong BEFORE the
    // comparison, whatever was claimed.
    let m128 = "a".repeat(MAX_MODEL_FIELD_BYTES);
    let b = raw(&format!(r#"{{"model":"{m128}"}}"#));
    assert_eq!(verify_body_model(&b, "model", &m128), Ok(()));
    let m129 = "a".repeat(MAX_MODEL_FIELD_BYTES + 1);
    let b2 = raw(&format!(r#"{{"model":"{m129}"}}"#));
    assert_eq!(
        verify_body_model(&b2, "model", "whatever"),
        Err(BodyModelError::TooLong)
    );
}

#[test]
fn body_model_gate_reads_configured_field_name() {
    // The gate reads the CONFIGURED name of the field; a field "model" next to it is then one of
    // many others.
    let b = raw(r#"{"alt_model":"m","model":"EVIL"}"#);
    assert_eq!(verify_body_model(&b, "alt_model", "m"), Ok(()));
    // The counterpart: without a field of the configured name it is FieldMissing, although there is
    // a field "model".
    let b2 = raw(r#"{"model":"m"}"#);
    assert_eq!(
        verify_body_model(&b2, "alt_model", "m"),
        Err(BodyModelError::FieldMissing)
    );
}

#[test]
fn body_model_gate_unescapes_key_no_bypass() {
    // An attack: in JSON a key with the escape u0064 ("d") is the key "model", and the provider
    // would read it so. The gate MUST recognize it too, or the escape would be a way to smuggle.
    // The backslash is put in while the cell runs, so that the source has no ambiguous escape.
    let bs = char::from(0x5C);
    let body = format!(r#"{{"mo{bs}u0064el":"EVIL"}}"#);
    let b = raw(&body);
    assert_eq!(
        verify_body_model(&b, "model", "good"),
        Err(BodyModelError::Mismatch),
        "escaped key must be recognized as the model field"
    );
}

#[test]
fn body_model_gate_deep_foreign_field_is_skipped_iteratively() {
    // 100 000 nested levels in ANOTHER field are skipped by IgnoredAny without growing the stack;
    // the gate judges only the configured field.
    let mut deep = String::with_capacity(200_016);
    for _ in 0..100_000 {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..100_000 {
        deep.push(']');
    }
    let b = raw(&format!(r#"{{"noise":{deep},"model":"m"}}"#));
    assert_eq!(verify_body_model(&b, "model", "m"), Ok(()));
}

// -- Answers as JSON --

#[test]
fn response_ok_structure() {
    let resp = ProxyResponse::ok(200, json!({"result": "success"}));
    let bytes = resp.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["http_status"], 200);
    assert_eq!(v["body"]["result"], "success");
    // It must NOT have the fields reason_code and detail.
    assert!(v.get("reason_code").is_none());
    assert!(v.get("detail").is_none());
}

#[test]
fn response_ok_non_200() {
    // A 4xx or 5xx of the provider is handed on; the gateway does not judge it.
    let resp = ProxyResponse::ok(429, json!({"error": "rate limited"}));
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["http_status"], 429);
}

#[test]
fn response_denied_structure() {
    let resp = ProxyResponse::denied(DeniedCode::KillSwitch, "kill switch is active");
    let bytes = resp.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "KillSwitch");
    assert_eq!(v["detail"], "kill switch is active");
    // It must NOT have the fields http_status and body.
    assert!(v.get("http_status").is_none());
    assert!(v.get("body").is_none());
}

#[test]
fn response_error_structure() {
    let resp = ProxyResponse::error(ErrorCode::EgressError, "certificate verification failed");
    let bytes = resp.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "EgressError");
    assert_eq!(v["detail"], "certificate verification failed");
    // It must NOT have the fields http_status and body.
    assert!(v.get("http_status").is_none());
    assert!(v.get("body").is_none());
}

#[test]
fn response_denied_vs_error_status() {
    // denied and error have different values of `status`.
    let denied = ProxyResponse::denied(DeniedCode::PolicyDeny, "Y");
    let error = ProxyResponse::error(ErrorCode::InvalidRequest, "Y");
    let d: serde_json::Value = serde_json::from_slice(&denied.to_bytes()).unwrap();
    let e: serde_json::Value = serde_json::from_slice(&error.to_bytes()).unwrap();
    assert_eq!(d["status"], "denied");
    assert_eq!(e["status"], "error");
    // The same detail, another status.
    assert_eq!(d["detail"], e["detail"]);
}

#[test]
fn response_ok_body_opaque() {
    // The body of an answer is handed on exactly.
    let complex_body = json!({
        "id": "msg_123",
        "content": [{"type": "text", "text": "Hello"}],
        "usage": {"input_tokens": 10, "output_tokens": 5}
    });
    let resp = ProxyResponse::ok(200, complex_body.clone());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["body"], complex_body);
}

#[test]
fn response_status_is_not_freely_settable() {
    // The variant decides `status`, not the caller; nobody can set it to another value.
    let ok = ProxyResponse::ok(200, json!(null));
    let denied = ProxyResponse::denied(DeniedCode::PolicyDeny, "D");
    let error = ProxyResponse::error(ErrorCode::InternalError, "D");
    let ok_v: serde_json::Value = serde_json::from_slice(&ok.to_bytes()).unwrap();
    let denied_v: serde_json::Value = serde_json::from_slice(&denied.to_bytes()).unwrap();
    let error_v: serde_json::Value = serde_json::from_slice(&error.to_bytes()).unwrap();
    assert_eq!(
        [&ok_v["status"], &denied_v["status"], &error_v["status"]],
        ["ok", "denied", "error"]
    );
}

// -- parse_request: ai.request --

#[test]
fn parse_request_ai_valid() {
    let data = br#"{"action":"ai.request","provider":"anthropic","model":"claude-sonnet-4-20250514","body":{"messages":[]}}"#;
    let parsed = parse_request(data).unwrap();
    match parsed {
        ParsedRequest::Ai(req) => {
            assert_eq!(req.provider, "anthropic");
            assert_eq!(req.model, "claude-sonnet-4-20250514");
        }
        other => panic!("expected Ai, got {other:?}"),
    }
}

#[test]
fn parse_request_ai_empty_provider_rejected() {
    let data = br#"{"action":"ai.request","provider":"","model":"m","body":{}}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::EmptyField("provider")));
}

#[test]
fn parse_request_ai_empty_model_rejected() {
    let data = br#"{"action":"ai.request","provider":"p","model":"","body":{}}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::EmptyField("model")));
}

#[test]
fn parse_request_ai_unknown_field_rejected() {
    // deny_unknown_fields on AiProxyRequest: no other fields.
    let data = br#"{"action":"ai.request","provider":"p","model":"m","body":{},"extra":"field"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_request_ai_has_exec_fields_rejected() {
    // A field such as `binary` is refused by deny_unknown_fields.
    let data =
        br#"{"action":"ai.request","provider":"p","model":"m","body":{},"binary":"/bin/ls"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::InvalidJson),
        "ai.request must reject exec-specific fields: {err:?}"
    );
}

/// I-1: `parse_request` must NOT normalize provider and model. If it trimmed them or changed upper
/// to lower case, a value that is almost right would match the scope after all, and the cells about
/// the comparison with the scope (`policy_schema.rs::AiScope::matches`) would say nothing about the
/// program.
///
/// Together with `decision_scopes_tests.rs::i1_ai_request_near_miss_always_denies` this covers the
/// whole way: the value arrives unchanged here, and there it is denied.
#[test]
fn parse_request_preserves_near_miss_values() {
    // Trimming, lower case or stripping would turn each of these into a permitted value.
    let cases: &[(&[u8], &str, &str)] = &[
            // Provider: trailing space
            (
                br#"{"action":"ai.request","provider":"anthropic ","model":"claude-3-5-sonnet","body":{}}"#,
                "anthropic ",
                "claude-3-5-sonnet",
            ),
            // Provider: leading space
            (
                br#"{"action":"ai.request","provider":" anthropic","model":"claude-3-5-sonnet","body":{}}"#,
                " anthropic",
                "claude-3-5-sonnet",
            ),
            // Provider: case
            (
                br#"{"action":"ai.request","provider":"Anthropic","model":"claude-3-5-sonnet","body":{}}"#,
                "Anthropic",
                "claude-3-5-sonnet",
            ),
            // Provider: Cyrillic 'a' (JSON \u0430)
            (
                br#"{"action":"ai.request","provider":"\u0430nthropic","model":"claude-3-5-sonnet","body":{}}"#,
                "\u{0430}nthropic",
                "claude-3-5-sonnet",
            ),
            // Provider: null byte (JSON \u0000)
            (
                br#"{"action":"ai.request","provider":"anthropic\u0000","model":"claude-3-5-sonnet","body":{}}"#,
                "anthropic\u{0000}",
                "claude-3-5-sonnet",
            ),
            // Model: trailing space
            (
                br#"{"action":"ai.request","provider":"anthropic","model":"claude-3-5-sonnet ","body":{}}"#,
                "anthropic",
                "claude-3-5-sonnet ",
            ),
            // Model: case
            (
                br#"{"action":"ai.request","provider":"anthropic","model":"Claude-3-5-Sonnet","body":{}}"#,
                "anthropic",
                "Claude-3-5-Sonnet",
            ),
        ];

    for (wire_bytes, expected_provider, expected_model) in cases {
        let parsed = parse_request(wire_bytes).unwrap();
        match parsed {
            ParsedRequest::Ai(req) => {
                assert_eq!(
                    req.provider, *expected_provider,
                    "provider must be kept exactly as it came over the wire: expected {:?}",
                    expected_provider
                );
                assert_eq!(
                    req.model, *expected_model,
                    "model must be kept exactly as it came over the wire: expected {:?}",
                    expected_model
                );
            }
            other => panic!("expected Ai, got {other:?}"),
        }
    }
}

// -- parse_request: errors of every action --

#[test]
fn parse_request_invalid_json() {
    let err = parse_request(b"not json").unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_request_empty_bytes() {
    let err = parse_request(b"").unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_request_unsupported_action() {
    let data = br#"{"action":"fs.delete","binary":"/bin/rm"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::UnsupportedAction));
}

#[test]
fn parse_request_missing_action() {
    let data = br#"{"binary":"/bin/ls"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::InvalidJson));
}

#[test]
fn parse_request_action_case_sensitive() {
    // "NET.TUNNEL" is NOT "net.tunnel", which parses with the same fields (`parse_tunnel_valid`).
    let data = br#"{"action":"NET.TUNNEL","destination":"dst_echo"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(matches!(err, SchemaError::UnsupportedAction));
}

// -- gateway.shutdown: only the exact action --

#[test]
fn parse_request_shutdown_valid() {
    // "gateway.shutdown" is recognized and gives ParsedRequest::Shutdown.
    let data = br#"{"action":"gateway.shutdown"}"#;
    let parsed = parse_request(data).unwrap();
    assert!(
        matches!(parsed, ParsedRequest::Shutdown),
        "gateway.shutdown must parse to Shutdown variant"
    );
}

#[test]
fn parse_request_shutdown_prefix_rejected() {
    // "gateway.shutdown.evil" is NOT "gateway.shutdown": a prefix does not count.
    let data = br#"{"action":"gateway.shutdown.evil"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::UnsupportedAction),
        "gateway.shutdown.evil must be UnsupportedAction, got {err:?}"
    );
}

#[test]
fn parse_request_shutdown_case_sensitive() {
    // "GATEWAY.SHUTDOWN" is NOT "gateway.shutdown".
    let data = br#"{"action":"GATEWAY.SHUTDOWN"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::UnsupportedAction),
        "case mismatch must be UnsupportedAction, got {err:?}"
    );
}

// -- gateway.shutdown: deny_unknown_fields --

#[test]
fn parse_request_shutdown_extra_field_rejected() {
    // Without deny_unknown_fields on ShutdownRequest serde would ignore the field "extra".
    let data = br#"{"action":"gateway.shutdown","extra":"x"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::InvalidJson),
        "extra field must trigger InvalidJson via deny_unknown_fields, got {err:?}"
    );
}

// The counterpart: WITHOUT another field it parses, so only the unknown field is refused.
#[test]
fn parse_request_shutdown_no_extra_fields_accepted() {
    let data = br#"{"action":"gateway.shutdown"}"#;
    assert!(
        parse_request(data).is_ok(),
        "valid shutdown request must succeed"
    );
}

#[test]
fn parse_request_shutdown_with_body_rejected() {
    // gateway.shutdown must NOT have a field `body`, other than ai.request.
    let data = br#"{"action":"gateway.shutdown","body":{}}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::InvalidJson),
        "body field on shutdown must be rejected, got {err:?}"
    );
}

/// A request parses only as an object. As an array (the form by position that serde_derive accepts
/// too) phase 1 would read the action at position 0 and the struct of the action the rest, so a
/// request with a single field would get through both phases. The counterpart for each action: the
/// same request parses as an object.
#[test]
fn parse_request_in_positional_form_is_invalid_json() {
    for (object, positional) in [
        (
            &br#"{"action":"gateway.shutdown"}"#[..],
            &br#"["gateway.shutdown"]"#[..],
        ),
        (
            &br#"{"action":"gateway.reload"}"#[..],
            &br#"["gateway.reload"]"#[..],
        ),
    ] {
        let shown = String::from_utf8_lossy(positional);
        assert!(
            parse_request(object).is_ok(),
            "fixture: the object form of {shown} loads"
        );
        let result = parse_request(positional);
        assert!(
            matches!(result, Err(SchemaError::InvalidJson)),
            "{shown} must be InvalidJson, got {result:?}"
        );
    }
}

// -- gateway.reload: as for gateway.shutdown --

#[test]
fn parse_request_reload_valid() {
    let data = br#"{"action":"gateway.reload"}"#;
    let parsed = parse_request(data).unwrap();
    assert!(
        matches!(parsed, ParsedRequest::Reload),
        "gateway.reload must parse to Reload variant"
    );
}

#[test]
fn parse_request_reload_prefix_rejected() {
    // "gateway.reload.evil" is NOT "gateway.reload": a prefix does not count.
    let data = br#"{"action":"gateway.reload.evil"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::UnsupportedAction),
        "gateway.reload.evil must be UnsupportedAction, got {err:?}"
    );
}

#[test]
fn parse_request_reload_case_sensitive() {
    let data = br#"{"action":"GATEWAY.RELOAD"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::UnsupportedAction),
        "case mismatch must be UnsupportedAction, got {err:?}"
    );
}

/// deny_unknown_fields on ReloadRequest: another field is InvalidJson; without the attribute serde
/// would ignore it silently. The counterpart is `parse_request_reload_valid`.
#[test]
fn parse_request_reload_extra_field_rejected() {
    let data = br#"{"action":"gateway.reload","extra":"x"}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::InvalidJson),
        "extra field must trigger InvalidJson via deny_unknown_fields, got {err:?}"
    );
}

#[test]
fn parse_request_reload_with_body_rejected() {
    // gateway.reload has NO data: the anchor decides, never the client.
    let data = br#"{"action":"gateway.reload","body":{}}"#;
    let err = parse_request(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::InvalidJson),
        "body field on reload must be rejected, got {err:?}"
    );
}

/// A reload is no ai.request, so the helper for that type refuses it.
#[test]
fn reload_is_not_an_ai_request() {
    let data = br#"{"action":"gateway.reload"}"#;
    let err = AiProxyRequest::parse(data).unwrap_err();
    assert!(
        matches!(err, SchemaError::UnsupportedAction),
        "gateway.reload must be UnsupportedAction for AiProxyRequest, got {err:?}"
    );
}

// -- Inputs that hit known weaknesses of parsers --
//
// The input comes from a client that is not trusted.

/// A request with two fields "action" is refused, whichever comes first. Otherwise an attack could
/// try to make phase 1 (ActionPeek) read one action and phase 2 (the struct of the action) the
/// other. serde refuses the second field of a name in a derived struct, in both phases.
///
/// The counterpart: each of the two requests parses with one "action".
#[test]
fn fuzz_duplicate_action_keys_consistent() {
    for single in [
        &br#"{"action":"gateway.shutdown"}"#[..],
        &br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#[..],
    ] {
        assert!(
            parse_request(single).is_ok(),
            "fixture: one action parses: {}",
            String::from_utf8_lossy(single)
        );
    }
    for doubled in [
        &br#"{"action":"gateway.shutdown","action":"gateway.shutdown"}"#[..],
        &br#"{"action":"gateway.shutdown","action":"gateway.reload"}"#[..],
        &br#"{"action":"gateway.shutdown","action":"ai.request","provider":"p","model":"m","body":{}}"#
            [..],
        &br#"{"action":"ai.request","provider":"p","model":"m","body":{},"action":"gateway.shutdown"}"#
            [..],
    ] {
        let result = parse_request(doubled);
        assert!(
            matches!(result, Err(SchemaError::InvalidJson)),
            "{} must be InvalidJson, got {result:?}",
            String::from_utf8_lossy(doubled)
        );
    }
}

/// A raw null byte (0x00) inside a JSON string is not valid JSON; it would have to be an escape.
/// The counterpart: without it the same request parses.
#[test]
fn fuzz_nul_byte_in_string() {
    let data = b"{\"action\":\"ai.request\",\"provider\":\"p\x00q\",\"model\":\"m\",\"body\":{}}";
    let result = parse_request(data);
    assert!(
        result.is_err(),
        "raw NUL byte in JSON string must be rejected (not valid JSON)"
    );

    // The counterpart: the same request without the null byte.
    let clean = br#"{"action":"ai.request","provider":"pq","model":"m","body":{}}"#;
    assert!(
        parse_request(clean).is_ok(),
        "control: clean provider must accept"
    );
}

/// A null byte OUTSIDE a string is not valid JSON.
#[test]
fn fuzz_nul_byte_outside_string() {
    let data = b"\x00{\"action\":\"ai.request\",\"provider\":\"p\",\"model\":\"m\",\"body\":{}}";
    let result = parse_request(data);
    assert!(result.is_err(), "NUL before JSON must be rejected");
}

/// A UTF-8 byte order mark before the JSON, as some editors write it: serde_json does NOT
/// accept it.
#[test]
fn fuzz_bom_prefix_rejected() {
    let data =
        b"\xEF\xBB\xBF{\"action\":\"ai.request\",\"provider\":\"p\",\"model\":\"m\",\"body\":{}}";
    let result = parse_request(data);
    assert!(
        result.is_err(),
        "UTF-8 BOM must be rejected (serde_json strict)"
    );
}

/// A deeply nested body: a RawValue checks the syntax without reading it into a tree and has NO
/// limit of its depth, so 200 levels are accepted. That is how serde_json works; the body is handed
/// on without a look into it.
#[test]
fn fuzz_extreme_body_nesting() {
    // 200 levels of nested arrays.
    let open = "[".repeat(200);
    let close = "]".repeat(200);
    let json =
        format!(r#"{{"action":"ai.request","provider":"p","model":"m","body":{open}{close}}}"#);
    let result = parse_request(json.as_bytes());
    assert!(
        result.is_ok(),
        "RawValue accepts deep nesting (no recursion limit)"
    );

    // A flat body is accepted too.
    let flat = br#"{"action":"ai.request","provider":"p","model":"m","body":[]}"#;
    assert!(
        parse_request(flat).is_ok(),
        "control: flat body also accepted"
    );
}

/// Bytes after valid JSON: `serde_json::from_slice` does NOT accept them.
#[test]
fn fuzz_trailing_garbage_rejected() {
    let data = br#"{"action":"ai.request","provider":"p","model":"m","body":{}}GARBAGE"#;
    let result = parse_request(data);
    assert!(
        result.is_err(),
        "trailing bytes after JSON must be rejected"
    );
}

/// Characters beyond ASCII in provider and model: the schema only checks that they are not empty.
/// The rule for the name of a provider (only ASCII) is in config.rs.
#[test]
fn fuzz_unicode_provider_accepted_by_parser() {
    let data = r#"{"action":"ai.request","provider":"日本語","model":"модель","body":{}}"#;
    let result = parse_request(data.as_bytes());
    // Whether the provider exists is checked by proxy_ai_routes.rs when it looks it up.
    assert!(
        result.is_ok(),
        "Unicode provider must be accepted by parser (validation elsewhere)"
    );
}

/// A number instead of a string as the action.
#[test]
fn fuzz_action_wrong_type_rejected() {
    let data = br#"{"action":42,"provider":"p","model":"m","body":{}}"#;
    let result = parse_request(data);
    assert!(result.is_err(), "action as integer must be rejected");
}

/// An array around the object.
#[test]
fn fuzz_array_toplevel_rejected() {
    let data = br#"[{"action":"ai.request","provider":"p","model":"m","body":{}}]"#;
    let result = parse_request(data);
    assert!(result.is_err(), "array as top-level must be rejected");
}

/// `body: null` is accepted, since null is valid JSON for a RawValue; a missing body is refused,
/// since the field is required.
#[test]
fn fuzz_body_null_vs_missing() {
    // `body: null` parses.
    let with_null = br#"{"action":"ai.request","provider":"p","model":"m","body":null}"#;
    assert!(
        parse_request(with_null).is_ok(),
        "body:null must be accepted (valid JSON value)"
    );

    // Without a body it does not.
    let without = br#"{"action":"ai.request","provider":"p","model":"m"}"#;
    assert!(
        parse_request(without).is_err(),
        "missing body must be rejected"
    );
}

/// A very long provider, here 100 KB, is accepted: `parse_request` has NO limit of its own; wire.rs
/// has one for the whole message (10 MiB).
#[test]
fn fuzz_very_long_provider() {
    let long_p = "a".repeat(100_000);
    let json =
        format!(r#"{{"action":"ai.request","provider":"{long_p}","model":"m","body":{{}}}}"#);
    let result = parse_request(json.as_bytes());
    assert!(
        result.is_ok(),
        "100KB provider must be accepted by parser (wire limits elsewhere)"
    );
}

/// The white space of JSON (tab, line feed, carriage return) is accepted between the tokens.
#[test]
fn fuzz_whitespace_variants() {
    let data =
        b"{\n\t\"action\"\r:\t\"ai.request\"\n,\"provider\":\"p\",\"model\":\"m\",\"body\":{}}";
    let result = parse_request(data);
    assert!(result.is_ok(), "JSON whitespace variants must be accepted");
}

/// An empty JSON object has no field action.
#[test]
fn fuzz_empty_object() {
    let data = br#"{}"#;
    let result = parse_request(data);
    assert!(result.is_err(), "empty object (no action) must be rejected");
}

// -- Properties --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        /// `parse_request` MUST NOT panic at ANY input. It gets the input of a client that is not
        /// trusted, and a panic would end the whole daemon (`abort.rs`).
        ///
        /// Random bytes; that valid requests parse is checked by the cells above.
        #[test]
        fn prop_parse_request_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            // The result does not matter, only that there is no panic.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fuzz: only that the parser does not panic is measured; Ok and Err are both valid"
            )]
            let _ = parse_request(&data);
        }

        /// Every valid request with a random provider and model parses, and both arrive
        /// unchanged. (That empty ones are refused is checked by the cells about
        /// `EmptyField`.)
        #[test]
        fn prop_parse_ai_postconditions(
            provider in "[a-z0-9\\-]{1,64}",
            model in "[a-z0-9\\-]{1,64}",
        ) {
            let json = format!(
                r#"{{"action":"ai.request","provider":"{provider}","model":"{model}","body":{{}}}}"#
            );
            let parsed = parse_request(json.as_bytes());
            match parsed {
                Ok(ParsedRequest::Ai(req)) => {
                    prop_assert_eq!(&req.provider, &provider);
                    prop_assert_eq!(&req.model, &model);
                }
                other => prop_assert!(false, "a valid ai.request must parse, got {other:?}"),
            }
        }
    }
}

// -- The table of codes and HTTP statuses --

/// Every code of a denial with its wording in the answer, at its place by [`denied_code_slot`].
const DENIED_CODES: [(DeniedCode, &str); 17] = [
    (DeniedCode::PolicyDeny, "PolicyDeny"),
    (DeniedCode::KillSwitch, "KillSwitch"),
    (DeniedCode::AdminDenied, "AdminDenied"),
    (DeniedCode::SessionRequired, "SessionRequired"),
    (DeniedCode::PassphraseRejected, "PassphraseRejected"),
    (DeniedCode::ConfirmRejected, "ConfirmRejected"),
    (DeniedCode::ProviderOpRejected, "ProviderOpRejected"),
    (DeniedCode::DoorOpRejected, "DoorOpRejected"),
    (DeniedCode::KeyRootOpRejected, "KeyRootOpRejected"),
    (DeniedCode::ProviderUnavailable, "ProviderUnavailable"),
    (DeniedCode::ModelFieldRejected, "ModelFieldRejected"),
    (DeniedCode::NonPublicIp, "NonPublicIp"),
    (DeniedCode::ShutdownDenied, "ShutdownDenied"),
    (DeniedCode::ReloadDenied, "ReloadDenied"),
    (DeniedCode::ReloadRejected, "ReloadRejected"),
    (DeniedCode::PolicySettingRejected, "PolicySettingRejected"),
    (DeniedCode::ForeignAccount, "ForeignAccount"),
];

/// Every code of an error in the program as it is delivered, with its wording in the answer and its
/// HTTP status by RFC 9110 (431 by RFC 6585), at its place by [`error_code_slot`].
const ERROR_CODES: [(ErrorCode, &str, u16); 32] = [
    (ErrorCode::InvalidRequest, "InvalidRequest", 400),
    (ErrorCode::EmptyMessage, "EmptyMessage", 400),
    (ErrorCode::ReadError, "ReadError", 400),
    (ErrorCode::UnsupportedRoute, "UnsupportedRoute", 404),
    (ErrorCode::SecretNotFound, "SecretNotFound", 404),
    (ErrorCode::MethodNotAllowed("GET"), "MethodNotAllowed", 405),
    (ErrorCode::ProxyAuthRequired, "ProxyAuthRequired", 407),
    (ErrorCode::SessionActive, "SessionActive", 409),
    (ErrorCode::KillSwitchBlocked, "KillSwitchBlocked", 409),
    (ErrorCode::GatewayLockHeld, "GatewayLockHeld", 409),
    (ErrorCode::DoorPortInUse, "DoorPortInUse", 409),
    (ErrorCode::LengthRequired, "LengthRequired", 411),
    (ErrorCode::MessageTooLarge, "MessageTooLarge", 413),
    (ErrorCode::UpgradeRequired, "UpgradeRequired", 426),
    (
        ErrorCode::SessionUpgradeRequired,
        "SessionUpgradeRequired",
        426,
    ),
    (ErrorCode::HeadTooLarge, "HeadTooLarge", 431),
    (ErrorCode::SecretStoreFailure, "SecretStoreFailure", 500),
    (ErrorCode::ProviderOpFailed, "ProviderOpFailed", 500),
    (ErrorCode::DoorOpFailed, "DoorOpFailed", 500),
    (ErrorCode::KeyRootOpFailed, "KeyRootOpFailed", 500),
    (ErrorCode::InternalError, "InternalError", 500),
    (ErrorCode::SecretLoadError, "SecretLoadError", 500),
    (ErrorCode::PeerIdentityError, "PeerIdentityError", 500),
    (ErrorCode::ResponseTooLarge, "ResponseTooLarge", 500),
    (ErrorCode::ResolveError, "ResolveError", 502),
    (ErrorCode::ConnectError, "ConnectError", 502),
    (ErrorCode::EgressError, "EgressError", 502),
    (
        ErrorCode::ConnectionLimitReached,
        "ConnectionLimitReached",
        503,
    ),
    (ErrorCode::AuditFailure, "AuditFailure", 503),
    (ErrorCode::PolicySettingFailed, "PolicySettingFailed", 500),
    (ErrorCode::MemoryLimitReached, "MemoryLimitReached", 503),
    (ErrorCode::ProviderTimeout, "ProviderTimeout", 504),
];

/// The place of the code of a denial in [`DENIED_CODES`]. It names every code and has no default: a
/// new one compiles only once it has its place here. An array of a fixed length alone would stay
/// green and silently check fewer codes.
fn denied_code_slot(code: &DeniedCode) -> usize {
    match code {
        DeniedCode::PolicyDeny => 0,
        DeniedCode::KillSwitch => 1,
        DeniedCode::AdminDenied => 2,
        DeniedCode::SessionRequired => 3,
        DeniedCode::PassphraseRejected => 4,
        DeniedCode::ConfirmRejected => 5,
        DeniedCode::ProviderOpRejected => 6,
        DeniedCode::DoorOpRejected => 7,
        DeniedCode::KeyRootOpRejected => 8,
        DeniedCode::ProviderUnavailable => 9,
        DeniedCode::ModelFieldRejected => 10,
        DeniedCode::NonPublicIp => 11,
        DeniedCode::ShutdownDenied => 12,
        DeniedCode::ReloadDenied => 13,
        DeniedCode::ReloadRejected => 14,
        DeniedCode::PolicySettingRejected => 15,
        DeniedCode::ForeignAccount => 16,
    }
}

/// The place of the code of an error in [`ERROR_CODES`]; the code of the mock provider has a
/// cell of its own. It names every code and has no default, as [`denied_code_slot`].
fn error_code_slot(code: &ErrorCode) -> Option<usize> {
    match code {
        ErrorCode::InvalidRequest => Some(0),
        ErrorCode::EmptyMessage => Some(1),
        ErrorCode::ReadError => Some(2),
        ErrorCode::UnsupportedRoute => Some(3),
        ErrorCode::SecretNotFound => Some(4),
        ErrorCode::MethodNotAllowed(_) => Some(5),
        ErrorCode::ProxyAuthRequired => Some(6),
        ErrorCode::SessionActive => Some(7),
        ErrorCode::KillSwitchBlocked => Some(8),
        ErrorCode::GatewayLockHeld => Some(9),
        ErrorCode::DoorPortInUse => Some(10),
        ErrorCode::LengthRequired => Some(11),
        ErrorCode::MessageTooLarge => Some(12),
        ErrorCode::UpgradeRequired => Some(13),
        ErrorCode::SessionUpgradeRequired => Some(14),
        ErrorCode::HeadTooLarge => Some(15),
        ErrorCode::SecretStoreFailure => Some(16),
        ErrorCode::ProviderOpFailed => Some(17),
        ErrorCode::DoorOpFailed => Some(18),
        ErrorCode::KeyRootOpFailed => Some(19),
        ErrorCode::InternalError => Some(20),
        ErrorCode::SecretLoadError => Some(21),
        ErrorCode::PeerIdentityError => Some(22),
        ErrorCode::ResponseTooLarge => Some(23),
        ErrorCode::ResolveError => Some(24),
        ErrorCode::ConnectError => Some(25),
        ErrorCode::EgressError => Some(26),
        ErrorCode::ConnectionLimitReached => Some(27),
        ErrorCode::AuditFailure => Some(28),
        ErrorCode::PolicySettingFailed => Some(29),
        ErrorCode::MemoryLimitReached => Some(30),
        ErrorCode::ProviderTimeout => Some(31),
        #[cfg(feature = "mock-connector")]
        ErrorCode::ProviderError => None,
    }
}

/// The `reason_code` of an answer, as it is sent.
fn reason_code_on_the_wire(response: &ProxyResponse) -> String {
    let v: serde_json::Value =
        serde_json::from_slice(&response.to_bytes()).expect("test: the response is JSON");
    v["reason_code"]
        .as_str()
        .expect("test: reason_code is a string")
        .to_string()
}

/// Every code has its wording in the answer and its status: `denied` always 403, `error` by its
/// code; `ok` is 200, and the status of the provider stays in the body. Every code stands at its
/// place in the table, so the cell checks every code of the type.
#[test]
fn http_status_covers_every_client_reason_code() {
    assert_eq!(ProxyResponse::ok(200, json!({})).http_status(), 200);
    assert_eq!(
        ProxyResponse::ok(502, json!({})).http_status(),
        200,
        "the status of the provider stays in the body"
    );
    for (i, (code, wire)) in DENIED_CODES.into_iter().enumerate() {
        assert_eq!(denied_code_slot(&code), i, "{wire} is not on its place");
        let response = ProxyResponse::denied(code, "d");
        assert_eq!(response.http_status(), 403, "{wire}");
        assert_eq!(reason_code_on_the_wire(&response), wire);
    }
    for (i, (code, wire, status)) in ERROR_CODES.into_iter().enumerate() {
        assert_eq!(
            error_code_slot(&code),
            Some(i),
            "{wire} is not on its place"
        );
        let response = ProxyResponse::error(code, "d");
        assert_eq!(response.http_status(), status, "{wire}");
        assert_eq!(reason_code_on_the_wire(&response), wire);
    }
}

/// The code of the mock provider: its wording, its status and no required header.
#[cfg(feature = "mock-connector")]
#[test]
fn the_mock_code_keeps_its_wire_name_and_status() {
    let response = ProxyResponse::error(ErrorCode::ProviderError, "d");
    assert_eq!(response.http_status(), 502);
    assert_eq!(reason_code_on_the_wire(&response), "ProviderError");
    assert_eq!(response.required_header(), None);
}

/// Only 405, 407 and 426 have a required header (RFC 9110 §15.5.6, §15.5.8, §15.5.22): the allowed
/// method, the kind of credentials, the protocol.
#[test]
fn only_405_407_and_426_carry_a_required_header() {
    for (code, wire, status) in ERROR_CODES {
        let want = match wire {
            "MethodNotAllowed" => Some(("Allow", "GET")),
            "ProxyAuthRequired" => Some(("Proxy-Authenticate", "Basic realm=\"aumono-gateway\"")),
            "UpgradeRequired" => Some(("Upgrade", "aumono-tunnel/1")),
            "SessionUpgradeRequired" => Some(("Upgrade", "aumono-session/1")),
            _ => None,
        };
        assert_eq!(
            ProxyResponse::error(code, "d").required_header(),
            want,
            "{wire}"
        );
        assert_eq!(want.is_some(), [405, 407, 426].contains(&status), "{wire}");
    }
    for (code, wire) in DENIED_CODES {
        assert_eq!(
            ProxyResponse::denied(code, "d").required_header(),
            None,
            "{wire}"
        );
    }
    assert_eq!(ProxyResponse::ok(200, json!({})).required_header(), None);
}

/// Each of the three fns that build an answer filters its `detail`. The type of the field forces
/// that; this cell notices if the filter is taken out of the only place that makes it.
///
/// It checks what a display or terminal would misread: a BiDi override (no control character of
/// JSON, so it would go through as it is), a control byte of C0, and DEL. `reason_code` is not
/// filtered, since it is a fixed id.
#[test]
fn every_response_detail_is_filtered_at_its_only_construction_site() {
    const RAW: &str = "a\u{202e}b\u{1b}c\u{7f}d";
    const WANT: &str = "a0xe20x800xaeb0x1bc0x7fd";
    for (what, bytes) in [
        (
            "denied",
            ProxyResponse::denied(DeniedCode::PolicyDeny, RAW).to_bytes(),
        ),
        (
            "error",
            ProxyResponse::error(ErrorCode::InvalidRequest, RAW).to_bytes(),
        ),
        (
            "error_with_leftovers",
            ProxyResponse::error_with_leftovers(
                ErrorCode::SecretStoreFailure,
                RAW,
                vec!["secret".to_string()],
            )
            .to_bytes(),
        ),
    ] {
        let v: serde_json::Value =
            serde_json::from_slice(&bytes).expect("test: the response is JSON");
        let detail = v["detail"].as_str().expect("test: detail is a string");
        assert_eq!(detail, WANT, "{what}: the detail must be sanitized");
    }
    // The counterpart: a text without such characters stays as it is; the filter must not damage a
    // good one.
    let v: serde_json::Value = serde_json::from_slice(
        &ProxyResponse::denied(DeniedCode::PolicyDeny, "plain ascii - ok").to_bytes(),
    )
    .expect("test: the response is JSON");
    assert_eq!(v["detail"], "plain ascii - ok");
    assert_eq!(v["reason_code"], "PolicyDeny");
}
