//! The tokens that `parse_token_counts` reads from an answer: missing fields, overflow, hulls of
//! `RawValue`, and any bytes.
//! Included via `#[path]` in `connector_ai_tests.rs` (`mod tokens`). ⛔ PATH TRAP: `super::` is
//! `connector_ai::tests` here, NOT `connector_ai`.

use super::*;
use crate::test_support::raw_value_layers;

#[test]
fn parse_token_counts_valid() {
    let body = br#"{"usage": {"input_tokens": 150, "output_tokens": 300}}"#;
    let tokens = super::parse_token_counts(body);
    assert_eq!(tokens.input, 150);
    assert_eq!(tokens.output, 300);
    assert_eq!(tokens.total(), 450);
}

#[test]
fn parse_token_counts_missing_usage() {
    let body = br#"{"id": "msg_123", "content": "hello"}"#;
    assert_eq!(super::parse_token_counts(body).total(), 0);
}

#[test]
fn parse_token_counts_invalid_json() {
    let body = b"not json at all";
    assert_eq!(super::parse_token_counts(body).total(), 0);
}

#[test]
fn parse_token_counts_partial_fields() {
    // Only input_tokens present
    let body = br#"{"usage": {"input_tokens": 42}}"#;
    let tokens = super::parse_token_counts(body);
    assert_eq!(tokens.input, 42);
    assert_eq!(tokens.output, 0);
    assert_eq!(tokens.total(), 42);
}

#[test]
fn parse_token_counts_empty_body() {
    assert_eq!(super::parse_token_counts(b"").total(), 0);
}

// -- parse_token_counts: overflow --

#[test]
fn parse_token_counts_saturating_on_overflow() {
    // u64::MAX + 1 stays at u64::MAX.
    let body = format!(
        r#"{{"usage": {{"input_tokens": {}, "output_tokens": 1}}}}"#,
        u64::MAX
    );
    let tokens = super::parse_token_counts(body.as_bytes());
    assert_eq!(tokens.input, u64::MAX);
    assert_eq!(tokens.output, 1);
    assert_eq!(
        tokens.total(),
        u64::MAX,
        "total must saturate at u64::MAX, not overflow"
    );
}

#[test]
fn parse_token_counts_both_max() {
    let body = format!(
        r#"{{"usage": {{"input_tokens": {}, "output_tokens": {}}}}}"#,
        u64::MAX,
        u64::MAX
    );
    let tokens = super::parse_token_counts(body.as_bytes());
    assert_eq!(tokens.input, u64::MAX);
    assert_eq!(tokens.output, u64::MAX);
    assert_eq!(
        tokens.total(),
        u64::MAX,
        "total must saturate at u64::MAX, not overflow"
    );
}

// -- parse_token_counts: hulls of RawValue --

/// One hull counts as its content. The parser refuses a hull within a hull, and the response then
/// has no tokens.
#[test]
fn parse_token_counts_reads_one_raw_value_layer_and_rejects_two() {
    let answer = r#"{"usage": {"input_tokens": 7}}"#;
    let one = super::parse_token_counts(raw_value_layers(1, 0, answer).as_bytes());
    assert_eq!((one.input, one.output), (7, 0), "one hull");
    let two = super::parse_token_counts(raw_value_layers(2, 0, answer).as_bytes());
    assert_eq!(two.total(), 0, "two hulls");
}

/// 400 hulls with 120 brackets each give no tokens and do not end the process.
#[test]
fn parse_token_counts_survives_raw_value_layers_far_beyond_the_depth() {
    let tokens = super::parse_token_counts(raw_value_layers(400, 120, "1").as_bytes());
    assert_eq!(tokens.total(), 0);
}

/// If the provider answers with 400 hulls of 120 brackets each, the response gets through
/// unchanged, its record has no tokens, and the process does not end. Fixture trap: the limit of
/// the response must be above the length of the hulls; otherwise the egress refuses it before the
/// tokens are counted.
#[test]
fn ai_request_survives_an_answer_of_raw_value_layers_far_beyond_the_depth() {
    let _lock = crate::test_support::env_lock();
    let server = MockHttpServer::new(crate::test_support::handler_ok_200_raw_value_layers);
    let policy = policy_with_output_limit(4_194_304, server.addr().port());
    let ks = KillSwitch::new();
    let mut audit = RequestBuffer::new();

    let result = super::ai_request_with_test_agent(
        server.addr(),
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
        &GatewayCtx::at(&policy, &ks, crate::test_support::decision_time()),
        &mut audit,
    );

    let response = result.expect("the answer passes through");
    assert_eq!(response.status, 200);
    assert!(
        response.body == raw_value_layers(400, 120, "1").as_bytes(),
        "the answer arrives unchanged"
    );
    let ended = audit
        .events()
        .iter()
        .find(|record| record.event_kind.as_str() == "AI_REQUEST_RESULT")
        .expect("the request ends with its result");
    assert_eq!(
        ended.detail,
        "status:success;http_status:200;provider:anthropic;model:claude-3-5-sonnet"
    );
    assert_eq!(
        (ended.token_in, ended.token_out, ended.token_total),
        (0, 0, 0)
    );
}

// -- Property tests --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    // -- parse_token_counts never panics, whatever the bytes are --

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        #[test]
        fn prop_parse_token_counts_never_panics(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let tokens = parse_token_counts(&data);
            prop_assert_eq!(
                tokens.total(),
                tokens.input.saturating_add(tokens.output),
                "total must equal in.saturating_add(out)"
            );
        }
    }
}
