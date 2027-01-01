// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! A provider for tests that answers WITHOUT the network, always in the same way. As in
//! `connector_ai` it decides, books and answers, but it needs no decision about the net.
//!
//! It exists only in a build with the feature `mock-connector`, and `gateway start` accepts a
//! config with such a provider only with `--allow-mock`. Its mode is one of ok, error, timeout and
//! panic; the config cannot give the body of the response.

use serde_json::json;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, EventKind, RequestBuffer};
use crate::config::{MockConfig, MockMode};
use crate::decision::{decide, AiAsk, Decision, GatewayCtx, ReasonCode};
use crate::egress::EgressResponse;
use crate::rate_limiter::payload_exceeds_limit;

// -- Error --

#[derive(Debug)]
pub enum MockConnectorError {
    /// The decision denies the request.
    Denied(ReasonCode),
    /// The body has `bytes` bytes, more than the `limit` of the grant.
    RequestTooLarge { bytes: usize, limit: u64 },
    /// The mode is timeout.
    Timeout { timeout_ms: u64 },
    /// The mode is error.
    MockError { status_code: u16 },
}

// -- Records --

/// What stays the same in all records of a request.
struct MockAuditCtx<'a> {
    policy_hash: &'a str,
    subject_id: &'a str,
    provider: &'a str,
    model: &'a str,
}

impl MockAuditCtx<'_> {
    /// Books an event of this request. The action is always "ai.request", and resource_ref is
    /// empty.
    #[expect(
        clippy::too_many_arguments,
        reason = "nine with &self: the sink and seven fields per record"
    )]
    fn emit(
        &self,
        audit: &mut RequestBuffer,
        event_kind: EventKind,
        decision: AuditDecision,
        reason_code: AuditReason,
        detail: &str,
        token_in: u64,
        token_out: u64,
        token_total: u64,
    ) {
        audit.push(&AuditEvent {
            event_kind,
            policy_hash: self.policy_hash,
            subject_id: self.subject_id,
            action: "ai.request",
            decision,
            reason_code,
            detail,
            resource_ref: "",
            provider: self.provider,
            provider_model_id: self.model,
            token_in,
            token_out,
            token_total,
            tls_info: None,
        })
    }
}

// -- mock_request --
//
// The records of a denied request: POLICY_DENY and MOCK_REQUEST_DENY. Of one whose body is too
// large: POLICY_ALLOW and PAYLOAD_TOO_LARGE. Of one that is answered: POLICY_ALLOW,
// MOCK_REQUEST_INTENT and MOCK_REQUEST_RESULT.

/// The parameters of a request.
pub(crate) struct MockRequestParams<'a> {
    pub subject_id: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub request_body: &'a [u8],
    pub mock_config: &'a MockConfig,
}

/// Answers a request: first `decide("ai.request")` as in `connector_ai`, then the limit of the
/// body, then MOCK_REQUEST_INTENT, and last the outcome of the mode ([`simulated_outcome`]).
///
/// There is NO decide("net.egress.request"), since nothing goes out.
pub(crate) fn mock_request(
    params: MockRequestParams<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> Result<EgressResponse, MockConnectorError> {
    let MockRequestParams {
        subject_id,
        provider,
        model,
        request_body,
        mock_config,
    } = params;
    let mctx = MockAuditCtx {
        policy_hash: ctx.policy().hash(),
        subject_id,
        provider,
        model,
    };

    let Ok(ai_decision) = decide(subject_id, &AiAsk { provider, model }, ctx, audit);
    let ai_grant = match ai_decision {
        Decision::Allow(grant) => grant,
        Decision::Deny(reason) => {
            mctx.emit(
                audit,
                EventKind::MockRequestDeny,
                AuditDecision::Deny,
                AuditReason::from(reason),
                "step:ai_decide",
                0,
                0,
                0,
            );
            return Err(MockConnectorError::Denied(reason));
        }
    };

    // The grant carries the limits.
    let ai_capability = ai_grant.capability();
    let ai_cap_id = ai_capability.id.as_str();
    let ai_limits = &ai_capability.limits;
    if payload_exceeds_limit(request_body.len(), ai_limits) {
        mctx.emit(
            audit,
            EventKind::PayloadTooLarge,
            AuditDecision::Deny,
            AuditReason::PayloadTooLarge,
            &format!(
                "capability:{ai_cap_id};observed_bytes:{};limit_bytes:{};side_effect:none",
                request_body.len(),
                ai_limits.max_payload_bytes
            ),
            0,
            0,
            0,
        );
        return Err(MockConnectorError::RequestTooLarge {
            bytes: request_body.len(),
            limit: ai_limits.max_payload_bytes,
        });
    }

    let mock_detail = format!(
        "provider:{provider};model:{model};mode:{};status_code:{};latency_ms:{}",
        mock_config.mode.name(),
        mock_config.status_code,
        mock_config.latency_ms
    );
    mctx.emit(
        audit,
        EventKind::MockRequestIntent,
        AuditDecision::None,
        AuditReason::None,
        &mock_detail,
        0,
        0,
        0,
    );

    simulated_outcome(&mctx, audit, mock_config)
}

/// The outcome of the mode, booked as MOCK_REQUEST_RESULT except for `panic`:
/// - `ok` answers with the fixed body ([`mock_ok_response`]) and the status code;
/// - `error` is an error with the status code;
/// - `timeout` waits for the latency and is a timeout;
/// - `panic` panics in the thread of the request. Cells look for its text `mock-panic-marker`,
///   which the message of an abort must not show.
fn simulated_outcome(
    mctx: &MockAuditCtx<'_>,
    audit: &mut RequestBuffer,
    mock_config: &MockConfig,
) -> Result<EgressResponse, MockConnectorError> {
    let (provider, model) = (mctx.provider, mctx.model);
    match mock_config.mode {
        MockMode::Ok => {
            let body = mock_ok_response(model);
            let response = EgressResponse {
                status: mock_config.status_code,
                body,
                // There is no connection, and so no certificate.
                leaf_cert_sha256: None,
            };
            mctx.emit(
                audit,
                EventKind::MockRequestResult,
                AuditDecision::None,
                AuditReason::None,
                &format!(
                    "status:success;http_status:{};provider:{provider};model:{model};mock:true",
                    mock_config.status_code
                ),
                10,
                5,
                15,
            );
            Ok(response)
        }
        MockMode::Error => {
            mctx.emit(
                audit,
                EventKind::MockRequestResult,
                AuditDecision::None,
                AuditReason::None,
                &format!(
                    "status:mock_error;http_status:{};provider:{provider};model:{model}",
                    mock_config.status_code
                ),
                0,
                0,
                0,
            );
            Err(MockConnectorError::MockError {
                status_code: mock_config.status_code,
            })
        }
        MockMode::Timeout => {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(
                mock_config.latency_ms,
            )));
            mctx.emit(
                audit,
                EventKind::MockRequestResult,
                AuditDecision::None,
                AuditReason::None,
                &format!(
                    "status:mock_timeout;latency_ms:{};provider:{provider};model:{model}",
                    mock_config.latency_ms
                ),
                0,
                0,
                0,
            );
            Err(MockConnectorError::Timeout {
                timeout_ms: u64::from(mock_config.latency_ms),
            })
        }
        #[expect(
            clippy::panic,
            reason = "the intended trigger of a panic in the thread of the request"
        )]
        MockMode::Panic => panic!("mock-panic-marker"),
    }
}

// -- The fixed response --

#[expect(
    clippy::expect_used,
    reason = "a `Value` is plain data: serializing it never fails"
)]
fn mock_ok_response(model: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "msg_mock_001",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Mock response"}],
        "model": model,
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5}
    }))
    .expect("static JSON must serialize")
}

// -- Tests --

#[cfg(test)]
#[path = "connector_mock_tests.rs"]
mod tests;
