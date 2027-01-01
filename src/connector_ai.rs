// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! `ai.request`: the request to a provider with its key from the secret store. It decides, loads
//! the key, sends the request through `egress.rs`, books it and returns the response
//! ([`ai_request`]). Every error ends the request, fail-closed ([`AiConnectorError`]).

use std::time::Instant;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, EventKind, RequestBuffer};
use crate::decision::{decide, AiAsk, Ask, Decision, EgressAsk, GatewayCtx, ReasonCode};
use crate::egress::{egress_request, EgressError, EgressParams, EgressResponse, EgressStamp};
use crate::http_client::Stopping;
use crate::policy_schema::{AiScope, CheckedCapability, CheckedDestination, ExecLimits};
use crate::rate_limiter::{payload_exceeds_limit, runtime_exceeds_limit};
use crate::secret_store::{LoadedSecret, SecretStoreError};

// -- Error --

/// Why a request to a provider failed; each of these ends it, fail-closed. The cause is already
/// booked when the error arises, except with [`Self::Audit`], where the anchor of the chain cannot
/// be read.
///
/// A variant carries only what `proxy_ai_routes.rs::map_ai_error` reads, so nothing else can reach
/// a client.
#[derive(Debug)]
pub enum AiConnectorError {
    /// The decision denies the request (`ai.request` or `net.egress.request`).
    Denied(ReasonCode),
    /// The body has `bytes` bytes, more than the `limit` of the grant.
    RequestTooLarge { bytes: usize, limit: u64 },
    /// Any other error of the egress, such as TLS or the transport; `book_transport_error_result`
    /// books the cause as `AI_REQUEST_RESULT`.
    Egress,
    /// The certificate of the provider fits no pin of its entry (`EgressError::CertPinMismatch`);
    /// booked as [`Self::Egress`].
    CertificateChanged,
    /// The 2xx response of the provider is above the `limit` of the grant (`max_output_bytes`): the
    /// request went out and may have cost money, but its response does not get through. Booked as
    /// [`Self::Egress`].
    ResponseTooLarge { limit: usize },
    /// The request went out and may have cost money, but its answer, for a stream its head, was not
    /// there in time (`egress.rs::EXCHANGE_DEADLINE`, or earlier if the gateway stops). Booked as
    /// [`Self::Egress`].
    AnswerTimeout,
    /// The anchor of the chain against rollback could not be read while the key was loaded
    /// (`secret_store.rs::load_split`). This is NOT a denial but a failure of the audit log: the
    /// proxy stops the gateway (stage 4 of I-3).
    Audit(crate::audit::AuditError),
    /// Loading the key failed AFTER the grant (not found, rollback, decryption, an invalid stored
    /// value). It is booked as `AI_REQUEST_DENY` with [`AuditReason::SecretLoadFailed`] and the
    /// cause.
    ///
    /// ⛔ An error of the audit log while loading is NOT this case: [`load_key`] makes it
    /// [`Self::Audit`].
    SecretLoad,
}

/// What the caller gets for an error of the egress: the limit of the response, an answer that did
/// not come in time and a certificate that fits no pin have variants of their own, everything else
/// is [`AiConnectorError::Egress`].
fn connector_error_of(err: &EgressError) -> AiConnectorError {
    match err {
        &EgressError::ResponseTooLarge { limit } => AiConnectorError::ResponseTooLarge { limit },
        EgressError::AnswerTimeout => AiConnectorError::AnswerTimeout,
        EgressError::CertPinMismatch(_) => AiConnectorError::CertificateChanged,
        _ => AiConnectorError::Egress,
    }
}

// -- Records --

/// What stays the same in all records of a request. [`Self::audit`] books with it; only the RESULT
/// with the numbers of tokens is built by hand ([`book_success_result`]).
struct AiOpCtx<'a> {
    policy_hash: &'a str,
    subject_id: &'a str,
    who: &'a str,
    destination_id: &'a str,
    provider: &'a str,
    model: &'a str,
}

impl<'a> AiOpCtx<'a> {
    /// The context of the request `params` under the policy with `policy_hash`.
    fn of(params: &AiRequestParams<'a>, policy_hash: &'a str) -> Self {
        Self {
            policy_hash,
            subject_id: params.subject_id,
            who: params.who,
            destination_id: params.destination_id,
            provider: params.provider,
            model: params.model,
        }
    }

    /// `detail` with who asks in front of it. ⛔ Never behind it: the client chooses the model, and
    /// one like `x;program:claude` would then stand before the real field.
    fn named(&self, detail: &str) -> String {
        format!("{};{detail}", self.who)
    }

    /// Books an event of this request, with 0 tokens.
    fn audit(
        &self,
        audit: &mut RequestBuffer,
        event_kind: EventKind,
        decision: AuditDecision,
        reason_code: AuditReason,
        detail: &str,
    ) {
        audit.push(&AuditEvent {
            event_kind,
            policy_hash: self.policy_hash,
            subject_id: self.subject_id,
            action: "ai.request",
            decision,
            reason_code,
            detail,
            resource_ref: self.destination_id,
            provider: self.provider,
            provider_model_id: self.model,
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
    }
}

/// `AI_REQUEST_RESULT(transport_error)`, for a whole response and for a stream whose egress failed
/// BEFORE the ACK: a request whose INTENT is booked ends with a RESULT. An INTENT without one is
/// left by a stream if the process ended or the audit log failed before its end was booked
/// (`INVARIANTS` I-3, P3c).
///
/// `decision` and `reason_code` are empty, as in every record of this kind (POLICY_SPEC §12 S6).
///
/// The text of the error can carry text of the other side, such as the names in its certificate;
/// the chain sanitizes it when it takes the record (I-44).
fn book_transport_error_result(
    op: &AiOpCtx<'_>,
    audit: &mut RequestBuffer,
    egress_err: &EgressError,
) {
    let classified_err = egress_err.to_string();
    op.audit(
        audit,
        EventKind::AiRequestResult,
        AuditDecision::None,
        AuditReason::None,
        &format!(
            "status:transport_error;provider:{};model:{};error:{classified_err}",
            op.provider, op.model
        ),
    )
}

// -- ai_request --
//
// The records of a request that a decision denies: POLICY_DENY and AI_REQUEST_DENY. Of one that
// goes out: POLICY_ALLOW twice, AI_REQUEST_INTENT, the record of the egress, and AI_REQUEST_RESULT.
//
// POLICY_SPEC §4.9: every ai.request to the outside is also a net.egress.request, and both
// decisions must allow it.

/// Loads the API key. It books its events into the buffer of the request, so they come after the
/// decisions, and reads the anchor against rollback from the chain itself. In the program this is
/// `proxy_ai_routes.rs::provider_key_loader`.
pub(crate) type ApiKeyLoader<'a> =
    &'a dyn Fn(&mut RequestBuffer) -> Result<LoadedKey, SecretStoreError>;

/// The loaded key and its `key_hash` for the `AI_REQUEST_INTENT`. Only the chain makes that value,
/// with its own key (`audit_hash.rs::KeyHash`).
pub(crate) struct LoadedKey {
    pub secret: LoadedSecret,
    pub key_hash: crate::audit::KeyHash,
}

/// The parameters of a request.
pub(crate) struct AiRequestParams<'a> {
    pub subject_id: &'a str,
    /// Who asks, as fields for the records (`caller.rs::Caller::fields`); it decides nothing.
    pub who: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub request_body: &'a [u8],
    /// Loads the API key ([`ApiKeyLoader`]). `None` means that the provider needs none.
    ///
    /// ⛔ It is called ONLY after both decisions and the limit of the body, right before
    /// `AI_REQUEST_INTENT` (step 3d of [`ai_request_gates`]), and NEVER before. Otherwise the
    /// secret store would be read and decrypted for requests that the kill switch or the policy
    /// denies.
    pub api_key_loader: Option<ApiKeyLoader<'a>>,
    pub destination_id: &'a str,
    /// Path and headers from the checked config of the provider.
    pub request: &'a crate::config::ProviderRequest,
}

/// How the request gets out: through the real egress, or in cells in plain text to a local server.
/// So program and cells use the same code around it.
enum EgressMode {
    /// The exchange ends earlier if the gateway stops.
    Production(Stopping),
    #[cfg(test)]
    Test {
        addr: std::net::SocketAddr,
        connect_timeout: std::time::Duration,
        read_timeout: std::time::Duration,
    },
}

/// Sends a request to a provider and returns the whole response:
/// - [`ai_request_gates`]: both decisions, the limit of the body, the key, AI_REQUEST_INTENT;
/// - `egress_request`: the HTTP call;
/// - AI_REQUEST_RESULT with its outcome.
///
/// LIMIT: the records are in the buffer of the request and reach the disk only after the call
/// (`proxy_booking.rs::merge_temp_audit`). If the process dies during the call, the request is out
/// and the chain does not name it; the next start only notices the crash (I-3). A stop is no such
/// case: from then on the call has only the grace of `stopping`, and its records are booked.
pub(crate) fn ai_request(
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
    stopping: Stopping,
) -> Result<EgressResponse, AiConnectorError> {
    ai_request_impl(EgressMode::Production(stopping), params, ctx, audit)
}

/// Fixture access: as `ai_request`, in plain text to a local server at `addr`.
#[cfg(test)]
pub(crate) fn ai_request_with_test_agent(
    addr: std::net::SocketAddr,
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> Result<EgressResponse, AiConnectorError> {
    ai_request_impl(
        EgressMode::Test {
            addr,
            connect_timeout: std::time::Duration::from_millis(5000),
            read_timeout: std::time::Duration::from_millis(30000),
        },
        params,
        ctx,
        audit,
    )
}

/// Fixture access: as `ai_request_with_test_agent`, with chosen timeouts.
#[cfg(test)]
pub(crate) fn ai_request_with_test_agent_timeouts(
    addr: std::net::SocketAddr,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> Result<EgressResponse, AiConnectorError> {
    ai_request_impl(
        EgressMode::Test {
            addr,
            connect_timeout,
            read_timeout,
        },
        params,
        ctx,
        audit,
    )
}

/// An open stream with the limits of its grant. The pump enforces them
/// (`proxy_ai_routes.rs::ai_stream_pump`) and does not read the policy again.
pub(crate) struct AiStreamOpen<'p> {
    pub open: crate::http_client::HttpBodyStream,
    pub limits: &'p ExecLimits,
}

/// As [`ai_request`], but the response is a STREAM: after THE SAME steps ([`ai_request_gates`])
/// `egress_request_streaming` reads only the head. The caller gets the body as an `HttpBodyStream`;
/// the proxy delivers it, enforces its limits and books its end.
pub(crate) fn ai_request_stream<'p>(
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'p>,
    audit: &mut RequestBuffer,
    stopping: Stopping,
) -> Result<AiStreamOpen<'p>, AiConnectorError> {
    ai_request_stream_impl(EgressMode::Production(stopping), params, ctx, audit)
}

/// Fixture access: as `ai_request_stream`, in plain text to a local server at `addr`.
#[cfg(test)]
pub(crate) fn ai_request_stream_with_test_agent<'p>(
    addr: std::net::SocketAddr,
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'p>,
    audit: &mut RequestBuffer,
) -> Result<AiStreamOpen<'p>, AiConnectorError> {
    ai_request_stream_impl(
        EgressMode::Test {
            addr,
            connect_timeout: std::time::Duration::from_millis(5000),
            read_timeout: std::time::Duration::from_millis(30000),
        },
        params,
        ctx,
        audit,
    )
}

/// As [`ai_request_impl`], for a stream. The limits belong to the grant and go with the stream, so
/// the pump can enforce them.
fn ai_request_stream_impl<'p>(
    mode: EgressMode,
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'p>,
    audit: &mut RequestBuffer,
) -> Result<AiStreamOpen<'p>, AiConnectorError> {
    let gates = ai_request_gates(&params, ctx, audit)?;
    let policy = ctx.policy().policy();
    let policy_hash = ctx.policy().hash();
    let path = params.request.path();
    let api_key = gates.loaded_key.as_ref();
    let destination = gates.destination;
    let limits = &gates.ai_capability.limits;
    let max_out = limits.max_output_bytes;

    // The headers come from the checked parts of the request, as in `send_collected`; each value is
    // zeroed when dropped (I-8).
    let headers = params.request.headers(api_key);

    let stamp = EgressStamp {
        policy_hash,
        subject_id: params.subject_id,
    };
    let open_result = match mode {
        EgressMode::Production(stopping) => {
            let transport = policy.network.transport.as_ref();
            crate::egress::egress_request_streaming(
                &EgressParams {
                    destination,
                    transport,
                    path,
                    headers: &headers,
                    body: Some(params.request_body),
                    // Without effect for a stream: the pump enforces the limit.
                    max_response_bytes: max_out as usize,
                    allow_non_public_ips: policy.network.allow_non_public_ips,
                },
                audit,
                stamp,
                stopping,
            )
        }
        #[cfg(test)]
        EgressMode::Test {
            addr,
            connect_timeout,
            read_timeout,
        } => crate::egress::egress_stream_with_test_agent(
            addr,
            destination,
            path,
            &headers,
            Some(params.request_body),
            audit,
            stamp,
            connect_timeout,
            read_timeout,
        ),
    };

    let open = match open_result {
        // The egress failed BEFORE the ACK: the request ends with a RESULT here too.
        Err(e) => {
            book_transport_error_result(&AiOpCtx::of(&params, policy_hash), audit, &e);
            return Err(connector_error_of(&e));
        }
        Ok(o) => o,
    };
    Ok(AiStreamOpen { open, limits })
}

/// What [`ai_request_gates`] gives: the destination from the grant of the net, the capability with
/// its limits from that of the AI, and the key.
struct AiRequestGates<'p> {
    destination: &'p CheckedDestination,
    ai_capability: &'p CheckedCapability<AiScope, ExecLimits>,
    loaded_key: Option<LoadedSecret>,
}

/// Everything before the request goes out, for a whole response (`ai_request_impl`) and for a
/// stream (`ai_request_stream_impl`). Whatever is denied ends here, with the same records for both.
///
/// The numbers are fixed, since documents refer to them:
/// 1. decide(`ai.request`) · 2. decide(`net.egress.request`), POLICY_SPEC §4.9
///    ([`granted`])
/// 3. the grants carry destination and limits · 3c. the limit of the body
///    ([`refuse_oversized_payload`]) · 3d. loading the key ([`load_key`])
/// 4. AI_REQUEST_INTENT is booked before the request is sent (see LIMIT at [`ai_request`]), and
///    never has the key or the body
fn ai_request_gates<'p>(
    params: &AiRequestParams<'_>,
    ctx: &GatewayCtx<'p>,
    audit: &mut RequestBuffer,
) -> Result<AiRequestGates<'p>, AiConnectorError> {
    let op = AiOpCtx::of(params, ctx.policy().hash());
    let ai_ask = AiAsk {
        provider: op.provider,
        model: op.model,
    };
    let ai_grant = granted(&op, &ai_ask, ctx, audit, |_| "step:ai_decide".to_string())?;
    let net_ask = EgressAsk {
        destination_id: op.destination_id,
    };
    let net_grant = granted(&op, &net_ask, ctx, audit, |reason| {
        format!("step:net_decide;reason:{}", reason.as_str())
    })?;
    let ai_capability = ai_grant.capability();
    refuse_oversized_payload(&op, params.request_body.len(), ai_capability, audit)?;
    let loaded_key = load_key(&op, params.api_key_loader, audit)?;

    let key_hash = loaded_key
        .as_ref()
        .map_or("none", |loaded| loaded.key_hash.as_str());
    // The names come last: if the field is ever too long, only they are cut, and each of them stands
    // in a field of its own too.
    op.audit(
        audit,
        EventKind::AiRequestIntent,
        AuditDecision::None,
        AuditReason::None,
        &op.named(&format!(
            "key_hash:{key_hash};provider:{};model:{};destination:{}",
            op.provider, op.model, op.destination_id
        )),
    );

    Ok(AiRequestGates {
        destination: net_grant.destination(),
        ai_capability,
        loaded_key: loaded_key.map(|loaded| loaded.secret),
    })
}

/// The grant of [`decide`] for `ask`. A denial is also booked as `AI_REQUEST_DENY`, with its reason
/// and `detail`.
fn granted<'p, A: Ask>(
    op: &AiOpCtx<'_>,
    ask: &A,
    ctx: &GatewayCtx<'p>,
    audit: &mut RequestBuffer,
    detail: impl FnOnce(ReasonCode) -> String,
) -> Result<A::Grant<'p>, AiConnectorError> {
    let Ok(decision) = decide(op.subject_id, ask, ctx, audit);
    match decision {
        Decision::Allow(grant) => Ok(grant),
        Decision::Deny(reason) => {
            op.audit(
                audit,
                EventKind::AiRequestDeny,
                AuditDecision::Deny,
                AuditReason::from(reason),
                &op.named(&detail(reason)),
            );
            Err(AiConnectorError::Denied(reason))
        }
    }
}

/// Denies a body above the limit of the grant, before the key is loaded and anything is sent.
fn refuse_oversized_payload(
    op: &AiOpCtx<'_>,
    observed_bytes: usize,
    capability: &CheckedCapability<AiScope, ExecLimits>,
    audit: &mut RequestBuffer,
) -> Result<(), AiConnectorError> {
    if !payload_exceeds_limit(observed_bytes, &capability.limits) {
        return Ok(());
    }
    let limit_bytes = capability.limits.max_payload_bytes;
    op.audit(
        audit,
        EventKind::PayloadTooLarge,
        AuditDecision::Deny,
        AuditReason::PayloadTooLarge,
        &op.named(&format!(
            "capability:{};observed_bytes:{observed_bytes};limit_bytes:{limit_bytes};\
             side_effect:none",
            capability.id
        )),
    );
    Err(AiConnectorError::RequestTooLarge {
        bytes: observed_bytes,
        limit: limit_bytes,
    })
}

/// Loads the API key if the provider needs one (`loader`).
///
/// ⛔ Call it ONLY AFTER both grants and the limit of the body, see
/// [`AiRequestParams::api_key_loader`]. The loader takes the lock of the audit log itself, so this
/// module holds none.
///
/// ⛔ An error of the audit log while loading is [`AiConnectorError::Audit`]; every other error is
/// [`AiConnectorError::SecretLoad`]. The latter is a denial like those before it and is booked as
/// `AI_REQUEST_DENY` with the cause, whose text never has the value; otherwise the records of this
/// request would end with its grants.
fn load_key(
    op: &AiOpCtx<'_>,
    loader: Option<ApiKeyLoader<'_>>,
    audit: &mut RequestBuffer,
) -> Result<Option<LoadedKey>, AiConnectorError> {
    let Some(load) = loader else {
        return Ok(None);
    };
    match load(audit) {
        Ok(key) => Ok(Some(key)),
        Err(SecretStoreError::Audit(ae)) => Err(AiConnectorError::Audit(ae)),
        Err(other) => {
            op.audit(
                audit,
                EventKind::AiRequestDeny,
                AuditDecision::Deny,
                AuditReason::SecretLoadFailed,
                &op.named(&format!("step:secret_load;cause:{other}")),
            );
            Err(AiConnectorError::SecretLoad)
        }
    }
}

/// The core of [`ai_request`], also for the cells: the steps before ([`ai_request_gates`]), the
/// call ([`send_collected`]) and booking its outcome.
fn ai_request_impl(
    mode: EgressMode,
    params: AiRequestParams<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> Result<EgressResponse, AiConnectorError> {
    let gates = ai_request_gates(&params, ctx, audit)?;
    let op = AiOpCtx::of(&params, ctx.policy().hash());
    let (outcome, elapsed_ms) = send_collected(mode, &params, &gates, ctx, audit);
    observe_runtime(&op, gates.ai_capability, elapsed_ms, audit);
    match outcome {
        Ok(response) => {
            book_success_result(&op, &response, audit);
            Ok(response)
        }
        Err(egress_err) => {
            book_transport_error_result(&op, audit, &egress_err);
            Err(connector_error_of(&egress_err))
        }
    }
}

/// Makes the HTTP call for a whole response and measures its time in milliseconds. The headers come
/// from the checked parts of the request; each value is zeroed when dropped (I-8).
///
/// The limit of the response is `max_output_bytes` (`POLICY_SPEC` §4.6), at most
/// `egress.rs::MAX_RESPONSE_BYTES_HARD_LIMIT`. A 2xx response above it is an error of the egress
/// (`RESPONSE_TOO_LARGE`); one with any other status is cut (`BODY_TRUNCATED`).
fn send_collected(
    mode: EgressMode,
    params: &AiRequestParams<'_>,
    gates: &AiRequestGates<'_>,
    ctx: &GatewayCtx<'_>,
    audit: &mut RequestBuffer,
) -> (Result<EgressResponse, EgressError>, u64) {
    let network = &ctx.policy().policy().network;
    let headers = params.request.headers(gates.loaded_key.as_ref());
    let max_response_bytes = gates.ai_capability.limits.max_output_bytes as usize;
    let stamp = EgressStamp {
        policy_hash: ctx.policy().hash(),
        subject_id: params.subject_id,
    };

    let start = Instant::now();
    let outcome = match mode {
        EgressMode::Production(stopping) => egress_request(
            &EgressParams {
                destination: gates.destination,
                transport: network.transport.as_ref(),
                path: params.request.path(),
                headers: &headers,
                body: Some(params.request_body),
                max_response_bytes,
                allow_non_public_ips: network.allow_non_public_ips,
            },
            audit,
            stamp,
            stopping,
        ),
        #[cfg(test)]
        EgressMode::Test {
            addr,
            connect_timeout,
            read_timeout,
        } => crate::egress::egress_request_with_test_agent_timeouts(
            addr,
            gates.destination,
            params.request.path(),
            &headers,
            Some(params.request_body),
            audit,
            stamp,
            max_response_bytes,
            connect_timeout,
            read_timeout,
        ),
    };
    (outcome, start.elapsed().as_millis() as u64)
}

/// Books a run time above `max_runtime_ms` (`POLICY_SPEC` §4.6).
///
/// For a whole response this limit only OBSERVES: it is noticed when the request is out and paid
/// for, so a denial could not save the cost any more and would only destroy what was paid for. The
/// response is passed on, and `decision` is empty (MATRIX_RULES §V.12), not `deny`.
///
/// ⛔ For a TUNNEL and for a stream the same limit ends the connection (`LIMIT_RUNTIME`,
/// `POLICY_SPEC` §11 R3 and §12): there is no complete response that could be passed on.
fn observe_runtime(
    op: &AiOpCtx<'_>,
    capability: &CheckedCapability<AiScope, ExecLimits>,
    elapsed_ms: u64,
    audit: &mut RequestBuffer,
) {
    if runtime_exceeds_limit(elapsed_ms, &capability.limits) {
        op.audit(
            audit,
            EventKind::RuntimeExceeded,
            AuditDecision::None,
            AuditReason::RuntimeExceeded,
            &format!(
                "capability:{};elapsed_ms:{elapsed_ms};limit_ms:{};side_effect:request_sent",
                capability.id, capability.limits.max_runtime_ms
            ),
        );
    }
}

/// `AI_REQUEST_RESULT(success)` with the numbers of tokens from the response. It is the only record
/// here that has any, so it does not use `AiOpCtx::audit`.
fn book_success_result(op: &AiOpCtx<'_>, response: &EgressResponse, audit: &mut RequestBuffer) {
    let tokens = parse_token_counts(&response.body);
    audit.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: op.policy_hash,
        subject_id: op.subject_id,
        action: "ai.request",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail: &format!(
            "status:success;http_status:{};provider:{};model:{}",
            response.status, op.provider, op.model
        ),
        resource_ref: op.destination_id,
        provider: op.provider,
        provider_model_id: op.model,
        token_in: tokens.input,
        token_out: tokens.output,
        token_total: tokens.total(),
        tls_info: None,
    });
}

/// The numbers of tokens of a response ([`parse_token_counts`]).
struct TokenCounts {
    input: u64,
    output: u64,
}

impl TokenCounts {
    fn total(&self) -> u64 {
        self.input.saturating_add(self.output)
    }
}

/// Reads the numbers of tokens from the body of a response, in the format of Anthropic:
/// `{"usage": {"input_tokens": N, "output_tokens": N}}`. If the body cannot be parsed or a field is
/// missing, the number is 0.
fn parse_token_counts(body: &[u8]) -> TokenCounts {
    let answer: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let count = |name| {
        answer
            .get("usage")
            .and_then(|usage| usage.get(name))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    TokenCounts {
        input: count("input_tokens"),
        output: count("output_tokens"),
    }
}

// -- Tests --

#[cfg(test)]
#[path = "connector_ai_tests.rs"]
mod tests;
