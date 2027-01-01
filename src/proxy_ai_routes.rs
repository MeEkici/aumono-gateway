//! The requests to AI providers (`ai.request`): the choice of provider and destination, the loader
//! of the key, the way that collects the answer, the way that streams it, and the mapping of their
//! ends to the answer.
//!
//! A child module of `proxy` (`mod ai_routes`), whose private items it sees through `use super::*`;
//! `pub(super)` is what `proxy` or its cells need.

use super::*;

// -- Provider and destination --

/// Finds the descriptor and the request parts of a provider by its name in the checked config
/// (`config.rs::CheckedConfig::provider`, which always goes through all of them). If there is none:
/// `denied` with `ProviderUnavailable`.
///
/// SECURITY: reason_code and detail are THE SAME as in the error of [`find_destination_id`], so the
/// client cannot tell from the ANSWER whether the provider is not configured or has no entry of its
/// own in the allowlist. The time they take is not made equal: the gate for the model lies between
/// the two (`prepare_ai_provider`).
pub(super) fn lookup_provider<'a>(
    config: &'a CheckedConfig,
    provider_name: &str,
) -> Result<(&'a ProviderDescriptor, &'a ProviderRequest), ProxyResponse> {
    config.provider(provider_name).ok_or_else(|| {
        ProxyResponse::denied(DeniedCode::ProviderUnavailable, PROVIDER_UNAVAILABLE_DETAIL)
    })
}

/// The text of the error when the provider or its destination is not found. It MUST be the same for
/// both, or a client could find out which providers are configured.
pub(super) const PROVIDER_UNAVAILABLE_DETAIL: &str = "the specified provider is not available";

/// The id of the entry of the allowlist through which a provider is reached: only its OWN entry
/// (`policy_schema::provider_allowlist_id`). Without one: denied (fail-closed).
///
/// An entry under another id does not count, even with the same host; otherwise the port and the
/// pins of a foreign entry would hold for the key of this provider. The gateway connects by the
/// entry. That its host and port fit the descriptor is checked when the policy is activated
/// (`cli_util::check_config_policy_consistency`).
///
/// SECURITY: the client does NOT choose destination_id; it names only the provider.
///
/// SECURITY: without an own entry the answer is the same as in the error of [`lookup_provider`]
/// (ProviderUnavailable, the same detail); the time is not made equal (see there).
pub(super) fn find_destination_id<'a>(
    provider: &ProviderDescriptor,
    policy: &'a Policy,
) -> Result<&'a str, ProxyResponse> {
    let own_id = crate::policy_schema::provider_allowlist_id(&provider.name);
    // It ALWAYS goes through all entries of the allowlist, as `lookup_provider` does with the
    // providers; the ids are unique (`policy_schema.rs::Policy::validate_semantic`).
    let mut result: Option<&'a str> = None;
    for entry in &policy.network.allowlist {
        if entry.id == own_id {
            result = Some(entry.id.as_str());
        }
    }
    result.ok_or_else(|| {
        ProxyResponse::denied(DeniedCode::ProviderUnavailable, PROVIDER_UNAVAILABLE_DETAIL)
    })
}

// -- The stream of an ai.request --

/// How the stream of an answer ended. It has some of the ends of a tunnel, and COMPLETED besides: a
/// stream goes in ONE direction, from the destination to the client, and its source has a clean
/// end, which a tunnel with its two directions does not know.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum StreamEnd {
    Completed,
    ClientClosed,
    LimitOut,
    Runtime,
    KillSwitch,
    Shutdown,
    IoError,
    Idle,
    /// The policy was replaced while the stream ran: the one it runs under is not in force any
    /// more.
    PolicyChanged,
}

impl StreamEnd {
    /// The value of `reason` in the detail of the AI_REQUEST_RESULT that closes a stream (the fixed
    /// list in `POLICY_SPEC` §12 S6).
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Completed => "COMPLETED",
            Self::ClientClosed => "CLIENT_CLOSED",
            Self::LimitOut => "LIMIT_BYTES_OUT",
            Self::Runtime => "LIMIT_RUNTIME",
            Self::KillSwitch => "KILL_SWITCH_ACTIVE",
            Self::Shutdown => "GATEWAY_SHUTDOWN",
            Self::IoError => "IO_ERROR",
            Self::Idle => "IDLE_TIMEOUT",
            Self::PolicyChanged => "POLICY_CHANGED",
        }
    }
}

/// Who asks for an ai.request: the subject by which the policy decides, and the fields that name
/// the other end in the records (`Caller::fields`) and decide nothing.
#[derive(Clone, Copy)]
pub(super) struct Asker<'a> {
    pub(super) subject_id: &'a str,
    pub(super) who: &'a str,
}

/// Books `PROXY_REQUEST_DENY` for a refusal before the decision about an ai.request, into the
/// shared chain, and saves it. ONE source for both ways: provider, gate for the model and
/// destination write the same fields.
///
/// provider and model in the event are what the client claims. When the gate for the model refuses,
/// the value in the body is just what cannot be trusted. So who asks stands in front of `detail`,
/// which can have such a value.
fn audit_ai_pre_deny(
    state: &ProxyState,
    active: &ActivePolicy,
    asker: Asker<'_>,
    req: &AiProxyRequest,
    reason_code: AuditReason,
    detail: &str,
) {
    let append_err = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind: EventKind::ProxyRequestDeny,
                policy_hash: active.checked.checked_policy().hash(),
                subject_id: asker.subject_id,
                action: "ai.request",
                decision: AuditDecision::Deny,
                reason_code,
                detail: &format!("{};{detail}", asker.who),
                resource_ref: "",
                provider: &req.provider,
                provider_model_id: &req.model,
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .err()
    }; // the mutex is released here
    if let Some(ae) = append_err {
        audit_failure_stop(state, "ai pre-deny append", &StopCause::Append(ae));
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
}

/// The first steps of both ways of an ai.request, in ONE place: reload the file of the kill switch,
/// find the provider, check the model in the body. A refusal is booked and saved here already.
///
/// ⛔ The lifetime `'p` is that of the SNAPSHOT, not of the `ProxyState` (as in
/// [`resolve_ai_destination`]): descriptor and request parts are references INTO the config under
/// which the decision is made. Tied to the state they would outlive a reload and could name a
/// provider from another config than the policy next to it.
fn prepare_ai_provider<'p>(
    asker: Asker<'_>,
    req: &AiProxyRequest,
    state: &ProxyState,
    active: &'p ActivePolicy,
) -> Result<(&'p ProviderDescriptor, &'p ProviderRequest), ProxyResponse> {
    reload_kill_switch(state);

    let config = active.checked.checked_config();
    let (provider, request) = match lookup_provider(config, &req.provider) {
        Ok(p) => p,
        Err(resp) => {
            audit_ai_pre_deny(
                state,
                active,
                asker,
                req,
                AuditReason::ProviderUnavailable,
                "step:provider_lookup",
            );
            return Err(resp);
        }
    };

    if let Err(gate) = crate::proxy_schema::verify_body_model(
        &req.body,
        &provider.meta.model_field_name,
        &req.model,
    ) {
        let cause = gate.cause();
        audit_ai_pre_deny(
            state,
            active,
            asker,
            req,
            AuditReason::ModelFieldRejected,
            &format!("step:model_gate;cause:{cause}"),
        );
        return Err(ProxyResponse::denied(
            DeniedCode::ModelFieldRejected,
            format!("request body model field rejected: {cause}"),
        ));
    }

    Ok((provider, request))
}

/// Finds the destination for both ways of an ai.request, in ONE place; a refusal is booked and
/// saved here (with the same text as for the provider, see [`lookup_provider`]).
///
/// ⛔ The lifetime `'p` is that of the SNAPSHOT, not of the `ProxyState`: the returned id is a
/// reference INTO the policy under which the decision is made. Tied to the state it would outlive a
/// change of the policy and could name a destination from another one.
fn resolve_ai_destination<'p>(
    provider: &crate::config::ProviderDescriptor,
    asker: Asker<'_>,
    req: &AiProxyRequest,
    state: &ProxyState,
    active: &'p ActivePolicy,
) -> Result<&'p str, ProxyResponse> {
    match find_destination_id(provider, active.checked.policy()) {
        Ok(id) => Ok(id),
        Err(resp) => {
            audit_ai_pre_deny(
                state,
                active,
                asker,
                req,
                AuditReason::ProviderUnavailable,
                "step:destination_lookup",
            );
            Err(resp)
        }
    }
}

/// The loader of the API key for both ways of an ai.request, in ONE place. The key ALWAYS comes
/// from the secret store, NEVER from the client; the store makes the name of the secret
/// (`secret_store::provider_secret_name`).
///
/// Loading READS the anchor against a rollback (`SECRET_STORE_SPEC` §5.6) from the SHARED chain,
/// since a fresh buffer has none, and WRITES its events into the sink of the caller (the buffer of
/// the request), so that they stand behind the decision that permitted them.
///
/// The mutex is held during the whole load, so the anchor cannot change meanwhile. The load does no
/// Argon2: it takes the key of the secret store from the start. Under the same mutex the
/// administration notes whether the key was loaded (`note_key` of `AdminState`), and the `key_hash`
/// of the loaded key is made with the key of the chain.
///
/// No deadlock: `load_provider_secret` takes no flock (other than store, delete and recover), so
/// the order mutex, then flock stays as it is. The mutex is released at the end of the closure,
/// BEFORE merge and save, which take it themselves (not reentrant).
fn provider_key_loader<'a>(
    state: &'a ProxyState,
    provider_name: &'a str,
    subject_id: &'a str,
) -> impl Fn(
    &mut RequestBuffer,
) -> Result<crate::connector_ai::LoadedKey, crate::secret_store::SecretStoreError>
       + 'a {
    move |sink: &mut RequestBuffer| {
        let shared = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        let loaded = state.secret_store.load_provider_secret(
            provider_name,
            &state.store_key,
            &shared,
            sink,
            subject_id,
        );
        state.admin.note_key(provider_name, &loaded);
        let secret = loaded?;
        let key_hash = shared.key_hash(secret.value());
        Ok(crate::connector_ai::LoadedKey { secret, key_hash })
    }
}

/// What the closing record of a stream names, measured together and booked together.
pub(super) struct StreamClose {
    pub(super) http_status: u16,
    pub(super) bytes_out: u64,
    pub(super) duration: ack::AckDuration,
    pub(super) reason: StreamEnd,
}

/// Books the AI_REQUEST_RESULT that closes a stream, through a fresh buffer, and saves it: bytes,
/// duration and reason, and who asked, with the same number as in the AI_REQUEST_INTENT. The tokens
/// are 0/0/0: the counter cannot read them from the text of a stream (a declared limit,
/// `POLICY_SPEC` §12).
///
/// Provider and model come last, since the client chooses them: they cannot pass for another field,
/// and only they are cut if the detail is ever too long.
pub(super) fn book_stream_result(
    state: &ProxyState,
    active: &ActivePolicy,
    asker: Asker<'_>,
    req: &AiProxyRequest,
    destination_id: &str,
    close: StreamClose,
) {
    let detail = format!(
        "status:stream;http_status:{};bytes_out:{};duration_ms:{};reason:{};{};provider:{};model:{}",
        close.http_status,
        close.bytes_out,
        close.duration.ms(),
        close.reason.code(),
        asker.who,
        req.provider,
        req.model
    );
    let mut close_buffer = RequestBuffer::new();
    close_buffer.push(&AuditEvent {
        event_kind: EventKind::AiRequestResult,
        policy_hash: active.checked.checked_policy().hash(),
        subject_id: asker.subject_id,
        action: "ai.request",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail: &detail,
        resource_ref: destination_id,
        provider: &req.provider,
        provider_model_id: &req.model,
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    });
    if let Err(me) = merge_temp_audit(&state.audit, close_buffer) {
        audit_failure_stop(state, "stream result merge", &StopCause::Append(me));
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
}

/// Pumps the open stream of an answer to the client. For every chunk it checks, in THIS order
/// (`POLICY_SPEC` §12 S5):
/// 1. the shutdown;
/// 2. the kill switch, whose file it reloads about once a second;
/// 3. whether the policy is still the one in force (its generation);
/// 4. the runtime (`runtime_exceeds_limit`; 0 means no limit);
/// 5. the bytes (`tunnel_byte_budget`), BEFORE the chunk is passed on.
///
/// Then it writes the chunk to the client. Returns the bytes delivered and how the stream ended;
/// the sink passes the reason of a stop on as a value.
///
/// ⛔ LIMIT (declared, `POLICY_SPEC` §12): if a provider sends NOTHING AT ALL, kill switch, runtime
/// and policy take effect only after `transport.read_timeout`, because the parser of the chunks
/// cannot be interrupted between bytes.
pub(super) fn ai_stream_pump(
    client: &UnixStream,
    opened: crate::connector_ai::AiStreamOpen<'_>,
    state: &ProxyState,
    started: ack::AckInstant,
    // The generation of the policy under which this stream was permitted. As with a tunnel only the
    // number: the pump decides nothing anew, it only notices THAT the policy was replaced.
    policy_generation: u64,
) -> (u64, StreamEnd) {
    use std::io::Write;
    let limits = opened.limits;
    let max_out = limits.max_output_bytes;
    let mut sent: u64 = 0;
    let mut last_pulse_s: u64 = 0;

    let mut sink = |chunk: &[u8]| -> Result<(), StreamEnd> {
        if state.shutdown.is_triggered() {
            return Err(StreamEnd::Shutdown);
        }
        let el_s = started.elapsed().as_secs();
        if el_s > last_pulse_s {
            last_pulse_s = el_s;
            reload_kill_switch(state);
        }
        if state.kill_switch.is_active() {
            return Err(StreamEnd::KillSwitch);
        }
        // Otherwise a new policy would reach only NEW requests, and a running stream would go on
        // under the old one to its end (without a limit if `max_runtime_ms` is 0). It compares the
        // generation for every chunk and touches no file; the promise is the same as for a tunnel
        // (`POLICY_SPEC` §11 R4, §12 S5).
        if state.active().generation != policy_generation {
            return Err(StreamEnd::PolicyChanged);
        }
        // Saturates at the largest number instead of cutting off: an overflow stays fail-closed.
        if runtime_exceeds_limit(
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            limits,
        ) {
            return Err(StreamEnd::Runtime);
        }
        match tunnel_byte_budget(sent, chunk.len(), max_out) {
            None => Err(StreamEnd::LimitOut),
            Some(new_total) => {
                if (&*client).write_all(chunk).is_err() {
                    return Err(StreamEnd::ClientClosed);
                }
                sent = new_total;
                Ok(())
            }
        }
    };

    match opened.open.stream_to(&mut sink) {
        Ok((bytes, crate::http_client::StreamBodyEnd::Completed)) => (bytes, StreamEnd::Completed),
        Ok((bytes, crate::http_client::StreamBodyEnd::Stopped(end))) => (bytes, end),
        Err(crate::http_client::HttpError::Timeout) => (sent, StreamEnd::Idle),
        Err(_) => (sent, StreamEnd::IoError),
    }
}

/// The stream of an ai.request. The first steps and the decision go through THE SAME sources as the
/// way that collects the answer, and every refusal ends as an ordinary answer BEFORE the ACK.
///
/// After that, as with a tunnel (`POLICY_SPEC` §11 R5), the records of the decision, the intent and
/// `NET_EGRESS_ALLOW` are ON DISK BEFORE the ACK goes out: the head `200` with
/// `Gateway-Provider-Status` and without a length. Then the content of the provider flows raw,
/// without its chunks, until the connection ends, and the end of the stream is booked as
/// AI_REQUEST_RESULT.
pub(super) fn handle_ai_stream(
    subject_id: &str,
    req: &AiProxyRequest,
    stream: &UnixStream,
    state: &ProxyState,
    active: &ActivePolicy,
    caller: &Caller,
) -> Handled {
    handle_ai_stream_with(
        subject_id,
        req,
        stream,
        state,
        active,
        caller,
        |params, ctx, audit| {
            crate::connector_ai::ai_request_stream(params, ctx, audit, stopping_of(state))
        },
    )
}

/// How long a request to a provider may still take once the gateway stops. It is over before the
/// drain (`DRAIN_TIMEOUT`), so its records are booked before the process ends; without that the
/// chain would not name a request that went out.
const STOP_GRACE: Duration = Duration::from_secs(25);
const _: () = assert!(
    STOP_GRACE.as_secs() + crate::http_client::STOP_CHECK.as_secs() < DRAIN_TIMEOUT.as_secs()
);

/// The stop of the gateway for a request to a provider.
fn stopping_of(state: &ProxyState) -> crate::http_client::Stopping {
    let shutdown = Arc::clone(&state.shutdown);
    crate::http_client::Stopping {
        asked: Arc::new(move || shutdown.is_triggered()),
        grace: STOP_GRACE,
    }
}

/// [`handle_ai_stream`] with the fn that opens the stream to the real provider handed in: in the
/// program `connector_ai::ai_request_stream`; a cell hands in one that opens a local server without
/// TLS.
pub(super) fn handle_ai_stream_with<'a>(
    subject_id: &str,
    req: &AiProxyRequest,
    stream: &UnixStream,
    state: &'a ProxyState,
    active: &'a ActivePolicy,
    caller: &Caller,
    open: impl FnOnce(
        AiRequestParams<'_>,
        &GatewayCtx<'a>,
        &mut RequestBuffer,
    ) -> Result<crate::connector_ai::AiStreamOpen<'a>, AiConnectorError>,
) -> Handled {
    let who = &caller.fields();
    let asker = Asker { subject_id, who };
    let (provider, request) = match prepare_ai_provider(asker, req, state, active) {
        Ok(p) => p,
        Err(resp) => return Handled::Respond(resp),
    };
    #[cfg(feature = "mock-connector")]
    if let Some(mock_config) = &provider.mock {
        return serve_mock_stream(asker, req, stream, state, active, mock_config);
    }
    serve_real_stream(asker, req, stream, state, active, (provider, request), open)
}

/// The stream to a mock provider (only in the build with that feature). Its gates and its audit run
/// in the mock connector, as on the way that collects the answer; the stream arises after the ACK
/// by cutting the body of the mock into pieces. So cells here show the ACK, the raw bytes and the
/// end; that real pieces arrive is shown by the cells of egress and connector.
#[cfg(feature = "mock-connector")]
fn serve_mock_stream(
    asker: Asker<'_>,
    req: &AiProxyRequest,
    stream: &UnixStream,
    state: &ProxyState,
    active: &ActivePolicy,
    mock_config: &crate::config::MockConfig,
) -> Handled {
    let mut temp_audit = RequestBuffer::new();
    let ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let body_bytes = req.body.get().as_bytes();
    let params = MockRequestParams {
        subject_id: asker.subject_id,
        provider: &req.provider,
        model: &req.model,
        request_body: body_bytes,
        mock_config,
    };
    match mock_request(params, &ctx, &mut temp_audit) {
        Ok(resp) => {
            if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
                audit_failure_stop(
                    state,
                    "temp-audit merge (mock stream)",
                    &StopCause::Append(me),
                );
                return Handled::Respond(ProxyResponse::error(
                    ErrorCode::AuditFailure,
                    "audit persistence failure",
                ));
            }
            if !persist_audit(state) {
                return Handled::Respond(ProxyResponse::error(
                    ErrorCode::AuditFailure,
                    "audit persistence failure",
                ));
            }
            // The ACK is the head of the answer: 200, the status of the provider in a header, no
            // length.
            let Ok(started) = ack::write_stream_ack(&mut &*stream, resp.status) else {
                book_stream_result(
                    state,
                    active,
                    asker,
                    req,
                    "",
                    StreamClose {
                        http_status: resp.status,
                        bytes_out: 0,
                        duration: ack::AckDuration::NO_ACK,
                        reason: StreamEnd::ClientClosed,
                    },
                );
                return Handled::TunnelDone;
            };
            // Two raw writes: they show that AFTER the ACK nothing more is wrapped around the
            // bytes.
            use std::io::Write;
            let body = resp.body;
            let mid = body.len() / 2;
            let mut sent: u64 = 0;
            let mut reason = StreamEnd::Completed;
            #[expect(
                clippy::indexing_slicing,
                reason = "mid = body.len() / 2 <= body.len()"
            )]
            let parts = [&body[..mid], &body[mid..]];
            for part in parts {
                if part.is_empty() {
                    continue;
                }
                if (&*stream).write_all(part).is_err() {
                    reason = StreamEnd::ClientClosed;
                    break;
                }
                sent = sent.saturating_add(part.len() as u64);
            }
            book_stream_result(
                state,
                active,
                asker,
                req,
                "",
                StreamClose {
                    http_status: resp.status,
                    bytes_out: sent,
                    duration: started.duration(),
                    reason,
                },
            );
            Handled::TunnelDone
        }
        Err(e) => {
            if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
                audit_failure_stop(
                    state,
                    "temp-audit merge (mock stream)",
                    &StopCause::Append(me),
                );
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
            )]
            let _ = persist_audit(state);
            Handled::Respond(map_mock_error(e))
        }
    }
}

/// The stream to the real provider: destination and loader of the key from the shared sources,
/// opened by `open`; then the records of the decision are merged and saved before the ACK, the ACK,
/// the pump, and the record of the end.
fn serve_real_stream<'a>(
    asker: Asker<'_>,
    req: &AiProxyRequest,
    stream: &UnixStream,
    state: &'a ProxyState,
    active: &'a ActivePolicy,
    (provider, request): (&'a ProviderDescriptor, &'a ProviderRequest),
    open: impl FnOnce(
        AiRequestParams<'_>,
        &GatewayCtx<'a>,
        &mut RequestBuffer,
    ) -> Result<crate::connector_ai::AiStreamOpen<'a>, AiConnectorError>,
) -> Handled {
    let mut temp_audit = RequestBuffer::new();
    let ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let body_bytes = req.body.get().as_bytes();
    let destination_id = match resolve_ai_destination(provider, asker, req, state, active) {
        Ok(id) => id,
        Err(resp) => return Handled::Respond(resp),
    };
    let load_api_key = provider_key_loader(state, &provider.name, asker.subject_id);
    let api_key_loader: Option<crate::connector_ai::ApiKeyLoader<'_>> = if request.needs_key() {
        Some(&load_api_key)
    } else {
        None
    };
    let params = AiRequestParams {
        subject_id: asker.subject_id,
        who: asker.who,
        provider: &req.provider,
        model: &req.model,
        request_body: body_bytes,
        api_key_loader,
        destination_id,
        request,
    };

    let open_result = open(params, &ctx, &mut temp_audit);
    note_certificate(&state.admin, &provider.name, active, &open_result);
    let connector_audit_err = match &open_result {
        Err(AiConnectorError::Audit(ae)) => Some(ae.clone()),
        _ => None,
    };
    match open_result {
        Err(e) => {
            if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
                audit_failure_stop(
                    state,
                    "temp-audit merge (ai stream)",
                    &StopCause::Append(me),
                );
            }
            if let Some(e) = connector_audit_err {
                audit_failure_stop(state, "secret anchor read (ai stream)", &StopCause::Read(e));
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
            )]
            let _ = persist_audit(state);
            Handled::Respond(map_ai_error(e))
        }
        Ok(opened) => {
            // The gate before the ACK (`POLICY_SPEC` §11 R5): if the records of the decision are
            // not on disk, there is no ACK and no stream.
            if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
                audit_failure_stop(
                    state,
                    "temp-audit merge (ai stream)",
                    &StopCause::Append(me),
                );
                return Handled::Respond(ProxyResponse::error(
                    ErrorCode::AuditFailure,
                    "audit persistence failure",
                ));
            }
            if !persist_audit(state) {
                return Handled::Respond(ProxyResponse::error(
                    ErrorCode::AuditFailure,
                    "audit persistence failure",
                ));
            }
            let http_status = opened.open.status;
            // The ACK is the head of the answer: 200, the status of the provider in a header, no
            // length.
            let Ok(started) = ack::write_stream_ack(&mut &*stream, http_status) else {
                book_stream_result(
                    state,
                    active,
                    asker,
                    req,
                    destination_id,
                    StreamClose {
                        http_status,
                        bytes_out: 0,
                        duration: ack::AckDuration::NO_ACK,
                        reason: StreamEnd::ClientClosed,
                    },
                );
                return Handled::TunnelDone;
            };
            let (bytes, reason) = ai_stream_pump(stream, opened, state, started, active.generation);
            book_stream_result(
                state,
                active,
                asker,
                req,
                destination_id,
                StreamClose {
                    http_status,
                    bytes_out: bytes,
                    duration: started.duration(),
                    reason,
                },
            );
            Handled::TunnelDone
        }
    }
}

/// An `ai.request` whose answer is collected (`dispatch_action` decides; with `stream` it is
/// [`handle_ai_stream`]): [`route_request_with`] with the call of the real provider,
/// `connector_ai::ai_request`.
pub(super) fn route_request(
    subject_id: &str,
    req: &AiProxyRequest,
    state: &ProxyState,
    active: &ActivePolicy,
    caller: &Caller,
) -> ProxyResponse {
    route_request_with(
        subject_id,
        req,
        state,
        active,
        caller,
        |params, ctx, audit| ai_request(params, ctx, audit, stopping_of(state)),
    )
}

/// [`route_request`] with the call of the real provider handed in: in the program
/// `connector_ai::ai_request`; a cell hands in its own.
///
/// First the steps shared with the stream (`prepare_ai_provider`, which books and saves its
/// refusals), then with the feature `mock-connector` a mock provider (`serve_mock_request`),
/// otherwise the real one ([`serve_real_request`]).
pub(super) fn route_request_with<'a>(
    subject_id: &str,
    req: &AiProxyRequest,
    state: &'a ProxyState,
    active: &'a ActivePolicy,
    caller: &Caller,
    call: impl FnOnce(
        AiRequestParams<'_>,
        &GatewayCtx<'_>,
        &mut RequestBuffer,
    ) -> Result<EgressResponse, AiConnectorError>,
) -> ProxyResponse {
    let who = &caller.fields();
    let asker = Asker { subject_id, who };
    let (provider, request) = match prepare_ai_provider(asker, req, state, active) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    #[cfg(feature = "mock-connector")]
    if let Some(mock_config) = &provider.mock {
        return serve_mock_request(subject_id, req, state, active, mock_config);
    }
    serve_real_request(asker, req, state, active, (provider, request), call)
}

/// An `ai.request` to a mock provider whose answer is collected (only in the build with that
/// feature): `connector_mock` without a secret, without egress and without a decision about
/// `net.egress`; then the buffer is merged and saved.
#[cfg(feature = "mock-connector")]
fn serve_mock_request(
    subject_id: &str,
    req: &AiProxyRequest,
    state: &ProxyState,
    active: &ActivePolicy,
    mock_config: &crate::config::MockConfig,
) -> ProxyResponse {
    let ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let mut temp_audit = RequestBuffer::new();
    let params = MockRequestParams {
        subject_id,
        provider: &req.provider,
        model: &req.model,
        request_body: req.body.get().as_bytes(),
        mock_config,
    };
    let result = match mock_request(params, &ctx, &mut temp_audit) {
        Ok(resp) => map_egress_response(resp),
        Err(e) => map_mock_error(e),
    };
    if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
        audit_failure_stop(
            state,
            "temp-audit merge (mock path)",
            &StopCause::Append(me),
        );
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
    result
}

/// An `ai.request` to the real provider whose answer is collected: destination
/// ([`resolve_ai_destination`], which books and saves a refusal) and loader of the key from the
/// sources shared with the stream, the `call` (decide, load the key, egress) into the buffer of the
/// request, the note about the certificate ([`note_certificate`]), the result as a `ProxyResponse`;
/// then the buffer is merged and saved.
///
/// ⛔ The ORDER: this fn LOADS no secret, it only builds the loader. The connector calls it AFTER
/// the whole decision. Loading it here would read and decrypt the secret store for requests that
/// the kill switch or the policy then refuse: work without permission.
///
/// SECURITY: the mutex of the shared chain is NOT held during the call to the provider. The
/// connector writes into the buffer of the request, and the merge computes `seq`, `prev_hash`,
/// `record_hash` and `record_hmac` in the shared chain. A panic ends the process (`abort.rs`)
/// instead of going on without the events of the buffer.
fn serve_real_request<'a>(
    asker: Asker<'_>,
    req: &AiProxyRequest,
    state: &'a ProxyState,
    active: &'a ActivePolicy,
    (provider, request): (&'a ProviderDescriptor, &'a ProviderRequest),
    call: impl FnOnce(
        AiRequestParams<'_>,
        &GatewayCtx<'_>,
        &mut RequestBuffer,
    ) -> Result<EgressResponse, AiConnectorError>,
) -> ProxyResponse {
    let ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let mut temp_audit = RequestBuffer::new();
    let destination_id = match resolve_ai_destination(provider, asker, req, state, active) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let load_api_key = provider_key_loader(state, &provider.name, asker.subject_id);
    let api_key_loader: Option<crate::connector_ai::ApiKeyLoader<'_>> = if request.needs_key() {
        Some(&load_api_key)
    } else {
        None
    };
    let params = AiRequestParams {
        subject_id: asker.subject_id,
        who: asker.who,
        provider: &req.provider,
        model: &req.model,
        request_body: req.body.get().as_bytes(),
        api_key_loader,
        destination_id,
        request,
    };
    let ai_result = call(params, &ctx, &mut temp_audit);
    note_certificate(&state.admin, &provider.name, active, &ai_result);
    // I-41: take the error of the audit out BEFORE the mapping to an answer, which would hide it,
    // and with it the stop of stage 4 of I-3. An error of the audit while loading the key arrives
    // AS `Audit` already (the connector maps it), so ONE arm is enough.
    let connector_audit_err = match &ai_result {
        Err(AiConnectorError::Audit(ae)) => Some(ae.clone()),
        _ => None,
    };
    let result = match ai_result {
        Ok(resp) => map_egress_response(resp),
        Err(e) => map_ai_error(e),
    };
    // First save the events of the buffer, THEN the stop, so that in the chain they stand before
    // GATEWAY_AUDIT_FAILURE.
    if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
        audit_failure_stop(state, "temp-audit merge (ai path)", &StopCause::Append(me));
    }
    if let Some(e) = connector_audit_err {
        audit_failure_stop(state, "secret anchor read (ai path)", &StopCause::Read(e));
    }
    // A failure stops the daemon (stage 4 of I-3); the answer goes out all the same, and the
    // records stay in memory for the save at the shutdown.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
    result
}

// -- Mapping to the answer --

/// The answer of a provider as `ProxyResponse::ok`. Its body is handed on as a JSON value, without
/// a look at what it says; a body that is no JSON becomes a JSON string.
pub(super) fn map_egress_response(resp: EgressResponse) -> ProxyResponse {
    let body = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => {
            // Not JSON: a string, since ProxyResponse needs a value. Bytes that are no UTF-8 become
            // replacement characters.
            serde_json::Value::String(String::from_utf8_lossy(&resp.body).into_owned())
        }
    };
    ProxyResponse::ok(resp.status, body)
}

/// The denial of a request whose body of `bytes` bytes is above the `limit` of its service. It only
/// comes after the decision has permitted the request, so the client may know both numbers.
fn request_too_large(bytes: usize, limit: u64) -> ProxyResponse {
    let denied = AI_DENIAL.denied;
    ProxyResponse::denied(
        DeniedCode::PolicyDeny,
        format!("{denied}: the body has {bytes} bytes, the limit is {limit} - {WHO_CHANGES_IT}"),
    )
}

/// The sentence about an answer of the provider above `limit` bytes. Below the ceiling of an answer
/// that is collected it is the limit of the service; at the ceiling no setting helps, whatever the
/// service allows.
fn answer_too_large(limit: usize) -> String {
    let sent = "the request was sent, but the provider response exceeds";
    if limit < crate::egress::MAX_RESPONSE_BYTES_HARD_LIMIT {
        format!("{sent} the limit of {limit} bytes - {WHO_CHANGES_IT}")
    } else {
        format!("{sent} {limit} bytes - without streaming none can be longer")
    }
}

/// The error of the connector as an answer.
///
/// SECURITY: the client gets a general message, never an internal reason code; the details are in
/// the audit. What it learns on purpose: why the policy denies the request, as far as
/// `client_deny_for_reason` and [`request_too_large`] tell it, and that the answer was above the
/// limit or did not come in time, since the request went out and cost something. The time has no
/// number, since a stop of the gateway shortens it.
pub(super) fn map_ai_error(err: AiConnectorError) -> ProxyResponse {
    match err {
        AiConnectorError::Denied(reason) => client_deny_for_reason(reason, &AI_DENIAL),
        AiConnectorError::RequestTooLarge { bytes, limit } => request_too_large(bytes, limit),
        AiConnectorError::Egress | AiConnectorError::CertificateChanged => {
            // Without a detail about TLS, IP pins or DNS. The operator finds the reason in the
            // audit (NET_EGRESS_DENY; AI_REQUEST_RESULT closes the request), and the administration
            // names a changed certificate (`GET /admin/providers`).
            ProxyResponse::error(ErrorCode::EgressError, "provider request failed")
        }
        AiConnectorError::ResponseTooLarge { limit } => {
            ProxyResponse::error(ErrorCode::ResponseTooLarge, answer_too_large(limit))
        }
        AiConnectorError::AnswerTimeout => ProxyResponse::error(
            ErrorCode::ProviderTimeout,
            "no complete answer from the provider in time - the request was sent",
        ),
        AiConnectorError::Audit(_) => {
            // I-41: an error of the audit. The callers (`serve_real_request`, `serve_real_stream`)
            // take it out before this mapping and start the stop of stage 4 of I-3 themselves; this
            // arm only keeps the mapping complete. The client learns no detail.
            ProxyResponse::error(ErrorCode::AuditFailure, "audit persistence failure")
        }
        // Loading the key failed AFTER the request was permitted. The message tells the client
        // nothing about the inside of the secret store (I-8).
        AiConnectorError::SecretLoad => ProxyResponse::error(
            ErrorCode::SecretLoadError,
            "failed to load provider credentials",
        ),
    }
}

/// The error of the mock connector as an answer. A mock has no secrets, but for a denial the client
/// gets the same general message as at the real connector.
#[cfg(feature = "mock-connector")]
fn map_mock_error(err: MockConnectorError) -> ProxyResponse {
    match err {
        MockConnectorError::Denied(reason) => client_deny_for_reason(reason, &AI_DENIAL),
        MockConnectorError::RequestTooLarge { bytes, limit } => request_too_large(bytes, limit),
        MockConnectorError::Timeout { timeout_ms } => ProxyResponse::error(
            ErrorCode::ProviderTimeout,
            format!("provider timed out after {timeout_ms}ms"),
        ),
        MockConnectorError::MockError { status_code } => ProxyResponse::error(
            ErrorCode::ProviderError,
            format!("provider returned HTTP {status_code}"),
        ),
    }
}
