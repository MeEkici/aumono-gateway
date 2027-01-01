// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// The requests of `POST /action/execute` and the answers of the gateway, as JSON.
//
// A request is parsed in two phases:
//   Phase 1: ActionPeek reads only "action".
//   Phase 2: the struct of that action, with deny_unknown_fields.
//
// Why not one enum with #[serde(tag = "action")]: serde buffers the fields of such an enum, and a
// `RawValue` cannot be read from that buffer, so the body would not stay as it was sent. Besides, a
// variant without fields would accept unknown ones.
//
// The requests:
//   ai.request:        { action, provider, model, body, stream? }  — to an AI provider
//   gateway.shutdown:  { action }                — stops the daemon (UID checked in proxy.rs)
//   gateway.reload:    { action }                — reloads the policy (UID checked in proxy.rs)
//   net.tunnel:        { action, destination }   — a tunnel to an entry of the allowlist
//
// The answer: { status: "ok"|"denied"|"error", ... }
//
// The body of ai.request keeps every byte: it is NOT changed and NOT serialized again. The gate for
// the model (`verify_body_model`) reads exactly ONE declared field in it (its name comes from the
// config of the provider); beyond that the content is neither interpreted nor stored.
// deny_unknown_fields on EVERY struct of a request keeps the schema closed.

use std::fmt;

use serde::{Deserialize, Serialize};

// -- Errors --

/// An error in parsing or checking a request. Every variant leads to an error answer to the client.
/// It carries only what the answer and the audit name (`proxy.rs::dispatch_action`), and no byte of
/// the request.
#[derive(Debug)]
pub(crate) enum SchemaError {
    /// The JSON is wrong, in its syntax or its structure.
    InvalidJson,
    /// The action is none of the supported ones ([`parse_request`]).
    UnsupportedAction,
    /// A required field is empty.
    EmptyField(&'static str),
}

// -- Parsing in two phases --

/// The result of [`parse_request`], for `proxy.rs::dispatch_action`. Every variant holds the
/// checked request of its action, so nobody after this has to check whether a field is there.
///
/// `Debug` only in the test build, here and on the requests themselves: their content belongs in no
/// output.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum ParsedRequest {
    Ai(AiProxyRequest),
    /// gateway.shutdown: stops the daemon. It has no data; proxy.rs authorizes it by checking the
    /// UID.
    Shutdown,
    /// gateway.reload: reloads the policy while the daemon runs. It has no data; proxy.rs
    /// authorizes it by checking the UID. WHICH policy is loaded is decided by the anchor in the
    /// audit, never by the client.
    Reload,
    /// net.tunnel: a tunnel for bytes in both directions to a destination of the allowlist.
    /// `proxy_tunnel.rs` asks the policy for it (`decide`).
    Tunnel(TunnelRequest),
}

/// net.tunnel: opens a tunnel. `destination` is the id of an entry of the allowlist
/// (`AllowlistEntry.id`). The client chooses the destination, but only the policy PERMITS it
/// (`decide`, denied by default); host, port and pins come from the entry, never from the client.
///
/// After `101 Switching Protocols` (upgrade `aumono-tunnel/1`) the connection carries raw bytes
/// without HTTP around them, and the pump in proxy_tunnel.rs takes over.
#[derive(Deserialize)]
#[cfg_attr(test, derive(Debug))]
#[serde(deny_unknown_fields)]
pub(crate) struct TunnelRequest {
    /// The request has the field `action`, so deny_unknown_fields needs it here. `ActionPeek` has
    /// checked it already; `IgnoredAny` skips the value without allocating.
    #[serde(rename = "action")]
    _action: serde::de::IgnoredAny,
    pub destination: String,
}

/// ai.request: a request to an AI provider.
///
/// - provider: the id of the provider in the config (such as "anthropic").
/// - model: the id of the model (such as "claude-sonnet-5-6"). The gate for the model
///   (`verify_body_model`) ties this field to the field of the model IN the body, so the value that
///   the policy has checked and permitted is the one that the provider gets.
/// - body: keeps every byte. With RawValue it is NOT read into a tree: exactly the JSON that was
///   sent goes to the provider. The gate reads exactly ONE declared field in it.
/// - stream: see the field.
///
/// deny_unknown_fields: the client may send no other fields.
#[derive(Deserialize)]
#[cfg_attr(test, derive(Debug))]
#[serde(deny_unknown_fields)]
pub(crate) struct AiProxyRequest {
    /// As at [`TunnelRequest`]: the request has the field, and `ActionPeek` has checked it already.
    /// The name `_action` spares a warning of the compiler; in the JSON it is `action`.
    #[serde(rename = "action")]
    _action: serde::de::IgnoredAny,
    pub provider: String,
    pub model: String,
    /// proxy_ai_routes.rs hands these bytes on to the provider.
    pub body: Box<serde_json::value::RawValue>,
    /// Asks for the answer as a stream. With `true` the head of the answer is `200` with
    /// `Gateway-Provider-Status` and without a length; after that the content of the provider flows
    /// raw, without its chunks, until the connection ends. Without the field the answer is
    /// collected and sent as a whole.
    ///
    /// The gateway does not look into the body: a wish for a stream IN it is neither read nor
    /// compared with this field. If the two differ, that does no harm.
    #[serde(default)]
    pub stream: bool,
}

/// Parses the request of a client in two phases (see the top of this file): first `ActionPeek`,
/// then the struct of the action with deny_unknown_fields.
pub(crate) fn parse_request(data: &[u8]) -> Result<ParsedRequest, SchemaError> {
    /// Phase 1: reads ONLY the field "action" and ignores everything else. On purpose without
    /// deny_unknown_fields: phase 2 checks the structure.
    #[derive(Deserialize)]
    struct ActionPeek {
        action: String,
    }

    /// gateway.reload has no data; this only checks that there is no field besides `action`.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReloadRequest {
        /// As at [`TunnelRequest`].
        #[serde(rename = "action")]
        _action: serde::de::IgnoredAny,
    }

    /// gateway.shutdown has no data; this only checks that there is no field besides `action`.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ShutdownRequest {
        /// As at [`TunnelRequest`].
        #[serde(rename = "action")]
        _action: serde::de::IgnoredAny,
    }

    // Phase 1: the action, only from the form of an object (`object_form.rs`). Phase 2 reads the
    // same bytes, so it never sees an array.
    let peek = serde_json::from_slice::<crate::object_form::Object<ActionPeek>>(data)
        .map_err(|_| SchemaError::InvalidJson)?
        .into_inner();

    // Phase 2: the struct of the action.
    match peek.action.as_str() {
        "ai.request" => {
            let req: AiProxyRequest =
                serde_json::from_slice(data).map_err(|_| SchemaError::InvalidJson)?;
            if req.provider.is_empty() {
                return Err(SchemaError::EmptyField("provider"));
            }
            if req.model.is_empty() {
                return Err(SchemaError::EmptyField("model"));
            }
            Ok(ParsedRequest::Ai(req))
        }
        "gateway.shutdown" => {
            // deny_unknown_fields checks that there is ONLY "action".
            let _: ShutdownRequest =
                serde_json::from_slice(data).map_err(|_| SchemaError::InvalidJson)?;
            Ok(ParsedRequest::Shutdown)
        }
        "gateway.reload" => {
            // deny_unknown_fields checks that there is ONLY "action".
            let _: ReloadRequest =
                serde_json::from_slice(data).map_err(|_| SchemaError::InvalidJson)?;
            Ok(ParsedRequest::Reload)
        }
        "net.tunnel" => {
            let req: TunnelRequest =
                serde_json::from_slice(data).map_err(|_| SchemaError::InvalidJson)?;
            if req.destination.is_empty() {
                return Err(SchemaError::EmptyField("destination"));
            }
            Ok(ParsedRequest::Tunnel(req))
        }
        _ => Err(SchemaError::UnsupportedAction),
    }
}

// -- The gate for the model in the body --

/// Why the gate for the model refuses a body. Every variant denies (fail-closed); there is no
/// tolerant one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyModelError {
    /// The body is no JSON object, or the value of the field is no string. Its syntax is right
    /// already, since it was read as a RawValue.
    InvalidShape,
    /// The body does not have the configured field of the model.
    FieldMissing,
    /// The field of the model is there more than once. Two parsers may read different values then
    /// (the first key or the last), so gateway and provider could disagree: it is refused.
    Duplicate,
    /// The value is longer than MAX_MODEL_FIELD_BYTES.
    TooLong,
    /// The value differs from the field `model` of the request.
    Mismatch,
}

impl BodyModelError {
    /// The cause in short, for the detail in the audit and for the answer.
    pub(crate) fn cause(&self) -> &'static str {
        match self {
            Self::InvalidShape => "invalid_shape",
            Self::FieldMissing => "missing",
            Self::Duplicate => "duplicate",
            Self::TooLong => "too_long",
            Self::Mismatch => "mismatch",
        }
    }
}

/// The longest value of the field of the model in bytes: the same limit as for an id in the policy
/// (`policy_schema.rs::MAX_POLICY_ID_LEN`).
const MAX_MODEL_FIELD_BYTES: usize = crate::policy_schema::MAX_POLICY_ID_LEN;

/// Checks the field of the model IN THE BODY against the field `model` of the request. So the model
/// that the provider reads there is the one that `decide()` permitted through
/// `policy_schema.rs::AiScope::matches` and that the audit names as provider_model_id.
///
/// ⛔ LIMIT (the integrity of the config, I-46 and THREAT_MODEL §0-P3): this holds only if
/// `model_field_name` names the field that the provider reads. If it is configured wrongly, such as
/// for a provider with a second field for the model, scope.models permits a field that the provider
/// ignores, and the permission for models can be bypassed, not only the check of the costs. So the
/// config of the provider belongs to what this gate has to trust.
///
/// It reads ONLY the configured field (`field_name`, from the config of the provider while the
/// daemon runs) and skips all others with IgnoredAny. The skipping works iteratively, does not grow
/// the stack and builds NO tree (cell `body_model_gate_deep_foreign_field_is_skipped_iteratively`);
/// the body is neither interpreted nor changed. A second field of that name is refused.
pub(crate) fn verify_body_model(
    body: &serde_json::value::RawValue,
    field_name: &str,
    claimed_model: &str,
) -> Result<(), BodyModelError> {
    struct ModelFieldVisitor<'a> {
        field: &'a str,
        claimed: &'a str,
    }
    impl<'de> serde::de::Visitor<'de> for ModelFieldVisitor<'_> {
        type Value = Result<(), BodyModelError>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a JSON object carrying the configured model field")
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            // None: the field has not been seen yet. The loop reads the map TO ITS END, as
            // `MapAccess` demands, after a second field of that name too.
            let mut outcome: Option<Result<(), BodyModelError>> = None;
            while let Some(key) = map.next_key::<String>()? {
                if key == self.field {
                    if outcome.is_some() {
                        map.next_value::<serde::de::IgnoredAny>()?;
                        outcome = Some(Err(BodyModelError::Duplicate));
                    } else {
                        let value = map.next_value::<String>()?;
                        let checked = if value.len() > MAX_MODEL_FIELD_BYTES {
                            Err(BodyModelError::TooLong)
                        } else if value != self.claimed {
                            Err(BodyModelError::Mismatch)
                        } else {
                            Ok(())
                        };
                        outcome = Some(checked);
                    }
                } else {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            Ok(outcome.unwrap_or(Err(BodyModelError::FieldMissing)))
        }
    }

    use serde::de::Deserializer as _;
    let mut de = serde_json::Deserializer::from_str(body.get());
    match de.deserialize_map(ModelFieldVisitor {
        field: field_name,
        claimed: claimed_model,
    }) {
        Ok(gate) => {
            if de.end().is_err() {
                return Err(BodyModelError::InvalidShape);
            }
            gate
        }
        Err(_) => Err(BodyModelError::InvalidShape),
    }
}

#[cfg(test)]
impl AiProxyRequest {
    /// For cells: parses an ai.request with [`parse_request`] and returns that variant. The program
    /// calls [`parse_request`] itself (`proxy.rs::dispatch_action`).
    pub(crate) fn parse(data: &[u8]) -> Result<Self, SchemaError> {
        match parse_request(data)? {
            ParsedRequest::Ai(req) => Ok(req),
            ParsedRequest::Shutdown | ParsedRequest::Reload | ParsedRequest::Tunnel(_) => {
                Err(SchemaError::UnsupportedAction)
            }
        }
    }
}

// -- Answers --

/// The code of a denial (`denied`, always 403), which the gateway intends: the policy, the kill
/// switch, a gate, a refused operation, or at the door another account than that of the gateway.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum DeniedCode {
    PolicyDeny,
    KillSwitch,
    AdminDenied,
    SessionRequired,
    PassphraseRejected,
    ConfirmRejected,
    ProviderOpRejected,
    DoorOpRejected,
    KeyRootOpRejected,
    PolicySettingRejected,
    ProviderUnavailable,
    ModelFieldRejected,
    NonPublicIp,
    ShutdownDenied,
    ReloadDenied,
    ReloadRejected,
    ForeignAccount,
}

impl DeniedCode {
    /// The wording in the answer.
    fn as_str(&self) -> &'static str {
        match self {
            Self::PolicyDeny => "PolicyDeny",
            Self::KillSwitch => "KillSwitch",
            Self::AdminDenied => "AdminDenied",
            Self::SessionRequired => "SessionRequired",
            Self::PassphraseRejected => "PassphraseRejected",
            Self::ConfirmRejected => "ConfirmRejected",
            Self::ProviderOpRejected => "ProviderOpRejected",
            Self::DoorOpRejected => "DoorOpRejected",
            Self::KeyRootOpRejected => "KeyRootOpRejected",
            Self::PolicySettingRejected => "PolicySettingRejected",
            Self::ProviderUnavailable => "ProviderUnavailable",
            Self::ModelFieldRejected => "ModelFieldRejected",
            Self::NonPublicIp => "NonPublicIp",
            Self::ShutdownDenied => "ShutdownDenied",
            Self::ReloadDenied => "ReloadDenied",
            Self::ReloadRejected => "ReloadRejected",
            Self::ForeignAccount => "ForeignAccount",
        }
    }
}

impl Serialize for DeniedCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The code of a technical error (`error`): something failed, nobody intended it. Every code names
/// its HTTP status ([`Self::http_status`]). The two codes of the mock provider exist only in the
/// build with `mock-connector`, as does the only place that creates them
/// (`proxy_ai_routes.rs::map_mock_error`).
#[cfg_attr(test, derive(Debug))]
pub(crate) enum ErrorCode {
    InvalidRequest,
    EmptyMessage,
    ReadError,
    UnsupportedRoute,
    SecretNotFound,
    /// With the one method that is accepted here.
    MethodNotAllowed(&'static str),
    ProxyAuthRequired,
    SessionActive,
    KillSwitchBlocked,
    GatewayLockHeld,
    DoorPortInUse,
    LengthRequired,
    MessageTooLarge,
    UpgradeRequired,
    SessionUpgradeRequired,
    HeadTooLarge,
    SecretStoreFailure,
    ProviderOpFailed,
    DoorOpFailed,
    KeyRootOpFailed,
    PolicySettingFailed,
    InternalError,
    SecretLoadError,
    PeerIdentityError,
    ResponseTooLarge,
    ResolveError,
    ConnectError,
    EgressError,
    #[cfg(feature = "mock-connector")]
    ProviderError,
    ConnectionLimitReached,
    MemoryLimitReached,
    AuditFailure,
    ProviderTimeout,
}

impl ErrorCode {
    /// The wording in the answer.
    fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "InvalidRequest",
            Self::EmptyMessage => "EmptyMessage",
            Self::ReadError => "ReadError",
            Self::UnsupportedRoute => "UnsupportedRoute",
            Self::SecretNotFound => "SecretNotFound",
            Self::MethodNotAllowed(_) => "MethodNotAllowed",
            Self::ProxyAuthRequired => "ProxyAuthRequired",
            Self::SessionActive => "SessionActive",
            Self::KillSwitchBlocked => "KillSwitchBlocked",
            Self::GatewayLockHeld => "GatewayLockHeld",
            Self::DoorPortInUse => "DoorPortInUse",
            Self::LengthRequired => "LengthRequired",
            Self::MessageTooLarge => "MessageTooLarge",
            Self::UpgradeRequired => "UpgradeRequired",
            Self::SessionUpgradeRequired => "SessionUpgradeRequired",
            Self::HeadTooLarge => "HeadTooLarge",
            Self::SecretStoreFailure => "SecretStoreFailure",
            Self::ProviderOpFailed => "ProviderOpFailed",
            Self::DoorOpFailed => "DoorOpFailed",
            Self::KeyRootOpFailed => "KeyRootOpFailed",
            Self::PolicySettingFailed => "PolicySettingFailed",
            Self::InternalError => "InternalError",
            Self::SecretLoadError => "SecretLoadError",
            Self::PeerIdentityError => "PeerIdentityError",
            Self::ResponseTooLarge => "ResponseTooLarge",
            Self::ResolveError => "ResolveError",
            Self::ConnectError => "ConnectError",
            Self::EgressError => "EgressError",
            #[cfg(feature = "mock-connector")]
            Self::ProviderError => "ProviderError",
            Self::ConnectionLimitReached => "ConnectionLimitReached",
            Self::MemoryLimitReached => "MemoryLimitReached",
            Self::AuditFailure => "AuditFailure",
            Self::ProviderTimeout => "ProviderTimeout",
        }
    }

    /// The HTTP status of the code. There is no default for others: a new code compiles only once
    /// it has its arm.
    fn http_status(&self) -> u16 {
        match self {
            Self::InvalidRequest | Self::EmptyMessage | Self::ReadError => 400,
            Self::UnsupportedRoute => 404,
            // The named resource does not exist (RFC 9110 §15.5.5). Apart from `UnsupportedRoute`,
            // which says that there is no such ENDPOINT: with one code for both an operator would
            // look for the error in the wrong place.
            Self::SecretNotFound => 404,
            Self::MethodNotAllowed(_) => 405,
            // The door without valid credentials (RFC 9110 §15.5.8).
            Self::ProxyAuthRequired => 407,
            // A conflict with the state of the daemon that the client can wait for or resolve
            // (RFC 9110 §15.5.10): a session is unlocked already, a gate of the kill switch blocks
            // the change, someone else holds `gateway.lock` (a command that writes, a start, a
            // route), or another program holds the port that the door should change to. A refused
            // operation is another case and gets 403 through `denied`.
            Self::SessionActive
            | Self::KillSwitchBlocked
            | Self::GatewayLockHeld
            | Self::DoorPortInUse => 409,
            Self::LengthRequired => 411,
            Self::MessageTooLarge => 413,
            Self::UpgradeRequired | Self::SessionUpgradeRequired => 426,
            Self::HeadTooLarge => 431,
            // An unexpected state of the daemon prevents the answer (RFC 9110 §15.6.1): the secret
            // store, or an operation on a provider, the door, the root file or a setting, is not in
            // the state it needs (a rollback was found, a file cannot be read, a write failed and
            // was undone), an internal step failed, the key of the provider cannot be loaded, the
            // identity of the peer cannot be read, or the answer is too large. NOT 503, which would
            // mean "for the moment": a rollback does not go away by itself.
            Self::SecretStoreFailure
            | Self::ProviderOpFailed
            | Self::DoorOpFailed
            | Self::KeyRootOpFailed
            | Self::PolicySettingFailed
            | Self::InternalError
            | Self::SecretLoadError
            | Self::PeerIdentityError
            | Self::ResponseTooLarge => 500,
            Self::ResolveError | Self::ConnectError | Self::EgressError => 502,
            #[cfg(feature = "mock-connector")]
            Self::ProviderError => 502,
            Self::ConnectionLimitReached | Self::MemoryLimitReached | Self::AuditFailure => 503,
            Self::ProviderTimeout => 504,
        }
    }

    /// The header that RFC 9110 demands in an answer with this status: 405 names the allowed method
    /// (§15.5.6), 407 the kind of credentials (§15.5.8), 426 the protocol (§15.5.22). The other
    /// codes have none.
    fn required_header(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::MethodNotAllowed(allowed) => Some(("Allow", allowed)),
            Self::ProxyAuthRequired => {
                Some(("Proxy-Authenticate", "Basic realm=\"aumono-gateway\""))
            }
            Self::UpgradeRequired => Some(("Upgrade", crate::wire::UPGRADE_TUNNEL)),
            Self::SessionUpgradeRequired => Some(("Upgrade", crate::wire::UPGRADE_SESSION)),
            Self::InvalidRequest
            | Self::EmptyMessage
            | Self::ReadError
            | Self::UnsupportedRoute
            | Self::SecretNotFound
            | Self::SessionActive
            | Self::KillSwitchBlocked
            | Self::GatewayLockHeld
            | Self::DoorPortInUse
            | Self::LengthRequired
            | Self::MessageTooLarge
            | Self::HeadTooLarge
            | Self::SecretStoreFailure
            | Self::ProviderOpFailed
            | Self::DoorOpFailed
            | Self::KeyRootOpFailed
            | Self::PolicySettingFailed
            | Self::InternalError
            | Self::SecretLoadError
            | Self::PeerIdentityError
            | Self::ResponseTooLarge
            | Self::ResolveError
            | Self::ConnectError
            | Self::EgressError
            | Self::ConnectionLimitReached
            | Self::MemoryLimitReached
            | Self::AuditFailure
            | Self::ProviderTimeout => None,
            #[cfg(feature = "mock-connector")]
            Self::ProviderError => None,
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The answer of the gateway to a client. The field "status" tells the three variants apart:
/// - ok: the request was carried out.
/// - denied: the gateway REFUSED it (policy, kill switch, a gate, an operation).
/// - error: a technical error (egress, TLS, a deadline, an internal error).
///
/// Denied and error are kept apart to be honest: "KillSwitch" is intended, "EgressError" is a
/// failure.
#[derive(Serialize)]
#[cfg_attr(test, derive(Debug))]
#[serde(tag = "status")]
pub(crate) enum ProxyResponse {
    /// Carried out. For a request to a provider `http_status` and `body` are those of the provider;
    /// the status can be 2xx, 4xx or 5xx, and the gateway does not judge it.
    #[serde(rename = "ok")]
    Ok {
        http_status: u16,
        body: serde_json::Value,
    },

    /// Refused: by the policy, the kill switch, a gate, or as an operation.
    #[serde(rename = "denied")]
    Denied {
        reason_code: DeniedCode,
        detail: SafeDetail,
    },

    /// A technical error: egress, TLS, a deadline, an invalid config.
    #[serde(rename = "error")]
    Error {
        reason_code: ErrorCode,
        detail: SafeDetail,
        /// What the failed operation has left behind: fixed ids, never a value. If it is empty, the
        /// JSON does not have the field.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        leftovers: Vec<String>,
    },
}

// The type of `detail` filters the output, by the same filter as at the routes of the
// administration and in the commands of the operator. `reason_code` needs none: it is a code from
// the fixed lists `DeniedCode` and `ErrorCode`.
use crate::sanitize::SafeDetail;

impl ProxyResponse {
    /// The answer to a request that was carried out.
    pub(crate) fn ok(http_status: u16, body: serde_json::Value) -> Self {
        Self::Ok { http_status, body }
    }

    /// The answer to a refused request.
    pub(crate) fn denied(reason_code: DeniedCode, detail: impl Into<String>) -> Self {
        Self::Denied {
            reason_code,
            detail: SafeDetail::new(detail),
        }
    }

    /// The answer to a technical error that has left nothing behind; otherwise
    /// [`Self::error_with_leftovers`].
    pub(crate) fn error(reason_code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::Error {
            reason_code,
            detail: SafeDetail::new(detail),
            leftovers: Vec::new(),
        }
    }

    /// The answer to a technical error that names what the failed operation has left behind; the
    /// ids come from the error type of the core.
    pub(crate) fn error_with_leftovers(
        reason_code: ErrorCode,
        detail: impl Into<String>,
        leftovers: Vec<String>,
    ) -> Self {
        Self::Error {
            reason_code,
            detail: SafeDetail::new(detail),
            leftovers,
        }
    }

    /// The answer as JSON. It cannot panic: the codes are fixed words, and a String, a u16 and a
    /// serde_json::Value always serialize.
    #[expect(
        clippy::expect_used,
        reason = "a `ProxyResponse` is plain data: serializing it never fails"
    )]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("ProxyResponse is always serializable")
    }

    /// The HTTP status of the answer, in ADDITION to `status` in the JSON, which stays the one that
    /// counts: 200 for `ok`, 403 for `denied`, and for `error` that of its code
    /// ([`ErrorCode::http_status`]).
    pub(crate) fn http_status(&self) -> u16 {
        match self {
            Self::Ok { .. } => 200,
            Self::Denied { .. } => 403,
            Self::Error { reason_code, .. } => reason_code.http_status(),
        }
    }

    /// The header that this answer must have, name and value ([`ErrorCode::required_header`]).
    pub(crate) fn required_header(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Error { reason_code, .. } => reason_code.required_header(),
            Self::Ok { .. } | Self::Denied { .. } => None,
        }
    }
}

// -- Tests --

#[cfg(test)]
#[path = "proxy_schema_tests.rs"]
mod tests;
