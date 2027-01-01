//! The routes of the administration that write: the secrets (set, delete, list), the providers, the
//! settings of the policy file, and what several of them share. Two child modules have the others:
//! `door_routes` (the destinations, the check value and the port of the door) and `key_root_routes`
//! (the passphrase, the recovery key, and the unlocking of a session).
//!
//! A child module of `proxy` (`mod secret_routes`), whose private items it sees through
//! `use super::*`, so nothing there had to be opened with `pub(crate)`. The handlers are
//! `pub(super)` and are called as `secret_routes::…` by `serve_admin_route`; other items are
//! `pub(super)` for `proxy_session.rs` or the cells of `proxy`. `proxy` hands nothing of this
//! module on: outside `proxy` none of these items can be named.

use super::*;

#[path = "proxy_door_routes.rs"]
mod door_routes;
#[path = "proxy_key_root_routes.rs"]
mod key_root_routes;

#[cfg(test)]
pub(super) use door_routes::{
    bind_refusal, move_door_port, parse_check_value_body, parse_door_port_body, reject_door,
};
pub(super) use door_routes::{
    handle_door_port, handle_door_token, handle_tunnel_allow, handle_tunnel_remove,
};
pub(super) use key_root_routes::{
    handle_passphrase_change, handle_recovery_key_replace, handle_session_unlock, reject_passphrase,
};
#[cfg(test)]
pub(super) use key_root_routes::{
    parse_passphrase_change_body, parse_recovery_key_replace_body, parse_unlock_body,
};

// -- Secrets in the daemon --
//
// Three routes behind the gates for the UID and for the session. ⛔ The LOCKS: the merge runs under
// the flock of the audit, for which it WAITS, and RELEASES it before the core of the store runs.
// `store` and `delete` read the chain on disk too before they check the anchor, and they save
// themselves; for that they take the flock again (the reason: `secret_merge_preflight`).
//
// Here the merge is a DUTY and waits, other than at the routes that read the status (there
// `merge_chain_from_disk` gives up at a busy lock and goes on). It brings the chain up to the state
// on disk before `list_names`, since that is the anchor of the check against a rollback, and
// refuses a chain that cannot be merged with `AuditFailure` before anything touches the secret
// store.

/// The body of `POST /admin/secret/set`: name and value, nothing else.
///
/// The value is a slice of the body (`&RawValue`). `secret_json::secret_text` decodes it only after
/// the whole body was read, and [`crate::secret::SecretValue`] takes over that buffer: no copy of
/// the value stays behind without being zeroed.
pub(super) fn parse_secret_set_body(body: &[u8]) -> Option<(String, crate::secret::SecretValue)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SetBody<'a> {
        name: String,
        #[serde(borrow)]
        value: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<SetBody<'_>>>(body)
        .ok()?
        .into_inner();
    let mut value = crate::secret_json::secret_text(body.value)?;
    Some((
        body.name,
        crate::secret::SecretValue::new(std::mem::take(&mut *value)),
    ))
}

/// The body of the routes that have only a name (`/admin/secret/delete`, `/admin/providers/remove`,
/// `/admin/providers/pin/fetch`): ONE parser for ONE form. Unknown fields are refused; whether the
/// name itself is valid is up to the route and its own rule.
fn parse_name_body(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NameBody {
        name: String,
    }
    serde_json::from_slice::<crate::object_form::Object<NameBody>>(body)
        .ok()
        .map(crate::object_form::Object::into_inner)
        .map(|b| b.name)
}

/// The error of the secret store as an answer.
///
/// ⛔ The message names the KIND of the error, never the value and never the content of the file.
/// `SecretStoreError::Display` is filtered already, but the choice here decides WHAT goes out at
/// all.
///
/// `committed` is the id for the case that the file is written but its record is missing or not
/// completely saved (`secret_stored`, `secret_deleted`).
fn secret_error_response(
    e: &crate::secret_store::SecretStoreError,
    committed: &'static str,
) -> ProxyResponse {
    use crate::secret_store::SecretStoreError as E;
    match e {
        // The operator has sent something that is not allowed.
        E::InvalidName(_) | E::InvalidValue(_) => {
            ProxyResponse::error(ErrorCode::InvalidRequest, e.to_string())
        }
        E::NotFound(_) => ProxyResponse::error(ErrorCode::SecretNotFound, e.to_string()),
        // The file is written, its record is missing or not completely saved: the answer names what
        // is left.
        E::WrittenAuditIncomplete { .. } => ProxyResponse::error_with_leftovers(
            ErrorCode::SecretStoreFailure,
            e.to_string(),
            vec![committed.to_string()],
        ),
        // Everything else is a state of the store and not of the request.
        _ => ProxyResponse::error(ErrorCode::SecretStoreFailure, e.to_string()),
    }
}

/// The merge before the cores of the routes that write: it brings the chain up to the state on disk
/// under the lock of the audit, which `merge_and_save` takes and releases again. `Err` is the
/// finished answer; a line to `output` names the cause.
///
/// ⛔ The lock does not cover the core after it. The core takes it itself: to save, and where it
/// writes the secret store also to read the disk before it checks the anchor. If the lock were held
/// over the whole core, a kill switch of the CLI, which takes it without waiting
/// (`cli_kill_switch.rs`), would fail in all that time.
///
/// The file of the store has a flock of its own (`secret_store::acquire_lock`).
fn secret_merge_preflight(
    audit: &mut KeyedChain,
    audit_path: &std::path::Path,
    output: &crate::report::Sink,
) -> Result<(), ProxyResponse> {
    audit.merge_and_save(audit_path).map_err(|e| {
        report_refusal_cause(output, PREMERGE_NOT_COMPLETED, &e);
        ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED)
    })
}

/// Which kind of operation a route that writes carries out. It decides the reason and the code of
/// its refusal and the code of its failure.
#[derive(Clone, Copy)]
enum RouteOp {
    Provider,
    Door,
    KeyRoot,
    PolicySetting,
}

impl RouteOp {
    /// The `reason_code` in the record of a refused operation.
    fn rejected_reason(self) -> AuditReason {
        match self {
            Self::Provider => AuditReason::ProviderOpRejected,
            Self::Door => AuditReason::DoorOpRejected,
            Self::KeyRoot => AuditReason::KeyRootOpRejected,
            Self::PolicySetting => AuditReason::PolicySettingRejected,
        }
    }

    /// The code of the answer to a refused operation (403).
    fn rejected_code(self) -> DeniedCode {
        match self {
            Self::Provider => DeniedCode::ProviderOpRejected,
            Self::Door => DeniedCode::DoorOpRejected,
            Self::KeyRoot => DeniedCode::KeyRootOpRejected,
            Self::PolicySetting => DeniedCode::PolicySettingRejected,
        }
    }

    /// The code of the answer to a failure (500).
    fn failed_code(self) -> ErrorCode {
        match self {
            Self::Provider => ErrorCode::ProviderOpFailed,
            Self::Door => ErrorCode::DoorOpFailed,
            Self::KeyRoot => ErrorCode::KeyRootOpFailed,
            Self::PolicySetting => ErrorCode::PolicySettingFailed,
        }
    }
}

/// The answer when the file of the policy is NOT the state that was confirmed last
/// (`POLICY_SPEC` §3.4): a refused OPERATION, 403 and a record with the reason and the code of `op`
/// and the message of the check. If the anchor cannot be derived or the hash not be computed, it is
/// a failure (500); `PolicyActivationError::is_unconfirmed_source` tells the two apart.
///
/// ⛔ The caller has released the mutex of the chain already: the booking takes it itself.
fn reject_unanchored_source(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    op: RouteOp,
    cause: &crate::cli_util::PolicyActivationError,
) -> ProxyResponse {
    let detail = crate::sanitize::sanitize_cli_echo(&cause.to_string());
    if cause.is_unconfirmed_source() {
        book_proxy_deny(state, subject_id, action, op.rejected_reason(), &detail);
        return ProxyResponse::denied(op.rejected_code(), detail);
    }
    ProxyResponse::error(op.failed_code(), detail)
}

/// The answers to a refused plan of `remove`:
/// - What is THERE does not allow it: the provider is missing, is only partly in the policy, or the
///   planned state would break a rule of loading or of consistency or be too large to be read (403
///   and a record).
/// - The computation would give an invalid state (500).
///
/// ⛔ The caller does not hold the mutex of the chain: the booking takes it itself.
pub(super) fn reject_remove(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    rejected: &crate::cli_provider::RemoveRejected,
) -> ProxyResponse {
    use crate::cli_provider::RemoveRejected;
    let detail = match rejected {
        RemoveRejected::NotFound => crate::cli_provider::PROVIDER_NOT_FOUND.to_string(),
        RemoveRejected::Partial { .. } => crate::cli_provider::PROVIDER_PARTIAL.to_string(),
        RemoveRejected::Invalid { stage, detail } => {
            let message = crate::sanitize::sanitize_cli_echo(
                &crate::cli_provider::remove_invalid_message(*stage, detail),
            );
            if !stage.is_rejection() {
                return ProxyResponse::error(ErrorCode::ProviderOpFailed, message);
            }
            message
        }
    };
    book_proxy_deny(
        state,
        subject_id,
        action,
        AuditReason::ProviderOpRejected,
        &detail,
    );
    ProxyResponse::denied(DeniedCode::ProviderOpRejected, detail)
}

/// `POST /admin/secret/set`: stores the value, by the same core as `gateway secret set`
/// (`FileSecretStore::store`); a second way to write would be a second rule.
///
/// The key of the store is in the process since the start (`ProxyState::store_key`). The id of the
/// operator is the UID of the peer.
pub(super) fn handle_secret_set(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    const BODY_SHAPE: &str = "secret body must be {\"name\": ..., \"value\": ...}";
    let Some((name, value)) = parse_secret_set_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    match state
        .secret_store
        .store(&name, &value, &state.store_key, &mut audit, subject_id)
        .inspect(|()| state.admin.key_stored(&name))
    {
        Ok(()) => ProxyResponse::ok(200, serde_json::json!({ "secret": "stored" })),
        Err(e) => secret_error_response(&e, "secret_stored"),
    }
}

/// `POST /admin/secret/delete`: removes the value, by the same core as `gateway secret delete`.
pub(super) fn handle_secret_delete(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    const BODY_SHAPE: &str = "secret body must be {\"name\": ...}";
    let Some(name) = parse_name_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    match state
        .secret_store
        .delete(&name, &state.store_key, &mut audit, subject_id)
    {
        Ok(()) => ProxyResponse::ok(200, serde_json::json!({ "secret": "deleted" })),
        Err(e) => secret_error_response(&e, "secret_deleted"),
    }
}

/// `GET /admin/secrets`: the NAMES, never the values (`SECRET_STORE_SPEC` §8: names are no secrets,
/// values are).
///
/// ⛔ A store file that cannot be read is a VERDICT here (200 with `state`) and no failure, as at
/// `/admin/policy`: the operator is to SEE the state and not get an error of the server that says
/// nothing. For `set` and `delete` the same state of the file is a failure of the operation.
pub(super) fn handle_secret_list(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    match state
        .secret_store
        .list_names(&state.store_key, &mut audit, subject_id)
    {
        Ok(names) => ProxyResponse::ok(200, serde_json::json!({ "state": "ok", "names": names })),
        Err(e) => ProxyResponse::ok(
            200,
            serde_json::json!({
                "state": "unreadable",
                "names": [],
                "detail": crate::sanitize::sanitize_cli_echo(&e.to_string()),
            }),
        ),
    }
}

/// Takes `gateway.lock` for a route that writes (providers, destinations, check value and port of
/// the door, settings, or the root file with passphrase and recovery key) WITHOUT waiting: a daemon
/// that waited for it would hang on another process.
///
/// If it is held: 409 and a record. The route does not see who holds it (a command of the operator,
/// another route, or a start until it is built up), and the answer names nobody. If it cannot be
/// taken: 500 with the code of `op`, without a record.
fn take_gateway_lock(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    op: RouteOp,
    dir: &std::path::Path,
) -> Result<crate::cli_provider::GatewayLock, ProxyResponse> {
    match crate::cli_provider::try_acquire_gateway_lock(dir) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => {
            const HELD: &str = "gateway lock held by another operation";
            book_proxy_deny(
                state,
                subject_id,
                action,
                AuditReason::GatewayLockHeld,
                HELD,
            );
            Err(ProxyResponse::error(ErrorCode::GatewayLockHeld, HELD))
        }
        Err(e) => Err(ProxyResponse::error(
            op.failed_code(),
            crate::sanitize::sanitize_cli_echo(&e),
        )),
    }
}

/// `POST /admin/providers/remove`: removes the provider through THE SAME two cores as
/// `gateway remove` (`cli_provider::provider_remove_plan` and `::provider_remove_write`); a second
/// way to remove or a second analysis of the state would be a second rule.
///
/// ⛔ The ORDER of the locks:
/// 1. `gateway.lock` FIRST and WITHOUT waiting: it keeps everyone else out who takes it
///    (`open_gateway_lock`), and a daemon that waited for it would hang on another process.
/// 2. The mutex of the chain and the merge, whose flock is released BEFORE the core (the reason:
///    `secret_merge_preflight`); the save of the core takes it itself.
///
/// ⛔ The core writes to `admin.state_dir`, the loader reads through `config_file_path` from the
/// directory of `audit_path`. That is THE SAME directory, or the handler would read another file
/// than it writes: the start makes both from the ONE `dir` of `cli_boot.rs::cmd_start`
/// (`audit_path` in `cli_boot.rs::boot_i4_audit`, `state_dir` in
/// `cli_boot_run.rs::boot_rt1_runtime`), and so does the fixture of the cells.
///
/// ⛔ LIMIT (declared): anchored does not mean in force (`POLICY_SPEC` §3.3). The state in force
/// stays until the `reload`, but the secret is deleted already, so a request in between fails when
/// its key is loaded. That is fail-closed, and the answer says so with `reload_required`.
pub(super) fn handle_provider_remove(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str = "provider body must be {\"name\": ...}";
    let Some(raw) = parse_name_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    // The name goes through THE SAME rule as in the route of the preview and in `gateway remove`;
    // an invalid one ends before any lock.
    let Ok(provider) = crate::config::ProviderName::parse(&raw) else {
        const BAD_NAME: &str = "invalid provider name";
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BAD_NAME,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BAD_NAME);
    };

    let dir = state.admin.state_dir.clone();
    let _op_lock = match take_gateway_lock(state, subject_id, action, RouteOp::Provider, &dir) {
        Ok(lock) => lock,
        Err(resp) => return resp,
    };

    // The FILES and not the state in force: `remove` works on what is on disk, with the same loader
    // as `gateway list` and the preview.
    // ⛔ If they do not load, that is a FAILURE of the operation here and no verdict as at the
    // routes that read: whoever wants to remove must not get a 200 for "did not work".
    let files = match admin_listing_files(state) {
        Ok(files) => files,
        // Only the reason and not the whole verdict; the loader has filtered the text already, so
        // it is NOT filtered a second time.
        Err(verdict) => return ProxyResponse::error(ErrorCode::ProviderOpFailed, verdict.detail),
    };

    let plan =
        match crate::cli_provider::provider_remove_plan(&files.config, &files.policy, &provider) {
            Ok(plan) => plan,
            Err(rejected) => return reject_remove(state, subject_id, action, &rejected),
        };

    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    // The state that was READ must be the one that was confirmed last, checked against the merged
    // chain, so AFTER the merge; otherwise the core would anchor a change of the file by someone
    // else too (`POLICY_SPEC` §3.4).
    let source = match crate::cli_util::verify_policy_anchor(&files.policy_json, &audit) {
        Ok(source) => source,
        Err(e) => {
            drop(audit);
            return reject_unanchored_source(state, subject_id, action, RouteOp::Provider, &e);
        }
    };
    let audit_path = state.audit_path.clone();
    match crate::cli_provider::provider_remove_write(
        &dir,
        &plan,
        &state.store_key,
        source.with_chain(&mut audit),
        crate::cli_provider::AnchorWriter::session(&granted),
        |chain: &mut KeyedChain| chain.merge_and_save(&audit_path),
    ) {
        // ⛔ The warnings go out WITH it. The core has written the files and the anchor, but
        // something can be left behind (the secret, a save of the chain). The CLI tells a person so
        // on stderr; an answer without this field would read like a full success where it was only
        // half of one.
        Ok(written) => ProxyResponse::ok(
            200,
            serde_json::json!({
                "provider": "removed",
                "policy_hash": written.policy_hash,
                "reload_required": true,
                "warnings": written
                    .warnings
                    .iter()
                    .map(crate::cli_provider::ChangeWarning::code)
                    .collect::<Vec<_>>(),
            }),
        ),
        Err(failed) => ProxyResponse::error(
            ErrorCode::ProviderOpFailed,
            crate::sanitize::sanitize_cli_echo(&match failed.rollback_reason() {
                Some(reason) => format!("{} ({reason})", failed.message()),
                None => failed.message(),
            }),
        ),
    }
}

/// What the body of `POST /admin/providers/add` has: the name, the key, the description of an
/// unknown provider, and a fingerprint that has not been checked yet.
pub(super) struct AddRequest {
    pub(super) name: String,
    pub(super) api_key: Option<crate::secret::SecretValue>,
    pub(super) custom: Option<crate::cli_provider::CustomDescriptor>,
    pub(super) fingerprint: Option<String>,
}

/// The body of `POST /admin/providers/add` ([`AddRequest`]). The key is a slice of the body,
/// decoded as in [`parse_secret_set_body`]. Unknown fields are refused, inside `custom` too.
pub(super) fn parse_add_body(body: &[u8]) -> Option<AddRequest> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AddBody<'a> {
        name: String,
        #[serde(default, borrow)]
        api_key: Option<&'a serde_json::value::RawValue>,
        #[serde(default, deserialize_with = "crate::object_form::optional_object")]
        custom: Option<crate::cli_provider::CustomDescriptor>,
        #[serde(default)]
        fingerprint: Option<String>,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<AddBody<'_>>>(body)
        .ok()?
        .into_inner();
    let api_key = match body.api_key {
        Some(raw) => {
            let mut key = crate::secret_json::secret_text(raw)?;
            Some(crate::secret::SecretValue::new(std::mem::take(&mut *key)))
        }
        None => None,
    };
    Some(AddRequest {
        name: body.name,
        api_key,
        custom: body.custom,
        fingerprint: body.fingerprint,
    })
}

/// The four answers to a refused plan of `add`:
/// - the REQUEST cannot be used (400 and a record);
/// - the DESTINATION is not public by its form ([`refuse_non_public`]);
/// - what is THERE does not allow it for another reason (403 and a record), also if the planned
///   state would break a rule of loading or of consistency or be too large to be read;
/// - the computation would give an invalid state (500).
pub(super) fn reject_add(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    rejected: &crate::cli_provider::AddRejected,
) -> ProxyResponse {
    let detail = crate::sanitize::sanitize_cli_echo(&rejected.message());
    if rejected.is_failure() {
        return ProxyResponse::error(ErrorCode::ProviderOpFailed, detail);
    }
    if rejected.is_bad_request() {
        book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, &detail);
        return ProxyResponse::error(ErrorCode::InvalidRequest, detail);
    }
    if rejected.is_not_public() {
        return refuse_non_public(state, subject_id, action, &rejected.message());
    }
    book_proxy_deny(
        state,
        subject_id,
        action,
        AuditReason::ProviderOpRejected,
        &detail,
    );
    ProxyResponse::denied(DeniedCode::ProviderOpRejected, detail)
}

/// `POST /admin/providers/add`: enters the provider into both files, stores its secret and anchors
/// the new state, through THE SAME core as `gateway add`.
///
/// The gates, in this order: session, body, name, form of the fingerprint
/// (`cli_provider::CertPin`), value of the key (the rule of the store), all of them BEFORE any
/// lock; `gateway.lock` WITHOUT waiting (409); the files; the plan; whether a key is needed and
/// there; the mutex of the chain and the merge, whose lock is released BEFORE the core. With a
/// fingerprint the entry of the provider gets it; nothing connects for that.
pub(super) fn handle_provider_add(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str = "provider body must be {\"name\": ..., \"api_key\": ...|null, \"custom\": {...}|null, \"fingerprint\": ...|null}";
    let Some(AddRequest {
        name: raw,
        api_key,
        custom,
        fingerprint,
    }) = parse_add_body(body)
    else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    // The same check as in the route of the preview and in `gateway add`; an invalid name ends
    // before any lock.
    let Ok(provider) = crate::config::ProviderName::parse(&raw) else {
        const BAD_NAME: &str = "invalid provider name";
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BAD_NAME,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BAD_NAME);
    };
    // The message names the rule and not the value, which has not been checked here
    // (`POLICY_SPEC` §3.2, I-26 class 3).
    let pin = match fingerprint.map(|value| crate::cli_provider::CertPin::parse(&value)) {
        Some(None) => {
            let rule = crate::cli_provider::PIN_RULE;
            book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, rule);
            return ProxyResponse::error(ErrorCode::InvalidRequest, rule);
        }
        Some(Some(pin)) => Some(pin),
        None => None,
    };
    // The rule of the store for writing (which characters, how long) decides about the value BEFORE
    // any lock and any file; the core takes only the checked type. The message names the rule or
    // the length, never the value.
    let api_key = match api_key.map(crate::secret_store::WriteReadySecret::check) {
        Some(Err(e)) => {
            let detail = e.to_string();
            book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, &detail);
            return ProxyResponse::error(ErrorCode::InvalidRequest, detail);
        }
        Some(Ok(checked)) => Some(checked),
        None => None,
    };

    let dir = state.admin.state_dir.clone();
    let _op_lock = match take_gateway_lock(state, subject_id, action, RouteOp::Provider, &dir) {
        Ok(lock) => lock,
        Err(resp) => return resp,
    };

    // The FILES and not the state in force, with the same loader as `gateway list` and the preview.
    // If they do not load, that is a FAILURE of the operation here: whoever wants to add must not
    // get a 200 for it.
    let files = match admin_listing_files(state) {
        Ok(files) => files,
        // Only the reason and not the whole verdict; the loader has filtered the text already, so
        // it is NOT filtered a second time.
        Err(verdict) => return ProxyResponse::error(ErrorCode::ProviderOpFailed, verdict.detail),
    };

    let prepared =
        match crate::cli_provider::provider_add_prepare(&files.config, &files.policy, &provider) {
            Ok(prepared) => prepared,
            Err(rejected) => return reject_add(state, subject_id, action, &rejected.into()),
        };
    let plan = match prepared.plan(custom, pin.as_ref(), subject_id) {
        Ok(plan) => plan,
        Err(rejected) => return reject_add(state, subject_id, action, &rejected),
    };
    let write = match (plan.key(), api_key.as_ref()) {
        (crate::cli_provider::AddKey::Needed(needed), Some(value)) => {
            needed.with(crate::cli_provider::AddSecret::new(value, &state.store_key))
        }
        (crate::cli_provider::AddKey::NotNeeded(write), None) => write,
        (crate::cli_provider::AddKey::Needed(_), None) => {
            return reject_add(
                state,
                subject_id,
                action,
                &crate::cli_provider::AddRejected::KeyMissing,
            );
        }
        (crate::cli_provider::AddKey::NotNeeded(_), Some(_)) => {
            return reject_add(
                state,
                subject_id,
                action,
                &crate::cli_provider::AddRejected::KeyUnexpected,
            );
        }
    };

    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    // The state that was READ must be the one that was confirmed last, checked against the merged
    // chain, so AFTER the merge; otherwise the core would anchor a change of the file by someone
    // else too (`POLICY_SPEC` §3.4).
    let source = match crate::cli_util::verify_policy_anchor(&files.policy_json, &audit) {
        Ok(source) => source,
        Err(e) => {
            drop(audit);
            return reject_unanchored_source(state, subject_id, action, RouteOp::Provider, &e);
        }
    };
    let audit_path = state.audit_path.clone();
    match crate::cli_provider::provider_add_write(
        &dir,
        write,
        source.with_chain(&mut audit),
        crate::cli_provider::AnchorWriter::session(&granted),
        |chain: &mut KeyedChain| chain.merge_and_save(&audit_path),
    )
    .inspect(|_| state.admin.key_in_place(provider.as_str()))
    {
        Ok(written) => ProxyResponse::ok(
            200,
            serde_json::json!({
                "provider": "added",
                "policy_hash": written.policy_hash,
                "reload_required": true,
                "warnings": written
                    .warnings
                    .iter()
                    .map(crate::cli_provider::ChangeWarning::code)
                    .collect::<Vec<_>>(),
            }),
        ),
        // ⛔ What is left behind goes out WITH it: otherwise a failure that has stored the key
        // already would look like one that did nothing.
        Err(failed) => ProxyResponse::error_with_leftovers(
            ErrorCode::ProviderOpFailed,
            crate::sanitize::sanitize_cli_echo(&match failed.rollback_reason() {
                Some(reason) => format!("{} ({reason})", failed.message()),
                None => failed.message(),
            }),
            failed.leftovers(),
        ),
    }
}

/// The body of `POST /admin/providers/pin`: the name, the fingerprint that the operator has
/// confirmed, and whether it replaces the pins there. That field is required, so that a client that
/// forgets it does not silently add one. Unknown fields are refused. Whether name and value are
/// valid is up to the route and its rules.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PinBody {
    name: String,
    fingerprint: String,
    replace: bool,
}

/// Reads the body of `POST /admin/providers/pin` as a [`PinBody`].
fn parse_pin_body(body: &[u8]) -> Option<PinBody> {
    serde_json::from_slice::<crate::object_form::Object<PinBody>>(body)
        .ok()
        .map(crate::object_form::Object::into_inner)
}

/// The verdict of the loader of the policy as a failure of an operation on a provider: it names the
/// file, and the text is filtered once as a whole.
fn policy_file_failure(e: &PolicyFileError) -> ProxyResponse {
    ProxyResponse::error(
        ErrorCode::ProviderOpFailed,
        crate::sanitize::sanitize_cli_echo(&format!("policy: {}", e.detail)),
    )
}

/// The provider has no entry `allow_<name>` in the allowlist
/// (`policy_schema::provider_allowlist_id`, the same name as in `gateway add` and `gateway pin`): a
/// refused OPERATION and no wrong request, so 403 and a record. `detail` names the entry and the
/// way out (`cli_pin.rs::missing_pin_entry_message`).
fn reject_missing_pin_entry(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    detail: &str,
) -> ProxyResponse {
    book_proxy_deny(
        state,
        subject_id,
        action,
        AuditReason::ProviderOpRejected,
        detail,
    );
    ProxyResponse::denied(DeniedCode::ProviderOpRejected, detail)
}

/// The gate of the kill switch for a route that connects without a decision (`decision.rs::decide`
/// asks it first for every request): it reloads the signed file as before every decision, and while
/// the kill switch is on it refuses with 403 and a record.
///
/// ⛔ It is the LAST gate before the connection, so nothing slow lies between the two.
fn refuse_under_kill_switch(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
) -> Result<(), ProxyResponse> {
    reload_kill_switch(state);
    if !state.kill_switch.is_active() {
        return Ok(());
    }
    book_proxy_deny(
        state,
        subject_id,
        action,
        AuditReason::KillSwitchActive,
        KILL_SWITCH_ACTIVE,
    );
    Err(ProxyResponse::denied(
        DeniedCode::KillSwitch,
        KILL_SWITCH_ACTIVE,
    ))
}

/// `POST /admin/providers/pin/fetch`: fetches the fingerprint of the leaf certificate of the other
/// side, on THE SAME way as `gateway pin` (`cli_pin.rs::fetch_leaf_fingerprint`, then
/// `egress.rs::egress_leaf_fingerprint`; there is no second way into the network). It writes
/// neither policy nor config: the operator checks the value independently and sends it back to pin
/// it.
///
/// The gates, in this order: session, body, name, file, entry, after the merge the proof of the
/// state that was read against the chain, and last the kill switch ([`refuse_under_kill_switch`]).
/// A state that is not the one confirmed last gives no connection (`POLICY_SPEC` §3.4), or the
/// daemon would connect to a destination that only an unconfirmed file names.
///
/// Then the call into the network, WITHOUT a lock and WITHOUT the mutex of the chain, under the
/// hash of the proof and the subject of the route. Its `NET_EGRESS_*` records go into the buffer of
/// the request (they are not exempt from the cap and never written under the flock). After that
/// they are merged and saved BEFORE the answer: an access to the network that is not on disk hands
/// out no value, and a failed attempt stands in the chain too.
pub(super) fn handle_provider_pin_fetch(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    const BODY_SHAPE: &str = "provider body must be {\"name\": ...}";
    let Some(raw) = parse_name_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let Ok(provider) = crate::config::ProviderName::parse(&raw) else {
        const BAD_NAME: &str = "invalid provider name";
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BAD_NAME,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BAD_NAME);
    };
    // The policy of the FILE: `pin` works on what is on disk, and the entry can be younger than the
    // state in force. Its hash names the state under which this egress runs.
    let file = match load_policy_file(&policy_file_path(state)) {
        Ok(file) => file,
        Err(e) => return policy_file_failure(&e),
    };
    let allow_id = crate::policy_schema::provider_allowlist_id(provider.as_str());
    let Some(entry) = file
        .destinations
        .iter()
        .find(|destination| destination.id() == allow_id)
    else {
        return reject_missing_pin_entry(
            state,
            subject_id,
            action,
            &crate::cli_provider::missing_pin_entry_message(&provider),
        );
    };
    let source = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
            return resp;
        }
        match crate::cli_util::verify_hashed_policy_anchor(&file.json, &audit) {
            Ok(source) => source,
            Err(e) => {
                drop(audit);
                return reject_unanchored_source(state, subject_id, action, RouteOp::Provider, &e);
            }
        }
    };
    if let Err(resp) = refuse_under_kill_switch(state, subject_id, action) {
        return resp;
    }

    let mut temp_audit = RequestBuffer::new();
    let fetched = crate::cli_provider::fetch_leaf_fingerprint(
        entry,
        file.policy.network.transport.as_ref(),
        file.policy.network.allow_non_public_ips,
        &mut temp_audit,
        crate::egress::EgressStamp {
            policy_hash: source.hash(),
            subject_id,
        },
    );
    // The attempt belongs into the chain, whether it succeeded or failed, and on disk BEFORE a
    // value goes out.
    if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
        let cause = StopCause::Append(me);
        audit_failure_stop(state, "temp-audit merge (pin fetch)", &cause);
        return ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence());
    }
    if !persist_audit(state) {
        return ProxyResponse::error(ErrorCode::AuditFailure, PERSIST_FAILED_SENTENCE);
    }
    match fetched {
        Ok(leaf_sha256) => ProxyResponse::ok(
            200,
            serde_json::json!(crate::cli_provider::PinOffer::new(entry, leaf_sha256)),
        ),
        Err(e) => ProxyResponse::error(
            ErrorCode::EgressError,
            crate::sanitize::sanitize_cli_echo(&e),
        ),
    }
}

/// `POST /admin/providers/pin`: enters the fingerprint that the operator has confirmed, through THE
/// SAME cores as `gateway pin` (`cli_provider::pin_plan` and `::pin_policy_write`); with `replace`
/// as the only pin, as `gateway pin --replace` does (`cli_provider::PinMode`).
///
/// The gates, in this order: session, body, name, form of the value
/// (`policy_schema::is_sha256_hex`, BEFORE any lock, so a mistake of the client is a 400),
/// `gateway.lock` WITHOUT waiting (409), the file, the plan (what is there does not allow it: 403
/// and a record; the computation is invalid: 500, see `cli_remove.rs::RemoveStage`, as for `add`
/// and `remove`). Then under the mutex of the chain the merge, whose lock is released BEFORE the
/// core, and the proof of the state that was read.
///
/// If the confirmed state has already what the mode asks for, nothing is written or booked;
/// otherwise the core runs, whose save takes the lock itself.
///
/// ⛔ Anchored does not mean in force (`POLICY_SPEC` §3.3), so the answer has `reload_required`:
/// `true` after a write; if nothing was written, whether the state in force is another one. If the
/// route succeeds, the note of the provider about its pin is removed (`pin_confirmed` of
/// `AdminState`).
pub(super) fn handle_provider_pin(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str =
        "provider body must be {\"name\": ..., \"fingerprint\": ..., \"replace\": true|false}";
    let Some(PinBody {
        name: raw,
        fingerprint,
        replace,
    }) = parse_pin_body(body)
    else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let Ok(provider) = crate::config::ProviderName::parse(&raw) else {
        const BAD_NAME: &str = "invalid provider name";
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BAD_NAME,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BAD_NAME);
    };
    if !crate::policy_schema::is_sha256_hex(&fingerprint) {
        // The message names the rule and not the value, which has not been checked here
        // (`POLICY_SPEC` §3.2, I-26 class 3).
        let rule = crate::cli_provider::PIN_RULE;
        book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, rule);
        return ProxyResponse::error(ErrorCode::InvalidRequest, rule);
    }

    let dir = state.admin.state_dir.clone();
    let _op_lock = match take_gateway_lock(state, subject_id, action, RouteOp::Provider, &dir) {
        Ok(lock) => lock,
        Err(resp) => return resp,
    };

    let file = match load_policy_file(&policy_file_path(state)) {
        Ok(file) => file,
        Err(e) => return policy_file_failure(&e),
    };
    let mode = if replace {
        crate::cli_provider::PinMode::Replace
    } else {
        crate::cli_provider::PinMode::Add
    };
    let plan = match crate::cli_provider::pin_plan(file.policy, &provider, &fingerprint, mode) {
        Ok(plan) => plan,
        Err(rejected @ crate::cli_provider::PinRejected::MissingEntry(_)) => {
            return reject_missing_pin_entry(state, subject_id, action, &rejected.message())
        }
        Err(rejected @ crate::cli_provider::PinRejected::Invalid { stage, .. }) => {
            let detail = crate::sanitize::sanitize_cli_echo(&rejected.message());
            if !stage.is_rejection() {
                return ProxyResponse::error(ErrorCode::ProviderOpFailed, detail);
            }
            book_proxy_deny(
                state,
                subject_id,
                action,
                AuditReason::ProviderOpRejected,
                &detail,
            );
            return ProxyResponse::denied(DeniedCode::ProviderOpRejected, detail);
        }
    };

    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(resp) = secret_merge_preflight(&mut audit, &state.audit_path, &state.output) {
        return resp;
    }
    // The state that was READ must be the one that was confirmed last, checked against the merged
    // chain, so AFTER the merge; otherwise the core would anchor a change of the file by someone
    // else too (`POLICY_SPEC` §3.4).
    let source = match crate::cli_util::verify_hashed_policy_anchor(&file.json, &audit) {
        Ok(source) => source,
        Err(e) => {
            drop(audit);
            return reject_unanchored_source(state, subject_id, action, RouteOp::Provider, &e);
        }
    };
    // The confirmed state has already what the mode asks for: there is no new anchor for the same
    // content.
    let Some(plan) = plan else {
        let reload_required = source.hash() != state.active().checked.checked_policy().hash();
        state.admin.pin_confirmed(provider.as_str());
        return ProxyResponse::ok(
            200,
            serde_json::json!({ "pin": "already_pinned", "reload_required": reload_required }),
        );
    };
    let audit_path = state.audit_path.clone();
    match crate::cli_provider::pin_policy_write(
        &dir,
        &plan,
        source.with_chain(&mut audit),
        crate::cli_provider::AnchorWriter::session(&granted),
        |chain: &mut KeyedChain| chain.merge_and_save(&audit_path),
    ) {
        Ok(written) => {
            state.admin.pin_confirmed(provider.as_str());
            ProxyResponse::ok(
                200,
                serde_json::json!({
                    "pin": mode.answer(),
                    "policy_hash": written.policy_hash,
                    "reload_required": true,
                    "warnings": written
                        .warnings
                        .iter()
                        .map(crate::cli_provider::ChangeWarning::code)
                        .collect::<Vec<_>>(),
                }),
            )
        }
        Err(failed) => ProxyResponse::error(
            ErrorCode::ProviderOpFailed,
            crate::sanitize::sanitize_cli_echo(&match failed.rollback_reason() {
                Some(reason) => format!("{} ({reason})", failed.message()),
                None => failed.message(),
            }),
        ),
    }
}

// -- What several routes share --

/// A destination that is not public by its form while the policy allows only public ones, at the
/// door and for `add`: 403 `NonPublicIp` and a record; the detail is the filtered message.
fn refuse_non_public(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    message: &str,
) -> ProxyResponse {
    let detail = crate::sanitize::sanitize_cli_echo(message);
    book_proxy_deny(state, subject_id, action, AuditReason::NonPublicIp, &detail);
    ProxyResponse::denied(DeniedCode::NonPublicIp, detail)
}

/// An operation of the kind `op` that is not possible with what is there: 403 and a record; the
/// detail is the filtered message.
fn refuse_operation(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    op: RouteOp,
    message: &str,
) -> ProxyResponse {
    let detail = crate::sanitize::sanitize_cli_echo(message);
    book_proxy_deny(state, subject_id, action, op.rejected_reason(), &detail);
    ProxyResponse::denied(op.rejected_code(), detail)
}

/// An operation of the kind `op` whose computation fails: 500 without a record; the detail is the
/// filtered message.
fn fail_operation(op: RouteOp, message: &str) -> ProxyResponse {
    ProxyResponse::error(
        op.failed_code(),
        crate::sanitize::sanitize_cli_echo(message),
    )
}

/// An input that breaks its rule: 400 and a record; the detail names the rule, never the value.
fn reject_input(state: &ProxyState, subject_id: &str, action: &str, detail: &str) -> ProxyResponse {
    book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, detail);
    ProxyResponse::error(ErrorCode::InvalidRequest, detail)
}

/// The part of the routes that write the policy under `gateway.lock`, in this order:
/// 1. the files (if they do not load: a failure of the kind `op`, 500);
/// 2. the `plan` over the files that were read (its refusal is the answer already);
/// 3. `prepare`;
/// 4. the mutex of the chain with the merge, whose lock is released before the core;
/// 5. the proof of the state that was read against the merged chain (`POLICY_SPEC` §3.4);
/// 6. `write`, whose save takes the lock itself.
///
/// If a step after `prepare` fails, what that gave is dropped. Refusal and failure have the kind
/// `op`.
fn write_policy_change_locked<P, T>(
    subject_id: &str,
    action: &'static str,
    op: RouteOp,
    state: &ProxyState,
    plan: impl FnOnce(&crate::cli_provider::ListingFiles) -> Result<P, ProxyResponse>,
    prepare: impl FnOnce() -> Result<T, ProxyResponse>,
    write: impl FnOnce(
        &P,
        crate::cli_util::AnchorTarget<'_>,
    )
        -> Result<crate::cli_provider::ChangeWritten, crate::cli_provider::ChangeFailed>,
) -> Result<(crate::cli_provider::ChangeWritten, T), ProxyResponse> {
    let files = admin_listing_files(state)
        .map_err(|verdict| ProxyResponse::error(op.failed_code(), verdict.detail))?;
    let planned = plan(&files)?;
    let prepared = prepare()?;
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    secret_merge_preflight(&mut audit, &state.audit_path, &state.output)?;
    let source = match crate::cli_util::verify_policy_anchor(&files.policy_json, &audit) {
        Ok(source) => source,
        Err(e) => {
            drop(audit);
            return Err(reject_unanchored_source(state, subject_id, action, op, &e));
        }
    };
    let written = write(&planned, source.with_chain(&mut audit)).map_err(|failed| {
        fail_operation(
            op,
            &match failed.rollback_reason() {
                Some(reason) => format!("{} ({reason})", failed.message()),
                None => failed.message(),
            },
        )
    })?;
    Ok((written, prepared))
}

/// The success of a route that writes the policy: `key` with `outcome`, the hash of the anchored
/// policy, `reload_required` (anchored does not mean in force, `POLICY_SPEC` §3.3) and what is left
/// behind.
fn policy_change_answer(
    key: &str,
    outcome: &str,
    written: &crate::cli_provider::ChangeWritten,
) -> ProxyResponse {
    ProxyResponse::ok(
        200,
        serde_json::json!({
            key: outcome,
            "policy_hash": written.policy_hash,
            "reload_required": true,
            "warnings": written
                .warnings
                .iter()
                .map(crate::cli_provider::ChangeWarning::code)
                .collect::<Vec<_>>(),
        }),
    )
}

// -- Settings of the policy file --
//
// One route behind the gates for the UID and for the session, without stopping the daemon: exactly
// one setting through its plan and its writing part (`cli_rules.rs`), in force after a `reload`. It
// writes only on the file that the client has shown.

/// The message when the file is not the state that the client has shown.
const POLICY_CHANGED_SINCE_SHOWN: &str = "policy changed since it was shown - show it again";

/// The answers to a refused plan of a setting: what is there does not allow it, or the computation
/// would give an invalid state, as at the door ([`door_routes::reject_door`]).
pub(super) fn reject_rule(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    rejected: crate::cli_provider::rules::RuleRejected,
) -> ProxyResponse {
    use crate::cli_provider::rules::RuleRejected;
    match rejected {
        RuleRejected::Refused(message) => {
            refuse_operation(state, subject_id, action, RouteOp::PolicySetting, &message)
        }
        RuleRejected::Failed(message) => fail_operation(RouteOp::PolicySetting, &message),
    }
}

/// The body of `POST /admin/policy/setting`: exactly the fields `policy_hash` (the hash that was
/// shown) and `setting` (exactly one setting, `cli_rules.rs::SettingInput`); every other form gives
/// `None`.
fn parse_setting_body(
    body: &[u8],
) -> Option<(ShownPolicyHash, crate::cli_provider::rules::SettingInput)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SettingBody {
        policy_hash: String,
        setting: crate::cli_provider::rules::SettingInput,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<SettingBody>>(body)
        .ok()?
        .into_inner();
    Some((ShownPolicyHash::parse(body.policy_hash)?, body.setting))
}

/// `POST /admin/policy/setting`: writes exactly one setting of the policy file
/// (`cli_rules.rs::plan_setting`). The POST is the confirmation; the setting is in force after the
/// reload.
///
/// The gates: session, body, name of the provider (BEFORE any lock; the message names the rule and
/// not the value), then [`write_setting`].
pub(super) fn handle_policy_setting(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str =
        "setting body must be {\"policy_hash\": \"<64 hex>\", \"setting\": {<name>: <value>}}";
    const BAD_NAME: &str = "invalid provider name";
    let Some((shown, input)) = parse_setting_body(body) else {
        return reject_input(state, subject_id, action, BODY_SHAPE);
    };
    let Some(setting) = input.into_setting() else {
        return reject_input(state, subject_id, action, BAD_NAME);
    };
    match write_setting(subject_id, action, &granted, state, &shown, &setting) {
        Ok(written) => policy_change_answer("setting", setting.name(), &written),
        Err(resp) => resp,
    }
}

/// The part of `POST /admin/policy/setting` after session, body and name: `gateway.lock` without
/// waiting (409), then [`write_policy_change_locked`]. The state that was shown is checked BEFORE
/// the plan, so an outdated one comes before any refusal of the plan.
fn write_setting(
    subject_id: &str,
    action: &'static str,
    granted: &SessionGranted<'_>,
    state: &ProxyState,
    shown: &ShownPolicyHash,
    setting: &crate::cli_provider::rules::Setting,
) -> Result<crate::cli_provider::ChangeWritten, ProxyResponse> {
    let op = RouteOp::PolicySetting;
    let _op_lock = take_gateway_lock(state, subject_id, action, op, &state.admin.state_dir)?;
    let (written, ()) = write_policy_change_locked(
        subject_id,
        action,
        op,
        state,
        |files| {
            if !shown.is_shown_by(&files.policy_json) {
                return Err(refuse_operation(
                    state,
                    subject_id,
                    action,
                    op,
                    POLICY_CHANGED_SINCE_SHOWN,
                ));
            }
            crate::cli_provider::rules::plan_setting(&files.config, &files.policy, setting)
                .map_err(|rejected| reject_rule(state, subject_id, action, rejected))
        },
        || Ok(()),
        |planned, target| {
            crate::cli_provider::rules::setting_write(
                &state.admin.state_dir,
                planned,
                target,
                crate::cli_provider::AnchorWriter::session(granted),
                |chain: &mut KeyedChain| chain.merge_and_save(&state.audit_path),
            )
        },
    )?;
    Ok(written)
}
