//! The routes of the root file: the passphrase, the recovery key, and the unlocking of a session.
//! Child module of `secret_routes`, whose private items it sees through `use super::*`;
//! `pub(in crate::proxy)` is what `proxy` or its cells need.

use super::*;

// Two routes behind the gates for the UID and for the session, both with the current passphrase in
// the body. They write `key_root.bin` and replace the root file that the unlocking opens. The
// locks, in this order:
// 1. `gateway.lock`, without waiting.
// 2. The mutex of the chain and the flock of the audit, only for the record (`persist_audit`).
// 3. The lock of the session, only while the file is written and replaced (`with_held_session`).
//
// Argon2 runs under `gateway.lock` and its own slot, never under the mutex of the chain or the lock
// of the session.

/// What a route of the root file books and answers: the kinds of events and the hull, as in the
/// commands, and the pair for the answer.
struct KeyRootChange {
    record: &'static crate::cli_init::ChangeRecord,
    answer: (&'static str, &'static str),
}

/// The change of the passphrase.
const PASSPHRASE_CHANGE: KeyRootChange = KeyRootChange {
    record: &crate::cli_init::CHANGE,
    answer: ("passphrase", "changed"),
};

/// The replacing of the recovery key.
const RECOVERY_KEY_REPLACE: KeyRootChange = KeyRootChange {
    record: &crate::cli_init::REPLACE,
    answer: ("recovery_key", "replaced"),
};

/// The refusal when `key_root.bin` is not the file that the unlocking opens: a change from outside
/// while the daemon runs is neither taken over nor overwritten.
const FOREIGN_KEY_ROOT: &str = "key_root.bin changed while the gateway runs - restart the gateway";

/// The detail of the record when the session ended before the write.
const SESSION_ENDED: &str = "the session ended before key_root.bin was written";

/// The code of the warning when `key_root.bin` was replaced but its directory not synced.
const DIRECTORY_SYNC_FAILED: &str = "directory_sync_failed";

/// The body of `POST /admin/passphrase/change`: exactly the fields `passphrase` and
/// `new_passphrase`, each a slice of the body, decoded into a `Zeroizing` holder (as in
/// [`parse_unlock_body`]).
pub(in crate::proxy) fn parse_passphrase_change_body(
    body: &[u8],
) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChangeBody<'a> {
        #[serde(borrow)]
        passphrase: &'a serde_json::value::RawValue,
        #[serde(borrow)]
        new_passphrase: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<ChangeBody<'_>>>(body)
        .ok()?
        .into_inner();
    Some((
        crate::secret_json::secret_text(body.passphrase)?,
        crate::secret_json::secret_text(body.new_passphrase)?,
    ))
}

/// The body of `POST /admin/recovery-key/replace`: exactly the fields `passphrase` and
/// `recovery_key`, decoded as in [`parse_passphrase_change_body`].
pub(in crate::proxy) fn parse_recovery_key_replace_body(
    body: &[u8],
) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReplaceBody<'a> {
        #[serde(borrow)]
        passphrase: &'a serde_json::value::RawValue,
        #[serde(borrow)]
        recovery_key: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<ReplaceBody<'_>>>(body)
        .ok()?
        .into_inner();
    Some((
        crate::secret_json::secret_text(body.passphrase)?,
        crate::secret_json::secret_text(body.recovery_key)?,
    ))
}

/// The refusal of a passphrase that does not open the hull, breaks a rule of the stable form, or
/// was accepted just before a change overtook it: 403 `PassphraseRejected` and a record, with the
/// same sentence everywhere.
///
/// At the unlocking the record also names the program that tried, by `caller`; the client does not
/// get that. Every other route that takes a passphrase needs a session, and the record of its
/// unlocking names the program.
pub(in crate::proxy) fn reject_passphrase(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    caller: Option<&Caller>,
) -> ProxyResponse {
    const REJECTED: &str = "passphrase rejected";
    let detail = match caller {
        Some(caller) => caller.behind(REJECTED),
        None => REJECTED.to_owned(),
    };
    book_proxy_deny(
        state,
        subject_id,
        action,
        AuditReason::PassphraseRejected,
        &detail,
    );
    ProxyResponse::denied(DeniedCode::PassphraseRejected, REJECTED)
}

/// An operation on the root file that is not possible with what is there: 403 and a record.
fn reject_key_root(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    detail: &str,
) -> ProxyResponse {
    book_proxy_deny(
        state,
        subject_id,
        action,
        RouteOp::KeyRoot.rejected_reason(),
        detail,
    );
    ProxyResponse::denied(RouteOp::KeyRoot.rejected_code(), detail)
}

/// A failure at the root file: 500 without a record.
fn key_root_failed(message: &str) -> ProxyResponse {
    ProxyResponse::error(
        RouteOp::KeyRoot.failed_code(),
        crate::sanitize::sanitize_cli_echo(message),
    )
}

/// Judges a passphrase in its stable form by `file`: it opens the hull of the passphrase, and the
/// signing key from that master key equals the one of the start, compared in constant time. That
/// comparison also refuses the hull that a wrong key passes with the probability 2^-64
/// (RFC 3394 §2.2.3.1).
///
/// `Ok(None)` means refused. It takes no lock of its own: `key_root.rs::KDF_SLOT` keeps the
/// derivations to one at a time.
fn judge_passphrase<'f>(
    file: &'f crate::key_root::RootFile,
    passphrase: &crate::secret_store::StablePassphrase,
    state: &ProxyState,
) -> Result<Option<crate::key_root::OpenedRootFile<'f>>, crate::secret_store::SecretStoreError> {
    let opened = match file.open_to_change(passphrase) {
        Ok(opened) => opened,
        Err(crate::key_root::OpenError::DoesNotOpen) => return Ok(None),
        Err(crate::key_root::OpenError::Failed(e)) => return Err(e),
    };
    let ks_signing = opened.root().ks_signing()?;
    let boot_key = Zeroizing::new(state.admin.ks_signing.to_bytes());
    Ok(crate::audit::ct_eq(&ks_signing[..], &boot_key[..]).then_some(opened))
}

/// `POST /admin/passphrase/change`: seals the master key under the new passphrase, as
/// `gateway passphrase change` does, while the daemon runs.
///
/// The gates before any lock: session, body, the stable form of both passphrases, the check of the
/// new one ([`crate::passphrase::approve`]), and that it differs from the current one; then
/// [`change_key_root`].
pub(in crate::proxy) fn handle_passphrase_change(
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
        "passphrase body must be {\"passphrase\": ..., \"new_passphrase\": ...}";
    let Some((raw_current, raw_new)) = parse_passphrase_change_body(body) else {
        return reject_input(state, subject_id, action, BODY_SHAPE);
    };
    let current = crate::secret_store::stabilize_passphrase(raw_current.as_bytes());
    let new = crate::secret_store::stabilize_passphrase(raw_new.as_bytes());
    drop((raw_current, raw_new));
    let Ok(current) = current else {
        return reject_passphrase(state, subject_id, action, None);
    };
    let new = match new {
        Ok(new) => new,
        Err(rule) => {
            let rule = crate::secret_store::SecretStoreError::PassphraseRejected(rule);
            return reject_input(
                state,
                subject_id,
                action,
                &format!("new_passphrase: {rule}"),
            );
        }
    };
    let new = match crate::passphrase::approve(new) {
        Ok(new) => new,
        Err(weakness) => {
            return reject_input(
                state,
                subject_id,
                action,
                &format!("new_passphrase: {weakness}"),
            );
        }
    };
    if new.stable().as_bytes() == current.as_bytes() {
        return reject_input(state, subject_id, action, crate::cli_init::SAME_PASSPHRASE);
    }
    change_key_root(
        action,
        bearer,
        &granted,
        state,
        current,
        &PASSPHRASE_CHANGE,
        move |_, opened, random| {
            opened
                .with_passphrase(&new, random)
                .map_err(|e| key_root_failed(&crate::cli_init::create_failure(e)))
        },
    )
}

/// `POST /admin/recovery-key/replace`: seals the master key under the new recovery key, as
/// `gateway recovery-key replace` does, while the daemon runs.
///
/// The gates before any lock: session, body, the stable form of the passphrase, the form of the
/// key; then [`change_key_root`]. If the key is the one in use, that is refused after the
/// passphrase was judged (403).
pub(in crate::proxy) fn handle_recovery_key_replace(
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
        "recovery key body must be {\"passphrase\": ..., \"recovery_key\": ...}";
    let Some((raw_current, raw_key)) = parse_recovery_key_replace_body(body) else {
        return reject_input(state, subject_id, action, BODY_SHAPE);
    };
    let current = crate::secret_store::stabilize_passphrase(raw_current.as_bytes());
    let key = crate::key_root::RecoveryKey::parse(raw_key.as_bytes());
    drop((raw_current, raw_key));
    let Ok(current) = current else {
        return reject_passphrase(state, subject_id, action, None);
    };
    let key = match key {
        Ok(key) => key,
        Err(e) => return reject_input(state, subject_id, action, &format!("recovery_key: {e}")),
    };
    change_key_root(
        action,
        bearer,
        &granted,
        state,
        current,
        &RECOVERY_KEY_REPLACE,
        |file, opened, random| match file.open_to_recover(&key) {
            Ok(_) => Err(reject_key_root(
                state,
                granted.subject_id(),
                action,
                crate::cli_init::SAME_RECOVERY_KEY,
            )),
            Err(crate::key_root::OpenError::DoesNotOpen) => opened
                .with_recovery_key(&key, random)
                .map_err(|e| key_root_failed(&crate::cli_init::create_failure(e))),
            Err(crate::key_root::OpenError::Failed(e)) => {
                Err(key_root_failed(&crate::cli_init::derivation_failure(e)))
            }
        },
    )
}

/// The steps of both routes after the gates of the input: [`prepare_key_root`] computes the new
/// file under `gateway.lock`, and [`commit_key_root`] books and writes it while the lock is still
/// held.
fn change_key_root(
    action: &'static str,
    bearer: Bearer<'_>,
    granted: &SessionGranted<'_>,
    state: &ProxyState,
    current: crate::secret_store::StablePassphrase,
    change: &KeyRootChange,
    seal: impl FnOnce(
        &crate::key_root::RootFile,
        &crate::key_root::OpenedRootFile<'_>,
        crate::secret_store::RandomSource,
    ) -> Result<crate::key_root::RootFile, ProxyResponse>,
) -> ProxyResponse {
    match prepare_key_root(action, granted.subject_id(), state, current, seal) {
        Ok((_op_lock, replacement)) => commit_key_root(bearer, granted, state, change, replacement),
        Err(resp) => resp,
    }
}

/// Under `gateway.lock` (without waiting; 409 if it is held): reads `key_root.bin`, demands that it
/// is the file that the unlocking opens ([`FOREIGN_KEY_ROOT`]), judges `current`
/// ([`judge_passphrase`]) and computes the new file with `seal`.
///
/// Returns the held lock and the new file; `Err` is the finished answer.
fn prepare_key_root(
    action: &'static str,
    subject_id: &str,
    state: &ProxyState,
    current: crate::secret_store::StablePassphrase,
    seal: impl FnOnce(
        &crate::key_root::RootFile,
        &crate::key_root::OpenedRootFile<'_>,
        crate::secret_store::RandomSource,
    ) -> Result<crate::key_root::RootFile, ProxyResponse>,
) -> Result<(crate::cli_provider::GatewayLock, crate::key_root::RootFile), ProxyResponse> {
    let dir = &state.admin.state_dir;
    let lock = take_gateway_lock(state, subject_id, action, RouteOp::KeyRoot, dir)?;
    let file = crate::cli_util::read_key_root(&dir.join(crate::cli_util::KEY_ROOT_FILE))
        .map_err(|e| key_root_failed(&e.to_string()))?;
    if file.to_bytes() != state.admin.key_root_now().to_bytes() {
        return Err(reject_key_root(state, subject_id, action, FOREIGN_KEY_ROOT));
    }
    let opened = match judge_passphrase(&file, &current, state) {
        Ok(Some(opened)) => opened,
        Ok(None) => return Err(reject_passphrase(state, subject_id, action, None)),
        Err(e) => return Err(key_root_failed(&crate::cli_init::derivation_failure(e))),
    };
    drop(current);
    let replacement = seal(&file, &opened, state.admin.random)?;
    Ok((lock, replacement))
}

/// Books the operation, writes `key_root.bin` and replaces the root file of the unlocking while the
/// session is held. The record is on disk before the file is replaced (I-3). If the file stays as
/// it was, the record of the failure follows; it is saved at the end of the request, as after every
/// one (`handle_connection`).
fn commit_key_root(
    bearer: Bearer<'_>,
    granted: &SessionGranted<'_>,
    state: &ProxyState,
    change: &KeyRootChange,
    replacement: crate::key_root::RootFile,
) -> ProxyResponse {
    if let Err(resp) = book_key_root_event(state, granted, change, change.record.done, "") {
        return resp;
    }
    if !persist_audit(state) {
        book_key_root_failure(state, granted, change, PERSIST_FAILED_SENTENCE);
        return ProxyResponse::error(ErrorCode::AuditFailure, PERSIST_FAILED_SENTENCE);
    }
    let path = state.admin.state_dir.join(crate::cli_util::KEY_ROOT_FILE);
    let bytes = replacement.to_bytes();
    let written = with_held_session(granted, bearer, state, |held| {
        let written = (state.admin.write_root)(&path, &bytes);
        if !matches!(written, Err(crate::persist::WriteError::Unchanged(_))) {
            *held = replacement;
        }
        written
    });
    key_root_answer(state, granted, change, written)
}

/// The answer after the write:
/// - Written: 200.
/// - Replaced but not synced: 200 with a warning, and a line to `output`. The new file holds, but
///   after a power loss the old one can come back.
/// - The session has ended, or the file is unchanged: the record of the failure, and 403 or 500.
fn key_root_answer(
    state: &ProxyState,
    granted: &SessionGranted<'_>,
    change: &KeyRootChange,
    written: Option<Result<(), crate::persist::WriteError>>,
) -> ProxyResponse {
    let (key, value) = change.answer;
    match written {
        Some(Ok(())) => ProxyResponse::ok(200, serde_json::json!({ key: value })),
        Some(Err(crate::persist::WriteError::Replaced(cause))) => {
            state.output.diag(format_args!(
                "warning: {} replaced, directory sync failed: {} - {}, after a power loss the \
                 old one can apply again",
                crate::cli_util::KEY_ROOT_FILE,
                crate::sanitize::sanitize_cli_echo(&cause.to_string()),
                change.record.hull.applies
            ));
            ProxyResponse::ok(
                200,
                serde_json::json!({ key: value, "warnings": [DIRECTORY_SYNC_FAILED] }),
            )
        }
        Some(Err(crate::persist::WriteError::Unchanged(cause))) => {
            let failure = format!("cannot replace {}: {cause}", crate::cli_util::KEY_ROOT_FILE);
            book_key_root_failure(state, granted, change, &failure);
            key_root_failed(&format!("{failure} - {}", change.record.hull.unchanged))
        }
        None => {
            book_key_root_failure(state, granted, change, SESSION_ENDED);
            ProxyResponse::denied(
                DeniedCode::SessionRequired,
                "a valid session lease is required",
            )
        }
    }
}

/// Books the failure, with the kind `failed` of the hull and `detail`.
fn book_key_root_failure(
    state: &ProxyState,
    granted: &SessionGranted<'_>,
    change: &KeyRootChange,
    detail: &str,
) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "if appending fails, stage 4 is running already; the answer stays the one of the failure"
    )]
    let _ = book_key_root_event(state, granted, change, change.record.failed, detail);
}

/// Appends a record about the root file to the chain in memory: the kind `kind` with `detail`, the
/// subject of the session, the action of the hull, the reason `SESSION_UPDATE` (the way through the
/// daemon), the hash of the policy in force. If appending fails, stage 4 of I-3; `Err` is the
/// answer.
fn book_key_root_event(
    state: &ProxyState,
    granted: &SessionGranted<'_>,
    change: &KeyRootChange,
    kind: EventKind,
    detail: &str,
) -> Result<(), ProxyResponse> {
    let active = state.active();
    let appended = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .append(&AuditEvent {
            event_kind: kind,
            policy_hash: active.checked.checked_policy().hash(),
            subject_id: granted.subject_id(),
            action: change.record.hull.action,
            decision: AuditDecision::None,
            reason_code: AuditReason::SessionUpdate,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        });
    appended.map_err(|e| {
        let cause = StopCause::Append(e);
        audit_failure_stop(state, "key root event append", &cause);
        ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
    })
}

/// The body of `POST /admin/session/unlock`: exactly the field `passphrase`. An unknown field is an
/// error of the schema, as in every other request. The field is a slice of the body, which is
/// `Zeroizing` itself (I-8), decoded as in [`parse_secret_set_body`].
pub(in crate::proxy) fn parse_unlock_body(body: &[u8]) -> Option<Zeroizing<String>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct UnlockBody<'a> {
        #[serde(borrow)]
        passphrase: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<UnlockBody<'_>>>(body)
        .ok()?
        .into_inner();
    crate::secret_json::secret_text(body.passphrase)
}

/// Unlocks a session. The gate for the UID stands before it, at the type of the route
/// (`process_request`).
/// 1. The upgrade must be `aumono-session/1`.
/// 2. The passphrase is taken from the body, and the body is dropped and zeroed (I-8: it never
///    lives on into the session).
/// 3. The passphrase is judged ([`verify_unlock_passphrase`]): derived with one derivation at a
///    time (`key_root.rs::passphrase_kek`, I-54), then compared with the key of the start in
///    constant time.
/// 4. The lease ([`serve_session_lease`]): token, the record `SESSION_UNLOCKED` saved BEFORE the
///    `101`, the loop, the record `SESSION_LOCKED` with the reason.
///
/// ⛔ A wrong passphrase costs an attacker the same work in Argon2 as an attempt against a copy of
/// the root file, so the daemon answers no faster than that. That is why nothing compares the
/// passphrase itself. Only one that breaks a rule of the stable form is refused at once: it can
/// never be the right one.
///
/// `caller` is the program that asks: the records of the refusal, of the unlocking and of its end
/// name it.
pub(in crate::proxy) fn handle_session_unlock(
    subject_id: &str,
    action: &str,
    upgrade: Option<UpgradeKind>,
    body: Zeroizing<Vec<u8>>,
    stream: &UnixStream,
    state: &ProxyState,
    caller: &Caller,
) -> Handled {
    let refuse = |reason: AuditReason, sentence: &'static str| {
        book_proxy_deny(state, subject_id, action, reason, &caller.behind(sentence));
    };
    match upgrade {
        Some(UpgradeKind::Session) => {}
        None => {
            refuse(
                AuditReason::InvalidHttpHead,
                "session unlock requires the upgrade handshake",
            );
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::SessionUpgradeRequired,
                "session unlock requires Upgrade: aumono-session/1",
            ));
        }
        Some(UpgradeKind::Tunnel) => {
            refuse(
                AuditReason::InvalidHttpHead,
                "upgrade protocol does not match the route",
            );
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::InvalidRequest,
                "upgrade protocol does not match the route",
            ));
        }
    }
    let passphrase = match parse_unlock_body(&body) {
        Some(p) => p,
        None => {
            refuse(AuditReason::InvalidJson, "invalid JSON or schema mismatch");
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::InvalidRequest,
                "request is not valid JSON or does not match expected schema",
            ));
        }
    };
    let released = super::unlock_body::release(body);
    let judged = match verify_unlock_passphrase(passphrase, state) {
        Ok(Some(judged)) => judged,
        Ok(None) => {
            let refused = reject_passphrase(state, subject_id, action, Some(caller));
            return Handled::Respond(refused);
        }
        // No verdict about the passphrase but a lack of memory or a defect of the library; fixed
        // parameters, the length of the salt and the limit of the body leave nothing else. An error
        // of its own.
        Err(e) => {
            state.output.diag(format_args!(
                "error: session unlock: key derivation: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::InternalError,
                "key derivation failed",
            ));
        }
    };
    serve_session_lease(subject_id, action, stream, state, caller, &judged, released)
}

/// Judges the passphrase by a copy of the root file that the unlocking opens
/// ([`judge_passphrase`]). If it is accepted, returns that copy, against which the opening of the
/// lease checks once more.
///
/// The lease is checked only AFTER this verdict ([`serve_session_lease`]): this route tells only
/// whoever has proven the passphrase that a session is open. The status names it as well.
///
/// `Ok(None)` also for a passphrase that breaks a rule of the stable form
/// (`secret_store::stabilize_passphrase`): the setup accepts none like that, so it can never be the
/// right one, and it is refused without the cost of Argon2.
///
/// This fn is the last to hold the passphrase: the raw input is dropped once it is stabilized, the
/// stable form after the verdict.
///
/// ⛔ It takes NO lock of its own for the derivation: `key_root.rs::KDF_SLOT` keeps the derivations
/// to one at a time (I-54 R1). The copy is made under the lock of the session, the derivation runs
/// after that without it. Under the mutex of the audit a single attempt would block the chain for
/// the whole time of Argon2, and with it EVERY request that books meanwhile.
fn verify_unlock_passphrase(
    passphrase: Zeroizing<String>,
    state: &ProxyState,
) -> Result<Option<crate::key_root::RootFile>, crate::secret_store::SecretStoreError> {
    let Ok(stable) = crate::secret_store::stabilize_passphrase(passphrase.as_bytes()) else {
        return Ok(None);
    };
    drop(passphrase);
    let judged = state.admin.key_root_now();
    let accepted = judge_passphrase(&judged, &stable, state)?.is_some();
    drop(stable);
    Ok(accepted.then_some(judged))
}
