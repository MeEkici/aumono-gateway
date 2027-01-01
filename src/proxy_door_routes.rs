//! The routes of the door: its destinations, its check value and its port. Child module of
//! `secret_routes`, whose private items it sees through `use super::*`; `pub(in crate::proxy)` is
//! what `proxy` or its cells need.

use super::*;

// Four routes behind the gates for the UID and for the session, without stopping the daemon.
// Destinations and check value go through the plans and the writing part of the commands
// (`cli_door_plans.rs`), the check value only if the door listens on the port of the files; they
// are in force after a `reload`. The port has a plan of its own and is in force with the route.
//
// ⛔ The daemon never takes a token, only its check value (I-56): `gateway door token` makes the
// token.

/// The body of the routes for destinations (`POST /admin/tunnel/allow|remove`): exactly the field
/// `target`. Whether it is a destination of the door is up to the route.
fn parse_target_body(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TargetBody {
        target: String,
    }
    serde_json::from_slice::<crate::object_form::Object<TargetBody>>(body)
        .ok()
        .map(crate::object_form::Object::into_inner)
        .map(|b| b.target)
}

/// The rule for the check value of the door, without a value.
const CHECK_RULE: &str = "token_sha256 must be 64 hex characters (SHA-256)";

/// The body of `POST /admin/door/token`: exactly the field `token_sha256`. It is a slice of the
/// body, decoded into a `Zeroizing` holder: if a client sends the token instead of the check value,
/// no copy of it stays behind without being zeroed.
pub(in crate::proxy) fn parse_check_value_body(body: &[u8]) -> Option<Zeroizing<String>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CheckValueBody<'a> {
        #[serde(borrow)]
        token_sha256: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<CheckValueBody<'_>>>(body)
        .ok()?
        .into_inner();
    crate::secret_json::secret_text(body.token_sha256)
}

/// The answers to a refused plan of the door: what is there does not allow it
/// ([`refuse_operation`]), the computation would give an invalid state ([`fail_operation`]), or the
/// destination is not public by its form ([`refuse_non_public`]). The type tells them apart.
pub(in crate::proxy) fn reject_door(
    state: &ProxyState,
    subject_id: &str,
    action: &'static str,
    rejected: crate::cli_provider::door::DoorRejected,
) -> ProxyResponse {
    use crate::cli_provider::door::DoorRejected;
    match rejected {
        DoorRejected::Refused(message) => {
            refuse_operation(state, subject_id, action, RouteOp::Door, &message)
        }
        DoorRejected::Failed(message) => fail_operation(RouteOp::Door, &message),
        DoorRejected::NotPublic(message) => refuse_non_public(state, subject_id, action, &message),
    }
}

/// The part of the routes for destinations and check value after session, body and input:
/// `gateway.lock` without waiting (409), then [`write_policy_change_locked`] with the kind of the
/// door, the plan `plan` and the writing part that the commands use too
/// (`cli_door_plans.rs::door_change_write`).
fn write_door_change(
    subject_id: &str,
    action: &'static str,
    granted: &SessionGranted<'_>,
    state: &ProxyState,
    plan: impl FnOnce(
        &crate::config::GatewayConfig,
        &crate::policy_schema::Policy,
    ) -> Result<
        crate::cli_provider::door::Planned,
        crate::cli_provider::door::DoorRejected,
    >,
) -> Result<crate::cli_provider::ChangeWritten, ProxyResponse> {
    let _op_lock = take_gateway_lock(
        state,
        subject_id,
        action,
        RouteOp::Door,
        &state.admin.state_dir,
    )?;
    let (written, ()) = write_policy_change_locked(
        subject_id,
        action,
        RouteOp::Door,
        state,
        |files| {
            plan(&files.config, &files.policy)
                .map_err(|rejected| reject_door(state, subject_id, action, rejected))
        },
        || Ok(()),
        |planned, target| {
            crate::cli_provider::door::door_change_write(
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

/// `POST /admin/tunnel/allow`: permits tunnels to a destination, through THE SAME plan as
/// `gateway tunnel allow` (`cli_door_plans.rs::plan_tunnel_allow`). The POST is the confirmation,
/// also for switching to online.
pub(in crate::proxy) fn handle_tunnel_allow(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    tunnel_change(
        subject_id,
        action,
        bearer,
        body,
        state,
        crate::cli_provider::door::plan_tunnel_allow,
        "allowed",
    )
}

/// `POST /admin/tunnel/remove`: takes a destination back, through THE SAME plan as
/// `gateway tunnel remove` (`cli_door_plans.rs::plan_tunnel_remove`); removing the last one
/// switches to offline.
pub(in crate::proxy) fn handle_tunnel_remove(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    tunnel_change(
        subject_id,
        action,
        bearer,
        body,
        state,
        crate::cli_provider::door::plan_tunnel_remove,
        "removed",
    )
}

/// The steps of both routes for destinations: session, body, destination (BEFORE any lock; the
/// message names the form and not the value, I-26 class 3), then [`write_door_change`] with `plan`.
/// The answer names `outcome`.
fn tunnel_change(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
    plan: fn(
        &crate::config::GatewayConfig,
        &crate::policy_schema::Policy,
        &crate::cli_provider::door::DoorTarget,
    )
        -> Result<crate::cli_provider::door::Planned, crate::cli_provider::door::DoorRejected>,
    outcome: &str,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str = "tunnel body must be {\"target\": ...}";
    let Some(raw) = parse_target_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let Some(target) = crate::cli_provider::door::DoorTarget::parse(&raw) else {
        let detail = format!(
            "invalid target - {}",
            crate::cli_provider::door::target_rule()
        );
        book_proxy_deny(state, subject_id, action, AuditReason::InvalidJson, &detail);
        return ProxyResponse::error(ErrorCode::InvalidRequest, detail);
    };
    match write_door_change(subject_id, action, &granted, state, |config, policy| {
        plan(config, policy, &target)
    }) {
        Ok(written) => policy_change_answer("tunnel", outcome, &written),
        Err(resp) => resp,
    }
}

/// `POST /admin/door/token`: sets the check value of a token that `gateway door token` has made, at
/// the open door, through the plan of `gateway door new-token`. It does so only if the door listens
/// on the port that the files name (`cli_door_plans.rs::plan_door_check_value`), read under
/// `gateway.lock`.
///
/// The gates: session, body, check value (BEFORE any lock; the message names the rule and not the
/// value), then [`write_door_change`].
pub(in crate::proxy) fn handle_door_token(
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
    const BODY_SHAPE: &str = "door body must be {\"token_sha256\": ...}";
    let Some(raw) = parse_check_value_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let Some(check) = crate::cli_provider::door::CheckValue::parse(&raw) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            CHECK_RULE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, CHECK_RULE);
    };
    match write_door_change(subject_id, action, &granted, state, |config, policy| {
        crate::cli_provider::door::plan_door_check_value(
            config,
            policy,
            state.admin.bound().door_port(),
            check,
        )
    }) {
        Ok(written) => policy_change_answer("door", "token_renewed", &written),
        Err(resp) => resp,
    }
}

/// The id for what is left behind when the change of the port is written and anchored but not in
/// force.
const DOOR_MOVED: &str = "door_moved";

/// The body of `POST /admin/door/port`: exactly the fields `port` (a whole number without a sign;
/// whether the door can change to it is up to the route) and `token_sha256`, decoded into a
/// `Zeroizing` holder as in [`parse_check_value_body`].
pub(in crate::proxy) fn parse_door_port_body(body: &[u8]) -> Option<(u64, Zeroizing<String>)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DoorPortBody<'a> {
        port: u64,
        #[serde(borrow)]
        token_sha256: &'a serde_json::value::RawValue,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<DoorPortBody<'_>>>(body)
        .ok()?
        .into_inner();
    Some((
        body.port,
        crate::secret_json::secret_text(body.token_sha256)?,
    ))
}

/// `POST /admin/door/port`: changes the open door to the port in the body without a restart, with
/// the check value of a token that `gateway door token --port` has made.
///
/// The gates: session, body, port, check value (BEFORE any lock; the message names the rule and not
/// the value), then [`move_door_port`] with the activation of the program ([`reload_policy`]).
pub(in crate::proxy) fn handle_door_port(
    subject_id: &str,
    action: &'static str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
    active: &ActivePolicy,
) -> ProxyResponse {
    let granted = match authorize_session(subject_id, action, bearer, state) {
        Ok(granted) => granted,
        Err(resp) => return resp,
    };
    const BODY_SHAPE: &str = "door port body must be {\"port\": ..., \"token_sha256\": ...}";
    let Some((raw_port, raw_check)) = parse_door_port_body(body) else {
        return reject_input(state, subject_id, action, BODY_SHAPE);
    };
    let Some(port) = crate::cli_provider::door::MovablePort::parse(raw_port) else {
        return reject_input(
            state,
            subject_id,
            action,
            crate::cli_provider::door::MOVABLE_PORT_RULE,
        );
    };
    let Some(check) = crate::cli_provider::door::CheckValue::parse(&raw_check) else {
        return reject_input(state, subject_id, action, CHECK_RULE);
    };
    match move_door_port(action, &granted, state, active, port, check, reload_policy) {
        Ok(written) => door_port_answer(port.get(), &written),
        Err(resp) => resp,
    }
}

/// The change of the port under `gateway.lock`, held until the listener is handed over.
///
/// The condition: the files are what is in force (`active`) and what is bound; otherwise the
/// activation would put changes of others into force. Then the plan
/// (`cli_door_plans.rs::plan_door_move`), the bind of the new port ([`bind_moved_door`]), writing
/// and anchoring through [`write_policy_change_locked`], and [`activate_door_move`] with
/// `activate`.
pub(in crate::proxy) fn move_door_port(
    action: &'static str,
    granted: &SessionGranted<'_>,
    state: &ProxyState,
    active: &ActivePolicy,
    port: crate::cli_provider::door::MovablePort,
    check: crate::cli_provider::door::CheckValue,
    activate: impl FnOnce(&ProxyState, &str) -> PolicyReloadOutcome,
) -> Result<crate::cli_provider::ChangeWritten, ProxyResponse> {
    const FILES_DIFFER: &str =
        "config.toml or policy.json carry changes that are not active - activate or undo them first";
    let subject_id = granted.subject_id();
    let _op_lock = take_gateway_lock(
        state,
        subject_id,
        action,
        RouteOp::Door,
        &state.admin.state_dir,
    )?;
    let bound = state.admin.bound();
    let (written, listener) = write_policy_change_locked(
        subject_id,
        action,
        RouteOp::Door,
        state,
        |files| {
            let planned = if crate::cli_util::files_differ(
                &active.checked,
                &bound,
                &files.policy,
                &files.config,
            ) {
                Err(crate::cli_provider::door::DoorRejected::Refused(
                    FILES_DIFFER.to_string(),
                ))
            } else {
                crate::cli_provider::door::plan_door_move(&files.config, &files.policy, port, check)
            };
            planned.map_err(|rejected| reject_door(state, subject_id, action, rejected))
        },
        || bind_moved_door(state, subject_id, active, port.get()),
        |planned, target| {
            crate::cli_provider::door::door_move_write(
                &state.admin.state_dir,
                planned,
                target,
                crate::cli_provider::AnchorWriter::session(granted),
                |chain: &mut KeyedChain| chain.merge_and_save(&state.audit_path),
            )
        },
    )?;
    activate_door_move(state, subject_id, &written, listener, activate)?;
    Ok(written)
}

/// Binds the port of a change by the same decision as at the start (`listener.rs::door_bind`),
/// under the policy in force `active` and the subject of the request. Its records go into the chain
/// and are saved with the anchor or at the end of the request. An error becomes an answer in
/// [`bind_refusal`].
fn bind_moved_door(
    state: &ProxyState,
    subject_id: &str,
    active: &ActivePolicy,
    port: std::num::NonZeroU16,
) -> Result<crate::listener::DoorListener, ProxyResponse> {
    let ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let bound = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        crate::listener::door_bind(subject_id, port, &ctx, &mut *audit)
    };
    bound.map_err(|refused| bind_refusal(state, refused))
}

/// The answer when the bind of a change fails: the port is in use, 409 `DoorPortInUse`; the policy
/// denies it, 403 (its record is BIND_DENY); its record cannot be appended, stage 4 of I-3 (the
/// daemon stops) and 503; every other error, 500.
///
/// ⛔ The caller does not hold the mutex of the chain: the stop takes it itself.
pub(in crate::proxy) fn bind_refusal(
    state: &ProxyState,
    refused: crate::listener::ListenerError,
) -> ProxyResponse {
    use crate::listener::ListenerError;
    match refused {
        ListenerError::PortInUse(_) => {
            ProxyResponse::error(ErrorCode::DoorPortInUse, "the port is in use")
        }
        ListenerError::Denied(reason) => ProxyResponse::denied(
            RouteOp::Door.rejected_code(),
            crate::sanitize::sanitize_cli_echo(&format!("bind denied: {reason}")),
        ),
        ListenerError::Audit(cause) => {
            audit_failure_stop(state, "door bind append", &StopCause::Append(cause));
            ProxyResponse::error(ErrorCode::AuditFailure, "cannot append the bind record")
        }
        other => ProxyResponse::error(
            RouteOp::Door.failed_code(),
            crate::sanitize::sanitize_cli_echo(&other.to_string()),
        ),
    }
}

/// Puts the written change into force and hands the listener to the door. `activate` activates what
/// is anchored.
///
/// The listener is handed over only if after that the written policy is in force (by its hash),
/// whether it was activated here or by a reload in between. Otherwise the listener is dropped, the
/// door stays on the old port, and the answer names the written change as left behind.
fn activate_door_move(
    state: &ProxyState,
    subject_id: &str,
    written: &crate::cli_provider::ChangeWritten,
    listener: crate::listener::DoorListener,
    activate: impl FnOnce(&ProxyState, &str) -> PolicyReloadOutcome,
) -> Result<(), ProxyResponse> {
    let not_active = |detail: String| {
        ProxyResponse::error_with_leftovers(
            RouteOp::Door.failed_code(),
            crate::sanitize::sanitize_cli_echo(&detail),
            vec![DOOR_MOVED.to_string()],
        )
    };
    if let PolicyReloadOutcome::Rejected(cause) = activate(state, subject_id) {
        return Err(not_active(format!(
            "the door move is written, not active: {cause}"
        )));
    }
    // A second snapshot, on purpose: it measures what the activation has done and decides nothing
    // under a policy.
    if state.active().checked.checked_policy().hash() != written.policy_hash {
        return Err(not_active(
            "the door move is written, another policy is active".to_string(),
        ));
    }
    state.admin.move_door(listener);
    Ok(())
}

/// The success of the change: the new port, the hash of the policy now in force, and what is left
/// behind.
fn door_port_answer(
    port: std::num::NonZeroU16,
    written: &crate::cli_provider::ChangeWritten,
) -> ProxyResponse {
    ProxyResponse::ok(
        200,
        serde_json::json!({
            "door": "port_changed",
            "door_port": port.get(),
            "policy_hash": written.policy_hash,
            "warnings": written
                .warnings
                .iter()
                .map(crate::cli_provider::ChangeWarning::code)
                .collect::<Vec<_>>(),
        }),
    )
}
