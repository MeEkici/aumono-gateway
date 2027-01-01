//! The session of the administration: the gate before every route that asks for one, the proof that
//! the body of the unlocking has been dropped, and the lease, which ends with its connection.
//!
//! A child module of `proxy` (`mod session`), whose private items it sees through `use super::*`;
//! `pub(super)` is what `proxy`, its other children or its cells need, in the inner modules
//! `pub(in crate::proxy)`.

use super::*;

/// The session gate of the routes of the administration, and its proof. It is a module of its own,
/// so outside the test build [`session_gate::SessionGranted`] comes only from
/// [`session_gate::authorize_session`].
mod session_gate {
    use super::{
        book_proxy_deny, AuditReason, Caller, DeniedCode, ProxyResponse, ProxyState, SessionSlot,
        SessionToken,
    };

    /// What a request shows at the gate, and who shows it: a refusal there has no session whose
    /// record names the program, so its own record does.
    #[derive(Clone, Copy)]
    pub(in crate::proxy) struct Bearer<'a> {
        /// The token, if the request has one.
        pub(in crate::proxy) token: Option<&'a SessionToken>,
        /// Asked only for a record, since it looks at processes and takes the number of a
        /// connection.
        pub(in crate::proxy) who: &'a dyn Fn() -> Caller,
    }

    /// The proof of a checked session, for the subject of the request.
    pub(crate) struct SessionGranted<'s> {
        subject_id: &'s str,
    }

    impl<'s> SessionGranted<'s> {
        /// The subject of the checked request.
        pub(crate) fn subject_id(&self) -> &'s str {
            self.subject_id
        }

        /// The proof without the gate, only for cells of the writing core.
        #[cfg(test)]
        pub(crate) fn for_test(subject_id: &'s str) -> Self {
            Self { subject_id }
        }
    }

    /// The session gate: there is a lease, the request has a bearer, and the tokens are equal,
    /// compared in constant time (`SessionToken::ct_eq`, the only comparison that the type allows).
    /// The UID is checked by the gate of the route before it, not here.
    ///
    /// If one condition is missing: `SESSION_REQUIRED` (a record with `action` and the program that
    /// asked) and `denied` 403 `SessionRequired`. The client does NOT learn which condition was
    /// missing, so it learns nothing about the lease. `Ok` is the proof of the session.
    pub(in crate::proxy) fn authorize_session<'s>(
        subject_id: &'s str,
        action: &str,
        bearer: Bearer<'_>,
        state: &ProxyState,
    ) -> Result<SessionGranted<'s>, ProxyResponse> {
        const REQUIRED: &str = "a valid session lease is required";
        let accepted = holds(
            &state
                .admin
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            bearer.token,
        );
        if accepted {
            return Ok(SessionGranted { subject_id });
        }
        let detail = (bearer.who)().behind(REQUIRED);
        let reason = AuditReason::SessionRequired;
        book_proxy_deny(state, subject_id, action, reason, &detail);
        Err(ProxyResponse::denied(DeniedCode::SessionRequired, REQUIRED))
    }

    /// The rule of the gate: there is a lease, there is a bearer, and the tokens are equal,
    /// compared in constant time.
    fn holds(slot: &SessionSlot, bearer: Option<&SessionToken>) -> bool {
        match (slot.lease.as_ref(), bearer) {
            (Some(lease), Some(token)) => lease.token.ct_eq(token),
            _ => false,
        }
    }

    /// Runs `commit` under the lock of the session, if the session with `bearer` still holds by the
    /// rule of [`holds`]: meanwhile no session begins and none ends. `commit` may replace the root
    /// file that the unlocking opens.
    ///
    /// `None`: the session does not hold any more, and `commit` did not run. The proof `_granted`
    /// ties the call to the gate at the entrance.
    pub(in crate::proxy) fn with_held_session<R>(
        _granted: &SessionGranted<'_>,
        bearer: Bearer<'_>,
        state: &ProxyState,
        commit: impl FnOnce(&mut crate::key_root::RootFile) -> R,
    ) -> Option<R> {
        let mut slot = state
            .admin
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        holds(&slot, bearer.token).then(|| commit(&mut slot.key_root))
    }
}
pub(crate) use session_gate::SessionGranted;
pub(super) use session_gate::{authorize_session, with_held_session, Bearer};

/// Holds the ONE lease and clears it in its drop. A panic between setting and clearing leaves no
/// session open either: in the test process it unwinds, in the program it ends the process
/// (`abort.rs`).
///
/// There is exactly ONE holder: a second opening fails at the taken place (409) before it would
/// have a guard. So clearing it does not compare the token; that branch would never be false.
pub(super) struct LeaseGuard<'a> {
    pub(super) state: &'a ProxyState,
}

impl Drop for LeaseGuard<'_> {
    fn drop(&mut self) {
        self.state
            .admin
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lease = None;
    }
}

/// A module of its own for the proof about the body of the unlocking: that makes its field private
/// in the rest of `proxy` too, and only `release` builds it.
pub(super) mod unlock_body {
    use zeroize::Zeroizing;

    /// The proof that the body of the unlocking has been dropped: only [`release`] makes it, and
    /// the lease asks for it, so the passphrase in the body never lives on into the session (I-8).
    pub(in crate::proxy) struct Released(());

    /// Drops the body, which zeroes it (`Zeroizing`), and returns the proof of that.
    pub(in crate::proxy) fn release(body: Zeroizing<Vec<u8>>) -> Released {
        drop(body);
        Released(())
    }
}

/// Opens the lease and holds it, in this order:
/// 1. The token, 256 bits from `admin.random`. Without randomness: 500 `InternalError`, no lease,
///    no record.
/// 2. The hull of the passphrase that the check opened in `judged` must still be the one in force.
///    Otherwise a change of the passphrase came in between, and the answer is that to a wrong
///    passphrase. This is checked BEFORE the lease, so the answer says nothing about the lease.
/// 3. There is no second lease: 409, the first one wins.
/// 4. The record `SESSION_UNLOCKED`, saved BEFORE the `101` (I-3). If the save fails, the daemon
///    stops and the lease is not opened.
/// 5. `101` with the token. Its hex text is dropped right after the head (I-8); the body of the
///    unlocking was dropped before that (`unlock_body::Released`).
/// 6. The loop of the lease, until its connection ends or the daemon stops.
/// 7. The lease is cleared, and then the record `SESSION_LOCKED` names the reason.
///
/// Each of these records names the program by `caller`; the client never gets that.
pub(super) fn serve_session_lease(
    subject_id: &str,
    action: &str,
    stream: &UnixStream,
    state: &ProxyState,
    caller: &Caller,
    judged: &crate::key_root::RootFile,
    _body_released: unlock_body::Released,
) -> Handled {
    let token = match SessionToken::generate(state.admin.random) {
        Ok(token) => token,
        Err(e) => {
            state.output.diag(format_args!(
                "error: session unlock: random source: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            return Handled::Respond(ProxyResponse::error(
                ErrorCode::InternalError,
                "random source failed",
            ));
        }
    };
    let token_hex = token.to_hex();
    let guard = {
        let mut slot = state
            .admin
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !slot.key_root.same_passphrase_hull(judged) {
            drop(slot);
            let refused = secret_routes::reject_passphrase(state, subject_id, action, Some(caller));
            return Handled::Respond(refused);
        }
        if slot.lease.is_some() {
            // Two unlockings at the same moment: the first one wins.
            drop(slot);
            const ACTIVE: &str = "a session is already unlocked";
            let detail = caller.behind(ACTIVE);
            book_proxy_deny(
                state,
                subject_id,
                action,
                AuditReason::SessionActive,
                &detail,
            );
            return Handled::Respond(ProxyResponse::error(ErrorCode::SessionActive, ACTIVE));
        }
        slot.lease = Some(SessionLease { token });
        LeaseGuard { state }
    };
    // The decision on disk, THEN the effect (I-3): first the record, then the `101`. If the save
    // fails, the daemon stops (stage 4 of I-3) and the lease is not opened.
    let who = caller.fields();
    book_session_event(state, subject_id, EventKind::SessionUnlocked, &who);
    if !persist_audit(state) {
        drop(guard);
        return Handled::Respond(ProxyResponse::error(
            ErrorCode::AuditFailure,
            PERSIST_FAILED_SENTENCE,
        ));
    }
    let head_written = write_upgrade_head(
        &mut &*stream,
        UpgradeKind::Session,
        &[("Gateway-Session-Token", &token_hex)],
    )
    .is_ok();
    drop(token_hex);
    let reason = if head_written {
        run_session_lease(stream, state)
    } else {
        "error"
    };
    // The lease is cleared BEFORE the record `SESSION_LOCKED`: whoever sees the record finds the
    // session closed already.
    drop(guard);
    book_session_event(
        state,
        subject_id,
        EventKind::SessionLocked,
        &format!("reason:{reason};{who}"),
    );
    Handled::SessionDone
}

/// The loop of the lease, which returns the reason of its end. It reads with a deadline of 1 s; a
/// tick without data ([`read_tick`]) is no end.
/// - The shutdown is checked at the HEAD of the loop, before every read. So a client that sends
///   bytes all the time does not hold the lease beyond the stop, and the drain does not wait for
///   the lease.
/// - The end of the stream ends the lease (`eof`), and so does every other error of a read
///   (`error`).
/// - Bytes that come in are thrown away: nothing is sent over the lease.
///
/// If the deadline cannot be set, the lease goes on reading with the one the stream already had, at
/// most that of the handler (`handle_connection_with_timeout`), and sees the stop after it at the
/// latest. On something that is not a socket the next read fails too (`error`).
fn run_session_lease(stream: &UnixStream, state: &ProxyState) -> &'static str {
    use std::io::Read as _;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "if setting fails, the deadline of the stream still applies (at most the one of the handler); on something that is not a socket the next read fails too"
    )]
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let mut sink = [0u8; 64];
    loop {
        if state.shutdown.is_triggered() {
            return "shutdown";
        }
        match read_tick((&*stream).read(&mut sink)) {
            ReadTick::Eof => return "eof",
            ReadTick::Data(_) | ReadTick::Idle => {}
            ReadTick::Failed => return "error",
        }
    }
}

/// Books `SESSION_UNLOCKED` and `SESSION_LOCKED`. They only inform: `decision` and `reason_code`
/// are empty, the reason is in `detail`, and the normal cap holds. If appending fails: stage 4 of
/// I-3.
fn book_session_event(state: &ProxyState, subject_id: &str, event_kind: EventKind, detail: &str) {
    let active = state.active();
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let append_err = audit
        .append(&AuditEvent {
            event_kind,
            policy_hash: active.checked.checked_policy().hash(),
            subject_id,
            action: "session",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .err();
    drop(audit);
    if let Some(e) = append_err {
        audit_failure_stop(state, "session event append", &StopCause::Append(e));
    }
}
