//! The tunnel to a permitted destination (`net.tunnel`): decision, connection, records and pump, at
//! the socket and at the door.
//!
//! A child module of `proxy` (`mod tunnel`), whose private items it sees through `use super::*`;
//! `pub(crate)` is what `proxy` hands on to other modules, `pub(super)` what `proxy` or its cells
//! need.

use super::*;

/// Why a tunnel ended; in the pump the first reason wins.
#[derive(Clone, Copy)]
pub(super) enum TunnelEnd {
    ClientClosed,
    TargetClosed,
    LimitIn,
    LimitOut,
    Runtime,
    KillSwitch,
    Shutdown,
    IoError,
    Idle,
    /// The policy was replaced while the tunnel ran.
    PolicyChanged,
}

/// The `reason_code` of TUNNEL_CLOSE (the fixed list in `POLICY_SPEC` §11 R5).
impl From<TunnelEnd> for AuditReason {
    fn from(end: TunnelEnd) -> Self {
        match end {
            TunnelEnd::ClientClosed => Self::ClientClosed,
            TunnelEnd::TargetClosed => Self::TargetClosed,
            TunnelEnd::LimitIn => Self::LimitBytesIn,
            TunnelEnd::LimitOut => Self::LimitBytesOut,
            TunnelEnd::Runtime => Self::LimitRuntime,
            TunnelEnd::KillSwitch => Self::KillSwitchActive,
            TunnelEnd::Shutdown => Self::GatewayShutdown,
            TunnelEnd::IoError => Self::IoError,
            TunnelEnd::Idle => Self::IdleTimeout,
            TunnelEnd::PolicyChanged => Self::PolicyChanged,
        }
    }
}

/// Whether a tunnel has been idle for too long: only ABOVE the limit; exactly `idle_ms` goes on, as
/// with the limit of the runtime. `saturating_sub`: if the last activity lies after now, the
/// difference is 0 and the tunnel goes on.
pub(super) fn tunnel_idle_exceeded(now_ms: u64, last_activity_ms: u64, idle_ms: u64) -> bool {
    now_ms.saturating_sub(last_activity_ms) > idle_ms
}

/// Writes TUNNEL_OPEN or TUNNEL_CLOSE into a buffer. ⛔ The content of a tunnel NEVER belongs in it
/// (CORE_CHARTA §1): `detail` has only values that the gateway made, and I-44 cleans it besides.
#[expect(
    clippy::too_many_arguments,
    reason = "the buffer and seven fields per tunnel record"
)]
fn append_tunnel_event(
    buffer: &mut RequestBuffer,
    policy_hash: &str,
    subject_id: &str,
    event_kind: EventKind,
    decision: AuditDecision,
    reason_code: AuditReason,
    destination_id: &str,
    detail: &str,
) {
    buffer.push(&AuditEvent {
        event_kind,
        policy_hash,
        subject_id,
        action: "net.tunnel",
        decision,
        reason_code,
        detail,
        resource_ref: destination_id,
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    })
}

/// net.tunnel: opens a tunnel for bytes in both directions to a destination of the allowlist, if
/// the policy permits it. The client chooses the destination (`AllowlistEntry.id`); the policy
/// permits it (`decide`); host, port and pins come from the allowlist, never from the client.
///
/// The steps:
/// 1. Reload the file of the kill switch.
/// 2. `decide`; the permission has the limits and the checked destination.
/// 3. Resolve the address ONCE: the first IP pin, otherwise DNS, from the same source as the
///    egress. Then the gate for addresses that are not public.
/// 4. Connect.
/// 5. TUNNEL_OPEN (allow) into the chain and on disk.
/// 6. The ACK `101 Switching Protocols`; `dispatch_action` has checked the upgrade before.
/// 7. The pump for raw bytes.
/// 8. TUNNEL_CLOSE with bytes, duration and reason.
///
/// Every failure before the ACK gets an ordinary answer (`Handled::Respond`):
/// - A refusal by the policy or the network books TUNNEL_OPEN with the decision deny. After a
///   denial by `decide` the client learns only `PolicyDeny`, with the limit of its connections if
///   that is the reason, or `KillSwitch` (`client_deny_for_reason`, as with `ai.request`); the full
///   reason is in the record. If that record cannot be merged, the answer stays the refusal, and
///   stage 4 of I-3 starts besides.
/// - The two failures of the audit (TUNNEL_OPEN cannot be merged or saved) answer `AuditFailure`
///   WITHOUT a denial in the chain; their trace is stage 4 of I-3.
///
/// After the ACK it is `Handled::TunnelDone`.
///
/// ⛔ LIMITS (declared, `POLICY_SPEC` §11 »TLS-Grenze«): the gateway does not look into the content
/// and pins no certificate, since the client itself encrypts up to the destination. TLS is enforced
/// only by the egress, not by the tunnel.
pub(super) fn handle_tunnel(
    subject_id: &str,
    req: &TunnelRequest,
    stream: &UnixStream,
    state: &ProxyState,
    active: &ActivePolicy,
    caller: &Caller,
) -> Handled {
    serve_tunnel(
        subject_id,
        DestinationId(&req.destination),
        stream,
        state,
        active,
        caller,
    )
}

/// The subject under which the door asks the policy and books.
pub(crate) const DOOR_SUBJECT_ID: &str = "proxy";

/// The tunnel of a tool that has logged in at the door: the core under the subject `proxy`, the
/// answer if it is refused before the ACK, and after that the save, as at the end of every
/// connection of the socket (`handle_connection_with_timeout`).
pub(crate) fn serve_door_tunnel(
    stream: &std::net::TcpStream,
    state: &ProxyState,
    active: &ActivePolicy,
    destination: &str,
    caller: &Caller,
) {
    let handled = serve_tunnel(
        DOOR_SUBJECT_ID,
        DestinationId(destination),
        stream,
        state,
        active,
        caller,
    );
    if let Handled::Respond(ref response) = handled {
        if let Err(e) = send_response(stream, response) {
            e.report(&state.output);
        }
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the contract of persist_audit: a failure has already set off stage 4; no promise depends on it here"
    )]
    let _ = persist_audit(state);
}

/// The only place where a tunnel opens an outgoing TCP socket: it connects with the deadline of the
/// policy and sets `TCP_NODELAY`. The pump passes on the raw bytes of a tool as they come and
/// cannot put them together; Nagle's algorithm would hold back each small segment (a handshake,
/// small records) until the one before it is acknowledged.
///
/// The deadlines of reads and writes are set by `tunnel_pump`, not here. Every error is an `Err`,
/// and the caller books `CONNECT_FAILED`.
pub(super) fn connect_tunnel_target(
    addr: std::net::SocketAddr,
    connect_timeout: Duration,
) -> std::io::Result<std::net::TcpStream> {
    #[expect(
        clippy::disallowed_methods,
        reason = "setting up a tunnel: the deadline and TCP_NODELAY are set here, the read and write timeouts by tunnel_pump"
    )]
    let target = std::net::TcpStream::connect_timeout(&addr, connect_timeout)?;
    target.set_nodelay(true)?;
    Ok(target)
}

/// The id of the destination that a tunnel is to open (`AllowlistEntry.id`). It is a type of its
/// own because a caller could mix up two `&str` next to each other (this and `subject_id`) without
/// noticing.
pub(super) struct DestinationId<'a>(pub(super) &'a str);

/// What a tunnel gets from the type of its client: the ACK after which the connection carries raw
/// bytes, and the time the pump lets it be idle. Both depend on the type and not on an argument of
/// the core, so a client never gets the ACK or the time of another kind.
pub(super) trait TunnelClient: ClientStream {
    /// The pump cuts the tunnel when both directions have been idle for longer.
    const IDLE_TIMEOUT: Duration;

    /// Writes the head after which the connection carries raw bytes; only `ack` creates that
    /// moment.
    fn write_ack(self) -> Result<ack::AckInstant, WireError>;
}

/// A tunnel at the socket: `101 Switching Protocols` after the upgrade.
impl TunnelClient for &UnixStream {
    /// CONNECTION_TIMEOUT (30 s), the same protection against slow clients as for every other
    /// connection. On purpose there is NO field in the config for it.
    const IDLE_TIMEOUT: Duration = CONNECTION_TIMEOUT;

    fn write_ack(mut self) -> Result<ack::AckInstant, WireError> {
        ack::write_tunnel_ack(&mut self)
    }
}

/// A tunnel at the door: `200 Connection established` to `CONNECT`.
impl TunnelClient for &std::net::TcpStream {
    /// 300 s. On purpose there is NO field in the config for it.
    const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

    fn write_ack(mut self) -> Result<ack::AckInstant, WireError> {
        ack::write_door_ack(&mut self)
    }
}

/// The core of [`handle_tunnel`] (socket) and [`serve_door_tunnel`] (door). The type of the client
/// decides the ACK and the idle time ([`TunnelClient`]).
///
/// `caller` is who asks. It decides nothing: every record of the tunnel names it at the end of its
/// detail (`Caller::fields`), so the beginning and the end have the same number.
pub(super) fn serve_tunnel<C: TunnelClient>(
    subject_id: &str,
    destination: DestinationId<'_>,
    stream: C,
    state: &ProxyState,
    active: &ActivePolicy,
    caller: &Caller,
) -> Handled {
    let dest_id = destination.0;
    let who = caller.fields();
    // Reload the file BEFORE the decision, from the same source as for an ai.request.
    reload_kill_switch(state);
    let tunnel_ctx = GatewayCtx::new(active.checked.checked_policy(), &state.kill_switch);
    let mut temp_audit = RequestBuffer::new();
    let Ok(decision) = decide(
        subject_id,
        &TunnelAsk {
            destination_id: dest_id,
        },
        &tunnel_ctx,
        &mut temp_audit,
    );

    // A refusal before the ACK: book TUNNEL_OPEN (deny), merge it, and answer.
    let open_deny = |reason_code: AuditReason,
                     detail: &str,
                     resp: ProxyResponse,
                     mut temp: RequestBuffer|
     -> Handled {
        append_tunnel_event(
            &mut temp,
            active.checked.checked_policy().hash(),
            subject_id,
            EventKind::TunnelOpen,
            AuditDecision::Deny,
            reason_code,
            dest_id,
            &format!("{detail};{who}"),
        );
        if let Err(me) = merge_temp_audit(&state.audit, temp) {
            audit_failure_stop(
                state,
                "tunnel temp-audit merge (deny)",
                &StopCause::Append(me),
            );
        }
        Handled::Respond(resp)
    };

    let grant = match decision {
        Decision::Allow(grant) => grant,
        Decision::Deny(reason) => {
            // The same mapping as for `ai.request`; the full reason is in the record.
            return open_deny(
                AuditReason::from(reason),
                "step:decide",
                client_deny_for_reason(reason, &TUNNEL_DENIAL),
                temp_audit,
            );
        }
    };

    // The limits and the destination come from the permission.
    let limits = &grant.capability().limits;
    let entry = grant.destination();

    // Resolve ONCE, from the same source as the egress (an IP pin first, otherwise DNS), then the
    // same gate for addresses that are not public. The pins have been addresses since the policy
    // was loaded (`policy_schema::CheckedDestination`).
    let addr = match crate::egress::resolve_address(entry) {
        Ok(a) => a,
        Err(_) => {
            // The client gets no detail of the system or of DNS.
            return open_deny(
                AuditReason::ResolveFailed,
                "step:resolve",
                ProxyResponse::error(ErrorCode::ResolveError, "cannot resolve destination"),
                temp_audit,
            );
        }
    };
    if !active.checked.policy().network.allow_non_public_ips
        && !crate::policy_schema::is_public_routable(addr.ip())
    {
        return open_deny(
            AuditReason::NonPublicIp,
            &format!("step:ip_class;ip:{}", addr.ip()),
            ProxyResponse::denied(
                DeniedCode::NonPublicIp,
                "destination resolves to non-public address",
            ),
            temp_audit,
        );
    }

    let connect_ms = active
        .checked
        .policy()
        .network
        .transport
        .as_ref()
        .map(|t| t.connect_timeout_ms)
        .unwrap_or(5000);
    let target = match connect_tunnel_target(addr, Duration::from_millis(connect_ms)) {
        Ok(t) => t,
        Err(_) => {
            return open_deny(
                AuditReason::ConnectFailed,
                &format!("step:connect;ip:{}", addr.ip()),
                ProxyResponse::error(ErrorCode::ConnectError, "cannot reach destination"),
                temp_audit,
            );
        }
    };

    // TUNNEL_OPEN (allow) into the chain AND on disk BEFORE any byte flows.
    let open_detail = format!(
        "host:{};port:{};ip:{};{who}",
        entry.host(),
        entry.port(),
        addr.ip()
    );
    append_tunnel_event(
        &mut temp_audit,
        active.checked.checked_policy().hash(),
        subject_id,
        EventKind::TunnelOpen,
        AuditDecision::Allow,
        AuditReason::None,
        dest_id,
        &open_detail,
    );
    if let Err(me) = merge_temp_audit(&state.audit, temp_audit) {
        audit_failure_stop(
            state,
            "tunnel temp-audit merge (open)",
            &StopCause::Append(me),
        );
        return Handled::Respond(ProxyResponse::error(
            ErrorCode::AuditFailure,
            "audit persistence failure",
        ));
    }
    // The gate before the ACK: what is not on disk gets no ACK, and the answer is the same as when
    // the merge above fails. `persist_audit` has started stage 4 of I-3 itself already (the event
    // and the shutdown flag), so there is NO `audit_failure_stop` here: the event would be booked
    // twice.
    if !persist_audit(state) {
        return Handled::Respond(ProxyResponse::error(
            ErrorCode::AuditFailure,
            "audit persistence failure",
        ));
    }

    // The ACK to the client; after it the connection carries raw bytes.
    let Ok(started) = stream.write_ack() else {
        book_tunnel_close(
            state,
            active,
            subject_id,
            dest_id,
            TunnelEnd::IoError,
            &tunnel_close_detail(TunnelBytes::NONE, ack::AckDuration::NO_ACK, &who),
            "tunnel close merge (ack fail)",
        );
        return Handled::TunnelDone;
    };

    let end = tunnel_pump(
        stream,
        &target,
        limits,
        state,
        started,
        C::IDLE_TIMEOUT,
        active.generation,
    );

    book_tunnel_close(
        state,
        active,
        subject_id,
        dest_id,
        end.reason,
        &tunnel_close_detail(end.bytes, started.duration(), &who),
        "tunnel close merge",
    );
    Handled::TunnelDone
}

/// Books `TUNNEL_CLOSE` through a buffer of its own, since that of TUNNEL_OPEN has been merged
/// already. If the merge fails, stage 4 of I-3 starts: otherwise a tunnel whose end does not get
/// into the chain would end silently.
pub(super) fn book_tunnel_close(
    state: &ProxyState,
    active: &ActivePolicy,
    subject_id: &str,
    dest_id: &str,
    end: TunnelEnd,
    detail: &str,
    context: &str,
) {
    let mut close_audit = RequestBuffer::new();
    append_tunnel_event(
        &mut close_audit,
        active.checked.checked_policy().hash(),
        subject_id,
        EventKind::TunnelClose,
        AuditDecision::None,
        AuditReason::from(end),
        dest_id,
        detail,
    );
    if let Err(me) = merge_temp_audit(&state.audit, close_audit) {
        audit_failure_stop(state, context, &StopCause::Append(me));
    }
}

/// The bytes that a tunnel has passed on.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct TunnelBytes {
    /// From the client to the destination.
    pub(super) bytes_in: u64,
    /// From the destination to the client.
    pub(super) bytes_out: u64,
}

impl TunnelBytes {
    pub(super) const NONE: Self = Self {
        bytes_in: 0,
        bytes_out: 0,
    };
}

/// The end of the pump ([`tunnel_pump`]): the bytes until then and the reason.
pub(super) struct PumpEnd {
    pub(super) bytes: TunnelBytes,
    pub(super) reason: TunnelEnd,
}

/// The detail of a `TUNNEL_CLOSE`: the bytes of each direction, the duration since the ACK, and
/// `who` asked for the tunnel (`Caller::fields`).
pub(super) fn tunnel_close_detail(
    bytes: TunnelBytes,
    duration: ack::AckDuration,
    who: &str,
) -> String {
    format!(
        "bytes_in:{};bytes_out:{};duration_ms:{};{who}",
        bytes.bytes_in,
        bytes.bytes_out,
        duration.ms()
    )
}

/// Pumps bytes in both directions as they are, without interpreting or changing them, until the
/// first reason to stop; returns the bytes of each direction and that reason.
///
/// - From the client to the destination it runs in a scoped thread, the other way in the calling
///   one. Both read with a deadline of [`PUMP_READ_RASTER`] and check in between whether to stop
///   (`POLICY_SPEC` §11 R4).
/// - About once a second it reloads the FILE of the kill switch (`reload_kill_switch`); otherwise a
///   daemon with tunnels only would never see a kill switch switched on through the file. BOTH
///   directions check whether that is due, and the first one does it: if one is stuck in a write,
///   the other still does.
/// - Cutting shuts down BOTH ends in both directions, so a direction stuck in a write comes out at
///   once.
/// - The limits of the bytes cut BEFORE the chunk that would go above them is passed on
///   (fail-closed); a chunk is at most the buffer, 16 KiB.
/// - The limit of the runtime is that of `rate_limiter.rs::runtime_exceeds_limit`: 0 means no
///   limit, and the limit itself is allowed (`POLICY_SPEC` §4.6), as for an ai.request.
/// - `idle_timeout` (from `TunnelClient::IDLE_TIMEOUT`): if BOTH directions have been idle for
///   longer, the tunnel is cut with `IDLE_TIMEOUT`; every byte passed on sets the shared clock
///   back.
pub(super) fn tunnel_pump<C: ClientStream>(
    client: C,
    target: &std::net::TcpStream,
    limits: &crate::policy_schema::ExecLimits,
    state: &ProxyState,
    started: ack::AckInstant,
    idle_timeout: Duration,
    // The generation of the policy under which this tunnel was opened. On purpose only the number:
    // the pump decides nothing anew, it only notices THAT the policy was replaced.
    policy_generation: u64,
) -> PumpEnd {
    tunnel_pump_with_raster(
        client,
        target,
        limits,
        state,
        started,
        idle_timeout,
        policy_generation,
        PUMP_READ_RASTER,
        std::thread::Builder::new(),
    )
}

/// The deadline of a read in the pump: after it at the latest each direction comes back from `read`
/// and checks kill switch, shutdown, policy and idle time.
pub(super) const PUMP_READ_RASTER: Duration = Duration::from_millis(200);

/// The core of [`tunnel_pump`]. The deadline of a read and the builder of the thread are handed in,
/// so that a cell can REALLY cause their errors (std refuses `Some(Duration::ZERO)`); the program
/// hands in [`PUMP_READ_RASTER`] and `std::thread::Builder::new()`.
///
/// Both errors are fail-closed: both ends are closed, no byte flows, the reason is IO_ERROR.
/// - Without the deadline `read` would block, and the kill switch would take effect only with the
///   next byte.
/// - If the thread from the client to the destination does not start, `Scope::spawn` would panic,
///   and that would end the whole process (`abort.rs`).
#[expect(
    clippy::too_many_arguments,
    reason = "a core with its dependencies handed in: with the raster and the thread builder cells reach the error arms"
)]
pub(super) fn tunnel_pump_with_raster<C: ClientStream>(
    client: C,
    target: &std::net::TcpStream,
    limits: &crate::policy_schema::ExecLimits,
    state: &ProxyState,
    started: ack::AckInstant,
    idle_timeout: Duration,
    policy_generation: u64,
    read_raster: Duration,
    spawner: std::thread::Builder,
) -> PumpEnd {
    use std::io::{Read, Write};

    let stop: std::sync::OnceLock<TunnelEnd> = std::sync::OnceLock::new();
    let bytes_in = AtomicU64::new(0);
    let bytes_out = AtomicU64::new(0);
    let max_in = limits.max_payload_bytes;
    let max_out = limits.max_output_bytes;
    // The clock for the idle time, shared by both directions: when the last chunk was passed on, in
    // milliseconds since `started`. An `Instant` is not atomic, this number is.
    let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    let last_activity_ms = AtomicU64::new(0);
    let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // The first reason wins: returns the one that counts, its own or the one set already.
    let set_stop = |end: TunnelEnd| *stop.get_or_init(|| end);
    let cut_both = || {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing down after the reason is decided: an end that is closed already fails without consequence"
        )]
        let _ = client.shutdown(std::net::Shutdown::Both);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing down after the reason is decided: an end that is closed already fails without consequence"
        )]
        let _ = target.shutdown(std::net::Shutdown::Both);
    };

    // The deadlines BEFORE the first byte. An error here is fail-closed and not silent: without a
    // deadline `read` would block, and no reason to stop would take effect before the next byte.
    if client.set_read_timeout(Some(read_raster)).is_err()
        || target.set_read_timeout(Some(read_raster)).is_err()
        || target.set_write_timeout(Some(CONNECTION_TIMEOUT)).is_err()
    {
        cut_both();
        return PumpEnd {
            bytes: TunnelBytes::NONE,
            reason: TunnelEnd::IoError,
        };
    }
    // The pulse that reloads the FILE of the kill switch. BOTH directions check whether it is due,
    // and the FIRST one does it (compare_exchange). So it comes about once a second per tunnel (it
    // takes the mutex of the audit), and a direction stuck in a write does not hold it up.
    let last_ks_pulse_ms = AtomicU64::new(0);
    let try_ks_pulse = || {
        let now = elapsed_ms();
        let last = last_ks_pulse_ms.load(Ordering::SeqCst);
        if now.saturating_sub(last) >= 1000
            && last_ks_pulse_ms
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            reload_kill_switch(state);
        }
    };

    let reason = std::thread::scope(|s| {
        // Direction A, from the client to the destination, in the scoped thread. It ends without a
        // value; the reason is in `stop`. If the thread does not start, the pump ends as without a
        // deadline: both ends closed, no byte, IO_ERROR.
        let direction_a = spawner.spawn_scoped(s, || {
            let mut buf = [0u8; 16384];
            let mut reader = client;
            let mut writer = target;
            loop {
                // Once the reason is set, this direction does not read the client any more.
                if stop.get().is_some() {
                    break;
                }
                // The limit of the runtime (`rate_limiter.rs::runtime_exceeds_limit`): 0 means no
                // limit, and the limit itself is allowed (`POLICY_SPEC` §4.6); ONE source for
                // ai.request and tunnel. A time that does not fit becomes the largest number
                // (fail-closed).
                if runtime_exceeds_limit(
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    limits,
                ) {
                    set_stop(TunnelEnd::Runtime);
                    cut_both();
                    break;
                }
                try_ks_pulse();
                if state.kill_switch.is_active() {
                    set_stop(TunnelEnd::KillSwitch);
                    cut_both();
                    break;
                }
                if state.shutdown.is_triggered() {
                    set_stop(TunnelEnd::Shutdown);
                    cut_both();
                    break;
                }
                // Otherwise a stricter policy would reach only NEW requests, and an open tunnel
                // would go on under the old one as long as it stands. It touches no file: it
                // compares the generation (`POLICY_SPEC` §11 R4).
                if state.active().generation != policy_generation {
                    set_stop(TunnelEnd::PolicyChanged);
                    cut_both();
                    break;
                }
                // The idle time AFTER the reasons above: if both apply at once, the record names
                // the one that says more.
                if tunnel_idle_exceeded(
                    elapsed_ms(),
                    last_activity_ms.load(Ordering::SeqCst),
                    idle_ms,
                ) {
                    set_stop(TunnelEnd::Idle);
                    cut_both();
                    break;
                }
                match read_tick(reader.read(&mut buf)) {
                    ReadTick::Eof => {
                        set_stop(TunnelEnd::ClientClosed);
                        cut_both();
                        break;
                    }
                    ReadTick::Data(n) => {
                        // `tunnel_byte_budget` decides, for both directions.
                        let Some(would_be) =
                            tunnel_byte_budget(bytes_in.load(Ordering::SeqCst), n, max_in)
                        else {
                            set_stop(TunnelEnd::LimitIn);
                            cut_both();
                            break;
                        };
                        #[expect(
                            clippy::indexing_slicing,
                            reason = "n <= buf.len(): the contract of Read::read"
                        )]
                        let piece = &buf[..n];
                        if writer.write_all(piece).is_err() {
                            set_stop(TunnelEnd::IoError);
                            cut_both();
                            break;
                        }
                        bytes_in.store(would_be, Ordering::SeqCst);
                        last_activity_ms.store(elapsed_ms(), Ordering::SeqCst);
                    }
                    ReadTick::Idle => continue,
                    ReadTick::Failed => {
                        set_stop(TunnelEnd::IoError);
                        cut_both();
                        break;
                    }
                }
            }
        });
        if direction_a.is_err() {
            let end = set_stop(TunnelEnd::IoError);
            cut_both();
            return end;
        }
        // Direction B, from the destination to the client, in the calling thread. Its end is the
        // reason of the pump, the one that was set first (`set_stop`).
        {
            let mut buf = [0u8; 16384];
            let mut reader = target;
            let mut writer = client;
            loop {
                if let Some(end) = stop.get() {
                    break *end;
                }
                // The limit of the runtime, as in direction A.
                if runtime_exceeds_limit(
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    limits,
                ) {
                    let end = set_stop(TunnelEnd::Runtime);
                    cut_both();
                    break end;
                }
                try_ks_pulse();
                if state.kill_switch.is_active() {
                    let end = set_stop(TunnelEnd::KillSwitch);
                    cut_both();
                    break end;
                }
                if state.shutdown.is_triggered() {
                    let end = set_stop(TunnelEnd::Shutdown);
                    cut_both();
                    break end;
                }
                // The policy was replaced, as in direction A.
                if state.active().generation != policy_generation {
                    let end = set_stop(TunnelEnd::PolicyChanged);
                    cut_both();
                    break end;
                }
                // The idle time as in direction A, with the same clock: activity in ONE direction
                // keeps both alive.
                if tunnel_idle_exceeded(
                    elapsed_ms(),
                    last_activity_ms.load(Ordering::SeqCst),
                    idle_ms,
                ) {
                    let end = set_stop(TunnelEnd::Idle);
                    cut_both();
                    break end;
                }
                match read_tick(reader.read(&mut buf)) {
                    ReadTick::Eof => {
                        let end = set_stop(TunnelEnd::TargetClosed);
                        cut_both();
                        break end;
                    }
                    ReadTick::Data(n) => {
                        // As in direction A.
                        let Some(would_be) =
                            tunnel_byte_budget(bytes_out.load(Ordering::SeqCst), n, max_out)
                        else {
                            let end = set_stop(TunnelEnd::LimitOut);
                            cut_both();
                            break end;
                        };
                        #[expect(
                            clippy::indexing_slicing,
                            reason = "n <= buf.len(): the contract of Read::read"
                        )]
                        let piece = &buf[..n];
                        if writer.write_all(piece).is_err() {
                            let end = set_stop(TunnelEnd::IoError);
                            cut_both();
                            break end;
                        }
                        bytes_out.store(would_be, Ordering::SeqCst);
                        last_activity_ms.store(elapsed_ms(), Ordering::SeqCst);
                    }
                    ReadTick::Idle => continue,
                    ReadTick::Failed => {
                        let end = set_stop(TunnelEnd::IoError);
                        cut_both();
                        break end;
                    }
                }
            }
        }
    });

    PumpEnd {
        bytes: TunnelBytes {
            bytes_in: bytes_in.load(Ordering::SeqCst),
            bytes_out: bytes_out.load(Ordering::SeqCst),
        },
        reason,
    }
}
