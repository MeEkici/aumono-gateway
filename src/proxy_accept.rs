//! Accepting connections: the places and their limit, the reason of a stop, the rule of accepting
//! for socket and door, the start of each connection, and the drain at the stop.
//!
//! A child module of `proxy` (`mod accept`), whose private items it sees through `use super::*`;
//! `pub(crate)` is what `proxy` hands on to other modules, `pub(super)` what its cells need.

use super::*;

/// The most connections at the same time per entrance, conservative for a local gateway: the socket
/// counts here, the door on its own (`door.rs::serve_door`). Each connection has the thread of its
/// handler, each tunnel one more for its pump; the 65th ends at once after an error (best effort).
pub(super) const MAX_CONNECTIONS: u64 = 64;

/// Counts one connection more, but never above `MAX_CONNECTIONS`: `Some(c)` with the old value, or
/// `None` if the limit is reached; the counter then stays as it is.
///
/// This is the mechanism of I-13 (limit of connections against DoS), a fn of its own so that the
/// cells can test its limit directly.
///
/// **`counter ≤ MAX_CONNECTIONS` holds at every moment, under every interleaving of threads**
/// (I-13). Each round of the loop does one of three things:
/// - `c ≥ MAX`: the filter refuses `c + 1`; `None`, and the counter is unchanged.
/// - `c < MAX` and the exchange succeeds: the counter goes from `c` to `c + 1` in one step, and
///   `c + 1 ≤ MAX` (the filter).
/// - `c < MAX` and the exchange fails: another thread has changed the counter; read it again.
///
/// `compare_exchange` is the strong form, which never fails without a reason (`_weak` may): a
/// failure means that the counter was not `c`. `fetch_add` with a `fetch_sub` that corrects it
/// would lift the counter above the limit for a moment, visible to other threads, and break I-13.
///
/// - ABA does no harm: only the value counts, not whether it went away from `c` and back in
///   between.
/// - `SeqCst` is stronger than this fn alone needs (`AcqRel` would do); that spares the question
///   how the counter relates to other atomics.
/// - The loop ends: an exchange fails only if another thread took or gave back a place meanwhile,
///   so there is at most one round more for each of those. Which thread comes first is not settled.
///
/// In operation only `ConnectionGuard::claim` calls it: place and guard come in one step, for the
/// socket (`admit`) and the door (`door.rs::admit`). ⛔ That is a rule, not the work of a type:
/// outside `proxy` this fn cannot be named, but whoever holds the `Arc<AtomicU64>` could count on
/// it.
///
/// Spec: `INVARIANTS.md` I-13, `§I-13:connection-limit`; the cells are named there.
///
/// ⛔ LIMIT of the proof: `AtomicU64` makes each single operation atomic, not the loop correct. The
/// cells check its boundaries with one thread, where a swap to `fetch_add` goes unnoticed; the one
/// with 80 clients on a real socket meets a race only by chance. No model checker (such as loom or
/// Kani) is used.
// §I-13:connection-limit
pub(super) fn try_increment_connection_counter(counter: &AtomicU64) -> Option<u64> {
    loop {
        let c = counter.load(Ordering::SeqCst);
        let next = c.checked_add(1).filter(|n| *n <= MAX_CONNECTIONS)?;
        match counter.compare_exchange(c, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(c),
            Err(_) => continue, // another thread was faster: again
        }
    }
}

/// The reason of a shutdown: exactly one of the three causes. Its code stands in `GATEWAY_STOPPED`
/// (`MATRIX_RULES`, row "Allow").
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum ShutdownReason {
    /// SIGTERM, SIGINT or SIGQUIT through the self-pipe.
    Signal,
    /// `gateway.shutdown` on a connection with the UID of the daemon.
    WireShutdown,
    /// Stage 4 of I-3: the audit could not be written.
    AuditFailure,
}

/// The `reason_code` of `GATEWAY_STOPPED`.
impl From<ShutdownReason> for AuditReason {
    fn from(reason: ShutdownReason) -> Self {
        match reason {
            ShutdownReason::Signal => Self::Signal,
            ShutdownReason::WireShutdown => Self::WireShutdown,
            ShutdownReason::AuditFailure => Self::AuditFailure,
        }
    }
}

/// The signal to shut down, with its reason: set by the signal monitor, by `gateway.shutdown` and
/// by the stop of stage 4 of I-3. The accept loops of socket and door check it before every accept.
/// The first reason stays, a later one does not change it.
///
/// ⛔ Never set it from a signal handler: setting it can block. For a signal the monitor thread sets
/// it.
pub(crate) struct ShutdownFlag {
    reason: std::sync::OnceLock<ShutdownReason>,
}

impl ShutdownFlag {
    pub(crate) fn new() -> Self {
        Self {
            reason: std::sync::OnceLock::new(),
        }
    }

    /// Sets the shutdown with `reason`; if there is a reason already, that one stays.
    pub(crate) fn trigger(&self, reason: ShutdownReason) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the first trigger wins: setting fails only if there is a reason already"
        )]
        let _ = self.reason.set(reason);
    }

    /// Whether a shutdown was asked for.
    pub(crate) fn is_triggered(&self) -> bool {
        self.reason.get().is_some()
    }

    /// The reason, once one is set.
    pub(super) fn reason(&self) -> Option<ShutdownReason> {
        self.reason.get().copied()
    }
}

pub(crate) use connection_slot::ConnectionGuard;

/// A module of its own for the guard of a place: that makes its field private in the rest of
/// `proxy` too, and only `claim` builds it.
mod connection_slot {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use super::try_increment_connection_counter;

    /// The guard of a taken place: its drop counts down, so no place is lost when a thread ends. A
    /// panic in the program ends the whole process (`abort.rs`); in the test process it unwinds,
    /// and the drop gives the place back there too.
    pub(crate) struct ConnectionGuard(Arc<AtomicU64>);

    impl ConnectionGuard {
        /// Takes a place (`try_increment_connection_counter`) and holds it until the drop; `None`
        /// means that all places are taken. A guard comes only from here, never without a taken
        /// place (its field is private).
        pub(crate) fn claim(counter: &Arc<AtomicU64>) -> Option<Self> {
            try_increment_connection_counter(counter).map(|_| Self(Arc::clone(counter)))
        }
    }

    impl Drop for ConnectionGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

pub(crate) use body_room::{BodyHold, BodyRoom};

/// A module of its own for the memory of the bodies: that makes the fields private in the rest of
/// `proxy` too, and only `claim` builds a hold.
mod body_room {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A body up to this length needs no room: a small request goes through at any time, also while
    /// large ones hold all of it.
    const ALWAYS_FITS: u64 = 1024 * 1024;

    /// So many times its length a body needs at most: while it is read, the old and the new buffer,
    /// and while it is sent, the request that was parsed and the one that goes out.
    const COPIES: u64 = 2;

    /// The memory that all large bodies of the socket may take together (I-12). Without it the
    /// limit of the policy times the number of connections could use up the memory of the computer.
    ///
    /// LIMIT: it counts what the lengths announce, not what the process takes. A request whose name
    /// or key is as long as the message and has an escape in it takes one copy more while it is
    /// parsed. The limit of a container or of a service (`cgroup`) below the memory of the computer
    /// is not known here.
    pub(crate) struct BodyRoom {
        limit: u64,
        taken: AtomicU64,
    }

    impl BodyRoom {
        /// The room of `limit` bytes of memory.
        pub(crate) fn new(limit: u64) -> Self {
            Self {
                limit,
                taken: AtomicU64::new(0),
            }
        }

        /// The room of a computer with `memory` bytes: a quarter of them. If the system does not
        /// name its memory (`None`), only bodies that always fit are read.
        pub(crate) fn of_memory(memory: Option<u64>) -> Self {
            Self::new(memory.unwrap_or(0) / 4)
        }

        /// The longest body that fits if no other one holds any room.
        pub(crate) fn most(&self) -> u64 {
            (self.limit / COPIES).max(ALWAYS_FITS)
        }

        /// The room for a body of `length` bytes, held until the drop; `None` if there is not
        /// enough left, and then nothing is taken.
        pub(crate) fn claim(&self, length: u64) -> Option<BodyHold<'_>> {
            let bytes = if length <= ALWAYS_FITS {
                0
            } else {
                length.checked_mul(COPIES)?
            };
            self.taken
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                    taken.checked_add(bytes).filter(|sum| *sum <= self.limit)
                })
                .ok()?;
            Some(BodyHold { room: self, bytes })
        }
    }

    /// The room that a body holds: its drop gives it back, on every way out.
    pub(crate) struct BodyHold<'r> {
        room: &'r BodyRoom,
        bytes: u64,
    }

    impl Drop for BodyHold<'_> {
        fn drop(&mut self) {
            self.room.taken.fetch_sub(self.bytes, Ordering::SeqCst);
        }
    }
}

/// The physical memory of this computer in bytes; `None` if the system does not name it.
pub(super) fn memory_of_this_computer() -> Option<u64> {
    system_value(libc::_SC_PHYS_PAGES)?.checked_mul(system_value(libc::_SC_PAGESIZE)?)
}

/// The value `name` of the system (`sysconf`); `None` if it has none.
pub(super) fn system_value(name: libc::c_int) -> Option<u64> {
    #[expect(unsafe_code, reason = "std has no way to read the memory (sysconf)")]
    // SAFETY: sysconf reads a configuration value; no pointer, no state.
    let value = unsafe { libc::sysconf(name) };
    u64::try_from(value).ok()
}

/// Answers a connection without a place with `ConnectionLimitReached`, best effort and WITHOUT
/// blocking: the caller is the accept thread, and a call on a socket that waits would hold up the
/// accepting and the check of the shutdown flag.
///
/// The short answer fits into the empty send buffer of a fresh connection. If the buffer is full,
/// there is an error AT ONCE (`WouldBlock`), and the caller closes the connection without an answer
/// (its drop). There is no write deadline: on a stream that does not block it would do nothing.
pub(crate) fn send_limit_reject<C: ClientStream>(mut stream: C) -> Result<(), WireError> {
    let error = ProxyResponse::error(
        ErrorCode::ConnectionLimitReached,
        format!("max {MAX_CONNECTIONS} concurrent connections"),
    );
    stream.set_nonblocking(true)?;
    write_response(&mut stream, error.http_status(), &error.to_bytes(), &[])
}

/// How often an accept loop without a waiting connection checks whether it is to end.
pub(super) const ACCEPT_POLL: Duration = Duration::from_millis(200);

/// Why a try to accept gave no connection ([`accept_or_wait`]).
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum NoConnection {
    /// None was waiting, and the try has waited for one.
    Waited,
    /// The accept or the waiting failed, so nothing has waited.
    Failed,
}

/// One try of an accept loop: the connection that `accept` gives. If none is waiting, `wait` waits
/// for one, at most `ACCEPT_POLL`.
///
/// ⛔ A connection that comes while it waits is NOT accepted here but at the next try: the loop asks
/// before every accept whether it is to end, and in between that can have changed.
pub(crate) fn accept_or_wait<S>(
    accept: impl FnOnce() -> std::io::Result<S>,
    wait: impl FnOnce(Duration) -> std::io::Result<()>,
) -> Result<S, NoConnection> {
    match accept() {
        Ok(stream) => Ok(stream),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => match wait(ACCEPT_POLL) {
            Ok(()) => Err(NoConnection::Waited),
            Err(_) => Err(NoConnection::Failed),
        },
        Err(_) => Err(NoConnection::Failed),
    }
}

/// The rule of accepting for socket and door: it accepts until `stopped` gives a value, hands every
/// connection to `admit` and returns that value. `stopped` is asked before every accept.
///
/// `accept` is a try of [`accept_or_wait`]; it must not block longer than `ACCEPT_POLL`, or the loop
/// would not come back to `stopped`. After [`NoConnection::Waited`] the next try follows at once.
///
/// ⛔ After [`NoConnection::Failed`] the loop itself waits `ACCEPT_POLL`: with an error that lasts,
/// such as no free descriptor while a connection waits, it would otherwise spin. No error ends the
/// accepting, not even one that the other side causes. There is no line about it, since one per
/// error would be a way to flood the output.
pub(crate) fn accept_until<S, R>(
    stopped: impl Fn() -> Option<R>,
    mut accept: impl FnMut() -> Result<S, NoConnection>,
    mut admit: impl FnMut(S),
) -> R {
    loop {
        if let Some(end) = stopped() {
            return end;
        }
        match accept() {
            Ok(stream) => admit(stream),
            Err(NoConnection::Waited) => {}
            Err(NoConnection::Failed) => std::thread::sleep(ACCEPT_POLL),
        }
    }
}

/// The accept loop of the socket: it accepts by the rule of [`accept_until`] until the shutdown
/// flag has a reason, and then drains the connections (`DRAIN_TIMEOUT`).
///
/// Returns the reason at which the accepting ended, and how the drain ended. ⛔ After that the
/// caller MUST book `GATEWAY_STOPPED`, whatever the value.
///
/// SECURITY:
/// - The limit of connections (I-13) keeps threads from being used up (DoS).
/// - Connections beyond it get an error (best effort, [`send_limit_reject`]) and are closed; none
///   hangs.
/// - The listener does not block (`listener.rs::bind_unix`): without a waiting client the loop
///   waits for one, at most `ACCEPT_POLL`, and then checks the shutdown flag. No signal has to
///   interrupt it.
/// - Each thread gives its place back through its guard ([`ConnectionGuard`]).
/// - Large bodies share one room of memory ([`BodyRoom`]); a body without room is not read.
pub(crate) fn accept_loop(
    listener: crate::listener::BoundListener,
    state: Arc<ProxyState>,
    shutdown: Arc<ShutdownFlag>,
) -> (ShutdownReason, DrainEnd) {
    let room = Arc::new(BodyRoom::of_memory(memory_of_this_computer()));
    accept_loop_with_counter(listener, state, shutdown, Arc::new(AtomicU64::new(0)), room)
}

/// The core of [`accept_loop`]; the counter of connections and the room of the bodies are handed
/// in, so a cell can set the counter to the limit and test the refusal without 64 real connections
/// and without timing.
pub(super) fn accept_loop_with_counter(
    listener: crate::listener::BoundListener,
    state: Arc<ProxyState>,
    shutdown: Arc<ShutdownFlag>,
    active_connections: Arc<AtomicU64>,
    room: Arc<BodyRoom>,
) -> (ShutdownReason, DrainEnd) {
    let reason = accept_until(
        || shutdown.reason(),
        || accept_or_wait(|| listener.accept(), |limit| listener.wait(limit)),
        |stream| admit(stream, &state, &active_connections, &room, spawn_connection),
    );
    // The graceful shutdown waits until every open connection has ended. AFTER accept_loop
    // `cli_boot_run.rs::boot_rt2_serve` books GATEWAY_STOPPED; that is always reached.
    (
        reason,
        drain_connections(&active_connections, DRAIN_TIMEOUT, &state.output),
    )
}

/// Serves one accepted connection of the socket.
/// - With a place (`ConnectionGuard::claim`, BEFORE the start): a thread of its own for the
///   handler, which holds the place until it ends.
/// - Without a place: `503`, without a record and without a line. A record per refused connection
///   would take the mutex of the chain while accepting, and under load the queue of the kernel
///   would fill up.
///
/// `spawn` starts the thread (in the program [`spawn_connection`]). If the start fails, the work is
/// dropped with place and stream before it ran, so the connection closes without an answer, and
/// `THREAD_SPAWN_FAILED` is booked, with the id `unknown`: the UID has not been read yet.
pub(super) fn admit(
    stream: UnixStream,
    state: &Arc<ProxyState>,
    active: &Arc<AtomicU64>,
    room: &Arc<BodyRoom>,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) {
    let Some(guard) = ConnectionGuard::claim(active) else {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a rejection for lack of a place gets no record and no line; otherwise it would take the mutex of the chain while accepting"
        )]
        let _ = send_limit_reject(&stream);
        return;
    };
    let handler_state = Arc::clone(state);
    let room = Arc::clone(room);
    let work: Box<dyn FnOnce() + Send> = Box::new(move || {
        let _guard = guard;
        handle_connection(stream, handler_state, &room);
    });
    if spawn(work).is_err() {
        audit_proxy_deny(
            state,
            "unknown",
            AuditReason::ThreadSpawnFailed,
            "cannot create connection thread",
        );
    }
}

/// The start of a connection in the program, for socket and door: a detached thread of its own. If
/// it fails, the work is dropped before it ran (`std::thread::Builder::spawn`).
pub(crate) fn spawn_connection(work: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// How the drain of the connections ended ([`drain_connections`]).
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum DrainEnd {
    /// Every connection ended by itself.
    Graceful,
    /// The deadline passed, or the thread of the accept loop ended in a panic.
    Forced,
}

impl DrainEnd {
    /// The end of two accept loops together: graceful only if both are.
    pub(crate) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Graceful, Self::Graceful) => Self::Graceful,
            (Self::Forced, _) | (_, Self::Forced) => Self::Forced,
        }
    }
}

/// Waits until every open connection has ended or `timeout` has passed; the message about a forced
/// end goes to `output`. Threads that hang must not keep the daemon from stopping. It looks every
/// 100 ms, a compromise between a quick reaction and little load.
pub(crate) fn drain_connections(
    active: &AtomicU64,
    timeout: Duration,
    output: &crate::report::Sink,
) -> DrainEnd {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "timeout is DRAIN_TIMEOUT (30 s) of both accept loops"
    )]
    let deadline = std::time::Instant::now() + timeout;
    while active.load(Ordering::SeqCst) > 0 {
        if std::time::Instant::now() >= deadline {
            // Threads that hang keep the shutdown from being a graceful one. There is no exit here:
            // the caller (the accept loop of socket or door) returns,
            // `cli_boot_run.rs::boot_rt2_serve` books GATEWAY_STOPPED, and then `main` ends the
            // process and with it these threads.
            output.diag(format_args!(
                "error: {} connections still active after {}s shutdown timeout — forcing exit",
                active.load(Ordering::SeqCst),
                timeout.as_secs(),
            ));
            return DrainEnd::Forced;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    DrainEnd::Graceful
}
