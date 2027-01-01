// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// The door: the entry for finished tools that speak to an HTTP proxy.
//
// It takes exactly one method, `CONNECT`. The loop shared with the socket reads the head
// (`wire.rs::read_head`: the limit `MAX_HEAD_BYTES`, one deadline); it is checked here. No way
// leads to the routes of the socket: their head parser is private in `wire.rs`, and their reader
// takes only the Unix socket.
//
// The door accepts in a thread of its own (`DoorRun`) with its own counter of places
// (`serve_door`), and each connection runs in its own thread. In the simple mode it checks the
// account of the other side in the tables of the kernel before the head (`DoorAccounts`). Once the
// credential is checked, it looks up which program is at the other end, for the audit log alone
// (`caller.rs`).
//
// Nothing here writes directly: every line goes through `state.output`, the output of the daemon
// (`report.rs`), and `clippy.toml` forbids the macros of the direct way.
#![deny(clippy::disallowed_macros)]

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::num::NonZeroU16;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::caller::{Caller, PeerSocket};
use crate::listener::{DoorListener, SocketHardening, DOOR_IP};
use crate::policy_schema::{door_allowlist_id, door_target, DoorAccess};
use crate::proxy::{
    accept_or_wait, accept_until, drain_connections, send_limit_reject, serve_door_tunnel,
    spawn_connection, wire_rejection, ConnectionGuard, DrainEnd, ProxyState, CONNECTION_TIMEOUT,
    DRAIN_TIMEOUT,
};
use crate::proxy_schema::{DeniedCode, ErrorCode, ProxyResponse};
use crate::wire::{
    parse_http_head, read_head, with_method, write_response, HeadOutcome, WireError, MAX_HEADERS,
};

/// The checked head of a `CONNECT` request. `target` is the target as it was sent, unchecked.
/// `credential` is the check value of the credential at the port the door accepted it on, if the
/// credential has the form `Basic`, a space and a rest.
#[cfg_attr(test, derive(Debug))]
struct DoorHead {
    target: String,
    credential: Option<PresentedCredential>,
}

use presented::PresentedCredential;

/// A module of its own for the presented credential, so its field is private in the rest of `door`
/// too: only `of` builds it, and only `matches` compares it.
mod presented {
    use std::num::NonZeroU16;

    /// The check value of a credential, so of the rest after `Basic` and a space, at the port of
    /// the door: 64 hex characters in lower case (`policy_schema.rs::door_check_value`). So the
    /// head never carries the credential itself.
    ///
    /// It has no `PartialEq`: only [`PresentedCredential::matches`] compares it, in constant time.
    #[cfg_attr(test, derive(Debug))]
    pub(super) struct PresentedCredential(String);

    impl PresentedCredential {
        /// The check value for the rest `rest` at the door on `port`.
        pub(super) fn of(port: NonZeroU16, rest: &[u8]) -> Self {
            Self(crate::policy_schema::door_check_value(port, rest))
        }

        /// Whether it is the check value `expected` (64 hex characters in lower case), compared in
        /// constant time (`audit::ct_eq`).
        pub(super) fn matches(&self, expected: &str) -> bool {
            crate::audit::ct_eq(self.0.as_bytes(), expected.as_bytes())
        }
    }
}

/// Parses the head of a request at the door on `port`, in this order:
/// 1. The syntax and at most `MAX_HEADERS` headers, with httparse as for the socket. It takes only
///    HTTP/1.0 and HTTP/1.1.
/// 2. The method: exactly `CONNECT`, in this spelling (RFC 9110 §9.1).
/// 3. No `Content-Length` and no `Transfer-Encoding`, as `CONNECT` has no content
///    (RFC 9110 §9.3.6).
/// 4. The credential ([`presented_credential`]).
///
/// `Host` is not required: the target is in the request line.
fn parse_door_head(buf: &[u8], port: NonZeroU16) -> Result<HeadOutcome<DoorHead>, WireError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let Some((req, consumed)) = parse_http_head(buf, &mut headers)? else {
        return Ok(HeadOutcome::Partial);
    };
    // In a complete head httparse always gives the method and the target, so `unwrap_or("")` stands
    // for a case that does not occur.
    with_method(req.method.unwrap_or(""), "CONNECT", ())?;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WireError::TransferEncodingRejected);
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            return Err(WireError::HeadInvalid("body not allowed"));
        }
    }
    let credential = presented_credential(req.headers, port)?;
    let target = req.path.unwrap_or("").to_owned();
    Ok(HeadOutcome::Complete {
        head: DoorHead { target, credential },
        consumed,
    })
}

/// The credential in `Proxy-Authorization`. A second such header is a bad request: nothing guesses
/// which one counts. Without the header there is no credential, and neither when its value does not
/// begin with `Basic` (in any spelling, RFC 9110 §11.1) and a space.
///
/// The rest is hashed as it came, with `port` in front (`policy_schema.rs::door_check_value`): a
/// second space belongs to it and changes the value. White space at the end is gone already, cut
/// off by httparse.
fn presented_credential(
    headers: &[httparse::Header<'_>],
    port: NonZeroU16,
) -> Result<Option<PresentedCredential>, WireError> {
    let mut value = None;
    for h in headers {
        if h.name.eq_ignore_ascii_case("proxy-authorization") {
            if value.is_some() {
                return Err(WireError::HeadInvalid("proxy-authorization"));
            }
            value = Some(h.value);
        }
    }
    let Some((scheme, rest)) = value.and_then(|v| v.split_at_checked(6)) else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return Ok(None);
    }
    Ok(Some(PresentedCredential::of(port, rest)))
}

/// Whether the door admits this credential: only with a check value in the policy AND a credential
/// that matches it. The check value is put into lower case first, as the policy takes both
/// spellings (`policy_schema.rs::is_sha256_hex`).
fn door_admits(credential: Option<&PresentedCredential>, door: Option<&DoorAccess>) -> bool {
    let (Some(credential), Some(door)) = (credential, door) else {
        return false;
    };
    credential.matches(&door.token_sha256.to_ascii_lowercase())
}

/// The id of the target of a request, in the form of a target at the door
/// (`policy_schema.rs::door_target`); the id has the host in lower case
/// (`policy_schema.rs::door_allowlist_id`). Every other form is `HeadInvalid("target")`.
fn door_target_id(target: &str) -> Result<String, WireError> {
    let (host, port) = door_target(target).ok_or(WireError::HeadInvalid("target"))?;
    Ok(door_allowlist_id(&host, port.get()))
}

/// Whom the door admits by the account of the other side.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum DoorAccounts {
    /// Only the account with this uid, that of the gateway: in the simple mode the gateway and the
    /// AI run under one account.
    Only(u32),
    /// Every account, so only the credential decides: in the hardened mode the AI has an account of
    /// its own.
    Any,
}

impl DoorAccounts {
    /// The rule for the mode of the socket; `uid` is the account of the gateway.
    pub(crate) fn of(hardening: SocketHardening, uid: u32) -> Self {
        match hardening {
            SocketHardening::Simple => Self::Only(uid),
            SocketHardening::Hardened { .. } => Self::Any,
        }
    }

    /// The verdict on the connection from `peer` to the door `door` by the tables `tables` (in the
    /// program [`KERNEL_TABLES`]); `Any` reads none.
    fn verdict(self, peer: SocketAddr, door: SocketAddr, tables: &[&str]) -> AccountVerdict {
        match self {
            Self::Only(uid) => kernel_verdict(tables, peer, door, uid),
            Self::Any => AccountVerdict::Admitted,
        }
    }
}

/// What the door does by the account of the other side.
#[cfg_attr(test, derive(Debug, PartialEq))]
enum AccountVerdict {
    /// Go on to the request.
    Admitted,
    /// Another account than that of the gateway.
    Foreign,
    /// The account cannot be read.
    Unknown,
}

impl AccountVerdict {
    /// The answer that rejects: `403` for another account, `500` for one that cannot be read.
    /// `None`: go on.
    fn rejection(&self) -> Option<ProxyResponse> {
        match self {
            Self::Admitted => None,
            Self::Foreign => Some(ProxyResponse::denied(
                DeniedCode::ForeignAccount,
                "the door admits only the account of the gateway",
            )),
            Self::Unknown => Some(ProxyResponse::error(
                ErrorCode::PeerIdentityError,
                "peer identity unavailable",
            )),
        }
    }
}

/// The tables of the kernel with the TCP sockets in the network of this process (proc(5)): IPv4,
/// then IPv6. A program with an IPv6 socket reaches the door over `::ffff:127.0.0.1` and is only in
/// the second.
const KERNEL_TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

/// What a line, a table or all tables say about the account of the other side.
#[cfg_attr(test, derive(Debug, PartialEq))]
enum Says {
    /// No line of this connection.
    Nothing,
    /// The account of the gateway.
    Own,
    /// Another account.
    Foreign,
    /// It cannot be read.
    Unknown,
}

/// Goes through `says` in order until one names another account or cannot be read: that one counts,
/// and the rest is not read. Otherwise the result is the account of the gateway, if one named it,
/// or nothing.
fn fold_says(says: impl Iterator<Item = Says>) -> Says {
    let mut own = false;
    for next in says {
        match next {
            Says::Nothing => {}
            Says::Own => own = true,
            stop @ (Says::Foreign | Says::Unknown) => return stop,
        }
    }
    if own {
        Says::Own
    } else {
        Says::Nothing
    }
}

/// The verdict of the tables `tables` on the connection from `peer` to `door` for the account
/// `uid`. It is admitted only if a line names it with this account and none with another.
///
/// A table that does not exist has no line (without IPv6 the second is missing); any other error at
/// opening makes the account unreadable.
///
/// The tables are read line by line, so the memory grows with the longest line, which the kernel
/// writes in a fixed width, and never with the table.
fn kernel_verdict(tables: &[&str], peer: SocketAddr, door: SocketAddr, uid: u32) -> AccountVerdict {
    let says = fold_says(tables.iter().map(|path| match File::open(path) {
        Ok(table) => table_says(BufReader::new(table).lines(), peer, door, uid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Says::Nothing,
        Err(_) => Says::Unknown,
    }));
    match says {
        Says::Own => AccountVerdict::Admitted,
        Says::Foreign => AccountVerdict::Foreign,
        Says::Nothing | Says::Unknown => AccountVerdict::Unknown,
    }
}

/// The header lines of the tables of the kernel, field by field (proc(5)). IPv4 calls the remote
/// address `rem_address`, IPv6 `remote_address`. Only under one of these are the addresses and the
/// account in the fields that [`line_says`] reads.
const KERNEL_HEADERS: [[&str; 12]; 2] = [
    [
        "sl",
        "local_address",
        "rem_address",
        "st",
        "tx_queue",
        "rx_queue",
        "tr",
        "tm->when",
        "retrnsmt",
        "uid",
        "timeout",
        "inode",
    ],
    [
        "sl",
        "local_address",
        "remote_address",
        "st",
        "tx_queue",
        "rx_queue",
        "tr",
        "tm->when",
        "retrnsmt",
        "uid",
        "timeout",
        "inode",
    ],
];

/// What the lines `lines` of a table say about the connection from `peer` to `door` for the account
/// `uid`: first the header line in one of the forms of [`KERNEL_HEADERS`], then one line for each
/// socket.
///
/// An error at reading or another first line makes it unreadable: under another header nothing says
/// in which field the account is.
fn table_says(
    mut lines: impl Iterator<Item = std::io::Result<String>>,
    peer: SocketAddr,
    door: SocketAddr,
    uid: u32,
) -> Says {
    let Some(Ok(header)) = lines.next() else {
        return Says::Unknown;
    };
    if !is_kernel_header(&header) {
        return Says::Unknown;
    }
    fold_says(lines.map(|line| match line {
        Ok(line) => line_says(&line, peer, door, uid),
        Err(_) => Says::Unknown,
    }))
}

/// Whether the line `header` is one of [`KERNEL_HEADERS`], field by field.
fn is_kernel_header(header: &str) -> bool {
    let known = |fields: &[&str; 12]| header.split_whitespace().eq(fields.iter().copied());
    KERNEL_HEADERS.iter().any(known)
}

/// What the line `line` says about the connection from `peer` to `door` for the account `uid`.
/// Field 2 is the local address, field 3 the remote one (proc(5)).
///
/// The socket of the other side has `peer` as its local address; the line in the other direction is
/// the socket of the door. An address out of form is unreadable, and so is the line of this
/// connection without the account of an open socket ([`open_socket`]).
fn line_says(line: &str, peer: SocketAddr, door: SocketAddr, uid: u32) -> Says {
    let mut fields = line.split_whitespace().skip(1);
    let local = fields.next().and_then(kernel_addr);
    let remote = fields.next().and_then(kernel_addr);
    let (Some(local), Some(remote)) = (local, remote) else {
        return Says::Unknown;
    };
    if local != peer || remote != door {
        return Says::Nothing;
    }
    match open_socket(fields) {
        Some(socket) if socket.uid == uid => Says::Own,
        Some(_) => Says::Foreign,
        None => Says::Unknown,
    }
}

/// The account (field 8) and the inode (field 10) of a line, from its fields `after_ends` behind the
/// two addresses.
///
/// ⛔ There is none for a socket that its program has closed. The kernel lists it on with the inode
/// 0, and the account beside it can be 0 for every program, which would name root.
fn open_socket<'l>(mut after_ends: impl Iterator<Item = &'l str>) -> Option<PeerSocket> {
    Some(PeerSocket {
        uid: kernel_decimal(after_ends.nth(4)?)?,
        inode: kernel_decimal(after_ends.nth(1)?)?,
    })
}

/// The socket of the other side of the connection from `peer` to `door` in the tables `tables`, for
/// the audit log. It is none if no line names it in the form of the kernel.
///
/// ⛔ It decides nothing: [`DoorAccounts::verdict`] has admitted the connection before, in the
/// hardened mode without a look at the tables.
fn peer_socket(tables: &[&str], peer: SocketAddr, door: SocketAddr) -> Option<PeerSocket> {
    tables.iter().find_map(|path| {
        let mut lines = BufReader::new(File::open(path).ok()?).lines();
        if !is_kernel_header(&lines.next()?.ok()?) {
            return None;
        }
        lines
            .map_while(Result::ok)
            .find_map(|line| line_socket(&line, peer, door))
    })
}

/// The socket in the line `line`, if it is the open one of the other side of the connection from
/// `peer` to `door` ([`open_socket`]).
fn line_socket(line: &str, peer: SocketAddr, door: SocketAddr) -> Option<PeerSocket> {
    let mut fields = line.split_whitespace().skip(1);
    let local = kernel_addr(fields.next()?)?;
    let remote = kernel_addr(fields.next()?)?;
    if local != peer || remote != door {
        return None;
    }
    open_socket(fields)
}

/// An address in the tables of the kernel: `IP:PORT` in hex, the IP in the byte order of the
/// machine, 8 characters for IPv4 and 32 for IPv6, in four words of 8. A mapped IPv4 address
/// (`::ffff:a.b.c.d`) becomes IPv4, as the door sees the other side when it accepts.
fn kernel_addr(field: &str) -> Option<SocketAddr> {
    let (ip, port) = field.split_once(':')?;
    let port = u16::try_from(kernel_hex(port)?).ok()?;
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(kernel_word(ip)?)),
        32 => {
            let mut octets = [0u8; 16];
            let (words, _) = octets.as_chunks_mut::<4>();
            let (hexes, _) = ip.as_bytes().as_chunks::<8>();
            for (word, hex) in words.iter_mut().zip(hexes) {
                *word = kernel_word(std::str::from_utf8(hex).ok()?)?;
            }
            let ip = Ipv6Addr::from(octets);
            ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// A word of 8 hex characters, as the kernel writes it: the four bytes as they are in the memory of
/// the machine.
fn kernel_word(hex: &str) -> Option<[u8; 4]> {
    kernel_hex(hex).map(u32::to_ne_bytes)
}

/// A number in the tables in hex: digits alone, no sign (`from_str_radix` would take a `+`).
fn kernel_hex(digits: &str) -> Option<u32> {
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// The account or the inode of a line in decimal: digits alone, no sign (`parse` would take a `+`),
/// within the range of `N`.
fn kernel_decimal<N: std::str::FromStr>(digits: &str) -> Option<N> {
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub(crate) use run::DoorRun;

/// A module of its own for the running door, so its field is private in the rest of `door` too:
/// only `start` builds it and, in test builds, `with_thread_for_test`.
mod run {
    use std::sync::Arc;

    use super::{serve_door, DoorAccounts, DoorListener, DrainEnd, ProxyState};

    /// The running door: the thread in which it accepts.
    pub(crate) struct DoorRun {
        thread: std::thread::JoinHandle<DrainEnd>,
    }

    impl DoorRun {
        /// Starts the thread in which the door accepts; `accounts` says whom it admits by the
        /// account of the other side.
        pub(crate) fn start(
            listener: DoorListener,
            state: Arc<ProxyState>,
            accounts: DoorAccounts,
        ) -> std::io::Result<Self> {
            let thread =
                std::thread::Builder::new().spawn(move || serve_door(listener, state, accounts))?;
            Ok(Self { thread })
        }

        /// Waits until the door has ended and its connections are drained.
        ///
        /// The door ends at the shutdown flag. In the program the flag is set by the time the
        /// socket stops accepting (`proxy::accept_loop`), and only then RT2 calls this. If the
        /// thread ended in a panic, the end counts as forced.
        pub(crate) fn finish(self) -> DrainEnd {
            self.thread.join().unwrap_or(DrainEnd::Forced)
        }

        /// Fixture access: a running door without a listener, whose thread runs `run`. It is for
        /// the ends of `finish` that a real door does not give on demand (the deadline passed, the
        /// thread panicked), and for the end of the daemon: what it books before and what it books
        /// after `finish`.
        #[cfg(test)]
        pub(crate) fn with_thread_for_test(
            run: impl FnOnce() -> DrainEnd + Send + 'static,
        ) -> Self {
            Self {
                thread: std::thread::spawn(run),
            }
        }
    }
}

/// The work of the door, in a thread of its own (`DoorRun::start`): it accepts until the shutdown
/// flag is set and then drains its connections (`DRAIN_TIMEOUT`). It does not wait for the socket,
/// which ends at the same flag, so both drain at the same time.
///
/// Its counter of places is its own, so a full door does not close the socket. The counter and the
/// rule `accounts` stay the same when the door moves to another port.
fn serve_door(listener: DoorListener, state: Arc<ProxyState>, accounts: DoorAccounts) -> DrainEnd {
    let active = Arc::new(AtomicU64::new(0));
    serve_door_with_counter(listener, &state, &active, DRAIN_TIMEOUT, accounts)
}

/// The core of [`serve_door`] with the counter of places and the deadline for draining handed in,
/// so a cell reaches a full door without 64 real connections and a forced end without the whole
/// deadline.
///
/// It accepts by the rule of `proxy::accept_until`, as the socket does. The listener does not block
/// (`listener.rs::door_bind`); otherwise the loop would never see the shutdown flag.
///
/// Before each accept it takes the listener of a move (`proxy::AdminState`), if one waits, and
/// drops the one it had. Each connection carries the port of the listener that accepted it and the
/// address of the other side (`listener.rs::DoorListener::accept`).
///
/// At its end it drops its listener and one that waits: both ports are free before it drains.
fn serve_door_with_counter(
    mut listener: DoorListener,
    state: &Arc<ProxyState>,
    active: &Arc<AtomicU64>,
    drain_timeout: Duration,
    accounts: DoorAccounts,
) -> DrainEnd {
    accept_until(
        || state.shutdown.is_triggered().then_some(()),
        || {
            if let Some(moved) = state.admin.take_moved_door() {
                listener = moved;
            }
            accept_or_wait(|| listener.accept(), |limit| listener.wait(limit))
        },
        |(stream, port, peer)| {
            admit(
                stream,
                port,
                peer,
                state,
                active,
                accounts,
                spawn_connection,
            )
        },
    );
    drop(listener);
    drop(state.admin.take_moved_door());
    drain_connections(active, drain_timeout, &state.output)
}

/// A connection accepted from `peer` on the port `port`.
/// - With a free place it gets a thread of its own, which holds the place until it ends. The thread
///   judges the account of the other side by `accounts` and then runs the handler (deadline
///   `CONNECTION_TIMEOUT`).
/// - Without one it gets `503`, with no record and no line.
///
/// `spawn` starts the thread (in the program `proxy::spawn_connection`). If that fails, the work is
/// dropped with its place and its stream: the place is free, and the connection closes without an
/// answer.
fn admit(
    stream: TcpStream,
    port: NonZeroU16,
    peer: SocketAddr,
    state: &Arc<ProxyState>,
    active: &Arc<AtomicU64>,
    accounts: DoorAccounts,
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
) {
    let Some(guard) = ConnectionGuard::claim(active) else {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "before the credential is checked, a line per write error would be a way to flood the output"
        )]
        let _ = send_limit_reject(&stream);
        return;
    };
    let state = Arc::clone(state);
    let work: Box<dyn FnOnce() + Send> = Box::new(move || {
        let _guard = guard;
        let door = SocketAddr::from((DOOR_IP, port.get()));
        let account = accounts.verdict(peer, door, &KERNEL_TABLES);
        serve_door_connection(stream, port, peer, account, CONNECTION_TIMEOUT, &state);
    });
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a failed start drops the work, the place and the stream; before the credential is checked, a line would be a way to flood the output"
    )]
    let _ = spawn(work);
}

/// A connection at the door, with exactly one request:
/// 1. The write deadline and `TCP_NODELAY`.
/// 2. The verdict `account` on the account of the other side, before the first byte is read.
/// 3. The head, within `timeout`.
/// 4. The credential at `port`, the port of the listener that accepted the connection, against the
///    check value of the policy in force once the head is read.
/// 5. The target, then who is at `peer`, the other end ([`Caller`]), and the tunnel with it
///    (`proxy::serve_door_tunnel`). Nobody without the credential makes the door look for a process.
///
/// Every rejection before the tunnel answers without a record and closes. Before the credential is
/// checked every program on the machine can reach the door, and a record for each attempt would let
/// it flood the chain; an invalid target has no id to be booked under. If the other side closes
/// before the first byte, no answer goes out.
fn serve_door_connection(
    stream: TcpStream,
    port: NonZeroU16,
    peer: SocketAddr,
    account: AccountVerdict,
    timeout: Duration,
    state: &ProxyState,
) {
    if prepare_stream(&stream, timeout).is_err() {
        return;
    }
    if let Some(rejection) = account.rejection() {
        answer(&stream, &rejection);
        return;
    }
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets timeout (CONNECTION_TIMEOUT, 30 s), never the peer"
    )]
    let deadline = Instant::now() + timeout;
    let head = match read_door_head(&stream, deadline, port) {
        Ok(Some(head)) => head,
        Ok(None) => return,
        Err(err) => {
            reject_head(&stream, &err);
            return;
        }
    };
    let active = state.active();
    let door = active.checked.policy().network.door.as_ref();
    if !door_admits(head.credential.as_ref(), door) {
        reject_credential(&stream);
        return;
    }
    match door_target_id(&head.target) {
        Ok(id) => {
            let door = SocketAddr::from((DOOR_IP, port.get()));
            let socket = peer_socket(&KERNEL_TABLES, peer, door);
            let caller = Caller::at_the_door(state.connections.next(), socket);
            serve_door_tunnel(&stream, state, &active, &id, &caller)
        }
        Err(err) => reject_head(&stream, &err),
    }
}

/// Sets the write deadline and `TCP_NODELAY` of the stream, before the first byte.
///
/// The pump sets no write deadline at the client: without this one a tool that stops reading would
/// hold the pump until the idle limit. Nagle's algorithm would hold back each small segment (the
/// handshake, small records) until the one before is acknowledged.
fn prepare_stream(stream: &TcpStream, timeout: Duration) -> std::io::Result<()> {
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)
}

/// The head of a request at `port`, read until `deadline`. `Ok(None)`: the other side closed before
/// the first byte.
///
/// A byte that is read together with the head and comes after its blank line is a bad request:
/// `CONNECT` has no content (RFC 9110 §9.3.6), and the bytes of the tunnel belong after the answer.
///
/// The buffer carries the credential in plain text and is zeroed when this returns (`Zeroizing`),
/// before any tunnel.
fn read_door_head(
    stream: &TcpStream,
    deadline: Instant,
    port: NonZeroU16,
) -> Result<Option<DoorHead>, WireError> {
    let Some(read) = read_head(stream, deadline, |buf| parse_door_head(buf, port))? else {
        return Ok(None);
    };
    if read.consumed != read.buf.len() {
        return Err(WireError::HeadInvalid("bytes after the head"));
    }
    Ok(Some(read.head))
}

/// Answers an error of the head or of the target, without a record; the code and the detail come
/// from `proxy::wire_rejection`.
fn reject_head(stream: &TcpStream, err: &WireError) {
    let rejection = wire_rejection(err);
    answer(
        stream,
        &ProxyResponse::error(rejection.client_code, rejection.detail),
    );
}

/// Answers a missing or wrong credential, without a record: `407`, which asks for one.
fn reject_credential(stream: &TcpStream) {
    answer(
        stream,
        &ProxyResponse::error(
            ErrorCode::ProxyAuthRequired,
            "proxy authentication required",
        ),
    );
}

/// Writes the answer of a rejection before the tunnel, with the header its status requires
/// (`ProxyResponse::required_header`). A write error is not reported: before the credential is
/// checked every program on the machine could flood stderr that way.
fn answer(stream: &TcpStream, response: &ProxyResponse) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "before the credential is checked, a line per write error would be a way to flood the output"
    )]
    let _ = write_response(
        &mut &*stream,
        response.http_status(),
        &response.to_bytes(),
        response.required_header().as_slice(),
    );
}

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;
