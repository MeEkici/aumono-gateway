// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0

//! The sockets of the gateway: the Unix socket of the administration with its permissions
//! ([`gateway_bind`], [`SocketHardening`]), the account of its peer ([`peer_uid`]), and the door on
//! 127.0.0.1 ([`door_bind`]).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;
use std::path::Path;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, AuditSink, EventKind};
use crate::cli_util::{AbsolutePath, SocketPath};
use crate::decision::{decide, Ask, BindAsk, Decision, GatewayCtx};
use crate::sanitize::{sanitize_cli_echo, sanitize_path_display};

// -- The errors --

/// Why a listener was not bound. No variant leaves one behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerError {
    /// The policy denies it.
    Denied(String),
    /// The directory of the Unix socket fails its check (parents, symlink, type, owner, mode,
    /// group), or the socket group cannot be resolved (`resolve_group_gid`).
    PermissionDenied(String),
    /// An I/O error at the socket directory, at the bind or at the group and mode of the socket.
    IoError(String),
    /// The port of the door is taken (`AddrInUse`): another program holds it. The text names what
    /// to do on the command line. Only the start shows it (`cli_boot_run.rs::bind_and_persist`);
    /// the route that moves the door answers in words of its own.
    PortInUse(NonZeroU16),
    /// A record could not be appended (I-41), and there is no bind without its records. The start
    /// ends (`cli_boot_run.rs::bind_and_persist`); at a move of the door the daemon stops
    /// (`proxy_door_routes.rs::bind_refusal`, stage 4 of I-3).
    Audit(crate::audit::AuditError),
}

impl fmt::Display for ListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(reason) => write!(f, "denied: {reason}"),
            Self::PermissionDenied(detail) => write!(f, "permission denied: {detail}"),
            Self::IoError(detail) => write!(f, "io error: {detail}"),
            Self::PortInUse(port) => write!(
                f,
                "port {port} is in use by another program - stop that program, or move the door: \
                 'gateway door token --port <N>', then 'gateway door move --port <N>'"
            ),
            Self::Audit(e) => write!(f, "audit error: {e}"),
        }
    }
}

// -- The bound socket --

use bound::bind_socket;
pub(crate) use bound::BoundListener;

/// A module of its own for the bound socket, so its field is private in the rest of `listener` too:
/// only `bind_socket` builds it.
mod bound {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    /// The bound socket, non-blocking; `proxy_accept.rs::accept_loop` accepts from it. It arises
    /// right after the bind ([`bind_socket`]), so its drop removes the socket file on every later
    /// error. Only test builds print it with `Debug`.
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct BoundListener {
        listener: UnixListener,
    }

    impl BoundListener {
        /// Accepts a connection that is waiting; without one it is `WouldBlock`.
        pub(crate) fn accept(&self) -> std::io::Result<UnixStream> {
            self.listener.accept().map(|(stream, _)| stream)
        }

        /// Waits for a connection, at most `limit` ([`super::wait_for_connection`]).
        pub(crate) fn wait(&self, limit: std::time::Duration) -> std::io::Result<()> {
            super::wait_for_connection(self.listener.as_fd(), limit)
        }

        /// Fixture access: the listener itself (its address, accepting by hand).
        #[cfg(test)]
        pub(crate) fn listener(&self) -> &UnixListener {
            &self.listener
        }

        /// Fixture access: a socket at `path`, bound as `bind_unix` does (non-blocking), without a
        /// check, a decision or a record.
        #[cfg(test)]
        pub(crate) fn bound_for_test(path: &Path) -> Self {
            bind_socket(path).expect("fixture: bind the socket")
        }
    }

    /// Removes the socket file WHILE the descriptor is still open: this body runs before the field
    /// is dropped. A second start that connects before the removal still finds a running daemon.
    /// One after it finds no file and binds a new one, which this listener never touches. So there
    /// is no moment in which it could remove a socket that is not its own.
    ///
    /// The path comes from the listener itself (`local_addr`), and `remove_file` (unlink(2))
    /// follows no symlink. An error is ignored: the next `bind_unix` removes what is left before
    /// its bind.
    impl Drop for BoundListener {
        fn drop(&mut self) {
            if let Some(path) = self
                .listener
                .local_addr()
                .ok()
                .and_then(|addr| addr.as_pathname().map(std::path::Path::to_path_buf))
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "what is left is a socket without a listener; the next bind_unix removes it before the bind"
                )]
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Binds the socket at `path` and makes it non-blocking, both or neither: if the second step
    /// fails, the listener is dropped and its socket file with it.
    pub(super) fn bind_socket(path: &Path) -> std::io::Result<BoundListener> {
        let bound = BoundListener {
            listener: UnixListener::bind(path)?,
        };
        bound.listener.set_nonblocking(true)?;
        Ok(bound)
    }
}

// -- The bound door --

pub(crate) use door_listener::DoorListener;

/// A module of its own for the bound door, so its fields are private in the rest of `listener` too:
/// only `bind` builds it and, in test builds, `bound_for_test`.
mod door_listener {
    use std::net::{SocketAddrV4, TcpListener};
    use std::num::NonZeroU16;
    use std::os::fd::AsFd as _;

    /// The bound door: TCP on 127.0.0.1, non-blocking, with the port it is on. In the program it
    /// arises only in [`DoorListener::bind`], which `door_bind` calls after the decision of the
    /// policy.
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct DoorListener {
        listener: TcpListener,
        port: NonZeroU16,
    }

    impl DoorListener {
        /// The door on 127.0.0.1:`port`, bound and non-blocking.
        pub(super) fn bind(port: NonZeroU16) -> std::io::Result<Self> {
            Ok(Self {
                listener: bind_nonblocking(super::door_addr(port))?,
                port,
            })
        }

        /// Accepts a connection: its stream, the port of this door it came in on, and the address
        /// of the other side.
        pub(crate) fn accept(
            &self,
        ) -> std::io::Result<(std::net::TcpStream, NonZeroU16, std::net::SocketAddr)> {
            self.listener
                .accept()
                .map(|(stream, peer)| (stream, self.port, peer))
        }

        /// Waits for a connection, at most `limit` ([`super::wait_for_connection`]).
        pub(crate) fn wait(&self, limit: std::time::Duration) -> std::io::Result<()> {
            super::wait_for_connection(self.listener.as_fd(), limit)
        }

        /// Fixture access: the listener itself (its flags, its address, accepting by hand).
        #[cfg(test)]
        pub(crate) fn listener(&self) -> &TcpListener {
            &self.listener
        }

        /// The port of the door: for a port other than 0 the kernel binds exactly this one or none.
        pub(crate) fn port(&self) -> NonZeroU16 {
            self.port
        }

        /// The address of the door. Whoever shows it takes this one and never the port in the
        /// config: the file can differ from the port that is bound.
        pub(crate) fn addr(&self) -> SocketAddrV4 {
            super::door_addr(self.port)
        }

        /// Fixture access: a door on a free port of 127.0.0.1, bound as `door_bind` does
        /// (non-blocking), without a decision or a record.
        #[cfg(test)]
        pub(crate) fn bound_for_test() -> Self {
            let listener = bind_nonblocking(SocketAddrV4::new(super::DOOR_IP, 0))
                .expect("fixture: bind the door");
            let port = listener.local_addr().expect("fixture: door address").port();
            Self {
                listener,
                port: NonZeroU16::new(port).expect("fixture: the kernel assigns a port"),
            }
        }
    }

    /// Binds `addr` and makes the listener non-blocking, both or neither: if the second step fails,
    /// the listener is dropped.
    fn bind_nonblocking(addr: SocketAddrV4) -> std::io::Result<TcpListener> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

// -- Waiting for a connection --

/// Waits until a connection is waiting at `listener`, at most `limit` (poll(2)). It accepts nothing
/// and does not say which of the two ended the waiting: the next accept shows that. A signal ends it
/// too, as an `Err`.
///
/// It needs `unsafe`, as std has no way to wait for a listener with a limit. A read timeout on the
/// listener would be one, but TCP hands it on to every accepted connection.
fn wait_for_connection(
    listener: std::os::fd::BorrowedFd<'_>,
    limit: std::time::Duration,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let mut wanted = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // A negative number would wait without a limit; too long a one is the longest there is.
    let limit_ms = libc::c_int::try_from(limit.as_millis()).unwrap_or(libc::c_int::MAX);
    #[expect(
        unsafe_code,
        reason = "std has no way to wait for a listener with a limit (poll)"
    )]
    // SAFETY: `wanted` is one initialized pollfd, the count is 1, and it lives until the call ends;
    // the borrow keeps the descriptor open. The returned value is checked.
    let ret = unsafe { libc::poll(&mut wanted, 1, limit_ms) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// -- The simple mode (I-16) --

/// In the simple mode the socket directory `dir` is the home of the gateway. Right before the bind
/// it passes the same check as at the start (`cli_util.rs::verify_state_dir`): the parents from `/`
/// on, no symlink, a directory, owned by `expected_uid`, mode exactly 0700.
///
/// The fault names the directory as `cli_util.rs::report_home_fault` does. It creates NO directory.
fn validate_socket_permissions(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
) -> Result<(), ListenerError> {
    crate::cli_util::verify_state_dir(dir, expected_uid).map_err(|fault| {
        ListenerError::PermissionDenied(sanitize_cli_echo(&format!(
            "{fault}: {}",
            sanitize_path_display(dir.as_path())
        )))
    })
}

// -- The hardened mode with a socket group (I-16) --

/// How the socket is protected (`INVARIANTS` I-16).
#[derive(Debug, Clone, Copy)]
pub(crate) enum SocketHardening {
    /// The default: the socket with mode 0600 in the home of the gateway, which has mode 0700.
    Simple,
    /// With `socket_group` in the config: the socket with mode 0660 in a directory of its own next
    /// to the home, with mode 0750; both carry this group.
    ///
    /// The gid is resolved ONCE (`cli_boot_run.rs::hardened_bind_target`) and carried from there,
    /// so the directory and the socket cannot get different groups.
    Hardened { gid: u32 },
}

/// Resolves the name of a group into its gid (getgrnam_r(3)).
///
/// It needs `unsafe`, as std has no way to the group database. The reentrant form writes only into
/// local buffers; the returned value AND the result pointer are both checked. Callers see only the
/// `Result`.
///
/// Fail-closed: an unknown group, a NUL in the name, a buffer that is too small (ERANGE) and any
/// other error of the lookup are an `Err`, and without a gid there is no hardened socket. The
/// messages do not carry the NAME of the group (I-26, class 3); the operator knows their config.
pub(crate) fn resolve_group_gid(name: &str) -> Result<u32, ListenerError> {
    let c_name = match std::ffi::CString::new(name) {
        Ok(c) => c,
        Err(_) => {
            return Err(ListenerError::PermissionDenied(
                "socket group name contains NUL".to_string(),
            ));
        }
    };
    // Only `gr_gid` is read, after a success, when getgrnam_r has filled the struct.
    let mut grp = libc::group {
        gr_name: std::ptr::null_mut(),
        gr_passwd: std::ptr::null_mut(),
        gr_gid: 0,
        gr_mem: std::ptr::null_mut(),
    };
    let mut buf = [0u8; 8192];
    let mut result: *mut libc::group = std::ptr::null_mut();
    #[expect(
        unsafe_code,
        reason = "std has no way to read the group database (getgrnam_r)"
    )]
    // SAFETY: `c_name` lives until the call ends, `grp` is initialized, `buf` is local and goes
    // with its own length, and the call sets `result`. The returned value is checked.
    let rc = unsafe {
        libc::getgrnam_r(
            c_name.as_ptr(),
            &mut grp,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 {
        return Err(ListenerError::PermissionDenied(format!(
            "socket group lookup failed (errno {rc})"
        )));
    }
    if result.is_null() {
        return Err(ListenerError::PermissionDenied(
            "socket group does not exist".to_string(),
        ));
    }
    Ok(grp.gr_gid)
}

/// Sets the group of a path (chown(2)); the owner stays.
///
/// It does not rely on inheriting the group from the directory, which depends on flags of the mount
/// and the directory: a socket that got the primary group of the daemon in silence would open with
/// 0660 to the WRONG group (I-16).
fn chown_gid(path: &Path, gid: u32) -> Result<(), std::io::Error> {
    std::os::unix::fs::chown(path, None, Some(gid))
}

/// Creates the socket directory of the hardened mode, or sets its mode 0750 and its group. It runs
/// in `cli_boot_run.rs::hardened_bind_target`, before `gateway_bind`. It only SETS the state;
/// `validate_socket_dir_hardened` CHECKS it, the owner included.
///
/// ⛔ A SYMLINK at this path is refused BEFORE chown and chmod could follow it; otherwise the socket
/// would end up in a directory someone else has chosen.
/// LIMIT: that covers a symlink that is already there, not one that takes the place between this
/// check and the use (I-16).
pub(crate) fn ensure_hardened_socket_dir(sock_dir: &Path, gid: u32) -> Result<(), ListenerError> {
    match std::fs::symlink_metadata(sock_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(ListenerError::PermissionDenied(sanitize_cli_echo(
                &format!(
                    "socket dir is a symlink (refusing to follow): {}",
                    sanitize_path_display(sock_dir)
                ),
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ListenerError::IoError(sanitize_cli_echo(&format!(
                "cannot inspect socket dir: {e} (path: {})",
                sanitize_path_display(sock_dir)
            ))));
        }
    }
    std::fs::create_dir_all(sock_dir).map_err(|e| {
        ListenerError::IoError(sanitize_cli_echo(&format!(
            "cannot create socket dir: {e} (path: {})",
            sanitize_path_display(sock_dir)
        )))
    })?;
    chown_gid(sock_dir, gid).map_err(|e| {
        ListenerError::IoError(sanitize_cli_echo(&format!(
            "cannot set socket dir group: {e} (path: {})",
            sanitize_path_display(sock_dir)
        )))
    })?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(sock_dir, std::fs::Permissions::from_mode(0o750)).map_err(|e| {
        ListenerError::IoError(sanitize_cli_echo(&format!(
            "cannot set socket dir mode: {e} (path: {})",
            sanitize_path_display(sock_dir)
        )))
    })
}

/// Checks the socket directory `dir` of the hardened mode, fail-closed, as
/// [`validate_socket_permissions`] does for the simple mode: the parents from `/` on
/// (`cli_util.rs::check_parents`), then the directory itself: no symlink, a directory, owned by
/// `expected_uid`, mode EXACTLY 0750, the group `gid`, in this order.
///
/// The mask 0o777 leaves out the special bits (setuid, setgid, sticky): they do not widen the
/// access to the directory (I-16).
fn validate_socket_dir_hardened(
    dir: AbsolutePath<'_>,
    gid: u32,
    expected_uid: u32,
) -> Result<(), ListenerError> {
    use std::os::unix::fs::MetadataExt;

    let shown = sanitize_path_display(dir.as_path());
    let denied = |detail: String| ListenerError::PermissionDenied(sanitize_cli_echo(&detail));
    crate::cli_util::check_parents(dir, expected_uid)
        .map_err(|fault| denied(format!("{fault}: {shown}")))?;
    let meta = std::fs::symlink_metadata(dir.as_path())
        .map_err(|e| denied(format!("socket dir metadata failed: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(denied(format!(
            "socket dir is a symlink (refusing to follow): {shown}"
        )));
    }
    if !meta.is_dir() {
        return Err(denied(format!(
            "socket dir parent is not a directory: {shown}"
        )));
    }
    let dir_uid = meta.uid();
    if dir_uid != expected_uid {
        return Err(denied(format!(
            "socket dir owner {dir_uid}, expected process uid {expected_uid}: {shown}"
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o750 {
        return Err(denied(format!(
            "socket dir mode {mode:#o}, expected 0750: {shown}"
        )));
    }
    let dir_gid = meta.gid();
    if dir_gid != gid {
        return Err(denied(format!(
            "socket dir group {dir_gid}, expected socket group gid {gid}: {shown}"
        )));
    }
    Ok(())
}

// -- Who is on the other side of the socket --
//
// The kernel says which account and which process a peer of the Unix socket is. That needs
// `unsafe`, as `UnixStream::peer_cred` of std is not stable; the one block is in `peer_ucred`.

/// The identity of the peer could not be read.
#[derive(Debug)]
pub(crate) enum PeerError {
    /// The error of getsockopt(SO_PEERCRED), or a pid the kernel cannot name here ([`peer_pid`]).
    Os(std::io::Error),
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os(e) => write!(f, "peer identity error: {e}"),
        }
    }
}

/// The uid of the peer, from the kernel (SO_PEERCRED).
pub(crate) fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, PeerError> {
    peer_ucred(stream).map(|cred| cred.uid)
}

/// The pid of the peer, from the kernel (SO_PEERCRED) and not from a file.
///
/// At the stream of a client it is the process that called listen(2) on the other side (socket(7));
/// for the CLI that is the daemon, which does not fork.
///
/// A pid of 0 or below is refused: the kernel gives 0 when the peer has no pid in the pid namespace
/// of this process, and `kill(0, 0)` would ask for the own process group.
pub(crate) fn peer_pid(stream: &std::os::unix::net::UnixStream) -> Result<i32, PeerError> {
    let pid = peer_ucred(stream)?.pid;
    if pid <= 0 {
        return Err(PeerError::Os(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "peer pid not representable in this pid namespace",
        )));
    }
    Ok(pid)
}

/// The core of [`peer_uid`] and [`peer_pid`]: the one block that calls getsockopt. `clippy.toml`
/// forbids `libc::getsockopt`, and only this call carries the marker.
#[cfg(target_os = "linux")]
fn peer_ucred(stream: &std::os::unix::net::UnixStream) -> Result<libc::ucred, PeerError> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    #[expect(
        clippy::disallowed_methods,
        reason = "identity of the peer: the one getsockopt block (SO_PEERCRED)"
    )]
    #[expect(
        unsafe_code,
        reason = "SO_PEERCRED: UnixStream::peer_cred is not stable"
    )]
    // SAFETY: one call of getsockopt on a valid descriptor; `cred` is initialized, and `len` is its
    // size. For SO_PEERCRED Linux writes min(len, sizeof(ucred)) bytes, so with this `len` the
    // whole struct, and the initial value is never read after a success. The returned value is
    // checked.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(PeerError::Os(std::io::Error::last_os_error()));
    }
    Ok(cred)
}

/// The uid of a peer as the subject of a decision and of a record: `uid:<N>`.
pub(crate) fn format_peer_uid(uid: u32) -> String {
    format!("uid:{uid}")
}

// -- The records --

/// The kind of a record of a bind; there are exactly these three.
enum BindEvent {
    /// The bind is denied.
    Deny,
    /// The bind is allowed and about to happen.
    Intent,
    /// How the bind ended.
    Result,
}

impl From<BindEvent> for EventKind {
    fn from(event: BindEvent) -> Self {
        match event {
            BindEvent::Deny => Self::BindDeny,
            BindEvent::Intent => Self::BindIntent,
            BindEvent::Result => Self::BindResult,
        }
    }
}

/// Appends a record of a bind, of the socket or the door. The action is always `gateway.bind`; the
/// fields of a provider and its tokens stay empty.
#[expect(
    clippy::too_many_arguments,
    reason = "the sink and seven fields per bind record"
)]
fn emit_bind_event(
    audit: &mut dyn AuditSink,
    policy_hash: &str,
    subject_id: &str,
    event: BindEvent,
    decision: AuditDecision,
    reason_code: AuditReason,
    detail: &str,
    resource_ref: &str,
) -> Result<(), crate::audit::AuditError> {
    audit.append(&AuditEvent {
        event_kind: EventKind::from(event),
        policy_hash,
        subject_id,
        action: BindAsk::ACTION,
        decision,
        reason_code,
        detail,
        resource_ref,
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    })
}

// -- The decision about a bind --

use bind_target::BindTarget;

/// A module of its own for the target of a bind, so its fields are private in the rest of
/// `listener` too: only `unix` and `door` build it.
mod bind_target {
    use std::net::SocketAddrV4;
    use std::path::Path;

    use crate::sanitize::sanitize_path_display;

    /// The scope of the socket in `gateway.bind`: `{"address": "unix"}` (`POLICY_SPEC`).
    const SOCKET_SCOPE_VALUE: &str = "unix";

    /// What a bind gives to the decision and to its records: the scope of the policy
    /// (`{"address": …}`), the reference of the address (`resource_ref`, `POLICY_SPEC` §6) and the
    /// detail of BIND_INTENT. ONE constructor for each way derives all three from the address, so a
    /// caller cannot swap them.
    pub(super) struct BindTarget {
        policy_value: String,
        addr_ref: String,
        intent_detail: String,
    }

    impl BindTarget {
        /// The socket at `path`: the scope `unix`, `unix:<path>` and `type:unix;path:<path>`, the
        /// path as `sanitize_path_display` shows it.
        pub(super) fn unix(path: &Path) -> Self {
            let path = sanitize_path_display(path);
            Self {
                policy_value: SOCKET_SCOPE_VALUE.to_string(),
                addr_ref: format!("unix:{path}"),
                intent_detail: format!("type:unix;path:{path}"),
            }
        }

        /// The door: the scope is the IP of the address, then `tcp:<address>` and
        /// `type:tcp;addr:<address>`.
        pub(super) fn door(addr: SocketAddrV4) -> Self {
            Self {
                policy_value: addr.ip().to_string(),
                addr_ref: format!("tcp:{addr}"),
                intent_detail: format!("type:tcp;addr:{addr}"),
            }
        }

        /// The scope of the policy.
        pub(super) fn policy_value(&self) -> &str {
            &self.policy_value
        }

        /// The reference of the address in the records.
        pub(super) fn addr_ref(&self) -> &str {
            &self.addr_ref
        }

        /// The detail of BIND_INTENT.
        pub(super) fn intent_detail(&self) -> &str {
            &self.intent_detail
        }
    }
}

/// The ONE decision about a bind, for the socket and the door: `gateway.bind` with the scope of the
/// target. Denied: BIND_DENY (`step:decide`) and [`ListenerError::Denied`]. Allowed: BIND_INTENT,
/// before the caller binds.
fn authorize_bind(
    subject_id: &str,
    target: &BindTarget,
    ctx: &GatewayCtx<'_>,
    audit: &mut dyn AuditSink,
) -> Result<(), ListenerError> {
    let ask = BindAsk {
        address: target.policy_value(),
    };
    // An exhaustive match and no `if let`: another kind of decision does not compile without an arm
    // here, instead of passing as an allow.
    match decide(subject_id, &ask, ctx, audit).map_err(ListenerError::Audit)? {
        Decision::Allow(_) => {}
        Decision::Deny(reason) => {
            emit_bind_event(
                audit,
                ctx.policy().hash(),
                subject_id,
                BindEvent::Deny,
                AuditDecision::Deny,
                AuditReason::from(reason),
                &format!("step:decide;{}", reason.as_str()),
                target.addr_ref(),
            )
            .map_err(ListenerError::Audit)?;
            return Err(ListenerError::Denied(reason.as_str().to_string()));
        }
    }

    emit_bind_event(
        audit,
        ctx.policy().hash(),
        subject_id,
        BindEvent::Intent,
        AuditDecision::None,
        AuditReason::None,
        target.intent_detail(),
        target.addr_ref(),
    )
    .map_err(ListenerError::Audit)
}

// -- Binding the socket --
//
// The records:
//   permissions refused: BIND_DENY (step:permissions)
//   denied:              POLICY_DENY + BIND_DENY (step:decide)
//   allowed:             POLICY_ALLOW + BIND_INTENT + BIND_RESULT

/// Binds the socket at `socket`, in this order (I-16):
/// 1. The permissions of its directory, for the mode ([`validate_socket_permissions`],
///    [`validate_socket_dir_hardened`]).
/// 2. The decision `gateway.bind` with BIND_INTENT ([`authorize_bind`], the same as for the door).
/// 3. The bind, the group and the mode of the socket with BIND_RESULT ([`bind_unix`]).
pub(crate) fn gateway_bind(
    subject_id: &str,
    socket: &SocketPath,
    hardening: SocketHardening,
    ctx: &GatewayCtx<'_>,
    audit: &mut dyn AuditSink,
) -> Result<BoundListener, ListenerError> {
    let policy_hash = ctx.policy().hash();
    // The BIND_DENY of the permissions carries the reference of the address too (`POLICY_SPEC` §6).
    let target = BindTarget::unix(socket.path());

    let uid = crate::cli_util::process_uid();
    let perm_check = match hardening {
        SocketHardening::Simple => validate_socket_permissions(socket.dir(), uid),
        SocketHardening::Hardened { gid } => validate_socket_dir_hardened(socket.dir(), gid, uid),
    };
    if let Err(e) = perm_check {
        emit_bind_event(
            audit,
            policy_hash,
            subject_id,
            BindEvent::Deny,
            AuditDecision::Deny,
            AuditReason::PermissionDenied,
            &format!("step:permissions;{e}"),
            target.addr_ref(),
        )
        .map_err(ListenerError::Audit)?;
        return Err(e);
    }

    authorize_bind(subject_id, &target, ctx, audit)?;
    bind_unix(
        socket.path(),
        hardening,
        chown_gid,
        set_socket_permissions,
        audit,
        policy_hash,
    )
}

/// A step that sets the access to the bound socket: its group (in the program `chown_gid`) or its
/// mode (`set_socket_permissions`).
type AccessStep = fn(&Path, u32) -> std::io::Result<()>;

/// Binds the Unix socket:
/// 1. It removes what is left at the path.
/// 2. It binds, non-blocking. From here on a [`BoundListener`] holds the socket: if a later step or
///    its record fails, the drop removes the socket file.
/// 3. In the hardened mode it sets the group, BEFORE the mode: 0660 must open the socket only to
///    the right group.
/// 4. It sets the mode and books BIND_RESULT.
///
/// Until then only the owner has access, since the umask of the process is 0o077
/// (`boot.rs::set_restrictive_umask`, I-49 (4)).
fn bind_unix(
    path: &Path,
    hardening: SocketHardening,
    set_group: AccessStep,
    set_mode: AccessStep,
    audit: &mut dyn AuditSink,
    policy_hash: &str,
) -> Result<BoundListener, ListenerError> {
    // The rest of a daemon that crashed goes. The socket of a living daemon is safe: under
    // `gateway.lock` the start checks for one before it binds
    // (`cli_boot.rs::boot_i1_state_dir_and_forensics`).
    //
    // ⛔ No `path.exists()` before it: that follows a symlink and is false when its target is
    // missing. The symlink would stay, and the bind would fail.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a missing path is the normal case; anything else that is left makes the bind fail visibly"
    )]
    let _ = std::fs::remove_file(path);

    let bound = match bind_socket(path) {
        Ok(bound) => bound,
        Err(e) => {
            emit_bind_event(
                audit,
                policy_hash,
                "",
                BindEvent::Result,
                AuditDecision::None,
                AuditReason::None,
                &format!("status:io_error;type:unix;{e}"),
                "",
            )
            .map_err(ListenerError::Audit)?;
            let place = sanitize_path_display(path);
            return Err(ListenerError::IoError(format!("{place}: {e}")));
        }
    };

    let (mode, group_gid) = match hardening {
        SocketHardening::Simple => (0o600, None),
        SocketHardening::Hardened { gid } => (0o660, Some(gid)),
    };
    // The group before the mode (see the doc above).
    if let Some(gid) = group_gid {
        if let Err(e) = set_group(path, gid) {
            emit_bind_event(
                audit,
                policy_hash,
                "",
                BindEvent::Result,
                AuditDecision::None,
                AuditReason::None,
                &format!("status:io_error;type:unix;chgrp_failed:{e}"),
                "",
            )
            .map_err(ListenerError::Audit)?;
            return Err(ListenerError::IoError(format!("chgrp failed: {e}")));
        }
    }

    if let Err(e) = set_mode(path, mode) {
        emit_bind_event(
            audit,
            policy_hash,
            "",
            BindEvent::Result,
            AuditDecision::None,
            AuditReason::None,
            &format!("status:io_error;type:unix;chmod_failed:{e}"),
            "",
        )
        .map_err(ListenerError::Audit)?;
        return Err(ListenerError::IoError(format!(
            "chmod {mode:#o} failed: {e}"
        )));
    }

    emit_bind_event(
        audit,
        policy_hash,
        "",
        BindEvent::Result,
        AuditDecision::None,
        AuditReason::None,
        &format!(
            "status:success;type:unix;path:{}",
            sanitize_path_display(path)
        ),
        "",
    )
    .map_err(ListenerError::Audit)?;
    Ok(bound)
}

/// Sets the mode of the socket.
fn set_socket_permissions(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perms)
}

// -- Binding the door --
//
// The records:
//   denied:  POLICY_DENY + BIND_DENY (step:decide)
//   allowed: POLICY_ALLOW + BIND_INTENT + BIND_RESULT

/// The IP of the door: always 127.0.0.1, only IPv4. The scope of the policy and the address in the
/// proxy setting come from it.
pub(crate) const DOOR_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The address of the door on `port`; the IP is always [`DOOR_IP`].
fn door_addr(port: NonZeroU16) -> SocketAddrV4 {
    SocketAddrV4::new(DOOR_IP, port.get())
}

/// Binds the door on 127.0.0.1:`port`: first the same decision as for the socket
/// ([`authorize_bind`], with the scope `127.0.0.1`), then the bind and BIND_RESULT.
///
/// An error of the bind is booked as BIND_RESULT `io_error` with its reason. A port that is taken
/// returns `PortInUse`, every other error `IoError` with the address and the reason. At the start
/// the caller ends then; at a move (`POST /admin/door/port`) the door stays on its old port.
pub(crate) fn door_bind(
    subject_id: &str,
    port: NonZeroU16,
    ctx: &GatewayCtx<'_>,
    audit: &mut dyn AuditSink,
) -> Result<DoorListener, ListenerError> {
    let addr = door_addr(port);
    authorize_bind(subject_id, &BindTarget::door(addr), ctx, audit)?;

    let door = match DoorListener::bind(port) {
        Ok(door) => door,
        Err(e) => {
            emit_bind_event(
                audit,
                ctx.policy().hash(),
                "",
                BindEvent::Result,
                AuditDecision::None,
                AuditReason::None,
                &format!("status:io_error;type:tcp;{e}"),
                "",
            )
            .map_err(ListenerError::Audit)?;
            return Err(if e.kind() == std::io::ErrorKind::AddrInUse {
                ListenerError::PortInUse(port)
            } else {
                ListenerError::IoError(format!("{addr}: {e}"))
            });
        }
    };

    emit_bind_event(
        audit,
        ctx.policy().hash(),
        "",
        BindEvent::Result,
        AuditDecision::None,
        AuditReason::None,
        &format!("status:success;type:tcp;addr:{addr}"),
        "",
    )
    .map_err(ListenerError::Audit)?;
    Ok(door)
}

// -- Tests --

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;
