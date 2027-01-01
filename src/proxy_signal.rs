//! The signals of the daemon: SIGTERM, SIGINT and SIGQUIT lead through the self-pipe into the
//! graceful stop, the others it handles are ignored.
//!
//! A child module of `proxy` (`mod signal`), whose private items it sees through `use super::*`;
//! `pub(super)` is what the cells of `proxy` need.

use super::*;

/// Sets the disposition `handler` for `sig` (`libc::signal`) and checks the result against SIG_ERR.
///
/// SIG_ERR comes for a signal whose disposition cannot be changed, such as SIGKILL. For the signals
/// set here it is not expected, but the result is not ignored: SIG_ERR is an error, and the start
/// of the daemon is aborted (fail-closed).
pub(super) fn install_one_signal(
    sig: libc::c_int,
    handler: libc::sighandler_t,
    sig_name: &str,
) -> Result<(), std::io::Error> {
    #[expect(
        unsafe_code,
        reason = "std has no way to set the disposition of a signal (signal(2))"
    )]
    // SAFETY: signal(2) takes a number and a handler; an invalid number gives SIG_ERR, checked
    // below. The caller hands in SIG_IGN or a handler that calls only async-signal-safe functions
    // (`signal_write_byte`).
    let ret = unsafe { libc::signal(sig, handler) };
    if ret == libc::SIG_ERR {
        return Err(std::io::Error::other(format!(
            "libc::signal({sig_name}) returned SIG_ERR"
        )));
    }
    Ok(())
}

/// Sets what the daemon does at a signal (I-14).
///
/// | Signal  | Effect        | Reason                                                        |
/// |---------|---------------|---------------------------------------------------------------|
/// | SIGTERM | graceful stop | the usual signal to end a process                             |
/// | SIGINT  | graceful stop | Ctrl+C                                                        |
/// | SIGQUIT | graceful stop | its default would end the daemon without `GATEWAY_STOPPED`    |
/// | SIGUSR1 | SIG_IGN       | no meaning here; its default would end the daemon             |
/// | SIGUSR2 | SIG_IGN       | no meaning here; its default would end the daemon             |
/// | SIGHUP  | SIG_IGN       | the end of an SSH session must not end the daemon             |
/// | SIGPIPE | SIG_IGN       | a write to a closed pipe or socket must not end the daemon;   |
/// |         |               | the writer handles the error (`report.rs`, `wire.rs`)         |
///
/// The way of a signal: the handler writes one byte into a pipe (self-pipe), the monitor thread
/// reads it and sets the shutdown with the reason `ShutdownReason::Signal`. The handler calls only
/// write(2) (async-signal-safe) and keeps errno as it was, in one `unsafe` block
/// (`signal_write_byte`).
///
/// There are no core dumps: `boot.rs::set_process_undumpable` switches them off, and with them a
/// later ptrace without root, and so `gcore <pid>` too.
///
/// FAIL-CLOSED: an error if the pipe cannot be set up, a disposition cannot be set
/// (`install_one_signal`) or the monitor thread does not start. The daemon MUST NOT start without
/// it, or a signal would end it without a record.
pub(crate) fn install_signal_handler(shutdown: Arc<ShutdownFlag>) -> Result<(), std::io::Error> {
    // The self-pipe and the slot SIGNAL_WRITE_FD, held by `SignalPipe`. Its drop (the thread ends,
    // a panic unwinds, or the thread does not start and the closure is dropped) sets
    // SIGNAL_WRITE_FD to -1 and closes the read end; the write end lives until the process ends
    // (the rule at the type).
    //
    // ⛔ The ORDER:
    // 1. SIGNAL_WRITE_FD FIRST (`SignalPipe::install`).
    // 2. THEN the handlers.
    // The other way round, a signal between the two would find -1 (the sentinel "uninstalled"), the
    // handler would write nothing (`should_signal_write`), and the signal would be lost without a
    // stop.
    let pipe = SignalPipe::install()?;

    // The handler writes one byte to the write end. That number stays valid until the process ends.
    // After the drop of the pipe the handler reads -1 and writes nothing, or it writes with a
    // number it had loaded before into a pipe without a reader (EPIPE; SIGPIPE is SIG_IGN), where
    // the byte is lost. Every disposition goes through `install_one_signal`, which checks for
    // SIG_ERR.
    let handler_addr = signal_write_byte as *const () as libc::sighandler_t;
    install_one_signal(libc::SIGTERM, handler_addr, "SIGTERM")?;
    install_one_signal(libc::SIGINT, handler_addr, "SIGINT")?;
    // SIGQUIT: a graceful stop. Its default ends the process with a core dump: without the handler
    // `kill -3` or Ctrl+\ would end the daemon without GATEWAY_STOPPED. There is no core dump
    // anyway (`boot.rs::set_process_undumpable`).
    install_one_signal(libc::SIGQUIT, handler_addr, "SIGQUIT")?;
    // SIGUSR1 and SIGUSR2: ignored. Their default ends the process without GATEWAY_STOPPED. Other
    // services give them a meaning, such as opening the log again (SIGUSR1); the gateway has none.
    // A cron job of logrotate that sends `kill -USR1 $(cat gateway.pid)` out of habit must not end
    // the daemon; whoever wants to stop it sends SIGTERM.
    install_one_signal(libc::SIGUSR1, libc::SIG_IGN, "SIGUSR1")?;
    install_one_signal(libc::SIGUSR2, libc::SIG_IGN, "SIGUSR2")?;
    // SIGHUP: ignored. Its default ends the process: the end of an SSH session or `kill -HUP` would
    // end the daemon without a record. In many services SIGHUP reloads the configuration. Here the
    // policy is ON PURPOSE not reloaded by a signal but by the action `gateway.reload`, which
    // checks the UID and brings the identity of the operator into the audit; a handler set here
    // does not learn who sent the signal.
    install_one_signal(libc::SIGHUP, libc::SIG_IGN, "SIGHUP")?;
    // SIGPIPE: ignored. Its default ends the process. The runtime of std sets SIG_IGN too, but that
    // is a detail of its implementation that can change with a version of Rust; setting it here
    // makes the daemon independent of it.
    install_one_signal(libc::SIGPIPE, libc::SIG_IGN, "SIGPIPE")?;
    // The other signals keep their default ON PURPOSE (signal(7); also in `INVARIANTS.md` I-14):
    //
    // SIGABRT, SIGSEGV, SIGFPE, SIGBUS, SIGILL: the default ends the process with a core dump. When
    //   one of them comes, the state of the daemon cannot be relied on: neither a graceful stop nor
    //   a record would be safe. A core dump would hold the memory with its secrets (such as the key
    //   of the secret store, the HMAC key of the audit, the signing key of the kill switch, loaded
    //   keys of providers and, for the moment in which a session is unlocked, passphrase and master
    //   key). `boot.rs::set_process_undumpable` keeps it from being written (I-45 (c)):
    //   `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, {0,0})`, for the whole process,
    //   BEFORE cli::run, fail-closed. THREAT_MODEL T5 covers only the swap, not a core dump;
    //   I-45 (c) closes that gap.
    //
    // SIGALRM, SIGVTALRM, SIGPROF: the default ends the process. Timers cause them (alarm(2),
    //   setitimer(2)), and the program sets none.
    //
    // SIGIO, SIGPWR, SIGSTKFLT, SIGTRAP, SIGSYS, SIGXCPU, SIGXFSZ and the real-time signals: the
    //   default ends the process, in part with a core dump. Nothing in the program asks for them;
    //   they come from outside or from a limit that others set for the process.
    //
    // Every signal can also come from outside (kill(2)). If one of these ends the daemon,
    //   GATEWAY_STOPPED is missing as after SIGKILL, and the next start books the crash
    //   (`cli_boot_chain.rs::detect_crash_at_boot`).
    //
    // SIGCHLD, SIGURG, SIGWINCH: the default ignores them. The daemon starts no child process, it
    //   has only threads.
    //
    // SIGSTOP cannot be caught or ignored, as SIGKILL cannot; SIGTSTP, SIGTTIN and SIGTTOU stop the
    //   process too, and SIGCONT lets it go on. That books nothing and loses nothing: a call on a
    //   socket with a deadline that the stopping interrupts (EINTR) is repeated by the lease, the
    //   pump of the tunnel, the reader of a request and the socket to the provider.
    //
    // A child process by fork(2) would inherit:
    //   (a) the handlers of SIGTERM, SIGINT and SIGQUIT: it must set them back (SIG_DFL, or
    //       `pthread_atfork`).
    //   (b) SIGNAL_WRITE_FD and both ends of the pipe: its handler would write into the pipe of the
    //       parent. It must set the sentinel and close both inherited ends.
    //   The daemon does not fork; whoever adds a child process MUST build (a) and (b).

    // The monitor thread (`watch_signal_pipe`) waits for the byte of the handler and then sets the
    // shutdown with the reason Signal. `thread::Builder`, since `spawn` would panic: if the start
    // fails, the closure is dropped with the pipe, whose drop sets the sentinel and closes the read
    // end (the write end stays open, the rule at the type).
    std::thread::Builder::new()
        .name("signal-monitor".into())
        .spawn(move || watch_signal_pipe(pipe, &shutdown))
        .map_err(|_| std::io::Error::other("cannot spawn signal monitor thread"))?;

    Ok(())
}

/// The monitor of the self-pipe: it blocks in `read` until the signal handler writes its byte, and
/// then sets the shutdown with the reason `Signal`.
///
/// The result of `read` is not looked at, on purpose: EVERY return (byte, end of the pipe or error)
/// wakes it and leads to the shutdown (fail-closed). The end of the pipe cannot come, since the
/// write end is never closed. After that `pipe` is dropped: `SIGNAL_WRITE_FD` becomes `-1` and the
/// read end closes; the write end stays open until the process ends (the rule at the type
/// `SignalPipe`).
pub(super) fn watch_signal_pipe(pipe: SignalPipe, shutdown: &ShutdownFlag) {
    use std::io::Read;
    let mut buf = [0u8; 1];
    #[expect(
        clippy::let_underscore_must_use,
        reason = "every return of read, with a byte, EOF or an error, wakes the monitor"
    )]
    let _ = (&pipe.reader).read(&mut buf);
    shutdown.trigger(ShutdownReason::Signal);
}

/// The write end of the self-pipe, global for the signal handler. An `AtomicI32`, since a file
/// descriptor is a `c_int` (i32); an atomic type is lock-free wherever it exists (only Linux on 64
/// bits is built, `lib.rs`), so its `load` is allowed in the handler.
///
/// The sentinel `-1` means "uninstalled": it is never a valid descriptor. An initial `0` would be
/// one: the kernel gives out the lowest free number, so 0 if stdin is closed (the self-pipe then
/// lifts its ends above 2, `ensure_fd_above_stdio`).
pub(super) static SIGNAL_WRITE_FD: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(-1);

/// Whether the handler writes to `fd`. It has no effect besides its result, so it is
/// async-signal-safe; the compiler demands that the `match` covers every `i32`:
/// - `-1`: the sentinel "uninstalled" (at first and after the drop): no.
/// - `i32::MIN..=-2`: never a valid descriptor: no (fail-closed).
/// - `0..=i32::MAX`: the number of a descriptor: yes.
pub(super) fn should_signal_write(fd: i32) -> bool {
    match fd {
        i32::MIN..=-1 => false,
        0..=i32::MAX => true,
    }
}

/// The signal handler: writes one byte into the self-pipe and leaves errno unchanged. Everything in
/// it is async-signal-safe: write(2) by POSIX, the `load` because it is lock-free (only Linux on 64
/// bits is built, `lib.rs`), and `should_signal_write`, which has no effect and does not allocate.
#[expect(
    unsafe_code,
    reason = "only async-signal-safe calls in the handler: write(2) and the address of errno, neither has a way in std"
)]
pub(super) extern "C" fn signal_write_byte(_sig: libc::c_int) {
    let fd = SIGNAL_WRITE_FD.load(Ordering::SeqCst);
    if should_signal_write(fd) {
        // SAFETY: write(2) is async-signal-safe; `fd` comes from the atomic and has passed the
        // check for the sentinel; the buffer is one static byte, length 1. `__errno_location`
        // returns the address of the errno of this thread: the handler keeps its value and writes
        // it back, so a write that fails (EAGAIN with a full pipe, EPIPE without a reader) does not
        // change the errno of the code it interrupted. The result of write is ignored on purpose: a
        // handler may do no more, and EAGAIN means that there is a byte in the pipe already and the
        // monitor wakes up anyway.
        unsafe {
            let errno = libc::__errno_location();
            let saved = *errno;
            libc::write(fd, b"X" as *const u8 as *const libc::c_void, 1);
            *errno = saved;
        }
    }
}

/// Holds the read end of the self-pipe of the signal handler.
///
/// ⛔ The rule: the WRITE END lives until the process ends and is never closed. So no `open()` can
/// get its number again, and a handler that has loaded it can never write into a foreign file;
/// after the drop its byte meets a pipe without a reader (EPIPE; SIGPIPE is SIG_IGN) and is lost.
/// The price is one open descriptor per process. `install` hands the write end by `IntoRawFd` to
/// `SIGNAL_WRITE_FD` alone: no value owns it any more, and no drop closes it.
///
/// The drop sets `SIGNAL_WRITE_FD = -1`; after that the read end closes with the field `reader`
/// (Rust first calls `drop`, then the drops of the fields). It runs on every way out: the thread
/// ends, a panic unwinds, or the thread does not start and the closure is dropped.
pub(super) struct SignalPipe {
    pub(super) reader: PipeReader,
}

impl SignalPipe {
    /// Creates the self-pipe and publishes its write end in `SIGNAL_WRITE_FD`; only the atomic
    /// holds it, not the instance.
    pub(super) fn install() -> Result<Self, std::io::Error> {
        let (reader, writer) = pipe_fds()?;
        SIGNAL_WRITE_FD.store(writer.into_raw_fd(), Ordering::SeqCst);
        Ok(SignalPipe { reader })
    }
}

impl Drop for SignalPipe {
    fn drop(&mut self) {
        // The sentinel BEFORE the read end closes (the field `reader` is dropped after this body):
        // from here on the handler writes nothing. One that has loaded the number before writes
        // into a pipe without a reader: EPIPE, the byte is lost, and no foreign file can have this
        // number (the rule at the type).
        SIGNAL_WRITE_FD.store(-1, Ordering::SeqCst);
    }
}

/// Returns `fd` with a number above 2.
///
/// A number of 0, 1 or 2 (stdin, stdout, stderr) is possible if the daemon starts with one of them
/// closed, for example from cron.
///
/// The rule (§I-14:fd-above-stdio): no end of the signal pipe may stand in the place of stdin,
/// stdout or stderr, or `signal_write_byte` would write its byte `X` into the output that programs
/// of the operator read.
///
/// The cases (an `OwnedFd` is never -1):
/// - Above 2: `fd` itself, without a call to the kernel.
/// - 0, 1 or 2: a copy by `try_clone` (fcntl F_DUPFD_CLOEXEC from 3 on: the lowest free number,
///   with FD_CLOEXEC); the original is dropped with `fd` and closes. F_DUPFD would make the copy
///   WITHOUT FD_CLOEXEC, and an exec would hand the pipe on to the new program.
/// - The copy fails: an error; the original closes with `fd` here too.
pub(super) fn ensure_fd_above_stdio(fd: OwnedFd) -> Result<OwnedFd, std::io::Error> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    fd.try_clone()
}

/// Creates the two ends of the self-pipe: (read end, write end).
/// - O_CLOEXEC on both: on Linux `std::io::pipe` creates them with pipe2(O_CLOEXEC), so no program
///   that is started inherits them.
/// - Both numbers are above 2 (`ensure_fd_above_stdio`).
/// - O_NONBLOCK only on the write end (`set_write_end_nonblocking`); the read end BLOCKS, since the
///   monitor thread waits there for the signal.
/// - The capacity is raised, best effort (`raise_pipe_capacity`).
///
/// If a step fails, the ends open so far close with their values (`Drop`).
pub(super) fn pipe_fds() -> Result<(PipeReader, PipeWriter), std::io::Error> {
    let (reader, writer) = std::io::pipe()?;
    // §I-14:fd-above-stdio — both ends above 2.
    let reader = PipeReader::from(ensure_fd_above_stdio(OwnedFd::from(reader))?);
    let writer = PipeWriter::from(ensure_fd_above_stdio(OwnedFd::from(writer))?);
    // §I-14:write-non-blocking — O_NONBLOCK only on the write end.
    set_write_end_nonblocking(&writer)?;
    // §I-14:pipe-capacity-best-effort — the capacity, best effort.
    raise_pipe_capacity(&writer);
    Ok((reader, writer))
}

/// Sets O_NONBLOCK ONLY on the write end: `signal_write_byte` never blocks, even if a storm of
/// signals has filled the pipe (DoS). Its byte is then lost, but a full pipe already has one that
/// wakes the monitor.
fn set_write_end_nonblocking(writer: &PipeWriter) -> Result<(), std::io::Error> {
    let fd = writer.as_raw_fd();
    #[expect(
        unsafe_code,
        reason = "std has no way to set O_NONBLOCK on an end of a pipe"
    )]
    // SAFETY: `fd` belongs to `writer`, which outlives the call; F_GETFL only reads the status
    // flags; the result is checked.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[expect(
        unsafe_code,
        reason = "std has no way to set O_NONBLOCK on an end of a pipe"
    )]
    // SAFETY: as above; F_SETFL only sets the status flags; the result is checked.
    let set = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if set < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Raises the capacity of the pipe with F_SETPIPE_SZ (Linux 2.6.35 and later), so that fewer bytes
/// are lost in a storm of signals. Every error is ignored, such as EPERM above the limit of the
/// system for a pipe (`pipe-max-size`).
fn raise_pipe_capacity(writer: &PipeWriter) {
    #[expect(
        unsafe_code,
        reason = "std has no way to set the capacity of a pipe (F_SETPIPE_SZ)"
    )]
    // SAFETY: the descriptor belongs to `writer`, which outlives the call; F_SETPIPE_SZ only
    // changes the capacity; the result is ignored on purpose.
    let _ = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 1_048_576) };
}
