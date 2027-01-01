//! The signals of the daemon (I-14, `THREAT_MODEL` §6.2), as module tests: self-pipe, handler and
//! monitor, what remains of the pipe after its drop, descriptors above 2, the installation, and the
//! lock of these cells. Included via `#[path]` in `proxy_tests.rs` (`mod signal`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests` here, NOT `proxy`; the three cells with a child process name their
//! full path `proxy::tests::signal::…`.

use super::*;

// -- Self-pipe, handler and monitor --

#[test]
fn pipe_fds_creates_valid_pair() {
    let _lock = signal_subsystem_lock();
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    let write_fd = writer.as_raw_fd();
    // SAFETY: F_GETFD only reads the flags of the descriptor; a closed one gives -1.
    let read_status = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
    // SAFETY: as above.
    let write_status = unsafe { libc::fcntl(write_fd, libc::F_GETFD) };
    assert!(read_status >= 0, "read end must be open, got {read_status}");
    assert!(
        write_status >= 0,
        "write end must be open, got {write_status}"
    );
    assert_ne!(read_fd, write_fd, "read and write fd must differ");
}

#[test]
fn pipe_fds_both_fds_have_fd_cloexec_set() {
    // Next to §I-14:fd-above-stdio: with O_CLOEXEC a program that is started does not inherit the
    // descriptors. A pipe without it would leave all other cells about `pipe_fds` green; only this
    // one notices.
    let _lock = signal_subsystem_lock();
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    let write_fd = writer.as_raw_fd();

    let read_flags = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
    assert!(read_flags >= 0, "F_GETFD on read_fd must succeed");
    assert_ne!(
        read_flags & libc::FD_CLOEXEC,
        0,
        "read_fd MUST have FD_CLOEXEC set (guaranteed by pipe2(O_CLOEXEC) on Linux), got \
         {read_flags:#x}"
    );

    let write_flags = unsafe { libc::fcntl(write_fd, libc::F_GETFD) };
    assert!(write_flags >= 0, "F_GETFD on write_fd must succeed");
    assert_ne!(
        write_flags & libc::FD_CLOEXEC,
        0,
        "write_fd MUST have FD_CLOEXEC set, got {write_flags:#x}"
    );
}

/// The monitor that `install_signal_handler` starts: the byte of the real handler wakes it, it sets
/// the shutdown with the reason `Signal` and then releases the pipe (`SIGNAL_WRITE_FD` is `-1`
/// again).
///
/// Fixture: the guard locks the cells about signals and restores `SIGNAL_WRITE_FD` after that. Only
/// `SignalPipe::install` publishes the write end that the handler writes to.
#[test]
fn the_signal_monitor_stops_with_the_reason_signal_and_releases_its_pipe() {
    let _guard = SignalFdTestGuard::new(-1);
    let pipe = SignalPipe::install().expect("pipe install must succeed");
    assert_ne!(
        SIGNAL_WRITE_FD.load(Ordering::SeqCst),
        -1,
        "fixture: install publishes the write end"
    );
    let shutdown = Arc::new(ShutdownFlag::new());
    let monitor_flag = Arc::clone(&shutdown);
    let monitor = std::thread::spawn(move || watch_signal_pipe(pipe, &monitor_flag));

    signal_write_byte(libc::SIGTERM);
    monitor
        .join()
        .expect("the monitor ends after the handler's byte");

    assert_eq!(
        shutdown.reason(),
        Some(ShutdownReason::Signal),
        "the handler's byte stops the daemon with the reason Signal"
    );
    assert_eq!(
        SIGNAL_WRITE_FD.load(Ordering::SeqCst),
        -1,
        "the monitor releases its pipe when it ends"
    );
}

/// The monitor reads exactly the one byte that wakes it: of two bytes in the pipe the second one
/// stays, and the shutdown has the reason `Signal`.
///
/// Fixture trap: the rest is read through a copy of the read end that outlives the drop of the
/// instance. It reaches its end only after the write end is closed. The guard holds
/// `SIGNAL_WRITE_FD`, which that drop sets to -1.
#[test]
fn the_signal_monitor_consumes_exactly_the_one_byte_that_wakes_it() {
    use std::io::{Read, Write};
    let _guard = SignalFdTestGuard::new(-1);
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let probe = reader.try_clone().expect("fixture: a copy of the read end");
    (&writer)
        .write_all(b"XY")
        .expect("fixture: two bytes in the pipe");
    let shutdown = ShutdownFlag::new();

    watch_signal_pipe(SignalPipe { reader }, &shutdown);

    assert_eq!(
        shutdown.reason(),
        Some(ShutdownReason::Signal),
        "the byte wakes the monitor"
    );
    drop(writer);
    let mut rest = Vec::new();
    (&probe)
        .read_to_end(&mut rest)
        .expect("fixture: the rest of the pipe up to EOF");
    assert_eq!(
        rest, b"Y",
        "the monitor consumes exactly the one byte that wakes it"
    );
}

/// The handler leaves `errno` as it was, even if its `write` fails: the pipe has no reader any
/// more, and the `write` gives EPIPE.
///
/// Fixture trap: SIGPIPE is SIG_IGN during the cell, or the `write` would end the process. A
/// `write` to the same end shows EPIPE before. `errno` is read before the disposition is set back.
#[test]
fn the_signal_handler_leaves_errno_unchanged() {
    use std::io::Write;
    let lock = SignalFdLockHolder::new();
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    drop(reader);
    let _guard = lock.set_value(writer.as_raw_fd());
    // SAFETY: sets the disposition of SIGPIPE for this cell; the one before is set back below.
    let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    assert_ne!(prev, libc::SIG_ERR, "fixture: SIGPIPE to SIG_IGN");
    let direct = (&writer).write(b"X").map_err(|e| e.raw_os_error());
    assert_eq!(
        direct,
        Err(Some(libc::EPIPE)),
        "fixture: a write into this end fails with EPIPE"
    );
    // SAFETY: `__errno_location` returns the address of the errno of this thread.
    unsafe { *libc::__errno_location() = libc::ENOENT };

    signal_write_byte(libc::SIGTERM);
    let after = std::io::Error::last_os_error().raw_os_error();

    // SAFETY: sets the disposition of SIGPIPE back to the one before.
    let restored = unsafe { libc::signal(libc::SIGPIPE, prev) };
    assert_ne!(restored, libc::SIG_ERR, "fixture: SIGPIPE restored");
    assert_eq!(
        after,
        Some(libc::ENOENT),
        "the handler leaves errno unchanged"
    );
}

// -- The lock of the cells about signals --
//
// `SIGNAL_WRITE_FD` is global, and several cells set it. Under `cargo test`, which runs cells in
// parallel in one process, one cell could read the value of another, and a cell that panics without
// cleaning up would leave its value to the next.
//
// So `SIGNAL_FD_TEST_MUTEX` lets these cells run one after the other, and the drop of
// `SignalFdTestGuard` restores the value even after a panic. This needs no further crate.

static SIGNAL_FD_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct SignalFdTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: i32,
}

impl SignalFdTestGuard {
    /// Takes the lock, sets SIGNAL_WRITE_FD to `new_value` and remembers the value before. A lock
    /// poisoned by a cell that panicked is taken all the same: the drop of its guard has restored
    /// the value.
    fn new(new_value: i32) -> Self {
        let lock = SIGNAL_FD_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let prev = SIGNAL_WRITE_FD.swap(new_value, Ordering::SeqCst);
        SignalFdTestGuard { _lock: lock, prev }
    }
}

impl Drop for SignalFdTestGuard {
    fn drop(&mut self) {
        // Restores the value before, after a panic too.
        SIGNAL_WRITE_FD.store(self.prev, Ordering::SeqCst);
    }
}

/// The lock for cells that first create a pipe and then set SIGNAL_WRITE_FD to its write end, all
/// of it under the lock.
///
/// ⛔ The ORDER: first the lock, then `pipe_fds`, then `set_value`. With `pipe_fds()` BEFORE
/// `SignalFdTestGuard::new(write_fd)` another cell could create or close descriptors in between.
struct SignalFdLockHolder {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl SignalFdLockHolder {
    /// Only takes the lock; SIGNAL_WRITE_FD stays as it is.
    fn new() -> Self {
        let lock = SIGNAL_FD_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        SignalFdLockHolder { _lock: lock }
    }

    /// Sets SIGNAL_WRITE_FD and hands the lock on to the guard that restores it.
    fn set_value(self, value: i32) -> SignalFdTestGuard {
        let prev = SIGNAL_WRITE_FD.swap(value, Ordering::SeqCst);
        SignalFdTestGuard {
            _lock: self._lock,
            prev,
        }
    }
}

/// The lock for cells that call `pipe_fds()` or `install_signal_handler()` but do not set
/// SIGNAL_WRITE_FD themselves. They need it too: a number that one cell has just closed could be
/// given to a pipe of another, and `fcntl(F_GETFD)` on the "closed" number would find an open one
/// instead of EBADF (`signal_pipe_drop_clears_atomic_closes_the_read_end_and_keeps_the_write_end`).
///
/// ⛔ EVERY cell that calls `pipe_fds()`, `install_signal_handler()`, `SignalPipe::install()` or
/// `signal_write_byte()` MUST take the lock first, in one of three ways:
/// - `signal_subsystem_lock()` if it does not set SIGNAL_WRITE_FD;
/// - `SignalFdTestGuard::new(initial)` for a fixed value;
/// - `SignalFdLockHolder::new()` and then `set_value(value)` for the write end of a pipe created
///   under the lock.
///
/// ⛔ LIMIT: nothing but reading enforces this.
fn signal_subsystem_lock() -> std::sync::MutexGuard<'static, ()> {
    SIGNAL_FD_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Closes stderr (number 2) for cells about low numbers and restores it in its drop, after a panic
/// too; otherwise a cell that panics would leave stderr closed for the next.
struct StderrSaveGuard {
    saved_fd: libc::c_int,
}

impl StderrSaveGuard {
    /// Keeps a copy of stderr (dup) and closes number 2; the drop restores it (dup2) and closes the
    /// copy.
    fn new() -> Self {
        // SAFETY: dup of stderr, which is open in the test process; the result is checked below.
        let saved = unsafe { libc::dup(libc::STDERR_FILENO) };
        assert!(saved > 2, "StderrSaveGuard: dup must produce high fd");
        // SAFETY: closes number 2; the drop restores it.
        unsafe {
            libc::close(libc::STDERR_FILENO);
        }
        StderrSaveGuard { saved_fd: saved }
    }
}

impl Drop for StderrSaveGuard {
    fn drop(&mut self) {
        // SAFETY: dup2 of the copy, which this guard owns, to number 2, then close of the copy.
        unsafe {
            let _ = libc::dup2(self.saved_fd, libc::STDERR_FILENO);
            libc::close(self.saved_fd);
        }
    }
}

/// Marks the child process: if it is set, this process IS the one that checks.
const T3_CHILD_ENV: &str = "GATEWAY_TEST_T3_LOW_FD_CHILD";

/// Checks the name of a cell written in its code against the name of its thread, which is the full
/// path when cells run in parallel, so that a new name is noticed. With --test-threads=1 the thread
/// is called "main", and only the written name counts.
fn t3_verified_self_name(hardcoded: &str) -> String {
    match std::thread::current().name() {
        Some(n) if n != "main" => {
            assert_eq!(n, hardcoded, "hardcoded test name drifted");
            n.to_string()
        }
        _ => hardcoded.to_string(),
    }
}

/// Runs the OWN test binary again with --exact for one cell. In the child the descriptors are known
/// (stdin is null, stdout and stderr are pipes) and no other thread opens any, so the low number
/// that the cell needs is free for certain; in this process any file opened in parallel could take
/// it.
///
/// ⚠ Fixture trap: the check for "1 passed" is a DUTY. An --exact without a match ends with "0
/// passed" and exit 0.
fn t3_run_low_fd_probe_in_child(test_name: &str) {
    let exe = std::env::current_exe().expect("current_exe");
    let out = crate::test_support::output_of(
        std::process::Command::new(exe)
            .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
            .env(T3_CHILD_ENV, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("re-exec test binary"),
        "the re-executed test binary",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "child probe '{test_name}' failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "child must run exactly the one probe (0 matched = exit 0 trap): {stdout}"
    );
}

// -- The handler with the sentinel "uninstalled" (THREAT_MODEL §6.2) --

#[test]
fn signal_handler_sentinel_uninstalled_does_not_write() {
    // With SIGNAL_WRITE_FD == -1 (the sentinel "uninstalled", at first and after the drop)
    // `signal_write_byte` must NOT write.
    //
    // `install_signal_handler` publishes the write end BEFORE it sets the handlers. The other way
    // round, a signal between the two would meet -1, nothing would be written, and the signal would
    // be lost.
    //
    // ⛔ The sentinel is -1 and NOT 0, since 0 is a valid number: the kernel gives it out if stdin
    // is closed. A sentinel 0 would take a real descriptor for "uninstalled" and silently drop the
    // signal.

    // ⛔ First the guard, which takes the lock and sets -1, THEN `pipe_fds`; otherwise another cell
    // could come in between.
    let _guard = SignalFdTestGuard::new(-1);
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    let write_fd = writer.as_raw_fd();

    // The handler must write nothing.
    signal_write_byte(libc::SIGTERM);

    // The read end has NO data.
    unsafe {
        // Read without blocking.
        let flags = libc::fcntl(read_fd, libc::F_GETFL);
        libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        let mut buf = [0u8; 1];
        let n = libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1);
        assert!(
            n <= 0,
            "signal_write_byte must NOT write when fd==-1 (uninstalled sentinel), but read returned {n} bytes"
        );
    }

    // The counterpart: with the write end set the handler MUST write.
    SIGNAL_WRITE_FD.store(write_fd, Ordering::SeqCst);
    signal_write_byte(libc::SIGTERM);

    unsafe {
        let mut buf = [0u8; 1];
        let n = libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1);
        assert_eq!(
            n, 1,
            "signal_write_byte MUST write when fd is valid, but read returned {n}"
        );
    }

    // The ends close with `reader` and `writer`; the drop of the guard restores SIGNAL_WRITE_FD.
}

// -- The handler does the same for every signal --
//
// `signal_write_byte` does not use its argument; the cell shows that with five signals. ⛔ LIMIT: it
// does not show which signals reach the handler; `install_signal_handler` decides that.

#[test]
fn signal_write_byte_is_sig_agnostic() {
    // ⛔ First the lock, then `pipe_fds`, then `set_value` (see `SignalFdLockHolder`).
    let lock = SignalFdLockHolder::new();
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    let _guard = lock.set_value(writer.as_raw_fd());

    // Read without blocking.
    unsafe {
        let flags = libc::fcntl(read_fd, libc::F_GETFL);
        libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    // Three signals that the daemon handles, and two that it ignores.
    let signals = [
        libc::SIGTERM, // handled
        libc::SIGINT,  // handled
        libc::SIGQUIT, // handled
        libc::SIGUSR1, // ignored by the daemon
        libc::SIGUSR2, // ignored by the daemon
    ];
    for sig in signals {
        signal_write_byte(sig);
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1) };
        assert_eq!(
            n, 1,
            "signal_write_byte must write 1 byte for signal {sig}, got {n}"
        );
        assert_eq!(buf[0], b'X', "signal_write_byte writes 'X' marker");
    }

    // The guard restores SIGNAL_WRITE_FD; after that the ends close with `writer` and `reader`.
}

// -- should_signal_write: whether the handler writes, for each kind of number --

#[test]
fn should_signal_write_sentinel_uninstalled_is_false() {
    // -1 is the sentinel "uninstalled", at first and after the drop.
    assert!(!should_signal_write(-1));
}

#[test]
fn should_signal_write_fd_zero_is_true() {
    // 0 is a valid number, which the kernel gives out if stdin is closed. A check `> 0` would lose
    // the signal.
    assert!(should_signal_write(0));
}

#[test]
fn should_signal_write_fd_positive_is_true() {
    // Every positive number can be a descriptor.
    assert!(should_signal_write(1));
    assert!(should_signal_write(2));
    assert!(should_signal_write(42));
    assert!(should_signal_write(i32::MAX));
}

#[test]
fn should_signal_write_invalid_negative_is_false() {
    // A descriptor is never negative: nothing is written (fail-closed).
    assert!(!should_signal_write(-2));
    assert!(!should_signal_write(-100));
    assert!(!should_signal_write(i32::MIN));
}

// -- The drop of SignalPipe (THREAT_MODEL §6.2) --

/// What the drop does:
/// - 1: `SIGNAL_WRITE_FD` is -1, the sentinel.
/// - 2a: the WRITE END stays OPEN, so no `open()` can get its number, and a `write` to it gives
///   `EPIPE`, since there is no reader any more. A late byte of the handler is lost instead of
///   going into a foreign file.
/// - 2b: the READ END is closed (`EBADF`).
///
/// Fixture: the cell sets SIGPIPE to SIG_IGN itself and restores it after that; it does not rely on
/// the runtime for it.
///
/// ⛔ LIMIT: the order "sentinel BEFORE the close" is not checked here; it follows from the order in
/// the code.
#[test]
fn signal_pipe_drop_clears_atomic_closes_the_read_end_and_keeps_the_write_end() {
    // The guard holds the lock and restores the value after the cell.
    let _guard = SignalFdTestGuard::new(-1);

    let pipe = SignalPipe::install().expect("pipe install must succeed");
    let write_fd = SIGNAL_WRITE_FD.load(Ordering::SeqCst);
    let read_fd = pipe.reader.as_raw_fd();
    // The fixture checks itself: `install` publishes a descriptor. In the test process stdin,
    // stdout and stderr are open, so it is above 0.
    assert!(
        write_fd > 0,
        "install must publish write_fd > 0 (test sanity; production allows fd=0)"
    );
    assert!(
        read_fd > 0,
        "install must produce read_fd > 0 (test sanity)"
    );
    assert_ne!(read_fd, write_fd, "read_fd and write_fd must differ");

    drop(pipe);

    // 1: the sentinel.
    assert_eq!(
        SIGNAL_WRITE_FD.load(Ordering::SeqCst),
        -1,
        "drop must clear SIGNAL_WRITE_FD to -1 (uninstalled sentinel)"
    );

    // 2a: the write end stays open ...
    // SAFETY: F_GETFD only reads; a closed descriptor gives -1.
    let write_status = unsafe { libc::fcntl(write_fd, libc::F_GETFD) };
    assert!(
        write_status >= 0,
        "write_fd must stay open after drop (its number must not become reusable), got {write_status}"
    );
    // ... and a write to it fails with EPIPE, since there is no reader.
    // SAFETY: with SIGPIPE at SIG_IGN such a write gives EPIPE instead of ending the process; the
    // value before is restored below.
    let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    assert_ne!(prev, libc::SIG_ERR, "signal(SIGPIPE, SIG_IGN) must succeed");
    // SAFETY: write_fd is open (just checked); the buffer is one static byte.
    let written = unsafe { libc::write(write_fd, b"X".as_ptr().cast::<libc::c_void>(), 1) };
    let write_errno = std::io::Error::last_os_error().raw_os_error();
    // SAFETY: sets the disposition of SIGPIPE back to the one before.
    let restored = unsafe { libc::signal(libc::SIGPIPE, prev) };
    assert_ne!(restored, libc::SIG_ERR, "restoring SIGPIPE must succeed");
    assert_eq!(written, -1, "a write into the reader-less pipe must fail");
    assert_eq!(
        write_errno,
        Some(libc::EPIPE),
        "the failure must be EPIPE (read end closed), got {write_errno:?}"
    );

    // 2b: the read end is closed.
    let read_status = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
    let read_errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(read_status, -1, "read_fd must be closed after drop");
    assert_eq!(
        read_errno,
        Some(libc::EBADF),
        "closed read_fd must give EBADF, got {read_errno:?}"
    );

    // The drop of the guard restores SIGNAL_WRITE_FD.
}

/// After the drop NO new `open()` can get the old number of the write end, where a late handler
/// would then write into a foreign file.
///
/// The kernel gives out the lowest free number. The cell opens `/dev/null` again and again and
/// keeps all of them, until it is ABOVE the number of the write end; so every gap below was given
/// out once, and that number must not be among them.
///
/// The fixture checks itself: the write end MUST be open before the drop, and the cell MUST get
/// above its number. The bound of 4096 only keeps it from running for ever.
#[test]
fn signal_pipe_drop_keeps_the_write_end_so_its_number_cannot_be_reused() {
    use std::os::unix::io::AsRawFd;
    let _guard = SignalFdTestGuard::new(-1);

    let pipe = SignalPipe::install().expect("pipe install must succeed");
    let write_fd = SIGNAL_WRITE_FD.load(Ordering::SeqCst);
    // SAFETY: F_GETFD only reads the flags of the descriptor; a closed or negative one gives -1.
    let write_status = unsafe { libc::fcntl(write_fd, libc::F_GETFD) };
    assert!(
        write_status >= 0,
        "fixture: the write end {write_fd} is open before the drop (F_GETFD {write_status})"
    );
    drop(pipe);

    let mut held: Vec<std::fs::File> = Vec::new();
    let mut reached_beyond = false;
    for _ in 0..4096 {
        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        let fd = file.as_raw_fd();
        held.push(file);
        assert_ne!(
            fd, write_fd,
            "the number of the write end {write_fd} must not be given out anew after the drop"
        );
        if fd > write_fd {
            reached_beyond = true;
            break;
        }
    }
    assert!(
        reached_beyond,
        "FIXTURE CHECKS ITSELF: the sweep MUST go beyond the number of the write end {write_fd}"
    );
    drop(held);
}

// -- The write end does not block, the read end does --
//
// `proxy_signal.rs::set_write_end_nonblocking`, called by `pipe_fds`, sets O_NONBLOCK only on the
// write end (§I-14:write-non-blocking). The cells look at both ends right after `pipe_fds`.

#[test]
fn pipe_fds_write_fd_has_o_nonblock_set() {
    let _lock = signal_subsystem_lock();
    let (_reader, writer) = pipe_fds().expect("pipe must succeed");
    let flags = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL must succeed on valid fd");
    assert!(
        flags & libc::O_NONBLOCK != 0,
        "write_fd must have O_NONBLOCK set (against a DoS by a storm of signals), got flags \
         {flags:#x}"
    );
}

#[test]
fn pipe_fds_read_fd_is_blocking() {
    // The monitor waits in `read` for the signal. If the read end did not block, `read` would
    // return at once, and since every return stops the daemon, it would stop without a signal.
    let _lock = signal_subsystem_lock();
    let (reader, _writer) = pipe_fds().expect("pipe must succeed");
    let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL must succeed");
    assert!(
        flags & libc::O_NONBLOCK == 0,
        "read_fd must remain blocking (Monitor-Thread Signal-Wait), got flags {flags:#x}"
    );
}

// -- ensure_fd_above_stdio: numbers above 2 (§I-14:fd-above-stdio) --
//
// `proxy_signal.rs::ensure_fd_above_stdio` returns a number above 2 as it is, otherwise a copy from
// 3 on (`try_clone`, F_DUPFD_CLOEXEC). An `OwnedFd` is never -1.

/// A raw pipe of which one end has a number of at most 2, since the caller has closed number 2
/// before: (low end, other end). Each belongs to an `OwnedFd`, so none is closed by hand.
fn raw_pipe_with_a_low_end() -> (OwnedFd, OwnedFd) {
    use std::os::fd::FromRawFd;
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a local `[c_int; 2]`, and pipe(2) writes exactly two descriptors into it;
    // the result is checked.
    let pipe_ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(pipe_ret, 0, "raw pipe must succeed");
    // SAFETY: pipe(2) has just opened both numbers; from here on each belongs to an
    // `OwnedFd`.
    let (first, second) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let (low, high) = if fds[0] <= 2 {
        (first, second)
    } else {
        (second, first)
    };
    assert!(low.as_raw_fd() <= 2, "one fd must be <= 2");
    (low, high)
}

#[test]
fn ensure_fd_above_stdio_passes_through_high_fd() {
    let _lock = signal_subsystem_lock();
    // A number above 2 is returned as it is, without a copy. The ends of a real pipe have such
    // numbers here.
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    assert!(
        read_fd > 2,
        "test prereq: stdin/stdout/stderr open → fd > 2"
    );
    assert!(writer.as_raw_fd() > 2, "test prereq");

    // The same number comes back.
    let result = ensure_fd_above_stdio(OwnedFd::from(reader)).expect("must succeed for high fd");
    assert_eq!(
        result.as_raw_fd(),
        read_fd,
        "fd > 2 must pass through unchanged (no copy)"
    );
}

#[test]
fn ensure_fd_above_stdio_dups_low_fd_via_isolation() {
    if std::env::var_os(T3_CHILD_ENV).is_none() {
        // The parent: it judges by the exit code of the child and "1 passed". The check itself runs
        // in the child, with descriptors of its own.
        return t3_run_low_fd_probe_in_child(&t3_verified_self_name(
            "proxy::tests::signal::ensure_fd_above_stdio_dups_low_fd_via_isolation",
        ));
    }
    let _lock = signal_subsystem_lock();
    // A number of at most 2 gives a copy from 3 on. The cell closes stderr (number 2) and creates a
    // pipe, one end of which then gets that number.

    // Restores stderr, after a panic too.
    let _stderr_guard = StderrSaveGuard::new();

    // One end gets a number of at most 2, that of stderr.
    let (low, _high) = raw_pipe_with_a_low_end();
    let low_fd = low.as_raw_fd();

    // The copy has a number above 2.
    let copy = ensure_fd_above_stdio(low).expect("F_DUPFD_CLOEXEC must succeed");
    assert!(
        copy.as_raw_fd() > 2,
        "ensure_fd_above_stdio must produce fd > 2, got {}",
        copy.as_raw_fd()
    );
    // The original is closed: `ensure_fd_above_stdio` drops it.
    let probe = unsafe { libc::fcntl(low_fd, libc::F_GETFD) };
    assert_eq!(
        probe, -1,
        "original low_fd must be closed by ensure_fd_above_stdio"
    );
    // `copy` and `_high` close with their values; after that the drop of the guard restores stderr.
}

#[test]
fn ensure_fd_above_stdio_preserves_cloexec_on_dup() {
    // The copy has FD_CLOEXEC, so no program that is started inherits the signal pipe. F_DUPFD
    // would make it WITHOUT; `try_clone` uses F_DUPFD_CLOEXEC.

    if std::env::var_os(T3_CHILD_ENV).is_none() {
        // The parent: it judges by the exit code of the child and "1 passed". The check itself runs
        // in the child, with descriptors of its own.
        return t3_run_low_fd_probe_in_child(&t3_verified_self_name(
            "proxy::tests::signal::ensure_fd_above_stdio_preserves_cloexec_on_dup",
        ));
    }
    let _lock = signal_subsystem_lock();
    // Restores stderr, after a panic too.
    let _stderr_guard = StderrSaveGuard::new();

    // One end gets a number of at most 2, that of stderr.
    let (low, _high) = raw_pipe_with_a_low_end();

    // A copy with a number above 2 ...
    let copy = ensure_fd_above_stdio(low).expect("F_DUPFD_CLOEXEC must succeed");
    assert!(copy.as_raw_fd() > 2, "the copy must be > 2");

    // ... and with FD_CLOEXEC.
    let fd_flags = unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_GETFD) };
    assert!(fd_flags >= 0, "F_GETFD must succeed");
    assert!(
        fd_flags & libc::FD_CLOEXEC != 0,
        "the copy must have FD_CLOEXEC set (safe for fork+exec), got fd_flags {fd_flags:#x}"
    );
    // `copy` and `_high` close with their values; after that the drop of the guard restores stderr.
}

#[test]
fn ensure_fd_above_stdio_total_function_domain_bva() {
    let _lock = signal_subsystem_lock();
    // Both ends of a pipe, each above 2, come back without a copy. Numbers of at most 2 are checked
    // in `ensure_fd_above_stdio_dups_low_fd_via_isolation`. A number without an open descriptor,
    // such as i32::MAX, is no `OwnedFd` and so no input.
    let (reader, writer) = pipe_fds().expect("pipe must succeed");
    let read_fd = reader.as_raw_fd();
    let write_fd = writer.as_raw_fd();
    assert_eq!(
        ensure_fd_above_stdio(OwnedFd::from(reader))
            .unwrap()
            .as_raw_fd(),
        read_fd
    );
    assert_eq!(
        ensure_fd_above_stdio(OwnedFd::from(writer))
            .unwrap()
            .as_raw_fd(),
        write_fd
    );
}

// -- install_signal_handler returns a Result (THREAT_MODEL §6.2) --

#[test]
fn install_signal_handler_returns_result_type() {
    // On a system that works the installation succeeds. If it fails, the caller MUST abort the
    // start: `cli_boot.rs::boot_i11_signals` does that with exit 1, and
    // `cli_boot_runtime_tests.rs::boot_i11_signals_reports_a_failed_handler_install_and_a_lost_save`
    // checks it. Ignoring the Result would be a warning of the compiler (`#[must_use]`), which
    // clippy turns into an error.
    //
    // ⛔ The cell leaves two things behind in its process:
    // 1. the monitor thread, which waits in its `read` until a signal comes;
    // 2. the dispositions, which hold for the whole process.
    //
    // A cell that would need the state before must run in a process of its own.

    let _lock = signal_subsystem_lock();
    let shutdown = Arc::new(ShutdownFlag::new());
    let result = install_signal_handler(shutdown);
    // Here a pipe can be created.
    assert!(
        result.is_ok(),
        "install_signal_handler must succeed on a working system"
    );
}

// -- SIG_ERR is an error (A17 in THREAT_MODEL §6.2) --
//
// `proxy_signal.rs::install_one_signal` returns an error if signal(2) reports SIG_ERR. SIGKILL
// causes that for certain, since its disposition cannot be changed; the kernel refuses it, so
// nothing stays behind. Without the check the fn would return Ok.

#[test]
fn install_one_signal_sigkill_returns_err() {
    let _lock = signal_subsystem_lock();
    let handler = super::signal_write_byte as *const () as libc::sighandler_t;
    let result = super::install_one_signal(libc::SIGKILL, handler, "SIGKILL");
    assert!(
        result.is_err(),
        "install_one_signal(SIGKILL) must fail closed with SIG_ERR (POSIX: it cannot be caught)"
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "libc::signal(SIGKILL) returned SIG_ERR"
    );
}

// -- The lock of the cells after a panic --
//
// A cell that panics under the lock poisons it. All four ways to take it must work all the same:
// directly, `SignalFdTestGuard::new`, `SignalFdLockHolder::new` and `signal_subsystem_lock()`.
//
// ⛔ The cell leaves the lock poisoned for the rest of its process. The other cells stand that,
// since every way takes the inner value.
#[test]
fn signal_fd_test_mutex_poison_recovery_full_phase() {
    // 1. A panic under the lock poisons it. The lock is taken without `unwrap`, so that the panic
    // ALWAYS comes from here and never from a lock that was poisoned before.
    let result_a = std::panic::catch_unwind(|| {
        let _guard = SIGNAL_FD_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        panic!("delta.2 Phase 1 simulated panic for poison");
    });
    assert!(result_a.is_err(), "Phase 1: Test MUST panic");
    assert!(
        SIGNAL_FD_TEST_MUTEX.is_poisoned(),
        "Phase 1: SIGNAL_FD_TEST_MUTEX MUST be poisoned after panic"
    );

    // 2. Taken directly.
    let result_b = std::panic::catch_unwind(|| {
        let _guard = SIGNAL_FD_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        42_i32
    });
    assert!(
        result_b.is_ok(),
        "phase 2: a direct unwrap_or_else MUST give Ok when poisoned"
    );
    assert_eq!(result_b.unwrap(), 42);

    // 3. Through `SignalFdTestGuard::new`.
    let result_c = std::panic::catch_unwind(|| {
        let _guard = SignalFdTestGuard::new(-1);
        true
    });
    assert!(
        result_c.is_ok(),
        "phase 3: SignalFdTestGuard::new MUST work when poisoned"
    );
    assert!(result_c.unwrap());

    // 4. Through `SignalFdLockHolder::new`.
    let result_d = std::panic::catch_unwind(|| {
        let holder = SignalFdLockHolder::new();
        drop(holder);
        true
    });
    assert!(
        result_d.is_ok(),
        "phase 4: SignalFdLockHolder::new MUST work when poisoned"
    );
    assert!(result_d.unwrap());

    // 5. Through `signal_subsystem_lock()`.
    let result_e = std::panic::catch_unwind(|| {
        let _lock = signal_subsystem_lock();
        true
    });
    assert!(
        result_e.is_ok(),
        "phase 5: signal_subsystem_lock() MUST work when poisoned"
    );
    assert!(result_e.unwrap());
}

// -- The guard restores, the lock excludes, and many copies in a row --

/// The drop of `SignalFdTestGuard` restores SIGNAL_WRITE_FD, after a panic too; while the guard
/// lives, the new value is set.
#[test]
fn signal_fd_test_guard_drop_restores_on_panic() {
    // The value before the cell, read under the lock.
    let original = {
        let _lock = signal_subsystem_lock();
        SIGNAL_WRITE_FD.load(Ordering::SeqCst)
    };

    // It must differ from the values set below, or the cell would show nothing.
    assert_ne!(
        original, 0x1234_CAFE,
        "before: the original SIGNAL_WRITE_FD MUST be != the test value 0x1234_CAFE"
    );
    assert_ne!(
        original, 0xDEAD_BEEFu32 as i32,
        "before: the original SIGNAL_WRITE_FD MUST be != the test value 0xDEAD_BEEF"
    );

    // While the guard lives, the new value is set.
    let mid_value = std::panic::catch_unwind(|| {
        let _guard = SignalFdTestGuard::new(0x1234_CAFE);
        SIGNAL_WRITE_FD.load(Ordering::SeqCst)
        // The guard is dropped here, without a panic.
    });
    assert!(
        mid_value.is_ok(),
        "in between: the constructor of the guard MUST work"
    );
    assert_eq!(
        mid_value.unwrap(),
        0x1234_CAFE,
        "in between: SIGNAL_WRITE_FD MUST be == new_value during the guard (otherwise it protects \
         nothing)"
    );

    // The drop has restored it.
    let after_clean = {
        let _lock = signal_subsystem_lock();
        SIGNAL_WRITE_FD.load(Ordering::SeqCst)
    };
    assert_eq!(
        after_clean, original,
        "Post-Guard-Drop: SIGNAL_WRITE_FD MUST be restored to original after clean Drop"
    );

    // A drop after a panic restores it too.
    let result = std::panic::catch_unwind(|| {
        let _guard = SignalFdTestGuard::new(0xDEAD_BEEFu32 as i32);
        // The panic comes WHILE the guard lives.
        panic!("simulated panic during Guard scope");
    });

    assert!(result.is_err(), "Test MUST panic");

    let after_panic = {
        let _lock = signal_subsystem_lock();
        SIGNAL_WRITE_FD.load(Ordering::SeqCst)
    };
    assert_eq!(
        after_panic, original,
        "Post-Panic-Drop: SIGNAL_WRITE_FD MUST be restored even after panic in test body"
    );
}

/// Of 16 threads that want the lock at the same time never more than one holds it.
#[test]
fn signal_fd_test_mutex_serializes_parallel_acquire() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    let active_count = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..16)
        .map(|_| {
            let active = Arc::clone(&active_count);
            let max = Arc::clone(&max_active);
            std::thread::spawn(move || {
                let _lock = signal_subsystem_lock();
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                // The most threads seen under the lock at once.
                let mut current_max = max.load(Ordering::SeqCst);
                while now > current_max {
                    match max.compare_exchange(current_max, now, Ordering::SeqCst, Ordering::SeqCst)
                    {
                        Ok(_) => break,
                        Err(v) => current_max = v,
                    }
                }
                // Hold the lock long enough for the others to come.
                std::thread::sleep(std::time::Duration::from_millis(1));
                // Some work that the compiler does not leave out.
                let mut sum: u64 = 0;
                for k in 0..1000 {
                    sum = sum.wrapping_add(k);
                }
                std::hint::black_box(sum);
                active.fetch_sub(1, Ordering::SeqCst);
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread must complete");
    }

    let max_concurrent = max_active.load(Ordering::SeqCst);
    assert_eq!(
        max_concurrent, 1,
        "SIGNAL_FD_TEST_MUTEX serializes: the most at the same time MUST be 1, was {max_concurrent}"
    );
}

/// `ensure_fd_above_stdio` gives the same 1000 times in a row: a copy above 2 with
/// FD_CLOEXEC.
#[test]
fn ensure_fd_above_stdio_stress_1000_iter_deterministic() {
    if std::env::var_os(T3_CHILD_ENV).is_none() {
        // The parent: it judges by the exit code of the child and "1 passed". In the child no other
        // thread can take the number 0 while it is free.
        return t3_run_low_fd_probe_in_child(&t3_verified_self_name(
            "proxy::tests::signal::ensure_fd_above_stdio_stress_1000_iter_deterministic",
        ));
    }
    let _lock = signal_subsystem_lock();
    let mut success_count = 0;

    for _ in 0..1000 {
        // Keep a copy of stdin.
        // SAFETY: dup of number 0, which is open in the child (stdin is null); the result is
        // checked below.
        let saved = unsafe { libc::dup(0) };
        if saved < 0 {
            panic!("dup STDIN must succeed");
        }
        // Close number 0, so that the next `open` gets it.
        // SAFETY: closes number 0; EVERY branch below restores it with dup2(saved, 0).
        unsafe {
            libc::close(0);
        }

        // `open` gets the lowest free number, here 0.
        // SAFETY: the path is a static C string; open(2) returns a descriptor or -1, checked below.
        let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        if null_fd < 0 {
            // Restore stdin first.
            // SAFETY: `saved` is valid, since the dup has succeeded.
            unsafe {
                libc::dup2(saved, 0);
                libc::close(saved);
            }
            panic!("open /dev/null must succeed");
        }

        // The fixture checks itself: the number MUST be low, or the cell checks another branch.
        if null_fd > 2 {
            // Clean up before the panic.
            // SAFETY: `null_fd` and `saved` are both valid and belong to this cell.
            unsafe {
                libc::close(null_fd);
                libc::dup2(saved, 0);
                libc::close(saved);
            }
            panic!(
                "open(/dev/null) MUST give a low fd (<=2) for the test of the low path, real \
                 fd={null_fd}"
            );
        }

        // The check itself, with a low number.
        use std::os::fd::FromRawFd;
        // SAFETY: open(2) has just opened null_fd; from here on it belongs to an OwnedFd, which
        // closes it after an error too.
        let null_owned = unsafe { OwnedFd::from_raw_fd(null_fd) };
        // If the copy fails, `ensure_fd_above_stdio` has closed the original, and success_count
        // stays below 1000.
        if let Ok(copy) = ensure_fd_above_stdio(null_owned) {
            let new_fd = copy.as_raw_fd();
            if new_fd > 2 {
                success_count += 1;
            }
            // A copy by F_DUPFD would be above 2 too but WITHOUT FD_CLOEXEC, so that is checked as
            // well (`ensure_fd_above_stdio_preserves_cloexec_on_dup`).
            // SAFETY: F_GETFD only reads; new_fd belongs to `copy`.
            let cloexec_flags = unsafe { libc::fcntl(new_fd, libc::F_GETFD) };
            assert!(
                cloexec_flags >= 0,
                "F_GETFD on new_fd MUST succeed, real={cloexec_flags}"
            );
            assert_ne!(
                cloexec_flags & libc::FD_CLOEXEC,
                0,
                "FD_CLOEXEC MUST be set on new_fd (protects at fork+exec), got fd_flags \
                 {cloexec_flags:#x}"
            );
            // `copy` closes with its value.
        }

        // Restore stdin.
        // SAFETY: `saved` belongs to this round; dup2 restores number 0, and close frees the copy.
        unsafe {
            libc::dup2(saved, 0);
            libc::close(saved);
        }
    }

    assert_eq!(
        success_count, 1000,
        "every time: 1000 of 1000 ensure_fd_above_stdio MUST give new_fd > 2, real {success_count}"
    );
}
