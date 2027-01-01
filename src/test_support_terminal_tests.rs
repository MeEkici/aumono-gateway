//! Pseudo-terminals for the cells, and the cells about these helpers.
//! Included via `#[path]` in `test_support.rs` (`mod terminal`), which hands them on.

use super::*;

/// A pseudo-terminal in line mode with echo, as `openpty` makes it by default: `(master, slave)`.
/// `OwnedFd` closes both in every case, also when a panic unwinds. Both have `FD_CLOEXEC`: a child
/// gets only the end that the caller hands it as a descriptor, and as it does not hold the master,
/// the terminal hangs up when the cell closes it. Fixture trap: a child that another thread of the
/// process starts between `openpty` and `FD_CLOEXEC` inherits both ends; under nextest there is one
/// cell per process.
pub fn open_pty() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::{FromRawFd, OwnedFd};

    let mut master: libc::c_int = 0;
    let mut slave: libc::c_int = 0;
    // SAFETY: openpty gets valid pointers to two c_int and NULL for name, termios and winsize; the
    // result is checked.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "fixture: openpty");
    // SAFETY: both fds are new and belong to nobody else; `OwnedFd` closes them.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    close_on_exec(&master);
    close_on_exec(&slave);
    (master, slave)
}

/// Sets `FD_CLOEXEC` on `fd`: no child inherits it over an `exec`.
fn close_on_exec(fd: &std::os::fd::OwnedFd) {
    use std::os::fd::AsRawFd;

    // SAFETY: F_SETFD takes an open fd and a constant, no pointer; the result is checked.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    assert_eq!(rc, 0, "fixture: FD_CLOEXEC");
}

/// A pseudo-terminal as [`open_pty`] with `input` already typed: whoever gets the slave finds the
/// input there, whenever it reads and whether or not it ends before that. Fixture trap: without a
/// reader the terminal takes only what its buffer holds, and writing more blocks; `input` stays far
/// below that.
pub fn pty_with_input(input: &[u8]) -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    let (master, slave) = open_pty();
    type_at(&master, input);
    (master, slave)
}

/// The bytes that can be read at `fd` (`FIONREAD`); in the line mode of the slave only whole lines
/// count.
pub fn pending_input(fd: &std::os::fd::OwnedFd) -> libc::c_int {
    use std::os::fd::AsRawFd;

    let mut n: libc::c_int = 0;
    // SAFETY: FIONREAD writes exactly one c_int through a valid pointer; the result is checked.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &mut n as *mut libc::c_int) };
    assert_eq!(rc, 0, "fixture: FIONREAD");
    n
}

/// Types `bytes` at the master; for the slave that is input at the terminal.
pub fn type_at(master: &std::os::fd::OwnedFd, bytes: &[u8]) {
    use std::os::fd::AsRawFd;

    // SAFETY: the master is open; pointer and length are from the same slice.
    let written = unsafe { libc::write(master.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
    assert_eq!(
        usize::try_from(written).ok(),
        Some(bytes.len()),
        "fixture: the input is written"
    );
}

/// The line with which a command says that it waits for `gateway.lock`: the value the cells expect,
/// written independently of the program.
pub const LOCK_WAIT_NOTICE: &str =
    "info: gateway.lock is held by another gateway operation - waiting for it to finish";

/// Runs `gateway <args>` on a pseudo-terminal while the cell holds `gateway.lock` of `dir`, and
/// `config.toml` and `policy.json` are `{}`, which is neither a config nor a policy. When the
/// command says on stderr that it waits for the lock ([`LOCK_WAIT_NOTICE`]), the helper restores
/// both files and releases the lock. When `marker` is on stderr after that, it checks whether the
/// command holds the lock and then types `second`. It returns that check, the exit code, stdout and
/// stderr. Fixture trap: `marker` has to come after lock, config and policy, and the command has to
/// wait for input there; if it ended before, the check would not run. A command that reads config
/// or policy before the lock fails on them without `marker`; one that waits silently ends at the
/// deadline of the dialog.
pub fn run_cli_pty_behind_the_gateway_lock(
    dir: &std::path::Path,
    args: &[&str],
    marker: &str,
    second: &str,
) -> (bool, (i32, String, String)) {
    let config_path = dir.join(crate::cli_util::CONFIG_FILE);
    let policy_path = dir.join(crate::cli_util::POLICY_FILE);
    let config = std::fs::read(&config_path).expect("fixture: config.toml reads");
    let policy = std::fs::read(&policy_path).expect("fixture: policy.json reads");
    let lock = crate::cli_provider::acquire_gateway_lock_blocking(dir)
        .expect("fixture: the test takes gateway.lock first");
    std::fs::write(&config_path, "{}").expect("fixture: config.toml carries no config");
    std::fs::write(&policy_path, "{}").expect("fixture: policy.json carries no policy");
    assert!(
        crate::config::load(&config_path).is_err()
            && crate::policy_schema::Policy::parse("{}").is_err(),
        "fixture: `{{}}` is neither a config nor a policy"
    );
    let release = move |_: &str| {
        std::fs::write(config_path, config).expect("fixture: config.toml is restored");
        std::fs::write(policy_path, policy).expect("fixture: policy.json is restored");
        drop(lock);
        String::new()
    };
    let mut held = false;
    let check = |_: &str| {
        held = matches!(crate::cli_provider::try_acquire_gateway_lock(dir), Ok(None));
        second.to_string()
    };
    let outcome = crate::cli::test_helpers::run_cli_pty_dialog(
        dir,
        args,
        "",
        vec![
            crate::cli::test_helpers::PtyStep {
                marker: LOCK_WAIT_NOTICE,
                answer: Box::new(release),
            },
            crate::cli::test_helpers::PtyStep {
                marker,
                answer: Box::new(check),
            },
        ],
    );
    (held, outcome)
}

mod pty_tests {
    use std::os::fd::AsRawFd;

    /// Whether `fd` is closed on `exec` (`FD_CLOEXEC`).
    fn closes_on_exec(fd: &std::os::fd::OwnedFd) -> bool {
        // SAFETY: F_GETFD takes an open fd and a constant, no pointer; the result is checked.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "fixture: F_GETFD");
        flags & libc::FD_CLOEXEC != 0
    }

    /// The masters of pseudo-terminals that are open in this process: `/dev/ptmx` under
    /// `/proc/self/fd`.
    fn open_masters() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("fixture: the fds of the process list")
            .filter_map(Result::ok)
            .filter(|entry| {
                std::fs::read_link(entry.path())
                    .is_ok_and(|target| target == std::path::Path::new("/dev/ptmx"))
            })
            .count()
    }

    /// The children of this process, whichever thread started them.
    /// Fixture trap: a thread can end between listing and reading; it then adds nothing.
    fn children() -> Vec<libc::pid_t> {
        std::fs::read_dir("/proc/self/task")
            .expect("fixture: the tasks of the process list")
            .filter_map(Result::ok)
            .flat_map(|task| {
                std::fs::read_to_string(task.path().join("children"))
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(|pid| pid.parse::<libc::pid_t>().expect("fixture: a child pid"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Whether `pid` has ended: state `Z` in `/proc/<pid>/stat`.
    fn ended(pid: libc::pid_t) -> bool {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .expect("fixture: the stat of the child reads");
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z'))
    }

    /// No child inherits an end of `open_pty`: both have `FD_CLOEXEC`.
    #[test]
    fn open_pty_marks_both_ends_close_on_exec() {
        let (master, slave) = super::open_pty();
        assert_eq!(
            (closes_on_exec(&master), closes_on_exec(&slave)),
            (true, true)
        );
    }

    /// The input of `pty_with_input` is in the terminal before there is a reader. Fixture trap: the
    /// line goes from the master to the input of the slave asynchronously; the wait for it is
    /// bounded.
    #[test]
    fn pty_with_input_puts_the_input_in_the_terminal_before_any_reader() {
        let (_master, slave) = super::pty_with_input(b"y\n");
        super::wait_until("the line reaches the input of the slave", || {
            super::pending_input(&slave) == 2
        });
    }

    /// A line longer than the buffer of the kernel reaches a reader in line mode without echo only
    /// with its start: 4 095 bytes and the line end. Fixture trap: without a reader, writing more
    /// than the buffer blocks. So reader and writer have threads of their own, and the wait for
    /// both is bounded.
    #[test]
    fn a_terminal_line_over_the_kernel_buffer_reaches_the_reader_cut() {
        use std::io::BufRead;
        use std::os::fd::AsRawFd;

        let (master, slave) = super::open_pty();
        // SAFETY: tcgetattr and tcsetattr take the open fd of the slave and a pointer to a local
        // termios; the results are checked.
        unsafe {
            let mut mode: libc::termios = std::mem::zeroed();
            assert_eq!(
                libc::tcgetattr(slave.as_raw_fd(), &mut mode),
                0,
                "fixture: tcgetattr"
            );
            mode.c_lflag &= !libc::ECHO;
            assert_eq!(
                libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &mode),
                0,
                "fixture: tcsetattr"
            );
        }
        let line = [vec![b'x'; 5000], vec![b'\n']].concat();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            std::io::BufReader::new(std::fs::File::from(slave))
                .read_until(b'\n', &mut got)
                .map(|_| got)
        });
        let writer = std::thread::spawn(move || {
            super::type_at(&master, &line);
            master
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !(reader.is_finished() && writer.is_finished()) {
            assert!(
                std::time::Instant::now() < deadline,
                "reading and writing the line end within 10 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let got = reader
            .join()
            .expect("the reader ends")
            .expect("the line reads");
        let _master = writer.join().expect("the writer ends");
        assert_eq!(
            (
                got.len(),
                got.last(),
                got.iter().filter(|&&b| b == b'x').count()
            ),
            (4096, Some(&b'\n'), 4095),
            "the reader gets 4 095 bytes and the line end"
        );
    }

    /// After a run on a pseudo-terminal none stays open in the test process.
    /// Fixture trap: on the empty home the child ends without reading.
    #[test]
    fn a_pty_run_leaves_no_terminal_open() {
        let dir = super::tempdir().expect("fixture: tempdir");
        let (code, _, _) =
            crate::cli::test_helpers::run_cli_pty(dir.path(), &["pin", "anthropic"], "");
        assert_eq!(code, 1, "fixture: the empty home ends the command");
        assert_eq!(
            open_masters(),
            0,
            "no terminal stays open in the test process"
        );
    }

    /// If a staged run unwinds at the prompt, it closes its master, and the child has none: no
    /// pseudo-terminal stays open in the test process, the terminal hangs up, and the child ends
    /// and does not wait for input. Fixture trap: the counter and the list of children see the
    /// whole process; under nextest there is one cell per process. The child that ended stays in
    /// state `Z`, since nobody reaps it. At the deadline the cell kills the child before it fails,
    /// so no child is left waiting.
    #[test]
    fn a_staged_run_that_unwinds_at_the_prompt_leaves_no_terminal_and_no_waiting_child() {
        let dir = super::tempdir().expect("fixture: tempdir");
        let home = dir.path().join("home");
        assert_eq!(
            (open_masters(), children()),
            (0, Vec::new()),
            "fixture: no terminal and no child before the run"
        );

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::cli::test_helpers::run_cli_pty_staged(
                &home,
                &["init"],
                "",
                "Passphrase: ",
                || panic!("the cell fails at the prompt"),
                "",
            )
        }));

        let payload = unwound.expect_err("fixture: the run unwinds");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"the cell fails at the prompt"),
            "fixture: the run unwinds from between"
        );
        assert_eq!(
            open_masters(),
            0,
            "no terminal stays open in the test process"
        );
        let kids = children();
        assert_eq!(
            kids.len(),
            1,
            "fixture: the run started one child: {kids:?}"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !ended(kids[0]) {
            if std::time::Instant::now() >= deadline {
                // SAFETY: kill(2) takes a pid and a signal, no pointer; the cell fails after it in
                // any case.
                unsafe { libc::kill(kids[0], libc::SIGKILL) };
                panic!("the child still waits on its terminal");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
