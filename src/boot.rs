// The door into the library: `run_process` is the ONLY public symbol of the crate (re-exported in
// lib.rs). It hardens the process in a fixed order and calls the command only then; an embedder
// reaches the commands through this door and no other way (I-45c, I-49).
//
// The hardening fns sit at the boundary: a diagnosis and exit(1) instead of a `Result`. The cells
// at the built program prove their effect (cli_process_hardening_tests.rs, `e2e_i45c_*` and
// `e2e_i49_*`); no cell does so in its own process.

use crate::report::diag;

/// Keeps the memory of the process from being read (I-45 (c)), for the whole process, fail-closed.
///
/// - `PR_SET_DUMPABLE=0`: no core dump, and no `ptrace` attach by a non-root process that begins
///   after this call. It also holds with a pipe in `core_pattern`, which ignores `RLIMIT_CORE`.
/// - `RLIMIT_CORE={0,0}`: redundant next to it, but it survives execve and so also protects a
///   child, for which execve sets the dumpable flag back to 1.
///
/// Without this protection NO command runs: `init` too holds private signing keys in memory.
///
/// LIMIT (THREAT_MODEL F14): it takes effect from the first instruction of the process, after ld.so
/// and the runtime. Whoever controls the START (LD_PRELOAD, PTRACE_TRACEME across execve, a
/// wrapper) has access before that and reads the secrets anyway. It protects a long-running daemon
/// against a neighbour with the same uid that is compromised LATER; the cell proves this state, not
/// the window at the start. Root is refused elsewhere (`enforce_refuse_root`, I-49).
///
/// The error arms are out of reach with valid arguments (lowering `RLIMIT_CORE` needs no
/// privilege); only seccomp or LD_PRELOAD force them, which is the limit above.
/// The effect: cli_process_hardening_tests.rs::e2e_i45c_daemon_undumpable_and_core_limit_zero. No
/// cell calls it in process, since it would harden the test runner itself.
///
/// The first statement of `run_process` and so of the program, as `main` calls only this door:
/// before the arguments are read and before any thread starts. The only exec in the program is that
/// of `gateway run` (`cli_door_run.rs::cmd_run`): it resets the dumpable flag, and the started
/// program inherits the hard `RLIMIT_CORE` 0.
// §I-45:key-root-architecture (c)
fn set_process_undumpable() {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0): constant, documented arguments (prctl(2)), no pointer; its
    // only effect is a flag of the process. The result, 0 or -1, is handled in full.
    #[expect(unsafe_code, reason = "std has no way to set PR_SET_DUMPABLE")]
    let r = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if r != 0 {
        diag!(
            "fatal: prctl(PR_SET_DUMPABLE, 0) failed — refusing to run without coredump protection"
        );
        std::process::exit(1);
    }
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads the struct only during the call; the pointer is to a local, fully
    // initialized value on the stack. Lowering to 0 needs no privilege (getrlimit(2)). The result,
    // 0 or -1, is handled.
    #[expect(unsafe_code, reason = "std has no way to set RLIMIT_CORE")]
    let r = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if r != 0 {
        diag!(
            "fatal: setrlimit(RLIMIT_CORE, 0) failed — refusing to run without coredump protection"
        );
        std::process::exit(1);
    }
}

/// Makes the allocator take each block of 1 MiB or more from the system on its own and give it back
/// when it is freed (glibc, mallopt(3) `M_MMAP_THRESHOLD`). Without that glibc raises the threshold
/// with every such block that comes back, up to 32 MiB, and then keeps what large requests have
/// used, for many threads separately: the daemon would hold that memory until it ends.
///
/// mallopt may only run while there is no other thread; [`run_process`] calls it before any. Its
/// result does not matter: if it failed, the daemon would only keep more memory.
/// The effect: `cli_long_run_tests.rs::large_requests_do_not_stay_in_the_memory_of_the_daemon`.
#[expect(unsafe_code, reason = "std has no way to set the allocator (mallopt)")]
fn return_large_blocks() {
    const FROM: libc::c_int = 1024 * 1024;
    // SAFETY: mallopt with a constant parameter and a constant value, no pointer; no other thread
    // runs yet (see above). Its only effect is a setting of the allocator.
    let _ = unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, FROM) };
}

/// Lets every thread take its small blocks from the same arena (glibc, mallopt(3) `M_ARENA_MAX`).
/// Without that glibc gives threads that run at the same time arenas of their own, up to eight for
/// each core, and each arena keeps what was freed in it: a merge that loads the chain in the thread
/// of a connection would leave its size behind in one arena after the other.
///
/// As for [`return_large_blocks`], no other thread may run yet, and the result does not matter.
/// The effect: `cli_long_run_tests.rs::merges_do_not_stay_in_the_memory_of_the_daemon`.
#[expect(unsafe_code, reason = "std has no way to set the allocator (mallopt)")]
fn share_one_arena() {
    // SAFETY: mallopt with a constant parameter and a constant value, no pointer; no other thread
    // runs yet (see above). Its only effect is a setting of the allocator.
    let _ = unsafe { libc::mallopt(libc::M_ARENA_MAX, 1) };
}

/// Sets the umask 0o077 (I-49 (4)): a file or directory created without an explicit mode belongs to
/// its owner alone. It is a second layer; the explicit modes stay decisive (`write_file_0600`,
/// `prepare_init_home`, the chmod of the socket, I-16), and 0o077 takes nothing from 0600 or 0700.
///
/// umask(2) never fails, so there is no error arm. The result is the umask of the caller, which
/// `gateway run` gives back to the program ([`CallerUmask`]). It holds for the whole process,
/// before any file is created.
#[expect(unsafe_code, reason = "std has no way to call umask(2)")]
fn set_restrictive_umask() -> CallerUmask {
    // SAFETY: umask(0o077) with a constant argument, no pointer, no error (umask(2)); its only
    // effect is an attribute of the process.
    CallerUmask(unsafe { libc::umask(0o077) })
}

/// The umask `gateway` was called with; in the program only [`set_restrictive_umask`] builds it.
/// `gateway run` restores it before it starts the program (`cli_door_run.rs::cmd_run`), so the
/// program creates its files as it would without the gateway.
pub(crate) struct CallerUmask(libc::mode_t);

impl CallerUmask {
    /// Sets the umask of the process back to that of the caller.
    #[expect(unsafe_code, reason = "std has no way to call umask(2)")]
    pub(crate) fn restore(self) {
        // SAFETY: umask(2) with the value umask(2) itself returned; no pointer, no error; its only
        // effect is an attribute of the process.
        unsafe {
            libc::umask(self.0);
        }
    }

    /// Fixture access: a umask for cells that call the dispatcher in process and start no program.
    #[cfg(test)]
    pub(crate) fn for_test(mode: libc::mode_t) -> Self {
        Self(mode)
    }
}

/// Takes the global flag `--allow-root` out of the arguments, ONLY at position 1:
/// `gateway [--allow-root] [--home <path>] <cmd> ...` (`--home` is as strict, cli.rs::run).
///
/// A search through all arguments would take a VALUE `--allow-root` of a command, such as the name
/// of a secret, for the override. A flag at another place stays in the arguments; the refusal names
/// the right place. Total: short or empty arguments come back unchanged, with `false`.
fn strip_allow_root_flag(args: &[String]) -> (Vec<String>, bool) {
    match args {
        [program, flag, rest @ ..] if flag == "--allow-root" => {
            let mut filtered = Vec::with_capacity(rest.len().saturating_add(1));
            filtered.push(program.clone());
            filtered.extend_from_slice(rest);
            (filtered, true)
        }
        _ => (args.to_vec(), false),
    }
}

// -- Refusing root (I-49 (1)) --

/// The overflow uid (the kernel default of `kernel.overflowuid`, user_namespaces(7)): every account
/// without a mapping in the user namespace shows up as this one. In a process that runs with it,
/// each such account looks like its own, and no comparison of uids tells them apart.
const OVERFLOW_UID: u32 = 65534;

/// What the policy for root decides (I-49 (1)). The program can reach all four.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum RootAction {
    /// Not root: go on.
    Proceed,
    /// Root with `--allow-root`: go on, with a warning ([`enforce_refuse_root`]) and a record
    /// (`cli_boot_chain.rs::book_root_override`).
    WarnOverride,
    /// Root without the override: refuse, fail-closed.
    Refuse,
    /// One of the three uids is the overflow uid: refuse, fail-closed, without an override.
    RefuseOverflowUid,
}

/// The three uids of the process ([`read_resuids`]), each under its name: as numbers they could be
/// swapped.
#[derive(Clone, Copy)]
pub(crate) struct Resuids {
    pub(crate) real: u32,
    pub(crate) effective: u32,
    pub(crate) saved: u32,
}

impl Resuids {
    /// Whether ANY of the three is 0. The effective uid alone would miss a setuid process in which
    /// only the real or the saved uid is 0.
    pub(crate) fn any_zero(self) -> bool {
        self.contains(0)
    }

    fn contains(self, uid: u32) -> bool {
        [self.real, self.effective, self.saved].contains(&uid)
    }
}

impl std::fmt::Display for Resuids {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "uid real:{} effective:{} saved:{}",
            self.real, self.effective, self.saved
        )
    }
}

/// Decides about root (`INVARIANTS` I-49 (1)), pure and total: the uids are handed in, so cells
/// check it without root. The anchor of I-49 (1) is at [`enforce_refuse_root`]
/// (MATRIX_RULES §V.13).
/// - The overflow uid at any of the three places: refuse, before the policy for root and without an
///   override, also next to a uid 0.
/// - Any uid 0: refuse, unless `--allow-root` lifts it for this one call.
fn decide_root_action(uids: Resuids, allow_root: bool) -> RootAction {
    if uids.contains(OVERFLOW_UID) {
        RootAction::RefuseOverflowUid
    } else if !uids.any_zero() {
        RootAction::Proceed
    } else if allow_root {
        RootAction::WarnOverride
    } else {
        RootAction::Refuse
    }
}

/// Reads the three uids with getresuid(2). `Err` only when the call itself fails: with valid
/// pointers that is out of reach (EFAULT is the only documented error) and only seccomp forces it,
/// so no cell covers this arm. The callers end on it: [`enforce_refuse_root`], and
/// `cli_boot.rs::boot_i4_audit` for the record of the override
/// (`cli_boot_chain.rs::book_root_override`).
pub(crate) fn read_resuids() -> Result<Resuids, String> {
    let mut uids = Resuids {
        real: 0,
        effective: 0,
        saved: 0,
    };
    // SAFETY: three valid, initialized `&mut` to uid_t; getresuid(2) writes exactly these three.
    // The result, 0 or -1, is handled in full.
    #[expect(unsafe_code, reason = "std has no way to call getresuid(2)")]
    let rc = unsafe { libc::getresuid(&mut uids.real, &mut uids.effective, &mut uids.saved) };
    if rc != 0 {
        return Err("getresuid failed".to_string());
    }
    Ok(uids)
}

/// Refuses root (I-49 (1)) BEFORE any access to a file or a passphrase, for EVERY command, `status`
/// and `help` included: nothing tells commands apart before the hardening. It also refuses the
/// overflow uid, without an override.
///
/// [`decide_root_action`] decides; here are only the call to the kernel and the effect. It runs
/// after the arguments are read, since `--allow-root` is one of them; no file and no secret is
/// touched before it.
// §I-49:process-isolation (1)
fn enforce_refuse_root(allow_root: bool) {
    let uids = match read_resuids() {
        Ok(uids) => uids,
        Err(e) => {
            diag!("fatal: {e} — refusing to run without privilege check");
            std::process::exit(1);
        }
    };
    match decide_root_action(uids, allow_root) {
        RootAction::Proceed => {}
        RootAction::WarnOverride => {
            diag!("WARNING: running with root privileges via --allow-root override — UNSAFE");
        }
        RootAction::Refuse => {
            diag!("fatal: refusing to run as root ({uids})");
            diag!("hint:  run as a non-root user, or pass --allow-root as first argument");
            std::process::exit(1);
        }
        RootAction::RefuseOverflowUid => {
            diag!("fatal: refusing to run as the overflow uid {OVERFLOW_UID} ({uids})");
            diag!(
                "hint:  {OVERFLOW_UID} stands for every unmapped account (and nobody) - run under an account of your own that this user namespace maps"
            );
            std::process::exit(1);
        }
    }
}

/// The only public door of the crate (re-exported as `gateway::run_process`): it hardens the
/// process in a fixed order and then runs the command.
/// 1. The memory cannot be read, before anything else (I-45c).
/// 2. The restrictive umask, before any file is created (I-49 (4)).
/// 3. The allocator gives large blocks back (I-12) and has one arena for all threads (I-11), before
///    any thread starts.
/// 4. The hook that reports the reason of a panic and ends the process (`abort.rs::install`).
/// 5. The arguments; one that is no UTF-8 ends the process.
/// 6. `--allow-root` is taken out, then root is refused, before any access to a file or a
///    passphrase (I-49 (1)).
/// 7. The command.
///
/// It returns the exit code of the command, or 1 when a result did not reach stdout
/// (`report.rs::finish`); `main` ends the process with it. All other modules are private to the
/// crate (lib.rs), so no other way leads to the commands.
pub fn run_process() -> i32 {
    set_process_undumpable();
    let caller_umask = set_restrictive_umask();
    return_large_blocks();
    share_one_arena();
    crate::abort::install();
    let args: Vec<String> = std::env::args_os()
        .map(|a| {
            a.into_string().unwrap_or_else(|_| {
                diag!("fatal: non-UTF-8 argument");
                std::process::exit(1);
            })
        })
        .collect();
    let (args, allow_root) = strip_allow_root_flag(&args);
    enforce_refuse_root(allow_root);

    crate::report::finish(crate::cli::run(&args, caller_umask))
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod tests;
