//! Module tests of the hardening of the process with the built program: the daemon locks the pages
//! of its keys, or warns, and leaves no core dump; `root` is refused before any access to a file,
//! except with `--allow-root`, which is recorded; the environment is filtered, the umask is 0077,
//! and the overflow uid never runs.
//! Included via `#[path]` in `cli_tests.rs` (`mod process_hardening`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// The locked pages (VmLck) of a process in kB, from /proc/<pid>/status.
fn read_vmlck_kb(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("proc status must be readable for own child");
    let line = status
        .lines()
        .find(|l| l.starts_with("VmLck:"))
        .expect("VmLck line must exist");
    line.split_whitespace()
        .nth(1)
        .expect("VmLck value")
        .parse::<u64>()
        .expect("VmLck must be numeric")
}

/// I-45 (b): the RUNNING daemon keeps the pages of its keys locked (secret store, kill switch,
/// chain), which shows as VmLck >= 4 kB in /proc/<pid>/status once it reports "ready"; and if the
/// locking succeeds, it warns about no key. The sum does not tell the three locks apart; which
/// bytes are locked is shown by `cli_daemon_boot_tests.rs::rt1_locks_the_bytes_of_its_three_keys`.
/// Fixture trap: the cell measures only after the line "ready", since the socket file is there
/// before the key of the kill switch is locked. VmLck is a sum over the process, so the assert
/// checks >= and not ==.
#[test]
fn e2e_i45b_daemon_locks_the_pages_of_its_keys() {
    let passphrase = "i45b-mlock-e2e-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    e2e_confirm_policy(home, passphrase);

    let child = start_daemon_with_socket(home, passphrase);
    let stdout = child.take_stdout().expect("stdout of the daemon");
    let (sender, lines) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let ready_line = format!("gateway v{VERSION} ready");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) if line == ready_line => break,
            Ok(_) => {}
            Err(e) => panic!("the daemon reports ready within 60 s: {e}"),
        }
    }
    let vmlck_kb = read_vmlck_kb(child.id());
    // SIGTERM comes BEFORE the assert, so a failing assert leaves no daemon behind.
    // SAFETY: kill(pid, SIGTERM) for the own child.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let output = child.wait_with_output();
    reader.join().expect("the reader of stdout ends");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        vmlck_kb >= 4,
        "the running daemon holds >= 4 kB locked (key pages), got {vmlck_kb} kB"
    );
    assert!(
        !stderr.contains("warning: mlock unavailable"),
        "with mlock available the boot warns about no key: {stderr}"
    );
}

/// If mlock fails (RLIMIT_MEMLOCK=0), the start must NOT be blocked: it warns about each key and
/// reports `swap_protect` as unavailable. The cell waits until the daemon is up, so it would fail
/// if the program refused to start instead.
#[test]
fn e2e_i45b_mlock_denied_warns_and_daemon_runs() {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let passphrase = "i45b-mlock-warn-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    e2e_confirm_policy(home, passphrase);

    let mut cmd = Command::new(gateway_bin());
    cmd.args(["start"])
        .env("GATEWAY_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY (pre_exec): runs in the child between fork and exec; setrlimit is async-signal-safe
    // and concerns only the child.
    unsafe {
        cmd.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = DaemonGuard::spawn(&mut cmd);
    child
        .take_stdin()
        .expect("stdin")
        .write_all(format!("{passphrase}\n").as_bytes())
        .expect("write passphrase");

    // The daemon HAS to come up although mlock failed.
    let sock = home.join(crate::cli_util::SOCKET_FILE);
    let start = std::time::Instant::now();
    loop {
        if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("daemon must run despite mlock failure (warn line), exited: {st:?}");
        }
        if start.elapsed().as_secs() > 60 {
            panic!("daemon did not come up within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // SAFETY: kill(pid, SIGTERM) for the own child.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let out = child.wait_with_output();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_line(&stdout, "  swap_protect:   unavailable");
    for warning in [
        "warning: mlock unavailable - secret-store key pages may swap to disk; consider encrypted swap",
        "warning: mlock unavailable - kill-switch signing key pages may swap to disk",
        "warning: mlock unavailable - audit chain key pages may swap to disk",
    ] {
        assert_line(&stderr, warning);
    }
}

// I-45 (c) with the REAL daemon, which holds the long-lived keys in memory (THREAT_MODEL F14). The
// hardening comes in `boot.rs::run_process` before the arguments are read, so it holds for EVERY
// command; the cell measures the daemon, since its files in /proc can be read safely once its
// socket is there. It only reads the values before the daemon is killed and checks them afterwards,
// so a failing assert leaves no daemon behind. The daemon is killed and not stopped: the exit code
// of a shutdown is the subject of other cells.
//
// The expected values come from the kernel and not from the program: with proc(5) the files of
// /proc/<pid>/ belong to root:root if the dumpable attribute is not 1, and /proc/<pid>/limits shows
// the limits ("Max core file size 0 0"); with prctl(2) the value 0 is SUID_DUMP_DISABLE. The run
// must not be root, or the owner 0 would say nothing.
//
// LIMIT: the owner is 0 for the dumpable values 0 and 2, so the cell does not tell 2
// (SUID_DUMP_ROOT) from 0.
//
// The hard RLIMIT_CORE of the test run has to be above 0, which is checked BEFORE the start;
// otherwise the measured {0,0} would be inherited and not set by the daemon.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i45c_daemon_undumpable_and_core_limit_zero() {
    let test_uid = unsafe { libc::getuid() };
    assert_ne!(
        test_uid, 0,
        "environ-owner discriminator requires a non-root test run"
    );

    let passphrase = "i45c-hardening-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "gateway init must succeed: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-i45c-key\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    // Only if the hard limit of the test run is above 0 does a {0,0} measured later come from the
    // setrlimit of the daemon.
    let mut ambient = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the local, fully initialized rlimit; the result, 0 or -1,
    // is handled.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut ambient) };
    assert_eq!(rc, 0, "getrlimit(RLIMIT_CORE) must succeed");
    assert_ne!(
        ambient.rlim_max, 0,
        "ambient hard RLIMIT_CORE already 0 — daemon {{0,0}} would be inherited, \
             not attributable to setrlimit; run with nonzero ambient core hard-limit"
    );

    let child = start_daemon_with_socket(home, passphrase);
    let pid = child.id();

    // Only READ here, without a panic; the checks come after the kill.
    let environ_owner_uid = std::fs::metadata(format!("/proc/{pid}/environ"))
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap_or(u32::MAX);
    let core_line = std::fs::read_to_string(format!("/proc/{pid}/limits"))
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap_or("<limits line missing>")
        .to_string();

    // Kill and reap the daemon; its exit code does not matter here.
    drop(child);

    assert_eq!(
        environ_owner_uid, 0,
        "daemon must be undumpable (PR_SET_DUMPABLE=0, proc(5): \
             /proc/<pid>/environ owner root) — got owner uid {environ_owner_uid}, \
             test uid {test_uid}"
    );
    // On Linux the line "Max core file size" of /proc/<pid>/limits always has the unit "bytes" at
    // its end.
    let fields: Vec<&str> = core_line.split_whitespace().collect();
    assert!(
        fields.ends_with(&["0", "0", "bytes"]),
        "RLIMIT_CORE must be {{0,0}} (soft+hard) — /proc/<pid>/limits line: {core_line:?}"
    );
}

// -- I-49 (1): refusing root, `--allow-root`, the umask and the filter of the environment --
// Real runs with uid 0 in an unprivileged user namespace (`unshare -r`, user_namespaces(7)): in it
// getresuid() REALLY gives (0,0,0) to the process, so nothing is mocked. Without a mapping
// (`unshare -U`) the process runs with the overflow uid. If such a namespace cannot be created, the
// cells fail and are not skipped.

fn assert_unshare_userns_available() {
    let out = crate::test_support::output_of(
        std::process::Command::new("unshare")
            .args(["-r", "id", "-u"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("unshare(1) must be spawnable (util-linux required for I-49 E2E)"),
        "unshare -r id -u",
    );
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(
        out.status.success() && uid == "0",
        "unshare -r must map to uid 0 (got status {:?}, uid {uid:?}) — \
             unprivileged user namespaces required for I-49 root E2E",
        out.status.code()
    );
}

/// The mapping of the user namespace for `run_cli_unshare`.
enum UserNs {
    /// `unshare -r`: the own account as uid 0.
    OwnAsRoot,
    /// `unshare -U` without a mapping: the process runs with the overflow uid.
    Unmapped,
}

/// Like `run_cli`, but in a user namespace (`unshare -r` or `unshare -U`).
fn run_cli_unshare(
    userns: UserNs,
    dir: &Path,
    cli_args: &[&str],
    stdin_input: &str,
) -> (i32, String, String) {
    use std::process::{Command, Stdio};

    let bin = gateway_bin();
    // The environment has only PATH, for finding `unshare`, and GATEWAY_HOME, so nothing of the
    // test run, such as LD_PRELOAD, reaches the child.
    let path = std::env::var("PATH").unwrap_or_default();
    let mut child = Command::new("unshare")
        .arg(match userns {
            UserNs::OwnAsRoot => "-r",
            UserNs::Unmapped => "-U",
        })
        .arg(&bin)
        .args(cli_args)
        .env_clear()
        .env("PATH", path)
        .env("GATEWAY_HOME", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn unshare gateway");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, stdin_input.as_bytes());
    }
    let output = crate::test_support::output_of(child, &format!("unshare gateway {cli_args:?}"));
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Like `run_cli_unshare`, but in a root directory of its own: `unshare -r -m` mounts `/usr`,
/// `/lib`, `/lib64` and `/bin`, as far as they are there, and the program below `root` in a mount
/// namespace of its own and goes in with `chroot`. `root` belongs to the account of the test and
/// has 0700, so it is uid 0 in the namespace, and `/` passes the check of the parent directories.
/// `home` is the path of the home inside this root.
/// Fixture trap: without a root of its own, the `/` of the host belongs to the overflow uid in the
/// namespace, and every home is refused. The propagation is private on purpose: if a bind mount got
/// into the namespace of the host, removing the temporary directory would go down into the mounted
/// directories of the host.
#[cfg(feature = "mock-connector")]
fn run_cli_unshare_rooted(
    root: &Path,
    home: &str,
    cli_args: &[&str],
    stdin_input: &str,
) -> (i32, String, String) {
    use std::process::{Command, Stdio};

    // $1 is the root directory, $2 the program; the arguments of the command follow.
    const ENTER_ROOT: &str = "set -e; r=\"$1\"; b=\"$2\"; shift 2; \
        for d in usr lib lib64 bin; do \
        if [ -e \"/$d\" ]; then mkdir -p \"$r/$d\"; mount --rbind \"/$d\" \"$r/$d\"; fi; \
        done; \
        touch \"$r/gateway\"; mount --bind \"$b\" \"$r/gateway\"; \
        exec chroot \"$r\" /gateway \"$@\"";
    let bin = gateway_bin();
    let path = std::env::var("PATH").unwrap_or_default();
    let mut child = Command::new("unshare")
        .args([
            "-r",
            "-m",
            "--propagation",
            "private",
            "sh",
            "-c",
            ENTER_ROOT,
            "sh",
        ])
        .arg(root)
        .arg(&bin)
        .args(cli_args)
        .env_clear()
        .env("PATH", path)
        .env("GATEWAY_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn unshare -r -m");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, stdin_input.as_bytes());
    }
    let output = crate::test_support::output_of(
        child,
        &format!("unshare gateway {cli_args:?} in its own root"),
    );
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

// I-49 (1): as root the program refuses BEFORE any access to a file. The command is `init`, since
// it would write the home and its files without the refusal, so the empty directory really shows
// the order; with `status`, which only reads, it would show nothing. The cell also checks the
// message with the uid.
#[test]
fn e2e_i49_root_boot_refused_before_any_file_access() {
    assert_unshare_userns_available();
    let dir = crate::test_support::tempdir().unwrap();
    // stdin has a valid passphrase, its repetition and the recovery key (I-45 (a)): WITHOUT the
    // refusal `init` would run to its end and create files. ⚠ An incomplete input would not do:
    // `init` would then end at the missing line, and exit 1 with an empty directory would come
    // WITHOUT the refusal too.
    let (code, _stdout, stderr) = run_cli_unshare(
        UserNs::OwnAsRoot,
        dir.path(),
        &["init"],
        &init_stdin_for("i49-refuse-probe-passphrase"),
    );
    assert_eq!(code, 1, "root boot must be refused, stderr: {stderr}");
    assert_line(&stderr, ROOT_REFUSED);
    let leftovers = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(
            leftovers, 0,
            "refuse-root must fire BEFORE any file access: init WOULD create the state dir + files, with refuse-root it stays empty"
        );
}

// With `--allow-root` as the first argument, `boot.rs::run_process` takes the flag out, so the
// usage follows and not "unknown command", and stderr has the warning.
#[test]
fn e2e_i49_allow_root_override_usage_and_warning() {
    assert_unshare_userns_available();
    let dir = crate::test_support::tempdir().unwrap();
    let (code, stdout, stderr) =
        run_cli_unshare(UserNs::OwnAsRoot, dir.path(), &["--allow-root"], "");
    assert_eq!(
        code, 0,
        "override run must reach dispatch (usage, exit 0) — stderr: {stderr}"
    );
    // The flag is taken out of the arguments; without a command the usage follows.
    assert_line(&stdout, "usage:");
    assert_line(&stderr, ROOT_OVERRIDE_WARNING);
}

// The counterpart: `--allow-root` at any other place is NO override, and root is refused all the
// same.
#[test]
fn e2e_i49_allow_root_misplaced_is_not_an_override() {
    assert_unshare_userns_available();
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _stdout, stderr) = run_cli_unshare(
        UserNs::OwnAsRoot,
        dir.path(),
        &["status", "--allow-root"],
        "",
    );
    assert_eq!(code, 1, "misplaced flag must not override: {stderr}");
    assert_line(&stderr, ROOT_REFUSED);
}

// The filter of the environment reports exactly what it removed: the start has GATEWAY_HOME and
// exactly three other variables, so the line HAS to say "3 vars removed"; with 4 it would have
// removed GATEWAY_HOME too. The start ends in order AFTER the filter, since the path of its socket
// is too long for the bind (at most 108 bytes, unix(7)). A killed process could stop in the middle
// of its output.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i49_env_whitelist_exact_count_reported() {
    use std::process::{Command, Stdio};

    let test_uid = unsafe { libc::getuid() };
    assert_ne!(
        test_uid, 0,
        "requires non-root: as root, refuse-root would fire before the whitelist stage"
    );

    let passphrase = "i49-whitelist-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let long_seg = "a".repeat(120);
    let home = dir.path().join(long_seg);
    std::fs::create_dir(&home).unwrap();

    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init must succeed: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(&home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        &home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-i49-key\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    let mut child = Command::new(gateway_bin())
        .args(["start", "--allow-mock"])
        .env_clear()
        .env("GATEWAY_HOME", &home)
        .env("I49_FOO_A", "1")
        .env("I49_FOO_B", "2")
        .env("I49_FOO_C", "3")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateway start with cleared env");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, format!("{passphrase}\n").as_bytes());
    }
    let output = crate::test_support::output_of(child, "gateway start --allow-mock");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr_s = String::from_utf8_lossy(&output.stderr);
    let status = output.status;
    assert_eq!(
            status.code(),
            Some(1),
            "overlong socket path must fail bind AFTER whitelist stage — stdout:\n{stdout}\nstderr:\n{stderr_s}"
        );
    // Three other variables go, `GATEWAY_HOME` stays.
    assert_line(&stdout, "info: env whitelist applied (3 vars removed)");
}

/// The filter of the environment is the first statement of `start`: a start that already ends
/// because the home is not set up reports it too, with exactly the number of removed variables
/// (`GATEWAY_HOME` stays, three others go).
/// The fixture checks itself: the start ends at the setup of the home, which is empty, and reaches
/// no later phase.
#[test]
fn e2e_start_applies_the_env_whitelist_before_the_home_check() {
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let out = crate::test_support::output_of(
        Command::new(gateway_bin())
            .args(["start"])
            .env_clear()
            .env("GATEWAY_HOME", dir.path())
            .env("WHITELIST_PROBE_A", "1")
            .env("WHITELIST_PROBE_B", "2")
            .env("WHITELIST_PROBE_C", "3")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gateway start with a cleared environment"),
        "gateway start",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_line(
        &stderr,
        &format!(
            "error: gateway home is not initialized: {}",
            dir.path().display()
        ),
    );
    assert_eq!(
        stdout, "info: env whitelist applied (3 vars removed)\n",
        "the whitelist must run before the first boot phase; stderr:\n{stderr}"
    );
}

// The umask of the running daemon, from the line "Umask" of /proc/<pid>/status, which is there
// since Linux 4.7 (proc(5)). If the line is missing, the cell fails.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i49_daemon_umask_0077() {
    let test_uid = unsafe { libc::getuid() };
    assert_ne!(
        test_uid, 0,
        "requires non-root: as root, refuse-root would fire before the daemon starts"
    );

    let passphrase = "i49-umask-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init must succeed: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-i49-umask\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    // The start runs under the umask 022, so the 0077 of the daemon comes from its own call and not
    // from the mask that it inherits.
    let mut cmd = std::process::Command::new("sh");
    cmd.args(["-c", "umask 022 && exec \"$0\" start --allow-mock"])
        .arg(gateway_bin());
    let child = start_daemon_with_socket_via(home, passphrase, cmd);
    let pid = child.id();
    let status_txt = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let umask_line = status_txt
        .lines()
        .find(|l| l.starts_with("Umask:"))
        .unwrap_or("<Umask line missing — kernel >= 4.7 required>")
        .to_string();
    drop(child);
    let fields: Vec<&str> = umask_line.split_whitespace().collect();
    assert_eq!(
        fields.get(1).copied(),
        Some("0077"),
        "daemon umask must be 0077 (set_restrictive_umask) — line: {umask_line:?}"
    );
}

// The override is recorded: a start as uid 0 with `--allow-root` and WITHOUT a policy.json books
// GATEWAY_ROOT_OVERRIDE in I4, after the chain is loaded, saves it at once, and AFTER that ends at
// the load of the policy (I5). The cell looks into the saved chain, so it also shows that the
// record survives a start that fails later.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i49_root_override_audited_in_chain() {
    assert_unshare_userns_available();
    let passphrase = "i49-override-passphrase";
    let root = crate::test_support::tempdir().unwrap();
    let home = &root.path().join("gw-home");
    // `init` runs as uid 0 in the namespace too and needs the override itself, since the refusal
    // holds for EVERY command.
    let (code, _, stderr) = run_cli_unshare_rooted(
        root.path(),
        "/gw-home",
        &["--allow-root", "init"],
        &init_stdin_for(passphrase),
    );
    assert_eq!(
        code, 0,
        "init as ns-root with override must succeed: {stderr}"
    );
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    // The policy of `init` is deleted, so the start ends at its load (I5), AFTER the record of the
    // override.
    // Fixture trap: with a policy the daemon would come up, and the start would only end at the
    // time limit of the helper.
    std::fs::remove_file(home.join(POLICY_FILE)).unwrap();

    let (s_code, _s_out, s_err) = run_cli_unshare_rooted(
        root.path(),
        "/gw-home",
        &["--allow-root", "start", "--allow-mock"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        s_code, 1,
        "start must fail at policy load (after the root override): {s_err}"
    );
    assert_line(&s_err, "error: cannot read policy: file not found");
    assert_line(&s_err, ROOT_OVERRIDE_WARNING);
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("chain loads for the field check");
    let override_rec = chain
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_ROOT_OVERRIDE")
        .expect("GATEWAY_ROOT_OVERRIDE record");
    assert_eq!(
        override_rec.detail,
        "uid_real:0;uid_effective:0;uid_saved:0"
    );
    assert_eq!(
        override_rec.policy_hash, "none",
        "boot record before the policy load carries the placeholder (POLICY_SPEC §6)"
    );
    // The program itself still accepts the chain after this record: a second start, again without a
    // policy, loads and verifies it. If the chain were broken, the start would report a corrupted
    // audit file and archive it; here it HAS to load the chain and end at the load of the policy
    // again.
    let (s2_code, _s2_out, s2_err) = run_cli_unshare_rooted(
        root.path(),
        "/gw-home",
        &["--allow-root", "start", "--allow-mock"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(
        s2_code, 1,
        "second start must also fail at policy load: {s2_err}"
    );
    assert_line(&s2_err, "error: cannot read policy: file not found");
    assert!(
        !s2_err.contains("corrupted"),
        "chain after override event must load cleanly (not corrupted): {s2_err}"
    );
}

// If a user namespace maps the own account but not the real root (`unshare -r`), the `/` of the
// host belongs to the overflow uid there, and the check of the parent directories refuses the home
// before a command runs, also with `--allow-root`. A run there needs a root directory of its own
// (`run_cli_unshare_rooted`).
// Fixture trap: the command is `init` with a valid passphrase, which would create the home and its
// files without the refusal; only so does the empty directory show something, since `status` writes
// nothing anyway.
#[test]
fn e2e_i49_ns_root_over_the_host_filesystem_is_refused_at_the_parent_gate() {
    assert_unshare_userns_available();
    let overflow_uid = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .expect("fixture: the overflow uid is readable");
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _stdout, stderr) = run_cli_unshare(
        UserNs::OwnAsRoot,
        dir.path(),
        &["--allow-root", "init"],
        &init_stdin_for("i49-ns-refusal-passphrase"),
    );
    assert_eq!(code, 1, "the parent gate must refuse: {stderr}");
    let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata("/").expect("stat /"));
    assert_line(
        &stderr,
        &format!(
            "error: parent directory / can be changed by other accounts (owner uid {}, mode {:04o}): {}",
            overflow_uid.trim(),
            mode & 0o7777,
            dir.path().display()
        ),
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing may appear in the home"
    );
}

// If the process runs with the overflow uid (a user namespace that does not map the own account,
// `unshare -U`), every account without a mapping looks like the own one; the program refuses before
// any access to a file, although no root is involved.
// Fixture trap: the command is `init` with a valid passphrase, which would create the home and its
// files without the refusal. The cell needs 65534, the default of the kernel, as the overflow uid
// and checks that first.
#[test]
fn e2e_i49_overflow_uid_is_refused_before_any_file_access() {
    assert_unshare_userns_available();
    let overflow_uid = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .expect("fixture: the overflow uid is readable");
    assert_eq!(
        overflow_uid.trim(),
        "65534",
        "fixture: the kernel default overflow uid"
    );
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _stdout, stderr) = run_cli_unshare(
        UserNs::Unmapped,
        dir.path(),
        &["init"],
        &init_stdin_for("i49-overflow-refusal-passphrase"),
    );
    assert_eq!(
        code, 1,
        "the boot door must refuse the overflow uid: {stderr}"
    );
    assert_line(
        &stderr,
        "fatal: refusing to run as the overflow uid 65534 (uid real:65534 effective:65534 saved:65534)",
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing may appear in the home"
    );
}

// An entry `=x=y` in the environment, for which `vars_os` gives the name `=x`, must NOT make the
// start end with a panic in `remove_var`: whoever sets the environment (THREAT_MODEL §3) could
// block every start that way. The start HAS to get through the filter, which skips `=x`, removes
// the other variable and prints its line, and to end IN ORDER with exit 1 at the later point, the
// bind with a socket path that is too long.
#[cfg(feature = "mock-connector")]
#[test]
fn e2e_i49_malformed_env_key_does_not_panic_boot() {
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};

    let test_uid = unsafe { libc::getuid() };
    assert_ne!(
        test_uid, 0,
        "requires non-root: as root, refuse-root would fire before the whitelist stage"
    );

    let passphrase = "i49-malformed-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let long_seg = "a".repeat(120);
    let home = dir.path().join(long_seg);
    std::fs::create_dir(&home).unwrap();

    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init must succeed: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), mock_config_toml()).unwrap();
    std::fs::write(home.join(POLICY_FILE), long_run_policy_for_real_uid()).unwrap();
    e2e_confirm_policy(&home, passphrase);
    let (sec_code, _, sec_err) = run_cli(
        &home,
        &["secret", "set", "test-mock-api-key"],
        &format!("{passphrase}\nsk-i49-malformed\n"),
    );
    assert_eq!(sec_code, 0, "secret set must succeed: {sec_err}");

    let mut child = Command::new(gateway_bin())
        .args(["start", "--allow-mock"])
        .env_clear()
        .env("GATEWAY_HOME", &home)
        // The entry `=x=y`, for which `vars_os` gives the name `=x`.
        .env(
            std::ffi::OsStr::from_bytes(b"=x"),
            std::ffi::OsStr::from_bytes(b"y"),
        )
        // An ordinary variable that HAS to be removed: the number 1 shows that the filter works AND
        // that `=x` was skipped.
        .env("I49_MALFORMED_SIBLING", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateway start with malformed env key");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, format!("{passphrase}\n").as_bytes());
    }
    let output = crate::test_support::output_of(child, "gateway start --allow-mock");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr_s = String::from_utf8_lossy(&output.stderr);
    let status = output.status;
    // Not the end by a panic (101 or SIGABRT) but exit 1 from the failed bind.
    assert_eq!(
            status.code(),
            Some(1),
            "malformed env key must NOT panic the boot (expect regular bind-fail exit 1) — stdout:\n{stdout}\nstderr:\n{stderr_s}"
        );
    // Only the ordinary variable goes; `=x` is skipped and not counted.
    assert_line(&stdout, "info: env whitelist applied (1 vars removed)");
}

/// The refusal of a run whose three UIDs are 0.
const ROOT_REFUSED: &str = "fatal: refusing to run as root (uid real:0 effective:0 saved:0)";

/// The warning of a run as root that the flag allows.
const ROOT_OVERRIDE_WARNING: &str =
    "WARNING: running with root privileges via --allow-root override — UNSAFE";
