//! The tests of `cli`, included via `#[path]` in `cli.rs` (`mod tests`; `super::` = `cli`). The
//! helpers that the whole crate uses are NOT here but in `cli_test_helpers.rs`
//! (`cli_provider_tests` uses them too). What a child module of `cli` opens only for cells comes
//! through `use super::<mod>::*`.

use super::test_helpers::*;
use super::*;
use super::{boot::*, boot_chain::*, boot_run::*, policy::*};
use crate::audit::AuditEvent;
use crate::cli_util::{check_config_policy_consistency, write_file_0600, KEY_ROOT_FILE};

#[test]
fn run_no_args_returns_0() {
    let dir = crate::test_support::tempdir().unwrap();
    assert_eq!(dispatch(&args(&["gateway"]), abs(dir.path())), 0);
}

/// `gateway stop` without a daemon that can be reached says what is REALLY the case: exit 1 and "no
/// running daemon". ⛔ The message decides and not the exit code, since an unknown command gives
/// exit 1 TOO.
///
/// It runs as a process of its own, since it is about the words on
/// stderr.
#[test]
fn stop_without_daemon_reports_no_running_daemon() {
    let dir = private_tempdir();
    let (code, _stdout, stderr) = run_cli(dir.path(), &["stop"], "");
    assert_eq!(code, 1, "stop without a daemon MUST fail: {stderr}");
    assert!(
        stderr.contains("no running daemon"),
        "the message MUST name the real situation (not 'unknown command'): {stderr}"
    );
}

/// Every further argument ends with the usage and exit 1, BEFORE anything happens. The fake that
/// listens shows that there is NO connect: a check after the access to the socket would have made
/// the connection already, and the backlog would have it.
#[test]
fn stop_extra_arg_rejected_before_any_connect() {
    let dir = crate::test_support::tempdir().unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.path().join(crate::cli_util::SOCKET_FILE))
            .unwrap();
    listener.set_nonblocking(true).unwrap();

    let (code, _stdout, stderr) = run_cli(dir.path(), &["stop", "restart"], "");
    assert_eq!(code, 1, "extra arg must be rejected: {stderr}");
    assert!(
        stderr.contains("usage: gateway stop"),
        "stderr must show the usage line, got: {stderr}"
    );
    assert!(
        matches!(
            listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "the strict grammar must fire BEFORE any socket connect"
    );
}

/// `gateway reload` without a daemon that can be reached says what is REALLY the case: exit 1 and
/// "no running daemon".
///
/// ⛔ The message decides and NOT the exit code, since an unknown command gives exit 1 TOO.
#[test]
fn reload_without_daemon_reports_no_running_daemon() {
    let dir = private_tempdir();
    let (code, _stdout, stderr) = run_cli(dir.path(), &["reload"], "");
    assert_eq!(code, 1, "reload without a daemon MUST fail: {stderr}");
    assert!(
        stderr.contains("no running daemon"),
        "the message MUST name the real situation (not 'unknown command'): {stderr}"
    );
}

/// Every further argument ends with the usage and exit 1, BEFORE any connect to the socket.
///
/// The fake that listens shows the ORDER: if the check came after the connect, the backlog would
/// have the connection already.
#[test]
fn reload_extra_arg_rejected_before_any_connect() {
    let dir = crate::test_support::tempdir().unwrap();
    let listener =
        std::os::unix::net::UnixListener::bind(dir.path().join(crate::cli_util::SOCKET_FILE))
            .unwrap();
    listener.set_nonblocking(true).unwrap();

    let (code, _stdout, stderr) = run_cli(dir.path(), &["reload", "now"], "");
    assert_eq!(code, 1, "extra arg must be rejected: {stderr}");
    assert!(
        stderr.contains("usage: gateway reload"),
        "stderr must show the usage line, got: {stderr}"
    );
    assert!(
        matches!(
            listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "the strict grammar must fire BEFORE any socket connect"
    );
}

/// `gateway stop` stops the running daemon over the socket, authorized by the UID: exit 0 and
/// "daemon stopped.", and when it returns, the process is gone (kill(pid, 0) != 0). The chain has
/// GATEWAY_SHUTDOWN_REQUESTED, which a signal would not leave, and ends with GATEWAY_STOPPED for
/// the reason `WIRE_SHUTDOWN`.
///
/// Fixture trap: the daemon is a CHILD OF THE TEST, so a thread has to reap it: a zombie counts as
/// alive for kill(pid, 0). Otherwise the shell of the operator or init reaps it.
#[test]
fn e2e_stop_running_daemon_clean_shutdown_with_audit() {
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    seed_config_provider(home, crate::config::anthropic_descriptor());

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = DaemonGuard::spawn(
        Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    wait_until_it_listens(&child, &sock_path);

    let daemon_pid = child.id();
    let reaper = child.reaper();

    let (code, stdout, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(
        code, 0,
        "stop must succeed against a running daemon: {stderr}"
    );
    assert!(
        stdout.contains("daemon stopped."),
        "stdout must report the stop, got: {stdout}"
    );

    assert_ne!(
        unsafe { libc::kill(daemon_pid as i32, 0) },
        0,
        "daemon process must be gone when stop returns"
    );
    let status = reaper.join().expect("reaper join").expect("daemon wait");
    assert!(status.success(), "daemon must exit gracefully (code 0)");
    // A clean stop leaves no socket file behind (simple mode, the path is in the
    // home).
    assert!(
        !sock_path.exists(),
        "gateway.sock must be gone after a clean stop"
    );

    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("audit must load and verify after stop");
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        kinds.contains(&"GATEWAY_SHUTDOWN_REQUESTED"),
        "the authorized wire request must be in the chain, got: {kinds:?}"
    );
    assert_eq!(
        audit
            .records()
            .last()
            .map(|r| (r.event_kind.as_str(), r.reason_code.as_str())),
        Some(("GATEWAY_STOPPED", "WIRE_SHUTDOWN")),
        "the chain must END with GATEWAY_STOPPED for the wire stop, got: {kinds:?}"
    );
}

// -- The guard of a daemon --

/// Holds a daemon that a cell has started. When the guard is dropped, also because the cell aborts,
/// it kills the child (SIGKILL) and reaps it. A child that was waited for already is left alone:
/// `Child::kill` then sends no signal, since `Child` remembers the status, so a PID that is used
/// again is never hit.
///
/// ⛔ The guard stays in the SCOPE OF THE CELL. The thread from [`DaemonGuard::reaper`] shares only
/// the child and calls `try_wait` under a short lock; a `wait()` that blocks under the lock would
/// make the `Drop` hang when the cell aborts.
struct DaemonGuard {
    inner: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
    pid: u32,
}

impl DaemonGuard {
    fn spawn(cmd: &mut std::process::Command) -> Self {
        let child = cmd.spawn().expect("gateway start must spawn");
        let pid = child.id();
        DaemonGuard {
            inner: std::sync::Arc::new(std::sync::Mutex::new(Some(child))),
            pid,
        }
    }

    fn id(&self) -> u32 {
        self.pid
    }

    fn with<R>(&self, f: impl FnOnce(&mut std::process::Child) -> R) -> R {
        let mut slot = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let child = slot
            .as_mut()
            .expect("the daemon was already taken out of its guard");
        f(child)
    }

    fn take_stdin(&self) -> Option<std::process::ChildStdin> {
        self.with(|c| c.stdin.take())
    }

    fn take_stdout(&self) -> Option<std::process::ChildStdout> {
        self.with(|c| c.stdout.take())
    }

    fn take_stderr(&self) -> Option<std::process::ChildStderr> {
        self.with(|c| c.stderr.take())
    }

    fn try_wait(&self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.with(|c| c.try_wait())
    }

    fn kill(&self) -> std::io::Result<()> {
        self.with(|c| c.kill())
    }

    /// Takes the child out of the guard, which has nothing left to do then, and returns how it
    /// ended with what is still in its stdout and stderr. If it does not end within the time of
    /// `test_support_child_tests.rs::output_of`, it is killed and the cell is red.
    fn wait_with_output(self) -> std::process::Output {
        let child = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("the daemon was already taken out of its guard");
        crate::test_support::output_of(child, "the child under its guard")
    }

    /// A thread that reaps the child as soon as it ends (it is a zombie for 20 ms at most) and
    /// returns the exit status. `gateway stop` itself calls `kill(pid, 0)` and returns only after
    /// the end.
    fn reaper(&self) -> Reaper {
        let inner = std::sync::Arc::clone(&self.inner);
        Reaper(crate::test_support::Watched::spawn(move || loop {
            {
                let mut slot = inner.lock().unwrap_or_else(|e| e.into_inner());
                match slot.as_mut() {
                    None => {
                        return Err(std::io::Error::other(
                            "the daemon was taken out of its guard",
                        ))
                    }
                    Some(child) => {
                        if let Some(status) = child.try_wait()? {
                            return Ok(status);
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }))
    }
}

/// The thread that reaps a daemon ([`DaemonGuard::reaper`]).
struct Reaper(crate::test_support::Watched<std::io::Result<std::process::ExitStatus>>);

impl Reaper {
    /// The end of the thread: the exit status of the daemon. If the daemon does not end within the
    /// time of `test_support_child_tests.rs::Watched`, the cell becomes red, and the guard in its
    /// scope kills the daemon.
    fn join(self) -> std::thread::Result<std::io::Result<std::process::ExitStatus>> {
        self.0.join("the daemon behind its reaper")
    }

    /// Like [`Reaper::join`], with the time limit and the message of the caller, for cells in which
    /// the daemon has to end by itself.
    fn finished_within(
        self,
        within: std::time::Duration,
        what: &str,
    ) -> std::io::Result<std::process::ExitStatus> {
        self.0.finished_within(within, what)
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let mut slot = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = slot.as_mut() {
            crate::test_support::kill_and_reap(child);
        }
    }
}

/// Starts a real daemon in `home` and waits until its socket is there.
///
/// Returns the guard AND the thread that reaps: without it a zombie counts as alive for
/// `kill(pid, 0)`. The caller keeps the guard in the scope of the cell
/// (`let (_daemon, reaper) = …`), stops the daemon with `gateway stop` and joins the thread.
fn start_daemon_for_test(home: &std::path::Path) -> (DaemonGuard, Reaper) {
    start_daemon_configured(home, |_| {})
}

/// Like [`start_daemon_for_test`]; `configure` changes the command before the start (stdout or
/// stderr without a reader, a limit in the child). Before that, stdin, stdout and stderr are pipes
/// to the test. If the daemon ends before its socket is there, the message names its exit code and
/// what is in stdout and stderr, as far as they are still pipes to the test.
fn start_daemon_configured(
    home: &std::path::Path,
    configure: impl FnOnce(&mut std::process::Command),
) -> (DaemonGuard, Reaper) {
    start_daemon_fed(home, b"test-passphrase-ok\n", configure)
}

/// Like [`start_daemon_configured`], with `input` on the stdin of the start.
fn start_daemon_fed(
    home: &std::path::Path,
    input: &[u8],
    configure: impl FnOnce(&mut std::process::Command),
) -> (DaemonGuard, Reaper) {
    use std::process::{Command, Stdio};

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let mut cmd = Command::new(gateway_bin());
    cmd.args(["start"])
        .env("GATEWAY_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure(&mut cmd);
    let child = DaemonGuard::spawn(&mut cmd);
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, input);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if sock_path.exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(mut pipe) = child.take_stdout() {
                    out = crate::test_support::diagnostic_text(&mut pipe);
                }
                let mut buf = String::new();
                if let Some(mut err) = child.take_stderr() {
                    buf = crate::test_support::diagnostic_text(&mut err);
                }
                panic!(
                    "daemon exited before creating socket\nexit={:?}\nstdout:\n{out}\nstderr:\n{buf}",
                    status.code()
                );
            }
            Ok(None) => {}
            Err(e) => panic!("wait error: {e}"),
        }
        if std::time::Instant::now() >= deadline {
            panic!("gateway.sock not created within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // The start holds `gateway.lock` until it is up; otherwise a command of the cell that takes the
    // lock would wait for it and say so on stderr.
    loop {
        match crate::cli_provider::try_acquire_gateway_lock(home) {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(e) => panic!("fixture: gateway.lock of the started daemon: {e}"),
        }
        if std::time::Instant::now() >= deadline {
            panic!("the start did not free gateway.lock within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let reaper = child.reaper();
    (child, reaper)
}

/// A pipe for the stdout or stderr of a child whose end for reading is closed already: every write
/// of the child ends with EPIPE, and since the runtime of Rust ignores SIGPIPE, the signal does not
/// kill the child.
/// It checks itself: a write through a duplicate of the end for writing has to fail with
/// `BrokenPipe`, or the pipe has a reader that the cell does not know of.
fn stdio_without_reader() -> std::process::Stdio {
    use std::io::Write;
    let (reader, writer) = std::io::pipe().expect("fixture: pipe");
    drop(reader);
    let mut probe = writer
        .try_clone()
        .expect("fixture: duplicate the write end");
    let err = probe
        .write_all(b"x")
        .expect_err("fixture: the pipe must have no reader");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "fixture: {err}");
    std::process::Stdio::from(writer)
}

// -- The routes of the administration with a REAL daemon --

/// The time limit for each read in the client of a request to the administration. It is longer than
/// any route really takes: the egress that fetches a pin (resolving the name, connecting 5 s,
/// reading 30 s) and the derivation of the keys (seconds). If the daemon is silent for that long,
/// the read ends with an error and the cell is red, instead of holding up the run.
const ADMIN_EXCHANGE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// A request to the administration at the socket of the running daemon: connects, sends the raw
/// bytes from `test_support` and reads the whole answer, each read with `ADMIN_EXCHANGE_DEADLINE`.
fn admin_exchange(home: &std::path::Path, request: &[u8]) -> crate::test_support::HttpTestResponse {
    let client = crate::test_support::unix_client(
        &home.join(crate::cli_util::SOCKET_FILE),
        ADMIN_EXCHANGE_DEADLINE,
    );
    crate::test_support::http_exchange(&client, request)
        .expect("the daemon answers the admin request within the deadline")
}

/// Opens a session at the running daemon with the passphrase of the fixture; returns the OPEN
/// stream, which is the lease, and the token. Reading and writing have the time limit of
/// [`admin_exchange`].
fn open_daemon_session(home: &std::path::Path) -> (std::os::unix::net::UnixStream, String) {
    let (client, head) = unlock_daemon(home, "test-passphrase-ok");
    assert_eq!(head.status, 101, "{head:?}");
    let token = head
        .header("gateway-session-token")
        .expect("token header")
        .to_string();
    (client, token)
}

/// Sends `passphrase` to the running daemon to unlock it; returns the stream (the lease, for `101`)
/// and the head of the answer. Reading and writing have the time limit of [`admin_exchange`].
fn unlock_daemon(
    home: &std::path::Path,
    passphrase: &str,
) -> (
    std::os::unix::net::UnixStream,
    crate::test_support::HttpTestResponse,
) {
    use std::io::Write;
    let client = crate::test_support::unix_client(
        &home.join(crate::cli_util::SOCKET_FILE),
        ADMIN_EXCHANGE_DEADLINE,
    );
    (&client)
        .write_all(&crate::test_support::http_upgrade_request(
            "/admin/session/unlock",
            "aumono-session/1",
            format!(r#"{{"passphrase":"{passphrase}"}}"#).as_bytes(),
        ))
        .unwrap();
    let (head, _) = crate::test_support::http_read_head(&mut &client).expect("head");
    (client, head)
}

/// The output of `kill-switch on` if the running gateway switches itself.
const SWITCHED_BY_THE_GATEWAY: &str =
    "kill_switch: ON (ks_seq 1) - switched by the running gateway\n";

/// The hint of `kill-switch on` if no gateway answers on its socket, before the way with the
/// passphrase.
const NO_GATEWAY_HINT: &str = "hint:  no gateway answered on its socket - the passphrase \
     records the kill-switch; a gateway reads it before its next decision or at its next start\n";

/// The verified chain after the stop, with the key of the test home.
fn stopped_chain(home: &std::path::Path) -> crate::audit::KeyedChain {
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    crate::audit::KeyedChain::load_without_tail_anchor(&home.join(AUDIT_FILE), &key)
        .expect("audit must load and verify after stop")
}

/// The value of the secret `name` in the store file of `home`, loaded against the chain on the disk
/// with the key of the store of the test home.
fn stored_secret(home: &std::path::Path, name: &str) -> String {
    let mut chain = stopped_chain(home);
    let loaded = crate::secret_store::FileSecretStore::new(home)
        .load(name, &derive_test_store_key(home), &mut chain, "uid:9999")
        .expect("the secret loads from the store of the home");
    loaded.value().expose().to_string()
}

#[test]
fn run_release_is_unknown_command_after_removal() {
    // There is no subcommand `release`: it is an unknown command (exit 1) and makes NO key. If
    // somebody built `keygen` again, it would return 0 AND create signing_key.bin, and both asserts
    // would be red.
    // Fixture trap: the home HAS to be set up. With an open home the check of the home would refuse
    // such a command, without `init` the dispatch one that needs a key, and the cell would stay
    // green.
    let dir = private_tempdir();
    write_init_files(dir.path());
    assert_eq!(
        dispatch(&args(&["gateway", "release", "keygen"]), abs(dir.path())),
        1
    );
    assert!(
        !dir.path().join("signing_key.bin").exists(),
        "release keygen must not create key material after removal"
    );
}

#[test]
fn run_status_default() {
    let dir = private_tempdir();
    assert_eq!(dispatch(&args(&["gateway", "status"]), abs(dir.path())), 0);
}

/// Asserts a refusal of the program: exit 1, only `refusal` on stderr, and NOTHING on stdout, so
/// there is no verdict, no fingerprint and no status next to it.
fn assert_refusal(home: &Path, command: &[&str], stdin: &str, refusal: &str) {
    let (code, stdout, stderr) = run_cli(home, command, stdin);
    assert_eq!((code, stdout.as_str()), (1, ""), "{command:?}: {stderr}");
    assert_eq!(stderr, format!("{refusal}\n"), "{command:?}");
}

/// A directory of the own account that does NOT pass the check of the home (0755).
/// Fixture trap: `tempdir()` follows the umask; under 0o077 it would have 0700 and pass. So the
/// mode is set explicitly, and the fixture asks the check itself.
fn open_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");
    assert_eq!(
        crate::cli_util::verify_state_dir(abs(dir.path()), crate::cli_util::process_uid()),
        Err(crate::cli_util::StateDirFault::Mode(0o755)),
        "fixture: the home gate must refuse this home for its mode"
    );
    dir
}

/// A minimal event for fixtures.
fn test_event_basic(kind: EventKind) -> AuditEvent<'static> {
    AuditEvent {
        event_kind: kind,
        policy_hash: "ph",
        subject_id: "",
        action: "",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail: "",
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

// -- `gateway start` --

/// A minimal valid offline policy.
fn test_offline_policy() -> &'static str {
    r#"{
            "policy_version": "1",
            "metadata": { "created_at": "2026-01-01T00:00:00Z" },
            "subjects": [{ "id": "u_test", "is_enabled": true }],
            "roles": [{ "id": "r_test", "capability_refs": ["cap_bind"] }],
            "capabilities": [{
                "id": "cap_bind",
                "action": "gateway.bind",
                "scope": { "address": "unix" },
                "limits": { "max_calls_per_minute": 10 },
                "ttl_seconds": 0
            }],
            "bindings": [{ "subject_id": "u_test", "role_ids": ["r_test"], "binding_enabled": true }],
            "network": { "offline_mode": true, "allowlist": [] },
            "audit": {}
        }"#
}

/// An online policy with the own allowlist entry of `anthropic`.
fn test_online_policy() -> String {
    test_offline_policy()
            .replace("\"offline_mode\": true", "\"offline_mode\": false")
            .replace(
                "\"allowlist\": []",
                r#""transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }, "allowlist": [{ "id": "allow_anthropic", "host": "api.anthropic.com", "port": 443, "ip_pins": [] }]"#,
            )
}

/// The source of the passphrase for [`dispatch_with_passphrase`]: always `TEST_PASS`, instead of
/// the stdin that all cells in the process share, on which cells that run in parallel could not
/// send a passphrase.
///
/// It ignores the prompt on purpose: `init` calls it twice, for the passphrase and for its
/// repetition, and gets the same value both times. A reader whose second value differs is
/// [`mismatching_pass_reader`].
fn test_pass_reader(
    _prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, crate::secret_store::SecretStoreError> {
    Ok(crate::secret_store::tests::test_stable_pass())
}

/// The source of the line with the recovery key for `init`, for the same reason as
/// [`test_pass_reader`]: the valid `TEST_RECOVERY_KEY`, the same one as in `init_stdin`. It ignores
/// the prompt.
fn test_line_reader(
    _prompt: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::secret_store::SecretStoreError> {
    Ok(zeroize::Zeroizing::new(
        crate::cli::test_helpers::TEST_RECOVERY_KEY
            .as_bytes()
            .to_vec(),
    ))
}

/// The installer for cells: it installs no handler, since the real one starts a signal thread for
/// the whole process, which cells that run in parallel would share.
fn no_signal_handler(_: std::sync::Arc<crate::proxy::ShutdownFlag>) -> Result<(), std::io::Error> {
    Ok(())
}

/// Runs a `start` in the test process: `boot_init` instead of `cmd_start`, with `--allow-mock`
/// taken from the arguments. The init ends when `GATEWAY_STARTED` is saved; there is no bind and no
/// accept loop, which would never return in the test process. `Ok` becomes 0; dropping the
/// `BootState` zeroes the keys.
fn run_start_init(args: &[String], dir: &Path, read_pass: PassphraseReader) -> i32 {
    #[cfg(feature = "mock-connector")]
    let init = boot_init(
        abs(dir),
        args.iter().any(|word| word == "--allow-mock"),
        read_pass,
        no_signal_handler,
    );
    #[cfg(not(feature = "mock-connector"))]
    let init = {
        let _ = args;
        boot_init(abs(dir), read_pass, no_signal_handler)
    };
    match init {
        Ok(_state) => 0,
        Err(code) => code,
    }
}

/// A source of the passphrase whose REPETITION differs, only for
/// [`init_aborts_when_passphrase_confirmation_differs`]. The counterpart of [`test_pass_reader`].
///
/// A [`PassphraseReader`] is an `fn` pointer and cannot count its calls, so it tells the two inputs
/// apart by the PROMPT. If the prompt of the repetition changes (`cli_init.rs::INIT_TEXTS`), it
/// returns the same value twice, `init` succeeds, and the cell is red.
///
/// The second value is `TEST_PASS` with something appended. So it is certain to be different and to
/// be longer than `MIN_PASSPHRASE_CHARS`, and only the comparison can end `init`. It also tells a
/// comparison of the whole value from one of the beginning.
fn mismatching_pass_reader(
    prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, crate::secret_store::SecretStoreError> {
    let mut value = crate::secret_store::tests::TEST_PASS.to_vec();
    if prompt == "Repeat passphrase: " {
        value.extend_from_slice(b"-divergent");
    }
    crate::secret_store::stabilize_passphrase(&value)
        .map_err(crate::secret_store::SecretStoreError::PassphraseRejected)
}

/// Enters the descriptor of a provider in the config of a home that is set up.
///
/// `init` creates an EMPTY list of providers (`CORE_CHARTA` §4: external providers only after the
/// user has allowed them), so every cell that NEEDS one in the config has to say so.
///
/// ⚠ A cell that relied on `init` for that would not surely notice a change: one that expects a
/// SUCCESS could stay green and check nothing any more.
///
/// It checks itself: without the provider in the config the cell would check a state that it does
/// not mean.
fn seed_config_provider(home: &Path, descriptor: crate::config::ProviderDescriptor) {
    let path = home.join(CONFIG_FILE);
    let name = descriptor.name.clone();
    let mut cfg = crate::config::load(&path).expect("seed: config must load");
    cfg.providers.push(descriptor);
    let toml = crate::config::to_toml(&cfg);
    crate::persist::atomic_write(&path, toml.as_bytes()).expect("seed: config must be written");
    let reloaded = crate::config::load(&path).expect("seed: config must reload");
    assert!(
        crate::config::find_provider(&reloaded, &name).is_some(),
        "seed: provider '{name}' MUST be in the config after the seed"
    );
}

fn setup_start_dir(policy_json: &str) -> tempfile::TempDir {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    // ⛔ The provider is entered here and does not come from `init` (see `seed_config_provider`).
    seed_config_provider(home, crate::config::anthropic_descriptor());
    // ⚠ The ROOT FILE STAYS, although it costs a real Argon2 computation in each cell. It has the
    // master key, from which the signing key of the kill switch follows (I-45 (a)): without it the
    // state that `init` has signed could not be checked, and `start` would end already at the check
    // whether the home is set up (I1).
    std::fs::write(home.join(POLICY_FILE), policy_json).unwrap();
    // The anchor (`POLICY_SPEC` §3.4) follows, through the code of the program and NOT as an event
    // made by hand. ⚠ That costs a second Argon2 computation in each cell.
    let mut audit = load_test_audit(home);
    crate::cli_util::anchor_policy(policy_json, &mut audit, "uid:9999")
        .expect("fixture: policy must be anchorable");
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: audit save");
    dir
}

/// Loads the chain of a test home WITH its HMAC key (`audit_chain.rs::KeyedChain`, as the commands
/// hold it).
///
/// `init` writes a `GATEWAY_INIT` with an HMAC (I-45 (a)), and a load without the key gives
/// `HmacPresenceMismatch`. ⛔ There is no way to read the chain without verifying it, on purpose.
///
/// ⚠ It costs a real Argon2 computation: master key and salts are random for each home, so cells
/// cannot share the key.
fn load_test_audit(home: &Path) -> crate::audit::KeyedChain {
    let key = derive_test_hmac_key(home, crate::secret_store::tests::TEST_PASS);
    crate::audit::KeyedChain::load_without_tail_anchor(&home.join(AUDIT_FILE), &key)
        .expect("audit must load")
}

// -- Fixtures: key, hash, policy, tail anchor and start --

/// The key for chains in cells without a home that is set up. Any value will do: a chain is made
/// only with a key, and a saved one loads only with the same.
const TEST_CHAIN_KEY: [u8; 32] = [0x3au8; 32];

fn hash_of(json: &str) -> String {
    crate::policy::policy_hash(json).expect("fixture policy must be hashable")
}

const POLICY_H11_TEMPLATE: &str = r#"{
        "policy_version": "1",
        "metadata": { "created_at": "2026-04-19T00:00:00Z" },
        "subjects": [{ "id": "u_admin", "is_enabled": true }],
        "roles": [{ "id": "r_ai", "capability_refs": ["cap_net_req"] }],
        "capabilities": [
            { "id": "cap_net_req", "action": "net.egress.request", "scope": { "destinations": ["dst_test"] }, "limits": { "max_calls_per_minute": 20 }, "ttl_seconds": 0 }
        ],
        "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
        "network": {
            "offline_mode": false,
            "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 },
            "allowlist": [{ "id": "dst_test", "host": "api.example.com", "port": 443, "ip_pins": [], "cert_fingerprints": [] }],
            "require_cert_fingerprints": false,
            "allow_non_public_ips": true
        },
        "audit": {}
    }"#;

/// The JSON of a policy from the template, changed by `mutation`.
///
/// ⛔ FIXTURE TRAP: `POLICY_H11_TEMPLATE` has EXACTLY ONE allowlist entry without
/// `cert_fingerprints`, with `allow_non_public_ips: true` and with a DNS name as its host. Whoever
/// changes one of these changes what the cells that use it expect to count; adjust them and do not
/// loosen the asserts.
///
/// The check below tells a broken fixture from a broken program.
fn confirm_policy_json(mutation: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value =
        serde_json::from_str(POLICY_H11_TEMPLATE).expect("fixture: template must parse");
    mutation(&mut v);
    let json = serde_json::to_string_pretty(&v).expect("fixture: policy must serialize");
    crate::policy_schema::Policy::parse(&json)
        .expect("fixture: the test policy MUST pass the real validation");
    json
}

/// What helps, at the end of every refusal by the tail anchor except for an empty chain.
const TAIL_ANCHOR_HEAL: &str = "if you know the cause and trust the current chain (for example \
                                after the gateway archived a corrupted chain at start), accept \
                                it with 'gateway audit reanchor --confirm' - otherwise do not \
                                delete the gateway home, restore it from your backup";

/// The refusal of a chain that ends at `last` while the tail anchor says
/// `anchored`.
fn chain_behind_its_tail_anchor(last: u64, anchored: u64) -> String {
    format!(
        "audit tail anchor mismatch: chain ends at seq {last} but the anchor records {anchored} \
         - records were removed from the end; {TAIL_ANCHOR_HEAL}"
    )
}

/// The refusal of an empty chain while the tail anchor says `anchored`.
fn empty_chain_behind_its_tail_anchor(anchored: u64) -> String {
    format!(
        "audit tail anchor mismatch: chain is empty but the anchor records seq {anchored} - the \
         chain was deleted or reset; do not delete the gateway home, restore it from your backup"
    )
}

/// The detail of the note that the reset of the chain `audit_path` writes; `active` and `seq` name
/// the previous state of the kill switch.
fn reset_note(active: &str, seq: &str, audit_path: &Path) -> String {
    format!(
        "ks_active_before={active};ks_seq_before={seq};archive_readonly=ok;CRITICAL: corrupted \
         audit file archived (chain verification failed): {}",
        audit_path.with_extension("corrupted.json").display()
    )
}

/// Puts the state of `init` (OFF, number 0) aside, turns the kill switch on and puts the state
/// back: a genuine, older state next to a chain that says ON, without an intent.
fn put_the_state_of_init_beside_an_active_chain(home: &Path, passphrase: &str) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let older = [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE].map(|name| {
        let path = home.join(name);
        let bytes = std::fs::read(&path).expect("fixture: the state of init reads");
        (path, bytes)
    });
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    for (path, bytes) in older {
        std::fs::write(path, bytes).expect("fixture: the older state goes back");
    }
}

/// Runs `gateway start` with the built program and waits for its end for 30 s at most:
/// `(exit code, stderr)`. For cells that expect the start to end: if it goes on, the cell ends with
/// that cause, sooner than with `run_cli` and with a message of its own.
fn spawn_start_until_exit(home: &Path, passphrase: &str) -> (Option<i32>, String) {
    use std::process::{Command, Stdio};
    let mut child = Command::new(gateway_bin())
        .args(["start"])
        .env("GATEWAY_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateway start");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, format!("{passphrase}\n").as_bytes());
    }
    let Some(output) =
        crate::test_support::output_within(child, std::time::Duration::from_secs(30))
    else {
        panic!("the boot ran THROUGH instead of aborting: the expected gate did not take hold");
    };
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The seq in the tail anchor (its first 8 bytes, little endian).
fn read_anchor_seq(audit_path: &Path) -> u64 {
    let raw = std::fs::read(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .expect("anchor must exist");
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[..8]);
    u64::from_le_bytes(b)
}

/// Prepares a home for a `start` of the built program: an `init` with the program (TEST_PASS),
/// another config if one is given, and the policy, written and anchored through the code of the
/// program (`POLICY_SPEC` §3.4) as in `setup_start_dir`.
fn seed_anchored_start_home(home: &Path, policy_json: &str, config_toml: Option<&str>) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed; stderr: {stderr}");
    if let Some(toml) = config_toml {
        std::fs::write(home.join(CONFIG_FILE), toml).expect("fixture: write config");
    }
    std::fs::write(home.join(POLICY_FILE), policy_json).expect("fixture: write policy");
    let mut audit = load_test_audit(home);
    crate::cli_util::anchor_policy(policy_json, &mut audit, "uid:9999")
        .expect("fixture: policy must be anchorable");
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: audit save");
}

/// An online policy with which a start succeeds: the real UID as the subject and the capability to
/// bind. With `with_tunnel` also a capability for `net.tunnel` and a local allowlist entry,
/// otherwise the own entry `allow_anthropic` for api.anthropic.com:443, which I5 checks against the
/// config.
fn online_start_policy(with_tunnel: bool) -> String {
    let uid = unsafe { libc::getuid() };
    let (caps, refs, allowlist, non_public) = if with_tunnel {
        (
            r#"{ "id": "cap_bind", "action": "gateway.bind", "scope": { "address": "unix" }, "limits": { "max_calls_per_minute": 60 }, "ttl_seconds": 0 },
        { "id": "cap_tunnel", "action": "net.tunnel", "scope": { "destinations": ["dst_local"] }, "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 0, "max_output_bytes": 1048576 }, "ttl_seconds": 0 }"#,
            r#""cap_bind","cap_tunnel""#,
            r#"{ "id": "dst_local", "host": "127.0.0.1", "port": 9, "ip_pins": [], "cert_fingerprints": [] }"#,
            "true",
        )
    } else {
        (
            r#"{ "id": "cap_bind", "action": "gateway.bind", "scope": { "address": "unix" }, "limits": { "max_calls_per_minute": 60 }, "ttl_seconds": 0 }"#,
            r#""cap_bind""#,
            r#"{ "id": "allow_anthropic", "host": "api.anthropic.com", "port": 443, "ip_pins": [], "cert_fingerprints": [] }"#,
            "false",
        )
    };
    format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "uid:{uid}", "is_enabled": true }}],
        "roles": [{{ "id": "r_t", "capability_refs": [{refs}] }}],
        "capabilities": [{caps}],
        "bindings": [{{ "subject_id": "uid:{uid}", "role_ids": ["r_t"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": {non_public}, "allowlist": [{allowlist}] }},
        "audit": {{}}
    }}"#
    )
}

/// A config with the provider `anthropic` at `api.anthropic.com` and the given port; it has an auth
/// header, so online it needs a secret.
fn anthropic_start_config(port: u16) -> String {
    format!(
        r#"[[providers]]
name = "anthropic"
host = "api.anthropic.com"
port = {port}

[providers.meta]
api_path = "/v1/messages"
auth_header_name = "x-api-key"
"#
    )
}

/// The time limit for a `start` of the built program that should end before the bind; it includes a
/// reserve for deriving the keys from the passphrase.
const START_REFUSAL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// A `start` of the built program with the test passphrase on stdin and a time limit: one that goes
/// on against the expectation is killed and reported, instead of making the cell hang
/// (`test_helpers::run_cli_within`).
fn start_within_deadline(home: &Path) -> (i32, String, String) {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS)
        .expect("fixture: TEST_PASS is ASCII");
    test_helpers::run_cli_within(
        home,
        &["start"],
        &format!("{pass}\n"),
        START_REFUSAL_DEADLINE,
    )
    .unwrap_or_else(|| {
        panic!("start did not end within {START_REFUSAL_DEADLINE:?} - the child was killed")
    })
}

// -- Fixtures of the phases of the start --

/// The name and the content of every entry in the home. An entry that is no readable regular file
/// aborts instead of being left out.
fn home_snapshot(home: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut snapshot = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(home).expect("home must be readable") {
        let entry = entry.expect("home entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let content = std::fs::read(entry.path())
            .unwrap_or_else(|e| panic!("home entry '{name}' must be a readable file: {e}"));
        snapshot.insert(name, content);
    }
    snapshot
}

/// The policy that [`confirm_another_policy_in_the_start_window`] confirms: the offline policy of
/// these cells with another time of creation, so a start succeeds with it, and only the hash
/// differs.
fn policy_confirmed_in_the_start_window() -> String {
    let mut policy = crate::policy_schema::Policy::parse(test_offline_policy())
        .expect("fixture: the offline policy parses");
    policy.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    serde_json::to_string_pretty(&policy).expect("fixture: the policy serializes")
}

/// The line about a save of the chain whose directory cannot be synced after the rename, with
/// `context` before it.
fn unsynced_save_line(context: &str) -> String {
    format!(
        "{context}: audit chain written, not completed: I/O error: fsync dir failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    )
}

/// The second line of the warning if no reason was recorded.
const NOT_RECORDED_LINE: &str = "  reason: not recorded (ended from outside, out of memory, power loss, a failed start, or a fault it could not report)";

/// The place and the time in the note of [`write_abort_note`].
const NOTE_PLACE: &str = "src/proxy.rs:123:45";
const NOTE_TIME: &str = "2026-10-23T10:20:30Z";

/// The second line of the warning with the reason from [`write_abort_note`].
fn reported_line() -> String {
    format!("  reason: internal error (at {NOTE_PLACE}), {NOTE_TIME}")
}

/// Writes an abort note into the home as the program does, bound to the run whose `GATEWAY_STARTED`
/// has the seq `run`.
fn write_abort_note(home: &Path, run: u64) {
    std::fs::write(
        home.join("gateway.abort"),
        format!("run:{run};kind:internal_error;at:{NOTE_PLACE};time:{NOTE_TIME}\n"),
    )
    .expect("fixture: the abort note");
}

/// Asserts what a start leaves behind whose activation a foreign anchor for another policy has
/// overtaken: the last record is the rejection, the foreign confirmation stays the newest anchor,
/// no `GATEWAY_STARTED` is on the disk, and memory and disk agree.
fn assert_overtaken_start_booked(path: &std::path::Path, audit: &KeyedChain) {
    let disk =
        KeyedChain::load_without_tail_anchor(path, &TEST_CHAIN_KEY).expect("the chain reloads");
    let last = disk.records().last().expect("the chain carries records");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            last.policy_hash.as_str(),
            last.detail.as_str(),
        ),
        (
            "GATEWAY_START_REJECTED",
            "POLICY_NOT_CONFIRMED",
            "none",
            written_here("policy changed during start - start again").as_str(),
        ),
        "the overtaken start is booked as the last record"
    );
    let confirmed = crate::policy::policy_hash(&policy_confirmed_in_the_start_window())
        .expect("fixture: the confirmed policy hashes");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("the anchor is readable")
            .as_deref(),
        Some(confirmed.as_str()),
        "the other confirmation stays the youngest anchor"
    );
    assert!(
        !disk
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STARTED"),
        "no GATEWAY_STARTED of the start on disk"
    );
    assert_eq!(
        audit
            .records()
            .iter()
            .map(|r| r.record_hash.clone())
            .collect::<Vec<_>>(),
        disk.records()
            .iter()
            .map(|r| r.record_hash.clone())
            .collect::<Vec<_>>(),
        "memory and disk agree"
    );
}

/// How the lines of `save_chain_before_exit` begin if the lock and the save of the chain in the
/// state fail.
const LOCK_WARNING: &str = "warning: audit lock failed (continuing best-effort): ";
const LOST_EXIT_SAVE: &str = "CRITICAL: error exit: ";

/// The kinds of the records on the disk.
fn saved_kinds(path: &Path) -> Vec<String> {
    AuditStore::load_from_file(path, Some(&TEST_CHAIN_KEY))
        .expect("the saved chain loads")
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect()
}

/// The bytes that a [`CaptureWriter`] has collected.
type Captured = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

/// A writer that appends every write to its buffer.
struct CaptureWriter(Captured);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("fixture: capture lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An output of the daemon whose stdout and stderr each write into a buffer; read them only after
/// `DaemonOutput::close`. Its capacity is enough for every start report without dropping a
/// line.
fn captured_output() -> (
    std::sync::Arc<crate::report::DaemonOutput>,
    Captured,
    Captured,
) {
    let stdout = Captured::default();
    let stderr = Captured::default();
    let output = crate::report::DaemonOutput::with(
        64,
        Box::new(CaptureWriter(std::sync::Arc::clone(&stdout))),
        Box::new(CaptureWriter(std::sync::Arc::clone(&stderr))),
    )
    .expect("fixture: output thread");
    (output, stdout, stderr)
}

/// The content of a buffer as text.
fn captured_text(captured: &Captured) -> String {
    String::from_utf8(captured.lock().expect("fixture: capture lock").clone())
        .expect("fixture: utf-8 output")
}

// -- Fixtures of the daemon of the built program --

/// The TOML of a config with a mock provider.
#[cfg(feature = "mock-connector")]
fn mock_config_toml() -> &'static str {
    r#"
[[providers]]
name = "test-mock"
host = "mock.local"
port = 443

[providers.meta]
api_path = "/v1/mock"
auth_header_name = "x-api-key"

[providers.mock]
mode = "ok"
status_code = 200
latency_ms = 0
"#
}

/// A policy with the real UID of the test process and the mock provider. It has to be written as a
/// file, since the built program reads it.
#[cfg(feature = "mock-connector")]
fn e2e_mock_policy_for_real_uid(_home: &Path) -> String {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    format!(
        r#"{{
            "policy_version": "1",
            "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
            "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
            "roles": [{{ "id": "r_ai", "capability_refs": ["cap_ai", "cap_bind"] }}],
            "capabilities": [
                {{
                    "id": "cap_ai", "action": "ai.request",
                    "scope": {{ "providers": ["test-mock"], "models": ["mock-1"] }},
                    "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
                    "ttl_seconds": 0
                }},
                {{
                    "id": "cap_bind", "action": "gateway.bind",
                    "scope": {{ "address": "unix" }},
                    "limits": {{ "max_calls_per_minute": 10 }},
                    "ttl_seconds": 0
                }}
            ],
            "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
            "network": {{ "offline_mode": false, "transport": {{ "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }}, "allowlist": [{{ "id": "dst_mock", "host": "mock.local", "port": 443, "ip_pins": [] }}] }},
            "audit": {{}}
        }}"#
    )
}

/// Starts the daemon in `home`, reads stdout and stderr in a thread each, so no pipe fills up, and
/// waits until the PID file has the PID of THIS child. `write_pid_file_fail_closed` (RT1) writes it
/// AFTER the bind and the last save of the start; a socket would be no good sign, since a crash
/// leaves one behind. From then on the daemon writes nothing to the disk without a request.
///
/// The caller ends the child itself (SIGKILL or `gateway stop`) and joins the child and both
/// readers.
fn spawn_daemon_capturing_output(
    home: &Path,
) -> (
    DaemonGuard,
    std::thread::JoinHandle<String>,
    std::thread::JoinHandle<String>,
) {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let child = DaemonGuard::spawn(
        Command::new(gateway_bin())
            .args(["start"])
            .env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, b"test-passphrase-ok\n");
    }
    let mut out = child.take_stdout().expect("stdout is piped");
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        out.read_to_string(&mut buf)
            .expect("fixture: the daemon's stdout reads to the end");
        buf
    });
    let mut err = child.take_stderr().expect("stderr is piped");
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        err.read_to_string(&mut buf)
            .expect("fixture: the daemon's stderr reads to the end");
        buf
    });
    let own_pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if matches!(crate::cli_util::read_pid_file(home), Ok((pid, _)) if pid == own_pid) {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_reader.join().unwrap_or_default();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "daemon exited before writing its pid file\nexit={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    status.code()
                );
            }
            Ok(None) => {}
            Err(e) => panic!("wait error: {e}"),
        }
        if std::time::Instant::now() >= deadline {
            panic!("pid file of the daemon not written within 60s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    (child, stdout_reader, stderr_reader)
}

// -- The save of the start keeps the records of a command --

/// Appends a `GATEWAY_STARTED` with the fields that the start gives it; `policy_hash` and `detail`
/// are placeholders. They go into the hash and the HMAC but do not matter for the anchor of the
/// kill switch, since `ks_seq_from_record` reads only `KILL_SWITCH_TRIGGERED` and
/// `KILL_SWITCH_RELEASED`.
fn append_boot_started(store: &mut dyn crate::audit::AuditSink) {
    store
        .append(&AuditEvent {
            event_kind: EventKind::GatewayStarted,
            policy_hash: "none",
            subject_id: "system",
            action: "start",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::BootOk,
            detail: "config_ok=true policy_ok=true",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("GATEWAY_STARTED append");
}

/// `persist_boot_audit` HAS to keep the records that a command wrote during the start. Between the
/// release of the start-load lock and the save, a whole `gateway kill-switch on` can run. A bare
/// `save_to_file` writes back the whole state in memory and destroys its `KILL_SWITCH_TRIGGERED`
/// AND the anchor against replay (`last_kill_switch_seq`): a kill switch without a trace, and the
/// next start fails closed under `KsSeqBinding::ExactAudit`.
///
/// There are two parts, and only the call that saves differs:
/// - part 1: a stale store and `save_to_file`, so the record is LOST;
/// - part 2: a stale store and `persist_boot_audit`, so it is kept.
///
/// ⚠ LIMIT: the cell shows what the save does to a stale store, and NOT that a command gets into
/// the window. A race against a second PROCESS could not be won in a deterministic way;
/// `start_refuses_when_another_policy_was_confirmed_in_its_window` writes in the window from the
/// installer of the signal handler (I11).
#[test]
fn persist_boot_audit_preserves_concurrent_kill_switch_record() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let stdin = format!("{pass}\n");

    // The keys, once for each home from its master key (I-45 (a)): `audit_hmac` for the load,
    // `ks_signing` for the check.
    fn keys_of(home: &Path) -> crate::key_root::DerivedKeys {
        derive_test_root(home, crate::secret_store::tests::TEST_PASS)
            .audit_and_ks_keys()
            .expect("key derivation")
    }

    // -- Part 1: a stale store and a bare save --
    let dir = setup_start_dir(test_offline_policy());
    let home = dir.path();
    let audit_path = home.join(AUDIT_FILE);
    let k = keys_of(home);
    let load =
        |p: &Path| KeyedChain::load_without_tail_anchor(p, &k.audit_hmac).expect("audit must load");

    // The load of the start: the store knows only the state of `init` and is not updated from here
    // on.
    let mut stale_store = load(&audit_path);
    let len_at_boot_load = stale_store.len();

    // The command runs after the lock is released.
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &stdin);
    assert_eq!(code, 0, "kill-switch on must go through: {stderr}");

    // What is in the file BEFORE the loss.
    let after_cli = load(&audit_path);
    assert!(
        after_cli.len() > len_at_boot_load,
        "precondition: the CLI MUST have written records ({} → {})",
        len_at_boot_load,
        after_cli.len()
    );
    assert_eq!(
        kill_switch::last_kill_switch_seq(&after_cli).expect("anchor"),
        1,
        "precondition: the CLI sets ks_seq=1"
    );

    // The start goes on with the STALE store: it appends GATEWAY_STARTED and saves.
    append_boot_started(&mut stale_store);
    stale_store.save_to_file(&audit_path).expect("boot persist");

    // The record is lost.
    let after_boot = load(&audit_path);
    assert!(
        !after_boot
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_TRIGGERED"),
        "the KILL_SWITCH_TRIGGERED record is destroyed: a kill switch without a trace in the audit"
    );
    let anchor_after_boot = kill_switch::last_kill_switch_seq(&after_boot).expect("anchor");
    assert_eq!(
        anchor_after_boot, 0,
        "the anchor MUST have fallen back (1 → 0)"
    );

    // So the next start fails closed.
    let vk = ed25519_dalek::SigningKey::from_bytes(&k.ks_signing).verifying_key();
    let err = kill_switch::load_verified_state(
        &home.join(KILL_SWITCH_FILE),
        &home.join(KILL_SWITCH_SIG_FILE),
        &vk,
        anchor_after_boot,
        kill_switch::KsSeqBinding::ExactAudit,
    )
    .expect_err("the boot MUST reject the state next to the shortened chain");
    assert!(
        err.to_string().contains("kill-switch state/audit mismatch"),
        "the lost anchor MUST end as a state/audit mismatch: {err}"
    );

    // -- Part 2: the same steps and the same stale store, but saved with `persist_boot_audit`, as
    // the start does --
    let dir2 = setup_start_dir(test_offline_policy());
    let home2 = dir2.path();
    let audit_path2 = home2.join(AUDIT_FILE);
    let k2 = keys_of(home2);
    let load2 = |p: &Path| {
        KeyedChain::load_without_tail_anchor(p, &k2.audit_hmac).expect("audit must load")
    };

    let mut stale_store2 = load2(&audit_path2);
    let (code, _, stderr) = run_cli(home2, &["kill-switch", "on"], &stdin);
    assert_eq!(code, 0, "kill-switch on (part 2): {stderr}");

    append_boot_started(&mut stale_store2);
    if let Err(e) = persist_boot_audit(&mut stale_store2, &audit_path2) {
        panic!("boot persist: {e}");
    }

    let after_boot2 = load2(&audit_path2);
    assert!(
        after_boot2
            .records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_TRIGGERED"),
        "merge_and_save MUST keep the KS record written at the same time"
    );
    assert!(
        after_boot2
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_STARTED"),
        "merge_and_save MUST keep its own boot record too"
    );
    assert_eq!(
        kill_switch::last_kill_switch_seq(&after_boot2).expect("anchor"),
        1,
        "with merge_and_save the anchor MUST be kept"
    );
    let vk2 = ed25519_dalek::SigningKey::from_bytes(&k2.ks_signing).verifying_key();
    kill_switch::load_verified_state(
        &home2.join(KILL_SWITCH_FILE),
        &home2.join(KILL_SWITCH_SIG_FILE),
        &vk2,
        1,
        kill_switch::KsSeqBinding::ExactAudit,
    )
    .expect("after the merge the boot MUST pass");
}

// -- Fixtures of the daemon: policy, start, request and stop --

/// Like `e2e_mock_policy_for_real_uid`, with a limit of calls (10,000 per minute) that a long run
/// does not reach.
#[cfg(feature = "mock-connector")]
fn long_run_policy_for_real_uid() -> String {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    format!(
        r#"{{
            "policy_version": "1",
            "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
            "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
            "roles": [{{ "id": "r_ai", "capability_refs": ["cap_ai", "cap_bind"] }}],
            "capabilities": [
                {{
                    "id": "cap_ai", "action": "ai.request",
                    "scope": {{ "providers": ["test-mock"], "models": ["mock-1"] }},
                    "limits": {{ "max_calls_per_minute": 10000, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
                    "ttl_seconds": 0
                }},
                {{
                    "id": "cap_bind", "action": "gateway.bind",
                    "scope": {{ "address": "unix" }},
                    "limits": {{ "max_calls_per_minute": 10 }},
                    "ttl_seconds": 0
                }}
            ],
            "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
            "network": {{ "offline_mode": false, "transport": {{ "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }}, "allowlist": [{{ "id": "dst_mock", "host": "mock.local", "port": 443, "ip_pins": [] }}] }},
            "audit": {{}}
        }}"#
    )
}

/// The counterpart: a policy with ONLY `gateway.bind`, which the daemon needs for its socket, and
/// NO `ai.request`. The subject exists but has no such capability, so every request is denied by
/// default.
#[cfg(feature = "mock-connector")]
fn long_run_empty_policy_for_real_uid() -> String {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    format!(
        r#"{{
            "policy_version": "1",
            "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
            "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
            "roles": [{{ "id": "r_bind", "capability_refs": ["cap_bind"] }}],
            "capabilities": [
                {{
                    "id": "cap_bind", "action": "gateway.bind",
                    "scope": {{ "address": "unix" }},
                    "limits": {{ "max_calls_per_minute": 10 }},
                    "ttl_seconds": 0
                }}
            ],
            "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_bind"], "binding_enabled": true }}],
            "network": {{ "offline_mode": false, "transport": {{ "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }}, "allowlist": [] }},
            "audit": {{}}
        }}"#
    )
}

/// Sends a request to the socket of the gateway and returns the answer.
#[cfg(feature = "mock-connector")]
fn send_request_over_socket(sock_path: &Path, request: &[u8]) -> serde_json::Value {
    let client = crate::test_support::unix_client(sock_path, std::time::Duration::from_secs(10));
    crate::test_support::http_exchange(&client, &crate::test_support::http_post(request))
        .expect("HTTP roundtrip")
        .json()
}

/// Starts the daemon as a process of its own and returns its guard.
fn start_daemon_with_socket(home: &Path, passphrase: &str) -> DaemonGuard {
    let mut cmd = std::process::Command::new(gateway_bin());
    cmd.args(test_helpers::START);
    start_daemon_with_socket_via(home, passphrase, cmd)
}

/// [`start_daemon_with_socket`] with the start command of the caller.
fn start_daemon_with_socket_via(
    home: &Path,
    passphrase: &str,
    mut cmd: std::process::Command,
) -> DaemonGuard {
    use std::process::Stdio;

    let sock_path = home.join(crate::cli_util::SOCKET_FILE);
    let child = DaemonGuard::spawn(
        cmd.env("GATEWAY_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );

    if let Some(mut stdin) = child.take_stdin() {
        crate::test_support::feed_stdin(&mut stdin, format!("{passphrase}\n").as_bytes());
    }

    wait_until_it_listens(&child, &sock_path);
    child
}

/// Waits until the daemon `child` listens at its socket `sock_path` (`test_support.rs::listens_at`),
/// at most 60 s: enough for the start with the derivation of the keys, also with other cells
/// running. If the daemon ends before that, or the time is over, the cell fails with its exit status
/// and its stderr.
fn wait_until_it_listens(child: &DaemonGuard, sock_path: &Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !crate::test_support::listens_at(sock_path) {
        let ended = child.try_wait().expect("the state of the daemon");
        if ended.is_some() || std::time::Instant::now() >= deadline {
            if ended.is_none() {
                child.kill().expect("the daemon is killed");
            }
            let said = child.take_stderr().map_or_else(String::new, |mut stderr| {
                crate::test_support::diagnostic_text(&mut stderr)
            });
            panic!("the daemon does not listen at its socket; ended: {ended:?}\nstderr:\n{said}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Stops the daemon cleanly (SIGTERM, then it waits).
#[cfg(feature = "mock-connector")]
fn stop_daemon_with_sigterm(child: &DaemonGuard) {
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let start_wait = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                assert_eq!(
                    status.code(),
                    Some(0),
                    "gateway must exit with code 0 after SIGTERM"
                );
                return;
            }
            Ok(None) => {
                if start_wait.elapsed().as_secs() > 10 {
                    panic!("gateway did not exit within 10s after SIGTERM");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("wait error: {e}"),
        }
    }
}

// -- Fixtures: a falsified last line of the chain --

/// Replaces the last line of the audit file with `f(line)`.
/// ⛔ The ONE place for fixtures that falsify the last line: a second copy would drift apart when
/// the format changes.
fn rewrite_last_audit_line(audit_path: &Path, f: impl FnOnce(&str) -> String) {
    let content = std::fs::read_to_string(audit_path).expect("fixture: read audit");
    let lines: Vec<&str> = content.lines().collect();
    let last = lines.last().expect("fixture: audit not empty");
    let replaced = f(last);
    let mut kept: Vec<String> = lines[..lines.len() - 1]
        .iter()
        .map(|l| l.to_string())
        .collect();
    kept.push(replaced);
    std::fs::write(audit_path, format!("{}\n", kept.join("\n"))).expect("fixture: write audit");
}

/// Removes the field `hmac_present` from the last line. A required field is missing then, so the
/// line is no record any more and the chain cannot be read.
fn drop_last_record_hmac_present(audit_path: &Path) {
    rewrite_last_audit_line(audit_path, |last| {
        let mut record: serde_json::Value =
            serde_json::from_str(last).expect("fixture: the last line is JSON");
        record
            .as_object_mut()
            .expect("fixture: the last line is an object")
            .remove("hmac_present")
            .expect("fixture: the last line carries hmac_present");
        serde_json::to_string(&record).expect("fixture: serialize the last line")
    });
}

/// Adds `approved_by_subject_id` with an empty value to the last line. That is an unknown field, so
/// the line is no record any more and the chain cannot be read.
///
/// ⚠ Fixture trap: if the line had the field already, nothing would be falsified; so the fixture
/// checks that it does not.
fn add_approved_by_subject_id_to_last_record(audit_path: &Path) {
    rewrite_last_audit_line(audit_path, |last| {
        let mut record: serde_json::Value =
            serde_json::from_str(last).expect("fixture: the last line is JSON");
        let previous = record
            .as_object_mut()
            .expect("fixture: the last line is an object")
            .insert(
                "approved_by_subject_id".to_string(),
                serde_json::Value::String(String::new()),
            );
        assert!(
            previous.is_none(),
            "fixture: the last line must not carry approved_by_subject_id"
        );
        serde_json::to_string(&record).expect("fixture: serialize the last line")
    });
}

// -- The check value of the door at the start --

/// Only `door_port` without a check value in the policy is refused, with its message; every other
/// combination is fine.
#[test]
fn door_opt_in_needs_the_check_value_only_with_a_door_port() {
    let port = std::num::NonZeroU16::new(18080);
    let door = crate::policy_schema::DoorAccess {
        token_sha256: "0".repeat(64),
    };
    assert_eq!(
        check_door_opt_in(port, None),
        Err("door_port is set, but the policy has no network.door".to_string())
    );
    assert_eq!(check_door_opt_in(port, Some(&door)), Ok(()));
    assert_eq!(check_door_opt_in(None, None), Ok(()));
    assert_eq!(check_door_opt_in(None, Some(&door)), Ok(()));
}

// -- With a running daemon --

#[path = "cli_daemon_e2e_tests.rs"]
mod daemon_e2e;

// -- The check of the home for the commands, and the target of `init` --

#[path = "cli_home_gate_tests.rs"]
mod home_gate;

// -- The passphrase and input at the terminal --

#[path = "cli_passphrase_dialog_tests.rs"]
mod passphrase_dialog;

// -- The reset of the home --

#[path = "cli_reset_tests.rs"]
mod reset;

// -- The command `kill-switch`: switch, intent and message --

#[path = "cli_ks_toggle_tests.rs"]
mod ks_toggle;

// -- The gates before the kill switch is turned off --

#[path = "cli_ks_gates_tests.rs"]
mod ks_gates;

// -- The reset of a broken chain at the start --

#[path = "cli_chain_reset_tests.rs"]
mod chain_reset;

// -- An open intent of the secret store at the start --

#[path = "cli_intent_at_boot_tests.rs"]
mod intent_at_boot;

// -- The chain with HMACs in the commands, and their messages --

#[path = "cli_hmac_chain_tests.rs"]
mod hmac_chain;

// -- A crash found at the start, and the abort note --

#[path = "cli_crash_at_boot_tests.rs"]
mod crash_at_boot;

// -- The start up to the bind --

#[path = "cli_boot_bind_tests.rs"]
mod boot_bind;

// -- The kill switch with a running daemon --

#[cfg(feature = "mock-connector")]
#[path = "cli_ks_daemon_tests.rs"]
mod ks_daemon;

// -- The full stack with the built program --

#[path = "cli_full_stack_tests.rs"]
mod full_stack;

// -- The hardened process and the locked memory of the keys --

#[path = "cli_process_hardening_tests.rs"]
mod process_hardening;

// -- Write errors on stdout and stderr --

#[path = "cli_write_errors_tests.rs"]
mod write_errors;

// -- The long run under load --

#[cfg(feature = "mock-connector")]
#[path = "cli_long_run_tests.rs"]
mod long_run;

// -- The activation of the policy: anchor, confirmation, what is shown --

#[path = "cli_activation_tests.rs"]
mod activation;

// -- The commands `policy show`, `policy validate` and `status` --

#[path = "cli_policy_status_tests.rs"]
mod policy_status;

// -- The tail anchor of the chain (`AUDIT_HMAC_SPEC` §7) --

#[path = "cli_tail_anchor_tests.rs"]
mod tail_anchor;

// -- `init` and `start`: home, checks and failures before the run --

#[path = "cli_init_start_tests.rs"]
mod init_start;

// -- The record of the start, crash, note, root and unfinished saves --

#[path = "cli_boot_persist_tests.rs"]
mod boot_persist;

// -- The activation in the start (I10), question and rejection --

#[path = "cli_boot_activation_tests.rs"]
mod boot_activation;

// -- Bind, door, output, signals and stop (RT2) --

#[path = "cli_boot_runtime_tests.rs"]
mod boot_runtime;

// -- The check of the own program at the start --

#[path = "cli_self_integrity_tests.rs"]
mod self_integrity;

// -- The lines of the start report and of the confirmation of the policy --

#[path = "cli_report_lines_tests.rs"]
mod report_lines;

// -- Config and policy fit each other --

#[path = "cli_consistency_tests.rs"]
mod consistency;

// -- The command `secret` and the minimum of the passphrase --

#[path = "cli_secret_cmd_tests.rs"]
mod secret_cmd;

// -- The commands `audit verify` and `audit fingerprint` --

#[path = "cli_audit_verify_tests.rs"]
mod audit_verify;

// -- The rotation of the chain and `audit verify --with-archives` --

#[path = "cli_audit_rotate_tests.rs"]
mod audit_rotate;

// -- The command `init`: home, files, root file and output --

#[path = "cli_init_cmd_tests.rs"]
mod init_cmd;

// -- The flag `--home` and the path of the home from the environment --

#[path = "cli_home_path_tests.rs"]
mod home_path;

// -- Addresses that are not public, in the audit --

#[path = "cli_non_public_audit_tests.rs"]
mod non_public_audit;

// -- Terminal, socket and secrets with the built program --

#[path = "cli_terminal_socket_tests.rs"]
mod terminal_socket;

// -- Whether the start needs secrets --

#[path = "cli_start_secrets_tests.rs"]
mod start_secrets;

// -- The mock provider: release, `--allow-mock` and record --

#[path = "cli_mock_guard_tests.rs"]
mod mock_guard;

// -- The commands `add`, `remove` and `kill-switch on` with the built program --

#[path = "cli_provider_cmd_tests.rs"]
mod provider_cmd;

// -- What `status` and `start` say about a damaged file of the home --

#[path = "cli_damage_tests.rs"]
mod damage;

// -- `policy hash`, `status` and calls without a subcommand --

#[path = "cli_hash_status_tests.rs"]
mod hash_status;

// -- Helpers for the cells with the built program --

/// The test passphrase as text, for stdin.
fn test_pass_text() -> &'static str {
    std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII")
}

/// The build of the program for the cells runs with `--locked` and `--offline`: it never writes the
/// lock file anew and never goes to the network.
#[test]
fn the_inner_build_is_locked_and_offline() {
    let args = inner_build_args();
    assert_eq!(args.first(), Some(&"build"), "{args:?}");
    assert!(args.contains(&"--locked"), "{args:?}");
    assert!(args.contains(&"--offline"), "{args:?}");
}
