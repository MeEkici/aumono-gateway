//! Helpers for the cells of the whole crate: they find and call the built program, also at a
//! terminal, prepare homes and list the forms of the commands. Included via `#[path]` in `cli.rs`
//! (`mod test_helpers`).

use std::path::{Path, PathBuf};

pub fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Asserts that `want` is a whole line of `output`.
#[track_caller]
pub fn assert_line(output: &str, want: &str) {
    assert!(
        output.lines().any(|line| line == want),
        "no line {want:?} in:\n{output}"
    );
}

/// What the record of a command has behind the four fields with which it names the command; the cell
/// fails if these are not in front, each in its place and with a value (`caller.rs::Writer`).
#[track_caller]
pub fn behind_the_writer(detail: &str) -> &str {
    let mut rest = detail;
    for name in ["uid:", "pid:", "program:", "parents:"] {
        let (field, behind) = rest.split_once(';').unwrap_or((rest, ""));
        assert!(
            field.len() > name.len() && field.starts_with(name),
            "{name} in its place: {detail}"
        );
        rest = behind;
    }
    rest
}

/// The detail of a record that this process has written itself, with `text`: the process and what has
/// started it are in front.
pub fn written_here(text: &str) -> String {
    crate::caller::Writer::of_this_process().in_front_of(text)
}

/// What stderr contains if a command refuses `home`: what is wrong with the path, and below that
/// what helps.
pub fn home_refusal(fault: &str, home: &Path, hint: &str) -> String {
    format!("error: {fault}: {}\nhint:  {hint}\n", home.display())
}

/// What the check of the home advises for a wrong mode.
pub const MODE_HINT: &str = "restrict the directory to its owner with chmod 700";

/// What the check of the home advises if there is no home.
pub const MISSING_HINT: &str = "run 'gateway init' first";

/// What the check of the home advises for a symlink at the home or above it.
pub const SYMLINK_HINT: &str = "point GATEWAY_HOME or --home at the real directory";

/// The refusal of a passphrase that is too short.
pub const TOO_SHORT: &str = "error: passphrase too short (minimum 15 characters)";

/// The refusal of a passphrase that does not open the hull of the root file.
pub const DOES_NOT_OPEN: &str = "error: key_root.bin does not open with this passphrase";

/// What the commands print if the secret store does not fit the chain.
pub const ROLLBACK_DETECTED: &str = "rollback detected: secrets.gwss is missing or older than the \
    audit chain says - restore the gateway home from your backup; if the gateway archived a \
    corrupted chain at start, run 'gateway audit reanchor --confirm'";

/// What the commands print if the secret store does not open although the passphrase has opened the
/// root file.
pub const STORE_DAMAGED: &str = "decryption failed: secrets.gwss is damaged or was changed - \
    restore the gateway home from your backup";

/// What a command prints if somebody else holds the audit lock for longer than it waits.
pub const LOCK_HELD_LINES: &str = "error: audit lock held by another process\nhint:  run the \
    command again when the other process has finished\n";

/// Holds the audit lock of the home `dir` for `time` from now on, like a gateway that is saving: it
/// is taken when this returns, and a thread releases it. The caller joins the thread.
pub fn hold_audit_lock_for(dir: &Path, time: std::time::Duration) -> std::thread::JoinHandle<()> {
    let held = crate::audit::AuditLock::try_acquire(&dir.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the audit lock is free");
    std::thread::spawn(move || {
        std::thread::sleep(time);
        drop(held);
    })
}

/// The remedy of every command for a chain that cannot be read.
pub const RESTORE_THE_HOME: &str = "if audit.json is damaged, do not delete the gateway home, \
    restore it from your backup";

/// The remedy of every command for a chain that was changed.
pub const START_ARCHIVES_IT: &str = "'gateway start' archives this chain and deletes the \
    kill-switch state - back up the gateway home first";

/// The line with the reason `line`, and below it the remedy for a chain that was changed.
pub fn changed_chain(line: &str) -> String {
    format!("{line}\nhint:  {START_ARCHIVES_IT}")
}

/// What stderr contains if the root file of `home` is missing after `init`.
pub fn key_root_missing(home: &Path) -> String {
    home_refusal(
        "key_root.bin missing after init - possible tampering (file deleted)",
        home,
        "restore key_root.bin from your backup - do not delete the gateway home",
    )
}

/// The message that `policy.json` (`actual`) is not the version confirmed last (`anchored`); both
/// are whole texts of the file.
pub fn anchor_mismatch(anchored: &str, actual: &str) -> String {
    let of = |file: &str| crate::policy::policy_hash(file).expect("fixture: the file hashes");
    format!(
        "policy does not match the last confirmed one (anchor={}, actual={}) - verify the change \
         was intended, then confirm it",
        of(anchored),
        of(actual)
    )
}

/// The remedy of every command for a policy, and for a config, that does not load.
pub const CORRECT_POLICY: &str = "correct policy.json or restore it from your backup";
pub const CORRECT_CONFIG: &str = "correct config.toml or restore it from your backup";

/// What stderr contains if the policy with the text `json` does not load.
pub fn unloadable_policy(json: &str) -> String {
    let cause = crate::policy_schema::Policy::parse(json).expect_err("fixture: it does not load");
    format!("error: policy: {cause}\nhint:  {CORRECT_POLICY}\n")
}

/// What stderr contains if the config with the text `toml` does not load.
pub fn unloadable_config(toml: &str) -> String {
    let cause = crate::config::parse_toml(toml).expect_err("fixture: it does not load");
    format!("error: config: config parse: {cause}\nhint:  {CORRECT_CONFIG}\n")
}

/// The warning of a start about the crash of the run before it: `reason` is its second line, `seq`
/// and `ts` name the last record before the crash.
pub fn crash_warning_lines(reason: &str, seq: u64, ts: &str) -> [String; 5] {
    [
        "WARNING: previous daemon did not shut down cleanly".to_string(),
        reason.to_string(),
        format!("  last audit record: seq={seq} ts={ts}"),
        format!("  audit events between {ts} and crash may be missing"),
        "  action: check provider logs for unrecorded requests in this window".to_string(),
    ]
}

/// `start` for a home whose config has a mock provider in a build with the mock connector: only
/// that build knows the switch.
#[cfg(feature = "mock-connector")]
pub const START: &[&str] = &["start", "--allow-mock"];
#[cfg(not(feature = "mock-connector"))]
pub const START: &[&str] = &["start"];

/// Changes the first hex digit of the field `record_hmac` in line `line_idx` of the audit file.
/// `record_hash` does not cover this field (`audit_hash.rs::compute_record_hash`), so the chain is
/// consistent up to the check of the HMACs, and the change needs no key.
pub fn flip_record_hmac_hex_digit(audit_path: &Path, line_idx: usize) {
    let text = std::fs::read_to_string(audit_path).expect("flip: read audit");
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let marker = "\"record_hmac\":\"";
    let start = lines[line_idx]
        .find(marker)
        .expect("flip: record_hmac field")
        + marker.len();
    let first = lines[line_idx].as_bytes()[start] as char;
    assert!(
        first.is_ascii_hexdigit(),
        "flip: line {line_idx} MUST have a filled HMAC, got {first:?}"
    );
    let flipped = if first == 'f' { '0' } else { 'f' };
    lines[line_idx].replace_range(start..start + 1, &flipped.to_string());
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("flip: write audit");
}

/// Appends the line `garbage` with its line end to the chain in the home `home`: a last line that
/// every load drops.
pub fn append_a_line_that_is_no_record(home: &Path) {
    let audit_path = home.join(crate::cli_util::AUDIT_FILE);
    let mut chain = std::fs::read(&audit_path).expect("fixture: read the chain");
    chain.extend_from_slice(b"garbage\n");
    std::fs::write(&audit_path, &chain).expect("fixture: a line that is no record");
}

/// The lines of `stderr` that name a dropped last line of the chain.
pub fn discarded_line_warnings(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .filter(|line| line.starts_with("warning: last line of the audit file"))
        .collect()
}

/// The features for the build in [`gateway_bin`]: exactly the ones with which this test binary was
/// compiled.
#[cfg(feature = "mock-connector")]
const FEATURES: &[&str] = &["--features", "mock-connector"];

/// The features for the build in [`gateway_bin`]: exactly the ones with which this test binary was
/// compiled.
#[cfg(not(feature = "mock-connector"))]
const FEATURES: &[&str] = &[];

/// The arguments of the build that [`gateway_bin`] starts. It has the profile and the features of
/// this test binary, or a cell would check another state than the one it runs in. With `--locked`
/// and `--offline` the build never writes the lock file anew and never goes to the network.
pub fn inner_build_args() -> Vec<&'static str> {
    // In an optimized test binary `cfg!(debug_assertions)` is false.
    let profile: &[&str] = if cfg!(debug_assertions) {
        &["build", "--quiet", "--locked", "--offline"]
    } else {
        &["build", "--quiet", "--locked", "--offline", "--release"]
    };
    profile.iter().chain(FEATURES.iter()).copied().collect()
}

/// The program for the cells that start it as a process. `cargo test` builds only the test binary;
/// this builds the program once for each test process, into a target directory of its own,
/// `<profile directory>/e2e-bin` next to the test binary
/// (`<profile directory>/deps/<test binary>`), so the two builds share no artifacts.
///
/// Fixture trap: under nextest every cell is a process of its own and calls the build. After a
/// change of the source or of the lock file the first call compiles, and the cells started at the
/// same time wait at the lock of cargo.
pub fn gateway_bin() -> PathBuf {
    use std::sync::Once;
    static BUILD: Once = Once::new();
    let mut target_dir = std::env::current_exe().expect("current_exe");
    target_dir.pop();
    target_dir.pop();
    target_dir.push("e2e-bin");
    BUILD.call_once(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "the build of the program has no deadline of its own: it takes as long as it compiles, and otherwise ends at the deadline of the run"
        )]
        let status = std::process::Command::new("cargo")
            .args(inner_build_args())
            .arg("--target-dir")
            .arg(&target_dir)
            .status()
            .expect("cargo build");
        assert!(status.success(), "cargo build failed");
    });
    target_dir.push(if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    });
    target_dir.push("gateway");
    target_dir
}

/// Runs `gateway <cli_args>` in the home `dir` with `stdin_input` on stdin: exit code, stdout and
/// stderr. If the command does not end within the time of `test_support_child_tests.rs::output_of`,
/// it is killed and the cell is red, also for a `start` that nothing stops.
pub fn run_cli(dir: &Path, cli_args: &[&str], stdin_input: &str) -> (i32, String, String) {
    text_outcome(crate::test_support::output_of(
        spawn_cli(dir, cli_args, stdin_input),
        &format!("gateway {cli_args:?}"),
    ))
}

/// Like [`run_cli`], with the time limit of the caller and without a panic: `None` means that the
/// command did not end within `deadline` and was killed and reaped
/// (`test_support_child_tests.rs::output_within`). For cells that name this outcome themselves.
pub fn run_cli_within(
    dir: &Path,
    cli_args: &[&str],
    stdin_input: &str,
    deadline: std::time::Duration,
) -> Option<(i32, String, String)> {
    crate::test_support::output_within(spawn_cli(dir, cli_args, stdin_input), deadline)
        .map(text_outcome)
}

/// Starts `gateway <cli_args>` in the home `dir` with three pipes and writes `stdin_input`; after
/// that the stdin of the child is closed.
fn spawn_cli(dir: &Path, cli_args: &[&str], stdin_input: &str) -> std::process::Child {
    use std::process::{Command, Stdio};

    let mut child = Command::new(gateway_bin())
        .args(cli_args)
        .env("GATEWAY_HOME", dir)
        // A HOME that does not exist (as for `nobody`), so no cell reads or writes the `~/.bashrc`
        // of the developer.
        .env("HOME", "/nonexistent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn gateway binary");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, stdin_input.as_bytes());
    }
    child
}

/// The exit code, stdout and stderr of an output as text.
fn text_outcome(output: std::process::Output) -> (i32, String, String) {
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Like [`run_cli`], but the stdin of the child is a real pseudo terminal, for commands that ask
/// whether they are at one (`gateway add`, `remove`). stdout and stderr stay pipes.
///
/// The whole input is in the terminal before the child starts
/// ([`crate::test_support::pty_with_input`]); the terminal gives it out line by line, whenever the
/// child reads and even if it ends before that. What the terminal echoes stays unread. The other
/// end of the terminal stays open until the child has ended, so there is no early EIO or SIGHUP.
/// The end of the child has the time limit of [`run_cli_pty_dialog`].
pub fn run_cli_pty(dir: &Path, cli_args: &[&str], pty_input: &str) -> (i32, String, String) {
    run_cli_pty_dialog(dir, cli_args, pty_input, Vec::new())
}

/// A step of a dialog at the terminal: the helper waits until the stderr of the child contains
/// `marker` behind the prompt of the step before, and then writes what `answer` makes of the stderr
/// read so far.
pub struct PtyStep<'a> {
    pub marker: &'a str,
    pub answer: Box<dyn FnOnce(&str) -> String + 'a>,
}

/// The time limit for each wait of a dialog at the terminal; it is long enough for the Argon2
/// computation in a test build.
const PTY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(300);

/// Like [`run_cli_pty`], but as a dialog: `first` is in the terminal before the child starts; at
/// each step the helper waits for its prompt and only then writes its answer ([`PtyStep`]). For
/// cells whose input arises from the output of the child. stdout and stderr are read in threads of
/// their own, so no pipe fills up.
///
/// Each wait, for a prompt and after the last step for the end of stderr, has the time limit
/// [`PTY_DEADLINE`]. When it is over, also if the child hangs silently, the child is killed and the
/// cell is red, with the stderr read so far. The end of the child after that and the rest of stdout
/// have the time limit of `test_support_child_tests.rs::output_of`. `HOME` does not exist, as for
/// [`run_cli`].
pub fn run_cli_pty_dialog(
    dir: &Path,
    cli_args: &[&str],
    first: &str,
    steps: Vec<PtyStep<'_>>,
) -> (i32, String, String) {
    run_cli_pty_dialog_with_home(dir, Path::new("/nonexistent"), cli_args, first, steps)
}

/// [`run_cli_pty_dialog`] with `user_home` as `HOME`, for cells that need a
/// `~/.bashrc`.
pub fn run_cli_pty_dialog_with_home(
    dir: &Path,
    user_home: &Path,
    cli_args: &[&str],
    first: &str,
    steps: Vec<PtyStep<'_>>,
) -> (i32, String, String) {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let (master, slave) = crate::test_support::pty_with_input(first.as_bytes());
    let mut child = Command::new(gateway_bin())
        .args(cli_args)
        .env("GATEWAY_HOME", dir)
        .env("HOME", user_home)
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn gateway binary on pty");
    let mut stdout_pipe = child.stdout.take().expect("stdout is piped");
    let stdout_reader = crate::test_support::Watched::spawn(move || {
        let mut out = Vec::new();
        stdout_pipe
            .read_to_end(&mut out)
            .expect("fixture: the child's stdout reads to the end");
        out
    });
    // stderr comes in pieces through a channel, so the time limit counts also if the child hangs
    // silently; a `read` that blocks has none.
    let mut stderr_pipe = child.stderr.take().expect("stderr is piped");
    let (tx, rx) = std::sync::mpsc::channel::<std::io::Result<Vec<u8>>>();
    let stderr_reader = std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            let piece = match stderr_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => Ok(chunk[..n].to_vec()),
                Err(e) => Err(e),
            };
            let failed = piece.is_err();
            if tx.send(piece).is_err() || failed {
                break;
            }
        }
    });

    let mut stderr_bytes: Vec<u8> = Vec::new();
    let mut asked = 0;
    for step in steps {
        assert!(
            !step.marker.is_empty(),
            "fixture: a step waits for a prompt"
        );
        let deadline = std::time::Instant::now() + PTY_DEADLINE;
        asked = loop {
            if let Some(at) = stderr_bytes[asked..]
                .windows(step.marker.len())
                .position(|window| window == step.marker.as_bytes())
            {
                break asked + at + step.marker.len();
            }
            match next_stderr_piece(&rx, deadline) {
                Ok(Some(piece)) => stderr_bytes.extend_from_slice(&piece),
                Ok(None) => kill_and_fail(
                    &mut child,
                    &format!("the child ended before the prompt {:?}", step.marker),
                    &stderr_bytes,
                ),
                Err(reason) => kill_and_fail(
                    &mut child,
                    &format!("the prompt {:?}: {reason}", step.marker),
                    &stderr_bytes,
                ),
            }
        };
        let answer = (step.answer)(&String::from_utf8_lossy(&stderr_bytes));
        crate::test_support::type_at(&master, answer.as_bytes());
    }
    let deadline = std::time::Instant::now() + PTY_DEADLINE;
    loop {
        match next_stderr_piece(&rx, deadline) {
            Ok(Some(piece)) => stderr_bytes.extend_from_slice(&piece),
            Ok(None) => break,
            Err(reason) => kill_and_fail(
                &mut child,
                &format!("the end of stderr: {reason}"),
                &stderr_bytes,
            ),
        }
    }
    stderr_reader.join().expect("stderr reader");
    let status =
        crate::test_support::output_of(child, &format!("gateway {cli_args:?} at the terminal"))
            .status;
    drop(master);
    let stdout = stdout_reader
        .join("the reader of the command's stdout")
        .expect("stdout reader");
    (
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
    )
}

/// The next piece of the child's stderr until `deadline`; `Ok(None)` is the end of stderr, `Err`
/// says why none came until then.
fn next_stderr_piece(
    rx: &std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    deadline: std::time::Instant,
) -> Result<Option<Vec<u8>>, String> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok(piece)) => Ok(Some(piece)),
        Ok(Err(e)) => Err(format!("reading the child's stderr failed: {e}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(format!("nothing within {} s", PTY_DEADLINE.as_secs()))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
    }
}

/// Kills the child and makes the cell red, with `what` and the stderr read so far.
fn kill_and_fail(child: &mut std::process::Child, what: &str, stderr: &[u8]) -> ! {
    crate::test_support::kill_and_reap(child);
    panic!("{what}: {}", String::from_utf8_lossy(stderr))
}

/// [`run_cli_pty_dialog`] with one step and the fixed answer `second`; `between()` runs after the
/// prompt and before the answer, for cells that change the state BETWEEN two inputs of the
/// operator.
pub fn run_cli_pty_staged<'a>(
    dir: &Path,
    cli_args: &[&str],
    first: &str,
    marker: &'a str,
    between: impl FnOnce() + 'a,
    second: &'a str,
) -> (i32, String, String) {
    let answer = move |_: &str| {
        between();
        second.to_string()
    };
    run_cli_pty_dialog(
        dir,
        cli_args,
        first,
        vec![PtyStep {
            marker,
            answer: Box::new(answer),
        }],
    )
}

/// The master key of the test home, opened from its root file with `passphrase`.
/// ⚠ It costs a real Argon2 computation.
pub fn derive_test_root(dir: &Path, passphrase: &[u8]) -> crate::key_root::RootKey {
    let bytes = std::fs::read(dir.join(crate::cli_util::KEY_ROOT_FILE))
        .expect("the root file of the test home is readable");
    let file = crate::key_root::RootFile::parse(&bytes)
        .expect("the root file of the test home is a root file");
    let pass = crate::secret_store::stabilize_passphrase(passphrase)
        .expect("the passphrase of the cell passes every rule");
    file.open(&pass)
        .expect("the passphrase opens the root file")
}

pub fn derive_test_hmac_key(dir: &Path, passphrase: &[u8]) -> [u8; 32] {
    *derive_test_root(dir, passphrase)
        .audit_hmac()
        .expect("deriving the HMAC key must not fail")
}

/// The key of the secret store of the test home, from the root file with `TEST_PASS`.
/// ⚠ It costs a real Argon2 computation.
pub fn derive_test_store_key(dir: &Path) -> crate::key_root::StoreKey {
    derive_test_root(dir, crate::secret_store::tests::TEST_PASS)
        .store_key()
        .expect("store key")
}

/// The two lines of the passphrase for `init` in a pipe: the passphrase and its repetition.
pub fn init_passphrase_lines(passphrase: &str) -> String {
    format!("{passphrase}\n{passphrase}\n")
}

/// The stdin for an `init` in a process of its own (I-45 (a)): the two lines of the passphrase and
/// the recovery key [`TEST_RECOVERY_KEY`].
pub fn init_stdin_for(passphrase: &str) -> String {
    format!("{}{TEST_RECOVERY_KEY}\n", init_passphrase_lines(passphrase))
}

/// [`init_stdin_for`] with the passphrase `TEST_PASS` that all cells use, as `test_pass_reader`
/// does for an `init` in the process.
pub fn init_stdin() -> String {
    init_stdin_for(
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII"),
    )
}

/// A valid recovery key for cells: eight groups, 11 * v each with v from 1 to
/// 8.
pub const TEST_RECOVERY_KEY: &str = "000011-000022-000033-000044-000055-000066-000077-000088";

/// Every form of a command that runs only with a home that has passed the check of the home: one
/// form for each variant of `KeyFreeCommand`, `RootedCommand` and `KeyedCommand`
/// (`cli_command.rs`); `cli_command_tests.rs::homed_row` names the row of a variant. `init` and
/// `start` treat the home themselves; no command at all, `policy hash` and `policy validate <file>`
/// need none.
pub const HOMED_FORMS: [&[&str]; 44] = [
    &["stop"],
    &["reload"],
    &["status"],
    &["audit", "verify"],
    &["audit", "fingerprint"],
    &["audit", "rotate"],
    &["audit", "reanchor", "--confirm"],
    &["policy", "confirm", "--confirm"],
    &["policy", "show"],
    &["policy", "validate"],
    &["kill-switch", "on"],
    &["kill-switch", "off", "--confirm"],
    &["add", "anthropic", "--confirm"],
    &["remove", "anthropic", "--confirm"],
    &["list"],
    &["pin", "anthropic"],
    &["secret", "set", "k"],
    &["secret", "delete", "k"],
    &["secret", "list"],
    &["door", "on", "--port", "18080", "--confirm"],
    &["door", "off", "--confirm"],
    &["door", "show"],
    &["door", "new-token", "--confirm"],
    &["tunnel", "allow", "api.example.com:443", "--confirm"],
    &["tunnel", "remove", "api.example.com:443", "--confirm"],
    &["tunnel", "list"],
    &["door", "token"],
    &["passphrase", "change", "--confirm"],
    &["passphrase", "recover", "--confirm"],
    &["recovery-key", "check"],
    &["recovery-key", "replace", "--confirm"],
    &["reset", "--confirm"],
    &["door", "keep"],
    &["run", "true"],
    &["bashrc", "on", "claude"],
    &["bashrc", "off"],
    &["bashrc", "show"],
    &["door", "move", "--port", "18081", "--confirm"],
    &["wrapper", "on", "claude"],
    &["wrapper", "off"],
    &["wrapper", "show"],
    &["vscode", "on"],
    &["vscode", "off"],
    &["vscode", "show"],
];

/// An empty directory of the own account with exactly 0700: a home that passes the check of the
/// home although `init` did not run.
/// Fixture trap: `tempdir()` follows the umask, so 0700 is not guaranteed; the mode is set
/// explicitly and read back.
pub fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("fixture: tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let mode = std::fs::metadata(dir.path())
        .expect("fixture: tempdir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "fixture: the test home must carry 0700");
    dir
}

/// Writes the `config.toml` of a test home: the last file of `init`, which shows that the home is
/// set up, whatever is in it (`cli_util.rs::examine_initialization`). Alone it does NOT make a home
/// that is set up: without a readable root file the dispatch refuses.
pub fn write_init_marker(dir: &Path) {
    std::fs::write(dir.join(super::CONFIG_FILE), b"# init marker (test)\n")
        .expect("write init marker");
}

/// Sets up a test home without `init`: `config.toml` and a root file (0600) that `TEST_PASS` opens,
/// which is enough for the proofs that it is set up. Chain, policy and secret store are for the
/// cell to create where it needs them.
/// ⚠ It costs a real Argon2 computation.
pub fn write_init_files(dir: &Path) {
    write_init_marker(dir);
    let recovery = crate::key_root::RecoveryKey::parse(TEST_RECOVERY_KEY.as_bytes())
        .expect("fixture: the test recovery key passes its check");
    let (file, _) = crate::key_root::RootFile::create(
        &crate::passphrase::approve(crate::secret_store::tests::test_stable_pass())
            .expect("fixture: TEST_PASS passes the check of a new passphrase"),
        &recovery,
        crate::secret_store::RandomSource::os(),
    )
    .expect("fixture: a new key root");
    crate::cli_util::write_file_0600(&dir.join(crate::cli_util::KEY_ROOT_FILE), &file.to_bytes())
        .expect("fixture: write the key root file 0600");
}

/// The proof that the root file of a test home is read, gained as in the dispatch: first the check
/// of the home, then whether it is set up.
pub fn rooted(dir: &Path) -> crate::cli_util::RootedHome<'_> {
    crate::cli_util::examine_initialization(&verified(dir))
        .and_then(crate::cli_util::Initialization::into_rooted)
        .expect("fixture: the key root file of the test home is readable")
}

/// The proof that a test home is set up, gained as in [`rooted`].
pub fn initialized(dir: &Path) -> crate::cli_util::InitializedHome<'_> {
    crate::cli_util::examine_initialization(&verified(dir))
        .and_then(crate::cli_util::Initialization::into_initialized)
        .expect("fixture: the test home is initialized")
}

fn verified(dir: &Path) -> crate::cli_util::VerifiedHome<'_> {
    crate::cli_util::VerifiedHome::check(abs(dir), crate::cli_util::process_uid())
        .expect("fixture: the test home passes the home gate")
}

/// A test path as a path that is checked to be absolute, as `run` builds it from the home.
/// Fixture trap: test paths come from `tempfile` and are absolute; a relative one aborts here with
/// the message of the type.
pub fn abs(path: &Path) -> crate::cli_util::AbsolutePath<'_> {
    crate::cli_util::AbsolutePath::new(path, "home directory")
        .expect("fixture: an absolute test path")
}

/// The signing key of the kill switch of the test home, DERIVED from the master key in the root
/// file that `TEST_PASS` opens (I-45 (a)): after `init` there is no signing key on the disk, only
/// in memory.
///
/// ⚠ It costs a real Argon2 computation; call it only where a cell really has to sign.
pub fn derive_test_ks_signing_key(dir: &Path) -> ed25519_dalek::SigningKey {
    let ks_signing = derive_test_root(dir, crate::secret_store::tests::TEST_PASS)
        .ks_signing()
        .expect("deriving the key must not fail");
    ed25519_dalek::SigningKey::from_bytes(&ks_signing)
}

/// Anchors a `policy.json` that a fixture has written, with the real command (`POLICY_SPEC` §3.4),
/// as an operator does: `init`, change the policy, `policy confirm`, `start`.
/// ⚠ It costs an Argon2 computation (in a process of its own).
pub fn e2e_confirm_policy(home: &Path, passphrase: &str) {
    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "policy confirm must succeed: {stderr}");
}

pub fn assert_all_records_have_hmac(audit: &crate::audit::AuditStore) {
    for (i, r) in audit.records().iter().enumerate() {
        assert!(
            !r.record_hmac.is_empty(),
            "record seq={i} has an empty record_hmac: the HMAC was not written"
        );
    }
}
