//! Errors when writing to stdout and stderr: a result that does not reach stdout ends with exit 1
//! (with a line if the disk is full, silently without a reader), an argument that is not UTF-8 ends
//! the program before any command, and at a terminal the input stays on the line of the question.
//! Included via `#[path]` in `cli_tests.rs` (`mod write_errors`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- Errors when writing to stdout and stderr --

/// Writes a valid policy into `dir`; returns its path for `policy hash` and the path of a home that
/// does not exist, which that command does not need. The fixture asserts that the command writes
/// its result to a stdout that works.
fn policy_hash_fixture(dir: &Path) -> (String, std::path::PathBuf) {
    let policy_file = dir.join("candidate.json");
    std::fs::write(&policy_file, test_offline_policy()).expect("fixture: candidate policy");
    let policy_arg = policy_file
        .to_str()
        .expect("fixture: utf8 path")
        .to_string();
    let home = dir.join("missing");
    let (code, stdout, stderr) = run_cli(&home, &["policy", "hash", policy_arg.as_str()], "");
    assert_eq!(code, 0, "fixture: policy hash must succeed: {stderr}");
    let hash = crate::policy::policy_hash(test_offline_policy()).expect("fixture: it hashes");
    assert_eq!(
        stdout,
        format!("policy_hash: {hash}\n"),
        "fixture: the command must write its result"
    );
    (policy_arg, home)
}

/// A result that does not reach stdout ends with exit 1 and never with 0 or a crash; if the disk is
/// full, exactly one line on stderr names the reason. The fixture asserts that `/dev/full` refuses
/// every write with ENOSPC.
#[test]
fn e2e_result_on_a_full_stdout_ends_with_exit_1_and_one_line() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let (policy_arg, home) = policy_hash_fixture(dir.path());
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("fixture: open /dev/full");
    let probe = (&full)
        .write_all(b"x")
        .expect_err("fixture: /dev/full must refuse the write");
    assert_eq!(probe.raw_os_error(), Some(libc::ENOSPC), "fixture: {probe}");

    let out = crate::test_support::output_of(
        Command::new(gateway_bin())
            .args(["policy", "hash", policy_arg.as_str()])
            .env("GATEWAY_HOME", &home)
            .stdin(Stdio::null())
            .stdout(full)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gateway policy hash"),
        "gateway policy hash",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a result that does not arrive must end with exit 1, got {}: {stderr}",
        out.status
    );
    assert_eq!(
        stderr,
        "error: cannot write to stdout: No space left on device (os error 28)\n"
    );
}

/// If nobody reads stdout any more (`| head`), a command whose result does not arrive ends with
/// exit 1 and prints nothing.
#[test]
fn e2e_result_without_a_stdout_reader_ends_with_exit_1_silently() {
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let (policy_arg, home) = policy_hash_fixture(dir.path());
    let out = crate::test_support::output_of(
        Command::new(gateway_bin())
            .args(["policy", "hash", policy_arg.as_str()])
            .env("GATEWAY_HOME", &home)
            .stdin(Stdio::null())
            .stdout(stdio_without_reader())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gateway policy hash"),
        "gateway policy hash",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a result that does not arrive must end with exit 1, got {}: {stderr}",
        out.status
    );
    assert_eq!(stderr, "", "a reader that stopped reading gets no line");
}

/// An argument that is not UTF-8 ends the program with exactly the line `fatal: non-UTF-8 argument`
/// and exit 1, before a command touches the home.
#[test]
fn e2e_non_utf8_argument_ends_with_exit_1_and_names_the_cause() {
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let child = Command::new(gateway_bin())
        .arg(std::ffi::OsStr::from_bytes(b"\xff\xfe"))
        .env("GATEWAY_HOME", dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateway with a non-UTF-8 argument");
    let out = crate::test_support::output_of(child, "gateway with a non-UTF-8 argument");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "got {}: {stderr}", out.status);
    assert_eq!(stderr, "fatal: non-UTF-8 argument\n");
    assert!(
        out.stdout.is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("fixture: read the home")
            .count(),
        0,
        "the home stays untouched"
    );
}

/// If nobody reads stderr, the same argument gives exit 1 too: the lost line does not change the
/// exit code.
#[test]
fn e2e_non_utf8_argument_without_a_stderr_reader_ends_with_exit_1() {
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};

    let dir = crate::test_support::tempdir().unwrap();
    let child = Command::new(gateway_bin())
        .arg(std::ffi::OsStr::from_bytes(b"\xff\xfe"))
        .env("GATEWAY_HOME", dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(stdio_without_reader())
        .spawn()
        .expect("spawn gateway with a non-UTF-8 argument");
    let out = crate::test_support::output_of(child, "gateway with a non-UTF-8 argument");
    assert_eq!(out.status.code(), Some(1), "got {}", out.status);
}

/// At a terminal a question goes to stderr without an end of the line: the input follows on the
/// same line, and only after the silent input the line ends, for the passphrase and for the value
/// of `secret set`.
/// Fixture trap: without a terminal on stdin the command does not ask, and stderr would be
/// empty.
#[test]
fn e2e_prompts_on_a_terminal_keep_the_input_on_their_line() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty(
        dir.path(),
        &["secret", "set", "k"],
        &format!("{pass}\nvalue\n"),
    );
    assert_eq!(code, 0, "secret set: {stderr}");
    assert_eq!(stdout, "secret 'k' stored\n");
    assert_eq!(stderr, "Passphrase: \nValue: \n");
}
