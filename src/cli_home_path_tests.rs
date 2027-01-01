//! The flag `--home` and the path of the home from `GATEWAY_HOME`, `HOME` and `USERPROFILE`: which
//! one wins, that the command gets it, the help, `USERPROFILE` as the fallback, and the refusal of
//! a path that is missing, empty, relative, not UTF-8 or has a `..`.
//! Included via `#[path]` in `cli_tests.rs` (`mod home_path`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- The flag --home --

#[test]
fn home_flag_overrides_default() {
    // `run_cli` sets GATEWAY_HOME to ANOTHER directory, which has to stay
    // empty.
    let env_home = crate::test_support::tempdir().unwrap();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("flag-home");
    let (code, _, stderr) = run_cli(
        env_home.path(),
        &["--home", home.to_str().unwrap(), "init"],
        &init_stdin(),
    );
    assert_eq!(code, 0, "--home must be accepted: {stderr}");
    assert!(
        home.join("config.toml").exists(),
        "init must use --home path"
    );
    assert!(
        !env_home.path().join("config.toml").exists(),
        "--home must take precedence over GATEWAY_HOME (env dir stays empty)"
    );
}

#[test]
fn home_flag_subcommand_forwarded() {
    let env_home = crate::test_support::tempdir().unwrap();
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("fwd-home");
    // First `init`.
    let (code, _, stderr) = run_cli(
        env_home.path(),
        &["--home", home.to_str().unwrap(), "init"],
        &init_stdin(),
    );
    assert_eq!(code, 0, "init via --home must work: {stderr}");
    // `status` works with --home too. It asks for no passphrase, so it says that the chain of
    // `init` cannot be verified without one (I-45 (a)).
    let (code, stdout, stderr) = run_cli(
        env_home.path(),
        &["--home", home.to_str().unwrap(), "status"],
        "",
    );
    assert_eq!(code, 0, "status via --home must work: {stderr}");
    assert_line(
        &stdout,
        "audit_records: present (not verifiable without passphrase)",
    );
}

/// The usage has to name `--home`, or nobody finds the flag.
#[test]
fn usage_names_the_home_flag() {
    let dir = crate::test_support::tempdir().unwrap();
    let (_code, stdout, _) = run_cli(dir.path(), &[], "");
    assert_line(
        &stdout,
        "  gateway --home <dir> <command>   Use <dir> as gateway home (overrides GATEWAY_HOME)",
    );
}

/// `--help`, `-h`, `--version` and `-V` answer on stdout with exit 0 and create nothing, also
/// without any variable that gives a home and next to a home that cannot be one. A command that
/// needs a home names the cause and what helps then.
#[test]
fn e2e_help_and_version_answer_without_a_home() {
    let cwd = crate::test_support::tempdir().unwrap();
    let ask = |words: &[&str]| {
        let child = std::process::Command::new(test_helpers::gateway_bin())
            .args(words)
            .env_clear()
            .current_dir(cwd.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn gateway binary");
        let out = crate::test_support::output_of(child, &format!("gateway {words:?}"));
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("UTF-8");
        (out.status.code(), text(out.stdout), text(out.stderr))
    };

    let version = format!("gateway v{}\n", crate::cli_util::VERSION);
    for words in [&["--version"][..], &["-V"], &["--home", "..", "--version"]] {
        assert_eq!(
            ask(words),
            (Some(0), version.clone(), String::new()),
            "{words:?}"
        );
    }
    let (_, usage, _) = ask(&[]);
    assert!(
        usage.starts_with(&format!(
            "{version}usage:\n  gateway init                     Initialize gateway home directory\n"
        )),
        "{usage}"
    );
    for words in [&["--help"][..], &["-h"]] {
        assert_eq!(
            ask(words),
            (Some(0), usage.clone(), String::new()),
            "{words:?}"
        );
    }
    assert_eq!(
        ask(&["status"]),
        (
            Some(1),
            String::new(),
            without_a_home("HOME or USERPROFILE must be set - cannot determine state directory")
        )
    );
    assert_eq!(
        std::fs::read_dir(cwd.path()).unwrap().count(),
        0,
        "nothing is created"
    );
}

/// What stderr has if neither the flag nor the environment gives a home.
fn without_a_home(reason: &str) -> String {
    format!("error: {reason}\nhint:  set GATEWAY_HOME or --home to an absolute path\n")
}

// -- I-36: the path of the home is checked before a command runs --
//
// Every cell runs the program with an environment of its own. The message AND the untouched
// directories matter and not only the exit code, since `init` could also fail later with such a
// path. A valid `--home`: [`home_flag_overrides_default`].
#[test]
fn e2e_i36_home_flag_empty_rejected() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(&[], &I36_VARS, cwd.path(), &["--home", "", "init"], "");
    assert_eq!(code, 1, "empty --home must fail: {stderr}");
    assert_eq!(stderr, without_a_home("home directory is empty"));
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "reject must precede dispatch — no artifacts: {leftovers:?}"
    );
}

#[test]
fn e2e_i36_home_flag_relative_rejected_no_cwd_write() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(&[], &I36_VARS, cwd.path(), &["--home", ".", "init"], "");
    assert_eq!(code, 1, "relative --home must fail: {stderr}");
    assert_eq!(
        stderr,
        without_a_home("home directory must be an absolute path, got '.'")
    );
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "reject BEFORE dispatch — cwd stays empty: {leftovers:?}"
    );
}

// A `..` in the path of the home is refused before anything is created. A valid passphrase is on
// stdin, so a path that got through would really create a home (the kernel resolves `a/..`).
#[test]
fn e2e_i36_home_flag_with_parent_component_rejected() {
    let cwd = crate::test_support::tempdir().unwrap();
    let base = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(base.path().join("a")).expect("fixture: a");
    let home = base.path().join("a").join("..").join("gw-home");
    let (code, stderr) = run_gateway_env(
        &[],
        &I36_VARS,
        cwd.path(),
        &["--home", home.to_str().expect("fixture: utf-8"), "init"],
        &init_stdin(),
    );
    assert_eq!(code, 1, "a home path with '..' must fail: {stderr}");
    assert_eq!(
        stderr,
        without_a_home(&format!(
            "home directory must not contain '..', got '{}'",
            home.display()
        ))
    );
    assert!(
        !base.path().join("gw-home").exists(),
        "reject BEFORE dispatch — no home at the resolved path"
    );
}

/// Runs the program in the directory `cwd` with the variables `envs` set and `remove` removed;
/// returns the exit code and stderr. `run_cli` always sets GATEWAY_HOME.
///
/// `stdin_input` is `init_stdin()` where `init` has to succeed. A cell about a refusal gives `""`:
/// if the program read stdin before it refused, it would end with another message.
fn run_gateway_env(
    envs: &[(&str, &std::ffi::OsStr)],
    remove: &[&str],
    cwd: &Path,
    cli_args: &[&str],
    stdin_input: &str,
) -> (i32, String) {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(test_helpers::gateway_bin());
    cmd.args(cli_args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for k in remove {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn gateway binary");
    if let Some(mut stdin) = child.stdin.take() {
        crate::test_support::feed_stdin(&mut stdin, stdin_input.as_bytes());
    }
    let out = crate::test_support::output_of(child, &format!("gateway {cli_args:?}"));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

const I36_VARS: [&str; 3] = ["GATEWAY_HOME", "HOME", "USERPROFILE"];

#[test]
fn e2e_i36_env_empty_gateway_home_rejected() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[("GATEWAY_HOME", std::ffi::OsStr::new(""))],
        &I36_VARS,
        cwd.path(),
        &["init"],
        "",
    );
    assert_eq!(code, 1, "empty GATEWAY_HOME must fail: {stderr}");
    assert_eq!(stderr, without_a_home("home directory is empty"));
}

// "." exists, so without the check `init` would make the working directory the home. It has to stay
// EMPTY.
#[test]
fn e2e_i36_env_relative_gateway_home_rejected_no_cwd_write() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[("GATEWAY_HOME", std::ffi::OsStr::new("."))],
        &I36_VARS,
        cwd.path(),
        &["init"],
        "",
    );
    assert_eq!(code, 1, "relative GATEWAY_HOME must fail: {stderr}");
    assert_eq!(
        stderr,
        without_a_home("home directory must be an absolute path, got '.'")
    );
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "reject must happen BEFORE dispatch — cwd stays empty: {leftovers:?}"
    );
}

// `GATEWAY_STATE_DIR` has no effect: `init` uses `HOME/.gateway`, and the directory in
// `GATEWAY_STATE_DIR` stays empty.
#[test]
fn e2e_i36_state_dir_is_ignored() {
    let cwd = crate::test_support::tempdir().unwrap();
    let state_dir = crate::test_support::tempdir().unwrap();
    let home = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[
            ("GATEWAY_STATE_DIR", state_dir.path().as_os_str()),
            ("HOME", home.path().as_os_str()),
        ],
        &I36_VARS,
        cwd.path(),
        &["init"],
        &init_stdin(),
    );
    assert!(
        home.path().join(".gateway").join(CONFIG_FILE).exists(),
        "init must land in HOME/.gateway: {stderr}"
    );
    assert_eq!(code, 0, "init must succeed: {stderr}");
    let leftovers: Vec<_> = std::fs::read_dir(state_dir.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "GATEWAY_STATE_DIR must stay unused: {leftovers:?}"
    );
}

// A value that is not UTF-8 is an ERROR (fail-closed), and the program does NOT silently take HOME
// instead. HOME is a valid directory, so that would create a .gateway there.
#[test]
fn e2e_i36_env_non_utf8_gateway_home_fatal_no_silent_fallback() {
    use std::os::unix::ffi::OsStrExt;
    let cwd = crate::test_support::tempdir().unwrap();
    let fallback_home = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[
            ("GATEWAY_HOME", std::ffi::OsStr::from_bytes(b"\xff\xfe")),
            ("HOME", fallback_home.path().as_os_str()),
        ],
        &I36_VARS,
        cwd.path(),
        &["init"],
        "",
    );
    assert_eq!(code, 1, "non-UTF-8 GATEWAY_HOME must be fatal: {stderr}");
    assert_eq!(
        stderr,
        without_a_home("environment variable GATEWAY_HOME is set but not valid UTF-8")
    );
    assert!(
        !fallback_home.path().join(".gateway").exists(),
        "must NOT silently fall back to HOME"
    );
}

// An empty HOME counts as not set: USERPROFILE is used, and there is no relative ".gateway" in the
// working directory.
#[test]
fn e2e_i36_home_empty_falls_back_to_userprofile() {
    let cwd = crate::test_support::tempdir().unwrap();
    let profile = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[
            ("HOME", std::ffi::OsStr::new("")),
            ("USERPROFILE", profile.path().as_os_str()),
        ],
        &I36_VARS,
        cwd.path(),
        &["init"],
        &init_stdin(),
    );
    assert_eq!(code, 0, "USERPROFILE fallback must work: {stderr}");
    assert!(
        profile.path().join(".gateway").join(CONFIG_FILE).exists(),
        "init must land in USERPROFILE/.gateway"
    );
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "no relative .gateway in cwd: {leftovers:?}"
    );
}

// If HOME and USERPROFILE are both empty, `run` refuses before a command runs: exit 1, and the
// message names both variables.
#[test]
fn e2e_i36_home_and_userprofile_empty_m8_fatal() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[
            ("HOME", std::ffi::OsStr::new("")),
            ("USERPROFILE", std::ffi::OsStr::new("")),
        ],
        &I36_VARS,
        cwd.path(),
        &["status"],
        "",
    );
    assert_eq!(code, 1, "M-8 must be fail-closed: {stderr}");
    assert_eq!(
        stderr,
        without_a_home("HOME or USERPROFILE must be set - cannot determine state directory")
    );
}

// The usual case: only HOME is set, and the home is HOME/.gateway. The config is there and nothing
// in the working directory.
#[test]
fn e2e_i36_home_valid_lands_in_default_gateway_dir() {
    let cwd = crate::test_support::tempdir().unwrap();
    let home = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(
        &[("HOME", home.path().as_os_str())],
        &I36_VARS,
        cwd.path(),
        &["init"],
        &init_stdin(),
    );
    assert_eq!(code, 0, "valid HOME default path must succeed: {stderr}");
    assert!(
        home.path().join(".gateway").join(CONFIG_FILE).exists(),
        "init must land in HOME/.gateway (default path)"
    );
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "nothing relative in cwd: {leftovers:?}"
    );
}

// `--home` without a path. An empty path would end with exit 1 too (`AbsolutePath::new("")`), so
// the message matters.
#[test]
fn e2e_home_flag_missing_path_diagnosed() {
    let cwd = crate::test_support::tempdir().unwrap();
    let (code, stderr) = run_gateway_env(&[], &I36_VARS, cwd.path(), &["--home"], "");
    assert_eq!(code, 1, "--home without path must fail: {stderr}");
    assert_eq!(stderr, "error: --home requires a path argument\n");
    let leftovers: Vec<_> = std::fs::read_dir(cwd.path()).unwrap().collect();
    assert!(
        leftovers.is_empty(),
        "no-path reject must precede any dispatch: {leftovers:?}"
    );
}
