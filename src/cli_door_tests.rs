//! Module tests of cli_door: here are only the helpers that several children call; the cells are in
//! the children. Included via `#[path]` in `cli_door.rs` (`mod tests`; `super::` is
//! `cli_provider::door` here). ⛔ NAME TRAP: the children reach the program as `super::…` through
//! the import here, and a name that this file defines itself goes before that of the program. If
//! `SETTING_STORED` or `NO_STORED_SETTING` were only in one child, the others would silently take
//! the text of the program and compare the program with itself.

use std::path::{Path, PathBuf};

use super::*;
use super::{bashrc::*, plans::*, token::*, user_file::*};
use crate::cli::test_helpers::{
    anchor_mismatch, derive_test_hmac_key, e2e_confirm_policy, init_stdin_for, run_cli,
    run_cli_pty, unloadable_config, unloadable_policy, CORRECT_POLICY,
};

// -- The children, by subject --

#[path = "cli_door_credential_tests.rs"]
mod credential;

#[path = "cli_door_plans_tests.rs"]
mod plans;

#[path = "cli_door_cmd_tests.rs"]
mod cmd;

#[path = "cli_door_token_cmd_tests.rs"]
mod token_cmd;

#[path = "cli_door_run_tests.rs"]
mod run;

#[path = "cli_door_stored_tests.rs"]
mod stored;

#[path = "cli_door_bashrc_tests.rs"]
mod bashrc;

#[path = "cli_door_wrapper_tests.rs"]
mod wrapper;

#[path = "cli_door_vscode_tests.rs"]
mod vscode;

// -- Helpers that several children call --

/// The passphrase of the homes of these cells.
const PASSPHRASE: &str = "door-operating-path-passphrase";

/// A home that is set up, with a confirmed policy.
fn initialized_home() -> tempfile::TempDir {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin_for(PASSPHRASE));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    e2e_confirm_policy(dir.path(), PASSPHRASE);
    dir
}

/// SHA-256 in lower case hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Every regular file below the home, subdirectories included, with its content.
fn home_files(home: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut dirs = vec![home.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("fixture: read a directory of the home") {
            let entry = entry.expect("fixture: a home entry");
            let kind = entry
                .file_type()
                .expect("fixture: the kind of a home entry");
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                let bytes = std::fs::read(entry.path()).expect("fixture: read a home file");
                files.push((entry.path(), bytes));
            }
        }
    }
    files
}

/// Whether `haystack` contains the bytes of `needle`.
fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The last record of the chain of the home, loaded with the key of the cells: kind, action,
/// detail behind the command that has written it, reason, resource, policy hash and subject.
fn last_record(home: &Path) -> [String; 7] {
    let key = derive_test_hmac_key(home, PASSPHRASE.as_bytes());
    let chain = crate::audit::AuditStore::load_from_file(
        &home.join(crate::cli_util::AUDIT_FILE),
        Some(&key),
    )
    .expect("the chain loads with the key");
    let r = chain.records().last().expect("the chain is not empty");
    [
        r.event_kind.clone(),
        r.action.clone(),
        crate::cli::test_helpers::behind_the_writer(&r.detail).to_string(),
        r.reason_code.clone(),
        r.resource_ref.clone(),
        r.policy_hash.clone(),
        r.subject_id.clone(),
    ]
}

/// The operator as the subject: the account that owns the home.
fn operator(home: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    format!(
        "uid:{}",
        std::fs::metadata(home).expect("fixture: the home").uid()
    )
}

/// The hash of the policy file of the home, as the anchor names it.
fn policy_file_hash(home: &Path) -> String {
    let json =
        std::fs::read_to_string(home.join(crate::cli_util::POLICY_FILE)).expect("the policy reads");
    crate::policy::HashedPolicyJson::of(json)
        .expect("the policy hashes")
        .hash()
        .to_owned()
}

/// The characters of a token as text.
fn symbols(token: &super::DoorToken) -> String {
    token.symbols.iter().map(|&b| char::from(b)).collect()
}

/// The port of the door in these cells.
fn port() -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(18080).expect("fixture: a port")
}

/// The policy as the bytes that the commands write.
fn json(policy: &crate::policy_schema::Policy) -> String {
    serde_json::to_string_pretty(policy).expect("the policy serializes")
}

/// The config and the policy of the home as bytes.
fn config_and_policy(home: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(home.join(crate::cli_util::CONFIG_FILE)).expect("config.toml reads"),
        std::fs::read(home.join(crate::cli_util::POLICY_FILE)).expect("policy.json reads"),
    )
}

/// The config, the policy and the chain of the home as bytes.
fn state_files(home: &Path) -> ((Vec<u8>, Vec<u8>), Vec<u8>) {
    (
        config_and_policy(home),
        std::fs::read(home.join(crate::cli_util::AUDIT_FILE)).expect("the chain reads"),
    )
}

/// The token of the proxy setting on stdout.
fn shown_token(stdout: &str) -> String {
    stdout
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("HTTPS_PROXY=http://gateway:"))
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18080"))
        .unwrap_or_else(|| panic!("the proxy setting: {stdout}"))
        .to_string()
}

/// Wrong passphrases behind the answer in the cells at a terminal.
/// Fixture trap: if a faulty command reads on after the answer, it ends at them instead of waiting
/// for input.
const WRONG_PASSPHRASES: &str =
    "wrong-passphrase-one-1\nwrong-passphrase-two-2\nwrong-passphrase-three\n";

/// The name of the stored setting in the home.
const STORED_SETTING: &str = "proxy-setting";

/// The message of `run` without a stored setting.
const NO_STORED_SETTING: &str =
    "error: no stored proxy setting - 'gateway door new-token --keep' stores one\n";

/// A home with an open door on 18080 whose proxy setting is stored.
fn home_with_a_stored_setting() -> tempfile::TempDir {
    let dir = initialized_home();
    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["door", "on", "--port", "18080", "--keep", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: door on --keep: {stderr}");
    assert_eq!(stdout, "", "fixture: the setting is stored, not shown");
    dir
}

/// The `PATH` of the test process, which the cells pass on to the call.
fn test_path() -> std::ffi::OsString {
    std::env::var_os("PATH").expect("fixture: PATH")
}

/// Runs `gateway <args>` with exactly `GATEWAY_HOME`, `PATH` and `env` as its environment.
fn run_in(home: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let output = crate::test_support::output_of(
        std::process::Command::new(crate::cli::test_helpers::gateway_bin())
            .args(args)
            .env_clear()
            .env("GATEWAY_HOME", home)
            .env("PATH", test_path())
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: run the gateway"),
        &format!("gateway {args:?}"),
    );
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The URL of the stored setting: `http://gateway:<token>@127.0.0.1:18080` from the first of its
/// two lines; the second is `NO_PROXY=127.0.0.1,localhost`.
fn stored_url(home: &Path) -> String {
    let stored =
        std::fs::read_to_string(home.join(STORED_SETTING)).expect("the stored setting reads");
    let lines: Vec<&str> = stored.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "two whole lines: {stored:?}");
    assert_eq!(lines[1], "NO_PROXY=127.0.0.1,localhost\n");
    let url = lines[0]
        .strip_prefix("HTTPS_PROXY=")
        .and_then(|line| line.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("the first line: {stored:?}"));
    let token = url
        .strip_prefix("http://gateway:")
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18080"))
        .unwrap_or_else(|| panic!("the form of the url: {url}"));
    assert_eq!(token.len(), 43, "the token has 43 characters");
    assert!(
        token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "the token uses the base64url alphabet"
    );
    url.to_string()
}

/// The request with which `run` asks the gateway about the door.
const DOOR_QUERY: &[u8] = b"GET /admin/door HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n";

/// What the other side at the socket does after the request.
enum Reply {
    /// Writes this answer with its length.
    Answer(String),
    /// Closes without a byte.
    Close,
    /// Stays silent until [`FakeGateway::request`] ends it.
    Silent,
}

/// The other side at the socket of the home: it accepts at most one connection, reads the request
/// up to the empty line, and then does what its [`Reply`] says.
/// Fixture trap: it listens until [`FakeGateway::request`] ends it.
struct FakeGateway {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    serving: std::thread::JoinHandle<Option<Vec<u8>>>,
}

impl FakeGateway {
    /// Listens at the socket of the home `home` and writes `answer` with its length; without
    /// `answer` it closes without a byte.
    fn at(home: &Path, answer: Option<String>) -> Self {
        Self::listening(home, answer.map_or(Reply::Close, Reply::Answer))
    }

    /// Listens at the socket of the home `home` and stays silent after the request.
    fn silent(home: &Path) -> Self {
        Self::listening(home, Reply::Silent)
    }

    /// Listens at the socket of the home `home` and answers as `reply` says.
    fn listening(home: &Path, reply: Reply) -> Self {
        let path = home.join(crate::cli_util::SOCKET_FILE);
        drop(std::fs::remove_file(&path));
        let listener =
            std::os::unix::net::UnixListener::bind(&path).expect("fixture: the socket of the home");
        listener
            .set_nonblocking(true)
            .expect("fixture: the socket does not block");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = std::sync::Arc::clone(&stop);
        let serving = std::thread::spawn(move || loop {
            match listener.accept() {
                Ok((stream, _)) => return Some(Self::serve(stream, reply, &stopped)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if stopped.load(std::sync::atomic::Ordering::Relaxed) {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("fixture: accept: {error:?}"),
            }
        });
        Self { stop, serving }
    }

    /// Reads the request on `stream` up to the empty line, answers as `reply` says, and returns the
    /// request; if it stays silent, it holds the connection until `stopped` is set.
    fn serve(
        mut stream: std::os::unix::net::UnixStream,
        reply: Reply,
        stopped: &std::sync::atomic::AtomicBool,
    ) -> Vec<u8> {
        use std::io::{Read, Write};
        stream
            .set_nonblocking(false)
            .expect("fixture: the connection blocks");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("fixture: a deadline for the request");
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.extend_from_slice(&byte),
                _ => break,
            }
        }
        match reply {
            Reply::Answer(body) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(stream.write_all(head.as_bytes()));
                drop(stream.write_all(body.as_bytes()));
            }
            Reply::Close => {}
            Reply::Silent => {
                while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        request
    }

    /// Stops listening; returns the request if one came.
    fn request(self) -> Option<Vec<u8>> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.serving
            .join()
            .expect("fixture: the socket thread ends")
    }
}

/// The answer of `GET /admin/door` for the home, built like
/// `proxy_admin_routes.rs::handle_door_show`: what the files say (`super::door_listing`) and
/// `bound_port`, in the envelope of `ProxyResponse::ok`.
fn door_answer(home: &Path, bound: Option<u16>) -> String {
    let (config, _, policy) =
        crate::cli_provider::read_files(home).expect("fixture: the files load");
    let mut body = serde_json::to_value(super::door_listing(&config, &policy))
        .expect("fixture: the listing as JSON");
    body["bound_port"] = serde_json::json!(bound);
    String::from_utf8(crate::proxy_schema::ProxyResponse::ok(200, body).to_bytes())
        .expect("fixture: JSON is UTF-8")
}

/// [`run_in`], while the other side at the socket of the home confirms the door on 18080 as the
/// running gateway would; `run` asks exactly once.
fn run_with_the_gateway(home: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let gateway = FakeGateway::at(home, Some(door_answer(home, Some(18080))));
    let outcome = run_in(home, args, env);
    assert_eq!(
        gateway.request().as_deref(),
        Some(DOOR_QUERY),
        "run asks the gateway once"
    );
    outcome
}

/// The message when the setting is stored.
const SETTING_STORED: &str = "proxy setting stored - 'gateway run <program>' uses it";

/// Sets the check value of the door in `policy.json`, as the route would write it.
fn set_check_value(home: &Path, check: &str) {
    let path = home.join(crate::cli_util::POLICY_FILE);
    let mut policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("fixture: the policy reads"))
            .expect("fixture: the policy parses");
    policy["network"]["door"]["token_sha256"] = serde_json::json!(check);
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&policy).expect("fixture: the policy serializes"),
    )
    .expect("fixture: the policy writes");
}

/// The check value on the stdout of `door token --keep`, which is its only line.
fn prepared_check_value(stdout: &str) -> String {
    let check = stdout
        .strip_prefix("token_sha256=")
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("only the check value: {stdout:?}"));
    assert_eq!(check.len(), 64, "64 hex digits: {check}");
    check.to_string()
}

/// Puts a directory with a file in the place `name` of the home: neither removing it nor renaming
/// onto it succeeds (EISDIR).
fn block_with_a_directory(home: &Path, name: &str) {
    let path = home.join(name);
    if path.is_file() {
        std::fs::remove_file(&path).expect("fixture: remove the file");
    }
    std::fs::create_dir(&path).expect("fixture: a directory in its place");
    std::fs::write(path.join("inside"), "x").expect("fixture: a file inside");
}

/// The message of `run`, `bashrc on` and `wrapper on` when the door is only partially set up.
const DOOR_IS_PARTIAL: &str =
    "error: the door is partially configured - run 'gateway door off' first\n";

/// The home in a line that belongs to another setup.
const OTHER_HOME: &str = "/srv/other/.gateway";

/// A directory of its own as the `HOME` of the cell: the cells read and write only there and never
/// in the home of the developer.
fn user_home() -> tempfile::TempDir {
    crate::test_support::tempdir().expect("fixture: a home of the user")
}

/// Runs `gateway <args>` on the home `home` with `HOME` = `user`.
fn run_rc(home: &Path, user: &Path, args: &[&str]) -> (i32, String, String) {
    let user = user.to_str().expect("fixture: the user home is UTF-8");
    run_in(home, args, &[("HOME", user)])
}

/// The content, the mode, the inode and the time of the last change (seconds, nanoseconds) of the
/// file `path`; the same before and after means that nothing was written.
fn file_state(path: &Path) -> (Vec<u8>, u32, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).expect("fixture: the file");
    (
        std::fs::read(path).expect("fixture: the file reads"),
        meta.mode() & 0o7777,
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
    )
}

/// `~/.claude` in the directory `user`.
fn claude_dir(user: &Path) -> PathBuf {
    user.join(".claude")
}

/// `~/.claude/settings.json` in the directory `user`.
fn settings_file(user: &Path) -> PathBuf {
    claude_dir(user).join("settings.json")
}

/// A directory of its own as the `HOME` of the cell, with `~/.claude`: the cells read and write
/// only its `settings.json` and never that of the developer.
fn user_home_with_claude() -> tempfile::TempDir {
    let user = user_home();
    std::fs::create_dir(claude_dir(user.path())).expect("fixture: ~/.claude");
    user
}

/// The path of the program of the cells as text.
fn program_text() -> String {
    crate::cli::test_helpers::gateway_bin()
        .to_str()
        .expect("fixture: the program path is UTF-8")
        .to_string()
}

/// The text `inner` as a JSON string, escaped as it is in `settings.json`.
fn as_json_text(inner: &str) -> String {
    serde_json::to_string(inner).expect("fixture: a text serializes")
}

/// The message of `wrapper on` and `vscode on` after writing `file`.
fn set_in(file: &Path) -> String {
    format!(
        "process wrapper set in {} (file rewritten, keys sorted).\n",
        file.display()
    )
}

/// The message of `wrapper on` and `vscode on` when their own entry is already in `file`.
fn already_set_in(file: &Path) -> String {
    format!("process wrapper already set in {}.\n", file.display())
}

/// The message of `wrapper off` and `vscode off` after removing the entry from `file`.
fn removed_from(file: &Path) -> String {
    format!("process wrapper removed from {}.\n", file.display())
}

/// The message of `wrapper off` and `vscode off` when `file` has no entry of this home.
fn none_of_this_home_in(file: &Path) -> String {
    format!("no process wrapper of this home in {}.\n", file.display())
}
