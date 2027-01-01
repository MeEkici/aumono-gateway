//! The tests of `cli_init`, included via `#[path]` in `cli_init.rs` (`mod tests`; `super::` =
//! `cli_init`): the fixtures and helpers that several child modules use, the child modules, and the
//! cells of `init` itself.

use super::*;
use crate::cli::test_helpers::DOES_NOT_OPEN;
use crate::cli_util::{
    examine_initialization, process_uid, InitFault, Initialization, MissingInitFiles, VerifiedHome,
};
use crate::secret_store::RandomSource;

/// The recovery key of the cells (`TEST_RECOVERY_KEY`).
fn test_recovery_key() -> RecoveryKey {
    RecoveryKey::parse(crate::cli::test_helpers::TEST_RECOVERY_KEY.as_bytes())
        .expect("fixture: the test recovery key passes its check")
}

/// `TEST_PASS` in the form that passed the check of a new passphrase; only that form can seal a new
/// hull for the passphrase.
fn test_approved_pass() -> crate::passphrase::ApprovedPassphrase {
    crate::passphrase::approve(crate::secret_store::tests::test_stable_pass())
        .expect("fixture: TEST_PASS passes the check of a new passphrase")
}

/// What the source of a line gives.
type LineRead = Result<zeroize::Zeroizing<Vec<u8>>, crate::secret_store::SecretStoreError>;

/// The line `text`, as a source gives it.
fn line(text: &str) -> LineRead {
    Ok(zeroize::Zeroizing::new(text.as_bytes().to_vec()))
}

/// The line with `TEST_RECOVERY_KEY` for an `init` in a pipe.
pub(super) fn test_line_reader(_prompt: &str) -> LineRead {
    line(crate::cli::test_helpers::TEST_RECOVERY_KEY)
}

/// The recovery key from [`zeros`]: eight groups 000000.
const ZERO_RECOVERY_KEY: &str = "000000-000000-000000-000000-000000-000000-000000-000000";

/// [`ZERO_RECOVERY_KEY`] typed in again at the terminal.
fn zero_key_line_reader(_prompt: &str) -> LineRead {
    line(ZERO_RECOVERY_KEY)
}

/// The source of the line for cells that end before the recovery key.
fn unreached_line_reader(_prompt: &str) -> LineRead {
    panic!("fixture: no recovery key line before the passphrase is settled")
}

/// The default policy for the account of the run.
fn test_policy() -> crate::policy_schema::Policy {
    default_policy(process_uid(), crate::audit::now_rfc3339())
}

/// The plan of `init` with the secrets of the fixture.
pub(super) fn test_plan() -> InitPlan {
    let (pass, recovery) = (test_approved_pass(), test_recovery_key());
    InitPlan::prepare(&pass, &recovery, RandomSource::os(), &test_policy()).expect("fixture: plan")
}

/// A source that fills every request with zeros: the recovery key from it is [`ZERO_RECOVERY_KEY`].
fn zeros() -> RandomSource {
    RandomSource::from_fn(|buf| {
        buf.fill(0);
        Ok(())
    })
}

/// The new passphrase in the cells about a change.
const NEW_PASS: &[u8] = b"a fresh passphrase for the change cells";

/// The command with `--confirm`.
const CONFIRMED: bool = true;

/// `bytes` in the stable form.
fn stable(bytes: &[u8]) -> StablePassphrase {
    crate::secret_store::stabilize_passphrase(bytes)
        .expect("fixture: the passphrase passes every rule")
}

/// A home that is set up with the passphrase of the cells, by an `init` in a pipe.
fn changeable_home() -> tempfile::TempDir {
    let dir = crate::cli::test_helpers::private_tempdir();
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_init(
            crate::cli::test_helpers::abs(dir.path()),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            test_line_reader,
            RandomSource::os(),
            false,
        )
    });
    assert_eq!(code, 0, "fixture: init: {lines:?}");
    dir
}

/// The home `dir`, checked as before a command: the home itself and its setup.
fn measured(dir: &Path) -> crate::cli_util::InitializedHome<'_> {
    let verified = VerifiedHome::check(crate::cli::test_helpers::abs(dir), process_uid())
        .expect("fixture: the home passes the gate");
    examine_initialization(&verified)
        .and_then(Initialization::into_initialized)
        .expect("fixture: the home is initialized")
}

/// A line on stderr.
fn on_stderr(line: &str) -> (crate::report::Stream, String) {
    (crate::report::Stream::Stderr, line.to_string())
}

/// A line on stdout.
fn on_stdout(line: &str) -> (crate::report::Stream, String) {
    (crate::report::Stream::Stdout, line.to_string())
}

/// The records of the chain of the home, checked with the key that `passphrase` opens out of the
/// root file.
fn chain_of(home: &Path, passphrase: &[u8]) -> Vec<crate::audit::AuditRecord> {
    let key = crate::cli::test_helpers::derive_test_hmac_key(home, passphrase);
    crate::audit::AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain loads with its key")
        .records()
        .to_vec()
}

/// The kind, the action, the subject, the policy hash, the decision, the reason, the detail behind
/// the command that has written it, and the resource.
fn fields(record: &crate::audit::AuditRecord) -> [&str; 8] {
    [
        &record.event_kind,
        &record.action,
        &record.subject_id,
        &record.policy_hash,
        &record.decision,
        &record.reason_code,
        crate::cli::test_helpers::behind_the_writer(&record.detail),
        &record.resource_ref,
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

/// The root file and the chain of the home as bytes.
fn root_and_chain(home: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(home.join(KEY_ROOT_FILE)).expect("the key root file reads"),
        std::fs::read(home.join(AUDIT_FILE)).expect("the chain reads"),
    )
}

/// Whether `passphrase` opens the hull for the passphrase in the root file of the home.
fn opens(home: &Path, passphrase: &[u8]) -> bool {
    let file = RootFile::parse(&root_and_chain(home).0).expect("the key root file parses");
    match file.open(&stable(passphrase)) {
        Ok(_) => true,
        Err(OpenError::DoesNotOpen) => false,
        Err(OpenError::Failed(e)) => panic!("fixture: derivation: {e}"),
    }
}

/// Fails without touching the root file.
fn failing_writer(_path: &Path, _bytes: &[u8]) -> Result<(), WriteError> {
    Err(WriteError::Unchanged(std::io::Error::other("injected")))
}

/// Replaces the root file and then reports a directory that could not be synced.
fn replacing_writer(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    crate::persist::atomic_write(path, bytes).expect("fixture: the write replaces the file");
    Err(WriteError::Replaced(std::io::Error::other("injected")))
}

/// A writer that the command must not get to.
fn unreached_writer(_path: &Path, _bytes: &[u8]) -> Result<(), WriteError> {
    panic!("fixture: no write of the key root file")
}

/// A fake daemon at the socket of the home that refuses to stop with a 503: first it takes the
/// connection without a request that asks whether a daemon runs, and only then the request. Fixture
/// trap: it runs in the test process, so the PID in the message is that of the test.
fn fake_daemon_that_refuses_to_stop(home: &Path) -> std::thread::JoinHandle<()> {
    let listener = std::os::unix::net::UnixListener::bind(home.join(crate::cli_util::SOCKET_FILE))
        .expect("fixture: the socket of the fake daemon");
    std::thread::spawn(move || {
        drop(listener.accept().expect("fake daemon: the probe"));
        let (mut stream, _) = listener.accept().expect("fake daemon: the request");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("fake daemon: read timeout");
        crate::test_support::http_read_request(&mut stream).expect("fake daemon: read the request");
        crate::test_support::http_write_response(
            &mut stream,
            503,
            br#"{"status":"error","reason_code":"ConnectionLimitReached","detail":"connection limit reached"}"#,
        )
        .expect("fake daemon: write the answer");
    })
}

/// The message if the recovery key does not open its hull.
const KEY_DOES_NOT_OPEN: &str = "error: key_root.bin does not open with this recovery key";

/// The message about a recovery key of the wrong form.
const KEY_OF_WRONG_FORM: &str =
    "error: recovery key: expected eight groups of six digits, separated by '-'";

/// A line that is no recovery key: one group instead of eight.
fn misshapen_line_reader(_prompt: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, SecretStoreError> {
    Ok(zeroize::Zeroizing::new(b"123456".to_vec()))
}

/// An error while reading at the prompt for the recovery key.
fn broken_line_reader(_prompt: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, SecretStoreError> {
    Err(SecretStoreError::Io("read stdin: injected".to_string()))
}

/// The message about [`broken_line_reader`].
fn key_read_error() -> String {
    format!(
        "error: recovery key: {}",
        SecretStoreError::Io("read stdin: injected".to_string())
    )
}

/// The home `dir`, checked as before a command for which the root file is enough.
fn rooted(dir: &Path) -> crate::cli_util::RootedHome<'_> {
    let verified = VerifiedHome::check(crate::cli::test_helpers::abs(dir), process_uid())
        .expect("fixture: the home passes the gate");
    examine_initialization(&verified)
        .and_then(Initialization::into_rooted)
        .expect("fixture: the home carries its key root file")
}

// -- `passphrase change` --

#[path = "cli_init_passphrase_change_tests.rs"]
mod passphrase_change;

// -- `passphrase recover` --

#[path = "cli_init_passphrase_recover_tests.rs"]
mod passphrase_recover;

// -- `recovery-key propose`, `check` and `replace` --

#[path = "cli_init_recovery_key_tests.rs"]
mod recovery_key;

// -- `reset` --

#[path = "cli_init_home_reset_tests.rs"]
mod home_reset;

// -- `init` --

/// Without the last step of `init` there are exactly the files of `INIT_FILES` except
/// `config.toml`, and the check of the setup reports the home as incomplete, never as set up:
/// `config.toml` is written only in the last step (`write_config`). Fixture trap: the home has
/// exactly 0700 (`private_tempdir`), or the cell would fail at the check of the home already and
/// not at the setup.
#[test]
fn init_files_without_the_last_step_leave_an_incomplete_home() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let plan = test_plan();

    write_init_files(dir.path(), &plan, &mut Vec::new()).expect("the files except config.toml");

    let mut expected: Vec<&str> = INIT_FILES
        .iter()
        .map(|(_, file)| *file)
        .filter(|file| *file != CONFIG_FILE)
        .collect();
    expected.sort_unstable();
    let mut present: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("read the home") {
        let name = entry.expect("home entry").file_name();
        present.push(name.to_string_lossy().into_owned());
    }
    present.sort_unstable();
    assert_eq!(
        present, expected,
        "every file of the list except config.toml, and nothing else"
    );

    let home = VerifiedHome::check(crate::cli::test_helpers::abs(dir.path()), process_uid())
        .expect("fixture: the home passes the gate");
    let verdict = examine_initialization(&home)
        .and_then(Initialization::into_initialized)
        .err();
    assert_eq!(
        verdict,
        Some(InitFault::Incomplete(MissingInitFiles::Config)),
        "without its last step, init leaves an incomplete home"
    );
}

/// If the directory cannot be synced after the first chain is saved, writing the chain fails with
/// the arm for an unfinished save; the chain is in the file.
#[test]
fn the_initial_chain_names_an_unfinished_save() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let plan = test_plan();

    let result = crate::test_support::with_unsyncable_dir(dir.path(), || {
        write_initial_chain(dir.path(), &plan)
    });

    assert_eq!(
        result,
        Err(format!(
            "GATEWAY_INIT: audit chain written, not completed: I/O error: fsync dir failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        ))
    );
    let saved = crate::audit::AuditStore::load_from_file(
        &dir.path().join(AUDIT_FILE),
        Some(&*plan.keys.audit_hmac),
    )
    .expect("the chain loads");
    assert_eq!(
        saved
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_INIT"],
        "the chain is in the file"
    );
}

/// If the home cannot be synced, `init` fails at the first file, the root file, removes it again
/// and writes no other one.
///
/// ⛔ Fixture: `test_support::with_unsyncable_dir` on the home. The path of the tempdir is pure
/// ASCII, or the message would filter it.
#[test]
fn init_files_in_a_home_that_cannot_be_synced_stop_at_the_key_root_file() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let plan = test_plan();

    let result = crate::test_support::with_unsyncable_dir(dir.path(), || {
        write_init_files(dir.path(), &plan, &mut Vec::new()).map(|_| ())
    });

    assert_eq!(
        result,
        Err(format!(
            "cannot write {KEY_ROOT_FILE}: fsync dir: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EACCES),
            dir.path().join(KEY_ROOT_FILE).display()
        ))
    );
    assert!(crate::test_support::entry_names(dir.path()).is_empty());
}

/// `init` writes the state of the kill switch before the chain: if the chain fails, the state is
/// there already; the anchor and `config.toml` are missing.
///
/// ⛔ Fixture: there is a directory in the place of `audit.json`, so renaming the chain to it fails
/// with `EISDIR`.
#[test]
fn init_files_write_the_kill_switch_state_before_the_chain() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let plan = test_plan();
    std::fs::create_dir(dir.path().join(AUDIT_FILE)).expect("fixture: a directory at the chain");

    let result = write_init_files(dir.path(), &plan, &mut Vec::new()).map(|_| ());

    assert_eq!(
        result,
        Err(format!(
            "GATEWAY_INIT: audit chain not written: I/O error: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        ))
    );
    let mut expected = [
        AUDIT_FILE,
        KEY_ROOT_FILE,
        KILL_SWITCH_FILE,
        KILL_SWITCH_SIG_FILE,
        POLICY_FILE,
    ];
    expected.sort_unstable();
    assert_eq!(crate::test_support::entry_names(dir.path()), expected);
}

/// The default policy names the account that is handed in as subject and in its binding, and the
/// time that is handed in, never the account and the clock of the run.
#[test]
fn the_default_policy_names_the_given_account_and_time() {
    let uid = process_uid().wrapping_add(1);
    let policy = default_policy(uid, "2001-02-03T04:05:06Z".to_owned());
    for named in [&policy.subjects[0].id, &policy.bindings[0].subject_id] {
        assert_eq!(*named, format!("uid:{uid}"));
    }
    assert_eq!(policy.metadata.created_at, "2001-02-03T04:05:06Z");
}

/// The default policy of `init` has only keys with an effect: no field that nobody reads and none
/// for an approval, the bind capability with only the limit of its calls, and `audit` with only the
/// regime at the cap. It loads.
#[test]
fn the_default_policy_carries_no_field_without_effect() {
    let v = serde_json::to_value(test_policy()).expect("serialize the default policy");
    let keys = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort_unstable();
        keys
    };
    assert_eq!(
        keys(&v),
        [
            "audit",
            "bindings",
            "capabilities",
            "metadata",
            "network",
            "policy_version",
            "roles",
            "subjects"
        ],
        "{v}"
    );
    assert_eq!(keys(&v["metadata"]), ["created_at"], "{v}");
    assert_eq!(keys(&v["subjects"][0]), ["id", "is_enabled"], "{v}");
    assert_eq!(keys(&v["roles"][0]), ["capability_refs", "id"], "{v}");
    assert_eq!(
        keys(&v["capabilities"][0]),
        ["action", "id", "limits", "scope", "ttl_seconds"],
        "{v}"
    );
    assert_eq!(
        v["capabilities"][0]["limits"],
        serde_json::json!({ "max_calls_per_minute": 60 }),
        "{v}"
    );
    assert_eq!(
        keys(&v["network"]),
        [
            "allow_non_public_ips",
            "allowlist",
            "offline_mode",
            "require_cert_fingerprints",
            "transport"
        ],
        "{v}"
    );
    assert_eq!(
        v["audit"],
        serde_json::json!({ "cap_regime": "rotate" }),
        "{v}"
    );
    crate::policy_schema::Policy::parse(&v.to_string()).expect("the default policy loads");
}

/// Without randomness `init` creates nothing: exit 1 and one line with the reason, and the empty
/// home stays empty.
#[test]
fn init_without_randomness_creates_nothing() {
    let dir = crate::cli::test_helpers::private_tempdir();

    let (code, lines) = crate::report::capture_direct(|| {
        cmd_init(
            crate::cli::test_helpers::abs(dir.path()),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            test_line_reader,
            crate::test_support::failing_random(),
            false,
        )
    });

    assert_eq!(
        (code, lines),
        (
            1,
            vec![(
                crate::report::Stream::Stderr,
                format!(
                    "error: random source: {}",
                    crate::test_support::random_failure()
                )
            )]
        )
    );
    assert!(
        crate::test_support::entry_names(dir.path()).is_empty(),
        "the home stays empty"
    );
}

/// At a terminal `init` reads the new passphrase and shows no proposal: the first lines on stderr
/// are the hint and the recovery key. It sets the home up if the key typed in is the one shown.
#[test]
fn init_at_a_terminal_takes_the_new_passphrase_and_shows_the_key() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_init(
            crate::cli::test_helpers::abs(dir.path()),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            zero_key_line_reader,
            zeros(),
            true,
        )
    });
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(
        lines[..2],
        [
            (
                crate::report::Stream::Stderr,
                "recovery key - write it down on paper, keep it safe and apart from the \
                 passphrase:"
                    .to_string()
            ),
            (crate::report::Stream::Stderr, ZERO_RECOVERY_KEY.to_string()),
        ]
    );
    assert!(
        dir.path().join(crate::cli_util::CONFIG_FILE).exists(),
        "init completes"
    );
}

/// If the key typed in at the terminal is not the recovery key shown, `init` sets nothing up: exit
/// 1 with the message as the last line, and the home stays empty. Fixture trap: the key shown comes
/// from [`zeros`]; the one typed in is `TEST_RECOVERY_KEY`, a valid key but not that one.
#[test]
fn init_at_a_terminal_refuses_a_transcription_that_is_not_the_shown_key() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_init(
            crate::cli::test_helpers::abs(dir.path()),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            test_line_reader,
            zeros(),
            true,
        )
    });
    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(
        lines.last(),
        Some(&(
            crate::report::Stream::Stderr,
            "error: the entered recovery key is not the one shown - nothing written; run \
             'gateway init' again for a new key"
                .to_string()
        ))
    );
    assert!(
        crate::test_support::entry_names(dir.path()).is_empty(),
        "the home stays empty"
    );
}

/// Without randomness `init` at a terminal ends after the passphrase and before the question for
/// the recovery key: exit 1 with only the reason, and the home stays empty. Fixture trap: the
/// source of the line panics as soon as it is called.
#[test]
fn init_at_a_terminal_without_randomness_ends_before_the_key() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let (code, lines) = crate::report::capture_direct(|| {
        cmd_init(
            crate::cli::test_helpers::abs(dir.path()),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            unreached_line_reader,
            crate::test_support::failing_random(),
            true,
        )
    });
    assert_eq!(
        (code, lines),
        (
            1,
            vec![(
                crate::report::Stream::Stderr,
                format!(
                    "error: random source: {}",
                    crate::test_support::random_failure()
                )
            )]
        )
    );
    assert!(
        crate::test_support::entry_names(dir.path()).is_empty(),
        "the home stays empty"
    );
}

/// A weak new passphrase ends `init` before the question for the recovery key, at a terminal and in
/// a pipe: exit 1 with only the reason, and the home stays empty. Fixture trap: the source of the
/// line panics as soon as it is called; `manchesterunited` is in the list, `abcabcabcabcabc` is
/// not.
#[test]
fn a_weak_new_passphrase_ends_init_before_the_key() {
    fn listed(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Ok(stable(b"manchesterunited"))
    }
    fn repeated(_prompt: &str) -> Result<StablePassphrase, SecretStoreError> {
        Ok(stable(b"abcabcabcabcabc"))
    }
    let cases: [(crate::cli::PassphraseReader, &str); 2] = [
        (listed, "error: weak passphrase - commonly used"),
        (repeated, "error: weak passphrase"),
    ];
    for is_tty in [true, false] {
        for (read_pass, refusal) in cases {
            let dir = crate::cli::test_helpers::private_tempdir();
            let (code, lines) = crate::report::capture_direct(|| {
                cmd_init(
                    crate::cli::test_helpers::abs(dir.path()),
                    read_pass,
                    unreached_line_reader,
                    zeros(),
                    is_tty,
                )
            });
            assert_eq!(
                (code, lines),
                (
                    1,
                    vec![(crate::report::Stream::Stderr, refusal.to_string())]
                ),
                "{refusal} at a terminal: {is_tty}"
            );
            assert!(
                crate::test_support::entry_names(dir.path()).is_empty(),
                "the home stays empty"
            );
        }
    }
}

/// The two lines with the passphrase of the cells for an `init` in a pipe.
fn test_passphrase_lines() -> String {
    crate::cli::test_helpers::init_passphrase_lines(
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII"),
    )
}

/// The stdin of an `init` in a pipe: the passphrase, its repetition and the recovery key.
fn init_stdin_with_key(key: &str) -> String {
    format!("{}{key}\n", test_passphrase_lines())
}

/// `init` creates the root file (117 bytes, magic `AGKR`, version 1) and no file with a salt next
/// to it.
#[test]
fn e2e_init_writes_the_key_root_file_and_no_salt() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        &home,
        &["init"],
        &init_stdin_with_key(crate::cli::test_helpers::TEST_RECOVERY_KEY),
    );
    let root = std::fs::read(home.join("key_root.bin"))
        .unwrap_or_else(|e| panic!("key_root.bin after init: {e} | exit {code} | {stderr}"));
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(root.len(), 117, "length of the key root file");
    assert_eq!(&root[..5], b"AGKR\x01", "magic and version");
    assert!(
        !home.join("key_root.salt").exists(),
        "no salt next to the key root file"
    );
}

/// In a pipe `init` seals the master key under the recovery key it is given: the root file opens
/// with that key and not with another one.
#[test]
fn e2e_init_in_the_pipe_seals_the_given_recovery_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        &home,
        &["init"],
        &init_stdin_with_key(crate::cli::test_helpers::TEST_RECOVERY_KEY),
    );
    assert_eq!(code, 0, "{stderr}");
    let root_file =
        RootFile::parse(&std::fs::read(home.join(KEY_ROOT_FILE)).expect("the key root file"))
            .expect("the key root file parses");
    assert!(
        root_file.open_to_recover(&test_recovery_key()).is_ok(),
        "the given key opens the key root file"
    );
    let zero_key = RecoveryKey::parse(ZERO_RECOVERY_KEY.as_bytes())
        .expect("fixture: the zero key passes its check");
    assert!(
        matches!(
            root_file.open_to_recover(&zero_key),
            Err(OpenError::DoesNotOpen)
        ),
        "another key does not open it"
    );
}

/// If the line with the recovery key is missing in the pipe, `init` creates nothing: exit 1 with
/// the reason, and no home.
#[test]
fn e2e_init_without_a_recovery_key_in_the_pipe_writes_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(&home, &["init"], &test_passphrase_lines());
    let refused = "error: recovery key: expected eight groups of six digits, separated by '-'\n";
    assert_eq!((code, stderr.as_str()), (1, refused));
    assert!(!home.exists(), "nothing written");
}

/// If a group of the recovery key fails its check, `init` creates nothing: exit 1 with the number
/// of the group, and no home. Fixture trap: only the first group is wrong, by one digit (000012).
#[test]
fn e2e_init_with_a_mistyped_recovery_key_writes_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        &home,
        &["init"],
        &init_stdin_with_key("000012-000022-000033-000044-000055-000066-000077-000088"),
    );
    assert_eq!(stderr, "error: recovery key: group 1 fails its check\n");
    assert_eq!(code, 1, "{stderr}");
    assert!(!home.exists(), "nothing written");
}
