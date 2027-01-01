//! The check of the home before the commands, the setup of the home and the target of `init`, with
//! the built program and in the test process: every form of a command that needs a home runs only
//! on one that is checked; the commands with a key also demand a home that is set up (`config.toml`
//! and a readable root file; for `recovery-key check`, `reset` and, if no gateway answers,
//! `kill-switch on` the root file is enough), and `status` names the state of the home. Only `init`
//! creates a home, and it takes only a path that is missing or an empty directory of its own
//! account, so the remedy for a missing root file does not point to `init`. Included via `#[path]`
//! in `cli_tests.rs` (`mod home_gate`). ⛔ PATH TRAP: `super::` is `cli::tests` here, NOT `cli`; the
//! program is under `super::super::`. The cells about the home of `start` are in
//! `cli_init_start_tests.rs` (`e2e_start_refuses_…`).
//! The target of `init` and the state of the home in `status` are in modules of their own
//! (`init_target`, `status`).

use super::*;

/// The deadline for the commands here that would not end by themselves after a defect: a deadlock
/// becomes a failure with a name instead of stopping the whole run.
const HOME_GATE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// A home of the own account with an open mode (0755) and a file in it.
fn open_home_with_content(tmp: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp.join("home");
    std::fs::create_dir(&home).expect("fixture: create home");
    std::fs::write(home.join("marker.txt"), b"content").expect("fixture: plant content");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");
    home
}

/// The names of the entries of a directory, sorted.
fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("directory must be readable")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The mode of a directory, masked with 0o777.
fn dir_mode(dir: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir)
        .expect("directory metadata")
        .permissions()
        .mode()
        & 0o777
}

/// Every form in [`HOMED_FORMS`] ends on an open home with the diagnosis and the remedy of the
/// check of the home, and after that neither an entry in the home nor its mode has changed. Fixture
/// trap: each form has a home of its OWN, or a form that does touch it would change what the next
/// one starts from.
#[test]
fn e2e_every_homed_command_refuses_an_open_home_without_touching_it() {
    let stdin = init_stdin();
    let mut failures: Vec<String> = Vec::new();
    for form in HOMED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = open_home_with_content(tmp.path());

        let Some((code, _, stderr)) = run_cli_within(&home, form, &stdin, HOME_GATE_DEADLINE)
        else {
            failures.push(format!("{form:?}: did not end within the deadline"));
            continue;
        };

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if stderr != home_refusal(OPEN_HOME, &home, MODE_HINT) {
            faults.push("not the refusal of the home gate".to_string());
        }
        let mode = dir_mode(&home);
        if mode != 0o755 {
            faults.push(format!("the mode of the home changed to {mode:04o}"));
        }
        let names = entry_names(&home);
        if names != ["marker.txt"] {
            faults.push(format!("the entries of the home changed to {names:?}"));
        }
        if std::fs::read(home.join("marker.txt")).ok().as_deref() != Some(b"content".as_slice()) {
            faults.push("the planted file changed".to_string());
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "every homed command must refuse an open home and leave it untouched:\n{}",
        failures.join("\n")
    );
}

/// On a home that did not pass the check nothing is contacted: a listening socket in it gets no
/// connection. Fixture trap: the forms here ask for a daemon at the beginning of the command; only
/// there does the backlog of the socket show whether the check of the home answers BEFORE that
/// question. The fixture connects once itself to check that; its connection is taken off the
/// backlog before the command runs.
#[test]
fn e2e_homed_commands_do_not_connect_to_a_socket_in_an_open_home() {
    use std::os::unix::fs::PermissionsExt;
    let forms: [&[&str]; 4] = [&["stop"], &["reload"], KILL_SWITCH_ON, &["audit", "rotate"]];
    let mut failures: Vec<String> = Vec::new();
    for form in forms {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).expect("fixture: create home");
        let checked = crate::test_support::checked_home(&home);
        let socket = crate::cli_util::SocketPath::simple(checked);
        let listener = std::os::unix::net::UnixListener::bind(socket.path())
            .expect("fixture: listening socket in the home");
        assert!(
            is_daemon_running(checked),
            "fixture: the probe must see the listening socket"
        );
        listener
            .accept()
            .expect("fixture: take the connection of the fixture probe off the backlog");
        listener
            .set_nonblocking(true)
            .expect("fixture: nonblocking listener");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755))
            .expect("fixture: chmod 0755");

        let Some((code, _, stderr)) = run_cli_within(&home, form, "", HOME_GATE_DEADLINE) else {
            failures.push(format!("{form:?}: did not end within the deadline"));
            continue;
        };

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if stderr != home_refusal(OPEN_HOME, &home, MODE_HINT) {
            faults.push("not the refusal of the home gate".to_string());
        }
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => faults.push("the command connected to the socket".to_string()),
            Err(e) => faults.push(format!("accept: {e}")),
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "no homed command may connect to a socket in an unverified home:\n{}",
        failures.join("\n")
    );
}

/// No command except `init` creates the home: on a missing one every form in [`HOMED_FORMS`] ends
/// with the diagnosis and the remedy of the check of the home, and nothing has appeared in the
/// directory above.
#[test]
fn e2e_homed_commands_refuse_a_missing_home_and_create_nothing() {
    let stdin = init_stdin();
    let mut failures: Vec<String> = Vec::new();
    for form in HOMED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("missing");

        let Some((code, _, stderr)) = run_cli_within(&home, form, &stdin, HOME_GATE_DEADLINE)
        else {
            failures.push(format!("{form:?}: did not end within the deadline"));
            continue;
        };

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if stderr != home_refusal("gateway home does not exist", &home, MISSING_HINT) {
            faults.push("not the refusal of the home gate".to_string());
        }
        let created = entry_names(tmp.path());
        if !created.is_empty() {
            faults.push(format!("entries appeared: {created:?}"));
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "every homed command must refuse a missing home and create nothing:\n{}",
        failures.join("\n")
    );
}

/// On a home below a directory that another account can change every form in [`HOMED_FORMS`] ends
/// with the diagnosis and the remedy of the check of the home; home and parent are unchanged after
/// that. Fixture trap: the home itself passes its own check (own account, exactly 0700, empty), so
/// only the parent (own account, 0777) is the fault. Each form has a pair of its own, or a form
/// that does write would change what the next one starts from.
#[test]
fn e2e_every_homed_command_refuses_a_home_below_an_open_parent() {
    use std::os::unix::fs::PermissionsExt;
    let stdin = init_stdin();
    let mut failures: Vec<String> = Vec::new();
    for form in HOMED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let parent = tmp.path().join("open");
        std::fs::create_dir(&parent).expect("fixture: create parent");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777))
            .expect("fixture: chmod 0777");
        let home = parent.join("home");
        std::fs::create_dir(&home).expect("fixture: create home");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
            .expect("fixture: chmod 0700");
        assert_eq!(
            (dir_mode(&parent), dir_mode(&home)),
            (0o777, 0o700),
            "fixture: open parent, private home"
        );

        let Some((code, _, stderr)) = run_cli_within(&home, form, &stdin, HOME_GATE_DEADLINE)
        else {
            failures.push(format!("{form:?}: did not end within the deadline"));
            continue;
        };

        let mut faults: Vec<String> = Vec::new();
        if stderr != open_parent_refusal(&parent, &home) {
            faults.push("not the refusal of the parent".to_string());
        }
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if dir_mode(&parent) != 0o777 || dir_mode(&home) != 0o700 {
            faults.push("a mode changed".to_string());
        }
        let parent_names = entry_names(&parent);
        if parent_names != ["home"] {
            faults.push(format!(
                "the entries of the parent changed to {parent_names:?}"
            ));
        }
        let home_names = entry_names(&home);
        if !home_names.is_empty() {
            faults.push(format!("entries appeared in the home: {home_names:?}"));
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "every homed command must refuse a home below an open parent and leave both untouched:\n{}",
        failures.join("\n")
    );
}

/// `init` creates no home below a parent that another account can change: exit 1 with the diagnosis
/// and the remedy, and the parent stays empty and at 0777.
#[test]
fn e2e_init_refuses_a_home_below_an_open_parent_and_creates_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = crate::test_support::tempdir().unwrap();
    let parent = tmp.path().join("open");
    std::fs::create_dir(&parent).expect("fixture: create parent");
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777))
        .expect("fixture: chmod 0777");
    assert_eq!(dir_mode(&parent), 0o777, "fixture: open parent");
    let home = parent.join("home");

    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(stderr, open_parent_refusal(&parent, &home));
    assert_eq!(code, 1, "init below an open parent must fail: {stderr}");
    assert!(entry_names(&parent).is_empty(), "no home may be created");
    assert_eq!(dir_mode(&parent), 0o777, "the parent keeps its mode");
}

/// A symlink in the path above the home is refused, even if its target is a safe, real directory:
/// exit 1 with the diagnosis and the advice to give the real path. Fixture trap: target and home
/// pass every check by themselves (own account, 0700), so only the symlink in the path is the
/// fault.
#[test]
fn e2e_status_refuses_a_home_below_a_symlinked_parent() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = crate::test_support::tempdir().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).expect("fixture: create real parent");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let home = real.join("home");
    std::fs::create_dir(&home).expect("fixture: create home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: symlink");
    assert_eq!(
        dir_mode(&link.join("home")),
        0o700,
        "fixture: the home is reachable through the link"
    );

    let (code, _, stderr) = run_cli(&link.join("home"), &["status"], "");
    let fault = format!("parent directory {} is a symbolic link", link.display());
    assert_eq!(
        stderr,
        home_refusal(&fault, &link.join("home"), SYMLINK_HINT)
    );
    assert_eq!(code, 1, "a home below a symlink must be refused: {stderr}");
    assert!(entry_names(&home).is_empty(), "the home stays untouched");
}

/// The forms that need no home also run where there is none, and create none.
#[test]
fn e2e_commands_without_a_home_run_on_a_missing_home_and_create_nothing() {
    let files = crate::test_support::tempdir().unwrap();
    let policy_file = files.path().join("candidate.json");
    std::fs::write(&policy_file, test_offline_policy()).expect("fixture: candidate policy");
    let policy_arg = policy_file.to_str().expect("fixture: utf8 path");
    let hash_form = ["policy", "hash", policy_arg];
    let validate_form = ["policy", "validate", policy_arg];
    let forms: [&[&str]; 3] = [&[], &hash_form, &validate_form];
    for form in forms {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("missing");

        let (code, _, stderr) = run_cli(&home, form, "");

        assert_eq!(code, 0, "{form:?} needs no home: {stderr}");
        assert!(
            entry_names(tmp.path()).is_empty(),
            "{form:?} must not create a home"
        );
    }
}

/// `egress-lock` is no command: with the built program it ends like every unknown word, with the
/// message, the usage and exit 1, and creates no home.
/// ⚠ The exit code alone tells nothing: a grammar error and a command refused at the home end with
/// 1 too.
#[test]
fn e2e_egress_lock_is_an_unknown_command() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = tmp.path().join("missing");
    assert!(!home.exists(), "fixture: the home must be missing");

    let (code, stdout, stderr) =
        run_cli(&home, &["egress-lock", "show", "--block-uid", "1200"], "");

    assert_eq!(
        code, 1,
        "egress-lock must end like an unknown word: {stdout} | {stderr}"
    );
    assert_eq!(stderr, "error: unknown command 'egress-lock'\n");
    assert_line(&stdout, "usage:");
    assert!(
        !stdout.contains("egress-lock"),
        "the usage must not offer egress-lock: {stdout}"
    );
    assert!(
        entry_names(tmp.path()).is_empty(),
        "an unknown word must not create a home"
    );
}

thread_local! {
    /// How often [`counting_pass_reader`] was called in the thread of this test.
    static PASSPHRASE_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// [`test_pass_reader`] that counts its calls.
fn counting_pass_reader(
    prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, crate::secret_store::SecretStoreError> {
    PASSPHRASE_READS.with(|reads| reads.set(reads.get() + 1));
    test_pass_reader(prompt)
}

/// If the root file is missing after `init`, `start`, `add` and `remove` name the backup as the
/// remedy and never `gateway init`: that takes only an empty directory, and whoever clears the home
/// for it destroys the trace of a possible attack. Fixture trap: the commands run with a deadline,
/// since a `start` that nothing stops does not end by itself. The whole text is compared, so it is
/// the check of the root file that has answered. The faults are COLLECTED for each form.
#[test]
fn e2e_a_missing_key_root_file_names_the_backup_and_never_a_reinit() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    std::fs::remove_file(home.join(KEY_ROOT_FILE)).expect("fixture: delete the key root file");

    let forms: [&[&str]; 3] = [
        &["start"],
        &["add", "anthropic", "--confirm"],
        &["remove", "anthropic", "--confirm"],
    ];
    let mut failures: Vec<String> = Vec::new();
    for form in forms {
        let Some((code, _, stderr)) =
            run_cli_within(&home, form, &init_stdin(), HOME_GATE_DEADLINE)
        else {
            failures.push(format!(
                "{form:?}: did not end within the deadline - no guard stopped the command"
            ));
            continue;
        };

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if stderr != key_root_missing(&home) {
            faults.push("not the refusal of the guard of the key root file".to_string());
        }
        if stderr.contains("gateway init") {
            faults.push("the remedy points to init".to_string());
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "a missing key root file must stop the command and name the backup, never a re-init:\n{}",
        failures.join("\n")
    );
}

/// The forms that need the root file: `cli_command.rs::KeyedCommand` in the order of its variants,
/// with `kill-switch on` before `kill-switch off` (if no gateway answers, it needs the file like a
/// `RootedCommand`; the cells here start none), and `recovery-key check` and `reset --confirm`
/// (`RootedCommand`) at the end; `audit verify` also with `--with-archives`, since that way has
/// checks of its own.
const KEYED_FORMS: [&[&str]; 25] = [
    &["audit", "verify"],
    VERIFY_WITH_ARCHIVES,
    &["audit", "fingerprint"],
    &["audit", "rotate"],
    &["audit", "reanchor", "--confirm"],
    &["policy", "confirm", "--confirm"],
    KILL_SWITCH_ON,
    KILL_SWITCH_OFF_CONFIRMED,
    &["add", "anthropic", "--confirm"],
    &["remove", "anthropic", "--confirm"],
    &["pin", "anthropic"],
    &["door", "on", "--port", "18080", "--confirm"],
    &["door", "off", "--confirm"],
    &["door", "new-token", "--confirm"],
    &["door", "move", "--port", "18081", "--confirm"],
    &["tunnel", "allow", "api.example.com:443", "--confirm"],
    &["tunnel", "remove", "api.example.com:443", "--confirm"],
    &["secret", "set", "k"],
    &["secret", "delete", "k"],
    &["secret", "list"],
    &["passphrase", "change", "--confirm"],
    &["passphrase", "recover", "--confirm"],
    &["recovery-key", "replace", "--confirm"],
    RECOVERY_KEY_CHECK,
    RESET_CONFIRMED,
];

/// The forms without a key, which never need the root file: `cli_command.rs::KeyFreeCommand` in the
/// order of its variants, without `kill-switch on` (if no gateway answers, it needs the file; see
/// [`KEYED_FORMS`]).
const KEYFREE_FORMS: [&[&str]; 20] = [
    &["stop"],
    &["reload"],
    &["status"],
    &["policy", "show"],
    &["policy", "validate"],
    &["list"],
    &["door", "show"],
    &["door", "token"],
    &["door", "keep"],
    &["tunnel", "list"],
    &["run", "true"],
    &["bashrc", "on", "claude"],
    &["bashrc", "off"],
    &["bashrc", "show"],
    &["wrapper", "on", "claude"],
    &["wrapper", "off"],
    &["wrapper", "show"],
    &["vscode", "on"],
    &["vscode", "off"],
    &["vscode", "show"],
];

/// `audit verify` across all archives, the only form here that is not in `HOMED_FORMS`.
const VERIFY_WITH_ARCHIVES: &[&str] = &["audit", "verify", "--with-archives"];

/// Turns the kill switch on.
const KILL_SWITCH_ON: &[&str] = &["kill-switch", "on"];

/// Checks the recovery key.
const RECOVERY_KEY_CHECK: &[&str] = &["recovery-key", "check"];

/// Resets the home without a question.
const RESET_CONFIRMED: &[&str] = &["reset", "--confirm"];

/// The forms for which a readable root file is enough: `cli_command.rs::RootedCommand` and, if no
/// gateway answers, `kill-switch on`.
const ROOTED_FORMS: [&[&str]; 3] = [KILL_SWITCH_ON, RECOVERY_KEY_CHECK, RESET_CONFIRMED];

/// Turns the kill switch off without a question.
const KILL_SWITCH_OFF_CONFIRMED: &[&str] = &["kill-switch", "off", "--confirm"];

/// Turns the kill switch off with a question at the terminal.
const KILL_SWITCH_OFF_ASKING: &[&str] = &["kill-switch", "off"];

/// Resets the home with a question at the terminal.
const RESET_ASKING: &[&str] = &["reset"];

/// The remedy for a home on which `init` has not run.
const NOT_INITIALIZED_HINT: &str = "run 'gateway init', or check --home / GATEWAY_HOME";

/// The remedy for a home in which files of `init` are missing.
const INCOMPLETE_HINT: &str = "check --home / GATEWAY_HOME - if this is your gateway \
     home, restore the missing files from your backup; after an interrupted 'gateway init', \
     run it on a new empty directory; nothing was changed";

/// The passphrase of the cells as text, for stdin.
fn test_pass() -> &'static str {
    std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII")
}

/// An empty directory `name` of the own account with exactly 0700 below `parent`.
/// Fixture trap: the umask can take bits away when it is created, so the mode is read back.
fn empty_home(parent: &Path, name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let home = parent.join(name);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .expect("fixture: create home");
    assert_eq!(dir_mode(&home), 0o700, "fixture: the home must carry 0700");
    home
}

/// A home `home` below `parent` that is set up, by an `init` in the test process with the
/// passphrase of the cells.
fn initialized_home(parent: &Path) -> std::path::PathBuf {
    let home = parent.join("home");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            test_pass_reader,
            test_line_reader
        ),
        0,
        "fixture: init must succeed"
    );
    home
}

/// One entry in a snapshot of a directory: name, mode, content.
type SnapshotEntry = (String, u32, Vec<u8>);

/// Every entry of a directory with name, mode and content, sorted: the bytes of a file, the target
/// of a symlink, otherwise a mark. The same before and after means: nothing was created, changed or
/// removed.
fn home_snapshot(dir: &Path) -> Vec<SnapshotEntry> {
    use std::os::unix::fs::PermissionsExt;
    let mut entries: Vec<SnapshotEntry> = std::fs::read_dir(dir)
        .expect("snapshot: read the directory")
        .map(|entry| {
            let entry = entry.expect("snapshot: directory entry");
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).expect("snapshot: metadata");
            let content = if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).expect("snapshot: read the link");
                format!("-> {}", target.display()).into_bytes()
            } else if meta.is_file() {
                std::fs::read(&path).expect("snapshot: read the file")
            } else {
                b"<not a file>".to_vec()
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, meta.permissions().mode() & 0o7777, content)
        })
        .collect();
    entries.sort();
    entries
}

/// The names of the entries that differ between two snapshots.
fn changed_entries(before: &[SnapshotEntry], after: &[SnapshotEntry]) -> Vec<String> {
    let mut names: Vec<&String> = before
        .iter()
        .chain(after)
        .map(|(name, _, _)| name)
        .collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| {
            before.iter().find(|entry| &entry.0 == *name)
                != after.iter().find(|entry| &entry.0 == *name)
        })
        .cloned()
        .collect()
}

/// Creates `copy` as a copy of the flat home `template`: the directory with 0700, every file with
/// its mode. Fixture trap: the template may hold only regular files; the copy is read back and
/// compared with it.
fn copy_home(template: &Path, copy: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(copy)
        .expect("copy: create the home");
    for entry in std::fs::read_dir(template).expect("copy: read the template") {
        let entry = entry.expect("copy: template entry");
        assert!(
            entry.file_type().expect("copy: file type").is_file(),
            "copy: the template may hold only regular files: {:?}",
            entry.file_name()
        );
        std::fs::copy(entry.path(), copy.join(entry.file_name())).expect("copy: copy the file");
    }
    assert_eq!(dir_mode(copy), 0o700, "copy: the home must carry 0700");
    assert_eq!(
        home_snapshot(copy),
        home_snapshot(template),
        "copy: the copy must equal the template"
    );
}

/// The lines of the verdict "not initialized" for `home`.
fn not_initialized_lines(home: &Path) -> String {
    home_refusal(
        "gateway home is not initialized",
        home,
        NOT_INITIALIZED_HINT,
    )
}

/// The lines of the verdict "incomplete" for `home`; `missing` names the missing files,
/// `config.toml` before the root file.
fn incomplete_lines(home: &Path, missing: &str) -> String {
    let fault = format!("gateway home is incomplete (missing: {missing})");
    home_refusal(&fault, home, INCOMPLETE_HINT)
}

/// The fault of a home with the mode 0755.
const OPEN_HOME: &str = "gateway home has mode 0755, expected 0700";

/// The refusal of `home` below `parent`, a directory of the own account with 0777.
fn open_parent_refusal(parent: &Path, home: &Path) -> String {
    let fault = format!(
        "parent directory {} can be changed by other accounts (owner uid {}, mode 0777)",
        parent.display(),
        crate::cli_util::process_uid()
    );
    home_refusal(
        &fault,
        home,
        "parent directories must belong to root or to you and must not be writable by group or \
         others (chmod go-w)",
    )
}

/// `config.toml` and the root file, in the order of the message.
fn config_and_key_root() -> String {
    format!("{CONFIG_FILE}, {KEY_ROOT_FILE}")
}

/// Runs `form` on `home` and names everything that is missing from the refusal demanded: exit 1,
/// stderr exactly `expected`, and the home unchanged. `None` = refused as demanded.
fn refusal_fault(home: &Path, form: &[&str], expected: &str) -> Option<String> {
    let before = home_snapshot(home);
    let Some((code, _, stderr)) = run_cli_within(home, form, &init_stdin(), HOME_GATE_DEADLINE)
    else {
        return Some(format!("{form:?}: did not end within the deadline"));
    };
    let mut faults: Vec<String> = Vec::new();
    if code != 1 {
        faults.push(format!("exit code {code}"));
    }
    if stderr != expected {
        faults.push(format!("not {expected:?}"));
    }
    let changed = changed_entries(&before, &home_snapshot(home));
    if !changed.is_empty() {
        faults.push(format!("the home changed: {changed:?}"));
    }
    (!faults.is_empty()).then(|| format!("{form:?}: {} | stderr: {stderr}", faults.join("; ")))
}

/// A record `event_kind` with `detail`, as a forger without the secret writes it.
fn forged_event(event_kind: crate::audit::EventKind, detail: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id: "system",
        action: "",
        decision: crate::audit::AuditDecision::None,
        reason_code: crate::audit::AuditReason::None,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// Replaces the chain at `audit_path` by one without a key, with one record `event_kind`. That
/// needs no secret, since `record_hash` needs none.
fn write_unsigned_chain(audit_path: &Path, event_kind: crate::audit::EventKind, detail: &str) {
    std::fs::remove_file(audit_path).expect("forge: remove the signed chain");
    let mut chain = AuditStore::new();
    chain
        .append(&forged_event(event_kind, detail))
        .expect("forge: append the record");
    chain
        .save_to_file(audit_path)
        .expect("forge: write the chain");
}

/// Empties the field `record_hmac` in line `line_idx` of the audit file. That needs no key, since
/// `record_hash` does not cover the field.
fn empty_record_hmac(audit_path: &Path, line_idx: usize) {
    let text = std::fs::read_to_string(audit_path).expect("strip: read the audit file");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let marker = "\"record_hmac\":\"";
    let start = lines[line_idx]
        .find(marker)
        .expect("strip: record_hmac field")
        + marker.len();
    let len = lines[line_idx][start..]
        .find('"')
        .expect("strip: end of the record_hmac field");
    assert!(len > 0, "strip: line {line_idx} must carry a filled HMAC");
    lines[line_idx].replace_range(start..start + len, "");
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("strip: write the audit file");
}

/// On a valid, empty home on which `init` has not run every form that needs the root file ends with
/// the verdict "not initialized", the path and the remedy, and the home stays empty: no lock file,
/// no chain, no secret store. The forms without a key create nothing there either. Fixture trap:
/// each form has an empty home of its OWN, or a form that does create something would change what
/// the next one starts from; the faults are COLLECTED for each form. The two lists together cover
/// every form that needs a home, and `audit verify --with-archives`; otherwise a form would stay
/// untested.
#[test]
fn e2e_every_keyed_command_refuses_a_home_that_is_not_initialized() {
    for form in HOMED_FORMS {
        assert!(
            KEYED_FORMS.contains(&form) != KEYFREE_FORMS.contains(&form),
            "fixture: {form:?} must belong to exactly one form list"
        );
    }
    for form in KEYED_FORMS.iter().chain(KEYFREE_FORMS.iter()) {
        assert!(
            HOMED_FORMS.contains(form) || *form == VERIFY_WITH_ARCHIVES,
            "fixture: {form:?} must be a form of the home gate"
        );
    }

    let mut failures: Vec<String> = Vec::new();
    for form in KEYED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");
        failures.extend(refusal_fault(&home, form, &not_initialized_lines(&home)));
    }
    for form in KEYFREE_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");
        if run_cli_within(&home, form, "", HOME_GATE_DEADLINE).is_none() {
            failures.push(format!("{form:?}: did not end within the deadline"));
        }
        let names = entry_names(&home);
        if !names.is_empty() {
            failures.push(format!("{form:?}: entries appeared: {names:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "a home that is not initialized must refuse every command that needs the key root file and stay empty:\n{}",
        failures.join("\n")
    );
}

/// On a valid, empty home no form that needs the root file asks for anything: the verdict comes
/// before every passphrase, every value and every confirmation. Fixture trap: stdin is a terminal,
/// and `kill-switch off` and `reset` run WITHOUT `--confirm`; only then can their questions show.
/// The input is enough for every form that could ask on this home: a run that waits for another
/// line would never return.
#[test]
fn e2e_a_home_that_is_not_initialized_is_refused_before_any_prompt() {
    let input = format!("{0}\n{0}\n{0}\n", test_pass());
    let mut failures: Vec<String> = Vec::new();
    for form in KEYED_FORMS {
        let form = if form == KILL_SWITCH_OFF_CONFIRMED {
            KILL_SWITCH_OFF_ASKING
        } else if form == RESET_CONFIRMED {
            RESET_ASKING
        } else {
            form
        };
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");

        let (code, _, stderr) = run_cli_pty(&home, form, &input);

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        for prompt in ["Passphrase:", "Value:", "[y/N]"] {
            if stderr.contains(prompt) {
                faults.push(format!("asked {prompt:?}"));
            }
        }
        let names = entry_names(&home);
        if !names.is_empty() {
            faults.push(format!("entries appeared: {names:?}"));
        }
        if !faults.is_empty() {
            failures.push(format!(
                "{form:?}: {} | stderr: {stderr}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "a home that is not initialized must be refused before any prompt:\n{}",
        failures.join("\n")
    );
}

/// On a valid home that is not set up a command with a key contacts no daemon: a listening socket
/// in the home gets no connection. Fixture trap: the form here is `audit rotate`, which asks for a
/// daemon before any input; only there does the backlog show whether the verdict answers BEFORE
/// that question. The fixture connects once itself to check that; its connection is taken off the
/// backlog before the command runs. With the socket in it the home is no longer empty but
/// incomplete.
#[test]
fn e2e_a_home_that_is_not_initialized_is_refused_before_any_socket_connect() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    let checked = crate::test_support::checked_home(&home);
    let socket = crate::cli_util::SocketPath::simple(checked);
    let listener = std::os::unix::net::UnixListener::bind(socket.path())
        .expect("fixture: listening socket in the home");
    assert!(
        is_daemon_running(checked),
        "fixture: the probe must see the listening socket"
    );
    listener
        .accept()
        .expect("fixture: take the connection of the fixture probe off the backlog");
    listener
        .set_nonblocking(true)
        .expect("fixture: nonblocking listener");

    let Some((code, _, stderr)) =
        run_cli_within(&home, &["audit", "rotate"], "", HOME_GATE_DEADLINE)
    else {
        panic!("audit rotate did not end within the deadline");
    };

    let mut faults: Vec<String> = Vec::new();
    if code != 1 {
        faults.push(format!("exit code {code}"));
    }
    if stderr != incomplete_lines(&home, &config_and_key_root()) {
        faults.push("not the refusal of an incomplete home".to_string());
    }
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => faults.push("the command connected to the socket".to_string()),
        Err(e) => faults.push(format!("accept: {e}")),
    }
    assert!(
        faults.is_empty(),
        "a home that is not initialized must be refused before any socket connect: {} | stderr: {stderr}",
        faults.join("; ")
    );
}

/// A home that is neither empty nor set up is refused with its class and keeps every byte. If
/// `config.toml` is missing, the forms in [`KEYED_FORMS`] report "incomplete" with the missing
/// files: after an `init` that was broken off (only the root file), with a chain and a secret store
/// but without `config.toml` and the root file, and in a directory of something else. If only the
/// root file is missing, each form answers with the message about it and its remedy. The forms in
/// [`ROOTED_FORMS`] need only a readable root file and would run where only `config.toml` is
/// missing, so that case leaves them out. Fixture trap: each form has a copy of the template of its
/// OWN; the faults are COLLECTED.
#[test]
fn e2e_an_incomplete_home_is_refused_with_its_class() {
    let mut failures: Vec<String> = Vec::new();

    for form in KEYED_FORMS {
        if ROOTED_FORMS.contains(&form) {
            continue;
        }
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");
        write_file_0600(
            &home.join(KEY_ROOT_FILE),
            &crate::key_root::RootFile::unopenable_for_test().to_bytes(),
        )
        .expect("fixture: plant a readable key root file");
        failures.extend(
            refusal_fault(&home, form, &incomplete_lines(&home, CONFIG_FILE))
                .map(|fault| format!("key root file only: {fault}")),
        );
    }

    let chain_dir = crate::test_support::tempdir().unwrap();
    let chain_template = initialized_home(chain_dir.path());
    let (code, _, stderr) = run_cli(&chain_template, &["secret", "set", "k"], &init_stdin());
    assert_eq!(code, 0, "fixture: the store must be set up: {stderr}");
    std::fs::remove_file(chain_template.join(CONFIG_FILE)).expect("fixture: remove config.toml");
    std::fs::remove_file(chain_template.join(KEY_ROOT_FILE))
        .expect("fixture: remove the key root file");
    for form in KEYED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("home");
        copy_home(&chain_template, &home);
        failures.extend(
            refusal_fault(
                &home,
                form,
                &incomplete_lines(&home, &config_and_key_root()),
            )
            .map(|fault| format!("chain and store without config.toml and key root file: {fault}")),
        );
    }

    for form in KEYED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");
        std::fs::write(home.join("notes.txt"), b"not a gateway home")
            .expect("fixture: foreign file");
        failures.extend(
            refusal_fault(
                &home,
                form,
                &incomplete_lines(&home, &config_and_key_root()),
            )
            .map(|fault| format!("foreign directory: {fault}")),
        );
    }

    let root_dir = crate::test_support::tempdir().unwrap();
    let root_template = initialized_home(root_dir.path());
    std::fs::remove_file(root_template.join(KEY_ROOT_FILE))
        .expect("fixture: remove the key root file");
    for form in KEYED_FORMS {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("home");
        copy_home(&root_template, &home);
        failures.extend(
            refusal_fault(&home, form, &key_root_missing(&home))
                .map(|fault| format!("config.toml without key root file: {fault}")),
        );
    }

    assert!(
        failures.is_empty(),
        "an incomplete home must be refused with its class and stay unchanged:\n{}",
        failures.join("\n")
    );
}

/// Whoever deletes `config.toml` and the root file, writes a chain without a key that has the
/// counter of an earlier state of the secret store, and puts that state back gets nowhere:
/// `secret list` refuses the home as incomplete and does not read the store, and chain and store
/// keep every byte. Fixture trap: the forgery is consistent in itself: the chain loads without a
/// key and has the counter of the state that was put back. That state is kept BEFORE the second
/// entry, and this entry raises the counter; otherwise putting it back would be no step back.
#[test]
fn e2e_a_forged_keyless_chain_is_never_accepted() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    let audit_path = home.join(AUDIT_FILE);
    let store_path = home.join("secrets.gwss");
    let key = derive_test_hmac_key(&home, crate::secret_store::tests::TEST_PASS);
    let anchored_counter = || {
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &key)
            .expect("fixture: the signed chain loads")
            .last_secret_store_counter()
            .expect("fixture: the counter is readable")
            .expect("fixture: an entry anchors the counter")
    };

    let (code, _, stderr) = run_cli(
        &home,
        &["secret", "set", "old_entry"],
        &format!("{}\nfirst\n", test_pass()),
    );
    assert_eq!(code, 0, "fixture: the first entry must be stored: {stderr}");
    assert!(
        store_path.exists(),
        "fixture: the store lives in secrets.gwss"
    );
    let old_store = std::fs::read(&store_path).expect("fixture: keep the earlier store");
    let old_counter = anchored_counter();
    let (code, _, stderr) = run_cli(
        &home,
        &["secret", "set", "new_entry"],
        &format!("{}\nsecond\n", test_pass()),
    );
    assert_eq!(
        code, 0,
        "fixture: the second entry must be stored: {stderr}"
    );
    assert!(
        anchored_counter() > old_counter,
        "fixture: the second entry must raise the counter"
    );

    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config.toml");
    std::fs::remove_file(home.join(KEY_ROOT_FILE)).expect("fixture: remove the key root file");
    write_unsigned_chain(
        &audit_path,
        crate::audit::EventKind::SecretStoreWrite,
        &format!("ss_counter:{old_counter}"),
    );
    std::fs::write(&store_path, &old_store).expect("fixture: roll the store back");
    let forged = AuditStore::load_from_file(&audit_path, None)
        .expect("fixture: the forged chain loads without a key");
    let forged_record = forged
        .records()
        .last()
        .map(|r| (r.event_kind.clone(), r.detail.clone()));
    assert_eq!(
        forged_record,
        Some((
            "SECRET_STORE_WRITE".to_string(),
            format!("ss_counter:{old_counter}")
        )),
        "fixture: the forged chain carries the counter of the rolled-back store"
    );
    let before = home_snapshot(&home);

    let Some((code, stdout, stderr)) = run_cli_within(
        &home,
        &["secret", "list"],
        &format!("{}\n", test_pass()),
        HOME_GATE_DEADLINE,
    ) else {
        panic!("secret list did not end within the deadline");
    };

    let mut faults: Vec<String> = Vec::new();
    if code != 1 {
        faults.push(format!("exit code {code}"));
    }
    if stdout.contains("old_entry") {
        faults.push("the rolled-back store was read".to_string());
    }
    if stderr != incomplete_lines(&home, &config_and_key_root()) {
        faults.push("not the refusal of an incomplete home".to_string());
    }
    let changed = changed_entries(&before, &home_snapshot(&home));
    if !changed.is_empty() {
        faults.push(format!("the home changed: {changed:?}"));
    }
    assert!(
        faults.is_empty(),
        "a forged keyless chain must never be accepted: {} | stdout: {stdout} | stderr: {stderr}",
        faults.join("; ")
    );
}

/// `start` checks before the passphrase whether the home is set up: on a valid, empty home it ends
/// without asking for it and creates nothing. Fixture trap: with a counter that never counts "0
/// calls" would be green and say nothing; the first run, on a home with `config.toml` and a
/// readable root file, shows that the start asks for the passphrase there.
#[test]
fn start_refuses_a_home_that_is_not_initialized_before_the_passphrase() {
    let tmp = crate::test_support::tempdir().unwrap();
    let marked = empty_home(tmp.path(), "marked");
    std::fs::write(marked.join(CONFIG_FILE), b"# not a gateway config\n")
        .expect("fixture: plant config.toml");
    write_file_0600(
        &marked.join(KEY_ROOT_FILE),
        &crate::key_root::RootFile::unopenable_for_test().to_bytes(),
    )
    .expect("fixture: plant a readable key root file");
    PASSPHRASE_READS.with(|reads| reads.set(0));
    assert_eq!(
        run_start_init(&args(&["gateway", "start"]), &marked, counting_pass_reader),
        1,
        "fixture: a start on this home must fail"
    );
    assert_eq!(
        PASSPHRASE_READS.with(|reads| reads.get()),
        1,
        "fixture: a start on a home with config.toml and a readable key root file asks for the \
         passphrase"
    );

    let home = empty_home(tmp.path(), "empty");
    PASSPHRASE_READS.with(|reads| reads.set(0));

    let code = run_start_init(&args(&["gateway", "start"]), &home, counting_pass_reader);

    assert_eq!(code, 1, "start on a home that is not initialized must fail");
    assert_eq!(
        PASSPHRASE_READS.with(|reads| reads.get()),
        0,
        "the refusal must come before any passphrase input"
    );
    assert!(
        entry_names(&home).is_empty(),
        "a refused start must not create anything"
    );
}

/// If a dangling symlink takes the place of the root file, the gateway never starts without a key:
/// `start` refuses before the passphrase and writes nothing. Fixture trap: the link points to a
/// file that does not exist, so the link is there and its target is not; a link to a real root file
/// would be another case.
#[test]
fn start_with_a_dangling_key_root_symlink_never_boots_without_a_key() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    let root_file = home.join(KEY_ROOT_FILE);
    std::fs::remove_file(&root_file).expect("fixture: remove the key root file");
    std::os::unix::fs::symlink(home.join("gone"), &root_file).expect("fixture: dangling link");
    assert!(
        std::fs::symlink_metadata(&root_file).is_ok() && !root_file.exists(),
        "fixture: the link must be present and its target missing"
    );
    let before = home_snapshot(&home);
    PASSPHRASE_READS.with(|reads| reads.set(0));

    let code = run_start_init(&args(&["gateway", "start"]), &home, counting_pass_reader);

    assert_eq!(code, 1, "start with a dangling key root link must fail");
    assert_eq!(
        PASSPHRASE_READS.with(|reads| reads.get()),
        0,
        "the refusal must come before any passphrase input"
    );
    assert_eq!(
        changed_entries(&before, &home_snapshot(&home)),
        Vec::<String>::new(),
        "nothing may be written without a key"
    );
}

/// On a home that is set up a chain without HMACs is tampering: the start archives it as
/// `audit.corrupted.json` and not as an older chain (`audit.pre-hmac.json`), both for a chain
/// written without a key and for one whose HMAC field was emptied. Fixture trap: in each case the
/// loader with the key shows that exactly the intended error is met. After the reset the start ends
/// because the chain has no anchor of the policy any more; the old chain had only one record, so
/// the check of the tail anchor before it does not stop the start.
#[test]
fn start_treats_a_chain_without_hmac_on_an_initialized_home_as_corrupted() {
    let mut failures: Vec<String> = Vec::new();
    for emptied_field in [false, true] {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = initialized_home(tmp.path());
        let audit_path = home.join(AUDIT_FILE);
        let key = derive_test_hmac_key(&home, crate::secret_store::tests::TEST_PASS);
        let label = if emptied_field {
            empty_record_hmac(&audit_path, 0);
            assert!(
                matches!(
                    AuditStore::load_from_file(&audit_path, Some(&key)),
                    Err(crate::audit::AuditError::HmacMissing { .. })
                ),
                "fixture: an emptied HMAC field must meet the missing-HMAC arm"
            );
            "emptied HMAC field"
        } else {
            write_unsigned_chain(
                &audit_path,
                crate::audit::EventKind::GatewayInit,
                "gateway home initialized",
            );
            assert!(
                matches!(
                    AuditStore::load_from_file(&audit_path, Some(&key)),
                    Err(crate::audit::AuditError::HmacPresenceMismatch { .. })
                ),
                "fixture: an unsigned chain must meet the presence-mismatch arm"
            );
            "unsigned chain"
        };

        let code = run_start_init(&args(&["gateway", "start"]), &home, test_pass_reader);

        let mut faults: Vec<String> = Vec::new();
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        if !audit_path.with_extension("corrupted.json").exists() {
            faults.push("not archived as corrupted".to_string());
        }
        if audit_path.with_extension("pre-hmac.json").exists() {
            faults.push("archived as a pre-HMAC migration".to_string());
        }
        if !faults.is_empty() {
            failures.push(format!("{label}: {}", faults.join("; ")));
        }
    }
    assert!(
        failures.is_empty(),
        "a chain without HMAC on an initialized home must be archived as corrupted:\n{}",
        failures.join("\n")
    );
}

/// The forms without a key that need the files of the home (`list`, `policy show`,
/// `policy validate` without a file, `door show`, `door token`, `door keep`, `tunnel list`, `run`,
/// `bashrc on`, `wrapper on` and `vscode on`) report on an empty home the verdict "not initialized"
/// with its remedy instead of a read error, and create nothing there. `policy validate <file>`
/// needs no home that is set up and checks the file there too; on a home in which only
/// `config.toml` is missing `policy show` still shows the policy. Fixture trap: every form in
/// `KEYFREE_FORMS` is in exactly one of the two lists, or a new form would stay untested.
#[test]
fn e2e_key_free_forms_that_need_the_files_report_a_home_that_is_not_initialized() {
    let forms: [&[&str]; 11] = [
        &["list"],
        &["policy", "show"],
        &["policy", "validate"],
        &["door", "show"],
        &["door", "token"],
        &["door", "keep"],
        &["tunnel", "list"],
        &["run", "true"],
        &["bashrc", "on", "claude"],
        &["wrapper", "on", "claude"],
        &["vscode", "on"],
    ];
    let without_the_verdict: [&[&str]; 9] = [
        &["stop"],
        &["reload"],
        &["status"],
        &["bashrc", "off"],
        &["bashrc", "show"],
        &["wrapper", "off"],
        &["wrapper", "show"],
        &["vscode", "off"],
        &["vscode", "show"],
    ];
    for form in KEYFREE_FORMS {
        assert!(
            forms.contains(&form) != without_the_verdict.contains(&form),
            "fixture: {form:?} must belong to exactly one form list"
        );
    }
    for form in forms.iter().chain(without_the_verdict.iter()) {
        assert!(
            KEYFREE_FORMS.contains(form),
            "fixture: {form:?} must be a form without the key"
        );
    }

    let mut failures: Vec<String> = Vec::new();
    for form in forms {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = empty_home(tmp.path(), "home");
        failures.extend(refusal_fault(&home, form, &not_initialized_lines(&home)));
    }

    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    let candidate = tmp.path().join("candidate.json");
    std::fs::write(&candidate, test_offline_policy()).expect("fixture: candidate policy");
    let candidate_arg = candidate.to_str().expect("fixture: utf8 path");
    let (code, stdout, stderr) = run_cli(&home, &["policy", "validate", candidate_arg], "");
    if code != 0 || stdout.lines().next() != Some("policy: valid") {
        failures.push(format!(
            "policy validate <file>: exit code {code} | stdout: {stdout} | stderr: {stderr}"
        ));
    }
    let names = entry_names(&home);
    if !names.is_empty() {
        failures.push(format!(
            "policy validate <file>: entries appeared: {names:?}"
        ));
    }

    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config.toml");
    let (code, stdout, stderr) = run_cli(&home, &["policy", "show"], "");
    if code != 0 || stdout.lines().next() != Some("policy:") {
        failures.push(format!(
            "policy show without config.toml: exit code {code} | stdout: {stdout} | stderr: {stderr}"
        ));
    }

    assert!(
        failures.is_empty(),
        "the key-free forms that need the files must report a home that is not initialized:\n{}",
        failures.join("\n")
    );
}

/// The kill switch stays available as long as its key can be derived: on a home that lost its
/// `config.toml` after `init`, `kill-switch on` turns it on with the passphrase, the signed state
/// is active, and the chain has a `KILL_SWITCH_TRIGGERED`.
#[test]
fn e2e_kill_switch_on_still_works_on_a_home_whose_config_is_missing() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config.toml");

    let Some((code, stdout, stderr)) = run_cli_within(
        &home,
        KILL_SWITCH_ON,
        &format!("{}\n", test_pass()),
        HOME_GATE_DEADLINE,
    ) else {
        panic!("kill-switch on did not end within the deadline");
    };

    assert_eq!(
        code, 0,
        "kill-switch on must work while the key is derivable: {stderr}"
    );
    // After the record of `init`: KILL_SWITCH_ARMED, then KILL_SWITCH_TRIGGERED.
    assert_eq!(stdout, "kill_switch: ON (audit seq 2, ks_seq 1)\n");
    let keys =
        crate::cli::test_helpers::derive_test_root(&home, crate::secret_store::tests::TEST_PASS)
            .audit_and_ks_keys()
            .expect("the keys must derive");
    let verifying_key = ed25519_dalek::SigningKey::from_bytes(&keys.ks_signing).verifying_key();
    let (active, _) = crate::kill_switch::load_verified_state(
        &home.join(KILL_SWITCH_FILE),
        &home.join(KILL_SWITCH_SIG_FILE),
        &verifying_key,
        0,
        crate::kill_switch::KsSeqBinding::MonotonicAnchor,
    )
    .expect("the signed state must verify");
    assert!(active, "the signed state must be active");
    let chain = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&*keys.audit_hmac))
        .expect("the chain must verify");
    assert!(
        chain
            .records()
            .iter()
            .any(|record| record.event_kind == "KILL_SWITCH_TRIGGERED"),
        "the chain must record the activation"
    );
}

/// Checking the recovery key needs only the root file: on a home that lost its `config.toml` after
/// `init`, `recovery-key check` judges the key of the home (exit 0), and no byte in the home
/// changes.
#[test]
fn e2e_recovery_key_check_still_works_on_a_home_whose_config_is_missing() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config.toml");
    let before = home_snapshot(&home);

    let Some((code, stdout, stderr)) = run_cli_within(
        &home,
        RECOVERY_KEY_CHECK,
        &format!("{}\n", crate::cli::test_helpers::TEST_RECOVERY_KEY),
        HOME_GATE_DEADLINE,
    ) else {
        panic!("recovery-key check did not end within the deadline");
    };

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "the recovery key opens key_root.bin\n", "")
    );
    assert_eq!(home_snapshot(&home), before, "nothing written");
}

/// Turning it off is the dangerous direction and demands a home that is set up: without
/// `config.toml` `kill-switch off` refuses as "incomplete", and the kill switch stays active; no
/// byte in the home changes.
#[test]
fn e2e_kill_switch_off_refuses_a_home_whose_config_is_missing() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    let Some((code, _, stderr)) = run_cli_within(
        &home,
        KILL_SWITCH_ON,
        &format!("{}\n", test_pass()),
        HOME_GATE_DEADLINE,
    ) else {
        panic!("kill-switch on did not end within the deadline");
    };
    assert_eq!(code, 0, "fixture: kill-switch on must succeed: {stderr}");
    std::fs::remove_file(home.join(CONFIG_FILE)).expect("fixture: remove config.toml");

    let fault = refusal_fault(
        &home,
        KILL_SWITCH_OFF_CONFIRMED,
        &incomplete_lines(&home, CONFIG_FILE),
    );

    assert!(
        fault.is_none(),
        "kill-switch off must refuse a home without config.toml and keep the switch active: {}",
        fault.unwrap_or_default()
    );
}

/// The name and the bytes of every entry of the home, sorted; a directory has no bytes.
fn home_files(home: &Path) -> Vec<(String, Vec<u8>)> {
    entry_names(home)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(home.join(&name)).unwrap_or_default();
            (name, bytes)
        })
        .collect()
}

/// A wrong passphrase does not open the root file: the command names the file and ends with exit 1,
/// and the home stays as it is.
#[test]
fn e2e_a_wrong_passphrase_does_not_open_the_key_root() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = tmp.path().join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    let before = home_files(&home);

    let (code, _, stderr) = run_cli(
        &home,
        &["audit", "verify"],
        "a wrong passphrase of this home\n",
    );

    assert_eq!(
        stderr,
        "error: key_root.bin does not open with this passphrase\n"
    );
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(home_files(&home), before, "nothing written");
}

/// A home with `key_root.salt` and without `key_root.bin` is from the time before the root file: a
/// command with a key refuses it with a clear message, and the home stays as it is. Fixture trap:
/// `init` creates the home; then the root file is removed, and a salt of 16 bytes (0600) takes its
/// place.
#[test]
fn e2e_a_home_from_before_the_key_root_file_is_refused() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = tmp.path().join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    std::fs::remove_file(home.join("key_root.bin")).expect("fixture: remove key_root.bin");
    write_file_0600(&home.join("key_root.salt"), &[7u8; 16]).expect("fixture: write a salt");
    let before = home_files(&home);

    let (code, _, stderr) = run_cli(&home, &["audit", "verify"], &format!("{}\n", test_pass()));

    assert_eq!(
        stderr,
        home_refusal(
            "this home predates key_root.bin",
            &home,
            "a home from before key_root.bin is not taken over - run 'gateway init' on a new \
             empty directory; nothing was changed"
        )
    );
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(home_files(&home), before, "nothing written");
}

// -- The target of `init` --

#[path = "cli_home_gate_init_target_tests.rs"]
mod init_target;

// -- The state of the home in `status` --

#[path = "cli_home_gate_status_tests.rs"]
mod status;
