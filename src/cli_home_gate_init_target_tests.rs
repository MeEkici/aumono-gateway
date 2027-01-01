//! The target of `init`: it takes only a path that is missing or an empty directory of its own
//! account, checks that before the passphrase and again right before the first write, and creates
//! exactly the files of its list.
//! Included via `#[path]` in `cli_home_gate_tests.rs` (`mod init_target`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::home_gate` here, NOT `cli`.

use super::*;

/// The remedy when `init` refuses a directory with content.
const INIT_NOT_EMPTY_HINT: &str = "'gateway init' sets up an empty directory - check \
     --home / GATEWAY_HOME or choose a new empty directory; nothing was changed";

/// What a refusal never advises, since there can be a secret store in the directory.
const NEVER_ADVISED: [&str; 3] = ["move", "delete", "rm "];

thread_local! {
    /// The file that [`planting_pass_reader`] creates at its next call.
    static PLANT_ON_NEXT_READ: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// [`test_pass_reader`] that creates a file DURING the input, with the missing directories of its
/// path.
fn planting_pass_reader(
    prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, crate::secret_store::SecretStoreError> {
    PLANT_ON_NEXT_READ.with(|slot| {
        if let Some(path) = slot.borrow_mut().take() {
            let parent = path.parent().expect("fixture: planted file has a parent");
            std::fs::create_dir_all(parent).expect("fixture: create the home during the input");
            std::fs::write(&path, b"planted").expect("fixture: plant a file during the input");
        }
    });
    test_pass_reader(prompt)
}

/// `init` takes an empty directory of its own account with an open mode too: it sets the mode to
/// 0700 and says so in its output. If it creates the home itself, there is nothing to say.
#[test]
fn e2e_init_prepares_an_empty_open_directory_and_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = crate::test_support::tempdir().unwrap();
    let open = tmp.path().join("open");
    std::fs::create_dir(&open).expect("fixture: create home");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");

    let (code, stdout, stderr) = run_cli(&open, &["init"], &init_stdin());

    assert_eq!(
        code, 0,
        "init on an empty own directory must succeed: {stderr}"
    );
    assert_eq!(dir_mode(&open), 0o700, "init must leave the home at 0700");
    assert_line(&stdout, "  home-mode: 0700 (was 0755)");

    let absent = tmp.path().join("absent");
    let (code, stdout, stderr) = run_cli(&absent, &["init"], &init_stdin());

    assert_eq!(code, 0, "init on a missing home must succeed: {stderr}");
    assert_eq!(
        dir_mode(&absent),
        0o700,
        "init must create the home at 0700"
    );
    assert!(
        !stdout.contains("home-mode:"),
        "a home created by init has no change to name: {stdout}"
    );
}

/// `init` refuses a directory with content BEFORE it asks for the passphrase and leaves it as it
/// is, its mode included. Fixture trap: with a counter that never counts "0 calls" would be green
/// and say nothing; the first run shows that an `init` that gets through moves it.
#[test]
fn init_refuses_a_directory_with_content_before_asking_for_the_passphrase() {
    let tmp = crate::test_support::tempdir().unwrap();

    PASSPHRASE_READS.with(|reads| reads.set(0));
    let fresh = tmp.path().join("fresh");
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&fresh),
            counting_pass_reader,
            test_line_reader
        ),
        0,
        "fixture: init on a missing home must succeed"
    );
    assert_eq!(
        PASSPHRASE_READS.with(|reads| reads.get()),
        2,
        "fixture: a running init reads the passphrase and its repetition"
    );

    PASSPHRASE_READS.with(|reads| reads.set(0));
    let home = open_home_with_content(tmp.path());

    let code = dispatch_with_passphrase(
        &args(&["gateway", "init"]),
        abs(&home),
        counting_pass_reader,
        test_line_reader,
    );

    assert_eq!(code, 1, "init on a directory with content must fail");
    assert_eq!(
        PASSPHRASE_READS.with(|reads| reads.get()),
        0,
        "the refusal must come before any passphrase input"
    );
    assert_eq!(dir_mode(&home), 0o755, "a refused directory keeps its mode");
    assert_eq!(
        entry_names(&home),
        ["marker.txt"],
        "a refused directory keeps its entries"
    );
}

/// The refusal of a directory with content names the fault, the directory and a way out, and never
/// advises moving or deleting: there can be a secret store in it, and a mistyped `--home` points to
/// files that have nothing to do with the gateway.
#[test]
fn e2e_init_refuses_a_directory_with_content_and_leaves_it_untouched() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = open_home_with_content(tmp.path());

    let (code, stdout, stderr) = run_cli(&home, &["init"], &init_stdin());

    assert_eq!(
        code, 1,
        "init on a directory with content must fail: {stderr}"
    );
    assert_eq!(
        stderr,
        home_refusal("gateway home is not empty", &home, INIT_NOT_EMPTY_HINT)
    );
    for hint in [NOT_INITIALIZED_HINT, INCOMPLETE_HINT, INIT_NOT_EMPTY_HINT] {
        assert!(
            !NEVER_ADVISED.iter().any(|word| hint.contains(word)),
            "a remedy must never advise moving or deleting: {hint}"
        );
    }
    assert!(
        !stdout.contains("initialized:"),
        "a refused init must not report an initialized home: {stdout}"
    );
    assert_eq!(dir_mode(&home), 0o755, "a refused directory keeps its mode");
    assert_eq!(
        entry_names(&home),
        ["marker.txt"],
        "a refused directory keeps its entries"
    );
    assert_eq!(
        std::fs::read(home.join("marker.txt")).expect("planted file"),
        b"content",
        "a refused directory keeps its content"
    );
}

/// `init` follows no symlink: a home whose last part of the path is a symlink is refused, and
/// nothing appears in the target.
#[test]
fn e2e_init_refuses_a_symlinked_home() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = crate::test_support::tempdir().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).expect("fixture: create the target");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: symlink to the target");

    let (code, _, stderr) = run_cli(&link, &["init"], &init_stdin());

    assert_eq!(code, 1, "init on a symlinked home must fail: {stderr}");
    assert_eq!(
        stderr,
        home_refusal("gateway home is a symbolic link", &link, SYMLINK_HINT)
    );
    assert!(
        entry_names(&real).is_empty(),
        "nothing may be written through the link"
    );
}

/// The check before the passphrase informs and does not protect: what appears in the home DURING
/// the input is caught by the check right before the first write, and then `init` writes nothing.
/// Two cases: the home is missing before the input and appears meanwhile, and the home is empty
/// before the input. Fixture trap: the faults are COLLECTED for each case, or an end at the first
/// one would hide whether the check works in the second.
#[test]
fn init_rechecks_the_home_right_before_the_first_write() {
    use std::os::unix::fs::PermissionsExt;
    let mut failures: Vec<String> = Vec::new();
    for home_exists_before in [false, true] {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("home");
        if home_exists_before {
            std::fs::create_dir(&home).expect("fixture: create home");
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
                .expect("fixture: chmod 0700");
        }
        let planted = home.join("planted.txt");
        PLANT_ON_NEXT_READ.with(|slot| *slot.borrow_mut() = Some(planted.clone()));

        let code = dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(&home),
            planting_pass_reader,
            test_line_reader,
        );

        let mut faults: Vec<String> = Vec::new();
        if PLANT_ON_NEXT_READ.with(|slot| slot.borrow_mut().take().is_some()) {
            faults.push("fixture: the reader did not plant the file".to_string());
        }
        if code != 1 {
            faults.push(format!("exit code {code}"));
        }
        let names = entry_names(&home);
        if names != ["planted.txt"] {
            faults.push(format!(
                "init wrote next to what appeared during the input: {names:?}"
            ));
        }
        if std::fs::read(&planted).ok().as_deref() != Some(b"planted".as_slice()) {
            faults.push("init touched what appeared during the input".to_string());
        }
        if !faults.is_empty() {
            failures.push(format!(
                "home_exists_before={home_exists_before}: {}",
                faults.join("; ")
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "init must fail and write nothing when the home fills during the input:\n{}",
        failures.join("\n")
    );
}

/// A command that was refused before `init` does not block the setup: after `gateway add` on an
/// empty home `init` succeeds there.
#[test]
fn e2e_init_succeeds_after_a_refused_command() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    let (code, _, stderr) = run_cli(&home, &["add", "anthropic", "--confirm"], &init_stdin());
    assert_eq!(code, 1, "fixture: add before init must fail: {stderr}");

    let (code, stdout, stderr) = run_cli(&home, &["init"], &init_stdin());

    assert_eq!(
        code, 0,
        "init after a refused command must succeed: {stderr}"
    );
    assert_line(&stdout, &format!("initialized: {}", home.display()));
}

/// After `init` the home holds exactly the files of `cli_init.rs::INIT_FILES`, the list its output
/// is made from too: no file without a line in the instruction for the backup, and no line without
/// a file.
#[test]
fn init_creates_exactly_the_files_of_its_list() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = initialized_home(tmp.path());
    let mut listed: Vec<String> = crate::cli_init::INIT_FILES
        .iter()
        .map(|(_, file)| file.to_string())
        .collect();
    listed.sort();
    assert_eq!(
        entry_names(&home),
        listed,
        "the home after init must hold exactly the listed files"
    );
}

/// What comes next, as `init` says it: first the way for a finished program, then the vault.
const NEXT_STEPS: [&str; 8] = [
    "next, for a finished program such as Claude Code:",
    "  gateway door on --port 3128 --keep",
    "  gateway tunnel allow <host>:<port>   (for example api.anthropic.com:443)",
    "  gateway start                        (asks for the passphrase, stays in this terminal)",
    "  gateway run <program>                (in a second terminal, for example claude)",
    "or, for your own programs, with the API key in the vault:",
    "  gateway add <provider>               (template: anthropic)",
    "  gateway start",
];

/// The output of `init` ends with [`NEXT_STEPS`], and the first commands work as they stand there:
/// after them the door is open, the destination is allowed, and `gateway run` has its setting.
#[test]
fn e2e_init_ends_with_the_next_steps_and_the_first_way_works() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    let (code, stdout, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let next: Vec<&str> = stdout.lines().skip_while(|line| !line.is_empty()).collect();
    assert_eq!(next.first(), Some(&""), "{stdout}");
    assert_eq!(next[1..], NEXT_STEPS, "{stdout}");

    for line in &next[2..4] {
        let command = line.split("   (").next().unwrap_or_default().trim();
        let command = command.replace("<host>:<port>", "api.anthropic.com:443");
        let mut args: Vec<&str> = command.split(' ').skip(1).collect();
        args.push("--confirm");
        let (code, _, stderr) = run_cli(&home, &args, "test-passphrase-ok\n");
        assert_eq!(code, 0, "{command}: {stderr}");
    }
    let (code, stdout, stderr) = run_cli(&home, &["door", "show"], "");
    assert_eq!(code, 0, "door show: {stderr}");
    assert_line(&stdout, "door: on");
    assert_line(&stdout, "  stored setting:     yes");
    let (code, stdout, stderr) = run_cli(&home, &["tunnel", "list"], "");
    assert_eq!(code, 0, "tunnel list: {stderr}");
    assert_eq!(stdout, "tunnel targets:\n  api.anthropic.com:443\n");
}
