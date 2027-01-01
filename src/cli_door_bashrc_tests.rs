//! `gateway bashrc on|off|show`: the one line of this home in `~/.bashrc`; every other byte stays,
//! and a file that cannot be read or replaced safely stays as it is.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod bashrc`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// `bashrc on` checks the door strictly: if the policy file does not load, no line is
/// written.
#[test]
fn e2e_bashrc_on_refuses_when_the_files_do_not_load() {
    let dir = home_with_a_stored_setting();
    std::fs::write(dir.path().join(crate::cli_util::POLICY_FILE), "{=")
        .expect("fixture: the rules damaged");
    let user = user_home();

    let (code, stdout, stderr) = run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]);

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{="));
    assert!(!user.path().join(".bashrc").exists(), "no line was written");
}

/// The usage line of `bashrc`.
const BASHRC_USAGE: &str = "usage: gateway bashrc on claude|off|show";

/// The line that `bashrc on claude` writes for the home `home`.
/// Fixture trap: the path has only characters that a line can take literally; with a different
/// directory for temporary files `on` could refuse the line.
fn bashrc_line(home: &Path) -> String {
    let home = home.to_str().expect("fixture: the home path is UTF-8");
    assert!(
        home.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)),
        "fixture: the home path {home} carries only A-Z a-z 0-9 / . _ -"
    );
    format!("alias claude='gateway --home {home} run claude'  # aumono-gateway")
}

/// `bashrc on claude` appends the line of this home to `~/.bashrc`, behind a line end if the last
/// line has none; every other byte, the mode and the owner stay.
#[test]
fn e2e_bashrc_on_appends_the_line_of_this_home_and_keeps_every_other_byte() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let mine: &[u8] = b"# mine\nexport A=1\n\xff\xfe without an end of line";
    std::fs::write(&rc, mine).expect("fixture: a bashrc");
    std::fs::set_permissions(&rc, std::fs::Permissions::from_mode(0o644)).expect("fixture: 0644");
    let owner = std::fs::metadata(&rc).expect("fixture: the bashrc").uid();

    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            0,
            String::new(),
            format!("line for claude added to {}.\n", rc.display())
        )
    );
    let mut expected = mine.to_vec();
    expected.push(b'\n');
    expected.extend_from_slice(bashrc_line(dir.path()).as_bytes());
    expected.push(b'\n');
    let meta = std::fs::symlink_metadata(&rc).expect("the bashrc");
    assert_eq!(
        std::fs::read(&rc).expect("the bashrc reads"),
        expected,
        "every other byte stays"
    );
    assert_eq!(
        (meta.mode() & 0o7777, meta.uid()),
        (0o644, owner),
        "rights and owner stay"
    );
}

/// Without a `~/.bashrc`, `bashrc on claude` creates it with only this line and the mode 0600.
#[test]
fn e2e_bashrc_on_creates_a_missing_bashrc_with_the_line_alone() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            0,
            String::new(),
            format!("line for claude added to {}.\n", rc.display())
        )
    );
    let (bytes, rights, ..) = file_state(&rc);
    assert_eq!(
        (bytes, rights),
        (format!("{}\n", bashrc_line(dir.path())).into_bytes(), 0o600)
    );
}

/// If the line is there already, `bashrc on claude` writes nothing: the content, the mode, the
/// inode and the time of the last change stay.
#[test]
fn e2e_bashrc_on_writes_nothing_when_the_line_is_there() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    std::fs::write(
        &rc,
        format!("# mine\n{}\nexport B=2\n", bashrc_line(dir.path())),
    )
    .expect("fixture: a bashrc with the line");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            0,
            String::new(),
            format!("line for claude already in {}.\n", rc.display())
        )
    );
    assert_eq!(file_state(&rc), before, "no write");
}

/// `bashrc on claude` writes nothing without a stored setting, and nothing next to a line for
/// claude of another home.
#[test]
fn e2e_bashrc_on_refuses_and_writes_nothing() {
    let user = user_home();
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");
    let before = file_state(&rc);
    let bare = initialized_home();
    let (code, _, stderr) = run_cli(
        bare.path(),
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: an open door without --keep: {stderr}");
    assert_eq!(
        run_rc(bare.path(), user.path(), &["bashrc", "on", "claude"]),
        (1, String::new(), NO_STORED_SETTING.to_string()),
        "without a stored setting"
    );
    assert_eq!(
        file_state(&rc),
        before,
        "without a stored setting: no write"
    );

    let dir = home_with_a_stored_setting();
    std::fs::write(
        &rc,
        format!("# mine\n{}\n", bashrc_line(Path::new(OTHER_HOME))),
    )
    .expect("fixture: a line of another home");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: {} holds the line for claude of {OTHER_HOME} - 'gateway --home \
                 {OTHER_HOME} bashrc off' removes it\n",
                rc.display()
            )
        ),
        "a line of another home"
    );
    assert_eq!(file_state(&rc), before, "a line of another home: no write");
}

/// `bashrc on claude` refuses a home whose path a line cannot take literally, here because of a
/// space; no `~/.bashrc` is created.
#[test]
fn e2e_bashrc_on_refuses_a_home_path_a_line_cannot_carry() {
    let parent = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = parent.path().join("with space");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin_for(PASSPHRASE));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let user = user_home();
    assert_eq!(
        run_rc(&home, user.path(), &["bashrc", "on", "claude"]),
        (
            1,
            String::new(),
            "error: a line in ~/.bashrc cannot carry this home path (only A-Z a-z 0-9 / . _ -) \
             - 'gateway run claude' starts the program\n"
                .to_string()
        )
    );
    assert!(!user.path().join(".bashrc").exists(), "no bashrc created");
}

/// `bashrc off` removes exactly the lines of this home, each with a message; a line of another
/// home, a line that was changed, everything else and the mode stay.
#[test]
fn e2e_bashrc_off_removes_exactly_the_lines_of_this_home() {
    use std::os::unix::fs::PermissionsExt;
    let dir = initialized_home();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = bashrc_line(dir.path());
    let other = bashrc_line(Path::new(OTHER_HOME));
    let changed = line.replace("  # aumono-gateway", " # aumono-gateway");
    std::fs::write(
        &rc,
        format!("# mine\n{line}\n{other}\n{changed}\n{line}\nexport C=3"),
    )
    .expect("fixture: a bashrc");
    std::fs::set_permissions(&rc, std::fs::Permissions::from_mode(0o640)).expect("fixture: 0640");
    let removed = format!("line for claude removed from {}.\n", rc.display());
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        (0, String::new(), format!("{removed}{removed}"))
    );
    let (bytes, rights, ..) = file_state(&rc);
    assert_eq!(
        (
            String::from_utf8(bytes).expect("the bashrc is UTF-8"),
            rights
        ),
        (format!("# mine\n{other}\n{changed}\nexport C=3"), 0o640)
    );
}

/// Without a line of this home, `bashrc off` writes nothing, and without a `~/.bashrc` it creates
/// none.
#[test]
fn e2e_bashrc_off_writes_nothing_without_a_line_of_this_home() {
    let dir = initialized_home();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let none = (
        0,
        String::new(),
        format!("no line of this home in {}.\n", rc.display()),
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        none,
        "no bashrc"
    );
    assert!(!rc.exists(), "no bashrc created");
    std::fs::write(
        &rc,
        format!("# mine\n{}\n", bashrc_line(Path::new(OTHER_HOME))),
    )
    .expect("fixture: a bashrc");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        none,
        "a line of another home"
    );
    assert_eq!(file_state(&rc), before, "no write");
}

/// `bashrc show` names the programs with a line of this home, or `none`, and writes
/// nothing.
#[test]
fn e2e_bashrc_show_names_the_lines_of_this_home_and_writes_nothing() {
    let dir = initialized_home();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let none = (0, "bashrc lines: none\n".to_string(), String::new());
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "show"]),
        none,
        "no bashrc"
    );
    assert!(!rc.exists(), "show creates nothing");
    std::fs::write(&rc, format!("{}\n", bashrc_line(Path::new(OTHER_HOME))))
        .expect("fixture: a line of another home");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "show"]),
        none,
        "a line of another home"
    );
    std::fs::write(&rc, format!("# mine\n{}\n", bashrc_line(dir.path())))
        .expect("fixture: the line of this home");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "show"]),
        (0, "bashrc lines: claude\n".to_string(), String::new()),
        "the line of this home"
    );
    assert_eq!(file_state(&rc), before, "show writes nothing");
}

/// `bashrc off` and `bashrc show` need no home that is set up: they only use `~/.bashrc` and create
/// nothing in the home.
#[test]
fn e2e_bashrc_off_and_show_need_no_initialized_home() {
    let empty = crate::cli::test_helpers::private_tempdir();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, format!("# mine\n{}\n", bashrc_line(empty.path())))
        .expect("fixture: the line of this home");
    assert_eq!(
        run_rc(empty.path(), user.path(), &["bashrc", "show"]),
        (0, "bashrc lines: claude\n".to_string(), String::new()),
        "show"
    );
    assert_eq!(
        run_rc(empty.path(), user.path(), &["bashrc", "off"]),
        (
            0,
            String::new(),
            format!("line for claude removed from {}.\n", rc.display())
        ),
        "off"
    );
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# mine\n"
    );
    assert_eq!(
        std::fs::read_dir(empty.path()).expect("the home").count(),
        0,
        "nothing in the home"
    );
}

/// `bashrc on claude` does not change a `~/.bashrc` that is a symlink, has two names, is larger
/// than 1 MiB or is not a regular file: the message has the line for adding it by hand, and nothing
/// is changed.
#[test]
fn e2e_bashrc_does_not_change_a_bashrc_it_cannot_replace_safely() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let refused = |reason: &str| {
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: {reason} - nothing was changed\nhint:  add the line \
                 yourself: {}\n",
                rc.display(),
                bashrc_line(dir.path())
            ),
        )
    };
    let on = || run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]);

    let target = user.path().join("managed-bashrc");
    std::fs::write(&target, "# managed elsewhere\n").expect("fixture: the target");
    std::os::unix::fs::symlink(&target, &rc).expect("fixture: a symlink");
    assert_eq!(on(), refused("it is a symbolic link"), "a symlink");
    assert_eq!(
        std::fs::read(&target).expect("the target"),
        b"# managed elsewhere\n",
        "the target stays"
    );
    assert!(
        std::fs::symlink_metadata(&rc)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
    std::fs::remove_file(&rc).expect("fixture: the link away");

    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");
    let second = user.path().join("second-name");
    std::fs::hard_link(&rc, &second).expect("fixture: a second name");
    let before = file_state(&rc);
    assert_eq!(
        on(),
        refused("it has a second name (hard link)"),
        "two names"
    );
    assert_eq!(file_state(&rc), before, "two names: no write");
    std::fs::remove_file(&second).expect("fixture: the second name away");

    std::fs::write(&rc, vec![b'#'; 1024 * 1024 + 1]).expect("fixture: a large bashrc");
    let before = file_state(&rc);
    assert_eq!(
        on(),
        refused("it is larger than 1 MiB"),
        "larger than 1 MiB"
    );
    assert_eq!(file_state(&rc), before, "larger than 1 MiB: no write");
    std::fs::remove_file(&rc).expect("fixture: the large bashrc away");

    std::fs::create_dir(&rc).expect("fixture: a directory");
    assert_eq!(on(), refused("it is not a regular file"), "a directory");
    assert_eq!(
        std::fs::read_dir(&rc).expect("the directory").count(),
        0,
        "the directory stays empty"
    );
}

/// If `HOME` is not an absolute path without `..` (it is not set, empty, relative, or has a `..`),
/// the three commands refuse and write nothing.
#[test]
fn e2e_bashrc_refuses_without_an_absolute_home_variable() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let name = user
        .path()
        .file_name()
        .expect("fixture: the user home has a name");
    let dotted = user.path().join("..").join(name);
    let dotted = dotted.to_str().expect("fixture: the user home is UTF-8");
    let refused = (
        1,
        String::new(),
        "error: HOME must be an absolute path without '..' - cannot find ~/.bashrc\n".to_string(),
    );
    for args in [
        &["bashrc", "on", "claude"][..],
        &["bashrc", "off"],
        &["bashrc", "show"],
    ] {
        assert_eq!(
            run_in(dir.path(), args, &[]),
            refused,
            "{args:?} without HOME"
        );
        assert_eq!(
            run_in(dir.path(), args, &[("HOME", "")]),
            refused,
            "{args:?} with an empty HOME"
        );
        assert_eq!(
            run_in(dir.path(), args, &[("HOME", "relative/home")]),
            refused,
            "{args:?} with a relative HOME"
        );
        assert_eq!(
            run_in(dir.path(), args, &[("HOME", dotted)]),
            refused,
            "{args:?} with a HOME through .."
        );
    }
    assert!(!user.path().join(".bashrc").exists(), "nothing written");
}

/// A real bash reads the written line as the alias of the program: `alias claude` shows exactly the
/// call through the gateway with this home.
/// Fixture trap: what the start file of the system (`/etc/bash.bashrc`) prints comes first, on
/// Ubuntu a hint about `sudo`; the output of `alias` comes last.
#[test]
fn e2e_bash_reads_the_written_line_as_the_alias_of_the_program() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let (code, _, stderr) = run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]);
    assert_eq!(code, 0, "fixture: bashrc on: {stderr}");
    let output = crate::test_support::output_of(
        std::process::Command::new("bash")
            .args(["-i", "-c", "alias claude"])
            .env_clear()
            .env("HOME", user.path())
            .env("PATH", test_path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: bash"),
        "bash -i -c alias",
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let alias = format!(
        "alias claude='gateway --home {} run claude'\n",
        dir.path().display()
    );
    assert!(stdout.ends_with(&alias), "{stdout:?}");
}

/// Every other form of `bashrc` ends with the usage line and writes nothing.
#[test]
fn e2e_bashrc_forms_outside_the_grammar_end_with_the_usage_line() {
    let dir = initialized_home();
    let user = user_home();
    let usage = (1, String::new(), format!("{BASHRC_USAGE}\n"));
    for args in [
        &["bashrc"][..],
        &["bashrc", "on"],
        &["bashrc", "on", "vim"],
        &["bashrc", "on", "claude", "--now"],
        &["bashrc", "off", "claude"],
        &["bashrc", "show", "all"],
        &["bashrc", "list"],
    ] {
        assert_eq!(run_rc(dir.path(), user.path(), args), usage, "{args:?}");
    }
    assert!(!user.path().join(".bashrc").exists(), "nothing written");
}

/// A line of the gateway has exactly the form of `bashrc_line`, with an absolute home that it can
/// take literally; any variation of it is none, even with the mark at the end.
#[test]
fn gateway_line_recognizes_exactly_the_form_of_a_line() {
    use super::{gateway_line, AiProgram};
    let line = "alias claude='gateway --home /srv/gw/home run claude'  # aumono-gateway";
    assert_eq!(
        gateway_line(line.as_bytes()),
        Some((AiProgram::ClaudeCode, "/srv/gw/home"))
    );
    for other in [
        "",
        "alias claude='gateway --home /srv/gw/home run claude' # aumono-gateway",
        "alias claude='gateway --home /srv/gw/home run claude'",
        "alias claude='gateway --home /srv/gw/home run claude'  # aumono-gateway ",
        " alias claude='gateway --home /srv/gw/home run claude'  # aumono-gateway",
        "alias vim='gateway --home /srv/gw/home run vim'  # aumono-gateway",
        "alias claude='gateway --home /srv/gw/home run vim'  # aumono-gateway",
        "alias claude='gateway --home srv/gw/home run claude'  # aumono-gateway",
        "alias claude='gateway --home /srv/gw home run claude'  # aumono-gateway",
        "alias claude='gateway --home  run claude'  # aumono-gateway",
        "alias claude='gateway run claude'  # aumono-gateway",
        "# aumono-gateway",
    ] {
        assert_eq!(gateway_line(other.as_bytes()), None, "{other:?}");
    }
    assert_eq!(
        gateway_line(b"alias claude='gateway --home /\xff run claude'  # aumono-gateway"),
        None,
        "not UTF-8"
    );
}

/// A line takes a home literally only if it is not empty and has nothing but letters, digits and
/// `/ . _ -`.
#[test]
fn carries_literally_takes_letters_digits_and_four_signs_only() {
    use super::carries_literally;
    assert!(carries_literally("/home/u-1/.gate_way/Z9"));
    assert!(!carries_literally(""), "empty");
    for sign in [
        ' ', '\'', '"', '$', '`', '*', '?', '[', '~', '\\', ';', '&', '|', '\n', 'ä',
    ] {
        let home = format!("/home/a{sign}b");
        assert!(!carries_literally(&home), "{home:?}");
    }
}

/// `plan_on`: a line of another home for the program comes first; if the line of this home is
/// there, nothing is done; otherwise it is appended, behind a line end if the last line has none.
#[test]
fn plan_on_prefers_another_home_then_finds_or_appends_the_line() {
    use super::{plan_on, AiProgram, OnPlan};
    let program = AiProgram::ClaudeCode;
    let this = "alias claude='gateway --home /a run claude'  # aumono-gateway";
    let other = "alias claude='gateway --home /b run claude'  # aumono-gateway";
    let appended = |text: &str| OnPlan::Append(text.as_bytes().to_vec());
    assert_eq!(plan_on(b"", "/a", program), appended(&format!("{this}\n")));
    assert_eq!(
        plan_on(b"x=1\n", "/a", program),
        appended(&format!("x=1\n{this}\n"))
    );
    assert_eq!(
        plan_on(b"x=1", "/a", program),
        appended(&format!("x=1\n{this}\n"))
    );
    assert_eq!(
        plan_on(format!("{this}\n").as_bytes(), "/a", program),
        OnPlan::Present
    );
    assert_eq!(
        plan_on(format!("{other}\n").as_bytes(), "/a", program),
        OnPlan::OtherHome("/b".to_string())
    );
    assert_eq!(
        plan_on(format!("{this}\n{other}\n").as_bytes(), "/a", program),
        OnPlan::OtherHome("/b".to_string())
    );
}

/// `without_lines_of` takes out exactly the lines of the home, also if one is there twice or the
/// last one has no line end, and leaves every other byte.
#[test]
fn without_lines_of_removes_exactly_the_lines_of_the_home() {
    use super::{without_lines_of, AiProgram};
    let this = "alias claude='gateway --home /a run claude'  # aumono-gateway";
    let other = "alias claude='gateway --home /b run claude'  # aumono-gateway";
    let bytes = format!("# mine\n{this}\n{other}\n{this}");
    assert_eq!(
        without_lines_of(bytes.as_bytes(), "/a"),
        (
            format!("# mine\n{other}\n").into_bytes(),
            vec![AiProgram::ClaudeCode, AiProgram::ClaudeCode]
        )
    );
    assert_eq!(
        without_lines_of(b"# mine\n\xff\n", "/a"),
        (b"# mine\n\xff\n".to_vec(), Vec::new())
    );
}

/// `lines_text` names each program with a line of the home once, or `none`.
#[test]
fn lines_text_names_each_program_with_a_line_of_the_home_once() {
    use super::lines_text;
    let this = "alias claude='gateway --home /a run claude'  # aumono-gateway";
    assert_eq!(lines_text(b"# mine\n", "/a"), "none");
    assert_eq!(
        lines_text(format!("{this}\n{this}\n").as_bytes(), "/a"),
        "claude"
    );
    assert_eq!(lines_text(format!("{this}\n").as_bytes(), "/b"), "none");
}

/// `replaceable` refuses for each reason on its own: a symlink, a different owner (which a cell
/// with the real program cannot set up without root), a second name, gone or changed since it was
/// read; otherwise it returns the state with the mode.
#[test]
fn replaceable_refuses_each_reason_on_its_own() {
    use super::{replaceable, RcMeta, ReadState, Unchangeable};
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("rc");
    std::fs::write(&path, b"x").expect("fixture: a file");
    let base = RcMeta::of(&std::fs::symlink_metadata(&path).expect("fixture: the file"));
    let uid = base.owner;
    assert_eq!(
        replaceable(&base, Some(&base), uid),
        Ok(ReadState {
            stamp: base.stamp,
            mode: base.mode
        })
    );
    for (before, reason) in [
        (
            RcMeta {
                symlink: true,
                ..base
            },
            Unchangeable::Symlink,
        ),
        (
            RcMeta {
                owner: uid.wrapping_add(1),
                ..base
            },
            Unchangeable::OtherOwner,
        ),
        (RcMeta { links: 2, ..base }, Unchangeable::SecondName),
    ] {
        assert_eq!(
            replaceable(&before, Some(&before), uid),
            Err(reason),
            "{reason:?}"
        );
    }
    assert_eq!(
        replaceable(&base, None, uid),
        Err(Unchangeable::Changed),
        "gone after reading"
    );
    std::fs::write(&path, b"xy").expect("fixture: a change after reading");
    let after = RcMeta::of(&std::fs::symlink_metadata(&path).expect("fixture: the file"));
    assert_eq!(
        replaceable(&base, Some(&after), uid),
        Err(Unchangeable::Changed),
        "changed after reading"
    );
}

/// Each reason names itself in the message. The expected texts are literals here and do not come
/// from the program.
#[test]
fn each_reason_names_itself() {
    use super::Unchangeable;
    for (reason, text) in [
        (Unchangeable::Symlink, "it is a symbolic link"),
        (Unchangeable::NotRegular, "it is not a regular file"),
        (Unchangeable::OtherOwner, "it belongs to another account"),
        (Unchangeable::SecondName, "it has a second name (hard link)"),
        (Unchangeable::TooLarge, "it is larger than 1 MiB"),
        (Unchangeable::Changed, "it changed while it was read"),
        (Unchangeable::NotAnObject, "it is not a JSON object"),
        (Unchangeable::KeyTwice, "it holds a key twice"),
        (
            Unchangeable::ResultTooLarge,
            "the result would be larger than 1 MiB",
        ),
    ] {
        assert_eq!(reason.text(), text);
    }
}

/// If `~/.bashrc` changes after it was read, `write_user_file` does not replace it (`Changed`, the
/// content stays), and `report_write_fault` names the reason, what follows from it and the remedy.
/// Fixture trap: the change also changes the length, so the comparison does not depend on the
/// resolution of the time.
#[test]
fn a_bashrc_that_changed_since_reading_is_refused_as_changed() {
    use super::{replaceable, report_write_fault, write_user_file, RcMeta, WriteFault};
    use crate::report::Stream;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let rc = dir.path().join(".bashrc");
    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");
    let meta = RcMeta::of(&std::fs::symlink_metadata(&rc).expect("fixture: the bashrc"));
    let read = replaceable(&meta, Some(&meta), meta.owner).expect("fixture: the state read");
    std::fs::write(&rc, "# changed after reading\n").expect("fixture: a change after reading");

    let written = write_user_file(&rc, b"# mine\nline\n", Some(read));
    assert!(
        matches!(written, Err(WriteFault::Changed)),
        "a change after reading is refused as such"
    );
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# changed after reading\n"
    );

    let (code, lines) = crate::report::capture_direct(|| {
        report_write_fault(
            &rc,
            &WriteFault::Changed,
            "nothing was changed",
            "add it yourself",
        )
    });
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                (
                    Stream::Stderr,
                    format!(
                        "error: cannot change {}: it changed while it was read - nothing was \
                         changed",
                        rc.display()
                    )
                ),
                (Stream::Stderr, "hint:  add it yourself".to_string()),
            ]
        )
    );
}

/// The list knows only `claude`, spelled exactly like this.
#[test]
fn the_list_knows_claude_and_nothing_else() {
    use super::AiProgram;
    assert_eq!(
        AiProgram::from_command("claude"),
        Some(AiProgram::ClaudeCode)
    );
    for other in ["Claude", "claude ", "", "vim", "claude-code"] {
        assert_eq!(AiProgram::from_command(other), None, "{other:?}");
    }
}

/// `bashrc off` does not change a `~/.bashrc` that it cannot replace safely: for a symlink with the
/// line of this home, the hint is to remove that line by hand; for a file over 1 MiB it is to
/// remove the lines of this home.
#[test]
fn e2e_bashrc_off_does_not_change_a_bashrc_it_cannot_replace_safely() {
    let dir = initialized_home();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = bashrc_line(dir.path());
    let target = user.path().join("managed-bashrc");
    std::fs::write(&target, format!("{line}\n")).expect("fixture: the target");
    std::os::unix::fs::symlink(&target, &rc).expect("fixture: a symlink");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: it is a symbolic link - nothing was changed\nhint:  \
                 remove the line yourself: {line}\n",
                rc.display()
            )
        )
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        format!("{line}\n")
    );
    std::fs::remove_file(&rc).expect("fixture: the link away");

    std::fs::write(&rc, vec![b'#'; 1024 * 1024 + 1]).expect("fixture: a large bashrc");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: it is larger than 1 MiB - nothing was changed\nhint:  \
                 remove the lines of this home yourself\n",
                rc.display()
            )
        )
    );
    assert_eq!(file_state(&rc), before, "no write");
}

/// Each of the commands reports a file that cannot be read as such and changes nothing; `on` and
/// `off` also name what follows from it and the remedy. The cases are the mode 000, a dangling
/// symlink, a symlink into `/proc` (for `on`, not a regular file), a directory for `show`, and a
/// `HOME` without the right to search it.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything.
#[test]
fn e2e_bashrc_reports_a_bashrc_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let shown = rc.display().to_string();
    let denied = std::io::Error::from_raw_os_error(libc::EACCES);

    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");
    std::fs::set_permissions(&rc, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: no rights");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot read {shown}: open: {denied} (path: {shown}) - nothing was \
                 changed\nhint:  add the line yourself: {}\n",
                bashrc_line(dir.path())
            )
        ),
        "no rights: on"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot read {shown}: open: {denied} (path: {shown}) - nothing was \
                 changed\nhint:  remove the lines of this home yourself\n"
            )
        ),
        "no rights: off"
    );
    std::fs::remove_file(&rc).expect("fixture: the bashrc away");

    std::os::unix::fs::symlink(user.path().join("missing"), &rc)
        .expect("fixture: a dangling symlink");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "show"]),
        (
            1,
            String::new(),
            format!("error: cannot read {shown}: file not found\n")
        ),
        "a dangling symlink"
    );
    std::fs::remove_file(&rc).expect("fixture: the link away");

    std::os::unix::fs::symlink("/proc/self/status", &rc).expect("fixture: a symlink into /proc");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot change {shown}: it is not a regular file - nothing was \
                 changed\nhint:  add the line yourself: {}\n",
                bashrc_line(dir.path())
            )
        ),
        "a symlink into /proc"
    );
    std::fs::remove_file(&rc).expect("fixture: the link away");

    std::fs::create_dir(&rc).expect("fixture: a directory");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "show"]),
        (
            1,
            String::new(),
            format!("error: cannot read {shown}: it is not a regular file\n")
        ),
        "a directory"
    );
    std::fs::remove_dir(&rc).expect("fixture: the directory away");

    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o600))
        .expect("fixture: no search right");
    let unsearchable = run_rc(dir.path(), user.path(), &["bashrc", "show"]);
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");
    assert_eq!(
        unsearchable,
        (
            1,
            String::new(),
            format!("error: cannot read {shown}: {denied}\n")
        ),
        "HOME without a search right"
    );
}

/// If the account may not write in the directory of `~/.bashrc`, `bashrc on` and `bashrc off`
/// report the error of the replacing, what follows from it and the remedy; the file stays.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything.
#[test]
fn e2e_bashrc_on_and_off_report_a_bashrc_they_cannot_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = bashrc_line(dir.path());
    let refused = |fix: &str| {
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: {} - nothing was changed\nhint:  {fix}\n",
                rc.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            ),
        )
    };
    let without_write_right = |args: &[&str]| {
        std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o500))
            .expect("fixture: no write right");
        let result = run_rc(dir.path(), user.path(), args);
        std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o700))
            .expect("fixture: rights back");
        result
    };

    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");
    let before = file_state(&rc);
    assert_eq!(
        without_write_right(&["bashrc", "on", "claude"]),
        refused(&format!("add the line yourself: {line}")),
        "on"
    );
    assert_eq!(file_state(&rc), before, "on: no write");

    std::fs::write(&rc, format!("# mine\n{line}\n")).expect("fixture: the line of this home");
    let before = file_state(&rc);
    assert_eq!(
        without_write_right(&["bashrc", "off"]),
        refused(&format!("remove the line yourself: {line}")),
        "off"
    );
    assert_eq!(file_state(&rc), before, "off: no write");
}

/// If only syncing the directory of `~/.bashrc` fails (here for lack of the right to read it), the
/// file is written: `bashrc on` and `bashrc off` report exactly that, without a hint, and end with
/// exit 1.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything.
#[test]
fn e2e_bashrc_on_and_off_report_a_bashrc_written_without_a_synced_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = bashrc_line(dir.path());
    let unsynced = (
        1,
        String::new(),
        format!(
            "error: {} was written, but syncing its directory failed: {}\n",
            rc.display(),
            std::io::Error::from_raw_os_error(libc::EACCES)
        ),
    );
    let without_read_right = |args: &[&str]| {
        std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o300))
            .expect("fixture: no read right");
        let result = run_rc(dir.path(), user.path(), args);
        std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o700))
            .expect("fixture: rights back");
        result
    };
    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc");

    assert_eq!(
        without_read_right(&["bashrc", "on", "claude"]),
        unsynced,
        "on"
    );
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        format!("# mine\n{line}\n"),
        "on: the line is written"
    );
    assert_eq!(without_read_right(&["bashrc", "off"]), unsynced, "off");
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# mine\n",
        "off: the line is removed"
    );
}

/// `bashrc on` writes at most 1 MiB, which `bashrc off` can read again: a result of exactly 1 MiB
/// is written, and one above that is not; then the command names the reason and the line for adding
/// it by hand, and changes nothing.
#[test]
fn e2e_bashrc_on_keeps_the_bashrc_within_one_mib() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = format!("{}\n", bashrc_line(dir.path()));
    let mib = 1024 * 1024;
    let mut fits = vec![b'#'; mib - line.len() - 1];
    fits.push(b'\n');
    std::fs::write(&rc, &fits).expect("fixture: a bashrc one line below 1 MiB");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            0,
            String::new(),
            format!("line for claude added to {}.\n", rc.display())
        ),
        "a result of exactly 1 MiB"
    );
    let mut expected = fits;
    expected.extend_from_slice(line.as_bytes());
    assert_eq!(expected.len(), mib, "fixture: the result has exactly 1 MiB");
    assert_eq!(std::fs::read(&rc).expect("the bashrc"), expected);

    let mut over = vec![b'#'; mib - line.len()];
    over.push(b'\n');
    std::fs::write(&rc, &over).expect("fixture: a bashrc one byte longer");
    let before = file_state(&rc);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: the result would be larger than 1 MiB - nothing was \
                 changed\nhint:  add the line yourself: {}\n",
                rc.display(),
                bashrc_line(dir.path())
            )
        ),
        "a result of 1 MiB and one byte"
    );
    assert_eq!(file_state(&rc), before, "no write");
}

/// `bashrc off` still reads exactly 1 MiB and removes the line of this home; it refuses one byte
/// more (`e2e_bashrc_off_does_not_change_a_bashrc_it_cannot_replace_safely`).
#[test]
fn e2e_bashrc_off_takes_a_bashrc_of_exactly_one_mib() {
    let dir = initialized_home();
    let user = user_home();
    let rc = user.path().join(".bashrc");
    let line = format!("{}\n", bashrc_line(dir.path()));
    let mut mine = vec![b'#'; 1024 * 1024 - line.len() - 1];
    mine.push(b'\n');
    let mut full = mine.clone();
    full.extend_from_slice(line.as_bytes());
    assert_eq!(full.len(), 1024 * 1024, "fixture: exactly 1 MiB");
    std::fs::write(&rc, &full).expect("fixture: a bashrc of 1 MiB with the line");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["bashrc", "off"]),
        (
            0,
            String::new(),
            format!("line for claude removed from {}.\n", rc.display())
        )
    );
    assert_eq!(std::fs::read(&rc).expect("the bashrc"), mine);
}
