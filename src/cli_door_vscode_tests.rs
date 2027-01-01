//! `gateway vscode on|off|show`: the start file in the home and its entry in the settings of VS
//! Code; every other value keeps every byte, and the start file starts a program like
//! `gateway run`.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod vscode`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// The usage line of `vscode`.
const VSCODE_USAGE: &str = "usage: gateway vscode on|off|show";

/// The message of the forms of `vscode` without a usable `HOME`.
const VSCODE_HOME_REFUSED: &str =
    "error: HOME must be an absolute path without '..' - cannot find \
                                   ~/.config/Code/User/settings.json\n";

/// The directory `~/.config/Code/User` in the directory `user`.
fn vscode_dir(user: &Path) -> PathBuf {
    user.join(".config").join("Code").join("User")
}

/// `~/.config/Code/User/settings.json` in the directory `user`.
fn vscode_settings(user: &Path) -> PathBuf {
    vscode_dir(user).join("settings.json")
}

/// A directory of its own as the `HOME` of the cell, with `~/.config/Code/User`: the cells read and
/// write only its `settings.json` and never that of the developer.
fn user_home_with_vscode() -> tempfile::TempDir {
    let user = user_home();
    std::fs::create_dir_all(vscode_dir(user.path())).expect("fixture: ~/.config/Code/User");
    user
}

/// The start file in the home `home`.
fn start_file(home: &Path) -> PathBuf {
    home.join("process-wrapper")
}

/// The content of the start file that `vscode on` writes for the home `home` with the program of
/// the cells.
fn own_start_file(home: &Path) -> String {
    format!(
        "#!/bin/sh\nexec {} --home {} run \"$@\"\n",
        program_text(),
        home.display()
    )
}

/// The value that `vscode on` sets for the home `home`: the path of the start file as a JSON
/// string.
fn own_vscode_value(home: &Path) -> String {
    as_json_text(&start_file(home).display().to_string())
}

/// The `settings.json` of VS Code with only the process wrapper `value`, in the form for
/// writing.
fn vscode_written_alone(value: &str) -> String {
    format!("{{\n  \"claudeCode.claudeProcessWrapper\": {value}\n}}\n")
}

/// The kind, the mode and the content of the start file of the home `home`: `true` is a regular
/// file, and `None` means that there is nothing in its place.
/// Fixture trap: what is measured is the entry in the directory itself; a symlink counts as such,
/// but its content is that of its target.
fn start_file_state(home: &Path) -> Option<(bool, u32, String)> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(start_file(home)).ok()?;
    Some((
        meta.file_type().is_file(),
        meta.permissions().mode() & 0o7777,
        std::fs::read_to_string(start_file(home)).unwrap_or_default(),
    ))
}

/// The intact start file of the home `home`.
fn intact_start_file(home: &Path) -> Option<(bool, u32, String)> {
    Some((true, 0o700, own_start_file(home)))
}

/// The refusal of `vscode on` for the home `home` and the file `file` with the reason `reason`, and
/// with the process wrapper for adding it by hand.
fn vscode_on_refused(home: &Path, file: &Path, reason: &str) -> (i32, String, String) {
    (
        1,
        String::new(),
        format!(
            "error: cannot change {}: {reason} - this file was not changed\nhint:  set it \
             yourself: \"claudeCode.claudeProcessWrapper\": {}\n",
            file.display(),
            own_vscode_value(home)
        ),
    )
}

/// The refusal of `vscode off` for the file `file` with the reason `reason`.
fn vscode_off_refused(file: &Path, reason: &str) -> (i32, String, String) {
    (
        1,
        String::new(),
        format!(
            "error: cannot change {}: {reason} - this file was not changed\nhint:  remove the \
             process wrapper of this home yourself\n",
            file.display()
        ),
    )
}

/// Sets up a home with a stored proxy setting at the path `home`.
fn stored_setting_at(home: &Path) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(PASSPHRASE));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    e2e_confirm_policy(home, PASSPHRASE);
    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--keep", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: door on --keep: {stderr}");
}

/// `vscode on` creates the start file, a regular one with the mode 0700 whose content starts `run`
/// with this home, and sets its path in `~/.config/Code/User/settings.json`: the keys are sorted by
/// bytes, the top level is indented, and the file ends with a line end. Every other value keeps
/// every byte, also one that VS Code indented, a number outside f64, and a key that is twice in an
/// inner object; the mode and the owner stay.
#[test]
fn e2e_vscode_on_writes_the_start_file_and_sets_its_path_keeping_every_other_value() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = home_with_a_stored_setting();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    let mine = r#"{
    "editor.fontSize": 14,
    "zeta": [1, 2.50, 1e400],
    "[python]": {
        "editor.tabSize": 4,
        "editor.tabSize": 2
    },
    "q": "a\"b\\c",
    "über": true
}"#;
    std::fs::write(&file, mine).expect("fixture: a settings file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("fixture: 0644");
    let owner = std::fs::metadata(&file)
        .expect("fixture: the settings file")
        .uid();

    assert_eq!(
        run_rc(dir.path(), user.path(), &["vscode", "on"]),
        (0, String::new(), set_in(&file))
    );
    let expected = r#"{
  "[python]": {
        "editor.tabSize": 4,
        "editor.tabSize": 2
    },
  "claudeCode.claudeProcessWrapper": VALUE,
  "editor.fontSize": 14,
  "q": "a\"b\\c",
  "zeta": [1, 2.50, 1e400],
  "über": true
}
"#
    .replace("VALUE", &own_vscode_value(dir.path()));
    let meta = std::fs::symlink_metadata(&file).expect("the settings file");
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file reads"),
        expected,
        "sorted by bytes, every other value as it was"
    );
    assert_eq!(
        (meta.mode() & 0o7777, meta.uid()),
        (0o644, owner),
        "rights and owner stay"
    );
    assert_eq!(
        start_file_state(dir.path()),
        intact_start_file(dir.path()),
        "the start file: regular, 0700, exactly its content"
    );
}

/// Without a `settings.json`, `vscode on` creates it with only the process wrapper and the
/// mode 0600.
#[test]
fn e2e_vscode_on_creates_a_missing_settings_file_with_the_wrapper_alone() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    assert_eq!(
        run_rc(dir.path(), user.path(), &["vscode", "on"]),
        (0, String::new(), set_in(&file))
    );
    let (bytes, rights, ..) = file_state(&file);
    assert_eq!(
        (
            String::from_utf8(bytes).expect("the settings file is UTF-8"),
            rights
        ),
        (vscode_written_alone(&own_vscode_value(dir.path())), 0o600)
    );
    assert_eq!(start_file_state(dir.path()), intact_start_file(dir.path()));
}

/// The start file starts a program in the way the extension Claude Code calls it: without
/// `GATEWAY_HOME`, the program with an absolute path, its arguments behind it. The program gets the
/// stored proxy setting and the rest of the environment, its arguments unchanged, also those that a
/// shell would interpret, the working directory of the call, and the input unread; not a byte is on
/// stdout or stderr before its own output.
/// Fixture trap: each start has another side of its own at the socket, which confirms the door. The
/// shell of the start file sets `PWD` itself, and some shells also `SHLVL` and `_`, so the
/// comparison of the environment leaves them out. There is a file in the working directory, so a
/// pattern would match something.
#[test]
fn e2e_the_start_file_starts_a_program_through_the_gateway() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let (code, _, stderr) = run_rc(home, user.path(), &["vscode", "on"]);
    assert_eq!(code, 0, "fixture: vscode on: {stderr}");
    let settings: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vscode_settings(user.path())).expect("the settings file"),
    )
    .expect("the settings file is JSON");
    let wrapper = settings["claudeCode.claudeProcessWrapper"]
        .as_str()
        .expect("the wrapper is a text")
        .to_string();
    assert_eq!(
        wrapper,
        start_file(home).display().to_string(),
        "the start file of this home"
    );
    let url = stored_url(home);
    let user_text = user
        .path()
        .to_str()
        .expect("fixture: the user home is UTF-8");
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    std::fs::write(elsewhere.path().join("marker"), b"").expect("fixture: a file to match");
    let start = |program: &[&str], input: &[u8]| {
        let gateway = FakeGateway::at(home, Some(door_answer(home, Some(18080))));
        let mut child = std::process::Command::new(&wrapper)
            .args(program)
            .env_clear()
            .env("HOME", user_text)
            .env("PATH", test_path())
            .env("CALLER_MARK", "kept as it is")
            .current_dir(elsewhere.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: start the start file");
        {
            use std::io::Write;
            let mut stdin = child
                .stdin
                .take()
                .expect("fixture: the input of the start file");
            stdin.write_all(input).expect("fixture: write the input");
        }
        let output = crate::test_support::output_of(child, &format!("start file {program:?}"));
        assert_eq!(
            gateway.request().as_deref(),
            Some(DOOR_QUERY),
            "{program:?}: the start file asks the gateway once"
        );
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    let (code, stdout, stderr) = start(&["/usr/bin/env"], b"");
    assert_eq!((code, stderr.as_str()), (0, ""), "env");
    let mut seen: Vec<String> = stdout
        .lines()
        .filter(|line| {
            !["PWD=", "SHLVL=", "_="]
                .iter()
                .any(|own| line.starts_with(own))
        })
        .map(str::to_owned)
        .collect();
    seen.sort_unstable();
    let mut expected = vec![
        "BROWSER=true".to_string(),
        "CALLER_MARK=kept as it is".to_string(),
        "CLAUDE_CODE_PLUGIN_PREFER_HTTPS=1".to_string(),
        format!("HOME={user_text}"),
        format!("HTTPS_PROXY={url}"),
        format!("HTTP_PROXY={url}"),
        format!("FTP_PROXY={url}"),
        format!("ALL_PROXY={url}"),
        "NODE_USE_ENV_PROXY=1".to_string(),
        "NO_PROXY=127.0.0.1,localhost".to_string(),
        format!("PATH={}", test_path().to_string_lossy()),
        format!("https_proxy={url}"),
        format!("http_proxy={url}"),
        format!("ftp_proxy={url}"),
        format!("all_proxy={url}"),
        "no_proxy=127.0.0.1,localhost".to_string(),
    ];
    expected.sort_unstable();
    assert_eq!(
        seen, expected,
        "exactly this environment, without GATEWAY_HOME"
    );

    assert_eq!(
        start(
            &[
                "/usr/bin/printf",
                "%s|",
                "a",
                "b c",
                "$HOME",
                "`true`",
                "'",
                "*",
                "--home",
                ""
            ],
            b""
        ),
        (
            0,
            "a|b c|$HOME|`true`|'|*|--home||".to_string(),
            String::new()
        ),
        "the arguments unchanged, also what a shell would read"
    );
    let cwd = std::fs::canonicalize(elsewhere.path()).expect("fixture: the working directory");
    assert_eq!(
        start(&["/usr/bin/pwd"], b""),
        (0, format!("{}\n", cwd.display()), String::new()),
        "the working directory of the call"
    );
    assert_eq!(
        start(&["/usr/bin/cat"], b"kept\n"),
        (0, "kept\n".to_string(), String::new()),
        "the input unread"
    );
}

/// `vscode on` creates and changes nothing if the door is closed, the files do not load, the start
/// file cannot take a path literally, or VS Code is not set up for the account; each time it names
/// the reason.
/// Fixture trap: the program runs as a copy in a directory with a space, with `gateway` as argv[0]
/// as after the search through `PATH`; the home with a space is in a directory of its own.
#[test]
fn e2e_vscode_on_refuses_and_writes_nothing() {
    use std::os::unix::process::CommandExt;
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());

    let closed = initialized_home();
    assert_eq!(
        run_rc(closed.path(), user.path(), &["vscode", "on"]),
        (
            1,
            String::new(),
            "error: the door is off - 'gateway door on --port <N>' opens it\n".to_string()
        ),
        "a closed door"
    );
    assert_eq!(
        start_file_state(closed.path()),
        None,
        "a closed door: no start file"
    );

    let damaged = home_with_a_stored_setting();
    std::fs::write(damaged.path().join(crate::cli_util::POLICY_FILE), "{=")
        .expect("fixture: the rules damaged");
    let (code, stdout, stderr) = run_rc(damaged.path(), user.path(), &["vscode", "on"]);
    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{="));
    assert_eq!(
        start_file_state(damaged.path()),
        None,
        "damaged rules: no start file"
    );

    let dir = home_with_a_stored_setting();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let copy_dir = elsewhere.path().join("bin dir");
    std::fs::create_dir(&copy_dir).expect("fixture: a directory with a space");
    let copy = copy_dir.join("gateway");
    std::fs::copy(crate::cli::test_helpers::gateway_bin(), &copy)
        .expect("fixture: a copy of the program");
    let output = crate::test_support::output_of(
        std::process::Command::new(&copy)
            .arg0("gateway")
            .args(["vscode", "on"])
            .env_clear()
            .env("GATEWAY_HOME", dir.path())
            .env("HOME", user.path())
            .env("PATH", test_path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: run the copy"),
        "the copy: vscode on",
    );
    assert_eq!(
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned()
        ),
        (
            Some(1),
            String::new(),
            "error: the start file cannot carry the path of the gateway program (only A-Z a-z 0-9 \
             / . _ -); nothing was changed\n"
                .to_string()
        ),
        "a program path with a space"
    );
    assert_eq!(
        start_file_state(dir.path()),
        None,
        "a program path with a space: no start file"
    );

    let parent = crate::test_support::tempdir().expect("fixture: tempdir");
    let spaced = parent.path().join("my home");
    stored_setting_at(&spaced);
    assert_eq!(
        run_rc(&spaced, user.path(), &["vscode", "on"]),
        (
            1,
            String::new(),
            "error: the start file cannot carry this home path (only A-Z a-z 0-9 / . _ -); \
             nothing was changed\n"
                .to_string()
        ),
        "a home path with a space"
    );
    assert_eq!(
        start_file_state(&spaced),
        None,
        "a home path with a space: no start file"
    );
    assert!(!file.exists(), "no settings file written");

    let bare = user_home();
    let folder = vscode_dir(bare.path());
    assert_eq!(
        run_rc(dir.path(), bare.path(), &["vscode", "on"]),
        (
            1,
            String::new(),
            format!(
                "error: {} does not exist - VS Code is not set up for this account; nothing was \
                 changed\n",
                folder.display()
            )
        ),
        "VS Code not set up"
    );
    assert!(
        !bare.path().join(".config").exists(),
        "no ~/.config created"
    );
    assert_eq!(
        start_file_state(dir.path()),
        None,
        "VS Code not set up: no start file"
    );
}

/// If `HOME` is not an absolute path without `..` (it is not set, empty, relative, or has a `..`),
/// the three forms of `vscode` refuse and write nothing.
#[test]
fn e2e_vscode_refuses_without_an_absolute_home_variable() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_vscode();
    let name = user
        .path()
        .file_name()
        .expect("fixture: the user home has a name");
    let dotted = user.path().join("..").join(name);
    let dotted = dotted.to_str().expect("fixture: the user home is UTF-8");
    let refused = (1, String::new(), VSCODE_HOME_REFUSED.to_string());
    for args in [
        &["vscode", "on"][..],
        &["vscode", "off"],
        &["vscode", "show"],
    ] {
        assert_eq!(
            run_in(dir.path(), args, &[]),
            refused,
            "{args:?} without HOME"
        );
        for (case, value) in [
            ("an empty HOME", ""),
            ("a relative HOME", "relative/home"),
            ("a HOME through ..", dotted),
        ] {
            assert_eq!(
                run_in(dir.path(), args, &[("HOME", value)]),
                refused,
                "{args:?} with {case}"
            );
        }
    }
    assert!(!vscode_settings(user.path()).exists(), "nothing written");
    assert_eq!(start_file_state(dir.path()), None, "no start file");
}

/// If its own process wrapper is there already, `vscode on` does not write the settings; it
/// replaces a start file that has a different content or mode or is a symlink by the intact one. It
/// refuses every other value and names it, without white space and sanitized, also one with a
/// control character; the value stays, and the start file is ready then.
#[test]
fn e2e_vscode_on_at_a_value_already_there() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    let on = || run_rc(home, user.path(), &["vscode", "on"]);

    std::fs::write(&file, vscode_written_alone(&own_vscode_value(home)))
        .expect("fixture: the own value");
    assert_eq!(
        on(),
        (0, String::new(), already_set_in(&file)),
        "the own value"
    );
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "the own value: start file"
    );
    let settings = file_state(&file);
    let start = file_state(&start_file(home));
    assert_eq!(on(), (0, String::new(), already_set_in(&file)), "again");
    assert_eq!(
        file_state(&file),
        settings,
        "again: no write to the settings"
    );
    assert_eq!(
        file_state(&start_file(home)),
        start,
        "again: no write to the start file"
    );

    std::fs::write(start_file(home), "#!/bin/sh\nexec /bin/true\n")
        .expect("fixture: another content");
    assert_eq!(
        on(),
        (0, String::new(), already_set_in(&file)),
        "another content"
    );
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "another content: renewed"
    );
    std::fs::set_permissions(start_file(home), std::fs::Permissions::from_mode(0o600))
        .expect("fixture: 0600");
    assert_eq!(
        on(),
        (0, String::new(), already_set_in(&file)),
        "rights 0600"
    );
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "rights 0600: renewed"
    );
    let target = user.path().join("start-elsewhere");
    std::fs::write(&target, own_start_file(home)).expect("fixture: the target");
    std::fs::remove_file(start_file(home)).expect("fixture: the start file away");
    std::os::unix::fs::symlink(&target, start_file(home)).expect("fixture: a symlink");
    assert_eq!(on(), (0, String::new(), already_set_in(&file)), "a symlink");
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "a symlink: replaced"
    );
    assert_eq!(file_state(&file), settings, "the settings never written");

    let start_text = start_file(home).display().to_string();
    let override_mark = char::from_u32(0x202E).expect("fixture: the right-to-left override");
    for (case, value, shown) in [
        (
            "a text",
            r#""/usr/local/bin/corp-wrapper""#.to_string(),
            r#""/usr/local/bin/corp-wrapper""#.to_string(),
        ),
        (
            "the start file of another home",
            as_json_text(&format!("{OTHER_HOME}/process-wrapper")),
            as_json_text(&format!("{OTHER_HOME}/process-wrapper")),
        ),
        (
            "the own path with a slash at the end",
            as_json_text(&format!("{start_text}/")),
            as_json_text(&format!("{start_text}/")),
        ),
        (
            "the own path with a doubled slash",
            as_json_text(&start_text.replacen('/', "//", 1)),
            as_json_text(&start_text.replacen('/', "//", 1)),
        ),
        (
            "a relative path",
            r#""process-wrapper""#.to_string(),
            r#""process-wrapper""#.to_string(),
        ),
        (
            "a control character, escaped in JSON",
            as_json_text(&format!("/srv/ev{}[2Jil", '\x1b')),
            as_json_text(&format!("/srv/ev{}[2Jil", '\x1b')),
        ),
        (
            "a right-to-left override, raw in JSON",
            format!("\"/srv/ev{override_mark}il\""),
            "\"/srv/ev0xe20x800xaeil\"".to_string(),
        ),
        (
            "an indented list",
            "[\n    \"/usr/local/bin/corp-wrapper\"\n  ]".to_string(),
            r#"["/usr/local/bin/corp-wrapper"]"#.to_string(),
        ),
        ("null", "null".to_string(), "null".to_string()),
        ("a number", "1".to_string(), "1".to_string()),
        (
            "an object",
            r#"{"a":1}"#.to_string(),
            r#"{"a":1}"#.to_string(),
        ),
    ] {
        std::fs::write(
            &file,
            format!("{{\"claudeCode.claudeProcessWrapper\": {value}}}"),
        )
        .expect("fixture: another value");
        let before = file_state(&file);
        let (code, stdout, stderr) = on();
        assert_eq!(
            (code, stdout, stderr.clone()),
            (
                1,
                String::new(),
                format!(
                    "error: {} holds another process wrapper: {shown} - this file was not \
                     changed\n",
                    file.display()
                )
            ),
            "{case}"
        );
        assert!(
            !stderr.contains('\x1b') && !stderr.contains(override_mark),
            "{case}: no raw control character"
        );
        assert_eq!(file_state(&file), before, "{case}: no write");
        assert_eq!(
            start_file_state(home),
            intact_start_file(home),
            "{case}: start file ready"
        );
    }
}

/// `vscode on` and `vscode off` leave a `settings.json` that the gateway cannot change safely, and
/// name the reason and the remedy: a comment, a comma at the end, no object, a key twice, a
/// symlink, or more than 1 MiB. After `on` the start file is ready for adding the process wrapper
/// by hand; `off` leaves the start file.
#[test]
fn e2e_vscode_leaves_a_settings_file_it_cannot_change() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    let own = own_vscode_value(home);
    let large = format!("{{\"pad\": \"{}\"}}", "x".repeat(1024 * 1024));
    for (case, content, reason) in [
        (
            "a comment",
            format!("{{\n    // mine\n    \"claudeCode.claudeProcessWrapper\": {own}\n}}"),
            "it is not a JSON object",
        ),
        (
            "a comma at the end",
            format!("{{\"claudeCode.claudeProcessWrapper\": {own},}}"),
            "it is not a JSON object",
        ),
        ("no object", format!("[{own}]"), "it is not a JSON object"),
        (
            "a key twice",
            format!(
                "{{\"claudeCode.claudeProcessWrapper\": {own}, \"claudeCode.claudeProcessWrapper\": \
                 {own}}}"
            ),
            "it holds a key twice",
        ),
        ("more than 1 MiB", large.clone(), "it is larger than 1 MiB"),
    ] {
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(
            run_rc(home, user.path(), &["vscode", "on"]),
            vscode_on_refused(home, &file, reason),
            "on: {case}"
        );
        assert_eq!(file_state(&file), before, "on: {case}: no write");
        assert_eq!(start_file_state(home), intact_start_file(home), "on: {case}: start file ready");
        assert_eq!(
            run_rc(home, user.path(), &["vscode", "off"]),
            vscode_off_refused(&file, reason),
            "off: {case}"
        );
        assert_eq!(file_state(&file), before, "off: {case}: no write");
        assert_eq!(start_file_state(home), intact_start_file(home), "off: {case}: start file stays");
    }

    let target = user.path().join("managed-settings.json");
    std::fs::write(
        &target,
        format!("{{\"claudeCode.claudeProcessWrapper\": {own}}}"),
    )
    .expect("fixture: the target");
    std::fs::remove_file(&file).expect("fixture: the file away");
    std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");
    let before = file_state(&target);
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "off"]),
        vscode_off_refused(&file, "it is a symbolic link"),
        "off: a symlink"
    );
    assert_eq!(
        file_state(&target),
        before,
        "off: a symlink: the target unchanged"
    );
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "off: a symlink: start file stays"
    );
    std::fs::write(&target, "{}").expect("fixture: the target without the value");
    let before = file_state(&target);
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "on"]),
        vscode_on_refused(home, &file, "it is a symbolic link"),
        "on: a symlink"
    );
    assert_eq!(
        file_state(&target),
        before,
        "on: a symlink: the target unchanged"
    );
    assert!(
        std::fs::symlink_metadata(&file)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
}

/// In a `settings.json` that it cannot change, `vscode off` only looks for the path of the start
/// file as a JSON string. If the file does not name it (a longer path that begins or ends with it
/// does not count), it has no process wrapper of this home: `off` does not write it and removes the
/// start file. If the file names it, even only in a comment, `off` refuses, and the start file
/// stays.
#[test]
fn e2e_vscode_off_passes_a_settings_file_it_cannot_change_without_the_wrapper_of_this_home() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    let own = own_vscode_value(home);
    let start_text = start_file(home).display().to_string();
    let none = (0, String::new(), none_of_this_home_in(&file));
    let off = || run_rc(home, user.path(), &["vscode", "off"]);
    let wrapper_in_a_comment = |value: &str| {
        format!("{{\n    // mine\n    \"claudeCode.claudeProcessWrapper\": {value}\n}}")
    };
    for (case, content) in [
        (
            "a comment",
            "{\n    // mine\n    \"editor.fontSize\": 14\n}".to_string(),
        ),
        (
            "a comma at the end",
            "{\"editor.fontSize\": 14,}".to_string(),
        ),
        (
            "a key twice",
            "{\"editor.fontSize\": 14, \"editor.fontSize\": 15}".to_string(),
        ),
        (
            "another value beside a comment",
            wrapper_in_a_comment("\"/usr/local/bin/corp-wrapper\""),
        ),
        ("no object", "[]".to_string()),
        (
            "a longer path that begins with the own path",
            wrapper_in_a_comment(&as_json_text(&format!("{start_text}/x"))),
        ),
        (
            "a longer path that ends with the own path",
            wrapper_in_a_comment(&as_json_text(&format!("/x{start_text}"))),
        ),
    ] {
        std::fs::write(start_file(home), own_start_file(home)).expect("fixture: a start file");
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(off(), none, "{case}");
        assert_eq!(file_state(&file), before, "{case}: no write");
        assert_eq!(
            start_file_state(home),
            None,
            "{case}: the start file is gone"
        );
    }

    let target = user.path().join("managed-settings.json");
    std::fs::write(&target, "{\"editor.fontSize\": 14}").expect("fixture: the target");
    std::fs::remove_file(&file).expect("fixture: the file away");
    std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");
    std::fs::write(start_file(home), own_start_file(home)).expect("fixture: a start file");
    let before = file_state(&target);
    assert_eq!(off(), none, "a symlink");
    assert_eq!(
        file_state(&target),
        before,
        "a symlink: the target unchanged"
    );
    assert!(
        std::fs::symlink_metadata(&file)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "a symlink: the link stays"
    );
    assert_eq!(
        start_file_state(home),
        None,
        "a symlink: the start file is gone"
    );

    std::fs::remove_file(&file).expect("fixture: the link away");
    let mentioned = format!("{{\n    // was {own}\n    \"editor.fontSize\": 14\n}}");
    std::fs::write(&file, &mentioned).expect("fixture: the own path in a comment");
    std::fs::write(start_file(home), own_start_file(home)).expect("fixture: a start file");
    let before = file_state(&file);
    let start_before = start_file_state(home);
    assert_eq!(
        off(),
        vscode_off_refused(&file, "it is not a JSON object"),
        "the own path in a comment"
    );
    assert_eq!(
        file_state(&file),
        before,
        "the own path in a comment: no write"
    );
    assert_eq!(
        start_file_state(home),
        start_before,
        "the own path in a comment: the start file stays"
    );
}

/// `vscode off` removes the process wrapper of this home and then the start file. Every other value
/// keeps every byte, the keys are sorted and indented, and the mode stays; if no key is left, the
/// file has an empty object.
#[test]
fn e2e_vscode_off_removes_the_wrapper_of_this_home_then_the_start_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    std::fs::write(&file, r#"{"z":[1, 2.50],"a":{"b":1}}"#).expect("fixture: a settings file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).expect("fixture: 0640");
    let (code, _, stderr) = run_rc(home, user.path(), &["vscode", "on"]);
    assert_eq!(code, 0, "fixture: vscode on: {stderr}");
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "off"]),
        (0, String::new(), removed_from(&file))
    );
    let (bytes, rights, ..) = file_state(&file);
    assert_eq!(
        (
            String::from_utf8(bytes).expect("the settings file is UTF-8"),
            rights
        ),
        (
            "{\n  \"a\": {\"b\":1},\n  \"z\": [1, 2.50]\n}\n".to_string(),
            0o640
        )
    );
    assert_eq!(start_file_state(home), None, "the start file is gone");

    std::fs::write(&file, vscode_written_alone(&own_vscode_value(home)))
        .expect("fixture: the value alone");
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "off"]),
        (0, String::new(), removed_from(&file)),
        "the value alone, without a start file"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{}\n",
        "the value alone: an empty object"
    );
}

/// Without a process wrapper of this home, `vscode off` does not write the settings and creates
/// nothing: without `~/.config/Code/User`, without the file, without the key, and with any other
/// value. It removes the start file of this home.
#[test]
fn e2e_vscode_off_writes_no_settings_without_the_wrapper_of_this_home() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home();
    let file = vscode_settings(user.path());
    let none = (0, String::new(), none_of_this_home_in(&file));
    let off = || run_rc(home, user.path(), &["vscode", "off"]);
    assert_eq!(off(), none, "no ~/.config/Code/User");
    assert!(
        !user.path().join(".config").exists(),
        "no ~/.config created"
    );
    std::fs::create_dir_all(vscode_dir(user.path())).expect("fixture: ~/.config/Code/User");
    let (code, _, stderr) = run_rc(home, user.path(), &["vscode", "on"]);
    assert_eq!(code, 0, "fixture: vscode on: {stderr}");
    std::fs::remove_file(&file).expect("fixture: the settings file away");
    assert_eq!(off(), none, "no settings file");
    assert!(!file.exists(), "no settings file created");
    assert_eq!(
        start_file_state(home),
        None,
        "no settings file: the start file is gone"
    );
    let start_text = start_file(home).display().to_string();
    for (case, content) in [
        ("no key", r#"{"editor.fontSize":14}"#.to_string()),
        (
            "the start file of another home",
            format!(
                r#"{{"claudeCode.claudeProcessWrapper":{}}}"#,
                as_json_text(&format!("{OTHER_HOME}/process-wrapper"))
            ),
        ),
        (
            "the own path with a slash at the end",
            format!(
                r#"{{"claudeCode.claudeProcessWrapper":{}}}"#,
                as_json_text(&format!("{start_text}/"))
            ),
        ),
        (
            "another value",
            r#"{"claudeCode.claudeProcessWrapper":"/usr/local/bin/corp-wrapper"}"#.to_string(),
        ),
    ] {
        std::fs::write(start_file(home), own_start_file(home)).expect("fixture: a start file");
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(off(), none, "{case}");
        assert_eq!(file_state(&file), before, "{case}: no write");
        assert_eq!(
            start_file_state(home),
            None,
            "{case}: the start file is gone"
        );
    }
}

/// `vscode show` names the state and writes nothing: `vscode` for the process wrapper of this home
/// with an intact start file, `none` without the file or the key, `other` for every other state,
/// also for the own process wrapper with a start file that is missing, changed or a symlink, and
/// `no ~/.config/Code/User` without that directory. It reports a file that it cannot read.
#[test]
fn e2e_vscode_show_names_the_state_and_writes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home();
    let file = vscode_settings(user.path());
    let show = || run_rc(home, user.path(), &["vscode", "show"]);
    let said = |word: &str| (0, format!("process wrapper: {word}\n"), String::new());
    assert_eq!(show(), said("no ~/.config/Code/User"), "no folder");
    assert!(
        !user.path().join(".config").exists(),
        "show creates nothing"
    );
    std::fs::create_dir_all(vscode_dir(user.path())).expect("fixture: ~/.config/Code/User");
    assert_eq!(show(), said("none"), "no settings file");
    assert!(!file.exists(), "show creates nothing");
    let (code, _, stderr) = run_rc(home, user.path(), &["vscode", "on"]);
    assert_eq!(code, 0, "fixture: vscode on: {stderr}");
    let settings = file_state(&file);
    let start = file_state(&start_file(home));
    assert_eq!(show(), said("vscode"), "the own value");
    assert_eq!(file_state(&file), settings, "show writes no settings");
    assert_eq!(
        file_state(&start_file(home)),
        start,
        "show writes no start file"
    );

    std::fs::write(start_file(home), "#!/bin/sh\nexec /bin/true\n")
        .expect("fixture: another content");
    assert_eq!(show(), said("other"), "a start file with another content");
    std::fs::write(start_file(home), own_start_file(home)).expect("fixture: the content back");
    std::fs::set_permissions(start_file(home), std::fs::Permissions::from_mode(0o600))
        .expect("fixture: 0600");
    assert_eq!(show(), said("other"), "a start file with rights 0600");
    std::fs::remove_file(start_file(home)).expect("fixture: the start file away");
    assert_eq!(show(), said("other"), "no start file");
    let target = user.path().join("start-elsewhere");
    std::fs::write(&target, own_start_file(home)).expect("fixture: the target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: 0700");
    std::os::unix::fs::symlink(&target, start_file(home)).expect("fixture: a symlink");
    assert_eq!(show(), said("other"), "a start file as a symlink");
    std::fs::remove_file(start_file(home)).expect("fixture: the link away");
    let (code, _, stderr) = run_rc(home, user.path(), &["vscode", "on"]);
    assert_eq!(code, 0, "fixture: vscode on: {stderr}");
    assert_eq!(show(), said("vscode"), "renewed");

    let start_text = start_file(home).display().to_string();
    for (case, content, word) in [
        ("no key", r#"{"editor.fontSize":14}"#.to_string(), "none"),
        (
            "the own path with a slash at the end",
            format!(
                r#"{{"claudeCode.claudeProcessWrapper":{}}}"#,
                as_json_text(&format!("{start_text}/"))
            ),
            "other",
        ),
        (
            "another value",
            r#"{"claudeCode.claudeProcessWrapper":"/usr/local/bin/corp-wrapper"}"#.to_string(),
            "other",
        ),
    ] {
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(show(), said(word), "{case}");
        assert_eq!(file_state(&file), before, "{case}: show writes nothing");
    }
    std::fs::write(&file, "[]").expect("fixture: no object");
    assert_eq!(
        show(),
        (
            1,
            String::new(),
            format!(
                "error: cannot read {}: it is not a JSON object\n",
                file.display()
            )
        ),
        "no object"
    );
}

/// `vscode off` and `vscode show` need no home that is set up: they use
/// `~/.config/Code/User/settings.json` and create nothing in the home.
#[test]
fn e2e_vscode_off_and_show_need_no_initialized_home() {
    let empty = crate::cli::test_helpers::private_tempdir();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    std::fs::write(&file, vscode_written_alone(&own_vscode_value(empty.path())))
        .expect("fixture: the value of this home");
    assert_eq!(
        run_rc(empty.path(), user.path(), &["vscode", "show"]),
        (0, "process wrapper: other\n".to_string(), String::new()),
        "show: the value without its start file"
    );
    assert_eq!(
        run_rc(empty.path(), user.path(), &["vscode", "off"]),
        (0, String::new(), removed_from(&file)),
        "off"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{}\n"
    );
    assert_eq!(
        std::fs::read_dir(empty.path()).expect("the home").count(),
        0,
        "nothing in the home"
    );
}

/// Every other form of `vscode` ends with the usage line and writes nothing.
#[test]
fn e2e_vscode_forms_outside_the_grammar_end_with_the_usage_line() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_vscode();
    let usage = (1, String::new(), format!("{VSCODE_USAGE}\n"));
    for args in [
        &["vscode"][..],
        &["vscode", "on", "claude"],
        &["vscode", "on", "--confirm"],
        &["vscode", "off", "now"],
        &["vscode", "show", "all"],
        &["vscode", "list"],
    ] {
        assert_eq!(run_rc(dir.path(), user.path(), args), usage, "{args:?}");
    }
    assert!(!vscode_settings(user.path()).exists(), "nothing written");
    assert_eq!(start_file_state(dir.path()), None, "no start file");
}

/// The names of the entries in the directory `dir`, sorted.
fn names_in(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(dir)
        .expect("the directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort_unstable();
    names
}

/// If there is a directory in the place of the start file, `vscode on` reports that it cannot write
/// it and changes nothing, and no temp file is left; `vscode off` leaves the settings and reports
/// that it cannot remove it. The directory stays.
#[test]
fn e2e_vscode_on_and_off_report_a_start_file_they_cannot_write_or_remove() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    std::fs::create_dir(start_file(home)).expect("fixture: a directory at the start file");
    let before = names_in(home);
    let directory = std::io::Error::from_raw_os_error(libc::EISDIR);
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "on"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot change {}: {directory} - nothing was changed\nhint:  check it, then \
                 run 'gateway vscode on' again\n",
                start_file(home).display()
            )
        ),
        "on"
    );
    assert!(!file.exists(), "on: no settings file");
    assert_eq!(names_in(home), before, "on: no temporary file left");
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "off"]),
        (
            1,
            String::new(),
            format!(
                "{}error: cannot remove {}: {directory}\n",
                none_of_this_home_in(&file),
                start_file(home).display()
            )
        ),
        "off"
    );
    assert!(start_file(home).is_dir(), "off: the directory stays");
}

/// If the path of the program cannot be determined, `vscode on` and `vscode show` say so and write
/// nothing.
#[test]
fn vscode_on_and_show_name_a_failed_lookup_of_the_program() {
    use crate::report::Stream;
    let dir = home_with_a_stored_setting();
    let user = user_home_with_vscode();
    let user_home =
        crate::cli_util::UserHome::from_value(Some(user.path().as_os_str().to_os_string()));
    let failing: fn() -> std::io::Result<PathBuf> =
        || Err(std::io::Error::from_raw_os_error(libc::ENOENT));
    let reason = format!(
        "cannot determine the path of the gateway program: {}",
        std::io::Error::from_raw_os_error(libc::ENOENT)
    );
    assert_eq!(
        crate::report::capture_direct(|| super::cmd_vscode_on(dir.path(), &user_home, failing)),
        (
            1,
            vec![(
                Stream::Stderr,
                format!("error: {reason}; nothing was changed")
            )]
        ),
        "on"
    );
    assert_eq!(
        crate::report::capture_direct(|| super::cmd_vscode_show(dir.path(), &user_home, failing)),
        (1, vec![(Stream::Stderr, format!("error: {reason}"))]),
        "show"
    );
    assert!(!vscode_settings(user.path()).exists(), "nothing written");
    assert_eq!(start_file_state(dir.path()), None, "no start file");
}

/// If `settings.json` with the process wrapper would be larger than 1 MiB, `vscode on` does not
/// change it and says so. It still reads a file of exactly 1 MiB, and the start file is ready.
#[test]
fn e2e_vscode_on_keeps_the_settings_file_within_one_mib() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_vscode();
    let file = vscode_settings(user.path());
    let pad = "x".repeat(1024 * 1024 - r#"{"pad":""}"#.len());
    let exact = format!(r#"{{"pad":"{pad}"}}"#);
    assert_eq!(exact.len(), 1024 * 1024, "fixture: exactly 1 MiB");
    std::fs::write(&file, &exact).expect("fixture: a settings file of 1 MiB");
    let before = file_state(&file);
    assert_eq!(
        run_rc(home, user.path(), &["vscode", "on"]),
        vscode_on_refused(home, &file, "the result would be larger than 1 MiB")
    );
    assert_eq!(file_state(&file), before, "no write");
    assert_eq!(
        start_file_state(home),
        intact_start_file(home),
        "the start file ready"
    );
}
