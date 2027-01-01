//! `gateway wrapper on|off|show`: the process wrapper of this home in `~/.claude/settings.json`;
//! every other value keeps every byte, and the process wrapper starts a program like `gateway run`.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod wrapper`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// The usage line of `wrapper`.
const WRAPPER_USAGE: &str = "usage: gateway wrapper on claude|off|show";

/// The process wrapper for the program `program` and the home `home`, as Claude Code reads it: a
/// JSON string whose content is the list `["<program>","--home","<home>","run"]` without white
/// space.
/// Fixture trap: both have only characters that JSON does not escape, so the string is built
/// without escaping them.
fn starter(program: &str, home: &str) -> String {
    for text in [program, home] {
        assert!(
            text.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)),
            "fixture: {text} needs no escape in JSON"
        );
    }
    format!(r#""[\"{program}\",\"--home\",\"{home}\",\"run\"]""#)
}

/// The process wrapper that `wrapper on claude` writes for the home `home`.
fn own_starter(home: &Path) -> String {
    starter(
        &program_text(),
        home.to_str().expect("fixture: the home path is UTF-8"),
    )
}

/// `settings.json` with only the process wrapper `value`, in the form for writing.
fn written_alone(value: &str) -> String {
    format!("{{\n  \"processWrapper\": {value}\n}}\n")
}

/// The refusal of `wrapper on` for the home `home` and the file `file` with the reason `reason`,
/// and with the process wrapper for adding it by hand.
fn on_refused(home: &Path, file: &Path, reason: &str) -> (i32, String, String) {
    (
        1,
        String::new(),
        format!(
            "error: cannot change {}: {reason} - nothing was changed\nhint:  set it yourself: \
             \"processWrapper\": {}\n",
            file.display(),
            own_starter(home)
        ),
    )
}

/// The refusal of `wrapper off` for the file `file` with the reason `reason`.
fn off_refused(file: &Path, reason: &str) -> (i32, String, String) {
    (
        1,
        String::new(),
        format!(
            "error: cannot change {}: {reason} - nothing was changed\nhint:  remove the process \
             wrapper of this home yourself\n",
            file.display()
        ),
    )
}

/// `wrapper on claude` sets the process wrapper of this home in `~/.claude/settings.json`: the keys
/// are sorted by bytes, the top level is indented, and the file ends with a line end. Every other
/// value keeps every byte, also a number outside f64, one with a zero at its end, and a key that is
/// twice in an inner object; the mode and the owner stay.
#[test]
fn e2e_wrapper_on_sets_the_starter_and_keeps_every_other_value() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let mine = r#"{
  "zeta": [1, 2.50, 1e400],
  "env": {
    "A": "1",
    "A": "2"
  },
  "q": "a\"b\\c",
  "Model": "opus",
  "über": true
}"#;
    std::fs::write(&file, mine).expect("fixture: a settings file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("fixture: 0644");
    let owner = std::fs::metadata(&file)
        .expect("fixture: the settings file")
        .uid();

    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (0, String::new(), set_in(&file))
    );
    let expected = r#"{
  "Model": "opus",
  "env": {
    "A": "1",
    "A": "2"
  },
  "processWrapper": STARTER,
  "q": "a\"b\\c",
  "zeta": [1, 2.50, 1e400],
  "über": true
}
"#
    .replace("STARTER", &own_starter(dir.path()));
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
}

/// Without a `settings.json`, `wrapper on claude` creates it with only the process wrapper and the
/// mode 0600.
#[test]
fn e2e_wrapper_on_creates_a_missing_settings_file_with_the_starter_alone() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (0, String::new(), set_in(&file))
    );
    let (bytes, rights, ..) = file_state(&file);
    assert_eq!(
        (
            String::from_utf8(bytes).expect("the settings file is UTF-8"),
            rights
        ),
        (written_alone(&own_starter(dir.path())), 0o600)
    );
}

/// Without `~/.claude`, Claude Code is not set up for the account: `wrapper on claude` says so and
/// creates nothing.
#[test]
fn e2e_wrapper_on_refuses_without_claude_code_set_up() {
    let dir = home_with_a_stored_setting();
    let user = user_home();
    let claude = claude_dir(user.path());
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: {} does not exist - Claude Code is not set up for this account; nothing \
                 was changed\n",
                claude.display()
            )
        )
    );
    assert!(!claude.exists(), "no ~/.claude created");
}

/// If `HOME` is not an absolute path without `..` (it is not set, empty, relative, or has a `..`),
/// the three forms of `wrapper` refuse and write nothing.
#[test]
fn e2e_wrapper_refuses_without_an_absolute_home_variable() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let name = user
        .path()
        .file_name()
        .expect("fixture: the user home has a name");
    let dotted = user.path().join("..").join(name);
    let dotted = dotted.to_str().expect("fixture: the user home is UTF-8");
    let refused = (
        1,
        String::new(),
        "error: HOME must be an absolute path without '..' - cannot find \
         ~/.claude/settings.json\n"
            .to_string(),
    );
    for args in [
        &["wrapper", "on", "claude"][..],
        &["wrapper", "off"],
        &["wrapper", "show"],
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
    assert!(!settings_file(user.path()).exists(), "nothing written");
}

/// `wrapper on` checks the door strictly: if the policy file does not load, no process wrapper is
/// written.
#[test]
fn e2e_wrapper_on_refuses_when_the_files_do_not_load() {
    let dir = home_with_a_stored_setting();
    std::fs::write(dir.path().join(crate::cli_util::POLICY_FILE), "{=")
        .expect("fixture: the rules damaged");
    let user = user_home_with_claude();

    let (code, stdout, stderr) = run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]);

    assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
    assert_eq!(stderr, unloadable_policy("{="));
    assert!(
        !settings_file(user.path()).exists(),
        "no starter was written"
    );
}

/// JSON cannot name a program exactly if its path is not UTF-8: `wrapper on claude` refuses it and
/// writes nothing.
/// Fixture trap: the program runs as a copy in a directory whose name is not UTF-8, with `gateway`
/// as argv[0] as after the search through `PATH`; an argv[0] that is not UTF-8 would already end
/// the process at its beginning.
#[test]
fn e2e_wrapper_on_refuses_a_program_path_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let copy_dir = elsewhere
        .path()
        .join(std::ffi::OsStr::from_bytes(b"bin-\xff"));
    std::fs::create_dir(&copy_dir).expect("fixture: a directory whose name is not UTF-8");
    let copy = copy_dir.join("gateway");
    std::fs::copy(crate::cli::test_helpers::gateway_bin(), &copy)
        .expect("fixture: a copy of the program");
    let output = crate::test_support::output_of(
        std::process::Command::new(&copy)
            .arg0("gateway")
            .args(["wrapper", "on", "claude"])
            .env_clear()
            .env("GATEWAY_HOME", dir.path())
            .env("HOME", user.path())
            .env("PATH", test_path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: run the copy"),
        "the copy: wrapper on claude",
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
            "error: the path of the gateway program is not UTF-8 - JSON cannot carry it; nothing \
             was changed\n"
                .to_string()
        )
    );
    assert!(!file.exists(), "nothing written");
}

/// If `settings.json` already has a process wrapper, `wrapper on claude` writes only when it is one
/// for this home with a different path of the program: the path is replaced. It does not write when
/// its own is there. It refuses that of another home and every other value, and names it sanitized,
/// also one with a control character, and an indented one without white space; the value stays.
#[test]
fn e2e_wrapper_on_at_a_starter_already_there() {
    let dir = home_with_a_stored_setting();
    let home = dir
        .path()
        .to_str()
        .expect("fixture: the home path is UTF-8");
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let on = || run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]);

    std::fs::write(&file, written_alone(&own_starter(dir.path())))
        .expect("fixture: the own starter");
    let before = file_state(&file);
    assert_eq!(
        on(),
        (0, String::new(), already_set_in(&file)),
        "the own starter"
    );
    assert_eq!(file_state(&file), before, "the own starter: no write");

    std::fs::write(
        &file,
        format!(
            r#"{{"processWrapper":{},"keep":1}}"#,
            starter("/opt/old/gateway", home)
        ),
    )
    .expect("fixture: the starter of this home at another path");
    assert_eq!(on(), (0, String::new(), set_in(&file)), "another path");
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        format!(
            "{{\n  \"keep\": 1,\n  \"processWrapper\": {}\n}}\n",
            own_starter(dir.path())
        ),
        "another path: the path is replaced"
    );

    for (case, other, shown) in [
        (
            "another home",
            OTHER_HOME.to_string(),
            OTHER_HOME.to_string(),
        ),
        (
            "another home with a control character",
            format!("/srv/ev{}[2Jil", '\x1b'),
            "/srv/ev0x1b[2Jil".to_string(),
        ),
    ] {
        let list = serde_json::to_string(&["/opt/gw/gateway", "--home", other.as_str(), "run"])
            .expect("fixture: four texts serialize");
        std::fs::write(
            &file,
            format!(r#"{{"processWrapper":{}}}"#, as_json_text(&list)),
        )
        .expect("fixture: the starter of another home");
        let before = file_state(&file);
        let (code, stdout, stderr) = on();
        assert_eq!(
            (code, stdout, stderr.clone()),
            (
                1,
                String::new(),
                format!(
                    "error: {} holds the process wrapper of {shown} - 'gateway --home {shown} \
                     wrapper off' removes it\n",
                    file.display()
                )
            ),
            "{case}"
        );
        assert!(!stderr.contains('\x1b'), "{case}: no raw control character");
        assert_eq!(file_state(&file), before, "{case}: no write");
    }

    let program = program_text();
    let others = [
        ("a text", r#""/usr/local/bin/corp-launcher""#.to_string()),
        (
            "the words of this starter",
            format!(r#""{program} --home {home} run""#),
        ),
        (
            "the list of this starter",
            format!(r#"["{program}","--home","{home}","run"]"#),
        ),
        ("a text that is no JSON after [", as_json_text("[not json")),
        (
            "a list of one",
            as_json_text(r#"["/usr/local/bin/corp-launcher"]"#),
        ),
        (
            "five texts",
            as_json_text(&format!(
                r#"["{program}","--home","{home}","run","claude"]"#
            )),
        ),
        (
            "another flag",
            as_json_text(&format!(r#"["{program}","--HOME","{home}","run"]"#)),
        ),
        (
            "a relative program",
            as_json_text(&format!(r#"["gateway","--home","{home}","run"]"#)),
        ),
        (
            "a relative home",
            as_json_text(&format!(r#"["{program}","--home","gw","run"]"#)),
        ),
        (
            "a home through ..",
            as_json_text(&format!(r#"["{program}","--home","/srv/../gw","run"]"#)),
        ),
        (
            "another command",
            as_json_text(&format!(r#"["{program}","--home","{home}","start"]"#)),
        ),
        (
            "a number",
            as_json_text(&format!(r#"["{program}","--home","{home}",1]"#)),
        ),
        ("null", "null".to_string()),
        ("an object", r#"{"a":1}"#.to_string()),
    ];
    for (case, value) in others {
        std::fs::write(&file, format!(r#"{{"processWrapper":{value}}}"#))
            .expect("fixture: another value");
        let before = file_state(&file);
        assert_eq!(
            on(),
            (
                1,
                String::new(),
                format!(
                    "error: {} holds another process wrapper: {value} - nothing was changed\n",
                    file.display()
                )
            ),
            "{case}"
        );
        assert_eq!(file_state(&file), before, "{case}: no write");
    }

    std::fs::write(
        &file,
        "{\"processWrapper\": [\n    \"/usr/local/bin/corp-launcher\"\n  ]}",
    )
    .expect("fixture: an indented list");
    assert_eq!(
        on(),
        (
            1,
            String::new(),
            format!(
                "error: {} holds another process wrapper: [\"/usr/local/bin/corp-launcher\"] - \
                 nothing was changed\n",
                file.display()
            )
        ),
        "an indented list is named dense"
    );
}

/// The list `["<program>","--home","<home>","run"]` itself is no process wrapper of the gateway,
/// since Claude Code reads `processWrapper` only as a string. `show` calls it `other`, `on` refuses
/// it, and `off` leaves it; the file stays.
#[test]
fn e2e_wrapper_treats_the_list_form_as_another_value() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let list: String = serde_json::from_str(&own_starter(dir.path()))
        .expect("fixture: the own starter is one JSON text");
    std::fs::write(&file, written_alone(&list)).expect("fixture: the list form");
    let before = file_state(&file);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "show"]),
        (0, "process wrapper: other\n".to_string(), String::new()),
        "show"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: {} holds another process wrapper: {list} - nothing was changed\n",
                file.display()
            )
        ),
        "on"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
        (0, String::new(), none_of_this_home_in(&file)),
        "off"
    );
    assert_eq!(file_state(&file), before, "no write");
}

/// The three forms of `wrapper` do not change what is not a JSON object with different keys at the
/// top level: `on` and `off` name the reason and the remedy, `show` names the reason; the file
/// stays.
#[test]
fn e2e_wrapper_leaves_content_that_is_not_a_json_object_with_distinct_keys() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let not_an_object = "it is not a JSON object";
    let twice = "it holds a key twice";
    let own = own_starter(dir.path());
    let cases: [(&str, Vec<u8>, &str); 12] = [
        ("a list", b"[]".to_vec(), not_an_object),
        ("a text", br#""text""#.to_vec(), not_an_object),
        ("a number", b"7".to_vec(), not_an_object),
        ("null", b"null".to_vec(), not_an_object),
        ("broken", b"{".to_vec(), not_an_object),
        ("empty", Vec::new(), not_an_object),
        ("blank", b" \n".to_vec(), not_an_object),
        ("a second value behind", b"{} {}".to_vec(), not_an_object),
        (
            "a byte order mark",
            b"\xef\xbb\xbf{}".to_vec(),
            not_an_object,
        ),
        ("not UTF-8", b"{\"a\":\"\xff\"}".to_vec(), not_an_object),
        ("a key twice", br#"{"a":1,"a":2}"#.to_vec(), twice),
        (
            "the starter twice",
            format!(r#"{{"processWrapper":{own},"processWrapper":{own}}}"#).into_bytes(),
            twice,
        ),
    ];
    for (case, bytes, reason) in cases {
        std::fs::write(&file, &bytes).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(
            run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
            on_refused(dir.path(), &file, reason),
            "on: {case}"
        );
        assert_eq!(
            run_rc(dir.path(), user.path(), &["wrapper", "off"]),
            off_refused(&file, reason),
            "off: {case}"
        );
        assert_eq!(
            run_rc(dir.path(), user.path(), &["wrapper", "show"]),
            (
                1,
                String::new(),
                format!("error: cannot read {}: {reason}\n", file.display())
            ),
            "show: {case}"
        );
        assert_eq!(file_state(&file), before, "{case}: no write");
    }
}

/// `wrapper on claude` does not change a `settings.json` that is a symlink, has two names, is
/// larger than 1 MiB or is not a regular file; `wrapper off` changes no symlink with the process
/// wrapper of this home and no file over 1 MiB. Both name the reason and the remedy, and nothing is
/// changed; `wrapper show` names what it does not read.
#[test]
fn e2e_wrapper_does_not_change_a_settings_file_it_cannot_replace_safely() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let on = || run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]);
    let off = || run_rc(dir.path(), user.path(), &["wrapper", "off"]);
    let show = || run_rc(dir.path(), user.path(), &["wrapper", "show"]);
    let symlink = "it is a symbolic link";

    let target = user.path().join("managed-settings.json");
    std::fs::write(&target, "{}\n").expect("fixture: the target");
    std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");
    assert_eq!(
        on(),
        on_refused(dir.path(), &file, symlink),
        "a symlink: on"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        "{}\n",
        "a symlink: the target stays"
    );
    let mine = written_alone(&own_starter(dir.path()));
    std::fs::write(&target, &mine).expect("fixture: the starter in the target");
    assert_eq!(off(), off_refused(&file, symlink), "a symlink: off");
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        mine,
        "a symlink: the target keeps the starter"
    );
    assert!(
        std::fs::symlink_metadata(&file)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
    std::fs::remove_file(&file).expect("fixture: the link away");

    std::fs::write(&file, "{}\n").expect("fixture: a settings file");
    let second = claude_dir(user.path()).join("second-name");
    std::fs::hard_link(&file, &second).expect("fixture: a second name");
    let before = file_state(&file);
    assert_eq!(
        on(),
        on_refused(dir.path(), &file, "it has a second name (hard link)"),
        "two names"
    );
    assert_eq!(file_state(&file), before, "two names: no write");
    std::fs::remove_file(&second).expect("fixture: the second name away");

    let mut large = format!(r#"{{"processWrapper":{},"pad":""#, own_starter(dir.path()));
    large.push_str(&"x".repeat(1024 * 1024 + 1 - large.len() - 2));
    large.push_str("\"}");
    assert_eq!(large.len(), 1024 * 1024 + 1, "fixture: 1 MiB and one byte");
    std::fs::write(&file, &large).expect("fixture: a large settings file");
    let before = file_state(&file);
    let larger = "it is larger than 1 MiB";
    assert_eq!(on(), on_refused(dir.path(), &file, larger), "larger: on");
    assert_eq!(off(), off_refused(&file, larger), "larger: off");
    assert_eq!(
        show(),
        (
            1,
            String::new(),
            format!("error: cannot read {}: {larger}\n", file.display())
        ),
        "larger: show"
    );
    assert_eq!(file_state(&file), before, "larger: no write");
    std::fs::remove_file(&file).expect("fixture: the large file away");

    std::fs::create_dir(&file).expect("fixture: a directory");
    let not_regular = "it is not a regular file";
    assert_eq!(
        on(),
        on_refused(dir.path(), &file, not_regular),
        "a directory: on"
    );
    assert_eq!(
        show(),
        (
            1,
            String::new(),
            format!("error: cannot read {}: {not_regular}\n", file.display())
        ),
        "a directory: show"
    );
    assert_eq!(
        std::fs::read_dir(&file).expect("the directory").count(),
        0,
        "the directory stays empty"
    );
}

/// `wrapper on` and `wrapper off` write at most 1 MiB, which the three forms can read again: a
/// result of exactly 1 MiB is written and can be read, and one above that is not written; then they
/// name the reason and the remedy and change nothing.
/// Fixture trap: the length of the result follows from the form for writing; a file with many keys
/// and no white space grows when it is indented.
#[test]
fn e2e_wrapper_keeps_the_settings_file_within_one_mib() {
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let mib = 1024 * 1024;
    let own = own_starter(dir.path());
    let written = |pad: usize| {
        format!(
            "{{\n  \"pad\": \"{}\",\n  \"processWrapper\": {own}\n}}\n",
            "x".repeat(pad)
        )
    };
    let pad = mib - written(0).len();
    std::fs::write(&file, format!(r#"{{"pad":"{}"}}"#, "x".repeat(pad))).expect("fixture: a pad");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (0, String::new(), set_in(&file)),
        "on: a result of exactly 1 MiB"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        written(pad)
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "show"]),
        (0, "process wrapper: claude\n".to_string(), String::new()),
        "show reads the result of exactly 1 MiB"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
        (0, String::new(), removed_from(&file)),
        "off reads the result of exactly 1 MiB"
    );

    std::fs::write(&file, format!(r#"{{"pad":"{}"}}"#, "x".repeat(pad + 1)))
        .expect("fixture: one byte more");
    let before = file_state(&file);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        on_refused(dir.path(), &file, "the result would be larger than 1 MiB"),
        "on: a result of 1 MiB and one byte"
    );
    assert_eq!(file_state(&file), before, "on: no write");

    let mut dense = String::from("{");
    for n in 0..80_000 {
        dense.push_str(&format!(r#""k{n:06}":0,"#));
    }
    dense.push_str(&format!(r#""processWrapper":{own}}}"#));
    assert!(dense.len() < mib, "fixture: the dense file reads");
    std::fs::write(&file, &dense).expect("fixture: a dense file");
    let before = file_state(&file);
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
        off_refused(&file, "the result would be larger than 1 MiB"),
        "off: an indented result above 1 MiB"
    );
    assert_eq!(file_state(&file), before, "off: no write");
}

/// `wrapper off` removes the process wrapper of this home, whatever the path of its program is.
/// Every other value keeps every byte, the keys are sorted and indented, and the mode stays; if no
/// key is left, the file has an empty object.
#[test]
fn e2e_wrapper_off_removes_the_starter_of_this_home() {
    use std::os::unix::fs::PermissionsExt;
    let dir = initialized_home();
    let home = dir
        .path()
        .to_str()
        .expect("fixture: the home path is UTF-8");
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    std::fs::write(
        &file,
        format!(
            r#"{{"z":[1, 2.50],"processWrapper":{},"a":{{"b":1}}}}"#,
            starter("/opt/old/gateway", home)
        ),
    )
    .expect("fixture: a settings file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).expect("fixture: 0640");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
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

    std::fs::write(&file, written_alone(&own_starter(dir.path())))
        .expect("fixture: the starter alone");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
        (0, String::new(), removed_from(&file)),
        "the starter alone"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{}\n",
        "the starter alone: an empty object"
    );
}

/// Without a process wrapper of this home, `wrapper off` writes and creates nothing: without
/// `~/.claude`, without the file, without the key, with the process wrapper of another home, and
/// with any other value.
#[test]
fn e2e_wrapper_off_writes_nothing_without_the_starter_of_this_home() {
    let dir = initialized_home();
    let user = user_home();
    let file = settings_file(user.path());
    let none = (0, String::new(), none_of_this_home_in(&file));
    let off = || run_rc(dir.path(), user.path(), &["wrapper", "off"]);
    assert_eq!(off(), none, "no ~/.claude");
    assert!(!claude_dir(user.path()).exists(), "no ~/.claude created");
    std::fs::create_dir(claude_dir(user.path())).expect("fixture: ~/.claude");
    assert_eq!(off(), none, "no settings file");
    assert!(!file.exists(), "no settings file created");
    for (case, content) in [
        ("no key", r#"{"model":"opus"}"#.to_string()),
        (
            "another home",
            format!(
                r#"{{"processWrapper":{}}}"#,
                starter("/opt/gw/gateway", OTHER_HOME)
            ),
        ),
        (
            "another value",
            r#"{"processWrapper":"/usr/local/bin/corp-launcher"}"#.to_string(),
        ),
    ] {
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(off(), none, "{case}");
        assert_eq!(file_state(&file), before, "{case}: no write");
    }
}

/// `wrapper show` names the state and writes nothing: `claude` for the process wrapper of this home
/// with this program, `none` without the file or the key, `other` for every other value, also for
/// this home with a different path of the program, and `no ~/.claude` without that directory.
#[test]
fn e2e_wrapper_show_names_the_state_and_writes_nothing() {
    let dir = initialized_home();
    let home = dir
        .path()
        .to_str()
        .expect("fixture: the home path is UTF-8");
    let user = user_home();
    let file = settings_file(user.path());
    let show = || run_rc(dir.path(), user.path(), &["wrapper", "show"]);
    let said = |word: &str| (0, format!("process wrapper: {word}\n"), String::new());
    assert_eq!(show(), said("no ~/.claude"), "no ~/.claude");
    assert!(!claude_dir(user.path()).exists(), "show creates nothing");
    std::fs::create_dir(claude_dir(user.path())).expect("fixture: ~/.claude");
    assert_eq!(show(), said("none"), "no settings file");
    assert!(!file.exists(), "show creates nothing");
    for (case, value, word) in [
        ("no key", None, "none"),
        ("the own starter", Some(own_starter(dir.path())), "claude"),
        (
            "this home at another path",
            Some(starter("/opt/old/gateway", home)),
            "other",
        ),
        (
            "another home",
            Some(starter(&program_text(), OTHER_HOME)),
            "other",
        ),
        (
            "another value",
            Some(r#"["/usr/local/bin/corp-launcher"]"#.to_string()),
            "other",
        ),
    ] {
        let content = value.map_or_else(
            || r#"{"model":"opus"}"#.to_string(),
            |value| format!(r#"{{"model":"opus","processWrapper":{value}}}"#),
        );
        std::fs::write(&file, &content).expect("fixture: the content");
        let before = file_state(&file);
        assert_eq!(show(), said(word), "{case}");
        assert_eq!(file_state(&file), before, "{case}: show writes nothing");
    }
}

/// `wrapper off` and `wrapper show` need no home that is set up: they use `~/.claude/settings.json`
/// and create nothing in the home.
#[test]
fn e2e_wrapper_off_and_show_need_no_initialized_home() {
    let empty = crate::cli::test_helpers::private_tempdir();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    std::fs::write(&file, written_alone(&own_starter(empty.path())))
        .expect("fixture: the starter of this home");
    assert_eq!(
        run_rc(empty.path(), user.path(), &["wrapper", "show"]),
        (0, "process wrapper: claude\n".to_string(), String::new()),
        "show"
    );
    assert_eq!(
        run_rc(empty.path(), user.path(), &["wrapper", "off"]),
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

/// Every other form of `wrapper` ends with the usage line and writes nothing.
#[test]
fn e2e_wrapper_forms_outside_the_grammar_end_with_the_usage_line() {
    let dir = initialized_home();
    let user = user_home_with_claude();
    let usage = (1, String::new(), format!("{WRAPPER_USAGE}\n"));
    for args in [
        &["wrapper"][..],
        &["wrapper", "on"],
        &["wrapper", "on", "vim"],
        &["wrapper", "on", "claude", "--now"],
        &["wrapper", "off", "claude"],
        &["wrapper", "show", "all"],
        &["wrapper", "list"],
    ] {
        assert_eq!(run_rc(dir.path(), user.path(), args), usage, "{args:?}");
    }
    assert!(!settings_file(user.path()).exists(), "nothing written");
}

/// The three forms of `wrapper` report a file that cannot be read as such and change nothing; `on`
/// and `off` also name what follows from it and the remedy. The cases are the mode 000 for all
/// three, and a dangling symlink and a `HOME` without the right to search it for `show`.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything.
#[test]
fn e2e_wrapper_reports_a_settings_file_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let file = settings_file(user.path());
    let shown = file.display().to_string();
    let denied = std::io::Error::from_raw_os_error(libc::EACCES);

    std::fs::write(&file, "{}\n").expect("fixture: a settings file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: no rights");
    let open = format!("open: {denied} (path: {shown})");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "on", "claude"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot read {shown}: {open} - nothing was changed\nhint:  set it \
                 yourself: \"processWrapper\": {}\n",
                own_starter(dir.path())
            )
        ),
        "no rights: on"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "off"]),
        (
            1,
            String::new(),
            format!(
                "error: cannot read {shown}: {open} - nothing was changed\nhint:  remove the \
                 process wrapper of this home yourself\n"
            )
        ),
        "no rights: off"
    );
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "show"]),
        (
            1,
            String::new(),
            format!("error: cannot read {shown}: {open}\n")
        ),
        "no rights: show"
    );
    std::fs::remove_file(&file).expect("fixture: the settings file away");

    std::os::unix::fs::symlink(user.path().join("missing"), &file)
        .expect("fixture: a dangling symlink");
    assert_eq!(
        run_rc(dir.path(), user.path(), &["wrapper", "show"]),
        (
            1,
            String::new(),
            format!("error: cannot read {shown}: file not found\n")
        ),
        "a dangling symlink"
    );
    std::fs::remove_file(&file).expect("fixture: the link away");

    std::fs::write(&file, "{}\n").expect("fixture: a settings file");
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o600))
        .expect("fixture: no search right");
    let unsearchable = run_rc(dir.path(), user.path(), &["wrapper", "show"]);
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

/// If the account may not write in `~/.claude`, `wrapper on` and `wrapper off` report the error of
/// the replacing, what follows from it and the remedy, and the file stays. If only syncing the
/// directory fails, for lack of the right to read it, the file is written, and both report exactly
/// that, without a hint.
/// Fixture trap: the mode of `~/.claude` is restored before the cell checks anything.
#[test]
fn e2e_wrapper_on_and_off_report_a_settings_file_they_cannot_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let claude = claude_dir(user.path());
    let file = settings_file(user.path());
    let denied = std::io::Error::from_raw_os_error(libc::EACCES);
    let with_rights = |mode: u32, args: &[&str]| {
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(mode))
            .expect("fixture: the rights of ~/.claude");
        let result = run_rc(dir.path(), user.path(), args);
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700))
            .expect("fixture: rights back");
        result
    };
    let mine = written_alone(&own_starter(dir.path()));

    std::fs::write(&file, "{}\n").expect("fixture: a settings file");
    let before = file_state(&file);
    assert_eq!(
        with_rights(0o500, &["wrapper", "on", "claude"]),
        on_refused(dir.path(), &file, &denied.to_string()),
        "no write right: on"
    );
    assert_eq!(file_state(&file), before, "no write right: on: no write");
    std::fs::write(&file, &mine).expect("fixture: the starter of this home");
    let before = file_state(&file);
    assert_eq!(
        with_rights(0o500, &["wrapper", "off"]),
        off_refused(&file, &denied.to_string()),
        "no write right: off"
    );
    assert_eq!(file_state(&file), before, "no write right: off: no write");

    let unsynced = (
        1,
        String::new(),
        format!(
            "error: {} was written, but syncing its directory failed: {denied}\n",
            file.display()
        ),
    );
    std::fs::write(&file, "{}\n").expect("fixture: a settings file");
    assert_eq!(
        with_rights(0o300, &["wrapper", "on", "claude"]),
        unsynced,
        "no read right: on"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine,
        "no read right: on: the starter is written"
    );
    assert_eq!(
        with_rights(0o300, &["wrapper", "off"]),
        unsynced,
        "no read right: off"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{}\n",
        "no read right: off: the starter is removed"
    );
}

/// The words that Claude Code reads from the string `value` of `processWrapper`: trimmed, and with
/// a `[` at the beginning a JSON list of strings without an empty element.
fn claude_reads_the_wrapper(value: &str) -> Vec<String> {
    let trimmed = value.trim();
    assert!(
        trimmed.starts_with('['),
        "the JSON form starts with [: {value}"
    );
    let words: Vec<String> =
        serde_json::from_str(trimmed).expect("the JSON form is a list of texts");
    assert!(
        words.iter().all(|word| !word.is_empty()),
        "no empty element: {value}"
    );
    words
}

/// The written process wrapper starts a program in the way Claude Code calls it: without
/// `GATEWAY_HOME`, the program with an absolute path, its arguments behind it. The program gets the
/// stored proxy setting and the rest of the environment, its arguments unchanged, the working
/// directory of the call, and the input unread; not a byte is on stdout or stderr before its own
/// output.
/// Fixture trap: each start has another side of its own at the socket, which confirms the door and
/// accepts one connection.
#[test]
fn e2e_the_written_starter_starts_a_program_through_the_gateway() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let user = user_home_with_claude();
    let (code, _, stderr) = run_rc(home, user.path(), &["wrapper", "on", "claude"]);
    assert_eq!(code, 0, "fixture: wrapper on: {stderr}");
    let settings: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(settings_file(user.path())).expect("the settings file"),
    )
    .expect("the settings file is JSON");
    let wrapper = claude_reads_the_wrapper(
        settings["processWrapper"]
            .as_str()
            .expect("processWrapper is a text"),
    );
    assert_eq!(
        wrapper,
        [
            program_text(),
            "--home".to_string(),
            home.display().to_string(),
            "run".to_string()
        ],
        "the starter of this home with this program"
    );
    let url = stored_url(home);
    let user_text = user
        .path()
        .to_str()
        .expect("fixture: the user home is UTF-8");
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let start = |program: &[&str], input: &[u8]| {
        let gateway = FakeGateway::at(home, Some(door_answer(home, Some(18080))));
        let mut child = std::process::Command::new(&wrapper[0])
            .args(&wrapper[1..])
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
            .expect("fixture: start the starter");
        {
            use std::io::Write;
            let mut stdin = child
                .stdin
                .take()
                .expect("fixture: the input of the starter");
            stdin.write_all(input).expect("fixture: write the input");
        }
        let output = crate::test_support::output_of(child, &format!("starter {program:?}"));
        assert_eq!(
            gateway.request().as_deref(),
            Some(DOOR_QUERY),
            "{program:?}: the starter asks the gateway once"
        );
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    let (code, stdout, stderr) = start(&["/usr/bin/env"], b"");
    assert_eq!((code, stderr.as_str()), (0, ""), "env");
    let mut seen: Vec<String> = stdout.lines().map(str::to_owned).collect();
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
        start(&["/usr/bin/printf", "%s|", "a", "b c", "--home", ""], b""),
        (0, "a|b c|--home||".to_string(), String::new()),
        "the arguments unchanged"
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

/// `dense` takes out the white space between the characters of the syntax and leaves every string
/// as it is, also white space, an escaped quotation mark and an escaped backslash in it. The
/// expected values are literals here.
#[test]
fn dense_removes_the_space_between_the_syntax_and_keeps_every_text() {
    use super::dense;
    for (json, expected) in [
        ("[ 1 ,\n\t2\r\n]", "[1,2]"),
        (r#"{ "a b" : "c d" }"#, r#"{"a b":"c d"}"#),
        (r#"[ "x\" y" , "z" ]"#, r#"["x\" y","z"]"#),
        (r#"[ "x\\" , " y" ]"#, r#"["x\\"," y"]"#),
        ("\"\"", "\"\""),
        ("", ""),
    ] {
        assert_eq!(dense(json), expected, "{json:?}");
    }
}

/// `program_text` gives the path of the program as text; it refuses a path that is not UTF-8 and a
/// lookup that failed, each with its reason.
/// Fixture trap: `super::program_text` would be the helper of the cells with the same name.
#[test]
fn program_text_names_a_failed_lookup_and_a_path_that_is_not_utf8() {
    use crate::cli_provider::door::program_text;
    assert_eq!(
        program_text(|| Ok(PathBuf::from("/opt/gw/gateway"))),
        Ok("/opt/gw/gateway".to_string())
    );
    assert_eq!(
        program_text(|| {
            use std::os::unix::ffi::OsStringExt;
            Ok(PathBuf::from(std::ffi::OsString::from_vec(
                b"/opt/gw-\xff/gateway".to_vec(),
            )))
        }),
        Err("the path of the gateway program is not UTF-8 - JSON cannot carry it".to_string())
    );
    assert_eq!(
        program_text(|| Err(std::io::Error::from_raw_os_error(libc::ENOENT))),
        Err(format!(
            "cannot determine the path of the gateway program: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        ))
    );
}

/// If the path of the program cannot be determined, `wrapper on` and `wrapper show` say so and
/// write nothing.
#[test]
fn wrapper_on_and_show_name_a_failed_lookup_of_the_program() {
    use crate::report::Stream;
    let dir = home_with_a_stored_setting();
    let user = user_home_with_claude();
    let user_home =
        crate::cli_util::UserHome::from_value(Some(user.path().as_os_str().to_os_string()));
    let failing: fn() -> std::io::Result<PathBuf> =
        || Err(std::io::Error::from_raw_os_error(libc::ENOENT));
    let reason = format!(
        "cannot determine the path of the gateway program: {}",
        std::io::Error::from_raw_os_error(libc::ENOENT)
    );
    assert_eq!(
        crate::report::capture_direct(|| super::cmd_wrapper_on(dir.path(), &user_home, failing)),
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
        crate::report::capture_direct(|| super::cmd_wrapper_show(dir.path(), &user_home, failing)),
        (1, vec![(Stream::Stderr, format!("error: {reason}"))]),
        "show"
    );
    assert!(!settings_file(user.path()).exists(), "nothing written");
}
