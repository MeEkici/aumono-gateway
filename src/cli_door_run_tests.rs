//! `gateway run` with the built program: the program starts with the stored proxy setting, its own
//! arguments and the state of the call, and only if the stored setting belongs to the door and the
//! running gateway confirms its port.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod run`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// The message of `run` about a stored setting that is out of form.
const STORED_SETTING_FORM: &str = "error: the stored proxy setting is not in its form - 'gateway door new-token --keep' replaces it\n";

/// `run` starts the program with the URL of the stored setting as `HTTPS_PROXY`, `HTTP_PROXY`,
/// `FTP_PROXY` and `ALL_PROXY` and with `NO_PROXY`, each in upper and lower case, and with
/// `BROWSER=true`, `CLAUDE_CODE_PLUGIN_PREFER_HTTPS=1` and `NODE_USE_ENV_PROXY=1`. They replace the
/// values of the call, and the rest of the environment is passed on unchanged. The stored setting
/// has the mode 0600.
#[test]
fn e2e_run_starts_the_program_with_the_stored_proxy_setting() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let url = stored_url(home);
    let mode = std::fs::metadata(home.join(STORED_SETTING))
        .expect("the stored setting")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "readable by this account only");

    let (code, stdout, stderr) = run_with_the_gateway(
        home,
        &["run", "env"],
        &[
            ("HTTPS_PROXY", "http://elsewhere:1"),
            ("https_proxy", "http://elsewhere:1"),
            ("HTTP_PROXY", "http://elsewhere:1"),
            ("http_proxy", "http://elsewhere:1"),
            ("FTP_PROXY", "http://elsewhere:1"),
            ("ftp_proxy", "http://elsewhere:1"),
            ("ALL_PROXY", "http://elsewhere:1"),
            ("all_proxy", "http://elsewhere:1"),
            ("NO_PROXY", "*"),
            ("no_proxy", "*"),
            ("BROWSER", "firefox"),
            ("CLAUDE_CODE_PLUGIN_PREFER_HTTPS", "0"),
            ("NODE_USE_ENV_PROXY", "0"),
            ("CALLER_MARK", "kept as it is"),
        ],
    );
    assert_eq!((code, stderr.as_str()), (0, ""), "run env");
    let mut seen: Vec<String> = stdout.lines().map(str::to_owned).collect();
    seen.sort_unstable();
    let mut expected = vec![
        "BROWSER=true".to_string(),
        "CALLER_MARK=kept as it is".to_string(),
        "CLAUDE_CODE_PLUGIN_PREFER_HTTPS=1".to_string(),
        format!("GATEWAY_HOME={}", home.display()),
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
    assert_eq!(seen, expected, "exactly this environment");
}

/// `run` passes on the arguments of the program unchanged, also one that looks like a flag of the
/// gateway.
#[test]
fn e2e_run_hands_the_arguments_to_the_program_unchanged() {
    let dir = home_with_a_stored_setting();
    let (code, stdout, stderr) = run_with_the_gateway(
        dir.path(),
        &["run", "printf", "%s|", "a", "b c", "--confirm", ""],
        &[],
    );
    assert_eq!((code, stderr.as_str()), (0, ""), "run printf");
    assert_eq!(stdout, "a|b c|--confirm||");
}

/// The message of `run` about a flag that hands the session to a program that already
/// runs.
const HANDOVER_REFUSED: &str = "error: --tmux and --desktop hand the session to a program that already runs, without the proxy setting - start it without them\n";

/// `run` refuses `--tmux` and `--desktop`, alone or with `=`, at every place of the arguments, also
/// as the value of another flag: the program does not start, the gateway gets no request, and no
/// file of the home changes. The other side would confirm the port, so without the refusal the
/// program would start.
#[test]
fn e2e_run_refuses_a_switch_that_hands_the_session_to_a_running_program() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    for (case, switches) in [
        ("tmux_first", &["--tmux", "--worktree", "w"][..]),
        ("tmux_last", &["--worktree", "w", "--tmux"][..]),
        ("tmux_classic", &["--worktree", "w", "--tmux=classic"][..]),
        ("tmux_empty_value", &["--worktree", "--tmux="][..]),
        ("desktop", &["--continue", "--desktop"][..]),
        ("desktop_value", &["--desktop=1", "--continue"][..]),
        ("as_a_value", &["-p", "--tmux"][..]),
    ] {
        let marker = elsewhere.path().join(case);
        let marker_arg = marker.to_str().expect("fixture: the marker path");
        let mut args = vec!["run", "sh", "-c", "touch \"$0\"", marker_arg];
        args.extend_from_slice(switches);
        let gateway = FakeGateway::at(home, Some(door_answer(home, Some(18080))));
        let before = home_files(home);

        let (code, stdout, stderr) = run_in(home, &args, &[]);

        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (1, "", HANDOVER_REFUSED),
            "{case}"
        );
        assert_eq!(
            gateway.request(),
            None,
            "{case}: run asks the gateway nothing"
        );
        assert!(!marker.exists(), "{case}: the program did not start");
        assert_eq!(
            home_files(home),
            before,
            "{case}: no file of the home changed"
        );
    }
}

/// What only looks like `--tmux` or `--desktop` is passed on unchanged: the program starts with
/// exactly these arguments.
#[test]
fn e2e_run_hands_on_what_only_resembles_a_handover_switch() {
    let dir = home_with_a_stored_setting();
    let (code, stdout, stderr) = run_with_the_gateway(
        dir.path(),
        &[
            "run",
            "printf",
            "%s|",
            "--tmuxx",
            "--tmux-",
            "-tmux",
            "--TMUX",
            "--tmu",
            "x--tmux",
            "--tmux classic",
            "tmux",
            "--desktopx",
            "--desktop-",
            "--Desktop",
            "-desktop",
        ],
        &[],
    );
    assert_eq!((code, stderr.as_str()), (0, ""), "run printf");
    assert_eq!(
        stdout,
        "--tmuxx|--tmux-|-tmux|--TMUX|--tmu|x--tmux|--tmux classic|tmux|--desktopx|--desktop-|--Desktop|-desktop|"
    );
}

/// The message of `run` when the gateway does not run.
const GATEWAY_NOT_RUNNING: &str = "error: the gateway is not running - start it first, so that the proxy setting goes only to the gateway\n";

/// The message of `run` when the gateway does not confirm the port 18080 of the stored setting.
const PORT_18080_NOT_CONFIRMED: &str = "error: the gateway does not confirm port 18080 - restart it first, so that the proxy setting goes only to the gateway\n";

/// Without a running gateway, `run` starts nothing, since another program may hold the port of the
/// stored setting then. stderr names the reason and the remedy; no file of the home changes.
#[test]
fn e2e_run_without_a_running_gateway_starts_nothing() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let before = home_files(home);

    let (code, stdout, stderr) = run_in(
        home,
        &[
            "run",
            "touch",
            marker.to_str().expect("fixture: the marker path"),
        ],
        &[],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", GATEWAY_NOT_RUNNING)
    );
    assert!(!marker.exists(), "the program did not start");
    assert_eq!(home_files(home), before, "no file of the home changed");
}

/// If another program holds the port of the stored setting while the gateway does not run, it gets
/// nothing through `run`: the program does not start, and no connection reaches the holder of the
/// port. Otherwise the program of this cell would send its proxy setting to the port, as a tool
/// sends its credential.
#[test]
fn e2e_run_hands_nothing_to_a_program_that_holds_the_port_while_the_gateway_is_stopped() {
    let holder =
        std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: a listener holds a port");
    let port = holder
        .local_addr()
        .expect("fixture: the held address")
        .port();
    holder
        .set_nonblocking(true)
        .expect("fixture: the holder does not block");
    let dir = initialized_home();
    let home = dir.path();
    let (code, _, stderr) = run_cli(
        home,
        &[
            "door",
            "on",
            "--port",
            &port.to_string(),
            "--keep",
            "--confirm",
        ],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(
        code, 0,
        "fixture: door on --keep at the held port: {stderr}"
    );
    let sends = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && printf '%s' \"$HTTPS_PROXY\" >&3");

    let (code, stdout, stderr) = run_in(home, &["run", "bash", "-c", &sends], &[]);

    match holder.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok((mut stream, _)) => {
            use std::io::Read;
            let mut heard = Vec::new();
            drop(stream.read_to_end(&mut heard));
            panic!(
                "the holder of the port received {} bytes, the login among them: {}",
                heard.len(),
                contains(&heard, "http://gateway:")
            );
        }
        Err(error) => panic!("fixture: accept at the holder: {error:?}"),
    }
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", GATEWAY_NOT_RUNNING)
    );
}

/// `run` asks the gateway at the socket of the home about the door and starts only if it confirms
/// the port of the stored setting. Nothing starts for a door on another port or on none, a
/// connection without an answer, an answer that is not JSON, a refusal, or an envelope that is not
/// `ok`, even with the port. If the gateway reports a fault in its files, that confirms the port if
/// it names it, since the door then listens there under the policy in force, and without a port it
/// does not. Each case makes exactly one request, the one about the door.
#[test]
fn e2e_run_starts_the_program_only_when_the_gateway_confirms_its_port() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let touch = [
        "run",
        "touch",
        marker.to_str().expect("fixture: the marker path"),
    ];
    let denied = r#"{"status":"denied","reason_code":"UidMismatch","detail":"x"}"#;
    let not_ok = r#"{"status":"error","body":{"bound_port":18080}}"#;
    let finding = |bound: Option<u16>| {
        let body = serde_json::json!({
            "state": "invalid",
            "detail": "policy: x",
            "bound_port": bound,
        });
        String::from_utf8(crate::proxy_schema::ProxyResponse::ok(200, body).to_bytes())
            .expect("fixture: JSON is UTF-8")
    };
    let cases = [
        ("at its port", Some(door_answer(home, Some(18080))), true),
        (
            "at another port",
            Some(door_answer(home, Some(18081))),
            false,
        ),
        ("at no port", Some(door_answer(home, None)), false),
        (
            "a file finding at its port",
            Some(finding(Some(18080))),
            true,
        ),
        ("a file finding at no port", Some(finding(None)), false),
        ("without an answer", None, false),
        ("without JSON", Some("not json".to_string()), false),
        ("denied", Some(denied.to_string()), false),
        ("not ok at its port", Some(not_ok.to_string()), false),
    ];
    for (case, answer, starts) in cases {
        let before = home_files(home);
        let gateway = FakeGateway::at(home, answer);

        let (code, stdout, stderr) = run_in(home, &touch, &[]);

        let request = gateway.request();
        let expected = if starts {
            (0, String::new(), String::new())
        } else {
            (1, String::new(), PORT_18080_NOT_CONFIRMED.to_string())
        };
        assert_eq!((code, stdout, stderr), expected, "{case}");
        assert_eq!(marker.exists(), starts, "{case}: started");
        assert_eq!(request.as_deref(), Some(DOOR_QUERY), "{case}: the query");
        assert_eq!(
            home_files(home),
            before,
            "{case}: no file of the home changed"
        );
        drop(std::fs::remove_file(&marker));
    }
}

/// If the other side at the socket accepts and stays silent, `run` ends at its time limit with the
/// reason and the remedy and starts nothing.
#[test]
fn e2e_run_ends_at_its_deadline_when_the_gateway_stays_silent() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let gateway = FakeGateway::silent(home);

    let (code, stdout, stderr) = run_in(
        home,
        &[
            "run",
            "touch",
            marker.to_str().expect("fixture: the marker path"),
        ],
        &[],
    );

    let request = gateway.request();
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", PORT_18080_NOT_CONFIRMED)
    );
    assert!(!marker.exists(), "the program did not start");
    assert_eq!(request.as_deref(), Some(DOOR_QUERY), "the query");
}

/// Without a stored setting, `run` starts nothing, names the remedy and writes no
/// file.
#[test]
fn e2e_run_without_a_stored_setting_starts_nothing_and_writes_nothing() {
    let dir = initialized_home();
    let home = dir.path();
    let (code, _, stderr) = run_cli(
        home,
        &["door", "on", "--port", "18080", "--confirm"],
        &format!("{PASSPHRASE}\n"),
    );
    assert_eq!(code, 0, "fixture: door on: {stderr}");
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let before = home_files(home);

    let (code, stdout, stderr) = run_in(
        home,
        &[
            "run",
            "touch",
            marker.to_str().expect("fixture: the marker path"),
        ],
        &[],
    );
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", NO_STORED_SETTING)
    );
    assert!(!marker.exists(), "the program did not start");
    assert_eq!(home_files(home), before, "no file of the home changed");
}

/// `run` starts nothing with a stored setting that is out of form: a different host, port or name,
/// a token that is too short or has a character outside the alphabet, a line that is missing,
/// different or too many, or a missing line end.
#[test]
fn e2e_run_refuses_a_stored_setting_that_is_not_in_its_form() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let url = stored_url(home);
    let token = url
        .strip_prefix("http://gateway:")
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18080"))
        .expect("fixture: the token")
        .to_string();
    let no_proxy = "NO_PROXY=127.0.0.1,localhost\n";
    let forms = [
        format!("HTTPS_PROXY=http://gateway:{token}@10.0.0.1:18080\n{no_proxy}"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:18080x\n{no_proxy}"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:0\n{no_proxy}"),
        format!(
            "HTTPS_PROXY=http://gateway:{}@127.0.0.1:18080\n{no_proxy}",
            &token[1..]
        ),
        format!(
            "HTTPS_PROXY=http://gateway:{}=@127.0.0.1:18080\n{no_proxy}",
            &token[1..]
        ),
        format!("HTTPS_PROXY=http://other:{token}@127.0.0.1:18080\n{no_proxy}"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:18080\n"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:18080\n{no_proxy}{no_proxy}"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:18080\nNO_PROXY=*\n"),
        format!("HTTPS_PROXY=http://gateway:{token}@127.0.0.1:18080\nNO_PROXY=127.0.0.1,localhost"),
    ];
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    for form in &forms {
        std::fs::write(home.join(STORED_SETTING), form).expect("fixture: write the form");
        let (code, stdout, stderr) = run_in(
            home,
            &[
                "run",
                "touch",
                marker.to_str().expect("fixture: the marker path"),
            ],
            &[],
        );
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (1, "", STORED_SETTING_FORM),
            "refused: {form:?}"
        );
        assert!(!marker.exists(), "the program did not start: {form:?}");
    }
}

/// The program inherits the umask of the caller and not that of the gateway; the cell uses two
/// values, so a fixed mask cannot pass.
#[test]
fn e2e_run_hands_the_umask_of_its_caller_to_the_program() {
    let dir = home_with_a_stored_setting();
    for mask in ["0027", "0002"] {
        let gateway = FakeGateway::at(dir.path(), Some(door_answer(dir.path(), Some(18080))));
        let output = crate::test_support::output_of(
            std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("umask {mask}; exec \"$0\" run sh -c umask"))
                .arg(crate::cli::test_helpers::gateway_bin())
                .env_clear()
                .env("GATEWAY_HOME", dir.path())
                .env("PATH", test_path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("fixture: run the gateway under a umask"),
            "gateway run under a umask",
        );
        assert_eq!(
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ),
            (Some(0), format!("{mask}\n"), String::new()),
            "umask {mask}"
        );
        assert_eq!(
            gateway.request().as_deref(),
            Some(DOOR_QUERY),
            "umask {mask}: run asks the gateway once"
        );
    }
}

/// The exit code of `run` is that of the program.
#[test]
fn e2e_run_ends_with_the_exit_code_of_the_program() {
    let dir = home_with_a_stored_setting();
    for code in [0, 7, 255] {
        let script = format!("exit {code}");
        let (seen, _, stderr) =
            run_with_the_gateway(dir.path(), &["run", "sh", "-c", &script], &[]);
        assert_eq!((seen, stderr.as_str()), (code, ""), "exit {code}");
    }
}

/// A program that does not exist gives 127, one that cannot be executed 126, like `env` in POSIX;
/// the message names the program.
#[test]
fn e2e_run_names_a_program_that_is_missing_or_not_executable() {
    let dir = home_with_a_stored_setting();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let missing = elsewhere.path().join("missing");
    let plain = elsewhere.path().join("plain");
    std::fs::write(&plain, "not a program\n").expect("fixture: a plain file");
    let missing = missing.to_str().expect("fixture: path").to_string();
    let plain = plain.to_str().expect("fixture: path").to_string();

    let (code, stdout, stderr) = run_with_the_gateway(dir.path(), &["run", &missing], &[]);
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            127,
            "",
            format!("error: cannot start '{missing}': No such file or directory (os error 2)\n")
        )
    );
    let (code, stdout, stderr) = run_with_the_gateway(dir.path(), &["run", &plain], &[]);
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            126,
            "",
            format!("error: cannot start '{plain}': Permission denied (os error 13)\n")
        )
    );
}

/// The signal mask and the ignored signals of the program are the same as with a start through
/// `env` from the same process.
/// Fixture trap: `env` is started in the same way as the gateway (an absolute path and a cleared
/// environment); a different way of starting gives other values for the signals that glibc uses
/// itself (32 and 33).
#[test]
fn e2e_run_starts_the_program_with_the_signal_state_of_a_direct_start() {
    let dir = home_with_a_stored_setting();
    let signal_lines = |status: &str| -> Vec<String> {
        status
            .lines()
            .filter(|line| line.starts_with("SigBlk:") || line.starts_with("SigIgn:"))
            .map(str::to_owned)
            .collect()
    };
    let direct = crate::test_support::output_of(
        std::process::Command::new("/usr/bin/env")
            .args(["cat", "/proc/self/status"])
            .env_clear()
            .env("PATH", test_path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: a start through env"),
        "env cat /proc/self/status",
    );
    let direct = signal_lines(&String::from_utf8_lossy(&direct.stdout));
    assert_eq!(
        direct.len(),
        2,
        "fixture: both lines of a start through env"
    );

    let (code, stdout, stderr) =
        run_with_the_gateway(dir.path(), &["run", "cat", "/proc/self/status"], &[]);
    assert_eq!((code, stderr.as_str()), (0, ""), "run cat");
    assert_eq!(signal_lines(&stdout), direct);
}

/// `run` reads neither a directory as the stored setting nor a file over the size of one; with both
/// it starts nothing.
#[test]
fn e2e_run_reads_neither_a_directory_nor_an_oversized_setting() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    std::fs::write(home.join(STORED_SETTING), "x".repeat(200)).expect("fixture: oversized");
    assert_eq!(
        run_in(home, &["run", "true"], &[]),
        (1, String::new(), STORED_SETTING_FORM.to_string())
    );
    block_with_a_directory(home, STORED_SETTING);
    assert_eq!(
        run_in(home, &["run", "true"], &[]),
        (
            1,
            String::new(),
            "error: cannot read the stored proxy setting: not a regular file \
             (FIFO/device/directory rejected)\n"
                .to_string()
        )
    );
}

/// The message of `run` and `bashrc on` about a stored setting that does not fit the door in the
/// files, when no prepared setting fits either.
const STORED_SETTING_STALE: &str = "error: the stored proxy setting does not belong to the door - \
     'gateway door new-token --keep' replaces it\n";

/// The same message when a prepared setting fits the door in the files.
const PREPARED_SETTING_FITS: &str =
    "error: the stored proxy setting does not belong to the door - \
     'gateway door keep' stores the prepared one\n";

/// `run` starts only with a stored setting that fits the open door in the files: with a different
/// check value or a different port it starts nothing and writes nothing.
/// Fixture trap: before the cases, `run` starts with the stored setting, which shows that it can;
/// each case then restores the state from before.
#[test]
fn e2e_run_refuses_a_stored_setting_that_does_not_belong_to_the_door() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let touch = [
        "run",
        "touch",
        marker.to_str().expect("fixture: the marker path"),
    ];
    assert_eq!(
        run_with_the_gateway(home, &["run", "true"], &[]),
        (0, String::new(), String::new()),
        "fixture: the stored setting belongs to the door"
    );
    let refused = |case: &str| {
        let before = home_files(home);
        assert_eq!(
            run_in(home, &touch, &[]),
            (1, String::new(), STORED_SETTING_STALE.to_string()),
            "{case}"
        );
        assert!(!marker.exists(), "{case}: the program did not start");
        assert_eq!(
            home_files(home),
            before,
            "{case}: no file of the home changed"
        );
    };

    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    let policy = std::fs::read(&policy_path).expect("fixture: the policy");
    set_check_value(home, &"0".repeat(64));
    refused("another check value");
    std::fs::write(&policy_path, &policy).expect("fixture: the policy back");

    let config_path = home.join(crate::cli_util::CONFIG_FILE);
    let config = std::fs::read_to_string(&config_path).expect("fixture: the config");
    assert!(
        config.contains("door_port = 18080"),
        "fixture: the port line: {config}"
    );
    std::fs::write(
        &config_path,
        config.replace("door_port = 18080", "door_port = 19090"),
    )
    .expect("fixture: another port");
    refused("another port");
    std::fs::write(&config_path, &config).expect("fixture: the config back");
}

/// The message of `run`, `bashrc on` and `wrapper on` without a stored setting, when a prepared one
/// fits the door in the files.
const NO_STORED_PREPARED_FITS: &str =
    "error: no stored proxy setting - 'gateway door keep' stores the prepared one\n";

/// The message of `run`, `bashrc on` and `wrapper on` when the door is closed.
const DOOR_IS_OFF: &str = "error: the door is off - 'gateway door on --port <N>' opens it\n";

/// `run`, `bashrc on` and `wrapper on` name the remedy that fits the state of the files: with a
/// door that is closed or partially set up its message, with and without a stored setting; with an
/// open door whose stored setting is missing or belongs to another door, `door keep` if a prepared
/// one fits, and otherwise `door new-token --keep`. None of them starts anything or writes a file,
/// not even in `~/.claude`.
/// Fixture trap: each case has a home of its own with its own stored setting, and one more home
/// shows first that `run` can start. `door off` puts an anchor into the chain, which writing the
/// files back would not undo. `door token --keep` prepares a setting, and the check value in the
/// policy decides whether it fits.
#[test]
fn e2e_run_bashrc_on_and_wrapper_on_name_the_remedy_that_fits_the_door() {
    type Case<'a> = (&'a str, &'a dyn Fn(&Path), &'a str);
    let user = user_home_with_claude();
    let rc = user.path().join(".bashrc");
    let settings = settings_file(user.path());
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let marker_arg = marker.to_str().expect("fixture: the marker path");
    let prepare = |home: &Path| {
        let (code, stdout, stderr) = run_cli(home, &["door", "token", "--keep"], "");
        assert_eq!(code, 0, "fixture: door token --keep: {stderr}");
        prepared_check_value(&stdout)
    };
    let close = |home: &Path| {
        let (code, _, stderr) = run_cli(
            home,
            &["door", "off", "--confirm"],
            &format!("{PASSPHRASE}\n"),
        );
        assert_eq!(code, 0, "fixture: door off: {stderr}");
    };
    let no_value = "0".repeat(64);
    let remove_stored = |home: &Path| {
        std::fs::remove_file(home.join(STORED_SETTING))
            .expect("fixture: remove the stored setting");
    };
    let prepared_fits = |home: &Path| set_check_value(home, &prepare(home));
    let prepared_misfits = |home: &Path| {
        prepare(home);
        set_check_value(home, &no_value);
    };
    let another_door = |home: &Path| set_check_value(home, &no_value);
    let none_prepared_fits = |home: &Path| {
        set_check_value(home, &prepare(home));
        remove_stored(home);
    };
    let closed_stored = |home: &Path| {
        let stored = std::fs::read(home.join(STORED_SETTING)).expect("fixture: the stored setting");
        close(home);
        std::fs::write(home.join(STORED_SETTING), &stored)
            .expect("fixture: a stored setting at a closed door");
    };
    let closed_none = |home: &Path| {
        close(home);
        assert!(
            !home.join(STORED_SETTING).exists(),
            "fixture: door off drops the stored setting"
        );
    };
    let partial = |home: &Path| {
        let policy_path = home.join(crate::cli_util::POLICY_FILE);
        let mut policy = crate::policy_schema::Policy::parse(
            &std::fs::read_to_string(&policy_path).expect("fixture: the policy reads"),
        )
        .expect("fixture: the policy loads");
        for role in &mut policy.roles {
            role.capability_refs.retain(|r| r != "cap_bind_loopback");
        }
        policy.capabilities.retain(|c| c.id != "cap_bind_loopback");
        crate::persist::atomic_write(&policy_path, json(&policy).as_bytes())
            .expect("fixture: a policy without the bind right");
    };
    let cases: [Case<'_>; 8] = [
        (
            "another door, the prepared one fits",
            &prepared_fits,
            PREPARED_SETTING_FITS,
        ),
        (
            "another door, the prepared one does not fit",
            &prepared_misfits,
            STORED_SETTING_STALE,
        ),
        (
            "another door, nothing prepared",
            &another_door,
            STORED_SETTING_STALE,
        ),
        (
            "nothing stored, the prepared one fits",
            &none_prepared_fits,
            NO_STORED_PREPARED_FITS,
        ),
        (
            "nothing stored, nothing prepared",
            &remove_stored,
            NO_STORED_SETTING,
        ),
        (
            "the door is off, a stored setting",
            &closed_stored,
            DOOR_IS_OFF,
        ),
        ("the door is off, nothing stored", &closed_none, DOOR_IS_OFF),
        (
            "the door is partially configured",
            &partial,
            DOOR_IS_PARTIAL,
        ),
    ];
    let control = home_with_a_stored_setting();
    assert_eq!(
        run_with_the_gateway(control.path(), &["run", "true"], &[]),
        (0, String::new(), String::new()),
        "fixture: the stored setting belongs to the door"
    );
    let (mut measured, mut expected) = (Vec::new(), Vec::new());
    for (case, set_up, message) in cases {
        let dir = home_with_a_stored_setting();
        let home = dir.path();
        set_up(home);
        for command in ["run", "bashrc on", "wrapper on"] {
            let before = home_files(home);
            let said = match command {
                "run" => run_in(home, &["run", "touch", marker_arg], &[]),
                "bashrc on" => run_rc(home, user.path(), &["bashrc", "on", "claude"]),
                _ => run_rc(home, user.path(), &["wrapper", "on", "claude"]),
            };
            let unchanged = home_files(home) == before;
            measured.push((
                format!("{case}: {command}"),
                said,
                unchanged,
                marker.exists(),
                rc.exists(),
                settings.exists(),
            ));
            expected.push((
                format!("{case}: {command}"),
                (1, String::new(), message.to_string()),
                true,
                false,
                false,
                false,
            ));
        }
    }
    assert_eq!(
        measured, expected,
        "per case: exit and output, no file of the home changed, nothing started, no ~/.bashrc, \
         no ~/.claude/settings.json"
    );
}

/// If the config or the policy file does not load, the door cannot be checked: `run` starts nothing
/// and names the cause like `bashrc on`; nothing is written.
#[test]
fn e2e_run_starts_nothing_when_the_files_do_not_load() {
    let dir = home_with_a_stored_setting();
    let home = dir.path();
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let marker = elsewhere.path().join("started");
    let touch = [
        "run",
        "touch",
        marker.to_str().expect("fixture: the marker path"),
    ];
    for (case, file, refused) in [
        (
            "rules",
            crate::cli_util::POLICY_FILE,
            unloadable_policy("{="),
        ),
        (
            "settings",
            crate::cli_util::CONFIG_FILE,
            unloadable_config("{="),
        ),
    ] {
        let path = home.join(file);
        let intact = std::fs::read(&path).expect("fixture: the file");
        std::fs::write(&path, "{=").expect("fixture: the file damaged");
        let before = home_files(home);

        let (code, stdout, stderr) = run_in(home, &touch, &[]);

        assert_eq!((code, stdout.as_str()), (1, ""), "{case}: {stderr}");
        assert_eq!(stderr, refused, "{case}");
        assert!(!marker.exists(), "{case}: nothing started");
        assert_eq!(
            home_files(home),
            before,
            "{case}: no file of the home changed"
        );
        std::fs::write(&path, &intact).expect("fixture: the file back");
    }

    let policy_path = home.join(crate::cli_util::POLICY_FILE);
    std::fs::remove_file(&policy_path).expect("fixture: the rules away");
    std::fs::create_dir(&policy_path).expect("fixture: a directory in their place");
    let before = home_files(home);
    assert_eq!(
        run_in(home, &touch, &[]),
        (
            1,
            String::new(),
            format!(
                "error: cannot read policy: not a regular file (FIFO/device/directory rejected)\n\
                 hint:  {CORRECT_POLICY}\n"
            )
        ),
        "the rules do not read"
    );
    assert!(!marker.exists(), "the rules do not read: nothing started");
    assert_eq!(home_files(home), before, "the rules do not read: no write");
}

/// The program inherits RLIMIT_CORE 0 (soft and hard) and is dumpable as with a direct start, so
/// the files below `/proc/self` belong to its account.
#[test]
fn e2e_run_hands_on_a_core_limit_of_zero_and_starts_a_dumpable_program() {
    let dir = home_with_a_stored_setting();
    let (code, limits, stderr) =
        run_with_the_gateway(dir.path(), &["run", "cat", "/proc/self/limits"], &[]);
    assert_eq!((code, stderr.as_str()), (0, ""), "run cat");
    let core: Vec<&str> = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("the core limit line")
        .split_whitespace()
        .collect();
    assert_eq!(core, ["0", "0", "bytes"]);

    let owner = |output: std::process::Output| String::from_utf8_lossy(&output.stdout).into_owned();
    let direct = owner(crate::test_support::output_of(
        std::process::Command::new("stat")
            .args(["-c", "%u", "/proc/self/status"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: a direct start"),
        "stat -c %u /proc/self/status",
    ));
    let (code, through, stderr) = run_with_the_gateway(
        dir.path(),
        &["run", "stat", "-c", "%u", "/proc/self/status"],
        &[],
    );
    assert_eq!((code, stderr.as_str()), (0, ""), "run stat");
    assert_eq!(
        through, direct,
        "the owner of /proc/self as at a direct start"
    );
}
