//! Module tests of resetting a home with the built program: `gateway reset` with and without a
//! terminal, what it deletes and what it refuses, the lines in `~/.bashrc` and the process wrappers
//! in the settings of Claude Code and VS Code; also the PID file after a crash and next to a daemon
//! without its socket.
//! Included via `#[path]` in `cli_tests.rs` (`mod reset`). ⛔ PATH TRAP: `super::` is `cli::tests`
//! here, NOT `cli`.

use super::*;

/// Every entry below `root`, at every depth and without following a symlink: for each path its kind
/// (`f` file, `l` symlink, `d` directory, `s` anything else) and its content (the bytes of a file,
/// the target of a symlink, the mode of a directory).
fn reset_tree(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, (char, Vec<u8>)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let mut tree = std::collections::BTreeMap::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(dir) = open.pop() {
        for entry in std::fs::read_dir(&dir).expect("fixture: read the directory") {
            let path = entry.expect("fixture: read an entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("fixture: stat the entry");
            let found = if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).expect("fixture: read the link");
                ('l', target.as_os_str().as_bytes().to_vec())
            } else if meta.is_dir() {
                open.push(path.clone());
                (
                    'd',
                    format!("{:o}", meta.permissions().mode() & 0o777).into_bytes(),
                )
            } else if meta.is_file() {
                ('f', std::fs::read(&path).expect("fixture: read the file"))
            } else {
                ('s', Vec::new())
            };
            tree.insert(path, found);
        }
    }
    tree
}

/// [`reset_tree`] without the lock files (`*.lock`), which a command creates empty when it first
/// needs them and which hold no state.
fn reset_state(root: &Path) -> std::collections::BTreeMap<std::path::PathBuf, (char, Vec<u8>)> {
    let mut tree = reset_tree(root);
    tree.retain(|path, _| path.extension().is_none_or(|ext| ext != "lock"));
    tree
}

/// A home `parent/home` with `TEST_PASS`, set up by `init` through a pipe.
fn home_to_reset(parent: &Path) -> std::path::PathBuf {
    let home = parent.join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    home
}

/// Creates a directory `path` with the mode `mode`.
fn reset_dir(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(path).expect("fixture: create the directory");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("fixture: set the mode of the directory");
}

/// Leaves a socket at `path` without a listener: the listener is dropped, the file stays.
fn stale_socket(path: &Path) {
    drop(std::os::unix::net::UnixListener::bind(path).expect("fixture: bind the socket"));
    assert!(path.exists(), "fixture: the socket file stays");
}

/// The message on stdout after the reset: one line for each place that was deleted; the directory
/// of the socket next to the home only if there was one.
fn reset_done(home: &Path, socket_dir: Option<&Path>) -> String {
    let mut done = format!("deleted: {}\n", home.display());
    if let Some(socket_dir) = socket_dir {
        done.push_str(&format!("deleted: {}\n", socket_dir.display()));
    }
    done.push_str("next: gateway init\n");
    done
}

/// The question of the reset at a terminal, without a directory of the socket next to the
/// home.
fn reset_question(home: &Path) -> String {
    format!(
        "Delete {} and everything in it? Copies of this folder and archives stored \
         elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] ",
        home.display()
    )
}

/// Without a terminal and without `--confirm`, `reset` resets nothing: exit 1 and the demand for
/// the flag, and everything keeps every byte.
#[test]
fn e2e_reset_off_a_terminal_without_confirm_changes_nothing() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_tree(tmp.path());

    let (code, stdout, stderr) = run_cli(&home, &["reset"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: gateway reset requires --confirm in non-interactive mode\n"
        )
    );
    assert_eq!(reset_tree(tmp.path()), before);
}

/// `reset --confirm` deletes every entry that the gateway creates (the files of the setup and of
/// the running gateway, leftovers, locks, the archive, and the directory of the socket next to the
/// home) and the home itself; nothing is left.
/// Fixture trap: the names are literals here; the PID in the PID file belongs to no process, since
/// it is above every `pid_max` of the kernel.
#[test]
fn e2e_reset_deletes_every_entry_of_the_gateway_and_the_home() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    for name in [
        "gateway.lock",
        "audit.json.lock",
        "secrets.gwss.lock",
        "config.toml.bak",
        "policy.json.bak",
        "pending-ks-op.json",
        "pending-secret-op.json",
        "audit.corrupted.json",
        "audit.json.rotate-tmp",
        "gateway.abort",
        "binary.sha256",
        "secrets.gwss",
        "config.toml.tmp.4711.0",
        "audit.json.rotate-tmp.tmp.4711.1",
        "proxy-setting",
        "proxy-setting.next",
        "proxy-setting.next.tmp.4711.2",
    ] {
        std::fs::write(home.join(name), b"x").expect("fixture: plant the entry");
    }
    std::fs::write(home.join("gateway.pid"), b"2147483647 1").expect("fixture: pid file");
    stale_socket(&home.join("gateway.sock"));
    let archive = home.join("audit-archive");
    reset_dir(&archive, 0o700);
    for name in [
        "audit-20261104T101500Z-0.json",
        "audit-20261104T101501Z-7.json",
    ] {
        std::fs::write(archive.join(name), b"{}\n").expect("fixture: archive");
        std::fs::set_permissions(archive.join(name), std::fs::Permissions::from_mode(0o400))
            .expect("fixture: archive read-only");
    }
    let socket_dir = tmp.path().join("home.sock.d");
    reset_dir(&socket_dir, 0o750);
    stale_socket(&socket_dir.join("gateway.sock"));

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, Some(&socket_dir)), "")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// An entry that the gateway does not create, by its name, kind or place, stops `reset`: exit 1,
/// the entry is named, and everything keeps every byte.
/// Fixture: each case has a home of its own, and the failures are collected.
#[test]
fn e2e_reset_refuses_a_foreign_entry_and_changes_nothing() {
    type Plant = fn(&Path) -> std::path::PathBuf;
    let cases: [(&str, Plant); 8] = [
        ("file", |home| {
            let path = home.join("notes.txt");
            std::fs::write(&path, b"mine").expect("fixture: file");
            path
        }),
        ("symlink under a known name", |home| {
            let path = home.join("policy.json.bak");
            std::os::unix::fs::symlink("/nonexistent", &path).expect("fixture: symlink");
            path
        }),
        ("directory under a file name", |home| {
            let path = home.join("config.toml.bak");
            reset_dir(&path, 0o700);
            path
        }),
        ("file under the socket name", |home| {
            let path = home.join("gateway.sock");
            std::fs::write(&path, b"").expect("fixture: file");
            path
        }),
        ("temp name with a foreign tail", |home| {
            let path = home.join("audit.json.tmp.x.1");
            std::fs::write(&path, b"x").expect("fixture: file");
            path
        }),
        ("file in the archive", |home| {
            reset_dir(&home.join("audit-archive"), 0o700);
            let path = home.join("audit-archive").join("notes.txt");
            std::fs::write(&path, b"mine").expect("fixture: file");
            path
        }),
        ("archive name with a sign", |home| {
            reset_dir(&home.join("audit-archive"), 0o700);
            let path = home
                .join("audit-archive")
                .join("audit-20261104T101500Z-+5.json");
            std::fs::write(&path, b"{}\n").expect("fixture: file");
            path
        }),
        ("file in the socket directory", |home| {
            let socket_dir = home.with_file_name("home.sock.d");
            reset_dir(&socket_dir, 0o750);
            let path = socket_dir.join("notes.txt");
            std::fs::write(&path, b"mine").expect("fixture: file");
            path
        }),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (label, plant) in cases {
        let tmp = private_tempdir();
        let home = home_to_reset(tmp.path());
        let foreign = plant(&home);
        let before = reset_tree(tmp.path());

        let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

        let expected = format!(
            "error: not created by the gateway: {}\nhint:  move these entries elsewhere, then \
             run 'gateway reset' again; nothing was deleted\n",
            foreign.display()
        );
        if (code, stdout.as_str(), stderr.as_str()) != (1, "", expected.as_str()) {
            failures.push(format!(
                "{label}: exit {code} | stdout {stdout:?} | stderr {stderr:?}"
            ));
        }
        if reset_tree(tmp.path()) != before {
            failures.push(format!("{label}: the entries changed"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A running daemon ends before `reset --confirm` deletes anything; nothing is
/// left.
/// Fixture trap: the cell waits for the reaper with a time limit, since the daemon would go on if
/// the command ended before the stop.
#[test]
fn e2e_reset_stops_a_running_daemon_and_deletes_everything() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (_daemon, reaper) = start_daemon_for_test(&home);

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(code, 0, "{stderr}");
    let status = reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the stopped daemon",
        )
        .expect("daemon wait");
    assert!(status.success(), "the daemon ends in order: {status:?}");
    assert_eq!(
        (stdout, stderr.as_str()),
        (reset_done(&home, None), "daemon stopped.\n")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If the number in the PID file belongs to a different process today, `reset` still resets: the
/// number does not say whether a daemon lives.
/// Fixture trap: the number is that of this cell, which certainly lives.
#[test]
fn e2e_reset_deletes_although_another_process_has_the_number_of_the_pid_file() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    std::fs::write(
        home.join("gateway.pid"),
        format!("{} 1\n", std::process::id()),
    )
    .expect("fixture: pid file");

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, None), "")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// After a crash `start` starts, even if the number in the PID file that was left behind belongs to
/// another process or to the thread of another process today; the chain names the crash with this
/// number.
/// Fixture trap: the numbers are those of this cell and of its thread, which certainly live; the
/// kernel names the thread in `/proc/thread-self`.
#[test]
fn e2e_start_after_a_crash_ignores_who_has_the_number_of_the_pid_file_today() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let thread = std::fs::read_link("/proc/thread-self").expect("fixture: the own thread");
    let thread: u32 = thread
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.parse().ok())
        .expect("fixture: the number of the thread");
    assert_ne!(thread, std::process::id(), "fixture: not the main thread");
    let (mut daemon, _) = start_daemon_for_test(&home);
    for number in [std::process::id(), thread] {
        drop(daemon);
        let pid_file = home.join("gateway.pid");
        assert!(pid_file.exists(), "fixture: the crash leaves the pid file");
        std::fs::remove_file(home.join("gateway.sock")).expect("fixture: the socket");
        std::fs::write(&pid_file, format!("{number} 1\n")).expect("fixture: pid file");

        (daemon, _) = start_daemon_for_test(&home);

        let chain = std::fs::read_to_string(home.join("audit.json")).expect("the chain");
        assert!(
            chain.contains(&format!(
                "\"detail\":\"crashed_pid:{number};started_at:1;last_audit_seq:"
            )),
            "the crash names the number of the pid file: {number}"
        );
    }
}

/// If a daemon runs but its socket is gone, `start`, `stop`, `reload`, the rotation and the
/// commands that would stop it before they write end with exit 1, name its number and change
/// nothing; except for the rotation, each says how to end it. If there is no number in the PID
/// file, `start` says so without one. After the daemon has ended, the gateway starts again.
/// Fixture trap: the cell writes into the same PID file, since a new one would not have the
/// lock.
#[test]
fn e2e_a_running_daemon_without_its_socket_is_named_and_nothing_is_written() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (daemon, reaper) = start_daemon_for_test(&home);
    let pid = daemon.id();
    std::fs::remove_file(home.join("gateway.sock")).expect("fixture: the socket");
    let before = reset_state(tmp.path());
    let silent = |after: &str| {
        format!(
            "error: the gateway of this home is still running (process {pid}) but does not \
             answer\nhint:  end it with 'kill -TERM {pid}'{after}\n"
        )
    };
    let unchanged = silent(", then run the command again; nothing was changed");
    let passphrase = format!(
        "{}\n",
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ascii")
    );

    for (command, stdin, expected) in [
        (&["start"][..], "", silent(", then start again")),
        (&["stop"][..], "", silent("")),
        (&["reload"][..], "", silent(", then start again")),
        (&["reset", "--confirm"][..], "", unchanged.clone()),
        (
            &["tunnel", "allow", "example.com:443", "--confirm"][..],
            &*passphrase,
            unchanged,
        ),
        (
            &["audit", "rotate"][..],
            &*passphrase,
            format!("error: gateway daemon is running (pid={pid}) - stop daemon before rotation\n"),
        ),
    ] {
        let (code, _, stderr) = run_cli(&home, command, stdin);
        assert_eq!(code, 1, "{command:?}: {stderr}");
        assert!(stderr.ends_with(&expected), "{command:?}: {stderr}");
        assert_eq!(reset_state(tmp.path()), before, "{command:?}");
    }

    std::fs::write(home.join("gateway.pid"), "no number").expect("fixture: the content");
    let (code, _, stderr) = run_cli(&home, &["start"], "");
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(
        stderr,
        "error: the gateway of this home is still running but does not answer\nhint:  end its \
         'gateway start' process, then start again\n"
    );

    // SAFETY: kill(2) for the child of this cell, which the reaper reaps only afterwards.
    let sent = unsafe { libc::kill(i32::try_from(pid).expect("a pid"), libc::SIGTERM) };
    assert_eq!(sent, 0, "fixture: the signal");
    let status = reaper
        .finished_within(std::time::Duration::from_secs(60), "the ended daemon")
        .expect("daemon wait");
    assert!(status.success(), "the daemon ends in order: {status:?}");
    let (_daemon, _) = start_daemon_for_test(&home);
}

/// `status` and `list` show a living daemon as running even without its socket, `status` also where
/// it can read nothing else, and `policy confirm` says that the new policy is not in force yet.
#[test]
fn e2e_a_running_daemon_without_its_socket_is_shown_as_running() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (_daemon, _) = start_daemon_for_test(&home);
    std::fs::remove_file(home.join("gateway.sock")).expect("fixture: the socket");

    for (command, line) in [
        ("status", "daemon:        running"),
        ("list", "  daemon:      running"),
    ] {
        let (code, stdout, stderr) = run_cli(&home, &[command], "");
        assert_eq!(code, 0, "{command}: {stderr}");
        assert!(stdout.lines().any(|l| l == line), "{command}: {stdout}");
    }

    let policy = std::fs::read_to_string(home.join(POLICY_FILE)).expect("fixture: the policy");
    let stricter = policy.replace(
        "\"max_calls_per_minute\": 60",
        "\"max_calls_per_minute\": 59",
    );
    assert_ne!(stricter, policy, "fixture: the policy changes");
    std::fs::write(home.join(POLICY_FILE), stricter).expect("fixture: the changed policy");
    let passphrase = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ascii");
    let (code, stdout, stderr) = run_cli(
        &home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "{stderr}");
    assert_line(
        &stdout,
        "hint:  a daemon is running — run 'gateway reload' to make it effective",
    );

    std::fs::write(home.join(POLICY_FILE), "x").expect("fixture: a policy that does not parse");
    let (code, stdout, stderr) = run_cli(&home, &["status"], "");
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.starts_with("error: policy: "), "{stderr}");
    assert_eq!(
        stdout, "daemon:        running\n",
        "also where the rest cannot be read"
    );
}

/// If another command holds the lock of the chain, `reset` resets nothing: exit 1, and everything
/// stays.
/// Fixture trap: the cell holds the lock itself, through its own open of the lock file; flock locks
/// for each open file, also within one process.
#[test]
fn e2e_reset_refuses_while_another_command_holds_the_audit_lock() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let Ok(_held) = crate::audit::AuditLock::try_acquire(&home.join(AUDIT_FILE)) else {
        panic!("fixture: the cell holds the audit lock");
    };
    let before = reset_state(tmp.path());

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: another gateway process is using the audit log - try again when it has \
             finished; nothing was deleted\n"
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
}

/// At a terminal, `reset` asks and deletes after `y`.
/// Fixture trap: the answer is typed only after the question, as at a real terminal; stderr has
/// only the question, since the echo of the answer goes to the terminal.
#[test]
fn e2e_reset_at_a_terminal_deletes_on_yes() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        &home,
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| "y\n".to_string()),
        }],
    );

    assert_eq!(
        (code, stdout, stderr),
        (0, reset_done(&home, None), reset_question(&home))
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If the operator says no at the terminal, everything stays: exit 1 with the message behind the
/// question.
/// Fixture trap: stderr is a pipe and the echo of the answer goes to the terminal, so the message
/// follows the prompt on the same line.
#[test]
fn e2e_reset_at_a_terminal_changes_nothing_without_yes() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        &home,
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| "n\n".to_string()),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!("{}aborted - nothing was deleted\n", reset_question(&home))
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
}

/// If `~/.bashrc` has a line of the home, the question at the terminal names it; after `n`
/// everything stays, the line included.
/// Fixture trap: as in `e2e_reset_at_a_terminal_changes_nothing_without_yes`.
#[test]
fn e2e_reset_at_a_terminal_names_the_lines_of_its_home_in_the_question() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    let bashrc = format!("# mine\n{}\n", bashrc_line_of(&home));
    std::fs::write(&rc, &bashrc).expect("fixture: a bashrc");

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| "n\n".to_string()),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "Delete {} and everything in it, and the lines of this home in {}? Copies of \
                 this folder and archives stored elsewhere with --archive-dir stay. A running \
                 daemon is stopped first. [y/N] aborted - nothing was deleted\n",
                home.display(),
                rc.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(std::fs::read_to_string(&rc).expect("the bashrc"), bashrc);
}

/// After a start, a stop and a rotation, `reset --confirm` deletes everything that these created,
/// the archive included; then `init` sets up the same home anew.
#[test]
fn e2e_reset_after_start_stop_and_rotation_leaves_nothing_and_init_sets_up_again() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (_daemon, reaper) = start_daemon_for_test(&home);
    let (code, _, stderr) = run_cli(&home, &["stop"], "");
    assert_eq!(code, 0, "fixture: stop: {stderr}");
    reaper
        .finished_within(
            std::time::Duration::from_secs(30),
            "the reaper of the stopped daemon",
        )
        .expect("daemon wait");
    let (code, _, stderr) = run_cli(
        &home,
        &["audit", "rotate"],
        &format!("{}\n", test_pass_text()),
    );
    assert_eq!(code, 0, "fixture: rotate: {stderr}");
    assert!(
        home.join("audit-archive").is_dir(),
        "fixture: the rotation leaves an archive"
    );

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, None), "")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init after the reset: {stderr}");
}

/// If a foreign entry gets into the home during the question, `reset` resets nothing after the yes:
/// exit 1, the entry is named behind the question, and everything stays.
/// Fixture trap: the entry is created while the child waits at the question; the locks that the
/// command took do not count.
#[test]
fn e2e_reset_refuses_an_entry_that_appears_during_the_question() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let foreign = home.join("notes.txt");
    let mut expected = reset_state(tmp.path());
    expected.insert(foreign.clone(), ('f', b"mine".to_vec()));

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog(
        &home,
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::write(&foreign, b"mine").expect("fixture: a foreign entry");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "{}error: not created by the gateway: {}\nhint:  move these entries elsewhere, \
                 then run 'gateway reset' again; nothing was deleted\n",
                reset_question(&home),
                foreign.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), expected);
}

/// After the kill switch, a secret and a provider, `reset --confirm` deletes everything that these
/// commands created; nothing is left.
/// Fixture trap: the commands run through a pipe with the test passphrase; the secret store has to
/// be there afterwards, or the cell would only check `init`.
#[test]
fn e2e_reset_after_the_kill_switch_a_secret_and_a_service_leaves_nothing() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let pass = test_pass_text();
    let steps: [(&[&str], String); 5] = [
        (&["kill-switch", "on"], format!("{pass}\n")),
        (&["kill-switch", "off", "--confirm"], format!("{pass}\n")),
        (&["secret", "set", "k"], format!("{pass}\nvalue\n")),
        (
            &["add", "anthropic", "--confirm"],
            format!("{pass}\nsk-test-key\n"),
        ),
        (&["remove", "anthropic", "--confirm"], format!("{pass}\n")),
    ];
    for (args, input) in steps {
        let (code, _, stderr) = run_cli(&home, args, &input);
        assert_eq!(code, 0, "fixture: {args:?}: {stderr}");
    }
    assert!(
        home.join("secrets.gwss").is_file(),
        "fixture: the vault exists"
    );

    let (code, stdout, stderr) = run_cli(&home, &["reset", "--confirm"], "");

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, None), "")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// The line that `bashrc on claude` writes into `~/.bashrc` for the home `home`.
fn bashrc_line_of(home: &Path) -> String {
    format!(
        "alias claude='gateway --home {} run claude'  # aumono-gateway",
        home.display()
    )
}

/// Runs `gateway <args>` on the home `dir` with `HOME` = `user` and without input.
fn run_cli_with_user_home(dir: &Path, user: &Path, args: &[&str]) -> (i32, String, String) {
    let output = crate::test_support::output_of(
        std::process::Command::new(gateway_bin())
            .args(args)
            .env("GATEWAY_HOME", dir)
            .env("HOME", user)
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

/// `reset` removes the lines of its home from `~/.bashrc` before it deletes the home, and says so;
/// the line of another home and everything else stay.
#[test]
fn e2e_reset_removes_the_lines_of_its_home_from_the_bashrc_first() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    let other = "alias claude='gateway --home /srv/other/.gateway run claude'  # aumono-gateway";
    std::fs::write(&rc, format!("# mine\n{}\n{other}\n", bashrc_line_of(&home)))
        .expect("fixture: a bashrc");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (
            0,
            format!(
                "removed: lines of this home from {}\n{}",
                rc.display(),
                reset_done(&home, None)
            ),
            ""
        )
    );
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        format!("# mine\n{other}\n")
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If a line of its home cannot be removed, here because `~/.bashrc` is a symlink, `reset` deletes
/// nothing: exit 1, and the message has the line.
#[test]
fn e2e_reset_deletes_nothing_when_a_line_of_its_home_cannot_be_removed() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_tree(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    let line = bashrc_line_of(&home);
    let target = user.path().join("managed-bashrc");
    std::fs::write(&target, format!("{line}\n")).expect("fixture: the target");
    std::os::unix::fs::symlink(&target, &rc).expect("fixture: a symlink");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: it is a symbolic link - nothing was deleted\nhint:  \
                 remove the line yourself: {line}\n",
                rc.display()
            )
        )
    );
    assert_eq!(reset_tree(tmp.path()), before, "nothing deleted");
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        format!("{line}\n")
    );
}

/// If writing `~/.bashrc` fails, here because the account may not write in its directory, `reset`
/// deletes nothing: exit 1, the message says so and has the line, and `~/.bashrc` stays.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything; the command
/// creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_deletes_nothing_when_the_lines_of_its_home_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    let line = bashrc_line_of(&home);
    std::fs::write(&rc, format!("# mine\n{line}\n")).expect("fixture: a bashrc");
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o500))
        .expect("fixture: no write right");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: {} - nothing was deleted\nhint:  remove the line \
                 yourself: {line}\n",
                rc.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before, "nothing deleted");
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        format!("# mine\n{line}\n")
    );
}

/// If after removing the lines only syncing the directory of `~/.bashrc` fails, here for lack of
/// the right to read it, `reset` deletes nothing: exit 1, and the message says that the file was
/// written.
/// Fixture trap: the mode of `HOME` is restored before the cell checks anything; the command
/// creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_deletes_nothing_when_the_directory_of_the_bashrc_cannot_be_synced() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, format!("# mine\n{}\n", bashrc_line_of(&home))).expect("fixture: a bashrc");
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o300))
        .expect("fixture: no read right");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
    std::fs::set_permissions(user.path(), std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: {} was written, but syncing its directory failed: {}\n",
                rc.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before, "nothing deleted");
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# mine\n"
    );
}

/// If `HOME` is not an absolute path, `reset` finds neither `~/.bashrc` nor a `settings.json` and
/// deletes nothing.
#[test]
fn e2e_reset_without_an_absolute_home_variable_deletes_nothing() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_tree(tmp.path());
    let output = crate::test_support::output_of(
        std::process::Command::new(gateway_bin())
            .args(["reset", "--confirm"])
            .env_remove("HOME")
            .env("GATEWAY_HOME", &home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: run the gateway"),
        "gateway reset --confirm",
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
            "error: HOME must be an absolute path without '..' - cannot find ~/.bashrc, \
             ~/.claude/settings.json and ~/.config/Code/User/settings.json\nhint:  set HOME to \
             your home directory; nothing was deleted\n"
                .to_string()
        )
    );
    assert_eq!(reset_tree(tmp.path()), before, "nothing deleted");
}

/// The process wrapper of the home `home` with the program `program`, as `wrapper on claude` writes
/// it into `~/.claude/settings.json`: a JSON string whose content is the list without white space.
/// Fixture trap: the program and the home have no character that JSON escapes.
fn starter_of(program: &str, home: &Path) -> String {
    format!(
        r#""[\"{program}\",\"--home\",\"{}\",\"run\"]""#,
        home.display()
    )
}

/// A directory as `HOME` with `~/.claude/settings.json` = `content`; returns it with the path of
/// the file.
fn user_home_with_settings(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let claude = user.path().join(".claude");
    std::fs::create_dir(&claude).expect("fixture: ~/.claude");
    let file = claude.join("settings.json");
    std::fs::write(&file, content).expect("fixture: a settings file");
    (user, file)
}

/// `reset` removes the process wrapper of its home from `~/.claude/settings.json` before it deletes
/// the home, and says so; every other key stays.
#[test]
fn e2e_reset_removes_the_process_wrapper_of_its_home_first() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (user, file) = user_home_with_settings(&format!(
        r#"{{"model":"opus","processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    ));

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (
            0,
            format!(
                "removed: process wrapper of this home from {}\n{}",
                file.display(),
                reset_done(&home, None)
            ),
            ""
        )
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{\n  \"model\": \"opus\"\n}\n"
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If the process wrapper of its home cannot be removed, here because `settings.json` is a symlink,
/// `reset` deletes nothing: exit 1 with the message and the remedy.
#[test]
fn e2e_reset_deletes_nothing_when_the_process_wrapper_of_its_home_cannot_be_removed() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_tree(tmp.path());
    let (user, file) = user_home_with_settings("{}\n");
    let target = user.path().join("managed-settings.json");
    let mine = format!(
        r#"{{"processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );
    std::fs::write(&target, &mine).expect("fixture: the target");
    std::fs::remove_file(&file).expect("fixture: the file away");
    std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: it is a symbolic link - nothing was deleted\nhint:  \
                 remove the process wrapper of this home yourself\n",
                file.display()
            )
        )
    );
    assert_eq!(reset_tree(tmp.path()), before, "nothing deleted");
    assert_eq!(std::fs::read_to_string(&target).expect("the target"), mine);
}

/// If writing `settings.json` fails, here because the account may not write in `~/.claude`, `reset`
/// deletes nothing: exit 1, the message says so and names the remedy, and the file stays.
/// Fixture trap: the mode of `~/.claude` is restored before the cell checks anything; the command
/// creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_deletes_nothing_when_the_process_wrapper_of_its_home_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let mine = format!(
        r#"{{"processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );
    let (user, file) = user_home_with_settings(&mine);
    let claude = user.path().join(".claude");
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o500))
        .expect("fixture: no write right");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: {} - nothing was deleted\nhint:  remove the process \
                 wrapper of this home yourself\n",
                file.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before, "nothing deleted");
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
}

/// If after removing the process wrapper only syncing `~/.claude` fails, here for lack of the right
/// to read it, `reset` deletes nothing: exit 1, and the message says that the file was written.
/// Fixture trap: the mode of `~/.claude` is restored before the cell checks anything; the command
/// creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_deletes_nothing_when_the_directory_of_the_settings_file_cannot_be_synced() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let (user, file) = user_home_with_settings(&format!(
        r#"{{"model":"opus","processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    ));
    let claude = user.path().join(".claude");
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o300))
        .expect("fixture: no read right");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: {} was written, but syncing its directory failed: {}\n",
                file.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before, "nothing deleted");
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{\n  \"model\": \"opus\"\n}\n"
    );
}

/// If `~/.claude/settings.json` has the process wrapper of the home, the question at the terminal
/// names it; after `n` everything stays, the process wrapper included.
/// Fixture trap: as in `e2e_reset_at_a_terminal_changes_nothing_without_yes`.
#[test]
fn e2e_reset_at_a_terminal_names_the_process_wrapper_of_its_home_in_the_question() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let mine = format!(
        r#"{{"processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );
    let (user, file) = user_home_with_settings(&mine);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| "n\n".to_string()),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "Delete {} and everything in it, and the process wrapper of this home in {}? \
                 Copies of this folder and archives stored elsewhere with --archive-dir stay. A \
                 running daemon is stopped first. [y/N] aborted - nothing was deleted\n",
                home.display(),
                file.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
}

/// If the process wrapper of the home gets into `settings.json` during the question, which did not
/// name that file, `reset` deletes nothing after the yes: exit 1 with the message and the remedy,
/// and the home and the file stay.
/// Fixture trap: the process wrapper is written while the child waits at the question; the locks
/// that the command took do not count.
#[test]
fn e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let (user, file) = user_home_with_settings("{\"model\":\"opus\"}\n");
    let mine = format!(
        r#"{{"model":"opus","processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::write(&file, &mine).expect("fixture: the starter of the home");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "{}error: the process wrapper of this home was added to {} while reset was \
                 running\nhint:  run 'gateway reset' again; nothing was deleted\n",
                reset_question(&home),
                file.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
}

/// If lines of the home get into `~/.bashrc` during the question, which did not name that file,
/// `reset` deletes nothing after the yes: exit 1 with the message and the remedy, and the home and
/// the file stay.
/// Fixture trap: as in `e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs`.
#[test]
fn e2e_reset_refuses_lines_of_its_home_added_while_it_runs() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, "# mine\n").expect("fixture: a bashrc without a line of the home");
    let bashrc = format!("# mine\n{}\n", bashrc_line_of(&home));

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::write(&rc, &bashrc).expect("fixture: a line of the home");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "{}error: lines of this home were added to {} while reset was running\nhint:  \
                 run 'gateway reset' again; nothing was deleted\n",
                reset_question(&home),
                rc.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(std::fs::read_to_string(&rc).expect("the bashrc"), bashrc);
}

/// If the lines and the process wrapper that the question named are gone after it, `reset` deletes
/// the home without a line `removed:`; both files stay as they are then.
/// Fixture trap: as in `e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs`.
#[test]
fn e2e_reset_goes_on_when_named_entries_are_gone_after_the_question() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let (user, file) = user_home_with_settings(&format!(
        r#"{{"model":"opus","processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    ));
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, format!("# mine\n{}\n", bashrc_line_of(&home)))
        .expect("fixture: a bashrc with a line of the home");

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::write(&rc, "# mine\n").expect("fixture: the line away");
                std::fs::write(&file, "{\"model\":\"opus\"}\n").expect("fixture: the starter away");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout, stderr),
        (
            0,
            reset_done(&home, None),
            format!(
                "Delete {} and everything in it, and the lines of this home in {}, and the \
                 process wrapper of this home in {}? Copies of this folder and archives stored \
                 elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] ",
                home.display(),
                rc.display(),
                file.display()
            )
        )
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# mine\n"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{\"model\":\"opus\"}\n"
    );
}

/// If after removing the lines writing `settings.json` fails, here because the account may not
/// write in `~/.claude`, `reset` names the removed lines and says "nothing else was deleted": exit
/// 1, the home and the process wrapper stay, and the lines are gone.
/// Fixture trap: the mode of `~/.claude` is restored before the cell checks anything; the command
/// creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_names_the_removed_lines_when_the_process_wrapper_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let mine = format!(
        r#"{{"processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );
    let (user, file) = user_home_with_settings(&mine);
    let rc = user.path().join(".bashrc");
    std::fs::write(&rc, format!("# mine\n{}\n", bashrc_line_of(&home)))
        .expect("fixture: a bashrc with a line of the home");
    let claude = user.path().join(".claude");
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o500))
        .expect("fixture: no write right");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: rights back");

    assert_eq!(
        (code, stdout, stderr),
        (
            1,
            format!("removed: lines of this home from {}\n", rc.display()),
            format!(
                "error: cannot change {}: {} - nothing else was deleted\nhint:  remove the \
                 process wrapper of this home yourself\n",
                file.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before, "the home stays");
    assert_eq!(
        std::fs::read_to_string(&rc).expect("the bashrc"),
        "# mine\n",
        "the lines are removed"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine,
        "the starter stays"
    );
}

/// If `settings.json` becomes a symlink during the question, `reset` deletes nothing after the yes:
/// exit 1 with the message and the remedy; the target and the link stay.
/// Fixture trap: as in `e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs`.
#[test]
fn e2e_reset_refuses_a_settings_file_that_becomes_a_symlink_while_it_runs() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let mine = format!(
        r#"{{"processWrapper":{}}}"#,
        starter_of("/opt/gw/gateway", &home)
    );
    let (user, file) = user_home_with_settings(&mine);
    let target = user.path().join("managed-settings.json");
    std::fs::write(&target, &mine).expect("fixture: the target");

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::remove_file(&file).expect("fixture: the file away");
                std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "Delete {} and everything in it, and the process wrapper of this home in {}? \
                 Copies of this folder and archives stored elsewhere with --archive-dir stay. A \
                 running daemon is stopped first. [y/N] error: cannot change {}: it is a \
                 symbolic link - nothing was deleted\nhint:  remove the process wrapper of this \
                 home yourself\n",
                home.display(),
                file.display(),
                file.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(std::fs::read_to_string(&target).expect("the target"), mine);
    assert!(
        std::fs::symlink_metadata(&file)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
}

/// If `~/.bashrc` becomes a symlink during the question, `reset` deletes nothing after the yes:
/// exit 1, and the message has the line; the target and the link stay.
/// Fixture trap: as in `e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs`.
#[test]
fn e2e_reset_refuses_a_bashrc_that_becomes_a_symlink_while_it_runs() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let before = reset_state(tmp.path());
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let rc = user.path().join(".bashrc");
    let line = bashrc_line_of(&home);
    std::fs::write(&rc, format!("{line}\n")).expect("fixture: a bashrc with a line of the home");
    let target = user.path().join("managed-bashrc");
    std::fs::write(&target, format!("{line}\n")).expect("fixture: the target");

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::remove_file(&rc).expect("fixture: the bashrc away");
                std::os::unix::fs::symlink(&target, &rc).expect("fixture: a symlink");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "Delete {} and everything in it, and the lines of this home in {}? Copies of \
                 this folder and archives stored elsewhere with --archive-dir stay. A running \
                 daemon is stopped first. [y/N] error: cannot change {}: it is a symbolic link \
                 - nothing was deleted\nhint:  remove the line yourself: {line}\n",
                home.display(),
                rc.display(),
                rc.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(
        std::fs::read_to_string(&target).expect("the target"),
        format!("{line}\n")
    );
    assert!(
        std::fs::symlink_metadata(&rc)
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
}

/// A directory as `HOME` with `~/.config/Code/User/settings.json` = `content`; returns it with the
/// path of the file.
fn user_home_with_vscode_settings(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let user = crate::test_support::tempdir().expect("fixture: a home of the user");
    let folder = user.path().join(".config").join("Code").join("User");
    std::fs::create_dir_all(&folder).expect("fixture: ~/.config/Code/User");
    let file = folder.join("settings.json");
    std::fs::write(&file, content).expect("fixture: a settings file");
    (user, file)
}

/// The process wrapper of the home `home` in the settings of VS Code: the path of its start file as
/// a JSON string.
/// Fixture trap: the path has no character that JSON escapes.
fn vscode_value_of(home: &Path) -> String {
    format!("\"{}\"", home.join("process-wrapper").display())
}

/// Creates the start file in the home `home` as `vscode on` writes it, and returns the process
/// wrapper with its path ([`vscode_value_of`]).
fn start_file_in(home: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let start = home.join("process-wrapper");
    std::fs::write(
        &start,
        format!(
            "#!/bin/sh\nexec /opt/gw/gateway --home {} run \"$@\"\n",
            home.display()
        ),
    )
    .expect("fixture: the start file");
    std::fs::set_permissions(&start, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: 0700");
    vscode_value_of(home)
}

/// If the home has a start file, `reset` removes its process wrapper from
/// `~/.config/Code/User/settings.json` before it deletes the home, and says so; every other key
/// stays, and the start file goes with the home.
#[test]
fn e2e_reset_removes_the_vscode_wrapper_of_its_home_first() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let value = start_file_in(&home);
    let (user, file) = user_home_with_vscode_settings(&format!(
        r#"{{"editor.fontSize":14,"claudeCode.claudeProcessWrapper":{value}}}"#
    ));

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (
            0,
            format!(
                "removed: process wrapper of this home from {}\n{}",
                file.display(),
                reset_done(&home, None)
            ),
            ""
        )
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        "{\n  \"editor.fontSize\": 14\n}\n"
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// Without a start file in the home, `reset` does not read the settings of VS Code: even a file
/// that it could not change keeps every byte, with the process wrapper of the home, and the reset
/// succeeds.
#[test]
fn e2e_reset_reads_no_vscode_settings_without_a_start_file() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let mine = format!(
        "{{\n    // mine\n    \"claudeCode.claudeProcessWrapper\": {}\n}}\n",
        vscode_value_of(&home)
    );
    let (user, file) = user_home_with_vscode_settings(&mine);

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, None), "")
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If the process wrapper of its home cannot be removed, here because the `settings.json` of VS
/// Code is a symlink, `reset` deletes nothing: exit 1 with the message and the remedy.
#[test]
fn e2e_reset_deletes_nothing_when_the_vscode_wrapper_of_its_home_cannot_be_removed() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let value = start_file_in(&home);
    let before = reset_tree(tmp.path());
    let (user, file) = user_home_with_vscode_settings("{}\n");
    let target = user.path().join("managed-settings.json");
    let mine = format!(r#"{{"claudeCode.claudeProcessWrapper":{value}}}"#);
    std::fs::write(&target, &mine).expect("fixture: the target");
    std::fs::remove_file(&file).expect("fixture: the file away");
    std::os::unix::fs::symlink(&target, &file).expect("fixture: a symlink");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: it is a symbolic link - nothing was deleted\nhint:  \
                 remove the process wrapper of this home yourself\n",
                file.display()
            )
        )
    );
    assert_eq!(reset_tree(tmp.path()), before, "nothing deleted");
    assert_eq!(std::fs::read_to_string(&target).expect("the target"), mine);
}

/// If the `settings.json` of VS Code cannot be changed, here because of a comment, `reset` only
/// looks for the path of the start file in it. If the file names it, `reset` deletes nothing; if
/// the process wrapper was removed by hand and the comment is still there, `reset` succeeds and the
/// file keeps every byte.
#[test]
fn e2e_reset_passes_vscode_settings_it_cannot_change_without_the_wrapper_of_its_home() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let value = start_file_in(&home);
    let mine = format!("{{\n    // mine\n    \"claudeCode.claudeProcessWrapper\": {value}\n}}\n");
    let (user, file) = user_home_with_vscode_settings(&mine);
    let before = reset_tree(tmp.path());

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "error: cannot change {}: it is not a JSON object - nothing was deleted\nhint:  \
                 remove the process wrapper of this home yourself\n",
                file.display()
            )
        ),
        "with the entry"
    );
    assert_eq!(
        reset_tree(tmp.path()),
        before,
        "with the entry: nothing deleted"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );

    let left = "{\n    // mine\n    \"editor.fontSize\": 14\n}\n";
    std::fs::write(&file, left).expect("fixture: the entry removed by hand");

    let (code, stdout, stderr) =
        run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);

    assert_eq!(
        (code, stdout, stderr.as_str()),
        (0, reset_done(&home, None), ""),
        "the entry removed by hand"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        left
    );
    assert_eq!(reset_tree(tmp.path()), std::collections::BTreeMap::new());
}

/// If the `settings.json` of VS Code has the process wrapper of a home with a start file, the
/// question at the terminal names it; after `n` everything stays.
/// Fixture trap: as in `e2e_reset_at_a_terminal_changes_nothing_without_yes`.
#[test]
fn e2e_reset_at_a_terminal_names_the_vscode_wrapper_of_its_home_in_the_question() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let value = start_file_in(&home);
    let before = reset_state(tmp.path());
    let mine = format!(r#"{{"claudeCode.claudeProcessWrapper":{value}}}"#);
    let (user, file) = user_home_with_vscode_settings(&mine);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| "n\n".to_string()),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "Delete {} and everything in it, and the process wrapper of this home in {}? \
                 Copies of this folder and archives stored elsewhere with --archive-dir stay. A \
                 running daemon is stopped first. [y/N] aborted - nothing was deleted\n",
                home.display(),
                file.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
}

/// If the process wrapper of the home gets into the `settings.json` of VS Code during the question,
/// which did not name that file, `reset` deletes nothing after the yes: exit 1 with the message and
/// the remedy, and the home and the file stay.
/// Fixture trap: as in `e2e_reset_refuses_a_process_wrapper_of_its_home_added_while_it_runs`; the
/// start file is in the home before the question.
#[test]
fn e2e_reset_refuses_a_vscode_wrapper_of_its_home_added_while_it_runs() {
    let tmp = private_tempdir();
    let home = home_to_reset(tmp.path());
    let value = start_file_in(&home);
    let before = reset_state(tmp.path());
    let (user, file) = user_home_with_vscode_settings("{\"editor.fontSize\":14}\n");
    let mine = format!(r#"{{"editor.fontSize":14,"claudeCode.claudeProcessWrapper":{value}}}"#);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli_pty_dialog_with_home(
        &home,
        user.path(),
        &["reset"],
        "",
        vec![crate::cli::test_helpers::PtyStep {
            marker: "[y/N] ",
            answer: Box::new(|_| {
                std::fs::write(&file, &mine).expect("fixture: the value of the home");
                "y\n".to_string()
            }),
        }],
    );

    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            format!(
                "{}error: the process wrapper of this home was added to {} while reset was \
                 running\nhint:  run 'gateway reset' again; nothing was deleted\n",
                reset_question(&home),
                file.display()
            )
        )
    );
    assert_eq!(reset_state(tmp.path()), before);
    assert_eq!(
        std::fs::read_to_string(&file).expect("the settings file"),
        mine
    );
}

/// If writing the `settings.json` of VS Code fails, here because the account may not write in
/// `~/.config/Code/User`, `reset` names what it removed before that and what follows: "nothing was
/// deleted", or, after lines in `~/.bashrc` or a process wrapper in `~/.claude/settings.json`,
/// "nothing else was deleted"; exit 1, and the home and the process wrapper stay.
/// Fixture trap: the mode of `~/.config/Code/User` is restored before the cell checks anything; the
/// command creates the lock files ([`reset_state`]).
#[test]
fn e2e_reset_names_what_it_removed_when_the_vscode_settings_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    for (case, lines, claude) in [
        ("alone", false, false),
        ("after lines", true, false),
        ("after the claude wrapper", false, true),
    ] {
        let tmp = private_tempdir();
        let home = home_to_reset(tmp.path());
        let value = start_file_in(&home);
        let before = reset_state(tmp.path());
        let mine = format!(r#"{{"claudeCode.claudeProcessWrapper":{value}}}"#);
        let (user, file) = user_home_with_vscode_settings(&mine);
        let mut removed = String::new();
        if lines {
            let rc = user.path().join(".bashrc");
            std::fs::write(&rc, format!("{}\n", bashrc_line_of(&home))).expect("fixture: a bashrc");
            removed.push_str(&format!(
                "removed: lines of this home from {}\n",
                rc.display()
            ));
        }
        if claude {
            let folder = user.path().join(".claude");
            std::fs::create_dir(&folder).expect("fixture: ~/.claude");
            let settings = folder.join("settings.json");
            std::fs::write(
                &settings,
                format!(
                    r#"{{"processWrapper":{}}}"#,
                    starter_of("/opt/gw/gateway", &home)
                ),
            )
            .expect("fixture: the claude wrapper");
            removed.push_str(&format!(
                "removed: process wrapper of this home from {}\n",
                settings.display()
            ));
        }
        let folder = file.parent().expect("fixture: the folder").to_path_buf();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500))
            .expect("fixture: no write right");

        let (code, stdout, stderr) =
            run_cli_with_user_home(&home, user.path(), &["reset", "--confirm"]);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("fixture: rights back");

        let consequence = if lines || claude {
            "nothing else was deleted"
        } else {
            "nothing was deleted"
        };
        assert_eq!(
            (code, stdout, stderr),
            (
                1,
                removed,
                format!(
                    "error: cannot change {}: {} - {consequence}\nhint:  remove the process \
                     wrapper of this home yourself\n",
                    file.display(),
                    std::io::Error::from_raw_os_error(libc::EACCES)
                )
            ),
            "{case}"
        );
        assert_eq!(reset_state(tmp.path()), before, "{case}: the home stays");
        assert_eq!(
            std::fs::read_to_string(&file).expect("the settings file"),
            mine,
            "{case}: the value stays"
        );
    }
}
