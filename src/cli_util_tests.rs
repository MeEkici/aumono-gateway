//! The tests of `cli_util`, included via `#[path]` in `cli_util.rs` (`mod tests`; `super::` =
//! `cli_util`).

use super::*;
use crate::cli_provider::write_pid_file;

/// Whether the secret store is there when it is needed: only "needed AND missing" is an `Err`, for
/// every combination of the two. The text is pinned, since the start prints it unchanged
/// (I8, `cli_boot.rs::boot_i8_secrets`).
#[test]
fn check_secret_store_present_cells() {
    let cfg = |providers: Vec<crate::config::ProviderDescriptor>| crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers,
    };
    let needs = cfg(vec![crate::config::anthropic_descriptor()]);
    let none = cfg(vec![]);
    assert!(
        check_secret_store_present(false, &needs, false).is_err(),
        "needed + missing ⟹ Err"
    );
    assert!(
        check_secret_store_present(false, &needs, true).is_ok(),
        "needed + there ⟹ Ok"
    );
    assert!(
        check_secret_store_present(false, &none, false).is_ok(),
        "not needed + missing ⟹ Ok"
    );
    assert!(
        check_secret_store_present(true, &needs, false).is_ok(),
        "offline ⟹ never needed, also without the file"
    );
    assert_eq!(
        check_secret_store_present(false, &needs, false).unwrap_err(),
        "provider requiring credentials configured but no secrets found"
    );
}

// -- The directory of the home and its parents --

#[path = "cli_util_home_dir_tests.rs"]
mod home_dir;

// -- The root file and the setup of a home --

#[path = "cli_util_initialization_tests.rs"]
mod initialization;

// -- Reading files with a limit --

#[path = "cli_util_bounded_read_tests.rs"]
mod bounded_read;

// -- Whether a file is there (`file_present_fail_closed`) --

/// Makes a symlink LOOP with this name in the tempdir: every syscall that resolves the path gives
/// ELOOP. An insider with the same UID can make this error of stat trivially.
fn plant_symlink_loop(dir: &Path, name: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::os::unix::fs::symlink(&p, &p).expect("self-symlink must be creatable");
    p
}

/// The four cases one by one (in the setup of a home the error of the root file cannot be made
/// alone, see `examine_initialization_reports_an_unmeasurable_home`):
/// - a file: `Ok(true)`
/// - nothing: `Ok(false)`
/// - a DANGLING symlink: `Ok(true)`, since `lstat` counts the link itself
/// - a loop IN BETWEEN: `Err`
///
/// ⚠ A symlink to itself as the LAST part is "there" for `lstat`; ELOOP comes only if the loop has
/// to be walked through.
#[test]
fn e_file_present_fail_closed_all_four_answers() {
    let dir = crate::test_support::tempdir().unwrap();

    let real = dir.path().join("real");
    std::fs::write(&real, b"x").unwrap();
    assert_eq!(file_present_fail_closed(&real), Ok(true), "regular file");

    assert_eq!(
        file_present_fail_closed(&dir.path().join("missing")),
        Ok(false),
        "NotFound is the ONLY 'not configured' answer"
    );

    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
    assert_eq!(
        file_present_fail_closed(&dangling),
        Ok(true),
        "dangling symlink counts as present — its broken target must fail later, loudly"
    );

    let loop_dir = plant_symlink_loop(dir.path(), "loopdir");
    let entry = loop_dir.join("entry");
    assert_eq!(
        file_present_fail_closed(&entry),
        Err(at_path(UNDECIDABLE, libc::ELOOP, &entry))
    );
}

/// How the message begins if it stays open whether a path exists.
const UNDECIDABLE: &str = "cannot determine whether the path exists";

// -- The PID file and the probe of the daemon --

/// What `write_pid_file` writes `read_pid_file` reads back: the number of the process and the time
/// now.
#[test]
fn b1_1_pid_file_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    write_pid_file(dir.path()).unwrap();
    let (pid, epoch_secs) = read_pid_file(dir.path()).unwrap();
    // The number is the own one.
    assert_eq!(pid, std::process::id(), "PID mismatch after roundtrip");
    // The time is at most 5 s back.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        epoch_secs <= now && epoch_secs >= now.saturating_sub(5),
        "epoch_secs {epoch_secs} not near now {now}"
    );
}

/// The counterpart: every other format is refused with its reason. If `read_pid_file` accepted any
/// format, the cell above would tell nothing.
#[test]
fn b1_1_counterproof_corrupt_formats_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(PID_FILE);
    let reason = |content: &str| {
        std::fs::write(&path, content).expect("fixture: write the pid file");
        read_pid_file(dir.path()).expect_err("a corrupt pid file must be refused")
    };

    // The wrong separator.
    assert_eq!(
        reason("1234:5678\n"),
        "invalid pid: invalid digit found in string"
    );

    // Only the number, no time.
    assert_eq!(reason("1234\n"), "pid file missing epoch");

    // Three fields, one too many.
    assert_eq!(reason("1234 5678 9999\n"), "pid file has unexpected fields");

    // An empty file, or only white space.
    assert_eq!(reason(""), "pid file empty");
    assert_eq!(reason(" \n"), "pid file empty");

    // No numbers.
    assert_eq!(
        reason("abc 5678\n"),
        "invalid pid: invalid digit found in string"
    );
    assert_eq!(
        reason("1234 abc\n"),
        "invalid epoch: invalid digit found in string"
    );

    // No file.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        read_pid_file(dir.path()).expect_err("a missing pid file must be refused"),
        "pid file: file not found"
    );
}

/// The names of the socket and the PID file in the home: operators, the manual and every running
/// installation know them by exactly these names.
#[test]
fn socket_and_pid_file_names_are_pinned() {
    assert_eq!(SOCKET_FILE, "gateway.sock");
    assert_eq!(PID_FILE, "gateway.pid");
}

/// Without the directory the PID file is an `Err`; `cli_boot_run.rs::write_pid_file_fail_closed`
/// then ends the start.
#[test]
fn b1_2_write_fails_on_missing_dir() {
    let result = write_pid_file(std::path::Path::new(
        "/tmp/nonexistent_gateway_pid_test_dir_xyzzy",
    ));
    assert!(result.is_err(), "write to nonexistent dir must fail");
}

/// If the directory cannot be synced after writing, the PID file fails with the cause and the path,
/// and the file is removed again.
///
/// Fixture trap: `test_support::with_unsyncable_dir` needs a path of plain ASCII here, or the
/// message would sanitize it.
#[test]
fn a_pid_file_whose_directory_cannot_be_synced_fails_and_is_removed_again() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");

    let result = crate::test_support::with_unsyncable_dir(&sub, || write_pid_file(&sub).map(drop));

    assert_eq!(
        result,
        Err(format!(
            "fsync dir: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EACCES),
            sub.join(PID_FILE).display()
        ))
    );
    assert!(crate::test_support::entry_names(&sub).is_empty());
}

/// Without a socket no daemon runs; with one that listens (the next cell) it does.
#[test]
fn b1_3_no_socket_not_running() {
    let dir = crate::test_support::tempdir().unwrap();
    assert!(
        !is_daemon_running(crate::test_support::checked_home(dir.path())),
        "no socket → must report not running"
    );
}

#[test]
fn b1_3_active_socket_running() {
    let dir = crate::test_support::tempdir().unwrap();
    let sock_path = dir.path().join(SOCKET_FILE);
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    assert!(
        is_daemon_running(crate::test_support::checked_home(dir.path())),
        "active socket → must report running"
    );
}

/// A valid PID file without a socket is no running daemon: `is_daemon_running` asks only the
/// socket. Whether the daemon that wrote the file lives is for `cli_stop.rs::daemon_of_pid_file`.
#[test]
fn b1_3_counterproof_pid_file_without_socket_not_running() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::write(
        dir.path().join(PID_FILE),
        format!("{} 1000000000\n", std::process::id()),
    )
    .unwrap();
    assert_eq!(
        read_pid_file(dir.path()),
        Ok((std::process::id(), 1_000_000_000)),
        "fixture: the pid file is valid"
    );

    assert!(!is_daemon_running(crate::test_support::checked_home(
        dir.path()
    )));
}

/// `remove_pid_file` removes the file.
#[test]
fn b1_4_remove_deletes_file() {
    let dir = crate::test_support::tempdir().unwrap();
    write_pid_file(dir.path()).unwrap();
    assert!(
        dir.path().join(PID_FILE).exists(),
        "PID file must exist after write"
    );
    remove_pid_file(dir.path()).expect("the pid file is removed");
    assert!(
        !dir.path().join(PID_FILE).exists(),
        "PID file must not exist after remove"
    );
}

/// Removing a missing file is no error.
#[test]
fn b1_4_counterproof_remove_missing_no_panic() {
    let dir = crate::test_support::tempdir().unwrap();
    remove_pid_file(dir.path()).expect("a missing pid file is no error");
}

/// A second write fails, since the file is created with `create_new` (O_EXCL): a PID file that is
/// there is never overwritten.
#[test]
fn b1_5_o_excl_prevents_overwrite() {
    let dir = crate::test_support::tempdir().unwrap();
    write_pid_file(dir.path()).unwrap();
    let err = write_pid_file(dir.path());
    assert!(err.is_err(), "second write must fail due to O_EXCL");
}

/// A corrupt PID file is removed like any other, and then the new one can be written; left in place
/// it would block the write (`create_new`). The start removes it in this order
/// (`cli_boot.rs::remove_pid_file_of_last_run`, after I8 and before I10).
#[test]
fn b1_5b_corrupt_pid_file_cleaned_before_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let pid_path = dir.path().join(PID_FILE);

    // A corrupt PID file.
    std::fs::write(&pid_path, "CORRUPT_DATA\n").unwrap();
    assert!(pid_path.exists(), "corrupt file must exist");

    // It cannot be read.
    assert!(read_pid_file(dir.path()).is_err());

    // No daemon runs.
    assert!(!is_daemon_running(crate::test_support::checked_home(
        dir.path()
    )));

    // It can be removed.
    remove_pid_file(dir.path()).expect("the corrupt pid file is removed");
    assert!(!pid_path.exists(), "corrupt file must be cleaned up");

    // After that the new one can be written.
    write_pid_file(dir.path()).unwrap();
    let (pid, _) = read_pid_file(dir.path()).unwrap();
    assert_eq!(pid, std::process::id());
}

/// A number above `i32::MAX` is refused: no process can have it. The number goes to the operator in
/// `kill -TERM <pid>` (`cli_stop.rs::report_silent_daemon`), so it has to be one of a process.
#[test]
fn b1_6_pid_exceeding_i32_max_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    let bad_pid = (i32::MAX as u64) + 1; // 2147483648
    std::fs::write(dir.path().join(PID_FILE), format!("{bad_pid} 1000\n")).unwrap();
    assert!(
        read_pid_file(dir.path()).is_err(),
        "a PID above i32::MAX must be rejected"
    );
}

/// The limit itself, `i32::MAX`, is accepted.
#[test]
fn b1_6_counterproof_pid_at_i32_max_accepted() {
    let dir = crate::test_support::tempdir().unwrap();
    let max_pid = i32::MAX as u32; // 2147483647
    std::fs::write(dir.path().join(PID_FILE), format!("{max_pid} 1000\n")).unwrap();
    let (pid, _) = read_pid_file(dir.path()).unwrap();
    assert_eq!(pid, max_pid, "PID == i32::MAX must be accepted");
}

/// 0 is refused: for `kill` it means the own process group.
#[test]
fn b1_6_counterproof_pid_zero_rejected() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::write(dir.path().join(PID_FILE), "0 1000\n").unwrap();
    assert!(
        read_pid_file(dir.path()).is_err(),
        "PID 0 must be rejected: for kill it means the own process group"
    );
}

// -- `AbsolutePath` (I-36) --
// The paths "", "." and "  " are all not absolute, and "  " is not empty either, so a check for an
// empty text alone would miss white space. `AbsolutePath::new` reads no environment; for that there
// are the `resolve_home_*` cells below, and for the way through `cli.rs::run` the `e2e_i36_*` cells
// in `cli_home_path_tests.rs`.

/// The message for a refused path of the home, built as in `cli.rs::run`.
fn absolute_path_error(raw: &std::path::Path) -> String {
    AbsolutePath::new(raw, "home directory")
        .err()
        .expect("the path must be rejected")
}

/// The empty path; only white space is in `absolute_path_diagnoses_are_discriminant`.
#[test]
fn absolute_path_empty_rejected() {
    let err = absolute_path_error(std::path::Path::new(""));
    assert_eq!(err, "home directory is empty");
}

/// A `..` anywhere in an absolute path is refused, since a walk over the parents knows no step
/// back.
#[test]
fn absolute_path_parent_component_rejected() {
    let err = absolute_path_error(std::path::Path::new("/tmp/a/../b"));
    assert_eq!(
        err,
        "home directory must not contain '..', got '/tmp/a/../b'"
    );
}

/// What passes: `...` and `..x` are names and no steps back, and `.` falls away when the path is
/// split; "/" is the shortest absolute path; whether the path exists is not checked (`init` creates
/// the directory).
#[test]
fn absolute_path_accepts_names_that_only_resemble_a_parent_step() {
    let absent = "/nonexistent/gw-i36-probe";
    for raw in ["/tmp/.../b", "/tmp/..x/b", "/tmp/./b", "/", absent] {
        assert!(
            AbsolutePath::new(std::path::Path::new(raw), "home directory").is_ok(),
            "{raw} must pass"
        );
    }
}

/// A path that is no UTF-8 neither panics nor counts as "empty"; a relative one is refused as not
/// absolute.
#[test]
fn absolute_path_non_utf8_relative_rejected() {
    use std::os::unix::ffi::OsStrExt;
    let raw = std::ffi::OsStr::from_bytes(b"\xff\xfe");
    let err = absolute_path_error(std::path::Path::new(raw));
    assert_eq!(
        err,
        format!(
            "home directory must be an absolute path, got '{}'",
            crate::sanitize::sanitize_path_display(std::path::Path::new(raw))
        )
    );
}

/// The counterpart: no UTF-8 but absolute is `Ok`. For the home the program never has such a path
/// (the arguments and `resolve_home` give only UTF-8), but for `HOME` it can
/// (`UserHome::from_value`).
#[test]
fn absolute_path_non_utf8_absolute_accepted() {
    use std::os::unix::ffi::OsStrExt;
    let raw = std::ffi::OsStr::from_bytes(b"/\xff\xfe");
    assert!(AbsolutePath::new(std::path::Path::new(raw), "home directory").is_ok());
}

/// Every kind is refused with its own message. White space alone counts as empty and not as
/// relative. "." always exists, and if it passed, the working directory would become the home. "~"
/// is resolved by the shell and never here.
#[test]
fn absolute_path_diagnoses_are_discriminant() {
    let relative = |raw: &str| format!("home directory must be an absolute path, got '{raw}'");
    for (raw, refused) in [
        ("  ", "home directory is empty".to_string()),
        (".", relative(".")),
        ("foo/bar", relative("foo/bar")),
        ("~/gateway", relative("~/gateway")),
        (
            "/a/../b",
            "home directory must not contain '..', got '/a/../b'".to_string(),
        ),
    ] {
        assert_eq!(absolute_path_error(std::path::Path::new(raw)), refused);
    }
}

/// I-26: the path in the message goes through `sanitize_path_display`, so control bytes (ESC) never
/// reach stderr raw, for a relative path as for one with `..`.
#[test]
fn absolute_path_error_sanitizes_control_bytes() {
    for raw in ["\x1b[31mevil", "/a/../\x1b[31mevil"] {
        let err = absolute_path_error(std::path::Path::new(raw));
        assert!(!err.contains('\x1b'), "raw ESC must not leak: {err:?}");
    }
}

// -- The home from the environment (`resolve_home_with`) --
// The environment comes in as fixed pairs and not from the process. The rule: GATEWAY_HOME
// unchanged, then HOME/.gateway, then USERPROFILE/.gateway; an empty HOME or USERPROFILE counts as
// not set.

/// `resolve_home_with` with exactly these variables.
fn resolve_from(vars: &[(&str, &std::ffi::OsStr)]) -> Result<std::path::PathBuf, String> {
    resolve_home_with(|name| {
        vars.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_os_string())
    })
}

#[test]
fn resolve_home_takes_gateway_home_unchanged_before_home_and_userprofile() {
    use std::ffi::OsStr;
    use std::path::PathBuf;
    assert_eq!(
        resolve_from(&[
            ("GATEWAY_HOME", OsStr::new("/gw")),
            ("HOME", OsStr::new("/h")),
            ("USERPROFILE", OsStr::new("/u")),
        ]),
        Ok(PathBuf::from("/gw"))
    );
    assert_eq!(
        resolve_from(&[
            ("HOME", OsStr::new("/h")),
            ("USERPROFILE", OsStr::new("/u"))
        ]),
        Ok(PathBuf::from("/h/.gateway"))
    );
    // Empty is set: it goes through, and `AbsolutePath::new` refuses it.
    assert_eq!(
        resolve_from(&[("GATEWAY_HOME", OsStr::new("")), ("HOME", OsStr::new("/h"))]),
        Ok(PathBuf::from(""))
    );
}

#[test]
fn resolve_home_takes_home_before_userprofile_and_skips_an_empty_value() {
    use std::ffi::OsStr;
    use std::path::PathBuf;
    // The shortest value that is not empty counts as set.
    assert_eq!(
        resolve_from(&[("HOME", OsStr::new("/")), ("USERPROFILE", OsStr::new("/u"))]),
        Ok(PathBuf::from("/.gateway"))
    );
    assert_eq!(
        resolve_from(&[("HOME", OsStr::new("")), ("USERPROFILE", OsStr::new("/u"))]),
        Ok(PathBuf::from("/u/.gateway"))
    );
    assert_eq!(
        resolve_from(&[("USERPROFILE", OsStr::new("/u"))]),
        Ok(PathBuf::from("/u/.gateway"))
    );
}

#[test]
fn resolve_home_without_a_usable_source_is_refused() {
    use std::ffi::OsStr;
    let refused: Result<std::path::PathBuf, String> =
        Err("HOME or USERPROFILE must be set - cannot determine state directory".to_string());
    assert_eq!(resolve_from(&[]), refused);
    assert_eq!(
        resolve_from(&[("HOME", OsStr::new("")), ("USERPROFILE", OsStr::new(""))]),
        refused
    );
}

/// Nothing falls silently through to the next source: an invalid value is an error that names the
/// variable. A lower source is not read while a higher one counts.
#[test]
fn resolve_home_refuses_a_non_utf8_source_by_name() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let invalid = OsStr::from_bytes(b"\xff\xfe");
    let refused = |name: &str| -> Result<std::path::PathBuf, String> {
        Err(format!(
            "environment variable {name} is set but not valid UTF-8"
        ))
    };
    assert_eq!(
        resolve_from(&[
            ("GATEWAY_HOME", invalid),
            ("HOME", OsStr::new("/h")),
            ("USERPROFILE", OsStr::new("/u")),
        ]),
        refused("GATEWAY_HOME")
    );
    assert_eq!(
        resolve_from(&[("HOME", invalid), ("USERPROFILE", OsStr::new("/u"))]),
        refused("HOME")
    );
    assert_eq!(
        resolve_from(&[("USERPROFILE", invalid)]),
        refused("USERPROFILE")
    );
    assert_eq!(
        resolve_from(&[("GATEWAY_HOME", OsStr::new("/gw")), ("HOME", invalid)]),
        Ok(std::path::PathBuf::from("/gw"))
    );
}

/// `UserHome` takes only an absolute path without `..`, even one that is no UTF-8; `~/.bashrc` is
/// then in it, and otherwise there is none.
#[test]
fn user_home_takes_an_absolute_path_without_parent_steps() {
    use super::UserHome;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    assert_eq!(
        UserHome::from_value(Some(OsString::from("/home/u"))).bashrc(),
        Some(std::path::PathBuf::from("/home/u/.bashrc"))
    );
    assert_eq!(
        UserHome::from_value(Some(OsString::from_vec(b"/h\xff".to_vec()))).bashrc(),
        Some(std::path::PathBuf::from(OsString::from_vec(
            b"/h\xff/.bashrc".to_vec()
        )))
    );
    for value in [
        None,
        Some(""),
        Some("   "),
        Some("home/u"),
        Some("/home/../u"),
    ] {
        assert_eq!(
            UserHome::from_value(value.map(OsString::from)).bashrc(),
            None,
            "{value:?}"
        );
    }
}

/// The probe finds a daemon at the hardened socket too, in the sibling directory `<dir>.sock.d/`
/// (I-16).
/// ⛔ Without the sibling a second `start` would take a hardened daemon for gone, and only the lock
/// on its PID file (I-16) would keep `bind_unix` from clearing away its LIVE socket (doc of
/// `connect_running_daemon`).
#[test]
fn is_daemon_running_detects_hardened_socket_path() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let sock_dir = parent.path().join("home.sock.d");
    std::fs::create_dir(&sock_dir).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(sock_dir.join(SOCKET_FILE)).unwrap();

    assert!(
        is_daemon_running(crate::test_support::checked_home(&dir)),
        "a daemon listening on the hardened sibling socket dir must be detected — \
             otherwise a second start steals its socket"
    );
}

/// The stop of the daemon by `gateway add` and `remove` reaches a hardened daemon;
/// `connect_running_daemon` is the ONE source of the places of the socket for it.
/// ⛔ With a path of its own in the stop, `add` and `remove` would abort in the hardened mode
/// although the daemon lives.
#[test]
fn connect_running_daemon_reaches_hardened_socket() {
    let parent = crate::test_support::tempdir().unwrap();
    let dir = parent.path().join("home");
    std::fs::create_dir(&dir).unwrap();
    let sock_dir = parent.path().join("home.sock.d");
    std::fs::create_dir(&sock_dir).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(sock_dir.join(SOCKET_FILE)).unwrap();

    assert!(
        connect_running_daemon(crate::test_support::checked_home(&dir)).is_ok(),
        "the daemon-stop path must reach a daemon on the hardened sibling socket"
    );
}

/// A path without a name (`/`, a `..` at the end, the empty path) has no sibling for the socket,
/// and the caller gets `None`; a path with a name has one, also with a `/` at the end.
#[test]
fn hardened_socket_dir_none_without_name_or_parent() {
    use std::path::Path;
    assert_eq!(
        hardened_socket_dir(Path::new("/")),
        None,
        "root has neither name nor parent"
    );
    assert_eq!(
        hardened_socket_dir(Path::new("/x/..")),
        None,
        "dot-dot tail has no file_name even though a parent exists \
             (isolates the file_name term)"
    );
    assert_eq!(
        hardened_socket_dir(Path::new("")),
        None,
        "empty path must not derive a sibling"
    );
    // The counterpart: a path with a name, with and without a `/` at the end.
    assert_eq!(
        hardened_socket_dir(Path::new("/home/x")),
        Some(std::path::PathBuf::from("/home/x.sock.d")),
        "regular dir must derive the sibling"
    );
    assert_eq!(
        hardened_socket_dir(Path::new("/home/x/")),
        Some(std::path::PathBuf::from("/home/x.sock.d")),
        "trailing slash must not change the derivation"
    );
}

/// The path of the socket in each mode: `SOCKET_FILE` in the home (simple) or in the sibling
/// `<name>.sock.d` (hardened). The directory is spelled without a `.` or `/` at the end, and a home
/// without a name has no hardened one. Fixture trap: `Path` compares components (`/x/.` equals
/// `/x`), so the cell compares the spelling byte for byte (`as_os_str`).
#[test]
fn a_socket_path_lies_in_the_home_or_beside_it() {
    use std::path::Path;
    for spelling in ["/srv/gw/home", "/srv/gw/home/.", "/srv/gw/home/"] {
        let home = AbsolutePath::new(Path::new(spelling), "fixture home")
            .expect("fixture: the home is absolute");
        let simple = SocketPath::simple(home);
        assert_eq!(
            simple.dir().as_path().as_os_str(),
            "/srv/gw/home",
            "{spelling}"
        );
        assert_eq!(
            simple.path().as_os_str(),
            "/srv/gw/home/gateway.sock",
            "{spelling}"
        );
        let hardened = SocketPath::hardened(home).expect("a named home has a sibling");
        assert_eq!(
            hardened.dir().as_path().as_os_str(),
            "/srv/gw/home.sock.d",
            "{spelling}"
        );
        assert_eq!(
            hardened.path().as_os_str(),
            "/srv/gw/home.sock.d/gateway.sock",
            "{spelling}"
        );
    }
    let root = AbsolutePath::new(Path::new("/"), "fixture home").expect("fixture: absolute");
    assert!(
        SocketPath::hardened(root).is_none(),
        "the root has no name, so no sibling"
    );
}

/// The probe reaches the socket of both modes: a socket at `SocketPath::path` of the home or of its
/// sibling takes the connection of `connect_running_daemon`, so bind and probe name the same path.
/// Fixture trap: without a socket the probe fails; only the bound one makes it succeed.
#[test]
fn the_daemon_probe_reaches_the_socket_of_either_mode() {
    let base = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = base.path().join("home");
    std::fs::create_dir(&home).expect("fixture: the home");
    let checked = AbsolutePath::new(&home, "fixture home").expect("fixture: absolute");
    assert!(
        connect_running_daemon(checked).is_err(),
        "fixture: without a socket the probe fails"
    );

    let simple = SocketPath::simple(checked);
    let listener = std::os::unix::net::UnixListener::bind(simple.path())
        .expect("fixture: bind the simple socket");
    assert!(
        connect_running_daemon(checked).is_ok(),
        "the probe reaches the simple socket"
    );
    drop(listener);
    std::fs::remove_file(simple.path()).expect("fixture: remove the simple socket");

    let hardened = SocketPath::hardened(checked).expect("fixture: a named home");
    std::fs::create_dir(hardened.dir().as_path()).expect("fixture: the sibling");
    let _listener = std::os::unix::net::UnixListener::bind(hardened.path())
        .expect("fixture: bind the hardened socket");
    assert!(
        connect_running_daemon(checked).is_ok(),
        "the probe reaches the hardened socket"
    );
}

/// A home without a name (`/`) has no hardened place: the probe reports the error of the simple
/// one. Fixture trap: there must be no `gateway.sock` in `/`; the cell checks that itself.
#[test]
fn the_daemon_probe_of_a_home_without_name_reports_the_simple_candidate() {
    let root = crate::test_support::checked_home(std::path::Path::new("/"));
    assert!(
        !std::path::Path::new("/").join(SOCKET_FILE).exists(),
        "fixture: no socket under the root"
    );

    let err = connect_running_daemon(root).expect_err("no daemon listens under the root");

    assert_eq!(
        err,
        format!(
            "cannot connect to daemon: {}",
            std::io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
}

// -- Paths inside of error values --

use crate::test_support::{assert_ascii_and_sink_stable, UMLAUT_DIR};

/// `ReadError::Io` contains a path, and every type that wraps it depends on its text
/// (`SecretStoreError::Io`, `ConfigError::Io` and more).
///
/// ⛔ Fixture trap: the path MUST have a character that is no ASCII: the written-out form (`\u{fc}`)
/// shows that the display for paths wrote it. A plain path looks the same after every filter, and
/// the cell would measure nothing. The error comes from a symlink to itself: `canonicalize`
/// resolves the last part too, and ELOOP is not `NotFound`, so it is `Io`. That works as root as
/// well, unlike a mode of 0o000.
#[test]
fn read_error_io_text_is_ascii_and_stable_at_the_sink() {
    let dir = crate::test_support::tempdir().unwrap();
    let umlaut_dir = dir.path().join(UMLAUT_DIR);
    std::fs::create_dir(&umlaut_dir).unwrap();
    let looped = plant_symlink_loop(&umlaut_dir, "cycle");

    let err = read_file_bounded(&looped, 1024).unwrap_err();
    assert!(
        matches!(err, ReadError::Io(_)),
        "ELOOP must land in the Io arm, got: {err:?}"
    );
    assert_ascii_and_sink_stable(&err.to_string());
}

/// The same for the `open` of `read_file_bounded`: here `canonicalize` succeeds, the open fails
/// (EACCES), and the text contains the CANONICAL path and not the one handed in.
///
/// ⛔ Fixture trap: for root the kernel ignores the mode 0o000, and the open would succeed; so as
/// root the cell is skipped and says so (as `secret_store_tests.rs::skip_if_root`). The mode is
/// restored before the asserts.
#[test]
fn read_error_io_open_arm_text_is_ascii_and_stable_at_the_sink() {
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    if unsafe { libc::getuid() } == 0 {
        eprintln!("test skipped — running as root, chmod permissions ignored");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let umlaut_dir = dir.path().join(UMLAUT_DIR);
    std::fs::create_dir(&umlaut_dir).unwrap();
    let unreadable = umlaut_dir.join("file");
    std::fs::write(&unreadable, b"x").unwrap();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();

    let err = read_file_bounded(&unreadable, 1024).unwrap_err();
    let text = err.to_string();
    // Restored before the asserts.
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert!(
        matches!(err, ReadError::Io(_)),
        "EACCES on open must land in the Io arm, got: {err:?}"
    );
    assert_ascii_and_sink_stable(&text);
}

/// The texts of the faults of a home without a path in them are ASCII: the filter in
/// `report_home_fault` leaves them unchanged, and the path is added sanitized.
#[test]
fn home_fault_texts_are_ascii_and_stable_at_the_sink() {
    let texts = [
        StateDirFault::Missing.to_string(),
        StateDirFault::NotExaminable(std::io::ErrorKind::NotADirectory).to_string(),
        StateDirFault::Symlink.to_string(),
        StateDirFault::NotDirectory.to_string(),
        StateDirFault::Mode(0o755).to_string(),
        StateDirFault::Owner {
            found: 1000,
            expected: 1001,
        }
        .to_string(),
        InitHomeFault::Gate(StateDirFault::Symlink).to_string(),
        InitHomeFault::Unreadable(std::io::ErrorKind::PermissionDenied).to_string(),
        InitHomeFault::NotEmpty.to_string(),
        InitHomeFault::Prepare(std::io::ErrorKind::PermissionDenied).to_string(),
        InitHomeFault::Unsettled(InitTarget::Absent).to_string(),
        InitHomeFault::Unsettled(InitTarget::EmptyDirectory { mode: 0o755 }).to_string(),
    ];
    for text in texts {
        assert!(
            text.bytes().all(|b| (0x20..=0x7E).contains(&b)),
            "a fault text must be printable ASCII only, got: {text:?}"
        );
        assert_eq!(
            text,
            crate::sanitize::sanitize_cli_echo(&text),
            "the filter at the sink must leave a fault text unchanged"
        );
    }
}

/// Other errors of `cli_util` with a path in their text: `AbsolutePath::new`, `write_file_0600`,
/// `read_key_root` and `file_present_fail_closed`. Each has asserts of its own, so it shows which
/// one breaks.
///
/// ⛔ Fixture trap: `file_present_fail_closed` needs the loop IN BETWEEN; a symlink to itself as the
/// last part is there for `lstat` (`Ok`) and gives no ELOOP.
#[test]
fn cli_util_string_error_texts_are_ascii_and_stable_at_the_sink() {
    let dir = crate::test_support::tempdir().unwrap();
    let umlaut_dir = dir.path().join(UMLAUT_DIR);
    std::fs::create_dir(&umlaut_dir).unwrap();

    // (1) `AbsolutePath::new`: a relative path, without an errno.
    let relative = std::path::PathBuf::from(UMLAUT_DIR).join("home");
    let err = AbsolutePath::new(&relative, "home directory")
        .err()
        .expect("relative home must be rejected");
    assert_eq!(
        err,
        format!(
            "home directory must be an absolute path, got '{}'",
            crate::sanitize::sanitize_path_display(&relative)
        )
    );
    assert_ascii_and_sink_stable(&err);

    // (2) `write_file_0600`: `create_new` on a file that exists gives EEXIST.
    let taken = umlaut_dir.join("taken");
    std::fs::write(&taken, b"x").unwrap();
    let err = write_file_0600(&taken, b"y").expect_err("create_new on existing must fail");
    assert_eq!(err, at_path("open", libc::EEXIST, &taken));
    assert_ascii_and_sink_stable(&err);

    // (3) `read_key_root`: a missing file gives ENOENT at `stat`.
    let absent = umlaut_dir.join("no-key-root");
    let err = read_key_root(&absent)
        .err()
        .expect("a missing key root file must fail")
        .to_string();
    assert_eq!(err, at_path("stat", libc::ENOENT, &absent));
    assert_ascii_and_sink_stable(&err);

    // (4) `file_present_fail_closed`: ELOOP in between.
    let loop_dir = plant_symlink_loop(&umlaut_dir, "loop");
    let below = loop_dir.join("below");
    let err = file_present_fail_closed(&below).expect_err("ELOOP must not be folded into `absent`");
    assert_eq!(err, at_path(UNDECIDABLE, libc::ELOOP, &below));
    assert_ascii_and_sink_stable(&err);

    // (5) Above the cap: only there does the comparison at the sink show that the text was filtered
    //     where it is built. A name of 1100 characters cannot be created: each of the four calls
    //     fails at it or before it.
    let long_name = "x".repeat(1100);
    let long = umlaut_dir.join(&long_name);
    let texts = [
        AbsolutePath::new(
            &std::path::PathBuf::from(UMLAUT_DIR).join(&long_name),
            "home directory",
        )
        .err(),
        write_file_0600(&long, b"y").err(),
        read_key_root(&long).err().map(|fault| fault.to_string()),
        file_present_fail_closed(&loop_dir.join(&long_name)).err(),
    ];
    for text in texts {
        let text = text.expect("each call fails at the long path");
        assert!(
            text.len() > 1024,
            "fixture: the text must reach the cap, got {} bytes",
            text.len()
        );
        assert_ascii_and_sink_stable(&text);
    }
}

/// A path inside of a text goes FIRST through `sanitize_path_display` and then through the filter
/// for bytes. Only this order writes a BiDi override out as ONE character (`\u{202e}`);
/// `Path::display()` would let it through, and the filter for bytes would turn it into three bytes
/// of hex (`0xe20x800xae`; in UTF-8, RFC 3629, U+202E is E2 80 AE).
///
/// ⛔ Only this cell covers the inner filter.
#[test]
fn embedded_path_keeps_the_path_aware_filter_before_the_byte_filter() {
    let dir = crate::test_support::tempdir().unwrap();
    // U+202E RIGHT-TO-LEFT OVERRIDE can make a terminal show another text than there is.
    let bidi_dir = dir.path().join("pr\u{202E}f");
    std::fs::create_dir(&bidi_dir).unwrap();
    let looped = plant_symlink_loop(&bidi_dir, "cycle");

    let text = read_file_bounded(&looped, 1024).unwrap_err().to_string();
    let shown = format!("\"{}/pr\\u{{202e}}f/cycle\"", dir.path().display());
    assert_eq!(
        text,
        format!(
            "canonicalize: {} (path: {shown})",
            std::io::Error::from_raw_os_error(libc::ELOOP)
        )
    );
    assert!(
        !text.contains("0xe20x80"),
        "the Cf char must NOT arrive as hex — the path-aware filter ran too late: {text}"
    );
}

/// The CAUSE survives the cap, since it comes first and the path after it.
///
/// ⛔ Fixture trap: the text MUST go beyond the cap of 1024, or nothing is cut and the cell measures
/// nothing. So the path is longer than that (6 times 200 characters, each below NAME_MAX 255, all
/// below PATH_MAX). The text is cut where it is built (`SafeDetail::new`); filtering it again at
/// the sink changes nothing.
#[test]
fn read_error_io_keeps_the_cause_when_a_long_path_exhausts_the_cap() {
    let dir = crate::test_support::tempdir().unwrap();
    let segment = "x".repeat(200);
    let mut deep = dir.path().to_path_buf();
    for _ in 0..6 {
        deep.push(&segment);
    }
    std::fs::create_dir_all(&deep).unwrap();
    let looped = plant_symlink_loop(&deep, "cycle");
    assert!(
        looped.as_os_str().len() > 1024,
        "fixture must exceed the echo cap to be discriminating"
    );

    let err = read_file_bounded(&looped, 1024).unwrap_err();
    // What every sink does before the output: `sanitize_cli_echo(&e.to_string())`.
    let at_sink = crate::sanitize::sanitize_cli_echo(&err.to_string());
    assert!(
        at_sink.starts_with(&format!(
            "canonicalize: {} (path: ",
            std::io::Error::from_raw_os_error(libc::ELOOP)
        )),
        "the cause must survive the cap, got: {at_sink}"
    );
}

/// The message of `step` at `path` if the system refuses with `errno`.
fn at_path(step: &str, errno: i32, path: &Path) -> String {
    format!(
        "{step}: {} (path: {})",
        std::io::Error::from_raw_os_error(errno),
        crate::sanitize::sanitize_path_display(path)
    )
}
