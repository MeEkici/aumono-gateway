//! `reset`: which entries belong to the home, the question before it, the order in which they fall,
//! and what stays if one of them does not.
//! Included via `#[path]` in `cli_init_tests.rs` (`mod home_reset`). ⛔ PATH TRAP: `super::` is
//! `cli_init::tests` here, NOT `cli_init`.

use super::*;

/// Every entry that the gateway creates in the home belongs to the reset by its name and its kind:
/// the root file and the two locks it holds come last; before them the archive as a directory, the
/// socket as a socket, every other file, and every temporary file of a target of `atomic_write`.
/// Fixture trap: the names are literals; the faults are collected.
#[test]
fn the_reset_takes_every_entry_the_gateway_creates_in_the_home() {
    let mut cases: Vec<(String, EntryKind, HomeEntry)> = vec![
        ("key_root.bin".into(), EntryKind::File, HomeEntry::Last),
        ("gateway.lock".into(), EntryKind::File, HomeEntry::Last),
        ("audit.json.lock".into(), EntryKind::File, HomeEntry::Last),
        (
            "audit-archive".into(),
            EntryKind::Directory,
            HomeEntry::Archive,
        ),
        ("gateway.sock".into(), EntryKind::Socket, HomeEntry::Plain),
    ];
    for target in [
        "audit.json",
        "audit.anchor",
        "audit.json.rotate-tmp",
        "key_root.bin",
        "config.toml",
        "policy.json",
        "config.toml.bak",
        "policy.json.bak",
        "kill-switch.sig",
        "kill-switch.json",
        "pending-ks-op.json",
        "pending-secret-op.json",
        "secrets.gwss",
        "proxy-setting",
        "proxy-setting.next",
        "process-wrapper",
    ] {
        cases.push((
            format!("{target}.tmp.4711.0"),
            EntryKind::File,
            HomeEntry::Plain,
        ));
        if target != "key_root.bin" {
            cases.push((target.into(), EntryKind::File, HomeEntry::Plain));
        }
    }
    for name in [
        "gateway.pid",
        "gateway.abort",
        "binary.sha256",
        "audit.corrupted.json",
        "secrets.gwss.lock",
    ] {
        cases.push((name.into(), EntryKind::File, HomeEntry::Plain));
    }
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(name, kind, expected)| {
            let class = classify_home_entry(name, *kind);
            (class != *expected).then(|| format!("{name} {kind:?}: {class:?}, not {expected:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An entry with a foreign name, or with a known name and another kind, does not belong to the
/// reset; nor does a temporary file in another form, or one of a file that the gateway writes
/// without a temporary file. Fixture trap: the names are literals; the faults are collected.
#[test]
fn the_reset_takes_no_entry_of_another_name_or_kind() {
    let taken: Vec<String> = [
        ("key_root.bin", EntryKind::Directory),
        ("key_root.bin", EntryKind::Other),
        ("gateway.lock", EntryKind::Socket),
        ("audit.json.lock", EntryKind::Other),
        ("config.toml", EntryKind::Directory),
        ("config.toml", EntryKind::Other),
        ("secrets.gwss.lock", EntryKind::Socket),
        ("gateway.sock", EntryKind::File),
        ("gateway.sock", EntryKind::Directory),
        ("audit-archive", EntryKind::File),
        ("audit-archive", EntryKind::Other),
        ("notes.txt", EntryKind::File),
        ("key_root.salt", EntryKind::File),
        ("config.toml.bak.bak", EntryKind::File),
        ("CONFIG.TOML", EntryKind::File),
        ("gateway.pid.tmp.4711.0", EntryKind::File),
        ("audit.json.lock.tmp.4711.0", EntryKind::File),
        ("config.toml.tmp.x.0", EntryKind::File),
        ("config.toml.tmp.4711.0", EntryKind::Other),
        ("process-wrapper", EntryKind::Directory),
        ("process-wrapper", EntryKind::Other),
    ]
    .iter()
    .filter(|(name, kind)| classify_home_entry(name, *kind) != HomeEntry::Foreign)
    .map(|(name, kind)| format!("{name} {kind:?}"))
    .collect();
    assert!(taken.is_empty(), "{taken:#?}");
}

/// In the archive only a file with a name of the rotation belongs to the reset, and in the socket
/// directory only the socket. Fixture trap: the names are literals.
#[test]
fn the_reset_takes_in_the_archive_and_the_socket_directory_only_their_own_entries() {
    assert!(archive_entry_belongs(
        "audit-20261104T101500Z-7.json",
        EntryKind::File
    ));
    for (name, kind) in [
        ("audit-20261104T101500Z-7.json", EntryKind::Directory),
        ("audit-20261104T101500Z-7.json", EntryKind::Other),
        ("audit-20261104T101500Z-+7.json", EntryKind::File),
        ("notes.txt", EntryKind::File),
    ] {
        assert!(!archive_entry_belongs(name, kind), "{name} {kind:?}");
    }
    assert!(socket_dir_entry_belongs("gateway.sock", EntryKind::Socket));
    for (name, kind) in [
        ("gateway.sock", EntryKind::File),
        ("gateway.sock", EntryKind::Other),
        ("other.sock", EntryKind::Socket),
    ] {
        assert!(!socket_dir_entry_belongs(name, kind), "{name} {kind:?}");
    }
}

/// The question names the home and, where there is one, the socket directory next to it.
/// Fixture trap: the expected texts are literals.
#[test]
fn the_reset_question_names_the_socket_directory_where_it_lies() {
    let home = Path::new("/srv/gw/home");
    assert_eq!(
        reset_question(home, None, None, None, None),
        "Delete /srv/gw/home and everything in it? Copies of this folder and archives stored \
         elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
    assert_eq!(
        reset_question(
            home,
            Some(Path::new("/srv/gw/home.sock.d")),
            None,
            None,
            None
        ),
        "Delete /srv/gw/home and everything in it, and the socket directory /srv/gw/home.sock.d? \
         Copies of this folder and archives stored elsewhere with --archive-dir stay. A running \
         daemon is stopped first. [y/N] "
    );
}

/// If `~/.bashrc` has lines of the home, the question names them, without and with a socket
/// directory. Fixture trap: the expected texts are literals.
#[test]
fn the_reset_question_names_the_lines_of_the_home_in_the_bashrc() {
    let home = Path::new("/srv/gw/home");
    let rc = Some(Path::new("/home/user/.bashrc"));
    assert_eq!(
        reset_question(home, None, rc, None, None),
        "Delete /srv/gw/home and everything in it, and the lines of this home in \
         /home/user/.bashrc? Copies of this folder and archives stored elsewhere with \
         --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
    assert_eq!(
        reset_question(home, Some(Path::new("/srv/gw/home.sock.d")), rc, None, None),
        "Delete /srv/gw/home and everything in it, and the socket directory /srv/gw/home.sock.d, \
         and the lines of this home in /home/user/.bashrc? Copies of this folder and archives \
         stored elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
}

/// If `~/.claude/settings.json` or `~/.config/Code/User/settings.json` has the process wrapper of
/// the home, the question names it: each alone, and both behind the socket directory and the lines
/// in `~/.bashrc`. Fixture trap: the expected texts are literals.
#[test]
fn the_reset_question_names_the_process_wrapper_of_the_home() {
    let home = Path::new("/srv/gw/home");
    let settings = Some(Path::new("/home/user/.claude/settings.json"));
    let vscode = Some(Path::new("/home/user/.config/Code/User/settings.json"));
    assert_eq!(
        reset_question(home, None, None, settings, None),
        "Delete /srv/gw/home and everything in it, and the process wrapper of this home in \
         /home/user/.claude/settings.json? Copies of this folder and archives stored elsewhere \
         with --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
    assert_eq!(
        reset_question(home, None, None, None, vscode),
        "Delete /srv/gw/home and everything in it, and the process wrapper of this home in \
         /home/user/.config/Code/User/settings.json? Copies of this folder and archives stored \
         elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
    assert_eq!(
        reset_question(
            home,
            Some(Path::new("/srv/gw/home.sock.d")),
            Some(Path::new("/home/user/.bashrc")),
            settings,
            vscode
        ),
        "Delete /srv/gw/home and everything in it, and the socket directory /srv/gw/home.sock.d, \
         and the lines of this home in /home/user/.bashrc, and the process wrapper of this home \
         in /home/user/.claude/settings.json, and the process wrapper of this home in \
         /home/user/.config/Code/User/settings.json? Copies of this folder and archives stored \
         elsewhere with --archive-dir stay. A running daemon is stopped first. [y/N] "
    );
}

/// A `HOME` that does not exist: the reset finds neither a `~/.bashrc` nor a `settings.json`.
fn nonexistent_user_home() -> crate::cli_util::UserHome {
    crate::cli_util::UserHome::from_value(Some("/nonexistent".into()))
}

/// Only a real directory of the account counts as the socket directory: a missing one, a file, a
/// symlink to an own directory and a directory of another account do not. A place that cannot be
/// read is an error with the path. Fixture trap: the other account is the own UID + 1, since
/// without root the cell cannot create a directory of another account. As root the locked directory
/// does not stop the reading, and the cell turns red.
#[test]
fn only_a_real_directory_of_the_account_counts_as_the_socket_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::cli::test_helpers::private_tempdir();
    let own = dir.path().join("own");
    std::fs::create_dir(&own).expect("fixture: a directory");
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").expect("fixture: a file");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&own, &link).expect("fixture: a symlink");
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).expect("fixture: the locked directory");
    let uid = process_uid();

    assert_eq!(own_directory(&own, uid), Ok(true));
    for (path, uid) in [
        (own.clone(), uid.wrapping_add(1)),
        (file, uid),
        (link, uid),
        (dir.path().join("missing"), uid),
    ] {
        assert_eq!(own_directory(&path, uid), Ok(false), "{}", path.display());
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: no access");
    let inside = locked.join("x");
    let refused = own_directory(&inside, uid);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    assert_eq!(
        refused,
        Err(format!(
            "cannot inspect {}: {}",
            inside.display(),
            std::io::Error::from_raw_os_error(libc::EACCES)
        ))
    );
}

/// Makes a copy of the home `source`, which is set up, at `target` (0700), file by file with their
/// modes.
fn copy_home(source: &Path, target: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(target).expect("fixture: the copy of the home");
    std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: the mode of the copy");
    for entry in std::fs::read_dir(source).expect("fixture: read the home") {
        let entry = entry.expect("fixture: read an entry");
        std::fs::copy(entry.path(), target.join(entry.file_name())).expect("fixture: copy a file");
    }
}

/// Repeated resets leave no descriptor open, whether they succeed, are refused at a foreign entry
/// or fail at an entry. Fixture trap: the entries in `/proc/self/fd` are counted before and after
/// 50 runs of each of the three ways, so a leak adds up (50 for each way and descriptor). The homes
/// are copies of one that is set up, since an `init` in each run would compute the slow derivation
/// every time.
#[test]
fn repeated_resets_release_their_descriptors_on_every_path() {
    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("fixture: the descriptor directory")
            .count()
    }
    const ROUNDS: usize = 50;
    let source = changeable_home();
    let parent = crate::cli::test_helpers::private_tempdir();
    let refusing = ResetIo {
        remove_file: |path| removal_refused_at(path, "policy.json"),
        ..ResetIo::system()
    };

    let before = open_fds();
    for round in 0..ROUNDS {
        let done = parent.path().join(format!("done-{round}"));
        copy_home(source.path(), &done);
        assert_eq!(reset_in(&done, &ResetIo::system()).0, 0, "round {round}");
        let foreign = parent.path().join(format!("foreign-{round}"));
        copy_home(source.path(), &foreign);
        std::fs::write(foreign.join("notes.txt"), b"mine").expect("fixture: a foreign entry");
        assert_eq!(reset_in(&foreign, &ResetIo::system()).0, 1, "round {round}");
        let failing = parent.path().join(format!("failing-{round}"));
        copy_home(source.path(), &failing);
        assert_eq!(reset_in(&failing, &refusing).0, 1, "round {round}");
    }
    let after = open_fds();

    assert!(
        after < before + 25,
        "descriptor count grew from {before} to {after} over {ROUNDS} rounds of three paths - \
         a leak adds {ROUNDS} per path"
    );
}

/// `gateway reset --confirm` in a pipe on the home `dir` with the effects `io`; returns the exit
/// code and the lines of the direct output.
fn reset_in(dir: &Path, io: &ResetIo) -> (i32, Vec<(crate::report::Stream, String)>) {
    let home = rooted(dir);
    crate::report::capture_direct(|| cmd_reset(&home, false, io, true, &nonexistent_user_home()))
}

/// Removes a file; only for `name` it fails, with EACCES.
fn removal_refused_at(path: &Path, name: &str) -> std::io::Result<()> {
    if path.file_name() == Some(std::ffi::OsStr::new(name)) {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    std::fs::remove_file(path)
}

/// The entries of the home without the locks (`*.lock`): the name and, for a file, the content.
fn entries_without_locks(home: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(home)
        .expect("fixture: read the home")
        .map(|entry| {
            let entry = entry.expect("fixture: read an entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("fixture: a UTF-8 name");
            let kind = entry.file_type().expect("fixture: the kind of the entry");
            let bytes = if kind.is_file() {
                std::fs::read(entry.path()).expect("fixture: read the file")
            } else {
                Vec::new()
            };
            (name, bytes)
        })
        .filter(|(name, _)| !name.ends_with(".lock"))
        .collect()
}

/// If an entry before the root file cannot be deleted, the reset ends with exit 1, the entry and
/// the way to go on; the root file stays, and a second run deletes the rest and the home. Fixture
/// trap: only the removal of `policy.json` fails.
#[test]
fn a_reset_whose_entry_does_not_fall_keeps_the_key_root_file_and_runs_again() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        remove_file: |path| removal_refused_at(path, "policy.json"),
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(&format!(
                    "error: cannot delete {}: {cause}",
                    home.join("policy.json").display()
                )),
                on_stderr(
                    "hint:  fix the cause, then run 'gateway reset' again - it continues where it \
                     stopped"
                ),
            ]
        )
    );
    assert!(
        home.join("key_root.bin").is_file(),
        "the key root file stays"
    );
    assert!(
        home.join("policy.json").is_file(),
        "the refused entry stays"
    );

    let (code, lines) = reset_in(home, &ResetIo::system());

    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                on_stdout(&format!("deleted: {}", home.display())),
                on_stdout("next: gateway init"),
            ]
        )
    );
    assert!(!home.exists(), "the second run deletes the home");
}

/// If a lock that the reset holds cannot be deleted, the root file is gone already: exit 1 with the
/// entry and the folder, which the operator deletes by hand. Fixture trap: only the removal of
/// `gateway.lock` fails.
#[test]
fn a_reset_whose_lock_does_not_fall_leaves_the_rest_to_the_operator() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        remove_file: |path| removal_refused_at(path, "gateway.lock"),
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(&format!(
                    "error: cannot delete {}: {cause}",
                    home.join("gateway.lock").display()
                )),
                on_stderr(&format!(
                    "hint:  the folder is no longer a gateway home - delete what is left in it by \
                     hand: {}",
                    home.display()
                )),
            ]
        )
    );
    let left: std::collections::BTreeSet<String> = std::fs::read_dir(home)
        .expect("fixture: read the home")
        .map(|entry| {
            entry
                .expect("fixture: read an entry")
                .file_name()
                .into_string()
                .expect("fixture: a UTF-8 name")
        })
        .collect();
    assert_eq!(
        left,
        std::collections::BTreeSet::from([
            "audit.json.lock".to_string(),
            "gateway.lock".to_string()
        ])
    );
}

/// If the parent directory does not allow the empty home to be removed, the home stays, empty: exit
/// 0, and the message names it with the reason. Fixture trap: the home has neither an archive nor a
/// socket directory, so every removal of a directory is that of the home.
#[test]
fn a_reset_whose_home_cannot_be_removed_leaves_it_empty() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        remove_dir: |_| Err(std::io::Error::from_raw_os_error(libc::EACCES)),
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                on_stdout(&format!(
                    "deleted everything in {} - the folder stays: {cause}",
                    home.display()
                )),
                on_stdout("next: gateway init"),
            ]
        )
    );
    let mut left = std::fs::read_dir(home).expect("fixture: read the home");
    assert!(left.next().is_none(), "the home stays empty");
}

/// If there is an entry in the home again when it is removed, the root file is gone already: exit 1
/// with the folder, which the operator deletes by hand. Fixture trap: the removal reports ENOTEMPTY
/// without such an entry.
#[test]
fn a_reset_whose_home_fills_again_leaves_the_rest_to_the_operator() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        remove_dir: |_| Err(std::io::Error::from_raw_os_error(libc::ENOTEMPTY)),
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    let cause = std::io::Error::from_raw_os_error(libc::ENOTEMPTY);
    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(&format!("error: cannot delete {}: {cause}", home.display())),
                on_stderr(&format!(
                    "hint:  the folder is no longer a gateway home - delete what is left in it by \
                     hand: {}",
                    home.display()
                )),
            ]
        )
    );
}

/// If the home and its parent directory cannot be synced, the reset warns for each of them and
/// completes: exit 0, what is deleted is deleted.
#[test]
fn a_reset_whose_sync_fails_warns_and_completes() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        sync_parent: |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    let cause = std::io::Error::from_raw_os_error(libc::EIO);
    let warning = |deleted: &Path| {
        on_stderr(&format!(
            "warning: directory sync failed after deleting {}: {cause} - after a power loss \
             deleted entries can reappear",
            deleted.display()
        ))
    };
    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                warning(&home.join("key_root.bin")),
                warning(home),
                on_stdout(&format!("deleted: {}", home.display())),
                on_stdout("next: gateway init"),
            ]
        )
    );
    assert!(!home.exists(), "the home is deleted");
}

/// If an entry or the home disappears before the reset removes it, it counts as deleted: exit 0
/// with the usual message. Fixture trap: the removal really removes and then reports NotFound, as
/// if someone else had done it just before.
#[test]
fn a_reset_takes_entries_that_vanish_meanwhile_as_deleted() {
    let dir = changeable_home();
    let home = dir.path();
    let io = ResetIo {
        remove_file: |path| {
            std::fs::remove_file(path)?;
            if path.file_name() == Some(std::ffi::OsStr::new("policy.json")) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
            Ok(())
        },
        remove_dir: |path| {
            std::fs::remove_dir(path)?;
            Err(std::io::Error::from_raw_os_error(libc::ENOENT))
        },
        ..ResetIo::system()
    };

    let (code, lines) = reset_in(home, &io);

    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                on_stdout(&format!("deleted: {}", home.display())),
                on_stdout("next: gateway init"),
            ]
        )
    );
    assert!(!home.exists(), "the home is deleted");
}

/// An entry whose name is no UTF-8 is never from the gateway, in the home and in the archive: exit
/// 1, both are named (the path in quotes, the byte as `\xff`), and everything stays. Fixture trap:
/// the byte 0xFF is valid nowhere in UTF-8.
#[test]
fn a_reset_refuses_an_entry_whose_name_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let dir = changeable_home();
    let home = dir.path();
    let not_utf8 = std::ffi::OsStr::from_bytes(b"\xff");
    std::fs::write(home.join(not_utf8), b"mine").expect("fixture: a file in the home");
    let archive = home.join("audit-archive");
    std::fs::create_dir(&archive).expect("fixture: the archive");
    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: the mode of the archive");
    std::fs::write(archive.join(not_utf8), b"mine").expect("fixture: a file in the archive");

    let (code, lines) = reset_in(home, &ResetIo::system());

    assert_eq!(
        (code, lines),
        (
            1,
            vec![
                on_stderr(&format!(
                    "error: not created by the gateway: \"{}/audit-archive/\\xff\"",
                    home.display()
                )),
                on_stderr(&format!(
                    "error: not created by the gateway: \"{}/\\xff\"",
                    home.display()
                )),
                on_stderr(
                    "hint:  move these entries elsewhere, then run 'gateway reset' again; nothing \
                     was deleted"
                ),
            ]
        )
    );
    for path in [
        home.join(not_utf8),
        archive.join(not_utf8),
        home.join("config.toml"),
        home.join("key_root.bin"),
    ] {
        assert!(path.is_file(), "{} stays", path.display());
    }
}

/// If the archive cannot be read, the reset deletes nothing: exit 1 with the path and the reason.
/// Fixture trap: as root the locked archive does not stop the reading, and the cell turns red.
#[test]
fn a_reset_refuses_an_archive_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = changeable_home();
    let home = dir.path();
    let archive = home.join("audit-archive");
    std::fs::create_dir(&archive).expect("fixture: the archive");
    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: no access");

    let (code, lines) = reset_in(home, &ResetIo::system());

    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(&format!(
                "error: cannot read {}: {}; nothing was deleted",
                archive.display(),
                std::io::Error::from_raw_os_error(libc::EACCES)
            ))]
        )
    );
    assert!(home.join("key_root.bin").is_file(), "nothing is deleted");
}

/// If a running daemon does not stop, the reset ends before anything is deleted: exit 1 with the
/// answer of the daemon; everything stays, and only the lock that the reset has taken is new.
/// Fixture trap: the fake daemon ([`fake_daemon_that_refuses_to_stop`]) runs in the test process,
/// so the PID in the message is that of the test.
#[test]
fn a_daemon_that_does_not_stop_ends_the_reset_before_any_deletion() {
    let dir = changeable_home();
    let home = dir.path();
    let fake = fake_daemon_that_refuses_to_stop(home);
    let before = entries_without_locks(home);

    let (code, lines) = reset_in(home, &ResetIo::system());

    let pid = std::process::id();
    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(&format!(
                "error: daemon error on shutdown: connection limit reached (daemon pid {pid}; \
                 to stop it anyway: kill -TERM {pid})"
            ))]
        )
    );
    crate::test_support::finished_within(
        fake,
        std::time::Duration::from_secs(30),
        "the fake daemon",
    );
    assert_eq!(entries_without_locks(home), before);
}

/// The effects of the program remove only an empty directory: if there is an entry in it, the
/// directory and the entry stay.
#[test]
fn the_reset_removes_no_directory_that_holds_an_entry() {
    let dir = crate::cli::test_helpers::private_tempdir();
    let full = dir.path().join("full");
    std::fs::create_dir(&full).expect("fixture: a directory");
    std::fs::write(full.join("x"), b"x").expect("fixture: an entry in it");

    let removed = (ResetIo::system().remove_dir)(&full);

    assert_eq!(
        removed.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::DirectoryNotEmpty)
    );
    assert!(full.join("x").is_file(), "the entry stays");
}

/// The effects of the program sync the parent directory after the home is removed: if it cannot be
/// opened, the reset warns only about that and completes. Fixture trap: the home has a parent
/// directory of its own that cannot be read during the run; the home is checked before that.
#[test]
fn a_reset_syncs_the_parent_of_the_home() {
    let source = changeable_home();
    let parent = crate::cli::test_helpers::private_tempdir();
    let home = parent.path().join("home");
    copy_home(source.path(), &home);
    let proof = rooted(&home);

    let (code, lines) = crate::test_support::with_unsyncable_dir(parent.path(), || {
        crate::report::capture_direct(|| {
            cmd_reset(
                &proof,
                false,
                &ResetIo::system(),
                true,
                &nonexistent_user_home(),
            )
        })
    });

    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        (code, lines),
        (
            0,
            vec![
                on_stderr(&format!(
                    "warning: directory sync failed after deleting {}: {cause} - after a power \
                     loss deleted entries can reappear",
                    home.display()
                )),
                on_stdout(&format!("deleted: {}", home.display())),
                on_stdout("next: gateway init"),
            ]
        )
    );
    assert!(!home.exists(), "the home is deleted");
}

/// If a file in the archive or the archive itself cannot be deleted, the reset ends with exit 1,
/// the entry and the way to go on; the root file stays, and a second run deletes the rest and the
/// home. Fixture trap: each case has a home of its own with an archive, and only the removal of the
/// entry named fails. The faults are collected; without the root file there is no second run, since
/// the check of the home in it would panic and hide them.
#[test]
fn a_reset_whose_archive_does_not_fall_keeps_the_key_root_file_and_runs_again() {
    use std::os::unix::fs::PermissionsExt;
    let cases: [(&str, ResetIo); 2] = [
        (
            "audit-archive/audit-20261104T101500Z-7.json",
            ResetIo {
                remove_file: |path| removal_refused_at(path, "audit-20261104T101500Z-7.json"),
                ..ResetIo::system()
            },
        ),
        (
            "audit-archive",
            ResetIo {
                remove_dir: |path| {
                    if path.file_name() == Some(std::ffi::OsStr::new("audit-archive")) {
                        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
                    }
                    std::fs::remove_dir(path)
                },
                ..ResetIo::system()
            },
        ),
    ];
    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    let mut failures: Vec<String> = Vec::new();
    for (refused, io) in cases {
        let dir = changeable_home();
        let home = dir.path();
        let archive = home.join("audit-archive");
        std::fs::create_dir(&archive).expect("fixture: the archive");
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700))
            .expect("fixture: the mode of the archive");
        std::fs::write(archive.join("audit-20261104T101500Z-7.json"), b"{}\n")
            .expect("fixture: a file in the archive");
        let refused_path = home.join(refused);

        let first = reset_in(home, &io);

        let stopped = (
            1,
            vec![
                on_stderr(&format!(
                    "error: cannot delete {}: {cause}",
                    refused_path.display()
                )),
                on_stderr(
                    "hint:  fix the cause, then run 'gateway reset' again - it continues where it \
                     stopped",
                ),
            ],
        );
        if first != stopped {
            failures.push(format!("{refused}: first run {first:?}"));
        }
        if !refused_path.exists() {
            failures.push(format!("{refused}: the refused entry is gone"));
        }
        if !home.join("key_root.bin").is_file() {
            failures.push(format!("{refused}: the key root file is gone"));
            continue;
        }

        let second = reset_in(home, &ResetIo::system());

        let done = (
            0,
            vec![
                on_stdout(&format!("deleted: {}", home.display())),
                on_stdout("next: gateway init"),
            ],
        );
        if second != done {
            failures.push(format!("{refused}: second run {second:?}"));
        }
        if home.exists() {
            failures.push(format!("{refused}: the home stays"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// If the root file disappears before the reset holds `gateway.lock`, the reset ends with exit 1
/// and the message from reading it; nothing is deleted. Fixture trap: the home is checked before
/// the root file is removed, as before every command.
#[test]
fn a_reset_whose_key_root_file_vanishes_before_the_lock_deletes_nothing() {
    let dir = changeable_home();
    let home = dir.path();
    let proof = rooted(home);
    std::fs::remove_file(home.join("key_root.bin")).expect("fixture: the key root file vanishes");
    let before = entries_without_locks(home);

    let (code, lines) = crate::report::capture_direct(|| {
        cmd_reset(
            &proof,
            false,
            &ResetIo::system(),
            true,
            &nonexistent_user_home(),
        )
    });

    assert_eq!(
        (code, lines),
        (
            1,
            vec![on_stderr(&format!(
                "error: stat: {} (path: {})",
                std::io::Error::from_raw_os_error(libc::ENOENT),
                home.join("key_root.bin").display()
            ))]
        )
    );
    assert_eq!(entries_without_locks(home), before);
}

/// If the home or the socket directory next to it cannot be read, the reset deletes nothing: exit 1
/// with the place and the reason, and no lock appears in the home. Fixture trap: each case has a
/// home of its own with a socket directory; the home is checked before the mode is taken away. As
/// root a mode without any permission does not stop the reading, and the cell turns red. If the
/// place or the root file is gone after that, this is collected as a fault instead of reading it.
/// The faults are collected.
#[test]
fn a_reset_refuses_a_home_or_socket_directory_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    fn names(dir: &Path) -> std::collections::BTreeSet<String> {
        std::fs::read_dir(dir)
            .expect("fixture: read the home")
            .map(|entry| {
                entry
                    .expect("fixture: read an entry")
                    .file_name()
                    .into_string()
                    .expect("fixture: a UTF-8 name")
            })
            .collect()
    }
    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    let source = changeable_home();
    let mut failures: Vec<String> = Vec::new();
    for locked_name in ["home", "home.sock.d"] {
        let parent = crate::cli::test_helpers::private_tempdir();
        let home = parent.path().join("home");
        copy_home(source.path(), &home);
        std::fs::create_dir(parent.path().join("home.sock.d"))
            .expect("fixture: the socket directory");
        let locked = parent.path().join(locked_name);
        let before = names(&home);
        let proof = rooted(&home);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("fixture: no access");

        let result = crate::report::capture_direct(|| {
            cmd_reset(
                &proof,
                false,
                &ResetIo::system(),
                true,
                &nonexistent_user_home(),
            )
        });

        if locked.exists() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
                .expect("fixture: access restored");
        } else {
            failures.push(format!("{locked_name}: it is gone"));
        }
        let refused = (
            1,
            vec![on_stderr(&format!(
                "error: cannot read {}: {cause}; nothing was deleted",
                locked.display()
            ))],
        );
        if result != refused {
            failures.push(format!("{locked_name}: {result:?}"));
        }
        if !home.join("key_root.bin").is_file() {
            failures.push(format!("{locked_name}: the key root file is gone"));
            continue;
        }
        let after = names(&home);
        if after != before {
            failures.push(format!(
                "{locked_name}: entries {before:?} became {after:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
