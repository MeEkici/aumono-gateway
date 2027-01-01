//! The tests of `cli_home`, included via `#[path]` in `cli_home.rs` (`mod tests`; `super::` =
//! `cli_home`): the command `home restrict` at the built program, and its core for each fault of
//! the home, each kind of root file and of folder of the archives, and a file system that does not
//! set or keep a mode.

use std::cell::RefCell;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::*;
use crate::cli::test_helpers::{
    abs, assert_line, home_refusal, init_stdin, run_cli, MISSING_HINT, MODE_HINT, SYMLINK_HINT,
};

/// The command of these cells.
const RESTRICT: &[&str] = &["home", "restrict"];
/// What `status` and every other command say about a home with the mode 0755.
const OPEN_HOME: &str = "gateway home has mode 0755, expected 0700";
/// The lines of the command for a home with 0755 and a root file with 0644.
const HOME_LINE: &str = "home: restricted to the own account (mode 0755 -> 0700)\n";
const KEY_ROOT_LINE: &str = "key_root.bin: restricted to the own account (mode 0644 -> 0600)\n";
/// The folder of the archives in a home, and the line of the command for it with 0755.
const ARCHIVES: &str = "audit-archive";
const ARCHIVES_LINE: &str = "audit-archive: restricted to the own account (mode 0755 -> 0700)\n";

/// The mode of `path` itself, masked with 0o777; a symlink is not followed.
fn mode_of(path: &Path) -> u32 {
    let meta = std::fs::symlink_metadata(path).expect("fixture: the path is there");
    meta.permissions().mode() & 0o777
}

/// Sets the mode of `path`.
fn set(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("fixture: the mode changes");
}

/// A home that `init` has set up at the built program, in a directory of its own.
fn initialized_home() -> (tempfile::TempDir, PathBuf) {
    let tmp = crate::test_support::tempdir().expect("fixture: a directory of the cell");
    let home = tmp.path().join("home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    (tmp, home)
}

/// A home that is set up, with the mode 0755 and a root file with 0644, as after a copy from a
/// medium without modes; control: `status` refuses it for the mode of the home.
fn copied_home() -> (tempfile::TempDir, PathBuf) {
    let (tmp, home) = initialized_home();
    set(&home.join("key_root.bin"), 0o644);
    set(&home, 0o755);
    let (code, _, stderr) = run_cli(&home, &["status"], "");
    assert_eq!(
        (code, stderr),
        (1, home_refusal(OPEN_HOME, &home, MODE_HINT)),
        "control: status refuses the open home"
    );
    (tmp, home)
}

/// At the built program: on a home with 0755 and a root file with 0644 the command sets 0700
/// and 0600, names both with the mode before, and writes nothing to stderr. The root file keeps
/// its content, and after that `status` accepts the home.
#[test]
fn e2e_home_restrict_closes_an_open_home_and_its_root_file() {
    let (_tmp, home) = copied_home();
    let root = home.join("key_root.bin");
    let content = std::fs::read(&root).expect("fixture: the root file");

    let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");

    assert_eq!(
        (code, stdout, stderr),
        (0, format!("{HOME_LINE}{KEY_ROOT_LINE}"), String::new())
    );
    assert_eq!((mode_of(&home), mode_of(&root)), (0o700, 0o600));
    assert_eq!(
        std::fs::read(&root).expect("the root file is readable"),
        content,
        "the root file keeps its content"
    );
    let (code, stdout, stderr) = run_cli(&home, &["status"], "");
    assert_eq!(code, 0, "status accepts the home: {stderr}");
    assert_line(&stdout, "home:          initialized");
}

/// The line with the passphrase of the cells, for a command with the key.
fn passphrase_line() -> String {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    format!("{pass}\n")
}

/// At the built program: a home as after a copy from a medium without modes also has a folder of
/// the archives with 0755. The command sets it to 0700 after the home and the root file and names
/// all three; after that `audit rotate` archives into it. Control: before the command the
/// rotation refuses the folder for its mode and archives nothing.
#[test]
fn e2e_home_restrict_closes_the_folder_of_the_archives_too() {
    let (_tmp, home) = initialized_home();
    let archives = home.join(ARCHIVES);
    std::fs::create_dir(&archives).expect("fixture: the folder of the archives");
    set(&archives, 0o755);
    let (code, _, stderr) = run_cli(&home, &["audit", "rotate"], &passphrase_line());
    assert!(
        code == 1 && stderr.contains("mode 0755, expected 0700"),
        "control: the rotation refuses the open folder: {code}: {stderr}"
    );
    set(&home.join("key_root.bin"), 0o644);
    set(&home, 0o755);

    let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");

    assert_eq!(
        (code, stdout, stderr),
        (
            0,
            format!("{HOME_LINE}{KEY_ROOT_LINE}{ARCHIVES_LINE}"),
            String::new()
        )
    );
    assert_eq!(mode_of(&archives), 0o700);
    let (code, _, stderr) = run_cli(&home, &["audit", "rotate"], &passphrase_line());
    assert_eq!(code, 0, "the rotation archives into the folder: {stderr}");
    let archived = std::fs::read_dir(&archives)
        .expect("the folder is readable")
        .count();
    assert_eq!(archived, 1, "one archive is in the folder");
}

/// At the built program: a folder of the archives that is a symlink is left as it is, and so is
/// its target; the home is restricted, and the command names only that. Fixture trap: the link
/// is made BEFORE the home gets its mode.
#[test]
fn e2e_home_restrict_leaves_a_folder_of_the_archives_that_is_a_symlink_and_its_target() {
    let (tmp, home) = home_with(0o700, None);
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).expect("fixture: the target");
    set(&outside, 0o755);
    std::os::unix::fs::symlink(&outside, home.join(ARCHIVES)).expect("fixture: the link");
    set(&home, 0o755);

    let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, HOME_LINE, ""),
        "only the home is restricted"
    );
    assert_eq!((mode_of(&home), mode_of(&outside)), (0o700, 0o755));
}

/// At the built program: on a home that passes its checks there is nothing to do, and no mode
/// changes; a second call after a first one that restricted says the same.
#[test]
fn e2e_home_restrict_has_nothing_to_do_on_a_restricted_home() {
    let (_tmp, home) = initialized_home();
    let root = home.join("key_root.bin");
    for round in ["after init", "again"] {
        let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (0, "nothing to restrict\n", ""),
            "{round}"
        );
        assert_eq!((mode_of(&home), mode_of(&root)), (0o700, 0o600), "{round}");
    }

    let (_tmp, copied) = copied_home();
    let (code, _, stderr) = run_cli(&copied, RESTRICT, "");
    assert_eq!(code, 0, "fixture: the first call restricts: {stderr}");
    let (code, stdout, stderr) = run_cli(&copied, RESTRICT, "");
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, "nothing to restrict\n", ""),
        "the second call after one that restricted"
    );
}

/// At the built program: a fault of the home that a mode does not mend stays a refusal with the
/// diagnosis and the remedy of the home, and nothing is created or changed: a path that does not
/// exist, a symlink, and a home below a directory that other accounts can change.
#[test]
fn e2e_home_restrict_refuses_what_a_mode_does_not_mend_and_touches_nothing() {
    let tmp = crate::test_support::tempdir().expect("fixture: a directory of the cell");

    let absent = tmp.path().join("absent");
    let (code, stdout, stderr) = run_cli(&absent, RESTRICT, "");
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            home_refusal("gateway home does not exist", &absent, MISSING_HINT)
        ),
        "a path that does not exist"
    );
    assert!(!absent.exists(), "nothing is created");

    let real = tmp.path().join("real");
    std::fs::create_dir(&real).expect("fixture: the real directory");
    set(&real, 0o755);
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: the symlink");
    let (code, stdout, stderr) = run_cli(&link, RESTRICT, "");
    assert_eq!(
        (code, stdout.as_str(), stderr),
        (
            1,
            "",
            home_refusal("gateway home is a symbolic link", &link, SYMLINK_HINT)
        ),
        "a symlink"
    );
    assert_eq!(
        mode_of(&real),
        0o755,
        "the target of the symlink keeps its mode"
    );

    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).expect("fixture: the shared parent");
    set(&shared, 0o777);
    let below = shared.join("home");
    std::fs::create_dir(&below).expect("fixture: the home below it");
    set(&below, 0o755);
    let (code, stdout, stderr) = run_cli(&below, RESTRICT, "");
    assert_eq!((code, stdout.as_str()), (1, ""), "an open parent: {stderr}");
    assert!(
        stderr.contains("can be changed by other accounts")
            && stderr.contains(crate::cli_util::PARENT_REMEDY),
        "the diagnosis and the remedy of the parent: {stderr}"
    );
    assert_eq!(
        (mode_of(&below), mode_of(&shared)),
        (0o755, 0o777),
        "below an open parent nothing is set"
    );
}

/// At the built program: the grammar is exactly `home restrict`. One word less, one more, or
/// another one gives the usage line, and the open home keeps its modes.
#[test]
fn e2e_home_restrict_takes_exactly_its_two_words() {
    let (_tmp, home) = copied_home();
    let forms: [&[&str]; 4] = [
        &["home"],
        &["home", "restrict", "now"],
        &["home", "restrict", "--confirm"],
        &["home", "close"],
    ];
    for form in forms {
        let (code, stdout, stderr) = run_cli(&home, form, "");
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (1, "", "usage: gateway home restrict\n"),
            "{form:?}"
        );
        assert_eq!(
            (mode_of(&home), mode_of(&home.join("key_root.bin"))),
            (0o755, 0o644),
            "{form:?}: nothing is set"
        );
    }
}

/// At the built program: a root file that is a symlink is left as it is, and so is its target;
/// the home is restricted, and the command names only that. Fixture trap: the home needs no
/// setup for this command; the link is made BEFORE the home gets its mode.
#[test]
fn e2e_home_restrict_leaves_a_root_file_that_is_a_symlink_and_its_target() {
    let (tmp, home) = home_with(0o700, None);
    let outside = tmp.path().join("outside.bin");
    std::fs::write(&outside, b"root").expect("fixture: the target");
    set(&outside, 0o644);
    std::os::unix::fs::symlink(&outside, home.join("key_root.bin")).expect("fixture: the link");
    set(&home, 0o755);

    let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, HOME_LINE, ""),
        "only the home is restricted"
    );
    assert_eq!((mode_of(&home), mode_of(&outside)), (0o700, 0o644));
}

/// At the built program: the command connects to no daemon. A socket that listens in the open
/// home gets no connection, and the home is restricted all the same.
#[test]
fn e2e_home_restrict_connects_to_no_socket_in_the_home() {
    let tmp = crate::test_support::tempdir().expect("fixture: a directory of the cell");
    let home = tmp.path().join("home");
    std::fs::create_dir(&home).expect("fixture: the home");
    let checked = crate::test_support::checked_home(&home);
    let socket = crate::cli_util::SocketPath::simple(checked);
    let listener = std::os::unix::net::UnixListener::bind(socket.path())
        .expect("fixture: a listening socket in the home");
    listener
        .set_nonblocking(true)
        .expect("fixture: the listener does not wait");
    set(&home, 0o755);

    let (code, stdout, stderr) = run_cli(&home, RESTRICT, "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (0, HOME_LINE, ""),
        "the home is restricted"
    );
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the command connected to the socket: {other:?}"),
    }
}

/// The account of the cells.
fn own() -> u32 {
    crate::cli_util::process_uid()
}

/// A home with the mode `home_mode` in a directory of the cell, with a root file with the mode
/// `key_mode` in it if there is one. Fixture trap: the file is written BEFORE the home gets its
/// mode, since a home without the right to write takes no file.
fn home_with(home_mode: u32, key_mode: Option<u32>) -> (tempfile::TempDir, PathBuf) {
    let tmp = crate::test_support::tempdir().expect("fixture: a directory of the cell");
    let home = tmp.path().join("home");
    std::fs::create_dir(&home).expect("fixture: the home");
    if let Some(mode) = key_mode {
        let root = home.join(KEY_ROOT_FILE);
        std::fs::write(&root, b"root").expect("fixture: the root file");
        set(&root, mode);
    }
    set(&home, home_mode);
    (tmp, home)
}

/// The setter of the program, which also notes each call.
fn noting(calls: &RefCell<Vec<(PathBuf, u32)>>) -> impl Fn(&Path, u32) -> std::io::Result<()> + '_ {
    move |path, mode| {
        calls.borrow_mut().push((path.to_path_buf(), mode));
        set_mode(path, mode)
    }
}

/// The core sets exactly the modes that differ, the home before the root file, and names each
/// mode before; where both are right it sets nothing. At each bound: one bit more, the owner
/// without the right to write, and a home that the owner cannot enter, where the root file is
/// only reached once the home is set.
#[test]
fn restrict_home_sets_each_mode_that_differs_and_names_the_one_before() {
    let cases: [(u32, Option<u32>); 7] = [
        (0o755, Some(0o644)),
        (0o700, Some(0o600)),
        (0o700, Some(0o640)),
        (0o750, None),
        (0o701, Some(0o601)),
        (0o500, Some(0o400)),
        (0o600, Some(0o644)),
    ];
    for (home_mode, key_mode) in cases {
        let what = format!("{home_mode:04o} · {key_mode:?}");
        let (_tmp, home) = home_with(home_mode, key_mode);
        let root = home.join(KEY_ROOT_FILE);
        let calls = RefCell::new(Vec::new());

        let restricted = restrict_home(abs(&home), own(), noting(&calls));

        let home_before = (home_mode != 0o700).then_some(home_mode);
        let key_before = key_mode.filter(|mode| *mode != 0o600);
        assert_eq!(
            restricted,
            Ok(Restricted {
                home: home_before,
                key_root: key_before,
                archives: None
            }),
            "{what}"
        );
        let expected: Vec<(PathBuf, u32)> = home_before
            .map(|_| (home.clone(), 0o700))
            .into_iter()
            .chain(key_before.map(|_| (root.clone(), 0o600)))
            .collect();
        assert_eq!(
            *calls.borrow(),
            expected,
            "{what}: the calls, in their order"
        );
        assert_eq!(mode_of(&home), 0o700, "{what}: the home");
        if key_mode.is_some() {
            assert_eq!(mode_of(&root), 0o600, "{what}: the root file");
        }
    }
}

/// The core sets the folder of the archives to 0700 after the home and the root file, and names
/// its mode before; a folder with 0700 and a missing one are nothing to do. At each bound: one bit
/// more, the owner without the right to write, and a folder that the owner cannot enter.
#[test]
fn restrict_home_sets_the_folder_of_the_archives_last() {
    let cases: [(Option<u32>, Option<u32>); 6] = [
        (Some(0o755), Some(0o755)),
        (Some(0o701), Some(0o701)),
        (Some(0o500), Some(0o500)),
        (Some(0o600), Some(0o600)),
        (Some(0o700), None),
        (None, None),
    ];
    for (mode, before) in cases {
        let what = mode.map_or("missing".to_owned(), |mode| format!("{mode:04o}"));
        let (_tmp, home) = home_with(0o700, Some(0o644));
        let archives = home.join(ARCHIVES);
        if let Some(mode) = mode {
            std::fs::create_dir(&archives).expect("fixture: the folder of the archives");
            set(&archives, mode);
        }
        set(&home, 0o755);
        let calls = RefCell::new(Vec::new());

        let restricted = restrict_home(abs(&home), own(), noting(&calls));

        assert_eq!(
            restricted,
            Ok(Restricted {
                home: Some(0o755),
                key_root: Some(0o644),
                archives: before
            }),
            "{what}"
        );
        let two = [(home.clone(), 0o700), (home.join(KEY_ROOT_FILE), 0o600)];
        let third = before.map(|_| (archives.clone(), 0o700));
        let expected: Vec<(PathBuf, u32)> = two.into_iter().chain(third).collect();
        assert_eq!(*calls.borrow(), expected, "{what}: in this order");
        if mode.is_some() {
            assert_eq!(mode_of(&archives), 0o700, "{what}");
        } else {
            assert!(!archives.exists(), "a missing folder is not created");
        }
    }
}

/// The folder of the archives is taken only as a directory of the account: a symlink to an open
/// directory and an open file under its name are left as they are, and so is the target of the
/// symlink. For the owner the pair: the same directory counts for its own account and not for
/// another one.
#[test]
fn restrict_home_takes_the_folder_of_the_archives_only_as_a_directory_of_the_account() {
    let (tmp, linked) = home_with(0o700, None);
    let target = tmp.path().join("target");
    std::fs::create_dir(&target).expect("fixture: the target");
    set(&target, 0o755);
    std::os::unix::fs::symlink(&target, linked.join(ARCHIVES)).expect("fixture: the link");
    let (_tmp, with_file) = home_with(0o700, None);
    std::fs::write(with_file.join(ARCHIVES), b"x").expect("fixture: a file");
    set(&with_file.join(ARCHIVES), 0o644);
    let calls = RefCell::new(Vec::new());
    for home in [&linked, &with_file] {
        assert_eq!(
            restrict_home(abs(home), own(), noting(&calls)),
            Ok(Restricted {
                home: None,
                key_root: None,
                archives: None
            }),
            "{}",
            home.display()
        );
    }
    assert!(calls.borrow().is_empty(), "neither is set: {calls:?}");
    assert_eq!(
        (mode_of(&target), mode_of(&with_file.join(ARCHIVES))),
        (0o755, 0o644),
        "the target of the symlink and the file keep their modes"
    );

    let folder = Entry::archives(&target);
    assert_eq!(
        own_mode(&folder, own()),
        Ok(Some(0o755)),
        "its own directory"
    );
    assert_eq!(own_mode(&folder, own() + 1), Ok(None), "another account");
}

/// Every fault of the home but its mode stays a refusal, and nothing is set: another owner, a
/// path that does not exist, a symlink, a file, and a parent that other accounts can change.
/// Fixture trap: for another owner the home is the directory of the cell itself, below `/tmp`;
/// below a directory of the own account the parent would be refused first.
#[test]
fn restrict_home_refuses_every_fault_but_the_mode_and_sets_nothing() {
    let calls = RefCell::new(Vec::new());

    let foreign = crate::test_support::tempdir().expect("fixture: a directory of the cell");
    set(foreign.path(), 0o755);
    let other = own() + 1;
    assert_eq!(
        restrict_home(abs(foreign.path()), other, noting(&calls)),
        Err(RestrictFault::Home(StateDirFault::Owner {
            found: own(),
            expected: other
        })),
        "another owner"
    );
    assert_eq!(
        mode_of(foreign.path()),
        0o755,
        "another owner: the mode stays"
    );

    let tmp = crate::test_support::tempdir().expect("fixture: a directory of the cell");
    let absent = tmp.path().join("absent");
    assert_eq!(
        restrict_home(abs(&absent), own(), noting(&calls)),
        Err(RestrictFault::Home(StateDirFault::Missing)),
        "a path that does not exist"
    );

    let (_real_tmp, real) = home_with(0o755, Some(0o644));
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: the symlink");
    assert_eq!(
        restrict_home(abs(&link), own(), noting(&calls)),
        Err(RestrictFault::Home(StateDirFault::Symlink)),
        "a symlink"
    );
    assert_eq!(
        (mode_of(&real), mode_of(&real.join(KEY_ROOT_FILE))),
        (0o755, 0o644),
        "a symlink: its target and the root file there keep their modes"
    );

    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").expect("fixture: a file");
    set(&file, 0o644);
    assert_eq!(
        restrict_home(abs(&file), own(), noting(&calls)),
        Err(RestrictFault::Home(StateDirFault::NotDirectory)),
        "a file"
    );
    assert_eq!(mode_of(&file), 0o644, "a file: the mode stays");

    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).expect("fixture: the shared parent");
    set(&shared, 0o777);
    let below = shared.join("home");
    std::fs::create_dir(&below).expect("fixture: the home below it");
    set(&below, 0o755);
    let refused = restrict_home(abs(&below), own(), noting(&calls));
    assert!(
        matches!(refused, Err(RestrictFault::Home(StateDirFault::Parent(_)))),
        "an open parent: {refused:?}"
    );
    assert_eq!(mode_of(&below), 0o755, "an open parent: the mode stays");

    assert!(calls.borrow().is_empty(), "no fault sets a mode: {calls:?}");
}

/// The root file is taken only as a regular file of the account: a symlink and a directory under
/// its name are left as they are, and so is the target of the symlink. For the owner the pair:
/// the same file counts for its own account and not for another one; a missing one counts for none.
#[test]
fn restrict_home_takes_the_root_file_only_as_a_regular_file_of_the_account() {
    let (tmp, linked) = home_with(0o700, None);
    let target = tmp.path().join("target.bin");
    std::fs::write(&target, b"x").expect("fixture: the target");
    set(&target, 0o644);
    std::os::unix::fs::symlink(&target, linked.join(KEY_ROOT_FILE)).expect("fixture: the link");
    let (_tmp, with_dir) = home_with(0o700, None);
    std::fs::create_dir(with_dir.join(KEY_ROOT_FILE)).expect("fixture: a directory");
    set(&with_dir.join(KEY_ROOT_FILE), 0o755);
    let calls = RefCell::new(Vec::new());
    for home in [&linked, &with_dir] {
        assert_eq!(
            restrict_home(abs(home), own(), noting(&calls)),
            Ok(Restricted {
                home: None,
                key_root: None,
                archives: None
            }),
            "{}",
            home.display()
        );
    }
    assert!(calls.borrow().is_empty(), "neither is set: {calls:?}");
    assert_eq!(
        (mode_of(&target), mode_of(&with_dir.join(KEY_ROOT_FILE))),
        (0o644, 0o755),
        "the target of the symlink and the directory keep their modes"
    );

    let file = Entry::key_root(&target);
    assert_eq!(own_mode(&file, own()), Ok(Some(0o644)), "its own file");
    assert_eq!(own_mode(&file, own() + 1), Ok(None), "another account");
    let missing = tmp.path().join("missing.bin");
    assert_eq!(
        own_mode(&Entry::key_root(&missing), own()),
        Ok(None),
        "a missing file"
    );
}

/// A mode that cannot be set, or that is not there after it was set, is a fault with its part:
/// a setter that fails, one that does nothing (a file system without modes), and one that sets
/// another mode. The fixture keeps its modes where the setter did nothing.
#[test]
fn restrict_home_reports_a_mode_that_is_not_set_or_not_kept() {
    let denied = |_: &Path, _: u32| Err(std::io::Error::from(ErrorKind::PermissionDenied));
    let silent = |_: &Path, _: u32| Ok(());
    let wider = |path: &Path, mode: u32| set_mode(path, mode | 0o040);
    type Setter<'a> = &'a dyn Fn(&Path, u32) -> std::io::Result<()>;
    let cases: [(&str, u32, u32, Setter<'_>, RestrictFault); 6] = [
        (
            "the home is not set",
            0o755,
            0o600,
            &denied,
            RestrictFault::NotSet(Part::Home, ErrorKind::PermissionDenied),
        ),
        (
            "the root file is not set",
            0o700,
            0o644,
            &denied,
            RestrictFault::NotSet(Part::KeyRoot, ErrorKind::PermissionDenied),
        ),
        (
            "the home does not keep it",
            0o755,
            0o600,
            &silent,
            RestrictFault::NotKept(Part::Home),
        ),
        (
            "the root file does not keep it",
            0o700,
            0o644,
            &silent,
            RestrictFault::NotKept(Part::KeyRoot),
        ),
        (
            "the home gets another mode",
            0o755,
            0o600,
            &wider,
            RestrictFault::NotKept(Part::Home),
        ),
        (
            "the root file gets another mode",
            0o700,
            0o644,
            &wider,
            RestrictFault::NotKept(Part::KeyRoot),
        ),
    ];
    for (what, home_mode, key_mode, setter, fault) in cases {
        let (_tmp, home) = home_with(home_mode, Some(key_mode));
        assert_eq!(
            restrict_home(abs(&home), own(), setter),
            Err(fault),
            "{what}"
        );
    }

    let archives: [(&str, Setter<'_>, RestrictFault); 3] = [
        (
            "the folder of the archives is not set",
            &denied,
            RestrictFault::NotSet(Part::Archives, ErrorKind::PermissionDenied),
        ),
        (
            "the folder of the archives does not keep it",
            &silent,
            RestrictFault::NotKept(Part::Archives),
        ),
        (
            "the folder of the archives gets another mode",
            &wider,
            RestrictFault::NotKept(Part::Archives),
        ),
    ];
    for (what, setter, fault) in archives {
        let (_tmp, home) = home_with(0o700, Some(0o600));
        std::fs::create_dir(home.join(ARCHIVES)).expect("fixture: the folder of the archives");
        set(&home.join(ARCHIVES), 0o755);
        assert_eq!(
            restrict_home(abs(&home), own(), setter),
            Err(fault),
            "{what}"
        );
    }

    let (_tmp, home) = home_with(0o755, Some(0o644));
    assert_eq!(
        restrict_home(abs(&home), own(), silent),
        Err(RestrictFault::NotKept(Part::Home))
    );
    assert_eq!(
        (mode_of(&home), mode_of(&home.join(KEY_ROOT_FILE))),
        (0o755, 0o644),
        "after a setter that does nothing the root file is not reached"
    );
}

/// What changes while the core restricts is a fault too, never a success: a home that gets its
/// mode while its parent is opened to other accounts is refused for the parent; a root file that
/// is gone after its mode was set does not count as kept; and a root file that cannot be
/// examined is named as not set.
#[test]
fn restrict_home_trusts_nothing_that_changes_while_it_restricts() {
    let (tmp, home) = home_with(0o755, None);
    let opens_the_parent = |path: &Path, mode: u32| {
        set_mode(path, mode)?;
        set_mode(tmp.path(), 0o777)
    };
    let refused = restrict_home(abs(&home), own(), opens_the_parent);
    assert!(
        matches!(refused, Err(RestrictFault::Home(StateDirFault::Parent(_)))),
        "the parent was opened meanwhile: {refused:?}"
    );

    let (_tmp, home) = home_with(0o700, Some(0o644));
    let removes_it = |path: &Path, mode: u32| {
        set_mode(path, mode)?;
        crate::persist::remove_if_present(path).map_err(std::io::Error::other)
    };
    assert_eq!(
        restrict_home(abs(&home), own(), removes_it),
        Err(RestrictFault::NotKept(Part::KeyRoot)),
        "the root file is gone after its mode was set"
    );

    let (tmp, _home) = home_with(0o700, None);
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").expect("fixture: a file");
    let below = file.join("entry");
    for (entry, part) in [
        (Entry::key_root(&below), Part::KeyRoot),
        (Entry::archives(&below), Part::Archives),
    ] {
        assert_eq!(
            own_mode(&entry, own()),
            Err(RestrictFault::NotSet(part, ErrorKind::NotADirectory)),
            "a path below a file cannot be examined"
        );
    }
}

/// Each fault names itself without the path, and its remedy where the operator has one: the
/// remedy of the home for a fault of the home, none for a mode that cannot be set, and the file
/// system for a mode that is not kept.
#[test]
fn the_faults_of_restricting_name_themselves_and_their_remedy() {
    const NO_MODES: &str =
        "the file system keeps no permissions - move the gateway home to one that does";
    let cases = [
        (
            RestrictFault::Home(StateDirFault::Missing),
            "gateway home does not exist",
            Some(MISSING_HINT),
        ),
        (
            RestrictFault::NotSet(Part::Home, ErrorKind::PermissionDenied),
            "cannot restrict gateway home (permission denied)",
            None,
        ),
        (
            RestrictFault::NotSet(Part::KeyRoot, ErrorKind::PermissionDenied),
            "cannot restrict key_root.bin (permission denied)",
            None,
        ),
        (
            RestrictFault::NotKept(Part::Home),
            "gateway home does not keep mode 0700",
            Some(NO_MODES),
        ),
        (
            RestrictFault::NotKept(Part::KeyRoot),
            "key_root.bin does not keep mode 0600",
            Some(NO_MODES),
        ),
        (
            RestrictFault::NotSet(Part::Archives, ErrorKind::PermissionDenied),
            "cannot restrict audit-archive (permission denied)",
            None,
        ),
        (
            RestrictFault::NotKept(Part::Archives),
            "audit-archive does not keep mode 0700",
            Some(NO_MODES),
        ),
    ];
    for (fault, text, hint) in cases {
        assert_eq!((fault.to_string().as_str(), fault.hint()), (text, hint));
    }
}

/// The lines of the command: one for each mode that changed, with the mode before and the one
/// now, the home first and the archives last; a single line if nothing changed.
#[test]
fn the_lines_name_each_change_or_that_there_was_none() {
    let lines = |home, key_root, archives| {
        let restricted = Restricted {
            home,
            key_root,
            archives,
        };
        restricted.lines().join("\n") + "\n"
    };
    assert_eq!(
        lines(Some(0o755), Some(0o644), Some(0o755)),
        format!("{HOME_LINE}{KEY_ROOT_LINE}{ARCHIVES_LINE}")
    );
    assert_eq!(lines(Some(0o755), None, None), HOME_LINE);
    assert_eq!(lines(None, Some(0o644), None), KEY_ROOT_LINE);
    assert_eq!(lines(None, None, Some(0o755)), ARCHIVES_LINE);
    assert_eq!(lines(None, None, None), "nothing to restrict\n");
    assert_eq!(
        lines(Some(0o070), Some(0o004), Some(0o007)),
        "home: restricted to the own account (mode 0070 -> 0700)\n\
         key_root.bin: restricted to the own account (mode 0004 -> 0600)\n\
         audit-archive: restricted to the own account (mode 0007 -> 0700)\n",
        "the mode before with four digits"
    );
}
