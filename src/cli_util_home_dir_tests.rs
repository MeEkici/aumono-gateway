//! The directory of the home: what `init` accepts and prepares, what the check of a home demands of
//! it and of its parents, and the text of each fault.
//! Included via `#[path]` in `cli_util_tests.rs` (`mod home_dir`). ⛔ PATH TRAP: `super::` is
//! `cli_util::tests` here, NOT `cli_util`.

use super::*;
use crate::cli::test_helpers::abs;
use crate::test_support::assert_parents_belong_to_root;

/// The mode of a path in the mask 0o777, without following a symlink.
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .expect("fixture: metadata")
        .permissions()
        .mode()
        & 0o777
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("fixture: chmod");
}

/// A missing path is accepted: `init` creates the home.
#[test]
fn examine_init_target_accepts_a_missing_path() {
    let dir = crate::test_support::tempdir().unwrap();
    assert_eq!(
        examine_init_target(abs(&dir.path().join("absent")), process_uid()),
        Ok(InitTarget::Absent)
    );
}

/// An empty directory of the own account is accepted, with 0700 as with another mode; the result
/// names the mode, and the check leaves it alone. At the end it is 0700, so the tempdir can go.
#[test]
fn examine_init_target_accepts_an_empty_own_directory_and_reports_its_mode() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());
    for mode in [0o700, 0o755, 0o777, 0o500] {
        set_mode(&home, mode);
        assert_eq!(
            examine_init_target(abs(&home), process_uid()),
            Ok(InitTarget::EmptyDirectory { mode }),
            "mode {mode:04o}"
        );
        assert_eq!(
            mode_of(&home),
            mode,
            "the examination must leave the mode {mode:04o} as it is"
        );
    }
    set_mode(&home, 0o700);
}

/// A missing path is created with 0700, the missing directories before it too. The mode comes from
/// creating it, so an open umask does not widen it.
#[test]
fn prepare_init_home_creates_a_missing_home_with_0700() {
    crate::persist::tests::open_umask();
    let dir = crate::test_support::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let home = parent.join("home");

    assert_eq!(prepare_init_home(abs(&home), process_uid()), Ok(None));

    assert_eq!(mode_of(&home), 0o700, "the home must carry 0700");
    assert_eq!(
        mode_of(&parent),
        0o700,
        "a directory created on the way must carry 0700 as well"
    );
}

/// If the home cannot be created, the result names the cause and nothing is left behind. At the end
/// the parent has 0700, so the tempdir can go. Fixture trap: a process that ignores the mode of
/// directories creates the home in the locked parent anyway, and the cell would tell nothing.
#[test]
fn prepare_init_home_reports_why_the_home_cannot_be_created() {
    let dir = crate::test_support::tempdir().unwrap();
    let parent = private_home(dir.path());
    set_mode(&parent, 0o500);
    assert!(
        std::fs::create_dir(parent.join("probe")).is_err(),
        "fixture: this process must not be able to create entries in the parent"
    );

    assert_eq!(
        prepare_init_home(abs(&parent.join("home")), process_uid()),
        Err(InitHomeFault::Prepare(std::io::ErrorKind::PermissionDenied))
    );

    assert!(
        std::fs::read_dir(&parent).unwrap().next().is_none(),
        "a failed creation must leave nothing behind"
    );
    set_mode(&parent, 0o700);
}

/// An empty directory of the own account with an open mode has 0700 afterwards, and the result
/// names the mode before; if it has 0700 already, there is nothing to name.
#[test]
fn prepare_init_home_sets_an_empty_directory_to_0700_and_reports_the_mode_before() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());

    assert_eq!(prepare_init_home(abs(&home), process_uid()), Ok(None));
    assert_eq!(mode_of(&home), 0o700);

    set_mode(&home, 0o755);
    assert_eq!(
        prepare_init_home(abs(&home), process_uid()),
        Ok(Some(0o755))
    );
    assert_eq!(mode_of(&home), 0o700, "open permissions must end at 0700");
}

/// A refused target is NOT touched, neither its mode nor its content: a directory with content, a
/// regular file, a path below a regular file (not examinable), a symlink (nor its target), another
/// owner. Fixture trap: the other owner comes as a parameter, and the directory has an OPEN mode;
/// only so does the cell show that the owner is checked before the mode is set.
#[test]
fn prepare_init_home_leaves_a_refused_target_untouched() {
    let dir = crate::test_support::tempdir().unwrap();
    let own = process_uid();

    let with_content = dir.path().join("with-content");
    std::fs::create_dir(&with_content).unwrap();
    std::fs::write(with_content.join("file"), b"x").unwrap();
    set_mode(&with_content, 0o755);
    assert_eq!(
        prepare_init_home(abs(&with_content), own),
        Err(InitHomeFault::NotEmpty)
    );
    assert_eq!(mode_of(&with_content), 0o755);

    let file = dir.path().join("file");
    std::fs::write(&file, b"not a directory").unwrap();
    set_mode(&file, 0o644);
    assert_eq!(
        prepare_init_home(abs(&file), own),
        Err(InitHomeFault::Gate(StateDirFault::NotDirectory))
    );
    assert_eq!(mode_of(&file), 0o644);
    assert_eq!(std::fs::read(&file).unwrap(), b"not a directory");

    assert_eq!(
        prepare_init_home(abs(&file.join("below")), own),
        Err(InitHomeFault::Gate(StateDirFault::NotExaminable(
            std::io::ErrorKind::NotADirectory
        ))),
        "a path below a regular file cannot be examined"
    );
    assert_eq!(mode_of(&file), 0o644);
    assert_eq!(std::fs::read(&file).unwrap(), b"not a directory");

    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    set_mode(&target, 0o755);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        prepare_init_home(abs(&link), own),
        Err(InitHomeFault::Gate(StateDirFault::Symlink))
    );
    assert_eq!(
        mode_of(&target),
        0o755,
        "the target of the link must keep its mode"
    );
    assert!(
        std::fs::read_dir(&target).unwrap().next().is_none(),
        "nothing may appear behind the link"
    );

    // The leaf of the other owner is a tempdir of its own: its parents belong to root and pass with
    // the shifted UID too.
    let foreign_dir = crate::test_support::tempdir().unwrap();
    let foreign = foreign_dir.path();
    set_mode(foreign, 0o755);
    assert_parents_belong_to_root(foreign);
    let other = own.wrapping_add(1);
    assert_eq!(
        prepare_init_home(abs(foreign), other),
        Err(InitHomeFault::Gate(StateDirFault::Owner {
            found: own,
            expected: other
        }))
    );
    assert_eq!(
        mode_of(foreign),
        0o755,
        "a directory of another account must keep its mode"
    );
}

/// Below a parent that another account can change nothing is created: the check BEFORE it fails at
/// the parent, and the missing path stays missing. This check is the one that counts; the early one
/// in `cli_init.rs::cmd_init` comes before the passphrase is typed, and a parent can be opened in
/// the meantime.
#[test]
fn prepare_init_home_creates_nothing_below_an_open_parent() {
    let dir = crate::test_support::tempdir().unwrap();
    let (parent, home) = parent_with_mode(dir.path(), 0o777);
    assert_eq!(
        prepare_init_home(abs(&home), process_uid()),
        Err(InitHomeFault::Gate(StateDirFault::Parent(
            ParentFault::Unsafe {
                dir: parent.clone(),
                owner: process_uid(),
                mode: 0o777
            }
        )))
    );
    assert!(
        !home.exists(),
        "no home may be created below an open parent"
    );
    set_mode(&parent, 0o700);
}

/// A directory that cannot be read is not "empty": the target is refused and keeps its mode. At the
/// end it has 0700, so the tempdir can go. Fixture trap: a process that ignores the mode of
/// directories reads it anyway, and the cell would tell nothing.
#[test]
fn prepare_init_home_refuses_a_directory_it_cannot_read() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());
    set_mode(&home, 0o300);
    assert!(
        std::fs::read_dir(&home).is_err(),
        "fixture: the directory must be unreadable for this process"
    );

    assert_eq!(
        prepare_init_home(abs(&home), process_uid()),
        Err(InitHomeFault::Unreadable(
            std::io::ErrorKind::PermissionDenied
        ))
    );

    assert_eq!(mode_of(&home), 0o300);
    set_mode(&home, 0o700);
}

/// Reading back after preparing accepts only an empty directory with 0700: a file system that
/// silently drops the mode and a home that has vanished again are found here.
#[test]
fn confirm_prepared_accepts_only_an_empty_directory_with_0700() {
    assert_eq!(
        confirm_prepared(InitTarget::EmptyDirectory { mode: 0o700 }),
        Ok(())
    );
    assert_eq!(
        confirm_prepared(InitTarget::EmptyDirectory { mode: 0o755 }),
        Err(InitHomeFault::Unsettled(InitTarget::EmptyDirectory {
            mode: 0o755
        }))
    );
    assert_eq!(
        confirm_prepared(InitTarget::Absent),
        Err(InitHomeFault::Unsettled(InitTarget::Absent))
    );
}

/// The text and the remedy of every fault of `init`. The remedy never advises deleting anything.
#[test]
fn init_home_fault_texts_and_hints_are_pinned() {
    assert_eq!(
        InitHomeFault::NotEmpty.to_string(),
        "gateway home is not empty"
    );
    assert_eq!(
        InitHomeFault::NotEmpty.hint(),
        Some(
            "'gateway init' sets up an empty directory - check --home / GATEWAY_HOME \
             or choose a new empty directory; nothing was changed"
        )
    );
    assert_eq!(
        InitHomeFault::Gate(StateDirFault::Symlink).to_string(),
        StateDirFault::Symlink.to_string()
    );
    assert_eq!(
        InitHomeFault::Gate(StateDirFault::Symlink).hint(),
        StateDirFault::Symlink.hint()
    );
    assert_eq!(
        InitHomeFault::Unreadable(std::io::ErrorKind::PermissionDenied).to_string(),
        "cannot read gateway home (permission denied)"
    );
    assert_eq!(
        InitHomeFault::Prepare(std::io::ErrorKind::PermissionDenied).to_string(),
        "cannot prepare gateway home (permission denied)"
    );
    assert_eq!(
        InitHomeFault::Unsettled(InitTarget::EmptyDirectory { mode: 0o755 }).to_string(),
        "gateway home still has mode 0755 after setting 0700"
    );
    assert_eq!(
        InitHomeFault::Unsettled(InitTarget::Absent).to_string(),
        "gateway home vanished while it was being prepared"
    );
    for fault in [
        InitHomeFault::Unreadable(std::io::ErrorKind::PermissionDenied),
        InitHomeFault::Prepare(std::io::ErrorKind::PermissionDenied),
        InitHomeFault::Unsettled(InitTarget::Absent),
    ] {
        assert_eq!(fault.hint(), None, "{fault:?} has no remedy to name");
    }
    for word in ["delete", "remove", "rm "] {
        assert!(
            !InitHomeFault::NotEmpty.hint().expect("hint").contains(word),
            "the remedy must never advise deleting ('{word}')"
        );
    }
}

/// The proof is built only for a home that passes the check, and it carries the path of it.
#[test]
fn verified_home_is_issued_only_for_a_home_that_passes_the_gate() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());

    let verified =
        VerifiedHome::check(abs(&home), process_uid()).expect("a private home must pass");
    assert_eq!(verified.path(), home.as_path());

    set_mode(&home, 0o755);
    assert_eq!(
        VerifiedHome::check(abs(&home), process_uid())
            .map(|verified| verified.path().to_path_buf()),
        Err(StateDirFault::Mode(0o755))
    );
    set_mode(&home, 0o700);
}

/// A directory of the own account with exactly 0700, from which the cells about the home start.
/// Fixture trap: a new directory follows the umask, so 0700 is not certain; the mode is set
/// explicitly.
fn private_home(parent: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let home = parent.join("home");
    std::fs::create_dir(&home).expect("fixture: create home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    home
}

#[test]
fn verify_state_dir_accepts_a_private_directory_of_the_own_account() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());
    assert_eq!(verify_state_dir(abs(&home), process_uid()), Ok(()));
}

#[test]
fn verify_state_dir_reports_a_missing_path() {
    let dir = crate::test_support::tempdir().unwrap();
    assert_eq!(
        verify_state_dir(abs(&dir.path().join("absent")), process_uid()),
        Err(StateDirFault::Missing)
    );
}

/// A symlink as the last part is refused, even with a flawless target, and even if the path ends
/// with `/` (there `lstat` follows it).
/// Fixture trap: the TARGET has to pass the check, or its mode would decide and not the symlink.
#[test]
fn verify_state_dir_rejects_a_symlink_with_and_without_trailing_slash() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        verify_state_dir(abs(&real), process_uid()),
        Ok(()),
        "fixture: the target itself must pass"
    );

    assert_eq!(
        verify_state_dir(abs(&link), process_uid()),
        Err(StateDirFault::Symlink)
    );
    let mut with_slash = link.into_os_string();
    with_slash.push("/");
    assert_eq!(
        verify_state_dir(abs(std::path::Path::new(&with_slash)), process_uid()),
        Err(StateDirFault::Symlink),
        "a trailing slash must not make lstat follow the link"
    );
}

#[test]
fn verify_state_dir_rejects_a_regular_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        verify_state_dir(abs(&file), process_uid()),
        Err(StateDirFault::NotDirectory)
    );
}

/// Exactly 0700: every other mode is refused, more open or more closed, and the fault names the
/// mode it found. At the end it is 0700, so the tempdir can go.
#[test]
fn verify_state_dir_demands_exactly_0700() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    for mode in [0o755, 0o750, 0o701, 0o710, 0o600, 0o777] {
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            verify_state_dir(abs(&home), process_uid()),
            Err(StateDirFault::Mode(mode)),
            "mode {mode:04o} must be rejected"
        );
    }
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(verify_state_dir(abs(&home), process_uid()), Ok(()));
}

/// The comparison uses the mask 0o777: setuid, setgid and sticky do not widen the access to a
/// directory and do not count. Fixture trap: if the file system silently drops a special bit, the
/// cell checks a bare 0700 only, so the mode is read back.
#[test]
fn verify_state_dir_ignores_the_special_mode_bits() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = crate::test_support::tempdir().unwrap();
    let home = private_home(dir.path());
    for special in [0o4000, 0o2000, 0o1000] {
        let wanted = special | 0o700;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(wanted)).unwrap();
        let stored = std::fs::metadata(&home).unwrap().mode() & 0o7777;
        assert_eq!(
            stored, wanted,
            "fixture: the special bit must stick, wanted {wanted:04o}, stored {stored:04o}"
        );
        assert_eq!(
            verify_state_dir(abs(&home), process_uid()),
            Ok(()),
            "mode {wanted:04o} must pass"
        );
    }
}

/// Another owner, without root: the expected UID comes as a parameter. The home is the tempdir
/// itself (its parents belong to root) and has 0700, so only the owner differs; with an open mode:
/// `verify_state_dir_reports_the_owner_before_the_mode`.
#[test]
fn verify_state_dir_rejects_a_foreign_owner() {
    let dir = crate::test_support::tempdir().unwrap();
    set_mode(dir.path(), 0o700);
    assert_parents_belong_to_root(dir.path());
    let own = process_uid();
    let other = own.wrapping_add(1);
    assert_eq!(
        verify_state_dir(abs(dir.path()), other),
        Err(StateDirFault::Owner {
            found: own,
            expected: other
        })
    );
}

/// With another owner and an open mode the check names the owner: the remedy "chmod 700" does not
/// help for a directory of someone else, and whoever sets the mode because of that fault may rely
/// on the directory belonging to the own account.
#[test]
fn verify_state_dir_reports_the_owner_before_the_mode() {
    let dir = crate::test_support::tempdir().unwrap();
    set_mode(dir.path(), 0o755);
    assert_parents_belong_to_root(dir.path());
    let own = process_uid();
    let other = own.wrapping_add(1);
    assert_eq!(
        verify_state_dir(abs(dir.path()), other),
        Err(StateDirFault::Owner {
            found: own,
            expected: other
        })
    );
}

/// Not examinable is not "missing": a regular file IN BETWEEN gives ENOTDIR, and the check refuses
/// and names the cause.
#[test]
fn verify_state_dir_fails_closed_when_the_path_cannot_be_examined() {
    let dir = crate::test_support::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        verify_state_dir(abs(&file.join("home")), process_uid()),
        Err(StateDirFault::NotExaminable(
            std::io::ErrorKind::NotADirectory
        ))
    );
}

// -- The parents (`check_parents`) in real folders --
// The rule for every parent: (owner root OR the own account) AND (neither group nor others may
// write OR sticky). For every condition there is a pair in which only that one changes.

/// `tmp/parent` with exactly `mode`, below it the (missing) path `home`. Fixture trap:
/// `set_permissions` does not follow the umask; the mode is read back with its special bits.
fn parent_with_mode(tmp: &std::path::Path, mode: u32) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let parent = tmp.join("parent");
    std::fs::create_dir(&parent).expect("fixture: parent");
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))
        .expect("fixture: chmod");
    assert_eq!(
        std::fs::symlink_metadata(&parent)
            .expect("fixture: stat")
            .permissions()
            .mode()
            & 0o7777,
        mode,
        "fixture: the parent carries {mode:04o}"
    );
    let home = parent.join("home");
    (parent, home)
}

/// Own parents that nobody else may write to pass; the path itself is no parent and is not checked
/// here.
#[test]
fn check_parents_accepts_own_directories_without_foreign_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let (parent, home) = parent_with_mode(dir.path(), 0o755);
    assert_eq!(check_parents(abs(&home), process_uid()), Ok(()));
    set_mode(&parent, 0o777);
    assert_eq!(
        check_parents(abs(&parent), process_uid()),
        Ok(()),
        "an open leaf is not its own parent"
    );
    set_mode(&parent, 0o700);
}

/// The owner: the same path passes with the own UID and is refused with another one, at the
/// tempdir. The directories above it belong to root and pass for every UID, so the fault names the
/// tempdir.
#[test]
fn check_parents_rejects_a_directory_of_another_account() {
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().unwrap();
    assert_parents_belong_to_root(dir.path());
    let own = process_uid();
    let home = dir.path().join("home");
    assert_eq!(check_parents(abs(&home), own), Ok(()));
    let mode = std::fs::metadata(dir.path()).expect("stat tempdir").mode() & 0o7777;
    assert_eq!(
        check_parents(abs(&home), own.wrapping_add(1)),
        Err(ParentFault::Unsafe {
            dir: dir.path().to_path_buf(),
            owner: own,
            mode
        })
    );
}

/// If group or others may write and the sticky bit is missing, the parent is refused, each bit
/// alone (against 0755). With the sticky bit the same open folder passes (against 0777 and 0775).
#[test]
fn check_parents_rejects_foreign_write_without_the_sticky_bit() {
    for (mode, passes) in [
        (0o755, true),
        (0o775, false),
        (0o757, false),
        (0o777, false),
        (0o1777, true),
        (0o1775, true),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let (parent, home) = parent_with_mode(dir.path(), mode);
        let want = if passes {
            Ok(())
        } else {
            Err(ParentFault::Unsafe {
                dir: parent.clone(),
                owner: process_uid(),
                mode,
            })
        };
        assert_eq!(
            check_parents(abs(&home), process_uid()),
            want,
            "mode {mode:04o}"
        );
        set_mode(&parent, 0o700);
    }
}

/// A symlink in the path is refused, even with a flawless target.
#[test]
fn check_parents_rejects_a_symlink_in_the_path() {
    let dir = crate::test_support::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    set_mode(&real, 0o700);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        check_parents(abs(&real.join("home")), process_uid()),
        Ok(()),
        "fixture: the target passes"
    );
    assert_eq!(
        check_parents(abs(&link.join("home")), process_uid()),
        Err(ParentFault::Symlink { dir: link })
    );
}

/// If a parent is missing or is no directory, the walk ends without a fault: nothing is below it
/// (the leaf then reports "missing" or "not examinable").
#[test]
fn check_parents_ends_at_a_missing_or_non_directory_parent() {
    let dir = crate::test_support::tempdir().unwrap();
    assert_eq!(
        check_parents(abs(&dir.path().join("missing/a/home")), process_uid()),
        Ok(())
    );
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    assert_eq!(
        check_parents(abs(&file.join("home")), process_uid()),
        Ok(())
    );
}

/// A parent that cannot be examined is refused with the cause and never passes. The mode is
/// restored before the assert, so the tempdir can go. Fixture trap: a process that ignores the mode
/// of directories sees into it; the cell checks that itself.
#[test]
fn check_parents_reports_a_parent_it_cannot_examine() {
    let dir = crate::test_support::tempdir().unwrap();
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::create_dir(locked.join("sub")).unwrap();
    set_mode(&locked, 0o000);
    assert!(
        std::fs::symlink_metadata(locked.join("sub")).is_err(),
        "fixture: this process must not see into the locked directory"
    );
    let verdict = check_parents(abs(&locked.join("sub").join("home")), process_uid());
    set_mode(&locked, 0o700);
    assert_eq!(
        verdict,
        Err(ParentFault::NotExaminable {
            dir: locked.join("sub"),
            kind: std::io::ErrorKind::PermissionDenied
        })
    );
}

/// The parents are checked BEFORE the leaf: below an open parent the fault is the one of the parent
/// and not the mode of the leaf.
#[test]
fn verify_state_dir_reports_the_parent_before_the_leaf() {
    let dir = crate::test_support::tempdir().unwrap();
    let (parent, home) = parent_with_mode(dir.path(), 0o777);
    std::fs::create_dir(&home).unwrap();
    set_mode(&home, 0o755);
    assert_eq!(
        verify_state_dir(abs(&home), process_uid()),
        Err(StateDirFault::Parent(ParentFault::Unsafe {
            dir: parent.clone(),
            owner: process_uid(),
            mode: 0o777
        }))
    );
    set_mode(&parent, 0o700);
}

/// The text and the remedy of every fault. The line for a missing home is the one that
/// `cli_init_start_tests.rs::start_no_home_dir_fails` pins at the start.
#[test]
fn state_dir_fault_texts_and_hints_are_pinned() {
    assert_eq!(
        StateDirFault::Missing.to_string(),
        "gateway home does not exist"
    );
    assert_eq!(
        StateDirFault::Missing.hint(),
        Some("run 'gateway init' first")
    );
    assert_eq!(
        StateDirFault::Mode(0o755).to_string(),
        "gateway home has mode 0755, expected 0700"
    );
    assert_eq!(
        StateDirFault::Mode(0o5).to_string(),
        "gateway home has mode 0005, expected 0700",
        "the mode is always four octal digits"
    );
    assert_eq!(
        StateDirFault::Mode(0o755).hint(),
        Some("restrict the directory to its owner with chmod 700")
    );
    assert_eq!(
        StateDirFault::Symlink.to_string(),
        "gateway home is a symbolic link"
    );
    assert_eq!(
        StateDirFault::Symlink.hint(),
        Some("point GATEWAY_HOME or --home at the real directory")
    );
    assert_eq!(
        StateDirFault::NotDirectory.to_string(),
        "gateway home is not a directory"
    );
    assert_eq!(StateDirFault::NotDirectory.hint(), None);
    assert_eq!(
        StateDirFault::Owner {
            found: 1000,
            expected: 1001
        }
        .to_string(),
        "gateway home is owned by uid 1000, expected uid 1001"
    );
    assert_eq!(
        StateDirFault::Owner {
            found: 1000,
            expected: 1001
        }
        .hint(),
        Some("the gateway home must belong to the account that runs the daemon")
    );
    assert_eq!(
        StateDirFault::NotExaminable(std::io::ErrorKind::NotADirectory).hint(),
        None
    );
    assert_eq!(
        StateDirFault::NotExaminable(std::io::ErrorKind::NotADirectory).to_string(),
        format!(
            "cannot examine gateway home ({})",
            std::io::ErrorKind::NotADirectory
        )
    );
    // The parents: the text names the directory the remedy is for.
    let unsafe_parent = StateDirFault::Parent(ParentFault::Unsafe {
        dir: std::path::PathBuf::from("/srv/shared"),
        owner: 1001,
        mode: 0o1757,
    });
    assert_eq!(
        unsafe_parent.to_string(),
        "parent directory /srv/shared can be changed by other accounts (owner uid 1001, mode 1757)"
    );
    assert_eq!(unsafe_parent.hint(), Some(PARENT_REMEDY));
    assert_eq!(
        PARENT_REMEDY,
        "parent directories must belong to root or to you and must not be writable by group or \
         others (chmod go-w)"
    );
    let symlink_parent = StateDirFault::Parent(ParentFault::Symlink {
        dir: std::path::PathBuf::from("/srv/link"),
    });
    assert_eq!(
        symlink_parent.to_string(),
        "parent directory /srv/link is a symbolic link"
    );
    assert_eq!(
        symlink_parent.hint(),
        Some("point GATEWAY_HOME or --home at the real directory")
    );
    let blind_parent = StateDirFault::Parent(ParentFault::NotExaminable {
        dir: std::path::PathBuf::from("/srv/locked"),
        kind: std::io::ErrorKind::PermissionDenied,
    });
    assert_eq!(blind_parent.hint(), None);
    assert_eq!(
        blind_parent.to_string(),
        format!(
            "cannot examine parent directory /srv/locked ({})",
            std::io::ErrorKind::PermissionDenied
        )
    );
}
