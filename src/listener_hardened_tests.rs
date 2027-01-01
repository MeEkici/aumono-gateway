//! The hardened mode of the socket (I-16): its directory with mode 0750 and the socket group, the
//! socket with 0660, and what it refuses.
//! Included via `#[path]` in `listener_tests.rs` (`mod hardened`). ⛔ PATH TRAP: `super::` is
//! `listener::tests` here, NOT `listener`.

use super::*;

/// The gid of the temporary directory of a cell. It is READ and not assumed, as a parent with the
/// setgid bit passes on its own group.
///
/// LIMIT: no cell connects from another account; that would take a second one (I-16).
fn dir_gid(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).expect("test: metadata").gid()
}

/// A supplementary group of the test account that is NOT its effective gid.
///
/// ⛔ The cells of a success MUST use such a group: with the effective gid the socket would have the
/// right group from the start, and a missing chgrp would go unnoticed. Without a second group the
/// cell fails loudly instead of being skipped.
fn supplementary_gid() -> u32 {
    // SAFETY: getegid takes no arguments and cannot fail. The first getgroups only asks for the
    // number, the second writes into a local buffer of that size; both returned values are checked.
    let egid = unsafe { libc::getegid() };
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    assert!(n >= 0, "test: getgroups size query failed");
    let mut gids = vec![0 as libc::gid_t; n as usize];
    let n2 = unsafe { libc::getgroups(n, gids.as_mut_ptr()) };
    assert!(n2 >= 0, "test: getgroups failed");
    gids.truncate(n2 as usize);
    let supp = gids.into_iter().find(|g| *g != egid);
    supp.expect(
        "test requires a supplementary group besides the effective gid \
         (see `id -Gn`) — the chgrp discrimination cannot be measured without one",
    )
}

#[test]
fn bind_hardened_denies_wrong_dir_mode() {
    // The hardened mode wants EXACTLY 0750, so it refuses a directory with 0700, BEFORE the
    // decision (step:permissions).
    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Hardened {
            gid: dir_gid(dir.path()),
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    let refusal = format!(
        "permission denied: socket dir mode 0o700, expected 0750: {}",
        dir.path().display()
    );
    assert_eq!(refusal_of(result), refusal);
    assert_eq!(audit.records()[0].event_kind, "BIND_DENY");
    assert_eq!(
        audit.records()[0].detail,
        format!("step:permissions;{refusal}")
    );
    assert!(!sock.exists(), "socket must not be created on deny");
}

#[test]
fn bind_hardened_denies_wrong_group() {
    // The mode is right (0750), and ONLY the group differs from the cell of the success.
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();

    let found = dir_gid(dir.path());
    let wanted = found.wrapping_add(1);
    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Hardened { gid: wanted },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert_eq!(
        refusal_of(result),
        format!(
            "permission denied: socket dir group {found}, expected socket group gid {wanted}: {}",
            dir.path().display()
        )
    );
    assert!(!sock.exists(), "socket must not be created on deny");
}

/// The hardened mode refuses a socket directory that is a symlink, before the decision, and names
/// the fault and the path, even if the target has mode 0750, the socket group and the own account.
/// There is no socket.
///
/// ⛔ Fixture trap: the target MUST carry the socket group ([`supplementary_gid`]). Otherwise a
/// check that follows the symlink would fail at the group already, and the cell could not tell it
/// apart.
#[test]
fn bind_hardened_denies_a_socket_dir_that_is_a_symlink() {
    let dir = tmpdir_0700();
    let gid = supplementary_gid();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).expect("fixture: the real directory");
    std::os::unix::fs::chown(&real, None, Some(gid)).expect("fixture: chgrp the real directory");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750))
        .expect("fixture: chmod the real directory");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: the symlink");
    let sock = link.join("s.sock");
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let expected = format!(
        "socket dir is a symlink (refusing to follow): {}",
        link.display()
    );
    match gateway_bind(
        "u_admin",
        &socket(&sock),
        SocketHardening::Hardened { gid },
        &test_ctx(&policy, &ks),
        &mut audit,
    ) {
        Err(ListenerError::PermissionDenied(msg)) => assert_eq!(msg, expected),
        other => panic!("expected the symlink to be refused, got {other:?}"),
    }
    assert_eq!(
        owned_trail(&audit),
        permissions_denial(
            policy.hash(),
            &expected,
            &format!("unix:{}", sock.display())
        )
    );
    assert!(audit.verify_chain().is_ok());
    assert_no_entry(&sock, "no socket behind the symlink");
}

/// The fault with which the hardened mode refuses the socket directory `dir` for `gid` and `uid`,
/// with `dir` spelled as in a socket path.
fn hardened_fault(dir: &Path, gid: u32, uid: u32) -> String {
    match validate_socket_dir_hardened(SocketPath::for_test(dir, "s.sock").dir(), gid, uid) {
        Err(ListenerError::PermissionDenied(msg)) => msg,
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
}

/// Hardened: a socket directory that does not belong to the expected uid is refused, before the
/// mode: with 0750 and with 0700 the fault is the owner. With the own uid the same directory
/// passes. It is the temporary directory itself: its parents belong to root, so only the last part
/// is foreign.
#[test]
fn hardened_socket_dir_foreign_owner_denied_before_the_mode() {
    let dir = tmpdir_0700();
    crate::test_support::assert_parents_belong_to_root(dir.path());
    let own = own_uid();
    let other = own.wrapping_add(1);
    let gid = dir_gid(dir.path());
    let socket = SocketPath::for_test(dir.path(), "s.sock");
    let expected = format!(
        "socket dir owner {own}, expected process uid {other}: {}",
        dir.path().display()
    );

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(validate_socket_dir_hardened(socket.dir(), gid, own), Ok(()));
    assert_eq!(hardened_fault(dir.path(), gid, other), expected);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        hardened_fault(dir.path(), gid, other),
        expected,
        "the owner is reported before the mode"
    );
}

/// Hardened: if another account can change a parent (writable for the group, without the sticky
/// bit), the check refuses and names it; under a private parent the same socket directory passes.
#[test]
fn hardened_socket_dir_under_a_group_writable_parent_denied() {
    let dir = tmpdir_0700();
    let sock_dir = dir.path().join("home.sock.d");
    std::fs::create_dir(&sock_dir).expect("fixture: the socket directory");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let gid = dir_gid(&sock_dir);
    let socket = SocketPath::for_test(&sock_dir, "s.sock");
    assert_eq!(
        validate_socket_dir_hardened(socket.dir(), gid, own_uid()),
        Ok(()),
        "fixture: the socket directory itself passes"
    );

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        hardened_fault(&sock_dir, gid, own_uid()),
        format!(
            "parent directory {} can be changed by other accounts (owner uid {}, mode 0770): {}",
            dir.path().display(),
            own_uid(),
            sock_dir.display()
        )
    );
}

/// Hardened: a missing socket directory is refused with the reason of the kernel.
#[test]
fn hardened_socket_dir_missing_denied() {
    let dir = tmpdir_0700();
    let reason = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert_eq!(
        hardened_fault(&dir.path().join("absent"), 0, own_uid()),
        format!("socket dir metadata failed: {reason}")
    );
}

/// Hardened: a file instead of the socket directory is refused, with its path.
#[test]
fn hardened_socket_dir_not_a_directory_denied() {
    let dir = tmpdir_0700();
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").expect("fixture: a regular file");
    assert_eq!(
        hardened_fault(&file, 0, own_uid()),
        format!("socket dir parent is not a directory: {}", file.display())
    );
}

/// Hardened: the special bits are outside the mask, so 04750, 02750 and 01750 pass like 0750.
///
/// ⛔ Fixture trap: a file system can drop a special bit in silence, and the cell would only check a
/// plain
/// 0750. So the mode is read back.
#[test]
fn hardened_socket_dir_ignores_the_special_mode_bits() {
    use std::os::unix::fs::MetadataExt;

    let dir = tmpdir_0700();
    let sock_dir = dir.path().join("home.sock.d");
    std::fs::create_dir(&sock_dir).expect("fixture: the socket directory");
    let gid = dir_gid(&sock_dir);
    for wanted in [0o4750, 0o2750, 0o1750] {
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(wanted)).unwrap();
        let stored = std::fs::metadata(&sock_dir).unwrap().mode() & 0o7777;
        assert_eq!(
            stored, wanted,
            "fixture: the special bit must stick, wanted {wanted:04o}, stored {stored:04o}"
        );
        assert_eq!(
            validate_socket_dir_hardened(
                SocketPath::for_test(&sock_dir, "s.sock").dir(),
                gid,
                own_uid(),
            ),
            Ok(()),
            "mode {wanted:04o} must pass"
        );
    }
}

/// Both modes refuse a symlink as the socket directory, also when it is spelled `link/.` or
/// `link/`, since a socket path keeps its directory without a `.` or `/` at the end. The fault
/// names the symlink.
///
/// ⛔ Fixture trap: the target MUST pass the check of the mode (0700, or 0750 with the socket
/// group). Otherwise a check that follows the symlink would fail at the target already, and the
/// cell could not tell it apart.
#[test]
fn both_modes_deny_a_symlinked_socket_dir_in_every_spelling() {
    let dir = tmpdir_0700();
    let gid = supplementary_gid();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).expect("fixture: the real directory");
    std::os::unix::fs::chown(&real, None, Some(gid)).expect("fixture: chgrp the real directory");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: the symlink");
    let simple = format!("gateway home is a symbolic link: {}", link.display());
    let hardened = format!(
        "socket dir is a symlink (refusing to follow): {}",
        link.display()
    );

    for spelling in ["", "/.", "/"] {
        let socket_dir = std::path::PathBuf::from(format!("{}{spelling}", link.display()));
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            hardened_fault(&socket_dir, gid, own_uid()),
            hardened,
            "{}",
            socket_dir.display()
        );
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            simple_fault(&socket_dir, own_uid()),
            simple,
            "{}",
            socket_dir.display()
        );
    }
}

#[test]
fn bind_hardened_success_socket_0660_with_group() {
    // A directory with 0750 and the right group passes, and the socket has EXACTLY 0660 AND the
    // socket group. Only with a supplementary group does the chgrp show (`supplementary_gid`).
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().unwrap();
    let gid = supplementary_gid();
    std::os::unix::fs::chown(dir.path(), None, Some(gid)).expect("test: chgrp tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Hardened { gid },
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(result.is_ok(), "hardened bind must succeed: {result:?}");

    let meta = std::fs::metadata(&sock).expect("socket must exist");
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o660,
        "hardened socket must be exactly 0660"
    );
    assert_eq!(meta.gid(), gid, "socket must carry the socket group");
    // The records are those of the simple mode.
    assert_eq!(audit.records()[0].event_kind, "POLICY_ALLOW");
    assert_eq!(audit.records()[1].event_kind, "BIND_INTENT");
    assert_eq!(audit.records()[2].event_kind, "BIND_RESULT");
    assert_eq!(
        audit.records()[2].detail,
        format!("status:success;type:unix;path:{}", sock.display())
    );
    assert!(audit.verify_chain().is_ok());
}

#[test]
fn ensure_hardened_socket_dir_creates_0750_with_group_idempotent() {
    // It creates the directory with its mode and its group, and a second run, as at the next start,
    // is fine too. Only with a supplementary group does the chgrp show: a new directory has the
    // effective gid already.
    use std::os::unix::fs::MetadataExt;
    let parent = crate::test_support::tempdir().unwrap();
    let gid = supplementary_gid();
    let sd = parent.path().join("home.sock.d");

    ensure_hardened_socket_dir(&sd, gid).expect("ensure must succeed");
    let meta = std::fs::metadata(&sd).expect("dir must exist");
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o750, "dir must be 0750");
    assert_eq!(meta.gid(), gid, "dir must carry the socket group");

    ensure_hardened_socket_dir(&sd, gid).expect("ensure must be idempotent");
}

#[test]
fn ensure_hardened_socket_dir_rejects_symlink() {
    // A symlink put there before must not lead chown and chmod to a directory someone else has
    // chosen. LIMIT: a symlink that takes the place between the check and the use is not covered
    // (I-16).
    let parent = crate::test_support::tempdir().unwrap();
    let target = parent.path().join("elsewhere");
    std::fs::create_dir(&target).unwrap();
    let sd = parent.path().join("home.sock.d");
    std::os::unix::fs::symlink(&target, &sd).unwrap();

    assert_eq!(
        refusal_of(ensure_hardened_socket_dir(&sd, supplementary_gid())),
        format!(
            "permission denied: socket dir is a symlink (refusing to follow): {}",
            sd.display()
        )
    );
}

#[test]
fn resolve_group_gid_fails_closed() {
    // An unknown group and a NUL in the name; without a gid there is no hardened socket (I-16).
    assert_eq!(
        refusal_of(resolve_group_gid("gw-no-such-group-xyzzy")),
        "permission denied: socket group does not exist"
    );
    assert_eq!(
        refusal_of(resolve_group_gid("bad\0name")),
        "permission denied: socket group name contains NUL"
    );
}
