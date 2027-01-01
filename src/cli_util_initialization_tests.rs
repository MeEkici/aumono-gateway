//! The root file as it is read, and the setup of a home (`examine_initialization`): what is
//! missing, what cannot be read, and the proofs that follow.
//! Included via `#[path]` in `cli_util_tests.rs` (`mod initialization`). ⛔ PATH TRAP: `super::` is
//! `cli_util::tests` here, NOT `cli_util`.

use super::*;
use crate::cli::test_helpers::abs;

/// A root file of the wrong length is refused; the message names the file, the length read and the
/// length required.
#[test]
fn read_key_root_wrong_length_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("bad.bin");
    std::fs::write(&path, [0u8; 8]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = read_key_root(&path).err().expect("8 bytes are refused");
    assert_eq!(err.to_string(), "key_root.bin: 8 bytes instead of 117");
}

/// A root file with the wrong mode is a misconfiguration and is refused; the message names the
/// file, the mode found and the mode required.
#[test]
fn read_key_root_wrong_permissions_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("bad.bin");
    std::fs::write(
        &path,
        crate::key_root::RootFile::unopenable_for_test().to_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = read_key_root(&path).err().expect("0644 is refused");
    assert_eq!(err, InitFault::KeyRootMode(0o644));
}

/// Only 0600 is accepted: 0400 (no write bit) and 0700 (with an execute bit) differ by one bit each
/// and are refused; a check that only group and others have no bits would accept both.
#[test]
fn read_key_root_accepts_exactly_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("key_root.bin");
    let bytes = crate::key_root::RootFile::unopenable_for_test().to_bytes();
    std::fs::write(&path, &bytes).unwrap();
    for mode in [0o400, 0o700] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = read_key_root(&path).err().expect("only 0600 is accepted");
        assert_eq!(
            err.to_string(),
            format!("key_root.bin file has permissions {mode:04o}, expected 0600")
        );
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_key_root(&path).map(|file| file.to_bytes()), Ok(bytes));
}

/// The name, the messages and the remedies of the root file are written out here, and the name of
/// the earlier salt file: a new name shows up at this cell and does not run silently through all
/// cells that take it from the constant.
#[test]
fn key_root_file_names_are_pinned() {
    assert_eq!(KEY_ROOT_FILE, "key_root.bin");
    assert_eq!(PRE_KEY_ROOT_SALT_FILE, "key_root.salt");
    assert_eq!(
        KEY_ROOT_MISSING_HINT,
        "restore key_root.bin from your backup - do not delete the gateway home"
    );
    assert_eq!(
        PASSPHRASE_DOES_NOT_OPEN,
        "key_root.bin does not open with this passphrase"
    );
    assert_eq!(
        PREDATES_KEY_ROOT_HINT,
        "a home from before key_root.bin is not taken over - run 'gateway init' on a new \
         empty directory; nothing was changed"
    );
}

// -- The setup of a home (`examine_initialization` and its proofs) --

/// The root file of these cells: magic and version, and after that no zeros, so a zeroed file
/// nobody read never passes as read. 117 bytes: magic 4, version 1, and for each of the two hulls a
/// salt of 16 and the hull of 40.
fn examine_root() -> Vec<u8> {
    let mut bytes = b"AGKR\x01".to_vec();
    bytes.resize(117, 0x5a);
    bytes
}

/// How the root file of such a cell lies on the disk.
#[derive(Clone, Copy)]
enum RootOnDisk {
    Absent,
    Valid,
    /// There, but with 0644, so it is refused.
    Unreadable,
    /// Instead of it the salt file of a home from before it.
    Predates,
    /// Valid, and next to it the earlier salt file.
    ValidBesideTheOldSalt,
}

/// A home of the own account with 0700 and this setup. Fixture trap: `private_tempdir` sets 0700
/// explicitly; a home that fails its check would never be measured.
fn home_with(hidden_entry: bool, config: bool, root: RootOnDisk) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::cli::test_helpers::private_tempdir();
    if hidden_entry {
        std::fs::write(dir.path().join(".marker"), b"x").expect("fixture: hidden entry");
    }
    if config {
        std::fs::write(dir.path().join(CONFIG_FILE), b"# config\n").expect("fixture: config.toml");
    }
    let root_path = dir.path().join(KEY_ROOT_FILE);
    let old_salt = || {
        write_file_0600(&dir.path().join(PRE_KEY_ROOT_SALT_FILE), &[0x5a; 16])
            .expect("fixture: the salt of an earlier home");
    };
    match root {
        RootOnDisk::Absent => {}
        RootOnDisk::Valid => write_file_0600(&root_path, &examine_root()).expect("fixture: root"),
        RootOnDisk::Unreadable => {
            write_file_0600(&root_path, &examine_root()).expect("fixture: root");
            std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o644))
                .expect("fixture: chmod 0644");
        }
        RootOnDisk::Predates => old_salt(),
        RootOnDisk::ValidBesideTheOldSalt => {
            write_file_0600(&root_path, &examine_root()).expect("fixture: root");
            old_salt();
        }
    }
    dir
}

/// The four answers of a measurement: empty, what is missing, the proof "set up", the proof "root
/// file read"; the proofs as the bytes of the root file they read.
type Verdicts = (
    bool,
    Option<MissingInitFiles>,
    Result<Vec<u8>, InitFault>,
    Result<Vec<u8>, InitFault>,
);

/// Measures `dir` as the dispatch does: first the check of the home, then the setup. Every answer
/// comes from a measurement of its OWN, since a proof consumes it.
fn verdicts(dir: &Path) -> Verdicts {
    let home =
        VerifiedHome::check(abs(dir), process_uid()).expect("fixture: the home passes the gate");
    let examined = || examine_initialization(&home).expect("fixture: the home is measurable");
    (
        examined().is_empty(),
        examined().missing(),
        examined()
            .into_initialized()
            .map(|initialized| initialized.rooted().root_file().to_bytes()),
        examined()
            .into_rooted()
            .map(|rooted| rooted.root_file().to_bytes()),
    )
}

/// The verdicts over "empty", `config.toml`, the root file (missing, read, unreadable) and the
/// earlier salt file. For every condition there is a pair of cases in which only that one changes:
/// - empty: 1 and 2
/// - the config: 2 and 3 without a root file, 4 and 5 with one, 7 and 6 with an unreadable one, 9
///   and 8 with the earlier salt file
/// - the root file with a config: 3, 5 and 6
/// - the earlier salt file: 3 and 8 without a root file, 5 and 10 next to one
///
/// A root file that is there but unreadable is not missing. A home from before it lacks it, and
/// both proofs refuse such a home. For the proof "root file read" the file is enough, without a
/// `config.toml`. The proof carries the checked path.
#[test]
fn examine_initialization_verdicts_follow_every_condition() {
    let unreadable = || InitFault::KeyRootMode(0o644);
    let cases: Vec<(&str, bool, bool, RootOnDisk, Verdicts)> = vec![
        (
            "1 empty",
            false,
            false,
            RootOnDisk::Absent,
            (
                true,
                None,
                Err(InitFault::NotInitialized),
                Err(InitFault::NotInitialized),
            ),
        ),
        (
            "2 a hidden entry only",
            true,
            false,
            RootOnDisk::Absent,
            (
                false,
                Some(MissingInitFiles::ConfigAndKeyRoot),
                Err(InitFault::Incomplete(MissingInitFiles::ConfigAndKeyRoot)),
                Err(InitFault::Incomplete(MissingInitFiles::ConfigAndKeyRoot)),
            ),
        ),
        (
            "3 config.toml only",
            false,
            true,
            RootOnDisk::Absent,
            (
                false,
                Some(MissingInitFiles::KeyRoot),
                Err(InitFault::KeyRootMissing),
                Err(InitFault::KeyRootMissing),
            ),
        ),
        (
            "4 key root file only",
            false,
            false,
            RootOnDisk::Valid,
            (
                false,
                Some(MissingInitFiles::Config),
                Err(InitFault::Incomplete(MissingInitFiles::Config)),
                Ok(examine_root()),
            ),
        ),
        (
            "5 config.toml and key root file",
            false,
            true,
            RootOnDisk::Valid,
            (false, None, Ok(examine_root()), Ok(examine_root())),
        ),
        (
            "6 config.toml and an unreadable key root file",
            false,
            true,
            RootOnDisk::Unreadable,
            (false, None, Err(unreadable()), Err(unreadable())),
        ),
        (
            "7 an unreadable key root file only",
            false,
            false,
            RootOnDisk::Unreadable,
            (
                false,
                Some(MissingInitFiles::Config),
                Err(InitFault::Incomplete(MissingInitFiles::Config)),
                Err(unreadable()),
            ),
        ),
        (
            "8 config.toml and the salt of an earlier home",
            false,
            true,
            RootOnDisk::Predates,
            (
                false,
                Some(MissingInitFiles::KeyRoot),
                Err(InitFault::PredatesKeyRoot),
                Err(InitFault::PredatesKeyRoot),
            ),
        ),
        (
            "9 the salt of an earlier home only",
            false,
            false,
            RootOnDisk::Predates,
            (
                false,
                Some(MissingInitFiles::ConfigAndKeyRoot),
                Err(InitFault::PredatesKeyRoot),
                Err(InitFault::PredatesKeyRoot),
            ),
        ),
        (
            "10 config.toml, key root file and the salt of an earlier home",
            false,
            true,
            RootOnDisk::ValidBesideTheOldSalt,
            (false, None, Ok(examine_root()), Ok(examine_root())),
        ),
    ];
    let mut wrong = Vec::new();
    for (label, hidden_entry, config, root, expected) in cases {
        let dir = home_with(hidden_entry, config, root);
        let got = verdicts(dir.path());
        if got != expected {
            wrong.push(format!("{label}: expected {expected:?}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "wrong verdicts:\n{}", wrong.join("\n"));

    let dir = home_with(false, true, RootOnDisk::Valid);
    let home = VerifiedHome::check(abs(dir.path()), process_uid()).expect("fixture: gate");
    let initialized = examine_initialization(&home)
        .and_then(Initialization::into_initialized)
        .expect("fixture: an initialized home");
    assert_eq!(
        initialized.path(),
        dir.path(),
        "the proof names the checked home"
    );
    assert_eq!(initialized.rooted().path(), dir.path());
}

/// The limits of reading the root file, measured at the setup: exactly 117 bytes with magic and
/// version and exactly 0600 are read. 116 and 118 bytes, another magic, another version, 0400, 0644
/// and 0700 are `KeyRootUnreadable` with the cause, never "missing". At the cap for reading, 256
/// bytes are read and refused for their length, and 257 bytes are refused before that.
#[test]
fn examine_initialization_reads_the_key_root_file_only_at_its_exact_bounds() {
    use std::os::unix::fs::PermissionsExt;
    let resized = |len: usize| {
        let mut bytes = examine_root();
        bytes.resize(len, 0x5a);
        bytes
    };
    let mut other_magic = examine_root();
    other_magic[0] = b'X';
    let mut other_version = examine_root();
    other_version[4] = 2;
    type RootCase = (Vec<u8>, u32, Result<Vec<u8>, &'static str>);
    let cases: [RootCase; 8] = [
        (
            resized(116),
            0o600,
            Err("key_root.bin: 116 bytes instead of 117"),
        ),
        (resized(117), 0o600, Ok(examine_root())),
        (
            resized(118),
            0o600,
            Err("key_root.bin: 118 bytes instead of 117"),
        ),
        (other_magic, 0o600, Err("key_root.bin: not a key root file")),
        (
            other_version,
            0o600,
            Err("key_root.bin: version 2, this gateway reads version 1"),
        ),
        (
            examine_root(),
            0o400,
            Err("key_root.bin file has permissions 0400, expected 0600"),
        ),
        (
            examine_root(),
            0o644,
            Err("key_root.bin file has permissions 0644, expected 0600"),
        ),
        (
            examine_root(),
            0o700,
            Err("key_root.bin file has permissions 0700, expected 0600"),
        ),
    ];
    let mut wrong = Vec::new();
    for (bytes, mode, expected) in cases {
        let len = bytes.len();
        let dir = home_with(false, true, RootOnDisk::Absent);
        let root_path = dir.path().join(KEY_ROOT_FILE);
        std::fs::write(&root_path, &bytes).expect("fixture: root bytes");
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(mode))
            .expect("fixture: root mode");
        let expected = expected.map_err(|diagnosis| match mode {
            0o600 => InitFault::KeyRootUnreadable(diagnosis.to_string()),
            mode => InitFault::KeyRootMode(mode),
        });
        let (_, missing, initialized, _) = verdicts(dir.path());
        if missing.is_some() || initialized != expected {
            wrong.push(format!(
                "{len} bytes, {mode:04o}: missing {missing:?}, got {initialized:?}"
            ));
        }
    }
    for (len, cause) in [
        (256, "key_root.bin: 256 bytes instead of 117"),
        (
            257,
            "cannot read key_root.bin: file exceeds limit of 256 bytes",
        ),
    ] {
        let dir = home_with(false, true, RootOnDisk::Absent);
        let root_path = dir.path().join(KEY_ROOT_FILE);
        std::fs::write(&root_path, resized(len)).expect("fixture: root bytes");
        std::fs::set_permissions(&root_path, std::fs::Permissions::from_mode(0o600))
            .expect("fixture: root mode");
        let (_, missing, initialized, _) = verdicts(dir.path());
        let unreadable = Err(InitFault::KeyRootUnreadable(cause.to_string()));
        if missing.is_some() || initialized != unreadable {
            wrong.push(format!(
                "{len} bytes at the read limit: missing {missing:?}, got {initialized:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "key root bounds misjudged:\n{}",
        wrong.join("\n")
    );
}

/// A root file that is no regular file never counts as missing: a dangling link and a link loop
/// fail at `stat`, a FIFO at the type. Each is `KeyRootUnreadable`, and the FIFO does not hang the
/// measurement. It runs in a thread with a deadline, so an open that blocks fails the cell instead
/// of stopping it forever.
#[test]
fn examine_initialization_never_takes_an_odd_key_root_file_for_a_missing_one() {
    fn fifo(root_file: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(root_file.as_os_str().as_bytes())
            .expect("fixture: path without NUL");
        // SAFETY: a valid string that ends with NUL, for a path in the own tempdir; the result is
        // checked at once.
        let rc = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "fixture: mkfifo");
    }
    type Plant = (&'static str, fn(&Path), fn(&Path) -> String);
    let plants: [Plant; 3] = [
        (
            "dangling link",
            |root_file| {
                std::os::unix::fs::symlink(root_file.with_file_name("gone"), root_file)
                    .expect("fixture: dangling link");
            },
            |root_file| at_path("stat", libc::ENOENT, root_file),
        ),
        (
            "link loop",
            |root_file| {
                std::os::unix::fs::symlink(root_file, root_file).expect("fixture: link loop")
            },
            |root_file| at_path("stat", libc::ELOOP, root_file),
        ),
        ("fifo", fifo, |_| {
            "cannot read key_root.bin: not a regular file (FIFO/device/directory rejected)"
                .to_string()
        }),
    ];
    let mut wrong = Vec::new();
    for (label, plant, cause) in plants {
        let dir = home_with(false, true, RootOnDisk::Absent);
        plant(&dir.path().join(KEY_ROOT_FILE));
        let unreadable = Err(InitFault::KeyRootUnreadable(cause(
            &dir.path().join(KEY_ROOT_FILE),
        )));
        let path = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tx.send(verdicts(&path)).expect("the cell waits");
        });
        let (_, missing, initialized, rooted) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{label}: the measurement hung"));
        if missing.is_some() || initialized != unreadable || rooted != unreadable {
            wrong.push(format!(
                "{label}: missing {missing:?}, initialized {initialized:?}, rooted {rooted:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "odd key root files misjudged:\n{}",
        wrong.join("\n")
    );
}

/// A home that cannot be measured any more after its check is `NotExaminable`, never "not
/// initialized" or "incomplete":
/// - (a) After the check the path is a link loop, so the entries cannot be read.
/// - (b) After the check the directory has no search permission, so nobody can tell whether there
///   is a `config.toml`.
///
/// Fixture trap: the proof of the check holds only the path; to swap it afterwards is what someone
/// with the same UID can do. For root (b) does not work, so the cell needs an account without
/// CAP_DAC_OVERRIDE. LIMIT: the errors of asking for the root file and for the earlier salt file
/// cannot be made alone: all three names are in the same directory, and every error that can be
/// made meets `config.toml` first. An error in the middle of reading the entries, after a
/// successful open, cannot be produced reliably.
#[test]
fn examine_initialization_reports_an_unmeasurable_home() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "fixture: a permission-based fault needs a non-root test user"
    );

    let tmp = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = tmp.path().join("home");
    std::fs::create_dir(&path).expect("fixture: home");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let home =
        VerifiedHome::check(abs(&path), process_uid()).expect("fixture: the home passes the gate");
    crate::persist::rename(&path, &tmp.path().join("moved")).expect("fixture: move the home away");
    std::os::unix::fs::symlink(&path, &path).expect("fixture: link loop at the home path");
    let looped = examine_initialization(&home);
    let cause = std::io::Error::from_raw_os_error(libc::ELOOP).kind();
    assert_eq!(
        looped.as_ref().err(),
        Some(&InitFault::NotExaminable(format!(
            "cannot read gateway home ({cause})"
        ))),
        "(a) an unreadable home is not measurable"
    );

    let dir = home_with(false, true, RootOnDisk::Valid);
    let home = VerifiedHome::check(abs(dir.path()), process_uid())
        .expect("fixture: the home passes the gate");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o600))
        .expect("fixture: drop the search permission");
    let blind = examine_initialization(&home);
    // The mode is restored BEFORE the asserts, or the tempdir cannot go.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("fixture: restore 0700");
    let config = dir.path().join(CONFIG_FILE);
    assert_eq!(
        blind.as_ref().err(),
        Some(&InitFault::NotExaminable(at_path(
            UNDECIDABLE,
            libc::EACCES,
            &config
        ))),
        "(b) an undecidable config.toml is not measurable"
    );
}
