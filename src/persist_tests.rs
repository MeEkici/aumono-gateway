//! The tests of `persist`, included via `#[path]` in `persist.rs` (`mod tests`; `super::` =
//! `persist`).

use super::*;

/// What can stand in the place of a lock file without being a regular file, each with its name and
/// what puts it there. A directory is not among them: it fails with a reason of its own (`EISDIR`).
/// Fixture trap: a symlink leads to [`beside`]; only the last one has a file there.
pub(crate) const NO_REGULAR_FILES: [(&str, Put); 4] = [
    ("a FIFO", put_fifo),
    ("a socket", |path| {
        std::os::unix::net::UnixListener::bind(path).expect("fixture: a socket");
    }),
    ("a symlink without a target", |path| {
        std::os::unix::fs::symlink(beside(path), path).expect("fixture: a symlink");
    }),
    ("a symlink to a file", |path| {
        std::fs::write(beside(path), b"of somebody else").expect("fixture: a file");
        std::os::unix::fs::symlink(beside(path), path).expect("fixture: a symlink");
    }),
];

/// Puts something at a path.
pub(crate) type Put = fn(&Path);

/// Where the symlinks of [`NO_REGULAR_FILES`] at `path` lead.
pub(crate) fn beside(path: &Path) -> std::path::PathBuf {
    path.with_extension("beside")
}

/// Puts a FIFO at `path`.
pub(crate) fn put_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fixture: no NUL");
    // SAFETY: a valid string with a NUL at its end that lives until after the call; std has no
    // mkfifo. The result is checked at once.
    let rc = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "fixture: mkfifo");
}

/// What the refusal of a lock file at `path` says that is no regular file.
pub(crate) fn no_regular_file(path: &Path) -> String {
    format!(
        "not a regular file (FIFO, socket, device or symlink): {}",
        path.display()
    )
}

/// What `run` returns. A call that hangs would report nothing, so the cell fails if it has not
/// returned after 10 s. Fixture trap: the thread of such a call stays until the process ends.
pub(crate) fn without_hanging<T: Send + 'static>(
    what: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(run()).expect("the cell waits"));
    match rx.recv_timeout(std::time::Duration::from_secs(10)) {
        Ok(returned) => returned,
        Err(_) => panic!("{what}: the call hangs"),
    }
}

/// Opens the umask of the process: from now on nothing is taken away from the mode with which the
/// program creates something. Otherwise a cell about such a mode would show nothing if it was
/// started under 0o077. Fixture trap: the umask holds for the whole process, so the helper first
/// checks that the cell is alone in it.
pub(crate) fn open_umask() {
    crate::test_support::assert_alone_in_process();
    // SAFETY: umask(2) with a constant, no pointer, no error; std has no way to call it.
    unsafe { libc::umask(0) };
}

/// The number of open descriptors of the process.
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("fixture: the descriptor directory")
        .count()
}

/// A reader of the FIFO `path`: with it, opening the FIFO for writing succeeds at once.
fn reader_of(path: &Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .expect("fixture: a reader of the FIFO")
}

/// A lock file that is missing is created empty with 0600, also under an open umask, and one that
/// is there keeps its content; in both cases a second open of it sees the lock.
#[test]
fn a_lock_file_is_created_private_and_never_truncated() {
    use std::os::unix::fs::PermissionsExt;
    open_umask();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("x.lock");

    let first = open_lock_file(&path).expect("a missing lock file is created");
    let created = std::fs::metadata(&path).expect("it is there");
    assert_eq!(
        (created.len(), created.permissions().mode() & 0o7777),
        (0, 0o600)
    );
    std::fs::write(&path, b"kept").expect("fixture: content");
    first.try_lock().expect("the lock is free");

    let second = open_lock_file(&path).expect("a lock file that is there opens");
    assert!(
        matches!(second.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "both are the same file"
    );
    assert_eq!(std::fs::read(&path).expect("it reads"), b"kept");
}

/// What is no regular file is refused at once and named, also what opens without waiting: a FIFO
/// that somebody reads, and a device. Every other failure keeps its own reason.
#[test]
fn a_lock_file_has_to_be_a_regular_file() {
    let refusal = |path: &Path| {
        let asked = path.to_path_buf();
        without_hanging("open_lock_file", move || {
            open_lock_file(&asked)
                .map(drop)
                .map_err(|e| (e.raw_os_error(), e.to_string()))
        })
    };
    for (what, put) in NO_REGULAR_FILES {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join("x.lock");
        put(&path);
        assert_eq!(
            refusal(&path),
            Err((None, no_regular_file(&path))),
            "{what}"
        );
    }

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let read = dir.path().join("read.lock");
    put_fifo(&read);
    let _reader = reader_of(&read);
    for path in [read.as_path(), Path::new("/dev/null")] {
        assert_eq!(refusal(path), Err((None, no_regular_file(path))));
    }

    let folder = dir.path().join("folder.lock");
    std::fs::create_dir(&folder).expect("fixture: a directory");
    for (path, errno) in [
        (folder, libc::EISDIR),
        (dir.path().join("missing/x.lock"), libc::ENOENT),
    ] {
        let reason = std::io::Error::from_raw_os_error(errno).to_string();
        assert_eq!(refusal(&path), Err((Some(errno), reason)), "{path:?}");
    }
}

/// Opening a lock file leaves no descriptor open, whichever way it ends: opened, refused before it
/// opens (a FIFO without a reader), refused after it (with one), failed.
///
/// Fixture trap: as in `atomic_write_releases_its_descriptors_on_every_path`.
#[test]
fn opening_a_lock_file_releases_its_descriptors_on_every_path() {
    const ROUNDS: usize = 200;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let at = |name: &str| dir.path().join(name);
    put_fifo(&at("fifo.lock"));
    put_fifo(&at("read.lock"));
    let _reader = reader_of(&at("read.lock"));
    let ways = ["x.lock", "fifo.lock", "read.lock", "missing/x.lock"].map(at);

    let before = open_fds();
    let opened = without_hanging("open_lock_file", move || {
        ways.map(|path| {
            (0..ROUNDS)
                .filter(|_| open_lock_file(&path).is_ok())
                .count()
        })
    });
    let after = open_fds();

    assert_eq!(opened, [ROUNDS, 0, 0, 0]);
    assert!(
        after < before + 100,
        "descriptor count grew from {before} to {after} over {ROUNDS} rounds of four paths - \
         a leak adds {ROUNDS} per path"
    );
}

/// `atomic_write` writes exactly these bytes to the target, with mode 0600 also under an open
/// umask, and leaves no temp file. Empty data gives an empty file, not a missing one.
#[test]
fn t1_normal_write_content_and_permissions() {
    open_umask();
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("data.bin");

    let data = b"critical-payload-\x00\xff";
    atomic_write(&target, data).unwrap();

    let read_back = std::fs::read(&target).unwrap();
    assert_eq!(read_back, data, "the content must match byte for byte");

    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the permissions must be 0600, were: {mode:o}");
    }

    let tmps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.contains(".tmp.")))
        .collect();
    assert!(tmps.is_empty(), "no tmp files allowed, found: {tmps:?}");

    atomic_write(&target, b"").unwrap();
    let read_back = std::fs::read(&target).unwrap();
    assert!(read_back.is_empty(), "empty data must give an empty file");
}

/// A second write replaces the whole file.
///
/// LIMIT: that a reader never sees half a file is a property of rename (POSIX); this cell does not
/// check it.
#[test]
fn t2_overwrite_replaces_existing() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("state.json");

    let first = b"AAAA-first-content";
    let second = b"BBBB-second-content-longer";

    atomic_write(&target, first).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), first);

    atomic_write(&target, second).unwrap();
    let final_content = std::fs::read(&target).unwrap();

    assert_eq!(
        final_content, second,
        "the content must be exactly the second write"
    );

    // Nothing is left of the first content.
    assert_eq!(final_content.len(), second.len());
}

/// If the rename fails, as the target is a directory (EISDIR), the temp file is removed and the
/// target stays as it is.
#[test]
fn t3_rename_failure_cleans_up_tmp() {
    let dir = crate::test_support::tempdir().unwrap();

    let target = dir.path().join("target.dat");
    std::fs::create_dir(&target).unwrap();

    let result = atomic_write(&target, b"payload");
    assert!(
        result.is_err(),
        "atomic_write must fail when the target is a directory"
    );

    let err = result.unwrap_err();
    assert!(matches!(err, WriteError::Unchanged(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        std::io::Error::from_raw_os_error(libc::EISDIR).to_string()
    );

    // The temp file would be next to the target.
    let tmps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.contains(".tmp.")))
        .collect();
    assert!(
        tmps.is_empty(),
        "the cleanup must remove the tmp after the rename error, found: {tmps:?}"
    );

    assert!(target.is_dir(), "the target directory must not be changed");
}

/// In a directory without the right to write the temp file cannot be created: the error comes back,
/// and there is no file.
///
/// Fixture trap: for root the permissions do not hold, and the write succeeds.
#[test]
fn t4_create_failure_returns_err_no_orphan() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let readonly_sub = dir.path().join("readonly");
    std::fs::create_dir(&readonly_sub).unwrap();

    let mut perms = std::fs::metadata(&readonly_sub).unwrap().permissions();
    perms.set_mode(0o555);
    std::fs::set_permissions(&readonly_sub, perms).unwrap();

    let target = readonly_sub.join("data.bin");
    let result = atomic_write(&target, b"data");
    assert!(
        matches!(result, Err(WriteError::Unchanged(_))),
        "atomic_write must fail in a read-only dir: {result:?}"
    );

    let count = std::fs::read_dir(&readonly_sub).unwrap().count();
    assert_eq!(count, 0, "no files may exist in the read-only dir");

    let mut perms = std::fs::metadata(&readonly_sub).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&readonly_sub, perms).unwrap();
}

/// If only the sync of the directory fails, after the rename, `atomic_write` says that the target
/// was replaced: it has the new content, and no temp file is left.
///
/// Fixture: `test_support::with_unsyncable_dir`.
#[test]
fn atomic_write_reports_a_replaced_target_when_the_directory_cannot_be_synced() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let sub = dir.path().join("unsyncable");
    std::fs::create_dir(&sub).expect("fixture: the directory");
    let target = sub.join("data.bin");
    std::fs::write(&target, b"old").expect("fixture: the old content");

    let result = crate::test_support::with_unsyncable_dir(&sub, || atomic_write(&target, b"new"));

    let err = result.expect_err("the directory sync fails");
    assert!(matches!(err, WriteError::Replaced(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        format!(
            "written, directory sync failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"new");
    assert_eq!(
        crate::test_support::entry_names(&sub),
        ["data.bin"],
        "no tmp remains"
    );
}

/// A rename that reports an error although it happened counts as done: the target is the entry that
/// was the source.
/// Fixture: the hook renames the entry itself, so the rename behind it finds no source.
#[test]
fn a_rename_that_happened_counts_although_it_reports_an_error() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    for old in [None, Some(b"old")] {
        std::fs::write(&from, b"new").expect("fixture: the source");
        if let Some(old) = old {
            std::fs::write(&to, old).expect("fixture: the target");
        }

        let renamed = with_rename_hook(
            |from, to| rename(from, to).expect("fixture: the rename whose answer gets lost"),
            || rename(&from, &to),
        );

        assert!(renamed.is_ok(), "{old:?}: {renamed:?}");
        assert_eq!(std::fs::read(&to).expect("the target reads"), b"new");
        assert_eq!(crate::test_support::entry_names(dir.path()), ["to"]);
    }
}

/// A rename that did not happen reports its own error, whatever stands at the target: nothing, the
/// old file, or a folder in the way.
#[test]
fn a_rename_that_did_not_happen_reports_its_error() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    let source_away = |from: &Path, _: &Path| {
        std::fs::remove_file(from).expect("fixture: the source away");
    };
    let errno_of =
        |renamed: Result<(), std::io::Error>| renamed.expect_err("the rename fails").raw_os_error();

    std::fs::write(&from, b"new").expect("fixture: the source");
    let nothing = with_rename_hook(source_away, || rename(&from, &to));
    assert_eq!(errno_of(nothing), Some(libc::ENOENT));
    assert!(crate::test_support::entry_names(dir.path()).is_empty());

    std::fs::write(&from, b"new").expect("fixture: the source");
    std::fs::write(&to, b"old").expect("fixture: the target");
    let old_file = with_rename_hook(source_away, || rename(&from, &to));
    assert_eq!(errno_of(old_file), Some(libc::ENOENT));
    assert_eq!(std::fs::read(&to).expect("the target reads"), b"old");

    std::fs::write(&from, b"new").expect("fixture: the source");
    std::fs::remove_file(&to).expect("fixture: the target away");
    std::fs::create_dir(&to).expect("fixture: a folder at the target");
    assert_eq!(errno_of(rename(&from, &to)), Some(libc::EISDIR));
    assert_eq!(std::fs::read(&from).expect("the source reads"), b"new");

    let missing = rename(&dir.path().join("missing"), &from);
    assert_eq!(errno_of(missing), Some(libc::ENOENT));
    assert_eq!(std::fs::read(&from).expect("the target reads"), b"new");
}

/// Both writers go on after a rename whose answer got lost: the target holds the new content, and
/// that is no error. If the temp file is gone instead, the target is unchanged, and they say so.
#[test]
fn both_writers_tell_a_lost_answer_from_a_rename_that_did_not_happen() {
    type Writer = fn(&Path) -> Result<(), WriteError>;
    let writers: [(&str, Writer); 2] = [
        ("atomic_write", |target| atomic_write(target, b"new")),
        ("replace_unchanged", |target| {
            replace_unchanged(target, b"new", 0o600, Some(stamp_of(target))).map_err(|e| match e {
                ReplaceError::Write(cause) => cause,
                ReplaceError::Changed => panic!("fixture: nobody changed the target"),
            })
        }),
    ];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("data.bin");
    for (name, write) in writers {
        std::fs::write(&target, b"old").expect("fixture: the old content");
        let gone = with_rename_hook(
            |tmp, _| std::fs::remove_file(tmp).expect("fixture: the temp file away"),
            || write(&target),
        );
        assert!(
            matches!(&gone, Err(WriteError::Unchanged(e)) if e.raw_os_error() == Some(libc::ENOENT)),
            "{name}: {gone:?}"
        );
        assert_eq!(std::fs::read(&target).expect("the target reads"), b"old");

        let lost = with_rename_hook(
            |tmp, to| rename(tmp, to).expect("fixture: the rename whose answer gets lost"),
            || write(&target),
        );
        assert!(lost.is_ok(), "{name}: {lost:?}");
        assert_eq!(std::fs::read(&target).expect("the target reads"), b"new");
        assert_eq!(
            crate::test_support::entry_names(dir.path()),
            ["data.bin"],
            "{name}: no tmp remains"
        );
    }
}

/// An entry that has the name of the temp file, such as a symlink, is neither followed nor written
/// to. The target gets the content as a file of its own.
///
/// ⛔ Fixture trap: the name carries the process id and a counter that starts at 0 in each process,
/// and the cell runs in its own process. So its first write takes `data.bin.tmp.<pid>.0`. If the
/// planted entry is still there afterwards, that was not the name in use.
#[test]
fn atomic_write_neither_follows_nor_writes_an_entry_at_its_tmp_name() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("data.bin");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"victim").expect("fixture: the victim");
    let planted = dir
        .path()
        .join(format!("data.bin.tmp.{}.0", std::process::id()));
    std::os::unix::fs::symlink(&victim, &planted).expect("fixture: the planted symlink");

    atomic_write(&target, b"payload").expect("the write succeeds");

    assert!(
        planted.symlink_metadata().is_err(),
        "fixture: the planted entry was the name in use"
    );
    assert_eq!(
        std::fs::read(&victim).expect("the victim reads"),
        b"victim",
        "the symlink target stays untouched"
    );
    let meta = target.symlink_metadata().expect("the target exists");
    assert!(meta.file_type().is_file(), "the target is a regular file");
    assert_eq!(
        std::fs::read(&target).expect("the target reads"),
        b"payload"
    );
}

/// If an entry at the name of the temp file cannot be removed, the write fails before the rename:
/// the target and the entry stay as they are.
///
/// Fixture: as in [`atomic_write_neither_follows_nor_writes_an_entry_at_its_tmp_name`], here with a
/// target without an extension (`data.tmp.<pid>.0`). A directory with a file in it has the name.
/// The expected cause comes from a `remove_file` on another directory.
#[test]
fn an_entry_at_the_tmp_name_that_cannot_be_removed_leaves_the_target_unchanged() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("data");
    std::fs::write(&target, b"old").expect("fixture: the old content");
    let planted_name = format!("data.tmp.{}.0", std::process::id());
    let planted = dir.path().join(&planted_name);
    std::fs::create_dir(&planted).expect("fixture: a directory at the tmp name");
    std::fs::write(planted.join("entry"), b"x").expect("fixture: content in it");
    let probe = dir.path().join("probe");
    std::fs::create_dir(&probe).expect("fixture: a directory to remove");
    let cause = std::fs::remove_file(&probe).expect_err("fixture: remove_file refuses a directory");
    std::fs::remove_dir(&probe).expect("fixture: the probe is removed");

    let result = atomic_write(&target, b"new");

    assert!(
        matches!(&result, Err(WriteError::Unchanged(e)) if e.raw_os_error() == cause.raw_os_error()),
        "{result:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"old");
    assert_eq!(
        std::fs::read(planted.join("entry")).expect("the entry reads"),
        b"x"
    );
    assert_eq!(
        crate::test_support::entry_names(dir.path()),
        ["data", planted_name.as_str()],
        "no tmp remains"
    );
}

/// If writing the temp file fails, the target is unchanged and no temp file is left.
///
/// Fixture: `test_support::with_file_size_limit` with one byte makes the write fail after the first
/// byte (`EFBIG`).
#[test]
fn a_failed_tmp_write_leaves_the_target_unchanged_and_no_tmp() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("data.bin");
    std::fs::write(&target, b"old").expect("fixture: the old content");

    let result = crate::test_support::with_file_size_limit(1, || atomic_write(&target, b"new"));

    assert!(
        matches!(&result, Err(WriteError::Unchanged(e)) if e.raw_os_error() == Some(libc::EFBIG)),
        "{result:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"old");
    assert_eq!(
        crate::test_support::entry_names(dir.path()),
        ["data.bin"],
        "no tmp remains"
    );
}

/// Many writes leave no descriptor open, whichever way they end: a success, a failed rename, a temp
/// file that cannot be created, a directory that cannot be synced.
///
/// Fixture trap: it counts the entries in `/proc/self/fd` before and after 200 rounds of each way.
/// A leak adds up to 200 for each way and descriptor; what other threads of the process open stays
/// far below the bound. Each round checks its result: for root the permissions of the directory do
/// not hold, and the cell fails.
#[test]
fn atomic_write_releases_its_descriptors_on_every_path() {
    use std::os::unix::fs::PermissionsExt;
    const ROUNDS: usize = 200;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("data.bin");
    let directory_target = dir.path().join("directory");
    std::fs::create_dir(&directory_target).expect("fixture: a directory as the target");
    let readonly = dir.path().join("readonly");
    std::fs::create_dir(&readonly).expect("fixture: the read-only directory");
    let unsyncable = dir.path().join("unsyncable");
    std::fs::create_dir(&unsyncable).expect("fixture: the unsyncable directory");

    let before = open_fds();
    for round in 0..ROUNDS {
        let written = atomic_write(&target, b"x");
        assert!(matches!(written, Ok(())), "round {round}: {written:?}");
        let renamed = atomic_write(&directory_target, b"x");
        assert!(
            matches!(renamed, Err(WriteError::Unchanged(_))),
            "round {round}: {renamed:?}"
        );
    }
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555))
        .expect("fixture: read and search only");
    let refused: Vec<_> = (0..ROUNDS)
        .map(|_| atomic_write(&readonly.join("data.bin"), b"x"))
        .collect();
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    let replaced: Vec<_> = crate::test_support::with_unsyncable_dir(&unsyncable, || {
        (0..ROUNDS)
            .map(|_| atomic_write(&unsyncable.join("data.bin"), b"x"))
            .collect()
    });
    let after = open_fds();

    for result in &refused {
        assert!(
            matches!(result, Err(WriteError::Unchanged(_))),
            "{result:?}"
        );
    }
    for result in &replaced {
        assert!(matches!(result, Err(WriteError::Replaced(_))), "{result:?}");
    }
    assert!(
        after < before + 100,
        "descriptor count grew from {before} to {after} over {ROUNDS} rounds of four paths - \
         a leak adds {ROUNDS} per path"
    );
}

/// `remove_if_present` removes a file, and a missing one is no error.
#[test]
fn remove_if_present_removes_a_file_and_accepts_a_missing_one() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("intent.json");
    std::fs::write(&path, b"x").expect("fixture: the file");

    remove_if_present(&path).expect("an existing file is removed");
    assert!(!path.exists(), "the file is gone");
    remove_if_present(&path).expect("a missing file is no error");
}

/// Every other error goes to the caller.
///
/// Fixture: the path is a directory with a file in it, at which `remove_file` fails with another
/// kind than `NotFound`.
#[test]
fn remove_if_present_reports_an_entry_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("intent.json");
    std::fs::create_dir(&path).expect("fixture: the path as a directory");
    std::fs::write(path.join("entry"), b"x").expect("fixture: content in it");

    let err = remove_if_present(&path).expect_err("a directory is not removed");

    assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
    assert!(path.exists(), "the entry stays");
}

/// After `add_name` a file has both names, and a second call succeeds without an effect. When
/// `atomic_write` replaces the first, the second keeps the old content.
#[test]
fn a_file_gets_a_second_name_that_outlives_the_replaced_first() {
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("chain.json");
    let second = dir.path().join("chain.kept.json");
    std::fs::write(&path, b"old").expect("fixture: the file");
    let inode = |of: &Path| std::fs::symlink_metadata(of).expect("the entry").ino();

    for call in ["the first call", "the second call"] {
        assert!(add_name(&path, &second).is_ok(), "{call}");
        assert_eq!(inode(&path), inode(&second), "{call}: one file, two names");
    }
    atomic_write(&path, b"new").expect("fixture: the first name is replaced");

    assert_eq!(std::fs::read(&path).expect("the first name"), b"new");
    assert_eq!(std::fs::read(&second).expect("the second name"), b"old");
}

/// Another entry under the second name stays as it is.
///
/// Fixture: a file with the same content, which only its inode tells apart; a symlink to the file
/// itself, which would pass for its second name if it were followed; and a symlink without a
/// target, which `exists` would not see.
#[test]
fn another_entry_under_the_second_name_stays_untouched() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("chain.json");
    std::fs::write(&path, b"old").expect("fixture: the file");
    let same_content = dir.path().join("same.json");
    std::fs::write(&same_content, b"old").expect("fixture: the same content");
    let link_to_it = dir.path().join("link.json");
    std::os::unix::fs::symlink(&path, &link_to_it).expect("fixture: a link to the file");
    let dangling = dir.path().join("dangling.json");
    std::os::unix::fs::symlink(dir.path().join("none"), &dangling).expect("fixture: a dead link");

    for second in [same_content, link_to_it, dangling] {
        let before = stamp_of(&second);
        let named = add_name(&path, &second);
        assert!(
            matches!(named, Err(NameError::Taken)),
            "{second:?}: {named:?}"
        );
        assert_eq!(stamp_of(&second), before, "{second:?} stays");
    }
}

/// Without the file `add_name` fails with the reason of the system and creates nothing.
#[test]
fn add_name_reports_a_missing_file() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let second = dir.path().join("chain.kept.json");

    let named = add_name(&dir.path().join("chain.json"), &second);

    assert!(
        matches!(&named, Err(NameError::Failed(e)) if e.kind() == std::io::ErrorKind::NotFound),
        "{named:?}"
    );
    assert!(std::fs::symlink_metadata(&second).is_err(), "no entry");
}

/// The state of the file `path`, without following a symlink.
fn stamp_of(path: &Path) -> FileStamp {
    FileStamp::of(&std::fs::symlink_metadata(path).expect("fixture: the file"))
}

/// If the target is still as it was read, `replace_unchanged` replaces it: the new content, the
/// permissions handed in, a new inode, and no temp file left.
#[test]
fn replace_unchanged_replaces_an_unchanged_target_with_the_given_rights() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("rc");
    std::fs::write(&target, b"old").expect("fixture: the old content");
    let before = stamp_of(&target);
    let inode = std::fs::metadata(&target)
        .expect("fixture: the target")
        .ino();

    replace_unchanged(&target, b"new", 0o640, Some(before)).expect("the target is replaced");

    let meta = std::fs::metadata(&target).expect("the target");
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"new");
    assert_eq!(
        meta.permissions().mode() & 0o7777,
        0o640,
        "the given rights"
    );
    assert_ne!(meta.ino(), inode, "replaced, not written in place");
    assert_eq!(
        crate::test_support::entry_names(dir.path()),
        ["rc"],
        "no tmp remains"
    );
}

/// If nothing was there at the read and still is not, `replace_unchanged` creates the target with
/// the permissions handed in.
#[test]
fn replace_unchanged_creates_a_target_that_was_missing_when_read() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("rc");

    replace_unchanged(&target, b"line\n", 0o600, None).expect("the target is created");

    assert_eq!(std::fs::read(&target).expect("the target reads"), b"line\n");
    assert_eq!(
        std::fs::metadata(&target)
            .expect("the target")
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
}

/// If the target was written, has appeared or is gone since the read, `replace_unchanged` replaces
/// nothing: it returns `Changed`, the target stays as it is, and no temp file is left.
#[test]
fn replace_unchanged_refuses_a_target_that_changed_since_reading() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("rc");
    std::fs::write(&target, b"old").expect("fixture: the old content");
    let before = stamp_of(&target);
    std::fs::write(&target, b"other").expect("fixture: a change after reading");

    let written = replace_unchanged(&target, b"new", 0o600, Some(before));
    assert!(
        matches!(written, Err(ReplaceError::Changed)),
        "written: {written:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"other");

    let appeared = replace_unchanged(&target, b"new", 0o600, None);
    assert!(
        matches!(appeared, Err(ReplaceError::Changed)),
        "appeared: {appeared:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"other");

    let before = stamp_of(&target);
    std::fs::remove_file(&target).expect("fixture: the target away");
    let gone = replace_unchanged(&target, b"new", 0o600, Some(before));
    assert!(matches!(gone, Err(ReplaceError::Changed)), "gone: {gone:?}");
    assert!(
        crate::test_support::entry_names(dir.path()).is_empty(),
        "nothing created, no tmp remains"
    );
}

/// Every step that fails comes back. Without the right to write in the directory, and with a
/// directory at the target, that is `Unchanged`: the target is unchanged, and no temp file is left.
/// Without a sync of the directory it is `Replaced`: the target has the new content.
///
/// Fixture: `test_support::with_unsyncable_dir`. The permissions of the directory are back before
/// the cell checks.
#[test]
fn replace_unchanged_reports_each_step_that_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");

    let readonly = dir.path().join("readonly");
    std::fs::create_dir(&readonly).expect("fixture: the directory");
    let target = readonly.join("rc");
    std::fs::write(&target, b"old").expect("fixture: the old content");
    let before = stamp_of(&target);
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555))
        .expect("fixture: read and search only");
    let refused = replace_unchanged(&target, b"new", 0o600, Some(before));
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    assert!(
        matches!(refused, Err(ReplaceError::Write(WriteError::Unchanged(_)))),
        "no write right: {refused:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"old");

    let directory = dir.path().join("a-directory");
    std::fs::create_dir(&directory).expect("fixture: a directory at the target");
    std::fs::write(directory.join("entry"), b"x").expect("fixture: content in it");
    let renamed = replace_unchanged(&directory, b"new", 0o600, Some(stamp_of(&directory)));
    assert!(
        matches!(renamed, Err(ReplaceError::Write(WriteError::Unchanged(_)))),
        "a directory at the target: {renamed:?}"
    );
    assert!(directory.join("entry").exists(), "the directory stays");

    let unsyncable = dir.path().join("unsyncable");
    std::fs::create_dir(&unsyncable).expect("fixture: the directory");
    let target = unsyncable.join("rc");
    std::fs::write(&target, b"old").expect("fixture: the old content");
    let before = stamp_of(&target);
    let replaced = crate::test_support::with_unsyncable_dir(&unsyncable, || {
        replace_unchanged(&target, b"new", 0o600, Some(before))
    });
    assert!(
        matches!(replaced, Err(ReplaceError::Write(WriteError::Replaced(_)))),
        "no sync: {replaced:?}"
    );
    assert_eq!(std::fs::read(&target).expect("the target reads"), b"new");

    for sub in ["readonly", "unsyncable"] {
        assert_eq!(
            crate::test_support::entry_names(&dir.path().join(sub)),
            ["rc"],
            "{sub}: no tmp remains"
        );
    }
    assert_eq!(
        crate::test_support::entry_names(dir.path()),
        ["a-directory", "readonly", "unsyncable"],
        "no tmp remains beside the directory"
    );
}

/// `replace_unchanged` leaves no descriptor open, whichever way it ends: replaced, changed, a
/// failed rename, no right to write, no sync.
///
/// Fixture trap: as in `atomic_write_releases_its_descriptors_on_every_path`.
#[test]
fn replace_unchanged_releases_its_descriptors_on_every_path() {
    use std::os::unix::fs::PermissionsExt;
    const ROUNDS: usize = 200;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = dir.path().join("rc");
    std::fs::write(&target, b"x").expect("fixture: the target");
    let directory_target = dir.path().join("a-directory");
    std::fs::create_dir(&directory_target).expect("fixture: a directory");
    std::fs::write(directory_target.join("entry"), b"x").expect("fixture: content");
    let readonly = dir.path().join("readonly");
    std::fs::create_dir(&readonly).expect("fixture: the directory");
    let unsyncable = dir.path().join("unsyncable");
    std::fs::create_dir(&unsyncable).expect("fixture: the directory");
    std::fs::write(unsyncable.join("rc"), b"x").expect("fixture: the target");

    let before = open_fds();
    for round in 0..ROUNDS {
        let replaced = replace_unchanged(&target, b"x", 0o600, Some(stamp_of(&target)));
        assert!(matches!(replaced, Ok(())), "round {round}: {replaced:?}");
        let changed = replace_unchanged(&target, b"x", 0o600, None);
        assert!(
            matches!(changed, Err(ReplaceError::Changed)),
            "round {round}: {changed:?}"
        );
        let renamed = replace_unchanged(
            &directory_target,
            b"x",
            0o600,
            Some(stamp_of(&directory_target)),
        );
        assert!(
            matches!(renamed, Err(ReplaceError::Write(WriteError::Unchanged(_)))),
            "round {round}: {renamed:?}"
        );
    }
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o555))
        .expect("fixture: read and search only");
    let refused: Vec<_> = (0..ROUNDS)
        .map(|_| replace_unchanged(&readonly.join("rc"), b"x", 0o600, None))
        .collect();
    std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: access restored");
    let unsynced: Vec<_> = crate::test_support::with_unsyncable_dir(&unsyncable, || {
        (0..ROUNDS)
            .map(|_| {
                let path = unsyncable.join("rc");
                replace_unchanged(&path, b"x", 0o600, Some(stamp_of(&path)))
            })
            .collect()
    });
    let after = open_fds();

    for result in &refused {
        assert!(
            matches!(result, Err(ReplaceError::Write(WriteError::Unchanged(_)))),
            "{result:?}"
        );
    }
    for result in &unsynced {
        assert!(
            matches!(result, Err(ReplaceError::Write(WriteError::Replaced(_)))),
            "{result:?}"
        );
    }
    assert!(
        after < before + 100,
        "descriptor count grew from {before} to {after} over {ROUNDS} rounds of five paths - \
         a leak adds {ROUNDS} per path"
    );
}

// -- fsync_dir --
//
// The cells check which directory it opens and that an error comes back.
// LIMIT: whether the directory is really synced shows only after a power cut; no cell checks it.

/// A file in a directory that exists.
#[test]
fn t10_fsync_dir_ok_on_valid_path() {
    let dir = crate::test_support::tempdir().unwrap();
    let file_path = dir.path().join("data.bin");
    std::fs::write(&file_path, b"x").unwrap();
    let result = fsync_dir(&file_path);
    assert!(
        result.is_ok(),
        "fsync_dir on a valid parent dir must be Ok: {result:?}"
    );
}

/// A directory that does not exist is an error.
#[test]
fn t11_fsync_dir_err_on_nonexistent_parent() {
    let path = std::path::PathBuf::from("/nonexistent_dir_t11_fsync/data.bin");
    let result = fsync_dir(&path);
    assert!(
        result.is_err(),
        "fsync_dir on a parent dir that does not exist must be Err, was: {result:?}"
    );
}

/// A name without a slash has the parent `Some("")`, which counts as the current directory. Opening
/// `""` itself would fail.
#[test]
fn t12_fsync_dir_no_parent_falls_back_to_dot() {
    let path = std::path::PathBuf::from("data_t12.bin");
    let result = fsync_dir(&path);
    assert!(
        result.is_ok(),
        "fsync_dir without a parent must fall back to '.' and be Ok: {result:?}"
    );
}

/// `/` has no parent, which counts as the current directory too.
#[test]
fn t13_fsync_dir_root_path_uses_fallback() {
    let path = std::path::PathBuf::from("/");
    let result = fsync_dir(&path);
    assert!(
        result.is_ok(),
        "fsync_dir on '/' must fall back to '.' through the None arm: {result:?}"
    );
}

/// The empty path has no parent either.
#[test]
fn t14_fsync_dir_empty_path_uses_fallback() {
    let path = std::path::PathBuf::from("");
    let result = fsync_dir(&path);
    assert!(
        result.is_ok(),
        "fsync_dir on '' must fall back to '.' through the None arm: {result:?}"
    );
}

/// A parent that is a space is NOT empty: it is a directory of this name, and that does not exist.
#[test]
fn t15_fsync_dir_whitespace_parent_fails_closed() {
    let path = std::path::PathBuf::from(" /data.bin");
    let result = fsync_dir(&path);
    assert!(
        result.is_err(),
        "fsync_dir on a parent of whitespace must be a fail-closed Err: {result:?}"
    );
}

/// An absolute path: the directory in it counts, here `/tmp`.
#[test]
fn t16_fsync_dir_absolute_path_uses_parent() {
    let path = std::path::PathBuf::from("/tmp/data_t16.bin");
    let result = fsync_dir(&path);
    assert!(
        result.is_ok(),
        "fsync_dir on /tmp/data must use the parent /tmp and be Ok: {result:?}"
    );
}

/// `is_tmp_of` recognizes every name `atomic_write` draws for a temp file as one of its target,
/// also at the limits of the numbers.
///
/// Fixture: one name is a literal, and `tmp_path` builds the others.
#[test]
fn every_temp_name_the_writer_draws_is_read_as_its_own() {
    assert!(is_tmp_of("audit.json.tmp.4711.0", "audit.json"));
    for (pid, n) in [(1, 0), (4711, 1), (u32::MAX, u64::MAX)] {
        let tmp = tmp_path(std::path::Path::new("audit.json"), pid, n);
        let name = tmp.to_str().expect("fixture: an ASCII name");
        assert!(is_tmp_of(name, "audit.json"), "{name}");
    }
}

/// A name in another form is no temp file of the target: another target, a number missing or too
/// many, a sign, a leading zero, no digit, an overflow, another spelling.
#[test]
fn a_temp_name_in_another_form_is_not_read_as_one() {
    for name in [
        "audit.json",
        "audit.json.tmp.",
        "audit.json.tmp.1",
        "audit.json.tmp.1.",
        "audit.json.tmp..1",
        "audit.json.tmp.1.2.3",
        "audit.json.tmp.+1.2",
        "audit.json.tmp.1.+2",
        "audit.json.tmp.01.2",
        "audit.json.tmp.1.02",
        "audit.json.tmp.x.2",
        "audit.json.tmp.1.x",
        "audit.json.tmp.4294967296.2",
        "audit.json.tmp.1.18446744073709551616",
        "audit.anchor.tmp.1.2",
        "xaudit.json.tmp.1.2",
        "audit.json.TMP.1.2",
    ] {
        assert!(!is_tmp_of(name, "audit.json"), "{name}");
    }
}
