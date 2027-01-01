//! Writing, renaming and removing files so that a crash leaves the old or the new content, and the
//! one way to open a lock file.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Syncs the directory of `file_path`, so that a rename in it survives a power cut.
///
/// For a path without a slash `Path::parent()` is `Some("")` and not `None`. Both mean the current
/// directory, `.`.
pub(crate) fn fsync_dir(file_path: &Path) -> Result<(), std::io::Error> {
    #[cfg(test)]
    ask_dir_sync_hook(file_path)?;
    #[cfg(unix)]
    {
        let dir = match file_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let d = std::fs::File::open(dir)?;
        d.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
type DirSyncHook = Box<dyn FnMut(&Path) -> Result<(), std::io::Error>>;

#[cfg(test)]
thread_local! {
    /// The hook of [`with_dir_sync_hook`] in this thread; `None` outside of it.
    static DIR_SYNC_HOOK: std::cell::RefCell<Option<DirSyncHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Fixture of the cells in which ONE certain sync among several of the same directory fails, which
/// permissions cannot bring about: while `run` runs, every [`fsync_dir`] of this thread asks `hook`
/// first, with its own argument. An error of the hook is the result, and nothing is synced.
/// Fixture trap: syncs of other threads do not ask; neither does what the hook itself syncs.
#[cfg(test)]
pub(crate) fn with_dir_sync_hook<T>(
    hook: impl FnMut(&Path) -> Result<(), std::io::Error> + 'static,
    run: impl FnOnce() -> T,
) -> T {
    let outer = DIR_SYNC_HOOK.replace(Some(Box::new(hook)));
    assert!(outer.is_none(), "fixture: with_dir_sync_hook does not nest");
    let result = run();
    drop(DIR_SYNC_HOOK.take());
    result
}

/// Asks the hook of [`with_dir_sync_hook`]; without one every sync goes ahead. The hook is taken
/// out while it runs, so that it can write files itself.
#[cfg(test)]
fn ask_dir_sync_hook(file_path: &Path) -> Result<(), std::io::Error> {
    let Some(mut hook) = DIR_SYNC_HOOK.take() else {
        return Ok(());
    };
    let answer = hook(file_path);
    DIR_SYNC_HOOK.set(Some(hook));
    answer
}

/// Renames the entry `from` to `to`; nothing else in the program renames (`clippy.toml`).
/// On a network file system a rename can report an error although it happened: its answer got lost,
/// and the second attempt finds no `from` any more. It counts as done if `to` is now the very entry
/// that `from` was (device and inode); otherwise the error of the rename is the result.
pub(crate) fn rename(from: &Path, to: &Path) -> Result<(), std::io::Error> {
    let moved = inode_of(from)?;
    #[cfg(test)]
    run_rename_hook(from, to);
    #[expect(
        clippy::disallowed_methods,
        reason = "the one marked site: every other caller goes through this fn"
    )]
    let renamed = std::fs::rename(from, to);
    match renamed {
        Err(_) if inode_of(to).is_ok_and(|now| now == moved) => Ok(()),
        renamed => renamed,
    }
}

#[cfg(test)]
type RenameHook = Box<dyn FnMut(&Path, &Path)>;

#[cfg(test)]
thread_local! {
    /// The hook of [`with_rename_hook`] in this thread; `None` outside of it.
    static RENAME_HOOK: std::cell::RefCell<Option<RenameHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Fixture of the cells in which something happens to the files right before a rename: while `run`
/// runs, every [`rename`] of this thread calls `hook` first, with its own arguments, and then
/// renames in any case. A hook that renames the entry itself makes the rename fail although it
/// happened, like a network file system that lost the first answer.
/// Fixture trap: renames of other threads do not call it; neither does what the hook itself
/// renames.
#[cfg(test)]
pub(crate) fn with_rename_hook<T>(
    hook: impl FnMut(&Path, &Path) + 'static,
    run: impl FnOnce() -> T,
) -> T {
    let outer = RENAME_HOOK.replace(Some(Box::new(hook)));
    assert!(outer.is_none(), "fixture: with_rename_hook does not nest");
    let result = run();
    drop(RENAME_HOOK.take());
    result
}

/// Calls the hook of [`with_rename_hook`], if there is one. The hook is taken out while it runs, so
/// that it can rename files itself.
#[cfg(test)]
fn run_rename_hook(from: &Path, to: &Path) {
    if let Some(mut hook) = RENAME_HOOK.take() {
        hook(from, to);
        RENAME_HOOK.set(Some(hook));
    }
}

/// How replacing a file by a rename failed ([`atomic_write`], [`replace_unchanged`],
/// `cli_write.rs::restore_backup`): whether the target already has the new content. A caller tells
/// the two apart where its next step depends on it; the message says when the target was replaced.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum WriteError {
    /// A step up to and including the rename failed: the target is unchanged.
    Unchanged(std::io::Error),
    /// The target has the new content, but the directory could not be synced: whether the rename
    /// survives a power cut is open.
    Replaced(std::io::Error),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::Unchanged(e) => write!(f, "{e}"),
            WriteError::Replaced(e) => write!(f, "written, directory sync failed: {e}"),
        }
    }
}

/// Writes `data` to `path` atomically: into a new temp file (0600), synced, renamed into place, and
/// then the directory synced. The audit chain, the secret store, the kill switch and the config
/// files rest on it (I-3, I-8, I-11).
///
/// Up to and including the rename every error leaves the target unchanged
/// ([`WriteError::Unchanged`]); a temp file this call created is removed, and if that fails as
/// well, it remains as an orphan like after a hard kill (below). After the rename only the
/// directory sync can fail ([`WriteError::Replaced`]): the target then holds the new content. The
/// temp file is named after the target plus the process id and a process-wide counter
/// (`<target>.tmp.<pid>.<n>`): no two calls of one process and no two running processes of one PID
/// namespace draw the same name, so an entry found under it is never another writer's temp file; it
/// is created exclusively (`create_tmp`).
///
/// Known limitation: On hard kill (SIGKILL, power loss) between tmp-write and
/// rename, the tmp file remains as orphan; a later write removes it only if it
/// draws the same name (same process id and count). No startup cleanup —
/// manual removal safe. Processes of different PID namespaces that write into
/// one directory (containers) can draw the same name.
/// See INVARIANTS.md I-30.
// §I-30:atomic-write-crash-safety
pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<(), WriteError> {
    let tmp = next_tmp(path);
    let mut file = create_tmp(&tmp).map_err(WriteError::Unchanged)?;
    // `move`: the temp file is closed before it is renamed.
    let write_result = (move || -> Result<(), std::io::Error> {
        use std::io::Write;
        file.write_all(data)?;
        file.sync_all()
    })();
    if let Err(e) = write_result {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "error path: the write error is returned, and a tmp that is left is an orphan nobody reads (I-30)"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(WriteError::Unchanged(e));
    }
    if let Err(e) = rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "error path: the rename error is returned, and a tmp that is left is an orphan nobody reads (I-30)"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(WriteError::Unchanged(e));
    }
    fsync_dir(path).map_err(WriteError::Replaced)
}

/// Why [`add_name`] gave the file no second name.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum NameError {
    /// Another entry has the name; it stayed as it is.
    Taken,
    /// The system refused.
    Failed(std::io::Error),
}

/// Gives the file `path` the second name `second`. It keeps the first one until the caller replaces
/// that ([`atomic_write`]). If the run ends in between, one file has both names, and another call
/// succeeds without an effect. Every other entry at `second`, a symlink without a target included,
/// stays untouched ([`NameError::Taken`]).
///
/// LIMIT: a file system without second names refuses ([`NameError::Failed`]).
pub(crate) fn add_name(path: &Path, second: &Path) -> Result<(), NameError> {
    match std::fs::hard_link(path, second) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let first = inode_of(path).map_err(NameError::Failed)?;
            let taken = inode_of(second).map_err(NameError::Failed)?;
            if first == taken {
                Ok(())
            } else {
                Err(NameError::Taken)
            }
        }
        linked => linked.map_err(NameError::Failed),
    }
}

/// The device and the inode of the entry `path`, without following a symlink.
fn inode_of(path: &Path) -> Result<(u64, u64), std::io::Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

/// What stands between the target and the numbers in the name of a temp file.
const TMP_INFIX: &str = ".tmp.";

/// The temp file for the target `path`, for the call `n` of the process `pid`:
/// `<target>.tmp.<pid>.<n>` ([`atomic_write`], [`replace_unchanged`]).
fn tmp_path(path: &Path, pid: u32, n: u64) -> std::path::PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!("{TMP_INFIX}{pid}.{n}"));
    std::path::PathBuf::from(tmp)
}

/// Counts the temp files of the process, for [`atomic_write`] and [`replace_unchanged`] together,
/// so no two calls draw the same name.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The next temp file for the target `path` ([`tmp_path`]).
fn next_tmp(path: &Path) -> std::path::PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    tmp_path(path, std::process::id(), n)
}

/// Whether `name` is that of a temp file ([`tmp_path`]) for the target named `target`: exactly its
/// form, with both numbers in decimal, without a sign and without a leading zero.
pub(crate) fn is_tmp_of(name: &str, target: &str) -> bool {
    let Some(numbers) = name
        .strip_prefix(target)
        .and_then(|rest| rest.strip_prefix(TMP_INFIX))
    else {
        return false;
    };
    let Some((pid, n)) = numbers.split_once('.') else {
        return false;
    };
    pid.parse::<u32>()
        .is_ok_and(|value| value.to_string() == pid)
        && n.parse::<u64>().is_ok_and(|value| value.to_string() == n)
}

/// Creates the temp file anew (0600, `O_EXCL`): an entry that has the name already is never opened,
/// and neither is a symlink.
///
/// Such an entry is left from an abort under the same process id, or it is a foreign one, but never
/// the temp file of a running writer ([`atomic_write`]). It is removed (`unlink` follows no
/// symlink), and the temp file is created once more; if that fails too, the error goes out.
fn create_tmp(tmp: &Path) -> std::io::Result<std::fs::File> {
    let open = || {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(tmp)
    };
    match open() {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(tmp)?;
            open()
        }
        opened => opened,
    }
}

/// Opens the lock file `path` for writing, created with 0600 if it is missing and never truncated:
/// the ONE way to `gateway.lock`, the lock of the audit chain and the lock of the secret store.
///
/// Only a regular file is a lock file; everything else is refused at once and named:
/// - A FIFO: without `O_NONBLOCK` the open would wait for a reader for ever, and with it every
///   request, the kill switch and the end of the daemon (`THREAT_MODEL` F2).
/// - A symlink (`O_NOFOLLOW`): nothing is created and nothing is locked where it leads.
/// - A device, or a FIFO that somebody reads: by the type of what was opened.
///
/// For a regular file the two flags change nothing: `flock` waits or not as its caller asks,
/// whatever `O_NONBLOCK` says.
pub(crate) fn open_lock_file(path: &Path) -> Result<std::fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let something_else = match &opened {
        Ok(file) => !file.metadata()?.is_file(),
        // open(2): ENXIO for a FIFO without a reader and for a socket, ELOOP for a symlink.
        Err(e) => matches!(e.raw_os_error(), Some(libc::ENXIO | libc::ELOOP)),
    };
    if !something_else {
        return opened;
    }
    Err(std::io::Error::other(format!(
        "not a regular file (FIFO, socket, device or symlink): {}",
        crate::sanitize::sanitize_path_display(path)
    )))
}

/// Removes the file `path`. That it is missing is no error; every other error goes to the caller.
pub(crate) fn remove_if_present(path: &Path) -> Result<(), std::io::Error> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// The state of a file, by which [`replace_unchanged`] sees whether it has changed since it was
/// read: device, inode, length and the time of the last change of its status (`ctime`, which no
/// call sets to a chosen value).
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    changed: i64,
    changed_nanos: i64,
}

impl FileStamp {
    /// The state that `meta` describes.
    pub(crate) fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            length: meta.size(),
            changed: meta.ctime(),
            changed_nanos: meta.ctime_nsec(),
        }
    }
}

/// Why [`replace_unchanged`] did not replace the target, or not durably.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum ReplaceError {
    /// The target is no longer the one that was read: it has changed, it has appeared, or it is
    /// gone. It stayed as it is.
    Changed,
    /// A step failed, as in [`atomic_write`].
    Write(WriteError),
}

/// Replaces `path` with `data` as [`atomic_write`] does, with the permissions `mode`, but only if
/// `path` is still as it was read. `before` is its state at that time, without following a symlink;
/// `None` means that it did not exist.
///
/// LIMIT: the check comes before the rename, and there is no lock. A change in between is
/// overwritten.
pub(crate) fn replace_unchanged(
    path: &Path,
    data: &[u8],
    mode: u32,
    before: Option<FileStamp>,
) -> Result<(), ReplaceError> {
    let tmp = next_tmp(path);
    let mut file = create_tmp(&tmp).map_err(|e| ReplaceError::Write(WriteError::Unchanged(e)))?;
    // `move`: the temp file is closed before it is renamed.
    let written = (move || -> Result<(), std::io::Error> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        file.write_all(data)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()
    })();
    let renamed = written
        .map_err(|e| ReplaceError::Write(WriteError::Unchanged(e)))
        .and_then(|()| unchanged_since(path, before))
        .and_then(|()| {
            rename(&tmp, path).map_err(|e| ReplaceError::Write(WriteError::Unchanged(e)))
        });
    if let Err(e) = renamed {
        discard_tmp(&tmp);
        return Err(e);
    }
    fsync_dir(path).map_err(|e| ReplaceError::Write(WriteError::Replaced(e)))
}

/// `Ok` if `path` has the state `before` (`None`: it does not exist).
///
/// A `path` whose state cannot be read counts as missing. With a state from the read that is a
/// difference; without one the rename decides, which needs the same access to the directory.
fn unchanged_since(path: &Path, before: Option<FileStamp>) -> Result<(), ReplaceError> {
    let now = std::fs::symlink_metadata(path)
        .ok()
        .map(|meta| FileStamp::of(&meta));
    if now == before {
        Ok(())
    } else {
        Err(ReplaceError::Changed)
    }
}

/// Removes the temp file `tmp` of a replacement that failed.
fn discard_tmp(tmp: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "error path: the first error is returned, and a tmp that is left is an orphan nobody reads (I-30)"
    )]
    let _ = std::fs::remove_file(tmp);
}

#[cfg(test)]
#[path = "persist_tests.rs"]
pub(crate) mod tests;
