//! The command `gateway home restrict`: it restricts a home, the root file in it and the folder of
//! the archives in it to the own account, where the mode is ALL that the gateway finds wrong
//! ([`Part::mode`] names the check of each). The user interface calls it for "Restrict Access"; at
//! a terminal `chmod` does the same.

use std::fs::FileType;
use std::path::Path;

use crate::cli_util::{
    report_home_fault, verify_state_dir, AbsolutePath, HomeFault, StateDirFault, AUDIT_ARCHIVE_DIR,
    KEY_ROOT_FILE,
};
use crate::report::out;

/// What [`restrict_home`] changed: for each part the mode (mask 0o777) it had BEFORE, and `None`
/// where there was nothing to do.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Restricted {
    home: Option<u32>,
    key_root: Option<u32>,
    archives: Option<u32>,
}

impl Restricted {
    /// What the command prints: a line for each mode it changed, or that there was nothing to do.
    fn lines(&self) -> Vec<String> {
        let changed = |what: &str, before: Option<u32>, part: Part| {
            let now = part.mode();
            before.map(|mode| {
                format!("{what}: restricted to the own account (mode {mode:04o} -> {now:04o})")
            })
        };
        let lines: Vec<String> = [
            changed("home", self.home, Part::Home),
            changed(KEY_ROOT_FILE, self.key_root, Part::KeyRoot),
            changed(AUDIT_ARCHIVE_DIR, self.archives, Part::Archives),
        ]
        .into_iter()
        .flatten()
        .collect();
        if lines.is_empty() {
            vec!["nothing to restrict".to_string()]
        } else {
            lines
        }
    }
}

/// What [`restrict_home`] restricts: every path of a home whose mode the gateway checks.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum Part {
    Home,
    KeyRoot,
    /// The folder of the archives, where a rotation puts them by default.
    Archives,
}

impl Part {
    /// The mode that its check demands: `cli_util.rs::verify_state_dir` for the home,
    /// `cli_util.rs::read_key_root` for the root file, `audit_rotation.rs::verify_archive_dir` for
    /// the folder of the archives.
    fn mode(self) -> u32 {
        match self {
            Self::Home | Self::Archives => 0o700,
            Self::KeyRoot => 0o600,
        }
    }
}

/// An entry of a home at `path`, with the kind in which it is taken; a symlink has neither kind.
struct Entry<'a> {
    part: Part,
    path: &'a Path,
    takes: fn(&FileType) -> bool,
}

impl<'a> Entry<'a> {
    /// The root file at `path`: a regular file.
    fn key_root(path: &'a Path) -> Self {
        Self {
            part: Part::KeyRoot,
            path,
            takes: FileType::is_file,
        }
    }

    /// The folder of the archives at `path`: a directory.
    fn archives(path: &'a Path) -> Self {
        Self {
            part: Part::Archives,
            path,
            takes: FileType::is_dir,
        }
    }
}

impl std::fmt::Display for Part {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Home => write!(f, "gateway home"),
            Self::KeyRoot => write!(f, "{KEY_ROOT_FILE}"),
            Self::Archives => write!(f, "{AUDIT_ARCHIVE_DIR}"),
        }
    }
}

/// Why [`restrict_home`] does not restrict. Comparison and `Debug` exist only in a test build, as
/// with `cli_util.rs::StateDirFault`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum RestrictFault {
    /// A fault of the home that a mode does not mend.
    Home(StateDirFault),
    /// The mode cannot be read or set.
    NotSet(Part, std::io::ErrorKind),
    /// The mode was set, and afterwards it is not there: the file system keeps none.
    NotKept(Part),
}

impl HomeFault for RestrictFault {
    fn hint(&self) -> Option<&'static str> {
        match self {
            Self::Home(fault) => fault.hint(),
            Self::NotSet(..) => None,
            Self::NotKept(_) => Some(
                "the file system keeps no permissions - move the gateway home to one that does",
            ),
        }
    }
}

impl std::fmt::Display for RestrictFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Home(fault) => write!(f, "{fault}"),
            Self::NotSet(part, kind) => write!(f, "cannot restrict {part} ({kind})"),
            Self::NotKept(part) => write!(f, "{part} does not keep mode {:04o}", part.mode()),
        }
    }
}

/// Restricts the home `dir` to `expected_uid`, and then in it the root file and the folder of the
/// archives, each to the mode of its check ([`Part::mode`]); `Ok` names what it changed. `set_mode`
/// sets the mode of a path (the boundary passes [`set_mode`]).
///
/// ⛔ It mends ONLY a mode. Every other fault of the home stays a refusal, and nothing is touched:
/// a missing path, a symlink, no directory, another owner, a parent that another account can change
/// (`cli_util.rs::verify_state_dir` checks each of them BEFORE the mode). An entry of the home is
/// taken only in its own kind and from `expected_uid` ([`own_mode`]); a symlink, another kind or
/// another owner is left as it is, and the command that uses it names its fault.
/// ⛔ The home comes FIRST: once it has 0700, no other account reaches the entries in it.
/// ⛔ It READS BACK, since a file system can silently drop a mode ([`RestrictFault::NotKept`]).
///
/// A fault at a later part leaves the modes that were set before it: none lets another account in.
///
/// LIMIT: as with `cli_util.rs::prepare_init_home`: between the check and the setting there is a
/// window, and `set_mode` follows a symlink. A parent that no other account can change closes it
/// against other accounts; nothing helps against the same UID and root.
/// LIMIT: archives that `--archive-dir` put elsewhere are not in the home, so they stay as they are.
pub(crate) fn restrict_home(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
    set_mode: impl Fn(&Path, u32) -> std::io::Result<()>,
) -> Result<Restricted, RestrictFault> {
    let home = restrict_directory(dir, expected_uid, &set_mode)?;
    let root_file = dir.as_path().join(KEY_ROOT_FILE);
    let key_root = restrict_entry(&Entry::key_root(&root_file), expected_uid, &set_mode)?;
    let folder = dir.as_path().join(AUDIT_ARCHIVE_DIR);
    let archives = restrict_entry(&Entry::archives(&folder), expected_uid, &set_mode)?;
    Ok(Restricted {
        home,
        key_root,
        archives,
    })
}

/// Sets the home `dir` to 0700 if its mode is all that its check finds wrong; `Ok` is the mode
/// before, `None` for a home that passes its check as it is.
fn restrict_directory(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
    set_mode: &impl Fn(&Path, u32) -> std::io::Result<()>,
) -> Result<Option<u32>, RestrictFault> {
    let before = match verify_state_dir(dir, expected_uid) {
        Ok(()) => return Ok(None),
        Err(StateDirFault::Mode(mode)) => mode,
        Err(fault) => return Err(RestrictFault::Home(fault)),
    };
    set_mode(dir.as_path(), Part::Home.mode())
        .map_err(|e| RestrictFault::NotSet(Part::Home, e.kind()))?;
    match verify_state_dir(dir, expected_uid) {
        Ok(()) => Ok(Some(before)),
        Err(StateDirFault::Mode(_)) => Err(RestrictFault::NotKept(Part::Home)),
        Err(fault) => Err(RestrictFault::Home(fault)),
    }
}

/// Sets `entry` to the mode of its check if [`own_mode`] finds another one; `Ok` is the mode
/// before, `None` if there was nothing to do.
fn restrict_entry(
    entry: &Entry<'_>,
    expected_uid: u32,
    set_mode: &impl Fn(&Path, u32) -> std::io::Result<()>,
) -> Result<Option<u32>, RestrictFault> {
    let demanded = entry.part.mode();
    let before = match own_mode(entry, expected_uid)? {
        Some(mode) if mode != demanded => mode,
        Some(_) | None => return Ok(None),
    };
    set_mode(entry.path, demanded).map_err(|e| RestrictFault::NotSet(entry.part, e.kind()))?;
    match own_mode(entry, expected_uid)? {
        Some(mode) if mode == demanded => Ok(Some(before)),
        Some(_) | None => Err(RestrictFault::NotKept(entry.part)),
    }
}

/// The mode (mask 0o777) of `entry` if it is there in its kind and belongs to `expected_uid`;
/// `None` if it is missing, a symlink, of another kind or of another owner. It does not follow a
/// symlink.
fn own_mode(entry: &Entry<'_>, expected_uid: u32) -> Result<Option<u32>, RestrictFault> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(entry.path) {
        Ok(meta) if (entry.takes)(&meta.file_type()) && meta.uid() == expected_uid => {
            Ok(Some(meta.mode() & 0o777))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RestrictFault::NotSet(entry.part, e.kind())),
    }
}

/// Boundary: chmod(2) on `path`.
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// `gateway home restrict`: restricts the home, its root file and its folder of the archives to the
/// account of the caller ([`restrict_home`]) and prints a line for each mode it changed, or that
/// there was nothing to do.
/// It asks for no passphrase, takes no lock, writes no record and connects to no daemon: it does
/// what `chmod` does, after the checks of the home.
///
/// Exit 1, with the diagnosis and the remedy of the home (`cli_util.rs::report_home_fault`), if
/// the home has a fault that a mode does not mend, or if a mode cannot be set or is not kept.
pub(crate) fn cmd_home_restrict(dir: AbsolutePath<'_>) -> i32 {
    match restrict_home(dir, crate::cli_util::process_uid(), set_mode) {
        Ok(restricted) => {
            for line in restricted.lines() {
                out!("{line}");
            }
            0
        }
        Err(fault) => {
            report_home_fault(dir.as_path(), &fault);
            1
        }
    }
}

#[cfg(test)]
#[path = "cli_home_tests.rs"]
mod tests;
