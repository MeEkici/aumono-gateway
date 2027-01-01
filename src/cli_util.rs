//! What the commands and the daemon share. This file has the names of the files in the home, the
//! checked home and the proofs about it, opening the keys, the tail anchor of the audit chain, PID
//! file and socket, the consistency of config and policy, and the summary of the policy; one child
//! module per further task: `bounded_read` (reading files with a limit) · `policy_anchor` (the
//! anchor and the activation of the policy) · `changes` (where the files differ from the state in
//! force).

use std::path::{Path, PathBuf};

use crate::key_root::RootFile;
use crate::report::diag;
use crate::sanitize::{sanitize_cli_echo, sanitize_path_display};

#[path = "cli_util_bounded_read.rs"]
mod bounded_read;
#[path = "cli_util_changes.rs"]
mod changes;
#[path = "cli_util_policy_anchor.rs"]
mod policy_anchor;

pub(crate) use bounded_read::{
    is_magic_path, open_bounded, read_file_bounded, read_file_bounded_string, ReadError,
};
pub(crate) use changes::{config_policy_changes, files_differ, policy_form, Bound};
#[cfg(test)]
pub(crate) use policy_anchor::emit_non_public_ips_audits;
pub(crate) use policy_anchor::{
    activate_policy_verified, anchor_policy, emit_policy_activation, report_non_public_ips,
    verify_hashed_policy_anchor, verify_policy_anchor, AnchorTarget, AnchoredPolicySource,
    PolicyActivationError, POLICY_CHANGED_DURING_CONFIRMATION,
};

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const AUDIT_FILE: &str = "audit.json";
pub(crate) const KILL_SWITCH_FILE: &str = "kill-switch.json";
pub(crate) const KILL_SWITCH_SIG_FILE: &str = crate::kill_switch::KS_SIG_FILE;
// `concat!` takes only literals and no constants, so the name is a macro: `KEY_ROOT_FILE` and the
// texts `KEY_ROOT_MISSING_HINT`, `PASSPHRASE_DOES_NOT_OPEN` and `PREDATES_KEY_ROOT_HINT` are built
// with it.
macro_rules! key_root_file {
    () => {
        "key_root.bin"
    };
}
/// The root file (`key_root.rs::RootFile`): with the passphrase or the recovery key it opens the
/// master key, from which the key of the secret store, the audit HMAC and the signing key of the
/// kill switch follow. Every path to the file takes the name from here; some messages of other
/// modules write it out.
pub(crate) const KEY_ROOT_FILE: &str = key_root_file!();

/// The salt file of a home from before the root file. Every command with a key refuses a home that
/// has it and no [`KEY_ROOT_FILE`] ([`InitFault::PredatesKeyRoot`]); the file is never read.
const PRE_KEY_ROOT_SALT_FILE: &str = "key_root.salt";

pub(crate) const CONFIG_FILE: &str = "config.toml";
pub(crate) const POLICY_FILE: &str = "policy.json";
/// The folder in the home for the archives of the audit rotation (the default of
/// `PLAN_SPEC` §0.M.5), the ONE place for the rotation at the cap, `audit rotate`, `audit verify`
/// and the route of the daemon.
pub(crate) const AUDIT_ARCHIVE_DIR: &str = "audit-archive";

// -- PID file --
// `gateway.pid` in the home holds "PID EPOCH_SECS\n". Only the lock on the file tells whether its
// daemon lives (`cli_stop.rs::daemon_of_pid_file`); the number and the start time are for messages
// and for the record of a crash.

pub(crate) const PID_FILE: &str = "gateway.pid";

/// The name of the lock `gateway.lock` in the home; who takes it is listed at
/// `cli_provider.rs::open_gateway_lock`.
pub(crate) const GATEWAY_LOCK_FILE: &str = "gateway.lock";

// -- The limits of the files that `bounded_read` reads --
//
// The caps for each kind of file: MATRIX_RULES §V.16.14. The one of the audit log is
// `MAX_AUDIT_FILE_BYTES` in `audit_append.rs`, ONE constant for reading and writing (I-41).

pub(crate) const MAX_CONFIG_TOML_BYTES: u64 = 65_536;
pub(crate) const MAX_POLICY_JSON_BYTES: u64 = 65_536;
pub(crate) const MAX_KS_STATE_BYTES: u64 = 256;
pub(crate) const MAX_KS_SIG_BYTES: u64 = 256;
pub(crate) const MAX_KS_INTENT_BYTES: u64 = 512;
/// The store can hold a value longer than `secret_store.rs::MAX_SECRET_VALUE_LEN`, which applies
/// only when writing, and such a store must stay readable. 4 MiB leave room for a value of 1 MiB
/// (cell `large_secret_roundtrip`) and are far from exhausting the memory.
pub(crate) const MAX_SECRET_STORE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_SECRET_INTENT_BYTES: u64 = 1_024;
pub(crate) const MAX_BINARY_HASH_FILE_BYTES: u64 = 128;
const MAX_PID_FILE_BYTES: u64 = 128;
const MAX_KEY_ROOT_FILE_BYTES: u64 = 256;
/// For a line that the guided `gateway add` of an own provider reads
/// (`cli_add.rs::read_input_line`). 4 KiB are enough for a host name (at most 253) and for a real
/// API path. The cap protects against an endless line on stdin and does NOT judge the format; the
/// checks of the fields do that.
pub(crate) const MAX_PROMPT_INPUT_BYTES: u64 = 4_096;

/// The home from the environment: `GATEWAY_HOME`, then `$HOME/.gateway`, then
/// `$USERPROFILE/.gateway`; `cli.rs::run` takes `--home <path>` before that. The environment comes
/// only through `env` (in the program: [`resolve_home`]), so the core is pure.
///
/// A variable that is set but no UTF-8 is an error and never falls through to the next source,
/// which would silently redirect the gateway. An EMPTY `HOME` or `USERPROFILE` counts as not set,
/// or a RELATIVE ".gateway" would come out. ⛔ Do NOT remove this filter. An empty `GATEWAY_HOME`
/// goes through; `AbsolutePath::new` in `cli.rs::run` refuses it (I-36). Without any source the
/// result is `Err`, since "./.gateway" would depend on the working directory. Every message names
/// only the variable and never its value, so it needs no sanitizing.
fn resolve_home_with(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Result<PathBuf, String> {
    let var = |name: &str| -> Result<Option<String>, String> {
        env(name)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| format!("environment variable {name} is set but not valid UTF-8"))
            })
            .transpose()
    };
    if let Some(dir) = var("GATEWAY_HOME")? {
        return Ok(PathBuf::from(dir));
    }
    for name in ["HOME", "USERPROFILE"] {
        if let Some(home) = var(name)?.filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(home).join(".gateway"));
        }
    }
    Err("HOME or USERPROFILE must be set - cannot determine state directory".to_string())
}

/// [`resolve_home_with`] on the environment of the process, the only place that reads it for the
/// home; only `cli.rs::run` calls it.
pub(crate) fn resolve_home() -> Result<PathBuf, String> {
    resolve_home_with(|name| std::env::var_os(name))
}

/// The folder of `~/.bashrc`, `~/.claude` and `~/.config/Code/User`: the `HOME` of the call, which
/// `cli.rs::run` alone reads for this, if its value is an absolute path without `..`, the same rule
/// as for the home ([`AbsolutePath::new`]).
pub(crate) struct UserHome(Option<PathBuf>);

impl UserHome {
    /// From the value of `HOME`; no folder if it is not set, empty, relative or has a `..`.
    pub(crate) fn from_value(value: Option<std::ffi::OsString>) -> Self {
        Self(
            value
                .map(PathBuf::from)
                .filter(|path| AbsolutePath::new(path, "HOME").is_ok()),
        )
    }

    /// The path of `~/.bashrc`; `None` without a usable `HOME`.
    pub(crate) fn bashrc(&self) -> Option<PathBuf> {
        self.0.as_ref().map(|home| home.join(".bashrc"))
    }

    /// The folder `~/.claude` of Claude Code; `None` without a usable `HOME`.
    pub(crate) fn claude(&self) -> Option<PathBuf> {
        self.0.as_ref().map(|home| home.join(".claude"))
    }

    /// The folder `~/.config/Code/User` with the user settings of VS Code; `None` without a usable
    /// `HOME`.
    pub(crate) fn vscode(&self) -> Option<PathBuf> {
        self.0
            .as_ref()
            .map(|home| home.join(".config").join("Code").join("User"))
    }
}

use absolute_path::AbsoluteDir;
pub(crate) use absolute_path::AbsolutePath;

/// A module of its own for the checked path and the directories that follow from it, so their
/// fields are private in the rest of `cli_util` too: an `AbsolutePath` is built only by `new` and
/// from an `AbsoluteDir`, an `AbsoluteDir` only from an `AbsolutePath`.
mod absolute_path {
    use std::path::{Path, PathBuf};

    use super::{hardened_socket_dir, sanitize_cli_echo, sanitize_path_display};

    /// A path that is checked to be absolute, not empty and without `..`. [`AbsolutePath::new`]
    /// builds it, and [`AbsoluteDir::as_absolute`] from a home built that way (the home itself or
    /// the directory of the socket next to it). Whoever holds it need not check that again: a walk
    /// over the parents starts at `/` and never steps back.
    ///
    /// The home becomes this type at ONE place, in `cli.rs::run` BEFORE the dispatch, for both
    /// sources (`--home` and the environment); a check only in `resolve_home` could be avoided with
    /// `--home` (I-36). The case that matters is a RELATIVE path that exists: with
    /// `GATEWAY_HOME="."` the working directory would become the home.
    /// ⛔ Magic path, symlink and mode belong to the check of the home and to the reading of files
    /// (I-33/I-34/I-35), NOT here.
    // §I-36:validate-home-root-sanitize
    #[derive(Clone, Copy)]
    pub(crate) struct AbsolutePath<'a>(&'a Path);

    impl<'a> AbsolutePath<'a> {
        /// Empty or only white space, not absolute, or with a `..` is an `Err`, and the message
        /// names `subject`. Pure and total: a path that is no UTF-8 is never "empty" and goes into
        /// the other checks.
        pub(crate) fn new(path: &'a Path, subject: &str) -> Result<Self, String> {
            // This covers "" AND only white space.
            if path.to_str().is_some_and(|t| t.trim().is_empty()) {
                return Err(format!("{subject} is empty"));
            }
            if !path.is_absolute() {
                return Err(sanitize_cli_echo(&format!(
                    "{subject} must be an absolute path, got '{}'",
                    sanitize_path_display(path)
                )));
            }
            if path
                .components()
                .any(|component| component == std::path::Component::ParentDir)
            {
                return Err(sanitize_cli_echo(&format!(
                    "{subject} must not contain '..', got '{}'",
                    sanitize_path_display(path)
                )));
            }
            Ok(Self(path))
        }

        /// The checked path.
        pub(crate) fn as_path(self) -> &'a Path {
            self.0
        }
    }

    /// A directory that follows from a checked home without a step back: the home itself
    /// ([`AbsoluteDir::of`]) or its hardened sibling ([`AbsoluteDir::hardened_sibling`]), without a
    /// `.` or `/` at the end. Like the home it is absolute, not empty and without `..`.
    pub(super) struct AbsoluteDir(PathBuf);

    impl AbsoluteDir {
        /// The home itself, without a `.` or `/` at the end.
        pub(super) fn of(home: AbsolutePath<'_>) -> Self {
            Self(home.0.components().as_path().to_path_buf())
        }

        /// The hardened sibling of the home ([`hardened_socket_dir`]), without a `.` or `/` at the
        /// end; a home without a name (`/`) has none.
        pub(super) fn hardened_sibling(home: AbsolutePath<'_>) -> Option<Self> {
            hardened_socket_dir(home.0).map(|dir| Self(dir.components().as_path().to_path_buf()))
        }

        /// The directory as a checked path.
        pub(super) fn as_absolute(&self) -> AbsolutePath<'_> {
            AbsolutePath(&self.0)
        }
    }
}

/// Boundary: the real UID of the process through getuid(2). The program takes it from here for
/// every id `uid:<N>` and every comparison with the own UID, without a second `unsafe` block; the
/// three UIDs for the rule about root come from `boot.rs::read_resuids`. It does not read /proc, so
/// it works in a container without it (`PORTABILITY_AUDIT` D1). It returns no `Result`, since
/// getuid cannot fail (POSIX).
#[expect(unsafe_code, reason = "std has no way to call getuid(2)")]
pub(crate) fn process_uid() -> u32 {
    // SAFETY: getuid(2) takes no arguments, writes no memory and cannot fail (POSIX: "shall always
    // be successful").
    unsafe { libc::getuid() }
}

/// A fault of the home that [`report_home_fault`] reports. Its text names the fault WITHOUT the
/// path, which the report adds sanitized; `hint` is the remedy, if the operator has one. Both come
/// from the same value, so a message cannot pair them wrongly.
pub(crate) trait HomeFault: std::fmt::Display {
    fn hint(&self) -> Option<&'static str>;
}

/// Why a home does not pass its check ([`verify_state_dir`]). Comparison and `Debug` exist only in
/// a test build: the program matches the fault and shows it, it does not compare it.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum StateDirFault {
    /// The path does not exist.
    Missing,
    /// The path cannot be examined: every error except "not there".
    NotExaminable(std::io::ErrorKind),
    /// The last part of the path is a symlink.
    Symlink,
    /// The path is no directory.
    NotDirectory,
    /// The mode (mask 0o777) is not exactly 0700.
    Mode(u32),
    /// The directory belongs to another UID than the expected one.
    Owner { found: u32, expected: u32 },
    /// A parent does not pass [`check_parents`].
    Parent(ParentFault),
}

/// The remedy if another account can change a parent, the ONE source for the check of the home and
/// for the archive directory of the rotation.
pub(crate) const PARENT_REMEDY: &str = "parent directories must belong to root or to you and \
     must not be writable by group or others (chmod go-w)";

impl HomeFault for StateDirFault {
    fn hint(&self) -> Option<&'static str> {
        match self {
            Self::Missing => Some("run 'gateway init' first"),
            Self::Symlink | Self::Parent(ParentFault::Symlink { .. }) => {
                Some("point GATEWAY_HOME or --home at the real directory")
            }
            Self::Mode(_) => Some("restrict the directory to its owner with chmod 700"),
            Self::Owner { .. } => {
                Some("the gateway home must belong to the account that runs the daemon")
            }
            Self::Parent(ParentFault::Unsafe { .. }) => Some(PARENT_REMEDY),
            Self::NotExaminable(_)
            | Self::NotDirectory
            | Self::Parent(ParentFault::NotExaminable { .. }) => None,
        }
    }
}

impl std::fmt::Display for StateDirFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "gateway home does not exist"),
            Self::NotExaminable(kind) => write!(f, "cannot examine gateway home ({kind})"),
            Self::Symlink => write!(f, "gateway home is a symbolic link"),
            Self::NotDirectory => write!(f, "gateway home is not a directory"),
            Self::Mode(mode) => write!(f, "gateway home has mode {mode:04o}, expected 0700"),
            Self::Owner { found, expected } => write!(
                f,
                "gateway home is owned by uid {found}, expected uid {expected}"
            ),
            Self::Parent(fault) => write!(f, "{fault}"),
        }
    }
}

/// Why a parent of a path does not pass [`check_parents`]. Every case names the directory, since
/// the remedy is for it and not for the leaf. Comparison and `Debug` exist only in a test build, as
/// with [`StateDirFault`].
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum ParentFault {
    /// It cannot be examined: every error except "not there".
    NotExaminable {
        dir: PathBuf,
        kind: std::io::ErrorKind,
    },
    /// A symlink in the path.
    Symlink { dir: PathBuf },
    /// Another account can change the directory: it belongs neither to root nor to the own account,
    /// or group or others may write to it and the sticky bit is missing. `mode` in the mask 0o7777.
    Unsafe { dir: PathBuf, owner: u32, mode: u32 },
}

impl std::fmt::Display for ParentFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotExaminable { dir, kind } => write!(
                f,
                "cannot examine parent directory {} ({kind})",
                sanitize_path_display(dir)
            ),
            Self::Symlink { dir } => write!(
                f,
                "parent directory {} is a symbolic link",
                sanitize_path_display(dir)
            ),
            Self::Unsafe { dir, owner, mode } => write!(
                f,
                "parent directory {} can be changed by other accounts (owner uid {owner}, mode {mode:04o})",
                sanitize_path_display(dir)
            ),
        }
    }
}

/// Checks the parents of `path` from `/` on: every parent that exists has to be a real directory,
/// belong to root or `expected_uid`, and not be writable by group or others, except with the sticky
/// bit: there nobody renames or deletes an entry of someone else, and the entry itself is checked
/// by the next step or with the leaf. If a parent is missing or is no directory, the walk ends:
/// nothing is below it, and whoever creates something there checks again afterwards.
///
/// Against whom: ANOTHER account that may write to a parent could swap the leaf (`THREAT_MODEL`
/// level (a)). LIMIT: no check helps against malware with the same UID (b) or against root (c), and
/// it holds for the moment of the call.
pub(crate) fn check_parents(path: AbsolutePath<'_>, expected_uid: u32) -> Result<(), ParentFault> {
    use std::os::unix::fs::MetadataExt;

    let normalized: PathBuf = path.as_path().components().collect();
    let parents: Vec<&Path> = normalized.ancestors().skip(1).collect();
    for dir in parents.into_iter().rev() {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(ParentFault::NotExaminable {
                    dir: dir.to_path_buf(),
                    kind: e.kind(),
                })
            }
        };
        if meta.file_type().is_symlink() {
            return Err(ParentFault::Symlink {
                dir: dir.to_path_buf(),
            });
        }
        if !meta.is_dir() {
            return Ok(());
        }
        let (owner, mode) = (meta.uid(), meta.mode() & 0o7777);
        let owned = owner == 0 || owner == expected_uid;
        let shared = mode & 0o022 != 0 && mode & 0o1000 == 0;
        if !owned || shared {
            return Err(ParentFault::Unsafe {
                dir: dir.to_path_buf(),
                owner,
                mode,
            });
        }
    }
    Ok(())
}

/// The check of the home: a real directory (the last part of the path is no symlink) that belongs
/// to `expected_uid` and has exactly 0700. It only looks and changes nothing.
///
/// ⛔ The parents ([`check_parents`]) come BEFORE the leaf: if another account can change a parent,
/// any verdict about the leaf is worthless, since it could be swapped afterwards.
/// ⛔ The path is normalized by its components BEFORE `symlink_metadata`: `lstat` follows a symlink
/// if the path ends with `/`, and the verdict must not depend on the spelling.
/// ⛔ The owner is checked BEFORE the mode: whoever sets the mode because of [`StateDirFault::Mode`]
/// ([`prepare_init_home`]) relies on the directory belonging to `expected_uid`, and for a directory
/// of someone else the remedy "chmod 700" does not help. `expected_uid` is a parameter (the
/// boundary passes [`process_uid`]), so a cell can check the case of another owner without root.
///
/// LIMIT: as with [`check_parents`].
pub(crate) fn verify_state_dir(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
) -> Result<(), StateDirFault> {
    use std::os::unix::fs::MetadataExt;

    check_parents(dir, expected_uid).map_err(StateDirFault::Parent)?;
    let normalized: PathBuf = dir.as_path().components().collect();
    let meta = match std::fs::symlink_metadata(&normalized) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StateDirFault::Missing);
        }
        Err(e) => return Err(StateDirFault::NotExaminable(e.kind())),
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(StateDirFault::Symlink);
    }
    if !file_type.is_dir() {
        return Err(StateDirFault::NotDirectory);
    }
    let found = meta.uid();
    if found != expected_uid {
        return Err(StateDirFault::Owner {
            found,
            expected: expected_uid,
        });
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(StateDirFault::Mode(mode));
    }
    Ok(())
}

pub(crate) use home_proof::{
    examine_initialization, Initialization, InitializedHome, MissingInitFiles, RootedHome,
    VerifiedHome,
};

/// A module of its own for the proofs about the home, so their fields are private in the rest of
/// `cli_util` too: only `VerifiedHome::check`, `examine_initialization` and the steps of
/// `Initialization` build them.
mod home_proof {
    use std::path::Path;

    use super::{
        file_present_fail_closed, read_key_root, sanitize_cli_echo, verify_state_dir, AbsolutePath,
        InitFault, RootFile, StateDirFault, CONFIG_FILE, KEY_ROOT_FILE, PRE_KEY_ROOT_SALT_FILE,
    };

    /// The proof that a home passed the check of the home. The field is private, and only
    /// [`VerifiedHome::check`] builds it: whoever asks for it never runs on an unchecked home.
    ///
    /// LIMIT: it holds for the moment of the check, like [`verify_state_dir`] itself.
    pub(crate) struct VerifiedHome<'a> {
        dir: AbsolutePath<'a>,
    }

    impl<'a> VerifiedHome<'a> {
        /// Checks `dir` with [`verify_state_dir`].
        pub(crate) fn check(
            dir: AbsolutePath<'a>,
            expected_uid: u32,
        ) -> Result<Self, StateDirFault> {
            verify_state_dir(dir, expected_uid)?;
            Ok(Self { dir })
        }

        /// The checked path.
        pub(crate) fn path(&self) -> &'a Path {
            self.dir.as_path()
        }

        /// The checked home for the probe of the daemon, which finds the places of the socket from
        /// it as the bind does ([`super::connect_running_daemon`]).
        pub(crate) fn absolute(&self) -> AbsolutePath<'a> {
            self.dir
        }
    }

    /// The proof that the root file is read: the home passed its check, and the file travels with
    /// the proof, so opening takes it from here and does not read it again. The fields are
    /// private: only [`Initialization::into_rooted`] builds it, and
    /// [`Initialization::into_initialized`] as a part of [`InitializedHome`].
    ///
    /// LIMIT: it holds for the moment of the check; if the file is deleted afterwards, only the
    /// next command notices.
    pub(crate) struct RootedHome<'a> {
        dir: AbsolutePath<'a>,
        root_file: RootFile,
    }

    impl<'a> RootedHome<'a> {
        /// The checked path.
        pub(crate) fn path(&self) -> &'a Path {
            self.dir.as_path()
        }

        /// The checked home for the probe of the daemon and for the directory of the socket next
        /// to it, as [`VerifiedHome::absolute`].
        pub(crate) fn absolute(&self) -> AbsolutePath<'a> {
            self.dir
        }

        /// The root file as read. It holds no key in the clear.
        pub(crate) fn root_file(&self) -> &RootFile {
            &self.root_file
        }
    }

    /// The proof "set up": the root file is read, and there is a `config.toml`. It contains
    /// [`RootedHome`], so nothing is checked twice. The field is private: only
    /// [`Initialization::into_initialized`] builds it.
    ///
    /// LIMIT: as with [`RootedHome`].
    pub(crate) struct InitializedHome<'a> {
        rooted: RootedHome<'a>,
    }

    impl<'a> InitializedHome<'a> {
        /// The checked path.
        pub(crate) fn path(&self) -> &'a Path {
            self.rooted.path()
        }

        /// The proof in it that the root file is read.
        pub(crate) fn rooted(&self) -> &RootedHome<'a> {
            &self.rooted
        }

        /// The checked home for the probe of the daemon, as [`VerifiedHome::absolute`].
        pub(crate) fn absolute(&self) -> AbsolutePath<'a> {
            self.rooted.dir
        }

        /// The root file as read, moved and not copied: the start carries it to the unlock of the
        /// session.
        pub(crate) fn into_root_file(self) -> RootFile {
            self.rooted.root_file
        }
    }

    /// What the measurement finds at the root file.
    enum RootFinding {
        /// No entry with the name, and no salt file from before.
        Absent,
        /// No entry with the name, but the salt file of a home from before the root file.
        Predates,
        /// Read through [`read_key_root`].
        Read(RootFile),
        /// There, but unreadable or invalid, with the fault from [`read_key_root`].
        Unreadable(InitFault),
    }

    /// Which files of the setup a home lacks that is not empty.
    #[cfg_attr(test, derive(Debug, PartialEq, Eq))]
    pub(crate) enum MissingInitFiles {
        Config,
        KeyRoot,
        ConfigAndKeyRoot,
    }

    impl std::fmt::Display for MissingInitFiles {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Config => write!(f, "{CONFIG_FILE}"),
                Self::KeyRoot => write!(f, "{KEY_ROOT_FILE}"),
                Self::ConfigAndKeyRoot => write!(f, "{CONFIG_FILE}, {KEY_ROOT_FILE}"),
            }
        }
    }

    /// What is set up in a home that passed its check, as measured by [`examine_initialization`],
    /// the ONE measurement for every command that needs to know. It hands out the proofs and names
    /// what is missing.
    pub(crate) struct Initialization<'a> {
        dir: AbsolutePath<'a>,
        empty: bool,
        config_present: bool,
        root: RootFinding,
    }

    impl<'a> Initialization<'a> {
        /// Whether the home has no entry, so `init` has not run.
        pub(crate) fn is_empty(&self) -> bool {
            self.empty
        }

        /// The missing files of the setup; `None` means empty or complete. A root file that is
        /// there but unreadable is not missing; a home from before the root file lacks it.
        pub(crate) fn missing(&self) -> Option<MissingInitFiles> {
            if self.empty {
                return None;
            }
            match (self.config_present, &self.root) {
                (true, RootFinding::Read(_) | RootFinding::Unreadable(_)) => None,
                (true, RootFinding::Absent | RootFinding::Predates) => {
                    Some(MissingInitFiles::KeyRoot)
                }
                (false, RootFinding::Absent | RootFinding::Predates) => {
                    Some(MissingInitFiles::ConfigAndKeyRoot)
                }
                (false, RootFinding::Read(_) | RootFinding::Unreadable(_)) => {
                    Some(MissingInitFiles::Config)
                }
            }
        }

        /// The proof "set up": `config.toml` is there and the root file is read. A home from
        /// before the root file is refused, with and without `config.toml`.
        pub(crate) fn into_initialized(self) -> Result<InitializedHome<'a>, InitFault> {
            if self.empty {
                return Err(InitFault::NotInitialized);
            }
            match (self.config_present, self.root) {
                (_, RootFinding::Predates) => Err(InitFault::PredatesKeyRoot),
                (true, RootFinding::Read(root_file)) => Ok(InitializedHome {
                    rooted: RootedHome {
                        dir: self.dir,
                        root_file,
                    },
                }),
                (true, RootFinding::Absent) => Err(InitFault::KeyRootMissing),
                (true, RootFinding::Unreadable(fault)) => Err(fault),
                (false, RootFinding::Absent) => {
                    Err(InitFault::Incomplete(MissingInitFiles::ConfigAndKeyRoot))
                }
                (false, RootFinding::Read(_) | RootFinding::Unreadable(_)) => {
                    Err(InitFault::Incomplete(MissingInitFiles::Config))
                }
            }
        }

        /// The proof "root file read". `config.toml` only decides the diagnosis, never the proof:
        /// as long as the root file is read, `kill-switch on` works without an answering gateway
        /// too.
        pub(crate) fn into_rooted(self) -> Result<RootedHome<'a>, InitFault> {
            if self.empty {
                return Err(InitFault::NotInitialized);
            }
            match (self.config_present, self.root) {
                (_, RootFinding::Read(root_file)) => Ok(RootedHome {
                    dir: self.dir,
                    root_file,
                }),
                (_, RootFinding::Unreadable(fault)) => Err(fault),
                (_, RootFinding::Predates) => Err(InitFault::PredatesKeyRoot),
                (true, RootFinding::Absent) => Err(InitFault::KeyRootMissing),
                (false, RootFinding::Absent) => {
                    Err(InitFault::Incomplete(MissingInitFiles::ConfigAndKeyRoot))
                }
            }
        }
    }

    /// Measures what is set up in a home that passed its check. It only looks: it reads the
    /// entries of the directory, asks for `config.toml`, and reads the root file if there is one,
    /// or else asks for the salt file of a home from before it. It writes and locks nothing.
    ///
    /// ⛔ What cannot be measured is [`InitFault::NotExaminable`], never "missing": a symlink loop
    /// under one of the names is tampering, not absence ([`file_present_fail_closed`]).
    pub(crate) fn examine_initialization<'a>(
        home: &VerifiedHome<'a>,
    ) -> Result<Initialization<'a>, InitFault> {
        let checked = home.dir;
        let dir = checked.as_path();
        let mut entries = std::fs::read_dir(dir).map_err(|e| {
            InitFault::NotExaminable(sanitize_cli_echo(&format!(
                "cannot read gateway home ({})",
                e.kind()
            )))
        })?;
        let empty = match entries.next() {
            None => true,
            Some(Ok(_)) => false,
            Some(Err(e)) => {
                return Err(InitFault::NotExaminable(sanitize_cli_echo(&format!(
                    "cannot read gateway home ({})",
                    e.kind()
                ))))
            }
        };
        if empty {
            return Ok(Initialization {
                dir: checked,
                empty,
                config_present: false,
                root: RootFinding::Absent,
            });
        }
        let config_present =
            file_present_fail_closed(&dir.join(CONFIG_FILE)).map_err(InitFault::NotExaminable)?;
        let root_path = dir.join(KEY_ROOT_FILE);
        let root = if file_present_fail_closed(&root_path).map_err(InitFault::NotExaminable)? {
            match read_key_root(&root_path) {
                Ok(root_file) => RootFinding::Read(root_file),
                Err(fault) => RootFinding::Unreadable(fault),
            }
        } else if file_present_fail_closed(&dir.join(PRE_KEY_ROOT_SALT_FILE))
            .map_err(InitFault::NotExaminable)?
        {
            RootFinding::Predates
        } else {
            RootFinding::Absent
        };
        Ok(Initialization {
            dir: checked,
            empty,
            config_present,
            root,
        })
    }
}

/// The remedy if files of the setup are missing in the home. It never advises moving or deleting
/// anything: a mistyped `--home` points at other files, and a home can hold a secret store.
const INCOMPLETE_HINT: &str = "check --home / GATEWAY_HOME - if this is your gateway home, \
     restore the missing files from your backup; after an interrupted 'gateway init', run it \
     on a new empty directory; nothing was changed";

/// Why a home that passes its check does not count as set up ([`Initialization`]). Comparison and
/// `Debug` exist only in a test build, as with [`StateDirFault`].
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum InitFault {
    /// The home has no entry: `init` has not run.
    NotInitialized,
    /// `config.toml` is missing, and the home is not empty.
    Incomplete(MissingInitFiles),
    /// `config.toml` is there, the root file is missing.
    KeyRootMissing,
    /// The root file is there, but unreadable or invalid.
    KeyRootUnreadable(String),
    /// The mode (mask 0o777) of the root file is not 0600: the file is whole, never advise a backup.
    KeyRootMode(u32),
    /// Instead of the root file there is the salt file of a home from before it.
    PredatesKeyRoot,
    /// The home cannot be measured.
    NotExaminable(String),
}

/// The remedy for a home from before the root file: it is not taken over. It never advises
/// deleting anything: the home can hold a secret store.
const PREDATES_KEY_ROOT_HINT: &str = concat!(
    "a home from before ",
    key_root_file!(),
    " is not taken over - run 'gateway init' on a new empty directory; nothing was changed"
);

impl HomeFault for InitFault {
    fn hint(&self) -> Option<&'static str> {
        match self {
            Self::NotInitialized => Some("run 'gateway init', or check --home / GATEWAY_HOME"),
            Self::Incomplete(_) => Some(INCOMPLETE_HINT),
            Self::KeyRootMissing => Some(KEY_ROOT_MISSING_HINT),
            Self::PredatesKeyRoot => Some(PREDATES_KEY_ROOT_HINT),
            Self::KeyRootMode(_) => Some("restrict key_root.bin to its owner with chmod 600"),
            Self::KeyRootUnreadable(_) => Some(KEY_ROOT_DAMAGED_HINT),
            Self::NotExaminable(_) => None,
        }
    }
}

impl std::fmt::Display for InitFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInitialized => write!(f, "gateway home is not initialized"),
            Self::Incomplete(missing) => {
                write!(f, "gateway home is incomplete (missing: {missing})")
            }
            Self::KeyRootMissing => write!(
                f,
                "{KEY_ROOT_FILE} missing after init - possible tampering (file deleted)"
            ),
            Self::PredatesKeyRoot => write!(f, "this home predates {KEY_ROOT_FILE}"),
            Self::KeyRootUnreadable(diagnosis) | Self::NotExaminable(diagnosis) => {
                write!(f, "{diagnosis}")
            }
            Self::KeyRootMode(mode) => write!(
                f,
                "{KEY_ROOT_FILE} file has permissions {mode:04o}, expected 0600"
            ),
        }
    }
}

/// Reports why a home is not accepted: the diagnosis with the path, and the remedy below it if
/// there is one. The ONE source for every command.
pub(crate) fn report_home_fault(dir: &Path, fault: &impl HomeFault) {
    diag!(
        "error: {}: {}",
        sanitize_cli_echo(&fault.to_string()),
        sanitize_path_display(dir)
    );
    if let Some(hint) = fault.hint() {
        diag!("hint:  {hint}");
    }
}

/// What `init` finds at the path of the home if it accepts it. Comparison and `Debug` exist only
/// in a test build, as with [`StateDirFault`].
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum InitTarget {
    /// The path does not exist; `init` creates the home.
    Absent,
    /// An empty directory of the own account; `mode` is its mode in the mask 0o777.
    EmptyDirectory { mode: u32 },
}

/// Why `init` does not accept a target. Comparison and `Debug` exist only in a test build, as with
/// [`StateDirFault`].
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum InitHomeFault {
    /// A fault of the check of the home that `init` does not mend: a symlink, no directory,
    /// another owner, a parent that does not pass, not examinable.
    Gate(StateDirFault),
    /// The directory cannot be read, so whether it is empty stays open.
    Unreadable(std::io::ErrorKind),
    /// The directory has content.
    NotEmpty,
    /// Creating it or setting its mode failed.
    Prepare(std::io::ErrorKind),
    /// After it was prepared the home is not in the required state.
    Unsettled(InitTarget),
}

impl HomeFault for InitHomeFault {
    /// The remedy never advises moving or deleting anything: the directory can hold a secret
    /// store, and a mistyped `--home` points at other files.
    fn hint(&self) -> Option<&'static str> {
        match self {
            Self::Gate(fault) => fault.hint(),
            Self::NotEmpty => Some(
                "'gateway init' sets up an empty directory - check --home / GATEWAY_HOME \
                 or choose a new empty directory; nothing was changed",
            ),
            Self::Unreadable(_) | Self::Prepare(_) | Self::Unsettled(_) => None,
        }
    }
}

impl std::fmt::Display for InitHomeFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gate(fault) => std::fmt::Display::fmt(fault, f),
            Self::Unreadable(kind) => write!(f, "cannot read gateway home ({kind})"),
            Self::NotEmpty => write!(f, "gateway home is not empty"),
            Self::Prepare(kind) => write!(f, "cannot prepare gateway home ({kind})"),
            Self::Unsettled(InitTarget::Absent) => {
                write!(f, "gateway home vanished while it was being prepared")
            }
            Self::Unsettled(InitTarget::EmptyDirectory { mode }) => write!(
                f,
                "gateway home still has mode {mode:04o} after setting 0700"
            ),
        }
    }
}

/// Whether `init` accepts this path as the home. It only looks and creates nothing. Accepted is
/// EXACTLY: the path is missing, or it is an empty real directory that belongs to `expected_uid`.
///
/// ⛔ [`StateDirFault::Mode`] counts as "own directory" because [`verify_state_dir`] checks the
/// owner BEFORE the mode.
pub(crate) fn examine_init_target(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
) -> Result<InitTarget, InitHomeFault> {
    match verify_state_dir(dir, expected_uid) {
        Err(StateDirFault::Missing) => Ok(InitTarget::Absent),
        Ok(()) => empty_init_directory(dir.as_path(), 0o700),
        Err(StateDirFault::Mode(mode)) => empty_init_directory(dir.as_path(), mode),
        Err(
            fault @ (StateDirFault::NotExaminable(_)
            | StateDirFault::Symlink
            | StateDirFault::NotDirectory
            | StateDirFault::Owner { .. }
            | StateDirFault::Parent(_)),
        ) => Err(InitHomeFault::Gate(fault)),
    }
}

/// A readable, empty directory is accepted and hands on its `mode`. With content it is
/// [`InitHomeFault::NotEmpty`]; unreadable it is [`InitHomeFault::Unreadable`], since whether it
/// is empty stays open then.
fn empty_init_directory(dir: &Path, mode: u32) -> Result<InitTarget, InitHomeFault> {
    let mut entries = std::fs::read_dir(dir).map_err(|e| InitHomeFault::Unreadable(e.kind()))?;
    match entries.next() {
        None => Ok(InitTarget::EmptyDirectory { mode }),
        Some(Ok(_)) => Err(InitHomeFault::NotEmpty),
        Some(Err(e)) => Err(InitHomeFault::Unreadable(e.kind())),
    }
}

/// Makes the home for `init`: creates it with 0700 if the path is missing, or sets an empty
/// directory of the own account to 0700. `Ok(Some(mode))` names the mode it had BEFORE that.
///
/// ⛔ It checks BEFORE every change ([`examine_init_target`]), so a refused target is never touched.
/// And it READS BACK, since neither creating nor setting the mode can be trusted: creating
/// recursively succeeds even on a directory someone else put there, and a file system can silently
/// drop a mode.
///
/// Between the check and setting the mode there is a window: whoever can write to a PARENT could
/// swap the target for a symlink, and `set_permissions` would follow it. So the check requires
/// parents no other account can change ([`check_parents`] through [`verify_state_dir`]); an entry
/// of someone else that was there before is found when it reads back. LIMIT: as with
/// [`check_parents`], it does not help against the same UID and root.
pub(crate) fn prepare_init_home(
    dir: AbsolutePath<'_>,
    expected_uid: u32,
) -> Result<Option<u32>, InitHomeFault> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mode_before = match examine_init_target(dir, expected_uid)? {
        InitTarget::Absent => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir.as_path())
                .map_err(|e| InitHomeFault::Prepare(e.kind()))?;
            None
        }
        InitTarget::EmptyDirectory { mode: 0o700 } => None,
        InitTarget::EmptyDirectory { mode } => {
            std::fs::set_permissions(dir.as_path(), std::fs::Permissions::from_mode(0o700))
                .map_err(|e| InitHomeFault::Prepare(e.kind()))?;
            Some(mode)
        }
    };
    confirm_prepared(examine_init_target(dir, expected_uid)?)?;
    Ok(mode_before)
}

/// The verdict of reading back: after preparing, only an empty directory with 0700 counts.
fn confirm_prepared(target: InitTarget) -> Result<(), InitHomeFault> {
    match target {
        InitTarget::EmptyDirectory { mode: 0o700 } => Ok(()),
        unsettled @ (InitTarget::EmptyDirectory { .. } | InitTarget::Absent) => {
            Err(InitHomeFault::Unsettled(unsettled))
        }
    }
}

/// Creates `path` new (0600, `create_new`), writes `data` and makes the file and its directory
/// entry durable (`sync_all`, `persist::fsync_dir`). If a step after creating it fails, the file is
/// removed again; one that was there before is never touched.
pub(crate) fn write_file_0600(path: &Path, data: &[u8]) -> Result<(), String> {
    create_file_0600(path, data).map(drop)
}

/// [`write_file_0600`] that returns the file open, for a lock on it
/// (`cli_stop.rs::write_pid_file`).
pub(crate) fn create_file_0600(path: &Path, data: &[u8]) -> Result<std::fs::File, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let failed = |step: &str, e: std::io::Error| {
        let place = sanitize_path_display(path);
        sanitize_cli_echo(&format!("{step}: {e} (path: {place})"))
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut f = opts.open(path).map_err(|e| failed("open", e))?;
    let written = f.write_all(data).map_err(|e| failed("write", e));
    let durable = written
        .and_then(|()| f.sync_all().map_err(|e| failed("fsync", e)))
        .and_then(|()| crate::persist::fsync_dir(path).map_err(|e| failed("fsync dir", e)));
    if let Err(e) = durable {
        return Err(match crate::persist::remove_if_present(path) {
            Ok(()) => e,
            Err(stays) => format!("{e}; {}", failed("the file stays", stays)),
        });
    }
    Ok(f)
}

/// Reads the root file (`key_root.rs::RootFile::parse`); `Err` is [`InitFault::KeyRootMode`] or
/// [`InitFault::KeyRootUnreadable`].
///
/// The check for 0600 finds a MISCONFIGURATION, such as 0644 set by the operator. It is NO gate
/// against an insider with the same UID: whoever can swap the file sets 0600 on the replacement.
/// So it works on the path, although there is a window between `metadata` and the open in
/// `read_file_bounded`: a check on the descriptor would look stricter and stop nobody. A
/// misconfiguration does not race.
pub(crate) fn read_key_root(path: &Path) -> Result<RootFile, InitFault> {
    // The root file must have 0600; what the check is for and what not: see the doc.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).map_err(|e| {
            InitFault::KeyRootUnreadable(sanitize_cli_echo(&format!(
                "stat: {e} (path: {})",
                sanitize_path_display(path)
            )))
        })?;
        let mode = meta.mode() & 0o777;
        if mode != 0o600 {
            return Err(InitFault::KeyRootMode(mode));
        }
    }
    // I-33: bounded, and only a regular file; a symlink to /dev/zero would fill the memory, and a
    // FIFO would hang, BEFORE the file is checked.
    let data = read_file_bounded(path, MAX_KEY_ROOT_FILE_BYTES)
        .map_err(|e| InitFault::KeyRootUnreadable(format!("cannot read {KEY_ROOT_FILE}: {e}")))?;
    RootFile::parse(&data)
        .map_err(|e| InitFault::KeyRootUnreadable(format!("{KEY_ROOT_FILE}: {e}")))
}

/// Whether a path exists, with the errors told apart: for every place where "missing" decides
/// about SECURITY.
///
/// `Path::exists()` is wrong there: it turns EVERY error of stat into `false`. ELOOP (a symlink
/// loop, trivial for an insider with the same UID: `ln -s x x`) and EACCES would look like
/// "missing", and [`examine_initialization`] would report an incomplete home instead of one it
/// cannot measure. So there are three answers:
/// - `Ok(true)`: it is there.
/// - `Ok(false)`: NotFound, the ONLY legitimate "missing".
/// - `Err(_)`: it cannot tell (ELOOP, EACCES, EIO).
///
/// It uses `symlink_metadata` and NOT `try_exists`, which follows symlinks: a DANGLING symlink in
/// the place of the root file would be `Ok(false)` again. Here the link itself counts as there, and
/// its missing target then fails in `read_key_root`.
///
/// Other modules need the same three answers, such as the gate of the kill switch
/// (`kill_switch.rs::ks_chain_gap`). ⛔ Do NOT use `Path::exists()` instead: a gate would fail OPEN.
pub(crate) fn file_present_fail_closed(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(sanitize_cli_echo(&format!(
            "cannot determine whether the path exists: {e} (path: {})",
            sanitize_path_display(path)
        ))),
    }
}

/// The message if the hull for the passphrase does not open.
pub(crate) const PASSPHRASE_DOES_NOT_OPEN: &str =
    concat!(key_root_file!(), " does not open with this passphrase");

/// Opens the master key from the root file of the proof, with a passphrase that is already read.
/// If the hull does not open or a derivation fails, the result is `Err`. The caller derives only
/// the keys it needs and drops the master key.
pub(crate) fn open_root_with_passphrase(
    home: &RootedHome<'_>,
    passphrase: &crate::secret_store::StablePassphrase,
) -> Result<crate::key_root::RootKey, String> {
    home.root_file().open(passphrase).map_err(|e| match e {
        crate::key_root::OpenError::DoesNotOpen => PASSPHRASE_DOES_NOT_OPEN.to_string(),
        crate::key_root::OpenError::Failed(e) => format!("key derivation: {e}"),
    })
}

/// Asks for the passphrase and opens the master key from the root file of the proof. If the
/// passphrase, the hull or a derivation fails, the result is `Err`.
pub(crate) fn open_root_interactive(
    home: &RootedHome<'_>,
) -> Result<crate::key_root::RootKey, String> {
    let passphrase =
        crate::secret_store::read_passphrase().map_err(|e| format!("passphrase: {e}"))?;
    open_root_with_passphrase(home, &passphrase)
}

/// Asks for the passphrase and returns only the HMAC key of the chain; the master key is dropped.
/// For commands that need no other key.
pub(crate) fn derive_hmac_key_interactive(
    home: &RootedHome<'_>,
) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    open_root_interactive(home)?
        .audit_hmac()
        .map_err(|e| format!("HMAC key derivation: {e}"))
}

/// Asks for a new passphrase TWICE, with `prompt` and `repeat_prompt`, and compares (`init`,
/// I-45 (a); `passphrase change`, `passphrase recover`): a mistyped one would lock the master key
/// under a passphrase that nobody knows, and while typing nobody notices.
///
/// It compares the stable forms that `read_pass` gives, so the same visible passphrase in another
/// Unicode form counts as equal.
///
/// From a pipe it expects TWO lines and, like `read_passphrase`, shows no prompt.
///
/// The comparison does NOT take constant time. That does not matter: both inputs come from the
/// same operator in the same step, so an attacker has nothing to measure.
///
/// The source is handed in, since the cells run `init` inside their process, without a real stdin.
/// The program passes `secret_store::read_passphrase_prompted`.
pub(crate) fn read_passphrase_confirmed(
    read_pass: crate::cli::PassphraseReader,
    prompt: &str,
    repeat_prompt: &str,
) -> Result<crate::secret_store::StablePassphrase, String> {
    let first = read_pass(prompt).map_err(|e| format!("passphrase: {e}"))?;
    let second = read_pass(repeat_prompt).map_err(|e| format!("passphrase: {e}"))?;
    if first.as_bytes() != second.as_bytes() {
        return Err("passphrases do not match".to_string());
    }
    Ok(first)
}

/// Checks the tail anchor E7 against the loaded chain (`AUDIT_HMAC_SPEC` §7) and returns the last
/// record: `Ok` only if its seq is not below the one of the anchor. An empty chain has no last
/// record and always ends in `Err`.
///
/// ⛔ It belongs to the boundary: the start (`cli_boot.rs::boot_i4_audit`), every load of a chain
/// with the key by a command (`audit_chain.rs::KeyedChain::load`), the rotation by the command
/// line (`audit_rotation.rs::rotate_audit_for_cap`, through [`verify_tail_anchor_at`]) and the
/// commands that judge the chain (`cli_audit.rs::cmd_audit_verify`, `cmd_audit_reanchor`,
/// `cmd_audit_fingerprint`). Decoding (`audit_anchor.rs::decode_anchor`) and writing
/// (`audit_anchor.rs::write_anchor`) live in the audit layer.
///
/// ⛔ Do NOT move it into `load_from_file`: many cells load a chain there that has no anchor.
///
/// ⛔ Every diagnosis says "audit tail anchor", except when the path cannot be examined; the tests
/// pin this name, so it is never mixed up with the anchor of the policy. If the anchor is missing,
/// malformed, invalid or does not match, the remedy follows (`TAIL_ANCHOR_HINT`, for an empty
/// chain `TAIL_ANCHOR_RESTORE_HINT`).
pub(crate) fn verify_tail_anchor<'c>(
    audit_path: &std::path::Path,
    audit: &'c crate::audit::KeyedChain,
    key: &[u8; 32],
) -> Result<&'c crate::audit::AuditRecord, String> {
    verify_tail_anchor_at(audit_path, audit.records().last().map(|r| (r.seq, r)), key)
}

/// The core of [`verify_tail_anchor`] for callers that know only the seq of the last live record
/// and not the store: `audit verify --with-archives` (`audit_rotation.rs::CrossVerifyReport`,
/// field `live_last_seq`) and the rotation by the command line (the streaming scan). `tail` is
/// that seq and the value the caller gets back on success; `None` means the chain is empty, and
/// the result is `Err`. The diagnoses are the same.
pub(crate) fn verify_tail_anchor_at<T>(
    audit_path: &std::path::Path,
    tail: Option<(u64, T)>,
    key: &[u8; 32],
) -> Result<T, String> {
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    if !file_present_fail_closed(&anchor_path)? {
        return Err(format!(
            "audit tail anchor missing - the chain cannot prove its own length; {TAIL_ANCHOR_HINT}"
        ));
    }
    // usize to u64 loses nothing here, so `as` needs no error arm.
    let raw = read_file_bounded(&anchor_path, crate::audit::AUDIT_ANCHOR_LEN as u64)
        .map_err(|e| format!("audit tail anchor not readable: {e}; {TAIL_ANCHOR_HINT}"))?;
    if raw.len() != crate::audit::AUDIT_ANCHOR_LEN {
        return Err(format!(
            "audit tail anchor malformed: {} bytes, expected {}; {TAIL_ANCHOR_HINT}",
            raw.len(),
            crate::audit::AUDIT_ANCHOR_LEN
        ));
    }
    // Decoding is `audit_anchor.rs::decode_anchor`, the counterpart of `encode_anchor`. The length
    // is checked above, so a wrong length is told apart from a wrong MAC.
    let Some(anchored) = crate::audit::decode_anchor(&raw, key) else {
        return Err(format!(
            "audit tail anchor invalid - signature does not match; {TAIL_ANCHOR_HINT}"
        ));
    };
    match tail {
        Some((last, value)) if last >= anchored => Ok(value),
        Some((last, _)) => Err(format!(
            "audit tail anchor mismatch: chain ends at seq {last} but the anchor records {anchored} \
             - records were removed from the end; {TAIL_ANCHOR_HINT}"
        )),
        // An empty chain is no case of the comparison above: it has no last seq. Every anchor here
        // shows that the chain was emptied, since there is one only once a record is written.
        None => Err(format!(
            "audit tail anchor mismatch: chain is empty but the anchor records seq {anchored} \
             - the chain was deleted or reset; {TAIL_ANCHOR_RESTORE_HINT}"
        )),
    }
}

/// The remedy for a refusal by E7 (`AUDIT_HMAC_SPEC` §7). ⛔ It does not simply advise
/// `gateway audit reanchor`: after someone else cut the chain, the command would certify the cut,
/// so without a known cause only the backup remains. Never `gateway init`: it takes only an empty
/// directory, and whoever clears the home for it destroys the secret store and the evidence.
pub(crate) const TAIL_ANCHOR_HINT: &str = "if you know the cause and trust the current chain \
     (for example after the gateway archived a corrupted chain at start), accept it with \
     'gateway audit reanchor --confirm' - otherwise do not delete the gateway home, restore it \
     from your backup";

/// The remedy for an emptied chain: `gateway audit reanchor` refuses an empty chain, so only the
/// backup remains.
pub(crate) const TAIL_ANCHOR_RESTORE_HINT: &str =
    "do not delete the gateway home, restore it from your backup";

/// The remedy if the root file is missing after `init` ([`InitFault::KeyRootMissing`]).
/// ⛔ It does NOT advise `gateway init`: that takes only an empty directory, and whoever clears the
/// home for it destroys the evidence.
const KEY_ROOT_MISSING_HINT: &str = concat!(
    "restore ",
    key_root_file!(),
    " from your backup - do not delete the gateway home"
);

/// The remedy if the root file is there but not usable ([`InitFault::KeyRootUnreadable`]). It
/// advises a new home only after an interrupted `init`.
const KEY_ROOT_DAMAGED_HINT: &str = concat!(
    "if ",
    key_root_file!(),
    " is damaged, restore it from your backup; after an interrupted 'gateway init', run it on a \
     new empty directory"
);

/// Reads the PID file, `PID EPOCH_SECS` with white space around it ignored. Missing, empty, damaged
/// or invalid each has its own reason, in the order of the fields; every space separates a field.
pub(crate) fn read_pid_file(dir: &Path) -> Result<(u32, u64), String> {
    // I-33: at most 128 bytes, a regular file, no magic path.
    let content = read_file_bounded_string(&dir.join(PID_FILE), MAX_PID_FILE_BYTES)
        .map_err(|e| format!("pid file: {e}"))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("pid file empty".to_string());
    }
    let (pid_text, rest) = match trimmed.split_once(' ') {
        Some((pid, rest)) => (pid, Some(rest)),
        None => (trimmed, None),
    };
    let pid: u32 = pid_text.parse().map_err(|e| format!("invalid pid: {e}"))?;
    if pid == 0 || pid > i32::MAX as u32 {
        return Err("pid out of valid range".to_string());
    }
    let rest = rest.ok_or("pid file missing epoch")?;
    let (epoch_text, extra) = match rest.split_once(' ') {
        Some((epoch, extra)) => (epoch, Some(extra)),
        None => (rest, None),
    };
    let epoch_secs: u64 = epoch_text
        .parse()
        .map_err(|e| format!("invalid epoch: {e}"))?;
    if extra.is_some() {
        return Err("pid file has unexpected fields".to_string());
    }
    Ok((pid, epoch_secs))
}

/// Removes the PID file; a missing one is no error. Any other error is reported by the caller: the
/// start aborts on the file of the last run, and a daemon that ends writes a warning.
pub(crate) fn remove_pid_file(dir: &Path) -> Result<(), std::io::Error> {
    crate::persist::remove_if_present(&dir.join(PID_FILE))
}

/// The file name of the gateway socket, the ONE source for every path to it ([`SocketPath`]). A
/// second literal would let the check for a running daemon and the bind drift apart (I-16).
pub(crate) const SOCKET_FILE: &str = "gateway.sock";

/// The DIRECTORY of the socket in the HARDENED mode of I-16: the sibling `<home>.sock.d/` NEXT to
/// the home, never inside it. The group of the socket needs x on EVERY part of the path, and the
/// home stays strictly 0700 (THREAT_MODEL §0: the group reaches ONLY the socket, never secrets,
/// audit or kill switch). It follows from `dir` and is not configurable on purpose.
/// `None` if `dir` has no name (such as "/" or a `..` at the end). The program reads it only
/// through [`AbsoluteDir::hardened_sibling`], so through [`SocketPath::hardened`].
fn hardened_socket_dir(dir: &Path) -> Option<PathBuf> {
    let name = dir.file_name()?;
    let mut sock_dir = name.to_os_string();
    sock_dir.push(".sock.d");
    Some(dir.with_file_name(sock_dir))
}

pub(crate) use socket_path::SocketPath;

/// A module of its own for the path of the socket, so its fields are private in the rest of
/// `cli_util` too: only `simple`, `hardened` and, in a test build, `for_test` build it.
mod socket_path {
    use std::path::{Path, PathBuf};

    use super::{AbsoluteDir, AbsolutePath, SOCKET_FILE};

    /// The path of the socket: `SOCKET_FILE` in its directory, the home (simple mode) or its
    /// hardened sibling. The directory is spelled as `Path::parent` of the socket path gives it,
    /// without a `.` or `/` at the end: so the check of the bind is about exactly the directory
    /// the socket is made in, and a symlink is found in every spelling.
    pub(crate) struct SocketPath {
        dir: AbsoluteDir,
        path: PathBuf,
    }

    impl SocketPath {
        /// The socket in `dir`.
        fn in_dir(dir: AbsoluteDir) -> Self {
            let path = dir.as_absolute().as_path().join(SOCKET_FILE);
            Self { dir, path }
        }

        /// The simple mode: the socket in the home.
        pub(crate) fn simple(home: AbsolutePath<'_>) -> Self {
            Self::in_dir(AbsoluteDir::of(home))
        }

        /// The hardened mode: the socket in the sibling next to the home (`hardened_socket_dir`);
        /// a home without a name (`/`) has none.
        pub(crate) fn hardened(home: AbsolutePath<'_>) -> Option<Self> {
            AbsoluteDir::hardened_sibling(home).map(Self::in_dir)
        }

        /// The socket `file` in `dir` for a cell, the directory spelled as in
        /// [`SocketPath::simple`].
        /// Fixture trap: a directory that `AbsolutePath::new` refuses aborts here.
        #[cfg(test)]
        pub(crate) fn for_test(dir: &Path, file: &str) -> Self {
            let checked = AbsolutePath::new(dir, "fixture socket dir")
                .expect("fixture: the socket directory is absolute");
            let dir = AbsoluteDir::of(checked);
            let path = dir.as_absolute().as_path().join(file);
            Self { dir, path }
        }

        /// The path of the socket.
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// The directory of the socket: absolute, not empty, without `..`, since it comes from a
        /// checked home without a step back.
        pub(crate) fn dir(&self) -> AbsolutePath<'_> {
            self.dir.as_absolute()
        }
    }
}

/// Connects to the RUNNING daemon: tries BOTH places of the socket of the checked home, the simple
/// mode first, then the hardened sibling. They are the paths the bind uses ([`SocketPath::simple`],
/// [`SocketPath::hardened`]), and this is the ONE place that knows both: every command that talks
/// to the daemon or probes it ([`is_daemon_running`]) goes through it. It needs no config, since
/// the start checks for a daemon (I1) BEFORE it asks for the passphrase and loads the config.
/// ⛔ Do NOT drop the sibling; two things would break:
/// - A second `start` would take a hardened daemon for gone, and only the lock on its PID file
///   (I-16) would stop it (`cli_stop.rs::daemon_of_pid_file`). Without that file, written after the
///   bind (I-14), `listener.rs::bind_unix` would clear away the LIVE socket as if a crash had left
///   it.
/// - `cli_stop.rs::shutdown_running_daemon` would not find a hardened daemon, and `gateway add`,
///   `remove`, `pin` and `stop` would abort although it lives.
pub(crate) fn connect_running_daemon(
    home: AbsolutePath<'_>,
) -> Result<std::os::unix::net::UnixStream, String> {
    match std::os::unix::net::UnixStream::connect(SocketPath::simple(home).path()) {
        Ok(s) => Ok(s),
        Err(simple_err) => {
            if let Some(hardened) = SocketPath::hardened(home) {
                if let Ok(s) = std::os::unix::net::UnixStream::connect(hardened.path()) {
                    return Ok(s);
                }
            }
            Err(format!("cannot connect to daemon: {simple_err}"))
        }
    }
}

/// Whether a daemon answers at its socket ([`connect_running_daemon`]). The probe sends no byte;
/// the daemon ends such a connection without a record and without an answer
/// (`wire.rs::ReadOutcome::ClosedWithoutRequest`).
pub(crate) fn is_daemon_running(home: AbsolutePath<'_>) -> bool {
    connect_running_daemon(home).is_ok()
}

pub(crate) use certificate::ConsistentConfigPolicy;

/// A module of its own for the proof, so its fields are private in the rest of `cli_util` too:
/// only `certify` and, in a test build, `assumed_for_test` build it.
mod certificate {
    /// The config of the providers and the checked policy that have passed the rule of
    /// consistency: the checked values themselves (the config with the parts of a request of every
    /// provider), no copy next to them. In the program only [`ConsistentConfigPolicy::certify`]
    /// builds it, and nothing changes it afterwards; in a test build `assumed_for_test` builds it
    /// too, and `replace_config_for_test` and `replace_policy_for_test` replace a part.
    /// `proxy::ActivePolicy` takes config and policy only from it, so in the program the set a
    /// decision reads never holds a value the check has not seen.
    pub(crate) struct ConsistentConfigPolicy {
        config: crate::config::CheckedConfig,
        policy: crate::policy_schema::CheckedPolicy,
    }

    impl ConsistentConfigPolicy {
        /// Checks config and policy with the rule of consistency
        /// ([`super::check_config_policy_consistency`]) and takes both; a refusal carries the
        /// message of the rule.
        pub(crate) fn certify(
            config: crate::config::CheckedConfig,
            policy: crate::policy_schema::CheckedPolicy,
        ) -> Result<Self, String> {
            super::check_config_policy_consistency(config.config(), policy.policy())?;
            Ok(Self { config, policy })
        }

        /// The config of the providers as read.
        pub(crate) fn config(&self) -> &crate::config::GatewayConfig {
            self.config.config()
        }

        /// The config with the checked parts of a request of every provider, the form a request
        /// reads.
        pub(crate) fn checked_config(&self) -> &crate::config::CheckedConfig {
            &self.config
        }

        /// The policy as read.
        pub(crate) fn policy(&self) -> &crate::policy_schema::Policy {
            self.policy.policy()
        }

        /// The policy with its references resolved, the form the decision reads.
        pub(crate) fn checked_policy(&self) -> &crate::policy_schema::CheckedPolicy {
            &self.policy
        }

        /// Builds it without the rule of consistency, for fixtures that make a set directly.
        /// Fixture trap: the config has to pass its check, or the cell fails here.
        #[cfg(test)]
        pub(crate) fn assumed_for_test(
            config: crate::config::GatewayConfig,
            policy: crate::policy_schema::CheckedPolicy,
        ) -> Self {
            let config = crate::config::CheckedConfig::check(config)
                .expect("fixture: the config passes the check");
            Self { config, policy }
        }

        /// Replaces the config without the rule of consistency, for fixtures that change a set in
        /// force. Fixture trap: the new config has to pass its check.
        #[cfg(test)]
        pub(crate) fn replace_config_for_test(&mut self, config: crate::config::GatewayConfig) {
            self.config = crate::config::CheckedConfig::check(config)
                .expect("fixture: the config passes the check");
        }

        /// Replaces the policy by a checked one without the rule of consistency, for fixtures that
        /// change a set in force.
        #[cfg(test)]
        pub(crate) fn replace_policy_for_test(
            &mut self,
            policy: crate::policy_schema::CheckedPolicy,
        ) {
            self.policy = policy;
        }
    }
}

/// Whether the allowlist entry has the destination of the descriptor: the same host AND the same
/// port. The one comparison for the rule of consistency and for the listing
/// (`cli_list.rs::provider_view`).
pub(crate) fn entry_targets_descriptor(
    entry: &crate::policy_schema::AllowlistEntry,
    descriptor: &crate::config::ProviderDescriptor,
) -> bool {
    entry.host == descriptor.host && entry.port == descriptor.port
}

/// The ONE rule of consistency between the config of the providers and the policy. The start and
/// the reload call it through [`ConsistentConfigPolicy::certify`]; the plans of `add` and `remove`
/// and of door and tunnel (`cli_door_plans.rs::finish_change`) call it directly. Offline every
/// config is fine. Online every provider, except a mock, needs its OWN allowlist entry
/// (`policy_schema::provider_allowlist_id`) with the host and the port of its descriptor. An entry
/// with another id does not count, even with the same host: a request takes only the own entry
/// (`proxy_ai_routes.rs::find_destination_id`).
pub(crate) fn check_config_policy_consistency(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
) -> Result<(), String> {
    if policy.network.offline_mode {
        return Ok(());
    }

    for provider in &config.providers {
        // A mock exists only with the feature `mock-connector` and has no target in the network.
        #[cfg(feature = "mock-connector")]
        if crate::config::is_mock_provider(provider) {
            continue;
        }
        let own_id = crate::policy_schema::provider_allowlist_id(&provider.name);
        let Some(entry) = policy.network.allowlist.iter().find(|e| e.id == own_id) else {
            return Err(format!(
                "provider '{}' ({}:{}) has no allowlist entry '{own_id}'",
                provider.name, provider.host, provider.port
            ));
        };
        if !entry_targets_descriptor(entry, provider) {
            return Err(format!(
                "provider '{}' targets {}:{} but its allowlist entry '{own_id}' allows {}:{}",
                provider.name, provider.host, provider.port, entry.host, entry.port
            ));
        }
    }

    Ok(())
}

/// Whether running needs a secret store (`secrets.gwss`): EXACTLY IF the policy is online AND at
/// least one provider needs a secret for its requests (`provider_needs_secret`). An empty
/// `auth_header_name` means "no secret needed" (`config.rs::ProviderMeta`), and offline no request
/// goes out. So a gateway with `net.tunnel` alone (POLICY_SPEC §11) needs no store. Pure.
pub(crate) fn config_requires_secret_store(
    offline_mode: bool,
    config: &crate::config::GatewayConfig,
) -> bool {
    !offline_mode && config.providers.iter().any(provider_needs_secret)
}

/// Whether this provider has an auth header, so its requests need a secret. A mock answers BEFORE
/// a secret is loaded and does not count.
#[cfg(feature = "mock-connector")]
fn provider_needs_secret(p: &crate::config::ProviderDescriptor) -> bool {
    !crate::config::is_mock_provider(p) && !p.meta.auth_header_name.is_empty()
}

/// Whether this provider has an auth header, so its requests need a secret. Without mocks nothing
/// else decides.
#[cfg(not(feature = "mock-connector"))]
fn provider_needs_secret(p: &crate::config::ProviderDescriptor) -> bool {
    !p.meta.auth_header_name.is_empty()
}

/// The check of the start for the secret store (`cli_boot.rs::boot_i8_secrets`): `Err` EXACTLY IF
/// a store is needed ([`config_requires_secret_store`]) and missing. Pure; the caller looks for
/// the file.
///
/// ⛔ The start AND the reload (`proxy_reload.rs::reload_policy`) call THIS one: what the start
/// refuses the reload must not activate, or it would be the weaker way. Both give the same reason.
pub(crate) fn check_secret_store_present(
    offline_mode: bool,
    config: &crate::config::GatewayConfig,
    store_present: bool,
) -> Result<(), String> {
    if config_requires_secret_store(offline_mode, config) && !store_present {
        return Err("provider requiring credentials configured but no secrets found".to_string());
    }
    Ok(())
}

/// The cap regime of a policy (`INVARIANTS` I-41), the ONE mapping for the start
/// (`cli_boot.rs::boot_i5_policy`), the reload (`proxy_reload.rs::reload_policy`) and
/// `gateway status`: the regime of the ACTIVATED policy governs the store, however it became
/// active. `validate()` allows only `"stop"` (`Stop`) and `"rotate"` (`Rotate`), so the
/// mapping is total.
pub(crate) fn cap_regime_of(policy: &crate::policy_schema::Policy) -> crate::audit::AuditCapRegime {
    if policy.audit.cap_regime == "stop" {
        crate::audit::AuditCapRegime::Stop
    } else {
        crate::audit::AuditCapRegime::Rotate
    }
}

// -- Summary of the policy --

/// A short summary of a parsed policy, the ONE source for the command line (`policy show`,
/// `policy validate`) and the daemon (`GET /admin/policy`, `POST /admin/policy/validate`). It
/// holds numbers, booleans, the `cap_regime` checked by `validate()`, and for every destination
/// the `id` and `host`, whose characters are checked when the policy is loaded
/// (`validate_policy_id`, `is_ascii_hostname`), so no unchecked text of a policy. Pins are NUMBERS.
#[derive(serde::Serialize)]
pub(crate) struct PolicySummary {
    pub(crate) offline_mode: bool,
    pub(crate) allow_non_public_ips: bool,
    pub(crate) require_cert_fingerprints: bool,
    pub(crate) cap_regime: String,
    pub(crate) subjects: usize,
    pub(crate) roles: usize,
    pub(crate) capabilities: usize,
    pub(crate) bindings: usize,
    pub(crate) allowlist_total: usize,
    pub(crate) allowlist_unpinned: usize,
    pub(crate) targets: Vec<PolicyTarget>,
}

/// One destination of the allowlist in the summary: id, address, numbers of pins.
#[derive(serde::Serialize)]
pub(crate) struct PolicyTarget {
    pub(crate) id: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) ip_pins: usize,
    pub(crate) cert_fingerprints: usize,
}

/// Builds the summary from the parsed policy alone. Pure.
pub(crate) fn policy_summary(policy: &crate::policy_schema::Policy) -> PolicySummary {
    PolicySummary {
        offline_mode: policy.network.offline_mode,
        allow_non_public_ips: policy.network.allow_non_public_ips,
        require_cert_fingerprints: policy.network.require_cert_fingerprints,
        cap_regime: policy.audit.cap_regime.clone(),
        subjects: policy.subjects.len(),
        roles: policy.roles.len(),
        capabilities: policy.capabilities.len(),
        bindings: policy.bindings.len(),
        allowlist_total: policy.network.allowlist.len(),
        allowlist_unpinned: policy.unpinned_entries().len(),
        targets: policy
            .network
            .allowlist
            .iter()
            .map(|e| PolicyTarget {
                id: e.id.clone(),
                host: e.host.clone(),
                port: e.port,
                ip_pins: e.ip_pins.len(),
                cert_fingerprints: e.cert_fingerprints.len(),
            })
            .collect(),
    }
}

#[cfg(test)]
#[path = "cli_util_tests.rs"]
mod tests;
