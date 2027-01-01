//! Reads and replaces the files of the account (`~/.bashrc`, both `settings.json`, the start file):
//! they belong to the own account, have one name and did not change since the read; `settings.json`
//! is a JSON object. A child module of `door`.

use super::*;

/// The cap for reading and writing a file of the account: `~/.bashrc`, both `settings.json` and the
/// start file.
const USER_FILE_MAX_BYTES: u64 = 1024 * 1024;

/// Whether a line for the shell can contain `home` as it is: not empty, and only ASCII letters,
/// digits and `/ . _ -`. The shell would interpret spaces, quotes, `$` and the characters of a
/// glob.
pub(super) fn carries_literally(home: &str) -> bool {
    !home.is_empty()
        && home
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
}

/// Why the gateway does not change a file of the account.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) enum Unchangeable {
    Symlink,
    NotRegular,
    OtherOwner,
    SecondName,
    TooLarge,
    Changed,
    /// The content of `settings.json` is no JSON object.
    NotAnObject,
    /// `settings.json` has a key of the top level twice.
    KeyTwice,
    /// The result would be over the cap [`USER_FILE_MAX_BYTES`].
    ResultTooLarge,
}

impl Unchangeable {
    /// The reason in the message.
    pub(super) fn text(self) -> &'static str {
        match self {
            Unchangeable::Symlink => "it is a symbolic link",
            Unchangeable::NotRegular => "it is not a regular file",
            Unchangeable::OtherOwner => "it belongs to another account",
            Unchangeable::SecondName => "it has a second name (hard link)",
            Unchangeable::TooLarge => "it is larger than 1 MiB",
            Unchangeable::Changed => "it changed while it was read",
            Unchangeable::NotAnObject => "it is not a JSON object",
            Unchangeable::KeyTwice => "it holds a key twice",
            Unchangeable::ResultTooLarge => "the result would be larger than 1 MiB",
        }
    }
}

/// `bytes`, if they are within the cap [`USER_FILE_MAX_BYTES`], so the gateway can read again what
/// it writes; otherwise the reason.
pub(super) fn within_read_limit(bytes: Vec<u8>) -> Result<Vec<u8>, Unchangeable> {
    if bytes.len() as u64 > USER_FILE_MAX_BYTES {
        Err(Unchangeable::ResultTooLarge)
    } else {
        Ok(bytes)
    }
}

/// What `lstat` says about a file of the account.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct RcMeta {
    pub(super) symlink: bool,
    pub(super) owner: u32,
    pub(super) links: u64,
    pub(super) mode: u32,
    pub(super) stamp: crate::persist::FileStamp,
}

impl RcMeta {
    /// What `meta` says.
    pub(super) fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            symlink: meta.file_type().is_symlink(),
            owner: meta.uid(),
            links: meta.nlink(),
            mode: meta.mode() & 0o7777,
            stamp: crate::persist::FileStamp::of(meta),
        }
    }
}

/// The state at the read, which has to be the same for a replacement, with the mode that the file
/// keeps.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct ReadState {
    pub(super) stamp: crate::persist::FileStamp,
    pub(super) mode: u32,
}

/// Whether the account `uid` may replace a file that was `before` before the read and `after` after
/// it: no symlink, the own account, one name, and unchanged.
pub(super) fn replaceable(
    before: &RcMeta,
    after: Option<&RcMeta>,
    uid: u32,
) -> Result<ReadState, Unchangeable> {
    if before.symlink {
        return Err(Unchangeable::Symlink);
    }
    if before.owner != uid {
        return Err(Unchangeable::OtherOwner);
    }
    if before.links > 1 {
        return Err(Unchangeable::SecondName);
    }
    if after != Some(before) {
        return Err(Unchangeable::Changed);
    }
    Ok(ReadState {
        stamp: before.stamp,
        mode: before.mode,
    })
}

/// A file of the account as it was read.
pub(super) struct UserFile {
    pub(super) bytes: Vec<u8>,
    pub(super) replaceable: Result<ReadState, Unchangeable>,
}

/// Why a file of the account cannot be read.
pub(super) enum ReadFault {
    /// It is no regular file or larger than 1 MiB.
    Refused(Unchangeable),
    /// An I/O error, sanitized.
    Io(String),
}

/// The reason of `fault` in a message.
pub(super) fn read_fault_detail(fault: ReadFault) -> String {
    match fault {
        ReadFault::Refused(reason) => reason.text().to_string(),
        ReadFault::Io(e) => e,
    }
}

/// Reads at most 1 MiB of `rc`, through a symlink too, and judges whether the account `uid` may
/// replace it; `None` if there is no such file.
pub(super) fn read_user_file(rc: &Path, uid: u32) -> Result<Option<UserFile>, ReadFault> {
    let Some(before) = rc_meta(rc)? else {
        return Ok(None);
    };
    let bytes =
        crate::cli_util::read_file_bounded(rc, USER_FILE_MAX_BYTES).map_err(|e| match e {
            crate::cli_util::ReadError::NotRegularFile | crate::cli_util::ReadError::MagicPath => {
                ReadFault::Refused(Unchangeable::NotRegular)
            }
            crate::cli_util::ReadError::TooLarge { .. } => {
                ReadFault::Refused(Unchangeable::TooLarge)
            }
            other => ReadFault::Io(other.to_string()),
        })?;
    let after = rc_meta(rc)?;
    Ok(Some(UserFile {
        replaceable: replaceable(&before, after.as_ref(), uid),
        bytes,
    }))
}

/// `lstat` of `rc`; `None` if there is no such file.
fn rc_meta(rc: &Path) -> Result<Option<RcMeta>, ReadFault> {
    match std::fs::symlink_metadata(rc) {
        Ok(meta) => Ok(Some(RcMeta::of(&meta))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ReadFault::Io(sanitize_cli_echo(&e.to_string()))),
    }
}

/// Why writing a file of the account failed.
pub(super) enum WriteFault {
    /// It changed since the read; nothing was written.
    Changed,
    /// A step up to and including the rename failed; the file is unchanged. Sanitized.
    Io(String),
    /// The file is written, and only syncing its directory failed. Sanitized.
    Replaced(String),
}

/// Replaces `rc` with `bytes` if it is still in the state `read`. `None`: there was no file, and
/// the new one gets mode 0600.
pub(super) fn write_user_file(
    rc: &Path,
    bytes: &[u8],
    read: Option<ReadState>,
) -> Result<(), WriteFault> {
    let (mode, before) = read.map_or((0o600, None), |state| (state.mode, Some(state.stamp)));
    replace_file(rc, bytes, mode, before)
}

/// Replaces `path` with `bytes` and the mode `mode` if it is still in the state `before`; `None`:
/// there was no file (`persist.rs::replace_unchanged`).
pub(super) fn replace_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    before: Option<crate::persist::FileStamp>,
) -> Result<(), WriteFault> {
    crate::persist::replace_unchanged(path, bytes, mode, before).map_err(|e| match e {
        crate::persist::ReplaceError::Changed => WriteFault::Changed,
        crate::persist::ReplaceError::Write(crate::persist::WriteError::Unchanged(e)) => {
            WriteFault::Io(sanitize_cli_echo(&e.to_string()))
        }
        crate::persist::ReplaceError::Write(crate::persist::WriteError::Replaced(e)) => {
            WriteFault::Replaced(sanitize_cli_echo(&e.to_string()))
        }
    })
}

/// Reports that the gateway cannot `verb` (`read` or `change`) the file `rc`, with `detail`, the
/// consequence `consequence` and the hint `fix`; returns the exit code 1.
fn cannot(verb: &str, rc: &Path, detail: &str, consequence: &str, fix: &str) -> i32 {
    diag!(
        "error: cannot {verb} {}: {detail} - {consequence}",
        sanitize_path_display(rc)
    );
    diag!("hint:  {fix}");
    1
}

/// Reports that `rc` is not changed because of `reason`, with the consequence `consequence` and the
/// hint `fix` ([`cannot`]); returns the exit code 1.
pub(super) fn refuse_rc(rc: &Path, reason: Unchangeable, consequence: &str, fix: &str) -> i32 {
    cannot("change", rc, reason.text(), consequence, fix)
}

/// Reports `fault` from reading `rc` before a change, with the consequence `consequence` and the
/// hint `fix`; returns the exit code 1.
pub(super) fn report_read_fault(rc: &Path, fault: &ReadFault, consequence: &str, fix: &str) -> i32 {
    match fault {
        ReadFault::Refused(reason) => refuse_rc(rc, *reason, consequence, fix),
        ReadFault::Io(e) => cannot("read", rc, e, consequence, fix),
    }
}

/// Reports `fault` from writing `rc`, with the consequence `consequence` and the hint `fix`;
/// without the two if `rc` is written and only its directory is not synced. Returns the exit
/// code 1.
pub(super) fn report_write_fault(
    rc: &Path,
    fault: &WriteFault,
    consequence: &str,
    fix: &str,
) -> i32 {
    match fault {
        WriteFault::Changed => refuse_rc(rc, Unchangeable::Changed, consequence, fix),
        WriteFault::Io(e) => cannot("change", rc, e, consequence, fix),
        WriteFault::Replaced(e) => {
            diag!(
                "error: {} was written, but syncing its directory failed: {e}",
                sanitize_path_display(rc)
            );
            1
        }
    }
}

/// The hint if the process wrapper of this home cannot be removed.
const WRAPPER_OFF_FIX: &str = "remove the process wrapper of this home yourself";

/// The top level of a `settings.json` by its keys, each value raw as it was read.
pub(super) type Settings = std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>;

/// `settings.json` in the directory `folder` (`~/.claude` or `~/.config/Code/User`).
pub(crate) fn settings_in(folder: &Path) -> std::path::PathBuf {
    folder.join("settings.json")
}

/// The entries of the top level in the order of the file. They are read this way to notice a key
/// that is there twice; a map would silently keep only one of them.
struct TopLevel(Vec<(String, Box<serde_json::value::RawValue>)>);

impl<'de> serde::Deserialize<'de> for TopLevel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(TopLevelVisitor)
    }
}

/// Reads a JSON object into [`TopLevel`]; any other value is an error.
struct TopLevelVisitor;

impl<'de> serde::de::Visitor<'de> for TopLevelVisitor {
    type Value = TopLevel;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<TopLevel, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        Ok(TopLevel(entries))
    }
}

/// The top level of `bytes`; the reason if the content is no JSON object or has a key
/// twice.
fn parse_settings(bytes: &[u8]) -> Result<Settings, Unchangeable> {
    let TopLevel(entries) = serde_json::from_slice(bytes).map_err(|_| Unchangeable::NotAnObject)?;
    let mut settings = Settings::new();
    for (key, value) in entries {
        if settings.insert(key, value).is_some() {
            return Err(Unchangeable::KeyTwice);
        }
    }
    Ok(settings)
}

/// `settings` in the form for writing: the top level indented by two spaces, the keys sorted by
/// their bytes, each value as it was read, and a line end at the end; the reason if this is over
/// the cap.
#[expect(
    clippy::expect_used,
    reason = "serde_json writes text keys and raw values that are JSON already into a Vec without an error: it fails only for keys that are not text and in writing"
)]
pub(super) fn settings_bytes(settings: &Settings) -> Result<Vec<u8>, Unchangeable> {
    let mut bytes = serde_json::to_vec_pretty(settings).expect("settings serialize");
    bytes.push(b'\n');
    within_read_limit(bytes)
}

/// `json` without the whitespace between the tokens (RFC 8259 §2: space, tab, line feed, carriage
/// return); every string stays as it is.
pub(super) fn dense(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let (mut in_text, mut escaped) = (false, false);
    for c in json.chars() {
        if in_text || !matches!(c, ' ' | '\t' | '\n' | '\r') {
            out.push(c);
        }
        if escaped {
            escaped = false;
        } else if in_text && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_text = !in_text;
        }
    }
    out
}

/// Whether the directory `folder` exists, also through a symlink. If that cannot be found out, it
/// counts as existing, and reading the file in it decides.
pub(super) fn folder_exists(folder: &Path) -> bool {
    !matches!(std::fs::metadata(folder), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// The path of the program of the gateway, read at the edge of the program (`running`); otherwise
/// the reason.
pub(super) fn running_program(
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> Result<std::path::PathBuf, String> {
    running().map_err(|e| {
        format!(
            "cannot determine the path of the gateway program: {}",
            sanitize_cli_echo(&e.to_string())
        )
    })
}

/// [`running_program`] as text for JSON; the reason also if the path is not
/// UTF-8.
pub(super) fn program_text(
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> Result<String, String> {
    running_program(running)?
        .into_os_string()
        .into_string()
        .map_err(|_| {
            "the path of the gateway program is not UTF-8 - JSON cannot carry it".to_string()
        })
}

/// `settings.json` as it was read, for a change.
pub(super) struct SettingsFile {
    /// The top level; empty if there is no file.
    pub(super) settings: Settings,
    /// The state at the read, which a replacement needs; `None`: there was no file.
    pub(super) read: Option<Result<ReadState, Unchangeable>>,
}

/// Reads `file` for a change. If it cannot be read or its content is no JSON object with different
/// keys, that is reported with the consequence `consequence` and the hint `fix`, and `Err` is the
/// exit code.
pub(super) fn read_settings_for_change(
    file: &Path,
    consequence: &str,
    fix: &str,
) -> Result<SettingsFile, i32> {
    let found = read_user_file(file, crate::cli_util::process_uid())
        .map_err(|fault| report_read_fault(file, &fault, consequence, fix))?;
    let Some(found) = found else {
        return Ok(SettingsFile {
            settings: Settings::new(),
            read: None,
        });
    };
    let settings =
        parse_settings(&found.bytes).map_err(|reason| refuse_rc(file, reason, consequence, fix))?;
    Ok(SettingsFile {
        settings,
        read: Some(found.replaceable),
    })
}

/// Replaces `file` with `bytes` if the state at the read `read` allows it; otherwise that is
/// reported with the consequence `consequence` and the hint `fix`, and `Err` is the exit code.
pub(super) fn replace_settings(
    file: &Path,
    bytes: &[u8],
    read: Option<Result<ReadState, Unchangeable>>,
    consequence: &str,
    fix: &str,
) -> Result<(), i32> {
    let read = read
        .transpose()
        .map_err(|reason| refuse_rc(file, reason, consequence, fix))?;
    write_user_file(file, bytes, read)
        .map_err(|fault| report_write_fault(file, &fault, consequence, fix))
}

/// The content of a `settings.json` without the process wrapper of a home, ready to be written,
/// with the checked state at the read.
pub(crate) struct StarterRemoval {
    bytes: Vec<u8>,
    read: ReadState,
}

/// The content of `file` after the plan `plan`, ready to be written against the state at the read
/// ([`apply_starter_removal`]); `None` if there is no file or nothing to change.
///
/// A refusal is reported with the consequence `consequence`, also for a file that cannot be
/// replaced safely, and `Err` is the exit code.
pub(super) fn settings_removal(
    file: &Path,
    consequence: &str,
    plan: impl FnOnce(Settings) -> Result<Option<Vec<u8>>, Unchangeable>,
) -> Result<Option<StarterRemoval>, i32> {
    let SettingsFile {
        settings,
        read: Some(read),
    } = read_settings_for_change(file, consequence, WRAPPER_OFF_FIX)?
    else {
        return Ok(None);
    };
    let refuse = |reason| refuse_rc(file, reason, consequence, WRAPPER_OFF_FIX);
    let Some(bytes) = plan(settings).map_err(refuse)? else {
        return Ok(None);
    };
    Ok(Some(StarterRemoval {
        bytes,
        read: read.map_err(refuse)?,
    }))
}

/// Writes `file` without the process wrapper, as in `found`, if it is still in the state of the
/// read; otherwise that is reported with the consequence `consequence`, and `Err` is the exit code.
pub(crate) fn apply_starter_removal(
    file: &Path,
    found: StarterRemoval,
    consequence: &str,
) -> Result<(), i32> {
    write_user_file(file, &found.bytes, Some(found.read))
        .map_err(|fault| report_write_fault(file, &fault, consequence, WRAPPER_OFF_FIX))
}

/// Reads `file` to show it; without a file the top level is empty. If it cannot be read or its
/// content is no JSON object with different keys, that is reported, and `Err` is the exit code.
pub(super) fn read_settings_to_show(file: &Path) -> Result<Settings, i32> {
    let shown = sanitize_path_display(file);
    let found = read_user_file(file, crate::cli_util::process_uid()).map_err(|fault| {
        diag!("error: cannot read {shown}: {}", read_fault_detail(fault));
        1
    })?;
    let Some(found) = found else {
        return Ok(Settings::new());
    };
    parse_settings(&found.bytes).map_err(|reason| {
        diag!("error: cannot read {shown}: {}", reason.text());
        1
    })
}
