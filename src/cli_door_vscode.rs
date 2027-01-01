//! The start file in the home and its path in `~/.config/Code/User/settings.json`, with which the
//! extension Claude Code in VS Code starts its program through `gateway run`:
//! `gateway vscode on|off|show`. A child module of `door`.

use super::*;

/// The key of the process wrapper in `~/.config/Code/User/settings.json`: the extension Claude Code
/// calls the path in it, followed by the path of its own program and the arguments for that.
const VSCODE_KEY: &str = "claudeCode.claudeProcessWrapper";

/// The start file in the home: its path is the process wrapper that `vscode on` sets.
pub(crate) const START_FILE: &str = "process-wrapper";

/// The message of the `vscode` commands without a usable `HOME`.
const HOME_NOT_ABSOLUTE_FOR_VSCODE: &str = "error: HOME must be an absolute path without '..' - \
                                            cannot find ~/.config/Code/User/settings.json";

/// The consequence of a refusal at `~/.config/Code/User/settings.json`. It speaks only of this
/// file, since `vscode on` may have written the start file before.
const VSCODE_SETTINGS_UNCHANGED: &str = "this file was not changed";

/// The content of the start file for the program `program` and the home `home`: the shell replaces
/// itself with `run` of this home and passes on every argument unchanged. Both paths are in it as
/// they are ([`carries_literally`]).
fn start_file_bytes(program: &str, home: &str) -> String {
    format!("#!/bin/sh\nexec {program} --home {home} run \"$@\"\n")
}

/// Whether the start file `start` is intact: a regular file of the account with one name, the mode
/// 0700 and exactly the content `bytes`.
fn start_file_intact(start: &Path, bytes: &str) -> bool {
    match read_user_file(start, crate::cli_util::process_uid()) {
        Ok(Some(found)) => {
            matches!(found.replaceable, Ok(ReadState { mode: 0o700, .. }))
                && found.bytes == bytes.as_bytes()
        }
        Ok(None) | Err(_) => false,
    }
}

/// Writes the start file `start` with the content `bytes` and the mode 0700 if it is not there
/// intact already. An entry that changed since the `lstat` is not replaced. A failure is reported,
/// and `Err` is the exit code.
fn ensure_start_file(start: &Path, bytes: &str) -> Result<(), i32> {
    if start_file_intact(start, bytes) {
        return Ok(());
    }
    let before = std::fs::symlink_metadata(start)
        .ok()
        .map(|meta| crate::persist::FileStamp::of(&meta));
    replace_file(start, bytes.as_bytes(), 0o700, before).map_err(|fault| {
        report_write_fault(
            start,
            &fault,
            "nothing was changed",
            "check it, then run 'gateway vscode on' again",
        )
    })
}

/// The value of the process wrapper: the path `start` of the start file as a JSON string.
#[expect(
    clippy::expect_used,
    reason = "serde_json writes a text without an error: it fails only for keys that are not text and in writing, which cannot fail into a String"
)]
fn vscode_value(start: &str) -> Box<serde_json::value::RawValue> {
    serde_json::value::to_raw_value(start).expect("one text serializes")
}

/// What `claudeCode.claudeProcessWrapper` is in a `settings.json`.
enum VscodeStarter {
    /// There is no such key.
    Absent,
    /// Exactly the text of the path of the start file of this home.
    Own,
    /// Any other value, without spaces and sanitized for a message.
    Other(String),
}

impl VscodeStarter {
    /// What it is in `settings`, compared with the path `start` of the start file. Another text for
    /// the same place is another value, for example one with a `/` at the end, which the kernel
    /// does not start.
    fn in_settings(settings: &Settings, start: &str) -> Self {
        match settings.get(VSCODE_KEY) {
            None => Self::Absent,
            Some(value)
                if serde_json::from_str::<String>(value.get()).is_ok_and(|text| text == start) =>
            {
                Self::Own
            }
            Some(value) => Self::Other(sanitize_cli_echo(&dense(value.get()))),
        }
    }
}

/// What `vscode on` does with a `settings.json`.
enum OnVscode {
    /// The process wrapper of this home is there already.
    Present,
    /// There is another value, without spaces and sanitized.
    Other(String),
    /// The content with the process wrapper, in the form for writing.
    Write(Vec<u8>),
}

/// The plan of `vscode on` for the content `settings` and the start file `start`: another value
/// comes first; otherwise the own one is there or is set.
fn plan_vscode_on(mut settings: Settings, start: &str) -> Result<OnVscode, Unchangeable> {
    match VscodeStarter::in_settings(&settings, start) {
        VscodeStarter::Own => Ok(OnVscode::Present),
        VscodeStarter::Other(value) => Ok(OnVscode::Other(value)),
        VscodeStarter::Absent => {
            settings.insert(VSCODE_KEY.to_string(), vscode_value(start));
            settings_bytes(&settings).map(OnVscode::Write)
        }
    }
}

/// The content `settings` without the process wrapper with the start file `start`, in the form for
/// writing; `None` if there is none.
fn plan_vscode_off(mut settings: Settings, start: &str) -> Result<Option<Vec<u8>>, Unchangeable> {
    match VscodeStarter::in_settings(&settings, start) {
        VscodeStarter::Own => {
            settings.remove(VSCODE_KEY);
            settings_bytes(&settings).map(Some)
        }
        VscodeStarter::Absent | VscodeStarter::Other(_) => Ok(None),
    }
}

/// The word of `vscode show` for `settings` and the start file `start`, which is intact or not
/// (`intact`).
fn vscode_show_word(settings: &Settings, start: &str, intact: bool) -> &'static str {
    match VscodeStarter::in_settings(settings, start) {
        VscodeStarter::Absent => "none",
        VscodeStarter::Own if intact => "vscode",
        VscodeStarter::Own | VscodeStarter::Other(_) => "other",
    }
}

/// `~/.config/Code/User` and the `settings.json` in it, for `user_home`; without a usable `HOME`
/// that is reported, and `Err` is the exit code.
fn vscode_paths(
    user_home: &crate::cli_util::UserHome,
) -> Result<(std::path::PathBuf, std::path::PathBuf), i32> {
    let Some(folder) = user_home.vscode() else {
        diag!("{HOME_NOT_ABSOLUTE_FOR_VSCODE}");
        return Err(1);
    };
    let file = settings_in(&folder);
    Ok((folder, file))
}

/// `Ok` if the start file can contain the program `program` and the home `home` as they are
/// ([`carries_literally`]); otherwise that is reported, and `Err` is the exit
/// code.
fn literal_paths(program: &str, home: &str) -> Result<(), i32> {
    let what = if !carries_literally(program) {
        "the path of the gateway program"
    } else if !carries_literally(home) {
        "this home path"
    } else {
        return Ok(());
    };
    diag!(
        "error: the start file cannot carry {what} (only A-Z a-z 0-9 / . _ -); nothing was changed"
    );
    Err(1)
}

/// `gateway vscode on`: creates the start file in the home `home` and sets its path in
/// `~/.config/Code/User/settings.json` as the process wrapper of the extension Claude Code. Before
/// that it checks that `HOME` is usable, that there is a stored setting for the open door
/// ([`stored_for_the_door`]), that the path of the program is text (`running`, read at the edge of
/// the program), that the start file can contain program and home as they are ([`literal_paths`])
/// and that `~/.config/Code/User` exists.
///
/// The start file comes before the entry, so if the entry fails, one that the operator makes by
/// hand works.
pub(crate) fn cmd_vscode_on(
    home: &Path,
    user_home: &crate::cli_util::UserHome,
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> i32 {
    let (folder, file) = match vscode_paths(user_home) {
        Ok(paths) => paths,
        Err(code) => return code,
    };
    if let Err(code) = stored_for_the_door(home) {
        return code;
    }
    let program = match program_text(running) {
        Ok(program) => program,
        Err(reason) => {
            diag!("error: {reason}; nothing was changed");
            return 1;
        }
    };
    let home_text = home.to_string_lossy();
    if let Err(code) = literal_paths(&program, &home_text) {
        return code;
    }
    if !folder_exists(&folder) {
        diag!(
            "error: {} does not exist - VS Code is not set up for this account; nothing was \
             changed",
            sanitize_path_display(&folder)
        );
        return 1;
    }
    let start = home.join(START_FILE);
    if let Err(code) = ensure_start_file(&start, &start_file_bytes(&program, &home_text)) {
        return code;
    }
    set_vscode_starter(&file, &start.to_string_lossy())
}

/// Sets in `file` the process wrapper with the start file `start` if it is not there yet; another
/// value is a refusal. Returns the exit code.
fn set_vscode_starter(file: &Path, start: &str) -> i32 {
    let fix = format!(
        "set it yourself: \"{VSCODE_KEY}\": {}",
        vscode_value(start).get()
    );
    let shown = sanitize_path_display(file);
    let found = match read_settings_for_change(file, VSCODE_SETTINGS_UNCHANGED, &fix) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let bytes = match plan_vscode_on(found.settings, start) {
        Ok(OnVscode::Write(bytes)) => bytes,
        Ok(OnVscode::Present) => {
            diag!("process wrapper already set in {shown}.");
            return 0;
        }
        Ok(OnVscode::Other(value)) => {
            diag!(
                "error: {shown} holds another process wrapper: {value} - \
                 {VSCODE_SETTINGS_UNCHANGED}"
            );
            return 1;
        }
        Err(reason) => return refuse_rc(file, reason, VSCODE_SETTINGS_UNCHANGED, &fix),
    };
    match replace_settings(file, &bytes, found.read, VSCODE_SETTINGS_UNCHANGED, &fix) {
        Ok(()) => {
            diag!("process wrapper set in {shown} (file rewritten, keys sorted).");
            0
        }
        Err(code) => code,
    }
}

/// `gateway vscode off`: removes the process wrapper of this home from
/// `~/.config/Code/User/settings.json` and then the start file ([`remove_start_file`]). Without a
/// process wrapper it does not write `settings.json` and creates nothing. If `settings.json` names
/// the path of the start file and cannot be changed, the start file stays too ([`vscode_removal`]).
pub(crate) fn cmd_vscode_off(home: &Path, user_home: &crate::cli_util::UserHome) -> i32 {
    let (_, file) = match vscode_paths(user_home) {
        Ok(paths) => paths,
        Err(code) => return code,
    };
    let start = home.join(START_FILE);
    let shown = sanitize_path_display(&file);
    let removal = vscode_removal(&file, &start.to_string_lossy(), VSCODE_SETTINGS_UNCHANGED);
    match removal {
        Ok(Some(found)) => {
            if let Err(code) = apply_starter_removal(&file, found, VSCODE_SETTINGS_UNCHANGED) {
                return code;
            }
            diag!("process wrapper removed from {shown}.");
        }
        Ok(None) => diag!("no process wrapper of this home in {shown}."),
        Err(code) => return code,
    }
    remove_start_file(&start)
}

/// Removes the start file `start`; it is no error if there is none. Reports a failure and returns
/// the exit code.
fn remove_start_file(start: &Path) -> i32 {
    match crate::persist::remove_if_present(start) {
        Ok(()) => 0,
        Err(e) => {
            diag!(
                "error: cannot remove {}: {}",
                sanitize_path_display(start),
                sanitize_cli_echo(&e.to_string())
            );
            1
        }
    }
}

/// `gateway vscode show`: the state of the process wrapper in `~/.config/Code/User/settings.json`;
/// writes nothing.
/// - `vscode`: the one of this home, with an intact start file for this program (`running`, read at
///   the edge of the program).
/// - `none`: there is no file or no key.
/// - `other`: any other state.
/// - `no ~/.config/Code/User`: the directory does not exist.
pub(crate) fn cmd_vscode_show(
    home: &Path,
    user_home: &crate::cli_util::UserHome,
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> i32 {
    let (folder, file) = match vscode_paths(user_home) {
        Ok(paths) => paths,
        Err(code) => return code,
    };
    if !folder_exists(&folder) {
        out!("process wrapper: no ~/.config/Code/User");
        return 0;
    }
    let program = match running_program(running) {
        Ok(program) => program,
        Err(reason) => {
            diag!("error: {reason}");
            return 1;
        }
    };
    let start = home.join(START_FILE);
    let bytes = start_file_bytes(&program.to_string_lossy(), &home.to_string_lossy());
    let intact = start_file_intact(&start, &bytes);
    match read_settings_to_show(&file) {
        Ok(settings) => {
            out!(
                "process wrapper: {}",
                vscode_show_word(&settings, &start.to_string_lossy(), intact)
            );
            0
        }
        Err(code) => code,
    }
}

/// Whether `file` names the path `start` of the start file as a JSON string, wherever that is; also
/// in a file that is no JSON object with different keys, for example one with a comment.
///
/// Without a file it does not. If the file cannot be read, it counts as naming the path, and the
/// read for the change then reports the reason.
fn names_start_file(file: &Path, start: &str) -> bool {
    let value = vscode_value(start);
    let text = value.get().as_bytes();
    match read_user_file(file, crate::cli_util::process_uid()) {
        Ok(None) => false,
        Ok(Some(found)) => found.bytes.windows(text.len()).any(|part| part == text),
        Err(_) => true,
    }
}

/// The content of `file` without the process wrapper with the start file `start`, ready to be
/// written against the state at the read ([`apply_starter_removal`]). `None` if `file` does not
/// name that path ([`names_start_file`]), in which case it is not read for a change, or if it has
/// no such process wrapper. [`settings_removal`] reports a refusal.
fn vscode_removal(
    file: &Path,
    start: &str,
    consequence: &str,
) -> Result<Option<StarterRemoval>, i32> {
    if !names_start_file(file, start) {
        return Ok(None);
    }
    settings_removal(file, consequence, |settings| {
        plan_vscode_off(settings, start)
    })
}

/// The content of `file` without the process wrapper of the home `home` for VS Code, ready to be
/// written against the state at the read ([`apply_starter_removal`]). If the home has no start
/// file, `file` is not read, and it is `None`; otherwise it is the one of [`vscode_removal`].
pub(crate) fn vscode_starter_removal(
    file: &Path,
    home: &Path,
    consequence: &str,
) -> Result<Option<StarterRemoval>, i32> {
    let start = home.join(START_FILE);
    if matches!(std::fs::symlink_metadata(&start), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    vscode_removal(file, &start.to_string_lossy(), consequence)
}
