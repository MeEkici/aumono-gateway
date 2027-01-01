//! The process wrapper in `~/.claude/settings.json`, with which Claude Code starts its background
//! parts through `gateway run`: `gateway wrapper on|off|show`. A child module of `door`.

use super::*;

/// The key of the process wrapper in `~/.claude/settings.json`: Claude Code puts its value in front
/// of the call of each background part.
const WRAPPER_KEY: &str = "processWrapper";

/// The message of the `wrapper` commands without a usable `HOME`.
const HOME_NOT_ABSOLUTE_FOR_SETTINGS: &str =
    "error: HOME must be an absolute path without '..' - cannot find ~/.claude/settings.json";

/// The process wrapper of the program `program` with the home `home`: a JSON string whose content
/// is the list `["<program>","--home","<home>","run"]` without spaces.
///
/// Claude Code reads `processWrapper` only as a string, and a string that starts with `[` as a JSON
/// list. So paths with spaces and with characters of the shell work too.
#[expect(
    clippy::expect_used,
    reason = "serde_json writes four texts and one text without an error: it fails only for keys that are not text and in writing, which cannot fail into a String"
)]
fn starter_value(program: &str, home: &str) -> Box<serde_json::value::RawValue> {
    let list =
        serde_json::to_string(&[program, "--home", home, "run"]).expect("four texts serialize");
    serde_json::value::to_raw_value(&list).expect("one text serializes")
}

/// A process wrapper of the gateway as the value of `processWrapper`: a JSON string with the list
/// `[<program>, "--home", <home>, "run"]`, in which program and home are paths by the rule for a
/// home (`cli_util.rs::AbsolutePath::new`).
struct Starter {
    program: String,
    home: String,
}

impl Starter {
    /// The process wrapper in `value`; any other value is none, also the list itself, which Claude
    /// Code does not read.
    fn of(value: &serde_json::value::RawValue) -> Option<Self> {
        let text: String = serde_json::from_str(value.get()).ok()?;
        let words: Vec<String> = serde_json::from_str(&text).ok()?;
        let [program, flag, home, run]: [String; 4] = words.try_into().ok()?;
        (flag == "--home" && run == "run" && is_absolute_text(&program) && is_absolute_text(&home))
            .then_some(Self { program, home })
    }
}

/// Whether `text` is a path by the rule for a home: not empty, absolute and without `..`.
fn is_absolute_text(text: &str) -> bool {
    crate::cli_util::AbsolutePath::new(Path::new(text), "path").is_ok()
}

/// What `processWrapper` is in a `settings.json`.
enum Wrapper {
    /// There is no such key.
    Absent,
    /// A process wrapper of the gateway.
    Gateway(Starter),
    /// Any other value, without spaces and sanitized for a message.
    Other(String),
}

impl Wrapper {
    /// What it is in `settings`.
    fn in_settings(settings: &Settings) -> Self {
        match settings.get(WRAPPER_KEY) {
            None => Wrapper::Absent,
            Some(value) => Starter::of(value).map_or_else(
                || Wrapper::Other(sanitize_cli_echo(&dense(value.get()))),
                Wrapper::Gateway,
            ),
        }
    }
}

/// What `wrapper on` does with a `settings.json`.
enum OnWrapper {
    /// The process wrapper of this home with this program is there already.
    Present,
    /// There is one of another home, sanitized.
    OtherHome(String),
    /// There is another value, without spaces and sanitized.
    Other(String),
    /// The content with the process wrapper, in the form for writing.
    Write(Vec<u8>),
}

/// The plan of `wrapper on` for the content `settings`, the program `program` and the home `home`.
/// A process wrapper of another home and another value come first; otherwise the own one is there
/// or is set. One of this home with another program is replaced.
fn plan_wrapper_on(
    mut settings: Settings,
    program: &str,
    home: &str,
) -> Result<OnWrapper, Unchangeable> {
    match Wrapper::in_settings(&settings) {
        Wrapper::Gateway(found) if found.home != home => {
            return Ok(OnWrapper::OtherHome(sanitize_cli_echo(&found.home)));
        }
        Wrapper::Gateway(found) if found.program == program => return Ok(OnWrapper::Present),
        Wrapper::Other(value) => return Ok(OnWrapper::Other(value)),
        Wrapper::Absent | Wrapper::Gateway(_) => {}
    }
    settings.insert(WRAPPER_KEY.to_string(), starter_value(program, home));
    settings_bytes(&settings).map(OnWrapper::Write)
}

/// The content `settings` without the process wrapper of the home `home`, whatever its program is,
/// in the form for writing; `None` if there is none.
fn plan_wrapper_off(mut settings: Settings, home: &Path) -> Result<Option<Vec<u8>>, Unchangeable> {
    match Wrapper::in_settings(&settings) {
        Wrapper::Gateway(found) if Path::new(&found.home) == home => {
            settings.remove(WRAPPER_KEY);
            settings_bytes(&settings).map(Some)
        }
        Wrapper::Absent | Wrapper::Gateway(_) | Wrapper::Other(_) => Ok(None),
    }
}

/// The word of `wrapper show` for `settings`, the program `program` and the home `home`.
fn show_word(settings: &Settings, program: &Path, home: &Path) -> &'static str {
    match Wrapper::in_settings(settings) {
        Wrapper::Absent => "none",
        Wrapper::Gateway(found)
            if Path::new(&found.home) == home && Path::new(&found.program) == program =>
        {
            "claude"
        }
        Wrapper::Gateway(_) | Wrapper::Other(_) => "other",
    }
}

/// `~/.claude` and the `settings.json` in it, for `user_home`; without a usable `HOME` that is
/// reported, and `Err` is the exit code.
fn claude_paths(
    user_home: &crate::cli_util::UserHome,
) -> Result<(std::path::PathBuf, std::path::PathBuf), i32> {
    let Some(claude) = user_home.claude() else {
        diag!("{HOME_NOT_ABSOLUTE_FOR_SETTINGS}");
        return Err(1);
    };
    let file = settings_in(&claude);
    Ok((claude, file))
}

/// `gateway wrapper on claude`: sets in `~/.claude/settings.json` the process wrapper with which
/// Claude Code starts its background parts through the gateway with the home `home`. Before that it
/// checks that `HOME` is usable, that there is a stored setting for the open door
/// ([`stored_for_the_door`]), that the path of the program is text (`running`, read at the edge of
/// the program) and that `~/.claude` exists.
///
/// The home is always text: arguments and environment are UTF-8 (`boot.rs::run_process`,
/// `cli_util.rs::resolve_home_with`).
pub(crate) fn cmd_wrapper_on(
    home: &Path,
    user_home: &crate::cli_util::UserHome,
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> i32 {
    let (claude, file) = match claude_paths(user_home) {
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
    if !folder_exists(&claude) {
        diag!(
            "error: {} does not exist - Claude Code is not set up for this account; nothing was \
             changed",
            sanitize_path_display(&claude)
        );
        return 1;
    }
    set_starter(&file, &program, &home.to_string_lossy())
}

/// Sets in `file` the process wrapper of the program `program` with the home `home` if it is not
/// there yet; one of another home and another value are a refusal. Returns the exit code.
fn set_starter(file: &Path, program: &str, home: &str) -> i32 {
    let fix = format!(
        "set it yourself: \"{WRAPPER_KEY}\": {}",
        starter_value(program, home).get()
    );
    let shown = sanitize_path_display(file);
    let found = match read_settings_for_change(file, "nothing was changed", &fix) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let bytes = match plan_wrapper_on(found.settings, program, home) {
        Ok(OnWrapper::Write(bytes)) => bytes,
        Ok(OnWrapper::Present) => {
            diag!("process wrapper already set in {shown}.");
            return 0;
        }
        Ok(OnWrapper::OtherHome(other)) => {
            diag!(
                "error: {shown} holds the process wrapper of {other} - 'gateway --home {other} \
                 wrapper off' removes it"
            );
            return 1;
        }
        Ok(OnWrapper::Other(value)) => {
            diag!("error: {shown} holds another process wrapper: {value} - nothing was changed");
            return 1;
        }
        Err(reason) => return refuse_rc(file, reason, "nothing was changed", &fix),
    };
    match replace_settings(file, &bytes, found.read, "nothing was changed", &fix) {
        Ok(()) => {
            diag!("process wrapper set in {shown} (file rewritten, keys sorted).");
            0
        }
        Err(code) => code,
    }
}

/// `gateway wrapper off`: removes the process wrapper of the home `home` from
/// `~/.claude/settings.json`, whatever its program is; without one it writes and creates nothing.
pub(crate) fn cmd_wrapper_off(home: &Path, user_home: &crate::cli_util::UserHome) -> i32 {
    let (_, file) = match claude_paths(user_home) {
        Ok(paths) => paths,
        Err(code) => return code,
    };
    let shown = sanitize_path_display(&file);
    match remove_starter(&file, home, "nothing was changed") {
        Ok(true) => diag!("process wrapper removed from {shown}."),
        Ok(false) => diag!("no process wrapper of this home in {shown}."),
        Err(code) => return code,
    }
    0
}

/// The content of `file` without the process wrapper of the home `home`, ready to be written
/// against the state at the read ([`apply_starter_removal`]); `None` if there is no file or no such
/// process wrapper. [`settings_removal`] reports a refusal.
pub(crate) fn starter_removal(
    file: &Path,
    home: &Path,
    consequence: &str,
) -> Result<Option<StarterRemoval>, i32> {
    settings_removal(file, consequence, |settings| {
        plan_wrapper_off(settings, home)
    })
}

/// Whether `file` has a process wrapper of the home `home`; if it cannot be removed, that is
/// reported with the consequence `consequence`, and `Err` is the exit code.
pub(crate) fn has_removable_starter(
    file: &Path,
    home: &Path,
    consequence: &str,
) -> Result<bool, i32> {
    starter_removal(file, home, consequence).map(|found| found.is_some())
}

/// Removes the process wrapper of the home `home` from `file`; `false` if there is none. A refusal
/// is reported with the consequence `consequence`, and `Err` is the exit code.
fn remove_starter(file: &Path, home: &Path, consequence: &str) -> Result<bool, i32> {
    let Some(found) = starter_removal(file, home, consequence)? else {
        return Ok(false);
    };
    apply_starter_removal(file, found, consequence)?;
    Ok(true)
}

/// `gateway wrapper show`: the state of the process wrapper in `~/.claude/settings.json`; writes
/// nothing.
/// - `claude`: the one of this home with this program (`running`, read at the edge of the program).
/// - `none`: there is no file or no key.
/// - `other`: any other value.
/// - `no ~/.claude`: the directory does not exist.
pub(crate) fn cmd_wrapper_show(
    home: &Path,
    user_home: &crate::cli_util::UserHome,
    running: fn() -> std::io::Result<std::path::PathBuf>,
) -> i32 {
    let (claude, file) = match claude_paths(user_home) {
        Ok(paths) => paths,
        Err(code) => return code,
    };
    if !folder_exists(&claude) {
        out!("process wrapper: no ~/.claude");
        return 0;
    }
    let program = match running_program(running) {
        Ok(program) => program,
        Err(reason) => {
            diag!("error: {reason}");
            return 1;
        }
    };
    match read_settings_to_show(&file) {
        Ok(settings) => {
            out!("process wrapper: {}", show_word(&settings, &program, home));
            0
        }
        Err(code) => code,
    }
}
