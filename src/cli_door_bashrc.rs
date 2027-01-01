//! The line in `~/.bashrc` that starts an AI program through `gateway run`:
//! `gateway bashrc on|off|show`. A child module of `door`.

use super::*;

/// The mark at the end of a line of the gateway in `~/.bashrc`.
const BASHRC_MARK: &str = "  # aumono-gateway";

/// The message of the `bashrc` commands without a usable `HOME`.
const HOME_NOT_ABSOLUTE: &str =
    "error: HOME must be an absolute path without '..' - cannot find ~/.bashrc";

/// An AI program that a line in `~/.bashrc` may start through the gateway; only programs that were
/// tested with it are in the list.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum AiProgram {
    ClaudeCode,
}

impl AiProgram {
    /// The list.
    const ALL: [AiProgram; 1] = [AiProgram::ClaudeCode];

    /// The program that the command `command` starts; otherwise `None`.
    pub(crate) fn from_command(command: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|program| program.command() == command)
    }

    /// The command that starts the program.
    fn command(self) -> &'static str {
        match self {
            AiProgram::ClaudeCode => "claude",
        }
    }
}

/// The line, without its line end, that starts `program` through the gateway with the home
/// `home`.
fn bashrc_line(home: &str, program: AiProgram) -> String {
    let command = program.command();
    format!("alias {command}='gateway --home {home} run {command}'{BASHRC_MARK}")
}

/// Program and home, if `line` (without its line end) is exactly a line of the gateway: the form of
/// [`bashrc_line`] with an absolute home that a line can contain as it is ([`carries_literally`]).
/// The mark alone does not make it a line of the gateway.
pub(super) fn gateway_line(line: &[u8]) -> Option<(AiProgram, &str)> {
    let line = std::str::from_utf8(line).ok()?;
    AiProgram::ALL.into_iter().find_map(|program| {
        let command = program.command();
        let home = line
            .strip_prefix(&format!("alias {command}='gateway --home "))?
            .strip_suffix(&format!(" run {command}'{BASHRC_MARK}"))?;
        (home.starts_with('/') && carries_literally(home)).then_some((program, home))
    })
}

/// The program and the home of each line of the gateway in `bytes`.
fn gateway_lines(bytes: &[u8]) -> impl Iterator<Item = (AiProgram, &str)> {
    bytes.split(|byte| *byte == b'\n').filter_map(gateway_line)
}

/// What `bashrc on` does with a content.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum OnPlan {
    /// The line of this home is there already.
    Present,
    /// A line for the program names this other home.
    OtherHome(String),
    /// The content with the line appended.
    Append(Vec<u8>),
}

/// The plan of `bashrc on` for `program` with the home `home` and the content `bytes`: a line of
/// another home comes first; otherwise the line is there or is appended, after a line end if the
/// last line has none.
pub(super) fn plan_on(bytes: &[u8], home: &str, program: AiProgram) -> OnPlan {
    let homes: Vec<&str> = gateway_lines(bytes)
        .filter(|(found, _)| *found == program)
        .map(|(_, found_home)| found_home)
        .collect();
    if let Some(other) = homes.iter().find(|found_home| **found_home != home) {
        return OnPlan::OtherHome((*other).to_string());
    }
    if !homes.is_empty() {
        return OnPlan::Present;
    }
    let mut appended = bytes.to_vec();
    if !appended.is_empty() && !appended.ends_with(b"\n") {
        appended.push(b'\n');
    }
    appended.extend_from_slice(bashrc_line(home, program).as_bytes());
    appended.push(b'\n');
    OnPlan::Append(appended)
}

/// The content `bytes` without the lines of the home `home`, and the programs of the removed lines
/// in their order; every other byte stays.
pub(super) fn without_lines_of(bytes: &[u8], home: &str) -> (Vec<u8>, Vec<AiProgram>) {
    let mut kept = Vec::with_capacity(bytes.len());
    let mut removed = Vec::new();
    for segment in bytes.split_inclusive(|byte| *byte == b'\n') {
        let line = segment.strip_suffix(b"\n").unwrap_or(segment);
        match gateway_line(line) {
            Some((program, found_home)) if found_home == home => removed.push(program),
            _ => kept.extend_from_slice(segment),
        }
    }
    (kept, removed)
}

/// The programs of the list with a line of the home `home` in `bytes`, as text for `bashrc show`:
/// separated by commas, `none` without such a line.
pub(super) fn lines_text(bytes: &[u8], home: &str) -> String {
    let found: Vec<AiProgram> = gateway_lines(bytes)
        .filter(|(_, found_home)| *found_home == home)
        .map(|(program, _)| program)
        .collect();
    let names: Vec<&str> = AiProgram::ALL
        .into_iter()
        .filter(|program| found.contains(program))
        .map(AiProgram::command)
        .collect();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

/// `gateway bashrc on <program>`: appends to `~/.bashrc` the line that starts `program` through the
/// gateway with the home `home`. Before that it checks that the line can contain this home as it
/// is, that `HOME` is usable and that there is a stored setting for the open door
/// ([`stored_for_the_door`]).
pub(crate) fn cmd_bashrc_on(
    home: &Path,
    user_home: &crate::cli_util::UserHome,
    program: AiProgram,
) -> i32 {
    let home_text = home.to_string_lossy();
    if !carries_literally(&home_text) {
        diag!(
            "error: a line in ~/.bashrc cannot carry this home path (only A-Z a-z 0-9 / . _ -) \
             - 'gateway run {}' starts the program",
            program.command()
        );
        return 1;
    }
    let Some(rc) = user_home.bashrc() else {
        diag!("{HOME_NOT_ABSOLUTE}");
        return 1;
    };
    match stored_for_the_door(home) {
        Ok(_) => add_line(&rc, &home_text, program),
        Err(code) => code,
    }
}

/// Appends the line for `program` with the home `home` to `rc` if it is not there yet; a line of
/// another home for the program is a refusal. Returns the exit code.
fn add_line(rc: &Path, home: &str, program: AiProgram) -> i32 {
    let fix = format!("add the line yourself: {}", bashrc_line(home, program));
    let shown = sanitize_path_display(rc);
    let found = match read_user_file(rc, crate::cli_util::process_uid()) {
        Ok(found) => found,
        Err(fault) => return report_read_fault(rc, &fault, "nothing was changed", &fix),
    };
    let bytes = found
        .as_ref()
        .map_or(&[][..], |found| found.bytes.as_slice());
    let appended = match plan_on(bytes, home, program) {
        OnPlan::Present => {
            diag!("line for {} already in {shown}.", program.command());
            return 0;
        }
        OnPlan::OtherHome(other) => {
            diag!(
                "error: {shown} holds the line for {} of {other} - 'gateway --home {other} \
                 bashrc off' removes it",
                program.command()
            );
            return 1;
        }
        OnPlan::Append(appended) => appended,
    };
    let appended = match within_read_limit(appended) {
        Ok(appended) => appended,
        Err(reason) => return refuse_rc(rc, reason, "nothing was changed", &fix),
    };
    let read = match found.map(|found| found.replaceable).transpose() {
        Ok(read) => read,
        Err(reason) => return refuse_rc(rc, reason, "nothing was changed", &fix),
    };
    match write_user_file(rc, &appended, read) {
        Ok(()) => {
            diag!("line for {} added to {shown}.", program.command());
            0
        }
        Err(fault) => report_write_fault(rc, &fault, "nothing was changed", &fix),
    }
}

/// `gateway bashrc off`: removes every line of the home `home` from `~/.bashrc`, each with a
/// message; without such a line it writes nothing.
pub(crate) fn cmd_bashrc_off(home: &Path, user_home: &crate::cli_util::UserHome) -> i32 {
    let Some(rc) = user_home.bashrc() else {
        diag!("{HOME_NOT_ABSOLUTE}");
        return 1;
    };
    let removed = match remove_lines(&rc, home, "nothing was changed") {
        Ok(removed) => removed,
        Err(code) => return code,
    };
    let shown = sanitize_path_display(&rc);
    if removed.is_empty() {
        diag!("no line of this home in {shown}.");
    }
    for program in removed {
        diag!("line for {} removed from {shown}.", program.command());
    }
    0
}

/// `gateway bashrc show`: the programs with a line of the home `home` in `~/.bashrc`, otherwise
/// `none`; writes nothing.
pub(crate) fn cmd_bashrc_show(home: &Path, user_home: &crate::cli_util::UserHome) -> i32 {
    let Some(rc) = user_home.bashrc() else {
        diag!("{HOME_NOT_ABSOLUTE}");
        return 1;
    };
    let bytes = match read_user_file(&rc, crate::cli_util::process_uid()) {
        Ok(found) => found.map(|found| found.bytes).unwrap_or_default(),
        Err(fault) => {
            diag!(
                "error: cannot read {}: {}",
                sanitize_path_display(&rc),
                read_fault_detail(fault)
            );
            return 1;
        }
    };
    let text = lines_text(&bytes, &home.to_string_lossy());
    out!("bashrc lines: {text}");
    0
}

/// The lines of a home in `~/.bashrc`, ready to be removed.
pub(crate) struct Removal {
    /// The content without them.
    kept: Vec<u8>,
    /// Their programs in their order.
    removed: Vec<AiProgram>,
    /// The state at the read.
    read: ReadState,
    /// The hint how to remove them by hand.
    fix: String,
}

/// `rc` without the lines of the home `home`, ready to be written against the state at the read
/// ([`apply_lines_removal`]); `None` without such a line.
///
/// A refusal is reported with the consequence `consequence`, also for a file that cannot be
/// replaced safely, and `Err` is the exit code.
pub(crate) fn lines_removal(
    rc: &Path,
    home: &Path,
    consequence: &str,
) -> Result<Option<Removal>, i32> {
    let home = home.to_string_lossy();
    let found = match read_user_file(rc, crate::cli_util::process_uid()) {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(None),
        Err(fault) => {
            return Err(report_read_fault(
                rc,
                &fault,
                consequence,
                "remove the lines of this home yourself",
            ));
        }
    };
    let (kept, removed) = without_lines_of(&found.bytes, &home);
    let Some(first) = removed.first().copied() else {
        return Ok(None);
    };
    let fix = format!("remove the line yourself: {}", bashrc_line(&home, first));
    match found.replaceable {
        Ok(read) => Ok(Some(Removal {
            kept,
            removed,
            read,
            fix,
        })),
        Err(reason) => Err(refuse_rc(rc, reason, consequence, &fix)),
    }
}

/// Whether `rc` has lines of the home `home`; if they cannot be removed, that is reported with the
/// consequence `consequence`, and `Err` is the exit code.
pub(crate) fn has_removable_lines(rc: &Path, home: &Path, consequence: &str) -> Result<bool, i32> {
    lines_removal(rc, home, consequence).map(|found| found.is_some())
}

/// Writes `rc` without the lines of `found` if it is still in the state of the read, and returns
/// their programs in their order; otherwise that is reported with the consequence `consequence`,
/// and `Err` is the exit code.
pub(crate) fn apply_lines_removal(
    rc: &Path,
    found: Removal,
    consequence: &str,
) -> Result<Vec<AiProgram>, i32> {
    write_user_file(rc, &found.kept, Some(found.read))
        .map_err(|fault| report_write_fault(rc, &fault, consequence, &found.fix))?;
    Ok(found.removed)
}

/// Removes the lines of the home `home` from `rc` and returns their programs in their order; a
/// refusal is reported with the consequence `consequence`, and `Err` is the exit code.
fn remove_lines(rc: &Path, home: &Path, consequence: &str) -> Result<Vec<AiProgram>, i32> {
    match lines_removal(rc, home, consequence)? {
        Some(found) => apply_lines_removal(rc, found, consequence),
        None => Ok(Vec::new()),
    }
}
