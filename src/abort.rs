// The reason of an abort. A panic reports it on stderr at once: its kind and its place, never its
// text, which can carry data. The daemon also keeps it in the note `gateway.abort` in its home,
// bound to the `GATEWAY_STARTED` of its run.
//
// Every start that finds this run unfinished in the chain names and records the reason
// (`cli_boot_chain.rs::detect_crash_at_boot`); the next run replaces the note ([`arm`]), and
// `gateway status` shows one that is there.
//
// The hook does not see SIGKILL, a lack of memory (std aborts there without the hook), a stack
// overflow or a power cut. They leave no note: the next start sees the abort in the chain and names
// no reason.
//
// If a report hangs, a watchdog ends the process after [`REPORT_DEADLINE`]. If the watchdog does
// not start, the panic ends the process without a report.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use crate::report::diag;

/// The note of the daemon in its home.
pub(crate) const NOTE_FILE: &str = "gateway.abort";

/// The largest note that is read: the longest place and the fixed fields fit in.
const MAX_NOTE_BYTES: u64 = 512;

/// The longest place; of a longer one the end stays (file, line and column).
const MAX_PLACE_CHARS: usize = 256;

/// The time after which the watchdog of a panic ends the process: so long its report may wait for a
/// reader of stderr that stalls.
const REPORT_DEADLINE: Duration = Duration::from_secs(2);

/// Where the note of the running daemon goes, and the run it is bound to: the seq of its
/// `GATEWAY_STARTED`.
struct NoteTarget {
    path: PathBuf,
    run: u64,
}

/// Set by [`arm`] alone; without it the hook writes no note. It is global because the hook holds
/// for the whole process and gets no context; the core ([`report_panic`]) gets the target handed
/// in.
static NOTE_TARGET: OnceLock<NoteTarget> = OnceLock::new();

/// Only the first panic of the process reports; a later one waits for the deadline ([`install`]).
/// Global for the same reason as [`NOTE_TARGET`].
static REPORTED: AtomicBool = AtomicBool::new(false);

/// Sets the hook of the process.
/// - The first panic reports its reason under a watchdog, or nothing without one ([`report_panic`],
///   [`end_at_the_deadline`]), and ends the process. That also holds in a build with
///   `panic = "unwind"`, where it would otherwise end only its thread.
/// - A later one reports nothing. It waits for the deadline, so it does not cut off the report of
///   the first, and then ends the process.
///
/// Only `boot.rs::run_process` sets it; the cells of the library run without it.
pub(crate) fn install() {
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(
            || String::from("?"),
            |at| place_of(at.file(), at.line(), at.column()),
        );
        let first = report_panic(
            &place,
            &REPORTED,
            end_at_the_deadline,
            NOTE_TARGET.get(),
            &crate::audit::now_rfc3339(),
        );
        if !first {
            std::thread::sleep(REPORT_DEADLINE);
        }
        std::process::abort();
    }));
}

/// Starts the watchdog of the first panic: a thread that ends the process after
/// [`REPORT_DEADLINE`], even if the report hangs. `false` when it does not start (a limit of
/// threads or memory).
fn end_at_the_deadline() -> bool {
    std::thread::Builder::new()
        .spawn(|| {
            std::thread::sleep(REPORT_DEADLINE);
            std::process::abort();
        })
        .is_ok()
}

/// Asks for the note of the running daemon: it removes the note of an earlier run in `dir`, and
/// from then on the hook writes that of a panic there ([`report_panic`]), bound to `run`, the seq
/// of the `GATEWAY_STARTED` of this run.
///
/// If the earlier note cannot be removed, nothing is asked for. The first call in the process
/// counts.
pub(crate) fn arm(dir: &Path, run: u64) -> std::io::Result<()> {
    remove_note(dir)?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the daemon starts once per process; a second call does not change the binding"
    )]
    let _ = NOTE_TARGET.set(NoteTarget {
        path: dir.join(NOTE_FILE),
        run,
    });
    Ok(())
}

/// The core of the hook. Only the first panic reports, and it returns `true`:
/// 1. It starts its watchdog (`start_watchdog`). If that fails it reports nothing, since the end of
///    the process would then hang on the report.
/// 2. It writes the note, if the daemon asked for one (`target`).
/// 3. It writes two lines to stderr.
///
/// A later one reports nothing and returns `false`. The core takes no lock of the gateway and
/// touches neither the chain nor the secret store nor a key.
fn report_panic(
    place: &str,
    reported: &AtomicBool,
    start_watchdog: impl FnOnce() -> bool,
    target: Option<&NoteTarget>,
    time: &str,
) -> bool {
    if reported.swap(true, Ordering::SeqCst) {
        return false;
    }
    if !start_watchdog() {
        return true;
    }
    let restart = match target {
        Some(target) => {
            let note = note_line(target.run, place, time);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a note that cannot be written leaves the reason unnamed; the next start says so"
            )]
            let _ = crate::cli_util::write_file_0600(&target.path, note.as_bytes());
            "; 'gateway start' starts it again"
        }
        None => "",
    };
    diag!("fatal: the gateway stopped after an internal error (at {place})");
    diag!("hint:  report this location{restart}");
    true
}

/// The line of the note: run, kind, place, time.
fn note_line(run: u64, place: &str, time: &str) -> String {
    format!("run:{run};kind:internal_error;at:{place};time:{time}\n")
}

/// The place `file:line:column` for the note and the report. It holds only [`is_place_char`], every
/// other character becomes `?`; of a place over [`MAX_PLACE_CHARS`] the end stays.
fn place_of(file: &str, line: u32, column: u32) -> String {
    let place: Vec<char> = format!("{file}:{line}:{column}")
        .chars()
        .map(|c| if is_place_char(c) { c } else { '?' })
        .collect();
    place
        .iter()
        .skip(place.len().saturating_sub(MAX_PLACE_CHARS))
        .collect()
}

/// A character of a place: printable ASCII but `;`, which separates the fields of the note.
fn is_place_char(c: char) -> bool {
    c.is_ascii_graphic() && c != ';'
}

/// A note in its form. The program builds it only in [`parse_note`]: the place consists of
/// [`is_place_char`], the time of the characters of a timestamp. Both go to the terminal and into
/// the chain unfiltered.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AbortNote {
    run: u64,
    place: String,
    time: String,
}

impl AbortNote {
    /// Whether the note belongs to the run whose `GATEWAY_STARTED` has the seq `run`.
    pub(crate) fn belongs_to(&self, run: u64) -> bool {
        self.run == run
    }

    /// The place of the panic.
    pub(crate) fn place(&self) -> &str {
        &self.place
    }

    /// The time of the panic (UTC).
    pub(crate) fn time(&self) -> &str {
        &self.time
    }
}

/// What is in the home.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum NoteFile {
    /// No note.
    Absent,
    /// Something that is no note: too large, no regular file, no UTF-8 or out of form.
    Unusable,
    /// A note in its form.
    Valid(AbortNote),
}

/// Reads the note in `dir`. `Err` is an I/O error: a note that cannot be read is never "absent".
pub(crate) fn read_note(dir: &Path) -> Result<NoteFile, String> {
    use crate::cli_util::ReadError;
    match crate::cli_util::read_file_bounded_string(&dir.join(NOTE_FILE), MAX_NOTE_BYTES) {
        Ok(text) => Ok(parse_note(&text).map_or(NoteFile::Unusable, NoteFile::Valid)),
        Err(ReadError::NotFound) => Ok(NoteFile::Absent),
        Err(
            ReadError::TooLarge { .. }
            | ReadError::NotRegularFile
            | ReadError::MagicPath
            | ReadError::InvalidUtf8,
        ) => Ok(NoteFile::Unusable),
        Err(ReadError::Io(detail)) => Err(format!("abort note: {}", detail.as_str())),
    }
}

/// Removes the note in `dir`; its absence is no error.
pub(crate) fn remove_note(dir: &Path) -> std::io::Result<()> {
    crate::persist::remove_if_present(&dir.join(NOTE_FILE))
}

/// The note in `text`, if it has exactly its form: one line
/// `run:<digits>;kind:internal_error;at:<place>;time:<time>`, the place in [`is_place_char`] and at
/// most [`MAX_PLACE_CHARS`] long, the time as in `audit_timestamp.rs::parse_rfc3339_to_epoch`.
fn parse_note(text: &str) -> Option<AbortNote> {
    let fields = text.strip_suffix('\n')?.strip_prefix("run:")?;
    let (run, fields) = fields.split_once(";kind:internal_error;at:")?;
    let (place, time) = fields.split_once(";time:")?;
    let place_ok = !place.is_empty()
        && place.chars().count() <= MAX_PLACE_CHARS
        && place.chars().all(is_place_char);
    if !place_ok || crate::audit::parse_rfc3339_to_epoch(time).is_none() {
        return None;
    }
    Some(AbortNote {
        run: decimal(run)?,
        place: place.to_string(),
        time: time.to_string(),
    })
}

/// A number of digits alone: no sign, no space.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
#[path = "abort_tests.rs"]
mod tests;
