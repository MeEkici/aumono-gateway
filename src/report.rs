//! The only place in the program that writes to stdout and stderr. `lib.rs` forbids the print
//! macros of the standard library outside the tests, and `clippy.toml` forbids the calls of
//! `std::io::stdout` and `std::io::stderr` outside this module.
//!
//! A write error (the reader is gone, the disk is full, the terminal is gone) ends neither the
//! process nor a thread, while the print macros of the standard library panic at this very point.
//! There are three ways out:
//! - **Direct** (the CLI, `boot.rs::run_process`, the start of the daemon, the hook of a panic): a
//!   diagnosis, a prompt or a line of the report of the daemon that does not arrive is dropped and,
//!   except on EPIPE, counted for the whole process; the output of the daemon takes this number
//!   over before its start report. A result of the CLI that does not arrive makes the process end
//!   with exit 1 ([`finish`]).
//! - **Queue** (the running daemon, [`DaemonOutput`]): only the writer thread waits for a reader,
//!   and no other thread of the daemon; the hook of a panic alone does, at most until the end of
//!   the process (`abort.rs::REPORT_DEADLINE`).
//! - **Collector** (cells).
//!
//! The content of a line stays as it is: the caller filters each argument (`sanitize.rs`, I-26).

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// The lines the queue of the daemon takes before it drops one.
const DAEMON_QUEUE_LINES: usize = 1024;

/// How long the daemon waits at its stop until the writer thread has written the waiting lines. If
/// the reader stalls, the process ends without them.
pub(crate) const DAEMON_CLOSE_DEADLINE: Duration = Duration::from_secs(2);

/// The stream of a line. Only test builds compare it or print it with `Debug`.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum Stream {
    Stdout,
    Stderr,
}

/// Writes `text` whole, the core of every way. The error goes to the caller and never becomes a
/// panic. It does not flush: stderr has no buffer, and stdout passes each [`LineText`] on at once,
/// as it ends with `\n`.
fn write_text(out: &mut dyn Write, text: &str) -> io::Result<()> {
    out.write_all(text.as_bytes())
}

use line::{line_text, LineText};

/// A module of its own for the finished line, so its field is private in the rest of `report` too:
/// only `line_text` builds it.
mod line {
    use std::fmt;

    /// A finished line: the text and one `\n` behind it. Only [`line_text`] builds it.
    pub(super) struct LineText(String);

    impl LineText {
        /// The text with its `\n`.
        pub(super) fn as_str(&self) -> &str {
            &self.0
        }

        /// The text without its `\n`, for the collector of the cells ([`super::capture_direct`]).
        /// The `\n` is one byte and always at the end ([`line_text`]).
        #[cfg(test)]
        pub(super) fn text(&self) -> &str {
            &self.0[..self.0.len() - 1]
        }
    }

    /// The line for `args`.
    pub(super) fn line_text(args: fmt::Arguments<'_>) -> LineText {
        let mut line = fmt::format(args);
        line.push('\n');
        LineText(line)
    }
}

/// Writes `line` to the stream of the process, in ONE `write_all` under the lock of the stream: no
/// line of another thread gets in between.
#[cfg(not(test))]
#[expect(
    clippy::disallowed_methods,
    reason = "the writer of the process: the line of the direct way on stdout or stderr"
)]
fn direct(stream: Stream, line: &LineText) -> io::Result<()> {
    match stream {
        Stream::Stdout => write_text(&mut io::stdout().lock(), line.as_str()),
        Stream::Stderr => write_text(&mut io::stderr().lock(), line.as_str()),
    }
}

/// Writes a prompt without a line end to stderr.
#[cfg(not(test))]
#[expect(
    clippy::disallowed_methods,
    reason = "the writer of the process: the prompt of the direct way on stderr"
)]
fn direct_prompt(text: &str) -> io::Result<()> {
    write_text(&mut io::stderr().lock(), text)
}

/// Writes `text` and `\n` past the buffer of the standard library. For stdout that takes a copy of
/// its descriptor, as a `File` has no buffer; the buffer of stdout never holds half a line
/// ([`write_text`]), so the order of the lines stays. stderr has no buffer. The lock of the stream
/// keeps the lines of other threads away.
#[cfg(not(test))]
#[expect(
    clippy::disallowed_methods,
    reason = "the writer of the process: the secret of the direct way on stdout or stderr"
)]
fn direct_secret(stream: Stream, text: &[u8]) -> io::Result<()> {
    use std::os::fd::AsFd;
    match stream {
        Stream::Stdout => {
            let stdout = io::stdout().lock();
            let mut raw = std::fs::File::from(stdout.as_fd().try_clone_to_owned()?);
            raw.write_all(text)?;
            raw.write_all(b"\n")
        }
        Stream::Stderr => {
            let mut stderr = io::stderr().lock();
            stderr.write_all(text)?;
            stderr.write_all(b"\n")
        }
    }
}

/// In test builds: into the collector of [`capture_direct`] while one runs in this thread,
/// otherwise through the macros the test harness captures, or the diagnoses of the cells would fill
/// the output of the run.
///
/// The way over the real descriptors is checked by the cells of the core (`write_text` with a
/// failing writer) and by those at the built program.
#[cfg(test)]
fn direct(stream: Stream, line: &LineText) -> io::Result<()> {
    let caught = CAPTURED.with(|captured| {
        captured
            .borrow_mut()
            .as_mut()
            .map(|lines| lines.push((stream, line.text().to_string())))
            .is_some()
    });
    if !caught {
        match stream {
            Stream::Stdout => print!("{}", line.as_str()),
            Stream::Stderr => eprint!("{}", line.as_str()),
        }
    }
    Ok(())
}

/// In test builds: like [`direct`], the line without `\n`.
#[cfg(test)]
fn direct_secret(stream: Stream, text: &[u8]) -> io::Result<()> {
    let line = String::from_utf8_lossy(text).into_owned();
    let caught = CAPTURED.with(|captured| {
        captured
            .borrow_mut()
            .as_mut()
            .map(|lines| lines.push((stream, line.clone())))
            .is_some()
    });
    if !caught {
        match stream {
            Stream::Stdout => println!("{line}"),
            Stream::Stderr => eprintln!("{line}"),
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// The collector of [`capture_direct`] in this thread; `None` outside of it.
    static CAPTURED: std::cell::RefCell<Option<Vec<(Stream, String)>>> =
        const { std::cell::RefCell::new(None) };
}

/// For cells whose callee reports the direct way (`diag!`, `out!`, `Sink::Direct`): runs `run` and
/// returns the lines this thread wrote meanwhile, each with its stream, without its line end, in
/// their order.
///
/// Fixture trap: it does not nest, and it does not catch the lines of another thread, not even of
/// one that `run` starts.
#[cfg(test)]
pub(crate) fn capture_direct<T>(run: impl FnOnce() -> T) -> (T, Vec<(Stream, String)>) {
    let outer = CAPTURED.with(|captured| captured.borrow_mut().replace(Vec::new()));
    assert!(outer.is_none(), "fixture: capture_direct does not nest");
    let result = run();
    let lines = CAPTURED
        .with(|captured| captured.borrow_mut().take())
        .expect("fixture: the collector of this capture");
    (result, lines)
}

/// In test builds: through the macro the test harness captures.
#[cfg(test)]
fn direct_prompt(text: &str) -> io::Result<()> {
    eprint!("{text}");
    Ok(())
}

/// How many lines of the direct way a write error lost, except on EPIPE, in the whole process. The
/// output of the daemon takes the number over before its start report ([`take_direct_dropped`]). A
/// command of the CLI does not report it.
static DIRECT_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Counts the line in `dropped` when its write failed, except on EPIPE: there the reader has
/// stopped and expects nothing more.
fn count_dropped(written: io::Result<()>, dropped: &AtomicU64) {
    if let Err(e) = written {
        if e.kind() != io::ErrorKind::BrokenPipe {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Takes the number of lines the direct way has lost so far and resets it; the output of the daemon
/// reports it with its own ([`DaemonOutput::add_dropped`]).
pub(crate) fn take_direct_dropped() -> u64 {
    DIRECT_DROPPED.swap(0, Ordering::Relaxed)
}

/// A diagnosis on stderr, the direct way. One that does not arrive is dropped and counted
/// ([`count_dropped`]).
pub(crate) fn diag_line(args: fmt::Arguments<'_>) {
    count_dropped(direct(Stream::Stderr, &line_text(args)), &DIRECT_DROPPED);
}

/// A prompt on stderr without a line end. One that does not arrive is dropped and counted as in
/// [`diag_line`].
pub(crate) fn prompt_text(args: fmt::Arguments<'_>) {
    count_dropped(direct_prompt(&fmt::format(args)), &DIRECT_DROPPED);
}

/// A result of the CLI on stdout. If it does not arrive, the process keeps the first reason and
/// [`finish`] turns its exit code into 1.
pub(crate) fn result_line(args: fmt::Arguments<'_>) {
    keep_lost_result(direct(Stream::Stdout, &line_text(args)));
}

/// A line with a secret from the buffer of the caller, which zeroes it: `text` and `\n` go to the
/// descriptor without a copy in between, so not through [`line_text`], whose line is an ordinary
/// `String`. If it does not arrive at stdout, that counts as in [`result_line`]; at stderr it is
/// dropped and counted as in [`diag_line`].
pub(crate) fn secret_line(stream: Stream, text: &[u8]) {
    let written = direct_secret(stream, text);
    match stream {
        Stream::Stdout => keep_lost_result(written),
        Stream::Stderr => count_dropped(written, &DIRECT_DROPPED),
    }
}

/// Keeps the first reason why a result did not reach stdout.
fn keep_lost_result(written: io::Result<()>) {
    if let Err(e) = written {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the first reason wins: set fails only if one is kept already"
        )]
        let _ = LOST_RESULT.set(LostResult::of(&e));
    }
}

/// Why a result of the CLI did not reach stdout. Only test builds compare it or print it with
/// `Debug`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum LostResult {
    /// EPIPE: the reader has stopped (`| head`) and expects nothing more, so a line about it would
    /// be noise.
    ReaderGone,
    /// Any other reason, as the text of the error.
    Failed(String),
}

impl LostResult {
    fn of(e: &io::Error) -> Self {
        if e.kind() == io::ErrorKind::BrokenPipe {
            Self::ReaderGone
        } else {
            Self::Failed(e.to_string())
        }
    }
}

/// The first reason why a result of the CLI did not reach stdout; for the whole process, as stdout
/// is too.
static LOST_RESULT: OnceLock<LostResult> = OnceLock::new();

/// The exit code of the process: `code`, unless a result did not arrive. Then it is 1, on EPIPE in
/// silence, otherwise with exactly one line on stderr.
pub(crate) fn finish(code: i32) -> i32 {
    exit_code(code, LOST_RESULT.get(), &mut diag_line)
}

/// The core of [`finish`], pure but for the `report` handed in.
fn exit_code(
    code: i32,
    lost: Option<&LostResult>,
    report: &mut dyn FnMut(fmt::Arguments<'_>),
) -> i32 {
    match lost {
        None => code,
        Some(LostResult::ReaderGone) => 1,
        Some(LostResult::Failed(reason)) => {
            report(format_args!(
                "error: cannot write to stdout: {}",
                crate::sanitize::sanitize_cli_echo(reason)
            ));
            1
        }
    }
}

/// The `eprintln!` of the direct way: a diagnosis on stderr ([`diag_line`]).
macro_rules! diag {
    () => {
        $crate::report::diag_line(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::report::diag_line(format_args!($($arg)*))
    };
}
pub(crate) use diag;

/// The `eprint!` of the direct way: a prompt without a line end ([`prompt_text`]).
macro_rules! prompt {
    ($($arg:tt)*) => {
        $crate::report::prompt_text(format_args!($($arg)*))
    };
}
pub(crate) use prompt;

/// The `println!` of the CLI: a result on stdout ([`result_line`]).
macro_rules! out {
    () => {
        $crate::report::result_line(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::report::result_line(format_args!($($arg)*))
    };
}
pub(crate) use out;

/// Where a core writes that the CLI and the daemon share (the audit core, the anchoring of a
/// policy, the recovery of the secret store, the rollback of the provider files), and where the
/// running daemon writes.
#[derive(Clone)]
pub(crate) enum Sink {
    /// The CLI and the start: directly. A line that does not arrive is dropped and counted
    /// ([`count_dropped`]).
    Direct,
    /// The running daemon: into the queue of the writer thread.
    Daemon(Arc<DaemonOutput>),
    /// Cells: each line, without its line end, at once to the collector, in the thread that reports
    /// it. So a cell sees the state at the moment of the line.
    #[cfg(test)]
    Collect(CollectFn),
}

/// The collector of a cell: it gets each line with its stream.
#[cfg(test)]
type CollectFn = Arc<dyn Fn(Stream, &str) + Send + Sync>;

impl Sink {
    /// A line of a diagnosis (stderr).
    pub(crate) fn diag(&self, args: fmt::Arguments<'_>) {
        self.line(Stream::Stderr, args);
    }

    /// A line of the report of the daemon (stdout).
    pub(crate) fn notice(&self, args: fmt::Arguments<'_>) {
        self.line(Stream::Stdout, args);
    }

    fn line(&self, stream: Stream, args: fmt::Arguments<'_>) {
        match self {
            Self::Direct => count_dropped(direct(stream, &line_text(args)), &DIRECT_DROPPED),
            Self::Daemon(output) => output.send(stream, line_text(args)),
            #[cfg(test)]
            Self::Collect(collect) => collect(stream, &fmt::format(args)),
        }
    }
}

/// The lines a collector from [`collector`] got: each with its stream, without its line end, in
/// their order.
#[cfg(test)]
pub(crate) type Collected = Arc<Mutex<Vec<(Stream, String)>>>;

/// For cells: a collector that keeps every line, and its lines.
#[cfg(test)]
pub(crate) fn collector() -> (Sink, Collected) {
    let lines = Collected::default();
    let sink = {
        let lines = Arc::clone(&lines);
        Sink::Collect(Arc::new(move |stream: Stream, text: &str| {
            lines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((stream, text.to_string()))
        }))
    };
    (sink, lines)
}

/// A line in the queue, with its line end; the thread that reports it has already formatted it.
struct Line {
    stream: Stream,
    text: LineText,
}

/// The output of the running daemon: one bounded queue for both streams, so the lines keep the
/// order in which they came, and ONE writer thread.
///
/// A line that finds the queue full counts as dropped, and so does one whose write fails, except on
/// EPIPE, where the reader has stopped. The writer thread reports the number after each batch, so
/// once no line waits any more, and at the close.
pub(crate) struct DaemonOutput {
    /// `None` after [`Self::close`]: every further line goes out directly.
    sender: Mutex<Option<SyncSender<Line>>>,
    dropped: Arc<AtomicU64>,
    /// Tells the end of the writer thread; [`Self::close`] waits for it.
    finished: Mutex<Receiver<()>>,
}

impl DaemonOutput {
    /// The output of the daemon on stdout and stderr of the process.
    #[expect(
        clippy::disallowed_methods,
        reason = "the output of the daemon on stdout and stderr of the process"
    )]
    pub(crate) fn start() -> io::Result<Arc<Self>> {
        Self::with(
            DAEMON_QUEUE_LINES,
            Box::new(io::stdout()),
            Box::new(io::stderr()),
        )
    }

    /// The core of [`Self::start`], with the capacity and the writers handed in.
    pub(crate) fn with(
        capacity: usize,
        mut stdout: Box<dyn Write + Send>,
        mut stderr: Box<dyn Write + Send>,
    ) -> io::Result<Arc<Self>> {
        let (sender, lines) = mpsc::sync_channel(capacity);
        let (done, finished) = mpsc::channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&dropped);
        std::thread::Builder::new()
            .name("output".to_string())
            .spawn(move || {
                write_lines(&lines, &counter, &mut *stdout, &mut *stderr);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the signal of the end fails only when nobody waits any more"
                )]
                let _ = done.send(());
            })?;
        Ok(Arc::new(Self {
            sender: Mutex::new(Some(sender)),
            dropped,
            finished: Mutex::new(finished),
        }))
    }

    /// Adds `lines` lost lines to the number; the writer thread reports them with the next batch or
    /// at the close.
    pub(crate) fn add_dropped(&self, lines: u64) {
        self.dropped.fetch_add(lines, Ordering::Relaxed);
    }

    /// Puts a finished line into the queue and returns at once: whoever reports never waits for a
    /// reader. With a full queue or without a living writer thread the line counts as dropped.
    /// After the close it goes out directly.
    fn send(&self, stream: Stream, text: LineText) {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let line = Line { stream, text };
        match sender {
            Some(sender) => {
                if sender.try_send(line).is_err() {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => count_dropped(direct(line.stream, &line.text), &DIRECT_DROPPED),
        }
    }

    /// Closes the queue and waits, at most `deadline`, until the writer thread has written
    /// everything or has ended; if the reader stalls, the deadline ends the wait. Every later line
    /// goes out directly.
    pub(crate) fn close(&self, deadline: Duration) {
        drop(self.sender.lock().unwrap_or_else(|e| e.into_inner()).take());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the deadline is over, or the writer thread is done or gone: both end the same way"
        )]
        let _ = self
            .finished
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(deadline);
    }
}

/// The writer thread: it writes each line to its stream until the queue is closed and empty. After
/// each batch, so once no line waits any more, and at the end it reports the number of the dropped
/// ones.
fn write_lines(
    lines: &Receiver<Line>,
    dropped: &AtomicU64,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) {
    while let Ok(first) = lines.recv() {
        write_one(first, dropped, stdout, stderr);
        while let Ok(next) = lines.try_recv() {
            write_one(next, dropped, stdout, stderr);
        }
        report_dropped(dropped, stderr);
    }
    report_dropped(dropped, stderr);
}

/// Writes a line to its stream and counts it when that fails ([`count_dropped`]).
fn write_one(line: Line, dropped: &AtomicU64, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let out: &mut dyn Write = match line.stream {
        Stream::Stdout => stdout,
        Stream::Stderr => stderr,
    };
    count_dropped(write_text(out, line.text.as_str()), dropped);
}

/// Reports the number of the dropped lines on stderr, and subtracts it only once the report has
/// arrived.
fn report_dropped(dropped: &AtomicU64, stderr: &mut dyn Write) {
    let count = dropped.load(Ordering::Relaxed);
    if count == 0 {
        return;
    }
    let notice = line_text(format_args!(
        "warning: {count} output lines dropped (stdout/stderr did not accept them)"
    ));
    if write_text(stderr, notice.as_str()).is_ok() {
        dropped.fetch_sub(count, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
