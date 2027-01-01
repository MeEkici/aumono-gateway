//! The tests of `report`, included via `#[path]` in `report.rs` (`mod tests`; `super::` =
//! `report`).
//!
//! - The core `write_text` with healthy and failing writers, and the counting of a lost line.
//! - The core of `finish`.
//! - The queue of the daemon with writers handed in: a full queue, the report after each batch and
//!   at the close, the close with a deadline, the order of both streams, a dead writer thread.
//!
//! Only the cell at the built program checks the counter of the direct way: in test builds the
//! direct way never fails, and a shared counter would carry state from cell to cell.

use super::*;
use std::sync::mpsc;
use std::time::Instant;

/// A writer that puts each write with its stream into a shared log: ONE log shows the order of both
/// streams. It takes each write whole, so one `write_all` is exactly one entry.
struct Tagged {
    stream: Stream,
    log: Log,
}

impl Write for Tagged {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8(buf.to_vec()).expect("fixture: utf-8 line");
        self.log
            .lock()
            .expect("fixture: log lock")
            .push((self.stream, text));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer whose every write fails with this errno.
struct Failing(i32);

impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(self.0))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that says at each write that it has entered it and then stalls until the cell releases
/// it or drops the sender; then it writes like [`Tagged`].
struct Stalling {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    inner: Tagged,
}

impl Write for Stalling {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a cell may miss the message; an error here would do in the writer thread what the cell checks"
        )]
        let _ = self.entered.send(());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a release or a dropped sender: both end the standstill"
        )]
        let _ = self.release.recv();
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer whose first write fails with EAGAIN, which it says over `attempted`, and which then
/// writes like [`Tagged`].
struct FailsOnce {
    attempted: Option<mpsc::Sender<()>>,
    inner: Tagged,
}

impl Write for FailsOnce {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.attempted.take() {
            Some(attempted) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a cell may miss the message; an error here would do in the writer thread what the cell checks"
                )]
                let _ = attempted.send(());
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            }
            None => self.inner.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer whose write ends the writer thread with a panic.
struct Panicking;

impl Write for Panicking {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("fixture: the writer ends the output thread")
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type Log = Arc<Mutex<Vec<(Stream, String)>>>;

fn new_log() -> Log {
    Arc::new(Mutex::new(Vec::new()))
}

fn tagged(stream: Stream, log: &Log) -> Box<dyn Write + Send> {
    Box::new(Tagged {
        stream,
        log: Arc::clone(log),
    })
}

fn stalling(stream: Stream, log: &Log) -> (Box<Stalling>, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let writer = Box::new(Stalling {
        entered: entered_tx,
        release: release_rx,
        inner: Tagged {
            stream,
            log: Arc::clone(log),
        },
    });
    (writer, entered, release)
}

fn entries(log: &Log) -> Vec<(Stream, String)> {
    log.lock().expect("fixture: log lock").clone()
}

fn line(stream: Stream, text: &str) -> (Stream, String) {
    (stream, text.to_string())
}

/// Whether `f` returns within 5 s. Without this guard a send that blocks would hold up the whole
/// run instead of failing its cell.
fn returns_within_5s(f: impl FnOnce() + Send + 'static) -> bool {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        f();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "after the deadline nobody waits any more; the result says that it passed"
        )]
        let _ = done.send(());
    });
    finished.recv_timeout(Duration::from_secs(5)).is_ok()
}

const DROPPED_1: &str = "warning: 1 output lines dropped (stdout/stderr did not accept them)\n";
const DROPPED_2: &str = "warning: 2 output lines dropped (stdout/stderr did not accept them)\n";

// -- The core --

#[test]
fn write_text_writes_the_text_byte_for_byte() {
    let log = new_log();
    let mut out = Tagged {
        stream: Stream::Stdout,
        log: Arc::clone(&log),
    };
    write_text(&mut out, "policy_hash: abc\n").expect("a healthy writer takes the text");
    assert_eq!(
        entries(&log),
        vec![line(Stream::Stdout, "policy_hash: abc\n")]
    );
}

/// With a writer that takes only one byte per call the core still writes the whole text, in order.
#[test]
fn write_text_completes_the_text_over_partial_writes() {
    struct OneByte(Vec<u8>);
    impl Write for OneByte {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.push(buf[0]);
            Ok(1)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut out = OneByte(Vec::new());
    write_text(&mut out, "abc\n").expect("partial writes complete the text");
    assert_eq!(out.0, b"abc\n");
}

/// Every write error comes back as a value and never as a panic: EPIPE (the reader is gone), EIO
/// (the terminal is gone), ENOSPC (the disk is full), EAGAIN (a non-blocking stream is full).
#[test]
fn write_text_returns_every_write_error_as_a_value() {
    for errno in [libc::EPIPE, libc::EIO, libc::ENOSPC, libc::EAGAIN] {
        let err = write_text(&mut Failing(errno), "line\n")
            .expect_err("a failing writer must not report success");
        assert_eq!(err.raw_os_error(), Some(errno), "errno {errno}");
    }
}

/// A writer that takes nothing (`Ok(0)`) is an error and no loop.
#[test]
fn write_text_reports_a_writer_that_takes_nothing() {
    struct Nothing;
    impl Write for Nothing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let err = write_text(&mut Nothing, "line\n").expect_err("no progress is an error");
    assert_eq!(err.kind(), io::ErrorKind::WriteZero);
}

/// Exactly one line end is added, and the content stays, line ends and control characters in it
/// included (the caller filters, I-26).
#[test]
fn line_text_appends_exactly_one_newline_and_keeps_the_content() {
    assert_eq!(line_text(format_args!("a")).as_str(), "a\n");
    assert_eq!(line_text(format_args!("")).as_str(), "\n");
    assert_eq!(line_text(format_args!("x\ny")).as_str(), "x\ny\n");
    assert_eq!(
        line_text(format_args!("{}", "\u{1b}[31m")).as_str(),
        "\u{1b}[31m\n"
    );
    assert_eq!(line_text(format_args!("n={}", 7)).as_str(), "n=7\n");
}

/// Every write error counts but EPIPE; a write that succeeds never does.
#[test]
fn count_dropped_counts_every_write_error_but_a_broken_pipe() {
    let dropped = AtomicU64::new(0);
    count_dropped(Ok(()), &dropped);
    count_dropped(Err(io::Error::from_raw_os_error(libc::EPIPE)), &dropped);
    assert_eq!(dropped.load(Ordering::Relaxed), 0);
    for errno in [libc::EIO, libc::ENOSPC, libc::EAGAIN] {
        count_dropped(Err(io::Error::from_raw_os_error(errno)), &dropped);
    }
    assert_eq!(dropped.load(Ordering::Relaxed), 3);
}

// -- The exit code with a lost result --

#[test]
fn lost_result_tells_a_reader_that_stopped_from_every_other_cause() {
    assert_eq!(
        LostResult::of(&io::Error::from_raw_os_error(libc::EPIPE)),
        LostResult::ReaderGone
    );
    let enospc = io::Error::from_raw_os_error(libc::ENOSPC);
    assert_eq!(
        LostResult::of(&enospc),
        LostResult::Failed(enospc.to_string())
    );
    let eio = io::Error::from_raw_os_error(libc::EIO);
    assert_eq!(LostResult::of(&eio), LostResult::Failed(eio.to_string()));
}

#[test]
fn exit_code_keeps_the_code_when_every_result_arrived() {
    for code in [0, 1] {
        let mut lines = Vec::new();
        let exit = exit_code(code, None, &mut |args: fmt::Arguments<'_>| {
            lines.push(args.to_string())
        });
        assert_eq!(exit, code);
        assert!(lines.is_empty(), "{lines:?}");
    }
}

/// The reader has stopped: exit 1 and no line, also when the command itself already ended with 1.
#[test]
fn exit_code_is_1_and_silent_when_the_reader_stopped() {
    for code in [0, 1] {
        let mut lines = Vec::new();
        let exit = exit_code(
            code,
            Some(&LostResult::ReaderGone),
            &mut |args: fmt::Arguments<'_>| lines.push(args.to_string()),
        );
        assert_eq!(exit, 1);
        assert!(lines.is_empty(), "{lines:?}");
    }
}

/// Any other reason: exit 1 and exactly one line that names it, filtered like every output (I-26).
#[test]
fn exit_code_is_1_with_exactly_one_line_naming_any_other_cause() {
    for code in [0, 1] {
        let mut lines = Vec::new();
        let exit = exit_code(
            code,
            Some(&LostResult::Failed(
                "No space left on device (os error 28)".to_string(),
            )),
            &mut |args: fmt::Arguments<'_>| lines.push(args.to_string()),
        );
        assert_eq!(exit, 1);
        assert_eq!(
            lines,
            vec!["error: cannot write to stdout: No space left on device (os error 28)"]
        );
    }
    let mut lines = Vec::new();
    exit_code(
        0,
        Some(&LostResult::Failed("bad\u{1b}[2J".to_string())),
        &mut |args: fmt::Arguments<'_>| lines.push(args.to_string()),
    );
    assert_eq!(lines, vec!["error: cannot write to stdout: bad0x1b[2J"]);
}

// -- The collectors --

#[test]
fn collect_sink_takes_each_line_without_newline_with_its_stream() {
    let log = new_log();
    let sink = {
        let log = Arc::clone(&log);
        Sink::Collect(Arc::new(move |stream: Stream, text: &str| {
            log.lock()
                .expect("fixture: log lock")
                .push((stream, text.to_string()))
        }))
    };
    sink.diag(format_args!("warning: {}", 1));
    sink.notice(format_args!("gateway stopped"));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stderr, "warning: 1"),
            line(Stream::Stdout, "gateway stopped")
        ]
    );
}

/// `capture_direct` collects the direct lines of its thread, each with its stream, without its line
/// end, in their order, and returns the result of `run`. It does not collect the line of another
/// thread.
#[test]
fn capture_direct_takes_the_direct_lines_of_its_thread_only() {
    let (result, lines) = capture_direct(|| {
        diag!("warning: {}", 1);
        out!("result");
        Sink::Direct.notice(format_args!("gateway stopped"));
        std::thread::spawn(|| diag!("from another thread"))
            .join()
            .expect("fixture: the other thread ends");
        7
    });
    assert_eq!(result, 7);
    assert_eq!(
        lines,
        vec![
            line(Stream::Stderr, "warning: 1"),
            line(Stream::Stdout, "result"),
            line(Stream::Stdout, "gateway stopped"),
        ]
    );
}

// -- The queue of the daemon --

/// The lines of both streams come in the order in which they were sent, each with exactly one line
/// end; `close` waits until all is written.
#[test]
fn queue_writes_both_streams_in_arrival_order_before_close_returns() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        tagged(Stream::Stdout, &log),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    let sink = Sink::Daemon(Arc::clone(&output));
    sink.notice(format_args!("one"));
    sink.diag(format_args!("two"));
    sink.notice(format_args!("three"));
    sink.diag(format_args!("four"));
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stdout, "one\n"),
            line(Stream::Stderr, "two\n"),
            line(Stream::Stdout, "three\n"),
            line(Stream::Stderr, "four\n"),
        ]
    );
}

/// After the close the queue has no sender any more: a line goes out directly, and the log of the
/// writer thread stays as it is.
#[test]
fn queue_after_close_takes_no_further_line() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        tagged(Stream::Stdout, &log),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    let sink = Sink::Daemon(Arc::clone(&output));
    sink.notice(format_args!("before"));
    output.close(Duration::from_secs(5));
    assert!(
        output
            .sender
            .lock()
            .expect("fixture: sender lock")
            .is_none(),
        "close leaves no sender behind"
    );
    sink.notice(format_args!("after"));
    assert_eq!(entries(&log), vec![line(Stream::Stdout, "before\n")]);
}

/// With a full queue the send returns at once and the line counts as dropped. The writer thread
/// reports the exact number after the batch, behind the lines that already waited.
///
/// Fixture: the queue takes 1 line. The writer stalls in the first line, which it says over
/// `entered`, the second takes the place, and the third finds it full.
#[test]
fn full_queue_returns_at_once_and_reports_the_count_after_the_batch() {
    let log = new_log();
    let (stdout, entered, release) = stalling(Stream::Stdout, &log);
    let output = DaemonOutput::with(1, stdout, tagged(Stream::Stderr, &log))
        .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("first")));
    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("fixture: the writer takes the first line");
    output.send(Stream::Stdout, line_text(format_args!("second")));
    let sender = Arc::clone(&output);
    assert!(
        returns_within_5s(move || sender.send(Stream::Stdout, line_text(format_args!("third")))),
        "a send into a full queue must return at once"
    );
    assert_eq!(output.dropped.load(Ordering::Relaxed), 1);
    release.send(()).expect("fixture: release the writer");
    drop(release);
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stdout, "first\n"),
            line(Stream::Stdout, "second\n"),
            line(Stream::Stderr, DROPPED_1),
        ]
    );
    assert_eq!(output.dropped.load(Ordering::Relaxed), 0);
}

/// Two dropped lines are reported as 2, in ONE report.
#[test]
fn full_queue_counts_every_dropped_line_in_one_report() {
    let log = new_log();
    let (stdout, entered, release) = stalling(Stream::Stdout, &log);
    let output = DaemonOutput::with(1, stdout, tagged(Stream::Stderr, &log))
        .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("first")));
    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("fixture: the writer takes the first line");
    output.send(Stream::Stdout, line_text(format_args!("second")));
    let sender = Arc::clone(&output);
    assert!(
        returns_within_5s(move || {
            sender.send(Stream::Stdout, line_text(format_args!("third")));
            sender.send(Stream::Stderr, line_text(format_args!("fourth")));
        }),
        "sends into a full queue must return at once"
    );
    drop(release);
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stdout, "first\n"),
            line(Stream::Stdout, "second\n"),
            line(Stream::Stderr, DROPPED_2),
        ]
    );
}

/// If the writer stalls, `close` returns at the deadline: not before it, and without waiting for
/// the writer.
#[test]
fn close_returns_after_the_deadline_when_the_writer_stalls() {
    let log = new_log();
    let (stdout, entered, release) = stalling(Stream::Stdout, &log);
    let output = DaemonOutput::with(8, stdout, tagged(Stream::Stderr, &log))
        .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("stuck")));
    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("fixture: the writer takes the line");
    let closing = Arc::clone(&output);
    let started = Instant::now();
    assert!(
        returns_within_5s(move || closing.close(Duration::from_millis(200))),
        "a stalled writer must not hold close past its deadline"
    );
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(200), "{waited:?}");
    drop(release);
}

/// A line whose write fails (not with EPIPE) counts as dropped. The report comes after the batch,
/// not before the next line.
///
/// Fixture: the writer stalls in the first line until the other two wait, so all three are ONE
/// batch.
#[test]
fn a_failed_write_is_counted_and_reported_after_the_batch() {
    let log = new_log();
    let (stderr, entered, release) = stalling(Stream::Stderr, &log);
    let output = DaemonOutput::with(8, Box::new(Failing(libc::ENOSPC)), stderr)
        .expect("fixture: output thread");
    output.send(Stream::Stderr, line_text(format_args!("hold")));
    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("fixture: the writer takes the first line");
    output.send(Stream::Stdout, line_text(format_args!("lost")));
    output.send(Stream::Stderr, line_text(format_args!("next")));
    drop(release);
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stderr, "hold\n"),
            line(Stream::Stderr, "next\n"),
            line(Stream::Stderr, DROPPED_1),
        ]
    );
}

/// A batch ends once no line waits any more: the report comes then, not only at the close, and
/// exactly once.
#[test]
fn a_batch_reports_its_count_while_the_queue_stays_open() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        Box::new(Failing(libc::ENOSPC)),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("lost")));
    let deadline = Instant::now() + Duration::from_secs(5);
    while entries(&log).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        entries(&log),
        vec![line(Stream::Stderr, DROPPED_1)],
        "the report arrives while the queue is open"
    );
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![line(Stream::Stderr, DROPPED_1)],
        "the count is reported once"
    );
}

/// EPIPE: the reader has stopped, and the line is lost in silence, neither counted nor reported.
#[test]
fn a_broken_pipe_drops_the_line_silently() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        Box::new(Failing(libc::EPIPE)),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("gone")));
    output.send(Stream::Stderr, line_text(format_args!("next")));
    output.close(Duration::from_secs(5));
    assert_eq!(entries(&log), vec![line(Stream::Stderr, "next\n")]);
    assert_eq!(output.dropped.load(Ordering::Relaxed), 0);
}

/// `close` returns only once the lines dropped last are reported.
#[test]
fn close_reports_the_lines_dropped_last() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        Box::new(Failing(libc::EIO)),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("lost")));
    output.close(Duration::from_secs(5));
    assert_eq!(entries(&log), vec![line(Stream::Stderr, DROPPED_1)]);
}

/// If the report itself does not arrive, the number stays: it is subtracted only once the report is
/// written.
#[test]
fn a_report_that_does_not_arrive_keeps_the_count() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        tagged(Stream::Stdout, &log),
        Box::new(Failing(libc::ENOSPC)),
    )
    .expect("fixture: output thread");
    output.send(Stream::Stderr, line_text(format_args!("lost")));
    output.send(Stream::Stdout, line_text(format_args!("arrives")));
    output.close(Duration::from_secs(5));
    assert_eq!(entries(&log), vec![line(Stream::Stdout, "arrives\n")]);
    assert_eq!(output.dropped.load(Ordering::Relaxed), 1);
}

/// If the report of a batch fails, the writer thread repeats it at the close, without a further
/// line.
#[test]
fn a_report_that_failed_is_repeated_at_close() {
    let log = new_log();
    let (attempted, first_attempt) = mpsc::channel();
    let stderr = Box::new(FailsOnce {
        attempted: Some(attempted),
        inner: Tagged {
            stream: Stream::Stderr,
            log: Arc::clone(&log),
        },
    });
    let output = DaemonOutput::with(8, Box::new(Failing(libc::EIO)), stderr)
        .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("lost")));
    first_attempt
        .recv_timeout(Duration::from_secs(5))
        .expect("fixture: the writer tries the report of the batch");
    assert!(entries(&log).is_empty(), "{:?}", entries(&log));
    output.close(Duration::from_secs(5));
    assert_eq!(entries(&log), vec![line(Stream::Stderr, DROPPED_1)]);
}

/// The writer thread reports the lines the daemon lost before it had its output (`add_dropped`)
/// with the next batch, in the same number.
#[test]
fn added_lines_are_reported_with_the_next_batch() {
    let log = new_log();
    let output = DaemonOutput::with(
        8,
        tagged(Stream::Stdout, &log),
        tagged(Stream::Stderr, &log),
    )
    .expect("fixture: output thread");
    output.add_dropped(2);
    output.send(Stream::Stdout, line_text(format_args!("ready")));
    output.close(Duration::from_secs(5));
    assert_eq!(
        entries(&log),
        vec![
            line(Stream::Stdout, "ready\n"),
            line(Stream::Stderr, DROPPED_2),
        ]
    );
}

/// Without a living writer thread a line counts as dropped, as with a full queue: the send returns.
///
/// Fixture: the sends on the raw sender probe until the dying thread has dropped its queue
/// (`Disconnected`).
#[test]
fn a_line_without_a_living_writer_is_counted_as_dropped() {
    let output = DaemonOutput::with(1, Box::new(Panicking), Box::new(Failing(libc::EIO)))
        .expect("fixture: output thread");
    output.send(Stream::Stdout, line_text(format_args!("ends the writer")));
    let probe = output
        .sender
        .lock()
        .expect("fixture: sender lock")
        .clone()
        .expect("fixture: the queue is open");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(
        probe.try_send(Line {
            stream: Stream::Stdout,
            text: line_text(format_args!("")),
        }),
        Err(mpsc::TrySendError::Disconnected(_))
    ) {
        assert!(Instant::now() < deadline, "fixture: the writer thread ends");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(probe);
    let sender = Arc::clone(&output);
    assert!(
        returns_within_5s(move || sender.send(Stream::Stderr, line_text(format_args!("after")))),
        "a send without a living writer must return at once"
    );
    assert_eq!(output.dropped.load(Ordering::Relaxed), 1);
}
