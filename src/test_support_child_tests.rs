//! Children and threads whose end a cell awaits with a deadline, and the cells about these helpers.
//! Included via `#[path]` in `test_support.rs` (`mod child`), which hands them on.

use super::*;

/// Kills a child and reaps it, when the cell does not need it any more (after its deadline or
/// before a panic); no zombie stays.
pub fn kill_and_reap(child: &mut std::process::Child) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "also runs in a drop while a panic unwinds, where a second panic would abort the process; kill returns Ok for a child that has ended already"
    )]
    let _ = child.kill();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "cleaning up before the message of the cell: its reason counts, not an error in reaping"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "after the kill the child ends; this wait reaps it"
    )]
    let _ = child.wait();
}

/// How long a cell waits for a child, or for the thread that waits for it, if the child has to end
/// by itself: more than any command took under load, less than the run allows for a cell
/// (`.config/nextest.toml`).
const CHILD_DEADLINE: Duration = Duration::from_secs(180);

/// How often a wait with a deadline looks.
const WAIT_TICK: Duration = Duration::from_millis(10);

/// Waits at most `within` for the end of `child` and meanwhile reads stdout and stderr to the end,
/// each in a thread, so no stream backs up however much the child writes. `None`: the child did not
/// end in time and is killed and reaped, or a stream stayed open for longer than `within` after its
/// end. Fixture trap: the end of the child does not close a stream that a grandchild keeps open.
pub fn output_within(
    mut child: std::process::Child,
    within: Duration,
) -> Option<std::process::Output> {
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = std::time::Instant::now() + within;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .expect("fixture: the state of the child reads")
        {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            kill_and_reap(&mut child);
            return None;
        }
        std::thread::sleep(WAIT_TICK);
    };
    let stdout = joined_within(stdout, within)?;
    let stderr = joined_within(stderr, within)?;
    Some(std::process::Output {
        status,
        stdout: stdout.expect("fixture: the reader of the child's stdout ends in order"),
        stderr: stderr.expect("fixture: the reader of the child's stderr ends in order"),
    })
}

/// Reads `pipe` to the end in a thread; without a pipe the stream is empty.
fn drain(pipe: Option<impl io::Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut bytes)
                .expect("fixture: the child's stream reads to the end");
        }
        bytes
    })
}

/// Waits with `wait` at most [`CHILD_DEADLINE`] for `subject`; if `wait` gives nothing in time, the
/// cell fails with `what` and the deadline.
fn awaited<S, T>(wait: impl FnOnce(S, Duration) -> Option<T>, subject: S, what: &str) -> T {
    match wait(subject, CHILD_DEADLINE) {
        Some(outcome) => outcome,
        None => panic!("HANG: {what} did not finish within {CHILD_DEADLINE:?}"),
    }
}

/// The end and the output of `child` ([`output_within`]), waiting at most [`CHILD_DEADLINE`];
/// `what` names the child in the message of the cell.
pub fn output_of(child: std::process::Child, what: &str) -> std::process::Output {
    awaited(output_within, child, what)
}

/// Writes `input` to the stdin of a child. If the child ends before it reads, the pipe is closed
/// already.
pub fn feed_stdin(stdin: &mut impl io::Write, input: &[u8]) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a child that ends before it reads closes stdin; the cell judges by exit code and output"
    )]
    let _ = stdin.write_all(input);
}

/// The text of a pipe for the message of a cell that is about to fail.
pub fn diagnostic_text(pipe: &mut impl io::Read) -> String {
    let mut text = String::new();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a diagnosis for the message of a failing cell: a read error only shortens the message"
    )]
    let _ = pipe.read_to_string(&mut text);
    text
}

/// The result of the thread `handle` once it has ended. If it still runs when it is looked at
/// (every 10 ms) after `within`, the cell fails and does not stop the run. If the thread ends in a
/// panic, so does the cell.
pub fn finished_within<T>(handle: std::thread::JoinHandle<T>, within: Duration, what: &str) -> T {
    match joined_within(handle, within) {
        None => panic!("HANG: {what} did not end within {within:?}"),
        Some(Ok(outcome)) => outcome,
        Some(Err(_)) => panic!("{what} ended in a panic"),
    }
}

/// The end of the thread `handle` once it has ended, its result or its panic. `None` if it still
/// runs when it is looked at after `within`.
fn joined_within<T>(
    handle: std::thread::JoinHandle<T>,
    within: Duration,
) -> Option<std::thread::Result<T>> {
    let deadline = std::time::Instant::now() + within;
    while !handle.is_finished() {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(WAIT_TICK);
    }
    Some(handle.join())
}

/// A thread whose end is only awaited with a deadline, for threads that depend on a child (waiting
/// for it, reading its stream). The type does not hand out the handle of the thread, so a wait
/// without a deadline cannot be written.
pub struct Watched<T>(std::thread::JoinHandle<T>);

impl<T: Send + 'static> Watched<T> {
    /// Starts `run` in a thread of its own.
    pub fn spawn(run: impl FnOnce() -> T + Send + 'static) -> Self {
        Watched(std::thread::spawn(run))
    }

    /// The end of the thread, its result or its panic, waiting at most [`CHILD_DEADLINE`]; `what`
    /// names it in the message of the cell.
    pub fn join(self, what: &str) -> std::thread::Result<T> {
        awaited(joined_within, self.0, what)
    }

    /// [`finished_within`] for this thread.
    pub fn finished_within(self, within: Duration, what: &str) -> T {
        finished_within(self.0, within, what)
    }
}

mod child_tests {
    use super::{awaited, finished_within, joined_within, output_of, output_within, Watched};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// `sh -c <script>` with an empty stdin and two pipes.
    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Whether there is a process `pid`, also as a child that ended and is not reaped.
    fn exists(pid: u32) -> bool {
        // SAFETY: signal 0 only checks whether the process is there; nothing is sent.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    /// Ends the process `pid`, which the cell itself has started.
    fn end(pid: u32) {
        // SAFETY: SIGKILL to a process of this cell.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    /// The message of the panic that `outcome` ended in.
    fn panic_message<T: std::fmt::Debug>(outcome: std::thread::Result<T>) -> String {
        *outcome
            .expect_err("fixture: a panic")
            .downcast::<String>()
            .expect("fixture: a formatted message")
    }

    /// A child that ends: its exit code, stdout and stderr arrive in full, even if each stream is
    /// larger than the buffer of a pipe. The lines of the two streams alternate, so a reader that
    /// empties one stream after the other would stop the child at the second.
    #[test]
    fn a_child_that_ends_delivers_its_status_and_both_streams_beyond_a_pipe_buffer() {
        const LINES: usize = 3000;
        let filler = "x".repeat(90);
        let script = format!(
            "i=0; while [ $i -lt {LINES} ]; do echo \"out $i {filler}\"; \
             echo \"err $i {filler}\" >&2; i=$((i+1)); done; exit 7"
        );
        let expected = |stream: &str| -> String {
            (0..LINES)
                .map(|i| format!("{stream} {i} {filler}\n"))
                .collect()
        };
        assert!(
            expected("out").len() > 4 * 64 * 1024,
            "fixture: each stream exceeds the buffer of a pipe"
        );

        let child = sh(&script).spawn().expect("fixture: sh starts");
        let output = output_within(child, Duration::from_secs(30)).expect("the child ends");

        assert_eq!(output.status.code(), Some(7));
        assert!(
            output.stdout == expected("out").as_bytes(),
            "stdout arrives complete, got {} bytes",
            output.stdout.len()
        );
        assert!(
            output.stderr == expected("err").as_bytes(),
            "stderr arrives complete, got {} bytes",
            output.stderr.len()
        );
    }

    /// A child that does not end: after the deadline there is `None`, and the process is gone,
    /// killed and reaped. Fixture trap: if it is still there, the cell ends it before its verdict,
    /// or it would run on.
    #[test]
    fn a_child_that_does_not_end_is_killed_and_reaped_at_the_deadline() {
        let within = Duration::from_millis(300);
        let child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("fixture: sleep starts");
        let pid = child.id();
        let started = Instant::now();

        let output = output_within(child, within);

        let waited = started.elapsed();
        let left_behind = exists(pid);
        if left_behind {
            end(pid);
        }
        assert!(output.is_none(), "a child that does not end yields nothing");
        assert!(waited >= within, "the wait lasts the deadline: {waited:?}");
        assert!(!left_behind, "the child is killed and reaped");
    }

    /// If the child ends while a grandchild keeps its streams open, there is `None` after the
    /// deadline: the call returns and does not hang at the streams.
    #[test]
    fn streams_a_grandchild_keeps_open_yield_none_instead_of_a_standstill() {
        let dir = super::tempdir().expect("fixture: a directory");
        let pid_file = dir.path().join("grandchild.pid");
        let child = sh("sleep 30 & echo $! > \"$0\"")
            .arg(&pid_file)
            .spawn()
            .expect("fixture: sh starts");

        let output = output_within(child, Duration::from_millis(300));

        let grandchild: u32 = std::fs::read_to_string(&pid_file)
            .expect("fixture: the pid of the grandchild")
            .trim()
            .parse()
            .expect("fixture: a pid");
        end(grandchild);
        assert!(output.is_none(), "streams that stay open yield nothing");
    }

    /// A stream that is no pipe reads as empty; the other one arrives.
    #[test]
    fn a_stream_that_is_no_pipe_reads_as_empty() {
        let child = sh("echo out; echo err >&2")
            .stdout(Stdio::null())
            .spawn()
            .expect("fixture: sh starts");

        let output = output_within(child, Duration::from_secs(30)).expect("the child ends");

        assert_eq!(
            (
                output.status.code(),
                output.stdout.as_slice(),
                output.stderr.as_slice()
            ),
            (Some(0), &b""[..], &b"err\n"[..])
        );
    }

    /// `awaited` waits 180 s and names what for: if the wait gives nothing, the cell fails with
    /// exactly this message. The wait is handed in, so this cell does not wait at all.
    #[test]
    fn the_carrier_waits_180_s_and_names_what_did_not_finish() {
        let mut asked = None;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            awaited(
                |subject: u8, within: Duration| {
                    asked = Some((subject, within));
                    None::<()>
                },
                7,
                "the thing",
            )
        }));

        assert_eq!(asked, Some((7, Duration::from_secs(180))));
        assert_eq!(
            panic_message(outcome),
            "HANG: the thing did not finish within 180s"
        );
    }

    /// If the wait gives something, `awaited` hands it on unchanged.
    #[test]
    fn the_carrier_hands_on_what_the_wait_delivers() {
        assert_eq!(
            awaited(|subject: u8, _| Some(subject + 1), 7, "the thing"),
            8
        );
    }

    /// The deadline is below the one of the run for a cell, even if both streams stay open for one
    /// more deadline each after the end of the child: a cell whose child does not end says so
    /// itself before the run ends the cell.
    #[test]
    fn the_child_deadline_lies_below_the_limit_of_the_run() {
        let config =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/.config/nextest.toml"))
                .expect("fixture: the config of the run");
        let config: toml::Value = toml::from_str(&config).expect("fixture: the config parses");
        let slow = &config["profile"]["default"]["slow-timeout"];
        let period: u64 = slow["period"]
            .as_str()
            .and_then(|period| period.strip_suffix('s'))
            .and_then(|seconds| seconds.parse().ok())
            .expect("fixture: a period in seconds");
        let periods = slow["terminate-after"]
            .as_integer()
            .and_then(|periods| u64::try_from(periods).ok())
            .expect("fixture: a number of periods");

        assert!(
            super::CHILD_DEADLINE.as_secs() * 3 < period * periods,
            "{:?} three times over stays below {} s",
            super::CHILD_DEADLINE,
            period * periods
        );
    }

    /// `output_of` gives the end and the output of a child that ends.
    #[test]
    fn output_of_delivers_the_end_and_the_output_of_a_child_that_ends() {
        let child = sh("echo out; echo err >&2; exit 3")
            .spawn()
            .expect("fixture: sh starts");

        let output = output_of(child, "sh");

        assert_eq!(
            (
                output.status.code(),
                output.stdout.as_slice(),
                output.stderr.as_slice()
            ),
            (Some(3), &b"out\n"[..], &b"err\n"[..])
        );
    }

    /// A thread that does not end in time gives `None`; one that has ended gives its result or its
    /// panic.
    #[test]
    fn a_thread_is_joined_only_once_it_ended() {
        let slow = std::thread::spawn(|| std::thread::sleep(Duration::from_secs(2)));
        assert!(
            joined_within(slow, Duration::from_millis(100)).is_none(),
            "a running thread yields nothing"
        );
        let done = std::thread::spawn(|| 5u8);
        assert!(matches!(
            joined_within(done, Duration::from_secs(30)),
            Some(Ok(5))
        ));
        let failed = std::thread::spawn(|| -> u8 { panic!("fixture: the thread fails") });
        assert!(matches!(
            joined_within(failed, Duration::from_secs(30)),
            Some(Err(_))
        ));
    }

    /// `finished_within` names a thread that misses the deadline and one that ends in a panic;
    /// otherwise it gives the result.
    #[test]
    fn finished_within_names_a_thread_past_its_deadline_and_one_that_panicked() {
        let slow = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(2));
            0u8
        });
        let late = catch_unwind(AssertUnwindSafe(|| {
            finished_within(slow, Duration::from_millis(100), "the slow one")
        }));
        assert_eq!(
            panic_message(late),
            "HANG: the slow one did not end within 100ms"
        );

        let failed = std::thread::spawn(|| -> u8 { panic!("fixture: the thread fails") });
        let broken = catch_unwind(AssertUnwindSafe(|| {
            finished_within(failed, Duration::from_secs(30), "the failed one")
        }));
        assert_eq!(panic_message(broken), "the failed one ended in a panic");

        let quick = std::thread::spawn(|| 5u8);
        assert_eq!(
            finished_within(quick, Duration::from_secs(30), "the quick one"),
            5
        );
    }

    /// A thread in `Watched` gives its result or its panic, and if it misses the deadline of the
    /// caller, the message names it.
    #[test]
    fn a_watched_thread_delivers_its_result_its_panic_or_the_missed_deadline() {
        assert!(matches!(
            Watched::spawn(|| 5u8).join("the quick one"),
            Ok(5)
        ));
        let failed = Watched::spawn(|| -> u8 { panic!("fixture: the thread fails") });
        assert!(failed.join("the failed one").is_err());

        let slow = Watched::spawn(|| {
            std::thread::sleep(Duration::from_secs(2));
            0u8
        });
        let late = catch_unwind(AssertUnwindSafe(|| {
            slow.finished_within(Duration::from_millis(100), "the slow one")
        }));
        assert_eq!(
            panic_message(late),
            "HANG: the slow one did not end within 100ms"
        );
    }
}
