// The tests of `abort`, included via `#[path]` in `abort.rs` (`mod tests`; `super::` = `abort`):
// the core of the hook with the place, the flag, the watchdog and the target handed in, the form of
// the note, its reading and its removal.
//
// The hook as it is set, together with the end of the process, has its cells at the built program:
// - the report:
//   `cli_crash_at_boot_tests.rs::e2e_a_panic_in_the_daemon_names_its_reason_now_at_the_next_start_and_in_status`
// - the deadline:
//   `cli_crash_at_boot_tests.rs::e2e_a_panic_with_a_stalled_stderr_reader_ends_the_daemon_at_the_deadline`
// - the watchdog that does not start:
//   `cli_crash_at_boot_tests.rs::e2e_a_panic_without_a_watchdog_reports_nothing_and_ends_the_daemon_at_once`

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::report::{capture_direct, Stream};

/// The time in the notes below.
const TIME: &str = "2026-10-23T10:20:30Z";

fn stderr(line: &str) -> (Stream, String) {
    (Stream::Stderr, line.to_string())
}

/// With a target the core writes the note (run, kind, place, time) with mode 0600, also under an
/// open umask, then two lines with the place and the restart. The text of a panic never reaches it.
#[test]
fn the_core_writes_the_note_0600_and_two_lines_with_the_place() {
    use std::os::unix::fs::PermissionsExt;
    crate::persist::tests::open_umask();

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = NoteTarget {
        path: dir.path().join(NOTE_FILE),
        run: 7,
    };
    let reported = AtomicBool::new(false);

    let (first, lines) =
        capture_direct(|| report_panic("src/x.rs:1:2", &reported, || true, Some(&target), TIME));

    assert!(first, "the first panic reports");
    assert_eq!(
        lines,
        [
            stderr("fatal: the gateway stopped after an internal error (at src/x.rs:1:2)"),
            stderr("hint:  report this location; 'gateway start' starts it again"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&target.path).expect("the note"),
        format!("run:7;kind:internal_error;at:src/x.rs:1:2;time:{TIME}\n")
    );
    let mode = std::fs::metadata(&target.path)
        .expect("the note")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        reported.load(Ordering::SeqCst),
        "the first panic is reported"
    );
}

/// Without a target, so outside the daemon, the core names no restart.
#[test]
fn the_core_without_a_target_names_no_restart() {
    let reported = AtomicBool::new(false);

    let (first, lines) =
        capture_direct(|| report_panic("src/x.rs:1:2", &reported, || true, None, TIME));

    assert!(first, "the first panic reports");
    assert_eq!(
        lines,
        [
            stderr("fatal: the gateway stopped after an internal error (at src/x.rs:1:2)"),
            stderr("hint:  report this location"),
        ]
    );
}

/// Only the first panic reports. The second writes neither a note nor a line and says that it is
/// not the first; the note of the first stays.
#[test]
fn the_core_reports_only_the_first_panic() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = NoteTarget {
        path: dir.path().join(NOTE_FILE),
        run: 7,
    };
    let reported = AtomicBool::new(false);
    let (was_first, first) =
        capture_direct(|| report_panic("src/x.rs:1:2", &reported, || true, Some(&target), TIME));
    assert!(was_first, "the first panic reports");
    assert_eq!(first.len(), 2, "{first:?}");

    let (was_first, second) = capture_direct(|| {
        report_panic(
            "src/y.rs:3:4",
            &reported,
            || true,
            Some(&target),
            "2026-10-23T11:00:00Z",
        )
    });

    assert!(!was_first, "a later panic does not report");
    assert!(second.is_empty(), "{second:?}");
    assert_eq!(
        std::fs::read_to_string(&target.path).expect("the note"),
        format!("run:7;kind:internal_error;at:src/x.rs:1:2;time:{TIME}\n")
    );
}

/// If the watchdog of the first panic does not start, the core reports nothing, neither a note nor
/// a line, and says that it is the first. A later one starts no watchdog.
#[test]
fn the_core_reports_nothing_when_the_watchdog_of_the_first_panic_cannot_start() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = NoteTarget {
        path: dir.path().join(NOTE_FILE),
        run: 7,
    };
    let reported = AtomicBool::new(false);
    let starts = std::cell::Cell::new(0);
    let start_watchdog = |started: bool| {
        starts.set(starts.get() + 1);
        started
    };

    let (first, lines) = capture_direct(|| {
        report_panic(
            "src/x.rs:1:2",
            &reported,
            || start_watchdog(false),
            Some(&target),
            TIME,
        )
    });
    assert!(first, "a first panic without a watchdog is still the first");
    assert!(lines.is_empty(), "{lines:?}");
    assert!(!target.path.exists(), "no note without a watchdog");

    let (later, lines) = capture_direct(|| {
        report_panic(
            "src/y.rs:3:4",
            &reported,
            || start_watchdog(true),
            Some(&target),
            TIME,
        )
    });
    assert!(!later, "a later panic does not report");
    assert!(lines.is_empty(), "{lines:?}");
    assert!(!target.path.exists(), "a later panic writes no note");
    assert_eq!(starts.get(), 1, "only the first panic starts a watchdog");
}

/// If the note cannot be written, as a file is at its place already, the core still names the place
/// of the panic; the file stays as it is.
#[test]
fn the_core_names_the_place_when_the_note_cannot_be_written() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let target = NoteTarget {
        path: dir.path().join(NOTE_FILE),
        run: 7,
    };
    std::fs::write(&target.path, "already there\n").expect("fixture: a file at its place");
    let reported = AtomicBool::new(false);

    let (first, lines) =
        capture_direct(|| report_panic("src/x.rs:1:2", &reported, || true, Some(&target), TIME));

    assert!(first, "the first panic reports");
    assert_eq!(
        lines,
        [
            stderr("fatal: the gateway stopped after an internal error (at src/x.rs:1:2)"),
            stderr("hint:  report this location; 'gateway start' starts it again"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&target.path).expect("the file"),
        "already there\n"
    );
}

/// A place consists of printable ASCII but `;`. Every other character (a space, `;`, a control
/// character, one outside ASCII) becomes one `?` each.
#[test]
fn a_place_keeps_printable_ascii_and_marks_every_other_character() {
    assert_eq!(place_of("src/proxy.rs", 12, 34), "src/proxy.rs:12:34");
    assert_eq!(
        place_of("src/a b;c\u{1b}\u{e4}.rs", 1, 2),
        "src/a?b?c??.rs:1:2"
    );
}

/// Exactly [`MAX_PLACE_CHARS`] characters stay whole. With one more the start goes; the end of the
/// file name, the line and the column stay.
#[test]
fn a_place_over_its_limit_keeps_its_end() {
    let file = "a".repeat(MAX_PLACE_CHARS - ":1:2".len());
    assert_eq!(place_of(&file, 1, 2), format!("{file}:1:2"));

    let longer = format!("b{file}");
    let place = place_of(&longer, 1, 2);
    assert_eq!(place, format!("{file}:1:2"));
    assert_eq!(place.chars().count(), MAX_PLACE_CHARS);
}

/// A note reads back as the core writes it, and it belongs to its own run alone.
#[test]
fn a_note_reads_back_as_written_and_belongs_to_its_run_only() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    std::fs::write(
        dir.path().join(NOTE_FILE),
        note_line(7, "src/x.rs:1:2", TIME),
    )
    .expect("fixture: the note");

    let note = match read_note(dir.path()) {
        Ok(NoteFile::Valid(note)) => note,
        other => panic!("a valid note: {other:?}"),
    };

    assert_eq!(
        note,
        AbortNote {
            run: 7,
            place: "src/x.rs:1:2".to_string(),
            time: TIME.to_string(),
        }
    );
    assert!(note.belongs_to(7));
    assert!(!note.belongs_to(6) && !note.belongs_to(8));
    assert_eq!((note.place(), note.time()), ("src/x.rs:1:2", TIME));
}

/// The longest note, with the largest run and the longest place, is within the read limit and reads
/// back.
#[test]
fn the_longest_note_fits_the_read_limit() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let place = "a".repeat(MAX_PLACE_CHARS);
    let line = note_line(u64::MAX, &place, TIME);
    assert!(line.len() as u64 <= MAX_NOTE_BYTES, "{}", line.len());
    std::fs::write(dir.path().join(NOTE_FILE), line).expect("fixture: the note");

    assert_eq!(
        read_note(dir.path()),
        Ok(NoteFile::Valid(AbortNote {
            run: u64::MAX,
            place,
            time: TIME.to_string(),
        }))
    );
}

/// Without a file the note is absent. Everything out of form is unusable and never a note:
/// - too large, no UTF-8, no line end or two, a directory
/// - another kind, one field more
/// - an empty place, one with a control character, one that is too long
/// - a run with a sign or a space, without digits, beyond `u64`
/// - a time out of form
#[test]
fn read_note_tells_an_absent_note_from_a_file_that_is_no_note() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(NOTE_FILE);
    assert_eq!(read_note(dir.path()), Ok(NoteFile::Absent));

    let valid = note_line(7, "src/x.rs:1:2", TIME);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("too large", vec![b'a'; MAX_NOTE_BYTES as usize + 1]),
        (
            "not UTF-8",
            [
                b"run:7;kind:internal_error;at:src/x".as_slice(),
                &[0xff],
                format!(".rs:1:2;time:{TIME}\n").as_bytes(),
            ]
            .concat(),
        ),
        ("no line end", valid.trim_end().as_bytes().to_vec()),
        ("two line ends", format!("{valid}\n").into_bytes()),
        (
            "another kind",
            valid.replace("internal_error", "other").into_bytes(),
        ),
        (
            "an extra field",
            valid.replace(";time:", ";extra:x;time:").into_bytes(),
        ),
        ("an empty place", note_line(7, "", TIME).into_bytes()),
        (
            "a place with a control character",
            note_line(7, "src/x\u{1b}.rs:1:2", TIME).into_bytes(),
        ),
        (
            "a place over its limit",
            note_line(7, &"a".repeat(MAX_PLACE_CHARS + 1), TIME).into_bytes(),
        ),
        (
            "a signed run",
            valid.replace("run:7", "run:+7").into_bytes(),
        ),
        (
            "a run with space",
            valid.replace("run:7", "run: 7").into_bytes(),
        ),
        ("an empty run", valid.replace("run:7", "run:").into_bytes()),
        (
            "a run beyond u64",
            valid
                .replace("run:7", "run:18446744073709551616")
                .into_bytes(),
        ),
        (
            "a time out of form",
            note_line(7, "src/x.rs:1:2", "2026-13-01T00:00:00Z").into_bytes(),
        ),
        (
            "a time with an offset",
            note_line(7, "src/x.rs:1:2", "2026-10-23T10:20:30+00:00").into_bytes(),
        ),
    ];
    for (case, bytes) in cases {
        std::fs::write(&path, bytes).expect("fixture: the file");
        assert_eq!(read_note(dir.path()), Ok(NoteFile::Unusable), "{case}");
    }

    std::fs::remove_file(&path).expect("fixture: the file goes");
    std::fs::create_dir(&path).expect("fixture: a directory");
    assert_eq!(read_note(dir.path()), Ok(NoteFile::Unusable), "a directory");
}

/// A note that cannot be read is an error with its cause, never "absent".
///
/// Fixture trap: for root the permissions do not hold, and the read succeeds.
#[test]
fn read_note_reports_a_note_it_cannot_read_as_an_error() {
    use std::os::unix::fs::PermissionsExt;

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(NOTE_FILE);
    std::fs::write(&path, note_line(7, "src/x.rs:1:2", TIME)).expect("fixture: the note");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: an unreadable note");

    let err = read_note(dir.path()).expect_err("an unreadable note is never absent");

    let canonical = std::fs::canonicalize(&path).expect("fixture: the note");
    assert_eq!(
        err,
        format!(
            "abort note: open: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EACCES),
            canonical.display()
        )
    );
}

/// A note that is there goes; an absent one is no error.
#[test]
fn remove_note_removes_a_note_and_accepts_its_absence() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    assert!(
        remove_note(dir.path()).is_ok(),
        "an absent note is no error"
    );

    std::fs::write(dir.path().join(NOTE_FILE), "any\n").expect("fixture: a note");
    assert!(remove_note(dir.path()).is_ok());
    assert!(!dir.path().join(NOTE_FILE).exists());
}

/// `arm` removes the note of an earlier run; if it cannot, it returns the error.
///
/// Fixture trap: `arm` sets the target of the process once, so the cell checks only the removal.
/// The cell of the report at the built program (in the head of this file) checks the binding to the
/// run.
#[test]
fn arm_removes_the_note_of_an_earlier_run_and_refuses_one_it_cannot_remove() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    std::fs::write(
        dir.path().join(NOTE_FILE),
        note_line(2, "src/x.rs:1:2", TIME),
    )
    .expect("fixture: the note of an earlier run");
    assert!(arm(dir.path(), 3).is_ok());
    assert!(!dir.path().join(NOTE_FILE).exists());

    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    std::fs::create_dir(dir.path().join(NOTE_FILE)).expect("fixture: a directory");
    let err = arm(dir.path(), 3).expect_err("a directory cannot be removed as a note");
    assert_eq!(err.raw_os_error(), Some(libc::EISDIR));
}
