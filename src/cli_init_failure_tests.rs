//! `gateway init` that fails at one of its writes: it takes its files back, leaves the files of
//! others alone, and the next `init` succeeds; `config.toml` appears whole or not at all.
//! Included via `#[path]` in `cli_init.rs` (`mod failure_tests`; `super::` = `cli_init`).

use super::tests::test_line_reader;
use super::*;
use crate::audit::AUDIT_ANCHOR_FILE;
use crate::cli::test_helpers::{abs, private_tempdir};
use crate::persist::{with_dir_sync_hook, with_rename_hook};
use crate::report::{capture_direct, Stream};
use crate::test_support::{entry_names, with_file_size_limit};

/// The files of `init` in the order in which it writes them.
const WRITTEN: [&str; 7] = [
    KEY_ROOT_FILE,
    POLICY_FILE,
    KILL_SWITCH_SIG_FILE,
    KILL_SWITCH_FILE,
    AUDIT_FILE,
    AUDIT_ANCHOR_FILE,
    CONFIG_FILE,
];

/// The hint of an `init` that failed if the home is empty afterwards.
const RUN_IT_AGAIN: &str =
    "hint:  it left no file behind - once the cause is fixed, run 'gateway init' again";

/// The hint of an `init` that failed if `left` is still in the home `home` afterwards.
fn move_it_out(home: &Path, left: &str) -> String {
    format!(
        "hint:  move what is left out of the gateway home, then run 'gateway init' again: {}",
        home.join(left).display()
    )
}

/// `init` in the home `home` with the secrets of the fixture: its exit code and its lines on
/// stderr.
fn init_in(home: &Path) -> (i32, Vec<String>) {
    let (code, lines) = capture_direct(|| {
        cmd_init(
            abs(home),
            |_| Ok(crate::secret_store::tests::test_stable_pass()),
            test_line_reader,
            crate::secret_store::RandomSource::os(),
            false,
        )
    });
    let said = lines
        .into_iter()
        .filter(|(stream, _)| *stream == Stream::Stderr)
        .map(|(_, line)| line)
        .collect();
    (code, said)
}

/// The home `home` is empty, and an `init` in it succeeds and writes all its files.
fn assert_ready_for_the_next_init(home: &Path, what: &str) {
    assert!(
        entry_names(home).is_empty(),
        "{what}: no file is left: {:?}",
        entry_names(home)
    );
    let (code, lines) = init_in(home);
    assert_eq!(code, 0, "{what}: the next init: {lines:?}");
    let mut expected = WRITTEN;
    expected.sort_unstable();
    assert_eq!(entry_names(home), expected, "{what}: the files of the next");
}

/// The error of a directory that cannot be synced.
fn sync_refusal() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::EIO)
}

/// Wherever `init` fails after it has written a file, it names the cause, takes every file back
/// that it wrote and says so; the next `init` in the same home succeeds. Fixture: for each file in
/// turn the sync of its directory entry fails, so this file and all before it are there.
#[test]
fn a_failed_init_takes_its_files_back_and_the_next_one_succeeds() {
    for file in WRITTEN {
        let dir = private_tempdir();
        let refuse = move |path: &Path| {
            if path.ends_with(file) {
                Err(sync_refusal())
            } else {
                Ok(())
            }
        };

        let (code, lines) = with_dir_sync_hook(refuse, || init_in(dir.path()));

        assert_eq!(code, 1, "{file}: {lines:?}");
        let [error, hint] = lines.as_slice() else {
            panic!("{file}: an error and a hint: {lines:?}");
        };
        assert!(
            error.starts_with("error: ") && error.contains(&sync_refusal().to_string()),
            "{file}: {error}"
        );
        assert_eq!(hint, RUN_IT_AGAIN, "{file}");
        assert_ready_for_the_next_init(dir.path(), file);
    }
}

/// A file of `init` that could only be written in part is taken back too. Fixture:
/// `test_support::with_file_size_limit` cuts the write of the root file (117 bytes) before its
/// first and before its last byte, and with exactly its length the write of the policy.
#[test]
fn an_init_cut_short_in_the_middle_of_a_file_leaves_no_part_of_it() {
    let cause = std::io::Error::from_raw_os_error(libc::EFBIG);
    for (limit, file) in [(0, KEY_ROOT_FILE), (116, KEY_ROOT_FILE), (117, POLICY_FILE)] {
        let dir = private_tempdir();

        let (code, lines) = with_file_size_limit(limit, || init_in(dir.path()));

        assert_eq!(code, 1, "{limit}: {lines:?}");
        let [error, hint] = lines.as_slice() else {
            panic!("{limit}: an error and a hint: {lines:?}");
        };
        let at = format!("write: {cause} (path: {})", dir.path().join(file).display());
        assert!(error.ends_with(&at), "{limit}: {error}");
        assert_eq!(hint, RUN_IT_AGAIN, "{limit}");
        assert_ready_for_the_next_init(dir.path(), &format!("{limit}"));
    }
}

/// What somebody else puts into the home while `init` writes stays as it is: `init` fails at it and
/// takes back only its own files; the hint names what is still there. Fixture: the foreign file
/// appears after the check that the home is empty, at the sync after the file `at`.
#[test]
fn a_failed_init_leaves_the_file_of_somebody_else_alone() {
    for (at, foreign) in [
        (KEY_ROOT_FILE, POLICY_FILE),
        (AUDIT_ANCHOR_FILE, CONFIG_FILE),
    ] {
        let dir = private_tempdir();
        let place = dir.path().join(foreign);
        let put = place.clone();
        let hook = move |path: &Path| {
            if path.ends_with(at) {
                std::fs::write(&put, b"of somebody else").expect("fixture: the foreign file");
            }
            Ok(())
        };

        let (code, lines) = with_dir_sync_hook(hook, || init_in(dir.path()));

        assert_eq!(code, 1, "{foreign}: {lines:?}");
        let [error, hint] = lines.as_slice() else {
            panic!("{foreign}: an error and a hint: {lines:?}");
        };
        assert!(
            error.contains(&place.display().to_string()),
            "{foreign}: the error names the file: {error}"
        );
        assert_eq!(*hint, move_it_out(dir.path(), foreign));
        assert_eq!(entry_names(dir.path()), [foreign], "only the foreign file");
        assert_eq!(
            std::fs::read(&place).expect("the foreign file reads"),
            b"of somebody else",
            "{foreign}: its content stays"
        );
    }
}

/// The root file of another `init` that was faster stays: this one fails at it, and there is
/// nothing for it to take back. Fixture: the other root file is there before the first write, as if
/// it had come right after the check that the home is empty.
#[test]
fn an_init_that_loses_against_another_one_takes_nothing_back() {
    let dir = private_tempdir();
    let root = dir.path().join(KEY_ROOT_FILE);
    std::fs::write(&root, b"of the other init").expect("fixture: the other root file");
    let mut written = Vec::new();

    let refused =
        write_init_files(dir.path(), &super::tests::test_plan(), &mut written).map(|_| ());

    let cause = std::io::Error::from_raw_os_error(libc::EEXIST);
    assert_eq!(
        refused,
        Err(format!(
            "cannot write {KEY_ROOT_FILE}: open: {cause} (path: {})",
            root.display()
        ))
    );
    assert!(written.is_empty(), "nothing is its own: {written:?}");
    assert_eq!(
        std::fs::read(&root).expect("the other root file reads"),
        b"of the other init"
    );
}

/// If the file that failed cannot be removed again, the error says that it stays and why. Fixture:
/// at the sync that fails there is a directory in the place of the root file.
#[test]
fn a_file_that_cannot_be_removed_again_is_named_with_the_reason() {
    let dir = private_tempdir();
    let root = dir.path().join(KEY_ROOT_FILE);
    let swapped = root.clone();
    let hook = move |_: &Path| {
        std::fs::remove_file(&swapped).expect("fixture: the root file is there");
        std::fs::create_dir(&swapped).expect("fixture: a directory in its place");
        Err(sync_refusal())
    };

    let refused = with_dir_sync_hook(hook, || write_file_0600(&root, b"x"));

    let place = root.display();
    let stays = std::io::Error::from_raw_os_error(libc::EISDIR);
    assert_eq!(
        refused,
        Err(format!(
            "fsync dir: {} (path: {place}); the file stays: {stays} (path: {place})",
            sync_refusal()
        ))
    );
}

/// `config.toml`, whose presence says that `init` is complete, appears in one step and with its
/// whole content: at the moment of its rename nothing is at its place yet, and the temp file has
/// all of it.
#[test]
fn config_toml_appears_in_one_step_with_its_whole_content() {
    let dir = private_tempdir();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let note = std::rc::Rc::clone(&seen);
    let hook = move |from: &Path, to: &Path| {
        if to.ends_with(CONFIG_FILE) {
            let there = to.symlink_metadata().is_ok();
            let content = std::fs::read_to_string(from).expect("the temp file reads");
            note.borrow_mut().push((there, content));
        }
    };

    let (code, lines) = with_rename_hook(hook, || init_in(dir.path()));

    assert_eq!(code, 0, "{lines:?}");
    let whole = crate::config::to_toml(&default_config());
    assert_eq!(*seen.borrow(), [(false, whole)]);
}

/// A `config.toml` that somebody else puts there at the last moment is not from this `init` either:
/// it stays, everything else is taken back, and the hint names it. Fixture: right before the rename
/// the foreign file appears and the temp file goes, so the rename fails. Fixture trap: in this
/// order, or the foreign file could get the inode of the temp file, and the rename would count.
#[test]
fn a_failed_init_leaves_a_config_that_appears_at_the_last_moment_alone() {
    let dir = private_tempdir();
    let hook = |from: &Path, to: &Path| {
        if to.ends_with(CONFIG_FILE) {
            std::fs::write(to, b"of somebody else").expect("fixture: the foreign file");
            std::fs::remove_file(from).expect("fixture: the temp file is there");
        }
    };

    let (code, lines) = with_rename_hook(hook, || init_in(dir.path()));

    assert_eq!(code, 1, "{lines:?}");
    let place = dir.path().join(CONFIG_FILE);
    let cause = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert_eq!(
        lines,
        [
            format!("error: cannot write {}: {cause}", place.display()),
            move_it_out(dir.path(), CONFIG_FILE)
        ]
    );
    assert_eq!(entry_names(dir.path()), [CONFIG_FILE]);
    assert_eq!(
        std::fs::read(&place).expect("the foreign file reads"),
        b"of somebody else"
    );
}

/// Whichever file `init` cannot take back, the hint names it with its path, and the others are
/// gone. Fixture: for each file in turn there is a directory in its place at the sync of its entry,
/// which fails.
#[test]
fn a_failed_init_names_what_it_could_not_take_back() {
    for file in WRITTEN {
        let dir = private_tempdir();
        let hook = move |path: &Path| {
            if !path.ends_with(file) {
                return Ok(());
            }
            std::fs::remove_file(path).expect("fixture: the file is there");
            std::fs::create_dir(path).expect("fixture: a directory in its place");
            Err(sync_refusal())
        };

        let (code, lines) = with_dir_sync_hook(hook, || init_in(dir.path()));

        assert_eq!(code, 1, "{file}: {lines:?}");
        assert_eq!(lines.last(), Some(&move_it_out(dir.path(), file)));
        assert_eq!(entry_names(dir.path()), [file]);
    }
}

/// The last file is taken back first. If the process ends on the way, `config.toml` is never there
/// without the others, and as long as one of them is there, so is the root file, which
/// `gateway reset` needs. A file that cannot be removed does not end it.
#[test]
fn the_last_file_is_taken_back_first() {
    let mut removed = Vec::new();
    take_back(Path::new("/home"), &WRITTEN, |path| {
        removed.push(path.to_path_buf());
        Err(sync_refusal())
    });
    let mut expected = WRITTEN.map(|file| Path::new("/home").join(file));
    expected.reverse();
    assert_eq!(removed, expected);
}

/// The hint names everything that is left, sorted by name and separated by a comma. A path with a
/// control character is quoted with its escapes (`INVARIANTS` I-26), so a foreign name does not
/// reach the terminal as it is. Fixture: the names are created in their order, in which a directory
/// does not give them out.
#[test]
fn the_hint_names_everything_that_is_left() {
    let dir = private_tempdir();
    let names = ["a", "b", "c\u{1b}[2J", "d", "e", "f", "g", "h"];
    for name in names {
        std::fs::write(dir.path().join(name), b"").expect("fixture: a file");
    }

    let home = dir.path().display();
    let named = names.map(|name| match name {
        "c\u{1b}[2J" => format!("\"{home}/c\\u{{1b}}[2J\""),
        plain => format!("{home}/{plain}"),
    });
    assert_eq!(
        next_try(dir.path()),
        format!(
            "move what is left out of the gateway home, then run 'gateway init' again: {}",
            named.join(", ")
        )
    );
}

/// If the home cannot be read after an `init` that failed, the hint says so and claims nothing
/// about what is in it.
#[test]
fn a_home_that_cannot_be_read_after_a_failed_init_is_not_called_empty() {
    let dir = private_tempdir();
    let gone = dir.path().join("gone");
    let cause = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert_eq!(
        next_try(&gone),
        format!(
            "cannot read {}: {cause} - it has to be empty before 'gateway init' runs again",
            gone.display()
        )
    );
}
