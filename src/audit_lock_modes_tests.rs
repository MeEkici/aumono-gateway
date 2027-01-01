//! The audit lock when saving: `merge_and_save` takes it, but not a second time in held mode, and
//! each file has its own lock; taking it without waiting tells "busy" from "failed", and a chain
//! under its lock or taken out of it keeps held mode as long as the lock lives.
//! Included via `#[path]` in `audit_tests.rs` (`mod lock_modes`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

/// The error of a save that finds a directory in place of the lock file.
fn lock_path_is_a_directory() -> SaveError {
    SaveError::Unwritten(AuditError::IoError(format!(
        "cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    )))
}

/// Without holding the audit lock, `merge_and_save` takes it before it writes.
/// Fixture trap: the lock file is a directory: taking the lock fails at opening it, and not taking
/// it would write.
#[test]
fn merge_and_save_takes_the_audit_lock_before_it_writes() {
    let dir = crate::test_support::tempdir().expect("persist lock: tempdir");
    let path = dir.path().join("audit.json");
    std::fs::create_dir(dir.path().join("audit.json.lock"))
        .expect("persist lock: lock path as a directory");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("persist lock: append");

    let err = chain
        .merge_and_save(&path)
        .expect_err("a persist without the audit lock must not reach the disk");

    assert_eq!(err, lock_path_is_a_directory());
    assert!(!path.exists(), "the chain must not reach the disk");
}

/// Both ways to take the audit lock refuse at once what is no regular file in the place of the lock
/// file, and name it; where a symlink leads, nothing appears and nothing changes.
/// Fixture trap: an open that waits at a FIFO never returns; `without_hanging` ends the cell then.
#[test]
fn both_ways_to_the_audit_lock_refuse_what_is_no_regular_file() {
    use crate::persist::tests::{beside, no_regular_file, without_hanging, NO_REGULAR_FILES};
    for (what, put) in NO_REGULAR_FILES {
        for waits in [false, true] {
            let dir = crate::test_support::tempdir().expect("no regular file: tempdir");
            let path = dir.path().join("audit.json");
            let lock_path = dir.path().join("audit.json.lock");
            put(&lock_path);
            let target_before = std::fs::read(beside(&lock_path)).ok();

            let refused = without_hanging(what, move || {
                if waits {
                    AuditStore::acquire_audit_lock_blocking(&path)
                        .map(drop)
                        .map_err(|e| e.to_string())
                } else {
                    AuditStore::acquire_audit_lock(&path)
                        .map(drop)
                        .map_err(|e| e.to_string())
                }
            });

            let reason = no_regular_file(&lock_path);
            assert_eq!(
                refused,
                Err(format!("I/O error: cannot open audit.json.lock: {reason}")),
                "{what}, waits: {waits}"
            );
            assert_eq!(
                std::fs::read(beside(&lock_path)).ok(),
                target_before,
                "{what}, waits: {waits}: the target of a symlink stays"
            );
        }
    }
}

/// In held mode saving does not take the lock again: it succeeds even if the lock path has become
/// unusable.
/// Fixture trap: the lock path becomes a directory AFTER the lock is taken: the held lock stays
/// (the open file description), and taking it again fails at opening it.
#[test]
fn held_mode_persists_without_taking_the_lock_again() {
    let dir = crate::test_support::tempdir().expect("held: tempdir");
    let path = dir.path().join("audit.json");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("held: append");
    let mut held = chain.lock_blocking(&path).expect("held: take the lock");
    let lock_path = dir.path().join("audit.json.lock");
    std::fs::remove_file(&lock_path).expect("held: remove the lock file");
    std::fs::create_dir(&lock_path).expect("held: lock path as a directory");

    held.merge_and_save(&path)
        .expect("held mode must not take the lock again");
    drop(held);

    let disk = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("held: reload");
    assert_eq!(disk.records().len(), 1, "the chain reached the disk");
}

/// Held mode counts only for the file of its lock: saving to another file takes the lock of that
/// file.
/// Fixture trap: the lock path of the other file is a directory: taking that lock fails at opening
/// it, and not taking it would write.
#[test]
fn held_mode_for_one_file_takes_the_lock_of_another() {
    let dir = crate::test_support::tempdir().expect("other file: tempdir");
    let held_path = dir.path().join("held.json");
    let other_path = dir.path().join("other.json");
    std::fs::create_dir(dir.path().join("other.json.lock"))
        .expect("other file: lock path as a directory");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("other file: append");
    let mut held = chain
        .lock_blocking(&held_path)
        .expect("other file: take the lock");

    let err = held
        .merge_and_save(&other_path)
        .expect_err("another file must take its own lock");

    assert_eq!(
        err,
        lock_path_is_a_directory(),
        "the persist fails at the lock of the other file"
    );
    assert!(
        !other_path.exists(),
        "the chain must not reach the other file"
    );
}

/// After held mode ends, the next save takes the lock itself again. A held chain that is asked for
/// the lock once more, waiting or not, does not take it a second time, and when that inner mode
/// ends, the outer one counts again.
/// Fixture trap: as in `held_mode_persists_without_taking_the_lock_again`.
#[test]
fn held_mode_ends_with_its_guard_and_restores_the_outer_one() {
    let dir = crate::test_support::tempdir().expect("guard: tempdir");
    let path = dir.path().join("audit.json");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("guard: append init");

    {
        let mut outer = chain.lock_blocking(&path).expect("guard: take the lock");
        let lock_path = dir.path().join("audit.json.lock");
        std::fs::remove_file(&lock_path).expect("guard: remove the lock file");
        std::fs::create_dir(&lock_path).expect("guard: lock path as a directory");
        {
            let mut inner = outer
                .lock_blocking(&path)
                .expect("the inner mode does not take the lock again");
            inner
                .merge_and_save(&path)
                .expect("the inner mode holds the lock");
        }
        {
            let mut inner = outer
                .try_lock(&path)
                .expect("the inner mode does not take the lock again without waiting");
            inner
                .merge_and_save(&path)
                .expect("the inner mode without waiting holds the lock");
        }
        outer
            .append(&test_event(EventKind::GatewayStarted, "hash_init"))
            .expect("guard: append started");
        outer
            .merge_and_save(&path)
            .expect("the outer mode holds the lock after the inner one ends");
    }
    chain
        .append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("guard: append allow");
    let err = chain
        .merge_and_save(&path)
        .expect_err("after the guard the persist takes the lock again");

    assert_eq!(err, lock_path_is_a_directory());
}

/// If someone else holds the lock, taking it without waiting fails at once and says so, for a chain
/// as well as for the lock without a chain.
/// Fixture trap: a second file description of the same process holds the lock (flock counts per
/// description); both attempts run in a thread with a deadline, so one that waits makes the cell
/// fail instead of hang.
#[test]
fn a_lock_held_elsewhere_fails_each_lock_without_waiting_at_once() {
    let dir = crate::test_support::tempdir().expect("nowait: tempdir");
    let path = dir.path().join("audit.json");
    let elsewhere = AuditLock::acquire_blocking(&path).expect("nowait: hold the lock elsewhere");

    let (tx, rx) = std::sync::mpsc::channel();
    let thread_path = path.clone();
    std::thread::spawn(move || {
        let mut chain = KeyedChain::new(&ROT_TEST_KEY);
        let chain_result = chain.try_lock(&thread_path).map(drop);
        let lock_result = AuditLock::try_acquire(&thread_path).map(drop);
        tx.send((chain_result, lock_result))
            .expect("nowait: the cell waits for the results");
    });
    let (chain_result, lock_result) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("each lock without waiting returns at once");
    drop(elsewhere);

    for (taker, result) in [("chain", chain_result), ("lock", lock_result)] {
        let err = result.expect_err("a lock held elsewhere is not taken");
        assert!(
            matches!(err, TryLockError::Busy),
            "{taker}: the busy arm, got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "audit lock held by another process",
            "{taker}: the lock names its holder"
        );
        assert_eq!(
            err.hint(),
            Some("run the command again when the other process has finished"),
            "{taker}: what helps"
        );
    }
}

/// Trying for a while: a lock that is free is taken at the first try, without a pause; one that gets
/// free is taken at the first try after that; one that stays held is given up at the end of the
/// wait, not a moment before; and one that cannot be taken for another reason ends at once, also
/// after a try that found it held. Between two tries there is exactly one pause.
/// The cell sets the clock: only a pause moves it, by its own length or by the step of the case.
#[test]
fn trying_for_a_while_ends_with_the_lock_with_its_failure_or_with_the_wait() {
    use super::super::chain::{soon, LOCK_PAUSE, LOCK_WAIT};
    use std::cell::{Cell, RefCell};
    use std::time::{Duration, Instant};

    const NANO: Duration = Duration::from_nanos(1);
    let busy = || Err::<u8, _>(TryLockError::Busy);
    let failed = || Err(TryLockError::Failed(LockError::for_test("x")));
    // The outcome in words, the number of tries and the pauses, for the tries `tries`; after the
    // last one the lock stays held. Each pause moves the clock by `step`.
    let run = |tries: Vec<Result<u8, TryLockError>>, step: Duration| {
        let clock = Cell::new(Instant::now());
        let left = RefCell::new(tries.into_iter());
        let (count, pauses) = (Cell::new(0), RefCell::new(Vec::new()));
        let outcome = soon(
            || {
                count.set(count.get() + 1);
                left.borrow_mut().next().unwrap_or_else(busy)
            },
            || clock.get(),
            |pause| {
                pauses.borrow_mut().push(pause);
                clock.set(clock.get() + step);
            },
        );
        let said = outcome.map_err(|e| e.to_string());
        (said, count.get(), pauses.into_inner())
    };
    let held = Err("audit lock held by another process".to_owned());
    let broken = Err("I/O error: x".to_owned());

    assert_eq!(
        run(vec![Ok(7)], LOCK_PAUSE),
        (Ok(7), 1, vec![]),
        "a free lock"
    );
    assert_eq!(
        run(vec![busy(), busy(), Ok(7)], LOCK_PAUSE),
        (Ok(7), 3, vec![LOCK_PAUSE; 2]),
        "a lock that gets free"
    );
    assert_eq!(
        run(vec![failed()], LOCK_PAUSE),
        (broken.clone(), 1, vec![]),
        "a failure at once"
    );
    assert_eq!(
        run(vec![busy(), failed()], LOCK_PAUSE),
        (broken, 2, vec![LOCK_PAUSE]),
        "a failure after a try that found it held"
    );
    assert_eq!(
        run(vec![busy()], LOCK_WAIT),
        (held.clone(), 2, vec![LOCK_PAUSE]),
        "exactly at the end of the wait it is given up"
    );
    assert_eq!(
        run(vec![busy()], LOCK_WAIT - NANO),
        (held, 3, vec![LOCK_PAUSE; 2]),
        "a moment before the end it goes on"
    );
}

/// If the lock path cannot be opened, taking the lock without waiting fails with the cause and does
/// not call it busy, for a chain as well as for the lock without a chain.
/// Fixture trap: the lock path is a directory.
#[test]
fn a_lock_that_cannot_be_opened_fails_each_lock_without_waiting_as_failed() {
    let dir = crate::test_support::tempdir().expect("failed: tempdir");
    let path = dir.path().join("audit.json");
    std::fs::create_dir(dir.path().join("audit.json.lock"))
        .expect("failed: lock path as a directory");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    let results = [
        ("chain", chain.try_lock(&path).map(drop)),
        ("lock", AuditLock::try_acquire(&path).map(drop)),
    ];

    for (taker, result) in results {
        let err = result.expect_err("a lock that cannot be opened is not taken");
        assert!(
            matches!(err, TryLockError::Failed(_)),
            "{taker}: the failed arm, got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "I/O error: cannot open audit.json.lock: {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ),
            "{taker}: the cause is named"
        );
        assert_eq!(err.hint(), None, "{taker}: another try would end the same");
    }
}

/// A chain that the lock loads, with or without the tail anchor, or that is handed to it is in held
/// mode: saving it does not take the lock again.
/// Fixture trap: as in `held_mode_persists_without_taking_the_lock_again`.
#[test]
fn a_chain_under_the_audit_lock_persists_without_taking_it_again() {
    let dir = crate::test_support::tempdir().expect("locked: tempdir");
    let path = dir.path().join("audit.json");
    let mut seed = KeyedChain::new(&ROT_TEST_KEY);
    seed.append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("locked: append init");
    seed.save_to_file(&path).expect("locked: seed save");
    let mut lock = AuditLock::acquire_blocking(&path).expect("locked: take the lock");
    let lock_path = dir.path().join("audit.json.lock");
    std::fs::remove_file(&lock_path).expect("locked: remove the lock file");
    std::fs::create_dir(&lock_path).expect("locked: lock path as a directory");

    let mut loaded = lock
        .load(&ROT_TEST_KEY)
        .expect("locked: load under the lock");
    loaded
        .append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("locked: append started");
    loaded
        .merge_and_save(&path)
        .expect("a loaded chain does not take the lock again");
    drop(loaded);

    let mut unanchored = lock
        .load_without_tail_anchor(&ROT_TEST_KEY)
        .expect("locked: load without the tail anchor");
    unanchored
        .append(&test_event(EventKind::PolicyAllow, "hash_init"))
        .expect("locked: append allow");
    unanchored
        .merge_and_save(&path)
        .expect("a chain loaded without the tail anchor does not take the lock again");
    drop(unanchored);

    let mut handed = lock.hold(seed);
    handed
        .merge_and_save(&path)
        .expect("a handed chain does not take the lock again");
    drop(handed);

    let disk = KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("locked: reload");
    assert_eq!(disk.records().len(), 3, "each persist reached the disk");
}

/// Taken out of the lock with `into_chain`, the chain keeps held mode as long as the lock lives;
/// after that, saving takes the lock again.
/// Fixture trap: the lock path is a directory once the lock is taken: taking it again fails at
/// opening it, and not taking it would write.
#[test]
fn a_chain_out_of_the_audit_lock_keeps_the_mode_while_the_lock_lives() {
    let dir = crate::test_support::tempdir().expect("released: tempdir");
    let path = dir.path().join("audit.json");
    let mut lock = AuditLock::acquire_blocking(&path).expect("released: take the lock");
    let mut chain = lock.hold(KeyedChain::new(&ROT_TEST_KEY)).into_chain();
    let lock_path = dir.path().join("audit.json.lock");
    std::fs::remove_file(&lock_path).expect("released: remove the lock file");
    std::fs::create_dir(&lock_path).expect("released: lock path as a directory");
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("released: append init");
    chain
        .merge_and_save(&path)
        .expect("under the living lock the persist does not take it again");
    drop(lock);
    chain
        .append(&test_event(EventKind::GatewayStarted, "hash_init"))
        .expect("released: append started");

    let err = chain
        .merge_and_save(&path)
        .expect_err("after the lock the persist takes it again");

    assert_eq!(err, lock_path_is_a_directory());
    let disk =
        KeyedChain::load_without_tail_anchor(&path, &ROT_TEST_KEY).expect("released: reload");
    assert_eq!(
        disk.records().len(),
        1,
        "only the persist under the lock reached the disk"
    );
}

/// Held mode belongs to the lock, not to the chain: a chain that leaves its holder in another way
/// takes the lock itself again once the lock is released, for both kinds of holder.
/// Fixture trap: the swap stands for every way that moves a chain out of its holder; the lock path
/// is a directory after the release: taking the lock fails at opening it, and not taking it would
/// write.
#[test]
fn a_chain_moved_out_of_its_holder_takes_the_lock_once_it_falls() {
    let dir = crate::test_support::tempdir().expect("moved: tempdir");
    let path = dir.path().join("audit.json");
    let mut from_lock = KeyedChain::new(&ROT_TEST_KEY);
    let mut from_held = KeyedChain::new(&ROT_TEST_KEY);
    {
        let mut lock = AuditLock::acquire_blocking(&path).expect("moved: take the lock");
        let mut locked = lock.hold(KeyedChain::new(&ROT_TEST_KEY));
        std::mem::swap(&mut *locked, &mut from_lock);
    }
    {
        let mut chain = KeyedChain::new(&ROT_TEST_KEY);
        let mut held = chain
            .lock_blocking(&path)
            .expect("moved: take the lock again");
        std::mem::swap(&mut *held, &mut from_held);
    }
    let lock_path = dir.path().join("audit.json.lock");
    std::fs::remove_file(&lock_path).expect("moved: remove the lock file");
    std::fs::create_dir(&lock_path).expect("moved: lock path as a directory");

    for (holder, mut chain) in [("lock", from_lock), ("held", from_held)] {
        chain
            .append(&test_event(EventKind::GatewayInit, "hash_init"))
            .expect("moved: append");
        let Err(err) = chain.merge_and_save(&path) else {
            panic!("{holder}: a moved chain takes the lock again");
        };
        assert_eq!(err, lock_path_is_a_directory(), "{holder}");
    }
    assert!(!path.exists(), "no moved chain reaches the disk");
}

/// If a held chain takes the lock of another file and releases it, the outer mode counts again:
/// saving to the first file does not take its lock a second time.
/// Fixture trap: the lock path of the first file is a directory once its lock is taken, so taking
/// it again fails at opening it; the lock of the other file is taken as usual.
#[test]
fn a_lock_for_another_file_restores_the_outer_mode_when_it_falls() {
    let dir = crate::test_support::tempdir().expect("restore: tempdir");
    let path = dir.path().join("audit.json");
    let other_path = dir.path().join("other.json");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain
        .append(&test_event(EventKind::GatewayInit, "hash_init"))
        .expect("restore: append");
    let mut outer = chain.lock_blocking(&path).expect("restore: take the lock");
    let lock_path = dir.path().join("audit.json.lock");
    std::fs::remove_file(&lock_path).expect("restore: remove the lock file");
    std::fs::create_dir(&lock_path).expect("restore: lock path as a directory");

    drop(
        outer
            .lock_blocking(&other_path)
            .expect("restore: take the lock of the other file"),
    );

    outer
        .merge_and_save(&path)
        .expect("the outer mode holds the lock after the inner one falls");
}

/// A snapshot taken under the lock judges the live file and the archives as they were there: what
/// is appended to the file later, even if it cannot be read, does not count, and after a rotation
/// the snapshot still reads the old file and no new archive.
#[test]
fn a_snapshot_judges_the_chain_as_it_was_under_the_lock() {
    let dir = crate::test_support::tempdir().expect("snapshot: tempdir");
    let path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("archive");
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    for detail in ["one", "two", "three"] {
        chain
            .append(&test_event(EventKind::GatewayInit, detail))
            .expect("snapshot: append");
    }
    chain.save_to_file(&path).expect("snapshot: save");
    let held = |chain: &mut KeyedChain, archives: Option<&std::path::Path>| {
        chain
            .lock_blocking(&path)
            .expect("snapshot: the lock")
            .snapshot(&path, archives)
            .expect("snapshot: its files open")
    };
    let rotate = |chain: &mut KeyedChain| {
        chain
            .rotate_now(&path, &archive_dir, "uid:9")
            .expect("snapshot: rotate");
    };
    // Archives (`None` = not asked for), records, the last number of the live file.
    let judged = |snapshot: ChainSnapshot| match snapshot.verify() {
        Ok(Verified::Live { records, last_seq }) => (None, records, last_seq),
        Ok(Verified::WithArchives(r)) => {
            (Some(r.archives_verified), r.total_records, r.live_last_seq)
        }
        Err(e) => panic!("snapshot: the state under the lock verifies: {e}"),
    };

    let before_rotation = held(&mut chain, None);
    rotate(&mut chain);
    assert_eq!(judged(before_rotation), (None, 3, Some(2)), "the live file");

    let before_rotation = held(&mut chain, Some(&archive_dir));
    rotate(&mut chain);
    assert_eq!(
        judged(before_rotation),
        (Some(1), 4, Some(3)),
        "the live file with its archives"
    );

    let before_append = held(&mut chain, None);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"{torn\n{torn\n"))
        .expect("snapshot: append behind the state");
    assert_eq!(judged(before_append), (None, 1, Some(4)), "over an append");
    assert!(
        matches!(
            held(&mut chain, None).verify(),
            Err(RotateError::AuditCorrupt(_))
        ),
        "fixture: a later state reads the appended lines"
    );
}
