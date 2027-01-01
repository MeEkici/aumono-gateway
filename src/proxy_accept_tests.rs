//! Accepting connections at the socket, as module tests: `ShutdownFlag` and its reason, the accept
//! loop, the drain, counter and guard of the places, `accept_until` and `admit`, and the refusal at
//! the limit, which returns at once. Included via `#[path]` in `proxy_tests.rs` (`mod accept`). ⛔
//! PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

#[test]
fn shutdown_flag_default_not_triggered() {
    let flag = ShutdownFlag::new();
    assert!(!flag.is_triggered());
}

#[test]
fn shutdown_flag_trigger_is_idempotent() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::Signal);
    assert!(flag.is_triggered());
    flag.trigger(ShutdownReason::Signal); // a second time: no panic, and it stays set
    assert!(flag.is_triggered());
}

#[test]
fn shutdown_flag_visible_across_threads() {
    let flag = Arc::new(ShutdownFlag::new());
    let flag2 = Arc::clone(&flag);
    let handle = std::thread::spawn(move || {
        flag2.trigger(ShutdownReason::Signal);
    });
    handle.join().unwrap();
    assert!(
        flag.is_triggered(),
        "trigger from other thread must be visible"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn accept_loop_stops_on_shutdown() {
    // The accept loop ends when the shutdown is set, here before its first check. It returns the
    // reason of the flag and the graceful end, since no connection is open.
    let dir = crate::test_support::fresh_private_dir("gw-s9-shutdown");
    let sock_path = dir.join("test.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    shutdown.trigger(ShutdownReason::AuditFailure); // at once: the loop must end at its first check

    // In a thread of its own, watched for 5 s: if the loop does not end at the flag, the cell fails
    // instead of holding up the run.
    let shutdown2 = Arc::clone(&shutdown);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done_tx
            .send(accept_loop(bound, state, shutdown2))
            .expect("the cell waits");
    });
    let (reason, drained) = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HANG: accept_loop did not return within 5 s after the shutdown flag");
    assert_eq!(
        reason,
        ShutdownReason::AuditFailure,
        "the loop ends with the reason of the flag"
    );
    assert_eq!(
        drained,
        DrainEnd::Graceful,
        "without an active connection the drain ends without force"
    );
    crate::persist::remove_if_present(&sock_path).expect("fixture: the socket is gone");
}

// -- drain_connections --

/// The result of a drain over `active` open connections with the deadline `timeout`, the lines it
/// wrote to its sink, and the counter after it. It runs in a thread of its own for at most 5 s: a
/// drain that does not keep its deadline makes the cell fail instead of holding up the run (libtest
/// has no deadline per cell).
fn drain_within_5s(
    active: u64,
    timeout: Duration,
) -> (DrainEnd, Vec<(crate::report::Stream, String)>, u64) {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let counter = AtomicU64::new(active);
        let (sink, lines) = crate::report::collector();
        let drained = drain_connections(&counter, timeout, &sink);
        let lines = lines.lock().unwrap_or_else(|e| e.into_inner()).clone();
        done_tx
            .send((drained, lines, counter.load(Ordering::SeqCst)))
            .expect("the cell waits");
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HANG: the drain did not return within 5 s")
}

/// If the deadline passes with open connections, the drain ends forced, reports that exactly once
/// to its sink and leaves the counter alone.
#[test]
fn drain_timeout_forces_shutdown() {
    let (drained, lines, left) = drain_within_5s(1, Duration::from_millis(200));
    assert_eq!(
        drained,
        DrainEnd::Forced,
        "the timeout expires with an active connection"
    );
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: 1 connections still active after 0s shutdown timeout — forcing exit"
                .to_string()
        )],
        "the forced end is reported once, to the given sink"
    );
    assert_eq!(
        left, 1,
        "drain must not modify the active connections counter"
    );
}

#[test]
fn drain_graceful_when_connections_finish() {
    // The drain ends gracefully if all connections end before the deadline (the counter reaches 0).
    // If it did not look at the counter, it would end forced after 2 s.
    let active = Arc::new(AtomicU64::new(1));
    let active2 = Arc::clone(&active);
    // This thread ends the connection after 50 ms.
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        active2.fetch_sub(1, Ordering::SeqCst);
    });
    let (sink, lines) = crate::report::collector();
    let drained = drain_connections(&active, Duration::from_secs(2), &sink);
    handle.join().expect("decrement thread must finish");
    assert_eq!(
        drained,
        DrainEnd::Graceful,
        "the connections finish before the timeout"
    );
    assert!(
        lines.lock().expect("fixture: collector lock").is_empty(),
        "a graceful drain reports nothing"
    );
}

/// Without an open connection the drain ends gracefully and reports nothing, within the 5 s of the
/// watch although its deadline is 30 s.
#[test]
fn drain_immediate_when_no_active() {
    let (drained, lines, left) = drain_within_5s(0, Duration::from_secs(30));
    assert_eq!(
        drained,
        DrainEnd::Graceful,
        "without an active connection the drain ends without force"
    );
    assert!(lines.is_empty(), "an empty drain reports nothing");
    assert_eq!(left, 0);
}

/// With the deadline 0 and an open connection the drain ends forced, reports that exactly once and
/// leaves the counter alone.
#[test]
fn drain_zero_timeout_forces_immediately() {
    let (drained, lines, left) = drain_within_5s(1, Duration::ZERO);
    assert_eq!(
        drained,
        DrainEnd::Forced,
        "the timeout is zero and a connection is active"
    );
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: 1 connections still active after 0s shutdown timeout — forcing exit"
                .to_string()
        )],
        "the forced end is reported once, to the given sink"
    );
    assert_eq!(
        left, 1,
        "drain must not modify the active connections counter"
    );
}

// LIMIT: this cell needs another side that answers slowly without a network, and only the mock does
// that. So it runs only in the build with that feature.
#[cfg(feature = "mock-connector")]
#[test]
fn drain_waits_for_active_connection_integration() {
    // The accept loop drains its connections before it returns: one whose handler still runs after
    // the shutdown (a mock with a latency of 1 s) holds it up until it frees its place. After that
    // the counter is 0 and the drain ends gracefully.
    // ⛔ FIXTURE TRAP: the shutdown comes only once the connection holds its place. If it came
    // before the accept, the loop would end without the connection, and the empty counter would
    // show nothing.
    let dir = crate::test_support::fresh_private_dir("gw-drain-int");
    let sock_path = dir.join("drain.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    // A mock with a latency of 1 s: the connection stays open during the drain.
    let mut desc = mock_provider_descriptor(MockMode::Timeout, 200);
    desc.mock.as_mut().unwrap().latency_ms = 1000;
    let tmp = dir.join("state");
    crate::test_support::create_dir_all_private(&tmp).expect("fixture: a private working dir");
    let state = Arc::new(ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![desc],
                },
                crate::test_support::checked_policy(&mock_test_policy_with_real_uid()),
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        allow_mock: true,
    });

    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let sock_path2 = sock_path.clone();
    let active = Arc::new(AtomicU64::new(0));
    let active2 = Arc::clone(&active);

    let handle = std::thread::spawn(move || {
        super::accept_loop_with_counter(bound, state, shutdown2, active2, Arc::new(room()))
    });

    // The client sends its request; the mock sleeps for 1 s.
    let client = crate::test_support::unix_client(&sock_path2, Duration::from_secs(5));
    let request = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#;
    (&client)
        .write_all(&crate::test_support::http_post(request))
        .expect("write request");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while active.load(Ordering::SeqCst) != 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "HANG: the connection did not take its place within 5 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    shutdown.trigger(ShutdownReason::Signal);

    let (reason, drained) =
        crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    assert_eq!(
        reason,
        ShutdownReason::Signal,
        "the loop ends with the reason of the flag"
    );
    assert_eq!(
        drained,
        DrainEnd::Graceful,
        "the connection finishes before DRAIN_TIMEOUT"
    );
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "the loop returns only after the connection freed its place"
    );
    crate::test_support::remove_fixture_dir(&dir);
}

// I-13, the limit of connections against DoS: these cells call the fn of the program itself,
// `proxy_accept.rs::try_increment_connection_counter`. If it allowed one more (`<= MAX + 1`), the
// cell at the limit would fail. ⛔ A cell that rebuilt the loop itself would see NO change in the
// program.

#[test]
fn try_increment_connection_counter_at_limit_rejects() {
    let counter = AtomicU64::new(MAX_CONNECTIONS);
    let result = try_increment_connection_counter(&counter);
    assert_eq!(result, None, "at limit must return None");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        MAX_CONNECTIONS,
        "counter unchanged at limit: no overflow in between"
    );
}

#[test]
fn try_increment_connection_counter_below_limit_succeeds() {
    let counter = AtomicU64::new(MAX_CONNECTIONS - 1);
    let result = try_increment_connection_counter(&counter);
    assert_eq!(
        result,
        Some(MAX_CONNECTIONS - 1),
        "below limit must return Some(old_value)"
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        MAX_CONNECTIONS,
        "counter incremented exactly to MAX: no excess"
    );
}

#[test]
fn try_increment_connection_counter_zero_succeeds() {
    let counter = AtomicU64::new(0);
    let result = try_increment_connection_counter(&counter);
    assert_eq!(result, Some(0), "from zero must return Some(0)");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "counter incremented to 1"
    );
}

#[test]
fn try_increment_connection_counter_above_limit_rejects() {
    // The program does not get here: only this fn counts up, and only the guard counts down. Above
    // the limit it refuses all the same (fail-closed).
    let counter = AtomicU64::new(MAX_CONNECTIONS + 1);
    let result = try_increment_connection_counter(&counter);
    assert_eq!(result, None, "above limit must return None");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        MAX_CONNECTIONS + 1,
        "counter unchanged above limit"
    );
}

/// All calls in a row, from 0 to the limit: each returns the value before it and counts up by
/// exactly one; at the limit every further call is refused.
///
/// ⛔ LIMIT: with one thread the exchange never fails, so the way that reads the counter again
/// (`Err(_) => continue`) does not run here.
#[test]
fn try_increment_connection_counter_sequence_to_max_then_rejects() {
    let counter = AtomicU64::new(0);

    // From 0 to the limit: MAX calls in all.
    for i in 0..MAX_CONNECTIONS {
        let result = try_increment_connection_counter(&counter);
        assert_eq!(
            result,
            Some(i),
            "iteration {i}: must return Some({i}) as previous counter value"
        );
        assert_eq!(
            counter.load(Ordering::SeqCst),
            i + 1,
            "iteration {i}: counter must equal {} after increment",
            i + 1
        );
    }

    // The counter is exactly at the limit now.
    assert_eq!(
        counter.load(Ordering::SeqCst),
        MAX_CONNECTIONS,
        "after MAX successful increments, counter must equal MAX"
    );

    // The next two calls must be refused.
    for attempt in 1..=2 {
        let result = try_increment_connection_counter(&counter);
        assert_eq!(result, None, "post-MAX attempt {attempt}: must return None");
        assert_eq!(
            counter.load(Ordering::SeqCst),
            MAX_CONNECTIONS,
            "post-MAX attempt {attempt}: counter unchanged at MAX"
        );
    }
}

// -- The drop of the guard counts down --
//
// A guard comes only from `claim`, which takes the place; its drop gives it back.

#[test]
fn connection_guard_decrements_on_drop() {
    let counter = Arc::new(AtomicU64::new(5));
    {
        let _guard = super::ConnectionGuard::claim(&counter).expect("fixture: a free place");
        assert_eq!(
            counter.load(Ordering::SeqCst),
            6,
            "claim takes exactly one place"
        );
    }
    // The guard is dropped: 6 - 1 = 5.
    assert_eq!(
        counter.load(Ordering::SeqCst),
        5,
        "the drop must decrement the counter"
    );
}

#[test]
fn connection_guard_multiple_guards_independent() {
    let counter = Arc::new(AtomicU64::new(3));
    {
        let _g1 = super::ConnectionGuard::claim(&counter).expect("fixture: a free place");
        let _g2 = super::ConnectionGuard::claim(&counter).expect("fixture: a free place");
        assert_eq!(
            counter.load(Ordering::SeqCst),
            5,
            "two guards take one place each"
        );
    }
    // Both guards are dropped: 5 - 2 = 3.
    assert_eq!(
        counter.load(Ordering::SeqCst),
        3,
        "two guards must decrement the counter by 2"
    );
}

/// One try to accept waits only if no connection is waiting, and at most `ACCEPT_POLL`. Every other
/// error of the accept, and an error of the waiting, is a failure for which the loop itself waits.
#[test]
fn a_try_waits_for_a_connection_only_if_none_is_waiting() {
    use std::io::{Error, ErrorKind};
    let try_with = |accepted: Result<u8, Error>, waited: Result<(), Error>| {
        let limits = std::cell::RefCell::new(Vec::new());
        let outcome = super::accept_or_wait(
            || accepted,
            |limit| {
                limits.borrow_mut().push(limit);
                waited
            },
        );
        (outcome, limits.into_inner())
    };
    let none = || Error::from(ErrorKind::WouldBlock);
    let interrupted = || Error::from(ErrorKind::Interrupted);
    assert_eq!(try_with(Ok(7), Ok(())), (Ok(7), vec![]), "a connection");
    assert_eq!(
        try_with(Err(none()), Ok(())),
        (Err(NoConnection::Waited), vec![super::ACCEPT_POLL]),
        "none is waiting"
    );
    assert_eq!(
        try_with(Err(none()), Err(interrupted())),
        (Err(NoConnection::Failed), vec![super::ACCEPT_POLL]),
        "the waiting fails"
    );
    for errno in [libc::EMFILE, libc::ENFILE, libc::ECONNABORTED, libc::EINVAL] {
        assert_eq!(
            try_with(Err(Error::from_raw_os_error(errno)), Ok(())),
            (Err(NoConnection::Failed), vec![]),
            "errno {errno}"
        );
    }
}

/// The waiting of socket and door ends as soon as a connection comes, long before its limit; with
/// one that is there already it ends at once, and without any at the limit. It accepts nothing: the
/// accept after it gives the connection.
/// Fixture trap: the bounds are far from what they tell apart (50 ms, 100 ms and 60 s), so a busy
/// computer does not decide.
#[test]
fn the_waiting_for_a_connection_ends_with_it_and_otherwise_at_its_limit() {
    use std::time::{Duration, Instant};
    const LONG: Duration = Duration::from_secs(60);

    let dir = crate::test_support::fresh_private_dir("gw-accept-wait");
    let path = dir.join("test.sock");
    let socket = crate::listener::BoundListener::bound_for_test(&path);
    let door = crate::listener::DoorListener::bound_for_test();
    let addr = door.addr();
    type Entrance<'a> = (
        &'a str,
        &'a dyn Fn(Duration) -> std::io::Result<()>,
        &'a dyn Fn() -> std::io::Result<()>,
        &'a (dyn Fn() + Sync),
    );
    let entrances: [Entrance<'_>; 2] = [
        (
            "socket",
            &|limit| socket.wait(limit),
            &|| socket.accept().map(drop),
            &|| {
                std::os::unix::net::UnixStream::connect(&path).expect("fixture: connect");
            },
        ),
        (
            "door",
            &|limit| door.wait(limit),
            &|| door.accept().map(drop),
            &|| {
                crate::test_support::tcp_client(addr, LONG);
            },
        ),
    ];
    for (entrance, wait, accept, connect) in entrances {
        let timed = |limit| {
            let started = Instant::now();
            wait(limit).expect("the waiting ends without an error");
            started.elapsed()
        };
        let limit = Duration::from_millis(50);
        let took = timed(limit);
        assert!(took >= limit, "{entrance}: without a connection {took:?}");
        let none = accept().expect_err("no connection has come");
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock, "{entrance}");

        let took = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                connect();
            });
            timed(LONG)
        });
        assert!(took < LONG / 2, "{entrance}: one comes meanwhile {took:?}");
        let took = timed(LONG);
        assert!(took < LONG / 2, "{entrance}: one is there {took:?}");
        accept().expect("the connection is still there after the waiting");
    }
}

/// After a try that has waited, the next one follows at once, and `stopped` is asked before each of
/// them: a connection that came during the waiting is not accepted if the stop came too.
/// Fixture trap: with a wait of its own after each of the 100 tries the loop would take 20 s.
#[test]
fn accept_until_asks_for_the_stop_after_each_waiting_and_adds_no_wait() {
    let asked = std::cell::Cell::new(0u32);
    let tries = std::cell::Cell::new(0u32);
    let started = std::time::Instant::now();
    let end = super::accept_until(
        || {
            assert_eq!(asked.get(), tries.get(), "one question before each try");
            asked.set(asked.get() + 1);
            (tries.get() >= 100).then_some("stopped")
        },
        || {
            tries.set(tries.get() + 1);
            Err::<(), _>(NoConnection::Waited)
        },
        |()| panic!("no connection was accepted"),
    );
    assert_eq!((end, asked.get(), tries.get()), ("stopped", 101, 100));
    let took = started.elapsed();
    assert!(took < super::ACCEPT_POLL * 50, "{took:?}");
}

/// The rule of accepting for socket and door: every failed try waits `ACCEPT_POLL` and goes on, many
/// in a row too, until `stopped` gives a value, which is returned; every accepted connection goes to
/// `admit`. The wait is checked as a lower bound, since `thread::sleep` never returns earlier.
#[test]
fn accept_until_waits_through_accept_errors_and_admits_each_connection() {
    let calls = std::cell::Cell::new(0u32);
    let admitted = std::cell::RefCell::new(Vec::new());
    let started = std::time::Instant::now();
    let end = super::accept_until(
        || (calls.get() >= 6).then_some(calls.get()),
        || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                Ok(calls.get())
            } else {
                Err(NoConnection::Failed)
            }
        },
        |stream| admitted.borrow_mut().push(stream),
    );
    let waited = started.elapsed();
    assert_eq!(
        (calls.get(), end),
        (6, 6),
        "every error waits and the loop goes on until it is stopped, with the value of the stop"
    );
    assert_eq!(
        admitted.into_inner(),
        vec![5],
        "only the accepted connection reaches admit"
    );
    assert!(
        waited >= super::ACCEPT_POLL * 5,
        "each of the five errors waits ACCEPT_POLL, waited {waited:?}"
    );
}

/// The counterpart: if `stopped` gives a value before the first accept, nothing is accepted
/// (`accept` is not called, `admit` gets nothing) and that value is returned. So a connection that
/// is already waiting at the stop is not read.
#[test]
fn accept_until_takes_nothing_once_stopped() {
    let accepts = std::cell::Cell::new(0u32);
    let admitted = std::cell::Cell::new(0u32);
    let end = super::accept_until(
        || Some(ShutdownReason::WireShutdown),
        || {
            accepts.set(accepts.get() + 1);
            Ok(())
        },
        |()| admitted.set(admitted.get() + 1),
    );
    assert_eq!(
        (end, accepts.get(), admitted.get()),
        (ShutdownReason::WireShutdown, 0, 0)
    );
}

/// A connection of the socket holds its place exactly as long as its work. If the work starts, the
/// handler runs and frees the place, without a record. If the start fails, the work is dropped with
/// its place before it ran, the connection closes without an answer, and THREAD_SPAWN_FAILED is
/// booked.
///
/// ⛔ FIXTURE TRAP: the client closes its write side before the start: the handler runs in the
/// thread of the cell here and would otherwise read until its deadline.
#[test]
fn admit_frees_the_place_and_books_a_failed_thread_start() {
    use std::io::Read;

    let state = Arc::new(test_proxy_state());
    let active = Arc::new(AtomicU64::new(0));

    let (server, client) =
        std::os::unix::net::UnixStream::pair().expect("fixture: a connected pair");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("fixture: the client sends nothing");
    super::admit(server, &state, &active, &Arc::new(room()), |work| {
        work();
        Ok(())
    });
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "the finished work frees its place"
    );
    assert!(
        state
            .audit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .records()
            .is_empty(),
        "a started connection without a request books nothing"
    );

    let (mut client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
    super::admit(server, &state, &active, &Arc::new(room()), |_work| {
        Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
    });
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "the failed start frees its place"
    );
    let mut answer = Vec::new();
    client
        .read_to_end(&mut answer)
        .expect("the connection closes");
    assert!(answer.is_empty(), "no answer goes out");
    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let booked: Vec<[&str; 4]> = audit
        .records()
        .iter()
        .map(|r| {
            [
                r.event_kind.as_str(),
                r.subject_id.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            ]
        })
        .collect();
    assert_eq!(
        booked,
        [[
            "PROXY_REQUEST_DENY",
            "unknown",
            "THREAD_SPAWN_FAILED",
            "cannot create connection thread"
        ]]
    );
}

const MIB: u64 = 1024 * 1024;

/// Bodies above 1 MiB share the room, each with twice its length: the room is filled exactly and
/// not beyond, a refusal takes nothing, and a hold gives its part back when it falls. A body up to
/// 1 MiB fits at any time, also in a full room and in one of 0 bytes. A length whose double no
/// number holds is refused.
#[test]
fn large_bodies_share_the_room_and_small_ones_always_fit() {
    let room = BodyRoom::new(8 * MIB);
    assert_eq!(room.most(), 4 * MIB);
    assert!(room.claim(4 * MIB + 1).is_none(), "above the whole room");
    assert!(room.claim(u64::MAX).is_none(), "no overflow");
    let whole = room.claim(4 * MIB).expect("exactly the room");
    assert!(room.claim(MIB + 1).is_none(), "the room is full");
    assert!(
        room.claim(MIB).is_some() && room.claim(0).is_some(),
        "small ones fit"
    );
    drop(whole);
    let halves = [room.claim(2 * MIB), room.claim(2 * MIB)];
    assert!(
        halves.iter().all(Option::is_some),
        "the room came back whole"
    );
    assert!(room.claim(MIB + 1).is_none(), "full again");
    let [one, other] = halves;
    drop(one);
    assert!(room.claim(2 * MIB + 1).is_none(), "one half is free");
    assert!(room.claim(2 * MIB).is_some());
    drop(other);

    let none = BodyRoom::new(0);
    assert_eq!(none.most(), MIB);
    assert!(none.claim(MIB).is_some() && none.claim(MIB + 1).is_none());
}

/// Under claims from many threads at the same time there are never more holds than fit, and at the
/// end the whole room is free.
#[test]
fn claims_from_many_threads_never_exceed_the_room() {
    let room = BodyRoom::new(8 * MIB);
    let (held, most) = (AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..2_000 {
                    if let Some(hold) = room.claim(2 * MIB) {
                        let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::yield_now();
                        held.fetch_sub(1, Ordering::SeqCst);
                        drop(hold);
                    }
                }
            });
        }
    });
    let most = most.load(Ordering::SeqCst);
    assert!((1..=2).contains(&most), "{most} holds of half the room");
    assert!(room.claim(4 * MIB).is_some(), "all of it is free");
}

/// The room is a quarter of the memory, and a computer that does not name it reads only the bodies
/// that always fit. The memory of this computer is the one that `/proc/meminfo` names; a value that
/// the system does not have is none.
#[test]
fn the_room_is_a_quarter_of_the_memory_of_the_computer() {
    assert_eq!(BodyRoom::of_memory(Some(64 * MIB)).most(), 8 * MIB);
    assert_eq!(BodyRoom::of_memory(None).most(), MIB);
    assert!(BodyRoom::of_memory(None).claim(MIB + 1).is_none());

    assert_eq!(super::system_value(-1), None);
    let meminfo = std::fs::read_to_string("/proc/meminfo").expect("fixture: meminfo reads");
    let total: u64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kib| kib.parse().ok())
        .expect("fixture: MemTotal in kB");
    assert_eq!(super::memory_of_this_computer(), Some(total * 1024));
}

#[cfg(feature = "mock-connector")]
#[test]
fn accept_loop_handles_single_request_e2e() {
    // The client connects, sends a request and gets its answer; then the loop ends. The body is as
    // large as the policy allows (1 MiB), so with the fields around it the message is one that
    // needs room in memory.
    let dir = crate::test_support::fresh_private_dir("gw-s9-e2e");
    let sock_path = dir.join("e2e.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let sock_path2 = sock_path.clone();

    let handle = std::thread::spawn(move || {
        accept_loop(bound, state, shutdown2);
    });

    // The client connects, sends its request and reads the answer.
    let client = crate::test_support::unix_client(&sock_path2, Duration::from_secs(10));

    let filler = "a".repeat(1_048_576 - r#"{"model":"mock-1","x":""}"#.len());
    let request = format!(
        r#"{{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{{"model":"mock-1","x":"{filler}"}}}}"#
    );
    let response = crate::test_support::http_exchange(
        &client,
        &crate::test_support::http_post(request.as_bytes()),
    )
    .expect("HTTP response");
    assert_eq!(response.status, 200, "{response:?}");
    let v = response.json();
    assert_eq!(v["status"], "ok", "response must be ok: {v}");
    assert_eq!(v["http_status"], 200);

    // The shutdown ends the loop.
    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::persist::remove_if_present(&sock_path).expect("fixture: the socket is gone");
}

#[cfg(feature = "mock-connector")]
#[test]
fn accept_loop_at_limit_rejects_next_connection_deterministically() {
    // The counter is handed in at the limit (I-13), so the next connection is refused for certain,
    // without timing and without 64 real connections. The counterpart, a connection that is served,
    // is `accept_loop_handles_single_request_e2e`.
    // The client sends NOTHING: the refusal comes before any read. If there is no answer, the
    // client fails after its own deadline.
    let dir = crate::test_support::fresh_private_dir("gw-p7-limit");
    let sock_path = dir.join("limit-di.sock");
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);

    let state = Arc::new(mock_proxy_state(MockMode::Ok, 200));
    let shutdown = Arc::new(ShutdownFlag::new());
    let shutdown2 = Arc::clone(&shutdown);
    let active = Arc::new(AtomicU64::new(MAX_CONNECTIONS));
    let active2 = Arc::clone(&active);

    let handle = std::thread::spawn(move || {
        super::accept_loop_with_counter(bound, state, shutdown2, active2, Arc::new(room()))
    });

    let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));
    let resp = crate::test_support::http_read_response(&mut &client)
        .expect("reject response must arrive without sending");
    assert_eq!(resp.status, 503, "limit reject = 503: {resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error", "at limit must reject: {v}");
    assert_eq!(v["reason_code"], "ConnectionLimitReached", "{v}");
    assert_eq!(
        v["detail"],
        format!("max {MAX_CONNECTIONS} concurrent connections"),
        "{v}"
    );

    // A refusal starts no thread and creates no guard, so nothing counts down any more, and the
    // counter can be set to 0 for the drain.
    active.store(0, Ordering::SeqCst);
    shutdown.trigger(ShutdownReason::Signal);
    crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    crate::test_support::remove_fixture_dir(&dir);
}

#[test]
fn send_limit_reject_full_buffer_returns_immediately_with_err() {
    // With a full send buffer it returns AT ONCE with an error, so the accept thread never waits
    // (I-13). The watchdog holds the other end and drops it after 3 s: a write that BLOCKED would
    // then go on with EPIPE, and the check of the time fails instead of the cell hanging.
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    // Make the send buffer as small as the kernel allows.
    let fd = a.as_raw_fd();
    let val: libc::c_int = 1;
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt SO_SNDBUF must succeed");
    // The fixture checks itself: the buffer IS full. It writes without blocking until WouldBlock.
    a.set_nonblocking(true).unwrap();
    let chunk = [0u8; 4096];
    let mut filled = 0usize;
    loop {
        match (&a).write(&chunk) {
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("setup write failed: {e}"),
        }
    }
    assert!(
        filled > 0,
        "buffer fill must make progress before WouldBlock"
    );
    // A freshly accepted stream blocks, so `send_limit_reject` must switch that off ITSELF.
    a.set_nonblocking(false).unwrap();
    let watchdog = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        drop(b);
    });
    let start = std::time::Instant::now();
    let res = super::send_limit_reject(&a);
    let elapsed = start.elapsed();
    assert!(res.is_err(), "full buffer must yield Err, got {res:?}");
    assert!(
        elapsed < Duration::from_secs(1),
        "send_limit_reject must return immediately (non-blocking), elapsed={elapsed:?}"
    );
    // The watchdog is not joined: it ends by itself after at most 3 s, has sockets of its own and
    // shares no state.
    drop(watchdog);
}

// -- ShutdownFlag: each reason is kept and has its code --
//
// The codes are in `MATRIX_RULES`, row "Allow".
#[test]
fn shutdown_flag_reason_code_signal() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::Signal);
    assert_eq!(
        flag.reason().map(|r| AuditReason::from(r).as_str()),
        Some("SIGNAL")
    );
}

#[test]
fn shutdown_flag_reason_code_wire_shutdown() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::WireShutdown);
    assert_eq!(
        flag.reason().map(|r| AuditReason::from(r).as_str()),
        Some("WIRE_SHUTDOWN")
    );
}

#[test]
fn shutdown_flag_reason_code_audit_failure() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::AuditFailure);
    assert_eq!(
        flag.reason().map(|r| AuditReason::from(r).as_str()),
        Some("AUDIT_FAILURE")
    );
}

// The first reason stays: the second call sets nothing.
#[test]
fn shutdown_flag_first_trigger_wins_signal_then_wire() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::Signal);
    flag.trigger(ShutdownReason::WireShutdown);
    assert_eq!(
        flag.reason(),
        Some(ShutdownReason::Signal),
        "Signal (first) must not be overwritten by WireShutdown (second)"
    );
}

// The first reason stays, the other way round too.
#[test]
fn shutdown_flag_first_trigger_wins_wire_then_signal() {
    let flag = ShutdownFlag::new();
    flag.trigger(ShutdownReason::WireShutdown);
    flag.trigger(ShutdownReason::Signal);
    assert_eq!(
        flag.reason(),
        Some(ShutdownReason::WireShutdown),
        "WireShutdown (first) must not be overwritten by Signal (second)"
    );
}

// The counterpart: without a trigger there is no reason.
#[test]
fn shutdown_flag_untriggered_has_no_reason() {
    let flag = ShutdownFlag::new();
    assert!(!flag.is_triggered());
    assert_eq!(flag.reason(), None);
}
