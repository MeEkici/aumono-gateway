//! The loop that accepts: places, the end, `DoorRun`, a listener that a move hands in, draining, and
//! one thread for each connection.
//! Included via `#[path]` in `door_tests.rs` (`mod accept_loop`). ⛔ PATH TRAP: `super::` is
//! `door::tests` here, NOT `door`.

use super::*;
use crate::test_support::tcp_connect;
use std::sync::atomic::Ordering;

/// The loop of the door in a thread of its own, on a listener of its own (non-blocking, as that of
/// `listener::door_bind`), with the deadline `drain_timeout` for draining and the rule of the
/// simple mode for the account of this process. The shutdown flag of `state` ends it, and the
/// channel tells its result.
fn door_loop(
    state: &Arc<ProxyState>,
    active: &Arc<AtomicU64>,
    drain_timeout: Duration,
) -> (SocketAddr, Receiver<DrainEnd>) {
    let listener = DoorListener::bound_for_test();
    let addr = SocketAddr::V4(listener.addr());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let state = Arc::clone(state);
    let active = Arc::clone(active);
    std::thread::spawn(move || {
        let drained =
            serve_door_with_counter(listener, &state, &active, drain_timeout, own_account());
        done_tx.send(drained).expect("the cell waits");
    });
    (addr, done_rx)
}

/// The result of the loop, at most 5 s after this call.
fn loop_result(done: &Receiver<DrainEnd>) -> DrainEnd {
    done.recv_timeout(Duration::from_secs(5))
        .expect("HANG: the door loop did not return within 5 s")
}

/// Waits until the counter shows `places`, at most 5 s.
fn wait_for_places(active: &AtomicU64, places: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while active.load(Ordering::SeqCst) != places {
        assert!(
            Instant::now() < deadline,
            "HANG: {} places instead of {places}",
            active.load(Ordering::SeqCst)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The loop hands a connection with the port of its listener to the handler: the check value of
/// this port admits it. During the tunnel the connection holds exactly one place, and none
/// afterwards. At the shutdown flag the loop returns before the deadline.
///
/// Fixture trap: the port is only known once the listener is bound, so the policy with its check
/// value comes after that.
#[test]
fn the_door_loop_hands_a_connection_to_the_handler_and_frees_its_place() {
    let (port, echo) = spawn_echo_server();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, None, 0), &dir);
    let active = Arc::new(AtomicU64::new(0));
    let (addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    let check = check_at(addr.port(), TWO_BLOCK_MESSAGE);
    swap(&state, door_active(port, Some(&check), 1));
    let mut client = door_client(addr);
    let request = connect_head(&format!("127.0.0.1:{port}"), Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    read_door_ack(&mut client);
    assert_eq!(
        active.load(Ordering::SeqCst),
        1,
        "an open tunnel holds one place"
    );
    client.write_all(b"ping").expect("tunnel write");
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).expect("tunnel read");
    assert_eq!(&echoed, b"ping");
    client.shutdown(Shutdown::Both).expect("client close");
    wait_for_places(&active, 0);
    echo.join().expect("echo server");
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(loop_result(&done), DrainEnd::Graceful);
    let id = format!("tunnel_127.0.0.1:{port}");
    let expected = vec![
        format!("TUNNEL_OPEN|proxy|allow||{id}"),
        format!("TUNNEL_CLOSE|proxy||CLIENT_CLOSED|{id}"),
    ];
    let memory = tunnel_records(&state.audit.lock().expect("audit lock"));
    assert_eq!(memory, expected);
}

/// With all 64 places taken the door answers `503` with `ConnectionLimitReached` and closes,
/// without taking a place and without a record. With one place free (63 taken) such a connection is
/// served (`407`) and gives its place back.
///
/// ⛔ Fixture traps: the client sends nothing before the `503`. With unread bytes the kernel would
/// send RST at the close, and the answer would be lost. The counter set by hand must go to 0 before
/// the stop, or the drain would wait for the whole deadline; that is safe only once no guard lives
/// any more.
#[test]
fn a_full_door_answers_503_and_one_free_place_is_served() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let active = Arc::new(AtomicU64::new(64));
    let (addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    let mut client = door_client(addr);
    let resp = http_read_response(&mut client).expect("limit answer");
    assert_eq!(resp.status, 503, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ConnectionLimitReached");
    assert_eq!(v["detail"], "max 64 concurrent connections");
    assert_closed(&mut client);
    assert_eq!(active.load(Ordering::SeqCst), 64);
    assert_no_record(&state);
    active.store(63, Ordering::SeqCst);
    let mut client = door_client(addr);
    let request = connect_head(&format!("127.0.0.1:{port}"), None);
    client.write_all(&request).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_closed(&mut client);
    wait_for_places(&active, 63);
    assert_no_record(&state);
    active.store(0, Ordering::SeqCst);
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(loop_result(&done), DrainEnd::Graceful);
}

/// The loop ends at the shutdown flag, before the deadline. Until then it accepts, also after an
/// idle second in which every accept fails for lack of a connection: such an error does not end it.
///
/// ⛔ Fixture trap: without the idle second the loop could accept the client before any accept has
/// failed.
#[test]
fn the_door_loop_ends_at_the_shutdown_flag() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let active = Arc::new(AtomicU64::new(0));
    let (addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    std::thread::sleep(Duration::from_secs(1));
    let mut client = door_client(addr);
    let request = connect_head(&format!("127.0.0.1:{port}"), None);
    client.write_all(&request).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(loop_result(&done), DrainEnd::Graceful);
}

/// If a connection still holds its place when the deadline for draining passes, the loop reports a
/// forced end. The connection goes on and frees its place when it ends, without a record.
#[test]
fn a_place_held_past_the_drain_deadline_makes_the_door_loop_report_forced() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(
        door_active(closed_port(), Some(TWO_BLOCKS_AT_18080), 0),
        &dir,
    );
    let active = Arc::new(AtomicU64::new(0));
    let (addr, done) = door_loop(&state, &active, Duration::ZERO);
    let client = door_client(addr);
    wait_for_places(&active, 1);
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(
        loop_result(&done),
        DrainEnd::Forced,
        "a place held at the drain deadline is reported as forced"
    );
    drop(client);
    wait_for_places(&active, 0);
    assert_no_record(&state);
}

/// If a connection holds its place at the stop and frees it before the deadline, the loop reports
/// no forced end. No place stays taken, and there is no record.
#[test]
fn a_place_freed_before_the_drain_deadline_lets_the_door_loop_report_no_force() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(
        door_active(closed_port(), Some(TWO_BLOCKS_AT_18080), 0),
        &dir,
    );
    let active = Arc::new(AtomicU64::new(0));
    let (addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    let client = door_client(addr);
    wait_for_places(&active, 1);
    state.shutdown.trigger(ShutdownReason::Signal);
    drop(client);
    assert_eq!(loop_result(&done), DrainEnd::Graceful);
    wait_for_places(&active, 0);
    assert_no_record(&state);
}

/// Each connection has its own thread: a silent client that holds its place does not hold up a
/// second one, which gets its answer.
///
/// ⛔ Fixture trap: the second client reads for at most 10 s (`door_client`), while the first holds
/// its handler until `CONNECTION_TIMEOUT` (30 s). Only since 10 s is less than 30 s would a loop
/// without such threads fail here.
#[test]
fn a_silent_door_client_does_not_hold_up_another() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let active = Arc::new(AtomicU64::new(0));
    let (addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    let silent = door_client(addr);
    wait_for_places(&active, 1);
    let mut second = door_client(addr);
    let request = connect_head(&format!("127.0.0.1:{port}"), None);
    second.write_all(&request).expect("client write");
    let resp = http_read_response(&mut second).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    drop(silent);
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(loop_result(&done), DrainEnd::Graceful);
}

/// Whether an open descriptor of our own has `O_NONBLOCK`.
fn is_nonblocking(fd: &impl std::os::fd::AsRawFd) -> bool {
    // SAFETY: fcntl(F_GETFL) only reads the status flags of an open descriptor of our own; no
    // pointer, and the returned value is checked.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "fixture: F_GETFL failed");
    flags & libc::O_NONBLOCK != 0
}

/// The door does not block, but an accepted connection does: the handler waits for the head until
/// its deadline, instead of answering `400` before it has come.
#[test]
fn an_accepted_door_connection_blocks_although_the_door_does_not() {
    let door = DoorListener::bound_for_test();
    assert!(
        is_nonblocking(door.listener()),
        "fixture: the door does not block"
    );
    let _client = door_client(SocketAddr::V4(door.addr()));
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match door.listener().accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("the door must accept the client: {e}"),
        }
    };
    assert!(!is_nonblocking(&stream), "the accepted connection blocks");
}

/// A connection at a real door, accepted as in its loop: the client side, which reads for at most
/// 10 s, and the stream, the port and the other side for `admit`.
fn accepted_at_the_door() -> (TcpStream, (TcpStream, NonZeroU16, SocketAddr)) {
    let door = DoorListener::bound_for_test();
    let client = door_client(SocketAddr::V4(door.addr()));
    (client, accept_at(&door))
}

/// If the thread of a connection does not start, its work is dropped: the place is freed exactly
/// once, and the connection closes without an answer and without a record.
///
/// ⛔ Fixture trap: the client sends nothing. With unread bytes the kernel would send RST at the
/// close, and `assert_closed` would see an error instead of the end of the stream.
#[test]
fn an_unstarted_door_connection_frees_its_place_once_and_closes_without_an_answer() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(
        door_active(closed_port(), Some(TWO_BLOCKS_AT_18080), 0),
        &dir,
    );
    let active = Arc::new(AtomicU64::new(0));
    let (mut client, (server, port, peer)) = accepted_at_the_door();
    admit(
        server,
        port,
        peer,
        &state,
        &active,
        own_account(),
        |_work| Err(std::io::Error::other("fixture: the thread does not start")),
    );
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "the place is free again, once"
    );
    assert_closed(&mut client);
    assert_no_record(&state);
}

/// If the thread of a connection starts, its work runs with its place taken and with the stream as
/// it was accepted (blocking). After the answer the place is free, and there is no record.
#[test]
fn a_started_door_connection_runs_with_its_place_and_its_stream_as_accepted() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let active = Arc::new(AtomicU64::new(0));
    let (mut client, (server, door_port, peer)) = accepted_at_the_door();
    let probe = server
        .try_clone()
        .expect("fixture: a second handle on the stream");
    let request = connect_head(&format!("127.0.0.1:{port}"), None);
    client.write_all(&request).expect("client write");
    let mut at_start = None;
    admit(
        server,
        door_port,
        peer,
        &state,
        &active,
        own_account(),
        |work| {
            at_start = Some((active.load(Ordering::SeqCst), is_nonblocking(&probe)));
            work();
            Ok(())
        },
    );
    drop(probe);
    assert_eq!(
        at_start,
        Some((1, false)),
        "the thread starts with its place taken and its stream blocking"
    );
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "the place is free after the answer"
    );
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_closed(&mut client);
    assert_no_record(&state);
}

/// `DoorRun::finish` waits for the end of the door. Until the shutdown flag the door accepts, a
/// request gets its answer, and `finish` does not return. After it `finish` returns before the
/// deadline, and the door accepts no more.
#[test]
fn a_finished_door_run_waits_for_the_door_to_end_at_the_shutdown_flag_and_closes_it() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(closed_port(), None, 0), &dir);
    let door = DoorListener::bound_for_test();
    let addr = SocketAddr::V4(door.addr());
    let run = DoorRun::start(door, Arc::clone(&state), own_account()).expect("the door run starts");

    let mut client = door_client(addr);
    client
        .write_all(&connect_head("a.example:443", Some("abc")))
        .expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done_tx.send(run.finish()).expect("the cell waits");
    });
    assert!(
        done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "finish waits while the shutdown flag is unset"
    );
    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(
        loop_result(&done_rx),
        DrainEnd::Graceful,
        "finish reports no force for a drained door"
    );
    let refused = tcp_connect(addr).expect_err("the door is closed after finish");
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// `finish` reports a forced end if the loop reports one, as the deadline passed, and if its thread
/// ended in a panic.
#[test]
fn a_door_run_reports_forced_for_an_expired_drain_and_for_a_panicked_thread() {
    let expired = DoorRun::with_thread_for_test(|| DrainEnd::Forced);
    assert_eq!(expired.finish(), DrainEnd::Forced, "an expired drain");
    let panicked = DoorRun::with_thread_for_test(|| panic!("fixture: the door thread panics"));
    assert_eq!(panicked.finish(), DrainEnd::Forced, "a panicked thread");
}

/// When a move hands a new listener to the running loop, it takes it before its next accept: the
/// old port accepts nothing any more, the new one answers the request, and no listener waits. At
/// the shutdown flag the loop ends before the deadline and frees the new port.
#[test]
fn the_door_loop_takes_a_moved_listener_and_closes_the_old_port() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(closed_port(), None, 0), &dir);
    let active = Arc::new(AtomicU64::new(0));
    let (old_addr, done) = door_loop(&state, &active, DRAIN_TIMEOUT);
    let moved = DoorListener::bound_for_test();
    let new_addr = SocketAddr::V4(moved.addr());
    state.admin.move_door_for_test(moved);

    crate::test_support::wait_until_refused(old_addr, Duration::from_secs(5));
    assert!(
        state.admin.take_moved_door().is_none(),
        "the loop took the moved listener"
    );
    let mut client = door_client(new_addr);
    client
        .write_all(&connect_head("a.example:443", Some("abc")))
        .expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");

    state.shutdown.trigger(ShutdownReason::Signal);
    assert_eq!(
        loop_result(&done),
        DrainEnd::Graceful,
        "the loop ends without force"
    );
    crate::test_support::wait_until_refused(new_addr, Duration::from_secs(5));
}

/// At the shutdown flag the loop frees its port and that of a listener that waits, before it
/// drains: while the drain waits for a connection, both ports accept nothing any more, and no
/// listener waits. When the connection ends, the drain ends without force.
///
/// Fixture trap: the flag is set before the first round, so the loop never takes the waiting
/// listener. The one place is only counted, there is no connection for it: the drain waits for the
/// counter.
#[test]
fn at_the_shutdown_flag_the_door_frees_its_port_and_a_waiting_one_before_it_drains() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(closed_port(), None, 0), &dir);
    let door = DoorListener::bound_for_test();
    let door_addr = SocketAddr::V4(door.addr());
    let waiting = DoorListener::bound_for_test();
    let waiting_addr = SocketAddr::V4(waiting.addr());
    state.admin.move_door_for_test(waiting);
    state.shutdown.trigger(ShutdownReason::Signal);
    let active = Arc::new(AtomicU64::new(1));
    let (done_tx, done) = std::sync::mpsc::channel();
    let (loop_state, loop_active) = (Arc::clone(&state), Arc::clone(&active));
    std::thread::spawn(move || {
        let drained = serve_door_with_counter(
            door,
            &loop_state,
            &loop_active,
            Duration::from_secs(10),
            own_account(),
        );
        done_tx.send(drained).expect("the cell waits");
    });

    for addr in [door_addr, waiting_addr] {
        crate::test_support::wait_until_refused(addr, Duration::from_secs(5));
    }
    assert!(
        state.admin.take_moved_door().is_none(),
        "no listener waits any more"
    );
    assert!(
        matches!(done.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
        "the drain still waits for its connection"
    );
    active.store(0, Ordering::SeqCst);
    assert_eq!(
        loop_result(&done),
        DrainEnd::Graceful,
        "the drain ends without force"
    );
}
