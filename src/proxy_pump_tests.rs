//! The pump of a tunnel as module tests: the deadline of its reads and a failed start, the order of
//! its two directions, signals, a changed policy, the idle time with its limit per type of client,
//! the heads of the ACK (`ack`), `read_tick`, and the pulse from the file of the kill switch.
//! Included via `#[path]` in `proxy_tests.rs` (`mod pump`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

// -- The pump, called directly --
//
// The cells call `tunnel_pump` with a short limit for the idle time as its argument. An override
// for the whole process would also cut the tunnels of other cells. The program takes the limit from
// the type of the client (`TunnelClient::IDLE_TIMEOUT`); `socket_tunnels_idle_after_30_seconds`
// checks its value.

/// Limits that are never reached here, neither for bytes nor for the runtime.
fn idle_test_limits() -> crate::policy_schema::ExecLimits {
    crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    }
}

/// Runs the pump and panics if it does not return within 10 s, so a pump that hangs fails the cell.
fn pump_with_watchdog(
    client_end: UnixStream,
    target: std::net::TcpStream,
    state: Arc<ProxyState>,
    limits: crate::policy_schema::ExecLimits,
    idle: Duration,
) -> PumpEnd {
    let generation = state.active().generation;
    pump_with_watchdog_at_generation(client_end, target, state, limits, idle, generation)
}

/// As [`pump_with_watchdog`], with a generation of the policy of its own, for the cell about a
/// change while the tunnel is open.
fn pump_with_watchdog_at_generation(
    client_end: UnixStream,
    target: std::net::TcpStream,
    state: Arc<ProxyState>,
    limits: crate::policy_schema::ExecLimits,
    idle: Duration,
    generation: u64,
) -> PumpEnd {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let started = ack_now();
        let out = tunnel_pump(
            &client_end,
            &target,
            &limits,
            &state,
            started,
            idle,
            generation,
        );
        tx.send(out).expect("pump result channel");
    });
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(out) => {
            worker.join().expect("pump worker joins");
            out
        }
        Err(_) => panic!(
            "HANG: tunnel_pump did not return within 10 s: the expected cut is missing or does not \
             take hold"
        ),
    }
}

/// If the pump cannot set the deadline of its reads, the tunnel ends BEFORE the first byte
/// (fail-closed): the reason is IO_ERROR, and both ends are closed. The error is REAL: std refuses
/// `Some(Duration::ZERO)` as a timeout.
///
/// The other ends close after 100 ms. A pump that went on without the deadline would end there with
/// CLIENT_CLOSED or TARGET_CLOSED instead of IO_ERROR, and the cell would fail; the 10 s below are
/// only the last resort.
#[test]
fn tunnel_pump_zero_raster_fails_closed_before_first_byte() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = tcp_connect(addr).unwrap();
    let (peer_target, _) = listener.accept().unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (test_end, client_end) = UnixStream::pair().unwrap();
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(test_end);
        drop(peer_target);
    });
    let limits = idle_test_limits();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let out = tunnel_pump_with_raster(
            &client_end,
            &target,
            &limits,
            &state,
            ack_now(),
            Duration::from_secs(30),
            0,
            Duration::ZERO,
            std::thread::Builder::new(),
        );
        tx.send(out).expect("pump result channel");
    });
    let PumpEnd { bytes, reason } = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: tunnel_pump_with_raster did not return within 10 s");
    worker.join().expect("pump worker joins");
    closer.join().expect("closer joins");
    assert_eq!(AuditReason::from(reason).as_str(), "IO_ERROR");
    assert_eq!(
        bytes,
        TunnelBytes::NONE,
        "no byte before the fail-closed end"
    );
}

/// If the thread for client → destination cannot start, the tunnel ends BEFORE the first byte
/// (fail-closed): the reason is IO_ERROR, both ends are closed, and no byte goes in either
/// direction. The failure is REAL: no address space has room for a stack of 1 PiB, so
/// `spawn_scoped` returns `Err`.
///
/// ⚠ Fixture trap: bytes are waiting on both sides. If destination → client ran all the same, it
/// would hand on those of the destination. The cell keeps both ends until the other sides have
/// read: closing them with unread bytes would give those sides `ECONNRESET` instead of the end.
#[test]
fn tunnel_pump_fails_closed_when_the_client_direction_cannot_start() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = Arc::new(tcp_connect(addr).unwrap());
    let (mut peer_target, _) = listener.accept().unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let generation = state.active().generation;
    let (mut test_end, client_end) = UnixStream::pair().unwrap();
    let client_end = Arc::new(client_end);
    test_end
        .write_all(b"from the client")
        .expect("fixture: the client sends");
    peer_target
        .write_all(b"from the target")
        .expect("fixture: the target sends");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = {
        let (target, client_end) = (Arc::clone(&target), Arc::clone(&client_end));
        std::thread::spawn(move || {
            let out = tunnel_pump_with_raster(
                &*client_end,
                &target,
                &idle_test_limits(),
                &state,
                ack_now(),
                Duration::from_secs(30),
                generation,
                PUMP_READ_RASTER,
                std::thread::Builder::new().stack_size(1 << 50),
            );
            tx.send(out).expect("pump result channel");
        })
    };
    let PumpEnd { bytes, reason } = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: tunnel_pump_with_raster did not return within 10 s");
    worker.join().expect("pump worker joins");
    assert_eq!(AuditReason::from(reason).as_str(), "IO_ERROR");
    assert_eq!(bytes, TunnelBytes::NONE, "no byte in either direction");
    let mut buf = [0u8; 64];
    peer_target
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("fixture: read deadline at the target end");
    assert_eq!(
        peer_target
            .read(&mut buf)
            .expect("the target end reads EOF, not a timeout"),
        0,
        "the end at the target is closed"
    );
    test_end
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("fixture: read deadline at the client end");
    assert_eq!(
        test_end
            .read(&mut buf)
            .expect("the client end reads EOF, not a timeout"),
        0,
        "the end at the client is closed"
    );
}

/// If destination → client (the calling thread of the pump) finds the reason already set at the
/// head of its loop, the pump ends with that reason.
///
/// The client is a double that forces the order by events alone. Its `write`, where the byte of the
/// destination is handed on, waits for the cut; its `read` reports the end only during that
/// `write`; its `shutdown` is the cut. So destination → client is not reading when the cut comes,
/// and it reaches the head of its loop without having seen an end. The reason `CLIENT_CLOSED` was
/// set by client → destination.
#[test]
fn tunnel_pump_ends_with_the_reason_the_target_direction_finds_set() {
    use std::io::Write;
    #[derive(Default)]
    struct Steps {
        writing: bool,
        cut: bool,
    }
    struct Order {
        steps: std::sync::Mutex<Steps>,
        changed: std::sync::Condvar,
    }
    impl Order {
        fn mark(&self, step: impl FnOnce(&mut Steps)) {
            step(&mut self.steps.lock().unwrap());
            self.changed.notify_all();
        }
        fn wait_for(&self, reached: impl Fn(&Steps) -> bool) {
            let mut steps = self.steps.lock().unwrap();
            while !reached(&steps) {
                steps = self.changed.wait(steps).unwrap();
            }
        }
    }
    #[derive(Clone, Copy)]
    struct OrderedClient<'a>(&'a Order);
    impl std::io::Read for OrderedClient<'_> {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0.wait_for(|s| s.writing);
            Ok(0)
        }
    }
    impl std::io::Write for OrderedClient<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.mark(|s| s.writing = true);
            self.0.wait_for(|s| s.cut);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl ClientStream for OrderedClient<'_> {
        fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
        fn set_nonblocking(&self, _: bool) -> std::io::Result<()> {
            Ok(())
        }
        fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
            self.0.mark(|s| s.cut = true);
            Ok(())
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = tcp_connect(addr).unwrap();
    let (mut peer_target, _) = listener.accept().unwrap();
    peer_target
        .write_all(b"x")
        .expect("fixture: the target sends one byte");
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let order = Arc::new(Order {
        steps: std::sync::Mutex::new(Steps::default()),
        changed: std::sync::Condvar::new(),
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let out = tunnel_pump(
            OrderedClient(&order),
            &target,
            &idle_test_limits(),
            &state,
            ack_now(),
            Duration::from_secs(30),
            state.active().generation,
        );
        tx.send(out).expect("pump result channel");
    });
    let PumpEnd { bytes, reason } = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: tunnel_pump did not return within 10 s");
    worker.join().expect("pump worker joins");
    assert_eq!(
        AuditReason::from(reason).as_str(),
        "CLIENT_CLOSED",
        "the target direction ends with the reason the client direction set"
    );
    assert_eq!(
        bytes,
        TunnelBytes {
            bytes_in: 0,
            bytes_out: 1
        },
        "the client direction forwarded nothing, the target direction its one byte"
    );
    drop(peer_target);
}

/// If client → destination (the scoped thread of the pump) finds the reason set at the head of its
/// loop, it does not read the client any more.
///
/// The client is a double. Its first `read` holds client → destination until the pump has cut (its
/// `shutdown`) and then reports a deadline that ran out, so this direction reaches the head of its
/// loop without having seen an end; every further `read` is counted and reports the end. The reason
/// is set by destination → client: the destination closes as soon as the first `read` has begun.
///
/// ⚠ Fixture trap: if the first `read` reported the end, client → destination would end there and
/// not at the head of its loop, and the cell would pass without that check.
#[test]
fn tunnel_pump_client_direction_reads_nothing_once_the_reason_is_set() {
    #[derive(Default)]
    struct Steps {
        reads: usize,
        cut: bool,
    }
    struct Order {
        steps: std::sync::Mutex<Steps>,
        changed: std::sync::Condvar,
    }
    #[derive(Clone, Copy)]
    struct HeldClient<'a>(&'a Order);
    impl std::io::Read for HeldClient<'_> {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            let mut steps = self.0.steps.lock().unwrap();
            steps.reads += 1;
            if steps.reads > 1 {
                return Ok(0);
            }
            self.0.changed.notify_all();
            while !steps.cut {
                steps = self.0.changed.wait(steps).unwrap();
            }
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }
    impl std::io::Write for HeldClient<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl ClientStream for HeldClient<'_> {
        fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
        fn set_nonblocking(&self, _: bool) -> std::io::Result<()> {
            Ok(())
        }
        fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
            self.0.steps.lock().unwrap().cut = true;
            self.0.changed.notify_all();
            Ok(())
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = tcp_connect(addr).unwrap();
    let (peer_target, _) = listener.accept().unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let order = Arc::new(Order {
        steps: std::sync::Mutex::new(Steps::default()),
        changed: std::sync::Condvar::new(),
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = {
        let order = Arc::clone(&order);
        std::thread::spawn(move || {
            let out = tunnel_pump(
                HeldClient(&order),
                &target,
                &idle_test_limits(),
                &state,
                ack_now(),
                Duration::from_secs(30),
                state.active().generation,
            );
            tx.send(out).expect("pump result channel");
        })
    };
    let (steps, waited) = order
        .changed
        .wait_timeout_while(order.steps.lock().unwrap(), Duration::from_secs(10), |s| {
            s.reads == 0
        })
        .unwrap();
    drop(steps);
    assert!(
        !waited.timed_out(),
        "HANG: client → target does not read within 10 s"
    );
    drop(peer_target);
    let PumpEnd { bytes, reason } = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: tunnel_pump did not return within 10 s");
    worker.join().expect("pump worker joins");
    assert_eq!(
        AuditReason::from(reason).as_str(),
        "TARGET_CLOSED",
        "the target direction set the reason"
    );
    assert_eq!(bytes, TunnelBytes::NONE, "no byte in either direction");
    assert_eq!(
        order.steps.lock().unwrap().reads,
        1,
        "once the reason is set the client direction reads the client no more"
    );
}

/// Only the fns of `ack` that write a head hand out the moment of the ACK, and only once the whole
/// head is written: its bytes are those of the protocol, the moment is not before the call, and a
/// failed write gives none. The duration in a closing record counts from this moment on; without an
/// ACK it is 0.
#[test]
fn ack_instant_comes_only_from_a_written_head() {
    struct BrokenPipe;
    impl std::io::Write for BrokenPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let before = Instant::now();
    let mut out = Vec::new();
    let at = ack::write_stream_ack(&mut out, 502).expect("the stream head is written");
    assert!(
        at.elapsed() <= before.elapsed(),
        "the time point is not earlier than the call"
    );
    assert!(
        u128::from(at.duration().ms()) <= before.elapsed().as_millis(),
        "the duration counts from the ACK, not from before the call"
    );
    assert_eq!(
        ack::AckDuration::NO_ACK.ms(),
        0,
        "without an ACK the duration is zero"
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        at.duration().ms() >= 20,
        "the duration measures the time since the ACK"
    );
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nGateway-Provider-Status: 502\r\nConnection: close\r\n\r\n"
    );

    let before = Instant::now();
    let mut out = Vec::new();
    let at = ack::write_tunnel_ack(&mut out).expect("the tunnel head is written");
    assert!(
        at.elapsed() <= before.elapsed(),
        "the time point is not earlier than the call"
    );
    assert_eq!(
        out,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: aumono-tunnel/1\r\nConnection: upgrade\r\n\r\n"
    );

    let before = Instant::now();
    let mut out = Vec::new();
    let at = ack::write_door_ack(&mut out).expect("the door head is written");
    assert!(
        at.elapsed() <= before.elapsed(),
        "the time point is not earlier than the call"
    );
    assert_eq!(out, b"HTTP/1.1 200 Connection established\r\n\r\n");

    assert!(
        ack::write_stream_ack(&mut BrokenPipe, 200).is_err(),
        "no time point without a written stream head"
    );
    assert!(
        ack::write_tunnel_ack(&mut BrokenPipe).is_err(),
        "no time point without a written tunnel head"
    );
    assert!(
        ack::write_door_ack(&mut BrokenPipe).is_err(),
        "no time point without a written door head"
    );
}

/// What a read means: `Ok(0)` is the end, bytes are data, `TimedOut`, `WouldBlock` and
/// `Interrupted` are each a tick without data, and every other error is a failure.
#[test]
fn read_tick_sorts_each_outcome_of_a_read() {
    use std::io::ErrorKind;
    assert!(matches!(read_tick(Ok(0)), ReadTick::Eof));
    assert!(matches!(read_tick(Ok(5)), ReadTick::Data(5)));
    for idle in [
        ErrorKind::TimedOut,
        ErrorKind::WouldBlock,
        ErrorKind::Interrupted,
    ] {
        assert!(
            matches!(read_tick(Err(idle.into())), ReadTick::Idle),
            "{idle:?}"
        );
    }
    for failed in [
        ErrorKind::ConnectionReset,
        ErrorKind::BrokenPipe,
        ErrorKind::UnexpectedEof,
    ] {
        assert!(
            matches!(read_tick(Err(failed.into())), ReadTick::Failed),
            "{failed:?}"
        );
    }
}

/// If a read of the client reports `Interrupted`, since a signal met client → destination, this
/// direction reads on: the bytes after it reach the destination, and only the end of the client
/// ends the tunnel.
#[test]
fn an_interrupted_client_read_does_not_end_the_tunnel_pump() {
    use std::io::Read as _;
    struct Script(std::sync::Mutex<std::collections::VecDeque<Option<&'static [u8]>>>);
    #[derive(Clone, Copy)]
    struct ScriptedClient<'a>(&'a Script);
    impl std::io::Read for ScriptedClient<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0 .0.lock().unwrap().pop_front() {
                Some(None) => Err(std::io::ErrorKind::Interrupted.into()),
                Some(Some(bytes)) => {
                    buf.get_mut(..bytes.len())
                        .expect("fixture: the step fits the buffer")
                        .copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                None => Ok(0),
            }
        }
    }
    impl std::io::Write for ScriptedClient<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl ClientStream for ScriptedClient<'_> {
        fn set_read_timeout(&self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
        fn set_nonblocking(&self, _: bool) -> std::io::Result<()> {
            Ok(())
        }
        fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
            Ok(())
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = tcp_connect(addr).unwrap();
    let (mut peer_target, _) = listener.accept().unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let script = Script(std::sync::Mutex::new(std::collections::VecDeque::from([
        None,
        Some(b"ping".as_slice()),
    ])));
    let PumpEnd { bytes, reason } = tunnel_pump(
        ScriptedClient(&script),
        &target,
        &idle_test_limits(),
        &state,
        ack_now(),
        Duration::from_secs(30),
        state.active().generation,
    );
    assert_eq!(
        AuditReason::from(reason).as_str(),
        "CLIENT_CLOSED",
        "the client direction read on after the interruption"
    );
    assert_eq!(
        bytes,
        TunnelBytes {
            bytes_in: 4,
            bytes_out: 0
        },
        "the bytes after it went out"
    );
    peer_target
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("fixture: read timeout");
    let mut got = [0u8; 4];
    peer_target
        .read_exact(&mut got)
        .expect("the target received the bytes");
    assert_eq!(&got, b"ping");
}

/// A signal to the thread of the pump that reads the destination (destination → client) does not
/// end the tunnel: after it the bytes of the destination still reach the client, and only the
/// client ends the tunnel.
#[test]
fn a_signal_does_not_end_the_tunnel_pump_reading_the_target() {
    use std::io::{Read as _, Write as _};
    use std::os::unix::thread::JoinHandleExt as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = tcp_connect(addr).unwrap();
    let (mut peer_target, _) = listener.accept().unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let out = tunnel_pump(
            &server,
            &target,
            &idle_test_limits(),
            &state,
            ack_now(),
            Duration::from_secs(30),
            state.active().generation,
        );
        tx.send(out).expect("pump result channel");
    });
    crate::test_support::interrupt_thread(worker.as_pthread_t(), 10, Duration::from_millis(30));
    assert!(
        matches!(
            rx.recv_timeout(Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "the pump still runs after the signals"
    );
    peer_target
        .write_all(b"after the signal")
        .expect("fixture: the target sends");
    let mut got = [0u8; 16];
    (&client)
        .read_exact(&mut got)
        .expect("the bytes of the target reach the client");
    assert_eq!(&got, b"after the signal");
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    let PumpEnd { reason, .. } = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: tunnel_pump did not return within 10 s");
    worker.join().expect("pump worker joins");
    assert_eq!(AuditReason::from(reason).as_str(), "CLIENT_CLOSED");
}

/// An OPEN tunnel ends when the policy in force was replaced (`POLICY_SPEC` §11 R4). Without that a
/// stricter policy would reach only NEW requests, and an open tunnel would go on under the old one.
///
/// ⛔ The limit for the idle time is 30 s here, so ONLY comparing the generation can cut within the
/// 10 s of the helper; without it the cell fails there. The counterpart with the MATCHING
/// generation is `tunnel_idle_cuts_totally_silent_tunnel`: the same tunnel ends with IDLE_TIMEOUT.
#[test]
fn tunnel_ends_when_the_policy_generation_changed() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (test_end, client_end) = UnixStream::pair().unwrap();

    // The state is at generation 0, and the tunnel says it was opened under another one. For the
    // pump this is the same as a reload while the tunnel is open: it only compares the two numbers.
    let PumpEnd { bytes, reason } = pump_with_watchdog_at_generation(
        client_end,
        target,
        state,
        idle_test_limits(),
        Duration::from_secs(30),
        999,
    );

    assert_eq!(AuditReason::from(reason).as_str(), "POLICY_CHANGED");
    assert_eq!(
        bytes,
        TunnelBytes::NONE,
        "the tunnel must end before moving bytes under a stale policy"
    );
    drop(test_end);
    hold.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_idle_cuts_totally_silent_tunnel() {
    // NO byte in either direction: the tunnel is cut with IDLE_TIMEOUT. No other limit can come
    // first, since the runtime has none (0).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // The destination accepts and only reads: it sends nothing and does not close first.
    let hold = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (test_end, client_end) = UnixStream::pair().unwrap();

    let PumpEnd { bytes, reason } = pump_with_watchdog(
        client_end,
        target,
        state,
        idle_test_limits(),
        Duration::from_millis(300),
    );

    assert_eq!(AuditReason::from(reason).as_str(), "IDLE_TIMEOUT");
    assert_eq!(bytes, TunnelBytes::NONE, "silent tunnel moved no bytes");
    drop(test_end);
    hold.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_idle_reset_by_client_activity_direction_a() {
    // ONLY the client sends, and the destination never answers, so only direction A (client →
    // destination) sets the clock back. The 8 bytes, 100 ms apart, take much longer than the limit
    // of 300 ms. ALL 8 must arrive, and only the silence after them ends the tunnel with
    // IDLE_TIMEOUT. If direction A did not set the clock back, the tunnel would be cut after about
    // 300 ms with fewer bytes.
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let sink = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (test_end, client_end) = crate::test_support::unix_pair(Duration::from_secs(10));

    let sender = std::thread::spawn(move || {
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(100));
            if (&test_end).write_all(b"a").is_err() {
                return test_end; // the pump has cut; the check below sees it
            }
        }
        test_end // kept open: silence, but no end (that would be CLIENT_CLOSED)
    });

    let PumpEnd { bytes, reason } = pump_with_watchdog(
        client_end,
        target,
        state,
        idle_test_limits(),
        Duration::from_millis(300),
    );

    assert_eq!(AuditReason::from(reason).as_str(), "IDLE_TIMEOUT");
    assert_eq!(
        bytes.bytes_in, 8,
        "every timed byte must pass BEFORE idle cuts — a dead direction-A reset cuts early"
    );
    drop(sender.join().expect("sender joins"));
    sink.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_idle_reset_by_target_activity_direction_b() {
    // The other way round: ONLY the destination sends, so only direction B (destination → client)
    // sets the clock back. All 8 bytes must arrive, and the silence after them ends the tunnel with
    // IDLE_TIMEOUT. After its bytes the destination keeps the connection OPEN with a read that
    // blocks; closing it would give TARGET_CLOSED.
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let pusher = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Write;
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(100));
                if conn.write_all(b"b").is_err() {
                    return;
                }
            }
            let mut buf = [0u8; 8];
            #[expect(
                clippy::let_underscore_must_use,
                reason = "keeps it open until it is cut; whether that arrives as EOF or as an error does not matter"
            )]
            let _ = conn.read(&mut buf); // keeps it open until the cut
        }
    });
    let target = tcp_connect(addr).unwrap();
    let state = Arc::new(tunnel_proxy_state(addr.port(), 1_048_576, 1_048_576, 0));
    let (test_end, client_end) = crate::test_support::unix_pair(Duration::from_secs(5));

    // The client reads the bytes and sends none.
    let drainer = std::thread::spawn(move || {
        let mut got = 0usize;
        let mut buf = [0u8; 8];
        while got < 8 {
            match (&test_end).read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        (test_end, got)
    });

    let PumpEnd { bytes, reason } = pump_with_watchdog(
        client_end,
        target,
        state,
        idle_test_limits(),
        Duration::from_millis(300),
    );

    assert_eq!(AuditReason::from(reason).as_str(), "IDLE_TIMEOUT");
    assert_eq!(
        bytes.bytes_out, 8,
        "every pushed byte must pass BEFORE idle cuts — a dead direction-B reset cuts early"
    );
    let (test_end, got) = drainer.join().expect("drainer joins");
    assert_eq!(got, 8, "client must have received all pushed bytes");
    drop(test_end);
    pusher.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_idle_exceeded_bva() {
    // The decision itself: the limit is still allowed, one more is not, and a last activity after
    // now counts as no idle time.
    assert!(
        !tunnel_idle_exceeded(300, 0, 300),
        "delta == idle goes on (the limit is inclusive)"
    );
    assert!(
        tunnel_idle_exceeded(301, 0, 300),
        "delta == idle+1 cuts (the first value above it)"
    );
    assert!(
        !tunnel_idle_exceeded(100, 200, 300),
        "a clock that goes wrong (last > now) saturates to 0 instead of cutting"
    );
    assert!(
        !tunnel_idle_exceeded(0, 0, 0),
        "the initial state, delta 0 with idle 0, runs (inclusive)"
    );
    assert!(
        tunnel_idle_exceeded(1, 0, 0),
        "idle 0 cuts at the first progress (no value of the config: the caller in the program \
         hands in the threshold from the type of the client stream)"
    );
}

/// A tunnel at the socket may be idle for 30 s (`POLICY_SPEC` §1 and §11 R3), by the type of the
/// client.
#[test]
fn socket_tunnels_idle_after_30_seconds() {
    assert_eq!(
        <&UnixStream as TunnelClient>::IDLE_TIMEOUT,
        Duration::from_secs(30)
    );
}

/// A tunnel at the door may be idle for 300 s (`POLICY_SPEC` §11 R3), by the type of the client.
#[test]
fn door_tunnels_idle_after_300_seconds() {
    assert_eq!(
        <&std::net::TcpStream as TunnelClient>::IDLE_TIMEOUT,
        Duration::from_secs(300)
    );
}

/// The ACK of a tunnel at the door is `200 Connection established` and nothing else: no length and
/// no body (RFC 9110 §9.3.6).
#[test]
fn a_door_tunnel_acknowledges_with_200_connection_established() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client =
        crate::test_support::tcp_client(listener.local_addr().unwrap(), Duration::from_secs(10));
    let (server, _) = listener.accept().unwrap();
    (&server).write_ack().expect("the door head is written");
    drop(server);
    let mut got = Vec::new();
    (&client).read_to_end(&mut got).expect("EOF after the head");
    assert_eq!(got, b"HTTP/1.1 200 Connection established\r\n\r\n");
}

/// `serve_tunnel` takes the limit for the idle time from the type of the client: with a type that
/// says 300 ms a silent tunnel ends with `IDLE_TIMEOUT` within the 10 s that the cell waits. With a
/// fixed limit of 30 s it would not.
#[test]
fn a_tunnel_idles_by_the_threshold_of_its_client_type() {
    #[derive(Clone, Copy)]
    struct QuickIdle<'a>(&'a UnixStream);
    impl std::io::Read for QuickIdle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut &*self.0, buf)
        }
    }
    impl std::io::Write for QuickIdle<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(&mut &*self.0, buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            std::io::Write::flush(&mut &*self.0)
        }
    }
    impl ClientStream for QuickIdle<'_> {
        fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
            UnixStream::set_read_timeout(self.0, dur)
        }
        fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
            UnixStream::set_nonblocking(self.0, nonblocking)
        }
        fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
            UnixStream::shutdown(self.0, how)
        }
    }
    impl TunnelClient for QuickIdle<'_> {
        const IDLE_TIMEOUT: Duration = Duration::from_millis(300);
        fn write_ack(mut self) -> Result<ack::AckInstant, WireError> {
            ack::write_tunnel_ack(&mut self)
        }
    }

    let (port, echo) = spawn_echo_server();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 0));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let uid = unsafe { libc::getuid() };
    let st = Arc::clone(&state);
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let snapshot = st.active();
        let handled = serve_tunnel(
            &format!("uid:{uid}"),
            DestinationId("dst_echo"),
            QuickIdle(&server),
            &st,
            &snapshot,
            &some_caller(),
        );
        tx.send(matches!(handled, Handled::TunnelDone))
            .expect("result channel");
    });
    let (head, _) = crate::test_support::http_read_head(&mut &client).expect("tunnel head");
    assert_eq!(head.status, 101, "the tunnel must open");
    let tunnel_done = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("HANG: the core did not cut the silent tunnel within 10 s");
    assert!(tunnel_done, "a cut tunnel ends as TunnelDone");
    worker.join().expect("worker joins");
    echo.join().expect("fixture: the echo server ends");
    let audit = state.audit.lock().unwrap();
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    assert_eq!(close.reason_code, "IDLE_TIMEOUT");
}

// -- The pulse from the FILE of the kill switch (`POLICY_SPEC` §11 R4) --
//
// These cells go the REAL way over the file: `save_signed_state`, the pulse about once a second,
// `chain_authorizes`, `force_active`. The cell `tunnel_kill_switch_cuts_running_tunnel` switches in
// memory and does not reach the pulse.
//
// ⛔ LIMIT of the two cells with a blocked direction: passing alone does not show that it was
// blocked, since otherwise that direction would have had the pulse itself. It shows when the pulse
// is taken out of the free direction: then exactly the cell that blocks the other one must fail.

/// Limits that are never reached in the cells about the pulse, which move many megabytes; their
/// limit for the idle time is a long one.
fn ks_limits() -> crate::policy_schema::ExecLimits {
    crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_073_741_824,
        max_runtime_ms: 0,
        max_output_bytes: 1_073_741_824,
    }
}

/// The state of a tunnel with a REAL KillSwitchReloader: a key of its own and a signed state,
/// inactive with seq 0. The chain has no event of the kill switch, so a later file with seq 1 is
/// authorized as the legitimate lag (`INVARIANTS.md` I-5, field `ADV-2-B2` (6)).
fn ks_pulse_state(
    port: u16,
) -> (
    ProxyState,
    std::path::PathBuf,
    std::path::PathBuf,
    ed25519_dalek::SigningKey,
    tempfile::TempDir,
) {
    let dir = crate::test_support::tempdir().expect("ks pulse tempdir");
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    crate::kill_switch::save_signed_state(&json, &sig, false, 0, &sk)
        .expect("fixture: initial inactive signed state");
    let mut state = tunnel_proxy_state(port, 1_073_741_824, 1_073_741_824, 0);
    state.ks_reloader =
        KillSwitchReloader::new(json.clone(), sig.clone(), sk.verifying_key(), 0, false);
    (state, json, sig, sk, dir)
}

/// Makes the send buffer of a socket small, so that a `write_all` to a side that does not read
/// blocks for certain. Without it the cells that block a direction would depend on the defaults of
/// the kernel.
fn shrink_sndbuf(fd: std::os::unix::io::RawFd) {
    let sz: libc::c_int = 8192;
    // SAFETY: `fd` is an open socket of the calling cell, pointer and length belong to the local
    // `sz`, and the result is checked.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            std::ptr::addr_of!(sz).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "fixture: SO_SNDBUF shrink must succeed");
}

#[test]
fn tunnel_kill_switch_file_pulse_cuts_free_tunnel() {
    // A silent tunnel is cut when the kill switch is switched on in the FILE: the reason is
    // KILL_SWITCH_ACTIVE, and the kill switch in memory is on after it, which only the reload has
    // done.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();
    let (state, json, sig, sk, _ksdir) = ks_pulse_state(addr.port());
    let state = Arc::new(state);
    let ks_state = Arc::clone(&state);
    let (test_end, client_end) = UnixStream::pair().unwrap();

    let saver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        crate::kill_switch::save_signed_state(&json, &sig, true, 1, &sk)
            .expect("fixture: activate kill switch on disk");
    });

    let PumpEnd { reason, .. } = pump_with_watchdog(
        client_end,
        target,
        Arc::clone(&state),
        ks_limits(),
        Duration::from_secs(60),
    );

    assert_eq!(AuditReason::from(reason).as_str(), "KILL_SWITCH_ACTIVE");
    assert!(
        ks_state.kill_switch.is_active(),
        "the kill switch must be active via FILE reload (not test-side force_active)"
    );
    saver.join().expect("saver joins");
    drop(test_end);
    hold.join().expect("fixture: the target ends");
}

/// An earlier state of the kill switch, played back while a TUNNEL is open, must not hide the kill
/// switch.
///
/// A tunnel does NOT save the audit while its pump runs; the last save is the one before the ACK.
/// So without other requests the chain in memory stays as it was at the opening. If the pulse did
/// not bring it up to the state on disk first, a file played back with the same seq would be
/// authorized again and again, and the kill switch of the operator would NEVER reach the tunnel
/// (`INVARIANTS.md` I-5, field `ADV-2-B2`, way B in (2)).
///
/// ⚠ Fixture trap: the operator's switching goes ONLY into the file of the AUDIT; the file of the
/// state stays at the one played back, `(false, 1)`. If the cell wrote the new state too, it would
/// be authorized as ordinary, and the cell would not check the binding to the chain.
#[test]
fn s6_tunnel_pulse_must_not_authorize_replayed_state() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Read;
            let mut buf = [0u8; 64];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();

    let dir = crate::test_support::tempdir().expect("s6 tunnel: tempdir");
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let audit_path = dir.path().join("audit.json");

    // What the daemon knows when the tunnel opens: the kill switch is OFF, ks_seq=1.
    let mut store = KeyedChain::new(&DAEMON_AUDIT_KEY);
    store
        .append(&s6_ks_event(EventKind::KillSwitchReleased, "ks_seq=1"))
        .expect("s6 tunnel: store append");
    store
        .save_to_file(&audit_path)
        .expect("s6 tunnel: store save");

    // The state played back: validly signed, but the one before.
    crate::kill_switch::save_signed_state(&json, &sig, false, 1, &sk)
        .expect("s6 tunnel: replay state");

    let mut state = tunnel_proxy_state(addr.port(), 1_073_741_824, 1_073_741_824, 0);
    state.audit_path = audit_path.clone();
    state.audit = Mutex::new(store);
    state.ks_reloader = KillSwitchReloader::new(json, sig, sk.verifying_key(), 1, false);
    let state = Arc::new(state);
    let ks_state = Arc::clone(&state);
    let (test_end, client_end) = UnixStream::pair().unwrap();

    // The operator switches the kill switch on WHILE the tunnel runs: the CLI writes the chain to
    // disk. The chain in the memory of the daemon does not learn that by itself.
    let saver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let mut cli = KeyedChain::load_without_tail_anchor(&audit_path, &DAEMON_AUDIT_KEY)
            .expect("s6 tunnel: cli load");
        cli.append(&s6_ks_event(EventKind::KillSwitchTriggered, "ks_seq=2"))
            .expect("s6 tunnel: cli append");
        cli.save_to_file(&audit_path).expect("s6 tunnel: cli save");
    });

    let PumpEnd { reason, .. } = pump_with_watchdog(
        client_end,
        target,
        Arc::clone(&state),
        ks_limits(),
        Duration::from_secs(60),
    );

    assert_eq!(
        AuditReason::from(reason).as_str(),
        "KILL_SWITCH_ACTIVE",
        "the pulse of every second MUST fetch the chain from the disk BEFORE it judges the state, \
         otherwise the tunnel goes on despite the kill switch"
    );
    assert!(
        ks_state.kill_switch.is_active(),
        "the cut MUST come from the reload of the file, not from the test"
    );
    saver.join().expect("saver joins");
    drop(test_end);
    hold.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_kill_switch_file_pulse_works_when_direction_a_blocked() {
    // Direction A (client → destination) is stuck in a write: the client floods, the destination
    // reads nothing, and the send buffer is small. The kill switch in the file MUST cut all the
    // same, within the 10 s of the helper. If only direction A had the pulse, nobody would reload
    // the file here, and the cell would fail.
    use std::io::Write;
    use std::os::unix::io::AsRawFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink_release_tx, sink_release_rx) = std::sync::mpsc::channel::<()>();
    let sink = std::thread::spawn(move || {
        if let Ok((_conn, _)) = listener.accept() {
            // Keep the connection and NEVER read: this blocks the write of direction A.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a release or a dropped sender: both end the holding"
            )]
            let _ = sink_release_rx.recv();
        }
    });
    let target = tcp_connect(addr).unwrap();
    shrink_sndbuf(target.as_raw_fd());
    let (state, json, sig, sk, _ksdir) = ks_pulse_state(addr.port());
    let state = Arc::new(state);
    let (test_end, client_end) = crate::test_support::unix_pair(Duration::from_secs(10));

    let flooder = std::thread::spawn(move || {
        let block = vec![0x42u8; 262_144];
        loop {
            if (&test_end).write_all(&block).is_err() {
                break; // the cut has closed both ends
            }
        }
    });
    let saver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        crate::kill_switch::save_signed_state(&json, &sig, true, 1, &sk)
            .expect("fixture: activate kill switch on disk");
    });

    let PumpEnd { reason, .. } = pump_with_watchdog(
        client_end,
        target,
        Arc::clone(&state),
        ks_limits(),
        Duration::from_secs(60),
    );

    assert_eq!(
        AuditReason::from(reason).as_str(),
        "KILL_SWITCH_ACTIVE",
        "file kill-switch must cut even with direction A wedged in write"
    );
    saver.join().expect("saver joins");
    sink_release_tx.send(()).expect("fixture: the sink waits");
    flooder.join().expect("flooder joins");
    sink.join().expect("fixture: the target ends");
}

#[test]
fn tunnel_kill_switch_file_pulse_works_when_direction_b_blocked() {
    // The other way round: direction B (destination → client) is stuck in a write, since the
    // destination floods, the cell never reads, and the send buffer at the client is small. So only
    // direction A can have the pulse. Without this cell nobody would notice if A lost it: the two
    // cells above would pass through direction B.
    use std::os::unix::io::AsRawFd;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let pusher = std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            use std::io::Write;
            let block = vec![0x24u8; 262_144];
            loop {
                if conn.write_all(&block).is_err() {
                    break; // the cut
                }
            }
        }
    });
    let target = tcp_connect(addr).unwrap();
    let (state, json, sig, sk, _ksdir) = ks_pulse_state(addr.port());
    let state = Arc::new(state);
    let (test_end, client_end) = UnixStream::pair().unwrap();
    shrink_sndbuf(client_end.as_raw_fd());

    let saver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        crate::kill_switch::save_signed_state(&json, &sig, true, 1, &sk)
            .expect("fixture: activate kill switch on disk");
    });

    let PumpEnd { reason, .. } = pump_with_watchdog(
        client_end,
        target,
        Arc::clone(&state),
        ks_limits(),
        Duration::from_secs(60),
    );

    assert_eq!(
        AuditReason::from(reason).as_str(),
        "KILL_SWITCH_ACTIVE",
        "file kill-switch must cut even with direction B wedged in write"
    );
    saver.join().expect("saver joins");
    drop(test_end);
    pusher.join().expect("pusher joins");
}
