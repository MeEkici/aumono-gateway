//! The time limits of a socket, which errors are timeouts, and the deadline of an exchange, also
//! when the gateway stops.
//! Included via `#[path]` in `http_client_tests.rs` (`mod deadlines`). ⛔ PATH TRAP: `super::` is
//! `http_client::tests` here, NOT `http_client`.

use super::*;

// -- Which errors are timeouts --

/// In reading: TimedOut and WouldBlock are a timeout, another kind such as ConnectionReset is not.
#[test]
fn map_read_error_timeout_classification() {
    match map_read_error(io::Error::new(io::ErrorKind::TimedOut, "t")) {
        HttpError::Timeout => {}
        other => panic!("TimedOut must map to Timeout, got: {other}"),
    }
    match map_read_error(io::Error::new(io::ErrorKind::WouldBlock, "w")) {
        HttpError::Timeout => {}
        other => panic!("WouldBlock must map to Timeout, got: {other}"),
    }
    match map_read_error(io::Error::new(io::ErrorKind::ConnectionReset, "r")) {
        HttpError::Read(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
        other => panic!("ConnectionReset must stay Read, got: {other}"),
    }
}

/// The same in writing; here BrokenPipe is no timeout.
#[test]
fn map_write_error_timeout_classification() {
    match map_write_error(io::Error::new(io::ErrorKind::TimedOut, "t")) {
        HttpError::Timeout => {}
        other => panic!("TimedOut must map to Timeout, got: {other}"),
    }
    match map_write_error(io::Error::new(io::ErrorKind::WouldBlock, "w")) {
        HttpError::Timeout => {}
        other => panic!("WouldBlock must map to Timeout, got: {other}"),
    }
    match map_write_error(io::Error::new(io::ErrorKind::BrokenPipe, "b")) {
        HttpError::Write(e) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("BrokenPipe must stay Write, got: {other}"),
    }
}

// -- The deadline of an exchange --

/// [`post_plaintext`] to `addr`, with 2 s for connecting.
fn exchange_with(
    addr: SocketAddr,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<HttpResponse, HttpError> {
    let (name, path) = (server_name("localhost"), api_path("/v1"));
    let (port, connect) = (addr.port(), Duration::from_secs(2));
    post_plaintext(
        addr,
        &name,
        port,
        &path,
        &[],
        b"{}",
        connect,
        read_timeout,
        end,
        4096,
    )
}

/// As [`exchange_with`], for a stream.
fn open_with(
    addr: SocketAddr,
    read_timeout: Duration,
    end: impl Into<ExchangeEnd>,
) -> Result<HttpBodyStream, HttpError> {
    let (name, path) = (server_name("localhost"), api_path("/v1"));
    let (port, connect) = (addr.port(), Duration::from_secs(2));
    post_plaintext_streaming(
        addr,
        &name,
        port,
        &path,
        &[],
        b"{}",
        connect,
        read_timeout,
        end,
    )
}

/// A server that accepts a connection, writes `head` and then sends `drip` byte by byte, with a
/// pause of `every`, until `drip` is empty or `stop` has passed; then it closes. Fixture trap: each
/// pause is shorter than the read timeout of the cell, so without a deadline the exchange would
/// only end with the server.
fn trickling_server(
    head: &'static [u8],
    drip: &'static [u8],
    every: Duration,
    stop: Duration,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let (listener, addr) = loopback();
    let handle = std::thread::spawn(move || {
        let Ok((mut conn, _)) = listener.accept() else {
            return;
        };
        let start = Instant::now();
        if conn.write_all(head).is_err() {
            return;
        }
        for byte in drip {
            if start.elapsed() >= stop {
                return;
            }
            std::thread::sleep(every);
            if conn.write_all(std::slice::from_ref(byte)).is_err() {
                return;
            }
        }
    });
    (addr, handle)
}

/// A server that accepts a connection and reads nothing until the cell releases it, so the buffers
/// fill and a large write blocks. Fixture trap: it holds the connection for longer than writes
/// without a deadline block (30 s each); otherwise the client would see the end of the server and
/// not its own deadline.
fn non_reading_server() -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (listener, addr) = loopback();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let Ok((conn, _)) = listener.accept() else {
            return;
        };
        match released.recv_timeout(Duration::from_secs(300)) {
            Ok(()) | Err(_) => drop(conn),
        }
    });
    (addr, handle, release)
}

/// A server that accepts connections for `listen` and counts them.
fn counting_server(listen: Duration) -> (std::net::SocketAddr, std::thread::JoinHandle<usize>) {
    let (listener, addr) = loopback();
    listener
        .set_nonblocking(true)
        .expect("fixture: a non-blocking listener");
    let handle = std::thread::spawn(move || {
        let start = Instant::now();
        let mut accepted = 0_usize;
        while start.elapsed() < listen {
            match listener.accept() {
                Ok(_) => accepted = accepted.saturating_add(1),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        accepted
    });
    (addr, handle)
}

/// Two connected ends: the socket with `deadline`, and the other side.
fn deadline_pair(deadline: Instant) -> (DeadlineTcp, std::net::TcpStream) {
    let (listener, addr) = loopback();
    let mut socket = connect_tcp(addr, FIVE_S, FIVE_S, ample_deadline().into())
        .expect("fixture: the connect succeeds");
    socket.end = deadline.into();
    let (peer, _) = listener.accept().expect("fixture: accept");
    (socket, peer)
}

/// `connect_tcp` sets `TCP_NODELAY` and gives the socket the read timeout and `WRITE_TIMEOUT`.
#[test]
fn connect_tcp_sets_nodelay_and_each_call_its_timeout() {
    let (_listener, addr) = loopback();
    let read_timeout = Duration::from_millis(1234);
    let socket = connect_tcp(addr, FIVE_S, read_timeout, ample_deadline().into());
    let socket = socket.expect("connect");
    assert!(socket.tcp.nodelay().expect("nodelay readable"));
    assert_eq!(socket.read_timeout, read_timeout);
    assert_eq!(socket.write_timeout, WRITE_TIMEOUT);
}

/// A call that reads and one that writes end at their own limit, also if that lies beyond the
/// first look for a stop, long before the deadline. Fixture trap: the other side is silent and
/// reads nothing, and the send buffer is full before the write.
#[test]
fn a_call_on_the_socket_ends_at_its_own_limit() {
    let (mut socket, _peer) = deadline_pair(ample_deadline());
    let (short, long) = (Duration::from_millis(100), Duration::from_millis(1_300));
    let took = |call: &mut dyn FnMut() -> io::Result<usize>| {
        let start = Instant::now();
        let kind = call().expect_err("nothing moves").kind();
        (kind, start.elapsed())
    };
    socket.write_timeout = short;
    while socket.write(&[0; 65_536]).is_ok() {}
    for (reads, writes) in [(long, short), (short, long)] {
        (socket.read_timeout, socket.write_timeout) = (reads, writes);
        let read = took(&mut || socket.read(&mut [0]));
        let write = took(&mut || socket.write(&[0; 65_536]));
        for ((kind, took), limit) in [(read, reads), (write, writes)] {
            assert_eq!(kind, io::ErrorKind::TimedOut);
            assert!(took >= limit && took < limit + long, "{limit:?}: {took:?}");
        }
    }
}

/// A refused connection is `HttpError::Connect` with its own kind; the port is a closed one
/// (`test_support.rs::reserved_loopback_port`).
#[test]
fn connect_tcp_refused_maps_to_connect_error() {
    let port = crate::test_support::reserved_loopback_port().get();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Err(err) = connect_tcp(addr, FIVE_S, FIVE_S, ample_deadline().into()) else {
        panic!("nobody listens, the connect must fail");
    };
    match err {
        HttpError::Connect(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused),
        other => panic!("expected HttpError::Connect, got {other}"),
    }
}

/// After the deadline the socket reads nothing: the call is `TimedOut`, and the bytes of the other
/// side stay unread.
#[test]
fn a_socket_past_its_deadline_reads_nothing() {
    let (mut socket, mut peer) = deadline_pair(Instant::now());
    peer.write_all(b"ready").expect("fixture: the peer writes");
    let mut buf = [0u8; 16];
    let err = socket.read(&mut buf).expect_err("past the deadline");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let timeout = socket.tcp.set_read_timeout(Some(FIVE_S));
    timeout.expect("fixture: read timeout");
    let n = socket.tcp.read(&mut buf).expect("fixture: the bytes wait");
    assert_eq!(buf.get(..n), Some(b"ready".as_slice()));
}

/// After the deadline the socket writes nothing: the call is `TimedOut`, and the other side gets no
/// byte.
#[test]
fn a_socket_past_its_deadline_writes_nothing() {
    let (mut socket, mut peer) = deadline_pair(Instant::now());
    let err = socket.write(b"request").expect_err("past the deadline");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    drop(socket);
    peer.set_read_timeout(Some(FIVE_S))
        .expect("fixture: read timeout");
    let mut got = Vec::new();
    let read = peer.read_to_end(&mut got);
    read.expect("fixture: the socket closed");
    assert!(got.is_empty(), "the peer received: {got:?}");
}

/// A signal does not end a read: the socket reads on and gives the bytes that come afterwards. Nor
/// does it put the end of a silent one off, not even in a stream, where there is no deadline.
#[test]
fn a_signal_does_not_break_a_read_of_the_socket() {
    use std::os::unix::thread::JoinHandleExt as _;
    let (mut socket, mut peer) = deadline_pair(ample_deadline());
    let limit = Duration::from_millis(700);
    (socket.phase, socket.read_timeout) = (Phase::Stream, limit);
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        let n = socket.read(&mut buf).expect("the signals do not end it");
        let start = Instant::now();
        let kind = socket.read(&mut [0]).expect_err("nothing comes").kind();
        (buf[..n].to_vec(), kind, start.elapsed())
    });
    let every = Duration::from_millis(30);
    crate::test_support::interrupt_thread(reader.as_pthread_t(), 10, every);
    peer.write_all(b"after").expect("fixture: the peer writes");
    crate::test_support::interrupt_thread(reader.as_pthread_t(), 25, every);
    let (got, kind, took) = reader.join().expect("the reader returns");
    assert_eq!(
        (got.as_slice(), kind),
        (&b"after"[..], io::ErrorKind::TimedOut)
    );
    assert!(took >= limit && took < 2 * limit - every, "{took:?}");
}

/// A signal does not end a write that waits for room in the full send buffer: it goes on waiting
/// and writes as soon as the other side reads. ⛔ Fixture trap: the buffer is full before the call
/// begins; otherwise the call would write a part and return, and no signal would ever interrupt it.
#[test]
fn a_signal_does_not_break_a_write_of_the_socket() {
    use std::os::unix::thread::JoinHandleExt as _;
    let (socket, mut peer) = deadline_pair(ample_deadline());
    socket
        .tcp
        .set_nonblocking(true)
        .expect("fixture: nonblocking");
    let fill = [0x61u8; 65_536];
    loop {
        match (&socket.tcp).write(&fill) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("fixture: filling the send buffer: {e}"),
        }
    }
    socket
        .tcp
        .set_nonblocking(false)
        .expect("fixture: blocking again");
    let writer = std::thread::spawn(move || {
        let mut socket = socket;
        socket.write(b"after the signal")
    });
    crate::test_support::interrupt_thread(writer.as_pthread_t(), 10, Duration::from_millis(30));
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .expect("fixture: read timeout");
    let mut sink = [0u8; 65_536];
    while !writer.is_finished() {
        match peer.read(&mut sink) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!("fixture: the peer reads: {e}"),
        }
    }
    let written = writer
        .join()
        .expect("the writer returns")
        .expect("the write survives the signals");
    assert!(written > 0, "the write wrote bytes");
}

/// A response that comes byte by byte ends at the deadline, although each byte comes before the
/// read timeout.
#[test]
fn post_plaintext_ends_a_trickling_answer_at_the_exchange_deadline() {
    let (addr, server) = trickling_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n",
        &[b'x'; 1000],
        Duration::from_millis(70),
        Duration::from_secs(4),
    );
    let start = Instant::now();
    let result = exchange_with(
        addr,
        Duration::from_secs(2),
        deadline_in(Duration::from_millis(500)),
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(HttpError::AnswerTimeout)),
        "the deadline ends the answer, got: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the server trickles for 4 s"
    );
    server.join().expect("fixture: the server ends");
}

/// So does the head of a stream that comes byte by byte.
#[test]
fn post_plaintext_streaming_ends_a_trickling_head_at_the_exchange_deadline() {
    let (addr, server) = trickling_server(
        b"",
        b"HTTP/1.1 200 OK\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n",
        Duration::from_millis(70),
        Duration::from_secs(4),
    );
    let start = Instant::now();
    let err = open_with(
        addr,
        Duration::from_secs(2),
        deadline_in(Duration::from_millis(500)),
    )
    .err();
    let elapsed = start.elapsed();
    assert!(
        matches!(err, Some(HttpError::AnswerTimeout)),
        "the deadline ends the head, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the server trickles for 4 s"
    );
    server.join().expect("fixture: the server ends");
}

/// After its head a stream has no deadline: the body comes byte by byte beyond it and arrives
/// completely. Fixture trap: the head comes in one piece and before the deadline.
#[test]
fn a_plaintext_stream_reads_past_the_exchange_deadline_after_its_head() {
    let (addr, server) = trickling_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n",
        b"abcdefghijklmnopqrst",
        Duration::from_millis(100),
        Duration::from_secs(10),
    );
    let open = open_with(
        addr,
        Duration::from_secs(2),
        deadline_in(Duration::from_secs(1)),
    )
    .expect("the head arrives before the deadline");
    let (got, bytes, end) = received(open).expect("the body arrives after the deadline");
    assert_eq!(got, b"abcdefghijklmnopqrst");
    assert_eq!(bytes, 20);
    assert_eq!(end, StreamBodyEnd::Completed);
    server.join().expect("fixture: the server ends");
}

/// The same over TLS, with `post_streaming`. Fixture trap: the head comes in one piece and before
/// the deadline.
#[test]
fn a_tls_stream_reads_past_the_exchange_deadline_after_its_head() {
    let (listener, server_config) = make_tls_test_server();
    let addr = listener.local_addr().expect("fixture: the address");
    let server = std::thread::spawn(move || {
        let mut stream = accept_tls(&listener, &server_config);
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).expect("fixture: the request arrives");
        assert!(n > 0, "fixture: the request arrives");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n")
            .expect("fixture: the head is written");
        stream.flush().expect("fixture: the head is sent");
        for byte in b"abcdefghijklmnopqrst" {
            std::thread::sleep(Duration::from_millis(100));
            stream
                .write_all(std::slice::from_ref(byte))
                .expect("fixture: a byte is written");
            stream.flush().expect("fixture: a byte is sent");
        }
    });

    let config = tls_config_pinned_with_roots(&[TEST_CERT_SHA256.to_string()], test_ca_roots())
        .expect("fixture: the configuration");
    let (open, _) = open_tls(&config, addr, FIVE_S, deadline_in(Duration::from_secs(1)))
        .expect("the head arrives before the deadline");
    let (got, bytes, end) = received(open).expect("the body arrives after the deadline");
    assert_eq!(got, b"abcdefghijklmnopqrst");
    assert_eq!(bytes, 20);
    assert_eq!(end, StreamBodyEnd::Completed);
    server.join().expect("fixture: the server ends");
}

/// If the server stays silent and the deadline comes before the read timeout, the exchange ends at
/// the deadline.
#[test]
fn the_exchange_deadline_cuts_a_silent_answer_before_the_read_timeout() {
    let (addr, server) = silent_server(Duration::from_secs(40));
    let start = Instant::now();
    let result = exchange_with(
        addr,
        Duration::from_secs(30),
        deadline_in(Duration::from_millis(300)),
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(HttpError::AnswerTimeout)),
        "the deadline ends the exchange, got: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the read timeout is 30 s"
    );
    server.join().expect("fixture: the server ends");
}

/// An answer may take longer than the read timeout, before its head and in its body. For a stream
/// that holds for the head; its body has the read timeout.
#[test]
fn an_answer_may_be_later_than_the_read_timeout_and_the_body_of_a_stream_not() {
    let late = || {
        trickling_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n",
            b"\r\nx",
            Duration::from_millis(300),
            Duration::from_secs(10),
        )
    };
    let read_timeout = Duration::from_millis(100);
    let (addr, server) = late();
    let whole = exchange_with(addr, read_timeout, ample_deadline()).expect("the answer arrives");
    assert_eq!((whole.status, whole.body.as_slice()), (200, &b"x"[..]));
    server.join().expect("fixture: the server ends");

    let (addr, server) = late();
    let open = open_with(addr, read_timeout, ample_deadline()).expect("the head arrives");
    let end = received(open).err();
    assert!(matches!(end, Some(HttpError::Timeout)), "got: {end:?}");
    server.join().expect("fixture: the server ends");
}

/// The same over TLS, where the answer comes after 1.5 s with a read timeout of 1 s.
#[test]
fn an_answer_over_tls_may_be_later_than_the_read_timeout() {
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (addr, server) = answering_tls_server(2, Duration::from_millis(1_500), answer);
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");
    let read_timeout = Duration::from_secs(1);
    let whole = post_tls(&config, addr, read_timeout, ample_deadline());
    assert_eq!(whole.expect("the answer arrives").0.body, b"ok");
    let open = open_tls(&config, addr, read_timeout, ample_deadline());
    assert_eq!(open.expect("the head arrives").0.status, 200);
    server.join().expect("fixture: the server ends");
}

/// The time until the deadline belongs to the answer alone: a server that goes silent in the
/// handshake ends the exchange at the read timeout, also if pieces of its handshake have come.
/// Fixture trap: they are further apart than the read timeout, so a pause that rustls took for the
/// end of the handshake (see `DeadlineTcp::within`) would give the server until the deadline.
#[test]
fn a_handshake_that_does_not_end_has_the_read_timeout() {
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");
    // The start of a ServerHello of 122 bytes.
    for pieces in [&[][..], &[0x16, 3, 3, 0, 0x7a, 2]] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: bind loopback");
        let addr = listener.local_addr().expect("fixture: the address");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("fixture: accept");
            for piece in pieces.chunks(1) {
                if conn.write_all(piece).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            while conn.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {}
        });
        let start = Instant::now();
        let error = post_tls(
            &config,
            addr,
            Duration::from_millis(200),
            deadline_in(FIVE_S),
        )
        .err();
        assert!(matches!(error, Some(HttpError::Timeout)), "got: {error:?}");
        assert!(start.elapsed() < Duration::from_secs(3), "{pieces:?}");
        server.join().expect("fixture: the server ends");
    }
}

/// The end of an exchange `grace` after the stop that `asked` names, its own deadline far away.
fn stops(asked: impl Fn() -> bool + Send + Sync + 'static, grace: Duration) -> ExchangeEnd {
    let asked = Arc::new(asked);
    ExchangeEnd::from(ample_deadline()).or_when(Stopping { asked, grace })
}

/// A stop leaves an exchange its grace once, counted from the first look: a deadline before that
/// stays, and later looks do not put the end off.
#[test]
fn a_stop_brings_the_end_forward_once() {
    let (long, short) = (Duration::from_secs(40), Duration::from_millis(80));
    let mut end = stops(|| true, long);
    assert!(end.remaining() <= long);
    std::thread::sleep(short);
    assert!(
        end.remaining() <= long - short,
        "the grace does not start anew"
    );
    let asked = Arc::new(|| true);
    let mut end = ExchangeEnd::from(deadline_in(short)).or_when(Stopping { asked, grace: long });
    assert!(end.remaining() <= short, "the deadline comes first");
    assert!(stops(|| false, short).remaining() > long, "no stop");
}

/// If the gateway stops while the answer is awaited, the exchange ends after the grace; an answer
/// within it still arrives. A handshake that hangs ends in the same way.
#[test]
fn a_stop_ends_an_exchange_after_its_grace() {
    let (addr, server) = silent_server(Duration::from_secs(40));
    let start = Instant::now();
    let asked = move || start.elapsed() > Duration::from_millis(300);
    let result = exchange_with(addr, FIVE_S, stops(asked, Duration::from_millis(200)));
    let took = start.elapsed();
    assert!(
        matches!(result, Err(HttpError::AnswerTimeout)),
        "{result:?}"
    );
    assert!(
        took > Duration::from_millis(500) && took < FIVE_S,
        "{took:?}"
    );
    server.join().expect("fixture: the server ends");
    let (answer, pause) = (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n", b"\r\nx");
    let (addr, server) = trickling_server(answer, pause, Duration::from_millis(300), FIVE_S);
    let whole = exchange_with(addr, FIVE_S, stops(|| true, FIVE_S)).expect("within the grace");
    assert_eq!(whole.body, b"x");
    server.join().expect("fixture: the server ends");
    let (addr, server) = silent_server(Duration::from_secs(40));
    let config = tls_config_with_roots(test_ca_roots()).expect("fixture: the configuration");
    let start = Instant::now();
    let end = stops(|| true, Duration::from_millis(200));
    let error = post_tls(&config, addr, Duration::from_secs(30), end).err();
    assert!(matches!(error, Some(HttpError::Timeout)), "{error:?}");
    assert!(start.elapsed() < FIVE_S, "the read timeout is 30 s");
    server.join().expect("fixture: the server ends");
}

/// After the deadline no connection is made.
#[test]
fn an_exchange_past_its_deadline_opens_no_connection() {
    let (addr, server) = counting_server(Duration::from_millis(500));
    let passed = Instant::now();
    let result = exchange_with(addr, Duration::from_secs(2), passed);
    assert!(
        matches!(result, Err(HttpError::Connect(ref e)) if e.kind() == io::ErrorKind::TimedOut),
        "no connection past the deadline, got: {result:?}"
    );
    assert_eq!(
        server.join().expect("fixture: the server ends"),
        0,
        "no connection reaches the destination"
    );
}

/// A request that the server does not take ends at the deadline and not only at the write timeout.
/// Fixture trap: the body is larger than the buffers of both sides; otherwise the write would not
/// block.
#[test]
fn the_exchange_deadline_cuts_a_request_the_destination_does_not_take() {
    let (addr, server, release) = non_reading_server();
    let body = vec![0u8; 32 * 1024 * 1024];
    let start = Instant::now();
    let result = post_plaintext(
        addr,
        &server_name("localhost"),
        addr.port(),
        &api_path("/v1"),
        &[],
        &body,
        Duration::from_secs(2),
        Duration::from_secs(2),
        deadline_in(Duration::from_millis(300)),
        4096,
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(HttpError::Timeout)),
        "the deadline ends the request, got: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "ended after {elapsed:?}, the write timeout is 30 s"
    );
    release.send(()).expect("fixture: the server waits");
    server.join().expect("fixture: the server ends");
}
