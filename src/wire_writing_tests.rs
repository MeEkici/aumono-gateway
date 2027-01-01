//! What is written, byte for byte (RFC 9112), and the writer that ends at its deadline.
//! Included via `#[path]` in `wire_tests.rs` (`mod writing`). ⛔ PATH TRAP: `super::` is
//! `wire::tests` here, NOT `wire`.

use super::*;

// -- What is written, byte for byte (RFC 9112) --

#[test]
fn write_response_exact_bytes() {
    let mut out = Vec::new();
    write_response(&mut out, 403, br#"{"a":1}"#, &[]).unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
    );
}

/// The headers of the caller come before `Connection`; whoever sends `Upgrade` names it there too
/// (RFC 9110 §7.8).
#[test]
fn write_response_puts_extra_headers_first_and_names_upgrade_in_connection() {
    let mut out = Vec::new();
    write_response(&mut out, 426, b"{}", &[("Upgrade", UPGRADE_TUNNEL)]).unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 426 Upgrade Required\r\nContent-Type: application/json\r\nContent-Length: 2\r\nUpgrade: aumono-tunnel/1\r\nConnection: upgrade, close\r\n\r\n{}"
    );

    let mut out = Vec::new();
    write_response(&mut out, 405, b"{}", &[("Allow", "GET")]).unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: 2\r\nAllow: GET\r\nConnection: close\r\n\r\n{}"
    );
}

#[test]
fn write_response_unknown_status_gets_generic_phrase() {
    let mut out = Vec::new();
    write_response(&mut out, 299, b"", &[]).unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 299 Status\r\n"),
        "{:?}",
        String::from_utf8_lossy(&out)
    );
}

// -- Writing with a deadline --

/// After the deadline nothing is written: the call is `TimedOut`, and the other side gets no byte.
#[test]
fn a_deadline_writer_past_its_deadline_writes_nothing() {
    let (reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    let mut writer = DeadlineWriter::new(&writer_end, Instant::now());
    let err = writer
        .write(b"x")
        .expect_err("a passed deadline writes nothing");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    drop(writer_end);
    let mut got = Vec::new();
    (&reader_end)
        .read_to_end(&mut got)
        .expect("fixture: read to the end");
    assert!(got.is_empty(), "nothing reaches the reader: {got:?}");
}

/// If the timeout cannot be set, writing ends with that error and without a byte. ⚠ LIMIT: on
/// something that is no socket sending would fail too (ENOTSOCK), so the cell shows that no byte is
/// written, but not that this error comes from setting the timeout.
#[test]
fn a_deadline_writer_whose_deadline_cannot_be_set_writes_nothing() {
    let not_a_socket = crate::test_support::not_a_socket();
    let mut writer = DeadlineWriter::new(&not_a_socket, Instant::now() + Duration::from_secs(5));
    let err = writer
        .write(b"x")
        .expect_err("without a deadline nothing is written");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTSOCK), "{err}");
}

/// Each call writes at most a piece of 16 KiB.
#[test]
fn a_deadline_writer_writes_at_most_one_piece_per_call() {
    let (_reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    let mut writer = DeadlineWriter::new(&writer_end, Instant::now() + Duration::from_secs(5));
    let written = writer
        .write(&[0u8; 100_000])
        .expect("an empty send buffer takes a piece");
    assert_eq!(written, 16 * 1024);
}

/// A reader that reads at once gets the whole message.
#[test]
fn a_deadline_writer_delivers_a_whole_message_to_a_prompt_reader() {
    let (reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    let message: Vec<u8> = (0u8..=250).cycle().take(1024 * 1024).collect();
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        (&reader_end)
            .read_to_end(&mut got)
            .expect("fixture: read to the end");
        got
    });
    let mut writer = DeadlineWriter::new(&writer_end, Instant::now() + Duration::from_secs(5));
    writer
        .write_all(&message)
        .expect("a prompt reader takes the whole message");
    drop(writer_end);
    assert_eq!(reader.join().expect("fixture: the reader thread"), message);
}

/// If the reader is slow, writing ends at the deadline and not only when everything was read. ⚠
/// Fixture trap: the reader takes 128 KiB every 500 ms, so each single call gets on before its own
/// timeout; the message (2 MiB) is many times larger than the send buffer.
#[test]
fn a_deadline_writer_ends_at_its_deadline_while_the_reader_trickles() {
    let (reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    let reader = std::thread::spawn(move || {
        let mut piece = vec![0u8; 128 * 1024];
        loop {
            std::thread::sleep(Duration::from_millis(500));
            match (&reader_end).read(&mut piece) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    let started = Instant::now();
    let mut writer = DeadlineWriter::new(&writer_end, started + Duration::from_secs(1));
    let result = writer.write_all(&vec![0u8; 2 * 1024 * 1024]);
    let elapsed = started.elapsed();
    drop(writer_end);
    reader.join().expect("fixture: the reader thread");
    assert!(
        result.is_err(),
        "a trickling reader does not take 2 MiB within 1 s"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the deadline of 1 s governs the whole message, took {elapsed:?}"
    );
}

/// If the reader does not read at all, writing ends at the deadline too: no call waits for longer
/// than what is left.
#[test]
fn a_deadline_writer_ends_at_its_deadline_when_the_reader_stalls() {
    let (_reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let mut writer = DeadlineWriter::new(&writer_end, started + Duration::from_secs(1));
        let result = writer.write_all(&vec![0u8; 2 * 1024 * 1024]);
        done_tx
            .send((result.is_err(), started.elapsed()))
            .expect("the cell waits");
    });
    let (failed, elapsed) = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HANG: the writer did not return within 5 s");
    assert!(failed, "a stalled reader does not take 2 MiB");
    assert!(
        elapsed < Duration::from_secs(3),
        "the deadline of 1 s governs every call, took {elapsed:?}"
    );
}

#[test]
fn reason_phrases_cover_every_status_of_the_table() {
    for status in [
        101u16, 200, 400, 403, 404, 405, 407, 409, 411, 413, 426, 431, 500, 502, 503, 504,
    ] {
        assert_ne!(reason_phrase(status), "Status", "{status} needs its phrase");
    }
    // The words of RFC 9110 §15.5.8.
    assert_eq!(reason_phrase(407), "Proxy Authentication Required");
}

#[test]
fn write_stream_head_exact_bytes() {
    let mut out = Vec::new();
    write_stream_head(&mut out, 502).unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nGateway-Provider-Status: 502\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn write_connect_head_exact_bytes() {
    let mut out = Vec::new();
    write_connect_head(&mut out).unwrap();
    assert_eq!(out, b"HTTP/1.1 200 Connection established\r\n\r\n");
}

/// If writing or flushing fails, the error comes back as `Io` with its own kind; before flushing
/// the whole head was written.
#[test]
fn write_connect_head_passes_on_a_failed_write_and_a_failed_flush() {
    struct FailsToWrite;
    impl Write for FailsToWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    struct FailsToFlush(Vec<u8>);
    impl Write for FailsToFlush {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }

    match write_connect_head(&mut FailsToWrite) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("a failed write must come back as its io error, got {other:?}"),
    }
    let mut out = FailsToFlush(Vec::new());
    match write_connect_head(&mut out) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
        other => panic!("a failed flush must come back as its io error, got {other:?}"),
    }
    assert_eq!(out.0, b"HTTP/1.1 200 Connection established\r\n\r\n");
}

#[test]
fn write_upgrade_head_exact_bytes() {
    let mut out = Vec::new();
    write_upgrade_head(&mut out, UpgradeKind::Tunnel, &[]).unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: aumono-tunnel/1\r\nConnection: upgrade\r\n\r\n"
    );
}

/// The `101` for a session has the header with the token BEFORE the empty line.
#[test]
fn write_upgrade_head_session_carries_extra_headers_before_the_blank_line() {
    let mut out = Vec::new();
    write_upgrade_head(
        &mut out,
        UpgradeKind::Session,
        &[("Gateway-Session-Token", "00ff")],
    )
    .unwrap();
    assert_eq!(
        out,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: aumono-session/1\r\nConnection: upgrade\r\nGateway-Session-Token: 00ff\r\n\r\n"
    );
}

#[test]
fn send_request_exact_bytes() {
    let mut out = Vec::new();
    send_request(&mut out, br#"{"action":"gateway.reload"}"#).unwrap();
    assert_eq!(
        out,
        b"POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"action\":\"gateway.reload\"}"
    );
}
