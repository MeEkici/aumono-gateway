//! Reading a response as the CLI does: its status, its length, its limits and its deadline.
//! Included via `#[path]` in `wire_tests.rs` (`mod responses`). ⛔ PATH TRAP: `super::` is
//! `wire::tests` here, NOT `wire`.

use super::*;

/// Reads `bytes` as the CLI reads a response: they are in the stream, then the connection ends. No
/// cell reaches the deadline (5 s).
fn answer(bytes: &[u8]) -> Result<(u16, Vec<u8>), WireError> {
    let (daemon_end, cli_end) = pair(Duration::from_secs(5));
    (&daemon_end).write_all(bytes).unwrap();
    drop(daemon_end);
    read_response(&cli_end, Instant::now() + Duration::from_secs(5))
}

#[test]
fn read_response_parses_status_and_body() {
    let (status, body) = answer(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").unwrap();
    assert_eq!(status, 503);
    assert_eq!(body, b"{}");
}

#[test]
fn read_response_requires_content_length() {
    assert!(matches!(
        answer(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}"),
        Err(WireError::LengthMissing)
    ));
}

#[test]
fn read_response_rejects_conflicting_lengths() {
    assert!(matches!(
        answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}"),
        Err(WireError::LengthConflict)
    ));
}

#[test]
fn read_response_rejects_oversized_body_before_allocation() {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        u64::from(MAX_MESSAGE_SIZE) + 1
    );
    assert!(matches!(
        answer(head.as_bytes()),
        Err(WireError::MessageTooLarge { .. })
    ));
}

#[test]
fn read_response_body_eof_is_io_error() {
    assert!(matches!(
        answer(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}"),
        Err(WireError::Io(_))
    ));
}

/// Before the first byte of the body the CLI reserves at most 64 KiB too, even if the head
/// announces the largest length. Fixture trap: the watch only sees the memory of its own thread, so
/// the reader runs in the thread of the cell.
#[test]
fn read_response_reserves_no_more_than_the_first_step_before_the_body() {
    let mut bytes =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_MESSAGE_SIZE}\r\n\r\n").into_bytes();
    bytes.push(b'x');
    let watch = crate::test_support::LargestAllocation::start();
    let outcome = answer(&bytes);
    let largest = watch.finish();
    assert!(
        matches!(&outcome, Err(WireError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{outcome:?}"
    );
    assert!(largest <= 64 * 1024, "largest allocation {largest}");
}

#[test]
fn read_response_non_http_input_is_rejected() {
    // Without an empty line the connection ends within the head.
    assert!(matches!(
        answer(b"\0\0\0b{\"status\":\"ok\"}"),
        Err(WireError::Io(_))
    ));
    // With an empty line but without a status line it is the syntax.
    assert!(matches!(
        answer(b"xyz\r\n\r\n"),
        Err(WireError::HeadInvalid("syntax"))
    ));
}

/// A head of exactly `MAX_HEAD_BYTES` with its empty line is read; one byte more is `HeadTooLarge`.
#[test]
fn read_response_head_cap_bva_8192_ok_8193_rejected() {
    let build = |total: usize| {
        let fixed = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Pad: ";
        let tail = "\r\n\r\n";
        let pad = total - fixed.len() - tail.len();
        let mut s = String::from(fixed);
        s.push_str(&"x".repeat(pad));
        s.push_str(tail);
        assert_eq!(s.len(), total);
        s.into_bytes()
    };
    let mut ok = build(MAX_HEAD_BYTES);
    ok.push(b'z');
    let (status, body) = answer(&ok).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"z");

    let mut too_big = build(MAX_HEAD_BYTES + 1);
    too_big.push(b'z');
    assert!(matches!(answer(&too_big), Err(WireError::HeadTooLarge)));
}

/// After the deadline the CLI reads nothing: the result is `Io(TimedOut)`, although the whole
/// response is there. The counterpart: `read_response_parses_status_and_body`.
#[test]
fn read_response_after_its_deadline_times_out_before_the_first_read() {
    let (daemon_end, cli_end) = pair(Duration::from_secs(5));
    (&daemon_end)
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        .unwrap();
    match read_response(&cli_end, Instant::now()) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
        other => panic!("unexpected {other:?}"),
    }
}

/// If the timeout cannot be set, reading ends with that error and reads no byte. ⚠ Fixture trap:
/// this stream gives bytes with every read, so a reader that ignores the error would go on until
/// `HeadTooLarge`.
#[test]
fn read_response_without_a_settable_deadline_reads_nothing() {
    #[derive(Clone, Copy)]
    struct NoDeadline;
    impl io::Read for NoDeadline {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(b'H');
            Ok(buf.len())
        }
    }
    impl io::Write for NoDeadline {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ClientStream for NoDeadline {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Err(io::Error::other("no deadline"))
        }
        fn set_nonblocking(&self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self, _: std::net::Shutdown) -> io::Result<()> {
            Ok(())
        }
    }
    match read_response(NoDeadline, Instant::now() + Duration::from_secs(5)) {
        Err(WireError::Io(e)) => assert_eq!(e.to_string(), "no deadline"),
        other => panic!("unexpected {other:?}"),
    }
}
