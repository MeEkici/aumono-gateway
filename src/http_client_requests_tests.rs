//! How a request is written: its form, in one write, and its buffer, which carries the key.
//! Included via `#[path]` in `http_client_tests.rs` (`mod requests`). ⛔ PATH TRAP: `super::` is
//! `http_client::tests` here, NOT `http_client`.

use super::*;

// -- The form of a request --

/// The request line, the headers in this order, the empty line and the body.
#[test]
fn send_request_correct_http_format() {
    let mut buf = Vec::new();
    send_request(
        &mut buf,
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &[crate::config::header_for_test(
            "Authorization",
            "Bearer key",
        )],
        b"{}",
    )
    .unwrap();

    // RFC 9112 §3. `Connection: close` is always there.
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        "POST /v1/messages HTTP/1.1\r\n\
         Host: api.example.com:443\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\
         Authorization: Bearer key\r\n\
         \r\n\
         {}"
    );
}

// -- One write per request --

/// A stream that records: each `write` is a segment of its own, and `flush` is counted. `cap`
/// limits how many bytes a `write` takes, and with `fail_kind` every `write` fails.
struct RecordingStream {
    segments: Vec<Vec<u8>>,
    flushes: usize,
    cap: Option<usize>,
    fail_kind: Option<io::ErrorKind>,
}

impl RecordingStream {
    fn accepting_all() -> Self {
        Self {
            segments: Vec::new(),
            flushes: 0,
            cap: None,
            fail_kind: None,
        }
    }

    fn accepting_at_most(cap: usize) -> Self {
        Self {
            cap: Some(cap),
            ..Self::accepting_all()
        }
    }

    fn failing_with(kind: io::ErrorKind) -> Self {
        Self {
            fail_kind: Some(kind),
            ..Self::accepting_all()
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.segments.concat()
    }
}

impl Write for RecordingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(kind) = self.fail_kind {
            return Err(io::Error::new(kind, "fixture: write fails"));
        }
        let n = match self.cap {
            Some(cap) => buf.len().min(cap),
            None => buf.len(),
        };
        self.segments.push(buf[..n].to_vec());
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

/// Two headers, through the real rules.
fn wire_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        crate::config::header_for_test("x-api-key", "sk-test"),
        crate::config::header_for_test("anthropic-version", "2026-10-21"),
    ]
}
const WIRE_BODY: &[u8] = b"{\"k\":1}";
/// The request by the rules of RFC 7230 §3.1.1 (request line), §3.2 (headers) and §3.3.2
/// (Content-Length, 7 bytes of body), and not taken from the code.
const WIRE_REQUEST: &[u8] = b"POST /v1/messages HTTP/1.1\r\n\
    Host: api.example.com:443\r\n\
    Content-Length: 7\r\n\
    Connection: close\r\n\
    x-api-key: sk-test\r\n\
    anthropic-version: 2026-10-21\r\n\
    \r\n\
    {\"k\":1}";

/// The whole request goes out in ONE `write` with one `flush`; otherwise Nagle would hold back each
/// segment until the one before it is acknowledged.
#[test]
fn send_request_writes_whole_request_in_one_write() {
    let mut stream = RecordingStream::accepting_all();
    send_request(
        &mut stream,
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &wire_headers(),
        WIRE_BODY,
    )
    .expect("clean request");
    assert_eq!(
        stream.bytes(),
        WIRE_REQUEST.to_vec(),
        "the bytes must match the literal of the RFC"
    );
    assert_eq!(
        stream.segments.len(),
        1,
        "the request must go out in ONE write"
    );
    assert_eq!(stream.flushes, 1, "exactly one flush");
}

/// If the stream only takes small pieces, everything is still written, with the same bytes.
#[test]
fn send_request_completes_partial_writes() {
    let mut stream = RecordingStream::accepting_at_most(5);
    send_request(
        &mut stream,
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &wire_headers(),
        WIRE_BODY,
    )
    .expect("partial writes are completed");
    assert_eq!(stream.bytes(), WIRE_REQUEST.to_vec());
    assert!(
        stream
            .segments
            .iter()
            .all(|s| !s.is_empty() && s.len() <= 5),
        "fixture: every segment has 1..=5 bytes"
    );
}

/// An error in writing is `HttpError::Write` with its own kind.
#[test]
fn send_request_write_error_maps_to_http_error_write() {
    let mut stream = RecordingStream::failing_with(io::ErrorKind::BrokenPipe);
    let err = send_request(
        &mut stream,
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &[],
        b"{}",
    )
    .expect_err("failing stream");
    match err {
        HttpError::Write(e) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("expected HttpError::Write, got {other}"),
    }
    assert!(stream.segments.is_empty(), "nothing arrives");
}

/// I-8: the buffer of the request carries the API key; the compiler checks that it is
/// `ZeroizeOnDrop`.
#[test]
fn request_buffer_is_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let request = build_request(
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &wire_headers(),
        WIRE_BODY,
    );
    pin(&request);
    assert_eq!(request.as_slice(), WIRE_REQUEST);
}

/// I-8: the buffer has exactly the right size from the start; growing would leave a part of the key
/// in freed memory that is not zeroed.
#[test]
fn request_buffer_is_allocated_once_with_exact_size() {
    let request = build_request(
        &server_name("api.example.com"),
        443,
        &api_path("/v1/messages"),
        &wire_headers(),
        WIRE_BODY,
    );
    assert_eq!(
        request.capacity(),
        request.len(),
        "capacity == length: measured exactly, it never grows"
    );
}

/// Without headers and with an empty body there are only the lines that must be there, with
/// `Content-Length: 0`; the size is exact here too.
#[test]
fn build_request_without_headers_and_empty_body() {
    let request = build_request(&server_name("h"), 80, &api_path("/p"), &[], b"");
    assert_eq!(
        request.as_slice(),
        b"POST /p HTTP/1.1\r\nHost: h:80\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(request.capacity(), request.len());
}
