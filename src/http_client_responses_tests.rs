//! How a response is read: its head, its body by length, in chunks or until the end of the
//! connection, interim responses, the limits, and a body that goes on piece by piece as a stream.
//! Included via `#[path]` in `http_client_tests.rs` (`mod responses`). ⛔ PATH TRAP: `super::` is
//! `http_client::tests` here, NOT `http_client`.

use super::*;

// -- Fixtures --

/// Gives exactly one byte per read(), like a connection with tiny pieces.
struct SlowReader<R>(R);

impl<R: Read> Read for SlowReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read(&mut buf[..1])
    }
}

// -- Chunks of a huge size --
//
// httparse accepts at most 16 hex digits; 16 times "f" is u64::MAX, which is usize::MAX here.

/// A single chunk of size usize::MAX is read only up to the limit.
#[test]
fn chunked_huge_chunk_size_no_crash() {
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
    let mut stream = std::io::Cursor::new(response.as_slice());
    let resp = read_response(&mut stream, 1024)
        .unwrap_or_else(|e| panic!("the huge chunk is read up to the limit, got: {e}"));
    assert!(
        resp.body.len() <= 1025,
        "body must be bounded: got {} bytes",
        resp.body.len()
    );
}

/// The counterpart: httparse refuses 17 digits.
#[test]
fn chunked_17_hex_digits_rejected_by_httparse() {
    // "1" and 16 times "0".
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n";
    let mut stream = std::io::Cursor::new(response.as_slice());
    let err = read_response(&mut stream, 1024).unwrap_err();
    assert_eq!(err.to_string(), "HTTP parse error: invalid chunk size");
}

/// A chunk of size usize::MAX after one of 5 bytes. ⛔ ONLY here the two sizes added together
/// overflow: with a plain `+` that would be a panic, also in the release build (`Cargo.toml`), and
/// the gateway would end. With a single chunk there is nothing to add to.
#[test]
fn chunked_multi_chunk_overflow_no_crash() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nffffffffffffffff\r\n";
    let mut stream = std::io::Cursor::new(response.as_slice());
    let resp = read_response(&mut stream, 1024)
        .unwrap_or_else(|e| panic!("the second chunk is read up to the limit, got: {e}"));
    assert!(
        resp.body.len() <= 1025,
        "body must be bounded: got {} bytes",
        resp.body.len()
    );
    assert_eq!(&resp.body[..5], b"hello", "first chunk data preserved");
}

/// A chunk size above `u32::MAX` is not cut.
#[test]
fn read_chunk_size_keeps_sizes_above_u32() {
    let mut buf = b"100000003\r\n".to_vec();
    let line =
        read_chunk_size(&mut std::io::empty(), &mut buf).expect("fixture: a whole size line");
    assert_eq!(line.consumed, 11);
    assert_eq!(line.size, 4_294_967_299);
}

#[test]
fn chunked_normal_body_works() {
    let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";
    let mut stream = std::io::Cursor::new(response.as_slice());
    let result = read_response(&mut stream, 1024).expect("normal chunked must succeed");
    assert_eq!(result.status, 200);
    assert_eq!(result.body, b"helloworld");
}

// -- read_headers --

/// The result points to the first byte of the body, and the bytes of the body are kept.
#[test]
fn read_headers_normal_response() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut stream = io::Cursor::new(data.as_slice());
    let mut buf = Vec::new();
    let header_end = read_headers(&mut stream, &mut buf, 0).unwrap();
    assert_eq!(
        &buf[..header_end],
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        "header_end must point after \\r\\n\\r\\n"
    );
    assert_eq!(
        &buf[header_end..],
        b"hello",
        "the bytes of the body after the header must be kept"
    );
}

/// If the connection ends before the head does, that is an error. ⛔ Without the check of n == 0 in
/// `read_headers` this would loop forever.
#[test]
fn read_headers_eof_before_complete() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"; // no \r\n\r\n
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_headers(&mut stream, &mut Vec::new(), 0).unwrap_err();
    match err {
        HttpError::Read(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected Read(UnexpectedEof), got: {other}"),
    }
}

/// One byte above MAX_HEADER_BYTES without an end of the head is HeaderTooLarge.
#[test]
fn read_headers_too_large() {
    let data = vec![b'A'; MAX_HEADER_BYTES + 1]; // no \r\n\r\n
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_headers(&mut stream, &mut Vec::new(), 0).unwrap_err();
    match err {
        HttpError::HeaderTooLarge(n) => {
            assert!(
                n > MAX_HEADER_BYTES,
                "the reported size must exceed the limit: {n}"
            );
        }
        other => panic!("expected HeaderTooLarge, got: {other}"),
    }
}

/// The counterpart: a head that ends within the limit.
#[test]
fn read_headers_within_limit_ok() {
    let mut data = vec![b'A'; 65530];
    data.extend_from_slice(b"\r\n\r\n"); // 65534 bytes, below MAX_HEADER_BYTES
    let mut stream = io::Cursor::new(data.as_slice());
    let header_end = read_headers(&mut stream, &mut Vec::new(), 0).unwrap();
    assert_eq!(header_end, 65534);
}

/// A head that arrives byte by byte is read in the same way.
#[test]
fn read_headers_byte_by_byte_delivery() {
    let data = b"HTTP/1.1 200 OK\r\n\r\n";
    let mut stream = SlowReader(io::Cursor::new(data.as_slice()));
    let mut buf = Vec::new();
    let header_end = read_headers(&mut stream, &mut buf, 0).unwrap();
    assert_eq!(&buf[..header_end], &data[..]);
}

/// Exactly MAX_HEADER_BYTES without an end of the head is NOT HeaderTooLarge yet: it reads on, and
/// the connection ends.
#[test]
fn read_headers_exactly_at_limit_no_header_too_large() {
    let data = vec![b'A'; MAX_HEADER_BYTES]; // no \r\n\r\n
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_headers(&mut stream, &mut Vec::new(), 0).unwrap_err();
    match err {
        HttpError::Read(e) => {
            assert_eq!(
                e.kind(),
                io::ErrorKind::UnexpectedEof,
                "at exactly MAX without \\r\\n\\r\\n: EOF, not HeaderTooLarge (strict >)"
            );
        }
        HttpError::HeaderTooLarge(_) => {
            panic!("must NOT be HeaderTooLarge at exactly MAX_HEADER_BYTES (strict >)");
        }
        other => panic!("unexpected: {other}"),
    }
}

// -- read_body_content_length --

/// Exactly the announced bytes.
#[test]
fn read_body_cl_exact_length() {
    let data = vec![b'X'; 10];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_content_length(&mut stream, &[], 10, 1024).unwrap();
    assert_eq!(body, vec![b'X'; 10]);
}

/// A body above the limit is read up to max + 1, so the caller can see that it is too long.
#[test]
fn read_body_cl_overflow_detection() {
    let data = vec![b'X'; 1000];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_content_length(&mut stream, &[], 1000, 100).unwrap();
    assert_eq!(body.len(), 101, "overflow detected at max+1 bytes");
}

/// The counterpart: a body of exactly the limit.
#[test]
fn read_body_cl_at_limit_no_overflow() {
    let data = vec![b'X'; 100];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_content_length(&mut stream, &[], 100, 100).unwrap();
    assert_eq!(body.len(), 100);
}

/// If fewer bytes arrive than were announced, that is an error.
#[test]
fn read_body_cl_truncated_stream() {
    let data = vec![b'X'; 50];
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_body_content_length(&mut stream, &[], 100, 1024).unwrap_err();
    match err {
        HttpError::Read(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected UnexpectedEof, got: {other}"),
    }
}

/// A length of 0 is an empty body.
#[test]
fn read_body_cl_zero_length() {
    let mut stream = io::Cursor::new(&[] as &[u8]);
    let body = read_body_content_length(&mut stream, &[], 0, 1024).unwrap();
    assert!(body.is_empty());
}

/// The bytes that came with the head are the beginning of the body.
#[test]
fn read_body_cl_already_read_consumed() {
    let already = b"hel";
    let remaining = b"lo wo";
    let mut stream = io::Cursor::new(remaining.as_slice());
    // 3 bytes with the head and 5 from the stream.
    let body = read_body_content_length(&mut stream, already, 8, 1024).unwrap();
    assert_eq!(body, b"hello wo");
}

// -- read_body_eof --

/// Everything until the end of the connection.
#[test]
fn read_body_eof_normal() {
    let data = vec![b'X'; 50];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_eof(&mut stream, &[], 1024).unwrap();
    assert_eq!(body.len(), 50);
}

/// A body above the limit is read up to max + 1.
#[test]
fn read_body_eof_overflow_detection() {
    let data = vec![b'X'; 200];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_eof(&mut stream, &[], 100).unwrap();
    assert_eq!(body.len(), 101, "overflow detected at max+1 bytes");
}

/// The counterpart: a body of exactly the limit.
#[test]
fn read_body_eof_at_limit_no_overflow() {
    let data = vec![b'X'; 100];
    let mut stream = io::Cursor::new(data.as_slice());
    let body = read_body_eof(&mut stream, &[], 100).unwrap();
    assert_eq!(body.len(), 100);
}

/// If the connection ends at once, the body is empty.
#[test]
fn read_body_eof_empty_stream() {
    let mut stream = io::Cursor::new(&[] as &[u8]);
    let body = read_body_eof(&mut stream, &[], 1024).unwrap();
    assert!(body.is_empty());
}

/// The bytes that came with the head come first.
#[test]
fn read_body_eof_already_read_combined() {
    let already = b"hel";
    let stream_data = b"lo";
    let mut stream = io::Cursor::new(stream_data.as_slice());
    let body = read_body_eof(&mut stream, already, 1024).unwrap();
    assert_eq!(body, b"hello");
}

/// The limit max + 1 counts for the bytes that came with the head too; below it the rest comes from
/// the stream.
#[test]
fn read_body_eof_takes_at_most_max_plus_one_of_the_bytes_read_with_the_head() {
    for (already, expected) in [
        (50, [vec![b'X'; 50], b"Y".to_vec()].concat()),
        (51, vec![b'X'; 51]),
        (52, vec![b'X'; 51]),
    ] {
        let mut stream = io::Cursor::new(b"YYY".as_slice());
        let body = read_body_eof(&mut stream, &vec![b'X'; already], 50).unwrap();
        assert_eq!(body, expected, "{already}");
    }
}

// -- read_response --

/// A body with Content-Length.
#[test]
fn read_response_content_length_mode() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
}

/// Without a length and without chunks the body ends with the connection.
#[test]
fn read_response_eof_mode() {
    let data = b"HTTP/1.1 200 OK\r\n\r\nhello";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
}

/// The status comes from the head.
#[test]
fn read_response_status_codes() {
    for (raw, expected) in [
        (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 200u16),
        (&b"HTTP/1.1 400 Bad Request\r\n\r\n"[..], 400),
        (&b"HTTP/1.1 500 Internal Server Error\r\n\r\n"[..], 500),
        (&b"HTTP/1.1 201 Created\r\n\r\n"[..], 201),
    ] {
        let mut stream = io::Cursor::new(raw);
        let resp = read_response(&mut stream, 1024).unwrap();
        assert_eq!(resp.status, expected);
    }
}

/// The names of the headers count in upper and lower case.
#[test]
fn read_response_case_insensitive_headers() {
    let data = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"abc");
    assert_eq!(resp.body.len(), 3, "content-length (lowercase) must work");
}

/// A limit of usize::MAX is refused at once, since max + 1 does not exist.
#[test]
fn read_response_max_response_bytes_overflow_rejected() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_response(&mut stream, usize::MAX).unwrap_err();
    assert_eq!(
        err.to_string(),
        "HTTP parse error: max_response_bytes too large for overflow detection"
    );
}

/// There is room for 64 headers; more are an error.
#[test]
fn read_response_too_many_headers_rejected() {
    let mut data = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..65 {
        data.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
    }
    data.extend_from_slice(b"\r\n");
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_response(&mut stream, 1024).unwrap_err();
    match err {
        HttpError::ParseError(_) => {}
        other => panic!("expected ParseError for >64 headers, got: {other}"),
    }
}

/// A response that is not HTTP is an error.
#[test]
fn read_response_malformed_status_line() {
    let data = b"GARBAGE NOT HTTP\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_response(&mut stream, 1024).unwrap_err();
    match err {
        HttpError::ParseError(_) => {}
        other => panic!("expected ParseError for malformed response, got: {other}"),
    }
}

/// A body without a length that came in one piece with the head ends at max + 1 like any other.
#[test]
fn read_response_caps_an_eof_body_read_with_the_head() {
    let data = [b"HTTP/1.1 200 OK\r\n\r\n".as_slice(), &[b'x'; 200]].concat();
    let resp = read_response(&mut io::Cursor::new(data.as_slice()), 50).unwrap();
    assert_eq!((resp.status, resp.body), (200, vec![b'x'; 51]));
}

// -- The length and the chunks of a response --

/// RFC 7230 §3.3.3: without chunks, two Content-Length headers with different values are an error.
#[test]
fn read_response_duplicate_content_length_different_rejected() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 100\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_response(&mut stream, 1024).unwrap_err();
    match err {
        HttpError::ParseError(msg) => {
            assert_eq!(
                msg,
                "duplicate Content-Length with differing values (RFC 7230 section 3.3.3)"
            );
        }
        other => panic!("expected ParseError, got: {other}"),
    }
}

/// The counterpart: with the same value they count as one (RFC 7230 §3.3.3).
#[test]
fn read_response_duplicate_content_length_same_value_ok() {
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"abc");
}

/// With chunks Content-Length does not count at all (RFC 7230 §3.3.3).
#[test]
fn read_response_chunked_ignores_duplicate_content_length() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\nContent-Length: 100\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"hello", "chunked must override CL");
}

/// A `Content-Length` that does not only have digits (RFC 9110 §8.6 `1*DIGIT`) is an error
/// (RFC 9112 §6.3), and the response is never read until the end of the connection instead. The
/// counterpart: a number, also with white space around it, is read with exactly that length.
#[test]
fn read_response_rejects_an_invalid_content_length() {
    for value in [
        "abc",
        "-1",
        "+3",
        "",
        "3, 3",
        "18446744073709551616",
        "99999999999999999999999",
    ] {
        let data = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\nabc");
        let mut stream = io::Cursor::new(data.into_bytes());
        match read_response(&mut stream, 1024) {
            Err(HttpError::ParseError(msg)) => assert_eq!(
                msg, "invalid Content-Length (RFC 9112 section 6.3)",
                "{value:?}"
            ),
            Err(other) => panic!("{value:?}: expected ParseError, got: {other}"),
            Ok(resp) => panic!("{value:?}: expected ParseError, got body {:?}", resp.body),
        }
    }
    for value in ["3", " 3 "] {
        let data = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\nabcdef");
        let mut stream = io::Cursor::new(data.into_bytes());
        let resp = read_response(&mut stream, 1024).unwrap_or_else(|e| panic!("{value:?}: {e}"));
        assert_eq!(resp.body, b"abc", "{value:?}");
    }
}

/// The announced length reserves no memory: at most 64 KiB for the head and for what has arrived.
///
/// Fixture trap: the watch only sees the memory of its own thread, so the reader reads from a
/// buffer in the thread of the cell.
#[test]
fn read_response_reserves_no_announced_length_before_the_body() {
    let announced = 4 * 1024 * 1024;
    let data = format!("HTTP/1.1 200 OK\r\nContent-Length: {announced}\r\n\r\nx").into_bytes();
    let mut stream = io::Cursor::new(data);
    let watch = crate::test_support::LargestAllocation::start();
    let outcome = read_response(&mut stream, 2 * announced);
    let largest = watch.finish();
    match outcome {
        Err(HttpError::Read(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        Err(other) => panic!("expected a read error, got: {other}"),
        Ok(resp) => panic!("expected a read error, got body {:?}", resp.body),
    }
    assert!(largest <= 64 * 1024, "largest allocation {largest}");
}

/// A length above `u32::MAX` is not cut.
#[test]
fn content_length_value_keeps_lengths_above_u32() {
    let got = content_length_value("4294967299").map_err(|e| e.to_string());
    assert_eq!(got, Ok(4_294_967_299));
}

/// Reads `data` once in one piece and once byte by byte.
fn read_response_both_ways(data: &[u8]) -> [Result<(u16, Vec<u8>), String>; 2] {
    let whole = read_response(&mut io::Cursor::new(data), 1024);
    let slow = read_response(&mut SlowReader(io::Cursor::new(data)), 1024);
    [whole, slow].map(|got| {
        got.map(|resp| (resp.status, resp.body))
            .map_err(|e| e.to_string())
    })
}

/// RFC 9110 §15.2: an interim response (1xx) ends with its head and is thrown away, also one that
/// names a length; status and body are those of the final response.
#[test]
fn read_response_skips_informational_responses() {
    let last = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    for interim in [
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 102 Processing\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
        "HTTP/1.1 199 Misc\r\n\r\n",
        "HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n",
    ] {
        let data = format!("{interim}{last}");
        for got in read_response_both_ways(data.as_bytes()) {
            assert_eq!(got, Ok((200, b"hello".to_vec())), "{interim:?}");
        }
    }
}

/// RFC 9110 §15.2.2: the client never asks for another protocol, so a `101` is an error, also after
/// an interim response.
#[test]
fn read_response_rejects_switching_protocols() {
    let switch = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n";
    let last = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let expected = "HTTP parse error: unexpected 101 Switching Protocols (RFC 9110 section 15.2.2)";
    for before in ["", "HTTP/1.1 100 Continue\r\n\r\n"] {
        let data = format!("{before}{switch}{last}");
        for got in read_response_both_ways(data.as_bytes()) {
            assert_eq!(got, Err(expected.to_string()), "{before:?}");
        }
    }
}

/// RFC 9112 §6.3 rule 1: 204 and 304 end with the head, whatever headers they have. The
/// counterpart: their neighbours 203, 205, 303 and 305 are read with their length.
#[test]
fn read_response_reads_no_body_for_204_and_304() {
    for (data, status) in [
        (
            "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello",
            204,
        ),
        (
            "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            204,
        ),
        ("HTTP/1.1 204 No Content\r\n\r\nhello", 204),
        (
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\nhello",
            304,
        ),
    ] {
        for got in read_response_both_ways(data.as_bytes()) {
            assert_eq!(got, Ok((status, Vec::new())), "{data:?}");
        }
    }
    for status in [203, 205, 303, 305] {
        let data = format!("HTTP/1.1 {status} X\r\nContent-Length: 5\r\n\r\nhello");
        for got in read_response_both_ways(data.as_bytes()) {
            assert_eq!(got, Ok((status, b"hello".to_vec())), "{status}");
        }
    }
}

/// The limit `MAX_HEADER_BYTES` counts for all heads of a response together, so interim responses
/// without end are `HeaderTooLarge`. The counterpart: interim responses just below the limit.
#[test]
fn read_response_bounds_all_heads_together() {
    let interim = "HTTP/1.1 100 Continue\r\n\r\n";
    let last = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let over = format!("{}{last}", interim.repeat(3000));
    assert!(
        over.len() > MAX_HEADER_BYTES + 4096,
        "fixture: more than the limit plus one read"
    );
    let whole = read_response(&mut io::Cursor::new(over.as_bytes()), 1024);
    let slow = read_response(&mut SlowReader(io::Cursor::new(over.as_bytes())), 1024);
    for got in [whole, slow] {
        match got {
            Err(HttpError::HeaderTooLarge(n)) => assert!(n > MAX_HEADER_BYTES, "{n}"),
            other => panic!(
                "expected HeaderTooLarge, got: {:?}",
                other.map(|resp| (resp.status, resp.body.len()))
            ),
        }
    }
    let under = format!("{}{last}", interim.repeat(2600));
    assert!(under.len() < MAX_HEADER_BYTES, "fixture: below the limit");
    for got in read_response_both_ways(under.as_bytes()) {
        assert_eq!(got, Ok((200, b"hello".to_vec())));
    }
}

/// A stream over TLS throws interim responses away too (RFC 9110 §15.2): status and body are those
/// of the final one.
#[test]
fn post_streaming_skips_an_informational_response() {
    let answer = b"HTTP/1.1 100 Continue\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let (addr, server_handle) = answering_tls_server(1, Duration::ZERO, answer);
    let config = tls_config_pinned_with_roots(&[TEST_CERT_SHA256.to_string()], test_ca_roots())
        .expect("tls_config_pinned_with_roots must succeed");
    let (open, _) =
        open_tls(&config, addr, FIVE_S, ample_deadline()).expect("the head arrives over TLS");
    assert_eq!(open.status, 200);
    let (got, bytes, end) = received(open).expect("the body arrives");
    assert_eq!(got, b"hello");
    assert_eq!(bytes, 5);
    assert_eq!(end, StreamBodyEnd::Completed);
    server_handle.join().expect("server thread");
}

// -- Forms of Transfer-Encoding --

/// "chunked" as the first token of a list counts.
#[test]
fn smuggling_te_chunked_identity() {
    let data =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"hello", "chunked must be recognized");
}

/// "chunked" as the last token of a list counts.
#[test]
fn smuggling_te_identity_chunked() {
    let data =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"hello", "chunked must be recognized");
}

/// An empty Transfer-Encoding means no chunks.
#[test]
fn smuggling_te_empty_not_chunked() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\nContent-Length: 3\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"abc", "an empty TE → CL mode");
}

/// Several Transfer-Encoding headers are one list (RFC 7230 §3.2.2), so a "chunked" in the second
/// one counts too.
#[test]
fn smuggling_separate_te_headers_chunked_detected() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(
        resp.body, b"hello",
        "chunked in the second TE header must be recognized"
    );
}

/// The counterpart: with two headers and no "chunked" the Content-Length counts.
#[test]
fn smuggling_separate_te_headers_no_chunked_uses_cl() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: compress\r\nContent-Length: 3\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"abc", "no chunked → CL mode");
}

/// "notchunked" is not "chunked": the whole token must be the same.
#[test]
fn smuggling_te_obfuscated_substring_not_matched() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\nContent-Length: 3\r\n\r\nabc";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(
        resp.body, b"abc",
        "notchunked must NOT be recognized as chunked"
    );
}

// -- The line with the size of a chunk --

/// Extensions after a semicolon are allowed (RFC 7230 §4.1.1).
#[test]
fn chunked_with_extension_parsed() {
    let data =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=val\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(
        resp.body, b"hello",
        "a chunk extension must not disturb the parsing"
    );
}

/// A line without a digit is an error (RFC 7230 §4.1: 1*HEXDIG). httparse takes it for size 0, and
/// without a check of our own the body would silently be cut there.
#[test]
fn chunked_bare_crlf_rejected() {
    // The first chunk is right, then comes \r\n without a size.
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let err = read_response(&mut stream, 1024).unwrap_err();
    match err {
        HttpError::ParseError(msg) => {
            assert_eq!(
                msg,
                "empty chunk size (RFC 7230 section 4.1: 1*HEXDIG required)"
            )
        }
        other => panic!("expected ParseError, got: {other}"),
    }
}

/// The counterpart: "0\r\n" is the last chunk.
#[test]
fn chunked_zero_terminator_accepted() {
    let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let mut stream = io::Cursor::new(data.as_slice());
    let resp = read_response(&mut stream, 1024).unwrap();
    assert_eq!(resp.body, b"hello");
}

/// A line above MAX_CHUNK_SIZE_LINE (1024) without an end is an error; otherwise the buffer would
/// grow without limit.
#[test]
fn chunked_oversized_chunk_line_rejected() {
    // 1025 bytes of extension and no \r\n.
    let mut data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=".to_vec();
    data.extend_from_slice(&[b'A'; 1025]);
    let mut stream = io::Cursor::new(data);
    let err = read_response(&mut stream, 1024).unwrap_err();
    assert_eq!(
        err.to_string(),
        "HTTP parse error: chunk size line exceeds limit"
    );
}

// -- Property tests: a body in chunks --
//
// A1: the body has at most max_response_bytes + 1 bytes. `BoundedBody` ensures that.
// A2: the body is the beginning of the sent data, and exactly min(sent, max + 1) bytes long.
//
// The sizes of the chunks, the limit and the split between head and stream vary.

use proptest::collection::vec as pvec;
use proptest::prelude::*;

/// Writes the chunks in the form of Transfer-Encoding: "{hex_size}\r\n{data}\r\n" for each, and
/// "0\r\n\r\n" at the end.
fn encode_chunked_stream(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    /// A1: the body never has more than max + 1 bytes.
    #[test]
    fn prop_a1_body_size_bounded(
        chunks in pvec(pvec(any::<u8>(), 1..=200), 1..=6),
        max_resp in 1..=2000usize,
        split_pct in 0..=100u8,
    ) {
        let encoded = encode_chunked_stream(&chunks);
        let split = encoded.len() * split_pct as usize / 100;
        let (already, rest) = encoded.split_at(split);
        let mut stream = io::Cursor::new(rest);

        let body = read_body_chunked(&mut stream, already, max_resp)
            .expect("valid chunked stream must parse successfully");

        prop_assert!(
            body.len() <= max_resp + 1,
            "body {} bytes exceeds bound {} + 1",
            body.len(), max_resp
        );
    }

    /// A2: the body is the beginning of the sent data, and nothing is lost below the limit.
    #[test]
    fn prop_a2_data_integrity(
        chunks in pvec(pvec(any::<u8>(), 1..=200), 1..=6),
        max_resp in 1..=2000usize,
        split_pct in 0..=100u8,
    ) {
        let encoded = encode_chunked_stream(&chunks);
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        let split = encoded.len() * split_pct as usize / 100;
        let (already, rest) = encoded.split_at(split);
        let mut stream = io::Cursor::new(rest);

        let body = read_body_chunked(&mut stream, already, max_resp)
            .expect("valid chunked stream must parse successfully");

        // There are never more bytes than were sent.
        prop_assert!(
            body.len() <= expected.len(),
            "body {} exceeds expected {}: impossible with a correct parser",
            body.len(), expected.len()
        );

        // They are the beginning of the sent data.
        prop_assert_eq!(
            &body[..],
            &expected[..body.len()],
        );

        // ⛔ The exact length: without it an empty body would pass the check above too.
        let expected_len = expected.len().min(max_resp + 1);
        prop_assert_eq!(
            body.len(), expected_len,
            "expected {} bytes (total={}, limit={}+1), but got {}",
            expected_len, expected.len(), max_resp, body.len()
        );
    }
}

// -- stream_body_chunks --

/// With Content-Length the sink gets the bytes that came with the head and then those of the
/// stream, byte for byte. How they are cut into pieces is not checked.
#[test]
fn stream_chunks_content_length_delivers_bytes_in_order() {
    let mut cur = std::io::Cursor::new(b"CD".to_vec());
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) =
        stream_body_chunks(&mut cur, b"AB", false, Some(4), &mut sink).expect("stream ok");
    assert_eq!(got, b"ABCD");
    assert_eq!(bytes, 4);
    assert_eq!(end, StreamBodyEnd::Completed);
}

/// With chunks the sink gets only the data and never the framing, and the last chunk ends the
/// stream.
#[test]
fn stream_chunks_chunked_dechunks_and_completes() {
    let wire = b"4\r\nWXYZ\r\n3\r\nABC\r\n0\r\n\r\n";
    let mut cur = std::io::Cursor::new(wire.to_vec());
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) = stream_body_chunks(&mut cur, b"", true, None, &mut sink).expect("stream ok");
    assert_eq!(got, b"WXYZABC");
    assert_eq!(bytes, 7);
    assert_eq!(end, StreamBodyEnd::Completed);
}

/// Without a length the stream ends with the connection.
#[test]
fn stream_chunks_eof_mode_delivers_until_close() {
    let mut cur = std::io::Cursor::new(b"HELLO".to_vec());
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) =
        stream_body_chunks(&mut cur, b"", false, None, &mut sink).expect("stream ok");
    assert_eq!(got, b"HELLO");
    assert_eq!(bytes, 5);
    assert_eq!(end, StreamBodyEnd::Completed);
}

/// There too the bytes that came with the head come first, and they are counted.
#[test]
fn stream_chunks_eof_mode_delivers_already_read_bytes_first() {
    let mut cur = std::io::Cursor::new(b"CD".to_vec());
    let mut got: Vec<u8> = Vec::new();
    let mut sink = |c: &[u8]| -> Result<(), std::convert::Infallible> {
        got.extend_from_slice(c);
        Ok(())
    };
    let (bytes, end) =
        stream_body_chunks(&mut cur, b"AB", false, None, &mut sink).expect("stream ok");
    assert_eq!(got, b"ABCD");
    assert_eq!(bytes, 4);
    assert_eq!(end, StreamBodyEnd::Completed);
}

/// Gives exactly ONE of its pieces per read and counts the reads. A `Cursor` would give everything
/// in the first read, so a cell could not see whether the reader reads on.
struct PieceReader {
    pieces: Vec<Vec<u8>>,
    next: usize,
    reads: u32,
}

impl std::io::Read for PieceReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        if self.next >= self.pieces.len() {
            return Ok(0);
        }
        let p = &self.pieces[self.next];
        assert!(
            out.len() >= p.len(),
            "fixture: every piece fits into the read buffer"
        );
        out[..p.len()].copy_from_slice(p);
        self.next += 1;
        Ok(p.len())
    }
}

/// If the sink stops, reading ends AT ONCE: the sink is not called again and nothing more is read.
/// The second chunk is in a SECOND piece, so reading on would show as a second read.
#[test]
fn stream_chunks_sink_stop_ends_immediately() {
    let mut src = PieceReader {
        pieces: vec![
            b"4\r\nWXYZ\r\n".to_vec(),
            b"4\r\nABCD\r\n0\r\n\r\n".to_vec(),
        ],
        next: 0,
        reads: 0,
    };
    let mut calls = 0u32;
    let mut sink = |_c: &[u8]| {
        calls += 1;
        Err("output limit")
    };
    let (bytes, end) =
        stream_body_chunks(&mut src, b"", true, None, &mut sink).expect("stop is no error");
    assert_eq!(
        calls, 1,
        "after the stop the sink must NEVER be called again"
    );
    assert_eq!(bytes, 0, "stopped bytes count as NOT delivered");
    assert_eq!(end, StreamBodyEnd::Stopped("output limit"));
    assert_eq!(
        src.reads, 1,
        "after the stop the source must NEVER be read again"
    );
}

/// The reason of the sink comes back unchanged.
#[test]
fn stream_chunks_sink_client_closed_transported() {
    let mut cur = std::io::Cursor::new(b"HELLO".to_vec());
    let mut sink = |_c: &[u8]| Err("client closed");
    let (_, end) =
        stream_body_chunks(&mut cur, b"", false, None, &mut sink).expect("stop is no error");
    assert_eq!(end, StreamBodyEnd::Stopped("client closed"));

    let mut cur = std::io::Cursor::new(b"HELLO".to_vec());
    let mut sink = |_c: &[u8]| Err("aborted");
    let (_, end) =
        stream_body_chunks(&mut cur, b"", false, None, &mut sink).expect("stop is no error");
    assert_eq!(end, StreamBodyEnd::Stopped("aborted"));
}

/// A size that is no number is an error.
#[test]
fn stream_chunks_malformed_chunk_size_fails_closed() {
    let mut cur = std::io::Cursor::new(b"ZZ\r\nWXYZ\r\n0\r\n\r\n".to_vec());
    let mut sink = |_c: &[u8]| -> Result<(), std::convert::Infallible> { Ok(()) };
    let err = stream_body_chunks(&mut cur, b"", true, None, &mut sink)
        .expect_err("a broken chunk header must fail");
    assert_eq!(err.to_string(), "HTTP parse error: invalid chunk size");
}

/// If the connection ends before the announced length, that is an error and not `Completed`.
#[test]
fn stream_chunks_short_content_length_fails_closed() {
    let mut cur = std::io::Cursor::new(b"AB".to_vec());
    let mut sink = |_c: &[u8]| -> Result<(), std::convert::Infallible> { Ok(()) };
    let err = stream_body_chunks(&mut cur, b"", false, Some(4), &mut sink)
        .expect_err("EOF before content-length must fail");
    assert_eq!(
        err.to_string(),
        "read error: expected 4 body bytes, got 2",
        "the reason MUST give the exact numbers of the early end"
    );
}
