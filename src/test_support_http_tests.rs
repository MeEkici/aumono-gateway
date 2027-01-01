//! HTTP and echo servers for the cells, an HTTP client for the socket of the gateway, and the cells
//! about these helpers. Included via `#[path]` in `test_support.rs` (`mod http`), which hands them
//! on.

use super::*;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// -- A plain HTTP server for cells about the egress (`MockHttpServer`) --
//
// It speaks no TLS; the cells use wrappers for http:// that exist only in a test build. So that it
// is reliable:
//   - The system chooses the port (port 0).
//   - Every connection has a handler in a thread of its own, so accepting never blocks.
//   - The handlers read with a timeout of 10 s.
//   - The drop sets `done`, wakes the thread that accepts with a connection and joins it. It does
//     not wait for the handlers.

/// The timeout of the handlers for reading and writing, so none of them hangs forever.
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// An HTTP server on 127.0.0.1 for cells: it accepts in a thread of its own and starts the handler
/// in one more thread per connection. The drop stops it.
pub struct MockHttpServer {
    addr: SocketAddr,
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockHttpServer {
    /// Starts a server with this handler.
    pub fn new(handler: fn(TcpStream) -> io::Result<()>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind failed");
        let addr = listener.local_addr().expect("local_addr failed");
        let done = Arc::new(AtomicBool::new(false));
        let done_clone = Arc::clone(&done);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if done_clone.load(Ordering::Acquire) {
                    break;
                }
                match stream {
                    Ok(s) => {
                        if done_clone.load(Ordering::Acquire) {
                            break;
                        }
                        // A thread of its own, so accepting never blocks; nobody joins it.
                        std::thread::spawn(move || {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "an I/O error of the handler ends only this connection; the cell judges by what its client read"
                            )]
                            let _ = handler(s);
                        });
                    }
                    Err(_) => {
                        if done_clone.load(Ordering::Acquire) {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            addr,
            done,
            handle: Some(handle),
        }
    }

    /// The address of the server (127.0.0.1:PORT).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        // A connection wakes the thread that accepts.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "wakes accept: if it fails, the listener has ended already"
        )]
        let _ = tcp_connect(self.addr);
        if let Some(h) = self.handle.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a drop reports nothing; the accept loop panics only if a thread fails to start"
            )]
            let _ = h.join();
        }
    }
}

// -- Helpers of the handlers --

/// Reads an HTTP request in full and drops it ([`read_request_head`]).
fn consume_request(stream: &TcpStream) -> io::Result<()> {
    read_request_head(stream).map(drop)
}

/// Reads an HTTP request in full, with a body by its `Content-Length`, and returns its head: the
/// request line and the headers up to the empty line, each with its line end.
fn read_request_head(stream: &TcpStream) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    let mut content_length: usize = 0;

    // The request line and the headers.
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break; // The end of the stream.
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break; // The empty line ends the headers.
        }
        // The name of the header counts in any case.
        let lower = trimmed.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("content-length:") {
            content_length = val.trim().parse().unwrap_or(0);
        }
        head.extend_from_slice(line.as_bytes());
    }

    // The body, if there is one.
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        io::Read::read_exact(&mut reader, &mut body)?;
    }

    Ok(head)
}

/// Writes a whole HTTP/1.1 answer with its `Content-Length`.
fn write_http_response(stream: &mut TcpStream, status: u16, body: &[u8]) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        500 => "Internal Server Error",
        _ => "Unknown",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

// -- The handlers --

/// HTTP 200 with a JSON body in the format of Anthropic, with `usage`.
pub fn handler_ok_200_json(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    let body =
        br#"{"id":"msg_test","content":"hello","usage":{"input_tokens":10,"output_tokens":20}}"#;
    write_http_response(&mut stream, 200, body)
}

/// HTTP 500 Internal Server Error.
pub fn handler_status_500(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    let body = br#"{"error":"internal server error"}"#;
    write_http_response(&mut stream, 500, body)
}

/// Reads the request, writes a head with a wrong `Content-Length` and closes at once, so the client
/// gets an error while it reads the body (`UnexpectedEof`).
pub fn handler_drop_mid_body(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    // The head promises 10000 bytes of body, and only 5 come.
    let header =
        "HTTP/1.1 200 OK\r\nContent-Length: 10000\r\nContent-Type: application/json\r\n\r\n";
    stream.write_all(header.as_bytes())?;
    stream.write_all(b"short")?;
    stream.flush()?;
    drop(stream);
    Ok(())
}

/// Reads the request and does not answer: it keeps the connection open for 30 s, so the client runs
/// into its read timeout. It does not hold up the drop of the server, which does not wait for
/// handlers.
pub fn handler_hang(stream: TcpStream) -> io::Result<()> {
    // The timeout is only for reading the request.
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    // The sleep keeps the socket open.
    std::thread::sleep(Duration::from_secs(30));
    Ok(())
}

/// [`handler_ok_200_json`] with a DELAY, for cells that need a run beyond its limit of time with an
/// answer that ARRIVES. [`handler_hang`] is no use for that: no answer comes, so there is nothing
/// to pass on and no token to count.
///
/// ⛔ The delay is needed since `elapsed_ms` counts WHOLE milliseconds: a local exchange can take 0,
/// and `0 > limit` is false for every limit from 1 on.
pub fn handler_slow_ok_200_json(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    std::thread::sleep(Duration::from_millis(60));
    let body =
        br#"{"id":"msg_test","content":"hello","usage":{"input_tokens":10,"output_tokens":20}}"#;
    write_http_response(&mut stream, 200, body)
}

/// HTTP 200 with a body of exactly 300000 bytes, for cells about a limit for reading or for the
/// output.
pub fn handler_large_body(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    let body = vec![b'x'; 300_000];
    write_http_response(&mut stream, 200, &body)
}

/// HTTP 200 with a body of exactly 10 485 761 bytes, one more than an answer that is collected can
/// have, whatever the policy allows.
pub fn handler_body_above_ten_mebibytes(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    write_http_response(&mut stream, 200, &vec![b'x'; 10_485_761])
}

/// An answer of `layers` wrappers `{"$serde_json::private::RawValue": "…"}`, each around `brackets`
/// opening and closing square brackets around the one before, with `inner` inside. A backslash and
/// a quotation mark in the text of a wrapper are each a `\u` escape.
pub fn raw_value_layers(layers: usize, brackets: usize, inner: &str) -> String {
    let escaped = |code: &str| format!("\\u{code}");
    let mut nested = inner.to_owned();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(brackets), "]".repeat(brackets))
            .replace('\\', &escaped("005c"))
            .replace('"', &escaped("0022"));
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// HTTP 200 with 400 wrappers of 120 brackets each around `1` ([`raw_value_layers`]).
pub fn handler_ok_200_raw_value_layers(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    write_http_response(&mut stream, 200, raw_value_layers(400, 120, "1").as_bytes())
}

/// HTTP 500 with a body of exactly 300000 bytes, for cells about cutting an error answer that is
/// too large.
pub fn handler_large_error_body(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    let body = vec![b'x'; 300_000];
    write_http_response(&mut stream, 500, &body)
}

/// HTTP 200 with a `Content-Length` that is no number, then a body and the end of the connection,
/// for cells about the framing of the answer.
pub fn handler_invalid_content_length(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\nContent-Type: application/json\r\n\
          Connection: close\r\n\r\n{}",
    )?;
    stream.flush()
}

/// An interim response `100 Continue`, then HTTP 200 with a body of exactly 300000 bytes, for cells
/// about interim responses.
pub fn handler_continue_then_large_body(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    let body = vec![b'x'; 300_000];
    write_http_response(&mut stream, 200, &body)
}

/// HTTP 204 with `Content-Length: 5` and five bytes after it, then the end of the connection, for
/// cells about an answer without a body.
pub fn handler_no_content_with_body(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    stream.write_all(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )?;
    stream.flush()
}

/// HTTP 200 with the head of the request as it arrived ([`read_request_head`]) as the body, for
/// cells that check what was on the wire.
pub fn handler_echo_request_head(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    let head = read_request_head(&stream)?;
    write_http_response(&mut stream, 200, &head)
}

/// HTTP 301 with a `Location` header: an allowed server that sends the client to another target.
/// The gateway must NOT follow it, or the server could lead around the allowlist.
pub fn handler_redirect_301(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(STREAM_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(STREAM_IO_TIMEOUT))?;
    consume_request(&stream)?;
    let body = br#"{"error":"moved permanently"}"#;
    let response = format!(
        "HTTP/1.1 301 Moved Permanently\r\n\
         Location: http://evil.com/steal-data\r\n\
         Content-Length: {}\r\n\
         Content-Type: application/json\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

// -- An echo server for cells about the tunnel --

/// Starts an echo server on a local TCP port; it takes EXACTLY one connection and sends its bytes
/// back until it ends. It returns the port and the handle of its thread.
pub fn spawn_echo_server() -> (u16, std::thread::JoinHandle<()>) {
    spawn_echo_server_for(1)
}

/// [`spawn_echo_server`] for `connections` connections, each in a thread of its own; the handle
/// ends when all of them have.
pub fn spawn_echo_server_for(connections: usize) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut echoes = Vec::with_capacity(connections);
        for _ in 0..connections {
            let Ok((conn, _)) = listener.accept() else {
                break;
            };
            echoes.push(std::thread::spawn(move || echo_until_eof(conn)));
        }
        for echo in echoes {
            echo.join().expect("fixture: an echo ends without a panic");
        }
    });
    (port, handle)
}

/// Sends the bytes of a connection back until the other side closes it or an error comes.
fn echo_until_eof(mut conn: TcpStream) {
    use std::io::Read;
    let mut buf = [0u8; 8192];
    loop {
        match conn.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if conn.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

// -- A server that sends in chunks --

/// [`spawn_chunk_server_with`] with a `pause` before every chunk, for cells about a stream: on a
/// real socket they can measure that it arrives bit by bit, and what happens when it is cut off.
pub fn spawn_chunk_server(
    chunks: Vec<Vec<u8>>,
    pause: Duration,
    finish: bool,
) -> (u16, std::thread::JoinHandle<()>) {
    spawn_chunk_server_with(chunks, move |_| std::thread::sleep(pause), finish)
}

/// Takes ONE connection, reads the request IN FULL (head and `Content-Length` bytes of body) and
/// sends the chunks, each with a flush; before the chunk with the index `i` it runs
/// `before_each(i)`.
///
/// ⛔ Fixture trap: if the server closes with UNREAD bytes of the request in its buffer, the kernel
/// sends RST and not FIN and drops bytes of the answer that are not sent yet. Under load the client
/// then reads an error and not the chunk (`IO_ERROR` and not the reason the cell expects). The
/// client writes head and body in one call (`http_client.rs::send_request`), and one byte of it
/// left unread is enough. So the body is read up to its `Content-Length` BEFORE the answer.
pub fn spawn_chunk_server_with(
    chunks: Vec<Vec<u8>>,
    mut before_each: impl FnMut(usize) + Send + 'static,
    finish: bool,
) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::Read;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = match listener.accept() {
            Ok(x) => x,
            Err(_) => return,
        };
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        // The head of the request, up to the empty line.
        let header_end = loop {
            if let Some(pos) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        };
        // The rest of the body up to its `Content-Length` (0 without the header).
        let body_len = request_content_length(&seen[..header_end]);
        while seen.len() < header_end + body_len {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        let send = |sock: &mut TcpStream, bytes: &[u8]| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the client may cut the connection; the cell judges by what it read"
            )]
            let _ = sock.write_all(bytes).and_then(|()| sock.flush());
        };
        send(
            &mut sock,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        for (i, c) in chunks.iter().enumerate() {
            before_each(i);
            send(&mut sock, format!("{:x}\r\n", c.len()).as_bytes());
            send(&mut sock, c);
            send(&mut sock, b"\r\n");
        }
        if finish {
            send(&mut sock, b"0\r\n\r\n");
        } else {
            // The source is silent: hold the connection until the OTHER SIDE really closes it.
            // ⚠ Fixture trap: a SINGLE read could get bytes that the client still sends, and the
            // thread would end and close instead of being silent. So it reads until the end or an
            // error.
            let mut hold = [0u8; 64];
            loop {
                match sock.read(&mut hold) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        }
    });
    (port, handle)
}

/// The `Content-Length` of the head of a request (its bytes up to and with the empty line), the
/// name of the header in any case as in HTTP; 0 if it is missing or no number. It decides how many
/// bytes of body the servers here read BEFORE they answer.
pub fn request_content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

// -- An HTTP client for the socket of the gateway --
//
// The requests are LITERALS here, and the answers are read with `httparse::Response`, never with
// the writer or reader of the gateway: a cell that checked its answer with its own code would check
// nothing (`TEST_VERIFICATION_METHOD`, dimensions 2 and 5).

/// The ONE path for all actions; the action is in the body.
pub const HTTP_ACTION_PATH: &str = "/action/execute";

/// `POST /action/execute` with a JSON body and `Connection: close`.
pub fn http_post(json: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST {HTTP_ACTION_PATH} HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json.len()
    )
    .into_bytes();
    req.extend_from_slice(json);
    req
}

/// [`http_post`] with an upgrade (RFC 9110 §7.8): `Upgrade: <protocol>` and `Connection: Upgrade`,
/// as a tunnel asks for it (`aumono-tunnel/1`).
pub fn http_post_upgrade(json: &[u8], protocol: &str) -> Vec<u8> {
    let mut req = format!(
        "POST {HTTP_ACTION_PATH} HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUpgrade: {protocol}\r\nConnection: Upgrade\r\n\r\n",
        json.len()
    )
    .into_bytes();
    req.extend_from_slice(json);
    req
}

/// Any request as a literal: `method path`, `Host: gateway`, the extra headers in their order,
/// `Content-Length` only with a body that is not empty (a cell that wants `Content-Length: 0` sets
/// it itself), and `Connection: close` unless the extra headers have a `Connection` header (an
/// upgrade). It does not use the writer of the gateway.
pub fn http_request(
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: gateway\r\n");
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !body.is_empty() {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    if !extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("connection"))
    {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    let mut req = head.into_bytes();
    req.extend_from_slice(body);
    req
}

/// A request with an upgrade to any path (`Upgrade: <protocol>` and `Connection: Upgrade`), as for
/// the lease of a session (`aumono-session/1`).
pub fn http_upgrade_request(path: &str, protocol: &str, body: &[u8]) -> Vec<u8> {
    http_request(
        "POST",
        path,
        &[("Upgrade", protocol), ("Connection", "Upgrade")],
        body,
    )
}

/// An answer as read: status, headers (name, value) in their order, body.
#[derive(Debug)]
pub struct HttpTestResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpTestResponse {
    /// The first header with this name in any case, its value trimmed.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "response body is not JSON ({e}): status={} body={:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

/// The cap for the head in this reader, far above the one of the program, so a cell sees the error
/// of the program and not its own.
const HTTP_TEST_HEAD_CAP: usize = 65536;

/// Reads the head of an answer up to CRLFCRLF and parses it with `httparse::Response`. It returns
/// the head (with an empty body) and the bytes AFTER it that were read with it (the start of the
/// body or of a tunnel).
pub fn http_read_head(stream: &mut impl io::Read) -> io::Result<(HttpTestResponse, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > HTTP_TEST_HEAD_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "test reader: response head exceeds cap without CRLFCRLF",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "test reader: EOF before end of response head ({} bytes: {:?})",
                    buf.len(),
                    String::from_utf8_lossy(&buf)
                ),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let mut parsed = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut parsed);
    let consumed = match resp.parse(&buf[..head_end]) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "test reader: httparse Partial on a complete head",
            ))
        }
        Err(e) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "test reader: not an HTTP response ({e}): {:?}",
                    String::from_utf8_lossy(&buf[..head_end.min(64)])
                ),
            ))
        }
    };
    let status = resp
        .code
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "test reader: no status"))?;
    let headers = resp
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            )
        })
        .collect();
    let rest = buf[consumed..].to_vec();
    Ok((
        HttpTestResponse {
            status,
            headers,
            body: Vec::new(),
        },
        rest,
    ))
}

/// Reads a whole answer: the head, then the body by its `Content-Length`, or without one until the
/// connection ends.
pub fn http_read_response(stream: &mut impl io::Read) -> io::Result<HttpTestResponse> {
    let (head, body) = http_read_head(stream)?;
    http_read_body(stream, head, body)
}

/// Reads the answer to a `CONNECT`: a 2xx ends with the head, after which the connection is a
/// tunnel (RFC 9112 §6.3); bytes of the tunnel that were read with the head are dropped. Any other
/// answer is read as in [`http_read_response`].
pub fn http_read_connect_response(stream: &mut impl io::Read) -> io::Result<HttpTestResponse> {
    let (head, body) = http_read_head(stream)?;
    if (200..300).contains(&head.status) {
        return Ok(head);
    }
    http_read_body(stream, head, body)
}

/// The body after `head`: by its `Content-Length`, or without one until the connection ends; `body`
/// has the bytes that were read with the head.
fn http_read_body(
    stream: &mut impl io::Read,
    mut head: HttpTestResponse,
    mut body: Vec<u8>,
) -> io::Result<HttpTestResponse> {
    match head.header("content-length") {
        Some(cl) => {
            let want: usize = cl.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "test reader: bad Content-Length",
                )
            })?;
            while body.len() < want {
                let mut chunk = vec![0u8; want - body.len()];
                let n = stream.read(&mut chunk)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "test reader: EOF inside body",
                    ));
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(want);
        }
        None => {
            stream.read_to_end(&mut body)?;
        }
    }
    head.body = body;
    Ok(head)
}

/// Writes `request` and reads the whole answer.
pub fn http_exchange(
    client: &std::os::unix::net::UnixStream,
    request: &[u8],
) -> io::Result<HttpTestResponse> {
    (&*client).write_all(request)?;
    (&*client).flush()?;
    http_read_response(&mut &*client)
}

/// The side of a daemon that a cell plays for a command: reads ONE request (head and body by its
/// `Content-Length`) and returns the raw bytes of the head.
pub fn http_read_request(stream: &mut impl io::Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fake daemon: EOF before end of request head",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let want = request_content_length(&buf[..head_end]);
    while buf.len() < head_end + want {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fake daemon: EOF inside request body",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf[..head_end].to_vec())
}

/// The side of a daemon that a cell plays: writes a JSON answer with a status line,
/// `Content-Length` and `Connection: close`.
pub fn http_write_response(stream: &mut impl Write, status: u16, json: &[u8]) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(json)?;
    stream.flush()
}

mod chunk_server_tests {
    use super::request_content_length;

    /// The header is there, in another case, missing, or no number. The servers here must never
    /// read beyond the body (they would block) and never less than it (the trap at
    /// [`super::spawn_chunk_server_with`]).
    #[test]
    fn request_content_length_cells() {
        assert_eq!(
            request_content_length(b"POST /v1 HTTP/1.1\r\nContent-Length: 2\r\n\r\n"),
            2
        );
        assert_eq!(
            request_content_length(b"POST /v1 HTTP/1.1\r\ncontent-length: 17\r\nHost: x\r\n\r\n"),
            17
        );
        assert_eq!(
            request_content_length(b"POST /v1 HTTP/1.1\r\nHost: x\r\n\r\n"),
            0
        );
        assert_eq!(
            request_content_length(b"POST /v1 HTTP/1.1\r\nContent-Length: abc\r\n\r\n"),
            0
        );
    }
}
