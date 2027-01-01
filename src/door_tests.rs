//! The tests of `door`, included via `#[path]` in `door.rs` (`mod tests`; `super::` = `door`).
//!
//! - The head parser: method, content, number of headers, syntax.
//! - The shared loop that reads a head, over real TCP: limit, buffer, end of the stream, deadline.
//! - The credential and the target.
//! - The handler over real TCP into the core of the tunnel: rejections, deadline, tunnel, cutting
//!   it.
//! - In modules of their own: the loop that accepts (`accept_loop`) and the account of the other side
//!   (`account`).

use super::*;
use crate::audit::AuditStore;
use crate::cli_util::ConsistentConfigPolicy;
use crate::config::GatewayConfig;
use crate::kill_switch::KillSwitch;
use crate::policy_schema::Policy;
use crate::proxy::{
    ActivePolicy, ActiveSlot, AdminState, KillSwitchReloader, ShutdownFlag, ShutdownReason,
};
use crate::secret_store::FileSecretStore;
use crate::test_support::{http_read_response, spawn_echo_server};
use crate::wire::{HeadRead, MAX_HEAD_BYTES};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

/// The port the cells hand to the head parser and to the handler as that of the door.
///
/// Fixture trap: the test listener is on another port; a check value of the cells holds only at
/// this one.
const DOOR_PORT: NonZeroU16 = NonZeroU16::new(18080).expect("18080 is not zero");

/// The head parser of the door at [`DOOR_PORT`].
fn parse_head(buf: &[u8]) -> Result<HeadOutcome<DoorHead>, WireError> {
    parse_door_head(buf, DOOR_PORT)
}

/// A head from these lines, each with CRLF, and the blank line.
fn head(lines: &[&str]) -> Vec<u8> {
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// A connected TCP pair over 127.0.0.1. The server side has `timeout` as its read timeout, the
/// client side 10 s for each read and write.
fn tcp_pair(timeout: Duration) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("fixture: bind");
    let addr = listener.local_addr().expect("fixture: local addr");
    let client = crate::test_support::tcp_client(addr, Duration::from_secs(10));
    let (server, _) = listener.accept().expect("fixture: accept");
    server
        .set_read_timeout(Some(timeout))
        .expect("fixture: read timeout");
    (client, server)
}

// -- The head parser --

/// A complete `CONNECT` head carries the target as it was sent; bytes after the blank line do not
/// belong to the head.
#[test]
fn a_connect_head_is_complete_and_carries_its_target() {
    let buf = head(&[
        "CONNECT api.example.com:443 HTTP/1.1",
        "Host: api.example.com:443",
    ]);
    match parse_head(&buf) {
        Ok(HeadOutcome::Complete { head, consumed }) => {
            assert_eq!(head.target, "api.example.com:443");
            assert_eq!(consumed, buf.len());
        }
        other => panic!("expected a complete head, got {other:?}"),
    }
    let mut with_trailer = buf.clone();
    with_trailer.extend_from_slice(b"\x16\x03\x01");
    match parse_head(&with_trailer) {
        Ok(HeadOutcome::Complete { consumed, .. }) => assert_eq!(consumed, buf.len()),
        other => panic!("expected a complete head, got {other:?}"),
    }
}

/// Exactly one method passes, in its exact spelling and length, and the error names it. A path of
/// the socket too is just a wrong method at the door.
///
/// The method comes before the content: another method stays a wrong method, also with a length or
/// a transfer coding.
#[test]
fn only_the_method_connect_in_exact_spelling_passes() {
    let refused =
        |buf: &[u8]| matches!(parse_head(buf), Err(WireError::MethodNotAllowed("CONNECT")));
    for method in [
        "GET", "POST", "PUT", "connect", "Connect", "CONNECTX", "CONNEC",
    ] {
        let line = format!("{method} a.example:443 HTTP/1.1");
        let buf = head(&[&line, "Host: a.example:443"]);
        assert!(refused(&buf), "{method}");
    }
    let admin = head(&["POST /admin/kill-switch/trigger HTTP/1.1", "Host: gateway"]);
    assert!(refused(&admin));
    for body in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
        let buf = head(&["GET a.example:443 HTTP/1.1", body]);
        assert!(refused(&buf), "{body}");
    }
    let connect = head(&["CONNECT a.example:443 HTTP/1.1", "Host: a.example:443"]);
    assert!(matches!(
        parse_head(&connect),
        Ok(HeadOutcome::Complete { .. })
    ));
}

/// httparse takes only HTTP/1.0 and HTTP/1.1; the neighbours 0.9 and 1.2, and 2.0, are an error of
/// the syntax.
#[test]
fn connect_passes_only_in_http_1_0_and_1_1() {
    for version in ["HTTP/1.0", "HTTP/1.1"] {
        let line = format!("CONNECT a.example:443 {version}");
        assert!(
            matches!(
                parse_head(&head(&[&line])),
                Ok(HeadOutcome::Complete { .. })
            ),
            "{version}"
        );
    }
    for version in ["HTTP/0.9", "HTTP/1.2", "HTTP/2.0"] {
        let line = format!("CONNECT a.example:443 {version}");
        assert!(
            matches!(
                parse_head(&head(&[&line])),
                Err(WireError::HeadInvalid("syntax"))
            ),
            "{version}"
        );
    }
}

/// `CONNECT` has no content: every length and every transfer coding is rejected, in any spelling of
/// the name and also behind another header. The head without both passes.
#[test]
fn connect_with_a_length_or_a_transfer_coding_is_rejected() {
    for length in [
        "Content-Length: 0",
        "Content-Length: 5",
        "content-LENGTH: 0",
    ] {
        let buf = head(&["CONNECT a.example:443 HTTP/1.1", length]);
        assert!(
            matches!(
                parse_head(&buf),
                Err(WireError::HeadInvalid("body not allowed"))
            ),
            "{length}"
        );
    }
    for coding in ["Transfer-Encoding: chunked", "transfer-ENCODING: chunked"] {
        let buf = head(&["CONNECT a.example:443 HTTP/1.1", coding]);
        assert!(
            matches!(parse_head(&buf), Err(WireError::TransferEncodingRejected)),
            "{coding}"
        );
    }
    let buf = head(&[
        "CONNECT a.example:443 HTTP/1.1",
        "Host: a.example:443",
        "Content-Length: 0",
    ]);
    assert!(matches!(
        parse_head(&buf),
        Err(WireError::HeadInvalid("body not allowed"))
    ));
    let buf = head(&[
        "CONNECT a.example:443 HTTP/1.1",
        "Host: a.example:443",
        "Transfer-Encoding: chunked",
    ]);
    assert!(matches!(
        parse_head(&buf),
        Err(WireError::TransferEncodingRejected)
    ));
    let buf = head(&["CONNECT a.example:443 HTTP/1.1", "Host: a.example:443"]);
    assert!(matches!(parse_head(&buf), Ok(HeadOutcome::Complete { .. })));
}

/// There is room for `MAX_HEADERS` headers: 32 pass, 33 are too many.
#[test]
fn a_connect_head_passes_with_32_headers_and_fails_with_33() {
    let build = |count: usize| {
        let mut lines = vec!["CONNECT a.example:443 HTTP/1.1".to_string()];
        for i in 0..count {
            lines.push(format!("X-Pad-{i}: v"));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        head(&refs)
    };
    assert!(matches!(
        parse_head(&build(MAX_HEADERS)),
        Ok(HeadOutcome::Complete { .. })
    ));
    assert!(matches!(
        parse_head(&build(MAX_HEADERS + 1)),
        Err(WireError::TooManyHeaders)
    ));
}

/// Without its blank line the head is not complete yet.
#[test]
fn a_connect_head_without_its_blank_line_is_partial() {
    assert!(matches!(
        parse_head(b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n"),
        Ok(HeadOutcome::Partial)
    ));
    assert!(matches!(parse_head(b""), Ok(HeadOutcome::Partial)));
}

/// The start of TLS (the head of a handshake record) is an error of the syntax from the first byte
/// on: the reader does not wait for more.
#[test]
fn a_tls_client_hello_is_invalid_syntax_at_the_first_byte() {
    let record_head = [0x16u8, 0x03, 0x01, 0x02, 0x00];
    for len in 1..=record_head.len() {
        assert!(
            matches!(
                parse_head(&record_head[..len]),
                Err(WireError::HeadInvalid("syntax"))
            ),
            "{len} bytes"
        );
    }
}

// -- The shared loop that reads a head, over TCP --

/// Over real TCP the shared loop reads a `CONNECT` head.
#[test]
fn the_door_reader_reads_a_connect_head_over_tcp() {
    let (mut client, server) = tcp_pair(Duration::from_secs(5));
    let buf = head(&[
        "CONNECT api.example.com:443 HTTP/1.1",
        "Host: api.example.com:443",
    ]);
    client.write_all(&buf).expect("client write");
    match read_head(&server, Instant::now() + Duration::from_secs(5), parse_head) {
        Ok(Some(read)) => {
            assert_eq!(read.head.target, "api.example.com:443");
            assert_eq!(read.consumed, read.buf.len());
        }
        Ok(None) => panic!("expected a request, got a close"),
        Err(e) => panic!("expected a request, got {e:?}"),
    }
}

/// The limit for the head holds at the door too: 8192 bytes pass, 8193 do not, written in one piece
/// and with the first byte alone.
#[test]
fn the_door_reader_caps_the_head_at_8192_bytes() {
    let build = |total: usize| {
        let fixed = "CONNECT a.example:443 HTTP/1.1\r\nX-Pad: ";
        let tail = "\r\n\r\n";
        let mut s = String::from(fixed);
        s.push_str(&"x".repeat(total - fixed.len() - tail.len()));
        s.push_str(tail);
        assert_eq!(s.len(), total, "fixture: head length");
        s.into_bytes()
    };
    let (mut client, server) = tcp_pair(Duration::from_secs(5));
    client
        .write_all(&build(MAX_HEAD_BYTES))
        .expect("client write");
    match read_head(&server, Instant::now() + Duration::from_secs(5), parse_head) {
        Ok(Some(read)) => assert_eq!(read.consumed, MAX_HEAD_BYTES),
        Ok(None) => panic!("expected a request, got a close"),
        Err(e) => panic!("8192 bytes must pass, got {e:?}"),
    }
    let (mut client, server) = tcp_pair(Duration::from_secs(5));
    client
        .write_all(&build(MAX_HEAD_BYTES + 1))
        .expect("client write");
    assert!(matches!(
        read_head(&server, Instant::now() + Duration::from_secs(5), parse_head),
        Err(WireError::HeadTooLarge)
    ));
    // Fixture trap: a read takes at most 4096 bytes, and 8192 is 2 × 4096. Written in one piece it
    // does not show whether the room is counted anew for each read. So the first byte goes alone
    // and the rest 100 ms later. If the reader only begins when both parts are there, the cell
    // passes without checking this: it hangs on these 100 ms.
    let split = |bytes: Vec<u8>| {
        let (mut client, server) = tcp_pair(Duration::from_secs(5));
        client.write_all(&bytes[..1]).expect("client write");
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            client.write_all(&bytes[1..]).expect("client write");
            client
        });
        (server, writer)
    };
    let (server, writer) = split(build(MAX_HEAD_BYTES));
    match read_head(&server, Instant::now() + Duration::from_secs(5), parse_head) {
        Ok(Some(read)) => assert_eq!(read.consumed, MAX_HEAD_BYTES),
        Ok(None) => panic!("expected a request, got a close"),
        Err(e) => panic!("8192 bytes in two pieces must pass, got {e:?}"),
    }
    drop(writer.join().expect("fixture: writer"));
    let (server, writer) = split(build(MAX_HEAD_BYTES + 1));
    assert!(matches!(
        read_head(&server, Instant::now() + Duration::from_secs(5), parse_head),
        Err(WireError::HeadTooLarge)
    ));
    drop(writer.join().expect("fixture: writer"));
}

/// The buffer of the head carries a credential and leaves no copy behind. It is reserved for the
/// whole limit from the start, so it does not grow and leave a copy that is not zeroed; it is
/// `ZeroizeOnDrop` and has no `Debug`. Without the first, or with a `Debug`, this cell does not
/// compile.
#[test]
fn the_door_readers_head_buffer_leaves_no_copy_behind() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    // If `HeadRead` had `Debug`, both impls would fit, and `_` could no longer be inferred.
    trait AmbiguousIfDebug<A> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
    impl<T: ?Sized + std::fmt::Debug> AmbiguousIfDebug<u8> for T {}
    <HeadRead<DoorHead> as AmbiguousIfDebug<_>>::probe();
    let (mut client, server) = tcp_pair(Duration::from_secs(5));
    client
        .write_all(&head(&["CONNECT a.example:443 HTTP/1.1"]))
        .expect("client write");
    match read_head(&server, Instant::now() + Duration::from_secs(5), parse_head) {
        Ok(Some(read)) => {
            assert!(
                read.buf.capacity() >= MAX_HEAD_BYTES,
                "capacity {}",
                read.buf.capacity()
            );
            pin(&read.buf);
        }
        Ok(None) => panic!("expected a request, got a close"),
        Err(e) => panic!("expected a request, got {e:?}"),
    }
}

/// If the other side closes before the first byte, that is no request; after it, it is an
/// unexpected end.
#[test]
fn the_door_reader_sees_a_close_before_the_first_byte_as_no_request() {
    let (client, server) = tcp_pair(Duration::from_secs(5));
    drop(client);
    assert!(matches!(
        read_head(&server, Instant::now() + Duration::from_secs(5), parse_head),
        Ok(None)
    ));
    let (mut client, server) = tcp_pair(Duration::from_secs(5));
    client.write_all(b"CONN").expect("client write");
    drop(client);
    match read_head(&server, Instant::now() + Duration::from_secs(5), parse_head) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
        Err(e) => panic!("expected UnexpectedEof, got {e:?}"),
        Ok(_) => panic!("expected UnexpectedEof, got a head or a close"),
    }
}

/// The deadline of the caller limits the head, and not the read timeout of the stream: with a
/// deadline of 1 s, 5 s at the stream and a silent client the reader ends at the deadline, and
/// afterwards the read timeout of the stream is what was left of the deadline and not the 5 s.
///
/// ⛔ Fixture trap: the kernel rounds `SO_RCVTIMEO` up to its ticks, so the value does not read back
/// exactly; the cell checks "below 5 s". The one second is room until the first read: if that began
/// after the deadline, the reader would end with `TimedOut` without setting the timeout.
#[test]
fn the_door_reader_ends_at_its_deadline_not_at_the_stream_timeout() {
    let (_client, server) = tcp_pair(Duration::from_secs(5));
    let err = match read_head(&server, Instant::now() + Duration::from_secs(1), parse_head) {
        Err(e) => e,
        Ok(_) => panic!("a silent client must run into the deadline"),
    };
    assert!(
        matches!(err, WireError::Io(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the reader ends with the timeout of its read under the deadline: {err:?}"
    );
    let timeout = server
        .read_timeout()
        .expect("fixture: read timeout query")
        .expect("fixture: the stream keeps a read timeout");
    assert!(
        timeout < Duration::from_secs(5),
        "the deadline sets the stream's read timeout, the 5-s stream timeout must not govern: {timeout:?}"
    );
}

// -- The credential and the target --

// External oracles. FIPS 180-2 gives the SHA-256 of "abc". Python's `hashlib` computed that of
// `18080:abc` and that of `18080:` before the 56-byte message of FIPS 180-2, which takes two
// blocks.
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_AT_18080: &str = "2d4721544b8412ccc054478043b9143371904358f8ceb239ee6c011dc35e4f8c";
const TWO_BLOCK_MESSAGE: &str = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const TWO_BLOCKS_AT_18080: &str =
    "ec403f73bef8faa2148aac9c68600daf64f273242efe713871fb1c6433c07311";

/// The check value of the credential `rest` at the door on `port`: the SHA-256 of `<port>:<rest>`
/// in lower case, computed here and not by the code of the door.
fn check_at(port: u16, rest: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("{port}:{rest}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The block of a policy with the check value.
fn door(check: &str) -> DoorAccess {
    DoorAccess {
        token_sha256: check.to_owned(),
    }
}

/// The check value of the credential in a complete `CONNECT` head with these lines, at the door on
/// `port`.
fn credential_at(lines: &[&str], port: NonZeroU16) -> Option<PresentedCredential> {
    let mut all = vec!["CONNECT a.example:443 HTTP/1.1"];
    all.extend_from_slice(lines);
    match parse_door_head(&head(&all), port) {
        Ok(HeadOutcome::Complete { head, .. }) => head.credential,
        other => panic!("expected a complete head, got {other:?}"),
    }
}

/// [`credential_at`] at [`DOOR_PORT`].
fn credential_of(lines: &[&str]) -> Option<PresentedCredential> {
    credential_at(lines, DOOR_PORT)
}

/// A credential is admitted if the SHA-256 of the port of the door and the rest after `Basic` and a
/// space is the check value. The scheme and the name of the header count in any spelling, and
/// httparse cuts off white space around the value.
#[test]
fn a_basic_credential_is_admitted_by_the_hash_of_what_follows_the_scheme() {
    let check = door(ABC_AT_18080);
    for line in [
        "Proxy-Authorization: Basic abc",
        "Proxy-Authorization: basic abc",
        "Proxy-Authorization: BASIC abc",
        "Proxy-Authorization: bAsIc abc",
        "proxy-authorization: Basic abc",
        "PROXY-AUTHORIZATION: Basic abc",
        "Proxy-Authorization:   Basic abc  ",
    ] {
        let credential = credential_of(&[line]);
        assert!(door_admits(credential.as_ref(), Some(&check)), "{line}");
    }
    let two_blocks = format!("Proxy-Authorization: Basic {TWO_BLOCK_MESSAGE}");
    let credential = credential_of(&[&two_blocks]);
    let two = door(TWO_BLOCKS_AT_18080);
    assert!(door_admits(credential.as_ref(), Some(&two)));
}

/// Without `Basic` and a space there is no credential. One more space belongs to the rest and
/// changes the value. `Authorization` does not count at the door.
#[test]
fn a_credential_outside_basic_and_one_space_is_not_admitted() {
    let check = door(ABC_AT_18080);
    for line in [
        "Proxy-Authorization: Bearer abc",
        "Proxy-Authorization: Basix abc",
        "Proxy-Authorization: Basicabc",
        "Proxy-Authorization: Basic\tabc",
        "Proxy-Authorization: Basic  abc",
        "Proxy-Authorization: Basic",
        "Proxy-Authorization: abc",
        "Authorization: Basic abc",
    ] {
        let credential = credential_of(&[line]);
        assert!(!door_admits(credential.as_ref(), Some(&check)), "{line:?}");
    }
}

/// Two `Proxy-Authorization` are a bad request, also with the same value or another spelling of the
/// name; the rules about the content come first.
#[test]
fn a_second_proxy_authorization_is_a_bad_request_after_the_body_rules() {
    let once = "Proxy-Authorization: Basic abc";
    for second in [once, "proxy-authorization: Basic xyz"] {
        let buf = head(&["CONNECT a.example:443 HTTP/1.1", once, second]);
        assert!(
            matches!(
                parse_head(&buf),
                Err(WireError::HeadInvalid("proxy-authorization"))
            ),
            "{second}"
        );
    }
    let buf = head(&[
        "CONNECT a.example:443 HTTP/1.1",
        once,
        once,
        "Content-Length: 0",
    ]);
    assert!(matches!(
        parse_head(&buf),
        Err(WireError::HeadInvalid("body not allowed"))
    ));
    let buf = head(&[
        "CONNECT a.example:443 HTTP/1.1",
        once,
        once,
        "Transfer-Encoding: chunked",
    ]);
    assert!(matches!(
        parse_head(&buf),
        Err(WireError::TransferEncodingRejected)
    ));
}

/// The door admits only with a check value AND a credential; if one is missing, it stays closed.
#[test]
fn without_a_check_value_or_a_credential_nothing_is_admitted() {
    let credential = credential_of(&["Proxy-Authorization: Basic abc"]);
    let check = door(ABC_AT_18080);
    assert!(door_admits(credential.as_ref(), Some(&check)));
    assert!(!door_admits(credential.as_ref(), None));
    assert!(!door_admits(None, Some(&check)));
    assert!(!door_admits(None, None));
}

/// The check value counts in upper and lower case. Another digit in it, a `=` at the end of the
/// credential or another rest admits nothing.
#[test]
fn the_check_value_admits_in_either_case_and_nothing_else() {
    let credential = credential_of(&["Proxy-Authorization: Basic abc"]);
    let upper = door(&ABC_AT_18080.to_ascii_uppercase());
    assert!(door_admits(credential.as_ref(), Some(&upper)));
    let one_digit_off = door(&format!("{}e", &ABC_AT_18080[..63]));
    assert!(!door_admits(credential.as_ref(), Some(&one_digit_off)));
    let check = door(ABC_AT_18080);
    for line in [
        "Proxy-Authorization: Basic abc=",
        "Proxy-Authorization: Basic abd",
    ] {
        let other = credential_of(&[line]);
        assert!(!door_admits(other.as_ref(), Some(&check)), "{line}");
    }
}

/// The hash of the rest alone admits nothing: the check value includes the port of the door.
#[test]
fn the_hash_of_the_rest_alone_admits_nothing() {
    let credential = credential_of(&["Proxy-Authorization: Basic abc"]);
    assert!(!door_admits(credential.as_ref(), Some(&door(ABC_SHA256))));
}

/// A check value holds only at its port: the same credential is admitted there and not at another
/// one.
#[test]
fn a_credential_is_admitted_only_at_the_port_of_its_check_value() {
    let line = "Proxy-Authorization: Basic abc";
    let check = door(ABC_AT_18080);
    let other = NonZeroU16::new(18081).expect("fixture: a port");
    assert!(door_admits(
        credential_at(&[line], DOOR_PORT).as_ref(),
        Some(&check)
    ));
    assert!(!door_admits(
        credential_at(&[line], other).as_ref(),
        Some(&check)
    ));
}

/// The target `host:port` becomes the id of the door, with the host in lower case. The smallest and
/// largest port and the longest host and label pass.
#[test]
fn a_target_maps_to_the_door_id_of_its_lower_case_host() {
    for (target, id) in [
        ("api.example.com:443", "tunnel_api.example.com:443"),
        ("API.Example.COM:443", "tunnel_api.example.com:443"),
        ("a.example:1", "tunnel_a.example:1"),
        ("a.example:65535", "tunnel_a.example:65535"),
    ] {
        assert_eq!(door_target_id(target).expect(target), id);
    }
    let label63 = "a".repeat(63);
    assert_eq!(
        door_target_id(&format!("{label63}.example:443")).expect("label of 63"),
        format!("tunnel_{label63}.example:443")
    );
    let host253 = format!("{label63}.{label63}.{label63}.{}", "a".repeat(61));
    assert_eq!(host253.len(), 253, "fixture: host length");
    assert_eq!(
        door_target_id(&format!("{host253}:443")).expect("host of 253"),
        format!("tunnel_{host253}:443")
    );
}

/// Every other form of a target is a bad request:
/// - the port 0, above 65535, with a leading zero, with a sign, empty, or none at all
/// - a host the rule of the policy does not take: empty, an IPv6 literal, `user@`, a dot at the
///   end, 254 characters, a label of 64
#[test]
fn a_target_outside_host_and_port_is_a_bad_request() {
    let label64 = format!("{}.example:443", "a".repeat(64));
    let label63 = "a".repeat(63);
    let host254 = format!("{label63}.{label63}.{label63}.{}", "a".repeat(62));
    assert_eq!(host254.len(), 254, "fixture: host length");
    let host254 = format!("{host254}:443");
    for target in [
        "a.example:0",
        "a.example:65536",
        "a.example:0443",
        "a.example:+443",
        "a.example:",
        "a.example",
        ":443",
        "[::1]:443",
        "user@a.example:443",
        "a.example.:443",
        label64.as_str(),
        host254.as_str(),
    ] {
        assert!(
            matches!(
                door_target_id(target),
                Err(WireError::HeadInvalid("target"))
            ),
            "{target}"
        );
    }
}

/// A target whose host is no valid TLS server name is a bad request too; `0x7f000001` is 127.0.0.1
/// written in hex.
#[test]
fn the_door_rejects_a_target_that_is_no_tls_server_name() {
    assert_eq!(
        door_target_id("a.example:443").expect("fixture: a TLS server name passes"),
        "tunnel_a.example:443"
    );
    for target in ["example.123:443", "0x7f000001:443"] {
        assert!(
            matches!(
                door_target_id(target),
                Err(WireError::HeadInvalid("target"))
            ),
            "{target}"
        );
    }
}

/// The presented credential has no `==` of its own: only `PresentedCredential::matches` compares
/// it, in constant time. If the type had `PartialEq`, this cell would not compile.
#[test]
fn a_presented_credential_has_no_equality_of_its_own() {
    // With `PartialEq` both impls would fit, and `_` could no longer be inferred.
    trait AmbiguousIfPartialEq<A> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfPartialEq<()> for T {}
    impl<T: ?Sized + PartialEq> AmbiguousIfPartialEq<u8> for T {}
    <PresentedCredential as AmbiguousIfPartialEq<_>>::probe();
}

// -- The handler over real TCP --

/// What is in force at a door with one target, `127.0.0.1:<port>`: the subject `proxy` with a
/// capability `net.tunnel` for `tunnel_127.0.0.1:<port>` and the check value `check` (`None`: no
/// door). The policy goes through the real load (`Policy::parse_checked`).
fn door_active(port: u16, check: Option<&str>, generation: u64) -> ActivePolicy {
    let door = match check {
        Some(value) => format!(r#", "door": {{ "token_sha256": "{value}" }}"#),
        None => String::new(),
    };
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "proxy", "is_enabled": true }}],
        "roles": [{{ "id": "role_proxy", "capability_refs": ["cap_tunnel_proxy"] }}],
        "capabilities": [{{
            "id": "cap_tunnel_proxy", "action": "net.tunnel",
            "scope": {{ "destinations": ["tunnel_127.0.0.1:{port}"] }},
            "limits": {{ "max_calls_per_minute": 600, "max_payload_bytes": 1073741824, "max_runtime_ms": 0, "max_output_bytes": 1073741824 }},
            "ttl_seconds": 0
        }}],
        "bindings": [{{ "subject_id": "proxy", "role_ids": ["role_proxy"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "tunnel_127.0.0.1:{port}", "host": "127.0.0.1", "port": {port}, "ip_pins": [], "cert_fingerprints": [] }}
        ]{door} }},
        "audit": {{}}
    }}"#
    );
    let policy = Policy::parse_checked(&json).expect("fixture: door policy must parse");
    ActivePolicy {
        checked: ConsistentConfigPolicy::assumed_for_test(
            GatewayConfig {
                socket_group: None,
                door_port: None,
                providers: vec![],
            },
            policy,
        ),
        generation,
    }
}

/// The key of the chain in [`door_state`]. Whoever loads the file again needs it: a chain with a
/// key does not load without it.
const DOOR_AUDIT_KEY: [u8; 32] = [8u8; 32];

/// A `ProxyState` with `active`, the audit file in `dir`, and a reloader of the kill switch that
/// does nothing.
fn door_state(active: ActivePolicy, dir: &tempfile::TempDir) -> Arc<ProxyState> {
    Arc::new(ProxyState {
        active: ActiveSlot::new(active),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(dir.path()),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(crate::audit::KeyedChain::new(&DOOR_AUDIT_KEY)),
        audit_path: dir.path().join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: crate::caller::Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    })
}

/// Swaps what is in force, through `ProxyState::swap_active`.
fn swap(state: &ProxyState, next: ActivePolicy) {
    state.swap_active_for_test(next);
}

/// A connection at the door over real TCP whose account is admitted. The handler runs with
/// `timeout` in a thread of its own and tells its end over the channel. The client side reads with
/// a timeout of 10 s, so a handler that hangs ends as an error.
fn door_connection(state: &Arc<ProxyState>, timeout: Duration) -> (TcpStream, Receiver<()>) {
    judged_door_connection(state, timeout, AccountVerdict::Admitted)
}

/// Like [`door_connection`], with the verdict `account` on the account of the other side.
fn judged_door_connection(
    state: &Arc<ProxyState>,
    timeout: Duration,
    account: AccountVerdict,
) -> (TcpStream, Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("fixture: bind");
    let addr = listener.local_addr().expect("fixture: local addr");
    let client = crate::test_support::tcp_client(addr, Duration::from_secs(10));
    let (server, peer) = listener.accept().expect("fixture: accept");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let state = Arc::clone(state);
    std::thread::spawn(move || {
        serve_door_connection(server, DOOR_PORT, peer, account, timeout, &state);
        done_tx.send(()).expect("the cell waits");
    });
    (client, done_rx)
}

/// Waits for the end of the handler, at most `within`.
fn wait_for(done: &Receiver<()>, within: Duration) {
    if let Err(e) = done.recv_timeout(within) {
        panic!("HANG: the door handler did not return within {within:?} ({e:?})");
    }
}

/// A `CONNECT` head for `target`, with a `Basic` credential if one is given.
fn connect_head(target: &str, credential: Option<&str>) -> Vec<u8> {
    let line = format!("CONNECT {target} HTTP/1.1");
    let host = format!("Host: {target}");
    match credential {
        Some(rest) => {
            let auth = format!("Proxy-Authorization: Basic {rest}");
            head(&[&line, &host, &auth])
        }
        None => head(&[&line, &host]),
    }
}

/// Reads exactly the answer of the door to an admitted `CONNECT` (RFC 9110 §9.3.6).
fn read_door_ack(client: &mut TcpStream) {
    let mut ack = [0u8; 39];
    client.read_exact(&mut ack).expect("door ack");
    assert_eq!(
        &ack,
        b"HTTP/1.1 200 Connection established\r\n\r\n",
        "{}",
        String::from_utf8_lossy(&ack)
    );
}

/// The door has closed: no byte comes any more, only the end of the stream.
fn assert_closed(client: &mut TcpStream) {
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).expect("read to EOF");
    assert!(rest.is_empty(), "bytes after the answer: {rest:?}");
}

/// There is no record in memory and no audit file, and nobody has looked for the program at the
/// other end: a connection gets its number only together with that search.
fn assert_no_record(state: &ProxyState) {
    assert_eq!(state.connections.given(), 0, "a program was looked for");
    let audit = state.audit.lock().expect("audit lock");
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(kinds.is_empty(), "records: {kinds:?}");
    assert!(!state.audit_path.exists(), "an audit file exists");
}

/// The records of tunnels in a store, each as `kind|subject|decision|reason|id`.
fn tunnel_records(store: &AuditStore) -> Vec<String> {
    store
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("TUNNEL_"))
        .map(|r| {
            format!(
                "{}|{}|{}|{}|{}",
                r.event_kind, r.subject_id, r.decision, r.reason_code, r.resource_ref
            )
        })
        .collect()
}

/// The reason of the TUNNEL_CLOSE.
fn close_reason(state: &ProxyState) -> String {
    let audit = state.audit.lock().expect("audit lock");
    let close = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "TUNNEL_CLOSE")
        .expect("TUNNEL_CLOSE present");
    close.reason_code.clone()
}

/// A port on 127.0.0.1 at which nobody accepts (`test_support.rs::reserved_loopback_port`).
fn closed_port() -> u16 {
    crate::test_support::reserved_loopback_port().get()
}

/// A target that sends without a pause until a write fails. With a tool that does not read, the
/// pump then gets stuck in a write to the client.
fn spawn_flood_server() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("fixture: bind");
    let port = listener.local_addr().expect("fixture: local addr").port();
    let flood = std::thread::spawn(move || {
        let Ok((mut conn, _)) = listener.accept() else {
            return;
        };
        let block = vec![0x5a_u8; 256 * 1024];
        while conn.write_all(&block).is_ok() {}
    });
    (port, flood)
}

/// Before the first byte the stream gets the write deadline of the connection and `TCP_NODELAY`;
/// std refuses a deadline of zero.
#[test]
fn the_door_stream_gets_its_write_deadline_and_no_delay() {
    let (_client, server) = tcp_pair(Duration::from_secs(5));
    let write_timeout = || server.write_timeout().expect("write timeout");
    let nodelay = || server.nodelay().expect("nodelay");
    assert_eq!(write_timeout(), None, "fixture: no write deadline yet");
    assert!(!nodelay(), "fixture: Nagle on");
    prepare_stream(&server, Duration::from_secs(2)).expect("prepare");
    assert_eq!(write_timeout(), Some(Duration::from_secs(2)));
    assert!(nodelay());
    assert!(prepare_stream(&server, Duration::ZERO).is_err());
}

/// The whole way: `200 Connection established`, and the bytes go through unchanged in both
/// directions. The records are exactly OPEN (allow) and CLOSE (`CLIENT_CLOSED`) under the subject
/// `proxy` and the id of the target, in a chain that verifies and in the file. A program that the
/// kernel does not name gets its tunnel like every other one. The token is not in the audit file.
#[test]
fn a_door_tunnel_carries_bytes_both_ways_and_books_open_and_close_as_proxy() {
    let (port, echo) = spawn_echo_server();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    let request = connect_head(&format!("127.0.0.1:{port}"), Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    read_door_ack(&mut client);
    let payload = b"ping through the door";
    client.write_all(payload).expect("tunnel write");
    let mut echoed = [0u8; 21];
    client.read_exact(&mut echoed).expect("tunnel read");
    assert_eq!(&echoed, payload);
    client.shutdown(Shutdown::Both).expect("client close");
    wait_for(&done, Duration::from_secs(5));
    echo.join().expect("echo server");
    let id = format!("tunnel_127.0.0.1:{port}");
    let expected = vec![
        format!("TUNNEL_OPEN|proxy|allow||{id}"),
        format!("TUNNEL_CLOSE|proxy||CLIENT_CLOSED|{id}"),
    ];
    let audit = state.audit.lock().expect("audit lock");
    audit.verify_chain().expect("audit chain");
    assert_eq!(tunnel_records(&audit), expected);
    // Fixture trap: the handler gets `DOOR_PORT` and not the port of the listener, so no line of the
    // kernel names the other side here. The tunnel opens all the same, and the records say so.
    let unknown = "conn:1;uid:unknown;pid:unknown;program:unknown;parents:unknown";
    let named = |r: &&crate::audit::AuditRecord| r.detail.ends_with(unknown);
    assert_eq!(audit.records().iter().filter(named).count(), 2, "both ends");
    drop(audit);
    let disk =
        AuditStore::load_from_file(&state.audit_path, Some(&DOOR_AUDIT_KEY)).expect("audit file");
    assert_eq!(tunnel_records(&disk), expected);
    let file = std::fs::read(&state.audit_path).expect("audit file bytes");
    let token = TWO_BLOCK_MESSAGE.as_bytes();
    assert!(!file.windows(token.len()).any(|w| w == token));
}

/// Without a valid credential the door answers `407` with
/// `Proxy-Authenticate: Basic realm="aumono-gateway"` and closes, without a record and without an
/// audit file. That holds without a credential, with a wrong rest, with another scheme and for a
/// policy without a check value.
///
/// The credential comes before the target: without one an invalid target gets `407` too.
#[test]
fn a_missing_or_wrong_credential_gets_407_with_the_challenge_and_no_record() {
    let port = closed_port();
    let target = format!("127.0.0.1:{port}");
    let line = format!("CONNECT {target} HTTP/1.1");
    let bearer = format!("Proxy-Authorization: Bearer {TWO_BLOCK_MESSAGE}");
    let check = Some(TWO_BLOCKS_AT_18080);
    door_answers_407(port, check, &connect_head(&target, None));
    door_answers_407(port, check, &connect_head(&target, Some("abc")));
    door_answers_407(port, check, &head(&[&line, &bearer]));
    door_answers_407(port, None, &connect_head(&target, Some(TWO_BLOCK_MESSAGE)));
    door_answers_407(
        port,
        check,
        &head(&[&format!("CONNECT user@{target} HTTP/1.1")]),
    );
}

/// A request at a new door; expects `407` with the header that asks for a credential, the close,
/// and no record.
fn door_answers_407(port: u16, check: Option<&str>, request: &[u8]) {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, check, 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    client.write_all(request).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_eq!(
        resp.header("proxy-authenticate"),
        Some("Basic realm=\"aumono-gateway\"")
    );
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ProxyAuthRequired");
    assert_eq!(v["detail"], "proxy authentication required");
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    assert_no_record(&state);
}

/// Every method but `CONNECT` gets `405` with `Allow: CONNECT` and the close, also with a valid
/// credential, and no record. A path of the administration at the socket is just a wrong method at
/// the door, and the kill switch stays off.
#[test]
fn a_method_other_than_connect_gets_405_with_allow_connect_and_no_record() {
    let port = closed_port();
    let target = format!("127.0.0.1:{port}");
    let auth = format!("Proxy-Authorization: Basic {TWO_BLOCK_MESSAGE}");
    for line in [
        format!("GET http://{target}/ HTTP/1.1"),
        format!("connect {target} HTTP/1.1"),
        "POST /admin/kill-switch/trigger HTTP/1.1".to_string(),
    ] {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
        let (mut client, done) = door_connection(&state, Duration::from_secs(5));
        client
            .write_all(&head(&[&line, &auth]))
            .expect("client write");
        let resp = http_read_response(&mut client).expect("door answer");
        assert_eq!(resp.status, 405, "{line}: {resp:?}");
        assert_eq!(resp.header("allow"), Some("CONNECT"), "{line}");
        assert_eq!(resp.header("proxy-authenticate"), None, "{line}");
        let v = resp.json();
        assert_eq!(v["reason_code"], "MethodNotAllowed", "{line}");
        assert_eq!(v["detail"], "method not allowed", "{line}");
        assert_closed(&mut client);
        wait_for(&done, Duration::from_secs(5));
        assert_no_record(&state);
        assert!(!state.kill_switch.is_active(), "{line}");
    }
}

/// A head that does not fit gets `400` and the close, without a record, and the detail names the
/// cause:
/// - bytes after the blank line, a length, a transfer coding, a second credential
/// - a target with `user@` or the port 0, with a valid credential
/// - the start of TLS
#[test]
fn a_malformed_head_or_target_gets_400_and_no_record() {
    let port = closed_port();
    let target = format!("127.0.0.1:{port}");
    let line = format!("CONNECT {target} HTTP/1.1");
    let auth = format!("Proxy-Authorization: Basic {TWO_BLOCK_MESSAGE}");
    let user_line = format!("CONNECT user@{target} HTTP/1.1");
    let mut overhang = head(&[&line, &auth]);
    overhang.extend_from_slice(b"\x16\x03\x01");
    let cases = [
        (overhang, "invalid request head: bytes after the head"),
        (
            head(&[&line, &auth, "Content-Length: 0"]),
            "invalid request head: body not allowed",
        ),
        (
            head(&[&line, &auth, "Transfer-Encoding: chunked"]),
            "transfer-encoding is not accepted in requests",
        ),
        (
            head(&[&line, &auth, &auth]),
            "invalid request head: proxy-authorization",
        ),
        (head(&[&user_line, &auth]), "invalid request head: target"),
        (
            head(&["CONNECT 127.0.0.1:0 HTTP/1.1", &auth]),
            "invalid request head: target",
        ),
        (
            vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00],
            "invalid request head: syntax",
        ),
    ];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    for (request, detail) in cases {
        let (mut client, done) = door_connection(&state, Duration::from_secs(5));
        client.write_all(&request).expect("client write");
        let resp = http_read_response(&mut client).expect("door answer");
        assert_eq!(resp.status, 400, "{detail}: {resp:?}");
        assert_eq!(resp.header("proxy-authenticate"), None, "{detail}");
        assert_eq!(resp.header("allow"), None, "{detail}");
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{detail}");
        assert_eq!(v["detail"], detail);
        assert_closed(&mut client);
        wait_for(&done, Duration::from_secs(5));
        assert_no_record(&state);
    }
}

/// A head beyond a limit gets `431` and the close, without a record: 8192 bytes without a blank
/// line, and 33 headers.
///
/// Fixture trap: send exactly 8192 bytes. With bytes the door does not read any more, the kernel
/// would send RST instead of FIN at the close, and the answer would be lost.
#[test]
fn a_head_over_the_cap_gets_431_and_no_record() {
    let fixed = "CONNECT a.example:443 HTTP/1.1\r\nX-Pad: ";
    let mut open_head = String::from(fixed);
    open_head.push_str(&"x".repeat(MAX_HEAD_BYTES - fixed.len()));
    assert_eq!(open_head.len(), MAX_HEAD_BYTES, "fixture: head length");
    let mut lines = vec!["CONNECT a.example:443 HTTP/1.1".to_string()];
    for i in 0..=MAX_HEADERS {
        lines.push(format!("X-Pad-{i}: v"));
    }
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let cases = [
        (open_head.into_bytes(), "request head exceeds 8192 bytes"),
        (head(&refs), "more than 32 request headers"),
    ];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    for (request, detail) in cases {
        let (mut client, done) = door_connection(&state, Duration::from_secs(5));
        client.write_all(&request).expect("client write");
        let resp = http_read_response(&mut client).expect("door answer");
        assert_eq!(resp.status, 431, "{detail}: {resp:?}");
        let v = resp.json();
        assert_eq!(v["reason_code"], "HeadTooLarge", "{detail}");
        assert_eq!(v["detail"], detail);
        assert_closed(&mut client);
        wait_for(&done, Duration::from_secs(5));
        assert_no_record(&state);
    }
}

/// A target without a grant gets `403` with `PolicyDeny`. The record is OPEN (deny) under the id in
/// lower case and the subject `proxy`, in memory and in the file.
#[test]
fn a_target_outside_the_allowlist_gets_403_and_an_open_deny_under_its_lowercase_id() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    let request = connect_head("Other.Example:443", Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 403, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "denied");
    assert_eq!(v["reason_code"], "PolicyDeny");
    assert_eq!(v["detail"], "tunnel denied by policy");
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    let expected =
        vec!["TUNNEL_OPEN|proxy|deny|NO_MATCHING_CAPABILITY|tunnel_other.example:443".to_string()];
    let memory = tunnel_records(&state.audit.lock().expect("audit lock"));
    assert_eq!(memory, expected);
    let disk =
        AuditStore::load_from_file(&state.audit_path, Some(&DOOR_AUDIT_KEY)).expect("audit file");
    assert_eq!(tunnel_records(&disk), expected);
}

/// The deadline of the connection limits the whole head. With a deadline of 300 ms a silent client
/// gets `400 ReadError`; with one of 5 s a head in two parts with a pause of 600 ms gets through to
/// the credential (`407`).
///
/// ⛔ Fixture trap: the stream of `door_connection` has no read timeout of its own. Only so does an
/// answer before the client gives up after 10 s show that the deadline cuts.
#[test]
fn the_door_cuts_a_silent_head_at_its_deadline_and_not_before() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_millis(300));
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["reason_code"], "ReadError");
    assert_eq!(v["detail"], "wire read failed");
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    let request = connect_head(&format!("127.0.0.1:{port}"), None);
    let (first, second) = request.split_at(10);
    client.write_all(first).expect("client write");
    std::thread::sleep(Duration::from_millis(600));
    client.write_all(second).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "ProxyAuthRequired");
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    assert_no_record(&state);
}

/// If the other side closes before the first byte, no answer goes out and there is no record.
#[test]
fn a_close_before_the_first_byte_gets_no_answer_and_no_record() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    client.shutdown(Shutdown::Write).expect("client half-close");
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    assert_no_record(&state);
}

/// If the stream does not take its write deadline (here zero, which std refuses), the door closes
/// it without an answer and without a record.
#[test]
fn a_door_stream_that_refuses_its_write_deadline_is_closed_without_an_answer() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let port = closed_port();
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::ZERO);
    assert_closed(&mut client);
    wait_for(&done, Duration::from_secs(5));
    assert_no_record(&state);
}

/// What counts is the check value of the policy in force when the head has been read. A change
/// during the read locks out the old token for this very request; the new token opens; a policy
/// without a check value closes the door.
///
/// The only records are OPEN and CLOSE of the tunnel that was opened.
#[test]
fn the_door_admits_by_the_check_value_of_the_policy_active_at_the_request() {
    let (port, echo) = spawn_echo_server();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, Some(ABC_AT_18080), 0), &dir);
    let target = format!("127.0.0.1:{port}");
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    let line = format!("CONNECT {target} HTTP/1.1\r\n");
    client.write_all(line.as_bytes()).expect("client write");
    std::thread::sleep(Duration::from_millis(200));
    swap(&state, door_active(port, Some(TWO_BLOCKS_AT_18080), 1));
    client
        .write_all(b"Proxy-Authorization: Basic abc\r\n\r\n")
        .expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "ProxyAuthRequired");
    wait_for(&done, Duration::from_secs(5));
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    let request = connect_head(&target, Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    read_door_ack(&mut client);
    client.shutdown(Shutdown::Both).expect("client close");
    wait_for(&done, Duration::from_secs(5));
    echo.join().expect("echo server");
    swap(&state, door_active(port, None, 2));
    let (mut client, done) = door_connection(&state, Duration::from_secs(5));
    client.write_all(&request).expect("client write");
    let resp = http_read_response(&mut client).expect("door answer");
    assert_eq!(resp.status, 407, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "ProxyAuthRequired");
    wait_for(&done, Duration::from_secs(5));
    let id = format!("tunnel_127.0.0.1:{port}");
    let expected = vec![
        format!("TUNNEL_OPEN|proxy|allow||{id}"),
        format!("TUNNEL_CLOSE|proxy||CLIENT_CLOSED|{id}"),
    ];
    let memory = tunnel_records(&state.audit.lock().expect("audit lock"));
    assert_eq!(memory, expected);
}

/// A tool that stops reading holds the pump only until the write deadline of the door, here 1 s.
/// Then the write to the client fails, and the tunnel ends with `IO_ERROR`.
#[test]
fn a_stalled_tool_is_cut_at_the_write_deadline_of_the_door() {
    let (port, flood) = spawn_flood_server();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(1));
    let request = connect_head(&format!("127.0.0.1:{port}"), Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    read_door_ack(&mut client);
    wait_for(&done, Duration::from_secs(5));
    assert_eq!(close_reason(&state), "IO_ERROR");
    drop(client);
    flood.join().expect("flood server");
}

/// The kill switch, the shutdown and a change of the policy cut an open tunnel at the door, even
/// while the tool does not read and the pump is stuck in a write to the client: the cut closes the
/// stream before the write deadline, which is 10 s here, more than the 5 s the cell waits.
#[test]
fn an_open_door_tunnel_is_cut_by_kill_switch_shutdown_and_policy_change_even_while_the_tool_stalls()
{
    cut_a_stalled_door_tunnel(
        |state, _| state.kill_switch.force_active(true),
        "KILL_SWITCH_ACTIVE",
    );
    cut_a_stalled_door_tunnel(
        |state, _| state.shutdown.trigger(ShutdownReason::Signal),
        "GATEWAY_SHUTDOWN",
    );
    cut_a_stalled_door_tunnel(
        |state, port| swap(state, door_active(port, Some(TWO_BLOCKS_AT_18080), 1)),
        "POLICY_CHANGED",
    );
}

/// An open tunnel to a target that sends without a pause, while the tool does not read; after 500
/// ms `trigger` sets off the cut.
fn cut_a_stalled_door_tunnel(trigger: impl Fn(&ProxyState, u16), reason: &str) {
    let (port, flood) = spawn_flood_server();
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let state = door_state(door_active(port, Some(TWO_BLOCKS_AT_18080), 0), &dir);
    let (mut client, done) = door_connection(&state, Duration::from_secs(10));
    let request = connect_head(&format!("127.0.0.1:{port}"), Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("client write");
    read_door_ack(&mut client);
    std::thread::sleep(Duration::from_millis(500));
    trigger(state.as_ref(), port);
    wait_for(&done, Duration::from_secs(5));
    assert_eq!(close_reason(&state), reason);
    drop(client);
    flood.join().expect("flood server");
}

// -- Helpers of the modules below --

/// A client at the door, with 10 s for each read and write.
fn door_client(addr: SocketAddr) -> TcpStream {
    crate::test_support::tcp_client(addr, Duration::from_secs(10))
}

/// The next connection at `door`, accepted as in its loop (`DoorListener::accept`): the stream, the
/// port and the other side. It waits at most 5 s, as the door does not block.
fn accept_at(door: &DoorListener) -> (TcpStream, NonZeroU16, SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match door.accept() {
            Ok(accepted) => return accepted,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("the door must accept the client: {e}"),
        }
    }
}

/// The rule of the simple mode for the account of this process.
fn own_account() -> DoorAccounts {
    DoorAccounts::Only(crate::cli_util::process_uid())
}

// -- The loop that accepts --

#[path = "door_accept_loop_tests.rs"]
mod accept_loop;

// -- The account of the other side --

#[path = "door_account_tests.rs"]
mod account;
