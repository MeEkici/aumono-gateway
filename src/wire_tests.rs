//! The tests of `wire`, included via `#[path]` in `wire.rs` (`mod tests`; `super::` = `wire`): the
//! helpers that several child modules use, the child modules, and the cells that read requests from
//! a pair of sockets: the exact body, the limit of each route, the end of the connection, and the
//! deadline.

use super::*;
use std::os::unix::net::UnixStream;

/// A head of these lines, each with CRLF, and the empty line.
fn head(lines: &[&str]) -> Vec<u8> {
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

const MINIMAL: &[&str] = &[
    "POST /action/execute HTTP/1.1",
    "Host: gateway",
    "Content-Length: 5",
];

fn complete(buf: &[u8]) -> (RequestHead, usize) {
    match parse_request_head(buf) {
        Ok(HeadOutcome::Complete { head, consumed }) => (head, consumed),
        other => panic!("expected Complete, got {other:?}"),
    }
}

fn err_of(buf: &[u8]) -> WireError {
    match parse_request_head(buf) {
        Err(e) => e,
        other => panic!("expected Err, got {other:?}"),
    }
}

const TOKEN_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn token_bytes() -> [u8; SESSION_TOKEN_LEN] {
    let mut b = [0u8; SESSION_TOKEN_LEN];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = i as u8;
    }
    b
}

// -- What a head says --

#[path = "wire_heads_tests.rs"]
mod heads;

// -- The table of the routes --

#[path = "wire_routes_tests.rs"]
mod routes;

// -- The session token --

#[path = "wire_session_token_tests.rs"]
mod session_token;

// -- What is written --

#[path = "wire_writing_tests.rs"]
mod writing;

// -- Reading a response as the CLI does --

#[path = "wire_responses_tests.rs"]
mod responses;

// -- Reading requests from a pair of sockets --

/// A pair for the reader: `server` has the read timeout `timeout`, which [`read`] takes as the
/// budget, and `client` is the end of the cell, with a timeout of its own
/// (`test_support::unix_pair`).
fn pair(timeout: Duration) -> (UnixStream, UnixStream) {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    server
        .set_read_timeout(Some(timeout))
        .expect("fixture: read timeout");
    (client, server)
}

/// Reads as the handler does: the budget is the read timeout that `pair` has set. Cells in which
/// the two differ call `read_request` themselves.
fn read(server: &UnixStream) -> Result<ReadOutcome<u64>, WireError> {
    let budget = server
        .read_timeout()
        .expect("fixture: read_timeout query")
        .expect("fixture: pair() sets the read timeout");
    read_request(server, budget, any_size)
}

/// Lets the body of an action through, whatever its length, and gives that along.
fn any_size(size: u64) -> Result<u64, WireError> {
    Ok(size)
}

/// The request that was read; the cell panics if there is none.
fn request_of(outcome: Result<ReadOutcome<u64>, WireError>) -> (RequestHead, Vec<u8>) {
    match outcome {
        Ok(ReadOutcome::Request { head, body, .. }) => (head, body.to_vec()),
        other => panic!("expected a request, got {other:?}"),
    }
}

/// I-8: the compiler checks that the body and the token are `ZeroizeOnDrop`.
#[test]
fn request_body_and_session_token_are_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(MINIMAL);
    req.extend_from_slice(b"hello");
    (&client).write_all(&req).unwrap();
    match read(&server) {
        Ok(ReadOutcome::Request { body, .. }) => pin(&body),
        other => panic!("expected a request, got {other:?}"),
    }
    pin(&SessionToken::from_bytes(token_bytes()));
}

#[test]
fn read_request_returns_head_and_exact_body_and_drops_the_rest() {
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(MINIMAL);
    req.extend_from_slice(b"helloEXTRA-BYTES-OF-A-SECOND-REQUEST");
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.content_length, 5);
    assert_eq!(body, b"hello", "exactly content-length bytes, no more");
}

#[test]
fn read_request_head_cap_bva_8192_ok_8193_rejected() {
    let build = |total: usize| {
        let fixed =
            "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: 1\r\nX-Pad: ";
        let tail = "\r\n\r\n";
        let pad = total - fixed.len() - tail.len();
        let mut s = String::from(fixed);
        s.push_str(&"x".repeat(pad));
        s.push_str(tail);
        assert_eq!(s.len(), total);
        s.into_bytes()
    };
    let (client, server) = pair(Duration::from_secs(5));
    let mut ok = build(MAX_HEAD_BYTES);
    ok.push(b'z');
    (&client).write_all(&ok).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.content_length, 1);
    assert_eq!(body, b"z");

    let (client, server) = pair(Duration::from_secs(5));
    let mut too_big = build(MAX_HEAD_BYTES + 1);
    too_big.push(b'z');
    (&client).write_all(&too_big).unwrap();
    assert!(matches!(read(&server), Err(WireError::HeadTooLarge)));
}

#[test]
fn read_request_zero_length_is_empty_message() {
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /action/execute HTTP/1.1",
            "Host: gateway",
            "Content-Length: 0",
        ]))
        .unwrap();
    assert!(matches!(read(&server), Err(WireError::EmptyMessage)));
}

/// A route of the administration that needs a body is the same: the head with `Content-Length: 0`
/// is valid, and the reader then refuses it with `EmptyMessage`.
#[test]
fn read_request_unlock_zero_length_is_empty_message() {
    let lines = [
        "POST /admin/session/unlock HTTP/1.1",
        "Host: gateway",
        "Content-Length: 0",
    ];
    let (h, _) = complete(&head(&lines));
    assert_eq!(h.route, Route::Admin(AdminRoute::SessionUnlock));
    assert_eq!(h.content_length, 0);
    let (client, server) = pair(Duration::from_secs(5));
    (&client).write_all(&head(&lines)).unwrap();
    assert!(matches!(read(&server), Err(WireError::EmptyMessage)));
}

/// For a route WITHOUT a body, bytes behind the empty line are thrown away and never interpreted;
/// the request is valid, and its body is empty.
#[test]
fn read_request_bodyless_route_discards_trailing_bytes() {
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&["GET /status HTTP/1.1", "Host: gateway"]);
    req.extend_from_slice(b"TRAILING-BYTES-OF-A-SECOND-REQUEST");
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::Status));
    assert_eq!(h.content_length, 0);
    assert!(body.is_empty(), "no body at a route without a body");
}

/// The caller is asked for the body of an action with its announced length, before a byte of it is
/// there, and its refusal is the error. An empty body and another route do not ask. Fixture trap: no
/// body is sent, so a reader that waited for it would sit there until the timeout of 5 s.
#[test]
fn read_request_asks_for_the_body_of_an_action_before_it_arrives() {
    let asked = |line: &str, length: u64| {
        let (client, server) = pair(Duration::from_secs(5));
        let length = format!("Content-Length: {length}");
        let request = head(&[line, "Host: gateway", &length]);
        (&client).write_all(&request).unwrap();
        let mut asked = None;
        let outcome = read_request(&server, Duration::from_secs(5), |size| {
            asked = Some(size);
            Err::<(), _>(WireError::LengthConflict)
        });
        let refused = matches!(outcome, Err(WireError::LengthConflict));
        (asked, refused)
    };
    let action = "POST /action/execute HTTP/1.1";
    for length in [1, 4_294_967_296, u64::MAX] {
        assert_eq!(asked(action, length), (Some(length), true));
    }
    assert_eq!(asked(action, 0), (None, false));
    assert_eq!(asked("GET /status HTTP/1.1", 0), (None, false));
}

/// Before the first byte of the body the reader reserves at most 64 KiB, even if the head announces
/// the largest length of the route. Fixture trap: the watch only sees the memory of its own thread,
/// so the reader runs in the thread of the cell.
#[test]
fn read_request_reserves_no_more_than_the_first_step_before_the_body() {
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {MAX_MESSAGE_SIZE}"),
    ]);
    req.push(b'x');
    (&client).write_all(&req).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let watch = crate::test_support::LargestAllocation::start();
    let outcome = read(&server);
    let largest = watch.finish();
    assert!(
        matches!(&outcome, Err(WireError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{outcome:?}"
    );
    assert!(largest <= 64 * 1024, "largest allocation {largest}");
}

/// A body that needs several steps arrives exactly, its buffer is never larger than its length, and
/// every buffer that the reader leaves in growing is zeroed (I-8).
///
/// Fixture trap: the watch only sees the memory of its own thread. So a thread of its own writes
/// the body, the cell reads it, and what the cell itself holds with the mark is only dropped after
/// `finish`.
#[test]
fn read_request_grows_the_body_and_zeroizes_each_buffer_it_leaves() {
    const MARK: &[u8] = b"GROWING-BODY-MARK-5c1e";
    let want = 3 * 64 * 1024 + 7;
    let mut sent = MARK.to_vec();
    sent.resize(want, b'b');
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {want}"),
    ]);
    req.extend_from_slice(&sent);
    let writer = std::thread::spawn(move || (&client).write_all(&req));
    let watch = crate::test_support::LeakWatch::start(MARK);
    let outcome = read(&server);
    let hits = watch.finish();
    writer
        .join()
        .expect("fixture: the writer ends")
        .expect("fixture: the writer sends");
    let body = match outcome {
        Ok(ReadOutcome::Request { body, .. }) => body,
        other => panic!("expected a request, got {other:?}"),
    };
    assert_eq!(&body[..], &sent[..], "the body arrives exactly");
    assert!(body.capacity() <= want, "capacity {}", body.capacity());
    assert_eq!(hits, 0, "every buffer the reader leaves falls zeroized");
}

/// The buffer grows to twice its size, at least to the first step and at most to the length.
#[test]
fn grown_capacity_doubles_from_the_first_step_up_to_the_length() {
    const STEP: usize = 64 * 1024;
    let cases = [
        (0, 0, 0),
        (0, 1, 1),
        (0, STEP - 1, STEP - 1),
        (0, STEP, STEP),
        (0, STEP + 1, STEP),
        (STEP / 2, 10 * STEP, STEP),
        (STEP, STEP + 1, STEP + 1),
        (STEP, 2 * STEP, 2 * STEP),
        (STEP, 2 * STEP + 1, 2 * STEP),
        (2 * STEP, 3 * STEP, 3 * STEP),
        (usize::MAX, usize::MAX, usize::MAX),
    ];
    for (capacity, want, expected) in cases {
        assert_eq!(
            grown_capacity(capacity, want),
            expected,
            "({capacity}, {want})"
        );
    }
    assert_eq!(BODY_FIRST_CAPACITY, STEP, "the first step is 64 KiB");
}

/// If no memory can be reserved, that is no abort; the buffer stays as it was.
#[test]
fn grow_names_a_failed_reservation_and_keeps_the_buffer() {
    let mut body = Zeroizing::new(b"kept".to_vec());
    assert!(!grow(&mut body, usize::MAX));
    assert_eq!(&body[..], b"kept");
    assert!(grow(&mut body, 5));
    assert_eq!((&body[..], body.capacity()), (&b"kept"[..], 5));
}

/// Each ROUTE has its own limit (E12). For a candidate and for a setting it is that of the policy
/// file, 65 536 bytes: 65 537 are refused BEFORE the body (none is sent, and a reader that waited
/// for it would sit there until the timeout), and exactly 65 536 are read. The counterpart: for an
/// action the caller is asked, so its 65 537 bytes are read.
#[test]
fn read_request_route_cap_bva() {
    let cap = crate::cli_util::MAX_POLICY_JSON_BYTES;
    let over = cap + 1;
    for (path, route) in [
        ("/admin/policy/validate", AdminRoute::PolicyValidate),
        ("/admin/policy/hash", AdminRoute::PolicyHash),
        ("/admin/policy/setting", AdminRoute::PolicySetting),
    ] {
        let (client, server) = pair(Duration::from_secs(5));
        (&client)
            .write_all(&head(&[
                &format!("POST {path} HTTP/1.1"),
                "Host: gateway",
                &format!("Content-Length: {over}"),
            ]))
            .unwrap();
        let err = read(&server).expect_err("must reject");
        match err {
            WireError::MessageTooLarge { size, limit } => {
                assert_eq!(size, over, "{path}");
                assert_eq!(limit, cap, "{path}");
            }
            other => panic!("{path}: unexpected {other:?}"),
        }

        let (client, server) = pair(Duration::from_secs(5));
        let mut req = head(&[
            &format!("POST {path} HTTP/1.1"),
            "Host: gateway",
            &format!("Content-Length: {cap}"),
        ]);
        req.extend_from_slice(&vec![b'x'; cap as usize]);
        (&client).write_all(&req).unwrap();
        let (h, body) = request_of(read(&server));
        assert_eq!(h.route, Route::Admin(route), "{path}");
        assert_eq!(body.len(), cap as usize, "{path}");
    }

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {over}"),
    ]);
    req.extend_from_slice(&vec![b'x'; over as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::ActionExecute);
    assert_eq!(body.len(), over as usize);
}

/// The limit `MAX_ADMIN_FLAGS_BODY_BYTES` (256, E12): one byte more is refused BEFORE the body, and
/// exactly 256 are read.
#[test]
fn read_request_verify_body_cap_bva() {
    let cap = MAX_ADMIN_FLAGS_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/audit/verify HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/audit/verify HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::AuditVerify));
    assert_eq!(body.len(), cap as usize);
}

/// The limit `MAX_SECRET_BODY_BYTES` (16 384, E12): one byte more is refused BEFORE the body, and
/// exactly 16 384 are read.
///
/// ⛔ The largest allowed body has a value of quotation marks and not of `x`: JSON needs two bytes
/// for each, so an allowed value of 4096 B becomes 8192 B. With harmless characters a limit that is
/// too SMALL would pass here and later refuse an ALLOWED value.
#[test]
fn read_request_secret_body_cap_bva() {
    let cap = MAX_SECRET_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/secret/set HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    // The largest ALLOWED body: a value that JSON makes twice as long, and the longest name.
    let escaped_value = "\\\"".repeat(4096);
    let longest_name = "x".repeat(crate::secret_store::MAX_SECRET_NAME_LEN);
    crate::secret_store::validate_secret_name(&longest_name)
        .expect("FIXTURE CHECKS ITSELF: the longest name MUST pass the rule of the name");
    let payload = format!(r#"{{"name":"{longest_name}","value":"{escaped_value}"}}"#);
    // The number at `MAX_SECRET_BODY_BYTES`, measured: 9 for the frame, 72 for the name, 11 in
    // between, 8192 for the value and 2 at the end.
    assert_eq!(payload.len(), 8286, "the most expensive allowed body");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: an allowed value with the most escaping MUST fit into the cap, \
         otherwise the cap is too small (payload {} B, cap {cap} B)",
        payload.len()
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/secret/set HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::SecretSet));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for removing a provider. The largest allowed body, with the longest name
/// that `ProviderName::parse` accepts, is measured here (75 B): a limit that is too small shows
/// HERE, and not as a 413 for the operator.
#[test]
fn read_request_provider_remove_body_cap_bva() {
    let cap = MAX_PROVIDER_NAME_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/providers/remove HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let longest = "a".repeat(64);
    assert!(
        crate::config::ProviderName::parse(&longest).is_ok(),
        "FIXTURE CHECKS ITSELF: the longest name MUST pass the rule of the name"
    );
    let payload = format!(r#"{{"name":"{longest}"}}"#);
    assert_eq!(
        payload.len(),
        75,
        "the computed upper limit, measured instead of claimed"
    );
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/providers/remove HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::ProviderRemove));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for adding a provider. The largest body is built and MEASURED here: the
/// longest name and host, a key of `MAX_SECRET_VALUE_LEN`, a fingerprint, and
/// `MAX_PROMPT_INPUT_BYTES` in each field without a limit of its own. Key and fields are quotation
/// marks, for which JSON needs two bytes. Whether such a description would pass its other checks
/// does not matter here: this limit is only about bytes.
#[test]
fn read_request_provider_add_body_cap_bva() {
    let cap = MAX_PROVIDER_ADD_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/providers/add HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let longest_name = "a".repeat(64);
    assert!(
        crate::config::ProviderName::parse(&longest_name).is_ok(),
        "FIXTURE CHECKS ITSELF: the longest name MUST pass the rule of the name"
    );
    let longest_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(longest_host.len(), 253);
    assert!(
        crate::config::validate_hostname(&longest_host, &longest_name).is_ok(),
        "FIXTURE CHECKS ITSELF: the longest host MUST pass the rule of the host"
    );
    let unbounded = "\"".repeat(crate::cli_util::MAX_PROMPT_INPUT_BYTES as usize);
    let payload = serde_json::json!({
        "name": longest_name,
        "api_key": "\"".repeat(crate::secret_store::MAX_SECRET_VALUE_LEN),
        "custom": {
            "host": longest_host,
            "port": 65535,
            "api_path": unbounded,
            "auth_header_name": unbounded,
            "auth_header_prefix": unbounded,
            "version_header_name": unbounded,
            "api_version": unbounded,
            "model_field_name": "\"".repeat(64),
        },
        "fingerprint": "a".repeat(64),
    })
    .to_string();
    assert!(
        payload.len() < 50_000,
        "the upper limit of the comment, measured ({} B)",
        payload.len()
    );
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive body ({} B) MUST fit into the cap",
        payload.len()
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/providers/add HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::ProviderAdd));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for fetching a fingerprint. It is THE SAME limit as in
/// `read_request_provider_remove_body_cap_bva`, since the body is the same.
#[test]
fn read_request_provider_pin_fetch_body_cap_bva() {
    let cap = MAX_PROVIDER_NAME_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/providers/pin/fetch HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let longest = "a".repeat(64);
    assert!(
        crate::config::ProviderName::parse(&longest).is_ok(),
        "FIXTURE CHECKS ITSELF: the longest name MUST pass the rule of the name"
    );
    let payload = format!(r#"{{"name":"{longest}"}}"#);
    assert_eq!(payload.len(), 75, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/providers/pin/fetch HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::ProviderPinFetch));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for pinning a certificate. The largest allowed body is measured (172 B):
/// the longest name, a fingerprint, and `false`, which is longer than `true`.
#[test]
fn read_request_provider_pin_body_cap_bva() {
    let cap = MAX_PROVIDER_PIN_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/providers/pin HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let longest_name = "a".repeat(64);
    assert!(
        crate::config::ProviderName::parse(&longest_name).is_ok(),
        "FIXTURE CHECKS ITSELF: the longest name MUST pass the rule of the name"
    );
    let fingerprint = "f".repeat(64);
    assert!(
        crate::policy_schema::is_sha256_hex(&fingerprint),
        "FIXTURE CHECKS ITSELF: the fingerprint MUST pass the rule of the hex"
    );
    let payload =
        format!(r#"{{"name":"{longest_name}","fingerprint":"{fingerprint}","replace":false}}"#);
    assert_eq!(payload.len(), 172, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/providers/pin HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::ProviderPin));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for confirming a policy. The allowed body is measured (82 B).
#[test]
fn read_request_policy_confirm_body_cap_bva() {
    let cap = MAX_POLICY_CONFIRM_BODY_BYTES;
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/policy/confirm HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    let err = read(&server).expect_err("must reject");
    match err {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!(size, over);
            assert_eq!(limit, cap);
        }
        other => panic!("unexpected {other:?}"),
    }

    let shown_hash = "f".repeat(64);
    assert!(
        crate::policy_schema::is_sha256_hex(&shown_hash),
        "FIXTURE CHECKS ITSELF: the value MUST pass the rule of the hex"
    );
    let payload = format!(r#"{{"policy_hash":"{shown_hash}"}}"#);
    assert_eq!(payload.len(), 82, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/policy/confirm HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::PolicyConfirm));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for allowing and removing a target. The largest allowed body is measured
/// (272 B): the longest host (253 characters) and a port of five digits.
#[test]
fn read_request_tunnel_target_body_cap_bva() {
    let cap = MAX_TUNNEL_TARGET_BODY_BYTES;
    let over = cap + 1;
    let longest_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let target = format!("{longest_host}:65535");
    assert!(
        crate::policy_schema::door_target(&target).is_some(),
        "FIXTURE CHECKS ITSELF: the longest target MUST pass the form of the door"
    );
    let payload = format!(r#"{{"target":"{target}"}}"#);
    assert_eq!(payload.len(), 272, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the most expensive allowed body MUST fit into the cap"
    );
    for (path, route) in [
        (
            "POST /admin/tunnel/allow HTTP/1.1",
            Route::Admin(AdminRoute::TunnelAllow),
        ),
        (
            "POST /admin/tunnel/remove HTTP/1.1",
            Route::Admin(AdminRoute::TunnelRemove),
        ),
    ] {
        let (client, server) = pair(Duration::from_secs(5));
        (&client)
            .write_all(&head(&[
                path,
                "Host: gateway",
                &format!("Content-Length: {over}"),
            ]))
            .unwrap();
        match read(&server).expect_err("must reject") {
            WireError::MessageTooLarge { size, limit } => {
                assert_eq!((size, limit), (over, cap), "{path}");
            }
            other => panic!("{path}: unexpected {other:?}"),
        }

        let (client, server) = pair(Duration::from_secs(5));
        let mut req = head(&[path, "Host: gateway", &format!("Content-Length: {cap}")]);
        req.extend_from_slice(&vec![b'x'; cap as usize]);
        (&client).write_all(&req).unwrap();
        let (h, body) = request_of(read(&server));
        assert_eq!(h.route, route, "{path}");
        assert_eq!(body.len(), cap as usize, "{path}");
    }
}

/// Both sides of the limit for the check value of the door. The allowed body is measured (83 B).
#[test]
fn read_request_door_token_body_cap_bva() {
    let cap = MAX_DOOR_TOKEN_BODY_BYTES;
    let over = cap + 1;
    let value = "f".repeat(64);
    assert!(
        crate::policy_schema::is_sha256_hex(&value),
        "FIXTURE CHECKS ITSELF: the value MUST pass the rule of the hex"
    );
    let payload = format!(r#"{{"token_sha256":"{value}"}}"#);
    assert_eq!(payload.len(), 83, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/door/token HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    match read(&server).expect_err("must reject") {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!((size, limit), (over, cap));
        }
        other => panic!("unexpected {other:?}"),
    }

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/door/token HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::DoorToken));
    assert_eq!(body.len(), cap as usize);
}

/// Both sides of the limit for the port of the door. The largest allowed body, with the highest
/// port, is measured (96 B).
#[test]
fn read_request_door_port_body_cap_bva() {
    let cap = MAX_DOOR_PORT_BODY_BYTES;
    let over = cap + 1;
    let value = "f".repeat(64);
    assert!(
        crate::policy_schema::is_sha256_hex(&value),
        "FIXTURE CHECKS ITSELF: the value MUST pass the rule of the hex"
    );
    let payload = format!(r#"{{"port":65535,"token_sha256":"{value}"}}"#);
    assert_eq!(payload.len(), 96, "the computed upper limit, measured");
    assert!(
        payload.len() as u64 <= cap,
        "FIXTURE CHECKS ITSELF: the allowed body MUST fit into the cap"
    );

    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            "POST /admin/door/port HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    match read(&server).expect_err("must reject") {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!((size, limit), (over, cap));
        }
        other => panic!("unexpected {other:?}"),
    }

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /admin/door/port HTTP/1.1",
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert_eq!(h.route, Route::Admin(AdminRoute::DoorPort));
    assert_eq!(body.len(), cap as usize);
}

/// The longest allowed passphrase in its longest form in JSON: 4096 times `byte`, each as `\u00XX`
/// (6 B). It passes every rule for passphrases, and one byte more does not.
fn longest_passphrase_json(byte: u8) -> String {
    assert!(
        crate::secret_store::stabilize_passphrase(&[byte; 4096]).is_ok(),
        "FIXTURE CHECKS ITSELF: 4096 bytes MUST pass every rule"
    );
    assert!(
        crate::secret_store::stabilize_passphrase(&[byte; 4097]).is_err(),
        "FIXTURE CHECKS ITSELF: 4097 bytes MUST fail at the length"
    );
    format!("\\u{byte:04x}").repeat(4096)
}

/// A body of `cap + 1` bytes is refused before memory is reserved; one of `cap` bytes is read
/// completely and reaches the route with the action `action`.
fn assert_body_cap(request_line: &str, action: &str, cap: u64) {
    let over = cap + 1;
    let (client, server) = pair(Duration::from_secs(5));
    (&client)
        .write_all(&head(&[
            request_line,
            "Host: gateway",
            &format!("Content-Length: {over}"),
        ]))
        .unwrap();
    match read(&server).expect_err("must reject") {
        WireError::MessageTooLarge { size, limit } => {
            assert_eq!((size, limit), (over, cap), "{request_line}");
        }
        other => panic!("{request_line}: unexpected {other:?}"),
    }

    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        request_line,
        "Host: gateway",
        &format!("Content-Length: {cap}"),
    ]);
    req.extend_from_slice(&vec![b'x'; cap as usize]);
    (&client).write_all(&req).unwrap();
    let (h, body) = request_of(read(&server));
    assert!(
        matches!(&h.route, Route::Admin(route) if route.action() == action),
        "{request_line}: {:?}",
        h.route
    );
    assert_eq!(body.len(), cap as usize, "{request_line}");
}

/// Both sides of the limit for changing the passphrase. The largest allowed body is measured (49
/// 189 B): two passphrases in their longest form, and the frame (37 B).
#[test]
fn read_request_passphrase_change_body_cap_bva() {
    let payload = format!(
        r#"{{"passphrase":"{}","new_passphrase":"{}"}}"#,
        longest_passphrase_json(1),
        longest_passphrase_json(2)
    );
    let parsed: serde_json::Value = serde_json::from_str(&payload).expect("fixture: JSON");
    assert_eq!(
        parsed["passphrase"].as_str().map(str::len),
        Some(4096),
        "FIXTURE CHECKS ITSELF: each escape stands for one byte"
    );
    assert_eq!(payload.len(), 49_189, "the computed upper limit, measured");
    assert!(
        payload.len() <= 65_536,
        "the most expensive body fits into the cap"
    );
    assert_body_cap(
        "POST /admin/passphrase/change HTTP/1.1",
        "passphrase.change",
        65_536,
    );
}

/// Both sides of the limit for replacing the recovery key. The largest allowed body is measured (24
/// 941 B): a passphrase in its longest form, the key (55 characters, each as `\u00XX`), and the
/// frame (35 B).
#[test]
fn read_request_recovery_key_replace_body_cap_bva() {
    let key = crate::cli::test_helpers::TEST_RECOVERY_KEY;
    assert!(
        crate::key_root::RecoveryKey::parse(key.as_bytes()).is_ok() && key.len() == 55,
        "FIXTURE CHECKS ITSELF: a valid key has exactly 55 characters"
    );
    let key_json: String = key.bytes().map(|b| format!("\\u{b:04x}")).collect();
    let payload = format!(
        r#"{{"passphrase":"{}","recovery_key":"{key_json}"}}"#,
        longest_passphrase_json(1)
    );
    let parsed: serde_json::Value = serde_json::from_str(&payload).expect("fixture: JSON");
    assert_eq!(
        parsed["recovery_key"].as_str(),
        Some(key),
        "FIXTURE CHECKS ITSELF: the escapes stand for the key"
    );
    assert_eq!(payload.len(), 24_941, "the computed upper limit, measured");
    assert!(
        payload.len() <= 32_768,
        "the most expensive body fits into the cap"
    );
    assert_body_cap(
        "POST /admin/recovery-key/replace HTTP/1.1",
        "recovery_key.replace",
        32_768,
    );
}

/// Both sides of the limit for unlocking. The largest allowed body is measured (24 593 B): a
/// passphrase in its longest form, and the frame (17 B).
#[test]
fn read_request_session_unlock_body_cap_bva() {
    let payload = format!(r#"{{"passphrase":"{}"}}"#, longest_passphrase_json(1));
    assert_eq!(payload.len(), 24_593, "the computed upper limit, measured");
    assert!(
        payload.len() <= 32_768,
        "the most expensive body fits into the cap"
    );
    assert_body_cap(
        "POST /admin/session/unlock HTTP/1.1",
        "session.unlock",
        32_768,
    );
}

#[test]
fn read_request_body_eof_is_io_error() {
    let (client, server) = pair(Duration::from_secs(5));
    let mut req = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 100",
    ]);
    req.extend_from_slice(b"only ten!!");
    (&client).write_all(&req).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    match read(&server) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn read_request_head_eof_is_io_error() {
    let (client, server) = pair(Duration::from_secs(5));
    (&client).write_all(b"POST /action/exec").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    match read(&server) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("unexpected {other:?}"),
    }
}

/// If the other side closes before the first byte, that is no error but a result of its own;
/// `cli_util.rs::is_daemon_running` does this to see whether the daemon runs.
#[test]
fn read_request_closed_before_first_byte_is_not_an_error() {
    let (client, server) = pair(Duration::from_secs(5));
    drop(client);
    let outcome = read(&server);
    assert!(
        matches!(outcome, Ok(ReadOutcome::ClosedWithoutRequest)),
        "a connection closed before the first byte is not a wire error: {outcome:?}"
    );
}

/// The counterpart: after EXACTLY one byte it is an error (`Io`).
#[test]
fn read_request_eof_after_one_byte_is_io_error() {
    let (client, server) = pair(Duration::from_secs(5));
    (&client).write_all(b"P").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    match read(&server) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("unexpected {other:?}"),
    }
}

/// A client that connects and stays SILENT until the deadline is an error too, and NOT a connection
/// without a request.
#[test]
fn read_request_silent_client_until_timeout_is_io_error() {
    let (_client, server) = pair(Duration::from_millis(100));
    match read(&server) {
        Err(WireError::Io(e)) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{e:?}"
        ),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn read_request_total_deadline_cuts_a_trickling_client() {
    // A byte every 200 ms with a deadline of 500 ms: no single read would ever take too long.
    let (client, server) = pair(Duration::from_millis(500));
    let writer = std::thread::spawn(move || {
        for b in b"POST /action" {
            if (&client).write_all(&[*b]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        client
    });
    let started = Instant::now();
    let err = read(&server).expect_err("trickle must time out");
    let elapsed = started.elapsed();
    assert!(
        matches!(err, WireError::Io(ref e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)),
        "{err:?}"
    );
    // ⛔ Only the time tells: without a deadline for the whole request the reader would end with the
    // same kind of error, but only 500 ms after the last byte (about 2.7 s). 1.5 s is about 1 s
    // away from both.
    assert!(
        elapsed >= Duration::from_millis(450) && elapsed < Duration::from_millis(1500),
        "deadline must fire at ~500 ms, took {elapsed:?}"
    );
    drop(server);
    writer.join().expect("fixture: the trickling client ends");
}

/// The budget counts and not the read timeout of the stream: with 5 s at the stream and a budget of
/// 100 ms, a silent client is an error after about 100 ms.
#[test]
fn read_request_budget_governs_the_deadline_not_the_stream_timeout() {
    let (_client, server) = pair(Duration::from_secs(5));
    let started = Instant::now();
    let err = read_request(&server, Duration::from_millis(100), any_size)
        .expect_err("a silent client must run into the budget");
    // ⛔ Only the time tells the two apart, since the kind of the error is the same; 2.5 s is about
    // 2.4 s away from both.
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "the 100-ms budget must govern, not the 5-s stream timeout: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(err, WireError::Io(ref e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)),
        "{err:?}"
    );
}

/// With a budget of 0 the result is `Io(TimedOut)` BEFORE the first read, although there are bytes
/// to read; `set_read_timeout(Some(0))`, which Rust refuses as `InvalidInput`, is never called.
#[test]
fn read_request_zero_budget_times_out_before_the_first_read() {
    let (client, server) = pair(Duration::from_secs(5));
    (&client).write_all(&head(MINIMAL)).unwrap();
    match read_request(&server, Duration::ZERO, any_size) {
        Err(WireError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
        other => panic!("unexpected {other:?}"),
    }
}

/// After reading, the stream has its read timeout again.
///
/// ⛔ Fixture traps: this only shows if the LAST timeout that was set is clearly below the budget.
/// - The kernel rounds `SO_RCVTIMEO` up to jiffies, so a budget minus some microseconds reads back
///   as the whole budget.
/// - The timeout is set BEFORE each read, so a pause that the reader spends in a read only counts
///   for the NEXT one.
///
/// So there are TWO pauses, and only the third read sets a timeout that is short enough.
#[test]
fn read_request_restores_the_read_timeout() {
    // A request: the head in three parts with two pauses, and the body with the third.
    let (client, server) = pair(Duration::from_secs(7));
    let writer = std::thread::spawn(move || {
        (&client)
            .write_all(b"POST /action/execute HTTP/1.1\r\n")
            .unwrap();
        std::thread::sleep(Duration::from_millis(80));
        (&client).write_all(b"Host: gateway\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        (&client)
            .write_all(b"Content-Length: 5\r\n\r\nhello")
            .unwrap();
        client
    });
    request_of(read_request(&server, Duration::from_secs(7), any_size));
    assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_secs(7)));
    drop(writer.join().unwrap());
    // An error: two bytes with pauses, then the end of the connection.
    let (client, server) = pair(Duration::from_secs(9));
    let writer = std::thread::spawn(move || {
        (&client).write_all(b"P").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        (&client).write_all(b"O").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        drop(client);
    });
    assert!(read_request(&server, Duration::from_secs(9), any_size).is_err());
    assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_secs(9)));
    writer.join().unwrap();
    // No request: there is only one read, so this does NOT show that the timeout was set back, only
    // that it is the budget afterwards.
    let (client, server) = pair(Duration::from_secs(11));
    drop(client);
    assert!(matches!(
        read_request(&server, Duration::from_secs(11), any_size),
        Ok(ReadOutcome::ClosedWithoutRequest)
    ));
    assert_eq!(
        server.read_timeout().unwrap(),
        Some(Duration::from_secs(11))
    );
}

/// If a read reports `Interrupted`, because of a signal, reading goes on with the time that is
/// left, and the request arrives.
#[test]
fn an_interrupted_read_does_not_break_reading_a_request_head() {
    struct Script(std::sync::Mutex<std::collections::VecDeque<Option<Vec<u8>>>>);
    #[derive(Clone, Copy)]
    struct Scripted<'a>(&'a Script);
    impl io::Read for Scripted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0 .0.lock().unwrap().pop_front() {
                Some(None) => Err(io::ErrorKind::Interrupted.into()),
                Some(Some(bytes)) => {
                    buf.get_mut(..bytes.len())
                        .expect("fixture: the step fits the buffer")
                        .copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                None => Ok(0),
            }
        }
    }
    impl io::Write for Scripted<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ClientStream for Scripted<'_> {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn set_nonblocking(&self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self, _: std::net::Shutdown) -> io::Result<()> {
            Ok(())
        }
    }
    let request = head(&["GET /status HTTP/1.1", "Host: gateway"]);
    let script = Script(std::sync::Mutex::new(std::collections::VecDeque::from([
        None,
        Some(request.clone()),
    ])));
    let read = read_head(
        Scripted(&script),
        Instant::now() + Duration::from_secs(5),
        parse_request_head,
    )
    .expect("the head arrives after the interruption")
    .expect("a head, not a connection closed before its first byte");
    assert_eq!(read.consumed, request.len());
    assert_eq!(read.head.route, Route::Admin(AdminRoute::Status));
}

// -- The limits are those of the specification (`INVARIANTS` I-12) --

#[test]
fn limits_are_the_spec_values() {
    assert_eq!(MAX_MESSAGE_SIZE, 10 * 1024 * 1024);
    assert_eq!(MAX_HEAD_BYTES, 8192);
    assert_eq!(MAX_HEADERS, 32);
    assert_eq!(ACTION_EXECUTE_PATH, "/action/execute");
    assert_eq!(UPGRADE_TUNNEL, "aumono-tunnel/1");
    // The paths of the administration.
    assert_eq!(STATUS_PATH, "/status");
    assert_eq!(AUDIT_QUERY_PATH, "/audit/query");
    assert_eq!(KILL_SWITCH_TRIGGER_PATH, "/admin/kill-switch/trigger");
    assert_eq!(KILL_SWITCH_RELEASE_PATH, "/admin/kill-switch/release");
    assert_eq!(SESSION_UNLOCK_PATH, "/admin/session/unlock");
    // Reading.
    assert_eq!(POLICY_SHOW_PATH, "/admin/policy");
    assert_eq!(POLICY_VALIDATE_PATH, "/admin/policy/validate");
    assert_eq!(POLICY_HASH_PATH, "/admin/policy/hash");
    assert_eq!(PROVIDER_LIST_PATH, "/admin/providers");
    assert_eq!(PROVIDER_PREVIEW_PATH, "/admin/providers/preview");
    assert_eq!(AUDIT_FINGERPRINT_PATH, "/admin/audit/fingerprint");
    assert_eq!(AUDIT_ARCHIVES_PATH, "/admin/audit/archives");
    // With a session.
    assert_eq!(POLICY_CONFIRM_PATH, "/admin/policy/confirm");
    assert_eq!(POLICY_SETTING_PATH, "/admin/policy/setting");
    assert_eq!(AUDIT_ROTATE_PATH, "/admin/audit/rotate");
    assert_eq!(AUDIT_VERIFY_PATH, "/admin/audit/verify");
    assert_eq!(MAX_POLICY_CONFIRM_BODY_BYTES, 256);
    assert_eq!(MAX_ADMIN_FLAGS_BODY_BYTES, 256);
    // Secrets, providers and pins.
    assert_eq!(SECRET_SET_PATH, "/admin/secret/set");
    assert_eq!(SECRET_DELETE_PATH, "/admin/secret/delete");
    assert_eq!(SECRET_LIST_PATH, "/admin/secrets");
    assert_eq!(MAX_SECRET_BODY_BYTES, 16_384);
    assert_eq!(PROVIDER_REMOVE_PATH, "/admin/providers/remove");
    assert_eq!(PROVIDER_ADD_PATH, "/admin/providers/add");
    assert_eq!(PROVIDER_PIN_FETCH_PATH, "/admin/providers/pin/fetch");
    assert_eq!(PROVIDER_PIN_PATH, "/admin/providers/pin");
    assert_eq!(MAX_PROVIDER_NAME_BODY_BYTES, 256);
    assert_eq!(MAX_PROVIDER_ADD_BODY_BYTES, 65_536);
    assert_eq!(MAX_PROVIDER_PIN_BODY_BYTES, 256);
    // The door and its targets.
    assert_eq!(DOOR_SHOW_PATH, "/admin/door");
    assert_eq!(DOOR_TOKEN_PATH, "/admin/door/token");
    assert_eq!(DOOR_PORT_PATH, "/admin/door/port");
    assert_eq!(TUNNEL_ALLOW_PATH, "/admin/tunnel/allow");
    assert_eq!(TUNNEL_REMOVE_PATH, "/admin/tunnel/remove");
    assert_eq!(MAX_TUNNEL_TARGET_BODY_BYTES, 512);
    assert_eq!(MAX_DOOR_TOKEN_BODY_BYTES, 256);
    assert_eq!(MAX_DOOR_PORT_BODY_BYTES, 256);
    // The root file, and unlocking.
    assert_eq!(PASSPHRASE_CHANGE_PATH, "/admin/passphrase/change");
    assert_eq!(RECOVERY_KEY_REPLACE_PATH, "/admin/recovery-key/replace");
    assert_eq!(MAX_SESSION_UNLOCK_BODY_BYTES, 32_768);
    assert_eq!(MAX_PASSPHRASE_CHANGE_BODY_BYTES, 65_536);
    assert_eq!(MAX_RECOVERY_KEY_REPLACE_BODY_BYTES, 32_768);
    // A byte of text needs at most the six characters of `\u00XX` in JSON (RFC 8259 §7).
    assert_eq!(json_text_max(1), 6);
    assert_eq!(json_text_max(4096), 24_576);
    assert_eq!(UPGRADE_SESSION, "aumono-session/1");
    assert_eq!(AUDIT_QUERY_MAX_LIMIT, 500);
    assert_eq!(AUDIT_QUERY_DEFAULT_LIMIT, 100);
    assert_eq!(SESSION_TOKEN_LEN, 32);
}
