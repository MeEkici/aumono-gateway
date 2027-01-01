//! The request at the socket as module tests: the table of the errors of the frame, errors of the
//! schema and of the frame, the answer and its limit, the deadlines, connections without a request,
//! and the HTTP frame at `handle_connection`. Included via `#[path]` in `proxy_tests.rs`
//! (`mod request`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the
//! program is under `super::super::`.

use super::*;

/// The table of the errors of the frame: for each one the reason in the audit, the code for the
/// client, the detail and the HTTP status. Where it is booked, at the socket, the record has the
/// detail of the answer. An I/O error never has the text of the system.
#[test]
fn wire_rejection_maps_every_frame_error_exactly() {
    let io = std::io::Error::new(std::io::ErrorKind::TimedOut, "os text");
    let cases: [(WireError, &str, &str, &str, u16); 15] = [
        (
            WireError::HeadTooLarge,
            "INVALID_HTTP_HEAD",
            "HeadTooLarge",
            "request head exceeds 8192 bytes",
            431,
        ),
        (
            WireError::TooManyHeaders,
            "INVALID_HTTP_HEAD",
            "HeadTooLarge",
            "more than 32 request headers",
            431,
        ),
        (
            WireError::HeadInvalid("target"),
            "INVALID_HTTP_HEAD",
            "InvalidRequest",
            "invalid request head: target",
            400,
        ),
        (
            WireError::UnsupportedRoute,
            "UNSUPPORTED_ROUTE",
            "UnsupportedRoute",
            "unsupported route",
            404,
        ),
        (
            WireError::MethodNotAllowed("POST"),
            "UNSUPPORTED_ROUTE",
            "MethodNotAllowed",
            "method not allowed",
            405,
        ),
        (
            WireError::TransferEncodingRejected,
            "INVALID_HTTP_HEAD",
            "InvalidRequest",
            "transfer-encoding is not accepted in requests",
            400,
        ),
        (
            WireError::LengthConflict,
            "INVALID_HTTP_HEAD",
            "InvalidRequest",
            "conflicting content-length headers",
            400,
        ),
        (
            WireError::LengthMissing,
            "INVALID_HTTP_HEAD",
            "LengthRequired",
            "content-length required",
            411,
        ),
        (
            WireError::MessageTooLarge {
                size: 11,
                limit: 10,
            },
            "MESSAGE_TOO_LARGE",
            "MessageTooLarge",
            "message 11 bytes exceeds limit of 10 bytes",
            413,
        ),
        (
            WireError::AboveEveryService {
                size: 11,
                allowed: 10,
            },
            "MESSAGE_TOO_LARGE",
            "MessageTooLarge",
            "the request has 11 bytes, the largest that a service allows is 10 - only the user can \
             change it, in the app under Services",
            413,
        ),
        (
            WireError::NoRoom { size: 11, most: 11 },
            "MEMORY_LIMIT",
            "MemoryLimitReached",
            "no memory free for a message of 11 bytes - send it again later",
            503,
        ),
        (
            WireError::NoRoom { size: 11, most: 10 },
            "MEMORY_LIMIT",
            "MemoryLimitReached",
            "message 11 bytes exceeds the 10 bytes that the memory of this computer allows",
            503,
        ),
        (
            WireError::EmptyMessage,
            "EMPTY_MESSAGE",
            "EmptyMessage",
            "empty message (length 0)",
            400,
        ),
        (
            WireError::UpgradeInvalid("protocol"),
            "INVALID_HTTP_HEAD",
            "InvalidRequest",
            "invalid upgrade handshake: protocol",
            400,
        ),
        (
            WireError::Io(io),
            "WIRE_READ_ERROR",
            "ReadError",
            "wire read failed",
            400,
        ),
    ];
    for (err, audit_reason, client_code, detail, status) in cases {
        let rejection = wire_rejection(&err);
        assert_eq!(
            (rejection.audit_reason.as_str(), rejection.detail.as_str()),
            (audit_reason, detail),
            "{err:?}"
        );
        let response = ProxyResponse::error(rejection.client_code, rejection.detail);
        let v: serde_json::Value =
            serde_json::from_slice(&response.to_bytes()).expect("test: the response is JSON");
        assert_eq!(v["reason_code"], client_code, "{err:?}");
        assert_eq!(response.http_status(), status, "{err:?}");
    }
}

// -- A request that goes all the way --

#[test]
fn valid_request_end_to_end() {
    // From the client through the handler and back. The policy PERMITS the request (its subject is
    // the own UID, with both capabilities), and it fails only at the missing secret:
    // SecretLoadError.
    //
    // ⛔ The fixture MUST permit it: `test_proxy_state()` does NOT know the UID that comes from
    // SO_PEERCRED, so a request there would end at the decision and never reach the secret.
    // `s4_order_state` does.
    let state = Arc::new(s4_order_state("anthropic", false, None));
    let resp = roundtrip_with_state(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m","messages":[]}}"#,
        state,
    );
    assert_eq!(resp["status"], "error", "got: {resp}");
    assert_eq!(resp["reason_code"], "SecretLoadError", "got: {resp}");
}

#[test]
fn peer_uid_is_extracted_successfully() {
    // If `peer_uid()` failed, the reason_code would be "PeerIdentityError".
    let resp = roundtrip(br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#);
    assert_ne!(
        resp["reason_code"].as_str().unwrap(),
        "PeerIdentityError",
        "peer_uid must succeed on UnixStream::pair()"
    );
}

/// If `peer_uid` fails, this is booked in the same place as every other refusal before the routing
/// (subject `unknown`), and the answer is `PeerIdentityError`. Nothing is read, and there is no
/// second record.
#[test]
fn peer_identity_failure_is_booked_and_answered() {
    let stream = crate::test_support::not_a_socket();
    let state = test_proxy_state();
    let handled = super::process_request(&stream, &state, Duration::from_millis(500), &room());
    let super::Handled::Respond(response) = handled else {
        panic!("a connection without readable peer identity must be answered");
    };
    let v: serde_json::Value = serde_json::from_slice(&response.to_bytes()).unwrap();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "PeerIdentityError", "{v}");
    // The client gets a fixed sentence and never the text of the system (`THREAT_MODEL` §10,
    // F-PROXY-14); the cause is in the detail of the audit.
    assert_eq!(v["detail"], "peer identity unavailable", "{v}");
    let audit = state.audit.lock().unwrap();
    let records: Vec<(String, String, String)> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.clone(),
                r.reason_code.clone(),
                r.subject_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        records,
        vec![(
            "PROXY_REQUEST_DENY".to_string(),
            "PEER_IDENTITY_FAILED".to_string(),
            "unknown".to_string()
        )],
        "exactly one deny record, booked before any read"
    );
    assert_eq!(
        audit.records()[0].detail,
        format!(
            "peer_uid() failed - connection rejected: peer identity error: {}",
            std::io::Error::from_raw_os_error(libc::ENOTSOCK)
        ),
        "the cause belongs into the audit detail"
    );
}

/// `set_read_timeout` fails on something that is not a socket: the handler books
/// `TIMEOUT_SETUP_FAILED` (subject `unknown`) and tries to answer. This ends in `persist_audit`
/// like every other way, without a panic.
#[test]
fn timeout_setup_failure_is_booked_and_handler_returns() {
    let stream = crate::test_support::not_a_socket();
    let state = test_proxy_state();
    super::handle_connection_with_timeout(stream, Duration::from_millis(500), &state, &room());
    let audit = state.audit.lock().unwrap();
    let records: Vec<(String, String, String)> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.clone(),
                r.reason_code.clone(),
                r.subject_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        records,
        vec![(
            "PROXY_REQUEST_DENY".to_string(),
            "TIMEOUT_SETUP_FAILED".to_string(),
            "unknown".to_string()
        )],
        "exactly one deny record for the failed timeout setup"
    );
}

#[test]
fn response_is_valid_json() {
    // The body of the answer is valid JSON with a `status`, and its header says that it is JSON.
    let req = br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#;
    let resp = roundtrip_raw(&crate::test_support::http_post(req));
    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&resp.body);
    assert!(parsed.is_ok(), "response body must be valid JSON");
    assert!(parsed.unwrap().get("status").is_some());
    assert_eq!(
        resp.header("content-type"),
        Some("application/json"),
        "JSON body must be declared as such: {:?}",
        resp.headers
    );
    assert_eq!(
        resp.header("content-length").map(str::parse::<usize>),
        Some(Ok(resp.body.len())),
        "Content-Length must equal the body length: {:?}",
        resp.headers
    );
}

// -- Errors of the schema --

#[test]
fn invalid_json_returns_error_response() {
    let resp = roundtrip(b"this is not json");
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
    // SECURITY: the fixed sentence, without a message of serde or the name of a field.
    assert_eq!(resp["detail"], SCHEMA_REFUSAL);
}

/// What a client learns whose request is no JSON or has another form.
const SCHEMA_REFUSAL: &str = "request is not valid JSON or does not match expected schema";

#[test]
fn unknown_fields_returns_error_response() {
    let resp = roundtrip(
        br#"{"action":"ai.request","provider":"p","model":"m","body":{},"injected":"field"}"#,
    );
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
    // SECURITY: the fixed sentence, which does not list the valid fields.
    assert_eq!(resp["detail"], SCHEMA_REFUSAL);
}

#[test]
fn unsupported_action_returns_error_response() {
    let resp = roundtrip(br#"{"action":"fs.write","provider":"p","model":"m","body":{}}"#);
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
    // SECURITY: the fixed sentence, which does not name the valid actions.
    assert_eq!(resp["detail"], "unsupported action");
}

#[test]
fn empty_provider_returns_error_response() {
    let resp = roundtrip(br#"{"action":"ai.request","provider":"","model":"m","body":{}}"#);
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
}

#[test]
fn empty_model_returns_error_response() {
    let resp = roundtrip(br#"{"action":"ai.request","provider":"p","model":"","body":{}}"#);
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
}

#[test]
fn missing_body_returns_error_response() {
    let resp = roundtrip(br#"{"action":"ai.request","provider":"p","model":"m"}"#);
    assert_eq!(resp["status"], "error");
    assert_eq!(resp["reason_code"], "InvalidRequest");
}

// -- Errors of the HTTP frame --

#[test]
fn oversized_message_returns_error_response() {
    // `Content-Length` claims MAX_MESSAGE_SIZE + 1 bytes, and no body follows: the length is
    // checked BEFORE any memory is reserved, so the answer is 413 MessageTooLarge.
    let too_large = (MAX_MESSAGE_SIZE as u64 + 1).to_string();
    let state = Arc::new(test_proxy_state());
    let resp =
        roundtrip_raw_with_state(&http_post_with_length(&too_large, b""), Arc::clone(&state));
    assert_eq!(resp.status, 413, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "MessageTooLarge");
    assert_eq!(
        v["detail"],
        format!("message {too_large} bytes exceeds limit of {MAX_MESSAGE_SIZE} bytes")
    );
    // Every kind of refusal leaves its record.
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "PROXY_REQUEST_DENY" && r.reason_code == "MESSAGE_TOO_LARGE"),
        "record MESSAGE_TOO_LARGE"
    );
}

/// A request that is too large before its service is known: an account that may use a service learns
/// the largest limit of its services, which is the number that the app shows, and who changes it,
/// not the limit of the wire. An account that may use no service at this moment learns only that of
/// the wire: one that may only use pass-through, one that is disabled, one whose binding is off, and
/// one whose capability has expired. The record has the same sentence.
#[test]
fn a_request_above_every_service_names_their_limit_only_to_an_account_that_has_one() {
    let generic = "message 10485761 bytes exceeds limit of 10485760 bytes";
    let allowed = "the request has 10485761 bytes, the largest that a service allows is 1048576 - \
                   only the user can change it, in the app under Services";
    let service = |change: fn(&mut serde_json::Value)| {
        with_policy(s4_order_state("anthropic", false, None), change)
    };
    for (case, state, sentence) in [
        ("a service", service(|_| {}), allowed),
        (
            // A hundred years from when the policy was created: the clock counts, and it holds.
            "a service with a term",
            service(|p| p["capabilities"][0]["ttl_seconds"] = 3_153_600_000_u64.into()),
            allowed,
        ),
        ("pass-through only", tunnel_proxy_state(1, 1, 1, 0), generic),
        (
            "disabled",
            service(|p| p["subjects"][0]["is_enabled"] = false.into()),
            generic,
        ),
        (
            "binding off",
            service(|p| p["bindings"][0]["binding_enabled"] = false.into()),
            generic,
        ),
        (
            "expired",
            service(|p| p["capabilities"][0]["ttl_seconds"] = 1.into()),
            generic,
        ),
    ] {
        let state = Arc::new(state);
        let request = http_post_with_length("10485761", b"");
        let answer = roundtrip_raw_with_state(&request, Arc::clone(&state));
        assert_eq!(answer.status, 413, "{case}: {answer:?}");
        assert_eq!(
            answer.json(),
            serde_json::json!({
                "status": "error", "reason_code": "MessageTooLarge", "detail": sentence
            }),
            "{case}"
        );
        let audit = state.audit.lock().expect("audit lock");
        let booked: Vec<[&str; 2]> = audit
            .records()
            .iter()
            .map(|r| [r.reason_code.as_str(), r.detail.as_str()])
            .collect();
        let detail = format!("{};{sentence}", this_process(1));
        assert_eq!(booked, [["MESSAGE_TOO_LARGE", detail.as_str()]], "{case}");
    }
}

/// The account and the state in force of a policy that allows it a request of `payload` bytes to
/// `anthropic`; `edit` changes the policy after that.
fn active_with_payload(
    payload: u64,
    edit: impl FnOnce(&mut crate::policy_schema::Policy),
) -> (String, ActivePolicy) {
    let mut policy = s1_add_form_policy();
    policy.capabilities[0].limits.max_payload_bytes = Some(payload);
    edit(&mut policy);
    let subject = policy.bindings[0].subject_id.clone();
    let checked = crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
        test_config(),
        crate::test_support::checked_policy(&policy),
    );
    let generation = 0;
    (
        subject,
        ActivePolicy {
            checked,
            generation,
        },
    )
}

/// The limit of a body follows the policy: the largest request that the account may send and
/// 64 KiB for the fields around it, but at least 10 MiB. Exactly the limit is read, and one byte
/// more is refused. An account without a permission has the 10 MiB, however much the policy allows
/// elsewhere: another account, one that is disabled, one whose binding is off, and one whose
/// capability has expired. Of two permissions the larger one counts, in either order. The refusal
/// names the largest request of the account, or without one the 10 MiB.
#[test]
fn the_limit_of_a_body_follows_what_the_policy_allows_the_account() {
    const FLOOR: u64 = 10 * 1024 * 1024;
    const AROUND: u64 = 64 * 1024;
    let big = 128_000_000;
    let room = room();
    // Ten seconds after the policy was created.
    let now = |active: &ActivePolicy| {
        let created = active.checked.checked_policy().created_at();
        std::time::UNIX_EPOCH + Duration::from_secs(created + 10)
    };
    // The limit `limit` is read, one byte more is refused, and the refusal names `allowed`.
    let holds = |active: &ActivePolicy, subject: &str, limit: u64, allowed: Option<u64>| {
        let now = now(active);
        assert!(admit_action_body(active, subject, now, &room, limit).is_ok());
        match admit_action_body(active, subject, now, &room, limit + 1) {
            Err(WireError::AboveEveryService {
                size,
                allowed: most,
            }) => {
                assert_eq!((size, Some(most)), (limit + 1, allowed));
            }
            Err(WireError::MessageTooLarge { size, limit: most }) => {
                assert_eq!((size, most, None), (limit + 1, limit, allowed));
            }
            _ => panic!("{} bytes must be above the limit", limit + 1),
        }
    };
    for (payload, wanted) in [
        (1_000_000, FLOOR),
        (FLOOR - AROUND, FLOOR),
        (FLOOR - AROUND + 1, FLOOR + 1),
        (big, big + AROUND),
    ] {
        let (subject, active) = active_with_payload(payload, |_| {});
        holds(&active, &subject, wanted, Some(payload));
        holds(&active, "uid:4242", FLOOR, None);
    }
    let without: [fn(&mut crate::policy_schema::Policy); 3] = [
        |policy| policy.subjects[0].is_enabled = false,
        |policy| policy.bindings[0].binding_enabled = false,
        |policy| policy.capabilities[0].ttl_seconds = 10,
    ];
    for edit in without {
        let (subject, active) = active_with_payload(big, edit);
        holds(&active, &subject, FLOOR, None);
    }
    let (subject, last_second) = active_with_payload(big, |policy| {
        policy.capabilities[0].ttl_seconds = 11;
    });
    holds(&last_second, &subject, big + AROUND, Some(big));
    for first in [true, false] {
        let (subject, two) = active_with_payload(1_000_000, |policy| {
            let mut larger = policy.capabilities[0].clone();
            larger.id = "cap_ai_larger".into();
            larger.limits.max_payload_bytes = Some(big);
            policy.capabilities.push(larger);
            let refs = &mut policy.roles[0].capability_refs;
            let place = if first { 0 } else { refs.len() };
            refs.insert(place, "cap_ai_larger".into());
        });
        holds(&two, &subject, big + AROUND, Some(big));
    }
    let (subject, active) = active_with_payload(u64::MAX, |_| {});
    let small = BodyRoom::new(8 * 1024 * 1024);
    let refused = admit_action_body(&active, &subject, now(&active), &small, u64::MAX);
    assert!(matches!(
        refused,
        Err(WireError::NoRoom {
            size: u64::MAX,
            most: 4_194_304
        })
    ));
}

/// Without room for its body a request is refused before a byte of it is read, with
/// `MemoryLimitReached` and one record `MEMORY_LIMIT`; a small one goes on. Fixture trap: no body
/// is sent, and the client can still send, so a handler that waited for it would answer only at
/// the deadline.
#[test]
fn a_body_without_room_is_refused_before_it_is_read() {
    let state = Arc::new(test_proxy_state());
    let room = BodyRoom::new(4 * 1024 * 1024);
    let taken = room.claim(2 * 1024 * 1024).expect("fixture: all of it");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client)
        .write_all(&http_post_with_length("1048577", b""))
        .unwrap();
    super::handle_connection_with_timeout(server, Duration::from_secs(60), &state, &room);
    let resp = crate::test_support::http_read_response(&mut &client).expect("HTTP response");
    assert_eq!(resp.status, 503, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["reason_code"], "MemoryLimitReached", "{v}");
    assert_eq!(
        v["detail"],
        "no memory free for a message of 1048577 bytes - send it again later"
    );
    let small = br#"{"action":"x"}"#;
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client)
        .write_all(&crate::test_support::http_post(small))
        .unwrap();
    super::handle_connection_with_timeout(server, Duration::from_secs(5), &state, &room);
    let resp = crate::test_support::http_read_response(&mut &client).expect("HTTP response");
    assert_eq!(resp.json()["detail"], "unsupported action", "{resp:?}");
    drop(taken);
    let audit = state.audit.lock().unwrap();
    let reasons: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.reason_code.as_str())
        .collect();
    assert_eq!(reasons, ["MEMORY_LIMIT", "UNSUPPORTED_ACTION"]);
}

/// If the system gives no memory for a body although it had room, the request is refused like one
/// without room, and the program goes on: the answer goes out and the record is booked.
///
/// ⛔ FIXTURE TRAP: the thread that sends has to run before the memory is short, or its start would
/// fail. The allocator keeps address space of its own for a thread, so the cell first takes all
/// that is left, in blocks of 1 MiB, and gives one of them back: enough for the answer and the
/// record, but not for the body of 8 MiB.
#[test]
fn a_body_for_which_the_system_has_no_memory_is_refused() {
    let state = test_proxy_state();
    let room = room();
    let head = http_post_with_length("8388608", b"");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let (started, runs) = std::sync::mpsc::channel();
    let resp = std::thread::scope(|scope| {
        let sender = scope.spawn(|| {
            started.send(()).expect("the cell waits");
            let piece = [b' '; 65_536];
            (&client).write_all(&head).is_err()
                || (0..128).any(|_| (&client).write_all(&piece).is_err())
        });
        runs.recv().expect("fixture: the sender runs");
        crate::test_support::with_address_space_headroom(0, || {
            let mut taken: Vec<Vec<u8>> = Vec::with_capacity(4_096);
            let mut block = Vec::new();
            while block.try_reserve_exact(1_048_576).is_ok() {
                taken.push(std::mem::take(&mut block));
            }
            taken.pop().expect("fixture: a block to give back");
            super::handle_connection_with_timeout(server, Duration::from_secs(10), &state, &room);
        });
        assert!(sender.join().expect("the sender ends"), "not read whole");
        crate::test_support::http_read_response(&mut &client).expect("HTTP response")
    });
    assert_eq!(resp.status, 503, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "MemoryLimitReached", "{resp:?}");
    let audit = state.audit.lock().unwrap();
    let booked: Vec<[&str; 2]> = audit
        .records()
        .iter()
        .map(|r| [r.reason_code.as_str(), r.detail.as_str()])
        .collect();
    let sentence = "no memory free for a message of 8388608 bytes - send it again later";
    assert_eq!(resp.json()["detail"], sentence, "the answer names nobody");
    let detail = format!("{};{sentence}", this_process(1));
    assert_eq!(booked, [["MEMORY_LIMIT", detail.as_str()]]);
}

/// A body above 10 MiB goes through to the provider if the policy allows it. While the request
/// runs, it holds its room, but the message it came in has fallen already, so there are at most two
/// copies of the body; after the request the room is free again. Fixture trap: the mock takes 2 s,
/// so there is time to look; the length is one that no other block of the cell has.
#[cfg(feature = "mock-connector")]
#[test]
fn a_large_body_goes_through_and_holds_its_room_until_the_end() {
    let mut state = mock_proxy_state(MockMode::Timeout, 200);
    let mut policy = mock_test_policy_with_real_uid();
    policy.capabilities[0].limits.max_payload_bytes = Some(20_000_000);
    let mut provider = mock_provider_descriptor(MockMode::Timeout, 200);
    provider
        .mock
        .as_mut()
        .expect("fixture: a mock provider")
        .latency_ms = 2_000;
    active_mut(&mut state).checked = crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
        GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![provider],
        },
        crate::test_support::checked_policy(&policy),
    );
    let head = r#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1","x":""#;
    let request = format!("{head}{}\"}}}}", "a".repeat(12_000_123 - head.len() - 3));
    let length = request.len();
    assert_eq!(length, 12_000_123, "fixture: above 10 MiB");
    let room = BodyRoom::new(24_000_246);
    let falls = crate::test_support::ZeroedFalls::start(length);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    let resp = std::thread::scope(|scope| {
        let handler = scope.spawn(|| {
            super::handle_connection_with_timeout(server, Duration::from_secs(30), &state, &room);
        });
        (&client)
            .write_all(&crate::test_support::http_post(request.as_bytes()))
            .expect("the handler reads all of it");
        let deadline = Instant::now() + Duration::from_secs(10);
        while falls.count() == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            falls.count() == 1 && !handler.is_finished(),
            "it still runs"
        );
        assert!(room.claim(1024 * 1024 + 1).is_none(), "the room is held");
        crate::test_support::http_read_response(&mut &client).expect("HTTP response")
    });
    let v = resp.json();
    assert_eq!(v["reason_code"], "ProviderTimeout", "{v}");
    assert_eq!(v["detail"], "provider timed out after 2000ms", "{v}");
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        ["POLICY_ALLOW", "MOCK_REQUEST_INTENT", "MOCK_REQUEST_RESULT"],
        "it goes all the way"
    );
    assert!(room.claim(12_000_123).is_some(), "the room is free again");
}

#[test]
fn empty_message_returns_error_response() {
    // `Content-Length: 0` gives 400 EmptyMessage: an empty request has no action and does not go to
    // the JSON parser at all.
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_raw_with_state(&http_post_with_length("0", b""), Arc::clone(&state));
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "EmptyMessage");
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "PROXY_REQUEST_DENY" && r.reason_code == "EMPTY_MESSAGE"),
        "record EMPTY_MESSAGE"
    );
}

#[test]
fn max_u32_message_returns_error_response() {
    // `Content-Length: 4294967295` (about 4 GiB) gives 413 MessageTooLarge BEFORE any memory is
    // reserved.
    let resp = roundtrip_raw(&http_post_with_length(&u32::MAX.to_string(), b""));
    assert_eq!(resp.status, 413, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "MessageTooLarge");
}

#[test]
fn http_frame_huge_length_rejected_without_reading_body() {
    // `Content-Length: u64::MAX`; the client sends NO body and leaves its writing side OPEN. If the
    // daemon waited for the body before it answers, no answer would come within 10 s, and the cell
    // would fail at its deadline.
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client)
        .write_all(&http_post_with_length(&u64::MAX.to_string(), b""))
        .unwrap();
    let handle = std::thread::spawn(move || {
        handle_connection(server, Arc::new(test_proxy_state()), &room())
    });
    let resp = crate::test_support::http_read_response(&mut &client).expect("HTTP response");
    assert_eq!(resp.status, 413, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "MessageTooLarge");
    drop(client);
    handle.join().expect("handler returns");
}

#[test]
fn invalid_utf8_returns_error_response() {
    // HTTP carries any bytes in a body. If they are no valid UTF-8 and so no JSON, serde refuses
    // them, and the answer is 400 InvalidRequest; the frame itself is correct.
    let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0x80, 0x81];
    let resp = roundtrip_raw(&crate::test_support::http_post(invalid_utf8));
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "InvalidRequest");
}

// -- The limit of the answer --

#[test]
fn oversized_response_sends_error_instead() {
    // Instead of an answer that is too large `send_response` sends an error, so what the client
    // gets is still valid HTTP.
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));

    // An answer larger than MAX_MESSAGE_SIZE.
    let huge_body = serde_json::Value::String("X".repeat(MAX_MESSAGE_SIZE as usize));
    let huge_response = ProxyResponse::ok(200, huge_body);
    // The fixture checks itself: it really is too large.
    assert!(huge_response.to_bytes().len() > MAX_MESSAGE_SIZE as usize);

    // The error is sent instead.
    assert!(
        send_response(&server, &huge_response).is_ok(),
        "the error response is written"
    );
    drop(server);

    // The client gets a valid HTTP answer with the error.
    let resp = crate::test_support::http_read_response(&mut &client).expect("HTTP response");
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ResponseTooLarge");
}

/// An answer of exactly `MAX_MESSAGE_SIZE` bytes goes out unchanged; with one byte more it becomes
/// `ResponseTooLarge`.
///
/// Fixture: the frame around an empty string is always the same, so the length of the body sets the
/// size of the answer to the byte.
#[test]
fn send_response_passes_a_response_of_exactly_the_wire_limit() {
    let limit = MAX_MESSAGE_SIZE as usize;
    let frame = ProxyResponse::ok(200, serde_json::Value::String(String::new()))
        .to_bytes()
        .len();
    let sized =
        |len: usize| ProxyResponse::ok(200, serde_json::Value::String("X".repeat(len - frame)));
    let at_limit = sized(limit);
    let over_limit = sized(limit + 1);
    assert_eq!(at_limit.to_bytes().len(), limit, "fixture: at the limit");
    assert_eq!(
        over_limit.to_bytes().len(),
        limit + 1,
        "fixture: one byte over"
    );

    let mut sent = Vec::new();
    assert!(
        send_response(&mut sent, &at_limit).is_ok(),
        "the response at the limit is written"
    );
    let resp =
        crate::test_support::http_read_response(&mut sent.as_slice()).expect("HTTP response");
    assert_eq!(resp.status, 200);
    assert!(
        resp.body == at_limit.to_bytes(),
        "the body is the unchanged response"
    );

    let mut sent = Vec::new();
    assert!(
        send_response(&mut sent, &over_limit).is_ok(),
        "the error response is written"
    );
    let resp =
        crate::test_support::http_read_response(&mut sent.as_slice()).expect("HTTP response");
    assert_eq!(resp.status, 500);
    let v = resp.json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ResponseTooLarge");
}

/// If writing fails, the error comes back as a value: `Response` for the answer itself, `Oversized`
/// for the error that is sent instead of one that is too large. `report` names it with the wording
/// of its case at the output handed in.
///
/// Fixture: a writer that refuses every write with EPIPE.
#[test]
fn send_response_returns_the_write_error_and_report_names_its_case() {
    struct Refusing;
    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(libc::EPIPE))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let small = ProxyResponse::error(ErrorCode::InvalidRequest, "fixture");
    let huge = ProxyResponse::ok(
        200,
        serde_json::Value::String("X".repeat(MAX_MESSAGE_SIZE as usize)),
    );
    let (sink, lines) = crate::report::collector();
    match send_response(Refusing, &small) {
        Err(e @ ResponseWriteFailed::Response(_)) => e.report(&sink),
        _ => panic!("a refused response is a Response failure"),
    }
    match send_response(Refusing, &huge) {
        Err(e @ ResponseWriteFailed::Oversized(_)) => e.report(&sink),
        _ => {
            panic!("a refused error response in place of an oversized one is an Oversized failure")
        }
    }
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [
            (
                crate::report::Stream::Stderr,
                "warning: response write failed: wire io error: Broken pipe (os error 32)"
                    .to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "warning: response write failed (oversized): wire io error: Broken pipe (os error 32)"
                    .to_string()
            ),
        ]
    );
}

// -- Clients that send slowly or nothing (Slowloris) --

#[test]
fn slowloris_client_times_out() {
    // A client that connects but never sends does NOT hold the handler for ever: the deadline ends
    // it.
    let (_client, server) = UnixStream::pair().unwrap();
    let state = test_proxy_state();
    // 100 ms here instead of 30 s.
    server
        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
        .unwrap();
    // The client sends NOTHING, and `process_request` must return all the same. It runs in a thread
    // of its own, and the cell waits for 5 s at most: without a deadline it fails instead of
    // holding up the run.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let response = super::process_request(
            &server,
            &state,
            std::time::Duration::from_millis(100),
            &room(),
        );
        done_tx.send(response).expect("the cell waits");
    });
    let response = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HANG: process_request did not return within 5 s — timeout not working");
    // A deadline that ran out is a ReadError.
    let response = match response {
        super::Handled::Respond(r) => r,
        super::Handled::TunnelDone => panic!("expected Respond, got TunnelDone"),
        super::Handled::SessionDone => panic!("expected Respond, got SessionDone"),
        super::Handled::NoRequest => {
            panic!("expected Respond, got NoRequest — a timeout is not a closed connection")
        }
    };
    let bytes = response.to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "ReadError");
}

/// `handle_connection_with_timeout` returns if the client sends NOTHING (a deadline of 200 ms). It
/// runs in a thread of its own, and the cell waits for 5 s at most: without a deadline it fails
/// instead of holding up the run.
#[test]
fn handle_connection_slowloris_returns_with_timeout() {
    let (_client, server) = UnixStream::pair().unwrap();
    let state = test_proxy_state();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        super::handle_connection_with_timeout(
            server,
            std::time::Duration::from_millis(200),
            &state,
            &room(),
        );
        done_tx.send(()).expect("the cell waits");
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("HANG: handle_connection did not return within 5 s — timeout not working");
}

/// An answer that the client reads slowly ends at the deadline of the connection: writing fails,
/// the handler returns, and the client sees an incomplete body.
///
/// ⚠ Fixture trap: the answer must be many times larger than the send buffer of the socket (500
/// records with full text fields, `Content-Length` above 1 MiB). The client reads 128 KiB every 500
/// ms, so each single write moves on before a deadline of its own would run out; only one for the
/// whole answer can end it.
#[test]
fn a_socket_answer_to_a_slow_reader_ends_at_the_connection_deadline() {
    use std::io::{Read, Write};
    let state = Arc::new(test_proxy_state());
    let field = "A".repeat(512);
    {
        let mut audit = state.audit.lock().unwrap();
        for _ in 0..500 {
            audit
                .append(&AuditEvent {
                    event_kind: EventKind::GatewayStarted,
                    policy_hash: "test_hash",
                    subject_id: &field,
                    action: &field,
                    decision: AuditDecision::None,
                    reason_code: AuditReason::None,
                    detail: &field,
                    resource_ref: &field,
                    provider: &field,
                    provider_model_id: &field,
                    token_in: 0,
                    token_out: 0,
                    token_total: 0,
                    tls_info: None,
                })
                .expect("fixture: append a record");
        }
    }
    let (mut client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let handler_state = Arc::clone(&state);
    let handler = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        super::handle_connection_with_timeout(
            server,
            Duration::from_secs(1),
            &handler_state,
            &room(),
        );
        started.elapsed()
    });
    client
        .write_all(&crate::test_support::http_request(
            "GET",
            "/audit/query?from=0&limit=500",
            &[],
            b"",
        ))
        .expect("fixture: send the query");

    let mut piece = vec![0u8; 128 * 1024];
    let mut got = Vec::new();
    let head_end = loop {
        let n = client.read(&mut piece).expect("fixture: read the head");
        assert!(n > 0, "the answer ends before its head");
        got.extend_from_slice(&piece[..n]);
        if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let length: usize = std::str::from_utf8(&got[..head_end])
        .expect("fixture: an ASCII head")
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("fixture: the answer carries its length")
        .parse()
        .expect("fixture: a numeric length");
    assert!(
        length > 1024 * 1024,
        "fixture: the answer exceeds the send buffer many times over, got {length} bytes"
    );
    let mut body = got.len() - head_end;
    while body < length {
        std::thread::sleep(Duration::from_millis(500));
        let n = client.read(&mut piece).expect("fixture: read the body");
        if n == 0 {
            break;
        }
        body += n;
    }
    let elapsed = handler.join().expect("fixture: the handler thread");
    assert!(
        elapsed < Duration::from_secs(3),
        "the connection deadline of 1 s governs the whole answer, took {elapsed:?}"
    );
    assert!(
        body < length,
        "the answer ends incomplete at the deadline: {body} of {length} bytes"
    );
}

// -- A connection without a request (THREAT_MODEL §6.3) --
//
// To see whether the daemon runs, the CLI connects and closes again without a byte
// (`cli_util.rs::is_daemon_running`). Nothing is decided there (INVARIANTS I-3, scope clause): no
// record and no answer. This holds for nothing else: a deadline that runs out without a byte, and
// an end after the first one, still give 400 and a record WIRE_READ_ERROR.

/// Connections without a record leave the chain and its anchor on disk as they are, even many more
/// of them than `FAST_SAVES_BEFORE_VERIFY`: each ends in `persist_audit`, and none writes.
#[test]
fn connections_without_a_record_leave_the_chain_on_disk_untouched() {
    use std::os::unix::fs::MetadataExt;
    let state = test_proxy_state();
    super::audit_proxy_deny(
        &state,
        "unknown",
        crate::audit::AuditReason::TimeoutSetupFailed,
        "fixture",
    );
    assert!(super::persist_audit(&state), "fixture: the first save");
    let anchor = state
        .audit_path
        .with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let stamp = |path: &std::path::Path| {
        let ino = std::fs::metadata(path).expect("fixture: metadata").ino();
        (ino, std::fs::read(path).expect("fixture: read"))
    };
    let (chain, anchored) = (stamp(&state.audit_path), stamp(&anchor));

    for _ in 0..=2 * crate::audit::FAST_SAVES_BEFORE_VERIFY {
        let (client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
        client.shutdown(std::net::Shutdown::Write).unwrap();
        super::handle_connection_with_timeout(server, Duration::from_millis(500), &state, &room());
    }

    let (chain_ino, chain_bytes) = stamp(&state.audit_path);
    assert_eq!(chain_ino, chain.0, "the chain stays the same file");
    assert!(chain_bytes == chain.1, "the chain keeps its bytes");
    let (anchor_ino, anchor_bytes) = stamp(&anchor);
    assert_eq!(anchor_ino, anchored.0, "the anchor stays the same file");
    assert!(anchor_bytes == anchored.1, "the anchor keeps its bytes");
}

/// If a command writes records behind those of the daemon and someone cuts off exactly these, the
/// next save of the daemon books the loss, and it goes on: the chain verifies with its tail anchor.
#[test]
fn records_cut_behind_the_daemon_are_booked_as_lost_and_it_goes_on() {
    let state = test_proxy_state();
    let deny = |detail| {
        super::audit_proxy_deny(
            &state,
            "unknown",
            crate::audit::AuditReason::TimeoutSetupFailed,
            detail,
        );
        super::persist_audit(&state)
    };
    assert!(deny("first"), "fixture: the first save");
    let before = std::fs::read(&state.audit_path).expect("fixture: read");
    let mut lock = crate::audit::AuditLock::acquire_blocking(&state.audit_path)
        .expect("fixture: the command takes the lock");
    let mut command = lock
        .load(&DAEMON_AUDIT_KEY)
        .expect("fixture: the command loads");
    for detail in ["ss_counter:1", "ss_counter:2"] {
        command
            .append(&crate::audit::AuditEvent {
                event_kind: crate::audit::EventKind::SecretStoreWrite,
                policy_hash: crate::audit::POLICY_HASH_NONE,
                subject_id: "uid:other",
                action: "secret_store",
                decision: crate::audit::AuditDecision::None,
                reason_code: crate::audit::AuditReason::None,
                detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: a record of the command");
    }
    command
        .save_to_file(&state.audit_path)
        .expect("fixture: the command saves");
    drop(lock);
    std::fs::write(&state.audit_path, &before).expect("fixture: the records cut");

    assert!(deny("second"), "the daemon goes on");

    let mut lock = crate::audit::AuditLock::acquire_blocking(&state.audit_path)
        .expect("the daemon let the lock go");
    let chain = lock
        .load(&DAEMON_AUDIT_KEY)
        .expect("the chain verifies with its tail anchor");
    let booked: Vec<(&str, &str)> = chain
        .records()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(
        booked,
        [
            ("PROXY_REQUEST_DENY", "first"),
            ("PROXY_REQUEST_DENY", "second"),
            ("AUDIT_RECORDS_LOST", "last_seq:0;anchored:2"),
        ]
    );
}

/// A chain cut off at its end is restored by the next connection, and the cut is booked: the note
/// stands behind the records, and one line goes to the output.
#[test]
fn a_cut_chain_is_restored_with_a_record_at_the_next_connection() {
    let state = test_proxy_state();
    let (sink, lines) = crate::report::collector();
    state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_output(sink);
    for detail in ["first", "second"] {
        super::audit_proxy_deny(
            &state,
            "unknown",
            crate::audit::AuditReason::TimeoutSetupFailed,
            detail,
        );
    }
    assert!(super::persist_audit(&state), "fixture: the first save");
    let whole = std::fs::read(&state.audit_path).expect("fixture: read");
    let first_line_end = whole
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("fixture: a line end");
    let first_line = whole
        .get(..=first_line_end)
        .expect("fixture: the first line");
    std::fs::write(&state.audit_path, first_line).expect("fixture: the chain cut short");

    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
    client.shutdown(std::net::Shutdown::Write).unwrap();
    super::handle_connection_with_timeout(server, Duration::from_millis(500), &state, &room());

    let disk = crate::audit::AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("the chain loads");
    assert_eq!(
        disk.len(),
        3,
        "both records are on the disk again, the restore behind them"
    );
    let last = disk.records().last().expect("the chain carries a record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            last.detail.as_str()
        ),
        (
            "AUDIT_FILE_RESTORED",
            "AUDIT_RECORDS_MISSING",
            "on_disk:1;saved:2;rest_bytes:0"
        ),
        "the connection restores the chain and books the cut"
    );
    let said: Vec<String> = lines
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, text)| text.clone())
        .collect();
    assert_eq!(
        said,
        ["CRITICAL: audit file cut short (on disk: 1, saved: 2) - restored from memory"],
        "one line at the output names the cut"
    );
}

/// For a connection closed before its first byte `process_request` books NO record. The cell checks
/// that the chain is empty and not only that it has no denial, which would let a record of another
/// kind through.
#[test]
fn connect_without_request_leaves_no_deny_record() {
    let (client, server) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    drop(client);
    let state = test_proxy_state();
    let handled = super::process_request(&server, &state, Duration::from_millis(500), &room());
    assert!(
        matches!(handled, super::Handled::NoRequest),
        "a closed connection ends as NoRequest, never as a response"
    );
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<String> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        kinds.is_empty(),
        "a connection without a request is not a decision and must not be booked at all: {kinds:?}"
    );
}

/// After an end without a byte the handler sends NOTHING: the client, whose reading side is still
/// open, sees 0 bytes and then the end, when the handler drops its side. The client has a deadline,
/// so the cell cannot hang.
#[test]
fn connect_without_request_gets_no_response_bytes() {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let state = test_proxy_state();
    super::handle_connection_with_timeout(server, Duration::from_millis(500), &state, &room());
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut &client, &mut got)
        .expect("EOF once the handler dropped its end of the connection");
    assert!(
        got.is_empty(),
        "no response may be written to a peer that sent nothing: {got:?}"
    );
    let audit = state.audit.lock().unwrap();
    let kinds: Vec<String> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        kinds.is_empty(),
        "no record of any kind for a connection without a request: {kinds:?}"
    );
}

/// The counterpart: a client that connects and is SILENT until the deadline has NOT closed without
/// a request. It gets the error ReadError, there is a record WIRE_READ_ERROR, and it holds a place
/// until the deadline.
#[test]
fn silent_client_until_timeout_is_rejected_and_recorded() {
    let (_client, server) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let state = test_proxy_state();
    let handled = super::process_request(&server, &state, Duration::from_millis(100), &room());
    let super::Handled::Respond(response) = handled else {
        panic!("a silent client must be answered, not treated as closed");
    };
    let v: serde_json::Value = serde_json::from_slice(&response.to_bytes()).unwrap();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ReadError", "{v}");
    // The client gets the fixed sentence and never the text of the system (`THREAT_MODEL` §10,
    // F-PROXY-14).
    assert_eq!(v["detail"], "wire read failed", "{v}");
    let audit = state.audit.lock().unwrap();
    let record = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "PROXY_REQUEST_DENY" && r.reason_code == "WIRE_READ_ERROR")
        .expect("the timeout class stays recorded");
    assert_eq!(
        record.detail,
        format!("{};wire read failed", this_process(1)),
        "the record names the program, the answer above does not"
    );
}

/// The REAL probe of the CLI against the REAL loop that accepts: the probe says that the daemon
/// runs, and it leaves no record.
///
/// A second, ordinary connection with an unknown action forces the order: connections are accepted
/// in the order in which they come, so its denial shows that the one of the probe was accepted
/// before. The stop then waits for all handlers in the drain. Only after that it means something
/// that a record is missing. The chain has EXACTLY one denial, that of the second connection.
#[test]
fn liveness_probe_against_accept_loop_leaves_no_deny_record() {
    let dir = crate::test_support::fresh_private_dir("gw-probe-e2e");
    let checked = crate::test_support::checked_home(&dir);
    let sock_path = crate::cli_util::SocketPath::simple(checked)
        .path()
        .to_path_buf();
    crate::persist::remove_if_present(&sock_path).expect("fixture: no stale socket");
    let bound = crate::listener::BoundListener::bound_for_test(&sock_path);
    let state = Arc::new(test_proxy_state());
    let shutdown = Arc::new(ShutdownFlag::new());
    let state2 = Arc::clone(&state);
    let shutdown2 = Arc::clone(&shutdown);
    let handle = std::thread::spawn(move || accept_loop(bound, state2, shutdown2));

    assert!(
        crate::cli_util::is_daemon_running(checked),
        "the production probe must see the listener"
    );

    let client = crate::test_support::unix_client(&sock_path, Duration::from_secs(10));
    let resp = crate::test_support::http_exchange(
        &client,
        &crate::test_support::http_post(br#"{"action":"no.such.action"}"#),
    )
    .expect("the second connection is answered");
    assert_eq!(resp.status, 400, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "InvalidRequest", "{resp:?}");
    drop(client);

    shutdown.trigger(ShutdownReason::WireShutdown);
    let (reason, drained) =
        crate::test_support::finished_within(handle, Duration::from_secs(60), "accept_loop");
    assert_eq!(
        reason,
        ShutdownReason::WireShutdown,
        "the loop ends with the reason of the flag"
    );
    assert_eq!(
        drained,
        DrainEnd::Graceful,
        "the probe must not hold a handler"
    );
    let audit = state.audit.lock().unwrap();
    let records: Vec<(String, String)> = audit
        .records()
        .iter()
        .map(|r| (r.event_kind.clone(), r.reason_code.clone()))
        .collect();
    assert_eq!(
        records,
        vec![(
            "PROXY_REQUEST_DENY".to_string(),
            "UNSUPPORTED_ACTION".to_string()
        )],
        "the whole store holds exactly the second connection's deny; the probe leaves nothing"
    );
    drop(audit);
    crate::test_support::remove_fixture_dir(&dir);
}

// -- All steps of a request --

#[test]
fn all_stages_executed_in_sequence() {
    // The provider "p" is not in the config, and this error comes only if ALL steps before it (the
    // UID, reading, parsing) have succeeded.
    //
    // ⛔ LIMIT: it does not show their order, the UID before the reading; that follows from the
    // order of the lines in `process_request`.
    let resp = roundtrip(br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#);
    assert_eq!(resp["status"], "denied");
    assert_eq!(resp["reason_code"], "ProviderUnavailable");
}

// -- The HTTP frame at handle_connection --

/// ONE request per connection. Two requests in one write give exactly ONE answer with
/// `Connection: close`, and then the connection ends. The second one, smuggled in, is never parsed
/// and leaves NO record.
#[test]
fn http_pipelined_second_request_is_never_processed() {
    use std::io::Read;
    let state = Arc::new(test_proxy_state());
    let first = crate::test_support::http_post(
        br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#,
    );
    let second = crate::test_support::http_post(br#"{"action":"fs.write"}"#);
    let mut both = first;
    both.extend_from_slice(&second);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client).write_all(&both).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    handle_connection(server, Arc::clone(&state), &room());
    let resp = crate::test_support::http_read_response(&mut &client).expect("first response");
    assert_eq!(
        resp.header("connection").map(str::to_ascii_lowercase),
        Some("close".to_string()),
        "{resp:?}"
    );
    assert_eq!(
        resp.json()["reason_code"],
        "ProviderUnavailable",
        "the FIRST request is the one answered: {resp:?}"
    );
    let mut tail = Vec::new();
    (&client).read_to_end(&mut tail).unwrap();
    assert!(
        tail.is_empty(),
        "no second response may follow: {tail:02x?}"
    );
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .all(|r| r.reason_code != "UNSUPPORTED_ACTION"),
        "the smuggled second request (fs.write) must never reach the parser"
    );
}

/// Only known routes: another path gives 404, another method 405 with `Allow` and the one method of
/// the path (RFC 9110 §15.5.6). Both have a record `UNSUPPORTED_ROUTE`, and the body is never
/// parsed.
#[test]
fn http_route_whitelist_rejects_everything_but_post_action_execute() {
    let body = br#"{"action":"fs.write"}"#;
    // A path is compared byte by byte and never normalized: neither upper and lower case, nor a
    // slash at the end, nor a query, nor dot segments.
    let not_allowed = |allow| (405, "MethodNotAllowed", "method not allowed", Some(allow));
    let unsupported = (404, "UnsupportedRoute", "unsupported route", None);
    let cases = [
        ("GET /action/execute HTTP/1.1", not_allowed("POST")),
        ("post /action/execute HTTP/1.1", not_allowed("POST")),
        ("PUT /action/execute HTTP/1.1", not_allowed("POST")),
        ("POST /status HTTP/1.1", not_allowed("GET")),
        ("POST /other HTTP/1.1", unsupported),
        ("POST /action/execute/ HTTP/1.1", unsupported),
        ("POST /Action/Execute HTTP/1.1", unsupported),
        ("POST /action/execute?x=1 HTTP/1.1", unsupported),
        ("POST /action/../execute HTTP/1.1", unsupported),
    ];
    for (line, (want, code, detail, allow)) in cases {
        let state = Arc::new(test_proxy_state());
        let mut req = format!(
            "{line}\r\nHost: gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        let resp = roundtrip_raw_with_state(&req, Arc::clone(&state));
        assert_eq!(resp.status, want, "{line}: {resp:?}");
        assert_eq!(resp.header("allow"), allow, "{line}: {resp:?}");
        assert_eq!(
            resp.json(),
            serde_json::json!({"status": "error", "reason_code": code, "detail": detail}),
            "{line}"
        );
        let audit = state.audit.lock().unwrap();
        assert!(
            audit
                .records()
                .iter()
                .any(|r| r.reason_code == "UNSUPPORTED_ROUTE"),
            "{line}: record UNSUPPORTED_ROUTE"
        );
        assert!(
            audit
                .records()
                .iter()
                .all(|r| r.reason_code != "UNSUPPORTED_ACTION"),
            "{line}: the body must not be parsed"
        );
    }
}

/// A denial and an error both have `Connection: close` and say that they are JSON; the HTTP status
/// is that of the table (403 for a denial, 400 for InvalidRequest).
#[test]
fn http_every_response_carries_connection_close() {
    let denied = roundtrip_raw(&crate::test_support::http_post(
        br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#,
    ));
    assert_eq!(denied.status, 403, "{denied:?}");
    let invalid = roundtrip_raw(&crate::test_support::http_post(b"not json"));
    assert_eq!(invalid.status, 400, "{invalid:?}");
    for resp in [&denied, &invalid] {
        assert_eq!(
            resp.header("connection").map(str::to_ascii_lowercase),
            Some("close".to_string()),
            "{resp:?}"
        );
        assert_eq!(
            resp.header("content-type"),
            Some("application/json"),
            "{resp:?}"
        );
    }
}

/// A request that is served gets 200 with the JSON of the ProxyResponse as its body.
#[cfg(feature = "mock-connector")]
#[test]
fn http_ok_response_is_200_with_proxy_response_body() {
    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_post(
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
        ),
        state,
    );
    assert_eq!(resp.status, 200, "{resp:?}");
    assert_eq!(
        resp.header("connection").map(str::to_ascii_lowercase),
        Some("close".to_string()),
        "{resp:?}"
    );
    assert_eq!(
        resp.header("content-type"),
        Some("application/json"),
        "{resp:?}"
    );
    let v = resp.json();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["http_status"], 200, "{v}");
}

/// If the body ends BEFORE its announced length, the answer is 400 ReadError with a record
/// `WIRE_READ_ERROR`, as for a frame that is cut off. Half a body NEVER goes to the parser.
#[test]
fn http_body_shorter_than_content_length_is_read_error() {
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_raw_with_state(
        &http_post_with_length("100", br#"{"action":"ai.request","provider":"p"#),
        Arc::clone(&state),
    );
    assert_eq!(resp.status, 400, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "ReadError", "{resp:?}");
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.reason_code == "WIRE_READ_ERROR"),
        "record WIRE_READ_ERROR"
    );
    assert!(
        audit
            .records()
            .iter()
            .all(|r| r.reason_code != "INVALID_JSON"),
        "a truncated body must not reach the JSON parser"
    );
}

/// 32 headers pass, 33 give 431 HeadTooLarge (`wire.rs::MAX_HEADERS`).
#[test]
fn http_header_count_boundary_32_passes_33_is_rejected() {
    let body = br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#;
    for (extra, want_status) in [(29usize, 403u16), (30usize, 431u16)] {
        // The head has 3 headers of its own (Host, Content-Length, Connection), so 29 more make 32,
        // and 30 make 33.
        let mut head = format!(
            "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for i in 0..extra {
            head.push_str(&format!("X-Pad-{i}: v\r\n"));
        }
        head.push_str("\r\n");
        let mut req = head.into_bytes();
        req.extend_from_slice(body);
        let resp = roundtrip_raw(&req);
        assert_eq!(resp.status, want_status, "{} headers: {resp:?}", 3 + extra);
    }
}

/// The timeout of a socket holds per read, so a head that comes byte by byte, each just before it
/// runs out, would hold a place for as long as it likes. So the reader of the head has ONE deadline
/// for the whole head, that of the handler: with a byte every 700 ms and a deadline of 1 s the
/// connection ends after about 1 s and not when the head is complete at last.
#[test]
fn http_trickling_head_is_cut_by_the_total_deadline() {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let state = test_proxy_state();
    let started = std::time::Instant::now();
    let handler = std::thread::spawn(move || {
        handle_connection_with_timeout(server, Duration::from_secs(1), &state, &room());
        started.elapsed()
    });
    // Four bytes, one every 700 ms, which is less than 1 s.
    for b in *b"POST" {
        if (&client).write_all(&[b]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(700));
    }
    let elapsed = handler.join().expect("handler returns");
    // Without one deadline for all of it the reader would end 1 s after the last byte, at about 3.1
    // s. Only the time tells the two apart, and the bound of 2 s is about 1 s away from both.
    assert!(
        elapsed < Duration::from_millis(2000),
        "the head reader must end at the total deadline (~1 s), took {elapsed:?}"
    );
}

/// What breaks the rules of the frame in the head is refused BEFORE the body, each with a record
/// `INVALID_HTTP_HEAD`: Transfer-Encoding, Content-Length twice (with the same AND with another
/// value), none at all (411), with a plus sign or beyond u64, HTTP/1.0, and a missing Host.
#[test]
fn http_head_framing_violations_are_rejected() {
    let body = br#"{"action":"ai.request","provider":"p","model":"m","body":{}}"#;
    let te = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let dup_equal = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {0}\r\nContent-Length: {0}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let dup_differ = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {}\r\nContent-Length: 7\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let missing =
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n".to_string();
    let http10 = format!(
        "POST /action/execute HTTP/1.0\r\nHost: gateway\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    // For the u64 parser of Rust `+5` would be VALID, but RFC 9110 §8.6 knows only digits, so the
    // reader MUST check for digits itself.
    let plus_sign = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: +{}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let overflow = "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: 100000000000000000000\r\nConnection: close\r\n\r\n".to_string();
    // RFC 9112 §3.2: an HTTP/1.1 request without `Host` MUST get 400.
    let no_host = format!(
        "POST /action/execute HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let cases: [(&str, &String, u16, &str); 8] = [
        ("transfer-encoding", &te, 400, "InvalidRequest"),
        (
            "duplicate equal content-length",
            &dup_equal,
            400,
            "InvalidRequest",
        ),
        (
            "duplicate differing content-length",
            &dup_differ,
            400,
            "InvalidRequest",
        ),
        ("missing content-length", &missing, 411, "LengthRequired"),
        ("http/1.0", &http10, 400, "InvalidRequest"),
        (
            "plus sign in content-length",
            &plus_sign,
            400,
            "InvalidRequest",
        ),
        (
            "content-length beyond u64",
            &overflow,
            400,
            "InvalidRequest",
        ),
        ("missing host", &no_host, 400, "InvalidRequest"),
    ];
    for (label, head, want, code) in cases {
        let state = Arc::new(test_proxy_state());
        let mut req = head.clone().into_bytes();
        req.extend_from_slice(body);
        let resp = roundtrip_raw_with_state(&req, Arc::clone(&state));
        assert_eq!(resp.status, want, "{label}: {resp:?}");
        assert_eq!(resp.json()["reason_code"], code, "{label}: {resp:?}");
        let audit = state.audit.lock().unwrap();
        assert!(
            audit
                .records()
                .iter()
                .any(|r| r.reason_code == "INVALID_HTTP_HEAD"),
            "{label}: record INVALID_HTTP_HEAD"
        );
    }
}

/// A head above `wire.rs::MAX_HEAD_BYTES` gives 431 HeadTooLarge and a record `INVALID_HTTP_HEAD`.
#[test]
fn http_oversized_head_is_rejected_with_431() {
    let pad = "x".repeat(9000);
    let req = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nX-Pad: {pad}\r\nContent-Length: 0\r\n\r\n"
    );
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_raw_with_state(req.as_bytes(), Arc::clone(&state));
    assert_eq!(resp.status, 431, "{resp:?}");
    assert_eq!(resp.json()["reason_code"], "HeadTooLarge", "{resp:?}");
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.reason_code == "INVALID_HTTP_HEAD"),
        "record INVALID_HTTP_HEAD"
    );
}

/// `net.tunnel` WITHOUT the handshake of the upgrade gives 426 with `Upgrade: aumono-tunnel/1`; the
/// handshake at ANOTHER action gives 400. Both come BEFORE anything is decided about a tunnel, so
/// there is no TUNNEL_OPEN (`POLICY_SPEC` §11 R5).
#[test]
fn http_tunnel_without_upgrade_gets_426_and_upgrade_on_other_action_is_rejected() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let plain = roundtrip_raw_with_state(
        &crate::test_support::http_post(br#"{"action":"net.tunnel","destination":"dst_echo"}"#),
        Arc::clone(&state),
    );
    assert_eq!(plain.status, 426, "{plain:?}");
    assert_eq!(
        (plain.header("upgrade"), plain.header("connection")),
        (Some("aumono-tunnel/1"), Some("upgrade, close")),
        "{plain:?}"
    );
    assert_eq!(plain.json()["reason_code"], "UpgradeRequired", "{plain:?}");
    let misuse = roundtrip_raw_with_state(
        &crate::test_support::http_post_upgrade(
            br#"{"action":"gateway.reload"}"#,
            "aumono-tunnel/1",
        ),
        Arc::clone(&state),
    );
    assert_eq!(misuse.status, 400, "{misuse:?}");
    assert_eq!(misuse.json()["reason_code"], "InvalidRequest", "{misuse:?}");
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .all(|r| r.event_kind != "TUNNEL_OPEN"),
        "no tunnel decision without a complete handshake"
    );
    assert!(
        audit
            .records()
            .iter()
            .filter(|r| r.reason_code == "INVALID_HTTP_HEAD")
            .count()
            >= 1,
        "the upgrade misuse leaves a head-class record"
    );
    drop(listener);
}
