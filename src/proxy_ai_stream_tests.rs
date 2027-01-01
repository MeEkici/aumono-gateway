//! The stream of `ai.request` (`POLICY_SPEC` §12) as module tests: the ACK, the pump and every
//! reason for its end, a denial before the stream, the gate before the ACK, and the records with a
//! mock provider. Included via `#[path]` in `proxy_tests.rs` (`mod ai_stream`).
//! ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

// -- The stream and its pump --

/// `"stream": true` opens the stream: the ACK is the head of an answer with the status of the
/// provider in a header (`POLICY_SPEC` §12 S3), and AFTER it the payload comes RAW, without a
/// frame, until the connection ends (§12 S4).
///
/// Its end is in the chain as AI_REQUEST_RESULT with the reason COMPLETED (§12 S6). The tokens are
/// 0, a declared limit of the stream.
#[cfg(feature = "mock-connector")]
#[test]
fn stream_flag_opens_stream_with_ack() {
    use std::io::Read;
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    // Over the socket the subject is the UID from SO_PEERCRED, so the policy must give the
    // capability to that one.
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"stream":true}"#;
    (&client)
        .write_all(&crate::test_support::http_post(req))
        .expect("write");
    // The ACK is the head of the answer: 200, the status of the provider in a header, and NO
    // length, since the body is the stream until its end.
    let (head, rest) = crate::test_support::http_read_head(&mut &client).expect("ACK head");
    assert_eq!(
        head.status, 200,
        "stream request must be acknowledged: {head:?}"
    );
    assert_eq!(
        head.header("gateway-provider-status"),
        Some("200"),
        "the ACK has the status of the provider: {head:?}"
    );
    assert_eq!(
        head.header("content-length"),
        None,
        "a stream head must not announce a length: {head:?}"
    );
    assert_eq!(
        head.header("transfer-encoding"),
        None,
        "a stream head must not be chunked: {head:?}"
    );
    assert_eq!(
        head.header("connection").map(str::to_ascii_lowercase),
        Some("close".to_string()),
        "close-delimited stream: {head:?}"
    );

    // After the head only raw bytes come until the connection ends. The size of a chunk, for
    // example, must not be among them.
    let mut raw = rest;
    (&client)
        .read_to_end(&mut raw)
        .expect("raw body until close");
    // With a frame before or inside it this would not parse.
    let body: serde_json::Value = serde_json::from_slice(&raw).expect("the raw body alone");
    assert_eq!(
        body,
        serde_json::json!({
            "id": "msg_mock_001",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "Mock response"}],
            "model": "mock-1",
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        })
    );

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    // The end of the stream in the chain.
    let audit = state.audit.lock().unwrap();
    let result = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "AI_REQUEST_RESULT")
        .expect("stream AI_REQUEST_RESULT present");
    let duration = stream_duration(
        &result.detail,
        (raw.len(), "COMPLETED"),
        &this_process(1),
        "provider:test-mock;model:mock-1",
    );
    assert!(duration.is_some(), "{}", result.detail);
    assert_eq!(
        result.token_total, 0,
        "tokens of a stream = the declared limit 0"
    );
}

/// Opens a stream to the local source at `port`. Returns the end where the client reads, the end
/// where the handler writes, and the open stream.
fn open_pump_fixture(
    port: u16,
    read_timeout: Duration,
) -> (UnixStream, UnixStream, crate::http_client::HttpBodyStream) {
    let server_name = rustls::pki_types::ServerName::from(std::net::IpAddr::from([127, 0, 0, 1]));
    let path = crate::config::ApiPath::parse("/v1", "test").expect("fixture: a path");
    let open = crate::http_client::post_plaintext_streaming(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        &server_name,
        port,
        &path,
        &[],
        b"{}",
        Duration::from_secs(5),
        read_timeout,
        std::time::Instant::now()
            .checked_add(Duration::from_secs(120))
            .expect("fixture: a deadline"),
    )
    .expect("stream open against local chunk server");
    let (reader_end, writer_end) = crate::test_support::unix_pair(Duration::from_secs(10));
    (reader_end, writer_end, open)
}

/// The bytes arrive unchanged, and with a limit of exactly their number all of them do. If the
/// second chunk would be above the limit, the stream is cut BEFORE it is handed on, and the client
/// sees ONLY the first one (`POLICY_SPEC` §12 S5).
#[test]
fn ai_stream_pump_delivers_exact_and_caps_before_bursting_chunk() {
    use std::io::Read;
    // The limit is the whole length, which is still allowed.
    let (port, srv) = spawn_chunk_server(
        vec![b"WXYZ".to_vec(), b"ABC".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 7,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(
        bytes, 7,
        "exactly at the limit EVERYTHING passes (the limit is inclusive)"
    );
    assert_eq!(reason, StreamEnd::Completed);
    let mut got = Vec::new();
    (&reader_end).read_to_end(&mut got).expect("read");
    assert_eq!(got, b"WXYZABC", "passed on raw, byte for byte");
    srv.join().expect("fixture: the source ends");

    // With a limit of 6 the second chunk would make 7: it is not handed on.
    let (port, srv) = spawn_chunk_server(
        vec![b"WXYZ".to_vec(), b"ABC".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 6,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(bytes, 4, "only chunk 1 was delivered");
    assert_eq!(reason, StreamEnd::LimitOut);
    let mut got = Vec::new();
    (&reader_end).read_to_end(&mut got).expect("read");
    assert_eq!(
        got, b"WXYZ",
        "the chunk that breaks the limit NEVER reaches the client"
    );
    srv.join().expect("fixture: the source ends");
}

/// With the kill switch on, the stream is cut at the next chunk with KILL_SWITCH_ACTIVE, and that
/// chunk does not reach the client.
#[test]
fn ai_stream_pump_kill_switch_cuts() {
    let (port, srv) = spawn_chunk_server(vec![b"WXYZ".to_vec()], Duration::from_millis(10), true);
    let state = Arc::new(test_proxy_state());
    state.kill_switch.force_active(true);
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::KillSwitch);
    assert_eq!(bytes, 0, "no byte after an active kill switch");
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// A kill switch that is switched on in its FILE while the stream runs cuts it through the pulse of
/// the pump, about once a second. After it the switch in memory is on, which only the reload has
/// done.
///
/// The chunks come every 300 ms. Those before the first pulse at 1 s may pass, three at most; the
/// one at 1.2 s NEVER reaches the client. Which of the first three is the last depends on the
/// scheduler and is not checked. The source of this rule is `POLICY_SPEC` §12 S5.
#[test]
fn ai_stream_pump_kill_switch_file_pulse_cuts() {
    let (port, srv) = spawn_chunk_server(
        vec![
            b"AAAA".to_vec(),
            b"BBBB".to_vec(),
            b"CCCC".to_vec(),
            b"DDDD".to_vec(),
            b"EEEE".to_vec(),
            b"FFFF".to_vec(),
        ],
        Duration::from_millis(300),
        true,
    );
    let mut state = test_proxy_state();
    let ksdir = crate::test_support::tempdir().expect("ks pulse tempdir");
    let json = ksdir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = ksdir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
    crate::kill_switch::save_signed_state(&json, &sig, false, 0, &sk)
        .expect("fixture: initial inactive signed state");
    state.ks_reloader =
        KillSwitchReloader::new(json.clone(), sig.clone(), sk.verifying_key(), 0, false);
    let state = Arc::new(state);

    let saver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        crate::kill_switch::save_signed_state(&json, &sig, true, 1, &sk)
            .expect("fixture: activate kill switch on disk");
    });

    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::KillSwitch);
    assert!(
        state.kill_switch.is_active(),
        "the kill switch MUST come from the reload of the FILE in the branch of the pulse"
    );
    assert!(
        bytes <= 12,
        "the chunk after the threshold of the pulse NEVER reaches the client ({bytes} bytes)"
    );
    saver.join().expect("saver joins");
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// A stream is cut when its max_runtime_ms is over (LIMIT_RUNTIME). 0 means no limit
/// (`POLICY_SPEC` §4.6); the other cells about the pump run with 0.
#[test]
fn ai_stream_pump_runtime_cuts() {
    let (port, srv) = spawn_chunk_server(
        vec![b"WXYZ".to_vec(), b"ABC".to_vec()],
        Duration::from_millis(60),
        true,
    );
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 1,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (_, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::Runtime);
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// If the client closes, the stream ends with CLIENT_CLOSED, and the connection to the provider is
/// closed too: the thread of the source ends.
#[test]
fn ai_stream_pump_client_closed_ends_stream() {
    let (port, srv) = spawn_chunk_server(
        vec![b"WXYZ".to_vec(), b"ABC".to_vec(), b"TAIL".to_vec()],
        Duration::from_millis(30),
        true,
    );
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    // Closed AT ONCE, so the first write fails.
    drop(reader_end);
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    assert_eq!(reason, StreamEnd::ClientClosed);
    assert_eq!(bytes, 0);
    srv.join().expect("fixture: the source ends");
}

/// When the daemon stops, the stream is cut at the next chunk with GATEWAY_SHUTDOWN, and that chunk
/// does not reach the client. The pump checks this first.
#[test]
fn ai_stream_pump_shutdown_cuts() {
    let (port, srv) = spawn_chunk_server(vec![b"WXYZ".to_vec()], Duration::from_millis(10), true);
    let state = Arc::new(test_proxy_state());
    state.shutdown.trigger(ShutdownReason::Signal);
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::Shutdown);
    assert_eq!(bytes, 0, "no byte after the shutdown is triggered");
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// If the SOURCE closes in the middle of a chunk, the stream ends with IO_ERROR. The bytes handed
/// on before that are counted, and nothing else reaches the client.
#[test]
fn ai_stream_pump_source_break_is_io_error() {
    use std::io::{Read, Write};
    // A source of its own: a head and half a chunk (2 of the 4 bytes that it announces), then it
    // closes. `spawn_chunk_server` can only end properly or fall silent.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = match listener.accept() {
            Ok(x) => x,
            Err(_) => return,
        };
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWX")
            .expect("fixture: the source sends");
        sock.flush().expect("fixture: the source sends");
    });
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::IoError);
    assert_eq!(bytes, 2, "the bytes delivered before the break are booked");
    let mut got = Vec::new();
    (&reader_end).read_to_end(&mut got).expect("read");
    assert_eq!(
        got, b"WX",
        "the client sees exactly the bytes before the break"
    );
    srv.join().expect("fixture: the source ends");
}

/// If the source is silent for longer than `transport.read_timeout`, the stream ends with
/// IDLE_TIMEOUT (`POLICY_SPEC` §12 S5).
#[test]
fn ai_stream_pump_idle_times_out() {
    let (port, srv) = spawn_chunk_server(vec![b"WXYZ".to_vec()], Duration::from_millis(10), false);
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_millis(200));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 0);
    drop(writer_end);
    assert_eq!(reason, StreamEnd::Idle);
    assert_eq!(
        bytes, 4,
        "the chunk that was sent arrived, after that silence"
    );
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// EVERY denial comes BEFORE the stream as an ordinary answer (`POLICY_SPEC` §12 S2): here the kill
/// switch is on, the status is `denied` and not `error`, and there is NO ACK.
#[cfg(feature = "mock-connector")]
#[test]
fn stream_flag_denied_by_kill_switch_as_frame() {
    let state = Arc::new(mock_proxy_state(MockMode::Ok, 200));
    state.kill_switch.force_active(true);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"stream":true}"#;
    let resp = crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
        .expect("deny response");
    assert_eq!(resp.status, 403, "{resp:?}");
    let v = resp.json();
    assert_eq!(
        v["status"], "denied",
        "kill-switch must deny BEFORE any stream opens: {v}"
    );

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
}

/// Each reason for the end of a stream has exactly ITS value from the fixed list in
/// `POLICY_SPEC` §12 S6, as for a tunnel (`tunnel_end_code_maps_every_cell_exactly`).
#[test]
fn stream_end_code_maps_every_cell_exactly() {
    assert_eq!(StreamEnd::Completed.code(), "COMPLETED");
    assert_eq!(StreamEnd::ClientClosed.code(), "CLIENT_CLOSED");
    assert_eq!(StreamEnd::LimitOut.code(), "LIMIT_BYTES_OUT");
    assert_eq!(StreamEnd::Runtime.code(), "LIMIT_RUNTIME");
    assert_eq!(StreamEnd::KillSwitch.code(), "KILL_SWITCH_ACTIVE");
    assert_eq!(StreamEnd::Shutdown.code(), "GATEWAY_SHUTDOWN");
    assert_eq!(StreamEnd::IoError.code(), "IO_ERROR");
    assert_eq!(StreamEnd::Idle.code(), "IDLE_TIMEOUT");
    assert_eq!(StreamEnd::PolicyChanged.code(), "POLICY_CHANGED");
}

/// A stream that was permitted under a policy that has been replaced since ends at the next chunk
/// with POLICY_CHANGED, and that chunk does not reach the client (`POLICY_SPEC` §12 S5).
///
/// The counterpart with the MATCHING generation is
/// `ai_stream_pump_delivers_exact_and_caps_before_bursting_chunk`, where the stream runs to its
/// end.
#[test]
fn ai_stream_pump_policy_change_cuts() {
    let (port, srv) = spawn_chunk_server(vec![b"WXYZ".to_vec()], Duration::from_millis(10), true);
    let state = Arc::new(test_proxy_state());
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    // The state is at generation 0, and the stream says it was permitted under 999. For the pump
    // this is the same as a real change: it only compares the numbers.
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), 999);
    drop(writer_end);
    assert_eq!(reason.code(), "POLICY_CHANGED");
    assert_eq!(bytes, 0, "no byte under a policy that was replaced");
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// The change WHILE the stream runs: the policy in force is swapped as by a successful reload
/// (`swap_active`), and the chunks after that never reach the client.
///
/// The chunks come every 300 ms, and the swap comes at about 300 ms, so at most the first two may
/// pass (8 bytes). Which one is the last depends on the scheduler and is not checked.
#[test]
fn ai_stream_pump_swap_during_stream_cuts() {
    let (port, srv) = spawn_chunk_server(
        vec![
            b"AAAA".to_vec(),
            b"BBBB".to_vec(),
            b"CCCC".to_vec(),
            b"DDDD".to_vec(),
            b"EEEE".to_vec(),
            b"FFFF".to_vec(),
        ],
        Duration::from_millis(300),
        true,
    );
    let state = Arc::new(test_proxy_state());
    let generation = state.active().generation;
    let swapper = {
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let cur = st.active();
            st.swap_active(ActivePolicy {
                checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                    cur.checked.config().clone(),
                    crate::test_support::checked_policy(cur.checked.policy()),
                ),
                generation: cur.generation + 1,
            });
        })
    };
    let (reader_end, writer_end, open) = open_pump_fixture(port, Duration::from_secs(5));
    let limits = crate::policy_schema::ExecLimits {
        max_payload_bytes: 1_048_576,
        max_runtime_ms: 0,
        max_output_bytes: 1_048_576,
    };
    let opened = crate::connector_ai::AiStreamOpen {
        open,
        limits: &limits,
    };
    let (bytes, reason) = ai_stream_pump(&writer_end, opened, &state, ack_now(), generation);
    drop(writer_end);
    swapper.join().expect("swapper joins");
    assert_eq!(reason.code(), "POLICY_CHANGED");
    assert!(
        bytes <= 8,
        "the chunks after the swap must never reach the client ({bytes} bytes)"
    );
    assert_eq!(
        state.active().generation,
        generation + 1,
        "fixture: the swap happened"
    );
    drop(reader_end);
    srv.join().expect("fixture: the source ends");
}

/// If the audit cannot be written, there is NEVER an ACK of a stream. The reload of the kill switch
/// already switches it on BEFORE the decision (fail-closed), so the answer is an ordinary denial.
/// After it the connection ends without raw bytes, no end of a stream is booked, and the daemon
/// stops (stage 4 of I-3).
#[cfg(feature = "mock-connector")]
#[test]
fn stream_ack_suppressed_when_audit_unwritable() {
    use std::io::Read;
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    std::fs::create_dir_all(&state.audit_path).expect("fixture: audit_path as directory");
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"stream":true}"#;
    let resp = crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
        .expect("response");
    assert_ne!(
        resp.status, 200,
        "THE CORE: never an ACK of a stream when the audit cannot be written: {resp:?}"
    );
    let v = resp.json();
    assert_ne!(
        v["status"], "ok",
        "THE CORE: never an ACK of a stream when the audit cannot be written: {v}"
    );
    assert_eq!(
        v["status"], "denied",
        "the reload blocks before the decision: {v}"
    );
    handle.join().expect("handler returns");

    let mut buf = [0u8; 8];
    let n = (&client).read(&mut buf).expect("post-response read");
    assert_eq!(n, 0, "no raw mode after a suppressed ACK");

    assert!(
        state.shutdown.is_triggered(),
        "stage 4 after the error of the save"
    );
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .all(|r| !(r.event_kind == "AI_REQUEST_RESULT" && r.detail.contains("status:stream"))),
        "no RESULT of a stream if no stream ever ran"
    );
}

/// The gate before the ACK itself (`POLICY_SPEC` §12 S3): the reload of the kill switch passes, the
/// request is permitted, and then the lock AND the save fail. The answer is an error without an ACK
/// and without raw bytes, and the daemon stops (stage 4 of I-3). In
/// `stream_ack_suppressed_when_audit_unwritable` it is already the reload that refuses; the same
/// for a tunnel is `tunnel_open_persist_failure_without_lock_or_save_suppresses_ack`.
///
/// ⛔ FIXTURE TRAP: the chain is on disk before, with one record. So no merge is due, the reload
/// passes, and the file is already above the limit for its size, so not a single byte can be
/// appended. The path of the lock is a directory.
#[cfg(feature = "mock-connector")]
#[test]
fn stream_ack_gate_blocks_when_persist_fails_after_gates() {
    use std::io::Read;
    let (sink, lines) = crate::report::collector();
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.output = sink;
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .append(&admin_test_event(
                EventKind::KillSwitchArmed,
                "on disk before the stream",
            ))
            .expect("fixture: a seed record");
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: the chain on disk");
    }
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"stream":true}"#;
    let resp = crate::test_support::with_file_size_limit(1, || {
        let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
        let resp =
            crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
                .expect("response");
        handle.join().expect("handler returns");
        resp
    });
    assert_eq!(resp.status, 503, "AuditFailure = 503: {resp:?}");
    let v = resp.json();
    assert_ne!(
        v["status"], "ok",
        "THE CORE: without a save to the disk the gate of the ACK must NEVER open: {v}"
    );
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");

    let mut buf = [0u8; 8];
    let n = (&client).read(&mut buf).expect("post-response read");
    assert_eq!(n, 0, "no raw mode after a refused ACK");

    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the stop reason must name the audit failure"
    );
    let critical = format!(
        "CRITICAL: audit persist without lock — shutting down: {}",
        append_over_the_limit()
    );
    let lines = lines.lock().expect("fixture: collector lock");
    assert_eq!(
        lines
            .iter()
            .take(2)
            .map(|(_, line)| line.clone())
            .collect::<Vec<_>>(),
        [lock_file_is_a_directory(), critical],
        "the persist before the ACK names the lock, then the failed save without it: {lines:?}"
    );
    let audit = state.audit.lock().unwrap();
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "MOCK_REQUEST_INTENT"),
        "the decision RAN (INTENT of the mock way; the twin fails AFTER the gates, not at the \
         reload)"
    );
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE"
                && r.reason_code == "AUDIT_PERSIST_FAILED"
                && r.detail == format!("merge_and_save without lock: {}", append_over_the_limit())),
        "the failed save without the lock is booked as such"
    );
    assert!(
        audit
            .records()
            .iter()
            .all(|r| !(r.event_kind == "AI_REQUEST_RESULT" && r.detail.contains("status:stream"))),
        "no RESULT of a stream without a stream"
    );
}

/// Runs a request for a stream to the mock provider `test-mock` (model `mock-1`), which writes to
/// `server`, and returns its result.
#[cfg(feature = "mock-connector")]
fn run_mock_stream(state: &ProxyState, server: &UnixStream) -> Handled {
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"},"stream":true}"#,
    )
    .expect("fixture: the request parses");
    let active = state.active();
    handle_ai_stream_with(
        &subject_id,
        &req,
        server,
        state,
        &active,
        &some_caller(),
        |_, _, _| panic!("fixture: a mock provider never opens the real stream"),
    )
}

/// With a mock provider: if the records of the request cannot be merged into the chain before the
/// ACK, not a single byte goes to the client. The answer is 503 `AuditFailure`, the daemon stops
/// (stage 4 of I-3), and the line names the place and the cause.
///
/// ⛔ FIXTURE TRAP: the chain is saved first and wedged only after that. Otherwise the merge of the
/// reload would fail at the wedged chain, and the kill switch would deny the request before the
/// stream.
#[cfg(feature = "mock-connector")]
#[test]
fn mock_stream_answers_audit_failure_when_its_trail_cannot_be_merged() {
    use std::io::Read;
    let (sink, lines) = crate::report::collector();
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    state.output = sink;
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    save_a_chain_then_wedge(&state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));

    let handled = run_mock_stream(&state, &server);
    let Handled::Respond(resp) = handled else {
        panic!("the stream must not open without its trail in the chain");
    };
    assert_eq!(resp.http_status(), 503);
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    drop(server);
    let mut sent = Vec::new();
    (&client).read_to_end(&mut sent).expect("the client reads");
    assert!(sent.is_empty(), "no byte reaches the client: {sent:?}");

    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the stop reason must name the audit failure"
    );
    let lines = lines.lock().expect("fixture: collector lock");
    let appends: Vec<&str> = lines
        .iter()
        .map(|(_, line)| line.as_str())
        .filter(|line| line.starts_with("CRITICAL: audit append failed"))
        .collect();
    assert_eq!(
        appends,
        [
            "CRITICAL: audit append failed (temp-audit merge (mock stream)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
}

/// If the mock provider fails and its records cannot be merged after that, the error goes out all
/// the same, and the daemon stops (stage 4 of I-3). The line names the place and the cause, and the
/// disk stays as it was.
#[cfg(feature = "mock-connector")]
#[test]
fn mock_stream_stops_the_daemon_when_a_failed_trail_cannot_be_merged() {
    let (sink, lines) = crate::report::collector();
    let mut state = mock_proxy_state(MockMode::Error, 503);
    state.output = sink;
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    save_a_chain_then_wedge(&state);
    let disk_before = persisted_records(&state.audit_path).len();
    let (_client, server) = crate::test_support::unix_pair(Duration::from_secs(10));

    let handled = run_mock_stream(&state, &server);
    let Handled::Respond(resp) = handled else {
        panic!("a failed provider answers instead of streaming");
    };
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ProviderError", "{v}");
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the stop reason must name the audit failure"
    );
    let lines = lines.lock().expect("fixture: collector lock");
    let appends: Vec<&str> = lines
        .iter()
        .map(|(_, line)| line.as_str())
        .filter(|line| line.starts_with("CRITICAL: audit append failed"))
        .collect();
    assert_eq!(
        appends,
        [
            "CRITICAL: audit append failed (temp-audit merge (mock stream)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
    assert_eq!(
        persisted_records(&state.audit_path).len(),
        disk_before,
        "nothing reaches the disk"
    );
}

/// If the client is gone before the ACK of a mock provider goes out, no stream runs. Its end is in
/// the chain all the same, with the duration 0.
#[cfg(feature = "mock-connector")]
#[test]
fn mock_stream_books_its_end_without_an_ack_when_the_client_is_gone() {
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    let policy = crate::test_support::checked_policy(&mock_test_policy_with_real_uid());
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(policy);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    drop(client);

    let handled = run_mock_stream(&state, &server);
    assert!(
        matches!(handled, Handled::TunnelDone),
        "the stream path ends without an answer"
    );
    let audit = state.audit.lock().unwrap();
    let ends: Vec<(Option<u64>, &str)> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "AI_REQUEST_RESULT" && r.detail.starts_with("status:stream"))
        .map(|r| {
            let duration = stream_duration(
                &r.detail,
                (0, "CLIENT_CLOSED"),
                &some_caller().fields(),
                "provider:test-mock;model:mock-1",
            );
            (duration, r.resource_ref.as_str())
        })
        .collect();
    assert_eq!(
        ends,
        [(Some(0), "")],
        "the end of the stream is booked without an ack"
    );
}

/// A payload that is too large is refused by THE SAME checks as without a stream
/// (`POLICY_SPEC` §12 S2): an ordinary denial and no ACK. This check comes later than the one for
/// the kill switch in `stream_flag_denied_by_kill_switch_as_frame`.
#[cfg(feature = "mock-connector")]
#[test]
fn stream_flag_denied_by_payload_cap_as_frame() {
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    let mut policy = mock_test_policy_with_real_uid();
    policy.capabilities[0].limits.max_payload_bytes = Some(8);
    active_mut(&mut state)
        .checked
        .replace_policy_for_test(crate::test_support::checked_policy(&policy));
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1","pad":"0123456789ABCDEF"},"stream":true}"#;
    let resp = crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
        .expect("response");
    assert_eq!(resp.status, 403, "{resp:?}");
    let v = resp.json();
    assert_eq!(
        v["status"], "denied",
        "the cap of the payload must take hold BEFORE the stream, as a normal answer: {v}"
    );

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
}

/// The field `stream` belongs ONLY to ai.request (`POLICY_SPEC` §12 S1): net.tunnel refuses it as
/// an unknown field (`deny_unknown_fields`).
#[test]
fn tunnel_rejects_stream_field() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(tunnel_proxy_state(port, 1_048_576, 1_048_576, 30_000));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"net.tunnel","destination":"dst_echo","stream":true}"#;
    let resp = crate::test_support::http_exchange(
        &client,
        &crate::test_support::http_post_upgrade(req, "aumono-tunnel/1"),
    )
    .expect("response");
    assert_eq!(resp.status, 400, "{resp:?}");
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "InvalidRequest", "{v}");

    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");
    drop(listener);
}
