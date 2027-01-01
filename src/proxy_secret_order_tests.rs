//! The decision before the secret, as module tests: with the kill switch on and after a denial
//! nothing touches the secret store, an error of the audit while loading is stage 4 of I-3, and
//! `gateway add` stores the secret under the name under which the daemon loads it. Included via
//! `#[path]` in `proxy_tests.rs` (`mod secret_order`). ⛔ PATH TRAP: `super::` is `proxy::tests`
//! here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

// -- The decision of the policy comes BEFORE any access to the secret --

/// The events of the secret store that came AFTER the anchor of the fixture.
fn s4_secret_events_beyond_seed(state: &ProxyState) -> Vec<String> {
    let audit = state.audit.lock().unwrap();
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("SECRET_STORE_"))
        .skip(1) // the anchor of the fixture itself
        .map(|r| r.event_kind.clone())
        .collect()
}

/// With the kill switch ON nothing may touch the secret store: `INVARIANTS` I-5 says "deny all", so
/// there is nothing to load. If the key were loaded BEFORE `decide()`
/// (`proxy_ai_routes.rs::route_request`), the store would leave a trace in spite of the kill
/// switch, AND the client would learn the WRONG reason (SecretLoadError instead of KillSwitch).
#[test]
fn s4_kill_switch_active_must_not_touch_secret_store() {
    let state = Arc::new(s4_order_state("anthropic", true, None));
    state.kill_switch.force_active(true);

    let resp = roundtrip_with_state(S4_AI_REQUEST, Arc::clone(&state));

    let extra = s4_secret_events_beyond_seed(&state);
    assert!(
        extra.is_empty(),
        "S4: with the kill switch active no secret-store access may happen — \
         the decision must precede the secret path, got: {extra:?}"
    );
    assert_eq!(
        resp["status"], "denied",
        "kill switch must deny, got: {resp}"
    );
    assert_eq!(
        resp["reason_code"], "KillSwitch",
        "the client must learn the real reason (kill switch), not a secret-load \
         failure caused by the wrong order, got: {resp}"
    );
}

/// `decide()` denies a request without a matching capability (denied by default, I-1 and I-2), and
/// no secret may be loaded before that either. The fixture sets the scope of the capability to
/// ANOTHER provider, so the request matches none.
#[test]
fn s4_denied_request_must_not_touch_secret_store() {
    let state = Arc::new(s4_order_state("some-other-provider", true, None));

    let resp = roundtrip_with_state(S4_AI_REQUEST, Arc::clone(&state));

    let extra = s4_secret_events_beyond_seed(&state);
    assert!(
        extra.is_empty(),
        "S4: a policy-denied request may never reach the secret store, got: {extra:?}"
    );
    assert_eq!(
        resp["status"], "denied",
        "missing capability must deny, got: {resp}"
    );
    assert_eq!(
        resp["reason_code"], "PolicyDeny",
        "the client must learn the policy denial, not a secret-load failure, got: {resp}"
    );
}

/// If loading the key fails at an error of the AUDIT, that is stage 4 (I-3 and I-41: an audit that
/// does not work stops the daemon) and NO ordinary error of the secret. The loader hands it on as
/// `Audit`, and the client gets `AuditFailure`, not `SecretLoadError`.
///
/// The merge of the buffer succeeds. Only the error in reading the anchor causes the stop, and its
/// record names the reading.
///
/// ⛔ FIXTURE TRAP: the events of the load go into the buffer of the request, so a wedged SHARED
/// chain does not meet the load but only the merge after it (cells `persist_audit_*` and
/// `merge_temp_audit_*`), when the answer is fixed already. The only error of the audit INSIDE the
/// load is reading the anchor from the chain: a `SECRET_STORE_WRITE` with an `ss_counter` that
/// cannot be read makes `last_secret_store_counter` fail
/// (`audit_anchor.rs::ss_counter_from_record`, fail-closed by `SECRET_STORE_SPEC` §6.2 point 4).
/// ⚠ NOT through a pivot with an unreadable detail: that would also hit the anchor of the kill
/// switch, `decide` would deny BEFORE the load (answer `KillSwitch`), and the cell would check the
/// wrong way.
#[test]
fn s4_secret_load_audit_failure_is_stage4_not_secret_error() {
    let (state, lines) = s4_state_with_unreadable_anchor();

    let resp = roundtrip_with_state(S4_AI_REQUEST, Arc::clone(&state));

    assert_eq!(
        resp["reason_code"], "AuditFailure",
        "S4: an audit failure inside the secret load is a stage-4 case — the \
         client must not see it as an ordinary credential problem, got: {resp}"
    );
    assert!(
        state.shutdown.is_triggered(),
        "S4: a non-writable audit must stop the daemon (I-3 stage 4)"
    );
    assert_eq!(
        state.shutdown.reason(),
        Some(ShutdownReason::AuditFailure),
        "the stop reason must name the audit failure"
    );
    assert_anchor_read_stop(&state, &lines, "ai path");
}

/// The same request, as a stream.
const S4_AI_STREAM_REQUEST: &[u8] =
    br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"},"stream":true}"#;

/// The state of these cells with an anchor in the chain that cannot be read (see
/// `s4_secret_load_audit_failure_is_stage4_not_secret_error`), and a collector of the lines.
fn s4_state_with_unreadable_anchor() -> (Arc<ProxyState>, Arc<Mutex<Vec<String>>>) {
    let lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&lines);
    let mut state = s4_order_state("anthropic", true, None);
    state.output =
        crate::report::Sink::Collect(Arc::new(move |_: crate::report::Stream, text: &str| {
            seen.lock().unwrap().push(text.to_owned())
        }));
    {
        let mut shared = state.audit.lock().unwrap();
        shared
            .append(&AuditEvent {
                event_kind: EventKind::SecretStoreWrite,
                policy_hash: "",
                subject_id: "system",
                action: "secret_store",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "ss_counter:notanumber",
                resource_ref: "anthropic-api-key",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: malformed anchor record appended");
        // The fixture checks itself: reading the anchor MUST fail at this record, or the cell
        // checks another error.
        assert!(
            shared.last_secret_store_counter().is_err(),
            "fixture: the malformed anchor record must make the anchor read fail"
        );
    }
    (Arc::new(state), lines)
}

/// The stop after an anchor that cannot be read names the reading at the place `place`, in record
/// and line.
fn assert_anchor_read_stop(state: &ProxyState, lines: &Mutex<Vec<String>>, place: &str) {
    let audit = state.audit.lock().unwrap();
    let stop = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
        .expect("the stop books its record");
    assert_eq!(stop.reason_code, "AUDIT_READ_FAILED", "{}", stop.detail);
    let cause = "I/O error: secret-store audit record has unparseable ss_counter: \
                 \"ss_counter:notanumber\": invalid digit found in string";
    assert_eq!(
        stop.detail,
        format!("secret anchor read ({place}): {cause}")
    );
    let line = format!(
        "CRITICAL: audit read failed (secret anchor read ({place})) — shutting down: {cause}"
    );
    let lines = lines.lock().unwrap();
    assert!(lines.contains(&line), "{lines:?}");
}

/// As the cell before, as a stream.
#[test]
fn s4_stream_secret_load_audit_failure_is_stage4_not_secret_error() {
    let (state, lines) = s4_state_with_unreadable_anchor();

    let resp = roundtrip_with_state(S4_AI_STREAM_REQUEST, Arc::clone(&state));

    assert_eq!(resp["reason_code"], "AuditFailure", "got: {resp}");
    assert!(
        state.shutdown.is_triggered(),
        "the read failure stops the daemon"
    );
    assert_anchor_read_stop(&state, &lines, "ai stream");
}

/// The name under which `gateway add` stores the secret of a provider is the one under which the
/// daemon loads it.
///
/// ⛔ The cell makes NO name of a secret itself: the real `gateway add` writes (a process at a
/// terminal), and the real `route_request` reads. A cell that set the name on both sides would only
/// check itself.
///
/// ⛔ FIXTURE TRAPS:
/// - `cmd_add` asks for a terminal, so it runs at a pseudo terminal and not at a pipe.
/// - The policy that `add` writes points to `api.anthropic.com`. The destination MUST be turned to
///   a closed local port, or the cell would really go outside.
/// - The config is turned with it, so the state stays consistent (an own entry with the same host
///   and port) and is built by `ConsistentConfigPolicy::certify`, as at the start and the reload.
///   `provider.name` stays as it is, so the id of the entry and the name of the secret do not
///   change.
#[test]
fn b8_add_stores_the_secret_the_daemon_loads() {
    let dir = crate::test_support::tempdir().expect("tempdir");
    let home = dir.path();
    let pass_bytes = crate::secret_store::tests::TEST_PASS;
    let pass_str = std::str::from_utf8(pass_bytes).expect("TEST_PASS is ASCII");

    // 1. The real `init`, which works at a pipe.
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(home, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "precondition: init must succeed: {stderr}");

    // 2. The real `add anthropic`, which SUCCEEDS, at a pseudo terminal. The inputs come in the
    //    order of the phases of `cmd_add`: D1 (from offline to online), D2 (permitting the host),
    //    B1 (the passphrase), B2 (the API key).
    let add_input = format!("y\ny\n{pass_str}\nsk-b8-red-key\n");
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli_pty(home, &["add", "anthropic"], &add_input);
    assert_eq!(
        code, 0,
        "precondition: `add anthropic` must go through on a fresh home (the template gives the \
         descriptor); stderr: {stderr}"
    );

    // 3. A ProxyState from the REAL files that `add` has just written.
    let mut config = crate::config::load(&home.join("config.toml")).expect("load the config");
    let policy_json = std::fs::read_to_string(home.join("policy.json")).expect("read policy.json");
    let mut policy = crate::policy_schema::Policy::parse(&policy_json).expect("parse the policy");

    // Nothing goes outside: a closed local port (`test_support.rs::reserved_loopback_port`).
    let closed_port = crate::test_support::reserved_loopback_port().get();
    for p in &mut config.providers {
        p.host = "127.0.0.1".to_string();
        p.port = closed_port;
    }
    for e in &mut policy.network.allowlist {
        e.host = "127.0.0.1".to_string();
        e.port = closed_port;
    }
    policy.network.allow_non_public_ips = true;

    let root = crate::cli::test_helpers::derive_test_root(home, pass_bytes);
    let hmac_key = root.audit_hmac().expect("fixture: the HMAC key");
    let audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&home.join("audit.json"), &hmac_key)
            .expect("load the audit");
    let checked = crate::cli_util::ConsistentConfigPolicy::certify(
        crate::config::CheckedConfig::check(config).expect("fixture: a valid config"),
        crate::test_support::checked_policy(&policy),
    )
    .expect("fixture: the turned state passes the rule of the consistency");
    let state = ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked,
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(home),
        store_key: root.store_key().expect("fixture: the store key"),
        audit: Mutex::new(audit),
        audit_path: home.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    };

    // 4. The way of the daemon, which makes the name of the secret itself.
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .expect("parse the request");
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");

    // The daemon MUST find the secret that `add` has stored.
    assert_ne!(
        v["reason_code"], "SecretLoadError",
        "`add` stores the secret under another name than the one the daemon looks for; answer: {v}"
    );
    // The loaded key MUST reach the connector. The AUDIT shows that, not the end of the egress,
    // which depends on a port of others: the `key_hash` in the intent is that of the key
    // `sk-b8-red-key` stored by `add`, under the key of the chain of this home. It has 64 hex
    // characters and is never the plain SHA-256 (that value is from `sha256sum` of coreutils).
    // The real `init` makes the key of the audit, so no expected value can be computed before; the
    // formula is checked in `audit_cap_tests.rs::key_hash_known_answer_external_oracle`.
    let key_hash = intent_key_hash(&home.join("audit.json"));
    let expected = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .key_hash(&crate::secret::SecretValue::new(
            "sk-b8-red-key".to_string(),
        ));
    assert_eq!(
        key_hash,
        expected.as_str(),
        "the key that `add` stored reaches the connector"
    );
    assert!(
        key_hash.len() == 64 && key_hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "64 hex characters: {key_hash}"
    );
    assert_ne!(
        key_hash, "152f44560791b7d6f078ca6ea1eb7a02bfe83fe53251ac9423585d5e6843cd9b",
        "the record never carries the plain SHA-256 of the key"
    );
}
