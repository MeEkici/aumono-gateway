//! A real provider as module tests: loading its key after the decision, its own entry as the
//! destination, the real stream with the gate before the ACK and its records, and the note about a
//! changed certificate. Included via `#[path]` in `proxy_tests.rs` (`mod real_provider`).
//! ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the code of the program is under
//! `super::super::`.

use super::*;

#[test]
fn route_real_provider_without_secret_returns_error() {
    // A real provider without a stored secret: SecretLoadError.
    //
    // ⛔ Only a PERMITTED request comes to its secret, and the fixture MUST permit it:
    // `test_proxy_state()` has no capability for net.egress, so there the request would be DENIED
    // before that, and the cell would check another answer.
    let state = s4_order_state("anthropic", false, None);
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .unwrap();
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "SecretLoadError");
    // SECURITY: the fixed sentence, without anything about the secret store.
    assert_eq!(v["detail"], "failed to load provider credentials");
}

/// If loading the secret fails, that is a denial with a record. Until then the request is permitted
/// (two `POLICY_ALLOW`); without the record the chain would end with them and tell of a request
/// that never went out as if it had. The record comes AFTER the last allow, names the step and the
/// cause and closes the request; there is no `AI_REQUEST_INTENT`.
///
/// Fixture: as `real_provider_secret_state`, but the secret has ANOTHER name, so the error is "not
/// found" for certain. A missing file or a missing anchor would end in another way.
#[test]
fn route_real_provider_without_secret_books_a_deny_record_after_the_allows() {
    let tmp = crate::test_support::fresh_private_dir("gw-proxy-load-deny");
    let key = crate::secret_store::tests::test_key();

    // The store exists and has a secret, but not the one that is needed.
    let mut secrets = std::collections::BTreeMap::new();
    secrets.insert("other-api-key".to_string(), "sk-other".to_string());
    crate::secret_store::tests::write_store_file(&tmp, &secrets, &key, 1).unwrap();

    let audit_path = tmp.join("audit.json");
    let mut initial_audit = KeyedChain::new(&DAEMON_AUDIT_KEY);
    initial_audit
        .append(&AuditEvent {
            event_kind: EventKind::SecretStoreWrite,
            policy_hash: "",
            subject_id: "system",
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ss_counter:1",
            resource_ref: "other-api-key",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    initial_audit.save_to_file(&audit_path).unwrap();

    let mut state = s4_order_state("anthropic", false, None);
    state.secret_store = FileSecretStore::new(&tmp);
    state.store_key = key;
    state.audit = Mutex::new(initial_audit);
    state.audit_path = audit_path.clone();

    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .unwrap();
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["reason_code"], "SecretLoadError", "{v}");

    let persisted =
        std::fs::read_to_string(&audit_path).expect("audit file must exist after request");
    let records: Vec<serde_json::Value> = persisted
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("the saved chain is JSONL"))
        .collect();
    let allows: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| r["event_kind"] == "POLICY_ALLOW")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        allows.len(),
        2,
        "fixture: ai.request + net.egress.request one POLICY_ALLOW each: {persisted}"
    );
    let deny = records
        .iter()
        .position(|r| r["event_kind"] == "AI_REQUEST_DENY")
        .expect("the failed load has a deny record");
    assert!(
        deny > *allows.last().expect("two allows"),
        "the deny comes AFTER the last allow (order of the request): {persisted}"
    );
    assert_eq!(records[deny]["decision"], "deny", "{persisted}");
    assert_eq!(
        records[deny]["reason_code"], "SECRET_LOAD_FAILED",
        "{persisted}"
    );
    assert_eq!(
        records[deny]["detail"],
        format!(
            "{};step:secret_load;cause:secret 'anthropic-api-key' not found",
            some_caller().fields()
        ),
        "who asked, step and cause, never a value: {persisted}"
    );
    assert!(
        !records
            .iter()
            .any(|r| r["event_kind"] == "AI_REQUEST_INTENT"),
        "without a key there is no INTENT: {persisted}"
    );
    assert_eq!(
        deny,
        records.len() - 1,
        "the deny ends the request, nothing follows it: {persisted}"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// Two providers, `alpha` and `beta`, for requests to the daemon.
/// - `config_hosts`: the host to which the config of each points (port 443).
/// - `entries`: host and port of the entry in the allowlist, for each provider that has one, in
///   this order in the file. The entry is `allow_<provider>` and has a capability of its own for
///   the egress, `cap_egress_<provider>`.
/// - Both providers have a capability for ai.request, for the subject of the own UID.
/// - The store has exactly one secret (`<key_owner>-api-key`), and the saved chain has its
///   anchor.
///
/// ⛔ FIXTURE TRAP: the cells use ports below 1024. No cell binds them, and only a process with a
/// special right can (root, `CAP_NET_BIND_SERVICE`, or a lower
/// `net.ipv4.ip_unprivileged_port_start`). So the connection fails at once, and no other cell can
/// have taken the port. The request goes through the decision and the secret to the egress, so the
/// chain names its destination, its capability and the host. Without the secret it would end before
/// the INTENT, and the chain would say nothing about the destination.
///
/// Returns the state, the path of the chain and the folder, which is removed when it is dropped,
/// after a cell that fails too.
fn two_provider_state(
    config_hosts: (&str, &str),
    entries: &[(&str, &str, u16)],
    key_owner: &str,
) -> (ProxyState, std::path::PathBuf, tempfile::TempDir) {
    let dir = crate::test_support::tempdir().expect("fixture: temp dir");
    let tmp = dir.path();
    let key = crate::secret_store::tests::test_key();

    let key_name = format!("{key_owner}-api-key");
    let mut secrets = std::collections::BTreeMap::new();
    secrets.insert(key_name.clone(), "sk-fixture-key".to_string());
    crate::secret_store::tests::write_store_file(tmp, &secrets, &key, 1).unwrap();

    let audit_path = tmp.join("audit.json");
    let mut initial_audit = KeyedChain::new(&DAEMON_AUDIT_KEY);
    initial_audit
        .append(&AuditEvent {
            event_kind: EventKind::SecretStoreWrite,
            policy_hash: "",
            subject_id: "system",
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ss_counter:1",
            resource_ref: &key_name,
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: anchor seed");
    initial_audit.save_to_file(&audit_path).unwrap();
    assert_eq!(
        initial_audit.last_secret_store_counter(),
        Ok(Some(1)),
        "fixture: the chain MUST have the anchor, otherwise the load ends before the INTENT"
    );

    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let ai_limits = r#""limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }, "ttl_seconds": 0"#;
    let egress_limits = r#""limits": { "max_calls_per_minute": 60 }, "ttl_seconds": 0"#;
    let mut capability_ids = vec!["cap_ai_alpha".to_string(), "cap_ai_beta".to_string()];
    let mut capabilities = vec![
        format!(
            r#"{{ "id": "cap_ai_alpha", "action": "ai.request", "scope": {{ "providers": ["alpha"], "models": ["m"] }}, {ai_limits} }}"#
        ),
        format!(
            r#"{{ "id": "cap_ai_beta", "action": "ai.request", "scope": {{ "providers": ["beta"], "models": ["m"] }}, {ai_limits} }}"#
        ),
    ];
    let mut allowlist = Vec::new();
    for (provider, host, port) in entries {
        capability_ids.push(format!("cap_egress_{provider}"));
        capabilities.push(format!(
            r#"{{ "id": "cap_egress_{provider}", "action": "net.egress.request", "scope": {{ "destinations": ["allow_{provider}"] }}, {egress_limits} }}"#
        ));
        allowlist.push(format!(
            r#"{{ "id": "allow_{provider}", "host": "{host}", "port": {port}, "ip_pins": [] }}"#
        ));
    }
    let capability_refs = capability_ids
        .iter()
        .map(|id| format!("\"{id}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_ai", "capability_refs": [{capability_refs}] }}],
        "capabilities": [{capabilities}],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
        "network": {{
            "offline_mode": false, "allow_non_public_ips": true,
            "transport": {{ "connect_timeout_ms": 5000, "read_timeout_ms": 40000 }},
            "allowlist": [{allowlist}]
        }},
        "audit": {{}}
    }}"#,
        capabilities = capabilities.join(", "),
        allowlist = allowlist.join(", "),
    );
    let policy =
        crate::policy_schema::Policy::parse_checked(&json).expect("fixture: policy must parse");
    let descriptor = |name: &str, host: &str| crate::config::ProviderDescriptor {
        name: name.to_string(),
        host: host.to_string(),
        port: 443,
        meta: crate::config::ProviderMeta {
            api_version: String::new(),
            content_type: "application/json".to_string(),
            api_path: "/v1/messages".to_string(),
            auth_header_name: "x-api-key".to_string(),
            auth_header_prefix: String::new(),
            version_header_name: String::new(),
            model_field_name: "model".to_string(),
        },
        #[cfg(feature = "mock-connector")]
        mock: None,
    };

    let mut state = s4_order_state("alpha", false, None);
    // `s4_order_state` creates a folder of its own, which is replaced here; it is removed at once
    // instead of staying behind.
    if let Some(replaced) = state.audit_path.parent() {
        crate::test_support::remove_fixture_dir(replaced);
    }
    {
        let active = active_mut(&mut state);
        active.checked.replace_config_for_test(GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![
                descriptor("alpha", config_hosts.0),
                descriptor("beta", config_hosts.1),
            ],
        });
        active.checked.replace_policy_for_test(policy);
    }
    state.secret_store = FileSecretStore::new(tmp);
    state.store_key = key;
    state.audit = Mutex::new(initial_audit);
    state.audit_path = audit_path.clone();
    (state, audit_path, dir)
}

/// The chain shows that `provider` went through its OWN entry: the INTENT names `allow_<provider>`,
/// the egress was permitted by `cap_egress_<provider>`, and the connection went to `host`. The
/// three come from three steps: the choice of the destination, the decision and the connection. The
/// INTENT also names who asked (`who`).
fn assert_own_target(audit_path: &std::path::Path, who: &str, provider: &str, host: &str) {
    let records = persisted_records(audit_path);
    let own_entry = format!("allow_{provider}");
    let intent = the_single(&records, "AI_REQUEST_INTENT", "ai.request");
    assert_eq!(
        intent["resource_ref"],
        own_entry.as_str(),
        "the target is the own entry of the provider: {intent}"
    );
    assert_eq!(
        intent["detail"],
        format!(
            "{who};key_hash:{};provider:{provider};model:m;destination:{own_entry}",
            intent_key_hash(audit_path)
        )
    );
    let egress_allow = the_single(&records, "POLICY_ALLOW", "net.egress.request");
    let own_capability = format!("capability:cap_egress_{provider}");
    assert_eq!(
        egress_allow["detail"],
        own_capability.as_str(),
        "the allow of the egress is for the own entry: {egress_allow}"
    );
    let connect = the_single(&records, "NET_EGRESS_DENY", "net.egress.request");
    assert_eq!(
        connect["resource_ref"], host,
        "the host of the own entry is dialled: {connect}"
    );
}

/// A request to a provider goes to ITS OWN entry in the allowlist, even if its config points to the
/// host of another permitted entry. Otherwise its key would reach the destination of the other
/// provider.
#[test]
fn a_request_uses_the_entry_of_its_own_provider_when_the_config_points_at_another_host() {
    let (state, audit_path, _dir) = two_provider_state(
        ("127.0.0.2", "127.0.0.2"),
        &[("alpha", "127.0.0.1", 1), ("beta", "127.0.0.2", 2)],
        "alpha",
    );
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"alpha","model":"m","body":{"model":"m"}}"#,
    )
    .unwrap();
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["reason_code"], "EgressError",
        "not vacuous: the request MUST get as far as the egress: {v}"
    );
    assert_own_target(&audit_path, &some_caller().fields(), "alpha", "127.0.0.1");
}

/// The same for a stream: it goes to the own entry of its provider too.
#[test]
fn a_streamed_request_uses_the_entry_of_its_own_provider_when_the_config_points_at_another_host() {
    let (state, audit_path, _dir) = two_provider_state(
        ("127.0.0.2", "127.0.0.2"),
        &[("alpha", "127.0.0.1", 1), ("beta", "127.0.0.2", 2)],
        "alpha",
    );
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"alpha","model":"m","body":{"model":"m"},"stream":true}"#;
    let resp = crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
        .expect("response");
    let v = resp.json();
    assert_eq!(
        v["reason_code"], "EgressError",
        "not vacuous: the request of the stream MUST get as far as the egress: {v}"
    );
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    assert_own_target(&audit_path, &this_process(1), "alpha", "127.0.0.1");
}

/// A request whose provider hangs ends in time once the gateway stops: before the drain is over,
/// and with its records in the chain on disk, whether the answer is collected or a stream. Without
/// that the process would end in the middle of the request, and the chain would not name it.
///
/// ⛔ FIXTURE TRAP: the provider takes the connection and stays silent, and the read timeout is 40 s,
/// so nothing else ends the request. The cell takes the whole grace, 25 s; both ways run at once.
#[test]
fn a_stop_ends_a_hanging_request_before_the_drain_and_books_it() {
    let hanging = |stream: bool| {
        let (addr, server) = crate::http_client::tests::silent_server(Duration::from_secs(150));
        let (state, audit_path, _dir) = two_provider_state(
            ("127.0.0.1", "127.0.0.1"),
            &[("alpha", "127.0.0.1", addr.port())],
            "alpha",
        );
        let state = Arc::new(state);
        state.shutdown.trigger(ShutdownReason::Signal);
        let request = format!(
            r#"{{"action":"ai.request","provider":"alpha","model":"m","body":{{"model":"m"}},"stream":{stream}}}"#
        );
        let start = Instant::now();
        let response = roundtrip_raw_with_state(
            &crate::test_support::http_post(request.as_bytes()),
            Arc::clone(&state),
        );
        let took = start.elapsed();
        assert!(took < DRAIN_TIMEOUT, "stream {stream}: {took:?}");
        assert_eq!(
            response.json()["reason_code"],
            "EgressError",
            "{response:?}"
        );
        let records = persisted_records(&audit_path);
        the_single(&records, "AI_REQUEST_INTENT", "ai.request");
        let result = the_single(&records, "AI_REQUEST_RESULT", "ai.request");
        let detail = "status:transport_error;provider:alpha;model:m;error:read timeout";
        assert_eq!(result["detail"], detail, "stream {stream}");
        server.join().expect("fixture: the server ends");
    };
    std::thread::scope(|scope| {
        scope.spawn(|| hanging(false));
        scope.spawn(|| hanging(true));
    });
}

/// With two providers on the same host each uses ITS OWN entry, wherever it stands in the file. If
/// the gateway chose by the host, the first or the last entry would win, with its port and its pins
/// but the key of the other provider; so both are checked.
///
/// ⛔ FIXTURE TRAP: both entries have the same host, and the chain names no port, so the host does
/// not tell them apart here. The id in the INTENT and the capability for the egress do.
#[test]
fn two_providers_on_one_host_each_use_their_own_entry() {
    for provider in ["alpha", "beta"] {
        let (state, audit_path, _dir) = two_provider_state(
            ("127.0.0.1", "127.0.0.1"),
            &[("alpha", "127.0.0.1", 1), ("beta", "127.0.0.1", 2)],
            provider,
        );
        let subject_id = format!("uid:{}", unsafe { libc::getuid() });
        let body = format!(
            r#"{{"action":"ai.request","provider":"{provider}","model":"m","body":{{"model":"m"}}}}"#
        );
        let req = AiProxyRequest::parse(body.as_bytes()).unwrap();
        let resp = route_request(&subject_id, &req, &state, &state.active());
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
        assert_eq!(
            v["reason_code"], "EgressError",
            "not vacuous ({provider}): the request MUST get as far as the egress: {v}"
        );
        assert_own_target(&audit_path, &some_caller().fields(), provider, "127.0.0.1");
    }
}

/// A provider without an entry of its own is not available, even if another entry has the host to
/// which its config points. It is refused at the choice of the destination, before the decision
/// about the egress and before the key. The answer is the same as for an unknown provider; only the
/// chain names the step.
#[test]
fn a_provider_without_its_own_entry_is_unavailable_even_when_a_foreign_entry_matches_its_host() {
    let (state, audit_path, _dir) = two_provider_state(
        ("127.0.0.2", "127.0.0.2"),
        &[("beta", "127.0.0.2", 2)],
        "alpha",
    );
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"alpha","model":"m","body":{"model":"m"}}"#,
    )
    .unwrap();
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["reason_code"], "ProviderUnavailable",
        "without an entry of its own the provider is not available: {v}"
    );
    let records = persisted_records(&audit_path);
    let deny = the_single(&records, "PROXY_REQUEST_DENY", "ai.request");
    assert_eq!(deny["provider"], "alpha", "{deny}");
    assert_eq!(
        deny["detail"],
        format!("{};step:destination_lookup", some_caller().fields()),
        "the rejection comes at the choice of the target, not at an unknown provider: {deny}"
    );
    for kind in [
        "POLICY_ALLOW",
        "SECRET_STORE_READ",
        "AI_REQUEST_INTENT",
        "NET_EGRESS_ALLOW",
        "NET_EGRESS_DENY",
    ] {
        assert!(
            records.iter().all(|r| r["event_kind"] != kind),
            "no {kind} before a rejection at the choice of the target: {records:?}"
        );
    }
}

/// Sends a request over a pair of sockets to [`real_provider_secret_state`]; the daemon takes the
/// subject from the UID of its peer. Returns the answer, the saved chain as text, and the folder.
fn run_real_provider_secret_load(tag: &str) -> (serde_json::Value, String, std::path::PathBuf) {
    let (state, tmp) = real_provider_secret_state(tag);
    let audit_path = state.audit_path.clone();
    let v = roundtrip_with_state(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
        Arc::new(state),
    );

    let persisted =
        std::fs::read_to_string(&audit_path).expect("audit file must exist after request");
    (v, persisted, tmp)
}

/// The records of loading the secret stand in the chain in the ORDER OF THE REQUEST: after the two
/// `POLICY_ALLOW` (ai.request and net.egress.request) and before `AI_REQUEST_INTENT`. A READ
/// written directly into the shared chain would get the smaller seq with the later time and tell
/// that the secret was loaded BEFORE the decision, although it is loaded only after it.
#[test]
fn route_real_provider_secret_read_is_booked_after_decision() {
    let (v, persisted, tmp) = run_real_provider_secret_load("read-order");
    // The request MUST have come as far as the egress; otherwise there would be neither a READ nor
    // an INTENT to look at.
    assert_eq!(
        v["reason_code"], "EgressError",
        "not vacuous: the request MUST fail at the closed port after the load, was: {v}"
    );
    let records: Vec<serde_json::Value> = persisted
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("the saved chain is JSONL"))
        .collect();
    let seqs = |kind: &str| -> Vec<u64> {
        records
            .iter()
            .filter(|r| r["event_kind"] == kind)
            .map(|r| r["seq"].as_u64().expect("the record has seq"))
            .collect()
    };
    let allows = seqs("POLICY_ALLOW");
    let reads = seqs("SECRET_STORE_READ");
    let intents = seqs("AI_REQUEST_INTENT");
    assert_eq!(
        allows.len(),
        2,
        "fixture: ai.request + net.egress.request one POLICY_ALLOW each; got {allows:?}"
    );
    assert_eq!(reads.len(), 1, "fixture: exactly one READ; got {reads:?}");
    assert_eq!(
        intents.len(),
        1,
        "fixture: exactly one INTENT; got {intents:?}"
    );
    let last_allow = *allows.iter().max().expect("two ALLOWs");
    assert!(
        reads[0] > last_allow,
        "THE CORE: SECRET_STORE_READ (seq {}) MUST come AFTER the decision (last POLICY_ALLOW seq \
         {last_allow}), otherwise the chain tells 'secret before decision': {persisted}",
        reads[0]
    );
    assert!(
        reads[0] < intents[0],
        "READ (seq {}) MUST come BEFORE AI_REQUEST_INTENT (seq {}): the loader runs at step 3d, \
         the INTENT follows at step 4",
        reads[0],
        intents[0]
    );
    let uid = unsafe { libc::getuid() };
    let read = records
        .iter()
        .find(|r| r["event_kind"] == "SECRET_STORE_READ")
        .expect("the read record");
    assert_eq!(
        read["subject_id"],
        format!("uid:{uid}"),
        "the read carries the subject of the connection"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If the records of a request to a real provider cannot be merged into the chain, the answer goes
/// out all the same, and the daemon stops (stage 4 of I-3). The line names the place and the cause,
/// and the disk stays as it was.
///
/// ⛔ FIXTURE TRAP: the chain is saved first and wedged only after that. Otherwise the merge of the
/// reload would fail at the wedged chain, and the kill switch would deny the request before it
/// reaches the provider.
#[test]
fn route_real_stops_the_daemon_when_its_trail_cannot_be_merged() {
    let (mut state, tmp) = real_provider_secret_state("route-real-failed-merge");
    let (sink, lines) = crate::report::collector();
    state.output = sink;
    let disk_before = persisted_records(&state.audit_path).len();
    state.audit.lock().unwrap().set_rotation_wedged_for_test();
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .expect("fixture: the request parses");

    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "EgressError", "{v}");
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
            "CRITICAL: audit append failed (temp-audit merge (ai path)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
    assert_eq!(
        persisted_records(&state.audit_path).len(),
        disk_before,
        "nothing reaches the disk"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// The loader reads the anchor against a rollback from the SHARED chain: with the anchor in it the
/// load succeeds, and the key reaches the connector.
#[test]
fn route_real_provider_secret_load_sees_shared_anchor() {
    let (v, _, tmp) = run_real_provider_secret_load("anchor");
    let audit_path = tmp.join("audit.json");
    let records = persisted_records(&audit_path);

    // (1) The load has succeeded: there is a READ.
    the_single(&records, "SECRET_STORE_READ", "secret_store");
    // (2) The loaded key has REACHED the connector: the `key_hash` in the INTENT is that of
    //     `sk-valid-key`, bound to `DAEMON_AUDIT_KEY`. The value was computed outside the gateway,
    //     with coreutils `sha256sum` and `openssl dgst -mac HMAC`. Without this check the cell
    //     would also pass if the result of the load were thrown away or another value were hashed.
    assert_eq!(
        intent_key_hash(&audit_path),
        "ed48da072d27eb6d58072985d88b49f5bc1e41edda2edad2e4644b7ecdfbbb7c"
    );
    // (3) NO rollback: the daemon must not lock itself out.
    assert!(
        records
            .iter()
            .all(|r| r["event_kind"] != "SECRET_STORE_ROLLBACK_DETECTED"),
        "the load did NOT see the anchor and reported a rollback: {records:?}"
    );
    // (4) The request has come as far as the egress, which it can only do after the
    //     load.
    assert_eq!(
        v["reason_code"], "EgressError",
        "not vacuous: the request MUST fail at the closed port after the load, was: {v}"
    );

    crate::test_support::remove_fixture_dir(&tmp);
}

/// A second writer stores `sk-rotated-key` in the secret store of the daemon (counter 2), as the
/// CLI does: it loads the chain under the lock of the audit and releases the lock before it writes.
/// The chain in the memory of the daemon does not know the new counter after that.
///
/// Fixture trap: if the cell held the lock during the request, the save of the daemon in the same
/// process would wait for it.
fn store_rotated_key_beside_the_daemon(state: &ProxyState) {
    let mut writer = {
        let mut lock = crate::audit::AuditLock::acquire_blocking(&state.audit_path)
            .expect("fixture: the audit lock");
        lock.load(&DAEMON_AUDIT_KEY)
            .expect("fixture: the chain on disk loads")
            .into_chain()
    };
    state
        .secret_store
        .store(
            "anthropic-api-key",
            &crate::secret::SecretValue::new("sk-rotated-key".to_string()),
            &state.store_key,
            &mut writer,
            "uid:0",
        )
        .expect("fixture: the second writer stores counter 2");
}

/// The daemon checks the file of the secret store against the chain on DISK: if a second writer has
/// stored counter 2 and the file with counter 1 is put back, the load is refused, and the old key
/// does not reach the connector.
///
/// Fixture trap: the chain in the memory of the daemon does not know counter 2; it sees it only
/// because the merge before the decision brings it up to the disk.
#[test]
fn route_real_provider_secret_load_checks_the_file_against_the_chain_on_disk() {
    let (state, tmp) = real_provider_secret_state("load-rolled-back");
    let file_path = tmp.join(crate::secret_store::SECRET_STORE_FILE);
    let counter_1 = std::fs::read(&file_path).expect("fixture: the file with counter 1");
    store_rotated_key_beside_the_daemon(&state);
    std::fs::write(&file_path, &counter_1).expect("fixture: the file goes back to counter 1");
    assert_eq!(
        state
            .audit
            .lock()
            .expect("fixture: the chain lock")
            .last_secret_store_counter(),
        Ok(Some(1)),
        "fixture: the daemon chain knows counter 1 only"
    );

    let audit_path = state.audit_path.clone();
    let v = roundtrip_with_state(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
        Arc::new(state),
    );
    let records = persisted_records(&audit_path);
    assert_eq!(
        v["reason_code"], "SecretLoadError",
        "the load is refused: {v}"
    );
    the_single(&records, "SECRET_STORE_ROLLBACK_DETECTED", "secret_store");
    let refused = format!(
        "{};step:secret_load;cause:rollback detected",
        this_process(1)
    );
    assert!(
        records.iter().any(|r| r["detail"] == refused.as_str()),
        "the deny names the cause: {records:?}"
    );
    assert!(
        records
            .iter()
            .all(|r| r["event_kind"] != "AI_REQUEST_INTENT"),
        "no key reaches the connector: {records:?}"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If a second writer has stored a new key, exactly this one reaches the connector, and the valid
/// state is not refused.
///
/// The `key_hash` is that of `sk-rotated-key`, bound to `DAEMON_AUDIT_KEY` and computed outside the
/// gateway (coreutils `sha256sum` and `openssl dgst -mac HMAC`).
#[test]
fn route_real_provider_secret_load_uses_the_key_another_writer_stored() {
    let (state, tmp) = real_provider_secret_state("load-other-writer");
    store_rotated_key_beside_the_daemon(&state);

    let audit_path = state.audit_path.clone();
    let v = roundtrip_with_state(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
        Arc::new(state),
    );
    assert_eq!(
        v["reason_code"], "EgressError",
        "the request passes the load and fails at the closed port: {v}"
    );
    assert_eq!(
        intent_key_hash(&audit_path),
        "96b61ba972a3200b062d497e075ad4bf33c139cbc98d9296973e18fbaf4729c7",
        "the key of the second writer reaches the connector"
    );
    let records = persisted_records(&audit_path);
    assert!(
        records
            .iter()
            .all(|r| r["event_kind"] != "SECRET_STORE_ROLLBACK_DETECTED"),
        "the valid state is not refused: {records:?}"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// The `key_hash` depends on the key of the audit: the same key of a provider gives another value
/// under another key of the audit, each with 64 hex digits.
#[test]
fn the_intent_key_hash_differs_under_another_audit_key() {
    let key_hash_under = |tag: &str, audit_key: &[u8; 32]| {
        let (state, tmp) = real_provider_secret_state_under(tag, audit_key);
        let audit_path = state.audit_path.clone();
        let v = roundtrip_with_state(
            br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
            Arc::new(state),
        );
        assert_eq!(
            v["reason_code"], "EgressError",
            "the request passes the load and fails at the closed port: {v}"
        );
        let key_hash = intent_key_hash(&audit_path);
        crate::test_support::remove_fixture_dir(&tmp);
        key_hash
    };
    let first = key_hash_under("key-hash-audit-key-a", &DAEMON_AUDIT_KEY);
    let second = key_hash_under("key-hash-audit-key-b", &[9u8; 32]);
    for key_hash in [&first, &second] {
        assert!(
            key_hash.len() == 64 && key_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "64 hex characters: {key_hash}"
        );
    }
    assert_ne!(
        first, second,
        "the same provider key under another audit key gives another value"
    );
}

/// A stream loads the key as every other request: the READ stands after the decision and before the
/// INTENT, and the key reaches the connector. The `key_hash` in the INTENT is that of
/// `sk-valid-key`, bound to `DAEMON_AUDIT_KEY` and computed with coreutils `sha256sum` and
/// `openssl dgst -mac HMAC`.
///
/// After that the egress fails at the closed port.
#[test]
fn stream_real_provider_secret_load_reaches_the_connector_after_the_decision() {
    let (state, tmp) = real_provider_secret_state("stream-read");
    let audit_path = state.audit_path.clone();
    let state = Arc::new(state);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    let st = Arc::clone(&state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));

    let req = br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"},"stream":true}"#;
    let resp = crate::test_support::http_exchange(&client, &crate::test_support::http_post(req))
        .expect("response");
    let v = resp.json();
    assert_eq!(
        v["reason_code"], "EgressError",
        "the streamed request fails at the closed port after the load: {v}"
    );
    client
        .shutdown(std::net::Shutdown::Both)
        .expect("the client closes");
    handle.join().expect("handler returns");

    let records = persisted_records(&audit_path);
    let seqs = |kind: &str| -> Vec<u64> {
        records
            .iter()
            .filter(|r| r["event_kind"] == kind)
            .map(|r| r["seq"].as_u64().expect("the record carries a seq"))
            .collect()
    };
    let allows = seqs("POLICY_ALLOW");
    let reads = seqs("SECRET_STORE_READ");
    let intents = seqs("AI_REQUEST_INTENT");
    assert_eq!(allows.len(), 2, "one allow per decision: {records:?}");
    assert_eq!(reads.len(), 1, "exactly one read: {records:?}");
    assert_eq!(intents.len(), 1, "exactly one intent: {records:?}");
    let last_allow = *allows.iter().max().expect("two allows");
    assert!(
        reads[0] > last_allow && reads[0] < intents[0],
        "the read stands after the decision and before the intent: {records:?}"
    );
    assert_eq!(
        intent_key_hash(&audit_path),
        "ed48da072d27eb6d58072985d88b49f5bc1e41edda2edad2e4644b7ecdfbbb7c",
        "the loaded key reaches the connector"
    );
    let uid = unsafe { libc::getuid() };
    let read = the_single(&records, "SECRET_STORE_READ", "secret_store");
    assert_eq!(
        read["subject_id"],
        format!("uid:{uid}"),
        "the read carries the subject of the connection"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// Runs a request for a stream to the real provider `anthropic` (model `m`), which goes to a local
/// source at `port` and writes to `server`, and returns its result.
///
/// Fixture trap: only the TLS connection is replaced by plain text. The decision, the key, the
/// records, the gate, the ACK and the pump are those of the program.
fn run_real_stream_locally(state: &ProxyState, server: &UnixStream, port: u16) -> Handled {
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"},"stream":true}"#,
    )
    .expect("fixture: the request parses");
    let active = state.active();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    handle_ai_stream_with(
        &subject_id,
        &req,
        server,
        state,
        &active,
        &some_caller(),
        |params, ctx, audit| {
            crate::connector_ai::ai_request_stream_with_test_agent(addr, params, ctx, audit)
        },
    )
}

/// Once the real provider has opened the stream and the records so far are on disk, the ACK goes
/// out and after it the raw stream. Its end is on disk too.
#[test]
fn real_stream_sends_the_ack_and_the_stream_after_the_persist() {
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let (state, tmp) = real_provider_secret_state("real-stream-ok");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));

    let handled = run_real_stream_locally(&state, &server, port);
    assert!(
        matches!(handled, Handled::TunnelDone),
        "the stream runs raw after the ack"
    );
    drop(server);
    let resp =
        crate::test_support::http_read_response(&mut &client).expect("the ack and the stream");
    assert_eq!(resp.status, 200, "{resp:?}");
    assert_eq!(
        resp.header("Gateway-Provider-Status"),
        Some("200"),
        "{resp:?}"
    );
    assert_eq!(resp.body, b"WXYZ", "the payload reaches the client raw");
    srv.join().expect("fixture: the source ends");

    let records = persisted_records(&state.audit_path);
    let result = the_single(&records, "AI_REQUEST_RESULT", "ai.request");
    let duration = result["detail"].as_str().and_then(|detail| {
        stream_duration(
            detail,
            (4, "COMPLETED"),
            &some_caller().fields(),
            "provider:anthropic;model:m",
        )
    });
    assert!(
        duration.is_some(),
        "the end of the stream is on disk: {result}"
    );
    // The intent and the end of the stream have the same number, so they belong together.
    let intent = the_single(&records, "AI_REQUEST_INTENT", "ai.request");
    let named = |record: &serde_json::Value| {
        let detail = record["detail"].as_str().unwrap_or_default();
        detail
            .split(';')
            .find(|field| field.starts_with("conn:"))
            .map(str::to_string)
    };
    assert_eq!(named(intent), Some("conn:1".to_string()), "{intent}");
    assert_eq!(named(result), named(intent), "{result}");
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If a request through the secret store fails at the pin, with a stream or without, the
/// administration gets a note about the provider under the state of that request. Another failure
/// leaves the note as it is, and an answer of the provider removes it. A note under another hash is
/// not named.
///
/// Fixture trap: the call that is handed in replaces the connector as a whole. The checks before
/// it, the destination and the loader are those of the program.
#[test]
fn a_pin_mismatch_notes_the_service_and_an_answer_clears_it() {
    use crate::egress::EgressResponse;
    let (state, tmp) = real_provider_secret_state("certificate-note");
    let active = state.active();
    let hash = active.checked.checked_policy().hash().to_owned();
    let noted = || state.admin.certificates_changed_under(&hash);
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    let collected = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .expect("fixture: the request parses");
    let collect = |outcome: Result<EgressResponse, AiConnectorError>| {
        route_request_with(
            &subject_id,
            &collected,
            &state,
            &active,
            &some_caller(),
            |_, _, _| outcome,
        )
        .http_status()
    };

    let changed = collect(Err(AiConnectorError::CertificateChanged));
    assert_eq!((changed, noted()), (502, vec!["anthropic".to_owned()]));
    let failed = collect(Err(AiConnectorError::Egress));
    assert_eq!((failed, noted()), (502, vec!["anthropic".to_owned()]));
    let answer = EgressResponse {
        status: 401,
        body: b"{}".to_vec(),
        leaf_cert_sha256: None,
    };
    assert_eq!((collect(Ok(answer)), noted()), (200, Vec::<String>::new()));

    let streamed = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"},"stream":true}"#,
    )
    .expect("fixture: the request parses");
    let (_client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    let handled = handle_ai_stream_with(
        &subject_id,
        &streamed,
        &server,
        &state,
        &active,
        &some_caller(),
        |_, _, _| Err(AiConnectorError::CertificateChanged),
    );
    assert!(matches!(handled, Handled::Respond(_)), "no stream opens");
    assert_eq!(noted(), ["anthropic"], "the stream notes it");
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"OK".to_vec()],
        Duration::from_millis(1),
        true,
    );
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    let handled = run_real_stream_locally(&state, &server, port);
    assert!(matches!(handled, Handled::TunnelDone), "the stream runs");
    drop((client, server));
    srv.join().expect("fixture: the source ends");
    assert!(noted().is_empty(), "an opened stream clears it");

    let other = (active.generation, "a-different-hash");
    state.admin.note_pin("anthropic", other, PinSeen::Mismatch);
    assert!(
        noted().is_empty(),
        "a note under another hash stays unnamed"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// The config of [`test_config_policy`] and [`test_policy`] with `created_at`, in force under
/// `generation`.
///
/// Fixture trap: only another `created_at` gives another hash.
fn active_policy_at(created_at: &str, generation: u64) -> ActivePolicy {
    let mut policy = test_policy();
    policy.metadata.created_at = created_at.to_owned();
    ActivePolicy {
        checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
            test_config_policy().config().clone(),
            crate::test_support::checked_policy(&policy),
        ),
        generation,
    }
}

/// The outcome of a request under an earlier generation does not change a note from a later one,
/// neither a failure at the pin nor an answer of the provider. An answer under a later generation
/// removes the note. Each provider has its own.
#[test]
fn an_outcome_under_an_earlier_state_leaves_a_later_note() {
    let admin = AdminState::inert_for_test();
    let earlier = active_policy_at("2026-01-01T00:00:00Z", 0);
    let later = active_policy_at("2026-01-02T00:00:00Z", 1);
    let newest = active_policy_at("2026-01-03T00:00:00Z", 2);
    let hash = later.checked.checked_policy().hash();
    assert_ne!(
        earlier.checked.checked_policy().hash(),
        hash,
        "fixture: two states"
    );
    let note = |provider: &str, active: &ActivePolicy, outcome: Result<(), AiConnectorError>| {
        note_certificate(&admin, provider, active, &outcome);
        admin.certificates_changed_under(hash)
    };
    note(
        "anthropic",
        &later,
        Err(AiConnectorError::CertificateChanged),
    );
    note(
        "example-ai",
        &later,
        Err(AiConnectorError::CertificateChanged),
    );
    let both = vec!["anthropic".to_owned(), "example-ai".to_owned()];
    let steps = [
        note("anthropic", &earlier, Ok(())),
        note(
            "example-ai",
            &earlier,
            Err(AiConnectorError::CertificateChanged),
        ),
        note("anthropic", &newest, Ok(())),
    ];
    assert_eq!(steps, [both.clone(), both, vec!["example-ai".to_owned()]]);
}

/// If the answer of the provider was above the limit (`ResponseTooLarge`), the request has passed
/// the pin: the note of its provider is removed, and that of another one stays. Another failure
/// leaves the note as it is.
#[test]
fn an_oversized_answer_clears_only_the_note_of_its_service() {
    let admin = AdminState::inert_for_test();
    let active = active_policy_at("2026-01-02T00:00:00Z", 1);
    let hash = active.checked.checked_policy().hash();
    let note = |provider: &str, outcome: Result<(), AiConnectorError>| {
        note_certificate(&admin, provider, &active, &outcome);
        admin.certificates_changed_under(hash)
    };
    note("anthropic", Err(AiConnectorError::CertificateChanged));
    note("example-ai", Err(AiConnectorError::CertificateChanged));
    let steps = [
        note("anthropic", Err(AiConnectorError::Egress)),
        note(
            "anthropic",
            Err(AiConnectorError::ResponseTooLarge { limit: 1 }),
        ),
    ];
    assert_eq!(
        steps,
        [
            vec!["anthropic".to_owned(), "example-ai".to_owned()],
            vec!["example-ai".to_owned()],
        ]
    );
}

/// The end of a stream names the duration from the ACK on (`POLICY_SPEC` §12 S6). The last piece
/// comes only after the client has read the head and waited for `WAIT_MS`, so the booked duration
/// lies between `WAIT_MS` and the time the cell takes.
///
/// Fixture trap: the moment of the ACK is taken right before the head is written (`proxy.rs::ack`).
/// Only reading the head first puts it before the waiting for certain.
#[test]
fn real_stream_books_its_duration_from_the_ack() {
    use std::io::Read;
    const WAIT_MS: u64 = 20;
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (port, srv) = crate::test_support::spawn_chunk_server_with(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        move |piece| {
            if piece == 1 {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "if the cell ends before the release, the rest goes to a closed client"
                )]
                let _ = gate.recv();
            }
        },
        true,
    );
    let (state, tmp) = real_provider_secret_state("real-stream-duration");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));

    let begin = std::time::Instant::now();
    let (handled, mut received) = std::thread::scope(|s| {
        let handler = s.spawn(|| run_real_stream_locally(&state, &server, port));
        let (head, early) = crate::test_support::http_read_head(&mut &client).expect("the ack");
        assert_eq!(head.status, 200, "{head:?}");
        std::thread::sleep(Duration::from_millis(WAIT_MS));
        release
            .send(())
            .expect("fixture: the source waits for the release");
        // Fixture trap: the sender belongs to this scope. If the cell ends before it sends,
        // dropping it lets the source go on; otherwise the handler would wait until the deadline of
        // its read.
        drop(release);
        (
            handler.join().expect("the handler ends without a panic"),
            early,
        )
    });
    let elapsed = begin.elapsed();
    assert!(
        matches!(handled, Handled::TunnelDone),
        "the stream runs raw after the ack"
    );
    drop(server);
    (&client)
        .read_to_end(&mut received)
        .expect("the client reads the stream");
    assert_eq!(received, b"WXYZ", "the payload reaches the client raw");
    srv.join().expect("fixture: the source ends");

    let records = persisted_records(&state.audit_path);
    let result = the_single(&records, "AI_REQUEST_RESULT", "ai.request");
    let detail = result["detail"]
        .as_str()
        .expect("the result carries a detail");
    let duration_ms = stream_duration(
        detail,
        (4, "COMPLETED"),
        &some_caller().fields(),
        "provider:anthropic;model:m",
    )
    .unwrap_or_else(|| panic!("the end of the stream names its duration: {detail}"));
    assert!(
        duration_ms >= WAIT_MS && u128::from(duration_ms) <= elapsed.as_millis(),
        "the duration counts from the ack: {duration_ms} ms, waited {WAIT_MS} ms, the cell ran {elapsed:?}"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If the save before the ACK fails after the real stream was opened, the lock as well as the save
/// without it, not a single byte goes to the client: 503 `AuditFailure`, and the daemon stops
/// (stage 4 of I-3). The records of the opening are in memory.
///
/// ⛔ FIXTURE TRAP: the chain is on disk before, with one record. So no merge is due, the reload
/// passes, and the file is already above the limit for its size, so not a single byte can be
/// appended. The path of the lock is a directory.
#[test]
fn real_stream_ack_gate_blocks_when_persist_fails_after_opening() {
    use std::io::Read;
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let (mut state, tmp) = real_provider_secret_state("real-stream-gate");
    let (sink, lines) = crate::report::collector();
    state.output = sink;
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));

    let handled = crate::test_support::with_file_size_limit(1, || {
        run_real_stream_locally(&state, &server, port)
    });
    let Handled::Respond(resp) = handled else {
        panic!("the gate must answer instead of opening the stream");
    };
    assert_eq!(resp.http_status(), 503);
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    drop(server);
    let mut sent = Vec::new();
    (&client).read_to_end(&mut sent).expect("the client reads");
    assert!(sent.is_empty(), "no byte reaches the client: {sent:?}");
    srv.join().expect("fixture: the source ends");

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
    for kind in ["AI_REQUEST_INTENT", "NET_EGRESS_ALLOW"] {
        assert!(
            audit.records().iter().any(|r| r.event_kind == kind),
            "the trail of the opening stays in memory: {kind}"
        );
    }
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
        "no stream result without a stream"
    );
    drop(audit);
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If the records of a real stream cannot be merged after it was opened, not a single byte goes to
/// the client: 503 `AuditFailure`, and the daemon stops (stage 4 of I-3). The line names the place
/// and the cause, and the disk stays as it was.
///
/// ⛔ FIXTURE TRAP: the chain is saved first and wedged only after that, as in
/// `route_real_stops_the_daemon_when_its_trail_cannot_be_merged`.
#[test]
fn real_stream_answers_audit_failure_when_its_trail_cannot_be_merged() {
    use std::io::Read;
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let (mut state, tmp) = real_provider_secret_state("real-stream-merge");
    let (sink, lines) = crate::report::collector();
    state.output = sink;
    let disk_before = persisted_records(&state.audit_path).len();
    state.audit.lock().unwrap().set_rotation_wedged_for_test();
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));

    let handled = run_real_stream_locally(&state, &server, port);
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
    srv.join().expect("fixture: the source ends");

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
            "CRITICAL: audit append failed (temp-audit merge (ai stream)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
    assert_eq!(
        persisted_records(&state.audit_path).len(),
        disk_before,
        "nothing reaches the disk"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If opening the real stream fails and its records cannot be merged after that, the error goes out
/// all the same, and the daemon stops (stage 4 of I-3). The line names the place and the cause, and
/// the disk stays as it was.
///
/// ⛔ FIXTURE TRAP: the chain is saved first and wedged only after that, as in
/// `route_real_stops_the_daemon_when_its_trail_cannot_be_merged`.
#[test]
fn real_stream_stops_the_daemon_when_a_failed_trail_cannot_be_merged() {
    let port = crate::test_support::reserved_loopback_port().get();
    let (mut state, tmp) = real_provider_secret_state("real-stream-failed-merge");
    let (sink, lines) = crate::report::collector();
    state.output = sink;
    let disk_before = persisted_records(&state.audit_path).len();
    state.audit.lock().unwrap().set_rotation_wedged_for_test();
    let (_client, server) = crate::test_support::unix_pair(Duration::from_secs(30));

    let handled = run_real_stream_locally(&state, &server, port);
    let Handled::Respond(resp) = handled else {
        panic!("a failed open answers instead of streaming");
    };
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("JSON");
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "EgressError", "{v}");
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
            "CRITICAL: audit append failed (temp-audit merge (ai stream)) — shutting down: \
             I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ],
        "the line names the place and the cause: {lines:?}"
    );
    assert_eq!(
        persisted_records(&state.audit_path).len(),
        disk_before,
        "nothing reaches the disk"
    );
    crate::test_support::remove_fixture_dir(&tmp);
}

/// If the client is gone before the ACK goes out, no stream runs. Its end is on disk all the same,
/// with the duration 0.
#[test]
fn real_stream_books_its_end_without_an_ack_when_the_client_is_gone() {
    let (port, srv) = crate::test_support::spawn_chunk_server(
        vec![b"WX".to_vec(), b"YZ".to_vec()],
        Duration::from_millis(10),
        true,
    );
    let (state, tmp) = real_provider_secret_state("real-stream-noack");
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    drop(client);

    let handled = run_real_stream_locally(&state, &server, port);
    assert!(
        matches!(handled, Handled::TunnelDone),
        "the stream path ends without an answer"
    );
    srv.join().expect("fixture: the source ends");

    let records = persisted_records(&state.audit_path);
    let result = the_single(&records, "AI_REQUEST_RESULT", "ai.request");
    let duration = stream_duration(
        result["detail"].as_str().unwrap_or_default(),
        (0, "CLIENT_CLOSED"),
        &some_caller().fields(),
        "provider:anthropic;model:m",
    );
    assert_eq!(duration, Some(0), "{result}");
    assert_eq!(result["resource_ref"], "allow_anthropic", "{result}");
    crate::test_support::remove_fixture_dir(&tmp);
}

#[test]
fn route_real_provider_with_invalid_stored_secret_f2_persists_audit() {
    // I-25, layer 2: a stored secret with characters that are not allowed, here a CRLF, whether an
    // older store had it or someone has tampered with the file. When the daemon loads it
    // (`proxy_ai_routes.rs::route_request`):
    //   (1) the client gets SecretLoadError;
    //   (2) the record SECRET_STORE_LOAD_REJECTED is on disk (`merge_temp_audit` and
    //       `persist_audit` in `proxy_booking.rs`);
    //   (3) neither the answer nor the audit has the value (I-8).
    let tmp = crate::test_support::fresh_private_dir("gw-proxy-f2-invalid");

    let key = crate::secret_store::tests::test_key();
    // A value with CRLF, a second header and a word to look for.
    let invalid_value = "Bearer sk-LEAKABLE\r\nX-Inject: badness";

    // Stored under the name that the store makes ("{provider_name}-api-key") for the provider
    // "anthropic".
    let mut secrets = std::collections::BTreeMap::new();
    secrets.insert("anthropic-api-key".to_string(), invalid_value.to_string());
    crate::secret_store::tests::write_store_file(&tmp, &secrets, &key, 1).unwrap();

    // The chain with the anchor counter 1, saved to disk.
    let audit_path = tmp.join("audit.json");
    let mut initial_audit = KeyedChain::new(&DAEMON_AUDIT_KEY);
    initial_audit
        .append(&AuditEvent {
            event_kind: EventKind::SecretStoreWrite,
            policy_hash: "",
            subject_id: "system",
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ss_counter:1",
            resource_ref: "anthropic-api-key",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    initial_audit.save_to_file(&audit_path).unwrap();

    // ⛔ Only a PERMITTED request comes to its secret, so the fixture MUST permit it. The store and
    // the anchor are those from above.
    let mut state = s4_order_state("anthropic", false, None);
    state.secret_store = FileSecretStore::new(&tmp);
    state.store_key = key;
    state.audit = Mutex::new(initial_audit);
    state.audit_path = audit_path.clone();

    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#,
    )
    .unwrap();
    let resp = route_request(&subject_id, &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();

    // (1) The answer.
    assert_eq!(v["status"], "error");
    assert_eq!(v["reason_code"], "SecretLoadError");

    // (2) The record on disk names the secret.
    let records = persisted_records(&audit_path);
    let rejected = the_single(&records, "SECRET_STORE_LOAD_REJECTED", "secret_store");
    assert_eq!(rejected["resource_ref"], "anthropic-api-key", "{rejected}");

    // (3) Neither the answer nor the audit has the value (I-8).
    assert_eq!(v["detail"], "failed to load provider credentials");
    let persisted =
        std::fs::read_to_string(&audit_path).expect("audit file must exist after request");
    assert!(
        !persisted.contains("LEAKABLE"),
        "audit on disk leaks value: {persisted}"
    );
    assert!(
        !persisted.contains("X-Inject"),
        "audit on disk leaks injection: {persisted}"
    );

    // Clean up.
    crate::test_support::remove_fixture_dir(&tmp);
}
