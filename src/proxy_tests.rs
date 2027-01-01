//! The module tests of `proxy`, included via `#[path]` in `proxy.rs` (`mod tests`; `super::` is
//! `proxy`): the fixtures and helpers that several child modules use, and the child modules. What a
//! child module of `proxy` opens only for cells comes through `use super::<mod>::*`.

use super::*;
use super::{
    accept::*, admin_routes::*, ai_routes::*, reload::*, session::*, signal::*, tunnel::*,
};
use crate::audit::{AuditLock, AuditStore};
#[cfg(feature = "mock-connector")]
use crate::config::MockMode;
use crate::config::{find_provider, GatewayConfig};
use crate::kill_switch::KillSwitch;
use crate::test_support::{spawn_chunk_server, spawn_echo_server, tcp_connect};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Instant;

/// A minimal `ProxyState`; its secret store points at the work directory, which holds no secret.
/// For cells that reach `route_request`: the provider lookup knows only `anthropic`, and a
/// request ends at the network decision at the latest — the policy knows only the subject
/// `u_admin` and grants no `net.egress.request` capability.
///
/// **Property R-1 (Uniqueness):** each call has its own `audit_path`, also across parallel
/// threads: the work directory is new and empty (`test_support.rs::fresh_private_dir`). Cell:
/// `test_proxy_state_returns_unique_audit_path_under_parallel_invocation`.
fn test_proxy_state() -> ProxyState {
    let tmp = crate::test_support::fresh_private_dir("gw-proxy-test");
    ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: test_config_policy(),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    }
}

/// Who asks, for a cell that calls a handler without a connection: the first connection, from the own
/// account, with a process that the kernel does not name.
fn some_caller() -> Caller {
    Caller::at_the_socket(1, own_uid(), None)
}

/// What a request of [`some_caller`] with the token `token` shows at the gate of the session.
fn showing(token: &SessionToken) -> Bearer<'_> {
    Bearer {
        token: Some(token),
        who: &some_caller,
    }
}

/// The fields of the connection `number` of a daemon to which this process itself connects: both ends
/// of [`crate::test_support::unix_pair`] belong to it.
fn this_process(number: u64) -> String {
    Caller::at_the_socket(number, own_uid(), Some(std::process::id())).fields()
}

/// The duration in the detail `detail` of the end of a stream; `None` unless everything else in it
/// is exactly as expected: the bytes, the reason, then who asked (`who`), and the names that the
/// client chose at the very end.
fn stream_duration(
    detail: &str,
    (bytes, reason): (usize, &str),
    who: &str,
    names: &str,
) -> Option<u64> {
    let head = format!("status:stream;http_status:200;bytes_out:{bytes};duration_ms:");
    let (ms, rest) = detail.strip_prefix(&head)?.split_once(';')?;
    (rest == format!("reason:{reason};{who};{names}")).then_some(())?;
    ms.parse().ok()
}

/// [`super::ai_routes::route_request`], asked by [`some_caller`].
fn route_request(
    subject_id: &str,
    req: &AiProxyRequest,
    state: &ProxyState,
    active: &ActivePolicy,
) -> ProxyResponse {
    super::ai_routes::route_request(subject_id, req, state, active, &some_caller())
}

/// The memory for the bodies of large requests, more than any cell needs.
fn room() -> BodyRoom {
    BodyRoom::new(1 << 40)
}

/// The key of the chain of the daemon in the states of the cells: the daemon has it since its
/// start, and the chain is only built with it (`audit_chain.rs::KeyedChain`).
///
/// Fixture trap: whoever loads the disk or writes to it as the CLI takes THIS key; a chain with
/// records signed and not signed does not verify.
const DAEMON_AUDIT_KEY: [u8; 32] = [6u8; 32];

/// The [`ActivePolicy`] of a `ProxyState` just built, which NOBODY SHARES yet, to change it.
///
/// ⛔ Only between `…_proxy_state()` and `Arc::new(state)`: once the state is shared, nobody has it
/// alone any more, and that is just what the type promises. The `expect` then fails instead of
/// silently making a second copy.
fn active_mut(state: &mut ProxyState) -> &mut ActivePolicy {
    state
        .active
        .get_mut_for_test()
        .expect("fixture: ActivePolicy is shared already: a change belongs BEFORE Arc::new(state)")
}

/// `state` with the change `change` at its policy, which loads again. ⛔ As with [`active_mut`], only
/// before the state is shared.
fn with_policy(mut state: ProxyState, change: impl FnOnce(&mut serde_json::Value)) -> ProxyState {
    let checked = &mut active_mut(&mut state).checked;
    let mut policy = serde_json::to_value(checked.policy()).expect("fixture: JSON");
    change(&mut policy);
    let policy = crate::policy_schema::Policy::parse_checked(&policy.to_string())
        .expect("fixture: the changed policy loads");
    checked.replace_policy_for_test(policy);
    state
}

// -- Fixtures of net.tunnel --

/// A ProxyState with a capability for net.tunnel to 127.0.0.1:{port}. allow_non_public_ips is true,
/// since 127.0.0.1 is not public. The three limits are arguments, so that cells can reach the
/// limits of bytes and runtime for certain.
fn tunnel_proxy_state(port: u16, max_in: u64, max_out: u64, max_runtime_ms: u64) -> ProxyState {
    tunnel_proxy_state_at("127.0.0.1", true, port, max_in, max_out, max_runtime_ms)
}

/// As [`tunnel_proxy_state`], with the host of the destination and `allow_non_public_ips` as
/// arguments; the policy loads.
fn tunnel_proxy_state_at(
    host: &str,
    allow_non_public_ips: bool,
    port: u16,
    max_in: u64,
    max_out: u64,
    max_runtime_ms: u64,
) -> ProxyState {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_t", "capability_refs": ["cap_tunnel"] }}],
        "capabilities": [{{
            "id": "cap_tunnel", "action": "net.tunnel",
            "scope": {{ "destinations": ["dst_echo"] }},
            "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": {max_in}, "max_runtime_ms": {max_runtime_ms}, "max_output_bytes": {max_out} }},
            "ttl_seconds": 0
        }}],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_t"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": {allow_non_public_ips}, "allowlist": [
            {{ "id": "dst_echo", "host": "{host}", "port": {port}, "ip_pins": [], "cert_fingerprints": [] }}
        ] }},
        "audit": {{}}
    }}"#
    );
    tunnel_state_with_policy(&json, "gw-tunnel")
}

/// A ProxyState with the policy `json` and a config without providers; its work directory is new
/// and empty at every call (`test_support::fresh_private_dir`).
///
/// Fixture trap: the policy goes through the REAL loading. One read only by serde would not be
/// known to be valid.
fn tunnel_state_with_policy(json: &str, prefix: &str) -> ProxyState {
    let tmp = crate::test_support::fresh_private_dir(prefix);
    let policy = crate::policy_schema::Policy::parse_checked(json)
        .expect("fixture: the tunnel test policy loads");
    ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![],
                },
                policy,
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    }
}

/// A ProxyState whose subject (with the real UID) exists and is enabled but has NO capability for
/// net.tunnel, only one for ai.request. So a cell checks "the subject is known, but the tunnel is
/// not permitted" (NO_MATCHING_CAPABILITY) and not "the subject is unknown".
fn tunnel_state_without_tunnel_cap() -> ProxyState {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_ai", "capability_refs": ["cap_ai"] }}],
        "capabilities": [{{
            "id": "cap_ai", "action": "ai.request",
            "scope": {{ "providers": ["p"], "models": ["m"] }},
            "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
            "ttl_seconds": 0
        }}],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allow_non_public_ips": false, "allowlist": [] }},
        "audit": {{}}
    }}"#
    );
    tunnel_state_with_policy(&json, "gw-tunnel-nocap")
}

/// As `tunnel_open`, with its fixture trap, but it expects a refusal: an ordinary answer with a
/// JSON body and no 101, so no raw bytes follow.
fn tunnel_open_expect_denied(client: &UnixStream) -> serde_json::Value {
    let req = br#"{"action":"net.tunnel","destination":"dst_echo"}"#;
    let resp = crate::test_support::http_exchange(
        client,
        &crate::test_support::http_post_upgrade(req, "aumono-tunnel/1"),
    )
    .expect("tunnel deny response");
    assert_ne!(
        resp.status, 101,
        "a denied tunnel must not switch protocols"
    );
    resp.json()
}

/// The moment of an ACK, now, for cells that run a pump without a head.
fn ack_now() -> ack::AckInstant {
    ack::AckInstant::for_test(Instant::now())
}

#[test]
fn test_proxy_state_returns_unique_audit_path_under_parallel_invocation() {
    // Property R-1 (Uniqueness): 16 parallel threads each build a state. With a directory
    // shared per process all 16 paths would be the same. Each directory outlives its thread.
    use std::collections::HashSet;
    use std::sync::Mutex;
    let paths: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                let state = test_proxy_state();
                paths.lock().unwrap().push(state.audit_path.clone());
            });
        }
    });
    let collected = paths.into_inner().unwrap();
    let unique: HashSet<&std::path::PathBuf> = collected.iter().collect();
    assert_eq!(
        collected.len(),
        unique.len(),
        "Property R-1 (Uniqueness): audit_path must be unique per test_proxy_state() invocation. \
         got {} paths, {} unique. paths: {:?}",
        collected.len(),
        unique.len(),
        collected
    );
    for path in &collected {
        assert!(
            path.parent().is_some_and(std::path::Path::is_dir),
            "the directory outlives the thread that created it: {}",
            path.display()
        );
    }
}

/// Marks the child process of the cell below; its value says how the cell ends there.
const WORK_DIRS_CHILD_ENV: &str = "GATEWAY_TEST_WORK_DIRS_CHILD";

/// No work directory of a fixture outlives the process of its cell, whether the cell passes or
/// fails: the cell runs itself in a child with a temp directory of its own, which is empty
/// afterwards.
/// Fixture trap: `--exact` without a match ends with exit 0, and a child that creates nothing
/// leaves nothing — so the child counts its directories before it reaches either ending.
#[test]
fn no_work_directory_outlives_the_process_of_its_cell() {
    if let Some(ending) = std::env::var_os(WORK_DIRS_CHILD_ENV) {
        let state = test_proxy_state();
        std::fs::write(&state.audit_path, b"content").expect("fixture: a file in the directory");
        let made = crate::test_support::entry_names(&std::env::temp_dir());
        assert_eq!(
            made.len(),
            2,
            "fixture: one directory of the state, one of the inert kill switch: {made:?}"
        );
        assert_eq!(ending, "passes", "fixture: the child fails on demand");
        return;
    }
    let exe = std::env::current_exe().expect("fixture: the test binary");
    for (ending, code, expected) in [
        ("passes", 0, "test result: ok. 1 passed"),
        ("fails", 101, "fixture: the child fails on demand"),
    ] {
        let tmp = crate::test_support::tempdir().expect("fixture: a temp directory of its own");
        let child = std::process::Command::new(&exe)
            .args([
                "--exact",
                "proxy::tests::no_work_directory_outlives_the_process_of_its_cell",
                "--nocapture",
            ])
            .env(WORK_DIRS_CHILD_ENV, ending)
            .env("TMPDIR", tmp.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("fixture: the test binary starts");
        let out = crate::test_support::output_of(child, "the child of the cell");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.code() == Some(code) && text.contains(expected),
            "fixture: the child {ending}, exit {:?}: {text}",
            out.status.code()
        );
        let left = crate::test_support::entry_names(tmp.path());
        assert!(left.is_empty(), "the child {ending} and leaves {left:?}");
    }
}

/// Sends `POST /action/execute` with a JSON body, calls `handle_connection`, reads the answer and
/// returns its JSON body.
fn roundtrip(request_json: &[u8]) -> serde_json::Value {
    roundtrip_with_state(request_json, Arc::new(test_proxy_state()))
}

fn roundtrip_with_state(request_json: &[u8], state: Arc<ProxyState>) -> serde_json::Value {
    roundtrip_raw_with_state(&crate::test_support::http_post(request_json), state).json()
}

/// Sends ANY raw bytes, for cells about the head and the length, calls `handle_connection` and
/// reads the whole answer.
fn roundtrip_raw(request_bytes: &[u8]) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(request_bytes, Arc::new(test_proxy_state()))
}

fn roundtrip_raw_with_state(
    request_bytes: &[u8],
    state: Arc<ProxyState>,
) -> crate::test_support::HttpTestResponse {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client).write_all(request_bytes).unwrap();
    // Close the write side: the handler sees the end of the request, even if the cell sends fewer
    // bytes than announced on purpose.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    handle_connection(server, state, &room());
    crate::test_support::http_read_response(&mut &client).expect("HTTP response")
}

/// `POST /action/execute` with any `Content-Length` and any body, so that a cell can tell the
/// reader a length that fits the body or not.
fn http_post_with_length(content_length: &str, body: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    req.extend_from_slice(body);
    req
}

// -- The routes of the administration --
//
// The requests are literal HTTP (`test_support::http_request`), and httparse reads the answers,
// never the code of the program.

/// A record for cells that query the chain; only `event_kind` and `detail` vary.
fn admin_test_event(event_kind: EventKind, detail: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind,
        policy_hash: "test_hash",
        subject_id: "uid:9999",
        action: "",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// `GET /status` through the handler; it must succeed, and its body is returned.
fn status_body(state: &Arc<ProxyState>) -> serde_json::Value {
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_request("GET", "/status", &[], b""),
        Arc::clone(state),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.json()["body"].clone()
}

// -- The routes that read --
//
// The values are checked EXACTLY and not as part of a text: the cells of the same commands at the
// built program check only labels, so two values swapped would only be noticed here.

/// A `GET` request without a body to the handler.
fn admin_get(state: &Arc<ProxyState>, path: &str) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(
        &crate::test_support::http_request("GET", path, &[], b""),
        Arc::clone(state),
    )
}

/// The body of a success (`200`, field `body`) of a route that reads.
fn admin_ok_body(resp: &crate::test_support::HttpTestResponse, what: &str) -> serde_json::Value {
    assert_eq!(
        resp.status,
        200,
        "{what}: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.json()["body"].clone()
}

/// The JSON of a policy. The fixture checks itself: it must parse, or every cell on it would check
/// a state it does not mean.
fn s1_policy_bytes(policy: &crate::policy_schema::Policy) -> String {
    let json = serde_json::to_string_pretty(policy).expect("fixture: policy serializes");
    crate::policy_schema::Policy::parse(&json).expect("fixture: policy passes the boundary");
    json
}

/// [`test_policy`] with ANOTHER id at its entry, which is on the destination of `anthropic` from
/// [`test_config`]: the provider is in the config, but none of the three ids that `add` makes for
/// it is in the policy.
///
/// ⛔ FIXTURE TRAP: `test_policy` has the own entry `allow_anthropic`, which the cells about
/// requests need. On it the list and the preview would be `incomplete` and `partial` instead of
/// `config_only` and `absent`.
fn s1_policy_without_the_add_ids() -> crate::policy_schema::Policy {
    let config = test_config();
    let target = &config.providers[0];
    let mut policy = test_policy();
    for entry in &mut policy.network.allowlist {
        entry.id = "dst_anthropic_443".into();
        entry.host = target.host.clone();
    }
    assert!(
        policy
            .network
            .allowlist
            .iter()
            .any(|e| e.host == target.host && e.port == target.port)
            && policy
                .network
                .allowlist
                .iter()
                .all(|e| e.id != "allow_anthropic")
            && policy
                .capabilities
                .iter()
                .all(|c| c.id != "cap_ai_anthropic" && c.id != "cap_egress_anthropic"),
        "fixture: a foreign entry at the target of anthropic, none of the three names of add"
    );
    policy
}

/// The policy of the S1 cells: [`s1_policy_without_the_add_ids`] with `allow_non_public_ips: true`,
/// so that it differs from `offline_mode: false` and swapping the two is noticed.
fn s1_policy() -> crate::policy_schema::Policy {
    let mut policy = s1_policy_without_the_add_ids();
    policy.network.allow_non_public_ips = true;
    assert!(
        !policy.network.offline_mode,
        "fixture: the two switches must differ"
    );
    policy
}

/// The `policy.json` of the S1 cells ([`s1_policy`]).
fn s1_policy_json() -> String {
    s1_policy_bytes(&s1_policy())
}

/// The limits of `cap_ai_anthropic` in [`s1_add_form_policy`].
fn s1_ai_limits() -> crate::policy_schema::Limits {
    crate::policy_schema::Limits {
        max_calls_per_minute: 10,
        max_payload_bytes: Some(1_048_576),
        max_runtime_ms: Some(30_000),
        max_output_bytes: Some(10_485_760),
    }
}

/// The limits of `cap_egress_anthropic` in [`s1_add_form_policy`].
fn s1_egress_limits() -> crate::policy_schema::Limits {
    crate::policy_schema::Limits {
        max_calls_per_minute: 20,
        max_payload_bytes: None,
        max_runtime_ms: None,
        max_output_bytes: None,
    }
}

/// The limits that `gateway init` sets at `cap_bind` (`cli_init.rs::default_policy`): only that of
/// the calls.
fn s1_bind_limits() -> crate::policy_schema::Limits {
    crate::policy_schema::Limits {
        max_calls_per_minute: 60,
        max_payload_bytes: None,
        max_runtime_ms: None,
        max_output_bytes: None,
    }
}

/// A policy in the form that `gateway add anthropic` makes (`cli_add.rs::mutate_for_add`):
/// transport, `allow_anthropic` at 443, `cap_ai_anthropic` and `cap_egress_anthropic`, and the role
/// that names them. List and preview call it `ready`.
///
/// One thing differs: the limit of calls of `cap_egress_anthropic` ([`s1_egress_limits`]) is
/// another one than that of `cap_ai_anthropic` ([`s1_ai_limits`]), so that swapping the two is
/// noticed.
fn s1_add_form_policy() -> crate::policy_schema::Policy {
    let mut policy = test_policy();
    policy.network.transport = Some(crate::policy_schema::Transport {
        connect_timeout_ms: 5000,
        read_timeout_ms: 30000,
    });
    policy.network.allowlist = vec![crate::policy_schema::AllowlistEntry {
        id: "allow_anthropic".into(),
        host: "api.anthropic.com".into(),
        port: 443,
        ip_pins: vec![],
        cert_fingerprints: vec![],
    }];
    policy.capabilities = vec![
        crate::policy_schema::Capability {
            id: "cap_ai_anthropic".into(),
            action: "ai.request".into(),
            scope: serde_json::json!({"providers": ["anthropic"], "models": ["*"]}),
            limits: s1_ai_limits(),
            ttl_seconds: 0,
        },
        crate::policy_schema::Capability {
            id: "cap_egress_anthropic".into(),
            action: "net.egress.request".into(),
            scope: serde_json::json!({"destinations": ["allow_anthropic"]}),
            limits: s1_egress_limits(),
            ttl_seconds: 0,
        },
    ];
    policy.roles[0].capability_refs =
        vec!["cap_ai_anthropic".into(), "cap_egress_anthropic".into()];
    policy
}

/// A candidate with ESC in the name of a field as a JSON escape (a backslash and `u001b`). It is
/// put together here so that no tool turns the escape into a raw control byte: a RAW 0x1b in a JSON
/// string is an error of the syntax that does NOT repeat the name of the field; only the escape
/// brings the byte into the name that the error repeats.
fn s1_esc_candidate() -> String {
    let candidate = format!("{{\"\\u{}Z\": 1}}", "001b");
    assert!(
        !candidate.contains('\u{1b}') && candidate.len() == 14,
        "fixture: the escape must be there as six ASCII characters: {candidate:?}"
    );
    candidate
}

/// A `ProxyState` with `policy.json` and `config.toml` ([`test_config`]) next to the file of the
/// audit, where the daemon reads them.
fn admin_files_state(policy_json: &str) -> Arc<ProxyState> {
    admin_files_state_with(&test_config(), policy_json)
}

/// As [`admin_files_state`], with a config of its own, for previews in which the provider in the
/// config differs from the template or is missing.
fn admin_files_state_with(config: &GatewayConfig, policy_json: &str) -> Arc<ProxyState> {
    let state = test_proxy_state();
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent");
    std::fs::write(dir.join(crate::cli_util::POLICY_FILE), policy_json)
        .expect("fixture: policy.json");
    let toml = crate::config::to_toml(config);
    std::fs::write(dir.join(crate::cli_util::CONFIG_FILE), toml).expect("fixture: config.toml");
    Arc::new(state)
}

/// The kinds of entries with which a policy file grows up to the limit for reading it.
#[derive(Clone, Copy, Debug)]
enum Filling {
    Subjects,
    Roles,
    Capabilities,
    Bindings,
    Allowlist,
}

impl Filling {
    const ALL: [Self; 5] = [
        Self::Subjects,
        Self::Roles,
        Self::Capabilities,
        Self::Bindings,
        Self::Allowlist,
    ];

    /// [`test_policy`], filled with entries of this kind up to the limit for reading it, and its
    /// compact form. The ids begin with `prefix`; the hosts of the allowlist are `h<n>.invalid`.
    fn policy(self, prefix: &str) -> (crate::policy_schema::Policy, String) {
        crate::test_support::policy_at_the_read_limit(test_policy(), |policy, n| {
            let id = format!("{prefix}{n}");
            match self {
                Self::Subjects => policy.subjects.push(crate::policy_schema::Subject {
                    id,
                    is_enabled: true,
                }),
                Self::Roles => policy.roles.push(crate::policy_schema::Role {
                    id,
                    capability_refs: vec!["cap_ai".into()],
                }),
                Self::Capabilities => {
                    let mut capability = policy.capabilities[0].clone();
                    capability.id = id;
                    policy.capabilities.push(capability);
                }
                Self::Bindings => {
                    policy.subjects.push(crate::policy_schema::Subject {
                        id: id.clone(),
                        is_enabled: true,
                    });
                    policy.bindings.push(crate::policy_schema::Binding {
                        subject_id: id,
                        role_ids: vec!["r_admin".into()],
                        binding_enabled: true,
                    });
                }
                Self::Allowlist => {
                    policy
                        .network
                        .allowlist
                        .push(crate::policy_schema::AllowlistEntry {
                            id,
                            host: format!("h{n}.invalid"),
                            port: 1,
                            ip_pins: Vec::new(),
                            cert_fingerprints: Vec::new(),
                        });
                }
            }
        })
    }
}

/// As [`admin_get`], but the handler runs in a thread of its own while the cell reads: an answer
/// larger than the buffer of the socket arrives as a whole, as for a real reader.
///
/// Fixture trap: [`admin_get`] reads only after the handler. There such an answer waits until the
/// deadline and arrives cut off.
fn admin_get_reading_meanwhile(
    state: &Arc<ProxyState>,
    path: &str,
) -> crate::test_support::HttpTestResponse {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    (&client)
        .write_all(&crate::test_support::http_request("GET", path, &[], b""))
        .expect("fixture: the request is written");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("fixture: the request ends");
    let state = Arc::clone(state);
    let handler = std::thread::spawn(move || handle_connection(server, state, &room()));
    let response = crate::test_support::http_read_response(&mut &client).expect("HTTP response");
    handler.join().expect("fixture: the handler ends");
    response
}

/// Writes `toml` as `config.toml` next to the chain of `state`.
fn write_config_text(state: &ProxyState, toml: &str) {
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent");
    std::fs::write(dir.join(crate::cli_util::CONFIG_FILE), toml).expect("fixture: config.toml");
}

// -- Confirming, rotating and checking in the daemon --
//
// All three routes are behind the gate for the session.

/// A `POST` with headers AND a body to the handler.
fn s2_post(
    state: &Arc<ProxyState>,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(
        &crate::test_support::http_request("POST", path, headers, body),
        Arc::clone(state),
    )
}

/// `policy.json` next to the file of the audit, where the daemon reads it.
fn s2_policy_path(state: &ProxyState) -> std::path::PathBuf {
    state
        .audit_path
        .with_file_name(crate::cli_util::POLICY_FILE)
}

/// Writes `config.toml` next to the file of the audit, where the reload reads it. It exists only
/// with the feature, as the cells of the reload that use it (they run on the mock).
#[cfg(feature = "mock-connector")]
fn seed_config_toml(state: &ProxyState, config: &GatewayConfig) {
    let toml = crate::config::to_toml(config);
    std::fs::write(
        state
            .audit_path
            .with_file_name(crate::cli_util::CONFIG_FILE),
        toml,
    )
    .expect("fixture: config.toml");
}

/// The folder of the archives of the daemon: `<state_dir>/audit-archive`. ⛔ The name is a LITERAL
/// here and not `cli_util::AUDIT_ARCHIVE_DIR`: otherwise a new name of the folder would change the
/// cells silently with it, and nothing would hold the place any more.
fn s2_archive_dir(state: &ProxyState) -> std::path::PathBuf {
    state.admin.state_dir.join("audit-archive")
}

/// The archives in the folder (their paths, sorted).
fn s2_archives(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut entries: Vec<std::path::PathBuf> = match std::fs::read_dir(dir) {
        Ok(iter) => iter.map(|e| e.expect("dir entry").path()).collect(),
        Err(_) => Vec::new(),
    };
    entries.sort();
    entries
}

/// Saves three records in the chain of the daemon; returns its key
/// (`DAEMON_AUDIT_KEY`).
fn s2_seed_signed_chain(state: &Arc<ProxyState>) -> [u8; 32] {
    let mut audit = state.audit.lock().unwrap();
    for detail in ["one", "two", "three"] {
        audit
            .append(&admin_test_event(EventKind::KillSwitchArmed, detail))
            .expect("test: append");
    }
    audit.save_to_file(&state.audit_path).expect("test: save");
    DAEMON_AUDIT_KEY
}

// -- The kill switch in the daemon --

/// The signing key of the fixtures of the kill switch, from the same seed as in `inert_fixture`.
fn admin_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

/// A `ProxyState` as in the daemon: ONE directory for the file of the audit, the state files and
/// the intent. A signed INACTIVE state with seq 0 lies there, and the reloader points to exactly
/// these files, with the key that fits and the anchor 0.
fn admin_proxy_state() -> ProxyState {
    let mut state = test_proxy_state();
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let sk = admin_signing_key();
    let json_path = dir.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    crate::kill_switch::save_signed_state(&json_path, &sig_path, false, 0, &sk)
        .expect("fixture: signed state");
    state.ks_reloader = KillSwitchReloader::new(json_path, sig_path, sk.verifying_key(), 0, false);
    state.admin = AdminState::new(
        dir,
        sk,
        crate::key_root::RootFile::unopenable_for_test(),
        crate::cli_util::Bound::of(state.active().checked.config()),
    );
    state
}

/// A `POST` request without a body to the handler.
fn admin_post(
    state: &Arc<ProxyState>,
    path: &str,
    headers: &[(&str, &str)],
) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(
        &crate::test_support::http_request("POST", path, headers, b""),
        Arc::clone(state),
    )
}

/// `(event_kind, reason_code)` of all records of the chain in memory.
fn record_codes(state: &Arc<ProxyState>) -> Vec<(String, String)> {
    state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .map(|r| (r.event_kind.clone(), r.reason_code.clone()))
        .collect()
}

/// Sets a lease in the state; returns the value of its bearer header.
fn set_lease(state: &Arc<ProxyState>, token: [u8; 32]) -> String {
    let hex = SessionToken::from_bytes(token).to_hex().to_string();
    state.admin.session.lock().unwrap().lease = Some(SessionLease {
        token: SessionToken::from_bytes(token),
    });
    format!("Bearer {hex}")
}

/// The own UID, which is that of the peer at a pair of sockets and that of the daemon.
fn own_uid() -> u32 {
    // SAFETY: getuid() has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

// -- Session and lease --

/// The passphrase of the fixtures of a session. Their root file and signing key are made ONCE per
/// process (`OnceLock`), so a cell only pays for opening it in the handler.
const UNLOCK_PASSPHRASE: &str = "test-passphrase-ok";

/// The bytes of the root file of these fixtures, sealed under `UNLOCK_PASSPHRASE`, and the signing
/// key from its master key.
fn unlock_root() -> &'static (Vec<u8>, ed25519_dalek::SigningKey) {
    static ROOT: std::sync::OnceLock<(Vec<u8>, ed25519_dalek::SigningKey)> =
        std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let pass = crate::passphrase::approve(
            crate::secret_store::stabilize_passphrase(UNLOCK_PASSPHRASE.as_bytes())
                .expect("fixture: the passphrase passes every rule"),
        )
        .expect("fixture: the passphrase passes the check of a new passphrase");
        let recovery = crate::key_root::RecoveryKey::parse(
            crate::cli::test_helpers::TEST_RECOVERY_KEY.as_bytes(),
        )
        .expect("fixture: the test recovery key passes its check");
        let (file, root) = crate::key_root::RootFile::create(
            &pass,
            &recovery,
            crate::secret_store::RandomSource::os(),
        )
        .expect("fixture: a new key root");
        let ks_signing = root.ks_signing().expect("fixture: kdf");
        (
            file.to_bytes(),
            ed25519_dalek::SigningKey::from_bytes(&ks_signing),
        )
    })
}

fn unlock_signing_key() -> &'static ed25519_dalek::SigningKey {
    &unlock_root().1
}

/// As [`admin_proxy_state`], but the signing key comes from the root file of [`unlock_root`]: the
/// unlocking opens it and compares with that key.
fn unlock_proxy_state() -> ProxyState {
    let mut state = test_proxy_state();
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let sk = unlock_signing_key().clone();
    let json_path = dir.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    crate::kill_switch::save_signed_state(&json_path, &sig_path, false, 0, &sk)
        .expect("fixture: signed state");
    state.ks_reloader = KillSwitchReloader::new(json_path, sig_path, sk.verifying_key(), 0, false);
    state.admin = AdminState::new(
        dir,
        sk,
        crate::key_root::RootFile::parse(&unlock_root().0)
            .expect("fixture: the key root file parses"),
        crate::cli_util::Bound::of(state.active().checked.config()),
    );
    state
}

fn unlock_request(passphrase: &str) -> Vec<u8> {
    let body = format!(r#"{{"passphrase":"{passphrase}"}}"#);
    crate::test_support::http_upgrade_request(
        "/admin/session/unlock",
        "aumono-session/1",
        body.as_bytes(),
    )
}

/// Opens a session: the handler runs in a thread of its own, since it stays in the lease. Returns
/// the stream of the client, the head of the answer and that thread.
fn open_session(
    state: &Arc<ProxyState>,
    passphrase: &str,
) -> (
    UnixStream,
    crate::test_support::HttpTestResponse,
    std::thread::JoinHandle<()>,
) {
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    let st = Arc::clone(state);
    let handle = std::thread::spawn(move || handle_connection(server, st, &room()));
    (&client).write_all(&unlock_request(passphrase)).unwrap();
    let (head, _rest) = crate::test_support::http_read_head(&mut &client).expect("response head");
    (client, head, handle)
}

/// Waits at most `limit` for the end of the thread of the handler
/// (`test_support::finished_within`).
fn join_within(handle: std::thread::JoinHandle<()>, limit: Duration) {
    crate::test_support::finished_within(handle, limit, "the handler thread");
}

// -- Config and policy of the fixtures --

fn test_config() -> GatewayConfig {
    GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    }
}

fn test_policy() -> crate::policy_schema::Policy {
    let json = r#"{
        "policy_version": "1",
        "metadata": { "created_at": "2026-01-01T00:00:00Z" },
        "subjects": [{ "id": "u_admin", "is_enabled": true }],
        "roles": [{ "id": "r_admin", "capability_refs": ["cap_ai"] }],
        "capabilities": [{
            "id": "cap_ai", "action": "ai.request",
            "scope": { "providers": ["anthropic"], "models": ["*"] },
            "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 },
            "ttl_seconds": 0
        }],
        "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_admin"], "binding_enabled": true }],
        "network": {
            "offline_mode": false,
            "allowlist": [{ "id": "allow_anthropic", "host": "api.anthropic.invalid", "port": 443, "ip_pins": [] }]
        },
        "audit": {}
    }"#;
    // The fixture stands for a policy in force, so it must load; otherwise a cell would check the
    // wrong branch.
    let policy = crate::policy_schema::Policy::parse(json)
        .expect("fixture: test policy passes the boundary");
    for entry in &policy.network.allowlist {
        crate::test_support::assert_reserved_host(&entry.host);
    }
    policy
}

/// [`test_config`] with the destination of the entry from [`test_policy`], and that policy: both
/// pass the rule of consistency, as in the program.
fn test_config_policy() -> crate::cli_util::ConsistentConfigPolicy {
    let policy = test_policy();
    let mut config = test_config();
    config.providers[0].host = policy.network.allowlist[0].host.clone();
    crate::cli_util::ConsistentConfigPolicy::certify(
        CheckedConfig::check(config).expect("fixture: the config passes the check"),
        crate::test_support::checked_policy(&policy),
    )
    .expect("fixture: config and policy pass the consistency rule")
}

// -- The state with a mock provider --

#[cfg(feature = "mock-connector")]
fn mock_provider_descriptor(mode: MockMode, status_code: u16) -> ProviderDescriptor {
    ProviderDescriptor {
        name: "test-mock".to_string(),
        host: "mock.local".to_string(),
        port: 443,
        meta: crate::config::ProviderMeta {
            api_version: String::new(),
            content_type: "application/json".to_string(),
            api_path: "/v1/mock".to_string(),
            auth_header_name: "x-api-key".to_string(),
            auth_header_prefix: String::new(),
            version_header_name: String::new(),
            model_field_name: "model".to_string(),
        },
        mock: Some(crate::config::MockConfig {
            mode,
            status_code,
            latency_ms: if mode == MockMode::Timeout { 1 } else { 0 },
        }),
    }
}

#[cfg(feature = "mock-connector")]
fn mock_test_policy() -> crate::policy_schema::Policy {
    let json = r#"{
        "policy_version": "1",
        "metadata": { "created_at": "2026-01-01T00:00:00Z" },
        "subjects": [{ "id": "u_admin", "is_enabled": true }],
        "roles": [{ "id": "r_ai", "capability_refs": ["cap_ai"] }],
        "capabilities": [{
            "id": "cap_ai", "action": "ai.request",
            "scope": { "providers": ["test-mock"], "models": ["mock-1"] },
            "limits": { "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 },
            "ttl_seconds": 0
        }],
        "bindings": [{ "subject_id": "u_admin", "role_ids": ["r_ai"], "binding_enabled": true }],
        "network": { "offline_mode": false, "allowlist": [] },
        "audit": {}
    }"#;
    // The fixture checks itself: it stands for a policy in force, so it must load.
    crate::policy_schema::Policy::parse(json).expect("fixture: mock policy passes the boundary")
}

/// The policy of the mock with an entry of the allowlist without a pin: its activation books an
/// event behind the anchor that is not exempt from the cap. The entry belongs to no provider of the
/// config; the rule of consistency only demands the own entry of every provider.
#[cfg(feature = "mock-connector")]
fn mock_test_policy_with_an_unpinned_entry() -> crate::policy_schema::Policy {
    let mut value =
        serde_json::to_value(mock_test_policy()).expect("fixture: the mock policy serializes");
    value["network"]["transport"] = serde_json::json!({
        "connect_timeout_ms": 5000,
        "read_timeout_ms": 30000
    });
    value["network"]["allowlist"] = serde_json::json!([{
        "id": "allow_unpinned",
        "host": "api.example.com",
        "port": 443,
        "ip_pins": []
    }]);
    let policy = crate::policy_schema::Policy::parse(&value.to_string())
        .expect("fixture: the policy passes the boundary");
    assert!(
        !policy.unpinned_entries().is_empty(),
        "fixture: the entry carries no pin"
    );
    policy
}

#[cfg(feature = "mock-connector")]
fn mock_proxy_state(mode: MockMode, status_code: u16) -> ProxyState {
    let tmp = crate::test_support::fresh_private_dir(&format!("gw-mock-{}", mode.name()));
    ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![mock_provider_descriptor(mode, status_code)],
                },
                crate::test_support::checked_policy(&mock_test_policy()),
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        // These fixtures stand for a start with `--allow-mock`.
        allow_mock: true,
    }
}

/// Saves one record as the chain on disk and then wedges the chain in memory.
///
/// ⛔ FIXTURE TRAP: first the disk, then the wedging. Otherwise the merge before the decision would
/// take the lock, its save would fail at the wedged chain, and the kill switch would deny before
/// the provider.
#[cfg(feature = "mock-connector")]
fn save_a_chain_then_wedge(state: &ProxyState) {
    let mut audit = state.audit.lock().unwrap();
    audit
        .append(&admin_test_event(
            EventKind::KillSwitchArmed,
            "on disk before the request",
        ))
        .expect("fixture: a seed record");
    audit
        .save_to_file(&state.audit_path)
        .expect("fixture: the chain on disk");
    audit.set_rotation_wedged_for_test();
}

// -- Helpers for the reload of the kill switch, the chain and a real provider --

/// A chain that authorizes the current state of the file of the reloader.
/// ⚠ Fixture trap: it says yes to everything, ON PURPOSE. The cells with it check the file and its
/// signature, NOT the binding to the chain from `INVARIANTS.md` I-5 `ADV-2-B2`; the cells of
/// `proxy_ks_reload_tests.rs` check that, with values that differ. A cell that wants to show
/// something about the chain shows nothing with this helper.
fn chain_mirrors(reloader: &KillSwitchReloader) -> ChainKsState {
    let Ok(raw) = std::fs::read_to_string(reloader.json_path_for_test()) else {
        return ChainKsState::Absent;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return ChainKsState::Absent;
    };
    match (
        v.get("seq").and_then(|x| x.as_u64()),
        v.get("active").and_then(|x| x.as_bool()),
    ) {
        (Some(seq), Some(active)) => ChainKsState::Known(seq, active),
        _ => ChainKsState::Absent,
    }
}

/// An event of the kill switch in the FORM OF THE PROGRAM: `ks_seq={n}` in the detail, which
/// `audit::ks_seq_from_record` reads for these kinds. One without `ks_seq` would be corrupted and
/// fail closed, and the cell would pass for the wrong reason.
fn s6_ks_event(kind: EventKind, detail: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind: kind,
        policy_hash: "mock_hash",
        subject_id: "u_admin",
        action: "",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// Makes a chain and a signed file of the kill switch and points `state` to them: the memory knows
/// the chain up to `store_events`, the file has `disk_extra` besides, and the kill switch in memory
/// and the reloader stand at the anchor.
fn ks_files_on(
    mut state: ProxyState,
    store_events: &[(EventKind, u64)],
    disk_extra: &[(EventKind, u64)],
    file_active: bool,
    file_seq: u64,
    anchor_seq: u64,
    anchor_active: bool,
) -> (ProxyState, tempfile::TempDir) {
    let dir = crate::test_support::tempdir().expect("s6 fixture: tempdir");
    let sk = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let json = dir.path().join(crate::cli_util::KILL_SWITCH_FILE);
    let sig = dir.path().join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let audit_path = dir.path().join("audit.json");

    let mut store = KeyedChain::new(&DAEMON_AUDIT_KEY);
    for &(kind, seq) in store_events {
        let detail = format!("ks_seq={seq}");
        store
            .append(&s6_ks_event(kind, &detail))
            .expect("s6 fixture: store append");
    }
    store
        .save_to_file(&audit_path)
        .expect("s6 fixture: store save");

    if !disk_extra.is_empty() {
        let mut cli = AuditStore::load_from_file(&audit_path, Some(&DAEMON_AUDIT_KEY))
            .expect("s6 fixture: cli load");
        for &(kind, seq) in disk_extra {
            let detail = format!("ks_seq={seq}");
            cli.append(&s6_ks_event(kind, &detail))
                .expect("s6 fixture: cli append");
        }
        cli.save_to_file(&audit_path).expect("s6 fixture: cli save");
    }

    kill_switch::save_signed_state(&json, &sig, file_active, file_seq, &sk)
        .expect("s6 fixture: signed state");

    state.audit_path = audit_path;
    state.audit = Mutex::new(store);
    state.kill_switch.force_active(anchor_active);
    state.ks_reloader =
        KillSwitchReloader::new(json, sig, sk.verifying_key(), anchor_seq, anchor_active);
    (state, dir)
}

/// The records of the saved chain, in their order.
fn persisted_records(audit_path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(audit_path)
        .expect("audit file must exist after request")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("the saved chain is JSONL"))
        .collect()
}

/// The one record of a kind and action. There must be exactly one, or it would be open to which
/// decision it belongs.
fn the_single<'a>(
    records: &'a [serde_json::Value],
    event_kind: &str,
    action: &str,
) -> &'a serde_json::Value {
    let found: Vec<&serde_json::Value> = records
        .iter()
        .filter(|r| r["event_kind"] == event_kind && r["action"] == action)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "exactly one {event_kind} for {action}: {records:?}"
    );
    found[0]
}

/// The value of the field `key_hash` in the one `AI_REQUEST_INTENT` of the chain.
fn intent_key_hash(audit_path: &std::path::Path) -> String {
    let records = persisted_records(audit_path);
    let intent = the_single(&records, "AI_REQUEST_INTENT", "ai.request");
    intent["detail"]
        .as_str()
        .and_then(|detail| detail.split_once(";key_hash:"))
        .and_then(|(_, rest)| rest.split(';').next())
        .map(str::to_string)
        .expect("the intent carries the field key_hash")
}

/// The fixture of the cells in which the daemon loads a secret: a valid store, its anchor against a
/// rollback (`SECRET_STORE_SPEC` §5.6) in the SAVED chain, a policy that permits the request, and a
/// destination at a closed local port, where connecting fails AFTER the load. Returns the state and
/// its directory; the cells collect the answer (`run_real_provider_secret_load`) or stream it.
///
/// ⛔ FIXTURE TRAPS:
/// - The cells check the SUCCESS of the load with a valid anchor. A cell about its failure would
///   show nothing: a load that does not see the anchor gives the same error of a rollback, so the
///   cell would stay green although the daemon does not see it.
/// - Something has to stop the request after the load, which is the LAST step before the egress.
///   The kill switch cannot do that, since it denies BEFORE the load. So it is the destination:
///   connecting to a closed local port fails at once, without a network, and what is checked does
///   not depend on it.
fn real_provider_secret_state(tag: &str) -> (ProxyState, std::path::PathBuf) {
    real_provider_secret_state_under(tag, &DAEMON_AUDIT_KEY)
}

/// [`real_provider_secret_state`] with the chain under `audit_key`.
fn real_provider_secret_state_under(
    tag: &str,
    audit_key: &[u8; 32],
) -> (ProxyState, std::path::PathBuf) {
    let tmp = crate::test_support::fresh_private_dir(&format!("gw-proxy-{tag}"));

    let key = crate::secret_store::tests::test_key();

    // A valid secret under the name that the store makes
    // (`secret_store::provider_secret_name`).
    let mut secrets = std::collections::BTreeMap::new();
    secrets.insert("anthropic-api-key".to_string(), "sk-valid-key".to_string());
    crate::secret_store::tests::write_store_file(&tmp, &secrets, &key, 1).unwrap();

    // The anchor is in the chain, and EXACTLY there the daemon must see it.
    let audit_path = tmp.join("audit.json");
    let mut initial_audit = KeyedChain::new(audit_key);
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
    assert_eq!(
        initial_audit.last_secret_store_counter(),
        Ok(Some(1)),
        "setup: the shared store MUST have the anchor, otherwise the test measures nothing"
    );

    // The request stops at a closed local port (`test_support.rs::reserved_loopback_port`).
    let closed_port = crate::test_support::reserved_loopback_port().get();

    // A state that permits the request (both capabilities, the own UID as subject) with a local
    // destination; the store and the anchor come from above.
    let mut state = s4_order_state("anthropic", false, Some(closed_port));
    state.secret_store = FileSecretStore::new(&tmp);
    state.store_key = key;
    state.audit = Mutex::new(initial_audit);
    state.audit_path = audit_path;
    (state, tmp)
}

// -- Fixtures with the real UID --

/// A policy with the real UID of the test process as its subject, for cells over a real Unix
/// socket: there `peer_uid` returns the real UID and not "u_admin".
#[cfg(feature = "mock-connector")]
fn mock_test_policy_with_real_uid() -> crate::policy_schema::Policy {
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_ai", "capability_refs": ["cap_ai"] }}],
        "capabilities": [{{
            "id": "cap_ai", "action": "ai.request",
            "scope": {{ "providers": ["test-mock"], "models": ["mock-1"] }},
            "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
            "ttl_seconds": 0
        }}],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
        "network": {{ "offline_mode": false, "allowlist": [] }},
        "audit": {{}}
    }}"#
    );
    // It must load, as the policy of the mock above.
    crate::policy_schema::Policy::parse(&json).expect("fixture: e2e policy passes the boundary")
}

/// [`mock_proxy_state`] with the real UID, for cells over a Unix socket.
#[cfg(feature = "mock-connector")]
fn mock_proxy_state_real_uid(mode: MockMode, status_code: u16) -> ProxyState {
    let tmp = crate::test_support::fresh_private_dir(&format!("gw-mock-e2e-{}", mode.name()));
    ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![mock_provider_descriptor(mode, status_code)],
                },
                crate::test_support::checked_policy(&mock_test_policy_with_real_uid()),
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(KeyedChain::new(&DAEMON_AUDIT_KEY)),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        allow_mock: true,
    }
}

// -- Fixtures of the reload with an anchor --

/// The path of the `policy.json` that `reload_policy` reads, made as there (next to `audit.json`),
/// so that the fixture writes where it reads.
#[cfg(feature = "mock-connector")]
fn reload_policy_path(state: &ProxyState) -> std::path::PathBuf {
    state
        .audit_path
        .with_file_name(crate::cli_util::POLICY_FILE)
}

/// A policy as JSON for the disk.
///
/// The fixture checks itself: the file MUST pass `Policy::parse`, or every cell would check the
/// branch `Invalid` instead.
#[cfg(feature = "mock-connector")]
fn policy_json_for_disk(policy: &crate::policy_schema::Policy) -> String {
    let json = serde_json::to_string_pretty(policy).expect("fixture: policy serializes");
    crate::policy_schema::Policy::parse(&json).expect("fixture: policy must parse (self-check)");
    json
}

/// Writes `policy` as `policy.json` and anchors it in the chain of the state, as `policy confirm`
/// would. Returns the hash.
///
/// The anchor goes into memory directly here; that the daemon merges it from the file is checked at
/// the built program
/// (`cli_daemon_reload_tests.rs::e2e_reload_applies_confirmed_policy_without_restart`).
#[cfg(feature = "mock-connector")]
fn confirm_policy_on_disk(
    state: &ProxyState,
    policy: &crate::policy_schema::Policy,
    subject: &str,
) -> String {
    let json = policy_json_for_disk(policy);
    std::fs::write(reload_policy_path(state), &json).expect("fixture: policy.json writable");
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    crate::cli_util::anchor_policy(&json, &mut *audit, subject).expect("fixture: anchor")
}

/// A `ProxyState` on the mock whose policy in force is THE SAME as the anchored file (the fixture
/// checks that by the hash), with fresh counters and generation 0.
#[cfg(feature = "mock-connector")]
fn anchored_reload_state(policy: crate::policy_schema::Policy) -> ProxyState {
    let mut state = mock_proxy_state(MockMode::Ok, 200);
    let hash = confirm_policy_on_disk(&state, &policy, "system");
    // The reload reads `config.toml` together with the policy (`POLICY_SPEC` §3.3). The file has
    // the config of the snapshot, or every cell would check "cannot load config" instead.
    let config = active_mut(&mut state).checked.config().clone();
    seed_config_toml(&state, &config);
    let checked = crate::test_support::checked_policy(&policy);
    assert_eq!(
        checked.hash(),
        hash,
        "fixture: the policy in force is the anchored file"
    );
    *active_mut(&mut state) = ActivePolicy {
        checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(config, checked),
        generation: 0,
    };
    state
}

/// How many `POLICY_ACTIVATED` a subject has in the chain.
#[cfg(feature = "mock-connector")]
fn activations_by(state: &ProxyState, subject: &str) -> usize {
    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_ACTIVATED" && r.subject_id == subject)
        .count()
}

/// A second operator on the DISK, as `policy confirm` while the daemon stands between its merge and
/// its save: writes `policy` as `policy.json`, anchors it in a chain of its own loaded from disk,
/// and saves it under the flock of the audit. Returns the hash.
#[cfg(feature = "mock-connector")]
fn confirm_policy_by_another_operator(
    state: &ProxyState,
    policy: &crate::policy_schema::Policy,
) -> String {
    let json = policy_json_for_disk(policy);
    std::fs::write(reload_policy_path(state), &json).expect("fixture: policy.json writable");
    let mut foreign = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("fixture: the chain on disk loads");
    let hash = crate::cli_util::anchor_policy(&json, &mut foreign, "uid:other")
        .expect("fixture: the other policy anchors");
    let mut lock = AuditLock::acquire_blocking(&state.audit_path).expect("fixture: audit lock");
    lock.hold(foreign)
        .save_to_file(&state.audit_path)
        .expect("fixture: the other confirmation is saved");
    hash
}

/// How many `POLICY_ACTIVATED` a subject has on disk, in the live file and in every archive next to
/// it (`audit-archive`), read line by line.
#[cfg(feature = "mock-connector")]
fn activations_on_disk(state: &ProxyState, subject: &str) -> usize {
    let mut files = vec![state.audit_path.clone()];
    match std::fs::read_dir(state.audit_path.with_file_name("audit-archive")) {
        Ok(entries) => files.extend(entries.map(|e| e.expect("archive entry").path())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("the archive directory is not readable: {e}"),
    }
    files
        .iter()
        .map(|file| std::fs::read_to_string(file).expect("audit file"))
        .map(|text| {
            text.lines()
                .filter(|line| {
                    let r: serde_json::Value = serde_json::from_str(line).expect("audit line");
                    r["event_kind"] == "POLICY_ACTIVATED" && r["subject_id"] == subject
                })
                .count()
        })
        .sum()
}

// -- Fixtures: the decision of the policy comes BEFORE any access to the secret --

/// A ProxyState for the S4 cells about that order: ONE real provider (no mock) with a header for
/// its key, a chain WITH an anchor of the secret store (`ss_counter:1`) and an EMPTY directory of
/// the store.
///
/// Why this shows the order: with NO file but an anchor `secret_store.rs::load` books
/// `SECRET_STORE_ROLLBACK_DETECTED`, so the way to the secret leaves a visible trace as soon as it
/// is taken at all. A request that the policy denies must never cause it.
///
/// - `scope_provider`: if it is not the provider of the request, no capability matches, and the
///   request is denied.
/// - `seed_anchor`: whether the chain has an anchor of the secret store.
/// - `local_egress_port`: the port of the destination, which is always on 127.0.0.1, for cells that
///   go as far as the egress.
///
/// The fixture checks itself: the policy goes through the REAL loading (`Policy::parse_checked`),
/// and the anchor is read back after it was appended.
fn s4_order_state(
    scope_provider: &str,
    seed_anchor: bool,
    local_egress_port: Option<u16>,
) -> ProxyState {
    let tmp = crate::test_support::fresh_private_dir("gw-s4-order");
    let uid = unsafe { libc::getuid() };
    let subject_id = format!("uid:{uid}");
    // ⛔ The destination is ALWAYS local. An outside host would be safe only as long as an EARLIER
    // step stops the request; if that step broke, the cell would send a REAL request outside. So
    // the host is always 127.0.0.1, and `local_egress_port` only chooses the port.
    let egress_port = local_egress_port.unwrap_or(1); // port 1 is never bound
    let (egress_host, allow_non_public) = ("127.0.0.1".to_string(), true);
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [{{ "id": "{subject_id}", "is_enabled": true }}],
        "roles": [{{ "id": "r_ai", "capability_refs": ["cap_ai", "cap_net"] }}],
        "capabilities": [
            {{
                "id": "cap_ai", "action": "ai.request",
                "scope": {{ "providers": ["{scope_provider}"], "models": ["m"] }},
                "limits": {{ "max_calls_per_minute": 60, "max_payload_bytes": 1048576, "max_runtime_ms": 30000, "max_output_bytes": 1048576 }},
                "ttl_seconds": 0
            }},
            {{
                "id": "cap_net", "action": "net.egress.request",
                "scope": {{ "destinations": ["allow_anthropic"] }},
                "limits": {{ "max_calls_per_minute": 60 }},
                "ttl_seconds": 0
            }}
        ],
        "bindings": [{{ "subject_id": "{subject_id}", "role_ids": ["r_ai"], "binding_enabled": true }}],
        "network": {{
            "offline_mode": false, "allow_non_public_ips": {allow_non_public},
            "allowlist": [{{ "id": "allow_anthropic", "host": "{egress_host}", "port": {egress_port}, "ip_pins": [] }}]
        }},
        "audit": {{}}
    }}"#
    );
    let policy =
        crate::policy_schema::Policy::parse_checked(&json).expect("s4 order policy must parse");

    // Without the anchor the way to the secret would end silently in NotFound when the file is
    // missing, and the cells about the order would see nothing. Cells that want exactly that set
    // `seed_anchor` to false.
    let mut audit = KeyedChain::new(&DAEMON_AUDIT_KEY);
    if seed_anchor {
        audit
            .append(&AuditEvent {
                event_kind: EventKind::SecretStoreWrite,
                policy_hash: "",
                subject_id: &subject_id,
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
            .expect("s4 fixture: anchor seed");
        assert_eq!(
            audit.last_secret_store_counter(),
            Ok(Some(1)),
            "s4 fixture self-check: the anchor seed must be readable, otherwise the \
             secret path would take the silent NotFound arm and the cell proves nothing"
        );
    }

    ProxyState {
        active: ActiveSlot::new(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                GatewayConfig {
                    socket_group: None,
                    door_port: None,
                    providers: vec![crate::config::ProviderDescriptor {
                        name: "anthropic".to_string(),
                        host: egress_host.clone(),
                        port: egress_port,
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
                    }],
                },
                policy,
            ),
            generation: 0,
        }),
        kill_switch: KillSwitch::new(),
        secret_store: FileSecretStore::new(&tmp),
        store_key: crate::secret_store::tests::test_key(),
        audit: Mutex::new(audit),
        audit_path: tmp.join("audit.json"),
        ks_reloader: KillSwitchReloader::inert_for_test(),
        admin: AdminState::inert_for_test(),
        shutdown: std::sync::Arc::new(ShutdownFlag::new()),
        output: crate::report::Sink::Direct,
        connections: Connections::default(),
        #[cfg(feature = "mock-connector")]
        allow_mock: false,
    }
}

/// The request of the S4 cells. The field `model` in its body passes the gate for the model
/// (`model_field_name` of the fixture).
const S4_AI_REQUEST: &[u8] =
    br#"{"action":"ai.request","provider":"anthropic","model":"m","body":{"model":"m"}}"#;

// -- Fixtures of the cap of the chain --

/// Lifts the chain of `state` to its cap, in the regime `regime` and with a rotation context;
/// returns the folder of the archives.
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the counter is set, or the merge of the reload of
/// the kill switch would measure it anew.
fn fill_to_the_cap(state: &ProxyState, regime: crate::audit::AuditCapRegime) -> std::path::PathBuf {
    let archive_dir = state.audit_path.with_file_name("audit-archive");
    let mut audit = state.audit.lock().expect("fixture: chain lock");
    audit
        .merge_and_save(&state.audit_path)
        .expect("fixture: memory and disk agree");
    audit.set_cap_regime(regime);
    audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    archive_dir
}

fn kinds_in(store: &AuditStore) -> Vec<&str> {
    store
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect()
}

// -- Fixtures of the lines of the daemon --

/// What a collector saw at the moment of a line.
#[derive(Debug)]
struct SeenAtLine {
    stream: crate::report::Stream,
    line: String,
    /// The stop stood already.
    stopped: bool,
    /// Whether the chain in memory has `GATEWAY_AUDIT_FAILURE`; `None` if it was
    /// locked.
    booked: Option<bool>,
    /// The kinds of the records on disk; `None` if the file cannot be read.
    on_disk: Option<Vec<String>>,
}

/// Builds the state from `build` with a collector that keeps for each line what was true at that
/// moment ([`SeenAtLine`]). It reads the chain without waiting.
fn state_seeing_each_line(
    build: impl FnOnce() -> ProxyState,
) -> (Arc<ProxyState>, Arc<Mutex<Vec<SeenAtLine>>>) {
    let seen: Arc<Mutex<Vec<SeenAtLine>>> = Arc::default();
    let state = Arc::new_cyclic(|this: &std::sync::Weak<ProxyState>| {
        let this = this.clone();
        let seen = Arc::clone(&seen);
        let mut state = build();
        state.output = crate::report::Sink::Collect(Arc::new(
            move |stream: crate::report::Stream, text: &str| {
                let state = this
                    .upgrade()
                    .expect("fixture: the state lives while it writes");
                let booked = state.audit.try_lock().ok().map(|audit| {
                    audit
                        .records()
                        .iter()
                        .any(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
                });
                let on_disk =
                    AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
                        .ok()
                        .map(|store| {
                            store
                                .records()
                                .iter()
                                .map(|r| r.event_kind.clone())
                                .collect()
                        });
                seen.lock().expect("fixture: seen lock").push(SeenAtLine {
                    stream,
                    line: text.to_string(),
                    stopped: state.shutdown.is_triggered(),
                    booked,
                    on_disk,
                });
            },
        ));
        state
    });
    (state, seen)
}

/// The lines on stderr from `seen` that begin with `prefix`.
fn stderr_lines_with(seen: &Mutex<Vec<SeenAtLine>>, prefix: &str) -> Vec<String> {
    seen.lock()
        .expect("fixture: seen lock")
        .iter()
        .filter(|s| s.stream == crate::report::Stream::Stderr && s.line.starts_with(prefix))
        .map(|s| s.line.clone())
        .collect()
}

/// Why the candidate [`s1_esc_candidate`] does not load, as an answer names it: the ESC in the name
/// of the field is written as hex.
fn s1_esc_refusal() -> String {
    let cause = crate::policy_schema::Policy::parse(&s1_esc_candidate())
        .expect_err("fixture: the candidate does not load")
        .to_string();
    assert!(cause.contains('\u{1b}'), "fixture: raw: {cause:?}");
    cause.replace('\u{1b}', "0x1b")
}

/// The message when the youngest policy anchor is a pivot whose detail `detail` has no snapshot of
/// the anchors.
fn anchor_unreadable(detail: &str) -> String {
    format!(
        "policy anchor not readable: rotation pivot record has malformed anchor snapshot in \
         detail: {detail:?}"
    )
}

/// The message when the chain has no policy anchor.
const NO_ANCHOR: &str =
    "no policy anchor in the audit chain - confirm the current policy once to anchor it";

/// The cause when appending to the chain fails at the limit of the file
/// (`test_support::with_file_size_limit`).
fn append_over_the_limit() -> String {
    let cause = std::io::Error::from_raw_os_error(libc::EFBIG);
    format!("audit chain not written: I/O error: append write failed: {cause}")
}

/// The message when there is a directory in place of the lock file of the chain.
fn lock_file_is_a_directory() -> String {
    let cause = std::io::Error::from_raw_os_error(libc::EISDIR);
    format!(
        "warning: audit lock failed (continuing best-effort): I/O error: cannot open audit.json.lock: \
         {cause}"
    )
}

/// The cause for which a fresh chain does not merge the file at `path`, by the same operation as a
/// merge of the daemon.
fn premerge_cause(path: &std::path::Path) -> String {
    KeyedChain::new(&DAEMON_AUDIT_KEY)
        .merge_and_save(path)
        .expect_err("fixture: the chain on disk does not merge")
        .to_string()
}

// -- Tunnel --

#[path = "proxy_tunnel_tests.rs"]
mod tunnel;

// -- The pump of the tunnel --

#[path = "proxy_pump_tests.rs"]
mod pump;

// -- Status, query and fingerprint of the chain --

#[path = "proxy_status_tests.rs"]
mod status;

// -- The policy file at the administration --

#[path = "proxy_policy_show_tests.rs"]
mod policy_show;

// -- Providers at the administration --

#[path = "proxy_providers_tests.rs"]
mod providers;

// -- Confirming the policy, rotating and checking the chain --

#[path = "proxy_confirm_rotate_verify_tests.rs"]
mod confirm_rotate_verify;

// -- The kill switch at the administration --

#[path = "proxy_kill_switch_routes_tests.rs"]
mod kill_switch_routes;

// -- Session and lease --

#[path = "proxy_session_tests.rs"]
mod session;

// -- The bodies of the routes of the administration --

#[path = "proxy_bodies_tests.rs"]
mod bodies;

// -- A request at the socket --

#[path = "proxy_request_tests.rs"]
mod request;

// -- The choice of the provider and its destination --

#[path = "proxy_provider_lookup_tests.rs"]
mod provider_lookup;

// -- The stream of an ai.request --

#[path = "proxy_ai_stream_tests.rs"]
mod ai_stream;

// -- Collecting the answer of a mock provider, and mapping the ends --

#[path = "proxy_route_tests.rs"]
mod route;

// -- The reload of the kill switch before the decision --

#[path = "proxy_ks_reload_tests.rs"]
mod ks_reload;

// -- A real provider --

#[path = "proxy_real_provider_tests.rs"]
mod real_provider;

// -- The signals of the daemon --

#[path = "proxy_signal_tests.rs"]
mod signal;

// -- Accepting connections at the socket --

#[path = "proxy_accept_tests.rs"]
mod accept;

// -- The stop of the daemon --

#[path = "proxy_shutdown_tests.rs"]
mod shutdown;

// -- The reload of the policy --

#[path = "proxy_reload_tests.rs"]
mod reload;

// -- Writing the audit: cleaning and cap --

#[path = "proxy_audit_write_tests.rs"]
mod audit_write;

// -- Merging and saving the audit, and the stop --

#[path = "proxy_audit_persist_tests.rs"]
mod audit_persist;

// -- The decision before the secret --

#[path = "proxy_secret_order_tests.rs"]
mod secret_order;

// -- Simulations at run time --

#[path = "proxy_sim_tests.rs"]
mod sim;

// -- The routes of the administration that write --

#[path = "proxy_admin_ops_tests.rs"]
mod admin;
