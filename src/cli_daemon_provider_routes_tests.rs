//! Providers over the socket of the running daemon: adding, removing, fetching a certificate and
//! pinning it. For each, the whole way from the session to the reload, and the refusals, including
//! the one while another run holds the lock.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod provider_routes`). ⛔ PATH TRAP:
//! `super::` is `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// With the real daemon: the operator's whole way to remove a provider over the socket: `add` with
/// a secret as a command, the daemon, the route, `reload`.
///
/// ⛔ Only this cell measures how the start wires the route in a process of its own, the real
/// session over the wire, the interplay with the real commands, and the `reason_code`
/// `SESSION_UPDATE` with the built program, which tells the way over the daemon from that of the
/// command (`CLI_UPDATE`).
///
/// ⛔ Anchored does not mean in force (POLICY_SPEC §3.3): after the removal `/status` still has the
/// OLD anchor, and only `gateway reload` changes it.
#[test]
fn e2e_admin_provider_remove_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS ascii");

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    e2e_confirm_policy(home, pass);
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        &format!("{pass}\nsk-s4a-over-the-socket\n"),
    );
    assert_eq!(code, 0, "setup add: {stderr}");

    // The fixture checks itself: the secret REALLY is in the store, or the cell would check a
    // deletion that has nothing to delete.
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list before: {stderr}");
    assert_eq!(
        stdout, "anthropic-api-key\n",
        "fixture: the secret MUST be there before the removal"
    );

    let (_daemon, reaper) = start_daemon_for_test(home);
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "warm-up reload: {stderr}");
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    let hash_before = st["body"]["policy"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    // Without a session: 403; config and policy keep every byte.
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/remove",
            &[],
            br#"{"name":"anthropic"}"#,
        ),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "the gate of the session holds BEFORE any file"
    );

    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/remove",
            &auth,
            br#"{"name":"anthropic"}"#,
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["provider"], "removed", "{v}");
    assert_eq!(v["body"]["reload_required"], true, "{v}");
    assert_eq!(
        v["body"]["warnings"],
        serde_json::json!([]),
        "a clean run leaves nothing behind: {v}"
    );

    // The anchor in the answer is that of the WRITTEN file; the command gives the expected value,
    // an independent second way to it.
    let policy_path = home.join(POLICY_FILE);
    let (code, hash_out, stderr) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("utf-8 path")],
        "",
    );
    assert_eq!(code, 0, "policy hash: {stderr}");
    let file_hash = hash_out
        .trim()
        .strip_prefix("policy_hash: ")
        .unwrap_or_else(|| panic!("policy hash stdout: {hash_out:?}"))
        .to_string();
    assert_eq!(v["body"]["policy_hash"], file_hash.as_str(), "{v}");

    // Both files through THEIR loaders and not by a search in the text.
    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("the config still loads");
    assert!(
        crate::config::find_provider(&config, "anthropic").is_none(),
        "the provider is gone from the config"
    );
    assert!(config.providers.is_empty(), "it was the only one");
    let policy_json = std::fs::read_to_string(&policy_path).expect("the policy is readable");
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert!(
        policy.network.allowlist.is_empty(),
        "the entry of the allowlist is gone"
    );
    assert!(
        policy.network.offline_mode,
        "the last target is gone ⟹ the policy goes offline"
    );

    // The secret really is gone (a third way: a command in a process of its own).
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after: {stderr}");
    assert!(
        !stdout.contains("anthropic-api-key"),
        "the secret of the provider is deleted: {stdout}"
    );

    // ⛔ Anchored does NOT mean in force.
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        hash_before.as_str(),
        "until the reload the state in force hangs on the OLD anchor: {st}"
    );
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload after remove: {stderr}");
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        file_hash.as_str(),
        "only the reload turns the state in force: {st}"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The verified chain names the way over the DAEMON.
    let audit = stopped_chain(home);
    let uid = unsafe { libc::getuid() };
    let anchor = audit
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "POLICY_UPDATED" && r.action == "gateway.remove")
        .expect("the anchor of the removal is in the chain");
    assert_eq!(anchor.reason_code, "SESSION_UPDATE");
    assert_eq!(anchor.subject_id, format!("uid:{uid}"));
    assert_eq!(anchor.provider, "anthropic");
    assert_eq!(anchor.detail, "provider_removed=anthropic");
}

/// With the real daemon: the refusals, and the case that another run holds the lock.
///
/// ⛔ One fixture for six cases: all six are refusals of the SAME route in the SAME state, each with
/// an assertion and a message of its own. A daemon for each case would cost six starts and show
/// nothing more.
///
/// ⛔ The case with the lock needs a time limit AND a thread of its own: if the handler waited, the
/// cell would HANG instead of failing. ANOTHER process (the test) holds the lock here, just as a
/// `gateway add` or `remove` would.
#[test]
fn e2e_admin_provider_remove_rejects_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];

    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );

    // The fixture checks itself: after `init` there is no provider, so `anthropic` really is
    // unknown.
    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("the config loads");
    assert!(
        config.providers.is_empty(),
        "fixture: after init the config has no provider"
    );

    // (a) No such provider: the OPERATION is refused, the request is well formed.
    // (b) An invalid name: a bad request, BEFORE any lock.
    // (c) A foreign field in the body: the same class as (b), the body is not what the route takes.
    // (d) A body over its limit: refused by its length, BEFORE it is allocated.
    // (e) The wrong method on a known path: 405.
    let over_cap = format!(r#"{{"name":"{}"}}"#, "a".repeat(246));
    assert_eq!(
        over_cap.len(),
        257,
        "fixture: the body MUST be exactly one byte above the cap"
    );
    let cases: [(&str, &[u8], u16, &str); 5] = [
        (
            "POST",
            br#"{"name":"anthropic"}"#,
            403,
            "ProviderOpRejected",
        ),
        ("POST", br#"{"name":"../escape"}"#, 400, "InvalidRequest"),
        (
            "POST",
            br#"{"name":"anthropic","x":1}"#,
            400,
            "InvalidRequest",
        ),
        ("POST", over_cap.as_bytes(), 413, "MessageTooLarge"),
        ("GET", b"", 405, "MethodNotAllowed"),
    ];
    for (method, body, status, reason) in cases {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request(method, "/admin/providers/remove", &auth, body),
        );
        assert_eq!(
            resp.status,
            status,
            "{method} {reason}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], reason, "{method} {reason}");
    }

    // (f) Another run holds `gateway.lock`. The daemon must NOT wait, or it would depend on another
    //     process.
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(home.join("gateway.lock"))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_home = home.to_path_buf();
    let worker_bearer = bearer.clone();
    let handle = std::thread::spawn(move || {
        let resp = admin_exchange(
            &worker_home,
            &crate::test_support::http_request(
                "POST",
                "/admin/providers/remove",
                &[("Authorization", &worker_bearer)],
                br#"{"name":"anthropic"}"#,
            ),
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the daemon WAITS for the lock held by another instead of answering 409");
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    drop(held);

    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "NO rejection may have changed a file of the administration"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The two bad requests with a body (a path as the name, a foreign field) are in the verified
    // chain as records of a denial: I-3 (i) with the built program.
    let audit = stopped_chain(home);
    let denies = audit
        .records()
        .iter()
        .filter(|r| {
            r.event_kind == "PROXY_REQUEST_DENY"
                && r.reason_code == "INVALID_JSON"
                && r.action == "provider.remove"
        })
        .count();
    assert_eq!(
        denies,
        2,
        "the name in the path and the foreign field book ONE deny record each with the `action` of \
         the route: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.action.as_str()
            ))
            .collect::<Vec<_>>()
    );
}

/// With the real daemon: the operator's whole way to add a provider over the socket: a session,
/// `POST /admin/providers/add` with a key, then the files, the secret and the anchor, then
/// `reload`. Only this cell measures how the start wires the route in a process of its own, the
/// session gate over the wire (403 WITHOUT a session, and the key does not reach the store), the
/// `reason_code` `SESSION_UPDATE` with the built program, and the secret by a THIRD way
/// (`gateway secret list` in a process of its own).
///
/// ⛔ Anchored does not mean in force (POLICY_SPEC §3.3): after adding, `/status` still has the OLD
/// anchor, and only `gateway reload` changes it.
#[test]
fn e2e_admin_provider_add_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS ascii");

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    // The fixture checks itself: no provider and no secret, or the cell would measure an addition
    // that was there already.
    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("the config loads");
    assert!(
        config.providers.is_empty(),
        "fixture: after init the config has no provider"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "fixture: after init there is no secret store"
    );

    let (_daemon, reaper) = start_daemon_for_test(home);
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    let hash_before = st["body"]["policy"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    // Without a session: 403, and the key in the body does NOT reach the store.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/add",
            &[],
            br#"{"name":"anthropic","api_key":"sk-e2e-never-stored"}"#,
        ),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "the gate of the session holds BEFORE any file"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "the gate of the session holds BEFORE the secret"
    );

    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/add",
            &auth,
            br#"{"name":"anthropic","api_key":"sk-e2e-over-the-socket"}"#,
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["provider"], "added", "{v}");
    assert_eq!(v["body"]["reload_required"], true, "{v}");
    assert_eq!(
        v["body"]["warnings"],
        serde_json::json!([]),
        "a clean run leaves nothing behind: {v}"
    );

    // The anchor in the answer is that of the WRITTEN file; the command gives the expected value,
    // an independent second way to it.
    let policy_path = home.join(POLICY_FILE);
    let (code, hash_out, stderr) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("utf-8 path")],
        "",
    );
    assert_eq!(code, 0, "policy hash: {stderr}");
    let file_hash = hash_out
        .trim()
        .strip_prefix("policy_hash: ")
        .unwrap_or_else(|| panic!("policy hash stdout: {hash_out:?}"))
        .to_string();
    assert_eq!(v["body"]["policy_hash"], file_hash.as_str(), "{v}");

    // Both files through THEIR loaders and not by a search in the text.
    let config = crate::config::load(&home.join(CONFIG_FILE)).expect("the config still loads");
    assert_eq!(
        crate::config::find_provider(&config, "anthropic"),
        Some(&crate::config::anthropic_descriptor()),
        "the template is UNCHANGED in the config"
    );
    let policy_json = std::fs::read_to_string(&policy_path).expect("the policy is readable");
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert!(
        policy
            .capabilities
            .iter()
            .any(|c| c.id == "cap_ai_anthropic")
            && policy
                .capabilities
                .iter()
                .any(|c| c.id == "cap_egress_anthropic"),
        "both capabilities are in the policy"
    );
    assert_eq!(
        policy
            .network
            .allowlist
            .iter()
            .map(|a| (a.id.as_str(), a.host.as_str(), a.port))
            .collect::<Vec<_>>(),
        vec![("allow_anthropic", "api.anthropic.com", 443u16)],
        "exactly the one target of the template"
    );
    assert!(
        !policy.network.offline_mode,
        "the first target switches to online"
    );

    // The secret by a THIRD way: a command in a process of its own.
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], &format!("{pass}\n"));
    assert_eq!(code, 0, "secret list after: {stderr}");
    assert_eq!(
        stdout, "anthropic-api-key\n",
        "the key of the provider is in the store"
    );

    // ⛔ Added does NOT mean in force.
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        hash_before.as_str(),
        "until the reload the state in force hangs on the OLD anchor: {st}"
    );
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload after add: {stderr}");
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        file_hash.as_str(),
        "only the reload turns the state in force: {st}"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The verified chain names the way over the DAEMON, for the anchor AND for the stored secret.
    let audit = stopped_chain(home);
    let uid = unsafe { libc::getuid() };
    let anchor = audit
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "POLICY_UPDATED" && r.action == "gateway.add")
        .expect("the anchor of the entry is in the chain");
    assert_eq!(anchor.reason_code, "SESSION_UPDATE");
    assert_eq!(anchor.subject_id, format!("uid:{uid}"));
    assert_eq!(anchor.provider, "anthropic");
    assert_eq!(anchor.detail, "provider_added=anthropic");
    let writes: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_WRITE")
        .collect();
    assert_eq!(
        writes.len(),
        1,
        "exactly one write to the store in the chain"
    );
    assert_eq!(writes[0].resource_ref, "anthropic-api-key");
    assert_eq!(writes[0].subject_id, format!("uid:{uid}"));
}

/// With the real daemon: the refusals of the route for adding, and the case that another run holds
/// the lock. One fixture for five cases, all refusals of the SAME route in the SAME state, each
/// with an assertion of its own; NO refusal touches a file of the administration or stores a
/// secret.
///
/// ⛔ The body over the limit has `MAX_PROVIDER_ADD_BODY_BYTES` + 1 bytes (the constant says how it
/// is derived): it is refused by its length BEFORE it is allocated, so the name in it is never
/// checked.
#[test]
fn e2e_admin_provider_add_rejects_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];

    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );

    let over_cap = format!(
        r#"{{"name":"{}"}}"#,
        "a".repeat(crate::wire::MAX_PROVIDER_ADD_BODY_BYTES as usize - 10)
    );
    assert_eq!(
        over_cap.len() as u64,
        crate::wire::MAX_PROVIDER_ADD_BODY_BYTES + 1,
        "fixture: the body MUST be exactly one byte above the cap"
    );
    // (a) An invalid name: a bad request, BEFORE any lock.
    // (b) A foreign field in the body: the same class, the body is not what the route takes.
    // (c) A body over its limit: refused by its length, BEFORE it is allocated.
    // (d) The wrong method on a known path: 405.
    let cases: [(&str, &[u8], u16, &str); 4] = [
        (
            "POST",
            br#"{"name":"../escape","api_key":"sk-e2e-x"}"#,
            400,
            "InvalidRequest",
        ),
        (
            "POST",
            br#"{"name":"anthropic","api_key":"sk-e2e-x","x":1}"#,
            400,
            "InvalidRequest",
        ),
        ("POST", over_cap.as_bytes(), 413, "MessageTooLarge"),
        ("GET", b"", 405, "MethodNotAllowed"),
    ];
    for (method, body, status, reason) in cases {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request(method, "/admin/providers/add", &auth, body),
        );
        assert_eq!(
            resp.status,
            status,
            "{method} {reason}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], reason, "{method} {reason}");
    }

    // (e) Another run holds `gateway.lock`. The daemon must NOT wait; without a time limit and a
    //     thread of its own the cell would HANG.
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(home.join("gateway.lock"))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_home = home.to_path_buf();
    let worker_bearer = bearer.clone();
    let handle = std::thread::spawn(move || {
        let resp = admin_exchange(
            &worker_home,
            &crate::test_support::http_request(
                "POST",
                "/admin/providers/add",
                &[("Authorization", &worker_bearer)],
                br#"{"name":"anthropic","api_key":"sk-e2e-busy"}"#,
            ),
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the daemon WAITS for the lock held by another instead of answering 409");
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    drop(held);

    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "NO rejection may have changed a file of the administration"
    );
    assert!(
        !home.join("secrets.gwss").exists(),
        "NO rejection may have stored a secret"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The path as the name and the foreign field are in the verified chain as records of a denial,
    // with the `action` of the route.
    let audit = stopped_chain(home);
    let denies = audit
        .records()
        .iter()
        .filter(|r| {
            r.event_kind == "PROXY_REQUEST_DENY"
                && r.reason_code == "INVALID_JSON"
                && r.action == "provider.add"
        })
        .count();
    assert_eq!(
        denies,
        2,
        "the name in the path and the foreign field book ONE deny record each: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.action.as_str()
            ))
            .collect::<Vec<_>>()
    );
}

/// The description of a provider WITHOUT an auth header and with a destination that NEVER resolves
/// (`.test`, RFC 2606). It goes through the route for adding, so config and policy AGREE; the
/// reload would refuse a destination rewritten by hand, since the two would not match. All eight
/// fields are there, as the socket demands.
fn e2e_unresolvable_custom_block() -> &'static str {
    r#"{"host":"gateway-pin.invalid.test","port":443,"api_path":"/v1/messages","auth_header_name":"","auth_header_prefix":"","version_header_name":"","api_version":"","model_field_name":"model"}"#
}

/// With the real daemon: the operator's whole way to pin a certificate over the socket: a session,
/// the provider `example` with a destination that never resolves, `pin/fetch`, which reaches the
/// egress of the DAEMON and fails there with 502, `pin` with the value that the operator confirms,
/// the anchor, and `reload`. Only this cell measures how the start wires both routes in a process
/// of its own, the session gate over the wire (403 WITHOUT a session), the `reason_code`
/// `SESSION_UPDATE` with the built program, and the egress record of the fetch in the verified
/// chain.
///
/// ⛔ Anchored does not mean in force (POLICY_SPEC §3.3): after pinning, `/status` still has the OLD
/// anchor, and only `gateway reload` changes it.
/// ⛔ The destination never resolves, so this cell does not show a fetch that
/// succeeds.
#[test]
fn e2e_admin_provider_pin_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];

    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/add",
            &auth,
            format!(
                r#"{{"name":"example","custom":{}}}"#,
                e2e_unresolvable_custom_block()
            )
            .as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "fixture: add example: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    let hash_before = st["body"]["policy"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();
    let fp = "cd".repeat(32);
    let pin_body = format!(r#"{{"name":"example","fingerprint":"{fp}","replace":false}}"#);

    // Without a session: 403 on BOTH routes; config and policy keep every byte.
    let routes: [(&str, &[u8]); 2] = [
        ("/admin/providers/pin/fetch", br#"{"name":"example"}"#),
        ("/admin/providers/pin", pin_body.as_bytes()),
    ];
    for (path, body) in routes {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request("POST", path, &[], body),
        );
        assert_eq!(
            resp.status,
            403,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], "SessionRequired", "{path}");
    }
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "the gate of the session holds BEFORE any file"
    );

    // The fetch from the process of the daemon: it reaches the egress, fails at the resolution and
    // writes nothing.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/pin/fetch",
            &auth,
            br#"{"name":"example"}"#,
        ),
    );
    assert_eq!(
        resp.status,
        502,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "EgressError", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("connection to gateway-pin.invalid.test failed: ")),
        "the cause comes from the egress path: {v}"
    );
    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "a failed fetch writes nothing"
    );

    // Pinning with the value that the operator has confirmed.
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request(
            "POST",
            "/admin/providers/pin",
            &auth,
            pin_body.as_bytes(),
        ),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["body"]["pin"], "added", "{v}");
    assert_eq!(v["body"]["reload_required"], true, "{v}");
    assert_eq!(
        v["body"]["warnings"],
        serde_json::json!([]),
        "a clean run leaves nothing behind: {v}"
    );
    // The anchor in the answer is that of the WRITTEN file; the command gives the expected value.
    let policy_path = home.join(POLICY_FILE);
    let (code, hash_out, stderr) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("utf-8 path")],
        "",
    );
    assert_eq!(code, 0, "policy hash: {stderr}");
    let file_hash = hash_out
        .trim()
        .strip_prefix("policy_hash: ")
        .unwrap_or_else(|| panic!("policy hash stdout: {hash_out:?}"))
        .to_string();
    assert_eq!(v["body"]["policy_hash"], file_hash.as_str(), "{v}");
    // The file through its loader: exactly the one value at the entry.
    let policy_json = std::fs::read_to_string(&policy_path).expect("the policy is readable");
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == "allow_example")
        .expect("allow_example is in the file");
    assert_eq!(
        entry.cert_fingerprints,
        vec![fp.clone()],
        "the pin is in the file"
    );
    assert_eq!(
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        files_before.0,
        "`pin` does not touch the config"
    );

    // ⛔ Anchored does NOT mean in force.
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        hash_before.as_str(),
        "until the reload the state in force hangs on the OLD anchor: {st}"
    );
    let (code, _, stderr) = run_cli(home, &["reload"], "");
    assert_eq!(code, 0, "reload after pin: {stderr}");
    let st = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    )
    .json();
    assert_eq!(
        st["body"]["policy"]["hash"],
        file_hash.as_str(),
        "only the reload turns the state in force: {st}"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The verified chain names the way over the DAEMON, for the anchor AND for the fetch.
    let audit = stopped_chain(home);
    let uid = unsafe { libc::getuid() };
    let anchor = audit
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "POLICY_UPDATED" && r.action == "gateway.pin")
        .expect("the anchor of the pinning is in the chain");
    assert_eq!(anchor.reason_code, "SESSION_UPDATE");
    assert_eq!(anchor.subject_id, format!("uid:{uid}"));
    assert_eq!(anchor.provider, "example");
    assert_eq!(anchor.detail, "cert_pin_added=example");
    assert_eq!(anchor.policy_hash, file_hash);
    let egress: Vec<_> = audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "NET_EGRESS_DENY")
        .collect();
    assert_eq!(
        egress.len(),
        1,
        "exactly ONE attempt to fetch is in the chain: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        egress[0].reason_code, "TRANSPORT_ERROR",
        "the resolution of the name (E5)"
    );
}

/// With the real daemon: the refusals of the route for pinning, and the case that another run holds
/// the lock. One fixture for six cases, all in the SAME state (after `init`, without a provider),
/// each with an assertion of its own; NO refusal touches a file of the administration.
///
/// ⛔ The body over the limit has `MAX_PROVIDER_PIN_BODY_BYTES` + 1 bytes (the constant says how it
/// is derived): it is refused by its length BEFORE it is allocated, so the name in it is never
/// checked.
#[test]
fn e2e_admin_provider_pin_rejects_over_socket() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (_daemon, reaper) = start_daemon_for_test(home);
    let (session, token) = open_daemon_session(home);
    let bearer = format!("Bearer {token}");
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];
    let files_before = (
        std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
        std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
    );

    let fp = "cd".repeat(32);
    let over_cap = format!(
        r#"{{"name":"{}"}}"#,
        "a".repeat(crate::wire::MAX_PROVIDER_PIN_BODY_BYTES as usize - 10)
    );
    assert_eq!(
        over_cap.len() as u64,
        crate::wire::MAX_PROVIDER_PIN_BODY_BYTES + 1,
        "fixture: the body MUST be exactly one byte above the cap of the pin route"
    );
    let short_fp = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        &fp[..63]
    );
    let bad_name = format!(r#"{{"name":"../escape","fingerprint":"{fp}","replace":false}}"#);
    let unknown = format!(r#"{{"name":"nobody","fingerprint":"{fp}","replace":false}}"#);
    // (a) An invalid name: a bad request, BEFORE any lock.
    // (b) A fingerprint of 63 characters: the same class, BEFORE any lock.
    // (c) A body over its limit: refused by its length, BEFORE it is allocated.
    // (d) The wrong method on a known path: 405.
    // (e) A valid name without an entry: the OPERATION is refused, 403.
    let cases: [(&str, &[u8], u16, &str); 5] = [
        ("POST", bad_name.as_bytes(), 400, "InvalidRequest"),
        ("POST", short_fp.as_bytes(), 400, "InvalidRequest"),
        ("POST", over_cap.as_bytes(), 413, "MessageTooLarge"),
        ("GET", b"", 405, "MethodNotAllowed"),
        ("POST", unknown.as_bytes(), 403, "ProviderOpRejected"),
    ];
    for (method, body, status, reason) in cases {
        let resp = admin_exchange(
            home,
            &crate::test_support::http_request(method, "/admin/providers/pin", &auth, body),
        );
        assert_eq!(
            resp.status,
            status,
            "{method} {reason}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["reason_code"], reason, "{method} {reason}");
    }

    // (f) Another run holds `gateway.lock`. The daemon must NOT wait; without a time limit and a
    //     thread of its own the cell would HANG.
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(home.join("gateway.lock"))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_home = home.to_path_buf();
    let worker_bearer = bearer.clone();
    let worker_body = format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":false}}"#);
    let handle = std::thread::spawn(move || {
        let resp = admin_exchange(
            &worker_home,
            &crate::test_support::http_request(
                "POST",
                "/admin/providers/pin",
                &[("Authorization", &worker_bearer)],
                worker_body.as_bytes(),
            ),
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the daemon WAITS for the lock held by another instead of answering 409");
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    drop(held);

    assert_eq!(
        (
            std::fs::read(home.join(CONFIG_FILE)).expect("config.toml"),
            std::fs::read(home.join(POLICY_FILE)).expect("policy.json"),
        ),
        files_before,
        "NO rejection may have changed a file of the administration"
    );

    drop(session);
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    // The name and the fingerprint are in the verified chain as records of a denial, with the
    // `action` of the route; the missing entry is there as a refused operation.
    let audit = stopped_chain(home);
    let tally = |reason: &str| {
        audit
            .records()
            .iter()
            .filter(|r| {
                r.event_kind == "PROXY_REQUEST_DENY"
                    && r.reason_code == reason
                    && r.action == "provider.pin"
            })
            .count()
    };
    assert_eq!(
        (
            tally("INVALID_JSON"),
            tally("PROVIDER_OP_REJECTED"),
            tally("GATEWAY_LOCK_HELD")
        ),
        (2, 1, 1),
        "name + fingerprint · entry · lock: {:?}",
        audit
            .records()
            .iter()
            .map(|r| (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.action.as_str()
            ))
            .collect::<Vec<_>>()
    );
}
