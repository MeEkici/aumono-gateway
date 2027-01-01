//! The routes of the administration that write, as module tests: the helpers that several child
//! modules need, and the cell about the session before the body. Included via `#[path]` in
//! `proxy_tests.rs` (`mod admin`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT `proxy`; the
//! code of the program is under `crate::proxy::`. The fixtures of the parent module come through
//! `use super::*`.

use super::*;

// -- Secrets --

#[path = "proxy_admin_secrets_tests.rs"]
mod secrets;

/// The token of the session in these cells.
pub(super) const S3_TOKEN: [u8; 32] = [0x53u8; 32];

/// Sends a request with any method; `secrets` is a `GET`.
pub(super) fn s3_request(
    state: &Arc<ProxyState>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(
        &crate::test_support::http_request(method, path, headers, body),
        Arc::clone(state),
    )
}

/// The chain FROM THE DISK: a second reader of the file judges and not the chain that has written
/// it.
fn s3_chain_on_disk(state: &Arc<ProxyState>) -> KeyedChain {
    KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("the chain must be on the disk after the answer")
}

/// Reads the value from the FILE of the secret store, with a second `FileSecretStore`.
///
/// ⛔ FIXTURE TRAP: the chain handed in MUST be the saved one, as in
/// `f1_daemon_simulation_load_does_not_destroy_audit_history`. A fresh one has no anchor against a
/// rollback (`SECRET_STORE_SPEC` §5.6), so `load` would report a rollback, and what the cell means
/// to check would stay UNCHECKED.
fn s3_read_back(
    state: &Arc<ProxyState>,
    name: &str,
) -> Result<String, crate::secret_store::SecretStoreError> {
    let reader = FileSecretStore::new(&state.admin.state_dir);
    let mut chain = s3_chain_on_disk(state);
    reader
        .load(
            name,
            &crate::secret_store::tests::test_key(),
            &mut chain,
            "uid:reader",
        )
        .map(|v| v.value().expose().to_string())
}

/// The entry is gone, that is `NotFound` and not just any error: with a mere `is_err()` a broken
/// file or a wrong key would count as deleted too.
fn s3_is_gone(state: &Arc<ProxyState>, name: &str) -> bool {
    matches!(
        s3_read_back(state, name),
        Err(crate::secret_store::SecretStoreError::NotFound(_))
    )
}

/// Stores a secret through the route, for a fixture.
///
/// ⛔ NOT through `write_store_file`, which writes past the chain: without an anchor the daemon
/// refuses the file as a rollback, and that would look like a defect of the handler.
fn s3_set(state: &Arc<ProxyState>, bearer: &str, name: &str, value: &str) {
    let body = format!(r#"{{"name":"{name}","value":"{value}"}}"#);
    let resp = s3_request(
        state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", bearer)],
        body.as_bytes(),
    );
    assert_eq!(
        resp.status,
        200,
        "fixture: set {name} must succeed: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

// -- Removing a provider --

#[path = "proxy_admin_provider_remove_tests.rs"]
mod provider_remove;

/// The state for the cells about removing: that of `admin_proxy_state`, with the key of the secret
/// store since the start, PLUS `config.toml` and `policy.json` next to the file of the audit, with
/// the policy anchored (`s4b_state`). Removing needs both files AND the secret store.
fn s4_state(policy: &crate::policy_schema::Policy) -> Arc<ProxyState> {
    s4b_state(policy, &test_config())
}

/// Both files next to the chain but WITHOUT an anchor in it, ONLY for cells about exactly that: an
/// operation on a policy that was never confirmed. Every other cell takes `s4_state` or
/// `s4b_state`, where the policy is anchored, as `init` and `policy confirm` leave it.
fn s4_unanchored_state(
    policy: &crate::policy_schema::Policy,
    config: &GatewayConfig,
) -> Arc<ProxyState> {
    let state = admin_proxy_state();
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    std::fs::write(
        dir.join(crate::cli_util::POLICY_FILE),
        s1_policy_bytes(policy),
    )
    .expect("fixture: policy.json");
    let toml = crate::config::to_toml(config);
    std::fs::write(dir.join(crate::cli_util::CONFIG_FILE), toml).expect("fixture: config.toml");
    Arc::new(state)
}

/// Both files as text: whether they are unchanged is judged by their CONTENT and not by a
/// timestamp.
fn s4_files(state: &Arc<ProxyState>) -> (String, String) {
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent");
    (
        std::fs::read_to_string(dir.join(crate::cli_util::CONFIG_FILE)).expect("config.toml"),
        std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
    )
}

/// The path of `gateway.lock`. ⛔ The name is a LITERAL, as in `s2_archive_dir`: if the program
/// renames the file, the cells fail instead of silently following.
fn s4_lock_path(state: &Arc<ProxyState>) -> std::path::PathBuf {
    state.audit_path.with_file_name("gateway.lock")
}

/// The config from disk, by THE SAME loading as `cmd_remove`. ⛔ It does not search the text of the
/// TOML: that would find a name in a comment or another field too and would not see whether the
/// list of providers is really empty.
fn s4_config(state: &Arc<ProxyState>) -> crate::config::GatewayConfig {
    crate::config::load(
        &state
            .audit_path
            .with_file_name(crate::cli_util::CONFIG_FILE),
    )
    .expect("config.toml stays valid after the write")
}

/// The form that `add` writes PLUS an entry of someone ELSE, which must survive the removing.
///
/// ⛔ WHY IT IS NEEDED: `s1_add_form_policy` REPLACES the list of capabilities, so it only has the
/// two of the provider. A check that the list is empty after the removing would also pass if ALL
/// capabilities were removed instead of those two.
///
/// ⛔ The name of the other entry is `cap_ai` on purpose, a PREFIX of `cap_ai_anthropic`: the names
/// MUST be compared exactly and not by their beginning.
///
/// ⛔ Its action is `gateway.bind` and NOT `ai.request`: after the last destination is removed the
/// policy goes offline, and `Policy::parse` refuses an offline policy with a capability for
/// `ai.request` as contradictory. With such a capability the cell would check a refusal instead of
/// the success.
fn s4_policy_with_foreign_entry() -> crate::policy_schema::Policy {
    let mut policy = s1_add_form_policy();
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_ai".into(),
        action: "gateway.bind".into(),
        // The scope as `gateway init` writes it.
        scope: serde_json::json!({ "address": "unix" }),
        limits: s1_bind_limits(),
        ttl_seconds: 0,
    });
    policy.roles[0].capability_refs.push("cap_ai".into());
    policy
}

/// A policy with EXACTLY TWO of the three entries of a provider: `cap_ai_anthropic` is missing,
/// `cap_egress_anthropic` and `allow_anthropic` are there. The reference in the role goes too, or
/// `Policy::parse` would refuse the policy, which `s1_policy_bytes` checks.
fn s4_partial_policy() -> crate::policy_schema::Policy {
    let mut policy = s1_add_form_policy();
    policy.capabilities.retain(|c| c.id != "cap_ai_anthropic");
    policy.roles[0]
        .capability_refs
        .retain(|r| r != "cap_ai_anthropic");
    policy
}

/// The number of open descriptors of this process that point INTO `dir`; every entry in
/// `/proc/self/fd` is a symlink to its target.
///
/// ⛔ NOT the number of all descriptors: under nextest every cell has a process of its own, but
/// under `cargo test` they run in parallel in one, where that number would include the sockets of
/// other cells, and two changes of others could cancel each other out. So it counts those into the
/// folder of the fixture, which no other cell knows.
fn descriptors_into(dir: &std::path::Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("procfs: /proc/self/fd is readable")
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter(|target| target.starts_with(dir))
        .count()
}

// -- Adding a provider --

#[path = "proxy_admin_provider_add_tests.rs"]
mod provider_add;

/// The policy as `gateway init` leaves it (`cli_init.rs::default_policy`): offline, without a
/// destination, only with `gateway.bind`, and with an ACTIVE binding for the OWN uid, which `add`
/// needs.
///
/// ⛔ WHY NOT `s1_add_form_policy` AS FOR `remove`: `cmd_add` collects the roles of the subject
/// `uid:<getuid()>` and STOPS if there is no active binding. The other fixtures bind `u_admin`, so
/// with them every cell would check that REFUSAL, whatever it means to check (see
/// `cli_provider_tests.rs::seed_provider`).
///
/// ⛔ `cap_bind` has `gateway.bind` and NEVER `ai.request`: `Policy::parse` refuses an OFFLINE
/// policy with such a capability as contradictory, as in `s4_policy_with_foreign_entry`. It is also
/// the entry of someone ELSE that must survive the adding unchanged; without it no cell could tell
/// whether the three were added or the list was written anew.
fn s4b_init_form_policy() -> crate::policy_schema::Policy {
    let subject_id = format!("uid:{}", own_uid());
    let mut policy = test_policy();
    policy.subjects = vec![crate::policy_schema::Subject {
        id: subject_id.clone(),
        is_enabled: true,
    }];
    policy.capabilities = vec![crate::policy_schema::Capability {
        id: "cap_bind".into(),
        action: "gateway.bind".into(),
        scope: serde_json::json!({ "address": "unix" }),
        limits: s1_bind_limits(),
        ttl_seconds: 0,
    }];
    policy.roles[0].capability_refs = vec!["cap_bind".into()];
    policy.bindings = vec![crate::policy_schema::Binding {
        subject_id: subject_id.clone(),
        role_ids: vec![policy.roles[0].id.clone()],
        binding_enabled: true,
    }];
    policy.network.offline_mode = true;
    policy.network.transport = None;
    policy.network.allowlist = vec![];
    // The fixture checks three things itself. If one of them silently went away, the cells on it
    // would check a state that they do not mean.
    assert!(
        policy
            .bindings
            .iter()
            .any(|b| b.subject_id == subject_id && b.binding_enabled),
        "fixture: `add` needs an active binding for {subject_id}"
    );
    assert!(
        policy.network.offline_mode && policy.network.allowlist.is_empty(),
        "fixture: the initial state is offline AND without a target: the switch that `add` makes \
         depends on it"
    );
    assert!(
        !policy.capabilities.iter().any(|c| c.action == "ai.request"),
        "fixture: an offline policy with `ai.request` does not pass `Policy::parse`; the cell \
         would then measure the arm of the rejection"
    );
    policy
}

/// As `s4_state`, with ANY config: `add` tells three states apart (the provider is unknown, only in
/// the config, or complete), and they differ in the CONFIG and not in the policy.
///
/// The policy is ANCHORED in the chain (`s4_anchor_policy_file`), as `init` and `policy confirm`
/// leave it and as every operation on a provider needs it.
pub(super) fn s4b_state(
    policy: &crate::policy_schema::Policy,
    config: &GatewayConfig,
) -> Arc<ProxyState> {
    let state = s4_unanchored_state(policy, config);
    s4_anchor_policy_file(&state);
    state
}

/// A config WITHOUT a provider, as `gateway init` leaves it (`CORE_CHARTA` §4: nothing external is
/// used before it was permitted).
fn s4b_no_provider_config() -> GatewayConfig {
    GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    }
}

/// The path of the FILE of the secret store. Its name is a LITERAL, as in
/// `s4_lock_path`.
fn s4b_secret_file(state: &Arc<ProxyState>) -> std::path::PathBuf {
    state.admin.state_dir.join("secrets.gwss")
}

/// The description of an unknown provider, as the body has it.
///
/// ⛔ ALL EIGHT FIELDS ARE REQUIRED. At the terminal the dialog can OFFER defaults (an empty line
/// means port 443 or the field name `model`), since someone sits there and sees them. At the socket
/// nobody does, and a field that is left out would be a SILENT ASSUMPTION about a destination that
/// is about to get requests.
fn s4b_custom_block(host: &str, port: u16, auth_header: &str) -> String {
    let block = format!(
        r#"{{"host":"{host}","port":{port},"api_path":"/v1/messages",
            "auth_header_name":"{auth_header}","auth_header_prefix":"",
            "version_header_name":"","api_version":"","model_field_name":"model"}}"#
    );
    // The fixture checks itself, since no cell notices a broken block as long as the answer comes
    // BEFORE the body is read (403, 404, 413); later it would look like a defect of the program.
    let parsed: serde_json::Value = serde_json::from_str(&block)
        .expect("fixture: the block of the description MUST be valid JSON");
    assert_eq!(
        parsed.as_object().map(serde_json::Map::len),
        Some(8),
        "fixture: eight fields, all required: a missing one would be accepted at the socket in \
         silence"
    );
    block
}

// -- Failures of the routes that write --

#[path = "proxy_admin_write_failures_tests.rs"]
mod write_failures;

/// Root can write a file with the mode 0400 too, so a cell that depends on a file being read-only
/// would check nothing.
fn s4_skipped_as_root() -> bool {
    if own_uid() == 0 {
        eprintln!("test skipped — running as root, file permissions are ignored");
        return true;
    }
    false
}

fn s4_chmod(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .expect("fixture: metadata")
        .permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms).expect("fixture: chmod");
}

/// The backup of one of the files (`cli_write.rs::backup_path` appends `.bak` to the whole name).
/// It is a LITERAL, so that another way to name it makes the cells fail.
fn s4_backup_of(state: &Arc<ProxyState>, file: &str) -> std::path::PathBuf {
    state.audit_path.with_file_name(format!("{file}.bak"))
}

// -- Messages of the writing --

/// The message if `gateway.lock` is a directory.
fn lock_not_openable() -> String {
    let cause = std::io::Error::from_raw_os_error(libc::EISDIR);
    format!("cannot open gateway.lock: {cause}")
}

/// The message if there is a directory in place of the backup of the policy: only the step, without
/// a reason about undoing it.
fn policy_backup_failed() -> String {
    let cause = std::io::Error::from_raw_os_error(libc::EISDIR);
    format!("backup policy: {cause}")
}

/// The message if the policy with the text `json` does not load.
fn policy_not_loaded(json: &str) -> String {
    let cause = crate::policy_schema::Policy::parse(json).expect_err("fixture: it does not load");
    format!("policy: {cause}")
}

/// The message if the chain at its maximum does not take the anchor, with the reason why the change
/// was undone.
const ANCHOR_AT_THE_MAXIMUM: &str = "audit append failed: audit runtime cap reached, run \
                                     'gateway audit rotate' (ANCHOR_FAILED)";

// -- The verdict of the plan and the preview --

#[path = "proxy_admin_provider_plan_tests.rs"]
mod provider_plan;

// -- Setting a pin --

#[path = "proxy_admin_provider_pin_tests.rs"]
mod provider_pin;

/// A fingerprint in a valid form (64 hex digits, lower case). The value comes from the operator;
/// the route checks its FORM and not where it is from.
fn s5_fp() -> String {
    let fp = "ab".repeat(32);
    assert_eq!(fp.len(), 64, "fixture: 64 hex characters");
    fp
}

/// A policy whose entry `allow_anthropic` has NO pin, as before `gateway pin`. The fixture checks
/// that itself: with a pin the cell about the success would get `already_pinned` and pass without
/// anything being written.
fn s5_unpinned_policy() -> crate::policy_schema::Policy {
    let policy = s1_add_form_policy();
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == "allow_anthropic")
        .expect("fixture: allow_anthropic");
    assert!(
        entry.cert_fingerprints.is_empty(),
        "fixture: the entry MUST start unpinned"
    );
    policy
}

/// The same policy with the destination `127.0.0.1:port` and `allow_non_public_ips`, so no name is
/// resolved. The deadlines are 1 s, so fetching from a port that does not answer ends after a
/// second.
fn s5_local_policy(port: u16) -> crate::policy_schema::Policy {
    let mut policy = s5_unpinned_policy();
    policy.network.allow_non_public_ips = true;
    policy.network.transport = Some(crate::policy_schema::Transport {
        connect_timeout_ms: 1000,
        read_timeout_ms: 1000,
    });
    for entry in &mut policy.network.allowlist {
        if entry.id == "allow_anthropic" {
            entry.host = "127.0.0.1".into();
            entry.port = port;
        }
    }
    policy
}

/// The same policy, but `allow_anthropic` has `s5_fp()` already.
fn s5_pinned_policy() -> crate::policy_schema::Policy {
    let mut policy = s5_unpinned_policy();
    policy
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == "allow_anthropic")
        .expect("fixture: allow_anthropic")
        .cert_fingerprints = vec![s5_fp()];
    policy
}

/// The fingerprints of `allow_anthropic` in the FILE of the policy, read by parsing it and not by
/// searching its text.
fn s5_pins_on_disk(state: &Arc<ProxyState>) -> Vec<String> {
    let (_, policy_json) = s4_files(state);
    let policy =
        crate::policy_schema::Policy::parse(&policy_json).expect("policy.json stays valid");
    policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == "allow_anthropic")
        .expect("allow_anthropic is in the file")
        .cert_fingerprints
        .clone()
}

// -- A policy that is not confirmed --

#[path = "proxy_admin_provider_anchor_tests.rs"]
mod provider_anchor;

/// Anchors the `policy.json` in the chain of the state, by THE SAME fn as `gateway policy confirm`,
/// and saves it. The fixture checks itself: after that the youngest anchor is the hash of the file;
/// otherwise every cell on it would check a state that it does not mean.
fn s4_anchor_policy_file(state: &Arc<ProxyState>) {
    let (_, policy_json) = s4_files(state);
    let mut audit = state.audit.lock().unwrap();
    crate::cli_util::anchor_policy(&policy_json, &mut *audit, "uid:test")
        .expect("fixture: the policy of the file can be anchored");
    audit
        .save_to_file(&state.audit_path)
        .expect("fixture: the chain can be saved");
    let anchor = crate::audit::last_policy_anchor(&audit)
        .expect("fixture: the anchor is readable")
        .expect("fixture: there is an anchor in the chain");
    assert_eq!(
        anchor,
        crate::policy::policy_hash(&policy_json).expect("fixture: the file can be hashed"),
        "FIXTURE CHECKS ITSELF: the newest anchor MUST be the hash of the file"
    );
}

/// Makes the policy one that is not confirmed, and returns the message with which everything that
/// writes refuses it.
///
/// If the chain has an anchor (`anchored`), it changes `policy.json` to another valid policy, with
/// a limit of the first capability raised by one; someone with the same UID could do that without
/// the passphrase. Without an anchor the policy is not confirmed anyway.
///
/// The fixture checks itself: the hash of the file really changes.
fn s4_unconfirmed(state: &Arc<ProxyState>, anchored: bool) -> String {
    if !anchored {
        return NO_ANCHOR.to_string();
    }
    let (_, before) = s4_files(state);
    let mut policy =
        crate::policy_schema::Policy::parse(&before).expect("fixture: policy.json is valid");
    let cap = policy
        .capabilities
        .first_mut()
        .expect("fixture: the policy has a capability");
    cap.limits.max_calls_per_minute += 1;
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent");
    std::fs::write(
        dir.join(crate::cli_util::POLICY_FILE),
        s1_policy_bytes(&policy),
    )
    .expect("fixture: policy.json");
    let (_, after) = s4_files(state);
    assert_ne!(
        crate::policy::policy_hash(&before).expect("fixture: can be hashed before"),
        crate::policy::policy_hash(&after).expect("fixture: can be hashed after"),
        "FIXTURE CHECKS ITSELF: the change MUST turn the hash of the file"
    );
    crate::cli::test_helpers::anchor_mismatch(&before, &after)
}

// -- The door and its destinations --

#[path = "proxy_admin_door_tests.rs"]
mod door;

#[path = "proxy_admin_door_gates_tests.rs"]
mod door_gates;

/// The destination `host:port` of the door in the form that the gateway writes: the subject
/// `proxy`, the role `role_proxy`, its binding, `cap_tunnel_proxy` with the destination, and its
/// entry in the allowlist. The policy goes online.
///
/// Fixture trap: only for a policy in which the subject `proxy` is not set up yet; a second
/// destination would be added to the capability instead.
fn with_tunnel_target(policy: &mut crate::policy_schema::Policy, host: &str, port: u16) {
    let id = format!("tunnel_{host}:{port}");
    policy.subjects.push(crate::policy_schema::Subject {
        id: "proxy".into(),
        is_enabled: true,
    });
    policy.roles.push(crate::policy_schema::Role {
        id: "role_proxy".into(),
        capability_refs: vec!["cap_tunnel_proxy".into()],
    });
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_tunnel_proxy".into(),
        action: "net.tunnel".into(),
        scope: serde_json::json!({ "destinations": [id] }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 600,
            max_payload_bytes: Some(10_000_000_000),
            max_runtime_ms: Some(0),
            max_output_bytes: Some(10_000_000_000),
        },
        ttl_seconds: 0,
    });
    policy.bindings.push(crate::policy_schema::Binding {
        subject_id: "proxy".into(),
        role_ids: vec!["role_proxy".into()],
        binding_enabled: true,
    });
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id,
            host: host.into(),
            port,
            ip_pins: Vec::new(),
            cert_fingerprints: Vec::new(),
        });
    policy.network.offline_mode = false;
}

/// The open door in the form that the gateway writes: the capability to bind 127.0.0.1 in the role
/// of the account, and the check value `check`.
fn with_door(policy: &mut crate::policy_schema::Policy, check: &str) {
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_bind_loopback".into(),
        action: "gateway.bind".into(),
        scope: serde_json::json!({ "address": "127.0.0.1" }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 60,
            max_payload_bytes: None,
            max_runtime_ms: None,
            max_output_bytes: None,
        },
        ttl_seconds: 0,
    });
    policy.roles[0]
        .capability_refs
        .push("cap_bind_loopback".into());
    policy.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: check.into(),
    });
}

/// The config of the cells with an open door: no provider, `door_port` 18080.
fn door_config() -> GatewayConfig {
    GatewayConfig {
        door_port: std::num::NonZeroU16::new(18080),
        ..s4b_no_provider_config()
    }
}

/// As `s4b_state`, but the files are in force, and what their config names is bound, as in a daemon
/// that was started with them.
///
/// Fixture trap: in `s4b_state` the files lie next to the policy in force of `admin_proxy_state`;
/// changing the port needs both to be the same.
fn started_state(policy: &crate::policy_schema::Policy, config: &GatewayConfig) -> Arc<ProxyState> {
    let state = s4b_state(policy, config);
    assert!(
        matches!(
            crate::proxy::reload_policy(&state, "system"),
            crate::proxy::PolicyReloadOutcome::Activated
        ),
        "fixture: the files become the active set"
    );
    bind_as_started(&state, config);
    state
}

/// What `config` names is bound, as in a daemon that was started with it.
///
/// Fixture trap: `s4b_state` binds nothing, and the route for the check value needs the door at the
/// port of the files. Only the state says that the port is bound; nobody listens there.
fn bind_as_started(state: &ProxyState, config: &GatewayConfig) {
    state.admin.door.lock().unwrap().bound = crate::cli_util::Bound::of(config);
}

/// The anchors on disk (`POLICY_UPDATED`): action, detail, reason, resource, subject and the hash
/// of the policy.
fn anchors_on_disk(state: &Arc<ProxyState>) -> Vec<[String; 6]> {
    s3_chain_on_disk(state)
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_UPDATED")
        .map(|r| {
            [
                r.action.clone(),
                r.detail.clone(),
                r.reason_code.clone(),
                r.resource_ref.clone(),
                r.subject_id.clone(),
                r.policy_hash.clone(),
            ]
        })
        .collect()
}

/// The records in memory from the position `from` on: kind, reason, action and detail.
fn door_records_since(state: &Arc<ProxyState>, from: usize) -> Vec<[String; 4]> {
    state.audit.lock().unwrap().records()[from..]
        .iter()
        .map(|r| {
            [
                r.event_kind.clone(),
                r.reason_code.clone(),
                r.action.clone(),
                r.detail.clone(),
            ]
        })
        .collect()
}

/// Whether there is an anchor (`POLICY_UPDATED`) in memory.
fn door_anchor_in_memory(state: &Arc<ProxyState>) -> bool {
    state
        .audit
        .lock()
        .unwrap()
        .records()
        .iter()
        .any(|r| r.event_kind == "POLICY_UPDATED")
}

// -- Settings of the policy --

#[path = "proxy_admin_policy_setting_tests.rs"]
mod policy_setting;

// -- Archives --

#[path = "proxy_admin_archives_tests.rs"]
mod archives;

// -- Passphrase and recovery key --

#[path = "proxy_admin_key_root_tests.rs"]
mod key_root;

/// The detail of the refusal while another run holds `gateway.lock`.
const LOCK_HELD: &str = "gateway lock held by another operation";

// -- All routes with the gate of the session --

/// The place of a route in the table of the cell below; `None` if the gate of the session is not
/// its first step or if it has no body.
///
/// ⛔ It has no default: a new route does not compile until it is placed here.
fn session_body_slot(route: &AdminRoute) -> Option<usize> {
    match route {
        AdminRoute::PolicyConfirm => Some(0),
        AdminRoute::AuditVerify => Some(1),
        AdminRoute::SecretSet => Some(2),
        AdminRoute::SecretDelete => Some(3),
        AdminRoute::ProviderRemove => Some(4),
        AdminRoute::ProviderAdd => Some(5),
        AdminRoute::ProviderPinFetch => Some(6),
        AdminRoute::ProviderPin => Some(7),
        AdminRoute::TunnelAllow => Some(8),
        AdminRoute::TunnelRemove => Some(9),
        AdminRoute::DoorToken => Some(10),
        AdminRoute::DoorPort => Some(11),
        AdminRoute::PolicySetting => Some(12),
        AdminRoute::PassphraseChange => Some(13),
        AdminRoute::RecoveryKeyReplace => Some(14),
        // With the gate of the session, without a body.
        AdminRoute::AuditRotate | AdminRoute::SecretList => None,
        // Without the gate of the session. `KillSwitchRelease` asks for the session itself, only
        // when something is to be released.
        AdminRoute::Status
        | AdminRoute::AuditQuery { .. }
        | AdminRoute::KillSwitchTrigger
        | AdminRoute::KillSwitchRelease
        | AdminRoute::SessionUnlock
        | AdminRoute::PolicyShow
        | AdminRoute::PolicyValidate
        | AdminRoute::PolicyHash
        | AdminRoute::ProviderList
        | AdminRoute::ProviderPreview { .. }
        | AdminRoute::AuditFingerprint
        | AdminRoute::AuditArchives
        | AdminRoute::DoorShow => None,
    }
}

/// Every route with the gate of the session and a body checks the session before the body. With a
/// session the body `not json` gives 400 `InvalidRequest` with a record `INVALID_JSON` at each of
/// them; without a lease and a bearer the same body gives 403 `SessionRequired` with exactly one
/// record `SESSION_REQUIRED` and the `action` of the route. The files do not change.
#[test]
fn admin_session_routes_check_the_session_before_the_body() {
    use AdminRoute as R;
    let routes: [(AdminRoute, &str, &str); 15] = [
        (R::PolicyConfirm, "/admin/policy/confirm", "policy.confirm"),
        (R::AuditVerify, "/admin/audit/verify", "audit.verify"),
        (R::SecretSet, "/admin/secret/set", "secret.set"),
        (R::SecretDelete, "/admin/secret/delete", "secret.delete"),
        (
            R::ProviderRemove,
            "/admin/providers/remove",
            "provider.remove",
        ),
        (R::ProviderAdd, "/admin/providers/add", "provider.add"),
        (
            R::ProviderPinFetch,
            "/admin/providers/pin/fetch",
            "provider.pin_fetch",
        ),
        (R::ProviderPin, "/admin/providers/pin", "provider.pin"),
        (R::TunnelAllow, "/admin/tunnel/allow", "tunnel.allow"),
        (R::TunnelRemove, "/admin/tunnel/remove", "tunnel.remove"),
        (R::DoorToken, "/admin/door/token", "door.token"),
        (R::DoorPort, "/admin/door/port", "door.port"),
        (R::PolicySetting, "/admin/policy/setting", "policy.setting"),
        (
            R::PassphraseChange,
            "/admin/passphrase/change",
            "passphrase.change",
        ),
        (
            R::RecoveryKeyReplace,
            "/admin/recovery-key/replace",
            "recovery_key.replace",
        ),
    ];
    for (slot, (route, path, action)) in routes.into_iter().enumerate() {
        assert_eq!(session_body_slot(&route), Some(slot), "{route:?}");
        for session in [true, false] {
            let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
            let bearer = session.then(|| set_lease(&state, S3_TOKEN));
            let headers: Vec<(&str, &str)> = bearer
                .as_deref()
                .map(|b| vec![("Authorization", b)])
                .unwrap_or_default();
            let before = state.audit.lock().unwrap().len();
            let files_before = s4_files(&state);
            let resp = s3_request(&state, "POST", path, &headers, b"not json");
            let (status, code, reason) = if session {
                (400, "InvalidRequest", "INVALID_JSON")
            } else {
                (403, "SessionRequired", "SESSION_REQUIRED")
            };
            assert_eq!(
                resp.status,
                status,
                "{path}, session {session}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["reason_code"], code, "{path}, session {session}: {v}");
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{path}, session {session}: exactly one record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(
                (
                    last.event_kind.as_str(),
                    last.reason_code.as_str(),
                    last.action.as_str()
                ),
                ("PROXY_REQUEST_DENY", reason, action),
                "{path}, session {session}"
            );
            drop(audit);
            assert_eq!(
                s4_files(&state),
                files_before,
                "{path}, session {session}: no file changed"
            );
        }
    }
}
