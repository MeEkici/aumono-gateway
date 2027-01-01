//! The tests of `listener`, included via `#[path]` in `listener.rs` (`mod tests`; `super::` =
//! `listener`).

use super::*;
use crate::audit::AuditStore;
use crate::decision::GatewayCtx;
use crate::kill_switch::KillSwitch;
use crate::policy_schema::{CheckedPolicy, Policy};
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

// -- Helpers --

fn tmpdir_0700() -> TempDir {
    let dir = crate::test_support::tempdir().expect("tmpdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn test_ctx<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch) -> GatewayCtx<'a> {
    GatewayCtx::at(policy, ks, crate::test_support::decision_time())
}

/// The socket path of a cell from the whole path `sock` ([`SocketPath::for_test`]).
///
/// Fixture trap: a path without a directory or without a file name in UTF-8 panics.
fn socket(sock: &Path) -> SocketPath {
    SocketPath::for_test(
        sock.parent()
            .expect("fixture: the socket path has a directory"),
        sock.file_name()
            .and_then(|name| name.to_str())
            .expect("fixture: the socket path has a file name"),
    )
}

fn test_policy_json(address: &str) -> String {
    format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-28T00:00:00Z" }},
        "subjects": [
            {{ "id": "u_admin", "is_enabled": true }}
        ],
        "roles": [{{ "id": "r_bind", "capability_refs": ["cap_bind"] }}],
        "capabilities": [
            {{
                "id": "cap_bind",
                "action": "gateway.bind",
                "scope": {{ "address": "{address}" }},
                "limits": {{ "max_calls_per_minute": 10 }},
                "ttl_seconds": 0
            }}
        ],
        "bindings": [{{ "subject_id": "u_admin", "role_ids": ["r_bind"], "binding_enabled": true }}],
        "network": {{ "offline_mode": true, "allowlist": [] }},
        "audit": {{}}
    }}"#
    )
}

/// The text of the error `outcome` ends with.
fn refusal_of<T: std::fmt::Debug>(outcome: Result<T, ListenerError>) -> String {
    outcome.expect_err("fixture: it must refuse").to_string()
}

/// A port on 127.0.0.1, reserved for this process (`test_support.rs::reserved_loopback_port`).
fn free_port() -> NonZeroU16 {
    crate::test_support::reserved_loopback_port()
}

/// The records as rows: kind, policy hash, subject, action, decision, reason, detail, reference.
fn bind_trail(audit: &AuditStore) -> Vec<[&str; 8]> {
    audit
        .records()
        .iter()
        .map(|r| {
            [
                r.event_kind.as_str(),
                r.policy_hash.as_str(),
                r.subject_id.as_str(),
                r.action.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
                r.resource_ref.as_str(),
            ]
        })
        .collect()
}

/// The error a bind ends with when the store is full.
const CAP_REACHED: ListenerError =
    ListenerError::Audit(crate::audit::AuditError::RuntimeCapReached);

/// The kinds of the records in their order.
fn trail_kinds(audit: &AuditStore) -> Vec<&str> {
    audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect()
}

// -- peer_uid --

#[test]
fn peer_uid_returns_current_uid() {
    // Both ends belong to this process.
    let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
    let uid = peer_uid(&s1).unwrap();
    let expected_uid = own_uid();
    assert_eq!(
        uid, expected_uid,
        "peer_uid returned {uid}, expected process uid {expected_uid}"
    );
}

/// `peer_uid` returns the uid of the peer and not its pid.
///
/// ⛔ Fixture trap: the cell tells the two apart only if the pid of the test process is not by
/// chance its uid; then the value would still be right, but the cell would check nothing.
#[test]
fn peer_uid_returns_uid_not_pid() {
    let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
    let returned_uid = peer_uid(&s1).unwrap();

    let real_uid = own_uid();

    assert_eq!(
        returned_uid, real_uid,
        "must return uid, got {returned_uid} expected {real_uid}"
    );
}

#[test]
fn peer_uid_both_directions() {
    // Both ends belong to the same process, so both give the same uid.
    let (s1, s2) = std::os::unix::net::UnixStream::pair().unwrap();
    let uid1 = peer_uid(&s1).unwrap();
    let uid2 = peer_uid(&s2).unwrap();
    assert_eq!(uid1, uid2, "peer_uid must be symmetric: {uid1} vs {uid2}");
}

#[test]
fn peer_uid_via_real_socket() {
    // A socket with a path: bind, connect, accept, peer_uid.
    let dir = tmpdir_0700();
    let sock_path = dir.path().join("peer_test.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let _client = crate::test_support::unix_client(&sock_path, std::time::Duration::from_secs(10));
    let (server_stream, _addr) = listener.accept().unwrap();

    let uid = peer_uid(&server_stream).unwrap();
    let expected_uid = own_uid();
    assert_eq!(
        uid, expected_uid,
        "peer_uid on accepted connection returned {uid}, expected {expected_uid}"
    );
}

#[test]
fn format_peer_uid_format() {
    assert_eq!(format_peer_uid(0), "uid:0");
    assert_eq!(format_peer_uid(1000), "uid:1000");
    assert_eq!(format_peer_uid(65534), "uid:65534");
    assert_eq!(format_peer_uid(u32::MAX), format!("uid:{}", u32::MAX));
}

// -- validate_socket_permissions --

/// The uid of the test process.
fn own_uid() -> u32 {
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// The fault with which the simple mode refuses the socket directory `dir` for `uid`, with `dir`
/// spelled as in a socket path ([`SocketPath`]).
fn simple_fault(dir: &Path, uid: u32) -> String {
    match validate_socket_permissions(SocketPath::for_test(dir, "s.sock").dir(), uid) {
        Err(ListenerError::PermissionDenied(msg)) => msg,
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
}

#[test]
fn socket_permissions_0700_ok() {
    let dir = tmpdir_0700();
    assert_eq!(
        validate_socket_permissions(
            SocketPath::for_test(dir.path(), "test.sock").dir(),
            own_uid()
        ),
        Ok(())
    );
}

#[test]
fn socket_permissions_0777_denied() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        simple_fault(dir.path(), own_uid()),
        format!(
            "gateway home has mode 0777, expected 0700: {}",
            dir.path().display()
        )
    );
}

#[test]
fn socket_permissions_0755_denied() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        simple_fault(dir.path(), own_uid()),
        format!(
            "gateway home has mode 0755, expected 0700: {}",
            dir.path().display()
        )
    );
}

#[test]
fn socket_permissions_0750_denied() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        simple_fault(dir.path(), own_uid()),
        format!(
            "gateway home has mode 0750, expected 0700: {}",
            dir.path().display()
        )
    );
}

// 0644 is BELOW 0700: a check for `> 0o700` would accept it, although group and others can read.
#[test]
fn socket_permissions_0644_below_0700_denied() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        simple_fault(dir.path(), own_uid()),
        format!(
            "gateway home has mode 0644, expected 0700: {}",
            dir.path().display()
        )
    );
}

#[test]
fn socket_permissions_nonexistent_dir_denied() {
    assert_eq!(
        simple_fault(Path::new("/nonexistent_dir_xyz"), own_uid()),
        "gateway home does not exist: /nonexistent_dir_xyz"
    );
}

#[test]
fn socket_permissions_parent_not_dir_denied() {
    let dir = crate::test_support::tempdir().unwrap();
    // A file where the directory should be.
    let fake_dir = dir.path().join("fakedir");
    std::fs::write(&fake_dir, "x").unwrap();
    assert_eq!(
        simple_fault(&fake_dir, own_uid()),
        format!("gateway home is not a directory: {}", fake_dir.display())
    );
}

/// The simple mode refuses a socket directory that does not belong to the expected uid. The
/// directory is the temporary one itself: its parents belong to root, so only the last part is
/// foreign.
#[test]
fn socket_permissions_foreign_owner_denied() {
    let dir = tmpdir_0700();
    crate::test_support::assert_parents_belong_to_root(dir.path());
    let own = own_uid();
    let other = own.wrapping_add(1);
    assert_eq!(
        simple_fault(dir.path(), other),
        format!(
            "gateway home is owned by uid {own}, expected uid {other}: {}",
            dir.path().display()
        )
    );
}

// -- set_socket_permissions --

/// The chmod of a missing path fails, and the error comes back.
#[test]
fn set_socket_permissions_nonexistent_path_returns_err() {
    let result = set_socket_permissions(std::path::Path::new("/nonexistent/path.sock"), 0o600);
    assert!(
        result.is_err(),
        "set_permissions on nonexistent path must fail"
    );
}

// -- gateway_bind: denied by the policy --

/// Without a capability for `unix` (only for `127.0.0.1`) the socket is denied, with the reason of
/// the policy. The records: POLICY_DENY and BIND_DENY with the path of the socket, no BIND_INTENT.
/// There is no file.
#[test]
fn bind_deny_no_matching_capability_unix() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the door bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    match gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    ) {
        Err(ListenerError::Denied(reason)) => assert_eq!(reason, "NO_MATCHING_CAPABILITY"),
        other => panic!("expected a policy deny, got {other:?}"),
    }
    let reference = format!("unix:{}", sock.display());
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "",
                "",
            ],
            [
                "BIND_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "step:decide;NO_MATCHING_CAPABILITY",
                reference.as_str(),
            ],
        ]
    );
    assert!(!sock.exists(), "socket must not be created on deny");
    assert!(audit.verify_chain().is_ok());
}

// -- gateway_bind: refused at the permissions, before the decision --

#[test]
fn bind_deny_open_dir_no_decide() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(matches!(result, Err(ListenerError::PermissionDenied(_))));

    // Only BIND_DENY (step:permissions) and NO POLICY_DENY.
    assert_eq!(audit.len(), 1);
    assert_eq!(audit.records()[0].event_kind, "BIND_DENY");
    assert_eq!(
        audit.records()[0].detail,
        refused_dir(dir.path(), "gateway home has mode 0777, expected 0700")
    );
    assert!(!sock.exists());
    assert!(audit.verify_chain().is_ok());
}

/// The detail of `BIND_DENY` when the socket directory `dir` fails with `fault`.
fn refused_dir(dir: &Path, fault: &str) -> String {
    format!(
        "step:permissions;permission denied: {fault}: {}",
        dir.display()
    )
}

/// Nothing is at `path`: no socket, no symlink, no file.
fn assert_no_entry(path: &std::path::Path, what: &str) {
    match std::fs::symlink_metadata(path) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{what}"),
        Ok(meta) => panic!("{what}: found {:?}", meta.file_type()),
    }
}

/// The records of a refusal at the permissions: exactly one BIND_DENY under `policy_hash`, with
/// `step:permissions`, the fault and the socket as the reference.
fn permissions_denial(policy_hash: &str, detail: &str, reference: &str) -> Vec<[String; 8]> {
    vec![[
        "BIND_DENY".to_string(),
        policy_hash.to_string(),
        "u_admin".to_string(),
        "gateway.bind".to_string(),
        "deny".to_string(),
        "PERMISSION_DENIED".to_string(),
        format!("step:permissions;permission denied: {detail}"),
        reference.to_string(),
    ]]
}

/// The records as rows, as in [`bind_trail`], but as owned strings.
fn owned_trail(audit: &AuditStore) -> Vec<[String; 8]> {
    bind_trail(audit)
        .into_iter()
        .map(|row| row.map(str::to_string))
        .collect()
}

/// The simple mode refuses a socket directory that is a symlink, before the decision, and names the
/// fault and the path, even if the target of the symlink has mode 0700 and belongs to the own
/// account. There is no socket.
#[test]
fn bind_simple_denies_a_socket_dir_that_is_a_symlink() {
    let dir = tmpdir_0700();
    let real = dir.path().join("real");
    crate::test_support::create_dir_all_private(&real).expect("fixture: the real directory");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("fixture: the symlink");
    let sock = link.join("s.sock");
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let expected = format!("gateway home is a symbolic link: {}", link.display());
    match gateway_bind(
        "u_admin",
        &socket(&sock),
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    ) {
        Err(ListenerError::PermissionDenied(msg)) => assert_eq!(msg, expected),
        other => panic!("expected the symlink to be refused, got {other:?}"),
    }
    assert_eq!(
        owned_trail(&audit),
        permissions_denial(
            policy.hash(),
            &expected,
            &format!("unix:{}", sock.display())
        )
    );
    assert!(audit.verify_chain().is_ok());
    assert_no_entry(&sock, "no socket behind the symlink");
}

/// The simple mode refuses a socket directory if another account can change one of its parents
/// (writable for the group, without the sticky bit), and names this parent, even if the socket
/// directory itself has mode 0700. There is no socket.
#[test]
fn bind_simple_denies_a_socket_dir_under_a_group_writable_parent() {
    let dir = tmpdir_0700();
    let home = dir.path().join("home");
    crate::test_support::create_dir_all_private(&home).expect("fixture: the socket directory");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770))
        .expect("fixture: the parent opens to its group");
    let sock = home.join("s.sock");
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let uid = own_uid();
    let expected = format!(
        "parent directory {} can be changed by other accounts (owner uid {uid}, mode 0770): {}",
        dir.path().display(),
        home.display()
    );
    match gateway_bind(
        "u_admin",
        &socket(&sock),
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    ) {
        Err(ListenerError::PermissionDenied(msg)) => assert_eq!(msg, expected),
        other => panic!("expected the open parent to be refused, got {other:?}"),
    }
    assert_eq!(
        owned_trail(&audit),
        permissions_denial(
            policy.hash(),
            &expected,
            &format!("unix:{}", sock.display())
        )
    );
    assert!(audit.verify_chain().is_ok());
    assert_no_entry(&sock, "no socket under an open parent");
}

// -- gateway_bind while the kill switch is active --

/// The bind is the start of the daemon's service, and the kill switch does NOT govern it
/// (`decision.rs::BindAsk`, `GOVERNED_BY_KILL_SWITCH = false`). While it is active the listener
/// binds, if the policy allows it as always: the chain has POLICY_ALLOW, BIND_INTENT and
/// BIND_RESULT and NO denial with KILL_SWITCH_ACTIVE.
///
/// ⛔ Do NOT let the kill switch deny it: after a restart no program could reach the daemon, not
/// even to release the kill switch there.
#[test]
fn bind_allowed_under_active_kill_switch() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    let bound = result.expect("the bind must not be governed by the kill switch");
    assert!(sock.exists(), "the socket exists while the listener lives");

    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "KILL_SWITCH_TRIGGERED",
            "POLICY_ALLOW",
            "BIND_INTENT",
            "BIND_RESULT"
        ],
        "the bind trail is complete and carries no deny"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.reason_code == "KILL_SWITCH_ACTIVE"),
        "no KILL_SWITCH_ACTIVE record may be booked for the bind"
    );
    assert!(audit.verify_chain().is_ok());
    drop(bound);
}

/// The counterpart: the bind still needs the policy. Without an enabled binding for the subject it
/// is denied, with the reason of the POLICY (BINDING_DISABLED) and not with KILL_SWITCH_ACTIVE.
/// There is no socket.
#[test]
fn bind_under_active_kill_switch_still_needs_the_capability() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let policy_json =
        test_policy_json("unix").replace("\"binding_enabled\": true", "\"binding_enabled\": false");
    assert!(
        policy_json.contains("\"binding_enabled\": false"),
        "fixture: the binding switch must exist"
    );
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert_eq!(
        refusal_of(result),
        "denied: BINDING_DISABLED",
        "the POLICY denies the bind, not the kill switch"
    );
    let deny = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "BIND_DENY")
        .expect("BIND_DENY present");
    assert_eq!(deny.reason_code, "BINDING_DISABLED");
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.reason_code == "KILL_SWITCH_ACTIVE"),
        "no KILL_SWITCH_ACTIVE record may be booked for the bind"
    );
    assert!(!sock.exists());
    assert!(audit.verify_chain().is_ok());
}

// -- gateway_bind: allowed --

#[test]
fn bind_allow_unix_success() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(result.is_ok());

    assert_eq!(audit.len(), 3);
    assert_eq!(audit.records()[0].event_kind, "POLICY_ALLOW");
    assert_eq!(audit.records()[1].event_kind, "BIND_INTENT");
    let shown = format!("type:unix;path:{}", sock.display());
    assert_eq!(audit.records()[1].detail, shown);
    assert_eq!(audit.records()[2].event_kind, "BIND_RESULT");
    assert_eq!(audit.records()[2].detail, format!("status:success;{shown}"));
    assert!(audit.verify_chain().is_ok());
}

// -- The mode of the socket --

#[test]
fn bind_allow_unix_socket_is_0600() {
    use std::os::unix::fs::MetadataExt;

    let dir = tmpdir_0700();
    let sock = dir.path().join("test.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let _listener = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .unwrap();

    let meta = std::fs::metadata(&sock).unwrap();
    let mode = meta.mode() & 0o777;
    assert_eq!(mode, 0o600, "socket must be 0600, got {mode:#o}");
}

// -- A file left at the path --

#[test]
fn bind_stale_socket_overwritten() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("stale.sock");
    // A file stands in for the socket of a daemon that crashed.
    std::fs::write(&sock, b"stale").unwrap();
    assert!(sock.exists());

    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let bound = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("a stale file must not block the bind");
    assert_eq!(
        trail_kinds(&audit),
        ["POLICY_ALLOW", "BIND_INTENT", "BIND_RESULT"]
    );
    assert_eq!(
        audit.records()[2].detail,
        format!("status:success;type:unix;path:{}", sock.display())
    );
    drop(bound);
}

// -- A denial books neither INTENT nor RESULT --

/// The two refusals of the socket, at the permissions and by the decision, book one BIND_DENY each,
/// with their step and the socket as the reference; the decision books its POLICY_DENY before it.
/// There is no BIND_INTENT and no BIND_RESULT.
#[test]
fn bind_deny_no_intent_no_result() {
    let mut audit = AuditStore::new();
    let policy = Policy::parse_checked(&test_policy_json("127.0.0.1"))
        .expect("fixture: the door bind policy passes the boundary");
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);

    // 1. permissions deny (open dir)
    let dir = crate::test_support::tempdir().expect("tmpdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let sock = dir.path().join("s.sock");
    let open = gateway_bind(
        "u_admin",
        &socket(&sock),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .expect_err("an open directory is refused");

    // 2. decide deny (no matching capability)
    let dir2 = tmpdir_0700();
    let sock2 = dir2.path().join("s.sock");
    gateway_bind(
        "u_admin",
        &socket(&sock2),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .expect_err("no matching capability, no bind");

    let permissions = format!("step:permissions;{open}");
    let open_ref = format!("unix:{}", sock.display());
    let denied_ref = format!("unix:{}", sock2.display());
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "BIND_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "PERMISSION_DENIED",
                permissions.as_str(),
                open_ref.as_str(),
            ],
            [
                "POLICY_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "",
                "",
            ],
            [
                "BIND_DENY",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "deny",
                "NO_MATCHING_CAPABILITY",
                "step:decide;NO_MATCHING_CAPABILITY",
                denied_ref.as_str(),
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());
}

// -- Several binds in one chain --

#[test]
fn mixed_operations_audit_chain_valid() {
    let dir = tmpdir_0700();
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    // 1. Unix allow
    let sock1 = dir.path().join("a.sock");
    gateway_bind(
        "u_admin",
        &socket(&sock1),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .map(drop)
    .expect("u_admin binds");

    // 2. decide deny (unknown subject — valid path, valid dir, no policy match)
    let sock_deny = dir.path().join("denied.sock");
    gateway_bind(
        "nobody",
        &socket(&sock_deny),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .map(drop)
    .expect_err("an unknown subject is denied");

    // 3. Unix allow
    let sock2 = dir.path().join("b.sock");
    gateway_bind(
        "u_admin",
        &socket(&sock2),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .map(drop)
    .expect("u_admin binds");

    // 4. decide deny (ghost user, no policy match)
    let sock3 = dir.path().join("c.sock");
    gateway_bind(
        "ghost",
        &socket(&sock3),
        SocketHardening::Simple,
        &ctx,
        &mut audit,
    )
    .map(drop)
    .expect_err("an unknown subject is denied");

    assert!(audit.verify_chain().is_ok());

    // Kind, decision and reason of each record.
    let events: Vec<(&str, &str, &str)> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.decision.as_str(),
                r.reason_code.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("POLICY_ALLOW", "allow", "CAPABILITY_MATCHED"),
            ("BIND_INTENT", "", ""),
            ("BIND_RESULT", "", ""),
            ("POLICY_DENY", "deny", "SUBJECT_NOT_FOUND"),
            ("BIND_DENY", "deny", "SUBJECT_NOT_FOUND"),
            ("POLICY_ALLOW", "allow", "CAPABILITY_MATCHED"),
            ("BIND_INTENT", "", ""),
            ("BIND_RESULT", "", ""),
            ("POLICY_DENY", "deny", "SUBJECT_NOT_FOUND"),
            ("BIND_DENY", "deny", "SUBJECT_NOT_FOUND"),
        ],
        "expected mixed allow/deny sequence with forensic fields"
    );
}

// -- The directory opens between two binds --

#[test]
fn permission_escalation_detected() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("esc.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let ctx = test_ctx(&policy, &ks);

    // With 0700 the first bind succeeds.
    let result = gateway_bind("u_admin", &addr, SocketHardening::Simple, &ctx, &mut audit);
    assert!(result.is_ok());
    drop(result);

    // With 0755 the next one is refused.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock2 = dir.path().join("esc2.sock");
    let addr2 = socket(&sock2);

    let result2 = gateway_bind("u_admin", &addr2, SocketHardening::Simple, &ctx, &mut audit);
    assert!(
        matches!(result2, Err(ListenerError::PermissionDenied(_))),
        "expected PermissionDenied after escalation, got {:?}",
        result2
    );

    let last = audit.records().last().unwrap();
    assert_eq!(last.event_kind, "BIND_DENY");
    assert_eq!(
        last.detail,
        refused_dir(dir.path(), "gateway home has mode 0755, expected 0700")
    );
    assert!(!sock2.exists());
    assert!(audit.verify_chain().is_ok());

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

// -- The records of a bind in full, and the life of the socket file --

/// The bind of the socket as a whole: the file with mode 0600, and the records with all their
/// fields. The path is in INTENT, in the reference and in RESULT as `sanitize_path_display` shows
/// it.
///
/// ⛔ Fixture trap: the file name MUST carry a character that is written out (U+202E as `\u{202e}`,
/// the path then in quotes). `display()` shows a plain path the same way, and the cell could not
/// tell the two apart. The expected value holds for a temporary directory in printable ASCII
/// without `\` and `"`.
#[test]
fn unix_socket_round_trip_full_audit() {
    use std::os::unix::fs::MetadataExt;

    let dir = tmpdir_0700();
    let sock = dir.path().join("a\u{202E}b.sock");
    let addr = socket(&sock);
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let _listener = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("the socket must bind");

    let meta = std::fs::metadata(&sock).expect("the socket exists");
    assert_eq!(meta.mode() & 0o777, 0o600, "the socket must be 0600");

    let shown = format!("\"{}/a\\u{{202e}}b.sock\"", dir.path().display());
    let intent = format!("type:unix;path:{shown}");
    let reference = format!("unix:{shown}");
    let result = format!("status:success;type:unix;path:{shown}");
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_ALLOW",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "allow",
                "CAPABILITY_MATCHED",
                "capability:cap_bind",
                "",
            ],
            [
                "BIND_INTENT",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "",
                "",
                intent.as_str(),
                reference.as_str(),
            ],
            [
                "BIND_RESULT",
                policy.hash(),
                "",
                "gateway.bind",
                "",
                "",
                result.as_str(),
                "",
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());
}

/// The socket file is there as long as the bound listener lives, and it goes when the listener is
/// dropped.
#[test]
fn bound_listener_drop_removes_its_socket_file() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("drop.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy =
        Policy::parse_checked(&policy_json).expect("fixture: bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let listener = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("fixture: gateway_bind succeeds in simple mode");
    assert!(
        sock.exists(),
        "PAAR: while the listener lives, its socket file exists"
    );

    drop(listener);
    assert!(
        !sock.exists(),
        "socket file must be gone after the listener is dropped"
    );
}

/// The bound socket does not block: without a waiting connection `accept` returns `WouldBlock` at
/// once.
///
/// ⛔ Fixture trap: the check of the flag MUST come before the `accept`; at a blocking socket the
/// `accept` would hold up the cell forever.
#[test]
fn gateway_bind_hands_over_a_non_blocking_socket() {
    use std::os::unix::io::AsRawFd;

    let dir = tmpdir_0700();
    let addr = socket(&dir.path().join("s.sock"));
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let bound = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("the socket must bind");
    let listener = bound.listener();

    // SAFETY: fcntl(F_GETFL) only reads the status flags of an open descriptor of our own; no
    // pointer, and the returned value is checked.
    let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "test: F_GETFL failed");
    assert_ne!(
        flags & libc::O_NONBLOCK,
        0,
        "the socket must not block in accept"
    );
    match listener.accept() {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
        Ok(_) => panic!("no connection was pending"),
    }
}

/// If the bind itself fails, as the path does not fit into `sun_path`, BIND_RESULT `io_error` is
/// booked with its reason, the error is `IoError` with the path before it, and no file is left.
#[test]
fn gateway_bind_books_the_io_error_of_a_socket_path_beyond_sun_path() {
    let dir = tmpdir_0700();
    let sock = dir.path().join(format!("{}.sock", "s".repeat(120)));
    let reason = std::os::unix::net::UnixListener::bind(&sock)
        .expect_err("fixture: the path does not fit into sun_path");
    let policy = Policy::parse_checked(&test_policy_json("unix"))
        .expect("fixture: the socket bind policy passes the boundary");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let refused = gateway_bind(
        "u_admin",
        &socket(&sock),
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .map(drop);
    let said = format!("{}: {reason}", sock.display());
    assert_eq!(refused, Err(ListenerError::IoError(said)));
    let intent = format!("type:unix;path:{}", sock.display());
    let reference = format!("unix:{}", sock.display());
    let result = format!("status:io_error;type:unix;{reason}");
    assert_eq!(
        bind_trail(&audit),
        vec![
            [
                "POLICY_ALLOW",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "allow",
                "CAPABILITY_MATCHED",
                "capability:cap_bind",
                "",
            ],
            [
                "BIND_INTENT",
                policy.hash(),
                "u_admin",
                "gateway.bind",
                "",
                "",
                intent.as_str(),
                reference.as_str(),
            ],
            [
                "BIND_RESULT",
                policy.hash(),
                "",
                "gateway.bind",
                "",
                "",
                result.as_str(),
                "",
            ],
        ]
    );
    assert!(audit.verify_chain().is_ok());
    assert_no_entry(&sock, "a failed bind leaves no file");
}

// -- The whole way: bind with the policy, connect, accept, the uid of the peer from the kernel --

#[test]
fn bind_connect_accept_peer_uid_e2e() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("e2e.sock");
    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let listener = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .unwrap();

    // Blocking, so that the `accept` below waits for the client.
    let unix_listener = listener.listener();
    unix_listener.set_nonblocking(false).unwrap();

    let _client = crate::test_support::unix_client(&sock, std::time::Duration::from_secs(10));

    let (server_stream, _addr) = unix_listener.accept().unwrap();

    let uid = peer_uid(&server_stream).unwrap();
    let expected_uid = own_uid();
    assert_eq!(
        uid, expected_uid,
        "E2E: peer_uid after gateway_bind must be process UID ({expected_uid}), got {uid}"
    );

    assert_eq!(
        format_peer_uid(uid),
        format!("uid:{expected_uid}"),
        "format_peer_uid must produce 'uid:<N>'"
    );
}

// -- A symlink at the path of the socket --
//
// It points to an important file. The bind removes what is left at the path, and that must be the
// symlink and NOT the file behind it; then the socket takes its place. In a directory with mode
// 0700 only the own account and root can put a symlink there.

#[test]
fn bind_stale_symlink_removed_target_survives() {
    let dir = tmpdir_0700();

    let target = dir.path().join("important_file.txt");
    std::fs::write(&target, b"must survive").unwrap();

    let sock = dir.path().join("stale.sock");
    std::os::unix::fs::symlink(&target, &sock).unwrap();
    assert!(sock.exists(), "symlink must resolve to existing target");

    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(
        result.is_ok(),
        "gateway_bind must succeed after removing symlink"
    );

    // The target of the symlink is still there.
    assert!(
        target.exists(),
        "CRITICAL: symlink target was deleted! remove_file must not follow symlinks"
    );
    let content = std::fs::read_to_string(&target).unwrap();
    assert_eq!(content, "must survive", "target content must be intact");

    // The path is no symlink any more.
    let meta = std::fs::symlink_metadata(&sock).unwrap();
    assert!(
        !meta.file_type().is_symlink(),
        "socket path must not be a symlink after bind"
    );
}

// -- A symlink whose target is missing --
//
// ⛔ The bind must remove what is at the path without asking `path.exists()` first: that follows the
// symlink and is false here. The symlink would stay, the bind would fail, and the gateway would not
// start.

#[test]
fn bind_dangling_symlink_removed_gateway_starts() {
    let dir = tmpdir_0700();

    let sock = dir.path().join("dangling.sock");
    std::os::unix::fs::symlink("/nonexistent/target", &sock).unwrap();

    // It IS a symlink, and still `exists()` is false.
    let meta = std::fs::symlink_metadata(&sock).unwrap();
    assert!(meta.file_type().is_symlink(), "must be a symlink");
    assert!(
        !sock.exists(),
        "dangling symlink must report exists()=false"
    );

    let addr = socket(&sock);
    let policy_json = test_policy_json("unix");
    let policy = Policy::parse_checked(&policy_json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();

    let result = gateway_bind(
        "u_admin",
        &addr,
        SocketHardening::Simple,
        &test_ctx(&policy, &ks),
        &mut audit,
    );
    assert!(
        result.is_ok(),
        "gateway_bind must succeed even with dangling symlink (fix: unconditional remove)"
    );

    // Now the socket is at the path.
    assert!(sock.exists(), "socket must exist after bind");
    let meta = std::fs::symlink_metadata(&sock).unwrap();
    assert!(
        !meta.file_type().is_symlink(),
        "socket path must be a real socket, not a symlink"
    );
}

// -- peer_pid, at the end of the client --
//
// Listener and client are in the SAME process, so the kernel gives the client the pid of this
// process, and `std::process::id()` says which one that is. LIMIT: no cell covers a pid of 0; that
// would take a peer in another pid namespace.

#[test]
fn peer_pid_from_client_stream_is_listener_process_pid() {
    let dir = tmpdir_0700();
    let sock = dir.path().join("peerpid.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");

    let client = crate::test_support::unix_client(&sock, std::time::Duration::from_secs(10));
    let _server_side = listener.accept().expect("accept");

    let pid = peer_pid(&client).expect("peer_pid must succeed on live stream");
    assert_eq!(
        pid as u32,
        std::process::id(),
        "SO_PEERCRED of the client stream MUST give the PID of the process that called listen()"
    );
}

/// The text of the error names the error of the kernel.
#[test]
fn peer_error_names_the_os_error() {
    let err = PeerError::Os(std::io::Error::from_raw_os_error(libc::EBADF));
    assert_eq!(
        err.to_string(),
        "peer identity error: Bad file descriptor (os error 9)"
    );
}

/// If SO_PEERCRED fails, `peer_uid` returns the error of the kernel, here at a descriptor that is
/// no socket (ENOTSOCK).
#[test]
fn peer_uid_reports_the_os_error_of_getsockopt() {
    use std::os::unix::io::{FromRawFd, IntoRawFd};

    let dir = tmpdir_0700();
    let file = std::fs::File::create(dir.path().join("f")).expect("fixture: a regular file");
    // SAFETY: `into_raw_fd` gives the descriptor away; from here on it belongs only to the stream,
    // which closes it when dropped.
    let not_a_socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(file.into_raw_fd()) };
    match peer_uid(&not_a_socket) {
        Err(PeerError::Os(e)) => assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK)),
        other => panic!("expected the os error of getsockopt, got {other:?}"),
    }
}

/// The text of each variant of `ListenerError` but `PortInUse`, which
/// `door_bind_on_a_busy_port_books_the_io_error_and_fails` checks.
#[test]
fn listener_error_display_names_each_variant() {
    assert_eq!(
        ListenerError::Denied("NO_MATCHING_CAPABILITY".to_string()).to_string(),
        "denied: NO_MATCHING_CAPABILITY"
    );
    assert_eq!(
        ListenerError::PermissionDenied("socket group does not exist".to_string()).to_string(),
        "permission denied: socket group does not exist"
    );
    assert_eq!(
        ListenerError::IoError("chgrp failed".to_string()).to_string(),
        "io error: chgrp failed"
    );
    assert_eq!(
        CAP_REACHED.to_string(),
        format!(
            "audit error: {}",
            crate::audit::AuditError::RuntimeCapReached
        )
    );
}

// -- emit_bind_event: the chain filters its detail (I-26 class 5, I-44, AUDIT_HMAC_SPEC §6) --

#[test]
fn emit_bind_event_sanitizes_ansi_escape_in_detail() {
    // An escape sequence in the detail does not get into the chain as it is.
    let mut audit = AuditStore::new();
    emit_bind_event(
        &mut audit,
        "ph",
        "u_test",
        BindEvent::Deny,
        AuditDecision::Deny,
        AuditReason::PermissionDenied,
        "\x1b[31mEvil-Path\x1b[0m",
        "",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "BIND_DENY")
        .expect("BIND_DENY audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mEvil-Path0x1b[0m");
}

#[test]
fn emit_bind_event_at_cap_printable_preserved() {
    // At the limit of 512 a printable detail stays as it is (P6, `MATRIX_RULES` §V.16.12).
    let mut audit = AuditStore::new();
    let input = "E".repeat(512);
    emit_bind_event(
        &mut audit,
        "ph",
        "",
        BindEvent::Result,
        AuditDecision::None,
        AuditReason::None,
        &input,
        "",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "BIND_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap for printable");
}

#[test]
fn emit_bind_event_over_cap_truncated_with_marker() {
    // Beyond the limit it is cut and marked.
    let mut audit = AuditStore::new();
    let input = "F".repeat(600);
    emit_bind_event(
        &mut audit,
        "ph",
        "",
        BindEvent::Result,
        AuditDecision::None,
        AuditReason::None,
        &input,
        "",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "BIND_RESULT")
        .expect("event must exist");
    assert_eq!(evt.detail, format!("{}...", "F".repeat(512)));
}

#[test]
fn emit_bind_event_chain_remains_verifiable_after_sanitize() {
    // The hash is that of the filtered detail, so the chain still verifies.
    let mut audit = AuditStore::new();
    emit_bind_event(
        &mut audit,
        "ph",
        "u_test",
        BindEvent::Deny,
        AuditDecision::Deny,
        AuditReason::PermissionDenied,
        "\x1b[31m\x07Attack\x1b[0m",
        "",
    )
    .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}

// -- The hardened mode (I-16) --

#[path = "listener_hardened_tests.rs"]
mod hardened;

// -- The bind of the door --

#[path = "listener_door_tests.rs"]
mod door;

// -- A record of a bind that cannot be booked, and a step that fails --

#[path = "listener_failed_records_tests.rs"]
mod failed_records;

// -- The texts of the errors --

/// `PermissionDenied` and `IoError` both carry paths; each text is pure ASCII and stays as it is
/// when it is filtered again.
///
/// ⛔ Fixture traps:
/// - The path MUST carry a character outside ASCII: only its written-out form (`\u{fc}`) shows that
///   `sanitize_path_display` wrote it, as every filter shows a plain path the same way.
/// - The `IoError` needs the loop of symlinks (ELOOP) in the MIDDLE of the path: as the last part a
///   symlink to itself is there for `symlink_metadata`, and that is no error.
/// - The directory with the umlaut MUST have mode 0700, whatever the umask: it is a parent of the
///   checked paths, and one that is writable for the group would be refused first.
#[test]
fn listener_error_texts_are_ascii_and_stable_at_the_sink() {
    use crate::test_support::{assert_ascii_and_sink_stable, UMLAUT_DIR};
    let dir = tmpdir_0700();
    let umlaut_dir = dir.path().join(UMLAUT_DIR);
    crate::test_support::create_dir_all_private(&umlaut_dir).expect("umlaut dir");

    // (1) PermissionDenied: the socket directory is a FILE, in the simple and in the hardened mode.
    let as_file = umlaut_dir.join("notadir");
    std::fs::write(&as_file, b"x").expect("file");
    let file_parent = SocketPath::for_test(&as_file, "sock");

    // (2) PermissionDenied: another mode than 0700.
    let wrong_mode = umlaut_dir.join("mode");
    std::fs::create_dir(&wrong_mode).expect("dir");
    std::fs::set_permissions(&wrong_mode, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let wide = SocketPath::for_test(&wrong_mode, "sock");

    // (3) IoError: ELOOP on the way to the socket directory.
    let looped = umlaut_dir.join("loop");
    std::os::unix::fs::symlink(&looped, &looped).expect("self-symlink");
    // SAFETY: getgid(2) has no preconditions and cannot fail.
    let gid = unsafe { libc::getgid() };
    let below = looped.join("below");
    let eloop = std::io::Error::from_raw_os_error(libc::ELOOP);

    let shown = sanitize_path_display;
    for (verdict, refusal) in [
        (
            validate_socket_permissions(file_parent.dir(), own_uid()),
            format!(
                "permission denied: gateway home is not a directory: {}",
                shown(&as_file)
            ),
        ),
        (
            validate_socket_dir_hardened(file_parent.dir(), 0, own_uid()),
            format!(
                "permission denied: socket dir parent is not a directory: {}",
                shown(&as_file)
            ),
        ),
        (
            validate_socket_permissions(wide.dir(), own_uid()),
            format!(
                "permission denied: gateway home has mode 0755, expected 0700: {}",
                shown(&wrong_mode)
            ),
        ),
        (
            ensure_hardened_socket_dir(&below, gid),
            format!(
                "io error: cannot inspect socket dir: {eloop} (path: {})",
                shown(&below)
            ),
        ),
    ] {
        let text = refusal_of(verdict);
        assert_eq!(text, refusal);
        assert_ascii_and_sink_stable(&text);
    }

    // (4) A text beyond the limit: only there does filtering again show whether it was filtered
    //     where it was built. A name of 1100 characters cannot be created, so both calls fail at
    //     it.
    let long = umlaut_dir.join("x".repeat(1100));
    let texts = [
        simple_fault(&long, own_uid()),
        match ensure_hardened_socket_dir(&long, gid) {
            Err(ListenerError::IoError(msg)) => msg,
            other => panic!("expected IoError, got: {other:?}"),
        },
    ];
    for text in texts {
        assert!(
            text.len() > 1024,
            "fixture: the text must reach the cap, got {} bytes",
            text.len()
        );
        assert_ascii_and_sink_stable(&text);
    }
}
