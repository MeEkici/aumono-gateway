//! Cells end to end with the built program against a running daemon: here are only the helpers that
//! several children call, and the cell for the ports of the door; the other cells are in the
//! children. Included via `#[path]` in `cli_tests.rs` (`mod daemon_e2e`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`. The guard of the daemon (`DaemonGuard`) and the fixtures of the
//! socket are in the parent module, since other children of it call them too.

use super::*;

// -- The children, by subject --

#[path = "cli_daemon_admin_tests.rs"]
mod admin;

#[path = "cli_daemon_provider_routes_tests.rs"]
mod provider_routes;

#[path = "cli_daemon_provider_cmd_tests.rs"]
mod provider_cmd;

#[path = "cli_daemon_reanchor_tests.rs"]
mod reanchor;

#[path = "cli_daemon_reload_tests.rs"]
mod reload;

#[path = "cli_daemon_confirm_tests.rs"]
mod confirm;

#[path = "cli_daemon_door_tests.rs"]
mod door;

#[path = "cli_daemon_door_caller_tests.rs"]
mod door_caller;

#[path = "cli_daemon_door_cmd_tests.rs"]
mod door_cmd;

#[path = "cli_daemon_door_routes_tests.rs"]
mod door_routes;

#[path = "cli_daemon_start_tests.rs"]
mod start;

#[path = "cli_daemon_boot_tests.rs"]
mod boot;

#[path = "cli_daemon_output_tests.rs"]
mod output;

// -- Helpers that several children call --

/// Changes the `policy.json` of a home so that it stays valid (a limit of the first capability goes
/// up by one), which is what someone without the passphrase can do on the file system; returns the
/// new content. The fixture checks itself: the hash of the file really changes.
fn tamper_policy_file(home: &std::path::Path) -> String {
    let path = home.join(POLICY_FILE);
    let before = std::fs::read_to_string(&path).expect("policy.json is readable");
    let mut policy = crate::policy_schema::Policy::parse(&before).expect("policy.json is valid");
    policy
        .capabilities
        .first_mut()
        .expect("fixture: the policy has a capability")
        .limits
        .max_calls_per_minute += 1;
    let after = serde_json::to_string_pretty(&policy).expect("the policy serializes");
    crate::policy_schema::Policy::parse(&after).expect("fixture: the change stays valid");
    std::fs::write(&path, &after).expect("policy.json is writable");
    assert_ne!(
        crate::policy::policy_hash(&before).expect("can be hashed before"),
        crate::policy::policy_hash(&after).expect("can be hashed after"),
        "FIXTURE CHECKS ITSELF: the change MUST turn the hash of the file"
    );
    after
}

/// What `reload` reports when the daemon took over the confirmed policy.
const POLICY_RELOADED: &str = "policy reloaded — the new rules are in effect.\n";

/// Corrupts the saved chain at its last record (one character in `detail`), so the next start
/// archives it as corrupted and begins anew: the new chain then has no anchor for the secret store.
/// The fixture checks itself: the file has to differ afterwards, or the cell would measure a start
/// with an intact chain.
fn corrupt_last_audit_record(home: &std::path::Path) {
    let path = home.join(AUDIT_FILE);
    let before = std::fs::read_to_string(&path).expect("audit.json is readable");
    let mut lines: Vec<&str> = before.lines().filter(|l| !l.trim().is_empty()).collect();
    let last = lines.pop().expect("the chain has records");
    let corrupted = last.replacen("\"detail\":\"", "\"detail\":\"x", 1);
    assert_ne!(
        corrupted, last,
        "fixture: the last record has a detail field"
    );
    let mut after = lines.join("\n");
    after.push('\n');
    after.push_str(&corrupted);
    after.push('\n');
    assert_ne!(after, before, "FIXTURE CHECKS ITSELF: the chain is changed");
    std::fs::write(&path, after).expect("audit.json is writable");
}

/// The value of the field `name` in a `detail` of the form `a:1;b:2`; the first one counts.
fn field<'d>(detail: &'d str, name: &str) -> Option<&'d str> {
    detail
        .split(';')
        .find_map(|part| part.strip_prefix(name)?.strip_prefix(':'))
}

/// The name that the kernel shows for this test process, which starts the programs of the cells.
fn own_name() -> String {
    std::fs::read_to_string("/proc/self/comm")
        .expect("fixture: the own name")
        .trim_end()
        .to_string()
}

/// Puts a directory in the place of the lock file of the audit chain, so the lock cannot be opened
/// any more.
fn make_audit_lock_unopenable(home: &std::path::Path) {
    let lock_path = home.join(AUDIT_FILE).with_extension("json.lock");
    std::fs::remove_file(&lock_path).expect("fixture: the lock file exists after the first look");
    std::fs::create_dir(&lock_path).expect("fixture: a directory in place of the lock file");
}

// -- Helpers of the door --

/// The credentials of the cells of the door. The door hashes what follows `Basic `, with its port
/// in front and without decoding it, so any string will do. None of them is anywhere else: a match
/// in the output or the chain can only come from the credential. `DOOR_NEXT_CREDENTIAL` fits the
/// check value of a later policy.
const DOOR_CREDENTIAL: &str = "ZTJlLWRvb3ItY3JlZGVudGlhbC1hY2NlcHRlZA";
const DOOR_WRONG_CREDENTIAL: &str = "ZTJlLWRvb3ItY3JlZGVudGlhbC1yZWZ1c2Vk";
const DOOR_NEXT_CREDENTIAL: &str = "e2e-door-credential-of-the-next-policy";

/// The check value of a credential at the door on `port`: SHA-256 of `<port>:<credential>`, lower
/// case hex.
fn door_check_value(port: u16, credential: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("{port}:{credential}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The policy of a daemon with a door, checked by the real `Policy::parse`: the account of the test
/// binds the socket and, with `loopback`, the door; the subject `proxy` tunnels to
/// `127.0.0.1:<target>`; `check` is the check value of the door (`None`: no `network.door`).
fn door_policy_json(target: u16, loopback: bool, check: Option<&str>) -> String {
    let uid = crate::cli_util::process_uid();
    let (owner_caps, loopback_cap) = if loopback {
        (
            r#""cap_bind", "cap_bind_loopback""#,
            r#", {
                "id": "cap_bind_loopback", "action": "gateway.bind",
                "scope": { "address": "127.0.0.1" },
                "limits": { "max_calls_per_minute": 60 },
                "ttl_seconds": 0
            }"#,
        )
    } else {
        (r#""cap_bind""#, "")
    };
    let door = match check {
        Some(value) => format!(r#", "door": {{ "token_sha256": "{value}" }}"#),
        None => String::new(),
    };
    let json = format!(
        r#"{{
        "policy_version": "1",
        "metadata": {{ "created_at": "2026-01-01T00:00:00Z" }},
        "subjects": [
            {{ "id": "uid:{uid}", "is_enabled": true }},
            {{ "id": "proxy", "is_enabled": true }}
        ],
        "roles": [
            {{ "id": "r_owner", "capability_refs": [{owner_caps}] }},
            {{ "id": "role_proxy", "capability_refs": ["cap_tunnel_proxy"] }}
        ],
        "capabilities": [
            {{
                "id": "cap_bind", "action": "gateway.bind",
                "scope": {{ "address": "unix" }},
                "limits": {{ "max_calls_per_minute": 60 }},
                "ttl_seconds": 0
            }}{loopback_cap},
            {{
                "id": "cap_tunnel_proxy", "action": "net.tunnel",
                "scope": {{ "destinations": ["tunnel_127.0.0.1:{target}"] }},
                "limits": {{ "max_calls_per_minute": 600, "max_payload_bytes": 1073741824, "max_runtime_ms": 0, "max_output_bytes": 1073741824 }},
                "ttl_seconds": 0
            }}
        ],
        "bindings": [
            {{ "subject_id": "uid:{uid}", "role_ids": ["r_owner"], "binding_enabled": true }},
            {{ "subject_id": "proxy", "role_ids": ["role_proxy"], "binding_enabled": true }}
        ],
        "network": {{ "offline_mode": false, "allow_non_public_ips": true, "allowlist": [
            {{ "id": "tunnel_127.0.0.1:{target}", "host": "127.0.0.1", "port": {target}, "ip_pins": [], "cert_fingerprints": [] }}
        ]{door} }},
        "audit": {{}}
    }}"#
    );
    crate::policy_schema::Policy::parse(&json).expect("fixture: the door policy must parse");
    json
}

/// Sets up an initialized `home` for a daemon with a door: writes the policy, anchors it with the
/// real command, and puts `door_port` into the config. The fixture checks itself: afterwards the
/// config loads with exactly this port.
fn seed_door(home: &std::path::Path, policy_json: &str, door_port: u16) {
    std::fs::write(home.join("policy.json"), policy_json).expect("fixture: write the door policy");
    e2e_confirm_policy(home, "test-passphrase-ok");
    let path = home.join(CONFIG_FILE);
    let mut cfg = crate::config::load(&path).expect("fixture: config must load");
    cfg.door_port = std::num::NonZeroU16::new(door_port);
    let toml = crate::config::to_toml(&cfg);
    crate::persist::atomic_write(&path, toml.as_bytes()).expect("fixture: config must be written");
    let reloaded = crate::config::load(&path).expect("fixture: config must reload");
    assert_eq!(
        reloaded.door_port.map(std::num::NonZeroU16::get),
        Some(door_port),
        "fixture: the config must carry the door port"
    );
}

/// A port on 127.0.0.1 for the door, reserved for this process
/// (`test_support.rs::reserved_loopback_port`).
fn free_door_port() -> u16 {
    crate::test_support::reserved_loopback_port().get()
}

/// A client at the door with a time limit of 10 s for each read and write.
fn door_client(port: u16) -> std::net::TcpStream {
    crate::test_support::tcp_client(("127.0.0.1", port), std::time::Duration::from_secs(10))
}

/// A `CONNECT` head for `127.0.0.1:<target>` with a `Basic` credential.
fn door_connect_head(target: u16, credential: &str) -> Vec<u8> {
    format!(
        "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
    )
    .into_bytes()
}

/// The answers of the door to `n` connections that each send `request`: first all of them connect
/// and send, then each answer is read, since the door accepts the waiting connections in one go. An
/// empty `request` sends nothing.
fn door_answers(
    door_port: u16,
    request: &[u8],
    n: usize,
) -> Vec<crate::test_support::HttpTestResponse> {
    use std::io::Write;

    let mut clients: Vec<std::net::TcpStream> = (0..n).map(|_| door_client(door_port)).collect();
    for client in &mut clients {
        client
            .write_all(request)
            .expect("fixture: send to the door");
    }
    clients
        .iter_mut()
        .map(|client| {
            crate::test_support::http_read_connect_response(client).expect("the door answers")
        })
        .collect()
}

/// `n` tunnels through the door to the target `127.0.0.1:<target>`, each acknowledged by the door;
/// as in `door_answers`, first all of them connect and send.
fn open_door_tunnels(
    door_port: u16,
    target: u16,
    credential: &str,
    n: usize,
) -> Vec<std::net::TcpStream> {
    use std::io::{Read, Write};

    let mut tunnels: Vec<std::net::TcpStream> = (0..n).map(|_| door_client(door_port)).collect();
    for tunnel in &mut tunnels {
        tunnel
            .write_all(&door_connect_head(target, credential))
            .expect("fixture: send the credential");
    }
    for tunnel in &mut tunnels {
        let mut ack = [0u8; 39];
        tunnel
            .read_exact(&mut ack)
            .expect("the door acknowledges the tunnel");
        assert_eq!(
            &ack,
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            "{}",
            String::from_utf8_lossy(&ack)
        );
    }
    tunnels
}

/// The number of records that the running daemon knows (`GET /admin/audit/fingerprint`).
fn live_records(home: &std::path::Path) -> u64 {
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/admin/audit/fingerprint", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "fixture: fingerprint: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.json()["body"]["records"]
        .as_u64()
        .expect("fixture: records in the fingerprint")
}

/// A port for the door is below `ip_local_port_range`, so no `bind(…:0)` gets it, and it stays
/// reserved for this process: two draws give two ports.
#[test]
fn door_ports_lie_below_the_ephemeral_range_and_are_held_apart() {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("fixture: the ephemeral port range reads");
    let low: u16 = range
        .split_whitespace()
        .next()
        .and_then(|low| low.parse().ok())
        .expect("fixture: the ephemeral port range starts with a port");
    let (first, second) = (free_door_port(), free_door_port());
    assert!(
        first < low && second < low,
        "the door ports {first} and {second} lie below {low}"
    );
    assert_ne!(first, second, "two draws give two ports");
}

/// Sets up `home` with a confirmed policy that allows destinations on 127.0.0.1, where the echo
/// servers are.
fn home_for_local_targets(home: &std::path::Path) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let policy_path = home.join(POLICY_FILE);
    let mut policy: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&policy_path).expect("fixture: the policy reads"),
    )
    .expect("fixture: the policy is JSON");
    policy["network"]["allow_non_public_ips"] = serde_json::json!(true);
    std::fs::write(
        &policy_path,
        serde_json::to_string_pretty(&policy).expect("fixture: the policy serializes"),
    )
    .expect("fixture: write the policy");
    e2e_confirm_policy(home, "test-passphrase-ok");
}

/// The token of the proxy setting that a command of the door shows on stdout.
fn shown_door_token(stdout: &str, door_port: u16) -> String {
    let suffix = format!("@127.0.0.1:{door_port}");
    stdout
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("HTTPS_PROXY=http://gateway:"))
        .and_then(|rest| rest.strip_suffix(suffix.as_str()))
        .unwrap_or_else(|| panic!("the proxy setting: {stdout}"))
        .to_string()
}

/// The credential `gateway:<token>` as the value for `Basic`, encoded with the implementation of
/// the cells.
fn door_credential(token: &str) -> String {
    crate::test_support::reference_base64(format!("gateway:{token}").as_bytes())
}
