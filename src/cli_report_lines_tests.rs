//! The lines of the start report and of the confirmation: the destinations (DNS, pinned, tunnel),
//! the ids of the destinations for `net.tunnel`, the overview and the whole policy before
//! `policy confirm`, and the start report itself, with one line for each value and with paths and
//! values sanitized. Included via `#[path]` in `cli_tests.rs` (`mod report_lines`). ⛔ PATH TRAP:
//! `super::` is `cli::tests` here, NOT `cli`.

use super::*;

fn make_entry(host: &str, pins: &[&str]) -> crate::policy_schema::AllowlistEntry {
    crate::policy_schema::AllowlistEntry {
        id: format!("dst_{host}"),
        host: host.into(),
        port: 443,
        ip_pins: pins.iter().map(|s| (*s).into()).collect(),
        cert_fingerprints: vec![],
    }
}

#[test]
fn destinations_label_offline_returns_none() {
    // Offline there is no egress, so there is nothing to show.
    let entries = vec![make_entry("api.anthropic.com", &[])];
    assert_eq!(
        destinations_label(&entries, true, &std::collections::HashSet::new()),
        None
    );
}

#[test]
fn destinations_label_empty_allowlist() {
    // Online with an empty allowlist: "0".
    assert_eq!(
        destinations_label(&[], false, &std::collections::HashSet::new()),
        Some("0".into())
    );
}

#[test]
fn destinations_label_all_dns() {
    // All destinations without IP pins: DNS+TLS.
    let entries = vec![
        make_entry("api.anthropic.com", &[]),
        make_entry("api.openai.com", &[]),
    ];
    assert_eq!(
        destinations_label(&entries, false, &std::collections::HashSet::new()),
        Some("2 (DNS+TLS)".into())
    );
}

#[test]
fn destinations_label_all_pinned() {
    // All destinations with IP pins: IP-pinned+TLS.
    let entries = vec![
        make_entry("server.internal", &["10.0.1.50"]),
        make_entry("db.internal", &["10.0.1.51", "10.0.1.52"]),
    ];
    assert_eq!(
        destinations_label(&entries, false, &std::collections::HashSet::new()),
        Some("2 (IP-pinned+TLS)".into())
    );
}

#[test]
fn destinations_label_mixed() {
    // Some without pins and one with a pin.
    let entries = vec![
        make_entry("api.anthropic.com", &[]),
        make_entry("api.openai.com", &[]),
        make_entry("server.internal", &["10.0.1.50"]),
    ];
    assert_eq!(
        destinations_label(&entries, false, &std::collections::HashSet::new()),
        Some("3 (2 DNS+TLS, 1 IP-pinned+TLS)".into())
    );
}

#[test]
fn destinations_label_single_dns() {
    // A single entry without pins.
    let entries = vec![make_entry("api.anthropic.com", &[])];
    assert_eq!(
        destinations_label(&entries, false, &std::collections::HashSet::new()),
        Some("1 (DNS+TLS)".into())
    );
}

#[test]
fn destinations_label_single_pinned() {
    // A single entry with a pin.
    let entries = vec![make_entry("server.internal", &["10.0.1.50"])];
    assert_eq!(
        destinations_label(&entries, false, &std::collections::HashSet::new()),
        Some("1 (IP-pinned+TLS)".into())
    );
}

#[test]
fn destinations_label_offline_with_entries_still_none() {
    // Offline with entries of both kinds: `None` all the same.
    let entries = vec![
        make_entry("api.anthropic.com", &[]),
        make_entry("server.internal", &["10.0.1.50"]),
    ];
    assert_eq!(
        destinations_label(&entries, true, &std::collections::HashSet::new()),
        None
    );
}

#[test]
fn destinations_label_names_a_tunnel_entry_without_tls() {
    // A destination that a capability for `net.tunnel` names has no promise about TLS, not even
    // with IP pins.
    let tunnel_ids = std::collections::HashSet::from(["dst_tool.example"]);
    let entries = vec![make_entry("tool.example", &[])];
    assert_eq!(
        destinations_label(&entries, false, &tunnel_ids),
        Some("1 (tunnel)".into())
    );
    let pinned = vec![make_entry("tool.example", &["10.0.1.50"])];
    assert_eq!(
        destinations_label(&pinned, false, &tunnel_ids),
        Some("1 (tunnel)".into())
    );
}

#[test]
fn destinations_label_counts_tunnel_entries_apart_from_dns_and_pinned() {
    let tunnel_ids = std::collections::HashSet::from(["dst_tool.example"]);
    let three = vec![
        make_entry("api.anthropic.com", &[]),
        make_entry("server.internal", &["10.0.1.50"]),
        make_entry("tool.example", &[]),
    ];
    assert_eq!(
        destinations_label(&three, false, &tunnel_ids),
        Some("3 (1 DNS+TLS, 1 IP-pinned+TLS, 1 tunnel)".into())
    );
    let two = vec![
        make_entry("api.anthropic.com", &[]),
        make_entry("tool.example", &[]),
    ];
    assert_eq!(
        destinations_label(&two, false, &tunnel_ids),
        Some("2 (1 DNS+TLS, 1 tunnel)".into())
    );
}

#[test]
fn tunnel_destination_ids_are_what_net_tunnel_names_and_nothing_else() {
    // The class depends on the capability and not on the prefix: `net.tunnel` can name an entry
    // without `tunnel_`, and `net.egress.request` one with it. A capability for `net.tunnel`
    // without a role counts too; an entry that no capability names does not.
    let mut v: serde_json::Value = serde_json::from_str(&test_online_policy()).unwrap();
    let call_limit = v["capabilities"][0]["limits"].clone();
    let exec_limits = serde_json::json!({
        "max_calls_per_minute": 10,
        "max_payload_bytes": 1024,
        "max_runtime_ms": 1000,
        "max_output_bytes": 1024
    });
    let allowlist = v["network"]["allowlist"].as_array_mut().unwrap();
    for (id, host) in [
        ("tunnel_a.example:443", "a.example"),
        ("allow_x", "x.example"),
        ("tunnel_b.example:443", "b.example"),
        ("allow_y", "y.example"),
    ] {
        allowlist.push(serde_json::json!({
            "id": id, "host": host, "port": 443, "ip_pins": []
        }));
    }
    let capabilities = v["capabilities"].as_array_mut().unwrap();
    for (id, action, scope, limits) in [
        (
            "cap_tunnel",
            "net.tunnel",
            serde_json::json!({ "destinations": ["tunnel_a.example:443", "allow_x"] }),
            &exec_limits,
        ),
        (
            "cap_egress",
            "net.egress.request",
            serde_json::json!({ "destinations": ["tunnel_b.example:443"] }),
            &call_limit,
        ),
        (
            "cap_ai",
            "ai.request",
            serde_json::json!({ "providers": ["x"], "models": ["*"] }),
            &exec_limits,
        ),
        (
            "cap_tunnel_unbound",
            "net.tunnel",
            serde_json::json!({ "destinations": ["allow_y"] }),
            &exec_limits,
        ),
    ] {
        capabilities.push(serde_json::json!({
            "id": id, "action": action, "scope": scope, "limits": limits, "ttl_seconds": 0
        }));
    }
    v["roles"][0]["capability_refs"] =
        serde_json::json!(["cap_bind", "cap_tunnel", "cap_egress", "cap_ai"]);
    let policy = crate::policy_schema::Policy::parse_checked(&v.to_string())
        .expect("fixture: the policy loads");
    assert_eq!(
        tunnel_destination_ids(&policy),
        std::collections::HashSet::from(["tunnel_a.example:443", "allow_x", "allow_y"])
    );
}

/// Without the parts of the door the overview of `policy confirm` says "not set" for `network.door`
/// and 0 for both numbers, since the bind to `unix` does not count; with a check value it says
/// "set". Every value begins in column 30.
#[test]
fn policy_to_confirm_lines_name_a_policy_without_the_door_parts() {
    let policy = crate::policy_schema::Policy::parse(&test_online_policy())
        .expect("fixture: the policy loads");
    let lines = policy_to_confirm_lines(&policy);
    assert_eq!(
        lines,
        [
            "policy to be confirmed:",
            "  offline_mode:              false",
            "  allow_non_public_ips:      false",
            "  require_cert_fingerprints: false",
            "  allowlist entries:         1 (1 without cert-pinning)",
            "  network.door:              not set",
            "  gateway.bind 127.0.0.1:    0",
            "  net.tunnel destinations:   0",
        ]
    );
    for line in &lines[1..] {
        assert!(
            line[..29].ends_with(' ') && !line[29..].starts_with(' '),
            "{line:?}"
        );
    }
    let mut v: serde_json::Value = serde_json::from_str(&test_online_policy()).unwrap();
    v["network"]["door"] = serde_json::json!({ "token_sha256": "ab".repeat(32) });
    let policy = crate::policy_schema::Policy::parse(&v.to_string())
        .expect("fixture: the policy with a check value loads");
    assert_eq!(
        policy_to_confirm_lines(&policy)[5],
        "  network.door:              set"
    );
}

/// The whole policy before the confirmation is sanitized for the terminal: a BiDi character in the
/// address of a bind, whose text the load does not check, appears as `0xNN` and never raw; the
/// check value of the door is shown only as `set`.
/// Fixture trap: the character gets into the policy only after the load.
#[test]
fn policy_in_full_lines_filter_every_value_and_hide_the_door_check_value() {
    let mut v: serde_json::Value = serde_json::from_str(&test_online_policy()).unwrap();
    v["network"]["door"] = serde_json::json!({ "token_sha256": "ab".repeat(32) });
    let mut policy = crate::policy_schema::Policy::parse(&v.to_string())
        .expect("fixture: the policy with a check value loads");
    policy.capabilities[0].scope = serde_json::json!({ "address": "a\u{202e}b" });
    let lines = policy_in_full_lines(&policy);
    assert_eq!(lines[0], "the policy in full:");
    let text = lines.join("\n");
    let has = |want: &str| {
        lines
            .iter()
            .any(|line| line.trim().trim_end_matches(',') == want)
    };
    assert!(has(r#""address": "a0xe20x800xaeb""#), "{text}");
    assert!(!text.contains('\u{202e}'), "a raw BiDi character: {text:?}");
    assert!(has(r#""door": "set""#), "{text}");
    assert!(
        !text.contains(&"ab".repeat(32)),
        "the check value is shown: {text}"
    );
}

/// Each switch and the numbers of the allowlist have a line of their own: another switch changes
/// only its line, one more pinned entry only the numbers.
/// Fixture trap: the switches are changed in the loaded value, since `require_cert_fingerprints`
/// with an entry without a fingerprint does not load.
#[test]
fn policy_to_confirm_lines_name_each_switch_and_count_on_its_own_line() {
    let policy = crate::policy_schema::Policy::parse(&test_online_policy())
        .expect("fixture: the policy loads");
    let base = policy_to_confirm_lines(&policy);
    let changed = |change: fn(&mut crate::policy_schema::Network)| {
        let mut policy = policy.clone();
        change(&mut policy.network);
        policy_to_confirm_lines(&policy)
    };
    let with_line = |index: usize, line: &str| {
        let mut lines = base.clone();
        lines[index] = line.to_string();
        lines
    };
    assert_eq!(
        changed(|network| network.offline_mode = true),
        with_line(1, "  offline_mode:              true")
    );
    assert_eq!(
        changed(|network| network.allow_non_public_ips = true),
        with_line(2, "  allow_non_public_ips:      true")
    );
    assert_eq!(
        changed(|network| network.require_cert_fingerprints = true),
        with_line(3, "  require_cert_fingerprints: true")
    );
    assert_eq!(
        changed(|network| {
            let mut pinned = network.allowlist[0].clone();
            pinned.id = "allow_pinned".to_string();
            pinned.cert_fingerprints = vec!["ab".repeat(32)];
            network.allowlist.push(pinned);
        }),
        with_line(4, "  allowlist entries:         2 (1 without cert-pinning)")
    );
}

/// The overview counts every capability `gateway.bind` with the address of the door; another
/// address, also `localhost`, and another action do not count.
/// Fixture trap: an address with another action does not load, so that case exists only in the
/// loaded value.
#[test]
fn policy_to_confirm_lines_count_each_gateway_bind_on_the_door_address() {
    let mut v: serde_json::Value = serde_json::from_str(&test_online_policy()).unwrap();
    let limits = v["capabilities"][0]["limits"].clone();
    let capabilities = v["capabilities"].as_array_mut().unwrap();
    for (id, address) in [
        ("cap_door_a", "127.0.0.1"),
        ("cap_door_b", "127.0.0.1"),
        ("cap_named", "localhost"),
    ] {
        capabilities.push(serde_json::json!({
            "id": id, "action": "gateway.bind", "scope": { "address": address },
            "limits": limits, "ttl_seconds": 0
        }));
    }
    let mut policy =
        crate::policy_schema::Policy::parse(&v.to_string()).expect("fixture: the policy loads");
    let bind_line =
        |policy: &crate::policy_schema::Policy| policy_to_confirm_lines(policy)[6].clone();
    assert_eq!(bind_line(&policy), "  gateway.bind 127.0.0.1:    2");
    policy.capabilities[1].action = "net.egress.request".to_string();
    assert_eq!(bind_line(&policy), "  gateway.bind 127.0.0.1:    1");
    policy.capabilities[2].scope = serde_json::json!({ "address": "127.0.0.2" });
    assert_eq!(bind_line(&policy), "  gateway.bind 127.0.0.1:    0");
}

/// The overview counts every id that a capability for `net.tunnel` names once, and nothing that
/// only `net.egress.request` names: the same number as in `tunnel_destination_ids` after the load.
#[test]
fn policy_to_confirm_lines_count_each_net_tunnel_destination_once() {
    let mut v: serde_json::Value = serde_json::from_str(&test_online_policy()).unwrap();
    let call_limit = v["capabilities"][0]["limits"].clone();
    let exec_limits = serde_json::json!({
        "max_calls_per_minute": 10,
        "max_payload_bytes": 1024,
        "max_runtime_ms": 1000,
        "max_output_bytes": 1024
    });
    let allowlist = v["network"]["allowlist"].as_array_mut().unwrap();
    for (id, host) in [
        ("tunnel_a.example:443", "a.example"),
        ("tunnel_b.example:443", "b.example"),
        ("allow_x", "x.example"),
        ("allow_y", "y.example"),
    ] {
        allowlist.push(serde_json::json!({
            "id": id, "host": host, "port": 443, "ip_pins": []
        }));
    }
    let capabilities = v["capabilities"].as_array_mut().unwrap();
    for (id, action, destinations, limits) in [
        (
            "cap_tunnel_ab",
            "net.tunnel",
            serde_json::json!(["tunnel_a.example:443", "tunnel_b.example:443"]),
            &exec_limits,
        ),
        (
            "cap_tunnel_a",
            "net.tunnel",
            serde_json::json!(["tunnel_a.example:443"]),
            &exec_limits,
        ),
        (
            "cap_egress_xy",
            "net.egress.request",
            serde_json::json!(["allow_x", "allow_y"]),
            &call_limit,
        ),
    ] {
        capabilities.push(serde_json::json!({
            "id": id, "action": action, "scope": { "destinations": destinations },
            "limits": limits, "ttl_seconds": 0
        }));
    }
    let checked = crate::policy_schema::Policy::parse_checked(&v.to_string())
        .expect("fixture: the policy loads");
    assert_eq!(
        tunnel_destination_ids(&checked).len(),
        2,
        "fixture: the loader names two tunnel destinations"
    );
    assert_eq!(
        policy_to_confirm_lines(checked.policy())[7],
        "  net.tunnel destinations:   2"
    );
}

/// The start report has one line for each value in a fixed order; with destinations, a door and an
/// active kill switch it is complete, with an empty line and the warning at the end.
#[test]
fn startup_report_lines_with_destinations_door_and_active_kill_switch() {
    let socket = crate::cli_util::SocketPath::for_test(Path::new("/srv/gw"), "gateway.sock");
    let lines = startup_report_lines(&StartupReport {
        home: Path::new("/srv/gw"),
        offline: false,
        ks_active: true,
        mlock_ok: true,
        integrity: &SelfIntegrity::Verified,
        policy_hash_short: "0123456789abcdef",
        audit_records: 7,
        destinations: Some("2 (1 DNS+TLS, 1 tunnel)"),
        listening: &socket,
        door: Some(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            8411,
        )),
    });
    assert_eq!(
        lines,
        [
            format!("gateway v{VERSION} ready"),
            "  home:           /srv/gw".to_string(),
            "  mode:           online".to_string(),
            "  kill_switch:    ACTIVE".to_string(),
            "  swap_protect:   active".to_string(),
            "  self_integrity: verified".to_string(),
            "  policy_hash:    0123456789abcdef".to_string(),
            "  audit_records:  7".to_string(),
            "  destinations:   2 (1 DNS+TLS, 1 tunnel)".to_string(),
            "  listening:      unix:/srv/gw/gateway.sock".to_string(),
            "  door:           127.0.0.1:8411".to_string(),
            String::new(),
            "WARNING: kill-switch is ACTIVE — all requests will be denied".to_string(),
        ]
    );
}

/// Every value in its other state: offline, kill switch off, without swap protection and without a
/// checksum, and also without destinations, door and warning.
#[test]
fn startup_report_lines_without_destinations_door_or_kill_switch() {
    let socket = crate::cli_util::SocketPath::for_test(Path::new("/srv/gw"), "gateway.sock");
    let lines = startup_report_lines(&StartupReport {
        home: Path::new("/srv/gw"),
        offline: true,
        ks_active: false,
        mlock_ok: false,
        integrity: &SelfIntegrity::Skipped,
        policy_hash_short: "fedcba9876543210",
        audit_records: 0,
        destinations: None,
        listening: &socket,
        door: None,
    });
    assert_eq!(
        lines,
        [
            format!("gateway v{VERSION} ready"),
            "  home:           /srv/gw".to_string(),
            "  mode:           offline".to_string(),
            "  kill_switch:    inactive".to_string(),
            "  swap_protect:   unavailable".to_string(),
            "  self_integrity: skipped (no binary.sha256)".to_string(),
            "  policy_hash:    fedcba9876543210".to_string(),
            "  audit_records:  0".to_string(),
            "  listening:      unix:/srv/gw/gateway.sock".to_string(),
        ]
    );
}

/// Paths are sanitized in the report (I-26): a control character in the path of the home and of the
/// socket does not get into any line raw.
#[test]
fn startup_report_lines_filter_home_and_socket_path() {
    let socket = crate::cli_util::SocketPath::for_test(Path::new("/srv/g\u{1b}w"), "gateway.sock");
    let lines = startup_report_lines(&StartupReport {
        home: Path::new("/srv/g\u{1b}w"),
        offline: true,
        ks_active: false,
        mlock_ok: false,
        integrity: &SelfIntegrity::Skipped,
        policy_hash_short: "fedcba9876543210",
        audit_records: 0,
        destinations: None,
        listening: &socket,
        door: None,
    });
    assert_eq!(lines[1], "  home:           \"/srv/g\\u{1b}w\"");
    assert_eq!(
        lines[8],
        "  listening:      unix:\"/srv/g\\u{1b}w/gateway.sock\""
    );
    assert!(
        lines.iter().all(|line| !line.contains('\u{1b}')),
        "{lines:?}"
    );
}
