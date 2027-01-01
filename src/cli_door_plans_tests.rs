//! The plans of the commands for the door and its targets, computed without running the program:
//! what each one writes, in which order, how it names it and what it refuses; also the target, the
//! check value, the port that a move can take, and the state for `GET /admin/door`.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod plans`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// The config and the policy of a fresh `init`, read as the commands read them.
fn fresh_files() -> (
    tempfile::TempDir,
    crate::config::GatewayConfig,
    crate::policy_schema::Policy,
) {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin_for(PASSPHRASE));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    match super::load_files(dir.path()) {
        Ok((config, _, policy)) => (dir, config, policy),
        Err(code) => panic!("fixture: the files of init load, exit {code}"),
    }
}

/// The account of the process, as `init` writes it into the policy.
fn owner() -> String {
    format!("uid:{}", crate::cli_util::process_uid())
}

/// A token from fixed bytes.
fn token(byte: u8) -> super::DoorToken {
    super::DoorToken::from_random(&[byte; super::TOKEN_LEN])
}

/// A target of the door from a valid input.
fn target(input: &str) -> super::DoorTarget {
    super::DoorTarget::parse(input).unwrap_or_else(|| panic!("fixture: a target: {input}"))
}

/// The class and the message of a refusal.
fn class_of(rejected: super::DoorRejected) -> (&'static str, String) {
    match rejected {
        super::DoorRejected::Refused(message) => ("refused", message),
        super::DoorRejected::Failed(message) => ("failed", message),
        super::DoorRejected::NotPublic(message) => ("not_public", message),
    }
}

/// The plan of a change; with any other outcome the cell fails.
fn change(plan: Result<super::Planned, super::DoorRejected>) -> super::Planned {
    plan.unwrap_or_else(|rejected| panic!("rejected: {:?}", class_of(rejected)))
}

/// The plan of `door off` with a change; with any other outcome the cell fails.
fn off_change(plan: Result<super::Plan, super::DoorRejected>) -> super::Planned {
    match plan {
        Ok(super::Plan::Change(planned)) => *planned,
        Ok(super::Plan::Nothing(message)) => panic!("nothing to do: {message}"),
        Err(rejected) => panic!("rejected: {:?}", class_of(rejected)),
    }
}

/// The message of a plan that the current state does not allow; with any other outcome the cell
/// fails.
fn refusal(plan: Result<super::Planned, super::DoorRejected>) -> String {
    match plan.map_err(class_of) {
        Err(("refused", message)) => message,
        Err((class, message)) => panic!("{class}, not refused: {message}"),
        Ok(_) => panic!("the plan must be refused"),
    }
}

/// The config that a plan writes, read as at the load.
fn planned_config(planned: &super::Planned) -> crate::config::GatewayConfig {
    crate::config::parse_toml(
        planned
            .change
            .config_toml()
            .expect("the plan writes the config"),
    )
    .expect("the planned config parses")
}

/// The policy as the bytes that a plan writes; every plan for the door and the tunnels changes
/// it.
fn planned_json(planned: &super::Planned) -> &str {
    planned
        .change
        .policy()
        .expect("the plan writes the policy")
        .json()
}

/// The policy that a plan writes, read as at the load.
fn planned_policy(planned: &super::Planned) -> crate::policy_schema::Policy {
    crate::policy_schema::Policy::parse(planned_json(planned)).expect("the planned policy loads")
}

/// The action, the detail and the resource under which the anchor names the operation.
fn anchored_as(planned: &super::Planned) -> (&'static str, &str, &str) {
    let record = planned.change.record();
    (record.action, &record.detail, record.resource())
}

/// The capability for the bind on 127.0.0.1, as `door on` writes it.
fn bind_right() -> crate::policy_schema::Capability {
    crate::policy_schema::Capability {
        id: "cap_bind_loopback".to_string(),
        action: "gateway.bind".to_string(),
        scope: serde_json::json!({ "address": "127.0.0.1" }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 60,
            max_payload_bytes: None,
            max_runtime_ms: None,
            max_output_bytes: None,
        },
        ttl_seconds: 0,
    }
}

/// The door is open only with all three parts and closed only without any of them; with any other
/// mix it is partially set up.
#[test]
fn the_door_is_on_with_all_three_parts_off_with_none_and_partial_otherwise() {
    let (_dir, config, policy) = fresh_files();
    for parts in 0u8..8 {
        let mut config = config.clone();
        let mut policy = policy.clone();
        if parts & 1 != 0 {
            config.door_port = Some(port());
        }
        if parts & 2 != 0 {
            policy.network.door = Some(crate::policy_schema::DoorAccess {
                token_sha256: "a".repeat(64),
            });
        }
        if parts & 4 != 0 {
            policy.capabilities.push(bind_right());
        }
        let state = match super::door_state(&config, &policy) {
            super::DoorState::On(port, _) => format!("on {port}"),
            super::DoorState::Off => "off".to_string(),
            super::DoorState::Partial => "partial".to_string(),
        };
        let expected = match parts {
            7 => "on 18080",
            0 => "off",
            _ => "partial",
        };
        assert_eq!(state, expected, "parts {parts:03b}");
    }
}

/// The plan of `door on` names whom the door lets in, as the door decides it
/// (`door.rs::DoorAccounts::of`): only the own account, and with a socket group every one.
#[test]
fn door_on_names_whom_the_door_lets_in() {
    let (_dir, mut config, policy) = fresh_files();
    for (group, reach) in [
        (None, "of this user account"),
        (Some("ai"), "on this computer"),
    ] {
        config.socket_group = group.map(str::to_owned);
        let planned = change(super::plan_door_on(
            &config,
            &policy,
            port(),
            &token(7),
            super::Delivery::Show,
            &owner(),
        ));
        assert_eq!(
            planned.summary.get(4).map(String::as_str),
            Some(format!("  - every program {reach} can reach the door").as_str()),
            "{group:?}"
        );
    }
}

/// `door on` plans the three parts of the door: `door_port`, the capability for the bind at the
/// role of the account, and the check value of the token. It writes the policy last and names the
/// parts and what they trade before the question; the proxy setting has the token of the plan.
#[test]
fn door_on_plans_its_three_parts_and_names_them_before_the_question() {
    let (_dir, config, policy) = fresh_files();
    let token = token(7);
    let planned = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token,
        super::Delivery::Show,
        &owner(),
    ));

    let mut expected_config = config.clone();
    expected_config.door_port = Some(port());
    assert_eq!(planned_config(&planned), expected_config);
    let mut expected = policy.clone();
    for role in expected.roles.iter_mut().filter(|r| r.id == "r_owner") {
        role.capability_refs.push("cap_bind_loopback".to_string());
    }
    expected.capabilities.push(bind_right());
    expected.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: token.check_value(port()),
    });
    assert_eq!(planned_json(&planned), json(&expected));
    assert!(matches!(
        planned.change.order(),
        super::WriteOrder::PolicyLast
    ));
    assert_eq!(
        anchored_as(&planned),
        ("gateway.door", "door_opened=18080", "door")
    );
    assert_eq!(
        planned.summary,
        [
            "door on 127.0.0.1:18080",
            "  config.toml:  door_port = 18080",
            "  policy.json:  cap_bind_loopback, network.door (new check value)",
            "what this trades:",
            "  - every program of this user account can reach the door",
            "  - whoever holds the token reaches the allowed targets",
            "  - no protection against an AI under your own account",
        ]
    );
    assert!(!planned.switches_online);
    assert_eq!(planned.question, "Open the door? [y/N] ");
    assert_eq!(planned.confirmed, "opening the door (--confirm)");
    assert_eq!(planned.done, ["door configured."]);
    assert_eq!(
        shown_setting(&planned),
        Some(
            format!(
                "HTTPS_PROXY=http://gateway:{}@127.0.0.1:18080",
                symbols(&token)
            )
            .as_str()
        )
    );
}

/// `door on` refuses a door that is open, one that is partially set up, and an account without an
/// active binding.
#[test]
fn door_on_refuses_an_open_door_a_partial_door_and_an_owner_without_an_active_binding() {
    let (_dir, config, policy) = fresh_files();
    let token = token(7);
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token,
        super::Delivery::Show,
        &owner(),
    ));
    assert_eq!(
        refusal(super::plan_door_on(
            &planned_config(&opened),
            &planned_policy(&opened),
            port(),
            &token,
            super::Delivery::Show,
            &owner(),
        )),
        "the door is already on (port 18080) - 'gateway door new-token' replaces the token, \
         'gateway door off' closes it"
    );
    let mut partial = config.clone();
    partial.door_port = Some(port());
    assert_eq!(
        refusal(super::plan_door_on(
            &partial,
            &policy,
            port(),
            &token,
            super::Delivery::Show,
            &owner()
        )),
        "the door is partially configured - run 'gateway door off' first"
    );
    assert_eq!(
        refusal(super::plan_door_on(
            &config,
            &policy,
            port(),
            &token,
            super::Delivery::Show,
            "uid:4294967294"
        )),
        "no active role binding for uid:4294967294 in policy"
    );
    let mut disabled = policy.clone();
    for binding in &mut disabled.bindings {
        binding.binding_enabled = false;
    }
    assert_eq!(
        refusal(super::plan_door_on(
            &config,
            &disabled,
            port(),
            &token,
            super::Delivery::Show,
            &owner()
        )),
        format!("no active role binding for {} in policy", owner())
    );
}

/// `door on` gives the capability for the bind to each role to which the account is actively bound
/// and to no other: not to the role behind an inactive binding, and not to the role of the door.
#[test]
fn door_on_gives_the_bind_right_to_each_actively_bound_role_of_the_owner_and_no_other() {
    let (_dir, config, policy) = fresh_files();
    let mut policy = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &policy,
        &target("a.example:443"),
    )));
    for (role, enabled) in [("r_ops", true), ("r_old", false)] {
        policy.roles.push(crate::policy_schema::Role {
            id: role.to_string(),
            capability_refs: vec!["cap_bind".to_string()],
        });
        policy.bindings.push(crate::policy_schema::Binding {
            subject_id: owner(),
            role_ids: vec![role.to_string()],
            binding_enabled: enabled,
        });
    }
    crate::policy_schema::Policy::parse(&json(&policy)).expect("fixture: the policy loads");

    let opened = planned_policy(&change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    )));
    let carries = |role: &str| {
        opened
            .roles
            .iter()
            .find(|r| r.id == role)
            .map(|r| r.capability_refs.iter().any(|c| c == "cap_bind_loopback"))
    };
    assert_eq!(
        ["r_owner", "r_ops", "r_old", "role_proxy"].map(carries),
        [Some(true), Some(true), Some(false), Some(false)]
    );
}

/// `door off` takes back each part that is there and names exactly those; after `door on`, the
/// config and the policy have the bytes from before again. If no part is there, there is nothing to
/// do.
#[test]
fn door_off_removes_each_present_part_and_restores_the_bytes_before_door_on() {
    let (_dir, config, policy) = fresh_files();
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));

    let closed = off_change(super::plan_door_off(&open_config, &open_policy));
    assert_eq!(
        closed.change.config_toml(),
        Some(crate::config::to_toml(&config).as_str())
    );
    assert_eq!(planned_json(&closed), json(&policy));
    assert!(matches!(
        closed.change.order(),
        super::WriteOrder::PolicyFirst
    ));
    assert_eq!(
        anchored_as(&closed),
        ("gateway.door", "door_closed", "door")
    );
    assert_eq!(
        closed.summary,
        [
            "door off",
            "  config.toml:  door_port removed",
            "  policy.json:  cap_bind_loopback, network.door removed",
        ]
    );
    assert_eq!(closed.question, "Close the door? [y/N] ");
    assert_eq!(closed.confirmed, "closing the door (--confirm)");
    assert_eq!(closed.done, ["door closed."]);
    assert!(matches!(closed.setting, super::SettingStep::Dropped));
    assert!(!closed.switches_online);

    let mut only_port = config.clone();
    only_port.door_port = Some(port());
    let planned = off_change(super::plan_door_off(&only_port, &policy));
    assert_eq!(
        planned.summary,
        ["door off", "  config.toml:  door_port removed"]
    );
    assert_eq!(
        planned.change.config_toml(),
        Some(crate::config::to_toml(&config).as_str())
    );
    assert_eq!(planned_json(&planned), json(&policy));

    let mut only_check = policy.clone();
    only_check.network.door = open_policy.network.door.clone();
    let planned = off_change(super::plan_door_off(&config, &only_check));
    assert_eq!(
        planned.summary,
        ["door off", "  policy.json:  network.door removed"]
    );
    assert!(planned.change.config_toml().is_none());
    assert_eq!(planned_json(&planned), json(&policy));

    let mut only_right = open_policy.clone();
    only_right.network.door = None;
    let planned = off_change(super::plan_door_off(&config, &only_right));
    assert_eq!(
        planned.summary,
        ["door off", "  policy.json:  cap_bind_loopback removed"]
    );
    assert!(planned.change.config_toml().is_none());
    assert_eq!(planned_json(&planned), json(&policy));

    match super::plan_door_off(&config, &policy) {
        Ok(super::Plan::Nothing(message)) => {
            assert_eq!(message, "the door is already off - nothing to change.");
        }
        _ => panic!("a closed door has nothing to close"),
    }
}

/// With an open door, `door new-token` replaces only the check value, writes the policy last and
/// names the port of the door; it refuses a door that is closed or partially set up.
#[test]
fn door_new_token_replaces_only_the_check_value_of_an_open_door() {
    let (_dir, config, policy) = fresh_files();
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        std::num::NonZeroU16::new(443).expect("fixture: a second port"),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));
    let next = token(9);

    let renewed = change(super::plan_door_new_token(
        &open_config,
        &open_policy,
        super::NewToken::Generated(&next, super::Delivery::Show),
    ));
    assert!(renewed.change.config_toml().is_none());
    assert!(matches!(
        renewed.change.order(),
        super::WriteOrder::PolicyLast
    ));
    assert!(!renewed.switches_online);
    let mut expected = open_policy.clone();
    expected.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: next.check_value(std::num::NonZeroU16::new(443).expect("fixture: a port")),
    });
    assert_eq!(planned_json(&renewed), json(&expected));
    assert_eq!(
        anchored_as(&renewed),
        ("gateway.door", "door_token_renewed", "door")
    );
    assert_eq!(
        renewed.summary,
        [
            "door new-token 127.0.0.1:443",
            "  policy.json:  network.door (new check value) - the old token stops working at \
             the next start",
        ]
    );
    assert_eq!(renewed.question, "Replace the door token? [y/N] ");
    assert_eq!(renewed.confirmed, "replacing the door token (--confirm)");
    assert_eq!(renewed.done, ["door token replaced."]);
    assert_eq!(
        shown_setting(&renewed),
        Some(
            format!(
                "HTTPS_PROXY=http://gateway:{}@127.0.0.1:443",
                symbols(&next)
            )
            .as_str()
        )
    );

    assert_eq!(
        refusal(super::plan_door_new_token(
            &config,
            &policy,
            super::NewToken::Generated(&next, super::Delivery::Show)
        )),
        "the door is off - 'gateway door on --port <N>' opens it"
    );
    let mut partial = config.clone();
    partial.door_port = Some(port());
    assert_eq!(
        refusal(super::plan_door_new_token(
            &partial,
            &policy,
            super::NewToken::Generated(&next, super::Delivery::Show)
        )),
        "the door is partially configured - run 'gateway door off' first"
    );
}

/// A target is `host:port` in the form of the door: the host in lower case, the port from 1 to
/// 65535 without a leading zero, and the id `tunnel_<host>:<port>`. Every other form is refused;
/// the message names the rule for a host name and the sanitized input (a control character as `0x`
/// and two hex digits).
#[test]
fn a_target_is_host_and_port_in_the_form_of_the_door() {
    for (input, host, port) in [
        ("api.example.com:443", "api.example.com", 443),
        ("API.Example.COM:443", "api.example.com", 443),
        ("a.example:1", "a.example", 1),
        ("a.example:65535", "a.example", 65535),
        ("127.0.0.1:8080", "127.0.0.1", 8080),
    ] {
        match super::target_of(input) {
            Ok(target) => assert_eq!(
                (target.host.as_str(), target.port.get(), target.id),
                (host, port, format!("tunnel_{host}:{port}")),
                "{input}"
            ),
            Err(e) => panic!("{input}: {e}"),
        }
    }
    for input in [
        "a.example:0",
        "a.example:65536",
        "a.example:0443",
        "a.example:+443",
        "a.example:",
        "a.example",
        ":443",
        "[::1]:443",
        "user@a.example:443",
        "a.example.:443",
    ] {
        assert!(super::target_of(input).is_err(), "{input}");
    }
    assert_eq!(
        super::target_of("a b:1").err(),
        Some(format!(
            "invalid target 'a b:1' - expected <host>:<port>; host: {}; port: 1-65535 without \
             leading zero",
            crate::policy_schema::hostname_rule()
        ))
    );
    assert_eq!(
        super::target_of("a\u{1b}[31mb:1").err(),
        Some(format!(
            "invalid target 'a0x1b[31mb:1' - expected <host>:<port>; host: {}; port: 1-65535 \
             without leading zero",
            crate::policy_schema::hostname_rule()
        ))
    );
}

/// The kind of a setup of the subject of the door.
fn setup_kind(policy: &crate::policy_schema::Policy) -> &'static str {
    match super::tunnel_setup(policy) {
        super::TunnelSetup::Absent => "absent",
        super::TunnelSetup::Complete { .. } => "complete",
        super::TunnelSetup::Foreign => "foreign",
    }
}

/// A deviation from the form that the commands write.
type Deviation = fn(&mut crate::policy_schema::Policy);

/// The setup counts only in the form that the commands write. If one condition deviates, it is
/// foreign, and `tunnel allow` and `tunnel remove` refuse it with the same message. Each deviation
/// is a policy that loads.
#[test]
fn the_tunnel_setup_counts_only_in_the_form_the_operating_path_writes() {
    let (_dir, config, policy) = fresh_files();
    let complete = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &policy,
        &target("a.example:443"),
    )));
    assert_eq!(setup_kind(&policy), "absent");
    assert_eq!(setup_kind(&complete), "complete");

    let cases: [(&str, Deviation); 14] = [
        ("the subject is disabled", |p| {
            for s in p.subjects.iter_mut().filter(|s| s.id == "proxy") {
                s.is_enabled = false;
            }
        }),
        ("the role carries a second right", |p| {
            for r in p.roles.iter_mut().filter(|r| r.id == "role_proxy") {
                r.capability_refs.push("cap_bind".to_string());
            }
        }),
        ("a second role carries the right", |p| {
            for r in p.roles.iter_mut().filter(|r| r.id == "r_owner") {
                r.capability_refs.push("cap_tunnel_proxy".to_string());
            }
        }),
        ("a second subject is bound to the role", |p| {
            p.subjects.push(crate::policy_schema::Subject {
                id: "uid:1".to_string(),
                is_enabled: true,
            });
            p.bindings.push(crate::policy_schema::Binding {
                subject_id: "uid:1".to_string(),
                role_ids: vec!["role_proxy".to_string()],
                binding_enabled: true,
            });
        }),
        ("the subject is bound to a second role", |p| {
            for b in p.bindings.iter_mut().filter(|b| b.subject_id == "proxy") {
                b.role_ids.push("r_owner".to_string());
            }
        }),
        ("a second binding binds the subject to a second role", |p| {
            p.bindings.push(crate::policy_schema::Binding {
                subject_id: "proxy".to_string(),
                role_ids: vec!["r_owner".to_string()],
                binding_enabled: true,
            });
        }),
        ("the role is bound to another subject instead", |p| {
            p.subjects.push(crate::policy_schema::Subject {
                id: "uid:1".to_string(),
                is_enabled: true,
            });
            for b in p.bindings.iter_mut().filter(|b| b.subject_id == "proxy") {
                b.subject_id = "uid:1".to_string();
            }
        }),
        ("the binding is disabled", |p| {
            for b in p.bindings.iter_mut().filter(|b| b.subject_id == "proxy") {
                b.binding_enabled = false;
            }
        }),
        ("the right is no net.tunnel", |p| {
            for c in p
                .capabilities
                .iter_mut()
                .filter(|c| c.id == "cap_tunnel_proxy")
            {
                c.action = "net.egress.request".to_string();
                c.limits = crate::policy_schema::Limits {
                    max_calls_per_minute: 600,
                    max_payload_bytes: None,
                    max_runtime_ms: None,
                    max_output_bytes: None,
                };
            }
        }),
        ("the subject and the right without role and binding", |p| {
            p.roles.retain(|r| r.id != "role_proxy");
            p.bindings.retain(|b| b.subject_id != "proxy");
        }),
        ("the role and the right without subject and binding", |p| {
            p.subjects.retain(|s| s.id != "proxy");
            p.bindings.retain(|b| b.subject_id != "proxy");
        }),
        ("only the subject", |p| {
            p.roles.retain(|r| r.id != "role_proxy");
            p.bindings.retain(|b| b.subject_id != "proxy");
            p.capabilities.retain(|c| c.id != "cap_tunnel_proxy");
        }),
        ("only the role", |p| {
            p.subjects.retain(|s| s.id != "proxy");
            p.bindings.retain(|b| b.subject_id != "proxy");
            p.capabilities.retain(|c| c.id != "cap_tunnel_proxy");
            for r in p.roles.iter_mut().filter(|r| r.id == "role_proxy") {
                r.capability_refs = vec!["cap_bind".to_string()];
            }
        }),
        ("only the right", |p| {
            p.subjects.retain(|s| s.id != "proxy");
            p.roles.retain(|r| r.id != "role_proxy");
            p.bindings.retain(|b| b.subject_id != "proxy");
        }),
    ];
    const FOREIGN: &str = "the tunnel setup in policy.json is not in the form the gateway \
         writes (subject proxy, role role_proxy, its binding, cap_tunnel_proxy) - fix it by hand";
    for (case, deviate) in cases {
        let mut foreign = complete.clone();
        deviate(&mut foreign);
        if let Err(e) = crate::policy_schema::Policy::parse(&json(&foreign)) {
            panic!("{case}: the deviation is a policy that loads: {e}");
        }
        assert_eq!(setup_kind(&foreign), "foreign", "{case}");
        assert_eq!(
            refusal(super::plan_tunnel_allow(
                &config,
                &foreign,
                &target("b.example:443")
            )),
            FOREIGN,
            "{case}"
        );
        assert_eq!(
            refusal(super::plan_tunnel_remove(
                &config,
                &foreign,
                &target("a.example:443")
            )),
            FOREIGN,
            "{case}"
        );
    }
}

/// With the first target, `tunnel allow` adds the subject, the role, the binding and the capability
/// and switches the policy to online; each further target extends the capability. It refuses a
/// target that is already allowed, and a policy that demands pins.
#[test]
fn tunnel_allow_sets_up_the_door_subject_with_the_first_target_and_extends_it_with_the_next() {
    let (_dir, config, policy) = fresh_files();
    let first = change(super::plan_tunnel_allow(
        &config,
        &policy,
        &target("API.example.com:443"),
    ));
    let id = "tunnel_api.example.com:443";
    let mut expected = policy.clone();
    expected.network.offline_mode = false;
    expected.subjects.push(crate::policy_schema::Subject {
        id: "proxy".to_string(),
        is_enabled: true,
    });
    expected.roles.push(crate::policy_schema::Role {
        id: "role_proxy".to_string(),
        capability_refs: vec!["cap_tunnel_proxy".to_string()],
    });
    expected
        .capabilities
        .push(crate::policy_schema::Capability {
            id: "cap_tunnel_proxy".to_string(),
            action: "net.tunnel".to_string(),
            scope: serde_json::json!({ "destinations": [id] }),
            limits: crate::policy_schema::Limits {
                max_calls_per_minute: 600,
                max_payload_bytes: Some(10_000_000_000),
                max_runtime_ms: Some(0),
                max_output_bytes: Some(10_000_000_000),
            },
            ttl_seconds: 0,
        });
    expected.bindings.push(crate::policy_schema::Binding {
        subject_id: "proxy".to_string(),
        role_ids: vec!["role_proxy".to_string()],
        binding_enabled: true,
    });
    expected
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: id.to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            ip_pins: Vec::new(),
            cert_fingerprints: Vec::new(),
        });
    assert_eq!(planned_json(&first), json(&expected));
    assert!(first.change.config_toml().is_none());
    assert!(first.switches_online);
    assert!(matches!(first.setting, super::SettingStep::Untouched));
    assert!(matches!(
        first.change.order(),
        super::WriteOrder::PolicyLast
    ));
    assert_eq!(
        anchored_as(&first),
        (
            "gateway.tunnel",
            "tunnel_allowed=tunnel_api.example.com:443",
            id
        )
    );
    assert_eq!(
        first.summary,
        [
            "tunnel allow api.example.com:443",
            "  policy.json:  allowlist tunnel_api.example.com:443, cap_tunnel_proxy (with \
             subject proxy, role role_proxy, binding)",
        ]
    );
    assert_eq!(
        first.question,
        "Allow tunnels to api.example.com:443? [y/N] "
    );
    assert_eq!(
        first.confirmed,
        "allowing tunnels to api.example.com:443 (--confirm)"
    );
    assert_eq!(first.done, ["tunnel target api.example.com:443 allowed."]);

    let allowed = planned_policy(&first);
    let second = change(super::plan_tunnel_allow(
        &config,
        &allowed,
        &target("b.example:8443"),
    ));
    let extended = planned_policy(&second);
    assert!(!second.switches_online);
    assert_eq!(
        extended
            .capabilities
            .iter()
            .find(|c| c.id == "cap_tunnel_proxy")
            .map(|c| c.scope.clone()),
        Some(serde_json::json!({ "destinations": [id, "tunnel_b.example:8443"] }))
    );
    assert_eq!(
        second.summary,
        [
            "tunnel allow b.example:8443",
            "  policy.json:  allowlist tunnel_b.example:8443, cap_tunnel_proxy destinations",
        ]
    );

    assert_eq!(
        refusal(super::plan_tunnel_allow(
            &config,
            &extended,
            &target("api.example.com:443")
        )),
        "tunnel target api.example.com:443 is already allowed"
    );
    let mut pinned = policy.clone();
    pinned.network.require_cert_fingerprints = true;
    assert_eq!(
        refusal(super::plan_tunnel_allow(
            &config,
            &pinned,
            &target("api.example.com:443")
        )),
        "the policy requires certificate pins for every target (require_cert_fingerprints) - \
         a tunnel target carries none: the tool encrypts end to end"
    );
}

/// As long as the policy allows only public targets, `tunnel allow` refuses a target whose form
/// shows that it is not public: `localhost`, a name below it, or an address that is not public. The
/// message names the target and the rule, also if the target is already in the allowlist. Every
/// other name and a public address pass, and with `allow_non_public_ips` the others do too. If the
/// policy demands pins, that refuses the target first.
#[test]
fn tunnel_allow_refuses_a_target_not_public_by_its_form_while_the_policy_allows_only_public_ones() {
    let (_dir, config, policy) = fresh_files();
    assert!(
        !policy.network.allow_non_public_ips,
        "fixture: init allows only public targets"
    );
    let refused = |policy: &crate::policy_schema::Policy, input: &str| {
        let planned = super::plan_tunnel_allow(&config, policy, &target(input));
        match planned.map_err(class_of) {
            Err(("not_public", message)) => message,
            Err((class, message)) => panic!("{input}: {class}, not not_public: {message}"),
            Ok(_) => panic!("{input}: the plan must be refused"),
        }
    };
    let allowed = |policy: &crate::policy_schema::Policy, input: &str| {
        let planned = planned_policy(&change(super::plan_tunnel_allow(
            &config,
            policy,
            &target(input),
        )));
        assert!(
            planned
                .network
                .allowlist
                .iter()
                .any(|entry| entry.id == format!("tunnel_{input}")),
            "{input}: the target is in the plan"
        );
    };
    let rule = |shown: &str| {
        format!(
            "target {shown} is not public - the policy allows only public targets \
             (allow_non_public_ips)"
        )
    };
    for (input, shown) in [
        ("localhost:443", "localhost:443"),
        ("LocalHost:443", "localhost:443"),
        ("a.localhost:8443", "a.localhost:8443"),
        ("127.0.0.1:443", "127.0.0.1:443"),
        ("10.0.0.1:443", "10.0.0.1:443"),
    ] {
        assert_eq!(refused(&policy, input), rule(shown), "{input}");
    }
    for input in [
        "mylocalhost:443",
        "localhost.example.com:443",
        "8.8.8.8:443",
    ] {
        allowed(&policy, input);
    }
    let mut open = policy.clone();
    open.network.allow_non_public_ips = true;
    allowed(&open, "10.0.0.1:443");
    allowed(&open, "localhost:443");
    let mut closed = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &open,
        &target("localhost:443"),
    )));
    closed.network.allow_non_public_ips = false;
    assert_eq!(
        refused(&closed, "localhost:443"),
        rule("localhost:443"),
        "also a target that is in the allowlist already"
    );
    let mut pinned = policy.clone();
    pinned.network.require_cert_fingerprints = true;
    assert_eq!(
        refusal(super::plan_tunnel_allow(
            &config,
            &pinned,
            &target("localhost:443")
        )),
        "the policy requires certificate pins for every target (require_cert_fingerprints) - \
         a tunnel target carries none: the tool encrypts end to end"
    );
}

/// `tunnel remove` takes back its target. With one of several, the setup stays, and the plan names
/// the changed destinations of the capability; with the last one, the setup goes too, and the
/// policy switches to offline if the allowlist is empty. After each round trip the bytes are those
/// from before. It refuses a target that is not allowed.
#[test]
fn tunnel_remove_takes_back_its_target_and_with_the_last_one_the_setup() {
    let (_dir, config, policy) = fresh_files();
    let one = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &policy,
        &target("a.example:443"),
    )));
    let two = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &one,
        &target("b.example:8443"),
    )));

    let removed = change(super::plan_tunnel_remove(
        &config,
        &two,
        &target("B.example:8443"),
    ));
    assert_eq!(planned_json(&removed), json(&one));
    assert!(removed.change.config_toml().is_none());
    assert!(matches!(
        removed.change.order(),
        super::WriteOrder::PolicyFirst
    ));
    assert_eq!(
        anchored_as(&removed),
        (
            "gateway.tunnel",
            "tunnel_removed=tunnel_b.example:8443",
            "tunnel_b.example:8443"
        )
    );
    assert_eq!(
        removed.summary,
        [
            "tunnel remove b.example:8443",
            "  policy.json:  allowlist tunnel_b.example:8443 removed, also from cap_tunnel_proxy \
             destinations",
        ]
    );
    assert_eq!(
        removed.question,
        "Remove the tunnel target b.example:8443? [y/N] "
    );
    assert_eq!(
        removed.confirmed,
        "removing the tunnel target b.example:8443 (--confirm)"
    );
    assert_eq!(removed.done, ["tunnel target b.example:8443 removed."]);
    assert!(!removed.switches_online);
    assert!(matches!(removed.setting, super::SettingStep::Untouched));

    let last = change(super::plan_tunnel_remove(
        &config,
        &one,
        &target("a.example:443"),
    ));
    assert_eq!(planned_json(&last), json(&policy));
    assert_eq!(
        last.summary,
        [
            "tunnel remove a.example:443",
            "  policy.json:  allowlist tunnel_a.example:443, cap_tunnel_proxy with subject \
             proxy, role role_proxy, binding removed",
            "  network mode: last target - will switch to OFFLINE",
        ]
    );
    assert_eq!(
        last.done,
        [
            "tunnel target a.example:443 removed.",
            "network mode set to OFFLINE.",
        ]
    );

    let first_of_two = planned_policy(&change(super::plan_tunnel_remove(
        &config,
        &two,
        &target("a.example:443"),
    )));
    assert_eq!(
        first_of_two
            .capabilities
            .iter()
            .find(|c| c.id == "cap_tunnel_proxy")
            .map(|c| c.scope.clone()),
        Some(serde_json::json!({ "destinations": ["tunnel_b.example:8443"] }))
    );
    assert!(!first_of_two.network.offline_mode);

    let mut with_another_target = one.clone();
    with_another_target
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_other".to_string(),
            host: "other.example".to_string(),
            port: 443,
            ip_pins: Vec::new(),
            cert_fingerprints: Vec::new(),
        });
    let stays_online = change(super::plan_tunnel_remove(
        &config,
        &with_another_target,
        &target("a.example:443"),
    ));
    assert!(!planned_policy(&stays_online).network.offline_mode);
    assert_eq!(stays_online.done, ["tunnel target a.example:443 removed."]);

    assert_eq!(
        refusal(super::plan_tunnel_remove(
            &config,
            &policy,
            &target("a.example:443")
        )),
        "tunnel target a.example:443 is not allowed"
    );
    assert_eq!(
        refusal(super::plan_tunnel_remove(
            &config,
            &one,
            &target("c.example:443")
        )),
        "tunnel target c.example:443 is not allowed"
    );
}

/// The end of every plan refuses a state that does not load and one in which the config and the
/// policy contradict each other. The stage stands in front of the message of the loader or of the
/// rule for consistency, and both count as a refusal by the current state.
/// Fixture trap: `add` needs the confirmed policy of the home, and the key behind the
/// passphrase.
#[test]
fn finish_change_refuses_a_policy_that_does_not_load_and_files_that_disagree() {
    let record = || {
        super::ChangeRecord::of_resource(
            "gateway.tunnel",
            "tunnel_allowed=tunnel_a.example:443".to_string(),
            "tunnel_a.example:443",
        )
    };

    let (_dir, config, mut policy) = fresh_files();
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "tunnel_b.example:443".to_string(),
            host: "a.example".to_string(),
            port: 443,
            ip_pins: Vec::new(),
            cert_fingerprints: Vec::new(),
        });
    match super::finish_change(
        &config,
        false,
        &policy,
        super::WriteOrder::PolicyLast,
        record(),
    ) {
        Err(rejected) => assert_eq!(
            class_of(rejected.into()),
            (
                "refused",
                "policy: validation error: network.allowlist[id=tunnel_b.example:443].id - \
                 a tunnel_ id must name its own host and port: expected tunnel_a.example:443"
                    .to_string()
            )
        ),
        Ok(_) => panic!("a state that does not load must be refused"),
    }

    let dir = initialized_home();
    let (code, _, stderr) = run_cli(
        dir.path(),
        &["add", "anthropic", "--confirm"],
        &format!("{PASSPHRASE}\nsk-door-consistency-fixture-key\n"),
    );
    assert_eq!(code, 0, "fixture: add: {stderr}");
    let (config, _, mut policy) = match super::load_files(dir.path()) {
        Ok(files) => files,
        Err(code) => panic!("fixture: the files load, exit {code}"),
    };
    policy.network.offline_mode = false;
    for entry in policy
        .network
        .allowlist
        .iter_mut()
        .filter(|e| e.id == "allow_anthropic")
    {
        entry.port = 444;
    }
    match super::finish_change(
        &config,
        false,
        &policy,
        super::WriteOrder::PolicyLast,
        record(),
    ) {
        Err(rejected) => assert_eq!(
            class_of(rejected.into()),
            (
                "refused",
                "config/policy mismatch: provider 'anthropic' targets api.anthropic.com:443 but \
                 its allowlist entry 'allow_anthropic' allows api.anthropic.com:444"
                    .to_string()
            )
        ),
        Ok(_) => panic!("config and policy that disagree must be refused"),
    }
}

/// A plan of the door writes the policy only if it is within the limit for reading it
/// (`cli_util.rs::MAX_POLICY_JSON_BYTES`): exactly the limit passes, and one byte more is refused
/// in the words of the commands for providers. The cell first measures by how much the plan makes a
/// filled policy grow.
#[test]
fn a_door_plan_writes_a_policy_up_to_the_read_limit_and_not_beyond() {
    let (_dir, config, policy) = fresh_files();
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let planned = |size: usize| {
        let mut filled = policy.clone();
        crate::test_support::fill_policy_to(&mut filled, size);
        super::plan_tunnel_allow(&config, &filled, &target("api.example.com:443"))
            .map(|planned| planned_json(&planned).len())
            .map_err(class_of)
    };
    let probe = limit - 4096;
    let growth = planned(probe).expect("fixture: the probe plan exists") - probe;

    assert_eq!(
        planned(limit - growth),
        Ok(limit),
        "exactly the limit works"
    );
    assert_eq!(
        planned(limit - growth + 1),
        Err((
            "refused",
            format!(
                "file too large: {} exceeds the read limit of {limit} bytes",
                crate::cli_util::POLICY_FILE
            )
        )),
        "one byte above is rejected"
    );
}

/// The plan for a check value from the route sets only this value. It is the same plan as that of
/// `door new-token` with a token of its own and has the same record, but no proxy setting, since
/// the process does not know the token.
#[test]
fn a_check_value_from_the_route_sets_only_that_value_and_carries_no_proxy_setting() {
    let (_dir, config, policy) = fresh_files();
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));
    let value = "0123456789ABCDEF".repeat(4);
    let check = super::CheckValue::parse(&value).expect("fixture: 64 hex digits");

    let planned = change(super::plan_door_new_token(
        &open_config,
        &open_policy,
        super::NewToken::CheckValue(check),
    ));
    let mut expected = open_policy.clone();
    expected.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: value.clone(),
    });
    assert_eq!(planned_json(&planned), json(&expected));
    assert!(planned.change.config_toml().is_none());
    assert_eq!(
        anchored_as(&planned),
        ("gateway.door", "door_token_renewed", "door")
    );
    assert!(matches!(planned.setting, super::SettingStep::Untouched));

    assert_eq!(
        refusal(super::plan_door_new_token(
            &config,
            &policy,
            super::NewToken::CheckValue(
                super::CheckValue::parse(&value).expect("fixture: 64 hex digits")
            ),
        )),
        "the door is off - 'gateway door on --port <N>' opens it"
    );
}

/// A check value has exactly 64 hex digits in upper or lower case; 63 and 65 characters and a
/// character outside hex are none.
#[test]
fn a_check_value_is_64_hex_digits_in_either_case() {
    for value in ["a".repeat(64), "A".repeat(64), "0123456789abcdef".repeat(4)] {
        assert!(super::CheckValue::parse(&value).is_some(), "{value}");
    }
    for value in [
        "a".repeat(63),
        "a".repeat(65),
        format!("{}g", "a".repeat(63)),
        String::new(),
    ] {
        assert!(super::CheckValue::parse(&value).is_none(), "{value}");
    }
}

/// The plan of a move sets only the port in the config and the check value in the policy, writes
/// the policy first and names the operation `door_moved=<port>`. It refuses a door that is closed
/// or partially set up, and the port that the door already has.
#[test]
fn a_door_move_sets_the_port_and_the_check_value_and_nothing_else() {
    let (_dir, config, policy) = fresh_files();
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));
    let value = "0123456789abcdef".repeat(4);
    let check = || super::CheckValue::parse(&value).expect("fixture: 64 hex digits");
    let moved_to = super::MovablePort::parse(18081).expect("fixture: a second port");
    let own = super::MovablePort::parse(u64::from(port().get())).expect("fixture: its own port");

    let moved = super::plan_door_move(&open_config, &open_policy, moved_to, check())
        .unwrap_or_else(|rejected| panic!("rejected: {:?}", class_of(rejected)));
    let mut written = crate::config::parse_toml(
        moved
            .change
            .config_toml()
            .expect("the move writes the config"),
    )
    .expect("the planned config parses");
    assert_eq!(written.door_port, Some(moved_to.get()));
    written.door_port = open_config.door_port;
    assert_eq!(
        crate::config::to_toml(&written),
        crate::config::to_toml(&open_config),
        "the config changes only in its port"
    );
    let mut expected = open_policy.clone();
    expected.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: value.clone(),
    });
    assert_eq!(
        moved
            .change
            .policy()
            .expect("the move writes the policy")
            .json(),
        json(&expected)
    );
    assert!(matches!(
        moved.change.order(),
        super::WriteOrder::PolicyFirst
    ));
    let record = moved.change.record();
    assert_eq!(
        (record.action, record.detail.as_str(), record.resource()),
        ("gateway.door", "door_moved=18081", "door")
    );

    let refused =
        |plan: Result<super::PlannedMove, super::DoorRejected>| match plan.map_err(class_of) {
            Err(("refused", message)) => message,
            Err((class, message)) => panic!("{class}, not refused: {message}"),
            Ok(_) => panic!("the move must be refused"),
        };
    assert_eq!(
        refused(super::plan_door_move(
            &open_config,
            &open_policy,
            own,
            check()
        )),
        "the door already listens on port 18080"
    );
    assert_eq!(
        refused(super::plan_door_move(&config, &policy, moved_to, check())),
        "the door is off - 'gateway door on --port <N>' opens it"
    );
    let mut partial = config.clone();
    partial.door_port = Some(port());
    assert_eq!(
        refused(super::plan_door_move(&partial, &policy, moved_to, check())),
        "the door is partially configured - run 'gateway door off' first"
    );
}

/// A check value with hex digits in upper case goes into the policy unchanged, since the door turns
/// it into lower case before it compares (`door.rs`). With the port of the door and the same check
/// value in a different case there is nothing to do; a different check value for the same port is
/// refused.
#[test]
fn a_check_value_in_capitals_is_kept_and_counts_as_the_same() {
    let (_dir, config, policy) = fresh_files();
    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));
    let capitals = "0123456789ABCDEF".repeat(4);
    let check = |value: &str| super::CheckValue::parse(value).expect("fixture: 64 hex digits");
    let moved_to = super::MovablePort::parse(18081).expect("fixture: a second port");
    let moved = super::plan_door_move(&open_config, &open_policy, moved_to, check(&capitals))
        .unwrap_or_else(|rejected| panic!("rejected: {:?}", class_of(rejected)));
    let written: serde_json::Value = serde_json::from_str(
        moved
            .change
            .policy()
            .expect("the move writes the policy")
            .json(),
    )
    .expect("the planned policy parses");
    assert_eq!(
        written["network"]["door"]["token_sha256"],
        serde_json::json!("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
        "the check value as given"
    );

    let mut there = open_config.clone();
    there.door_port = Some(moved_to.get());
    let mut lower = open_policy.clone();
    lower.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: capitals.to_ascii_lowercase(),
    });
    let nothing = "the door is already on this port with this check value - nothing to change.";
    match super::plan_door_move_by_operator(&there, &lower, moved_to, check(&capitals)) {
        Ok(super::Plan::Nothing(message)) => assert_eq!(message, nothing),
        Ok(super::Plan::Change(_)) => panic!("the same check value in other letters changes"),
        Err(rejected) => panic!("rejected: {:?}", class_of(rejected)),
    }
    let other = "f".repeat(64);
    match super::plan_door_move_by_operator(&there, &lower, moved_to, check(&other))
        .map_err(class_of)
    {
        Err(("refused", message)) => {
            assert_eq!(message, "the door already listens on port 18081");
        }
        Err((class, message)) => panic!("{class}, not refused: {message}"),
        Ok(_) => panic!("another check value at the same port must be refused"),
    }
}

/// The port of a move is between 1024 and 65535, both included; 0 and everything below or above is
/// refused.
#[test]
fn a_movable_port_lies_between_1024_and_65535() {
    for raw in [1024_u64, 1025, 18081, 65535] {
        assert_eq!(
            super::MovablePort::parse(raw).map(|port| port.get().get()),
            u16::try_from(raw).ok(),
            "{raw}"
        );
    }
    for raw in [0_u64, 1, 1023, 65536, u64::from(u32::MAX), u64::MAX] {
        assert_eq!(super::MovablePort::parse(raw), None, "{raw}");
    }
}

/// The class of a refusal follows from the stage: the rules of the load, the consistency and the
/// limit for reading are a refusal by the current state, the serialization and the hash are a
/// failure of the computation; the message stays as it is.
#[test]
fn a_rejection_takes_its_class_from_the_stage() {
    use crate::cli_provider::RemoveStage;
    for (stage, class) in [
        (RemoveStage::Consistency, "refused"),
        (RemoveStage::FileSize, "refused"),
        (RemoveStage::PolicyRoundtrip, "refused"),
        (RemoveStage::PolicySerialization, "failed"),
        (RemoveStage::PolicyHash, "failed"),
    ] {
        assert_eq!(
            class_of(super::ChangeRejected::at(stage, "the message".to_string()).into()),
            (class, "the message".to_string()),
            "{stage:?}"
        );
    }
}

/// The state for `GET /admin/door`: whether the door is on, off or partial, its port from the
/// config, the network mode, the setup, and the targets in the order of the allowlist; the check
/// value is nowhere.
#[test]
fn the_door_listing_names_door_port_mode_setup_and_targets_in_allowlist_order() {
    let (_dir, config, policy) = fresh_files();
    let listing = |config: &crate::config::GatewayConfig, policy: &crate::policy_schema::Policy| {
        serde_json::to_value(super::door_listing(config, policy)).expect("the listing serializes")
    };
    assert_eq!(
        listing(&config, &policy),
        serde_json::json!({
            "door": "off",
            "door_port": null,
            "offline_mode": true,
            "tunnel_setup": "absent",
            "tunnel_limits": null,
            "targets": [],
        })
    );

    let opened = change(super::plan_door_on(
        &config,
        &policy,
        port(),
        &token(7),
        super::Delivery::Show,
        &owner(),
    ));
    let (open_config, open_policy) = (planned_config(&opened), planned_policy(&opened));
    let one = planned_policy(&change(super::plan_tunnel_allow(
        &open_config,
        &open_policy,
        &target("b.example:8443"),
    )));
    let two = planned_policy(&change(super::plan_tunnel_allow(
        &open_config,
        &one,
        &target("a.example:443"),
    )));
    let shown = listing(&open_config, &two);
    assert_eq!(
        shown,
        serde_json::json!({
            "door": "on",
            "door_port": 18080,
            "offline_mode": false,
            "tunnel_setup": "complete",
            "tunnel_limits": {
                "max_calls_per_minute": 600,
                "max_payload_bytes": 10_000_000_000_u64,
                "max_runtime_ms": 0,
                "max_output_bytes": 10_000_000_000_u64,
            },
            "targets": [
                { "host": "b.example", "port": 8443 },
                { "host": "a.example", "port": 443 },
            ],
        })
    );
    let check = two
        .network
        .door
        .as_ref()
        .expect("fixture: the door carries a check value")
        .token_sha256
        .clone();
    assert!(!shown.to_string().contains(&check), "never the check value");

    let mut partial = config.clone();
    partial.door_port = Some(port());
    assert_eq!(listing(&partial, &policy)["door"], "partial");

    let mut foreign = two.clone();
    for binding in foreign
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    let shown = listing(&open_config, &foreign);
    assert_eq!(
        (shown["tunnel_setup"].clone(), shown["targets"].clone()),
        (serde_json::json!("foreign"), serde_json::json!([]))
    );
}

/// The state for `GET /admin/door` names the limits of the tunnels as they are in the policy file,
/// but only for the setup that the commands write. Without a setup and with a foreign one the field
/// is `null`; the limits of another capability are never named.
/// Fixture trap: each of the four numbers is different, and none is that of the capability for the
/// bind.
#[test]
fn the_door_listing_names_the_limits_only_of_its_own_setup() {
    let (_dir, config, policy) = fresh_files();
    let limits_of = |policy: &crate::policy_schema::Policy| {
        serde_json::to_value(super::door_listing(&config, policy))
            .expect("the listing serializes")
            .get("tunnel_limits")
            .cloned()
    };
    let null = Some(serde_json::Value::Null);
    assert_eq!(limits_of(&policy), null, "no setup");

    let mut own = planned_policy(&change(super::plan_tunnel_allow(
        &config,
        &policy,
        &target("a.example:443"),
    )));
    let right = own
        .capabilities
        .iter_mut()
        .find(|c| c.id == "cap_tunnel_proxy")
        .expect("fixture: the right of the tunnels");
    right.limits = crate::policy_schema::Limits {
        max_calls_per_minute: 7,
        max_payload_bytes: Some(11),
        max_runtime_ms: Some(13),
        max_output_bytes: Some(17),
    };
    assert_eq!(
        limits_of(&own),
        Some(serde_json::json!({
            "max_calls_per_minute": 7,
            "max_payload_bytes": 11,
            "max_runtime_ms": 13,
            "max_output_bytes": 17,
        })),
        "the own setup"
    );

    let mut foreign = own;
    for binding in foreign
        .bindings
        .iter_mut()
        .filter(|b| b.subject_id == "proxy")
    {
        binding.binding_enabled = false;
    }
    assert_eq!(limits_of(&foreign), null, "a foreign setup");
}

/// The setting that a plan shows after writing; `None` if it shows none.
fn shown_setting(planned: &super::Planned) -> Option<&str> {
    match &planned.setting {
        super::SettingStep::Shown(setting) => Some(setting.as_str()),
        _ => None,
    }
}
