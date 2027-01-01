//! The kill switch in a decision: it denies every request before the policy is asked, and does not
//! govern the bind of the daemon. For E3 see `decision_tests.rs`.
//! Included via `#[path]` in `decision_tests.rs` (`mod kill_switch`). ⛔ PATH TRAP: `super::` is
//! `decision::tests` here, NOT `decision`.

use super::*;

#[test]
fn kill_switch_active_denies() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");

    // A request: the kill switch does not block the bind
    // (`kill_switch_does_not_govern_gateway_bind`).
    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::KillSwitchActive);
    // E3 (§V.9), the records: the switch, then the denied request.
    let events: Vec<_> = audit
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
            ("KILL_SWITCH_TRIGGERED", "", ""),
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
        ]
    );
}

#[test]
fn kill_switch_overrides_everything() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");

    // The policy would not allow this request either; the reason is that of the kill switch.
    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::KillSwitchActive);
    // E3 (§V.9), the records: the switch, then the denied request.
    let events: Vec<_> = audit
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
            ("KILL_SWITCH_TRIGGERED", "", ""),
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
        ]
    );
}

#[test]
fn kill_switch_precedes_policy_check() {
    // I-5: the kill switch comes before the first check of the policy. The policy does not know the
    // subject; if the subject were checked first, the reason would be SubjectNotFound.
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");

    let d = decide(
        "ghost",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::KillSwitchActive,
        "I-5: the kill switch takes hold before the check of the subject: with an unknown subject \
         and the kill switch active it is KillSwitchActive, not SubjectNotFound"
    );
    // E3 (§V.9), the records: the switch, then the denied request.
    let events: Vec<_> = audit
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
            ("KILL_SWITCH_TRIGGERED", "", ""),
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
        ]
    );
}

/// The record of a request that the kill switch denies names the request: `POLICY_DENY` with
/// `KILL_SWITCH_ACTIVE`, subject and action of the request, the hash of the policy that decides,
/// and nothing in the other fields.
#[test]
fn a_kill_switch_deny_record_names_the_request() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    ks.trigger(&mut AuditStore::new(), "ph", "test_operator", 1)
        .expect("fixture: the kill switch turns on");
    let mut audit = AuditStore::new();

    let d = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");

    assert_eq!(denied(d), ReasonCode::KillSwitchActive);
    let [record] = audit.records() else {
        panic!(
            "exactly the record of the kill switch: {:?}",
            audit.records()
        );
    };
    assert_eq!(
        (
            record.event_kind.as_str(),
            record.decision.as_str(),
            record.reason_code.as_str(),
            record.subject_id.as_str(),
            record.action.as_str(),
            record.policy_hash.as_str(),
            record.detail.as_str(),
            record.resource_ref.as_str(),
            record.provider.as_str(),
            record.provider_model_id.as_str(),
        ),
        (
            "POLICY_DENY",
            "deny",
            "KILL_SWITCH_ACTIVE",
            "u_admin",
            "ai.request",
            policy.hash(),
            "",
            "",
            "",
            "",
        )
    );
    assert_eq!(
        (record.token_in, record.token_out, record.token_total),
        (0, 0, 0)
    );
    assert!(record.tls_info.is_none(), "{:?}", record.tls_info);
}

/// The kill switch blocks every REQUEST, but not the start of the daemon: with an active switch the
/// policy decides about `gateway.bind` (here: allowed), and NO `POLICY_DENY` with
/// `KILL_SWITCH_ACTIVE` is booked. So the daemon starts, listens and refuses every request, and the
/// switch can still be released through a session.
#[test]
fn kill_switch_does_not_govern_gateway_bind() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert!(
        matches!(d, Decision::Allow(_)),
        "the policy decides the bind under an active kill switch, got {d:?}"
    );
    let events: Vec<_> = audit
        .records()
        .iter()
        .map(|r| (r.event_kind.as_str(), r.decision.as_str()))
        .collect();
    assert_eq!(
        events,
        vec![("KILL_SWITCH_TRIGGERED", ""), ("POLICY_ALLOW", "allow")],
        "no KILL_SWITCH_ACTIVE deny may be booked for the bind"
    );
}

/// All kinds in a table: the kill switch blocks each of them except `gateway.bind`, and each has
/// its name from the policy and the audit.
#[test]
fn kill_switch_governs_every_action_except_gateway_bind() {
    assert_eq!(
        [
            (AiAsk::ACTION, AiAsk::GOVERNED_BY_KILL_SWITCH),
            (EgressAsk::ACTION, EgressAsk::GOVERNED_BY_KILL_SWITCH),
            (TunnelAsk::ACTION, TunnelAsk::GOVERNED_BY_KILL_SWITCH),
            (BindAsk::ACTION, BindAsk::GOVERNED_BY_KILL_SWITCH),
        ],
        [
            ("ai.request", true),
            ("net.egress.request", true),
            ("net.tunnel", true),
            ("gateway.bind", false),
        ]
    );
}

/// The policy must still allow the bind under an active kill switch: without an enabled binding the
/// bind is denied, with the reason of the POLICY and not with KILL_SWITCH_ACTIVE.
#[test]
fn kill_switch_active_bind_without_capability_still_denied_by_policy() {
    let json = POLICY_OFFLINE.replace("\"binding_enabled\": true", "\"binding_enabled\": false");
    assert_ne!(
        json, POLICY_OFFLINE,
        "fixture: the binding switch must exist"
    );
    let policy = Policy::parse_checked(&json).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::BindingDisabled,
        "the policy decides the bind, not the kill switch"
    );
    assert!(
        !audit
            .records()
            .iter()
            .any(|r| r.reason_code == "KILL_SWITCH_ACTIVE"),
        "no KILL_SWITCH_ACTIVE record may be booked for the bind"
    );
}

#[test]
fn fail_closed_kill_switch_overrides_all() {
    // Two requests under an active kill switch: the policy would not allow the first one, but it
    // would allow the second.
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    ks.trigger(&mut audit, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");
    let d = decide(
        "u_admin",
        &TunnelAsk {
            destination_id: "dst_x",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::KillSwitchActive);

    // This policy has a capability that fits the request.
    let policy2 = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let d2 = decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy2, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d2), ReasonCode::KillSwitchActive);
    // E3 (§V.9), the records: the switch, then the two denied requests.
    let events: Vec<_> = audit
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
            ("KILL_SWITCH_TRIGGERED", "", ""),
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
            ("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"),
        ]
    );
}

#[test]
fn kill_switch_denies_an_otherwise_allowed_net_egress() {
    // I-5: the kill switch denies a request that the policy allows; without the switch the same
    // request is allowed.
    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ask = EgressAsk {
        destination_id: "dst_anthropic_443",
    };

    // Without the kill switch: allowed.
    let ks_off = KillSwitch::new();
    let mut audit_allow = AuditStore::new();
    let d_allow = decide(
        "u_admin",
        &ask,
        &test_ctx(&policy, &ks_off),
        &mut audit_allow,
    )
    .expect("decide: audit append failed");
    assert!(
        matches!(d_allow, Decision::Allow(_)),
        "control: without KS net.egress.request with a valid scope must be allowed"
    );

    // With the active kill switch: denied.
    let ks_on = KillSwitch::new();
    let mut audit_trigger = AuditStore::new();
    ks_on
        .trigger(&mut audit_trigger, "ph", "test_operator", 1)
        .expect("test: unexpected audit error");
    let mut audit_deny = AuditStore::new();
    let d_deny = decide("u_admin", &ask, &test_ctx(&policy, &ks_on), &mut audit_deny)
        .expect("decide: audit append failed");
    assert_eq!(
        denied(d_deny),
        ReasonCode::KillSwitchActive,
        "I-5: an active KS must block net.egress.request, and no other reason of a denial"
    );
    // E3 (§V.9): the record of the switch itself is in `audit_trigger`, so there is only one here.
    let events_deny: Vec<_> = audit_deny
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
        events_deny,
        vec![("POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE")]
    );
}
