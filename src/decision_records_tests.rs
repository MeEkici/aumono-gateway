//! The records of a decision: every way out of `decide()` has its own, a refused one ends the
//! decision, and its detail is sanitized.
//! Included via `#[path]` in `decision_tests.rs` (`mod records`). ⛔ PATH TRAP: `super::` is
//! `decision::tests` here, NOT `decision`.

use super::*;

#[test]
fn every_deny_audits() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let ctx = test_ctx(&policy, &ks);

    // D3 (`DECIDE_PATH_MATRIX`): SubjectNotFound.
    let mut a2 = AuditStore::new();
    decide(
        "ghost",
        &BindAsk {
            address: "127.0.0.1",
        },
        &ctx,
        &mut a2,
    )
    .expect("decide: audit append failed");
    assert_eq!(a2.len(), 1);
    let rec = &a2.records()[0];
    assert_eq!(rec.event_kind, "POLICY_DENY");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "SUBJECT_NOT_FOUND");

    // D4 (`DECIDE_PATH_MATRIX`): SubjectDisabled.
    let mut a3 = AuditStore::new();
    decide(
        "u_disabled",
        &BindAsk {
            address: "127.0.0.1",
        },
        &ctx,
        &mut a3,
    )
    .expect("decide: audit append failed");
    assert_eq!(a3.len(), 1);
    let rec = &a3.records()[0];
    assert_eq!(rec.event_kind, "POLICY_DENY");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "SUBJECT_DISABLED");

    // D13: NoMatchingCapability, a bind to another address.
    let mut a5 = AuditStore::new();
    decide(
        "u_admin",
        &BindAsk {
            address: "10.0.0.1:9999",
        },
        &ctx,
        &mut a5,
    )
    .expect("decide: audit append failed");
    assert_eq!(a5.len(), 1);
    let rec = &a5.records()[0];
    assert_eq!(rec.event_kind, "POLICY_DENY");
    assert_eq!(rec.decision, "deny");
    assert_eq!(rec.reason_code, "NO_MATCHING_CAPABILITY");
}

#[test]
fn full_allow_audits() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    allowed(d);
    assert!(!audit.is_empty());
    assert_eq!(audit.records()[0].event_kind, "POLICY_ALLOW");
}

// -- Decisions in a chain with other events --

/// The chain verifies with an event of another kind before the record of decide().
#[test]
fn lifecycle_chain_integrity() {
    let mut audit = AuditStore::new();

    // An event that is not from decide().
    audit
        .append(&AuditEvent {
            event_kind: crate::audit::EventKind::GatewayStarted,
            policy_hash: "ph",
            subject_id: "system",
            action: "start",
            decision: crate::audit::AuditDecision::Allow,
            reason_code: crate::audit::AuditReason::BootOk,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");

    let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
    let ks = KillSwitch::new();
    decide(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");

    // The chain verifies, with both events in it.
    assert!(audit.verify_chain().is_ok());
    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(kinds, vec!["GATEWAY_STARTED", "POLICY_ALLOW"]);
}

// -- Every way out of decide() has its record (I-3, P3a) --

/// The LAST record of a decision has this event_kind, decision and reason_code; a failure names
/// `path_name`.
fn assert_audit_record(
    audit: &AuditStore,
    path_name: &str,
    expected_event_kind: &str,
    expected_decision: &str,
    expected_reason_code: &str,
) {
    let records = audit.records();
    let last = records
        .iter()
        .rev()
        .find(|r| r.event_kind == "POLICY_DENY" || r.event_kind == "POLICY_ALLOW")
        .unwrap_or_else(|| {
            panic!(
                "[{path_name}] no POLICY_DENY/POLICY_ALLOW audit record found. Records: {:?}",
                records.iter().map(|r| &r.event_kind).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        last.event_kind, expected_event_kind,
        "[{path_name}] wrong event_kind"
    );
    assert_eq!(
        last.decision, expected_decision,
        "[{path_name}] wrong decision"
    );
    assert_eq!(
        last.reason_code, expected_reason_code,
        "[{path_name}] wrong reason_code"
    );
}

#[test]
fn i3_p3a_every_decide_path_audits_with_correct_reason_code() {
    // I-3, P3a: the last record fits the way on which decide() has returned. There are seven: six
    // deny, one allows; the last denial, 13, has two reasons. The numbers 1 to 13 are D1 to D13 of
    // `DECIDE_PATH_MATRIX`, and 14 is A1; D2, D5, D7, D8, D10, D11 and D12 have no way out.

    let policy_offline = Policy::parse_checked(POLICY_OFFLINE).unwrap();

    // 1: KillSwitchActive.
    {
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        ks.trigger(&mut audit, "ph", "test_op", 1)
            .expect("test: unexpected audit error");
        let before = audit.records().len();
        let d = decide(
            "u_admin",
            &AiAsk {
                provider: "anthropic",
                model: "claude-3-5-sonnet",
            },
            &test_ctx(&policy_offline, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_eq!(denied(d), ReasonCode::KillSwitchActive);
        assert!(
            audit.records().len() > before,
            "[KillSwitchActive] no new audit record after decide()"
        );
        assert_audit_record(
            &audit,
            "KillSwitchActive",
            "POLICY_DENY",
            "deny",
            "KILL_SWITCH_ACTIVE",
        );
    }

    // 3: SubjectNotFound.
    {
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "ghost",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy_offline, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "SubjectNotFound",
            "POLICY_DENY",
            "deny",
            "SUBJECT_NOT_FOUND",
        );
    }

    // 4: SubjectDisabled.
    {
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "u_disabled",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy_offline, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "SubjectDisabled",
            "POLICY_DENY",
            "deny",
            "SUBJECT_DISABLED",
        );
    }

    // 6: BindingDisabled.
    {
        let mut v: serde_json::Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
        v["bindings"][0]["binding_enabled"] = json!(false);
        let policy_bd = Policy::parse_checked(&v.to_string()).unwrap();
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "u_admin",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy_bd, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "BindingDisabled",
            "POLICY_DENY",
            "deny",
            "BINDING_DISABLED",
        );
    }

    // 9: RateLimitExceeded.
    {
        let policy_one_call = Policy::parse_checked(&offline_policy_with_limit(1)).unwrap();
        let ks = KillSwitch::new();
        // The first call uses the limit up.
        let mut a1 = AuditStore::new();
        let ask = BindAsk {
            address: "127.0.0.1",
        };
        let ctx = test_ctx(&policy_one_call, &ks);
        decide("u_admin", &ask, &ctx, &mut a1).expect("decide: audit append failed");
        // The second one is above it.
        let mut audit = AuditStore::new();
        decide("u_admin", &ask, &ctx, &mut audit).expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "RateLimitExceeded",
            "POLICY_DENY",
            "deny",
            "RATE_LIMIT_EXCEEDED",
        );
    }

    // 13: NoMatchingCapability, since the scope does not fit.
    {
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "u_admin",
            &BindAsk {
                address: "10.0.0.1:9999", // Not in the scope.
            },
            &test_ctx(&policy_offline, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "NoMatchingCapability",
            "POLICY_DENY",
            "deny",
            "NO_MATCHING_CAPABILITY",
        );
    }

    // 13: ModelNotAllowed, since the scope names the provider but not the model.
    {
        let policy = Policy::parse_checked(POLICY_EGRESS).unwrap();
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "u_admin",
            &AiAsk {
                provider: "anthropic",
                model: "not-in-the-scope",
            },
            &test_ctx(&policy, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "ModelNotAllowed",
            "POLICY_DENY",
            "deny",
            "MODEL_NOT_ALLOWED",
        );
    }

    // 14: CapabilityMatched, allowed.
    {
        let ks = KillSwitch::new();
        let mut audit = AuditStore::new();
        decide(
            "u_admin",
            &BindAsk {
                address: "127.0.0.1",
            },
            &test_ctx(&policy_offline, &ks),
            &mut audit,
        )
        .expect("decide: audit append failed");
        assert_audit_record(
            &audit,
            "CapabilityMatched",
            "POLICY_ALLOW",
            "allow",
            "CAPABILITY_MATCHED",
        );
    }
}

/// I-3: an expired capability has a record of its own (POLICY_DENY with CAPABILITY_TTL_EXPIRED),
/// while decide() returns NoMatchingCapability: the audit also shows the REAL reason.
#[test]
fn i3_capability_ttl_expired_emits_audit_before_fallthrough() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2020-01-01T00:00:00Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        &mut audit,
    )
    .expect("decide: audit append failed");
    // The result: no other capability matches.
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);

    // The record of the expired capability is there …
    let ttl_record = audit
        .records()
        .iter()
        .find(|r| r.reason_code == "CAPABILITY_TTL_EXPIRED")
        .expect("[CapabilityTtlExpired] no CAPABILITY_TTL_EXPIRED in the audit trail");
    assert_eq!(ttl_record.event_kind, "POLICY_DENY");
    assert_eq!(ttl_record.decision, "deny");

    // … and that of the result is the last one.
    let last = audit.records().last().unwrap();
    assert_eq!(last.reason_code, "NO_MATCHING_CAPABILITY");
}

// -- A refused record ends the decision (I-3, I-41) --

/// A sink that refuses its first record and appends every further one to a real store; it remembers
/// kind, decision and reason of the refused one.
///
/// Fixture trap: if it refused every record, a decision that ignored the first refusal would fail
/// at the next record with the same error, and the cell would not notice.
struct RefusesTheFirstRecord {
    store: AuditStore,
    refused: Option<[String; 3]>,
}

impl crate::audit::AuditSink for RefusesTheFirstRecord {
    fn append(
        &mut self,
        event: &crate::audit::AuditEvent<'_>,
    ) -> Result<(), crate::audit::AuditError> {
        if self.refused.is_none() {
            let record = [
                event.event_kind.as_str(),
                event.decision.as_str(),
                event.reason_code.as_str(),
            ];
            self.refused = Some(record.map(String::from));
            return Err(crate::audit::AuditError::RuntimeCapReached);
        }
        self.store.append(event)
    }

    fn output(&self) -> &crate::report::Sink {
        crate::audit::AuditSink::output(&self.store)
    }
}

/// Decides about `ask` for `subject_id` with a sink that refuses the first record: `decide` ends
/// with the error of the sink, and the refused record is `refused` (kind, decision, reason), that
/// of the expected way out.
fn the_refused_record_fails_the_decision<'p, A: Ask>(
    subject_id: &str,
    ask: &A,
    ctx: &GatewayCtx<'p>,
    refused: [&str; 3],
) where
    A::Grant<'p>: std::fmt::Debug,
{
    let mut sink = RefusesTheFirstRecord {
        store: AuditStore::new(),
        refused: None,
    };
    let err = decide(subject_id, ask, ctx, &mut sink)
        .expect_err("a refused record ends the decision with the error of the sink");
    assert_eq!(err, crate::audit::AuditError::RuntimeCapReached);
    assert_eq!(
        sink.refused,
        Some(refused.map(String::from)),
        "the refused record is the one of this exit"
    );
}

#[test]
fn a_refused_kill_switch_record_fails_the_decision() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    ks.trigger(&mut AuditStore::new(), "ph", "test_op", 1)
        .expect("fixture: the kill switch turns on");
    the_refused_record_fails_the_decision(
        "u_admin",
        &AiAsk {
            provider: "anthropic",
            model: "claude-3-5-sonnet",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "KILL_SWITCH_ACTIVE"],
    );
}

#[test]
fn a_refused_record_of_an_unknown_subject_fails_the_decision() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "ghost",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "SUBJECT_NOT_FOUND"],
    );
}

#[test]
fn a_refused_record_of_a_disabled_subject_fails_the_decision() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "u_disabled",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "SUBJECT_DISABLED"],
    );
}

#[test]
fn a_refused_record_of_a_disabled_binding_fails_the_decision() {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["bindings"][0]["binding_enabled"] = json!(false);
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "BINDING_DISABLED"],
    );
}

#[test]
fn a_refused_ttl_record_fails_the_decision() {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2020-01-01T00:00:00Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "CAPABILITY_TTL_EXPIRED"],
    );
}

#[test]
fn a_refused_rate_record_fails_the_decision() {
    let policy = Policy::parse_checked(&offline_policy_with_limit(1)).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let ctx = test_ctx(&policy, &ks);
    allowed(
        decide("u_admin", &ask, &ctx, &mut AuditStore::new())
            .expect("fixture: the first call is booked"),
    );
    the_refused_record_fails_the_decision(
        "u_admin",
        &ask,
        &ctx,
        ["POLICY_DENY", "deny", "RATE_LIMIT_EXCEEDED"],
    );
}

#[test]
fn a_refused_allow_record_fails_the_decision() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_ALLOW", "allow", "CAPABILITY_MATCHED"],
    );
}

#[test]
fn a_refused_record_of_no_matching_capability_fails_the_decision() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    the_refused_record_fails_the_decision(
        "u_admin",
        &BindAsk {
            address: "10.0.0.1:9999",
        },
        &test_ctx(&policy, &ks),
        ["POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"],
    );
}

// -- The sanitized detail --
//
// I-26 class 5, AUDIT_HMAC_SPEC §6: `audit_append.rs::push_record` sanitizes the detail.

#[test]
fn emit_decision_event_sanitizes_ansi_escape_in_detail() {
    // A terminal escape in the detail does not get into the record raw.
    let mut audit = AuditStore::new();
    let trail = Trail {
        policy_hash: "ph",
        subject_id: "u_test",
        action: "ai.request",
    };
    emit_decision_event(
        &mut audit,
        &trail,
        crate::audit::EventKind::PolicyDeny,
        crate::audit::AuditDecision::Deny,
        crate::audit::AuditReason::NoMatchingCapability,
        "\x1b[31mEvil-Decision\x1b[0m",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_DENY")
        .expect("POLICY_DENY audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mEvil-Decision0x1b[0m");
}

#[test]
fn emit_decision_event_at_cap_printable_preserved() {
    // A printable detail of exactly 512 bytes stays as it is (P6, `MATRIX_RULES` §V.16.12).
    let mut audit = AuditStore::new();
    let trail = Trail {
        policy_hash: "ph",
        subject_id: "u_test",
        action: "ai.request",
    };
    let input = "I".repeat(512);
    emit_decision_event(
        &mut audit,
        &trail,
        crate::audit::EventKind::PolicyAllow,
        crate::audit::AuditDecision::Allow,
        crate::audit::AuditReason::CapabilityMatched,
        &input,
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_ALLOW")
        .expect("event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap for printable");
}

#[test]
fn emit_decision_event_over_cap_truncated_with_marker() {
    // A detail of 600 bytes is cut at the limit and marked.
    let mut audit = AuditStore::new();
    let trail = Trail {
        policy_hash: "ph",
        subject_id: "u_test",
        action: "ai.request",
    };
    let input = "J".repeat(600);
    emit_decision_event(
        &mut audit,
        &trail,
        crate::audit::EventKind::PolicyAllow,
        crate::audit::AuditDecision::Allow,
        crate::audit::AuditReason::CapabilityMatched,
        &input,
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_ALLOW")
        .expect("event must exist");
    assert_eq!(evt.detail, format!("{}...", "J".repeat(512)));
}

#[test]
fn emit_decision_event_chain_remains_verifiable_after_sanitize() {
    // The hashes are made from the sanitized detail, so the chain verifies.
    let mut audit = AuditStore::new();
    let trail = Trail {
        policy_hash: "ph",
        subject_id: "u_test",
        action: "ai.request",
    };
    emit_decision_event(
        &mut audit,
        &trail,
        crate::audit::EventKind::PolicyDeny,
        crate::audit::AuditDecision::Deny,
        crate::audit::AuditReason::NoMatchingCapability,
        "\x1b[31m\x07Attack\x1b[0m",
    )
    .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}
