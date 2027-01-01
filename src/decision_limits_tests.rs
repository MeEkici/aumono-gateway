//! The limit of calls, the TTL of a capability, and the time that counts for both. For E3 see
//! `decision_tests.rs`.
//! Included via `#[path]` in `decision_tests.rs` (`mod limits`). ⛔ PATH TRAP: `super::` is
//! `decision::tests` here, NOT `decision`.

use super::*;

/// The context of a cell `secs` seconds after the Unix epoch.
fn ctx_at<'a>(policy: &'a CheckedPolicy, ks: &'a KillSwitch, secs: u64) -> GatewayCtx<'a> {
    GatewayCtx::at(
        policy,
        ks,
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs),
    )
}

// -- The limit of calls --

#[test]
fn limits_rate_exceeded_denies() {
    let policy = Policy::parse_checked(&offline_policy_with_limit(1)).unwrap();
    let ks = KillSwitch::new();

    // First call succeeds
    let mut a1 = AuditStore::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let ctx = test_ctx(&policy, &ks);
    let d1 = decide("u_admin", &ask, &ctx, &mut a1).expect("decide: audit append failed");
    assert_eq!(allowed(d1).capability().id, "cap_bind");

    // Second call fails (rate limit)
    let mut a2 = AuditStore::new();
    let d2 = decide("u_admin", &ask, &ctx, &mut a2).expect("decide: audit append failed");
    let exceeded = ReasonCode::RateLimitExceeded { per_minute: 1 };
    assert_eq!(denied(d2), exceeded);

    let deny = a2
        .records()
        .iter()
        .find(|r| r.reason_code == "RATE_LIMIT_EXCEEDED")
        .expect("RATE_LIMIT_EXCEEDED must appear in audit");
    assert_eq!(deny.event_kind, "POLICY_DENY");
    assert_eq!(deny.detail, "capability:cap_bind;limit_per_minute:1");
    // E3 (§V.9): it is the only record of the second call.
    let events: Vec<_> = a2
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
    assert_eq!(events, vec![("POLICY_DENY", "deny", "RATE_LIMIT_EXCEEDED")]);
}

#[test]
fn limits_within_rate_allows() {
    let policy = Policy::parse_checked(&offline_policy_with_limit(10)).unwrap();
    let ks = KillSwitch::new();

    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let ctx = test_ctx(&policy, &ks);

    for i in 0..10 {
        let mut audit = AuditStore::new();
        let d = decide("u_admin", &ask, &ctx, &mut audit).expect("decide: audit append failed");
        assert!(
            matches!(&d, Decision::Allow(grant) if grant.capability().id == "cap_bind"),
            "call {i} should succeed, got {d:?}"
        );
    }
    let mut audit = AuditStore::new();
    let d = decide("u_admin", &ask, &ctx, &mut audit).expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::RateLimitExceeded { per_minute: 10 },
        "the eleventh call must exceed the limit 10"
    );
}

/// A call counts against the limit of the policy that decides: two versions of a policy with the
/// same counter (the second is loaded with the table of the first), with the limit 10 in the first
/// and 1 in the second.
///
/// FIXTURE TRAP: the order first, second, first matters. The second call is denied only because the
/// counter is shared, and the third passes only because of the limit of its own policy.
#[test]
fn a_call_counts_against_the_limit_of_the_policy_it_is_decided_under() {
    let first = Policy::parse_checked(&offline_policy_with_limit(10)).unwrap();
    let second_json = offline_policy_with_limit(1);
    let hashed = crate::policy::HashedPolicyJson::of(&second_json).unwrap();
    let second = Policy::parse_checked_with(&hashed, first.rate_counters()).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let mut audit = AuditStore::new();

    let d = decide("u_admin", &ask, &test_ctx(&first, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert_eq!(
        allowed(d).capability().id,
        "cap_bind",
        "the first call must be within the limit 10 of the first state"
    );
    let d = decide("u_admin", &ask, &test_ctx(&second, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::RateLimitExceeded { per_minute: 1 },
        "under the second state the shared count 1 must have reached its limit 1"
    );
    let d = decide("u_admin", &ask, &test_ctx(&first, &ks), &mut audit)
        .expect("decide: audit append failed");
    assert_eq!(
        allowed(d).capability().id,
        "cap_bind",
        "under the first state the third call must count against its limit 10"
    );
}

// -- The TTL of a capability (POLICY_SPEC §5 step 5) --

#[test]
fn capability_ttl_expired_denies() {
    // Created long ago, with a TTL of 3600 seconds.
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
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    // E3 (§V.9), two records: the expired capability and then, since no other fits, the denied
    // request.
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
            ("POLICY_DENY", "deny", "CAPABILITY_TTL_EXPIRED"),
            ("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"),
        ]
    );
}

#[test]
fn capability_ttl_valid_allows() {
    // Created at the time of the decision (`test_support::decision_time`): the TTL of 3600 seconds
    // has just begun.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2026-01-01T00:00:00Z");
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
    assert_eq!(allowed(d).capability().id, "cap_bind");
}

#[test]
fn capability_ttl_zero_never_expires() {
    // Created long ago, but a TTL of 0 never expires (`POLICY_SPEC` §4.4).
    let mut v: serde_json::Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(0);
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
    assert_eq!(allowed(d).capability().id, "cap_bind");
}

#[test]
fn capability_ttl_clock_backwards_denies() {
    // Created in the future, as after a clock was set back: fail-closed.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2099-01-01T00:00:00Z");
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
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    // E3 (§V.9): two records, as in `capability_ttl_expired_denies`.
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
            ("POLICY_DENY", "deny", "CAPABILITY_TTL_EXPIRED"),
            ("POLICY_DENY", "deny", "NO_MATCHING_CAPABILITY"),
        ]
    );
}

// -- The time of the decision (`GatewayCtx`) --

/// The rule for the TTL (`POLICY_SPEC` §4.4) at each limit: `0` never expires; any other expires
/// once `ttl_seconds` have passed, and fail-closed also without `now` and with a `now` before
/// `created`.
#[test]
fn ttl_expired_follows_the_rule_at_each_boundary() {
    // (ttl_seconds, created, now, expired)
    let cases: [(u64, u64, Option<u64>, bool); 11] = [
        (0, 0, Some(u64::MAX), false),
        (1, 0, Some(u64::MAX), true),
        (10, 95, Some(100), false),
        (10, 95, None, true),
        (10, 100, Some(99), true),
        (10, 100, Some(100), false),
        (10, 0, Some(9), false),
        (10, 0, Some(10), true),
        (u64::MAX, 0, Some(u64::MAX), true),
        (u64::MAX, 1, Some(u64::MAX), false),
        (u64::MAX, 1, None, true),
    ];
    for (ttl_seconds, created, now, expired) in cases {
        assert_eq!(
            ttl_expired(ttl_seconds, created, now),
            expired,
            "ttl_seconds {ttl_seconds}, created {created}, now {now:?}"
        );
    }
}

/// The rule for the TTL at its other edges: a clock before `created` makes even the longest TTL
/// expire, and `0` never expires, also without `now`.
#[test]
fn ttl_expired_holds_at_its_remaining_edges() {
    // (ttl_seconds, created, now, expired)
    let cases: [(u64, u64, Option<u64>, bool); 2] =
        [(u64::MAX, 2, Some(0), true), (0, 100, None, false)];
    for (ttl_seconds, created, now, expired) in cases {
        assert_eq!(
            ttl_expired(ttl_seconds, created, now),
            expired,
            "ttl_seconds {ttl_seconds}, created {created}, now {now:?}"
        );
    }
}

/// `decide` judges the TTL by the time of its context: the same policy and the same request, one
/// second before the TTL expires and exactly then (`POLICY_SPEC` §4.4).
#[test]
fn decide_judges_the_ttl_by_the_time_of_its_context() {
    // 2001-09-09T01:46:40Z is 1 000 000 000 s after the epoch; the times below are 3599 and 3600 s
    // later.
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2001-09-09T01:46:40Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };

    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_003_599),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");

    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_003_600),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let events: Vec<_> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            (
                "POLICY_DENY",
                "CAPABILITY_TTL_EXPIRED",
                "capability:cap_bind;ttl:3600",
            ),
            ("POLICY_DENY", "NO_MATCHING_CAPABILITY", ""),
        ]
    );
}

/// A fraction of a second does not count as a second (`POLICY_SPEC` §4.4): one nanosecond before
/// its end the TTL still holds, and one nanosecond before `created_at` it has expired.
#[test]
fn a_fraction_of_a_second_does_not_count_as_a_second() {
    // 2001-09-09T01:46:40Z is 1 000 000 000 s after the epoch.
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2001-09-09T01:46:40Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };

    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at(
            &policy,
            &ks,
            SystemTime::UNIX_EPOCH + std::time::Duration::new(1_000_003_599, 999_999_999),
        ),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");

    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at(
            &policy,
            &ks,
            SystemTime::UNIX_EPOCH + std::time::Duration::new(999_999_999, 999_999_999),
        ),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let reasons: Vec<_> = audit
        .records()
        .iter()
        .map(|r| r.reason_code.as_str())
        .collect();
    assert_eq!(
        reasons,
        vec!["CAPABILITY_TTL_EXPIRED", "NO_MATCHING_CAPABILITY"]
    );
}

/// At a time before the Unix epoch every TTL above 0 has expired, also the longest
/// (`POLICY_SPEC` §4.4); a capability with a TTL of 0 is still valid.
#[test]
fn a_time_before_the_unix_epoch_expires_every_ttl_and_keeps_a_ttl_of_zero() {
    let before_epoch = SystemTime::UNIX_EPOCH
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("fixture: the platform represents a time before 1970");
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };

    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(u64::MAX);
    v["metadata"]["created_at"] = json!("2001-09-09T01:46:40Z");
    let longest = Policy::parse_checked(&v.to_string()).expect("fixture: the longest TTL loads");
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at(&longest, &ks, before_epoch),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let reasons: Vec<_> = audit
        .records()
        .iter()
        .map(|r| r.reason_code.as_str())
        .collect();
    assert_eq!(
        reasons,
        vec!["CAPABILITY_TTL_EXPIRED", "NO_MATCHING_CAPABILITY"]
    );

    let without_ttl = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at(&without_ttl, &ks, before_epoch),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");
}

/// At a time before the Unix epoch a TTL that begins at the epoch itself has expired too
/// (`POLICY_SPEC` §4.4).
///
/// Fixture trap: `created_at` is 1970-01-01T00:00:00Z, so 0. The longest TTL cannot have passed
/// since then: it has expired only because there is no time.
#[test]
fn a_time_before_the_unix_epoch_expires_a_ttl_from_the_epoch_itself() {
    let before_epoch = SystemTime::UNIX_EPOCH
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("fixture: the platform represents a time before 1970");
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(u64::MAX);
    v["metadata"]["created_at"] = json!("1970-01-01T00:00:00Z");
    let policy = Policy::parse_checked(&v.to_string()).expect("fixture: the longest TTL loads");
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &GatewayCtx::at(&policy, &ks, before_epoch),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let reasons: Vec<_> = audit
        .records()
        .iter()
        .map(|r| r.reason_code.as_str())
        .collect();
    assert_eq!(
        reasons,
        vec!["CAPABILITY_TTL_EXPIRED", "NO_MATCHING_CAPABILITY"]
    );
}

/// The Unix epoch itself is a valid time for a decision: no second has passed since a `created_at`
/// of 1970-01-01T00:00:00Z, so the TTL still holds.
#[test]
fn the_unix_epoch_itself_is_a_time_of_decision() {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(10);
    v["metadata"]["created_at"] = json!("1970-01-01T00:00:00Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &BindAsk {
            address: "127.0.0.1",
        },
        &ctx_at(&policy, &ks, 0),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");
}

/// A wall clock that was set forward opens no new window: with a limit of 1 the second call is
/// denied, even if the wall clock of its context is an hour ahead.
///
/// Fixture trap: the two contexts differ only in the wall clock.
#[test]
fn a_wall_clock_set_forward_opens_no_new_window() {
    let policy = Policy::parse_checked(&offline_policy_with_limit(1)).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_000_020),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_003_620),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::RateLimitExceeded { per_minute: 1 },
        "a wall clock set forward must not open a new window"
    );
}

/// A window is 60 s on the monotonic clock from the first call on (`POLICY_SPEC` §4.6): with a
/// limit of 1 a second call is denied until the last nanosecond of the window, and the first one
/// after it counts in a new window.
///
/// Fixture trap: the first call is 30 s after `decision_instant`; a window that began at that
/// instant and not at the first call would already be over at the second.
#[test]
fn a_counting_window_is_sixty_seconds_from_the_first_call() {
    let policy = Policy::parse_checked(&offline_policy_with_limit(1)).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let start = crate::test_support::decision_instant();
    let after = |secs, nanos| start + std::time::Duration::new(secs, nanos);
    let mut audit = AuditStore::new();

    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at_instant(&policy, &ks, after(30, 0)),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(allowed(d).capability().id, "cap_bind");
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at_instant(&policy, &ks, after(89, 999_999_999)),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        denied(d),
        ReasonCode::RateLimitExceeded { per_minute: 1 },
        "the last nanosecond of the window must still count in it"
    );
    let d = decide(
        "u_admin",
        &ask,
        &GatewayCtx::at_instant(&policy, &ks, after(90, 0)),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        allowed(d).capability().id,
        "cap_bind",
        "sixty seconds after the first call a new window must open"
    );
}

/// After an expired capability the next one that fits decides: the records name the expired one and
/// then the grant of the next.
#[test]
fn a_capability_after_an_expired_one_still_grants() {
    let mut v: Value = serde_json::from_str(POLICY_OFFLINE).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2020-01-01T00:00:00Z");
    let mut open = v["capabilities"][0].clone();
    open["id"] = json!("cap_bind_open");
    open["ttl_seconds"] = json!(0);
    v["capabilities"]
        .as_array_mut()
        .expect("fixture: capabilities is a list")
        .push(open);
    v["roles"][0]["capability_refs"]
        .as_array_mut()
        .expect("fixture: capability_refs is a list")
        .push(json!("cap_bind_open"));
    let policy =
        Policy::parse_checked(&v.to_string()).expect("fixture: two bind capabilities load");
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
    assert_eq!(allowed(d).capability().id, "cap_bind_open");
    let events: Vec<_> = audit
        .records()
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            (
                "POLICY_DENY",
                "CAPABILITY_TTL_EXPIRED",
                "capability:cap_bind;ttl:3600",
            ),
            (
                "POLICY_ALLOW",
                "CAPABILITY_MATCHED",
                "capability:cap_bind_open",
            ),
        ]
    );
}

/// An expired capability uses no call of its limit: the TTL is checked before the call counts.
#[test]
fn an_expired_capability_uses_no_call_of_its_limit() {
    // 2001-09-09T01:46:40Z is 1 000 000 000 s after the epoch. Both contexts have the same
    // monotonic instant (`GatewayCtx::at`), so the second call counts in the window of the first.
    let mut v: Value = serde_json::from_str(&offline_policy_with_limit(1)).unwrap();
    v["capabilities"][0]["ttl_seconds"] = json!(3600);
    v["metadata"]["created_at"] = json!("2001-09-09T01:46:40Z");
    let policy = Policy::parse_checked(&v.to_string()).unwrap();
    let ks = KillSwitch::new();
    let ask = BindAsk {
        address: "127.0.0.1",
    };
    let mut audit = AuditStore::new();
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_003_600),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(denied(d), ReasonCode::NoMatchingCapability);
    let d = decide(
        "u_admin",
        &ask,
        &ctx_at(&policy, &ks, 1_000_003_599),
        &mut audit,
    )
    .expect("decide: audit append failed");
    assert_eq!(
        allowed(d).capability().id,
        "cap_bind",
        "the expired call must not have used the only call of the limit"
    );
}

/// `GatewayCtx::new` takes wall clock and monotonic clock when it is called, not earlier ones.
///
/// Fixture trap: the cell first builds one context, waits 1.1 s and then reads both clocks itself
/// before and after the second. The margin of 1 s allows for a wall clock that is changed in
/// between; the monotonic clock needs none.
#[test]
fn a_context_built_at_the_boundary_carries_both_clocks_of_its_construction() {
    let policy = Policy::parse_checked(POLICY_OFFLINE).unwrap();
    let ks = KillSwitch::new();
    let margin = std::time::Duration::from_secs(1);
    let _earlier = GatewayCtx::new(&policy, &ks);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (before, before_instant) = (SystemTime::now(), std::time::Instant::now());
    let ctx = GatewayCtx::new(&policy, &ks);
    let (after, after_instant) = (SystemTime::now(), std::time::Instant::now());
    assert!(
        before <= ctx.now() + margin && ctx.now() <= after + margin,
        "the context must carry the wall clock of its construction"
    );
    assert!(
        before_instant <= ctx.instant() && ctx.instant() <= after_instant,
        "the context must carry the monotonic clock of its construction"
    );
}
