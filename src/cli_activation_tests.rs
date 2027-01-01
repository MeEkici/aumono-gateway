//! Module tests for activating the policy: the anchor is checked before the content, and a policy
//! that is foreign, older or read differently is refused; `policy confirm` anchors only a valid
//! policy and does so exactly once; every activation books its records for transparency.
//! Included via `#[path]` in `cli_tests.rs` (`mod activation`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- POLICY_SPEC §3.4: the one way to activate a policy --

/// A chain with exactly ONE record that carries an anchor.
fn audit_with_anchor(kind: EventKind, hash: &str) -> crate::audit::KeyedChain {
    let mut audit = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&AuditEvent {
            event_kind: kind,
            policy_hash: hash,
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("anchor append");
    audit
}

/// With an anchor that fits, the policy is handed out.
#[test]
fn activate_ok_when_anchor_matches() {
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(test_offline_policy()));
    let policy = crate::cli_util::activate_policy_verified(
        test_offline_policy(),
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect("a matching anchor MUST give Ok");
    assert!(
        policy.policy().network.offline_mode,
        "the policy returned is the one checked"
    );
}

/// The returned policy has THE SAME hash that was checked.
#[test]
fn activate_returns_hash_used_for_comparison() {
    let expected = hash_of(test_offline_policy());
    let audit = audit_with_anchor(EventKind::PolicyActivated, &expected);
    let policy = crate::cli_util::activate_policy_verified(
        test_offline_policy(),
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect("a matching anchor MUST give Ok");
    assert_eq!(
        policy.hash(),
        expected,
        "returned == hash checked == anchor"
    );
}

/// A policy other than the anchored one gives `AnchorMismatch` with BOTH values.
#[test]
fn activate_rejects_anchor_mismatch() {
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(test_offline_policy()));
    let other = test_online_policy();
    let err = crate::cli_util::activate_policy_verified(
        &other,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("a foreign policy MUST be rejected");
    match err {
        crate::cli_util::PolicyActivationError::AnchorMismatch { anchor, actual } => {
            assert_eq!(
                anchor,
                hash_of(test_offline_policy()),
                "the value of the anchor"
            );
            assert_eq!(actual, hash_of(&other), "the actual value");
        }
        e => panic!("expected AnchorMismatch, got: {e:?}"),
    }
}

/// An EMPTY anchor is out of form: it cannot be measured, and the error names the cause. That is
/// neither "no anchor" nor a mismatch.
#[test]
fn activate_rejects_empty_anchor() {
    let audit = audit_with_anchor(EventKind::PolicyUpdated, "");
    let err = crate::cli_util::activate_policy_verified(
        test_offline_policy(),
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("an empty anchor MUST be rejected");
    match err {
        crate::cli_util::PolicyActivationError::AnchorUnreadable(cause) => {
            assert_eq!(
                cause,
                "policy anchor record POLICY_UPDATED at seq 0 has an empty policy_hash"
            );
        }
        e => panic!("expected AnchorUnreadable, got: {e:?}"),
    }
}

/// An empty chain gives `NoAnchor`, so a confirmation is needed, and no mismatch.
#[test]
fn activate_rejects_no_anchor() {
    let audit = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    let err = crate::cli_util::activate_policy_verified(
        test_offline_policy(),
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("without an anchor it MUST be rejected");
    assert!(
        matches!(err, crate::cli_util::PolicyActivationError::NoAnchor),
        "got: {err:?}"
    );
}

/// Fail-closed: a corrupt pivot of a rotation gives `AnchorUnreadable` and NOT `NoAnchor`, since
/// "cannot be measured" is not "not there".
#[test]
fn activate_rejects_unreadable_anchor() {
    let mut audit = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    audit
        .append(&AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=notanumber;ss_counter=none;run_active=false;started_seq=none",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("pivot append");
    let err = crate::cli_util::activate_policy_verified(
        test_offline_policy(),
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("a corrupt pivot MUST be rejected");
    assert!(
        matches!(
            err,
            crate::cli_util::PolicyActivationError::AnchorUnreadable(_)
        ),
        "got: {err:?}"
    );
}

/// The proof is created for the bytes whose hash is the last anchor, whether `init`, an activation
/// or a change of a provider set it; and it passes its own second check against the same chain.
#[test]
fn verify_policy_anchor_accepts_the_anchored_bytes_from_every_anchor_kind() {
    for kind in [
        EventKind::GatewayInit,
        EventKind::PolicyActivated,
        EventKind::PolicyUpdated,
    ] {
        let name = kind.as_str();
        let mut audit = audit_with_anchor(kind, &hash_of(test_offline_policy()));
        let source = crate::cli_util::verify_policy_anchor(test_offline_policy(), &audit)
            .unwrap_or_else(|e| panic!("{name}: anchored bytes MUST give the proof: {e:?}"));
        source
            .with_chain(&mut audit)
            .check()
            .map(drop)
            .unwrap_or_else(|e| panic!("{name}: the proof holds against the same chain: {e:?}"));
    }
}

/// Bytes other than the anchored ones give `AnchorMismatch` with BOTH values: the anchor of the
/// chain and the hash of the bytes that were read.
#[test]
fn verify_policy_anchor_rejects_changed_bytes_with_both_hashes() {
    let audit = audit_with_anchor(EventKind::PolicyUpdated, &hash_of(test_offline_policy()));
    let other = test_online_policy();
    let err = crate::cli_util::verify_policy_anchor(&other, &audit)
        .err()
        .expect("changed bytes MUST be rejected");
    match err {
        crate::cli_util::PolicyActivationError::AnchorMismatch { anchor, actual } => {
            assert_eq!(
                anchor,
                hash_of(test_offline_policy()),
                "the value of the anchor"
            );
            assert_eq!(
                actual,
                hash_of(&other),
                "the actual value of the bytes read"
            );
        }
        e => panic!("expected AnchorMismatch, got: {e:?}"),
    }
}

/// An empty chain gives `NoAnchor`, so a confirmation is needed; a corrupt pivot of a rotation
/// gives `AnchorUnreadable`, since "cannot be measured" is not "not there".
#[test]
fn verify_policy_anchor_rejects_an_empty_chain_and_an_unreadable_pivot() {
    let empty = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    let err = crate::cli_util::verify_policy_anchor(test_offline_policy(), &empty)
        .err()
        .expect("without an anchor it MUST be rejected");
    assert!(
        matches!(err, crate::cli_util::PolicyActivationError::NoAnchor),
        "got: {err:?}"
    );

    let mut broken = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    broken
        .append(&AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "ks_seq=notanumber;ss_counter=none;run_active=false;started_seq=none",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: pivot append");
    let err = crate::cli_util::verify_policy_anchor(test_offline_policy(), &broken)
        .err()
        .expect("an unreadable anchor MUST be rejected");
    assert!(
        matches!(
            err,
            crate::cli_util::PolicyActivationError::AnchorUnreadable(_)
        ),
        "got: {err:?}"
    );
}

/// The proof is bound to ITS bytes. If the chain gets a new anchor afterwards, because another
/// state was confirmed, its second check fails with `AnchorMismatch`: the new anchor against the
/// hash of the proof. The second check in the writing core relies on exactly this.
#[test]
fn anchored_policy_source_fails_its_recheck_after_a_newer_anchor() {
    let mut audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(test_offline_policy()));
    let source = crate::cli_util::verify_policy_anchor(test_offline_policy(), &audit)
        .expect("fixture: the proof arises on the anchored chain");
    let online = test_online_policy();
    audit
        .append(&AuditEvent {
            event_kind: EventKind::PolicyActivated,
            policy_hash: &hash_of(&online),
            subject_id: "uid:test",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: a new anchor");
    match source.with_chain(&mut audit).check() {
        Err(crate::cli_util::PolicyActivationError::AnchorMismatch { anchor, actual }) => {
            assert_eq!(anchor, hash_of(&online), "the NEW anchor");
            assert_eq!(
                actual,
                hash_of(test_offline_policy()),
                "the hash of the proof"
            );
        }
        Err(other) => panic!("expected AnchorMismatch, got: {other:?}"),
        Ok(_) => panic!("expected AnchorMismatch, got: Ok"),
    }
}

/// Fail-closed: JSON that cannot be hashed gives `Hash` and does not pass.
#[test]
fn activate_rejects_unhashable_json() {
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(test_offline_policy()));
    let err = crate::cli_util::activate_policy_verified(
        "{ invalid json }",
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("JSON that cannot be hashed MUST be rejected");
    assert!(
        matches!(err, crate::cli_util::PolicyActivationError::Hash(_)),
        "got: {err:?}"
    );
}

/// With an anchor that fits but an invalid policy, the result is `Invalid`.
/// Fixture trap: the anchor is set to the hash of the INVALID policy; otherwise the comparison with
/// the anchor would catch it before the check of the schema.
#[test]
fn activate_rejects_invalid_schema() {
    let bad = r#"{"policy_version":"2"}"#;
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(bad));
    let err = crate::cli_util::activate_policy_verified(
        bad,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("a policy invalid by the schema MUST be rejected");
    assert!(
        matches!(err, crate::cli_util::PolicyActivationError::Invalid(_)),
        "got: {err:?}"
    );
}

/// The order: a policy that is invalid AND has the wrong anchor gives `AnchorMismatch` and NOT
/// `Invalid`, since the origin comes before the content.
#[test]
fn activate_checks_anchor_before_parse() {
    let bad = r#"{"policy_version":"2"}"#;
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(test_offline_policy()));
    let err = crate::cli_util::activate_policy_verified(
        bad,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("both gates take hold: the FIRST one decides");
    assert!(
        matches!(
            err,
            crate::cli_util::PolicyActivationError::AnchorMismatch { .. }
        ),
        "the gate of the anchor MUST take hold before the gate of the schema, got: {err:?}"
    );
}

/// A rollback: an OLD policy that was once confirmed is put back.
/// Fixture trap: its hash IS in the chain, only not as the last one.
#[test]
fn activate_rejects_replay_of_older_policy() {
    let policy_a = test_offline_policy();
    let policy_b = test_online_policy();
    let mut audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(policy_a));
    audit
        .append(&AuditEvent {
            event_kind: EventKind::PolicyUpdated,
            policy_hash: &hash_of(&policy_b),
            subject_id: "system",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("the second anchor");

    let err = crate::cli_util::activate_policy_verified(
        policy_a,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("playing back the OLD policy MUST be rejected");
    match err {
        crate::cli_util::PolicyActivationError::AnchorMismatch { anchor, actual } => {
            assert_eq!(
                anchor,
                hash_of(&policy_b),
                "the NEWEST anchor is the valid one"
            );
            assert_eq!(actual, hash_of(policy_a), "the old one was played back");
        }
        e => panic!("expected AnchorMismatch, got: {e:?}"),
    }
}

/// Bytes that have the hash of the anchor but can be read differently do not activate: with a key
/// that is there twice, the canonical form keeps the last value, while the load refuses the
/// duplicate.
/// Fixture trap: the policy with the duplicate has the hash of the anchor, and its first version of
/// `metadata` alone would make a different valid policy; taking the first value would activate that
/// one under a foreign anchor.
#[test]
fn activate_rejects_a_duplicate_key_that_keeps_the_anchored_hash() {
    let anchored = test_offline_policy();
    let first = r#""metadata": { "created_at": "2026-01-02T00:00:00Z" },"#;
    let rest = anchored
        .strip_prefix('{')
        .expect("fixture: the policy is an object");
    let duplicate = format!("{{{first}{rest}");
    assert_eq!(
        hash_of(&duplicate),
        hash_of(anchored),
        "fixture: the duplicate has the hash of the anchor"
    );
    let first_version = anchored.replace(
        r#""metadata": { "created_at": "2026-01-01T00:00:00Z" },"#,
        first,
    );
    assert_ne!(
        first_version, anchored,
        "fixture: the first version replaces `metadata`"
    );
    crate::policy_schema::Policy::parse(&first_version)
        .expect("fixture: the first version is a valid policy by itself");
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(anchored));
    let err = crate::cli_util::activate_policy_verified(
        &duplicate,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("a duplicate under the hash of the anchor must not activate");
    match err {
        crate::cli_util::PolicyActivationError::Invalid(
            crate::policy_schema::PolicyError::ParseError(cause),
        ) => {
            assert!(
                cause.starts_with("duplicate field `metadata` at line "),
                "the cause names the duplicate: {cause}"
            );
        }
        e => panic!("expected Invalid(ParseError), got: {e:?}"),
    }
}

/// The same for the envelope made of the special key of `serde_json` (feature `raw_value`): the
/// canonical form reads its text as the anchored policy, while the load does not know the key.
/// Fixture trap: the envelope has the hash of the anchor.
#[test]
fn activate_rejects_a_raw_value_envelope_that_keeps_the_anchored_hash() {
    let anchored = test_offline_policy();
    let envelope = format!(
        "{{\"$serde_json::private::RawValue\": {}}}",
        serde_json::to_string(anchored).expect("fixture: the text can be written as a string")
    );
    assert_eq!(
        hash_of(&envelope),
        hash_of(anchored),
        "fixture: the hull has the hash of the anchor"
    );
    let audit = audit_with_anchor(EventKind::PolicyActivated, &hash_of(anchored));
    let err = crate::cli_util::activate_policy_verified(
        &envelope,
        &audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .expect_err("the hull under the hash of the anchor must not activate");
    match err {
        crate::cli_util::PolicyActivationError::Invalid(
            crate::policy_schema::PolicyError::ParseError(cause),
        ) => {
            assert!(
                cause.starts_with("unknown field `$serde_json::private::RawValue`, expected one of `policy_version`, "),
                "the cause names the special key: {cause}"
            );
        }
        e => panic!("expected Invalid(ParseError), got: {e:?}"),
    }
}

/// The START really calls this check, which the cells above alone do not show. Both directions are
/// in ONE cell.
/// Fixture trap: only the limit of calls of `cap_bind` changes, so the policy can still start and
/// only its hash is different; `assert_ne!` makes sure that the replacement took effect.
#[test]
fn e2e_start_rejects_unconfirmed_policy_then_accepts_after_confirm() {
    let passphrase = "policy-anchor-e2e-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    let original = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let edited = original.replace(
        "\"max_calls_per_minute\": 60",
        "\"max_calls_per_minute\": 61",
    );
    assert_ne!(original, edited, "fixture: the replacement MUST take hold");
    std::fs::write(home.join(POLICY_FILE), &edited).expect("write edited policy");

    // Without a confirmation the start refuses.
    let (code, stderr_buf) = spawn_start_until_exit(home, passphrase);
    assert_eq!(
        code,
        Some(1),
        "a policy that is not confirmed MUST refuse the start: {stderr_buf}"
    );
    assert_line(
        &stderr_buf,
        &format!(
            "error: policy does not match the last confirmed one (anchor={}, actual={}) - verify \
             the change was intended, then confirm it",
            hash_of(&original),
            hash_of(&edited)
        ),
    );

    // After the confirmation the same state starts.
    e2e_confirm_policy(home, passphrase);
    let child = start_daemon_with_socket(home, passphrase);
    drop(child);
}

/// If the load of the start dropped the last line of the chain, the start names it once, although
/// it reads the chain again to record its refusal.
#[test]
fn e2e_start_names_a_discarded_line_once() {
    let passphrase = "policy-anchor-e2e-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    let original = std::fs::read_to_string(home.join(POLICY_FILE)).expect("fixture: read policy");
    let edited = original.replace(
        "\"max_calls_per_minute\": 60",
        "\"max_calls_per_minute\": 61",
    );
    assert_ne!(original, edited, "fixture: the replacement takes");
    std::fs::write(home.join(POLICY_FILE), &edited).expect("fixture: write the policy");
    crate::cli::test_helpers::append_a_line_that_is_no_record(home);

    let (code, stderr) = spawn_start_until_exit(home, passphrase);

    assert_eq!(
        code,
        Some(1),
        "fixture: the start refuses the unconfirmed policy: {stderr}"
    );
    assert_eq!(
        crate::cli::test_helpers::discarded_line_warnings(&stderr),
        ["warning: last line of the audit file (line 2) is not valid JSON - discarded"],
        "the start names the line once: {stderr}"
    );
}

/// The anchor AND the number of records of a home.
fn anchor_of(home: &Path, passphrase: &str) -> (Option<String>, usize) {
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit = crate::audit::KeyedChain::load_without_tail_anchor(&home.join(AUDIT_FILE), &key)
        .expect("audit must load");
    let anchor = crate::audit::last_policy_anchor(&audit).expect("anchor must be readable");
    (anchor, audit.records().len())
}

/// `anchor_policy` anchors ONLY a valid policy, so this check does not depend on the
/// caller.
#[test]
fn anchor_policy_refuses_invalid_policy() {
    let mut audit = AuditStore::new();
    let before = audit.records().len();
    let err = crate::cli_util::anchor_policy(r#"{"policy_version":"2"}"#, &mut audit, "uid:9999")
        .expect_err("an invalid policy MUST be rejected");
    assert!(
        matches!(err, crate::cli_util::PolicyActivationError::Invalid(_)),
        "got: {err:?}"
    );
    assert_eq!(
        audit.records().len(),
        before,
        "a rejection must leave NO record"
    );
}

/// If the anchor fits already, there is nothing to do: exit 0, and the chain does NOT
/// grow.
#[test]
fn e2e_policy_confirm_is_idempotent() {
    let passphrase = "confirm-idempotent-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    let before = anchor_of(home, passphrase);
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "already anchored ⟹ exit 0: {stderr}");
    assert_eq!(stdout, "policy: already anchored — nothing to do\n");
    assert_eq!(
        anchor_of(home, passphrase),
        before,
        "the anchor AND the number of records must stay unchanged"
    );
}

/// Without a terminal and without `--confirm`, nothing is confirmed. The cell checks that the
/// anchor stays unchanged, since the exit code alone would not notice a command that ends but
/// anchors all the same.
#[test]
fn e2e_policy_confirm_refuses_without_flag_non_interactive() {
    let passphrase = "confirm-noflag-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    let before = anchor_of(home, passphrase);

    let original = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let edited = original.replace(
        "\"max_calls_per_minute\": 60",
        "\"max_calls_per_minute\": 61",
    );
    assert_ne!(original, edited, "fixture: the replacement MUST take hold");
    std::fs::write(home.join(POLICY_FILE), &edited).expect("write policy");

    let (code, _, stderr) = run_cli(home, &["policy", "confirm"], &format!("{passphrase}\n"));
    assert_eq!(code, 1, "without --confirm it MUST abort: {stderr}");
    assert_line(
        &stderr,
        "error: policy confirm requires --confirm flag in non-interactive mode",
    );
    assert_eq!(
        anchor_of(home, passphrase),
        before,
        "an aborted confirmation must set NO anchor"
    );
}

/// An invalid policy is NOT anchored; otherwise the anchor would point to a policy that the start
/// cannot load, and the gateway would be blocked for good.
#[test]
fn e2e_policy_confirm_refuses_invalid_policy() {
    let passphrase = "confirm-invalid-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    let before = anchor_of(home, passphrase);

    std::fs::write(home.join(POLICY_FILE), r#"{"policy_version":"2"}"#).expect("write policy");
    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 1, "an invalid policy MUST be rejected: {stderr}");
    assert_eq!(
        anchor_of(home, passphrase),
        before,
        "an invalid policy must set NO anchor"
    );
}

// -- Records for transparency at the activation (`POLICY_SPEC` §4.9 through §3.4) --

/// The records of an `event_kind` from the chain of a home, verified with its HMAC.
fn records_of_kind(home: &Path, passphrase: &str, kind: &str) -> Vec<crate::audit::AuditRecord> {
    let key = derive_test_hmac_key(home, passphrase.as_bytes());
    let audit =
        AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key)).expect("audit must load");
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind == kind)
        .cloned()
        .collect()
}

/// `POLICY_SPEC` §4.9 and §3.4: the confirmation by the operator is an activation of the policy and
/// HAS to book one `POLICY_UNPINNED_ENTRY` for each allowlist entry without a pin, with
/// `subject_id="uid:<UID>"`, by which §3.4 tells the confirmation from the load at the start
/// (`system`).
#[test]
fn e2e_policy_confirm_emits_unpinned_entry_per_entry() {
    let passphrase = "confirm-unpinned-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    // TWO entries without a pin: the number tells one record for each entry from a single record
    // for all of them.
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"]
            .as_array_mut()
            .expect("fixture: allowlist is an array")
            .push(serde_json::json!({
                "id": "dst_second", "host": "api2.example.com", "port": 443,
                "ip_pins": [], "cert_fingerprints": []
            }));
    });
    std::fs::write(home.join(POLICY_FILE), &json).expect("write policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "confirm MUST succeed: {stderr}");

    let recs = records_of_kind(home, passphrase, "POLICY_UNPINNED_ENTRY");
    assert_eq!(
        recs.len(),
        2,
        "exactly one event for each unpinned entry, got: {recs:#?}"
    );
    // SAFETY: getuid() takes no arguments and always succeeds.
    let expect_subject = format!("uid:{}", unsafe { libc::getuid() });
    for r in &recs {
        assert_eq!(
            r.subject_id, expect_subject,
            "the confirmation MUST name the operator, not 'system'"
        );
        assert_eq!(r.action, "policy.activate");
    }
    let details: Vec<&str> = (recs.iter())
        .map(|r| behind_the_writer(&r.detail))
        .collect();
    assert_eq!(
        details,
        [
            "entry_id:dst_test host:api.example.com",
            "entry_id:dst_second host:api2.example.com"
        ]
    );
}

/// `POLICY_SPEC` §4.9: the same duty for addresses that are not public. With
/// `allow_non_public_ips=true` each such entry has its record, and the confirmation shows it on
/// stderr.
#[test]
fn e2e_policy_confirm_emits_non_public_ips_allowed() {
    let passphrase = "confirm-nonpublic-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");

    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["10.0.0.1"]);
    });
    std::fs::write(home.join(POLICY_FILE), &json).expect("write policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "confirm MUST succeed: {stderr}");

    let recs = records_of_kind(home, passphrase, "POLICY_NON_PUBLIC_IPS_ALLOWED");
    assert_eq!(recs.len(), 1, "one affected entry, one event");
    assert_eq!(
        behind_the_writer(&recs[0].detail),
        "entry_id:dst_test host:api.example.com non_public:[pin:10.0.0.1]"
    );
    let notices: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("info: "))
        .collect();
    assert_eq!(
        notices,
        ["info: dst_test (api.example.com) has non-public IPs: pin:10.0.0.1"],
        "the confirmation shows the entry on stderr: {stderr}"
    );
}

/// Four promises that counting the records does not cover:
/// (a) the anchor comes BEFORE the records that go with it, so a chain that was cut off never shows
///     them without the anchor,
/// (b) `subject_id` reaches EVERY record of the activation and not only the anchor,
/// (c) the numbers `pinned/total unpinned` in the detail of the anchor are right,
/// (d) every record has the hash of the activated policy, and the detail of the anchor has its
///     first 16 characters.
#[test]
fn emit_policy_activation_orders_anchor_first_and_carries_subject() {
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["10.0.0.1"]);
        v["network"]["allowlist"]
            .as_array_mut()
            .expect("fixture: allowlist is an array")
            .push(serde_json::json!({
                "id": "dst_second", "host": "api2.example.com", "port": 443,
                "ip_pins": [], "cert_fingerprints": []
            }));
    });
    let policy = crate::policy_schema::Policy::parse_checked(&json).expect("fixture: policy valid");
    let mut audit = AuditStore::new();
    crate::cli_util::emit_policy_activation(&policy, &mut audit, "uid:4242")
        .expect("activation must be appendable");

    let kinds: Vec<&str> = audit
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "POLICY_ACTIVATED",
            "POLICY_UNPINNED_ENTRY",
            "POLICY_UNPINNED_ENTRY",
            "POLICY_NON_PUBLIC_IPS_ALLOWED",
        ],
        "the anchor MUST come before the events that go with it"
    );
    let hash = crate::policy::policy_hash(&json).expect("fixture: the policy hashes");
    for r in audit.records() {
        assert_eq!(
            r.subject_id, "uid:4242",
            "every record of the activation names the same actor"
        );
        assert_eq!(r.action, "policy.activate");
        assert_eq!(
            r.policy_hash, hash,
            "every record has the hash of the activated policy"
        );
    }
    assert_eq!(
        audit.records()[0].detail,
        format!("policy_hash:{} pinned:0/2 unpinned:2", &hash[..16]),
        "the detail of the anchor names the first 16 characters of the hash and the counts"
    );
}

/// The detail of the anchor counts the entries with and without a pin separately: one entry with a
/// fingerprint and one without give `pinned:1/2 unpinned:1`.
#[test]
fn the_anchor_detail_counts_the_pinned_entries_apart_from_the_unpinned() {
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"]
            .as_array_mut()
            .expect("fixture: allowlist is an array")
            .push(serde_json::json!({
                "id": "dst_pinned", "host": "api2.example.com", "port": 443,
                "ip_pins": [], "cert_fingerprints": ["ab".repeat(32)]
            }));
    });
    let policy = crate::policy_schema::Policy::parse_checked(&json).expect("fixture: policy valid");
    let mut audit = AuditStore::new();
    crate::cli_util::emit_policy_activation(&policy, &mut audit, "uid:4242")
        .expect("activation must be appendable");
    let hash = crate::policy::policy_hash(&json).expect("fixture: the policy hashes");
    assert_eq!(
        audit.records()[0].detail,
        format!("policy_hash:{} pinned:1/2 unpinned:1", &hash[..16])
    );
}

/// The activation only writes records: no line goes to the output of its chain. Whoever activates
/// shows the lines.
#[test]
fn the_activation_writes_records_and_no_notice() {
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["10.0.0.1"]);
    });
    let policy =
        crate::policy_schema::Policy::parse_checked(&json).expect("fixture: the policy loads");
    let (sink, lines) = crate::report::collector();
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    chain.set_output(sink);
    crate::cli_util::emit_policy_activation(&policy, &mut chain, "system")
        .expect("the activation appends");
    let kinds: Vec<&str> = chain
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "POLICY_ACTIVATED",
            "POLICY_UNPINNED_ENTRY",
            "POLICY_NON_PUBLIC_IPS_ALLOWED"
        ],
        "fixture: the activation books its entry with a non-public address"
    );
    let lines = lines.lock().expect("fixture: collector lock");
    assert!(lines.is_empty(), "the activation writes no line: {lines:?}");
}

/// `anchor_policy` writes one line to the output of the chain for each destination with addresses
/// that are not public: the address given as the host comes before the pins, which keep the order
/// of the policy. Public addresses are left out, and a destination with only public ones gets no
/// line.
#[test]
fn anchor_policy_shows_each_entry_with_non_public_ips() {
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"] = serde_json::json!([
            {
                "id": "dst_a", "host": "127.0.0.1", "port": 443,
                "ip_pins": ["10.0.0.1", "8.8.8.8"], "cert_fingerprints": []
            },
            {
                "id": "dst_b", "host": "8.8.4.4", "port": 443,
                "ip_pins": ["8.8.8.8"], "cert_fingerprints": []
            },
            {
                "id": "dst_c", "host": "api3.example.com", "port": 443,
                "ip_pins": ["10.0.0.2", "10.0.0.3"], "cert_fingerprints": []
            }
        ]);
        v["capabilities"][0]["scope"]["destinations"] =
            serde_json::json!(["dst_a", "dst_b", "dst_c"]);
    });
    let (sink, lines) = crate::report::collector();
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    chain.set_output(sink);
    crate::cli_util::anchor_policy(&json, &mut chain, "uid:4242").expect("the policy anchors");
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [
            (
                crate::report::Stream::Stderr,
                "info: dst_a (127.0.0.1) has non-public IPs: host:127.0.0.1, pin:10.0.0.1"
                    .to_string()
            ),
            (
                crate::report::Stream::Stderr,
                "info: dst_c (api3.example.com) has non-public IPs: pin:10.0.0.2, pin:10.0.0.3"
                    .to_string()
            ),
        ]
    );
}

/// The whole way of the operator: confirm, then start. BOTH activations are in the chain with their
/// own subject (`uid:<UID>` for the confirmation, `system` for the load at the start), each with
/// its record for transparency, and the chain can still be verified afterwards.
///
/// ⛔ FIXTURE TRAP: the base is the REAL policy of `init` and not the template of
/// `confirm_policy_json`. It is offline and has only `gateway.bind`, so neither the check of the
/// config against the policy nor the duty to have a secret applies, and `validate_semantic` passes
/// (a `net.egress.request` capability would contradict `offline_mode`). Only an allowlist entry
/// without a pin is added: `unpinned_entries` reads the list and not the mode.
#[test]
fn e2e_confirm_then_start_records_both_activations() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS)
        .expect("fixture: TEST_PASS is ASCII");

    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0,
        "init must succeed"
    );

    let original = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let mut v: serde_json::Value =
        serde_json::from_str(&original).expect("fixture: the policy of init must parse");
    v["network"]["allowlist"] = serde_json::json!([{
        "id": "dst_unpinned", "host": "api.example.com", "port": 443,
        "ip_pins": [], "cert_fingerprints": []
    }]);
    let json = serde_json::to_string_pretty(&v).expect("fixture: policy must serialize");
    crate::policy_schema::Policy::parse(&json)
        .expect("fixture: the test policy MUST pass the real validation");
    std::fs::write(home.join(POLICY_FILE), &json).expect("write policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{pass}\n"),
    );
    assert_eq!(code, 0, "confirm must succeed: {stderr}");

    assert_eq!(
        run_start_init(&args(&["gateway", "start"]), home, test_pass_reader),
        0,
        "start must succeed after the confirmation"
    );

    // ONE derivation and ONE load: each call of `derive_test_hmac_key` costs a real run of Argon2.
    // `load_from_file` WITH the key also verifies the chain, so this load shows that it is intact
    // after both activations.
    let key = derive_test_hmac_key(home, pass.as_bytes());
    let audit = AuditStore::load_from_file(&home.join(AUDIT_FILE), Some(&key))
        .expect("the chain MUST stay verifiable after both activations");
    let subjects_of = |kind: &str| -> Vec<String> {
        audit
            .records()
            .iter()
            .filter(|r| r.event_kind == kind)
            .map(|r| r.subject_id.clone())
            .collect()
    };

    // SAFETY: getuid() takes no arguments and always succeeds.
    let operator = format!("uid:{}", unsafe { libc::getuid() });
    assert_eq!(
        subjects_of("POLICY_ACTIVATED"),
        vec![operator.clone(), "system".to_string()],
        "the confirmation AND the load at the start are one activation each, and the chain MUST \
         tell WHO activated"
    );
    assert_eq!(
        subjects_of("POLICY_UNPINNED_ENTRY"),
        vec![operator, "system".to_string()],
        "one unpinned entry, two activations ⟹ two traces"
    );
}

/// The counterpart: confirming a policy whose entries all have pins and no address that is not
/// public gives EXACTLY ONE record, the anchor itself. Without this cell, booking the records
/// always would look the same as booking them when they are due.
#[test]
fn e2e_policy_confirm_fully_pinned_emits_only_the_anchor() {
    let passphrase = "confirm-fullypinned-passphrase";
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "init: {stderr}");
    let (_, records_before) = anchor_of(home, passphrase);

    let json = confirm_policy_json(|v| {
        v["network"]["allow_non_public_ips"] = serde_json::json!(false);
        v["network"]["allowlist"][0]["cert_fingerprints"] =
            serde_json::json!(["aa11bb22cc33dd44ee55ff6677889900aabbccddeeff00112233445566778899"]);
    });
    std::fs::write(home.join(POLICY_FILE), &json).expect("write policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        &format!("{passphrase}\n"),
    );
    assert_eq!(code, 0, "confirm MUST succeed: {stderr}");

    let (_, records_after) = anchor_of(home, passphrase);
    assert_eq!(
        records_after - records_before,
        1,
        "pinned + public ⟹ only the anchor, no transparency event"
    );
    assert_eq!(
        records_of_kind(home, passphrase, "POLICY_UNPINNED_ENTRY").len(),
        0
    );
    assert_eq!(
        records_of_kind(home, passphrase, "POLICY_NON_PUBLIC_IPS_ALLOWED").len(),
        0
    );
}
