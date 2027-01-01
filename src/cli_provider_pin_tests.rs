//! Pinning a certificate: the value in the policy, the offer, the plan, the write with its anchor
//! and the rollback, and the fetch under a confirmed policy.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod pin`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// Sets up the home `dir` with a provider; returns the policy that `add` makes for it, whose entry
/// `allow_anthropic` has NO fingerprint, and the id of that entry.
fn policy_with_unpinned_entry(dir: &std::path::Path) -> (crate::policy_schema::Policy, String) {
    run_init(dir);
    seed_provider(dir, "anthropic");
    let (_config, policy, _cap_ai, _cap_egress) = apply_add_mutations(dir, "anthropic");
    let entry_id = "allow_anthropic".to_string();
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .expect("the fixture MUST create the entry in the allowlist");
    assert!(
        entry.cert_fingerprints.is_empty(),
        "the fixture MUST start unpinned, otherwise the cell measures the wrong initial state"
    );
    (policy, entry_id)
}

/// The fingerprint gets into the right entry, which counts as pinned after that.
#[test]
fn apply_cert_pin_writes_fingerprint_and_clears_unpinned_state() {
    let dir = crate::test_support::tempdir().unwrap();
    let (mut policy, entry_id) = policy_with_unpinned_entry(dir.path());
    assert_eq!(
        policy.unpinned_entries().len(),
        1,
        "control: exactly one entry is unpinned before the pin"
    );

    let fingerprint = "a".repeat(64);
    let anthropic = pname("anthropic");
    let added = super::apply_cert_pin(&mut policy, &anthropic, &fingerprint, super::PinMode::Add)
        .expect("pin must apply");
    assert!(added, "the first pin MUST count as a change");

    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .expect("entry must still exist");
    assert_eq!(
        entry.cert_fingerprints,
        vec![fingerprint],
        "the value MUST be in the entry"
    );
    assert!(
        policy.unpinned_entries().is_empty(),
        "after the pin NO entry may count as unpinned any more"
    );

    // I-9: the changed policy is valid.
    let json = serde_json::to_string_pretty(&policy).unwrap();
    crate::policy_schema::Policy::parse(&json).expect("the roundtrip MUST pass");
}

/// The same value in ANOTHER case is no change.
///
/// ⛔ `openssl` prints capital letters, and the policy has small ones; if the case mattered, the
/// same fingerprint could be there twice.
#[test]
fn apply_cert_pin_treats_other_case_as_already_pinned() {
    let dir = crate::test_support::tempdir().unwrap();
    let (mut policy, entry_id) = policy_with_unpinned_entry(dir.path());
    let lower = "b".repeat(64);
    let anthropic = pname("anthropic");
    let add = super::PinMode::Add;
    assert!(super::apply_cert_pin(&mut policy, &anthropic, &lower, add).unwrap());

    let added_again = super::apply_cert_pin(&mut policy, &anthropic, &lower.to_uppercase(), add)
        .expect("second call must not error");
    assert!(
        !added_again,
        "the same value in another spelling is NO change"
    );
    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .unwrap();
    assert_eq!(
        entry.cert_fingerprints.len(),
        1,
        "no duplicate of the same fingerprint"
    );
}

/// A SECOND fingerprint is added next to the first one.
///
/// ⛔ So the operator can enter the next pin BEFORE a certificate is renewed, and the connection
/// never breaks.
#[test]
fn apply_cert_pin_adds_a_second_fingerprint_next_to_the_first() {
    let dir = crate::test_support::tempdir().unwrap();
    let (mut policy, entry_id) = policy_with_unpinned_entry(dir.path());
    let first = "e".repeat(64);
    let second = "f".repeat(64);
    let anthropic = pname("anthropic");

    let add = super::PinMode::Add;
    assert!(super::apply_cert_pin(&mut policy, &anthropic, &first, add).unwrap());
    assert!(
        super::apply_cert_pin(&mut policy, &anthropic, &second, add).unwrap(),
        "another value MUST count as a change"
    );

    let entry = policy
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .unwrap();
    assert_eq!(
        entry.cert_fingerprints,
        vec![first, second],
        "both values MUST stand side by side, in the order they were entered"
    );

    // A policy with both pins is valid.
    let json = serde_json::to_string_pretty(&policy).unwrap();
    crate::policy_schema::Policy::parse(&json).expect("two pins MUST be valid");
}

/// `Add` does not enter a value that is there already, in whatever place and case; another value is
/// added at the end, in small letters.
#[test]
fn apply_cert_pin_add_leaves_a_value_that_stands_among_others() {
    let dir = crate::test_support::tempdir().unwrap();
    let (base, entry_id) = policy_with_unpinned_entry(dir.path());
    let (first, second, third) = ("e".repeat(64), "f".repeat(64), "a".repeat(64));
    let anthropic = pname("anthropic");
    let added = |value: &str| {
        let mut policy = base.clone();
        policy
            .network
            .allowlist
            .iter_mut()
            .find(|e| e.id == entry_id)
            .expect("fixture: the entry")
            .cert_fingerprints = vec![first.clone(), second.clone()];
        let changed = super::apply_cert_pin(&mut policy, &anthropic, value, super::PinMode::Add)
            .expect("the entry is there");
        let pins = policy
            .network
            .allowlist
            .iter()
            .find(|e| e.id == entry_id)
            .expect("the entry stays")
            .cert_fingerprints
            .clone();
        (changed, pins)
    };
    assert_eq!(
        added(&first),
        (false, vec![first.clone(), second.clone()]),
        "if it comes first, the entry stays"
    );
    assert_eq!(
        added(&second.to_uppercase()),
        (false, vec![first.clone(), second.clone()]),
        "if it comes last, also in another spelling, the entry stays"
    );
    assert_eq!(
        added(&third.to_uppercase()),
        (true, vec![first.clone(), second.clone(), third.clone()]),
        "another value is added at the end, in lower case"
    );
}

/// `Replace` leaves only the new value, in small letters, whether the previous ones are others or
/// it is among them, first or last. If it is the only one already, in any case, nothing changes. An
/// empty entry gets it, and without an entry the message is the one of `Add`.
#[test]
fn apply_cert_pin_replace_leaves_only_the_new_value() {
    let dir = crate::test_support::tempdir().unwrap();
    let (base, entry_id) = policy_with_unpinned_entry(dir.path());
    let (new, old) = ("a".repeat(64), "e".repeat(64));
    let anthropic = pname("anthropic");
    let replaced = |start: Vec<String>, value: &str| {
        let mut policy = base.clone();
        policy
            .network
            .allowlist
            .iter_mut()
            .find(|e| e.id == entry_id)
            .expect("fixture: the entry")
            .cert_fingerprints = start;
        let changed =
            super::apply_cert_pin(&mut policy, &anthropic, value, super::PinMode::Replace)
                .expect("the entry is there");
        let json = serde_json::to_string_pretty(&policy).unwrap();
        crate::policy_schema::Policy::parse(&json).expect("the roundtrip MUST pass");
        let pins = policy
            .network
            .allowlist
            .iter()
            .find(|e| e.id == entry_id)
            .expect("the entry stays")
            .cert_fingerprints
            .clone();
        (changed, pins)
    };
    assert_eq!(
        replaced(vec![old.clone(), "f".repeat(64)], &new.to_uppercase()),
        (true, vec![new.clone()]),
        "other values go, the new one is there in lower case"
    );
    assert_eq!(
        replaced(vec![old.clone()], &new),
        (true, vec![new.clone()]),
        "a single other value goes"
    );
    assert_eq!(
        replaced(vec![new.clone(), old.clone()], &new),
        (true, vec![new.clone()]),
        "if it comes first beside others, the others go"
    );
    assert_eq!(
        replaced(vec![old, new.clone()], &new),
        (true, vec![new.clone()]),
        "if it comes last beside others, the others go"
    );
    assert_eq!(
        replaced(vec![new.to_uppercase()], &new),
        (false, vec![new.to_uppercase()]),
        "if it is alone, also in another spelling, it is no change"
    );
    assert_eq!(
        replaced(Vec::new(), &new),
        (true, vec![new.clone()]),
        "an empty entry gets it"
    );
    let mut policy = base.clone();
    let err = super::apply_cert_pin(&mut policy, &pname("nobody"), &new, super::PinMode::Replace)
        .expect_err("without an entry there MUST be an Err");
    assert_eq!(
        err,
        "no allowlist entry 'allow_nobody' - add the provider first: gateway add nobody"
    );
}

/// An unknown entry is an error; without one the caller would believe that the pin is
/// set.
#[test]
fn apply_cert_pin_rejects_unknown_entry_instead_of_silent_noop() {
    let dir = crate::test_support::tempdir().unwrap();
    let (mut policy, _entry_id) = policy_with_unpinned_entry(dir.path());

    let err = super::apply_cert_pin(
        &mut policy,
        &pname("nobody"),
        &"c".repeat(64),
        super::PinMode::Add,
    )
    .expect_err("unknown entry MUST give Err");
    assert_eq!(
        err, "no allowlist entry 'allow_nobody' - add the provider first: gateway add nobody",
        "the message names the entry and the way out"
    );
    assert_eq!(
        policy.unpinned_entries().len(),
        1,
        "the policy MUST stay unchanged"
    );
}

/// If the own entry of the provider is missing, `read_pin_source` says so with the same line as
/// route and record ([`super::missing_pin_entry_message`]) and ends with exit 1.
#[test]
fn the_pin_source_names_a_missing_entry_like_the_routes() {
    let dir = crate::test_support::tempdir().unwrap();
    run_init(dir.path());

    let (read, lines) =
        crate::report::capture_direct(|| super::read_pin_source(dir.path(), &pname("nobody")));

    assert!(
        matches!(read, Err(1)),
        "without an entry the reading ends with exit 1"
    );
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: no allowlist entry 'allow_nobody' - add the provider first: gateway add nobody"
                .to_string()
        )],
        "the same line as at the route and the record"
    );
}

/// The plan that pins `fingerprint` for `anthropic`; the value must not be in the policy yet.
fn plan_pin(policy: &crate::policy_schema::Policy, fingerprint: &str) -> super::PinPlan {
    match super::pin_plan(
        policy.clone(),
        &pname("anthropic"),
        fingerprint,
        super::PinMode::Add,
    ) {
        Ok(Some(plan)) => plan,
        Ok(None) => panic!("fixture: the value is in the policy already"),
        Err(rejected) => panic!(
            "fixture: the plan of the pin must come about: {}",
            rejected.message()
        ),
    }
}

/// `pin_policy_write`, which command and daemon use, writes the policy AND anchors it, here with
/// the save of the command.
///
/// Both are needed: with a policy on the disk that does not match its anchor the next start fails
/// (I-55).
#[test]
fn pin_policy_write_persists_the_pin_and_anchors_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let plan = plan_pin(&unpinned, &"d".repeat(64));

    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    let records_before = audit.records().len();
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);

    let written = super::pin_policy_write(
        d,
        &plan,
        source.with_chain(&mut audit),
        cli_writer(),
        super::file_persist(&audit_path),
    )
    .unwrap_or_else(|e| panic!("write must succeed: {}", e.message()));
    assert!(
        written.warnings.is_empty(),
        "a clean run leaves nothing behind"
    );

    // 1. The pin is on the DISK.
    let on_disk = std::fs::read_to_string(&policy_path).unwrap();
    let reloaded =
        crate::policy_schema::Policy::parse(&on_disk).expect("written policy must parse");
    assert!(
        reloaded.unpinned_entries().is_empty(),
        "the written policy MUST have the pin"
    );

    // 2. There is an anchor, it matches the file, and the function returns the same hash.
    let reloaded_audit = reload_test_audit(d, &key).expect("audit must reload after the write");
    assert!(
        reloaded_audit.records().len() > records_before,
        "carrying it out MUST leave an audit event"
    );
    let anchor = crate::audit::last_policy_anchor(&reloaded_audit)
        .expect("anchor must be readable")
        .expect("anchor must exist");
    let expected = crate::policy::policy_hash(&on_disk).unwrap();
    assert_eq!(
        anchor, expected,
        "the anchor MUST have the hash of the WRITTEN policy"
    );
    assert_eq!(
        written.policy_hash, expected,
        "the core names the hash of the written file"
    );
    let last = reloaded_audit.records().last().expect("one record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.reason_code.as_str(),
            last.detail.as_str()
        ),
        (
            "POLICY_UPDATED",
            "gateway.pin",
            "CLI_UPDATE",
            crate::cli::test_helpers::written_here("cert_pin_added=anthropic").as_str()
        ),
        "the way of the operator writes CLI_UPDATE"
    );
    assert!(
        !d.join("policy.json.bak").exists(),
        "the backup is removed after the success"
    );
}

/// The offer after a fetch as the GUI reads it: exactly four fields with their values, one of them
/// the command to compare with, with host and port. A fetch that succeeds needs a real TLS server,
/// so the cell makes the offer directly. The command is the one that the operator has to type.
#[test]
fn pin_offer_carries_the_data_contract() {
    let entry =
        crate::policy_schema::CheckedDestination::for_test(&crate::policy_schema::AllowlistEntry {
            id: "allow_example".into(),
            host: "api.example.com".into(),
            port: 8443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let leaf = "ab".repeat(32);
    let offer =
        serde_json::to_value(super::PinOffer::new(&entry, leaf.clone())).expect("serializes");
    assert_eq!(
        offer,
        serde_json::json!({
            "host": "api.example.com",
            "port": 8443,
            "leaf_sha256": leaf,
            "verify_command": "openssl s_client -connect api.example.com:8443 -servername api.example.com </dev/null 2>/dev/null | openssl x509 -fingerprint -sha256 -noout",
        }),
        "four fields, exactly: not more, not fewer"
    );
}

/// The lines of the offer for the operator: the fingerprint, how to compare it over a second path
/// with host and port, what a difference means, that the same computer in the same network does not
/// help, and that pinning is optional. They are only printed after a fetch that succeeds, so the
/// cell makes them directly.
#[test]
fn pin_offer_lines_name_a_second_path_and_the_limit() {
    let entry =
        crate::policy_schema::CheckedDestination::for_test(&crate::policy_schema::AllowlistEntry {
            id: "allow_example".into(),
            host: "api.example.com".into(),
            port: 8443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    let leaf = "ab".repeat(32);
    let lines = super::pin_offer_lines(&super::PinOffer::new(&entry, leaf.clone()));
    let expected = [
        "host:        api.example.com:8443".to_owned(),
        format!("leaf SHA-256: {leaf}"),
        String::new(),
        "Before pinning, compare it over a second path, for example from another".to_owned(),
        "network with this command:".to_owned(),
        "  openssl s_client -connect api.example.com:8443 -servername api.example.com </dev/null 2>/dev/null \\".to_owned(),
        "    | openssl x509 -fingerprint -sha256 -noout".to_owned(),
        "openssl prints uppercase with colons (A0:AC:...); the value above is".to_owned(),
        "the same bytes in lowercase without separators.".to_owned(),
        "If the value differs, do not pin it. The cause can also be a different".to_owned(),
        "certificate per provider location or a renewal.".to_owned(),
        String::new(),
        "The gateway shows only this value, not the certificate contents. A".to_owned(),
        "comparison on the same computer in the same network does not detect a".to_owned(),
        "third party in the network path.".to_owned(),
        "Pinning is optional. Even without pinning, the gateway checks the".to_owned(),
        "certificate on every connection. If the provider changes its certificate,".to_owned(),
        "connections fail until the new value is pinned.".to_owned(),
    ];
    assert_eq!(lines, expected, "the exact lines, in this order");
}

/// The end of `gateway pin` with its exit code. If all went well, the line for the mode (exit 0).
/// If the save of the anchor did not finish, the error comes before it, with the hint about
/// `policy confirm` only for `Unwritten`, since after `Unfinished` the chain on the disk has the
/// anchor (exit 1). A failure names step and cause (exit 1). If a daemon was running, the hint
/// about its restart follows. A control character in a cause or a name appears as hex text.
#[test]
fn the_pin_outcome_names_each_ending_with_its_exit_code() {
    let written = |warnings| {
        Ok(super::ChangeWritten {
            policy_hash: "fixture".to_string(),
            warnings,
        })
    };
    let unsaved = |arm: fn(crate::audit::AuditError) -> crate::audit::SaveError| {
        vec![super::ChangeWarning::AuditSave(arm(
            crate::audit::AuditError::IoError("disk full (fixture)".to_string()),
        ))]
    };
    let aborted = || {
        Err(super::ChangeFailed {
            stage: super::ChangeWriteStage::Written(super::WrittenStage::WritePolicy),
            detail: "the \u{1b}cause".to_string(),
            left: super::SecretLeft::default(),
        })
    };
    /// The outcome, whether a daemon was running, the exit code, the lines.
    type Case = (
        Result<super::ChangeWritten, super::ChangeFailed>,
        bool,
        i32,
        &'static [&'static str],
    );
    let cases: [Case; 5] = [
        (
            written(Vec::new()),
            false,
            0,
            &["cert pin set for 'anthropic'."],
        ),
        (
            written(unsaved(crate::audit::SaveError::Unwritten)),
            false,
            1,
            &[
                "error: policy anchor: audit chain not written: I/O error: disk full (fixture)",
                "hint:  policy is newer than the audit chain — run 'gateway policy confirm'",
                "cert pin set for 'anthropic'.",
            ],
        ),
        (
            written(unsaved(crate::audit::SaveError::Unfinished)),
            true,
            1,
            &[
                "error: policy anchor: audit chain written, not completed: I/O error: disk full \
                 (fixture)",
                "cert pin set for 'anthropic'.",
                "daemon was stopped. restart with: gateway start",
            ],
        ),
        (aborted(), false, 1, &["error: write policy: the 0x1bcause"]),
        (
            aborted(),
            true,
            1,
            &[
                "error: write policy: the 0x1bcause",
                "hint:  restart daemon with 'gateway start'",
            ],
        ),
    ];
    for (outcome, daemon_was_running, code, expected) in cases {
        let (exit, lines) = crate::report::capture_direct(|| {
            super::report_pin_outcome(
                "anthropic",
                super::PinMode::Add,
                outcome,
                daemon_was_running,
            )
        });
        let expected: Vec<(crate::report::Stream, String)> = expected
            .iter()
            .map(|text| (crate::report::Stream::Stderr, text.to_string()))
            .collect();
        assert_eq!((exit, lines), (code, expected));
    }
    let (exit, lines) = crate::report::capture_direct(|| {
        super::report_pin_outcome(
            "anthropic\u{1b}[2J",
            super::PinMode::Add,
            written(Vec::new()),
            false,
        )
    });
    assert_eq!(
        (exit, lines),
        (
            0,
            vec![(
                crate::report::Stream::Stderr,
                "cert pin set for 'anthropic0x1b[2J'.".to_string()
            )]
        )
    );
    let (exit, lines) = crate::report::capture_direct(|| {
        super::report_pin_outcome(
            "anthropic\u{1b}[2J",
            super::PinMode::Replace,
            written(Vec::new()),
            true,
        )
    });
    assert_eq!(
        (exit, lines),
        (
            0,
            vec![
                (
                    crate::report::Stream::Stderr,
                    "cert pin replaced for 'anthropic0x1b[2J' — only this value is pinned."
                        .to_string()
                ),
                (
                    crate::report::Stream::Stderr,
                    "daemon was stopped. restart with: gateway start".to_string()
                ),
            ]
        ),
        "when it is replaced, the message says that only this value applies, with the name \
         sanitized"
    );
    assert_eq!(
        unsaved(crate::audit::SaveError::Unwritten)[0].code(),
        "audit_save_failed"
    );
}

/// If the SAVE of the chain fails, `pin_policy_write` returns a WARNING with that error, and there
/// is no rollback: the file has the pin, the chain in memory has the anchor, and the backup is
/// gone. The save comes in as a function here.
#[test]
fn pin_policy_write_reports_a_failed_persist_as_a_warning_and_cleans_the_backup() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let plan = plan_pin(&unpinned, &"e".repeat(64));
    let (mut audit, _key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    let records_before = audit.records().len();
    let policy_path = d.join(crate::cli_util::POLICY_FILE);

    let mut persist_calls = 0usize;
    let written = super::pin_policy_write(
        d,
        &plan,
        source.with_chain(&mut audit),
        cli_writer(),
        |_: &mut crate::audit::KeyedChain| {
            persist_calls += 1;
            Err(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::IoError("disk full (fixture)".to_string()),
            ))
        },
    )
    .unwrap_or_else(|e| panic!("the part that writes MUST succeed itself: {}", e.message()));
    assert_eq!(
        persist_calls, 1,
        "exactly one attempt to save: no rollback, so no second one"
    );
    let codes: Vec<&str> = written
        .warnings
        .iter()
        .map(super::ChangeWarning::code)
        .collect();
    assert_eq!(
        codes,
        vec!["audit_save_failed"],
        "the name of the way through the daemon"
    );
    assert!(
        matches!(
            &written.warnings[0],
            super::ChangeWarning::AuditSave(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::IoError(cause)
            )) if cause == "disk full (fixture)"
        ),
        "the arm of the save with its cause"
    );

    let reloaded =
        crate::policy_schema::Policy::parse(&std::fs::read_to_string(&policy_path).unwrap())
            .expect("written policy must parse");
    assert!(
        reloaded.unpinned_entries().is_empty(),
        "the file has the pin although the save failed"
    );
    assert_eq!(
        audit.records().len(),
        records_before + 1,
        "exactly the anchor got into the chain"
    );
    let last = audit.records().last().expect("one record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.policy_hash.as_str()
        ),
        (
            "POLICY_UPDATED",
            "gateway.pin",
            written.policy_hash.as_str()
        ),
        "the anchor means the written file"
    );
    assert!(
        !d.join("policy.json.bak").exists(),
        "the backup is removed also when the save gives a warning"
    );
}

/// An invalid value does NOT get to the disk: the plan refuses it before the writing core makes a
/// backup, and the records of the fetch are on the disk after that.
///
/// ⛔ The plan parses the policy again (I-9), which is the ONLY check on this way: `atomic_write`
/// writes anything, and `POLICY_UPDATED` anchors whatever is there, so the next start would fail.
#[test]
fn write_confirmed_pin_rejects_a_malformed_fingerprint_before_writing() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read_to_string(&policy_path).unwrap();

    // Too short: `policy_schema` wants exactly 64 hex characters. If a daemon was running, the hint
    // about its restart follows.
    for daemon_was_running in [false, true] {
        let detail = format!("api.anthropic.com:443 200 running={daemon_was_running}");
        push_fetch_record(&mut audit, source.hash(), &detail);
        let (code, lines) = crate::report::capture_direct(|| {
            super::write_confirmed_pin(
                d,
                super::ConfirmedPin {
                    provider: &pname("anthropic"),
                    fingerprint: "abc123",
                    mode: super::PinMode::Add,
                },
                unpinned.clone(),
                &source,
                &mut audit,
                &super::DaemonStopped::for_test(daemon_was_running),
            )
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(code, 1, "{texts:?}");
        assert_eq!(
            texts.first().copied(),
            Some(format!("error: {SHORT_PIN_REFUSED}").as_str()),
            "the message MUST name the validation"
        );
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        assert_eq!(&texts[1..], restart, "daemon running: {daemon_was_running}");
        let disk = reload_test_audit(d, &key).expect("audit must reload");
        assert_eq!(
            disk.records()
                .last()
                .map(|r| (r.event_kind.as_str(), r.detail.as_str())),
            Some((
                "NET_EGRESS_ALLOW",
                crate::cli::test_helpers::written_here(&detail).as_str()
            )),
            "daemon running: {daemon_was_running}: the record of the fetch stands on disk"
        );
        assert!(
            !d.join("policy.json.bak").exists(),
            "daemon running: {daemon_was_running}: no backup before the plan holds"
        );
    }
    assert!(
        reload_test_audit(d, &key)
            .expect("audit must reload")
            .records()
            .iter()
            .all(|r| r.event_kind != "PROVIDER_ROLLBACK"),
        "before the write there is nothing to roll back"
    );

    let after = std::fs::read_to_string(&policy_path).unwrap();
    assert_eq!(before, after, "a rejected policy must not reach the disk");
}

/// If the writing core ends before any change, the end of `gateway pin` saves the records of the
/// fetch all the same, since the connection did take place.
/// Fixture: a fetch needs a real TLS server, so the cell appends its record as `fetch_pin_value`
/// does. The backup of the policy fails because a directory is in its place.
#[test]
fn write_confirmed_pin_keeps_the_fetch_records_when_the_core_stops_before_any_change() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    push_fetch_record(&mut audit, source.hash(), "api.anthropic.com:443 200");
    std::fs::create_dir(d.join("policy.json.bak"))
        .expect("fixture: a directory at the place of the backup");

    let (code, lines) = crate::report::capture_direct(|| {
        super::write_confirmed_pin(
            d,
            super::ConfirmedPin {
                provider: &pname("anthropic"),
                fingerprint: &"d".repeat(64),
                mode: super::PinMode::Add,
            },
            unpinned,
            &source,
            &mut audit,
            &super::DaemonStopped::for_test(false),
        )
    });
    assert_eq!(code, 1, "{lines:?}");
    let refused = format!(
        "error: backup policy: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!(
        lines,
        [(crate::report::Stream::Stderr, refused)],
        "the core stops at the backup"
    );
    let disk = reload_test_audit(d, &key).expect("audit must reload");
    assert_eq!(
        disk.records()
            .last()
            .map(|r| (r.event_kind.as_str(), r.detail.as_str())),
        Some((
            "NET_EGRESS_ALLOW",
            crate::cli::test_helpers::written_here("api.anthropic.com:443 200").as_str()
        )),
        "the record of the fetch stands on disk"
    );
}

/// Appends the record of a fetch to `audit` as `fetch_pin_value` does, without a TLS server.
fn push_fetch_record(audit: &mut crate::audit::KeyedChain, policy_hash: &str, detail: &str) {
    let subject_id = format!("uid:{}", crate::cli_util::process_uid());
    let mut fetch_records = crate::audit::RequestBuffer::new();
    fetch_records.push(&crate::audit::AuditEvent {
        event_kind: crate::audit::EventKind::NetEgressAllow,
        policy_hash,
        subject_id: &subject_id,
        action: "net.egress.request",
        decision: crate::audit::AuditDecision::Allow,
        reason_code: crate::audit::AuditReason::None,
        detail,
        resource_ref: "api.anthropic.com",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    });
    audit
        .append_buffer(fetch_records)
        .expect("fixture: the records of the fetch");
}

/// The end of `gateway pin` writes a new fingerprint, anchors the file behind the record of the
/// fetch and says that it is done and how to restart the daemon.
#[test]
fn write_confirmed_pin_writes_the_pin_and_keeps_the_fetch_records() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, entry_id) = policy_with_unpinned_entry(d);
    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    push_fetch_record(&mut audit, source.hash(), "api.anthropic.com:443 200");
    let fingerprint = "d".repeat(64);

    let (code, lines) = crate::report::capture_direct(|| {
        super::write_confirmed_pin(
            d,
            super::ConfirmedPin {
                provider: &pname("anthropic"),
                fingerprint: &fingerprint,
                mode: super::PinMode::Add,
            },
            unpinned,
            &source,
            &mut audit,
            &super::DaemonStopped::for_test(true),
        )
    });
    let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
    assert_eq!(
        (code, texts),
        (
            0,
            vec![
                "cert pin set for 'anthropic'.",
                "daemon was stopped. restart with: gateway start"
            ]
        )
    );
    let policy_json =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    let on_disk = crate::policy_schema::Policy::parse(&policy_json).expect("policy.json loads");
    let entry = on_disk
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .expect("the entry stays");
    assert_eq!(
        entry.cert_fingerprints,
        vec![fingerprint],
        "the pin stands in the file"
    );
    let disk = reload_test_audit(d, &key).expect("audit must reload");
    let records = disk.records();
    let tail: Vec<(&str, &str)> = records[records.len() - 2..]
        .iter()
        .map(|r| (r.event_kind.as_str(), r.detail.as_str()))
        .collect();
    assert_eq!(
        tail,
        [
            (
                "NET_EGRESS_ALLOW",
                crate::cli::test_helpers::written_here("api.anthropic.com:443 200").as_str()
            ),
            (
                "POLICY_UPDATED",
                crate::cli::test_helpers::written_here("cert_pin_added=anthropic").as_str()
            )
        ],
        "the anchor follows the record of the fetch"
    );
    let anchor = &records[records.len() - 1];
    assert_eq!(
        (
            anchor.subject_id.clone(),
            anchor.action.as_str(),
            anchor.reason_code.as_str(),
            anchor.resource_ref.as_str(),
            anchor.provider.as_str()
        ),
        (
            format!("uid:{}", crate::cli_util::process_uid()),
            "gateway.pin",
            "CLI_UPDATE",
            "anthropic",
            "anthropic"
        ),
        "the operator's way writes the anchor"
    );
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("the anchor is readable")
            .expect("an anchor stands in the chain"),
        crate::policy::policy_hash(&policy_json).expect("hashable"),
        "the anchor names the file on disk"
    );
}

/// With `PinMode::Replace` the end of `gateway pin` writes only the new fingerprint in place of the
/// previous ones, records that they were replaced and says so.
#[test]
fn write_confirmed_pin_replaces_every_previous_pin_and_books_it() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (mut pinned, entry_id) = policy_with_unpinned_entry(d);
    pinned
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == entry_id)
        .expect("fixture: the entry")
        .cert_fingerprints = vec!["a".repeat(64), "b".repeat(64)];
    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &pinned, &mut audit);
    push_fetch_record(&mut audit, source.hash(), "api.anthropic.com:443 200");
    let fingerprint = "d".repeat(64);

    let (code, lines) = crate::report::capture_direct(|| {
        super::write_confirmed_pin(
            d,
            super::ConfirmedPin {
                provider: &pname("anthropic"),
                fingerprint: &fingerprint,
                mode: super::PinMode::Replace,
            },
            pinned,
            &source,
            &mut audit,
            &super::DaemonStopped::for_test(true),
        )
    });
    let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
    assert_eq!(
        (code, texts),
        (
            0,
            vec![
                "cert pin replaced for 'anthropic' — only this value is pinned.",
                "daemon was stopped. restart with: gateway start"
            ]
        )
    );
    let policy_json =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    let on_disk = crate::policy_schema::Policy::parse(&policy_json).expect("policy.json loads");
    let entry = on_disk
        .network
        .allowlist
        .iter()
        .find(|e| e.id == entry_id)
        .expect("the entry stays");
    assert_eq!(
        entry.cert_fingerprints,
        vec![fingerprint],
        "only the new pin stands in the file"
    );
    let disk = reload_test_audit(d, &key).expect("audit must reload");
    let last = disk
        .records()
        .last()
        .map(|r| (r.event_kind.as_str(), r.detail.as_str()));
    assert_eq!(
        last,
        Some((
            "POLICY_UPDATED",
            crate::cli::test_helpers::written_here("cert_pin_replaced=anthropic").as_str()
        ))
    );
}

/// If the confirmed fingerprint is in the policy already, the end of `gateway pin` writes nothing,
/// saves the records of the fetch and ends with exit 0; if a daemon was running, the hint about its
/// restart follows.
#[test]
fn write_confirmed_pin_keeps_the_fetch_records_when_the_fingerprint_is_already_pinned() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (mut pinned, entry_id) = policy_with_unpinned_entry(d);
    let fingerprint = "e".repeat(64);
    pinned
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == entry_id)
        .expect("fixture: the entry")
        .cert_fingerprints = vec![fingerprint.clone()];
    let (mut audit, key) = load_test_audit(d);
    let source = anchored_source(d, &pinned, &mut audit);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read(&policy_path).expect("policy.json");

    for daemon_was_running in [false, true] {
        let detail = format!("api.anthropic.com:443 200 running={daemon_was_running}");
        push_fetch_record(&mut audit, source.hash(), &detail);
        let (code, lines) = crate::report::capture_direct(|| {
            super::write_confirmed_pin(
                d,
                super::ConfirmedPin {
                    provider: &pname("anthropic"),
                    fingerprint: &fingerprint,
                    mode: super::PinMode::Add,
                },
                pinned.clone(),
                &source,
                &mut audit,
                &super::DaemonStopped::for_test(daemon_was_running),
            )
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        assert_eq!(
            (code, texts),
            (
                0,
                [
                    &["fingerprint is already pinned for 'anthropic' — nothing to do."][..],
                    restart
                ]
                .concat()
            ),
            "daemon running: {daemon_was_running}"
        );
        let disk = reload_test_audit(d, &key).expect("audit must reload");
        assert_eq!(
            disk.records()
                .last()
                .map(|r| (r.event_kind.as_str(), r.detail.as_str())),
            Some((
                "NET_EGRESS_ALLOW",
                crate::cli::test_helpers::written_here(&detail).as_str()
            )),
            "daemon running: {daemon_was_running}: the record of the fetch stands on disk"
        );
    }
    assert_eq!(
        std::fs::read(&policy_path).expect("policy.json"),
        before,
        "nothing is written"
    );
}

/// If the value is in the policy already but the records of the fetch cannot be saved,
/// `gateway pin` ends with exit 1: first the error, then that the value is there, and the hint
/// about the restart if a daemon was running.
/// Fixture: the directory cannot be opened, so the chain is replaced and the sync of the directory
/// fails.
#[test]
fn write_confirmed_pin_fails_when_the_fetch_records_of_a_pinned_value_stay_unsaved() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (mut pinned, entry_id) = policy_with_unpinned_entry(d);
    let fingerprint = "e".repeat(64);
    pinned
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == entry_id)
        .expect("fixture: the entry")
        .cert_fingerprints = vec![fingerprint.clone()];
    let (mut audit, _key) = load_test_audit(d);
    let source = anchored_source(d, &pinned, &mut audit);
    let unsaved = format!(
        "error: egress records: audit chain written, not completed: I/O error: fsync dir \
         failed: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );

    for daemon_was_running in [false, true] {
        push_fetch_record(&mut audit, source.hash(), "api.anthropic.com:443 200");
        let (code, lines) = crate::test_support::with_unsyncable_dir(d, || {
            crate::report::capture_direct(|| {
                super::write_confirmed_pin(
                    d,
                    super::ConfirmedPin {
                        provider: &pname("anthropic"),
                        fingerprint: &fingerprint,
                        mode: super::PinMode::Add,
                    },
                    pinned.clone(),
                    &source,
                    &mut audit,
                    &super::DaemonStopped::for_test(daemon_was_running),
                )
            })
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        assert_eq!(
            (code, texts),
            (
                1,
                [
                    &[
                        unsaved.as_str(),
                        "fingerprint is already pinned for 'anthropic' — nothing to do."
                    ][..],
                    restart
                ]
                .concat()
            ),
            "daemon running: {daemon_was_running}"
        );
    }
}

/// The policy for `pin` with the destination `127.0.0.1:port` and `allow_non_public_ips`, so no
/// name has to be resolved. The kernel refuses a connection to port 1 at once; for a port that does
/// not answer the time limits are 1 s.
fn local_pin_policy(dir: &std::path::Path, port: u16) -> crate::policy_schema::Policy {
    let (mut policy, entry_id) = policy_with_unpinned_entry(dir);
    policy.network.allow_non_public_ips = true;
    policy.network.transport = Some(crate::policy_schema::Transport {
        connect_timeout_ms: 1000,
        read_timeout_ms: 1000,
    });
    let entry = policy
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == entry_id)
        .expect("fixture: the entry");
    entry.host = "127.0.0.1".into();
    entry.port = port;
    policy
}

/// If somebody else has confirmed another policy since the proof was made, there is no connection:
/// the message names the refusal, the way out and, if a daemon was running, how to restart it.
/// Fixture: the destination is a local port that never accepts (`test_support::silent_port`), so a
/// connection would be in its queue after that.
#[test]
fn fetch_pin_value_refuses_a_proof_the_chain_no_longer_carries() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (target, port) = crate::test_support::silent_port();
    let policy = local_pin_policy(d, port);
    let (mut audit, _key) = load_test_audit(d);
    let proof = anchored_source(d, &policy, &mut audit);
    let source =
        super::read_pin_source(d, &pname("anthropic")).expect("fixture: the pin source reads");
    anchor_a_different_policy(&policy, &mut audit);
    let foreign = crate::audit::last_policy_anchor(&audit)
        .expect("fixture: the anchor is readable")
        .expect("fixture: the anchor is present");
    let records_before = audit.len();
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);

    for daemon_was_running in [false, true] {
        let (fetched, lines) = crate::report::capture_direct(|| {
            super::fetch_pin_value(&mut audit, &audit_path, &proof, &source, daemon_was_running)
                .err()
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        let refusal = format!(
            "error: policy does not match the last confirmed one (anchor={foreign}, actual={}) \
             - verify the change was intended, then confirm it",
            proof.hash()
        );
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        assert_eq!(
            (fetched, texts),
            (
                Some(1),
                [
                    &[
                        refusal.as_str(),
                        "hint:  run 'gateway policy confirm' first"
                    ][..],
                    restart
                ]
                .concat()
            ),
            "daemon running: {daemon_was_running}"
        );
        assert_eq!(audit.len(), records_before, "no record");
        crate::test_support::assert_no_connection(&target, "a proof the chain no longer carries");
    }
}

/// The chain alone decides whether the kill switch lets `gateway pin` connect: the last switching
/// counts; a state that was lost with an earlier chain refuses until somebody sets it again,
/// whatever it was before; and so does a number that cannot be read (fail-closed). A chain without
/// any record of the kill switch, as after `init`, refuses nothing.
#[test]
fn the_chain_decides_whether_the_kill_switch_refuses_the_fetch() {
    use crate::audit::EventKind::{
        KillSwitchArmed, KillSwitchReleased, KillSwitchResetOnAuditReset, KillSwitchTriggered,
    };
    const ON: Option<&str> = Some("kill switch is active - run 'gateway kill-switch off' first");
    const LOST: Option<&str> = Some(
        "kill switch state was lost with the audit chain - run 'gateway kill-switch on' to \
         re-establish it",
    );
    const UNREADABLE: Option<&str> = Some(
        "kill switch state not derivable: verification failed: kill-switch audit record has \
         unparseable ks_seq: \"ks_seq=x\": invalid digit found in string",
    );
    let cases = [
        (vec![], None),
        (vec![(KillSwitchArmed, "")], None),
        (vec![(KillSwitchTriggered, "ks_seq=1")], ON),
        (
            vec![
                (KillSwitchTriggered, "ks_seq=1"),
                (KillSwitchReleased, "ks_seq=2"),
            ],
            None,
        ),
        (
            vec![
                (KillSwitchReleased, "ks_seq=2"),
                (KillSwitchTriggered, "ks_seq=3"),
            ],
            ON,
        ),
        (vec![(KillSwitchTriggered, "ks_seq=x")], UNREADABLE),
        (vec![(KillSwitchReleased, "ks_seq=x")], UNREADABLE),
        (
            vec![(KillSwitchResetOnAuditReset, "ks_active_before=true;x")],
            LOST,
        ),
        (
            vec![(KillSwitchResetOnAuditReset, "ks_active_before=false;x")],
            LOST,
        ),
        (
            vec![
                (KillSwitchResetOnAuditReset, "ks_active_before=true;x"),
                (KillSwitchTriggered, "ks_seq=1"),
            ],
            ON,
        ),
        (
            vec![
                (KillSwitchResetOnAuditReset, "ks_active_before=true;x"),
                (KillSwitchTriggered, "ks_seq=1"),
                (KillSwitchReleased, "ks_seq=2"),
            ],
            None,
        ),
    ];
    for (at, (booked, refusal)) in cases.into_iter().enumerate() {
        let mut chain = crate::audit::KeyedChain::new(&[7u8; 32]);
        for (event_kind, detail) in booked {
            chain
                .append(&crate::audit::AuditEvent {
                    event_kind,
                    policy_hash: "ph",
                    subject_id: "uid:test",
                    action: "",
                    decision: crate::audit::AuditDecision::None,
                    reason_code: crate::audit::AuditReason::None,
                    detail,
                    resource_ref: "",
                    provider: "",
                    provider_model_id: "",
                    token_in: 0,
                    token_out: 0,
                    token_total: 0,
                    tls_info: None,
                })
                .expect("fixture: the record is appended");
        }
        assert_eq!(
            super::refused_by_kill_switch(&chain).as_deref(),
            refusal,
            "case {at}"
        );
    }
}

/// While the chain says that the kill switch is on, `gateway pin` makes no connection and books
/// nothing: the message names the way out and, if a daemon was running, how to restart it. After the
/// release it connects.
/// Fixture: the destination is a local port that never accepts (`test_support::silent_port`), so a
/// connection would be in its queue after that.
#[test]
fn fetch_pin_value_refuses_while_the_kill_switch_is_on() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (target, port) = crate::test_support::silent_port();
    let policy = local_pin_policy(d, port);
    let (mut audit, _key) = load_test_audit(d);
    let proof = anchored_source(d, &policy, &mut audit);
    let source =
        super::read_pin_source(d, &pname("anthropic")).expect("fixture: the pin source reads");
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let switch = crate::kill_switch::KillSwitch::new();
    switch
        .trigger(&mut audit, proof.hash(), "uid:test", 1)
        .expect("fixture: the kill switch is booked as on");
    let records_before = audit.len();

    for daemon_was_running in [false, true] {
        let (fetched, lines) = crate::report::capture_direct(|| {
            super::fetch_pin_value(&mut audit, &audit_path, &proof, &source, daemon_was_running)
                .err()
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        let refusal = "error: kill switch is active - run 'gateway kill-switch off' first";
        assert_eq!(
            (fetched, texts),
            (Some(1), [&[refusal][..], restart].concat()),
            "daemon running: {daemon_was_running}"
        );
        assert_eq!(audit.len(), records_before, "no record");
        crate::test_support::assert_no_connection(&target, "an active kill switch");
    }

    switch
        .book_release(&mut audit, proof.hash(), "uid:test", 2)
        .expect("fixture: the kill switch is booked as off");
    let (fetched, lines) = crate::report::capture_direct(|| {
        super::fetch_pin_value(&mut audit, &audit_path, &proof, &source, false).err()
    });
    assert_eq!(fetched, Some(1), "the target does not answer: {lines:?}");
    target
        .accept()
        .expect("counterpart: after the release the fetch connects");
}

/// If the chain does not take the record of the fetch, `gateway pin` ends with a line about the
/// cause and, if a daemon was running, how to restart it.
/// Fixture trap: at the highest value of the counter the cap refuses every record; the save after
/// that sets the counter back to the size of the file, so each run sets it anew.
#[test]
fn fetch_pin_value_stops_when_the_record_of_the_fetch_cannot_be_appended() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let policy = local_pin_policy(d, 1);
    let (mut audit, _key) = load_test_audit(d);
    let proof = anchored_source(d, &policy, &mut audit);
    let source =
        super::read_pin_source(d, &pname("anthropic")).expect("fixture: the pin source reads");
    let records_before = audit.len();
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let capped = format!(
        "error: egress records: {}",
        crate::audit::AuditError::RuntimeCapReached
    );

    for daemon_was_running in [false, true] {
        audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
        let (fetched, lines) = crate::report::capture_direct(|| {
            super::fetch_pin_value(&mut audit, &audit_path, &proof, &source, daemon_was_running)
                .err()
        });
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        let restart: &[&str] = if daemon_was_running {
            &["hint:  restart daemon with 'gateway start'"]
        } else {
            &[]
        };
        assert_eq!(
            (fetched, texts),
            (Some(1), [&[capped.as_str()][..], restart].concat()),
            "daemon running: {daemon_was_running}"
        );
        assert_eq!(audit.len(), records_before, "the chain took no record");
    }
}

/// If the audit is full, `gateway pin` still records its whole fetch, saves it and then ends with a
/// line that names the way out, `gateway audit rotate`.
/// Fixture: the kernel refuses the connection to port 1. The fetch before that, with an audit that
/// is not full, shows what one records. Before the line come the hints that the warnings at 80 and
/// 90 % did not fit any more.
#[test]
fn fetch_pin_value_books_the_fetch_at_the_cap_before_it_stops() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let policy = local_pin_policy(d, 1);
    let (mut audit, key) = load_test_audit(d);
    let proof = anchored_source(d, &policy, &mut audit);
    let source =
        super::read_pin_source(d, &pname("anthropic")).expect("fixture: the pin source reads");
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let booked_by_a_fetch = |audit: &mut crate::audit::KeyedChain| {
        let before = audit.len();
        let (fetched, lines) = crate::report::capture_direct(|| {
            super::fetch_pin_value(audit, &audit_path, &proof, &source, false).err()
        });
        assert_eq!(fetched, Some(1), "{lines:?}");
        let on_disk = reload_test_audit(d, &key).expect("the chain on disk loads");
        let booked: Vec<(String, String)> = on_disk
            .records()
            .iter()
            .skip(before)
            .map(|r| (r.event_kind.clone(), r.reason_code.clone()))
            .collect();
        let texts: Vec<String> = lines.into_iter().map(|(_, text)| text).collect();
        (booked, texts)
    };
    let (expected, _) = booked_by_a_fetch(&mut audit);
    assert!(!expected.is_empty(), "fixture: the fetch books something");
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let (booked, texts) = booked_by_a_fetch(&mut audit);

    assert_eq!(booked, expected, "the whole fetch stands on disk");
    assert_eq!(
        texts.last().map(String::as_str),
        Some("error: egress records: audit runtime cap reached, run 'gateway audit rotate'"),
        "{texts:?}"
    );
}

/// `gateway pin` names the reason why it does not take `policy.json`: it is missing, it is above
/// the cap for reading (exactly `cli_util.rs::MAX_POLICY_JSON_BYTES` bytes are read and one more is
/// not), or it does not load; below the reason comes what helps.
#[test]
fn read_pin_source_names_a_missing_an_oversized_and_an_invalid_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let refusal = |json: &str| {
        let cause = crate::policy_schema::Policy::parse_with_destinations(json)
            .expect_err("fixture: the policy does not load");
        format!("error: policy: {cause}")
    };
    let correct = format!("hint:  {}", crate::cli::test_helpers::CORRECT_POLICY);
    let place = format!(
        "hint:  restore policy.json from your backup, or place a valid one in {}",
        d.display()
    );
    let cases = [
        (
            None,
            "error: cannot read policy: file not found".to_string(),
            &place,
        ),
        (Some("{}".to_string()), refusal("{}"), &correct),
        (
            Some(" ".repeat(limit)),
            refusal(&" ".repeat(limit)),
            &correct,
        ),
        (
            Some(" ".repeat(limit + 1)),
            format!("error: cannot read policy: file exceeds limit of {limit} bytes"),
            &correct,
        ),
    ];

    for (content, expected, hint) in cases {
        if let Some(content) = &content {
            std::fs::write(d.join(crate::cli_util::POLICY_FILE), content)
                .expect("fixture: policy.json");
        }
        let (code, lines) =
            crate::report::capture_direct(|| super::read_pin_source(d, &pname("anthropic")).err());
        let texts: Vec<&str> = lines.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!((code, texts), (Some(1), vec![expected.as_str(), hint]));
    }
}

/// With two providers `gateway pin` takes the destination from the OWN entry of the named one and
/// not simply the first one.
/// Fixture: `allow_anthropic` comes before `allow_openai`, and the destinations differ, so taking
/// the first entry would show at the second name.
#[test]
fn read_pin_source_takes_the_entry_of_the_named_provider() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_, first, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &first);
    let (_, both, _, _) = apply_add_mutations(d, "openai");
    write_policy(d, &both);
    let targets: Vec<(String, String)> = both
        .network
        .allowlist
        .iter()
        .map(|e| (e.id.clone(), e.host.clone()))
        .collect();
    assert!(
        targets.len() == 2
            && targets[0].0 == "allow_anthropic"
            && targets[1].0 == "allow_openai"
            && targets[0].1 != targets[1].1,
        "FIXTURE CHECKS ITSELF: two entries in this order, different targets: {targets:?}"
    );

    for (id, host) in &targets {
        let name = id
            .strip_prefix("allow_")
            .expect("fixture: the id of a provider");
        let source = super::read_pin_source(d, &pname(name)).expect("the pin source reads");
        assert_eq!(
            (source.entry.id(), source.entry.host()),
            (id.as_str(), host.as_str()),
            "{name}"
        );
    }
}

/// There is no plan for a fingerprint of 63 or of 65 characters; one of 64 is in
/// [`pin_policy_write_persists_the_pin_and_anchors_it`]. A value that is too long would never match
/// a certificate.
///
/// Both cases use one home, since `init` computes Argon2.
#[test]
fn pin_plan_rejects_both_sides_of_the_length_boundary() {
    let dir = crate::test_support::tempdir().unwrap();
    let (base_policy, _) = policy_with_unpinned_entry(dir.path());
    for (len, label) in [(63usize, "one too short"), (65usize, "one too long")] {
        let message = match super::pin_plan(
            base_policy.clone(),
            &pname("anthropic"),
            &"a".repeat(len),
            super::PinMode::Add,
        ) {
            Ok(_) => panic!("{label}: MUST be rejected"),
            Err(rejected) => rejected.message(),
        };
        assert_eq!(
            message, SHORT_PIN_REFUSED,
            "{label}: the rejection MUST come from the validation"
        );
    }
}

/// The refusal of a plan whose fingerprint does not have 64 hex characters.
const SHORT_PIN_REFUSED: &str = "policy roundtrip failed: validation error: \
     network.allowlist[id=allow_anthropic].cert_fingerprints[0] - must be 64 hex characters (SHA-256)";

/// There is a plan of `pin` only if the new policy can be read again: exactly the cap for reading
/// works, and one byte more is refused at the step for the size, since a fingerprint can make a
/// full policy too large.
#[test]
fn pin_plan_writes_a_policy_up_to_the_read_limit_and_not_beyond() {
    let dir = crate::test_support::tempdir().unwrap();
    let (policy, _) = policy_with_unpinned_entry(dir.path());
    let anthropic = pname("anthropic");
    let fingerprint = "ab".repeat(32);
    let limit = policy_read_limit();
    let planned = |target: usize| {
        let mut filled = policy.clone();
        crate::test_support::fill_policy_to(&mut filled, target);
        match super::pin_plan(filled, &anthropic, &fingerprint, super::PinMode::Add) {
            Ok(Some(plan)) => Ok(plan
                .change()
                .policy()
                .expect("fixture: pin rewrites the policy")
                .json()
                .len()),
            Ok(None) => panic!("fixture: the entry starts unpinned"),
            Err(rejected) => Err(rejected.message()),
        }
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
        Err(policy_over_the_read_limit()),
        "one byte above, the step that checks the size rejects it"
    );
}

/// If another policy was confirmed since the proof was made, `pin_policy_write` refuses the plan as
/// its FIRST step, "policy anchor": there is no reason of a rollback, no save, no record and no
/// backup, and the file keeps every byte.
#[test]
fn pin_policy_write_refuses_when_the_anchor_moved_after_the_check() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let plan = plan_pin(&unpinned, &"f".repeat(64));
    let (mut audit, _key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    anchor_a_different_policy(&unpinned, &mut audit);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read(&policy_path).expect("policy.json");
    let records_before = audit.len();

    let mut persist_calls = 0usize;
    let err = match super::pin_policy_write(
        d,
        &plan,
        source.with_chain(&mut audit),
        cli_writer(),
        |_: &mut crate::audit::KeyedChain| {
            persist_calls += 1;
            Ok(())
        },
    ) {
        Ok(_) => panic!("an outdated proof MUST be rejected"),
        Err(e) => e,
    };
    assert_eq!(err.message(), moved_anchor_refusal(d, &unpinned));
    assert_eq!(
        err.rollback_reason(),
        None,
        "nothing written, nothing to roll back"
    );
    assert_eq!(persist_calls, 0, "no save");
    assert_eq!(audit.len(), records_before, "no record");
    assert_eq!(
        std::fs::read(&policy_path).expect("policy.json"),
        before,
        "the file stays byte-identical"
    );
    assert!(
        !d.join("policy.json.bak").exists(),
        "no backup: the check that comes again is BEFORE it"
    );
}

/// If a second operator saves an anchor for another policy between the check and the save,
/// `pin_policy_write` drops its own anchor, restores the file from the backup, records
/// `PROVIDER_ROLLBACK` with `ANCHOR_FAILED` and returns the failure.
///
/// ⛔ FIXTURE TRAP: `anchored_source` saves the first anchor, so memory and disk are the same before
/// the core starts; an unsaved one would make the save of the rollback fail with the same conflict.
#[test]
fn pin_policy_write_rolls_back_when_another_policy_was_anchored_before_its_persist() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    let (unpinned, _) = policy_with_unpinned_entry(d);
    let plan = plan_pin(&unpinned, &"c".repeat(64));
    let (mut audit, _key) = load_test_audit(d);
    let source = anchored_source(d, &unpinned, &mut audit);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read(&policy_path).expect("policy.json");

    let mut foreign_hash = None;
    let outcome = super::pin_policy_write(
        d,
        &plan,
        source.with_chain(&mut audit),
        super::AnchorWriter::session(&crate::proxy::SessionGranted::for_test("uid:9999")),
        |chain: &mut crate::audit::KeyedChain| {
            if foreign_hash.is_none() {
                foreign_hash = Some(anchor_a_different_policy_on_disk(d, &unpinned));
            }
            chain.merge_and_save(&audit_path)
        },
    );
    let err = match outcome {
        Ok(_) => panic!("an anchor behind a newer foreign one MUST be refused"),
        Err(e) => e,
    };
    assert_eq!(
        err.message(),
        "audit save failed: policy anchor conflict - another policy was confirmed meanwhile"
    );
    assert_eq!(err.rollback_reason(), Some("ANCHOR_FAILED"));
    assert_eq!(
        std::fs::read(&policy_path).expect("policy.json"),
        before,
        "the file is restored from the backup"
    );
    assert!(
        !d.join("policy.json.bak").exists(),
        "the rollback consumes the backup"
    );
    assert_own_anchor_discarded_behind_a_foreign_one(
        d,
        &audit,
        foreign_hash.as_deref().expect("the second operator ran"),
        "gateway.pin",
        "cert_pin_added=anthropic",
    );
}

/// The fetch of `gateway pin` compares the proof with the chain before it connects. If there is
/// another anchor since, it returns without a connection and without a record. Otherwise it
/// connects, every record names the hash of the proof and the operator, and whether a non-public
/// address is allowed follows `allow_non_public_ips` of the policy.
/// Fixture: the destination is `127.0.0.1:1`, so no name has to be resolved; with
/// `allow_non_public_ips` the kernel refuses the connection at once, and without it the check of
/// the address does so before.
#[test]
fn the_pin_fetch_checks_the_anchor_before_it_connects() {
    for (moved, allow_non_public) in [(true, true), (false, true), (false, false)] {
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        run_init(d);
        seed_provider(d, "anthropic");
        let (_config, mut policy, _, _) = apply_add_mutations(d, "anthropic");
        policy.network.allow_non_public_ips = true;
        for entry in &mut policy.network.allowlist {
            if entry.id == "allow_anthropic" {
                entry.host = "127.0.0.1".to_string();
                entry.port = 1;
            }
        }
        let mut audit = loaded_audit_with_key(d);
        let source = anchored_source(d, &policy, &mut audit);
        let json =
            std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
        let (policy, destinations) = crate::policy_schema::Policy::parse_with_destinations(&json)
            .expect("fixture: the policy loads");
        let entry = destinations
            .iter()
            .find(|destination| destination.id() == "allow_anthropic")
            .expect("fixture: the entry of the provider");
        if moved {
            anchor_a_different_policy(&policy, &mut audit);
        }
        let mut records = crate::audit::RequestBuffer::new();
        let mut network = policy.network.clone();
        network.allow_non_public_ips = allow_non_public;

        let outcome =
            super::fetch_under_anchor(source.with_chain(&mut audit), entry, &network, &mut records);
        match (moved, outcome) {
            (true, Err(crate::cli_util::PolicyActivationError::AnchorMismatch { .. })) => {
                assert!(records.events().is_empty(), "no record without a fetch");
            }
            (false, Ok(Err(e))) => {
                assert!(e.starts_with("connection to 127.0.0.1 failed: "), "{e}");
                assert!(!records.events().is_empty(), "the attempt is recorded");
                assert!(
                    records
                        .events()
                        .iter()
                        .all(|r| r.policy_hash == source.hash()),
                    "every record names the confirmed state"
                );
                let operator = format!("uid:{}", crate::cli_util::process_uid());
                assert!(
                    records.events().iter().all(|r| r.subject_id == operator),
                    "every record names the operator {operator}: {:?}",
                    records
                        .events()
                        .iter()
                        .map(|r| r.subject_id.as_str())
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    records
                        .events()
                        .iter()
                        .any(|r| r.reason_code.as_str() == "NON_PUBLIC_IP"),
                    !allow_non_public,
                    "the class gate follows the policy: {e}"
                );
            }
            (moved, Ok(Ok(fingerprint))) => panic!("moved {moved}: a fingerprint: {fingerprint}"),
            (moved, Ok(Err(e))) => panic!("moved {moved}: a fetch took place: {e}"),
            (moved, Err(e)) => panic!("moved {moved}: {e}"),
        }
    }
}
