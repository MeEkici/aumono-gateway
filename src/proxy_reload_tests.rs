//! The reload of the policy (`POLICY_SPEC` §3.3) as module tests: the gate for the UID of
//! `gateway.reload`, the activation of an anchored policy with its config, every way to refuse one,
//! the stop after a failed anchor or save, the effect on a request, and the snapshot after the
//! reading. Included via `#[path]` in `proxy_tests.rs` (`mod reload`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests` here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

/// The gate for the UID of the action `gateway.reload`: a foreign UID is refused, and the own one
/// passes. With the first half alone the cell would also pass if the handler refused EVERYBODY.
#[test]
fn reload_wrong_uid_denied_and_own_uid_passes_the_gate() {
    let state = Arc::new(test_proxy_state());
    let daemon_uid = unsafe { libc::getuid() };
    // A UID that is certainly not that of the daemon.
    let wrong_uid = if daemon_uid == 0 { 1 } else { 0 };

    let resp = handle_reload(
        wrong_uid,
        &format_peer_uid(wrong_uid),
        &some_caller(),
        &state,
        &state.active(),
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "denied", "a foreign UID must be rejected");
    assert_eq!(v["reason_code"], "ReloadDenied");
    assert_eq!(v["detail"], "unauthorized: UID mismatch");
    assert_eq!(
        state.audit.lock().unwrap().records()[0].detail,
        some_caller().behind("peer UID does not match daemon UID"),
        "the record names the program that asked"
    );

    // The counterpart: the own UID passes the gate. The reload fails after it, since there is no
    // policy.json, but with another reason.
    let resp2 = handle_reload(
        daemon_uid,
        &format_peer_uid(daemon_uid),
        &some_caller(),
        &state,
        &state.active(),
    );
    let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
    assert_ne!(
        v2["reason_code"], "ReloadDenied",
        "the daemon's own UID must NOT be stopped by the UID gate"
    );
}

/// The `reason_code` of every record `POLICY_DENY`, in the order of the chain.
#[cfg(feature = "mock-connector")]
fn policy_deny_reasons(state: &ProxyState) -> Vec<String> {
    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    audit
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_DENY")
        .map(|r| r.reason_code.clone())
        .collect()
}

/// The results of reloads as words, for the messages of the cells. A `Debug` on the type itself
/// would be code in the program that only its cells use.
#[cfg(feature = "mock-connector")]
fn outcome_labels(outcomes: &[PolicyReloadOutcome]) -> Vec<&'static str> {
    outcomes
        .iter()
        .map(|o| match o {
            PolicyReloadOutcome::Activated => "activated",
            PolicyReloadOutcome::Unchanged => "unchanged",
            PolicyReloadOutcome::Rejected(_) => "rejected",
        })
        .collect()
}

/// If a second operator confirms another policy between the merge of a reload and its save, the
/// reload does not put its activation behind that (`POLICY_SPEC` §3.4): it refuses and discards its
/// records, the policy in force stays, and the daemon goes on. The next reload activates what was
/// confirmed last.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_refuses_an_activation_another_confirmation_overtakes() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_hash = confirm_policy_on_disk(&state, &next, "uid:confirm");
    // ⛔ FIXTURE TRAP: `confirm_policy_on_disk` sets its anchor only in memory, while the second
    // operator writes to DISK. Between requests memory and disk of the daemon are the same. Without
    // this save the anchors of the fixture would stand before the mark of the reload, and every
    // later merge would keep them.
    state
        .audit
        .lock()
        .unwrap()
        .merge_and_save(&state.audit_path)
        .expect("fixture: memory and disk agree before the reload");
    let mut other = mock_test_policy();
    other.metadata.created_at = "2026-01-03T00:00:00Z".to_string();

    let mut other_hash = None;
    let outcome = reload_policy_with(
        &state,
        "uid:reload",
        |checked, audit, subject| crate::cli_util::emit_policy_activation(checked, audit, subject),
        |audit, path| {
            other_hash = Some(confirm_policy_by_another_operator(&state, &other));
            audit.merge_and_save(path)
        },
    );

    let label = outcome_labels(std::slice::from_ref(&outcome));
    let PolicyReloadOutcome::Rejected(msg) = outcome else {
        panic!("the reload must refuse, got {label:?}");
    };
    assert_eq!(msg, "policy changed during reload - reload again");
    let other_hash = other_hash.expect("the other operator ran");
    assert_ne!(other_hash, next_hash, "fixture: two different policies");
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        old_hash,
        "the active policy stays"
    );
    assert_eq!(state.active().generation, 0);
    assert_eq!(
        activations_by(&state, "uid:reload"),
        0,
        "the activation is discarded in memory"
    );
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(other_hash.as_str()),
        "the other confirmation stays the youngest anchor"
    );
    assert!(
        !disk
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_ACTIVATED" && r.subject_id == "uid:reload"),
        "no activation of the reload on disk"
    );

    match reload_policy(&state, "uid:reload") {
        PolicyReloadOutcome::Activated => {}
        PolicyReloadOutcome::Unchanged => panic!("the next reload must activate, got unchanged"),
        PolicyReloadOutcome::Rejected(msg) => panic!("the next reload must activate, got: {msg}"),
    }
    assert_eq!(state.active().checked.checked_policy().hash(), other_hash);
    assert_eq!(state.active().generation, 1);
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        disk.records()
            .iter()
            .filter(|r| r.event_kind == "POLICY_ACTIVATED" && r.subject_id == "uid:reload")
            .map(|r| r.policy_hash.as_str())
            .collect::<Vec<_>>(),
        [other_hash.as_str()],
        "the activation of the next reload is on disk before the reload returns"
    );
}

/// If the records of an activation rotate the chain at the cap, and the merge of that rotation
/// finds an anchor of someone else for another policy, the reload refuses as at the save: its
/// records are discarded, the policy in force stays, the daemon goes on, and nothing is rotated.
/// The next reload activates what was confirmed last.
///
/// ⛔ FIXTURE TRAP: the new policy has an entry of the allowlist without a pin. Only the event about
/// that is not exempt from the cap and rotates. Without a rotation context the cap would refuse
/// instead. Memory and disk agree BEFORE the counter is set.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_refuses_an_activation_its_cap_rotation_finds_overtaken() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let next_hash = confirm_policy_on_disk(
        &state,
        &mock_test_policy_with_an_unpinned_entry(),
        "uid:confirm",
    );
    let archive_dir = state.audit_path.with_file_name("audit-archive");
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .merge_and_save(&state.audit_path)
            .expect("fixture: memory and disk agree before the reload");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    let mut other = mock_test_policy();
    other.metadata.created_at = "2026-01-02T00:00:00Z".to_string();

    let mut other_hash = None;
    let outcome = reload_policy_with(
        &state,
        "uid:reload",
        |checked, audit, subject| {
            other_hash = Some(confirm_policy_by_another_operator(&state, &other));
            crate::cli_util::emit_policy_activation(checked, audit, subject)
        },
        |audit, path| audit.merge_and_save(path),
    );

    let label = outcome_labels(std::slice::from_ref(&outcome));
    let PolicyReloadOutcome::Rejected(msg) = outcome else {
        panic!("the reload must refuse, got {label:?}");
    };
    assert_eq!(msg, "policy changed during reload - reload again");
    let other_hash = other_hash.expect("the other operator ran");
    assert_ne!(other_hash, next_hash, "fixture: two different policies");
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        old_hash,
        "the active policy stays"
    );
    assert_eq!(
        activations_by(&state, "uid:reload"),
        0,
        "the activation is discarded in memory"
    );
    assert!(!archive_dir.exists(), "no rotation takes place");
    assert_eq!(
        activations_on_disk(&state, "uid:reload"),
        0,
        "no activation of the reload on disk"
    );
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(other_hash.as_str()),
        "the other confirmation stays the youngest anchor"
    );

    match reload_policy(&state, "uid:reload") {
        PolicyReloadOutcome::Activated => {}
        PolicyReloadOutcome::Unchanged => panic!("the next reload must activate, got unchanged"),
        PolicyReloadOutcome::Rejected(msg) => panic!("the next reload must activate, got: {msg}"),
    }
    assert_eq!(state.active().checked.checked_policy().hash(), other_hash);
}

/// Several reloads at the same time after ONE confirmation activate EXACTLY ONCE.
///
/// ⛔ If reading and swapping were not one step under the mutex of the chain, each of them would see
/// the old policy and write a `POLICY_ACTIVATED`, which is exempt from the cap: a reload without a
/// change would not do nothing any more (`POLICY_SPEC` §3.3), up to once per connection.
///
/// The barrier starts all of them at once. Whether a defect shows depends on the timing; that there
/// is only one activation does not, since the second one reads the policy already swapped.
#[cfg(feature = "mock-connector")]
#[test]
fn concurrent_reloads_after_one_confirmation_activate_exactly_once() {
    let state = anchored_reload_state(mock_test_policy());
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let new_hash = confirm_policy_on_disk(&state, &next, "uid:confirm");
    let state = Arc::new(state);

    const N: usize = 8;
    let barrier = Arc::new(std::sync::Barrier::new(N));
    let workers: Vec<_> = (0..N)
        .map(|_| {
            let st = Arc::clone(&state);
            let gate = Arc::clone(&barrier);
            std::thread::spawn(move || {
                gate.wait();
                reload_policy(&st, "uid:reload")
            })
        })
        .collect();
    let outcomes: Vec<PolicyReloadOutcome> = workers
        .into_iter()
        .map(|w| w.join().expect("reload worker"))
        .collect();
    let labels = outcome_labels(&outcomes);

    let activated = labels.iter().filter(|l| **l == "activated").count();
    let unchanged = labels.iter().filter(|l| **l == "unchanged").count();
    assert_eq!(
        activated, 1,
        "exactly ONE participant may activate, got {labels:?}"
    );
    assert_eq!(
        unchanged,
        N - 1,
        "every other participant must see the already-active policy, got {labels:?}"
    );
    assert_eq!(
        activations_by(&state, "uid:reload"),
        1,
        "exactly one cap-exempt POLICY_ACTIVATED per confirmation"
    );
    let active = state.active();
    assert_eq!(
        active.checked.checked_policy().hash(),
        new_hash,
        "the confirmed policy is active"
    );
    assert_eq!(
        active.generation, 1,
        "one activation advances the generation by exactly one"
    );
}

/// A reload that succeeds sets the NEW hash and raises the generation by one; one without a change
/// leaves both as they are.
///
/// The effect is checked with a REQUEST too: its decision is in the chain under the new hash. The
/// cells at the built program only send more reloads after it and never come to a decision.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_activates_the_new_hash_and_advances_the_generation() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let new_hash = confirm_policy_on_disk(&state, &next, "uid:confirm");
    assert_ne!(
        new_hash, old_hash,
        "fixture: the change must alter the hash"
    );

    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    let active = state.active();
    assert_eq!(active.checked.checked_policy().hash(), new_hash);
    assert_eq!(
        active.generation, 1,
        "Activated advances the generation by exactly one"
    );

    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Unchanged
    ));
    assert_eq!(
        state.active().generation,
        1,
        "Unchanged must not advance the generation"
    );
    assert_eq!(activations_by(&state, "uid:reload"), 1);

    // A request is decided under the new policy.
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "a request after the reload must pass the policy gate: {v}"
    );
    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let allow = audit
        .records()
        .iter()
        .rev()
        .find(|r| r.event_kind == "POLICY_ALLOW")
        .expect("the request books its decision");
    assert_eq!(
        allow.policy_hash, new_hash,
        "the request is decided under the NEW policy"
    );
}

/// For each destination of the activated policy with addresses that are not public the reload
/// writes one line to the output of its chain.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_shows_each_entry_with_non_public_ips() {
    let state = anchored_reload_state(mock_test_policy());
    let mut next = mock_test_policy_with_an_unpinned_entry();
    next.network.allow_non_public_ips = true;
    next.network.allowlist[0].ip_pins = vec!["10.0.0.1".to_string()];
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    let (sink, lines) = crate::report::collector();
    state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_output(sink);

    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [(
            crate::report::Stream::Stderr,
            "info: allow_unpinned (api.example.com) has non-public IPs: pin:10.0.0.1".to_string()
        )]
    );
}

/// Checked with REQUESTS: the counter of calls survives a reload, a lower limit holds at once, and
/// a capability that is new in the policy begins at zero.
///
/// Two calls are made under the limit 3, then a reload sets the limit 2, so the third call is ABOVE
/// it. It would pass if the counters began anew, and also if the old limit still held. The new
/// capability has the limit 2 as well: two calls pass, the third does not. If it began above zero,
/// the second would be refused at the latest, and if it shared the counter of `cap_ai`, already the
/// first.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_keeps_counters_applies_lowered_limit_and_new_capabilities_start_at_zero() {
    let mut first = mock_test_policy();
    first.capabilities[0].limits.max_calls_per_minute = 3;
    let state = anchored_reload_state(first);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .unwrap();
    for n in 1..=2 {
        let resp = route_request("u_admin", &req, &state, &state.active());
        let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
        assert_eq!(v["status"], "ok", "call {n} of 3 must pass: {v}");
    }

    // The confirmed change: the limit 2 instead of 3, and a NEW capability for mock-2.
    let mut next = mock_test_policy();
    next.capabilities[0].limits.max_calls_per_minute = 2;
    let mut second = next.capabilities[0].clone();
    second.id = "cap_ai_second".to_string();
    second.scope = serde_json::json!({ "providers": ["test-mock"], "models": ["mock-2"] });
    next.capabilities.push(second);
    next.roles[0]
        .capability_refs
        .push("cap_ai_second".to_string());
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));

    // The third call: two are counted, and the limit is 2.
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "denied",
        "third call must exceed the lowered limit: {v}"
    );
    let denies = policy_deny_reasons(&state);
    assert_eq!(
        denies.last().map(String::as_str),
        Some("RATE_LIMIT_EXCEEDED"),
        "the deny must come from the rate limit (counter kept + limit lowered), chain denies: {denies:?}"
    );

    // The new capability begins at zero: two calls pass, the third is above its limit.
    let req2 = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"test-mock","model":"mock-2","body":{"model":"mock-2"}}"#,
    )
    .unwrap();
    for n in 1..=2 {
        let resp2 = route_request("u_admin", &req2, &state, &state.active());
        let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
        assert_eq!(
            v2["status"], "ok",
            "call {n} of 2 of a capability new to the reloaded policy must pass: {v2}"
        );
    }
    let resp2 = route_request("u_admin", &req2, &state, &state.active());
    let v2: serde_json::Value = serde_json::from_slice(&resp2.to_bytes()).unwrap();
    assert_eq!(
        v2["status"], "denied",
        "third call of the new capability must exceed its limit: {v2}"
    );
    let denies = policy_deny_reasons(&state);
    let rate = "RATE_LIMIT_EXCEEDED";
    assert_eq!(
        denies,
        [rate, rate],
        "the two over-limit calls are the only denies, chain denies: {denies:?}"
    );
}

/// The `audit.cap_regime` of the activated policy governs the running chain (I-41), in BOTH
/// directions; a refused reload leaves it as it is.
///
/// ⛔ Otherwise a change to `stop` would have no effect until the next start, although the reload
/// says that the new rules are in effect. The start (`cli_boot.rs::boot_i5_policy`) and the reload
/// take it from the same fn, `cli_util::cap_regime_of`.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_applies_the_cap_regime_of_the_activated_policy() {
    let state = anchored_reload_state(mock_test_policy());
    let regime = |state: &ProxyState| {
        state
            .audit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cap_regime()
    };
    assert_eq!(
        regime(&state),
        crate::audit::AuditCapRegime::Rotate,
        "fixture: the base policy carries the default regime"
    );

    let mut stop = mock_test_policy();
    stop.audit.cap_regime = "stop".to_string();
    confirm_policy_on_disk(&state, &stop, "uid:confirm");
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(
        regime(&state),
        crate::audit::AuditCapRegime::Stop,
        "the activated policy's regime must govern the running store"
    );

    // The file is changed but NOT confirmed: the reload refuses, and the regime stays.
    let mut back = mock_test_policy();
    back.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    std::fs::write(reload_policy_path(&state), policy_json_for_disk(&back))
        .expect("fixture: policy.json writable");
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Rejected(_)
    ));
    assert_eq!(
        regime(&state),
        crate::audit::AuditCapRegime::Stop,
        "a rejected reload must not touch the regime"
    );

    // Back again, confirmed: the regime follows the policy.
    confirm_policy_on_disk(&state, &back, "uid:confirm");
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(
        regime(&state),
        crate::audit::AuditCapRegime::Rotate,
        "the regime follows the activated policy back"
    );
}

/// The own entry of `anthropic` in the allowlist. With it a policy is consistent with
/// `anthropic_descriptor()` in the config (the gate in I5).
#[cfg(feature = "mock-connector")]
fn anthropic_allowlist_entry() -> crate::policy_schema::AllowlistEntry {
    crate::policy_schema::AllowlistEntry {
        id: "allow_anthropic".to_string(),
        host: "api.anthropic.com".to_string(),
        port: 443,
        ip_pins: vec![],
        cert_fingerprints: vec![],
    }
}

/// The reload has the gate of the start for the secret store (`cli_boot.rs::boot_i8_secrets`), by
/// THE SAME rule: if a policy goes online while a provider in the config needs a key and there is
/// no `secrets.gwss`, the start refuses, and the reload must not be the weaker way.
///
/// The counterpart: with the file the same reload activates the policy.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_a_policy_the_start_would_refuse_for_missing_secrets() {
    let state = anchored_reload_state(mock_test_policy());
    // A real provider with a header for its key next to the mock.
    // ⛔ It goes into the FILE: the reload reads `config.toml` (`POLICY_SPEC` §3.3) and would never
    // see a config that was only changed in memory.
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![
                mock_provider_descriptor(MockMode::Ok, 200),
                crate::config::anthropic_descriptor(),
            ],
        },
    );
    let old_hash = state.active().checked.checked_policy().hash().to_owned();

    let mut online = mock_test_policy();
    online.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    online.network.allowlist.push(anthropic_allowlist_entry());
    let new_hash = confirm_policy_on_disk(&state, &online, "uid:confirm");

    let PolicyReloadOutcome::Rejected(msg) = reload_policy(&state, "uid:reload") else {
        panic!("a policy the start would refuse (no secrets store) must be rejected");
    };
    assert_eq!(
        msg,
        "provider requiring credentials configured but no secrets found"
    );
    let active = state.active();
    assert_eq!(
        active.checked.checked_policy().hash(),
        old_hash,
        "the old policy stays in force"
    );
    assert_eq!(active.generation, 0, "a rejected reload does not advance");
    assert_eq!(
        activations_by(&state, "uid:reload"),
        0,
        "a rejected reload writes no POLICY_ACTIVATED"
    );

    // With the file THE SAME reload activates the policy.
    let secrets = state.audit_path.with_file_name("secrets.gwss");
    std::fs::write(&secrets, b"").expect("fixture: secrets file");
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(state.active().checked.checked_policy().hash(), new_hash);
}

/// What holds for EVERY refusal: the reload answers `Rejected` with the message `refusal`, the
/// policy in force and its generation stay, and the chain has no new `POLICY_ACTIVATED` of the
/// subject of the reload. Only a refusal after the append of the anchor is another case.
#[cfg(feature = "mock-connector")]
fn assert_reload_rejected_keeps_old(state: &ProxyState, refusal: &str) {
    let before = state.active();
    let activations = activations_by(state, "uid:reload");
    let PolicyReloadOutcome::Rejected(msg) = reload_policy(state, "uid:reload") else {
        panic!("expected Rejected with {refusal:?}");
    };
    assert_eq!(msg, refusal);
    let after = state.active();
    assert_eq!(
        after.checked.checked_policy().hash(),
        before.checked.checked_policy().hash(),
        "the old policy stays in force"
    );
    assert_eq!(
        after.generation, before.generation,
        "a rejected reload does not advance the generation"
    );
    assert_eq!(
        activations_by(state, "uid:reload"),
        activations,
        "a rejected reload writes no POLICY_ACTIVATED"
    );
}

/// Refused: there is no file of the policy.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_unreadable_policy_file() {
    let state = anchored_reload_state(mock_test_policy());
    std::fs::remove_file(reload_policy_path(&state)).expect("fixture: remove policy.json");
    assert_reload_rejected_keeps_old(&state, "cannot read policy: file not found");
}

/// Refused: the file is no JSON, so there is no hash to compare with the anchor.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_non_canonicalizable_policy() {
    let state = anchored_reload_state(mock_test_policy());
    std::fs::write(reload_policy_path(&state), b"{not json").expect("fixture: write");
    let cause = crate::policy::policy_hash("{not json").expect_err("fixture: no JSON");
    assert_reload_rejected_keeps_old(
        &state,
        &format!("policy invalid (not canonicalizable): {cause}"),
    );
}

/// Refused: the file is valid but not confirmed. At the built program the same is checked by
/// `e2e_reload_rejects_unconfirmed_policy_and_keeps_the_old_one`.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_unconfirmed_policy_at_the_anchor() {
    let state = anchored_reload_state(mock_test_policy());
    let mut unconfirmed = mock_test_policy();
    unconfirmed.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let unconfirmed = policy_json_for_disk(&unconfirmed);
    std::fs::write(reload_policy_path(&state), &unconfirmed).expect("fixture: write");
    let confirmed = policy_json_for_disk(&mock_test_policy());
    assert_reload_rejected_keeps_old(
        &state,
        &crate::cli::test_helpers::anchor_mismatch(&confirmed, &unconfirmed),
    );
}

/// Refused: there is no anchor in the chain at all, so the policy must be confirmed first.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_without_any_anchor_in_the_chain() {
    let state = mock_proxy_state(MockMode::Ok, 200);
    std::fs::write(
        reload_policy_path(&state),
        policy_json_for_disk(&mock_test_policy()),
    )
    .expect("fixture: write");
    assert_reload_rejected_keeps_old(&state, NO_ANCHOR);
}

/// Refused: the pivot of a rotation with a broken detail is younger than the last anchor, so the
/// youngest anchor cannot be derived. This is fail-closed and NEVER treated as "no anchor".
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_when_the_anchor_is_not_readable() {
    let state = anchored_reload_state(mock_test_policy());
    {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind: EventKind::AuditRotationPivot,
                policy_hash: "",
                subject_id: "system",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail: "not a pivot snapshot",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: pivot record");
    }
    assert_reload_rejected_keeps_old(&state, &anchor_unreadable("not a pivot snapshot"));
}

/// Refused: the policy is anchored but invalid. The anchor is compared BEFORE the policy is parsed,
/// and whoever sets an anchor in the program checks the policy first, so this does not arise there.
/// The cell appends such an anchor directly, since the check of the reload must hold by itself.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_invalid_policy_behind_a_forced_anchor() {
    let state = anchored_reload_state(mock_test_policy());
    let mut invalid = mock_test_policy();
    invalid.policy_version = "2".to_string();
    let json = serde_json::to_string_pretty(&invalid).expect("fixture: serialize");
    let cause = crate::policy_schema::Policy::parse(&json)
        .expect_err("fixture: the document must be invalid for the boundary");
    std::fs::write(reload_policy_path(&state), &json).expect("fixture: write");
    let hash = crate::policy::policy_hash(&json).expect("fixture: hash");
    {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .append(&AuditEvent {
                event_kind: EventKind::PolicyActivated,
                policy_hash: &hash,
                subject_id: "uid:forced",
                action: "policy.activate",
                decision: AuditDecision::Allow,
                reason_code: AuditReason::PolicyLoaded,
                detail: "fixture: forced anchor on an invalid document",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: forced anchor");
    }
    assert_reload_rejected_keeps_old(&state, &format!("policy invalid: {cause}"));
}

/// Refused, as by the gate of the start in I5: the confirmed policy has no entry of its own for a
/// real provider in the config. The mock provider next to it needs none.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_config_policy_mismatch() {
    let state = anchored_reload_state(mock_test_policy());
    // ⛔ Into the FILE, see `reload_rejects_a_policy_the_start_would_refuse_for_missing_secrets`.
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![
                mock_provider_descriptor(MockMode::Ok, 200),
                crate::config::anthropic_descriptor(),
            ],
        },
    );
    let mut online = mock_test_policy();
    online.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &online, "uid:confirm");
    assert_reload_rejected_keeps_old(
        &state,
        "config/policy mismatch: provider 'anthropic' (api.anthropic.com:443) has no allowlist entry 'allow_anthropic'",
    );
}

/// Refused: the file of the audit on disk does not load, so the merge fails (fail-closed), BEFORE
/// the anchor is compared. The cause is in one line at the output of the daemon.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_when_the_chain_cannot_be_merged() {
    let (state, seen) = state_seeing_each_line(|| anchored_reload_state(mock_test_policy()));
    std::fs::write(&state.audit_path, b"[not json").expect("fixture: write audit.json");
    assert_reload_rejected_keeps_old(
        &state,
        "audit chain merge did not complete - policy unchanged",
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
}

/// If the lock cannot be opened, the reload refuses as with a chain that cannot be merged, before
/// the anchor is compared; the cause is in one line.
///
/// ⛔ FIXTURE TRAP: the memory is saved, and a second writer appends a record. So a merge is due
/// while the chain on disk is sound. The path of the lock is a directory.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_when_the_audit_lock_cannot_be_opened() {
    let (state, seen) = state_seeing_each_line(|| anchored_reload_state(mock_test_policy()));
    {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: memory on disk");
    }
    let mut second = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("fixture: the second writer loads the chain");
    second
        .append(&admin_test_event(
            EventKind::KillSwitchArmed,
            "written by the cli",
        ))
        .expect("fixture: the second writer appends");
    second
        .save_to_file(&state.audit_path)
        .expect("fixture: the second writer saves");
    assert!(
        state
            .audit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .merge_required(&state.audit_path),
        "fixture: a merge is due"
    );
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    assert_reload_rejected_keeps_old(
        &state,
        "audit chain merge did not complete - policy unchanged",
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// If the chain does not take `POLICY_ACTIVATED` any more, although it is exempt, the reload
/// refuses AND the daemon stops (stage 4 of I-3); the old policy stays in force until then.
///
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the counter is set. Otherwise the merge would save
/// and measure the counter anew, and appending would succeed.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_stops_the_daemon_when_the_anchor_cannot_be_appended() {
    let state = anchored_reload_state(mock_test_policy());
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit
            .merge_and_save(&state.audit_path)
            .expect("fixture: memory and disk agree before the reload");
        audit.set_total_bytes_for_test(u64::MAX);
    }
    assert!(!state.shutdown.is_triggered(), "fixture: flag starts false");
    assert_reload_rejected_keeps_old(&state, ACTIVATION_AT_THE_MAXIMUM);
    assert!(
        state.shutdown.is_triggered(),
        "a failed anchor append is stage 4: the daemon must stop"
    );
}

/// The refusal when the chain does not take the anchor of the activation any more.
#[cfg(feature = "mock-connector")]
const ACTIVATION_AT_THE_MAXIMUM: &str =
    "cannot anchor activation: audit runtime cap reached, run 'gateway audit rotate'";

/// If the anchor is in MEMORY already and the disk does not take it, the reload refuses, nothing is
/// swapped, and the daemon stops with a record `AUDIT_PERSIST_FAILED` (stage 4 of I-3).
///
/// The anchor without an effect stays in the memory and is saved with the stop, as after every
/// failed save. So this cell does NOT use `assert_reload_rejected_keeps_old`, whose rule that there
/// is no new POLICY_ACTIVATED holds only for refusals BEFORE the append.
///
/// ⛔ FIXTURE TRAP: before the permissions are taken away, the chain is on disk and there is no file
/// of the lock (`save_to_file`; `merge_and_save` would create one). So no merge is due, the reload
/// takes no lock before the activation, and the save fails at creating that file.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_stops_the_daemon_when_the_activation_cannot_be_persisted() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid() has no preconditions and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "fixture: a permission-based persist failure needs a non-root test user"
    );
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    state
        .audit
        .lock()
        .unwrap()
        .save_to_file(&state.audit_path)
        .expect("fixture: memory and disk agree before the reload");
    let dir = state.audit_path.parent().expect("tmp dir").to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
        .expect("fixture: read-only dir");
    let outcome = reload_policy(&state, "uid:reload");
    // Restore the permissions before any check, so that a cell that fails does not leave the folder
    // behind like this.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: restore dir");

    let PolicyReloadOutcome::Rejected(msg) = outcome else {
        panic!("a failed persist must reject the activation");
    };
    let cause = format!(
        "audit chain not written: I/O error: cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EACCES)
    );
    assert_eq!(
        msg,
        format!("activation record: {cause}"),
        "the persist failure must be named with its arm"
    );
    let active = state.active();
    assert_eq!(
        active.checked.checked_policy().hash(),
        old_hash,
        "no swap without a persisted anchor"
    );
    assert_eq!(active.generation, 0, "no generation advance without a swap");
    assert!(
        state.shutdown.is_triggered(),
        "a failed persist is stage 4: the daemon must stop"
    );
    assert_eq!(
        activations_by(&state, "uid:reload"),
        1,
        "the half state stays in the store and leaves with the stop (stage 4), it is not silently \
         dropped"
    );
    let stops: Vec<(String, String)> = state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .records()
        .iter()
        .filter(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
        .map(|r| (r.reason_code.clone(), r.detail.clone()))
        .collect();
    assert_eq!(
        stops,
        [(
            "AUDIT_PERSIST_FAILED".to_string(),
            format!("POLICY_ACTIVATED save: {cause}")
        )]
    );
}

/// If the anchor is appended and only an event that goes with it fails, here at the cap in the
/// regime `Stop`, the reload discards the incomplete activation from its mark on and stops the
/// daemon (stage 4 of I-3); the old policy stays in force. The route saves the chain after the
/// refusal, and even then the activation does not reach the disk.
///
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the counter is set, so the merge does nothing and
/// does not measure it anew. The cell calls the route, since `reload_policy` alone does not save
/// after the error, and looking at the disk would say nothing. `GATEWAY_AUDIT_FAILURE` on disk
/// shows that the chain was saved after the records were discarded.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_discards_an_incomplete_activation_and_stops_the_daemon() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    confirm_policy_on_disk(
        &state,
        &mock_test_policy_with_an_unpinned_entry(),
        "uid:confirm",
    );
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .merge_and_save(&state.audit_path)
            .expect("fixture: memory and disk agree before the reload");
        audit.set_cap_regime(crate::audit::AuditCapRegime::Stop);
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    let disk_chain = || {
        KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
            .expect("disk chain")
    };
    let failures = |chain: &KeyedChain| {
        chain
            .records()
            .iter()
            .filter(|r| r.event_kind == "GATEWAY_AUDIT_FAILURE")
            .count()
    };
    assert_eq!(
        failures(&disk_chain()),
        0,
        "fixture: no audit failure on disk before the reload"
    );
    let uid = own_uid();
    let subject = format_peer_uid(uid);

    let resp = handle_reload(uid, &subject, &some_caller(), &state, &state.active());

    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["reason_code"], "ReloadRejected", "{v}");
    assert_eq!(v["detail"], ACTIVATION_AT_THE_MAXIMUM, "{v}");
    let disk = disk_chain();
    assert!(failures(&disk) > 0, "the chain is saved after the discard");
    assert!(
        !disk
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_ACTIVATED" && r.subject_id == subject),
        "the incomplete activation never reaches the disk"
    );
    assert!(
        state.shutdown.is_triggered(),
        "a failed companion append is stage 4: the daemon must stop"
    );
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        old_hash,
        "the active policy stays"
    );
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "the incomplete activation is discarded"
    );
}

/// The reload reads `config.toml` AGAIN and activates it with the confirmed policy
/// (`POLICY_SPEC` §3.3): a provider that is only in the file can be reached after it. ⛔ LIMIT,
/// stated there: a change of the config alone does nothing (`Unchanged`).
#[cfg(feature = "mock-connector")]
#[test]
fn reload_activates_the_config_file_together_with_the_policy() {
    let state = anchored_reload_state(mock_test_policy());
    let mut mock2 = mock_provider_descriptor(MockMode::Ok, 200);
    mock2.name = "mock2".to_string();
    mock2.host = "mock2.local".to_string();
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![mock_provider_descriptor(MockMode::Ok, 200), mock2],
        },
    );
    let mut policy = mock_test_policy();
    policy.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    policy.capabilities[0].scope =
        serde_json::json!({ "providers": ["test-mock", "mock2"], "models": ["mock-1"] });
    let new_hash = confirm_policy_on_disk(&state, &policy, "uid:confirm");

    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(state.active().checked.checked_policy().hash(), new_hash);
    let req = AiProxyRequest::parse(
        br#"{"action":"ai.request","provider":"mock2","model":"mock-1","body":{"model":"mock-1"}}"#,
    )
    .expect("request parse");
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(
        v["status"], "ok",
        "the reload activates the file of the config with the policy: {v}"
    );

    // Only the config changes: nothing happens, and the provider can still be reached until the
    // policy changes or the daemon starts again. Whoever wants to be rid of it at once takes it out
    // of the policy, which needs the passphrase; a reload alone needs none and so must not change
    // which providers there are to reach.
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![mock_provider_descriptor(MockMode::Ok, 200)],
        },
    );
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Unchanged
    ));
    let resp = route_request("u_admin", &req, &state, &state.active());
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).unwrap();
    assert_eq!(v["status"], "ok", "the snapshot stays: {v}");
    assert_eq!(activations_by(&state, "uid:reload"), 1);
}

/// A `config.toml` with an error of its TOML is refused with a message of ONE line. The answer (403
/// `ReloadRejected`) and EXACTLY one new record (`PROXY_REQUEST_DENY`, `gateway.reload`,
/// `POLICY_RELOAD_REJECTED`) have `cannot load config: config parse: <line>`, without the line of
/// the file and without a line break, not even as `0x0a`.
///
/// ⛔ FIXTURE TRAP: the file of the policy is changed and confirmed. With the hash of the policy in
/// force the reload would end as `unchanged` before it reads the config.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_books_a_toml_parse_error_on_one_line() {
    const MARKER: &str = "marker-old-form";
    let toml =
        format!("[[providers]]\nname = \"anthropic\"\nbase_url = \"https://{MARKER}.example\"\n");
    let want = format!(
        "cannot load config: config parse: {}",
        crate::test_support::toml_parse_error_line(&toml)
    );
    let state = anchored_reload_state(mock_test_policy());
    std::fs::write(
        state
            .audit_path
            .with_file_name(crate::cli_util::CONFIG_FILE),
        &toml,
    )
    .expect("fixture: config.toml");
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    let before = state.audit.lock().unwrap_or_else(|e| e.into_inner()).len();

    let uid = unsafe { libc::getuid() };
    let resp = handle_reload(
        uid,
        &format_peer_uid(uid),
        &some_caller(),
        &state,
        &state.active(),
    );
    assert_eq!(resp.http_status(), 403);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ReloadRejected", "{v}");
    assert_eq!(v["detail"], want.as_str(), "{v}");

    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(audit.len(), before + 1, "EXACTLY one record");
    let last = audit.records().last().expect("the record of the rejection");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
            last.action.as_str(),
            last.detail.as_str(),
        ),
        (
            "PROXY_REQUEST_DENY",
            "deny",
            "POLICY_RELOAD_REJECTED",
            "gateway.reload",
            some_caller().in_front_of(&want).as_str(),
        ),
        "the record names the program in front of the reason, the answer above does not"
    );
    assert!(
        !last.detail.contains('\n')
            && !last.detail.contains("0x0a")
            && !last.detail.contains(MARKER),
        "no source line, no line break: {:?}",
        last.detail
    );
}

/// The `detail` of a refused reload reaches the client FILTERED, as that of the routes of the
/// administration and as that of the record.
///
/// The cell uses the name of a TOML field with U+202E (a BiDi override). JSON escapes the control
/// characters up to 0x1f by itself, but a BiDi override goes through raw and turns around the
/// direction in which every display that does not filter it is read.
///
/// ⛔ FIXTURE TRAP 1: the file of the policy is changed and confirmed. With the hash of the policy
/// in force the reload would end as `unchanged` before it reads the config.
/// ⛔ FIXTURE TRAP 2: the file has the character as a TOML escape and not raw; it comes to be only
/// when the file is parsed, as the name of an unknown field.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejection_detail_reaches_the_client_sanitized() {
    let toml = "\"\\u202Eevil\" = true\nproviders = []\n";
    let state = anchored_reload_state(mock_test_policy());
    let config_path = state
        .audit_path
        .with_file_name(crate::cli_util::CONFIG_FILE);
    std::fs::write(&config_path, toml).expect("fixture: config.toml");
    let back = std::fs::read(&config_path).expect("fixture: read back");
    assert!(
        !back.contains(&0xe2) && back.windows(6).any(|w| w == b"\\u202E"),
        "fixture: the file has the text of the escape and no raw BiDi byte"
    );
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    let before = state.audit.lock().unwrap_or_else(|e| e.into_inner()).len();

    let uid = unsafe { libc::getuid() };
    let resp = handle_reload(
        uid,
        &format_peer_uid(uid),
        &some_caller(),
        &state,
        &state.active(),
    );
    assert_eq!(resp.http_status(), 403);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
    assert_eq!(v["reason_code"], "ReloadRejected", "{v}");
    let refusal = format!(
        "cannot load config: config parse: {}",
        crate::test_support::toml_parse_error_line(toml)
    );
    assert!(refusal.contains('\u{202e}'), "fixture: raw: {refusal:?}");
    let refusal = refusal.replace('\u{202e}', "0xe20x800xae");
    assert_eq!(v["detail"], refusal, "in hex at its place");

    let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(audit.len(), before + 1, "EXACTLY one record");
    let last = audit.records().last().expect("the record of the rejection");
    assert_eq!(
        last.detail,
        some_caller().in_front_of(&refusal),
        "the record has the same text behind the program"
    );
}

/// A config that the start would refuse is not activated by the reload either: one that is no TOML,
/// one that breaks a rule (the same name twice), and one with a mock provider without
/// `--allow-mock` (the gate in I3, BEFORE that for the secret store in I8). Each time the old
/// policy AND the old config stay in force, and there is no `POLICY_ACTIVATED`.
#[cfg(feature = "mock-connector")]
#[test]
fn reload_rejects_a_config_the_start_would_refuse() {
    let state = anchored_reload_state(mock_test_policy());
    std::fs::write(
        state
            .audit_path
            .with_file_name(crate::cli_util::CONFIG_FILE),
        "= not toml",
    )
    .expect("fixture: config.toml");
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    assert_reload_rejected_keeps_old(
        &state,
        &format!(
            "cannot load config: config parse: {}",
            crate::test_support::toml_parse_error_line("= not toml")
        ),
    );

    let state = anchored_reload_state(mock_test_policy());
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![
                mock_provider_descriptor(MockMode::Ok, 200),
                mock_provider_descriptor(MockMode::Ok, 200),
            ],
        },
    );
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    assert_reload_rejected_keeps_old(
        &state,
        "cannot load config: config validation: duplicate provider name: test-mock",
    );

    // A mock provider with a daemon that was started without `--allow-mock`; this gate comes BEFORE
    // the one for the secret store.
    let mut state = test_proxy_state();
    let base = test_policy();
    let base_hash = confirm_policy_on_disk(&state, &base, "system");
    let base_config = active_mut(&mut state).checked.config().clone();
    let base_checked = crate::test_support::checked_policy(&base);
    assert_eq!(
        base_checked.hash(),
        base_hash,
        "fixture: the policy in force is the anchored file"
    );
    *active_mut(&mut state) = ActivePolicy {
        checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
            base_config,
            base_checked,
        ),
        generation: 0,
    };
    seed_config_toml(
        &state,
        &GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![
                test_config_policy().config().providers[0].clone(),
                mock_provider_descriptor(MockMode::Ok, 200),
            ],
        },
    );
    let mut next = test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    confirm_policy_on_disk(&state, &next, "uid:confirm");
    assert_reload_rejected_keeps_old(
        &state,
        "config contains mock provider(s) - the daemon was started without --allow-mock",
    );
}

/// The snapshot of the policy is taken AFTER the request was read: a request has begun when it is
/// read and not when the client connects (`POLICY_SPEC` §3.3). A client that opens connections
/// BEFORE a stricter policy and sends its bytes only after it falls under the NEW one.
///
/// The cell swaps the policy between the connection and the writing of the request, which the
/// handler cannot have read before it exists; so with the right order the cell passes whatever the
/// timing is. Whether a wrong order shows depends on the timing: the wait before the swap gives a
/// handler that takes its snapshot BEFORE the reading the time to do so.
#[cfg(feature = "mock-connector")]
#[test]
fn snapshot_is_taken_after_the_request_is_read() {
    let state = Arc::new(mock_proxy_state_real_uid(MockMode::Ok, 200));
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(10));
    let st = Arc::clone(&state);
    let handler = std::thread::spawn(move || handle_connection(server, st, &room()));
    // The handler is reading now.
    std::thread::sleep(Duration::from_millis(200));

    // A stricter policy, swapped as by a reload: it has no capability any more.
    let cur = state.active();
    let mut restrictive = cur.checked.policy().clone();
    restrictive.capabilities.clear();
    for role in &mut restrictive.roles {
        role.capability_refs.clear();
    }
    state.swap_active(ActivePolicy {
        checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
            cur.checked.config().clone(),
            crate::test_support::checked_policy(&restrictive),
        ),
        generation: cur.generation + 1,
    });

    // Only NOW the request exists.
    let v = crate::test_support::http_exchange(
        &client,
        &crate::test_support::http_post(
            br#"{"action":"ai.request","provider":"test-mock","model":"mock-1","body":{"model":"mock-1"}}"#,
        ),
    )
    .expect("response read")
    .json();
    assert_eq!(
        v["status"], "denied",
        "the request must be decided under the policy that governs when it is READ: {v}"
    );
    handler.join().expect("handler joins");
}
