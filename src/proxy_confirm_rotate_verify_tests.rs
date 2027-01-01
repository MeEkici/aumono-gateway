//! Confirming the policy, rotating the chain and verifying it through the administration, as module
//! tests: `POST /admin/policy/confirm` with the gate of the session, its refusals and the stop of
//! the daemon, `POST /admin/audit/rotate` and `POST /admin/audit/verify`. Included via `#[path]` in
//! `proxy_tests.rs` (`mod confirm_rotate_verify`). ⛔ PATH TRAP: `super::` is `proxy::tests` here,
//! NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

/// The body of a confirmation: the hash that the client has shown.
fn confirm_body(shown_hash: &str) -> Vec<u8> {
    format!(r#"{{"policy_hash":"{shown_hash}"}}"#).into_bytes()
}

/// The three routes, each with its `action` and a valid body.
fn s2_routes() -> [(&'static str, &'static str, &'static [u8]); 3] {
    [
        (
            "/admin/policy/confirm",
            "policy.confirm",
            &br#"{"policy_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#[..],
        ),
        ("/admin/audit/rotate", "audit.rotate", &b""[..]),
        (
            "/admin/audit/verify",
            "audit.verify",
            &br#"{"with_archives":false}"#[..],
        ),
    ]
}

/// Writes a record as ONLY the CLI would, with a chain of its own into the same file, since the
/// last merge of the daemon. Returns its `record_hash`.
fn s2_cli_writes_a_record(state: &Arc<ProxyState>, key: &[u8; 32]) -> String {
    let mut cli = AuditStore::load_from_file(&state.audit_path, Some(key)).expect("cli: load");
    cli.append(&admin_test_event(
        EventKind::KillSwitchArmed,
        "written by the cli",
    ))
    .expect("cli: append");
    cli.save_to_file(&state.audit_path).expect("cli: save");
    cli.records()
        .last()
        .expect("cli record")
        .record_hash
        .clone()
}

/// The gate of the session at the three routes: a lease, a bearer and the right token are needed.
/// If one of them is missing, the answer is 403 `SessionRequired`, there is exactly one record
/// `SESSION_REQUIRED` with the `action` of the route, and nothing is anchored or rotated.
///
/// The counterparts with all three are the cells below in which the routes succeed.
#[test]
fn admin_s2_routes_require_a_session() {
    let good_token = [0x42u8; 32];
    let good_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes(good_token).to_hex().as_str()
    );
    let bad_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes([0x43u8; 32]).to_hex().as_str()
    );
    type Case<'a> = (&'a str, Option<[u8; 32]>, Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        ("no bearer, no lease", None, None),
        ("bearer without lease", None, Some(&good_bearer)),
        ("lease without bearer", Some(good_token), None),
        ("wrong token", Some(good_token), Some(&bad_bearer)),
    ];
    for (path, action, body) in s2_routes() {
        for (name, lease, bearer) in cases {
            let state = Arc::new(admin_proxy_state());
            let before = state.audit.lock().unwrap().len();
            if let Some(token) = lease {
                set_lease(&state, token);
            }
            let headers: Vec<(&str, &str)> = bearer
                .map(|b| vec![("Authorization", b)])
                .unwrap_or_default();
            let resp = s2_post(&state, path, &headers, body);
            assert_eq!(
                resp.status,
                403,
                "{path} / {name}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["status"], "denied", "{path} / {name}: {v}");
            assert_eq!(v["reason_code"], "SessionRequired", "{path} / {name}: {v}");
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{path} / {name}: exactly one deny record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path} / {name}");
            assert_eq!(last.reason_code, "SESSION_REQUIRED", "{path} / {name}");
            assert_eq!(last.action, action, "{path} / {name}");
            assert!(
                audit
                    .records()
                    .iter()
                    .all(|r| r.event_kind != "POLICY_ACTIVATED"
                        && r.event_kind != "AUDIT_ROTATION_PIVOT"),
                "{path} / {name}: nothing anchored, nothing rotated"
            );
            assert!(
                !s2_archive_dir(&state).exists(),
                "{path} / {name}: no archive directory"
            );
        }
    }
}

/// `POST /admin/policy/confirm` anchors the FILE: a record `POLICY_ACTIVATED` with the hash of the
/// file and the id of the operator. It does NOT put the policy in force; the reload after it does,
/// as the user interface calls the two.
///
/// A second confirmation of the same file does nothing (`already_anchored`) and books no
/// record.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_anchors_the_file_then_reload_activates() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let want_hash = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    assert_ne!(
        want_hash, old_hash,
        "fixture: the file must differ from the state in force"
    );
    let state = Arc::new(state);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let uid_subject = format!("uid:{}", own_uid());
    let before = state.audit.lock().unwrap().len();

    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&want_hash),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(
        v["body"],
        serde_json::json!({ "confirm": "anchored", "policy_hash": want_hash }),
        "{v}"
    );
    {
        let audit = state.audit.lock().unwrap();
        // The policy of the mock has no allowlist, so no event of `POLICY_SPEC` §4.9 goes with the
        // anchor.
        assert_eq!(audit.len(), before + 1, "anchor + events of §4.9");
        let anchor = audit.records().last().expect("anchor record");
        assert_eq!(anchor.event_kind, "POLICY_ACTIVATED");
        assert_eq!(anchor.policy_hash, want_hash);
        assert_eq!(anchor.subject_id, uid_subject);
        assert_eq!(anchor.action, "policy.activate");
    }
    // The anchor is on disk. ⚠ This is looked at AFTER the end of the connection, whose own save
    // would make up for a missing one in the handler. That it is saved BEFORE the answer is checked
    // by `admin_policy_confirm_persists_the_anchor_before_answering`, which calls the handler
    // directly, and by `admin_policy_confirm_stops_the_daemon_when_the_anchor_cannot_be_persisted`.
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(want_hash.as_str()),
        "the anchor is saved"
    );
    // Anchored does not mean in force (`POLICY_SPEC` §3.3).
    assert_eq!(state.active().checked.checked_policy().hash(), old_hash);
    assert_eq!(state.active().generation, 0);

    // Again: nothing to do, no record.
    let again = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&want_hash),
    );
    assert_eq!(
        again.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(
        again.json()["body"],
        serde_json::json!({ "confirm": "already_anchored" })
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before + 1,
        "no record with already_anchored"
    );

    // The reload activates the anchored file.
    assert!(matches!(
        reload_policy(&state, "uid:reload"),
        PolicyReloadOutcome::Activated
    ));
    assert_eq!(state.active().checked.checked_policy().hash(), want_hash);
    assert_eq!(state.active().generation, 1);
    assert_eq!(activations_by(&state, &uid_subject), 1);
}

/// Only the state that the client has shown is anchored. If it showed A (`file.hash` from
/// `GET /admin/policy`) and B is on disk when it confirms, the daemon anchors nothing: 403
/// `ConfirmRejected` with exactly one `POLICY_CONFIRM_REJECTED`. The anchor stays in memory and on
/// disk, and the daemon goes on.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_anchors_nothing_the_client_was_not_shown() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut shown_policy = mock_test_policy();
    shown_policy.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let shown_json = policy_json_for_disk(&shown_policy);
    std::fs::write(s2_policy_path(&state), &shown_json).expect("fixture: policy.json");
    let state = Arc::new(state);
    let shown_hash = admin_ok_body(&admin_get(&state, "/admin/policy"), "policy show")["file"]
        ["hash"]
        .as_str()
        .expect("fixture: the file hash")
        .to_owned();
    assert_eq!(
        shown_hash,
        crate::policy::policy_hash(&shown_json).expect("fixture: hash"),
        "fixture: the client is shown the hash of the file"
    );
    let mut swapped = mock_test_policy();
    swapped.metadata.created_at = "2026-01-03T00:00:00Z".to_string();
    std::fs::write(s2_policy_path(&state), policy_json_for_disk(&swapped))
        .expect("fixture: policy.json");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let subject = format!("uid:{}", own_uid());
    let before = state.audit.lock().unwrap().len();

    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&shown_hash),
    );

    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ConfirmRejected", "{v}");
    assert_eq!(
        v["detail"], "policy changed during confirmation - confirm again",
        "{v}"
    );
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    {
        let audit = state.audit.lock().unwrap();
        let booked: Vec<(&str, &str, &str, &str)> = audit.records()[before..]
            .iter()
            .map(|r| {
                (
                    r.event_kind.as_str(),
                    r.reason_code.as_str(),
                    r.action.as_str(),
                    r.detail.as_str(),
                )
            })
            .collect();
        assert_eq!(
            booked,
            [(
                "PROXY_REQUEST_DENY",
                "POLICY_CONFIRM_REJECTED",
                "policy.confirm",
                "policy changed during confirmation - confirm again"
            )],
            "exactly the refusal is booked"
        );
        assert_eq!(
            crate::audit::last_policy_anchor(&audit)
                .expect("anchor readable")
                .as_deref(),
            Some(old_hash.as_str()),
            "the anchor in memory stays"
        );
    }
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "nothing is anchored for the operator"
    );
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(old_hash.as_str()),
        "the anchor on disk stays"
    );
}

/// If the file is anchored already, a confirmation with its hash does nothing and books no record.
/// With another hash the client has shown another state: 403 `ConfirmRejected` with exactly one
/// `POLICY_CONFIRM_REJECTED`, and the anchor stays.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_on_an_anchored_file_takes_only_its_own_hash() {
    let state = Arc::new(anchored_reload_state(mock_test_policy()));
    let anchored = state.active().checked.checked_policy().hash().to_owned();
    let mut other = mock_test_policy();
    other.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let stale = crate::policy::policy_hash(&policy_json_for_disk(&other)).expect("fixture: hash");
    assert_ne!(
        stale, anchored,
        "fixture: the stale hash names another state"
    );
    let bearer = set_lease(&state, [0x42u8; 32]);
    let auth = [("Authorization", bearer.as_str())];
    let before = state.audit.lock().unwrap().len();

    let same = s2_post(
        &state,
        "/admin/policy/confirm",
        &auth,
        &confirm_body(&anchored),
    );
    assert_eq!(
        same.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&same.body)
    );
    assert_eq!(
        same.json()["body"],
        serde_json::json!({ "confirm": "already_anchored" })
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before,
        "no record for an anchored file"
    );

    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &auth,
        &confirm_body(&stale),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "ConfirmRejected", "{v}");
    assert_eq!(
        v["detail"], "policy changed during confirmation - confirm again",
        "{v}"
    );
    let audit = state.audit.lock().unwrap();
    let booked: Vec<(&str, &str, &str)> = audit.records()[before..]
        .iter()
        .map(|r| {
            (
                r.event_kind.as_str(),
                r.reason_code.as_str(),
                r.action.as_str(),
            )
        })
        .collect();
    assert_eq!(
        booked,
        [(
            "PROXY_REQUEST_DENY",
            "POLICY_CONFIRM_REJECTED",
            "policy.confirm"
        )],
        "exactly the refusal is booked"
    );
    assert_eq!(
        crate::audit::last_policy_anchor(&audit)
            .expect("anchor readable")
            .as_deref(),
        Some(anchored.as_str()),
        "the anchor stays"
    );
}

/// The body of a confirmation has the hash that was shown (`{"policy_hash": "<64 hex digits>"}`).
/// What is no JSON, a field that is missing, unknown or there twice, an array, and a value that is
/// not 64 hex digits give 400 `InvalidRequest` with exactly one `INVALID_JSON` for
/// `policy.confirm`, and nothing is anchored. Upper and lower case of the value mean the same.
///
/// The gate of the session comes before that: without a lease even a wrong body gives 403
/// `SessionRequired`.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_rejects_a_body_without_the_shown_hash() {
    let shape = "confirm body must be {\"policy_hash\": \"<64 hex>\"}";
    let state = anchored_reload_state(mock_test_policy());
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let want = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    let state = Arc::new(state);
    let subject = format!("uid:{}", own_uid());

    let before = state.audit.lock().unwrap().len();
    let no_lease = s2_post(&state, "/admin/policy/confirm", &[], b"not json");
    assert_eq!(
        no_lease.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&no_lease.body)
    );
    assert_eq!(no_lease.json()["reason_code"], "SessionRequired");
    {
        let audit = state.audit.lock().unwrap();
        let booked: Vec<&str> = audit.records()[before..]
            .iter()
            .map(|r| r.reason_code.as_str())
            .collect();
        assert_eq!(booked, ["SESSION_REQUIRED"], "the session gate comes first");
    }

    let bearer = set_lease(&state, [0x42u8; 32]);
    let auth = [("Authorization", bearer.as_str())];
    let bad: [(&str, Vec<u8>); 8] = [
        ("no json", b"not json".to_vec()),
        ("no field", b"{}".to_vec()),
        (
            "foreign field",
            format!(r#"{{"policy_hash":"{want}","x":1}}"#).into_bytes(),
        ),
        ("array form", format!(r#"["{want}"]"#).into_bytes()),
        (
            "duplicate field",
            format!(r#"{{"policy_hash":"{want}","policy_hash":"{want}"}}"#).into_bytes(),
        ),
        ("63 hex", confirm_body(&want[..63])),
        ("65 hex", confirm_body(&format!("{want}0"))),
        ("not hex", confirm_body(&"g".repeat(64))),
    ];
    for (what, body) in &bad {
        let before = state.audit.lock().unwrap().len();
        let resp = s2_post(&state, "/admin/policy/confirm", &auth, body);
        assert_eq!(
            resp.status,
            400,
            "{what}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{what}: {v}");
        assert_eq!(v["detail"], shape, "{what}: {v}");
        let audit = state.audit.lock().unwrap();
        let booked: Vec<(&str, &str, &str, &str)> = audit.records()[before..]
            .iter()
            .map(|r| {
                (
                    r.event_kind.as_str(),
                    r.reason_code.as_str(),
                    r.action.as_str(),
                    r.detail.as_str(),
                )
            })
            .collect();
        assert_eq!(
            booked,
            [(
                "PROXY_REQUEST_DENY",
                "INVALID_JSON",
                "policy.confirm",
                shape
            )],
            "{what}: exactly the refusal is booked"
        );
    }
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "nothing is anchored for a bad body"
    );

    let upper = s2_post(
        &state,
        "/admin/policy/confirm",
        &auth,
        &confirm_body(&want.to_ascii_uppercase()),
    );
    assert_eq!(
        upper.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&upper.body)
    );
    assert_eq!(upper.json()["body"]["confirm"], "anchored");
    assert_eq!(
        activations_by(&state, &subject),
        1,
        "the same hash in upper case names the shown state"
    );
}

/// I-3 (i): the handler saves the anchor ITSELF before it answers. The cell calls the handler
/// DIRECTLY, since the save at the end of the connection would make up for a missing one, and a
/// cell over the connection would not see it.
///
/// Otherwise the disk would still have the old anchor while the client already holds `anchored`
/// with the new hash.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_persists_the_anchor_before_answering() {
    let state = anchored_reload_state(mock_test_policy());
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let want_hash = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    assert_ne!(want_hash, old_hash, "fixture: the file differs");
    let state = Arc::new(state);
    let token = SessionToken::from_bytes([0x42u8; 32]);
    set_lease(&state, [0x42u8; 32]);

    let resp = handle_policy_confirm(
        &format!("uid:{}", own_uid()),
        "policy.confirm",
        showing(&token),
        &confirm_body(&want_hash),
        &state,
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["body"]["confirm"], "anchored", "{v}");

    // There is NO save of the connection in between: what is on disk now, the handler has
    // written.
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(want_hash.as_str()),
        "the anchor MUST be on the disk before the answer"
    );
}

/// If the merge before a confirmation writes the merged chain to disk but the save does not
/// complete, since the folder cannot be synced after the rename, the handler refuses with the same
/// sentence as after a merge that wrote nothing: 503 `AuditFailure`, and no anchor. The disk has
/// the merged chain with the record of the CLI, and the cause is in one line at the output of the
/// daemon.
///
/// ⛔ FIXTURE: the record of the CLI changes the size of the file; without that no merge would be
/// due.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_refuses_after_a_premerge_that_does_not_complete() {
    let (state, seen) = state_seeing_each_line(|| anchored_reload_state(mock_test_policy()));
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let next_hash = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    let cli_record = s2_cli_writes_a_record(&state, &DAEMON_AUDIT_KEY);
    let token = SessionToken::from_bytes([0x42u8; 32]);
    set_lease(&state, [0x42u8; 32]);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: the state dir")
        .to_path_buf();

    let resp = crate::test_support::with_unsyncable_dir(&dir, || {
        handle_policy_confirm(
            &format!("uid:{}", own_uid()),
            "policy.confirm",
            showing(&token),
            &confirm_body(&next_hash),
            &state,
        )
    });

    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit chain merge did not complete", "{v}");
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert!(
        disk.records().iter().any(|r| r.record_hash == cli_record),
        "the premerge wrote the merged chain"
    );
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(old_hash.as_str()),
        "no new anchor"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: audit chain written, not completed: \
             I/O error: fsync dir failed: {}",
            std::io::Error::from_raw_os_error(libc::EACCES)
        )]
    );
}

/// If a second operator confirms ANOTHER policy between the merge of the handler and its save, the
/// handler does not put its anchor behind that (`POLICY_SPEC` §3.4): 403 `ConfirmRejected` with
/// `POLICY_CONFIRM_REJECTED`, its own anchor is discarded, and the daemon goes on. After that the
/// file of the other confirmation counts as anchored.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_refuses_an_anchor_another_confirmation_overtakes() {
    let state = anchored_reload_state(mock_test_policy());
    let mut read = mock_test_policy();
    read.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let read_json = policy_json_for_disk(&read);
    std::fs::write(s2_policy_path(&state), &read_json).expect("fixture: policy.json");
    let read_hash = crate::policy::policy_hash(&read_json).expect("fixture: hash");
    let mut other = mock_test_policy();
    other.metadata.created_at = "2026-01-03T00:00:00Z".to_string();
    let state = Arc::new(state);
    let token = SessionToken::from_bytes([0x42u8; 32]);
    set_lease(&state, [0x42u8; 32]);
    let subject = format!("uid:{}", own_uid());

    let mut other_hash = None;
    let resp = handle_policy_confirm_with(
        &subject,
        "policy.confirm",
        showing(&token),
        &confirm_body(&read_hash),
        &state,
        |path| {
            crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_POLICY_JSON_BYTES)
        },
        |json, audit, subject| crate::cli_util::anchor_policy(json, audit, subject),
        |audit, path| {
            other_hash = Some(confirm_policy_by_another_operator(&state, &other));
            audit.merge_and_save(path)
        },
    );

    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ConfirmRejected", "{v}");
    assert_eq!(
        v["detail"], "policy changed during confirmation - confirm again",
        "{v}"
    );
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    let other_hash = other_hash.expect("the other operator ran");
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(other_hash.as_str()),
        "the other confirmation stays the youngest anchor"
    );
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "the own anchor is discarded"
    );
    {
        let audit = state.audit.lock().unwrap();
        let denies: Vec<(&str, &str, &str)> = audit
            .records()
            .iter()
            .filter(|r| r.event_kind == "PROXY_REQUEST_DENY")
            .map(|r| (r.action.as_str(), r.reason_code.as_str(), r.detail.as_str()))
            .collect();
        assert_eq!(
            denies,
            [(
                "policy.confirm",
                "POLICY_CONFIRM_REJECTED",
                "policy changed during confirmation - confirm again"
            )],
            "the refusal is booked once"
        );
    }

    let again = handle_policy_confirm(
        &subject,
        "policy.confirm",
        showing(&token),
        &confirm_body(&other_hash),
        &state,
    );
    let v: serde_json::Value = serde_json::from_slice(&again.to_bytes()).expect("response json");
    assert_eq!(v["body"]["confirm"], "already_anchored", "{v}");
}

/// If the records of a confirmation rotate the chain at the cap, and the merge of that rotation
/// finds an anchor of someone else for another policy, the handler refuses as at the save: 403
/// `ConfirmRejected` with `POLICY_CONFIRM_REJECTED`. Its own anchor is discarded, neither in the
/// file nor in an archive, and the daemon goes on.
///
/// ⛔ FIXTURE TRAP: an entry without a pin and a rotation context, and memory and disk agree BEFORE
/// the counter is set, as in `reload_refuses_an_activation_its_cap_rotation_finds_overtaken`.
///
/// The record of the refusal is not exempt from the cap and then rotates the chain itself. So there
/// is an archive, but without the own anchor.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_refuses_an_anchor_its_cap_rotation_finds_overtaken() {
    let state = anchored_reload_state(mock_test_policy());
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: save");
        audit.set_rotation_ctx(
            state.audit_path.clone(),
            state.audit_path.with_file_name("audit-archive"),
        );
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    let unpinned_json = policy_json_for_disk(&mock_test_policy_with_an_unpinned_entry());
    std::fs::write(s2_policy_path(&state), &unpinned_json).expect("fixture: policy.json");
    let unpinned_hash = crate::policy::policy_hash(&unpinned_json).expect("fixture: hash");
    let mut other = mock_test_policy();
    other.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let state = Arc::new(state);
    let token = SessionToken::from_bytes([0x42u8; 32]);
    set_lease(&state, [0x42u8; 32]);
    let subject = format!("uid:{}", own_uid());

    let mut other_hash = None;
    let resp = handle_policy_confirm_with(
        &subject,
        "policy.confirm",
        showing(&token),
        &confirm_body(&unpinned_hash),
        &state,
        |path| {
            crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_POLICY_JSON_BYTES)
        },
        |json, audit, subject| {
            other_hash = Some(confirm_policy_by_another_operator(&state, &other));
            crate::cli_util::anchor_policy(json, audit, subject)
        },
        |audit, path| audit.merge_and_save(path),
    );

    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["status"], "denied", "{v}");
    assert_eq!(v["reason_code"], "ConfirmRejected", "{v}");
    assert_eq!(
        v["detail"], "policy changed during confirmation - confirm again",
        "{v}"
    );
    assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "the own anchor is discarded in memory"
    );
    assert_eq!(
        activations_on_disk(&state, &subject),
        0,
        "the own anchor reaches neither the live file nor an archive"
    );
    let other_hash = other_hash.expect("the other operator ran");
    let disk = KeyedChain::load_without_tail_anchor(&state.audit_path, &DAEMON_AUDIT_KEY)
        .expect("disk chain");
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("anchor readable")
            .as_deref(),
        Some(other_hash.as_str()),
        "the other confirmation stays the youngest anchor"
    );
}

/// What holds for a confirmation that is refused, with the hash that was shown in its body: 403
/// `ConfirmRejected` with the message `refusal`, exactly one record `POLICY_CONFIRM_REJECTED` for
/// `policy.confirm`, and no `POLICY_ACTIVATED`.
fn assert_confirm_rejected(
    state: &Arc<ProxyState>,
    bearer: &str,
    shown_hash: &str,
    what: &str,
    refusal: &str,
) {
    let before = state.audit.lock().unwrap().len();
    let resp = s2_post(
        state,
        "/admin/policy/confirm",
        &[("Authorization", bearer)],
        &confirm_body(shown_hash),
    );
    assert_eq!(
        resp.status,
        403,
        "{what}: body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "denied", "{what}: {v}");
    assert_eq!(v["reason_code"], "ConfirmRejected", "{what}: {v}");
    assert_eq!(v["detail"], refusal, "{what}");
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "{what}: exactly one deny record");
    let last = audit.records().last().expect("deny record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            last.action.as_str()
        ),
        (
            "PROXY_REQUEST_DENY",
            "POLICY_CONFIRM_REJECTED",
            "policy.confirm"
        ),
        "{what}"
    );
    assert!(
        audit
            .records()
            .iter()
            .all(|r| r.event_kind != "POLICY_ACTIVATED"),
        "{what}: nothing anchored"
    );
}

/// What a confirmation cannot anchor is refused with 403 and a record, and there is no anchor:
/// - there is no file;
/// - the file is no JSON, so it has no hash;
/// - it is JSON but no policy; with an ESC in the name of a field the detail has `0x1b` and never
///   the raw byte;
/// - the youngest anchor cannot be derived, since the chain has a broken pivot, while the file is
///   valid.
///
/// The body has the hash of the file where it has one, so that each case gets to its own check and
/// does not end at the comparison before it.
#[test]
fn admin_policy_confirm_rejects_what_it_cannot_anchor() {
    let token = [0x42u8; 32];
    let any_hash = "0".repeat(64);

    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, token);
    assert_confirm_rejected(
        &state,
        &bearer,
        &any_hash,
        "missing",
        "cannot read policy: file not found",
    );

    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, token);
    std::fs::write(s2_policy_path(&state), "= not json").expect("test: policy.json");
    let cause = crate::policy::policy_hash("= not json").expect_err("fixture: no JSON");
    assert_confirm_rejected(
        &state,
        &bearer,
        &any_hash,
        "no json",
        &format!("policy invalid (not canonicalizable): {cause}"),
    );

    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, token);
    let esc = s1_esc_candidate();
    std::fs::write(s2_policy_path(&state), &esc).expect("test: policy.json");
    let esc_hash = crate::policy::policy_hash(&esc).expect("fixture: the candidate is json");
    let refusal = format!("policy invalid: {}", s1_esc_refusal());
    assert_confirm_rejected(&state, &bearer, &esc_hash, "esc", &refusal);

    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, token);
    let policy = s1_policy_json();
    std::fs::write(s2_policy_path(&state), &policy).expect("test: policy.json");
    state
        .audit
        .lock()
        .unwrap()
        .append(&admin_test_event(EventKind::AuditRotationPivot, "garbage"))
        .expect("test: append");
    let policy_hash = crate::policy::policy_hash(&policy).expect("fixture: hash");
    assert_confirm_rejected(
        &state,
        &bearer,
        &policy_hash,
        "pivot",
        &anchor_unreadable("garbage"),
    );
}

/// A confirmation reads the file of the policy under the mutex of the chain, under which the routes
/// of the providers and of the door write and anchor it.
///
/// Fixture trap: the reading that is handed in asks for the mutex in the same thread; `try_lock`
/// fails there only if the handler holds it.
#[test]
fn admin_policy_confirm_reads_the_policy_file_under_the_store_mutex() {
    let state = Arc::new(admin_proxy_state());
    let policy = s1_policy_json();
    std::fs::write(s2_policy_path(&state), &policy).expect("test: policy.json");
    let policy_hash = crate::policy::policy_hash(&policy).expect("fixture: hash");
    let token = SessionToken::from_bytes([0x42u8; 32]);
    set_lease(&state, [0x42u8; 32]);
    let mut under_the_mutex = None;

    let resp = handle_policy_confirm_with(
        &format!("uid:{}", own_uid()),
        "policy.confirm",
        showing(&token),
        &confirm_body(&policy_hash),
        &state,
        |path| {
            under_the_mutex = Some(state.audit.try_lock().is_err());
            crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_POLICY_JSON_BYTES)
        },
        |json, audit, subject| crate::cli_util::anchor_policy(json, audit, subject),
        |audit, path| audit.merge_and_save(path),
    );
    assert_eq!(
        under_the_mutex,
        Some(true),
        "the policy file must be read under the store mutex"
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["body"]["confirm"], "anchored", "{v}");
}

/// If the anchor is in memory and the disk does not take it, here since the file of the audit is
/// read-only, the answer is 503 `AuditFailure` with the sentence of the save, and the daemon stops
/// with a record `AUDIT_PERSIST_FAILED` (stage 4 of I-3). The policy in force stays.
///
/// The anchor stays in memory and is saved with the stop, as in
/// `reload_stops_the_daemon_when_the_activation_cannot_be_persisted`.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_stops_the_daemon_when_the_anchor_cannot_be_persisted() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid() has no preconditions and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "fixture: a permission-based persist failure needs a non-root test user"
    );
    let state = anchored_reload_state(mock_test_policy());
    {
        // Memory and disk agree, so the merge has nothing to write.
        let mut audit = state.audit.lock().unwrap();
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: save");
    }
    let old_hash = state.active().checked.checked_policy().hash().to_owned();
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let next_hash = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    let state = Arc::new(state);
    let bearer = set_lease(&state, [0x42u8; 32]);
    assert!(!state.shutdown.is_triggered(), "fixture: flag starts false");
    std::fs::set_permissions(&state.audit_path, std::fs::Permissions::from_mode(0o400))
        .expect("fixture: read-only audit file");
    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&next_hash),
    );
    std::fs::set_permissions(&state.audit_path, std::fs::Permissions::from_mode(0o600))
        .expect("fixture: restore audit file");
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit persist failed", "{v}");
    assert!(
        state.shutdown.is_triggered(),
        "a failed persist is stage 4: the daemon must stop"
    );
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        old_hash,
        "no swap"
    );
    assert_eq!(state.active().generation, 0);
    assert_eq!(
        activations_by(&state, &format!("uid:{}", own_uid())),
        1,
        "the half state stays in the store and leaves with the stop"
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
    let cause = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_eq!(
        stops.first(),
        Some(&(
            "AUDIT_PERSIST_FAILED".to_string(),
            format!(
                "POLICY_ACTIVATED save: audit chain not written: I/O error: open for append \
                 failed: {cause}"
            )
        ))
    );
}

/// If the chain does not take `POLICY_ACTIVATED` any more, although it is exempt, the answer is 503
/// `AuditFailure` with "audit append failed", and the daemon stops (stage 4 of I-3). There is no
/// anchor of the operator.
///
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the counter is set. Otherwise the merge would save
/// and measure it anew, and the append would succeed.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_stops_the_daemon_when_the_anchor_cannot_be_appended() {
    let state = anchored_reload_state(mock_test_policy());
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: save");
        audit.set_total_bytes_for_test(u64::MAX);
    }
    let mut next = mock_test_policy();
    next.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let next_json = policy_json_for_disk(&next);
    std::fs::write(s2_policy_path(&state), &next_json).expect("fixture: policy.json");
    let next_hash = crate::policy::policy_hash(&next_json).expect("fixture: hash");
    let state = Arc::new(state);
    let bearer = set_lease(&state, [0x42u8; 32]);

    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&next_hash),
    );

    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit append failed", "{v}");
    assert!(
        state.shutdown.is_triggered(),
        "a failed anchor append is stage 4: the daemon must stop"
    );
    assert_eq!(
        activations_by(&state, &format!("uid:{}", own_uid())),
        0,
        "no anchor of the operator"
    );
}

/// If the anchor is appended and only an event that goes with it fails, here at the cap in the
/// regime `Stop`, the confirmation discards its records from the mark on, and the daemon stops
/// (stage 4 of I-3): 503 `AuditFailure` with "audit append failed". The connection saves the chain
/// after that, and even then the anchor does not reach the disk.
///
/// ⛔ FIXTURE TRAP: memory and disk agree BEFORE the counter is set, or the merge would save and
/// measure it anew. `GATEWAY_AUDIT_FAILURE` on disk shows that the chain was saved after the
/// records were discarded.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_confirm_discards_an_incomplete_anchor_and_stops_the_daemon() {
    let state = anchored_reload_state(mock_test_policy());
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: save");
        audit.set_cap_regime(crate::audit::AuditCapRegime::Stop);
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }
    let unpinned_json = policy_json_for_disk(&mock_test_policy_with_an_unpinned_entry());
    std::fs::write(s2_policy_path(&state), &unpinned_json).expect("fixture: policy.json");
    let unpinned_hash = crate::policy::policy_hash(&unpinned_json).expect("fixture: hash");
    let state = Arc::new(state);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let subject = format!("uid:{}", own_uid());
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
        "fixture: no audit failure on disk before the confirmation"
    );

    let resp = s2_post(
        &state,
        "/admin/policy/confirm",
        &[("Authorization", &bearer)],
        &confirm_body(&unpinned_hash),
    );

    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit append failed", "{v}");
    let disk = disk_chain();
    assert!(failures(&disk) > 0, "the chain is saved after the discard");
    assert!(
        !disk
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_ACTIVATED" && r.subject_id == subject),
        "the incomplete anchor never reaches the disk"
    );
    assert!(
        state.shutdown.is_triggered(),
        "a failed companion append is stage 4: the daemon must stop"
    );
    assert_eq!(
        activations_by(&state, &subject),
        0,
        "the incomplete anchor is discarded"
    );
}

/// `POST /admin/audit/rotate` archives the chain WITH the record that only the CLI has written
/// since the last merge. The pivot names what caused it (`AUDIT_ROTATION_MANUAL`) and the operator
/// (`uid:<N>`) and follows the last archived record. After it the memory has only the pivot, the
/// route books no record, and the whole chain verifies.
///
/// The flock is free after that, so a second rotation succeeds.
#[test]
fn admin_audit_rotate_archives_the_chain_and_names_the_operator() {
    let state = Arc::new(admin_proxy_state());
    let key = s2_seed_signed_chain(&state);
    let cli_hash = s2_cli_writes_a_record(&state, &key);
    assert_eq!(
        state.audit.lock().unwrap().len(),
        3,
        "the memory does not know the record of the CLI"
    );
    let archive_dir = s2_archive_dir(&state);
    let bearer = set_lease(&state, [0x42u8; 32]);

    let resp = admin_post(&state, "/admin/audit/rotate", &[("Authorization", &bearer)]);
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "ok", "{v}");
    let body = &v["body"];
    assert_eq!(body["records_archived"], 4, "{v}");
    assert_eq!(body["pivot_seq"], 4, "{v}");
    let archives = s2_archives(&archive_dir);
    assert_eq!(archives.len(), 1, "{archives:?}");
    let archive_name = archives[0]
        .file_name()
        .and_then(|n| n.to_str())
        .expect("archive name");
    assert_eq!(body["archive"], archives[0].display().to_string(), "{v}");
    let archived =
        AuditStore::load_from_file(&archives[0], Some(&key)).expect("archive loads with key");
    assert_eq!(
        archived.len(),
        4,
        "the record of the CLI is archived, not overwritten"
    );
    assert_eq!(
        archived.records().last().expect("archived").record_hash,
        cli_hash
    );
    let live = AuditStore::load_from_file(&state.audit_path, Some(&key)).expect("live loads");
    assert_eq!(live.len(), 1, "Live == [Pivot]");
    let pivot = &live.records()[0];
    assert_eq!(pivot.event_kind, "AUDIT_ROTATION_PIVOT");
    assert_eq!(pivot.reason_code, "AUDIT_ROTATION_MANUAL");
    assert_eq!(pivot.subject_id, format!("uid:{}", own_uid()));
    assert_eq!(pivot.action, "audit-rotation");
    assert_eq!(pivot.policy_hash, "none");
    assert_eq!(pivot.seq, 4);
    assert_eq!(
        pivot.prev_hash, cli_hash,
        "the pivot hangs on the record of the CLI"
    );
    assert_eq!(
        pivot.detail,
        format!(
            "archive={archive_name};records=4;prev={cli_hash};ks_seq=0;ss_counter=none;run_active=false;started_seq=none;policy_hash=none;ks_active=none;ks_reset=none"
        )
    );
    {
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), 1, "RAM == [pivot], no record by the route");
        assert_eq!(audit.records()[0].record_hash, pivot.record_hash);
    }
    let report = crate::audit::verify_chain_with_archives(
        &state.audit_path,
        &archive_dir,
        &key,
        &crate::report::Sink::Direct,
    )
    .expect("the whole chain archive + live");
    assert_eq!(
        (
            report.archives_verified,
            report.era_segments,
            report.total_records,
            report.live_last_seq
        ),
        (1, 1, 5, Some(4))
    );

    // A second rotation at once: the flock is free again.
    let again = admin_post(&state, "/admin/audit/rotate", &[("Authorization", &bearer)]);
    assert_eq!(
        again.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&again.body)
    );
    let b = again.json()["body"].clone();
    assert_eq!(b["pivot_seq"], 5, "{b}");
    assert_eq!(b["records_archived"], 1, "{b}");
    assert_eq!(s2_archives(&archive_dir).len(), 2);
}

/// If the rotation fails BEFORE the chain is moved to the archive, here since there is a file in
/// place of the folder, the answer is 503 `AuditFailure` without a record. Memory and disk stay as
/// they are, and the daemon does not stop.
#[test]
fn admin_audit_rotate_reports_a_failed_rotation_without_stopping() {
    let state = Arc::new(admin_proxy_state());
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .append(&admin_test_event(EventKind::KillSwitchArmed, "one"))
            .expect("test: append");
        audit.save_to_file(&state.audit_path).expect("test: save");
    }
    std::fs::write(s2_archive_dir(&state), b"not a directory").expect("test: archive path as file");
    let bearer = set_lease(&state, [0x42u8; 32]);
    let resp = admin_post(&state, "/admin/audit/rotate", &[("Authorization", &bearer)]);
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert!(
        !state.shutdown.is_triggered(),
        "no stage 4 before the rename"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        1,
        "the store is unchanged, no record"
    );
    let live = AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY))
        .expect("live intact");
    assert_eq!(live.len(), 1);
    assert_eq!(live.records()[0].event_kind, "KILL_SWITCH_ARMED");
}

/// If the lock for the rotation cannot be opened, the answer is 503 `AuditFailure`. The line names
/// the error and does not speak of a holder that does not exist, and the daemon does not stop.
///
/// ⛔ FIXTURE TRAP: the path of the lock is a directory. The chain is on disk before, so the save at
/// the end of the connection has nothing to merge.
#[test]
fn admin_audit_rotate_names_a_lock_it_cannot_open() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    {
        let mut audit = state.audit.lock().unwrap();
        audit
            .append(&admin_test_event(EventKind::KillSwitchArmed, "one"))
            .expect("test: append");
        audit.save_to_file(&state.audit_path).expect("test: save");
    }
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("test: lock path as directory");
    let bearer = set_lease(&state, [0x42u8; 32]);

    let resp = admin_post(&state, "/admin/audit/rotate", &[("Authorization", &bearer)]);

    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert!(
        !state.shutdown.is_triggered(),
        "a lock the rotation cannot open stops nothing"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit rotate"),
        [format!(
            "error: audit rotate: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// `POST /admin/audit/verify` checks the file on disk after a merge, so the record of the CLI
/// counts too, and with `with_archives` the whole chain across the archives. A deleted archive is a
/// finding (200 `invalid`), while the live file alone stays valid.
///
/// An unknown field or a missing one in the body gives 400 and a record `INVALID_JSON` with the
/// `action`. A success books no record.
#[test]
fn admin_audit_verify_scans_the_file_live_and_across_archives() {
    let state = Arc::new(admin_proxy_state());
    let key = s2_seed_signed_chain(&state);
    let _cli_hash = s2_cli_writes_a_record(&state, &key);
    let archive_dir = s2_archive_dir(&state);
    let bearer = set_lease(&state, [0x42u8; 32]);
    let auth: [(&str, &str); 1] = [("Authorization", &bearer)];

    let live = s2_post(
        &state,
        "/admin/audit/verify",
        &auth,
        br#"{"with_archives":false}"#,
    );
    assert_eq!(
        live.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&live.body)
    );
    let v = live.json();
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(
        v["body"],
        serde_json::json!({ "verdict": "valid", "records": 4, "last_seq": 3 }),
        "{v}"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        4,
        "the merge before it, no record by the route"
    );

    assert_eq!(admin_post(&state, "/admin/audit/rotate", &auth).status, 200);
    let full = s2_post(
        &state,
        "/admin/audit/verify",
        &auth,
        br#"{"with_archives":true}"#,
    );
    assert_eq!(full.status, 200);
    assert_eq!(
        full.json()["body"],
        serde_json::json!({
            "verdict": "valid",
            "archives_verified": 1,
            "empty_archives": 0,
            "era_segments": 1,
            "total_records": 5,
            "live_last_seq": 4
        })
    );

    // Without the archive the whole chain cannot be shown to be valid; the live file alone can.
    let archives = s2_archives(&archive_dir);
    assert_eq!(archives.len(), 1);
    std::fs::remove_file(&archives[0]).expect("test: remove archive");
    let broken = s2_post(
        &state,
        "/admin/audit/verify",
        &auth,
        br#"{"with_archives":true}"#,
    );
    assert_eq!(broken.status, 200);
    let b = broken.json()["body"].clone();
    assert_eq!(b["verdict"], "invalid", "{b}");
    assert_eq!(
        b["detail"],
        format!(
            "cross-archive chain verification failed: live audit file starts with a rotation \
             pivot (first seq=4) but no matching archive was found in {} - archives missing \
             (deleted or moved); full chain to genesis not provable",
            archive_dir.display()
        )
    );
    let live_only = s2_post(
        &state,
        "/admin/audit/verify",
        &auth,
        br#"{"with_archives":false}"#,
    );
    assert_eq!(
        live_only.json()["body"],
        serde_json::json!({ "verdict": "valid", "records": 1, "last_seq": 4 })
    );

    // Refused with a record: the field misspelled, AND the right field with an UNKNOWN one next to
    // it. ⛔ Only the second case needs `deny_unknown_fields`: in the first the required field is
    // missing, which is an error without that too.
    for (body, what) in [
        (
            &br#"{"with_archive":true}"#[..],
            "a required field misspelled",
        ),
        (
            &br#"{"with_archives":false,"x":1}"#[..],
            "a foreign field beside it",
        ),
    ] {
        let before = state.audit.lock().unwrap().len();
        let bad = s2_post(&state, "/admin/audit/verify", &auth, body);
        assert_eq!(
            bad.status,
            400,
            "{what}: body: {}",
            String::from_utf8_lossy(&bad.body)
        );
        assert_eq!(bad.json()["reason_code"], "InvalidRequest", "{what}");
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{what}");
        let last = audit.records().last().expect("deny record");
        assert_eq!(
            (
                last.event_kind.as_str(),
                last.reason_code.as_str(),
                last.action.as_str()
            ),
            ("PROXY_REQUEST_DENY", "INVALID_JSON", "audit.verify"),
            "{what}"
        );
    }
}

/// If the merge before the check does not complete, the route refuses: 503 `AuditFailure` with the
/// sentence of the merge and no verdict. The cause is in one line at the output of the daemon.
///
/// ⛔ FIXTURE: the file on disk is no chain, so loading it fails.
#[test]
fn admin_audit_verify_refuses_when_the_premerge_does_not_complete() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a foreign chain");
    let bearer = set_lease(&state, [0x42u8; 32]);

    let resp = s2_post(
        &state,
        "/admin/audit/verify",
        &[("Authorization", &bearer)],
        br#"{"with_archives":false}"#,
    );

    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit chain merge did not complete", "{v}");
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
}

/// If the lock for the check fails, the route refuses: 503 `AuditFailure` with its fixed sentence
/// and no verdict. The cause is in one line at the output of the daemon.
///
/// ⛔ FIXTURE: there is a directory at `audit.json.lock`, so opening the lock fails with EISDIR.
#[test]
fn admin_audit_verify_names_a_failed_lock_at_the_daemon_output() {
    let (state, seen) = state_seeing_each_line(admin_proxy_state);
    std::fs::create_dir(state.audit_path.with_extension("json.lock"))
        .expect("fixture: lock path as directory");
    let bearer = set_lease(&state, [0x42u8; 32]);

    let resp = s2_post(
        &state,
        "/admin/audit/verify",
        &[("Authorization", &bearer)],
        br#"{"with_archives":false}"#,
    );

    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit lock failed", "{v}");
    assert_eq!(
        stderr_lines_with(&seen, "error: audit lock failed"),
        [format!(
            "error: audit lock failed: I/O error: cannot open audit.json.lock: {}",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )]
    );
}

/// The check reads the DISK, so it finds a change that keeps the size of the file, which a save
/// never looks for. At a later record it is called tampering, at the first one a chain that was
/// altered from there on or is a foreign one, and never a wrong passphrase.
///
/// A change of the size makes a merge due, which puts the file aside (`.corrupted.json` and
/// `AUDIT_MERGE_SKIPPED`); the verdict is then about the new file.
#[test]
fn admin_audit_verify_detects_a_same_size_tamper_on_disk() {
    let bearer_token = [0x42u8; 32];
    let body = &br#"{"with_archives":false}"#[..];

    for (line, want) in [
        (
            1usize,
            "HMAC mismatch at seq 1 - all earlier records verified with this key: TAMPERING",
        ),
        (
            0usize,
            "HMAC mismatch at seq 0 - first record checked, chain hashes are intact: the chain \
             was altered from this record on, or it is not the chain of this home",
        ),
    ] {
        let state = Arc::new(admin_proxy_state());
        let _key = s2_seed_signed_chain(&state);
        crate::cli::test_helpers::flip_record_hmac_hex_digit(&state.audit_path, line);
        let bearer = set_lease(&state, bearer_token);
        let resp = s2_post(
            &state,
            "/admin/audit/verify",
            &[("Authorization", &bearer)],
            body,
        );
        assert_eq!(
            resp.status,
            200,
            "record {line}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let b = resp.json()["body"].clone();
        assert_eq!(b["verdict"], "invalid", "record {line}: {b}");
        assert_eq!(
            b["detail"],
            format!("audit file corrupted (chain verification failed): {want}"),
            "record {line}"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            3,
            "record {line}: no record"
        );
    }

    // A change of the size: the merge puts the file aside.
    let state = Arc::new(admin_proxy_state());
    let _key = s2_seed_signed_chain(&state);
    let text = std::fs::read_to_string(&state.audit_path).expect("test: read");
    let marker = "\"detail\":\"two\"";
    assert!(text.contains(marker), "fixture: record 1 has the detail");
    std::fs::write(
        &state.audit_path,
        text.replace(marker, "\"detail\":\"two-but-longer\""),
    )
    .expect("test: write");
    let bearer = set_lease(&state, bearer_token);
    let resp = s2_post(
        &state,
        "/admin/audit/verify",
        &[("Authorization", &bearer)],
        body,
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        resp.json()["body"],
        serde_json::json!({ "verdict": "valid", "records": 4, "last_seq": 3 })
    );
    assert!(
        state.audit_path.with_extension("corrupted.json").is_file(),
        "the manipulated file is put aside"
    );
    let audit = state.audit.lock().unwrap();
    let skipped = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "AUDIT_MERGE_SKIPPED")
        .expect("the note of the merge");
    assert_eq!(skipped.reason_code, "CORRUPTION_ARCHIVED");
    assert_eq!(audit.len(), 4);
}
