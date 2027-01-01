//! `POST /admin/providers/remove` as module tests: with a session a provider goes out of the config
//! and the policy with its secret, and the anchor is on disk. What the files do not allow the route
//! refuses, and then config and policy stay as they are. Included via `#[path]` in
//! `proxy_admin_ops_tests.rs` (`mod provider_remove`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- `gateway remove` as a route of the daemon --
//
// The requests are literal HTTP, and httparse reads the answers. The cells look at the DISK, at the
// files and at the chain, and not only at the memory: without the file a success in memory would be
// none.

/// The gate of the session: a lease, a bearer and the right token are needed. If one of them is
/// missing, the answer is 403 `SessionRequired` with exactly one record `SESSION_REQUIRED` and the
/// `action` `provider.remove`. The gate comes BEFORE any file: `config.toml` and `policy.json` stay
/// as they were.
#[test]
fn admin_provider_remove_requires_a_session() {
    let good_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes(S3_TOKEN).to_hex().as_str()
    );
    let bad_bearer = format!(
        "Bearer {}",
        SessionToken::from_bytes([0x43u8; 32]).to_hex().as_str()
    );
    type Case<'a> = (&'a str, Option<[u8; 32]>, Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        ("no bearer, no lease", None, None),
        ("bearer without lease", None, Some(&good_bearer)),
        ("lease without bearer", Some(S3_TOKEN), None),
        ("wrong token", Some(S3_TOKEN), Some(&bad_bearer)),
    ];
    for (name, lease, bearer) in cases {
        let state = s4_state(&s1_add_form_policy());
        let before = state.audit.lock().unwrap().len();
        let files_before = s4_files(&state);
        if let Some(token) = lease {
            set_lease(&state, token);
        }
        let headers: Vec<(&str, &str)> = bearer
            .map(|b| vec![("Authorization", b)])
            .unwrap_or_default();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/remove",
            &headers,
            br#"{"name":"anthropic"}"#,
        );
        assert_eq!(
            resp.status,
            403,
            "{name}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{name}: {v}");
        assert_eq!(v["reason_code"], "SessionRequired", "{name}: {v}");
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{name}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{name}");
        assert_eq!(last.reason_code, "SESSION_REQUIRED", "{name}");
        assert_eq!(last.action, "provider.remove", "{name}");
        drop(audit);
        assert_eq!(
            s4_files(&state),
            files_before,
            "{name}: the gate holds BEFORE any file"
        );
    }
}

/// `POST /admin/providers/remove` removes the provider from BOTH files, deletes its secret and
/// saves the anchor.
///
/// ⛔ The cell looks at FOUR PLACES: the files on disk, the chain on disk, the exact number of new
/// records, and the policy IN FORCE, which stays as it is: anchored does not mean in force
/// (`reload_required: true`, `POLICY_SPEC` §3.3).
///
/// ⛔ The name of the secret is the LITERAL `anthropic-api-key`: that way it also checks how
/// `secret_store::provider_secret_name`, which is private on purpose, makes it.
#[test]
fn admin_provider_remove_removes_the_provider_and_persists_the_record() {
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-fixture");
    let active_before = state.active().checked.checked_policy().hash().to_owned();
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    let body = admin_ok_body(&resp, "remove");
    assert_eq!(body["provider"], "removed", "{body}");
    assert_eq!(body["reload_required"], true, "{body}");

    // Both files, each read by ITS loader.
    let (_, policy_json) = s4_files(&state);
    let config = s4_config(&state);
    assert!(
        crate::config::find_provider(&config, "anthropic").is_none(),
        "the provider is gone from the config"
    );
    assert!(
        config.providers.is_empty(),
        "it was the only one: the list is empty"
    );
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    // ⛔ EXACTLY the two of the provider are gone and the other entry STAYS; a check for an empty
    // list would also pass if too much were removed.
    assert_eq!(
        policy
            .capabilities
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        vec!["cap_ai"],
        "exactly the two capabilities of the provider go; `cap_ai` stays although its name is a \
         prefix of `cap_ai_anthropic`"
    );
    assert!(
        policy.network.allowlist.is_empty(),
        "the entry of the allowlist is gone"
    );
    assert_eq!(
        policy.roles[0].capability_refs,
        vec!["cap_ai".to_string()],
        "the refs of the provider go, the foreign one stays"
    );
    assert!(
        policy.network.offline_mode,
        "the last target is gone ⟹ the policy goes offline"
    );
    assert_eq!(
        body["policy_hash"],
        crate::policy::policy_hash(&policy_json).expect("hash of the written file"),
        "the answer names the hash OF THE FILE"
    );

    // The chain on DISK.
    let disk = s3_chain_on_disk(&state);
    let updates: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_UPDATED")
        .collect();
    assert_eq!(updates.len(), 1, "exactly one anchor on the disk");
    assert_eq!(updates[0].action, "gateway.remove");
    assert_eq!(updates[0].reason_code, "SESSION_UPDATE");
    assert_eq!(updates[0].subject_id, format!("uid:{}", own_uid()));
    assert_eq!(
        updates[0].policy_hash,
        body["policy_hash"].as_str().unwrap()
    );
    let deletes: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_DELETE")
        .collect();
    assert_eq!(deletes.len(), 1, "exactly one deletion on the disk");
    assert_eq!(
        deletes[0].resource_ref, "anthropic-api-key",
        "what is deleted is THE secret of this provider, not just any"
    );
    assert_eq!(deletes[0].subject_id, format!("uid:{}", own_uid()));
    assert!(
        s3_is_gone(&state, "anthropic-api-key"),
        "a second store reports the entry as `NotFound`, not just as an error"
    );

    // In memory EXACTLY two records more: the anchor and the deletion.
    assert_eq!(state.audit.lock().unwrap().len(), before + 2);

    // The policy in force is UNCHANGED (`POLICY_SPEC` §3.3).
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        active_before,
        "anchoring does not put it in force: for that the way is still `reload`"
    );
}

/// As `admin_provider_remove_removes_the_provider_and_persists_the_record`, but only the config has
/// the provider: the file of the policy does not change, and the answer and the anchor name the
/// hash of the file on disk (`POLICY_SPEC` §3.4 »Bindung«).
///
/// ⛔ FIXTURE TRAP: the file does not have `require_cert_fingerprints`, so its hash differs from
/// that of the same policy written anew. Otherwise the cell could not tell the hash of the file
/// from that of one written back.
#[test]
fn admin_provider_remove_anchors_the_unchanged_policy_when_only_the_config_changes() {
    let mut config = s4b_no_provider_config();
    config.providers.push(crate::config::anthropic_descriptor());
    let state = s4_unanchored_state(&s4b_init_form_policy(), &config);
    let policy_path = state
        .audit_path
        .with_file_name(crate::cli_util::POLICY_FILE);
    let (_, written) = s4_files(&state);
    let mut value: serde_json::Value =
        serde_json::from_str(&written).expect("fixture: policy.json is JSON");
    value["network"]
        .as_object_mut()
        .expect("fixture: network is an object")
        .remove("require_cert_fingerprints")
        .expect("fixture: the fixture writes require_cert_fingerprints");
    let hand_written = serde_json::to_string_pretty(&value).expect("fixture: JSON");
    std::fs::write(&policy_path, &hand_written).expect("fixture: policy.json");
    let rewritten = serde_json::to_string_pretty(
        &crate::policy_schema::Policy::parse(&hand_written).expect("fixture: the file loads"),
    )
    .expect("fixture: JSON");
    assert_ne!(
        crate::policy::policy_hash(&hand_written).expect("fixture: it can be hashed"),
        crate::policy::policy_hash(&rewritten).expect("fixture: it can be hashed"),
        "FIXTURE TRAP: the file does not have the form it gets when serialized anew"
    );
    s4_anchor_policy_file(&state);
    let bearer = set_lease(&state, S3_TOKEN);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    let body = admin_ok_body(&resp, "remove");

    let (_, after) = s4_files(&state);
    assert_eq!(after, hand_written, "the policy stays byte-identical");
    assert!(
        crate::config::find_provider(&s4_config(&state), "anthropic").is_none(),
        "the provider is gone from the config"
    );
    let file_hash = crate::policy::policy_hash(&after).expect("can be hashed");
    assert_eq!(
        body["policy_hash"],
        file_hash.as_str(),
        "the answer names the hash of the file"
    );
    let anchor = crate::audit::last_policy_anchor(&s3_chain_on_disk(&state))
        .expect("the anchor is readable")
        .expect("there is an anchor in the chain");
    assert_eq!(anchor, file_hash, "the anchor names the file on the disk");
}

/// If the files do not allow the removing, that is a REFUSED OPERATION (403 and a record) and no
/// invalid request (400): for an unknown provider and for one that is only partly set up. There is
/// no anchor, and neither file is touched.
#[test]
fn admin_provider_remove_rejects_unknown_and_partial_with_a_record() {
    for (what, policy, name) in [
        ("unknown", s1_add_form_policy(), "openai"),
        ("partial", s4_partial_policy(), "anthropic"),
    ] {
        let state = s4_state(&policy);
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let files_before = s4_files(&state);
        let body = format!(r#"{{"name":"{name}"}}"#);

        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{what}: a rejected operation, not a bad request: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{what}: {v}");
        assert_eq!(v["reason_code"], "ProviderOpRejected", "{what}: {v}");
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{what}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{what}");
        assert_eq!(last.reason_code, "PROVIDER_OP_REJECTED", "{what}");
        assert_eq!(last.action, "provider.remove", "{what}");
        assert!(
            audit
                .records()
                .iter()
                .all(|r| r.event_kind != "POLICY_UPDATED"),
            "{what}: nothing anchored"
        );
        drop(audit);
        assert_eq!(s4_files(&state), files_before, "{what}: no file touched");
    }
}

/// A body with an invalid name or an unknown field is an INVALID REQUEST (400), not a refused
/// operation (403) and no failure (500). It ends BEFORE any lock.
///
/// ⛔ `gateway.lock` is not even CREATED: if the name were checked after the lock was taken, every
/// such request would create a file before it is refused.
#[test]
fn admin_provider_remove_rejects_an_invalid_name_before_any_file() {
    for bad in [
        &br#"{"name":"../escape"}"#[..],
        &br#"{"name":"UPPER"}"#[..],
        &br#"{"name":""}"#[..],
        &br#"{"name":"a","extra":1}"#[..],
    ] {
        let state = s4_state(&s1_add_form_policy());
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);

        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &bearer)],
            bad,
        );
        let what = String::from_utf8_lossy(bad).to_string();
        assert_eq!(
            resp.status,
            400,
            "{what}: a bad request, not a rejected operation: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{what}: {v}");
        assert!(
            !s4_lock_path(&state).exists(),
            "{what}: the name fails BEFORE the lock, so no lock file is created"
        );
        assert_eq!(s4_files(&state), files_before, "{what}: no file touched");
    }
}

/// For the REMOVING a file that does not load is a failure of the operation (500) and no state with
/// 200 as at the routes that read: whoever wants to remove must not read a success where nothing
/// was removed. The reason names the file.
#[test]
fn admin_provider_remove_reports_unreadable_files_as_a_failure() {
    let state = s4_state(&s1_add_form_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    std::fs::write(s2_policy_path(&state), b"{ not json").expect("fixture: a broken policy.json");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    // The reason is a TEXT and not a verdict as an object.
    let detail = v["detail"].as_str().expect("detail is a text");
    assert_eq!(
        detail,
        policy_not_loaded("{ not json"),
        "the reason names the file that fails"
    );
}

/// The route takes `gateway.lock` WITHOUT waiting. If someone holds it, the daemon answers 409: the
/// runs of the CLI wait for each other, but a daemon must not, or a request would hang on another
/// process.
///
/// ⛔ The request runs in a thread with a deadline, or the cell would HANG instead of failing if the
/// handler waited. `flock` is not reentrant across two descriptors of the SAME process, so the one
/// that the fixture holds works against the handler.
#[test]
fn admin_provider_remove_is_409_while_the_lock_is_held() {
    let state = s4_state(&s1_add_form_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let before = state.audit.lock().unwrap().len();
    let files_before = s4_files(&state);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(false);
    let held = opts
        .open(s4_lock_path(&state))
        .expect("fixture: gateway.lock");
    held.lock().expect("fixture: the lock must be free");

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_state = Arc::clone(&state);
    let worker_bearer = bearer.clone();
    let handle = std::thread::spawn(move || {
        let resp = s3_request(
            &worker_state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &worker_bearer)],
            br#"{"name":"anthropic"}"#,
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, v) = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the handler WAITS for the lock held by another instead of answering 409");
    handle.join().expect("worker thread");
    assert_eq!(status, 409, "{v}");
    // ⛔ `error` and not `denied`: a denial always is a 403, and this is no refusal but a state that
    // goes away.
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    let audit = state.audit.lock().unwrap();
    assert_eq!(audit.len(), before + 1, "exactly one deny record");
    let last = audit.records().last().expect("deny record");
    assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
    assert_eq!(last.reason_code, "GATEWAY_LOCK_HELD");
    assert_eq!(last.detail, "gateway lock held by another operation");
    assert_eq!(last.action, "provider.remove");
    drop(audit);
    assert_eq!(s4_files(&state), files_before, "no file touched");
    drop(held);
}

/// If the chain on DISK is broken, the merge fails, the route answers 503 `AuditFailure` with the
/// sentence of the merge, and it touches NEITHER of the two files.
///
/// ⛔ The handler makes its plan BEFORE the merge, so the files are read and still not written. The
/// cause is in one line at the output of the daemon.
#[test]
fn admin_provider_remove_fails_closed_when_the_chain_is_not_mergeable() {
    let (state, seen) = state_seeing_each_line(|| {
        Arc::try_unwrap(s4_state(&s4_policy_with_foreign_entry()))
            .ok()
            .expect("fixture: the state has one owner")
    });
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit chain merge did not complete", "{v}");
    assert_eq!(
        s4_files(&state),
        files_before,
        "a chain that cannot be merged must change no file"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
}

/// However often the route runs, it leaves NO descriptor open: neither `gateway.lock` nor the two
/// files nor the secret store.
///
/// ⛔ ONE RUN COMES FIRST. It creates `gateway.lock`, which shows that the lock was really taken,
/// and the number of descriptors after it is already the verdict about ONE whole call; the number
/// at the end is that about twenty more.
///
/// ⛔ EACH ROUND PUTS THE FILES BACK and does not build a new state, which would bring descriptors
/// of its own: the cell would measure the fixture and not the route.
///
/// ⛔ LIMIT: the cell counts DESCRIPTORS and NOT the memory, which varies too much in a process of
/// tests, nor threads, of which the route starts none.
///
/// ⛔ EACH ROUND STORES THE KEY AND REMOVES IT: without a secret there would be no file of the
/// store, and the deleting would end in `NotFound` without opening it.
///
/// FIXTURE TRAP: `s3_is_gone` reads the store, so it opens the file itself; that is why it comes
/// AFTER the counting.
#[test]
fn admin_provider_remove_leaves_no_open_descriptors_over_repetition() {
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let config_snapshot =
        std::fs::read(dir.join(crate::cli_util::CONFIG_FILE)).expect("fixture: config.toml");
    let policy_snapshot =
        std::fs::read(dir.join(crate::cli_util::POLICY_FILE)).expect("fixture: policy.json");

    // The files that were put back are confirmed, as an operator would do: the operation only
    // starts from the policy that is anchored.
    let restore = |i: usize| {
        std::fs::write(dir.join(crate::cli_util::CONFIG_FILE), &config_snapshot)
            .unwrap_or_else(|e| panic!("run {i}: set the config back: {e}"));
        std::fs::write(dir.join(crate::cli_util::POLICY_FILE), &policy_snapshot)
            .unwrap_or_else(|e| panic!("run {i}: set the policy back: {e}"));
        s4_anchor_policy_file(&state);
    };
    let remove_once = |i: usize| {
        s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-descriptors");
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &bearer)],
            br#"{"name":"anthropic"}"#,
        );
        let body = admin_ok_body(&resp, &format!("run {i}"));
        assert_eq!(body["provider"], "removed", "run {i}: {body}");
        assert_eq!(
            body["warnings"],
            serde_json::json!([]),
            "run {i}: the secret goes without a rest: {body}"
        );
    };

    // The first run creates the file of the lock, which stays after that.
    remove_once(0);
    assert!(
        s4_lock_path(&state).is_file(),
        "FIXTURE CHECKS ITSELF: the first run MUST create the lock file, otherwise the warm-up \
         measures nothing and the measurement below would be blind"
    );

    let before = descriptors_into(&dir);
    assert_eq!(
        before, 0,
        "FIXTURE CHECKS ITSELF: after a finished run the state holds NO descriptor into its \
         directory; if this were not zero already, the cell would measure what is there and not a \
         leak"
    );
    for i in 1..=20 {
        restore(i);
        remove_once(i);
    }
    let after = descriptors_into(&dir);
    assert_eq!(
        after, 0,
        "twenty removals with their secret must leave no descriptor into this directory behind \
         (lock file, config, policy, secret store)"
    );
    assert!(
        s3_is_gone(&state, "anthropic-api-key"),
        "the last round really removed the secret: `NotFound`"
    );
}

/// With the chain at the cap, `remove` ends in time and is complete: no warning, and the secret is
/// really gone. If the handler held the flock of the audit across the core without the held mode of
/// the chain, the save would take it a second time, and the daemon would wait for itself for ever.
///
/// 60 s only tell a deadlock from a slow end.
///
/// ⛔⛔ LIMIT: the cell does NOT show a rotation, and with this fixture it cannot. The core first
/// appends `POLICY_UPDATED`, which the cap does not stop, and saves; the save takes `total_bytes`
/// from the real file, so the value that the fixture has set is gone. The only record the cap would
/// stop here, `SECRET_STORE_DELETE`, comes after that, when the chain is not at the cap any more.
///
/// The rotation itself is shown by `secret_write_at_the_cap_rotates_instead_of_deadlocking`, and
/// for `add` by `admin_provider_add_at_the_cap_rotates_the_chain_and_completes`, where the secret
/// store writes BEFORE the anchor.
#[test]
fn admin_provider_remove_with_the_anchor_at_the_cap_completes_without_deadlock() {
    let tmp_archive = crate::test_support::tempdir().expect("fixture: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    let state = s4_state(&s1_add_form_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-cap");
    {
        let mut audit = state.audit.lock().expect("test: audit lock");
        audit.set_rotation_ctx(state.audit_path.clone(), archive_dir.clone());
        audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_state = Arc::clone(&state);
    let worker_bearer = bearer.clone();
    let handle = std::thread::spawn(move || {
        let resp = s3_request(
            &worker_state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &worker_bearer)],
            br#"{"name":"anthropic"}"#,
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let answer = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("SELF-DEADLOCK: `remove` at the cap does not answer within 60 s");
    handle.join().expect("worker thread");
    let (status, body) = answer;
    // ⛔ The message only says that it is not refused; that it rotates would be more than THIS cell
    // shows (see the limit above).
    assert_eq!(status, 200, "at the cap the operation is not rejected");
    // ⛔ Without this check the cell would only show THAT there is an answer: a record discarded at
    // the cap would be a warning, and the answer would still be 200.
    assert_eq!(
        body["body"]["warnings"],
        serde_json::json!([]),
        "at the cap nothing may stay behind: {body}"
    );
    assert!(
        s3_is_gone(&state, "anthropic-api-key"),
        "the secret is really gone at the cap too: `NotFound`, not an error"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "the daemon must not stop on this way"
    );
}

/// If another capability names the destination of the provider, the policy without it would break a
/// rule of the loading, so the files do not allow the operation: 403 `ProviderOpRejected` with the
/// step and the reason of the loader, EXACTLY one record
/// `PROXY_REQUEST_DENY`/`PROVIDER_OP_REJECTED` with the `action` `provider.remove` and the same
/// message, and config and policy as they were.
///
/// ⛔ The second destination (`allow_foreign`) keeps the policy online after the removing. Without
/// it the policy would go offline, and the loader would give another reason.
#[test]
fn admin_provider_remove_refuses_a_target_a_foreign_capability_names() {
    let mut policy = s1_add_form_policy();
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: "allow_foreign".into(),
            host: "api.example.com".into(),
            port: 443,
            ip_pins: vec![],
            cert_fingerprints: vec![],
        });
    policy.capabilities.push(crate::policy_schema::Capability {
        id: "cap_foreign".into(),
        action: "net.egress.request".into(),
        scope: serde_json::json!({ "destinations": ["allow_anthropic"] }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 60,
            max_payload_bytes: None,
            max_runtime_ms: None,
            max_output_bytes: None,
        },
        ttl_seconds: 0,
    });
    policy.roles[0].capability_refs.push("cap_foreign".into());
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let state = s4b_state(&policy, &config);
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let text = "policy roundtrip failed: semantic error: capability cap_foreign scope \
                references nonexistent allowlist: allow_anthropic";
    let v = resp.json();
    assert_eq!(
        (v["reason_code"].as_str(), v["detail"].as_str()),
        (Some("ProviderOpRejected"), Some(text)),
        "{v}"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    let audit = state.audit.lock().unwrap();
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
            "PROVIDER_OP_REJECTED",
            "provider.remove",
            text,
        ),
    );
}
