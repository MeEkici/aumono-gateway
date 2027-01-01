//! The file of the policy through the administration, as module tests: `GET /admin/policy` with the
//! file, what is in force, the anchor, the config and the changes between them (`changes`, with
//! `files_differ`), besides `POST /admin/policy/validate` and `POST /admin/policy/hash`. Included
//! via `#[path]` in `proxy_tests.rs` (`mod policy_show`). ⛔ PATH TRAP: `super::` is `proxy::tests`
//! here, NOT `proxy`; the code of the program is under `super::super::`.

use super::*;

/// Sends a `POST` with a body, the candidate, to the handler.
fn admin_post_body(
    state: &Arc<ProxyState>,
    path: &str,
    body: &[u8],
) -> crate::test_support::HttpTestResponse {
    roundtrip_raw_with_state(
        &crate::test_support::http_request("POST", path, &[], body),
        Arc::clone(state),
    )
}

/// A policy for the cells about the summary, whose numbers are ALL different: capabilities 1,
/// allowlist_unpinned 2, allowlist_total 3, roles 4, subjects 5, bindings 6. So two numbers that
/// `policy_summary` mixes up are noticed. `allow_non_public_ips` is as in `s1_policy_json`. The
/// fixture checks its numbers itself.
fn s1_summary_policy() -> crate::policy_schema::Policy {
    let mut policy = test_policy();
    policy.network.allow_non_public_ips = true;
    for id in ["u_2", "u_3", "u_4", "u_5"] {
        let mut subject = policy.subjects[0].clone();
        subject.id = id.into();
        policy.subjects.push(subject);
    }
    for id in ["r_2", "r_3", "r_4"] {
        let mut role = policy.roles[0].clone();
        role.id = id.into();
        policy.roles.push(role);
    }
    for (subject_id, role_id) in [
        ("u_2", "r_2"),
        ("u_3", "r_3"),
        ("u_4", "r_4"),
        ("u_5", "r_admin"),
        ("u_2", "r_3"),
    ] {
        let mut binding = policy.bindings[0].clone();
        binding.subject_id = subject_id.into();
        binding.role_ids = vec![role_id.into()];
        policy.bindings.push(binding);
    }
    let mut second = policy.network.allowlist[0].clone();
    second.id = "dst_second_8443".into();
    second.host = "second.example".into();
    second.port = 8443;
    let mut pinned = policy.network.allowlist[0].clone();
    pinned.id = "dst_pinned_443".into();
    pinned.host = "pinned.example".into();
    pinned.cert_fingerprints = vec!["ab".repeat(32)];
    policy.network.allowlist.push(second);
    policy.network.allowlist.push(pinned);
    assert_eq!(
        (
            policy.capabilities.len(),
            policy.unpinned_entries().len(),
            policy.network.allowlist.len(),
            policy.roles.len(),
            policy.subjects.len(),
            policy.bindings.len(),
        ),
        (1, 2, 3, 4, 5, 6),
        "fixture: each two of the six counts must differ"
    );
    policy
}

/// A record `POLICY_ACTIVATED`, an anchor of the policy with `policy_hash`.
fn admin_anchor_event(policy_hash: &str) -> AuditEvent<'_> {
    AuditEvent {
        event_kind: EventKind::PolicyActivated,
        policy_hash,
        subject_id: "uid:9999",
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
    }
}

/// The hash that `gateway policy hash <file>` of the built program prints: a process of its own
/// that reads a file, to compare with the hash of the routes.
fn cli_policy_hash(dir: &std::path::Path, file: &std::path::Path) -> String {
    let file = file.to_str().expect("fixture: utf-8 path");
    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(dir, &["policy", "hash", file], "");
    assert_eq!(code, 0, "policy hash: {stderr}");
    stdout
        .trim()
        .strip_prefix("policy_hash: ")
        .unwrap_or_else(|| panic!("policy hash stdout: {stdout:?}"))
        .to_string()
}

/// Checks the summary of `s1_summary_policy`, in ONE place for the routes that show and validate,
/// so that both have the same values. `ip_pins` and `cert_fingerprints` are NUMBERS, as the CLI
/// prints them for a destination.
fn assert_s1_summary(s: &serde_json::Value, what: &str) {
    let keys: std::collections::BTreeSet<&str> = s
        .as_object()
        .expect("summary object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "allow_non_public_ips",
            "allowlist_total",
            "allowlist_unpinned",
            "bindings",
            "cap_regime",
            "capabilities",
            "offline_mode",
            "require_cert_fingerprints",
            "roles",
            "subjects",
            "targets",
        ]
        .into_iter()
        .collect(),
        "{what}: {s}"
    );
    assert_eq!(s["offline_mode"], false, "{what}: {s}");
    assert_eq!(s["allow_non_public_ips"], true, "{what}: {s}");
    assert_eq!(s["require_cert_fingerprints"], false, "{what}: {s}");
    assert_eq!(s["cap_regime"], "rotate", "{what}: {s}");
    assert_eq!(s["subjects"], 5, "{what}: {s}");
    assert_eq!(s["roles"], 4, "{what}: {s}");
    assert_eq!(s["capabilities"], 1, "{what}: {s}");
    assert_eq!(s["bindings"], 6, "{what}: {s}");
    assert_eq!(s["allowlist_total"], 3, "{what}: {s}");
    assert_eq!(s["allowlist_unpinned"], 2, "{what}: {s}");
    assert_eq!(
        s["targets"],
        serde_json::json!([
            {
                "id": "allow_anthropic",
                "host": "api.anthropic.invalid",
                "port": 443,
                "ip_pins": 0,
                "cert_fingerprints": 0
            },
            {
                "id": "dst_second_8443",
                "host": "second.example",
                "port": 8443,
                "ip_pins": 0,
                "cert_fingerprints": 0
            },
            {
                "id": "dst_pinned_443",
                "host": "pinned.example",
                "port": 443,
                "ip_pins": 0,
                "cert_fingerprints": 1
            }
        ]),
        "{what}: {s}"
    );
}

/// `GET /admin/policy` shows the file (state, summary, hash) and what is in force (hash,
/// generation). The hash is the one that the program prints for the same bytes, and an empty chain
/// has no anchor.
///
/// What is in force is the policy AFTER a change (`swap_active`: its hash and generation 1) and not
/// that of the start. A success books no record.
#[test]
fn admin_policy_show_reports_file_summary_hash_and_active() {
    let json = s1_policy_bytes(&s1_summary_policy());
    let state = admin_files_state(&json);
    let dir = state
        .audit_path
        .parent()
        .expect("audit path has a parent")
        .to_path_buf();
    let want_hash = cli_policy_hash(&dir, &dir.join(crate::cli_util::POLICY_FILE));
    let mut swapped_policy = test_policy();
    swapped_policy.metadata.created_at = "2026-01-02T00:00:00Z".to_string();
    let swapped = crate::test_support::checked_policy(&swapped_policy);
    let swapped_hash = swapped.hash().to_owned();
    assert_ne!(
        swapped_hash, want_hash,
        "fixture: the swapped state is not the file"
    );
    {
        let cur = state.active();
        assert_eq!(cur.generation, 0, "fixture: Boot-Generation");
        assert_ne!(
            cur.checked.checked_policy().hash(),
            swapped_hash,
            "fixture: the swapped state is not the state of the boot"
        );
        state.swap_active(ActivePolicy {
            checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
                cur.checked.config().clone(),
                swapped,
            ),
            generation: cur.generation + 1,
        });
    }

    let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "show");
    let file = &body["file"];
    assert_eq!(file["state"], "valid", "{body}");
    assert!(file["detail"].is_null(), "{body}");
    assert_eq!(file["hash"], want_hash.as_str(), "{body}");
    assert_s1_summary(&file["summary"], "show");
    assert_eq!(
        file["anchor_matches"], false,
        "empty chain: no anchor: {body}"
    );
    assert_eq!(body["active"]["hash"], swapped_hash.as_str(), "{body}");
    assert_eq!(body["active"]["generation"], 1, "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// `anchor_matches` is true only if the anchor has the hash of the file, and false without an
/// anchor or with another one. That other one is the hash IN FORCE here: the route compares the
/// anchor with the FILE and not with what is in force, as `/status` does.
#[test]
fn admin_policy_show_anchor_matches_follows_the_chain() {
    let json = s1_policy_json();
    let file_hash = crate::policy::policy_hash(&json).expect("fixture: hash");
    let active_hash = admin_files_state(&json)
        .active()
        .checked
        .checked_policy()
        .hash()
        .to_owned();
    assert_ne!(
        active_hash, file_hash,
        "fixture: the state in force is not the file"
    );
    for (anchor, want) in [
        (None, false),
        (Some(file_hash.as_str()), true),
        (Some(active_hash.as_str()), false),
    ] {
        let state = admin_files_state(&json);
        if let Some(hash) = anchor {
            state
                .audit
                .lock()
                .unwrap()
                .append(&admin_anchor_event(hash))
                .expect("test: append");
        }
        let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "anchor");
        assert_eq!(body["file"]["state"], "valid", "{anchor:?}: {body}");
        assert_eq!(
            body["file"]["anchor_matches"], want,
            "anchor {anchor:?}: {body}"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            usize::from(anchor.is_some()),
            "no record on a success"
        );
    }
}

/// If the file differs from what is in force, `active.summary` has the values of what is in force,
/// even if the file is invalid: the route says what holds, whatever the state of the file.
#[test]
fn admin_policy_show_names_the_summary_of_the_active_set() {
    let active = serde_json::json!({
        "offline_mode": false,
        "allow_non_public_ips": false,
        "require_cert_fingerprints": false,
        "cap_regime": "rotate",
        "subjects": 1,
        "roles": 1,
        "capabilities": 1,
        "bindings": 1,
        "allowlist_total": 1,
        "allowlist_unpinned": 1,
        "targets": [{
            "id": "allow_anthropic",
            "host": "api.anthropic.invalid",
            "port": 443,
            "ip_pins": 0,
            "cert_fingerprints": 0
        }]
    });
    for (file, file_state) in [
        (s1_policy_bytes(&s1_summary_policy()), "valid"),
        (s1_esc_candidate(), "invalid"),
    ] {
        let state = admin_files_state(&file);
        let body = admin_ok_body(&admin_get(&state, "/admin/policy"), file_state);
        assert_eq!(body["file"]["state"], file_state, "{body}");
        assert_eq!(body["active"]["summary"], active, "{file_state}: {body}");
    }
}

/// What a case of the cell below puts into the chain, one after the other.
enum Step<'a> {
    /// An anchor of this kind for the policy with this hash, by this subject.
    Anchor(EventKind, &'a str, &'a str),
    /// A record of another kind.
    Other,
    /// The chain rotates: everything so far lies in the archive, and the pivot has the anchor.
    Rotate,
}

/// Puts `step` into the chain of `state`.
fn take_step(state: &ProxyState, step: &Step<'_>) {
    let append = |event: &AuditEvent<'_>| {
        let mut audit = state.audit.lock().expect("fixture: chain lock");
        audit.append(event).expect("fixture: append");
    };
    match *step {
        Step::Anchor(event_kind, hash, subject_id) => append(&AuditEvent {
            event_kind,
            subject_id,
            ..admin_anchor_event(hash)
        }),
        Step::Other => append(&admin_test_event(EventKind::PolicyDeny, "")),
        Step::Rotate => {
            fill_to_the_cap(state, crate::audit::AuditCapRegime::Rotate);
            append(&admin_test_event(EventKind::PolicyDeny, ""));
            assert_eq!(
                kinds_in(&state.audit.lock().expect("chain lock")),
                ["AUDIT_ROTATION_PIVOT", "POLICY_DENY"],
                "fixture: what was before lies in the archive"
            );
        }
    }
}

/// `confirmation` names who confirmed the policy of the youngest anchor, and when: the first anchor
/// of the last unbroken row with the same hash. What a start (`system`) and a reload (a `uid:`,
/// although it takes no passphrase) book after it names no confirmation, and a record of another
/// kind does not break the row. A policy that comes back after another one is confirmed anew.
///
/// Without an anchor it is `null`, also behind a pivot without one; if the row goes back to the
/// pivot, the record is in the archive. In every case `anchor_matches` goes by the youngest anchor.
#[test]
fn admin_policy_show_names_the_confirmation_behind_the_youngest_anchor() {
    use EventKind::{GatewayInit as Init, PolicyActivated as Active, PolicyUpdated as Updated};
    use Step::{Anchor, Other, Rotate};
    let json = s1_policy_json();
    let file_hash = crate::policy::policy_hash(&json).expect("fixture: hash");
    let (a, b) = (file_hash.as_str(), "hash_b");
    let archived = || serde_json::json!({ "state": "archived" });
    let start = |hash| Anchor(Active, hash, "system");
    let reload = |hash| Anchor(Active, hash, "uid:1001");
    let by = |hash, subject| Anchor(Active, hash, subject);
    let set_up = |hash| Anchor(Init, hash, "system");

    // The expected record is named by its kind and its subject; each stands once in its case.
    let recorded = |kind, subject| Ok((kind, subject));
    let nobody = Err(serde_json::Value::Null);
    let cases = [
        ("no anchor", vec![Other], nobody.clone(), false),
        (
            "set up, then two starts",
            vec![set_up(a), start(a), start(a)],
            recorded("GATEWAY_INIT", "system"),
            true,
        ),
        (
            "a change, a reload, a start",
            vec![
                set_up(a),
                Anchor(Updated, b, "uid:1000"),
                reload(b),
                start(b),
            ],
            recorded("POLICY_UPDATED", "uid:1000"),
            false,
        ),
        (
            "a confirmation, a record of another kind, a reload, a start",
            vec![set_up(b), by(a, "uid:1000"), Other, reload(a), start(a)],
            recorded("POLICY_ACTIVATED", "uid:1000"),
            true,
        ),
        (
            "back to the policy before",
            vec![
                by(a, "uid:1"),
                start(a),
                by(b, "uid:2"),
                by(a, "uid:3"),
                start(a),
            ],
            recorded("POLICY_ACTIVATED", "uid:3"),
            true,
        ),
        (
            "archived",
            vec![by(a, "uid:1"), Rotate],
            Err(archived()),
            true,
        ),
        (
            "archived, then a start and a reload",
            vec![by(a, "uid:1"), Rotate, start(a), reload(a)],
            Err(archived()),
            true,
        ),
        (
            "archived, then another policy",
            vec![by(a, "uid:1"), Rotate, by(b, "uid:2"), start(b)],
            recorded("POLICY_ACTIVATED", "uid:2"),
            false,
        ),
        (
            "archived without an anchor",
            vec![Other, Rotate],
            nobody,
            false,
        ),
        (
            "archived without an anchor, then a confirmation",
            vec![Other, Rotate, by(a, "uid:1"), start(a)],
            recorded("POLICY_ACTIVATED", "uid:1"),
            true,
        ),
    ];
    for (what, steps, expected, matches) in cases {
        let state = admin_files_state(&json);
        for step in &steps {
            take_step(&state, step);
        }
        let expected = expected.map_or_else(
            |without| without,
            |(kind, subject)| {
                let audit = state.audit.lock().expect("chain lock");
                let found: Vec<_> = (audit.records().iter())
                    .filter(|record| record.event_kind == kind && record.subject_id == subject)
                    .collect();
                assert_eq!(found.len(), 1, "fixture: {what}: the record stands once");
                serde_json::json!({
                    "state": "recorded",
                    "kind": kind,
                    "ts": found[0].ts,
                    "subject_id": subject,
                })
            },
        );
        let body = admin_ok_body(&admin_get(&state, "/admin/policy"), what);
        assert_eq!(body["confirmation"], expected, "{what}: {body}");
        assert_eq!(body["file"]["anchor_matches"], matches, "{what}: {body}");
    }
}

/// The route filters the time of the confirmation: a control character in it arrives as hex and
/// never raw.
///
/// Fixture trap: the chain does not check the time of a record; the buffer sets it
/// (`push_at_for_test`), and `append_buffer` takes it as it is.
#[test]
fn admin_policy_show_filters_the_time_of_the_confirmation() {
    let state = admin_files_state(&s1_policy_json());
    let mut buffer = RequestBuffer::new();
    buffer.push_at_for_test(
        &admin_anchor_event("hash_esc"),
        "2026-12-11T19:18:11Z\u{1b}[2J",
    );
    state
        .audit
        .lock()
        .expect("fixture: chain lock")
        .append_buffer(buffer)
        .expect("fixture: the anchor");

    let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "filtered");

    let ts = body["confirmation"]["ts"]
        .as_str()
        .expect("the confirmation names its time");
    assert!(!ts.contains('\u{1b}'), "never raw: {ts:?}");
    assert_eq!(ts, "2026-12-11T19:18:11Z0x1b[2J", "{body}");
}

/// The largest answer of `GET /admin/policy` is within the limit up to which the user interface
/// reads it. What is in force and the files are each as large as they may be and have no entry in
/// common, so that `changes` names both sides. The policy is filled with one kind of entry after
/// the other, and the config is full of providers.
#[test]
fn admin_policy_show_answers_its_largest_files_within_the_reader_of_the_surface() {
    let active_config =
        crate::config::parse_toml(&crate::test_support::providers_toml_at_the_read_limit("a"))
            .expect("fixture: the active config parses");
    let file_toml = crate::test_support::providers_toml_at_the_read_limit("b");
    let sizes: Vec<(Filling, usize)> = Filling::ALL
        .into_iter()
        .map(|filling| {
            let (active, _) = filling.policy("a");
            let (_, file_json) = filling.policy("b");
            let state = policy_changes_state(&active, &active_config, &file_json, &test_config());
            write_config_text(&state, &file_toml);
            let resp = admin_get_reading_meanwhile(&state, "/admin/policy");
            let body = admin_ok_body(&resp, "largest");
            assert_eq!(
                (
                    body["file"]["state"].as_str(),
                    body["config"]["state"].as_str()
                ),
                (Some("valid"), Some("valid")),
                "fixture: {filling:?}: both files load"
            );
            let kinds: std::collections::BTreeSet<&str> = body["changes"]
                .as_array()
                .expect("fixture: the changes are named")
                .iter()
                .filter_map(|change| change["kind"].as_str())
                .collect();
            assert!(
                kinds.contains("removed") && kinds.contains("added"),
                "fixture: {filling:?}: the changes name both sides: {kinds:?}"
            );
            (filling, resp.body.len())
        })
        .collect();
    assert!(
        sizes
            .iter()
            .all(|(_, size)| *size <= crate::test_support::SURFACE_FILES_BODY_MAX),
        "{sizes:?}"
    );
}

/// A file with invalid content gives `state: invalid` with the filtered reason; an ESC in the name
/// of a field arrives as `0x1b` and never raw. A missing file gives `state: unreadable`.
///
/// Both are findings about the file (200) and no error of the client, and there is no
/// record.
#[test]
fn admin_policy_show_reports_invalid_and_missing_file_as_state() {
    let state = admin_files_state(&s1_esc_candidate());
    let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "invalid");
    let file = &body["file"];
    assert_eq!(file["state"], "invalid", "{body}");
    assert_eq!(file["detail"], s1_esc_refusal(), "{body}");
    assert!(
        file["hash"].is_null() && file["summary"].is_null() && file["anchor_matches"].is_null(),
        "{body}"
    );
    assert_eq!(
        body["active"]["hash"],
        state.active().checked.checked_policy().hash(),
        "{body}"
    );
    assert_eq!(state.audit.lock().unwrap().len(), 0, "no record");

    // No JSON: this fails at the hash, before the schema.
    let state = admin_files_state("= not json");
    let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "no json");
    assert_eq!(body["file"]["state"], "invalid", "{body}");
    let cause = crate::policy::policy_hash("= not json").expect_err("fixture: no JSON");
    assert_eq!(body["file"]["detail"], cause, "{body}");
    assert!(body["file"]["hash"].is_null(), "{body}");
    assert_eq!(state.audit.lock().unwrap().len(), 0, "no record");

    let state = admin_files_state("");
    std::fs::remove_file(
        state
            .audit_path
            .with_file_name(crate::cli_util::POLICY_FILE),
    )
    .expect("test: remove policy.json");
    let body = admin_ok_body(&admin_get(&state, "/admin/policy"), "missing");
    let file = &body["file"];
    assert_eq!(file["state"], "unreadable", "{body}");
    assert_eq!(file["detail"], "file not found", "{body}");
    assert!(
        file["hash"].is_null() && file["summary"].is_null() && file["anchor_matches"].is_null(),
        "{body}"
    );
    assert_eq!(body["active"]["generation"], 0, "{body}");
    assert_eq!(state.audit.lock().unwrap().len(), 0, "no record");

    // Two other ways to fail at reading: one byte above the limit for the file, and no UTF-8. Both
    // are `unreadable`.
    let too_large = vec![b'x'; crate::cli_util::MAX_POLICY_JSON_BYTES as usize + 1];
    for (bytes, what, want_detail) in [
        (
            too_large.as_slice(),
            "above the cap",
            "file exceeds limit of 65536 bytes",
        ),
        (&[0xff, 0xfe][..], "no UTF-8", "invalid UTF-8"),
    ] {
        let state = admin_files_state("");
        std::fs::write(
            state
                .audit_path
                .with_file_name(crate::cli_util::POLICY_FILE),
            bytes,
        )
        .expect("test: write policy.json");
        let body = admin_ok_body(&admin_get(&state, "/admin/policy"), what);
        let file = &body["file"];
        assert_eq!(file["state"], "unreadable", "{what}: {body}");
        assert_eq!(file["detail"], want_detail, "{what}: {body}");
        assert!(
            file["hash"].is_null() && file["summary"].is_null() && file["anchor_matches"].is_null(),
            "{what}: {body}"
        );
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
}

/// An expected entry of `changes`; `path` has its steps separated by `/`.
fn policy_change(
    kind: &str,
    path: &str,
    old: Option<&str>,
    new: Option<&str>,
    effect: &str,
) -> serde_json::Value {
    let path: Vec<&str> = path.split('/').collect();
    serde_json::json!({ "kind": kind, "path": path, "old": old, "new": new, "effect": effect })
}

/// The config in force of [`test_proxy_state`]. Fixture trap: [`admin_files_state`] writes
/// [`test_config`] with another host; as the config of the file it would show a change of the
/// providers.
fn active_test_config() -> GatewayConfig {
    test_config_policy().config().clone()
}

/// `policy.json` and `config.toml` as in [`admin_files_state_with`], and `active` with
/// `active_config` in force.
/// Fixture trap: `active` must pass the loading, and `active_config` the check of the config.
fn policy_changes_state(
    active: &crate::policy_schema::Policy,
    active_config: &GatewayConfig,
    file_json: &str,
    file_config: &GatewayConfig,
) -> Arc<ProxyState> {
    let state = admin_files_state_with(file_config, file_json);
    state.swap_active(ActivePolicy {
        checked: crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
            active_config.clone(),
            crate::test_support::checked_policy(active),
        ),
        generation: 1,
    });
    state
}

/// The body and the text of the answer of `GET /admin/policy`. The field `changes` must be there: a
/// missing one would read as `null`.
fn policy_show_with_changes(state: &Arc<ProxyState>, what: &str) -> (serde_json::Value, String) {
    let resp = admin_get(state, "/admin/policy");
    let body = admin_ok_body(&resp, what);
    assert!(
        body.as_object()
            .is_some_and(|fields| fields.contains_key("changes")),
        "{what}: the field changes is missing: {body}"
    );
    (body, String::from_utf8_lossy(&resp.body).into_owned())
}

/// An entry of the allowlist without pins, on a reserved host.
fn reserved_target(id: &str, host: &str, port: u16) -> crate::policy_schema::AllowlistEntry {
    crate::test_support::assert_reserved_host(host);
    crate::policy_schema::AllowlistEntry {
        id: id.into(),
        host: host.into(),
        port,
        ip_pins: Vec::new(),
        cert_fingerprints: Vec::new(),
    }
}

/// Every place in which the file differs from what is in force is in `changes` exactly once, sorted
/// by its path. An element of a list with ids is taken down to its single values, a list of values
/// counts as one, and the bindings are listed by their subject. No record.
#[test]
fn admin_policy_show_names_every_change_between_the_active_set_and_the_file() {
    let mut active = test_policy();
    active
        .network
        .allowlist
        .push(reserved_target("dst_gone", "gone.invalid", 443));
    let mut file = test_policy();
    file.capabilities[0].limits.max_calls_per_minute = 3;
    file.capabilities[0].scope =
        serde_json::json!({ "providers": ["anthropic"], "models": ["claude-x"] });
    file.subjects[0].is_enabled = false;
    file.bindings[0].binding_enabled = false;
    file.network
        .allowlist
        .push(reserved_target("dst_extra", "extra.invalid", 8443));
    file.network.transport = Some(crate::policy_schema::Transport {
        connect_timeout_ms: 5000,
        read_timeout_ms: 30000,
    });
    let config = active_test_config();
    let state = policy_changes_state(&active, &config, &s1_policy_bytes(&file), &config);

    let (body, _) = policy_show_with_changes(&state, "every change");
    let enabled = r#"[{"binding_enabled":true,"role_ids":["r_admin"],"subject_id":"u_admin"}]"#;
    let disabled = r#"[{"binding_enabled":false,"role_ids":["r_admin"],"subject_id":"u_admin"}]"#;
    let want: Vec<serde_json::Value> = [
        ("changed", "bindings/u_admin", Some(enabled), Some(disabled)),
        (
            "changed",
            "capabilities/cap_ai/limits/max_calls_per_minute",
            Some("60"),
            Some("3"),
        ),
        (
            "changed",
            "capabilities/cap_ai/scope/models",
            Some(r#"["*"]"#),
            Some(r#"["claude-x"]"#),
        ),
        (
            "added",
            "network/allowlist/dst_extra/cert_fingerprints",
            None,
            Some("[]"),
        ),
        (
            "added",
            "network/allowlist/dst_extra/host",
            None,
            Some(r#""extra.invalid""#),
        ),
        (
            "added",
            "network/allowlist/dst_extra/id",
            None,
            Some(r#""dst_extra""#),
        ),
        (
            "added",
            "network/allowlist/dst_extra/ip_pins",
            None,
            Some("[]"),
        ),
        (
            "added",
            "network/allowlist/dst_extra/port",
            None,
            Some("8443"),
        ),
        (
            "removed",
            "network/allowlist/dst_gone/cert_fingerprints",
            Some("[]"),
            None,
        ),
        (
            "removed",
            "network/allowlist/dst_gone/host",
            Some(r#""gone.invalid""#),
            None,
        ),
        (
            "removed",
            "network/allowlist/dst_gone/id",
            Some(r#""dst_gone""#),
            None,
        ),
        (
            "removed",
            "network/allowlist/dst_gone/ip_pins",
            Some("[]"),
            None,
        ),
        (
            "removed",
            "network/allowlist/dst_gone/port",
            Some("443"),
            None,
        ),
        (
            "added",
            "network/transport/connect_timeout_ms",
            None,
            Some("5000"),
        ),
        (
            "added",
            "network/transport/read_timeout_ms",
            None,
            Some("30000"),
        ),
        (
            "changed",
            "subjects/u_admin/is_enabled",
            Some("true"),
            Some("false"),
        ),
    ]
    .into_iter()
    .map(|(kind, path, old, new)| {
        policy_change(kind, &format!("policy/{path}"), old, new, "reload")
    })
    .collect();
    assert_eq!(body["changes"], serde_json::Value::Array(want), "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// The order of a list with ids and the way in which the file is written change no value: `changes`
/// is empty, although the hashes differ. If the bindings of two subjects change places, the order
/// for each subject stays the same.
#[test]
fn admin_policy_show_names_no_change_for_the_order_of_keyed_lists_alone() {
    let mut active = test_policy();
    let mut cap_second = active.capabilities[0].clone();
    cap_second.id = "cap_second".into();
    active.capabilities.push(cap_second);
    active.roles.push(crate::policy_schema::Role {
        id: "r_second".into(),
        capability_refs: vec!["cap_second".into()],
    });
    active.subjects.push(crate::policy_schema::Subject {
        id: "u_second".into(),
        is_enabled: true,
    });
    active.bindings.push(crate::policy_schema::Binding {
        subject_id: "u_second".into(),
        role_ids: vec!["r_second".into()],
        binding_enabled: true,
    });
    active
        .network
        .allowlist
        .push(reserved_target("dst_second", "second.invalid", 8443));
    let mut file = active.clone();
    file.subjects.reverse();
    file.roles.reverse();
    file.capabilities.reverse();
    file.bindings.reverse();
    file.network.allowlist.reverse();
    let mut file_json = serde_json::to_value(&file).expect("fixture: policy serializes");
    file_json["network"]
        .as_object_mut()
        .expect("fixture: network is an object")
        .remove("transport");
    let file_json = file_json.to_string();
    crate::policy_schema::Policy::parse(&file_json).expect("fixture: policy passes the boundary");
    let config = active_test_config();
    let state = policy_changes_state(&active, &config, &file_json, &config);

    let (body, _) = policy_show_with_changes(&state, "order");
    assert_ne!(
        body["file"]["hash"], body["active"]["hash"],
        "fixture: the file is another state: {body}"
    );
    assert_eq!(body["changes"], serde_json::json!([]), "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// A decision takes the first capability that matches, in the order of the bindings of a subject,
/// of their roles and of the references in those. So every new order there is exactly one entry in
/// `changes`.
#[test]
fn admin_policy_show_names_the_order_of_bindings_roles_and_references() {
    use crate::policy_schema::{Policy, Role};
    fn assert_one_change(
        what: &str,
        active: &Policy,
        file: &Policy,
        path: &str,
        old: &str,
        new: &str,
    ) {
        let config = active_test_config();
        let state = policy_changes_state(active, &config, &s1_policy_bytes(file), &config);
        let (body, _) = policy_show_with_changes(&state, what);
        let want = policy_change("changed", path, Some(old), Some(new), "reload");
        assert_eq!(body["changes"], serde_json::json!([want]), "{what}: {body}");
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
    let mut references = test_policy();
    let mut cap_second = references.capabilities[0].clone();
    cap_second.id = "cap_second".into();
    references.capabilities.push(cap_second);
    let mut with_role = references.clone();
    with_role.roles.push(Role {
        id: "r_second".into(),
        capability_refs: vec!["cap_second".into()],
    });
    references.roles[0]
        .capability_refs
        .push("cap_second".into());

    let mut turned = references.clone();
    turned.roles[0].capability_refs.reverse();
    assert_one_change(
        "references",
        &references,
        &turned,
        "policy/roles/r_admin/capability_refs",
        r#"["cap_ai","cap_second"]"#,
        r#"["cap_second","cap_ai"]"#,
    );

    let mut roles = with_role.clone();
    roles.bindings[0].role_ids.push("r_second".into());
    let mut turned = roles.clone();
    turned.bindings[0].role_ids.reverse();
    assert_one_change(
        "roles",
        &roles,
        &turned,
        "policy/bindings/u_admin",
        r#"[{"binding_enabled":true,"role_ids":["r_admin","r_second"],"subject_id":"u_admin"}]"#,
        r#"[{"binding_enabled":true,"role_ids":["r_second","r_admin"],"subject_id":"u_admin"}]"#,
    );

    let mut bindings = with_role;
    let mut second_binding = bindings.bindings[0].clone();
    second_binding.role_ids = vec!["r_second".into()];
    bindings.bindings.push(second_binding);
    let mut turned = bindings.clone();
    turned.bindings.reverse();
    let first = r#"{"binding_enabled":true,"role_ids":["r_admin"],"subject_id":"u_admin"}"#;
    let second = r#"{"binding_enabled":true,"role_ids":["r_second"],"subject_id":"u_admin"}"#;
    assert_one_change(
        "bindings",
        &bindings,
        &turned,
        "policy/bindings/u_admin",
        &format!("[{first},{second}]"),
        &format!("[{second},{first}]"),
    );
}

/// Every text of an entry arrives filtered: a BiDi character in an address to bind, whose text the
/// loading does not check, appears as `0xNN` and never raw.
#[test]
fn admin_policy_show_filters_every_value_of_a_change() {
    let bound_to = |address: &str| {
        let mut policy = test_policy();
        policy.capabilities.push(crate::policy_schema::Capability {
            id: "cap_bind".into(),
            action: "gateway.bind".into(),
            scope: serde_json::json!({ "address": address }),
            limits: s1_bind_limits(),
            ttl_seconds: 0,
        });
        policy
    };
    let config = active_test_config();
    let file = s1_policy_bytes(&bound_to("a\u{202e}b"));
    let state = policy_changes_state(&bound_to("unix"), &config, &file, &config);

    let (body, text) = policy_show_with_changes(&state, "filter");
    let want = policy_change(
        "changed",
        "policy/capabilities/cap_bind/scope/address",
        Some(r#""unix""#),
        Some(r#""a0xe20x800xaeb""#),
        "reload",
    );
    assert_eq!(body["changes"], serde_json::json!([want]), "{body}");
    assert!(
        !text.contains('\u{202e}'),
        "a raw BiDi character in the body: {text:?}"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// If the file of the policy does not load, there is nothing to compare: `changes` is there and is
/// `null`, and the file of the config is still valid. No record.
#[test]
fn admin_policy_show_names_no_changes_for_a_policy_file_it_cannot_load() {
    for (what, json, remove, want_state) in [
        ("invalid", s1_esc_candidate(), false, "invalid"),
        ("no json", "= not json".to_owned(), false, "invalid"),
        ("missing", String::new(), true, "unreadable"),
    ] {
        let state = admin_files_state(&json);
        if remove {
            std::fs::remove_file(
                state
                    .audit_path
                    .with_file_name(crate::cli_util::POLICY_FILE),
            )
            .expect("test: remove policy.json");
        }
        let (body, _) = policy_show_with_changes(&state, what);
        assert_eq!(body["file"]["state"], want_state, "{what}: {body}");
        assert!(body["changes"].is_null(), "{what}: {body}");
        assert_eq!(
            body["config"],
            serde_json::json!({ "state": "valid", "detail": null }),
            "{what}: {body}"
        );
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
}

/// `config` names the state of its file and the filtered reason. If the file does not load, there
/// is nothing to compare: `changes` is there and is `null`. No record.
#[test]
fn admin_policy_show_reports_the_config_file_and_names_no_changes_without_it() {
    let json = s1_policy_bytes(&test_policy());
    let no_toml = crate::test_support::toml_parse_error_line("= not toml");
    for (what, content, want_state, want_detail) in [
        ("missing", None, "unreadable", "file not found"),
        ("no toml", Some("= not toml"), "invalid", no_toml.as_str()),
        (
            "check fails",
            Some("socket_group = \"Bad\"\nproviders = []\n"),
            "invalid",
            "socket_group must start with a-z or '_' (allowed: a-z, 0-9, '-', '_')",
        ),
    ] {
        let state = admin_files_state(&json);
        let path = state
            .audit_path
            .with_file_name(crate::cli_util::CONFIG_FILE);
        match content {
            None => std::fs::remove_file(&path).expect("test: remove config.toml"),
            Some(text) => std::fs::write(&path, text).expect("test: write config.toml"),
        }
        let (body, _) = policy_show_with_changes(&state, what);
        assert_eq!(body["file"]["state"], "valid", "{what}: {body}");
        assert_eq!(body["config"]["state"], want_state, "{what}: {body}");
        assert_eq!(body["config"]["detail"], want_detail, "{what}: {body}");
        assert!(body["changes"].is_null(), "{what}: {body}");
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
}

/// A change of the providers takes effect with a reload if the policy changes too, and otherwise
/// only with the next start (`POLICY_SPEC` §3.3). The port of the door and the group of the socket
/// always take effect only with the next start.
#[test]
fn admin_policy_show_names_config_changes_with_their_effect() {
    let mut api_path = active_test_config();
    api_path.providers[0].meta.api_path = "/v2/messages".into();
    let mut created = test_policy();
    created.metadata.created_at = "2026-02-01T00:00:00Z".into();
    let mut door_and_group = active_test_config();
    door_and_group.door_port = std::num::NonZeroU16::new(8080);
    door_and_group.socket_group = Some("grp".into());
    let api_path_change = |effect: &str| {
        policy_change(
            "changed",
            "config/providers/anthropic/meta/api_path",
            Some(r#""/v1/messages""#),
            Some(r#""/v2/messages""#),
            effect,
        )
    };
    for (what, policy, config, same_hash, want) in [
        (
            "same policy",
            test_policy(),
            api_path.clone(),
            true,
            vec![api_path_change("restart")],
        ),
        (
            "new policy",
            created,
            api_path,
            false,
            vec![
                api_path_change("reload"),
                policy_change(
                    "changed",
                    "policy/metadata/created_at",
                    Some(r#""2026-01-01T00:00:00Z""#),
                    Some(r#""2026-02-01T00:00:00Z""#),
                    "reload",
                ),
            ],
        ),
        (
            "door and group",
            test_policy(),
            door_and_group,
            true,
            vec![
                policy_change("added", "config/door_port", None, Some("8080"), "restart"),
                policy_change(
                    "added",
                    "config/socket_group",
                    None,
                    Some(r#""grp""#),
                    "restart",
                ),
            ],
        ),
    ] {
        let state = admin_files_state_with(&config, &s1_policy_bytes(&policy));
        let (body, _) = policy_show_with_changes(&state, what);
        assert_eq!(
            body["file"]["hash"] == body["active"]["hash"],
            same_hash,
            "fixture: {what}: {body}"
        );
        assert_eq!(
            body["changes"],
            serde_json::Value::Array(want),
            "{what}: {body}"
        );
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
}

/// The port of the door and the group of the socket are compared with what is BOUND, since the
/// start or the last change of the port, and not with the config in force: a reload takes both into
/// that config, while what was bound before stays bound.
///
/// Fixture trap: at the start of the fixture neither a door nor a group was bound
/// ([`AdminState::inert_for_test`]).
#[test]
fn admin_policy_show_compares_door_port_and_socket_group_with_the_start() {
    let mut config = active_test_config();
    config.door_port = std::num::NonZeroU16::new(8080);
    config.socket_group = Some("grp".into());
    let policy = test_policy();
    let state = policy_changes_state(&policy, &config, &s1_policy_bytes(&policy), &config);

    let (body, _) = policy_show_with_changes(&state, "start");
    let want = vec![
        policy_change("added", "config/door_port", None, Some("8080"), "restart"),
        policy_change(
            "added",
            "config/socket_group",
            None,
            Some(r#""grp""#),
            "restart",
        ),
    ];
    assert_eq!(body["changes"], serde_json::Value::Array(want), "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// No entry has the check value of the door: setting, replacing and removing it are each one entry
/// without `old` and `new`.
#[test]
fn admin_policy_show_names_the_door_check_value_without_its_value() {
    let (first, second) = ("a".repeat(64), "b".repeat(64));
    let with_door = |value: Option<&str>| {
        let mut policy = test_policy();
        policy.network.door = value.map(|token_sha256| crate::policy_schema::DoorAccess {
            token_sha256: token_sha256.into(),
        });
        policy
    };
    for (what, active, file, kind) in [
        ("set", None, Some(first.as_str()), "added"),
        (
            "replaced",
            Some(first.as_str()),
            Some(second.as_str()),
            "changed",
        ),
        ("removed", Some(first.as_str()), None, "removed"),
    ] {
        let config = active_test_config();
        let file_json = s1_policy_bytes(&with_door(file));
        let state = policy_changes_state(&with_door(active), &config, &file_json, &config);
        let (body, text) = policy_show_with_changes(&state, what);
        let want = policy_change(
            kind,
            "policy/network/door/token_sha256",
            None,
            None,
            "reload",
        );
        assert_eq!(body["changes"], serde_json::json!([want]), "{what}: {body}");
        assert!(
            !text.contains(&first) && !text.contains(&second),
            "{what}: a check value in the body: {text}"
        );
        assert_eq!(state.audit.lock().unwrap().len(), 0, "{what}: no record");
    }
}

/// What is bound counts and not the config in force: if the start has bound the door and the group
/// of the file, there is no change, even if the config in force has neither.
#[test]
fn admin_policy_show_takes_door_port_and_socket_group_from_the_start() {
    let mut config = active_test_config();
    config.door_port = std::num::NonZeroU16::new(8080);
    config.socket_group = Some("grp".into());
    let mut state = test_proxy_state();
    let active = state.active();
    let active_config = active.checked.config();
    assert!(
        active_config.door_port.is_none() && active_config.socket_group.is_none(),
        "fixture: the set in force has neither a door nor a group"
    );
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    std::fs::write(
        dir.join(crate::cli_util::POLICY_FILE),
        s1_policy_bytes(&test_policy()),
    )
    .expect("fixture: policy.json");
    std::fs::write(
        dir.join(crate::cli_util::CONFIG_FILE),
        crate::config::to_toml(&config),
    )
    .expect("fixture: config.toml");
    state.admin = AdminState::new(
        dir,
        admin_signing_key(),
        crate::key_root::RootFile::unopenable_for_test(),
        crate::cli_util::Bound::of(&config),
    );
    let state = Arc::new(state);

    let (body, _) = policy_show_with_changes(&state, "start");
    assert_eq!(body["changes"], serde_json::json!([]), "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// `files_differ` sees each kind of change that `GET /admin/policy` names: one of the policy, one
/// of the providers, and the port of the door and the group of the socket, compared with what is
/// bound. A port that was changed counts as bound. The same files do not differ.
#[test]
fn files_differ_sees_each_kind_of_change_against_the_active_set_and_the_bound() {
    let active = test_config_policy();
    let (policy, config) = (active.policy().clone(), active.config().clone());
    assert!(
        !config.providers.is_empty(),
        "fixture: the active set carries a provider"
    );
    let bound = crate::cli_util::Bound::of(&config);
    let differ = |bound: &crate::cli_util::Bound,
                  policy: &crate::policy_schema::Policy,
                  config: &GatewayConfig| {
        crate::cli_util::files_differ(&active, bound, policy, config)
    };
    assert!(!differ(&bound, &policy, &config), "the same files");

    let mut other_policy = policy.clone();
    other_policy.network.allow_non_public_ips = !policy.network.allow_non_public_ips;
    assert!(
        differ(&bound, &other_policy, &config),
        "a change of the policy"
    );

    let mut no_provider = config.clone();
    no_provider.providers.clear();
    assert!(
        differ(&bound, &policy, &no_provider),
        "a change of the providers"
    );

    let port = std::num::NonZeroU16::new(18081).expect("fixture: a port");
    let mut other_port = config.clone();
    other_port.door_port = Some(port);
    assert!(
        differ(&bound, &policy, &other_port),
        "the door port against the bound"
    );

    let mut other_group = config.clone();
    other_group.socket_group = Some("grp".into());
    assert!(
        differ(&bound, &policy, &other_group),
        "the socket group against the bound"
    );

    let mut moved = bound.clone();
    moved.door_moved(port);
    assert!(
        !differ(&moved, &policy, &other_port),
        "the moved port counts as bound"
    );
    assert!(
        differ(&moved, &policy, &config),
        "the file still names the port before the move"
    );
}

/// The mode of a mock provider has the name that the config accepts for
/// it.
#[cfg(feature = "mock-connector")]
#[test]
fn admin_policy_show_names_a_mock_mode_by_its_config_name() {
    let with_mode = |mode| {
        let mut config = active_test_config();
        config.providers[0].mock = Some(crate::config::MockConfig {
            mode,
            status_code: 200,
            latency_ms: 0,
        });
        config
    };
    let policy = test_policy();
    let state = policy_changes_state(
        &policy,
        &with_mode(MockMode::Ok),
        &s1_policy_bytes(&policy),
        &with_mode(MockMode::Error),
    );

    let (body, _) = policy_show_with_changes(&state, "mock");
    let want = policy_change(
        "changed",
        "config/providers/anthropic/mock/mode",
        Some(r#""ok""#),
        Some(r#""error""#),
        "restart",
    );
    assert_eq!(body["changes"], serde_json::json!([want]), "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "no record on a success"
    );
}

/// `POST /admin/policy/validate` judges the candidate in the body by the same check as
/// `policy validate`. A valid one gives `valid: true` with its summary. One that is no policy, no
/// UTF-8, or has an ESC in the name of a field gives `valid: false` with the filtered reason.
///
/// Both are findings about the candidate (200) and no error of the client, and there is no
/// record.
#[test]
fn admin_policy_validate_judges_the_candidate_in_the_body() {
    let state = Arc::new(test_proxy_state());
    let json = s1_policy_bytes(&s1_summary_policy());
    let body = admin_ok_body(
        &admin_post_body(&state, "/admin/policy/validate", json.as_bytes()),
        "valid",
    );
    assert_eq!(body["valid"], true, "{body}");
    assert_s1_summary(&body["summary"], "validate");
    assert!(body["detail"].is_null(), "{body}");

    let esc = s1_esc_candidate();
    let no_schema = crate::policy_schema::Policy::parse(r#"{"a": 1}"#)
        .expect_err("fixture: no policy")
        .to_string();
    for (candidate, what, want) in [
        (&b"{\"a\": 1}"[..], "no schema of a policy", no_schema),
        (&[0xff, 0xfe][..], "no UTF-8", "invalid UTF-8".to_string()),
        (
            esc.as_bytes(),
            "ESC in the name of a field",
            s1_esc_refusal(),
        ),
    ] {
        let body = admin_ok_body(
            &admin_post_body(&state, "/admin/policy/validate", candidate),
            what,
        );
        assert_eq!(body["valid"], false, "{what}: {body}");
        assert_eq!(body["detail"], want, "{what}");
        assert!(body["summary"].is_null(), "{what}: {body}");
    }
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "four candidates book no record"
    );
}

/// The limit of this route for the body: a `Content-Length` of 65 537 gives 413 `MessageTooLarge`
/// with the limit in its text and a record `MESSAGE_TOO_LARGE`. It is refused at the head, before a
/// byte of the body is read or memory is reserved. The client sends no body and has closed its
/// writing side, so a reader that wanted the body would give 400 `ReadError` instead.
///
/// With exactly 65 536 bytes the body is read and judged.
#[test]
fn admin_policy_validate_rejects_a_candidate_over_the_route_cap() {
    let state = Arc::new(test_proxy_state());
    let resp = roundtrip_raw_with_state(
        &crate::test_support::http_request(
            "POST",
            "/admin/policy/validate",
            &[("Content-Length", "65537")],
            b"",
        ),
        Arc::clone(&state),
    );
    assert_eq!(
        resp.status,
        413,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "MessageTooLarge", "{v}");
    assert_eq!(
        v["detail"], "message 65537 bytes exceeds limit of 65536 bytes",
        "{v}"
    );
    let codes = record_codes(&state);
    assert_eq!(codes.len(), 1, "{codes:?}");
    assert_eq!(codes[0].1, "MESSAGE_TOO_LARGE", "{codes:?}");

    let body = admin_ok_body(
        &admin_post_body(&state, "/admin/policy/validate", &vec![b'x'; 65_536]),
        "at the cap",
    );
    assert_eq!(body["valid"], false, "{body}");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        1,
        "the candidate at the cap books no record"
    );

    // `Content-Length: 0` at both routes gives 400 `EmptyMessage` with a record `EMPTY_MESSAGE`: an
    // empty candidate is not even judged.
    for path in ["/admin/policy/validate", "/admin/policy/hash"] {
        let resp = roundtrip_raw_with_state(
            &crate::test_support::http_request("POST", path, &[("Content-Length", "0")], b""),
            Arc::clone(&state),
        );
        assert_eq!(
            resp.status,
            400,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "EmptyMessage", "{path}: {v}");
        assert_eq!(v["detail"], "empty message (length 0)", "{path}: {v}");
    }
    let codes = record_codes(&state);
    assert_eq!(codes.len(), 3, "{codes:?}");
    assert!(
        codes[1..].iter().all(|(_, code)| code == "EMPTY_MESSAGE"),
        "{codes:?}"
    );
}

/// `POST /admin/policy/hash` gives the same hash for the same bytes as `gateway policy hash` of the
/// built program. It takes any JSON, not only a policy; what is no JSON gives `valid: false`. No
/// record.
#[test]
fn admin_policy_hash_matches_the_cli_for_the_same_bytes() {
    let state = Arc::new(test_proxy_state());
    let dir = state
        .audit_path
        .parent()
        .expect("audit path has a parent")
        .to_path_buf();
    let candidate = br#"{"b": [2, 1], "a": {"y": true, "x": null}}"#;
    let file = dir.join("candidate.json");
    std::fs::write(&file, candidate).expect("test: candidate file");
    let want = cli_policy_hash(&dir, &file);

    let body = admin_ok_body(
        &admin_post_body(&state, "/admin/policy/hash", candidate),
        "hash",
    );
    assert_eq!(body["policy_hash"], want.as_str(), "{body}");
    assert!(body["valid"].is_null(), "{body}");

    let no_json = crate::policy::policy_hash("not json").expect_err("fixture: no JSON");
    for (candidate, what, want) in [
        (&b"not json"[..], "no JSON", no_json.as_str()),
        (&[0xff][..], "no UTF-8", "invalid UTF-8"),
    ] {
        let body = admin_ok_body(
            &admin_post_body(&state, "/admin/policy/hash", candidate),
            what,
        );
        assert_eq!(body["valid"], false, "{what}: {body}");
        assert_eq!(body["detail"], want, "{what}");
        assert!(body["policy_hash"].is_null(), "{what}: {body}");
    }
    assert_eq!(state.audit.lock().unwrap().len(), 0, "no record");
}
