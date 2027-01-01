//! `POST /admin/providers/pin` and `/admin/providers/pin/fetch` as module tests: setting a pin
//! writes the fingerprint and anchors it before the route answers. If the fetch cannot save its
//! records, it gives no value.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod provider_pin`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- `gateway pin` as a route of the daemon --
//
// The requests are literal HTTP, and httparse reads the answers. The cells look at the DISK, at the
// policy and at the chain, and not only at the memory.
//
// ⛔ The cells do NOT connect to a real provider: whenever the fetch can be reached, the destination
// is a host under `.test` (RFC 2606, never resolves) or a local port of the cell. That holds for
// the cells about a refusal too, in case a gate does not hold.

/// `s5_unpinned_policy` with a destination that NEVER resolves: the fetch gets as far as the egress
/// and fails there, without reaching any provider.
fn s5_unresolvable_policy() -> crate::policy_schema::Policy {
    let mut policy = s5_unpinned_policy();
    for entry in &mut policy.network.allowlist {
        if entry.id == "allow_anthropic" {
            entry.host = "gateway-pin.invalid.test".into();
        }
    }
    policy
}

/// The backup that the writing makes and removes again.
fn s5_policy_backup(state: &Arc<ProxyState>) -> std::path::PathBuf {
    state.audit_path.with_file_name("policy.json.bak")
}

/// The gate of the session at BOTH routes: a lease, a bearer and the right token are needed. If one
/// of them is missing, the answer is 403 `SessionRequired` with exactly one record
/// `SESSION_REQUIRED` and the `action` of the route.
///
/// The gate comes BEFORE any file, BEFORE the lock and, for the fetch, BEFORE the network: there is
/// no record `NET_EGRESS`.
#[test]
fn admin_provider_pin_routes_require_a_session() {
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
    let pin_body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let routes: [(&str, &str, &[u8]); 2] = [
        (
            "/admin/providers/pin/fetch",
            "provider.pin_fetch",
            br#"{"name":"anthropic"}"#,
        ),
        ("/admin/providers/pin", "provider.pin", pin_body.as_bytes()),
    ];
    for (path, action, body) in routes {
        for (name, lease, bearer) in cases {
            let state = s4_state(&s5_unresolvable_policy());
            let before = state.audit.lock().unwrap().len();
            let files_before = s4_files(&state);
            if let Some(token) = lease {
                set_lease(&state, token);
            }
            let headers: Vec<(&str, &str)> = bearer
                .map(|b| vec![("Authorization", b)])
                .unwrap_or_default();
            let resp = s3_request(&state, "POST", path, &headers, body);
            assert_eq!(
                resp.status,
                403,
                "{path} {name}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(v["status"], "denied", "{path} {name}: {v}");
            assert_eq!(v["reason_code"], "SessionRequired", "{path} {name}: {v}");
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{path} {name}: exactly one deny record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path} {name}");
            assert_eq!(last.reason_code, "SESSION_REQUIRED", "{path} {name}");
            assert_eq!(last.action, action, "{path} {name}");
            assert!(
                audit
                    .records()
                    .iter()
                    .all(|r| !r.event_kind.starts_with("NET_EGRESS")),
                "{path} {name}: the gate holds BEFORE the network"
            );
            drop(audit);
            assert_eq!(
                s4_files(&state),
                files_before,
                "{path} {name}: the gate holds BEFORE any file"
            );
            assert!(
                !s4_lock_path(&state).exists(),
                "{path} {name}: the gate holds BEFORE the lock"
            );
        }
    }
}

/// A body that is no JSON, lacks a field, has an unknown one or an invalid name, and at `pin` a
/// fingerprint with 63 or 65 characters or one that is not hex: 400 `InvalidRequest` with a record
/// `INVALID_JSON` and the `action` of the route, WITHOUT touching a file, the lock or the network.
///
/// ⛔ For a fingerprint the message names the RULE and does NOT repeat the value (I-26). An error of
/// the client is a 400 and does not only come up when the policy is loaded.
#[test]
fn admin_provider_pin_routes_reject_malformed_bodies() {
    let fp = s5_fp();
    let too_short = format!("{}a", "ab".repeat(31));
    let too_long = format!("{}a", "ab".repeat(32));
    let non_hex = format!("{}gg", "ab".repeat(31));
    assert_eq!(too_short.len(), 63, "fixture: one too short");
    assert_eq!(too_long.len(), 65, "fixture: one too long");
    assert!(
        non_hex.len() == 64 && non_hex.chars().any(|c| !c.is_ascii_hexdigit()),
        "fixture: 64 characters with one that is not hex"
    );
    const FP_RULE: &str = "fingerprint must be 64 hex characters (SHA-256)";
    let fetch = "/admin/providers/pin/fetch";
    let pin = "/admin/providers/pin";
    let cases: Vec<(&str, Vec<u8>, &str, bool)> = vec![
        (fetch, b"not json".to_vec(), "no JSON", false),
        (fetch, br#"{}"#.to_vec(), "a missing field", false),
        (
            fetch,
            br#"{"name":"anthropic","x":1}"#.to_vec(),
            "a foreign field",
            false,
        ),
        (
            fetch,
            br#"{"name":"Bad_Name"}"#.to_vec(),
            "invalid name",
            false,
        ),
        (pin, b"not json".to_vec(), "no JSON", false),
        (
            pin,
            br#"{"name":"anthropic","replace":false}"#.to_vec(),
            "a missing fingerprint",
            false,
        ),
        (
            pin,
            format!(r#"{{"fingerprint":"{fp}","replace":false}}"#).into_bytes(),
            "a missing name",
            false,
        ),
        (
            pin,
            format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":false,"x":1}}"#)
                .into_bytes(),
            "a foreign field",
            false,
        ),
        (
            pin,
            format!(r#"{{"name":"Bad_Name","fingerprint":"{fp}","replace":false}}"#).into_bytes(),
            "invalid name",
            false,
        ),
        (
            pin,
            format!(r#"{{"name":"anthropic","fingerprint":"{too_short}","replace":false}}"#)
                .into_bytes(),
            "63 characters",
            true,
        ),
        (
            pin,
            format!(r#"{{"name":"anthropic","fingerprint":"{too_long}","replace":false}}"#)
                .into_bytes(),
            "65 characters",
            true,
        ),
        (
            pin,
            format!(r#"{{"name":"anthropic","fingerprint":"{non_hex}","replace":false}}"#)
                .into_bytes(),
            "not hex",
            true,
        ),
    ];
    for (path, body, label, is_fp_case) in cases {
        let action = if path == fetch {
            "provider.pin_fetch"
        } else {
            "provider.pin"
        };
        let state = s4_state(&s5_unresolvable_policy());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let files_before = s4_files(&state);
        let resp = s3_request(&state, "POST", path, &[("Authorization", &bearer)], &body);
        assert_eq!(
            resp.status,
            400,
            "{path} {label}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "error", "{path} {label}: {v}");
        assert_eq!(v["reason_code"], "InvalidRequest", "{path} {label}: {v}");
        if is_fp_case {
            let detail = v["detail"].as_str().expect("detail");
            assert_eq!(detail, FP_RULE, "{label}: the rule, not the value");
            assert!(
                !detail.contains("gg") && !detail.contains("ababab"),
                "{label}: no echo of the value: {detail:?}"
            );
        }
        let audit = state.audit.lock().unwrap();
        assert_eq!(
            audit.len(),
            before + 1,
            "{path} {label}: exactly one deny record"
        );
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path} {label}");
        assert_eq!(last.reason_code, "INVALID_JSON", "{path} {label}");
        assert_eq!(last.action, action, "{path} {label}");
        assert!(
            audit
                .records()
                .iter()
                .all(|r| !r.event_kind.starts_with("NET_EGRESS")),
            "{path} {label}: no network"
        );
        drop(audit);
        assert_eq!(s4_files(&state), files_before, "{path} {label}: no file");
        assert!(
            !s4_lock_path(&state).exists(),
            "{path} {label}: the form fails BEFORE the lock"
        );
    }
}

/// A valid name without an entry in the allowlist: 403 `ProviderOpRejected` with a record
/// `PROVIDER_OP_REJECTED`. Both routes give the same message, which names the missing entry and the
/// way out (`gateway add`). The fetch does NOT connect: there is only the one record of the denial.
#[test]
fn admin_provider_pin_routes_reject_an_unknown_provider() {
    let pin_body = format!(
        r#"{{"name":"nobody","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let routes: [(&str, &str, &[u8]); 2] = [
        (
            "/admin/providers/pin/fetch",
            "provider.pin_fetch",
            br#"{"name":"nobody"}"#,
        ),
        ("/admin/providers/pin", "provider.pin", pin_body.as_bytes()),
    ];
    for (path, action, body) in routes {
        let state = s4_state(&s5_unpinned_policy());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let files_before = s4_files(&state);
        let resp = s3_request(&state, "POST", path, &[("Authorization", &bearer)], body);
        assert_eq!(
            resp.status,
            403,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "denied", "{path}: {v}");
        assert_eq!(v["reason_code"], "ProviderOpRejected", "{path}: {v}");
        assert_eq!(
            v["detail"],
            "no allowlist entry 'allow_nobody' - add the provider first: gateway add nobody",
            "{path}"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{path}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path}");
        assert_eq!(last.reason_code, "PROVIDER_OP_REJECTED", "{path}");
        assert_eq!(last.action, action, "{path}");
        drop(audit);
        assert_eq!(
            s4_files(&state),
            files_before,
            "{path}: config and policy are byte-identical"
        );
    }
}

/// If the fingerprint would make the policy larger than its limit for reading, the files do not
/// allow the operation, as at `add` and `remove`: 403 `ProviderOpRejected` with step and cause,
/// EXACTLY one record `PROXY_REQUEST_DENY`/`PROVIDER_OP_REJECTED` with the `action` `provider.pin`,
/// and config and policy as they were.
#[test]
fn admin_provider_pin_books_a_policy_over_the_read_limit_as_a_rejection() {
    let limit =
        usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits");
    let mut policy = s5_unpinned_policy();
    crate::test_support::fill_policy_to(&mut policy, limit - 16);
    let state = s4_state(&policy);
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            s5_fp()
        )
        .as_bytes(),
    );
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    let text = format!(
        "file too large: {} exceeds the read limit of {limit} bytes",
        crate::cli_util::POLICY_FILE
    );
    assert_eq!(
        (
            v["status"].as_str(),
            v["reason_code"].as_str(),
            v["detail"].as_str()
        ),
        (
            Some("denied"),
            Some("ProviderOpRejected"),
            Some(text.as_str())
        ),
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
            "provider.pin",
            text.as_str(),
        ),
    );
}

/// If the policy is missing or invalid, both routes give 500 `ProviderOpFailed` with what the
/// loader says as the `detail`: a FAILURE of the operation and no state with 200, as at `add` and
/// `remove`. There is no record, and nothing is written.
#[test]
fn admin_provider_pin_routes_fail_when_the_policy_file_is_unreadable() {
    let pin_body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let routes: [(&str, &[u8]); 2] = [
        ("/admin/providers/pin/fetch", br#"{"name":"anthropic"}"#),
        ("/admin/providers/pin", pin_body.as_bytes()),
    ];
    for (path, body) in routes {
        for variant in ["removed", "invalid"] {
            let state = s4_state(&s5_unresolvable_policy());
            let bearer = set_lease(&state, S3_TOKEN);
            let policy_path = state
                .audit_path
                .with_file_name(crate::cli_util::POLICY_FILE);
            match variant {
                "removed" => {
                    std::fs::remove_file(&policy_path).expect("fixture: policy.json is gone")
                }
                _ => std::fs::write(&policy_path, b"{ not json")
                    .expect("fixture: policy.json is broken"),
            }
            let before = state.audit.lock().unwrap().len();
            let disk_before = std::fs::read(&policy_path).ok();
            let resp = s3_request(&state, "POST", path, &[("Authorization", &bearer)], body);
            assert_eq!(
                resp.status,
                500,
                "{path} {variant}: body: {}",
                String::from_utf8_lossy(&resp.body)
            );
            let v = resp.json();
            assert_eq!(
                v["reason_code"], "ProviderOpFailed",
                "{path} {variant}: {v}"
            );
            let cause = if variant == "removed" {
                "file not found".to_string()
            } else {
                crate::policy::policy_hash("{ not json").expect_err("fixture: no JSON")
            };
            assert_eq!(v["detail"], format!("policy: {cause}"), "{path} {variant}");
            assert_eq!(
                state.audit.lock().unwrap().len(),
                before,
                "{path} {variant}: no record"
            );
            assert_eq!(
                std::fs::read(&policy_path).ok(),
                disk_before,
                "{path} {variant}: the file stays as it was"
            );
        }
    }
}

/// The fetch gets as far as the REAL egress and fails at a destination that never resolves: 502
/// `EgressError` with the cause in its detail. The attempt is ON DISK as `NET_EGRESS_DENY`
/// (`TRANSPORT_ERROR`), with the hash of the policy in the FILE and the subject of the route.
///
/// The policy does not change, there is no kill switch, and the lock is not
/// taken.
#[test]
fn admin_provider_pin_fetch_records_the_failed_egress_and_answers_502() {
    let state = s4_state(&s5_unresolvable_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let file_hash =
        crate::policy::policy_hash(&files_before.1).expect("hash of the policy of the file");
    let disk_before = s3_chain_on_disk(&state).len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin/fetch",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        resp.status,
        502,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["status"], "error", "{v}");
    assert_eq!(v["reason_code"], "EgressError", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert!(
        detail.starts_with("connection to gateway-pin.invalid.test failed"),
        "the cause comes from the egress path: {detail:?}"
    );
    assert!(v["body"].is_null(), "no value without a handshake: {v}");

    let disk = s3_chain_on_disk(&state);
    let egress: Vec<_> = disk
        .records()
        .iter()
        .skip(disk_before)
        .filter(|r| r.event_kind.starts_with("NET_EGRESS"))
        .collect();
    assert_eq!(
        egress.len(),
        1,
        "exactly ONE egress record for the attempt: {:?}",
        disk.records()
            .iter()
            .skip(disk_before)
            .map(|r| (r.event_kind.as_str(), r.reason_code.as_str()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        (
            egress[0].event_kind.as_str(),
            egress[0].reason_code.as_str()
        ),
        ("NET_EGRESS_DENY", "TRANSPORT_ERROR"),
        "the resolution fails BEFORE the handshake"
    );
    assert_eq!(
        egress[0].policy_hash, file_hash,
        "the record has the hash of the policy of the FILE, under which the target is allowed"
    );
    assert_eq!(
        egress[0].subject_id,
        format!("uid:{}", own_uid()),
        "the record names the subject of the route on whose behalf the connection was made"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "a failed fetch writes nothing"
    );
    assert!(!state.shutdown.is_triggered(), "no shutdown");
    assert!(
        !s4_lock_path(&state).exists(),
        "the fetch does not take `gateway.lock`"
    );
}

/// While the kill switch is on, the fetch makes NO connection: 403 `KillSwitch` and one record
/// `KILL_SWITCH_ACTIVE` with the `action` of the route. That holds for a kill switch switched on in
/// the daemon and for one that is on only in its signed file, which the route reloads first.
///
/// The counterpart: with the kill switch off the same request does connect.
///
/// Fixture trap: the destination is a local port that never accepts (`test_support::silent_port`),
/// so a connection is in its queue afterwards; the deadline for reading, 1 s, ends the counterpart.
#[test]
fn admin_provider_pin_fetch_makes_no_connection_while_the_kill_switch_is_on() {
    let fetch = |state: &Arc<ProxyState>| {
        let bearer = set_lease(state, S3_TOKEN);
        s3_request(
            state,
            "POST",
            "/admin/providers/pin/fetch",
            &[("Authorization", &bearer)],
            br#"{"name":"anthropic"}"#,
        )
    };
    let denied = ("PROXY_REQUEST_DENY", "KILL_SWITCH_ACTIVE");
    let reloaded = ("KILL_SWITCH_RELOAD", "FILE_ACTIVATED");
    for only_in_the_file in [false, true] {
        let (target, port) = crate::test_support::silent_port();
        let state = s4_state(&s5_local_policy(port));
        if only_in_the_file {
            let file = |name: &str| state.audit_path.with_file_name(name);
            crate::kill_switch::save_signed_state(
                &file(crate::cli_util::KILL_SWITCH_FILE),
                &file(crate::cli_util::KILL_SWITCH_SIG_FILE),
                true,
                1,
                &admin_signing_key(),
            )
            .expect("fixture: the signed state");
            assert!(!state.kill_switch.is_active(), "fixture: only in the file");
        } else {
            state.kill_switch.force_active(true);
        }
        let files_before = s4_files(&state);
        let before = record_codes(&state).len();

        let resp = fetch(&state);
        assert_eq!(resp.status, 403, "{only_in_the_file}: {}", resp.json());
        assert_eq!(
            resp.json(),
            serde_json::json!({
                "status": "denied", "reason_code": "KillSwitch", "detail": "kill switch is active"
            }),
            "only in the file: {only_in_the_file}"
        );
        crate::test_support::assert_no_connection(&target, "an active kill switch");

        let expected = if only_in_the_file {
            vec![reloaded, denied]
        } else {
            vec![denied]
        };
        let booked = record_codes(&state).split_off(before);
        let booked: Vec<(&str, &str)> = booked
            .iter()
            .map(|(kind, reason)| (kind.as_str(), reason.as_str()))
            .collect();
        assert_eq!(booked, expected, "only in the file: {only_in_the_file}");
        let audit = state.audit.lock().unwrap();
        let last = audit.records().last().expect("the record of the denial");
        assert_eq!(
            (last.action.as_str(), last.detail.as_str()),
            ("provider.pin_fetch", "kill switch is active")
        );
        drop(audit);
        assert_eq!(s4_files(&state), files_before, "no file changes");
        assert!(!state.shutdown.is_triggered(), "the daemon goes on");
    }

    let (target, port) = crate::test_support::silent_port();
    let state = s4_state(&s5_local_policy(port));
    let resp = fetch(&state);
    assert_eq!(resp.status, 502, "counterpart: {}", resp.json());
    target
        .accept()
        .expect("counterpart: with the kill switch off the fetch connects");
}

/// `POST /admin/providers/pin` writes the fingerprint into the policy, in lower case even if the
/// operator sends it in upper case, and anchors the new policy BEFORE the answer.
///
/// ⛔ The cell looks at FOUR PLACES: the FILE; the hash in the answer, which is that of the written
/// file; the chain on DISK (kind, action, `SESSION_UPDATE`, id of the operator, detail, hash); and
/// the policy IN FORCE, which stays as it is, since anchored does not mean in force
/// (`POLICY_SPEC` §3.3).
///
/// The config does not change either, the backup is gone, and there is exactly one record more.
#[test]
fn admin_provider_pin_writes_the_pin_and_persists_the_anchor() {
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let active_before = state.active().checked.checked_policy().hash().to_owned();
    let before = state.audit.lock().unwrap().len();
    let (config_before, _) = s4_files(&state);
    let upper = "AB".repeat(32);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"anthropic","fingerprint":"{upper}","replace":false}}"#).as_bytes(),
    );
    let body = admin_ok_body(&resp, "pin");
    assert_eq!(body["pin"], "added", "{body}");
    assert_eq!(body["reload_required"], true, "{body}");
    assert_eq!(body["warnings"], serde_json::json!([]), "{body}");

    // The file: exactly one value, in lower case.
    assert_eq!(s5_pins_on_disk(&state), vec![s5_fp()]);
    // The hash in the answer is that of the WRITTEN file.
    let (config_after, policy_json) = s4_files(&state);
    assert_eq!(
        config_after, config_before,
        "`pin` does not touch the config"
    );
    let file_hash = crate::policy::policy_hash(&policy_json).expect("hash of the file");
    assert_eq!(body["policy_hash"], file_hash.as_str(), "{body}");
    // The anchor is on DISK.
    let disk = s3_chain_on_disk(&state);
    let last = disk.records().last().expect("one record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.reason_code.as_str(),
            last.subject_id.as_str(),
            last.detail.as_str(),
            last.policy_hash.as_str(),
        ),
        (
            "POLICY_UPDATED",
            "gateway.pin",
            "SESSION_UPDATE",
            format!("uid:{}", own_uid()).as_str(),
            "cert_pin_added=anthropic",
            file_hash.as_str(),
        ),
        "the anchor MUST be on the disk before the answer"
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before + 1,
        "exactly one record: the anchor"
    );
    // The policy in force stays: anchored does not mean in force.
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        active_before,
        "anchored is not in force"
    );
    assert!(
        !s5_policy_backup(&state).exists(),
        "the backup is removed after the success"
    );
}

/// If the chain on disk cannot be merged, `POST /admin/providers/pin` answers 503 `AuditFailure`
/// with the sentence of the merge and writes no file. The cause is in one line at the output of the
/// daemon.
#[test]
fn admin_provider_pin_fails_closed_when_the_chain_is_not_mergeable() {
    let (state, seen) = state_seeing_each_line(|| {
        Arc::try_unwrap(s4_state(&s5_unpinned_policy()))
            .ok()
            .expect("fixture: the state has one owner")
    });
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            "ab".repeat(32)
        )
        .as_bytes(),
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

/// The same value a second time, in upper case: 200 `already_pinned` WITHOUT a record and WITHOUT
/// writing, since a new anchor for the same content would say nothing; the CLI says "nothing to do"
/// for it.
///
/// `reload_required` is `true`, since the policy in force is not the one in the file.
#[test]
fn admin_provider_pin_is_a_noop_for_an_already_pinned_value() {
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let first = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            s5_fp()
        )
        .as_bytes(),
    );
    assert_eq!(
        admin_ok_body(&first, "first pin")["pin"],
        "added",
        "FIXTURE CHECKS ITSELF: the first call MUST write"
    );
    let files_after_first = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let disk_before = s3_chain_on_disk(&state).len();

    let second = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            "AB".repeat(32)
        )
        .as_bytes(),
    );
    let body = admin_ok_body(&second, "second pin");
    assert_eq!(body["pin"], "already_pinned", "{body}");
    assert_eq!(
        body["reload_required"], true,
        "the state in force has the value only after the reload: {body}"
    );
    assert!(
        body["policy_hash"].is_null(),
        "no new state, no hash: {body}"
    );
    assert_eq!(s4_files(&state), files_after_first, "byte-identical");
    assert_eq!(
        s5_pins_on_disk(&state),
        vec![s5_fp()],
        "still exactly one value"
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
    assert_eq!(
        s3_chain_on_disk(&state).len(),
        disk_before,
        "nothing on the disk"
    );
}

/// `"replace": true` only leaves the new value in the entry, in lower case, even if it was there
/// next to others already, first or last. It is booked as `cert_pin_replaced`, with exactly one
/// record that has the hash of the written file.
#[test]
fn admin_provider_pin_replace_leaves_only_the_new_value_and_books_it() {
    let old = "cd".repeat(32);
    for start in [
        vec![old.clone(), "ef".repeat(32)],
        vec![s5_fp(), old.clone()],
        vec![old, s5_fp()],
    ] {
        let mut policy = s5_unpinned_policy();
        policy
            .network
            .allowlist
            .iter_mut()
            .find(|e| e.id == "allow_anthropic")
            .expect("fixture: allow_anthropic")
            .cert_fingerprints = start.clone();
        let state = s4_state(&policy);
        let bearer = set_lease(&state, S3_TOKEN);
        assert_eq!(s5_pins_on_disk(&state), start, "fixture: the initial state");
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/pin",
            &[("Authorization", &bearer)],
            format!(
                r#"{{"name":"anthropic","fingerprint":"{}","replace":true}}"#,
                "AB".repeat(32)
            )
            .as_bytes(),
        );
        let body = admin_ok_body(&resp, "pin");
        assert_eq!(body["pin"], "replaced", "{start:?}: {body}");
        assert_eq!(s5_pins_on_disk(&state), vec![s5_fp()], "{start:?}");
        let (_, policy_json) = s4_files(&state);
        let file_hash = crate::policy::policy_hash(&policy_json).expect("hash of the file");
        let disk = s3_chain_on_disk(&state);
        let last = disk.records().last().expect("one record");
        assert_eq!(
            (
                last.action.as_str(),
                last.detail.as_str(),
                last.policy_hash.as_str()
            ),
            (
                "gateway.pin",
                "cert_pin_replaced=anthropic",
                file_hash.as_str()
            ),
            "{start:?}"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before + 1,
            "{start:?}: exactly one record"
        );
    }
}

/// If the value is the only one already, `"replace": true` does nothing: `already_pinned`, no
/// record, and the files as they were.
#[test]
fn admin_provider_pin_replace_is_a_noop_when_the_value_stands_alone() {
    let state = s4_state(&s5_pinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    assert_eq!(
        s5_pins_on_disk(&state),
        vec![s5_fp()],
        "fixture: only the value"
    );
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":true}}"#,
            "AB".repeat(32)
        )
        .as_bytes(),
    );
    let body = admin_ok_body(&resp, "pin");
    assert_eq!(body["pin"], "already_pinned", "{body}");
    assert_eq!(s4_files(&state), files_before, "byte-identical");
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}

/// `replace` must be in the body as `true` or `false`. If it is missing, is anything else, or is
/// there twice, the route answers 400 with the form of the body, books exactly one record
/// `INVALID_JSON` with the same text, and writes nothing. So a client that forgets the field does
/// not silently add a pin.
///
/// The counterpart: the same body with `false` adds it.
#[test]
fn admin_provider_pin_requires_replace_as_a_bool() {
    const BODY_SHAPE: &str =
        r#"provider body must be {"name": ..., "fingerprint": ..., "replace": true|false}"#;
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let fp = s5_fp();
    let pin = |body: &str| {
        s3_request(
            &state,
            "POST",
            "/admin/providers/pin",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        )
    };
    for body in [
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}"}}"#),
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":"yes"}}"#),
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":"true"}}"#),
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":null}}"#),
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":1}}"#),
        format!(r#"{{"name":"anthropic","fingerprint":"{fp}","replace":false,"replace":true}}"#),
    ] {
        let before = state.audit.lock().unwrap().len();
        let resp = pin(&body);
        assert_eq!(
            resp.status,
            400,
            "{body}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(resp.json()["detail"], BODY_SHAPE, "{body}");
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{body}: exactly one record");
        let last = audit.records().last().expect("the record of the rejection");
        assert_eq!(
            (
                last.event_kind.as_str(),
                last.reason_code.as_str(),
                last.action.as_str(),
                last.detail.as_str()
            ),
            (
                "PROXY_REQUEST_DENY",
                "INVALID_JSON",
                "provider.pin",
                BODY_SHAPE
            ),
            "{body}"
        );
    }
    assert_eq!(s4_files(&state), files_before, "nothing written");
    let resp = pin(&format!(
        r#"{{"name":"anthropic","fingerprint":"{fp}","replace":false}}"#
    ));
    assert_eq!(admin_ok_body(&resp, "pin")["pin"], "added", "control");
    assert_eq!(
        s5_pins_on_disk(&state),
        vec![s5_fp()],
        "control: the value is there"
    );
}

/// If the policy IN FORCE has the value already, since it is the confirmed file, `pin` answers
/// `already_pinned` with `reload_required: false`: a reload would change nothing.
///
/// The fixture checks itself: the hash of the policy in force is that of the file.
#[test]
fn admin_provider_pin_needs_no_reload_when_the_active_policy_carries_the_value() {
    let mut owned = Arc::try_unwrap(s4_state(&s5_pinned_policy()))
        .ok()
        .expect("fixture: the state has one owner");
    active_mut(&mut owned).checked = crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
        test_config(),
        crate::test_support::checked_policy(&s5_pinned_policy()),
    );
    let state = Arc::new(owned);
    let (_, policy_json) = s4_files(&state);
    assert_eq!(
        state.active().checked.checked_policy().hash(),
        crate::policy::policy_hash(&policy_json).expect("fixture: the file hashes"),
        "FIXTURE CHECKS ITSELF: the state in force is the file"
    );
    let bearer = set_lease(&state, S3_TOKEN);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            s5_fp()
        )
        .as_bytes(),
    );
    assert_eq!(
        admin_ok_body(&resp, "pin"),
        serde_json::json!({ "pin": "already_pinned", "reload_required": false })
    );
}

/// If the policy in force has the value already, setting the pin (`already_pinned`) removes the
/// note of its provider; the note of another one stays.
///
/// The fixture checks itself: before that both notes are there.
#[test]
fn admin_provider_pin_clears_the_note_of_its_service_when_the_value_already_stands() {
    use crate::proxy::PinSeen;
    let mut owned = Arc::try_unwrap(s4_state(&s5_pinned_policy()))
        .ok()
        .expect("fixture: the state has one owner");
    active_mut(&mut owned).checked = crate::cli_util::ConsistentConfigPolicy::assumed_for_test(
        test_config(),
        crate::test_support::checked_policy(&s5_pinned_policy()),
    );
    let state = Arc::new(owned);
    let hash = state.active().checked.checked_policy().hash().to_owned();
    for provider in ["anthropic", "example-ai"] {
        state
            .admin
            .note_pin(provider, (0, &hash), PinSeen::Mismatch);
    }
    let noted = || state.admin.certificates_changed_under(&hash);
    assert_eq!(
        noted(),
        ["anthropic", "example-ai"],
        "FIXTURE CHECKS ITSELF: both notes"
    );
    let bearer = set_lease(&state, S3_TOKEN);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            s5_fp()
        )
        .as_bytes(),
    );
    assert_eq!(
        admin_ok_body(&resp, "pin"),
        serde_json::json!({ "pin": "already_pinned", "reload_required": false })
    );
    assert_eq!(
        noted(),
        ["example-ai"],
        "only the note of the service that was pinned goes"
    );
}

/// If setting the pin writes (`added` or `replaced`), the note of its provider is removed at once:
/// the policy in force and its hash are still the old ones, so it is not a reload that hides it.
#[test]
fn admin_provider_pin_clears_the_note_of_its_service_when_it_writes() {
    use crate::proxy::PinSeen;
    let other = "cd".repeat(32);
    for (policy, fingerprint, replace, word) in [
        (s5_unpinned_policy(), s5_fp(), false, "added"),
        (s5_pinned_policy(), other, true, "replaced"),
    ] {
        let state = s4_state(&policy);
        let hash = state.active().checked.checked_policy().hash().to_owned();
        state
            .admin
            .note_pin("anthropic", (0, &hash), PinSeen::Mismatch);
        let noted = || state.admin.certificates_changed_under(&hash);
        assert_eq!(noted(), ["anthropic"], "{word}: FIXTURE CHECKS ITSELF");
        let bearer = set_lease(&state, S3_TOKEN);

        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/pin",
            &[("Authorization", &bearer)],
            format!(r#"{{"name":"anthropic","fingerprint":"{fingerprint}","replace":{replace}}}"#)
                .as_bytes(),
        );
        assert_eq!(admin_ok_body(&resp, "pin")["pin"], word);
        assert_eq!(
            state.active().checked.checked_policy().hash(),
            hash,
            "{word}: FIXTURE CHECKS ITSELF: no reload"
        );
        assert!(noted().is_empty(), "{word}: the note goes");
    }
}

/// If setting the pin does not succeed, without a session (403) or at the anchor after the file was
/// written (500 `ANCHOR_FAILED`), the note of its provider stays.
#[test]
fn admin_provider_pin_leaves_the_note_when_it_does_not_succeed() {
    use crate::proxy::PinSeen;
    let body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let noted = |state: &ProxyState| {
        let hash = state.active().checked.checked_policy().hash().to_owned();
        state.admin.certificates_changed_under(&hash)
    };
    let note = |state: &ProxyState| {
        let hash = state.active().checked.checked_policy().hash().to_owned();
        state
            .admin
            .note_pin("anthropic", (0, &hash), PinSeen::Mismatch);
    };

    let state = s4_state(&s5_unpinned_policy());
    note(&state);
    let resp = s3_request(&state, "POST", "/admin/providers/pin", &[], body.as_bytes());
    assert_eq!(resp.status, 403, "without a session: {}", resp.json());
    assert_eq!(noted(&state), ["anthropic"], "without a session");

    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s5-unrelated");
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    note(&state);
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        body.as_bytes(),
    );
    assert_eq!(resp.status, 500, "at the anchor: {}", resp.json());
    let v = resp.json();
    assert_eq!(
        v["detail"], ANCHOR_AT_THE_MAXIMUM,
        "FIXTURE CHECKS ITSELF: the file had been written"
    );
    assert_eq!(noted(&state), ["anthropic"], "at the anchor");
}

/// If someone else holds `gateway.lock`, `pin` answers 409 `GatewayLockHeld` AT ONCE, with a record
/// `GATEWAY_LOCK_HELD`: the daemon never waits for another process.
///
/// `pin/fetch` gets as far as the egress all the same (502): it writes nothing and does NOT take
/// the lock.
#[test]
fn admin_provider_pin_is_409_while_the_lock_is_held_and_fetch_does_not_take_it() {
    let state = s4_state(&s5_unresolvable_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(s4_lock_path(&state))
        .expect("fixture: create gateway.lock");
    holder.lock().expect("fixture: a foreign holder");
    let before = state.audit.lock().unwrap().len();
    let files_before = s4_files(&state);

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let pin_state = Arc::clone(&state);
    let pin_bearer = bearer.clone();
    let pin_body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    )
    .into_bytes();
    std::thread::spawn(move || {
        done_tx
            .send(s3_request(
                &pin_state,
                "POST",
                "/admin/providers/pin",
                &[("Authorization", &pin_bearer)],
                &pin_body,
            ))
            .expect("the cell waits");
    });
    let resp = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("HANG: pin waits for the foreign lock holder instead of answering 409");
    assert_eq!(
        resp.status,
        409,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "GatewayLockHeld", "{v}");
    assert_eq!(v["detail"], "gateway lock held by another operation", "{v}");
    {
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY");
        assert_eq!(last.reason_code, "GATEWAY_LOCK_HELD");
        assert_eq!(last.detail, "gateway lock held by another operation");
        assert_eq!(last.action, "provider.pin");
    }
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );

    let fetch = s3_request(
        &state,
        "POST",
        "/admin/providers/pin/fetch",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    assert_eq!(
        fetch.status,
        502,
        "the fetch does not take the lock: {}",
        String::from_utf8_lossy(&fetch.body)
    );
    drop(holder);
}

/// If the chain at its ABSOLUTE maximum does not take the anchor, which there holds for the kinds
/// without a cap too, the file is written already and is undone: 500 with `(ANCHOR_FAILED)` at the
/// end, the file as before, and the backup gone.
///
/// Neither the anchor nor a record about the undoing is on disk, as both meet the same maximum.
/// There is no kill switch.
///
/// ⛔ How it fails: the counter survives the merge, since `s3_set` has saved before, and memory and
/// disk are the same, as in
/// `admin_provider_remove_names_the_rollback_reason_when_the_anchor_fails`.
#[test]
fn admin_provider_pin_names_the_rollback_reason_when_the_anchor_fails() {
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s5-unrelated");
    let files_before = s4_files(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin",
        &[("Authorization", &bearer)],
        format!(
            r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
            s5_fp()
        )
        .as_bytes(),
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail, ANCHOR_AT_THE_MAXIMUM,
        "the stage AND the reason of the rollback"
    );
    assert_eq!(s4_files(&state), files_before, "the file is rolled back");
    assert!(
        s5_pins_on_disk(&state).is_empty(),
        "after the rollback the file has no pin"
    );
    assert!(
        !s5_policy_backup(&state).exists(),
        "the rollback uses up the backup"
    );
    let kinds: Vec<String> = s3_chain_on_disk(&state)
        .records()
        .iter()
        .map(|r| r.event_kind.clone())
        .collect();
    assert!(
        !kinds.iter().any(|k| k == "POLICY_UPDATED")
            && !kinds.iter().any(|k| k == "PROVIDER_ROLLBACK"),
        "at the maximum neither an anchor nor a record of the rollback gets onto the disk: \
         {kinds:?}"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "nothing new in RAM: the save at the end of the connection triggers no shutdown"
    );
}

/// As `admin_provider_add_leaves_no_open_descriptors_over_repetition`, for `pin`: however often the
/// route runs, it leaves NO descriptor open, neither of `gateway.lock` nor of the policy or its
/// backup.
///
/// Each round puts the policy without a pin back, so that each of them WRITES; with
/// `already_pinned` it would not, and the cell checks for `added`.
///
/// ⛔ LIMIT: the cell counts DESCRIPTORS and neither the memory nor threads, of which the route
/// starts none.
#[test]
fn admin_provider_pin_leaves_no_open_descriptors_over_repetition() {
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let dir = state
        .audit_path
        .parent()
        .expect("fixture: audit path has a parent")
        .to_path_buf();
    let policy_snapshot =
        std::fs::read(dir.join(crate::cli_util::POLICY_FILE)).expect("fixture: policy.json");
    let body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );

    // The policy that was put back is confirmed, as an operator would do: the operation only starts
    // from the policy that is anchored.
    let restore = |i: usize| {
        std::fs::write(dir.join(crate::cli_util::POLICY_FILE), &policy_snapshot)
            .unwrap_or_else(|e| panic!("run {i}: set the policy back: {e}"));
        s4_anchor_policy_file(&state);
    };
    let pin_once = |i: usize| {
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/pin",
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        let v = admin_ok_body(&resp, &format!("run {i}"));
        assert_eq!(
            v["pin"], "added",
            "run {i}: every run MUST go the way that writes: {v}"
        );
    };

    pin_once(0);
    assert!(
        s4_lock_path(&state).is_file(),
        "FIXTURE CHECKS ITSELF: the first run MUST create the lock file"
    );
    let before = descriptors_into(&dir);
    assert_eq!(
        before, 0,
        "FIXTURE CHECKS ITSELF: after a finished run the state holds NO descriptor into its \
         directory"
    );
    for i in 1..=20 {
        restore(i);
        pin_once(i);
    }
    let after = descriptors_into(&dir);
    assert_eq!(
        after, 0,
        "twenty pins must leave no descriptor into this directory behind (lock file, policy, \
         backup)"
    );
}

/// If the records of the fetch cannot be saved, the daemon gives NO value: 503 `AuditFailure` with
/// the sentence of the saving, and stage 4 of I-3 stops the daemon. Otherwise it would answer about
/// a connection that is in no chain.
///
/// How it fails: the file of the audit is read-only, as in
/// `admin_policy_confirm_stops_the_daemon_when_the_anchor_cannot_be_persisted`. Memory and disk are
/// the same before, so that only the records of the fetch are to be written.
#[test]
fn admin_provider_pin_fetch_answers_503_when_the_records_cannot_be_persisted() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid() has no preconditions and cannot fail.
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "fixture: a permission-based persist failure needs a non-root test user"
    );
    let state = s4_state(&s5_unresolvable_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    state
        .audit
        .lock()
        .unwrap()
        .save_to_file(&state.audit_path)
        .expect("fixture: RAM == Platte");
    let disk_before = s3_chain_on_disk(&state).len();
    assert!(!state.shutdown.is_triggered(), "fixture: flag starts false");
    std::fs::set_permissions(&state.audit_path, std::fs::Permissions::from_mode(0o400))
        .expect("fixture: read-only audit file");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin/fetch",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    // The file can be written again BEFORE any check can fail, so that nothing read-only is left
    // behind.
    std::fs::set_permissions(&state.audit_path, std::fs::Permissions::from_mode(0o600))
        .expect("fixture: restore permissions");
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "AuditFailure", "{v}");
    assert_eq!(v["detail"], "audit persist failed", "{v}");
    assert!(v["body"].is_null(), "no value without the disk: {v}");
    assert!(
        state.shutdown.is_triggered(),
        "an error of the save is stage 4: the daemon stops"
    );
    assert_eq!(
        s3_chain_on_disk(&state).len(),
        disk_before,
        "nothing arrived on the disk: the answer promises nothing"
    );
}

/// If the records of the fetch cannot be appended to the chain, the daemon answers 503
/// `AuditFailure` with the sentence of the appending, and stage 4 of I-3 stops it. The CRITICAL
/// line names place and cause. Here the chain is wedged and takes no record, as in
/// `tunnel_open_merge_audit_error_responds_audit_failure`.
///
/// Without a peer for TLS the fetch itself fails, so there is no value here.
///
/// Fixture trap: the chain is wedged only while the fetch runs. The cell accepts its connection at
/// a local port, wedges the chain and closes. If the chain were wedged before, the request would
/// end at the merge.
///
/// The deadline of 30 s for reading keeps the fetch waiting until then: it ends since the
/// connection is closed and not at the deadline.
#[test]
fn admin_provider_pin_fetch_stops_the_daemon_when_the_records_cannot_be_merged() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: a local port");
    let port = listener.local_addr().expect("fixture: its address").port();
    listener
        .set_nonblocking(true)
        .expect("fixture: the accept polls");
    let mut policy = s5_local_policy(port);
    policy.network.transport = Some(crate::policy_schema::Transport {
        connect_timeout_ms: 1000,
        read_timeout_ms: 30_000,
    });
    let (state, seen) = state_seeing_each_line(|| {
        Arc::try_unwrap(s4_state(&policy))
            .ok()
            .expect("fixture: the state has one owner")
    });
    let bearer = set_lease(&state, S3_TOKEN);
    let before = {
        let mut audit = state.audit.lock().unwrap();
        audit
            .save_to_file(&state.audit_path)
            .expect("fixture: RAM == Platte");
        audit.len()
    };
    let disk_before = s3_chain_on_disk(&state).len();

    let fetch_state = Arc::clone(&state);
    let fetch = std::thread::spawn(move || {
        s3_request(
            &fetch_state,
            "POST",
            "/admin/providers/pin/fetch",
            &[("Authorization", &bearer)],
            br#"{"name":"anthropic"}"#,
        )
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let connection = loop {
        match listener.accept() {
            Ok((connection, _)) => break connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline && !fetch.is_finished(),
                    "the fetch must connect to the local port"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("fixture: accept: {e}"),
        }
    };
    state.audit.lock().unwrap().set_rotation_wedged_for_test();
    drop(connection);
    let resp = fetch.join().expect("the fetch answers");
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
        "an error of the merge is stage 4: the daemon stops"
    );
    assert_eq!(
        stderr_lines_with(&seen, "CRITICAL: audit append failed"),
        [
            "CRITICAL: audit append failed (temp-audit merge (pin fetch)) — shutting down: \
          I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
        ]
    );
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before,
        "the wedged chain accepts nothing"
    );
    assert_eq!(
        s3_chain_on_disk(&state).len(),
        disk_before,
        "nothing arrived on the disk"
    );
}

/// If the chain on disk cannot be merged, `POST /admin/providers/pin/fetch` answers 503
/// `AuditFailure` with the sentence of the merge WITHOUT connecting, since the policy is checked
/// against the merged chain first, and changes no file. The cause is in one line at the output of
/// the daemon.
///
/// Fixture trap: the destination is a local port that never accepts (`test_support::silent_port`),
/// so a connection would be in its queue afterwards.
#[test]
fn admin_provider_pin_fetch_fails_closed_when_the_chain_is_not_mergeable() {
    let (target, port) = crate::test_support::silent_port();
    let (state, seen) = state_seeing_each_line(|| {
        Arc::try_unwrap(s4_state(&s5_local_policy(port)))
            .ok()
            .expect("fixture: the state has one owner")
    });
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/pin/fetch",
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
    assert!(
        state
            .audit
            .lock()
            .unwrap()
            .records()
            .iter()
            .all(|r| !r.event_kind.starts_with("NET_EGRESS")),
        "no fetch without a merged chain"
    );
    crate::test_support::assert_no_connection(&target, "a chain that cannot be merged");
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert_eq!(
        stderr_lines_with(&seen, "error: audit chain merge"),
        [format!(
            "error: audit chain merge did not complete: {}",
            premerge_cause(&state.audit_path)
        )]
    );
}
