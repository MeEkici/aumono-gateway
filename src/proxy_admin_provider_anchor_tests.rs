//! `/admin/providers/add`, `remove`, `pin` and `pin/fetch` as module tests, with a policy that is
//! not the one confirmed last or with a chain whose anchor cannot be read: each answers 403 or 500,
//! no file changes, and the fetch does not connect. Included via `#[path]` in
//! `proxy_admin_ops_tests.rs` (`mod provider_anchor`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- An operation on a provider starts from the ANCHORED policy --
//
// Such an operation anchors its new state (`POLICY_UPDATED`). If the policy it has read were not
// the one confirmed last, it would anchor a change by someone else too (`POLICY_SPEC` §3.4). The
// cells look at the disk and at the chain on it, not only at the memory.

/// Sends a request in a thread of its own with a deadline: if the handler got stuck at a lock, such
/// as when it books while it holds the mutex of the chain, the cell FAILS instead of waiting for
/// ever.
fn s4_request_within(
    state: &Arc<ProxyState>,
    path: &'static str,
    bearer: &str,
    body: &[u8],
) -> (u16, serde_json::Value, String) {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_state = Arc::clone(state);
    let worker_bearer = bearer.to_string();
    let worker_body = body.to_vec();
    let handle = std::thread::spawn(move || {
        let resp = s3_request(
            &worker_state,
            "POST",
            path,
            &[("Authorization", &worker_bearer)],
            &worker_body,
        );
        let text = String::from_utf8_lossy(&resp.body).to_string();
        tx.send((resp.status, resp.json(), text))
            .expect("the cell waits");
    });
    let answer = match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(answer) => answer,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("{path}: no answer within 30 s: the handler hangs")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("{path}: the handler thread ended without an answer")
        }
    };
    handle.join().expect("worker thread");
    answer
}

/// `POST /admin/providers/add|remove|pin` refuse a policy that is NOT the one confirmed last: the
/// file was changed after the anchoring ("does not match the last confirmed one"), or the chain has
/// no anchor ("no policy anchor in the audit chain"). The answer is 403 `ProviderOpRejected` with
/// exactly one record `PROVIDER_OP_REJECTED` and the `action` of the route.
///
/// Both files stay as they are, there is no `POLICY_UPDATED` on disk, with `add` no secret in the
/// store, `gateway.lock` is free after that, and there is no kill switch. Without this check each
/// of the three would anchor the change by someone else, and the operator only sees the preview
/// about the provider.
#[test]
fn admin_provider_ops_reject_an_unanchored_policy_file() {
    let pin_body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let add_body = br#"{"name":"anthropic","api_key":"sk-v2-fixture"}"#;
    // The state for each operation: anchored, as after `init` or `confirm`, or with an empty chain.
    type Setup = fn(bool) -> Arc<ProxyState>;
    let ops: [(&'static str, &'static str, Setup, &[u8]); 3] = [
        (
            "/admin/providers/add",
            "provider.add",
            |anchored| {
                if anchored {
                    s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config())
                } else {
                    s4_unanchored_state(&s4b_init_form_policy(), &s4b_no_provider_config())
                }
            },
            add_body,
        ),
        (
            "/admin/providers/remove",
            "provider.remove",
            |anchored| {
                if anchored {
                    s4_state(&s1_add_form_policy())
                } else {
                    s4_unanchored_state(&s1_add_form_policy(), &test_config())
                }
            },
            br#"{"name":"anthropic"}"#,
        ),
        (
            "/admin/providers/pin",
            "provider.pin",
            |anchored| {
                if anchored {
                    s4_state(&s5_unpinned_policy())
                } else {
                    s4_unanchored_state(&s5_unpinned_policy(), &test_config())
                }
            },
            pin_body.as_bytes(),
        ),
    ];
    for (path, action, setup, body) in ops {
        for (variant, anchored) in [
            ("file changed after the anchoring", true),
            ("chain without an anchor", false),
        ] {
            let state = setup(anchored);
            let refused = s4_unconfirmed(&state, anchored);
            let bearer = set_lease(&state, S3_TOKEN);
            let files_before = s4_files(&state);
            let before = state.audit.lock().unwrap().len();
            let updates_before = s3_chain_on_disk(&state)
                .records()
                .iter()
                .filter(|r| r.event_kind == "POLICY_UPDATED")
                .count();

            let (status, v, text) = s4_request_within(&state, path, &bearer, body);
            assert_eq!(status, 403, "{path} {variant}: body: {text}");
            assert_eq!(v["status"], "denied", "{path} {variant}: {v}");
            assert_eq!(
                v["reason_code"], "ProviderOpRejected",
                "{path} {variant}: {v}"
            );
            let detail = v["detail"].as_str().expect("detail");
            assert_eq!(
                detail, refused,
                "{path} {variant}: the reason of the boundary"
            );

            {
                let audit = state.audit.lock().unwrap();
                assert_eq!(
                    audit.len(),
                    before + 1,
                    "{path} {variant}: exactly one deny record"
                );
                let last = audit.records().last().expect("deny record");
                assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path} {variant}");
                assert_eq!(last.reason_code, "PROVIDER_OP_REJECTED", "{path} {variant}");
                assert_eq!(last.action, action, "{path} {variant}");
            }
            assert_eq!(
                s4_files(&state),
                files_before,
                "{path} {variant}: config and policy are byte-identical"
            );
            assert_eq!(
                s3_chain_on_disk(&state)
                    .records()
                    .iter()
                    .filter(|r| r.event_kind == "POLICY_UPDATED")
                    .count(),
                updates_before,
                "{path} {variant}: no anchor for the state that is not confirmed on the disk"
            );
            if path == "/admin/providers/add" {
                assert!(
                    !s4b_secret_file(&state).exists(),
                    "{path} {variant}: the key must never have reached the store"
                );
            }
            let dir = state.admin.state_dir.clone();
            assert!(
                matches!(
                    crate::cli_provider::try_acquire_gateway_lock(&dir),
                    Ok(Some(_))
                ),
                "{path} {variant}: `gateway.lock` MUST be free after the rejection"
            );
            assert!(
                !state.shutdown.is_triggered(),
                "{path} {variant}: no shutdown"
            );
        }
    }
}

/// `POST /admin/providers/pin/fetch` refuses a policy that is NOT the one confirmed last, whether
/// the file was changed or the chain has no anchor, BEFORE it connects: 403 `ProviderOpRejected`
/// with exactly one record `PROVIDER_OP_REJECTED` and `provider.pin_fetch`, no `NET_EGRESS_*` in
/// memory or on disk, both files as they were, no kill switch, and no connection at the
/// destination. Without this check the daemon would connect to a destination that only the
/// unconfirmed file names.
///
/// Fixture trap: the destination is a local port that never accepts (`test_support::silent_port`),
/// so a connection would be in its queue afterwards. A fetch before the check would wait there
/// until its deadline for reading (1 s, see `s5_local_policy`).
#[test]
fn admin_provider_pin_fetch_rejects_an_unanchored_policy_file_before_any_connection() {
    let (target, port) = crate::test_support::silent_port();
    let policy = s5_local_policy(port);
    for (variant, anchored) in [
        ("file changed after the anchoring", true),
        ("chain without an anchor", false),
    ] {
        let state = if anchored {
            s4_state(&policy)
        } else {
            s4_unanchored_state(&policy, &test_config())
        };
        let refused = s4_unconfirmed(&state, anchored);
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();
        let disk_before = s3_chain_on_disk(&state).len();

        let (status, v, text) = s4_request_within(
            &state,
            "/admin/providers/pin/fetch",
            &bearer,
            br#"{"name":"anthropic"}"#,
        );
        assert_eq!(status, 403, "{variant}: body: {text}");
        assert_eq!(v["status"], "denied", "{variant}: {v}");
        assert_eq!(v["reason_code"], "ProviderOpRejected", "{variant}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(detail, refused, "{variant}: the reason of the boundary");
        {
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{variant}: exactly one deny record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(
                (
                    last.event_kind.as_str(),
                    last.reason_code.as_str(),
                    last.action.as_str()
                ),
                (
                    "PROXY_REQUEST_DENY",
                    "PROVIDER_OP_REJECTED",
                    "provider.pin_fetch"
                ),
                "{variant}"
            );
        }
        assert!(
            !s3_chain_on_disk(&state)
                .records()
                .iter()
                .skip(disk_before)
                .any(|r| r.event_kind.starts_with("NET_EGRESS")),
            "{variant}: no fetch on the disk"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{variant}: config and policy are byte-identical"
        );
        assert!(!state.shutdown.is_triggered(), "{variant}: no shutdown");
        crate::test_support::assert_no_connection(&target, variant);
    }
}

/// `POST /admin/providers/add|remove|pin|pin/fetch`: if the anchor cannot be derived, here since a
/// pivot of a rotation with a broken `detail` follows it, that is a failure (500
/// `ProviderOpFailed`) with the message of the check and without a record. Both files stay as they
/// are, with `add` there is no secret in the store, there is no kill switch, and the fetch does not
/// connect.
///
/// Fixture trap: the destination of the fetch is a local port that never accepts
/// (`test_support::silent_port`).
#[test]
fn admin_provider_ops_report_an_unreadable_anchor_as_a_failure() {
    let (target, port) = crate::test_support::silent_port();
    let pin_body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    let ops: [(&'static str, Arc<ProxyState>, &[u8]); 4] = [
        (
            "/admin/providers/add",
            s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config()),
            br#"{"name":"anthropic","api_key":"sk-v2-fixture"}"#,
        ),
        (
            "/admin/providers/remove",
            s4_state(&s1_add_form_policy()),
            br#"{"name":"anthropic"}"#,
        ),
        (
            "/admin/providers/pin",
            s4_state(&s5_unpinned_policy()),
            pin_body.as_bytes(),
        ),
        (
            "/admin/providers/pin/fetch",
            s4_state(&s5_local_policy(port)),
            br#"{"name":"anthropic"}"#,
        ),
    ];
    for (path, state, body) in ops {
        let bearer = set_lease(&state, S3_TOKEN);
        state
            .audit
            .lock()
            .unwrap()
            .append(&admin_test_event(
                crate::audit::EventKind::AuditRotationPivot,
                "garbage",
            ))
            .expect("fixture: pivot record");
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let (status, v, text) = s4_request_within(&state, path, &bearer, body);
        assert_eq!(status, 500, "{path}: body: {text}");
        assert_eq!(v["reason_code"], "ProviderOpFailed", "{path}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(
            detail,
            anchor_unreadable("garbage"),
            "{path}: the message of the boundary"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
        assert_eq!(
            s4_files(&state),
            files_before,
            "{path}: config and policy are byte-identical"
        );
        if path == "/admin/providers/add" {
            assert!(
                !s4b_secret_file(&state).exists(),
                "{path}: the key must never have reached the store"
            );
        }
        assert!(!state.shutdown.is_triggered(), "{path}: no shutdown");
    }
    crate::test_support::assert_no_connection(&target, "an unreadable anchor");
}

/// If a policy that is NOT the one confirmed last already has the fingerprint, it does not count as
/// pinned: `POST /admin/providers/pin` refuses it as every other operation does, with 403
/// `ProviderOpRejected` and exactly one record `PROVIDER_OP_REJECTED` with `provider.pin`; both
/// files stay as they are, and there is no kill switch. Without the check the daemon would report a
/// pin that only the unconfirmed file has.
#[test]
fn admin_provider_pin_refuses_an_unanchored_file_that_already_carries_the_value() {
    let body = format!(
        r#"{{"name":"anthropic","fingerprint":"{}","replace":false}}"#,
        s5_fp()
    );
    for (variant, anchored) in [
        ("file changed after the anchoring", true),
        ("chain without an anchor", false),
    ] {
        let state = if anchored {
            s4_state(&s5_pinned_policy())
        } else {
            s4_unanchored_state(&s5_pinned_policy(), &test_config())
        };
        let refused = s4_unconfirmed(&state, anchored);
        assert_eq!(
            s5_pins_on_disk(&state),
            vec![s5_fp()],
            "FIXTURE CHECKS ITSELF: {variant}: the file has the value"
        );
        let bearer = set_lease(&state, S3_TOKEN);
        let files_before = s4_files(&state);
        let before = state.audit.lock().unwrap().len();

        let (status, v, text) =
            s4_request_within(&state, "/admin/providers/pin", &bearer, body.as_bytes());
        assert_eq!(status, 403, "{variant}: body: {text}");
        assert_eq!(v["status"], "denied", "{variant}: {v}");
        assert_eq!(v["reason_code"], "ProviderOpRejected", "{variant}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(detail, refused, "{variant}: the reason of the boundary");
        {
            let audit = state.audit.lock().unwrap();
            assert_eq!(
                audit.len(),
                before + 1,
                "{variant}: exactly one deny record"
            );
            let last = audit.records().last().expect("deny record");
            assert_eq!(
                (
                    last.event_kind.as_str(),
                    last.reason_code.as_str(),
                    last.action.as_str()
                ),
                ("PROXY_REQUEST_DENY", "PROVIDER_OP_REJECTED", "provider.pin"),
                "{variant}"
            );
        }
        assert_eq!(
            s4_files(&state),
            files_before,
            "{variant}: config and policy are byte-identical"
        );
        assert!(!state.shutdown.is_triggered(), "{variant}: no shutdown");
    }
}
