//! Failures of the routes that write secrets and providers, as module tests: if the backup, the
//! secret store, the anchor, the save or the lock fails, the answer names the step or everything
//! that is left behind, and a body that is not in the form gives exactly one record with its rule.
//! Also `add` at the cap, its anchor before the answer, and its descriptors.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod write_failures`). ⛔ PATH TRAP:
//! `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- Failures of the routes for secrets and providers --
//
// Each cell says how it causes its failure. If that hit another place than meant, the cell would
// pass without showing anything:
// - `<file>.bak` is a directory: `rename` fails with EISDIR, and the original stays.
// - `gateway.lock` is a directory: opening it fails.
// - `audit.json` is read-only: the merge does not touch the file as there is nothing new in memory,
//   so only a save WITH a new record fails.
// - The counter was set with `set_total_bytes_for_test`: it survives the merge only if a request
//   has saved before, so that memory and disk are the same. Every save with a new record takes it
//   from the file again.

/// The intent file of the secret store (`SECRET_STORE_SPEC` §6.2). Its name is a LITERAL, as in
/// `s4b_secret_file`.
fn s4b_intent_file(state: &Arc<ProxyState>) -> std::path::PathBuf {
    state.admin.state_dir.join("pending-secret-op.json")
}

/// The secret store writes its file BEFORE the record. If the cap stops the record, `store()`
/// returns an error, but the key IS in the file, the intent is open, and the recovery later finds a
/// gap and KEEPS the key (`SECRET_STORE_SPEC` §6.2). The answer MUST say so (`leftovers`), or
/// whoever asked would think that nothing was stored and would not know that the key is there.
///
/// ⛔ How it fails: the counter is at the NORMAL cap WITHOUT a context for the rotation, and the cap
/// applies to `SECRET_STORE_WRITE`. The merge leaves the counter as it is, since a request has
/// saved before (`s3_set`), and the secret store writes BEFORE the anchor is saved.
///
/// ⛔ The second reader judges by the chain ON DISK. That has the anchor of the earlier `set`
/// (counter 1) while the file is at 2; a file that is ahead can be read, and only one that is
/// behind is a rollback (`SECRET_STORE_SPEC` §5.6). Without the earlier `set` the chain would have
/// no anchor, and the reader would fail for that reason.
#[test]
fn admin_provider_add_names_the_stored_key_when_the_store_fails_after_writing() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s4b-unrelated");
    let files_before = s4_files(&state);
    let intent = s4b_intent_file(&state);
    assert!(!intent.exists(), "fixture: no open intent before the call");
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-after-write"}"#,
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
        detail,
        "store API key: audit: audit runtime cap reached, run 'gateway audit rotate'; the secret \
         file is already written - the operation is committed on disk (STORE_FAILED)",
        "the stage and the reason of the rollback"
    );
    // What there is now: the files as before, the intent open, and the key in the store.
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are rolled back"
    );
    assert!(
        intent.exists(),
        "the intent stays behind: the operation is open on the disk"
    );
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key").expect("the key IS in the store"),
        "sk-s4b-after-write",
        "the second reader finds exactly the value that was sent"
    );
    // The answer names what was left behind.
    assert_eq!(
        v["leftovers"],
        serde_json::json!(["provider_secret_stored"]),
        "the answer MUST name the stored key: {v}"
    );
}

/// While somebody else holds the lock of the secret store, `POST /admin/providers/add` with a key
/// ends at the store: the answer names the stage, the held lock and what helps, and config and
/// policy stay. `POST /admin/secret/set` ends its answer with the held lock. No record has the
/// advice.
///
/// ⛔ How it fails: the cell holds `secrets.gwss.lock` through a handle of its own; the earlier `set`
/// has created the file.
#[test]
fn a_held_store_lock_ends_the_writing_routes_and_no_record_has_the_advice() {
    const ADVICE: &str = "run the command again when the other process has finished";
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s4b-unrelated");
    let files_before = s4_files(&state);
    let lock = state.admin.state_dir.join("secrets.gwss.lock");
    let held = std::fs::File::open(lock).expect("fixture: the earlier set created the lock file");
    held.try_lock().expect("fixture: the cell takes the lock");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-held"}"#,
    );
    let v = resp.json();
    assert_eq!(resp.status, 500, "{v}");
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    assert_eq!(
        v["detail"],
        format!(
            "store API key: lock: secret store lock held by another process - {ADVICE} \
             (STORE_FAILED)"
        ),
        "{v}"
    );
    assert_eq!(s4_files(&state), files_before, "config and policy stay");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        br#"{"name":"SECOND","value":"sk-s3-second"}"#,
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "SecretStoreFailure", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert!(
        detail.ends_with("secret store lock held by another process"),
        "{v}"
    );
    drop(held);

    let audit = state.audit.lock().unwrap();
    let advised: Vec<&str> = audit
        .records()
        .iter()
        .filter(|record| record.detail.contains(ADVICE))
        .map(|record| record.event_kind.as_str())
        .collect();
    assert!(advised.is_empty(), "records with the advice: {advised:?}");
}

/// The same at `POST /admin/secret/set`: the value is written, the cap stops the record, and the
/// answer is
/// 500. It MUST say that the value is there (`leftovers: ["secret_stored"]`).
#[test]
fn admin_secret_set_names_the_stored_value_when_the_chain_rejects_the_record() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
    let intent = s4b_intent_file(&state);
    assert!(!intent.exists(), "fixture: no open intent before the call");
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        br#"{"name":"SECOND","value":"sk-s3-second"}"#,
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "SecretStoreFailure", "{v}");
    assert!(intent.exists(), "the intent stays behind");
    assert_eq!(
        s3_read_back(&state, "SECOND").expect("the value IS in the file"),
        "sk-s3-second"
    );
    assert_eq!(
        v["leftovers"],
        serde_json::json!(["secret_stored"]),
        "the answer MUST name the stored value: {v}"
    );
}

/// The other direction at `POST /admin/secret/delete`: the file WITHOUT the entry is written, the
/// cap stops the record, and the answer is 500. It MUST say that the entry is gone
/// (`leftovers: ["secret_deleted"]`), or whoever asked would think that the value is still there.
#[test]
fn admin_secret_delete_names_the_deleted_entry_when_the_chain_rejects_the_record() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
    let intent = s4b_intent_file(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/delete",
        &[("Authorization", &bearer)],
        br#"{"name":"FIRST"}"#,
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(v["reason_code"], "SecretStoreFailure", "{v}");
    assert!(intent.exists(), "the intent stays behind");
    assert!(
        s3_is_gone(&state, "FIRST"),
        "the entry IS gone: the file without it is written"
    );
    assert_eq!(
        v["leftovers"],
        serde_json::json!(["secret_deleted"]),
        "the answer MUST name the deletion that was carried out: {v}"
    );
}

/// A broken file of the secret store does NOT make the removing fail, since the files and the
/// anchor are written. But the answer has `secret_delete_failed`, and the record of the failure is
/// on disk.
///
/// ⛔ A check for an EMPTY list cannot tell whether nothing was left behind or nothing was reported;
/// that takes a cell in which the list is NOT empty.
#[test]
fn admin_provider_remove_reports_a_failed_secret_delete_in_its_warnings() {
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-doomed-store");
    std::fs::write(s4b_secret_file(&state), b"not a secret store")
        .expect("fixture: destroy the store file");
    let before = s3_chain_on_disk(&state).len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    let body = admin_ok_body(&resp, "remove with a broken store");
    assert_eq!(body["provider"], "removed", "{body}");
    assert_eq!(
        body["warnings"],
        serde_json::json!(["secret_delete_failed"]),
        "EXACTLY this one warning: {body}"
    );
    let (_, policy_json) = s4_files(&state);
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert!(
        policy.network.allowlist.is_empty(),
        "the policy is written despite the warning"
    );
    let disk = s3_chain_on_disk(&state);
    let kinds: Vec<&str> = disk
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    // The anchor, then the record of the failure in the secret store: a file shorter than its head
    // is an error of the decryption, as is every other deviation from the form (`Decryption`,
    // `SECRET_STORE_SPEC` §6.3).
    assert_eq!(
        kinds.get(before..),
        Some(&["POLICY_UPDATED", "SECRET_STORE_DECRYPT_FAIL"][..])
    );
}

/// The same for the removing, but here the chain cannot be written. The anchor stays in memory
/// (`audit_save_failed`), the secret store writes the file WITHOUT the entry, and its record cannot
/// be saved: the entry IS gone, and only the chain does not say so.
///
/// So the warning MUST be `secret_delete_audit_incomplete`. With `secret_delete_failed`, for which
/// the CLI speaks of a leftover entry, it would be wrong about an entry that is not there any more.
///
/// ⛔ How it fails: `audit.json` is 0400. The merge does not touch the file, as memory and disk are
/// the same after `s3_set`; writing the anchor fails with EACCES, and so do both saves of the
/// secret store. The save at the end of the connection fails too and triggers stage 4 of I-3, which
/// the cell does not check.
///
/// ⛔ WHY NOT THE CAP: saving the anchor takes the counter from the file again, so the cap would not
/// stop the `SECRET_STORE_DELETE` after it (see the limit at
/// `admin_provider_remove_with_the_anchor_at_the_cap_completes_without_deadlock`).
#[test]
fn admin_provider_remove_names_every_leftover_when_the_chain_is_not_writable() {
    if s4_skipped_as_root() {
        return;
    }
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(
        &state,
        &bearer,
        "anthropic-api-key",
        "sk-s4a-readonly-chain",
    );
    let intent = s4b_intent_file(&state);
    s4_chmod(&state.audit_path, 0o400);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/remove",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic"}"#,
    );
    s4_chmod(&state.audit_path, 0o600);
    let body = admin_ok_body(&resp, "remove with a read-only chain");
    assert_eq!(body["provider"], "removed", "{body}");
    assert_eq!(
        body["warnings"],
        serde_json::json!([
            "audit_save_failed",
            "secret_delete_audit_incomplete",
            "audit_save_after_delete_failed"
        ]),
        "everything that is left is named, and the deletion is called what it is: {body}"
    );
    let (_, policy_json) = s4_files(&state);
    let policy = crate::policy_schema::Policy::parse(&policy_json).expect("the policy stays valid");
    assert!(
        policy.network.allowlist.is_empty(),
        "the policy is written although the chain could not be written"
    );
    assert!(
        s3_is_gone(&state, "anthropic-api-key"),
        "the entry IS gone, and exactly for that reason the warning must not say 'failed'"
    );
    assert!(
        intent.exists(),
        "the intent stays behind: later the recovery attests the deletion as a GAP"
    );
}

/// If ONLY the save of the anchor fails, the provider is added (200), and the answer has EXACTLY
/// `audit_save_failed`. The provider has no header for a key, so the secret store does nothing, and
/// the warning can only come from saving the anchor.
#[test]
fn admin_provider_add_reports_a_failed_persist_in_its_warnings() {
    if s4_skipped_as_root() {
        return;
    }
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    // `audit.json` must exist before it can be made read-only.
    s3_set(&state, &bearer, "UNRELATED", "sk-s4b-unrelated");
    s4_chmod(&state.audit_path, 0o400);
    let body_bytes = format!(
        r#"{{"name":"example","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "")
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
    );
    s4_chmod(&state.audit_path, 0o600);
    let body = admin_ok_body(&resp, "add with a read-only chain");
    assert_eq!(body["provider"], "added", "{body}");
    assert_eq!(
        body["warnings"],
        serde_json::json!(["audit_save_failed"]),
        "EXACTLY this one warning: {body}"
    );
    assert!(
        crate::config::find_provider(&s4_config(&state), "example").is_some(),
        "the config is written although the chain could not be written"
    );
}

/// If the backup of the policy fails at `remove`, the writing ends BEFORE any change: 500 WITHOUT a
/// reason about undoing (nothing in parentheses at the end), and neither the files nor the secret
/// change.
///
/// The backup of the config that was made already is gone again; otherwise a later undoing would
/// take it for a current one.
#[test]
fn admin_provider_remove_fails_before_any_change_when_the_policy_backup_fails() {
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-backup");
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_backup_of(&state, crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json.bak as a directory");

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
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail,
        policy_backup_failed(),
        "the stage without a reason of a rollback"
    );
    assert_eq!(s4_files(&state), files_before, "no file changed");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        before,
        "no record, neither a rollback nor a rejection"
    );
    assert!(
        !s4_backup_of(&state, crate::cli_util::CONFIG_FILE).exists(),
        "the backup of the config is cleared again"
    );
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key").expect("the secret is untouched"),
        "sk-s4a-backup"
    );
}

/// The same at `add`: 500 without a reason about undoing, nothing written, NO secret stored, since
/// the backups come before the secret store, and the backup of the config gone again.
#[test]
fn admin_provider_add_fails_before_any_change_when_the_policy_backup_fails() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_backup_of(&state, crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json.bak as a directory");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-backup"}"#,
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
        detail,
        policy_backup_failed(),
        "the stage without a reason of a rollback"
    );
    assert!(v["leftovers"].is_null(), "nothing left behind: {v}");
    assert_eq!(s4_files(&state), files_before, "no file changed");
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
    assert!(
        !s4_backup_of(&state, crate::cli_util::CONFIG_FILE).exists(),
        "the backup of the config is cleared again"
    );
    assert!(
        !s4b_secret_file(&state).exists(),
        "no secret stored: the backup comes BEFORE the store"
    );
}

/// The same at `pin`: the writing ends BEFORE any change, with 500 WITHOUT a reason about undoing
/// (nothing in parentheses at the end), the file as it was, and no record.
#[test]
fn admin_provider_pin_fails_before_any_change_when_the_policy_backup_fails() {
    let state = s4_state(&s5_unpinned_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_backup_of(&state, crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json.bak as a directory");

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
        detail,
        policy_backup_failed(),
        "the stage without a reason of a rollback"
    );
    assert_eq!(s4_files(&state), files_before, "no file changed");
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}

/// At `remove` a bad body and a bad name are each booked with ONE denial (I-3 (i)): `INVALID_JSON`,
/// the `action` of the route, and the rule as the `detail`.
///
/// ⛔ A check of the status alone would not see that the booking is missing, since the answer would
/// be the same: here only the number of the records watches over I-3 (i).
#[test]
fn admin_provider_remove_books_a_deny_record_at_the_body_and_name_arms() {
    let cases: [(&str, &[u8], &str); 3] = [
        (
            "a broken body",
            &b"{not json"[..],
            "provider body must be {\"name\": ...}",
        ),
        (
            "a foreign field",
            &br#"{"name":"anthropic","extra":1}"#[..],
            "provider body must be {\"name\": ...}",
        ),
        (
            "a name in the path",
            &br#"{"name":"../escape"}"#[..],
            "invalid provider name",
        ),
    ];
    for (what, body, rule) in cases {
        let state = s4_state(&s1_add_form_policy());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/remove",
            &[("Authorization", &bearer)],
            body,
        );
        assert_eq!(
            resp.status,
            400,
            "{what}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{what}: EXACTLY one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{what}");
        assert_eq!(last.decision, "deny", "{what}");
        assert_eq!(last.reason_code, "INVALID_JSON", "{what}");
        assert_eq!(last.action, "provider.remove", "{what}");
        assert_eq!(last.detail, rule, "{what}: the constant of the arm");
    }
}

/// The rules about the form of the body at the six routes for secrets and providers reach the
/// answer AND the chain as plain ASCII. The chain only keeps the bytes 0x20 to 0x7E and writes
/// every other one in hex (I-44), so a `…` in a rule would be `0xe20x800xa6` there, and the
/// operator could not read it.
///
/// ⛔ The rules are LITERALS here and not the constants of the program: a cell that quotes the
/// constant would also pass with such a character in it.
#[test]
fn admin_body_shape_texts_reach_the_chain_as_plain_ascii() {
    let cases: [(&str, &str); 6] = [
        (
            "/admin/secret/set",
            "secret body must be {\"name\": ..., \"value\": ...}",
        ),
        (
            "/admin/secret/delete",
            "secret body must be {\"name\": ...}",
        ),
        (
            "/admin/providers/remove",
            "provider body must be {\"name\": ...}",
        ),
        (
            "/admin/providers/add",
            "provider body must be {\"name\": ..., \"api_key\": ...|null, \"custom\": {...}|null, \"fingerprint\": ...|null}",
        ),
        (
            "/admin/providers/pin/fetch",
            "provider body must be {\"name\": ...}",
        ),
        (
            "/admin/providers/pin",
            "provider body must be {\"name\": ..., \"fingerprint\": ..., \"replace\": true|false}",
        ),
    ];
    for (path, expected) in cases {
        assert!(
            expected.is_ascii(),
            "fixture: {path}: the expected text itself is ASCII"
        );
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            b"{not json",
        );
        assert_eq!(
            resp.status,
            400,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "InvalidRequest", "{path}: {v}");
        assert_eq!(
            v["detail"], expected,
            "{path}: the answer has the text of the rule"
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{path}: exactly one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{path}");
        assert_eq!(last.reason_code, "INVALID_JSON", "{path}");
        assert!(
            last.detail.is_ascii(),
            "{path}: the detail of the record is pure ASCII: {:?}",
            last.detail
        );
        assert_eq!(
            last.detail, expected,
            "{path}: the record has the text of the rule unchanged"
        );
    }
}

/// The bodies of the routes for secrets and providers and of `verify` must be objects. The same
/// values as a list, which serde_derive would accept too, are an error in the form: 400 with the
/// rule of the route and EXACTLY one record `INVALID_JSON`, as for every other body that is not in
/// the form.
///
/// In each case the same values as an object are NO such error, so the refusal only depends on the
/// form. `custom` is a place of its own within the body of `add`.
#[test]
fn admin_bodies_in_positional_form_are_rejected_as_body_shape() {
    const NAME_SHAPE: &str = "provider body must be {\"name\": ...}";
    const ADD_SHAPE: &str = "provider body must be {\"name\": ..., \"api_key\": ...|null, \"custom\": {...}|null, \"fingerprint\": ...|null}";
    let cases: [(&str, &[u8], &[u8], &str); 8] = [
        (
            "/admin/secret/set",
            br#"{"name":"API_KEY","value":"v"}"#,
            br#"["API_KEY","v"]"#,
            "secret body must be {\"name\": ..., \"value\": ...}",
        ),
        (
            "/admin/secret/delete",
            br#"{"name":"API_KEY"}"#,
            br#"["API_KEY"]"#,
            "secret body must be {\"name\": ...}",
        ),
        (
            "/admin/providers/remove",
            br#"{"name":"anthropic"}"#,
            br#"["anthropic"]"#,
            NAME_SHAPE,
        ),
        (
            "/admin/providers/add",
            br#"{"name":"anthropic","api_key":null,"custom":null}"#,
            br#"["anthropic",null,null]"#,
            ADD_SHAPE,
        ),
        (
            "/admin/providers/add",
            br#"{"name":"x-custom","api_key":null,"custom":{"host":"h.example","port":443,"api_path":"/v1/x","auth_header_name":"x-api-key","auth_header_prefix":"","version_header_name":"","api_version":"","model_field_name":"model"}}"#,
            br#"{"name":"x-custom","api_key":null,"custom":["h.example",443,"/v1/x","x-api-key","","","","model"]}"#,
            ADD_SHAPE,
        ),
        (
            "/admin/providers/pin/fetch",
            br#"{"name":"anthropic"}"#,
            br#"["anthropic"]"#,
            NAME_SHAPE,
        ),
        (
            "/admin/providers/pin",
            br#"{"name":"anthropic","fingerprint":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","replace":false}"#,
            br#"["anthropic","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",false]"#,
            "provider body must be {\"name\": ..., \"fingerprint\": ..., \"replace\": true|false}",
        ),
        (
            "/admin/audit/verify",
            br#"{"with_archives":true}"#,
            br#"[true]"#,
            "verify body must be {\"with_archives\": bool}",
        ),
    ];
    // `None` if the route refuses the body as an error in the form, otherwise what it did
    // instead.
    let body_shape_miss = |path: &str, body: &[u8], expected: &str| -> Option<String> {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(&state, "POST", path, &[("Authorization", &bearer)], body);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
        let audit = state.audit.lock().unwrap();
        let booked = audit.len() == before + 1
            && audit.records().last().is_some_and(|r| {
                r.event_kind == "PROXY_REQUEST_DENY"
                    && r.reason_code == "INVALID_JSON"
                    && r.detail == expected
            });
        let rejected = resp.status == 400
            && v["reason_code"] == "InvalidRequest"
            && v["detail"] == expected
            && booked;
        (!rejected).then(|| format!("{} {v} (records {before} -> {})", resp.status, audit.len()))
    };
    let mut failures = Vec::new();
    for (path, object, positional, expected) in cases {
        if body_shape_miss(path, object, expected).is_none() {
            failures.push(format!(
                "fixture: {path}: the object form is a body-shape error"
            ));
        }
        if let Some(outcome) = body_shape_miss(path, positional, expected) {
            failures.push(format!(
                "{path} {}: {outcome}",
                String::from_utf8_lossy(positional)
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The same two denials at `add`. Here the body has the key in plain text, unlike at `remove`, so
/// the cell also checks that the key is in NO record.
#[test]
fn admin_provider_add_books_a_deny_record_at_the_body_and_name_arms() {
    const MARKER: &str = "sk-DENY-RECORD-MARKER-2231";
    let broken = format!(r#"{{"name":"anthropic","api_key":"{MARKER}","#);
    let bad_name = format!(r#"{{"name":"../escape","api_key":"{MARKER}"}}"#);
    let cases: [(&str, &[u8], &str); 2] = [
        (
            "a broken body",
            broken.as_bytes(),
            "provider body must be {\"name\": ..., \"api_key\": ...|null, \"custom\": {...}|null, \"fingerprint\": ...|null}",
        ),
        ("a name in the path", bad_name.as_bytes(), "invalid provider name"),
    ];
    for (what, body, rule) in cases {
        let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body,
        );
        assert_eq!(
            resp.status,
            400,
            "{what}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let audit = state.audit.lock().unwrap();
        assert_eq!(audit.len(), before + 1, "{what}: EXACTLY one deny record");
        let last = audit.records().last().expect("deny record");
        assert_eq!(last.event_kind, "PROXY_REQUEST_DENY", "{what}");
        assert_eq!(last.decision, "deny", "{what}");
        assert_eq!(last.reason_code, "INVALID_JSON", "{what}");
        assert_eq!(last.action, "provider.add", "{what}");
        assert_eq!(last.detail, rule, "{what}: the constant of the arm");
        assert!(
            !last.detail.contains(MARKER) && !last.resource_ref.contains(MARKER),
            "{what}: the key is in no field of a record"
        );
    }
}

/// If `gateway.lock` cannot be OPENED at `remove`, that is a failure (500) and no 409: nobody holds
/// the lock, it is broken. There is no record, and no file changes. Here it is a directory
/// (EISDIR), which works for root too.
///
/// ⛔ LIMIT: no cell can bring about an error of `try_lock` other than `WouldBlock` (EBADF,
/// ENOLCK).
#[test]
fn admin_provider_remove_reports_an_unopenable_lock_as_a_failure() {
    let state = s4_state(&s1_add_form_policy());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_lock_path(&state)).expect("fixture: gateway.lock as a directory");
    assert!(
        s4_lock_path(&state).is_dir(),
        "FIXTURE CHECKS ITSELF: the directory is there BEFORE the request"
    );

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
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail,
        lock_not_openable(),
        "the cause is the opening, not a holder"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
}

/// The same at `add`, and no secret is stored.
#[test]
fn admin_provider_add_reports_an_unopenable_lock_as_a_failure() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    let files_before = s4_files(&state);
    let before = state.audit.lock().unwrap().len();
    std::fs::create_dir(s4_lock_path(&state)).expect("fixture: gateway.lock as a directory");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-s4b-lockdir"}"#,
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
        detail,
        lock_not_openable(),
        "the cause is the opening, not a holder"
    );
    assert_eq!(
        s4_files(&state),
        files_before,
        "config and policy are byte-identical"
    );
    assert_eq!(state.audit.lock().unwrap().len(), before, "no record");
    assert!(!s4b_secret_file(&state).exists(), "no secret stored");
}

/// If the chain at its ABSOLUTE maximum does not take the anchor, which there holds for the kinds
/// without a cap too, both files are written already and are undone: 500 with `(ANCHOR_FAILED)` at
/// the end. The files are as before, and the secret is STILL there, since it would be deleted after
/// the anchor.
///
/// Neither the anchor nor a record about the undoing is on disk, as both meet the same maximum.
///
/// ⛔ How it fails: the counter survives the merge, since `s3_set` has saved before, and memory and
/// disk are the same. The save at the end of the connection finds nothing new, so there is no kill
/// switch, which the cell checks.
#[test]
fn admin_provider_remove_names_the_rollback_reason_when_the_anchor_fails() {
    let state = s4_state(&s4_policy_with_foreign_entry());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "anthropic-api-key", "sk-s4a-anchor-fails");
    let files_before = s4_files(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);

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
    assert_eq!(v["reason_code"], "ProviderOpFailed", "{v}");
    let detail = v["detail"].as_str().expect("detail");
    assert_eq!(
        detail, ANCHOR_AT_THE_MAXIMUM,
        "the stage AND the reason of the rollback"
    );
    assert_eq!(s4_files(&state), files_before, "both files are rolled back");
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key")
            .expect("the deletion comes only after the anchor"),
        "sk-s4a-anchor-fails"
    );
    let disk = s3_chain_on_disk(&state);
    let kinds: Vec<&str> = disk
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert!(
        !kinds.contains(&"POLICY_UPDATED") && !kinds.contains(&"PROVIDER_ROLLBACK"),
        "at the maximum neither an anchor nor a record of the rollback gets onto the disk: \
         {kinds:?}"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "nothing new in RAM: the save at the end of the connection triggers no shutdown"
    );
}

/// The same at `add` WITHOUT a key, for a provider without a header for one: 500 with
/// `(ANCHOR_FAILED)`, the files as before, and NO `leftovers`: nothing was stored, so the answer
/// does not even have the field.
#[test]
fn admin_provider_add_names_the_rollback_reason_when_the_anchor_fails() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s4b-unrelated");
    let files_before = s4_files(&state);
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let body_bytes = format!(
        r#"{{"name":"example","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "")
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        body_bytes.as_bytes(),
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
    assert!(
        v["leftovers"].is_null(),
        "without a key nothing stays behind: {v}"
    );
    assert_eq!(s4_files(&state), files_before, "both files are rolled back");
    assert!(
        s3_is_gone(&state, "example-api-key"),
        "no secret stored for the provider"
    );
}

/// `add` at the cap rotates the chain and does not deadlock. Unlike at `remove`, the secret store
/// writes BEFORE the anchor is saved, so its `SECRET_STORE_WRITE` really meets the counter that the
/// cell has set.
///
/// The handler does not hold the flock of the audit, which the merge releases again, so the chain
/// rotates in the process, and the operation is complete: 200, no warning, an archive, a key that
/// can be read, and no kill switch.
///
/// ⛔ The 60 s only tell a deadlock from a slow end, as in
/// `secret_write_at_the_cap_rotates_instead_of_deadlocking`.
#[test]
fn admin_provider_add_at_the_cap_rotates_the_chain_and_completes() {
    let tmp_archive = crate::test_support::tempdir().expect("fixture: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "UNRELATED", "sk-s4b-unrelated");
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
            "/admin/providers/add",
            &[("Authorization", &worker_bearer)],
            br#"{"name":"anthropic","api_key":"sk-s4b-at-cap"}"#,
        );
        tx.send((resp.status, resp.json())).expect("the cell waits");
    });
    let (status, body) = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("SELF-DEADLOCK: `add` at the cap does not answer within 60 s");
    handle.join().expect("worker thread");
    assert_eq!(
        status, 200,
        "at the cap it rotates and does not reject: {body}"
    );
    assert_eq!(
        body["body"]["warnings"],
        serde_json::json!([]),
        "at the cap nothing stays behind: {body}"
    );
    assert!(
        archive_dir.exists(),
        "the rotation must have created an archive"
    );
    assert_eq!(
        s3_read_back(&state, "anthropic-api-key").expect("the key is there despite the rotation"),
        "sk-s4b-at-cap"
    );
    assert!(
        !state.shutdown.is_triggered(),
        "rotation instead of a stop: the daemon must not stop"
    );
}

/// I-3: the record is on disk BEFORE the answer. The cell calls the handler DIRECTLY, since the
/// save at the end of the connection would make up for a missing save in the handler, and no cell
/// through the connection would notice (see
/// `admin_policy_confirm_persists_the_anchor_before_answering`).
///
/// The secret store saves its `SECRET_STORE_WRITE` itself; the anchor `POLICY_UPDATED` is only on
/// disk if the handler saves it.
#[test]
fn admin_provider_add_persists_the_anchor_before_answering() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    set_lease(&state, S3_TOKEN);
    let before = s3_chain_on_disk(&state).len();
    let token = SessionToken::from_bytes(S3_TOKEN);

    let resp = crate::proxy::secret_routes::handle_provider_add(
        &format!("uid:{}", own_uid()),
        "provider.add",
        showing(&token),
        br#"{"name":"anthropic","api_key":"sk-s4b-before-answer"}"#,
        &state,
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.to_bytes()).expect("response json");
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["body"]["provider"], "added", "{v}");

    // There was NO save at the end of a connection: what is on disk now was written by the secret
    // store and the handler.
    let disk =
        AuditStore::load_from_file(&state.audit_path, Some(&DAEMON_AUDIT_KEY)).expect("disk chain");
    let kinds: Vec<&str> = disk
        .records()
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        kinds.get(before..),
        Some(&["SECRET_STORE_WRITE", "POLICY_UPDATED"][..]),
        "the store saves the first one itself, the handler the second one"
    );
    let last = disk.records().last().expect("one record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.reason_code.as_str()
        ),
        ("POLICY_UPDATED", "gateway.add", "SESSION_UPDATE"),
        "the anchor MUST be on the disk before the answer: {kinds:?}"
    );
}

/// As `admin_provider_remove_leaves_no_open_descriptors_over_repetition`, for `add`: however often
/// the route runs, it leaves NO descriptor open, neither of `gateway.lock` nor of the two files,
/// their backups or the secret store.
///
/// ⛔ The provider has a header for a key, and each round stores the key; from the second one on the
/// store reads the file that the first one has created.
///
/// ⛔ EACH ROUND PUTS THE FILES BACK and does not build a new state, which would bring descriptors
/// of its own. The first round creates the file of the lock and that of the secret store, which the
/// cell checks, so the number after it is already the verdict about ONE whole call.
///
/// FIXTURE TRAP: `s3_read_back` reads the store, so it opens the file itself; that is why it comes
/// AFTER the counting.
///
/// ⛔ LIMIT: the cell counts DESCRIPTORS and neither the memory nor threads, of which the route
/// starts none.
#[test]
fn admin_provider_add_leaves_no_open_descriptors_over_repetition() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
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
    let body_bytes = format!(
        r#"{{"name":"example","api_key":"sk-s4b-descriptors","custom":{}}}"#,
        s4b_custom_block("api.example.com", 443, "x-api-key")
    );

    // The files that were put back are confirmed, as an operator would do: the operation only
    // starts from the policy that is anchored.
    let restore = |i: usize| {
        std::fs::write(dir.join(crate::cli_util::CONFIG_FILE), &config_snapshot)
            .unwrap_or_else(|e| panic!("run {i}: set the config back: {e}"));
        std::fs::write(dir.join(crate::cli_util::POLICY_FILE), &policy_snapshot)
            .unwrap_or_else(|e| panic!("run {i}: set the policy back: {e}"));
        s4_anchor_policy_file(&state);
    };
    let add_once = |i: usize| {
        let resp = s3_request(
            &state,
            "POST",
            "/admin/providers/add",
            &[("Authorization", &bearer)],
            body_bytes.as_bytes(),
        );
        let body = admin_ok_body(&resp, &format!("run {i}"));
        assert_eq!(body["provider"], "added", "run {i}: {body}");
        assert_eq!(body["warnings"], serde_json::json!([]), "run {i}: {body}");
    };

    add_once(0);
    assert!(
        s4_lock_path(&state).is_file(),
        "FIXTURE CHECKS ITSELF: the first run MUST create the lock file"
    );
    assert!(
        s4b_secret_file(&state).exists(),
        "FIXTURE CHECKS ITSELF: the first run MUST create the file of the secret store, otherwise \
         no round after it reads the secret store"
    );

    let before = descriptors_into(&dir);
    assert_eq!(
        before, 0,
        "FIXTURE CHECKS ITSELF: after a finished run the state holds NO descriptor into its \
         directory"
    );
    for i in 1..=20 {
        restore(i);
        add_once(i);
    }
    let after = descriptors_into(&dir);
    assert_eq!(
        after, 0,
        "twenty entries with their key must leave no descriptor into this directory behind (lock \
         file, config, policy, backups, secret store)"
    );
    assert_eq!(
        s3_read_back(&state, "example-api-key").expect("the key is in the secret store"),
        "sk-s4b-descriptors",
        "the last round really stored the key"
    );
}
