//! `POST /admin/passphrase/change` and `/admin/recovery-key/replace` as module tests: only the hull
//! concerned is new in `key_root.bin`. If a gate refuses, or the random source, the chain or the
//! writing fails, the file and the copy that the daemon holds stay.
//! Included via `#[path]` in `proxy_admin_ops_tests.rs` (`mod key_root`). ⛔ PATH TRAP: `super::` is
//! `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- The root file in the daemon: passphrase and recovery key --
//
// Both routes write `key_root.bin` and replace the root file that the unlocking opens, which the
// daemon holds in memory. The paths and the name of the file are LITERALS, as in `s4_lock_path`.

/// A new passphrase for the cells; it passes every rule.
const NEW_PASSPHRASE: &str = "a-new-passphrase-ok";

/// A wrong passphrase for the cells that passes every rule.
const WRONG_PASSPHRASE: &str = "a-wrong-passphrase-ok";

/// A new recovery key for the cells: each group is 11 times v, with v from 9 to
/// 16.
const NEW_RECOVERY_KEY: &str = "000099-000110-000121-000132-000143-000154-000165-000176";

/// The body for the change.
fn change_body(current: &str, new: &str) -> String {
    format!(r#"{{"passphrase":"{current}","new_passphrase":"{new}"}}"#)
}

/// The body for the replacing.
fn replace_body(current: &str, key: &str) -> String {
    format!(r#"{{"passphrase":"{current}","recovery_key":"{key}"}}"#)
}

/// The path of `key_root.bin`, with the name as a LITERAL.
fn key_root_path(state: &Arc<ProxyState>) -> std::path::PathBuf {
    state.audit_path.with_file_name("key_root.bin")
}

/// A state as in the daemon with the root file of `unlock_root`: the same bytes in the held copy
/// and as `key_root.bin` (0600) in the directory of the state, and a lease. Also returns the value
/// for the header with the bearer.
fn key_root_state() -> (Arc<ProxyState>, String) {
    let state = Arc::new(unlock_proxy_state());
    crate::persist::atomic_write(&key_root_path(&state), &unlock_root().0)
        .expect("fixture: key_root.bin");
    let bearer = set_lease(&state, S3_TOKEN);
    (state, bearer)
}

/// `key_root.bin` from the disk.
fn key_root_on_disk(state: &Arc<ProxyState>) -> Vec<u8> {
    std::fs::read(key_root_path(state)).expect("key_root.bin reads")
}

/// The bytes of the root file that the unlocking opens, that is the held copy.
fn held_key_root(state: &Arc<ProxyState>) -> Vec<u8> {
    state.admin.session.lock().unwrap().key_root.to_bytes()
}

/// Ends the lease, for a fixture.
fn end_lease(state: &Arc<ProxyState>) {
    state.admin.session.lock().unwrap().lease = None;
}

/// The two hulls with their salts. After a magic of 4 bytes and a version of 1 byte, each has a
/// salt of 16 bytes and a hull of 40, first that of the passphrase and then that of the recovery
/// key.
fn hulls(file: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(file.len(), 117, "the length of the root file");
    (&file[5..61], &file[61..])
}

/// The signing key from the master key that `passphrase` opens in `file`; `None` if the hull does
/// not open.
fn opened_by_passphrase(file: &[u8], passphrase: &str) -> Option<[u8; 32]> {
    let file = crate::key_root::RootFile::parse(file).expect("the key root parses");
    let stable = crate::secret_store::stabilize_passphrase(passphrase.as_bytes())
        .expect("fixture: the passphrase passes every rule");
    match file.open(&stable) {
        Ok(root) => Some(*root.ks_signing().expect("derivation")),
        Err(crate::key_root::OpenError::DoesNotOpen) => None,
        Err(crate::key_root::OpenError::Failed(e)) => panic!("derivation: {e}"),
    }
}

/// As [`opened_by_passphrase`], with the recovery key `key`.
fn opened_by_recovery_key(file: &[u8], key: &str) -> Option<[u8; 32]> {
    let file = crate::key_root::RootFile::parse(file).expect("the key root parses");
    let key = crate::key_root::RecoveryKey::parse(key.as_bytes()).expect("fixture: a valid key");
    match file.open_to_recover(&key) {
        Ok(opened) => Some(*opened.root().ks_signing().expect("derivation")),
        Err(crate::key_root::OpenError::DoesNotOpen) => None,
        Err(crate::key_root::OpenError::Failed(e)) => panic!("derivation: {e}"),
    }
}

/// A second root file that `UNLOCK_PASSPHRASE` and `TEST_RECOVERY_KEY` open too, but with another
/// master key.
fn foreign_key_root() -> Vec<u8> {
    let pass = crate::passphrase::approve(
        crate::secret_store::stabilize_passphrase(UNLOCK_PASSPHRASE.as_bytes())
            .expect("fixture: the passphrase passes every rule"),
    )
    .expect("fixture: the passphrase passes the check of a new passphrase");
    let recovery =
        crate::key_root::RecoveryKey::parse(crate::cli::test_helpers::TEST_RECOVERY_KEY.as_bytes())
            .expect("fixture: a valid key");
    let (file, _) = crate::key_root::RootFile::create(
        &pass,
        &recovery,
        crate::secret_store::RandomSource::os(),
    )
    .expect("fixture: a new key root");
    file.to_bytes()
}

/// The hash of the policy in force.
fn active_hash(state: &Arc<ProxyState>) -> String {
    state.active().checked.checked_policy().hash().to_string()
}

/// The records about the root file in the chain on disk: kind, subject, action, reason, detail and
/// the hash of the policy.
fn key_root_records_on_disk(state: &Arc<ProxyState>) -> Vec<[String; 6]> {
    s3_chain_on_disk(state)
        .records()
        .iter()
        .filter(|r| {
            r.event_kind.starts_with("PASSPHRASE_") || r.event_kind.starts_with("RECOVERY_KEY_")
        })
        .map(|r| {
            [
                r.event_kind.clone(),
                r.subject_id.clone(),
                r.action.clone(),
                r.reason_code.clone(),
                r.detail.clone(),
                r.policy_hash.clone(),
            ]
        })
        .collect()
}

/// `POST /admin/passphrase/change` seals the master key under the new passphrase. Only the hull of
/// the passphrase is new; that of the recovery key stays byte for byte.
///
/// After that only the new passphrase opens the file and a session, the record is on disk, and
/// neither passphrase is in the answer or in the chain.
#[test]
fn admin_passphrase_change_replaces_the_passphrase_hull_and_only_the_new_one_opens() {
    let (state, bearer) = key_root_state();
    let file_before = key_root_on_disk(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/passphrase/change",
        &[("Authorization", &bearer)],
        change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE).as_bytes(),
    );
    let text = String::from_utf8_lossy(&resp.body).to_string();
    assert_eq!(
        admin_ok_body(&resp, "passphrase change"),
        serde_json::json!({ "passphrase": "changed" })
    );

    let file_after = key_root_on_disk(&state);
    let boot = unlock_signing_key().to_bytes();
    assert_eq!(
        opened_by_passphrase(&file_after, NEW_PASSPHRASE),
        Some(boot),
        "the new one opens the master key of the start"
    );
    assert_eq!(
        opened_by_passphrase(&file_after, UNLOCK_PASSPHRASE),
        None,
        "the old one opens nothing any more"
    );
    assert_ne!(
        hulls(&file_after).0,
        hulls(&file_before).0,
        "the hull of the passphrase is new"
    );
    assert_eq!(
        hulls(&file_after).1,
        hulls(&file_before).1,
        "the hull of the key stays byte for byte"
    );
    assert_eq!(
        held_key_root(&state),
        file_after,
        "the unlock opens the new file"
    );
    assert_eq!(
        door_records_since(&state, before),
        [["PASSPHRASE_CHANGED", "SESSION_UPDATE", "passphrase", ""].map(String::from)],
        "exactly the record of the change"
    );
    assert_eq!(
        key_root_records_on_disk(&state),
        [[
            "PASSPHRASE_CHANGED".to_string(),
            format!("uid:{}", own_uid()),
            "passphrase".to_string(),
            "SESSION_UPDATE".to_string(),
            String::new(),
            active_hash(&state),
        ]],
        "the record on the disk"
    );

    end_lease(&state);
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(head.status, 403, "the old one opens no session: {head:?}");
    drop(client);
    join_within(handle, Duration::from_secs(60));
    let (client, head, handle) = open_session(&state, NEW_PASSPHRASE);
    assert_eq!(head.status, 101, "the new one opens the session: {head:?}");
    drop(client);
    join_within(handle, Duration::from_secs(60));

    let chain = std::fs::read_to_string(&state.audit_path).expect("the chain on disk");
    for secret in [UNLOCK_PASSPHRASE, NEW_PASSPHRASE] {
        assert!(!text.contains(secret), "{secret} in the answer");
        assert!(!chain.contains(secret), "{secret} in the chain");
    }
}

/// `POST /admin/recovery-key/replace` seals the master key under the new recovery key. Only the
/// hull of the recovery key is new; that of the passphrase stays byte for byte.
///
/// After that the new recovery key opens the file and the old one does not, the passphrase opens
/// the file and a session as before, and neither the passphrase nor a recovery key is in the answer
/// or in the chain.
#[test]
fn admin_recovery_key_replace_replaces_the_key_hull_and_only_the_new_key_opens() {
    let old_key = crate::cli::test_helpers::TEST_RECOVERY_KEY;
    let (state, bearer) = key_root_state();
    let file_before = key_root_on_disk(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/recovery-key/replace",
        &[("Authorization", &bearer)],
        replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY).as_bytes(),
    );
    let text = String::from_utf8_lossy(&resp.body).to_string();
    assert_eq!(
        admin_ok_body(&resp, "recovery key replace"),
        serde_json::json!({ "recovery_key": "replaced" })
    );

    let file_after = key_root_on_disk(&state);
    let boot = unlock_signing_key().to_bytes();
    assert_eq!(
        opened_by_recovery_key(&file_after, NEW_RECOVERY_KEY),
        Some(boot),
        "the new key opens the master key of the start"
    );
    assert_eq!(
        opened_by_recovery_key(&file_after, old_key),
        None,
        "the old one opens nothing any more"
    );
    assert_eq!(
        hulls(&file_after).0,
        hulls(&file_before).0,
        "the hull of the passphrase stays byte for byte"
    );
    assert_ne!(
        hulls(&file_after).1,
        hulls(&file_before).1,
        "the hull of the key is new"
    );
    assert_eq!(
        opened_by_passphrase(&file_after, UNLOCK_PASSPHRASE),
        Some(boot),
        "the passphrase still opens"
    );
    assert_eq!(
        held_key_root(&state),
        file_after,
        "the unlock opens the new file"
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "RECOVERY_KEY_REPLACED",
            "SESSION_UPDATE",
            "recovery-key",
            ""
        ]
        .map(String::from)],
        "exactly the record of the replacement"
    );
    assert_eq!(
        key_root_records_on_disk(&state),
        [[
            "RECOVERY_KEY_REPLACED".to_string(),
            format!("uid:{}", own_uid()),
            "recovery-key".to_string(),
            "SESSION_UPDATE".to_string(),
            String::new(),
            active_hash(&state),
        ]],
        "the record on the disk"
    );

    end_lease(&state);
    let (client, head, handle) = open_session(&state, UNLOCK_PASSPHRASE);
    assert_eq!(
        head.status, 101,
        "the passphrase opens the session as before: {head:?}"
    );
    drop(client);
    join_within(handle, Duration::from_secs(60));

    let chain = std::fs::read_to_string(&state.audit_path).expect("the chain on disk");
    for secret in [UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY, old_key] {
        assert!(!text.contains(secret), "{secret} in the answer");
        assert!(!chain.contains(secret), "{secret} in the chain");
    }
}

/// What a cell about the gates changes before the request.
#[derive(Clone, Copy, Debug)]
enum KeyRootSetup {
    /// Nothing.
    Plain,
    /// The request has no token.
    NoSession,
    /// The cell itself holds `gateway.lock`.
    LockHeld,
    /// `key_root.bin` is another root file than the held copy.
    ForeignFile,
}

/// A case for the gates: its name, the change before the request, the body, then status, code and
/// detail of the answer, the reason in the record, and whether `gateway.lock` exists after it
/// (`None` where the cell holds it itself).
type GateCase = (
    &'static str,
    KeyRootSetup,
    String,
    u16,
    &'static str,
    &'static str,
    &'static str,
    Option<bool>,
);

const SESSION_REQUIRED: &str = "a valid session lease is required";
const PASSPHRASE_REJECTED: &str = "passphrase rejected";
const FOREIGN_KEY_ROOT: &str = "key_root.bin changed while the gateway runs - restart the gateway";

/// Runs the cases for the gates at `path` with the action `action`: in each there is exactly one
/// record of the denial, the file and the held copy do not change, and no secret is in the answer.
fn run_gate_cases(path: &str, action: &str, cases: Vec<GateCase>, secrets: &[&str]) {
    let foreign = foreign_key_root();
    for (label, setup, body, status, code, detail, reason, locked) in cases {
        let (state, bearer) = key_root_state();
        let _held = matches!(setup, KeyRootSetup::LockHeld).then(|| {
            crate::cli_provider::try_acquire_gateway_lock(&state.admin.state_dir)
                .expect("fixture: the lock opens")
                .expect("fixture: the lock is free")
        });
        if matches!(setup, KeyRootSetup::ForeignFile) {
            crate::persist::atomic_write(&key_root_path(&state), &foreign)
                .expect("fixture: a foreign key_root.bin");
        }
        let file_before = key_root_on_disk(&state);
        let before = state.audit.lock().unwrap().len();
        let auth = [("Authorization", bearer.as_str())];
        let headers: &[(&str, &str)] = if matches!(setup, KeyRootSetup::NoSession) {
            &[]
        } else {
            &auth
        };

        let resp = s3_request(&state, "POST", path, headers, body.as_bytes());
        let text = String::from_utf8_lossy(&resp.body).to_string();
        assert_eq!(resp.status, status, "{label}: {text}");
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some(code), Some(detail)),
            "{label}"
        );
        // Without a session no record of an unlocking names the program, so this one does.
        let booked = if matches!(setup, KeyRootSetup::NoSession) {
            format!("{detail};{}", this_process(1))
        } else {
            detail.to_string()
        };
        assert_eq!(
            door_records_since(&state, before),
            [["PROXY_REQUEST_DENY", reason, action, &booked].map(String::from)],
            "{label}"
        );
        if let Some(locked) = locked {
            assert_eq!(
                s4_lock_path(&state).exists(),
                locked,
                "{label}: gateway.lock"
            );
        }
        assert_eq!(
            key_root_on_disk(&state),
            file_before,
            "{label}: the file stays"
        );
        assert_eq!(
            held_key_root(&state),
            unlock_root().0,
            "{label}: the copy in memory stays"
        );
        for secret in secrets {
            assert!(!text.contains(secret), "{label}: {secret} in the answer");
        }
    }
}

/// Each gate of the change refuses by itself, in the order session, body, rules, lock, file,
/// passphrase: with its own code and exactly one record, and neither the file nor the held copy
/// changes. The rules come before the lock.
#[test]
fn admin_passphrase_change_refuses_at_each_gate_in_order_and_changes_nothing() {
    use KeyRootSetup::{ForeignFile, LockHeld, NoSession, Plain};
    const SHAPE: &str = "passphrase body must be {\"passphrase\": ..., \"new_passphrase\": ...}";
    const TOO_SHORT: &str = "new_passphrase: passphrase too short (minimum 15 characters)";
    const COMMONLY_USED: &str = "new_passphrase: weak passphrase - commonly used";
    const WEAK: &str = "new_passphrase: weak passphrase";
    const SAME: &str = "the new passphrase is the current one - nothing written";
    let ok = change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE);
    let wrong = change_body(WRONG_PASSPHRASE, NEW_PASSPHRASE);
    let short = change_body(UNLOCK_PASSPHRASE, "short");
    let cases: Vec<GateCase> = vec![
        (
            "without a session",
            NoSession,
            ok.clone(),
            403,
            "SessionRequired",
            SESSION_REQUIRED,
            "SESSION_REQUIRED",
            Some(false),
        ),
        (
            "without a session, body broken",
            NoSession,
            "{".into(),
            403,
            "SessionRequired",
            SESSION_REQUIRED,
            "SESSION_REQUIRED",
            Some(false),
        ),
        (
            "body without the field",
            Plain,
            format!(r#"{{"passphrase":"{UNLOCK_PASSPHRASE}"}}"#),
            400,
            "InvalidRequest",
            SHAPE,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "body with a foreign field",
            Plain,
            format!(
                r#"{{"passphrase":"{UNLOCK_PASSPHRASE}","new_passphrase":"{NEW_PASSPHRASE}","x":1}}"#
            ),
            400,
            "InvalidRequest",
            SHAPE,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the field is no string",
            Plain,
            format!(r#"{{"passphrase":7,"new_passphrase":"{NEW_PASSPHRASE}"}}"#),
            400,
            "InvalidRequest",
            SHAPE,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the new one too short",
            Plain,
            short.clone(),
            400,
            "InvalidRequest",
            TOO_SHORT,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the new one commonly used",
            Plain,
            change_body(UNLOCK_PASSPHRASE, "manchesterunited"),
            400,
            "InvalidRequest",
            COMMONLY_USED,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the new one a sequence",
            Plain,
            change_body(UNLOCK_PASSPHRASE, "abcdefghijklmno"),
            400,
            "InvalidRequest",
            WEAK,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the new one equal to the current one",
            Plain,
            change_body(UNLOCK_PASSPHRASE, UNLOCK_PASSPHRASE),
            400,
            "InvalidRequest",
            SAME,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the current one breaks a rule",
            Plain,
            change_body("short", NEW_PASSPHRASE),
            403,
            "PassphraseRejected",
            PASSPHRASE_REJECTED,
            "PASSPHRASE_REJECTED",
            Some(false),
        ),
        (
            "the new one too short, lock taken",
            LockHeld,
            short,
            400,
            "InvalidRequest",
            TOO_SHORT,
            "INVALID_JSON",
            None,
        ),
        (
            "lock taken",
            LockHeld,
            ok.clone(),
            409,
            "GatewayLockHeld",
            LOCK_HELD,
            "GATEWAY_LOCK_HELD",
            None,
        ),
        (
            "lock taken, the current one wrong",
            LockHeld,
            wrong.clone(),
            409,
            "GatewayLockHeld",
            LOCK_HELD,
            "GATEWAY_LOCK_HELD",
            None,
        ),
        (
            "foreign file",
            ForeignFile,
            ok,
            403,
            "KeyRootOpRejected",
            FOREIGN_KEY_ROOT,
            "KEY_ROOT_OP_REJECTED",
            Some(true),
        ),
        (
            "foreign file, the current one wrong",
            ForeignFile,
            wrong.clone(),
            403,
            "KeyRootOpRejected",
            FOREIGN_KEY_ROOT,
            "KEY_ROOT_OP_REJECTED",
            Some(true),
        ),
        (
            "the current one wrong",
            Plain,
            wrong,
            403,
            "PassphraseRejected",
            PASSPHRASE_REJECTED,
            "PASSPHRASE_REJECTED",
            Some(true),
        ),
    ];
    run_gate_cases(
        "/admin/passphrase/change",
        "passphrase.change",
        cases,
        &[
            UNLOCK_PASSPHRASE,
            NEW_PASSPHRASE,
            WRONG_PASSPHRASE,
            "manchesterunited",
            "abcdefghijklmno",
        ],
    );
}

/// Each gate of the replacing refuses by itself, in the order session, body, rules, lock, file,
/// passphrase, same recovery key: with its own code and exactly one record, and neither the file
/// nor the held copy changes.
#[test]
fn admin_recovery_key_replace_refuses_at_each_gate_in_order_and_changes_nothing() {
    use KeyRootSetup::{ForeignFile, LockHeld, NoSession, Plain};
    const SHAPE: &str = "recovery key body must be {\"passphrase\": ..., \"recovery_key\": ...}";
    const FORM: &str = "recovery_key: expected eight groups of six digits, separated by '-'";
    const GROUP: &str = "recovery_key: group 1 fails its check";
    const SAME: &str = "the new recovery key is the current one - nothing written";
    let old_key = crate::cli::test_helpers::TEST_RECOVERY_KEY;
    let ok = replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY);
    let wrong = replace_body(WRONG_PASSPHRASE, NEW_RECOVERY_KEY);
    let short_key = replace_body(UNLOCK_PASSPHRASE, "000011-000022");
    let cases: Vec<GateCase> = vec![
        (
            "without a session",
            NoSession,
            ok.clone(),
            403,
            "SessionRequired",
            SESSION_REQUIRED,
            "SESSION_REQUIRED",
            Some(false),
        ),
        (
            "body without the field",
            Plain,
            format!(r#"{{"passphrase":"{UNLOCK_PASSPHRASE}"}}"#),
            400,
            "InvalidRequest",
            SHAPE,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the field is no string",
            Plain,
            format!(r#"{{"passphrase":"{UNLOCK_PASSPHRASE}","recovery_key":7}}"#),
            400,
            "InvalidRequest",
            SHAPE,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "key without eight groups",
            Plain,
            short_key.clone(),
            400,
            "InvalidRequest",
            FORM,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "group 1 fails its check",
            Plain,
            replace_body(
                UNLOCK_PASSPHRASE,
                "000012-000022-000033-000044-000055-000066-000077-000088",
            ),
            400,
            "InvalidRequest",
            GROUP,
            "INVALID_JSON",
            Some(false),
        ),
        (
            "the current one breaks a rule",
            Plain,
            replace_body("short", NEW_RECOVERY_KEY),
            403,
            "PassphraseRejected",
            PASSPHRASE_REJECTED,
            "PASSPHRASE_REJECTED",
            Some(false),
        ),
        (
            "key without eight groups, lock taken",
            LockHeld,
            short_key,
            400,
            "InvalidRequest",
            FORM,
            "INVALID_JSON",
            None,
        ),
        (
            "lock taken",
            LockHeld,
            ok.clone(),
            409,
            "GatewayLockHeld",
            LOCK_HELD,
            "GATEWAY_LOCK_HELD",
            None,
        ),
        (
            "foreign file",
            ForeignFile,
            ok,
            403,
            "KeyRootOpRejected",
            FOREIGN_KEY_ROOT,
            "KEY_ROOT_OP_REJECTED",
            Some(true),
        ),
        (
            "the current one wrong",
            Plain,
            wrong,
            403,
            "PassphraseRejected",
            PASSPHRASE_REJECTED,
            "PASSPHRASE_REJECTED",
            Some(true),
        ),
        (
            "the same key",
            Plain,
            replace_body(UNLOCK_PASSPHRASE, old_key),
            403,
            "KeyRootOpRejected",
            SAME,
            "KEY_ROOT_OP_REJECTED",
            Some(true),
        ),
        (
            "the same key, the current one wrong",
            Plain,
            replace_body(WRONG_PASSPHRASE, old_key),
            403,
            "PassphraseRejected",
            PASSPHRASE_REJECTED,
            "PASSPHRASE_REJECTED",
            Some(true),
        ),
    ];
    run_gate_cases(
        "/admin/recovery-key/replace",
        "recovery_key.replace",
        cases,
        &[
            UNLOCK_PASSPHRASE,
            WRONG_PASSPHRASE,
            NEW_RECOVERY_KEY,
            old_key,
        ],
    );
}

/// If `key_root.bin` is missing, both routes fail after the lock: 500 `KeyRootOpFailed` with the
/// message of the reading and without a record; the held copy stays.
#[test]
fn admin_key_root_routes_fail_without_a_record_when_the_file_is_missing() {
    for path in ["/admin/passphrase/change", "/admin/recovery-key/replace"] {
        let (state, bearer) = key_root_state();
        std::fs::remove_file(key_root_path(&state)).expect("fixture: no key_root.bin");
        let before = state.audit.lock().unwrap().len();
        let body = if path.ends_with("change") {
            change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE)
        } else {
            replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY)
        };

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "KeyRootOpFailed", "{path}: {v}");
        let detail = v["detail"].as_str().expect("detail");
        assert_eq!(
            detail,
            format!(
                "stat: {} (path: {})",
                std::io::Error::from_raw_os_error(libc::ENOENT),
                key_root_path(&state).display()
            ),
            "{path}: the message of the reading"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
        assert!(s4_lock_path(&state).exists(), "{path}: after the lock");
        assert!(
            !key_root_path(&state).exists(),
            "{path}: no file is created"
        );
        assert_eq!(
            held_key_root(&state),
            unlock_root().0,
            "{path}: the copy in memory stays"
        );
    }
}

/// If the record does not reach the disk, `key_root.bin` stays (I-3): 503 `AuditFailure`, the
/// daemon stops, and the held copy stays.
///
/// In memory the record of the operation is followed by that of the failed save and that of the
/// failed operation, and at last by that of the save at the end of every request
/// (`handle_connection`), which fails too.
#[test]
fn admin_key_root_routes_write_nothing_when_the_record_misses_the_disk() {
    for (path, body, done, failed, hull) in [
        (
            "/admin/passphrase/change",
            change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE),
            "PASSPHRASE_CHANGED",
            "PASSPHRASE_CHANGE_FAILED",
            "passphrase",
        ),
        (
            "/admin/recovery-key/replace",
            replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY),
            "RECOVERY_KEY_REPLACED",
            "RECOVERY_KEY_REPLACE_FAILED",
            "recovery-key",
        ),
    ] {
        let (state, bearer) = key_root_state();
        std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");
        let file_before = key_root_on_disk(&state);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            503,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("AuditFailure"), Some("audit persist failed")),
            "{path}"
        );
        assert!(state.shutdown.is_triggered(), "{path}: the daemon stops");
        assert_eq!(
            key_root_on_disk(&state),
            file_before,
            "{path}: the file stays"
        );
        assert_eq!(
            held_key_root(&state),
            unlock_root().0,
            "{path}: the copy in memory stays"
        );
        let records = door_records_since(&state, before);
        let kinds: Vec<&str> = records.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(
            kinds,
            [
                done,
                "GATEWAY_AUDIT_FAILURE",
                failed,
                "GATEWAY_AUDIT_FAILURE"
            ],
            "{path}"
        );
        assert_eq!(
            records[2],
            [failed, "SESSION_UPDATE", hull, "audit persist failed"].map(String::from),
            "{path}: the record of the failure"
        );
    }
}

/// If the passphrase opens the hull but to another master key than that of the start, both routes
/// refuse as for a wrong passphrase: 403 `PassphraseRejected` with exactly one record; the file and
/// the held copy stay.
#[test]
fn admin_key_root_routes_refuse_a_hull_that_opens_to_another_main_key() {
    let foreign = foreign_key_root();
    for (path, action, body) in [
        (
            "/admin/passphrase/change",
            "passphrase.change",
            change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE),
        ),
        (
            "/admin/recovery-key/replace",
            "recovery_key.replace",
            replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY),
        ),
    ] {
        let mut state = unlock_proxy_state();
        let dir = state.admin.state_dir.clone();
        state.admin = AdminState::new(
            dir,
            unlock_signing_key().clone(),
            crate::key_root::RootFile::parse(&foreign).expect("fixture: the key root parses"),
            crate::cli_util::Bound::of(state.active().checked.config()),
        );
        let state = Arc::new(state);
        crate::persist::atomic_write(&key_root_path(&state), &foreign)
            .expect("fixture: key_root.bin");
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            403,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(
            (v["reason_code"].as_str(), v["detail"].as_str()),
            (Some("PassphraseRejected"), Some(PASSPHRASE_REJECTED)),
            "{path}"
        );
        assert_eq!(
            door_records_since(&state, before),
            [[
                "PROXY_REQUEST_DENY",
                "PASSPHRASE_REJECTED",
                action,
                PASSPHRASE_REJECTED
            ]
            .map(String::from)],
            "{path}"
        );
        assert_eq!(key_root_on_disk(&state), foreign, "{path}: the file stays");
        assert_eq!(
            held_key_root(&state),
            foreign,
            "{path}: the copy in memory stays"
        );
    }
}

/// As [`key_root_state`], but `write_root` writes `key_root.bin`, and the output of the daemon is
/// collected; its lines are returned too.
fn key_root_state_writing(
    write_root: fn(&std::path::Path, &[u8]) -> Result<(), crate::persist::WriteError>,
) -> (Arc<ProxyState>, String, crate::report::Collected) {
    let (sink, lines) = crate::report::collector();
    let mut state = unlock_proxy_state();
    state.admin.write_root = write_root;
    state.output = sink;
    let state = Arc::new(state);
    crate::persist::atomic_write(&key_root_path(&state), &unlock_root().0)
        .expect("fixture: key_root.bin");
    let bearer = set_lease(&state, S3_TOKEN);
    (state, bearer, lines)
}

/// The stable form of a passphrase of the cells.
fn stable_fixture(passphrase: &str) -> crate::secret_store::StablePassphrase {
    crate::secret_store::stabilize_passphrase(passphrase.as_bytes())
        .expect("fixture: the passphrase passes every rule")
}

/// The proof that `serve_session_lease` needs, here from an empty body: the cells check the hull
/// and the lease and not the body.
fn no_unlock_body() -> unlock_body::Released {
    unlock_body::release(zeroize::Zeroizing::new(Vec::new()))
}

/// If the passphrase was checked with a copy of the root file whose hull of the passphrase was
/// replaced meanwhile, there is no session: 403 as for a wrong passphrase, with exactly one record
/// and without a lease.
///
/// If only the hull of the recovery key was replaced, the same copy gives the session.
#[test]
fn a_judgement_overtaken_by_a_passphrase_change_grants_no_session() {
    let judged = crate::key_root::RootFile::parse(&unlock_root().0).expect("fixture: parses");
    let (new_passphrase, new_key) = {
        let opened = judged
            .open_to_change(&stable_fixture(UNLOCK_PASSPHRASE))
            .expect("fixture: opens");
        let key = crate::key_root::RecoveryKey::parse(NEW_RECOVERY_KEY.as_bytes())
            .expect("fixture: a valid key");
        (
            opened
                .with_passphrase(
                    &crate::passphrase::approve(stable_fixture(NEW_PASSPHRASE))
                        .expect("fixture: the new passphrase passes the check"),
                    crate::secret_store::RandomSource::os(),
                )
                .expect("fixture: a new passphrase hull"),
            opened
                .with_recovery_key(&key, crate::secret_store::RandomSource::os())
                .expect("fixture: a new key hull"),
        )
    };
    let (state, _) = key_root_state();
    end_lease(&state);
    state.admin.session.lock().unwrap().key_root = new_passphrase;
    let before = state.audit.lock().unwrap().len();

    // Fixture trap: the end of the client is closed. If the copy gave a lease after all, that would
    // end when the head is written, instead of waiting for the deadline.
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
    drop(client);
    match serve_session_lease(
        "uid:7",
        "session.unlock",
        &server,
        &state,
        &some_caller(),
        &judged,
        no_unlock_body(),
    ) {
        Handled::Respond(resp) => {
            assert_eq!(resp.http_status(), 403);
            let v: serde_json::Value =
                serde_json::from_slice(&resp.to_bytes()).expect("test: the response is JSON");
            assert_eq!(
                (v["reason_code"].as_str(), v["detail"].as_str()),
                (Some("PassphraseRejected"), Some(PASSPHRASE_REJECTED))
            );
        }
        _ => panic!("the outdated copy gives out no lease"),
    }
    assert!(!state.admin.unlocked(), "no lease");
    let booked = format!("{PASSPHRASE_REJECTED};{}", some_caller().fields());
    assert_eq!(
        door_records_since(&state, before),
        [[
            "PROXY_REQUEST_DENY",
            "PASSPHRASE_REJECTED",
            "session.unlock",
            &booked
        ]
        .map(String::from)]
    );

    // While a session has the lease, the old copy gives 403 too and not 409: whoever does not have
    // the passphrase any more learns nothing about that session.
    let _bearer = set_lease(&state, S3_TOKEN);
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(5));
    drop(client);
    match serve_session_lease(
        "uid:7",
        "session.unlock",
        &server,
        &state,
        &some_caller(),
        &judged,
        no_unlock_body(),
    ) {
        Handled::Respond(resp) => assert_eq!(resp.http_status(), 403),
        _ => panic!("the outdated copy gives out no lease"),
    }
    assert!(state.admin.unlocked(), "the lease of the session stays");
    end_lease(&state);

    state.admin.session.lock().unwrap().key_root = new_key;
    let (client, server) = crate::test_support::unix_pair(Duration::from_secs(60));
    let st = Arc::clone(&state);
    let copy = judged.clone();
    let handle = std::thread::spawn(move || {
        assert!(matches!(
            serve_session_lease(
                "uid:7",
                "session.unlock",
                &server,
                &st,
                &some_caller(),
                &copy,
                no_unlock_body()
            ),
            Handled::SessionDone
        ));
    });
    let (head, _) = crate::test_support::http_read_head(&mut &client).expect("response head");
    assert_eq!(
        head.status, 101,
        "the same copy gives out the session: {head:?}"
    );
    drop(client);
    join_within(handle, Duration::from_secs(10));
}

/// If the session ends after the gate at the beginning and before the write, the route writes
/// nothing: 403 `SessionRequired`, `key_root.bin` and the held copy stay, and the record of the
/// change is followed by that of the failure.
///
/// Fixture trap: the cell holds the slot for derivations (I-54) until the file `gateway.lock`
/// exists. By then the route has passed the gate and waits before it checks the passphrase; only
/// then does the lease end.
#[test]
fn a_session_ended_before_the_commit_writes_nothing() {
    let (state, bearer) = key_root_state();
    let file_before = key_root_on_disk(&state);
    let before = state.audit.lock().unwrap().len();
    let slot = crate::key_root::lock_kdf_slot_for_test();
    let st = Arc::clone(&state);
    let route = std::thread::spawn(move || {
        s3_request(
            &st,
            "POST",
            "/admin/passphrase/change",
            &[("Authorization", &bearer)],
            change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE).as_bytes(),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !s4_lock_path(&state).exists() {
        assert!(Instant::now() < deadline, "the route takes gateway.lock");
        std::thread::sleep(Duration::from_millis(10));
    }
    end_lease(&state);
    drop(slot);

    let resp = route.join().expect("the route thread");
    assert_eq!(
        resp.status,
        403,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.json()["reason_code"], "SessionRequired");
    assert_eq!(key_root_on_disk(&state), file_before, "the file stays");
    assert_eq!(
        held_key_root(&state),
        unlock_root().0,
        "the copy in memory stays"
    );
    assert_eq!(
        door_records_since(&state, before),
        [
            ["PASSPHRASE_CHANGED", "SESSION_UPDATE", "passphrase", ""].map(String::from),
            [
                "PASSPHRASE_CHANGE_FAILED",
                "SESSION_UPDATE",
                "passphrase",
                "the session ended before key_root.bin was written"
            ]
            .map(String::from),
        ]
    );
}

/// If the writing leaves `key_root.bin` as it was, the held copy stays too: 500 `KeyRootOpFailed`
/// with the cause and the sentence of the hull. The record of the change is followed by that of the
/// failure, and the output of the daemon stays empty.
///
/// When the file is written, the record of the change is on disk already
/// (I-3).
#[test]
fn a_write_that_leaves_key_root_unchanged_keeps_the_held_file() {
    fn unchanged(path: &std::path::Path, _: &[u8]) -> Result<(), crate::persist::WriteError> {
        let chain = std::fs::read_to_string(path.with_file_name("audit.json")).unwrap_or_default();
        assert!(
            chain.contains("PASSPHRASE_CHANGED"),
            "the record is on the disk before the file"
        );
        Err(crate::persist::WriteError::Unchanged(
            std::io::Error::other("fixture: no space"),
        ))
    }
    let (state, bearer, lines) = key_root_state_writing(unchanged);
    let file_before = key_root_on_disk(&state);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/passphrase/change",
        &[("Authorization", &bearer)],
        change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE).as_bytes(),
    );
    assert_eq!(
        resp.status,
        500,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (v["reason_code"].as_str(), v["detail"].as_str()),
        (
            Some("KeyRootOpFailed"),
            Some("cannot replace key_root.bin: fixture: no space - the passphrase is unchanged")
        )
    );
    assert_eq!(key_root_on_disk(&state), file_before, "the file stays");
    assert_eq!(
        held_key_root(&state),
        unlock_root().0,
        "the copy in memory stays"
    );
    assert_eq!(
        door_records_since(&state, before),
        [
            ["PASSPHRASE_CHANGED", "SESSION_UPDATE", "passphrase", ""].map(String::from),
            [
                "PASSPHRASE_CHANGE_FAILED",
                "SESSION_UPDATE",
                "passphrase",
                "cannot replace key_root.bin: fixture: no space"
            ]
            .map(String::from),
        ]
    );
    assert!(
        lines.lock().expect("fixture: lines lock").is_empty(),
        "an unchanged file reports no line"
    );
}

/// If `key_root.bin` has the new content but its directory was not synced, the new hull holds: 200
/// with the warning `directory_sync_failed`, the held copy is the written file, and there is only
/// the record of the replacing.
///
/// The output of the daemon says in one line that after a power loss the old recovery key can apply
/// again.
#[test]
fn a_write_without_directory_sync_applies_and_warns() {
    fn replaced(path: &std::path::Path, data: &[u8]) -> Result<(), crate::persist::WriteError> {
        crate::persist::atomic_write(path, data)?;
        Err(crate::persist::WriteError::Replaced(std::io::Error::other(
            "fixture: no directory sync",
        )))
    }
    let (state, bearer, lines) = key_root_state_writing(replaced);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/recovery-key/replace",
        &[("Authorization", &bearer)],
        replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY).as_bytes(),
    );
    assert_eq!(
        admin_ok_body(&resp, "recovery key replace"),
        serde_json::json!({ "recovery_key": "replaced", "warnings": ["directory_sync_failed"] })
    );
    let file_after = key_root_on_disk(&state);
    assert_eq!(
        opened_by_recovery_key(&file_after, NEW_RECOVERY_KEY),
        Some(unlock_signing_key().to_bytes()),
        "the new hull is in the file"
    );
    assert_eq!(
        held_key_root(&state),
        file_after,
        "the copy in memory is the written file"
    );
    assert_eq!(
        door_records_since(&state, before),
        [[
            "RECOVERY_KEY_REPLACED",
            "SESSION_UPDATE",
            "recovery-key",
            ""
        ]
        .map(String::from)]
    );
    assert_eq!(
        *lines.lock().expect("fixture: lines lock"),
        [(
            crate::report::Stream::Stderr,
            "warning: key_root.bin replaced, directory sync failed: fixture: no directory sync - \
             the new recovery key applies, after a power loss the old one can apply again"
                .to_string()
        )],
        "the output names the case in one line"
    );
}

/// If the random source gives no salt, there is no new hull at either route: 500 `KeyRootOpFailed`
/// with the message of the source and without a record; the file and the held copy stay.
#[test]
fn a_missing_random_source_writes_nothing() {
    for (path, body) in [
        (
            "/admin/passphrase/change",
            change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE),
        ),
        (
            "/admin/recovery-key/replace",
            replace_body(UNLOCK_PASSPHRASE, NEW_RECOVERY_KEY),
        ),
    ] {
        let mut state = unlock_proxy_state();
        state.admin.random = crate::secret_store::RandomSource::from_fn(|_| {
            Err(crate::test_support::random_failure())
        });
        let state = Arc::new(state);
        crate::persist::atomic_write(&key_root_path(&state), &unlock_root().0)
            .expect("fixture: key_root.bin");
        let bearer = set_lease(&state, S3_TOKEN);
        let before = state.audit.lock().unwrap().len();

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.as_bytes(),
        );
        assert_eq!(
            resp.status,
            500,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["reason_code"], "KeyRootOpFailed", "{path}: {v}");
        assert_eq!(
            v["detail"],
            format!("random source: {}", crate::test_support::random_failure()),
            "{path}: the message of the source"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "{path}: no record"
        );
        assert_eq!(
            key_root_on_disk(&state),
            unlock_root().0,
            "{path}: the file stays"
        );
        assert_eq!(
            held_key_root(&state),
            unlock_root().0,
            "{path}: the copy in memory stays"
        );
    }
}

/// If the chain refuses the record of the change, `key_root.bin` stays: 503 `AuditFailure` with the
/// sentence about the appending, the daemon stops (stage 4 of I-3), and the file and the held copy
/// stay.
#[test]
fn a_record_the_chain_refuses_writes_nothing() {
    let (state, bearer) = key_root_state();
    state
        .audit
        .lock()
        .unwrap()
        .set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let file_before = key_root_on_disk(&state);

    let resp = s3_request(
        &state,
        "POST",
        "/admin/passphrase/change",
        &[("Authorization", &bearer)],
        change_body(UNLOCK_PASSPHRASE, NEW_PASSPHRASE).as_bytes(),
    );
    assert_eq!(
        resp.status,
        503,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        (v["reason_code"].as_str(), v["detail"].as_str()),
        (Some("AuditFailure"), Some("audit append failed"))
    );
    assert!(state.shutdown.is_triggered(), "the daemon stops");
    assert_eq!(key_root_on_disk(&state), file_before, "the file stays");
    assert_eq!(
        held_key_root(&state),
        unlock_root().0,
        "the copy in memory stays"
    );
}
