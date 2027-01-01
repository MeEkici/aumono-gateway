//! The routes of the administration for secrets, as module tests: storing, deleting and listing
//! with a session, each checked in the file, in the chain on disk and in the answer; no value is in
//! an answer or in the chain. While the slot for derivations is taken all three end in time, and at
//! the cap storing and listing do. Included via `#[path]` in `proxy_admin_ops_tests.rs`
//! (`mod secrets`). ⛔ PATH TRAP: `super::` is `proxy::tests::admin` here, NOT `proxy`.

use super::*;

// -- Storing, deleting and listing --
//
// The requests are literal HTTP, and httparse reads the answers. The path of the file is a LITERAL
// and not a constant of the program, as in `s2_archive_dir`: otherwise the cells would silently
// follow a new name. All three routes need a session.

/// The three routes, each with its method, `action` and a valid body.
fn s3_routes() -> [(&'static str, &'static str, &'static str, &'static [u8]); 3] {
    [
        (
            "POST",
            "/admin/secret/set",
            "secret.set",
            &br#"{"name":"API_KEY","value":"v"}"#[..],
        ),
        (
            "POST",
            "/admin/secret/delete",
            "secret.delete",
            &br#"{"name":"API_KEY"}"#[..],
        ),
        ("GET", "/admin/secrets", "secret.list", &b""[..]),
    ]
}

/// The gate of the session at the three routes: a lease, a bearer and the right token are needed.
/// If one of them is missing, the answer is 403 `SessionRequired` with exactly one record
/// `SESSION_REQUIRED` and the `action` of the route, and the secret store is not touched.
///
/// The counterparts with all three are the cells below in which the routes succeed.
#[test]
fn admin_secret_routes_require_a_session() {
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
    for (method, path, action, body) in s3_routes() {
        for (name, lease, bearer) in cases {
            let state = Arc::new(admin_proxy_state());
            let before = state.audit.lock().unwrap().len();
            if let Some(token) = lease {
                set_lease(&state, token);
            }
            let headers: Vec<(&str, &str)> = bearer
                .map(|b| vec![("Authorization", b)])
                .unwrap_or_default();
            let resp = s3_request(&state, method, path, &headers, body);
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
            // The gate comes BEFORE the secret store, so that books nothing. Without this check a
            // handler that writes into the chain before it checks the session would not be noticed:
            // the denial alone only shows that it refused IN THE END.
            assert!(
                audit
                    .records()
                    .iter()
                    .all(|r| !r.event_kind.starts_with("SECRET_STORE_")),
                "{path} / {name}: nothing booked in the layer of the secrets"
            );
            drop(audit);
            assert!(
                !state.admin.state_dir.join("secrets.gwss").exists(),
                "{path} / {name}: the gate holds BEFORE any file"
            );
        }
    }
}

/// If the chain on disk cannot be merged, each of the three routes gives 503 `AuditFailure` with
/// the sentence of the merge; the cause is in one line at the output of the daemon.
#[test]
fn admin_secret_routes_fail_closed_when_the_chain_is_not_mergeable() {
    for (method, path, _action, body) in s3_routes() {
        let (state, seen) = state_seeing_each_line(admin_proxy_state);
        let bearer = set_lease(&state, S3_TOKEN);
        std::fs::write(&state.audit_path, b"{not a chain").expect("fixture: a broken chain");
        let resp = s3_request(&state, method, path, &[("Authorization", &bearer)], body);
        assert_eq!(
            resp.status,
            503,
            "{path}: body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v = resp.json();
        assert_eq!(v["status"], "error", "{path}: {v}");
        assert_eq!(v["reason_code"], "AuditFailure", "{path}: {v}");
        assert_eq!(
            v["detail"], "audit chain merge did not complete",
            "{path}: {v}"
        );
        assert_eq!(
            stderr_lines_with(&seen, "error: audit chain merge"),
            [format!(
                "error: audit chain merge did not complete: {}",
                premerge_cause(&state.audit_path)
            )],
            "{path}"
        );
    }
}

/// `POST /admin/secret/set` stores the value and saves the record.
///
/// ⛔ The cell looks at THREE PLACES: the FILE of the secret store has the value, as a second store
/// reads it; the chain is on DISK, with the id of the operator and the counter; and in memory there
/// is EXACTLY one record more. With only a 200 the records could stay in memory and be gone when
/// the process ends.
///
/// The value has the largest length, 4 096 bytes, with spaces at both ends and characters that JSON
/// writes with a `\`; it is in the file unchanged.
#[test]
fn admin_secret_set_stores_the_value_and_persists_the_record() {
    const START: &str = " sk-\"s3\"\\stored";
    let value = format!("{START}{} ", "x".repeat(4095 - START.len()));
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    let before = state.audit.lock().unwrap().len();

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        serde_json::json!({ "name": "API_KEY", "value": value })
            .to_string()
            .as_bytes(),
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );

    // The file: a SECOND store decrypts the value.
    let stored = s3_read_back(&state, "API_KEY").expect("the value must be in the file");
    assert!(
        stored == value,
        "the value is unchanged in the file: {} bytes, {:?}",
        stored.len(),
        stored.get(..START.len())
    );

    // The chain ON DISK has exactly one WRITE, with the id of the operator and the counter in its
    // detail.
    let disk = s3_chain_on_disk(&state);
    let writes: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_WRITE")
        .collect();
    assert_eq!(writes.len(), 1, "exactly one WRITE on the disk");
    assert_eq!(writes[0].subject_id, format!("uid:{}", own_uid()));
    assert_eq!(writes[0].detail, "ss_counter:1");
    assert_eq!(writes[0].resource_ref, "API_KEY");

    // The memory has exactly one record more, the WRITE.
    assert_eq!(state.audit.lock().unwrap().len(), before + 1);
}

/// Storing and deleting refuse an invalid name BEFORE any file is touched (`FileSecretStore` checks
/// it before it takes the lock): the file of the secret store is not even created. The refusal is in
/// the chain on disk as `SECRET_STORE_REJECTED` with its reason, and neither the chain nor the
/// answer has the name: it can be a key that was typed in the wrong field.
#[test]
fn admin_secret_routes_refuse_an_invalid_name_and_keep_it_out_of_the_chain() {
    let typed_key = format!("sk-ant-api03-{}", "aB3_".repeat(24));
    for (path, name, reason) in [
        (
            "/admin/secret/set",
            "../escape",
            "contains invalid character: 0x2f",
        ),
        (
            "/admin/secret/set",
            typed_key.as_str(),
            "too long: 109 > 72",
        ),
        (
            "/admin/secret/delete",
            typed_key.as_str(),
            "too long: 109 > 72",
        ),
    ] {
        let state = Arc::new(admin_proxy_state());
        let bearer = set_lease(&state, S3_TOKEN);
        let mut body = serde_json::json!({ "name": name });
        if path.ends_with("set") {
            body["value"] = "v".into();
        }

        let resp = s3_request(
            &state,
            "POST",
            path,
            &[("Authorization", &bearer)],
            body.to_string().as_bytes(),
        );
        let answer = String::from_utf8_lossy(&resp.body).into_owned();
        // EXACTLY 400, an error of the client (RFC 9110 §15.5.1). A check for anything but 200 would
        // let a 500 pass and call it an error of the server.
        assert_eq!(resp.status, 400, "{path}, {reason}: {answer}");
        assert!(!answer.contains(name), "{path}: {answer}");
        assert!(
            !state.admin.state_dir.join("secrets.gwss").exists(),
            "{path}: the name fails before the file is touched: no store file"
        );
        let disk = s3_chain_on_disk(&state);
        let refused: Vec<_> = disk
            .records()
            .iter()
            .filter(|r| r.event_kind == "SECRET_STORE_REJECTED")
            .map(|r| (r.detail.as_str(), r.resource_ref.as_str()))
            .collect();
        assert_eq!(
            refused,
            [(format!("invalid secret name: {reason}").as_str(), "")],
            "{path}: for the forensics the rejection belongs on the disk"
        );
        let chain = std::fs::read_to_string(&state.audit_path).expect("the chain is readable");
        assert!(!chain.contains(name), "{path}: the name is in no record");
    }
}

/// `POST /admin/secret/delete` removes the value and saves the record: the file does NOT have the
/// value any more, and the chain on disk has exactly one DELETE with the id of the operator.
#[test]
fn admin_secret_delete_removes_the_value_and_persists_the_record() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "API_KEY", "sk-s3-doomed");
    assert_eq!(
        s3_read_back(&state, "API_KEY").expect("fixture: the value is in the file"),
        "sk-s3-doomed"
    );

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/delete",
        &[("Authorization", &bearer)],
        br#"{"name":"API_KEY"}"#,
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );

    assert!(
        s3_is_gone(&state, "API_KEY"),
        "after the deletion the entry is `NotFound`, not just any error"
    );
    let disk = s3_chain_on_disk(&state);
    let deletes: Vec<_> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_DELETE")
        .collect();
    assert_eq!(deletes.len(), 1, "exactly one DELETE on the disk");
    assert_eq!(deletes[0].subject_id, format!("uid:{}", own_uid()));
    assert_eq!(deletes[0].resource_ref, "API_KEY");
}

/// An unknown name is "not found" and no success, and the file does not change.
#[test]
fn admin_secret_delete_of_a_missing_name_is_not_found() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "KEEP", "sk-s3-keeper");
    let before = std::fs::read(state.admin.state_dir.join("secrets.gwss"))
        .expect("fixture: the store file exists after the set");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/delete",
        &[("Authorization", &bearer)],
        br#"{"name":"NEVER_STORED"}"#,
    );
    // RFC 9110 §15.5.5: there is no such resource.
    assert_eq!(
        resp.status,
        404,
        "an unknown name is 'not found': {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(
        std::fs::read(state.admin.state_dir.join("secrets.gwss")).expect("store file"),
        before,
        "the failure must not touch the file"
    );
    assert_eq!(
        s3_read_back(&state, "KEEP").expect("the foreign secret stays readable"),
        "sk-s3-keeper",
        "the foreign secret stays untouched"
    );
}

/// `GET /admin/secrets` gives the NAMES and ⛔ NO VALUE (I-8). The cell searches the whole answer
/// for the bytes of the values and not only single fields, where it would miss a value in a
/// message.
#[test]
fn admin_secret_list_returns_names_without_values() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "ALPHA", "sk-s3-alpha-marker");
    s3_set(&state, &bearer, "BETA", "sk-s3-beta-marker");

    let resp = s3_request(
        &state,
        "GET",
        "/admin/secrets",
        &[("Authorization", &bearer)],
        b"",
    );
    assert_eq!(
        resp.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    // EXACTLY these names: a search in the text would also find a name in a message and would miss
    // a third entry.
    //
    // ⛔ The data is under `body`; only errors have their fields at the top. At the wrong level
    // `serde_json` silently gives `Null` and no error.
    let v = resp.json();
    assert_eq!(
        v["body"]["names"],
        serde_json::json!(["ALPHA", "BETA"]),
        "exactly the two names, sorted: {v}"
    );
    let raw = String::from_utf8_lossy(&resp.body).to_string();
    for leak in ["sk-s3-alpha-marker", "sk-s3-beta-marker"] {
        assert!(
            !raw.contains(leak),
            "I-8: the VALUE must never reach the answer ({leak}): {raw}"
        );
    }
    let disk = s3_chain_on_disk(&state);
    let read = disk
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_READ")
        .expect("the read record of the list");
    assert_eq!(read.subject_id, format!("uid:{}", own_uid()));
}

/// If the file of the secret store is broken, the list says so as a STATE (200 with `state`), as
/// `/admin/policy` does for its files. Otherwise the operator and the user interface would see an
/// error of the server instead of what is wrong.
#[test]
fn admin_secret_list_reports_a_broken_store_as_state_not_error() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "ALPHA", "sk-s3-alpha");
    std::fs::write(
        state.admin.state_dir.join("secrets.gwss"),
        b"not a secret store at all",
    )
    .expect("fixture: compromise the file");

    let resp = s3_request(
        &state,
        "GET",
        "/admin/secrets",
        &[("Authorization", &bearer)],
        b"",
    );
    assert_eq!(
        resp.status,
        200,
        "what is found in the file is a state, not a bad request: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = resp.json();
    assert_eq!(
        v["body"]["state"], "unreadable",
        "the state must be named in the answer: {v}"
    );
}

/// If another process writes into the chain between two operations of the daemon, its record MUST
/// survive the next write of the daemon, and the counters go on instead of colliding.
///
/// ⛔ LIMIT: the cell does not show WHICH step keeps the record. Both do: the merge before the
/// operation, and the save, which merges too. If only one of them were missing, the cell would
/// still pass.
///
/// ⛔ The counter comes from the head of the FILE and NOT from the chain.
#[test]
fn admin_secret_set_keeps_a_record_written_meanwhile() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");

    // Another writer appends to the FILE and not to the memory of the daemon, as the CLI does next
    // to it.
    let mut foreign = s3_chain_on_disk(&state);
    foreign
        .append(&admin_test_event(
            crate::audit::EventKind::KillSwitchTriggered,
            "foreign",
        ))
        .expect("fixture: a foreign record");
    foreign
        .save_to_file(&state.audit_path)
        .expect("fixture: save the foreign chain");

    s3_set(&state, &bearer, "SECOND", "sk-s3-second");

    let disk = s3_chain_on_disk(&state);
    assert!(
        disk.records()
            .iter()
            .any(|r| r.event_kind == "KILL_SWITCH_TRIGGERED"),
        "the foreign record must not disappear: {:?}",
        disk.records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>()
    );
    // Two writes, two different counters.
    let counters: Vec<&str> = disk
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_WRITE")
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(counters, vec!["ss_counter:1", "ss_counter:2"]);
}

/// If the file of the secret store disappears after a write of the CLI, the daemon reports a
/// rollback and does not take it for a first start (`SECRET_STORE_SPEC` §6.3), even if its memory
/// does not know the counter of the CLI. Otherwise it would silently create a new store: the old
/// secrets would be gone, and nobody would see the attack.
///
/// Two things ensure this: the merge before the operation, and `store()`, which reads the chain on
/// disk itself before it checks the anchor (`SECRET_STORE_SPEC` §5.6).
///
/// ⛔ FIXTURE TRAP: the CLI writes through a SECOND store with a chain of its OWN. The memory of the
/// daemon must not know of it, or the cell would only check that memory. The chain of the CLI has
/// the same key as that of the daemon, as a real CLI gets it from the same passphrase; otherwise
/// the merge would put the chain aside as corrupted, and the cell would check that.
#[test]
fn admin_secret_set_sees_a_deleted_store_through_the_chain_on_disk() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);

    // The CLI stores a secret: the file AND the chain are on disk, and the memory of the daemon
    // stays empty.
    let cli_store = FileSecretStore::new(&state.admin.state_dir);
    let mut cli_audit = KeyedChain::new(&DAEMON_AUDIT_KEY);
    cli_store
        .store(
            "FIRST",
            &crate::secret::SecretValue::new("sk-s3-cli".to_string()),
            &crate::secret_store::tests::test_key(),
            &mut cli_audit,
            "uid:cli",
        )
        .expect("fixture: a write by the CLI");
    assert_eq!(
        state.audit.lock().unwrap().len(),
        0,
        "FIXTURE CHECKS ITSELF: the daemon must NOT have the record of the CLI in RAM"
    );

    // The store disappears, but the chain on disk still says that there was one.
    std::fs::remove_file(state.admin.state_dir.join("secrets.gwss"))
        .expect("fixture: remove the store file");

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
        "the deleted store MUST show as a rollback, not as a first start: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let disk = s3_chain_on_disk(&state);
    assert!(
        disk.records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "what was found belongs in the chain: {:?}",
        disk.records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>()
    );
}

/// A FAILED operation leaves its record on disk too: the chain has a counter and the file is gone,
/// which is a rollback (`SECRET_STORE_SPEC` §5.6). Otherwise exactly what shows an attack would be
/// lost when the process ends.
///
/// ⛔ The handler does NOT save it: `store()` books the record and returns an error, and the handler
/// only answers. The save at the end of the connection does (`proxy_booking.rs::persist_audit`),
/// which comes after EVERY request. So a second save in the handler would be of no use.
#[test]
fn admin_secret_set_persists_the_record_of_a_failed_operation() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
    std::fs::remove_file(state.admin.state_dir.join("secrets.gwss"))
        .expect("fixture: remove the store file");

    let resp = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        br#"{"name":"SECOND","value":"sk-s3-second"}"#,
    );
    // RFC 9110 §15.6.1: an unexpected state of the server. NOT 503, since a rollback does not go
    // away by itself.
    assert_eq!(
        resp.status,
        500,
        "a rollback that was found is a state of the server: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let disk = s3_chain_on_disk(&state);
    assert!(
        disk.records()
            .iter()
            .any(|r| r.event_kind == "SECRET_STORE_ROLLBACK_DETECTED"),
        "the trace of the failure belongs ON THE DISK, not in RAM: {:?}",
        disk.records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>()
    );
}

/// The result of `op` if it ends while the cell holds the slot for derivations (I-54). If it does
/// not end within ten seconds, the slot is released and `op` ends after that; then it is `None`:
/// `op` has waited for the slot, so it derives.
fn completes_while_the_kdf_slot_is_held<T: Send + 'static>(
    op: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let slot = crate::key_root::lock_kdf_slot_for_test();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        tx.send(op())
            .expect("fixture: the receiver lives until the join");
    });
    let done = rx.recv_timeout(std::time::Duration::from_secs(10)).ok();
    drop(slot);
    handle
        .join()
        .expect("the run ends after the release of the slot");
    done
}

/// The routes for secrets derive no key: while the slot for derivations is held, all three end in
/// time.
///
/// Fixture trap: the value for `delete` is stored before the slot is taken.
#[test]
fn admin_secret_routes_derive_no_key_while_the_kdf_slot_is_held() {
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
    for (method, path, body) in [
        (
            "POST",
            "/admin/secret/set",
            &br#"{"name":"SECOND","value":"sk-s3-second"}"#[..],
        ),
        ("POST", "/admin/secret/delete", &br#"{"name":"FIRST"}"#[..]),
        ("GET", "/admin/secrets", &b""[..]),
    ] {
        let st = Arc::clone(&state);
        let auth = bearer.clone();
        let resp = completes_while_the_kdf_slot_is_held(move || {
            s3_request(&st, method, path, &[("Authorization", &auth)], body)
        })
        .unwrap_or_else(|| panic!("{path} waits at the KDF slot"));
        assert_eq!(
            resp.status,
            200,
            "{path}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
}

/// The loader of the daemon derives no key: while the slot for derivations is held, it loads the
/// key of a provider in time.
#[test]
fn the_provider_key_loader_derives_no_key_while_the_kdf_slot_is_held() {
    let state = Arc::new(admin_proxy_state());
    {
        let mut chain = state.audit.lock().unwrap();
        state
            .secret_store
            .store_provider_secret(
                "anthropic",
                &crate::secret::SecretValue::new("sk-loader-probe".to_string()),
                &state.store_key,
                &mut chain,
                "uid:probe",
            )
            .expect("fixture: store the key");
    }
    let st = Arc::clone(&state);
    let loaded = completes_while_the_kdf_slot_is_held(move || {
        let chain = st.audit.lock().unwrap();
        let mut sink = crate::audit::RequestBuffer::new();
        st.secret_store
            .load_provider_secret("anthropic", &st.store_key, &chain, &mut sink, "uid:probe")
            .map(|v| v.value().expose().to_string())
    })
    .expect("the loader waits at the KDF slot");
    assert_eq!(loaded.expect("the key loads"), "sk-loader-probe");
}

// -- Providers whose key does not load --

/// A gateway with the permitted provider `anthropic` and a secret store without its key, and the
/// bearer of an open session.
fn service_without_its_key() -> (Arc<ProxyState>, String) {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::anthropic_descriptor()],
    };
    let state = s4b_state(&s1_add_form_policy(), &config);
    let bearer = set_lease(&state, S3_TOKEN);
    (state, bearer)
}

/// `key_failed` from `GET /admin/providers`.
fn services_whose_key_fails(state: &Arc<ProxyState>) -> serde_json::Value {
    admin_ok_body(&admin_get(state, "/admin/providers"), "list")["key_failed"].clone()
}

/// Loads the key through the loader of the request, as the connector does, and then ends without a
/// provider: with [`AiConnectorError::Egress`] if the key was loaded, otherwise with the error that
/// the connector would give.
fn up_to_the_key(
    params: &AiRequestParams<'_>,
    audit: &mut crate::audit::RequestBuffer,
) -> AiConnectorError {
    let load = params
        .api_key_loader
        .expect("fixture: the service needs a key");
    match load(audit) {
        Ok(_) => AiConnectorError::Egress,
        Err(crate::secret_store::SecretStoreError::Audit(e)) => AiConnectorError::Audit(e),
        Err(_) => AiConnectorError::SecretLoad,
    }
}

/// Sends a request to `anthropic` that goes as far as its key ([`up_to_the_key`]), with a stream or
/// without; returns the status of the answer.
fn ask_anthropic(state: &Arc<ProxyState>, streamed: bool) -> u16 {
    let active = state.active();
    let subject_id = format!("uid:{}", own_uid());
    let request = serde_json::json!({
        "action": "ai.request", "provider": "anthropic", "model": "m",
        "body": { "model": "m" }, "stream": streamed,
    });
    let request =
        AiProxyRequest::parse(request.to_string().as_bytes()).expect("fixture: the request parses");
    if !streamed {
        return route_request_with(
            &subject_id,
            &request,
            state,
            &active,
            &some_caller(),
            |params, _, audit| Err(up_to_the_key(&params, audit)),
        )
        .http_status();
    }
    let (_client, server) = crate::test_support::unix_pair(Duration::from_secs(30));
    match handle_ai_stream_with(
        &subject_id,
        &request,
        &server,
        state,
        &active,
        &some_caller(),
        |params, _, audit| Err(up_to_the_key(&params, audit)),
    ) {
        Handled::Respond(resp) => resp.http_status(),
        _ => panic!("no stream opens"),
    }
}

/// If the key of a provider does not load, the list of the providers names it, after a request with
/// a stream or without, and books nothing. Once the key loads at a later request, the list does not
/// name it any more.
///
/// Fixture trap: the key is stored without the gateway; otherwise the storing itself would already
/// remove the note.
#[test]
fn a_service_whose_key_does_not_load_is_named_until_it_loads() {
    for streamed in [false, true] {
        let (state, _) = service_without_its_key();
        assert_eq!(
            services_whose_key_fails(&state),
            serde_json::json!([]),
            "streamed {streamed}: before the first request"
        );

        assert_eq!(ask_anthropic(&state, streamed), 500, "the key is missing");
        let before = state.audit.lock().unwrap().len();
        assert_eq!(
            services_whose_key_fails(&state),
            serde_json::json!(["anthropic"]),
            "streamed {streamed}: named"
        );
        assert_eq!(
            state.audit.lock().unwrap().len(),
            before,
            "streamed {streamed}: the list books nothing"
        );

        state
            .secret_store
            .store_provider_secret(
                "anthropic",
                &crate::secret::SecretValue::new("sk-beside".to_string()),
                &state.store_key,
                &mut state.audit.lock().unwrap(),
                "uid:beside",
            )
            .expect("fixture: the key beside the gateway");
        assert_eq!(
            services_whose_key_fails(&state),
            serde_json::json!(["anthropic"]),
            "streamed {streamed}: until the next request"
        );
        assert_eq!(ask_anthropic(&state, streamed), 502, "the key loads");
        assert_eq!(
            services_whose_key_fails(&state),
            serde_json::json!([]),
            "streamed {streamed}: no longer"
        );
    }
}

/// Storing the missing key under its name removes the note; another name or a value that is refused
/// does not.
#[test]
fn storing_the_missing_key_clears_its_note_and_no_other_name_does() {
    let (state, bearer) = service_without_its_key();
    assert_eq!(ask_anthropic(&state, false), 500);
    let set = |name: &str, value: &str| {
        s3_request(
            &state,
            "POST",
            "/admin/secret/set",
            &[("Authorization", &bearer)],
            serde_json::json!({ "name": name, "value": value })
                .to_string()
                .as_bytes(),
        )
        .status
    };
    let too_long = "x".repeat(4097);
    for (name, value, status, named) in [
        ("openai-api-key", "sk-other", 200, vec!["anthropic"]),
        (
            "anthropic-api-key",
            too_long.as_str(),
            400,
            vec!["anthropic"],
        ),
        ("anthropic-api-key", "sk-stored", 200, vec![]),
    ] {
        assert_eq!(set(name, value), status, "{name}: {} bytes", value.len());
        assert_eq!(
            services_whose_key_fails(&state),
            serde_json::json!(named),
            "{name}: {} bytes",
            value.len()
        );
    }
}

/// An error of the chain while loading says nothing about the key: it sets no note and leaves one
/// that is there. Each provider has its own.
#[test]
fn an_error_of_the_chain_neither_sets_nor_clears_a_note() {
    use crate::secret_store::SecretStoreError;
    let admin = AdminState::inert_for_test();
    let chain = || {
        let error = crate::audit::AuditError::RecordHashMismatch { seq: 1 };
        Err::<(), _>(SecretStoreError::Audit(error))
    };
    let fails = || (admin.key_fails("anthropic"), admin.key_fails("openai"));

    admin.note_key("anthropic", &chain());
    assert_eq!(fails(), (false, false), "sets none");
    let missing = SecretStoreError::NotFound("anthropic-api-key".to_string());
    admin.note_key("anthropic", &Err::<(), _>(missing));
    admin.note_key("anthropic", &chain());
    assert_eq!(fails(), (true, false), "leaves it");
    admin.note_key("openai", &Ok(()));
    assert_eq!(fails(), (true, false), "another service clears its own");
    admin.note_key("anthropic", &Ok(()));
    assert_eq!(fails(), (false, false), "loaded");
}

/// If the secret store itself cannot be read, the provider is named too. If the store accepts a
/// value after that, under whatever name, it could be read again, and the note is removed.
#[test]
fn a_service_is_named_when_the_vault_itself_cannot_be_read() {
    let (state, bearer) = service_without_its_key();
    s3_set(&state, &bearer, "anthropic-api-key", "sk-in-place");
    let vault = s4b_secret_file(&state);
    let good = std::fs::read(&vault).expect("fixture: the vault is readable");
    std::fs::write(&vault, b"not a secret store at all").expect("fixture: a broken vault");
    assert_eq!(ask_anthropic(&state, false), 500, "the vault is broken");
    assert_eq!(
        services_whose_key_fails(&state),
        serde_json::json!(["anthropic"])
    );

    std::fs::write(&vault, good).expect("fixture: the vault back in place");
    s3_set(&state, &bearer, "other", "sk-other");
    assert_eq!(services_whose_key_fails(&state), serde_json::json!([]));
}

/// A provider that the files do not name any more is not in `key_failed`, even with a note. If the
/// operator adds it again with its key, the old note is gone.
///
/// Fixture trap: only the config in force names the provider and not the files, as after a removing
/// and before the reload.
#[test]
fn a_removed_and_added_service_carries_no_old_note() {
    let state = s4b_state(&s4b_init_form_policy(), &s4b_no_provider_config());
    let bearer = set_lease(&state, S3_TOKEN);
    assert_eq!(ask_anthropic(&state, false), 500);
    assert_eq!(
        services_whose_key_fails(&state),
        serde_json::json!([]),
        "removed"
    );
    let resp = s3_request(
        &state,
        "POST",
        "/admin/providers/add",
        &[("Authorization", &bearer)],
        br#"{"name":"anthropic","api_key":"sk-anew"}"#,
    );
    admin_ok_body(&resp, "add");
    let listed = admin_ok_body(&admin_get(&state, "/admin/providers"), "list");
    assert_eq!(listed["providers"][0]["name"], "anthropic", "{listed}");
    assert_eq!(listed["key_failed"], serde_json::json!([]), "added anew");
}

/// I-8 and `SECRET_STORE_SPEC` §8: the VALUE reaches neither the chain nor an answer nor a message.
/// ⛔ The cell searches for its BYTES in the RAW text; a check of single fields would miss it in a
/// field with free text.
#[test]
fn the_secret_value_never_appears_in_audit_response_or_error() {
    const MARKER: &str = "sk-MARKER-3f9a7c21-leak-canary";
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);

    let ok = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"API_KEY","value":"{MARKER}"}}"#).as_bytes(),
    );
    assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));

    // A failure with the same value: an invalid name.
    let err = s3_request(
        &state,
        "POST",
        "/admin/secret/set",
        &[("Authorization", &bearer)],
        format!(r#"{{"name":"../escape","value":"{MARKER}"}}"#).as_bytes(),
    );
    assert_eq!(err.status, 400, "{}", String::from_utf8_lossy(&err.body));

    let list = s3_request(
        &state,
        "GET",
        "/admin/secrets",
        &[("Authorization", &bearer)],
        b"",
    );
    // The status FIRST: a request that was refused has no value in its answer either, and the
    // search would show nothing.
    assert_eq!(list.status, 200, "{}", String::from_utf8_lossy(&list.body));
    let chain_raw = std::fs::read(&state.audit_path).expect("the chain on the disk");
    for (what, haystack) in [
        ("answer of a success", ok.body.as_slice()),
        ("answer of an error", err.body.as_slice()),
        ("list of the names", list.body.as_slice()),
        ("audit chain", chain_raw.as_slice()),
    ] {
        assert!(
            !String::from_utf8_lossy(haystack).contains(MARKER),
            "I-8 is violated: the value is in {what}"
        );
    }
}

/// At the cap the list, which only READS secrets, answers in time too. It has the merge and appends
/// a record (READ) but does not write the store, so it shows which of the two would be stuck, the
/// merge or the writing.
#[test]
fn secret_list_at_the_cap_answers_within_the_deadline() {
    let tmp_archive = crate::test_support::tempdir().expect("fixture: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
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
            "GET",
            "/admin/secrets",
            &[("Authorization", &worker_bearer)],
            b"",
        );
        tx.send(resp.status).expect("the cell waits");
    });
    let status = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("SELF-DEADLOCK on the route that reads: no answer within 30 s");
    handle.join().expect("worker thread");
    assert_eq!(status, 200);
}

/// Storing a secret at the cap must rotate the chain AND answer. If the handler held the flock of
/// the audit across `store()` without the held mode of the chain, the rotation and the save would
/// take it a second time, and the daemon would wait for itself for ever: `flock` is NOT reentrant
/// across two descriptors of the same process.
///
/// ⛔ The request runs in a thread with a deadline, since a deadlock does not fail but HANGS. The 60
/// s only tell a hang from real work; how long the write at the cap takes with its rotation is not
/// checked here.
///
/// ⛔ FIXTURE TRAP: the folder of the archives is in a TempDir of its OWN. That of the state is not
/// removed after the run, and with a PID used again it could have archives of an earlier run.
#[test]
fn secret_write_at_the_cap_rotates_instead_of_deadlocking() {
    let tmp_archive = crate::test_support::tempdir().expect("fixture: tempdir");
    let archive_dir = tmp_archive.path().join("audit-archive");
    let state = Arc::new(admin_proxy_state());
    let bearer = set_lease(&state, S3_TOKEN);
    s3_set(&state, &bearer, "FIRST", "sk-s3-first");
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
            "/admin/secret/set",
            &[("Authorization", &worker_bearer)],
            br#"{"name":"SECOND","value":"sk-s3-second"}"#,
        );
        tx.send(resp.status).expect("the cell waits");
    });
    let status = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("SELF-DEADLOCK: the write at the cap does not answer within 60 s");
    handle.join().expect("worker thread");
    assert_eq!(status, 200, "at the cap it rotates and does not reject");

    assert!(
        !state.shutdown.is_triggered(),
        "rotation instead of a stop: the daemon must not stop"
    );
    assert!(
        archive_dir.exists(),
        "the rotation must have created an archive"
    );
    assert_eq!(
        s3_read_back(&state, "SECOND").expect("the value is in the file despite the rotation"),
        "sk-s3-second",
        "the value is in the file despite the rotation"
    );
}
