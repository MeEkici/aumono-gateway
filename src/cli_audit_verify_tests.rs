//! The commands `audit verify` and `audit fingerprint` with a missing, empty or altered chain:
//! records that were falsified, appended or made without a key, emptied HMACs, a chain under
//! another key and a wrong passphrase; also what the fingerprint names.
//! Included via `#[path]` in `cli_tests.rs` (`mod audit_verify`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

#[test]
fn run_audit_verify_tampered() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);

    let mut store = AuditStore::new();
    store.set_hmac_key(derive_test_hmac_key(dir.path(), b"test-passphrase-ok"));
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "hash1",
            subject_id: "",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "meta1",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    // The file is falsified.
    let data = std::fs::read_to_string(&audit_path).unwrap();
    let tampered = data.replace("POLICY_ALLOW", "TAMPERED");
    std::fs::write(&audit_path, tampered).unwrap();

    assert_refusal(
        dir.path(),
        &["audit", "verify"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain("audit: INVALID — record_hash mismatch at seq 0"),
    );
}

// -- `audit fingerprint` --

#[test]
fn run_audit_fingerprint_no_file() {
    // Without an audit file it is an error, and there is no fingerprint.
    let dir = private_tempdir();
    write_init_files(dir.path());
    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "",
        &format!(
            "error: no audit file at {}",
            dir.path().join(AUDIT_FILE).display()
        ),
    );
}

#[test]
fn run_audit_fingerprint_empty_file() {
    // The audit file is empty, and there is no tail anchor: E7 refuses the chain, and there is no
    // fingerprint.
    let dir = private_tempdir();
    write_init_files(dir.path());
    std::fs::write(dir.path().join(AUDIT_FILE), "").unwrap();
    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "test-passphrase-ok\n",
        &format!(
            "audit: INVALID — audit tail anchor missing - the chain cannot prove its own length; \
             {TAIL_ANCHOR_HEAL}"
        ),
    );
}

#[test]
fn run_audit_fingerprint_tampered() {
    // A falsified chain does not verify when it is loaded, and there is no fingerprint
    // (fail-closed).
    let dir = private_tempdir();
    write_init_files(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);

    let mut store = AuditStore::new();
    store.set_hmac_key(derive_test_hmac_key(dir.path(), b"test-passphrase-ok"));
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "hash1",
            subject_id: "",
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: "data1",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    let data = std::fs::read_to_string(&audit_path).unwrap();
    let tampered = data.replace("POLICY_ALLOW", "TAMPERED");
    std::fs::write(&audit_path, tampered).unwrap();

    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain("audit: INVALID — record_hash mismatch at seq 0"),
    );
}

// -- A chain made without a key in a home that is set up --

#[test]
fn audit_forensics_reject_keyless_chain_with_hmac_remnants() {
    // An attacker has made the chain without a key and filled record_hmac with something.
    // `audit verify` and `audit fingerprint` check with the key, and
    // `audit_hash.rs::verify_record_step` computes the record_hash for a chain with a key, so
    // record 0 fails there before any record_hmac matters.
    let dir = private_tempdir();
    write_init_files(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut store = AuditStore::new();
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "",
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
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    // Without a key record_hmac is empty. The attacker fills it; hmac_present stays false, and the
    // record_hash is unchanged.
    let json = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        json.contains("\"record_hmac\":\"\""),
        "keyless record must serialize record_hmac as empty string"
    );
    let tampered = json.replace("\"record_hmac\":\"\"", "\"record_hmac\":\"deadbeef\"");
    std::fs::write(&audit_path, tampered).unwrap();

    for form in [&["audit", "verify"][..], &["audit", "fingerprint"][..]] {
        assert_refusal(
            dir.path(),
            form,
            "test-passphrase-ok\n",
            &test_helpers::changed_chain(
                "audit: INVALID — hmac_present mismatch at seq 0 - HMAC key added or removed since \
             last write",
            ),
        );
    }
}

#[test]
fn e2e_audit_verify_rejects_lazy_downgrade_hmac_present_flag() {
    // An attacker has made the whole chain anew without a key (record_hmac empty, record_hash with
    // hmac_present=false) but writes `hmac_present: true` into the record. `audit verify` checks
    // with the key, and `audit_hash.rs::verify_record_step` takes hmac_present from there and not
    // from the record, so record 0 fails at its record_hash.
    let dir = private_tempdir();
    write_init_files(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut store = AuditStore::new(); // no key: record_hash with hmac_present=false
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "",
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
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    // ONLY the flag is changed; the record_hash stays the one computed without a key.
    let json = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        json.contains("\"hmac_present\":false"),
        "keyless record must serialize hmac_present as false"
    );
    let tampered = json.replace("\"hmac_present\":false", "\"hmac_present\":true");
    std::fs::write(&audit_path, tampered).unwrap();

    assert_refusal(
        dir.path(),
        &["audit", "verify"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain(
            "audit: INVALID — hmac_present mismatch at seq 0 - HMAC key added or removed since last \
         write",
        ),
    );
}

#[test]
fn run_audit_fingerprint_forged_record_appended() {
    // An attacker appends a forged record: seq 1 is right, but the prev_hash does not match the
    // record before.
    let dir = private_tempdir();
    write_init_files(dir.path());
    let audit_path = dir.path().join(AUDIT_FILE);

    let mut store = AuditStore::new();
    store.set_hmac_key(derive_test_hmac_key(dir.path(), b"test-passphrase-ok"));
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "",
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
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    // The forged record.
    let forged = serde_json::json!({
        "seq": 1,
        "ts": "2026-03-15T00:00:00Z",
        "event_kind": "FORGED",
        "policy_hash": "",
        "subject_id": "",
        "process_pid": 0,
        "action": "",
        "decision": "",
        "reason_code": "",
        "detail": "",
        "resource_ref": "",
        "provider": "",
        "provider_model_id": "",
        "token_in": 0,
        "token_out": 0,
        "token_total": 0,
        "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        "record_hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "record_hmac": "",
        "hmac_present": false
    });
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&audit_path)
        .unwrap();
    writeln!(f, "{}", forged).unwrap();

    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain("audit: INVALID — prev_hash mismatch at seq 1"),
    );
}

#[test]
fn e2e_audit_fingerprint_names_seq_hash_ts_and_count_only() {
    // The fingerprint names only seq, record_hash and ts of the LAST record and the number of
    // records, as text and as JSON, and no field about an HMAC. The check of the chain does not
    // read the stored `hmac_present` (`audit_hash.rs::verify_record_step` takes the value from the
    // key), so a changed one alters neither the verdict nor the output.
    let dir = private_tempdir();
    let audit_path = dir.path().join(AUDIT_FILE);

    // A home that is set up without `init`: config.toml and the root file (0600).
    write_init_files(dir.path());

    // The key of its chain, from the root file that `TEST_PASS` opens.
    let hmac_key = derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS);

    // Two records WITH an HMAC; the fingerprint names the last one.
    let mut store = AuditStore::new();
    store.set_hmac_key(hmac_key);
    store
        .append(&test_event_basic(EventKind::PolicyDeny))
        .expect("test: unexpected audit error");
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "sub",
            action: "test",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::CapabilityMatched,
            detail: "hmac fingerprint",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    let last = store.records().last().unwrap().clone();
    store.save_to_file(&audit_path).unwrap();

    let text = format!(
        "seq:           {}\nrecord_hash:   {}\nts:            {}\nrecords:       2\n",
        last.seq, last.record_hash, last.ts
    );
    let json = serde_json::json!({
        "seq": last.seq,
        "record_hash": last.record_hash,
        "ts": last.ts,
        "records": 2
    });

    let mut failures: Vec<String> = Vec::new();
    for case in ["as written", "stored hmac_present rewritten"] {
        if case == "stored hmac_present rewritten" {
            rewrite_last_audit_line(&audit_path, |line| {
                let mut record: serde_json::Value =
                    serde_json::from_str(line).expect("fixture: the last line is JSON");
                record["hmac_present"] = serde_json::json!(false);
                serde_json::to_string(&record).expect("fixture: serialize the last line")
            });
            let reloaded = AuditStore::load_from_file(&audit_path, Some(&hmac_key))
                .expect("fixture: the chain must still verify with the key");
            assert!(
                !reloaded
                    .records()
                    .last()
                    .expect("fixture: two records")
                    .hmac_present,
                "fixture: the stored hmac_present must now read false"
            );
        }

        let (code, stdout, stderr) = run_cli(
            dir.path(),
            &["audit", "fingerprint"],
            "test-passphrase-ok\n",
        );
        if code != 0 || stdout != text {
            failures.push(format!(
                "{case}: text: exit code {code}; stdout {stdout:?}; stderr {stderr:?}"
            ));
        }

        let (code, stdout, stderr) = run_cli(
            dir.path(),
            &["audit", "fingerprint", "--json"],
            "test-passphrase-ok\n",
        );
        let parsed: Option<serde_json::Value> = serde_json::from_str(stdout.trim()).ok();
        if code != 0 || parsed.as_ref() != Some(&json) {
            failures.push(format!(
                "{case}: json: exit code {code}; stdout {stdout:?}; stderr {stderr:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "the fingerprint must name exactly seq, record_hash, ts and the record count:\n{}",
        failures.join("\n")
    );
}

/// Writes a chain of one record under `hmac_key` into the `audit.json` of the home `dir`.
fn write_one_record_chain(dir: &Path, hmac_key: [u8; 32]) {
    let mut store = AuditStore::new();
    store.set_hmac_key(hmac_key);
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "",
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
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&dir.join(AUDIT_FILE)).unwrap();
}

/// Whoever has the root file and guesses a wrong passphrase does not open its hull: there is no
/// fingerprint, and the chain is not read. With `TEST_PASS` it works:
/// `e2e_audit_fingerprint_names_seq_hash_ts_and_count_only`.
#[test]
fn e2e_audit_fingerprint_wrong_passphrase() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    write_one_record_chain(
        dir.path(),
        derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS),
    );

    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "wrong_passphrase_x\n",
        "error: key_root.bin does not open with this passphrase",
    );
}

/// An attacker replaces the chain by one under a key of their own: its hashes are intact and the
/// right passphrase opens the root file, but the HMAC of the FIRST record does not match, and there
/// is no fingerprint.
#[test]
fn e2e_audit_fingerprint_refuses_a_chain_under_another_key() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    write_one_record_chain(dir.path(), TEST_CHAIN_KEY);

    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain(
            "audit: INVALID — HMAC mismatch at seq 0 - first record checked, chain hashes are \
         intact: the chain was altered from this record on, or it is not the chain of this home",
        ),
    );
}

#[test]
fn e2e_audit_fingerprint_hmac_stripped() {
    // An attacker with access to the file empties every record_hmac. The hashes stay intact, since
    // the record_hash does not cover the record_hmac, but the missing HMAC is noticed, and there is
    // no fingerprint.
    let dir = private_tempdir();
    let audit_path = dir.path().join(AUDIT_FILE);

    write_init_files(dir.path());
    let hmac_key = derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS);

    let mut store = AuditStore::new();
    store.set_hmac_key(hmac_key);
    store
        .append(&AuditEvent {
            event_kind: EventKind::PolicyAllow,
            policy_hash: "ph",
            subject_id: "",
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
        })
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();

    // Every record_hmac in the file is emptied.
    let data = std::fs::read_to_string(&audit_path).unwrap();
    let mut stripped = String::new();
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut record: serde_json::Value = serde_json::from_str(line).expect("valid JSONL");
        record["record_hmac"] = serde_json::json!("");
        stripped.push_str(&serde_json::to_string(&record).unwrap());
        stripped.push('\n');
    }
    std::fs::write(&audit_path, stripped).unwrap();

    // The passphrase is right, but the HMACs are missing.
    assert_refusal(
        dir.path(),
        &["audit", "fingerprint"],
        "test-passphrase-ok\n",
        &test_helpers::changed_chain("audit: INVALID — HMAC missing at seq 0"),
    );
}
