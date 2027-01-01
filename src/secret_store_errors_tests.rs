//! What the secret store says: the text of its errors, sanitized and with its class, and the form
//! of its records with their sanitized detail.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod errors`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// The text of `SecretStoreError` is also the detail of `SECRET_STORE_FAILED`. The cells of the
// sanitizing itself (`sanitize_failed_detail`, with the limit of its output) are in
// `src/sanitize_tests.rs`.

#[test]
fn display_class_prefix() {
    // Eight classes, each with its prefix.
    let io_err = SecretStoreError::Io("test reason".to_string());
    assert_eq!(
        "io: test reason",
        io_err.to_string(),
        "the variant Io MUST have the prefix 'io: '"
    );

    let kdf_err = SecretStoreError::KeyDerivation("kdf reason".to_string());
    assert_eq!(
        "kdf: kdf reason",
        kdf_err.to_string(),
        "the variant KeyDerivation MUST have the prefix 'kdf: '"
    );

    let json_err = SecretStoreError::JsonParse("json reason".to_string());
    assert_eq!(
        "json: json reason",
        json_err.to_string(),
        "the variant JsonParse MUST have the prefix 'json: '"
    );

    let enc_err = SecretStoreError::Encryption("enc reason".to_string());
    assert_eq!(
        "encryption: enc reason",
        enc_err.to_string(),
        "the variant Encryption MUST have the prefix 'encryption: '"
    );

    let lock_err = SecretStoreError::LockFailed("lock reason".to_string());
    assert_eq!(
        "lock: lock reason",
        lock_err.to_string(),
        "LockFailed MUST have the prefix 'lock: '"
    );

    let rec_err = SecretStoreError::RecoveryFailed("rec reason".to_string());
    assert_eq!(
        "recovery: rec reason",
        rec_err.to_string(),
        "RecoveryFailed MUST have the prefix 'recovery: '"
    );

    let term_err = SecretStoreError::TerminalError("term reason".to_string());
    assert_eq!(
        "terminal: term reason",
        term_err.to_string(),
        "TerminalError MUST have the prefix 'terminal: '"
    );

    // An error of the chain, for example when its anchor is read, has a class of its own.
    let audit_err = SecretStoreError::Audit(crate::audit::AuditError::IoError(
        "audit reason".to_string(),
    ));
    assert_eq!(
        "audit: I/O error: audit reason",
        audit_err.to_string(),
        "the variant Audit MUST have the prefix 'audit: '"
    );
}

#[test]
fn display_includes_sanitize() {
    // `display_class_prefix` has only printable texts and would not notice a missing filter. Every
    // arm calls `sanitize_failed_detail` itself, so each has a case here that is not printable;
    // Encryption, LockFailed, RecoveryFailed and TerminalError are in
    // `display_other_msg_variants_sanitized`.
    let io_err = SecretStoreError::Io("\x00\x1f path".to_string());
    assert_eq!(
        "io: 0x000x1f path",
        io_err.to_string(),
        "the arm Io MUST use sanitize_failed_detail"
    );

    let kdf_err = SecretStoreError::KeyDerivation("\x07 kdf".to_string());
    assert_eq!(
        "kdf: 0x07 kdf",
        kdf_err.to_string(),
        "the arm KeyDerivation MUST use sanitize_failed_detail"
    );

    let json_err = SecretStoreError::JsonParse("\x7f json".to_string());
    assert_eq!(
        "json: 0x7f json",
        json_err.to_string(),
        "the arm JsonParse MUST use sanitize_failed_detail"
    );

    let audit_err =
        SecretStoreError::Audit(crate::audit::AuditError::IoError("\x00 x".to_string()));
    assert_eq!(
        "audit: I/O error: 0x00 x",
        audit_err.to_string(),
        "the arm Audit MUST use sanitize_failed_detail"
    );
}

// -- Variants with a message --
//
// The text reaches the terminal of the user, so a raw message would break I-8: the message of an
// error of the chain can carry text out of the audit file.

#[test]
fn display_other_msg_variants_sanitized() {
    // The class is a single word, as for Io, KeyDerivation and JsonParse: `lock:` and not
    // `lock failed:`.
    let enc_err = SecretStoreError::Encryption("\x00\x1f path".to_string());
    assert_eq!(
        format!("{}", enc_err),
        "encryption: 0x000x1f path",
        "the Display of Encryption MUST be sanitized, with the prefix 'encryption: '"
    );

    let lock_err = SecretStoreError::LockFailed("\x00 lock".to_string());
    assert_eq!(
        format!("{}", lock_err),
        "lock: 0x00 lock",
        "the Display of LockFailed MUST be sanitized, with the prefix 'lock: ' (one word)"
    );

    let rec_err = SecretStoreError::RecoveryFailed("\x1b[31m red".to_string());
    assert_eq!(
        format!("{}", rec_err),
        "recovery: 0x1b[31m red",
        "the Display of RecoveryFailed MUST be sanitized, with the prefix 'recovery: ' (one word)"
    );

    let term_err = SecretStoreError::TerminalError("\x7f".to_string());
    assert_eq!(
        format!("{}", term_err),
        "terminal: 0x7f",
        "the Display of TerminalError MUST be sanitized, with the prefix 'terminal: ' (one word)"
    );

    let audit_err = SecretStoreError::Audit(crate::audit::AuditError::IoError(
        "\x1b[31m red".to_string(),
    ));
    assert_eq!(
        format!("{}", audit_err),
        "audit: I/O error: 0x1b[31m red",
        "the Display of Audit MUST be sanitized, with the prefix 'audit: ' (one word)"
    );
}

// -- Variants with a name --
//
// `LoadInvalidValue.name` is a key out of the decrypted file, and `NotFound` has a name from the
// caller. A file can hold a name with a terminal escape (`\x1b[31m`); written raw, it would steer
// the terminal of the user (I-8).

#[test]
fn display_name_variants_sanitized() {
    // A terminal escape in LoadInvalidValue.name.
    let load_err = SecretStoreError::LoadInvalidValue {
        name: "\x1b[31mBAD\x1b[0m".to_string(),
        reason: "control character".to_string(),
    };
    assert_eq!(
        format!("{}", load_err),
        "loaded invalid secret value for '0x1b[31mBAD0x1b[0m': control character",
        "LoadInvalidValue.name MUST be sanitized (against an escape at the terminal)"
    );

    // NUL and DEL in the name of NotFound.
    let nf_err = SecretStoreError::NotFound("\x00\x7fBAD".to_string());
    assert_eq!(
        format!("{}", nf_err),
        "secret '0x000x7fBAD' not found",
        "NotFound.name MUST be sanitized (a second layer in case a caller forgets the validation)"
    );
}

// The messages of InvalidName and InvalidValue and the reason of LoadInvalidValue come from
// `validate_secret_name` and `validate_secret_value`, which give only printable texts. Their arms
// sanitize all the same, against a reason that is not.

#[test]
fn display_invalid_variants_defense_in_depth_sanitized() {
    // NUL in the message of InvalidName.
    let inv_name = SecretStoreError::InvalidName("\x00bad".to_string());
    assert_eq!(
        format!("{}", inv_name),
        "invalid secret name: 0x00bad",
        "the Display of InvalidName MUST be sanitized (against a later reason that is not \
         printable)"
    );

    // 0x1f in the message of InvalidValue.
    let inv_val = SecretStoreError::InvalidValue("\x1fbad".to_string());
    assert_eq!(
        format!("{}", inv_val),
        "invalid secret value: 0x1fbad",
        "the Display of InvalidValue MUST be sanitized (against a later reason that is not \
         printable)"
    );

    // DEL in the reason of LoadInvalidValue; the name is printable.
    let load_inv = SecretStoreError::LoadInvalidValue {
        name: "good_name".to_string(),
        reason: "\x7fbad reason".to_string(),
    };
    assert_eq!(
        format!("{}", load_inv),
        "loaded invalid secret value for 'good_name': 0x7fbad reason",
        "the Display of LoadInvalidValue.reason MUST be sanitized (a second layer)"
    );
}

// -- The form of a record --
//
// `emit_secret_audit` takes four fields from its caller (subject_id, event_kind, detail,
// resource_ref) and sets the other ten itself. The cells of the callers check it on the way, this
// one directly.

#[test]
fn emit_secret_audit_schema_invariant_direct() {
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let pre_count = audit.records().len();

    emit_secret_audit(
        &mut audit,
        "uid:9999",
        EventKind::KillSwitchArmed,
        "test detail string",
        "test_resource_name",
    )
    .expect("test: unexpected audit error");

    let records = audit.records();
    assert_eq!(
        records.len(),
        pre_count + 1,
        "emit_secret_audit MUST add exactly 1 record"
    );

    let rec = records.last().unwrap();

    // The four fields of the caller.
    assert_eq!(
        rec.subject_id, "uid:9999",
        "the parameter subject_id is passed on"
    );
    assert_eq!(
        rec.event_kind, "KILL_SWITCH_ARMED",
        "the parameter event_kind is passed on"
    );
    assert_eq!(
        rec.detail, "test detail string",
        "the parameter detail is passed on"
    );
    assert_eq!(
        rec.resource_ref, "test_resource_name",
        "the parameter resource_ref is passed on"
    );

    // The ten fixed fields.
    assert_eq!(
        rec.action, "secret_store",
        "action MUST be 'secret_store' (fixed)"
    );

    assert_eq!(rec.decision, "", "decision MUST be '' (fixed)");
    assert_eq!(rec.reason_code, "", "reason_code MUST be '' (fixed)");
    assert_eq!(
        rec.policy_hash, "none",
        "policy_hash MUST be 'none' (fixed, no relation to the policy)"
    );
    assert_eq!(rec.provider, "", "provider MUST be '' (fixed)");
    assert_eq!(
        rec.provider_model_id, "",
        "provider_model_id MUST be '' (fixed)"
    );

    assert_eq!(rec.token_in, 0, "token_in MUST be 0 (fixed)");
    assert_eq!(rec.token_out, 0, "token_out MUST be 0 (fixed)");
    assert_eq!(rec.token_total, 0, "token_total MUST be 0 (fixed)");

    assert!(rec.tls_info.is_none(), "tls_info MUST be None (fixed)");
}

// -- The sanitized detail --
//
// I-26 class 5, I-44, AUDIT_HMAC_SPEC §6. `emit_secret_audit` passes detail and resource_ref on
// raw, and only `audit_append.rs::push_record` sanitizes them. The cells here are about the detail;
// for every field at once see `i44_all_class_s_fields_pairwise_distinct_sanitized`.

#[test]
fn emit_secret_audit_sanitizes_ansi_escape_in_detail() {
    // A terminal escape in the detail does not get into the record raw.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        "u_test",
        EventKind::SecretStoreRejected,
        "\x1b[31mInjected-Error\x1b[0m",
        "secret_name_safe",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_REJECTED")
        .expect("SECRET_STORE_REJECTED audit event must exist");
    assert_eq!(evt.detail, "0x1b[31mInjected-Error0x1b[0m");
}

#[test]
fn emit_secret_audit_at_cap_printable_preserved() {
    // A printable detail of exactly 512 bytes, the limit, stays as it is.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let input = "G".repeat(512);
    emit_secret_audit(
        &mut audit,
        "u_test",
        EventKind::SecretStoreWrite,
        &input,
        "secret_name_safe",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_WRITE")
        .expect("SECRET_STORE_WRITE audit event must exist");
    assert_eq!(evt.detail.len(), 512, "at-cap length preserved");
    assert_eq!(evt.detail, input, "P6: identity at cap for printable");
}

#[test]
fn emit_secret_audit_over_cap_truncated_with_marker() {
    // A detail of 600 bytes is cut at the limit and marked.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let input = "H".repeat(600);
    emit_secret_audit(
        &mut audit,
        "u_test",
        EventKind::SecretStoreWrite,
        &input,
        "secret_name_safe",
    )
    .expect("test: unexpected audit error");
    let evt = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "SECRET_STORE_WRITE")
        .expect("SECRET_STORE_WRITE audit event must exist");
    assert_eq!(evt.detail, format!("{}...", "H".repeat(512)));
}

#[test]
fn emit_secret_audit_chain_remains_verifiable_after_sanitize() {
    // The hashes are made from the sanitized detail, so the chain verifies.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        "u_test",
        EventKind::SecretStoreRejected,
        "\x1b[31m\x07Attack\x1b[0m",
        "secret_name_safe",
    )
    .expect("test: unexpected audit error");
    audit
        .verify_chain()
        .expect("chain valid after sanitize with adversarial");
}

/// I-26 class 2 (`THREAT_MODEL` §6.9): the `{:?}` form of `SecretStoreError` has NO raw control or
/// BiDi characters, since the `Debug` of a string escapes them (`char::escape_debug`: Cc AND Cf,
/// `SPEC_DEVIATIONS` KB-12). A `Debug` written by hand that wrote the fields raw would fail here.
/// Such characters can come in through `LoadInvalidValue.name`, a key out of the decrypted file
/// that nobody has checked.
#[test]
fn k2_debug_repr_escapes_control_and_bidi_chars() {
    let e = SecretStoreError::LoadInvalidValue {
        name: "k\u{1b}]0;t\u{7}\u{202e}".to_string(),
        reason: "r\u{1b}[2J".to_string(),
    };
    assert_eq!(
        format!("{e:?}"),
        r#"LoadInvalidValue { name: "k\u{1b}]0;t\u{7}\u{202e}", reason: "r\u{1b}[2J" }"#
    );

    // A second variant with other characters: NUL, and the CSI from C1.
    let e2 = SecretStoreError::InvalidName("a\u{0}b\u{9b}c".to_string());
    assert_eq!(format!("{e2:?}"), r#"InvalidName("a\0b\u{9b}c")"#);
}
