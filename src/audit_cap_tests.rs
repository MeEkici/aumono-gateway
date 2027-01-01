//! The runtime cap (I-41) with its limits and warning steps; also more cells about the verification
//! of the archives, values from another implementation for `anchor_mac` and `key_hash`, the
//! zeroizing of the HMAC key, and the texts of `RotateError`. The rotation at the cap has a module
//! of its own.
//! Included via `#[path]` in `audit_tests.rs` (`mod cap`). ⛔ PATH TRAP: `super::` is `audit::tests`
//! here, NOT `audit`; the code of the program is under `super::super::`.

use super::*;

// ── More on the verification of the archives ───────────────────────────

/// An archive in the MIDDLE of the list that begins with genesis is refused and not counted as an
/// era, or deleted history could pass as a new era. The rotation never writes one with a number
/// above 0, as here. Only the live file may begin a new era behind an archive.
#[test]
fn verify_archives_intermediate_genesis_header_rejected() {
    let dir = crate::test_support::tempdir().expect("B: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    let build = |init_seq: u64, init_prev: Option<String>, n: usize| -> AuditStore {
        let mut st = AuditStore::new();
        st.set_hmac_key(ROT_TEST_KEY);
        st.initial_seq = init_seq;
        st.initial_prev_hash = init_prev;
        for _ in 0..n {
            st.append(&test_event(EventKind::PolicyDeny, "ph"))
                .expect("test: unexpected audit error");
        }
        st
    };
    let mut a0 = build(0, None, 3); // an archive as the rotation writes it, from genesis
    a0.save_to_file(&archive_dir.join("audit-AAA-0.json"))
        .unwrap();
    let mut afake = build(100, None, 3); // made up: genesis with number 100
    afake
        .save_to_file(&archive_dir.join("audit-BBB-100.json"))
        .unwrap();
    let mut live = build(0, None, 2); // the live file, from genesis too
    live.save_to_file(&audit_path).unwrap();

    let err = verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("B: intermediate genesis-header archive MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "cross-archive chain verification failed: intermediate archive {} starts with a \
             genesis header (first seq=100) - a genesis head only belongs to the oldest archive; \
             a later era's archives must live in a separate directory",
            archive_dir.join("audit-BBB-100.json").display()
        )
    );
}

/// A file in the archive folder whose name is not UTF-8 never has the form of an archive: it is
/// skipped without a panic and claims no place in the chain.
#[test]
fn verify_archives_non_utf8_filename_skipped() {
    use std::os::unix::ffi::OsStrExt;
    let dir = crate::test_support::tempdir().expect("nonutf8: tempdir");
    let audit_path = dir.path().join("audit.json");
    let archive_dir = dir.path().join("audit-archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    let mut live = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    live.save_to_file(&audit_path).unwrap();
    let bad = archive_dir.join(std::ffi::OsStr::from_bytes(b"\xff\xfe-bad"));
    std::fs::write(&bad, b"garbage").expect("write non-utf8 name");

    let report =
        verify_chain_with_archives(&audit_path, &archive_dir, &ROT_TEST_KEY, &Sink::Direct)
            .expect("nonutf8: non-UTF-8 file must be ignored, genesis live verifies");
    assert_eq!(report.archives_verified, 0, "nonutf8: no archive linked");
    assert_eq!(
        report.era_segments, 1,
        "nonutf8: only the era of the live genesis"
    );
}

/// A FILE in place of the archive folder is an error, never "no archives".
#[test]
fn verify_archives_archive_dir_is_a_file_errs() {
    let dir = crate::test_support::tempdir().expect("notdir: tempdir");
    let audit_path = dir.path().join("audit.json");
    let mut live = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    live.save_to_file(&audit_path).unwrap();
    let not_a_dir = dir.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"x").unwrap();

    let err = verify_chain_with_archives(&audit_path, &not_a_dir, &ROT_TEST_KEY, &Sink::Direct)
        .expect_err("notdir: file-as-archive-dir MUST fail closed");
    assert_eq!(
        err.to_string(),
        format!(
            "I/O error: read archive dir: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::ENOTDIR),
            not_a_dir.display()
        )
    );
}

// ── The runtime cap (I-41, `PLAN_SPEC` §0.P.4) ─────────────────────────
//
// The cells at a limit set `total_bytes` themselves, instead of writing a file of 99 MiB: loading
// sets this counter to the size of the file.
//
// Fixture trap: a store with a rotation context has a key, like the chain of the daemon, and the
// context takes it from the store (`set_test_rotation_ctx`). A context with another key would cause
// a rotation that the program never does.
//
// `cap_probe_actual_bytes` measures the bytes of the SAME event on the way of the program, to hit a
// limit exactly. Time and PID are the same there; the record under test must also have a number
// with one digit, as the probe has. The probe does not show that the measured bytes are right: that
// is compared with the size of the file in `total_bytes_all_5_paths_match_file_size` (41.9) and
// `exact_measurement_matches_file_bytes` (41.10).

const CAP_FIXED_TS: &str = "2026-01-01T00:00:00Z";

/// The bytes of a record from `test_event(kind)` with number 0 and the fixed time, as `push_record`
/// measures them. Fixture trap: `kind` and `key` must be those of the record under test: the names
/// of the kinds differ in length, and a signed record is longer by its HMAC.
fn cap_probe_actual_bytes(kind: EventKind, key: Option<[u8; 32]>) -> u64 {
    let mut probe = build_rotation_store(&[], 0, key);
    probe
        .append_with_ts(&test_event(kind, ""), CAP_FIXED_TS.to_string())
        .expect("cap-probe: push into fresh store must fit");
    probe.total_bytes
}

/// Puts a store exactly at the normal cap. Both warnings count as given, so no warning record joins
/// the next record.
fn arm_at_cap(store: &mut AuditStore) {
    store.warned_80 = true;
    store.warned_90 = true;
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES;
}

/// Gives a store a rotation context, as `KeyedChain::set_rotation_ctx` does: with the key OF THE
/// STORE (`AuditRotationCtx::for_test`).
fn set_test_rotation_ctx(
    store: &mut AuditStore,
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
) {
    let ctx =
        AuditRotationCtx::for_test(store, audit_path.to_path_buf(), archive_dir.to_path_buf());
    store.rotation_ctx = Some(ctx);
}

/// 41.1: far below the normal cap a record is appended.
#[test]
fn push_record_below_normal_cap_succeeds() {
    let mut store = AuditStore::new();
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.1: push far below normal cap must succeed");
    assert_eq!(store.records().len(), 1, "41.1: Record committed");
    assert!(
        store.total_bytes > 0 && store.total_bytes < AUDIT_NORMAL_CAP_BYTES,
        "41.1: the end is in the range that fits (0 < {} < normal cap)",
        store.total_bytes
    );
}

/// 41.2: a record that ends one byte below the normal cap fits, and so does one that ends exactly
/// on it, as at the limit for loading (I-38). One byte above it is 41.3.
#[test]
fn push_record_at_normal_cap_minus_one_succeeds() {
    // Both warnings count as given, or two warning records (about 592 bytes each) would join, and
    // the end would not be exact. The warnings themselves are 41.8.
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);

    let mut store_a = AuditStore::new();
    store_a.warned_80 = true;
    store_a.warned_90 = true;
    store_a.total_bytes = AUDIT_NORMAL_CAP_BYTES - actual - 1;
    store_a
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.2a: end == normal cap - 1 must succeed");
    assert_eq!(
        store_a.total_bytes,
        AUDIT_NORMAL_CAP_BYTES - 1,
        "41.2a: the end is exactly cap-1"
    );

    let mut store_b = AuditStore::new();
    store_b.warned_80 = true;
    store_b.warned_90 = true;
    store_b.total_bytes = AUDIT_NORMAL_CAP_BYTES - actual;
    store_b
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.2b: end == normal cap EXACTLY must succeed (reading `>` = at the cap fits)");
    assert_eq!(
        store_b.total_bytes, AUDIT_NORMAL_CAP_BYTES,
        "41.2b: the end is exactly the normal cap"
    );
}

/// 41.3: one byte above the normal cap under the regime `stop` is `RuntimeCapReached`, with a text
/// that tells the operator what to do. It is refused BEFORE anything changes.
#[test]
fn push_record_normal_at_cap_under_stop_errs() {
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);
    let mut store = AuditStore::new();
    store.set_cap_regime(AuditCapRegime::Stop);
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES - actual + 1;
    let before = store.total_bytes;
    let err = store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("41.3: strictly above the cap MUST err");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        "41.3: variant RuntimeCapReached, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "audit runtime cap reached, run 'gateway audit rotate'",
        "41.3: the contract of the operator diagnosis (Spec §0.P.4-41.3)"
    );
    assert_eq!(
        store.records().len(),
        0,
        "41.3: nothing pushed (fail-closed BEFORE any mutation)"
    );
    assert_eq!(
        store.total_bytes, before,
        "41.3: total_bytes unchanged (no half state)"
    );
}

/// Under the regime `rotate` but WITHOUT a rotation context, as in every command of the CLI (only
/// the start of the daemon sets one, `cli_boot.rs::boot_i4_audit`), the chain never rotates by
/// itself: `RuntimeCapReached`. A command must not rotate the live file of the daemon.
#[test]
fn push_record_at_cap_under_rotate_without_ctx_rejects() {
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);
    let mut store = AuditStore::new();
    assert!(
        matches!(store.cap_regime, AuditCapRegime::Rotate),
        "precondition: Rotate is the default"
    );
    assert!(
        store.rotation_ctx.is_none(),
        "precondition: no rotation context"
    );
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES - actual + 1;
    let err = store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("D3-(Rotate,None): the CLI context at the cap MUST reject, never rotate");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        "D3-(Rotate,None): RuntimeCapReached, got: {err}"
    );
    assert_eq!(store.records().len(), 0, "D3-(Rotate,None): nothing pushed");
}

/// 41.11: a counter of u64::MAX neither wraps around nor panics: a record is refused, of an exempt
/// kind too, since the sum is above the normal cap and above MAX.
#[test]
fn cumulative_overflow_protection() {
    let mut store = AuditStore::new();
    store.total_bytes = u64::MAX;
    let e_normal = store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("41.11: the normal class at u64::MAX MUST err (no wrap to 'fits')");
    assert!(
        matches!(e_normal, AuditError::RuntimeCapReached),
        "41.11 normal: RuntimeCapReached, got: {e_normal}"
    );
    let e_exempt = store
        .append_with_ts(
            &test_event(EventKind::GatewayStarted, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("41.11: the exempt class is bounded (> MAX MUST err for exempt too)");
    assert!(
        matches!(e_exempt, AuditError::RuntimeCapReached),
        "41.11 exempt: RuntimeCapReached, got: {e_exempt}"
    );
    assert_eq!(
        store.total_bytes,
        u64::MAX,
        "41.11: total unchanged (no commit after a wrap)"
    );
    assert!(store.records().is_empty(), "41.11: nothing pushed");
}

/// A store inside the terminal reserve (above the normal cap, at most MAX); both warnings count as
/// given.
fn cap_store_in_reserve() -> AuditStore {
    let mut store = AuditStore::new();
    store.warned_80 = true;
    store.warned_90 = true;
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES + 1;
    store
}

/// 41.5: exempt kinds are written into the terminal reserve, since their limit is MAX and not the
/// normal cap. Why each of them is exempt says `EventKind::is_cap_exempt`; the whole list is in
/// `is_cap_exempt_classifies_closed_set`. KILL_SWITCH_RELOAD is not one of them (41.7).
#[test]
fn lifecycle_event_exempt_writes_into_reserve() {
    for kind in [
        EventKind::GatewayStopped,
        EventKind::GatewayAuditFailure,
        EventKind::GatewayCrashDetected,
        EventKind::GatewayRootOverride,
        EventKind::KillSwitchArmed,
        EventKind::KillSwitchTriggered,
        EventKind::KillSwitchReleased,
        EventKind::KillSwitchResetOnAuditReset,
        EventKind::SecretStoreReanchored,
        EventKind::GatewayStartRejected,
        EventKind::PassphraseChanged,
        EventKind::PassphraseChangeFailed,
        EventKind::PassphraseRecovered,
        EventKind::PassphraseRecoveryFailed,
        EventKind::RecoveryKeyReplaced,
        EventKind::RecoveryKeyReplaceFailed,
    ] {
        let name = kind.as_str();
        // Exactly at the normal cap any other kind is refused, so that this succeeds shows that the
        // kind is exempt.
        let mut store = AuditStore::new();
        arm_at_cap(&mut store);
        let before = store.total_bytes;
        store
            .append_with_ts(&test_event(kind, ""), CAP_FIXED_TS.to_string())
            .unwrap_or_else(|e| {
                panic!("41.5: exempt {name} must write although total==normal cap: {e}")
            });
        assert_eq!(
            store.records().len(),
            1,
            "41.5: {name} exactly 1 record committed"
        );
        assert!(
            store.total_bytes > before,
            "41.5: {name} written into the reserve (total {} > normal cap {before})",
            store.total_bytes
        );
    }
}

/// 41.6: the record of a start is written even if the file is almost full; if it were refused, the
/// start would end. The search for an open run needs it (I-14).
#[test]
fn gateway_started_exempt_at_near_full_boot() {
    let mut store = cap_store_in_reserve();
    store
        .append_with_ts(
            &test_event(EventKind::GatewayStarted, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.6: the boot MUST write STARTED into an almost full file (exempt)");
    assert_eq!(
        store.records()[0].event_kind,
        "GATEWAY_STARTED",
        "41.6: STARTED is in the chain (cross anchor I-14)"
    );
}

/// 41.13: who asked for a shutdown is written even above the normal cap; otherwise filling the file
/// first would hide it.
#[test]
fn shutdown_requested_exempt_at_cap() {
    let mut store = cap_store_in_reserve();
    store
        .append_with_ts(
            &test_event(EventKind::GatewayShutdownRequested, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.13: SHUTDOWN_REQUESTED MUST write into the reserve (exempt)");
    assert_eq!(
        store.records().len(),
        1,
        "41.13: the trace of who asked is committed"
    );
}

/// 41.14: a failed check of the own binary is written even if the file is almost full; otherwise
/// the trace of a changed binary would be lost just when it counts (T7).
#[test]
fn self_integrity_failed_exempt_at_boot_cap() {
    let mut store = cap_store_in_reserve();
    store
        .append_with_ts(
            &test_event(EventKind::SelfIntegrityFailed, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.14: SELF_INTEGRITY_FAILED MUST write into the reserve (exempt)");
    assert_eq!(
        store.records().len(),
        1,
        "41.14: the proof of the tampering is committed"
    );
}

/// 41.7: kinds that requests cause are refused in the SAME state, under `stop` as well as under
/// `rotate` without a rotation context, so a flood of requests cannot use up the terminal reserve.
/// An exempt kind is written there. KILL_SWITCH_RELOAD is one of those that requests cause: a rule
/// by the prefix `KILL_SWITCH_` would be wrong.
#[test]
fn request_event_at_normal_cap_not_exempt() {
    for kind in [
        EventKind::PolicyDeny,
        EventKind::ShutdownDenied,
        EventKind::ProxyRequestDeny,
        EventKind::AiRequestIntent,
        EventKind::KillSwitchReload,
    ] {
        let name = kind.as_str();
        // The regime `stop`.
        let mut stop = cap_store_in_reserve();
        stop.set_cap_regime(AuditCapRegime::Stop);
        let e_stop = stop
            .append_with_ts(&test_event(kind, ""), CAP_FIXED_TS.to_string())
            .expect_err("41.7: a request kind (Stop) in the reserve MUST be Err");
        assert!(
            matches!(e_stop, AuditError::RuntimeCapReached),
            "41.7: {name} (Stop) RuntimeCapReached, got: {e_stop}"
        );
        assert!(
            stop.records().is_empty(),
            "41.7: {name} (Stop) nothing committed"
        );
        // The regime `rotate`, without a rotation context.
        let mut cli = cap_store_in_reserve();
        let e = cli
            .append_with_ts(&test_event(kind, ""), CAP_FIXED_TS.to_string())
            .expect_err("41.7: a request kind without ctx MUST reject");
        assert!(
            matches!(e, AuditError::RuntimeCapReached),
            "41.7: {name} RuntimeCapReached, got: {e}"
        );
    }
    // An exempt kind in the same state is written.
    let mut exempt = cap_store_in_reserve();
    exempt.set_cap_regime(AuditCapRegime::Stop);
    exempt
        .append_with_ts(
            &test_event(EventKind::GatewayStopped, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.7: the control with exempt in the same state MUST write");
}

/// How many warning records with this reason (80 or 90 %) the store has.
fn cap_warn_count(store: &AuditStore, reason: &str) -> usize {
    store
        .records()
        .iter()
        .filter(|r| r.event_kind == "AUDIT_CAP_WARN" && r.reason_code == reason)
        .count()
}

/// Compares the `detail` of a warning record: its form, the percentage and the VALUES. The normal
/// cap is exact and the counter lies between threshold and cap, so two values in the wrong order
/// would show.
fn assert_warn_detail_format(store: &AuditStore, reason: &str, pct: u8) {
    let warn = store
        .records()
        .iter()
        .find(|r| r.reason_code == reason)
        .unwrap_or_else(|| panic!("the warning record {reason} is there"));
    // The first number is the counter.
    let tb: u64 = warn.detail["total_bytes=".len()..]
        .split(';')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("{reason}: total_bytes cannot be parsed: {}", warn.detail));
    assert_eq!(
        warn.detail,
        format!("total_bytes={tb};normal_cap={AUDIT_NORMAL_CAP_BYTES};threshold_pct={pct}"),
        "{reason}"
    );
    let threshold = if pct == 80 {
        AUDIT_WARN_80_BYTES
    } else {
        AUDIT_WARN_90_BYTES
    };
    assert!(
        tb > threshold && tb < AUDIT_NORMAL_CAP_BYTES,
        "{reason}: total_bytes when emitted: above the threshold, below the normal cap (got {tb})"
    );
    assert_eq!(
        warn.policy_hash, "none",
        "{reason}: upkeep of the chain, no relation to the policy: placeholder (POLICY_SPEC §6)"
    );
}

/// 41.8: exactly at 80 % there is no warning yet; the first record above it gives EXACTLY one, with
/// the right `detail`, and the next record gives none.
#[test]
fn warn_step_80_threshold_bva_and_idempotent() {
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);

    // Exactly at the threshold: no warning.
    let mut store = AuditStore::new();
    store.total_bytes = AUDIT_WARN_80_BYTES - actual;
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("80a: push up to exactly the threshold");
    assert_eq!(
        store.total_bytes, AUDIT_WARN_80_BYTES,
        "80a: the end is exactly the threshold"
    );
    assert!(
        !store.warned_80,
        "80a: exactly == threshold does NOT fire (reading `>`)"
    );
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_80"),
        0,
        "80a: no record"
    );

    // Above it: exactly ONE.
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("80b: push above the threshold");
    assert!(store.warned_80, "80b: the flag is set");
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_80"),
        1,
        "80b: exactly ONE record"
    );
    assert_warn_detail_format(&store, "AUDIT_CAP_WARN_80", 80);

    // The next record: no second one.
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("80c: the third push");
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_80"),
        1,
        "80c: no second warning"
    );
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_90"),
        0,
        "80c: the one of 90 not yet"
    );
}

/// The notice at 80 % goes to the sink of the store and names the count that passed the threshold;
/// exactly at the threshold there is none.
#[test]
fn warn_step_80_note_reaches_the_sink_of_the_store() {
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);
    let (sink, lines) = crate::report::collector();
    let mut store = AuditStore::new();
    store.output = sink;
    store.total_bytes = AUDIT_WARN_80_BYTES - actual;
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("fixture: push to the threshold");
    assert!(
        lines.lock().expect("fixture: collector lock").is_empty(),
        "exactly at the threshold: no note"
    );
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("fixture: push over the threshold");
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [(
            crate::report::Stream::Stderr,
            format!(
                "warning: audit file at 80% of normal cap ({} of {} bytes) — \
                 plan 'gateway audit rotate'",
                AUDIT_WARN_80_BYTES + actual,
                AUDIT_NORMAL_CAP_BYTES
            )
        )]
    );
}

/// The chain of the daemon sends its notices to the sink that `set_output` gives it.
#[test]
fn keyed_chain_notes_reach_the_sink_given_by_set_output() {
    let (sink, lines) = crate::report::collector();
    let mut chain = KeyedChain::new(&ROT_TEST_KEY);
    chain.set_output(sink);
    chain.set_total_bytes_for_test(AUDIT_WARN_80_BYTES);
    chain
        .append(&test_event(EventKind::ProxyRequestDeny, ""))
        .expect("fixture: push over the threshold");
    let lines = lines.lock().expect("fixture: collector lock");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, crate::report::Stream::Stderr);
    assert!(
        lines[0]
            .1
            .starts_with("warning: audit file at 80% of normal cap (")
            && lines[0]
                .1
                .ends_with(" bytes) — plan 'gateway audit rotate'"),
        "{lines:?}"
    );
}

/// 41.8: the same at 90 %; the warning at 80 % counts as given.
#[test]
fn warn_step_90_threshold_bva_and_idempotent() {
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);

    // Exactly at the threshold: no warning.
    let mut store = AuditStore::new();
    store.warned_80 = true;
    store.total_bytes = AUDIT_WARN_90_BYTES - actual;
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("90a: push up to exactly the threshold");
    assert_eq!(
        store.total_bytes, AUDIT_WARN_90_BYTES,
        "90a: the end is exactly the threshold"
    );
    assert!(
        !store.warned_90,
        "90a: exactly == threshold does NOT fire (reading `>`)"
    );
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_90"),
        0,
        "90a: no record"
    );

    // Above it: exactly ONE.
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("90b: push above the threshold");
    assert!(store.warned_90, "90b: the flag is set");
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_90"),
        1,
        "90b: exactly ONE record"
    );
    assert_warn_detail_format(&store, "AUDIT_CAP_WARN_90", 90);

    // The next record: no second one.
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("90c: the third push");
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_90"),
        1,
        "90c: no second warning"
    );
}

/// 41.8: if neither warning is given yet, one record above 90 % gives both, once each, and the
/// chain with their records verifies.
#[test]
fn warn_steps_both_thresholds_fire_in_one_push() {
    let mut both = AuditStore::new();
    both.total_bytes = AUDIT_WARN_90_BYTES;
    both.append_with_ts(
        &test_event(EventKind::ProxyRequestDeny, ""),
        CAP_FIXED_TS.to_string(),
    )
    .expect("dual: push above both thresholds");
    assert!(both.warned_80 && both.warned_90, "dual: both flags");
    assert_eq!(
        cap_warn_count(&both, "AUDIT_CAP_WARN_80"),
        1,
        "dual: the one of 80 once"
    );
    assert_eq!(
        cap_warn_count(&both, "AUDIT_CAP_WARN_90"),
        1,
        "dual: the one of 90 once"
    );
    both.verify_chain()
        .expect("dual: the warnings are valid records of the chain (I-44/hash chain)");
}

// ── The rotation at the cap ────────────────────────────────────────────

#[path = "audit_cap_rotation_tests.rs"]
mod cap_rotation;

// ── Texts of the errors, MAX, and the counter against the file ─────────

/// The operator sees these texts through `sanitize_cli_echo`, such as in `gateway status`. They are
/// plain ASCII, so that filter leaves them as they are.
#[test]
fn audit_error_diagnoses_are_exact_ascii() {
    assert_eq!(
        AuditError::HmacPresenceMismatch {
            seq: 0,
            earlier_verified: false,
        }
        .to_string(),
        "hmac_present mismatch at seq 0 - HMAC key added or removed since last write"
    );
    let mut store = AuditStore::new();
    store.set_rotation_wedged_for_test();
    let err = store
        .append(&test_event(EventKind::PolicyDeny, "ph"))
        .expect_err("wedged store must refuse the append");
    assert_eq!(
        err.to_string(),
        "I/O error: audit store wedged after failed rotation - restart the daemon to run recovery"
    );
}

/// Above MAX the terminal reserve is used up: even an exempt kind is refused, with the hint to run
/// `gateway audit rotate`. A file of that size does not get this far, since loading already refuses
/// it (I-38).
#[test]
fn above_max_even_an_exempt_kind_is_refused_with_the_rotate_hint() {
    let mut store = AuditStore::new();
    store.warned_80 = true;
    store.warned_90 = true;
    store.total_bytes = MAX_AUDIT_FILE_BYTES + 1;
    let err = store
        .append_with_ts(
            &test_event(EventKind::GatewayStarted, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err(">MAX: exempt MUST err too (the reserve is used up, bounded)");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        ">MAX: RuntimeCapReached, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "audit runtime cap reached, run 'gateway audit rotate'"
    );
    assert!(store.records().is_empty(), ">MAX: nothing committed");
}

/// 41.9: on every way that changes the counter, `total_bytes` is afterwards the size of the file,
/// taken from `fs::metadata` and not from the measurement under test: save, load, merge, rotation,
/// and the replacing of a corrupted file.
#[test]
fn total_bytes_all_5_paths_match_file_size() {
    let dir = crate::test_support::tempdir().expect("41.9: tempdir");
    let path = dir.path().join("audit.json");
    let file_len = |p: &std::path::Path| std::fs::metadata(p).expect("41.9: stat").len();

    // 1. Append 2 records and save.
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&path).expect("41.9: save");
    assert_eq!(
        store.total_bytes,
        file_len(&path),
        "41.9/save: total == file_size"
    );

    // 2. Load.
    let mut daemon = AuditStore::load_from_file(&path, Some(&ROT_TEST_KEY)).expect("41.9: reload");
    assert_eq!(
        daemon.total_bytes,
        file_len(&path),
        "41.9/reload: total == file_size"
    );

    // 3. Merge: the CLI has written a record, and the daemon has a new one in memory.
    daemon
        .append_with_ts(
            &test_event(EventKind::PolicyDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.9: daemon RAM-Record");
    let mut cli = AuditStore::load_from_file(&path, Some(&ROT_TEST_KEY)).expect("41.9: cli load");
    let mut ks_ev = test_event(EventKind::KillSwitchTriggered, "");
    ks_ev.detail = "ks_seq=3"; // without a number the rotation in step 4 would refuse
    cli.append_with_ts(&ks_ev, CAP_FIXED_TS.to_string())
        .expect("41.9: cli event");
    cli.save_to_file(&path).expect("41.9: cli save");
    daemon
        .merge_and_save(&path)
        .expect("41.9: merge_and_save (Merge-Path)");
    assert_eq!(
        daemon.total_bytes,
        file_len(&path),
        "41.9/merge: total == file_size after the merge is saved"
    );
    assert_eq!(
        daemon.records().len(),
        4,
        "41.9/merge: 2 of the base + 1 external + 1 of the daemon"
    );

    // 4. Rotate at the cap and save.
    let archive_dir = dir.path().join("audit-archive");
    set_test_rotation_ctx(&mut daemon, &path, &archive_dir);
    arm_at_cap(&mut daemon);
    daemon
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.9: the push at the cap rotates");
    daemon.save_to_file(&path).expect("41.9: post-rotate save");
    assert_eq!(
        daemon.total_bytes,
        file_len(&path),
        "41.9/rotate: total == file_size after rotation and save (rebased from live_bytes)"
    );

    // 5. A corrupted file: the merge archives it, and the save writes a new one.
    let mut raw = std::fs::read_to_string(&path).expect("41.9: read live");
    raw = raw.replacen("\"record_hash\":\"", "\"record_hash\":\"0", 1);
    std::fs::write(&path, &raw).expect("41.9: write corrupted");
    daemon
        .merge_and_save(&path)
        .expect("41.9: the corrupted arm archives and writes the RAM anew");
    assert!(
        path.with_extension("corrupted.json").exists(),
        "41.9/corrupted: the archive of the corruption is there"
    );
    assert_eq!(
        daemon.total_bytes,
        file_len(&path),
        "41.9/corrupted: total == file_size of the file written anew"
    );
}

/// 41.10: the cap MEASURES the bytes of a record and does not estimate them: what it counts is what
/// the file gets.
#[test]
fn exact_measurement_matches_file_bytes() {
    let dir = crate::test_support::tempdir().expect("41.10: tempdir");
    let path = dir.path().join("audit.json");
    let probe = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);
    let mut store = AuditStore::new();
    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("41.10: push");
    store.save_to_file(&path).expect("41.10: save");
    let disk = std::fs::metadata(&path).expect("41.10: stat").len();
    // `probe` comes from the way of the cap (`record_jsonl_bytes`), `disk` from the way of saving
    // (`serialize_records_jsonl`): two SEPARATE fns, which must agree to the byte.
    assert_eq!(
        probe, disk,
        "41.10: the cap measures (record_jsonl_bytes) the bytes of the file (estimated ≡ actual)"
    );
    assert_eq!(
        store.total_bytes, disk,
        "41.10: the point of the save sets total to what was written"
    );
}

/// 41.15: the stop at the cap survives a restart, since it depends only on the size of the file:
/// the record of the start is exempt and is written, and the first other record is refused again
/// until the operator rotates. LIMIT: the cell writes no file of 99 MiB but raises the counter by
/// hand; that loading sets it to the size of the file is 41.9.
#[test]
fn under_stop_a_restart_does_not_free_the_cap() {
    let dir = crate::test_support::tempdir().expect("41.15: tempdir");
    let path = dir.path().join("audit.json");
    let mut fixture = build_rotation_store(&[], 2, None);
    fixture.save_to_file(&path).expect("41.15: fixture save");

    // A real load: the counter is the size of the file.
    let mut boot = AuditStore::load_from_file(&path, None).expect("41.15: reload");
    assert_eq!(
        boot.total_bytes,
        std::fs::metadata(&path).expect("41.15: stat").len(),
        "41.15: a reload takes the size of the file as the state of the cap"
    );
    // Fixture trap: ONLY the counter is raised. No warning counts as given, as after every load;
    // set to given, the check for warning records below would show nothing. The regime is set after
    // loading, as in `cli_boot.rs::boot_i5_policy`.
    boot.set_cap_regime(AuditCapRegime::Stop);
    boot.total_bytes = AUDIT_NORMAL_CAP_BYTES + 1;

    boot.append_with_ts(
        &test_event(EventKind::GatewayStarted, ""),
        CAP_FIXED_TS.to_string(),
    )
    .expect("41.15: the STARTED of the boot is exempt and MUST write at the cap too (reserve)");
    // Inside the reserve no warning record is written: it would still fit below MAX, but its kind
    // is not exempt, so its limit is the normal cap.
    assert_eq!(
        cap_warn_count(&boot, "AUDIT_CAP_WARN_80") + cap_warn_count(&boot, "AUDIT_CAP_WARN_90"),
        0,
        "41.15: no warnings in the band of the reserve (gate of the normal class)"
    );
    let err = boot
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("41.15: the first normal push after the restart fails again (Stop persists)");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        "41.15: RuntimeCapReached after the restart, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "audit runtime cap reached, run 'gateway audit rotate'"
    );
}

/// If the merge fails AFTER it has cut the records (here because the numbers are used up), records
/// and books go back to what they were: the own new record, which would otherwise be lost, is there
/// again, and the counter of the cap fits the records.
#[test]
fn merge_and_save_rolls_back_all_four_fields_on_err() {
    let dir = crate::test_support::tempdir().expect("rollback: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = build_rotation_store(&[], 2, None);
    daemon.save_to_file(&path).expect("rollback: basis");

    // The CLI makes the file larger, so the save merges.
    let mut cli = AuditStore::load_from_file(&path, None).expect("rollback: cli load");
    cli.append_with_ts(
        &test_event(EventKind::PolicyDeny, ""),
        CAP_FIXED_TS.to_string(),
    )
    .expect("rollback: cli event");
    cli.save_to_file(&path).expect("rollback: cli save");
    let disk_before = std::fs::metadata(&path).expect("rollback: stat").len();

    // The daemon has a new record, not saved yet.
    daemon
        .append_external_record(
            &text_event("TEST_DAEMON_NEW", ""),
            CAP_FIXED_TS.to_string(),
            std::process::id(),
        )
        .expect("rollback: daemon_new");
    // The last saved record gets the highest number: the first append of the merge then fails,
    // AFTER the records behind it were cut.
    daemon.records[1].seq = u64::MAX;

    let before_records = daemon.records().len();
    let before_len = daemon.last_saved_len;
    let before_bytes = daemon.last_saved_file_bytes;
    let before_total = daemon.total_bytes;

    let err = daemon
        .merge_and_save(&path)
        .expect_err("rollback: merge MUST err (SequenceExhausted while chaining anew)");
    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::SequenceExhausted),
        "the class SequenceExhausted, and the disk is unchanged"
    );

    assert_eq!(
        daemon.records().len(),
        before_records,
        "rollback: the records are restored (daemon_new is NOT lost)"
    );
    assert_eq!(
        daemon.records()[2].event_kind,
        "TEST_DAEMON_NEW",
        "rollback: the record of daemon_new is back"
    );
    assert_eq!(
        daemon.last_saved_len, before_len,
        "rollback: last_saved_len is restored"
    );
    assert_eq!(
        daemon.last_saved_file_bytes, before_bytes,
        "rollback: last_saved_file_bytes is restored"
    );
    assert_eq!(
        daemon.total_bytes, before_total,
        "rollback: total_bytes is part of the rollback (no drift of the projection, I-41)"
    );
    assert_eq!(
        std::fs::metadata(&path).expect("rollback: stat 2").len(),
        disk_before,
        "rollback: the disk is unchanged (Err BEFORE the save)"
    );
    // The text for the operator.
    assert_eq!(
        err.to_string(),
        "audit chain not written: audit sequence space exhausted (u64::MAX)",
        "rollback: the Display contract of SequenceExhausted"
    );
}

/// The limit of the exempt kinds is MAX: a record that ends exactly on it fits, one byte more is
/// refused.
#[test]
fn exempt_at_max_boundary() {
    let actual = cap_probe_actual_bytes(EventKind::GatewayStarted, None);

    // Exactly on MAX.
    let mut ok_store = AuditStore::new();
    ok_store.warned_80 = true;
    ok_store.warned_90 = true;
    ok_store.total_bytes = MAX_AUDIT_FILE_BYTES - actual;
    ok_store
        .append_with_ts(
            &test_event(EventKind::GatewayStarted, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("exempt-MAX: end == MAX exactly MUST fit (`<=`)");
    assert_eq!(
        ok_store.total_bytes, MAX_AUDIT_FILE_BYTES,
        "exempt-MAX: the end is exactly MAX"
    );

    // One byte more.
    let mut rej_store = AuditStore::new();
    rej_store.warned_80 = true;
    rej_store.warned_90 = true;
    rej_store.total_bytes = MAX_AUDIT_FILE_BYTES - actual + 1;
    let err = rej_store
        .append_with_ts(
            &test_event(EventKind::GatewayStarted, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("exempt-MAX: end == MAX+1 MUST reject");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        "exempt-MAX: RuntimeCapReached at MAX+1, got: {err}"
    );
    assert!(
        rej_store.records().is_empty(),
        "exempt-MAX: nothing pushed at MAX+1"
    );
}

/// A merge appends its records without asking the cap (`append_external_record`), or half a merge
/// would rotate under the lock. The counter goes on all the same, and the cap applies to the next
/// record that asks it.
#[test]
fn accumulate_only_bypasses_cap_next_enforce_rejects() {
    let mut store = build_rotation_store(&[], 1, None);
    store.set_cap_regime(AuditCapRegime::Stop);
    store.total_bytes = AUDIT_NORMAL_CAP_BYTES;
    let records_before = store.records().len();

    // At the cap, where any record that asks would be refused: that it is appended shows that
    // nothing asked.
    store
        .append_external_record(
            &text_event("POLICY_DENY", ""),
            CAP_FIXED_TS.to_string(),
            std::process::id(),
        )
        .expect("accumulate: AccumulateOnly goes past the cap (no reject)");
    assert_eq!(
        store.records().len(),
        records_before + 1,
        "accumulate: the AccumulateOnly record is committed"
    );
    assert!(
        store.total_bytes > AUDIT_NORMAL_CAP_BYTES,
        "accumulate: total raised above the normal cap (no stop at the cap), total={}",
        store.total_bytes
    );

    // The next record that asks is refused.
    let err = store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("accumulate: the next push that enforces MUST make up for the cap");
    assert!(
        matches!(err, AuditError::RuntimeCapReached),
        "accumulate: RuntimeCapReached when enforcing, got: {err}"
    );
}

/// If a warning record cannot be built, here because the numbers are used up, the record that
/// caused it stays, and the warning counts as given.
#[test]
fn cap_warn_event_drop_does_not_kill_main_push() {
    let mut store = build_rotation_store(&[], 1, None);
    let actual = cap_probe_actual_bytes(EventKind::ProxyRequestDeny, None);
    // The next record gets the number u64::MAX, and the warning record behind it none.
    let last = store.records.len() - 1;
    store.records[last].seq = u64::MAX - 1;
    // Just above 80 %. The record is 19 bytes longer than the probe, since its number has 20
    // digits; that does no harm here, 90 % is far away.
    store.total_bytes = AUDIT_WARN_80_BYTES - actual + 1;
    let records_before = store.records().len();

    store
        .append_with_ts(
            &test_event(EventKind::ProxyRequestDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect("warn-drop: the main push succeeds (seq u64::MAX is still valid)");

    assert_eq!(
        store.records().len(),
        records_before + 1,
        "warn-drop: the main record is committed (the warning is best effort and does not undo it)"
    );
    assert_eq!(
        store.records().last().unwrap().seq,
        u64::MAX,
        "warn-drop: the main record has seq u64::MAX"
    );
    assert!(
        store.warned_80,
        "warn-drop: the flag is set (BEFORE the attempt to emit)"
    );
    assert_eq!(
        cap_warn_count(&store, "AUDIT_CAP_WARN_80"),
        0,
        "warn-drop: NO warning (build_record failed with SequenceExhausted, dropped)"
    );
}

/// Exactly the kinds in this list are exempt (`EventKind::is_cap_exempt`), and no other one from
/// `every_event_kind`. Not exempt are the kinds that requests can cause in any number: also
/// KILL_SWITCH_RELOAD (`proxy_reload.rs::emit_ks_reload_audit`), TUNNEL_*
/// (`proxy_tunnel.rs::append_tunnel_event`) and SESSION_* (`proxy_session.rs::book_session_event`).
/// Nor are AUDIT_FILE_RESTORED and AUDIT_RECORDS_LOST, whose number follows the interventions on
/// the disk.
#[test]
fn is_cap_exempt_classifies_closed_set() {
    let exempt: Vec<usize> = [
        EventKind::GatewayStarted,
        EventKind::GatewayStopped,
        EventKind::GatewayCrashDetected,
        EventKind::GatewayAuditFailure,
        EventKind::GatewayShutdownRequested,
        EventKind::SelfIntegrityFailed,
        EventKind::GatewayStartRejected,
        EventKind::GatewayRootOverride,
        EventKind::KillSwitchArmed,
        EventKind::KillSwitchTriggered,
        EventKind::KillSwitchReleased,
        EventKind::KillSwitchResetOnAuditReset,
        EventKind::SecretStoreRecoveryGap,
        EventKind::SecretStoreReanchored,
        EventKind::PolicyActivated,
        EventKind::PolicyUpdated,
        EventKind::PassphraseChanged,
        EventKind::PassphraseChangeFailed,
        EventKind::PassphraseRecovered,
        EventKind::PassphraseRecoveryFailed,
        EventKind::RecoveryKeyReplaced,
        EventKind::RecoveryKeyReplaceFailed,
    ]
    .iter()
    .map(|kind| event_kind_index(*kind))
    .collect();
    for kind in every_event_kind() {
        let name = kind.as_str();
        if exempt.contains(&event_kind_index(kind)) {
            assert!(kind.is_cap_exempt(), "{name} MUST be exempt");
        } else {
            assert!(!kind.is_cap_exempt(), "{name} must NOT be exempt");
        }
    }
}

/// Behind the highest number an append is `SequenceExhausted`, with a text that says so, and
/// nothing is appended.
#[test]
fn append_at_seq_max_errs_sequence_exhausted() {
    let mut store = build_rotation_store(&[], 1, None);
    let last = store.records.len() - 1;
    store.records[last].seq = u64::MAX;
    let records_before = store.records().len();
    let err = store
        .append_with_ts(
            &test_event(EventKind::PolicyDeny, ""),
            CAP_FIXED_TS.to_string(),
        )
        .expect_err("an exhausted range of seq MUST err");
    assert!(
        matches!(err, AuditError::SequenceExhausted),
        "SequenceExhausted, got: {err}"
    );
    assert_eq!(
        err.to_string(),
        "audit sequence space exhausted (u64::MAX)",
        "the Display contract"
    );
    assert_eq!(
        store.records().len(),
        records_before,
        "seq-exhausted: nothing pushed (fail-closed BEFORE any mutation)"
    );
}

// ── No warning record lifts the file above MAX ─────────────────────────

/// After a start with a file inside the reserve no warning counts as given, so the next record
/// would bring both. The record of the start ends exactly on MAX here and is written ALONE: with
/// the warning records the file would pass MAX, and the next start could not load it any more
/// (I-38). Fixture trap: the state of the warnings must come from a real load. The counter is
/// raised by hand.
#[test]
fn reserve_boot_warn_gate_keeps_total_within_max() {
    let dir = crate::test_support::tempdir().expect("reload: tempdir");
    let path = dir.path().join("audit.json");
    let mut fixture = build_rotation_store(&[], 2, None);
    fixture.save_to_file(&path).expect("reload: fixture save");

    // A real load: no warning counts as given, and the counter is the size of the file.
    let mut boot = AuditStore::load_from_file(&path, None).expect("reload: it loads");
    assert!(
        !boot.warned_80 && !boot.warned_90,
        "reload: a real reload starts the generation with both warning flags false"
    );
    assert_eq!(
        boot.total_bytes,
        std::fs::metadata(&path).expect("reload: stat").len(),
        "reload: total == file_size after the reload (precondition)"
    );

    // The next record is to end exactly on MAX. It has as many bytes as the probe: number 2 has one
    // digit too, and neither is signed.
    let started_actual = cap_probe_actual_bytes(EventKind::GatewayStarted, None);
    boot.total_bytes = MAX_AUDIT_FILE_BYTES - started_actual;
    let records_before = boot.records().len();
    boot.append_with_ts(
        &test_event(EventKind::GatewayStarted, ""),
        CAP_FIXED_TS.to_string(),
    )
    .expect("reload: the STARTED of the boot is exempt and MUST write at the edge of MAX");

    // Both warnings count as given now, but none of their records is there.
    assert!(
        boot.warned_80 && boot.warned_90,
        "reload: the warning steps are handled once (no drop per later push)"
    );
    assert_eq!(
        boot.records().len(),
        records_before + 1,
        "reload: EXACTLY the push of STARTED is committed, no warning past the gate"
    );
    assert_eq!(
        cap_warn_count(&boot, "AUDIT_CAP_WARN_80") + cap_warn_count(&boot, "AUDIT_CAP_WARN_90"),
        0,
        "reload: no AUDIT_CAP_WARN record in the reserve"
    );
    assert_eq!(
        boot.total_bytes, MAX_AUDIT_FILE_BYTES,
        "reload: the end is byte for byte == MAX (the promise: the file stays <= MAX)"
    );
    boot.verify_chain()
        .expect("reload: the chain is valid (STARTED is a regular record)");
}

#[test]
fn i41_cap_constants_pinned_to_spec_literals() {
    // The three limits as numbers from the specification and NOT from the program: the other cells
    // use the constants and would not notice if all three changed. MAX is in the table of caps in
    // `MATRIX_RULES.md` (100 MiB), the reserve in `INVARIANTS.md` I-41 (1 MiB), and the normal cap
    // is their difference, worked out by hand.
    assert_eq!(
        MAX_AUDIT_FILE_BYTES, 104_857_600,
        "the literal MAX differs from the table of the caps in MATRIX_RULES"
    );
    assert_eq!(
        AUDIT_TERMINAL_RESERVE_BYTES, 1_048_576,
        "the literal RESERVE differs from INVARIANTS I-41"
    );
    assert_eq!(
        AUDIT_NORMAL_CAP_BYTES, 103_809_024,
        "the literal NORMAL differs from the difference in the spec of I-41"
    );
}

/// `anchor_mac` against a value computed by others, Python (hmac, hashlib) and openssl, which
/// agree: HMAC-SHA256 over the hex of SHA-256(domain, number as 8 bytes LE). The key is the
/// `audit_hmac` key from `key_root_tests.rs::the_keys_match_the_external_oracle`, so the whole way
/// from the root to the anchor has values from outside. LIMIT: no standard defines this format;
/// only the implementation is a foreign one.
/// ⛔ If this cell fails, NEVER adapt the value: every existing `audit.anchor` was written with this
/// formula and this domain, and with others the start refuses it. The same rule as in the cell of
/// the root.
#[test]
fn anchor_mac_known_answer_external_oracle() {
    let key: [u8; 32] = crate::release::hex_decode(
        "740365e57d869bdac0348a0b69d0a037012a09fc85a0797c7ca6d64fe370b410",
    )
    .expect("the literal of the key is valid hex")
    .as_slice()
    .try_into()
    .expect("the literal of the key has 32 bytes");
    assert_eq!(
        anchor_mac(1, &key),
        "0a50e68d24acde3f71676416b68ef263121607b813cef5caa097ad4db973154d",
        "anchor_mac (AUDIT_ANCHOR_DOMAIN) differs from the external oracle (a drift would \
         invalidate every existing audit.anchor, and E7 would refuse the start)"
    );
}

/// `key_hash` against values from `sha256sum` and `openssl dgst -mac HMAC`, not from the libraries
/// of the program: HMAC-SHA256 over the hex of SHA-256(domain, bytes of the key). One provider key
/// has spaces at both ends and mixed case: nothing is trimmed or changed. LIMIT: no standard
/// defines this format; only the implementation is a foreign one.
#[test]
fn key_hash_known_answer_external_oracle() {
    let vectors: [([u8; 32], &str, &str); 5] = [
        (
            [7u8; 32],
            "abc",
            "c54153a261697bd0cd4386f80fb6ae577fcd8c8d93437369fa48f05cc11d2d05",
        ),
        (
            [7u8; 32],
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "ce69962fe1ef7a82a392b92725cd75c9543ec177794aa895fe54c4ad8fe91442",
        ),
        (
            [7u8; 32],
            " Sk-Ant-API03 Zz09 ",
            "7dc6e3e57d62423a70ae1d6e0ce75bf25f79d24365fbe51940e0c6e6b025d783",
        ),
        (
            [6u8; 32],
            "sk-valid-key",
            "ed48da072d27eb6d58072985d88b49f5bc1e41edda2edad2e4644b7ecdfbbb7c",
        ),
        (
            [6u8; 32],
            "sk-rotated-key",
            "96b61ba972a3200b062d497e075ad4bf33c139cbc98d9296973e18fbaf4729c7",
        ),
    ];
    for (audit_key, provider_key, expected) in vectors {
        let secret = crate::secret::SecretValue::new(provider_key.to_string());
        assert_eq!(
            KeyedChain::new(&audit_key).key_hash(&secret).as_str(),
            expected,
            "key_hash of {provider_key:?} differs from the external oracle"
        );
    }
}

/// `key_hash` depends on both keys: the same two give the same value, another audit key or another
/// provider key gives another one. It is never the plain SHA-256 of the provider key, whose value
/// here comes from `sha256sum`.
#[test]
fn key_hash_depends_on_the_audit_key_and_the_provider_key() {
    let secret = crate::secret::SecretValue::new("abc".to_string());
    let chain = KeyedChain::new(&[7u8; 32]);
    let value = chain.key_hash(&secret).as_str().to_string();
    assert_eq!(
        chain.key_hash(&secret).as_str(),
        value,
        "the same value when repeated"
    );
    assert_ne!(
        KeyedChain::new(&[8u8; 32]).key_hash(&secret).as_str(),
        value,
        "another audit key gives another value"
    );
    assert_ne!(
        chain
            .key_hash(&crate::secret::SecretValue::new("abd".to_string()))
            .as_str(),
        value,
        "another provider key gives another value"
    );
    assert_ne!(
        value, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "never the bare SHA-256 of the provider key"
    );
}

// ── Zeroizing the HMAC key (I-8, I-11) ───────────────────────────────────

/// I-8, I-11: the store has the HMAC key as an `AuditKey`, whose content is `ZeroizeOnDrop`: with a
/// copy of its own or a plain `[u8; 32]` this cell does not compile.
#[test]
fn hmac_key_is_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &std::sync::Arc<T>) {}
    let mut store = AuditStore::new();
    store.set_hmac_key([7u8; 32]);
    let key: &AuditKey = store.hmac_key.as_ref().expect("the store carries the key");
    pin(&key.0);
}

/// I-8, I-11: if the store is the last holder of the key, the allocation falls with it: a `Weak`
/// finds nothing any more. Its bytes are zeroed then
/// (`the_bytes_of_the_chain_key_are_zeroed_when_they_fall`). Fixture trap: before that the `Weak`
/// must find the key, or finding nothing afterwards would show nothing.
#[test]
fn dropping_the_store_erases_the_hmac_key() {
    let mut store = AuditStore::new();
    store.set_hmac_key([0xA5u8; 32]);
    store
        .append(&test_event(EventKind::GatewayStarted, "test"))
        .expect("test: unexpected audit error");
    let key = std::sync::Arc::downgrade(
        &store
            .hmac_key
            .as_ref()
            .expect("the store carries the key")
            .0,
    );
    assert!(
        key.upgrade().is_some(),
        "FIXTURE TRAP: the key must live before the drop"
    );
    drop(store);
    assert!(
        key.upgrade().is_none(),
        "dropping the store as the last holder must drop the key"
    );
}

/// I-8, I-11: the bytes of the key of the chain are zeroed when they fall. The cell looks at the
/// content that the chain gives up as its last holder (`Arc::into_inner`), since with the shared
/// allocation the memory itself would be gone. It runs the destructor through a raw pointer and
/// then reads the bytes; the docs of `ManuallyDrop::drop` promise that only the destructor changes
/// this memory and that it keeps a valid bit pattern. Fixture trap: the key must not be all zeros,
/// or the cell would show nothing.
#[test]
fn the_bytes_of_the_chain_key_are_zeroed_when_they_fall() {
    use std::mem::ManuallyDrop;
    let mut chain = KeyedChain::new(&[0xA5u8; 32]);
    chain.store.hmac_key = None;
    let KeyedChain { key, .. } = chain;
    let mut bytes = ManuallyDrop::new(
        std::sync::Arc::into_inner(key.0).expect("fixture: the chain is the last holder"),
    );
    assert_eq!(
        **bytes, [0xA5u8; 32],
        "FIXTURE TRAP: the key must be non-zero before the drop"
    );
    let base: *mut zeroize::Zeroizing<[u8; 32]> = &mut *bytes;
    // SAFETY: `base` points to the living content in `ManuallyDrop`, whose destructor runs exactly
    // once, since the wrapper does not drop. Only that destructor changes the memory, a byte array
    // without pointers, which keeps a valid bit pattern. The copy is never dropped
    // (`ManuallyDrop`), and the dropped value is never used.
    let after = unsafe {
        std::ptr::drop_in_place(base);
        ManuallyDrop::new(std::ptr::read(base))
    };
    assert_eq!(
        **after, [0u8; 32],
        "a falling key must leave its bytes zeroed"
    );
}

/// I-8, I-11: chain, store and rotation context share ONE allocation of the key and have no copy of
/// it. A verdict `RotateFirst` holds it until the rotation, and it falls only with its last holder.
#[test]
fn the_holders_of_a_chain_share_one_key_until_the_last_falls() {
    let mut chain = KeyedChain::new(&[0xA5u8; 32]);
    chain.set_rotation_ctx(std::path::PathBuf::new(), std::path::PathBuf::new());
    let shared = &chain.key.0;
    let in_store = &chain
        .store
        .hmac_key
        .as_ref()
        .expect("the store carries the key")
        .0;
    let in_context = &chain
        .store
        .rotation_ctx
        .as_ref()
        .expect("the chain carries its rotation context")
        .hmac_key
        .0;
    assert!(
        std::sync::Arc::ptr_eq(shared, in_store),
        "the store shares the key of the chain"
    );
    assert!(
        std::sync::Arc::ptr_eq(shared, in_context),
        "the rotation context shares the key of the chain"
    );
    assert_eq!(
        std::sync::Arc::strong_count(shared),
        3,
        "chain, store and rotation context are the only holders"
    );
    let key = std::sync::Arc::downgrade(shared);
    let verdict = CapVerdict::RotateFirst(
        std::path::PathBuf::new(),
        std::path::PathBuf::new(),
        chain.key.clone(),
    );
    drop(chain);
    assert!(key.upgrade().is_some(), "the verdict still holds the key");
    drop(verdict);
    assert!(
        key.upgrade().is_none(),
        "the key falls with its last holder"
    );
}

/// I-8, I-11: the other holders have the key as an `AuditKey` too: the chain, its rotation context,
/// and the verdict that carries it to the rotation. With a copy of its own in one of them this cell
/// does not compile. The content of `AuditKey` is the matter of `hmac_key_is_zeroize_on_drop`.
#[test]
fn chain_key_holders_are_zeroize_on_drop() {
    fn holds(_: &AuditKey) {}
    fn holds_third<A, B, R>(_: impl Fn(A, B, AuditKey) -> R) {}
    let chain = KeyedChain::new(&[7u8; 32]);
    holds(&chain.key);
    let ctx =
        AuditRotationCtx::for_test(&chain, std::path::PathBuf::new(), std::path::PathBuf::new());
    holds(&ctx.hmac_key);
    holds_third(CapVerdict::RotateFirst);
}

/// I-8: the holders of the key have no `Debug`, so a `{:?}` on them does not compile.
/// ⛔ A derived one would print the key: `zeroize::Zeroizing` derives `Debug` and shows its content,
/// and the compiler itself suggests `#[derive(Debug)]` as soon as a `{:?}` meets the chain. The
/// probe relies on inherent methods coming first: `has_debug` from `impl<T: Debug>` counts if `T`
/// has `Debug`, otherwise the one of the trait, which is `false`. Fixture trap: at the store, whose
/// `Debug` hides the key, the probe must give `true`; one that always gives `false` would show
/// nothing.
#[test]
fn chain_key_holders_have_no_debug() {
    struct DebugProbe<T>(std::marker::PhantomData<T>);
    trait NoDebug {
        fn has_debug(&self) -> bool {
            false
        }
    }
    impl<T> NoDebug for DebugProbe<T> {}
    impl<T: std::fmt::Debug> DebugProbe<T> {
        fn has_debug(&self) -> bool {
            true
        }
    }
    assert!(
        DebugProbe::<AuditStore>(std::marker::PhantomData).has_debug(),
        "FIXTURE TRAP: the probe must see the redacting Debug of the store"
    );
    let no_debug = "no Debug on a key holder: a derived Debug prints the key";
    assert!(
        !DebugProbe::<KeyedChain>(std::marker::PhantomData).has_debug(),
        "{no_debug}"
    );
    assert!(
        !DebugProbe::<AuditRotationCtx>(std::marker::PhantomData).has_debug(),
        "{no_debug}"
    );
    assert!(
        !DebugProbe::<CapVerdict>(std::marker::PhantomData).has_debug(),
        "{no_debug}"
    );
    assert!(
        !DebugProbe::<AuditKey>(std::marker::PhantomData).has_debug(),
        "{no_debug}"
    );
}

/// The three errors of a rotation that have a path as a field: their text is ASCII and stays the
/// same when the output filters it again.
/// ⛔ That is why the WHOLE text is filtered: if only the path were, its up to 1024 characters and
/// the words around it would exceed the limit of 1024, and the output would cut the text once more.
#[test]
fn rotate_error_display_paths_are_ascii_and_stable_at_the_sink() {
    use crate::test_support::{assert_ascii_and_sink_stable, UMLAUT_DIR};

    // Fixture trap: only the path above the limit tells a filter for the whole text from one for
    // the path alone.
    let short = std::path::PathBuf::from("/tmp")
        .join(UMLAUT_DIR)
        .join("chain");
    let long = std::path::PathBuf::from("/tmp")
        .join(UMLAUT_DIR)
        .join("x".repeat(1100));

    for path in [short, long] {
        for err in [
            RotateError::AuditNotFound { path: path.clone() },
            RotateError::ArchiveExists { path: path.clone() },
            RotateError::MagicPathRejected { path: path.clone() },
        ] {
            assert_ascii_and_sink_stable(&err.to_string());
        }
    }
}

/// The same for a path that goes into the text when the error is BUILT: `ArchiveDirSetup` and
/// `gap_detail`.
#[test]
fn rotate_error_built_details_are_ascii_and_stable_at_the_sink() {
    use crate::test_support::{assert_ascii_and_sink_stable, UMLAUT_DIR};
    let dir = crate::test_support::tempdir().expect("tempdir");
    let umlaut_dir = dir.path().join(UMLAUT_DIR);
    // Fixture trap: this folder is the parent of the archive folder: with the rights that the umask
    // gives, the rotation could already fail at the check of the parents.
    crate::test_support::create_dir_all_private(&umlaut_dir).expect("umlaut dir");

    // 1. A FILE in place of the archive folder: creating it fails.
    let audit_path = umlaut_dir.join("audit.json");
    let mut store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    store.save_to_file(&audit_path).expect("fixture save");
    let mut chain =
        KeyedChain::load_without_tail_anchor(&audit_path, &ROT_TEST_KEY).expect("chain load");
    let archive_as_file = umlaut_dir.join("archive");
    std::fs::write(&archive_as_file, b"x").expect("file");
    match chain.rotate_now(&audit_path, &archive_as_file, "uid:9") {
        Err(RotateError::ArchiveDirSetup { msg }) => {
            let msg = msg.as_str();
            assert_eq!(
                msg,
                format!(
                    "create: {} (path: {})",
                    std::io::Error::from_raw_os_error(libc::EEXIST),
                    crate::sanitize::sanitize_path_display(&archive_as_file)
                )
            );
            assert_ascii_and_sink_stable(msg);
        }
        other => panic!("expected ArchiveDirSetup, got: {other:?}"),
    }

    // 2. `gap_detail`, with an expected number and without one.
    let part = umlaut_dir.join("part.json");
    for expected in [Some(7u64), None] {
        let detail = super::super::rotation::gap_detail(&part, 9, 5, expected);
        let detail = detail.as_str();
        assert!(
            detail.starts_with(&format!(
                "chain gap before {}: ",
                crate::sanitize::sanitize_path_display(&part)
            )),
            "prefix must survive: {detail}"
        );
        assert_ascii_and_sink_stable(detail);
    }
}
