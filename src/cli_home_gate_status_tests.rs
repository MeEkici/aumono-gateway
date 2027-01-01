//! The state of the home in `status`: what it says about missing, unusable and tampered files, and
//! its warning before a start that would archive the chain.
//! Included via `#[path]` in `cli_home_gate_tests.rs` (`mod status`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::home_gate` here, NOT `cli`.

use super::*;

/// The line with which `status` warns of a start that would archive the chain and delete the state
/// of the kill switch.
const START_RESET_HINT: &str = "hint:  'gateway start' archives this chain and deletes the \
                                kill-switch state - back up the gateway home first";

/// The value of the line `home:` in the output of `status`.
fn home_line(stdout: &str) -> Option<&str> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("home:"))
        .map(str::trim)
}

/// Runs `status` on `home` and names everything that is not as demanded: the exit code, the value
/// of the line `home:`, each text of `present` as a whole line of the output, and none of `absent`
/// anywhere in it. `None` = reported as demanded.
fn status_fault(
    label: &str,
    home: &Path,
    exit: i32,
    home_value: &str,
    present: &[&str],
    absent: &[&str],
) -> Option<String> {
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    let output = format!("{stdout}{stderr}");
    let mut faults: Vec<String> = Vec::new();
    if code != exit {
        faults.push(format!("exit code {code}"));
    }
    if home_line(&stdout) != Some(home_value) {
        faults.push(format!("home line {:?}", home_line(&stdout)));
    }
    for word in present {
        if !output.lines().any(|line| line == *word) {
            faults.push(format!("missing {word:?}"));
        }
    }
    for word in absent {
        if output.contains(*word) {
            faults.push(format!("contains {word:?}"));
        }
    }
    (!faults.is_empty()).then(|| format!("{label}: {} | output: {output}", faults.join("; ")))
}

/// Runs `status` and then the start on `home` and names everything that is not as demanded: both
/// end with exit 1, and `status` names `shown`. Exactly if `resets`, `status` shows the hint and
/// the start archives the chain; otherwise the start ends at `shown` as an error of the audit
/// store. `None` = as demanded.
fn reset_warning_fault(label: &str, home: &Path, shown: &str, resets: bool) -> Option<String> {
    let (code, _, status_stderr) = run_cli(home, &["status"], "");
    let mut faults: Vec<String> = Vec::new();
    if code != 1 {
        faults.push(format!("status exit code {code}"));
    }
    let status_line = format!("error: audit chain corrupted: {shown}");
    if !status_stderr.lines().any(|line| line == status_line) {
        faults.push(format!("status missing {status_line:?}"));
    }
    if status_stderr.contains(START_RESET_HINT) != resets {
        faults.push(format!("status hint shown: {}", !resets));
    }
    let passphrase =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let (start_code, start_stderr) = spawn_start_until_exit(home, passphrase);
    if start_code != Some(1) {
        faults.push(format!("start exit code {start_code:?}"));
    }
    let audit_path = home.join(AUDIT_FILE);
    let archived = audit_path.with_extension("corrupted.json").exists();
    if archived != resets {
        faults.push(format!("start archived the chain: {archived}"));
    }
    let start_line = if resets {
        format!(
            "info: CRITICAL: corrupted audit file archived (chain verification failed): {}",
            audit_path.with_extension("corrupted.json").display()
        )
    } else {
        format!("error: audit store: {shown}")
    };
    if !start_stderr.lines().any(|line| line == start_line) {
        faults.push(format!("start missing {start_line:?}"));
    }
    (!faults.is_empty()).then(|| {
        format!(
            "{label}: {} | status stderr: {status_stderr} | start stderr: {start_stderr}",
            faults.join("; ")
        )
    })
}

/// Replaces the chain at `audit_path` by two records, the first without an HMAC. With `key` the
/// second has one, so the chain is signed only from record 1 on; without it the whole chain has
/// none.
fn write_two_record_chain(audit_path: &Path, key: Option<[u8; 32]>) {
    std::fs::remove_file(audit_path).expect("forge: remove the signed chain");
    let mut chain = AuditStore::new();
    let event = forged_event(
        crate::audit::EventKind::GatewayInit,
        "gateway home initialized",
    );
    chain.append(&event).expect("forge: append record 0");
    if let Some(key) = key {
        chain.set_hmac_key(key);
    }
    chain.append(&event).expect("forge: append record 1");
    chain
        .save_to_file(audit_path)
        .expect("forge: write the chain");
}

/// Sets the field `field` in line `line_idx` of the audit file to `value`. That needs no key;
/// `record_hash` and `record_hmac` stay as they are.
fn set_record_field(audit_path: &Path, line_idx: usize, field: &str, value: serde_json::Value) {
    let text = std::fs::read_to_string(audit_path).expect("forge: read the audit file");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut record: serde_json::Value =
        serde_json::from_str(&lines[line_idx]).expect("forge: one record per line");
    record[field] = value;
    lines[line_idx] = serde_json::to_string(&record).expect("forge: serialize the record");
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("forge: write the audit file");
}

/// `status` names the state of the home in a line of its own and ends with 1 only where the start
/// refuses too. An empty home is "not initialized" (exit 0); if `config.toml` or the root file is
/// missing, it is "incomplete" with the missing files (exit 1). On a home that is set up every
/// missing file of `init` is reported as missing, never with "run 'gateway init'", and state and
/// signature of the kill switch in one line if both are missing; a pending rotation is reported
/// without an alarm (exit 0), an empty chain and a chain without HMACs as a fault (exit 1). A root
/// file with a wrong mode turns the line `home:` into "unusable (key_root.bin)", and the cause is
/// named (exit 1). Of these cases only the chain without HMACs, which the start would archive, gets
/// the warning of that consequence. Fixture trap: each case has a copy of the template of its OWN;
/// the faults are COLLECTED for each case. The loader shows that the rotation is pending before
/// `status` runs: with a wrong name of the file in between this would only be a home without a
/// chain.
#[test]
fn e2e_status_reports_the_state_of_the_home() {
    use std::os::unix::fs::PermissionsExt;
    let template_dir = crate::test_support::tempdir().unwrap();
    let template = initialized_home(template_dir.path());
    let copy = |dir: &tempfile::TempDir| {
        let home = dir.path().join("home");
        copy_home(&template, &home);
        home
    };
    let mut failures: Vec<String> = Vec::new();

    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    failures.extend(status_fault(
        "empty home",
        &home,
        0,
        "not initialized",
        &[],
        &[],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    failures.extend(status_fault(
        "initialized home",
        &home,
        0,
        "initialized",
        &[
            "kill_switch:   present (not verifiable without passphrase)",
            "audit_records: present (not verifiable without passphrase)",
            "audit_anchor:  present (not verifiable without passphrase)",
        ],
        &["missing", START_RESET_HINT],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = empty_home(tmp.path(), "home");
    write_file_0600(
        &home.join(KEY_ROOT_FILE),
        &crate::key_root::RootFile::unopenable_for_test().to_bytes(),
    )
    .expect("fixture: plant a readable key root file");
    failures.extend(status_fault(
        "key root file only",
        &home,
        1,
        &format!("incomplete (missing: {CONFIG_FILE})"),
        &[],
        &[],
    ));

    let removals: [&[&str]; 2] = [&[CONFIG_FILE, KEY_ROOT_FILE], &[KEY_ROOT_FILE]];
    for removed in removals {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = copy(&tmp);
        for file in removed {
            std::fs::remove_file(home.join(file)).expect("fixture: remove a file of init");
        }
        failures.extend(status_fault(
            &format!("{} removed", removed.join(" and ")),
            &home,
            1,
            &format!("incomplete (missing: {})", removed.join(", ")),
            &[],
            &[],
        ));
    }

    // Every file of `init`, from the SAME list as its output, except `config.toml` and the root
    // file: if one of those is missing, the line `home:` names it (above).
    for (_, file) in crate::cli_init::INIT_FILES
        .into_iter()
        .filter(|(_, file)| ![CONFIG_FILE, KEY_ROOT_FILE].contains(file))
    {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = copy(&tmp);
        std::fs::remove_file(home.join(file)).expect("fixture: remove a file of init");
        let label = match file {
            POLICY_FILE => "offline_mode: ",
            AUDIT_FILE => "audit_records:",
            crate::audit::AUDIT_ANCHOR_FILE => "audit_anchor: ",
            KILL_SWITCH_FILE | KILL_SWITCH_SIG_FILE => "kill_switch:  ",
            other => panic!("fixture: no status line for {other:?}"),
        };
        failures.extend(status_fault(
            &format!("{file} removed"),
            &home,
            1,
            "initialized",
            &[format!("{label} missing ({file})").as_str()],
            &["run 'gateway init'"],
        ));
    }

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    let audit_path = home.join(AUDIT_FILE);
    crate::persist::rename(&audit_path, &audit_path.with_extension("json.rotate-tmp"))
        .expect("fixture: leave the rotation pending");
    let pending = AuditStore::load_from_file(&audit_path, None)
        .err()
        .map(|e| e.to_string());
    assert_eq!(
        pending.as_deref(),
        Some(
            "I/O error: pending audit rotation detected (audit file missing, rotate-tmp present) \
             - start the daemon or run 'gateway audit rotate' to complete recovery"
        ),
        "fixture: the loader must see a pending rotation"
    );
    failures.extend(status_fault(
        "pending rotation",
        &home,
        0,
        "initialized",
        &["audit_records: pending rotation (the next 'gateway start' completes it)"],
        &["corrupted", START_RESET_HINT],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    write_unsigned_chain(
        &home.join(AUDIT_FILE),
        crate::audit::EventKind::GatewayInit,
        "gateway home initialized",
    );
    failures.extend(status_fault(
        "chain without HMAC",
        &home,
        1,
        "initialized",
        &[
            "error: audit chain carries no HMAC (1 records) - possible tampering",
            START_RESET_HINT,
            "audit_records: 1",
        ],
        &[],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    std::fs::set_permissions(
        home.join(KEY_ROOT_FILE),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("fixture: open the key root file to 0644");
    failures.extend(status_fault(
        "key root file readable by others",
        &home,
        1,
        &format!("unusable ({KEY_ROOT_FILE})"),
        &[format!(
            "error: key_root.bin file has permissions 0644, expected 0600: {}",
            home.display()
        )
        .as_str()],
        &["missing", "run 'gateway init'"],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    for file in [KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE] {
        std::fs::remove_file(home.join(file)).expect("fixture: remove a file of the kill switch");
    }
    let both_missing =
        format!("kill_switch:   missing ({KILL_SWITCH_FILE}, {KILL_SWITCH_SIG_FILE})");
    failures.extend(status_fault(
        "kill-switch state and signature removed",
        &home,
        1,
        "initialized",
        &[both_missing.as_str()],
        &["run 'gateway init'"],
    ));

    let tmp = crate::test_support::tempdir().unwrap();
    let home = copy(&tmp);
    std::fs::write(home.join(AUDIT_FILE), b"").expect("fixture: empty the chain");
    failures.extend(status_fault(
        "empty chain",
        &home,
        1,
        "initialized",
        &[
            "error: audit chain is empty - possible tampering",
            "audit_records: 0",
        ],
        &["run 'gateway init'", START_RESET_HINT],
    ));

    assert!(
        failures.is_empty(),
        "status must report the state of the home:\n{}",
        failures.join("\n")
    );
}

/// If the start resets an error of the chain, `status` reports the error with that consequence, and
/// the start archives exactly this chain as corrupted; if the start does not reset it, `status`
/// reports it without the consequence, and the start ends at it without archiving. Both end with
/// exit 1. There is one case for each kind of error that `status` sees without the key, also where
/// the start, with the key, sees another kind: a record 0 without an HMAC stops the start there
/// already. Fixture trap: without the passphrase `status` checks a signed chain only up to record 0
/// and would not notice a change behind it, so the change is in record 0 or in a chain whose record
/// 0 has no HMAC. In each case the loader, without and with the key, shows that exactly the
/// intended error is met. The unreadable chain (0000) gives an error of reading and not one of the
/// chain.
#[test]
fn e2e_status_warns_before_a_start_that_resets_a_tampered_chain() {
    use crate::audit::AuditError;
    use std::os::unix::fs::PermissionsExt;
    struct Case {
        label: &'static str,
        forge: fn(&Path, [u8; 32]),
        without_key: AuditError,
        with_key: AuditError,
        shown: &'static str,
    }
    let cases = [
        Case {
            label: "record 0 altered",
            forge: |audit_path, _| {
                set_record_field(audit_path, 0, "detail", serde_json::json!("forged"))
            },
            without_key: AuditError::RecordHashMismatch { seq: 0 },
            with_key: AuditError::RecordHashMismatch { seq: 0 },
            shown: "record_hash mismatch at seq 0",
        },
        Case {
            label: "record 0 linked to a foreign predecessor",
            forge: |audit_path, _| {
                set_record_field(
                    audit_path,
                    0,
                    "prev_hash",
                    serde_json::json!("1".repeat(64)),
                )
            },
            without_key: AuditError::PrevHashMismatch { seq: 0 },
            with_key: AuditError::PrevHashMismatch { seq: 0 },
            shown: "prev_hash mismatch at seq 0",
        },
        Case {
            label: "sequence broken in a chain without HMAC",
            forge: |audit_path, _| {
                write_two_record_chain(audit_path, None);
                set_record_field(audit_path, 1, "seq", serde_json::json!(7));
            },
            without_key: AuditError::SequenceMismatch {
                expected: 1,
                got: 7,
            },
            with_key: AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false,
            },
            shown: "sequence mismatch: expected 1, got 7",
        },
        Case {
            label: "chain signed from record 1 on",
            forge: |audit_path, key| write_two_record_chain(audit_path, Some(key)),
            without_key: AuditError::HmacPresenceMismatch {
                seq: 1,
                earlier_verified: true,
            },
            with_key: AuditError::HmacPresenceMismatch {
                seq: 0,
                earlier_verified: false,
            },
            shown: "hmac_present mismatch at seq 1 - HMAC key added or removed since last write",
        },
    ];
    let template_dir = crate::test_support::tempdir().unwrap();
    let template = initialized_home(template_dir.path());
    let mut failures: Vec<String> = Vec::new();

    for case in cases {
        let tmp = crate::test_support::tempdir().unwrap();
        let home = tmp.path().join("home");
        copy_home(&template, &home);
        let audit_path = home.join(AUDIT_FILE);
        let key = derive_test_hmac_key(&home, crate::secret_store::tests::TEST_PASS);
        (case.forge)(&audit_path, key);
        assert_eq!(
            AuditStore::load_from_file(&audit_path, None).err(),
            Some(case.without_key),
            "fixture {}: the loader without a key must meet the intended error",
            case.label
        );
        assert_eq!(
            AuditStore::load_from_file(&audit_path, Some(&key)).err(),
            Some(case.with_key),
            "fixture {}: the loader with the key must meet the intended error",
            case.label
        );
        failures.extend(reset_warning_fault(case.label, &home, case.shown, true));
    }

    let tmp = crate::test_support::tempdir().unwrap();
    let home = tmp.path().join("home");
    copy_home(&template, &home);
    let audit_path = home.join(AUDIT_FILE);
    std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: make the chain unreadable");
    assert!(
        matches!(
            AuditStore::load_from_file(&audit_path, None),
            Err(AuditError::IoError(_))
        ),
        "fixture: the unreadable chain must meet a read error"
    );
    failures.extend(reset_warning_fault(
        "chain unreadable",
        &home,
        &format!(
            "I/O error: read failed: open: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EACCES),
            audit_path.display()
        ),
        false,
    ));

    assert!(
        failures.is_empty(),
        "status must name what the start does with the chain:\n{}",
        failures.join("\n")
    );
}
