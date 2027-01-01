//! `init` and the start up to the run: `init` stores no key of the kill switch and leaves nothing
//! behind if the repetition differs; the start checks home, config, policy, chain, secrets and root
//! file, records a policy that it rejects, and refuses what is broken.
//! Included via `#[path]` in `cli_tests.rs` (`mod init_start`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// Sets up a home, turns the kill switch on, falsifies the last line of the chain with `defect` and
/// starts: the start ends with a read error, writes no archive and keeps every byte of the chain,
/// of the state of the kill switch and of its signature. Returns stderr.
fn start_on_an_unreadable_last_record(passphrase: &str, defect: fn(&Path)) -> String {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let audit_path = home.join(AUDIT_FILE);
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: kill-switch on: {stderr}");
    defect(&audit_path);
    let chain = std::fs::read(&audit_path).expect("fixture: chain");
    let state = std::fs::read(home.join(KILL_SWITCH_FILE)).expect("fixture: state file");
    let signature = std::fs::read(home.join(KILL_SWITCH_SIG_FILE)).expect("fixture: signature");

    let (code, stderr) = spawn_start_until_exit(home, passphrase);
    assert_eq!(code, Some(1), "the start must refuse the record: {stderr}");
    let text = std::str::from_utf8(&chain).expect("fixture: the chain is text");
    let last = text
        .lines()
        .last()
        .expect("fixture: the chain has a last line");
    let cause = serde_json::from_str::<crate::audit::AuditRecord>(last)
        .expect_err("fixture: the last line is no record");
    assert_line(
        &stderr,
        &format!(
            "error: audit store: I/O error: JSONL parse failed at line {}: {cause}",
            text.lines().count()
        ),
    );
    assert_line(
        &stderr,
        &format!("hint:  {}", test_helpers::RESTORE_THE_HOME),
    );
    assert!(
        !home.join("audit.pre-phase2.json").exists(),
        "no archive may be written: {stderr}"
    );
    assert!(
        !home.join("audit.corrupted.json").exists(),
        "no archive may be written: {stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).unwrap(),
        chain,
        "the chain stays untouched"
    );
    assert_eq!(
        std::fs::read(home.join(KILL_SWITCH_FILE)).unwrap(),
        state,
        "the state file stays"
    );
    assert_eq!(
        std::fs::read(home.join(KILL_SWITCH_SIG_FILE)).unwrap(),
        signature,
        "the signature file stays"
    );
    stderr
}

/// A record without the field `hmac_present` is a read error like any other: the start ends without
/// archiving the chain and without deleting the state of the kill switch.
#[test]
fn start_refuses_an_old_schema_record_without_archive_or_state_loss() {
    start_on_an_unreadable_last_record(
        "old-schema-record-passphrase",
        drop_last_record_hmac_present,
    );
}

/// A record with `approved_by_subject_id` is a read error that names the field, and the start ends
/// as for any other unknown field.
#[test]
fn start_refuses_a_record_with_approved_by_subject_id_naming_the_field() {
    let stderr = start_on_an_unreadable_last_record(
        "unknown-field-record-passphrase",
        add_approved_by_subject_id_to_last_record,
    );
    assert!(
        stderr.contains("unknown field `approved_by_subject_id`"),
        "the refusal must name the field: {stderr}"
    );
}

/// I-45 (a), `THREAT_MODEL` T11: after `init` there is NO key of the kill switch on the disk,
/// neither the private nor the public one. The cell also asserts what `init` does write: without
/// that an `init` that writes NOTHING would be green too.
///
/// ⚠ The file names are literals on purpose: a cell about the ABSENCE of a file name must not
/// depend on a constant that would disappear together with the file.
#[test]
fn init_leaves_no_kill_switch_key_on_disk() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0,
        "init must succeed"
    );

    // No key is there.
    assert!(
        !home.join("kill_switch.key.bin").exists(),
        "I-45 (a): signing key MUST NOT be written to disk"
    );
    assert!(
        !home.join("kill_switch.pub.bin").exists(),
        "I-45 (a): public key MUST NOT be written to disk"
    );

    // `init` has done its work all the same.
    assert!(
        home.join(KEY_ROOT_FILE).exists(),
        "the key root file must exist"
    );
    assert!(home.join(CONFIG_FILE).exists(), "config must exist");
    assert!(home.join(POLICY_FILE).exists(), "policy must exist");
    assert!(
        home.join(KILL_SWITCH_FILE).exists(),
        "ks state must exist (signed with the DERIVED key)"
    );
    assert!(
        home.join(KILL_SWITCH_SIG_FILE).exists(),
        "ks signature must exist"
    );

    // And the chain is anchored from `init` on.
    let audit = load_test_audit(home);
    assert!(
        audit
            .records()
            .iter()
            .any(|r| r.event_kind == "GATEWAY_INIT"),
        "GATEWAY_INIT must anchor the audit chain from the start"
    );
}

/// If the passphrase and its repetition differ ([`crate::cli_util::read_passphrase_confirmed`]),
/// `init` ends AND leaves nothing on the disk (I-45 (a)). [`mismatching_pass_reader`] gives the two
/// different inputs.
///
/// ⚠ The exit code ALONE says little, since `init` can end with 1 for several reasons; only the
/// empty directory shows that it ended BEFORE the first write. The cell counts the entries of the
/// DIRECTORY and does not go through a list of names, which would miss a file that `init` creates
/// one day.
///
/// Part (B) with equal inputs is needed: without it an `init` that ALWAYS fails would be green too.
/// Only the reader differs between (A) and (B).
///
/// LIMIT: what a failure AFTER the first write leaves behind is not covered here; `init` has no
/// rollback.
#[test]
fn init_aborts_when_passphrase_confirmation_differs() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    // (A) The inputs differ.
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            mismatching_pass_reader,
            test_line_reader
        ),
        1,
        "init MUST abort when the repeated passphrase differs"
    );
    assert_eq!(
        std::fs::read_dir(home).unwrap().count(),
        0,
        "aborted init MUST NOT leave any file behind"
    );

    // (B) The inputs are equal, and everything else is the same.
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0,
        "counter-anchor: matching input MUST still succeed"
    );
    assert!(
        std::fs::read_dir(home).unwrap().count() > 0,
        "counter-anchor: successful init MUST create files"
    );
}

/// The records of the last start in `audit`, from its `GATEWAY_STARTED` on.
fn records_of_the_start(audit: &AuditStore) -> &[crate::audit::AuditRecord] {
    let started = |r: &crate::audit::AuditRecord| r.event_kind == "GATEWAY_STARTED";
    let at = audit.records().iter().rposition(started);
    &audit.records()[at.expect("the start is booked")..]
}

#[test]
fn start_offline_succeeds() {
    let dir = setup_start_dir(test_offline_policy());
    let result = run_start_init(&args(&["gateway", "start"]), dir.path(), test_pass_reader);
    assert_eq!(result, 0, "start must succeed with valid offline config");
    let audit = load_test_audit(dir.path());
    let [started, activated] = records_of_the_start(&audit) else {
        panic!("the start and its activation: {:?}", audit.records());
    };
    assert_eq!(started.decision, "allow");
    assert!(
        behind_the_writer(&started.detail)
            .starts_with("config_ok=true policy_ok=true kill_switch=inactive ks_key="),
        "{}",
        started.detail
    );
    // The fingerprint of the key (I-45) has exactly 16 hex characters; checking only that the field
    // is there would accept an empty value.
    let ks_val = started
        .detail
        .split("ks_key=")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .expect("GATEWAY_STARTED detail must contain ks_key=");
    assert_eq!(
        ks_val.len(),
        16,
        "ks_key fingerprint must be exactly 16 chars: {}",
        started.detail
    );
    assert!(
        ks_val
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "ks_key fingerprint must be lowercase hex: {}",
        started.detail
    );
    assert_eq!(activated.event_kind, "POLICY_ACTIVATED");
    assert_eq!(activated.action, "policy.activate");
    assert_eq!(
        activated.detail,
        format!(
            "policy_hash:{:.16} pinned:0/0 unpinned:0",
            activated.policy_hash
        )
    );
}

#[test]
fn start_no_home_dir_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let nonexistent = dir.path().join("does-not-exist");
    // A process of its own, since only the message shows WHICH check refused: without a home every
    // later check fails with exit 1 too.
    let (code, _, stderr) = run_cli(&nonexistent, &["start"], "");
    assert_eq!(code, 1, "start without init must fail");
    assert_eq!(
        stderr,
        home_refusal("gateway home does not exist", &nonexistent, MISSING_HINT),
        "must fail at the HOME gate, not at an error that follows from it"
    );
}

/// A home after `init` and `policy confirm`, ready for a `start`. It is a subdirectory of the
/// temporary one, so a cell can create a symlink or the directory for the socket next to it.
fn home_gate_fixture(tmp: &Path, passphrase: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp.join("home");
    std::fs::create_dir(&home).expect("fixture: create home");
    let (code, _, stderr) = run_cli(&home, &["init"], &init_stdin_for(passphrase));
    assert_eq!(code, 0, "fixture: init must succeed: {stderr}");
    e2e_confirm_policy(&home, passphrase);
    // Fixture trap: the cells CHANGE the mode from 0700, so it has to be 0700 before.
    let mode = std::fs::metadata(&home)
        .expect("fixture: home metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "fixture: init must leave the home at 0700");
    home
}

/// The mode of the home is checked BEFORE every other step of the start: a home without exactly
/// 0700 ends the start with what is wrong and what helps, and after that no entry in the home is
/// changed, gone or new. The exit code alone says little: the bind refuses an open home too, but
/// only after the passphrase, the load of the audit and the saves of the start.
///
/// Fixture trap: the first step that writes into the home is the lock, which creates
/// `gateway.lock`. If that file were there already, a check that comes only AFTER the lock would go
/// unnoticed.
#[test]
fn e2e_start_refuses_a_home_with_open_permissions_before_any_boot_step() {
    use std::os::unix::fs::PermissionsExt;
    let passphrase = "home-gate-mode-passphrase";
    let tmp = crate::test_support::tempdir().unwrap();
    let home = home_gate_fixture(tmp.path(), passphrase);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");
    let before = home_snapshot(&home);
    assert_eq!(
        (
            before.contains_key(AUDIT_FILE),
            before.contains_key(crate::cli_util::GATEWAY_LOCK_FILE)
        ),
        (true, false),
        "fixture: the chain lies in the home, the lock does not"
    );

    let (code, stderr) = spawn_start_until_exit(&home, passphrase);

    assert_eq!(code, Some(1), "start on an open home must fail: {stderr}");
    // This comes BEFORE the messages: a start that fails only at the bind has the exit code 1 too,
    // but it writes into the home until then.
    let after = home_snapshot(&home);
    let touched: std::collections::BTreeSet<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|name| before.get(*name) != after.get(*name))
        .collect();
    assert!(
        touched.is_empty(),
        "no boot step may touch the home before the home gate has passed, \
         touched: {touched:?}\n{stderr}"
    );
    assert_eq!(
        stderr,
        home_refusal(
            "gateway home has mode 0755, expected 0700",
            &home,
            MODE_HINT
        )
    );
}

/// The check of the home counts in the hardened mode of the socket too: there the socket is in the
/// directory next to the home, and the check of the bind does not see the home.
/// Fixture trap: the check ends the start BEFORE the config is loaded, so a broken config would go
/// unnoticed and the cell would be green without saying anything; so the fixture asserts that the
/// config loads and has the hardened mode.
#[test]
fn e2e_start_refuses_an_open_home_in_hardened_socket_mode() {
    use std::os::unix::fs::PermissionsExt;
    let passphrase = "home-gate-hardened-passphrase";
    let tmp = crate::test_support::tempdir().unwrap();
    let home = home_gate_fixture(tmp.path(), passphrase);

    let group = crate::test_support::primary_group_name();
    let config_path = home.join(CONFIG_FILE);
    let config_text = std::fs::read_to_string(&config_path).expect("fixture: read config");
    std::fs::write(
        &config_path,
        format!("socket_group = \"{group}\"\n{config_text}"),
    )
    .expect("fixture: write hardened config");
    let config = crate::config::load(&config_path).expect("fixture: hardened config must load");
    assert_eq!(
        config.socket_group.as_deref(),
        Some(group.as_str()),
        "fixture: the config must carry the hardened mode"
    );

    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o750))
        .expect("fixture: chmod 0750");

    let (code, stderr) = spawn_start_until_exit(&home, passphrase);

    assert_eq!(code, Some(1), "start on an open home must fail: {stderr}");
    assert_eq!(
        stderr,
        home_refusal(
            "gateway home has mode 0750, expected 0700",
            &home,
            MODE_HINT
        )
    );
}

/// The check of the home comes BEFORE the check for a daemon: an open home ends the start with what
/// is wrong, also if a socket answers in it, since nothing in a home that is not checked is talked
/// to.
/// Fixture trap: the check for a daemon only connects and sends no byte, so a socket that listens
/// is enough for it. If it did not see the socket, the cell would be green without saying anything.
#[test]
fn e2e_start_refuses_an_open_home_before_probing_for_a_running_daemon() {
    use std::os::unix::fs::PermissionsExt;
    let passphrase = "home-gate-probe-passphrase";
    let tmp = crate::test_support::tempdir().unwrap();
    let home = home_gate_fixture(tmp.path(), passphrase);
    let checked = crate::test_support::checked_home(&home);
    let socket = crate::cli_util::SocketPath::simple(checked);
    let _listener = std::os::unix::net::UnixListener::bind(socket.path())
        .expect("fixture: listening socket in the home");
    assert!(
        is_daemon_running(checked),
        "fixture: the probe must see the listening socket"
    );
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");

    let (code, stderr) = spawn_start_until_exit(&home, passphrase);

    assert_eq!(code, Some(1), "start on an open home must fail: {stderr}");
    assert_eq!(
        stderr,
        home_refusal(
            "gateway home has mode 0755, expected 0700",
            &home,
            MODE_HINT
        ),
        "the home gate must answer before the daemon probe"
    );
}

/// If a PID file that was left behind cannot be removed, the start ends in I1 with the cause,
/// before the passphrase.
///
/// ⛔ Fixture: the PID file is a directory with content, so it gives no PID and cannot be removed.
/// The passphrase is empty: if the start read it, it would name the empty input
/// (`e2e_empty_passphrase_names_the_missing_input`).
#[test]
fn e2e_start_refuses_a_stale_pid_file_it_cannot_remove_before_the_passphrase() {
    let tmp = crate::test_support::tempdir().expect("fixture: tempdir");
    let home = home_gate_fixture(tmp.path(), "stale-pid-file-passphrase");
    let pid_path = home.join(crate::cli_util::PID_FILE);
    std::fs::create_dir(&pid_path).expect("fixture: the pid path as a directory");
    std::fs::write(pid_path.join("entry"), b"x").expect("fixture: content in it");
    let cause = std::fs::remove_file(&pid_path).expect_err("fixture: the pid path resists removal");

    let (code, stderr) = spawn_start_until_exit(&home, "");

    assert_eq!(code, Some(1), "the start fails: {stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line == format!("error: cannot remove the stale pid file: {cause}")),
        "I1 names the cause: {stderr}"
    );
    assert!(
        !stderr.contains("hint:  no passphrase provided"),
        "the start does not read the passphrase: {stderr}"
    );
}

/// The check of the home refuses a home whose last part of the path is a symlink, also if the
/// target is a proper home.
#[test]
fn e2e_start_refuses_a_symlinked_home() {
    let passphrase = "home-gate-symlink-passphrase";
    let tmp = crate::test_support::tempdir().unwrap();
    let home = home_gate_fixture(tmp.path(), passphrase);
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&home, &link).expect("fixture: symlink to the home");

    let (code, stderr) = spawn_start_until_exit(&link, passphrase);

    assert_eq!(
        code,
        Some(1),
        "start on a symlinked home must fail: {stderr}"
    );
    assert_eq!(
        stderr,
        home_refusal("gateway home is a symbolic link", &link, SYMLINK_HINT)
    );
}

/// If nothing helps, there is no line `hint:`: for a home that is no directory there is no advice,
/// not even the one about `init`.
#[test]
fn e2e_start_refuses_a_home_that_is_not_a_directory() {
    let tmp = crate::test_support::tempdir().unwrap();
    let file = tmp.path().join("home");
    std::fs::write(&file, b"x").expect("fixture: regular file in place of the home");

    let (code, stderr) = spawn_start_until_exit(&file, "home-gate-file-passphrase");

    assert_eq!(code, Some(1), "start on a regular file must fail: {stderr}");
    assert_eq!(
        stderr,
        format!(
            "error: gateway home is not a directory: {}\n",
            file.display()
        ),
        "a fault without a remedy carries no hint line"
    );
}

/// The check of the home is the first place in the start that prints the path of the home: a path
/// with control bytes appears spelled out in quotes and never raw.
/// Fixture trap: without the assert on the whole message the cell would be green too if the start
/// ended before that and did not name the path at all.
#[test]
fn e2e_start_refuses_a_missing_home_without_echoing_raw_control_bytes() {
    let tmp = crate::test_support::tempdir().unwrap();
    let home = tmp.path().join("e\u{1b}[31msc-home");

    let (code, stderr) = spawn_start_until_exit(&home, "home-gate-escape-passphrase");

    assert_eq!(
        code,
        Some(1),
        "start on a missing home must fail: {stderr:?}"
    );
    let shown = format!("\"{}/e\\u{{1b}}[31msc-home\"", tmp.path().display());
    assert_eq!(
        stderr,
        format!("error: gateway home does not exist: {shown}\nhint:  {MISSING_HINT}\n"),
        "the escape byte must appear spelled out, inside the quotes"
    );
    assert!(
        !stderr.contains('\u{1b}'),
        "raw ESC must not reach stderr: {stderr:?}"
    );
}

/// Without a `config.toml` the home counts as incomplete, and the start ends with that
/// message.
#[test]
fn start_without_a_config_file_is_refused_at_the_home() {
    let dir = setup_start_dir(test_offline_policy());
    std::fs::remove_file(dir.path().join(CONFIG_FILE)).expect("fixture: remove config.toml");
    let (code, _, stderr) = start_within_deadline(dir.path());
    assert_eq!(code, 1, "{stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: gateway home is incomplete (missing: {CONFIG_FILE}): {}",
            dir.path().display()
        ),
    );
}

#[test]
fn start_invalid_policy_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    std::fs::write(home.join(POLICY_FILE), "{ invalid json }").unwrap();
    // Broken JSON has no hash, so the start ends there, before the anchor and the schema. It needs
    // the passphrase of `init`, since I2 comes before the policy and another one does not open the
    // hull.
    let cause = crate::policy::policy_hash("{ invalid json }").expect_err("fixture: no JSON");
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "start with invalid policy must fail");
    assert_line(
        &stderr,
        &format!("error: policy invalid (not canonicalizable): {cause}"),
    );
}

/// A `created_at` without a time of day ends the start also if the policy is anchored: exit 1 with
/// the reason of the load in one line of printable ASCII, which does not name the value.
///
/// Fixture trap: the anchor is appended by hand, since every function that anchors checks the
/// policy first; only a program without this check could have anchored such a policy.
#[test]
fn start_with_a_created_at_without_a_time_behind_its_anchor_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(
        dispatch_with_passphrase(
            &args(&["gateway", "init"]),
            abs(home),
            test_pass_reader,
            test_line_reader
        ),
        0
    );
    let mut policy: serde_json::Value =
        serde_json::from_str(test_offline_policy()).expect("fixture: the offline policy is json");
    policy["metadata"]["created_at"] = serde_json::json!("2026-01-01");
    let json = policy.to_string();
    std::fs::write(home.join(POLICY_FILE), &json).unwrap();
    let mut audit = load_test_audit(home);
    audit
        .append(&AuditEvent {
            event_kind: EventKind::PolicyActivated,
            policy_hash: &hash_of(&json),
            subject_id: "uid:9999",
            action: "policy.activate",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::PolicyLoaded,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: the raw anchor");
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: audit save");

    let Some((code, _, stderr)) = run_cli_within(
        home,
        &["start"],
        "test-passphrase-ok\n",
        std::time::Duration::from_secs(30),
    ) else {
        panic!("the start must end on its own within 30 s");
    };
    assert_eq!(code, 1, "{stderr}");
    let reason_line = "error: policy invalid: validation error: metadata.created_at - must be a UTC time YYYY-MM-DDTHH:MM:SSZ on a calendar date, not before 1970-01-01T00:00:00Z\n";
    assert!(
        stderr.split_inclusive('\n').any(|line| line == reason_line),
        "{stderr}"
    );
    assert!(
        !stderr.contains("2026-01-01"),
        "the reason does not name the value: {stderr}"
    );
}

/// A start online appends, right behind `GATEWAY_STARTED`, its activation and the notes about each
/// destination, every record under the same subject and with the hash of the policy
/// (`MATRIX_RULES` §12.5 »Start«).
#[test]
fn start_online_with_secrets_succeeds() {
    let json = test_online_policy()
        .replace("\"ip_pins\": []", "\"ip_pins\": [\"10.0.0.1\"]")
        .replace(
            "\"offline_mode\": false",
            "\"offline_mode\": false, \"allow_non_public_ips\": true",
        );
    let dir = setup_start_dir(&json);
    let home = dir.path();
    // Create a secrets file (even empty gwss is enough for existence check)
    let store = crate::secret_store::FileSecretStore::new(home);
    let mut audit = load_test_audit(home);
    let key = derive_test_store_key(home);
    let val = crate::secret::SecretValue::new("sk-test-key".to_string());
    store
        .store("api-key", &val, &key, &mut audit, "uid:9999")
        .unwrap();
    audit.save_to_file(&home.join(AUDIT_FILE)).unwrap();
    // Now start should succeed
    let result = run_start_init(&args(&["gateway", "start"]), home, test_pass_reader);
    assert_eq!(result, 0, "online start with secrets must succeed");
    let audit = load_test_audit(home);
    let hash = crate::policy::policy_hash(&json).expect("fixture: the policy hashes");
    let booked: Vec<[&str; 3]> = records_of_the_start(&audit)
        .iter()
        .map(|r| [&r.event_kind, &r.subject_id, &r.policy_hash].map(String::as_str))
        .collect();
    assert_eq!(
        booked,
        [
            "GATEWAY_STARTED",
            "POLICY_ACTIVATED",
            "POLICY_UNPINNED_ENTRY",
            "POLICY_NON_PUBLIC_IPS_ALLOWED",
        ]
        .map(|kind| [kind, "system", &hash])
    );
}

#[test]
fn start_offline_ignores_missing_secrets() {
    let dir = setup_start_dir(test_offline_policy());
    // Offline mode: no secrets needed
    assert!(!dir.path().join("secrets.gwss").exists());
    let result = run_start_init(&args(&["gateway", "start"]), dir.path(), test_pass_reader);
    assert_eq!(result, 0, "offline start must not require secrets");
}

/// If config and policy do not fit each other, the start ends in I5 with exit 1 and exactly this
/// line, and the next one names the commands that mend it. There are two cases: only a foreign
/// entry for the destination of the provider, and the own entry with another port than the config.
/// The counterpart, the same fixture with an own entry for the same destination, passes the check
/// (`e2e_start_auth_provider_without_store_fails_names_credentials`).
///
/// ⛔ FIXTURE TRAP: the line decides, since every earlier phase could give the same exit code.
///
/// ⛔ FIXTURE TRAP: the home has NO secret store. A start that passes I5 therefore ends in I8 with
/// the line of that; so the line of I5 appears only if I5 comes before I8, and with that before
/// `GATEWAY_STARTED` and the PID file. With a store in the fixture the cell could not tell that any
/// more.
#[test]
fn e2e_start_config_policy_mismatch_fails_names_the_boundary() {
    let own = online_start_policy(false);
    let foreign = own.replace("\"id\": \"allow_anthropic\"", "\"id\": \"dst_other\"");
    assert_ne!(foreign, own, "fixture: the name of the entry is replaced");
    let cases = [
        (
            "foreign entry",
            foreign,
            443,
            "error: config/policy mismatch: provider 'anthropic' (api.anthropic.com:443) has no allowlist entry 'allow_anthropic'",
        ),
        (
            "other port",
            own,
            8443,
            "error: config/policy mismatch: provider 'anthropic' targets api.anthropic.com:8443 but its allowlist entry 'allow_anthropic' allows api.anthropic.com:443",
        ),
    ];
    for (what, policy, port, line) in cases {
        crate::policy_schema::Policy::parse(&policy)
            .unwrap_or_else(|e| panic!("fixture ({what}): the policy must parse: {e}"));
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        seed_anchored_start_home(home, &policy, Some(&anthropic_start_config(port)));
        let (code, _, stderr) = start_within_deadline(home);
        assert_eq!(code, 1, "{what}: {stderr}");
        assert!(
            stderr.contains(&format!("{line}\n{REMOVE_AND_ADD}\n")),
            "{what}: the boundary line and the hint must be printed: {stderr}"
        );
    }
}

/// The hint of a start whose config names a provider that the policy does not allow as it stands
/// there.
const REMOVE_AND_ADD: &str = "hint:  run 'gateway remove <provider>'; 'gateway add <provider>' \
                              then sets it up again";

/// A command that ends between writing the policy and the config leaves two files that do not fit;
/// the start names the command that finishes the change, and after it the start succeeds.
/// Fixture: the command runs to its end, and `config.toml` gets its content from before it. The
/// target of the door keeps the policy online, or a provider without an entry would not matter.
#[test]
fn e2e_the_command_that_the_start_names_finishes_an_interrupted_change() {
    let close = ["door", "off", "--confirm"];
    let remove = ["remove", "anthropic", "--confirm"];
    let reopen = "hint:  run 'gateway door off'; 'gateway door on --port <N>' then opens the door \
                  again";
    for (named, hint) in [(&close, reopen), (&remove, REMOVE_AND_ADD)] {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let run = |command: &[&str], input: &str| {
            let (code, _, stderr) = run_cli(home, command, input);
            assert_eq!(code, 0, "fixture: {command:?}: {stderr}");
        };
        let pass = "test-passphrase-ok\n";
        run(&["init"], &init_stdin());
        run(
            &["add", "anthropic", "--confirm"],
            &format!("{pass}sk-test-key\n"),
        );
        run(&["tunnel", "allow", "example.org:443", "--confirm"], pass);
        run(&["door", "on", "--port", "3128", "--confirm"], pass);
        let config_path = home.join(crate::cli_util::CONFIG_FILE);
        let before = std::fs::read(&config_path).expect("fixture: the config");
        run(named, pass);
        std::fs::write(&config_path, before).expect("fixture: the config from before");

        let (code, _, stderr) = start_within_deadline(home);
        assert_eq!(code, 1, "{named:?}: {stderr}");
        assert!(
            stderr.contains("error: config/policy mismatch: ")
                && stderr.ends_with(&format!("{hint}\n")),
            "{named:?}: {stderr}"
        );

        run(named, pass);
        let started = run_start_init(&args(&["gateway", "start"]), home, test_pass_reader);
        assert_eq!(started, 0, "{named:?}: the start after it");
    }
}

/// The start records that config and policy do not fit each other before it ends: the saved chain
/// has EXACTLY one new record `GATEWAY_START_REJECTED` (`start`, `deny`, `CONFIG_POLICY_MISMATCH`,
/// `system`) with the message of the check and the hash of the anchored policy, and it loads after
/// that with its HMACs verified.
///
/// ⛔ FIXTURE TRAP: the home has no secret store, so a start that passes this check ends in I8
/// without this record; so the cell asserts the line too.
#[test]
fn e2e_start_books_a_config_policy_mismatch_before_refusing() {
    let policy = online_start_policy(false);
    crate::policy_schema::Policy::parse(&policy).expect("fixture: the policy must parse");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    seed_anchored_start_home(home, &policy, Some(&anthropic_start_config(8443)));
    let before = load_test_audit(home).records().len();

    let (code, _, stderr) = start_within_deadline(home);
    assert_eq!(code, 1, "{stderr}");
    let text = "config/policy mismatch: provider 'anthropic' targets api.anthropic.com:8443 \
                but its allowlist entry 'allow_anthropic' allows api.anthropic.com:443";
    assert!(
        stderr.lines().any(|l| l == format!("error: {text}")),
        "anti-vacuity: the boundary refused the start: {stderr}"
    );

    let audit = load_test_audit(home);
    let new = &audit.records()[before..];
    assert_eq!(
        new.iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_START_REJECTED"],
        "exactly one record for the refused start"
    );
    let r = &new[0];
    assert_eq!(
        (
            r.action.as_str(),
            r.decision.as_str(),
            r.reason_code.as_str(),
            r.subject_id.as_str(),
            behind_the_writer(&r.detail),
        ),
        ("start", "deny", "CONFIG_POLICY_MISMATCH", "system", text)
    );
    assert_eq!(
        r.policy_hash,
        crate::policy::policy_hash(&policy).expect("fixture: the policy hashes"),
        "the record names the anchored policy"
    );
}

/// The start records a policy file that is not confirmed, since it does not match the anchor,
/// before it ends: EXACTLY one new record `GATEWAY_START_REJECTED` with `POLICY_NOT_CONFIRMED`, the
/// message of the check, and `none` as the `policy_hash`, since no policy is checked at that
/// moment.
///
/// ⛔ FIXTURE TRAP: only `metadata.created_at` of the file is changed, so a start would succeed with
/// it, and only its hash differs; `assert_ne!` shows that the change took place.
#[test]
fn e2e_start_books_an_unconfirmed_policy_before_refusing() {
    let policy = online_start_policy(false);
    crate::policy_schema::Policy::parse(&policy).expect("fixture: the policy must parse");
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    seed_anchored_start_home(home, &policy, Some(&anthropic_start_config(443)));
    let edited = policy.replace(
        "\"created_at\": \"2026-01-01T00:00:00Z\"",
        "\"created_at\": \"2026-01-02T00:00:00Z\"",
    );
    assert_ne!(edited, policy, "fixture: the edit must take effect");
    std::fs::write(home.join(POLICY_FILE), &edited).expect("fixture: write the edited policy");
    let before = load_test_audit(home).records().len();

    let (code, _, stderr) = start_within_deadline(home);
    assert_eq!(code, 1, "{stderr}");
    let anchor = crate::policy::policy_hash(&policy).expect("fixture: the anchored policy hashes");
    let actual = crate::policy::policy_hash(&edited).expect("fixture: the edited policy hashes");
    let text = format!(
        "policy does not match the last confirmed one (anchor={anchor}, actual={actual}) \
         - verify the change was intended, then confirm it"
    );
    assert!(
        stderr.lines().any(|l| l == format!("error: {text}")),
        "anti-vacuity: the anchor gate refused the start: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l == "hint:  run 'gateway policy confirm' first"),
        "the refusal names the command that mends it: {stderr}"
    );

    let audit = load_test_audit(home);
    let new = &audit.records()[before..];
    assert_eq!(
        new.iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_START_REJECTED"],
        "exactly one record for the refused start"
    );
    let r = &new[0];
    assert_eq!(
        (
            r.action.as_str(),
            r.decision.as_str(),
            r.reason_code.as_str(),
            r.subject_id.as_str(),
            r.policy_hash.as_str(),
            behind_the_writer(&r.detail),
        ),
        (
            "start",
            "deny",
            "POLICY_NOT_CONFIRMED",
            "system",
            "none",
            text.as_str(),
        )
    );
}

#[test]
fn start_kill_switch_active_still_starts() {
    // The kill switch is turned on with the functions of the program (`arm`, `trigger`,
    // `save_signed_state`) and NOT with the command. The signing key is derived from the root file
    // that TEST_PASS opens (I-45 (a)).
    let dir = setup_start_dir(test_offline_policy());
    let home = dir.path();

    // Turn the kill switch on: the chain and the signed state, with the number 1.
    let signing_key = derive_test_ks_signing_key(home);
    let ks = KillSwitch::new();
    let mut audit = load_test_audit(home);
    ks.arm(&mut audit, "none", "test-operator")
        .expect("test: unexpected audit error");
    ks.trigger(&mut audit, "none", "test-operator", 1)
        .expect("test: unexpected audit error");
    audit.save_to_file(&home.join(AUDIT_FILE)).unwrap();
    crate::kill_switch::save_signed_state(
        &home.join(KILL_SWITCH_FILE),
        &home.join(KILL_SWITCH_SIG_FILE),
        true,
        1,
        &signing_key,
    )
    .unwrap();

    // Start should still succeed (reports warning, but starts)
    let result = run_start_init(&args(&["gateway", "start"]), home, test_pass_reader);
    assert_eq!(
        result, 0,
        "start with active kill-switch must succeed (reports warning)"
    );
    // Audit detail should show kill_switch=active
    let audit = load_test_audit(home);
    let started = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .expect("GATEWAY_STARTED event must exist");
    assert!(
        started
            .detail
            .split(' ')
            .any(|field| field == "kill_switch=active"),
        "kill-switch status must be in detail"
    );
}

/// Without the root file, from whose master key all keys follow (I-45 (a)), a start fails closed:
/// the check whether the home is set up (I1, `cli_util.rs::examine_initialization`) refuses.
///
/// `start_offline_succeeds` is the same with the root file and returns 0, so the missing file is
/// what makes the difference.
///
/// ⚠ LIMIT: the cell asserts the EXIT CODE and not the cause.
/// `e2e_start_key_root_file_deleted_fails` asserts the message, and
/// `cli_util_initialization_tests.rs::examine_initialization_verdicts_follow_every_condition` the
/// check itself. I6 (`cli_boot.rs::boot_i6_kill_switch`) cannot run without the signing key: it
/// takes it as a value.
#[test]
fn start_key_root_file_deleted_fails_closed_in_process() {
    let dir = setup_start_dir(test_offline_policy());
    let home = dir.path();
    assert!(
        home.join(KEY_ROOT_FILE).exists(),
        "precondition: init created the root file"
    );
    std::fs::remove_file(home.join(KEY_ROOT_FILE)).unwrap();
    // The audit as bytes: without the root file there is no key, so it cannot be loaded and
    // verified.
    let audit_before = std::fs::read(home.join(AUDIT_FILE)).unwrap();

    let result = run_start_init(&args(&["gateway", "start"]), home, test_pass_reader);
    assert_eq!(
        result, 1,
        "start without the root file must abort fail-closed (setup, I1)"
    );
    // There is no GATEWAY_STARTED: the start ends BEFORE anything is written to the audit, so the
    // file keeps every byte.
    let audit_after = std::fs::read(home.join(AUDIT_FILE)).unwrap();
    assert_eq!(
        audit_before, audit_after,
        "a start that aborts must not write a single byte of the audit"
    );
}

#[test]
fn e2e_start_key_root_file_deleted_fails() {
    // If the root file was deleted after `init`, a start HAS to fail closed in I1.
    //
    // config.toml is broken beforehand: a start without this check would end there, in I3, and not
    // go on as a daemon. That stderr does not name the config shows that I1 comes before I3.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    std::fs::write(dir.path().join(CONFIG_FILE), "not valid toml {{{{").unwrap();
    std::fs::remove_file(dir.path().join(KEY_ROOT_FILE)).unwrap();

    // ⚠ The start NEVER reads this line, since I1 comes BEFORE the passphrase (I2). It is a valid
    // one all the same (15 characters): a start without the check would get to the passphrase, and
    // an empty one would end it there with exit 1 too. With a valid one it gets to the broken
    // config.
    let (code, _, stderr) = run_cli(dir.path(), &["start"], "abcdefghijklmno\n");
    assert_eq!(
        code, 1,
        "start must reject when the key root file is deleted after init"
    );
    assert!(
        !stderr.contains("passphrase too short"),
        "setup check: the passphrase MUST pass the boundary, otherwise this test no longer checks \
         the check of the setup; got: {stderr}"
    );
    assert_eq!(stderr, key_root_missing(dir.path()));
    assert!(
        !stderr.contains("error: config"),
        "reject must happen BEFORE config load (I1 before I3), got: {stderr}"
    );
    // Nothing of a daemon was created.
    assert!(
        !dir.path().join(crate::cli_util::PID_FILE).exists(),
        "no pid file may be created on the refusal"
    );
}

/// A damaged root file ends the start at the same place, in I1, and `reset` as well; the refusal
/// names the file and a way out, also for an `init` that was killed at its first file, when there
/// is no backup yet. Fixture: the file is cut and keeps its mode; for the interrupted `init`
/// it is the only one, and empty.
#[test]
fn e2e_a_damaged_key_root_file_names_the_way_out() {
    let way_out = "if key_root.bin is damaged, restore it from your backup; after an interrupted \
                   'gateway init', run it on a new empty directory";
    let start = (["start"].as_slice(), "test-passphrase-ok\n");
    let reset = (["reset", "--confirm"].as_slice(), "");
    for (left, alone, (command, input)) in
        [(60, false, start), (60, false, reset), (0, true, reset)]
    {
        let dir = crate::test_support::tempdir().unwrap();
        let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
        assert_eq!(code, 0, "init failed: {stderr}");
        let root = dir.path().join(KEY_ROOT_FILE);
        let whole = std::fs::read(&root).expect("fixture: the root file");
        std::fs::write(&root, &whole[..left]).expect("fixture: a part of the root file");
        if alone {
            for name in crate::test_support::entry_names(dir.path()) {
                if name != KEY_ROOT_FILE {
                    std::fs::remove_file(dir.path().join(name)).expect("fixture: not written yet");
                }
            }
        }
        let before = crate::test_support::entry_names(dir.path());

        let (code, _, stderr) = run_cli(dir.path(), command, input);

        assert_eq!(code, 1, "{command:?}: {stderr}");
        let fault = format!("key_root.bin: {left} bytes instead of 117");
        let refusal = test_helpers::home_refusal(&fault, dir.path(), way_out);
        assert_eq!(stderr, refusal, "{command:?}");
        let after = crate::test_support::entry_names(dir.path());
        assert_eq!(after, before, "{command:?}: nothing is deleted");
    }
}

/// If record 0 of a chain with valid HMACs is an AUDIT_ROTATION_PIVOT whose detail cannot be
/// parsed, a `start` HAS to fail closed at the detection of a crash (I4), BEFORE the check of the
/// origin (I5), which reads the same pivot. If the detection stayed silent, the start would end
/// only in I5 with the message of that check, "policy anchor not readable".
///
/// ⚠ FIXTURE TRAP (tail anchor, E7): the new chain has EXACTLY ONE record with the seq 0, as the
/// anchor of `init` says. If `init` wrote MORE records, the anchor would be above the new chain,
/// and the start would end at the check of the tail anchor instead; the asserts on the messages
/// would show that.
#[test]
fn e2e_start_malformed_pivot_fails_closed_at_crash_detection() {
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");

    // The new chain: record 0 is a pivot with a broken detail and an HMAC with the key of this
    // home.
    let key = derive_test_hmac_key(dir.path(), crate::secret_store::tests::TEST_PASS);
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    store
        .append(&AuditEvent {
            event_kind: EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: "system",
            action: "audit-rotation",
            decision: AuditDecision::None,
            reason_code: AuditReason::AuditRotationCap,
            detail: "garbage-not-key-value",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");
    store
        .save_to_file(&dir.path().join(AUDIT_FILE))
        .expect("fixture: save malformed-pivot chain");
    let audit_before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();

    let (code, _, stderr) = run_cli(dir.path(), &["start"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "start on unreadable pivot must fail closed: {stderr}"
    );
    assert_line(
        &stderr,
        "error: audit crash detection: I/O error: rotation pivot record has malformed anchor \
         snapshot in detail: \"garbage-not-key-value\"",
    );
    assert!(
        !stderr.contains("policy anchor not readable"),
        "reject must come from the crash detection (I4), not from the later \
             origin-gate diagnosis (I5), got: {stderr}"
    );
    // It writes no event to a chain that cannot be judged, and nothing of a daemon is
    // created.
    let audit_after = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();
    assert_eq!(
        audit_before, audit_after,
        "aborted start must not write a single audit byte"
    );
    assert!(
        !dir.path().join(crate::cli_util::PID_FILE).exists(),
        "no pid file may be created on a crash-detection reject"
    );
}

/// The hint about the place of `policy.json` appears only if the file is missing; about a file over
/// the cap for reading the start says so with the hint to correct it.
#[test]
fn e2e_start_names_the_place_of_the_policy_only_when_it_is_missing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let policy = home.join(crate::cli_util::POLICY_FILE);
    let start = || {
        let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
        (code, stderr)
    };

    std::fs::remove_file(&policy).expect("fixture: no policy");
    let missing = format!(
        "error: cannot read policy: file not found\nhint:  restore policy.json from your backup, \
         or place a valid one in {}\n",
        home.display()
    );
    assert_eq!(start(), (1, missing));

    let limit = crate::cli_util::MAX_POLICY_JSON_BYTES;
    std::fs::write(&policy, vec![b' '; limit as usize + 1]).expect("fixture: an oversized policy");
    let oversized = format!(
        "error: cannot read policy: file exceeds limit of {limit} bytes\nhint:  {}\n",
        test_helpers::CORRECT_POLICY
    );
    assert_eq!(start(), (1, oversized));
}

/// The start shows every allowlist entry without pins before it binds.
/// Fixture trap: a directory with content is in the place of the socket, so the start ends there,
/// after it has shown them, and leaves no daemon behind.
#[test]
fn e2e_start_shows_the_entries_without_pins_before_it_binds() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let add = ["add", "anthropic", "--confirm"];
    let (code, _, stderr) = run_cli(home, &add, "test-passphrase-ok\nsk-test-key\n");
    assert_eq!(code, 0, "fixture: add: {stderr}");
    std::fs::create_dir_all(home.join("gateway.sock/x")).expect("fixture: a folder in the way");

    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "{stderr}");
    let shown = "warning: 1/1 allowlist entries without cert-pinning:\n  \
                 allow_anthropic (api.anthropic.com)\n";
    let (before, after) = stderr.split_once(shown).expect("the entry without pins");
    assert!(!before.contains("error: bind:"), "{stderr}");
    assert_line(
        after,
        &format!(
            "error: bind: io error: {}: {}",
            home.join("gateway.sock").display(),
            std::io::Error::from_raw_os_error(libc::EADDRINUSE)
        ),
    );
}
