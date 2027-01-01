//! `gateway policy confirm` with the built program: the overview before the question, the lock of
//! the audit, which is free while it asks, and everything that keeps it from anchoring before or
//! after the answer. Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod confirm`). ⛔ PATH
//! TRAP: `super::` is `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// WITHOUT a running daemon the confirmation says NOTHING about a reload, since the next start
/// loads the anchored policy itself. For the hint with a daemon see
/// `cli_daemon_reload_tests.rs::e2e_reload_applies_confirmed_policy_without_restart`.
#[test]
fn e2e_policy_confirm_without_daemon_gives_no_reload_hint() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let policy_path = home.join("policy.json");
    let raw = std::fs::read_to_string(&policy_path).expect("policy readable");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("policy is json");
    let limit = &mut doc["capabilities"][0]["limits"]["max_calls_per_minute"];
    assert_eq!(
        *limit, 60,
        "fixture: init sets the call limit of cap_bind to 60"
    );
    *limit = serde_json::json!(61);
    let changed = serde_json::to_string_pretty(&doc).expect("serialize");
    std::fs::write(&policy_path, &changed).expect("policy writable");
    let hash = crate::policy::policy_hash(&changed).expect("fixture: the file hashes");

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm must succeed: {stderr}");
    assert_eq!(
        stdout,
        format!("policy confirmed and anchored ({hash:.16}…)\n"),
        "the anchoring is reported, without a daemon no reload"
    );
}

/// The confirmation names exactly the first 16 characters of the hash that it anchors.
#[test]
fn e2e_policy_confirm_names_the_first_16_characters_of_the_anchored_hash() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let shown = tamper_policy_file(home);
    let hash = crate::policy::policy_hash(&shown).expect("fixture: the file hashes");
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm must succeed: {stderr}");
    assert_eq!(
        stdout,
        format!("policy confirmed and anchored ({}…)\n", &hash[..16])
    );
}

/// If the load dropped the last line of the chain, `policy confirm` names it once, although it
/// loads the chain again after the question.
#[test]
fn e2e_policy_confirm_names_a_discarded_line_once() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    crate::cli::test_helpers::append_a_line_that_is_no_record(home);

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 0, "policy confirm: {stderr}");
    assert_eq!(
        crate::cli::test_helpers::discarded_line_warnings(&stderr),
        ["warning: last line of the audit file (line 2) is not valid JSON - discarded"],
        "the command names the line once: {stderr}"
    );
}

/// While `policy confirm` waits for the answer, the lock of the audit is free; after "y" the
/// command anchors exactly the file that was shown. The cell takes the lock without waiting and
/// gives it back at once.
#[test]
fn e2e_policy_confirm_leaves_the_audit_lock_free_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let shown = tamper_policy_file(home);
    let audit_path = home.join(AUDIT_FILE);
    let mut probe = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || {
            probe = Some(
                AuditLock::try_acquire(&audit_path)
                    .map(drop)
                    .map_err(|e| e.to_string()),
            );
        },
        "y\n",
    );
    assert_eq!(
        probe,
        Some(Ok(())),
        "the audit lock must be free while the command asks: {stderr}"
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let hash = crate::policy::policy_hash(&shown).expect("fixture: the file hashes");
    assert_eq!(
        stdout,
        format!("policy confirmed and anchored ({hash:.16}…)\n")
    );
    assert_eq!(
        crate::audit::last_policy_anchor(&stopped_chain(home)).expect("anchor readable"),
        Some(hash),
        "the anchor must name the shown file"
    );
}

/// If `policy.json` changes after it was shown and before the answer, `policy confirm` anchors
/// nothing: exit 1 with the reason, and the chain is unchanged.
#[test]
fn e2e_policy_confirm_anchors_nothing_when_the_file_changes_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || {
            tamper_policy_file(home);
        },
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with("[y/N] error: policy changed during confirmation - confirm again\n"),
        "{stderr}"
    );
    assert!(!stdout.contains("anchored"), "nothing anchored: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
}

/// If a second operator confirms the same file while the first one is being asked, the first one
/// ends after "y" without a second anchor.
/// Fixture: the second confirmation has a time limit, since it would wait if the first one held the
/// lock while it asks.
#[test]
fn e2e_policy_confirm_adds_no_second_anchor_after_another_confirmation_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let shown = tamper_policy_file(home);
    let hash = crate::policy::policy_hash(&shown).expect("fixture: the file hashes");
    let mut second = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || {
            second = Some(run_cli_within(
                home,
                &["policy", "confirm", "--confirm"],
                "test-passphrase-ok\n",
                std::time::Duration::from_secs(120),
            ));
        },
        "y\n",
    );
    let (second_code, _, second_stderr) = second
        .expect("fixture: the second confirmation runs while the first asks")
        .expect("the second confirmation must end within 120 s while the first asks");
    assert_eq!(second_code, 0, "{second_stderr}");
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(stdout, "policy: already anchored — nothing to do\n");
    let anchors = stopped_chain(home)
        .records()
        .iter()
        .filter(|r| r.event_kind == "POLICY_ACTIVATED" && r.policy_hash == hash)
        .count();
    assert_eq!(anchors, 1, "one anchor for the confirmed file");
}

/// If `policy.json` disappears after it was shown and before the answer, `policy confirm` anchors
/// nothing: exit 1 with the reason and what helps, and the chain is unchanged.
#[test]
fn e2e_policy_confirm_anchors_nothing_when_the_file_is_gone_after_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || std::fs::remove_file(home.join(POLICY_FILE)).expect("fixture: remove policy.json"),
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    let refused = format!(
        "[y/N] error: cannot read policy: file not found\nhint:  restore policy.json from your \
         backup, or place a valid one in {}\n",
        home.display()
    );
    assert!(stderr.ends_with(&refused), "{stderr}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
}

/// If the lock of the audit cannot be taken after the answer, `policy confirm` anchors nothing:
/// exit 1 with the reason, and the chain is unchanged.
/// Fixture: the directory in the place of the lock file is made while the command asks, so the lock
/// before that works.
#[test]
fn e2e_policy_confirm_anchors_nothing_when_the_audit_lock_fails_after_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || make_audit_lock_unopenable(home),
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "[y/N] error: audit lock: I/O error: cannot open audit.json.lock: {}\n",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
}

/// If the chain does not verify any more after the answer, `policy confirm` anchors nothing: exit 1
/// with the reason, and the chain stays as somebody else has left it.
#[test]
fn e2e_policy_confirm_anchors_nothing_when_the_chain_breaks_after_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    let mut broken = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || {
            corrupt_last_audit_record(home);
            broken = Some(std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"));
        },
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "[y/N] {}\n",
            test_helpers::changed_chain("audit: INVALID — record_hash mismatch at seq 0")
        )),
        "{stderr}"
    );
    assert_eq!(
        Some(std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable")),
        broken,
        "the command writes nothing"
    );
}

/// Somebody else takes the lock of the audit without waiting, appends the pivot of a rotation whose
/// detail breaks the form, and saves, so the policy anchor of the chain cannot be read any more.
/// Returns the chain after that.
fn append_an_unreadable_anchor_under_the_lock(
    home: &std::path::Path,
    key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let audit_path = home.join(AUDIT_FILE);
    let mut lock = AuditLock::try_acquire(&audit_path).map_err(|e| e.to_string())?;
    let mut chain = lock
        .load_without_tail_anchor(key)
        .map_err(|e| e.to_string())?;
    chain
        .append(&AuditEvent {
            event_kind: crate::audit::EventKind::AuditRotationPivot,
            policy_hash: "",
            subject_id: "system",
            action: "audit-rotation",
            decision: crate::audit::AuditDecision::None,
            reason_code: crate::audit::AuditReason::AuditRotationCap,
            detail: "garbage-not-key-value",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .map_err(|e| e.to_string())?;
    chain.save_to_file(&audit_path).map_err(|e| e.to_string())?;
    drop(chain);
    drop(lock);
    std::fs::read(&audit_path).map_err(|e| e.to_string())
}

/// If the policy anchor of the chain cannot be read any more after the answer, `policy confirm`
/// anchors nothing: exit 1 with the reason, and the chain stays as somebody else has left it.
#[test]
fn e2e_policy_confirm_anchors_nothing_when_the_anchor_becomes_unreadable_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    tamper_policy_file(home);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let mut written = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["policy", "confirm"],
        "test-passphrase-ok\n",
        "Confirm this policy? [y/N] ",
        || {
            written = Some(append_an_unreadable_anchor_under_the_lock(home, &key));
        },
        "y\n",
    );
    let chain_after = written
        .expect("fixture: the cell writes while the command asks")
        .expect("fixture: the other writer takes the lock and saves");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "[y/N] error: policy anchor not readable: rotation pivot record has malformed anchor \
             snapshot in detail: \"{}\"\n",
            written_here("garbage-not-key-value")
        )),
        "{stderr}"
    );
    assert!(!stdout.contains("anchored"), "nothing anchored: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_after,
        "the command writes nothing"
    );
}

/// If the lock of the audit cannot be taken before the overview, `policy confirm` ends there: exit
/// 1 with the reason, and chain and policy are unchanged.
/// Fixture: `init` writes the chain without the lock, so there is no lock file after it, and a
/// directory takes its place.
#[test]
fn e2e_policy_confirm_ends_before_it_shows_when_the_audit_lock_does_not_open() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let policy = tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");
    let lock_path = home.join(AUDIT_FILE).with_extension("json.lock");
    assert!(
        !lock_path.exists(),
        "FIXTURE CHECKS ITSELF: the lock file is missing after init"
    );
    std::fs::create_dir(&lock_path).expect("fixture: a directory in the place of the lock file");

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    let expected = format!(
        "error: audit lock: I/O error: cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (1, Some(expected.as_str())),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("policy to be confirmed:"),
        "nothing shown: {stderr}"
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable"),
        policy,
        "the policy stays"
    );
}

/// If `policy.json` is no JSON, it has no hash, and `policy confirm` ends before the overview: exit
/// 1 with the reason, and chain and file are unchanged.
#[test]
fn e2e_policy_confirm_ends_before_it_shows_when_the_policy_is_not_json() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let not_json = "not json\n";
    std::fs::write(home.join(POLICY_FILE), not_json).expect("policy.json is writable");
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    let not_canonicalizable =
        crate::policy::policy_hash(not_json).expect_err("fixture: bytes without JSON have no hash");
    let expected = format!(
        "error: policy invalid (not canonicalizable): {not_canonicalizable}\nhint:  {}\n",
        crate::cli::test_helpers::CORRECT_POLICY
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(stderr.ends_with(&expected), "{stdout}\n{stderr}");
    assert!(
        !stderr.contains("policy to be confirmed:"),
        "nothing shown: {stderr}"
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable"),
        not_json,
        "the file stays"
    );
}

/// If the chain cannot be saved to the disk, `policy confirm` ends with exit 1 and the reason, and
/// chain and policy are unchanged.
/// Fixture: the limit of the file size is the size of the chain, so only saving it with the new
/// record goes over it. The child of `run_cli` inherits the limit and the ignored signal; the
/// program is built for `init`, before the limit is set.
#[test]
fn e2e_policy_confirm_ends_when_its_anchor_is_not_saved() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let policy = tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) =
        crate::test_support::with_file_size_limit(chain_before.len() as u64, || {
            run_cli(
                home,
                &["policy", "confirm", "--confirm"],
                "test-passphrase-ok\n",
            )
        });
    let unwritten = format!(
        "error: policy anchor: audit chain not written: I/O error: {}",
        std::io::Error::from_raw_os_error(libc::EFBIG)
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (1, Some(unwritten.as_str())),
        "{stdout}\n{stderr}"
    );
    assert!(!stdout.contains("anchored"), "nothing anchored: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable"),
        policy,
        "the policy stays"
    );
}

/// If the operator answers "n" at the terminal, `policy confirm` anchors nothing: exit 1 with the
/// words for that after the overview, and chain and policy are unchanged.
#[test]
fn e2e_policy_confirm_n_anchors_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let policy = tamper_policy_file(home);
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) =
        run_cli_pty(home, &["policy", "confirm"], "test-passphrase-ok\nn\n");
    assert_eq!(
        (code, stderr.lines().last()),
        (
            1,
            Some("Confirm this policy? [y/N] aborted — policy not confirmed")
        ),
        "{stdout}\n{stderr}"
    );
    // The overview comes before the question.
    assert_line(&stderr, "policy to be confirmed:");
    assert!(!stdout.contains("anchored"), "nothing anchored: {stdout}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable"),
        policy,
        "the policy stays"
    );
}

// -- `policy confirm --hash` --

/// The hash that `gateway policy show --json` names for the file of the home.
fn hash_shown_by_the_program(home: &std::path::Path) -> String {
    let (code, stdout, stderr) = run_cli(home, &["policy", "show", "--json"], "");
    assert_eq!(code, 0, "policy show --json: {stderr}");
    let shown: serde_json::Value =
        serde_json::from_str(&stdout).expect("policy show --json is JSON");
    shown["hash"].as_str().expect("the hash").to_string()
}

/// With the hash that `policy show --json` names for the file, in any case, `policy confirm --hash`
/// anchors exactly this file.
#[test]
fn e2e_policy_confirm_with_the_shown_hash_anchors_this_file() {
    for upper in [false, true] {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "init: {stderr}");
        let file = tamper_policy_file(home);
        let shown = hash_shown_by_the_program(home);
        let given = if upper {
            shown.to_ascii_uppercase()
        } else {
            shown
        };

        let (code, stdout, stderr) = run_cli(
            home,
            &["policy", "confirm", "--hash", &given, "--confirm"],
            "test-passphrase-ok\n",
        );

        assert_eq!(code, 0, "{stdout}\n{stderr}");
        let hash = crate::policy::policy_hash(&file).expect("fixture: the file hashes");
        assert_eq!(
            stdout,
            format!("policy confirmed and anchored ({}…)\n", &hash[..16])
        );
        assert_eq!(
            crate::audit::last_policy_anchor(&stopped_chain(home)).expect("anchor readable"),
            Some(hash),
            "the anchor names the file"
        );
    }
}

/// If the file has another hash than the given one, `policy confirm --hash` ends with exit 1 and
/// the sentence about a changed file, whether the file waits for its confirmation or is anchored
/// already. Chain and file stay, and the command does not ask for the passphrase.
/// Fixture: stdin is empty, so if the passphrase came first, its error would be
/// here.
#[test]
fn e2e_policy_confirm_anchors_no_file_but_the_one_with_the_given_hash() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let anchored =
        std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable");
    let of_the_anchored = crate::policy::policy_hash(&anchored).expect("fixture: it hashes");
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");
    let refused = |given: &str, file: &str, case: &str| {
        let (code, stdout, stderr) = run_cli(
            home,
            &["policy", "confirm", "--hash", given, "--confirm"],
            "",
        );
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (
                1,
                "",
                "error: policy changed during confirmation - confirm again\n"
            ),
            "{case}"
        );
        assert_eq!(
            std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
            chain_before,
            "{case}: no record"
        );
        assert_eq!(
            std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable"),
            file,
            "{case}: the file stays"
        );
    };

    refused(&"0".repeat(64), &anchored, "an anchored file");
    let changed = tamper_policy_file(home);
    refused(&of_the_anchored, &changed, "a changed file");
}

/// The whole policy and its overview come before the question. Only if `--hash` names the file AND
/// `--confirm` agrees does `policy confirm` print neither; if one of them is missing, both are
/// there. The command always says how the file differs from the anchor.
#[test]
fn e2e_policy_confirm_prints_the_policy_unless_it_is_named_and_agreed() {
    for (named, agreed, printed) in [
        (true, true, false),
        (false, true, true),
        (true, false, true),
        (false, false, true),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "init: {stderr}");
        let confirmed =
            std::fs::read_to_string(home.join(POLICY_FILE)).expect("policy.json is readable");
        let file = tamper_policy_file(home);
        let hash = crate::policy::policy_hash(&file).expect("fixture: the file hashes");
        let mismatch = anchor_mismatch(&confirmed, &file);
        let mut args = vec!["policy", "confirm"];
        if named {
            args.extend(["--hash", hash.as_str()]);
        }
        if agreed {
            args.push("--confirm");
        }

        let (code, stdout, stderr) = run_cli(home, &args, "test-passphrase-ok\n");

        let case = format!("--hash {named}, --confirm {agreed}: {stdout}\n{stderr}");
        assert_eq!(code, i32::from(!agreed), "{case}");
        let has = |want: &str| stderr.lines().any(|line| line == want);
        assert!(has(&mismatch), "{case}");
        assert_eq!(has("the policy in full:"), printed, "{case}");
        assert_eq!(has("policy to be confirmed:"), printed, "{case}");
    }
}

/// A file that is no JSON has no hash: `policy confirm --hash` names the reason after the
/// passphrase, as without `--hash`, and anchors nothing.
#[test]
fn e2e_policy_confirm_with_a_hash_names_why_a_file_has_none() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::write(home.join(POLICY_FILE), "not json\n").expect("policy.json is writable");
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--hash", &"0".repeat(64), "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 1, "{stdout}\n{stderr}");
    let reason =
        crate::policy::policy_hash("not json\n").expect_err("fixture: no hash without JSON");
    let expected = format!(
        "error: policy invalid (not canonicalizable): {reason}\nhint:  {}\n",
        crate::cli::test_helpers::CORRECT_POLICY
    );
    assert!(stderr.ends_with(&expected), "{stderr}");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
}

/// `--hash` does not replace the consent: without a terminal and without `--confirm` the command
/// does not anchor the file with that hash either.
#[test]
fn e2e_policy_confirm_with_a_hash_still_needs_the_agreement() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let file = tamper_policy_file(home);
    let hash = crate::policy::policy_hash(&file).expect("fixture: the file hashes");
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "confirm", "--hash", &hash],
        "test-passphrase-ok\n",
    );

    assert_eq!(
        (code, stderr.lines().last()),
        (
            1,
            Some("error: policy confirm requires --confirm flag in non-interactive mode")
        ),
        "{stdout}\n{stderr}"
    );
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("audit.json is readable"),
        chain_before,
        "no record"
    );
}

// -- The overview of `policy confirm` --

/// Before the question `gateway policy confirm` names the parts of the policy that let a tool
/// through the door: the check value, the permission to bind to 127.0.0.1 and the destinations for
/// tunnels, only as numbers and switches.
/// Fixture: the policy lets the gateway bind its socket with `unix` and the door with 127.0.0.1,
/// and only the second one counts.
#[test]
fn e2e_policy_confirm_names_the_door_parts_of_the_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let check = door_check_value(18080, DOOR_CREDENTIAL);
    std::fs::write(
        home.join(POLICY_FILE),
        door_policy_json(9, true, Some(&check)),
    )
    .expect("fixture: write the door policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 0, "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "policy to be confirmed:")
        .map(|header| header + 1);
    assert_eq!(
        start.and_then(|start| lines.get(start..start + 7)),
        Some(
            [
                "  offline_mode:              false",
                "  allow_non_public_ips:      true",
                "  require_cert_fingerprints: false",
                "  allowlist entries:         1 (1 without cert-pinning)",
                "  network.door:              set",
                "  gateway.bind 127.0.0.1:    1",
                "  net.tunnel destinations:   1",
            ]
            .as_slice()
        ),
        "{stderr}"
    );
}

/// Before the question `gateway policy confirm` shows the whole policy, with the rights of another
/// UID and the value of a pin, but without the check value of the door.
/// Fixture: UID and pin are only in values of the policy; the overview with the numbers does not
/// name the UID, and the pin only changes a number there.
#[test]
fn e2e_policy_confirm_shows_every_grant_and_pin_of_the_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    let check = door_check_value(18080, DOOR_CREDENTIAL);
    let pin = "ab".repeat(32);
    let mut v: serde_json::Value =
        serde_json::from_str(&door_policy_json(9, true, Some(&check))).expect("fixture: JSON");
    v["subjects"]
        .as_array_mut()
        .expect("fixture: subjects")
        .push(serde_json::json!({ "id": "uid:4242", "is_enabled": true }));
    v["bindings"]
        .as_array_mut()
        .expect("fixture: bindings")
        .push(serde_json::json!({
            "subject_id": "uid:4242", "role_ids": ["role_proxy"], "binding_enabled": true
        }));
    v["network"]["allowlist"]
        .as_array_mut()
        .expect("fixture: allowlist")
        .push(serde_json::json!({
            "id": "allow_pinned", "host": "pinned.example", "port": 443,
            "ip_pins": [], "cert_fingerprints": [pin]
        }));
    let json = v.to_string();
    crate::policy_schema::Policy::parse(&json).expect("fixture: the policy loads");
    std::fs::write(home.join(POLICY_FILE), &json).expect("fixture: write the policy");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 0, "{stderr}");
    let shown = |want: &str| stderr.lines().any(|line| line.trim() == want);
    assert!(
        shown("\"id\": \"uid:4242\","),
        "the new subject is shown: {stderr}"
    );
    assert!(
        shown(&format!("\"{pin}\"")),
        "the value of the pin is shown: {stderr}"
    );
    assert!(
        !stderr.contains(&check),
        "the check value of the door is never shown: {stderr}"
    );
}
