//! The commands `policy show`, `policy validate` and `status`: `show` and `validate` write nothing,
//! and `validate` names what is wrong with a broken policy; `status` shows the real `offline_mode`,
//! whether a daemon runs, a full chain and an abort note.
//! Included via `#[path]` in `cli_tests.rs` (`mod policy_status`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

// -- `policy show`, `policy validate` and `status` --

/// The summary of the policy that `init` writes, as `show` and `validate` print it.
const INIT_POLICY_SUMMARY: &str = "  offline_mode:              true
  allow_non_public_ips:      false
  require_cert_fingerprints: false
  audit.cap_regime:          rotate
  subjects/roles/capabilities/bindings: 1/1/1/1
  allowlist entries:         0 (0 without cert-pinning)
";

/// The usage line of the `policy` commands.
const POLICY_USAGE_LINE: &str = "usage: gateway policy hash <file>|confirm [--hash <64 hex>] \
                                 [--confirm]|show [--json]|validate [<file>]";

/// `policy show` prints the switches and the numbers of the policy on the disk; it asks for NO
/// passphrase (stdin is empty) and writes NOTHING.
#[test]
fn e2e_policy_show_reports_switches_and_targets() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let before = std::fs::read(home.join(POLICY_FILE)).expect("read policy");

    let (code, stdout, stderr) = run_cli(home, &["policy", "show"], "");
    assert_eq!(code, 0, "show is a query and MUST succeed: {stderr}");
    let hash = crate::policy::policy_hash(std::str::from_utf8(&before).expect("UTF-8"))
        .expect("fixture: the file hashes");
    assert_eq!(
        stdout,
        format!(
            "policy:\n{INIT_POLICY_SUMMARY}  policy_hash:               {hash}\n  anchor: not \
             verifiable without passphrase (run 'gateway policy confirm' to verify)\n"
        )
    );
    let after = std::fs::read(home.join(POLICY_FILE)).expect("read policy");
    assert_eq!(before, after, "show must NEVER touch the policy");
}

/// With one more argument behind `show` the command does NOT run, and the usage line names the form
/// of `show`.
#[test]
fn e2e_policy_show_rejects_extra_argument() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, stdout, stderr) = run_cli(home, &["policy", "show", "--verbose"], "");
    assert_eq!(code, 1, "an unknown argument MUST be rejected: {stderr}");
    assert_line(&stderr, POLICY_USAGE_LINE);
    assert!(
        stdout.is_empty(),
        "no partial report on an error of the grammar: {stdout}"
    );
}

/// `policy show --json` prints the hash of the file and its summary with every destination in one
/// line, the pins as numbers, without a passphrase (stdin is empty) and without writing anything.
/// Fixture: the expected values are literals here; the hash comes from a run of `policy hash` for
/// the same file.
#[test]
fn e2e_policy_show_json_names_the_hash_and_the_summary_of_the_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let policy_path = home.join(POLICY_FILE);
    let raw = std::fs::read_to_string(&policy_path).expect("read policy");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("fixture: policy json");
    v["network"] = serde_json::json!({
        "offline_mode": false,
        "allow_non_public_ips": true,
        "require_cert_fingerprints": false,
        "allowlist": [
            { "id": "allow_claude", "host": "api.example.com", "port": 443,
              "ip_pins": [], "cert_fingerprints": ["ab".repeat(32)] },
            { "id": "lan-1", "host": "printer.local", "port": 631,
              "ip_pins": ["192.0.2.7"], "cert_fingerprints": [] }
        ],
        "transport": { "connect_timeout_ms": 5000, "read_timeout_ms": 30000 }
    });
    std::fs::write(&policy_path, v.to_string()).expect("write policy");
    let before = std::fs::read(&policy_path).expect("read policy");
    let chain_before = std::fs::read(home.join(AUDIT_FILE)).expect("read chain");

    let (code, stdout, stderr) = run_cli(home, &["policy", "show", "--json"], "");

    assert_eq!((code, stderr.as_str()), (0, ""), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "one line: {stdout}");
    let (code, hash_line, _) = run_cli(
        home,
        &["policy", "hash", policy_path.to_str().expect("UTF-8")],
        "",
    );
    assert_eq!(code, 0, "fixture: policy hash");
    let hash = hash_line
        .trim_end()
        .strip_prefix("policy_hash: ")
        .expect("fixture: the line of policy hash");
    let shown: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(
        shown,
        serde_json::json!({
            "hash": hash,
            "summary": {
                "offline_mode": false,
                "allow_non_public_ips": true,
                "require_cert_fingerprints": false,
                "cap_regime": "rotate",
                "subjects": 1,
                "roles": 1,
                "capabilities": 1,
                "bindings": 1,
                "allowlist_total": 2,
                "allowlist_unpinned": 1,
                "targets": [
                    { "id": "allow_claude", "host": "api.example.com", "port": 443,
                      "ip_pins": 0, "cert_fingerprints": 1 },
                    { "id": "lan-1", "host": "printer.local", "port": 631,
                      "ip_pins": 1, "cert_fingerprints": 0 }
                ]
            }
        })
    );
    assert_eq!(std::fs::read(&policy_path).expect("read policy"), before);
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).expect("read chain"),
        chain_before
    );
}

/// If the file cannot be loaded or is missing, `policy show --json` ends as without `--json`: exit
/// 1, the same reason and way out on stderr and nothing on stdout.
#[test]
fn e2e_policy_show_json_fails_as_the_text_does() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let failing = |reason: &str, hint: &str, case: &str| {
        let json = run_cli(home, &["policy", "show", "--json"], "");
        assert_eq!((json.0, json.1.as_str()), (1, ""), "{case}: {}", json.2);
        let told = format!("error: {reason}\nhint:  {hint}\n");
        assert_eq!(json.2, told, "{case}");
        assert_eq!(json, run_cli(home, &["policy", "show"], ""), "{case}");
    };

    std::fs::write(home.join(POLICY_FILE), BROKEN_POLICY_JSON).expect("write policy");
    failing(
        &format!("policy: {BROKEN_POLICY_REASON}"),
        test_helpers::CORRECT_POLICY,
        "a broken file",
    );
    std::fs::remove_file(home.join(POLICY_FILE)).expect("remove policy");
    let place = format!(
        "restore policy.json from your backup, or place a valid one in {}",
        home.display()
    );
    failing("cannot read policy: file not found", &place, "no file");
}

/// `policy validate` without an argument checks the policy.json of the home; right after `init` it
/// is valid.
#[test]
fn e2e_policy_validate_default_checks_active_valid() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, stdout, stderr) = run_cli(home, &["policy", "validate"], "");
    assert_eq!(code, 0, "a valid active policy ⟹ exit 0: {stderr}");
    // The same summary as in `show` (`cli_policy.rs::print_policy_summary`).
    assert_eq!(stdout, format!("policy: valid\n{INIT_POLICY_SUMMARY}"));
}

/// A candidate with the key `gates` is refused with a parse error that names the field; without the
/// key the same candidate is valid.
#[test]
fn e2e_policy_validate_names_a_removed_gates_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let active = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let mut v: serde_json::Value = serde_json::from_str(&active).expect("fixture: policy json");

    v["gates"] = serde_json::json!([]);
    let with_key = home.join("with_gates.json");
    std::fs::write(&with_key, v.to_string()).expect("write candidate");
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "validate", with_key.to_str().unwrap()],
        "",
    );
    assert_eq!(code, 1, "a candidate with gates ⟹ exit 1: {stdout}");
    assert!(
        stderr.starts_with(
            "error: policy invalid: parse error: unknown field `gates`, expected one of \
             `policy_version`, "
        ) && stderr.lines().count() == 1,
        "the reason of the parser MUST name the field: {stderr}"
    );

    v.as_object_mut().expect("fixture: object").remove("gates");
    let without_key = home.join("without_gates.json");
    std::fs::write(&without_key, v.to_string()).expect("write candidate");
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "validate", without_key.to_str().unwrap()],
        "",
    );
    assert_eq!(
        code, 0,
        "the same candidate without gates ⟹ exit 0: {stderr}"
    );
    assert_eq!(stdout, format!("policy: valid\n{INIT_POLICY_SUMMARY}"));
}

/// A policy that has only `policy_version`; every other required field is missing.
const BROKEN_POLICY_JSON: &str = r#"{"policy_version":"2"}"#;

/// What `Policy::parse` says about [`BROKEN_POLICY_JSON`].
/// Fixture trap: serde names the first missing field in the order of the declaration in
/// `policy_schema.rs::Policy`. The value is a literal, since one from the parser would compare the
/// parser with itself.
const BROKEN_POLICY_REASON: &str = "parse error: missing field `metadata` at line 1 column 22";

/// If the policy of the home is broken, `validate` without an argument names the parse error and
/// NOT the usage, which would mean that the command is unknown; the file keeps every byte.
#[test]
fn e2e_policy_validate_default_reports_broken_active() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    std::fs::write(home.join(POLICY_FILE), BROKEN_POLICY_JSON).expect("write policy");
    let (code, stdout, stderr) = run_cli(home, &["policy", "validate"], "");
    assert_eq!(code, 1, "a broken policy ⟹ exit 1");
    assert_eq!(
        stderr,
        format!("error: policy invalid: {BROKEN_POLICY_REASON}\n")
    );
    assert_eq!(stdout, "", "no verdict for a broken policy");
    let after = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    assert_eq!(
        after, BROKEN_POLICY_JSON,
        "validate must NEVER touch the file"
    );
}

/// `policy validate <file>` checks a CANDIDATE, here a valid one.
#[test]
fn e2e_policy_validate_accepts_valid_candidate_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let candidate = home.join("candidate.json");
    std::fs::copy(home.join(POLICY_FILE), &candidate).expect("copy policy");
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "validate", candidate.to_str().unwrap()],
        "",
    );
    assert_eq!(code, 0, "a valid candidate ⟹ exit 0: {stderr}");
    assert_eq!(stdout, format!("policy: valid\n{INIT_POLICY_SUMMARY}"));
}

/// A broken CANDIDATE is refused with its parse error, and the policy of the home is neither
/// touched nor judged.
#[test]
fn e2e_policy_validate_rejects_invalid_candidate_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let active_before = std::fs::read(home.join(POLICY_FILE)).expect("read policy");

    let candidate = home.join("broken.json");
    std::fs::write(&candidate, BROKEN_POLICY_JSON).expect("write candidate");
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "validate", candidate.to_str().unwrap()],
        "",
    );
    assert_eq!(code, 1, "a broken candidate ⟹ exit 1");
    assert_eq!(
        stderr,
        format!("error: policy invalid: {BROKEN_POLICY_REASON}\n")
    );
    assert_eq!(stdout, "", "no verdict for the broken candidate");
    let active_after = std::fs::read(home.join(POLICY_FILE)).expect("read policy");
    assert_eq!(
        active_before, active_after,
        "the ACTIVE policy stays unchanged byte for byte"
    );
}

/// If the file of the candidate is MISSING, `validate` ends with the read error and does not take
/// the policy of the home instead; it does not create the file either.
/// Fixture trap: the policy of the home HAS to be valid, since taking a broken one instead would
/// end with exit 1 too.
#[test]
fn e2e_policy_validate_rejects_missing_candidate_file_without_fallback() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, stdout, stderr) = run_cli(home, &["policy", "validate"], "");
    assert_eq!(
        code, 0,
        "fixture: the active policy MUST be valid: {stderr}"
    );
    assert_eq!(
        stdout,
        format!("policy: valid\n{INIT_POLICY_SUMMARY}"),
        "fixture: the active policy MUST be judged valid"
    );

    let files = crate::test_support::tempdir().unwrap();
    let candidate = files.path().join("absent.json");
    assert!(
        !candidate.exists(),
        "fixture: the candidate MUST be missing"
    );
    let (code, stdout, stderr) = run_cli(
        home,
        &["policy", "validate", candidate.to_str().unwrap()],
        "",
    );
    assert_eq!(code, 1, "a missing candidate ⟹ exit 1: {stdout} | {stderr}");
    assert_eq!(stderr, "error: cannot read policy: file not found\n");
    assert!(
        stdout.is_empty(),
        "no verdict, neither on the candidate nor on the active policy: {stdout}"
    );
    assert!(
        !candidate.exists(),
        "validate must NEVER create the candidate"
    );
}

/// `validate` with TWO arguments does not run: the usage line, which names the form of `validate`,
/// and exit 1.
#[test]
fn e2e_policy_validate_rejects_two_arguments() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, _, stderr) = run_cli(home, &["policy", "validate", "a.json", "b.json"], "");
    assert_eq!(code, 1, "two arguments MUST be rejected: {stderr}");
    assert_line(&stderr, POLICY_USAGE_LINE);
}

/// `status` shows the REAL offline_mode: a policy that allows connections must NOT appear as
/// offline.
#[test]
fn e2e_status_reports_real_offline_mode_for_online_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let original = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let edited = original.replace("\"offline_mode\": true", "\"offline_mode\": false");
    assert_ne!(original, edited, "fixture: the switch MUST be in the JSON");
    std::fs::write(home.join(POLICY_FILE), &edited).expect("write policy");

    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_line(&stdout, "offline_mode:  false");
}

/// The counterpart: for the policy of `init`, which is offline, `status` says offline.
#[test]
fn e2e_status_keeps_reporting_offline_for_offline_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_line(&stdout, "offline_mode:  true");
}

/// In an empty home, before `init`, a missing policy is no fault: `status` says so and ends with
/// exit 0. In a home with content it is one
/// (`cli_home_gate_status_tests.rs::e2e_status_reports_the_state_of_the_home`), and so is a policy
/// that is there and cannot be parsed (the next cell).
#[test]
fn e2e_status_reports_not_initialized_without_policy() {
    let dir = private_tempdir();
    let home = dir.path();
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status without init stays informational: {stderr}");
    assert_line(
        &stdout,
        "offline_mode:  not initialized (run 'gateway init')",
    );
}

/// If the policy is THERE and cannot be parsed, `status` names the error, ends with exit 1 and
/// shows nothing that is only guessed: of its lines only the one about the daemon, which it has
/// measured.
#[test]
fn e2e_status_fails_closed_on_unreadable_policy() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");

    std::fs::write(home.join(POLICY_FILE), BROKEN_POLICY_JSON).expect("write policy");
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(
        code, 1,
        "an unreadable policy ⟹ fail-closed exit 1: {stderr}"
    );
    let hint = test_helpers::CORRECT_POLICY;
    assert_eq!(
        stderr,
        format!("error: policy: {BROKEN_POLICY_REASON}\nhint:  {hint}\n")
    );
    assert_eq!(
        stdout, "daemon:        not running\n",
        "nothing is guessed in the output"
    );
}

/// The line `audit_records:` for a full chain that makes the start fail.
const FULL_CHAIN: &str = "audit_records: full (run 'gateway audit rotate')";

/// Sets up `home` and returns its policy and the same one with `stop` instead of `rotate`; the
/// first one is on the disk.
fn initialized_with_both_regimes(home: &Path) -> (String, String) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let rotates = std::fs::read_to_string(home.join(POLICY_FILE)).expect("read policy");
    let stops = rotates.replace("\"cap_regime\": \"rotate\"", "\"cap_regime\": \"stop\"");
    assert_ne!(rotates, stops, "fixture: the regime stands in the JSON");
    (rotates, stops)
}

/// `gateway status` in `home` with the cap `cap`: the exit code and what it wrote.
fn status_at(home: &Path, cap: u64) -> (i32, Vec<(crate::report::Stream, String)>) {
    let verified = crate::cli_util::VerifiedHome::check(abs(home), crate::cli_util::process_uid())
        .expect("fixture: the home passes the gate");
    crate::report::capture_direct(|| crate::cli::status::status_within(&verified, cap))
}

/// `status` names a full chain that makes the start fail, with the message of the start and exit 1:
/// from the cap on and only with `stop` in the policy. If the chain is one byte below the cap, with
/// `rotate` and without a policy the line is the usual one.
/// Fixture: the cap comes in as a number close to the size of the chain of `init`, so the cell
/// builds no chain of the real size.
#[test]
fn status_names_a_full_chain_only_where_the_start_refuses() {
    use crate::report::Stream;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (rotates, stops) = initialized_with_both_regimes(home);
    let size = std::fs::metadata(home.join(AUDIT_FILE))
        .expect("fixture: the chain of init")
        .len();

    let refusal = format!("error: {}", crate::audit::AuditError::RuntimeCapReached);
    let usual = "audit_records: present (not verifiable without passphrase)";
    for (policy, cap, line, refused) in [
        (Some(&stops), size, FULL_CHAIN, true),
        (Some(&stops), size - 1, FULL_CHAIN, true),
        (Some(&stops), size + 1, usual, false),
        (Some(&rotates), size, usual, false),
        (None, size, usual, false),
    ] {
        match policy {
            Some(text) => std::fs::write(home.join(POLICY_FILE), text).expect("write policy"),
            None => std::fs::remove_file(home.join(POLICY_FILE)).expect("remove policy"),
        }
        let case = format!(
            "cap {cap} of {size}, policy {:?}",
            policy.map(|text| text == &stops)
        );
        let (code, lines) = status_at(home, cap);
        let of = |stream: Stream, text: &str| {
            lines
                .iter()
                .filter(|(from, said)| *from == stream && said == text)
                .count()
        };
        assert_eq!(of(Stream::Stdout, line), 1, "{case}: {lines:?}");
        assert_eq!(
            of(Stream::Stderr, &refusal),
            usize::from(refused),
            "{case}: {lines:?}"
        );
        assert_eq!(
            code,
            i32::from(refused || policy.is_none()),
            "{case}: {lines:?}"
        );
    }
}

/// If something else already stops the start, `status` names only that, also for a full chain with
/// `stop`: a chain without HMACs, a missing tail anchor and a missing signature of the kill switch
/// are signs of a manipulation, and "full" does not hide them. Before the change the cell sees each
/// home as full.
#[test]
fn a_full_chain_never_hides_what_else_refuses_the_start() {
    fn without_hmac(home: &Path) {
        let mut store = AuditStore::new();
        store
            .append(&test_event_basic(EventKind::PolicyDeny))
            .expect("fixture: the record fits");
        store
            .save_to_file(&home.join(AUDIT_FILE))
            .expect("fixture: the chain is written");
    }
    fn without_anchor(home: &Path) {
        std::fs::remove_file(home.join(crate::audit::AUDIT_ANCHOR_FILE))
            .expect("fixture: init wrote the anchor");
    }
    fn without_signature(home: &Path) {
        std::fs::remove_file(home.join(KILL_SWITCH_SIG_FILE))
            .expect("fixture: init wrote the signature");
    }

    type Obstruct = fn(&Path);
    let obstacles: [(Obstruct, &str); 3] = [
        (without_hmac, "audit_records: 1"),
        (without_anchor, "audit_anchor:  missing (audit.anchor)"),
        (
            without_signature,
            "kill_switch:   missing (kill-switch.sig)",
        ),
    ];
    for (obstruct, line) in obstacles {
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (_, stops) = initialized_with_both_regimes(home);
        std::fs::write(home.join(POLICY_FILE), stops).expect("write policy");
        let refusal = format!("error: {}", crate::audit::AuditError::RuntimeCapReached);
        for obstructed in [false, true] {
            if obstructed {
                obstruct(home);
            }
            let (code, lines) = status_at(home, 1);
            let says = |text: &str| lines.iter().any(|(_, said)| said == text);
            let case = format!("{line}, obstructed {obstructed}: {lines:?}");
            assert_eq!(code, 1, "{case}");
            assert_eq!(says(FULL_CHAIN), !obstructed, "{case}");
            assert_eq!(says(&refusal), !obstructed, "{case}");
            assert_eq!(says(line), obstructed, "{case}");
        }
    }
}

/// `gateway status` shows an abort note in its last line, `last_abort:`, with the place and the
/// time, and the exit code stays the same. Without a note, and for a file that is none, there is no
/// such line. A note that cannot be read ends the command with exit 1 and the cause, as it ends the
/// start, and of its lines only the one about the daemon is there.
/// Fixture trap: not as root, who can read every file.
#[test]
fn e2e_status_names_a_lying_abort_note_and_refuses_one_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert!(!stdout.contains("last_abort:"), "{stdout}");

    write_abort_note(home, 4);
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    let expected = format!("last_abort:    internal error (at {NOTE_PLACE}), {NOTE_TIME}");
    assert_eq!(lines.last().copied(), Some(expected.as_str()), "{stdout}");
    assert_eq!(
        lines[lines.len() - 2],
        "audit_anchor:  present (not verifiable without passphrase)",
        "the line follows audit_anchor: {stdout}"
    );

    std::fs::write(home.join("gateway.abort"), "not an abort note\n").unwrap();
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert!(!stdout.contains("last_abort:"), "{stdout}");

    write_abort_note(home, 4);
    std::fs::set_permissions(
        home.join("gateway.abort"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 1, "an unreadable note ends status: {stdout}");
    assert_eq!(stdout, "daemon:        not running\n");
    assert_eq!(
        stderr,
        format!(
            "error: abort note: open: {} (path: {})\n",
            std::io::Error::from_raw_os_error(libc::EACCES),
            home.join("gateway.abort").display()
        )
    );
}

/// If a daemon ended without a stop, its socket file stays: `status` says
/// `daemon:        not running`, since nobody accepts the connection.
/// Fixture trap: the home HAS to be set up, since `status` calls a home with content but without
/// `init` incomplete (exit 1).
#[test]
fn e2e_status_reports_a_lying_socket_file_as_not_running() {
    let dir = private_tempdir();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let socket = home.join(crate::cli_util::SOCKET_FILE);
    drop(std::os::unix::net::UnixListener::bind(&socket).expect("fixture: bind"));
    assert!(socket.exists(), "fixture: the socket file stays behind");
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_eq!(
        stdout.lines().nth(2),
        Some("daemon:        not running"),
        "{stdout}"
    );
}

/// If the daemon accepts and does not answer, `status` says that it runs and falls back to what the
/// files say. It is done before the time is over that the app gives this command (`REST_PATIENCE` in
/// `gui/src/watch.rs`, 4 s); later, the app would not learn that this daemon lives.
#[test]
fn e2e_status_beside_a_silent_daemon_is_done_before_the_app_gives_up() {
    let dir = private_tempdir();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let _listener = std::os::unix::net::UnixListener::bind(home.join(crate::cli_util::SOCKET_FILE))
        .expect("fixture: a daemon that never answers");

    let asked = std::time::Instant::now();
    let (code, stdout, stderr) = run_cli(home, &["status"], "");
    let took = asked.elapsed();
    assert_eq!(code, 0, "status: {stderr}");
    assert_line(&stdout, "daemon:        running");
    assert_line(
        &stdout,
        "kill_switch:   present (not verifiable without passphrase)",
    );
    assert!(took < std::time::Duration::from_secs(4), "took {took:?}");
}

/// A daemon that listens in the hardened directory next to the home (`<home>.sock.d`) counts like
/// one in the
/// home: `daemon:        running`.
#[test]
fn e2e_status_finds_a_daemon_at_the_hardened_socket() {
    use std::os::unix::fs::PermissionsExt;
    let base = private_tempdir();
    let home = base.path().join("home");
    std::fs::create_dir(&home).expect("fixture: the home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
        .expect("fixture: chmod 0700");
    let sibling = base.path().join("home.sock.d");
    std::fs::create_dir(&sibling).expect("fixture: the sibling");
    let _listener =
        std::os::unix::net::UnixListener::bind(sibling.join(crate::cli_util::SOCKET_FILE))
            .expect("fixture: bind the hardened socket");
    let (code, stdout, stderr) = run_cli(&home, &["status"], "");
    assert_eq!(code, 0, "status: {stderr}");
    assert_eq!(
        stdout.lines().nth(2),
        Some("daemon:        running"),
        "{stdout}"
    );
}

/// The way out for rules of another account is named only if the own account is missing as a subject
/// or in the bindings, and exactly one other account is there: with none, with two, and with the
/// own one complete beside another, "replace" would be wrong. An account counts by its whole
/// number, and `proxy` or a name with other characters is none.
#[test]
fn only_one_other_account_without_the_own_one_gets_the_way_to_replace_it() {
    let way = |other: &str| {
        Some(format!(
            "the rules are for another account - replace {other} with uid:1000 everywhere in \
             policy.json, then run 'gateway policy confirm'"
        ))
    };
    /// The name of the case, the subjects, the bound ones, and the way.
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], Option<String>);
    let cases: [Case<'_>; 12] = [
        (
            "another",
            &["uid:1001", "proxy"],
            &["uid:1001", "proxy"],
            way("uid:1001"),
        ),
        (
            "only the subject replaced",
            &["uid:1000"],
            &["uid:1001"],
            way("uid:1001"),
        ),
        (
            "only the binding replaced",
            &["uid:1001"],
            &["uid:1000"],
            way("uid:1001"),
        ),
        (
            "the own one as a prefix",
            &["uid:10001"],
            &["uid:10001"],
            way("uid:10001"),
        ),
        (
            "a prefix of the own one",
            &["uid:100"],
            &["uid:100"],
            way("uid:100"),
        ),
        (
            "the own one",
            &["uid:1000", "proxy"],
            &["uid:1000", "proxy"],
            None,
        ),
        (
            "both",
            &["uid:1000", "uid:1001"],
            &["uid:1000", "uid:1001"],
            None,
        ),
        (
            "two others",
            &["uid:1001", "uid:1002"],
            &["uid:1001", "uid:1002"],
            None,
        ),
        (
            "two others, one only bound",
            &["uid:1001"],
            &["uid:1002"],
            None,
        ),
        ("no account", &["proxy"], &["proxy"], None),
        ("no number", &["uid:", "uid:x1"], &["uid:1 with y"], None),
        ("nothing", &[], &[], None),
    ];
    for (case, subjects, bound, expected) in cases {
        let mut policy = crate::policy_schema::Policy::parse(&confirm_policy_json(|_| {}))
            .expect("fixture: the policy loads");
        policy.subjects = subjects
            .iter()
            .map(|id| crate::policy_schema::Subject {
                id: (*id).to_owned(),
                is_enabled: true,
            })
            .collect();
        policy.bindings = bound
            .iter()
            .map(|id| crate::policy_schema::Binding {
                subject_id: (*id).to_owned(),
                role_ids: Vec::new(),
                binding_enabled: true,
            })
            .collect();
        assert_eq!(
            crate::cli::other_account_remedy(&policy, "uid:1000"),
            expected,
            "{case}"
        );
    }
}

/// What a gateway says about its kill switch counts only in the form of its answer: `ok`, and
/// `active` as a truth value. Everything else says nothing.
#[test]
fn only_an_answer_in_its_form_tells_the_kill_switch() {
    let answer = |status: &str, active: &str| {
        format!(
            r#"{{"status":{status},"body":{{"kill_switch":{{"active":{active},"ks_seq":3}}}}}}"#
        )
    };
    for (body, told) in [
        (answer(r#""ok""#, "true"), Some(true)),
        (answer(r#""ok""#, "false"), Some(false)),
        (answer(r#""ok""#, r#""true""#), None),
        (answer(r#""ok""#, "null"), None),
        (answer(r#""error""#, "true"), None),
        (answer("null", "true"), None),
        (
            r#"{"body":{"kill_switch":{"active":true}}}"#.to_owned(),
            None,
        ),
        (
            r#"{"status":"ok","body":{"kill_switch":{}}}"#.to_owned(),
            None,
        ),
        (r#"{"status":"ok","body":{}}"#.to_owned(), None),
        (r#"{"status":"ok"}"#.to_owned(), None),
        ("abc".to_owned(), None),
        (String::new(), None),
    ] {
        assert_eq!(
            crate::cli::status::kill_switch_told(body.as_bytes()),
            told,
            "{body}"
        );
    }
}

/// The question is exactly `GET /status` without a body. A gateway that is gone before it, closes
/// without an answer or stays silent past the time `answer` tells nothing; the silent one is asked
/// in a thread with a time limit of its own, since without `answer` it would hang.
#[test]
fn a_gateway_without_an_answer_tells_no_kill_switch() {
    use crate::cli::status::ask_for_kill_switch;
    use std::io::{Read, Write};
    let within = std::time::Duration::from_secs(5);
    let pair = || std::os::unix::net::UnixStream::pair().expect("fixture: socket pair");

    let (cli, mut peer) = pair();
    let body = r#"{"status":"ok","body":{"kill_switch":{"active":true}}}"#;
    write!(
        peer,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("fixture: the answer waits in the socket");
    assert_eq!(ask_for_kill_switch(cli, within), Some(true));
    let mut asked = String::new();
    peer.read_to_string(&mut asked)
        .expect("fixture: the question");
    assert_eq!(
        asked,
        "GET /status HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n"
    );

    let (cli, peer) = pair();
    drop(peer);
    assert_eq!(ask_for_kill_switch(cli, within), None, "gone");

    let (cli, peer) = pair();
    peer.shutdown(std::net::Shutdown::Write)
        .expect("fixture: the peer sends nothing more");
    assert_eq!(ask_for_kill_switch(cli, within), None, "closed");

    let (cli, peer) = pair();
    let asked =
        std::thread::spawn(move || ask_for_kill_switch(cli, std::time::Duration::from_millis(300)));
    let told =
        crate::test_support::finished_within(asked, within, "the question to a silent gateway");
    assert_eq!(told, None, "silent");
    drop(peer);
}
