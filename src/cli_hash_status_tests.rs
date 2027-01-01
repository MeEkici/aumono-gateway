//! The command `policy hash` with a valid file, without a path and with invalid JSON; `status`,
//! which ends with exit 0 also with a broken file of the kill switch, refuses a mixed and a broken
//! chain, and names a rotated chain like any signed one; and `audit` and `policy` without a
//! subcommand.
//! Included via `#[path]` in `cli_tests.rs` (`mod hash_status`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// `policy hash` prints the SHA-256 of the canonical form, with sorted keys and without whitespace;
/// without a file and for a text that is no JSON it names the reason and ends with exit 1. The
/// expected hash comes from `sha256sum`.
#[test]
fn policy_hash_prints_the_hash_of_the_canonical_form_or_its_refusal() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (unsorted, no_json) = (dir.path().join("p.json"), dir.path().join("bad.json"));
    std::fs::write(&unsorted, r#"{ "b": 2, "a": 1 }"#).expect("fixture: the policy file");
    std::fs::write(&no_json, "not json!!!").expect("fixture: the other file");
    let text = |path: &Path| path.to_str().expect("fixture: utf8 path").to_string();
    let hash = |file: &[&str]| run_cli(dir.path(), &[&["policy", "hash"], file].concat(), "");

    let of = "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777";
    assert_eq!(
        hash(&[&text(&unsorted)]),
        (0, format!("policy_hash: {of}\n"), String::new())
    );
    let refused = |reason: &str| (1, String::new(), format!("error: {reason}\n"));
    assert_eq!(
        hash(&[]),
        refused("missing file argument\nusage: gateway policy hash <file>")
    );
    assert_eq!(
        hash(&[&text(&no_json)]),
        refused("JSON parse error: expected ident at line 1 column 2")
    );
}
#[test]
fn status_with_malformed_ks_file_stays_informational() {
    // `status` says only that a kill-switch.json is present and never PARSES it, since it cannot
    // verify it without the passphrase (I-45 (a)). So a broken file neither crashes it nor changes
    // the exit code.
    // Fixture trap: the home is set up; if a file of `init` were missing, `status` would end with 1
    // anyway.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let ks_path = dir.path().join(KILL_SWITCH_FILE);
    std::fs::write(&ks_path, "not valid json!!!").unwrap();

    assert_eq!(dispatch(&args(&["gateway", "status"]), abs(dir.path())), 0);
}

/// The gateway never writes a chain that BEGINS without HMACs and has them later on, since every
/// chain has them from record 0 on; so such a chain is a manipulation, and `status` HAS to refuse
/// it (exit 1) instead of saying "present (not verifiable)".
///
/// The chain is made with the functions of the program: a record without a key is saved, and the
/// same store goes on with a key. The key is a fixed one, since only whether there is an HMAC
/// matters and not its value.
///
/// (B) is the same with a chain that has HMACs from record 0 on and gives exit 0; without it a
/// `status` that refuses EVERY chain with HMACs would be green too.
///
/// FIXTURE TRAP: both homes are set up; if a file of `init` were missing, `status` would end with 1
/// anyway. The anchor of `init` is removed before the chain is replaced, since `save_to_file`
/// overwrites no anchor made with another key (`audit_save.rs::persist_tail_anchor`).
#[test]
fn status_mixed_chain_fails_closed() {
    // (A) The mixed chain has to be refused.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    std::fs::remove_file(dir.path().join(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    let audit_path = dir.path().join(AUDIT_FILE);
    let mut store = AuditStore::new();
    store
        .append(&test_event_basic(EventKind::PolicyDeny))
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();
    let mut store = AuditStore::load_from_file(&audit_path, None).unwrap();
    store.set_hmac_key([7u8; 32]);
    store
        .append(&test_event_basic(EventKind::PolicyDeny))
        .expect("test: unexpected audit error");
    store.save_to_file(&audit_path).unwrap();
    assert_eq!(
        dispatch(&args(&["gateway", "status"]), abs(dir.path())),
        1,
        "mixed chain (keyless start, HMAC tail) must fail closed"
    );

    // (B) A chain with HMACs from the beginning, and everything else the same: exit 0.
    let dir_b = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir_b.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    std::fs::remove_file(dir_b.path().join(crate::audit::AUDIT_ANCHOR_FILE)).unwrap();
    let audit_path_b = dir_b.path().join(AUDIT_FILE);
    let mut store_b = AuditStore::new();
    store_b.set_hmac_key([7u8; 32]);
    store_b
        .append(&test_event_basic(EventKind::PolicyDeny))
        .expect("test: unexpected audit error");
    store_b
        .append(&test_event_basic(EventKind::PolicyDeny))
        .expect("test: unexpected audit error");
    store_b.save_to_file(&audit_path_b).unwrap();
    assert_eq!(
        dispatch(&args(&["gateway", "status"]), abs(dir_b.path())),
        0,
        "counter-anchor: homogeneous HMAC chain must stay informational (first-record arm)"
    );
}

/// After a rotation the live chain begins with the pivot, whose seq is greater than 0. Without the
/// key `status` treats it like any signed chain: present and not verifiable, exit 0 and no warning.
/// Fixture trap: the live file has to begin with a seq greater than 0, or the cell would check the
/// chain of `init`.
#[test]
fn status_names_a_rotated_chain_like_any_signed_chain() {
    let pass =
        std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("TEST_PASS is ASCII");
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], &format!("{pass}\n"));
    assert_eq!(code, 0, "rotate failed: {stderr}");
    let live = std::fs::read_to_string(dir.path().join(AUDIT_FILE)).expect("live audit");
    let first: serde_json::Value =
        serde_json::from_str(live.lines().next().expect("the pivot")).expect("the pivot is JSON");
    assert!(
        first["seq"].as_u64().expect("the pivot carries seq") > 0,
        "fixture: the live file begins at seq > 0"
    );

    let (code, stdout, stderr) = run_cli(dir.path(), &["status"], "");

    assert_eq!(
        (code, stderr.as_str()),
        (0, ""),
        "a rotated chain is no fault; stdout: {stdout}"
    );
    assert!(
        stdout.contains("audit_records: present (not verifiable without passphrase)\n"),
        "{stdout}"
    );
}

#[test]
fn status_with_corrupted_audit_returns_1() {
    // Fixture trap: the home is set up; if a file of `init` were missing, `status` would end with 1
    // anyway.
    let dir = crate::test_support::tempdir().unwrap();
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let audit_path = dir.path().join(AUDIT_FILE);
    std::fs::write(&audit_path, "corrupted!!!").unwrap();

    let cause = serde_json::from_str::<serde_json::Value>("corrupted!!!").expect_err("no JSON");
    let (code, stdout, stderr) = run_cli(dir.path(), &["status"], "");
    assert_eq!(
        (code, stdout.as_str()),
        (1, "daemon:        not running\n"),
        "{stderr}"
    );
    assert_eq!(
        stderr,
        format!(
            "error: audit chain corrupted: I/O error: JSONL parse failed at line 1: {cause}\n\
             hint:  {}\n",
            test_helpers::RESTORE_THE_HOME
        )
    );
}

#[test]
fn run_audit_no_subcommand_returns_1() {
    // The home does NOT pass the check of the home; the usage shows that the grammar answers before
    // that check.
    let dir = open_tempdir();
    assert_refusal(
        dir.path(),
        &["audit"],
        "",
        "usage: gateway audit verify [--with-archives [--archive-dir <path>]]|fingerprint \
         [--json]|rotate [--archive-dir <path>]|reanchor [--confirm]",
    );
}

#[test]
fn run_policy_no_subcommand_returns_1() {
    // An open home as for `audit`: the grammar answers before the check of the home.
    let dir = open_tempdir();
    assert_refusal(
        dir.path(),
        &["policy"],
        "",
        "usage: gateway policy hash <file>|confirm [--hash <64 hex>] [--confirm]|show \
         [--json]|validate [<file>]",
    );
}
