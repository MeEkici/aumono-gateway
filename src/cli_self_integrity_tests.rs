//! The check of the own program: `check_self_integrity` with `binary.sha256` (missing, empty, wrong
//! form, unreadable, wrong and right hash), and the start with it and its record. The verdict
//! `integrity_attempt_verdict` repeats a try that a build at the same time disturbs.
//! Included via `#[path]` in `cli_tests.rs` (`mod self_integrity`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// The verdict about a try of a cell while a build may run at the same time. Every outcome has a
/// name, so a cell NEVER ends without a verdict.
#[derive(Debug, PartialEq)]
enum IntegrityAttemptVerdict {
    /// The expected result; the asserts follow.
    Pass,
    /// A build replaced the program between the hash and the check, and there are tries left: try
    /// again with a new hash.
    Retry,
    /// It failed although the program is the SAME: a real error, red at once.
    FailReal,
    /// The program changed in every try: red, and not a pass that means nothing.
    FailExhausted,
}

/// ⚠ Fixture trap: `attempt` is the try that has just FAILED, counted from 1; there is another one
/// only while `attempt < max`.
fn integrity_attempt_verdict(
    attempt: u32,
    max: u32,
    ok: bool,
    hash_written: &str,
    hash_now: &str,
) -> IntegrityAttemptVerdict {
    if ok {
        return IntegrityAttemptVerdict::Pass;
    }
    if hash_written == hash_now {
        return IntegrityAttemptVerdict::FailReal;
    }
    if attempt < max {
        IntegrityAttemptVerdict::Retry
    } else {
        IntegrityAttemptVerdict::FailExhausted
    }
}

#[test]
fn integrity_verdict_pass_on_ok_even_with_changed_hash() {
    // As in `integrity_verdict_retry_on_race_below_max`, but with ok = true.
    assert_eq!(
        integrity_attempt_verdict(1, 3, true, "aaaa", "bbbb"),
        IntegrityAttemptVerdict::Pass
    );
}

#[test]
fn integrity_verdict_fail_real_when_hash_stable() {
    // As in `integrity_verdict_retry_on_race_below_max`, but with the same hash.
    assert_eq!(
        integrity_attempt_verdict(1, 3, false, "aaaa", "aaaa"),
        IntegrityAttemptVerdict::FailReal
    );
}

#[test]
fn integrity_verdict_retry_on_race_below_max() {
    // The try before the last one still allows another.
    assert_eq!(
        integrity_attempt_verdict(2, 3, false, "aaaa", "bbbb"),
        IntegrityAttemptVerdict::Retry
    );
}

#[test]
fn integrity_verdict_fail_closed_when_exhausted() {
    // The last try allows no other: red, and never a pass that means nothing.
    assert_eq!(
        integrity_attempt_verdict(3, 3, false, "aaaa", "bbbb"),
        IntegrityAttemptVerdict::FailExhausted
    );
}

#[test]
fn start_self_integrity_absent_is_ok() {
    let dir = setup_start_dir(test_offline_policy());
    // No binary.sha256 → dev mode, no failure
    assert!(!dir.path().join(BINARY_HASH_FILE).exists());
    let result = run_start_init(&args(&["gateway", "start"]), dir.path(), test_pass_reader);
    assert_eq!(result, 0, "start without binary.sha256 must succeed (dev)");
}

#[test]
fn start_self_integrity_valid_hash_succeeds() {
    let dir = setup_start_dir(test_offline_policy());
    let binary_path = std::env::current_exe().unwrap();
    // A build at the same time can replace the program between writing the hash and the check;
    // `integrity_attempt_verdict` judges each try.
    const MAX_ATTEMPTS: u32 = 3;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let hash = crate::release::binary_sha256(&binary_path).unwrap();
        std::fs::write(dir.path().join(BINARY_HASH_FILE), &hash).unwrap();
        let result = run_start_init(&args(&["gateway", "start"]), dir.path(), test_pass_reader);
        let hash_now = crate::release::binary_sha256(&binary_path).unwrap();
        match integrity_attempt_verdict(attempt, MAX_ATTEMPTS, result == 0, &hash, &hash_now) {
            IntegrityAttemptVerdict::Pass => break,
            IntegrityAttemptVerdict::Retry => continue,
            IntegrityAttemptVerdict::FailReal => {
                panic!("start with valid binary hash must succeed (exit {result}, binary stable)")
            }
            IntegrityAttemptVerdict::FailExhausted => panic!(
                "binary kept changing across {MAX_ATTEMPTS} attempts — \
                     environment unstable, failing closed instead of skipping"
            ),
        }
    }
    let audit = load_test_audit(dir.path());
    let started = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "GATEWAY_STARTED")
        .expect("GATEWAY_STARTED event must exist");
    assert!(
        started
            .detail
            .split(' ')
            .any(|field| field == "integrity=verified"),
        "GATEWAY_STARTED detail must contain integrity=verified, got: {}",
        started.detail
    );
}

/// A hash file that does not fit the program, is empty or has a wrong form ends the start with exit
/// 1, and the only new record names the reason; its `policy_hash` is the placeholder
/// (`POLICY_SPEC` §6).
#[test]
fn a_start_with_a_wrong_hash_file_ends_and_books_its_reason() {
    let dir = setup_start_dir(test_offline_policy());
    let home = dir.path();
    for content in ["a".repeat(64), "not-a-hash".to_string(), String::new()] {
        std::fs::write(home.join(BINARY_HASH_FILE), &content).expect("fixture: the hash file");
        let reason = check_self_integrity(home).expect_err("fixture: the file is refused");
        let before = load_test_audit(home).len();

        let code = run_start_init(&args(&["gateway", "start"]), home, test_pass_reader);

        assert_eq!(code, 1, "{content:?}");
        let audit = load_test_audit(home);
        let booked: Vec<[&str; 4]> = audit.records()[before..]
            .iter()
            .map(|r| [&r.event_kind, &r.reason_code, &r.policy_hash, &r.detail].map(String::as_str))
            .collect();
        assert_eq!(
            booked,
            [[
                "SELF_INTEGRITY_FAILED",
                "INTEGRITY_MISMATCH",
                "none",
                &written_here(&reason)
            ]],
            "{content:?}"
        );
    }
}

#[test]
fn check_self_integrity_no_file() {
    let dir = crate::test_support::tempdir().unwrap();
    assert_eq!(check_self_integrity(dir.path()), Ok(false));
}

#[test]
fn check_self_integrity_empty_file_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::write(dir.path().join(BINARY_HASH_FILE), "").unwrap();
    assert_eq!(
        check_self_integrity(dir.path()),
        Err("binary.sha256 is empty".to_string())
    );
}

#[test]
fn check_self_integrity_bad_format_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::write(dir.path().join(BINARY_HASH_FILE), "xyz").unwrap();
    assert_eq!(check_self_integrity(dir.path()), invalid_format(3));
}

/// The refusal of a hash file whose content, `chars` characters long, is no SHA-256 in
/// hex.
fn invalid_format(chars: usize) -> Result<bool, String> {
    Err(format!(
        "binary.sha256 invalid format (expected 64 hex chars, got {chars})"
    ))
}

#[test]
fn check_self_integrity_64_chars_non_hex_fails() {
    // The length is right, but `Z` is no hex digit, so only the second condition refuses.
    let dir = crate::test_support::tempdir().unwrap();
    let non_hex_64 = "Z".repeat(64);
    std::fs::write(dir.path().join(BINARY_HASH_FILE), &non_hex_64).unwrap();
    assert_eq!(check_self_integrity(dir.path()), invalid_format(64));
}

#[test]
fn check_self_integrity_wrong_length_hex_only_fails() {
    // All are hex digits, but there are only 32, so only the first condition refuses.
    let dir = crate::test_support::tempdir().unwrap();
    let hex_only_32 = "0".repeat(32);
    std::fs::write(dir.path().join(BINARY_HASH_FILE), &hex_only_32).unwrap();
    assert_eq!(check_self_integrity(dir.path()), invalid_format(32));
}

#[test]
fn check_self_integrity_unreadable_file_fails() {
    // The hash file exists but can NOT be read (mode 0o000, so EACCES).
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().unwrap();
    let hash_path = dir.path().join(BINARY_HASH_FILE);
    std::fs::write(&hash_path, "some content").unwrap();
    std::fs::set_permissions(&hash_path, std::fs::Permissions::from_mode(0o000)).unwrap();

    let result = check_self_integrity(dir.path());
    // BEFORE the assert, so the directory can be removed also after a red one.
    std::fs::set_permissions(&hash_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let canonical = std::fs::canonicalize(&hash_path).expect("fixture: the hash file");
    assert_eq!(
        result,
        Err(format!(
            "cannot read binary.sha256: open: {} (path: {})",
            std::io::Error::from_raw_os_error(libc::EACCES),
            canonical.display()
        ))
    );
}

#[test]
fn check_self_integrity_wrong_hash_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    std::fs::write(
        dir.path().join(BINARY_HASH_FILE),
        "0000000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    let result = check_self_integrity(dir.path());
    let refused = result.expect_err("another hash must be refused");
    let actual = refused.strip_prefix(
        "binary hash mismatch: expected 0000000000000000000000000000000000000000000000000000000000000000, got ",
    );
    assert!(
        actual.is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())),
        "{refused}"
    );
}

#[test]
fn check_self_integrity_correct_hash_ok() {
    // A build at the same time can replace the program between writing the hash and the check, as
    // in `start_self_integrity_valid_hash_succeeds`.
    let dir = crate::test_support::tempdir().unwrap();
    let binary_path = std::env::current_exe().unwrap();
    const MAX_ATTEMPTS: u32 = 3;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let hash = crate::release::binary_sha256(&binary_path).unwrap();
        std::fs::write(dir.path().join(BINARY_HASH_FILE), &hash).unwrap();
        let res = check_self_integrity(dir.path());
        let hash_now = crate::release::binary_sha256(&binary_path).unwrap();
        match integrity_attempt_verdict(attempt, MAX_ATTEMPTS, res == Ok(true), &hash, &hash_now) {
            IntegrityAttemptVerdict::Pass => break,
            IntegrityAttemptVerdict::Retry => continue,
            IntegrityAttemptVerdict::FailReal => {
                panic!("check_self_integrity must be Ok(true), got {res:?} (binary stable)")
            }
            IntegrityAttemptVerdict::FailExhausted => panic!(
                "binary kept changing across {MAX_ATTEMPTS} attempts — \
                     environment unstable, failing closed instead of skipping"
            ),
        }
    }
}
