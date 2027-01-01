//! `gateway pin` with the built program: the rule for names, the terminal it needs, the lock of the
//! audit, a policy that is not confirmed, and the way up to the egress; also dropping what was
//! typed ahead. Included via `#[path]` in `cli_provider_tests.rs` (`mod pin_cmd`). ⛔ PATH TRAP:
//! `super::` is `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;
use crate::test_support::{open_pty, pending_input, type_at, wait_until};

/// If the entry in the allowlist is missing, `gateway pin` names it and how to get it, with the
/// same line as route and record (`missing_pin_entry_message`), BEFORE it asks for the passphrase.
///
/// Fixture trap: at a terminal a question without input waits. The three "n" are too short for a
/// passphrase, so if it were asked for before, the cell would end with that message and not wait.
#[test]
fn e2e_pin_names_the_way_out_when_the_allowlist_entry_is_missing() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    // Without `add` the allowlist is empty after `init`.

    let (code, _stdout, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["pin", "anthropic"], "n\nn\nn\n");

    assert_eq!(code, 1, "without an entry pin MUST abort: {stderr}");
    assert_eq!(
        stderr,
        "error: no allowlist entry 'allow_anthropic' - add the provider first: gateway add anthropic\n",
        "the message names the missing entry and the way out, as the only line"
    );
}

/// `gateway pin` first checks the name by the rule of `add`, `remove` and the routes for pins
/// (`config.rs::ProviderName`), before it asks for a terminal and takes `gateway.lock`: an invalid
/// name ends with the rule as the only line, also without a terminal.
/// Fixture: the cell holds the lock; if the rule came after it, the command would wait, and the
/// time limit would show that.
#[test]
fn e2e_pin_applies_the_provider_name_rule_before_the_lock() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let _held = super::acquire_gateway_lock_blocking(d).expect("fixture: another holder");
    let rule = crate::config::ProviderName::parse("Bad Name")
        .expect_err("fixture: the name breaks the rule");

    let outcome = crate::cli::test_helpers::run_cli_within(
        d,
        &["pin", "Bad Name"],
        "",
        std::time::Duration::from_secs(30),
    );
    assert_eq!(
        outcome,
        Some((1, String::new(), format!("error: {rule}\n")))
    );
}

/// If somebody else holds the lock of the audit, `gateway pin` ends after the passphrase, before it
/// stops the daemon and before the egress, and says so.
///
/// ⛔ Fixture: the host is under `.test` (RFC 2606), so the command would reach nobody if it went
/// on. At a terminal a question without input waits; the two "n" after the passphrase would end any
/// further question for it.
#[test]
fn e2e_pin_names_an_audit_lock_held_by_another_process() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, mut policy, _a, _b) = apply_add_mutations(d, "anthropic");
    for entry in &mut policy.network.allowlist {
        if entry.id == "allow_anthropic" {
            entry.host = "gateway-pin.invalid.test".to_string();
        }
    }
    write_policy(d, &policy);
    confirm_policy(d);
    let _guard = crate::audit::AuditLock::try_acquire(&d.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the test takes the audit lock first");

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _stdout, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["pin", "anthropic"], &format!("{pass}\nn\nn\n"));

    assert_eq!(code, 1, "a held audit lock stops pin: {stderr}");
    assert!(
        !stderr.contains("will be stopped"),
        "no daemon runs, so none is named: {stderr}"
    );
    assert!(
        stderr.contains(crate::cli::test_helpers::LOCK_HELD_LINES),
        "{stderr}"
    );
}

/// `pin` goes all the way to the egress and fails there: it loads, asks for the passphrase, checks
/// for a daemon, takes the lock of the audit and opens the connection.
///
/// ⛔ The host is under `.test` (RFC 2606, reserved for good) and NEVER resolves, so the cell
/// reaches no other service.
///
/// ⚠ LIMIT: a fetch that succeeds is NOT covered, since it needs a real TLS server.
///
/// Fixture trap: at a terminal a question without input waits. The two "n" after the passphrase
/// would end any further question for it. They do not get to the question about the pin, since
/// `gateway pin` drops what was typed before it.
#[test]
fn e2e_pin_reaches_the_egress_and_fails_cleanly_on_unresolvable_host() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, mut policy, _a, _b) = apply_add_mutations(d, "anthropic");

    // The host never resolves.
    for entry in &mut policy.network.allowlist {
        if entry.id == "allow_anthropic" {
            entry.host = "gateway-pin.invalid.test".to_string();
        }
    }
    write_policy(d, &policy);
    // `pin` only accepts a policy that is confirmed.
    confirm_policy(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _stdout, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["pin", "anthropic"], &format!("{pass}\nn\nn\n"));

    assert_eq!(code, 1, "an unreachable target MUST abort: {stderr}");
    // ⛔ Only `fetch_leaf_fingerprint` has these words, so the command did open the connection and
    // did not end before.
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("error: connection to gateway-pin.invalid.test failed: ")),
        "the message MUST come from the egress path, got: {stderr}"
    );

    // The try is recorded, also if it fails.
    let (audit_after, _key) = load_test_audit(d);
    assert!(
        audit_after
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("NET_EGRESS")),
        "the failed egress MUST be in the audit chain"
    );
    // Every record of the egress names the policy it was made under, which is the confirmed one.
    let confirmed = crate::policy::policy_hash(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
    )
    .expect("can be hashed");
    let egress_hashes: Vec<&str> = audit_after
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("NET_EGRESS"))
        .map(|r| r.policy_hash.as_str())
        .collect();
    assert!(
        egress_hashes.iter().all(|hash| *hash == confirmed),
        "every egress record names the confirmed state: {egress_hashes:?}"
    );
    // Every record of the egress names the operator.
    let operator = format!("uid:{}", crate::cli_util::process_uid());
    let egress_subjects: Vec<&str> = audit_after
        .records()
        .iter()
        .filter(|r| r.event_kind.starts_with("NET_EGRESS"))
        .map(|r| r.subject_id.as_str())
        .collect();
    assert!(
        egress_subjects.iter().all(|subject| *subject == operator),
        "every egress record names the operator {operator}: {egress_subjects:?}"
    );

    // The policy stays as it was.
    let after = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap();
    let reloaded = crate::policy_schema::Policy::parse(&after).unwrap();
    assert_eq!(
        reloaded.unpinned_entries().len(),
        1,
        "after a failed fetch NO pin may be set"
    );
}

/// `gateway pin` compares the policy it has read with the anchor BEFORE it goes to the network. If
/// it is not the one confirmed last, it is exit 1 with the reason and the way out, there is NO
/// `NET_EGRESS` record, so no try to connect, and no `POLICY_UPDATED`, and the file keeps every
/// byte.
///
/// ⛔ Fixture: the host is under `.test` (RFC 2606), so also without the check nobody would be
/// reached; the MISSING record of the egress is what matters. At a terminal a question without
/// input waits; the two "n" after the passphrase would end any further question for it.
#[test]
fn e2e_pin_refuses_an_unanchored_policy_file_before_any_egress() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, mut policy, _a, _b) = apply_add_mutations(d, "anthropic");
    for entry in &mut policy.network.allowlist {
        if entry.id == "allow_anthropic" {
            entry.host = "gateway-pin.invalid.test".to_string();
        }
    }
    write_policy(d, &policy);
    confirm_policy(d);
    let confirmed =
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    let tampered = tamper_policy_file(d);

    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _stdout, stderr) =
        crate::cli::test_helpers::run_cli_pty(d, &["pin", "anthropic"], &format!("{pass}\nn\nn\n"));
    assert_eq!(
        code, 1,
        "a state of the files that is not confirmed MUST be rejected: {stderr}"
    );
    assert!(
        stderr.ends_with(&format!(
            "error: {}\nhint:  run 'gateway policy confirm' first\n",
            anchor_mismatch(&confirmed, &tampered)
        )),
        "the message names the reason of the boundary and the way out: {stderr}"
    );

    let (audit_after, _key) = load_test_audit(d);
    assert!(
        !audit_after
            .records()
            .iter()
            .any(|r| r.event_kind.starts_with("NET_EGRESS")),
        "no attempt to connect for a state that is not confirmed"
    );
    assert!(
        !audit_after
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_UPDATED"),
        "no anchor for the state that is not confirmed"
    );
    assert_eq!(
        std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).unwrap(),
        tampered,
        "the file stays as it was"
    );
}

/// Name and bytes of every entry in the home, sorted.
fn home_bytes(dir: &std::path::Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    crate::test_support::entry_names(dir)
        .into_iter()
        .map(|name| {
            let bytes =
                std::fs::read(dir.join(&name)).expect("fixture: an entry of the home reads");
            (name, bytes)
        })
        .collect()
}

/// Without a terminal `gateway pin` changes nothing: after the rule for names it ends with one line
/// and exit 1, before lock, policy, chain, passphrase and connection, and the home keeps every
/// byte.
///
/// ⛔ Somebody has to compare the fingerprint. A command that takes over what the server sends would
/// make the pin worthless.
///
/// ⚠ Fixture: there is NO provider, so without this check the cell would end at the missing entry
/// of the allowlist and not connect to api.anthropic.com. There is no `gateway.lock` after `init`,
/// so the comparison shows if the lock were taken before.
#[test]
fn e2e_pin_without_a_terminal_changes_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    assert!(
        !d.join("gateway.lock").exists(),
        "fixture: no gateway.lock after init"
    );
    let before = home_bytes(d);

    let (code, stdout, stderr) = crate::cli::test_helpers::run_cli(d, &["pin", "anthropic"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (
            1,
            "",
            "error: gateway pin requires a terminal to confirm the fingerprint\n"
        )
    );
    assert_eq!(home_bytes(d), before, "the home must stay byte-equal");
}

/// `gateway pin <provider> --confirm` gives only the usage line and exit 1, and the home keeps
/// every byte: there is no way to enter the fetched value without the question.
///
/// ⚠ Fixture: there is NO provider, so a command that took the flag would end at the missing entry
/// of the allowlist and not connect.
#[test]
fn e2e_pin_with_confirm_is_a_grammar_error_that_touches_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let before = home_bytes(d);

    let (code, stdout, stderr) =
        crate::cli::test_helpers::run_cli(d, &["pin", "anthropic", "--confirm"], "");

    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (1, "", "usage: gateway pin <provider> [--replace]\n")
    );
    assert_eq!(home_bytes(d), before, "the home must stay byte-equal");
}

/// `discard_typed_ahead` drops a line that is waiting at the terminal, so an answer typed ahead
/// answers no later question.
/// Fixture trap: the line does not get from the master to the slave at once, so the cell waits
/// until it is there (`FIONREAD`), up to a time limit.
#[test]
fn discard_typed_ahead_drops_a_line_typed_before_the_question() {
    use std::os::fd::AsRawFd;

    let (master, slave) = open_pty();
    type_at(&master, b"y\n");
    wait_until("the line reaches the input of the slave", || {
        pending_input(&slave) == 2
    });

    super::discard_typed_ahead(slave.as_raw_fd()).expect("the pending line is discarded");

    assert_eq!(
        pending_input(&slave),
        0,
        "no line is left to answer a question"
    );
}

/// `discard_typed_ahead` also drops what is there without an Enter: a "y" typed ahead with the
/// Enter only after the question gives an empty answer and no consent.
/// Fixture trap: in line mode `FIONREAD` at the slave counts only whole lines; the "y" is there
/// once the master has its echo.
#[test]
fn discard_typed_ahead_drops_a_partial_line_typed_before_the_question() {
    use std::os::fd::AsRawFd;

    let (master, slave) = open_pty();
    type_at(&master, b"y");
    wait_until("the echo of the partial line reaches the master", || {
        pending_input(&master) == 1
    });
    assert_eq!(
        pending_input(&slave),
        0,
        "fixture: in line mode the partial line is not yet readable"
    );

    super::discard_typed_ahead(slave.as_raw_fd()).expect("the pending input is discarded");

    type_at(&master, b"\n");
    wait_until("the Enter reaches the input of the slave", || {
        pending_input(&slave) != 0
    });
    assert_eq!(
        pending_input(&slave),
        1,
        "only the Enter typed after the question is left"
    );
}

/// If `fd` is no terminal, `discard_typed_ahead` fails, and `gateway pin` ends without a pin.
#[test]
fn discard_typed_ahead_fails_on_a_descriptor_that_is_no_terminal() {
    use std::os::fd::AsRawFd;

    let file = tempfile::tempfile().expect("fixture: a regular file");
    let err =
        super::discard_typed_ahead(file.as_raw_fd()).expect_err("a regular file is no terminal");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTTY), "{err}");
}
