//! The activation in the start (I10) and what is next to it: an overtaken activation is rejected
//! and recorded, `anchor_and_save` saves nothing by halves, `operator_agrees_at` agrees to exactly
//! four answers; a rejected start is recorded, a fault is not.
//! Included via `#[path]` in `cli_tests.rs` (`mod boot_activation`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;

/// If an event next to the activation rotates at the cap in I10, and the merge of that rotation
/// meets a foreign anchor for another policy that came to the disk after the check in I5, the start
/// is rejected as at the save in I11: it drops its records, records the rejection behind the
/// foreign anchor and ends with exit 1. No rotation takes place.
///
/// ⛔ FIXTURE TRAP: the policy has an allowlist entry without a pin; only the event about that is
/// not exempt from the cap and rotates. The record of the start and the anchor are exempt and never
/// rotate.
#[test]
fn boot_i10_emission_refuses_an_activation_its_cap_rotation_finds_overtaken() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let archive_dir = dir.path().join("audit-archive");
    let json = test_online_policy();
    let policy =
        crate::policy_schema::Policy::parse(&json).expect("fixture: the online policy parses");
    assert!(
        !policy.unpinned_entries().is_empty(),
        "fixture: the activation books an unpinned entry behind its anchor"
    );
    let checked = crate::test_support::checked_policy(&policy);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(&json, &mut audit, "uid:9999")
        .expect("fixture: the policy confirmed before the start");
    audit.save_to_file(&path).expect("fixture: save");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &TEST_CHAIN_KEY)
        .expect("fixture: load the foreign chain");
    crate::cli_util::anchor_policy(
        &policy_confirmed_in_the_start_window(),
        &mut foreign,
        "uid:9998",
    )
    .expect("fixture: the other confirmation");
    foreign
        .save_to_file(&path)
        .expect("fixture: save the other confirmation");
    audit.set_rotation_ctx(path.clone(), archive_dir.clone());
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    #[cfg(feature = "mock-connector")]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
        &crate::config::GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: Vec::new(),
        },
        false,
        false,
    );
    #[cfg(not(feature = "mock-connector"))]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
    );

    assert_eq!(result.err(), Some(1));
    assert_overtaken_start_booked(&path, &audit);
    assert!(!archive_dir.exists(), "no rotation takes place");
}

/// Like `boot_i10_emission_refuses_an_activation_its_cap_rotation_finds_overtaken`, but caused by
/// the record of a mock provider: if it rotates at the cap and finds the activation overtaken, the
/// start is rejected too.
///
/// ⛔ FIXTURE TRAP: the offline policy has no allowlist entry, so the activation does not rotate;
/// only `MOCK_PROVIDER_ACTIVE` is not exempt from the cap.
#[cfg(feature = "mock-connector")]
#[test]
fn boot_i10_emission_refuses_a_start_its_mock_record_rotation_finds_overtaken() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let archive_dir = dir.path().join("audit-archive");
    let policy = crate::policy_schema::Policy::parse(test_offline_policy())
        .expect("fixture: the offline policy parses");
    assert!(
        policy.unpinned_entries().is_empty(),
        "fixture: the activation books no companion event"
    );
    let checked = crate::test_support::checked_policy(&policy);
    let config = crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![crate::config::ProviderDescriptor {
            name: "test-mock".to_string(),
            host: "mock.local".to_string(),
            port: 443,
            meta: crate::config::ProviderMeta {
                api_version: "2026-10-21".to_string(),
                content_type: "application/json".to_string(),
                api_path: "/v1/mock".to_string(),
                auth_header_name: "x-api-key".to_string(),
                auth_header_prefix: String::new(),
                version_header_name: "anthropic-version".to_string(),
                model_field_name: "model".to_string(),
            },
            mock: Some(crate::config::MockConfig {
                mode: crate::config::MockMode::Ok,
                status_code: 200,
                latency_ms: 0,
            }),
        }],
    };
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut audit, "uid:9999")
        .expect("fixture: the policy confirmed before the start");
    audit.save_to_file(&path).expect("fixture: save");
    let mut foreign = KeyedChain::load_without_tail_anchor(&path, &TEST_CHAIN_KEY)
        .expect("fixture: load the foreign chain");
    crate::cli_util::anchor_policy(
        &policy_confirmed_in_the_start_window(),
        &mut foreign,
        "uid:9998",
    )
    .expect("fixture: the other confirmation");
    foreign
        .save_to_file(&path)
        .expect("fixture: save the other confirmation");
    audit.set_rotation_ctx(path.clone(), archive_dir.clone());
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
        &config,
        true,
        true,
    );

    assert_eq!(result.err(), Some(1));
    assert_overtaken_start_booked(&path, &audit);
    assert!(!archive_dir.exists(), "no rotation takes place");
}

/// If an event next to the activation fails in I10 for another reason than a foreign anchor (at the
/// cap under `Stop`), the start ends with the message of the append and exit 1; it records no
/// rejection, and the disk stays as it was.
#[test]
fn boot_i10_emission_ends_without_a_booking_when_a_companion_event_fails() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let json = test_online_policy();
    let policy =
        crate::policy_schema::Policy::parse(&json).expect("fixture: the online policy parses");
    assert!(
        !policy.unpinned_entries().is_empty(),
        "fixture: the activation books an unpinned entry behind its anchor"
    );
    let checked = crate::test_support::checked_policy(&policy);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(&json, &mut audit, "uid:9999")
        .expect("fixture: the policy confirmed before the start");
    audit.save_to_file(&path).expect("fixture: save");
    let disk_before = std::fs::read(&path).expect("fixture: read the disk");
    audit.set_cap_regime(crate::audit::AuditCapRegime::Stop);
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    #[cfg(feature = "mock-connector")]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
        &crate::config::GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: Vec::new(),
        },
        false,
        false,
    );
    #[cfg(not(feature = "mock-connector"))]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
    );

    assert_eq!(result.err(), Some(1));
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        disk_before,
        "nothing is booked or saved"
    );
}

/// If the load under the lock dropped the last line of the chain, `anchor_and_save` appends a note
/// about its bytes when it saves, and the line is gone.
///
/// ⛔ FIXTURE TRAP: the chain has an anchor before; an empty one does not load under the lock (tail
/// anchor).
#[test]
fn anchor_and_save_books_a_line_the_load_discarded() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let json = test_online_policy();
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut chain, "uid:9999")
        .expect("fixture: a policy confirmed before");
    chain.save_to_file(&path).expect("fixture: save");
    let mut bytes = std::fs::read(&path).expect("fixture: read the disk");
    bytes.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &bytes).expect("fixture: a line that is no record");
    let mut lock = AuditLock::acquire_blocking(&path).expect("fixture: audit lock");
    let mut audit = lock
        .load(&TEST_CHAIN_KEY)
        .expect("fixture: load under the lock");
    let loaded = audit.records().len();

    let (code, lines) =
        crate::report::capture_direct(|| anchor_and_save(&mut audit, &path, &json, false));

    assert_eq!(code, 0, "{lines:?}");
    let disk = crate::audit::AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY))
        .expect("the chain loads");
    let last = disk.records().last().expect("the chain carries a record");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.reason_code.as_str(),
            last.detail.clone()
        ),
        (
            "AUDIT_FILE_RESTORED",
            "AUDIT_REST_DISCARDED",
            format!("on_disk:{loaded};saved:{loaded};rest_bytes:8")
        ),
        "the save books the discarded line"
    );
    assert!(
        !std::fs::read(&path)
            .expect("read the disk")
            .windows(b"garbage".len())
            .any(|window| window == b"garbage"),
        "the discarded line is gone"
    );
}

/// If an event next to the activation fails at the cap during a confirmation, `anchor_and_save`
/// ends with exit 1 and the reason and does not save: half of the activation is only in the chain
/// in memory, and the disk stays as it was.
///
/// ⛔ FIXTURE TRAP: the policy has an allowlist entry without a pin; the anchor is exempt from the
/// cap and succeeds, and only the event about the entry fails. The chain has an anchor before; an
/// empty one does not load under the lock (tail anchor).
#[test]
fn anchor_and_save_saves_nothing_when_a_companion_event_fails() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let json = test_online_policy();
    let policy =
        crate::policy_schema::Policy::parse(&json).expect("fixture: the online policy parses");
    assert!(
        !policy.unpinned_entries().is_empty(),
        "fixture: the activation books an unpinned entry behind its anchor"
    );
    let mut chain = KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut chain, "uid:9999")
        .expect("fixture: a policy confirmed before");
    chain.save_to_file(&path).expect("fixture: save");
    let disk_before = std::fs::read(&path).expect("fixture: read the disk");
    let mut lock = AuditLock::acquire_blocking(&path).expect("fixture: audit lock");
    let mut audit = lock
        .load(&TEST_CHAIN_KEY)
        .expect("fixture: load under the lock");
    let loaded = audit.records().len();
    audit.set_total_bytes_for_test(crate::audit::AUDIT_NORMAL_CAP_BYTES);

    let (code, lines) =
        crate::report::capture_direct(|| anchor_and_save(&mut audit, &path, &json, false));

    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(
        lines.last(),
        Some(&(
            crate::report::Stream::Stderr,
            "error: cannot anchor policy: audit runtime cap reached, run 'gateway audit rotate'"
                .to_string()
        )),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|(_, line)| line.starts_with("policy confirmed")),
        "{lines:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        disk_before,
        "nothing is saved"
    );
    let added: Vec<&str> = audit.records()[loaded..]
        .iter()
        .map(|r| r.event_kind.as_str())
        .collect();
    assert_eq!(
        added,
        ["POLICY_ACTIVATED"],
        "the half activation stays in memory"
    );
}

/// A reader that ends with a read error.
struct FailingTerminal;

impl std::io::Read for FailingTerminal {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("fixture: the terminal fails"))
    }
}

/// The answer "y" without a line end, then a read error.
fn yes_then_read_error() -> std::io::Chain<&'static [u8], FailingTerminal> {
    std::io::Read::chain(&b"y"[..], FailingTerminal)
}

/// A read error after the answer "y" is a no: `operator_agrees_at` does not agree and prints only
/// that it aborts.
///
/// ⛔ FIXTURE TRAP: the reader gives the "y" first and then the error; only so the cell tells the
/// error from the answer. The check of the fixture reads one byte at a time, as the function does.
#[test]
fn operator_agrees_at_refuses_on_a_read_error_after_a_yes() {
    let mut probe = yes_then_read_error();
    let mut byte = [0u8; 1];
    let first = std::io::Read::read(&mut probe, &mut byte).map(|n| (n, byte[0]));
    let second = std::io::Read::read(&mut probe, &mut byte);
    assert!(
        matches!(first, Ok((1, b'y'))) && second.is_err(),
        "FIXTURE CHECKS ITSELF: the reader yields the y, then the error: {first:?} {second:?}"
    );

    let (agrees, lines) = crate::report::capture_direct(|| {
        operator_agrees_at(
            Some(&mut yes_then_read_error()),
            false,
            "cmd",
            "Q? ",
            "aborted — test",
        )
    });

    assert!(!agrees);
    assert_eq!(
        lines,
        [(crate::report::Stream::Stderr, "aborted — test".to_string())]
    );
}

/// Exactly the answers y, Y, yes and YES agree, without a message; every other one, also `Yes`,
/// Enter alone and an empty input, is a no with the line that it aborts.
#[test]
fn operator_agrees_at_agrees_on_exactly_four_answers() {
    for (answer, expected) in [
        ("y\n", true),
        ("Y\n", true),
        ("yes\n", true),
        ("YES\n", true),
        ("n\n", false),
        ("\n", false),
        ("", false),
        ("Yes\n", false),
    ] {
        let (agrees, lines) = crate::report::capture_direct(|| {
            operator_agrees_at(
                Some(&mut answer.as_bytes()),
                false,
                "cmd",
                "Q? ",
                "aborted — test",
            )
        });
        let refused = vec![(crate::report::Stream::Stderr, "aborted — test".to_string())];
        assert_eq!(agrees, expected, "answer {answer:?}");
        assert_eq!(
            lines,
            if expected { Vec::new() } else { refused },
            "answer {answer:?}"
        );
    }
}

/// An answer over the cap for a line never agrees: `y` with 4,096 spaces is 4,097 bytes and is a no
/// with the line that it aborts; with 4,095 spaces it is 4,096 bytes and agrees.
#[test]
fn operator_agrees_at_refuses_an_answer_over_the_limit() {
    for (spaces, expected) in [(4095, true), (4096, false)] {
        let answer = format!("y{}\n", " ".repeat(spaces));
        let (agrees, lines) = crate::report::capture_direct(|| {
            operator_agrees_at(
                Some(&mut answer.as_bytes()),
                false,
                "cmd",
                "Q? ",
                "aborted — test",
            )
        });
        let refused = vec![(crate::report::Stream::Stderr, "aborted — test".to_string())];
        assert_eq!(agrees, expected, "answer of {} bytes", spaces + 1);
        assert_eq!(
            lines,
            if expected { Vec::new() } else { refused },
            "answer of {} bytes",
            spaces + 1
        );
    }
}

/// With `--confirm`, `operator_agrees_at` agrees without reading from the terminal; without the
/// flag and without a terminal it refuses and asks for the flag.
///
/// ⛔ FIXTURE TRAP: the reader has to show that it was read; a slice gets shorter then. A reader
/// that only fails would not reveal a read whose result is dropped.
#[test]
fn operator_agrees_at_needs_the_flag_or_a_terminal() {
    let mut terminal: &[u8] = b"n\n";
    let (agrees, lines) = crate::report::capture_direct(|| {
        operator_agrees_at(Some(&mut terminal), true, "cmd", "Q? ", "aborted — test")
    });
    assert!(agrees);
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(terminal, b"n\n", "the terminal stays unread");

    let (agrees, lines) = crate::report::capture_direct(|| {
        operator_agrees_at(None, false, "cmd", "Q? ", "aborted — test")
    });
    assert!(!agrees);
    assert_eq!(
        lines,
        [(
            crate::report::Stream::Stderr,
            "error: cmd requires --confirm flag in non-interactive mode".to_string()
        )]
    );
}

/// The start prints one line for each destination with addresses that are not public, to the sink
/// of its chain.
#[test]
fn boot_i10_emission_shows_each_entry_with_non_public_ips() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join(AUDIT_FILE);
    let json = confirm_policy_json(|v| {
        v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["10.0.0.1"]);
    });
    let checked =
        crate::policy_schema::Policy::parse_checked(&json).expect("fixture: the policy loads");
    let (sink, lines) = crate::report::collector();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    audit.set_output(sink);

    #[cfg(feature = "mock-connector")]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
        &crate::config::GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: Vec::new(),
        },
        false,
        false,
    );
    #[cfg(not(feature = "mock-connector"))]
    let result = boot_i10_emission(
        &mut audit,
        &path,
        &KillSwitch::new(),
        "0000000000000000",
        true,
        &SelfIntegrity::Skipped,
        &checked,
    );

    assert_eq!(result.err(), None, "the start emits its records");
    assert_eq!(
        *lines.lock().expect("fixture: collector lock"),
        [(
            crate::report::Stream::Stderr,
            "info: dst_test (api.example.com) has non-public IPs: pin:10.0.0.1".to_string()
        )]
    );
}

/// An error of TOML in `config.toml` is ONE line in every command that loads the config, after
/// `config parse:` for `list` and after `config: config parse:` for `add`, `remove` and `start`. It
/// contains no line of the source and no line break, not even as `0x0a`; exit 1.
#[test]
fn e2e_commands_print_a_toml_parse_error_on_one_line() {
    const MARKER: &str = "marker-old-form";
    let toml =
        format!("[[providers]]\nname = \"anthropic\"\nbase_url = \"https://{MARKER}.example\"\n");
    let line = crate::test_support::toml_parse_error_line(&toml);
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init must succeed; stderr: {stderr}");
    std::fs::write(home.join(CONFIG_FILE), &toml).expect("fixture: write config");

    let check = |what: &str, (code, _, stderr): (i32, String, String), want: String| {
        assert_eq!(code, 1, "{what}: {stderr}");
        assert!(
            stderr.lines().any(|l| l == want),
            "{what}: the one line must be printed: {stderr}"
        );
        assert!(
            !stderr.contains("0x0a") && !stderr.contains(MARKER),
            "{what}: no source line, no line break: {stderr}"
        );
    };
    check(
        "list",
        run_cli(home, &["list"], ""),
        format!("error: config parse: {line}"),
    );
    check(
        "add",
        run_cli(home, &["add", "anthropic", "--confirm"], ""),
        format!("error: config: config parse: {line}"),
    );
    check(
        "remove",
        run_cli(home, &["remove", "anthropic", "--confirm"], ""),
        format!("error: config: config parse: {line}"),
    );
    check(
        "start",
        start_within_deadline(home),
        format!("error: config: config parse: {line}"),
    );
}

/// Only `NoAnchor` and `AnchorMismatch` count as a state that is not confirmed, which is a
/// rejection that is recorded. A hash that cannot be computed, an anchor that cannot be read, a
/// confirmed state that is invalid and an anchor that cannot be written are faults without a
/// record.
#[test]
fn only_a_missing_or_other_anchor_is_an_unconfirmed_source() {
    use crate::cli_util::PolicyActivationError as E;
    let invalid = match crate::policy_schema::Policy::parse("{}") {
        Err(e) => e,
        Ok(_) => panic!("fixture: an empty object is no policy"),
    };
    for (error, unconfirmed) in [
        (E::NoAnchor, true),
        (
            E::AnchorMismatch {
                anchor: "a".into(),
                actual: "b".into(),
            },
            true,
        ),
        (E::Hash("h".into()), false),
        (E::AnchorUnreadable("u".into()), false),
        (E::Invalid(invalid), false),
        (E::Audit(crate::audit::AuditError::RuntimeCapReached), false),
    ] {
        assert_eq!(error.is_unconfirmed_source(), unconfirmed, "{error:?}");
    }
}

/// A policy whose hash cannot be computed (no JSON) is not rejected as a state that is not
/// confirmed: the start ends with the message of the check and records nothing, so the chain keeps
/// every byte.
#[test]
fn e2e_start_does_not_book_a_policy_file_it_cannot_hash() {
    let policy = online_start_policy(false);
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    seed_anchored_start_home(home, &policy, Some(&anthropic_start_config(443)));
    std::fs::write(home.join(POLICY_FILE), "{").expect("fixture: a policy file that is no JSON");
    let chain_before = std::fs::read_to_string(home.join(AUDIT_FILE)).expect("fixture: audit.json");

    let (code, _, stderr) = start_within_deadline(home);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr
            .lines()
            .any(|l| l.starts_with("error: policy invalid (not canonicalizable): ")),
        "anti-vacuity: the hash step refused the start: {stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(home.join(AUDIT_FILE)).expect("audit.json"),
        chain_before,
        "no record for a policy file whose hash cannot be computed"
    );
}

/// If the rejection of a start cannot be saved, a line names the lost trace instead of hiding it;
/// the record is in memory.
///
/// ⛔ FIXTURE TRAP: the path is below a plain FILE, so the lock fails already, whether directories
/// would be created or not.
#[test]
fn book_boot_refusal_names_a_failed_persist() {
    let dir = crate::test_support::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"").expect("fixture: a plain file");
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let event = start_rejected_event(
        AuditReason::ConfigPolicyMismatch,
        crate::audit::POLICY_HASH_NONE,
        "detail",
    );

    let lines = book_boot_refusal(&mut audit, &blocker.join(AUDIT_FILE), &event);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("CRITICAL: error exit: "), "{lines:?}");
    assert_eq!(
        audit
            .records()
            .iter()
            .map(|r| r.event_kind.as_str())
            .collect::<Vec<_>>(),
        ["GATEWAY_START_REJECTED"],
        "the record stands in memory"
    );
}

/// If the rejection of a start cannot be appended, since the chain is at its absolute limit, a line
/// names the lost trace; the save runs all the same and saves what is in memory already.
#[test]
fn book_boot_refusal_names_a_failed_append() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(AUDIT_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    append_boot_started(&mut audit);
    audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let event = start_rejected_event(
        AuditReason::ConfigPolicyMismatch,
        crate::audit::POLICY_HASH_NONE,
        "detail",
    );

    let lines = book_boot_refusal(&mut audit, &path, &event);
    assert_eq!(
        lines,
        [format!(
            "CRITICAL: cannot append GATEWAY_START_REJECTED: {}",
            crate::sanitize::sanitize_cli_echo(
                &crate::audit::AuditError::RuntimeCapReached.to_string()
            )
        )],
        "exactly the append loss; the persist succeeds"
    );
    let kinds = |store: &AuditStore| -> Vec<String> {
        store
            .records()
            .iter()
            .map(|r| r.event_kind.clone())
            .collect()
    };
    assert_eq!(
        kinds(&audit),
        ["GATEWAY_STARTED"],
        "no record past the terminal reserve"
    );
    let saved =
        AuditStore::load_from_file(&path, Some(&TEST_CHAIN_KEY)).expect("the saved chain loads");
    assert_eq!(
        kinds(&saved),
        ["GATEWAY_STARTED"],
        "the persist ran and saved what stands in memory"
    );
}
