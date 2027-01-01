//! The writing core with a change of `door`: order, anchor, backups and rollback; also `door on`
//! with the built program if a save fails.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod door_core`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// A home right after `init`, its chain with the key, and the proof for its policy.
fn door_core_home() -> (
    tempfile::TempDir,
    crate::audit::KeyedChain,
    crate::cli_util::AnchoredPolicySource,
) {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    run_init(dir.path());
    let audit = loaded_audit_with_key(dir.path());
    let json = std::fs::read_to_string(dir.path().join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let source = crate::cli_util::verify_policy_anchor(&json, &audit)
        .expect("fixture: the state of init is anchored");
    (dir, audit, source)
}

/// Config and policy after `door on --port 18080`: the port is in the config, and a check value is
/// in the policy.
fn door_opened(dir: &std::path::Path) -> (String, crate::policy::HashedPolicyJson<'static>) {
    let mut config =
        crate::config::load(&dir.join(crate::cli_util::CONFIG_FILE)).expect("fixture: config.toml");
    config.door_port = std::num::NonZeroU16::new(18080);
    let json = std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let mut policy = crate::policy_schema::Policy::parse(&json).expect("fixture: the policy loads");
    policy.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: "a".repeat(64),
    });
    (
        crate::config::to_toml(&config),
        crate::policy::HashedPolicyJson::of(
            serde_json::to_string_pretty(&policy).expect("fixture: the policy serializes"),
        )
        .expect("fixture: the policy hashes"),
    )
}

/// The plan from config, policy, order and record, made with `read_limits::plan` like every
/// plan.
fn planned_change(
    config_toml: Option<String>,
    policy: crate::policy::HashedPolicyJson<'static>,
    order: super::WriteOrder,
    record: super::ChangeRecord,
) -> super::PolicyChange {
    match super::read_limits::plan(config_toml, Some(policy), order, record) {
        Ok(change) => change,
        Err(e) => panic!("fixture: the plan holds the read limit: {e}"),
    }
}

/// The change of `door on --port 18080` in the order `order`.
fn door_change(dir: &std::path::Path, order: super::WriteOrder) -> super::PolicyChange {
    let (config_toml, policy) = door_opened(dir);
    planned_change(
        Some(config_toml),
        policy,
        order,
        super::ChangeRecord::of_resource("gateway.door", "door_opened=18080".to_string(), "door"),
    )
}

/// A change of only the policy, as `door new-token` makes it.
fn door_policy_only_change(dir: &std::path::Path) -> super::PolicyChange {
    let (_, policy) = door_opened(dir);
    planned_change(
        None,
        policy,
        super::WriteOrder::PolicyLast,
        super::ChangeRecord::of_resource("gateway.door", "door_token_renewed".to_string(), "door"),
    )
}

/// The policy in a change of the door, which every such change has.
fn changed_policy(change: &super::PolicyChange) -> &crate::policy::HashedPolicyJson<'static> {
    change.policy().expect("fixture: the policy changes")
}

/// Config and policy of a home as bytes.
fn door_files(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(dir.join(crate::cli_util::CONFIG_FILE)).expect("config.toml"),
        std::fs::read(dir.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
    )
}

/// Whether a backup is in the home.
fn a_backup_remains(dir: &std::path::Path) -> bool {
    dir.join("config.toml.bak").exists() || dir.join("policy.json.bak").exists()
}

/// A write that must not be called.
fn no_write(_: &std::path::Path, _: &[u8]) -> Result<(), crate::persist::WriteError> {
    panic!("no file may be written")
}

/// A save that must not be called.
fn no_save(_: &mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError> {
    panic!("nothing may be saved")
}

/// The core writes config and policy in the order of the change, anchors the written policy with
/// the action, the detail and the resource of the operation, and removes its backups.
#[test]
fn the_door_core_writes_in_its_order_anchors_the_written_policy_and_drops_its_backups() {
    use super::WriteOrder as WO;
    for (order, first, second) in [
        (
            WO::PolicyLast,
            crate::cli_util::CONFIG_FILE,
            crate::cli_util::POLICY_FILE,
        ),
        (
            WO::PolicyFirst,
            crate::cli_util::POLICY_FILE,
            crate::cli_util::CONFIG_FILE,
        ),
    ] {
        let (dir, mut audit, source) = door_core_home();
        let d = dir.path();
        let change = door_change(d, order);
        let records_before = audit.len();
        let written = std::cell::RefCell::new(Vec::new());

        let outcome = super::policy_change_write(
            d,
            &change,
            super::SecretStep::Keep,
            source.with_chain(&mut audit),
            cli_writer(),
            |path: &std::path::Path, bytes: &[u8]| {
                written.borrow_mut().push(path.to_path_buf());
                crate::persist::atomic_write(path, bytes)
            },
            super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
        );
        match outcome {
            Ok(done) => assert!(
                done.warnings.is_empty(),
                "{first} first: the save must complete"
            ),
            Err(failed) => panic!("{first} first: {}", failed.message()),
        }
        assert_eq!(*written.borrow(), [d.join(first), d.join(second)]);
        let config_toml = change.config_toml().expect("fixture: the config changes");
        assert_eq!(
            door_files(d),
            (
                config_toml.as_bytes().to_vec(),
                changed_policy(&change).json().as_bytes().to_vec()
            ),
            "{first} first"
        );
        assert!(!a_backup_remains(d), "{first} first");
        let (disk, _) = load_test_audit(d);
        let anchor = disk.records().last().expect("the chain carries records");
        assert_eq!(
            (
                anchor.event_kind.as_str(),
                anchor.policy_hash.as_str(),
                anchor.subject_id.as_str(),
                anchor.action.as_str(),
                anchor.decision.as_str(),
                anchor.reason_code.as_str(),
                anchor.detail.as_str(),
                anchor.resource_ref.as_str(),
                anchor.provider.as_str(),
            ),
            (
                "POLICY_UPDATED",
                changed_policy(&change).hash(),
                "uid:test",
                "gateway.door",
                "allow",
                "CLI_UPDATE",
                "door_opened=18080",
                "door",
                "",
            ),
            "{first} first"
        );
        assert_eq!(
            (
                anchor.provider_model_id.as_str(),
                anchor.token_in,
                anchor.token_out,
                anchor.token_total,
                anchor.tls_info.is_none(),
            ),
            ("", 0, 0, 0, true),
            "{first} first"
        );
        assert_eq!(
            disk.records().len(),
            records_before + 1,
            "{first} first: exactly the anchor"
        );
    }
}

/// If the chain has confirmed another policy since the proof was made, the core refuses before any
/// backup and any write, without a record.
#[test]
fn the_door_core_refuses_a_moved_anchor_before_any_file() {
    let (dir, mut audit, source) = door_core_home();
    let d = dir.path();
    let change = door_change(d, super::WriteOrder::PolicyLast);
    let base = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
    )
    .expect("fixture: the policy loads");
    anchor_a_different_policy(&base, &mut audit);
    let before = door_files(d);
    let records_before = audit.len();

    let failed = match super::policy_change_write(
        d,
        &change,
        super::SecretStep::Keep,
        source.with_chain(&mut audit),
        cli_writer(),
        no_write,
        no_save,
    ) {
        Ok(_) => panic!("a moved anchor must be refused"),
        Err(failed) => failed,
    };
    assert_eq!(failed.stage, super::ChangeWriteStage::AnchorCheck);
    assert_eq!(failed.message(), moved_anchor_refusal(d, &base));
    assert_eq!(audit.len(), records_before);
    assert_eq!(door_files(d), before);
    assert!(!a_backup_remains(d));
}

/// If a backup fails, the core ends before any write, and the backup of the config that was made
/// before is removed.
#[test]
fn the_door_core_stops_before_any_change_when_a_backup_fails() {
    use super::ChangeWriteStage as WS;
    for (blocked, stage) in [
        (crate::cli_util::CONFIG_FILE, WS::BackupConfig),
        (crate::cli_util::POLICY_FILE, WS::BackupPolicy),
    ] {
        let (dir, mut audit, source) = door_core_home();
        let d = dir.path();
        let change = door_change(d, super::WriteOrder::PolicyLast);
        let before = door_files(d);
        let records_before = audit.len();
        std::fs::create_dir(d.join(format!("{blocked}.bak")))
            .expect("fixture: the backup path as a directory");

        let failed = match super::policy_change_write(
            d,
            &change,
            super::SecretStep::Keep,
            source.with_chain(&mut audit),
            cli_writer(),
            no_write,
            no_save,
        ) {
            Ok(_) => panic!("{blocked}: the backup must fail"),
            Err(failed) => failed,
        };
        assert_eq!(failed.stage, stage, "{blocked}");
        assert_eq!(failed.rollback_reason(), None, "{blocked}");
        assert_eq!(door_files(d), before, "{blocked}");
        assert_eq!(audit.len(), records_before, "{blocked}");
        assert!(
            !d.join("config.toml.bak").is_file() && !d.join("policy.json.bak").is_file(),
            "{blocked}: no backup file is left"
        );
    }
}

/// If a write fails, the core restores exactly the files that it began to write, removes every
/// backup and records `PROVIDER_ROLLBACK` with the reason of the step, the detail of the operation,
/// the resource and no provider. A file that it did not touch stays as somebody else has written it
/// meanwhile. A write that replaced the file and failed only after that has begun too.
///
/// Fixture trap: the write itself changes the file that is not touched before it fails, or
/// restoring the touched files would look the same as restoring all of the plan.
#[test]
fn the_door_core_rolls_back_exactly_the_files_it_began_to_write() {
    use super::{WriteOrder as WO, WrittenStage as WR};
    const FOREIGN: &[u8] = b"written by another hand";
    let (config_file, policy_file) = (crate::cli_util::CONFIG_FILE, crate::cli_util::POLICY_FILE);
    for (order, failing, untouched, replaced, stage, reason) in [
        (
            WO::PolicyLast,
            config_file,
            Some(policy_file),
            false,
            WR::WriteConfig,
            "CONFIG_WRITE_FAILED",
        ),
        (
            WO::PolicyLast,
            policy_file,
            None,
            false,
            WR::WritePolicy,
            "POLICY_WRITE_FAILED",
        ),
        (
            WO::PolicyFirst,
            policy_file,
            Some(config_file),
            false,
            WR::WritePolicy,
            "POLICY_WRITE_FAILED",
        ),
        (
            WO::PolicyFirst,
            config_file,
            None,
            false,
            WR::WriteConfig,
            "CONFIG_WRITE_FAILED",
        ),
        (
            WO::PolicyLast,
            policy_file,
            None,
            true,
            WR::WritePolicy,
            "POLICY_WRITE_FAILED",
        ),
        (
            WO::PolicyFirst,
            config_file,
            None,
            true,
            WR::WriteConfig,
            "CONFIG_WRITE_FAILED",
        ),
    ] {
        let (dir, mut audit, source) = door_core_home();
        let d = dir.path();
        let change = door_change(d, order);
        let (config_before, policy_before) = door_files(d);
        let records_before = audit.len();

        let failed = match super::policy_change_write(
            d,
            &change,
            super::SecretStep::Keep,
            source.with_chain(&mut audit),
            cli_writer(),
            |path: &std::path::Path, bytes: &[u8]| {
                if path == d.join(failing) {
                    if let Some(other) = untouched {
                        std::fs::write(d.join(other), FOREIGN)
                            .expect("fixture: another hand writes");
                    }
                    if replaced {
                        crate::persist::atomic_write(path, bytes)
                            .expect("fixture: the write replaces the file");
                        return Err(crate::persist::WriteError::Replaced(std::io::Error::other(
                            "injected",
                        )));
                    }
                    return Err(crate::persist::WriteError::Unchanged(
                        std::io::Error::other("injected"),
                    ));
                }
                crate::persist::atomic_write(path, bytes)
            },
            super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
        ) {
            Ok(_) => panic!("{failing}: the write must fail"),
            Err(failed) => failed,
        };
        let case = format!("{failing}, replaced {replaced}");
        assert_eq!(
            failed.stage,
            super::ChangeWriteStage::Written(stage),
            "{case}"
        );
        assert_eq!(failed.rollback_reason(), Some(reason), "{case}");
        let expected = match untouched {
            Some(other) if other == config_file => (FOREIGN.to_vec(), policy_before),
            Some(_) => (config_before, FOREIGN.to_vec()),
            None => (config_before, policy_before),
        };
        assert_eq!(door_files(d), expected, "{case}");
        assert!(!a_backup_remains(d), "{case}");
        let (disk, _) = load_test_audit(d);
        assert_eq!(
            disk.records().len(),
            records_before + 1,
            "{case}: exactly the rollback record"
        );
        let rollback = disk.records().last().expect("the chain carries records");
        assert_eq!(
            (
                rollback.event_kind.as_str(),
                rollback.policy_hash.as_str(),
                rollback.subject_id.as_str(),
                rollback.action.as_str(),
                rollback.decision.as_str(),
                rollback.reason_code.as_str(),
                rollback.detail.as_str(),
                rollback.resource_ref.as_str(),
                rollback.provider.as_str(),
            ),
            (
                "PROVIDER_ROLLBACK",
                crate::audit::POLICY_HASH_NONE,
                "uid:test",
                "gateway.door",
                "error",
                reason,
                "door_opened=18080",
                "door",
                "",
            ),
            "{case}"
        );
    }
}

/// If a file that was touched cannot be restored, its backup stays, which is the only copy of what
/// was there before; the other file is restored.
/// Fixture: the write puts a directory with content in the place of the file before it fails, so
/// the rename of the backup to it fails too.
#[test]
fn the_door_core_keeps_the_backup_of_a_file_it_cannot_restore() {
    use super::{WriteOrder as WO, WrittenStage as WR};
    let (config_file, policy_file) = (crate::cli_util::CONFIG_FILE, crate::cli_util::POLICY_FILE);
    for (order, failing, other, stage) in [
        (WO::PolicyLast, policy_file, config_file, WR::WritePolicy),
        (WO::PolicyFirst, config_file, policy_file, WR::WriteConfig),
    ] {
        let (dir, mut audit, source) = door_core_home();
        let d = dir.path();
        let change = door_change(d, order);
        let failing_before = std::fs::read(d.join(failing)).expect("fixture: the failing file");
        let other_before = std::fs::read(d.join(other)).expect("fixture: the other file");

        let failed = match super::policy_change_write(
            d,
            &change,
            super::SecretStep::Keep,
            source.with_chain(&mut audit),
            cli_writer(),
            |path: &std::path::Path, bytes: &[u8]| {
                if path == d.join(failing) {
                    std::fs::remove_file(path).expect("fixture: the file goes");
                    std::fs::create_dir(path).expect("fixture: a directory in its place");
                    std::fs::write(path.join("blocker"), b"x").expect("fixture: not empty");
                    return Err(crate::persist::WriteError::Unchanged(
                        std::io::Error::other("injected"),
                    ));
                }
                crate::persist::atomic_write(path, bytes)
            },
            super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
        ) {
            Ok(_) => panic!("{failing}: the write must fail"),
            Err(failed) => failed,
        };
        assert_eq!(
            failed.stage,
            super::ChangeWriteStage::Written(stage),
            "{failing}"
        );
        assert_eq!(
            std::fs::read(d.join(format!("{failing}.bak"))).ok(),
            Some(failing_before),
            "{failing}: its backup stays"
        );
        assert_eq!(
            std::fs::read(d.join(other)).ok(),
            Some(other_before),
            "{failing}: the other file is restored"
        );
        assert!(
            !d.join(format!("{other}.bak")).exists(),
            "{failing}: the other backup is gone"
        );
    }
}

/// If the config does not change, the core makes a backup of the policy and writes only that; no
/// backup is left, also if the write of the policy fails.
#[test]
fn the_door_core_backs_up_and_writes_only_the_policy_when_the_config_stays() {
    for fails in [false, true] {
        let (dir, mut audit, source) = door_core_home();
        let d = dir.path();
        let change = door_policy_only_change(d);
        let (config_before, policy_before) = door_files(d);
        let written = std::cell::RefCell::new(Vec::new());

        let outcome = super::policy_change_write(
            d,
            &change,
            super::SecretStep::Keep,
            source.with_chain(&mut audit),
            cli_writer(),
            |path: &std::path::Path, bytes: &[u8]| {
                written.borrow_mut().push(path.to_path_buf());
                if fails {
                    return Err(crate::persist::WriteError::Unchanged(
                        std::io::Error::other("injected"),
                    ));
                }
                crate::persist::atomic_write(path, bytes)
            },
            super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
        );
        match (fails, outcome) {
            (false, Ok(done)) if done.warnings.is_empty() => {}
            (true, Err(failed)) => assert_eq!(
                failed.stage,
                super::ChangeWriteStage::Written(super::WrittenStage::WritePolicy)
            ),
            (fails, Ok(done)) => panic!(
                "fails {fails}: {:?}",
                done.warnings
                    .iter()
                    .map(super::ChangeWarning::code)
                    .collect::<Vec<_>>()
            ),
            (fails, Err(failed)) => panic!("fails {fails}: {}", failed.message()),
        }
        assert_eq!(
            *written.borrow(),
            [d.join(crate::cli_util::POLICY_FILE)],
            "fails {fails}"
        );
        let policy_after = if fails {
            policy_before
        } else {
            changed_policy(&change).json().as_bytes().to_vec()
        };
        assert_eq!(
            door_files(d),
            (config_before, policy_after),
            "fails {fails}"
        );
        assert!(!a_backup_remains(d), "fails {fails}");
    }
}

/// If the anchor cannot be appended, the core restores both files.
#[test]
fn the_door_core_rolls_back_both_files_when_the_anchor_cannot_be_appended() {
    let (dir, mut audit, source) = door_core_home();
    let d = dir.path();
    let change = door_change(d, super::WriteOrder::PolicyLast);
    let before = door_files(d);
    audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);

    let failed = match super::policy_change_write(
        d,
        &change,
        super::SecretStep::Keep,
        source.with_chain(&mut audit),
        cli_writer(),
        crate::persist::atomic_write,
        super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
    ) {
        Ok(_) => panic!("the anchor must fail at the maximum"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.stage,
        super::ChangeWriteStage::Written(super::WrittenStage::AuditAppend)
    );
    assert_eq!(failed.rollback_reason(), Some("ANCHOR_FAILED"));
    assert_eq!(door_files(d), before);
    assert!(!a_backup_remains(d));
}

/// If only the save does not finish, the operation is done: the core returns a warning, the files
/// have the new state, and no backup is left.
#[test]
fn the_door_core_reports_an_unfinished_save_as_a_warning() {
    let (dir, mut audit, source) = door_core_home();
    let d = dir.path();
    let change = door_change(d, super::WriteOrder::PolicyLast);
    let records_before = audit.len();

    let outcome = super::policy_change_write(
        d,
        &change,
        super::SecretStep::Keep,
        source.with_chain(&mut audit),
        cli_writer(),
        crate::persist::atomic_write,
        |_: &mut crate::audit::KeyedChain| {
            Err(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::DiskDiverged,
            ))
        },
    );
    let warnings = match outcome {
        Ok(done) => done.warnings,
        Err(failed) => panic!("{}", failed.message()),
    };
    assert!(
        matches!(
            warnings.as_slice(),
            [super::ChangeWarning::AuditSave(
                crate::audit::SaveError::Unwritten(crate::audit::AuditError::DiskDiverged)
            )]
        ),
        "the unfinished save is the one warning: {:?}",
        warnings
            .iter()
            .map(super::ChangeWarning::code)
            .collect::<Vec<_>>()
    );
    let config_toml = change.config_toml().expect("fixture: the config changes");
    assert_eq!(
        door_files(d),
        (
            config_toml.as_bytes().to_vec(),
            changed_policy(&change).json().as_bytes().to_vec()
        )
    );
    assert!(!a_backup_remains(d));
    assert_eq!(
        audit.len(),
        records_before + 1,
        "exactly the anchor stands in memory"
    );
    assert_eq!(
        audit
            .records()
            .last()
            .map(|r| (r.event_kind.as_str(), r.policy_hash.as_str())),
        Some(("POLICY_UPDATED", changed_policy(&change).hash())),
        "the anchor of the written policy stands in memory"
    );
}

/// If the anchor of `door on` cannot be written to the disk, it is exit 1, and the proxy setting is
/// shown all the same: config and policy have the door, and the chain on the disk does not have the
/// anchor. The output names the error and the way out.
///
/// ⛔ Fixture: the long chain, the limit and the build before it are the ones of
/// `e2e_add_whose_anchor_save_is_unwritten_ends_with_exit_1`.
#[test]
fn e2e_door_on_whose_anchor_save_is_unwritten_shows_the_proxy_setting_and_ends_with_exit_1() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    pad_chain(d, 64);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let chain_before = std::fs::read(&audit_path).expect("fixture: read the chain");
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");

    let (code, stdout, stderr) =
        crate::test_support::with_file_size_limit(chain_before.len() as u64, || {
            crate::cli::test_helpers::run_cli(
                d,
                &["door", "on", "--port", "18080", "--confirm"],
                &format!("{pass}\n"),
            )
        });

    let unwritten = format!(
        "error: policy anchor: audit chain not written: I/O error: {}",
        std::io::Error::from_raw_os_error(libc::EFBIG)
    );
    assert_eq!(
        (code, last_lines(&stderr, 6)),
        (
            1,
            vec![
                unwritten.as_str(),
                "hint:  policy is newer than the audit chain — run 'gateway policy confirm'",
                "door configured.",
                "proxy setting - shown only now, the gateway keeps no copy:",
                "token lost: gateway door new-token",
                "start daemon with: gateway start",
            ]
        ),
        "{stderr}"
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    let token = lines[0]
        .strip_prefix("HTTPS_PROXY=http://gateway:")
        .and_then(|rest| rest.strip_suffix("@127.0.0.1:18080"));
    assert!(
        token.is_some_and(|t| t.len() == 43
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))),
        "{stdout}"
    );
    assert_eq!(lines[1], "NO_PROXY=127.0.0.1,localhost");
    let config =
        crate::config::load(&d.join(crate::cli_util::CONFIG_FILE)).expect("the config loads");
    assert_eq!(config.door_port.map(std::num::NonZeroU16::get), Some(18080));
    let policy = crate::policy_schema::Policy::parse(
        &std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE)).expect("policy.json"),
    )
    .expect("the policy loads");
    assert!(
        policy.network.door.is_some(),
        "the policy carries the check value"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the chain"),
        chain_before,
        "the chain on disk is unchanged"
    );
}

/// If the write of the policy fails, `door on` restores the config, shows no proxy setting and ends
/// with exit 1.
///
/// ⛔ Fixture: the limit of the file size is one byte above the policy of `init`, so its backup fits
/// and the new policy does not; the program is built before that.
#[test]
fn e2e_door_on_whose_policy_write_fails_restores_the_config_and_shows_no_proxy_setting() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let before = door_files(d);
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).expect("ASCII");

    let (code, stdout, stderr) =
        crate::test_support::with_file_size_limit(before.1.len() as u64 + 1, || {
            crate::cli::test_helpers::run_cli(
                d,
                &["door", "on", "--port", "18080", "--confirm"],
                &format!("{pass}\n"),
            )
        });

    assert_eq!(code, 1, "{stderr}");
    assert!(
        stdout.is_empty(),
        "no proxy setting after a rollback: {stdout}"
    );
    let failure = format!(
        "error: write policy: {}",
        std::io::Error::from_raw_os_error(libc::EFBIG)
    );
    assert!(stderr.lines().any(|l| l == failure), "{stderr}");
    assert!(
        !stderr.contains("hint:  restart daemon"),
        "no daemon ran: {stderr}"
    );
    assert_eq!(door_files(d), before, "both files are as before");
    assert!(!a_backup_remains(d));
}
