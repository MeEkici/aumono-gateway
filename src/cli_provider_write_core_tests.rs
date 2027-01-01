//! The writing core of `add` and `remove`: the proof first, backups, the rollback, every save
//! through the function that is handed in, and an anchor that somebody else saves meanwhile.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod write_core`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::tests` here; its `use super::*` passes on the names of
//! `cli_provider`.

use super::*;

/// The write of a plan that needs no key.
fn keyless(plan: &super::AddPlan) -> super::AddWrite<'_> {
    match plan.key() {
        super::AddKey::NotNeeded(write) => write,
        super::AddKey::Needed(_) => panic!("fixture: the plan needs a key"),
    }
}

/// The write of a plan that needs a key, with `secret`.
fn keyed<'a>(plan: &'a super::AddPlan, secret: super::AddSecret<'a>) -> super::AddWrite<'a> {
    match plan.key() {
        super::AddKey::Needed(needed) => needed.with(secret),
        super::AddKey::NotNeeded(_) => panic!("fixture: the plan takes no key"),
    }
}

/// If the anchor cannot be appended, the core restores BOTH files. For `rollback_config_policy`
/// itself see the child module `rollback`.
///
/// ⛔ Fixture: the counter of the chain is at its highest value, where the cap refuses EVERY record,
/// also one that is exempt from the limit. So the failure comes AFTER both writes. Whatever made a
/// write fail in the file system would make the read or the backup fail before.
///
/// ⛔ LIMIT: the `PROVIDER_ROLLBACK` cannot be written then either, since it is NOT exempt from the
/// cap (I-41), so the cell does not ask for it. The cells of the child module `rollback` check that
/// there is one.
#[test]
fn provider_remove_write_rolls_both_files_back_when_the_anchor_fails() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy_added);
    write_config(d, &config_added);

    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before_config = std::fs::read(&config_path).expect("config.toml before");
    let before_policy = std::fs::read(&policy_path).expect("policy.json before");

    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let root = crate::cli::test_helpers::derive_test_root(d, crate::secret_store::tests::TEST_PASS);
    let hmac_key = root.audit_hmac().expect("derive");
    let store_key = root.store_key().expect("derive");
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    let source = anchored_source(d, &policy_added, &mut audit);
    let plan = remove_plan_from_dir(d, "anthropic");
    // The fixture asserts that the plan changes BOTH files.
    assert!(
        plan.change().config_toml().is_some() && plan.change().policy().is_some(),
        "fixture: both files must change"
    );

    audit.set_total_bytes_for_test(crate::audit::MAX_AUDIT_FILE_BYTES);
    let failed = match super::provider_remove_write(
        d,
        &plan,
        &store_key,
        source.with_chain(&mut audit),
        super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
        super::file_persist(&audit_path),
    ) {
        Ok(_) => panic!("the anchor MUST fail at the maximum"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.stage,
        super::ChangeWriteStage::Written(super::WrittenStage::AuditAppend)
    );
    assert_eq!(failed.rollback_reason(), Some("ANCHOR_FAILED"));

    assert_eq!(
        std::fs::read(&config_path).expect("config.toml after"),
        before_config,
        "config.toml is rolled back"
    );
    assert_eq!(
        std::fs::read(&policy_path).expect("policy.json after"),
        before_policy,
        "policy.json is rolled back"
    );
}

/// `remove` restores only what it began to write: if the write of the policy fails, which comes
/// first for `remove`, the config stays the same file, the policy is restored, and the record of
/// the rollback names the provider.
/// Fixture trap: only the inode of the config shows whether it was restored from its backup, since
/// the content is the same in both cases.
#[test]
fn a_remove_change_restores_only_the_policy_it_began_to_write() {
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_config(d, &config_added);
    let mut audit = loaded_audit_with_key(d);
    let source = anchored_source(d, &policy_added, &mut audit);
    let plan = remove_plan_from_dir(d, "anthropic");
    assert!(
        plan.change().config_toml().is_some() && plan.change().policy().is_some(),
        "fixture: remove changes both files"
    );
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let config_of = || {
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::metadata(&config_path).expect("config.toml").ino(),
        )
    };
    let config_before = config_of();
    let policy_before = std::fs::read(&policy_path).expect("policy.json");
    let records_before = audit.len();

    let failed = match super::policy_change_write(
        d,
        plan.change(),
        super::SecretStep::Delete {
            name: plan.provider().as_str(),
            store_key: &crate::cli::test_helpers::derive_test_store_key(d),
        },
        source.with_chain(&mut audit),
        cli_writer(),
        |path: &std::path::Path, bytes: &[u8]| {
            if path == policy_path {
                return Err(crate::persist::WriteError::Unchanged(
                    std::io::Error::other("injected"),
                ));
            }
            crate::persist::atomic_write(path, bytes)
        },
        super::file_persist(&d.join(crate::cli_util::AUDIT_FILE)),
    ) {
        Ok(_) => panic!("the policy write must fail"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.stage,
        super::ChangeWriteStage::Written(super::WrittenStage::WritePolicy)
    );
    assert_eq!(failed.rollback_reason(), Some("POLICY_WRITE_FAILED"));
    assert_eq!(config_of(), config_before, "the config stays the same file");
    assert_eq!(
        std::fs::read(&policy_path).expect("policy.json"),
        policy_before,
        "the policy is restored"
    );
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "no backup is left"
    );
    let (disk, _) = load_test_audit(d);
    assert_eq!(
        disk.records().len(),
        records_before + 1,
        "exactly the rollback record"
    );
    let rollback = disk.records().last().expect("the chain carries records");
    assert_eq!(
        (
            rollback.event_kind.as_str(),
            rollback.action.as_str(),
            rollback.reason_code.as_str(),
            rollback.detail.as_str(),
            rollback.resource_ref.as_str(),
            rollback.provider.as_str(),
        ),
        (
            "PROVIDER_ROLLBACK",
            "gateway.remove",
            "POLICY_WRITE_FAILED",
            "provider=anthropic",
            "anthropic",
            "anthropic",
        )
    );
}

/// EVERY save of the core goes through the function that is HANDED IN. The one of this cell writes
/// NOTHING, so if the core saved the chain itself, the anchor would be on the disk.
///
/// ⛔ FIXTURE TRAP: the provider has NO secret, since the secret store saves the chain ITSELF
/// (`merge_and_save`), and the cell could not tell that from a save of the core. Without a secret
/// the deletion ends in `NotFound`, which is a normal case.
///
/// ⛔ LIMIT: this is about a change that SUCCEEDS. For the rollback see
/// [`provider_add_write_persists_the_store_records_before_the_rollback`].
#[test]
fn provider_remove_write_routes_every_persist_through_the_injected_sink() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (_config, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_policy(d, &policy_added);

    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let root = crate::cli::test_helpers::derive_test_root(d, crate::secret_store::tests::TEST_PASS);
    let hmac_key = root.audit_hmac().expect("derive");
    let store_key = root.store_key().expect("derive");
    let mut audit =
        crate::audit::KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key).unwrap();

    let source = anchored_source(d, &policy_added, &mut audit);
    let plan = remove_plan_from_dir(d, "anthropic");
    let mut calls = 0usize;
    let outcome = super::provider_remove_write(
        d,
        &plan,
        &store_key,
        source.with_chain(&mut audit),
        super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
        |_chain: &mut crate::audit::KeyedChain| {
            calls += 1;
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "the part that writes must go through");
    assert_eq!(calls, 1, "exactly ONE save, and it goes through the sink");

    // The anchor is in memory but NOT on the disk, since the save wrote nothing.
    //
    // ⛔ The core takes the provider from the plan, so the three fields show that it takes the RIGHT
    // one.
    let anchor = audit
        .records()
        .iter()
        .find(|r| r.event_kind == "POLICY_UPDATED")
        .expect("the anchor is in memory");
    assert_eq!(anchor.provider, "anthropic");
    assert_eq!(anchor.resource_ref, "anthropic");
    assert_eq!(anchor.detail, "provider_removed=anthropic");
    let on_disk = crate::audit::AuditStore::load_from_file(&audit_path, Some(&*hmac_key)).unwrap();
    assert!(
        !on_disk
            .records()
            .iter()
            .any(|r| r.event_kind == "POLICY_UPDATED"),
        "the core does NOT write past its sink"
    );
}

/// `remove`: if a backup fails, the core ends BEFORE any change, with the step, WITHOUT a reason of
/// a rollback, since there is nothing to roll back, and WITHOUT a record.
///
/// ⛔ Fixture: `<file>.bak` is a DIRECTORY, so `backup_file` fails at the `rename` with EISDIR, and
/// the original can still be read.
///
/// ⛔ If the backup of the policy fails, the one of the config is there ALREADY and HAS to go
/// (`cleanup_backup`), or a later rollback would take it for a current one.
#[test]
fn provider_remove_write_stops_before_any_change_when_a_backup_fails() {
    use super::ChangeWriteStage as WS;
    for (blocked, stage) in [
        (crate::cli_util::CONFIG_FILE, WS::BackupConfig),
        (crate::cli_util::POLICY_FILE, WS::BackupPolicy),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        run_init(d);
        seed_provider(d, "anthropic");
        let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
        write_policy(d, &policy_added);
        write_config(d, &config_added);
        let config_path = d.join(crate::cli_util::CONFIG_FILE);
        let policy_path = d.join(crate::cli_util::POLICY_FILE);
        let audit_path = d.join(crate::cli_util::AUDIT_FILE);
        let before_config = std::fs::read(&config_path).expect("config before");
        let before_policy = std::fs::read(&policy_path).expect("policy before");
        let mut audit = loaded_audit_with_key(d);
        let source = anchored_source(d, &policy_added, &mut audit);
        let records_before = audit.len();

        let plan = remove_plan_from_dir(d, "anthropic");
        assert!(
            plan.change().config_toml().is_some() && plan.change().policy().is_some(),
            "fixture: both files must change, otherwise there is only ONE backup"
        );
        std::fs::create_dir(d.join(format!("{blocked}.bak")))
            .expect("fixture: block the backup with a directory");

        let failed = match super::provider_remove_write(
            d,
            &plan,
            &crate::cli::test_helpers::derive_test_store_key(d),
            source.with_chain(&mut audit),
            super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
            super::file_persist(&audit_path),
        ) {
            Ok(_) => panic!("{blocked}: the backup MUST fail"),
            Err(failed) => failed,
        };
        assert_eq!(failed.stage, stage, "{blocked}");
        assert_eq!(
            failed.rollback_reason(),
            None,
            "{blocked}: before any change there is nothing to roll back"
        );
        let label = if stage == WS::BackupConfig {
            "backup config:"
        } else {
            "backup policy:"
        };
        assert_eq!(
            failed.message(),
            format!(
                "{label} {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ),
            "{blocked}"
        );
        assert_eq!(
            std::fs::read(&config_path).expect("config after"),
            before_config,
            "{blocked}: config.toml unchanged"
        );
        assert_eq!(
            std::fs::read(&policy_path).expect("policy after"),
            before_policy,
            "{blocked}: policy.json unchanged"
        );
        assert_eq!(
            audit.len(),
            records_before,
            "{blocked}: no record, neither an anchor nor PROVIDER_ROLLBACK"
        );
        assert!(
            !d.join("config.toml.bak").is_file() && !d.join("policy.json.bak").is_file(),
            "{blocked}: no backup stays behind"
        );
    }
}

/// `add`: the same two steps come BEFORE the secret, so `leftovers()` is empty, there is no file of
/// the store, and no backup is left.
///
/// Fixture: the provider has NO auth header, so the core needs no secret.
#[test]
fn provider_add_write_stops_before_any_change_when_a_backup_fails() {
    use super::ChangeWriteStage as WS;
    for (blocked, stage) in [
        (crate::cli_util::CONFIG_FILE, WS::BackupConfig),
        (crate::cli_util::POLICY_FILE, WS::BackupPolicy),
    ] {
        let dir = crate::test_support::tempdir().unwrap();
        let d = dir.path();
        run_init(d);
        let config_path = d.join(crate::cli_util::CONFIG_FILE);
        let policy_path = d.join(crate::cli_util::POLICY_FILE);
        let audit_path = d.join(crate::cli_util::AUDIT_FILE);
        let config = crate::config::load(&config_path).expect("fixture: the config loads");
        let policy_json = std::fs::read_to_string(&policy_path).expect("fixture: policy.json");
        let policy = crate::policy_schema::Policy::parse(&policy_json)
            .expect("fixture: the policy is valid");
        let provider = crate::config::ProviderName::parse("example").expect("fixture: Name");
        let subject_id = format!("uid:{}", unsafe { libc::getuid() });
        let prepared = match super::provider_add_prepare(&config, &policy, &provider) {
            Ok(prepared) => prepared,
            Err(rejected) => panic!("fixture: add must be possible: {}", rejected.message()),
        };
        let block = custom_without_auth("api.example.com");
        let plan = match prepared.plan(Some(block), None, &subject_id) {
            Ok(plan) => plan,
            Err(rejected) => panic!("fixture: there must be a plan: {}", rejected.message()),
        };
        assert!(
            plan.change().config_toml().is_some(),
            "fixture: the provider is new, so the backup of the config is made"
        );
        let before_config = std::fs::read(&config_path).expect("config before");
        let before_policy = std::fs::read(&policy_path).expect("policy before");
        let mut audit = loaded_audit_with_key(d);
        // `GATEWAY_INIT` anchors the policy of `init`.
        let source = crate::cli_util::verify_policy_anchor(&policy_json, &audit)
            .expect("fixture: the state of init is anchored");
        let records_before = audit.len();
        std::fs::create_dir(d.join(format!("{blocked}.bak")))
            .expect("fixture: block the backup with a directory");

        let failed = match super::provider_add_write(
            d,
            keyless(&plan),
            source.with_chain(&mut audit),
            super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
            super::file_persist(&audit_path),
        ) {
            Ok(_) => panic!("{blocked}: the backup MUST fail"),
            Err(failed) => failed,
        };
        assert_eq!(failed.stage, stage, "{blocked}");
        assert_eq!(failed.rollback_reason(), None, "{blocked}");
        assert!(
            failed.leftovers().is_empty(),
            "{blocked}: before the secret nothing stays behind"
        );
        let label = if stage == WS::BackupConfig {
            "backup config:"
        } else {
            "backup policy:"
        };
        assert_eq!(
            failed.message(),
            format!(
                "{label} {}",
                std::io::Error::from_raw_os_error(libc::EISDIR)
            ),
            "{blocked}"
        );
        assert_eq!(
            std::fs::read(&config_path).expect("config after"),
            before_config,
            "{blocked}: config.toml unchanged"
        );
        assert_eq!(
            std::fs::read(&policy_path).expect("policy after"),
            before_policy,
            "{blocked}: policy.json unchanged"
        );
        assert_eq!(audit.len(), records_before, "{blocked}: no record");
        assert!(
            !d.join("secrets.gwss").exists(),
            "{blocked}: no secret stored"
        );
        assert!(
            !d.join("config.toml.bak").is_file() && !d.join("policy.json.bak").is_file(),
            "{blocked}: no backup stays behind"
        );
    }
}

/// If the secret store fails, it appends its record and does NOT save it. So the core saves ONCE
/// BEFORE the rollback, and then the rollback saves too: there are two calls, and at the first one
/// the record of the store is in memory.
///
/// Config and policy stay the same files, since the core has written neither and the rollback
/// restores neither, and the backups are gone.
///
/// Fixture: the core cannot exclude this error before (the value itself is checked,
/// `WriteReadySecret`). There is a file of the store, but the chain has no anchor of it, so the
/// store calls it a rollback (`SECRET_STORE_ROLLBACK_DETECTED`) and keeps every byte of the file.
#[test]
fn provider_add_write_persists_the_store_records_before_the_rollback() {
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let store_key = crate::cli::test_helpers::derive_test_store_key(d);
    // Fixture: a file of the store whose anchor is in NO chain. The store saves its record itself,
    // so the chain on the disk goes back to what it was BEFORE that, as after a reset of the chain
    // next to an older store.
    let audit_file = d.join(crate::cli_util::AUDIT_FILE);
    let chain_before = std::fs::read(&audit_file).expect("fixture: audit.json");
    {
        let mut chain = loaded_audit_with_key(d);
        crate::secret_store::FileSecretStore::new(d)
            .store(
                "PRESENT",
                &crate::secret::SecretValue::new("v".to_string()),
                &store_key,
                &mut chain,
                "uid:fixture",
            )
            .expect("fixture: the store file is created");
    }
    std::fs::write(&audit_file, &chain_before).expect("fixture: the chain is set back");
    let store_before = std::fs::read(d.join("secrets.gwss")).expect("fixture: store file");
    let mut audit = loaded_audit_with_key(d);
    assert_eq!(
        audit.last_secret_store_counter(),
        Ok(None),
        "FIXTURE CHECKS ITSELF: the chain has no store anchor: only so the store reports a \
         rollback instead of writing"
    );
    let plan = plan_add_from_dir(d, "anthropic");
    assert!(plan.needs_key(), "fixture: anthropic has an auth header");
    // `GATEWAY_INIT` anchors the policy of `init`.
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let source = crate::cli_util::verify_policy_anchor(&policy_json, &audit)
        .expect("fixture: the state of init is anchored");
    let value = crate::secret_store::WriteReadySecret::check(crate::secret::SecretValue::new(
        "sk-rolled-back".to_string(),
    ))
    .expect("fixture: an allowed key: the core takes only the checked type");
    assert!(
        plan.change().config_toml().is_some(),
        "fixture: the plan backs up both files"
    );
    let inodes = || {
        (
            std::fs::metadata(d.join(crate::cli_util::CONFIG_FILE))
                .expect("config.toml")
                .ino(),
            std::fs::metadata(d.join(crate::cli_util::POLICY_FILE))
                .expect("policy.json")
                .ino(),
        )
    };
    let inodes_before = inodes();

    let mut seen: Vec<(usize, String)> = Vec::new();
    let failed = match super::provider_add_write(
        d,
        keyed(&plan, super::AddSecret::new(&value, &store_key)),
        source.with_chain(&mut audit),
        super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
        |chain: &mut crate::audit::KeyedChain| {
            let last = chain
                .records()
                .last()
                .map(|r| r.event_kind.clone())
                .unwrap_or_default();
            seen.push((chain.len(), last));
            Ok(())
        },
    ) {
        Ok(_) => panic!("a rollback of the store must not end as a success"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.stage,
        super::ChangeWriteStage::Written(super::WrittenStage::StoreSecret)
    );
    assert!(
        !failed.secret_stored(),
        "before the write nothing stays behind"
    );
    assert_eq!(failed.audit_save_failed(), None, "the sink did not fail");
    assert_eq!(
        seen,
        vec![
            (2, "SECRET_STORE_ROLLBACK_DETECTED".to_string()),
            (3, "PROVIDER_ROLLBACK".to_string()),
        ],
        "first the save before it with the record of the store, then the rollback"
    );
    assert_eq!(
        std::fs::read(d.join("secrets.gwss")).expect("store file"),
        store_before,
        "the store file stays byte-identical"
    );
    assert_eq!(
        inodes(),
        inodes_before,
        "config and policy stay the same files: the core wrote neither"
    );
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "the backups are removed"
    );
}

// -- The core checks the proof again --
//
// The proof for a policy is made with ONE chain, and the write comes later, when the chain may have
// confirmed another policy. So the core checks the proof again as its FIRST step, before backup,
// secret and any write.

/// `remove`: if another policy was confirmed since the proof was made, the core refuses the plan as
/// its FIRST step: both files keep every byte, and there is no backup, no save and no record.
#[test]
fn provider_remove_write_refuses_when_the_anchor_moved_after_the_check() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_config(d, &config_added);
    let mut audit = loaded_audit_with_key(d);
    let source = anchored_source(d, &policy_added, &mut audit);
    let plan = remove_plan_from_dir(d, "anthropic");
    anchor_a_different_policy(&policy_added, &mut audit);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = (
        std::fs::read(&config_path).expect("config.toml"),
        std::fs::read(&policy_path).expect("policy.json"),
    );
    let records_before = audit.len();

    let mut persist_calls = 0usize;
    let failed = match super::provider_remove_write(
        d,
        &plan,
        &crate::cli::test_helpers::derive_test_store_key(d),
        source.with_chain(&mut audit),
        super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
        |_: &mut crate::audit::KeyedChain| {
            persist_calls += 1;
            Ok(())
        },
    ) {
        Ok(_) => panic!("an outdated proof MUST be rejected"),
        Err(failed) => failed,
    };
    assert_eq!(failed.stage, super::ChangeWriteStage::AnchorCheck);
    assert_eq!(failed.rollback_reason(), None);
    assert_eq!(failed.message(), moved_anchor_refusal(d, &policy_added));
    assert_eq!(persist_calls, 0, "no save");
    assert_eq!(audit.len(), records_before, "no record");
    assert_eq!(
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::read(&policy_path).expect("policy.json"),
        ),
        before,
        "both files stay byte-identical"
    );
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "no backup: the check that comes again is BEFORE it"
    );
}

/// `add`: that check comes BEFORE the secret too, so a key does not get into the store
/// (`secret_stored` is false, `leftovers` is empty, and there is no file of the store). Both files
/// keep every byte, and there is no backup, no save and no record.
#[test]
fn provider_add_write_refuses_when_the_anchor_moved_after_the_check() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let store_key = crate::cli::test_helpers::derive_test_store_key(d);
    let mut audit = loaded_audit_with_key(d);
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let source = crate::cli_util::verify_policy_anchor(&policy_json, &audit)
        .expect("fixture: the state of init is anchored");
    let plan = plan_add_from_dir(d, "anthropic");
    assert!(plan.needs_key(), "fixture: anthropic has an auth header");
    let base =
        crate::policy_schema::Policy::parse(&policy_json).expect("fixture: the policy is valid");
    anchor_a_different_policy(&base, &mut audit);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let before = (
        std::fs::read(&config_path).expect("config.toml"),
        std::fs::read(&policy_path).expect("policy.json"),
    );
    let records_before = audit.len();
    let value = crate::secret_store::WriteReadySecret::check(crate::secret::SecretValue::new(
        "sk-never-stored".to_string(),
    ))
    .expect("fixture: an allowed key");

    let mut persist_calls = 0usize;
    let failed = match super::provider_add_write(
        d,
        keyed(&plan, super::AddSecret::new(&value, &store_key)),
        source.with_chain(&mut audit),
        super::AnchorWriter::operator("uid:9999", &NO_DAEMON),
        |_: &mut crate::audit::KeyedChain| {
            persist_calls += 1;
            Ok(())
        },
    ) {
        Ok(_) => panic!("an outdated proof MUST be rejected"),
        Err(failed) => failed,
    };
    assert_eq!(failed.stage, super::ChangeWriteStage::AnchorCheck);
    assert_eq!(failed.rollback_reason(), None);
    assert!(!failed.secret_stored(), "the key does not reach the store");
    assert!(failed.leftovers().is_empty(), "nothing stays behind");
    assert!(
        !d.join("secrets.gwss").exists(),
        "no store file: the check that comes again is BEFORE the secret"
    );
    assert_eq!(persist_calls, 0, "no save");
    assert_eq!(audit.len(), records_before, "no record");
    assert_eq!(
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::read(&policy_path).expect("policy.json"),
        ),
        before,
        "both files stay byte-identical"
    );
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "no backup: the check that comes again is BEFORE it"
    );
}

// -- Somebody else saves an anchor meanwhile --
//
// In the daemon the core saves with a merge. If a second operator saves an anchor for another
// policy between the check of the core and its save, the core does not put its own anchor behind
// that: it drops it and rolls the operation back.

/// As [`anchor_a_different_policy_on_disk`], but the second operator first writes the other policy
/// into `policy.json`, as for a `policy confirm` after editing the file. Returns the hash of that
/// anchor and the content of the file.
fn confirm_a_different_policy_on_disk(
    dir: &std::path::Path,
    base: &crate::policy_schema::Policy,
) -> (String, String) {
    let json = a_different_policy_json(base);
    std::fs::write(dir.join(crate::cli_util::POLICY_FILE), &json)
        .expect("fixture: the other operator writes policy.json");
    (anchor_a_different_policy_on_disk(dir, base), json)
}

/// `remove`: if a second operator saves an anchor for another policy between the check and the
/// save, both files are restored from their backups, and the key of the provider stays in the
/// store, since it would be deleted only after the save.
///
/// ⛔ FIXTURE TRAP: `anchored_source` saves the first anchor, so memory and disk are the same before
/// the core starts; an unsaved one would make the save of the rollback fail with the same conflict.
#[test]
fn provider_remove_write_rolls_back_when_another_policy_was_anchored_before_its_persist() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let (config_added, policy_added, _, _) = apply_add_mutations(d, "anthropic");
    write_config(d, &config_added);
    let store_key = crate::cli::test_helpers::derive_test_store_key(d);
    let mut audit = loaded_audit_with_key(d);
    let store = crate::secret_store::FileSecretStore::new(d);
    let key_value = "sk-stays-after-the-rollback";
    store
        .store_provider_secret(
            "anthropic",
            &crate::secret::SecretValue::new(key_value.to_string()),
            &store_key,
            &mut audit,
            "uid:9999",
        )
        .expect("fixture: the provider has a stored key");
    let source = anchored_source(d, &policy_added, &mut audit);
    let plan = remove_plan_from_dir(d, "anthropic");
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let files = || {
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::read(&policy_path).expect("policy.json"),
        )
    };
    let before = files();

    let mut foreign_hash = None;
    let outcome = super::provider_remove_write(
        d,
        &plan,
        &store_key,
        source.with_chain(&mut audit),
        super::AnchorWriter::session(&crate::proxy::SessionGranted::for_test("uid:9999")),
        |chain: &mut crate::audit::KeyedChain| {
            if foreign_hash.is_none() {
                foreign_hash = Some(anchor_a_different_policy_on_disk(d, &policy_added));
            }
            chain.merge_and_save(&audit_path)
        },
    );
    let failed = match outcome {
        Ok(_) => panic!("an anchor behind a newer foreign one MUST be refused"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.message(),
        "audit save failed: policy anchor conflict - another policy was confirmed meanwhile"
    );
    assert_eq!(failed.rollback_reason(), Some("ANCHOR_FAILED"));
    assert_eq!(files(), before, "both files are restored from the backups");
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "the rollback consumes the backups"
    );
    assert_own_anchor_discarded_behind_a_foreign_one(
        d,
        &audit,
        foreign_hash.as_deref().expect("the second operator ran"),
        "gateway.remove",
        "provider_removed=anthropic",
    );
    let disk = loaded_audit_with_key(d);
    let mut sink = crate::audit::RequestBuffer::new();
    let loaded = store
        .load_provider_secret("anthropic", &store_key, &disk, &mut sink, "uid:9999")
        .expect("the key of the provider stays in the store");
    assert_eq!(loaded.value().expose(), key_value);
}

/// `remove` of a provider that is only in the config: the policy keeps every byte, and the anchor
/// names the hash of the file on the disk, also for a confirmed file that the gateway would write
/// in another form (`POLICY_SPEC` §3.4 »Bindung«).
///
/// ⛔ FIXTURE TRAP: the file does not have `require_cert_fingerprints`, so its hash is not the one
/// of the same policy written by the gateway, or the cell could not tell the two apart.
#[test]
fn provider_remove_write_anchors_the_unchanged_policy_when_only_the_config_changes() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    seed_provider(d, "anthropic");
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&policy_path).expect("policy.json"))
            .expect("fixture: policy.json is JSON");
    value["network"]
        .as_object_mut()
        .expect("fixture: network is an object")
        .remove("require_cert_fingerprints")
        .expect("fixture: init writes require_cert_fingerprints");
    let hand_written = serde_json::to_string_pretty(&value).expect("fixture: JSON");
    std::fs::write(&policy_path, &hand_written).expect("fixture: policy.json");
    let rewritten = serde_json::to_string_pretty(
        &crate::policy_schema::Policy::parse(&hand_written).expect("fixture: the file loads"),
    )
    .expect("fixture: JSON");
    assert_ne!(
        crate::policy::policy_hash(&hand_written).expect("fixture: it can be hashed"),
        crate::policy::policy_hash(&rewritten).expect("fixture: it can be hashed"),
        "FIXTURE TRAP: the file does not have the form it gets when serialized anew"
    );
    let (mut audit, key) = load_test_audit(d);
    crate::cli_util::anchor_policy(&hand_written, &mut audit, "uid:test")
        .expect("fixture: the file can be anchored");
    audit
        .save_to_file(&audit_path)
        .expect("fixture: the chain can be saved");
    let source = crate::cli_util::verify_policy_anchor(&hand_written, &audit)
        .expect("fixture: the file is anchored");
    let plan = remove_plan_from_dir(d, "anthropic");

    let outcome = super::provider_remove_write(
        d,
        &plan,
        &crate::cli::test_helpers::derive_test_store_key(d),
        source.with_chain(&mut audit),
        cli_writer(),
        super::file_persist(&audit_path),
    );
    if let Err(failed) = outcome {
        panic!("remove must succeed: {}", failed.message());
    }

    let on_disk = std::fs::read_to_string(&policy_path).expect("policy.json");
    assert_eq!(on_disk, hand_written, "the policy stays byte-identical");
    let reloaded = reload_test_audit(d, &key).expect("the chain loads");
    let anchor = crate::audit::last_policy_anchor(&reloaded)
        .expect("the anchor is readable")
        .expect("there is an anchor in the chain");
    assert_eq!(
        anchor,
        crate::policy::policy_hash(&on_disk).expect("can be hashed"),
        "the anchor names the file on the disk"
    );
}

/// `add`: both files are restored from their backups. The key is in the store already; it stays
/// there encrypted and is reported (`secret_stored`, `leftovers`).
#[test]
fn provider_add_write_rolls_back_when_another_policy_was_anchored_before_its_persist() {
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let store_key = crate::cli::test_helpers::derive_test_store_key(d);
    let mut audit = loaded_audit_with_key(d);
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let source = crate::cli_util::verify_policy_anchor(&policy_json, &audit)
        .expect("fixture: the init state is anchored");
    let plan = plan_add_from_dir(d, "anthropic");
    assert!(
        plan.needs_key(),
        "fixture: anthropic carries an auth header"
    );
    let base = crate::policy_schema::Policy::parse(&policy_json).expect("fixture: policy valid");
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let files = || {
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::read(&policy_path).expect("policy.json"),
        )
    };
    let before = files();
    let value = crate::secret_store::WriteReadySecret::check(crate::secret::SecretValue::new(
        "sk-left-behind-after-the-rollback".to_string(),
    ))
    .expect("fixture: an admissible key");

    let mut foreign_hash = None;
    let outcome = super::provider_add_write(
        d,
        keyed(&plan, super::AddSecret::new(&value, &store_key)),
        source.with_chain(&mut audit),
        super::AnchorWriter::session(&crate::proxy::SessionGranted::for_test("uid:9999")),
        |chain: &mut crate::audit::KeyedChain| {
            if foreign_hash.is_none() {
                foreign_hash = Some(anchor_a_different_policy_on_disk(d, &base));
            }
            chain.merge_and_save(&audit_path)
        },
    );
    let failed = match outcome {
        Ok(_) => panic!("an anchor behind a newer foreign one MUST be refused"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.message(),
        "audit save failed: policy anchor conflict - another policy was confirmed meanwhile"
    );
    assert_eq!(failed.rollback_reason(), Some("ANCHOR_FAILED"));
    assert!(failed.secret_stored(), "the stored key is reported");
    assert_eq!(
        failed.leftovers(),
        vec!["provider_secret_stored".to_string()]
    );
    assert_eq!(files(), before, "both files are restored from the backups");
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "the rollback consumes the backups"
    );
    assert_own_anchor_discarded_behind_a_foreign_one(
        d,
        &audit,
        foreign_hash.as_deref().expect("the second operator ran"),
        "gateway.add",
        "provider_added=anthropic",
    );
}

/// `add` with a key: when the secret store saves the key, it merges the disk into the chain. If
/// that brings an anchor for another policy, the core puts no anchor behind it: it fails as after a
/// refused anchor but restores no file, since it has not written one yet, removes the backups and
/// reports the stored key. The confirmed file of the second operator stays.
///
/// ⛔ FIXTURE TRAP: the second operator writes BEFORE the core makes its backups, so the backup has
/// that content too, and only the inode shows whether the file was restored. If that operator wrote
/// only while the store saves the key, restoring would destroy the file.
#[test]
fn provider_add_write_rolls_back_when_the_key_save_merges_a_newer_anchor() {
    use std::os::unix::fs::MetadataExt;
    let dir = crate::test_support::tempdir().unwrap();
    let d = dir.path();
    run_init(d);
    let store_key = crate::cli::test_helpers::derive_test_store_key(d);
    let mut audit = loaded_audit_with_key(d);
    let policy_json = std::fs::read_to_string(d.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    let source = crate::cli_util::verify_policy_anchor(&policy_json, &audit)
        .expect("fixture: the init state is anchored");
    let plan = plan_add_from_dir(d, "anthropic");
    assert!(
        plan.needs_key(),
        "fixture: anthropic carries an auth header"
    );
    assert!(
        plan.change().config_toml().is_some(),
        "fixture: the plan backs up both files"
    );
    let base = crate::policy_schema::Policy::parse(&policy_json).expect("fixture: policy valid");
    let (foreign_hash, foreign_json) = confirm_a_different_policy_on_disk(d, &base);
    let config_path = d.join(crate::cli_util::CONFIG_FILE);
    let policy_path = d.join(crate::cli_util::POLICY_FILE);
    let audit_path = d.join(crate::cli_util::AUDIT_FILE);
    let files = || {
        (
            std::fs::read(&config_path).expect("config.toml"),
            std::fs::read(&policy_path).expect("policy.json"),
        )
    };
    let inodes = || {
        (
            std::fs::metadata(&config_path).expect("config.toml").ino(),
            std::fs::metadata(&policy_path).expect("policy.json").ino(),
        )
    };
    let config_before = files().0;
    let inodes_before = inodes();
    let value = crate::secret_store::WriteReadySecret::check(crate::secret::SecretValue::new(
        "sk-left-behind-after-the-recheck".to_string(),
    ))
    .expect("fixture: an admissible key");

    let outcome = super::provider_add_write(
        d,
        keyed(&plan, super::AddSecret::new(&value, &store_key)),
        source.with_chain(&mut audit),
        super::AnchorWriter::session(&crate::proxy::SessionGranted::for_test("uid:9999")),
        |chain: &mut crate::audit::KeyedChain| chain.merge_and_save(&audit_path),
    );
    let failed = match outcome {
        Ok(_) => panic!("a plan another confirmation overtook MUST be refused"),
        Err(failed) => failed,
    };
    assert_eq!(
        failed.stage,
        super::ChangeWriteStage::Written(super::WrittenStage::AnchorRecheck)
    );
    assert_eq!(
        failed.message(),
        format!(
            "policy anchor: {}",
            anchor_mismatch(&foreign_json, &policy_json)
        )
    );
    assert_eq!(failed.rollback_reason(), Some("ANCHOR_FAILED"));
    assert!(failed.secret_stored(), "the stored key is reported");
    assert_eq!(
        failed.leftovers(),
        vec!["provider_secret_stored".to_string()]
    );
    assert_eq!(
        inodes(),
        inodes_before,
        "both files stay the same files: the core wrote none, nothing is restored over them"
    );
    assert_eq!(
        files(),
        (config_before, foreign_json.into_bytes()),
        "the confirmed file of the other operator stays"
    );
    assert!(
        !d.join("config.toml.bak").exists() && !d.join("policy.json.bak").exists(),
        "the backups are removed"
    );
    assert_own_anchor_discarded_behind_a_foreign_one(
        d,
        &audit,
        &foreign_hash,
        "gateway.add",
        "provider_added=anthropic",
    );
}
