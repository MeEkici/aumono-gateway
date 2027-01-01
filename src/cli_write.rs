//! The writing core of everything that writes, in a command as in the daemon (`add`, `remove`,
//! `pin`, door and tunnel), with the rollback of the files and their backups. A child module of
//! `cli_provider`.

use super::*;

// -- Rollback --

/// Restores the files whose writing began (`touched`) from their backups and records
/// `PROVIDER_ROLLBACK` with the `reason_code` of the stage (`POLICY_SPEC` §6.3), so every change
/// that failed in the core stays visible in the chain; `POLICY_UPDATED` is only there after a
/// success.
///
/// [`restore_and_report`] reports the outcome for each file; if one is not restored, the line
/// "automatic rollback incomplete" follows, and the operator has to step in. If the record cannot
/// be appended (the normal cap or the sequence, I-41), there is a `CRITICAL` line, the unchanged
/// chain is not saved, and the failure of the caller stays.
pub(super) fn rollback_config_policy(
    paths: &ChangePaths,
    touched: Touched,
    audit: &mut crate::audit::KeyedChain,
    persist: &mut dyn FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
    subject_id: &str,
    record: &ChangeRecord,
    reason_code: crate::audit::AuditReason,
) {
    let config_failed = touched.config
        && matches!(
            restore_and_report(audit, &paths.config, "config"),
            RestoreOutcome::NotRestored
        );
    let policy_failed = touched.policy
        && matches!(
            restore_and_report(audit, &paths.policy, "policy"),
            RestoreOutcome::NotRestored
        );
    if config_failed || policy_failed {
        audit.output().diag(format_args!(
            "CRITICAL: automatic rollback incomplete — check .bak files manually"
        ));
    }
    if let Err(e) = audit.append(&crate::audit::AuditEvent {
        event_kind: crate::audit::EventKind::ProviderRollback,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id,
        action: record.action,
        decision: crate::audit::AuditDecision::Error,
        reason_code,
        detail: &record.rollback_detail(),
        resource_ref: record.resource(),
        provider: record.provider(),
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }) {
        audit.output().diag(format_args!(
            "CRITICAL: audit append failed during rollback: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        return;
    }
    if let Err(e) = persist(audit) {
        audit.output().diag(format_args!(
            "CRITICAL: rollback record: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
}

/// Whether [`restore_and_report`] has restored the file.
enum RestoreOutcome {
    /// The file has the content of the backup, even if only the directory is not synced.
    Restored,
    /// The file and the `.bak` are unchanged: the operator has to step in.
    NotRestored,
}

/// Restores `path` from its `.bak` ([`restore_backup`]) and reports the outcome through `audit`;
/// the result says whether the file is restored. If the rename fails, the file and the `.bak` are
/// unchanged, and the `CRITICAL` message says how to do it by hand. If the `.bak` is the file
/// already and only the directory is not synced, there is a warning.
fn restore_and_report(
    audit: &crate::audit::KeyedChain,
    path: &Path,
    label: &str,
) -> RestoreOutcome {
    match restore_backup(path) {
        Ok(()) => RestoreOutcome::Restored,
        Err(crate::persist::WriteError::Unchanged(e)) => {
            audit.output().diag(format_args!(
                "CRITICAL: {label} rollback failed: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            audit.output().diag(format_args!(
                "  manual restore: cp {}.bak {}",
                sanitize_path_display(path),
                sanitize_path_display(path)
            ));
            RestoreOutcome::NotRestored
        }
        Err(crate::persist::WriteError::Replaced(e)) => {
            audit.output().diag(format_args!(
                "warning: {label} restored, directory sync failed: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            RestoreOutcome::Restored
        }
    }
}

// -- The writing core --
//
// ONE unit for everything that writes: proof, backups, key, files, anchor, rollback. ⛔ It stays
// together, since a backup works only ONCE: `restore_backup` renames it back, and a second rollback
// would find nothing. If it were split, the state of the rollback would be lost between the parts,
// and too much or too little would be rolled back.

/// In which order config and policy are written: whatever gives access writes the policy last,
/// whatever takes it away writes it first.
pub(super) enum WriteOrder {
    PolicyLast,
    PolicyFirst,
}

/// Whom a change is about.
enum ChangeSubject {
    /// Door or tunnel: the resource.
    Resource(String),
    /// A provider: its name.
    Provider(String),
}

/// What the anchor calls the change: action, detail and whom it is about. The fields of the record
/// of a rollback follow from it too (`POLICY_SPEC` §6.3): for a provider `resource_ref` and
/// `provider` are its name and the detail is `provider=<name>`; for door and tunnel `resource_ref`
/// is the resource, `provider` is empty, and the detail is the one of the anchor.
pub(super) struct ChangeRecord {
    pub(super) action: &'static str,
    pub(super) detail: String,
    subject: ChangeSubject,
}

impl ChangeRecord {
    /// The change `action` of the resource `resource`.
    pub(super) fn of_resource(action: &'static str, detail: String, resource: &str) -> Self {
        Self {
            action,
            detail,
            subject: ChangeSubject::Resource(resource.to_string()),
        }
    }

    /// The change `action` of the provider `provider`, with the detail `<key>=<provider>`.
    pub(super) fn of_provider(action: &'static str, key: &str, provider: &str) -> Self {
        Self {
            action,
            detail: format!("{key}={provider}"),
            subject: ChangeSubject::Provider(provider.to_string()),
        }
    }

    /// `resource_ref` of the anchor and of the record of a rollback.
    pub(super) fn resource(&self) -> &str {
        match &self.subject {
            ChangeSubject::Resource(name) | ChangeSubject::Provider(name) => name,
        }
    }

    /// `provider` of the anchor and of the record of a rollback.
    fn provider(&self) -> &str {
        match &self.subject {
            ChangeSubject::Resource(_) => "",
            ChangeSubject::Provider(name) => name,
        }
    }

    /// The detail of the record of a rollback.
    fn rollback_detail(&self) -> String {
        match &self.subject {
            ChangeSubject::Resource(_) => self.detail.clone(),
            ChangeSubject::Provider(name) => format!("provider={name}"),
        }
    }
}

/// What a change does to config and policy, and what its anchor calls it: the config as finished
/// bytes (`None`: it stays), the policy with its anchor as ONE value. `None` for the policy also
/// means that it stays, which happens only for `remove` of a provider that is only in the config;
/// the anchor then has the hash of the state the proof is about (`POLICY_SPEC` §3.4 »Bindung«).
pub(super) struct PolicyChange {
    config_toml: Option<String>,
    policy: Option<crate::policy::HashedPolicyJson<'static>>,
    order: WriteOrder,
    record: ChangeRecord,
    /// The proof that every changed file fits into its cap for reading; only [`read_limits::plan`]
    /// builds a plan.
    _read_limits: read_limits::Held,
}

impl PolicyChange {
    /// Whether the plan writes the config.
    pub(super) fn changes_config(&self) -> bool {
        self.config_toml.is_some()
    }

    /// Whether the plan writes the policy.
    pub(super) fn changes_policy(&self) -> bool {
        self.policy.is_some()
    }

    /// The config that the plan writes.
    #[cfg(test)]
    pub(super) fn config_toml(&self) -> Option<&str> {
        self.config_toml.as_deref()
    }

    /// The policy that the plan writes, with its anchor.
    #[cfg(test)]
    pub(super) fn policy(&self) -> Option<&crate::policy::HashedPolicyJson<'static>> {
        self.policy.as_ref()
    }

    /// In which order the plan writes config and policy.
    #[cfg(test)]
    pub(super) fn order(&self) -> &WriteOrder {
        &self.order
    }

    /// What the anchor calls the change.
    #[cfg(test)]
    pub(super) fn record(&self) -> &ChangeRecord {
        &self.record
    }
}

/// The cap for reading as a condition of every plan: what a plan writes into config and policy is
/// read again by the start, by `list`, by the backup of the next change and by `policy confirm`
/// (`cli_util_bounded_read.rs::read_file_bounded`). A module of its own: only [`read_limits::plan`]
/// builds a [`read_limits::Held`], after it has checked exactly the bytes of the plan.
pub(super) mod read_limits {
    use super::{ChangeRecord, PolicyChange, WriteOrder};

    /// The proof of the check; it cannot be built outside of this module.
    pub(super) struct Held(());

    /// A file of the plan would be larger than its cap for reading.
    pub(in crate::cli_provider) struct FileTooLarge {
        file: &'static str,
        limit: u64,
    }

    impl std::fmt::Display for FileTooLarge {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{} exceeds the read limit of {} bytes",
                self.file, self.limit
            )
        }
    }

    /// The plan from config, policy, order and record, but only if every file that changes is at
    /// most as long as its cap for reading; as in a read, only what is above it is refused.
    pub(in crate::cli_provider) fn plan(
        config_toml: Option<String>,
        policy: Option<crate::policy::HashedPolicyJson<'static>>,
        order: WriteOrder,
        record: ChangeRecord,
    ) -> Result<PolicyChange, FileTooLarge> {
        within(
            crate::cli_util::CONFIG_FILE,
            config_toml.as_deref(),
            crate::cli_util::MAX_CONFIG_TOML_BYTES,
        )?;
        within(
            crate::cli_util::POLICY_FILE,
            policy.as_ref().map(|p| p.json()),
            crate::cli_util::MAX_POLICY_JSON_BYTES,
        )?;
        Ok(PolicyChange {
            config_toml,
            policy,
            order,
            record,
            _read_limits: Held(()),
        })
    }

    /// `Err` if `bytes` is longer than `limit`; a file that stays (`None`) does not count.
    fn within(file: &'static str, bytes: Option<&str>, limit: u64) -> Result<(), FileTooLarge> {
        match bytes {
            Some(bytes) if bytes.len() as u64 > limit => Err(FileTooLarge { file, limit }),
            _ => Ok(()),
        }
    }
}

/// What the core does with the secret store, always under the name of the provider from the
/// plan.
pub(super) enum SecretStep<'a> {
    /// No key is involved.
    Keep,
    /// `add` with a key: it is stored BEFORE the first file, since access has to come last. An
    /// orphaned key stays encrypted, but a config without its key would fail in every call. After
    /// that the proof is checked again, since storing merges the disk into the chain
    /// (`POLICY_SPEC` §3.4 »Gleichzeitige Anker«).
    Store {
        name: &'a str,
        secret: AddSecret<'a>,
    },
    /// `remove`: the key is deleted AFTER the anchor, since that cannot be undone and an orphaned
    /// key stays encrypted. If it fails, something is left over, but nothing is rolled back.
    Delete {
        name: &'a str,
        store_key: &'a crate::key_root::StoreKey,
    },
}

/// The stage at which the core breaks off.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum ChangeWriteStage {
    /// The proof of the source does not match the chain any more that would be written into: the
    /// chain now confirms another state or none, or its anchor cannot be read.
    AnchorCheck,
    BackupConfig,
    BackupPolicy,
    /// A stage from storing the key or from the first write on: it rolls
    /// back.
    Written(WrittenStage),
}

/// The stages from storing the key or from the first write on, each with the `reason_code` of the
/// record of its rollback.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum WrittenStage {
    StoreSecret,
    /// After the key was stored the chain confirms another state than the source: someone else has
    /// set an anchor. An own one is not made, and no file is written yet.
    AnchorRecheck,
    WritePolicy,
    WriteConfig,
    AuditAppend,
    /// Saving refuses the anchor: since the check someone else has set an anchor on another policy
    /// on the disk (`AuditError::AnchorConflict`). The own one is discarded.
    AnchorConflict,
}

impl ChangeWriteStage {
    /// The words before the cause.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::AnchorCheck | Self::Written(WrittenStage::AnchorRecheck) => "policy anchor",
            Self::BackupConfig => "backup config",
            Self::BackupPolicy => "backup policy",
            Self::Written(WrittenStage::StoreSecret) => "store API key",
            Self::Written(WrittenStage::WritePolicy) => "write policy",
            Self::Written(WrittenStage::WriteConfig) => "write config",
            Self::Written(WrittenStage::AuditAppend) => "audit append failed",
            Self::Written(WrittenStage::AnchorConflict) => "audit save failed",
        }
    }

    /// The `reason_code` of the record of the rollback at this stage. The check of the anchor and
    /// the two backups break off BEFORE any change, so there is nothing to roll back and no record.
    pub(super) fn rollback_reason(self) -> Option<crate::audit::AuditReason> {
        match self {
            Self::AnchorCheck | Self::BackupConfig | Self::BackupPolicy => None,
            Self::Written(stage) => Some(stage.rollback_reason()),
        }
    }
}

impl WrittenStage {
    /// The `reason_code` of the record of the rollback at this stage.
    fn rollback_reason(self) -> crate::audit::AuditReason {
        use crate::audit::AuditReason;
        match self {
            Self::StoreSecret => AuditReason::StoreFailed,
            Self::WritePolicy => AuditReason::PolicyWriteFailed,
            Self::WriteConfig => AuditReason::ConfigWriteFailed,
            Self::AnchorRecheck | Self::AuditAppend | Self::AnchorConflict => {
                AuditReason::AnchorFailed
            }
        }
    }
}

/// What storing a key left behind.
#[derive(Default)]
pub(super) struct SecretLeft {
    /// The key is in the store.
    pub(super) stored: bool,
    /// Saving the records of the store before the rollback did not finish.
    pub(super) audit_save_failed: Option<String>,
}

/// The core broke off: stage, cause and what is left.
pub(crate) struct ChangeFailed {
    pub(super) stage: ChangeWriteStage,
    pub(super) detail: String,
    pub(super) left: SecretLeft,
}

impl ChangeFailed {
    /// A failure BEFORE any change.
    fn before(stage: ChangeWriteStage, cause: impl std::fmt::Display) -> Self {
        Self {
            stage,
            detail: cause.to_string(),
            left: SecretLeft::default(),
        }
    }

    /// Stage and cause as ONE message; the command and the daemon pass it on unchanged.
    pub(crate) fn message(&self) -> String {
        format!("{}: {}", self.stage.label(), self.detail)
    }

    /// The `reason_code` of the rollback at this stage; `None` for the stages that break off BEFORE
    /// any change. The daemon names it in its answer.
    pub(crate) fn rollback_reason(&self) -> Option<&'static str> {
        self.stage
            .rollback_reason()
            .map(crate::audit::AuditReason::as_str)
    }

    /// Whether the key is in the store in spite of the failure.
    pub(super) fn secret_stored(&self) -> bool {
        self.left.stored
    }

    /// Why saving the records of the store before the rollback failed.
    pub(super) fn audit_save_failed(&self) -> Option<&str> {
        self.left.audit_save_failed.as_deref()
    }

    /// What the failure leaves behind, as fixed names and never as a value: the rollback restores
    /// what the core began to write into config and policy, but a stored key stays, encrypted
    /// (`gateway secret delete` removes it).
    pub(crate) fn leftovers(&self) -> Vec<String> {
        if self.left.stored {
            vec!["provider_secret_stored".to_string()]
        } else {
            Vec::new()
        }
    }
}

/// What the core has to report although the change stands: saving the chain did not finish, or for
/// `remove` the key was left behind or its deletion is not recorded in full. The core does NOT
/// print; it returns this, and the command or the daemon decides how to say it.
pub(crate) enum ChangeWarning {
    /// The anchor is in the chain in memory, and saving the chain does not finish. There is no
    /// rollback (`POLICY_SPEC` §3.4 »Abgrenzung zur Persistierung«), or the new anchor would point
    /// at a file that was rolled back. With `Unwritten` the chain on the disk does not have it.
    ///
    /// In the daemon the disk is not final with the answer: the save at the end of the connection
    /// writes the anchor. If that fails too, the daemon stops, and the next start refuses and
    /// points to the confirmation.
    AuditSave(crate::audit::SaveError),
    SecretDelete(String),
    /// The deletion failed because the store does not open: at its rule against a rollback, as after
    /// a reset of the chain, or because its file is damaged. The cause carries the way out
    /// (`cli_secret.rs::told`), and `secret delete` helps only after it, since it fails in this
    /// state too. The daemon gives it the same name as [`Self::SecretDelete`], since the key is left
    /// behind in both cases.
    SecretDeleteStoreLost(String),
    /// The entry is deleted; its record in the chain is missing or not saved in full, and the cause
    /// says what failed.
    SecretDeleteAuditIncomplete(String),
    AuditSaveAfterDelete(String),
}

impl ChangeWarning {
    /// A short, stable name of the warning. ⛔ The daemon MUST put it into its answer. A command
    /// reports what is left over as an error on stderr and ends with exit 1; an answer over HTTP
    /// has to NAME it, or whoever asked would read a full success where there was only half of one.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::AuditSave(_) => "audit_save_failed",
            Self::SecretDelete(_) | Self::SecretDeleteStoreLost(_) => "secret_delete_failed",
            Self::SecretDeleteAuditIncomplete(_) => "secret_delete_audit_incomplete",
            Self::AuditSaveAfterDelete(_) => "audit_save_after_delete_failed",
        }
    }
}

/// The anchored state: the hash of the policy that is on the disk afterwards, and what is left
/// over.
pub(crate) struct ChangeWritten {
    pub(crate) policy_hash: String,
    pub(crate) warnings: Vec<ChangeWarning>,
}

/// The two files of a home that the core writes.
pub(super) struct ChangePaths {
    config: std::path::PathBuf,
    policy: std::path::PathBuf,
}

impl ChangePaths {
    pub(super) fn of(dir: &Path) -> Self {
        Self {
            config: dir.join(crate::cli_util::CONFIG_FILE),
            policy: dir.join(crate::cli_util::POLICY_FILE),
        }
    }
}

/// Which files the core began to write: the rollback restores only these.
#[derive(Clone, Copy, Default)]
pub(super) struct Touched {
    pub(super) config: bool,
    pub(super) policy: bool,
}

/// The writing core of everything that writes, in this order:
/// 1. The proof is checked against the chain that is written into.
/// 2. The files that change are backed up.
/// 3. A key is stored ([`SecretStep::Store`]).
/// 4. The files are written in the order of [`PolicyChange`] with `write` (in the program
///    `persist::atomic_write`).
/// 5. The anchor is appended (`POLICY_UPDATED`, about the policy that is on the disk afterwards)
///    and saved with `persist` (`file_persist` in a command, `merge_and_save` in the daemon).
/// 6. A key is deleted ([`SecretStep::Delete`]).
///
/// If a step from storing the key or from the first write on fails, [`rollback_config_policy`]
/// restores only the files whose writing began and records `PROVIDER_ROLLBACK`. The same happens if
/// saving refuses the anchor, since someone else has set one on another policy on the disk
/// meanwhile; the own one is then discarded (`POLICY_SPEC` §3.4 »Gleichzeitige Anker«). If only
/// saving does not finish, that is a warning and no rollback (§3.4 »Abgrenzung zur Persistierung«).
pub(super) fn policy_change_write(
    dir: &Path,
    change: &PolicyChange,
    secret: SecretStep<'_>,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: AnchorWriter<'_>,
    write: impl Fn(&Path, &[u8]) -> Result<(), crate::persist::WriteError>,
    mut persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<ChangeWritten, ChangeFailed> {
    let mut anchored = target
        .check()
        .map_err(|e| ChangeFailed::before(ChangeWriteStage::AnchorCheck, e))?;
    let anchor = change.policy.as_ref().map_or_else(
        || anchored.source_hash(),
        crate::policy::HashedPolicyJson::hash,
    );
    let paths = ChangePaths::of(dir);
    back_up_change(&paths, change)?;

    let mut left = SecretLeft::default();
    let mut touched = Touched::default();
    let written = store_secret(
        dir,
        &secret,
        anchored.chain(),
        writer.subject_id(),
        &mut persist,
        &mut left,
    )
    .and_then(|()| match secret {
        SecretStep::Store { .. } => anchored
            .recheck()
            .map_err(|e| (WrittenStage::AnchorRecheck, e.to_string())),
        SecretStep::Keep | SecretStep::Delete { .. } => Ok(()),
    })
    .and_then(|()| write_change_files(&paths, change, &write, &mut touched))
    .and_then(|()| {
        anchor_change(
            anchored.chain(),
            anchor,
            &change.record,
            &writer,
            &mut persist,
        )
    });
    match written {
        Ok(save) => {
            clean_up_backups(&paths, change, Touched::default());
            let mut warnings: Vec<ChangeWarning> =
                save.map(ChangeWarning::AuditSave).into_iter().collect();
            if let SecretStep::Delete { name, store_key } = secret {
                warnings.extend(delete_secret(
                    dir,
                    name,
                    store_key,
                    anchored.chain(),
                    writer.subject_id(),
                    &mut persist,
                ));
            }
            Ok(ChangeWritten {
                policy_hash: anchor.to_owned(),
                warnings,
            })
        }
        Err((stage, detail)) => {
            rollback_config_policy(
                &paths,
                touched,
                anchored.chain(),
                &mut persist,
                writer.subject_id(),
                &change.record,
                stage.rollback_reason(),
            );
            clean_up_backups(&paths, change, touched);
            Err(ChangeFailed {
                stage: ChangeWriteStage::Written(stage),
                detail,
                left,
            })
        }
    }
}

/// Backs up the files that change. If the second backup fails, the first one is removed again, or
/// an orphaned copy would stay that a later rollback could take for a current one.
fn back_up_change(paths: &ChangePaths, change: &PolicyChange) -> Result<(), ChangeFailed> {
    if change.config_toml.is_some() {
        backup_file(&paths.config, crate::cli_util::MAX_CONFIG_TOML_BYTES)
            .map_err(|e| ChangeFailed::before(ChangeWriteStage::BackupConfig, e))?;
    }
    if change.policy.is_some() {
        backup_file(&paths.policy, crate::cli_util::MAX_POLICY_JSON_BYTES).map_err(|e| {
            if change.config_toml.is_some() {
                cleanup_backup(&paths.config);
            }
            ChangeFailed::before(ChangeWriteStage::BackupPolicy, e)
        })?;
    }
    Ok(())
}

/// Removes the backups of the files that change, except of those in `restored`: their backup has
/// become the file in the rollback, or it stays so that it can be restored by hand.
fn clean_up_backups(paths: &ChangePaths, change: &PolicyChange, restored: Touched) {
    if change.config_toml.is_some() && !restored.config {
        cleanup_backup(&paths.config);
    }
    if change.policy.is_some() && !restored.policy {
        cleanup_backup(&paths.policy);
    }
}

/// Stores the key for [`SecretStep::Store`]; `left` says what is there afterwards. If it fails, the
/// records of the store go to the disk before the rollback runs, and `left` says if that did not
/// finish. A failure after the write leaves the entry in the store.
fn store_secret(
    dir: &Path,
    secret: &SecretStep<'_>,
    audit: &mut crate::audit::KeyedChain,
    subject_id: &str,
    persist: &mut impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
    left: &mut SecretLeft,
) -> Result<(), (WrittenStage, String)> {
    let SecretStep::Store { name, secret } = secret else {
        return Ok(());
    };
    let store = crate::secret_store::FileSecretStore::new(dir);
    if let Err(e) = store.store_provider_secret(
        name,
        secret.value.value(),
        secret.store_key,
        audit,
        subject_id,
    ) {
        left.stored = matches!(
            e,
            crate::secret_store::SecretStoreError::WrittenAuditIncomplete { .. }
        );
        left.audit_save_failed = persist(audit).err().map(|e| e.to_string());
        return Err((WrittenStage::StoreSecret, crate::cli_secret::told(&e)));
    }
    left.stored = true;
    Ok(())
}

/// Writes config and policy with `write`, as far as they change, in the order of `change.order`;
/// `touched` says for each file whether writing it began.
fn write_change_files(
    paths: &ChangePaths,
    change: &PolicyChange,
    write: &impl Fn(&Path, &[u8]) -> Result<(), crate::persist::WriteError>,
    touched: &mut Touched,
) -> Result<(), (WrittenStage, String)> {
    let write_config = |touched: &mut Touched| match &change.config_toml {
        Some(toml) => {
            touched.config = true;
            write(&paths.config, toml.as_bytes())
                .map_err(|e| (WrittenStage::WriteConfig, e.to_string()))
        }
        None => Ok(()),
    };
    let write_policy = |touched: &mut Touched| match &change.policy {
        Some(policy) => {
            touched.policy = true;
            write(&paths.policy, policy.json().as_bytes())
                .map_err(|e| (WrittenStage::WritePolicy, e.to_string()))
        }
        None => Ok(()),
    };
    match change.order {
        WriteOrder::PolicyLast => {
            write_config(touched)?;
            write_policy(touched)
        }
        WriteOrder::PolicyFirst => {
            write_policy(touched)?;
            write_config(touched)
        }
    }
}

/// Appends the anchor on `anchor` and saves the chain; `Ok(Some(_))` means that saving did not
/// finish. If saving refuses the anchor (`AuditError::AnchorConflict`), it is discarded, records
/// that are saved stay, and the stage is returned.
fn anchor_change(
    audit: &mut crate::audit::KeyedChain,
    anchor: &str,
    record: &ChangeRecord,
    writer: &AnchorWriter<'_>,
    persist: &mut impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<Option<crate::audit::SaveError>, (WrittenStage, String)> {
    let mark = audit.mark();
    audit
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyUpdated,
            policy_hash: anchor,
            subject_id: writer.subject_id(),
            action: record.action,
            decision: crate::audit::AuditDecision::Allow,
            reason_code: writer.reason_code(),
            detail: &record.detail,
            resource_ref: record.resource(),
            provider: record.provider(),
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .map_err(|e| (WrittenStage::AuditAppend, e.to_string()))?;
    match persist(audit) {
        Ok(()) => Ok(None),
        Err(crate::audit::SaveError::Unwritten(
            cause @ crate::audit::AuditError::AnchorConflict,
        )) => {
            audit.discard_unsaved_from(mark);
            Err((WrittenStage::AnchorConflict, cause.to_string()))
        }
        Err(e) => Ok(Some(e)),
    }
}

/// Deletes the key for [`SecretStep::Delete`] after the anchor. On success the store saves its
/// record itself. After a failure the record is only made then (I-25) and has to be saved once
/// more, or it would stay in memory. If there is no key, there is nothing to do.
fn delete_secret(
    dir: &Path,
    name: &str,
    store_key: &crate::key_root::StoreKey,
    audit: &mut crate::audit::KeyedChain,
    subject_id: &str,
    persist: &mut impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Vec<ChangeWarning> {
    let store = crate::secret_store::FileSecretStore::new(dir);
    let warning = match store.delete_provider_secret(name, store_key, audit, subject_id) {
        Ok(()) | Err(crate::secret_store::SecretStoreError::NotFound(_)) => return Vec::new(),
        Err(crate::secret_store::SecretStoreError::WrittenAuditIncomplete { cause }) => {
            ChangeWarning::SecretDeleteAuditIncomplete(cause.to_string())
        }
        Err(
            e @ (crate::secret_store::SecretStoreError::RollbackDetected
            | crate::secret_store::SecretStoreError::Decryption),
        ) => ChangeWarning::SecretDeleteStoreLost(crate::cli_secret::told(&e)),
        Err(e) => ChangeWarning::SecretDelete(e.to_string()),
    };
    let mut warnings = vec![warning];
    if let Err(e) = persist(audit) {
        warnings.push(ChangeWarning::AuditSaveAfterDelete(e.to_string()));
    }
    warnings
}

// -- Backup and restore --

/// The path of the backup: ".bak" after the whole file name, so `config.toml` becomes
/// `config.toml.bak`. ⛔ Not `Path::with_extension`, which REPLACES the extension and would make it
/// `config.bak`. The one source of the name, for `gateway reset` too.
pub(crate) fn backup_path(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    std::path::PathBuf::from(s)
}

/// Backs up `path` to `path.bak`; an existing `.bak` is replaced, and the original is not touched.
/// The read is bounded and checks the type (I-33).
///
/// ⛔ NEVER use `std::fs::copy`: it reads the whole file WITHOUT a cap, WITHOUT the check of the
/// type and WITHOUT `O_NONBLOCK`. If someone with the same UID put a FIFO in the place of
/// `config.toml` or `policy.json`, `gateway add` would hang forever: `open(2)` on a FIFO without a
/// writer does not return (THREAT_MODEL §6.11 F2).
///
/// `atomic_write` creates the backup with 0600, the mode that both files have anyway; that matters,
/// since `restore_backup` makes the backup the file with a `rename`. And it syncs, so the backup
/// survives a crash.
///
/// If the directory of a backup cannot be synced, no rollback can rely on it, so that is an error
/// too, before the caller has changed anything; the next backup replaces the `.bak`.
// §I-33:file-read-bounded
pub(super) fn backup_file(path: &Path, max_bytes: u64) -> Result<(), std::io::Error> {
    let data = crate::cli_util::read_file_bounded(path, max_bytes)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    crate::persist::atomic_write(&backup_path(path), &data).map_err(|e| match e {
        crate::persist::WriteError::Unchanged(cause) => cause,
        crate::persist::WriteError::Replaced(ref cause) => {
            std::io::Error::new(cause.kind(), e.to_string())
        }
    })
}

/// Restores `path` by renaming `path.bak` to it, which is atomic; afterwards the `.bak` is the
/// file.
///
/// If the rename fails, both are unchanged ([`crate::persist::WriteError::Unchanged`]). Then it
/// syncs the directory; if that fails, the file has the content of the backup, but it is open
/// whether the rename survives a power failure ([`crate::persist::WriteError::Replaced`]).
pub(super) fn restore_backup(path: &Path) -> Result<(), crate::persist::WriteError> {
    let bak = backup_path(path);
    crate::persist::rename(&bak, path).map_err(crate::persist::WriteError::Unchanged)?;
    crate::persist::fsync_dir(path).map_err(crate::persist::WriteError::Replaced)
}

/// Removes `path.bak`, as far as possible; a missing file is no error.
pub(super) fn cleanup_backup(path: &Path) {
    let bak = backup_path(path);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the next backup replaces a .bak that is left; if it cannot, it fails visibly before any change"
    )]
    let _ = std::fs::remove_file(&bak);
}
