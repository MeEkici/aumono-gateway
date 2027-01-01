//! `gateway start` up to the bind: the phases I1 to I11 in their order ([`boot_init`]), saving the
//! chain in between, the record of a rejected start, and the entry [`cmd_start`], which connects
//! the init and the run.
//!
//! A child module of `cli` (`mod boot`), whose private items it sees through `use super::*`;
//! `pub(super)` marks what `cli`, its other children or its cells need.

use super::*;

/// Installs the signal handler of the daemon. In the program it is `proxy::install_signal_handler`,
/// which starts a global signal thread (`libc::signal` counts for the whole process). Cells hand in
/// one of their own, since the real one could not be isolated between cells that run in parallel.
type SignalInstaller = fn(std::sync::Arc<crate::proxy::ShutdownFlag>) -> Result<(), std::io::Error>;

/// Saves the chain of the start under the audit lock and WITH a merge.
///
/// ⛔ EVERY save in the start after the start-load lock is released has to go through here, until
/// the chain moves into the `ProxyState` (from then on it is the mutex of the store and the lock).
/// `save_to_file` writes back the whole state in memory and destroys the records that a command
/// wrote in the meantime, `KILL_SWITCH_TRIGGERED` and the anchor against replay
/// (`last_kill_switch_seq`) included. That would be a kill switch without a trace, and an anchor
/// that fell back, at which the next start fails closed under `KsSeqBinding::ExactAudit`.
///
/// It takes the lock itself and waits for it ([`KeyedChain::lock_blocking`]); if the chain is in
/// held mode already, it does not take it a second time. The saves BEFORE the start-load lock is
/// released (crash, root override, reset) stay with `save_to_file`: nobody else writes there, since
/// the lock is held all the time, and `save_to_file` itself records a line that the load dropped,
/// so a merge would be of no use.
///
/// The lock covers ONLY the save and never the appends of the start. Under it the chain is in held
/// mode, so the merge does not take it again. It is dropped at the end of the function, before the
/// ways that shut down take it again.
///
/// LIMIT: if the lock itself fails (permissions, limit of descriptors; not "taken", since it
/// waits), nothing is saved, which in the worst case costs the trace of the start's own error. A
/// save without the lock would lose what a command saves between the read and the write.
///
/// The merge puts no own policy anchor behind a foreign one for another policy
/// (`SaveError::Unwritten(AuditError::AnchorConflict)` in [`BootPersistError::Save`]); how the
/// start answers that is in [`reject_overtaken_start`].
pub(super) fn persist_boot_audit(
    audit: &mut KeyedChain,
    audit_path: &Path,
) -> Result<(), BootPersistError> {
    let mut held = audit
        .lock_blocking(audit_path)
        .map_err(BootPersistError::Lock)?;
    held.merge_and_save(audit_path)
        .map_err(BootPersistError::Save)
}

/// Why [`persist_boot_audit`] failed: the audit lock or the save. The text names the stage before
/// the cause; for the save, the variant of `SaveError` names it.
pub(super) enum BootPersistError {
    Lock(crate::audit::LockError),
    Save(crate::audit::SaveError),
}

impl std::fmt::Display for BootPersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock(e) => write!(f, "audit lock for boot persist: {e}"),
            Self::Save(e) => write!(f, "{e}"),
        }
    }
}

/// Records that a start is rejected, before `cmd_start` ends with exit 1: the event goes into the
/// chain, with what has started the gateway in front of its detail, then [`persist_boot_audit`]
/// saves it, so this is only for AFTER the start-load lock is released.
///
/// Returns one line for an append that failed and one for a save that did not finish; no line means
/// that it is recorded and saved. The caller prints them.
pub(super) fn book_boot_refusal(
    audit: &mut KeyedChain,
    audit_path: &Path,
    event: &AuditEvent<'_>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let detail = crate::caller::Writer::of_this_process().in_front_of(event.detail);
    let event = &AuditEvent {
        detail: &detail,
        ..*event
    };
    if let Err(e) = audit.append(event) {
        lines.push(format!(
            "CRITICAL: cannot append {}: {}",
            event.event_kind.as_str(),
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    if let Err(e) = persist_boot_audit(audit, audit_path) {
        lines.push(format!(
            "CRITICAL: error exit: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    lines
}

/// The event of a rejected start: `GATEWAY_START_REJECTED` with the subject `system`, the action
/// `start` and the decision `deny`. `reason_code` and `detail` name the stage and its message.
/// `policy_hash` is the hash of the checked policy, or `audit::POLICY_HASH_NONE` as long as none is
/// checked or if the checked one is no longer the confirmed one ([`reject_overtaken_start`]).
pub(super) fn start_rejected_event<'a>(
    reason_code: AuditReason,
    policy_hash: &'a str,
    detail: &'a str,
) -> AuditEvent<'a> {
    AuditEvent {
        event_kind: EventKind::GatewayStartRejected,
        policy_hash,
        subject_id: "system",
        action: "start",
        decision: AuditDecision::Deny,
        reason_code,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    }
}

/// `SECRET_STORE_SPEC` §6.2 point 9 (b): the recovery of an open intent of the secret store at the
/// start of the daemon.
///
/// ⛔ The caller HOLDS the start-load lock of the audit, and the chain is in its held mode (the type
/// [`crate::audit::LockedChain`]), so the saves and a cap rotation of the recovery do not take it
/// again. `save_to_file` writes the trace of a `LockFailed`, since nobody else writes under the
/// held lock. The `flock` of the store has to be free, since the recovery takes it itself
/// (LOCK_NB).
///
/// §6.2 point 9 (d): every error ends the start; `LockFailed` leaves a trace
/// too.
pub(super) fn recover_secret_intent_at_boot(
    dir: &Path,
    store_key: &crate::key_root::StoreKey,
    audit: &mut crate::audit::LockedChain<'_>,
    audit_path: &Path,
) -> Result<(), String> {
    let store = crate::secret_store::FileSecretStore::new(dir);
    // `SECRET_STORE_SPEC` §8.1, the duty of the caller: subject_id="uid:<UID>".
    let subject_id = crate::cli_provider::operator_id();
    let Err(e) = store.recover_pending_secret_op(store_key, audit, &subject_id) else {
        return Ok(());
    };
    if matches!(e, crate::secret_store::SecretStoreError::LockFailed(_)) {
        // The text starts with the prefix `lock:` of its class (`SECRET_STORE_SPEC` §8);
        // `push_record` sanitizes it.
        let detail = format!("{e}");
        if let Err(ae) = audit.append(&AuditEvent {
            event_kind: EventKind::SecretStoreFailed,
            policy_hash: crate::audit::POLICY_HASH_NONE,
            subject_id: &subject_id,
            action: "secret_store",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: &detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        }) {
            diag!(
                "CRITICAL: cannot append secret-store lock trace: {}",
                crate::sanitize::sanitize_cli_echo(&ae.to_string())
            );
        } else if let Err(se) = audit.save_to_file(audit_path) {
            diag!(
                "CRITICAL: secret-store lock trace: {}",
                crate::sanitize::sanitize_cli_echo(&se.to_string())
            );
        }
    }
    Err(crate::cli_secret::told(&e))
}

/// What I1 hands to the init: the proof that the home is set up, the held `gateway.lock`, and what
/// is known of a predecessor that crashed (its PID and the time of its start), which I4 puts into
/// the event `GATEWAY_CRASH_DETECTED`.
struct BootHome<'a> {
    initialized: crate::cli_util::InitializedHome<'a>,
    gateway_lock: crate::cli_provider::GatewayLock,
    crashed_pid_info: Option<(u32, u64)>,
}

/// I1: the check of the home, whether it is set up, and what is known of the predecessor.
///
/// The home is a real directory of the own account with exactly 0700
/// (`cli_util.rs::verify_state_dir`), and it is set up: there is a `config.toml`, and the root file
/// is read (`cli_util.rs::examine_initialization`). Both are checked BEFORE every other step of the
/// start and in both modes of the socket, since in the hardened mode the check of the bind sees
/// only the directory next to the home.
///
/// Then the start waits for `gateway.lock` and holds it until RT1 returns. The check for a daemon,
/// removing the PID file, the load and the bind are under it, so no command that takes the lock
/// checks or writes at the same time, and a second start checks only when this one is up or has
/// failed.
///
/// No daemon may run. A PID file that was left behind stays until the new run begins
/// ([`remove_pid_file_of_last_run`]); if there is a directory in its place, the start ends here
/// with the cause.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i1_state_dir_and_forensics(
    home_dir: crate::cli_util::AbsolutePath<'_>,
) -> Result<BootHome<'_>, i32> {
    let dir = home_dir.as_path();
    // I1: the check of the home comes before the passphrase, the check for a daemon and any write,
    //     so a home that is refused stays untouched.
    let home = match crate::cli_util::VerifiedHome::check(home_dir, crate::cli_util::process_uid())
    {
        Ok(home) => home,
        Err(fault) => {
            crate::cli_util::report_home_fault(dir, &fault);
            return Err(1);
        }
    };
    let initialized = match crate::cli_util::examine_initialization(&home)
        .and_then(|found| found.into_initialized())
    {
        Ok(initialized) => initialized,
        Err(fault) => {
            crate::cli_util::report_home_fault(dir, &fault);
            return Err(1);
        }
    };
    // I1: gateway.lock comes after the check of the home (a home that is refused stays untouched)
    //     and before the check for a daemon.
    let gateway_lock = match crate::cli_provider::acquire_gateway_lock_blocking(dir) {
        Ok(lock) => lock,
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return Err(1);
        }
    };

    // I1: whether a daemon runs already, BEFORE the passphrase: nobody should type it only to read
    //     "already running".
    if is_daemon_running(home_dir) {
        diag!("error: daemon already running (socket responsive)");
        return Err(1);
    }
    // The PID and the time of the start of the previous daemon, if its PID file is there and it is
    // gone; they go into `GATEWAY_CRASH_DETECTED`.
    let crashed_pid_info = match crate::cli_provider::daemon_of_pid_file(dir) {
        crate::cli_provider::DaemonOfPidFile::Runs(pid) => {
            crate::cli_provider::report_silent_daemon(pid, ", then start again");
            return Err(1);
        }
        crate::cli_provider::DaemonOfPidFile::Gone(said) => said,
    };
    // A directory could not be removed later; the operator learns that BEFORE typing the
    // passphrase.
    if std::fs::symlink_metadata(dir.join(PID_FILE)).is_ok_and(|entry| entry.is_dir()) {
        let cause = std::io::Error::from_raw_os_error(libc::EISDIR);
        return Err(report_pid_file_that_stays(dir, &cause));
    }
    Ok(BootHome {
        initialized,
        gateway_lock,
        crashed_pid_info,
    })
}

/// Removes the PID file of the previous run. Until then it stays, so if a start fails before this,
/// the next one can again name the crash with its PID and time. `Err(code)` is the exit code of a
/// failure that is reported.
///
/// ⛔ Call it before the `GATEWAY_STARTED` of the new run (I10): if the run failed after that, the
/// next start would take the PID for the one of this run.
pub(super) fn remove_pid_file_of_last_run(dir: &Path) -> Result<(), i32> {
    remove_pid_file(dir).map_err(|e| report_pid_file_that_stays(dir, &e))
}

/// Reports a PID file that cannot be removed, and what helps; returns the exit
/// code.
fn report_pid_file_that_stays(dir: &Path, cause: &std::io::Error) -> i32 {
    diag!(
        "error: cannot remove the stale pid file: {}",
        crate::sanitize::sanitize_cli_echo(&cause.to_string())
    );
    diag!(
        "hint:  remove {} by hand, then start again",
        sanitize_path_display(&dir.join(PID_FILE))
    );
    1
}

/// The keys of the start, from ONE input of the passphrase: the key of the secret store and whether
/// its memory could be locked, the HMAC key of the audit, the signing key of the kill switch with
/// the root file, and the verifying key computed from it. None of them is optional: the start runs
/// only for a home that is set up, whose root file has been read (I1).
struct BootCredentials {
    store_key: crate::key_root::StoreKey,
    mlock_ok: bool,
    hmac_key: zeroize::Zeroizing<[u8; 32]>,
    ks_root: (zeroize::Zeroizing<[u8; 32]>, crate::key_root::RootFile),
    ks_verifying_key: ed25519_dalek::VerifyingKey,
}

/// I2: ONE input of the passphrase opens the master key from the root file that I1 has read (the
/// file is not read again), and from it follow the keys of the secret store, of the audit HMAC and
/// of the signature of the kill switch. The passphrase and the master key are dropped after that:
/// the daemon holds only the three keys.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i2_credentials(
    home: crate::cli_util::InitializedHome<'_>,
    read_pass: PassphraseReader,
) -> Result<BootCredentials, i32> {
    // I2: read the passphrase once; reading it twice would mean typing it twice and would fail with
    //     the input from a pipe.
    let passphrase = match read_pass("Passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            diag!(
                "error: passphrase: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return Err(1);
        }
    };

    // I2: the three keys from the ONE master key (I-45). The key of the kill switch is needed only
    //     in I6 and is CARRIED there; opening the root a second time would cost a second Argon2
    //     computation.
    //     ⛔ The key of the secret store and the value of `audit_and_ks_keys` are a pair of
    //     different types. The key of the audit HMAC and the one of the kill switch have the same
    //     type and keep their names, or they could be mixed up.
    let keys =
        crate::cli_util::open_root_with_passphrase(home.rooted(), &passphrase).and_then(|root| {
            let derivation =
                |e: crate::secret_store::SecretStoreError| format!("key derivation: {e}");
            Ok((
                root.store_key().map_err(derivation)?,
                root.audit_and_ks_keys().map_err(derivation)?,
            ))
        });
    drop(passphrase);
    let (
        store_key,
        crate::key_root::DerivedKeys {
            audit_hmac: hmac_key,
            ks_signing,
        },
    ) = match keys {
        Ok(keys) => keys,
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return Err(1);
        }
    };
    // The root file is CARRIED until the `ProxyState` is built (RT1): unlocking a session in the
    // daemon (`proxy.rs::AdminState`) opens the same hull, or it would compare another key. It is
    // no secret. The key and the root file are ONE pair in the type: whoever has the signing key
    // has the root file.
    let key_root = home.into_root_file();

    // I2: mlock (I-45 (b)). The key of the secret store lives as long as the daemon
    //     (`ProxyState::store_key`). Its bytes are on the heap and keep their address when it is
    //     moved, so the lock still counts in the `ProxyState`. It counts for the whole run: nothing
    //     frees the page, and there is NO munlock, since the end of the process does that. If it
    //     fails, that is a visible warning and does NOT stop the start; `mlock_ok` carries the REAL
    //     result into the start report and into GATEWAY_STARTED.
    let mlock_ok = crate::secret_store::mlock_for_lifetime(store_key.bytes());
    if !mlock_ok {
        diag!(
            "warning: mlock unavailable - secret-store key pages may swap to disk; \
             consider encrypted swap"
        );
    }

    // The verifying key, for the state of the kill switch before a reset. This only borrows; the
    // signing key is moved in I6.
    let ks_verifying_key = ed25519_dalek::SigningKey::from_bytes(&ks_signing).verifying_key();
    let ks_root = (ks_signing, key_root);

    Ok(BootCredentials {
        store_key,
        mlock_ok,
        hmac_key,
        ks_root,
        ks_verifying_key,
    })
}

/// The loaded and checked config with the request parts of each provider, and, only in a build with
/// the mock connector, whether it has mock providers: I10 records every active mock, so this is
/// carried there instead of being found out a second time.
struct BootConfig {
    config: crate::config::CheckedConfig,
    #[cfg(feature = "mock-connector")]
    has_mock: bool,
}

/// I3: loads the config, which has to be valid before the reset of the audit archives something
/// that cannot be taken back; and a mock provider needs an explicit permission.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i3_config(
    dir: &Path,
    #[cfg(feature = "mock-connector")] allow_mock: bool,
) -> Result<BootConfig, i32> {
    // I3: load the config, fail-closed and BEFORE the reset of the audit, so nothing is archived
    //     for good with an invalid config.
    let config_path = dir.join(CONFIG_FILE);
    let config = match crate::config::load_checked(&config_path) {
        Ok(c) => c,
        Err(e) => {
            diag!(
                "error: config: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            if let Some(hint) = e.hint() {
                diag!("hint:  {hint}");
            }
            return Err(1);
        }
    };

    // I3: a mock provider only with --allow-mock.
    #[cfg(feature = "mock-connector")]
    let has_mock = config
        .config()
        .providers
        .iter()
        .any(crate::config::is_mock_provider);
    #[cfg(feature = "mock-connector")]
    if has_mock && !allow_mock {
        diag!("error: config contains mock provider(s) — use --allow-mock to allow");
        return Err(1);
    }

    Ok(BootConfig {
        config,
        #[cfg(feature = "mock-connector")]
        has_mock,
    })
}

/// I4: the audit under the start-load lock. The recovery of a rotation comes before the load; then
/// the load, which may reset the chain, the check of the tail anchor, the records of a crash and of
/// a root override, the context for the rotation and the recovery of an intent of the secret store.
///
/// ⛔ The lock is taken and released here. Every save of this phase is made at once and under it,
/// also the one in `archive_and_reset_audit`, which writes with a bare `save_to_file`. The chain
/// comes from the lock ([`crate::audit::AuditLock`]) and stays in its held mode until the release.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn boot_i4_audit(
    dir: &Path,
    hmac_key: &[u8; 32],
    ks_verifying_key: &ed25519_dalek::VerifyingKey,
    crashed_pid_info: Option<(u32, u64)>,
    store_key: &crate::key_root::StoreKey,
) -> Result<(KeyedChain, std::path::PathBuf), i32> {
    // I4: load the audit; it is reset only if it is corrupted (`load_or_reset_audit`).
    let audit_path = dir.join(AUDIT_FILE);
    // I-39/§0.M.7: the start loads under the audit lock and waits for commands that write
    // (kill-switch, secret, rotate), so a starting daemon does not load while a command rotates.
    // The guard lives until the end of I4: all saves of the start (crash, root override, recovery
    // of the secret store) are under the same lock, and every early return drops it.
    let mut start_load_lock = match AuditLock::acquire_blocking(&audit_path) {
        Ok(guard) => guard,
        Err(e) => {
            diag!(
                "error: audit lock for start-load: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return Err(1);
        }
    };
    // I-39, the rule for the recovery (§0.M.3), BEFORE the load: it finishes a rotation that a
    // crash interrupted (the live file is missing and the .rotate-tmp is there) or drops a stale
    // temp file; otherwise the load fails closed because of the pending rotation.
    if let Err(e) = crate::audit::recover_pending_rotation(&start_load_lock, hmac_key) {
        diag!(
            "error: audit rotation recovery: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return Err(1);
    }
    let mut audit = load_or_reset_audit(&mut start_load_lock, dir, hmac_key, ks_verifying_key)?;

    // I4: the tail anchor (E7, AUDIT_HMAC_SPEC §7) checks that the chain is COMPLETE, not that it
    // is consistent in itself. ⛔ It has to come AFTER `load_or_reset_audit`, or a chain that was
    // reset would never get to this check.
    if let Err(e) = crate::cli_util::verify_tail_anchor(&audit_path, &audit, hmac_key) {
        diag!(
            "error: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return Err(1);
    }

    detect_crash_at_boot(&mut audit, &audit_path, dir, crashed_pid_info)?;

    book_root_override(&mut audit, &audit_path, crate::boot::read_resuids())?;
    // I4: the context for the rotation, BEFORE the recovery of the secret store: its kinds are NOT
    //     exempt from the cap, and without the context `audit_append.rs::cap_verdict` refuses a
    //     record at the normal cap instead of rotating, so the trace of the recovery would be lost
    //     for an almost full chain. The context depends only on paths and not on the policy. The
    //     REGIME is set only in I5, where the anchored value of the policy is known
    //     (`POLICY_SPEC` §3.4: the policy is not read BEFORE its origin is checked). ONLY the start
    //     of the daemon sets the context: a command without it fails closed at the cap and never
    //     rotates the live file of the daemon. The archive goes to <home>/audit-archive, as by
    //     default for `audit rotate`, so there is ONE place for both.
    audit.set_rotation_ctx(
        audit_path.clone(),
        dir.join(crate::cli_util::AUDIT_ARCHIVE_DIR),
    );
    // I4: the recovery of the secret store (`SECRET_STORE_SPEC` §6.2 point 9 (b)), while the
    //     start-load lock is held and the chain is in its held mode. After `drop(start_load_lock)`
    //     there is no such chain any more, so the call does not compile there (guard-25 checks the
    //     order too).
    let recovery = recover_secret_intent_at_boot(dir, store_key, &mut audit, &audit_path);
    if let Err(e) = recovery {
        diag!(
            "error: secret-store recovery at boot: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return Err(1);
    }

    // The end of I4: the load and its saves are done, and the lock is released. From here EVERY
    // save merges under a lock of its own (until the `ProxyState` through `persist_boot_audit`,
    // after that the mutex of the store and then the lock). A bare `save_to_file` destroys the
    // records of commands that run at the same time.
    let audit = audit.into_chain();
    drop(start_load_lock);

    Ok((audit, audit_path))
}

/// I5: reads the policy, checks its origin against the anchor in the audit, sets the cap regime
/// from the checked policy and certifies config and policy against each other; at the start also
/// the check value of the door (`check_door_opt_in`). A state that is not confirmed and a config
/// that does not fit are recorded in the chain as a rejected start.
///
/// It returns the proof and not the values borrowed from it, since references cannot outlive their
/// owner; the caller binds `config` and `policy` anew right after the call.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i5_policy(
    dir: &Path,
    config: crate::config::CheckedConfig,
    audit: &mut KeyedChain,
    audit_path: &Path,
) -> Result<crate::cli_util::ConsistentConfigPolicy, i32> {
    let policy_json = read_policy_at_boot(dir)?;
    // I5: the origin (POLICY_SPEC §3.4) is checked against the anchor in the audit BEFORE any value
    //     of the policy is used (cap regime and consistency in I5, offline_mode in I8).
    let policy = crate::cli_util::activate_policy_verified(
        &policy_json,
        audit,
        &crate::rate_limiter::RateCounters::new(),
    )
    .map_err(|e| {
        let text = e.to_string();
        diag!("error: {}", crate::sanitize::sanitize_cli_echo(&text));
        // A state that is not confirmed is a rejection and is recorded; the other errors are faults
        // without a record.
        if e.is_unconfirmed_source() {
            diag!("hint:  run 'gateway policy confirm' first");
            let event = start_rejected_event(
                AuditReason::PolicyNotConfirmed,
                crate::audit::POLICY_HASH_NONE,
                &text,
            );
            refuse_boot(audit, audit_path, &event);
        } else if let Some(hint) = crate::cli::activation_hint(&e) {
            diag!("hint:  {hint}");
        }
        1
    })?;

    // I5: the cap regime (I-41) is set here, after the policy is loaded and BEFORE I7. Its value
    //     comes from the policy, which only the check of the origin compares with the anchor, so it
    //     cannot be set earlier. The context for the rotation is there since I4, since it depends
    //     on paths and not on the policy.
    //     ⛔ LIMIT: between the context (I4) and here the default `Rotate` counts. An operator with
    //     `cap_regime = "stop"` would get a rotation instead of a stop in this window, but only if
    //     the normal cap is almost reached AND a recovery is due. At the cap, two groups write
    //     there: the kinds that are exempt (`is_cap_exempt` of `audit_record.rs::EventKind`), which
    //     are GATEWAY_CRASH_DETECTED and GATEWAY_ROOT_OVERRIDE (I4),
    //     KILL_SWITCH_RESET_ON_AUDIT_RESET (the reset in I4) and GATEWAY_START_REJECTED (I5); and
    //     the kinds of the recovery of the secret store (I4), which are NOT exempt and rotate
    //     because of the context instead of being refused. `cli_util::cap_regime_of` is the ONE
    //     source, for the reload too (`proxy_reload.rs::reload_policy`).
    audit.set_cap_regime(crate::cli_util::cap_regime_of(policy.policy()));

    // I5: config and policy have to fit each other. The proof takes both; the phases after this
    //     read them from it, and the `ProxyState` in RT1 takes it. Only the start checks the check
    //     value of the door (`check_door_opt_in`): the reload goes through `certify` too, and there
    //     a policy without a check value closes the door instead of being rejected. `certify` takes
    //     the policy, so its hash is copied before, for the record of a rejection.
    let policy_hash = policy.hash().to_owned();
    crate::cli_util::ConsistentConfigPolicy::certify(config, policy)
        .map_err(|msg| (msg, PROVIDER_MISMATCH_HINT))
        .and_then(|checked| {
            check_door_opt_in(
                checked.config().door_port,
                checked.policy().network.door.as_ref(),
            )
            .map(|()| checked)
            .map_err(|msg| (msg, DOOR_MISMATCH_HINT))
        })
        .map_err(|(msg, hint)| {
            diag!(
                "error: config/policy mismatch: {}",
                crate::sanitize::sanitize_cli_echo(&msg)
            );
            diag!("{hint}");
            let detail = format!("config/policy mismatch: {msg}");
            let event =
                start_rejected_event(AuditReason::ConfigPolicyMismatch, &policy_hash, &detail);
            refuse_boot(audit, audit_path, &event)
        })
}

/// The hint for a provider in the config that the policy does not allow as it stands there; the
/// error before it names the provider. A `remove` or `add` that ended between writing the two files
/// leaves that behind, and `remove` finishes it.
const PROVIDER_MISMATCH_HINT: &str = "hint:  run 'gateway remove <provider>'; 'gateway add \
                                      <provider>' then sets it up again";

/// The hint for a `door_port` in the config without the check value in the policy. A `door on` or
/// `door off` that ended between writing the two files leaves that behind, and `door off` finishes
/// it.
const DOOR_MISMATCH_HINT: &str = "hint:  run 'gateway door off'; 'gateway door on --port <N>' \
                                  then opens the door again";

/// The text of the `policy.json` of the home, within its cap for reading. `Err(1)` is a failure
/// that is reported; if there is no file, with the place where it belongs.
fn read_policy_at_boot(dir: &Path) -> Result<String, i32> {
    crate::cli_util::read_file_bounded_string(
        &dir.join(POLICY_FILE),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    )
    .map_err(|e| {
        crate::cli::report_unread_policy(dir, &e);
        1
    })
}

/// Records the rejection `event` ([`book_boot_refusal`]) and prints what failed in doing so;
/// returns the exit code 1.
fn refuse_boot(audit: &mut KeyedChain, audit_path: &Path, event: &AuditEvent<'_>) -> i32 {
    for line in book_boot_refusal(audit, audit_path, event) {
        diag!("{line}");
    }
    1
}

/// The door needs an opt-in in the config and in the policy; this checks the check value at the
/// start: whoever sets `door_port` needs the check value in the policy (`network.door`), since
/// without it the door would let nobody through. The bind checks the capability for `127.0.0.1`
/// (`listener::door_bind`). Without `door_port` every policy is accepted.
pub(super) fn check_door_opt_in(
    door_port: Option<std::num::NonZeroU16>,
    door: Option<&crate::policy_schema::DoorAccess>,
) -> Result<(), String> {
    if door_port.is_some() && door.is_none() {
        return Err("door_port is set, but the policy has no network.door".to_string());
    }
    Ok(())
}

/// The verified state of the kill switch, with the signing key with which the daemon itself signs,
/// the root file it comes from, the fingerprint for the event of the start, and the verifying key
/// that the live reload uses again.
struct BootKillSwitch {
    ks: KillSwitch,
    ks_signing: ed25519_dalek::SigningKey,
    key_root: crate::key_root::RootFile,
    ks_key_fingerprint: String,
    ks_public_key: ed25519_dalek::VerifyingKey,
}

/// I6: loads the state of the kill switch, checks its signature and binds it exactly to the anchor
/// in the audit. With the open note of a reset in the chain no state file counts, until a deliberate
/// `on` closes it. The signing key is always there, since I1 allows the start only for a home that
/// is set up.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i6_kill_switch(
    dir: &Path,
    ks_root: (zeroize::Zeroizing<[u8; 32]>, crate::key_root::RootFile),
    audit: &KeyedChain,
) -> Result<BootKillSwitch, i32> {
    let (sk_bytes, key_root) = ks_root;
    // I-45 (a): the verifying key is COMPUTED from the signing key, which follows from the master
    // key. There is no file with a public key that an attacker with access to the files could
    // replace with an own one, and no signing key in clear text on the disk.
    // §I-45:ks-signing-key-ram-only (a)
    let ks_signing = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    // The raw bytes are dropped at once (`Zeroizing`). The signing key itself STAYS in the process,
    // since the daemon signs the state of the kill switch itself (`proxy.rs::AdminState`); it is
    // `ZeroizeOnDrop`, and RT1 locks its memory as I2 does for the key of the secret store.
    drop(sk_bytes);
    let ks_public_key = ks_signing.verifying_key();
    // Without an entry of the kill switch the state of `init` counts: number 0, OFF.
    let (chain_seq, chain_active) = kill_switch::last_kill_switch_state(audit)
        .map_err(|e| {
            diag!(
                "error: kill-switch seq from audit: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        })?
        .unwrap_or((0, false));
    // I-5-Ext: the start binds exactly to the anchor in the audit. A state that is older OR newer
    // than the chain fails closed, and so does one that contradicts the chain under the same
    // number.
    //
    // ⛔ After a reset of the chain this binding proves nothing: the state of `init` (number 0, OFF)
    // is genuine and has the number that the new chain expects, whatever the lost one said.
    let state = match kill_switch::unresolved_ks_reset(audit) {
        Some(_) => Err(kill_switch::KsSignError::LostWithChain),
        None => kill_switch::load_verified_state(
            &dir.join(KILL_SWITCH_FILE),
            &dir.join(KILL_SWITCH_SIG_FILE),
            &ks_public_key,
            chain_seq,
            kill_switch::KsSeqBinding::ExactAudit,
        ),
    };
    let active = state
        .and_then(|(active, seq)| {
            if active == chain_active {
                Ok(active)
            } else {
                Err(kill_switch::KsSignError::ContradictsChain {
                    active,
                    seq,
                    chain_active,
                    chain_seq,
                })
            }
        })
        .map_err(|e| {
            diag!(
                "error: kill-switch: {} (state not usable - {})",
                crate::sanitize::sanitize_cli_echo(&e.to_string()),
                crate::cli_kill_switch::STATE_LOST_HINT
            );
            1
        })?;
    let ks = KillSwitch::new();
    if active {
        ks.force_active(true);
    }
    Ok(BootKillSwitch {
        ks,
        ks_signing,
        key_root,
        ks_key_fingerprint: key_fingerprint(&ks_public_key),
        ks_public_key,
    })
}

/// The fingerprint of a verifying key for the chain: its first 8 bytes as hex, never the whole key.
/// It changes only with the master key, so with the root file of another `init`, and shows that the
/// key changed between two starts. Another passphrase leaves it the same.
fn key_fingerprint(key: &ed25519_dalek::VerifyingKey) -> String {
    key.as_bytes()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// That types of other crates zero their keys when they are dropped could go away silently, since
/// each of them does it only with a feature. So the build checks it here, for ALL places where the
/// types are used:
/// - `SigningKey` with the feature `zeroize` of dalek (a default feature);
/// - `aes::Aes256` and `aes_gcm::Aes256Gcm` (the key schedule and the GHASH key) with `zeroize` of
///   `aes` and `aes-gcm`;
/// - `Sha256VarCore` (the state of SHA-256, also in `hmac::Hmac` and `hkdf::Hkdf`) with `zeroize`
///   of `sha2`;
/// - `argon2::Block` with `zeroize` of `argon2`.
///
/// ⚠ `hmac::Hmac` itself does not have the marker, and the buffer in which `hmac` prepares the key
/// is not zeroed.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    fn assert_zeroize<T: zeroize::Zeroize>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
    assert_zeroize_on_drop::<aes::Aes256>();
    assert_zeroize_on_drop::<aes_gcm::Aes256Gcm>();
    assert_zeroize_on_drop::<sha2::block_api::Sha256VarCore>();
    assert_zeroize::<argon2::Block>();
};

/// The result of the check of the own program (I7) once it has passed: the checksum is verified, or
/// there was none to check. There is no third state after it: a mismatch ends the start.
pub(super) enum SelfIntegrity {
    Verified,
    Skipped,
}

/// I7: compares the checksum in the home with the own program ([`check_self_integrity`]). If they
/// differ, the rejection is recorded and the start ends; without a checksum the start goes on with
/// `Skipped`.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i7_integrity(
    dir: &Path,
    audit: &mut KeyedChain,
    audit_path: &Path,
) -> Result<SelfIntegrity, i32> {
    // I7: the check of the own program.
    match check_self_integrity(dir) {
        Ok(true) => Ok(SelfIntegrity::Verified),
        Ok(false) => Ok(SelfIntegrity::Skipped),
        Err(ref msg) => {
            // There is a `binary.sha256`, but it cannot be used or differs: fail-closed.
            diag!(
                "error: self-integrity check failed: {}",
                crate::sanitize::sanitize_cli_echo(msg)
            );
            let event = AuditEvent {
                event_kind: EventKind::SelfIntegrityFailed,
                policy_hash: crate::audit::POLICY_HASH_NONE,
                subject_id: "system",
                action: "start",
                decision: AuditDecision::Deny,
                reason_code: AuditReason::IntegrityMismatch,
                detail: msg,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            };
            Err(refuse_boot(audit, audit_path, &event))
        }
    }
}

/// I8: if the config needs credentials, there has to be a secret store. The phase returns no value;
/// it lets the start go on or ends it.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
fn boot_i8_secrets(
    dir: &Path,
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
) -> Result<(), i32> {
    // I8: the reload uses the SAME function (`cli_util::check_secret_store_present`); the condition
    //     and the reason are in `cli_util::config_requires_secret_store`. Whether the file exists
    //     is found out here and handed in, so the decision itself is pure.
    if let Err(msg) = crate::cli_util::check_secret_store_present(
        policy.network.offline_mode,
        config,
        crate::secret_store::FileSecretStore::new(dir).file_exists(),
    ) {
        diag!("error: {msg}");
        diag!(
            "hint:  run 'gateway secret set <provider>-api-key'  (e.g. anthropic-api-key); if \
             secrets.gwss was lost, restore the gateway home from your backup"
        );
        return Err(1);
    }
    Ok(())
}

/// I10: appends `GATEWAY_STARTED` with the state of the start, then the activation of the policy,
/// and in a build with the mock connector one record for each active mock provider. On stderr it
/// shows the allowlist entries without pins and the destinations with addresses that are not
/// public.
///
/// It returns the mark before its first record. From there on the start drops its records if the
/// save refuses the activation. If an append rotates at the cap here, and the merge of that
/// rotation finds that a foreign anchor for another policy has overtaken the activation, the start
/// is rejected right here ([`reject_overtaken_start`]).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
// Up to ten parameters (seven without the feature) instead of one collecting type: the phase uses
// the results of the phases before it and records a rejection itself, with chain and path, and this
// width IS the coupling. A struct would hide it and not reduce it (`PLAN_SPEC` §0.Q.5-S5 forbids it
// for that reason).
#[cfg_attr(
    feature = "mock-connector",
    expect(
        clippy::too_many_arguments,
        reason = "ten values of the phases before it (seven without the feature); a collecting type would hide the coupling"
    )
)]
pub(super) fn boot_i10_emission(
    audit: &mut KeyedChain,
    audit_path: &Path,
    ks: &KillSwitch,
    ks_key_fingerprint: &str,
    mlock_ok: bool,
    integrity_status: &SelfIntegrity,
    checked: &crate::policy_schema::CheckedPolicy,
    #[cfg(feature = "mock-connector")] config: &crate::config::GatewayConfig,
    #[cfg(feature = "mock-connector")] has_mock: bool,
    #[cfg(feature = "mock-connector")] allow_mock: bool,
) -> Result<crate::audit::ChainMark, i32> {
    let (policy, policy_hash) = (checked.policy(), checked.hash());
    // The records of this start begin here.
    let mark = audit.mark();
    append_started(
        audit,
        policy_hash,
        ks,
        ks_key_fingerprint,
        mlock_ok,
        integrity_status,
    )?;

    // The activation of the policy goes into the chain, the anchor together with the events that
    // make it visible (`cli_util::emit_policy_activation`, POLICY_SPEC §3.4 and §4.9). It is
    // separate from GATEWAY_STARTED: the reload (`proxy_reload.rs::reload_policy`) writes
    // POLICY_ACTIVATED without it.
    //
    // ⛔ What the operator reads is printed here and NOT in `emit_policy_activation`, which only
    // writes records. It comes BEFORE the append, so if that fails, the operator has seen the
    // reason already.
    warn_unpinned(policy);
    crate::cli_util::report_non_public_ips(checked, crate::audit::AuditSink::output(audit));
    if let Err(e) = crate::cli_util::emit_policy_activation(checked, audit, "system") {
        boot_i10_append_failed(audit, audit_path, mark, "policy activation", e);
        return Err(1);
    }

    #[cfg(feature = "mock-connector")]
    if has_mock && allow_mock {
        if let Err(e) = append_active_mocks(audit, config, policy_hash) {
            let what = EventKind::MockProviderActive.as_str();
            boot_i10_append_failed(audit, audit_path, mark, what, e);
            return Err(1);
        }
    }

    Ok(mark)
}

/// Appends `GATEWAY_STARTED` with what has started the gateway and the state of the start; `Err(1)`
/// is a failure that is reported.
/// The event is exempt from the cap and never rotates, so this append cannot meet a conflict of
/// anchors. `ks_key_fingerprint` is never empty, since I6 always has the key.
fn append_started(
    audit: &mut KeyedChain,
    policy_hash: &str,
    ks: &KillSwitch,
    ks_key_fingerprint: &str,
    mlock_ok: bool,
    integrity_status: &SelfIntegrity,
) -> Result<(), i32> {
    let detail = format!(
        "config_ok=true policy_ok=true kill_switch={} ks_key={ks_key_fingerprint} mlock={} \
         integrity={}",
        if ks.is_active() { "active" } else { "inactive" },
        if mlock_ok { "active" } else { "unavailable" },
        match integrity_status {
            SelfIntegrity::Verified => "verified",
            SelfIntegrity::Skipped => "skipped",
        }
    );
    let detail = crate::caller::Writer::of_this_process().in_front_of(&detail);
    audit
        .append(&AuditEvent {
            event_kind: EventKind::GatewayStarted,
            policy_hash,
            subject_id: "system",
            action: "start",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::BootOk,
            detail: &detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .map_err(|e| {
            diag!(
                "error: cannot append GATEWAY_STARTED: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        })
}

/// Shows the allowlist entries without pins; prints nothing if there are none.
fn warn_unpinned(policy: &crate::policy_schema::Policy) {
    let unpinned = policy.unpinned_entries();
    if unpinned.is_empty() {
        return;
    }
    diag!(
        "warning: {}/{} allowlist entries without cert-pinning:",
        unpinned.len(),
        policy.network.allowlist.len()
    );
    for entry in &unpinned {
        diag!(
            "  {} ({})",
            crate::sanitize::sanitize_cli_echo(&entry.id),
            crate::sanitize::sanitize_cli_echo(&entry.host)
        );
    }
}

/// Warns that mock providers are in use, and appends one record for each active one.
#[cfg(feature = "mock-connector")]
fn append_active_mocks(
    audit: &mut KeyedChain,
    config: &crate::config::GatewayConfig,
    policy_hash: &str,
) -> Result<(), crate::audit::AuditError> {
    diag!("WARNING: MOCK MODE ACTIVE — not for production");
    for (provider, mock) in config
        .providers
        .iter()
        .filter_map(|provider| provider.mock.as_ref().map(|mock| (provider, mock)))
    {
        audit.append(&AuditEvent {
            event_kind: EventKind::MockProviderActive,
            policy_hash,
            subject_id: "system",
            action: "start",
            decision: AuditDecision::None,
            reason_code: AuditReason::MockActive,
            detail: &format!(
                "provider:{};mode:{};status_code:{};latency_ms:{}",
                provider.name,
                mock.mode.name(),
                mock.status_code,
                mock.latency_ms
            ),
            resource_ref: "",
            provider: &provider.name,
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })?;
    }
    Ok(())
}

/// An append in I10 that failed. If a foreign anchor for another policy has overtaken the
/// activation (the merge of a cap rotation takes in what is on the disk), the start is rejected as
/// at the save in I11 ([`reject_overtaken_start`]); every other error ends with the message of the
/// append. `what` names the record.
fn boot_i10_append_failed(
    audit: &mut KeyedChain,
    audit_path: &Path,
    mark: crate::audit::ChainMark,
    what: &str,
    e: crate::audit::AuditError,
) {
    match e {
        crate::audit::AuditError::AnchorConflict => {
            reject_overtaken_start(audit, audit_path, mark, &mut |line: &str| diag!("{line}"));
        }
        e => diag!(
            "error: cannot append {what}: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ),
    }
}

/// I11: sets up the signal handler and then saves the audit of the start.
///
/// ⛔ The order in this phase is what matters: the `ShutdownFlag` before the handler, which shares
/// it, and the handler before `GATEWAY_STARTED` is saved. Otherwise a SIGTERM in between would end
/// the process by the default of POSIX without a `GATEWAY_STOPPED`, and the next start would
/// wrongly report a crash. The whitelist for the environment runs earlier, as the first statement
/// of `cmd_start` and before any thread.
///
/// `install` installs the handler ([`SignalInstaller`]); the messages go to `report` (stderr in the
/// program). `mark` comes from I10 ([`boot_i10_emission`]): from there on the start drops its
/// records if the save refuses the activation ([`reject_overtaken_start`]), also after a handler
/// that failed.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn boot_i11_signals(
    audit: &mut KeyedChain,
    audit_path: &Path,
    mark: crate::audit::ChainMark,
    install: SignalInstaller,
    report: &mut dyn FnMut(&str),
) -> Result<std::sync::Arc<crate::proxy::ShutdownFlag>, i32> {
    let shutdown = std::sync::Arc::new(crate::proxy::ShutdownFlag::new());
    if let Err(e) = install(std::sync::Arc::clone(&shutdown)) {
        report(&format!(
            "error: signal handler setup failed: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        match persist_boot_audit(audit, audit_path) {
            Ok(()) => {}
            Err(BootPersistError::Save(crate::audit::SaveError::Unwritten(
                crate::audit::AuditError::AnchorConflict,
            ))) => {
                reject_overtaken_start(audit, audit_path, mark, report);
            }
            Err(ae) => report(&format!(
                "CRITICAL: error exit: {}",
                crate::sanitize::sanitize_cli_echo(&ae.to_string())
            )),
        }
        return Err(1);
    }

    persist_boot_started(audit, audit_path, mark, report)?;

    Ok(shutdown)
}

/// The message and the `detail` of a start whose activation a foreign anchor has overtaken
/// ([`reject_overtaken_start`]).
const POLICY_CHANGED_DURING_START: &str = "policy changed during start - start again";

/// What the start does if a foreign anchor for another policy has overtaken its activation, which
/// the save refuses (`AuditError::AnchorConflict`), in I11 or already in the merge of a cap
/// rotation in I10. It drops its records from `mark` on, names the reason and records
/// `GATEWAY_START_REJECTED` with `POLICY_NOT_CONFIRMED`: the policy checked in I5 is no longer the
/// confirmed one, so `policy_hash` is `none`.
///
/// The messages go to `report`; the caller ends with exit 1.
fn reject_overtaken_start(
    audit: &mut KeyedChain,
    audit_path: &Path,
    mark: crate::audit::ChainMark,
    report: &mut dyn FnMut(&str),
) {
    audit.discard_unsaved_from(mark);
    report(&format!("error: {POLICY_CHANGED_DURING_START}"));
    let event = start_rejected_event(
        AuditReason::PolicyNotConfirmed,
        crate::audit::POLICY_HASH_NONE,
        POLICY_CHANGED_DURING_START,
    );
    for line in book_boot_refusal(audit, audit_path, &event) {
        report(&line);
    }
}

/// I11: saves the records of the start (`GATEWAY_STARTED` and the activation from I10). If the save
/// refuses the activation, the start is rejected ([`reject_overtaken_start`]); every other error
/// ends with its message. The messages go to `report`.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn persist_boot_started(
    audit: &mut KeyedChain,
    audit_path: &Path,
    mark: crate::audit::ChainMark,
    report: &mut dyn FnMut(&str),
) -> Result<(), i32> {
    match persist_boot_audit(audit, audit_path) {
        Ok(()) => Ok(()),
        Err(BootPersistError::Save(crate::audit::SaveError::Unwritten(
            crate::audit::AuditError::AnchorConflict,
        ))) => {
            reject_overtaken_start(audit, audit_path, mark, report);
            Err(1)
        }
        Err(e) => {
            report(&format!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            Err(1)
        }
    }
}

/// What the init hands to the run: exactly the values that RT1 takes, with the `gateway.lock` from
/// I1. The keys are moved and never cloned; what a move leaves behind is in I-8, limit (v).
/// Dropping the whole zeroes them and releases the lock.
pub(super) struct BootState {
    pub(super) checked: crate::cli_util::ConsistentConfigPolicy,
    pub(super) ks: KillSwitch,
    pub(super) ks_signing: ed25519_dalek::SigningKey,
    pub(super) key_root: crate::key_root::RootFile,
    pub(super) ks_public_key: ed25519_dalek::VerifyingKey,
    pub(super) store_key: crate::key_root::StoreKey,
    pub(super) audit: KeyedChain,
    pub(super) audit_path: PathBuf,
    pub(super) shutdown: std::sync::Arc<crate::proxy::ShutdownFlag>,
    pub(super) mlock_ok: bool,
    pub(super) integrity_status: SelfIntegrity,
    pub(super) gateway_lock: crate::cli_provider::GatewayLock,
}

/// The init, I1 to I11: checks the setup, config, audit, policy, kill switch, own program and
/// secrets. Every check fails closed, and there is no degraded mode. It ends when `GATEWAY_STARTED`
/// is saved; the bind and the accept loop follow in `cmd_start`. The cells for the start call this
/// directly. In I11 `install` installs the signal handler ([`SignalInstaller`]).
///
/// `Err(code)` is the exit code, which `cmd_start` returns unchanged.
pub(super) fn boot_init(
    home_dir: crate::cli_util::AbsolutePath<'_>,
    #[cfg(feature = "mock-connector")] allow_mock: bool,
    read_pass: PassphraseReader,
    install: SignalInstaller,
) -> Result<BootState, i32> {
    let dir = home_dir.as_path();
    let BootHome {
        initialized,
        gateway_lock,
        crashed_pid_info,
    } = boot_i1_state_dir_and_forensics(home_dir)?;

    // ⛔ The keys are moved and never cloned: each stays ONE value that is zeroed when dropped; what
    //    a move leaves behind is in I-8, limit (v).
    let BootCredentials {
        store_key,
        mlock_ok,
        hmac_key,
        ks_root,
        ks_verifying_key,
    } = boot_i2_credentials(initialized, read_pass)?;

    // Two variants of the `let`, since Rust allows no `#[cfg]` on an argument of a call (as in
    // `dispatch_with_passphrase`).
    #[cfg(feature = "mock-connector")]
    let i3 = boot_i3_config(dir, allow_mock);
    #[cfg(not(feature = "mock-connector"))]
    let i3 = boot_i3_config(dir);
    let BootConfig {
        config,
        #[cfg(feature = "mock-connector")]
        has_mock,
    } = i3?;

    let (mut audit, audit_path) = boot_i4_audit(
        dir,
        &hmac_key,
        &ks_verifying_key,
        crashed_pid_info,
        &store_key,
    )?;
    // From I4 on the chain has its key itself; the copy from I2 is zeroed here (I-8).
    drop(hmac_key);

    let checked = boot_i5_policy(dir, config, &mut audit, &audit_path)?;
    let (config, policy) = (checked.config(), checked.policy());

    let BootKillSwitch {
        ks,
        ks_signing,
        key_root,
        ks_key_fingerprint,
        ks_public_key,
    } = boot_i6_kill_switch(dir, ks_root, &audit)?;

    let integrity_status = boot_i7_integrity(dir, &mut audit, &audit_path)?;

    boot_i8_secrets(dir, config, policy)?;

    remove_pid_file_of_last_run(dir)?;

    // `mlock_ok` comes from the real lock of the key of the secret store (I2). The policy checked
    // in I5 carries its hash itself, which is exactly the value it was checked against. Nothing is
    // measured or computed a second time.

    // Two variants of the `let`, as for I3.
    #[cfg(feature = "mock-connector")]
    let i10 = boot_i10_emission(
        &mut audit,
        &audit_path,
        &ks,
        &ks_key_fingerprint,
        mlock_ok,
        &integrity_status,
        checked.checked_policy(),
        config,
        has_mock,
        allow_mock,
    );
    #[cfg(not(feature = "mock-connector"))]
    let i10 = boot_i10_emission(
        &mut audit,
        &audit_path,
        &ks,
        &ks_key_fingerprint,
        mlock_ok,
        &integrity_status,
        checked.checked_policy(),
    );
    let mark = i10?;

    let shutdown = boot_i11_signals(&mut audit, &audit_path, mark, install, &mut |line: &str| {
        diag!("{line}")
    })?;

    Ok(BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    })
}

/// `gateway start`, the only entry in the program: the whitelist for the environment, then the init
/// (`boot_init`), then the run (RT1: bind and set up, RT2: accept loop and end). The exit code is
/// the one of the daemon.
pub(super) fn cmd_start(
    home_dir: crate::cli_util::AbsolutePath<'_>,
    #[cfg(feature = "mock-connector")] allow_mock: bool,
    read_pass: PassphraseReader,
) -> i32 {
    // I-49 (5): the whitelist for the environment is the FIRST statement, before every phase and
    // before any thread: `remove_var` next to a running thread that reads the environment is
    // undefined behaviour. The line appears also if the start fails after it, and the cells that
    // spawn the program with a cleared environment check the number in it. It runs only in the
    // program and not in a test build: the cells share the process, and removing variables would
    // affect them all.
    #[cfg(not(test))]
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "the first statement of the start, before any thread"
        )]
        let removed_env = crate::egress::enforce_env_whitelist();
        crate::report::Sink::Direct.notice(format_args!(
            "info: env whitelist applied ({removed_env} vars removed)"
        ));
    }
    let dir = home_dir.as_path();
    // Two variants of the `let`, as for I3 and I10.
    #[cfg(feature = "mock-connector")]
    let init = boot_init(
        home_dir,
        allow_mock,
        read_pass,
        crate::proxy::install_signal_handler,
    );
    #[cfg(not(feature = "mock-connector"))]
    let init = boot_init(home_dir, read_pass, crate::proxy::install_signal_handler);
    // ⛔ The keys are moved and never cloned: each stays ONE value that is zeroed when dropped; what
    //    a move leaves behind is in I-8, limit (v).
    let BootState {
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path,
        shutdown,
        mlock_ok,
        integrity_status,
        gateway_lock,
    } = match init {
        Ok(state) => state,
        Err(code) => return code,
    };

    #[cfg(feature = "mock-connector")]
    let rt1 = boot_rt1_runtime(
        home_dir,
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path.clone(),
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        allow_mock,
        crate::door::DoorRun::start,
        crate::report::DaemonOutput::start,
    );
    #[cfg(not(feature = "mock-connector"))]
    let rt1 = boot_rt1_runtime(
        home_dir,
        checked,
        ks,
        ks_signing,
        key_root,
        ks_public_key,
        store_key,
        audit,
        audit_path.clone(),
        &shutdown,
        mlock_ok,
        &integrity_status,
        gateway_lock,
        crate::door::DoorRun::start,
        crate::report::DaemonOutput::start,
    );
    let Established {
        pid_file,
        bound,
        state,
        door,
        output,
    } = match rt1 {
        Ok(established) => established,
        Err(code) => return code,
    };

    let code = boot_rt2_serve(
        dir,
        &audit_path,
        move |state, shutdown| crate::proxy::accept_loop(bound, state, shutdown),
        state,
        shutdown,
        door,
        output,
    );
    // Only now is there no daemon any more for the other commands.
    drop(pid_file);
    code
}

/// Compares the hash of the own program with the file `binary.sha256` in the home.
/// - `Ok(true)`: the file is there, and the hash is the same.
/// - `Ok(false)`: there is no such file; that is no error.
/// - `Err`: the file is there, but the hash differs, or something cannot be read; fail-closed.
///
/// LIMIT: `env::current_exe()` returns a path, which is resolved once more when it is opened, so
/// this hashes what the path points to at that moment. What protects the path is in the doc of
/// `release.rs::binary_sha256`.
pub(super) fn check_self_integrity(dir: &Path) -> Result<bool, String> {
    let hash_path = dir.join(BINARY_HASH_FILE);
    // I-33: open first, without checking `exists()` before, which would be a race with the read.
    // `NotFound` means that there is no hash: `Ok(false)`, which is no error.
    let expected = match crate::cli_util::read_file_bounded_string(
        &hash_path,
        crate::cli_util::MAX_BINARY_HASH_FILE_BYTES,
    ) {
        Ok(s) => s.trim().to_lowercase(),
        Err(crate::cli_util::ReadError::NotFound) => return Ok(false),
        Err(e) => return Err(format!("cannot read binary.sha256: {e}")),
    };

    if expected.is_empty() {
        return Err("binary.sha256 is empty".to_string());
    }
    // The form: exactly 64 hex characters (SHA-256).
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "binary.sha256 invalid format (expected 64 hex chars, got {})",
            expected.len()
        ));
    }

    let binary_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return Err(format!("cannot determine binary path: {e}")),
    };

    let actual = crate::release::binary_sha256(&binary_path)
        .map_err(|e| format!("cannot hash binary: {e}"))?;

    if actual != expected {
        return Err(format!(
            "binary hash mismatch: expected {expected}, got {actual}"
        ));
    }

    Ok(true)
}
