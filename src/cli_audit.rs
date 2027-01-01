//! The commands `audit rotate`, `audit reanchor`, `audit verify` and `audit fingerprint`.
//!
//! A child module of `cli`, whose private items it sees through `use super::*`; `pub(super)` is
//! what `cli` or its cells need.

use super::*;

/// `gateway audit rotate [--archive-dir <path>]` archives the chain and goes on with it in a new
/// file (I-39, `PLAN_SPEC` §0.M.5). That is not `archive_and_reset_audit`, which starts a new
/// chain.
///
/// As I1 of the start, it asks for a running daemon BEFORE the passphrase, so nobody types it only
/// to read that. What counts is the check in `rotate_audit_for_cap`: it asks again and does not
/// wait for the lock.
///
/// It does NOT use `load_from_file` but a streaming scan. The scan checks with the key from the
/// root file of the proof, opened with the passphrase: a chain built without the key fails there,
/// and the rotation never makes it look genuine.
pub(super) fn cmd_audit_rotate(
    home: &crate::cli_util::InitializedHome<'_>,
    archive_dir_arg: Option<&String>,
) -> i32 {
    let dir = home.path();
    if daemon_lives(home.absolute()) {
        let pid = read_pid_file(dir).map(|(p, _)| p).unwrap_or(0);
        diag!("error: gateway daemon is running (pid={pid}) - stop daemon before rotation");
        return 1;
    }
    // The HMAC key from the passphrase; any failure ends here.
    let hmac_key = match derive_hmac_key_interactive(home.rooted()) {
        Ok(k) => k,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };
    let audit_path = dir.join(AUDIT_FILE);
    let archive_dir = match archive_dir_arg {
        Some(p) => std::path::PathBuf::from(p),
        None => dir.join(crate::cli_util::AUDIT_ARCHIVE_DIR), // the default of §0.M.5
    };
    // The probe for the daemon is handed in, since the audit module knows nothing of the commands.
    // The number comes from the PID file (0 is unknown).
    let daemon_probe = || {
        if daemon_lives(home.absolute()) {
            Some(read_pid_file(dir).map(|(p, _)| p).unwrap_or(0))
        } else {
            None
        }
    };
    // The operator rotates: the pivot names what caused it and who (`uid:<N>`, `POLICY_SPEC` §3.4,
    // as in `cmd_policy_confirm`), and this command with what has started it (`POLICY_SPEC` §6.4).
    let subject_id = crate::cli_provider::operator_id();
    let who = crate::caller::Writer::of_this_process().in_pivot();
    match crate::audit::rotate_audit_for_cap(
        &audit_path,
        &archive_dir,
        &hmac_key,
        daemon_probe,
        crate::audit::RotationTrigger::Command {
            subject_id: &subject_id,
            who: &who,
        },
    ) {
        Ok(report) => {
            // §0.M.5: the diagnosis goes to stderr, stdout is for machines.
            diag!(
                "info: audit rotated -> {} ({} records, last_hash={})",
                sanitize_path_display(&report.archive_path),
                report.records_archived,
                crate::sanitize::sanitize_cli_echo(&report.last_record_hash)
            );
            diag!(
                "info: new audit.json initialized with continuity prev_hash (seq={})",
                report.pivot_seq
            );
            out!("{}", sanitize_path_display(&report.archive_path));
            0
        }
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            if let Some(live) = e.live_chain() {
                report_chain_remedy(live);
            }
            1
        }
    }
}

/// `gateway audit reanchor [--confirm]` sets the tail anchor E7 to the current end of the chain
/// (`AUDIT_HMAC_SPEC` §7 »Entstehung + Fehlen«). If the chain has no anchor of the secret store, it
/// also certifies the counter in the file of the store (`SECRET_STORE_SPEC` §5.6): ONE step for all
/// that a reset of the chain has made worthless. Without a store file the passphrase only vouches
/// for the chain after the reset and not for its owner before it (`AUDIT_HMAC_SPEC` §7 »Grenzen«).
///
/// The question is asked without the audit lock: a short lock finds out what there is to write
/// ([`reanchor_plan`]), and after the question it is written under the lock only if the disk still
/// has the same chain ([`write_reanchor_plan`]).
///
/// ⛔ It is the only command that accepts a chain whose tail anchor does not match, and it always
/// needs a confirmation. Do NOT add a way that does it by itself (`AUDIT_HMAC_SPEC` §7).
pub(super) fn cmd_audit_reanchor(
    home: &crate::cli_util::InitializedHome<'_>,
    confirm_flag: bool,
) -> i32 {
    let dir = home.path();
    // The passphrase is read ONCE. From the ONE master key follow the HMAC key of the chain and the
    // key of the secret store; decrypting the store with it is what certifies the counter.
    let keys = crate::cli_util::open_root_interactive(home.rooted()).and_then(|root| {
        let audit = root
            .audit_hmac()
            .map_err(|e| format!("key derivation: {e}"))?;
        let store = root
            .store_key()
            .map_err(|e| format!("key derivation: {e}"))?;
        Ok((audit, store))
    });
    let (key, store_key) = match keys {
        Ok(keys) => keys,
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return 1;
        }
    };
    let audit_path = dir.join(AUDIT_FILE);
    let plan = match reanchor_plan(dir, &audit_path, &key, store_key) {
        Ok(Some(plan)) => plan,
        Ok(None) => return 0,
        Err(code) => return code,
    };
    diag!("audit chain to be anchored:");
    diag!("  records:  {}", plan.chain.records().len());
    diag!("  last seq: {}", plan.target);
    if let Some(counter) = plan.store_counter {
        diag!("  secret store: no anchor in the chain — will be re-anchored at counter {counter}");
    }
    if !operator_agrees(
        confirm_flag,
        "audit reanchor",
        "Anchor this chain state? [y/N] ",
        "aborted — anchor unchanged",
    ) {
        return 1;
    }
    write_reanchor_plan(&audit_path, &key, plan)
}

/// The refusal of `audit reanchor` if the chain has changed since it was shown.
const AUDIT_CHAIN_CHANGED_DURING_CONFIRMATION: &str =
    "audit chain changed during confirmation - run 'gateway audit reanchor' again";

/// What `audit reanchor` writes after the consent: the chain, with an anchor of the store and the
/// note about a discarded line that are not saved yet; the target of the tail anchor; and the state
/// of the disk that both are based on.
struct ReanchorPlan {
    chain: KeyedChain,
    target: u64,
    store_counter: Option<u64>,
    /// [`chain_position`] of the loaded chain before the anchor of the store was added.
    loaded: (usize, Option<String>),
}

/// The length of `chain` and the hash of its last record, which stands for the whole chain, since
/// every record contains the hash of the one before.
fn chain_position(chain: &AuditStore) -> (usize, Option<String>) {
    (
        chain.records().len(),
        chain.records().last().map(|r| r.record_hash.clone()),
    )
}

/// Finds out under a short audit lock what `audit reanchor` would write: it compares the tail
/// anchor with the loaded chain, refuses an empty one (`AUDIT_HMAC_SPEC` §7), appends the anchor of
/// the store in memory (decrypting with `store_key`, which is then dropped), and after it the note
/// about a line that the load discarded. `None`: there is nothing to do, which is reported. The lock
/// is released before the question. `Err` is the exit code of a failure that is reported.
fn reanchor_plan(
    dir: &Path,
    audit_path: &Path,
    key: &[u8; 32],
    store_key: crate::key_root::StoreKey,
) -> Result<Option<ReanchorPlan>, i32> {
    let mut audit_lock = acquire_audit_lock_reported(audit_path)?;
    let mut audit = match audit_lock.load_without_tail_anchor(key) {
        Ok(chain) => chain,
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return Err(1);
        }
    };
    // The tail anchor is compared with the chain as LOADED, before a record is added.
    let tail_matches = match crate::cli_util::verify_tail_anchor(audit_path, &audit, key) {
        Ok(_) => true,
        Err(e) => {
            diag!("{}", crate::sanitize::sanitize_cli_echo(&e.to_string()));
            false
        }
    };
    // ⛔ BEFORE the anchor of the store, which would fill an empty chain: nothing would then say what
    // the lost one said, such as that the kill switch was on.
    let Some(loaded_end) = audit.records().last().map(|last| last.seq) else {
        diag!("error: audit chain is empty — nothing to anchor");
        return Err(1);
    };
    let loaded = chain_position(&audit);
    // The anchor of the store, only if the chain has none. The record is then in memory and reaches
    // the disk only after the confirmation. An error of the store ends the command BEFORE any
    // write.
    let subject_id = crate::cli_provider::operator_id();
    let store_counter = match crate::secret_store::FileSecretStore::new(dir).reanchor(
        &store_key,
        &mut audit,
        &subject_id,
    ) {
        Ok(counter) => counter,
        Err(e) => {
            diag!(
                "error: secret store: {}",
                crate::sanitize::sanitize_cli_echo(&crate::cli_secret::told(&e))
            );
            return Err(1);
        }
    };
    // The key of the secret store has done its work and does not wait for the question; it is
    // zeroed when dropped.
    drop(store_key);
    // If the command writes the chain, the note about a line that the load discarded is in the plan
    // already: what is shown before the question and the anchor are about the chain as written.
    if store_counter.is_some() {
        audit.note_discarded_line().map_err(|e| {
            diag!(
                "error: audit: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        })?;
    }
    let target = (audit.records().last()).map_or(loaded_end, |last| last.seq);
    if tail_matches && store_counter.is_none() {
        out!("audit tail anchor already matches the chain (seq {target}) — nothing to do");
        return Ok(None);
    }
    Ok(Some(ReanchorPlan {
        chain: audit.into_chain(),
        target,
        store_counter,
        loaded,
    }))
}

/// Writes under the audit lock what [`reanchor_plan`] found out, but only if the disk still has the
/// chain that was loaded; if it has changed meanwhile, that is reported and nothing is written.
/// Returns the exit code.
fn write_reanchor_plan(audit_path: &Path, key: &[u8; 32], plan: ReanchorPlan) -> i32 {
    let mut audit_lock = match acquire_audit_lock_reported(audit_path) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let disk = match audit_lock.load_without_tail_anchor_after(key, plan.chain.named_line()) {
        Ok(chain) => chain_position(&chain),
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return 1;
        }
    };
    if disk != plan.loaded {
        diag!("error: {AUDIT_CHAIN_CHANGED_DURING_CONFIRMATION}");
        return 1;
    }
    let ReanchorPlan {
        chain,
        target,
        store_counter,
        ..
    } = plan;
    let mut audit = audit_lock.hold(chain);
    // As in every write the chain comes FIRST and the anchor AFTER it (`AUDIT_HMAC_SPEC` §7).
    // `save_to_file` writes the chain and touches the tail anchor only if it can be read. If
    // something after that fails, the chain can be written already, and the next run then only sets
    // the tail anchor.
    if let Some(counter) = store_counter {
        if let Err(e) = audit.save_to_file(audit_path) {
            diag!(
                "error: secret store anchor: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            diag!("hint:  re-run 'gateway audit reanchor --confirm'");
            return 1;
        }
        out!("secret store re-anchored at counter {counter}");
    }
    if let Err(e) = crate::audit::write_anchor(audit_path, target, key) {
        diag!(
            "error: cannot write audit tail anchor {}: {}",
            sanitize_path_display(&audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE)),
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return 1;
    }
    out!("audit tail anchor set to seq {target}");
    0
}

/// `gateway audit verify [--with-archives [--archive-dir <path>]]` ALWAYS works with the key from
/// the root file of the proof, opened with the passphrase, so every verdict includes the check of
/// the HMAC. After that both forms compare the live chain with the tail anchor (E7,
/// `cli_util.rs::verify_tail_anchor_at`): if the anchor is missing or invalid, or the live chain
/// ends before it, emptied or deleted too, the verdict is INVALID.
///
/// - Without the flag the live chain is loaded with
///   `audit_chain.rs::KeyedChain::load_without_tail_anchor`, and the anchor is judged here.
/// - With `--with-archives` (I-39 (e), §0.M.4) all archives of the rotation and the live chain are
///   checked as one, by streaming: no records are kept in memory, only a little for every
///   archive.
pub(super) fn cmd_audit_verify(
    home: &crate::cli_util::InitializedHome<'_>,
    with_archives: bool,
    archive_dir_arg: Option<&String>,
) -> i32 {
    let dir = home.path();
    let hmac_key = match derive_hmac_key_interactive(home.rooted()) {
        Ok(k) => k,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };

    if with_archives {
        let audit_path = dir.join(AUDIT_FILE);
        let archive_dir = match archive_dir_arg {
            Some(p) => std::path::PathBuf::from(p),
            None => dir.join(crate::cli_util::AUDIT_ARCHIVE_DIR), // the default of §0.M.5
        };
        return match crate::audit::verify_chain_with_archives(
            &audit_path,
            &archive_dir,
            &hmac_key,
            &crate::report::Sink::Direct,
        ) {
            Ok(report) => {
                // The live chain against the tail anchor: if it was emptied or cut at the end, it
                // is INVALID, even if the archives and the seam are right. After that it has at
                // least one record, so there is at least one era.
                let last_seq = match crate::cli_util::verify_tail_anchor_at(
                    &audit_path,
                    report.live_last_seq.map(|seq| (seq, seq)),
                    &hmac_key,
                ) {
                    Ok(last_seq) => last_seq,
                    Err(e) => {
                        diag!(
                            "audit: INVALID — {}",
                            crate::sanitize::sanitize_cli_echo(&e)
                        );
                        return 1;
                    }
                };
                if report.empty_archives > 0 {
                    diag!(
                        "info: {} empty archive(s) skipped (rotation of an empty audit file)",
                        report.empty_archives
                    );
                }
                if report.era_segments > 1 {
                    // The borders of an era are NOT linked by a hash, so the verdict is "per era"
                    // and claims nothing up to the genesis.
                    diag!(
                        "info: {} key era segments (the chain was reset between them) - each era \
                         verified in itself, boundaries are not machine-linked",
                        report.era_segments
                    );
                    out!(
                        "audit: chain valid per era across {} archive(s) + live \
                         ({} records total, last seq={last_seq}) + HMAC verified",
                        report.archives_verified,
                        report.total_records
                    );
                } else {
                    out!(
                        "audit: full chain valid to genesis across {} archive(s) + live \
                         ({} records total, last seq={last_seq}) + HMAC verified",
                        report.archives_verified,
                        report.total_records
                    );
                }
                0
            }
            Err(e) => {
                diag!(
                    "audit: INVALID — {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                );
                if let Some(live) = e.live_chain() {
                    report_chain_remedy(live);
                }
                1
            }
        };
    }
    // The chain loads only with the key: one built without it fails at the check of the HMAC. A
    // missing file loads as an empty chain, and the tail anchor refuses it.
    match KeyedChain::load_without_tail_anchor(&dir.join(AUDIT_FILE), &hmac_key) {
        Ok(store) => {
            if let Err(e) =
                crate::cli_util::verify_tail_anchor(&dir.join(AUDIT_FILE), &store, &hmac_key)
            {
                diag!(
                    "audit: INVALID — {}",
                    crate::sanitize::sanitize_cli_echo(&e)
                );
                return 1;
            }
            out!(
                "audit: chain valid + HMAC verified ({} records)",
                store.len()
            );
            0
        }
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            1
        }
    }
}

/// `gateway audit fingerprint [--json]` gives the fingerprint of the chain.
///
/// The last `record_hash` stands for the whole chain: every one contains the hash of the record
/// before it. Whoever keeps this value OUTSIDE of the home can check later whether the chain was
/// tampered with, and so also finds a rollback of chain and anchor together, against which the tail
/// anchor in the home (E7, `AUDIT_HMAC_SPEC` §7) cannot do anything.
///
/// Only a verified chain gets a fingerprint; one that is broken, cut at the end or emptied is an
/// error: the chain loads with the key, and the last record comes only from the check of the tail
/// anchor (`cli_util.rs::verify_tail_anchor`).
///
/// It prints seq, `record_hash` and `ts` of the last record and the number of records. There is no
/// field about the HMAC: that it is verified is the condition for any output and no value, and the
/// check of the chain does not read the stored `hmac_present` of a record
/// (`audit_hash.rs::verify_record_step`).
pub(super) fn cmd_audit_fingerprint(
    home: &crate::cli_util::InitializedHome<'_>,
    json: bool,
) -> i32 {
    let dir = home.path();
    let audit_path = dir.join(AUDIT_FILE);
    if !audit_path.exists() {
        diag!(
            "error: no audit file at {}",
            sanitize_path_display(&audit_path)
        );
        return 1;
    }

    let hmac_key = match derive_hmac_key_interactive(home.rooted()) {
        Ok(k) => k,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };

    // Only a chain that is verified with the key and whose last record passes the tail anchor gets
    // a fingerprint; the check returns that record.
    let chain = match KeyedChain::load_without_tail_anchor(&audit_path, &hmac_key) {
        Ok(chain) => chain,
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return 1;
        }
    };
    let last = match crate::cli_util::verify_tail_anchor(&audit_path, &chain, &hmac_key) {
        Ok(last) => last,
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e)
            );
            return 1;
        }
    };
    if json {
        // The values are sanitized BEFORE they are serialized: serde escapes only 0x00 to 0x1F and
        // nothing from 0x7F on. Sanitized values stay valid JSON, without a raw control byte.
        out!(
            "{}",
            serde_json::json!({
                "seq": last.seq,
                "record_hash": crate::sanitize::sanitize_cli_echo(&last.record_hash),
                "ts": crate::sanitize::sanitize_cli_echo(&last.ts),
                "records": chain.len()
            })
        );
    } else {
        out!("seq:           {}", last.seq);
        out!(
            "record_hash:   {}",
            crate::sanitize::sanitize_cli_echo(&last.record_hash)
        );
        out!(
            "ts:            {}",
            crate::sanitize::sanitize_cli_echo(&last.ts)
        );
        out!("records:       {}", chain.len());
    }
    0
}
