//! Saving the chain: whole or appended, the full check of the file, the merge with the foreign
//! records on disk, the archiving of a corrupted file, and the tail anchor after every write. Child
//! module of `audit`.

use crate::sanitize::sanitize_path_display;

use super::anchor::read_anchor;
use super::*;

/// The line of ONE record in the file, compact JSON with its `\n`: the ONE source of this form. Its
/// error does not happen for a record of texts and numbers; it is only handed on.
fn record_line(record: &AuditRecord) -> Result<String, AuditError> {
    let mut line = serde_json::to_string(record)
        .map_err(|e| AuditError::IoError(format!("JSON serialize failed: {e}")))?;
    line.push('\n');
    Ok(line)
}

/// The records as JSONL, one compact JSON line each: the ONE source for `save_to_file` (whole),
/// `append_new_records` (the new ones) and the rotation (file of the pivot, I-39). Its error does
/// not happen for a record of texts and numbers; it is only handed on.
pub(super) fn serialize_records_jsonl(records: &[AuditRecord]) -> Result<String, AuditError> {
    let mut data = String::new();
    for record in records {
        data.push_str(&record_line(record)?);
    }
    Ok(data)
}

/// I-41: the exact bytes of ONE record in the file; if the form differed from the one in the file,
/// the counter of the cap would drift unseen.
/// `audit_cap_tests.rs::exact_measurement_matches_file_bytes` compares them by the size of a saved
/// file.
pub(super) fn record_jsonl_bytes(record: &AuditRecord) -> Result<u64, AuditError> {
    Ok(record_line(record)?.len() as u64)
}

/// Whether `file` holds exactly the records `saved`: for each one its line byte for byte and nothing
/// behind them, and whether they verify as a chain ([`verify_record_step`]). Then the chain in the
/// file verifies too. It holds one line at a time, so the memory it takes does not grow with the
/// file.
///
/// `false` is no verdict on the file, also after an error while reading: whoever gets it has to load
/// the file and judge.
pub(super) fn holds_verified(
    mut file: impl std::io::BufRead,
    saved: &[AuditRecord],
    hmac_key: Option<&[u8; 32]>,
) -> bool {
    let mut in_file = Vec::new();
    let mut prev: Option<(u64, &str)> = None;
    for record in saved {
        let Ok(line) = record_line(record) else {
            return false;
        };
        in_file.resize(line.len(), 0);
        if file.read_exact(&mut in_file).is_err()
            || in_file != line.as_bytes()
            || verify_record_step(record, prev, hmac_key).is_err()
        {
            return false;
        }
        prev = Some((record.seq, &record.record_hash));
    }
    matches!(file.fill_buf(), Ok([]))
}

/// What [`AuditStore::merge_from_disk`] found on disk and did with it — from this follows what the
/// save writes afterwards ([`persist_after`]). `saved_bytes` are the bytes of the checked file up
/// to the last line end before a discarded line; `clean` means that nothing stands behind them,
/// neither a discarded line nor a record without a line end.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum MergeOutcome {
    /// There was no file.
    Missing,
    /// The file was corrupted and is archived: it has the name of the archive too until the whole
    /// chain is written in its place; the note about it stands in the chain.
    Archived,
    /// The file is checked and has no foreign records: `on_disk` records, the saved state or a
    /// prefix of it.
    Verified {
        on_disk: usize,
        saved_bytes: u64,
        clean: bool,
    },
    /// The file is checked, and its foreign records stand in the chain. `same_as_disk`: the chain
    /// in memory is now, record by record, that on disk — no own records not saved yet behind it.
    /// `last_on_disk` is the number of the last record on disk.
    Merged {
        last_on_disk: Option<u64>,
        same_as_disk: bool,
        saved_bytes: u64,
        clean: bool,
    },
}

/// What goes to the disk after the merge.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum Persist {
    /// The disk has every record of the memory to the byte: write nothing; `bytes` is the size of
    /// the file.
    Nothing { bytes: u64 },
    /// The disk has exactly the saved state: append the new records; `bytes` is the size of the
    /// file before that.
    Append { bytes: u64 },
    /// The disk differs — the file is missing, archived or cut off, it ends without a line end or
    /// with a discarded line, or own records stand at a new place: write the whole chain.
    Full,
}

/// What the disk lacks compared with the saved state when the merge writes it whole; every case has
/// its reason in the note ([`AuditStore::note_restore`]).
pub(super) enum DiskLoss {
    /// The file is missing.
    File,
    /// Records at the end are missing.
    Records,
    /// Loading discarded the last line.
    Rest,
}

/// The bytes of the last line that loading discarded, with its line end; 0 if it discarded none or
/// the note about it is written. Only [`AuditStore::load_reporting`] makes a value above 0: a
/// difference in the size of the file cannot take its place, since that also counts a record
/// without a line end.
pub(super) struct DiscardedBytes(pub(super) u64);

/// The state of the memory before [`AuditStore::save_to_file`] writes the note about the discarded
/// line: the number of records, the counter of the bytes and [`DiscardedBytes`] — what
/// [`AuditStore::take_back_note`] restores. The warning about the number of records that writing
/// the note can cause stays given.
struct BeforeNote {
    records: usize,
    total_bytes: u64,
    discarded: u64,
}

/// What to write after the merge, from its outcome, the number `saved` of saved records and `held`
/// of records in memory: the whole chain only if the disk differs, and nothing if there is no new
/// record. Precondition `held >= saved` for `Verified` and `Merged`:
/// [`AuditStore::merge_from_disk`] refuses a violation before.
pub(super) fn persist_after(outcome: &MergeOutcome, saved: usize, held: usize) -> Persist {
    match *outcome {
        MergeOutcome::Verified {
            on_disk,
            saved_bytes,
            clean: true,
        } if on_disk == saved => {
            if held > saved {
                Persist::Append { bytes: saved_bytes }
            } else {
                Persist::Nothing { bytes: saved_bytes }
            }
        }
        MergeOutcome::Merged {
            same_as_disk: true,
            saved_bytes,
            clean: true,
            ..
        } => Persist::Nothing { bytes: saved_bytes },
        MergeOutcome::Missing
        | MergeOutcome::Archived
        | MergeOutcome::Verified { .. }
        | MergeOutcome::Merged { .. } => Persist::Full,
    }
}

/// Whether saving must merge (check the whole file, O(n)) or may only append (O(k)). Pure: it does
/// not touch the file system.
///
/// `measured` is the result of EXACTLY ONE `fs::metadata` of the audit file:
/// - `Some(bytes)` — compared with the last own save; if it differs, another writer or a cut has
///   changed the file: merge.
/// - `None` — the file is missing or **cannot be measured: merge**. If it is missing (first save,
///   or deleted), writing the whole chain creates it and syncs the directory; appending never
///   creates it. If it cannot be measured, that is fail-closed (I-4: an unknown state never leads
///   to the cheaper way).
///
/// ⛔ NO SENTINEL: a failed measurement must NEVER appear as size `0` — that is a VALID value (an
/// empty file), and the error could not be told from a real state. The `Option` keeps the two
/// apart.
///
/// `None` gives no notice of its own, on purpose: a lasting error would cause one per request. The
/// merge itself reports a real defect (the corrupted file is archived, or the error is handed on).
pub(super) fn merge_verdict(measured: Option<u64>, last_saved_file_bytes: u64) -> bool {
    match measured {
        Some(current_bytes) => current_bytes != last_saved_file_bytes,
        None => true,
    }
}

impl AuditStore {
    /// Merges the records on disk that others have written into this store.
    ///
    /// `last_saved_len` is the reference: the number of records that were on disk at the last save.
    /// What follows after them on disk was written by someone else (the CLI) — except own records
    /// that a failed save had already brought into the file: what has the same `record_hash` at the
    /// same place there counts as saved ([`Self::adopt_own_records_on_disk`]).
    ///
    /// Outcome ([`MergeOutcome`]): the file is missing; it was corrupted and is archived (it still
    /// lies at `path`, the note stands in the chain); it is checked and has no foreign records; or
    /// its foreign records stand in the chain.
    ///
    /// If there are foreign records, the chain is computed anew from `last_saved_len` on: first the
    /// foreign records, then the own ones since the last save.
    ///
    /// Refused BEFORE that: the disk does not continue the saved state, the last record that both
    /// have is another one ([`AuditError::DiskDiverged`]); the youngest own and the youngest
    /// foreign policy anchor do not mean the same policy ([`AuditError::AnchorConflict`], I-55); an
    /// own kill switch record is not above every foreign one ([`AuditError::KillSwitchConflict`],
    /// I-5).
    ///
    /// SECURITY: reads only the own audit file; its chain is verified, so no record that was
    /// tampered with is taken over.
    /// The program calls this only through `merge_and_save_without_lock`, which takes a snapshot
    /// and restores it after an error: a caller without a snapshot could lose own records. That
    /// caller also checks `rotation_wedged`; this fn does NOT, and it gives a corrupted file the
    /// name of the archive.
    pub(super) fn merge_from_disk(
        &mut self,
        path: &std::path::Path,
    ) -> Result<MergeOutcome, AuditError> {
        if !path.exists() {
            // Without a saved state this is the first save: then nothing is missing.
            if self.last_saved_len > 0 {
                self.note_restore(DiskLoss::File, 0, 0)?;
            }
            return Ok(MergeOutcome::Missing);
        }
        let loaded = Self::load_reporting(path, self.hmac_key.clone(), &self.output, self.named);
        let disk_store = match loaded {
            Ok(store) => store,
            // The chain on disk does not verify, so it was tampered with or corrupted. The records
            // in memory are right (never loaded from a corrupted file); the caller writes them as a
            // new file.
            Err(
                e @ (AuditError::SequenceMismatch { .. }
                | AuditError::PrevHashMismatch { .. }
                | AuditError::RecordHashMismatch { .. }
                | AuditError::HmacMismatch { .. }),
            ) => {
                self.set_corrupted_aside(path, &e)?;
                return Ok(MergeOutcome::Archived);
            }
            Err(e) => return Err(e), // IoError and others: the daemon stops
        };
        // What this loading named, no further reading by this chain names again.
        self.named = disk_store.named;
        let disk_len = disk_store.records.len();
        // The size of the checked file as loading counts it: up to the last line end before a
        // discarded line; anything behind that makes the file unclean.
        let saved_bytes = disk_store.last_saved_file_bytes;
        let last_on_disk = disk_store.records.last().map(|record| record.seq);
        let clean = saved_bytes == disk_store.total_bytes;

        self.check_disk_continues(&disk_store.records)?;

        self.adopt_own_records_on_disk(&disk_store.records);
        self.note_disk_loss(disk_len, &disk_store.discarded)?;

        // The foreign records: on disk from `last_saved_len` on; without them there is nothing to
        // merge.
        let external: Vec<AuditRecord> = match disk_store.records.get(self.last_saved_len..) {
            Some(external) if !external.is_empty() => external.to_vec(),
            _ => {
                return Ok(MergeOutcome::Verified {
                    on_disk: disk_len,
                    saved_bytes,
                    clean,
                })
            }
        };

        // The own records since the last save. `check_disk_continues` above guarantees the bound,
        // and `adopt_own_records_on_disk` moves `last_saved_len` on to `records.len()` at most.
        #[expect(
            clippy::indexing_slicing,
            reason = "last_saved_len <= records.len(): check_disk_continues above and adopt_own_records_on_disk"
        )]
        let daemon_new: Vec<AuditRecord> = self.records[self.last_saved_len..].to_vec();

        // I-55: no own anchor behind a foreign one that has confirmed another policy since the last
        // save — refused BEFORE anything is dropped; `merge_and_save_without_lock` leaves the
        // memory as it was.
        if anchor_conflict(&external, &daemon_new) {
            return Err(AuditError::AnchorConflict);
        }
        // I-5: no own kill switch record behind a foreign one with the same or a higher number: the
        // readers of the kill switch take the youngest.
        if kill_switch_conflict(&external, &daemon_new) {
            return Err(AuditError::KillSwitchConflict);
        }

        // Cut back to the common base, then first the foreign records (CLI), after them the own
        // ones with their new place in the chain.
        self.records.truncate(self.last_saved_len);
        for record in external.iter().chain(&daemon_new) {
            self.append_external_record(
                &EventText::from(record),
                record.ts.clone(),
                record.process_pid,
            )?;
        }

        // Without own new records the memory now has the chain on disk — checked record by record,
        // not assumed.
        let same_as_disk = daemon_new.is_empty()
            && self
                .records
                .iter()
                .skip(self.last_saved_len)
                .map(|record| &record.record_hash)
                .eq(external.iter().map(|record| &record.record_hash));
        Ok(MergeOutcome::Merged {
            last_on_disk,
            same_as_disk,
            saved_bytes,
            clean,
        })
    }

    /// The disk continues the saved state or is a prefix of it: the last record that both have is
    /// the same — its `record_hash` binds every one before it through `prev_hash` (the disk is
    /// verified). A state cut off at the end is healed when the caller writes the whole chain; if
    /// it differed inside, that would overwrite foreign records or put own ones behind them at a
    /// wrong place.
    ///
    /// `last_saved_len` is the measure of this verdict and is checked first. It cannot be above
    /// `records.len()`: whatever sets it sets it to `records.len()` or restores a snapshot with its
    /// records, and `discard_unsaved_from` never cuts below it. An error instead of a panic:
    /// `persist_audit` then stops the daemon with GATEWAY_AUDIT_FAILURE, instead of an abort
    /// without a record.
    fn check_disk_continues(&self, disk: &[AuditRecord]) -> Result<(), AuditError> {
        if self.last_saved_len > self.records.len() {
            return Err(AuditError::IoError(format!(
                "internal invariant violated: last_saved_len ({}) > records.len() ({})",
                self.last_saved_len,
                self.records.len()
            )));
        }
        if let Some(last_common) = disk.len().min(self.last_saved_len).checked_sub(1) {
            let own = self.records.get(last_common).map(|r| &r.record_hash);
            let on_disk = disk.get(last_common).map(|r| &r.record_hash);
            if own != on_disk {
                return Err(AuditError::DiskDiverged);
            }
        }
        Ok(())
    }

    /// Puts a file whose chain does not verify (`cause`) aside under the name of its archive,
    /// read-only, and notes it in the own chain; the caller then writes the records from memory. If
    /// another archive lies there already, the file is corrupted again: an error, so the daemon
    /// stops instead of going on like this without end.
    ///
    /// The note stays in the chain as evidence (the save of the caller writes it). It is best
    /// effort and does not enforce the cap: the caller holds the lock, and a rotation would wait
    /// for it. ⛔ Its detail is NOT filtered here: `push_record` sanitizes every field, and the
    /// notices filter what they show.
    fn set_corrupted_aside(
        &mut self,
        path: &std::path::Path,
        cause: &AuditError,
    ) -> Result<(), AuditError> {
        use std::os::unix::fs::PermissionsExt;
        let corrupted_path = corrupted_audit_path(path);
        crate::persist::add_name(path, &corrupted_path).map_err(|e| {
            AuditError::IoError(match e {
                crate::persist::NameError::Taken => crate::sanitize::sanitize_cli_echo(&format!(
                    "audit file corrupted again: {cause} - move the previous archive out of the \
                     gateway home, then try again: {}",
                    sanitize_path_display(&corrupted_path)
                )),
                crate::persist::NameError::Failed(re) => {
                    format!("cannot archive corrupted audit file: {re}")
                }
            })
        })?;
        // Hardening: an error is not fatal, the archive exists, but it is NEVER silent.
        let readonly = std::fs::Permissions::from_mode(0o400);
        let archive_readonly_label = match std::fs::set_permissions(&corrupted_path, readonly) {
            Ok(()) => String::from("ok"),
            Err(e) => {
                self.output.diag(format_args!(
                    "warning: cannot set archive read-only (0o400): {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                ));
                format!("failed:{e}")
            }
        };
        let detail = format!(
            "corruption archived: {} - {cause};archive_readonly={archive_readonly_label}",
            sanitize_path_display(&corrupted_path)
        );
        if let Err(e) = self.append_external_record(
            &EventText::from(&AuditEvent {
                event_kind: EventKind::AuditMergeSkipped,
                policy_hash: POLICY_HASH_NONE,
                subject_id: "system",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::CorruptionArchived,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            }),
            now_rfc3339(),
            std::process::id(),
        ) {
            self.output.diag(format_args!(
                "warning: audit merge-skipped event dropped: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
        }
        self.output.diag(format_args!(
            "CRITICAL: audit file corruption detected ({}) — \
             archived as {}, merge skipped, in-memory records will be saved",
            crate::sanitize::sanitize_cli_echo(&cause.to_string()),
            sanitize_path_display(&corrupted_path)
        ));
        Ok(())
    }

    /// Own records that a failed save had already brought into the file stand there at their place
    /// after `last_saved_len`: the same `record_hash` at the same place is the same record (the
    /// hash binds every one before it through `prev_hash`; another process has another
    /// `process_pid`). They count as saved: `last_saved_len` moves on by them, and only what
    /// follows is foreign.
    pub(super) fn adopt_own_records_on_disk(&mut self, disk: &[AuditRecord]) {
        let saved = self.last_saved_len;
        let adopted = disk
            .iter()
            .skip(saved)
            .zip(self.records.iter().skip(saved))
            .take_while(|(on_disk, own)| on_disk.record_hash == own.record_hash)
            .count();
        self.last_saved_len = self.last_saved_len.saturating_add(adopted);
    }

    /// Notes, before the whole chain is written, what the checked disk lacks compared with the
    /// saved state — records at the end, otherwise the line that loading discarded. Without a loss
    /// it notes nothing, also for a record without a line end. The disk had `on_disk` records.
    fn note_disk_loss(
        &mut self,
        on_disk: usize,
        discarded: &DiscardedBytes,
    ) -> Result<(), AuditError> {
        let &DiscardedBytes(rest_bytes) = discarded;
        let loss = if on_disk < self.last_saved_len {
            DiskLoss::Records
        } else if rest_bytes > 0 {
            DiskLoss::Rest
        } else {
            return Ok(());
        };
        self.note_restore(loss, on_disk, rest_bytes)
    }

    /// Notes that the file is restored: `AUDIT_FILE_RESTORED` with the reason from `loss` and the
    /// `detail` `on_disk:<n>;saved:<m>;rest_bytes:<k>`. If the file or records are missing, a
    /// notice names it; loading has already named a discarded line. The note does not enforce the
    /// cap, like that about a corrupted file. If it cannot be appended, the error is returned.
    fn note_restore(
        &mut self,
        loss: DiskLoss,
        on_disk: usize,
        rest_bytes: u64,
    ) -> Result<(), AuditError> {
        let saved = self.last_saved_len;
        let reason = match loss {
            DiskLoss::File => AuditReason::AuditFileMissing,
            DiskLoss::Records => AuditReason::AuditRecordsMissing,
            DiskLoss::Rest => AuditReason::AuditRestDiscarded,
        };
        let detail = format!("on_disk:{on_disk};saved:{saved};rest_bytes:{rest_bytes}");
        self.append_external_record(
            &EventText::from(&AuditEvent {
                event_kind: EventKind::AuditFileRestored,
                policy_hash: POLICY_HASH_NONE,
                subject_id: "system",
                action: "",
                decision: AuditDecision::None,
                reason_code: reason,
                detail: &detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            }),
            now_rfc3339(),
            std::process::id(),
        )?;
        match loss {
            DiskLoss::File => self.output.diag(format_args!(
                "CRITICAL: audit file missing - restored from memory (saved: {saved})"
            )),
            DiskLoss::Records => self.output.diag(format_args!(
                "CRITICAL: audit file cut short (on disk: {on_disk}, saved: {saved}) - restored \
                 from memory"
            )),
            DiskLoss::Rest => {}
        }
        Ok(())
    }

    /// The number of the last record that the file has by the books of this store; `None` before
    /// the first save.
    fn last_saved_seq(&self) -> Option<u64> {
        let last = self.last_saved_len.checked_sub(1)?;
        self.records.get(last).map(|record| record.seq)
    }

    /// The number in the tail anchor next to `path`; `None` without a key, without a file, and for
    /// an invalid one, which the writing of the anchor reports ([`Self::persist_tail_anchor`]).
    fn anchored_on_disk(&self, path: &std::path::Path) -> Option<u64> {
        let key = self.hmac_key.as_ref()?;
        read_anchor(path, key.bytes()).ok().flatten()
    }

    /// If the tail anchor `anchored` is above `known`, the last number that disk and memory know,
    /// and that is not noted yet, the records between them are missing: the pair of both numbers.
    /// Under the lock the anchor is never ahead of its chain, since the chain is written first.
    fn loss_behind(&self, anchored: Option<u64>, known: Option<u64>) -> Option<(u64, u64)> {
        let (anchored, known) = (anchored?, known?);
        (anchored > known && Some(anchored) > self.tail_anchor).then_some((known, anchored))
    }

    /// Notes records that someone else wrote and that vanished before this store read them
    /// ([`Self::loss_behind`]): nobody can restore them. True if it noted something; the same state
    /// of the anchor is not noted twice.
    fn note_lost_records(
        &mut self,
        anchored: Option<u64>,
        known: Option<u64>,
    ) -> Result<bool, AuditError> {
        let Some((last_seq, anchored)) = self.loss_behind(anchored, known) else {
            return Ok(false);
        };
        self.append_external_record(
            &EventText::from(&AuditEvent {
                event_kind: EventKind::AuditRecordsLost,
                policy_hash: POLICY_HASH_NONE,
                subject_id: "system",
                action: "",
                decision: AuditDecision::None,
                reason_code: AuditReason::AuditRecordsMissing,
                detail: &format!("last_seq:{last_seq};anchored:{anchored}"),
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            }),
            now_rfc3339(),
            std::process::id(),
        )?;
        self.tail_anchor = Some(anchored);
        self.output.diag(format_args!(
            "CRITICAL: audit records lost - the chain ends at seq {last_seq}, the tail anchor \
             records {anchored}"
        ));
        Ok(true)
    }

    /// Whether the file on disk may differ from what THIS store saved last, so that the cheap way
    /// of saving is no longer allowed ([`merge_verdict`]). True does not prove another writer: a
    /// file that is missing or cannot be measured gives true as well (I-4).
    ///
    /// EXACTLY ONE measurement of the size, no writing, no lock. ⛔ Do NOT split it into two calls
    /// (`path.exists()` and `fs::metadata`): between them the file could change.
    ///
    /// A caller MAY ask this without the lock, to save the cost of taking it
    /// (`proxy_booking.rs::merge_chain_from_disk`). The answer is then never the ground of a
    /// statement about security: `merge_and_save` measures again under the lock.
    ///
    /// ⛔ LIMIT: a change on disk that keeps the SIZE is not seen here. It adds no record and breaks
    /// the chain of HMACs. After `MAX_FAST_SAVES_BETWEEN_VERIFY` saves that only append, the next
    /// one with a new record verifies the whole file and finds it. This fn stays free of that
    /// counter: its callers rely on it being cheap.
    ///
    /// Asked by `merge_and_save_without_lock`, by `merge_chain_from_disk` (before both reloads and
    /// in admin routes), by `proxy_admin_routes.rs::toggle_under_lock` under the lock, and by
    /// `KeyedChain::last_secret_store_counter_with_disk`.
    pub(crate) fn merge_required(&self, path: &std::path::Path) -> bool {
        let measured = std::fs::metadata(path).ok().map(|m| m.len());
        merge_verdict(measured, self.last_saved_file_bytes)
    }

    /// Merges what others have written to disk and saves — under the audit lock: in held mode for
    /// `path` (`audit_chain.rs::HeldChain`, [`LockedChain`]) the holder of the chain has it
    /// already, otherwise the fn WAITS for it and releases it when it returns. So between loading
    /// and writing no other writer adds something that would get lost.
    ///
    /// ⛔ ORDER OF THE LOCKS: the secret store calls this fn while it holds its own lock (audit lock
    /// AFTER store lock); the commands of the CLI take the audit lock BEFORE the store lock. This
    /// does not deadlock because everyone takes the store lock without waiting
    /// (`secret_store.rs::acquire_lock`): whoever does not get it gives up.
    ///
    /// Whoever has not held the chain under the lock since loading saves through here, so the
    /// records of the CLI survive every save of the daemon.
    ///
    /// EXACTLY ONE measurement of the size tells whether the disk differs (`merge_verdict`); with
    /// the new records and the counter this gives the way:
    /// - **No new record** and the size unchanged: nothing is written and nothing counted.
    /// - **Append** (the common case, no write by the CLI): the size is unchanged, only the new
    ///   records are appended. **O(k)** instead of O(n).
    /// - **Full check** (the size is unchanged, a new record waits, and the counter of the saves that
    ///   only append is full): the file is read and compared with the saved records, which are
    ///   verified ([`holds_verified`]). If it holds them, the new records are appended; otherwise
    ///   the merge judges. The counter limits how many saves tampering that keeps the size can stay
    ///   hidden.
    /// - **Merge** (the CLI has written, the file is missing or its size **cannot be measured** —
    ///   fail-closed, I-4 — or a new record waits and either the full check fails or the tail anchor
    ///   knows more than this store, [`Self::loss_behind`]): the disk is checked and merged, after
    ///   that nothing is written, the new records are appended, or, only if the disk differs, the
    ///   whole chain is written atomically ([`persist_after`]).
    ///
    /// If saving fails, [`SaveError`] says whether the disk has changed: [`SaveError::Unwritten`] —
    /// the file is as before the call (a corrupted one then has the name of the archive too; the
    /// next save archives it again without effect and replaces it), and after a merge so is the
    /// memory; [`SaveError::Unfinished`] — the file has the new state wholly or in part, and the
    /// memory is not reset.
    pub fn merge_and_save(&mut self, path: &std::path::Path) -> Result<(), SaveError> {
        let _flock = self
            .lock_unless_held(path, Self::acquire_audit_lock_blocking)
            .map_err(|e| SaveError::Unwritten(AuditError::IoError(e.0)))?;
        self.merge_and_save_without_lock(path)
    }

    /// The lock for `path`: `None` if this chain already holds it in held mode for exactly this
    /// path and the lock still lives, otherwise taken with `take` (waiting or not) — it falls with
    /// the value returned. A mode that has expired does not count.
    pub(super) fn lock_unless_held<E>(
        &self,
        path: &std::path::Path,
        take: fn(&std::path::Path) -> Result<AuditFlock, E>,
    ) -> Result<Option<AuditFlock>, E> {
        let live = self.flock_held.as_ref().and_then(std::sync::Weak::upgrade);
        if live.is_some_and(|held| &*held == path) {
            return Ok(None);
        }
        take(path).map(Some)
    }

    /// [`Self::merge_and_save`] WITHOUT taking the lock — for callers that hold it already (both
    /// rotations in `audit_rotation.rs`, at the cap and by the operator), and for the ways whose
    /// lock failed ([`KeyedChain::merge_and_save_without_lock`]): there a merge without the lock is
    /// better than none.
    pub(super) fn merge_and_save_without_lock(
        &mut self,
        path: &std::path::Path,
    ) -> Result<(), SaveError> {
        // See the doc of `rotation_wedged`; this also covers the archiving in
        // `merge_from_disk`.
        if self.rotation_wedged {
            return Err(SaveError::Unwritten(AuditError::IoError(
                "audit store wedged after failed rotation - restart the daemon to run recovery"
                    .to_string(),
            )));
        }
        // The cheap check: EXACTLY ONE measurement of the size, see the doc of
        // `merge_required`.
        let disk_moved = self.merge_required(path);
        // Equal, not "at least": a `last_saved_len` above the number of records is a broken state
        // and must reach the checks further down.
        let nothing_new = self.last_saved_len == self.records.len();
        if !disk_moved && nothing_new {
            // The size as saved and no new record: write nothing, count nothing.
            return Ok(());
        }
        // If the file once had more than this store knows, the merge clears that up, also at the
        // same size: cutting off exactly the foreign records gives the file its old size back.
        let anchored = self.anchored_on_disk(path);
        let more_was_written = self.loss_behind(anchored, self.last_saved_seq()).is_some();
        if !disk_moved && !more_was_written {
            if self.fast_saves_since_verify < MAX_FAST_SAVES_BETWEEN_VERIFY {
                // No merge needed: append only the new records, O(k) instead of O(n).
                self.fast_saves_since_verify = self.fast_saves_since_verify.saturating_add(1);
                return self.append_new_records(path);
            }
            // The counter is full: tampering that keeps the SAME SIZE stays hidden from the daemon
            // for at most this many saves (the size alone would never show it). The merge would
            // load the whole file a second time; it is only needed if the file differs.
            if self.disk_holds_the_saved_chain(path) {
                let appended = self.append_new_records(path);
                // As after a merge: if the disk stayed unchanged, the full counter stays, and the
                // next save checks again.
                if !matches!(appended, Err(SaveError::Unwritten(_))) {
                    self.fast_saves_since_verify = 0;
                }
                return appended;
            }
        }

        // Snapshot, merge, then writing by `persist_after`. The memory is reset if the disk stayed
        // unchanged ([`SaveError::Unwritten`]), around BOTH steps that can fail: an error of
        // `merge_from_disk` AFTER it has cut the records (such as SequenceExhausted) would
        // otherwise lose own records from memory. The counter `total_bytes` belongs to the snapshot
        // too (I-41), or it would not fit the restored records. If saving has changed the disk
        // ([`SaveError::Unfinished`]), the memory follows it: after a reset the next save would
        // take the own records for foreign ones and chain them a second time.
        // Of the records it holds only those not saved yet: neither the merge nor the save after it
        // changes one of the saved records.
        let saved_count = self.last_saved_len.min(self.records.len());
        let snapshot_unsaved: Vec<_> = self.records.iter().skip(saved_count).cloned().collect();
        let snapshot_len = self.last_saved_len;
        let snapshot_bytes = self.last_saved_file_bytes;
        let snapshot_total = self.total_bytes;
        // Part of the snapshot too: after a failed merge the full counter stays, so the next save
        // verifies AGAIN instead of silently leaving the verification out.
        let snapshot_fast = self.fast_saves_since_verify;
        self.fast_saves_since_verify = 0;
        // The merge measures the disk itself and notes what its loading discards; the save after it
        // must not note that once more.
        let snapshot_discarded = std::mem::replace(&mut self.discarded, DiscardedBytes(0));
        let snapshot_tail_anchor = self.tail_anchor;

        let saved = match self.merge_from_disk(path) {
            Err(e) => Err(SaveError::Unwritten(e)),
            Ok(outcome) => self.persist_merged(path, &outcome, anchored),
        };
        if let Err(SaveError::Unwritten(_)) = &saved {
            // Back to the state before the merge
            self.records.truncate(saved_count);
            self.records.extend(snapshot_unsaved);
            self.last_saved_len = snapshot_len;
            self.last_saved_file_bytes = snapshot_bytes;
            self.total_bytes = snapshot_total;
            self.fast_saves_since_verify = snapshot_fast;
            self.discarded = snapshot_discarded;
            self.tail_anchor = snapshot_tail_anchor;
        }
        saved
    }

    /// Whether the file at `path` holds exactly the records saved so far, and they verify
    /// ([`holds_verified`]). `false` also if it cannot be opened: the merge then judges.
    fn disk_holds_the_saved_chain(&self, path: &std::path::Path) -> bool {
        const PIECE: usize = 64 * 1024;
        let file = crate::cli_util::open_bounded(path, MAX_AUDIT_FILE_BYTES);
        let (Ok(file), Some(saved)) = (file, self.records.get(..self.last_saved_len)) else {
            return false;
        };
        let file = std::io::BufReader::with_capacity(PIECE, file);
        let hmac_key = self.hmac_key.as_ref().map(AuditKey::bytes);
        holds_verified(file, saved, hmac_key)
    }

    /// Writes after the merge what [`persist_after`] asks for: nothing (the books follow the
    /// checked disk), the new records, or the whole chain. If the tail anchor `anchored` knows more
    /// than the merge found, the note about the loss is appended first, and the whole chain is
    /// written.
    fn persist_merged(
        &mut self,
        path: &std::path::Path,
        outcome: &MergeOutcome,
        anchored: Option<u64>,
    ) -> Result<(), SaveError> {
        let known = match *outcome {
            MergeOutcome::Merged { last_on_disk, .. } => last_on_disk,
            MergeOutcome::Missing | MergeOutcome::Archived | MergeOutcome::Verified { .. } => {
                self.last_saved_seq()
            }
        };
        if self
            .note_lost_records(anchored, known)
            .map_err(SaveError::Unwritten)?
        {
            return self.save_to_file(path);
        }
        match persist_after(outcome, self.last_saved_len, self.records.len()) {
            Persist::Nothing { bytes } => {
                self.last_saved_len = self.records.len();
                self.follow_disk(bytes);
                Ok(())
            }
            Persist::Append { bytes } => {
                self.follow_disk(bytes);
                self.append_new_records(path)
            }
            Persist::Full => self.save_to_file(path),
        }
    }

    /// The books follow the checked disk of `bytes` bytes; the counter of the cap is its size
    /// (I-41).
    fn follow_disk(&mut self, bytes: u64) {
        self.last_saved_file_bytes = bytes;
        self.total_bytes = bytes;
    }

    /// Marks the present state of the chain for [`KeyedChain::discard_unsaved_from`].
    pub(crate) fn mark(&self) -> ChainMark {
        ChainMark(self.records.last().map(|r| r.seq))
    }

    /// Discards the records after `mark` that are not saved yet — those of an operation whose save
    /// the merge refuses ([`AuditError::AnchorConflict`]) or whose appending failed halfway. Saved
    /// records and the disk stay untouched. The counter of the cap goes down by the bytes of the
    /// discarded records; a warning step whose threshold is no longer exceeded can warn again,
    /// since its record may be among the discarded ones.
    ///
    /// ⛔ The daemon holds the mutex of its chain from `mark` on: otherwise records that other
    /// requests append in between would be discarded too.
    pub(super) fn discard_unsaved_from(&mut self, mark: ChainMark) {
        let after_mark = match mark.0 {
            Some(seq) => self
                .records
                .iter()
                .position(|r| r.seq > seq)
                .unwrap_or(self.records.len()),
            None => 0,
        };
        let cut = after_mark.max(self.last_saved_len);
        // A record that cannot be measured would count 0: the counter would stay too high
        // (fail-closed) until the next save measures the file. It does not happen for a record of
        // texts and numbers.
        let dropped = self
            .records
            .iter()
            .skip(cut)
            .map(|r| record_jsonl_bytes(r).unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        self.records.truncate(cut);
        self.total_bytes = self.total_bytes.saturating_sub(dropped);
        if self.total_bytes <= AUDIT_WARN_80_BYTES {
            self.warned_80 = false;
        }
        if self.total_bytes <= AUDIT_WARN_90_BYTES {
            self.warned_90 = false;
        }
    }

    /// Appends the new records (since `last_saved_len`) to the existing file. Appending is not
    /// atomic: a crash can leave a torn last line, which the next loading discards and names
    /// ([`Self::load_reporting`]).
    ///
    /// The books follow only after `write_all` AND `sync_all`. If one of them fails, they stay, and
    /// the error follows the length of the open file: unchanged is [`SaveError::Unwritten`],
    /// anything else or not measurable is [`SaveError::Unfinished`]. The fn does not cut off what
    /// is left: on the ways without the lock that could hit foreign records. The next save sees the
    /// different size, merges, and finds its own records on disk there ([`Self::merge_from_disk`]).
    /// If the anchor fails after the records were appended, that is [`SaveError::Unfinished`].
    ///
    /// The fn never creates the file: if it is missing, saving merges ([`merge_verdict`]), and
    /// writing the whole chain syncs the directory. It does not follow a symlink at the path
    /// (`O_NOFOLLOW`) and does not wait at a FIFO that nobody reads (`O_NONBLOCK`): opening fails,
    /// and the target of the link stays untouched.
    pub(super) fn append_new_records(&mut self, path: &std::path::Path) -> Result<(), SaveError> {
        // See the doc of `rotation_wedged`.
        if self.rotation_wedged {
            return Err(SaveError::Unwritten(AuditError::IoError(
                "audit store wedged after failed rotation - restart the daemon to run recovery"
                    .to_string(),
            )));
        }
        // A `last_saved_len` above `records.len()` is a bug inside the gateway. Without this check
        // new records would silently never reach the disk.
        let Some(unsaved) = self.records.get(self.last_saved_len..) else {
            return Err(SaveError::Unwritten(AuditError::IoError(format!(
                "internal invariant violated: last_saved_len ({}) > records.len() ({})",
                self.last_saved_len,
                self.records.len()
            ))));
        };
        if unsaved.is_empty() {
            return Ok(()); // Nothing new to save
        }

        let data = serialize_records_jsonl(unsaved).map_err(SaveError::Unwritten)?;

        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| {
                SaveError::Unwritten(AuditError::IoError(format!("open for append failed: {e}")))
            })?;
        let appended = (|| {
            f.write_all(data.as_bytes())
                .map_err(|e| AuditError::IoError(format!("append write failed: {e}")))?;
            f.sync_all()
                .map_err(|e| AuditError::IoError(format!("fsync append failed: {e}")))
        })();
        if let Err(e) = appended {
            return Err(match f.metadata() {
                Ok(meta) if meta.len() == self.last_saved_file_bytes => SaveError::Unwritten(e),
                _ => SaveError::Unfinished(e),
            });
        }

        self.last_saved_len = self.records.len();
        // The size before plus the bytes written, not a new measurement: if that failed, the
        // counter would be 0 (fail-open). The caller has JUST checked that the file has
        // `last_saved_file_bytes`, under the audit lock except on the ways without it, so the sum
        // is the size of the file.
        self.last_saved_file_bytes = self.last_saved_file_bytes.saturating_add(data.len() as u64);
        self.total_bytes = self.last_saved_file_bytes;
        self.persist_tail_anchor(path)
            .map_err(SaveError::Unfinished)
    }

    /// Writes the tail anchor for the present state of the chain (E7, `AUDIT_HMAC_SPEC` §7).
    ///
    /// ⛔ EVERY way that writes the file calls this as its LAST step: first the chain, then the
    /// anchor. Appending (`append_new_records`) does not go through `save_to_file`, so both must
    /// call it; otherwise the anchor would stand still while the daemon runs.
    ///
    /// Without an HMAC key there is no anchor, as there is no HMAC in the records.
    ///
    /// ⛔ HIGH WATER MARK (`AUDIT_HMAC_SPEC` §7): the anchor NEVER goes down. It is written only for
    /// a higher number; for the same one the bytes would be the same.
    /// ⛔ If it is missing after this store has written it, it is NOT made anew: otherwise deleting
    /// it would hide what had vanished from the chain before. Only who has never written it may
    /// create it (first save, `gateway audit reanchor`).
    /// To lower it on purpose there is `gateway audit reanchor`, which calls `write_anchor` itself.
    /// An anchor that is unreadable or forged is an error.
    /// LIMIT: if the audit lock fails, `proxy_booking.rs::persist_audit` and, when the daemon ends
    /// or its start aborts, `cli_boot_run.rs::close_chain` and
    /// `cli_boot_run.rs::save_chain_before_exit` save without it
    /// (`KeyedChain::merge_and_save_without_lock`) — there, another writer can come between reading
    /// and writing the anchor.
    fn persist_tail_anchor(&mut self, path: &std::path::Path) -> Result<(), AuditError> {
        let (Some(key), Some(last)) = (
            self.hmac_key.clone(),
            self.records.last().map(|record| record.seq),
        ) else {
            return Ok(());
        };
        match read_anchor(path, key.bytes())? {
            Some(anchored) if last <= anchored => return Ok(()),
            None if self.tail_anchor.is_some() => {
                return Err(AuditError::IoError(
                    "audit tail anchor missing - refusing to create a new one".to_string(),
                ));
            }
            Some(_) | None => {}
        }
        write_anchor(path, last, key.bytes())?;
        self.tail_anchor = Some(last);
        Ok(())
    }

    /// Appends the note about the line that the loading of this store discarded
    /// ([`Self::note_disk_loss`]) and empties the field, so that no save without a merge notes it
    /// again. Whoever calls this saves without a merge: the merge measures the disk itself and
    /// would note the line a second time. If the note cannot be appended, the field stays: an
    /// error.
    pub(super) fn note_discarded_line(&mut self) -> Result<(), AuditError> {
        let discarded = std::mem::replace(&mut self.discarded, DiscardedBytes(0));
        if let Err(e) = self.note_disk_loss(self.last_saved_len, &discarded) {
            self.discarded = discarded;
            return Err(e);
        }
        Ok(())
    }

    /// Takes back the note that [`Self::save_to_file`] appended and restores the state `before`:
    /// the save wrote nothing, and the line still stands on disk.
    fn take_back_note(&mut self, before: BeforeNote) {
        self.records.truncate(before.records);
        self.total_bytes = before.total_bytes;
        self.discarded = DiscardedBytes(before.discarded);
    }

    /// Saves the whole chain as JSONL with [`crate::persist::atomic_write`], then the tail anchor.
    /// If `atomic_write` does not replace the file ([`crate::persist::WriteError::Unchanged`]), it
    /// stays as it was ([`SaveError::Unwritten`]); otherwise it has the chain, and the books
    /// (`last_saved_len`, `last_saved_file_bytes`, `total_bytes`) follow it — an error at the sync
    /// of the directory or at the anchor is [`SaveError::Unfinished`]. Writers at the same time
    /// each replace the file whole: the temp file of `atomic_write` has its own name for each call
    /// (limit there).
    ///
    /// If the loading of this store discarded the last line and the note about it is not written
    /// yet, it is appended first ([`Self::note_discarded_line`]); if that fails, nothing is written
    /// ([`SaveError::Unwritten`]). If `atomic_write` then does not replace the file, the note is
    /// taken back ([`Self::take_back_note`]): nothing was restored, and the next save, also one
    /// that merges, notes the line exactly once.
    pub fn save_to_file(&mut self, path: &std::path::Path) -> Result<(), SaveError> {
        // See the doc of `rotation_wedged`.
        if self.rotation_wedged {
            return Err(SaveError::Unwritten(AuditError::IoError(
                "audit store wedged after failed rotation - restart the daemon to run recovery"
                    .to_string(),
            )));
        }
        let before_note = BeforeNote {
            records: self.records.len(),
            total_bytes: self.total_bytes,
            discarded: self.discarded.0,
        };
        self.note_discarded_line().map_err(SaveError::Unwritten)?;
        let data = serialize_records_jsonl(&self.records).map_err(SaveError::Unwritten)?;
        let dir_sync_error = match crate::persist::atomic_write(path, data.as_bytes()) {
            Ok(()) => None,
            Err(crate::persist::WriteError::Unchanged(e)) => {
                self.take_back_note(before_note);
                return Err(SaveError::Unwritten(AuditError::IoError(e.to_string())));
            }
            Err(crate::persist::WriteError::Replaced(e)) => Some(e),
        };
        // The file has the chain: the books follow it before a later step can fail.
        self.last_saved_len = self.records.len();
        // Exactly the bytes written, not a new measurement: if that failed, the counter of the cap
        // would be 0 (fail-open).
        self.last_saved_file_bytes = data.len() as u64;
        // I-41: saving sets the counter to what was written, so a drift heals itself.
        self.total_bytes = self.last_saved_file_bytes;
        if let Some(e) = dir_sync_error {
            return Err(SaveError::Unfinished(AuditError::IoError(format!(
                "fsync dir failed: {e}"
            ))));
        }
        self.persist_tail_anchor(path)
            .map_err(SaveError::Unfinished)
    }
}

/// Where a chain on disk goes that does not verify: "audit.json" → "audit.corrupted.json" — the one
/// source for both archivings (at the start `cli_boot_chain.rs::archive_and_reset_audit`, before a
/// save `merge_from_disk`) and for `gateway reset`.
pub(crate) fn corrupted_audit_path(audit_path: &std::path::Path) -> std::path::PathBuf {
    audit_path.with_extension("corrupted.json")
}
