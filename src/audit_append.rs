//! Appending to the chain: sanitizing, building the record, and the byte limit of the file (I-41)
//! with its warning steps and the rotation. Child module of `audit`.

use crate::sanitize::sanitize_audit_field;

use super::*;

/// Number of records in memory from which the store warns (soft layer, I-41): about
/// 50 MB at 500 bytes per record. The HARD limit is the byte cap below: an orderly
/// rotation or a fail-closed stop is better than a crash for lack of memory.
/// ⛔ Growth without a limit is NO alternative, and neither is a gap in the audit: it
/// is not "better than a crash", it is a second damage.
const MAX_AUDIT_RECORDS: usize = 100_000;

/// I-38/I-41: the most bytes a file of the chain may have — for reading (`load_from_file`,
/// I-38) and for writing. New records keep to it, so the gateway never writes a file that
/// it refuses to load at the next start. Two places enforce it: `cap_verdict` for new
/// records and `emit_cap_warn_event` for the warning record (otherwise a start with a file
/// inside the terminal reserve could exceed MAX).
pub(crate) const MAX_AUDIT_FILE_BYTES: u64 = 100 * 1024 * 1024;

/// I-41: terminal reserve INSIDE of MAX_AUDIT_FILE_BYTES. The exempt kinds
/// (`EventKind::is_cap_exempt`) may write into it, up to MAX, so that a start and an
/// orderly stop WITH their records stay possible when the file is almost full. So may the
/// buffer of a request ([`CapClass::Buffered`]) that goes beyond the normal cap: right
/// after it the chain rotates, or the daemon stops.
pub(super) const AUDIT_TERMINAL_RESERVE_BYTES: u64 = 1024 * 1024;

/// I-41: normal cap, for every record that is not exempt. The status of the daemon and of
/// the CLI name it, and cells of other modules need it. ⛔ NO second formula (MAX - RESERVE)
/// elsewhere: it would drift unseen. Pinned to its value by
/// `audit_cap_tests.rs::i41_cap_constants_pinned_to_spec_literals`.
pub(crate) const AUDIT_NORMAL_CAP_BYTES: u64 = MAX_AUDIT_FILE_BYTES - AUDIT_TERMINAL_RESERVE_BYTES;

/// I-41: thresholds of the warning steps, 80 % and 90 % of the normal cap; at 100 % the
/// regime decides. Whole numbers without overflow: divided first, then multiplied.
pub(super) const AUDIT_WARN_80_BYTES: u64 = AUDIT_NORMAL_CAP_BYTES / 100 * 80;
pub(super) const AUDIT_WARN_90_BYTES: u64 = AUDIT_NORMAL_CAP_BYTES / 100 * 90;

/// I-41: cap regime, from `audit.cap_regime` in policy.json (default "rotate"), mapped by
/// `cli_util::cap_regime_of`. It follows the active policy: set at the start once the policy
/// is checked, BEFORE the integrity gate (I7; `cli_boot.rs::boot_i5_policy`), and after every
/// reload that activates a policy (`proxy_reload.rs::reload_policy_with`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditCapRegime {
    /// Value `rotate`, the default: at 100 % of the normal cap the chain rotates inside the
    /// process (`rotate_for_cap`), and the records go on in the new file.
    Rotate,
    /// Value `stop`: at 100 % of the normal cap Err(RuntimeCapReached), so an orderly stop.
    /// Only the operator frees it with `gateway audit rotate`; a restart does not, since
    /// loading sets the counter to the size of the file.
    Stop,
}

/// I-41: whether `push_record` enforces the cap.
/// `AccumulateOnly` is for the merge (`append_external_record`), which chains existing
/// records anew: an error or a rotation in the middle of it would leave half a state, and it
/// would rotate while the lock is held (against the order of the locks, see
/// `rotate_for_cap`). The counter still adds the exact bytes, and the cap applies at the next
/// record that enforces it. `Enforce` carries the class of the new record, which decides the
/// verdict.
#[derive(Clone, Copy)]
pub(super) enum CapEnforcement {
    Enforce(CapClass),
    AccumulateOnly,
}

/// I-41: up to where a new record fits into the chain, and what applies above that.
#[derive(Clone, Copy)]
pub(super) enum CapClass {
    /// Up to the normal cap; above it the regime decides.
    Normal,
    /// An exempt kind ([`EventKind::is_cap_exempt`]): up to MAX, into the terminal reserve;
    /// above that rejected, never rotated.
    Exempt,
    /// From the buffer of a request ([`KeyedChain::append_buffer`]): it says what has already
    /// happened, so it fits up to MAX; above that the regime decides.
    Buffered,
}

impl CapClass {
    /// The class of a record that goes into the chain on its own.
    fn of(kind: EventKind) -> Self {
        if kind.is_cap_exempt() {
            Self::Exempt
        } else {
            Self::Normal
        }
    }
}

/// I-41: verdict of the cap (`cap_verdict`, which only asks); `push_record` and
/// `enforce_cap` act on it.
pub(super) enum CapVerdict {
    /// The record fits; exactly at the cap still counts as fitting.
    Fits,
    /// Err(RuntimeCapReached), fail-closed: `Stop`, a CLI process without a rotation
    /// context, or the terminal reserve is used up (above MAX, for exempt kinds too).
    Reject,
    /// `Rotate` in the daemon: rotate inside the process first, then build the record
    /// anew. The paths are cloned and the key is shared, so nothing is borrowed from the
    /// store while it rotates.
    RotateFirst(std::path::PathBuf, std::path::PathBuf, AuditKey),
}

impl AuditStore {
    /// Appends ONE record: sanitizes its fields, builds it ([`Self::build_record`]), asks the
    /// cap, appends. Every way to append goes through here.
    ///
    /// Soft layer: at MAX_AUDIT_RECORDS one warning, the record goes on.
    /// I-41 (audit-runtime-cap): HARD byte cap, fail-closed BEFORE any change. The bytes of
    /// the record are measured, not estimated; by its class ([`CapClass`]) it fits up to MAX
    /// (terminal reserve) or up to the normal cap. Above that the regime decides:
    /// `Rotate` rotates exactly ONCE inside the process and builds the record anew behind
    /// the pivot, `Stop` gives Err(RuntimeCapReached).
    ///
    /// Err means that the record was NOT appended. Memory and disk are then as before, with
    /// ONE exception: if a rotation at the cap had begun, it is either complete (both are
    /// rotated) OR the store is wedged (`rotation_wedged` refuses further writes until the
    /// recovery at the next start, see `rotate_for_cap`).
    ///
    /// I-44 (audit-central-sanitize, class S): 11 text fields (`event_kind`, `action`,
    /// `decision`, `reason_code`, `detail`, `resource_ref`, `provider`, `provider_model_id`,
    /// `subject_id`, `tls.sni`, `tls.peer_addr`) go through `sanitize_audit_field` BEFORE
    /// `compute_record_hash`, so the hash is over the sanitized values, for writing and for
    /// `verify_chain`. The fields that the gateway fills with literals are among them: through
    /// `merge_from_disk`, every field value on disk from `last_saved_len` on comes in here
    /// (THREAT_MODEL §0). What `load_from_file` loads at the start does NOT come through here; for
    /// it, layers (ii) (not built) and (iii) of the limit of I-44 apply.
    /// `ts` is class T: it is passed on unchecked, a check for RFC 3339 does not exist. Callers
    /// hand in their fields raw. Only the warning record of the cap (`emit_cap_warn_event`) is
    /// built without this fn, from literals and numbers.
    /// See INVARIANTS I-26 K5, I-44, I-41; AUDIT_HMAC_SPEC §6; MATRIX_RULES §V.16.12.
    pub(super) fn push_record(
        &mut self,
        event: &EventText<'_>,
        ts: String,
        process_pid: u32,
        cap: CapEnforcement,
    ) -> Result<(), AuditError> {
        if self.rotation_wedged {
            return Err(AuditError::IoError(
                "audit store wedged after failed rotation - restart the daemon to run recovery"
                    .to_string(),
            ));
        }
        if self.records.len() >= MAX_AUDIT_RECORDS && !self.capacity_warned {
            self.output.diag(format_args!(
                "warning: audit store reached {MAX_AUDIT_RECORDS} records — \
                 consider restarting the daemon to avoid excessive memory usage"
            ));
            self.capacity_warned = true;
        }

        // §I-44:audit-central-sanitize — class S: the 11 text fields BEFORE
        // `compute_record_hash`. `policy_hash` and the hash and format fields of TLS are class
        // V (I-44): they pass unchecked, a check of their format does not exist. They are NOT
        // changed here, on purpose: a check could then no longer see a wrong format.
        let safe_event_kind = sanitize_audit_field(event.event_kind);
        let safe_action = sanitize_audit_field(event.action);
        let safe_decision = sanitize_audit_field(event.decision);
        let safe_reason_code = sanitize_audit_field(event.reason_code);
        let safe_subject_id = sanitize_audit_field(event.subject_id);
        let safe_detail = sanitize_audit_field(event.detail);
        let safe_resource_ref = sanitize_audit_field(event.resource_ref);
        let safe_provider = sanitize_audit_field(event.provider);
        let safe_provider_model_id = sanitize_audit_field(event.provider_model_id);
        let (safe_sni, safe_peer_addr) = match event.tls_info.as_ref() {
            Some(tls) => (
                sanitize_audit_field(tls.sni),
                sanitize_audit_field(tls.peer_addr),
            ),
            None => (String::new(), String::new()),
        };
        let safe_tls_info = event.tls_info.as_ref().map(|tls| TlsAuditInfo {
            cert_chain_sha256: tls.cert_chain_sha256,
            tls_version: tls.tls_version,
            cipher_suite: tls.cipher_suite,
            sni: &safe_sni,
            peer_addr: &safe_peer_addr,
        });
        let safe_event = EventText {
            event_kind: &safe_event_kind,
            policy_hash: event.policy_hash,
            subject_id: &safe_subject_id,
            action: &safe_action,
            decision: &safe_decision,
            reason_code: &safe_reason_code,
            detail: &safe_detail,
            resource_ref: &safe_resource_ref,
            provider: &safe_provider,
            provider_model_id: &safe_provider_model_id,
            token_in: event.token_in,
            token_out: event.token_out,
            token_total: event.token_total,
            tls_info: safe_tls_info,
        };

        // I-41: the record is built whole BEFORE any change, so its bytes are measured and a
        // rejection leaves no half state.
        let record = self.build_record(&safe_event, &ts, process_pid)?;
        let actual = record_jsonl_bytes(&record)?;

        let (record, actual) = match cap {
            CapEnforcement::AccumulateOnly => (record, actual),
            CapEnforcement::Enforce(class) => match self.cap_verdict(class, actual) {
                CapVerdict::Fits => (record, actual),
                CapVerdict::Reject => return Err(AuditError::RuntimeCapReached),
                CapVerdict::RotateFirst(audit_path, archive_dir, hmac_key) => {
                    // I-41 (d) `Rotate`: exactly ONE rotation inside the process; the record
                    // that caused it then goes BEHIND the pivot into the new live file. If the
                    // rotation fails (disk full, lock), that is an error and nothing is
                    // appended; an anchor conflict of its merge arrives as such.
                    self.rotate_for_cap(&audit_path, &archive_dir, &hmac_key)?;
                    // The record must be built anew: its seq and `prev_hash` now follow the
                    // pivot.
                    let record = self.build_record(&safe_event, &ts, process_pid)?;
                    let actual = record_jsonl_bytes(&record)?;
                    // Checked a second time WITHOUT another rotation, so no endless loop: only a
                    // single record above the normal cap can still fail here. Own records do
                    // not get there: I-44 limits the 11 text fields to 515 bytes each, and the
                    // other values are hashes, numbers and constants. But this fn does not
                    // guarantee it: `policy_hash`, `ts` and the format fields of TLS have NO
                    // limit here (classes V and T), and for them this is the fail-closed net. No
                    // cell reaches it: it would need a real record of over 99 MiB.
                    if self.total_bytes.saturating_add(actual) > AUDIT_NORMAL_CAP_BYTES {
                        return Err(AuditError::RuntimeCapReached);
                    }
                    (record, actual)
                }
            },
        };

        self.commit_record(record, actual);
        if matches!(cap, CapEnforcement::Enforce(_)) {
            self.emit_cap_step_warnings();
        }
        Ok(())
    }

    /// Builds the next record of the chain and changes NOTHING in the store: seq and
    /// `prev_hash` from the last record, or for an empty store from its beginning (I-39: fresh
    /// = 0 and genesis, after a rotation = last seq of the archive + 1 and its last hash; NOT
    /// `records.len()`), then hash and HMAC.
    /// `safe_event` MUST already be sanitized (I-44): `push_record` hands in the sanitized
    /// text, `emit_cap_warn_event` only literals and numbers.
    /// `checked_add` for the seq gives SequenceExhausted (I-41); a plain `+ 1` would panic at
    /// u64::MAX.
    fn build_record(
        &self,
        safe_event: &EventText<'_>,
        ts: &str,
        process_pid: u32,
    ) -> Result<AuditRecord, AuditError> {
        let (seq, prev_hash) = match self.records.last() {
            Some(last) => (
                last.seq
                    .checked_add(1)
                    .ok_or(AuditError::SequenceExhausted)?,
                last.record_hash.clone(),
            ),
            None => (
                self.initial_seq,
                self.initial_prev_hash
                    .clone()
                    .unwrap_or_else(genesis_prev_hash),
            ),
        };
        let hmac_present = self.hmac_key.is_some();
        let record_hash =
            compute_record_hash(seq, ts, safe_event, process_pid, &prev_hash, hmac_present);
        let record_hmac = match self.hmac_key.as_ref() {
            Some(key) => compute_record_hmac(&record_hash, key.bytes()),
            None => String::new(),
        };
        Ok(AuditRecord {
            seq,
            ts: ts.to_string(),
            event_kind: safe_event.event_kind.to_string(),
            policy_hash: safe_event.policy_hash.to_string(),
            subject_id: safe_event.subject_id.to_string(),
            process_pid,
            action: safe_event.action.to_string(),
            decision: safe_event.decision.to_string(),
            reason_code: safe_event.reason_code.to_string(),
            detail: safe_event.detail.to_string(),
            resource_ref: safe_event.resource_ref.to_string(),
            provider: safe_event.provider.to_string(),
            provider_model_id: safe_event.provider_model_id.to_string(),
            token_in: safe_event.token_in,
            token_out: safe_event.token_out,
            token_total: safe_event.token_total,
            prev_hash,
            record_hash,
            record_hmac,
            hmac_present,
            tls_info: safe_event.tls_info.as_ref().map(TlsAuditRecord::from),
        })
    }

    /// I-41: the verdict of the cap, without changing anything. D1 the class sets the limit ·
    /// D2 does it fit? (exactly at the limit fits, as in I-38) · D3 class, regime and rotation
    /// context set the action: `RotateFirst` only with `Rotate` and a context (the daemon),
    /// never for an exempt kind; everything else is `Reject`.
    fn cap_verdict(&self, class: CapClass, actual: u64) -> CapVerdict {
        let cap_limit = match class {
            CapClass::Normal => AUDIT_NORMAL_CAP_BYTES,
            CapClass::Exempt | CapClass::Buffered => MAX_AUDIT_FILE_BYTES,
        };
        if self.total_bytes.saturating_add(actual) <= cap_limit {
            return CapVerdict::Fits;
        }
        match (class, self.cap_regime, self.rotation_ctx.as_ref()) {
            (CapClass::Normal | CapClass::Buffered, AuditCapRegime::Rotate, Some(ctx)) => {
                CapVerdict::RotateFirst(
                    ctx.audit_path.clone(),
                    ctx.archive_dir.clone(),
                    ctx.hmac_key.clone(),
                )
            }
            _ => CapVerdict::Reject,
        }
    }

    /// I-41: the cap after the buffer of a request that already stands whole in the chain
    /// ([`KeyedChain::append_buffer`]): if the chain is above the normal cap, it rotates, or
    /// Err(RuntimeCapReached).
    pub(super) fn enforce_cap(&mut self) -> Result<(), AuditError> {
        match self.cap_verdict(CapClass::Normal, 0) {
            CapVerdict::Fits => Ok(()),
            CapVerdict::Reject => Err(AuditError::RuntimeCapReached),
            CapVerdict::RotateFirst(audit_path, archive_dir, hmac_key) => self
                .rotate_for_cap(&audit_path, &archive_dir, &hmac_key)
                .map(drop),
        }
    }

    /// I-41: appends a checked record in memory and adds its bytes to the counter, always both
    /// together. The counter cannot overflow here for a record that `cap_verdict` let through
    /// (at most MAX); `saturating_add` is a second line.
    fn commit_record(&mut self, record: AuditRecord, actual_bytes: u64) {
        self.records.push(record);
        self.total_bytes = self.total_bytes.saturating_add(actual_bytes);
    }

    /// I-41: the warning steps at 80 % and 90 % of the normal cap, each ONCE per file (new,
    /// load and rotate reset the flags). Exactly at the threshold there is no warning yet, as
    /// at the cap. Called only for a record that enforces the cap; after a merge the steps
    /// apply at the next such record. Inside the terminal reserve the warning record is
    /// dropped with a notice (`emit_cap_warn_event`), and the flag is set all the same.
    fn emit_cap_step_warnings(&mut self) {
        if !self.warned_80 && self.total_bytes > AUDIT_WARN_80_BYTES {
            self.warned_80 = true;
            self.emit_cap_warn_event(80);
        }
        if !self.warned_90 && self.total_bytes > AUDIT_WARN_90_BYTES {
            self.warned_90 = true;
            self.emit_cap_warn_event(90);
        }
    }

    /// I-41: the record of a warning step (AUDIT_CAP_WARN, reason AUDIT_CAP_WARN_80/90) and a
    /// notice for the operator. Best effort: if the record cannot be built (such as
    /// SequenceExhausted), that is a notice and does NOT undo the record appended before — a
    /// warning is a diagnosis, not a security gate. Its fields are literals and numbers, so
    /// printable ASCII (I-44).
    ///
    /// AUDIT_CAP_WARN is not exempt: the record is appended only if the chain stays within the
    /// normal cap, otherwise it is dropped with a notice. That matters at a start with a file
    /// inside the terminal reserve, where loading has reset the flags: without this check the
    /// file could exceed MAX. It does NOT ask `cap_verdict`: `RotateFirst` would start a SECOND
    /// rotation for the same record. "at {pct}%" is said ONLY if the record is appended: inside
    /// the reserve it would be wrong, the file is above 100 % there.
    fn emit_cap_warn_event(&mut self, pct: u8) {
        let detail = format!(
            "total_bytes={};normal_cap={};threshold_pct={pct}",
            self.total_bytes, AUDIT_NORMAL_CAP_BYTES
        );
        let reason_code = if pct == 80 {
            AuditReason::AuditCapWarn80
        } else {
            AuditReason::AuditCapWarn90
        };
        let event = AuditEvent {
            event_kind: EventKind::AuditCapWarn,
            policy_hash: POLICY_HASH_NONE,
            subject_id: "system",
            action: "audit-cap",
            decision: AuditDecision::None,
            reason_code,
            detail: &detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        };
        let ts = now_rfc3339();
        // The outer error (`build_record`: SequenceExhausted at u64::MAX) can happen, see
        // `audit_cap_tests.rs::cap_warn_event_drop_does_not_kill_main_push`. The inner one
        // (`record_jsonl_bytes`) cannot: serde does not fail on a record of texts and numbers;
        // its arm only hands the error on.
        match self.build_record(&EventText::from(&event), &ts, std::process::id()) {
            Ok(record) => match record_jsonl_bytes(&record) {
                // The check of the cap, see the doc of this fn
                Ok(actual) => {
                    if self.total_bytes.saturating_add(actual) > AUDIT_NORMAL_CAP_BYTES {
                        self.output.diag(format_args!(
                            "warning: audit cap warn event ({pct}%) dropped: \
                             normal cap would be exceeded ({} of {} bytes)",
                            self.total_bytes, AUDIT_NORMAL_CAP_BYTES
                        ));
                    } else {
                        self.output.diag(format_args!(
                            "warning: audit file at {pct}% of normal cap ({} of {} bytes) — \
                             plan 'gateway audit rotate'",
                            self.total_bytes, AUDIT_NORMAL_CAP_BYTES
                        ));
                        self.commit_record(record, actual);
                    }
                }
                Err(e) => self.output.diag(format_args!(
                    "warning: audit cap warn event dropped: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                )),
            },
            Err(e) => self.output.diag(format_args!(
                "warning: audit cap warn event dropped: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )),
        }
    }

    /// Appends a new event with the current time; with a key the record gets its HMAC.
    ///
    /// I-41: Err(RuntimeCapReached) at the byte cap (`Stop`, CLI, end of the reserve),
    /// Err(SequenceExhausted) if no sequence number is left, IoError if the rotation at the cap
    /// failed. Err means NOT appended; callers treat it fail-closed (the start ends, the daemon
    /// stops).
    pub fn append(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError> {
        self.append_with_ts(event, now_rfc3339())
    }

    /// Appends an event with a given timestamp; text and cap class come from the same event.
    /// Called by `append` (the clock of this process) and for the pivot of a rotation, whose
    /// store is fresh and never at the cap. Errors as in `append` (I-41).
    ///
    /// SECURITY: the timestamp is NOT checked — the caller must take it from a source it trusts
    /// (its own clock).
    pub(super) fn append_with_ts(
        &mut self,
        event: &AuditEvent<'_>,
        ts: String,
    ) -> Result<(), AuditError> {
        self.push_record(
            &EventText::from(event),
            ts,
            std::process::id(),
            CapEnforcement::Enforce(CapClass::of(event.event_kind)),
        )
    }

    /// Appends a record with a given timestamp AND PID, for the merge (`merge_from_disk`): the
    /// records of the CLI keep the time and PID of the original, the notes of the merge set
    /// their own. seq, `prev_hash`, hash and HMAC are computed anew from this chain.
    ///
    /// SECURITY: only for records from a source the gateway trusts (its own audit file or this
    /// process).
    ///
    /// I-41: the only way that does not enforce the cap (`AccumulateOnly`, see
    /// [`CapEnforcement`]); the counter still adds the exact bytes.
    pub(super) fn append_external_record(
        &mut self,
        event: &EventText<'_>,
        ts: String,
        pid: u32,
    ) -> Result<(), AuditError> {
        self.push_record(event, ts, pid, CapEnforcement::AccumulateOnly)
    }
}
