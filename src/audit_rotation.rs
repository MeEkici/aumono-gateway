//! Rotation of the audit chain (I-39, `PLAN_SPEC` §0.M): the archive keeps the chain so far, and
//! the new live file begins with a pivot that continues it. Child module of `audit`.
//!
//! Parts: the scan of a file record by record, without the cap; the check of the seams across the
//! archives; the core that both kinds of rotation share (inside the daemon, by the CLI), which
//! saves in phases that survive a crash; and the recovery. What happens to a damaged chain at the
//! start is something else: `cli_boot_chain.rs::archive_and_reset_audit` begins a new one.

use super::*;
use crate::report::{diag, Sink};
use crate::sanitize::{sanitize_path_display, SafeDetail};

/// The temp file of a rotation: "audit.json" → "audit.json.rotate-tmp". On purpose another name
/// than the temp files of `persist::atomic_write` (`<target>.tmp.<pid>.<n>`, also when the chain is
/// saved) and than the lock ".json.lock": the recovery takes what lies under this name.
/// `gateway status` and `gateway reset` take the name from here too.
pub(crate) fn rotate_tmp_path(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension("json.rotate-tmp")
}

/// The name of an archive, `audit-{timestamp}-{first_seq}.json` (§0.M.3-b, §0.M.6): the timestamp
/// is RFC 3339 reduced to its digits and letters, so it is safe in a file name and in the `detail`
/// of the pivot; `first_seq` makes the name unique, since it only grows.
fn archive_file_name(ts_rfc3339: &str, first_seq: u64) -> String {
    let compact: String = ts_rfc3339
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    format!("audit-{compact}-{first_seq}.json")
}

/// The state of the kill switch in the snapshot of a pivot (segment `ks_active`), which
/// `kill_switch::last_kill_switch_state` needs across a rotation: I-5 (`ADV-2-B2`) allows only what
/// the chain covers, and without this anchor the reader would fail closed after every rotation. One
/// type for the writer (`RotationAnchorSnapshot`) and the parser (`PivotAnchors`).
#[derive(Debug)]
pub(crate) enum KsActiveAnchor {
    /// No kill switch event in any generation before (`ks_seq = 0`); value `none`.
    Absent,
    /// The state of the last kill switch event (`KILL_SWITCH_TRIGGERED` = true,
    /// `KILL_SWITCH_RELEASED` = false); values `true` and `false`.
    Known(bool),
}

/// The anchors parsed from the `detail` of a pivot; [`pivot_anchors`] writes them (§0.M.4). The
/// readers of the anchors take them at the pivot (I-39 (d)): the counter of the secret store is the
/// maximum of snapshot and live file; the crash state combines both; the policy anchor (I-55), the
/// kill switch and the open proof of a reset come from the youngest record that carries them.
pub(super) struct PivotAnchors {
    ks_seq: u64,
    pub(super) ss_counter: Option<u64>,
    pub(super) run_active: bool,
    pub(super) started_seq: Option<u64>,
    /// The policy anchor (`POLICY_SPEC` §3.4); `None`, written `none`: the generations before have
    /// none.
    pub(super) policy_hash: Option<String>,
    /// The state of the kill switch (`ks_active`).
    ks_active: KsActiveAnchor,
    /// The open proof of a reset (`ks_reset`, INVARIANTS I-5 N6); `None`: there is none.
    ks_reset: Option<OpenReset>,
}

/// Parses the `key=value` segments of the `detail` of a pivot, divided by `;`. Strict: every
/// segment MUST have this form, and all seven anchor segments MUST be there with a value of their
/// type (`none` is `None` where that is allowed); otherwise `None`. It does not read other segments
/// (`archive`, `records`, `prev`).
pub(super) fn parse_pivot_anchors(detail: &str) -> Option<PivotAnchors> {
    let mut ks_seq: Option<u64> = None;
    let mut ss_counter: Option<Option<u64>> = None;
    let mut run_active: Option<bool> = None;
    let mut started_seq: Option<Option<u64>> = None;
    let mut policy_hash: Option<Option<String>> = None;
    let mut ks_active: Option<KsActiveAnchor> = None;
    let mut ks_reset: Option<Option<OpenReset>> = None;
    for segment in detail.split(';') {
        let (key, value) = segment.split_once('=')?;
        match key {
            "ks_seq" => ks_seq = Some(value.parse().ok()?),
            // An empty or foreign value breaks the format, as for `policy_hash`.
            "ks_active" => {
                ks_active = Some(match value {
                    "true" => KsActiveAnchor::Known(true),
                    "false" => KsActiveAnchor::Known(false),
                    "none" => KsActiveAnchor::Absent,
                    _ => return None,
                })
            }
            // The words come from `OpenReset::label`; `pivot_anchors` writes them.
            "ks_reset" => {
                ks_reset = Some(match value {
                    "none" => None,
                    "true" => Some(OpenReset::WasActive),
                    "unknown" => Some(OpenReset::Unknown),
                    _ => return None,
                })
            }
            // An empty value breaks the format; it does not mean "no anchor".
            "policy_hash" => {
                if value.is_empty() {
                    return None;
                }
                policy_hash = Some(if value == "none" {
                    None
                } else {
                    Some(value.to_string())
                })
            }
            "ss_counter" => {
                ss_counter = Some(if value == "none" {
                    None
                } else {
                    Some(value.parse().ok()?)
                })
            }
            "run_active" => {
                run_active = Some(match value {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                })
            }
            "started_seq" => {
                started_seq = Some(if value == "none" {
                    None
                } else {
                    Some(value.parse().ok()?)
                })
            }
            _ => {}
        }
    }
    Some(PivotAnchors {
        ks_seq: ks_seq?,
        ss_counter: ss_counter?,
        run_active: run_active?,
        started_seq: started_seq?,
        policy_hash: policy_hash?,
        ks_active: ks_active?,
        ks_reset: ks_reset?,
    })
}

/// For `kill_switch::unresolved_ks_reset`: at a pivot the open proof of a reset from its snapshot
/// (`Ok(None)` = there is none), at any other record `None`. `Some(Err)`: the `detail` of the pivot
/// breaks the format.
pub(crate) fn pivot_ks_reset_from_record(
    record: &AuditRecord,
) -> Option<Result<Option<OpenReset>, String>> {
    if record.event_kind != EventKind::AuditRotationPivot.as_str() {
        return None;
    }
    Some(match parse_pivot_anchors(&record.detail) {
        Some(anchors) => Ok(anchors.ks_reset),
        None => Err(format!(
            "rotation pivot record has malformed anchor snapshot in detail: {:?}",
            record.detail
        )),
    })
}

/// For `kill_switch::last_kill_switch_state`: at a pivot `(ks_seq, ks_active)` from its snapshot
/// (I-39 (d)), at any other record `None`. The pivot is record 0, so every kill switch event in the
/// live file is younger, and reading from the end finds the youngest. `Some(Err)`: the `detail` of
/// the pivot breaks the format — fail-closed, a guessed anchor would open the kill switch without
/// cover by the chain.
pub(crate) fn pivot_ks_state_from_record(
    record: &AuditRecord,
) -> Option<Result<(u64, KsActiveAnchor), String>> {
    if record.event_kind != EventKind::AuditRotationPivot.as_str() {
        return None;
    }
    Some(match parse_pivot_anchors(&record.detail) {
        Some(anchors) => Ok((anchors.ks_seq, anchors.ks_active)),
        None => Err(format!(
            "rotation pivot record has malformed anchor snapshot in detail: {:?}",
            record.detail
        )),
    })
}

/// For `kill_switch::last_kill_switch_seq`: only the number from [`pivot_ks_state_from_record`];
/// the anchor against replay needs no more.
pub(crate) fn pivot_ks_seq_from_record(record: &AuditRecord) -> Option<Result<u64, String>> {
    pivot_ks_state_from_record(record).map(|res| res.map(|(seq, _)| seq))
}

/// The anchors that the pivot carries across a rotation (I-39 (a), §0.M.4), each as its reader
/// finds it in the live file: `ks_seq` as `last_kill_switch_seq` (0 = no event), `ks_active` as
/// `last_kill_switch_state`, `ks_reset` as `unresolved_ks_reset`, `ss_counter` as
/// `last_secret_store_counter` (the highest), `run_active` and `started_seq` as `unfinished_run`,
/// `policy_hash` as `last_policy_anchor` (I-55; the youngest, no high water mark).
#[derive(Debug)]
pub(super) struct RotationAnchorSnapshot {
    pub(super) ks_seq: u64,
    /// The state of the kill switch for `ks_seq`.
    pub(super) ks_active: KsActiveAnchor,
    /// The open proof of a reset (`None` = there is none).
    pub(super) ks_reset: Option<OpenReset>,
    pub(super) ss_counter: Option<u64>,
    pub(super) run_active: bool,
    pub(super) started_seq: Option<u64>,
    /// The policy anchor (`POLICY_SPEC` §3.4); `None`: no record carries one.
    /// ⛔ The youngest by position counts, not by value, see `AnchorAccumulator::feed`.
    pub(super) policy_hash: Option<String>,
}

/// Collects the anchors from the records in their order: the ONE source for the scan of a file and
/// for the chain in memory (`ram_anchor_snapshot`). Two implementations could differ, and the
/// rotation by the CLI and the one inside the daemon must keep the same anchors.
///
/// ⛔ It takes over the snapshot of a pivot: otherwise a second rotation, whose file begins with a
/// pivot, would lose the anchors against replay and rollback and the crash state of the generations
/// before.
///
/// What counts for each field:
/// - `ss_counter`: the highest counter from pivot and records, in any order.
/// - `ks_seq`: the number of the youngest kill switch event; at a pivot the maximum with its
///   snapshot.
/// - `ks_active`, `policy_hash`: the youngest by position; the value of the pivot applies until a
///   later record carries another.
/// - `ks_reset`: by position, as `unresolved_ks_reset` reads it from the end: a reset opens the
///   proof, a kill switch event closes it, and the value of the pivot applies until then.
/// - `run_active` at a pivot is an open run with its `started_seq` (without one, the number of the
///   pivot); a later start or stop decides by its number, as without a pivot.
///
/// A malformed `detail` of a pivot or an empty policy anchor is an error (fail-closed): an anchor
/// is never guessed.
struct AnchorAccumulator {
    ks_seq: u64,
    ks_active: KsActiveAnchor,
    ks_reset: Option<OpenReset>,
    ss_counter: Option<u64>,
    last_started_seq: Option<u64>,
    last_stopped_seq: Option<u64>,
    policy_hash: Option<String>,
}

impl AnchorAccumulator {
    fn new() -> Self {
        Self {
            ks_seq: 0,
            ks_active: KsActiveAnchor::Absent,
            ks_reset: None,
            ss_counter: None,
            last_started_seq: None,
            last_stopped_seq: None,
            policy_hash: None,
        }
    }

    /// Takes the next record, in the order of the file or of the memory.
    fn feed(&mut self, record: &AuditRecord) -> Result<(), AuditError> {
        if let Some(res) = ks_state_from_record(record) {
            let (seq, active) = res.map_err(AuditError::IoError)?;
            self.ks_seq = seq;
            self.ks_active = KsActiveAnchor::Known(active);
            // A kill switch event closes an open proof of a reset.
            self.ks_reset = None;
        }
        if let Some(open) = ks_reset_from_record(record) {
            self.ks_reset = Some(open);
        }
        if let Some(res) = ss_counter_from_record(record) {
            self.ss_counter = self.ss_counter.max(Some(res.map_err(AuditError::IoError)?));
        }
        if record.event_kind == EventKind::GatewayStarted.as_str() {
            self.last_started_seq = Some(record.seq);
        } else if record.event_kind == EventKind::GatewayStopped.as_str() {
            self.last_stopped_seq = Some(record.seq);
        }
        // The policy anchor (`POLICY_SPEC` §3.4): the youngest by position, since a hash has no
        // order; an empty one is an error (`policy_anchor_from_record`).
        if let Some(anchor) = policy_anchor_from_record(record) {
            self.policy_hash = Some(anchor.map_err(AuditError::IoError)?.to_string());
        }
        if record.event_kind == EventKind::AuditRotationPivot.as_str() {
            let anchors = parse_pivot_anchors(&record.detail).ok_or_else(|| {
                AuditError::IoError(format!(
                    "rotation pivot record has malformed anchor snapshot in detail: {:?}",
                    record.detail
                ))
            })?;
            // By position, like `policy_hash`: the pivot is record 0 of its generation, and later
            // records overwrite its values.
            self.ks_active = anchors.ks_active;
            self.ks_reset = anchors.ks_reset;
            self.ks_seq = self.ks_seq.max(anchors.ks_seq);
            self.ss_counter = self.ss_counter.max(anchors.ss_counter);
            if anchors.run_active {
                let started = anchors.started_seq.unwrap_or(record.seq);
                // The number decides: the run of the pivot counts only if it is the youngest one
                // known, which it always is at record 0.
                if self.last_started_seq.is_none_or(|s| started > s) {
                    self.last_started_seq = Some(started);
                }
            }
            self.policy_hash = anchors.policy_hash;
        }
        Ok(())
    }

    /// The result; the crash state as in `unfinished_run`: is the last start still open?
    fn finish(self) -> RotationAnchorSnapshot {
        let run_active = match (self.last_started_seq, self.last_stopped_seq) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(started), Some(stopped)) => started > stopped,
        };
        RotationAnchorSnapshot {
            ks_seq: self.ks_seq,
            ks_active: self.ks_active,
            ks_reset: self.ks_reset,
            ss_counter: self.ss_counter,
            run_active,
            started_seq: self.last_started_seq,
            policy_hash: self.policy_hash,
        }
    }
}

/// The anchors from the chain in memory, for the rotation inside the daemon (§0.M.3-2): there the
/// memory is the truth.
fn ram_anchor_snapshot(store: &AuditStore) -> Result<RotationAnchorSnapshot, AuditError> {
    let mut acc = AnchorAccumulator::new();
    for record in store.records.iter() {
        acc.feed(record)?;
    }
    Ok(acc.finish())
}

/// What the scan of a file gives (§0.M.3): `first_seq`, `first_prev` and `last` are all `Some` (at
/// least one record) or all `None` (no record), and `records_count` fits them.
#[derive(Debug)]
pub(super) struct AuditFileScan {
    first_seq: Option<u64>,
    /// The `prev_hash` of the FIRST record, for the seam to the archive before (§0.M.4): genesis
    /// begins a chain; otherwise the record is a pivot (the head truncation brake demands it), and
    /// this must be the last hash of that archive.
    first_prev: Option<String>,
    pub(super) records_count: usize,
    /// (seq, record_hash) of the LAST record, which the pivot continues.
    pub(super) last: Option<(u64, String)>,
    pub(super) anchors: RotationAnchorSnapshot,
}

/// The result of a rotation (§0.M.2), for what the operator sees and for the books of the daemon.
#[derive(Debug)]
pub(crate) struct RotationReport {
    pub(crate) archive_path: std::path::PathBuf,
    pub(crate) records_archived: usize,
    pub(crate) last_record_hash: String,
    /// The number of the pivot in the new live file: the last archived one + 1, or 0 if there was
    /// none.
    pub(crate) pivot_seq: u64,
    /// The bytes of the new live file: exactly the line of the pivot that the core has written.
    /// `rotate_live_under_flock` sets the books from it without asking the file system, so nothing
    /// there can fail after the core.
    live_bytes: u64,
}

/// What caused a rotation: the two fields of the pivot that say WHY and by WHOM the chain was
/// rotated come from it (pivot schema in `MATRIX_RULES`): `system` for the gateway itself,
/// `uid:<N>` for the operator.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RotationTrigger<'a> {
    /// The normal cap is reached: the daemon rotates by itself (I-41).
    Cap,
    /// An operator rotates through the endpoint of the daemon; `subject_id` is their id `uid:<N>`.
    Manual { subject_id: &'a str },
    /// An operator rotates with the command, while the daemon is stopped; `who` names the command in
    /// the pivot (`caller.rs::Writer::in_pivot`).
    Command { subject_id: &'a str, who: &'a str },
}

impl<'a> RotationTrigger<'a> {
    /// `(reason_code, subject_id)` of the pivot.
    fn pivot_fields(self) -> (AuditReason, &'a str) {
        match self {
            RotationTrigger::Cap => (AuditReason::AuditRotationCap, "system"),
            RotationTrigger::Manual { subject_id }
            | RotationTrigger::Command { subject_id, .. } => {
                (AuditReason::AuditRotationManual, subject_id)
            }
        }
    }
}

/// Why a rotation, a scan or the verification across the archives failed (§0.M.2).
#[derive(Debug)]
pub(crate) enum RotateError {
    /// Only the CLI: the daemon runs, and the chain in its memory would no longer fit the rotated
    /// file (§0.M.7).
    DaemonRunning {
        pid: u32,
    },
    /// The file to scan does not exist.
    AuditNotFound {
        path: std::path::PathBuf,
    },
    /// Someone else holds the audit lock, and the CLI does not wait for it.
    LockHeld,
    /// The audit lock could not be taken; `msg` says why.
    LockFailed {
        msg: SafeDetail,
    },
    /// An archive of this name exists already (fail-closed: it is never overwritten). The name has
    /// the second in it, so the next try gets another one.
    ArchiveExists {
        path: std::path::PathBuf,
    },
    /// The folder for the archives cannot be created, is not private, has an unsafe parent, or lies
    /// on another file system (EXDEV).
    ArchiveDirSetup {
        msg: SafeDetail,
    },
    /// A file violates the chain, its HMAC or the schema: the same classes of errors as for
    /// loading.
    AuditCorrupt(AuditError),
    /// Like `AuditCorrupt`, but of the archive `path`.
    ArchiveCorrupt {
        path: std::path::PathBuf,
        fault: AuditError,
    },
    /// No space left in phase 1 or 2: fail-closed, the audit file is untouched (§0.M.3-d).
    DiskFull {
        msg: SafeDetail,
    },
    IoError(SafeDetail),
    /// The path leads to /proc, /sys or /dev, or not to a regular file (I-34,
    /// `cli_util::is_magic_path`).
    MagicPathRejected {
        path: std::path::PathBuf,
    },
    /// The files do not form one whole chain (§0.M.4), though each one scanned so far is valid by
    /// itself. `detail` says which case: the oldest link does not begin with genesis, or one in the
    /// middle does; a link is missing or was tampered with; two archives have the same first number
    /// (eras of different keys in one folder, #9-(B)); or the live file is empty next to archives.
    ChainIncomplete {
        detail: SafeDetail,
    },
}

impl RotateError {
    /// What is wrong with the live chain; `None` if it is about something else, such as an archive,
    /// which the text names.
    pub(crate) fn live_chain(&self) -> Option<&AuditError> {
        match self {
            Self::AuditCorrupt(error) => Some(error),
            _ => None,
        }
    }
}

/// The text of a rotation error: unfiltered it exists only here, and it goes outside only through
/// `Display`.
mod message {
    use super::RotateError;
    use crate::sanitize::{sanitize_cli_echo, sanitize_path_display};

    impl std::fmt::Display for RotateError {
        /// ONE filter for all arms: the finished text goes through `sanitize_cli_echo` as a WHOLE.
        /// Only that keeps the promise that the text is ASCII and stays the same when filtered
        /// again: with a filter for each argument the whole could exceed the limit of 1024
        /// characters, and a nested error (`AuditCorrupt`) would not be covered.
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", sanitize_cli_echo(&self.raw_message()))
        }
    }

    impl RotateError {
        /// The unfiltered text of each arm; only `Display` calls it.
        ///
        /// The fields `msg` and `detail` are [`SafeDetail`](crate::sanitize::SafeDetail), filtered
        /// when they are built: whoever reads one directly, such as for a JSON answer, gets ASCII
        /// too. Filtering twice changes nothing (`p6_idempotency_cli_echo`).
        fn raw_message(&self) -> String {
            match self {
                RotateError::DaemonRunning { pid } => {
                    format!("gateway daemon is running (pid={pid}) - stop daemon before rotation")
                }
                RotateError::AuditNotFound { path } => {
                    format!("audit file not found at {}", sanitize_path_display(path))
                }
                RotateError::LockHeld => {
                    String::from("audit lock held by another process - retry later")
                }
                RotateError::LockFailed { msg } => msg.as_str().to_string(),
                RotateError::ArchiveExists { path } => {
                    format!(
                        "archive already exists at {} - try again in a second",
                        sanitize_path_display(path)
                    )
                }
                RotateError::ArchiveDirSetup { msg } => {
                    format!("archive_dir setup failed: {}", msg.as_str())
                }
                RotateError::AuditCorrupt(e) => {
                    format!("audit file corrupted (chain verification failed): {e}")
                }
                RotateError::ArchiveCorrupt { path, fault } => {
                    format!(
                        "archive {} corrupted (chain verification failed): {fault}",
                        sanitize_path_display(path)
                    )
                }
                RotateError::DiskFull { msg } => {
                    format!(
                        "disk full during rotation - audit.json intact, rotation aborted: {}",
                        msg.as_str()
                    )
                }
                RotateError::IoError(msg) => format!("I/O error: {}", msg.as_str()),
                RotateError::MagicPathRejected { path } => {
                    format!(
                        "magic path rejected: {} (use proper file system path)",
                        sanitize_path_display(path)
                    )
                }
                RotateError::ChainIncomplete { detail } => {
                    format!(
                        "cross-archive chain verification failed: {}",
                        detail.as_str()
                    )
                }
            }
        }
    }
}

/// An I/O error as a rotation error; no space left is `DiskFull` (§0.M.3-d).
fn map_rotation_io(e: std::io::Error, ctx: &str) -> RotateError {
    let msg = SafeDetail::new(format!("{ctx}: {e}"));
    if e.kind() == std::io::ErrorKind::StorageFull {
        RotateError::DiskFull { msg }
    } else {
        RotateError::IoError(msg)
    }
}

/// The longest line the scan reads, which bounds its memory: `read_line` would take a file without
/// line ends WHOLE into memory before any check. An own record stays far below: I-44 limits each of
/// its 11 text fields to 515 bytes (`audit_append.rs::push_record`).
/// It is also the limit for the temp file of a rotation, which holds only the pivot: the recovery
/// loads that file before any scan, and `load_from_file` alone would read up to
/// `MAX_AUDIT_FILE_BYTES` (I-38).
const MAX_AUDIT_LINE_BYTES: usize = 1024 * 1024;

/// Reads one line within that limit; BOTH places where the scan reads use it. `take` bounds what is
/// allocated (limit + 2), not only what is accepted. A line is refused from `n > limit + 1` on:
/// with its `\n` the content has at most the limit; without one, at the end of the file, one byte
/// more is accepted, on purpose, for the simpler rule.
pub(super) fn read_capped_line(
    reader: &mut impl std::io::BufRead,
    line: &mut String,
    line_no_for_diag: u64,
) -> Result<usize, RotateError> {
    use std::io::{BufRead, Read};
    let n = reader
        .by_ref()
        .take((MAX_AUDIT_LINE_BYTES + 2) as u64)
        .read_line(line)
        .map_err(|e| {
            RotateError::IoError(SafeDetail::new(format!(
                "read audit line {line_no_for_diag}: {e}"
            )))
        })?;
    if n > MAX_AUDIT_LINE_BYTES + 1 {
        return Err(RotateError::AuditCorrupt(AuditError::IoError(format!(
            "audit line {line_no_for_diag} exceeds {MAX_AUDIT_LINE_BYTES} bytes (line length cap)"
        ))));
    }
    Ok(n)
}

/// Scans an audit file in ONE pass, record by record (§0.M.3); [`MAX_AUDIT_LINE_BYTES`] bounds the
/// memory. NOT `load_from_file`, which reads at most `MAX_AUDIT_FILE_BYTES` (I-38): a larger file
/// MUST still be rotatable. Only that cap does not apply here; the rules for the path and the kind
/// of file do ([`open_audit_file`]).
///
/// Each record is checked with `verify_record_step`, as in `verify_chain`, so scan and load cannot
/// differ. The lines are treated as in `load_from_file`: empty ones are skipped, and one that is no
/// record is an error; only a torn LAST line (a crash while appending) is tolerated, and not if any
/// line follows it.
///
/// The key is required: a file built without it fails at `verify_record_step`. It comes only from
/// the opened root file, so a wrong passphrase never gets here, and every error of the chain, also
/// a wrong HMAC at the first record, means tampering: [`RotateError::AuditCorrupt`] with the
/// reason.
///
/// `output` takes the notice about a torn last line: the queue of the running daemon, or
/// `Sink::Direct` for the CLI.
pub(super) fn scan_audit_file_streaming(
    path: &std::path::Path,
    hmac_key: &[u8; 32],
    output: &Sink,
) -> Result<AuditFileScan, RotateError> {
    scan_opened(open_audit_file(path)?, hmac_key, output)
}

/// An open file of the chain and its length when it was opened; the scan reads no further. No
/// writer changes such a file in place — it appends, or replaces the file by renaming — so this is
/// a fixed state, also after a later append or a rotation.
pub(super) struct OpenedAudit {
    file: std::fs::File,
    len: u64,
}

/// Opens a file of the chain for the scan: the resolved path is not magic
/// (`cli_util::is_magic_path`, I-34), and the file is a regular one (I-38).
pub(super) fn open_audit_file(path: &std::path::Path) -> Result<OpenedAudit, RotateError> {
    let canonical = match std::fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(RotateError::AuditNotFound {
                path: path.to_path_buf(),
            })
        }
        Err(e) => {
            return Err(RotateError::IoError(SafeDetail::new(format!(
                "canonicalize audit path: {e}"
            ))))
        }
    };
    if crate::cli_util::is_magic_path(&canonical) {
        return Err(RotateError::MagicPathRejected { path: canonical });
    }
    // O_NONBLOCK: at a FIFO in place of the file, `open` would otherwise hang before the kind of
    // the file is checked below. For a regular file it has no effect.
    //
    // O_NOFOLLOW: the check above is about the resolved path, which is opened here a second time.
    // If its last part becomes a symlink in between, opening fails instead of reading another file
    // than the one checked, as in `cli_util::read_file_bounded` (I-33).
    //
    // LIMIT: a folder on the way that becomes a symlink in between is not seen. `openat2` would
    // close that, but it needs Linux 5.6.
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(&canonical)
        .map_err(|e| RotateError::IoError(SafeDetail::new(format!("open audit file: {e}"))))?;
    // At the open file, so a change of the path cannot come between: no FIFO, folder or device.
    let meta = file
        .metadata()
        .map_err(|e| RotateError::IoError(SafeDetail::new(format!("stat audit file: {e}"))))?;
    if !meta.is_file() {
        return Err(RotateError::MagicPathRejected { path: canonical });
    }
    Ok(OpenedAudit {
        file,
        len: meta.len(),
    })
}

/// Scans an open file ([`scan_audit_file_streaming`]).
pub(super) fn scan_opened(
    opened: OpenedAudit,
    hmac_key: &[u8; 32],
    output: &Sink,
) -> Result<AuditFileScan, RotateError> {
    let within = std::io::Read::take(opened.file, opened.len);
    let mut reader = std::io::BufReader::new(within);
    let mut line = String::new();
    let mut line_no: u64 = 0;
    let mut first_seq: Option<u64> = None;
    let mut first_prev: Option<String> = None;
    let mut records_count: usize = 0;
    let mut prev: Option<(u64, String)> = None;
    // It takes over the snapshot of a pivot, so the anchors of the generations before stay.
    let mut anchor_acc = AnchorAccumulator::new();

    loop {
        line.clear();
        let n = read_capped_line(&mut reader, &mut line, line_no.saturating_add(1))?;
        if n == 0 {
            break; // EOF
        }
        line_no = line_no.saturating_add(1);
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<crate::object_form::Object<AuditRecord>>(&line) {
            Ok(object) => {
                let record = object.into_inner();
                verify_record_step(
                    &record,
                    prev.as_ref().map(|(s, h)| (*s, h.as_str())),
                    Some(hmac_key),
                )
                // The key comes from the opened root file, so every error of the chain, also a
                // wrong HMAC at the first record, is tampering; `AuditCorrupt` hands the reason on.
                .map_err(RotateError::AuditCorrupt)?;
                if first_seq.is_none() {
                    first_seq = Some(record.seq);
                    // Cloned only for the first record: `prev` keeps the `record_hash`.
                    first_prev = Some(record.prev_hash.clone());
                }
                records_count = records_count.saturating_add(1);
                // An anchor that cannot be read arrives as `IoError` and ends the scan.
                anchor_acc.feed(&record).map_err(|e| match e {
                    AuditError::IoError(msg) => RotateError::IoError(SafeDetail::new(msg)),
                    other => RotateError::AuditCorrupt(other),
                })?;
                prev = Some((record.seq, record.record_hash));
            }
            Err(typed_err) => {
                // The same rules as in `load_from_file`.
                if serde_json::from_str::<serde_json::Value>(&line).is_ok() {
                    // Valid JSON of another schema: tampering, never tolerated.
                    return Err(RotateError::AuditCorrupt(AuditError::IoError(format!(
                        "JSONL parse failed at line {line_no}: {typed_err}"
                    ))));
                }
                // Not JSON: tolerated only as the LAST line behind a valid record (a crash while
                // appending). If any line follows, even an empty one, it is an error.
                let mut probe = String::new();
                let more = read_capped_line(&mut reader, &mut probe, line_no.saturating_add(1))?;
                if more == 0 && records_count > 0 {
                    output.diag(format_args!(
                        "warning: last line of the audit file (line {line_no}) is not valid \
                         JSON - not counted"
                    ));
                    break;
                }
                return Err(RotateError::AuditCorrupt(AuditError::IoError(format!(
                    "JSONL parse failed at line {line_no}: {typed_err}"
                ))));
            }
        }
    }

    Ok(AuditFileScan {
        first_seq,
        first_prev,
        records_count,
        last: prev,
        // This also derives the crash state, as for the chain in memory.
        anchors: anchor_acc.finish(),
    })
}

/// The first number from the name of an archive, `audit-{timestamp}-{first_seq}.json` as
/// `archive_file_name` writes it; `None` for any other name: the timestamp is not empty and only
/// ASCII letters and digits, the number a u64 without sign or leading zero.
/// Foreign files in the folder (copies, notes) do not match and claim no place in the chain; if a
/// real link is missing, the seam shows it. The number only SORTS: the truth comes from the scan
/// and the check of the seams, so a renamed link ends as a broken seam that names the file.
/// `gateway reset` takes the same rule for the files in the archive
/// (`cli_init.rs::archive_entry_belongs`).
pub(crate) fn parse_archive_first_seq(file_name: &str) -> Option<u64> {
    archive_name_parts(file_name).map(|(_, seq)| seq)
}

/// Timestamp (as in the name) and first number, for a name of the form that
/// [`parse_archive_first_seq`] describes; `None` for any other.
fn archive_name_parts(file_name: &str) -> Option<(&str, u64)> {
    let stem = file_name.strip_prefix("audit-")?.strip_suffix(".json")?;
    let (ts_part, seq_part) = stem.rsplit_once('-')?;
    if ts_part.is_empty() || !ts_part.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let seq = seq_part.parse::<u64>().ok()?;
    (seq.to_string() == seq_part).then_some((ts_part, seq))
}

/// The verdict on the seam between two files of the chain, from archive to archive and from the
/// last archive to the live file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ChainSeam {
    /// The link continues without a gap: the next number and the hash of the one before.
    Continues,
    /// The link begins with genesis: a new era after a reset of the chain (#9-(B)). Valid, but the
    /// boundary itself is NOT chained; each era is verified by itself.
    NewEra,
    /// Neither: a link is missing or was tampered with. `expected: None`: the link before ended at
    /// u64::MAX, so none can follow it.
    Gap { expected: Option<u64> },
}

/// Checks a seam: `first_seq` and `first_prev` of the next link against number and hash of the last
/// chained record. Genesis is checked BEFORE the overflow: an era after a reset is valid even
/// behind a chain that has used up its numbers. Pure; hashes are compared with `ct_eq`, as in
/// `verify_record_step`.
pub(super) fn check_seam(
    prev_last_seq: u64,
    prev_last_hash: &str,
    first_seq: u64,
    first_prev: &str,
    genesis: &str,
) -> ChainSeam {
    if ct_eq(first_prev.as_bytes(), genesis.as_bytes()) {
        return ChainSeam::NewEra;
    }
    match prev_last_seq.checked_add(1) {
        None => ChainSeam::Gap { expected: None },
        Some(expected) => {
            if first_seq == expected && ct_eq(first_prev.as_bytes(), prev_last_hash.as_bytes()) {
                ChainSeam::Continues
            } else {
                ChainSeam::Gap {
                    expected: Some(expected),
                }
            }
        }
    }
}

/// The result of the verification across the archives, for `gateway audit verify --with-archives`
/// and the answer of `POST /admin/audit/verify`.
#[derive(Debug)]
pub(crate) struct CrossVerifyReport {
    /// The chained archives that are not empty, without the live file.
    pub(crate) archives_verified: usize,
    /// The empty archives: they have no place in the chain.
    pub(crate) empty_archives: usize,
    /// The number of eras (#9-(B)): 0 = no records at all, 1 = one chain from its genesis on, 2 =
    /// the archives and a live file that begins anew after a reset. More is impossible: only the
    /// live file may begin a new era.
    pub(crate) era_segments: usize,
    /// All records of the archives and the live file; saturating, only for display.
    pub(crate) total_records: usize,
    /// The number of the last record in the live file (`None` = empty), for the tail anchor and for
    /// comparing with a state noted outside.
    pub(crate) live_last_seq: Option<u64>,
}

/// An archive in the folder, named as the rotation names it: first number and timestamp from the
/// name ([`archive_name_parts`]), the name, the path.
pub(super) struct ArchiveFile {
    pub(super) first_seq: u64,
    pub(super) timestamp: String,
    pub(super) name: String,
    pub(super) path: std::path::PathBuf,
}

/// The archives of the folder `dir` at one point in time, in their order
/// ([`collect_sorted_archives`]).
pub(super) struct ArchiveSet {
    dir: std::path::PathBuf,
    files: Vec<ArchiveFile>,
}

impl ArchiveSet {
    pub(super) fn of(dir: &std::path::Path) -> Result<Self, RotateError> {
        Ok(Self {
            dir: dir.to_path_buf(),
            files: collect_sorted_archives(dir)?,
        })
    }
}

/// The archives in the folder, sorted by the first number in the name and then by path; files with
/// another name are skipped ([`parse_archive_first_seq`]). A missing folder has none and is not
/// created. The order is not the truth yet: that comes from the scan and the check of the seams
/// ([`verify_links`]).
pub(super) fn collect_sorted_archives(
    archive_dir: &std::path::Path,
) -> Result<Vec<ArchiveFile>, RotateError> {
    let mut entries: Vec<ArchiveFile> = Vec::new();
    match std::fs::read_dir(archive_dir) {
        Ok(dir_iter) => {
            for entry in dir_iter {
                let entry = entry.map_err(|e| {
                    RotateError::IoError(SafeDetail::new(format!("read archive dir entry: {e}")))
                })?;
                let name = entry.file_name();
                // A name that is not UTF-8 never has the form of an archive, which is ASCII.
                let Some(name_utf8) = name.to_str() else {
                    continue;
                };
                if let Some((timestamp, first_seq)) = archive_name_parts(name_utf8) {
                    entries.push(ArchiveFile {
                        first_seq,
                        timestamp: timestamp.to_owned(),
                        name: name_utf8.to_owned(),
                        path: entry.path(),
                    });
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(RotateError::IoError(SafeDetail::new(format!(
                "read archive dir: {e} (path: {})",
                sanitize_path_display(archive_dir)
            ))))
        }
    }
    // The path as the second key: `read_dir` gives any order, and for equal numbers the timestamps,
    // all of the same length, then sort by time.
    entries.sort_unstable_by(|a, b| {
        a.first_seq
            .cmp(&b.first_seq)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(entries)
}

/// The FIRST link that is not empty, archive or live file, MUST begin with genesis: any other head
/// means that the oldest archives are missing (fail-closed). `diag` names the file.
fn require_genesis_head(
    first_prev: &str,
    genesis: &str,
    diag: impl FnOnce() -> String,
) -> Result<(), RotateError> {
    if ct_eq(first_prev.as_bytes(), genesis.as_bytes()) {
        Ok(())
    } else {
        Err(RotateError::ChainIncomplete {
            detail: SafeDetail::new(diag()),
        })
    }
}

/// Verifies the chain across all archives and the live file (I-39 (e), §0.M.4), record by record:
/// in memory are one line at a time and the metadata of each archive.
///
/// 1. The archives of the folder in their order ([`collect_sorted_archives`]).
/// 2. Each archive by itself, with chain and HMAC ([`scan_audit_file_streaming`]); an empty one is
///    skipped. Two archives with the same first number are an error: archives of different eras
///    (#9-(B)) in one folder cannot be told apart, and the message advises to separate them.
/// 3. The seams ([`check_seam`]): the oldest link MUST begin with genesis, and one in the middle
///    that does is an error. The program never makes such an archive: every era begins with number
///    0, so two of them fail at step 2.
/// 4. The live file as the last link: it continues the archives, or begins a new era after a reset,
///    which only it may. Empty next to archives is an error: the pivot is missing. If the live file
///    is missing and the temp file of a rotation is there, the error names the recovery; this fn
///    only reads and does not do it.
///
/// ⛔ LIMIT — what `Ok` proves: the records that ARE THERE are valid, and within each era they are
/// chained without a gap. It does NOT prove that nothing was taken away at the end: the files alone
/// cannot show that without an anchor outside (I-11-Ext). `Ok` comes also for
/// - a live file whose last records were cut off: this fn does not read the tail anchor, which
///   `gateway audit verify` checks after it;
/// - an era before the last one whose end is missing: the next one begins with genesis, and the
///   boundary is not chained (#9-(B)); within an era the seam shows it;
/// - everything deleted: 0 records, as after a fresh installation;
/// - a whole earlier state put back (§0.M.8);
/// - a genesis head with a number above 0: the first number is not anchored.
///
/// What is there cannot be reordered, renamed, duplicated or changed, and nothing can be taken out
/// of the middle: that is an error. `live_last_seq` is reported for comparing with a state noted
/// outside, but not enforced here.
///
/// `output` as for [`scan_audit_file_streaming`].
pub(crate) fn verify_chain_with_archives(
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    hmac_key: &[u8; 32],
    output: &Sink,
) -> Result<CrossVerifyReport, RotateError> {
    // Without the folder there are no archives: the verdict is about the live file alone.
    let archives = ArchiveSet::of(archive_dir)?;
    let live = || {
        // Names an interrupted rotation, as loading does; only what writes may recover it.
        if !audit_path.exists() && rotate_tmp_path(audit_path).exists() {
            return Err(RotateError::IoError(SafeDetail::new(
                "pending audit rotation detected (audit file missing, rotate-tmp present) - \
                 start the daemon or run 'gateway audit rotate' to complete recovery, \
                 then verify",
            )));
        }
        open_audit_file(audit_path)
    };
    verify_links(&archives, audit_path, live, hmac_key, output)
}

/// Chains the archives `archives` and behind them the live file `audit_path`, which `live` opens
/// only after them.
pub(super) fn verify_links(
    archives: &ArchiveSet,
    audit_path: &std::path::Path,
    live: impl FnOnce() -> Result<OpenedAudit, RotateError>,
    hmac_key: &[u8; 32],
    output: &Sink,
) -> Result<CrossVerifyReport, RotateError> {
    let mut fold = LinkFold {
        genesis: genesis_prev_hash(),
        last: None,
        era_segments: 0,
    };
    let mut archives_verified: usize = 0;
    let mut empty_archives: usize = 0;
    let mut total_records: usize = 0;
    // The first number of each archive that is not empty: two equal ones come from different eras
    // (#9-(B)) or from a foreign copy, and the verdict would depend on how they happen to be
    // sorted. The number in the NAME does not serve here: the archive of an empty chain is named 0,
    // and the next one rightly begins with 0. The live file has a fixed place and does not need
    // this.
    let mut seen_first_seq: std::collections::HashMap<u64, std::path::PathBuf> =
        std::collections::HashMap::new();

    for ArchiveFile { path, .. } in &archives.files {
        let scan = scan_audit_file_streaming(path, hmac_key, output).map_err(|e| match e {
            RotateError::AuditCorrupt(fault) => RotateError::ArchiveCorrupt {
                path: path.clone(),
                fault,
            },
            e => e,
        })?;
        let (Some(first_seq), Some(first_prev), Some(last)) =
            (scan.first_seq, scan.first_prev, scan.last)
        else {
            empty_archives = empty_archives.saturating_add(1);
            continue;
        };
        if let Some(other) = seen_first_seq.insert(first_seq, path.clone()) {
            return Err(chain_incomplete(format!(
                "duplicate archive first_seq {first_seq} ({} and {}) - archives from before a \
                 reset of the chain or a foreign copy share this directory; move each era's \
                 archives into a distinct directory",
                sanitize_path_display(&other),
                sanitize_path_display(path)
            )));
        }
        // ⛔ A genesis head in the MIDDLE is an error: the program never makes one, since every era
        // begins with number 0 and two in one folder fail at the check above. Only the live file,
        // the youngest link, may begin a new era.
        fold.attach(
            path,
            first_seq,
            &first_prev,
            || {
                format!(
                    "oldest archive {} starts with a rotation pivot \
                     (first seq={first_seq}) - the preceding archive is missing \
                     (deleted or moved); full chain to genesis not provable",
                    sanitize_path_display(path)
                )
            },
            || {
                Err(chain_incomplete(format!(
                    "intermediate archive {} starts with a genesis header \
                     (first seq={first_seq}) - a genesis head only belongs to \
                     the oldest archive; a later era's archives must live in a \
                     separate directory",
                    sanitize_path_display(path)
                )))
            },
        )?;
        archives_verified = archives_verified.saturating_add(1);
        total_records = total_records.saturating_add(scan.records_count);
        fold.last = Some(last);
    }

    let live = scan_opened(live()?, hmac_key, output)?;
    match (live.first_seq, live.first_prev) {
        // Without genesis and without archives the history was deleted; with genesis behind
        // archives it is a new era after a reset (#9-(B)).
        (Some(first_seq), Some(first_prev)) => fold.attach(
            audit_path,
            first_seq,
            &first_prev,
            || {
                format!(
                    "live audit file starts with a rotation pivot \
                     (first seq={first_seq}) but no matching archive was \
                     found in {} - archives missing (deleted or moved); \
                     full chain to genesis not provable",
                    sanitize_path_display(&archives.dir)
                )
            },
            || Ok(()),
        )?,
        // After EVERY rotation the live file has at least the pivot: empty next to chained archives
        // means that it was removed. Without chained archives there is nothing to chain.
        _ if fold.last.is_some() => {
            return Err(chain_incomplete(
                "live audit file is empty but chained archives exist - the \
                 rotation pivot record is missing (tampering or incomplete \
                 manual restore)"
                    .to_string(),
            ));
        }
        _ => {}
    }

    Ok(CrossVerifyReport {
        archives_verified,
        empty_archives,
        era_segments: fold.era_segments,
        total_records: total_records.saturating_add(live.records_count),
        live_last_seq: live.last.map(|(seq, _)| seq),
    })
}

/// The chain cannot be shown without a gap; `detail` says where.
fn chain_incomplete(detail: String) -> RotateError {
    RotateError::ChainIncomplete {
        detail: SafeDetail::new(detail),
    }
}

/// The state while chaining across files: number and hash of the last chained record, and how many
/// eras there are so far.
struct LinkFold {
    genesis: String,
    last: Option<(u64, String)>,
    era_segments: usize,
}

impl LinkFold {
    /// Checks how the link `path`, which is not empty, follows. The first one MUST begin with
    /// genesis (otherwise `headless` gives the reason), every other one continues the one before
    /// it; `new_era` judges a genesis head behind another link.
    fn attach(
        &mut self,
        path: &std::path::Path,
        first_seq: u64,
        first_prev: &str,
        headless: impl FnOnce() -> String,
        new_era: impl FnOnce() -> Result<(), RotateError>,
    ) -> Result<(), RotateError> {
        match &self.last {
            None => require_genesis_head(first_prev, &self.genesis, headless)?,
            Some((prev_seq, prev_hash)) => {
                match check_seam(*prev_seq, prev_hash, first_seq, first_prev, &self.genesis) {
                    ChainSeam::Continues => return Ok(()),
                    ChainSeam::NewEra => new_era()?,
                    ChainSeam::Gap { expected } => {
                        return Err(RotateError::ChainIncomplete {
                            detail: gap_detail(path, first_seq, *prev_seq, expected),
                        });
                    }
                }
            }
        }
        self.era_segments = self.era_segments.saturating_add(1);
        Ok(())
    }
}

/// The text for a broken seam: the file, the number found and the one expected; `expected == None`:
/// the link before has used up the numbers (u64::MAX).
pub(super) fn gap_detail(
    path: &std::path::Path,
    first_seq: u64,
    prev_seq: u64,
    expected: Option<u64>,
) -> SafeDetail {
    match expected {
        Some(expected) => SafeDetail::new(format!(
            "chain gap before {}: expected first seq={expected} continuing the previous \
             chain part (last seq={prev_seq}) with matching prev hash, found first \
             seq={first_seq} - an archive is missing or a file was tampered",
            sanitize_path_display(path)
        )),
        None => SafeDetail::new(format!(
            "chain gap before {}: previous chain part ends at seq=u64::MAX (sequence \
             space exhausted) - no further chained file can be legitimate",
            sanitize_path_display(path)
        )),
    }
}

/// Checks the folder for the archives and creates it (§0.M.3 (a)). The path is absolute and has no
/// `..` (`cli_util.rs::AbsolutePath`), is not magic, and its parents are safe
/// (`cli_util.rs::check_parents`); missing folders are created with 0700, then the parents are
/// checked again, and last owner and mode of the folder itself ([`verify_archive_dir`]). An
/// EXISTING folder is never changed: if it belongs to another account or does not have exactly
/// 0700, the rotation fails and says so. A symlink fails anywhere in the path; without one the path
/// is the real one, so the check for a magic path, which looks only at the text, judges the target
/// itself.
fn ensure_archive_dir(dir: &std::path::Path) -> Result<std::path::PathBuf, RotateError> {
    use std::os::unix::fs::DirBuilderExt;
    let checked = crate::cli_util::AbsolutePath::new(dir, "archive dir").map_err(|msg| {
        RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(msg),
        }
    })?;
    // I-34 BEFORE anything is created (§0.M.3-a): nothing is written to a path such as /dev/shm.
    if crate::cli_util::is_magic_path(dir) {
        return Err(RotateError::MagicPathRejected {
            path: dir.to_path_buf(),
        });
    }
    let uid = crate::cli_util::process_uid();
    check_archive_parents(checked, uid)?;
    // Missing folders get 0700 (the umask can only take away, which the check below sees); an
    // existing one stays as it is. Checking the parents again finds an entry that another account
    // was first to create in a sticky folder.
    let normalized: std::path::PathBuf = dir.components().collect();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&normalized)
        .map_err(|e| RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(format!(
                "create: {e} (path: {})",
                sanitize_path_display(dir)
            )),
        })?;
    check_archive_parents(checked, uid)?;
    verify_archive_dir(&normalized, uid)?;
    Ok(normalized)
}

/// Checks the parents of the folder for the archives (`cli_util.rs::check_parents`); a fault
/// becomes a rotation error with the remedy for this path.
fn check_archive_parents(
    dir: crate::cli_util::AbsolutePath<'_>,
    uid: u32,
) -> Result<(), RotateError> {
    use crate::cli_util::ParentFault;
    crate::cli_util::check_parents(dir, uid).map_err(|fault| {
        let msg = match fault {
            ParentFault::Unsafe { .. } => format!("{fault} - {}", crate::cli_util::PARENT_REMEDY),
            ParentFault::Symlink { .. } => {
                format!("{fault} - give the real path of the archive dir")
            }
            ParentFault::NotExaminable { .. } => fault.to_string(),
        };
        RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(msg),
        }
    })
}

/// Checks the folder for the archives and changes nothing: it is no symlink, belongs to
/// `expected_uid` and has exactly 0700 (mask 0o777); otherwise `ArchiveDirSetup` with the fault.
/// ⛔ The owner is checked BEFORE the mode: at a foreign folder the remedy "chmod 700" does not
/// help. `expected_uid` is a parameter (the program hands in `cli_util::process_uid`), so that the
/// arm of the owner can be checked without root.
pub(super) fn verify_archive_dir(
    dir: &std::path::Path,
    expected_uid: u32,
) -> Result<(), RotateError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| RotateError::ArchiveDirSetup {
        msg: SafeDetail::new(format!("stat: {e} (path: {})", sanitize_path_display(dir))),
    })?;
    if meta.file_type().is_symlink() {
        return Err(RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(format!(
                "is a symbolic link - give the real path of the archive dir (path: {})",
                sanitize_path_display(dir)
            )),
        });
    }
    let found = meta.uid();
    if found != expected_uid {
        return Err(RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(format!(
                "owned by uid {found}, expected uid {expected_uid} - the archive dir must \
                 belong to the account that rotates (path: {})",
                sanitize_path_display(dir)
            )),
        });
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(RotateError::ArchiveDirSetup {
            msg: SafeDetail::new(format!(
                "mode {mode:04o}, expected 0700 - restrict it to its owner with chmod 700 \
                 (path: {})",
                sanitize_path_display(dir)
            )),
        });
    }
    Ok(())
}

/// The part of the chain that a rotation archives, from ONE source: the scan of the file for the
/// CLI, the chain in memory for the daemon. `last` = (seq, record_hash) of the last record, which
/// the pivot continues; `first_seq` goes into the name of the archive, `records` into the `detail`
/// of the pivot and the report. One value, because they belong together: an empty chain is `None`,
/// `None` and 0, and separate parameters could break that unseen.
pub(super) struct ArchivedSegment<'a> {
    pub(super) last: Option<(u64, &'a str)>,
    pub(super) first_seq: Option<u64>,
    pub(super) records: usize,
}

/// Why [`build_and_persist_rotation`] failed, by its side of the rename that makes the live file
/// the archive: only before it may the daemon go on writing
/// (`AuditStore::rotate_live_under_flock`).
/// ⛔ There is no `From<RotateError>`: with one, a `?` in the core would choose a side unseen.
pub(super) enum RotationFailure {
    /// Before the rename, or at it: this rotation has not touched the live file.
    LiveIntact(RotateError),
    /// After the rename: the live file has become the archive, and the new one is missing or
    /// already in its place.
    LiveArchived(RotateError),
}

impl RotationFailure {
    /// The error alone, for the CLI: its command ends with it, and no chain in memory goes on.
    fn into_error(self) -> RotateError {
        match self {
            RotationFailure::LiveIntact(e) | RotationFailure::LiveArchived(e) => e,
        }
    }
}

/// The core that both kinds of rotation share (§0.M.3 (a) to (e)): builds the pivot on the way of
/// `push_record` (sanitized, with the next number and HMAC) and saves in an order that survives a
/// crash:
///   (1) the new file, only the pivot, as ".rotate-tmp" (`atomic_write`);
///   (2) the live file renamed to the archive, set to 0400, and both folders synced;
///   (3) ".rotate-tmp" renamed to the live file, and its folder synced.
/// After a crash between (2) and (3), [`recover_pending_rotation`] completes it. If no space is
/// left in (1) or at the rename in (2), that is `DiskFull`, and the live file is untouched. There
/// is ONE `now_rfc3339` for each rotation: pivot and name of the archive have the same timestamp.
///
/// Setting 0400 is best effort with a warning, as in `cli_boot_chain.rs::archive_and_reset_audit`:
/// after the rename an error would only leave an interrupted rotation. Chain and HMAC protect the
/// content, not the mode, which the same account can change back.
///
/// An empty `segment` gives a pivot with number 0 behind genesis. LIMIT: only cells get there. The
/// program never rotates an empty chain: the check of the tail anchor refuses one, for the CLI in
/// [`rotate_audit_for_cap`], for the daemon at its start (`cli_boot.rs::boot_i4_audit`), and later
/// its chain never becomes empty.
///
/// Returns the report and the store with the pivot: the daemon goes on with that store instead of
/// reading the new file (I-41), the CLI drops it. An error says on which side of the rename in (2)
/// it happened ([`RotationFailure`]). `trigger` gives `reason_code` and `subject_id` of the pivot,
/// `output` takes the warning about 0400.
pub(super) fn build_and_persist_rotation(
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    segment: ArchivedSegment<'_>,
    anchors: &RotationAnchorSnapshot,
    hmac_key: &AuditKey,
    trigger: RotationTrigger<'_>,
    output: &Sink,
) -> Result<(RotationReport, AuditStore), RotationFailure> {
    let (report, pivot_store) =
        archive_live_file(audit_path, archive_dir, segment, anchors, hmac_key, trigger)
            .map_err(RotationFailure::LiveIntact)?;
    put_pivot_live(audit_path, &report.archive_path, output)
        .map_err(RotationFailure::LiveArchived)?;
    Ok((report, pivot_store))
}

/// The first half of [`build_and_persist_rotation`]: builds the pivot and makes the live file the
/// archive. ⛔ That rename is the LAST step that can fail: an error of this fn means that the live
/// file is untouched.
fn archive_live_file(
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    segment: ArchivedSegment<'_>,
    anchors: &RotationAnchorSnapshot,
    hmac_key: &AuditKey,
    trigger: RotationTrigger<'_>,
) -> Result<(RotationReport, AuditStore), RotateError> {
    let ArchivedSegment {
        last: archive_last,
        first_seq,
        records: records_archived,
    } = segment;

    let checked_dir = ensure_archive_dir(archive_dir)?;
    let ts = now_rfc3339();
    let name = archive_file_name(&ts, first_seq.unwrap_or(0));
    let archive_path = checked_dir.join(&name);
    // Only from outside, such as from a backup put back: the program never gives a name twice.
    if archive_path.exists() {
        return Err(RotateError::ArchiveExists { path: archive_path });
    }

    // The pivot continues the last archived record.
    let (pivot_seq, pivot_prev, last_record_hash) = match archive_last {
        Some((seq, hash)) => (
            seq.checked_add(1).ok_or_else(|| {
                RotateError::IoError(SafeDetail::new(
                    "archive last seq is u64::MAX - sequence space exhausted",
                ))
            })?,
            Some(hash.to_string()),
            hash.to_string(),
        ),
        None => (0, None, genesis_prev_hash()),
    };
    let mut new_store = AuditStore::keyed(hmac_key.clone());
    new_store.initial_seq = pivot_seq;
    new_store.initial_prev_hash = pivot_prev;
    let detail = format!(
        "archive={name};records={records_archived};prev={last_record_hash};{}",
        pivot_anchors(anchors)
    );
    append_pivot(&mut new_store, trigger, &detail, ts)?;

    let live_bytes = write_tmp_and_rename_live(audit_path, &archive_path, &new_store)?;
    Ok((
        RotationReport {
            archive_path,
            records_archived,
            last_record_hash,
            pivot_seq,
            live_bytes,
        },
        new_store,
    ))
}

/// The anchors in the `detail` of the pivot (format §0.M.4), all printable ASCII, so I-44 leaves
/// them as they are. The words are those of the arms in [`parse_pivot_anchors`].
/// ⛔ New segments ONLY at the end; an older reader skips a key that it does not know. The anchor of
/// the policy is never empty: both sources of the accumulator refuse an empty hash
/// (`policy_anchor_from_record`, `parse_pivot_anchors`).
fn pivot_anchors(anchors: &RotationAnchorSnapshot) -> String {
    let number = |value: Option<u64>| value.map_or("none".to_string(), |v| v.to_string());
    let ks_active = match anchors.ks_active {
        KsActiveAnchor::Absent => "none",
        KsActiveAnchor::Known(true) => "true",
        KsActiveAnchor::Known(false) => "false",
    };
    format!(
        "ks_seq={};ss_counter={};run_active={};started_seq={};policy_hash={};ks_active={ks_active};ks_reset={}",
        anchors.ks_seq,
        number(anchors.ss_counter),
        anchors.run_active,
        number(anchors.started_seq),
        anchors.policy_hash.as_deref().unwrap_or("none"),
        anchors.ks_reset.as_ref().map_or("none", OpenReset::label),
    )
}

/// Appends the pivot to the empty store `store`, on the way of `push_record`. One record alone
/// never reaches the cap; an error is only handed on (I-41).
fn append_pivot(
    store: &mut AuditStore,
    trigger: RotationTrigger<'_>,
    detail: &str,
    ts: String,
) -> Result<(), RotateError> {
    let (reason_code, subject_id) = trigger.pivot_fields();
    let detail = match trigger {
        RotationTrigger::Command { who, .. } => &format!("{detail};{who}"),
        RotationTrigger::Cap | RotationTrigger::Manual { .. } => detail,
    };
    let pivot = AuditEvent {
        event_kind: EventKind::AuditRotationPivot,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id,
        action: "audit-rotation",
        decision: AuditDecision::None,
        reason_code,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    };
    store
        .append_with_ts(&pivot, ts)
        .map_err(|e| RotateError::IoError(SafeDetail::new(format!("rotation pivot append: {e}"))))
}

/// The last steps of [`archive_live_file`]: writes the pivot as the temp file (phase 1) and renames
/// the live file to the archive (the first step of phase 2). Gives the bytes of the temp file,
/// which becomes the new live file.
fn write_tmp_and_rename_live(
    audit_path: &std::path::Path,
    archive_path: &std::path::Path,
    pivot: &AuditStore,
) -> Result<u64, RotateError> {
    let tmp = rotate_tmp_path(audit_path);
    let jsonl = serialize_records_jsonl(pivot.records()).map_err(|e| {
        RotateError::IoError(SafeDetail::new(format!(
            "rotation phase 1 (pivot serialize): {e}"
        )))
    })?;
    crate::persist::atomic_write(&tmp, jsonl.as_bytes()).map_err(|e| match e {
        crate::persist::WriteError::Unchanged(cause) => map_rotation_io(
            cause,
            "rotation phase 1 (tmp write) failed - audit file intact",
        ),
        crate::persist::WriteError::Replaced(cause) => map_rotation_io(
            cause,
            "rotation phase 1 (tmp written, directory sync failed) - audit file intact",
        ),
    })?;

    if let Err(e) = crate::persist::rename(audit_path, archive_path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "error path: the rename error is returned; recover_pending_rotation discards what is left next to the intact live file"
        )]
        let _ = std::fs::remove_file(&tmp); // What phase 1 left; the live file is intact
        return Err(if e.raw_os_error() == Some(libc::EXDEV) {
            RotateError::ArchiveDirSetup {
                msg: SafeDetail::new(format!(
                    "archive dir must be on the same filesystem as the audit file (rename: {e})"
                )),
            }
        } else {
            map_rotation_io(
                e,
                "rotation phase 2 (archive rename) failed - audit file intact",
            )
        });
    }
    Ok(jsonl.len() as u64)
}

/// The second half of [`build_and_persist_rotation`], after the live file became the archive: sets
/// the archive to 0400, syncs both folders and renames the temp file to the live file (phase 3).
/// Until that rename there is no live file, and an error names the recovery.
fn put_pivot_live(
    audit_path: &std::path::Path,
    archive_path: &std::path::Path,
    output: &Sink,
) -> Result<(), RotateError> {
    use std::os::unix::fs::PermissionsExt;
    let failed = |what: String| RotateError::IoError(SafeDetail::new(what));
    let pending = |step: &str, e: std::io::Error| {
        failed(format!(
            "rotation {step} failed: {e} - pending recovery completes on next daemon start or 'gateway audit rotate'"
        ))
    };

    let readonly = std::fs::Permissions::from_mode(0o400);
    if let Err(e) = std::fs::set_permissions(archive_path, readonly) {
        output.diag(format_args!(
            "warning: cannot set archive read-only (0o400): {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    crate::persist::fsync_dir(archive_path)
        .map_err(|e| pending("phase 2 fsync (archive dir)", e))?;
    crate::persist::fsync_dir(audit_path).map_err(|e| pending("phase 2 fsync (audit dir)", e))?;

    crate::persist::rename(&rotate_tmp_path(audit_path), audit_path)
        .map_err(|e| pending("phase 3 (tmp to live rename)", e))?;
    crate::persist::fsync_dir(audit_path).map_err(|e| {
        failed(format!(
            "rotation phase 3 fsync failed (rotation complete on disk, durability uncertain): {e}"
        ))
    })
}

/// The rotation by the CLI while the daemon is STOPPED (§0.M.2, §0.M.3). Fail-closed, in this
/// order:
/// (1) The daemon does not run (`daemon_probe` gives its pid otherwise). The lock does not replace
///     this: the chain in the memory of a running daemon would no longer fit the rotated file
///     (§0.M.7).
/// (2) The audit lock, without waiting, against other commands and a daemon that is starting; it is
///     held until the end.
/// (3) The recovery of an interrupted rotation, BEFORE the scan, which would otherwise see half a
///     state.
/// (4) The scan, with chain and HMAC.
/// (5) The tail anchor (E7, `cli_util.rs::verify_tail_anchor_at`) against the last number of the
///     scan: a chain that was cut off at the end or emptied is never archived, or the pivot would
///     carry the shorter state on.
/// (6) The shared core ([`rotate_scanned`]).
/// `trigger` says in the pivot who rotates (`RotationTrigger::Command`).
pub(crate) fn rotate_audit_for_cap(
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    hmac_key: &[u8; 32],
    daemon_probe: impl FnOnce() -> Option<u32>,
    trigger: RotationTrigger<'_>,
) -> Result<RotationReport, RotateError> {
    if let Some(pid) = daemon_probe() {
        return Err(RotateError::DaemonRunning { pid });
    }
    let lock = AuditLock::try_acquire(audit_path).map_err(|e| match e {
        TryLockError::Busy => RotateError::LockHeld,
        TryLockError::Failed(e) => RotateError::LockFailed {
            msg: SafeDetail::new(e.to_string()),
        },
    })?;
    recover_pending_rotation(&lock, hmac_key).map_err(|e| match e {
        AuditError::IoError(msg) => {
            RotateError::IoError(SafeDetail::new(format!("rotation recovery: {msg}")))
        }
        chain => RotateError::AuditCorrupt(chain),
    })?;
    let scan = scan_audit_file_streaming(audit_path, hmac_key, &Sink::Direct)?;
    crate::cli_util::verify_tail_anchor_at(
        audit_path,
        scan.last.as_ref().map(|(seq, _)| (*seq, ())),
        hmac_key,
    )
    .map_err(|diagnosis| RotateError::AuditCorrupt(AuditError::TailAnchor(diagnosis)))?;
    rotate_scanned(audit_path, archive_dir, &scan, hmac_key, trigger)
}

/// Step (6) of the rotation by the CLI: what the scan found goes into the shared core unchanged.
/// The store with the pivot is dropped, since the command ends after the report.
pub(super) fn rotate_scanned(
    audit_path: &std::path::Path,
    archive_dir: &std::path::Path,
    scan: &AuditFileScan,
    hmac_key: &[u8; 32],
    trigger: RotationTrigger<'_>,
) -> Result<RotationReport, RotateError> {
    build_and_persist_rotation(
        audit_path,
        archive_dir,
        ArchivedSegment {
            last: scan.last.as_ref().map(|(s, h)| (*s, h.as_str())),
            first_seq: scan.first_seq,
            records: scan.records_count,
        },
        &scan.anchors,
        &AuditKey::new(hmac_key),
        trigger,
        &Sink::Direct,
    )
    .map(|(report, _pivot_store)| report)
    .map_err(RotationFailure::into_error)
}

impl AuditStore {
    /// The rotation inside the running daemon at the normal cap (I-41 `Rotate`, §0.M.3). The
    /// chain in memory is the truth, and the key comes from the rotation context, which only
    /// `KeyedChain::set_rotation_ctx` sets.
    ///   1. The audit lock, waiting for commands of the CLI. In held mode for this path
    ///      (`HeldChain`, `LockedChain`) its holder has it already, so the rotation does not wait
    ///      for itself.
    ///      ⛔ ORDER OF THE LOCKS: in the whole daemon the mutex of the chain comes BEFORE the audit
    ///      lock. This fn runs under the mutex (`push_record`, `enforce_cap`), and so does
    ///      everything else that takes the lock while requests are served: `rotate_now`,
    ///      `AuditStore::merge_and_save`, `last_secret_store_counter_with_disk`; `persist_audit`
    ///      and `merge_chain_from_disk` in `proxy_booking.rs`; `handle_audit_verify` and
    ///      `toggle_under_lock` in `proxy_admin_routes.rs`; `close_chain` and
    ///      `save_chain_before_exit` in `cli_boot_run.rs`. One direction, so no deadlock.
    ///   2. `merge_and_save_without_lock`: after it the file has ALL records, also those not saved
    ///      yet and those a command of the CLI has written since the last merge, which a plain
    ///      `save_to_file` would overwrite. An error ends the rotation before the core: with
    ///      [`SaveError::Unwritten`] the file is unchanged, with [`SaveError::Unfinished`] it has
    ///      the new state wholly or in part. The merge never starts a rotation of its own
    ///      (`AccumulateOnly`).
    ///      If it refuses an own policy anchor behind a foreign one for another policy
    ///      (`POLICY_SPEC` §3.4), `AuditError::AnchorConflict` reaches the caller of the append
    ///      unchanged, who discards and refuses; every other error arrives as "in-process audit
    ///      rotation failed: …".
    ///   3. [`Self::rotate_live_under_flock`], shared with `rotate_now`.
    ///
    /// AFTER this fn `push_record` builds the record that caused the rotation anew behind the
    /// pivot; `enforce_cap` has none, its buffer is already in the archive.
    ///
    /// Only for `audit` itself: a call from elsewhere, without the mutex, would break the order of
    /// the locks.
    pub(super) fn rotate_for_cap(
        &mut self,
        audit_path: &std::path::Path,
        archive_dir: &std::path::Path,
        hmac_key: &AuditKey,
    ) -> Result<RotationReport, AuditError> {
        let _flock = self
            .lock_unless_held(audit_path, AuditStore::acquire_audit_lock_blocking)
            .map_err(|e| {
                cap_rotation_failed(RotateError::LockFailed {
                    msg: SafeDetail::new(e.to_string()),
                })
            })?;
        self.merge_and_save_without_lock(audit_path)
            .map_err(|e| match e {
                SaveError::Unwritten(AuditError::AnchorConflict) => AuditError::AnchorConflict,
                e => cap_rotation_failed(RotateError::IoError(SafeDetail::new(format!(
                    "rotation ram-to-live save: {e}"
                )))),
            })?;
        let report = self
            .rotate_live_under_flock(audit_path, archive_dir, hmac_key, RotationTrigger::Cap)
            .map_err(cap_rotation_failed)?;
        // Once for each rotation; the warning steps begin again with the new file.
        self.output.diag(format_args!(
            "warn: audit cap reached, auto-rotated -> {}",
            sanitize_path_display(&report.archive_path)
        ));
        Ok(report)
    }
}

/// An error of the rotation at the cap, as the append that caused it reports it
/// ([`AuditStore::rotate_for_cap`]).
fn cap_rotation_failed(e: RotateError) -> AuditError {
    AuditError::IoError(format!("in-process audit rotation failed: {e}"))
}

impl KeyedChain {
    /// The rotation by the operator in the running daemon (`POST /admin/audit/rotate`), at any size
    /// and under both cap regimes: the regime says what happens AT the cap, not whether one may
    /// rotate. Takes the audit lock ITSELF and waits for it ([`Self::lock_blocking`]), saves with a
    /// merge, so that the records of the CLI are archived too, and rotates as at the cap; the pivot
    /// names the operator (`RotationTrigger::Manual`).
    ///
    /// ⛔ The caller holds the mutex of the chain (in the daemon `&mut KeyedChain` comes from
    /// `state.audit.lock()`) and not the audit lock: the mutex comes first, see
    /// `AuditStore::rotate_for_cap`.
    pub(crate) fn rotate_now(
        &mut self,
        audit_path: &std::path::Path,
        archive_dir: &std::path::Path,
        subject_id: &str,
    ) -> Result<RotationReport, RotateError> {
        let mut held = self
            .lock_blocking(audit_path)
            .map_err(|e| RotateError::LockFailed {
                msg: SafeDetail::new(e.to_string()),
            })?;
        let chain: &mut KeyedChain = &mut held;
        chain
            .store
            .merge_and_save_without_lock(audit_path)
            .map_err(|e| {
                RotateError::IoError(SafeDetail::new(format!("rotation merge-and-save: {e}")))
            })?;
        chain.store.rotate_live_under_flock(
            audit_path,
            archive_dir,
            &chain.key,
            RotationTrigger::Manual { subject_id },
        )
    }
}

impl AuditStore {
    /// The end that both rotations inside the daemon share (`rotate_for_cap`, `rotate_now`). DUTY
    /// of the caller: it holds the audit lock, and the live file has the whole chain
    /// (`merge_and_save_without_lock` before). The core archives the file, with the anchors from
    /// memory; then the store with the pivot takes the place of the chain in memory, and the books
    /// follow `report.live_bytes`. After the core nothing can fail any more: the disk is rotated,
    /// and a memory left behind could write the archived records again. The new file gives its
    /// warning steps anew; `capacity_warned` stays.
    fn rotate_live_under_flock(
        &mut self,
        audit_path: &std::path::Path,
        archive_dir: &std::path::Path,
        hmac_key: &AuditKey,
        trigger: RotationTrigger<'_>,
    ) -> Result<RotationReport, RotateError> {
        let anchors = ram_anchor_snapshot(self).map_err(RotateError::AuditCorrupt)?;
        let archive_last = self.records.last().map(|r| (r.seq, r.record_hash.clone()));
        let first_seq = self.records.first().map(|r| r.seq);
        let records_archived = self.records.len();
        let (report, mut pivot_store) = match build_and_persist_rotation(
            audit_path,
            archive_dir,
            ArchivedSegment {
                last: archive_last.as_ref().map(|(s, h)| (*s, h.as_str())),
                first_seq,
                records: records_archived,
            },
            &anchors,
            hmac_key,
            trigger,
            &self.output,
        ) {
            Ok(ok) => ok,
            Err(RotationFailure::LiveIntact(e)) => return Err(e),
            Err(RotationFailure::LiveArchived(e)) => {
                // The memory still holds the archived records. A later save would write them a
                // second time, or a new record behind a pivot that the memory does not know: the
                // store refuses every write from now on (`rotation_wedged`).
                self.rotation_wedged = true;
                self.output.diag(format_args!(
                    "CRITICAL: audit rotation failed mid-persist — store wedged \
                     fail-closed (no further audit writes this run); restart the \
                     daemon to complete recovery: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                ));
                return Err(e);
            }
        };
        // From here on only assignments: the disk is rotated, and the memory MUST follow. The
        // fields are taken one by one; the rest of `pivot_store` falls, and its key is the shared
        // allocation of the chain, which stays (I-8).
        self.records = std::mem::take(&mut pivot_store.records);
        self.initial_seq = pivot_store.initial_seq;
        self.initial_prev_hash = std::mem::take(&mut pivot_store.initial_prev_hash);
        self.last_saved_len = self.records.len();
        self.last_saved_file_bytes = report.live_bytes;
        self.total_bytes = report.live_bytes;
        self.warned_80 = false;
        self.warned_90 = false;
        Ok(report)
    }
}

/// What [`recover_pending_rotation`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RotationRecovery {
    /// There is no ".rotate-tmp": nothing to do.
    NoneNeeded,
    /// The live file was missing and the temp file valid: the rotation is completed.
    CompletedPendingRotation,
    /// The live file was there too (a crash before phase 2): the temp file is discarded.
    DiscardedStaleTmp,
}

/// Recovers an interrupted rotation (§0.M.3), which `load_from_file` only reports. For what writes,
/// under the lock of the audit file that the proof `lock` names: `cli_boot.rs::boot_i4_audit`
/// before loading and [`rotate_audit_for_cap`] before the scan. What only reads must not change the
/// files.
///
/// - Live file and temp file: a crash before phase 2. The live file is the truth, the temp file is
///   discarded.
/// - Only the temp file: it is CHECKED, loaded with chain and HMAC (one written without the key
///   fails), and then renamed to the live file.
///   LIMIT: an OLD genuine temp file, copied at an earlier crash, is valid by itself and passes
///   here. The tail anchor, which both callers check next, refuses it, unless an old anchor was put
///   back with it (§0.M.8). Whoever can do that can replace the live file as well.
pub(crate) fn recover_pending_rotation(
    lock: &AuditLock,
    hmac_key: &[u8; 32],
) -> Result<RotationRecovery, AuditError> {
    let audit_path = lock.path();
    let tmp = rotate_tmp_path(audit_path);
    if !tmp.exists() {
        return Ok(RotationRecovery::NoneNeeded);
    }
    if audit_path.exists() {
        std::fs::remove_file(&tmp)
            .map_err(|e| AuditError::IoError(format!("cannot discard stale rotation tmp: {e}")))?;
        diag!("info: discarded stale audit rotation tmp (crash before archive rename)");
        return Ok(RotationRecovery::DiscardedStaleTmp);
    }
    // A limit of its own BEFORE loading: a genuine temp file has EXACTLY one line, the pivot, while
    // `load_from_file` reads up to 100 MiB (I-38). Without this limit, whoever can write here could
    // make every start of the daemon load that much. LIMIT: the file can still grow between this
    // measurement and the reading; then only the limit of I-38 applies.
    let tmp_bytes = std::fs::metadata(&tmp)
        .map_err(|e| AuditError::IoError(format!("stat rotation tmp: {e}")))?
        .len();
    if tmp_bytes > MAX_AUDIT_LINE_BYTES as u64 {
        return Err(AuditError::IoError(format!(
            "rotation tmp too large ({tmp_bytes} bytes > {MAX_AUDIT_LINE_BYTES}) - \
             refusing unbounded recovery load (a single pivot record is expected)"
        )));
    }
    // The temp file must be a valid chain. Its first record does not follow genesis; the head
    // truncation brake allows that only for a pivot (`AUDIT_ROTATION_PIVOT`).
    AuditStore::load_from_file(&tmp, Some(hmac_key))?;
    crate::persist::rename(&tmp, audit_path)
        .map_err(|e| AuditError::IoError(format!("rotation recovery rename failed: {e}")))?;
    crate::persist::fsync_dir(audit_path)
        .map_err(|e| AuditError::IoError(format!("rotation recovery fsync failed: {e}")))?;
    diag!("info: completed pending audit rotation (rotate-tmp promoted to live)");
    Ok(RotationRecovery::CompletedPendingRotation)
}
