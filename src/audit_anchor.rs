//! The anchors of the chain: the readers of the kill switch, of the reset note and of the anchors
//! of the secret store and the policy, with the conflicts of a merge; the unfinished run; and the
//! tail anchor (`AUDIT_HMAC_SPEC` §7). Child module of `audit`.

use sha2::{Digest, Sha256};

use super::*;

impl AuditStore {
    /// Anchor of the secret store (`SECRET_STORE_SPEC` §5.6): the highest counter of the
    /// records that carry one (`ss_counter_from_record`, shared with the scan of I-39) and of
    /// the snapshot in the pivot of a rotation (I-39 (d)), no matter in which order they stand
    /// in the chain — an own record that the merge puts behind foreign ones does not lower it.
    /// `Ok(None)` = no event of the secret store. An unusable detail, on a kind that carries an
    /// anchor or on the pivot, is `Err`, not `None`: without that record the highest counter is
    /// not known (`SECRET_STORE_SPEC` §6.2, point 4).
    pub(super) fn last_secret_store_counter(&self) -> Result<Option<u64>, AuditError> {
        let mut highest = None;
        for record in &self.records {
            let counter = if record.event_kind == EventKind::AuditRotationPivot.as_str() {
                rotation::parse_pivot_anchors(&record.detail)
                    .ok_or_else(|| {
                        AuditError::IoError(format!(
                            "rotation pivot record has malformed anchor snapshot in detail: {:?}",
                            record.detail
                        ))
                    })?
                    .ss_counter
            } else {
                ss_counter_from_record(record)
                    .transpose()
                    .map_err(AuditError::IoError)?
            };
            highest = highest.max(counter);
        }
        Ok(highest)
    }

    /// The run that the chain shows without a GATEWAY_STOPPED (the previous run crashed): the
    /// seq of its GATEWAY_STARTED, `None` if there is no such run.
    ///
    /// It compares the last GATEWAY_STARTED with the last GATEWAY_STOPPED:
    /// - no GATEWAY_STARTED → None (first start, or an empty store after a reset)
    /// - no GATEWAY_STOPPED, or one before the last GATEWAY_STARTED → its seq (crash)
    /// - a GATEWAY_STOPPED after it → None (clean shutdown)
    ///
    /// Events of the CLI after the crash, such as KILL_SWITCH_TRIGGERED, change nothing.
    /// I-39 (d), after a rotation: if the live file has no GATEWAY_STARTED, but its pivot
    /// (record 0) says `run_active=true`, the run was open when it went into the archive; its
    /// `started_seq` then counts as the GATEWAY_STARTED (if the pivot says `none` there, the seq
    /// of the pivot itself). So: (a) rotated while the daemon was stopped, nothing since →
    /// None. (b) open run rotated, then a crash → `started_seq` of the pivot. (c) open run
    /// rotated, then a GATEWAY_STOPPED in the live file → None. (d) a new GATEWAY_STARTED, then
    /// a crash → its seq, as without a pivot.
    /// A malformed detail of the pivot is `Err`, as for its other readers: "not measurable" is not
    /// "not there" (fail-closed, `SECRET_STORE_SPEC` §6.2 point 4). If the live file has a
    /// GATEWAY_STARTED, the pivot is not asked: `Err` only if the answer depends on it.
    pub(super) fn unfinished_run(&self) -> Result<Option<u64>, AuditError> {
        let last_started = self
            .records
            .iter()
            .rev()
            .find(|r| r.event_kind == EventKind::GatewayStarted.as_str())
            .map(|r| r.seq);
        let last_stopped = self
            .records
            .iter()
            .rev()
            .find(|r| r.event_kind == EventKind::GatewayStopped.as_str())
            .map(|r| r.seq);
        let effective_started = match last_started {
            Some(seq) => Some(seq),
            None => match self.records.first() {
                Some(first) if first.event_kind == EventKind::AuditRotationPivot.as_str() => {
                    let anchors =
                        rotation::parse_pivot_anchors(&first.detail).ok_or_else(|| {
                            AuditError::IoError(format!(
                                "rotation pivot record has malformed anchor snapshot in detail: {:?}",
                                first.detail
                            ))
                        })?;
                    if anchors.run_active {
                        Some(anchors.started_seq.unwrap_or(first.seq))
                    } else {
                        None
                    }
                }
                _ => None,
            },
        };
        Ok(match (effective_started, last_stopped) {
            (None, _) => None,
            (Some(started), None) => Some(started),
            (Some(started), Some(stopped)) => (started > stopped).then_some(started),
        })
    }
}

// ── I-39: what a single record says (shared with the streaming scan of the
// rotation in audit_rotation.rs) ─────────────────────────────────────────

/// The number of a `detail` that begins with `name`, as text: alone, or with the command behind it
/// that has written the record ([`Writer::behind`]). Any other rest stays on the number, which then
/// cannot be parsed: an anchor is never guessed from a detail that the gateway does not write.
fn number_behind<'d>(detail: &'d str, name: &str) -> Option<&'d str> {
    let rest = detail.strip_prefix(name)?;
    match rest.split_once(';') {
        Some((number, writer)) if writer.starts_with("uid:") => Some(number),
        _ => Some(rest),
    }
}

/// Whether the detail of the kind `kind` begins with a number that [`ks_state_from_record`] or
/// [`ss_counter_from_record`] reads there.
pub(super) fn begins_with_a_number(kind: EventKind) -> bool {
    matches!(
        kind,
        EventKind::KillSwitchTriggered | EventKind::KillSwitchReleased
    ) || SECRET_STORE_ANCHOR_EVENT_KINDS.contains(&kind.as_str())
}

/// I-39: the STATE of the kill switch `(ks_seq, active)` from ONE record. This is the only
/// place that turns `event_kind` into `active` (`KILL_SWITCH_TRIGGERED` = true,
/// `KILL_SWITCH_RELEASED` = false). None = no such event; Some(Err) = corrupted detail:
/// fail-closed, NO silent 0 (an anchor never guesses).
/// For `kill_switch::last_kill_switch_state` and the anchors of the rotation
/// (`audit_rotation.rs`); [`ks_seq_from_record`] gives the number alone.
pub(crate) fn ks_state_from_record(record: &AuditRecord) -> Option<Result<(u64, bool), String>> {
    let active = if record.event_kind == EventKind::KillSwitchTriggered.as_str() {
        true
    } else if record.event_kind == EventKind::KillSwitchReleased.as_str() {
        false
    } else {
        return None;
    };
    let Some(seq_str) = number_behind(&record.detail, "ks_seq=") else {
        return Some(Err(format!(
            "kill-switch audit record missing ks_seq in detail: {:?}",
            record.detail
        )));
    };
    Some(
        seq_str
            .parse::<u64>()
            .map(|seq| (seq, active))
            .map_err(|e| {
                format!(
                    "kill-switch audit record has unparseable ks_seq: {:?}: {e}",
                    record.detail
                )
            }),
    )
}

/// Only the number of [`ks_state_from_record`], for the anchor against replay
/// (`kill_switch::last_kill_switch_seq`).
pub(crate) fn ks_seq_from_record(record: &AuditRecord) -> Option<Result<u64, String>> {
    ks_state_from_record(record).map(|res| res.map(|(seq, _)| seq))
}

/// Second name of the reset note, only read: a note under it is always an open proof whose
/// earlier state is not known, and its detail is not evaluated — `off` stays blocked until a
/// deliberate `on`, across a rotation too. Nothing writes it.
const KS_RESET_READ_ONLY_EVENT_KIND: &str = "KILL_SWITCH_RESET_ON_MIGRATION";

/// Prefix of the reset note in the detail of [`EventKind::KillSwitchResetOnAuditReset`]: written
/// by `cli_boot_chain.rs::archive_and_reset_audit` (what the state file said, `true`, `false` or
/// `unknown`, from `cli_boot_chain.rs::ks_state_label`), read by [`ks_reset_from_record`].
pub(crate) const KS_BEFORE_PREFIX: &str = "ks_active_before=";

/// Open proof of a reset (INVARIANTS I-5 N6): every reset of the chain opens it, and only a kill
/// switch event after it closes it.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum OpenReset {
    /// The kill switch was active before (note `true`).
    WasActive,
    /// The state before is not proven: the file said OFF (note `false`), it could not be
    /// verified at the reset (`unknown`), the note cannot be read (prefix missing, value not in
    /// the vocabulary), or it stands under the name that is only read
    /// (`KS_RESET_READ_ONLY_EVENT_KIND`).
    Unknown,
}

impl OpenReset {
    /// What the earlier state `before` in the note proves. ⛔ `false` proves nothing: without the
    /// chain no number shows that the file is the newest one, and an old genuine file says the
    /// same.
    pub(crate) fn from_before(before: &str) -> Self {
        if before == "true" {
            Self::WasActive
        } else {
            Self::Unknown
        }
    }

    /// The label in the segment `ks_reset` of the pivot and in the messages of the gate and of the
    /// start.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::WasActive => "true",
            Self::Unknown => "unknown",
        }
    }
}

/// I-39: the open proof of a reset from ONE record, for `kill_switch::unresolved_ks_reset` AND
/// the anchors of the rotation. `None` = no reset note; a note under
/// `KS_RESET_READ_ONLY_EVENT_KIND` is always [`OpenReset::Unknown`].
pub(crate) fn ks_reset_from_record(record: &AuditRecord) -> Option<OpenReset> {
    if record.event_kind == KS_RESET_READ_ONLY_EVENT_KIND {
        return Some(OpenReset::Unknown);
    }
    if record.event_kind != EventKind::KillSwitchResetOnAuditReset.as_str() {
        return None;
    }
    let before = record
        .detail
        .strip_prefix(KS_BEFORE_PREFIX)
        .and_then(|rest| rest.split(';').next());
    Some(before.map_or(OpenReset::Unknown, OpenReset::from_before))
}

/// The kinds of the secret store that carry an anchor (`SECRET_STORE_SPEC` §5.6): write, delete,
/// the gap closed by the recovery, and the attestation by the operator after a reset of the chain
/// (`gateway audit reanchor`). ⛔ The only list, for `ss_counter_from_record` and so for
/// `last_secret_store_counter` and the scan of I-39: do not add a second one.
const SECRET_STORE_ANCHOR_EVENT_KINDS: [&str; 4] = [
    EventKind::SecretStoreWrite.as_str(),
    EventKind::SecretStoreDelete.as_str(),
    EventKind::SecretStoreRecoveryGap.as_str(),
    EventKind::SecretStoreReanchored.as_str(),
];

/// I-39: the counter of the secret store from ONE record. `None` = no kind that carries it ·
/// `Some(Err)` = such a kind with an unusable detail (`SECRET_STORE_SPEC` §6.2, points 3 and
/// 4).
pub(super) fn ss_counter_from_record(record: &AuditRecord) -> Option<Result<u64, String>> {
    if !SECRET_STORE_ANCHOR_EVENT_KINDS.contains(&record.event_kind.as_str()) {
        return None;
    }
    let Some(counter_str) = number_behind(&record.detail, "ss_counter:") else {
        return Some(Err(format!(
            "secret-store audit record missing ss_counter in detail: {:?}",
            record.detail
        )));
    };
    Some(counter_str.parse::<u64>().map_err(|e| {
        format!(
            "secret-store audit record has unparseable ss_counter: {:?}: {e}",
            record.detail
        )
    }))
}

/// The kinds that carry a policy anchor (`POLICY_SPEC` §3.4). ⛔ The only list, for
/// [`policy_anchor_from_record`] and so for its readers, `rotation::AnchorAccumulator::feed`,
/// `policy_anchors_back` and `anchor_conflict`: do not add a second one.
/// `PROVIDER_ROLLBACK` does NOT belong to it: its `policy_hash` is "none" (§6.3), it breaks a
/// change off and activates nothing.
const POLICY_ANCHOR_EVENT_KINDS: [&str; 3] = [
    EventKind::GatewayInit.as_str(),
    EventKind::PolicyActivated.as_str(),
    EventKind::PolicyUpdated.as_str(),
];

/// The policy anchor from ONE record: `None` = no kind that carries one · `Some(Err)` = an EMPTY
/// `policy_hash`. The gateway never writes that (it always writes `policy::policy_hash`); it
/// violates the format and is never read as a value.
pub(super) fn policy_anchor_from_record(record: &AuditRecord) -> Option<Result<&str, String>> {
    if !POLICY_ANCHOR_EVENT_KINDS.contains(&record.event_kind.as_str()) {
        return None;
    }
    Some(if record.policy_hash.is_empty() {
        Err(format!(
            "policy anchor record {} at seq {} has an empty policy_hash",
            record.event_kind, record.seq
        ))
    } else {
        Ok(record.policy_hash.as_str())
    })
}

/// The anchor conflict of a merge (I-55, `POLICY_SPEC` §3.4). `external` are the records others
/// have written since the last save, `own` the own ones not saved yet. If both sides have a
/// policy anchor and the youngest ones do not mean the same policy, the own one would come after
/// the foreign one and count instead of a younger confirmation. An anchor with an empty hash
/// (format violation) means no policy and counts as different.
pub(super) fn anchor_conflict(external: &[AuditRecord], own: &[AuditRecord]) -> bool {
    fn youngest(records: &[AuditRecord]) -> Option<Result<&str, String>> {
        records.iter().rev().find_map(policy_anchor_from_record)
    }
    match (youngest(external), youngest(own)) {
        (Some(Ok(theirs)), Some(Ok(ours))) => theirs != ours,
        (Some(_), Some(_)) => true,
        _ => false,
    }
}

/// The kill switch conflict of a merge (I-5): if the number of an own record not saved yet
/// (`own`) is not above every foreign one since the last save (`external`), it would come after
/// the same or a higher number, and the readers that take the youngest one
/// (`kill_switch.rs::last_kill_switch_seq`) would take it. A number that cannot be read has no
/// place in the order and counts as a conflict.
pub(super) fn kill_switch_conflict(external: &[AuditRecord], own: &[AuditRecord]) -> bool {
    own.iter().filter_map(ks_seq_from_record).any(|ours| {
        external
            .iter()
            .filter_map(ks_seq_from_record)
            .any(|theirs| match (&ours, theirs) {
                (Ok(own_number), Ok(foreign_number)) => *own_number <= foreign_number,
                _ => true,
            })
    })
}

/// A policy anchor of the live chain, by where it stands ([`policy_anchors_back`]).
enum PolicyAnchor<'a> {
    /// A record that carries an anchor, never with an empty `policy_hash`.
    Record(&'a AuditRecord),
    /// The snapshot in the pivot of a rotation: the record itself is in the archive; `None` if
    /// the pivot has no anchor (`policy_hash=none`).
    Pivot(Option<String>),
}

/// The policy anchors of the verified chain (`POLICY_SPEC` §3.4) from the youngest back: every
/// record that carries one, and the pivot of a rotation. `Err` is an empty anchor, or a `detail` of
/// the pivot that violates the format (fail-closed).
///
/// Takes only the chain with a key ([`KeyedChain`]): the buffer of a request or a chain loaded
/// without a key does not fit.
fn policy_anchors_back(
    chain: &KeyedChain,
) -> impl Iterator<Item = Result<PolicyAnchor<'_>, String>> {
    chain.records().iter().rev().filter_map(|record| {
        if let Some(anchor) = policy_anchor_from_record(record) {
            return Some(anchor.map(|_| PolicyAnchor::Record(record)));
        }
        (record.event_kind == EventKind::AuditRotationPivot.as_str()).then(|| {
            rotation::parse_pivot_anchors(&record.detail)
                .map(|anchors| PolicyAnchor::Pivot(anchors.policy_hash))
                .ok_or_else(|| {
                    format!(
                        "rotation pivot record has malformed anchor snapshot in detail: {:?}",
                        record.detail
                    )
                })
        })
    })
}

/// The hash of the youngest policy anchor: the first one from the end IS the anchor. ⛔ NO max() as
/// for `ss_counter` — a hash has no order. `Ok(None)` without an anchor and for a pivot without
/// one, `Ok(Some(hash))` never empty, `Err` as in [`policy_anchors_back`].
pub(crate) fn last_policy_anchor(chain: &KeyedChain) -> Result<Option<String>, String> {
    let youngest = policy_anchors_back(chain).next().transpose()?;
    Ok(youngest.and_then(|anchor| match anchor {
        PolicyAnchor::Record(record) => Some(record.policy_hash.clone()),
        PolicyAnchor::Pivot(hash) => hash,
    }))
}

/// Where the confirmation of the policy of the youngest anchor stands ([`policy_confirmation`]).
pub(crate) enum Confirmation<'a> {
    /// This record of the live chain confirmed it: the setup, a confirmation or a change.
    Recorded(&'a AuditRecord),
    /// The record lies in an archive; the pivot has only the hash.
    Archived,
}

/// The confirmation of the policy of the youngest anchor; `None` without an anchor.
///
/// It is the first anchor of the last unbroken row with the same hash: a start and a reload anchor
/// only what is the youngest anchor already (`POLICY_SPEC` §3.4), so what follows the first anchor
/// of the row confirms nothing. ⛔ Do NOT tell a confirmation by its subject: a reload books the
/// `uid:` of its caller, although it takes no passphrase.
///
/// It says who confirmed and when, for a display. Whether a policy is confirmed is up to
/// [`last_policy_anchor`] alone.
pub(crate) fn policy_confirmation(chain: &KeyedChain) -> Result<Option<Confirmation<'_>>, String> {
    let mut first: Option<&AuditRecord> = None;
    for anchor in policy_anchors_back(chain) {
        let same = |hash: &str| first.is_none_or(|younger| younger.policy_hash == hash);
        match anchor? {
            PolicyAnchor::Record(older) if same(&older.policy_hash) => first = Some(older),
            PolicyAnchor::Pivot(Some(hash)) if same(&hash) => {
                return Ok(Some(Confirmation::Archived));
            }
            PolicyAnchor::Record(_) | PolicyAnchor::Pivot(_) => break,
        }
    }
    Ok(first.map(Confirmation::Recorded))
}

// ── E7: tail anchor (AUDIT_HMAC_SPEC §7) ─────────────────────────────

/// File name of the tail anchor, next to `audit.json`.
pub(crate) const AUDIT_ANCHOR_FILE: &str = "audit.anchor";

/// `seq_le_u64 (8) || hmac_hex_ascii (64)`.
pub(crate) const AUDIT_ANCHOR_LEN: usize = 8 + 64;

/// Separates the MAC of the anchor from the HMACs of the records (both use the same key; otherwise
/// the HMAC of a record could serve as that of an anchor). ⛔ Critical for compatibility: a change
/// makes every existing `audit.anchor` invalid, and the start refuses (E7: an outage, not a
/// break-in). It needs a migration design and a new expected value from a foreign implementation
/// for `audit_cap_tests.rs::anchor_mac_known_answer_external_oracle`; NEVER fit the value there to
/// this code. guard-26 (`ci_guards.sh`) pins the literal too.
const AUDIT_ANCHOR_DOMAIN: &[u8] = b"gateway-audit-anchor-v1:";

/// HMAC over the domain-separated value of the anchor.
///
/// ⛔ Goes through `compute_record_hmac` on purpose: I-11 makes it the ONLY way to an HMAC. So the
/// domain is part of the hashed content, not of a second MAC.
pub(super) fn anchor_mac(seq: u64, key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(AUDIT_ANCHOR_DOMAIN);
    h.update(seq.to_le_bytes());
    compute_record_hmac(&crate::release::hex_encode(&h.finalize()), key)
}

/// Decodes the anchor: the `seq` from the 72 bytes if the MAC fits. `None` = wrong length OR wrong
/// MAC. ⛔ Compare the MAC ONLY with [`ct_eq`]: `==` can stop at the first difference and is not
/// constant in time.
///
/// ⛔ A caller that must tell a wrong length from a wrong MAC checks the length ITSELF, as
/// `cli_util::verify_tail_anchor_at` does.
pub(crate) fn decode_anchor(raw: &[u8], key: &[u8; 32]) -> Option<u64> {
    let raw: &[u8; AUDIT_ANCHOR_LEN] = raw.try_into().ok()?;
    let [s0, s1, s2, s3, s4, s5, s6, s7, mac @ ..] = raw;
    let anchored = u64::from_le_bytes([*s0, *s1, *s2, *s3, *s4, *s5, *s6, *s7]);
    ct_eq(mac, anchor_mac(anchored, key).as_bytes()).then_some(anchored)
}

/// The 72 bytes of the anchor.
fn encode_anchor(seq: u64, key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUDIT_ANCHOR_LEN);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(anchor_mac(seq, key).as_bytes());
    out
}

/// The number in the tail anchor next to `audit_path`, `None` without a file; a file that cannot be
/// read or whose MAC does not fit is `Err`.
pub(super) fn read_anchor(
    audit_path: &std::path::Path,
    key: &[u8; 32],
) -> Result<Option<u64>, AuditError> {
    let anchor_path = audit_path.with_file_name(AUDIT_ANCHOR_FILE);
    match crate::cli_util::read_file_bounded(&anchor_path, AUDIT_ANCHOR_LEN as u64) {
        Ok(raw) => decode_anchor(&raw, key).map(Some).ok_or_else(|| {
            AuditError::IoError("audit tail anchor invalid - refusing to overwrite it".to_string())
        }),
        Err(crate::cli_util::ReadError::NotFound) => Ok(None),
        Err(e) => Err(AuditError::IoError(format!(
            "audit tail anchor not readable: {e}"
        ))),
    }
}

/// Writes the tail anchor next to `audit_path` (`AUDIT_HMAC_SPEC` §7, writing).
///
/// ⛔ Called AFTER the chain was written, never before: otherwise a crash could leave an anchor
/// AHEAD of the chain, and every next start would wrongly report that records were cut off.
///
/// ⛔ Do NOT swallow its error (§7): with an anchor that stands still, records after it can be cut
/// off unseen.
pub(crate) fn write_anchor(
    audit_path: &std::path::Path,
    seq: u64,
    key: &[u8; 32],
) -> Result<(), AuditError> {
    let anchor_path = audit_path.with_file_name(AUDIT_ANCHOR_FILE);
    crate::persist::atomic_write(&anchor_path, &encode_anchor(seq, key))
        .map_err(|e| AuditError::IoError(format!("audit anchor write: {e}")))
}
