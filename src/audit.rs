//! The audit chain of the gateway: its records ([`AuditRecord`]), each with its hash and that of
//! its predecessor, and an HMAC under the key of the chain where it was there at the writing
//! ([`KeyedChain`]); its store with lock, loading and checking ([`AuditStore`], [`AuditLock`]); and
//! the ways the gateway writes records ([`AuditSink`], [`RecordSink`]). This file has the store,
//! its loading and checking, and the errors; one child module per task: `record` (records and
//! vocabulary) · `hash` (hash and HMAC) · `timestamp` · `append` (appending with the cap) · `save`
//! (saving with the merge) · `anchor` (anchors) · `chain` (chain with key and lock) · `sink` (sinks
//! and buffer) · `rotation`.

use zeroize::Zeroizing;

use crate::caller::Writer;

#[path = "audit_anchor.rs"]
mod anchor;
#[path = "audit_append.rs"]
mod append;
#[path = "audit_chain.rs"]
mod chain;
#[path = "audit_hash.rs"]
mod hash;
#[path = "audit_record.rs"]
mod record;
#[path = "audit_save.rs"]
mod save;
#[path = "audit_sink.rs"]
mod sink;
#[path = "audit_timestamp.rs"]
mod timestamp;

pub(crate) use anchor::{
    decode_anchor, ks_reset_from_record, ks_seq_from_record, ks_state_from_record,
    last_policy_anchor, policy_confirmation, write_anchor, Confirmation, OpenReset,
    AUDIT_ANCHOR_FILE, AUDIT_ANCHOR_LEN, KS_BEFORE_PREFIX,
};
pub(crate) use append::{AuditCapRegime, AUDIT_NORMAL_CAP_BYTES, MAX_AUDIT_FILE_BYTES};
pub(crate) use chain::{
    audit_lock_path, AuditLock, ChainSnapshot, KeyedChain, ListedArchive, LockedChain, Verified,
};
pub(crate) use hash::{ct_eq, KeyHash};
pub(crate) use record::{
    AuditDecision, AuditEvent, AuditReason, AuditRecord, EventKind, TlsAuditInfo, TlsAuditRecord,
    POLICY_HASH_NONE,
};
pub(crate) use save::corrupted_audit_path;
pub(crate) use sink::{AuditSink, RecordSink, RequestBuffer};
pub(crate) use timestamp::{now_rfc3339, parse_rfc3339_to_epoch};

use anchor::{
    anchor_conflict, begins_with_a_number, kill_switch_conflict, policy_anchor_from_record,
    ss_counter_from_record,
};
use append::{CapClass, CapEnforcement, AUDIT_WARN_80_BYTES, AUDIT_WARN_90_BYTES};
use chain::AuditFlock;
use hash::{compute_record_hash, compute_record_hmac, genesis_prev_hash, verify_record_step};
use record::EventText;
use save::{record_jsonl_bytes, serialize_records_jsonl, DiscardedBytes};

/// I-11: the key of a chain as ONE allocation that every holder shares — store,
/// chain, rotation context, the verdict `RotateFirst`, the store of a merge and the
/// pivot of a rotation. The bytes stay at one place on the heap: the daemon locks
/// them in RT1 for its lifetime ([`KeyedChain::lock_key_for_lifetime`], I-45 (b)),
/// and they are zeroed when the last holder falls (`Zeroizing`, I-8). `Clone`
/// shares the pointer. No `Deref` and no `Debug`: only [`Self::bytes`] gives out the
/// bytes.
#[derive(Clone)]
struct AuditKey(std::sync::Arc<Zeroizing<[u8; 32]>>);

impl AuditKey {
    /// A new allocation with the bytes of `key` — where every chain with a key begins.
    /// The bytes go straight into the allocation, never by way of a value on the stack.
    fn new(key: &[u8; 32]) -> Self {
        let mut shared = std::sync::Arc::new(Zeroizing::new([0u8; 32]));
        // Both sides have 32 bytes by type: `copy_from_slice` cannot panic.
        std::sync::Arc::make_mut(&mut shared).copy_from_slice(key);
        Self(shared)
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// I-41: context for the automatic rotation inside the process (`Rotate`), for the daemon
/// (`cli_boot.rs::boot_i4_audit`, before the recovery of the secret store). A CLI process must not
/// set it: it would rotate the live file of the daemon. Without the context the cap is fail-closed
/// (Err instead of a rotation). The paths are state handed in when it is set, never taken from the
/// environment; the key of the chain comes along, shared ([`AuditKey`]). Only
/// [`KeyedChain::set_rotation_ctx`] gives out the seal (in the test build `for_test` too), and the
/// rotation takes the context without `Option`.
struct AuditRotationCtx {
    audit_path: std::path::PathBuf,
    archive_dir: std::path::PathBuf,
    hmac_key: AuditKey,
    _sealed: chain::CtxSeal,
}

/// Place in a chain from which [`KeyedChain::discard_unsaved_from`] discards own
/// records not saved yet: the sequence number of its last record when the mark was
/// set, `None` for an empty chain. The sequence number, not the position: a merge or
/// a rotation shifts positions, while sequence numbers only rise (I-39).
pub(crate) struct ChainMark(Option<u64>);

/// A discarded last line of the file as a loading saw it: its number and the SHA-256
/// of its text without the line end. Equal only for the same text in the same line —
/// then the warning would say the same a second time; another line, even of the same
/// length, is another one.
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct NamedLine {
    number: usize,
    digest: [u8; 32],
}

impl NamedLine {
    /// The line `number` of the file with the text `line`.
    fn of(number: usize, line: &str) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            number,
            digest: Sha256::digest(line.as_bytes()).into(),
        }
    }
}

/// The records of the audit chain in memory, each with the hash of its predecessor, and
/// what appending, saving and checking need to know about the file.
pub struct AuditStore {
    records: Vec<AuditRecord>,
    /// HMAC key (I-11), shared with the chain and the rotation context ([`AuditKey`]);
    /// its bytes are zeroed with the last holder (I-8), also when a cell sets another
    /// key (`set_hmac_key` drops the old one). Pinned as a type by
    /// `audit_cap_tests.rs::hmac_key_is_zeroize_on_drop`, at run time by
    /// `audit_cap_tests.rs::dropping_the_store_erases_the_hmac_key` and
    /// `audit_cap_tests.rs::the_bytes_of_the_chain_key_are_zeroed_when_they_fall`.
    hmac_key: Option<AuditKey>,
    /// True once the warning at MAX_AUDIT_RECORDS was given (once per run).
    capacity_warned: bool,
    /// Number of records in the file: set by saving and loading; the merge moves it on
    /// by own records that a failed save had already brought into the file
    /// (`AuditStore::adopt_own_records_on_disk`). For `merge_from_disk`: what follows on
    /// disk after them was written by someone else (the CLI).
    last_saved_len: usize,
    /// Bytes of the complete lines in the file: after saving its size, after loading up
    /// to the last line end before a discarded line. It makes the check for a merge
    /// cheap: if the size of the file differs, someone else has written, or a discarded
    /// line or a record without a line end lies there, and a merge is needed. In the
    /// common case (no write by the CLI) the size is the same, the merge is skipped, and
    /// saving costs O(k) instead of O(n).
    last_saved_file_bytes: u64,
    /// The line that the loading of this store discarded and whose note is not written
    /// yet: [`Self::note_discarded_line`] writes it, [`Self::save_to_file`] at the latest,
    /// before it writes the file; the merge measures the disk itself and empties the
    /// field.
    discarded: DiscardedBytes,
    /// The discarded line this chain named last: every further reading of the file names
    /// only another one ([`Self::load_reporting`]). It stays, even when the line is gone.
    named: Option<NamedLine>,
    /// The state of the tail anchor that this store wrote, or up to which it noted a loss
    /// ([`Self::note_lost_records`]). `None` before either; after that a missing anchor is
    /// an intervention ([`Self::persist_tail_anchor`]).
    tail_anchor: Option<u64>,
    /// I-39: seq of the FIRST record in memory. It lets the seq go on rising across a
    /// rotation, where `records[0]` is NOT the genesis record. `build_record` takes it
    /// ONLY for an empty store (fresh = 0; after a rotation = last of the archive + 1).
    /// For a store with records the invariant is `records[0].seq == initial_seq`. NOT
    /// saved (no counter file, `PLAN_SPEC` §0.M.1): loading rebuilds it from the first record, the
    /// rotation sets it anew.
    initial_seq: u64,
    /// I-39: the `prev_hash` for `records[0]`. None: the genesis hash
    /// (`genesis_prev_hash()`); Some: the last `record_hash` of the archive, so the chain
    /// goes on across a rotation, with NO reset to genesis. `build_record` takes it ONLY
    /// for an empty store. For a store with records the invariant is
    /// `records[0].prev_hash == initial_prev_hash` (None read as the genesis hash).
    initial_prev_hash: Option<String>,
    /// I-41: the bytes the file has once all records are saved, as a running counter:
    /// a push adds the measured bytes of the record with its line end, loading sets the
    /// size of the file, a rotation that of the pivot. The merge (`merge_from_disk`)
    /// drops records without subtracting: the counter is too high by their bytes
    /// (fail-closed) until the caller of the merge saves or resets. Saving
    /// (`save_to_file`, `append_new_records`) measures the file and overwrites the
    /// counter, so a drift heals itself. At loading, a discarded line and a record
    /// without a line end count too, so the counter errs on the HIGH side (fail-closed).
    total_bytes: u64,
    /// I-41: cap regime (default `Rotate`, or `Stop`, from policy.audit.cap_regime).
    cap_regime: AuditCapRegime,
    /// I-41: rotation context, for the daemon (see [`AuditRotationCtx`]).
    rotation_ctx: Option<AuditRotationCtx>,
    /// I-41: the warning step at 80 % is done — its record was appended OR, inside the
    /// terminal reserve, dropped with a notice (`emit_cap_warn_event`). Once per file:
    /// new, load and rotate reset it, so every new file warns again.
    warned_80: bool,
    /// I-41: the warning step at 90 % is done (like `warned_80`).
    warned_90: bool,
    /// Fail-closed: true after a rotation inside the process failed AFTER the live file
    /// had been renamed into the archive (fsync of phase 2, or phase 3): the disk is
    /// waiting for recovery or already has the pivot, the memory still has the old state.
    /// EVERY further write would undo the rotation: archive and live file would overlap,
    /// and the check across the archives would take that for a legitimate reset and pass.
    /// So all 4 ways to write (`push_record`, `save_to_file`, `append_new_records`,
    /// `merge_and_save`) refuse; the next start of the daemon heals it
    /// (`recover_pending_rotation`). No data is lost: before the rename the rotation had
    /// written ALL records into the file that is now the archive.
    rotation_wedged: bool,
    /// Saves since the last full verification that appended new records without checking
    /// the file; a save without a new record does not count. Once the counter reaches
    /// `MAX_FAST_SAVES_BETWEEN_VERIFY`, the next save with a new record checks the whole
    /// file even if its size is unchanged (`merge_and_save`). That limits how long
    /// tampering that keeps the SAME SIZE stays hidden from the running daemon: at most
    /// this many saves. Every full check that finds nothing and every merge reset it,
    /// unless the save after it leaves the disk unchanged.
    fast_saves_since_verify: u32,
    /// Where the store writes its notices (cap, damage, discarded line): CLI and start
    /// directly, the running daemon into its queue ([`KeyedChain::set_output`]) — there no
    /// holder of the mutex of the store waits for a reader, except in the hook of a panic.
    output: crate::report::Sink,
    /// Held mode: the audit file whose lock the holder of this chain has right now
    /// (`audit_chain.rs::HeldChain`, [`LockedChain`]) — as a weak reference to the path in the
    /// proof of the lock: it is valid while the lock lives and expires with it, also in a chain
    /// that has left its holder. For exactly this path, saving and the rotation at the cap
    /// do not take the lock again: `flock` is not reentrant across two file descriptions of
    /// the same process, so the second call would wait for the first. `None` or expired:
    /// every save takes the lock itself.
    flock_held: Option<std::sync::Weak<std::path::Path>>,
}

/// How many saves in a row may append new records without a full verification of the
/// file; that check costs O(n), here spread over 100 saves.
/// ⛔ NOT a setting in config or policy, on purpose: an interval that can be set would be
/// a way to switch the check off.
const MAX_FAST_SAVES_BETWEEN_VERIFY: u32 = 100;

/// The threshold of the full check, for cells outside of `audit`.
#[cfg(test)]
pub(crate) const FAST_SAVES_BEFORE_VERIFY: u32 = MAX_FAST_SAVES_BETWEEN_VERIFY;

impl std::fmt::Debug for AuditStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditStore")
            .field("records", &self.records)
            .field("hmac_key", &self.hmac_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

// Compile-time assertion: AuditStore is Send. The proxy shares its chain between the
// threads of its connections (`ProxyState`, `Mutex<KeyedChain>`). An `Rc` or a raw
// pointer in the store would break the build here.
const _: () = {
    struct _AssertSend
    where
        AuditStore: Send;
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// The sequence number does not continue that of the predecessor.
    SequenceMismatch { expected: u64, got: u64 },
    /// The `prev_hash` is not the `record_hash` of the predecessor.
    PrevHashMismatch { seq: u64 },
    /// The `record_hash` is not the one computed from the record.
    RecordHashMismatch { seq: u64 },
    /// The `record_hash` differs ONLY by `hmac_present`: the record was written without a
    /// key and loaded with one, or the other way round. The start treats it like any
    /// other corruption (`cli_boot_chain.rs::load_or_reset_audit`: archived as
    /// `corrupted.json`).
    /// `earlier_verified`: true if an earlier record of the SAME file has passed under the
    /// same presence of the key, so the chain is mixed; false if already the first record
    /// of the file fails. `seq` does not tell: after a rotation the live file begins with
    /// the pivot at seq > 0.
    HmacPresenceMismatch { seq: u64, earlier_verified: bool },
    /// I/O or serialization error.
    IoError(String),
    /// The record has no HMAC although there is a key.
    HmacMissing { seq: u64 },
    /// The HMAC is not the computed one. `earlier_verified` carries the diagnosis:
    /// true = an earlier record of the SAME file has verified with THIS key, so someone
    /// tampered from this record on; false = the first record checked fails, so the file
    /// was altered or written anew from it on. In the program the key always follows from
    /// the main key in the root file of the home; a wrong passphrase does not open its
    /// envelope and never gets as far as the chain. `seq` does not tell: after a rotation
    /// the live file begins with the pivot at seq > 0.
    HmacMismatch { seq: u64, earlier_verified: bool },
    /// I-41: byte cap reached — `Stop` at 100 % of the normal cap, a CLI process without
    /// a rotation context, or the terminal reserve is used up (above MAX, for exempt
    /// events too; a documented limit). Fail-closed BEFORE any change: the record was NOT
    /// appended.
    RuntimeCapReached,
    /// I-41: no sequence number left (the predecessor has u64::MAX). Regular writing does
    /// not get there (1.8e19 records); an error instead of a crash, since `+ 1` would
    /// panic in every build.
    SequenceExhausted,
    /// E7: the tail anchor is missing, unreadable or invalid, or it proves more records
    /// than the chain has (`cli_util.rs::verify_tail_anchor_at`). Carries the sentence of
    /// that check, which names "audit tail anchor".
    TailAnchor(String),
    /// I-55: in the merge, an own policy anchor not saved yet would come after a foreign
    /// one that has confirmed another policy since the last save ([`anchor_conflict`]) —
    /// refused BEFORE any change. The caller discards its records from the mark on
    /// ([`KeyedChain::discard_unsaved_from`]) and refuses.
    AnchorConflict,
    /// I-5: in the merge, an own kill switch record not saved yet would come after a
    /// foreign one with the same or a higher number ([`kill_switch_conflict`]) — the
    /// readers of the kill switch would then take the own one. Refused BEFORE any change.
    KillSwitchConflict,
    /// The disk does not continue the state saved last: at the place of the last record
    /// that both have, the disk has another one — another writer has written the file anew
    /// from an older state ([`AuditStore::merge_from_disk`]). Refused BEFORE any change:
    /// memory and disk stay as they were.
    DiskDiverged,
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::SequenceMismatch { expected, got } => {
                write!(f, "sequence mismatch: expected {expected}, got {got}")
            }
            AuditError::PrevHashMismatch { seq } => {
                write!(f, "prev_hash mismatch at seq {seq}")
            }
            AuditError::RecordHashMismatch { seq } => {
                write!(f, "record_hash mismatch at seq {seq}")
            }
            AuditError::HmacPresenceMismatch { seq, .. } => {
                write!(f, "hmac_present mismatch at seq {seq} - HMAC key added or removed since last write")
            }
            AuditError::IoError(msg) => {
                write!(f, "I/O error: {msg}")
            }
            AuditError::HmacMissing { seq } => {
                write!(f, "HMAC missing at seq {seq}")
            }
            // The wording follows `earlier_verified` (see the variant), never a wrong
            // passphrase and never `seq`. Records without an HMAC at the beginning of the
            // file fail as `HmacPresenceMismatch`, not here.
            AuditError::HmacMismatch {
                seq,
                earlier_verified,
            } => {
                if *earlier_verified {
                    write!(
                        f,
                        "HMAC mismatch at seq {seq} - all earlier records \
                         verified with this key: TAMPERING"
                    )
                } else {
                    write!(
                        f,
                        "HMAC mismatch at seq {seq} - first record checked, chain \
                         hashes are intact: the chain was altered from this record \
                         on, or it is not the chain of this home"
                    )
                }
            }
            AuditError::RuntimeCapReached => {
                write!(f, "audit runtime cap reached, run 'gateway audit rotate'")
            }
            AuditError::SequenceExhausted => {
                write!(f, "audit sequence space exhausted (u64::MAX)")
            }
            AuditError::TailAnchor(diagnosis) => {
                write!(f, "{diagnosis}")
            }
            AuditError::AnchorConflict => {
                write!(
                    f,
                    "policy anchor conflict - another policy was confirmed meanwhile"
                )
            }
            AuditError::KillSwitchConflict => {
                write!(
                    f,
                    "kill-switch conflict - another kill-switch toggle was written meanwhile"
                )
            }
            AuditError::DiskDiverged => {
                write!(
                    f,
                    "audit file does not continue the saved chain - another writer \
                     replaced it, nothing was overwritten"
                )
            }
        }
    }
}

/// How saving the chain failed ([`AuditStore::save_to_file`],
/// [`AuditStore::merge_and_save`]): whether the disk has already changed. The message
/// (`Display`) names the variant before the step that failed.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub enum SaveError {
    /// Saving has not changed the file of the chain; on the way through the merge the
    /// memory is again as before the call.
    Unwritten(AuditError),
    /// Saving has changed the disk, but not completely: the file has a part or all of it;
    /// the sync of the directory or the tail anchor is missing. The memory is not reset;
    /// what already stands in the file counts as saved at the next merge at the latest —
    /// no record stands there twice.
    Unfinished(AuditError),
}

impl std::fmt::Display for SaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaveError::Unwritten(e) => write!(f, "audit chain not written: {e}"),
            SaveError::Unfinished(e) => write!(f, "audit chain written, not completed: {e}"),
        }
    }
}

/// Taking the audit lock failed: the path of the lock could not be opened, or `flock`
/// itself failed. That does not mean that the lock is taken — [`TryLockError::Busy`]
/// says so. Built only where the lock is taken (the field is private: none is made
/// outside of `audit`).
#[cfg_attr(test, derive(Debug))]
pub(crate) struct LockError(String);

impl LockError {
    /// Fixture access: a failure with a cause of choice, for cells that check how it is
    /// shown.
    #[cfg(test)]
    pub(crate) fn for_test(cause: &str) -> Self {
        Self(cause.to_string())
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "I/O error: {}", self.0)
    }
}

/// Why the audit lock was not taken when it was tried without waiting, or only for a while.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum TryLockError {
    /// Someone else holds the lock.
    Busy,
    /// Taking it failed.
    Failed(LockError),
}

impl std::fmt::Display for TryLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TryLockError::Busy => write!(f, "audit lock held by another process"),
            TryLockError::Failed(e) => write!(f, "{e}"),
        }
    }
}

/// What helps if somebody else holds a lock for which a command does not wait, or not any longer.
/// ⛔ Only for the operator: a record has the reason alone.
pub(crate) const LOCK_HELD_HINT: &str = "run the command again when the other process has finished";

impl TryLockError {
    /// What helps: [`LOCK_HELD_HINT`] if somebody else holds the lock; nothing after a failure,
    /// since another try would end the same way.
    pub(crate) fn hint(&self) -> Option<&'static str> {
        match self {
            TryLockError::Busy => Some(LOCK_HELD_HINT),
            TryLockError::Failed(_) => None,
        }
    }
}

impl AuditStore {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            hmac_key: None,
            capacity_warned: false,
            last_saved_len: 0,
            last_saved_file_bytes: 0,
            discarded: DiscardedBytes(0),
            named: None,
            tail_anchor: None,
            initial_seq: 0,
            initial_prev_hash: None,
            total_bytes: 0,
            cap_regime: AuditCapRegime::Rotate,
            rotation_ctx: None,
            warned_80: false,
            warned_90: false,
            rotation_wedged: false,
            fast_saves_since_verify: 0,
            output: crate::report::Sink::Direct,
            flock_held: None,
        }
    }

    /// An empty store with a key, for [`KeyedChain::new`] and the pivot of a rotation; it
    /// shares the allocation of the caller.
    fn keyed(key: AuditKey) -> Self {
        let mut store = Self::new();
        store.hmac_key = Some(key);
        store
    }

    /// Fixture access: sets the HMAC key in an allocation of its own, so that cells can
    /// write and read chains with a key. The old key falls; if the store was its last
    /// holder, it is zeroed.
    #[cfg(test)]
    pub(crate) fn set_hmac_key(&mut self, key: [u8; 32]) {
        self.hmac_key = Some(AuditKey::new(&key));
    }

    /// I-41: sets the cap regime; where it comes from and when it is set: [`AuditCapRegime`].
    fn set_cap_regime(&mut self, regime: AuditCapRegime) {
        self.cap_regime = regime;
    }

    /// Fixture access: sets the byte counter, so that cells of other modules can put a
    /// chain at the cap and check what I-41 does on their ways. Goes around NO security
    /// gate: only the counter is set, the cap itself (`cap_verdict`, `push_record`) is the
    /// one of the program. It sets the counter alone, not the flags of the warning steps.
    /// A real file at the cap would have about 99 MiB.
    #[cfg(test)]
    pub(crate) fn set_total_bytes_for_test(&mut self, total: u64) {
        self.total_bytes = total;
    }

    /// Fixture access: reads the cap regime in force, for the cells of the reload, which
    /// check that the regime of the ACTIVATED policy governs the running store. The
    /// program has no reader: there the regime works only in `cap_verdict`. Behind the
    /// same feature as those cells: without them it would be unused.
    #[cfg(all(test, feature = "mock-connector"))]
    pub(crate) fn cap_regime(&self) -> AuditCapRegime {
        self.cap_regime
    }

    /// Fixture access: wedges the store, so that merging and saving fail at will in cells
    /// of other modules. Goes around NO security gate: only the flag is set, and the
    /// refusal at all four ways to write is the one of the program (see
    /// `rotation_wedged`).
    #[cfg(test)]
    pub(crate) fn set_rotation_wedged_for_test(&mut self) {
        self.rotation_wedged = true;
    }

    /// Verifies the whole hash chain, and with a key also the HMAC of every record. It
    /// finds changed, inserted and removed records inside the chain and a cut-off head.
    ///
    /// I-39 (audit-chain-continuity): the seq must CONTINUE (`seq[i] == seq[i-1] + 1`), not
    /// match the index — after a rotation the file begins with the pivot (its seq is the
    /// last of the archive + 1, its `prev_hash` the last `record_hash` of the archive).
    /// The rule for record 0 is the head truncation brake (§0.M.4): accepted if C1
    /// `prev_hash` is the genesis hash OR C2 `event_kind` is `AUDIT_ROTATION_PIVOT`. With
    /// the head cut off, a record from inside the chain is record 0: it has neither.
    ///
    /// LIMITS:
    /// - `records[0].seq` cannot be checked here against anything outside the file: loading
    ///   takes `initial_seq` FROM `records[0]`, so comparing the two proves nothing. The seq
    ///   is bound by the `record_hash` (and the HMAC, with a key); only the check across
    ///   the archives (`audit verify --with-archives`) compares the pivot with the REAL
    ///   archive.
    /// - This fn does not find a cut-off tail; ⛔ do NOT add a comparison of lengths here (it
    ///   would prove nothing either) — `cli_util.rs::verify_tail_anchor` (E7) does that.
    /// - Without a key, anyone can compute a `record_hash`; only the check of the HMAC
    ///   protects against tampering (AUDIT_HMAC_SPEC).
    pub fn verify_chain(&self) -> Result<(), AuditError> {
        let mut prev: Option<(u64, &str)> = None;
        for record in &self.records {
            verify_record_step(record, prev, self.hmac_key.as_ref().map(AuditKey::bytes))?;
            prev = Some((record.seq, &record.record_hash));
        }
        Ok(())
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The records, to read only.
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    /// The counter the cap judges by (I-41): the bytes of the current file and of the
    /// records not saved yet.
    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Loads the store from a file; without a file it is empty.
    /// The format is JSONL, one line per record; a line that is no record is a read error
    /// (exception: the cut-off last line, see `ParsedJsonl::of`). The hash chain is
    /// verified after loading: a corrupted file is an error (fail-closed).
    /// `hmac_key`: if there is one, the HMAC of every record is checked, and the store keeps
    /// the key in an allocation of its own.
    pub fn load_from_file(
        path: &std::path::Path,
        hmac_key: Option<&[u8; 32]>,
    ) -> Result<Self, AuditError> {
        Self::load_reporting(
            path,
            hmac_key.map(AuditKey::new),
            &crate::report::Sink::Direct,
            None,
        )
    }

    /// The core of [`Self::load_from_file`] with a sink handed in: it takes the notice about
    /// a discarded last line, and the loaded store writes there from then on. The merge of
    /// the running daemon hands in its own ([`Self::merge_from_disk`]); CLI and start write
    /// directly. The loaded store shares the key with the caller and carries the bytes of
    /// the line that loading discarded ([`DiscardedBytes`]). A line equal to `named`, which
    /// the caller has already named, is not named again; the loaded store carries the line
    /// it saw, otherwise `named`.
    fn load_reporting(
        path: &std::path::Path,
        hmac_key: Option<AuditKey>,
        output: &crate::report::Sink,
        named: Option<NamedLine>,
    ) -> Result<Self, AuditError> {
        if !path.exists() {
            // I-39/§0.M.3, the recovery rule, its detecting half: the live file is missing
            // and ".rotate-tmp" is there, so a crash came between phases 2 and 3 of a
            // rotation. A silent empty store would be EXACTLY the reset to genesis that the
            // order of the phases prevents, so this is an error (fail-closed). Completing
            // the rotation belongs to `recover_pending_rotation` (start of the daemon,
            // `gateway audit rotate`): a caller that only reads, such as `gateway status`,
            // must not change the file system.
            if rotation::rotate_tmp_path(path).exists() {
                return Err(AuditError::IoError(
                    "pending audit rotation detected (audit file missing, rotate-tmp present) - \
                     start the daemon or run 'gateway audit rotate' to complete recovery"
                        .to_string(),
                ));
            }
            let mut store = Self::new();
            store.hmac_key = hmac_key;
            store.output = output.clone();
            store.named = named;
            return Ok(store);
        }
        // I-38 through the helper of I-33: at most 100 MiB, only a regular file. The size
        // is checked at the open file, BEFORE memory is allocated.
        let data = crate::cli_util::read_file_bounded_string(path, MAX_AUDIT_FILE_BYTES)
            .map_err(|e| AuditError::IoError(format!("read failed: {e}")))?;

        let ParsedJsonl { records, discarded } = ParsedJsonl::of(&data)?;
        let discarded_from = discarded.map(|(start, _)| start);
        let seen = discarded.map(|(_, line)| line);

        if let Some(fresh) = seen.filter(|line| named != Some(*line)) {
            output.diag(format_args!(
                "warning: last line of the audit file (line {}) is not valid JSON - discarded",
                fresh.number
            ));
        }
        let named = seen.or(named);

        let len = records.len();
        // The size for the cheap check in `merge_and_save` comes from the bytes that were
        // read, not from a second look at the file: an error there would set the counter of
        // the cap to 0 (fail-open), and a write by the CLI in between would go unnoticed.
        // Only the bytes up to the last line end before a discarded line count as saved:
        // neither a discarded line, even with a `\n`, nor a record without a line end
        // counts, so the next save writes the file anew instead of going on behind them.
        // Only the bytes of the discarded line are discarded.
        let saved_bytes = discarded_from
            .unwrap_or_else(|| data.rfind('\n').map_or(0, |end| end.saturating_add(1)))
            as u64;
        let file_bytes = data.len() as u64;
        let discarded = DiscardedBytes(
            discarded_from.map_or(0, |start| data.len().saturating_sub(start)) as u64,
        );
        // I-39: rebuild the beginning of the chain from the first record (no counter file,
        // §0.M.1). A file from genesis: (0, genesis hash). A rotated file: seq and
        // `prev_hash` of the pivot, so the chain goes on after loading. A file without
        // records: (0, None), a fresh chain.
        let (initial_seq, initial_prev_hash) = match records.first() {
            Some(first) => (first.seq, Some(first.prev_hash.clone())),
            None => (0, None),
        };
        let store = Self {
            records,
            hmac_key,
            capacity_warned: false,
            last_saved_len: len,
            last_saved_file_bytes: saved_bytes,
            discarded,
            named,
            tail_anchor: None,
            initial_seq,
            initial_prev_hash,
            // I-41: the size of the file, so the state at the cap survives a restart. A
            // discarded line and a record without a line end count too, on the HIGH side;
            // the next save writes the file anew and sets the counter to what it wrote.
            total_bytes: file_bytes,
            cap_regime: AuditCapRegime::Rotate,
            rotation_ctx: None,
            warned_80: false,
            warned_90: false,
            rotation_wedged: false,
            // Loading IS a full verification (`verify_chain` below).
            fast_saves_since_verify: 0,
            output: output.clone(),
            flock_held: None,
        };
        store.verify_chain()?;
        Ok(store)
    }
}

/// What an audit file gives: its records and, if the last line was discarded, where that
/// line begins and what identifies it.
struct ParsedJsonl {
    records: Vec<AuditRecord>,
    discarded: Option<(usize, NamedLine)>,
}

impl ParsedJsonl {
    /// Reads JSONL, one line per record; empty lines do not count.
    ///
    /// A crash in the middle of appending leaves an incomplete last line. It is discarded
    /// only if it is the LAST one, NOT valid JSON, and a record stands before it — those
    /// before it are checked by `verify_chain`. Someone who changes the file can leave the
    /// same picture, so the warning names no cause.
    ///
    /// ⛔ Not tolerated: valid JSON with the wrong schema (tampering, not a crash) and a
    /// file that has ONLY a broken line.
    fn of(data: &str) -> Result<Self, AuditError> {
        let mut records = Vec::new();
        // `str::lines` splits like `split_inclusive('\n')` and only strips the line end: for
        // each line its segment with the line end, and its text.
        let lines: Vec<(&str, &str)> = data.split_inclusive('\n').zip(data.lines()).collect();
        let line_count = lines.len();
        for (i, (segment, line)) in lines.into_iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let number = i.saturating_add(1);
            match serde_json::from_str::<crate::object_form::Object<AuditRecord>>(line) {
                Ok(object) => records.push(object.into_inner()),
                Err(typed_err) => {
                    let cut_off = number == line_count
                        && serde_json::from_str::<serde_json::Value>(line).is_err()
                        && !records.is_empty();
                    if !cut_off {
                        return Err(AuditError::IoError(format!(
                            "JSONL parse failed at line {number}: {typed_err}"
                        )));
                    }
                    // Its segment ends the file, with its own line end if it has one.
                    let start = data.len().saturating_sub(segment.len());
                    return Ok(Self {
                        records,
                        discarded: Some((start, NamedLine::of(number, line))),
                    });
                }
            }
        }
        Ok(Self {
            records,
            discarded: None,
        })
    }
}

/// I-39: the rotation, a child module: it reaches the inside of the store without opening
/// it to the crate. The re-exports open what modules outside of `audit` name; what only
/// `audit` uses (such as `parse_pivot_anchors`) is called as `rotation::…`.
#[path = "audit_rotation.rs"]
mod rotation;
pub(crate) use rotation::{
    parse_archive_first_seq, pivot_ks_reset_from_record, pivot_ks_seq_from_record,
    pivot_ks_state_from_record, recover_pending_rotation, rotate_audit_for_cap, rotate_tmp_path,
    verify_chain_with_archives, KsActiveAnchor, RotationTrigger,
};

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
