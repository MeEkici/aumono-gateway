//! The kill switch:
//! - its state in a signed file, bound to its records in the audit chain ([`save_signed_state`],
//!   [`load_verified_state`]);
//! - the toggle, with the intent as its commit point, which the command line picks up again after
//!   an abort ([`apply_toggle`], [`write_intent_file`]);
//! - the switch in the running daemon ([`KillSwitch`]).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::audit::{AuditDecision, AuditEvent, AuditReason, AuditSink, EventKind, KeyedChain};
use crate::release::{hex_decode, hex_encode};

// -- File names --
// There are no key files (I-45 (a)): the signing key is derived from the master key, and the
// verifying key is computed from it.
pub(crate) const KS_SIG_FILE: &str = "kill-switch.sig";

/// The domain prefix of the signatures of the kill switch. Each use of Ed25519 has a prefix of its
/// own, so a signature never verifies in another context.
///
/// ⛔ NEVER change it without a design for the migration: a change makes every existing
/// `kill-switch.sig` invalid. The start then ends (exit 1, no listener), and the reloader denies
/// everything: an outage, not a break-in. The way back is `kill-switch on`, which signs with the
/// new prefix and denies everything, and then `off --confirm`; `off` alone is blocked by
/// [`ks_state_gap`] while the chain says ON.
///
/// With a migration the known answers need a new external oracle; NEVER adapt them to the code:
/// - `kill_switch_tests.rs::canonical_payload_pins_prefix_and_layout_literally`
/// - `kill_switch_tests.rs::sign_ks_state_known_answer_external_oracle`
/// - `cli_ks_toggle_tests.rs::e2e_kill_switch_on_chain_known_answer_external_oracle`
///
/// Guard-26 (`ci_guards.sh`) pins the literal too.
const KS_DOMAIN_PREFIX: &[u8] = b"gateway-kill-switch-v1:";

// -- Errors --
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsSignError {
    Io(String),
    /// The state cannot be used: it is not readable, it is out of form, the signature does not
    /// cover its content, or its number fails the binding ([`KsSeqBinding`]). The same for a record
    /// of the kill switch in the chain that is out of form.
    VerifyFailed(String),
    /// A genuine state `(active, seq)` that is not that of the chain `(chain_active, chain_seq)`.
    ContradictsChain {
        active: bool,
        seq: u64,
        chain_active: bool,
        chain_seq: u64,
    },
    /// The chain has the open note of a reset ([`unresolved_ks_reset`]): the state was lost with the
    /// chain before it, and no state file proves it any more.
    LostWithChain,
    SeqExhausted,
}

impl std::fmt::Display for KsSignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KsSignError::Io(msg) => write!(f, "I/O error: {msg}"),
            KsSignError::VerifyFailed(msg) => write!(f, "verification failed: {msg}"),
            KsSignError::ContradictsChain {
                active,
                seq,
                chain_active,
                chain_seq,
            } => write!(
                f,
                "state says {} under ks_seq={seq} while the audit chain records the switch as {} \
                 under ks_seq={chain_seq}",
                if *active { "active" } else { "inactive" },
                if *chain_active { "ACTIVE" } else { "INACTIVE" }
            ),
            KsSignError::LostWithChain => {
                write!(f, "the state was lost with an earlier audit chain")
            }
            KsSignError::SeqExhausted => write!(f, "kill-switch seq exhausted (u64::MAX)"),
        }
    }
}

// -- The signed bytes --
// KS_DOMAIN_PREFIX, one byte for the state (0x00 or 0x01), `seq` as 8 bytes in little endian. The
// form is fixed, so it does not depend on how the JSON is written.

/// The length of the signed bytes: the prefix, the byte for the state, `seq` (8 bytes).
const PAYLOAD_LEN: usize = KS_DOMAIN_PREFIX.len() + 1 + 8;

fn canonical_payload(active: bool, seq: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PAYLOAD_LEN);
    buf.extend_from_slice(KS_DOMAIN_PREFIX);
    buf.push(if active { 0x01 } else { 0x00 });
    buf.extend_from_slice(&seq.to_le_bytes());
    buf
}

// -- Sign and verify --

/// Signs a state of the kill switch ([`canonical_payload`]).
fn sign_ks_state(active: bool, seq: u64, signing_key: &SigningKey) -> Signature {
    let payload = canonical_payload(active, seq);
    signing_key.sign(&payload)
}

/// Verifies a signature of the kill switch.
///
/// In the program `public_key` always comes from `verifying_key()` of the signing key, which is
/// derived from the master key. It is never read from disk, so nobody can slip in a key of their
/// own (I-45 (a)).
fn verify_ks_signature(
    active: bool,
    seq: u64,
    signature: &Signature,
    public_key: &VerifyingKey,
) -> Result<(), KsSignError> {
    let payload = canonical_payload(active, seq);
    public_key
        .verify_strict(&payload, signature)
        .map_err(|_| KsSignError::VerifyFailed("signature verification failed".to_string()))
}

// -- The number of a toggle --

/// The next number of the kill switch; at `u64::MAX` it is an error and does not wrap.
fn next_seq(last_seq: u64) -> Result<u64, KsSignError> {
    last_seq.checked_add(1).ok_or(KsSignError::SeqExhausted)
}

/// The last number of the kill switch, from the detail (`ks_seq=<N>`) of the youngest
/// KILL_SWITCH_TRIGGERED or KILL_SWITCH_RELEASED. Without such a record it is 0; with one that is
/// out of form it is an error, fail-closed.
///
/// It takes a chain with a key ([`KeyedChain`]), so neither a buffer nor a chain loaded without a
/// key fits.
pub(crate) fn last_kill_switch_seq(audit: &KeyedChain) -> Result<u64, KsSignError> {
    // `audit::ks_seq_from_record` alone reads the detail, also for the scan of a rotation (I-39).
    //
    // After a rotation the first record is the pivot, which carries the number `ks_seq` (I-39 (d)).
    // From the back the youngest record of the kill switch comes first, and without one the pivot.
    // That is also the highest number, since the merge puts no record of the kill switch behind one
    // with the same or a higher number (`KillSwitchConflict` of `audit.rs::AuditError`). A pivot
    // out of form is an error.
    for record in audit.records().iter().rev() {
        if let Some(res) = crate::audit::ks_seq_from_record(record) {
            return res.map_err(KsSignError::VerifyFailed);
        }
        if let Some(res) = crate::audit::pivot_ks_seq_from_record(record) {
            return res.map_err(KsSignError::VerifyFailed);
        }
    }
    Ok(0)
}

// -- The state in the chain and in its signed file --

/// The last STATE of the kill switch (number and ON or OFF) in the verified chain. The recovery
/// takes its values from here and never from the intent (I-5-Ext (2)); the reloader lets the chain
/// confirm the state file with it (I-5), and the start binds the file to it.
///
/// [`last_kill_switch_seq`] gives only the number, against replays; this one gives the values to
/// decide by. Both read the pivot of a rotation too (I-39 (d)): next to `ks_seq` it carries the
/// state of the last record of the kill switch (`audit::KsActiveAnchor`, segment `ks_active`). So
/// the chain covers the state behind a rotation as well.
///
/// - `Ok(None)`: the chain has no record of the kill switch, as after `init`; the pivot says so
///   with `ks_active=none`.
/// - `Ok(Some((seq, active)))`: the last record of the kill switch (`audit::ks_state_from_record`)
///   or the pivot (`ks_active=true` or `false`).
/// - `Err`: the detail of the record or of the pivot is out of form. The error names the cause, and
///   no state is guessed.
pub(crate) fn last_kill_switch_state(
    audit: &KeyedChain,
) -> Result<Option<(u64, bool)>, KsSignError> {
    for record in audit.records().iter().rev() {
        if let Some(res) = crate::audit::ks_state_from_record(record) {
            return Ok(Some(res.map_err(KsSignError::VerifyFailed)?));
        }
        if let Some(res) = crate::audit::pivot_ks_state_from_record(record) {
            let (seq, state) = res.map_err(KsSignError::VerifyFailed)?;
            return Ok(match state {
                crate::audit::KsActiveAnchor::Known(active) => Some((seq, active)),
                crate::audit::KsActiveAnchor::Absent => None,
            });
        }
    }
    Ok(None)
}

/// How [`load_verified_state`] compares the number of the state with `last_seq` (`INVARIANTS`
/// I-5-Ext). One comparison for both cases would be too lax for the start, or deny everything in
/// normal operation for the reloader.
pub(crate) enum KsSeqBinding {
    /// The start (`cli_boot.rs::boot_i6_kill_switch`): `last_seq` comes from the chain that was
    /// just verified, and the file MUST carry exactly this number. Whether it also says the same as
    /// the chain is checked by the start after that (`KsSignError::ContradictsChain`).
    ///
    /// Nothing in the program leaves a state with a higher number than the chain:
    /// - [`apply_toggle`], for the CLI and the daemon, saves the chain before it signs.
    /// - The recovery (`cli_kill_switch.rs::recover_pending_ks_op`) takes the state AND the number
    ///   from the last record of the kill switch in the verified chain (window W2 of I-5), never
    ///   from the intent.
    /// - `cli_init.rs::write_init_files` writes the first state with the number 0, before a chain
    ///   without such a record.
    ///
    /// So the exact binding catches a crash in between and a chain that fell back
    /// (`cli_boot.rs::persist_boot_audit`, I-41).
    ///
    /// LIMIT: it does NOT catch it when the chain, its tail anchor and the state file are all set
    /// back to the same old state, or when the whole home is deleted (`AUDIT_HMAC_SPEC` §6 and §7).
    ExactAudit,
    /// The running daemon (`proxy_reload.rs::KillSwitchReloader`): `last_seq` is what it remembers,
    /// and the CLI may be ahead of it. After a toggle next to the running daemon the file normally
    /// has the next number. Only a step back is a replay.
    ///
    /// With `last_seq` 0 only the signature is checked.
    MonotonicAnchor,
}

/// Saves the signed state of the kill switch, for `init` and for a toggle.
///
/// It writes the signature FIRST and then the state, the other way round than
/// [`load_verified_state`] reads them: whoever reads the new state also reads the new signature.
pub(crate) fn save_signed_state(
    json_path: &Path,
    sig_path: &Path,
    active: bool,
    seq: u64,
    signing_key: &SigningKey,
) -> Result<(), KsSignError> {
    let signature = sign_ks_state(active, seq, signing_key);
    let sig_hex = hex_encode(signature.to_bytes().as_slice());

    // The signature FIRST.
    crate::persist::atomic_write(sig_path, sig_hex.as_bytes())
        .map_err(|e| KsSignError::Io(write_failure("sig", e)))?;

    // Then the state.
    let json = format!(r#"{{"active":{active},"seq":{seq}}}"#);
    crate::persist::atomic_write(json_path, json.as_bytes())
        .map_err(|e| KsSignError::Io(write_failure("json", e)))?;

    Ok(())
}

/// The message when writing the file `what` failed. Before the rename the file is unchanged; after
/// it, it has the new content, and only the directory is not synced.
fn write_failure(what: &str, e: crate::persist::WriteError) -> String {
    match e {
        crate::persist::WriteError::Unchanged(cause) => format!("write {what} failed: {cause}"),
        crate::persist::WriteError::Replaced(cause) => {
            format!("{what} written, directory sync failed: {cause}")
        }
    }
}

/// Loads and verifies the state of the kill switch, fail-closed. Every `Err` means: deny
/// everything.
///
/// | Situation                                | Result    |
/// |------------------------------------------|-----------|
/// | the state or the signature is missing    | Err       |
/// | the state is no JSON                     | Err       |
/// | a field is missing or has another type   | Err       |
/// | a further field                          | no effect |
/// | the signature is out of form or invalid  | Err       |
/// | seq < last_seq (a replay)                | Err       |
/// | seq > last_seq, `ExactAudit`             | Err       |
/// | seq > last_seq, `MonotonicAnchor`        | Ok        |
/// | seq == last_seq                          | Ok        |
pub(crate) fn load_verified_state(
    json_path: &Path,
    sig_path: &Path,
    public_key: &VerifyingKey,
    last_seq: u64,
    binding: KsSeqBinding,
) -> Result<(bool, u64), KsSignError> {
    // Read with a limit (I-33). A missing file is an error like any other and never means
    // "inactive".
    let json_data =
        crate::cli_util::read_file_bounded_string(json_path, crate::cli_util::MAX_KS_STATE_BYTES)
            .map_err(|e| KsSignError::VerifyFailed(format!("cannot read kill-switch json: {e}")))?;

    let sig_hex =
        crate::cli_util::read_file_bounded_string(sig_path, crate::cli_util::MAX_KS_SIG_BYTES)
            .map_err(|e| KsSignError::VerifyFailed(format!("cannot read kill-switch sig: {e}")))?;

    let val: serde_json::Value = serde_json::from_str(&json_data)
        .map_err(|e| KsSignError::VerifyFailed(format!("kill-switch json malformed: {e}")))?;

    let active = val.get("active").and_then(|v| v.as_bool()).ok_or_else(|| {
        KsSignError::VerifyFailed(
            "kill-switch json missing or non-boolean 'active' field".to_string(),
        )
    })?;

    let seq = val.get("seq").and_then(|v| v.as_u64()).ok_or_else(|| {
        KsSignError::VerifyFailed("kill-switch json missing or non-integer 'seq' field".to_string())
    })?;

    let sig_bytes = hex_decode(sig_hex.trim())
        .map_err(|e| KsSignError::VerifyFailed(format!("kill-switch sig invalid hex: {e}")))?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        KsSignError::VerifyFailed("kill-switch sig must be exactly 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&sig_array);

    verify_ks_signature(active, seq, &signature, public_key)?;

    // A replay of an old state, for both bindings. At the start an operator reads the message, so
    // there it also says on which side of the chain the state is.
    if seq < last_seq {
        let replay = format!("kill-switch seq replay: seq={seq} < last_seq={last_seq}");
        return Err(KsSignError::VerifyFailed(match binding {
            KsSeqBinding::ExactAudit => format!("{replay} - state older than audit chain"),
            KsSeqBinding::MonotonicAnchor => replay,
        }));
    }

    // At the start nothing in the program explains a state that is newer than the chain (see
    // `KsSeqBinding::ExactAudit`). The message says "mismatch" and not "replay".
    if matches!(binding, KsSeqBinding::ExactAudit) && seq > last_seq {
        return Err(KsSignError::VerifyFailed(format!(
            "kill-switch state/audit mismatch: seq={seq} > last_seq={last_seq} - state newer \
             than audit chain"
        )));
    }

    Ok((active, seq))
}

// -- The toggle: ONE way for the CLI and the daemon --

/// The file with the intent of a toggle, its COMMIT POINT (as in `SECRET_STORE_SPEC §6.2`);
/// `cli_kill_switch.rs::recover_pending_ks_op` reads it.
pub(crate) const INTENT_FILE: &str = "pending-ks-op.json";

/// Writes the intent atomically (`persist.rs::atomic_write`). This is the COMMIT POINT: from here
/// on the recovery takes care of the toggle.
pub(crate) fn write_intent_file(
    path: &Path,
    activate: bool,
    audit_seq_before: usize,
    ks_seq: u64,
) -> Result<(), String> {
    let json = format!(
        r#"{{"op":"kill-switch","activate":{activate},"audit_seq_before":{audit_seq_before},"ks_seq":{ks_seq}}}"#
    );
    crate::persist::atomic_write(path, json.as_bytes())
        .map_err(|e| format!("write intent: {e}"))?;
    Ok(())
}

/// The open note of a reset of the chain, whatever the state before it was.
///
/// Read from the back: a record of the kill switch after the reset closes the note
/// (`audit::ks_state_from_record`); the note itself comes from `audit::ks_reset_from_record`, and
/// behind a rotation from the pivot (segment `ks_reset`, I-39 (d)).
///
/// A pivot out of form is NO note, so this gate says nothing about it. At the latest
/// `last_kill_switch_seq` ends [`apply_toggle`] with its own diagnosis, fail-closed; another gate
/// before that may block earlier.
pub(crate) fn unresolved_ks_reset(audit: &KeyedChain) -> Option<crate::audit::OpenReset> {
    for r in audit.records().iter().rev() {
        if crate::audit::ks_state_from_record(r).is_some() {
            return None;
        }
        if let Some(open) = crate::audit::ks_reset_from_record(r) {
            return Some(open);
        }
        if let Some(res) = crate::audit::pivot_ks_reset_from_record(r) {
            // Out of form: `None`, the default (see the doc above).
            return res.unwrap_or_default();
        }
    }
    None
}

/// Whether a missing audit chain blocks `kill-switch off`; `Some` is the reason.
///
/// Where a key can be derived, a missing chain is a sign of tampering: without it nothing attests
/// the kill switch any more, and `off` is the unsafe direction.
///
/// ⛔ What decides is that there is a KEY, NEVER a mere file such as `config.toml`: an attacker
/// would delete that too and blind this gate, while the root file still gives the signing key.
/// Without the root file `off` fails anyway for lack of a key. The TYPE carries the condition:
/// [`apply_toggle`] asks this gate and takes a `SigningKey` (in the CLI from the master key of the
/// root file, in the daemon the one held since the start).
///
/// If it cannot be told whether the chain is there, that blocks like its absence: a loop of
/// symlinks at this path is tampering in itself.
///
/// Pure: the input is a value; it reads no file and no clock.
pub(crate) fn ks_chain_gap(chain_present: Result<bool, String>) -> Option<String> {
    match chain_present {
        Ok(true) => None,
        Ok(false) => Some(
            "audit chain file is missing while a key is configured - the kill-switch \
             state cannot be attested, deactivation is blocked"
                .to_string(),
        ),
        Err(e) => Some(format!(
            "audit chain file is missing or unreadable ({e}) - the kill-switch \
             state cannot be attested, deactivation is blocked"
        )),
    }
}

/// Whether the state file blocks `kill-switch off`; `Some` is the reason. `state` is its genuine
/// state `(active, seq)`, or why it has none: it is missing, it cannot be read, or the signature
/// does not cover its content.
///
/// If the chain says ON, every file blocks that does not carry exactly this state under this
/// number: `off` would write it anew, and the trace would be gone. ⛔ A higher number is no proof of
/// a newer state either: after a reset the chain counts from the start again, with the same key.
///
/// If the chain says OFF or has no toggle at all (number 0), only a genuine ON under a higher
/// number blocks: then the chain lacks a toggle, for example after an older backup was restored. An
/// ON kept from before a reset looks the same and blocks too. ⛔ Everything else is free there;
/// otherwise every forged file would demand an `on`, although the chain says OFF.
///
/// An abort leaves a state that differs from the chain only together with an intent, which the
/// recovery clears before this gate. If the state of the chain cannot be derived,
/// `last_kill_switch_seq` ends the toggle with its own diagnosis when the file is genuine; without
/// a genuine file this gate already blocks.
///
/// Pure: both inputs are values; it reads no file and no clock.
pub(crate) fn ks_state_gap(
    state: Result<(bool, u64), String>,
    chain_state: Result<Option<(u64, bool)>, String>,
) -> Option<String> {
    match (state, chain_state) {
        (Err(cause), Ok(Some((_, true)))) => Some(format!(
            "kill-switch state is not usable ({cause}) while the audit chain records \
             the switch as ACTIVE - deactivation is blocked"
        )),
        (Err(cause), Err(e)) => Some(format!(
            "kill-switch state is not usable ({cause}) and the chain state is not \
             derivable ({e}) - deactivation is blocked"
        )),
        (Ok((active, seq)), Ok(chain)) => {
            let (chain_seq, chain_active) = chain.unwrap_or((0, false));
            let blocked = if chain_active {
                !active || seq != chain_seq
            } else {
                active && seq > chain_seq
            };
            blocked.then(|| {
                let contradiction = KsSignError::ContradictsChain {
                    active,
                    seq,
                    chain_active,
                    chain_seq,
                };
                format!("kill-switch {contradiction} - deactivation is blocked")
            })
        }
        (Ok(_), Err(_)) | (Err(_), Ok(Some((_, false)) | None)) => None,
    }
}

/// Which gate blocked the toggle; the caller chooses its message by it. Only test builds print it
/// with `Debug`.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum KsGate {
    /// An earlier toggle is still open: its intent is there, or it cannot be told whether it is.
    /// Its COMMIT POINT is never overwritten: the recovery comes BEFORE every change (`INVARIANTS`
    /// I-5 (7)), and it runs only in the CLI (`cli_kill_switch.rs::recover_pending_ks_op`). This
    /// gate blocks `on` AND `off`.
    IntentPending,
    /// A note of a reset that no `on` has closed; the detail is the state before it
    /// (`crate::audit::OpenReset::label`).
    ResetUnresolved,
    /// The chain is missing, or it cannot be told whether it is there ([`ks_chain_gap`]).
    ChainGap,
    /// The state file has no genuine state, or one that is not that of the chain
    /// ([`ks_state_gap`]).
    StateGap,
}

/// The errors of [`apply_toggle`]: one for each step, so the caller (the CLI with its message, the
/// daemon with its answer and its stop, stage 4 of I-3) does not have to guess from a text. Only
/// test builds print them with `Debug`.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum KsToggleError {
    /// A gate blocks the toggle; for `on` only an open intent does. `detail` is the text for the
    /// operator or the state before a reset.
    Blocked { gate: KsGate, detail: String },
    /// The last number cannot be derived from the chain, or it was the highest there is.
    Seq(KsSignError),
    /// The intent cannot be written; nothing has changed yet.
    Intent(String),
    /// A record cannot be appended; the intent stays for the recovery.
    Audit(crate::audit::AuditError),
    /// The chain cannot be saved; the error says whether the disk has changed. The intent stays for
    /// the recovery.
    Persist(crate::audit::SaveError),
    /// The signed state cannot be written; the intent stays for the recovery.
    Sign(KsSignError),
}

/// Who toggles: the account for every record, and for the daemon the fields that name the program at
/// the other end (`caller.rs::Caller::fields`). A command of the CLI is itself that program, so it
/// gives the account alone.
#[derive(Clone, Copy)]
pub(crate) struct Operator<'a> {
    pub(crate) id: &'a str,
    pub(crate) who: &'a str,
}

impl<'a> From<&'a str> for Operator<'a> {
    fn from(id: &'a str) -> Self {
        Self { id, who: "" }
    }
}

/// The ONE way of a toggle, for `gateway kill-switch on|off` and for the routes
/// `/admin/kill-switch/trigger|release` of the daemon:
/// 1. The gates: an open intent blocks both directions, the others only `off`.
/// 2. The next `ks_seq`.
/// 3. The intent, the COMMIT POINT.
/// 4. ON: `arm` and `trigger`, which switches once its record is appended. OFF: `book_release`,
///    which only books.
/// 5. `persist` saves the chain.
/// 6. The signed state.
/// 7. OFF: now it switches.
/// 8. The intent goes.
///
/// The callers differ only in `persist`: the CLI uses `save_to_file`, the daemon `merge_and_save`
/// under the lock of the chain. An error AFTER the intent leaves it there, and the recovery
/// (`cli_kill_switch.rs::recover_pending_ks_op`) finishes by the state of the chain, never by the
/// values of the intent (I-5-Ext (2)).
#[expect(
    clippy::too_many_arguments,
    reason = "eight values: the whole context of ONE operation"
)]
pub(crate) fn apply_toggle<'o>(
    dir: &Path,
    audit: &mut KeyedChain,
    ks: &KillSwitch,
    signing_key: &SigningKey,
    activate: bool,
    operator: impl Into<Operator<'o>>,
    policy_hash: &str,
    persist: impl FnOnce(&mut KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<u64, KsToggleError> {
    let operator = operator.into();
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let ks_path = dir.join(crate::cli_util::KILL_SWITCH_FILE);
    let sig_path = dir.join(crate::cli_util::KILL_SWITCH_SIG_FILE);
    let intent_path = dir.join(INTENT_FILE);

    // An earlier toggle that is still OPEN blocks both directions (`KsGate::IntentPending`). In the
    // CLI the recovery runs before this call and looks for the intent the same way: it clears it or
    // ends the command. If the intent is here nevertheless, it has come after that.
    match crate::cli_util::file_present_fail_closed(&intent_path) {
        Ok(false) => {}
        Ok(true) => {
            return Err(KsToggleError::Blocked {
                gate: KsGate::IntentPending,
                detail: "a pending kill-switch operation awaits recovery - the next \
                         'gateway kill-switch' command that asks for the passphrase recovers it"
                    .to_string(),
            });
        }
        Err(e) => {
            return Err(KsToggleError::Blocked {
                gate: KsGate::IntentPending,
                detail: format!("pending kill-switch intent not measurable: {e}"),
            });
        }
    }

    // An open note of a reset blocks `off`; `on` is free and closes it. Each of the three gates
    // blocks on its own; if several apply, the order chooses the diagnosis the operator sees, the
    // more specific one first.
    if !activate {
        if let Some(before) = unresolved_ks_reset(audit) {
            return Err(KsToggleError::Blocked {
                gate: KsGate::ResetUnresolved,
                detail: before.label().to_string(),
            });
        }
        if let Some(reason) = ks_chain_gap(crate::cli_util::file_present_fail_closed(&audit_path)) {
            return Err(KsToggleError::Blocked {
                gate: KsGate::ChainGap,
                detail: reason,
            });
        }
        // With 0 as the last number this asks only whether the state is genuine; the gate compares
        // it with the number of the chain.
        let state = load_verified_state(
            &ks_path,
            &sig_path,
            &signing_key.verifying_key(),
            0,
            KsSeqBinding::MonotonicAnchor,
        );
        if let Some(reason) = ks_state_gap(
            state.map_err(|e| e.to_string()),
            last_kill_switch_state(audit).map_err(|e| e.to_string()),
        ) {
            return Err(KsToggleError::Blocked {
                gate: KsGate::StateGap,
                detail: reason,
            });
        }
    }

    let ks_seq = next_seq(last_kill_switch_seq(audit).map_err(KsToggleError::Seq)?)
        .map_err(KsToggleError::Seq)?;

    // The COMMIT POINT.
    write_intent_file(&intent_path, activate, audit.len(), ks_seq)
        .map_err(KsToggleError::Intent)?;

    // The record comes BEFORE the switch (I-41). ON switches right after its record, which is the
    // safe direction even if saving fails later. OFF is only BOOKED here and switches below, once
    // the chain and the state are saved: if saving fails, the switch stays on, and nothing has to
    // be forced back.
    let appended = if activate {
        ks.arm(audit, policy_hash, operator)
            .and_then(|()| ks.trigger(audit, policy_hash, operator.id, ks_seq))
    } else {
        ks.book_release(audit, policy_hash, operator.id, ks_seq)
    };
    appended.map_err(KsToggleError::Audit)?;

    // The chain first, then the signed state.
    persist(audit).map_err(KsToggleError::Persist)?;
    save_signed_state(&ks_path, &sig_path, activate, ks_seq, signing_key)
        .map_err(KsToggleError::Sign)?;

    // OFF switches only now: the chain and the state are on disk, and the record (RELEASED) is
    // there, so `force_active` books nothing.
    if !activate {
        ks.force_active(false);
    }

    // The toggle is done, and the intent goes. If it stays, the toggle still holds: a warning names
    // the cause, and the next recovery of the CLI clears it.
    if let Err(e) = crate::persist::remove_if_present(&intent_path) {
        audit.output().diag(format_args!(
            "warning: kill-switch intent not removed: {} - the next 'gateway kill-switch' \
             command that asks for the passphrase clears it",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    Ok(ks_seq)
}

// -- The switch --

/// The kill switch of the process. While it is active, `decide` denies every action of a request;
/// only `gateway.bind`, the start of the service, stays free (`decision.rs::Ask`,
/// `GOVERNED_BY_KILL_SWITCH`).
#[derive(Debug)]
pub struct KillSwitch {
    active: AtomicBool,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
        }
    }

    /// Books KILL_SWITCH_ARMED, which comes before the trigger (POLICY_SPEC §7), and changes no
    /// state. `operator` is who does it.
    ///
    /// ⛔ At the running gateway only this record names the program. The detail of
    /// KILL_SWITCH_TRIGGERED and KILL_SWITCH_RELEASED begins with the number of the toggle: the next
    /// start reads it from there (`audit_anchor.rs::ks_state_from_record`), and behind it takes
    /// nothing but the command that has written the record.
    pub(crate) fn arm<'o>(
        &self,
        audit: &mut dyn AuditSink,
        policy_hash: &str,
        operator: impl Into<Operator<'o>>,
    ) -> Result<(), crate::audit::AuditError> {
        let operator = operator.into();
        audit.append(&AuditEvent {
            event_kind: EventKind::KillSwitchArmed,
            policy_hash,
            subject_id: operator.id,
            action: "",
            decision: AuditDecision::None,
            reason_code: AuditReason::None,
            detail: operator.who,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
    }

    /// Books KILL_SWITCH_TRIGGERED and switches ON. `operator_id` is who does it; `ks_seq`, the
    /// number of the toggle, goes into the detail.
    pub fn trigger(
        &self,
        audit: &mut dyn AuditSink,
        policy_hash: &str,
        operator_id: &str,
        ks_seq: u64,
    ) -> Result<(), crate::audit::AuditError> {
        // The record comes BEFORE the switch (I-41): if it cannot be appended, the switch stays as
        // it is, so it is never on WITHOUT a record.
        let detail = format!("ks_seq={ks_seq}");
        audit.append(&AuditEvent {
            event_kind: EventKind::KillSwitchTriggered,
            policy_hash,
            subject_id: operator_id,
            action: "",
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
        })?;
        self.active.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Books KILL_SWITCH_RELEASED (`operator_id`, `ks_seq` in the detail) WITHOUT switching:
    /// [`apply_toggle`] switches OFF only once the chain and the signed state are saved. If saving
    /// fails, the switch stays on. [`Self::trigger`] does it the other way round and switches ON
    /// right after its record.
    ///
    /// It can only be released locally: with `gateway kill-switch off`, or with
    /// `POST /admin/kill-switch/release`, which needs a session (the passphrase). Both go through
    /// [`apply_toggle`] with the same gates.
    pub fn book_release(
        &self,
        audit: &mut dyn AuditSink,
        policy_hash: &str,
        operator_id: &str,
        ks_seq: u64,
    ) -> Result<(), crate::audit::AuditError> {
        let detail = format!("ks_seq={ks_seq}");
        audit.append(&AuditEvent {
            event_kind: EventKind::KillSwitchReleased,
            policy_hash,
            subject_id: operator_id,
            action: "",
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
        })
    }

    /// Whether the kill switch is on.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Sets the switch WITHOUT a record; the caller sees to that.
    pub(crate) fn force_active(&self, val: bool) {
        self.active.store(val, Ordering::SeqCst);
    }

    /// Fixture access: loads the state from a JSON file WITHOUT checking a signature; the program
    /// uses [`load_verified_state`].
    /// - A missing file is inactive.
    /// - A file that cannot be read, no JSON, or an `active` that is missing or no bool is an
    ///   error.
    /// - Otherwise `active` counts, and further fields are not read.
    #[cfg(test)]
    pub(crate) fn load_from_file(path: &std::path::Path) -> Result<Self, String> {
        let data = match std::fs::read_to_string(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(format!("cannot read kill-switch file: {e}")),
        };

        let val: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| format!("kill-switch file malformed JSON: {e}"))?;

        let active = val
            .get("active")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "kill-switch file missing or non-boolean 'active' field".to_string())?;

        let ks = Self::new();
        if active {
            ks.active.store(true, Ordering::SeqCst);
        }
        Ok(ks)
    }

    /// Fixture access: saves the state as a JSON file WITHOUT a signature, atomically; the program
    /// uses [`save_signed_state`].
    #[cfg(test)]
    pub(crate) fn save_to_file(
        &self,
        path: &std::path::Path,
    ) -> Result<(), crate::persist::WriteError> {
        let state = if self.is_active() {
            r#"{"active":true}"#
        } else {
            r#"{"active":false}"#
        };
        crate::persist::atomic_write(path, state.as_bytes())
    }
}

#[cfg(test)]
#[path = "kill_switch_tests.rs"]
mod tests;
