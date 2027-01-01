//! Hash and HMAC of the audit chain: the hash of a record, its HMAC under the key of the chain,
//! the check of a record against its predecessor, and the `key_hash` of a provider key
//! ([`KeyHash`]). Child module of `audit`.

use sha2::{Digest, Sha256};

use super::*;

/// Compares two byte slices in constant time, against a timing side channel in
/// hash and HMAC comparisons: it looks at ALL bytes and never stops at the first
/// difference. A different length gives false at once; the length is no secret
/// (a SHA-256 in hex always has 64 characters).
///
/// `black_box` in EVERY iteration: it hides from the compiler that `diff` only
/// ever gains bits, so that there is no ground for a short-circuit. The standard
/// library gives `black_box` as best effort, not as a guarantee.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
        diff = core::hint::black_box(diff);
    }
    diff == 0
}

/// The `prev_hash` of record 0 is the SHA-256 of this text. ⛔ Critical for
/// compatibility: a change breaks record 0 of every existing chain (head
/// truncation brake) and needs a migration design. Pinned by
/// `audit_tests.rs::genesis_hash_pinned_value` (the hash) and by guard-26 in
/// `ci_guards.sh` (the literal).
const GENESIS_PREV: &str = "GENESIS";

pub(super) fn genesis_prev_hash() -> String {
    let mut h = Sha256::new();
    h.update(GENESIS_PREV.as_bytes());
    crate::release::hex_encode(&h.finalize())
}

/// HMAC-SHA256 over `record_hash` with the given key. The only way that computes
/// an audit HMAC: `clippy.toml` bans the HMAC types of the crate `hmac`, and only
/// this alias and the one in [`verify_record_hmac`] are exempt.
pub(super) fn compute_record_hmac(record_hash: &str, hmac_key: &[u8; 32]) -> String {
    use hmac::{KeyInit, Mac};
    #[expect(
        clippy::disallowed_types,
        reason = "the one way that computes an audit HMAC"
    )]
    type HmacSha256 = hmac::Hmac<Sha256>;
    #[expect(
        clippy::expect_used,
        reason = "HMAC takes keys of any length: `new_from_slice` never fails"
    )]
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .expect("HMAC-SHA256 accepts any key length; 32 bytes always valid");
    mac.update(record_hash.as_bytes());
    crate::release::hex_encode(&mac.finalize().into_bytes())
}

/// Checks an HMAC-SHA256 in constant time (`verify_slice` of the crate `hmac`, no
/// timing side channel); a text that is not hex gives false. The second place
/// exempt from the ban on the HMAC types (see [`compute_record_hmac`]).
pub(super) fn verify_record_hmac(record_hash: &str, hmac_hex: &str, hmac_key: &[u8; 32]) -> bool {
    use hmac::{KeyInit, Mac};
    #[expect(
        clippy::disallowed_types,
        reason = "the one way that verifies an audit HMAC"
    )]
    type HmacSha256 = hmac::Hmac<Sha256>;
    let expected_bytes = match crate::release::hex_decode(hmac_hex) {
        Ok(b) => b,
        Err(_) => return false,
    };
    #[expect(
        clippy::expect_used,
        reason = "HMAC takes keys of any length: `new_from_slice` never fails"
    )]
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .expect("HMAC-SHA256 accepts any key length; 32 bytes always valid");
    mac.update(record_hash.as_bytes());
    mac.verify_slice(&expected_bytes).is_ok()
}

/// The `record_hash`: SHA-256 over the canonical concatenation of the fields; the
/// byte sequence is normative in `AUDIT_HMAC_SPEC` §2.1.
/// 18 base inputs (12 length-prefixed strings + seq/pid/3×token/hmac_present),
/// and 5 TLS strings more if `tls_info` is there.
/// Strings are length-prefixed (u64 LE): shifted field boundaries give no second
/// preimage.
/// `hmac_present`: true if there was an HMAC key when the record was written.
/// Against HMAC stripping — an attacker cannot empty the HMACs without breaking
/// the chain.
/// The text ([`EventText`]) and the TLS info are destructured without `..`: a new
/// field is a compile error here, no field silently stays outside the hash.
///
/// INVARIANT: the order of the fields is fixed. A change breaks every existing
/// `record_hash` chain. The TLS fields come AFTER `hmac_present`, so the hash for
/// `tls_info = None` is IDENTICAL to that of a record without TLS fields.
pub(super) fn compute_record_hash(
    seq: u64,
    ts: &str,
    event: &EventText<'_>,
    process_pid: u32,
    prev_hash: &str,
    hmac_present: bool,
) -> String {
    let EventText {
        event_kind,
        policy_hash,
        subject_id,
        action,
        decision,
        reason_code,
        detail,
        resource_ref,
        provider,
        provider_model_id,
        token_in,
        token_out,
        token_total,
        tls_info,
    } = event;
    let mut h = Sha256::new();

    // Length-prefixed strings (against shifted field boundaries / second preimage)
    macro_rules! hash_str {
        ($s:expr) => {{
            h.update(($s.len() as u64).to_le_bytes());
            h.update($s.as_bytes());
        }};
    }

    // seq: fixed 8 bytes, no prefix needed
    h.update(seq.to_le_bytes());
    hash_str!(ts);
    hash_str!(event_kind);
    hash_str!(policy_hash);
    hash_str!(subject_id);
    // process_pid: fixed 4 bytes LE, no prefix needed (like token_*)
    h.update(process_pid.to_le_bytes());
    hash_str!(action);
    hash_str!(decision);
    hash_str!(reason_code);
    hash_str!(detail);
    hash_str!(resource_ref);
    hash_str!(provider);
    hash_str!(provider_model_id);
    // token_*: fixed 8 bytes each, no prefix needed
    h.update(token_in.to_le_bytes());
    h.update(token_out.to_le_bytes());
    h.update(token_total.to_le_bytes());
    hash_str!(prev_hash);
    // hmac_present: 1 byte (0x00 or 0x01), against HMAC stripping. The verification
    // takes self.hmac_key.is_some() (Option B: key-based), NOT the value in the
    // record — an attacker can change the record, but not the key.
    h.update([hmac_present as u8]);
    // TLS fields ONLY if tls_info is there.
    // None: no further input → the hash stays the same.
    // Some: 5 length-prefixed fields are appended → stripping them (None where
    // Some was) breaks the chain (RecordHashMismatch).
    // Order: cert_chain_sha256, tls_version, cipher_suite, sni, peer_addr.
    // Do NOT reorder — that breaks the hashes of existing TLS records.
    if let Some(tls) = tls_info {
        let TlsAuditInfo {
            cert_chain_sha256,
            tls_version,
            cipher_suite,
            sni,
            peer_addr,
        } = tls;
        hash_str!(cert_chain_sha256);
        hash_str!(tls_version);
        hash_str!(cipher_suite);
        hash_str!(sni);
        hash_str!(peer_addr);
    }
    crate::release::hex_encode(&h.finalize())
}

/// Checks ONE record against the state of its predecessor — the single place for
/// this check.
///
/// Every check of a record runs through this fn: `verify_chain` (loop over the
/// Vec) and the streaming scan of the rotation, which is exempt from the cap
/// (I-39, `PLAN_SPEC` §0.M.3 CLI step 5, O(1) RAM). Two copies of the check could drift apart
/// (rotate accepts what load rejects, or the other way round); one fn rules that
/// out.
///
/// `prev`: `Some((seq, record_hash))` of the predecessor; `None` = record 0 (head
/// truncation brake, see `verify_chain`).
/// `hmac_key`: Option B — `hmac_present` comes from the presence of the key, NOT
/// from the record value, which an attacker can write.
pub(super) fn verify_record_step(
    record: &AuditRecord,
    prev: Option<(u64, &str)>,
    hmac_key: Option<&[u8; 32]>,
) -> Result<(), AuditError> {
    check_sequence(record, prev.map(|(seq, _)| seq))?;
    check_prev_hash(record, prev.map(|(_, hash)| hash))?;
    // `earlier_verified`: a predecessor in THIS file has already been verified
    // with this key (both callers stop at the first error). It carries the
    // diagnosis "key right ⟹ tampering" — `seq` does not: after a rotation it is
    // already > 0 at the pivot.
    let earlier_verified = prev.is_some();
    check_record_hash(record, hmac_key.is_some(), earlier_verified)?;
    match hmac_key {
        Some(key) => check_record_hmac(record, key, earlier_verified),
        None => Ok(()),
    }
}

/// The number continues that of the predecessor (I-39); record 0 carries the start
/// of the chain. `checked_add` instead of `+ 1`: a predecessor with the seq
/// `u64::MAX` and a valid hash can be built only with the HMAC key, and it is
/// rejected (fail-closed).
/// ⛔ NO comparison with a sentinel: an `expected = MAX` followed by `!=` would
/// wrongly pass at `got == MAX`.
fn check_sequence(record: &AuditRecord, prev_seq: Option<u64>) -> Result<(), AuditError> {
    let Some(prev_seq) = prev_seq else {
        return Ok(());
    };
    let mismatch = |expected| AuditError::SequenceMismatch {
        expected,
        got: record.seq,
    };
    let expected = prev_seq.checked_add(1).ok_or(mismatch(u64::MAX))?;
    if record.seq != expected {
        return Err(mismatch(expected));
    }
    Ok(())
}

/// The `prev_hash` names the predecessor; at record 0 it is the head truncation
/// brake: accept = C1 || C2 (see `verify_chain`). Its error is `PrevHashMismatch`,
/// so `merge_from_disk` treats it like any other tampering with the chain (archive
/// and carry on, no DoS lever).
fn check_prev_hash(record: &AuditRecord, prev_hash: Option<&str>) -> Result<(), AuditError> {
    let own = record.prev_hash.as_bytes();
    let continues = match prev_hash {
        Some(prev_hash) => ct_eq(own, prev_hash.as_bytes()),
        None => {
            ct_eq(own, genesis_prev_hash().as_bytes())
                || record.event_kind == EventKind::AuditRotationPivot.as_str()
        }
    };
    if !continues {
        return Err(AuditError::PrevHashMismatch { seq: record.seq });
    }
    Ok(())
}

/// The `record_hash` over the text of the record — built through `From`, the same
/// conversion as in the merge, TLS info included; if that is missing here although
/// it was there when the record was written, the hash does not match.
///
/// Option B: `hmac_present` comes from the presence of the key, NOT from the
/// record value — an attacker can change that value, but not the key. If the hash
/// matches only with the inverted value, the difference comes ONLY from the
/// presence of the key; otherwise the content has been changed.
fn check_record_hash(
    record: &AuditRecord,
    hmac_present: bool,
    earlier_verified: bool,
) -> Result<(), AuditError> {
    let text = EventText::from(record);
    let matches_with = |hmac_present| {
        let expected = compute_record_hash(
            record.seq,
            &record.ts,
            &text,
            record.process_pid,
            &record.prev_hash,
            hmac_present,
        );
        ct_eq(record.record_hash.as_bytes(), expected.as_bytes())
    };
    let seq = record.seq;
    if matches_with(hmac_present) {
        Ok(())
    } else if matches_with(!hmac_present) {
        Err(AuditError::HmacPresenceMismatch {
            seq,
            earlier_verified,
        })
    } else {
        Err(AuditError::RecordHashMismatch { seq })
    }
}

/// The HMAC of the record under `key`, compared in constant time.
fn check_record_hmac(
    record: &AuditRecord,
    key: &[u8; 32],
    earlier_verified: bool,
) -> Result<(), AuditError> {
    let seq = record.seq;
    if record.record_hmac.is_empty() {
        return Err(AuditError::HmacMissing { seq });
    }
    if !verify_record_hmac(&record.record_hash, &record.record_hmac, key) {
        return Err(AuditError::HmacMismatch {
            seq,
            earlier_verified,
        });
    }
    Ok(())
}

/// Separates the `key_hash` from the HMACs of the records and the MAC of the
/// anchor (all three use the same key). The literal is pinned by
/// `audit_cap_tests.rs::key_hash_known_answer_external_oracle`; a change cuts the
/// link to the values in earlier records.
const KEY_HASH_DOMAIN: &[u8] = b"gateway-key-hash-v1:";

pub(crate) use key_hash::KeyHash;

/// A module of its own for the value: that keeps its field private in the rest of
/// `audit` too — it is built only in `KeyHash::of`.
mod key_hash {
    use sha2::{Digest, Sha256};

    /// The `key_hash` of an `AI_REQUEST_INTENT`: the value of a provider key under
    /// the key of the chain, 64 hex characters in lower case. Whoever reads the
    /// chain without its key cannot compute it from a guessed provider key; the
    /// same provider key gives the same value under the same chain.
    pub(crate) struct KeyHash(String);

    impl KeyHash {
        /// HMAC over the domain-separated key — like the MAC of the anchor through
        /// `compute_record_hmac`, the one way to an HMAC (I-11).
        pub(super) fn of(secret: &[u8], key: &[u8; 32]) -> Self {
            let mut h = Sha256::new();
            h.update(super::KEY_HASH_DOMAIN);
            h.update(secret);
            Self(super::compute_record_hmac(
                &crate::release::hex_encode(&h.finalize()),
                key,
            ))
        }

        pub(crate) fn as_str(&self) -> &str {
            &self.0
        }
    }
}

impl KeyedChain {
    /// The `key_hash` of the provider key `secret` under the key of this chain.
    pub(crate) fn key_hash(&self, secret: &crate::secret::SecretValue) -> KeyHash {
        KeyHash::of(secret.expose().as_bytes(), self.key.bytes())
    }
}
