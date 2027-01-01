//! The stable form of a passphrase: its rules, its normalization, and the type that only they
//! build. Child module of `secret_store`.

use super::{PassphraseRule, MAX_STDIN_LINE};
use zeroize::Zeroizing;

/// The shortest passphrase in CHARACTERS of its NFC form, not in bytes: NIST SP 800-63B-4 §3.1.1.2
/// demands 15 characters for a password that is the only factor and counts each code point as one
/// character. [`stabilize_passphrase`] enforces it.
///
/// ⚠ This is length and not strength: `aaaaaaaaaaaaaaa` passes. A new passphrase must also pass
/// `passphrase.rs::approve` (list, repetition, sequence).
pub(super) const MIN_PASSPHRASE_CHARS: usize = 15;

/// The longest passphrase in bytes, raw and in the stable form: as long as the longest line from
/// stdin, so more than 64 characters of four bytes each (NIST SP 800-63B-4 §3.1.1.2: a maximum of
/// at least 64). It is checked before the normalization and so keeps that work small, also for a
/// body that unlocks the daemon. The build ties the limits of the bodies with a passphrase
/// (`wire.rs`) to it.
pub(crate) const MAX_PASSPHRASE_BYTES: usize = MAX_STDIN_LINE;

pub(crate) use stable::{stabilize_passphrase, StablePassphrase};

/// A module of its own for the stable passphrase, so its field is private in the rest of
/// `secret_store` too: only [`stabilize_passphrase`] builds it.
mod stable {
    use zeroize::Zeroizing;

    use super::{
        is_unassigned, nfc_chars, utf8_bytes, PassphraseRule, MAX_PASSPHRASE_BYTES,
        MIN_PASSPHRASE_CHARS,
    };

    /// The passphrase in its stable form: the derivation takes only this type
    /// (`key_root.rs::passphrase_kek`), so no raw input gets there. It has no `Debug` and no
    /// `Clone`, and its buffer is zeroed when dropped.
    pub(crate) struct StablePassphrase(Zeroizing<Vec<u8>>);

    impl StablePassphrase {
        /// The bytes of the stable form.
        pub(crate) fn as_bytes(&self) -> &[u8] {
            &self.0
        }
    }

    /// The passphrase as the derivation takes it: in NFC, refused if a code point is not assigned
    /// (the normalization for stabilized strings, UAX #15 §12.1; NIST SP 800-63B-4 §3.1.1.2), and
    /// with the minimum length. Each rule stands exactly once in the code.
    ///
    /// The rules in their order:
    /// - more than [`MAX_PASSPHRASE_BYTES`] bytes: [`PassphraseRule::TooLong`], before anything
    ///   else, since ordering takes quadratic time in the length of a run of combining characters;
    /// - not UTF-8: [`PassphraseRule::NotUtf8`] (fail-closed, I-4). `from_utf8` makes no copy;
    ///   `from_utf8_lossy` can make one and is no choice here;
    /// - a code point that is not assigned: [`PassphraseRule::Unassigned`], since a later version
    ///   of Unicode could decompose it and so change the key;
    /// - fewer than [`MIN_PASSPHRASE_CHARS`] characters in NFC: [`PassphraseRule::TooShort`];
    /// - a stable form of more than [`MAX_PASSPHRASE_BYTES`] bytes: [`PassphraseRule::TooLong`].
    ///   NFC can make a text longer (U+0958: 3 bytes become 6); with this rule a stable form passes
    ///   every further check.
    ///
    /// CHARACTERS and not bytes: 10 umlauts are 20 bytes in UTF-8 but only 10 characters, so a
    /// limit in bytes would be the weaker check.
    ///
    /// Every copy of the characters lies in a `Zeroizing` buffer that is measured exactly in
    /// advance; none of them grows.
    pub(crate) fn stabilize_passphrase(
        passphrase: &[u8],
    ) -> Result<StablePassphrase, PassphraseRule> {
        if passphrase.len() > MAX_PASSPHRASE_BYTES {
            return Err(PassphraseRule::TooLong);
        }
        let text = std::str::from_utf8(passphrase).map_err(|_| PassphraseRule::NotUtf8)?;
        if text.chars().any(is_unassigned) {
            return Err(PassphraseRule::Unassigned);
        }
        let chars = nfc_chars(text);
        if chars.len() < MIN_PASSPHRASE_CHARS {
            return Err(PassphraseRule::TooShort);
        }
        let stable = utf8_bytes(&chars);
        if stable.len() > MAX_PASSPHRASE_BYTES {
            return Err(PassphraseRule::TooLong);
        }
        Ok(StablePassphrase(stable))
    }
}

/// A code point that is not assigned (`General_Category=Unassigned`) in the Unicode version of the
/// tables. `is_public_assigned` is also false for private use (`Co`); that is assigned, and its
/// three ranges never change (Unicode Stability Policy).
fn is_unassigned(c: char) -> bool {
    !unicode_normalization::char::is_public_assigned(c)
        && !matches!(
            c,
            '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
        )
}

/// NFC by UAX #15: decompose, order, compose, all in one buffer that holds exactly the characters
/// of the decomposition; a first pass counts them.
pub(super) fn nfc_chars(text: &str) -> Zeroizing<Vec<char>> {
    use unicode_normalization::char::decompose_canonical;
    let mut decomposed_len: usize = 0;
    for c in text.chars() {
        decompose_canonical(c, |_| decomposed_len = decomposed_len.saturating_add(1));
    }
    let mut chars = Zeroizing::new(Vec::with_capacity(decomposed_len));
    for c in text.chars() {
        decompose_canonical(c, |d| chars.push(d));
    }
    order_canonically(&mut chars);
    compose_canonically(&mut chars);
    chars
}

/// Canonical ordering: in each run of characters with a combining class above 0, a character moves
/// before every neighbour with a higher class; stable and in place, without another buffer.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "i < chars.len() (the range of the loop); j > 0 before every j - 1 (&&), j <= i"
)]
fn order_canonically(chars: &mut [char]) {
    use unicode_normalization::char::canonical_combining_class;
    for i in 1..chars.len() {
        let class = canonical_combining_class(chars[i]);
        if class == 0 {
            continue;
        }
        let mut j = i;
        while j > 0 && canonical_combining_class(chars[j - 1]) > class {
            chars.swap(j - 1, j);
            j -= 1;
        }
    }
}

/// Canonical composition: a character goes into the last starter if no character between them has a
/// class at least as high as its own and the pair has a primary composite. It writes in place and
/// then shortens the vector; what stays behind its length is zeroed by the holder.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "s <= write <= read < chars.len(): the write index follows the read index"
)]
fn compose_canonically(chars: &mut Vec<char>) {
    use unicode_normalization::char::{canonical_combining_class, compose};
    let mut starter = None;
    let mut last_class = None;
    let mut write = 0;
    for read in 0..chars.len() {
        let c = chars[read];
        let class = canonical_combining_class(c);
        if let Some(s) = starter {
            let blocked = last_class.is_some_and(|last| last >= class);
            if !blocked {
                if let Some(composed) = compose(chars[s], c) {
                    chars[s] = composed;
                    continue;
                }
            }
        }
        if class == 0 {
            starter = Some(write);
            last_class = None;
        } else {
            last_class = Some(class);
        }
        chars[write] = c;
        write += 1;
    }
    chars.truncate(write);
}

/// The characters as UTF-8, in a buffer of exactly their length.
pub(super) fn utf8_bytes(chars: &[char]) -> Zeroizing<Vec<u8>> {
    let len = chars
        .iter()
        .map(|c| c.len_utf8())
        .fold(0, usize::saturating_add);
    let mut bytes = Zeroizing::new(Vec::with_capacity(len));
    let mut scratch = Zeroizing::new([0u8; 4]);
    for c in chars {
        bytes.extend_from_slice(c.encode_utf8(&mut scratch[..]).as_bytes());
    }
    bytes
}
