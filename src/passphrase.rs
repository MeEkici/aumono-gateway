//! The check of a new passphrase: only when it is set or changed, never when opening (NIST SP
//! 800-63B-4 §3.1.1.2). What counts is the whole value: an entry of the list, a pure repetition or
//! a sequence is refused, but never a passphrase because of a part of it.
//!
//! The list is `100k-most-used-passwords-NCSC.txt` from SecLists (MIT License), unchanged; its data
//! was published by the NCSC under the Open Government Licence v3.0 (see `NOTICE`).

use crate::secret_store::StablePassphrase;

/// The list as SecLists distributes it, one entry per line. An entry below 15 characters never
/// equals a stable passphrase, since the minimum length is checked before.
const LIST: &str = include_str!("100k-most-used-passwords-NCSC.txt");

/// A new passphrase that has passed the check: only in this form does the root file seal the master
/// key under a new passphrase (`create` of `key_root.rs::RootFile`, `with_passphrase` of
/// `key_root.rs::OpenedRootFile`). Only [`approve`] builds it; it has no `Debug` and no `Clone`.
pub(crate) struct ApprovedPassphrase(StablePassphrase);

impl ApprovedPassphrase {
    /// The stable form of the passphrase.
    pub(crate) fn stable(&self) -> &StablePassphrase {
        &self.0
    }
}

/// Why a new passphrase is refused; the text never shows the input.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum Weakness {
    /// It equals an entry of the list.
    CommonlyUsed,
    /// It is a pure repetition or a sequence.
    Pattern,
}

impl std::fmt::Display for Weakness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CommonlyUsed => "weak passphrase - commonly used",
            Self::Pattern => "weak passphrase",
        })
    }
}

/// Checks a new passphrase: first the list, then repetition and sequence. A refused one is zeroed
/// as it falls.
pub(crate) fn approve(passphrase: StablePassphrase) -> Result<ApprovedPassphrase, Weakness> {
    let bytes = passphrase.as_bytes();
    if is_listed(bytes) {
        return Err(Weakness::CommonlyUsed);
    }
    if is_repetition(bytes) || is_sequence(bytes) {
        return Err(Weakness::Pattern);
    }
    Ok(ApprovedPassphrase(passphrase))
}

/// Whether `bytes` equals a whole entry of the list. In ASCII upper and lower case count as the
/// same; every other byte equals only itself.
fn is_listed(bytes: &[u8]) -> bool {
    LIST.lines()
        .any(|entry| entry.as_bytes().eq_ignore_ascii_case(bytes))
}

/// Whether `bytes` is a pure repetition: a block that comes at least twice in full and may be cut
/// off at the end, so its period is at most half the length. Bytes give the same answer as
/// characters here, since the block ends where the next character begins.
fn is_repetition(bytes: &[u8]) -> bool {
    (1..=bytes.len() / 2).any(|period| {
        bytes
            .iter()
            .skip(period)
            .zip(bytes)
            .all(|(later, earlier)| later == earlier)
    })
}

/// The direction of a sequence.
#[derive(Clone, Copy)]
enum Step {
    Up,
    Down,
}

/// Whether `bytes` is a pure sequence: from each character to the next the same step in one
/// direction ([`follows`]).
fn is_sequence(bytes: &[u8]) -> bool {
    [Step::Up, Step::Down].into_iter().any(|step| {
        bytes
            .iter()
            .zip(bytes.iter().skip(1))
            .all(|(&prev, &next)| follows(prev, next, step))
    })
}

/// Whether `next` is one step from `prev` in the direction `step`: digits go round (0 comes after
/// 9), otherwise it is the next byte value. So a sequence is always ASCII: in UTF-8 a lead byte is
/// never followed by its neighbour value.
fn follows(prev: u8, next: u8, step: Step) -> bool {
    let (from, to) = match step {
        Step::Up => (prev, next),
        Step::Down => (next, prev),
    };
    if from.is_ascii_digit() && to.is_ascii_digit() {
        to == if from == b'9' {
            b'0'
        } else {
            from.wrapping_add(1)
        }
    } else {
        to == from.wrapping_add(1)
    }
}

#[cfg(test)]
#[path = "passphrase_tests.rs"]
mod tests;
