//! The one place that filters text for a terminal, a log or the audit chain (I-26,
//! `MATRIX_RULES.md` §V.16.12; P1 to P6 are the properties it names):
//!
//! - [`sanitize_failed_detail`]: the reasons libraries give (at most 256 bytes)
//! - [`sanitize_path_display`]: paths, a simple one as itself, every other spelled out in quotes
//!   (1024)
//! - [`sanitize_audit_field`]: the 11 variable fields of a record, in
//!   `audit_append.rs::push_record` BEFORE its hash (512, I-44)
//! - [`sanitize_cli_echo`]: every variable part of a line of output (`report.rs`; 1024, I-26
//!   class 3)
//!
//! [`SafeDetail`] carries a text that went through [`sanitize_cli_echo`]; as the type of a field it
//! forces the filter where the text is built.
//!
//! All but the one for paths work byte by byte: 0x20 to 0x7E stays, every other byte becomes `0x`
//! and two hex digits in lower case. The limit counts the OUTPUT, so a second pass changes nothing.
//! A text that was cut ends with `...`.

use std::path::Path;

use crate::release::HEX_DIGITS;

/// The limit for the reason of a library; such a reason is usually far shorter.
const MAX_FAILED_DETAIL_LEN: usize = 256;

/// The limit for the display of a path. Linux allows paths of up to 4096 bytes; a longer one than
/// this is cut.
const MAX_PATH_DISPLAY_LEN: usize = 1024;

/// The limit for each of the 11 variable fields of a record (I-44). It keeps the records small; the
/// reason of a library fits in.
const MAX_AUDIT_FIELD_LEN: usize = 512;

/// The limit for the parts of a line of output (I-26 class 3). There is room for the long messages
/// of the program, such as the one that names two hosts of up to 253 characters each. It also stops
/// a text from flooding the output.
const MAX_CLI_ECHO_LEN: usize = 1024;

/// The end of a text that was cut: three dots, NOT the one character `…`, which is outside
/// printable ASCII (P1).
const TRUNCATE_MARKER: &str = "...";

/// Bytes of a spelled-out path between its quotes: the two quotes and the mark
/// of a cut count toward `MAX_PATH_DISPLAY_LEN`, so that no display of a path
/// exceeds it.
const MAX_SPELLING_LEN: usize = MAX_PATH_DISPLAY_LEN - 2 - TRUNCATE_MARKER.len();

/// The filter byte by byte: printable ASCII stays, every other byte becomes `0x` and two hex
/// digits.
///
/// It stops where the next piece would cross `max_out` bytes of OUTPUT. So the hex digits cannot
/// push the text past the limit (P2), and a second pass gives the same text (P6).
fn apply_byte_filter(input: &[u8], max_out: usize) -> String {
    let mut out = String::with_capacity(max_out.saturating_add(TRUNCATE_MARKER.len()));
    let mut skipped = false;
    for &b in input {
        // A variable of its own, so a mutation can hit this condition alone (MATRIX_RULES §V.14.7).
        let printable = (0x20..=0x7E).contains(&b);
        let next_chars = if printable { 1 } else { 4 };
        // The limit counts the output: with a limit for the input a second pass could give another
        // text.
        if out.len().saturating_add(next_chars) > max_out {
            skipped = true;
            break;
        }
        if printable {
            out.push(b as char);
        } else {
            out.push_str("0x");
            push_hex(&mut out, b);
        }
    }
    // If four hex characters do not fit any more, the text ends up to three bytes before the limit.
    // Spaces fill it up, so a text that was cut always has the length `max_out` plus the dots. A
    // second pass then cuts at the same place; without the spaces a text shorter than that could
    // keep some of its dots and get new ones.
    if skipped {
        while out.len() < max_out {
            out.push(' ');
        }
        out.push_str(TRUNCATE_MARKER);
    }
    out
}

/// Filters the reason of a library for a record or a message; at most 256 bytes, and `...` after a
/// cut.
///
/// `SecretStoreError` (`secret_store.rs`) and `SecretPrepError` (`cli_secret.rs`) use it where they
/// turn into text.
#[must_use]
pub(crate) fn sanitize_failed_detail(reason: &str) -> String {
    apply_byte_filter(reason.as_bytes(), MAX_FAILED_DETAIL_LEN)
}

/// Filters one of the 11 variable fields of a record (I-44, class S); at most 512 bytes, and `...`
/// after a cut.
///
/// So no control sequence reaches the terminal of whoever prints the audit file
/// (`AUDIT_HMAC_SPEC.md` §6). `audit_append.rs::push_record` filters every such field of a new
/// record BEFORE its hash is computed; a second pass changes nothing (P6).
#[must_use]
pub(crate) fn sanitize_audit_field(s: &str) -> String {
    apply_byte_filter(s.as_bytes(), MAX_AUDIT_FIELD_LEN)
}

/// Filters a part of a line of output (I-26 class 3): everything in it that comes from outside goes
/// through here BEFORE it reaches a terminal, journald or a log. At most 1024 bytes, and `...`
/// after a cut; a second pass changes nothing.
///
/// ⛔ TWO CASES that must not be mixed up:
///
/// **(1) Direct output** (the lines of `report.rs`, `write!`): it is called for EACH variable part
/// and never for the whole line. For a path [`sanitize_path_display`] takes its place; that text is
/// printable ASCII, and this filter leaves it as it is.
///
/// **(2) Inside an error** (`Err(...)`, `::Io(...)`, `{ msg: ... }`, an `impl Display`): the text
/// goes through here ONCE and AS A WHOLE where it is BUILT, the path AND the `{e}` together. From
/// then on it is pure ASCII and passes every further call unchanged (`p6_idempotency_cli_echo`), so
/// whoever takes the error has nothing left to know or to get wrong. If the error has a field
/// [`SafeDetail`], the type forces this.
///
/// The reason: an error travels to callers unknown here, a line of output does not, and nobody can
/// see in an error that some of its parts are filtered and others are not.
#[must_use]
pub(crate) fn sanitize_cli_echo(s: &str) -> String {
    apply_byte_filter(s.as_bytes(), MAX_CLI_ECHO_LEN)
}

pub(crate) use safe_detail::SafeDetail;

/// A module of its own for the filtered text, so its field is private in the rest of `sanitize`
/// too: only `new` builds it.
mod safe_detail {
    use serde::Serialize;

    /// A text that went through [`super::sanitize_cli_echo`].
    ///
    /// A FIELD of this type can only hold filtered text, since only [`SafeDetail::new`] builds it.
    /// Raw text in its place does not compile, not even in a module that could otherwise build the
    /// surrounding type.
    #[derive(Debug, Serialize)]
    #[serde(transparent)]
    pub(crate) struct SafeDetail(String);

    impl SafeDetail {
        /// Filters `raw`; no control character and no BiDi override gets through as it is. This is
        /// the ONLY way to build one.
        pub(crate) fn new(raw: impl Into<String>) -> Self {
            Self(super::sanitize_cli_echo(&raw.into()))
        }

        /// The filtered text.
        pub(crate) fn as_str(&self) -> &str {
            &self.0
        }
    }
}

/// A path for a line a person reads, a record or an error text.
///
/// A simple path shows as itself ([`shows_as_itself`]). Every other path
/// stands spelled out between two `"`, so that no byte of it reads as part of
/// the text around it: printable ASCII as itself except `\` (doubled) and `"`
/// (`\u{22}`), every other char as `\u{hex}`, a byte that is not UTF-8 as
/// `\xhh`. Uncut, no two paths share a display.
///
/// The output is printable ASCII of at most `MAX_PATH_DISPLAY_LEN` bytes, and
/// [`sanitize_cli_echo`] leaves it as it is. A spelling that does not fit ends
/// before the first step that would cross `MAX_SPELLING_LEN` bytes, and `...`
/// follows the closing quote.
#[must_use]
pub(crate) fn sanitize_path_display(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if shows_as_itself(bytes) {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    spell_out(bytes)
}

/// Not empty, at most `MAX_PATH_DISPLAY_LEN` bytes, each of them printable
/// ASCII other than space and `"`: such a path neither vanishes in the text
/// around it nor ends a word or a quoted part of it.
fn shows_as_itself(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_PATH_DISPLAY_LEN
        && bytes
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b) && b != b'"')
}

/// The path of these bytes spelled out between two `"`. Past `MAX_SPELLING_LEN` bytes the spelling
/// ends, and `...` follows the closing quote.
fn spell_out(bytes: &[u8]) -> String {
    let steps = bytes.utf8_chunks().flat_map(|chunk| {
        let chars = chunk.valid().chars().map(Step::of_char);
        chars.chain(chunk.invalid().iter().copied().map(Step::Byte))
    });
    let mut out = String::with_capacity(MAX_PATH_DISPLAY_LEN);
    out.push('"');
    let mut room = MAX_SPELLING_LEN;
    let mut cut = false;
    for step in steps {
        let Some(left) = room.checked_sub(step.byte_len()) else {
            cut = true;
            break;
        };
        room = left;
        step.push_to(&mut out);
    }
    out.push('"');
    if cut {
        out.push_str(TRUNCATE_MARKER);
    }
    out
}

/// One step of a spelling: a char or a byte of the path, as it is written.
enum Step {
    /// Printable ASCII other than `\` and `"`, written as itself.
    Plain(char),
    /// `\`, written doubled.
    Backslash,
    /// Every other char, written as `\u{hex}`.
    Escaped(char),
    /// A byte that is not UTF-8, written as `\xhh`.
    Byte(u8),
}

impl Step {
    fn of_char(c: char) -> Self {
        match c {
            '\\' => Self::Backslash,
            ' ' | '!' | '#'..='~' => Self::Plain(c),
            _ => Self::Escaped(c),
        }
    }

    /// The bytes [`Self::push_to`] writes.
    fn byte_len(&self) -> usize {
        match *self {
            Self::Plain(_) => 1,
            Self::Backslash => 2,
            Self::Escaped(c) => c.escape_unicode().len(),
            Self::Byte(_) => 4,
        }
    }

    fn push_to(&self, out: &mut String) {
        match *self {
            Self::Plain(c) => out.push(c),
            Self::Backslash => out.push_str("\\\\"),
            Self::Escaped(c) => out.extend(c.escape_unicode()),
            Self::Byte(b) => {
                out.push_str("\\x");
                push_hex(out, b);
            }
        }
    }
}

/// Writes `b` as two lowercase hex digits.
fn push_hex(out: &mut String, b: u8) {
    #[expect(
        clippy::indexing_slicing,
        reason = "a nibble has four bits, HEX_DIGITS 16 entries"
    )]
    let (high, low) = (
        HEX_DIGITS[(b >> 4) as usize],
        HEX_DIGITS[(b & 0xF) as usize],
    );
    out.push(high as char);
    out.push(low as char);
}

#[cfg(test)]
#[path = "sanitize_tests.rs"]
pub(crate) mod tests;
