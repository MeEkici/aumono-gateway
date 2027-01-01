// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// secret_json.rs — secrets in JSON without a copy that is not zeroed
//
// The reader of `serde_json` puts a text with an escape into a buffer of its own and gives it back
// without zeroing it; a finished `String` also falls without being zeroed if the body fails behind
// the field. So a field with a secret reads only the raw text (`&RawValue`, borrowed from the body;
// `serde_json` goes over it without a buffer and checks control characters, the form of each escape
// and UTF-8). Here it is decoded into a holder that is measured in advance and never grows, and the
// surrogate pairs are checked. Texts of secrets are written here too, into a buffer measured in
// advance and with the same escapes as `serde_json`, so the bytes are the same.

use serde_json::value::RawValue;
use zeroize::Zeroizing;

/// The text of a raw value in a `Zeroizing` holder that never grows; `None` if the raw value is no
/// text or a surrogate stands without its partner. The capacity is the number of bytes between the
/// quotes: no escape decodes to more bytes than it is written with.
pub(crate) fn secret_text(raw: &RawValue) -> Option<Zeroizing<String>> {
    let mut rest = raw.get().strip_prefix('"')?.strip_suffix('"')?;
    let mut text = Zeroizing::new(String::with_capacity(rest.len()));
    loop {
        if let Some(after) = rest.strip_prefix('\\') {
            let (decoded, used) = escape(after.as_bytes())?;
            text.push(decoded);
            #[expect(
                clippy::string_slice,
                reason = "used <= after.len(): escape counts the ASCII bytes of after that it read"
            )]
            let next = &after[used..];
            rest = next;
        } else {
            let mut chars = rest.chars();
            let Some(start) = chars.next() else {
                break;
            };
            text.push(start);
            rest = chars.as_str();
        }
    }
    Some(text)
}

/// An escape behind the `\`: the character and the number of bytes read.
fn escape(after: &[u8]) -> Option<(char, usize)> {
    let (letter, tail) = after.split_first()?;
    let decoded = match letter {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            return unicode_escape(tail).map(|(decoded, used)| (decoded, used.saturating_add(1)))
        }
        _ => return None,
    };
    Some((decoded, 1))
}

/// The four hex digits behind `\u`; a leading surrogate counts only with another `\u` and a
/// trailing surrogate behind it. A trailing one alone is no character (`char::from_u32`).
fn unicode_escape(hex: &[u8]) -> Option<(char, usize)> {
    let (digits, after) = hex.split_at_checked(4)?;
    let first = hex_value(digits)?;
    match first {
        0xD800..=0xDBFF => {
            let trailing = hex_value(after.strip_prefix(b"\\u")?)?;
            if !(0xDC00..=0xDFFF).contains(&trailing) {
                return None;
            }
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "first in D800..=DBFF, trailing in DC00..=DFFF: code <= 0x10FFFF"
            )]
            let code =
                0x1_0000 + ((u32::from(first) - 0xD800) << 10) + (u32::from(trailing) - 0xDC00);
            char::from_u32(code).map(|decoded| (decoded, 10))
        }
        _ => char::from_u32(u32::from(first)).map(|decoded| (decoded, 4)),
    }
}

/// The value of exactly four hex digits, in upper or lower case.
fn hex_value(digits: &[u8]) -> Option<u16> {
    digits.get(..4)?.iter().try_fold(0u16, |value, &digit| {
        Some(value << 4 | u16::from(crate::release::hex_digit(digit)?))
    })
}

/// The length of `text` as a JSON text with its quotes, as `push_quoted` writes it.
pub(crate) fn quoted_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| escaped(byte).len())
        .fold(2, usize::saturating_add)
}

/// Writes `text` as a JSON text to the end of `out`; the caller measures the capacity with
/// `quoted_len`.
pub(crate) fn push_quoted(out: &mut Vec<u8>, text: &str) {
    use crate::release::HEX_DIGITS;
    out.push(b'"');
    for byte in text.bytes() {
        match escaped(byte) {
            Escaped::Raw(raw) => out.push(raw),
            Escaped::Short(letter) => out.extend_from_slice(&[b'\\', letter]),
            Escaped::Unicode(control) => {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "nibble <= 15: the table has 16 characters"
                )]
                let (high, low) = (
                    HEX_DIGITS[usize::from(control >> 4)],
                    HEX_DIGITS[usize::from(control & 0x0F)],
                );
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', high, low]);
            }
        }
    }
    out.push(b'"');
}

/// A byte as `serde_json` writes it: `"` and `\` with an escape, control characters below 0x20 as
/// `\b \t \n \f \r` or `\u00XX`, every other byte raw.
fn escaped(byte: u8) -> Escaped {
    match byte {
        b'"' => Escaped::Short(b'"'),
        b'\\' => Escaped::Short(b'\\'),
        0x08 => Escaped::Short(b'b'),
        0x09 => Escaped::Short(b't'),
        0x0A => Escaped::Short(b'n'),
        0x0C => Escaped::Short(b'f'),
        0x0D => Escaped::Short(b'r'),
        0x00..=0x1F => Escaped::Unicode(byte),
        _ => Escaped::Raw(byte),
    }
}

/// The written form of a byte.
enum Escaped {
    Raw(u8),
    Short(u8),
    Unicode(u8),
}

impl Escaped {
    /// The number of bytes written.
    fn len(&self) -> usize {
        match self {
            Escaped::Raw(_) => 1,
            Escaped::Short(_) => 2,
            Escaped::Unicode(_) => 6,
        }
    }
}

#[cfg(test)]
#[path = "secret_json_tests.rs"]
mod tests;
