// Cells of `secret_json.rs`: decoder and writer against `serde_json` as a second implementation,
// each limit of the escapes by itself, and no block with the secret falls without being zeroed.
// ⛔ Fixture trap: every escape with `u` stands in a string without `r#` and with two backslashes:
// if a tool wrote a backslash, `u` and four hex digits as the character itself, the case would
// silently become another one.

use super::*;

/// The raw value of a JSON text.
fn raw(json: &str) -> &RawValue {
    serde_json::from_str(json).expect("fixture: the text is a JSON value")
}

/// Every escape of JSON decodes to its character, also at the limits of the ranges of the
/// surrogates; a surrogate pair decodes to its code point, with hex digits in upper and lower case;
/// raw characters stay as they are, also DEL and C1.
#[test]
fn secret_text_decodes_every_escape_of_json() {
    let cases: [(&str, &str); 22] = [
        ("\"\"", ""),
        ("\"abc\"", "abc"),
        ("\"\\\"\"", "\""),
        ("\"\\\\\"", "\\"),
        ("\"\\/\"", "/"),
        ("\"\\b\"", "\u{8}"),
        ("\"\\f\"", "\u{c}"),
        ("\"\\n\"", "\n"),
        ("\"\\r\"", "\r"),
        ("\"\\t\"", "\t"),
        ("\"\\u0000\"", "\u{0}"),
        ("\"\\u0041\"", "A"),
        ("\"\\u00e4\\u00E4\"", "\u{e4}\u{e4}"),
        ("\"\\ud7ff\"", "\u{d7ff}"),
        ("\"\\ue000\"", "\u{e000}"),
        ("\"\\uffff\"", "\u{ffff}"),
        ("\"\\ud800\\udc00\"", "\u{10000}"),
        ("\"\\udbff\\udfff\"", "\u{10ffff}"),
        ("\"\\ud83d\\ude00\"", "\u{1f600}"),
        ("\"\\uD83D\\uDE00x\"", "\u{1f600}x"),
        ("\"\u{e4}\u{1f600}\"", "\u{e4}\u{1f600}"),
        ("\"\u{7f}\u{9f}\"", "\u{7f}\u{9f}"),
    ];
    for (json, expected) in cases {
        let text = secret_text(raw(json)).expect("a JSON text decodes");
        assert_eq!(text.as_str(), expected, "{json}");
        assert_eq!(
            serde_json::from_str::<String>(json).expect("serde_json reads the text"),
            expected,
            "fixture: the expectation is the one of serde_json: {json}"
        );
    }
}

/// What is no text, a single surrogate at each limit of its range, and a leading one without a
/// trailing one behind it are all `None`; `serde_json` refuses to make a `String` of them too.
#[test]
fn secret_text_rejects_what_a_json_string_rejects() {
    let cases: [&str; 14] = [
        "1",
        "null",
        "true",
        "{}",
        "[]",
        "\"\\ud800\"",
        "\"\\udbff\"",
        "\"\\udc00\"",
        "\"\\udfff\"",
        "\"\\ud800\\n\"",
        "\"\\ud800\\u0041\"",
        "\"\\ud800\\udbff\"",
        "\"\\ud800\\ue000\"",
        "\"\\ud800x\"",
    ];
    for json in cases {
        assert!(secret_text(raw(json)).is_none(), "{json}");
        assert!(
            serde_json::from_str::<String>(json).is_err(),
            "fixture: serde_json rejects it as a text: {json}"
        );
    }
}

/// The helpers are total: an empty or unknown escape, and too few or wrong hex digits, also behind
/// a leading surrogate, are `None`, although `serde_json` never hands such a form over.
#[test]
fn escape_and_hex_value_reject_every_form_outside_json() {
    assert_eq!(escape(b""), None);
    assert_eq!(escape(b"x"), None);
    assert_eq!(escape(b"u12"), None);
    assert_eq!(escape(b"ud800\\u12"), None);
    assert_eq!(hex_value(b"123"), None);
    assert_eq!(hex_value(b"12g4"), None);
    assert_eq!(hex_value(b"00e4"), Some(0xE4));
}

/// `push_quoted` writes every form of a byte as `serde_json` does, also at the limit 0x1F/0x20 and
/// for DEL; `quoted_len` gives the length in advance.
#[test]
fn push_quoted_writes_every_form_like_serde_json() {
    let text = "a\"\\\u{8}\t\n\u{c}\r\u{0}\u{1f} \u{7f}/\u{e4}";
    let mut out = Vec::with_capacity(quoted_len(text));
    push_quoted(&mut out, text);
    assert_eq!(
        out,
        serde_json::to_vec(text).expect("serde_json writes the text")
    );
    assert_eq!(out.len(), quoted_len(text));
}

/// I-8: decoding a text with an escape gives back no block that still has the text in it.
/// Fixture trap: the mark stands in front, and behind the escape comes a long rest, so a holder
/// that is too small would have to grow after it has taken the mark.
#[test]
fn secret_text_leaves_no_copy_behind() {
    const MARK: &[u8] = b"S3CR3T-JSON-MARK";
    let json = format!(
        r#""{}\"{}""#,
        std::str::from_utf8(MARK).expect("fixture: the mark is UTF-8"),
        "x".repeat(64)
    );
    let value = raw(&json);
    let watch = crate::test_support::LeakWatch::start(MARK);
    drop(secret_text(value));
    assert_eq!(watch.finish(), 0);
}

mod proptests {
    use super::*;
    use crate::test_support::json_strategy;
    use proptest::prelude::*;

    proptest! {
        /// `secret_text` accepts, refuses and decodes as `serde_json` does for a `String`.
        #[test]
        fn secret_text_matches_serde_json(json in json_strategy::text()) {
            let expected = serde_json::from_str::<String>(&json).ok();
            let got = serde_json::from_str::<&RawValue>(&json)
                .ok()
                .and_then(secret_text)
                .map(|text| text.as_str().to_owned());
            prop_assert_eq!(got, expected);
        }

        /// `push_quoted` writes every text with the same bytes as `serde_json`, and `quoted_len` is
        /// their number.
        #[test]
        fn push_quoted_matches_serde_json(text in "(?s).{0,32}") {
            let mut out = Vec::with_capacity(quoted_len(&text));
            push_quoted(&mut out, &text);
            prop_assert_eq!(out.len(), quoted_len(&text));
            prop_assert_eq!(out, serde_json::to_vec(&text).expect("serde_json writes the text"));
        }
    }
}
