//! The tests of `sanitize`, included via `#[path]` in `sanitize.rs` (`mod tests`; `super::` =
//! `sanitize`).
//!
//! `INVARIANTS.md` I-26 and `MATRIX_RULES.md` §V.16.12 say what they must show; the numbers in the
//! names (`boundary_1`, `p1`) are those of §V.16.12. §V.14.6 says when a mutation has to be run and
//! not only thought through.

use super::*;
use proptest::prelude::*;

// -- The edges of the filters byte by byte, with the limit of `sanitize_failed_detail` --

#[test]
fn boundary_1_empty() {
    assert_eq!(sanitize_failed_detail(""), "");
    assert_eq!(sanitize_audit_field(""), "");
    assert_eq!(sanitize_cli_echo(""), "");
}

#[test]
fn boundary_2_printable_only() {
    let input = "abc def!~";
    assert_eq!(sanitize_failed_detail(input), input);
    assert_eq!(sanitize_audit_field(input), input);
    assert_eq!(sanitize_cli_echo(input), input);
}

#[test]
fn boundary_3_single_non_printable_0x00() {
    let input = "\x00";
    let expected = "0x00";
    assert_eq!(sanitize_failed_detail(input), expected);
    assert_eq!(sanitize_audit_field(input), expected);
    assert_eq!(sanitize_cli_echo(input), expected);
}

#[test]
fn boundary_3_single_non_printable_0x09_tab() {
    let input = "\t";
    let expected = "0x09";
    assert_eq!(sanitize_failed_detail(input), expected);
    assert_eq!(sanitize_audit_field(input), expected);
    assert_eq!(sanitize_cli_echo(input), expected);
}

#[test]
fn boundary_3_single_non_printable_0x0a_newline() {
    let input = "\n";
    let expected = "0x0a";
    assert_eq!(sanitize_failed_detail(input), expected);
    assert_eq!(sanitize_audit_field(input), expected);
    assert_eq!(sanitize_cli_echo(input), expected);
}

#[test]
fn boundary_3_single_non_printable_0x1f() {
    let input = "\x1f";
    let expected = "0x1f";
    assert_eq!(sanitize_failed_detail(input), expected);
    assert_eq!(sanitize_audit_field(input), expected);
    assert_eq!(sanitize_cli_echo(input), expected);
}

#[test]
fn boundary_3_single_non_printable_0x7f_del() {
    let input = "\x7f";
    let expected = "0x7f";
    assert_eq!(sanitize_failed_detail(input), expected);
    assert_eq!(sanitize_audit_field(input), expected);
    assert_eq!(sanitize_cli_echo(input), expected);
}

#[test]
fn boundary_3_single_non_printable_0x80() {
    // U+0080 (C1) reaches the byte-level APIs as two bytes, each written as hex.
    let byte_input = "\u{0080}";
    let byte_expected = "0xc20x80";
    assert_eq!(sanitize_failed_detail(byte_input), byte_expected);
    assert_eq!(sanitize_audit_field(byte_input), byte_expected);
}

#[test]
fn boundary_3_single_non_printable_0xff() {
    // A `&str` cannot hold the byte 0xFF: the byte-level APIs see it as
    // U+FFFD, the three bytes 0xEF 0xBF 0xBD, each written as hex.
    let lossy = String::from_utf8_lossy(&[0xff]);
    let byte_expected = "0xef0xbf0xbd";
    assert_eq!(sanitize_failed_detail(&lossy), byte_expected);
    assert_eq!(sanitize_audit_field(&lossy), byte_expected);
}

#[test]
fn boundary_4_max_printable() {
    // Exactly at the limit a printable text stays as it is.
    let input = "a".repeat(MAX_FAILED_DETAIL_LEN);
    let output = sanitize_failed_detail(&input);
    assert_eq!(output.len(), MAX_FAILED_DETAIL_LEN);
    assert_eq!(output, input);
    assert!(
        !output.ends_with(TRUNCATE_MARKER),
        "no truncation expected at exact cap"
    );
}

#[test]
fn boundary_5_max_plus_one_dual_assertion() {
    // One byte more, and it is cut.
    let input = "a".repeat(MAX_FAILED_DETAIL_LEN + 1);
    let output = sanitize_failed_detail(&input);
    assert_eq!(output, "a".repeat(MAX_FAILED_DETAIL_LEN) + TRUNCATE_MARKER);
}

#[test]
fn boundary_6_all_non_printable_max() {
    // Each of these bytes takes four characters, so the limit must count the output and not the
    // input.
    let input: String = (0..MAX_FAILED_DETAIL_LEN).map(|_| '\x1b').collect();
    let output = sanitize_failed_detail(&input);
    assert_eq!(
        output,
        "0x1b".repeat(MAX_FAILED_DETAIL_LEN / 4) + TRUNCATE_MARKER
    );
}

// -- The same edges for `sanitize_audit_field` --
// It has a limit of its own (512); only these cells notice if it uses another one.

#[test]
fn boundary_4_audit_field_max_printable() {
    let input = "a".repeat(MAX_AUDIT_FIELD_LEN);
    let output = sanitize_audit_field(&input);
    assert_eq!(output.len(), MAX_AUDIT_FIELD_LEN);
    assert_eq!(output, input);
    assert!(
        !output.ends_with(TRUNCATE_MARKER),
        "no truncation expected at exact cap"
    );
}

#[test]
fn boundary_5_audit_field_max_plus_one_dual_assertion() {
    let input = "a".repeat(MAX_AUDIT_FIELD_LEN + 1);
    let output = sanitize_audit_field(&input);
    assert_eq!(output, "a".repeat(MAX_AUDIT_FIELD_LEN) + TRUNCATE_MARKER);
}

#[test]
fn boundary_6_audit_field_all_non_printable_max() {
    let input: String = (0..MAX_AUDIT_FIELD_LEN).map(|_| '\x1b').collect();
    let output = sanitize_audit_field(&input);
    assert_eq!(
        output,
        "0x1b".repeat(MAX_AUDIT_FIELD_LEN / 4) + TRUNCATE_MARKER
    );
}

// -- The same edges for `sanitize_cli_echo` --
// Its limit (1024) has the same value as that for paths. If the two were swapped, no cell would
// notice and nothing would change; the cells notice 256 and 512.

#[test]
fn boundary_4_cli_echo_max_printable() {
    let input = "a".repeat(MAX_CLI_ECHO_LEN);
    let output = sanitize_cli_echo(&input);
    assert_eq!(output.len(), MAX_CLI_ECHO_LEN);
    assert_eq!(output, input);
    assert!(
        !output.ends_with(TRUNCATE_MARKER),
        "no truncation expected at exact cap"
    );
}

#[test]
fn boundary_5_cli_echo_max_plus_one_dual_assertion() {
    let input = "a".repeat(MAX_CLI_ECHO_LEN + 1);
    let output = sanitize_cli_echo(&input);
    assert_eq!(output, "a".repeat(MAX_CLI_ECHO_LEN) + TRUNCATE_MARKER);
}

#[test]
fn boundary_6_cli_echo_all_non_printable_max() {
    let input: String = (0..MAX_CLI_ECHO_LEN).map(|_| '\x1b').collect();
    let output = sanitize_cli_echo(&input);
    assert_eq!(
        output,
        "0x1b".repeat(MAX_CLI_ECHO_LEN / 4) + TRUNCATE_MARKER
    );
}

// -- Properties P1 to P6 (§V.16.12) --

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    /// P1: the output is printable ASCII alone.
    #[test]
    fn p1_only_whitelist_or_hex_failed_detail(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_FAILED_DETAIL_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_failed_detail(&s);
        for &b in output.as_bytes() {
            prop_assert!(
                (0x20..=0x7E).contains(&b),
                "P1 violated: byte 0x{:02x} not in the whitelist 0x20-0x7E",
                b
            );
        }
    }

    /// P2: the output is never longer than the limit and the dots.
    #[test]
    fn p2_output_len_bounded_failed_detail(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_FAILED_DETAIL_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_failed_detail(&s);
        prop_assert!(
            output.len() <= MAX_FAILED_DETAIL_LEN + TRUNCATE_MARKER.len(),
            "P2 violated: output.len() = {} > MAX + suffix = {}",
            output.len(),
            MAX_FAILED_DETAIL_LEN + TRUNCATE_MARKER.len()
        );
    }

    /// P3: an empty text stays empty.
    #[test]
    fn p3_empty_in_empty_out(_dummy in 0..1u32) {
        prop_assert_eq!(sanitize_failed_detail(""), "");
        prop_assert_eq!(sanitize_audit_field(""), "");
    }

    /// P4: a text that was cut ends with `...`.
    ///
    /// ⛔ Fixture trap: the condition MUST ask for the length of the INPUT and NEVER for that of the
    /// output. If the dots were missing, the output would be exactly as long as the limit, and the
    /// assert would not run. Each byte gives at least one byte of output, so a longer input is
    /// always cut.
    #[test]
    fn p4_truncate_marker_when_skipped(
        input in proptest::collection::vec(any::<u8>(), 0..4 * MAX_FAILED_DETAIL_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_failed_detail(&s);
        if s.len() > MAX_FAILED_DETAIL_LEN {
            prop_assert!(
                output.ends_with(TRUNCATE_MARKER),
                "P4 violated: s.len()={} > MAX={} but output not ending with {:?}",
                s.len(), MAX_FAILED_DETAIL_LEN, TRUNCATE_MARKER
            );
        }
    }

    /// P5: the same input gives the same output.
    #[test]
    fn p5_determinism_failed_detail(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_FAILED_DETAIL_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let out1 = sanitize_failed_detail(&s);
        let out2 = sanitize_failed_detail(&s);
        prop_assert_eq!(out1, out2);
    }

    /// P6: a second pass changes nothing. That holds only since the limit counts the output: the
    /// hex digits make it longer than the input.
    #[test]
    fn p6_idempotency_failed_detail(
        input in proptest::collection::vec(any::<u8>(), 0..4 * MAX_FAILED_DETAIL_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let once = sanitize_failed_detail(&s);
        let twice = sanitize_failed_detail(&once);
        prop_assert_eq!(once, twice);
    }

    /// P5 for `sanitize_path_display`.
    #[test]
    fn p5_determinism_path_display(
        input in ".*"
    ) {
        let out1 = sanitize_path_display(Path::new(&input));
        let out2 = sanitize_path_display(Path::new(&input));
        prop_assert_eq!(out1, out2);
    }

    /// P1 for `sanitize_cli_echo` (I-26 class 3, `SPEC_DEVIATIONS` KB-12).
    #[test]
    fn p1_only_whitelist_or_hex_cli_echo(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_CLI_ECHO_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_cli_echo(&s);
        for &b in output.as_bytes() {
            prop_assert!(
                (0x20..=0x7E).contains(&b),
                "P1 violated: byte 0x{:02x} not in the whitelist 0x20-0x7E",
                b
            );
        }
    }

    /// P2 for `sanitize_cli_echo`.
    #[test]
    fn p2_output_len_bounded_cli_echo(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_CLI_ECHO_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_cli_echo(&s);
        prop_assert!(
            output.len() <= MAX_CLI_ECHO_LEN + TRUNCATE_MARKER.len(),
            "P2 violated: output.len() = {} > MAX + suffix = {}",
            output.len(),
            MAX_CLI_ECHO_LEN + TRUNCATE_MARKER.len()
        );
    }

    /// P4 for `sanitize_cli_echo`, with the same fixture trap as `p4_truncate_marker_when_skipped`:
    /// NEVER ask for the length of the output.
    #[test]
    fn p4_truncate_marker_cli_echo(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_CLI_ECHO_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let output = sanitize_cli_echo(&s);
        if s.len() > MAX_CLI_ECHO_LEN {
            prop_assert!(
                output.ends_with(TRUNCATE_MARKER),
                "P4 violated: s.len()={} > MAX={} but output not ending with {:?}",
                s.len(), MAX_CLI_ECHO_LEN, TRUNCATE_MARKER
            );
        }
    }

    /// P5 for `sanitize_cli_echo`.
    #[test]
    fn p5_determinism_cli_echo(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_CLI_ECHO_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let out1 = sanitize_cli_echo(&s);
        let out2 = sanitize_cli_echo(&s);
        prop_assert_eq!(out1, out2);
    }

    /// P6 for `sanitize_cli_echo`. The rule to filter an error where it is built rests on it: such
    /// a text passes every further call unchanged. The input goes up to twice the limit, so that
    /// texts that are cut occur too.
    #[test]
    fn p6_idempotency_cli_echo(
        input in proptest::collection::vec(any::<u8>(), 0..2 * MAX_CLI_ECHO_LEN)
    ) {
        let s = String::from_utf8_lossy(&input);
        let once = sanitize_cli_echo(&s);
        let twice = sanitize_cli_echo(&once);
        prop_assert_eq!(once, twice);
    }
}

// -- The edges 4 to 6 for `sanitize_path_display` --
// It has a form and a limit of its own: the quotes and the mark of a cut count toward the 1024
// bytes.

/// A simple path of exactly the cap shows as itself, uncut.
#[test]
fn boundary_4_path_display_max_printable() {
    let input = "a".repeat(MAX_PATH_DISPLAY_LEN);
    let output = sanitize_path_display(Path::new(&input));
    assert_eq!(output.len(), MAX_PATH_DISPLAY_LEN);
    assert_eq!(output, input);
    assert!(
        !output.ends_with(TRUNCATE_MARKER),
        "no truncation expected at exact cap"
    );
}

/// One byte past the cap the display is cut: it stays within the cap - the
/// mark counts toward it - and `...` ends it.
#[test]
fn boundary_5_path_display_max_plus_one_dual_assertion() {
    let input = "a".repeat(MAX_PATH_DISPLAY_LEN + 1);
    let output = sanitize_path_display(Path::new(&input));
    let shown = "a".repeat(MAX_PATH_DISPLAY_LEN - 2 - TRUNCATE_MARKER.len());
    assert_eq!(output, format!("\"{shown}\"{TRUNCATE_MARKER}"));
    assert_eq!(output.len(), MAX_PATH_DISPLAY_LEN);
}

/// A path of ESC bytes as long as the cap: each stands spelled out, the
/// display is cut within the cap, and no raw ESC reaches it.
#[test]
fn boundary_6_path_display_all_control_max() {
    let input: String = (0..MAX_PATH_DISPLAY_LEN).map(|_| '\x1b').collect();
    let output = sanitize_path_display(Path::new(&input));
    let spelled = r"\u{1b}";
    let room = MAX_PATH_DISPLAY_LEN - 2 - TRUNCATE_MARKER.len();
    let shown = spelled.repeat(room / spelled.len());
    assert_eq!(output, format!("\"{shown}\"{TRUNCATE_MARKER}"));
}

// -- Texts that deceive --
// `tests/cross_module_sanitize.rs` checks the same at the built program.

/// Paths that deceive in a terminal or a log, each named by its threat, with
/// the display written out by hand: the path stands in quotes, and none of
/// its control, format, invisible or look-alike chars reaches the output raw.
#[test]
fn adversarial_paths_are_spelled_out() {
    let cases = [
        (
            "ANSI colour sequence",
            "\x1b[31mEVIL\x1b[0m",
            "\"\\u{1b}[31mEVIL\\u{1b}[0m\"",
        ),
        (
            "mixed controls",
            "a\x1bb\x7fc\nd\te",
            "\"a\\u{1b}b\\u{7f}c\\u{a}d\\u{9}e\"",
        ),
        (
            "BiDi override",
            "/safe\u{202E}exe.txt",
            "\"/safe\\u{202e}exe.txt\"",
        ),
        (
            "zero-width space",
            "/file\u{200B}name",
            "\"/file\\u{200b}name\"",
        ),
        ("variation selector", "a\u{FE0F}b", "\"a\\u{fe0f}b\""),
        ("tag char", "tag\u{E0041}suffix", "\"tag\\u{e0041}suffix\""),
        (
            "word joiner and BiDi isolate",
            "word\u{2060}joiner\u{2066}lri",
            "\"word\\u{2060}joiner\\u{2066}lri\"",
        ),
        ("soft hyphen", "soft\u{00AD}hyphen", "\"soft\\u{ad}hyphen\""),
        ("byte order mark", "\u{FEFF}", "\"\\u{feff}\""),
        ("enclosing mark", "a\u{20DD}b", "\"a\\u{20dd}b\""),
        ("invisible letter", "a\u{3164}b", "\"a\\u{3164}b\""),
        ("line separator", "a\u{2028}b", "\"a\\u{2028}b\""),
        ("no-break space", "a\u{00A0}b", "\"a\\u{a0}b\""),
        ("unassigned code point", "a\u{0378}b", "\"a\\u{378}b\""),
        (
            "stacked marks",
            "a\u{0301}\u{0301}\u{0301}\u{0301}\u{0301}",
            "\"a\\u{301}\\u{301}\\u{301}\\u{301}\\u{301}\"",
        ),
        ("homoglyph", "\u{0430}dmin", "\"\\u{430}dmin\""),
        ("private use", "a\u{E000}b", "\"a\\u{e000}b\""),
        (
            "faked message text",
            "x: No such file",
            "\"x: No such file\"",
        ),
    ];
    let deviations: Vec<_> = cases
        .iter()
        .filter_map(|&(threat, path, expected)| {
            let displayed = sanitize_path_display(Path::new(path));
            (displayed != expected).then_some((threat, expected, displayed))
        })
        .collect();
    assert!(
        deviations.is_empty(),
        "{} of {} threats are displayed otherwise: {deviations:?}",
        deviations.len(),
        cases.len()
    );
}

/// A text that went through the filter for the output first is stored in the chain like the raw
/// one; a text with its parts in another order is not.
///
/// The field of a record goes through `sanitize_audit_field` (`audit_append.rs::push_record`),
/// whose limit
/// (512) applies before that of the output (1024). So a pass before it changes nothing, unless the
/// four hex characters of a byte fall on the limit of 512: the direct pass leaves them out and
/// fills up, the other one cuts them in the middle.
///
/// ⛔ Fixture trap: the display of a path is ASCII, so the byte the filters write as hex must be in
/// the cause. Without it the filter for the output would change nothing, and the comparison would
/// hold for any filter.
#[test]
fn audit_field_is_unchanged_by_a_prior_echo_filter_but_not_by_reordering() {
    // One text below both limits, one beyond that of the chain (512).
    for path in [
        "/tmp/zürich/chain",
        &format!("/tmp/{}/zürich/chain", "x".repeat(700)),
    ] {
        let shown = sanitize_path_display(Path::new(path));
        let cause = "naïve cause";
        let text = format!("read failed: {cause}: {shown}");
        let echoed = sanitize_cli_echo(&text);
        assert_ne!(
            echoed, text,
            "fixture: the echo filter must change the text"
        );
        let direct = sanitize_audit_field(&text);
        let via_echo = sanitize_audit_field(&echoed);
        assert_eq!(
            direct, via_echo,
            "an extra byte-level filter before the audit field must not change the stored text"
        );

        // The counterpart: the same parts in another order give another text.
        let reordered = sanitize_audit_field(&sanitize_cli_echo(&format!(
            "read failed (path: {shown}): {cause}"
        )));
        assert_ne!(
            direct, reordered,
            "reordering DOES change the stored text — that half is not hash-neutral"
        );
    }
}

// -- The display of a path: a simple one as itself, every other spelled out in quotes --
// The expected values are written out by hand or built here from the code point, never taken from
// `sanitize.rs`.

/// The display of the path of these bytes.
fn display_of(bytes: &[u8]) -> String {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    sanitize_path_display(Path::new(OsStr::from_bytes(bytes)))
}

/// One char as the spelled-out path writes it.
fn spelled_out(c: char) -> String {
    match c {
        '\\' => "\\\\".to_string(),
        '"' => "\\u{22}".to_string(),
        ' '..='~' => c.to_string(),
        _ => format!("\\u{{{:x}}}", u32::from(c)),
    }
}

/// One path per class of byte, with the display written out by hand. A path
/// of printable ASCII without space and `"`, not empty and no longer than the
/// cap, shows as itself. Every other path stands spelled out in quotes:
/// printable ASCII as itself except `\` (doubled) and `"` (`\u{22}`), every
/// other char as `\u{hex}`, a byte that is not UTF-8 as `\xhh`.
#[test]
fn a_path_shows_as_itself_or_spelled_out_in_quotes() {
    let cases: [(&[u8], &str); 34] = [
        // simple: the path itself, also where it looks like an escape or
        // like the mark of a cut
        (b"abc", "abc"),
        (b"/home/max/.gw-1_2~x", "/home/max/.gw-1_2~x"),
        (b"a\\b", "a\\b"),
        (
            b"!#$%&'()*+,-./:;<=>?@[]^_`{|}~",
            "!#$%&'()*+,-./:;<=>?@[]^_`{|}~",
        ),
        (b"\\u{41}", "\\u{41}"),
        (b"...", "..."),
        // empty, and a space at any place
        (b"", "\"\""),
        (b" ", "\" \""),
        (b"abc def", "\"abc def\""),
        (b"abc ", "\"abc \""),
        (b" abc", "\" abc\""),
        // `\` and `"` between the quotes
        (b"a\\b c", "\"a\\\\b c\""),
        (b"a\"b", "\"a\\u{22}b\""),
        (b"\"abc\"", "\"\\u{22}abc\\u{22}\""),
        (b"\\u{41} ", "\"\\\\u{41} \""),
        (b"a b...", "\"a b...\""),
        // ASCII controls
        (b"a\x00b", "\"a\\u{0}b\""),
        (b"a\tb", "\"a\\u{9}b\""),
        (b"a\nb", "\"a\\u{a}b\""),
        (b"a\x1fb", "\"a\\u{1f}b\""),
        (b"a\x7fb", "\"a\\u{7f}b\""),
        // chars outside ASCII, of two, three and four bytes
        ("Ü".as_bytes(), "\"\\u{dc}\""),
        ("ÄÖÜ".as_bytes(), "\"\\u{c4}\\u{d6}\\u{dc}\""),
        ("\u{80}".as_bytes(), "\"\\u{80}\""),
        ("\u{FFFD}".as_bytes(), "\"\\u{fffd}\""),
        ("\u{10FFFF}".as_bytes(), "\"\\u{10ffff}\""),
        ("é€😀".as_bytes(), "\"\\u{e9}\\u{20ac}\\u{1f600}\""),
        // bytes that are not UTF-8: alone, overlong, a surrogate, cut short,
        // past the last scalar value, and between valid chars
        (b"\xff", "\"\\xff\""),
        (b"\x80", "\"\\x80\""),
        (b"\xc0\x80", "\"\\xc0\\x80\""),
        (b"\xed\xa0\x80", "\"\\xed\\xa0\\x80\""),
        (b"\xe2\x82", "\"\\xe2\\x82\""),
        (b"\xf4\x90\x80\x80", "\"\\xf4\\x90\\x80\\x80\""),
        (b"a\xff\xc3\xbcb", "\"a\\xff\\u{fc}b\""),
    ];
    let deviations: Vec<_> = cases
        .iter()
        .filter_map(|&(path, expected)| {
            let displayed = display_of(path);
            (displayed != expected).then_some((path, expected, displayed))
        })
        .collect();
    assert!(
        deviations.is_empty(),
        "{} of {} paths are displayed otherwise: {deviations:x?}",
        deviations.len(),
        cases.len()
    );
}

/// Every byte as a path of its own: a byte from `!` to `~` other than `"`
/// shows as itself; the space and `"` stand in quotes, `"` as `\u{22}`; a
/// control byte stands as `\u{hex}`; a byte from 0x80 on is no UTF-8 by
/// itself and stands as `\xhh`.
#[test]
fn every_byte_alone_is_displayed_as_its_class_requires() {
    let deviations: Vec<_> = (0..=u8::MAX)
        .filter_map(|b| {
            let expected = match b {
                b'"' => "\"\\u{22}\"".to_string(),
                b' ' => "\" \"".to_string(),
                0x21..=0x7E => char::from(b).to_string(),
                0x00..=0x1F | 0x7F => format!("\"\\u{{{b:x}}}\""),
                0x80..=0xFF => format!("\"\\x{b:02x}\""),
            };
            let displayed = display_of(&[b]);
            (displayed != expected).then_some((b, expected, displayed))
        })
        .collect();
    assert!(
        deviations.is_empty(),
        "{} bytes are displayed otherwise, the first: {:x?}",
        deviations.len(),
        deviations.iter().take(20).collect::<Vec<_>>()
    );
}

/// Every scalar value as a path of one char: a simple ASCII char shows as
/// itself, every other char stands spelled out in quotes.
#[test]
fn every_scalar_value_alone_is_spelled_out() {
    let mut deviations = Vec::new();
    for cp in 0..=0x10_FFFF_u32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let expected = match cp {
            0x21 | 0x23..=0x7E => c.to_string(),
            _ => format!("\"{}\"", spelled_out(c)),
        };
        let displayed = sanitize_path_display(Path::new(&c.to_string()));
        if displayed != expected {
            deviations.push((cp, expected, displayed));
        }
    }
    assert!(
        deviations.is_empty(),
        "{} scalar values are displayed otherwise, the first: {:x?}",
        deviations.len(),
        deviations.iter().take(20).collect::<Vec<_>>()
    );
}

/// Reads a spelling back into the bytes of its path: the inverse of the form,
/// written apart from it. `None` for a text the form never writes - a char
/// outside printable ASCII, a bare `"`, an unknown or unfinished escape, a
/// hex digit that is not lowercase.
fn read_spelled_out(spelling: &str) -> Option<Vec<u8>> {
    let lowercase_hex = |digits: &str| {
        !digits.is_empty()
            && digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut bytes = Vec::new();
    let mut rest = spelling;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '\\' => {
                let escape = rest.chars().next()?;
                rest = &rest[escape.len_utf8()..];
                match escape {
                    '\\' => bytes.push(b'\\'),
                    'x' => {
                        let digits = rest.get(..2).filter(|digits| lowercase_hex(digits))?;
                        bytes.push(u8::from_str_radix(digits, 16).ok()?);
                        rest = &rest[2..];
                    }
                    'u' => {
                        let (digits, behind) = rest.strip_prefix('{')?.split_once('}')?;
                        if !lowercase_hex(digits) {
                            return None;
                        }
                        let c = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
                        bytes.extend_from_slice(c.to_string().as_bytes());
                        rest = behind;
                    }
                    _ => return None,
                }
            }
            ' '..='~' if c != '"' => bytes.push(c as u8),
            _ => return None,
        }
    }
    Some(bytes)
}

/// A display that stands in quotes: its spelling, and whether `...` follows
/// the closing quote.
fn quoted(displayed: &str) -> Option<(&str, bool)> {
    let rest = displayed.strip_prefix('"')?;
    match rest.strip_suffix("\"...") {
        Some(spelling) => Some((spelling, true)),
        None => rest.strip_suffix('"').map(|spelling| (spelling, false)),
    }
}

/// Whether a path of these bytes shows as itself, as specified: not empty,
/// at most 1024 bytes, each of them printable ASCII other than space and `"`.
fn is_simple_path(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 1024
        && bytes
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b) && b != b'"')
}

/// The steps of a spelling, read from the path apart from `sanitize.rs`: a
/// char as `spelled_out` writes it, a byte that is not UTF-8 as `\xhh`.
fn steps(mut bytes: &[u8]) -> Vec<String> {
    let mut steps = Vec::new();
    while !bytes.is_empty() {
        let (valid, invalid) = match std::str::from_utf8(bytes) {
            Ok(text) => (text, 0),
            Err(e) => {
                let valid = e.valid_up_to();
                (
                    std::str::from_utf8(&bytes[..valid]).expect("fixture: the valid part"),
                    e.error_len().unwrap_or(bytes.len() - valid),
                )
            }
        };
        steps.extend(valid.chars().map(spelled_out));
        let rest = &bytes[valid.len()..];
        steps.extend(rest[..invalid].iter().map(|b| format!("\\x{b:02x}")));
        bytes = &rest[invalid..];
    }
    steps
}

/// The bytes of a generated path. Its `Debug` stays on one line, so that a
/// failing property names its input without a line per byte.
#[derive(Clone)]
struct PathBytes(Vec<u8>);

impl std::fmt::Debug for PathBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes {:02x?}", self.0.len(), self.0)
    }
}

/// Paths of `len` random bytes, and paths of the chars that `chars` describes.
fn path_bytes(
    len: std::ops::Range<usize>,
    chars: &'static str,
) -> impl Strategy<Value = PathBytes> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), len),
        chars.prop_map(String::into_bytes),
    ]
    .prop_map(PathBytes)
}

/// Short paths of the bytes at every line the display draws: around the
/// space, `"`, `\`, `~` and the end of ASCII, and the bytes of a two-byte
/// char, whole or torn.
fn paths_of_boundary_bytes() -> impl Strategy<Value = PathBytes> {
    let bytes = vec![
        0x1f, 0x20, 0x21, 0x22, 0x23, 0x5b, 0x5c, 0x5d, 0x7e, 0x7f, 0x80, 0xc3, 0xbc, 0xff,
    ];
    proptest::collection::vec(proptest::sample::select(bytes), 0..12).prop_map(PathBytes)
}

/// Paths around the cap of a spelling: random bytes, chars of every kind, and
/// printable ASCII of about 1019 bytes - some stay whole, some are cut, and
/// many lie near the line between.
/// ⛔ FIXTURE TRAP: `.*` yields at most 32 chars and never reaches the cap.
fn paths_around_the_cap() -> impl Strategy<Value = PathBytes> {
    prop_oneof![
        path_bytes(0..1300, ".{0,300}"),
        path_bytes(0..1300, "[ -~]{900,1100}"),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    /// The display names its path exactly: a simple path shows as itself;
    /// every other path stands in quotes, uncut, as its steps spell it, and
    /// the spelling reads back into the bytes of the path. Inputs of this
    /// length reach no cap.
    #[test]
    fn p_the_display_reads_back_into_the_path(
        PathBytes(bytes) in prop_oneof![
            path_bytes(0..100, ".{0,30}"),
            path_bytes(0..100, "[ -~]{0,40}"),
            paths_of_boundary_bytes(),
        ]
    ) {
        let displayed = display_of(&bytes);
        if is_simple_path(&bytes) {
            prop_assert_eq!(displayed.as_bytes(), &bytes[..]);
        } else {
            let whole = steps(&bytes).concat();
            let spelling =
                quoted(&displayed).and_then(|(spelling, cut)| (!cut).then_some(spelling));
            prop_assert_eq!(spelling.and_then(read_spelled_out), Some(bytes));
            prop_assert_eq!(spelling, Some(whole.as_str()));
        }
    }

    /// A path too long for the cap stands in quotes with `...` behind them.
    /// Its spelling holds at most 1019 bytes and reads back into the longest
    /// beginning of the path that fits: the step behind it would cross the
    /// cap, and no later step follows.
    /// ⛔ FIXTURE TRAP: 1025 bytes at least - a path of up to 1024 simple bytes
    /// shows as itself and is not cut.
    #[test]
    fn p_a_cut_display_reads_back_into_the_longest_prefix_that_fits(
        PathBytes(bytes) in prop_oneof![
            path_bytes(1025..1500, ".{1025,1200}"),
            path_bytes(1025..1500, "[ -~]{1025,1100}"),
        ]
    ) {
        let displayed = display_of(&bytes);
        let cut = quoted(&displayed).and_then(|(spelling, cut)| cut.then_some(spelling));
        prop_assert!(cut.is_some(), "no cut spelling in quotes: {displayed:?}");
        let spelling = cut.unwrap_or_default();
        prop_assert!(spelling.len() <= 1019, "the spelling holds {} bytes", spelling.len());
        let read = read_spelled_out(spelling);
        prop_assert!(read.is_some(), "the spelling does not read back: {spelling:?}");
        let read = read.unwrap_or_default();
        prop_assert!(
            read.len() < bytes.len() && bytes.starts_with(&read),
            "the spelling reads back into no beginning of the path: {spelling:?}"
        );
        let next = steps(&bytes[read.len()..]).into_iter().next().unwrap_or_default();
        prop_assert!(
            spelling.len() + next.len() > 1019,
            "the step {next:?} fits behind a spelling of {} bytes",
            spelling.len()
        );
    }

    /// The display holds printable ASCII alone and at most 1024 bytes: a
    /// simple path as itself; every other path in quotes, its spelling at
    /// most 1019 bytes - cut exactly where the whole spelling would not fit,
    /// and uncut the whole spelling.
    #[test]
    fn p_the_display_is_printable_ascii_within_the_cap(
        PathBytes(bytes) in paths_around_the_cap()
    ) {
        let displayed = display_of(&bytes);
        prop_assert!(
            displayed.bytes().all(|b| (0x20..=0x7E).contains(&b)),
            "a byte outside printable ASCII in {displayed:?}"
        );
        prop_assert!(displayed.len() <= 1024, "a display of {} bytes", displayed.len());
        if is_simple_path(&bytes) {
            prop_assert_eq!(displayed.as_bytes(), &bytes[..]);
        } else {
            let whole = steps(&bytes).concat();
            let shape = quoted(&displayed).map(|(spelling, cut)| (spelling.len() <= 1019, cut));
            prop_assert_eq!(shape, Some((true, whole.len() > 1019)), "the display {:?}", displayed);
            if whole.len() <= 1019 {
                prop_assert_eq!(displayed, format!("\"{whole}\""));
            }
        }
    }

    /// The byte filter leaves every display as it is, cut or not.
    #[test]
    fn p_the_byte_filter_leaves_the_display_unchanged(
        PathBytes(bytes) in paths_around_the_cap()
    ) {
        let displayed = display_of(&bytes);
        prop_assert_eq!(sanitize_cli_echo(&displayed), displayed);
    }
}

/// The spelling at its cap, per width of a step: between the quotes it holds
/// 1019 bytes, so that the display with quotes and mark stays within 1024. A
/// step that ends there stays, and the closing quote ends the display; with
/// one byte more before it the step falls, the `a` behind it does not take
/// its place, and `...` follows the quote. The numbers are the specified
/// ones, not the constants.
#[test]
fn boundary_the_spelling_at_the_cap() {
    let room = 1019;
    let steps: [(&[u8], &str); 5] = [
        (b"a", "a"),
        (b"\\", "\\\\"),
        (b"\xfe", "\\xfe"),
        (b"\x1b", "\\u{1b}"),
        ("\u{10FFFF}".as_bytes(), "\\u{10ffff}"),
    ];
    for (step, spelled) in steps {
        // The leading space makes the path one that is spelled out.
        let fits = format!(" {}", "a".repeat(room - 1 - spelled.len()));
        assert_eq!(
            display_of(&[fits.as_bytes(), step].concat()),
            format!("\"{fits}{spelled}\""),
            "a step of {} bytes that ends at the cap stays",
            spelled.len()
        );
        let one_over = format!(" {}", "a".repeat(room - spelled.len()));
        assert_eq!(
            display_of(&[one_over.as_bytes(), step, &b"a"[..]].concat()),
            format!("\"{one_over}\"..."),
            "a step of {} bytes one byte past the cap falls",
            spelled.len()
        );
    }
}

/// A simple path of 1024 bytes shows as itself; one byte longer, it stands in
/// quotes and cut: quotes and mark count toward the cap, 1019 bytes of the
/// path remain. The numbers are the specified ones, not the constants.
#[test]
fn boundary_a_simple_path_at_the_cap() {
    let at_cap = "a".repeat(1024);
    assert_eq!(sanitize_path_display(Path::new(&at_cap)), at_cap);
    let one_over = "a".repeat(1025);
    assert_eq!(
        sanitize_path_display(Path::new(&one_over)),
        format!("\"{}\"...", "a".repeat(1019))
    );
}

/// Each step of a spelling counts as many bytes as it writes, for every
/// scalar value and for every byte: the count is what keeps the cap.
#[test]
fn each_step_counts_as_many_bytes_as_it_writes() {
    let chars = (0..=0x10_FFFF_u32)
        .filter_map(char::from_u32)
        .map(|c| (u32::from(c), Step::of_char(c)));
    let bytes = (0..=u8::MAX).map(|b| (u32::from(b), Step::Byte(b)));
    let mut written = String::new();
    let deviations: Vec<_> = chars
        .chain(bytes)
        .filter_map(|(value, step)| {
            written.clear();
            step.push_to(&mut written);
            (step.byte_len() != written.len()).then_some((value, step.byte_len(), written.len()))
        })
        .collect();
    assert!(
        deviations.is_empty(),
        "{} steps are counted otherwise than written, the first: {:x?}",
        deviations.len(),
        deviations.iter().take(20).collect::<Vec<_>>()
    );
}

/// `apply_byte_filter` at every cap from 0 to 8, over every input of up to
/// six bytes from a printable byte, the byte of the mark, the padding byte
/// and a byte that takes four: within the cap the output is the whole
/// encoding; past it the output is the part that fits, padded with spaces up
/// to the cap, plus `...`. A second pass changes nothing.
#[test]
fn the_byte_filter_holds_its_cap_and_is_idempotent_at_small_caps() {
    let encode = |b: u8| {
        if b == 0x1b {
            "0x1b".to_string()
        } else {
            char::from(b).to_string()
        }
    };
    let mut inputs: Vec<Vec<u8>> = vec![Vec::new()];
    let mut first_of_length = 0;
    for _ in 0..6 {
        let end = inputs.len();
        for index in first_of_length..end {
            for b in [b'a', b'.', b' ', 0x1b] {
                let mut longer = inputs[index].clone();
                longer.push(b);
                inputs.push(longer);
            }
        }
        first_of_length = end;
    }
    for max_out in 0..=8_usize {
        for input in &inputs {
            let whole: String = input.iter().map(|&b| encode(b)).collect();
            let expected = if whole.len() <= max_out {
                whole
            } else {
                let mut kept = String::new();
                for piece in input.iter().map(|&b| encode(b)) {
                    if kept.len() + piece.len() > max_out {
                        break;
                    }
                    kept.push_str(&piece);
                }
                format!("{kept:<max_out$}...")
            };
            let output = apply_byte_filter(input, max_out);
            assert_eq!(output, expected, "cap {max_out}, input {input:x?}");
            assert_eq!(
                apply_byte_filter(output.as_bytes(), max_out),
                output,
                "second pass at cap {max_out}, input {input:x?}"
            );
        }
    }
}
