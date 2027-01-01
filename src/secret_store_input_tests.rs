//! What comes from stdin: the echo of the terminal, the rules and the stable form of the
//! passphrase, and the lines, which are read without reading ahead.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod input`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

/// An empty passphrase has no stable form: it is too short.
#[test]
fn empty_passphrase_rejected() {
    assert!(matches!(
        stabilize_passphrase(b""),
        Err(PassphraseRule::TooShort)
    ));
}

// -- The echo of the terminal --

#[test]
fn echo_guard_not_a_tty() {
    // A pipe is no terminal: tcgetattr fails, and that is an error and no panic.
    let (read_fd, write_fd) = {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    };
    let result = EchoGuard::new(read_fd);
    assert!(
        matches!(
            &result,
            Err(LineError::Terminal("tcgetattr", e)) if e.raw_os_error() == Some(libc::ENOTTY)
        ),
        "pipe fd must fail: {result:?}"
    );
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
}

/// [`EchoGuard`] takes only the echo from the terminal and, when dropped, puts the former mode
/// back, also one without echo.
#[test]
fn echo_guard_takes_the_echo_alone_and_restores_the_former_mode() {
    use std::os::fd::AsRawFd;

    /// The mode of the terminal at `fd`.
    fn mode_of(fd: i32) -> libc::termios {
        // SAFETY: all zeros are a valid `termios`; tcgetattr writes only into this struct, and the
        // result is checked.
        unsafe {
            let mut mode: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(fd, &mut mode), 0, "fixture: tcgetattr");
            mode
        }
    }
    let fields = |m: &libc::termios| (m.c_iflag, m.c_oflag, m.c_cflag, m.c_lflag, m.c_cc);

    for echoing in [true, false] {
        let (_master, slave) = crate::test_support::open_pty();
        let fd = slave.as_raw_fd();
        let mut silent = mode_of(fd);
        assert_ne!(silent.c_lflag & libc::ECHO, 0, "fixture: it echoes first");
        silent.c_lflag &= !libc::ECHO;
        if !echoing {
            // SAFETY: tcsetattr only reads the local struct.
            let rc = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &silent) };
            assert_eq!(rc, 0, "fixture: tcsetattr");
        }
        let before = mode_of(fd);

        let guard = EchoGuard::new(fd).expect("a terminal");
        let during = mode_of(fd);
        drop(guard);

        assert_eq!(fields(&during), fields(&silent), "only the echo is off");
        assert_eq!(fields(&mode_of(fd)), fields(&before), "echoing {echoing}");
    }
}

// -- The minimum length of the passphrase --
//
// `stabilize_passphrase` refuses every passphrase of fewer than MIN_PASSPHRASE_CHARS CHARACTERS;
// the value is set in SECRET_STORE_SPEC §13 no. 10. `empty_passphrase_rejected` above would also
// pass with a check for an empty passphrase only.

/// Both sides of the limit: 14 characters are refused, and 15 pass. With only the refusal the cell
/// would not notice a fn that always fails.
#[test]
fn passphrase_min_length_boundary_14_rejected_15_accepted() {
    // If the value changes, the inputs below must be chosen anew: the cell shall then fail and not
    // silently go along.
    assert_eq!(
        MIN_PASSPHRASE_CHARS, 15,
        "when the value changes, the vectors of this test must be chosen anew"
    );

    let fourteen = b"abcdefghijklmn";
    assert_eq!(fourteen.len(), 14, "precondition: 14 ASCII characters");
    assert!(
        matches!(
            stabilize_passphrase(fourteen),
            Err(PassphraseRule::TooShort)
        ),
        "14 characters MUST be rejected"
    );

    let fifteen = b"abcdefghijklmno";
    assert_eq!(fifteen.len(), 15, "precondition: 15 ASCII characters");
    assert!(
        stabilize_passphrase(fifteen).is_ok(),
        "15 characters MUST be accepted, otherwise the negative test above only shows that the fn \
         fails at all"
    );
}

/// The limit counts CHARACTERS and not bytes: 14 umlauts are 28 bytes, and a limit in bytes
/// (`passphrase.len() >= 15`) would let them through.
///
/// The oracle is the standard library (`str::chars().count()`, `str::len()`), which does not depend
/// on `stabilize_passphrase`.
#[test]
fn passphrase_length_counts_chars_not_bytes() {
    // `repeat`, so that the number stands in the code and nobody has to count characters. 'ä' is
    // U+00E4 and has 2 bytes in UTF-8 (RFC 3629); both numbers are checked below.
    let fourteen_chars = "ä".repeat(14);
    assert_eq!(
        fourteen_chars.chars().count(),
        14,
        "oracle std: 14 Unicode characters"
    );
    assert_eq!(
        fourteen_chars.len(),
        28,
        "oracle std: 28 bytes, and exactly here a limit in bytes would let it through"
    );
    assert!(
        matches!(
            stabilize_passphrase(fourteen_chars.as_bytes()),
            Err(PassphraseRule::TooShort)
        ),
        "14 characters (28 bytes) MUST be rejected; if this gives Ok, the code counts bytes \
         instead of characters"
    );

    let fifteen_chars = "ä".repeat(15);
    assert_eq!(
        fifteen_chars.chars().count(),
        15,
        "oracle std: 15 characters"
    );
    assert_eq!(fifteen_chars.len(), 30, "oracle std: 30 bytes");
    assert!(
        stabilize_passphrase(fifteen_chars.as_bytes()).is_ok(),
        "15 characters MUST be accepted, also as multibyte"
    );
}

/// Input that is not UTF-8 is refused (fail-closed, I-4): 20 bytes do NOT pass as 20 characters. A
/// line from stdin can bring such bytes: [`read_passphrase_prompted`] hands it on raw.
#[test]
fn passphrase_invalid_utf8_rejected_fail_closed() {
    // 0xFF is not allowed anywhere in UTF-8 (RFC 3629).
    let invalid = [0xFFu8; 20];
    assert!(
        std::str::from_utf8(&invalid).is_err(),
        "precondition at the oracle: the input is NO valid UTF-8"
    );
    assert_eq!(
        invalid.len(),
        20,
        "precondition: 20 bytes, so 'long enough'"
    );

    assert!(
        matches!(stabilize_passphrase(&invalid), Err(PassphraseRule::NotUtf8)),
        "input that cannot be decoded MUST be rejected: a length that cannot be determined means \
         fail-closed, not guessing"
    );
}

/// LIMIT: the minimum length counts the code points of the NFC form and not the visible characters
/// (graphemes, UAX #29). `x` with 14 combining acute accents is ONE visible character but 15 code
/// points, also in NFC, and so it is ACCEPTED. NIST SP 800-63B-4 §3.1.1.2 counts in the same way,
/// and counting graphemes would need one more dependency. This cell pins the limit: whoever changes
/// the counting must change it too.
///
/// The oracles are `chars().count()` and the `nfc()` of the second implementation.
///
/// FIXTURE TRAP: with `a` in the place of `x`, NFC joins it with the first accent to U+00E1. That
/// leaves 14 code points, and the passphrase would be too short.
#[test]
fn passphrase_counts_scalars_not_graphemes_declared_limit() {
    use unicode_normalization::UnicodeNormalization;

    // 'x' and 14 times U+0301.
    let mut one_grapheme = String::from("x");
    for _ in 0..14 {
        one_grapheme.push('\u{0301}');
    }
    assert_eq!(
        one_grapheme.chars().count(),
        15,
        "oracle: 15 Unicode scalars"
    );
    assert_eq!(one_grapheme.len(), 29, "oracle: 1 + 14*2 = 29 bytes");
    assert_eq!(
        one_grapheme.nfc().count(),
        15,
        "oracle: NFC leaves the 15 code points as they are"
    );

    assert!(
        stabilize_passphrase(one_grapheme.as_bytes()).is_ok(),
        "DECLARED LIMIT: 15 code points are accepted even if they are only ONE visible character. \
         If this is ever changed to graphemes, this test MUST fail: then the decision was changed \
         on purpose and not by accident."
    );
}

/// LIMIT: the minimum length says nothing about strength. 15 times `a`, 15 spaces and 15 NUL bytes
/// pass, although they are easy to guess.
///
/// `stabilize_passphrase` applies to every passphrase, also to one that opens something. A NEW one
/// must also pass `passphrase.rs::approve` (list, repetition, sequence), and that is the place for
/// strength. This cell pins the limit: whoever moves such a check here must change it too.
#[test]
fn passphrase_measures_length_not_quality_declared_limit() {
    // (a) 15 equal characters.
    let repeated = "a".repeat(15);
    assert_eq!(repeated.chars().count(), 15, "oracle: 15 characters");
    assert!(
        stabilize_passphrase(repeated.as_bytes()).is_ok(),
        "DECLARED LIMIT: 15 times 'a' passes: the limit stops nonsense and promises NO security"
    );

    // (b) 15 spaces.
    let spaces = " ".repeat(15);
    assert_eq!(spaces.chars().count(), 15, "oracle: 15 characters");
    assert!(
        stabilize_passphrase(spaces.as_bytes()).is_ok(),
        "DECLARED LIMIT: 15 spaces pass"
    );

    // (c) 15 NUL bytes, which are valid UTF-8 (U+0000).
    let nulls = "\0".repeat(15);
    assert_eq!(nulls.chars().count(), 15, "oracle: 15 characters");
    assert_eq!(nulls.len(), 15, "oracle: U+0000 is 1 byte");
    assert!(
        stabilize_passphrase(nulls.as_bytes()).is_ok(),
        "DECLARED LIMIT: 15 NUL bytes pass: they are valid UTF-8"
    );

    // The counterpart: 14 equal characters are refused.
    let too_few = "a".repeat(14);
    assert!(
        matches!(
            stabilize_passphrase(too_few.as_bytes()),
            Err(PassphraseRule::TooShort)
        ),
        "control: at 14 the limit still takes hold: the test measures the LIMIT and not that every \
         check is missing"
    );
}

// -- Lines from stdin: without reading ahead, in a holder that never grows --

/// Gives the steps in order, exactly one byte per call, and then the end. If the reader asks for
/// more than one byte, the cell fails.
struct OneByteReader {
    steps: std::collections::VecDeque<std::io::Result<u8>>,
}

impl OneByteReader {
    fn bytes(bytes: &[u8]) -> Self {
        Self {
            steps: bytes.iter().map(|byte| Ok(*byte)).collect(),
        }
    }

    fn steps(steps: Vec<std::io::Result<u8>>) -> Self {
        Self {
            steps: steps.into(),
        }
    }

    /// What the reader has not taken.
    fn rest(self) -> Vec<u8> {
        self.steps
            .into_iter()
            .map(|step| step.expect("the rest holds bytes only"))
            .collect()
    }
}

impl std::io::Read for OneByteReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        assert_eq!(out.len(), 1, "the line reader asks for exactly one byte");
        match self.steps.pop_front() {
            Some(Ok(byte)) => {
                out[0] = byte;
                Ok(1)
            }
            Some(Err(e)) => Err(e),
            None => Ok(0),
        }
    }
}

/// A line ends at `\n`, at `\r\n` or at the end of the source; every `\r` at its end falls away,
/// and one inside stays.
#[test]
fn a_line_ends_at_lf_crlf_or_the_end_and_loses_trailing_crs() {
    for (input, expected) in [
        (&b"pass-bytes\n"[..], &b"pass-bytes"[..]),
        (b"pass-bytes\r\n", b"pass-bytes"),
        (b"pass-bytes", b"pass-bytes"),
        (b"pass-bytes\r\r\n", b"pass-bytes"),
        (b"pa\rss\n", b"pa\rss"),
        (b"\r\n", b""),
        (b"\n", b""),
        (b"", b""),
    ] {
        let line = read_line_unbuffered(&mut OneByteReader::bytes(input)).expect("a line");
        assert_eq!(&line[..], expected, "input {input:?}");
    }
}

/// An error of the source comes back as `Io`; an interrupted call (`EINTR`) is tried again, and no
/// byte gets lost.
#[test]
fn a_read_error_is_reported_and_an_interrupt_is_retried() {
    let mut interrupted = OneByteReader::steps(vec![
        Ok(b'o'),
        Err(std::io::ErrorKind::Interrupted.into()),
        Ok(b'k'),
        Ok(b'\n'),
    ]);
    assert_eq!(
        &read_line_unbuffered(&mut interrupted).expect("a line")[..],
        b"ok"
    );

    let mut failing = OneByteReader::steps(vec![Ok(b'S'), Err(std::io::Error::other("boom"))]);
    match read_line_unbuffered(&mut failing) {
        Err(LineError::Io(e)) => assert_eq!(e.to_string(), "boom"),
        other => panic!("expected the read error, got {other:?}"),
    }
}

/// Text without a copy: the buffer of the line becomes the buffer of the text. Without valid UTF-8
/// it is `NotUtf8`.
#[test]
fn line_text_takes_the_buffer_over_and_rejects_invalid_utf8() {
    let line = Zeroizing::new(b"z\xc3\xbcrich-\xc3\x9f".to_vec());
    let address = line.as_ptr();
    let text = line_text(line).expect("valid UTF-8");
    assert_eq!(text.as_str(), "z\u{00FC}rich-\u{00DF}");
    assert_eq!(
        text.as_ptr(),
        address,
        "the text keeps the buffer of the line"
    );
    assert!(matches!(
        line_text(Zeroizing::new(b"\xffSECRET".to_vec())),
        Err(LineError::NotUtf8)
    ));
}

/// Line and text are zeroed when dropped.
#[test]
fn line_holders_are_zeroize_on_drop() {
    fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let line = read_line_unbuffered(&mut OneByteReader::bytes(b"x\n")).expect("a line");
    zeroize_on_drop(&line);
    zeroize_on_drop(&line_text(line).expect("text"));
}

/// The buffer of a line never grows, although the line comes in single bytes: a buffer that grew
/// would leave its old block in freed memory, not zeroed. From the start it has room for the
/// longest line and one `\r`.
#[test]
fn a_line_arriving_in_pieces_never_regrows_the_buffer() {
    for len in [0, 1, 300, MAX_STDIN_LINE] {
        let mut input = vec![b'x'; len];
        input.extend_from_slice(b"\r\n");
        let line = read_line_unbuffered(&mut OneByteReader::bytes(&input)).expect("one line");
        assert_eq!(line.len(), len);
        assert_eq!(
            line.capacity(),
            MAX_STDIN_LINE + 1,
            "the buffer keeps its first allocation (line of {len} bytes)"
        );
    }
}

/// Reading one line takes nothing beyond it: the next line stays in the pipe for the next reader.
#[test]
fn reading_one_line_leaves_the_next_line_in_the_pipe() {
    use std::io::{Read, Write};
    let (mut reader, mut writer) = std::io::pipe().expect("pipe");
    writer
        .write_all(b"first-line\nsecond-line\n")
        .expect("write");
    drop(writer);
    let first = read_line_unbuffered(&mut reader).expect("first line");
    assert_eq!(&first[..], b"first-line");
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).expect("rest of the pipe");
    assert_eq!(
        rest, b"second-line\n",
        "the second line is still in the pipe"
    );
}

/// A line above 4 096 bytes is refused and never cut; 4 096 bytes pass, also with `\r\n`. After a
/// refusal the next reader begins at the next line.
#[test]
fn a_line_over_the_limit_is_rejected_not_cut() {
    assert_eq!(MAX_STDIN_LINE, 4096, "the limit of a line");
    for ending in [&b"\n"[..], b"\r\n"] {
        let mut longest = vec![b'x'; 4096];
        longest.extend_from_slice(ending);
        let line = read_line_unbuffered(&mut OneByteReader::bytes(&longest)).expect("4096 bytes");
        assert_eq!(line.len(), 4096);
    }
    for too_long in [4097, 5000] {
        let mut input = vec![b'x'; too_long];
        input.extend_from_slice(b"\nnext\n");
        let mut source = OneByteReader::bytes(&input);
        assert!(
            matches!(read_line_unbuffered(&mut source), Err(LineError::TooLong)),
            "a line of {too_long} bytes is rejected"
        );
        assert_eq!(
            source.rest(),
            b"next\n",
            "the next line stays for the next reader"
        );
    }
}

/// At a terminal a line of 4 094 bytes passes, and one of 4 095 bytes is refused: of any longer
/// line the kernel hands over exactly 4 095 bytes, so this one can have been cut.
#[test]
fn a_terminal_line_at_the_kernel_limit_is_rejected() {
    assert!(
        terminal_line(Zeroizing::new(vec![b'x'; 4094])).is_ok_and(|line| line.len() == 4094),
        "4 094 bytes pass"
    );
    assert!(
        matches!(
            terminal_line(Zeroizing::new(vec![b'x'; 4095])),
            Err(LineError::AtTerminalLimit)
        ),
        "4 095 bytes are refused"
    );
    assert_eq!(
        LineError::AtTerminalLimit.to_string(),
        "line reaches the terminal limit of 4095 bytes and may be cut"
    );
}

/// The same visible passphrase has the same stable form, whether its characters come composed (NFC)
/// or decomposed (NFD). The derivation takes only this form.
#[test]
fn the_same_visible_passphrase_in_nfc_and_nfd_has_one_stable_form() {
    let composed = "our-\u{00C5}ngstr\u{00F6}m-tent";
    let decomposed = "our-A\u{030A}ngstro\u{0308}m-tent";
    assert_ne!(
        composed.as_bytes(),
        decomposed.as_bytes(),
        "FIXTURE: two byte forms of one visible passphrase"
    );
    let from_composed = stabilize_passphrase(composed.as_bytes()).expect("composed");
    let from_decomposed = stabilize_passphrase(decomposed.as_bytes()).expect("decomposed");
    assert_eq!(from_composed.as_bytes(), from_decomposed.as_bytes());
}

/// A passphrase with a code point that Unicode has not assigned is refused: a later version of
/// Unicode could normalize it in another way.
#[test]
fn a_passphrase_with_an_unassigned_code_point_is_rejected() {
    let passphrase = "fifteen-ascii-ok\u{0378}";
    let err = SecretStoreError::PassphraseRejected(
        stabilize_passphrase(passphrase.as_bytes())
            .err()
            .expect("an unassigned code point is rejected"),
    );
    assert_eq!(
        err.to_string(),
        "passphrase contains a code point that Unicode 18.0.0 leaves unassigned"
    );
}

/// The minimum length counts the code points of the normalized form: eight `e` with a combining
/// acute accent are 16 code points, but only eight in NFC.
#[test]
fn the_minimum_length_counts_the_code_points_of_the_normalized_form() {
    let passphrase = "e\u{0301}".repeat(8);
    assert_eq!(
        passphrase.chars().count(),
        16,
        "FIXTURE: 16 code points before the normalization"
    );
    let err = SecretStoreError::PassphraseRejected(
        stabilize_passphrase(passphrase.as_bytes())
            .err()
            .expect("eight characters are too short"),
    );
    assert_eq!(
        err.to_string(),
        "passphrase too short (minimum 15 characters)"
    );
}

/// The maximum length comes first: 4 096 bytes pass, and 4 097 are refused before any other check,
/// also if they are not UTF-8.
#[test]
fn the_gate_rejects_a_passphrase_over_4096_bytes_before_anything_else() {
    assert_eq!(MAX_PASSPHRASE_BYTES, 4096, "the limit of a passphrase");
    assert!(
        stabilize_passphrase(&[b'x'; 4096]).is_ok(),
        "4096 bytes pass"
    );
    for over in [[b'x'; 4097], [0xFF; 4097]] {
        assert!(
            matches!(stabilize_passphrase(&over), Err(PassphraseRule::TooLong)),
            "4097 bytes are too long"
        );
    }
}

/// The maximum length also applies to the stable form: NFC decomposes U+0958 into two code points,
/// and 3 bytes become 6. A stable form passes the same checks again and does not change.
#[test]
fn the_stable_form_obeys_the_limit_of_4096_bytes() {
    use unicode_normalization::UnicodeNormalization;
    assert_eq!(
        "\u{0958}".nfc().collect::<String>().len(),
        6,
        "FIXTURE: NFC turns the 3 bytes of U+0958 into 6"
    );
    let fits = format!("{}abcd", "\u{0958}".repeat(682));
    let stable = stabilize_passphrase(fits.as_bytes()).expect("fits");
    assert_eq!(stable.as_bytes().len(), 4096);
    let again = stabilize_passphrase(stable.as_bytes()).expect("passes again");
    assert_eq!(
        again.as_bytes(),
        stable.as_bytes(),
        "the stable form stays as it is"
    );
    let over = format!("{}abcde", "\u{0958}".repeat(682));
    let rejected = matches!(
        stabilize_passphrase(over.as_bytes()),
        Err(PassphraseRule::TooLong)
    );
    assert!(rejected, "4097 bytes in the stable form are too long");
}

/// Private use (`Co`) is assigned and allowed, checked at both ends of its three ranges; a code
/// point that is not assigned and a noncharacter (`Cn`) are refused. The oracle is
/// `DerivedGeneralCategory` of the UCD 18.0.0.
#[test]
fn private_use_is_accepted_and_unassigned_code_points_are_rejected() {
    const BASE: &str = "fifteen-ascii-ok";
    for accepted in [
        '\u{E000}',
        '\u{F8FF}',
        '\u{F0000}',
        '\u{FFFFD}',
        '\u{100000}',
        '\u{10FFFD}',
        '\u{0377}',
        '\u{037A}',
    ] {
        let passphrase = format!("{BASE}{accepted}");
        assert!(
            stabilize_passphrase(passphrase.as_bytes()).is_ok(),
            "U+{:04X} is accepted",
            u32::from(accepted)
        );
    }
    for rejected in [
        '\u{0378}',
        '\u{0379}',
        '\u{FDD0}',
        '\u{FFFE}',
        '\u{FFFFE}',
        '\u{10FFFE}',
        '\u{10FFFF}',
    ] {
        let passphrase = format!("{BASE}{rejected}");
        assert!(
            matches!(
                stabilize_passphrase(passphrase.as_bytes()),
                Err(PassphraseRule::Unassigned)
            ),
            "U+{:04X} is rejected",
            u32::from(rejected)
        );
    }
}

/// Two combining characters of different classes give one stable form in either order, since both
/// are put into the canonical order.
#[test]
fn combining_marks_in_either_order_give_one_stable_form() {
    use unicode_normalization::UnicodeNormalization;
    let below_then_above = "fifteen-ascii-ok-a\u{0323}\u{0301}";
    let above_then_below = "fifteen-ascii-ok-a\u{0301}\u{0323}";
    let one = stabilize_passphrase(below_then_above.as_bytes()).expect("a stable form");
    let other = stabilize_passphrase(above_then_below.as_bytes()).expect("a stable form");
    assert_eq!(one.as_bytes(), other.as_bytes());
    assert_eq!(
        one.as_bytes(),
        below_then_above.nfc().collect::<String>().as_bytes(),
        "oracle: the second implementation"
    );
}

/// A character of the same class in between blocks the composition: `a` with U+0305 and U+0300
/// stays as it is, although `a` with U+0300 alone becomes U+00E0.
#[test]
fn a_mark_of_the_same_class_in_between_blocks_the_composition() {
    use unicode_normalization::UnicodeNormalization;
    let blocked = "fifteen-ascii-ok-a\u{0305}\u{0300}";
    let stable = stabilize_passphrase(blocked.as_bytes()).expect("a stable form");
    assert_eq!(
        stable.as_bytes(),
        blocked.as_bytes(),
        "the grave stays apart"
    );
    assert_eq!(
        stable.as_bytes(),
        blocked.nfc().collect::<String>().as_bytes(),
        "oracle: the second implementation"
    );
}

/// The stable form is composed: U+0041 U+030A and U+212B ANGSTROM SIGN both become U+00C5 (UAX #15,
/// on singletons), and U+00C5 stays.
#[test]
fn the_stable_form_is_composed() {
    let composed = "fifteen-ascii-ok-\u{00C5}";
    for input in [
        "fifteen-ascii-ok-A\u{030A}",
        "fifteen-ascii-ok-\u{212B}",
        composed,
    ] {
        let stable = stabilize_passphrase(input.as_bytes()).expect("a stable form");
        assert_eq!(stable.as_bytes(), composed.as_bytes(), "{input:?}");
    }
}

/// Both holders of the normalization have exactly the right size: the decomposition holds as many
/// characters as NFD gives, the output as many bytes as NFC needs.
///
/// FIXTURE TRAP: for the first input (16 characters, 16 bytes) a holder that grows would also end
/// at exactly the right size; only the second one (19 characters, 23 bytes) tells them apart.
#[test]
fn the_holders_of_the_normalization_are_sized_exactly() {
    use unicode_normalization::UnicodeNormalization;
    for text in [
        "fifteen-ascii-ok".to_string(),
        "\u{1E69}\u{00C5}\u{D4DB}\u{0958}-and-more".to_string(),
        "e\u{0301}".repeat(8),
    ] {
        let chars = nfc_chars(&text);
        assert_eq!(chars.capacity(), text.nfd().count(), "{text:?}");
        let bytes = utf8_bytes(&chars);
        assert_eq!(
            bytes.capacity(),
            text.nfc().collect::<String>().len(),
            "{text:?}"
        );
    }
}

/// For every single code point our NFC gives what the second implementation gives.
#[test]
fn nfc_of_every_single_code_point_matches_the_second_implementation() {
    use unicode_normalization::UnicodeNormalization;
    for c in (0..=0x10_FFFF_u32).filter_map(char::from_u32) {
        let text = c.to_string();
        assert_eq!(
            nfc_chars(&text).to_vec(),
            text.nfc().collect::<Vec<char>>(),
            "U+{:04X}",
            u32::from(c)
        );
    }
}

/// Without a free descriptor the copy of fd 0 fails: that is an error of reading, and nothing is
/// read past the copy.
#[test]
fn a_failing_copy_of_fd_0_is_a_read_error() {
    let (copy, line) = crate::test_support::with_no_free_descriptor(|| {
        (stdin_unbuffered().map(drop), read_stdin_line())
    });
    let refused = copy
        .expect_err("no descriptor is free for the copy")
        .raw_os_error();
    assert_eq!(refused, Some(libc::EINVAL));
    assert!(
        matches!(&line, Err(LineError::Io(e)) if e.raw_os_error() == refused),
        "the line is a read error: {line:?}"
    );
}

/// A passphrase from the pipe comes back in its stable form: decomposed characters are composed.
#[test]
fn a_passphrase_from_the_pipe_comes_back_in_its_stable_form() {
    let read = crate::test_support::with_stdin(b"fifteen-ascii-ok-A\xcc\x8a\n", || {
        read_passphrase_prompted("Passphrase: ")
    });
    assert_eq!(
        read.expect("a passphrase").as_bytes(),
        "fifteen-ascii-ok-\u{00C5}".as_bytes()
    );
}

/// Every line from stdin is read through its own copy of fd 0, which is closed with the line: after
/// a thousand lines no more descriptors are open than before.
#[test]
fn reading_many_lines_leaves_no_descriptor_open() {
    fn open_descriptors() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("FIXTURE: /proc/self/fd")
            .count()
    }
    let input = "line\n".repeat(1000);
    let (before, after) = crate::test_support::with_stdin(input.as_bytes(), || {
        let before = open_descriptors();
        for _ in 0..1000 {
            let line = read_stdin_line().expect("a line");
            assert_eq!(&line[..], b"line");
        }
        (before, open_descriptors())
    });
    assert_eq!(after, before, "every copy of fd 0 is closed again");
}
