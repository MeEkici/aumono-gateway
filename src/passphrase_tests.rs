//! Cells of `passphrase.rs`: the list, and the check of a new passphrase with its reasons.

use super::*;

/// The stable form of `text`.
fn stable(text: &str) -> StablePassphrase {
    crate::secret_store::stabilize_passphrase(text.as_bytes())
        .expect("fixture: the text passes every rule of the stable form")
}

/// Why [`approve`] refuses the passphrase `text`; `None` if it is accepted.
fn refusal(text: &str) -> Option<Weakness> {
    approve(stable(text)).err()
}

/// The list is `100k-most-used-passwords-NCSC.txt` from SecLists, byte for byte: 835 538 bytes (its
/// size in the tree of the source) with the SHA-256 that `openssl dgst -sha256` gives; 99 840 lines
/// (`git grep -c`) without a carriage return; four lines have the same entries as in the source.
#[test]
fn the_list_is_the_file_of_the_ncsc_from_seclists() {
    use sha2::{Digest, Sha256};
    assert_eq!(LIST.len(), 835_538);
    assert_eq!(
        crate::release::hex_encode(&Sha256::digest(LIST.as_bytes())),
        "c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0"
    );
    assert!(!LIST.contains('\r'), "no carriage return");
    let entries: Vec<&str> = LIST.lines().collect();
    assert_eq!(entries.len(), 99_840);
    for (line, entry) in [
        (1_088, "PolniyPizdec0211"),
        (19_922, "manchesterunited"),
        (25_248, "пїЅпїЅпїЅпїЅпїЅпїЅ@mail.ru"),
        (98_916, "DRM199019902323"),
    ] {
        assert_eq!(entries[line - 1], entry, "line {line}");
    }
}

/// 331 entries have 15 characters or more (`git grep -c -E "^.{15,}$"`, counted in characters), and
/// one of them is outside ASCII. Each is in NFC (by `nfc()` of the crate), so comparing it byte for
/// byte with the stable form is right.
#[test]
fn the_long_entries_of_the_list_are_counted_and_in_nfc() {
    use unicode_normalization::UnicodeNormalization;
    let long: Vec<&str> = LIST
        .lines()
        .filter(|entry| entry.chars().count() >= 15)
        .collect();
    assert_eq!(long.len(), 331);
    let outside_ascii: Vec<&str> = long
        .iter()
        .copied()
        .filter(|entry| !entry.is_ascii())
        .collect();
    assert_eq!(outside_ascii, ["пїЅпїЅпїЅпїЅпїЅпїЅ@mail.ru"]);
    for entry in long {
        assert!(entry.nfc().eq(entry.chars()), "{entry:?} is in NFC");
    }
}

/// An entry of the list is refused, whatever the case of its ASCII letters; the entry outside ASCII
/// is refused as it stands. The list comes first: an entry that is a pattern as well is called
/// "commonly used".
#[test]
fn a_listed_entry_is_refused_as_commonly_used_in_any_ascii_case() {
    for text in [
        "manchesterunited",
        "ManchesterUnited",
        "MANCHESTERUNITED",
        "пїЅпїЅпїЅпїЅпїЅпїЅ@mail.ru",
        "passwordpassword",
        "123456789012345",
    ] {
        assert_eq!(refusal(text), Some(Weakness::CommonlyUsed), "{text}");
    }
}

/// A part never counts: a passphrase that only contains an entry or a pattern is accepted, and so
/// is one that differs from an entry in a single character.
#[test]
fn a_part_never_counts() {
    for text in [
        "manchesterunited forever",
        "my manchesterunited",
        "manchesterunitex",
        "abcdefghijklmno!",
        "abcabcabcabcabc1",
    ] {
        assert_eq!(refusal(text), None, "{text}");
    }
}

/// A pure repetition is refused, also one that is cut off at the end. The period goes up to half
/// the length: 16 characters with the period 8 are a repetition, 15 with the period 8 are not.
/// Characters outside ASCII count like those in it.
#[test]
fn a_pure_repetition_is_refused_up_to_half_the_length() {
    for text in [
        "zzzzzzzzzzzzzzz",
        "abababababababab",
        "abcabcabcabcabcab",
        "abcdefghabcdefgh",
        "äöäöäöäöäöäöäöäö",
    ] {
        assert_eq!(refusal(text), Some(Weakness::Pattern), "{text}");
    }
    for text in ["abcdefghabcdefg", "abababababababac"] {
        assert_eq!(refusal(text), None, "{text}");
    }
}

/// A pure sequence is refused, up and down, and digits go round (0 comes after 9, and downwards 9
/// comes after 0); a single character out of order or outside ASCII breaks it.
#[test]
fn a_pure_sequence_is_refused_up_and_down_and_digits_cyclic() {
    for text in [
        "abcdefghijklmno",
        "ABCDEFGHIJKLMNO",
        "onmlkjihgfedcba",
        "234567890123456",
        "654321098765432",
    ] {
        assert_eq!(refusal(text), Some(Weakness::Pattern), "{text}");
    }
    for text in ["abcdefghijklmnp", "abcdefghijklmnö", "234567890123457"] {
        assert_eq!(refusal(text), None, "{text}");
    }
}

/// An ordinary passphrase is approved and keeps its stable form.
#[test]
fn an_ordinary_passphrase_is_approved_unchanged() {
    let text = "My old cat likes to eat blue tomatoes";
    let approved = approve(stable(text)).expect("an ordinary passphrase is approved");
    assert_eq!(approved.stable().as_bytes(), text.as_bytes());
}

/// The reasons never show the input.
#[test]
fn each_weakness_names_only_its_reason() {
    assert_eq!(
        Weakness::CommonlyUsed.to_string(),
        "weak passphrase - commonly used"
    );
    assert_eq!(Weakness::Pattern.to_string(), "weak passphrase");
}
