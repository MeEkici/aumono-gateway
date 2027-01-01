//! The tests of `release`, included via `#[path]` in `release.rs` (`mod tests`; `super::` =
//! `release`).

use super::*;

fn create_test_binary(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("test_binary");
    std::fs::write(&path, b"this is a test binary content").unwrap();
    path
}

/// Two calls on the same file give the same hash, so nothing stays from the first: no shared
/// hasher, no offset in the file, no rest in the buffer. The cell with the known answer calls only
/// once and cannot see that.
///
/// ⛔ Keep the second file: a function that always returns the same 64 characters would satisfy
/// every other assert here.
// §I-40:binary-chunked
#[test]
fn binary_sha256_deterministic() {
    let dir = crate::test_support::tempdir().unwrap();
    let bin = create_test_binary(dir.path());

    // (1) Nothing stays between the calls.
    let h1 = binary_sha256(&bin).unwrap();
    let h2 = binary_sha256(&bin).unwrap();
    assert_eq!(h1, h2, "repeated hashing must not depend on prior state");

    // (2) A constant fails here.
    let other = dir.path().join("other_binary");
    std::fs::write(&other, b"this is a test binary contenT").unwrap();
    let h3 = binary_sha256(&other).unwrap();
    assert_ne!(
        h1, h3,
        "inputs differing in one byte must not share a digest"
    );

    // (3) The form: 64 characters, all of them hex.
    assert_eq!(h1.len(), 64, "sha256 hex digest is 64 chars");
    assert!(
        h1.chars().all(|c| c.is_ascii_hexdigit()),
        "digest must be hex, got: {h1}"
    );
}

#[test]
fn binary_sha256_known_answer_nist() {
    // An external oracle: the vector "abc" of FIPS 180-4, also computed with sha256sum. It catches
    // a hash that is wrong in the same way every time.
    //
    // LIMIT: a known answer pins ONE point. A function that always returns this one value would
    // pass; `binary_sha256_deterministic` catches that with its two inputs.
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("abc_binary");
    std::fs::write(&path, b"abc").unwrap();
    assert_eq!(
        binary_sha256(&path).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// The ways of the crypto crates for special instructions of a CPU, each as a name in the symbols
/// of a program: `aes` with VAES and with AES-NI, `sha2` with SHA-NI and with AVX2, `polyval` with
/// CLMUL, `curve25519-dalek` with AVX2.
const CPU_SPECIFIC_PATHS: [&str; 6] = [
    "x86_vaes",
    "x86_aes",
    "x86_sha",
    "x86_avx2",
    "7polyval7backend10intrinsics",
    "7backend6vector",
];

/// The secret store, the chain and the signatures compute the same way on every CPU: the program
/// carries none of [`CPU_SPECIFIC_PATHS`]. That also catches a new version of a crate that renames
/// its switch; the check in `lib.rs` sees only that the switch is set.
///
/// Fixture trap: a program without symbols would carry none of the names, so the name of the
/// software way of `aes` must be there first.
#[test]
fn the_program_carries_no_cpu_specific_crypto() {
    let program = std::fs::read(crate::cli::test_helpers::gateway_bin()).expect("the program");
    let program = String::from_utf8_lossy(&program);
    assert!(
        program.contains("fixslice"),
        "fixture: the program carries its symbols"
    );
    let found: Vec<&str> = CPU_SPECIFIC_PATHS
        .into_iter()
        .filter(|path| program.contains(path))
        .collect();
    assert!(found.is_empty(), "paths of a special CPU: {found:?}");
}

// -- What hex_decode refuses --

/// An odd length is refused before any digit is looked at, also with characters that are no hex
/// digit.
#[test]
fn hex_decode_odd_length_fails() {
    let err = hex_decode("abc").unwrap_err();
    assert_eq!(err, "odd-length hex string");
    assert_eq!(hex_decode("zzz").unwrap_err(), "odd-length hex string");
}

#[test]
fn hex_decode_invalid_char_fails() {
    let err = hex_decode("zzzz").unwrap_err();
    assert_eq!(err, "invalid hex character");
}

#[test]
fn hex_decode_non_ascii_fails() {
    // The text is 3 bytes long in UTF-8 (0xc3 0xa4 0x35), an odd length: the check for ASCII comes
    // before that for the length.
    let err = hex_decode("ä5").unwrap_err();
    assert_eq!(err, "non-ASCII character in hex string");
}

#[test]
fn hex_roundtrip() {
    let data = vec![0x00, 0x01, 0xff, 0xab, 0xcd];
    let encoded = hex_encode(&data);
    assert_eq!(encoded, "0001ffabcd");
    let decoded = hex_decode(&encoded).unwrap();
    assert_eq!(decoded, data);
}

/// `hex_digit` agrees with `char::to_digit(16)` for every byte. The table `HEX_DIGITS` is in lower
/// case, and `hex_digit` leads each of its digits back to its place.
#[test]
fn hex_digit_matches_to_digit_and_inverts_the_table() {
    for byte in u8::MIN..=u8::MAX {
        let expected = char::from(byte)
            .to_digit(16)
            .map(|value| u8::try_from(value).expect("a hex digit is below 16"));
        assert_eq!(hex_digit(byte), expected, "{byte:#04x}");
    }
    for (value, &digit) in HEX_DIGITS.iter().enumerate() {
        assert_eq!(hex_digit(digit).map(usize::from), Some(value));
        assert!(!digit.is_ascii_uppercase(), "{digit:#04x}");
    }
}

/// `hex_pair` needs both digits, the high one first, and takes upper and lower case.
#[test]
fn hex_pair_needs_both_digits() {
    assert_eq!(hex_pair(b"a5"), Some(0xA5));
    assert_eq!(hex_pair(b"fF"), Some(0xFF));
    assert_eq!(hex_pair(b"g0"), None);
    assert_eq!(hex_pair(b"0g"), None);
}

// -- A file that is not there --

#[test]
fn binary_sha256_file_not_found() {
    let err = binary_sha256(Path::new("/nonexistent/binary")).unwrap_err();
    let cause = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert!(
        matches!(&err, ReleaseError::IoError(s) if *s == format!("read failed: {cause}")),
        "{err:?}"
    );
}

// -- Property tests --
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        // Any bytes survive the way through hex and back. Any TEXT as input of `hex_decode`:
        // `audit_tests.rs::fuzz_hex_to_bytes_invariant`.
        #[test]
        fn prop_hex_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..128)) {
            let encoded = hex_encode(&data);
            let decoded = hex_decode(&encoded).expect("hex_decode must succeed on hex_encode output");
            prop_assert_eq!(&data, &decoded, "hex roundtrip mismatch");
            // Two characters for each byte.
            prop_assert_eq!(encoded.len(), data.len() * 2);
            // Only hex digits in lower case.
            prop_assert!(encoded.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "hex_encode produced non-lowercase-hex: {encoded}");
        }
    }
}

// -- I-40: `binary_sha256` reads in chunks --

/// An empty file is valid and is not refused: it gives the hash of the empty input. The loop does
/// not run then, so `binary_sha256_known_answer_nist` checks what it adds up.
#[test]
fn i40_empty_file_yields_known_empty_digest() {
    let dir = crate::test_support::tempdir().unwrap();
    let empty = dir.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    assert_eq!(
        binary_sha256(&empty).unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "SHA-256 of the empty input (I-43 struck: empty is valid, not rejected)"
    );
}

/// A file over several chunks gives the same hash as one computed in ONE piece. The expected value
/// goes that second way on purpose, not through the loop.
#[test]
fn i40_multi_chunk_matches_single_shot() {
    use sha2::{Digest, Sha256};
    let dir = crate::test_support::tempdir().unwrap();
    let p = dir.path().join("multi");
    // The bytes differ: with equal bytes chunks in the wrong order would go unnoticed.
    let data: Vec<u8> = (0..(BINARY_CHUNK_SIZE * 3 + 12345))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&p, &data).unwrap();

    let mut single = Sha256::new();
    single.update(&data);
    let expected = hex_encode(&single.finalize());

    assert_eq!(
        binary_sha256(&p).unwrap(),
        expected,
        "chunked hash must equal single-shot hash over >3 chunks"
    );
}

/// The edge of a chunk: exactly full, one byte less, one byte more. An error of one in the last
/// chunk shows here.
#[test]
fn i40_chunk_boundary_sizes_hash_correctly() {
    use sha2::{Digest, Sha256};
    let dir = crate::test_support::tempdir().unwrap();
    for (label, len) in [
        ("chunk-1", BINARY_CHUNK_SIZE - 1),
        ("chunk", BINARY_CHUNK_SIZE),
        ("chunk+1", BINARY_CHUNK_SIZE + 1),
    ] {
        let p = dir.path().join(label);
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let mut single = Sha256::new();
        single.update(&data);
        assert_eq!(
            binary_sha256(&p).unwrap(),
            hex_encode(&single.finalize()),
            "boundary case {label} ({len} bytes) must hash correctly"
        );
    }
}

/// Beyond the bound the read ends with an error, so a stream without an end cannot hold up the
/// start. Exactly AT the bound it still succeeds. The cell hands in a small bound instead of 1 GiB.
#[test]
fn i40_bound_terminates_endless_stream_and_is_inclusive() {
    let dir = crate::test_support::tempdir().unwrap();

    let at = dir.path().join("at_bound");
    std::fs::write(&at, vec![0xAAu8; 100]).unwrap();
    assert_eq!(
        binary_sha256_bounded(&at, 100)
            .expect("exactly at the bound must pass")
            .len(),
        64,
        "a file of exactly max_bytes must still be hashed"
    );

    let over = dir.path().join("over_bound");
    std::fs::write(&over, vec![0xAAu8; 101]).unwrap();
    let err = binary_sha256_bounded(&over, 100).unwrap_err();
    assert!(
        matches!(&err, ReleaseError::IoError(s) if s == "binary exceeds 100 bytes - refusing to hash further"),
        "beyond the bound the read must abort with a distinct, sanitizer-safe message, got: {err:?}"
    );
}

// -- LIMIT: no cell proves that the memory stays bounded --
//
// I-40 says that the memory does not grow with the file. No cell here checks that reliably:
//   - the memory of the process before and after: the buffer is freed by the second measurement;
//   - its peak (VmHWM): it belongs to the whole process, and a cell next to it can raise it first;
//   - the value of BINARY_CHUNK_SIZE: it says nothing about what is allocated;
//   - the number of reads: counting them would take a hook in the program;
//   - a process of its own: no command hashes a file one names; `cli_boot.rs::check_self_integrity`
//     hashes the program itself.
//
// Only the code shows it: the buffer is `vec![0u8; BINARY_CHUNK_SIZE]`, whatever the size of the
// file. The cells above show that the hash is right, not how much memory it takes.
