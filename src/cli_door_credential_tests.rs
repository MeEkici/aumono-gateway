//! The token, the Basic value and the check value of the door: each character from its random byte,
//! the encoder against RFC 4648, the check value for each port against values computed outside the
//! program, and the buffers with the token, which never grow.
//! Included via `#[path]` in `cli_door_tests.rs` (`mod credential`). ⛔ PATH TRAP: `super::` is
//! `cli_provider::door::tests` here; the program comes through its import.

use super::*;

/// Expected values computed outside the program (Python `hashlib`) for the token from the bytes
/// `(i * 7) as u8`: its check value at port 18080 and at port 18081, which is the SHA-256 of
/// `<port>:<Basic value>`, and the SHA-256 of the Basic value alone.
const CHECK_AT_18080: &str = "b0d8382a158ead229003dd0b01582aec5f24baa9b9290850eb301fdc52f0a4f1";
const CHECK_AT_18081: &str = "9ac3d09a5dc3ead98a380d8736a7ac0f30fa45c425826d1c682793ea6ff30bb5";
const CHECK_WITHOUT_PORT: &str = "a62ac7898479ed2f173f2da90c028f0ef9b64e065fecc1af5521b9e857b89e3c";

/// The encoder of the cells gives the values from RFC 4648 §10; without this check, it could not be
/// used to judge the encoder of the program.
#[test]
fn the_reference_encoder_meets_rfc_4648_section_10() {
    for (input, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(
            crate::test_support::reference_base64(input.as_bytes()),
            encoded,
            "BASE64(\"{input}\")"
        );
    }
}

/// Each character of the token is the base64url character (RFC 4648 §5) of the low 6 bits of its
/// random byte: on both sides of each limit of the mask, and over the first and the last 43
/// characters of the alphabet, together all 64.
#[test]
fn a_token_letter_is_the_base64url_letter_of_the_low_six_bits_of_its_byte() {
    for (byte, letter) in [
        (0x00, "A"),
        (0x1f, "f"),
        (0x20, "g"),
        (0x3f, "_"),
        (0x40, "A"),
        (0xff, "_"),
    ] {
        let token = super::DoorToken::from_random(&[byte; super::TOKEN_LEN]);
        assert_eq!(
            symbols(&token),
            letter.repeat(super::TOKEN_LEN),
            "byte {byte:#04x}"
        );
    }
    let first: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| i as u8);
    assert_eq!(
        symbols(&super::DoorToken::from_random(&first)),
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
    );
    let ascending: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| 21 + i as u8);
    assert_eq!(
        symbols(&super::DoorToken::from_random(&ascending)),
        "VWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    );
}

/// The encoder of the Basic value gives the values of RFC 4648 §10 and the standard alphabet (§4)
/// character by character; for every byte at every place of a group it agrees with the encoder of
/// the cells.
/// Fixture: the 48 bytes hold the groups of six bits from 0 to 63 in order; four of them, a, b, c
/// and d, give the bytes 4a + b/16, 16(b mod 16) + c/4 and 64(c mod 4) + d.
#[test]
fn the_basic_encoder_meets_rfc_4648_and_its_whole_alphabet() {
    assert_eq!(super::base64_whole_groups(b"foo"), "Zm9v");
    assert_eq!(super::base64_whole_groups(b"foobar"), "Zm9vYmFy");
    const SEXTETS_0_TO_63: [u8; 48] = [
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93,
        0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7,
        0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb,
        0xf3, 0xdf, 0xbf,
    ];
    const STANDARD: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert_eq!(super::base64_whole_groups(&SEXTETS_0_TO_63), STANDARD);
    assert_eq!(
        crate::test_support::reference_base64(&SEXTETS_0_TO_63),
        STANDARD
    );
    for byte in 0..=u8::MAX {
        for group in [[byte, 0, 0], [0, byte, 0], [0, 0, byte]] {
            assert_eq!(
                super::base64_whole_groups(&group),
                crate::test_support::reference_base64(&group),
                "{group:?}"
            );
        }
    }
}

/// The check value is the SHA-256 in lower case hex of `<port>:<Basic value>`: the port in decimal
/// as in the proxy setting, and the Basic value of the credential `gateway:<token>`, which has 51
/// bytes and gives 68 characters without padding. The cell computes it with the encoder of the
/// cells and compares it with the values from outside the program; a different port or a different
/// character in the token gives a different value. In the proxy setting the credential is in front
/// of the address of the door.
#[test]
fn the_check_value_is_the_sha256_of_the_port_and_the_basic_value_of_the_login() {
    let random: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| (i * 7) as u8);
    let token = super::DoorToken::from_random(&random);
    assert_eq!(
        symbols(&token),
        "AHOVcjqx4_GNUbipw3-FMTahov29ELSZgnu18DKRYfm",
        "fixture: the token of the oracle"
    );
    let login = format!("gateway:{}", symbols(&token));
    let basic = crate::test_support::reference_base64(login.as_bytes());
    assert_eq!((login.len(), basic.len()), (51, 68), "{basic}");
    assert!(!basic.contains('='), "{basic}");
    assert_eq!(
        token.check_value(port()),
        CHECK_AT_18080,
        "the oracle at port 18080"
    );
    let at_18081 = std::num::NonZeroU16::new(18081).expect("fixture: a port");
    assert_eq!(
        token.check_value(at_18081),
        CHECK_AT_18081,
        "the oracle at port 18081"
    );
    assert_eq!(
        token.check_value(port()),
        sha256_hex(format!("18080:{basic}").as_bytes())
    );

    let mut other = random;
    other[super::TOKEN_LEN - 1] ^= 1;
    assert_ne!(
        super::DoorToken::from_random(&other).check_value(port()),
        token.check_value(port())
    );

    assert_eq!(
        token.proxy_setting(port()).as_str(),
        format!("HTTPS_PROXY=http://{login}@127.0.0.1:18080")
    );
}

/// A stored setting belongs to the door only with its own port and the check value for it, the
/// SHA-256 of `<port>:<Basic value>`, with hex in upper or lower case. The value without a port,
/// the value of another port and another port do not belong to it.
#[test]
fn a_stored_setting_belongs_to_the_door_only_with_the_check_value_of_its_port() {
    let random: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| (i * 7) as u8);
    let setting = super::DoorToken::from_random(&random).proxy_setting(port());
    let stored = super::StoredSetting::parse(&super::setting_file_bytes(&setting))
        .expect("fixture: the stored setting of this token parses");
    assert!(
        stored.belongs_to(port(), CHECK_AT_18080),
        "its port and its value"
    );
    assert!(
        stored.belongs_to(port(), &CHECK_AT_18080.to_ascii_uppercase()),
        "upper case"
    );
    assert!(
        !stored.belongs_to(port(), CHECK_WITHOUT_PORT),
        "the value without a port"
    );
    assert!(
        !stored.belongs_to(port(), CHECK_AT_18081),
        "the value of another port"
    );
    let other = std::num::NonZeroU16::new(18081).expect("fixture: a port");
    assert!(
        !stored.belongs_to(other, CHECK_AT_18080),
        "another port, with the value of its own"
    );
    assert!(
        !stored.belongs_to(other, CHECK_AT_18081),
        "another port, with the value of that port"
    );
}

/// The proxy setting is built in a buffer that has its exact size from the beginning: its capacity
/// is the length of the setting, so it never grew.
#[test]
fn the_proxy_setting_fills_a_buffer_sized_in_advance() {
    let random: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| (i * 7) as u8);
    let setting = super::DoorToken::from_random(&random).proxy_setting(port());
    assert_eq!(setting.capacity(), setting.len(), "{}", setting.as_str());
}

/// The Basic value is built in a buffer that has its exact size from the beginning: its capacity is
/// the length of the value, so it never grew, for the credential and for the smallest group.
#[test]
fn the_basic_value_fills_a_buffer_sized_in_advance() {
    let login = super::base64_whole_groups(&[0u8; super::LOGIN_LEN]);
    assert_eq!(login.capacity(), login.len(), "{login}");
    let group = super::base64_whole_groups(b"foo");
    assert_eq!(group.capacity(), group.len(), "{group}");
}

/// The bytes of the stored setting are built in a buffer that has its exact size from the
/// beginning: its capacity is their length, so it never grew.
#[test]
fn the_stored_setting_fills_a_buffer_sized_in_advance() {
    let random: [u8; super::TOKEN_LEN] = std::array::from_fn(|i| (i * 7) as u8);
    let setting = super::DoorToken::from_random(&random).proxy_setting(port());
    let bytes = super::setting_file_bytes(&setting);
    assert_eq!(bytes.capacity(), bytes.len());
}
