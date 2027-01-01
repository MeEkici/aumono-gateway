//! The session token: its forms in the header, how it is made, and that no copy of it stays in
//! freed memory.
//! Included via `#[path]` in `wire_tests.rs` (`mod session_token`). ⛔ PATH TRAP: `super::` is
//! `wire::tests` here, NOT `wire`.

use super::*;

/// Valid forms (RFC 6750 §2.1, RFC 9110 §11.1): the scheme and the hex in upper or lower case, and
/// spaces around the token. The parser accepts the header for EVERY route.
#[test]
fn head_bearer_valid_forms_decode_to_the_token() {
    let upper = TOKEN_HEX.to_ascii_uppercase();
    let forms: [(&str, String); 5] = [
        (
            "POST /admin/kill-switch/release HTTP/1.1",
            format!("Authorization: Bearer {TOKEN_HEX}"),
        ),
        (
            "POST /admin/kill-switch/release HTTP/1.1",
            format!("authorization: bearer {upper}"),
        ),
        (
            "POST /admin/kill-switch/release HTTP/1.1",
            format!("Authorization: BEARER {TOKEN_HEX}"),
        ),
        (
            "POST /admin/kill-switch/release HTTP/1.1",
            format!("Authorization:   Bearer   {TOKEN_HEX}   "),
        ),
        (
            "GET /status HTTP/1.1",
            format!("Authorization: Bearer {TOKEN_HEX}"),
        ),
    ];
    for (line, auth) in forms {
        let buf = head(&[line, "Host: gateway", &auth]);
        let (h, _) = complete(&buf);
        let got = h.bearer.expect("bearer parsed");
        assert!(
            got.ct_eq(&SessionToken::from_bytes(token_bytes())),
            "{auth:?}"
        );
    }
}

/// Any other form is `HeadInvalid("authorization")`: 62, 63, 65 or 66 characters, no hex, another
/// scheme, no token, a tab for the space, a byte that is not UTF-8, two headers.
#[test]
fn head_bearer_malformed_forms_are_rejected() {
    let hex62 = &TOKEN_HEX[..62];
    let hex63 = &TOKEN_HEX[..63];
    let hex65 = format!("{TOKEN_HEX}a");
    let hex66 = format!("{TOKEN_HEX}ab");
    let non_hex = format!("{}g", &TOKEN_HEX[..63]);
    let forms: [String; 13] = [
        format!("Authorization: Bearer {hex62}"),
        format!("Authorization: Bearer {hex63}"),
        format!("Authorization: Bearer {hex65}"),
        format!("Authorization: Bearer {hex66}"),
        format!("Authorization: Bearer {non_hex}"),
        format!("Authorization: Basic {TOKEN_HEX}"),
        format!("Authorization: Token {TOKEN_HEX}"),
        String::from("Authorization: Bearer"),
        String::from("Authorization: Bearer "),
        format!("Authorization: Bearer\t{TOKEN_HEX}"),
        format!("Authorization: {TOKEN_HEX}"),
        // Exactly 7 bytes, but not `Bearer `.
        String::from("Authorization: BearerX"),
        // The seventh byte must be the space.
        format!("Authorization: BearerX{TOKEN_HEX}"),
    ];
    for auth in forms {
        let buf = head(&["GET /status HTTP/1.1", "Host: gateway", &auth]);
        assert!(
            matches!(err_of(&buf), WireError::HeadInvalid("authorization")),
            "{auth:?} must be rejected"
        );
    }
    // A byte that is not UTF-8, built by hand since `head` only takes &str.
    let mut raw = b"GET /status HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer ".to_vec();
    raw.extend_from_slice(&TOKEN_HEX.as_bytes()[..63]);
    raw.push(0xff);
    raw.extend_from_slice(b"\r\n\r\n");
    assert!(matches!(
        err_of(&raw),
        WireError::HeadInvalid("authorization")
    ));
    // `Authorization` twice, also with the same value.
    let twice = format!("Authorization: Bearer {TOKEN_HEX}");
    let buf = head(&["GET /status HTTP/1.1", "Host: gateway", &twice, &twice]);
    assert!(matches!(
        err_of(&buf),
        WireError::HeadInvalid("authorization")
    ));
}

/// The session is a second protocol next to the tunnel, in upper or lower case; another version of
/// it is refused. Which route can have it is decided later.
#[test]
fn head_session_upgrade_is_parsed_as_its_own_kind() {
    let unlock = head(&[
        "POST /admin/session/unlock HTTP/1.1",
        "Host: gateway",
        "Content-Length: 3",
        "Upgrade: aumono-session/1",
        "Connection: upgrade",
    ]);
    assert_eq!(complete(&unlock).0.upgrade, Some(UpgradeKind::Session));
    let shouted = head(&[
        "GET /status HTTP/1.1",
        "Host: gateway",
        "UPGRADE: AUMONO-SESSION/1",
        "Connection: keep-alive, Upgrade",
    ]);
    assert_eq!(complete(&shouted).0.upgrade, Some(UpgradeKind::Session));
    let foreign_version = head(&[
        "POST /admin/session/unlock HTTP/1.1",
        "Host: gateway",
        "Content-Length: 3",
        "Upgrade: aumono-session/2",
        "Connection: upgrade",
    ]);
    assert!(matches!(
        err_of(&foreign_version),
        WireError::UpgradeInvalid("protocol")
    ));
}

/// `to_hex` gives 64 characters of hex in lower case, in a buffer of exactly that length.
/// `generate` gives another token each time.
#[test]
fn session_token_hex_form_and_generation() {
    let token = SessionToken::from_bytes(token_bytes());
    assert_eq!(token.to_hex().as_str(), TOKEN_HEX);
    assert_eq!(token.to_hex().capacity(), 2 * SESSION_TOKEN_LEN);
    assert!(token.ct_eq(&SessionToken::from_bytes(token_bytes())));
    let mut other = token_bytes();
    other[31] ^= 0x01;
    assert!(!token.ct_eq(&SessionToken::from_bytes(other)));
    let os = crate::secret_store::RandomSource::os();
    let a = SessionToken::generate(os).expect("the os random source");
    let b = SessionToken::generate(os).expect("the os random source");
    assert_eq!(a.to_hex().len(), 2 * SESSION_TOKEN_LEN);
    assert!(a.to_hex().bytes().all(|c| c.is_ascii_hexdigit()));
    assert!(!a.ct_eq(&b));
    assert_eq!(format!("{token:?}"), "SessionToken(..)");
}

/// The token of the cells that look for leaks: bytes that are nowhere else in the memory.
static LEAK_TOKEN: [u8; SESSION_TOKEN_LEN] = [
    0xa7, 0x3c, 0x5e, 0x91, 0xd2, 0x48, 0x0b, 0xf6, 0x13, 0x7e, 0xc9, 0x25, 0x6a, 0xb4, 0x0f, 0x83,
    0x5d, 0xe1, 0x37, 0x9c, 0x42, 0xfa, 0x08, 0x6b, 0xd5, 0x21, 0x9e, 0x74, 0xc0, 0x3b, 0x86, 0x5f,
];
const LEAK_TOKEN_HEX: &str = "a73c5e91d2480bf6137ec9256ab40f835de1379c42fa086bd5219e74c03b865f";

/// I-8: `to_hex` frees no memory with the token that is not zeroed.
#[test]
fn to_hex_leaves_no_copy_of_the_token_behind() {
    let token = SessionToken::from_bytes(LEAK_TOKEN);
    assert_eq!(
        token.to_hex().as_str(),
        LEAK_TOKEN_HEX,
        "fixture: the hex is the form of the token"
    );
    let watch = crate::test_support::LeakWatch::start(&LEAK_TOKEN_HEX.as_bytes()[..8]);
    drop(token.to_hex());
    assert_eq!(watch.finish(), 0);
}

/// I-8: reading the header `Authorization` frees no memory with the token that is not zeroed.
#[test]
fn parse_bearer_leaves_no_copy_of_the_token_behind() {
    let value = format!("Bearer {LEAK_TOKEN_HEX}");
    let watch = crate::test_support::LeakWatch::start(&LEAK_TOKEN[..4]);
    let parsed = parse_bearer(value.as_bytes());
    let hits = watch.finish();
    let token = parsed.expect("fixture: the form is valid");
    assert!(token.ct_eq(&SessionToken::from_bytes(LEAK_TOKEN)));
    assert_eq!(hits, 0);
}

/// I-8: writing the head of the `101` for a session frees no memory with the token that is not
/// zeroed.
///
/// ⛔ Fixture trap: the sink has its size from the start and is dropped after the watch has ended.
/// The long second header comes after the token, so a buffer that is too small would have to grow
/// with the token in it.
#[test]
fn write_upgrade_head_leaves_no_copy_of_the_token_behind() {
    let pad = "p".repeat(512);
    let mut sink = Vec::with_capacity(2048);
    let watch = crate::test_support::LeakWatch::start(&LEAK_TOKEN_HEX.as_bytes()[..8]);
    write_upgrade_head(
        &mut sink,
        UpgradeKind::Session,
        &[
            ("Gateway-Session-Token", LEAK_TOKEN_HEX),
            ("X-Pad", pad.as_str()),
        ],
    )
    .expect("the head is written");
    let hits = watch.finish();
    assert!(
        sink.windows(LEAK_TOKEN_HEX.len())
            .any(|window| window == LEAK_TOKEN_HEX.as_bytes()),
        "fixture: the head carries the token"
    );
    assert_eq!(hits, 0);
}

/// Without random bytes there is no token: `generate` returns the error of the source.
#[test]
fn a_session_token_needs_randomness() {
    let err = SessionToken::generate(crate::test_support::failing_random())
        .expect_err("no token without randomness");
    assert_eq!(
        err.to_string(),
        crate::test_support::random_failure().to_string()
    );
}
