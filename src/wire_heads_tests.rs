//! The head of a request: valid and invalid ones at every limit, and the parser against an oracle
//! that is written from the rules.
//! Included via `#[path]` in `wire_tests.rs` (`mod heads`). ⛔ PATH TRAP: `super::` is `wire::tests`
//! here, NOT `wire`.

use super::*;

// -- Valid heads --

#[test]
fn head_minimal_post_is_complete_with_route_and_length() {
    let buf = head(MINIMAL);
    let (h, consumed) = complete(&buf);
    assert_eq!(h.route, Route::ActionExecute);
    assert_eq!(h.content_length, 5);
    assert_eq!(h.upgrade, None);
    assert_eq!(
        consumed,
        buf.len(),
        "consumed = up to and including the empty line"
    );
}

#[test]
fn head_consumed_stops_at_the_blank_line() {
    let mut buf = head(MINIMAL);
    let head_len = buf.len();
    buf.extend_from_slice(b"hello");
    let (_, consumed) = complete(&buf);
    assert_eq!(consumed, head_len, "body bytes do not count as the head");
}

#[test]
fn head_without_blank_line_is_partial() {
    let partial = b"POST /action/execute HTTP/1.1\r\nHost: gateway\r\n";
    assert!(matches!(
        parse_request_head(partial),
        Ok(HeadOutcome::Partial)
    ));
    assert!(matches!(parse_request_head(b""), Ok(HeadOutcome::Partial)));
}

#[test]
fn header_names_match_case_insensitively() {
    let buf = head(&[
        "POST /action/execute HTTP/1.1",
        "HOST: gateway",
        "content-LENGTH: 7",
    ]);
    let (h, _) = complete(&buf);
    assert_eq!(h.content_length, 7);
}

// -- Invalid heads --

#[test]
fn head_garbage_is_invalid_syntax() {
    assert!(matches!(
        err_of(b"\xff\xfe not http\r\n\r\n"),
        WireError::HeadInvalid("syntax")
    ));
}

#[test]
fn head_http10_is_rejected() {
    let buf = head(&[
        "POST /action/execute HTTP/1.0",
        "Host: gateway",
        "Content-Length: 5",
    ]);
    assert!(matches!(err_of(&buf), WireError::HeadInvalid("version")));
}

#[test]
fn head_transfer_encoding_is_rejected_even_with_content_length() {
    let buf = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Transfer-Encoding: chunked",
        "Content-Length: 5",
    ]);
    assert!(matches!(err_of(&buf), WireError::TransferEncodingRejected));
    let alone = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "transfer-encoding: identity",
    ]);
    assert!(matches!(
        err_of(&alone),
        WireError::TransferEncodingRejected
    ));
}

#[test]
fn head_duplicate_content_length_equal_and_differing_both_rejected() {
    let equal = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Content-Length: 5",
    ]);
    assert!(matches!(err_of(&equal), WireError::LengthConflict));
    let differ = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Content-Length: 7",
    ]);
    assert!(matches!(err_of(&differ), WireError::LengthConflict));
}

#[test]
fn head_missing_content_length_is_length_missing() {
    let buf = head(&["POST /action/execute HTTP/1.1", "Host: gateway"]);
    assert!(matches!(err_of(&buf), WireError::LengthMissing));
}

#[test]
fn head_missing_host_is_invalid() {
    let buf = head(&["POST /action/execute HTTP/1.1", "Content-Length: 5"]);
    assert!(matches!(err_of(&buf), WireError::HeadInvalid("host")));
}

/// RFC 9112 §3.2: more than one `Host` is refused, also with the same value.
#[test]
fn head_duplicate_host_is_rejected() {
    let twice = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Host: gateway",
        "Content-Length: 5",
    ]);
    assert!(matches!(err_of(&twice), WireError::HeadInvalid("host")));
    let differing = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Host: other",
    ]);
    assert!(matches!(err_of(&differing), WireError::HeadInvalid("host")));
    let once = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
    ]);
    let (h, _) = complete(&once);
    assert_eq!(h.content_length, 5);
}

#[test]
fn head_content_length_accepts_digits_only() {
    // u64::from_str would accept `+5`; RFC 9110 §8.6 only allows digits.
    for bad in ["+5", "-5", "5x", "", "0x10", "1e3", "100000000000000000000"] {
        let buf = head(&[
            "POST /action/execute HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {bad}"),
        ]);
        assert!(
            matches!(err_of(&buf), WireError::HeadInvalid("content-length")),
            "{bad:?} must be rejected"
        );
    }
    // 20 digits, but above u64::MAX.
    let overflow = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 18446744073709551616",
    ]);
    assert!(matches!(
        err_of(&overflow),
        WireError::HeadInvalid("content-length")
    ));
    // Valid: a leading zero (1*DIGIT), spaces around the number, u64::MAX.
    for (value, want) in [
        ("05", 5u64),
        (" 7 ", 7u64),
        ("18446744073709551615", u64::MAX),
    ] {
        let buf = head(&[
            "POST /action/execute HTTP/1.1",
            "Host: gateway",
            &format!("Content-Length: {value}"),
        ]);
        let (h, _) = complete(&buf);
        assert_eq!(h.content_length, want, "{value:?}");
    }
}

#[test]
fn head_upgrade_handshake_cells() {
    let full = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Upgrade: aumono-tunnel/1",
        "Connection: Upgrade",
    ]);
    assert_eq!(complete(&full).0.upgrade, Some(UpgradeKind::Tunnel));
    // The name of the protocol in upper case, and Connection as a list.
    let variants = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "upgrade: AUMONO-TUNNEL/1",
        "connection: keep-alive, upgrade",
    ]);
    assert_eq!(complete(&variants).0.upgrade, Some(UpgradeKind::Tunnel));
    let no_connection = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Upgrade: aumono-tunnel/1",
    ]);
    assert!(matches!(
        err_of(&no_connection),
        WireError::UpgradeInvalid("upgrade without connection")
    ));
    let no_upgrade = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Connection: Upgrade",
    ]);
    assert!(matches!(
        err_of(&no_upgrade),
        WireError::UpgradeInvalid("connection without upgrade")
    ));
    let foreign = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Upgrade: websocket",
        "Connection: Upgrade",
    ]);
    assert!(matches!(
        err_of(&foreign),
        WireError::UpgradeInvalid("protocol")
    ));
    // `Connection: upgradeable` does NOT have the token `upgrade`.
    let substring = head(&[
        "POST /action/execute HTTP/1.1",
        "Host: gateway",
        "Content-Length: 5",
        "Upgrade: aumono-tunnel/1",
        "Connection: upgradeable",
    ]);
    assert!(matches!(
        err_of(&substring),
        WireError::UpgradeInvalid("upgrade without connection")
    ));
    // Several Connection headers are ONE list (RFC 9110 §5.3), whatever their order is.
    for order in [
        ["Connection: upgrade", "Connection: close"],
        ["Connection: close", "Connection: upgrade"],
    ] {
        let split = head(&[
            "POST /action/execute HTTP/1.1",
            "Host: gateway",
            "Content-Length: 5",
            "Upgrade: aumono-tunnel/1",
            order[0],
            order[1],
        ]);
        assert_eq!(
            complete(&split).0.upgrade,
            Some(UpgradeKind::Tunnel),
            "{order:?}"
        );
    }
    // Two Upgrade headers are refused, also with the same value.
    for second in ["Upgrade: aumono-tunnel/1", "Upgrade: websocket"] {
        let twice = head(&[
            "POST /action/execute HTTP/1.1",
            "Host: gateway",
            "Content-Length: 5",
            "Upgrade: aumono-tunnel/1",
            second,
            "Connection: upgrade",
        ]);
        assert!(
            matches!(
                err_of(&twice),
                WireError::UpgradeInvalid("duplicate upgrade")
            ),
            "{second}"
        );
    }
}

#[test]
fn head_header_count_32_ok_33_too_many() {
    // Two headers are always there (Host, Content-Length).
    let build = |extra: usize| {
        let mut lines: Vec<String> = vec![
            "POST /action/execute HTTP/1.1".to_string(),
            "Host: gateway".to_string(),
            "Content-Length: 5".to_string(),
        ];
        for i in 0..extra {
            lines.push(format!("X-Pad-{i}: v"));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        head(&refs)
    };
    let (h, _) = complete(&build(MAX_HEADERS - 2));
    assert_eq!(h.content_length, 5, "32 headers pass");
    assert!(matches!(
        err_of(&build(MAX_HEADERS - 1)),
        WireError::TooManyHeaders
    ));
}

// -- Property tests: the parser against the rules, and the body byte for byte --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// A generated head: the request line, the headers in any order, and what comes after the empty
    /// line.
    ///
    /// ⛔ `expected` says whether it is valid. It is written from the RULES and NOT from the parser;
    /// otherwise the parser would be compared with itself.
    #[derive(Debug, Clone)]
    struct GenHead {
        line: String,
        headers: Vec<(String, String)>,
        trailer: Vec<u8>,
    }

    /// Request lines: the routes with the right method and another one, with a query where there is
    /// one and where there is none, with a slash at the end, and only the beginning of a path. ⛔ If
    /// a route is missing here AND in `expected`, the test does not see it.
    fn request_line() -> impl Strategy<Value = String> {
        prop_oneof![
            8 => Just(String::from("POST /action/execute HTTP/1.1")),
            1 => Just(String::from("GET /action/execute HTTP/1.1")),
            1 => Just(String::from("post /action/execute HTTP/1.1")),
            1 => Just(String::from("POST /action/execute HTTP/1.0")),
            1 => Just(String::from("POST /action/execute/ HTTP/1.1")),
            1 => Just(String::from("POST /action/execute?x=1 HTTP/1.1")),
            3 => Just(String::from("GET /status HTTP/1.1")),
            1 => Just(String::from("POST /status HTTP/1.1")),
            1 => Just(String::from("GET /status?x=1 HTTP/1.1")),
            1 => Just(String::from("GET /status/ HTTP/1.1")),
            2 => Just(String::from("GET /audit/query HTTP/1.1")),
            1 => Just(String::from("POST /audit/query HTTP/1.1")),
            4 => audit_query().prop_map(|q| format!("GET /audit/query?{q} HTTP/1.1")),
            3 => Just(String::from("POST /admin/kill-switch/trigger HTTP/1.1")),
            1 => Just(String::from("GET /admin/kill-switch/trigger HTTP/1.1")),
            3 => Just(String::from("POST /admin/kill-switch/release HTTP/1.1")),
            1 => Just(String::from("PUT /admin/kill-switch/release HTTP/1.1")),
            3 => Just(String::from("POST /admin/session/unlock HTTP/1.1")),
            1 => Just(String::from("GET /admin/session/unlock HTTP/1.1")),
            1 => Just(String::from("POST /admin/session/unlock?x HTTP/1.1")),
            1 => Just(String::from("GET /admin HTTP/1.1")),
            // Reading.
            2 => Just(String::from("GET /admin/policy HTTP/1.1")),
            1 => Just(String::from("POST /admin/policy HTTP/1.1")),
            1 => Just(String::from("GET /admin/policy?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/policy/validate HTTP/1.1")),
            1 => Just(String::from("GET /admin/policy/validate HTTP/1.1")),
            2 => Just(String::from("POST /admin/policy/hash HTTP/1.1")),
            2 => Just(String::from("GET /admin/providers HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers?name=a HTTP/1.1")),
            3 => preview_query()
                .prop_map(|q| format!("GET /admin/providers/preview?{q} HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers/preview HTTP/1.1")),
            1 => Just(String::from("POST /admin/providers/preview?name=a HTTP/1.1")),
            2 => Just(String::from("GET /admin/audit/fingerprint HTTP/1.1")),
            1 => Just(String::from("GET /admin/audit/fingerprint/ HTTP/1.1")),
            // Policy and audit log.
            2 => Just(String::from("POST /admin/policy/confirm HTTP/1.1")),
            1 => Just(String::from("GET /admin/policy/confirm HTTP/1.1")),
            1 => Just(String::from("POST /admin/policy/confirm?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/policy/setting HTTP/1.1")),
            1 => Just(String::from("GET /admin/policy/setting HTTP/1.1")),
            1 => Just(String::from("POST /admin/policy/setting/ HTTP/1.1")),
            2 => Just(String::from("GET /admin/audit/archives HTTP/1.1")),
            1 => Just(String::from("POST /admin/audit/archives HTTP/1.1")),
            1 => Just(String::from("GET /admin/audit/archives/ HTTP/1.1")),
            2 => Just(String::from("POST /admin/audit/rotate HTTP/1.1")),
            1 => Just(String::from("GET /admin/audit/rotate HTTP/1.1")),
            2 => Just(String::from("POST /admin/audit/verify HTTP/1.1")),
            1 => Just(String::from("GET /admin/audit/verify HTTP/1.1")),
            1 => Just(String::from("POST /admin/audit/verify/ HTTP/1.1")),
            // Secrets.
            2 => Just(String::from("POST /admin/secret/set HTTP/1.1")),
            1 => Just(String::from("GET /admin/secret/set HTTP/1.1")),
            2 => Just(String::from("POST /admin/secret/delete HTTP/1.1")),
            2 => Just(String::from("GET /admin/secrets HTTP/1.1")),
            1 => Just(String::from("POST /admin/secrets HTTP/1.1")),
            1 => Just(String::from("GET /admin/secrets/ HTTP/1.1")),
            // Providers.
            2 => Just(String::from("POST /admin/providers/remove HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers/remove HTTP/1.1")),
            1 => Just(String::from("POST /admin/providers/remove?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/providers/add HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers/add HTTP/1.1")),
            1 => Just(String::from("POST /admin/providers/add?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/providers/pin/fetch HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers/pin/fetch HTTP/1.1")),
            1 => Just(String::from("POST /admin/providers/pin/fetch?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/providers/pin HTTP/1.1")),
            1 => Just(String::from("GET /admin/providers/pin HTTP/1.1")),
            1 => Just(String::from("POST /admin/providers/pin/ HTTP/1.1")),
            // The door and its targets.
            2 => Just(String::from("GET /admin/door HTTP/1.1")),
            1 => Just(String::from("POST /admin/door HTTP/1.1")),
            1 => Just(String::from("GET /admin/door?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/door/token HTTP/1.1")),
            1 => Just(String::from("GET /admin/door/token HTTP/1.1")),
            1 => Just(String::from("POST /admin/door/token/ HTTP/1.1")),
            2 => Just(String::from("POST /admin/door/port HTTP/1.1")),
            1 => Just(String::from("GET /admin/door/port HTTP/1.1")),
            1 => Just(String::from("POST /admin/door/port/ HTTP/1.1")),
            2 => Just(String::from("POST /admin/tunnel/allow HTTP/1.1")),
            1 => Just(String::from("GET /admin/tunnel/allow HTTP/1.1")),
            1 => Just(String::from("POST /admin/tunnel/allow?x=1 HTTP/1.1")),
            2 => Just(String::from("POST /admin/tunnel/remove HTTP/1.1")),
            1 => Just(String::from("GET /admin/tunnel/remove HTTP/1.1")),
            1 => Just(String::from("POST /admin/tunnel HTTP/1.1")),
            // The root file.
            2 => Just(String::from("POST /admin/passphrase/change HTTP/1.1")),
            1 => Just(String::from("GET /admin/passphrase/change HTTP/1.1")),
            1 => Just(String::from("POST /admin/passphrase HTTP/1.1")),
            2 => Just(String::from("POST /admin/recovery-key/replace HTTP/1.1")),
            1 => Just(String::from("GET /admin/recovery-key/replace HTTP/1.1")),
            1 => Just(String::from("POST /admin/recovery-key/replace/ HTTP/1.1")),
        ]
    }

    /// Queries of the preview: names up to beyond the limit, other characters, `name` without `=`,
    /// an empty value, an unknown key, two pairs, an empty query, the key in upper case.
    fn preview_query() -> impl Strategy<Value = String> {
        prop_oneof![
            5 => "[a-z0-9-]{1,66}".prop_map(|v| format!("name={v}")),
            1 => "[A-Za-z0-9_%.&=-]{1,6}".prop_map(|v| format!("name={v}")),
            1 => Just(String::from("name")),
            1 => Just(String::from("name=")),
            1 => "[a-z]{1,3}".prop_map(|v| format!("x={v}")),
            1 => "[a-z]{1,3}".prop_map(|v| format!("name={v}&name={v}")),
            1 => Just(String::new()),
            1 => "[a-z]{1,3}".prop_map(|v| format!("NAME={v}")),
        ]
    }

    /// Values of a query: small numbers, numbers around the limit of u32 (9 to 11 digits) and of
    /// u64 (19 to 21), nothing, a letter, a sign.
    fn query_value() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[0-9]{1,3}",
            2 => "[0-9]{9,11}",
            2 => "[0-9]{19,21}",
            1 => Just(String::new()),
            1 => "[0-9]{1,3}[a-z]",
            1 => "\\+[0-9]{1,3}",
        ]
    }

    /// 0 to 3 pairs of `from`, `limit`, an unknown key and `From`, mostly with `=`.
    fn audit_query() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            (
                prop_oneof![
                    4 => Just("from"),
                    4 => Just("limit"),
                    1 => Just("x"),
                    1 => Just("From"),
                ],
                query_value(),
                prop_oneof![8 => Just(true), 1 => Just(false)],
            ),
            0..=3,
        )
        .prop_map(|pairs| {
            pairs
                .iter()
                .map(|(k, v, with_eq)| {
                    if *with_eq {
                        format!("{k}={v}")
                    } else {
                        (*k).to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("&")
        })
    }

    /// Values of `Authorization`: the right form with hex in lower and upper case, 62 to 66
    /// characters, no hex, another scheme, more spaces, no token.
    fn bearer_value() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[0-9a-f]{64}".prop_map(|h| format!("Bearer {h}")),
            1 => "[0-9A-F]{64}".prop_map(|h| format!("bearer {h}")),
            2 => "[0-9a-f]{62,66}".prop_map(|h| format!("Bearer {h}")),
            1 => "[0-9a-f]{63}[g-z]".prop_map(|h| format!("Bearer {h}")),
            1 => "[0-9a-f]{64}".prop_map(|h| format!("Basic {h}")),
            1 => "[0-9a-f]{64}".prop_map(|h| format!("Bearer  {h} ")),
            1 => Just(String::from("Bearer")),
        ]
    }

    fn content_length_value() -> impl Strategy<Value = String> {
        prop_oneof![
            6 => "[0-9]{1,20}",
            1 => "[0-9]{21,22}",
            1 => "\\+[0-9]{1,5}",
            1 => "-[0-9]{1,5}",
            1 => " [0-9]{1,5} ",
            1 => "[0-9]{1,5}x",
            1 => Just(String::from("0x10")),
            1 => Just(String::new()),
        ]
    }

    fn name_case(name: &'static str) -> impl Strategy<Value = String> {
        prop_oneof![
            Just(name.to_string()),
            Just(name.to_ascii_lowercase()),
            Just(name.to_ascii_uppercase()),
        ]
    }

    fn header() -> impl Strategy<Value = (String, String)> {
        prop_oneof![
            3 => (name_case("Host"), Just(String::from("gateway"))),
            3 => (name_case("Content-Length"), content_length_value()),
            2 => (name_case("X-Junk"), "[ -~]{0,40}"),
            1 => (
                name_case("Transfer-Encoding"),
                prop_oneof![Just(String::from("chunked")), Just(String::from("identity"))]
            ),
            3 => (
                name_case("Upgrade"),
                prop_oneof![
                    Just(String::from("aumono-tunnel/1")),
                    Just(String::from("AUMONO-TUNNEL/1")),
                    Just(String::from(" aumono-tunnel/1 ")),
                    Just(String::from("aumono-tunnel/2")),
                    Just(String::from("aumono-session/1")),
                    Just(String::from("AUMONO-SESSION/1")),
                    Just(String::from("aumono-session/2")),
                    Just(String::from("websocket")),
                    Just(String::new()),
                ]
            ),
            3 => (
                name_case("Connection"),
                prop_oneof![
                    Just(String::from("upgrade")),
                    Just(String::from("Upgrade")),
                    Just(String::from("close")),
                    Just(String::from("keep-alive, Upgrade")),
                    Just(String::from("upgradeable")),
                    Just(String::from("close, upgrade")),
                    Just(String::new()),
                ]
            ),
            2 => (name_case("Authorization"), bearer_value()),
        ]
    }

    fn headers() -> impl Strategy<Value = Vec<(String, String)>> {
        (
            proptest::option::weighted(0.85, name_case("Host")),
            proptest::option::weighted(0.9, (name_case("Content-Length"), content_length_value())),
            proptest::collection::vec(header(), 0..=4),
            proptest::option::weighted(0.05, 29usize..=33),
        )
            .prop_map(|(host, length, extra, burst)| {
                let mut v = Vec::new();
                if let Some(name) = host {
                    v.push((name, String::from("gateway")));
                }
                if let Some(pair) = length {
                    v.push(pair);
                }
                v.extend(extra);
                if let Some(n) = burst {
                    for i in 0..n {
                        v.push((format!("X-Pad-{i}"), String::from("x")));
                    }
                }
                v
            })
            .prop_shuffle()
    }

    fn gen_head() -> impl Strategy<Value = GenHead> {
        (
            request_line(),
            headers(),
            proptest::collection::vec(any::<u8>(), 0..=8),
        )
            .prop_map(|(line, headers, trailer)| GenHead {
                line,
                headers,
                trailer,
            })
    }

    /// All headers of the generated head with this name, in upper or lower case.
    fn named<'a>(g: &'a GenHead, n: &'a str) -> impl Iterator<Item = &'a (String, String)> + 'a {
        g.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(n))
    }

    /// What a valid head must give.
    #[derive(Debug)]
    struct Expected {
        route: Route,
        length: u64,
        upgrade: Option<UpgradeKind>,
        bearer: Option<[u8; SESSION_TOKEN_LEN]>,
    }

    /// The rule for the query of the audit log, written apart from the parser: pairs `k=v` with
    /// only digits, each key at most once; `from` has at most 20 digits and fits into u64, `limit`
    /// has at most 10, fits into u32, is not 0 and is lowered to 500. An empty query, an empty pair
    /// and an unknown key are invalid.
    fn expected_query(query: Option<&str>) -> Option<(u64, u32)> {
        let Some(query) = query else {
            return Some((0, 100));
        };
        if query.is_empty() {
            return None;
        }
        let mut from: Option<u64> = None;
        let mut limit: Option<u32> = None;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=')?;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match key {
                "from" if from.is_none() && value.len() <= 20 => {
                    from = Some(value.parse().ok()?);
                }
                "limit" if limit.is_none() && value.len() <= 10 => {
                    let n: u32 = value.parse().ok()?;
                    if n == 0 {
                        return None;
                    }
                    limit = Some(n.min(500));
                }
                _ => return None,
            }
        }
        Some((from.unwrap_or(0), limit.unwrap_or(100)))
    }

    /// The rule for the query of the preview, written apart from the parser: EXACTLY one pair
    /// `name=<v>`, split at the first `=`, with 1 to 64 bytes of a-z, 0-9 and `-`, and no `-` at
    /// either end.
    fn expected_preview_name(query: Option<&str>) -> Option<String> {
        let (key, value) = query?.split_once('=')?;
        if key != "name" || value.is_empty() || value.len() > 64 {
            return None;
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        if value.starts_with('-') || value.ends_with('-') {
            return None;
        }
        Some(value.to_string())
    }

    /// The rule for the token by RFC 6750: `Bearer` in upper or lower case, a space, exactly 64
    /// characters of hex, and spaces around them. It decodes the hex itself and does not use
    /// `release::hex_pair`.
    fn expected_bearer(raw: &str) -> Option<[u8; SESSION_TOKEN_LEN]> {
        let value = raw.trim_matches(' ');
        if value.len() < 7 || !value[..7].eq_ignore_ascii_case("Bearer ") {
            return None;
        }
        let hex = value[7..].trim_matches(' ');
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let nibble = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => c - b'A' + 10,
            }
        };
        let mut out = [0u8; SESSION_TOKEN_LEN];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            out[i] = nibble(pair[0]) << 4 | nibble(pair[1]);
        }
        Some(out)
    }

    /// Whether a head is valid, written from the RULES: `Some` if it is, otherwise `None`. The
    /// order of the headers does not matter: several `Connection` headers are one list, and more
    /// than one `Upgrade` or `Authorization` header is invalid.
    fn expected(g: &GenHead) -> Option<Expected> {
        // The request line: method, target and HTTP/1.1, with one space each. The path must be the
        // same, only two paths have a query, and each path has one method.
        let mut parts = g.line.split(' ');
        let (Some(method), Some(target), Some("HTTP/1.1"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target, None),
        };
        let (want_method, body_required, fixed_route) = match path {
            "/action/execute" => ("POST", true, Some(Route::ActionExecute)),
            "/status" => ("GET", false, Some(Route::Admin(AdminRoute::Status))),
            "/audit/query" => ("GET", false, None),
            "/admin/kill-switch/trigger" => (
                "POST",
                false,
                Some(Route::Admin(AdminRoute::KillSwitchTrigger)),
            ),
            "/admin/kill-switch/release" => (
                "POST",
                false,
                Some(Route::Admin(AdminRoute::KillSwitchRelease)),
            ),
            "/admin/session/unlock" => {
                ("POST", true, Some(Route::Admin(AdminRoute::SessionUnlock)))
            }
            "/admin/policy" => ("GET", false, Some(Route::Admin(AdminRoute::PolicyShow))),
            "/admin/policy/validate" => {
                ("POST", true, Some(Route::Admin(AdminRoute::PolicyValidate)))
            }
            "/admin/policy/hash" => ("POST", true, Some(Route::Admin(AdminRoute::PolicyHash))),
            "/admin/providers" => ("GET", false, Some(Route::Admin(AdminRoute::ProviderList))),
            "/admin/providers/preview" => ("GET", false, None),
            "/admin/audit/fingerprint" => (
                "GET",
                false,
                Some(Route::Admin(AdminRoute::AuditFingerprint)),
            ),
            "/admin/policy/confirm" => {
                ("POST", true, Some(Route::Admin(AdminRoute::PolicyConfirm)))
            }
            "/admin/policy/setting" => {
                ("POST", true, Some(Route::Admin(AdminRoute::PolicySetting)))
            }
            "/admin/audit/archives" => {
                ("GET", false, Some(Route::Admin(AdminRoute::AuditArchives)))
            }
            "/admin/audit/rotate" => ("POST", false, Some(Route::Admin(AdminRoute::AuditRotate))),
            "/admin/audit/verify" => ("POST", true, Some(Route::Admin(AdminRoute::AuditVerify))),
            "/admin/secret/set" => ("POST", true, Some(Route::Admin(AdminRoute::SecretSet))),
            "/admin/secret/delete" => ("POST", true, Some(Route::Admin(AdminRoute::SecretDelete))),
            "/admin/secrets" => ("GET", false, Some(Route::Admin(AdminRoute::SecretList))),
            "/admin/providers/remove" => {
                ("POST", true, Some(Route::Admin(AdminRoute::ProviderRemove)))
            }
            "/admin/providers/add" => ("POST", true, Some(Route::Admin(AdminRoute::ProviderAdd))),
            "/admin/providers/pin/fetch" => (
                "POST",
                true,
                Some(Route::Admin(AdminRoute::ProviderPinFetch)),
            ),
            "/admin/providers/pin" => ("POST", true, Some(Route::Admin(AdminRoute::ProviderPin))),
            "/admin/door" => ("GET", false, Some(Route::Admin(AdminRoute::DoorShow))),
            "/admin/door/token" => ("POST", true, Some(Route::Admin(AdminRoute::DoorToken))),
            "/admin/door/port" => ("POST", true, Some(Route::Admin(AdminRoute::DoorPort))),
            "/admin/tunnel/allow" => ("POST", true, Some(Route::Admin(AdminRoute::TunnelAllow))),
            "/admin/tunnel/remove" => ("POST", true, Some(Route::Admin(AdminRoute::TunnelRemove))),
            "/admin/passphrase/change" => (
                "POST",
                true,
                Some(Route::Admin(AdminRoute::PassphraseChange)),
            ),
            "/admin/recovery-key/replace" => (
                "POST",
                true,
                Some(Route::Admin(AdminRoute::RecoveryKeyReplace)),
            ),
            _ => return None,
        };
        if query.is_some() && path != "/audit/query" && path != "/admin/providers/preview" {
            return None;
        }
        if method != want_method {
            return None;
        }
        let route = match fixed_route {
            Some(r) => r,
            None if path == "/audit/query" => {
                let (from, limit) = expected_query(query)?;
                Route::Admin(AdminRoute::AuditQuery { from, limit })
            }
            None => Route::Admin(AdminRoute::ProviderPreview {
                // ⛔ `expect` and not `?`: if the rule here accepts a name and the type refuses it,
                // the test must PANIC and not silently expect an error.
                name: crate::config::ProviderName::parse(&expected_preview_name(query)?)
                    .expect("oracle-accepted name rejected by ProviderName"),
            }),
        };
        if g.headers.len() > MAX_HEADERS {
            return None;
        }
        if named(g, "transfer-encoding").count() != 0 {
            return None;
        }
        let mut lengths = named(g, "content-length");
        let declared = match lengths.next() {
            None => None,
            Some((_, raw)) => {
                if lengths.next().is_some() {
                    return None;
                }
                let digits = raw.trim_matches(' ');
                if digits.is_empty()
                    || digits.len() > 20
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                Some(digits.parse::<u64>().ok()?)
            }
        };
        // With a body the length must be there (0 is valid in the head, and the reader refuses it
        // later); without one it is missing or 0.
        let length = match (body_required, declared) {
            (true, Some(n)) => n,
            (true, None) => return None,
            (false, None) | (false, Some(0)) => 0,
            (false, Some(_)) => return None,
        };
        // RFC 9112 §3.2: exactly ONE `Host`.
        if named(g, "host").count() != 1 {
            return None;
        }
        let upgrades: Vec<&String> = named(g, "upgrade").map(|(_, v)| v).collect();
        let lists_upgrade = named(g, "connection").any(|(_, v)| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
        let upgrade = match (upgrades.as_slice(), lists_upgrade) {
            ([], false) => None,
            ([one], true) if one.trim().eq_ignore_ascii_case("aumono-tunnel/1") => {
                Some(UpgradeKind::Tunnel)
            }
            ([one], true) if one.trim().eq_ignore_ascii_case("aumono-session/1") => {
                Some(UpgradeKind::Session)
            }
            _ => return None,
        };
        let mut auths = named(g, "authorization");
        let bearer = match auths.next() {
            None => None,
            Some((_, raw)) => {
                if auths.next().is_some() {
                    return None;
                }
                Some(expected_bearer(raw)?)
            }
        };
        Some(Expected {
            route,
            length,
            upgrade,
            bearer,
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        /// The parser accepts EXACTLY the heads that `expected` calls valid, with the same route,
        /// length, upgrade and token; `consumed` ends with the empty line. No input makes it panic.
        #[test]
        fn prop_head_parser_matches_the_requirements_oracle(g in gen_head()) {
            let mut buf = format!("{}\r\n", g.line).into_bytes();
            for (k, v) in &g.headers {
                buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            buf.extend_from_slice(b"\r\n");
            let head_len = buf.len();
            buf.extend_from_slice(&g.trailer);
            match (parse_request_head(&buf), expected(&g)) {
                (Ok(HeadOutcome::Complete { head, consumed }), Some(want)) => {
                    prop_assert_eq!(consumed, head_len);
                    prop_assert_eq!(head.route, want.route);
                    prop_assert_eq!(head.content_length, want.length);
                    prop_assert_eq!(head.upgrade, want.upgrade);
                    match (head.bearer, want.bearer) {
                        (None, None) => {}
                        (Some(got), Some(bytes)) => {
                            prop_assert!(got.ct_eq(&SessionToken::from_bytes(bytes)), "token bytes for {:?}", g);
                        }
                        (got, want_bearer) => prop_assert!(false, "bearer {:?} vs oracle {:?} for {:?}", got, want_bearer, g),
                    }
                }
                (Err(_), None) => {}
                (got, want) => prop_assert!(false, "parser {:?} vs oracle {:?} for {:?}", got, want, g),
            }
        }

        /// The reader gives exactly the `Content-Length` bytes of the body, whatever they are, and
        /// nothing of what comes after them.
        #[test]
        fn prop_read_request_delivers_the_body_bytes_exactly(
            body in proptest::collection::vec(any::<u8>(), 1..=1024),
            trailer in proptest::collection::vec(any::<u8>(), 0..=16),
        ) {
            let (client, server) = pair(Duration::from_secs(5));
            let mut req = format!(
                "POST /action/execute HTTP/1.1\r\nHost: gateway\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(&body);
            req.extend_from_slice(&trailer);
            (&client).write_all(&req).unwrap();
            let (head, got) = request_of(read(&server));
            prop_assert_eq!(head.content_length as usize, body.len());
            prop_assert_eq!(got, body);
        }
    }
}
