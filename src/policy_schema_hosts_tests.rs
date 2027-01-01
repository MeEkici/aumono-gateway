//! The host names of the allowlist: which text is one, that a [`CheckedHost`] exists only for a TLS
//! server name, how an IPv4 address may be written, and what the messages say.
//! Included via `#[path]` in `policy_schema_tests.rs` (`mod hosts`). ⛔ PATH TRAP: `super::` is
//! `policy_schema::tests` here, NOT `policy_schema`.

use super::*;

// -- Host names --

#[test]
fn ascii_hostname_valid() {
    assert!(is_ascii_hostname("api.anthropic.com"));
    assert!(is_ascii_hostname("xn--mnchen-3ya.de"));
    assert!(is_ascii_hostname("a-b.c-d.example.com"));
    assert!(is_ascii_hostname("192.168.1.1"));
}

#[test]
fn unicode_hostname_rejected() {
    assert!(!is_ascii_hostname("münchen.de"));
    assert!(!is_ascii_hostname("api.例え.jp"));
    assert!(!is_ascii_hostname(""));
    assert!(!is_ascii_hostname("host name.com"));
    assert!(!is_ascii_hostname("evil.com/path"));
}

#[test]
fn unicode_host_in_allowlist_fails() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["host"] = serde_json::json!("münchen.de");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(
        err,
        bad_entry("host", &format!("must be a hostname: {}", hostname_rule()))
    );
}

#[test]
fn punycode_host_in_allowlist_passes() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["host"] = serde_json::json!("xn--mnchen-3ya.de");
    // Punycode is ASCII.
    assert!(Policy::parse(&v.to_string()).is_ok());
}

// -- Labels and lengths of host names --

#[test]
fn hostname_leading_dash_rejected() {
    assert!(!is_ascii_hostname("-example.com"));
}

#[test]
fn hostname_trailing_dash_rejected() {
    assert!(!is_ascii_hostname("example-.com"));
}

#[test]
fn hostname_label_63_chars_accepted() {
    let label = "a".repeat(63);
    let host = format!("{label}.com");
    assert!(is_ascii_hostname(&host), "63-char label must be accepted");
}

#[test]
fn hostname_label_64_chars_rejected() {
    let label = "a".repeat(64);
    let host = format!("{label}.com");
    assert!(!is_ascii_hostname(&host), "64-char label must be rejected");
}

#[test]
fn hostname_253_chars_accepted() {
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
    let l63 = "a".repeat(63);
    let l61 = "a".repeat(61);
    let host = format!("{l63}.{l63}.{l63}.{l61}");
    assert_eq!(host.len(), 253);
    assert!(
        is_ascii_hostname(&host),
        "253-char hostname must be accepted"
    );
}

#[test]
fn hostname_254_chars_rejected() {
    // 63 + 1 + 63 + 1 + 63 + 1 + 62 = 254
    let l63 = "a".repeat(63);
    let l62 = "a".repeat(62);
    let host = format!("{l63}.{l63}.{l63}.{l62}");
    assert_eq!(host.len(), 254);
    assert!(
        !is_ascii_hostname(&host),
        "254-char hostname must be rejected"
    );
}

#[test]
fn hostname_empty_label_rejected() {
    assert!(
        !is_ascii_hostname("example..com"),
        "empty label (double dot) must be rejected"
    );
}

#[test]
fn hostname_valid_punycode_accepted() {
    assert!(
        is_ascii_hostname("xn--nxasmq6b.example.com"),
        "punycode hostname must be accepted"
    );
}

/// The message about an invalid host in the allowlist names the whole rule
/// (`CheckedHost::checked`), also for a host whose characters are all allowed and which only breaks
/// the rule for labels (`-a.example`). With a valid host the same entry loads, so the refusal is
/// about the host.
#[test]
fn an_invalid_allowlist_host_is_rejected_with_the_whole_host_rule() {
    let with_host = |host: &str| {
        let mut v = base_policy_value();
        v["network"]["allowlist"] = serde_json::json!([{
            "id": "dst_a", "host": host, "port": 443, "ip_pins": [], "cert_fingerprints": []
        }]);
        Policy::parse(&v.to_string())
    };
    let expected = PolicyError::InvalidValue {
        field: "network.allowlist[id=dst_a].host".into(),
        reason: "must be a hostname: labels of a-z, A-Z, 0-9 and '-' (1-63 characters, \
         no '-' at either end), joined by '.', at most 253 characters, the last \
         label not a number: not only digits unless the host is an IPv4 address \
         in dotted decimal without leading zeros, and not '0x' or '0X' alone or \
         followed by hex digits; use Punycode for IDN"
            .into(),
    };

    with_host("a.example").expect("fixture: an entry with a valid host loads");
    assert_eq!(with_host("münchen.de").unwrap_err(), expected);
    assert_eq!(with_host("-a.example").unwrap_err(), expected);
}

/// Config and allowlist name an invalid host with the same text of the rule behind their own
/// beginning. The host here only breaks the rule for labels: the config has messages of its own for
/// an empty host and for one that is too long.
#[test]
fn config_and_allowlist_name_an_invalid_host_with_the_same_rule_text() {
    let mut v = base_policy_value();
    v["network"]["allowlist"] = serde_json::json!([{
        "id": "dst_a", "host": "-a.example", "port": 443, "ip_pins": [], "cert_fingerprints": []
    }]);
    let allowlist_reason = match Policy::parse(&v.to_string()) {
        Err(PolicyError::InvalidValue { field, reason }) => {
            assert_eq!(
                field, "network.allowlist[id=dst_a].host",
                "fixture: the host is what fails"
            );
            reason
        }
        other => panic!("expected the allowlist host rejection, got: {other:?}"),
    };
    let config_msg = match crate::config::validate_hostname("-a.example", "anthropic") {
        Err(crate::config::ConfigError::Validation(msg)) => msg,
        other => panic!("expected a config validation error, got: {other:?}"),
    };
    let rule = allowlist_reason
        .strip_prefix("must be a hostname: ")
        .expect("fixture: the allowlist reason names the rule after its lead-in");
    assert_eq!(
        config_msg.strip_prefix("provider 'anthropic': hostname invalid: "),
        Some(rule),
        "the config message names the rule in the allowlist's words"
    );
}

/// No label begins with '-', also not an inner one: in the first label its beginning would also be
/// that of the host. The same host without '-' is accepted.
#[test]
fn hostname_leading_dash_in_inner_label_rejected() {
    assert!(
        is_ascii_hostname("api.example.com"),
        "fixture: the same host without '-' is accepted"
    );
    assert!(
        !is_ascii_hostname("api.-example.com"),
        "an inner label starting with '-' must be rejected"
    );
}

/// A label has at least 1 character: labels of one character are accepted, an empty one is not.
#[test]
fn hostname_one_char_labels_accepted() {
    assert!(
        !is_ascii_hostname("a..c"),
        "fixture: the same host with an empty label is rejected"
    );
    assert!(
        is_ascii_hostname("a.b.c"),
        "one-char labels must be accepted"
    );
}

/// There is a `CheckedHost` only for a host that obeys the rule. It has the host as it came; only
/// the id has it in lower case (`door_allowlist_id`).
#[test]
fn a_checked_host_exists_only_within_the_rule_and_keeps_the_host_as_given() {
    assert_eq!(
        CheckedHost::checked("A.Example").map(|host| host.host().to_owned()),
        Some("A.Example".to_owned())
    );
    assert!(
        CheckedHost::checked("-a.example").is_none(),
        "a host outside the rule has no CheckedHost"
    );
}

/// There is a `CheckedHost` only for a host that rustls accepts as a TLS server name: the last
/// label is no number, so only digits are allowed there in an IPv4 address in dotted decimal
/// without leading zeros, and never `0x` or `0X` with any number of hex digits, also none.
///
/// Four accepted hosts differ from `0x1f` in exactly one condition of the hex form: the first
/// character (`1x1f`), the second (`0a1f`), the rest (`0x1g`), the place of the label
/// (`0x1f.example`).
#[test]
fn a_checked_host_is_a_tls_server_name() {
    for host in [
        "example.123",
        "123",
        "1.2.3.4.5",
        "256.1.1.1",
        "01.2.3.4",
        "0x1f",
        "0x1F",
        "0X1f",
        "0x",
        "0x0",
        "example.0x1f",
        "0x7f000001",
        "0X7F000001",
        "127.0.0.0x1",
    ] {
        assert!(
            CheckedHost::checked(host).is_none(),
            "{host} is no TLS server name and has no CheckedHost"
        );
    }
    for host in [
        "1.2.3.4",
        "a.b1",
        "1a.example",
        "1x1f",
        "0a1f",
        "0x1g",
        "0x1f.example",
        "a0x1f",
        "0xg",
        "0x-1",
    ] {
        assert!(
            CheckedHost::checked(host).is_some(),
            "{host} is a TLS server name and has a CheckedHost"
        );
    }
}

/// A host of only numbers and dots has a `CheckedHost` exactly if it has four decimal parts from 0
/// to 255 without leading zeros, and exactly then `parse::<IpAddr>()` reads it. By that parse the
/// load recognizes an IP address and checks its class (`CheckedDestination::checked`), and the
/// activation puts it on the list of addresses that are not public
/// (`cli_util_policy_anchor.rs::non_public_ips`).
///
/// The cell goes through every sequence of one to five parts: `0`, `1` and `255` are valid; `00`
/// and `01` (leading zero), `256` (more than a byte), `0255` and `1000` (four digits) are not.
#[test]
fn the_class_check_reads_every_numeric_host_that_has_a_checked_host() {
    const VALID: [&str; 3] = ["0", "1", "255"];
    const INVALID: [&str; 5] = ["00", "01", "256", "0255", "1000"];
    let mut sequences: Vec<Vec<&str>> = vec![Vec::new()];
    for _ in 0..5 {
        sequences = sequences
            .iter()
            .flat_map(|sequence| {
                VALID.iter().chain(&INVALID).map(move |part| {
                    let mut longer = sequence.clone();
                    longer.push(*part);
                    longer
                })
            })
            .collect();
        for sequence in &sequences {
            let host = sequence.join(".");
            let address = sequence.len() == 4 && sequence.iter().all(|part| VALID.contains(part));
            assert_eq!(CheckedHost::checked(&host).is_some(), address, "{host}");
            assert_eq!(host.parse::<std::net::IpAddr>().is_ok(), address, "{host}");
        }
    }
}

/// A host in the allowlist that is no TLS server name does not load, and the message names the
/// rule. `0x7f000001` is 127.0.0.1 in hex: it loads neither as a name nor as an address.
#[test]
fn the_allowlist_rejects_a_host_that_is_no_tls_server_name() {
    for host in ["example.123", "0x7f000001"] {
        let mut v = base_policy_value();
        v["network"]["allowlist"] = serde_json::json!([{
            "id": "dst_a", "host": host, "port": 443, "ip_pins": [], "cert_fingerprints": []
        }]);
        assert_eq!(
            Policy::parse(&v.to_string()).err(),
            Some(PolicyError::InvalidValue {
                field: "network.allowlist[id=dst_a].host".into(),
                reason: format!("must be a hostname: {}", hostname_rule()),
            }),
            "{host}"
        );
    }
}

// -- Property tests --
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        // Whatever is_ascii_hostname accepts obeys every part of the rule. There are three sources,
        // since none alone gets to all parts: random text from `\PC` (the characters), the alphabet
        // of hosts (empty labels, '-' at either end of a label; proptest prefers '.' and '-', so
        // the labels stay short), and long labels (length of a label and of the whole).
        //
        // LIMIT: only what is accepted is checked. The cell never notices a rule that is too
        // strict, nor reliably the step from 253 to 254. What must be accepted is in other cells:
        // digits, '-' inside a label and Punycode in `ascii_hostname_valid`, upper case in
        // `a_checked_host_exists_only_within_the_rule_and_keeps_the_host_as_given`, labels of one
        // character in `hostname_one_char_labels_accepted`, of 63 in
        // `hostname_label_63_chars_accepted`, and the length in `hostname_253_chars_accepted` and
        // `hostname_254_chars_rejected`.
        #[test]
        fn fuzz_is_ascii_hostname_postconditions(
            input in prop_oneof![
                "\\PC{0,300}",
                "[a-zA-Z0-9.-]{0,300}",
                "[a-z0-9]{50,70}(\\.[a-z0-9]{50,70}){0,4}"
            ]
        ) {
            if is_ascii_hostname(&input) {
                prop_assert!(!input.is_empty(), "accepted empty hostname");
                prop_assert!(input.len() <= 253, "accepted hostname > 253 chars");
                for label in input.split('.') {
                    prop_assert!(!label.is_empty(),
                        "accepted hostname with empty label: {:?}", input);
                    prop_assert!(label.len() <= 63,
                        "accepted label > 63 chars: {:?}", label);
                    prop_assert!(!label.starts_with('-'),
                        "accepted label starting with hyphen: {:?}", label);
                    prop_assert!(!label.ends_with('-'),
                        "accepted label ending with hyphen: {:?}", label);
                    prop_assert!(label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                        "accepted label with invalid char: {:?}", label);
                }
            }
        }

        // For every host that `CheckedHost` accepts, its TLS server name gives the same text: the
        // `Host` header is made from it (`http_client.rs::post`). There are two sources: the
        // alphabet of hosts with upper case and labels of digits, and IPv4 addresses in dotted
        // decimal, always accepted.
        #[test]
        fn a_checked_hosts_server_name_names_the_host_as_given(
            host in "[a-zA-Z0-9-]{1,12}(\\.[a-zA-Z0-9-]{1,12}){0,3}",
            octets in any::<[u8; 4]>()
        ) {
            if let Some(checked) = CheckedHost::checked(&host) {
                prop_assert_eq!(checked.server_name().to_str(), host.as_str());
            }
            let ipv4 = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
            let checked = CheckedHost::checked(&ipv4);
            prop_assert!(checked.is_some(), "an IPv4 address in dotted decimal is a host: {}", ipv4);
            if let Some(checked) = checked {
                prop_assert_eq!(checked.server_name().to_str(), ipv4.as_str());
            }
        }

        // An IPv4 address has a `CheckedHost` only in four decimal parts. The ways to write it are
        // those of `inet_aton`, which `getaddrinfo` reads too: one to four parts, each decimal,
        // octal (leading 0) or hex (`0x`, `0X`); the first parts are one byte each, and the last one
        // fills the rest.
        // Any other than four decimal parts loads neither as a name nor as an address, since the
        // check of the class in the load (`CheckedDestination::checked`) would not recognize it.
        #[test]
        fn an_ipv4_address_has_a_checked_host_only_in_four_decimal_parts(
            address in any::<u32>(),
            parts in 1usize..=4,
            forms in prop::array::uniform4(0u8..4)
        ) {
            let [first, second, third, fourth] = address.to_be_bytes().map(u32::from);
            let values = match parts {
                1 => vec![address],
                2 => vec![first, address & 0x00ff_ffff],
                3 => vec![first, second, address & 0xffff],
                _ => vec![first, second, third, fourth],
            };
            let host = values
                .iter()
                .zip(forms)
                .map(|(value, form)| match form {
                    0 => format!("{value}"),
                    1 => format!("0{value:o}"),
                    2 => format!("0x{value:x}"),
                    _ => format!("0X{value:X}"),
                })
                .collect::<Vec<_>>()
                .join(".");
            let four_decimal_parts = parts == 4 && forms == [0; 4];
            prop_assert_eq!(
                CheckedHost::checked(&host).is_some(),
                four_decimal_parts,
                "{}",
                host
            );
        }
    }
}
