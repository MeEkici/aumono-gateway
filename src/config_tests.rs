//! The tests of `config`, included via `#[path]` in `config.rs` (`mod tests`; `super::` =
//! `config`).

use super::*;

// -- The template, a provider of one's own, and fields that do not exist --

#[test]
fn anthropic_descriptor_values_correct() {
    let d = anthropic_descriptor();
    assert_eq!(d.name, "anthropic");
    assert_eq!(d.host, "api.anthropic.com");
    assert_eq!(d.port, 443);
    assert_eq!(d.meta.api_version, "2026-10-21");
    assert_eq!(d.meta.content_type, "application/json");
    assert_eq!(d.meta.api_path, "/v1/messages");
    assert_eq!(d.meta.auth_header_name, "x-api-key");
    assert!(d.meta.auth_header_prefix.is_empty());
    assert_eq!(d.meta.version_header_name, "anthropic-version");
    #[cfg(feature = "mock-connector")]
    assert!(d.mock.is_none());
}

#[test]
fn anthropic_descriptor_passes_validation() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    validate(&config).expect("anthropic descriptor must be valid");
}

/// A second provider, as the questions of the CLI build one: `Authorization: Bearer`, no version
/// header.
pub(crate) fn bearer_provider() -> ProviderDescriptor {
    ProviderDescriptor {
        name: "openai".to_string(),
        host: "api.openai.com".to_string(),
        port: HTTPS_PORT,
        meta: ProviderMeta {
            api_version: String::new(),
            content_type: "application/json".to_string(),
            api_path: "/v1/chat/completions".to_string(),
            auth_header_name: "Authorization".to_string(),
            auth_header_prefix: "Bearer ".to_string(),
            version_header_name: String::new(),
            model_field_name: "model".to_string(),
        },
        #[cfg(feature = "mock-connector")]
        mock: None,
    }
}

/// The answers to the questions of `gateway add openai` that give [`bearer_provider`], one line
/// each: host, port, path, kind of auth header, version header, model field.
pub(crate) const BEARER_ANSWERS: &str = "api.openai.com\n\n/v1/chat/completions\n1\n\n\n";

#[test]
fn a_bearer_provider_stands_beside_the_template() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor(), bearer_provider()],
    };
    validate(&config).expect("both providers must coexist without name collision");
}

#[test]
fn a_bearer_provider_survives_the_toml_roundtrip() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![bearer_provider()],
    };
    let toml_str = to_toml(&config);
    let parsed: GatewayConfig = toml::from_str(&toml_str).expect("parse");
    assert_eq!(config, parsed, "roundtrip must preserve all fields");
}

#[test]
fn serde_deny_unknown_fields_config() {
    let toml_str = r#"
            unknown_field = true

            [[providers]]
            name = "anthropic"
            host = "api.anthropic.com"
            port = 443

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            api_path = "/v1/messages"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = "anthropic-version"
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str)
        .expect_err("unknown fields must be rejected (fail-closed)");
    assert_eq!(
        err.message(),
        "unknown field `unknown_field`, expected one of `socket_group`, `door_port`, `providers`"
    );
}

#[test]
fn serde_deny_unknown_fields_provider() {
    let toml_str = r#"
            [[providers]]
            name = "anthropic"
            host = "api.anthropic.com"
            port = 443
            secret_key = "sk-1234"

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            api_path = "/v1/messages"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = "anthropic-version"
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str)
        .expect_err("unknown provider fields must be rejected");
    assert!(
        err.message()
            .starts_with("unknown field `secret_key`, expected one of `name`, `host`, "),
        "{err}"
    );
}

#[test]
fn serde_deny_unknown_fields_meta() {
    let toml_str = r#"
            [[providers]]
            name = "anthropic"
            host = "api.anthropic.com"
            port = 443

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            api_path = "/v1/messages"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = "anthropic-version"
            secret = "leak"
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str)
        .expect_err("unknown meta fields must be rejected");
    assert!(
        err.message()
            .starts_with("unknown field `secret`, expected one of `api_version`, "),
        "{err}"
    );
}

#[test]
fn serde_deny_unknown_fields_mock() {
    let toml_str = r#"
            [[providers]]
            name = "test-mock"
            host = "mock.local"
            port = 443

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            api_path = "/v1/mock"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = ""

            [providers.mock]
            mode = "ok"
            status_code = 200
            latency_ms = 0
            secret_backdoor = true
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str)
        .expect_err("unknown mock fields must be rejected (fail-closed)");
    // With the feature the descriptor knows `mock` and refuses the field in it; without it the
    // section itself is unknown.
    #[cfg(feature = "mock-connector")]
    let unknown = "unknown field `secret_backdoor`, expected one of `mode`, `status_code`, \
                   `latency_ms`";
    #[cfg(not(feature = "mock-connector"))]
    let unknown = "unknown field `mock`, expected one of `name`, `host`, `port`, `meta`";
    assert_eq!(err.message(), unknown);
}

/// A config with the field `model_prefix`, which does not exist any more, is refused:
/// `config.rs::ProviderMeta` has `deny_unknown_fields`, without which serde would skip the field in
/// silence.
#[test]
fn sim_old_config_with_model_prefix_rejected() {
    let toml_str = r#"
            [[providers]]
            name = "anthropic"
            host = "api.anthropic.com"
            port = 443

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            model_prefix = "claude-"
            api_path = "/v1/messages"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = "anthropic-version"
        "#;
    let result: Result<GatewayConfig, _> = toml::from_str(toml_str);
    let err = result.expect_err("a config with the removed field must be rejected");
    assert!(
        err.message()
            .starts_with("unknown field `model_prefix`, expected one of `api_version`, "),
        "{err}"
    );
}

/// The counterpart: the same config without `model_prefix` parses and is valid, and each value is
/// in its own field.
#[test]
fn sim_config_without_model_prefix_fully_functional() {
    let toml_str = r#"
            [[providers]]
            name = "anthropic"
            host = "api.anthropic.com"
            port = 443

            [providers.meta]
            api_version = "2026-10-21"
            content_type = "application/json"
            api_path = "/v1/messages"
            auth_header_name = "x-api-key"
            auth_header_prefix = ""
            version_header_name = "anthropic-version"
        "#;
    let config: GatewayConfig =
        toml::from_str(toml_str).expect("config without model_prefix must parse");
    validate(&config).expect("config without model_prefix must pass validation");
    assert_eq!(config.providers.len(), 1);
    let p = &config.providers[0];
    assert_eq!(p.name, "anthropic");
    assert_eq!(p.host, "api.anthropic.com");
    assert_eq!(p.port, 443);
    assert_eq!(p.meta.api_version, "2026-10-21");
    assert_eq!(p.meta.content_type, "application/json");
    assert_eq!(p.meta.api_path, "/v1/messages");
    assert_eq!(p.meta.auth_header_name, "x-api-key");
    assert_eq!(p.meta.auth_header_prefix, "");
    assert_eq!(p.meta.version_header_name, "anthropic-version");
}

// -- The messages do not carry an unchecked value (I-26 class 3, `POLICY_SPEC` §3.2) --
// ⛔ Fixture trap: do NOT check `{err:?}`. `Debug` escapes ESC, and the cell would be blind; always
// check the text inside the variant.

/// The text of a `Validation`.
fn validation_msg(err: &ConfigError) -> &str {
    match err {
        ConfigError::Validation(m) => m,
        other => panic!("expected Validation, got: {other:?}"),
    }
}

#[test]
fn validate_hostname_rejects_control_bytes() {
    // ESC is ASCII, so `is_ascii()` would let it through; `policy_schema.rs::is_ascii_hostname`
    // does not.
    let mut d = anthropic_descriptor();
    d.host = "api\u{1b}[2J.example.com".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        format!(
            "provider 'anthropic': hostname invalid: {}",
            crate::policy_schema::hostname_rule()
        )
    );
}

/// A host that is no valid TLS server name is refused, by the same rule as in the allowlist;
/// `0x7f000001` is 127.0.0.1 written in hex.
#[test]
fn validate_hostname_rejects_a_host_that_is_no_tls_server_name() {
    assert_eq!(
        validate_hostname("example.com", "anthropic"),
        Ok(()),
        "fixture: a TLS server name passes"
    );
    for host in ["example.123", "0x7f000001"] {
        assert_eq!(
            validate_hostname(host, "anthropic"),
            Err(ConfigError::Validation(format!(
                "provider 'anthropic': hostname invalid: {}",
                crate::policy_schema::hostname_rule()
            ))),
            "{host}"
        );
    }
}

#[test]
fn provider_name_error_does_not_leak_value() {
    let mut d = anthropic_descriptor();
    d.name = "evil\u{1b}[2J".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(!msg.contains('\u{1b}'), "raw name in message: {msg:?}");
}

#[test]
fn hostname_error_does_not_leak_value() {
    let mut d = anthropic_descriptor();
    d.host = "api\u{1b}[2J.example.com".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(!msg.contains('\u{1b}'), "raw host in message: {msg:?}");
}

#[test]
fn header_name_error_does_not_leak_value() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = "x-key-\u{e4}\u{1b}".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(
        !msg.contains('\u{1b}'),
        "raw header name in message: {msg:?}"
    );
}

#[test]
fn api_path_missing_slash_error_does_not_leak_value() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "v1\u{1b}[2J".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(!msg.contains('\u{1b}'), "raw api_path in message: {msg:?}");
}

#[test]
fn api_path_non_ascii_error_does_not_leak_value() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1\u{e4}".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(!msg.contains('\u{e4}'), "raw api_path in message: {msg:?}");
}

#[test]
fn api_path_traversal_error_does_not_leak_value() {
    // The check for `..` comes BEFORE that for control characters, and ESC is ASCII.
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/..\u{1b}[2J".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    let msg = validation_msg(&err);
    assert!(!msg.contains('\u{1b}'), "raw api_path in message: {msg:?}");
}

#[test]
fn validate_rejects_empty_provider_name() {
    let mut d = anthropic_descriptor();
    d.name = "".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(err, ConfigError::Validation("provider name empty".into()));
}

#[test]
fn validate_rejects_uppercase_provider_name() {
    let mut d = anthropic_descriptor();
    d.name = "Anthropic".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_err());
}

#[test]
fn validate_rejects_leading_hyphen() {
    let mut d = anthropic_descriptor();
    d.name = "-anthropic".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_err());
}

#[test]
fn validate_rejects_trailing_hyphen() {
    let mut d = anthropic_descriptor();
    d.name = "anthropic-".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_err());
}

#[test]
fn validate_rejects_duplicate_provider_names() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor(), anthropic_descriptor()],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        err,
        ConfigError::Validation("duplicate provider name: anthropic".into())
    );
}

#[test]
fn validate_accepts_empty_providers() {
    // A gateway with tunnels alone (POLICY_SPEC §11) has no provider; a request to one fails in
    // `proxy_ai_routes.rs::lookup_provider`.
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    };
    validate(&config).expect("empty provider list must be valid (§11 tunnel-only)");
}

#[test]
fn validate_rejects_empty_host() {
    let mut d = anthropic_descriptor();
    d.host = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert_eq!(
        validate(&config).unwrap_err(),
        ConfigError::Validation("provider 'anthropic': hostname empty".into())
    );
}

/// A provider has exactly ONE target (`host` and `port`). A config that names several hosts for it
/// does not load: not as a list in `host`, not with `default_hosts`, and not in the form with
/// `base_url`.
///
/// The counterpart with one host loads; without it each refusal could come from a broken text of
/// the fixture.
#[test]
fn a_config_naming_two_hosts_for_one_provider_does_not_load() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let load_with = |provider_lines: &str| {
        std::fs::write(
            &path,
            format!(
                "[[providers]]\nname = \"dual\"\n{provider_lines}\n[providers.meta]\napi_path = \"/v1/messages\"\n"
            ),
        )
        .expect("fixture: config file");
        load(&path)
    };

    let one_host = load_with("host = \"one.dual.test\"\nport = 443\n")
        .expect("fixture: the same provider with one host loads");
    assert_eq!(one_host.providers[0].host, "one.dual.test");

    let cases = [
        (
            "host = [\"one.dual.test\", \"two.dual.test\"]\nport = 443\n",
            "line 3, column 8: invalid type: sequence, expected a string",
        ),
        (
            "host = \"one.dual.test\"\nport = 443\ndefault_hosts = [\"one.dual.test\", \"two.dual.test\"]\n",
            "line 5, column 1: unknown field `default_hosts`, expected one of `name`, `host`, ",
        ),
        (
            "base_url = \"https://one.dual.test\"\ndefault_hosts = [\"one.dual.test\", \"two.dual.test\"]\n",
            "line 3, column 1: unknown field `base_url`, expected one of `name`, `host`, ",
        ),
    ];
    for (provider_lines, cause) in cases {
        match load_with(provider_lines) {
            Err(ConfigError::Parse(msg)) => assert!(
                msg.starts_with(&format!("TOML parse error at {cause}")),
                "the rejection must name its cause ({cause}): {msg}"
            ),
            other => panic!("two hosts for one provider must not load ({cause}): {other:?}"),
        }
    }
}

#[test]
fn validate_rejects_unicode_hostname() {
    let mut d = anthropic_descriptor();
    d.host = "api.ünthropïc.com".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert_eq!(
        validate(&config).unwrap_err(),
        ConfigError::Validation(
            "provider 'anthropic': hostname invalid: labels of a-z, A-Z, 0-9 and '-' (1-63 \
             characters, no '-' at either end), joined by '.', at most 253 characters, the \
             last label not a number: not only digits unless the host is an IPv4 address in \
             dotted decimal without leading zeros, and not '0x' or '0X' alone or followed by \
             hex digits; use Punycode for IDN"
                .into()
        )
    );
}

/// `ProviderName::parse` IS `validate_provider_name`: the same decision and the same error for each
/// name here, and `as_str` returns the name unchanged.
///
/// Fixture: the cell checks that valid and invalid names are both there.
#[test]
fn provider_name_parse_is_the_validator() {
    let longest = "a".repeat(64);
    let too_long = "a".repeat(65);
    let cases = [
        "anthropic",
        "a",
        "0",
        "a-b",
        longest.as_str(),
        "",
        "A",
        "a_b",
        "-a",
        "a-",
        "a b",
        "\u{e4}",
        too_long.as_str(),
    ];
    let mut accepted = 0;
    let mut rejected = 0;
    for name in cases {
        match (validate_provider_name(name), ProviderName::parse(name)) {
            (Ok(()), Ok(parsed)) => {
                assert_eq!(parsed.as_str(), name, "{name:?}");
                accepted += 1;
            }
            (Err(want), Err(got)) => {
                assert_eq!(got, want, "{name:?}");
                rejected += 1;
            }
            (want, got) => panic!("{name:?}: validator {want:?} vs parse {got:?}"),
        }
    }
    assert_eq!(
        (accepted, rejected),
        (5, 8),
        "fixture: both classes present"
    );
}

#[test]
fn validate_rejects_empty_meta_fields() {
    // `api_version` and `auth_header_name` are not here, as they may be empty.
    for field in &["content_type", "api_path"] {
        let mut d = anthropic_descriptor();
        match *field {
            "content_type" => d.meta.content_type = "".into(),
            "api_path" => d.meta.api_path = "".into(),
            _ => unreachable!(),
        }
        let config = GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![d],
        };
        assert!(validate(&config).is_err(), "empty {field} must be rejected");
    }
}

#[test]
fn validate_rejects_provider_name_too_long() {
    let mut d = anthropic_descriptor();
    d.name = "a".repeat(65);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_err());
}

#[test]
fn validate_rejects_hostname_too_long() {
    let mut d = anthropic_descriptor();
    d.host = "a".repeat(254);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert_eq!(
        validate(&config).unwrap_err(),
        ConfigError::Validation("provider 'anthropic': hostname too long: 254 > 253".into())
    );
}

/// The port of a provider: 0 is refused, 1 and 65535 are the limits and valid. The type rules out
/// anything above them, so 65536 in the file does not parse.
#[test]
fn validate_port_bounds() {
    let with_port = |port: u16| {
        let mut d = anthropic_descriptor();
        d.port = port;
        validate(&GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![d],
        })
    };
    assert_eq!(
        with_port(0),
        Err(ConfigError::Validation(
            "provider 'anthropic': port must be a number from 1 to 65535".into()
        ))
    );
    assert_eq!(with_port(1), Ok(()));
    assert_eq!(with_port(65535), Ok(()));

    let toml_str = "[[providers]]\nname = \"anthropic\"\nhost = \"api.anthropic.com\"\nport = 65536\n\n[providers.meta]\napi_path = \"/v1/messages\"\n";
    let err =
        toml::from_str::<GatewayConfig>(toml_str).expect_err("a port above 65535 must not parse");
    assert_eq!(
        err.message(),
        "invalid value: integer `65536`, expected u16"
    );
}

#[test]
fn validate_rejects_api_path_without_leading_slash() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "v1/messages".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_path must start with /"
    );
}

#[test]
fn validate_rejects_api_path_with_dot_dot() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/../etc/passwd".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_path must not contain .. or percent-encoding"
    );
}

#[test]
fn validate_rejects_api_path_with_newline() {
    // A line break in the path would smuggle a header into the request.
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/messages\r\nHost: evil.com".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "newline in api_path must be rejected"
    );
}

#[test]
fn validate_rejects_api_path_with_space() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/ messages".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "space in api_path must be rejected"
    );
}

#[test]
fn validate_rejects_api_path_with_null_byte() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/messages\0".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "null byte in api_path must be rejected"
    );
}

// `%252e%252e` is `..` encoded twice, which a check for `%2e` would miss. So every `%` is refused.
#[test]
fn validate_rejects_api_path_with_percent_encoding() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/%252e%252e/etc".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "double-encoded traversal must be rejected"
    );
}

// A server can normalize the fullwidth full stop (U+FF0E) to `.`. So everything outside ASCII is
// refused.
#[test]
fn validate_rejects_api_path_with_unicode() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/\u{FF0E}\u{FF0E}/etc".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_path must be ASCII (no Unicode)"
    );
}

#[test]
fn validate_accepts_valid_api_path() {
    // The counterpart: the path of the template is valid.
    let d = anthropic_descriptor();
    assert_eq!(d.meta.api_path, "/v1/messages");
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_ok());
}

/// Next to `..`: a single dot in the path is allowed.
#[test]
fn validate_accepts_api_path_with_a_single_dot() {
    let mut d = anthropic_descriptor();
    d.meta.api_path = "/v1/.hidden/endpoint".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    validate(&config).expect("a single dot is not `..`");
}

/// `CheckedConfig::provider` pairs each provider with the parts of its own request; it does not
/// find a name that is not there.
#[test]
fn checked_config_pairs_each_provider_with_its_request() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor(), bearer_provider()],
    };
    let checked = CheckedConfig::check(config).expect("fixture: both providers pass");
    let paths: Vec<(&str, &str)> = ["anthropic", "openai"]
        .iter()
        .map(|name| {
            let (descriptor, request) = checked.provider(name).expect("each provider is there");
            (descriptor.name.as_str(), request.path().as_str())
        })
        .collect();
    assert_eq!(
        paths,
        [
            ("anthropic", "/v1/messages"),
            ("openai", "/v1/chat/completions")
        ]
    );
    assert!(checked.provider("missing").is_none());
}

/// The root is `/`, and it passes the rule for a path.
#[test]
fn the_root_path_is_slash_and_passes_the_rule() {
    assert_eq!(ApiPath::root().as_str(), "/");
    let parsed = ApiPath::parse("/", "anthropic").expect("`/` passes the rule");
    assert_eq!(parsed.as_str(), "/");
}

// -- The headers of a request --

#[path = "config_headers_tests.rs"]
mod headers;

// -- model_field_name --

/// An empty `model_field_name` is refused: the gate for the model
/// (`proxy_schema.rs::verify_body_model`) would have no field to compare.
#[test]
fn validate_rejects_empty_model_field_name() {
    let mut d = anthropic_descriptor();
    d.meta.model_field_name = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert!(
        matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': model_field_name empty (the body-model gate needs a field name)"),
        "an empty model_field_name must be rejected: {err}"
    );
}

/// `model_field_name` has at most 64 bytes: 64 load, 65 do not.
#[test]
fn model_field_name_of_64_bytes_passes_and_of_65_is_rejected() {
    let config_with = |name: String| {
        let mut d = anthropic_descriptor();
        d.meta.model_field_name = name;
        GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![d],
        }
    };
    validate(&config_with("m".repeat(64))).expect("64 bytes pass");
    let err = validate(&config_with("m".repeat(65))).unwrap_err();
    assert!(
        matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': model_field_name too long: 65 > 64"),
        "65 bytes must be rejected: {err}"
    );
}

/// `model_field_name` is ASCII without control characters. A character outside ASCII and a control
/// character are refused each on its own, with the same message.
///
/// Fixture trap: each case must break exactly one of the two conditions, which the cell checks.
#[test]
fn validate_rejects_model_field_name_with_non_ascii_or_control() {
    for name in ["mod\u{e9}l", "mo\x1bdel"] {
        let non_ascii = !name.is_ascii();
        let control = name.bytes().any(|b| b.is_ascii_control());
        assert!(
            non_ascii != control,
            "fixture: {name:?} breaks exactly one of the two conditions"
        );
        let mut d = anthropic_descriptor();
        d.meta.model_field_name = name.to_string();
        let config = GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![d],
        };
        let err = validate(&config).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation(ref s)
                    if s == "provider 'anthropic': model_field_name must be ASCII without control characters"),
            "{name:?} must be rejected: {err}"
        );
    }
}

// -- Reading and writing `config.toml` --

#[path = "config_file_tests.rs"]
mod file;

// -- find_provider --

#[test]
fn find_provider_existing() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    let found = find_provider(&config, "anthropic");
    assert!(found.is_some());
    assert_eq!(found.unwrap().name, "anthropic");
}

#[test]
fn find_provider_nonexistent() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    assert!(find_provider(&config, "openai").is_none());
}

#[test]
fn find_provider_case_sensitive() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    assert!(
        find_provider(&config, "Anthropic").is_none(),
        "lookup must be case-sensitive"
    );
}

// -- Several providers --

#[test]
fn validate_multiple_providers() {
    let mut d2 = anthropic_descriptor();
    d2.name = "other-provider".into();
    d2.host = "api.other.com".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor(), d2],
    };
    validate(&config).expect("two distinct providers must be valid");
    assert_eq!(config.providers.len(), 2);
}

// -- The text of the errors --

#[test]
fn config_error_display_deterministic() {
    let e1 = ConfigError::Io("test".into());
    let e2 = ConfigError::Parse("test".into());
    let e3 = ConfigError::Validation("test".into());
    assert_eq!(format!("{e1}"), "config io: test");
    assert_eq!(format!("{e2}"), "config parse: test");
    assert_eq!(format!("{e3}"), "config validation: test");
}

// -- MockConfig --

#[cfg(feature = "mock-connector")]
fn mock_provider(mode: MockMode, status_code: u16, latency_ms: u32) -> ProviderDescriptor {
    ProviderDescriptor {
        name: "test-mock".to_string(),
        host: "mock.local".to_string(),
        port: 443,
        meta: ProviderMeta {
            api_version: String::new(),
            content_type: "application/json".to_string(),
            api_path: "/v1/mock".to_string(),
            auth_header_name: "x-api-key".to_string(),
            auth_header_prefix: String::new(),
            version_header_name: String::new(),
            model_field_name: "model".to_string(),
        },
        mock: Some(MockConfig {
            mode,
            status_code,
            latency_ms,
        }),
    }
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_ok_parses() {
    let p = mock_provider(MockMode::Ok, 200, 0);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    assert!(validate(&config).is_ok());
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_error_parses() {
    let p = mock_provider(MockMode::Error, 503, 0);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    assert!(validate(&config).is_ok());
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_timeout_parses() {
    let p = mock_provider(MockMode::Timeout, 200, 5000);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    assert!(validate(&config).is_ok());
}

/// A `config.toml` with a mock provider in the mode `mode`.
#[cfg(feature = "mock-connector")]
fn mock_config_toml_with_mode(mode: &str) -> String {
    format!(
        "[[providers]]\nname = \"test-mock\"\nhost = \"mock.local\"\nport = 443\n\n\
         [providers.meta]\napi_path = \"/v1/mock\"\n\n\
         [providers.mock]\nmode = \"{mode}\"\nstatus_code = 200\nlatency_ms = 1\n"
    )
}

/// A mode that does not exist does not load. The message is one line with the place and the allowed
/// names, the same for every value; the value that was read is never in it (I-26 class 3).
///
/// Fixture: the line and the column come from the display of the `toml` crate
/// (`test_support.rs::toml_parse_error_line`), not from the code of the config.
#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_invalid_mode_rejected() {
    for mode in ["crash", "OK", "", "timeouts", " ok"] {
        let input = mock_config_toml_with_mode(mode);
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, &input).expect("fixture: write config");
        let loaded = load(&path);
        let Err(ConfigError::Parse(msg)) = loaded else {
            panic!("{mode:?}: expected a parse error, got {loaded:?}");
        };
        let expected = crate::test_support::toml_parse_error_line(&input);
        assert!(
            expected.ends_with(": mock mode invalid (allowed: ok, error, timeout, panic)"),
            "{mode:?}: {expected}"
        );
        assert_eq!(msg, expected, "{mode:?}");
    }
}

/// The four modes are read and written under their names: `to_toml` writes each name back as it was
/// read, and the text reads as the same config.
#[cfg(feature = "mock-connector")]
#[test]
fn mock_modes_keep_their_names_in_config_toml() {
    for name in ["ok", "error", "timeout", "panic"] {
        let config =
            parse_toml(&mock_config_toml_with_mode(name)).expect("fixture: the config parses");
        let written = to_toml(&config);
        assert!(
            written.contains(&format!("\nmode = \"{name}\"\n")),
            "{name}: {written}"
        );
        assert_eq!(parse_toml(&written), Ok(config), "{name}");
    }
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_timeout_zero_latency_rejected() {
    let p = mock_provider(MockMode::Timeout, 200, 0);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'test-mock': mock mode=timeout requires latency_ms > 0"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_status_code_out_of_range_rejected() {
    let p = mock_provider(MockMode::Error, 0, 0);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'test-mock': mock status_code 0 out of range 100-599"
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_none_is_real_provider() {
    let d = anthropic_descriptor();
    assert!(!is_mock_provider(&d));
    assert!(d.mock.is_none());
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_toml_roundtrip() {
    let p = mock_provider(MockMode::Ok, 200, 0);
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![p],
    };
    let toml_str = to_toml(&config);
    assert!(
        toml_str
            .ends_with("\n[providers.mock]\nmode = \"ok\"\nstatus_code = 200\nlatency_ms = 0\n"),
        "{toml_str}"
    );
    let parsed: GatewayConfig = toml::from_str(&toml_str).unwrap();
    assert!(parsed.providers[0].mock.is_some());
    assert_eq!(
        parsed.providers[0].mock.as_ref().unwrap().mode,
        MockMode::Ok
    );
}

#[cfg(feature = "mock-connector")]
#[test]
fn mock_config_absent_in_toml_is_none() {
    // The template has no mock.
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    let toml_str = to_toml(&config);
    assert!(
        !toml_str.contains("[providers.mock]"),
        "no mock section for real provider"
    );
    let parsed: GatewayConfig = toml::from_str(&toml_str).unwrap();
    assert!(parsed.providers[0].mock.is_none());
}

/// A config with a complete provider WITHOUT a section for a mock; `extra` comes behind it.
#[cfg(not(feature = "mock-connector"))]
fn release_config_toml(extra: &str) -> String {
    format!(
        r#"
[[providers]]
name = "test-mock"
host = "mock.local"
port = 443

[providers.meta]
api_version = ""
content_type = "application/json"
api_path = "/v1/mock"
auth_header_name = "x-api-key"
auth_header_prefix = ""
version_header_name = ""
model_field_name = "model"
{extra}"#
    )
}

/// The build that ships, without the feature `mock-connector`, REFUSES a config with
/// `[providers.mock]` (`deny_unknown_fields` of `config.rs::ProviderDescriptor`). If it skipped the
/// section in silence, a request meant as a dry run would REALLY go out.
///
/// ⛔ Fixture trap: the same config without the section MUST load; otherwise the refusal could come
/// from a broken text of the fixture.
#[cfg(not(feature = "mock-connector"))]
#[test]
fn release_build_rejects_mock_config() {
    let with_mock = release_config_toml(
        "\n[providers.mock]\nmode = \"ok\"\nstatus_code = 200\nlatency_ms = 0\n",
    );
    let err = toml::from_str::<GatewayConfig>(&with_mock)
        .expect_err("release build MUST reject a config carrying [providers.mock]");
    assert_eq!(
        err.message(),
        "unknown field `mock`, expected one of `name`, `host`, `port`, `meta`"
    );

    // The counterpart: the same config WITHOUT the section loads.
    let without_mock = release_config_toml("");
    let ok: GatewayConfig =
        toml::from_str(&without_mock).expect("the same config without [providers.mock] must load");
    assert_eq!(ok.providers.len(), 1, "fixture self-check: one provider");
    assert_eq!(ok.providers[0].name, "test-mock");
}

#[cfg(feature = "mock-connector")]
#[test]
fn is_mock_provider_detects_mock() {
    let p = mock_provider(MockMode::Ok, 200, 0);
    assert!(is_mock_provider(&p));
}

// -- Property tests --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        /// Every name that `validate_provider_name` takes is [a-z0-9-]{1,64} without a hyphen at
        /// either end.
        #[test]
        fn fuzz_validate_provider_name_never_panics(s in "\\PC{0,100}") {
            let result = validate_provider_name(&s);
            if result.is_ok() {
                prop_assert!(!s.is_empty());
                prop_assert!(s.len() <= 64);
                prop_assert!(s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
                prop_assert!(!s.starts_with('-'));
                prop_assert!(!s.ends_with('-'));
            }
        }

        /// Every host that `validate_hostname` takes is ASCII and has from 1 to 253 characters.
        #[test]
        fn fuzz_validate_hostname_never_panics(s in "\\PC{0,300}") {
            let result = validate_hostname(&s, "anthropic");
            if result.is_ok() {
                prop_assert!(!s.is_empty());
                prop_assert!(s.len() <= 253);
                prop_assert!(s.is_ascii());
            }
        }

        /// The name of a header passes the rule exactly when each byte is a `tchar`
        /// (RFC 9110 §5.6.2) and it is none of the eleven reserved names, in any case. The empty
        /// name passes too; that one is for the caller.
        #[test]
        fn fuzz_validate_header_name_accepts_exactly_the_unreserved_tokens(
            name in header_name_candidate(),
        ) {
            prop_assert_eq!(
                validate_header_name(&name, "auth_header_name", "p").is_ok(),
                is_token(&name) && !is_reserved_header_name(&name),
                "{:?}",
                name
            );
        }

        /// Takes the valid template and puts a random value into ONE field. If the config still
        /// passes the check, it must keep every rule. Random TOML would hardly ever pass; this way
        /// some values do.
        ///
        /// ⛔ Fixture trap: the port comes from a strategy with the limits 0, 1 and 65535, as a
        /// random value would hardly ever be 0.
        #[test]
        fn prop_config_mutator_postconditions(
            field in 0usize..9,
            value in "\\PC{0,200}",
            port in prop_oneof![Just(0u16), Just(1u16), Just(65535u16), any::<u16>()],
        ) {
            let valid = anthropic_descriptor();

            let baseline = GatewayConfig {
                socket_group: None,
                door_port: None,
                providers: vec![valid.clone()],
            };
            prop_assert!(validate(&baseline).is_ok(),
                "anthropic_descriptor must be valid");

            let mut desc = valid;
            match field {
                0 => desc.name = value.clone(),
                1 => desc.host = value.clone(),
                2 => desc.meta.api_version = value.clone(),
                3 => desc.meta.content_type = value.clone(),
                4 => desc.meta.api_path = value.clone(),
                5 => desc.meta.auth_header_name = value.clone(),
                6 => desc.meta.auth_header_prefix = value.clone(),
                7 => desc.meta.version_header_name = value.clone(),
                8 => desc.port = port,
                _ => unreachable!(),
            }

            let config = GatewayConfig {
                socket_group: None,
                door_port: None,
                providers: vec![desc],
            };
            if validate(&config).is_ok() {
                let p = &config.providers[0];

                // The name: [a-z0-9-]{1,64}, no hyphen at either end.
                prop_assert!(!p.name.is_empty(), "name empty after validate");
                prop_assert!(p.name.len() <= 64, "name > 64 after validate");
                prop_assert!(p.name.chars().all(|c|
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                    "name invalid chars after validate: {:?}", p.name);
                prop_assert!(!p.name.starts_with('-'),
                    "name leading hyphen after validate");
                prop_assert!(!p.name.ends_with('-'),
                    "name trailing hyphen after validate");

                // The host: ASCII, from 1 to 253 characters. The port: not 0.
                prop_assert!(!p.host.is_empty(), "host empty after validate");
                prop_assert!(p.host.is_ascii(), "host non-ASCII after validate");
                prop_assert!(p.host.len() <= 253, "host > 253 after validate");
                prop_assert!(p.port != 0, "port 0 after validate");

                // The path: a '/' at the start, ASCII, no `..`, no `%`, no control characters or
                // spaces.
                prop_assert!(p.meta.api_path.starts_with('/'),
                    "api_path no leading / after validate: {:?}", p.meta.api_path);
                prop_assert!(p.meta.api_path.is_ascii(),
                    "api_path must be ASCII after validate: {:?}", p.meta.api_path);
                prop_assert!(!p.meta.api_path.contains(".."),
                    "api_path contains .. after validate: {:?}", p.meta.api_path);
                prop_assert!(!p.meta.api_path.contains('%'),
                    "api_path contains percent-encoding after validate");
                prop_assert!(!p.meta.api_path.bytes().any(|b| b.is_ascii_control() || b == b' '),
                    "api_path has control/space after validate: {:?}", p.meta.api_path);

                // `content_type` is not empty.
                prop_assert!(!p.meta.content_type.is_empty(),
                    "content_type empty after validate");
                // The version header: the name and the value are both set or both empty.
                prop_assert!(
                    p.meta.api_version.is_empty() == p.meta.version_header_name.is_empty(),
                    "coupling violated after validate: api_version={:?}, version_header_name={:?}",
                    p.meta.api_version, p.meta.version_header_name
                );

                // The name of the auth header, if there is one: a token and not reserved.
                if !p.meta.auth_header_name.is_empty() {
                    prop_assert!(is_token(&p.meta.auth_header_name),
                        "auth_header_name no token after validate: {:?}", p.meta.auth_header_name);
                    prop_assert!(!is_reserved_header_name(&p.meta.auth_header_name),
                        "auth_header_name reserved after validate: {:?}", p.meta.auth_header_name);
                }
                // Without a name there is no prefix.
                if p.meta.auth_header_name.is_empty() {
                    prop_assert!(p.meta.auth_header_prefix.is_empty(),
                        "auth_header_prefix set but auth_header_name empty after validate");
                }

                // The prefix: ASCII, no control characters.
                prop_assert!(p.meta.auth_header_prefix.is_ascii(),
                    "auth_header_prefix non-ASCII after validate");
                prop_assert!(!p.meta.auth_header_prefix.bytes().any(|b| b.is_ascii_control()),
                    "auth_header_prefix has control chars after validate");

                // The name of the version header, if there is one: a token, not reserved, and
                // another one than that of the auth header.
                if !p.meta.version_header_name.is_empty() {
                    prop_assert!(is_token(&p.meta.version_header_name),
                        "version_header_name no token after validate: {:?}", p.meta.version_header_name);
                    prop_assert!(!is_reserved_header_name(&p.meta.version_header_name),
                        "version_header_name reserved after validate: {:?}", p.meta.version_header_name);
                    prop_assert!(
                        p.meta.auth_header_name.to_lowercase() != p.meta.version_header_name.to_lowercase(),
                        "auth and version header name equal after validate: {:?}", p.meta.version_header_name);
                }
            }
        }
    }

    /// Any string, with the characters that need an escape (`"`, `\`, U+0000 to U+001F, U+007F)
    /// often on purpose, as a random string would seldom have them.
    fn any_config_string() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            prop_oneof![
                Just('"'),
                Just('\\'),
                (0u32..=0x1f).prop_map(|c| char::from_u32(c).expect("fixture: U+0000-U+001F")),
                Just('\u{7f}'),
                any::<char>(),
            ],
            0..16,
        )
        .prop_map(|chars| chars.into_iter().collect())
    }

    /// The eleven reserved names in lower case: the expected value of the property tests, apart
    /// from the constant in the code.
    const RESERVED_HEADER_NAMES_LOWER: [&str; 11] = [
        "host",
        "content-length",
        "connection",
        "content-type",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "keep-alive",
        "proxy-connection",
        "expect",
    ];

    /// Whether each byte is a `tchar` (RFC 9110 §5.6.2), as the expected value: built here and not
    /// taken from the code. The ranges are written out, as the code uses the ASCII functions of the
    /// standard library too.
    #[allow(clippy::manual_is_ascii_check)]
    fn is_token(name: &str) -> bool {
        name.bytes().all(|b| {
            (b'0'..=b'9').contains(&b)
                || (b'A'..=b'Z').contains(&b)
                || (b'a'..=b'z').contains(&b)
                || b"!#$%&'*+-.^_`|~".contains(&b)
        })
    }

    /// Whether this is one of the eleven reserved names, in any case, as the expected value.
    fn is_reserved_header_name(name: &str) -> bool {
        RESERVED_HEADER_NAMES_LOWER.contains(&name.to_lowercase().as_str())
    }

    /// Candidates for the name of a header: short sequences of ASCII and `ä`, so that every part of
    /// the rule occurs often, and the eleven reserved names in random case.
    fn header_name_candidate() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::collection::vec(
                prop_oneof![(0u8..=0x7f).prop_map(char::from), Just('\u{e4}')],
                0..12,
            )
            .prop_map(|chars| chars.into_iter().collect::<String>()),
            (0..RESERVED_HEADER_NAMES_LOWER.len(), any::<u16>()).prop_map(|(i, mask)| {
                RESERVED_HEADER_NAMES_LOWER[i]
                    .chars()
                    .enumerate()
                    .map(|(n, c)| {
                        if (mask >> (n % 16)) & 1 == 1 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        }
                    })
                    .collect::<String>()
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2_000))]

        /// The parser of the `toml` crate, an oracle of its own, reads what `to_toml` writes as
        /// exactly the same config: any string, any number, any mode of a mock, and from zero to
        /// two providers.
        #[test]
        fn to_toml_round_trips_through_the_toml_parser(
            group in proptest::option::of(any_config_string()),
            door_port in prop_oneof![Just(0u16), any::<u16>()],
            providers in 0usize..3,
            strings in proptest::collection::vec(any_config_string(), 9),
            numbers in (any::<u16>(), any::<u16>(), any::<u32>(), any::<bool>(), 0usize..4),
        ) {
            let descriptor = ProviderDescriptor {
                name: strings[0].clone(),
                host: strings[1].clone(),
                port: numbers.0,
                meta: ProviderMeta {
                    api_version: strings[2].clone(),
                    content_type: strings[3].clone(),
                    api_path: strings[4].clone(),
                    auth_header_name: strings[5].clone(),
                    auth_header_prefix: strings[6].clone(),
                    version_header_name: strings[7].clone(),
                    model_field_name: strings[8].clone(),
                },
                #[cfg(feature = "mock-connector")]
                mock: numbers.3.then(|| MockConfig {
                    mode: [MockMode::Ok, MockMode::Error, MockMode::Timeout, MockMode::Panic]
                        [numbers.4],
                    status_code: numbers.1,
                    latency_ms: numbers.2,
                }),
            };
            let config = GatewayConfig {
                socket_group: group,
                door_port: std::num::NonZeroU16::new(door_port),
                providers: std::iter::repeat_n(descriptor, providers).collect(),
            };
            let text = to_toml(&config);
            let back = parse_toml(&text)
                .map_err(|e| TestCaseError::fail(format!("{e}\n{text}")))?;
            prop_assert_eq!(back, config);
        }
    }
}
