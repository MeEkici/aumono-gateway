//! The headers of a request to a provider: their names, their values, and which fields go together.
//! Included via `#[path]` in `config_tests.rs` (`mod headers`). ⛔ PATH TRAP: `super::` is
//! `config::tests` here, NOT `config`.

use super::*;

// -- The auth header and the version header --

#[test]
fn validate_rejects_auth_header_name_with_crlf() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = "x-api-key\r\nEvil: injected".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "CRLF in auth_header_name must be rejected"
    );
}

#[test]
fn validate_rejects_auth_header_name_with_colon() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = "x-api-key: value".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "colon in auth_header_name must be rejected"
    );
}

#[test]
fn validate_rejects_auth_header_prefix_with_control_chars() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_prefix = "Bearer \r\nEvil: injected".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "CRLF in auth_header_prefix must be rejected"
    );
}

#[test]
fn validate_rejects_version_header_name_with_space() {
    let mut d = anthropic_descriptor();
    d.meta.version_header_name = "anthropic version".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_err(),
        "space in version_header_name must be rejected"
    );
}

/// I-25 (V10): the rule for a header name applies to `version_header_name` too, not only to
/// `auth_header_name`.
#[test]
fn validate_rejects_version_header_name_with_crlf() {
    let mut d = anthropic_descriptor();
    d.meta.version_header_name = "anthropic-version\r\nEvil: injected".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert!(
        matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': version_header_name must be an HTTP token: letters, digits and !#$%&'*+-.^_`|~"),
        "CRLF in version_header_name must be rejected: {err}"
    );
}

#[test]
fn validate_accepts_empty_version_header_name() {
    // Without a name for the version header `api_version` must be empty too.
    let mut d = anthropic_descriptor();
    d.meta.version_header_name = String::new();
    d.meta.api_version = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_ok(),
        "empty version_header_name + empty api_version must be accepted"
    );
}

// -- The names of headers --

/// The template for Anthropic, with `name` in the field `field` for the name of a header.
fn config_with_header_name(field: &str, name: &str) -> GatewayConfig {
    let mut d = anthropic_descriptor();
    match field {
        "auth_header_name" => d.meta.auth_header_name = name.to_string(),
        "version_header_name" => d.meta.version_header_name = name.to_string(),
        other => panic!("fixture: no header name field {other}"),
    }
    GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    }
}

/// The name of a header is an HTTP token (RFC 9110 §5.6.2). In both fields a character that is no
/// `tchar` gets it refused, with the message that gives the allowed characters.
///
/// Fixture trap: the name must break only this rule; with `-` in the same place it loads.
#[test]
fn a_header_name_must_be_an_http_token() {
    for field in ["auth_header_name", "version_header_name"] {
        validate(&config_with_header_name(field, "x-key"))
            .expect("fixture: the name with `-` loads");
        let expected = format!(
            "provider 'anthropic': {field} must be an HTTP token: letters, digits and !#$%&'*+-.^_`|~"
        );
        for c in [
            '"', '(', ')', ',', '/', ';', '<', '=', '>', '?', '@', '[', '\\', ']', '{', '}', ' ',
            ':', '\r', '\u{7f}', '\u{e4}',
        ] {
            let name = format!("x{c}key");
            let err = validate(&config_with_header_name(field, &name)).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation(ref s) if *s == expected),
                "{name:?} in {field}: {err}"
            );
        }
    }
}

/// Every kind of `tchar` passes, in both fields: the 15 special characters, and the first and last
/// digit and letters. Their neighbours `/`, `:`, `@`, `[` and `{` are in
/// `a_header_name_must_be_an_http_token`; the neighbour of `a`, the backtick, is a `tchar`.
#[test]
fn every_token_character_passes_the_header_name_rule() {
    let every = "!#$%&'*+-.^_`|~09AZaz";
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = every.to_string();
    d.meta.version_header_name = format!("v{every}");
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    validate(&config).expect("every token character passes in both fields");
}

/// No name that the gateway writes itself, or that controls the framing and the connection, loads
/// as the name of a header, in any case and in both fields. A name that only contains one of them
/// does load.
///
/// The list stands here on its own, apart from the constant in the code.
#[test]
fn a_reserved_header_name_does_not_load() {
    let reserved = [
        "Host",
        "Content-Length",
        "Connection",
        "Content-Type",
        "Transfer-Encoding",
        "TE",
        "Trailer",
        "Upgrade",
        "Keep-Alive",
        "Proxy-Connection",
        "Expect",
    ];
    for field in ["auth_header_name", "version_header_name"] {
        let expected = format!(
            "provider 'anthropic': {field} must not be one of Host, Content-Length, Connection, \
             Content-Type, Transfer-Encoding, TE, Trailer, Upgrade, Keep-Alive, \
             Proxy-Connection, Expect (in any case) - the gateway writes these itself or they \
             control the connection"
        );
        for name in reserved {
            for spelled in [name.to_string(), name.to_lowercase(), name.to_uppercase()] {
                let err = validate(&config_with_header_name(field, &spelled)).unwrap_err();
                assert!(
                    matches!(err, ConfigError::Validation(ref s) if *s == expected),
                    "{spelled} in {field}: {err}"
                );
            }
        }
        for near in ["X-Host", "Hosts", "Content-Lengths", "TEs"] {
            validate(&config_with_header_name(field, near))
                .unwrap_or_else(|e| panic!("{near} in {field} loads: {e}"));
        }
    }
}

/// The auth header and the version header must have different names, in any case (RFC 9110 §5.1).
/// If one of them is not there, there is nothing to compare.
#[test]
fn auth_and_version_header_names_must_differ() {
    let config_with = |auth: &str, version: &str, api_version: &str| {
        let mut d = anthropic_descriptor();
        d.meta.auth_header_name = auth.to_string();
        d.meta.version_header_name = version.to_string();
        d.meta.api_version = api_version.to_string();
        GatewayConfig {
            socket_group: None,
            door_port: None,
            providers: vec![d],
        }
    };
    for version in ["x-api-key", "X-Api-Key"] {
        let err = validate(&config_with("x-api-key", version, "1")).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': auth_header_name and version_header_name must differ (in any case)"),
            "{version}: {err}"
        );
    }
    validate(&config_with("x-api-key", "x-api-version", "1")).expect("different names load");
    validate(&config_with("", "x-api-key", "1")).expect("without an auth header there is no pair");
    validate(&config_with("x-api-key", "", "")).expect("without a version header there is no pair");
}

#[test]
fn validate_accepts_bearer_auth_style() {
    // As for OpenAI: `Authorization: Bearer sk-...` and no version header.
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = "Authorization".into();
    d.meta.auth_header_prefix = "Bearer ".into();
    d.meta.version_header_name = String::new();
    d.meta.api_version = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(
        validate(&config).is_ok(),
        "Bearer auth style must be accepted"
    );
}

// -- The values of headers: content_type and api_version --
//
// Both go onto the wire as values of headers without a further check
// (`http_client.rs::build_request`). Only the rule here, ASCII without control characters
// (`config.rs::HeaderValue`), keeps them from smuggling in a header.

#[test]
fn validate_rejects_content_type_with_crlf() {
    let mut d = anthropic_descriptor();
    d.meta.content_type = "application/json\r\nEvil: injected".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': content_type contains control characters"
    );
}

#[test]
fn validate_rejects_content_type_with_unicode() {
    let mut d = anthropic_descriptor();
    d.meta.content_type = "application/json\u{FF0E}".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': content_type must be ASCII"
    );
}

#[test]
fn validate_rejects_api_version_with_crlf() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21\r\nEvil: injected".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_version contains control characters"
    );
}

#[test]
fn validate_rejects_api_version_with_unicode() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21\u{FF0E}".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_version must be ASCII"
    );
}

#[test]
fn validate_rejects_content_type_with_null_byte() {
    let mut d = anthropic_descriptor();
    d.meta.content_type = "application/json\0".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': content_type contains control characters"
    );
}

#[test]
fn validate_rejects_api_version_with_bare_cr() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21\rEvil".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_version contains control characters"
    );
}

#[test]
fn validate_rejects_api_version_with_bare_lf() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21\nEvil".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_version contains control characters"
    );
}

/// I-25 (V16): a tab is a control character too.
#[test]
fn validate_rejects_content_type_with_tab() {
    let mut d = anthropic_descriptor();
    d.meta.content_type = "application/json\tEvil".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': content_type contains control characters"
    );
}

#[test]
fn validate_rejects_api_version_with_tab() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21\tEvil".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': api_version contains control characters"
    );
}

#[test]
fn validate_accepts_clean_content_type_and_api_version() {
    // The counterpart: the values of the template are valid.
    let d = anthropic_descriptor();
    assert_eq!(d.meta.content_type, "application/json");
    assert_eq!(d.meta.api_version, "2026-10-21");
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    assert!(validate(&config).is_ok());
}

// -- api_version and version_header_name go together --

/// A value WITHOUT a name is refused; without this rule `config.rs::version_header` would drop the
/// value in silence.
#[test]
fn coupling_rejects_api_version_without_header_name() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = "2026-10-21".into();
    d.meta.version_header_name = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert!(
        matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': api_version and version_header_name must both be set or both be empty"),
        "coupling must reject: api_version set, version_header_name empty. Got: {err}"
    );
}

/// A name WITHOUT a value is refused; it would send an empty header.
#[test]
fn coupling_rejects_header_name_without_api_version() {
    let mut d = anthropic_descriptor();
    d.meta.api_version = String::new();
    d.meta.version_header_name = "anthropic-version".into();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert!(
        matches!(err, ConfigError::Validation(ref s)
                if s == "provider 'anthropic': api_version and version_header_name must both be set or both be empty"),
        "coupling must reject: version_header_name set, api_version empty. Got: {err}"
    );
}

/// The counterpart: both are set.
#[test]
fn coupling_accepts_both_set() {
    let d = anthropic_descriptor();
    assert!(!d.meta.api_version.is_empty());
    assert!(!d.meta.version_header_name.is_empty());
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    validate(&config).expect("both set must pass coupling rule");
}

// -- auth_header_name and auth_header_prefix --

/// A prefix WITHOUT a name is refused, as it would have no effect.
#[test]
fn coupling_rejects_prefix_without_auth_header_name() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = String::new();
    d.meta.auth_header_prefix = "Bearer ".into();
    // No version header either.
    d.meta.api_version = String::new();
    d.meta.version_header_name = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    let err = validate(&config).unwrap_err();
    assert_eq!(
        validation_msg(&err),
        "provider 'anthropic': auth_header_prefix set but auth_header_name is empty (prefix \
         without header name is dead config)"
    );
}

/// A name without a prefix is valid, as for `x-api-key`.
#[test]
fn coupling_accepts_auth_name_without_prefix() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = "x-api-key".into();
    d.meta.auth_header_prefix = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    validate(&config).expect("auth_header_name with empty prefix must be accepted");
}

/// Both are empty: a provider without a key, such as a public API.
#[test]
fn coupling_accepts_no_auth() {
    let mut d = anthropic_descriptor();
    d.meta.auth_header_name = String::new();
    d.meta.auth_header_prefix = String::new();
    d.meta.api_version = String::new();
    d.meta.version_header_name = String::new();
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![d],
    };
    validate(&config).expect("no-auth provider must be accepted");
}
