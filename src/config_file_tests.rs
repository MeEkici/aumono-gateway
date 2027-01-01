//! `config.toml` as a file: defaults, loading, the messages of a TOML error, the socket group, the
//! port of the door, and the form that `to_toml` writes.
//! Included via `#[path]` in `config_tests.rs` (`mod file`). ⛔ PATH TRAP: `super::` is
//! `config::tests` here, NOT `config`.

use super::*;

// -- Fields that are not in the file --

/// Only `api_path` is required in `meta`; the other fields get their defaults.
#[test]
fn toml_minimal_meta_uses_correct_defaults() {
    let toml_str = r#"
            [[providers]]
            name = "minimal"
            host = "api.minimal.com"
            port = 443

            [providers.meta]
            api_path = "/v1/data"
        "#;
    let config: GatewayConfig = toml::from_str(toml_str).expect("minimal TOML must parse");
    validate(&config).expect("minimal config must pass validation");
    let meta = &config.providers[0].meta;
    assert_eq!(
        meta.content_type, "application/json",
        "content_type default"
    );
    assert_eq!(meta.api_version, "", "api_version default = empty");
    assert_eq!(
        meta.auth_header_name, "",
        "auth_header_name default = empty"
    );
    assert_eq!(
        meta.auth_header_prefix, "",
        "auth_header_prefix default = empty"
    );
    assert_eq!(
        meta.version_header_name, "",
        "version_header_name default = empty"
    );
    assert_eq!(meta.api_path, "/v1/data");
}

/// The counterpart: without `api_path` the file does not parse.
#[test]
fn toml_missing_api_path_rejected_by_serde() {
    let toml_str = r#"
            [[providers]]
            name = "bad"
            host = "api.bad.com"
            port = 443

            [providers.meta]
            auth_header_name = "Authorization"
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str)
        .expect_err("missing api_path must be rejected by serde");
    assert_eq!(err.message(), "missing field `api_path`");
}

/// The default applies ONLY to a missing field and NOT to an empty string, so `content_type = ""`
/// must be refused by the check.
#[test]
fn toml_explicit_empty_content_type_rejected() {
    let toml_str = r#"
            [[providers]]
            name = "bad"
            host = "api.bad.com"
            port = 443

            [providers.meta]
            content_type = ""
            api_path = "/v1/test"
            auth_header_name = "Authorization"
        "#;
    let config: GatewayConfig = toml::from_str(toml_str)
        .expect("TOML with empty content_type must parse (serde allows it)");
    let err = validate(&config).unwrap_err();
    assert_eq!(validation_msg(&err), "provider 'bad': content_type empty");
}

/// Next to fields with a default an unknown field is still refused.
#[test]
fn serde_default_does_not_weaken_deny_unknown_fields() {
    let toml_str = r#"
            [[providers]]
            name = "bad"
            host = "api.bad.com"
            port = 443

            [providers.meta]
            api_path = "/v1/test"
            auth_header_name = "x-api-key"
            backdoor = "injected"
        "#;
    let err = toml::from_str::<GatewayConfig>(toml_str).expect_err(
        "deny_unknown_fields must still reject unknown fields with serde(default) active",
    );
    assert!(
        err.message()
            .starts_with("unknown field `backdoor`, expected one of `api_version`, "),
        "{err}"
    );
}

// -- Write and read again --

#[test]
fn toml_roundtrip_preserves_data() {
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    let toml_str = to_toml(&config);
    let parsed: GatewayConfig = toml::from_str(&toml_str).expect("parse");
    assert_eq!(config, parsed, "roundtrip must preserve all fields");
}

#[test]
fn toml_parse_valid_config() {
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
    let config: GatewayConfig = toml::from_str(toml_str).expect("valid TOML must parse");
    validate(&config).expect("valid config must pass validation");
    assert_eq!(config.providers.len(), 1);
    assert_eq!(config.providers[0].name, "anthropic");
}

// -- Load from a file, and the messages of a TOML error --

#[test]
fn load_nonexistent_returns_io_error() {
    let err = load(Path::new("/nonexistent/config.toml")).unwrap_err();
    assert!(matches!(err, ConfigError::Io(_)));
}

#[test]
fn load_invalid_toml_returns_parse_error() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "{{invalid toml}}").unwrap();
    let err = load(&path).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)));
}

/// `load` reports a TOML error as ONE line, `TOML parse error at line L, column C: <message>`,
/// without the source line. A line break inside the message, which the quoted name of a key can
/// have, becomes a space.
#[test]
fn a_toml_parse_error_is_one_line_without_the_source_line() {
    let cases = [
        (
            "unknown field of the old form",
            "[[providers]]\nname = \"anthropic\"\nbase_url = \"https://api.anthropic.com\"\n",
        ),
        ("syntax error in the first line", "= not toml"),
        (
            "type error with a string value",
            "[[providers]]\nname = \"anthropic\"\nhost = \"api.anthropic.com\"\nport = \"443\"\n",
        ),
        (
            "value outside u16",
            "[[providers]]\nname = \"anthropic\"\nhost = \"api.anthropic.com\"\nport = 65536\n",
        ),
        (
            "file ends inside a string",
            "[[providers]]\nname = \"anthropic",
        ),
        ("key name with a line break", "\"a\\nb\" = 1\n"),
    ];
    for (what, input) in cases {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, input).expect("fixture: write config");
        let Err(ConfigError::Parse(msg)) = load(&path) else {
            panic!("{what}: expected a parse error");
        };
        assert_eq!(
            msg,
            crate::test_support::toml_parse_error_line(input),
            "{what}"
        );
        assert!(!msg.contains(['\n', '\r']), "{what}: {msg:?}");
    }
}

/// A line break (LF or CR) in the quoted name of a key shows as a space in the message.
#[test]
fn a_line_break_in_a_quoted_key_becomes_a_space() {
    for (what, input) in [("LF", "\"a\\nb\" = 1\n"), ("CR", "\"a\\rb\" = 1\n")] {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, input).expect("fixture: write config");
        let Err(ConfigError::Parse(msg)) = load(&path) else {
            panic!("{what}: expected a parse error");
        };
        assert_eq!(
            msg,
            "TOML parse error at line 1, column 1: unknown field `a b`, expected one of \
             `socket_group`, `door_port`, `providers`",
            "{what}"
        );
    }
}

/// The line and the column of a place, counted from 1, the column in characters: at the edges of
/// the text and of the lines, beyond the end, at and inside characters of several bytes, and after
/// CRLF.
#[test]
fn line_and_column_count_characters_from_one() {
    for (what, content, offset, want) in [
        ("empty content", "", 0, (1, 1)),
        ("first byte", "abc", 0, (1, 1)),
        ("inside the first line", "abc", 2, (1, 3)),
        ("end without a final line break", "abc", 3, (1, 4)),
        ("at the line break", "ab\ncd", 2, (1, 3)),
        ("right after the line break", "ab\ncd", 3, (2, 1)),
        ("end after a final line break", "ab\n", 3, (2, 1)),
        ("beyond the end", "ab\n", 9, (2, 1)),
        ("after a multibyte character", "\u{e4}b", 2, (1, 2)),
        (
            "at a multibyte character after another",
            "\u{e4}\u{f6}",
            2,
            (1, 2),
        ),
        ("inside a multibyte character", "\u{e4}b", 1, (1, 1)),
        ("after CRLF", "a\r\nb", 3, (2, 1)),
    ] {
        let at = line_and_column(content, offset);
        assert_eq!((at.line, at.column), want, "{what}");
    }
}

/// Without a known place the line gives only the message; a line break in it becomes a space here
/// too.
#[test]
fn toml_error_line_without_a_position_names_only_the_message() {
    let error = <toml::de::Error as serde::de::Error>::custom("first line\nsecond\rthird");
    assert_eq!(
        error.span(),
        None,
        "fixture: a custom error carries no position"
    );
    assert_eq!(
        toml_error_line("ignored = 1\n", &error),
        "TOML parse error: first line second third"
    );
}

/// The value in a line the config does not know is not in the message, which names the key but
/// quotes no source line.
#[test]
fn a_toml_parse_error_does_not_echo_an_unknown_line() {
    const MARKER: &str = "MARKER-unknown-line";
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        format!("[[providers]]\nname = \"anthropic\"\napi_key = \"{MARKER}\"\n"),
    )
    .expect("fixture: write config");
    let Err(ConfigError::Parse(msg)) = load(&path) else {
        panic!("expected a parse error");
    };
    assert!(
        msg.starts_with(
            "TOML parse error at line 3, column 1: unknown field `api_key`, expected one of \
             `name`, `host`, "
        ),
        "{msg}"
    );
    assert!(
        !msg.contains(MARKER),
        "the value of the line is not echoed: {msg}"
    );
}

/// LIMIT: an error of the type quotes the string. The message of serde names it
/// (`invalid type: string "..."`), and the config leaves it there.
#[test]
fn a_toml_type_error_names_the_string_value_as_a_declared_limit() {
    const MARKER: &str = "MARKER-type";
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        format!(
            "[[providers]]\nname = \"anthropic\"\nhost = \"api.anthropic.com\"\nport = \"{MARKER}\"\n"
        ),
    )
    .expect("fixture: write config");
    let Err(ConfigError::Parse(msg)) = load(&path) else {
        panic!("expected a parse error");
    };
    assert_eq!(
        msg,
        format!(
            "TOML parse error at line 4, column 8: invalid type: string \"{MARKER}\", expected u16"
        )
    );
}

#[test]
fn load_valid_file_roundtrip() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    let toml_str = to_toml(&config);
    std::fs::write(&path, &toml_str).unwrap();
    let loaded = load(&path).expect("load must succeed");
    assert_eq!(config, loaded);
}

/// Valid TOML that fails only the check, with the port 0. The same file with port 443 loads;
/// without this counterpart the refusal could come from another field.
#[test]
fn load_validates_after_parse() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let toml_with_port = |port: u16| {
        format!(
            r#"
            [[providers]]
            name = "bad"
            host = "evil.com"
            port = {port}

            [providers.meta]
            api_version = ""
            content_type = "application/json"
            api_path = "/v1/test"
            auth_header_name = "Authorization"
            auth_header_prefix = "Bearer "
            version_header_name = ""
        "#
        )
    };
    std::fs::write(&path, toml_with_port(443)).unwrap();
    load(&path).expect("fixture: the same TOML with port 443 loads");

    std::fs::write(&path, toml_with_port(0)).unwrap();
    let err = load(&path).unwrap_err();
    assert_eq!(
        err,
        ConfigError::Validation("provider 'bad': port must be a number from 1 to 65535".into())
    );
}

// -- The file, the socket group and the port of the door --

/// `config::load` reads the file through `cli_util_bounded_read.rs::read_file_bounded_string`,
/// which refuses a path in /proc (I-33, I-34); the cells of that function check the function itself.
///
/// Fixture: the path is in /proc on purpose. If `load` read the file without that function,
/// /dev/zero would fill the memory and a FIFO would hang; this one gives a few kilobytes, which
/// fail as TOML.
#[test]
fn i33_config_load_rejects_magic_path_symlink() {
    let dir = crate::test_support::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    std::os::unix::fs::symlink("/proc/self/maps", &cfg).unwrap();

    assert_eq!(
        load(&cfg).unwrap_err(),
        ConfigError::Io("magic path rejected (/proc, /sys, /dev)".into())
    );
}

/// A config with `socket_group`, the field for the hardened mode (I-16), loads and is valid.
///
/// ⛔ Do not remove or rename the field: `deny_unknown_fields` would refuse the config of every
/// installation that uses it.
#[test]
fn config_with_socket_group_loads() {
    let toml_str = r#"
            socket_group = "gateway-clients"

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
    let config: GatewayConfig = match toml::from_str(toml_str) {
        Ok(c) => c,
        Err(e) => panic!("config with socket_group must parse (I-16 hardened opt-in): {e}"),
    };
    validate(&config).expect("config with socket_group must validate");
}

/// The rule for the name of the socket group, each part of it on its own, and the limit of 32
/// characters.
#[test]
fn socket_group_validation_cells() {
    let with_group = |g: &str| GatewayConfig {
        socket_group: Some(g.to_string()),
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    // Valid names.
    validate(&with_group("a")).expect("single letter valid");
    validate(&with_group("_gw")).expect("leading underscore valid");
    validate(&with_group("gw-clients_2")).expect("full charset valid");
    validate(&with_group(&"a".repeat(32))).expect("BVA 32 valid");
    // Each of these breaks ONE part of the rule.
    assert!(validate(&with_group("")).is_err(), "empty must fail");
    assert!(
        validate(&with_group(&"a".repeat(33))).is_err(),
        "BVA 33 must fail"
    );
    assert!(
        validate(&with_group("Gw")).is_err(),
        "uppercase first must fail"
    );
    assert!(
        validate(&with_group("1gw")).is_err(),
        "digit first must fail"
    );
    assert!(
        validate(&with_group("-gw")).is_err(),
        "hyphen first must fail"
    );
    assert!(
        validate(&with_group("gw users")).is_err(),
        "inner space must fail"
    );
    assert!(
        validate(&with_group("gw\u{e4}")).is_err(),
        "non-ascii must fail"
    );
    assert!(
        validate(&with_group("gw\x1b")).is_err(),
        "control byte must fail"
    );
}

/// `socket_group` survives `to_toml` and the reading of its text.
#[test]
fn config_with_socket_group_toml_roundtrip() {
    let config = GatewayConfig {
        socket_group: Some("gateway-clients".to_string()),
        door_port: None,
        providers: vec![anthropic_descriptor()],
    };
    let toml_str = to_toml(&config);
    let parsed: GatewayConfig = toml::from_str(&toml_str).expect("parse");
    assert_eq!(config, parsed, "roundtrip must preserve socket_group");
}

/// A config with the port of the door loads, and so does one without it; without this counterpart a
/// failure could come from the text of the fixture.
#[test]
fn a_config_with_a_door_port_loads() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let load_with = |content: &str| {
        std::fs::write(&path, content).expect("fixture: config file");
        load(&path)
    };

    load_with("providers = []\n").expect("fixture: a config without providers loads");
    load_with("door_port = 18080\nproviders = []\n").expect("a config with a door port must load");
}

/// The port of the door is read as it is written; without the field it is `None`.
#[test]
fn a_door_port_is_read_as_written_and_a_missing_one_is_none() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let load_with = |content: &str| {
        std::fs::write(&path, content).expect("fixture: config file");
        load(&path)
    };

    let with_port = load_with("door_port = 18080\nproviders = []\n").expect("a door port loads");
    assert_eq!(
        with_port.door_port.map(|p| p.to_string()).as_deref(),
        Some("18080"),
        "the door port must be read as written"
    );
    let without_port = load_with("providers = []\n").expect("a config without a door port loads");
    assert!(
        without_port.door_port.is_none(),
        "a missing door port must be None"
    );
}

/// The port of the door goes from 1 to 65535. At each limit two texts differ only in the value: the
/// one that loads shows that the refusal comes from the value and not from the text of the fixture.
#[test]
fn a_door_port_outside_one_to_65535_does_not_load() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let load_port = |value: &str| {
        std::fs::write(&path, format!("door_port = {value}\nproviders = []\n"))
            .expect("fixture: config file");
        load(&path)
    };
    let loaded = |value: &str| {
        load_port(value)
            .unwrap_or_else(|e| panic!("port {value} must load: {e}"))
            .door_port
            .map(|p| p.to_string())
    };

    assert!(load_port("0").is_err(), "port 0 must not load");
    assert_eq!(loaded("1").as_deref(), Some("1"), "port 1 must load");
    assert_eq!(
        loaded("65535").as_deref(),
        Some("65535"),
        "port 65535 must load"
    );
    assert!(load_port("65536").is_err(), "port 65536 must not load");
    assert!(load_port("-1").is_err(), "a negative port must not load");
    assert!(
        load_port("\"18080\"").is_err(),
        "a port written as text must not load"
    );
    assert_eq!(
        loaded("18080").as_deref(),
        Some("18080"),
        "the same port as a number must load"
    );
}

/// The port of the door survives when a config with a provider is written and read again. Without a
/// port there is no line for it, and none for the socket group.
///
/// A value behind the tables of the providers would belong to a provider and does not load, so this
/// also checks where `to_toml` writes it.
#[test]
fn a_door_port_survives_a_config_rewrite_and_none_writes_no_line() {
    let with_provider = |content: &str| {
        let mut config = parse_toml(content).expect("fixture: config text parses");
        config.providers.push(anthropic_descriptor());
        config
    };

    let config = with_provider("door_port = 18080\nproviders = []\n");
    let written = to_toml(&config);
    let reread = parse_toml(&written).expect("the written config parses");
    assert_eq!(reread, config, "the rewrite must preserve the config");
    assert_eq!(
        reread.door_port.map(|p| p.to_string()).as_deref(),
        Some("18080"),
        "the door port must survive the rewrite"
    );

    let without = to_toml(&with_provider("providers = []\n"));
    assert!(
        !without.contains("door_port") && !without.contains("socket_group"),
        "no door port and no socket group must write no line: {without}"
    );
    let moved = format!("{without}\ndoor_port = 18080\n");
    let error =
        parse_toml(&moved).expect_err("a door port behind the provider tables must not load");
    assert!(
        error.ends_with(
            ": unknown field `door_port`, expected one of `api_version`, `content_type`, \
             `api_path`, `auth_header_name`, `auth_header_prefix`, `version_header_name`, \
             `model_field_name`"
        ),
        "the door port must be read as a field of a provider table: {error}"
    );
}

/// Every struct in the config loads only as a table: the element of a provider, `meta` and, with
/// the feature, `mock`.
///
/// For each of them the table loads, and `parse_toml` refuses the same values as a sequence, the
/// form by position that serde_derive otherwise accepts too. The line and the column are those the
/// `toml` crate counts (`test_support::toml_parse_error_line`).
#[test]
fn every_struct_position_of_the_config_loads_only_as_a_table() {
    let meta_table = "{ api_version = \"\", content_type = \"application/json\", \
                      api_path = \"/v1/x\", auth_header_name = \"x-api-key\", \
                      auth_header_prefix = \"\", version_header_name = \"\", \
                      model_field_name = \"model\" }";
    let meta_seq = "[\"\", \"application/json\", \"/v1/x\", \"x-api-key\", \"\", \"\", \"model\"]";
    let provider = |meta: &str, extra: &str| {
        format!(
            "providers = [{{ name = \"p\", host = \"p.example\", port = 443, meta = {meta}{extra} }}]\n"
        )
    };
    let cases: Vec<(&str, String, String)> = [
        Some((
            "providers[]",
            provider(meta_table, ""),
            format!("providers = [[\"p\", \"p.example\", 443, {meta_table}]]\n"),
        )),
        Some((
            "providers[].meta",
            provider(meta_table, ""),
            provider(meta_seq, ""),
        )),
        cfg!(feature = "mock-connector").then(|| {
            (
                "providers[].mock",
                provider(
                    meta_table,
                    ", mock = { mode = \"ok\", status_code = 200, latency_ms = 0 }",
                ),
                provider(meta_table, ", mock = [\"ok\", 200, 0]"),
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (position, table, seq) in &cases {
        parse_toml(table)
            .unwrap_or_else(|e| panic!("fixture: {position}: the table form loads: {e}"));
        let Err(error) = parse_toml(seq) else {
            panic!("{position}: the positional form must not load");
        };
        assert!(
            error.ends_with(": invalid type: sequence, expected a map of named fields"),
            "{position}: {error}"
        );
        assert_eq!(
            error,
            crate::test_support::toml_parse_error_line(seq),
            "{position}"
        );
    }
}

/// `to_toml` writes the config in a fixed form: first the single values, then `[[providers]]` and
/// `[providers.meta]` for each provider; without a provider `providers = []`. The expected text is
/// written by hand and not taken from the output.
#[test]
fn to_toml_writes_the_fixed_form() {
    let config = GatewayConfig {
        socket_group: Some("aumono-gw".to_string()),
        door_port: std::num::NonZeroU16::new(18080),
        providers: vec![anthropic_descriptor()],
    };
    assert_eq!(
        to_toml(&config),
        "socket_group = \"aumono-gw\"\n\
         door_port = 18080\n\
         \n\
         [[providers]]\n\
         name = \"anthropic\"\n\
         host = \"api.anthropic.com\"\n\
         port = 443\n\
         \n\
         [providers.meta]\n\
         api_version = \"2026-10-21\"\n\
         content_type = \"application/json\"\n\
         api_path = \"/v1/messages\"\n\
         auth_header_name = \"x-api-key\"\n\
         auth_header_prefix = \"\"\n\
         version_header_name = \"anthropic-version\"\n\
         model_field_name = \"model\"\n"
    );
    let empty = GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    };
    assert_eq!(to_toml(&empty), "providers = []\n");
}

/// Every string is a TOML basic string: `"` and `\` with a backslash, a control character with the
/// short escape where TOML has one and otherwise with four hex digits, U+007F included; every other
/// character as it is, also outside ASCII. The expected text is written by hand after TOML 1.0, and
/// reading it again is a second check.
#[test]
fn to_toml_escapes_every_string_as_a_basic_string() {
    let config = GatewayConfig {
        socket_group: Some("a\"b\\c\u{8}\t\n\u{c}\rd\u{1}\u{1f}\u{7f}e ä€".to_string()),
        door_port: None,
        providers: vec![],
    };
    let text = to_toml(&config);
    assert_eq!(
        text,
        "socket_group = \"a\\\"b\\\\c\\b\\t\\n\\f\\rd\\u0001\\u001F\\u007Fe ä€\"\nproviders = []\n"
    );
    assert_eq!(parse_toml(&text).expect("the written text parses"), config);
}
