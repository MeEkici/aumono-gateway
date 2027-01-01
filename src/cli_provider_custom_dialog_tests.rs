//! The dialog about a provider of one's own: reading a line, the check of each field, the check at
//! the end and the tries at a terminal.
//! Included via `#[path]` in `cli_provider_tests.rs` (`mod custom_dialog`). ⛔ PATH TRAP: `super::`
//! is `cli_provider::tests` here; its `use super::*` passes on the names of `cli_provider`.

use super::*;

/// The guided setup without a terminal as in the command: the dialog gives the answers, and
/// `resolve_add_descriptor` makes the descriptor from them and checks it. A refusal comes back as
/// its message.
fn prompt(input: &str) -> Result<crate::config::ProviderDescriptor, String> {
    let mut cur = std::io::Cursor::new(input.as_bytes().to_vec());
    let provider = pname("example-ai");
    let block = super::prompt_custom_descriptor(&provider, &mut cur, false)?;
    super::resolve_add_descriptor(&provider, block).map_err(|rejected| rejected.message())
}

/// A line of exactly the cap passes, and one byte more is refused with that reason; nothing is cut
/// off.
#[test]
fn read_input_line_bva_at_cap() {
    let exact = "a".repeat(16);
    let mut cur = std::io::Cursor::new(format!("{exact}\n").into_bytes());
    let got = super::read_input_line(&mut cur, 16).expect("exactly the cap must pass");
    assert_eq!(got, exact);

    let over = "b".repeat(17);
    let mut cur = std::io::Cursor::new(format!("{over}\n").into_bytes());
    let err = super::read_input_line(&mut cur, 16).expect_err("cap+1 must fail");
    assert_eq!(err, "input line too long (max 16 bytes)");

    // The two bytes of a CRLF do not count.
    let mut cur = std::io::Cursor::new(format!("{exact}\r\n").into_bytes());
    let got =
        super::read_input_line(&mut cur, 16).expect("the content at the cap + CRLF must pass");
    assert_eq!(got, exact);
}

/// At a terminal the dialog prints the rule after each of the first two failed tries and asks
/// again. The third one it returns without printing it, which the command does. If the third value
/// is good, the dialog goes on.
/// Fixture: the answers end after the first question, so an end of the input at the second one
/// shows that the first was passed.
#[test]
fn the_dialog_tells_a_rule_once_per_refused_answer() {
    let ask = |answers: &str| {
        let mut input = std::io::Cursor::new(answers.as_bytes().to_vec());
        let (result, lines) = crate::report::capture_direct(|| {
            super::prompt_custom_descriptor(&pname("example-ai"), &mut input, true)
        });
        let told: Vec<String> = lines
            .into_iter()
            .map(|(_, line)| line)
            .filter(|line| line.starts_with("error: "))
            .collect();
        (result.err(), told)
    };

    let (refused, told) = ask("-a.example\n-b.example\n-c.example\n");
    let refused = refused.expect("three refused answers end the dialog");
    assert_eq!(refused, invalid_host());
    let line = format!("error: {refused}");
    assert_eq!(told, [line.as_str(), line.as_str()]);

    let (ended, told) = ask("-a.example\n-b.example\napi.example.com\n");
    assert_eq!(
        (ended.as_deref(), told.len()),
        (Some("custom setup aborted: end of input"), 2),
        "{told:?}"
    );
}

/// The refusal of a host of `example-ai` that breaks the rule.
fn invalid_host() -> String {
    format!(
        "config validation: provider 'example-ai': hostname invalid: {}",
        crate::policy_schema::hostname_rule()
    )
}

/// Bytes that are not UTF-8 are an `Err` (fail-closed); they are not replaced.
#[test]
fn read_input_line_rejects_non_utf8() {
    let mut cur = std::io::Cursor::new(b"\xff\xfe\n".to_vec());
    let err = super::read_input_line(&mut cur, 64).expect_err("non-UTF-8 must be Err");
    assert_eq!(err, "cannot read input: stream did not contain valid UTF-8");
}

/// The end of the input without data is an `Err`; an EMPTY line is `Ok("")`, which takes the
/// default.
#[test]
fn read_input_line_eof_vs_empty_line() {
    let mut cur = std::io::Cursor::new(Vec::new());
    let err = super::read_input_line(&mut cur, 64).expect_err("EOF must be Err");
    assert_eq!(err, "custom setup aborted: end of input");

    let mut cur = std::io::Cursor::new(b"\n".to_vec());
    let got = super::read_input_line(&mut cur, 64).expect("an empty line is valid");
    assert_eq!(got, "");
}

/// A CR goes away with the end of the line, as after pasting on Windows; everything else stays
/// exactly.
#[test]
fn read_input_line_strips_crlf_only() {
    let mut cur = std::io::Cursor::new(b"value\r\n".to_vec());
    let got = super::read_input_line(&mut cur, 64).expect("a line with CRLF");
    assert_eq!(got, "value");

    let mut cur = std::io::Cursor::new(b"  value  \n".to_vec());
    let got = super::read_input_line(&mut cur, 64).expect("a line with margins");
    assert_eq!(got, "  value  ", "inner and outer spaces are kept exactly");
}

/// The EXACT descriptor from the shortest input: port, version header and model field are empty,
/// auth choice 2.
#[test]
fn prompt_custom_minimal_input_builds_descriptor_with_defaults() {
    let d = prompt("api.example-ai.de\n\n/v1/chat\n2\n\n\n").expect("a valid flow");
    assert_eq!(d.name, "example-ai");
    assert_eq!(d.host, "api.example-ai.de");
    assert_eq!(d.port, 443);
    assert_eq!(d.meta.api_path, "/v1/chat");
    assert_eq!(d.meta.auth_header_name, "x-api-key");
    assert_eq!(d.meta.auth_header_prefix, "");
    assert_eq!(d.meta.version_header_name, "");
    assert_eq!(d.meta.api_version, "");
    assert_eq!(d.meta.model_field_name, "model");
    assert_eq!(d.meta.content_type, "application/json");
}

/// The ports 1 and 65535 pass and are in the descriptor; 0, 65536 and something that is no number
/// are refused with the rule and the default.
#[test]
fn prompt_custom_port_bva() {
    for port in [1u16, 65535] {
        let d = prompt(&format!("api.example-ai.de\n{port}\n/v1\n4\n\n\n")).expect("a valid port");
        assert_eq!(d.port, port);
    }
    for bad in ["0", "65536", "abc"] {
        let err = prompt(&format!("api.example-ai.de\n{bad}\n/v1\n4\n\n\n"))
            .expect_err("an invalid port must fail");
        assert_eq!(
            err, "port must be a number from 1 to 65535 (empty line = 443)",
            "{bad}"
        );
    }
}

/// I-26: a control byte in the host is refused, and the RAW value is NOT in the message. Without a
/// terminal there is ONE try.
/// Fixture: the second line is a valid host, as in the first case of
/// [`prompt_custom_tty_retries_invalid_field`]; only `is_tty` differs.
#[test]
fn prompt_custom_rejects_control_host_without_echoing_it() {
    let err =
        prompt("bad\x1bhost\napi.x.de\n\n/v1\n4\n\n\n").expect_err("a control byte must fail");
    assert_eq!(err, invalid_host());
    assert!(
        !err.contains('\x1b'),
        "the raw value must NOT get into the message: {err:?}"
    );
}

/// An api_path without the first slash or with `..` is refused at its field, so without the prefix
/// `descriptor: ` of the check at the end.
#[test]
fn prompt_custom_rejects_bad_api_path() {
    let err = prompt("api.x.de\n\nv1\n4\n\n\n").expect_err("a path without / must fail");
    assert_eq!(
        err,
        "config validation: provider 'example-ai': api_path must start with /"
    );
    let err = prompt("api.x.de\n\n/v1/../x\n4\n\n\n").expect_err(".. must fail");
    assert_eq!(
        err,
        "config validation: provider 'example-ai': api_path must not contain .. or \
         percent-encoding"
    );
}

/// Auth choice 1 is `Authorization` with the prefix `Bearer `, 4 is no header, and anything else is
/// an `Err`.
#[test]
fn prompt_custom_auth_choices() {
    let d = prompt("api.x.de\n\n/v1\n1\n\n\n").expect("choice 1");
    assert_eq!(d.meta.auth_header_name, "Authorization");
    assert_eq!(d.meta.auth_header_prefix, "Bearer ");
    let d = prompt("api.x.de\n\n/v1\n4\n\n\n").expect("choice 4");
    assert_eq!(d.meta.auth_header_name, "");
    assert_eq!(d.meta.auth_header_prefix, "");
    let err = prompt("api.x.de\n\n/v1\n9\n\n\n").expect_err("choice 9 must fail");
    assert_eq!(err, "auth choice must be 1, 2, 3 or 4");
}

/// For auth choice 3, a header of one's own, the rules for its name count (no `:`).
#[test]
fn prompt_custom_own_header_validated() {
    let d = prompt("api.x.de\n\n/v1\n3\nx-custom-key\n\n\n\n").expect("a custom header");
    assert_eq!(d.meta.auth_header_name, "x-custom-key");
    assert_eq!(d.meta.auth_header_prefix, "");
    let err = prompt("api.x.de\n\n/v1\n3\nbad:name\n\n\n\n").expect_err("a colon");
    assert_eq!(
        err,
        "config validation: provider 'example-ai': auth_header_name must be an HTTP token: letters, digits and !#$%&'*+-.^_`|~"
    );
}

/// If the version header has a name, its value is asked for next, and an empty one is refused at
/// once.
#[test]
fn prompt_custom_version_pair() {
    let d = prompt("api.x.de\n\n/v1\n4\nx-api-version\n2026-01-01\n\n").expect("Paar");
    assert_eq!(d.meta.version_header_name, "x-api-version");
    assert_eq!(d.meta.api_version, "2026-01-01");
    let err = prompt("api.x.de\n\n/v1\n4\nx-api-version\n\n\n").expect_err("an empty value");
    assert_eq!(
        err,
        "api_version must not be empty when a version header is set"
    );
}

/// The model field is taken EXACTLY as typed.
#[test]
fn prompt_custom_model_field_taken_verbatim() {
    let d = prompt("api.x.de\n\n/v1\n4\n\nown_model_field\n").expect("the model field");
    assert_eq!(d.meta.model_field_name, "own_model_field");
}

/// Prefix and model field are not checked when they are typed; the check at the END refuses them
/// (`config::validate_descriptor` in `resolve_add_descriptor`), also without the raw value (I-26).
/// Only that check has the prefix `descriptor: `.
#[test]
fn prompt_custom_end_validation_rejects_bad_prefix_and_model_field() {
    let err = prompt("api.x.de\n\n/v1\n3\nx-key\nbad\x1bprefix\n\n\n")
        .expect_err("a control byte in the prefix must fail at the final check");
    assert_eq!(
        err,
        "descriptor: config validation: provider 'example-ai': auth_header_prefix contains \
         control characters"
    );

    let err = prompt("api.x.de\n\n/v1\n4\n\nbad\x1bmodel\n")
        .expect_err("a control byte in the model field must fail at the final check");
    assert_eq!(
        err,
        "descriptor: config validation: provider 'example-ai': model_field_name must be ASCII \
         without control characters"
    );
}

/// The reserved names of headers are refused at the field, in any case, for an auth header of one's
/// own (choice
/// 3) and for the version header; with another name the same input passes.
/// Fixture: both refused names are written in another case than in the list (`host`,
/// `content-length`).
#[test]
fn prompt_custom_rejects_reserved_header_names_at_the_field() {
    let err = prompt("api.x.de\n\n/v1\n3\nhost\n\n\n\n").expect_err("host as a custom auth header");
    assert_eq!(
        err,
        "config validation: provider 'example-ai': auth_header_name must not be one of Host, \
         Content-Length, Connection, Content-Type, Transfer-Encoding, TE, Trailer, Upgrade, \
         Keep-Alive, Proxy-Connection, Expect (in any case) - the gateway writes these itself \
         or they control the connection"
    );
    prompt("api.x.de\n\n/v1\n3\nx-host\n\n\n\n").expect("a free name loads");

    let err = prompt("api.x.de\n\n/v1\n4\ncontent-length\n2026-01-01\n\n")
        .expect_err("content-length as the version header");
    assert_eq!(
        err,
        "config validation: provider 'example-ai': version_header_name must not be one of Host, \
         Content-Length, Connection, Content-Type, Transfer-Encoding, TE, Trailer, Upgrade, \
         Keep-Alive, Proxy-Connection, Expect (in any case) - the gateway writes these itself \
         or they control the connection"
    );
    prompt("api.x.de\n\n/v1\n4\nx-content-length\n2026-01-01\n\n").expect("a free name loads");
}

/// If the auth header and the version header have the same name, in any case, the check at the end
/// refuses them; with different names the same input passes.
/// Fixture: auth choice 2 writes its header in small letters (`x-api-key` and not `X-Api-Key`),
/// which the second input checks.
#[test]
fn prompt_custom_end_validation_rejects_equal_auth_and_version_names() {
    let err = prompt("api.x.de\n\n/v1\n2\nX-Api-Key\n1\n\n").expect_err("the same name");
    assert_eq!(
        err,
        "descriptor: config validation: provider 'example-ai': auth_header_name and \
         version_header_name must differ (in any case)"
    );
    let d = prompt("api.x.de\n\n/v1\n2\nX-Api-Version\n1\n\n").expect("different names load");
    assert_eq!(
        d.meta.auth_header_name, "x-api-key",
        "fixture: choice 2 writes the header in lower case"
    );
}

/// If the input ends in the middle, the dialog ends with that reason.
#[test]
fn prompt_custom_eof_mid_flow_aborts() {
    let err = prompt("api.x.de\n").expect_err("EOF after the host must abort");
    assert_eq!(err, "custom setup aborted: end of input");
}

/// At a terminal the dialog asks again after a bad answer and reads the NEXT line; the third try
/// still counts after TWO bad ones. For three see
/// [`prompt_custom_tty_aborts_after_three_bad_attempts`].
#[test]
fn prompt_custom_tty_retries_invalid_field() {
    for bad_lines in ["bad\x1bhost\n", "bad\x1bhost\nalso\x1bbad\n"] {
        let input = format!("{bad_lines}api.x.de\n\n/v1\n4\n\n\n");
        let mut cur = std::io::Cursor::new(input.into_bytes());
        let block = super::prompt_custom_descriptor(&pname("example-ai"), &mut cur, true)
            .expect("the retry must reach the target");
        assert_eq!(block.host, "api.x.de", "{bad_lines:?}");
        assert_eq!(block.port, 443, "{bad_lines:?}");
    }
}

/// At a terminal the dialog ends after THREE bad answers to the same question with the message of
/// the last one, and it does not read the fourth line, which is valid.
///
/// ⛔ FIXTURE TRAP: each of the three breaks another rule for a host (a character, empty, the
/// length), so the message shows which one was the last.
#[test]
fn prompt_custom_tty_aborts_after_three_bad_attempts() {
    let bad = ["a\x1b".to_string(), String::new(), "a".repeat(254)];
    let causes: Vec<String> = bad
        .iter()
        .map(|line| {
            crate::config::validate_hostname(line, "example-ai")
                .expect_err("fixture: every wrong input violates the rule of the host")
                .to_string()
        })
        .collect();
    assert!(
        causes[0] != causes[1] && causes[1] != causes[2] && causes[0] != causes[2],
        "fixture: three different messages: {causes:?}"
    );
    let input = format!("{}\n{}\n{}\napi.x.de\n", bad[0], bad[1], bad[2]);
    let mut cur = std::io::Cursor::new(input.into_bytes());
    // `match` and not `expect_err`, which would need a `Debug` for the block only for this
    // call.
    let err = match super::prompt_custom_descriptor(&pname("example-ai"), &mut cur, true) {
        Ok(_) => panic!("three failed attempts must abort"),
        Err(err) => err,
    };
    assert_eq!(
        err,
        "config validation: provider 'example-ai': hostname too long: 254 > 253"
    );
    assert_eq!(
        &cur.get_ref()[cur.position() as usize..],
        b"api.x.de\n",
        "the fourth line stays unread"
    );
}

/// The block with which the preview computes a provider without a known descriptor is the smallest
/// valid one: the check accepts it and refuses it if host, path or model field is one character
/// shorter or the port is 0; the other fields are empty.
#[test]
fn stand_in_block_is_the_smallest_valid_block() {
    let provider = pname("foo");
    let rejection = |block| {
        super::resolve_add_descriptor(&provider, block)
            .err()
            .map(|rejected| rejected.message())
    };
    assert_eq!(rejection(super::stand_in_block()), None);
    let mut host = super::stand_in_block();
    host.host.pop();
    let mut port = super::stand_in_block();
    port.port = 0;
    let mut path = super::stand_in_block();
    path.api_path.pop();
    let mut model = super::stand_in_block();
    model.model_field_name.pop();
    for (block, rule) in [
        (host, "hostname empty"),
        (port, "port must be a number from 1 to 65535"),
        (path, "api_path empty"),
        (
            model,
            "model_field_name empty (the body-model gate needs a field name)",
        ),
    ] {
        assert_eq!(
            rejection(block),
            Some(format!(
                "descriptor: config validation: provider 'foo': {rule}"
            ))
        );
    }
    let block = super::stand_in_block();
    for empty in [
        &block.auth_header_name,
        &block.auth_header_prefix,
        &block.version_header_name,
        &block.api_version,
    ] {
        assert_eq!(empty, "");
    }
}
