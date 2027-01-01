//! The bodies of the routes of the administration, as module tests: every parser of `secret_routes`
//! takes exactly its fields, leaves no secret behind without zeroing it on any way out, and reads
//! like a second implementation with `serde_json` (`string_fields`, `body_proptests`). Included via
//! `#[path]` in `proxy_tests.rs` (`mod bodies`). ⛔ PATH TRAP: `super::` is `proxy::tests` here, NOT
//! `proxy`; the code of the program is under `super::super::`.

use super::*;

/// I-8: what holds the passphrase after the parser is `ZeroizeOnDrop`; the parser takes exactly the
/// field `passphrase`.
#[test]
fn parse_unlock_body_is_strict_and_zeroizing() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let p = secret_routes::parse_unlock_body(br#"{"passphrase":"abc"}"#).expect("parses");
    pin(&p);
    assert_eq!(p.as_str(), "abc");
    assert!(secret_routes::parse_unlock_body(br#"{"passphrase":"abc","x":1}"#).is_none());
    assert!(secret_routes::parse_unlock_body(br#"{"x":"abc"}"#).is_none());
    assert!(secret_routes::parse_unlock_body(b"").is_none());
    assert!(secret_routes::parse_unlock_body(br#"{"passphrase":1}"#).is_none());
    assert!(secret_routes::parse_unlock_body(br#"["abc"]"#).is_none());
}

/// The mark of a secret in the cells that look for copies left behind.
const SECRET_MARK: &[u8] = b"S3CR3T-4c-MARK";

/// The bodies with the mark in one field: the success and every way out after it. `before` are the
/// fields before the secret, with their comma.
fn bodies_with_the_mark_in(field: &str, before: &str) -> Vec<(&'static str, String)> {
    let mark = std::str::from_utf8(SECRET_MARK).expect("fixture: the mark is UTF-8");
    vec![
        ("success", format!(r#"{{{before}"{field}":"{mark}"}}"#)),
        (
            "an escape in the value",
            format!(r#"{{{before}"{field}":"{mark}\"x"}}"#),
        ),
        (
            "a foreign field after it",
            format!(r#"{{{before}"{field}":"{mark}","x":1}}"#),
        ),
        (
            "a duplicate",
            format!(r#"{{{before}"{field}":"{mark}","{field}":"y"}}"#),
        ),
        (
            "something after the object",
            format!(r#"{{{before}"{field}":"{mark}"}} x"#),
        ),
        (
            "the end without a brace",
            format!(r#"{{{before}"{field}":"{mark}""#),
        ),
    ]
}

/// The bodies of two secret fields with the mark in `field`: the cases of
/// [`bodies_with_the_mark_in`] with `other` before it, and the case in which `other` is no text:
/// whoever decodes `field` first fails at `other` after that.
fn bodies_with_the_mark_beside(field: &str, other: &str) -> Vec<(&'static str, String)> {
    let mark = std::str::from_utf8(SECRET_MARK).expect("fixture: the mark is UTF-8");
    let mut cases = bodies_with_the_mark_in(field, &format!(r#""{other}":"x","#));
    cases.push((
        "the other field is no text",
        format!(r#"{{"{other}":1,"{field}":"{mark}"}}"#),
    ));
    cases
}

/// The cases whose run gives a block with the mark back without zeroing it.
/// ⛔ FIXTURE TRAP: the bodies live outside the watch; only the result of the parser is dropped
/// inside it.
fn cases_leaking_the_mark(
    cases: &[(&'static str, String)],
    parse: impl Fn(&[u8]),
) -> Vec<&'static str> {
    cases
        .iter()
        .filter(|(_, body)| {
            let watch = crate::test_support::LeakWatch::start(SECRET_MARK);
            parse(body.as_bytes());
            watch.finish() > 0
        })
        .map(|(what, _)| *what)
        .collect()
}

/// I-8: no way out of the parser gives a block with the passphrase back without zeroing
/// it.
#[test]
fn parse_unlock_body_leaves_no_copy_of_the_passphrase_on_any_exit() {
    let cases = bodies_with_the_mark_in("passphrase", "");
    let leaking = cases_leaking_the_mark(&cases, |body| {
        drop(secret_routes::parse_unlock_body(body));
    });
    assert_eq!(leaking, Vec::<&str>::new());
}

/// I-8: no way out of the parser gives a block with the value of the secret back without zeroing
/// it.
#[test]
fn parse_secret_set_body_leaves_no_copy_of_the_value_on_any_exit() {
    let cases = bodies_with_the_mark_in("value", r#""name":"n","#);
    let leaking = cases_leaking_the_mark(&cases, |body| {
        drop(secret_routes::parse_secret_set_body(body));
    });
    assert_eq!(leaking, Vec::<&str>::new());
}

/// I-8: no way out of the parser gives a block with the key back without zeroing it, also if the
/// description of the provider after it fails.
#[test]
fn parse_add_body_leaves_no_copy_of_the_key_on_any_exit() {
    let mut cases = bodies_with_the_mark_in("api_key", r#""name":"x","#);
    let mark = std::str::from_utf8(SECRET_MARK).expect("fixture: the mark is UTF-8");
    cases.push((
        "custom invalid after it",
        format!(r#"{{"name":"x","api_key":"{mark}","custom":1}}"#),
    ));
    let leaking = cases_leaking_the_mark(&cases, |body| {
        drop(secret_routes::parse_add_body(body));
    });
    assert_eq!(leaking, Vec::<&str>::new());
}

/// I-8: no way out of the parser gives a block with the field back without zeroing it, for the case
/// that a client sends the token instead of the check value.
#[test]
fn parse_check_value_body_leaves_no_copy_of_the_field_on_any_exit() {
    let cases = bodies_with_the_mark_in("token_sha256", "");
    let leaking = cases_leaking_the_mark(&cases, |body| {
        drop(secret_routes::parse_check_value_body(body));
    });
    assert_eq!(leaking, Vec::<&str>::new());
}

/// I-8: no way out of the parser gives a block with the field back without zeroing it, for the case
/// that a client sends the token instead of the check value; also if the port after it fails.
#[test]
fn parse_door_port_body_leaves_no_copy_of_the_field_on_any_exit() {
    let mark = std::str::from_utf8(SECRET_MARK).expect("fixture: the mark is UTF-8");
    let mut cases = bodies_with_the_mark_in("token_sha256", r#""port":9000,"#);
    cases.push((
        "port invalid after it",
        format!(r#"{{"token_sha256":"{mark}","port":"x"}}"#),
    ));
    let leaking = cases_leaking_the_mark(&cases, |body| {
        drop(secret_routes::parse_door_port_body(body));
    });
    assert_eq!(leaking, Vec::<&str>::new());
}

/// I-8: no way out of the parser gives a block with the current or the new passphrase back without
/// zeroing it, also if the other field fails.
#[test]
fn parse_passphrase_change_body_leaves_no_copy_of_either_field_on_any_exit() {
    for (field, other) in [
        ("passphrase", "new_passphrase"),
        ("new_passphrase", "passphrase"),
    ] {
        let cases = bodies_with_the_mark_beside(field, other);
        let leaking = cases_leaking_the_mark(&cases, |body| {
            drop(secret_routes::parse_passphrase_change_body(body));
        });
        assert_eq!(leaking, Vec::<&str>::new(), "the mark in {field}");
    }
}

/// I-8: no way out of the parser gives a block with the passphrase or the recovery key back without
/// zeroing it, also if the other field fails.
#[test]
fn parse_recovery_key_replace_body_leaves_no_copy_of_either_field_on_any_exit() {
    for (field, other) in [
        ("passphrase", "recovery_key"),
        ("recovery_key", "passphrase"),
    ] {
        let cases = bodies_with_the_mark_beside(field, other);
        let leaking = cases_leaking_the_mark(&cases, |body| {
            drop(secret_routes::parse_recovery_key_replace_body(body));
        });
        assert_eq!(leaking, Vec::<&str>::new(), "the mark in {field}");
    }
}

/// A second implementation of the seven bodies: the same fields as `String` (the port as `u64`),
/// read only by `serde_json` and `serde_derive`.
mod string_fields {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Unlock {
        passphrase: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CheckValue {
        token_sha256: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SecretSet {
        name: String,
        value: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Add {
        name: String,
        #[serde(default)]
        api_key: Option<String>,
        #[serde(default, deserialize_with = "crate::object_form::optional_object")]
        custom: Option<crate::cli_provider::CustomDescriptor>,
        #[serde(default)]
        fingerprint: Option<String>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DoorPort {
        port: u64,
        token_sha256: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PassphraseChange {
        passphrase: String,
        new_passphrase: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryKeyReplace {
        passphrase: String,
        recovery_key: String,
    }

    fn read<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
        serde_json::from_slice::<crate::object_form::Object<T>>(body)
            .ok()
            .map(crate::object_form::Object::into_inner)
    }

    pub(super) fn unlock(body: &[u8]) -> Option<String> {
        read::<Unlock>(body).map(|body| body.passphrase)
    }

    pub(super) fn check_value(body: &[u8]) -> Option<String> {
        read::<CheckValue>(body).map(|body| body.token_sha256)
    }

    pub(super) fn secret_set(body: &[u8]) -> Option<(String, String)> {
        read::<SecretSet>(body).map(|body| (body.name, body.value))
    }

    /// The name, the key, whether there is a description, and the fingerprint.
    pub(super) fn add(body: &[u8]) -> Option<(String, Option<String>, bool, Option<String>)> {
        read::<Add>(body).map(|body| {
            let custom = body.custom.is_some();
            (body.name, body.api_key, custom, body.fingerprint)
        })
    }

    pub(super) fn door_port(body: &[u8]) -> Option<(u64, String)> {
        read::<DoorPort>(body).map(|body| (body.port, body.token_sha256))
    }

    pub(super) fn passphrase_change(body: &[u8]) -> Option<(String, String)> {
        read::<PassphraseChange>(body).map(|body| (body.passphrase, body.new_passphrase))
    }

    pub(super) fn recovery_key_replace(body: &[u8]) -> Option<(String, String)> {
        read::<RecoveryKeyReplace>(body).map(|body| (body.passphrase, body.recovery_key))
    }
}

mod body_proptests {
    use super::*;
    use proptest::prelude::*;

    /// A complete description of a provider.
    const DESCRIPTOR: &str = r#"{"host":"api.example.com","port":443,"api_path":"/v1","auth_header_name":"x-key","auth_header_prefix":"","version_header_name":"x-version","api_version":"1","model_field_name":"model"}"#;

    /// The value of a field: mostly a JSON string, otherwise a number, `null`, an empty object, a
    /// list or a description.
    fn value() -> impl Strategy<Value = String> {
        prop_oneof![
            8 => crate::test_support::json_strategy::text(),
            1 => Just(String::from("1")),
            1 => Just(String::from("null")),
            1 => Just(String::from("{}")),
            1 => Just(String::from("[]")),
            1 => Just(String::from(DESCRIPTOR)),
        ]
    }

    /// White space of JSON around a value: mostly none, otherwise a space, a tab, a line end, or CR
    /// LF with a space.
    fn space() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec!["", "", "", " ", "\t", "\n", "\r\n "])
    }

    /// The member `"name":value` with a value from `value` and white space from `space` around it.
    fn member(name: &'static str) -> impl Strategy<Value = String> {
        (space(), value(), space())
            .prop_map(move |(before, value, after)| format!("\"{name}\":{before}{value}{after}"))
    }

    /// A body with the fields `names`: each mostly once, sometimes an unknown field or a second one
    /// of the same name besides, in any order; sometimes a list instead of the object, or something
    /// after it.
    fn body_with(names: &'static [&'static str]) -> impl Strategy<Value = Vec<u8>> {
        let fields: Vec<_> = names
            .iter()
            .map(|&name| prop::option::weighted(0.9, member(name)))
            .collect();
        let mut strays = names.to_vec();
        strays.push("x");
        let stray =
            prop::option::weighted(0.15, prop::sample::select(strays).prop_flat_map(member));
        (
            fields,
            stray,
            prop::sample::select(vec!["", "", "", " ", " x"]),
            prop::bool::weighted(0.05),
        )
            .prop_flat_map(|(fields, stray, rest, list)| {
                let members: Vec<String> = fields.into_iter().flatten().chain(stray).collect();
                (Just(members).prop_shuffle(), Just(rest), Just(list))
            })
            .prop_map(|(members, rest, list)| {
                let members = members.join(",");
                let body = if list {
                    format!("[{members}]{rest}")
                } else {
                    format!("{{{members}}}{rest}")
                };
                body.into_bytes()
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// `parse_unlock_body` accepts, refuses and reads like the same fields as
        /// `String`.
        #[test]
        fn parse_unlock_body_matches_string_fields(body in body_with(&["passphrase"])) {
            let got = secret_routes::parse_unlock_body(&body).map(|text| text.as_str().to_owned());
            prop_assert_eq!(got, string_fields::unlock(&body));
        }

        /// `parse_check_value_body` like the same fields as `String`.
        #[test]
        fn parse_check_value_body_matches_string_fields(body in body_with(&["token_sha256"])) {
            let got = secret_routes::parse_check_value_body(&body).map(|text| text.as_str().to_owned());
            prop_assert_eq!(got, string_fields::check_value(&body));
        }

        /// `parse_secret_set_body` like the same fields as `String`.
        #[test]
        fn parse_secret_set_body_matches_string_fields(body in body_with(&["name", "value"])) {
            let got = secret_routes::parse_secret_set_body(&body)
                .map(|(name, value)| (name, value.expose().to_owned()));
            prop_assert_eq!(got, string_fields::secret_set(&body));
        }

        /// `parse_add_body` like the same fields as `String`, with description and fingerprint.
        #[test]
        fn parse_add_body_matches_string_fields(body in body_with(&["name", "api_key", "custom", "fingerprint"])) {
            let got = secret_routes::parse_add_body(&body).map(|request| {
                let key = request.api_key.map(|key| key.expose().to_owned());
                (request.name, key, request.custom.is_some(), request.fingerprint)
            });
            prop_assert_eq!(got, string_fields::add(&body));
        }

        /// `parse_door_port_body` like the same fields as `String`, the port as `u64`.
        #[test]
        fn parse_door_port_body_matches_string_fields(body in body_with(&["port", "token_sha256"])) {
            let got = secret_routes::parse_door_port_body(&body)
                .map(|(port, check)| (port, check.as_str().to_owned()));
            prop_assert_eq!(got, string_fields::door_port(&body));
        }

        /// `parse_passphrase_change_body` like the same fields as `String`.
        #[test]
        fn parse_passphrase_change_body_matches_string_fields(body in body_with(&["passphrase", "new_passphrase"])) {
            let got = secret_routes::parse_passphrase_change_body(&body)
                .map(|(current, new)| (current.as_str().to_owned(), new.as_str().to_owned()));
            prop_assert_eq!(got, string_fields::passphrase_change(&body));
        }

        /// `parse_recovery_key_replace_body` like the same fields as `String`.
        #[test]
        fn parse_recovery_key_replace_body_matches_string_fields(body in body_with(&["passphrase", "recovery_key"])) {
            let got = secret_routes::parse_recovery_key_replace_body(&body)
                .map(|(passphrase, key)| (passphrase.as_str().to_owned(), key.as_str().to_owned()));
            prop_assert_eq!(got, string_fields::recovery_key_replace(&body));
        }
    }
}
