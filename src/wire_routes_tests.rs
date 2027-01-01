//! The table of the routes: method, path, query and body of each, and the action it stands for.
//! Included via `#[path]` in `wire_tests.rs` (`mod routes`). ⛔ PATH TRAP: `super::` is
//! `wire::tests` here, NOT `wire`.

use super::*;

// -- The table of the routes, and which of them have a body --

/// Every line of the table once as it should be, and once with the other method: the error names
/// the one of the path. Without a body `Content-Length` is missing or 0 and reads as 0; without
/// `Authorization`, `bearer` is empty.
#[test]
fn head_routes_table_positive() {
    let cases: [(&[&str], Route, u64); 33] = [
        (
            &["POST /admin/policy/confirm HTTP/1.1", "Content-Length: 82"],
            Route::Admin(AdminRoute::PolicyConfirm),
            82,
        ),
        // The length of a real body, `{"policy_hash":"<64 hex>","setting":{"cap_regime":"stop"}}`
        // (16 + 64 + 12 + 21 + 1 = 114 B).
        (
            &["POST /admin/policy/setting HTTP/1.1", "Content-Length: 114"],
            Route::Admin(AdminRoute::PolicySetting),
            114,
        ),
        // The list of the archives, without a body.
        (
            &["GET /admin/audit/archives HTTP/1.1"],
            Route::Admin(AdminRoute::AuditArchives),
            0,
        ),
        (
            &["POST /admin/secret/set HTTP/1.1", "Content-Length: 30"],
            Route::Admin(AdminRoute::SecretSet),
            30,
        ),
        (
            &["POST /admin/secret/delete HTTP/1.1", "Content-Length: 16"],
            Route::Admin(AdminRoute::SecretDelete),
            16,
        ),
        (
            &["GET /admin/secrets HTTP/1.1"],
            Route::Admin(AdminRoute::SecretList),
            0,
        ),
        (
            &["POST /admin/audit/rotate HTTP/1.1", "Content-Length: 0"],
            Route::Admin(AdminRoute::AuditRotate),
            0,
        ),
        (
            &["POST /admin/audit/verify HTTP/1.1", "Content-Length: 22"],
            Route::Admin(AdminRoute::AuditVerify),
            22,
        ),
        (
            &["GET /admin/policy HTTP/1.1"],
            Route::Admin(AdminRoute::PolicyShow),
            0,
        ),
        (
            &["POST /admin/policy/validate HTTP/1.1", "Content-Length: 5"],
            Route::Admin(AdminRoute::PolicyValidate),
            5,
        ),
        (
            &["POST /admin/policy/hash HTTP/1.1", "Content-Length: 5"],
            Route::Admin(AdminRoute::PolicyHash),
            5,
        ),
        (
            &["GET /admin/providers HTTP/1.1", "Content-Length: 0"],
            Route::Admin(AdminRoute::ProviderList),
            0,
        ),
        (
            &["GET /admin/providers/preview?name=abc HTTP/1.1"],
            Route::Admin(AdminRoute::ProviderPreview {
                name: crate::config::ProviderName::parse("abc").expect("abc"),
            }),
            0,
        ),
        (
            &["GET /admin/audit/fingerprint HTTP/1.1"],
            Route::Admin(AdminRoute::AuditFingerprint),
            0,
        ),
        (
            &["POST /action/execute HTTP/1.1", "Content-Length: 5"],
            Route::ActionExecute,
            5,
        ),
        (
            &["GET /status HTTP/1.1"],
            Route::Admin(AdminRoute::Status),
            0,
        ),
        (
            &["GET /status HTTP/1.1", "Content-Length: 0"],
            Route::Admin(AdminRoute::Status),
            0,
        ),
        (
            &["GET /audit/query HTTP/1.1"],
            Route::Admin(AdminRoute::AuditQuery {
                from: 0,
                limit: AUDIT_QUERY_DEFAULT_LIMIT,
            }),
            0,
        ),
        (
            &["GET /audit/query?from=7&limit=2 HTTP/1.1"],
            Route::Admin(AdminRoute::AuditQuery { from: 7, limit: 2 }),
            0,
        ),
        (
            &["POST /admin/kill-switch/trigger HTTP/1.1"],
            Route::Admin(AdminRoute::KillSwitchTrigger),
            0,
        ),
        (
            &[
                "POST /admin/kill-switch/release HTTP/1.1",
                "Content-Length: 0",
            ],
            Route::Admin(AdminRoute::KillSwitchRelease),
            0,
        ),
        (
            &["POST /admin/session/unlock HTTP/1.1", "Content-Length: 3"],
            Route::Admin(AdminRoute::SessionUnlock),
            3,
        ),
        // The length of a real body, `{"name":"anthropic"}` (20 B).
        (
            &[
                "POST /admin/providers/remove HTTP/1.1",
                "Content-Length: 20",
            ],
            Route::Admin(AdminRoute::ProviderRemove),
            20,
        ),
        // The length of a real body, `{"name":"anthropic","api_key":"sk-test"}` (40 B).
        (
            &["POST /admin/providers/add HTTP/1.1", "Content-Length: 40"],
            Route::Admin(AdminRoute::ProviderAdd),
            40,
        ),
        // The lengths of real bodies, `{"name":"anthropic"}` (20 B) and
        // `{"name":"anthropic","fingerprint":"<64 hex>","replace":false}` (9 + 9 + 17 + 64 + 18 =
        // 117 B).
        (
            &[
                "POST /admin/providers/pin/fetch HTTP/1.1",
                "Content-Length: 20",
            ],
            Route::Admin(AdminRoute::ProviderPinFetch),
            20,
        ),
        (
            &["POST /admin/providers/pin HTTP/1.1", "Content-Length: 117"],
            Route::Admin(AdminRoute::ProviderPin),
            117,
        ),
        // The lengths of real bodies, `{"target":"api.example.com:443"}` (11 + 19 + 2 = 32 B),
        // `{"token_sha256":"<64 hex>"}` (17 + 64 + 2 = 83 B) and
        // `{"port":18081,"token_sha256":"<64 hex>"}` (8 + 5 + 17 + 64 + 2 = 96 B).
        (
            &["GET /admin/door HTTP/1.1"],
            Route::Admin(AdminRoute::DoorShow),
            0,
        ),
        (
            &["POST /admin/door/token HTTP/1.1", "Content-Length: 83"],
            Route::Admin(AdminRoute::DoorToken),
            83,
        ),
        (
            &["POST /admin/door/port HTTP/1.1", "Content-Length: 96"],
            Route::Admin(AdminRoute::DoorPort),
            96,
        ),
        (
            &["POST /admin/tunnel/allow HTTP/1.1", "Content-Length: 32"],
            Route::Admin(AdminRoute::TunnelAllow),
            32,
        ),
        (
            &["POST /admin/tunnel/remove HTTP/1.1", "Content-Length: 32"],
            Route::Admin(AdminRoute::TunnelRemove),
            32,
        ),
        // The lengths of real bodies,
        // `{"passphrase":"test-passphrase-ok","new_passphrase":"a-new-passphrase-ok"}` (15 + 18 +
        // 20 + 19 + 2 = 74 B) and
        // `{"passphrase":"test-passphrase-ok","recovery_key":"<55 characters>"}` (15 + 18 + 18 +
        // 55 + 2 = 108 B).
        (
            &[
                "POST /admin/passphrase/change HTTP/1.1",
                "Content-Length: 74",
            ],
            Route::Admin(AdminRoute::PassphraseChange),
            74,
        ),
        (
            &[
                "POST /admin/recovery-key/replace HTTP/1.1",
                "Content-Length: 108",
            ],
            Route::Admin(AdminRoute::RecoveryKeyReplace),
            108,
        ),
    ];
    let mut admin_routes = std::collections::BTreeSet::new();
    for (lines, route, length) in cases {
        let mut all: Vec<&str> = lines.to_vec();
        all.push("Host: gateway");
        let buf = head(&all);
        let (h, consumed) = complete(&buf);
        assert_eq!(h.route, route, "{lines:?}");
        assert_eq!(h.content_length, length, "{lines:?}");
        assert_eq!(h.upgrade, None, "{lines:?}");
        assert!(h.bearer.is_none(), "{lines:?}");
        assert_eq!(consumed, buf.len(), "{lines:?}");
        let (method, target) = lines[0].split_once(' ').expect("fixture: a request line");
        let other = if method == "GET" { "POST" } else { "GET" };
        let refused = format!("{other} {target}");
        all[0] = &refused;
        match err_of(&head(&all)) {
            WireError::MethodNotAllowed(allowed) => assert_eq!(allowed, method, "{refused}"),
            unexpected => panic!("{refused}: unexpected {unexpected:?}"),
        }
        if let Route::Admin(admin) = &route {
            admin_routes.insert(action_table_slot(admin));
        }
    }
    assert_eq!(admin_routes.len(), 30, "every admin route has its line");
}

/// The place of a route in the table of `admin_route_action_table`. ⛔ This `match` is there so that
/// a new route without a place does not COMPILE; an array of a fixed length alone would simply not
/// test it.
///
/// It gives only the place. The expected `action` is in the table; if it came from here, the cell
/// would compare the code with a copy of itself.
fn action_table_slot(route: &AdminRoute) -> usize {
    match route {
        AdminRoute::PolicyConfirm => 0,
        AdminRoute::AuditRotate => 1,
        AdminRoute::AuditVerify => 2,
        AdminRoute::Status => 3,
        AdminRoute::AuditQuery { .. } => 4,
        AdminRoute::KillSwitchTrigger => 5,
        AdminRoute::KillSwitchRelease => 6,
        AdminRoute::SessionUnlock => 7,
        AdminRoute::PolicyShow => 8,
        AdminRoute::PolicyValidate => 9,
        AdminRoute::PolicyHash => 10,
        AdminRoute::ProviderList => 11,
        AdminRoute::ProviderPreview { .. } => 12,
        AdminRoute::AuditFingerprint => 13,
        AdminRoute::SecretSet => 14,
        AdminRoute::SecretDelete => 15,
        AdminRoute::SecretList => 16,
        AdminRoute::ProviderRemove => 17,
        AdminRoute::ProviderAdd => 18,
        AdminRoute::ProviderPinFetch => 19,
        AdminRoute::ProviderPin => 20,
        AdminRoute::DoorShow => 21,
        AdminRoute::DoorToken => 22,
        AdminRoute::TunnelAllow => 23,
        AdminRoute::TunnelRemove => 24,
        AdminRoute::PassphraseChange => 25,
        AdminRoute::RecoveryKeyReplace => 26,
        AdminRoute::DoorPort => 27,
        AdminRoute::PolicySetting => 28,
        AdminRoute::AuditArchives => 29,
    }
}

/// The action of every route of the administration, word for word. A new route needs a line here
/// AND a place in the `match` above.
fn action_table() -> [(AdminRoute, &'static str); 30] {
    [
        (AdminRoute::PolicyConfirm, "policy.confirm"),
        (AdminRoute::AuditRotate, "audit.rotate"),
        (AdminRoute::AuditVerify, "audit.verify"),
        (AdminRoute::Status, "gateway.status"),
        (
            AdminRoute::AuditQuery { from: 3, limit: 1 },
            "gateway.audit_query",
        ),
        (AdminRoute::KillSwitchTrigger, "kill_switch.trigger"),
        (AdminRoute::KillSwitchRelease, "kill_switch.release"),
        (AdminRoute::SessionUnlock, "session.unlock"),
        (AdminRoute::PolicyShow, "policy.show"),
        (AdminRoute::PolicyValidate, "policy.validate"),
        (AdminRoute::PolicyHash, "policy.hash"),
        (AdminRoute::ProviderList, "provider.list"),
        (
            AdminRoute::ProviderPreview {
                name: crate::config::ProviderName::parse("abc").expect("abc"),
            },
            "provider.preview",
        ),
        (AdminRoute::AuditFingerprint, "audit.fingerprint"),
        (AdminRoute::SecretSet, "secret.set"),
        (AdminRoute::SecretDelete, "secret.delete"),
        (AdminRoute::SecretList, "secret.list"),
        (AdminRoute::ProviderRemove, "provider.remove"),
        (AdminRoute::ProviderAdd, "provider.add"),
        (AdminRoute::ProviderPinFetch, "provider.pin_fetch"),
        (AdminRoute::ProviderPin, "provider.pin"),
        (AdminRoute::DoorShow, "door.show"),
        (AdminRoute::DoorToken, "door.token"),
        (AdminRoute::TunnelAllow, "tunnel.allow"),
        (AdminRoute::TunnelRemove, "tunnel.remove"),
        (AdminRoute::PassphraseChange, "passphrase.change"),
        (AdminRoute::RecoveryKeyReplace, "recovery_key.replace"),
        (AdminRoute::DoorPort, "door.port"),
        (AdminRoute::PolicySetting, "policy.setting"),
        (AdminRoute::AuditArchives, "audit.archives"),
    ]
}

/// Every route has the action of the table and its place there.
#[test]
fn admin_route_action_table() {
    for (i, (route, action)) in action_table().iter().enumerate() {
        assert_eq!(route.action(), *action, "{route:?}");
        assert_eq!(
            action_table_slot(route),
            i,
            "{route:?} is not at its place in the table"
        );
    }
}

/// What the table refuses, each with its class: a body for a route without one; no length for a
/// route with one; another method for a known path (405, also in lower case, and BEFORE the query
/// is checked); an unknown path (404: a query where there is none, a slash at the end, upper case,
/// only the beginning of a path, the root); and the preview without its query (400 `query`).
#[test]
fn head_routes_table_negative() {
    let cases: [(&[&str], &str); 85] = [
        (&["GET /admin/policy/confirm HTTP/1.1"], "MethodNotAllowed"),
        // Method, body and query. ⛔ The third line matters: a query makes EVERY path unknown except
        // the two that have one.
        (
            &["GET /admin/providers/remove HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (&["POST /admin/providers/remove HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/providers/remove?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        // The same for adding a provider.
        (&["GET /admin/providers/add HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/providers/add HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/providers/add?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        // The same for the two routes of the pin.
        (
            &["GET /admin/providers/pin/fetch HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (
            &["POST /admin/providers/pin/fetch HTTP/1.1"],
            "LengthMissing",
        ),
        (
            &["POST /admin/providers/pin/fetch?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["GET /admin/providers/pin HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/providers/pin HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/providers/pin?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        // Method and body for the three routes of the secrets.
        (&["GET /admin/secret/set HTTP/1.1"], "MethodNotAllowed"),
        (&["GET /admin/secret/delete HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/secrets HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/secret/set HTTP/1.1"], "LengthMissing"),
        (&["POST /admin/secret/delete HTTP/1.1"], "LengthMissing"),
        (
            &["GET /admin/secrets HTTP/1.1", "Content-Length: 1"],
            "body not allowed",
        ),
        // ⛔ The WHOLE path is compared: only its beginning, or a slash at the end, is no route.
        (&["POST /admin/secret HTTP/1.1"], "UnsupportedRoute"),
        (&["GET /admin/secrets/ HTTP/1.1"], "UnsupportedRoute"),
        (&["GET /admin/secrets?name=x HTTP/1.1"], "UnsupportedRoute"),
        (&["POST /admin/policy/confirm HTTP/1.1"], "LengthMissing"),
        // Method, body, query and path for the route of the settings.
        (&["GET /admin/policy/setting HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/policy/setting HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/policy/setting?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (
            &["POST /admin/policy/setting/ HTTP/1.1"],
            "UnsupportedRoute",
        ),
        // Method, body and path for the list of the archives.
        (&["POST /admin/audit/archives HTTP/1.1"], "MethodNotAllowed"),
        (
            &["GET /admin/audit/archives HTTP/1.1", "Content-Length: 3"],
            "body not allowed",
        ),
        (&["GET /admin/audit/archives/ HTTP/1.1"], "UnsupportedRoute"),
        (
            &["POST /admin/audit/rotate HTTP/1.1", "Content-Length: 3"],
            "body not allowed",
        ),
        (&["POST /admin/audit/verify HTTP/1.1"], "LengthMissing"),
        (
            &["GET /admin/audit/verify HTTP/1.1", "Content-Length: 3"],
            "MethodNotAllowed",
        ),
        (
            &["POST /admin/audit/rotate?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (
            &["GET /admin/policy HTTP/1.1", "Content-Length: 1"],
            "body not allowed",
        ),
        (&["POST /admin/policy/validate HTTP/1.1"], "LengthMissing"),
        (
            &["GET /admin/policy/validate HTTP/1.1", "Content-Length: 3"],
            "MethodNotAllowed",
        ),
        (&["POST /admin/policy HTTP/1.1"], "MethodNotAllowed"),
        (&["GET /admin/policy/hash HTTP/1.1"], "MethodNotAllowed"),
        (
            &["POST /admin/providers/preview?name=abc HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (
            &["GET /admin/providers?name=x HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["GET /admin/providers/preview HTTP/1.1"], "query"),
        (
            &["GET /admin/audit/fingerprint/ HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (
            &["GET /status HTTP/1.1", "Content-Length: 1"],
            "body not allowed",
        ),
        (
            &["GET /audit/query HTTP/1.1", "Content-Length: 5"],
            "body not allowed",
        ),
        (
            &[
                "POST /admin/kill-switch/trigger HTTP/1.1",
                "Content-Length: 1",
            ],
            "body not allowed",
        ),
        (&["POST /admin/session/unlock HTTP/1.1"], "LengthMissing"),
        (&["POST /status HTTP/1.1"], "MethodNotAllowed"),
        (&["get /status HTTP/1.1"], "MethodNotAllowed"),
        (
            &["GET /admin/kill-switch/trigger HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (
            &["GET /admin/kill-switch/release HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (
            &["GET /admin/session/unlock HTTP/1.1", "Content-Length: 3"],
            "MethodNotAllowed",
        ),
        (&["POST /audit/query HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /audit/query?from=1 HTTP/1.1"], "MethodNotAllowed"),
        // The method comes BEFORE the query: an invalid query (`limit=0`) with another method is a
        // 405 and not a 400.
        (&["POST /audit/query?limit=0 HTTP/1.1"], "MethodNotAllowed"),
        (&["GET /status?x=1 HTTP/1.1"], "UnsupportedRoute"),
        (&["GET /status/ HTTP/1.1"], "UnsupportedRoute"),
        (&["GET /Status HTTP/1.1"], "UnsupportedRoute"),
        (
            &["POST /admin/kill-switch/trigger?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["GET /audit HTTP/1.1"], "UnsupportedRoute"),
        (&["GET / HTTP/1.1"], "UnsupportedRoute"),
        // Method, body, query and path for the routes of the door and its targets; `/admin/tunnel`
        // is no route.
        (&["GET /admin/tunnel/allow HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/tunnel/allow HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/tunnel/allow?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["GET /admin/tunnel/remove HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/tunnel/remove HTTP/1.1"], "LengthMissing"),
        (&["GET /admin/door/token HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/door/token HTTP/1.1"], "LengthMissing"),
        (&["GET /admin/door/port HTTP/1.1"], "MethodNotAllowed"),
        (&["POST /admin/door/port HTTP/1.1"], "LengthMissing"),
        (&["POST /admin/door/port?x=1 HTTP/1.1"], "UnsupportedRoute"),
        (&["POST /admin/door/port/ HTTP/1.1"], "UnsupportedRoute"),
        (&["POST /admin/door HTTP/1.1"], "MethodNotAllowed"),
        (
            &["GET /admin/door HTTP/1.1", "Content-Length: 1"],
            "body not allowed",
        ),
        (&["GET /admin/door?x=1 HTTP/1.1"], "UnsupportedRoute"),
        (&["GET /admin/door/ HTTP/1.1"], "UnsupportedRoute"),
        (&["POST /admin/tunnel HTTP/1.1"], "UnsupportedRoute"),
        // Method, body and path for the routes of the root file; `/admin/passphrase` and
        // `/admin/recovery-key` are no routes.
        (
            &["GET /admin/passphrase/change HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (&["POST /admin/passphrase/change HTTP/1.1"], "LengthMissing"),
        (
            &["POST /admin/passphrase/change?x=1 HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["POST /admin/passphrase HTTP/1.1"], "UnsupportedRoute"),
        (
            &["GET /admin/recovery-key/replace HTTP/1.1"],
            "MethodNotAllowed",
        ),
        (
            &["POST /admin/recovery-key/replace HTTP/1.1"],
            "LengthMissing",
        ),
        (
            &["POST /admin/recovery-key/replace/ HTTP/1.1"],
            "UnsupportedRoute",
        ),
        (&["POST /admin/recovery-key HTTP/1.1"], "UnsupportedRoute"),
    ];
    for (lines, want) in cases {
        let mut all: Vec<&str> = lines.to_vec();
        all.push("Host: gateway");
        let buf = head(&all);
        let got = match err_of(&buf) {
            WireError::HeadInvalid(cause) => cause,
            WireError::LengthMissing => "LengthMissing",
            WireError::MethodNotAllowed(_) => "MethodNotAllowed",
            WireError::UnsupportedRoute => "UnsupportedRoute",
            other => panic!("{lines:?}: unexpected {other:?}"),
        };
        assert_eq!(got, want, "{lines:?}");
    }
}

/// `?name=` must be EXACTLY one pair `name=<v>` with a valid name (a-z, 0-9, `-`; 1 to 64
/// characters; no hyphen at either end); anything else is a 400 `query`.
#[test]
fn head_preview_query_bva() {
    let longest = "a".repeat(64);
    let ok = ["a", "a-b1", "0abc", "a--b", longest.as_str()];
    for name in ok {
        let line = format!("GET /admin/providers/preview?name={name} HTTP/1.1");
        let buf = head(&[&line, "Host: gateway"]);
        let (h, _) = complete(&buf);
        assert_eq!(
            h.route,
            Route::Admin(AdminRoute::ProviderPreview {
                name: crate::config::ProviderName::parse(name).expect(name)
            }),
            "{name}"
        );
    }
    let too_long = format!("name={}", "a".repeat(65));
    let bad = [
        "",
        "name=",
        "name",
        "=a",
        "x=1",
        "NAME=a",
        "name=a&name=b",
        "name=a&",
        "name=A",
        "name=a_b",
        "name=-a",
        "name=a-",
        "name=%41",
        "name=a.b",
        too_long.as_str(),
    ];
    for q in bad {
        let line = format!("GET /admin/providers/preview?{q} HTTP/1.1");
        let buf = head(&[&line, "Host: gateway"]);
        assert!(
            matches!(err_of(&buf), WireError::HeadInvalid("query")),
            "{q}"
        );
    }
}

/// `?from=&limit=`: in any order, with leading zeros; a `limit` above 500 is lowered to 500 and is
/// no error. More than 20 or 10 digits, a number that is too large, a `limit` of 0, a key that
/// comes twice, an unknown key, an empty query, pair or value, a sign, a letter and a key in upper
/// case are a 400.
#[test]
fn head_audit_query_parse_bva() {
    let ok: [(&str, u64, u32); 10] = [
        ("from=0&limit=1", 0, 1),
        ("limit=1&from=3", 3, 1),
        ("from=00012", 12, AUDIT_QUERY_DEFAULT_LIMIT),
        ("limit=499", 0, 499),
        ("limit=500", 0, 500),
        ("limit=501", 0, 500),
        ("limit=4294967295", 0, 500),
        (
            "from=18446744073709551615",
            u64::MAX,
            AUDIT_QUERY_DEFAULT_LIMIT,
        ),
        ("from=1&limit=500", 1, 500),
        ("limit=001", 0, 1),
    ];
    for (q, from, limit) in ok {
        let line = format!("GET /audit/query?{q} HTTP/1.1");
        let buf = head(&[&line, "Host: gateway"]);
        let (h, _) = complete(&buf);
        assert_eq!(
            h.route,
            Route::Admin(AdminRoute::AuditQuery { from, limit }),
            "{q}"
        );
    }
    let bad: [&str; 18] = [
        "",
        "limit=0",
        "limit=4294967296",
        "limit=12345678901",
        "from=18446744073709551616",
        "from=123456789012345678901",
        "from=1&from=2",
        "limit=1&limit=2",
        "x=1",
        "from=1&limit=2&x=3",
        "from",
        "from=",
        "from=1&",
        "&from=1",
        "from=+1",
        "from=1a",
        "FROM=1",
        "from=1&&limit=2",
    ];
    for q in bad {
        let line = format!("GET /audit/query?{q} HTTP/1.1");
        let buf = head(&[&line, "Host: gateway"]);
        assert!(
            matches!(err_of(&buf), WireError::HeadInvalid("query")),
            "{q:?} must be rejected"
        );
    }
}
