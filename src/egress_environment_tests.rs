//! The environment at the start (I-49 (5)): which names are removed, and which cannot be.
//! Included via `#[path]` in `egress_tests.rs` (`mod environment`). ⛔ PATH TRAP: `super::` is
//! `egress::tests` here, NOT `egress`.

use super::*;

// ⛔ No cell here calls enforce_env_whitelist: it would remove the environment that all cells share.
// The cells e2e_i49_* in cli_process_hardening_tests.rs start the program and show the effect. For
// which names remove_var panics is taken from the documentation of the standard library.

fn os(s: &str) -> std::ffi::OsString {
    std::ffi::OsString::from(s)
}

#[test]
fn env_filter_removes_everything_except_whitelist() {
    let input = vec![
        os("GATEWAY_HOME"),
        os("HOME"),
        os("USERPROFILE"),
        os("PATH"),
        os("RUST_MIN_STACK"),
        os("HTTP_PROXY"),
        os("LC_ALL"),
    ];
    let doomed = env_keys_not_whitelisted(input.into_iter());
    assert_eq!(
        doomed,
        vec![
            os("PATH"),
            os("RUST_MIN_STACK"),
            os("HTTP_PROXY"),
            os("LC_ALL")
        ],
        "exactly the non-whitelisted keys must fall, order-stable"
    );
}

#[test]
fn env_filter_is_case_sensitive_and_exact_match_only() {
    let doomed = env_keys_not_whitelisted(
        vec![
            os("home"),
            os("Home"),
            os("GATEWAY_HOMEX"),
            os("GATEWAY_HOME2"),
        ]
        .into_iter(),
    );
    assert_eq!(
        doomed.len(),
        4,
        "case variants and prefix look-alikes are NOT whitelisted: {doomed:?}"
    );
}

#[test]
fn env_filter_empty_input_and_pure_whitelist_input() {
    assert!(env_keys_not_whitelisted(std::iter::empty()).is_empty());
    let doomed = env_keys_not_whitelisted(
        vec![os("GATEWAY_HOME"), os("HOME"), os("USERPROFILE")].into_iter(),
    );
    assert!(doomed.is_empty(), "whitelist keys must survive: {doomed:?}");
}

#[test]
fn env_filter_non_utf8_key_falls_fail_closed() {
    use std::os::unix::ffi::OsStringExt;
    // 0xff is not valid UTF-8, so the name can fit nothing on the list and is removed.
    let weird = std::ffi::OsString::from_vec(vec![b'H', 0xff, b'X']);
    let doomed = env_keys_not_whitelisted(vec![weird.clone()].into_iter());
    assert_eq!(doomed, vec![weird]);
}

// -- Names that cannot be removed --
//
// ⛔ This check is NOT dead code: `vars_os` does give names with a '='. Through the `envp` of execve
// an entry `=x=y` gets in, `vars_os` reads the name `=x`, and remove_var("=x") panics (EINVAL). The
// expected values come from the documentation of unsetenv and of the standard library.

#[test]
fn is_removable_env_key_rejects_unsettable_keys() {
    use std::os::unix::ffi::OsStrExt;
    // Ordinary names can be removed.
    assert!(is_removable_env_key(std::ffi::OsStr::new("PATH")));
    assert!(is_removable_env_key(std::ffi::OsStr::new("HTTP_PROXY")));
    // An empty one cannot.
    assert!(!is_removable_env_key(std::ffi::OsStr::new("")));
    // Neither can one with a '='.
    assert!(!is_removable_env_key(std::ffi::OsStr::new("=x")));
    assert!(!is_removable_env_key(std::ffi::OsStr::new("a=b")));
    // Nor one with a NUL.
    assert!(!is_removable_env_key(std::ffi::OsStr::from_bytes(b"a\0b")));
}
