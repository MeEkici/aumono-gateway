//! The tests of `policy`, included via `#[path]` in `policy.rs` (`mod tests`; `super::` =
//! `policy`).

use super::*;

#[test]
fn same_policy_same_hash() {
    let a = r#"{"b": 1, "a": 2}"#;
    let b = r#"{"a": 2, "b": 1}"#;
    assert_eq!(policy_hash(a).unwrap(), policy_hash(b).unwrap());
}

#[test]
fn whitespace_irrelevant() {
    let compact = r#"{"a":1,"b":2}"#;
    let spaced = r#"{  "a" : 1 ,  "b" :  2  }"#;
    assert_eq!(policy_hash(compact).unwrap(), policy_hash(spaced).unwrap());
}

#[test]
fn different_policy_different_hash() {
    let a = r#"{"a": 1}"#;
    let b = r#"{"a": 2}"#;
    assert_ne!(policy_hash(a).unwrap(), policy_hash(b).unwrap());
}

#[test]
fn nested_objects_sorted() {
    let a = r#"{"outer": {"z": 1, "a": 2}}"#;
    let b = r#"{"outer": {"a": 2, "z": 1}}"#;
    assert_eq!(policy_hash(a).unwrap(), policy_hash(b).unwrap());
}

#[test]
fn arrays_preserve_order() {
    let a = r#"{"arr": [1, 2, 3]}"#;
    let b = r#"{"arr": [3, 2, 1]}"#;
    assert_ne!(policy_hash(a).unwrap(), policy_hash(b).unwrap());
}

/// The hash is SHA-256 over the canonical form, in lower-case hex: the keys in order, also nested
/// ones, no whitespace outside of the values, arrays in their order.
///
/// The oracles are the canonical form as a literal with SHA-256 straight from `sha2`, without
/// `canonical_json_bytes` and `release::hex_encode`, and, since `policy_hash` uses `sha2` itself, a
/// known vector from a second implementation (`sha256sum` over `{"a":2,"b":1}`).
#[test]
fn the_policy_hash_is_sha256_over_the_canonical_form_in_lower_hex() {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let input = "{ \"b\" : { \"c\": [ 2, { \"e\": 4, \"d\": 3 } ] }, \"a\": \"x y\" }";
    let canonical = r#"{"a":"x y","b":{"c":[2,{"d":3,"e":4}]}}"#;
    let mut expected = String::new();
    for byte in sha2::Sha256::digest(canonical.as_bytes()) {
        write!(expected, "{byte:02x}").unwrap();
    }
    assert_eq!(policy_hash(input).unwrap(), expected);
    assert_eq!(
        policy_hash(r#"{"b": 1, "a": 2}"#).unwrap(),
        "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772",
        "the known vector"
    );
}

#[test]
fn invalid_json_returns_error() {
    assert!(policy_hash("not json").is_err());
}

/// Depth within limit succeeds.
#[test]
fn depth_within_limit_succeeds() {
    // Build nested JSON at exactly MAX_CANONICALIZE_DEPTH levels
    let mut json = "1".to_string();
    for _ in 0..super::MAX_CANONICALIZE_DEPTH {
        json = format!(r#"{{"a":{json}}}"#);
    }
    assert!(policy_hash(&json).is_ok(), "depth at limit should succeed");
}

/// Depth exceeding limit fails cleanly.
/// It is exactly one level too deep, so a limit that has moved by one shows.
#[test]
fn depth_exceeding_limit_fails() {
    let mut json = "1".to_string();
    for _ in 0..super::MAX_CANONICALIZE_DEPTH + 1 {
        json = format!(r#"{{"a":{json}}}"#);
    }
    let err = policy_hash(&json).unwrap_err();
    assert_eq!(err, "JSON nesting depth exceeds maximum (64)");
}

/// The same limit for arrays, which hand the depth on in a branch of their own: the cells with
/// objects would not notice an error there.
#[test]
fn depth_within_limit_succeeds_via_arrays() {
    let mut json = "1".to_string();
    for _ in 0..super::MAX_CANONICALIZE_DEPTH {
        json = format!("[{json}]");
    }
    assert!(
        policy_hash(&json).is_ok(),
        "array depth at limit should succeed"
    );
}

/// The counterpart of `depth_within_limit_succeeds_via_arrays`: one level more is too deep.
#[test]
fn depth_exceeding_limit_fails_via_arrays() {
    let mut json = "1".to_string();
    for _ in 0..super::MAX_CANONICALIZE_DEPTH + 1 {
        json = format!("[{json}]");
    }
    let err = policy_hash(&json).unwrap_err();
    assert_eq!(err, "JSON nesting depth exceeds maximum (64)");
}

#[test]
fn hash_is_stable() {
    let input = r#"{"policy_version": "1", "metadata": {"name": "test"}}"#;
    let h1 = policy_hash(input).unwrap();
    let h2 = policy_hash(input).unwrap();
    assert_eq!(h1, h2);
}

#[test]
fn canonical_bytes_deterministic() {
    let a = r#"{"b": 1, "a": 2}"#;
    let b = r#"{"a":2,"b":1}"#;
    assert_eq!(
        canonical_json_bytes(a).unwrap(),
        canonical_json_bytes(b).unwrap()
    );
}
