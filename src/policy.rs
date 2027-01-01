//! The hash of the policy file: its JSON in a canonical form (modelled on JCS, see
//! `SPEC_DEVIATIONS` D11), hashed with SHA-256 ([`policy_hash`], [`HashedPolicyJson`]), and the
//! comparison of a file with the hash that was shown for it ([`ShownPolicyHash`]).

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Maximum nesting depth of the JSON that is hashed (defense-in-depth).
const MAX_CANONICALIZE_DEPTH: usize = 64;

/// Refuses a value that is nested deeper than [`MAX_CANONICALIZE_DEPTH`] (fail-closed); `depth` is
/// its own depth.
fn check_depth(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_CANONICALIZE_DEPTH {
        return Err(format!(
            "JSON nesting depth exceeds maximum ({MAX_CANONICALIZE_DEPTH})"
        ));
    }
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "depth <= MAX_CANONICALIZE_DEPTH (64): checked above"
    )]
    let next_depth = depth + 1;
    match value {
        Value::Object(map) => map
            .values()
            .try_for_each(|entry| check_depth(entry, next_depth)),
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| check_depth(item, next_depth)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

/// The canonical bytes of a JSON text (modelled on JCS, RFC 8785, see `SPEC_DEVIATIONS` D11);
/// invalid JSON and nesting that is too deep are errors.
/// - The keys of an object stand in the order of their UTF-8 bytes (within the BMP the same as in
///   UTF-16). [`serde_json::Map`] keeps them so as long as the build has no `preserve_order`; with
///   it `policy_tests.rs::the_policy_hash_is_sha256_over_the_canonical_form_in_lower_hex` fails.
/// - There is no whitespace, and arrays keep their order.
fn canonical_json_bytes(json_input: &str) -> Result<Vec<u8>, String> {
    let value: Value =
        serde_json::from_str(json_input).map_err(|e| format!("JSON parse error: {e}"))?;
    check_depth(&value, 0)?;
    serde_json::to_vec(&value).map_err(|e| format!("JSON serialize error: {e}"))
}

/// The hash of a policy: SHA-256 over the canonical bytes of its JSON, in hex.
pub(crate) fn policy_hash(json_input: &str) -> Result<String, String> {
    let bytes = canonical_json_bytes(json_input)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let result = hasher.finalize();
    Ok(crate::release::hex_encode(&result))
}

pub(crate) use hashed::HashedPolicyJson;

/// A module of its own for bytes and hash as one value, so the fields are private in the rest of
/// `policy` too: only `of` builds it.
mod hashed {
    use std::borrow::Cow;

    use super::policy_hash;

    /// The bytes of a policy and their hash as ONE value: only [`HashedPolicyJson::of`] makes the
    /// hash, from exactly these bytes ([`policy_hash`]), so no other pair can be built. The check
    /// of the anchor reads the hash BEFORE the policy is parsed, and loading takes it into the
    /// checked policy (`policy_schema.rs::Policy::parse_checked_with`). A plan that writes a policy
    /// (`init`, `add`, `remove`, `pin`, door and tunnel) holds it as this value, with the hash to
    /// anchor.
    pub(crate) struct HashedPolicyJson<'a> {
        json: Cow<'a, str>,
        hash: String,
    }

    impl<'a> HashedPolicyJson<'a> {
        /// Hashes `json`, borrowed or owned; fails like [`policy_hash`] (invalid or too deep).
        pub(crate) fn of(json: impl Into<Cow<'a, str>>) -> Result<Self, String> {
            let json = json.into();
            let hash = policy_hash(&json)?;
            Ok(Self { json, hash })
        }

        /// The bytes whose hash is [`HashedPolicyJson::hash`].
        pub(crate) fn json(&self) -> &str {
            &self.json
        }

        /// The hash of the bytes.
        pub(crate) fn hash(&self) -> &str {
            &self.hash
        }
    }
}

pub(crate) use shown::ShownPolicyHash;

/// A module of its own for the shown hash, so its field is private in the rest of `policy` too:
/// only `parse` builds it.
mod shown {
    use super::policy_hash;

    /// The hash that was shown for a policy file: `file.hash` from `GET /admin/policy` at the
    /// routes, and `hash` from `policy show --json` at `policy confirm --hash`, in the form of
    /// `policy_schema.rs::is_sha256_hex`. Confirming a policy and changing a setting go on only if
    /// the file still has this hash.
    #[cfg_attr(test, derive(Debug, PartialEq, Eq))]
    pub(crate) struct ShownPolicyHash(String);

    impl ShownPolicyHash {
        /// The shown hash; a value in another form is `None`.
        pub(crate) fn parse(hash: String) -> Option<Self> {
            crate::policy_schema::is_sha256_hex(&hash).then_some(Self(hash))
        }

        /// Whether the bytes `json` are what was shown; upper and lower case of the hex characters
        /// count the same. Bytes that cannot be hashed count as shown: the check of the anchor
        /// refuses them next, so their reason stands in ONE place.
        pub(crate) fn is_shown_by(&self, json: &str) -> bool {
            policy_hash(json)
                .ok()
                .is_none_or(|hash| self.0.eq_ignore_ascii_case(&hash))
        }
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
