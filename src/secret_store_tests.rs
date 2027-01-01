//! The tests of `secret_store`: the helpers that several children use, and the property tests; all
//! other cells are in the children. Included via `#[path]` in `secret_store.rs` (`mod tests`;
//! `super::` = `secret_store`). ⛔ `use super::*` passes the names of the program on to the
//! children: there `super::…` goes through this module. A § without a document, here and in the
//! children, is one of `SECRET_STORE_SPEC`.
//! ⛔ The property tests stay here: their saved failures depend on the name of this file
//! (`proptest-regressions/secret_store_tests.txt`).

use super::*;
use crate::audit::AuditStore;

// -- The children, by topic --

#[path = "secret_store_errors_tests.rs"]
mod errors;

#[path = "secret_store_memory_tests.rs"]
mod memory;

#[path = "secret_store_format_tests.rs"]
mod format;

#[path = "secret_store_values_tests.rs"]
mod values;

#[path = "secret_store_load_rejects_tests.rs"]
mod load_rejects;

#[path = "secret_store_access_tests.rs"]
mod access;

#[path = "secret_store_rollback_tests.rs"]
mod rollback;

#[path = "secret_store_recovery_tests.rs"]
mod recovery;

#[path = "secret_store_recovery_triggers_tests.rs"]
mod recovery_triggers;

#[path = "secret_store_write_failures_tests.rs"]
mod write_failures;

#[path = "secret_store_audit_tests.rs"]
mod audit;

#[path = "secret_store_input_tests.rs"]
mod input;

// -- Helpers that several children use --

/// The subject of the cells, in the format `uid:<UID>` of §8.1; a constant, not the real UID.
const TEST_SUBJECT_ID: &str = "uid:9999";

/// A passphrase that passes [`MIN_PASSPHRASE_CHARS`], for the cells that need any valid one.
///
/// ⛔ Fixture trap: a cell that needs TWO DIFFERENT passphrases must write the second one itself;
/// with this constant twice both would be the same, and the cell would show nothing.
pub(crate) const TEST_PASS: &[u8] = b"test-passphrase-ok";

/// [`TEST_PASS`] in the stable form that the derivation takes.
pub(crate) fn test_stable_pass() -> StablePassphrase {
    stabilize_passphrase(TEST_PASS).expect("TEST_PASS passes every rule")
}

/// The key of the chains in these cells. Its value does not matter, but a chain needs a key, and a
/// saved one loads only with the same key.
const TEST_CHAIN_KEY: [u8; 32] = [0x3au8; 32];

/// The header of the store file at `file_path`, without decrypting it.
fn read_header_only(file_path: &Path) -> Result<SecretFileHeader, SecretStoreError> {
    let data = std::fs::read(file_path)
        .map_err(|e| SecretStoreError::Io(format!("cannot read secret store: {e}")))?;
    let head = data
        .first_chunk::<HEADER_SIZE>()
        .ok_or(SecretStoreError::Decryption)?;
    SecretFileHeader::from_bytes(head)
}

/// The key of the store in the cells: any value, not a derived one. `pub(crate)`, since other test
/// modules need it for `ProxyState` and for store files.
pub(crate) fn test_key() -> StoreKey {
    StoreKey::for_test([0x5a; 32])
}

/// The fixtures write values as plain `String`s, and the store holds them as `Zeroizing<String>`;
/// this converts them.
fn zeroizing_map(map: &BTreeMap<String, String>) -> BTreeMap<String, Zeroizing<String>> {
    map.iter()
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect()
}

fn test_header(counter: u64) -> SecretFileHeader {
    SecretFileHeader {
        salt: [0x22; FILE_SALT_LEN],
        counter,
    }
}

/// The text of the error in `result`. Without an error the cell fails, and it never prints the
/// value.
fn refusal<T>(result: Result<T, SecretStoreError>) -> String {
    match result {
        Ok(_) => panic!("the store must refuse"),
        Err(e) => e.to_string(),
    }
}

/// What the recovery adds to the reason if the intent of `store` cannot be used. The record about
/// it has the reason alone.
fn delete_and_repeat(store: &FileSecretStore) -> String {
    format!(
        " - delete the file, then run the command again: {}",
        store.intent_path.display()
    )
}

/// The text of the error if someone else holds the lock of the store.
const LOCK_HELD: &str = "lock: secret store lock held by another process";

/// The text of the error for a record whose counter `text` is not a number.
fn unreadable_counter(text: &str) -> String {
    let cause = text.parse::<u64>().expect_err("fixture: not a number");
    let detail = format!("ss_counter:{text}");
    format!(
        "audit: I/O error: secret-store audit record has unparseable ss_counter: \
         {detail:?}: {cause}"
    )
}

/// The text of the error for a store file `path` that cannot be opened ([`chmod_zero`]).
fn unreadable_store(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).expect("fixture: the store file");
    format!(
        "io: cannot read secret store: open: {} (path: {})",
        std::io::Error::from_raw_os_error(libc::EACCES),
        canonical.display()
    )
}

/// Writes a store file with `secrets` under `key` and `counter`, but no record in the chain, for
/// cells that start from a given state of the file. `pub(crate)`, since the tests of the proxy use
/// it too.
pub(crate) fn write_store_file(
    dir: &Path,
    secrets: &BTreeMap<String, String>,
    key: &StoreKey,
    counter: u64,
) -> Result<(), SecretStoreError> {
    let file_data =
        build_encrypted_file(&zeroizing_map(secrets), key, counter, RandomSource::os())?;
    let file_path = dir.join(SECRET_STORE_FILE);
    crate::persist::atomic_write(&file_path, &file_data)
        .map_err(|e| SecretStoreError::Io(format!("atomic write: {e}")))
}

/// What a cell expects in the four fields that differ from record to record.
/// `assert_secret_store_audit_schema` checks all 14 fields of §8.1 one by one, so no cell can
/// forget one:
///
/// - `subject_id`, `event_kind`, `detail`, `resource_ref`: from here. The subject is `uid:<UID>` in
///   the CLI and that of the request in the daemon.
/// - `action`: "secret_store"
/// - `decision`, `reason_code`: ""
/// - `policy_hash`: "none", since these records have no policy (`audit::POLICY_HASH_NONE`)
/// - `provider`, `provider_model_id`: ""
/// - `token_in`, `token_out`, `token_total`: 0
/// - `tls_info`: None
struct ExpectedAudit<'a> {
    subject_id: &'a str,
    event_kind: &'a str,
    detail: &'a str,
    resource_ref: &'a str,
}

fn assert_secret_store_audit_schema(rec: &crate::audit::AuditRecord, expected: &ExpectedAudit<'_>) {
    // The fields that differ from record to record.
    assert_eq!(
        rec.subject_id, expected.subject_id,
        "§8.1 subject_id MUST be '{}', actual: '{}'",
        expected.subject_id, rec.subject_id
    );
    assert_eq!(
        rec.event_kind, expected.event_kind,
        "§8.1 event_kind MUST be '{}', actual: '{}'",
        expected.event_kind, rec.event_kind
    );
    assert_eq!(
        rec.detail, expected.detail,
        "§8.1 detail MUST be '{}', actual: '{}'",
        expected.detail, rec.detail
    );
    assert_eq!(
        rec.resource_ref, expected.resource_ref,
        "§8.1 resource_ref MUST be '{}', actual: '{}'",
        expected.resource_ref, rec.resource_ref
    );
    // The fixed fields (§8.1).
    assert_eq!(
        rec.action, "secret_store",
        "§8.1 action MUST be 'secret_store'"
    );
    assert_eq!(rec.decision, "", "§8.1 decision MUST be '' (informative)");
    assert_eq!(rec.reason_code, "", "§8.1 reason_code MUST be ''");
    assert_eq!(
        rec.policy_hash, "none",
        "§8.1 policy_hash MUST be 'none' (no relation to the policy, POLICY_SPEC §6)"
    );
    assert_eq!(rec.provider, "", "§8.1 provider MUST be ''");
    assert_eq!(
        rec.provider_model_id, "",
        "§8.1 provider_model_id MUST be ''"
    );
    assert_eq!(rec.token_in, 0, "§8.1 token_in MUST be 0");
    assert_eq!(rec.token_out, 0, "§8.1 token_out MUST be 0");
    assert_eq!(rec.token_total, 0, "§8.1 token_total MUST be 0");
    assert!(rec.tls_info.is_none(), "§8.1 tls_info MUST be None");
}

// -- A store file that cannot be read --

/// `true` for root, with a line that the cell is skipped: file modes and the limit of locked memory
/// do not bind root, so the error that the cell needs would not arise.
fn skip_if_root() -> bool {
    if unsafe { libc::getuid() } == 0 {
        eprintln!("test skipped — running as root, chmod permissions ignored");
        return true;
    }
    false
}

/// Gives the file the mode 000, so opening it fails (`cli_util_bounded_read.rs::read_file_bounded`)
/// and the store ends with `SecretStoreError::Io`. Fixture trap: the cell must ask [`skip_if_root`]
/// first, and it can read the file again only after [`chmod_restore`].
fn chmod_zero(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(path, perms).unwrap();
}

/// Gives the file the mode 644, so it can be read again.
fn chmod_restore(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o644);
    std::fs::set_permissions(path, perms).unwrap();
}

/// A second implementation of the reader: the plaintext as `serde_json::Value`.
fn value_reader(data: &[u8]) -> Option<BTreeMap<String, String>> {
    let tree: serde_json::Value = serde_json::from_slice(data).ok()?;
    tree.get("secrets")?
        .as_object()?
        .iter()
        .map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
        .collect()
}

// -- Proptest --

mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// Strategy for valid secret names: [a-zA-Z0-9_.-]{1,72}
    fn valid_secret_name() -> impl Strategy<Value = String> {
        proptest::string::string_regex("[a-zA-Z0-9_.\\-]{1,72}").unwrap()
    }

    /// Names that pass `config::validate_provider_name`: the alphabet of the rule in its full
    /// length, while a hyphen at either end is sorted out by the rule itself, not by a copy of it.
    fn valid_provider_name() -> impl Strategy<Value = String> {
        proptest::string::string_regex("[a-z0-9\\-]{1,64}")
            .unwrap()
            .prop_filter("provider rule", |s| {
                crate::config::validate_provider_name(s).is_ok()
            })
    }

    /// Strategy for secret values: printable ASCII + common Unicode, bounded length.
    /// This matches what the system actually processes: arbitrary UTF-8 strings
    /// that can survive JSON roundtrip (serde_json handles all valid UTF-8).
    fn valid_secret_value() -> impl Strategy<Value = String> {
        proptest::string::string_regex("[\\PC]{0,256}").unwrap()
    }

    /// Puts the ASCII character at any place in the ASCII text.
    fn insert_at((mut text, at, c): (String, prop::sample::Index, u8)) -> String {
        let at = at.index(text.len() + 1);
        text.insert(at, char::from(c));
        text
    }

    /// Names on both sides of the rule: allowed characters up to beyond the limit, the same with
    /// any ASCII character in between, only dots, any text.
    fn any_name() -> impl Strategy<Value = String> {
        const ALLOWED: &str = "[a-zA-Z0-9_.\\-]{0,90}";
        prop_oneof![
            ALLOWED,
            (ALLOWED, any::<prop::sample::Index>(), 0_u8..128).prop_map(insert_at),
            "\\.{0,3}",
            "\\PC{0,100}",
        ]
    }

    /// Values on both sides of the rule for reading: printable ASCII, the same with any ASCII
    /// character in between, any bytes. Fixture trap: bytes alone are almost never ASCII, so no
    /// control character and no allowed value would be tried.
    fn any_value() -> impl Strategy<Value = String> {
        const PRINTABLE: &str = "[ -~]{0,200}";
        prop_oneof![
            PRINTABLE,
            (PRINTABLE, any::<prop::sample::Index>(), 0_u8..128).prop_map(insert_at),
            prop::collection::vec(any::<u8>(), 0..200)
                .prop_map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        ]
    }

    /// A second version of the rule for reading: why it refuses `value`.
    fn refused_class(value: &str) -> Option<String> {
        if value.is_empty() {
            return Some("secret value must not be empty".to_string());
        }
        if value.bytes().any(|b| b > 0x7f) {
            return Some("secret value must be ASCII".to_string());
        }
        value
            .bytes()
            .find(|b| *b < 0x20 || *b == 0x7f)
            .map(|b| format!("secret value contains control character: 0x{b:02x}"))
    }

    /// The value of an entry: mostly a JSON text, otherwise a number, `null`, an object or a list.
    fn entry_value() -> impl Strategy<Value = String> {
        prop_oneof![
            8 => crate::test_support::json_strategy::text(),
            1 => Just(String::from("1")),
            1 => Just(String::from("null")),
            1 => Just(String::from("{\"a\":\"b\"}")),
            1 => Just(String::from("[\"a\"]")),
        ]
    }

    /// A plaintext: mostly `secrets` with entries of different names, seldom `secrets` in another
    /// form or missing, a foreign field next to it or something behind it. No name comes twice, and
    /// no foreign field has an escape, so no case touches the limit of the reader: it checks a
    /// value that it does not read only for syntax
    /// (`json_to_secrets_checks_an_unread_value_for_syntax_only`).
    fn plaintext() -> impl Strategy<Value = Vec<u8>> {
        let entries =
            prop::collection::btree_map("[a-z]{1,4}", entry_value(), 0..6).prop_map(|entries| {
                let members: Vec<String> = entries
                    .iter()
                    .map(|(name, value)| format!("\"{name}\":{value}"))
                    .collect();
                format!("{{{}}}", members.join(","))
            });
        let secrets = prop_oneof![
            8 => entries,
            1 => Just(String::from("1")),
            1 => Just(String::from("\"s\"")),
            1 => Just(String::from("[]")),
            1 => Just(String::from("null")),
        ];
        let foreign = prop::sample::select(vec!["1", "\"plain\"", "null", "{\"k\":[1,true]}"]);
        (
            prop::option::weighted(0.95, secrets),
            prop::option::weighted(0.2, foreign),
            prop::sample::select(vec!["", "", "", " ", " x"]),
        )
            .prop_map(|(secrets, foreign, rest)| {
                let members: Vec<String> = secrets
                    .map(|secrets| format!("\"secrets\":{secrets}"))
                    .into_iter()
                    .chain(foreign.map(|value| format!("\"x\":{value}")))
                    .collect();
                format!("{{{}}}{rest}", members.join(",")).into_bytes()
            })
    }

    proptest! {
        // A name is valid exactly if it passes every rule.
        #[test]
        fn fuzz_validate_secret_name_postconditions(s in any_name()) {
            let allowed = !s.is_empty()
                && s != "."
                && s != ".."
                && s.len() <= 72
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
            prop_assert_eq!(validate_secret_name(&s).is_ok(), allowed, "{:?}", s);
        }

        // EVERY allowed name of a provider gives an allowed name of a secret: alphabet and length
        // of the rule for providers fit into the rule of the store (§9.6). The names come from the
        // rule of the program itself (`valid_provider_name`).
        #[test]
        fn prop_every_valid_provider_name_yields_a_valid_secret_name(p in valid_provider_name()) {
            let secret_name = provider_secret_name(&p);
            prop_assert!(validate_secret_name(&secret_name).is_ok(),
                "a provider name of {} bytes gives a secret name of {} bytes, which is not allowed",
                p.len(), secret_name.len());
        }

        // The rule for reading accepts and refuses like its second version, with the same reason.
        #[test]
        fn fuzz_validate_secret_value_postconditions(value in any_value()) {
            let refused = validate_secret_value(&value)
                .err()
                .map(|InvalidSecretValue(reason)| reason);
            prop_assert_eq!(refused, refused_class(&value), "{:?}", value);
        }

        // Loading applies the rule for reading to a stored value: it returns an allowed one, and
        // any other it refuses and books, with the reason of the second version.
        #[test]
        fn fuzz_load_rejects_invalid_value_in_btreemap(value in any_value()) {
            let dir = crate::test_support::tempdir().unwrap();
            let store = FileSecretStore::new(dir.path());
            let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
            let key = test_key();

            let mut secrets = BTreeMap::new();
            secrets.insert("FUZZ_KEY".to_string(), value.clone());
            write_store_file(dir.path(), &secrets, &key, 1).unwrap();
            emit_secret_audit(
                &mut audit,
                TEST_SUBJECT_ID,
                EventKind::SecretStoreWrite,
                "ss_counter:1",
                "FUZZ_KEY",
            )
            .expect("test: unexpected audit error");

            let loaded = store
                .load("FUZZ_KEY", &key, &mut audit, TEST_SUBJECT_ID)
                .map(|loaded| loaded.value().expose().to_owned())
                .map_err(|e| e.to_string());

            let booked: Vec<(&str, &str)> = audit.records()[1..]
                .iter()
                .map(|r| (r.event_kind.as_str(), r.detail.as_str()))
                .collect();
            match refused_class(&value) {
                Some(reason) => {
                    prop_assert_eq!(
                        loaded,
                        Err(format!("loaded invalid secret value for 'FUZZ_KEY': {reason}"))
                    );
                    prop_assert_eq!(
                        booked,
                        vec![("SECRET_STORE_LOAD_REJECTED", reason.as_str())]
                    );
                }
                None => {
                    prop_assert_eq!(loaded, Ok(value));
                    prop_assert_eq!(booked, vec![("SECRET_STORE_READ", "ok")]);
                }
            }
        }

        // `from_bytes` accepts exactly the headers with magic and version, any other is
        // `Decryption`, and `to_bytes` writes an accepted one back to exactly its bytes. Fixture
        // trap: random bytes practically never have magic and version, so every case also runs with
        // both set.
        #[test]
        fn fuzz_header_from_bytes_postconditions(data in proptest::collection::vec(any::<u8>(), HEADER_SIZE..=HEADER_SIZE)) {
            let mut head = [0u8; HEADER_SIZE];
            head.copy_from_slice(&data);
            let mut valid = head;
            valid[0..4].copy_from_slice(&MAGIC);
            valid[4] = FORMAT_VERSION;
            for (bytes, accepted) in [(head, head == valid), (valid, true)] {
                match SecretFileHeader::from_bytes(&bytes) {
                    Ok(header) => {
                        prop_assert!(accepted, "Ok without magic and version");
                        prop_assert_eq!(&header.to_bytes()[..], &bytes[..],
                            "from_bytes → to_bytes roundtrip mismatch");
                    }
                    Err(e) => {
                        prop_assert!(!accepted, "a head with magic and version is refused");
                        prop_assert!(matches!(e, SecretStoreError::Decryption));
                    }
                }
            }
        }

        // `from_bytes` reads back the fields that `to_bytes` has written.
        #[test]
        fn prop_header_roundtrip(
            salt in proptest::collection::vec(any::<u8>(), FILE_SALT_LEN..=FILE_SALT_LEN),
            counter in any::<u64>(),
        ) {
            let mut salt_arr = [0u8; FILE_SALT_LEN];
            salt_arr.copy_from_slice(&salt);
            let header = SecretFileHeader {
                salt: salt_arr,
                counter,
            };
            let parsed = SecretFileHeader::from_bytes(&header.to_bytes())
                .expect("from_bytes must succeed on to_bytes output");
            prop_assert_eq!(parsed.salt, header.salt);
            prop_assert_eq!(parsed.counter, header.counter);
        }

        /// JSON there and back, with allowed names and printable values: `secrets_to_json` writes
        /// the bytes that `serde_json` writes for the tree, in a buffer of exactly their length,
        /// and `json_to_secrets` reads the same map back.
        #[test]
        fn json_roundtrip_on_valid_domain(
            plain in proptest::collection::btree_map(
                valid_secret_name(),
                valid_secret_value(),
                0..10,
            )
        ) {
            let entries = zeroizing_map(&plain);
            let serialized = secrets_to_json(&entries);
            prop_assert_eq!(serialized.capacity(), serialized.len());
            let tree = serde_json::json!({ "secrets": plain });
            prop_assert_eq!(
                &*serialized,
                &serde_json::to_vec(&tree).expect("serde_json writes the tree")
            );
            let deserialized = json_to_secrets(&serialized).expect("deserialize must succeed");
            prop_assert_eq!(&entries, &deserialized);
        }

        /// `json_to_secrets` accepts, refuses and reads like the reader through
        /// `serde_json::Value`, apart from its limit ([`plaintext`]).
        #[test]
        fn json_to_secrets_matches_the_value_reader(data in plaintext()) {
            let got = json_to_secrets(&data).ok().map(|read| {
                read.into_iter()
                    .map(|(name, value)| (name, value.as_str().to_owned()))
                    .collect::<BTreeMap<_, _>>()
            });
            prop_assert_eq!(got, value_reader(&data));
        }

    }
}

mod stable_form_against_the_second_implementation {
    use super::*;
    use proptest::prelude::*;
    use unicode_normalization::UnicodeNormalization;

    /// Characters that the normalization works on: starters, combining characters of different
    /// classes, jamo and syllables of Hangul, composition exclusions and singletons.
    fn char_of_the_normalization() -> impl Strategy<Value = char> {
        prop_oneof![
            prop::sample::select(vec!['a', 'e', 'A', 's', '\u{00C5}', '\u{212B}']),
            (0x0300_u32..=0x036F).prop_filter_map("combining mark", char::from_u32),
            prop::sample::select(vec!['\u{0323}', '\u{05AE}', '\u{0315}', '\u{0344}']),
            (0x1100_u32..=0x1112).prop_filter_map("Hangul L", char::from_u32),
            (0x1161_u32..=0x1175).prop_filter_map("Hangul V", char::from_u32),
            (0x11A7_u32..=0x11C2).prop_filter_map("Hangul T", char::from_u32),
            prop::sample::select(vec![
                '\u{AC00}', '\u{D4DB}', '\u{0958}', '\u{1E69}', '\u{0F73}'
            ]),
        ]
    }

    proptest! {
        /// For mixed sequences our NFC gives what the second implementation gives.
        #[test]
        fn nfc_of_mixed_sequences_matches_the_second_implementation(
            chars in prop::collection::vec(char_of_the_normalization(), 0..24)
        ) {
            let text: String = chars.into_iter().collect();
            prop_assert_eq!(nfc_chars(&text).to_vec(), text.nfc().collect::<Vec<char>>());
        }
    }
}
