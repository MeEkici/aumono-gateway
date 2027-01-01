//! Secret-Store: Encrypted file-based secret storage (SECRET_STORE_SPEC.md).
//!
//! Provides AEAD (AES-256-GCM) encryption under a key per file, derived from the store key of the
//! key root (`file_key` of `key_root.rs::StoreKey`), with anti-rollback counter, atomic writes, and
//! audit integration; the store itself derives no key from the passphrase.
//!
//! Three child modules have what the store needs around it: `memory` (locked pages), `passphrase`
//! (the stable form of a passphrase) and `input` (passphrases and other lines from stdin).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::audit::{
    AuditDecision, AuditEvent, AuditReason, AuditSink, EventKind, KeyedChain, RecordSink,
    RequestBuffer,
};
use crate::key_root::{FileKey, StoreKey, FILE_SALT_LEN};
use crate::sanitize::sanitize_failed_detail;
use crate::secret::SecretValue;
use zeroize::Zeroizing;

#[path = "secret_store_input.rs"]
mod input;
#[path = "secret_store_memory.rs"]
mod memory;
#[path = "secret_store_passphrase.rs"]
mod passphrase;

pub(crate) use input::{
    line_text, read_hidden_line, read_line_unbuffered, read_passphrase, read_passphrase_prompted,
    read_secret_line, read_stdin_line, stdin_is_terminal, stdin_unbuffered,
};
pub(crate) use memory::{mlock_for_lifetime, probe_mlock};
pub(crate) use passphrase::{stabilize_passphrase, StablePassphrase, MAX_PASSPHRASE_BYTES};

use input::MAX_STDIN_LINE;
use memory::MlockGuard;
use passphrase::MIN_PASSPHRASE_CHARS;

#[cfg(test)]
use input::{terminal_line, EchoGuard, LineError};
#[cfg(test)]
use memory::guarded_pages_for_test;
#[cfg(test)]
pub(crate) use memory::lifetime_locks_for_test;
#[cfg(test)]
use passphrase::{nfc_chars, utf8_bytes};

// -- Decrypted secrets map with self-zeroizing values --

/// The plaintext values of the store. Each is `Zeroizing<String>` and is zeroed as it falls: when
/// the map is dropped, when the value is replaced (`insert`) or removed (`remove`); pinned by
/// `secret_store_memory_tests.rs::secret_map_values_and_json_buffers_are_zeroize_on_drop`. The type
/// has no `Debug` on purpose (`Zeroizing` prints its content). Keys (secret names) are NOT
/// zeroized: they appear in audit logs and are not confidential.
struct ZeroizingSecrets(BTreeMap<String, Zeroizing<String>>);

impl ZeroizingSecrets {
    fn new(map: BTreeMap<String, Zeroizing<String>>) -> Self {
        Self(map)
    }

    fn inner(&self) -> &BTreeMap<String, Zeroizing<String>> {
        &self.0
    }

    fn inner_mut(&mut self) -> &mut BTreeMap<String, Zeroizing<String>> {
        &mut self.0
    }
}

// -- Error type --

/// Typed errors for secret-store operations.
/// No String-based errors in the security API — every failure has a variant.
#[derive(Debug)]
pub enum SecretStoreError {
    /// The passphrase breaks a rule of the input ([`PassphraseRule`]). It arises when an input is
    /// read ([`read_passphrase`]), and in the daemon for the text about a new passphrase; the
    /// operations of the store never give it, since they take only the key.
    ///
    /// It can be tried again (`SECRET_STORE_SPEC` §8.1): the commands that read an input know the
    /// variant and ask once more at the terminal.
    PassphraseRejected(PassphraseRule),
    InvalidName(String),
    InvalidValue(String),
    /// An invalid value found while loading (I-25 layer 2, at the sink). Distinct from
    /// `InvalidValue` (source-side store path): carries the secret name from the BTreeMap iterator,
    /// since `read_and_decrypt` finds the offending entry while iterating and the caller-arg name
    /// (if any) may not match.
    LoadInvalidValue {
        name: String,
        reason: String,
    },
    KeyDerivation(String),
    Encryption(String),
    Decryption,
    Io(String),
    RollbackDetected,
    CounterOverflow,
    LockFailed(String),
    NotFound(String),
    JsonParse(String),
    RecoveryFailed(String),
    TerminalError(String),
    /// Appending to the audit failed (I-41: the cap, a wedged store, no number left). Fail-closed:
    /// no operation on a secret counts as done without its trace in the audit (I-3, I-8); a command
    /// of the CLI ends with an error, and the daemon stops (stage 4 of I-3).
    Audit(crate::audit::AuditError),
    /// The store file is written, but its record in the chain is missing, or saving the chain is
    /// not finished; the cause says what failed (`SECRET_STORE_SPEC` §6.2).
    WrittenAuditIncomplete {
        cause: Box<SecretStoreError>,
    },
}

/// The rules for the input of a passphrase ([`stabilize_passphrase`]).
#[derive(Debug)]
pub enum PassphraseRule {
    /// More than [`MAX_PASSPHRASE_BYTES`] bytes, raw or in the stable form.
    TooLong,
    /// Fewer than [`MIN_PASSPHRASE_CHARS`] characters in NFC; an empty one has 0.
    TooShort,
    /// A code point that the Unicode version of the normalization does not assign
    /// (`General_Category=Unassigned`, UAX #15 §12.1).
    Unassigned,
    /// Not valid UTF-8.
    NotUtf8,
}

impl std::fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // These texts have only constants in them, never the input (I-8).
            Self::PassphraseRejected(PassphraseRule::TooLong) => write!(
                f,
                "passphrase too long (maximum {MAX_PASSPHRASE_BYTES} bytes)"
            ),
            Self::PassphraseRejected(PassphraseRule::TooShort) => write!(
                f,
                "passphrase too short (minimum {MIN_PASSPHRASE_CHARS} characters)"
            ),
            Self::PassphraseRejected(PassphraseRule::Unassigned) => {
                let (major, minor, update) = unicode_normalization::UNICODE_VERSION;
                write!(
                    f,
                    "passphrase contains a code point that Unicode {major}.{minor}.{update} \
                     leaves unassigned"
                )
            }
            Self::PassphraseRejected(PassphraseRule::NotUtf8) => {
                write!(f, "passphrase is not valid UTF-8")
            }
            // The `msg` of validate_secret_name and validate_secret_value is fixed and printable;
            // `sanitize_failed_detail` also covers a reason that is not.
            Self::InvalidName(msg) => {
                write!(f, "invalid secret name: {}", sanitize_failed_detail(msg))
            }
            Self::InvalidValue(msg) => {
                write!(f, "invalid secret value: {}", sanitize_failed_detail(msg))
            }
            // `name` is a key out of the decrypted file: valid UTF-8, but nobody has checked its
            // characters. Without this filter a name with terminal escapes would reach the terminal
            // of the user (I-8).
            Self::LoadInvalidValue { name, reason } => {
                write!(
                    f,
                    "loaded invalid secret value for '{}': {}",
                    sanitize_failed_detail(name),
                    sanitize_failed_detail(reason)
                )
            }
            // The class and the filtered reason (§8). This text is also the detail of
            // `SECRET_STORE_FAILED`: a reader of either tells the class by the prefix `<class>:`.
            Self::Io(msg) => write!(f, "io: {}", sanitize_failed_detail(msg)),
            Self::KeyDerivation(msg) => write!(f, "kdf: {}", sanitize_failed_detail(msg)),
            Self::JsonParse(msg) => write!(f, "json: {}", sanitize_failed_detail(msg)),
            Self::Audit(e) => write!(f, "audit: {}", sanitize_failed_detail(&e.to_string())),
            Self::Encryption(msg) => write!(f, "encryption: {}", sanitize_failed_detail(msg)),
            Self::LockFailed(msg) => write!(f, "lock: {}", sanitize_failed_detail(msg)),
            Self::RecoveryFailed(msg) => write!(f, "recovery: {}", sanitize_failed_detail(msg)),
            Self::TerminalError(msg) => write!(f, "terminal: {}", sanitize_failed_detail(msg)),
            Self::Decryption => write!(f, "decryption failed"),
            Self::RollbackDetected => write!(f, "rollback detected"),
            Self::CounterOverflow => write!(f, "counter overflow"),
            // `name` comes from the caller and is normally checked before; the filter covers a
            // check that was forgotten.
            Self::NotFound(name) => {
                write!(f, "secret '{}' not found", sanitize_failed_detail(name))
            }
            Self::WrittenAuditIncomplete { cause } => write!(
                f,
                "{cause}; the secret file is already written - the operation is committed \
                 on disk"
            ),
        }
    }
}

impl From<SecretStoreError> for String {
    fn from(e: SecretStoreError) -> String {
        e.to_string()
    }
}

// -- Constants (SECRET_STORE_SPEC.md §5.5) --

/// ⛔ Critical for compatibility: MAGIC and FORMAT_VERSION stand in the header of every
/// `secrets.gwss`. After a change `SecretFileHeader::from_bytes` refuses every existing file
/// (`Decryption`: an outage, not a break-in), so it needs a migration design. Both are pinned by
/// `secret_store_format_tests.rs::header_magic_and_version_pinned_literally` and by guard-26
/// (`ci_guards.sh`).
const MAGIC: [u8; 4] = [0x47, 0x57, 0x53, 0x53]; // "GWSS"
const FORMAT_VERSION: u8 = 2;
/// Length of the header in bytes: magic 4, version 1, salt 16, counter 8.
const HEADER_SIZE: usize = 29;
/// Length of the IV of AES-256-GCM in bytes: 4 fixed zeros and 8 of the counter.
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// The end of the name under which the key of a provider is stored (`SECRET_STORE_SPEC` §9.6);
/// `provider_secret_name` appends it.
const PROVIDER_SECRET_SUFFIX: &str = "-api-key";
/// The longest name of a secret in bytes (`SECRET_STORE_SPEC` §9.4): the longest allowed name of a
/// provider (`config::MAX_PROVIDER_NAME_LEN`) and that suffix, so every allowed provider gives an
/// allowed name of a secret. The assertion below ties the three together: a change that breaks this
/// does not compile.
pub(crate) const MAX_SECRET_NAME_LEN: usize = 72;
const _: () = assert!(
    MAX_SECRET_NAME_LEN >= crate::config::MAX_PROVIDER_NAME_LEN + PROVIDER_SECRET_SUFFIX.len(),
    "the secret-name limit must hold the longest provider name plus the suffix"
);
/// The longest value of a secret: an API key has about 100 bytes, a JWT with many claims a few KB.
/// 4096 lets both through and rules out that a file is stored as a "secret".
///
/// ⛔ This limit belongs ONLY in the rule for writing ([`validate_secret_value_for_write`]: used by
/// [`FileSecretStore::store`] and by everyone who checks BEFORE writing, [`WriteReadySecret`]) and
/// NEVER in [`validate_secret_value`], which also runs when READING (I-25 layer 2, strictly
/// fail-closed): there it would refuse a longer value that is already stored, and so lock not the
/// one entry but the WHOLE store. Guarded by
/// `secret_store_values_tests.rs::a_value_stored_before_the_limit_stays_listable` and
/// `secret_store_values_tests.rs::large_secret_roundtrip`.
///
/// The limit for the body of the route (`wire::MAX_SECRET_BODY_BYTES`) is higher on purpose, or an
/// allowed value could not be delivered.
pub(crate) const MAX_SECRET_VALUE_LEN: usize = 4096;
/// The store file in the home.
pub(crate) const SECRET_STORE_FILE: &str = "secrets.gwss";
/// The intent of an operation on the store in the home (§6.2), until the operation is done.
pub(crate) const INTENT_FILE: &str = "pending-secret-op.json";

/// The counter of the very first store file (`SECRET_STORE_SPEC` §5.6): [`StoreState::empty`] has
/// 0, and every write adds 1 ([`FileSecretStore::write_counted`]).
const FIRST_WRITE_COUNTER: u64 = 1;

// -- Header types (§5.5) --

#[derive(Clone, Debug)]
struct SecretFileHeader {
    /// The salt for the key of this file ([`StoreKey::file_key`]); every write draws a new one.
    salt: [u8; FILE_SALT_LEN],
    counter: u64,
}

impl SecretFileHeader {
    fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        // Each range is as long as its source (4, 16 and 8 bytes, constants), so `copy_from_slice`
        // stays within the limits.
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = FORMAT_VERSION;
        buf[5..21].copy_from_slice(&self.salt);
        buf[21..29].copy_from_slice(&self.counter.to_le_bytes());
        buf
    }

    /// A header with another magic or another version is `Decryption`, without a hint which check
    /// failed (§9.3). The type has the length.
    fn from_bytes(buf: &[u8; HEADER_SIZE]) -> Result<Self, SecretStoreError> {
        if buf[0..4] != MAGIC {
            return Err(SecretStoreError::Decryption);
        }
        if buf[4] != FORMAT_VERSION {
            return Err(SecretStoreError::Decryption);
        }
        let mut salt = [0u8; FILE_SALT_LEN];
        // 16 bytes to 16 bytes (`FILE_SALT_LEN`): `copy_from_slice` stays within the limits.
        salt.copy_from_slice(&buf[5..21]);
        let counter = u64::from_le_bytes([
            buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27], buf[28],
        ]);
        Ok(Self { salt, counter })
    }

    /// The IV for AES-256-GCM in the deterministic construction (SP 800-38D §8.2.1): 4 fixed zero
    /// bytes, then the counter in big endian. Each file has a key of its own, and exactly one
    /// encryption runs under it.
    fn iv(&self) -> [u8; IV_LEN] {
        let mut iv = [0u8; IV_LEN];
        // 8 bytes behind the 4 fixed ones (`IV_LEN` 12): `copy_from_slice` stays within the limits.
        iv[4..].copy_from_slice(&self.counter.to_be_bytes());
        iv
    }

    /// AAD = the bytes of the header (0..29) and `DOMAIN_STRING` (§5.5).
    fn aad(&self) -> Vec<u8> {
        let header_bytes = self.to_bytes();
        let domain = crate::key_root::DOMAIN_STRING;
        let mut aad = Vec::with_capacity(HEADER_SIZE.saturating_add(domain.len()));
        aad.extend_from_slice(&header_bytes);
        aad.extend_from_slice(domain);
        aad
    }
}

// -- AEAD (§5.3, §5.5) --

/// Encrypts plaintext with AES-256-GCM. Returns (ciphertext, 16-byte tag). The inner buffer is
/// `Zeroizing`: if the encryption fails, the copy of the plaintext is zeroed as it falls and does
/// not stay in the freed heap.
fn encrypt_aead(
    key: &FileKey,
    iv: &[u8; IV_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), SecretStoreError> {
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes256Gcm, KeyInit};

    let cipher = Aes256Gcm::new(key.bytes().into());
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .encrypt_inout_detached(iv.into(), aad, buffer.as_mut_slice().into())
        .map_err(|_| SecretStoreError::Encryption("encryption failed".to_string()))?;
    let mut tag_arr = [0u8; TAG_LEN];
    // The tag has 16 bytes by its type, as `TAG_LEN`: `copy_from_slice` stays within the limits.
    tag_arr.copy_from_slice(&tag);
    // After successful encryption, buffer contains ciphertext (not plaintext).
    // Unwrap from Zeroizing — ciphertext does not need zeroization.
    let ciphertext = std::mem::take(buffer.as_mut());
    Ok((ciphertext, tag_arr))
}

/// Decrypts ciphertext with AES-256-GCM. Fail-closed: no oracle (§9.3). Returns
/// `Zeroizing<Vec<u8>>`: the plaintext is zeroed when dropped. The buffer has this type from the
/// beginning, so no plaintext stays behind, whenever the crate checks the tag.
fn decrypt_aead(
    key: &FileKey,
    iv: &[u8; IV_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<zeroize::Zeroizing<Vec<u8>>, SecretStoreError> {
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes256Gcm, KeyInit};

    let cipher = Aes256Gcm::new(key.bytes().into());
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_inout_detached(iv.into(), aad, buffer.as_mut_slice().into(), tag.into())
        .map_err(|_| SecretStoreError::Decryption)?;
    Ok(buffer)
}

// -- Name validation (§9.4) --

/// Validates secret name: [a-zA-Z0-9_.-]{1,72} (`MAX_SECRET_NAME_LEN`).
/// Fail-closed on invalid. "." and ".." are refused, as an extra guard against path traversal.
pub(crate) fn validate_secret_name(name: &str) -> Result<(), SecretStoreError> {
    match secret_name_fault(name) {
        Some(reason) => Err(SecretStoreError::InvalidName(reason)),
        None => Ok(()),
    }
}

/// What is wrong with the secret name `name`; `None` for a valid one. The reason leaves out "secret
/// name", which `InvalidName` puts before it. A wrong character is shown as its hex code, so no
/// terminal escape gets out.
fn secret_name_fault(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("must not be empty".to_string());
    }
    if name == "." || name == ".." {
        return Some("must not be '.' or '..'".to_string());
    }
    if name.len() > MAX_SECRET_NAME_LEN {
        return Some(format!("too long: {} > {MAX_SECRET_NAME_LEN}", name.len()));
    }
    name.bytes()
        .find(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'.' | b'-'))
        .map(|b| format!("contains invalid character: 0x{b:02x}"))
}

/// Why a value fails the rule for reading: the class or the control byte, never the value.
struct InvalidSecretValue(String);

/// The rule for reading a value: not empty, ASCII, without control characters. I-25 layer 2: it
/// applies when writing ([`validate_secret_value_for_write`]) and when reading
/// ([`CheckedSecrets::check`]), so a header value made from the key has no CR, LF or the like.
fn validate_secret_value(value: &str) -> Result<(), InvalidSecretValue> {
    if value.is_empty() {
        return Err(InvalidSecretValue(
            "secret value must not be empty".to_string(),
        ));
    }
    if !value.is_ascii() {
        return Err(InvalidSecretValue("secret value must be ASCII".to_string()));
    }
    for b in value.bytes() {
        if b.is_ascii_control() {
            return Err(InvalidSecretValue(format!(
                "secret value contains control character: 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

/// The rule for writing a value: that of [`validate_secret_value`] and then the limit
/// [`MAX_SECRET_VALUE_LEN`] in bytes (only ASCII is allowed, so bytes and characters are the same).
/// It applies to [`FileSecretStore::store`] and to everyone who checks BEFORE writing
/// ([`WriteReadySecret`]), and NEVER when reading: [`CheckedSecrets::check`] calls only
/// `validate_secret_value`, so a stored value above the limit can still be read. The text names
/// class, length or limit, never the value.
fn validate_secret_value_for_write(value: &str) -> Result<(), SecretStoreError> {
    validate_secret_value(value)
        .map_err(|InvalidSecretValue(reason)| SecretStoreError::InvalidValue(reason))?;
    if value.len() > MAX_SECRET_VALUE_LEN {
        return Err(SecretStoreError::InvalidValue(format!(
            "too long: {} > {MAX_SECRET_VALUE_LEN}",
            value.len()
        )));
    }
    Ok(())
}

pub(crate) use write_ready::WriteReadySecret;

/// A module of its own for the checked value, so its field is private in the rest of `secret_store`
/// too: only `check` builds it.
mod write_ready {
    use super::{validate_secret_value_for_write, SecretStoreError};
    use crate::secret::SecretValue;

    /// A value that has passed the rule for writing; ONLY [`WriteReadySecret::check`] builds it.
    /// Code that takes locks, makes backups or stops the daemon before it stores a value demands
    /// this type: no caller can leave out the check, and a value that is not allowed does not get
    /// there. The type OWNS the value: it is checked where it arises, and a refused one is zeroed
    /// as it falls.
    pub(crate) struct WriteReadySecret(SecretValue);

    impl WriteReadySecret {
        /// Checks `value` with [`validate_secret_value_for_write`].
        pub(crate) fn check(value: SecretValue) -> Result<Self, SecretStoreError> {
            validate_secret_value_for_write(value.expose())?;
            Ok(Self(value))
        }

        /// The value that has passed the rule for writing.
        pub(crate) fn value(&self) -> &SecretValue {
            &self.0
        }
    }
}

// -- What was read --

use loaded::CheckedSecrets;
pub(crate) use loaded::LoadedSecret;

/// A module of its own for what was read, so the fields are private in the rest of `secret_store`
/// too: only the constructors here build it.
mod loaded {
    use super::{validate_secret_value, InvalidSecretValue, SecretStoreError, ZeroizingSecrets};
    use crate::secret::SecretValue;

    /// The decrypted map; all its entries have passed the rule for reading.
    pub(super) struct CheckedSecrets(ZeroizingSecrets);

    impl CheckedSecrets {
        /// The rule for reading for every entry (I-25 layer 2, at the sink), against values that
        /// got into the file past the rule for writing. Strictly fail-closed: the first invalid
        /// value in the order of the map is `LoadInvalidValue` with its name and the reason, and
        /// every reader of the store file books `SECRET_STORE_LOAD_REJECTED`. After an error the
        /// map falls, and every value is zeroed.
        pub(super) fn check(secrets: ZeroizingSecrets) -> Result<Self, SecretStoreError> {
            for (name, value) in secrets.inner() {
                validate_secret_value(value).map_err(|InvalidSecretValue(reason)| {
                    SecretStoreError::LoadInvalidValue {
                        name: name.clone(),
                        reason,
                    }
                })?;
            }
            Ok(Self(secrets))
        }

        /// The value of the entry `name`.
        pub(super) fn get(&self, name: &str) -> Option<LoadedSecret> {
            self.0
                .inner()
                .get(name)
                .map(|value| LoadedSecret(SecretValue::new(value.as_str().to_owned())))
        }

        /// The map, for writing, deleting and the list of names.
        pub(super) fn into_secrets(self) -> ZeroizingSecrets {
            self.0
        }

        /// Fixture access: the map, for cells that look at what was read.
        #[cfg(test)]
        pub(super) fn inner(
            &self,
        ) -> &std::collections::BTreeMap<String, zeroize::Zeroizing<String>> {
            self.0.inner()
        }
    }

    /// A value out of the store that has passed the rule for reading: the key that a request
    /// carries to the provider. It has `Debug` only under `cfg(test)`, through the redacted
    /// `SecretValue`.
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct LoadedSecret(SecretValue);

    impl LoadedSecret {
        /// The value that has passed the rule for reading.
        pub(crate) fn value(&self) -> &SecretValue {
            &self.0
        }

        /// Fixture access: a value through the real rule for reading. Fixture trap: a value that
        /// the rule refuses makes the cell fail.
        #[cfg(test)]
        pub(crate) fn for_test(value: &str) -> Self {
            assert!(
                validate_secret_value(value).is_ok(),
                "fixture: the value passes the read rule"
            );
            Self(SecretValue::new(value.to_string()))
        }
    }
}

/// The name under which the API key of a provider is stored (`SECRET_STORE_SPEC` §9.6).
///
/// The `*_provider_secret` methods take the PROVIDER and make the name here, so no caller puts it
/// together, and writing, reading and deleting cannot differ.
///
/// ⛔ Private: no caller outside this module reaches this fn.
fn provider_secret_name(provider: &str) -> String {
    format!("{provider}{PROVIDER_SECRET_SUFFIX}")
}

// -- File I/O helpers --

/// The plaintext of the store, `{"secrets":{"<name>":"<value>",…}}`, in a `Zeroizing` holder of
/// exactly its length that never grows: the same bytes as from `serde_json` (names in order, its
/// escapes through `secret_json::push_quoted`).
fn secrets_to_json(secrets: &BTreeMap<String, Zeroizing<String>>) -> Zeroizing<Vec<u8>> {
    const HEAD: &[u8] = br#"{"secrets":{"#;
    const TAIL: &[u8] = b"}}";
    let entries = secrets
        .iter()
        .map(|(name, value)| {
            crate::secret_json::quoted_len(name)
                .saturating_add(1)
                .saturating_add(crate::secret_json::quoted_len(value))
        })
        .fold(0, usize::saturating_add);
    let commas = secrets.len().saturating_sub(1);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        HEAD.len()
            .saturating_add(entries)
            .saturating_add(commas)
            .saturating_add(TAIL.len()),
    ));
    plaintext.extend_from_slice(HEAD);
    for (index, (name, value)) in secrets.iter().enumerate() {
        if index > 0 {
            plaintext.push(b',');
        }
        crate::secret_json::push_quoted(&mut plaintext, name);
        plaintext.push(b':');
        crate::secret_json::push_quoted(&mut plaintext, value);
    }
    plaintext.extend_from_slice(TAIL);
    plaintext
}

/// The plaintext of the store back into the map; any other form is `Decryption` (no oracle, §9.3).
/// `serde_json` reads the structure as maps of raw values that are borrowed from the plaintext, and
/// `secret_json::secret_text` decodes each value into a `Zeroizing` holder.
fn json_to_secrets(data: &[u8]) -> Result<BTreeMap<String, Zeroizing<String>>, SecretStoreError> {
    use serde_json::value::RawValue;
    let top: BTreeMap<String, &RawValue> =
        serde_json::from_slice(data).map_err(|_| SecretStoreError::Decryption)?;
    let raw = top.get("secrets").ok_or(SecretStoreError::Decryption)?;
    let entries: BTreeMap<String, &RawValue> =
        serde_json::from_str(raw.get()).map_err(|_| SecretStoreError::Decryption)?;
    entries
        .into_iter()
        .map(|(name, value)| {
            crate::secret_json::secret_text(value)
                .map(|text| (name, text))
                .ok_or(SecretStoreError::Decryption)
        })
        .collect()
}

pub(crate) use random::RandomSource;

/// A module of its own for the source of randomness, so its field is private in the rest of
/// `secret_store` too: in the program only `os` builds it.
mod random {
    /// The source of randomness for the master key, the recovery key, salts and tokens. In the
    /// program it is always [`RandomSource::os`]; only a cell builds another one (`from_fn`).
    #[derive(Clone, Copy)]
    pub(crate) struct RandomSource(fn(&mut [u8]) -> Result<(), getrandom::Error>);

    impl RandomSource {
        /// The randomness of the operating system. A failure comes back as a value.
        pub(crate) fn os() -> Self {
            Self(getrandom::fill)
        }

        /// Fixture access: a source from `fill`.
        #[cfg(test)]
        pub(crate) fn from_fn(fill: fn(&mut [u8]) -> Result<(), getrandom::Error>) -> Self {
            Self(fill)
        }

        /// Fills the whole of `buf` from the source.
        pub(crate) fn fill(self, buf: &mut [u8]) -> Result<(), getrandom::Error> {
            (self.0)(buf)
        }
    }
}

/// Build a complete encrypted file: header || ciphertext || tag, under the
/// key of this file ([`StoreKey::file_key`] with a new salt).
/// Without randomness for the salt: `Encryption` with the cause.
fn build_encrypted_file(
    secrets: &BTreeMap<String, Zeroizing<String>>,
    key: &StoreKey,
    counter: u64,
    random: RandomSource,
) -> Result<Vec<u8>, SecretStoreError> {
    let mut salt = [0u8; FILE_SALT_LEN];
    random
        .fill(&mut salt)
        .map_err(|e| SecretStoreError::Encryption(format!("random source: {e}")))?;
    let header = SecretFileHeader { salt, counter };
    let file_key = key.file_key(&header.salt)?;

    // The JSON plaintext is `Zeroizing` and is zeroed on every way out.
    let plaintext = secrets_to_json(secrets);
    // mlock plaintext before encryption (best-effort swap prevention).
    let _pt_guard = MlockGuard::new(&plaintext);
    let aad = header.aad();
    let (ciphertext, tag) = encrypt_aead(&file_key, &header.iv(), &aad, &plaintext)?;

    let header_bytes = header.to_bytes();
    let mut file_data = Vec::with_capacity(
        HEADER_SIZE
            .saturating_add(ciphertext.len())
            .saturating_add(TAG_LEN),
    );
    file_data.extend_from_slice(&header_bytes);
    file_data.extend_from_slice(&ciphertext);
    file_data.extend_from_slice(&tag);
    Ok(file_data)
}

/// What [`decrypt_file_bytes`] does if the chain has no anchor against a rollback.
///
/// It is a parameter without a default, so every caller must decide: a forgotten check would
/// silently be fail-open.
#[derive(Clone, Copy)]
enum AnchorPolicy {
    /// A chain without an anchor of the secret store is `RollbackDetected` (§5.6, §3 T4).
    Strict,
    /// For the recovery (`recover_pending_secret_op`, §6.2 point 2): a missing anchor is one of the
    /// cases that it tells apart ITSELF.
    RecoveryGap,
    /// For [`FileSecretStore::reanchor`]: the missing anchor is the reason for the call. The
    /// operator attests the counter of the file after a reset of the chain, and that the file
    /// decrypts is their proof (§5.6). An anchor that is THERE counts for every policy.
    Reanchor,
}

/// Where the check for a rollback takes its anchor from (`SECRET_STORE_SPEC` §5.6).
enum AnchorSource<'a> {
    /// The chain of the caller, for readers: their caller brings it up to the state of the disk
    /// before the read.
    Chain(&'a KeyedChain),
    /// The chain of the caller and the chain in the file next to the store, for writers under the
    /// lock of the store: since their chain was loaded, another writer can have booked something.
    /// Afterwards the chain carries the discarded line that the reading of the file named.
    ChainAndDisk(&'a mut KeyedChain, &'a Path),
}

impl AnchorSource<'_> {
    /// The highest counter of the source.
    fn counter(self) -> Result<Option<u64>, SecretStoreError> {
        match self {
            Self::Chain(chain) => chain.last_secret_store_counter(),
            Self::ChainAndDisk(chain, audit_path) => {
                chain.last_secret_store_counter_with_disk(audit_path)
            }
        }
        .map_err(SecretStoreError::Audit)
    }
}

/// Read and decrypt a secret file: its bytes through [`decrypt_file_bytes`].
fn read_and_decrypt(
    file_path: &Path,
    key: &StoreKey,
    anchor: AnchorSource<'_>,
    anchor_policy: AnchorPolicy,
) -> Result<(CheckedSecrets, SecretFileHeader), SecretStoreError> {
    // I-33: at most `MAX_SECRET_STORE_BYTES`, only a regular file, no magic path. The content is
    // AEAD ciphertext; only `decrypt_file_bytes` makes plaintext of it, in `Zeroizing`.
    let data =
        crate::cli_util::read_file_bounded(file_path, crate::cli_util::MAX_SECRET_STORE_BYTES)
            .map_err(|e| SecretStoreError::Io(format!("cannot read secret store: {e}")))?;
    decrypt_file_bytes(&data, key, anchor, anchor_policy)
}

/// Decrypt the bytes of a secret file. Returns the map whose entries all passed the read rule
/// ([`CheckedSecrets`]) and the header. Plaintext bytes are `Zeroizing` and erased when the
/// function returns. Secret values in the returned map are `Zeroizing<String>` — each one is
/// zeroized when it is dropped.
fn decrypt_file_bytes(
    data: &[u8],
    key: &StoreKey,
    anchor: AnchorSource<'_>,
    anchor_policy: AnchorPolicy,
) -> Result<(CheckedSecrets, SecretFileHeader), SecretStoreError> {
    let Some((head, body)) = data.split_first_chunk::<HEADER_SIZE>() else {
        return Err(SecretStoreError::Decryption);
    };
    let Some((ciphertext, tag)) = body.split_last_chunk::<TAG_LEN>() else {
        return Err(SecretStoreError::Decryption);
    };
    let header = SecretFileHeader::from_bytes(head)?;

    // Against a rollback (§5.6), compared with the highest counter of the source
    // ([`AnchorSource`]):
    //   file_counter > audit_counter: a write whose record is missing. Until the recovery raises
    //     the anchor with ONE gap event (§6.2, points 2 and 3), it is one step too low.
    //   file_counter < audit_counter: an older file has taken the place of the current one;
    //     refused.
    //   file_counter == audit_counter: the normal state.
    //   no audit_counter: there is a file, but the chain has no anchor, see [`AnchorPolicy`].
    //
    // ⚠ LIMIT: this compares only file and chain with each other: whoever puts back older versions
    // of both passes (`THREAT_MODEL`).
    match anchor.counter()? {
        Some(audit_counter) => {
            if header.counter < audit_counter {
                return Err(SecretStoreError::RollbackDetected);
            }
        }
        None => {
            if matches!(anchor_policy, AnchorPolicy::Strict) {
                return Err(SecretStoreError::RollbackDetected);
            }
        }
    }

    let file_key = key.file_key(&header.salt)?;
    let aad = header.aad();
    // plaintext is Zeroizing<Vec<u8>> — auto-zeroized on drop after json_to_secrets
    let plaintext = decrypt_aead(&file_key, &header.iv(), &aad, ciphertext, tag)?;

    // mlock plaintext buffer to prevent swap (best-effort). MlockGuard auto-munlocks on drop. If
    // mlock fails (unprivileged, container), we continue — Zeroizing + default-deny already active.
    let _plaintext_guard = MlockGuard::new(&plaintext);

    // The values are `Zeroizing<String>`: EVERY way out, also an error of the rule for reading,
    // zeroes them as they fall.
    let secrets = CheckedSecrets::check(ZeroizingSecrets::new(json_to_secrets(&plaintext)?))?;
    Ok((secrets, header))
}

/// Write intent file atomically (§6.2 Step 1 — COMMIT-POINT).
/// Uses serde_json for JSON serialization, not format!().
///
/// Known limitation: On hard kill between tmp-write and rename, the
/// tmp file remains as orphan. Contains op/name/counter only — no secrets.
fn write_secret_intent(
    intent_path: &Path,
    op: &str,
    name: &str,
    expected_counter: u64,
) -> Result<(), SecretStoreError> {
    let json = serde_json::json!({
        "op": op,
        "name": name,
        "expected_counter": expected_counter,
    });
    let json_bytes = serde_json::to_vec(&json)
        .map_err(|e| SecretStoreError::JsonParse(format!("intent json failed: {e}")))?;
    crate::persist::atomic_write(intent_path, &json_bytes)
        .map_err(|e| SecretStoreError::Io(format!("write intent: {e}")))?;
    Ok(())
}

/// The error of writing the store file (§6.2 step 2). Before the rename the file is unchanged
/// (`Io`). After it the file has the new state, and the operation ends as `WrittenAuditIncomplete`:
/// no anchor is booked for a rename that may not be durable, and the intent stays for the recovery.
fn store_write_error(e: crate::persist::WriteError) -> SecretStoreError {
    let failure = SecretStoreError::Io(format!("atomic write: {e}"));
    match e {
        crate::persist::WriteError::Unchanged(_) => failure,
        crate::persist::WriteError::Replaced(_) => SecretStoreError::WrittenAuditIncomplete {
            cause: Box::new(failure),
        },
    }
}

/// The lock file of the store file `file_path`: "secrets.gwss" → "secrets.gwss.lock"; the one
/// source for [`acquire_lock`] and for `gateway reset`.
pub(crate) fn lock_path(file_path: &Path) -> PathBuf {
    file_path.with_extension("gwss.lock")
}

/// Acquire advisory lock on lockfile. Returns File guard (lock released on drop).
/// Fail-closed: any lock error → Err (§7.2).
///
/// It fails at once if someone else holds the lock, without waiting and without another try. So it
/// is never part of a deadlock, although the audit lock is taken under it and, in the commands of
/// the CLI, before it (`merge_and_save` of `audit_save.rs`).
///
/// LIMIT: flock is advisory, so it keeps out only programs that take it. On a network file system
/// the server decides whether other hosts are kept out.
fn acquire_lock(file_path: &Path) -> Result<std::fs::File, SecretStoreError> {
    let file = crate::persist::open_lock_file(&lock_path(file_path))
        .map_err(|e| SecretStoreError::LockFailed(format!("cannot open secrets.gwss.lock: {e}")))?;

    file.try_lock().map_err(|e| {
        SecretStoreError::LockFailed(match e {
            std::fs::TryLockError::WouldBlock => {
                "secret store lock held by another process".to_owned()
            }
            std::fs::TryLockError::Error(e) => format!("secret store lock failed: {e}"),
        })
    })?;

    Ok(file)
}

/// Emit a secret-store audit event. Secret values never appear in audit (§8). `subject_id` MUST
/// follow the format `uid:<UID>` of §8.1 (a duty of the caller). `policy_hash` is
/// `POLICY_HASH_NONE` (§8.1), since these events do not depend on the policy: the same word as in
/// every other record without one (`POLICY_SPEC` §6).
fn emit_secret_audit<S: RecordSink + ?Sized>(
    audit: &mut S,
    subject_id: &str,
    event_kind: EventKind,
    detail: &str,
    secret_name: &str,
) -> Result<(), S::Error> {
    audit.append_record(&AuditEvent {
        event_kind,
        policy_hash: crate::audit::POLICY_HASH_NONE,
        subject_id,
        action: "secret_store",
        decision: AuditDecision::None,
        reason_code: AuditReason::None,
        detail,
        resource_ref: secret_name,
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    })
}

/// Books an input that is refused before the store file is touched (§8, §9.4). The record names the
/// secret only if its value is refused, since its name is valid then.
///
/// ⛔ A name that is refused never gets into the record: someone can have typed the key in its place
/// (I-8), and the log is readable text from which nothing can be taken out.
fn emit_rejected<S: RecordSink + ?Sized>(
    audit: &mut S,
    subject_id: &str,
    name: &str,
    e: &SecretStoreError,
) -> Result<(), S::Error> {
    let detail = e.to_string();
    let valid_name = if matches!(e, SecretStoreError::InvalidValue(_)) {
        name
    } else {
        ""
    };
    emit_secret_audit(
        audit,
        subject_id,
        EventKind::SecretStoreRejected,
        &detail,
        valid_name,
    )
}

/// Books that the store file is missing although the chain has its anchor (§6.3).
fn emit_file_missing<S: RecordSink + ?Sized>(
    audit: &mut S,
    subject_id: &str,
    name: &str,
) -> Result<(), S::Error> {
    emit_secret_audit(
        audit,
        subject_id,
        EventKind::SecretStoreRollbackDetected,
        "file missing",
        name,
    )
}

/// Books an error of reading the store file or its anchor under the kind of its class (§1, §8);
/// every way uses this one mapping. For an invalid stored value it names THAT entry and not the one
/// asked for (I-25 layer 2, at the sink), since the file stays locked until it is repaired. An
/// error without a kind of its own (Io, Audit, and `KeyDerivation`, which does not happen here)
/// goes in as text.
fn emit_read_failure<S: RecordSink + ?Sized>(
    audit: &mut S,
    subject_id: &str,
    name: &str,
    e: &SecretStoreError,
) -> Result<(), S::Error> {
    let shown;
    let (event_kind, detail, resource) = match e {
        SecretStoreError::Decryption => {
            (EventKind::SecretStoreDecryptFail, "decryption failed", name)
        }
        SecretStoreError::RollbackDetected => (
            EventKind::SecretStoreRollbackDetected,
            "counter regression",
            name,
        ),
        SecretStoreError::LoadInvalidValue { name: bad, reason } => (
            EventKind::SecretStoreLoadRejected,
            reason.as_str(),
            bad.as_str(),
        ),
        other => {
            shown = other.to_string();
            (EventKind::SecretStoreFailed, shown.as_str(), name)
        }
    };
    emit_secret_audit(audit, subject_id, event_kind, detail, resource)
}

/// The content of the store file and its counter (§5.6).
struct StoreState {
    secrets: ZeroizingSecrets,
    counter: u64,
}

impl StoreState {
    /// Before the first write (§6.3).
    fn empty() -> Self {
        Self {
            secrets: ZeroizingSecrets::new(BTreeMap::new()),
            counter: 0,
        }
    }
}

/// A change of the store: its word in the intent and the kind of its record.
#[derive(Clone, Copy)]
enum StoreChange {
    Set,
    Delete,
}

impl StoreChange {
    fn intent_op(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Delete => "delete",
        }
    }

    fn event_kind(self) -> EventKind {
        match self {
            Self::Set => EventKind::SecretStoreWrite,
            Self::Delete => EventKind::SecretStoreDelete,
        }
    }
}

// -- FileSecretStore (§4, §6) --
//
// Symlinks in the home (`THREAT_MODEL` F3): reading follows one to a regular file outside /proc,
// /sys and /dev (I-33, I-34); writing replaces the entry itself; opening the lock file follows one.

pub struct FileSecretStore {
    file_path: PathBuf,
    intent_path: PathBuf,
    audit_path: PathBuf,
    /// Deletes the intent (§6.2 step 4, and the end of every recovery):
    /// `persist::remove_if_present`; only cells put something else here
    /// (`Self::with_intent_removal`).
    remove_intent: fn(&Path) -> Result<(), std::io::Error>,
    /// Writes the store file (§6.2 step 2): `persist::atomic_write`; only cells put something else
    /// here (`Self::with_file_write`).
    write_file: fn(&Path, &[u8]) -> Result<(), crate::persist::WriteError>,
    /// Draws the salt of every store file that is written: [`RandomSource::os`]; only cells put
    /// another source here.
    random: RandomSource,
}

impl FileSecretStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            file_path: state_dir.join(SECRET_STORE_FILE),
            intent_path: state_dir.join(INTENT_FILE),
            audit_path: state_dir.join(crate::cli_util::AUDIT_FILE),
            remove_intent: crate::persist::remove_if_present,
            write_file: crate::persist::atomic_write,
            random: RandomSource::os(),
        }
    }

    /// Fixture access: the same store with `remove_intent` for deleting the intent. Fixture trap:
    /// one that does not delete leaves the intent on disk.
    #[cfg(test)]
    pub(crate) fn with_intent_removal(
        self,
        remove_intent: fn(&Path) -> Result<(), std::io::Error>,
    ) -> Self {
        Self {
            remove_intent,
            ..self
        }
    }

    /// Fixture access: the same store with `write_file` for writing the store file. Fixture trap:
    /// one that does not write leaves the old file in place.
    #[cfg(test)]
    pub(crate) fn with_file_write(
        self,
        write_file: fn(&Path, &[u8]) -> Result<(), crate::persist::WriteError>,
    ) -> Self {
        Self { write_file, ..self }
    }

    /// Deletes the intent as the last step. If it stays, a warning on `output` names the cause, and
    /// the result of the operation stands; the next run discards the intent
    /// (`SECRET_STORE_SPEC` §6.2 point 7).
    fn clear_intent(&self, output: &crate::report::Sink) {
        if let Err(e) = (self.remove_intent)(&self.intent_path) {
            output.diag(format_args!(
                "warning: secret-store intent not removed: {} - the next write to the secret \
                 store clears it",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
        }
    }

    /// Whether the store file is there. Start and reload both hand this to
    /// `cli_util::check_secret_store_present`, so the name of the file stays in ONE place
    /// (`SECRET_STORE_FILE`).
    pub(crate) fn file_exists(&self) -> bool {
        self.file_path.exists()
    }

    /// Attests the counter of the file as the anchor of the store if the chain has NONE, as after a
    /// reset of the chain. The key of the store is the proof of the operator: the file is decrypted
    /// with it, which also binds the counter (AEAD). Then `SECRET_STORE_REANCHORED` with
    /// `ss_counter:<n>` goes into `audit`.
    ///
    /// `Ok(Some(n))`: attested. `Ok(None)`: nothing to do, since there is no file or the chain has
    /// an anchor; an existing anchor is NEVER replaced, so a rollback that was found stays found
    /// (§5.6). Saving is left to the caller, who asks the operator to confirm. An error of reading
    /// the file or the anchor is booked and handed on as everywhere else, without a
    /// `SECRET_STORE_REANCHORED`.
    pub(crate) fn reanchor(
        &self,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<Option<u64>, SecretStoreError> {
        if !crate::cli_util::file_present_fail_closed(&self.file_path)
            .map_err(SecretStoreError::Io)?
        {
            return Ok(None);
        }
        let anchored = match audit.last_secret_store_counter() {
            Ok(counter) => counter.is_some(),
            Err(e) => {
                return Err(Self::book_failed(
                    audit,
                    subject_id,
                    "",
                    SecretStoreError::Audit(e),
                ));
            }
        };
        if anchored {
            return Ok(None);
        }
        let read = read_and_decrypt(
            &self.file_path,
            key,
            AnchorSource::Chain(audit),
            AnchorPolicy::Reanchor,
        );
        let (_, header) = read.map_err(|e| Self::book_failed(audit, subject_id, "", e))?;
        let counter = header.counter;
        emit_secret_audit(
            audit,
            subject_id,
            EventKind::SecretStoreReanchored,
            &format!("ss_counter:{counter}"),
            "",
        )
        .map_err(SecretStoreError::Audit)?;
        Ok(Some(counter))
    }

    /// Store a secret. Read-modify-write: decrypt existing, insert, re-encrypt (§9.1).
    /// Lock covers entire read-modify-write sequence (TOCTOU).
    pub fn store(
        &self,
        name: &str,
        value: &SecretValue,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        // ⛔ The name comes first, since the record of a refused value has it ([`emit_rejected`]).
        // Then the rule for writing (I-25 layer 2, at the source, and the limit, see
        // `MAX_SECRET_VALUE_LEN`). Both come before the lock, so an invalid value never blocks
        // anyone else. The text names class, length or limit, never the value (I-8).
        let valid = validate_secret_name(name)
            .and_then(|()| validate_secret_value_for_write(value.expose()));
        if let Err(e) = valid {
            return Err(Self::book_rejected(audit, subject_id, name, e));
        }

        // §6.2 point 9 (a): the recovery comes BEFORE the lock. It takes this lock itself, and
        // under it it would fail (point 8).
        self.recover_pending_secret_op(key, audit, subject_id)?;

        // The lock comes before the read: the whole of read, change and write runs under it (§7.2),
        // and a second writer fails at once (§7.1).
        let _lock = acquire_lock(&self.file_path)?;
        let mut state = self
            .read_for_write(name, key, audit, subject_id)?
            .unwrap_or_else(StoreState::empty);
        // A value that is replaced falls here as `Zeroizing<String>` and is zeroed.
        state
            .secrets
            .inner_mut()
            .insert(name.to_string(), Zeroizing::new(value.expose().to_string()));
        self.write_counted(StoreChange::Set, name, &state, key, audit, subject_id)
    }

    /// The state of the store file for a writer under the lock of the store; `None` if there never
    /// was one. Every error is booked (§8), and the file stays as it is.
    fn read_for_write(
        &self,
        name: &str,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<Option<StoreState>, SecretStoreError> {
        if !self.file_path.exists() {
            let counter = AnchorSource::ChainAndDisk(audit, &self.audit_path).counter();
            Self::check_never_written(audit, subject_id, name, counter)?;
            return Ok(None);
        }
        let read = read_and_decrypt(
            &self.file_path,
            key,
            AnchorSource::ChainAndDisk(audit, &self.audit_path),
            AnchorPolicy::Strict,
        );
        let (secrets, header) = read.map_err(|e| Self::book_failed(audit, subject_id, name, e))?;
        Ok(Some(StoreState {
            secrets: secrets.into_secrets(),
            counter: header.counter,
        }))
    }

    /// The store file is missing. Without an anchor there never was one; with an anchor it was
    /// removed, which is booked and is `RollbackDetected` (§6.3). `counter` is the highest counter
    /// of the source; an error of reading it is booked too.
    fn check_never_written(
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
        counter: Result<Option<u64>, SecretStoreError>,
    ) -> Result<(), SecretStoreError> {
        match counter {
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                emit_file_missing(audit, subject_id, name).map_err(SecretStoreError::Audit)?;
                Err(SecretStoreError::RollbackDetected)
            }
            Err(e) => Err(Self::book_failed(audit, subject_id, name, e)),
        }
    }

    /// Writes the changed `state` under the next counter (§6.2): the intent, the file, the record
    /// and the chain, and then the intent goes. ⛔ The recovery relies on this order. Once the file
    /// is written, every later error says so (`WrittenAuditIncomplete`), and the intent stays.
    fn write_counted(
        &self,
        change: StoreChange,
        name: &str,
        state: &StoreState,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        let counter = state
            .counter
            .checked_add(1)
            .ok_or(SecretStoreError::CounterOverflow)?;
        let file_data = build_encrypted_file(state.secrets.inner(), key, counter, self.random)?;

        write_secret_intent(&self.intent_path, change.intent_op(), name, counter)?;
        (self.write_file)(&self.file_path, &file_data).map_err(store_write_error)?;
        let incomplete = |cause| SecretStoreError::WrittenAuditIncomplete {
            cause: Box::new(cause),
        };
        let detail = format!("ss_counter:{counter}");
        emit_secret_audit(audit, subject_id, change.event_kind(), &detail, name)
            .map_err(|e| incomplete(SecretStoreError::Audit(e)))?;
        audit
            .merge_and_save(&self.audit_path)
            .map_err(|e| incomplete(SecretStoreError::Io(e.to_string())))?;
        self.clear_intent(audit.output());
        Ok(())
    }

    /// Fixture access: loads with ONE store for the anchor AND the events, which
    /// [`Self::load_provider_secret`] keeps apart. After the call the events of the load go into
    /// the same store, in their order, so a cell finds the trace there.
    #[cfg(test)]
    pub fn load(
        &self,
        name: &str,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<LoadedSecret, SecretStoreError> {
        let mut sink = RequestBuffer::new();
        let result = self.load_split(name, key, audit, &mut sink, subject_id);
        for event in sink.events() {
            audit
                .append(&AuditEvent::from(event))
                .map_err(SecretStoreError::Audit)?;
        }
        result
    }

    /// The core of loading (§9.1): `anchor` is the chain with the anchor against a rollback (§5.6),
    /// and `sink` takes the events of this load. They are apart because in the daemon the events of
    /// a request wait in its buffer and go into the chain at the end: a READ written straight into
    /// the chain would stand BEFORE the decision that allowed it. The anchor MUST still come from
    /// the chain, since a fresh buffer has none; the sink NEVER counts as an anchor.
    fn load_split(
        &self,
        name: &str,
        key: &StoreKey,
        anchor: &KeyedChain,
        sink: &mut RequestBuffer,
        subject_id: &str,
    ) -> Result<LoadedSecret, SecretStoreError> {
        // Before the store file is touched (§8, §9.4).
        if let Err(e) = validate_secret_name(name) {
            let Ok(()) = emit_rejected(sink, subject_id, name, &e);
            return Err(e);
        }
        let not_found = || SecretStoreError::NotFound(name.to_string());

        if !self.file_path.exists() {
            return Err(match AnchorSource::Chain(anchor).counter() {
                Ok(None) => not_found(),
                Ok(Some(_)) => {
                    let Ok(()) = emit_file_missing(sink, subject_id, name);
                    SecretStoreError::RollbackDetected
                }
                Err(e) => {
                    let Ok(()) = emit_read_failure(sink, subject_id, name, &e);
                    e
                }
            });
        }

        let read = read_and_decrypt(
            &self.file_path,
            key,
            AnchorSource::Chain(anchor),
            AnchorPolicy::Strict,
        );
        let (secrets, _) = match read {
            Ok(read) => read,
            Err(e) => {
                let Ok(()) = emit_read_failure(sink, subject_id, name, &e);
                return Err(e);
            }
        };
        // §8 demands the RESULT, so the lookup comes BEFORE the event: an "ok" in any case would be
        // about reading the FILE and not about finding the ENTRY, and the operator would see "ok"
        // next to a failure.
        let found = secrets.get(name);
        let Ok(()) = emit_secret_audit(
            sink,
            subject_id,
            EventKind::SecretStoreRead,
            if found.is_some() { "ok" } else { "not_found" },
            name,
        );
        found.ok_or_else(not_found)
    }

    /// Delete a secret. Read-modify-write: decrypt, remove entry, re-encrypt (§9.5).
    /// Lock covers entire read-modify-write sequence (TOCTOU).
    pub fn delete(
        &self,
        name: &str,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        // Before the lock, as in `store` (§8).
        if let Err(e) = validate_secret_name(name) {
            return Err(Self::book_rejected(audit, subject_id, name, e));
        }

        // §6.2 point 9 (a): the recovery comes BEFORE the lock. It takes this lock itself, and
        // under it it would fail (point 8).
        self.recover_pending_secret_op(key, audit, subject_id)?;

        // Lock before read — entire read-modify-write under lock.
        let _lock = acquire_lock(&self.file_path)?;
        let not_found = || SecretStoreError::NotFound(name.to_string());
        let mut state = self
            .read_for_write(name, key, audit, subject_id)?
            .ok_or_else(not_found)?;
        // The removed value falls as `Zeroizing<String>` and is zeroed.
        if state.secrets.inner_mut().remove(name).is_none() {
            return Err(not_found());
        }
        self.write_counted(StoreChange::Delete, name, &state, key, audit, subject_id)
    }

    /// Stores the API key of a provider. The name of the secret is made HERE
    /// ([`provider_secret_name`]): the caller hands in the provider, never a name
    /// (`SECRET_STORE_SPEC` §9.6).
    pub(crate) fn store_provider_secret(
        &self,
        provider: &str,
        value: &SecretValue,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        self.store(
            &provider_secret_name(provider),
            value,
            key,
            audit,
            subject_id,
        )
    }

    /// Loads the API key of a provider, for the daemon: `anchor` is its shared chain (against a
    /// rollback, §5.6), `sink` the buffer of the request, where the events stand in the order of
    /// the request. The name is made here, as in [`Self::store_provider_secret`] (§9.6).
    pub(crate) fn load_provider_secret(
        &self,
        provider: &str,
        key: &StoreKey,
        anchor: &KeyedChain,
        sink: &mut RequestBuffer,
        subject_id: &str,
    ) -> Result<LoadedSecret, SecretStoreError> {
        self.load_split(
            &provider_secret_name(provider),
            key,
            anchor,
            sink,
            subject_id,
        )
    }

    /// Deletes the API key of a provider, or it would stay when the provider is removed. The name
    /// is made here (`SECRET_STORE_SPEC` §9.6).
    pub(crate) fn delete_provider_secret(
        &self,
        provider: &str,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        self.delete(&provider_secret_name(provider), key, audit, subject_id)
    }

    /// List secret names (§9.1). Requires the store key because names are inside ciphertext.
    pub fn list_names(
        &self,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<Vec<String>, SecretStoreError> {
        if !self.file_path.exists() {
            let counter = AnchorSource::Chain(audit).counter();
            Self::check_never_written(audit, subject_id, "", counter)?;
            return Ok(Vec::new());
        }

        let read = read_and_decrypt(
            &self.file_path,
            key,
            AnchorSource::Chain(audit),
            AnchorPolicy::Strict,
        );
        let (checked, _) = read.map_err(|e| Self::book_failed(audit, subject_id, "", e))?;
        let secrets = checked.into_secrets();
        emit_secret_audit(audit, subject_id, EventKind::SecretStoreRead, "list", "")
            .map_err(SecretStoreError::Audit)?;
        audit
            .merge_and_save(&self.audit_path)
            .map_err(|e| SecretStoreError::Io(e.to_string()))?;
        Ok(secrets.inner().keys().cloned().collect())
    }

    /// Recovers from an operation that a crash has interrupted, if its intent file is still there
    /// (`SECRET_STORE_SPEC` §6.2).
    ///
    /// The fields of the intent must be there in the right form, but they decide nothing (point 1,
    /// [`Self::read_intent`]). What counts is `file_counter`, checked by the AEAD, against
    /// `audit_counter` from the chain with its HMACs (point 2). There are three ways out: the gap
    /// is closed (point 3, [`Self::close_gap`]); the intent is discarded (point 6,
    /// [`Self::discard_intent`]); an error, and the intent stays (point 5). The operation itself is
    /// never run again.
    ///
    /// ⚠ Duty of the callers (§6.2 point 9): operations that change the store and the start of the
    /// daemon call this BEFORE they take the lock. `load` does NOT call it: the gap event is exempt
    /// from the cap and must not arise with every request (point 3).
    pub fn recover_pending_secret_op(
        &self,
        key: &StoreKey,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<(), SecretStoreError> {
        let Some(name) = self.read_intent(audit, subject_id)? else {
            return Ok(());
        };

        // §6.2 point 8: the whole recovery runs under the same lock as store() and delete().
        let _lock = acquire_lock(&self.file_path)?;

        // §6.2 point 2: ONE read. A missing file is one of the cases below, an unreadable one is an
        // error (point 5), and exactly the bytes read here are decrypted. I-33: it reads at once
        // instead of asking `exists()` first.
        let data = match crate::cli_util::read_file_bounded(
            &self.file_path,
            crate::cli_util::MAX_SECRET_STORE_BYTES,
        ) {
            Ok(data) => Some(data),
            Err(crate::cli_util::ReadError::NotFound) => None,
            Err(e) => {
                let err = SecretStoreError::Io(format!("cannot read secret store: {e}"));
                return Err(self.book_failed_read(audit, subject_id, &name, err));
            }
        };

        // §6.2 points 2 and 4: the anchor from the chain with its HMACs, together with the chain on
        // disk, fail-closed.
        let audit_counter = match AnchorSource::ChainAndDisk(audit, &self.audit_path).counter() {
            Ok(counter) => counter,
            Err(e) => return Err(self.book_failed_read(audit, subject_id, &name, e)),
        };

        let Some(data) = data else {
            if audit_counter.is_none() {
                return self.discard_intent(audit, subject_id, &name);
            }
            let booked = emit_file_missing(audit, subject_id, &name);
            return Err(self.leave_trace(audit, booked, SecretStoreError::RollbackDetected));
        };

        // §6.2 point 2: `file_counter` comes out of decrypting the bytes read. Parsing the header
        // alone would not do: only the decryption checks it (AAD).
        let file_counter = match decrypt_file_bytes(
            &data,
            key,
            AnchorSource::ChainAndDisk(audit, &self.audit_path),
            AnchorPolicy::RecoveryGap,
        ) {
            Ok((_secrets, header)) => header.counter,
            Err(e) => return Err(self.book_failed_read(audit, subject_id, &name, e)),
        };

        match audit_counter {
            // Without an anchor only the VERY FIRST write leaves a gap; any higher `file_counter`
            // is a rollback or a chain that was cut.
            None if file_counter != FIRST_WRITE_COUNTER => {
                let err = SecretStoreError::RollbackDetected;
                Err(self.book_failed_read(audit, subject_id, &name, err))
            }
            // Equal: the record is already there. `file_counter < audit_counter` does not get here
            // (`decrypt_file_bytes`).
            Some(anchor) if file_counter <= anchor => self.discard_intent(audit, subject_id, &name),
            None | Some(_) => self.close_gap(audit, subject_id, file_counter),
        }
    }

    /// Reads the open intent and returns its name; `None` without a file (§6.2). If it cannot be
    /// read, if a field is missing or the name is invalid, that is booked, the trace is saved to
    /// disk, and the intent stays (point 5). The callers do not save after an error, so otherwise
    /// the trace of tampering would be lost when the process ends.
    ///
    /// `op` and `expected_counter` are checked and not used (point 1). The name was valid in
    /// `store` or `delete`; an intent that someone has changed can carry another.
    fn read_intent(
        &self,
        audit: &mut KeyedChain,
        subject_id: &str,
    ) -> Result<Option<String>, SecretStoreError> {
        let bytes = match crate::cli_util::read_file_bounded(
            &self.intent_path,
            crate::cli_util::MAX_SECRET_INTENT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(crate::cli_util::ReadError::NotFound) => return Ok(None),
            Err(e) => {
                let record = format!("cannot read intent: {e}");
                let message = format!("cannot read intent file: {e}");
                return Err(self.refuse_intent(audit, subject_id, "", &record, &message));
            }
        };
        let intent: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(intent) => intent,
            Err(e) => {
                let record = format!("corrupt intent: {e}");
                let message = format!("corrupt intent file: {e}");
                return Err(self.refuse_intent(audit, subject_id, "", &record, &message));
            }
        };
        let text = |field: &str| intent.get(field).and_then(serde_json::Value::as_str);
        if text("op").is_none() {
            let missing = "intent missing 'op'";
            return Err(self.refuse_intent(audit, subject_id, "", missing, missing));
        }
        let Some(name) = text("name") else {
            let missing = "intent missing 'name'";
            return Err(self.refuse_intent(audit, subject_id, "", missing, missing));
        };
        if let Some(reason) = secret_name_fault(name) {
            let told = SecretStoreError::InvalidName(self.delete_and_repeat(&reason));
            let fault = SecretStoreError::InvalidName(reason);
            let booked = emit_rejected(audit, subject_id, name, &fault);
            return Err(self.leave_trace(audit, booked, told));
        }
        let counter = intent.get("expected_counter");
        if counter.and_then(serde_json::Value::as_u64).is_none() {
            let missing = "intent missing 'expected_counter'";
            return Err(self.refuse_intent(audit, subject_id, name, missing, missing));
        }
        Ok(Some(name.to_string()))
    }

    /// The cause `cause` of an intent that cannot be used, with what to do (`SECRET_STORE_SPEC`
    /// §6.2: such an intent can never be classified, so the operator deletes it). The path comes
    /// last: the error cuts a long text off at its end.
    fn delete_and_repeat(&self, cause: &str) -> String {
        let place = crate::sanitize::sanitize_path_display(&self.intent_path);
        format!("{cause} - delete the file, then run the command again: {place}")
    }

    /// An intent that cannot be used: `record` goes into the event, `message` into the error, with
    /// what to do ([`Self::delete_and_repeat`]).
    fn refuse_intent(
        &self,
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
        record: &str,
        message: &str,
    ) -> SecretStoreError {
        let booked = emit_secret_audit(audit, subject_id, EventKind::RecoveryFailed, record, name);
        let e = SecretStoreError::RecoveryFailed(self.delete_and_repeat(message));
        self.leave_trace(audit, booked, e)
    }

    /// §6.2 point 3: the file is written, but its record is missing. This books exactly ONE gap
    /// event, which carries the anchor and has an empty `resource_ref`. If that fails, it is an
    /// error and the intent stays; deleting the intent is the last step (point 5).
    fn close_gap(
        &self,
        audit: &mut KeyedChain,
        subject_id: &str,
        file_counter: u64,
    ) -> Result<(), SecretStoreError> {
        let detail = format!("ss_counter:{file_counter}");
        emit_secret_audit(
            audit,
            subject_id,
            EventKind::SecretStoreRecoveryGap,
            &detail,
            "",
        )
        .map_err(SecretStoreError::Audit)?;
        audit
            .merge_and_save(&self.audit_path)
            .map_err(|e| SecretStoreError::RecoveryFailed(e.to_string()))?;
        self.clear_intent(audit.output());
        Ok(())
    }

    /// Books a refused input ([`emit_rejected`]). Returns the error, or the reason why the event
    /// could not be booked.
    fn book_rejected(
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
        e: SecretStoreError,
    ) -> SecretStoreError {
        match emit_rejected(audit, subject_id, name, &e) {
            Ok(()) => e,
            Err(append) => SecretStoreError::Audit(append),
        }
    }

    /// Books an error of reading the store file or its anchor ([`emit_read_failure`]); saving is
    /// left to the caller, as for its other errors. Returns the error, or the reason why the event
    /// could not be booked.
    fn book_failed(
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
        e: SecretStoreError,
    ) -> SecretStoreError {
        match emit_read_failure(audit, subject_id, name, &e) {
            Ok(()) => e,
            Err(append) => SecretStoreError::Audit(append),
        }
    }

    /// [`Self::book_failed`] in the recovery (§6.2 point 5): it also saves the trace to disk, and
    /// the intent stays.
    fn book_failed_read(
        &self,
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
        e: SecretStoreError,
    ) -> SecretStoreError {
        let booked = emit_read_failure(audit, subject_id, name, &e);
        self.leave_trace(audit, booked, e)
    }

    /// Saves the trace of an error `e` that the recovery has booked and returns `e`; if the event
    /// could not be booked, it returns the reason and saves nothing.
    fn leave_trace(
        &self,
        audit: &mut KeyedChain,
        booked: Result<(), crate::audit::AuditError>,
        e: SecretStoreError,
    ) -> SecretStoreError {
        if let Err(append) = booked {
            return SecretStoreError::Audit(append);
        }
        self.persist_recovery_trace(audit);
        e
    }

    /// Saves the trace of how the recovery ended, best effort (§6.2, points 5 and 6): if saving
    /// fails, a CRITICAL line says how, and the result of the recovery stands.
    fn persist_recovery_trace(&self, audit: &mut KeyedChain) {
        if let Err(e) = audit.merge_and_save(&self.audit_path) {
            audit.output().diag(format_args!(
                "CRITICAL: recovery trace: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
        }
    }

    /// §6.2 point 6: discards the intent and books that, best effort with a CRITICAL line. The
    /// `detail` is fixed, and `resource_ref` is the `name` of the intent.
    fn discard_intent(
        &self,
        audit: &mut KeyedChain,
        subject_id: &str,
        name: &str,
    ) -> Result<(), SecretStoreError> {
        match emit_secret_audit(
            audit,
            subject_id,
            EventKind::RecoveryDiscarded,
            "intent cleared without recovery",
            name,
        ) {
            Ok(()) => {
                self.persist_recovery_trace(audit);
            }
            Err(e) => audit.output().diag(format_args!(
                "CRITICAL: discard trace failed during recovery: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )),
        }
        self.clear_intent(audit.output());
        Ok(())
    }
}

#[cfg(test)]
#[path = "secret_store_tests.rs"]
pub(crate) mod tests;
