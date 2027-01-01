//! The root of the keys (`INVARIANTS` I-45): a master key from randomness, sealed twice in the root
//! file: under a key from the stable passphrase (Argon2id) and under one from the recovery key
//! (HKDF), each with AES-KW (NIST SP 800-38F) and a salt of its own. HKDF-Expand derives from the
//! master key the key of the secret store, the key of the audit chain and the signing key of the
//! kill switch, each with a domain of its own. HKDF with the salt of a store file derives from the
//! key of the secret store the key of that file.
//!
//! Argon2 computes only here, under the slot that allows exactly one instance in the process
//! (`INVARIANTS` I-54 R1).

use zeroize::Zeroizing;

use crate::passphrase::ApprovedPassphrase;
use crate::secret_store::{RandomSource, SecretStoreError, StablePassphrase};

/// Length of the salt of a hull in the root file, in bytes.
const SALT_LEN: usize = 16;

/// Length of the salt of a store file, in bytes; it stands in the header of the file.
pub(crate) const FILE_SALT_LEN: usize = 16;

/// Length of a hull in bytes: AES-KW makes five half blocks out of the four of the master key
/// (RFC 3394 §2.2.1: n + 1 values of 64 bits).
const WRAP_LEN: usize = 40;

/// Length of the recovery key in bytes (128 bits).
const RECOVERY_KEY_LEN: usize = 16;

// ⛔ Critical for compatibility: magic and version of the root file. A change makes every existing
// `key_root.bin` unreadable: no command that needs a key opens the home any more (an outage, not a
// break-in). It needs a migration design and a new expected value from a foreign implementation for
// `key_root_tests.rs::the_root_file_matches_the_external_oracle`; NEVER fit the value there to this
// code. guard-26 (`ci_guards.sh`) pins both lines too.
const ROOT_MAGIC: [u8; 4] = *b"AGKR";
const ROOT_VERSION: u8 = 1;

/// Length of the root file in bytes: magic, version and two hulls, each behind its salt.
const ROOT_FILE_LEN: usize = ROOT_MAGIC.len() + 1 + 2 * (SALT_LEN + WRAP_LEN);

// ⛔ Critical for compatibility: Argon2id with fixed parameters, 65536 KiB (64 MiB) of memory, three
// passes and one lane, chosen so that a single attempt takes over 100 ms
// (`SECRET_STORE_SPEC` §5.1). No file carries them, and no caller chooses them. A change gives the
// hull of the passphrase another key: the passphrase opens no existing `key_root.bin` any more (an
// outage, not a break-in). It needs a migration design and new expected values from a foreign
// implementation for `key_root_tests.rs::the_keys_match_the_external_oracle`; NEVER fit the values
// there to this code. guard-26 (`ci_guards.sh`) pins each line too.
const ARGON2_M_COST: u32 = 65536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

/// The domain for the key of the secret store and for the key of each store file
/// ([`StoreKey::file_key`]); it is also a part of the AAD of each store file (`aad` of
/// `secret_store.rs::SecretFileHeader`). ⛔ Critical for compatibility: a change makes every
/// existing `secrets.gwss` unreadable (`Decryption`: an outage, not a break-in). It needs a
/// migration design and new expected values from a foreign implementation for
/// `key_root_tests.rs::the_keys_match_the_external_oracle`,
/// `key_root_tests.rs::the_file_key_matches_the_external_oracle` and
/// `secret_store_format_tests.rs::a_file_matches_the_external_oracle`; NEVER fit the values there
/// to this code. guard-26 (`ci_guards.sh`) pins the literal too.
pub(crate) const DOMAIN_STRING: &[u8] = b"aumono-gateway-secret-store-v1";

/// The domain for the key of the audit chain. ⛔ Critical for compatibility: a change devalues every
/// existing chain and its tail anchor (E7): the start archives the chain as corrupted and ends, and
/// `gateway audit verify` refuses it (an outage, not a break-in). It needs a migration design and
/// new expected values from a foreign implementation for
/// `key_root_tests.rs::the_keys_match_the_external_oracle` and
/// `cli_ks_toggle_tests.rs::e2e_kill_switch_on_chain_known_answer_external_oracle`; NEVER fit the
/// values there to this code. guard-26 (`ci_guards.sh`) pins the literal too.
const AUDIT_HMAC_DOMAIN: &[u8] = b"aumono-gateway-audit-hmac-v1";

/// The domain for the signing key of the kill switch (I-45 (a)). ⛔ Critical for compatibility: a
/// change devalues every existing `kill-switch.sig`: the start refuses the state and ends, until
/// `gateway kill-switch on` signs a new one (an outage, not a break-in). It needs a migration
/// design and new expected values from a foreign implementation for
/// `key_root_tests.rs::the_keys_match_the_external_oracle` and
/// `cli_ks_toggle_tests.rs::e2e_kill_switch_on_chain_known_answer_external_oracle`; NEVER fit the
/// values there to this code. guard-26 (`ci_guards.sh`) pins the literal too.
const KS_SIGNING_DOMAIN: &[u8] = b"aumono-gateway-ks-signing-v1";

/// The domain for the key that seals the hull of the recovery key (HKDF over the recovery key and
/// the salt of the hull). ⛔ Critical for compatibility: after a change the recovery key no longer
/// opens any existing `key_root.bin` (an outage, not a break-in). It needs a migration design and a
/// new expected value from a foreign implementation for
/// `key_root_tests.rs::the_root_file_matches_the_external_oracle`; NEVER fit the value there to
/// this code. guard-26 (`ci_guards.sh`) pins the literal too.
const RECOVERY_KEK_DOMAIN: &[u8] = b"aumono-gateway-recovery-kek-v1";

/// The slot for Argon2: at most ONE instance computes in the process at any time (K=1,
/// `INVARIANTS` I-54 R1).
///
/// The rule is about the whole PROCESS, so the slot stands at the ONE place where Argon2 computes
/// ([`derive_passphrase_kek`]): it holds for EVERY caller, is handed through no signature and
/// depends on no other lock. `clippy.toml` bars the fns of the crate that compute; only the call in
/// [`derive_passphrase_kek`] has the marker.
///
/// ⛔ No other lock can take its place: one that gives K=1 only as a SIDE EFFECT, because a caller
/// happens to hold it while it derives, stops doing so as soon as it shrinks for another reason.
///
/// ORDER: the slot is the INNERMOST lock. Under it only Argon2 computes, nothing else is locked,
/// and it is released before [`passphrase_kek`] returns. So it can be part of no cycle.
///
/// Each command of the CLI is a process of its own and has its own slot, as the rule is meant.
static KDF_SLOT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Fixture access: hands out the guard of the slot, so that a cell can hold it and see that the way
/// under test waits for it. Measuring only times would show nothing: the slot belongs to the whole
/// process, and the derivations of other cells would count too. The slot itself is the same as in
/// the program.
#[cfg(test)]
pub(crate) fn lock_kdf_slot_for_test() -> std::sync::MutexGuard<'static, ()> {
    KDF_SLOT.lock().unwrap_or_else(|e| e.into_inner())
}

/// The master key, the mightiest secret of a process: all three keys follow from it. It comes from
/// randomness ([`RootFile::create`]) or out of a hull of the root file ([`RootFile::open`]). It has
/// no `Debug` and no `Clone` and is zeroed when dropped. Its 32 bytes lie on the heap: a move
/// copies only the pointer. Whoever holds it derives only the keys needed and then drops it.
pub(crate) struct RootKey(Box<Zeroizing<[u8; 32]>>);

/// The key of a hull, on the heap like [`RootKey`]: a move copies only the pointer.
type Kek = Box<Zeroizing<[u8; 32]>>;

/// One frame when the stack is overwritten. No frame may grow above eight pages: beyond that the
/// compiler builds a probe loop, and the program must not contain one.
const KEY_PATH_FRAME: usize = 4096;

/// The frames below the first one with which a key path overwrites its stack when its work is done;
/// together they are more than the deepest path writes
/// (`key_root_tests.rs::the_key_paths_stay_within_the_cleared_stack`, in both builds).
const KEY_PATH_FURTHER_FRAMES: usize = 31;

/// Overwrites the stack below the caller: `further_frames` frames below its own, and each stays
/// until the deeper ones are done. What the caller has called before must be a fn of its own with
/// `#[inline(never)]`.
#[inline(never)]
fn clear_stack_below(further_frames: usize) {
    let frame = [0u8; KEY_PATH_FRAME];
    zeroize::optimization_barrier(&frame);
    if let Some(rest) = further_frames.checked_sub(1) {
        clear_stack_below(rest);
    }
    zeroize::optimization_barrier(&frame);
}

/// The key of the hull of the passphrase: Argon2id over the stable passphrase and the salt of the
/// hull, with fixed parameters. The type demands the stable form, so no raw input gets here.
/// Afterwards the stack of the computation is overwritten (`INVARIANTS` I-8).
fn passphrase_kek(
    passphrase: &StablePassphrase,
    salt: &[u8; SALT_LEN],
) -> Result<Kek, SecretStoreError> {
    let kek = derive_passphrase_kek(passphrase, salt);
    clear_stack_below(KEY_PATH_FURTHER_FRAMES);
    kek
}

/// The computation of [`passphrase_kek`]; a fn of its own, so that its frames lie below the stack
/// pointer when the stack is overwritten.
///
/// The error arms of the library: with the fixed parameters and sizes neither `Params::new` nor the
/// computation can fail in argon2 0.6.0. They stay against bugs of the library
/// (`SECRET_STORE_SPEC` §6.3 class 2), since an `unwrap` is forbidden (I-4 fail-closed). Memory
/// that cannot be allocated is a value ([`argon2_matrix`]).
#[inline(never)]
fn derive_passphrase_kek(
    passphrase: &StablePassphrase,
    salt: &[u8; SALT_LEN],
) -> Result<Kek, SecretStoreError> {
    use argon2::Argon2;

    // K=1 (`INVARIANTS` I-54 R1): from here on exactly ONE instance of Argon2 computes in the
    // process. The guard lives to the end of the fn and so covers the allocation of the matrix
    // (64 MiB): the peak is that of ONE instance, however many threads come here.
    let kdf_slot = KDF_SLOT.lock().unwrap_or_else(|e| e.into_inner());

    let params = argon2::Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|e| SecretStoreError::KeyDerivation(format!("argon2 params invalid: {e}")))?;
    let mut matrix = argon2_matrix(&kdf_slot, params.block_count())?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut kek = Box::new(Zeroizing::new([0u8; 32]));
    #[expect(
        clippy::disallowed_methods,
        reason = "K=1 (I-54 R1): the computation runs under the slot of this fn"
    )]
    argon2
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            salt,
            &mut kek[..],
            matrix.as_mut_slice(),
        )
        .map_err(|e| SecretStoreError::KeyDerivation(format!("argon2 failed: {e}")))?;
    Ok(kek)
}

/// The memory of one computation. It is zeroed when it falls, on every way out; if there is not
/// enough memory, that is a value and no abort. The proof `_kdf_slot` keeps the 64 MiB under the
/// slot.
fn argon2_matrix(
    _kdf_slot: &std::sync::MutexGuard<'_, ()>,
    blocks: usize,
) -> Result<Zeroizing<Vec<argon2::Block>>, SecretStoreError> {
    let mut matrix = Zeroizing::new(Vec::new());
    matrix.try_reserve_exact(blocks).map_err(|_| {
        SecretStoreError::KeyDerivation(format!("argon2 failed: {}", argon2::Error::OutOfMemory))
    })?;
    matrix.resize(blocks, argon2::Block::new());
    Ok(matrix)
}

impl RootKey {
    /// The key of the secret store, on the heap at a fixed address.
    pub(crate) fn store_key(&self) -> Result<StoreKey, SecretStoreError> {
        let mut key = StoreKey(Box::new(Zeroizing::new([0u8; 32])));
        self.expand_into(DOMAIN_STRING, &mut key.0)?;
        Ok(key)
    }

    /// The key of the audit chain.
    pub(crate) fn audit_hmac(&self) -> Result<Zeroizing<[u8; 32]>, SecretStoreError> {
        let mut key = Zeroizing::new([0u8; 32]);
        self.expand_into(AUDIT_HMAC_DOMAIN, &mut key)?;
        Ok(key)
    }

    /// The 32 bytes of the signing key of the kill switch.
    pub(crate) fn ks_signing(&self) -> Result<Zeroizing<[u8; 32]>, SecretStoreError> {
        let mut key = Zeroizing::new([0u8; 32]);
        self.expand_into(KS_SIGNING_DOMAIN, &mut key)?;
        Ok(key)
    }

    /// The key of the audit chain and that of the kill switch as ONE value.
    pub(crate) fn audit_and_ks_keys(&self) -> Result<DerivedKeys, SecretStoreError> {
        Ok(DerivedKeys {
            audit_hmac: self.audit_hmac()?,
            ks_signing: self.ks_signing()?,
        })
    }

    /// HKDF-Expand of the root for `domain`, written straight into `out`. Afterwards the stack of
    /// the derivation is overwritten (`INVARIANTS` I-8).
    fn expand_into(&self, domain: &[u8], out: &mut [u8; 32]) -> Result<(), SecretStoreError> {
        let expanded = self.expand_root(domain, out);
        clear_stack_below(KEY_PATH_FURTHER_FRAMES);
        expanded
    }

    /// The derivation of [`expand_into`](Self::expand_into); a fn of its own, so that its frames
    /// lie below the stack pointer when the stack is overwritten.
    ///
    /// Neither error arm can be reached with the fixed sizes. They stay against bugs of the library
    /// (`SECRET_STORE_SPEC` §6.3 class 2), since an `unwrap` is forbidden (I-4 fail-closed).
    #[inline(never)]
    fn expand_root(&self, domain: &[u8], out: &mut [u8; 32]) -> Result<(), SecretStoreError> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let hkdf = Hkdf::<Sha256>::from_prk(&self.0[..])
            .map_err(|e| SecretStoreError::KeyDerivation(format!("hkdf from_prk failed: {e}")))?;
        hkdf.expand(domain, out)
            .map_err(|e| SecretStoreError::KeyDerivation(format!("hkdf expand failed: {e}")))
    }
}

/// The key of the audit chain and that of the kill switch from ONE root.
///
/// Named fields and no tuple: both keys have the type `Zeroizing<[u8; 32]>`, so in a tuple they
/// could be swapped unseen.
pub(crate) struct DerivedKeys {
    pub(crate) audit_hmac: Zeroizing<[u8; 32]>,
    pub(crate) ks_signing: Zeroizing<[u8; 32]>,
}

/// The key of the secret store. Its 32 bytes lie on the heap: moving the value moves only the
/// pointer, and the bytes keep their address, so locking them in memory
/// (`secret_store_memory.rs::mlock_for_lifetime`) holds for their whole life (I-45 (b)). Only
/// [`RootKey::store_key`] builds it, and `for_test` in cells; it has no `Debug` and no `Clone`.
pub(crate) struct StoreKey(Box<Zeroizing<[u8; 32]>>);

impl StoreKey {
    /// The bytes at their fixed address.
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key of the store file with `salt`: HKDF-SHA256 (RFC 5869) with `salt` as the salt, the
    /// key of the secret store as the input and [`DOMAIN_STRING`] as the context.
    ///
    /// The error arm cannot be reached: HKDF-Expand gives up to 255 · 32 bytes, and these are 32.
    /// It stays against bugs of the library (`SECRET_STORE_SPEC` §6.3 class 2), since an `unwrap`
    /// is forbidden (I-4 fail-closed).
    pub(crate) fn file_key(&self, salt: &[u8; FILE_SALT_LEN]) -> Result<FileKey, SecretStoreError> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let mut key = FileKey(Zeroizing::new([0u8; 32]));
        Hkdf::<Sha256>::new(Some(&salt[..]), self.bytes())
            .expand(DOMAIN_STRING, &mut key.0[..])
            .map_err(|e| SecretStoreError::KeyDerivation(format!("hkdf expand failed: {e}")))?;
        Ok(key)
    }

    /// Fixture access: a key for cells that test the secret store without deriving one.
    #[cfg(test)]
    pub(crate) fn for_test(bytes: [u8; 32]) -> Self {
        Self(Box::new(Zeroizing::new(bytes)))
    }
}

/// The key of one store file; only [`StoreKey::file_key`] builds it. The AEAD of the secret store
/// takes this type, so the key of the store itself does not get there. It has no `Debug` and no
/// `Clone` and is zeroed when dropped.
pub(crate) struct FileKey(Zeroizing<[u8; 32]>);

impl FileKey {
    /// The 32 bytes for the AEAD.
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The root file `key_root.bin`: the master key in two hulls, one for the passphrase and one for
/// the recovery key, each behind its own salt. It is not secret, since a hull opens only with its
/// key; so it may be copied.
#[derive(Clone)]
pub(crate) struct RootFile {
    by_passphrase: Slot,
    by_recovery_key: Slot,
}

/// A hull of the master key and the salt from which its key follows.
#[derive(Clone)]
struct Slot {
    salt: [u8; SALT_LEN],
    wrapped: [u8; WRAP_LEN],
}

/// Why there is no new root.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum CreateError {
    /// The source of randomness failed.
    Random(getrandom::Error),
    /// A derivation or a hull failed (`SECRET_STORE_SPEC` §6.3 class 2).
    Derivation(SecretStoreError),
}

/// Why a hull does not open.
#[cfg_attr(test, derive(Debug))]
pub(crate) enum OpenError {
    /// The key does not fit the hull, or the hull was changed: the check of AES-KW fails, and
    /// nothing comes out (RFC 3394 §2.2.3.1).
    DoesNotOpen,
    /// A derivation failed (`SECRET_STORE_SPEC` §6.3 class 2).
    Failed(SecretStoreError),
}

/// Why bytes are no root file.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum RootFileError {
    /// Not exactly [`ROOT_FILE_LEN`] bytes; the number says how many there are.
    Length(usize),
    /// The first four bytes are not the magic of the root file.
    Magic,
    /// A version that this program does not read.
    Version(u8),
}

impl std::fmt::Display for RootFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length(len) => write!(f, "{len} bytes instead of {ROOT_FILE_LEN}"),
            Self::Magic => write!(f, "not a key root file"),
            Self::Version(version) => write!(
                f,
                "version {version}, this gateway reads version {ROOT_VERSION}"
            ),
        }
    }
}

impl RootFile {
    /// A new root: the master key and the salts of both hulls come from `random`, and the hulls are
    /// sealed under the approved `passphrase` and under `recovery`.
    pub(crate) fn create(
        passphrase: &ApprovedPassphrase,
        recovery: &RecoveryKey,
        random: RandomSource,
    ) -> Result<(Self, RootKey), CreateError> {
        let mut root = RootKey(Box::new(Zeroizing::new([0u8; 32])));
        let mut salts = [[0u8; SALT_LEN]; 2];
        random
            .fill(&mut root.0[..])
            .and_then(|()| random.fill(salts.as_flattened_mut()))
            .map_err(CreateError::Random)?;
        let [passphrase_salt, recovery_salt] = salts;
        let file = Self::seal(
            &root,
            passphrase.stable(),
            passphrase_salt,
            recovery,
            recovery_salt,
        )
        .map_err(CreateError::Derivation)?;
        Ok((file, root))
    }

    /// Seals `root` under `passphrase` and under `recovery`; each hull carries the salt from which
    /// its key follows.
    fn seal(
        root: &RootKey,
        passphrase: &StablePassphrase,
        passphrase_salt: [u8; SALT_LEN],
        recovery: &RecoveryKey,
        recovery_salt: [u8; SALT_LEN],
    ) -> Result<Self, SecretStoreError> {
        Ok(Self {
            by_passphrase: Slot::seal(root, passphrase_salt, |salt| {
                passphrase_kek(passphrase, salt)
            })?,
            by_recovery_key: Slot::seal(root, recovery_salt, |salt| recovery.kek(salt))?,
        })
    }

    /// The master key out of the hull of the passphrase.
    pub(crate) fn open(&self, passphrase: &StablePassphrase) -> Result<RootKey, OpenError> {
        let kek =
            passphrase_kek(passphrase, &self.by_passphrase.salt).map_err(OpenError::Failed)?;
        self.by_passphrase.open(&kek)
    }

    /// Opens the hull of the passphrase like [`open`](Self::open) and keeps the file with the key:
    /// the way to [`OpenedRootFile::with_passphrase`] and
    /// [`with_recovery_key`](OpenedRootFile::with_recovery_key).
    pub(crate) fn open_to_change(
        &self,
        passphrase: &StablePassphrase,
    ) -> Result<OpenedRootFile<'_>, OpenError> {
        Ok(OpenedRootFile {
            file: self,
            root: self.open(passphrase)?,
        })
    }

    /// Opens the hull of the recovery key and keeps the file with the key: the way to
    /// [`OpenedRootFile::with_passphrase`] if the passphrase is forgotten.
    pub(crate) fn open_to_recover(
        &self,
        recovery: &RecoveryKey,
    ) -> Result<OpenedRootFile<'_>, OpenError> {
        let kek = recovery
            .kek(&self.by_recovery_key.salt)
            .map_err(OpenError::Failed)?;
        Ok(OpenedRootFile {
            file: self,
            root: self.by_recovery_key.open(&kek)?,
        })
    }

    /// Whether `other` has the same hull of the passphrase, salt and hull byte for byte: what opens
    /// the one then opens the other too. It is not secret, so the time need not be constant.
    pub(crate) fn same_passphrase_hull(&self, other: &RootFile) -> bool {
        self.by_passphrase.salt == other.by_passphrase.salt
            && self.by_passphrase.wrapped == other.by_passphrase.wrapped
    }

    /// Reads a root file. Every length and every byte gives a value and no panic; the length is
    /// checked before the magic, the magic before the version.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, RootFileError> {
        let (magic, version, file) =
            Self::split(bytes).ok_or(RootFileError::Length(bytes.len()))?;
        if *magic != ROOT_MAGIC {
            return Err(RootFileError::Magic);
        }
        if version != ROOT_VERSION {
            return Err(RootFileError::Version(version));
        }
        Ok(file)
    }

    /// Splits exactly [`ROOT_FILE_LEN`] bytes into magic, version and hulls; any other length is
    /// `None`.
    fn split(bytes: &[u8]) -> Option<(&[u8; 4], u8, Self)> {
        let (magic, rest) = bytes.split_first_chunk::<4>()?;
        let (&version, rest) = rest.split_first()?;
        let (by_passphrase, rest) = Slot::split(rest)?;
        let (by_recovery_key, rest) = Slot::split(rest)?;
        rest.is_empty().then_some((
            magic,
            version,
            Self {
                by_passphrase,
                by_recovery_key,
            },
        ))
    }

    /// The bytes of the file: magic, version, then for each hull its salt and the hull.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        [
            &ROOT_MAGIC[..],
            &[ROOT_VERSION],
            &self.by_passphrase.salt,
            &self.by_passphrase.wrapped,
            &self.by_recovery_key.salt,
            &self.by_recovery_key.wrapped,
        ]
        .concat()
    }

    /// Fixture access: a root file for cells that open no hull: salts and hulls are zero, and a key
    /// passes the check of AES-KW on them only with the probability 2^-64.
    #[cfg(test)]
    pub(crate) fn unopenable_for_test() -> Self {
        let slot = || Slot {
            salt: [0u8; SALT_LEN],
            wrapped: [0u8; WRAP_LEN],
        };
        Self {
            by_passphrase: slot(),
            by_recovery_key: slot(),
        }
    }
}

/// A root file with its opened master key. Only [`RootFile::open_to_change`] and
/// [`RootFile::open_to_recover`] build it, so the key always belongs to this file.
pub(crate) struct OpenedRootFile<'a> {
    file: &'a RootFile,
    root: RootKey,
}

impl OpenedRootFile<'_> {
    /// The opened master key.
    pub(crate) fn root(&self) -> &RootKey {
        &self.root
    }

    /// The root file with a new hull of the passphrase: the same master key under the approved
    /// `passphrase` and a new salt from `random`; the hull of the recovery key stays byte for byte.
    pub(crate) fn with_passphrase(
        &self,
        passphrase: &ApprovedPassphrase,
        random: RandomSource,
    ) -> Result<RootFile, CreateError> {
        let mut salt = [0u8; SALT_LEN];
        random.fill(&mut salt).map_err(CreateError::Random)?;
        let by_passphrase = Slot::seal(&self.root, salt, |salt| {
            passphrase_kek(passphrase.stable(), salt)
        })
        .map_err(CreateError::Derivation)?;
        let kept = &self.file.by_recovery_key;
        Ok(RootFile {
            by_passphrase,
            by_recovery_key: Slot {
                salt: kept.salt,
                wrapped: kept.wrapped,
            },
        })
    }

    /// The root file with a new hull of the recovery key: the same master key under `recovery` and
    /// a new salt from `random`; the hull of the passphrase stays byte for byte.
    pub(crate) fn with_recovery_key(
        &self,
        recovery: &RecoveryKey,
        random: RandomSource,
    ) -> Result<RootFile, CreateError> {
        let mut salt = [0u8; SALT_LEN];
        random.fill(&mut salt).map_err(CreateError::Random)?;
        let by_recovery_key = Slot::seal(&self.root, salt, |salt| recovery.kek(salt))
            .map_err(CreateError::Derivation)?;
        let kept = &self.file.by_passphrase;
        Ok(RootFile {
            by_passphrase: Slot {
                salt: kept.salt,
                wrapped: kept.wrapped,
            },
            by_recovery_key,
        })
    }
}

impl Slot {
    /// Seals `root` under the key that `kek_of` derives from `salt`; the hull keeps this salt.
    /// Afterwards the stack of the sealing is overwritten (`INVARIANTS` I-8).
    fn seal(
        root: &RootKey,
        salt: [u8; SALT_LEN],
        kek_of: impl FnOnce(&[u8; SALT_LEN]) -> Result<Kek, SecretStoreError>,
    ) -> Result<Self, SecretStoreError> {
        let kek = kek_of(&salt)?;
        let sealed = Self::wrap_root(root, salt, &kek);
        clear_stack_below(KEY_PATH_FURTHER_FRAMES);
        sealed
    }

    /// The sealing of [`seal`](Self::seal); a fn of its own, so that its frames lie below the stack
    /// pointer when the stack is overwritten.
    ///
    /// The error arm of `wrap_key` cannot be reached: aes-kw 0.3.1 checks only the lengths, and 32
    /// bytes into 40 pass. It stays against bugs of the library (`SECRET_STORE_SPEC` §6.3 class 2),
    /// since an `unwrap` is forbidden (I-4 fail-closed).
    #[inline(never)]
    fn wrap_root(
        root: &RootKey,
        salt: [u8; SALT_LEN],
        kek: &[u8; 32],
    ) -> Result<Self, SecretStoreError> {
        use aes_kw::KeyInit;

        let mut wrapped = [0u8; WRAP_LEN];
        aes_kw::KwAes256::new(kek.into())
            .wrap_key(&root.0[..], &mut wrapped)
            .map_err(|e| SecretStoreError::KeyDerivation(format!("aes-kw wrap failed: {e}")))?;
        Ok(Self { salt, wrapped })
    }

    /// The master key out of this hull with `kek`. Afterwards the stack of the opening is
    /// overwritten (`INVARIANTS` I-8).
    fn open(&self, kek: &[u8; 32]) -> Result<RootKey, OpenError> {
        let opened = self.unwrap_root(kek);
        clear_stack_below(KEY_PATH_FURTHER_FRAMES);
        opened
    }

    /// The opening of [`open`](Self::open); a fn of its own, so that its frames lie below the stack
    /// pointer when the stack is overwritten. `unwrap_key` writes into the buffer before it checks;
    /// if the check fails, the buffer is zeroed as it falls.
    ///
    /// A wrong key and a changed hull both give `IntegrityCheckFailed`. The other errors of aes-kw
    /// 0.3.1 are only about lengths, and 40 bytes into 32 pass; their arm stays against bugs of the
    /// library (`SECRET_STORE_SPEC` §6.3 class 2).
    #[inline(never)]
    fn unwrap_root(&self, kek: &[u8; 32]) -> Result<RootKey, OpenError> {
        use aes_kw::KeyInit;

        let mut root = RootKey(Box::new(Zeroizing::new([0u8; 32])));
        match aes_kw::KwAes256::new(kek.into()).unwrap_key(&self.wrapped, &mut root.0[..]) {
            Ok(_) => Ok(root),
            Err(aes_kw::Error::IntegrityCheckFailed) => Err(OpenError::DoesNotOpen),
            Err(e) => Err(OpenError::Failed(SecretStoreError::KeyDerivation(format!(
                "aes-kw unwrap failed: {e}"
            )))),
        }
    }

    /// Salt and hull from the beginning of `bytes`, and the rest; too few bytes are `None`.
    fn split(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let (salt, rest) = bytes.split_first_chunk::<SALT_LEN>()?;
        let (wrapped, rest) = rest.split_first_chunk::<WRAP_LEN>()?;
        Some((
            Self {
                salt: *salt,
                wrapped: *wrapped,
            },
            rest,
        ))
    }
}

/// The number of groups of the recovery key; each carries two bytes.
const GROUPS: usize = RECOVERY_KEY_LEN / 2;

/// The places of a group, from the highest one down.
const PLACES: [u32; 6] = [100_000, 10_000, 1_000, 100, 10, 1];

/// Each group is a multiple of this number. One wrong digit changes the group by d · 10^k, and
/// swapping two neighbours changes it by 9 · d · 10^k (0 < |d| < 10); 11 divides neither.
const GROUP_FACTOR: u32 = 11;

// The largest group, 11 · 65 535, has six places.
const _: () = assert!(GROUP_FACTOR * (u16::MAX as u32) < 10 * PLACES[0]);

/// The character between the groups.
const GROUP_SEPARATOR: u8 = b'-';

/// Length of the shown form: eight groups of six digits and seven separators.
pub(crate) const RECOVERY_KEY_SHOWN_LEN: usize = GROUPS * PLACES.len() + GROUPS - 1;

/// The recovery key: 16 bytes from randomness, shown as eight groups of six digits; group i is 11 ·
/// v, with v from the bytes 2i and 2i + 1 (big endian). It has no `Debug` and no `Clone` and is
/// zeroed when dropped. Its bytes lie on the heap: a move copies only the pointer.
pub(crate) struct RecoveryKey(Box<Zeroizing<[u8; RECOVERY_KEY_LEN]>>);

/// Why an input is no recovery key; the text never shows the input.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum RecoveryKeyError {
    /// Not eight groups separated by `-`.
    Form,
    /// The group with this number (from 1) does not have six digits or fails its check.
    Group(usize),
}

impl std::fmt::Display for RecoveryKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Form => write!(f, "expected eight groups of six digits, separated by '-'"),
            Self::Group(number) => write!(f, "group {number} fails its check"),
        }
    }
}

impl RecoveryKey {
    /// A new key from `random`.
    pub(crate) fn generate(random: RandomSource) -> Result<Self, getrandom::Error> {
        let mut key = Box::new(Zeroizing::new([0u8; RECOVERY_KEY_LEN]));
        random.fill(&mut key[..])?;
        Ok(Self(key))
    }

    /// Reads the shown form back: exactly eight groups separated by `-`, each with six digits that
    /// pass their check.
    pub(crate) fn parse(text: &[u8]) -> Result<Self, RecoveryKeyError> {
        let groups = || text.split(|&byte| byte == GROUP_SEPARATOR);
        if groups().count() != GROUPS {
            return Err(RecoveryKeyError::Form);
        }
        let mut key = Box::new(Zeroizing::new([0u8; RECOVERY_KEY_LEN]));
        for ((number, group), pair) in (1..=GROUPS).zip(groups()).zip(key.as_chunks_mut::<2>().0) {
            *pair = group_value(group)
                .ok_or(RecoveryKeyError::Group(number))?
                .to_be_bytes();
        }
        Ok(Self(key))
    }

    /// The shown form: eight groups of six digits separated by `-`, in a buffer of exactly this
    /// length that never grows.
    pub(crate) fn shown(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_KEY_SHOWN_LEN));
        for (index, pair) in self.0.as_chunks::<2>().0.iter().enumerate() {
            if index > 0 {
                text.push(char::from(GROUP_SEPARATOR));
            }
            let group = GROUP_FACTOR * u32::from(u16::from_be_bytes(*pair));
            for place in PLACES {
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "group / place % 10 <= 9: b'0' + 9 = b'9'"
                )]
                let digit = b'0' + (group / place % 10) as u8;
                text.push(char::from(digit));
            }
        }
        text
    }

    /// Whether `other` is the same key; all bytes are compared.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        crate::audit::ct_eq(&self.0[..], &other.0[..])
    }

    /// The key of the hull of the recovery key: HKDF-SHA256 (RFC 5869) with `salt` as the salt, the
    /// recovery key as the input and [`RECOVERY_KEK_DOMAIN`] as the context. Afterwards the stack
    /// of the derivation is overwritten (`INVARIANTS` I-8).
    fn kek(&self, salt: &[u8; SALT_LEN]) -> Result<Kek, SecretStoreError> {
        let kek = self.derive_kek(salt);
        clear_stack_below(KEY_PATH_FURTHER_FRAMES);
        kek
    }

    /// The derivation of [`kek`](Self::kek); a fn of its own, so that its frames lie below the
    /// stack pointer when the stack is overwritten.
    ///
    /// The error arm cannot be reached: HKDF-Expand gives up to 255 · 32 bytes, and these are 32.
    /// It stays against bugs of the library (`SECRET_STORE_SPEC` §6.3 class 2).
    #[inline(never)]
    fn derive_kek(&self, salt: &[u8; SALT_LEN]) -> Result<Kek, SecretStoreError> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let mut kek = Box::new(Zeroizing::new([0u8; 32]));
        Hkdf::<Sha256>::new(Some(&salt[..]), &self.0[..])
            .expand(RECOVERY_KEK_DOMAIN, &mut kek[..])
            .map_err(|e| SecretStoreError::KeyDerivation(format!("hkdf expand failed: {e}")))?;
        Ok(kek)
    }
}

/// The value v of a group: six digits, a multiple of 11, and below 2^16 after dividing by 11;
/// otherwise `None`.
fn group_value(group: &[u8]) -> Option<u16> {
    let digits: &[u8; PLACES.len()] = group.try_into().ok()?;
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "six digits ([u8; 6]): number <= 999 999; digit >= b'0' after is_ascii_digit"
    )]
    let number = digits.iter().try_fold(0u32, |number, &digit| {
        digit
            .is_ascii_digit()
            .then(|| 10 * number + u32::from(digit - b'0'))
    })?;
    if number % GROUP_FACTOR != 0 {
        return None;
    }
    u16::try_from(number / GROUP_FACTOR).ok()
}

#[cfg(test)]
#[path = "key_root_tests.rs"]
mod tests;
