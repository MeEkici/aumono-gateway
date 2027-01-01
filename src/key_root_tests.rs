//! The tests of `key_root`, included via `#[path]` in `key_root.rs` (`mod tests`; `super::` =
//! `key_root`).

use super::*;
use crate::release::{hex_decode, hex_encode};
use crate::secret_store::stabilize_passphrase;
use crate::test_support::{stack_left_by, StackLeft};

/// Passphrase and salt of the external oracles.
const ORACLE_PASS: &[u8] = b"aumono-gateway-kdf-oracle-2026";
const ORACLE_SALT: [u8; SALT_LEN] = [0x42; SALT_LEN];

/// The key of the hull of the passphrase from `ORACLE_PASS` and `ORACLE_SALT`, by the external
/// oracle: Argon2id of libsodium (pynacl `crypto_pwhash_alg`, `ALG_ARGON2ID13`).
const ORACLE_KEK_P: &str = "c4c7d5c7db430d534c2c35039195391717413691573b713157df7109d5e5db3f";

/// The shown form of [`recovery_fixture`], by the external oracle (Python).
const ORACLE_SHOWN: &str = "045243-050897-056551-062205-067859-073513-079167-084821";

/// The stable form of an ASCII passphrase. The oracles compute over the raw bytes; that is right
/// because an ASCII passphrase is its own stable form.
fn stable(passphrase: &[u8]) -> StablePassphrase {
    let stable = stabilize_passphrase(passphrase).expect("the passphrase passes every rule");
    assert_eq!(
        stable.as_bytes(),
        passphrase,
        "FIXTURE: an ASCII passphrase is its own stable form"
    );
    stable
}

/// The approved form of an ASCII passphrase ([`stable`]): only it seals a new hull of the
/// passphrase.
fn approved(passphrase: &[u8]) -> ApprovedPassphrase {
    crate::passphrase::approve(stable(passphrase))
        .expect("FIXTURE: the passphrase passes the check of a new one")
}

/// A master key from fixed bytes.
fn root_from(bytes: [u8; 32]) -> RootKey {
    RootKey(Box::new(Zeroizing::new(bytes)))
}

/// 32 bytes from hex.
fn bytes32(hex: &str) -> [u8; 32] {
    hex_decode(hex).expect("Hex").try_into().expect("32 Bytes")
}

/// A recovery key from fixed bytes.
fn recovery_from(bytes: [u8; RECOVERY_KEY_LEN]) -> RecoveryKey {
    RecoveryKey(Box::new(Zeroizing::new(bytes)))
}

/// The recovery key of the cells: the bytes 0x10 to 0x1f.
fn recovery_fixture() -> RecoveryKey {
    recovery_from(core::array::from_fn(|i| 0x10 + i as u8))
}

/// The three keys of a master key: secret store, audit chain, kill switch.
fn keys_of(root: &RootKey) -> [[u8; 32]; 3] {
    [
        *root.store_key().expect("store key").bytes(),
        *root.audit_hmac().expect("Audit-HMAC"),
        *root.ks_signing().expect("kill switch"),
    ]
}

/// The keys against external oracles and not against own output: the key of the hull of the
/// passphrase by libsodium (pynacl), HKDF-Expand by hand after RFC 5869 §2.3 (Python `hmac` and
/// `hashlib`, checked with openssl `mac HMAC`), the verifying key by pynacl and openssl (SPKI).
/// None of it uses the crates `argon2` or `hkdf`.
/// Fixture trap: the master key of the cell has the same bytes as the key of the hull; the oracle
/// computed the three keys as HKDF-Expand over exactly these 32 bytes.
/// ⛔ If this cell fails, NEVER adapt the values: secret store, audit chain and signature of the
/// kill switch of every installation hang on this derivation. A change needs a migration design and
/// new values from an external oracle.
#[test]
fn the_keys_match_the_external_oracle() {
    let kek = passphrase_kek(&stable(ORACLE_PASS), &ORACLE_SALT).expect("Argon2id");
    assert_eq!(
        hex_encode(&kek[..]),
        ORACLE_KEK_P,
        "key of the hull of the passphrase (Argon2id)"
    );
    let root = root_from(bytes32(ORACLE_KEK_P));
    let [store, audit_hmac, ks_signing] = keys_of(&root);
    assert_eq!(
        hex_encode(&store),
        "252c9e33d518605e98724d3ee26f80879459530ccdcf1702f6319607a04a157a",
        "store key (DOMAIN_STRING)"
    );
    assert_eq!(
        hex_encode(&audit_hmac),
        "740365e57d869bdac0348a0b69d0a037012a09fc85a0797c7ca6d64fe370b410",
        "Audit-HMAC (AUDIT_HMAC_DOMAIN)"
    );
    assert_eq!(
        hex_encode(&ks_signing),
        "8c325fc8165d9d92cecd1fa697a3c9b3f8709128afa7b9bc9394f85889ffdf78",
        "kill switch (KS_SIGNING_DOMAIN)"
    );
    let vk = ed25519_dalek::SigningKey::from_bytes(&ks_signing).verifying_key();
    assert_eq!(
        hex_encode(vk.as_bytes()),
        "790f58d0c1290d4de8549d8c3eeb91faa60fb20ab3da6cb356c997ce2ad2795b",
        "signing key -> verifying key"
    );
    let both = root.audit_and_ks_keys().expect("both keys");
    assert_eq!(
        *both.audit_hmac, audit_hmac,
        "audit_and_ks_keys: Audit-HMAC"
    );
    assert_eq!(
        *both.ks_signing, ks_signing,
        "audit_and_ks_keys: kill switch"
    );
}

/// Each key has its own domain, and all follow the master key: one master key gives three different
/// keys, and one that differs in its last byte gives three others. The key of the hull of the
/// passphrase follows the salt. A derivation that gives fixed values would pass the comparison with
/// the oracle alone.
#[test]
fn each_key_has_its_own_domain_and_follows_the_master_key() {
    let mut other_root = bytes32(ORACLE_KEK_P);
    other_root[31] ^= 1;
    let one = keys_of(&root_from(bytes32(ORACLE_KEK_P)));
    let other = keys_of(&root_from(other_root));
    assert_ne!(one[0], one[1], "store and audit HMAC");
    assert_ne!(one[0], one[2], "store and kill switch");
    assert_ne!(one[1], one[2], "audit HMAC and kill switch");
    for (i, name) in ["store", "Audit-HMAC", "kill switch"]
        .into_iter()
        .enumerate()
    {
        assert_ne!(one[i], other[i], "{name} follows the master key");
    }
    let mut other_salt = ORACLE_SALT;
    other_salt[SALT_LEN - 1] ^= 1;
    let pass = stable(ORACLE_PASS);
    assert_ne!(
        *passphrase_kek(&pass, &ORACLE_SALT).expect("Argon2id"),
        *passphrase_kek(&pass, &other_salt).expect("Argon2id"),
        "the key of the hull follows the salt"
    );
}

/// The key of a store file against an external oracle and not against own output: HKDF-SHA256 by
/// hand after RFC 5869 (Python `hmac` and `hashlib`, checked with the HKDF of `cryptography`), not
/// the crate `hkdf`. There are two salts for one key of the secret store, so a derivation that
/// leaves out the salt does not pass.
/// ⛔ If this cell fails, NEVER adapt the values: every store file hangs on this derivation. A
/// change needs a migration design and new values from an external oracle.
#[test]
fn the_file_key_matches_the_external_oracle() {
    let store = StoreKey::for_test([0x5a; 32]);
    for (salt_hex, expected) in [
        (
            "101112131415161718191a1b1c1d1e1f",
            "08d9246f1a7eb58e35a9d7219a86ebedad9e8ae53f0cb397ba04b90a97a92df6",
        ),
        (
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "8ed017957daef972eaf20962d82e40925d17edf0bb9806bf476e6260acb12e79",
        ),
    ] {
        let salt: [u8; FILE_SALT_LEN] = hex_decode(salt_hex)
            .expect("Hex")
            .try_into()
            .expect("16 Bytes");
        let key = store.file_key(&salt).expect("key of the file");
        assert_eq!(hex_encode(key.bytes()), expected, "Salt {salt_hex}");
    }
}

/// RFC 5869 Appendix A.1 (SHA-256): the expansion against the standard itself, in case oracle and
/// crate have the same mistake. The RFC gives 42 bytes, and `expand_into` writes 32: HKDF-Expand
/// works block by block, so the first 32 bytes are the same.
/// ⛔ The vectors are a quote from the standard: NEVER adapt them.
#[test]
fn the_expansion_matches_rfc_5869_case_1() {
    let prk = bytes32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").expect("Hex");
    let mut okm = [0u8; 32];
    root_from(prk)
        .expand_into(&info, &mut okm)
        .expect("Expansion");
    assert_eq!(
        hex_encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );
}

/// The bytes of the key of the secret store keep their address when the value moves, so a lock on
/// that address holds for their whole life.
/// Fixture trap: `Box::new(key)` puts the value on the heap, surely in another place than its
/// binding; on the stack the compiler could leave it in the same place, and the cell would see
/// nothing.
#[test]
fn the_store_key_keeps_its_address_when_moved() {
    let key = root_from([1u8; 32]).store_key().expect("store key");
    let before = key.bytes().as_ptr();
    let moved = Box::new(key);
    assert_eq!(moved.bytes().as_ptr(), before);
}

/// RFC 3394 §4.6 (a KEK of 256 bits, 256 bits of data): sealing and opening a hull against the
/// standard itself; a KEK that differs in its last bit does not open it.
/// ⛔ The vectors are a quote from the standard: NEVER adapt them.
#[test]
fn aes_kw_matches_rfc_3394_4_6() {
    let kek = bytes32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let data = bytes32("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f");
    let slot =
        Slot::seal(&root_from(data), [0u8; SALT_LEN], |_| Ok(kek_holder(kek))).expect("sealing");
    assert_eq!(
        hex_encode(&slot.wrapped),
        "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
    );
    let opened = slot.open(&kek).expect("the KEK opens its hull");
    assert_eq!(**opened.0, data);
    let mut other = kek;
    other[31] ^= 1;
    assert!(matches!(slot.open(&other), Err(OpenError::DoesNotOpen)));
}

/// The whole root file against an external oracle and not against own output: AES-KW by
/// `cryptography` (OpenSSL), checked with the vector of RFC 3394; the key of the hull of the
/// recovery key as HKDF-SHA256 by hand (Python `hmac` and `hashlib`), checked with the HKDF of
/// `cryptography`; the key of the hull of the passphrase from `ORACLE_KEK_P`.
/// Fixture trap: the two salts differ, or swapping them would not show.
/// ⛔ If this cell fails, NEVER adapt the values: every root file hangs on this format. A change
/// needs a migration design and new values from an external oracle.
#[test]
fn the_root_file_matches_the_external_oracle() {
    let master: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
    let recovery = recovery_fixture();
    let recovery_salt = [0x24; SALT_LEN];
    assert_eq!(
        hex_encode(&recovery.kek(&recovery_salt).expect("HKDF")[..]),
        "87668ad5406031fc7eb4f4b824dec5249137eb83e72d42b660d2bd0da7a6ec56",
        "key of the hull of the recovery key (HKDF)"
    );
    let file = RootFile::seal(
        &root_from(master),
        &stable(ORACLE_PASS),
        ORACLE_SALT,
        &recovery,
        recovery_salt,
    )
    .expect("sealing");
    assert_eq!(
        hex_encode(&file.to_bytes()),
        concat!(
            "41474b5201",
            "42424242424242424242424242424242",
            "5f2f4182cd0265defb0b79838dd50a57cc7030262e7ab655eabcf117bfafee373a8be6bce5bb42ff",
            "24242424242424242424242424242424",
            "e438d625680901306b2876d63bd852d8344fe6cc0f43255a1bab805adf6a2c2d3e7f80e9cd3bd9e1"
        )
    );
}

/// The root file opens only with its passphrase: the same one gives the master key, another one
/// `DoesNotOpen`.
#[test]
fn the_root_opens_only_with_its_passphrase() {
    let pass = approved(ORACLE_PASS);
    let (file, root) =
        RootFile::create(&pass, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open(pass.stable())
        .expect("the passphrase opens its root");
    assert_eq!(*opened.0, *root.0, "the same master key");
    let other = stable(b"another-passphrase-of-the-cell");
    assert!(matches!(file.open(&other), Err(OpenError::DoesNotOpen)));
}

/// Only a new passphrase is checked: a root under a passphrase that this check would refuse still
/// opens with it, for reading as well as for a change.
/// Fixture trap: `seal` takes the stable form without the check, and that is how the cell gets such
/// a root.
#[test]
fn a_root_of_a_passphrase_the_check_refuses_still_opens() {
    assert!(
        crate::passphrase::approve(stable(b"manchesterunited")).is_err(),
        "FIXTURE: the check of a new one refuses the passphrase"
    );
    let weak = stable(b"manchesterunited");
    let root = root_from([3; 32]);
    let file = RootFile::seal(
        &root,
        &weak,
        [1; SALT_LEN],
        &recovery_fixture(),
        [2; SALT_LEN],
    )
    .expect("sealed");
    let opened = file.open(&weak).expect("the passphrase opens its root");
    assert_eq!(*opened.0, *root.0, "the same master key");
    let to_change = file
        .open_to_change(&weak)
        .expect("the passphrase opens for the change");
    assert_eq!(*to_change.root().0, *root.0, "the same master key");
}

/// The hull of the recovery key opens with it and gives the same master key; another key does not
/// open it.
#[test]
fn the_root_opens_with_its_recovery_key() {
    let recovery = recovery_fixture();
    let (file, root) = RootFile::create(&approved(ORACLE_PASS), &recovery, RandomSource::os())
        .expect("a new root");
    let slot = &file.by_recovery_key;
    let opened = slot
        .open(&recovery.kek(&slot.salt).expect("HKDF"))
        .expect("the key opens its hull");
    assert_eq!(*opened.0, *root.0, "the same master key");
    let other = recovery_from([0xee; RECOVERY_KEY_LEN]);
    assert!(matches!(
        slot.open(&other.kek(&slot.salt).expect("HKDF")),
        Err(OpenError::DoesNotOpen)
    ));
}

/// A new passphrase seals the same master key anew: the new one opens it, the old one no longer.
/// The hull of the recovery key (bytes 61 to 116) stays byte for byte; that of the passphrase
/// (bytes 5 to
/// 60) is new, with its salt from the source.
/// Fixture trap: the source gives only `0x5a`, a salt that `create` does not draw from the
/// randomness of the system.
#[test]
fn a_new_passphrase_rewraps_the_same_master_key_and_keeps_the_recovery_hull() {
    let old = approved(ORACLE_PASS);
    let new = approved(b"the-new-passphrase-of-the-cell");
    let (file, root) =
        RootFile::create(&old, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(old.stable())
        .expect("the old passphrase opens");
    assert_eq!(*opened.root().0, *root.0, "the same master key");
    let changed = opened
        .with_passphrase(
            &new,
            RandomSource::from_fn(|buf| {
                buf.fill(0x5a);
                Ok(())
            }),
        )
        .expect("a new hull");
    assert_eq!(
        changed.by_passphrase.salt, [0x5a; 16],
        "the salt from the source"
    );
    let reopened = changed
        .open(new.stable())
        .expect("the new passphrase opens");
    assert_eq!(*reopened.0, *root.0, "the same master key");
    assert!(
        matches!(changed.open(old.stable()), Err(OpenError::DoesNotOpen)),
        "the old passphrase no longer opens"
    );
    let (before, after) = (file.to_bytes(), changed.to_bytes());
    assert_eq!(
        after[61..],
        before[61..],
        "the hull of the recovery key stays"
    );
    assert_ne!(
        after[5..61],
        before[5..61],
        "the hull of the passphrase is new"
    );
}

/// Without randomness there is no new hull of the passphrase: `CreateError::Random` with the cause
/// from the source.
#[test]
fn a_new_passphrase_without_randomness_is_refused() {
    let old = approved(ORACLE_PASS);
    let (file, _) =
        RootFile::create(&old, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(old.stable())
        .expect("the old passphrase opens");
    let result = opened.with_passphrase(
        &approved(b"the-new-passphrase-of-the-cell"),
        RandomSource::from_fn(|_| Err(crate::test_support::random_failure())),
    );
    assert!(
        matches!(&result, Err(CreateError::Random(e)) if is_the_source_failure(e)),
        "the cause of the source"
    );
}

/// A wrong old passphrase opens nothing for a change: `DoesNotOpen`.
#[test]
fn a_wrong_passphrase_opens_nothing_to_change() {
    let (file, _) = RootFile::create(
        &approved(ORACLE_PASS),
        &recovery_fixture(),
        RandomSource::os(),
    )
    .expect("a new root");
    assert!(matches!(
        file.open_to_change(&stable(b"another-passphrase-of-the-cell")),
        Err(OpenError::DoesNotOpen)
    ));
}

/// The recovery key opens the root file and gives the same master key, which can then be sealed
/// under a new passphrase: the new one opens it, the forgotten one no longer, and the hull of the
/// recovery key (bytes 61 to 116) stays byte for byte.
#[test]
fn the_recovery_key_opens_the_master_key_and_seals_a_new_passphrase() {
    let forgotten = approved(ORACLE_PASS);
    let new = approved(b"the-new-passphrase-of-the-cell");
    let (file, root) =
        RootFile::create(&forgotten, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_recover(&recovery_fixture())
        .expect("the key opens");
    assert_eq!(*opened.root().0, *root.0, "the same master key");
    let recovered = opened
        .with_passphrase(&new, RandomSource::os())
        .expect("a new hull");
    let reopened = recovered
        .open(new.stable())
        .expect("the new passphrase opens");
    assert_eq!(*reopened.0, *root.0, "the same master key");
    assert!(
        matches!(
            recovered.open(forgotten.stable()),
            Err(OpenError::DoesNotOpen)
        ),
        "the forgotten passphrase no longer opens"
    );
    let (before, after) = (file.to_bytes(), recovered.to_bytes());
    assert_eq!(
        after[61..],
        before[61..],
        "the hull of the recovery key stays"
    );
}

/// Another recovery key opens nothing: `DoesNotOpen`.
#[test]
fn another_recovery_key_opens_nothing() {
    let (file, _) = RootFile::create(
        &approved(ORACLE_PASS),
        &recovery_fixture(),
        RandomSource::os(),
    )
    .expect("a new root");
    let other = recovery_from([0xee; RECOVERY_KEY_LEN]);
    assert!(matches!(
        file.open_to_recover(&other),
        Err(OpenError::DoesNotOpen)
    ));
}

/// A new recovery key seals the same master key anew: the new one opens it, the old one no longer.
/// The hull of the passphrase (bytes 5 to 60) stays byte for byte and still opens; that of the
/// recovery key (bytes 61 to 116) is new, with its salt from the source.
/// Fixture trap: the source gives only `0x5a`, a salt that `create` does not draw from the
/// randomness of the system.
#[test]
fn a_new_recovery_key_reseals_the_same_master_key_and_keeps_the_passphrase_hull() {
    let pass = approved(ORACLE_PASS);
    let new = recovery_from([0xee; RECOVERY_KEY_LEN]);
    let (file, root) =
        RootFile::create(&pass, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(pass.stable())
        .expect("the passphrase opens");
    let replaced = opened
        .with_recovery_key(
            &new,
            RandomSource::from_fn(|buf| {
                buf.fill(0x5a);
                Ok(())
            }),
        )
        .expect("a new hull");
    assert_eq!(
        replaced.by_recovery_key.salt, [0x5a; 16],
        "the salt from the source"
    );
    let reopened = replaced.open_to_recover(&new).expect("the new key opens");
    assert_eq!(*reopened.root().0, *root.0, "the same master key");
    assert!(
        matches!(
            replaced.open_to_recover(&recovery_fixture()),
            Err(OpenError::DoesNotOpen)
        ),
        "the old key no longer opens"
    );
    let by_pass = replaced
        .open(pass.stable())
        .expect("the passphrase still opens");
    assert_eq!(*by_pass.0, *root.0, "the same master key");
    let (before, after) = (file.to_bytes(), replaced.to_bytes());
    assert_eq!(
        after[5..61],
        before[5..61],
        "the hull of the passphrase stays"
    );
    assert_ne!(after[61..], before[61..], "the hull of the key is new");
}

/// Without randomness there is no new hull of the recovery key: `CreateError::Random` with the
/// cause from the source.
#[test]
fn a_new_recovery_key_without_randomness_is_refused() {
    let pass = approved(ORACLE_PASS);
    let (file, _) =
        RootFile::create(&pass, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(pass.stable())
        .expect("the passphrase opens");
    let result = opened.with_recovery_key(
        &recovery_from([0xee; RECOVERY_KEY_LEN]),
        RandomSource::from_fn(|_| Err(crate::test_support::random_failure())),
    );
    assert!(
        matches!(&result, Err(CreateError::Random(e)) if is_the_source_failure(e)),
        "the cause of the source"
    );
}

/// `same_passphrase_hull` compares salt and hull of the passphrase and not those of the recovery
/// key: a flipped byte at the beginning or the end of the former shows, one in the latter does not.
/// The file: 4 bytes of magic, 1 of version, then for each hull 16 of salt and 40 of the hull.
#[test]
fn same_passphrase_hull_compares_the_salt_and_the_hull_of_the_passphrase() {
    let (file, _) = RootFile::create(
        &approved(ORACLE_PASS),
        &recovery_fixture(),
        RandomSource::os(),
    )
    .expect("a new root");
    let bytes = file.to_bytes();
    let flipped = |at: usize| {
        let mut altered = bytes.clone();
        altered[at] ^= 1;
        RootFile::parse(&altered).expect("the length stays")
    };
    assert!(
        file.same_passphrase_hull(&RootFile::parse(&bytes).expect("parses")),
        "the same file"
    );
    for at in [5, 20, 21, 60] {
        assert!(!file.same_passphrase_hull(&flipped(at)), "Byte {at}");
    }
    for at in [61, 76, 77, 116] {
        assert!(file.same_passphrase_hull(&flipped(at)), "Byte {at}");
    }
}

/// Every single flipped byte of the root file is found: in magic and version when reading, in salt
/// and hull of the passphrase when opening with it, in salt and hull of the recovery key when
/// opening with that. A changed hull of the recovery key leaves the one of the passphrase
/// untouched.
/// At the hull of the passphrase the cell opens with the key derived in advance, to save an Argon2
/// for each byte; only at the salt every byte needs one.
#[test]
fn every_altered_byte_of_the_root_file_is_refused() {
    let pass = stable(ORACLE_PASS);
    let recovery = recovery_fixture();
    let recovery_salt = [0x24; SALT_LEN];
    let master: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
    let bytes = RootFile::seal(
        &root_from(master),
        &pass,
        ORACLE_SALT,
        &recovery,
        recovery_salt,
    )
    .expect("sealing")
    .to_bytes();
    let kek_p = passphrase_kek(&pass, &ORACLE_SALT).expect("Argon2id");
    let altered = |index: usize| {
        let mut altered = bytes.clone();
        altered[index] ^= 0x01;
        altered
    };
    for index in 0..4 {
        assert_eq!(
            RootFile::parse(&altered(index)).err(),
            Some(RootFileError::Magic),
            "magic, byte {index}"
        );
    }
    assert_eq!(
        RootFile::parse(&altered(4)).err(),
        Some(RootFileError::Version(0)),
        "version"
    );
    for index in 5..21 {
        let file = RootFile::parse(&altered(index)).expect("readable");
        assert!(
            matches!(file.open(&pass), Err(OpenError::DoesNotOpen)),
            "salt of the hull of the passphrase, byte {index}"
        );
    }
    for index in 21..61 {
        let file = RootFile::parse(&altered(index)).expect("readable");
        assert!(
            matches!(file.by_passphrase.open(&kek_p), Err(OpenError::DoesNotOpen)),
            "hull of the passphrase, byte {index}"
        );
    }
    for index in 61..77 {
        let file = RootFile::parse(&altered(index)).expect("readable");
        assert!(
            matches!(file.open_to_recover(&recovery), Err(OpenError::DoesNotOpen)),
            "salt of the hull of the key, byte {index}"
        );
    }
    for index in 77..ROOT_FILE_LEN {
        let file = RootFile::parse(&altered(index)).expect("readable");
        assert!(
            matches!(file.open_to_recover(&recovery), Err(OpenError::DoesNotOpen)),
            "hull of the key, byte {index}"
        );
    }
    let file = RootFile::parse(&altered(100)).expect("readable");
    let opened = file
        .open(&pass)
        .expect("the hull of the passphrase stays untouched");
    assert_eq!(**opened.0, master);
}

/// Only exactly 117 bytes with the magic and version 1 are a root file: any other length up to 234
/// is `Length`, any other magic `Magic`, any other version `Version`. Of two faults the length
/// comes before the magic, and the magic before the version.
#[test]
fn a_root_file_of_wrong_length_magic_or_version_is_refused() {
    let valid = RootFile::unopenable_for_test().to_bytes();
    for len in 0..=2 * ROOT_FILE_LEN {
        let mut bytes = valid.clone();
        bytes.resize(len, 0);
        let refused = RootFile::parse(&bytes).err();
        if len == ROOT_FILE_LEN {
            assert_eq!(refused, None, "117 Bytes");
        } else {
            assert_eq!(refused, Some(RootFileError::Length(len)), "{len} Bytes");
        }
    }
    for index in 0..4 {
        for value in 0..=u8::MAX {
            let mut bytes = valid.clone();
            if bytes[index] == value {
                continue;
            }
            bytes[index] = value;
            assert_eq!(
                RootFile::parse(&bytes).err(),
                Some(RootFileError::Magic),
                "magic, byte {index} = {value}"
            );
        }
    }
    for version in 0..=u8::MAX {
        let mut bytes = valid.clone();
        bytes[4] = version;
        let expected = (version != ROOT_VERSION).then_some(RootFileError::Version(version));
        assert_eq!(RootFile::parse(&bytes).err(), expected, "version {version}");
    }
    let mut both = valid.clone();
    both[0] = b'X';
    both.pop();
    assert_eq!(
        RootFile::parse(&both).err(),
        Some(RootFileError::Length(ROOT_FILE_LEN - 1)),
        "length before magic"
    );
    let mut both = valid.clone();
    both[0] = b'X';
    both[4] = 2;
    assert_eq!(
        RootFile::parse(&both).err(),
        Some(RootFileError::Magic),
        "magic before version"
    );
}

/// The form of the file: magic, version, then for each hull its salt and the hull, in this order;
/// reading gives each field back.
/// Fixture trap: the four values differ, or swapping two fields would not show.
#[test]
fn the_root_file_keeps_its_layout() {
    let file = RootFile {
        by_passphrase: Slot {
            salt: [1; SALT_LEN],
            wrapped: [2; WRAP_LEN],
        },
        by_recovery_key: Slot {
            salt: [3; SALT_LEN],
            wrapped: [4; WRAP_LEN],
        },
    };
    let bytes = file.to_bytes();
    let mut expected = b"AGKR\x01".to_vec();
    expected.extend([1; SALT_LEN]);
    expected.extend([2; WRAP_LEN]);
    expected.extend([3; SALT_LEN]);
    expected.extend([4; WRAP_LEN]);
    assert_eq!(bytes, expected);
    let read = RootFile::parse(&bytes).expect("readable");
    assert_eq!(read.by_passphrase.salt, [1; SALT_LEN]);
    assert_eq!(read.by_passphrase.wrapped, [2; WRAP_LEN]);
    assert_eq!(read.by_recovery_key.salt, [3; SALT_LEN]);
    assert_eq!(read.by_recovery_key.wrapped, [4; WRAP_LEN]);
}

/// Whether `error` is the cause that `crate::test_support::random_failure` gives.
fn is_the_source_failure(error: &getrandom::Error) -> bool {
    *error == crate::test_support::random_failure()
}

/// Without randomness there is no new root: `CreateError::Random` with the cause from the source.
#[test]
fn a_new_root_without_randomness_is_refused() {
    let result = RootFile::create(
        &approved(ORACLE_PASS),
        &recovery_fixture(),
        crate::test_support::failing_random(),
    );
    assert!(
        matches!(&result, Err(CreateError::Random(e)) if is_the_source_failure(e)),
        "the cause of the source"
    );
}

/// If the source gives the master key but not the salts, there is no new root either:
/// `CreateError::Random` with the cause from the source.
/// Fixture trap: the source counts its calls and gives only at the first one, which draws the
/// master key.
#[test]
fn a_new_root_without_randomness_for_its_salts_is_refused() {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CALLS: AtomicU8 = AtomicU8::new(0);
    CALLS.store(0, Ordering::Relaxed);
    let first_only = RandomSource::from_fn(|buf| {
        if CALLS.fetch_add(1, Ordering::Relaxed) > 0 {
            return Err(crate::test_support::random_failure());
        }
        buf.fill(7);
        Ok(())
    });
    let result = RootFile::create(&approved(ORACLE_PASS), &recovery_fixture(), first_only);
    assert!(
        matches!(&result, Err(CreateError::Random(e)) if is_the_source_failure(e)),
        "the cause of the source"
    );
    assert_eq!(
        CALLS.load(Ordering::Relaxed),
        2,
        "FIXTURE: the second draw took place"
    );
}

/// Every byte of the memory of the derivation is zero when it goes back to the allocator; the
/// computation itself ran and matches the oracle.
#[test]
fn a_kek_gives_its_matrix_back_zeroed() {
    let passphrase = stable(ORACLE_PASS);
    let matrix_bytes = ARGON2_M_COST as usize * argon2::Block::SIZE;
    let check = crate::test_support::FreedBlockCheck::start(matrix_bytes);
    let kek = passphrase_kek(&passphrase, &ORACLE_SALT).expect("Argon2id");
    let nonzero = check.finish();
    assert_eq!(hex_encode(&kek[..]), ORACLE_KEK_P, "the computation");
    assert_eq!(nonzero, Some(0), "bytes that are not zero when freed");
}

/// The master key of the cells about the stack; it differs from `ORACLE_KEK_P`.
fn stack_root() -> [u8; 32] {
    core::array::from_fn(|i| 0xC0 ^ i as u8)
}

/// The key of a hull, as `Slot::seal` takes it.
fn kek_holder(bytes: [u8; 32]) -> Kek {
    Box::new(Zeroizing::new(bytes))
}

/// Whether any piece of eight bytes of `key`, from whatever place in it, lies on the stack that was
/// read.
fn any_piece_left(left: &StackLeft, key: &[u8]) -> bool {
    key.windows(8).any(|piece| left.holds(piece))
}

/// Runs `work` on the stack that is read and keeps the result outside, so that no `Drop` runs there
/// after the work and overwrites remains by chance.
fn left_after<T: Send>(work: impl FnOnce() -> T + Send) -> (StackLeft, T) {
    let mut kept = None;
    let left = stack_left_by(|| kept = Some(work()));
    (left, kept.expect("the work ran"))
}

/// After the derivation no piece of the key lies on the stack it used.
#[test]
fn a_kek_leaves_no_part_of_itself_on_the_stack() {
    let passphrase = stable(ORACLE_PASS);
    let (left, kek) = left_after(|| passphrase_kek(&passphrase, &ORACLE_SALT));
    assert!(kek.is_ok());
    assert!(!any_piece_left(&left, &bytes32(ORACLE_KEK_P)));
}

/// After a hull is opened, none of its secrets lies on the stack.
#[test]
fn opening_a_hull_leaves_no_key_on_the_stack() {
    let (root, kek) = (stack_root(), bytes32(ORACLE_KEK_P));
    let slot = Slot::seal(&root_from(root), ORACLE_SALT, |_| Ok(kek_holder(kek))).expect("hull");
    let (left, opened) = left_after(|| slot.open(&kek));
    assert!(opened.is_ok());
    assert!(!any_piece_left(&left, &root), "master key");
    assert!(!any_piece_left(&left, &kek), "key of the hull");
}

/// After a hull is sealed, none of its secrets lies on the stack.
#[test]
fn sealing_a_hull_leaves_no_key_on_the_stack() {
    let (root_bytes, kek) = (stack_root(), bytes32(ORACLE_KEK_P));
    let root = root_from(root_bytes);
    let (root_ref, taken) = (&root, kek_holder(kek));
    let (left, sealed) = left_after(move || Slot::seal(root_ref, ORACLE_SALT, |_| Ok(taken)));
    assert!(sealed.is_ok());
    assert!(!any_piece_left(&left, &root_bytes), "master key");
    assert!(!any_piece_left(&left, &kek), "key of the hull");
}

/// A key that the hull refuses does not stay on the stack either.
#[test]
fn a_refused_key_leaves_no_part_of_itself_on_the_stack() {
    let (root, kek) = (stack_root(), bytes32(ORACLE_KEK_P));
    let slot = Slot::seal(&root_from(root), ORACLE_SALT, |_| Ok(kek_holder(kek))).expect("hull");
    let mut wrong = kek;
    wrong[0] ^= 1;
    let (left, refused) = left_after(|| slot.open(&wrong));
    assert!(matches!(refused, Err(OpenError::DoesNotOpen)));
    assert!(!any_piece_left(&left, &wrong));
}

/// The whole of `open` leaves neither the master key nor the key of the hull on the stack.
#[test]
fn opening_the_root_file_leaves_no_key_on_the_stack() {
    let pass = approved(ORACLE_PASS);
    let (file, root) =
        RootFile::create(&pass, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let kek = passphrase_kek(pass.stable(), &file.by_passphrase.salt).expect("Argon2id");
    let (left, opened) = left_after(|| file.open(pass.stable()));
    assert!(opened.is_ok());
    assert!(!any_piece_left(&left, &root.0[..]), "master key");
    assert!(!any_piece_left(&left, &kek[..]), "key of the hull");
}

/// The whole of `open_to_recover` leaves none of its three keys on the stack.
#[test]
fn recovering_the_root_file_leaves_no_key_on_the_stack() {
    let recovery = recovery_fixture();
    let (file, root) = RootFile::create(&approved(ORACLE_PASS), &recovery, RandomSource::os())
        .expect("a new root");
    let kek = recovery.kek(&file.by_recovery_key.salt).expect("HKDF");
    let (left, opened) = left_after(|| file.open_to_recover(&recovery));
    assert!(opened.is_ok());
    assert!(!any_piece_left(&left, &root.0[..]), "master key");
    assert!(!any_piece_left(&left, &kek[..]), "key of the hull");
    assert!(!any_piece_left(&left, &recovery.0[..]), "recovery key");
}

/// The whole of `create` leaves neither the new master key nor the key of either hull nor the
/// recovery key on the stack.
/// Fixture trap: the source counts over all calls, since the salts may lie on the stack and must
/// not share bytes with the master key. The second hull overwrites the stack of the first, so only
/// the keys of the last one show whether the stack is overwritten on purpose.
#[test]
fn creating_a_root_file_leaves_no_key_on_the_stack() {
    use std::sync::atomic::{AtomicU8, Ordering};
    static NEXT: AtomicU8 = AtomicU8::new(0);
    let source = RandomSource::from_fn(|buf| {
        for byte in buf {
            *byte = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    let pass = approved(ORACLE_PASS);
    let recovery = recovery_fixture();
    let root: [u8; 32] = core::array::from_fn(|i| i as u8);
    let passphrase_salt: [u8; SALT_LEN] = core::array::from_fn(|i| 32 + i as u8);
    let recovery_salt: [u8; SALT_LEN] = core::array::from_fn(|i| 48 + i as u8);
    let by_passphrase = passphrase_kek(pass.stable(), &passphrase_salt).expect("Argon2id");
    let by_recovery = recovery.kek(&recovery_salt).expect("HKDF");
    let (left, created) = left_after(|| RootFile::create(&pass, &recovery, source));
    let (file, made) = created.expect("a new root");
    assert_eq!(**made.0, root, "FIXTURE: the master key of the source");
    assert_eq!(
        file.by_passphrase.salt, passphrase_salt,
        "FIXTURE: the first salt"
    );
    assert_eq!(
        file.by_recovery_key.salt, recovery_salt,
        "FIXTURE: the second salt"
    );
    assert!(!any_piece_left(&left, &root), "master key");
    assert!(
        !any_piece_left(&left, &by_passphrase[..]),
        "key of the hull of the passphrase"
    );
    assert!(
        !any_piece_left(&left, &by_recovery[..]),
        "key of the hull of the recovery key"
    );
    assert!(!any_piece_left(&left, &recovery.0[..]), "recovery key");
}

/// Changing the passphrase leaves neither the master key nor the key of the new hull on the stack.
/// Fixture trap: the source gives only `0x5a`, the salt of the new hull.
#[test]
fn changing_the_passphrase_leaves_no_key_on_the_stack() {
    let old = approved(ORACLE_PASS);
    let new = approved(b"the-new-passphrase-of-the-cell");
    let (file, root) =
        RootFile::create(&old, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(old.stable())
        .expect("the old passphrase opens");
    let kek = passphrase_kek(new.stable(), &[0x5a; SALT_LEN]).expect("Argon2id");
    let source = RandomSource::from_fn(|buf| {
        buf.fill(0x5a);
        Ok(())
    });
    let (left, changed) = left_after(|| opened.with_passphrase(&new, source));
    assert!(changed.is_ok());
    assert!(!any_piece_left(&left, &root.0[..]), "master key");
    assert!(!any_piece_left(&left, &kek[..]), "key of the hull");
}

/// A source that counts up from `0x90`, for the 16 bytes of a recovery key; no key of the other
/// cells equals what it gives.
fn rising_source() -> RandomSource {
    RandomSource::from_fn(|buf| {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = 0x90 + i as u8;
        }
        Ok(())
    })
}

/// Replacing the recovery key leaves neither the master key nor the new recovery key nor the key of
/// the new hull on the stack.
/// Fixture trap: the source gives only `0x5a`, the salt of the new hull.
#[test]
fn replacing_the_recovery_key_leaves_no_key_on_the_stack() {
    let pass = approved(ORACLE_PASS);
    let (file, root) =
        RootFile::create(&pass, &recovery_fixture(), RandomSource::os()).expect("a new root");
    let opened = file
        .open_to_change(pass.stable())
        .expect("the passphrase opens");
    let new = RecoveryKey::generate(rising_source()).expect("a new key");
    let kek = new.kek(&[0x5a; SALT_LEN]).expect("HKDF");
    let source = RandomSource::from_fn(|buf| {
        buf.fill(0x5a);
        Ok(())
    });
    let (left, replaced) = left_after(|| opened.with_recovery_key(&new, source));
    assert!(replaced.is_ok());
    assert!(!any_piece_left(&left, &root.0[..]), "master key");
    assert!(!any_piece_left(&left, &kek[..]), "key of the hull");
    assert!(!any_piece_left(&left, &new.0[..]), "recovery key");
}

/// After the derivation from the recovery key neither it nor the key of the hull is on the stack.
#[test]
fn a_recovery_kek_leaves_no_part_of_itself_on_the_stack() {
    let recovery = recovery_fixture();
    let kek = recovery.kek(&ORACLE_SALT).expect("HKDF");
    let (left, derived) = left_after(|| recovery.kek(&ORACLE_SALT));
    assert!(derived.is_ok());
    assert!(!any_piece_left(&left, &kek[..]), "key of the hull");
    assert!(!any_piece_left(&left, &recovery.0[..]), "recovery key");
}

/// Reading the shown form leaves no piece of the recovery key on the stack.
#[test]
fn reading_a_recovery_key_leaves_no_part_of_it_on_the_stack() {
    let recovery = recovery_fixture();
    let shown = recovery.shown();
    let (left, read) = left_after(|| RecoveryKey::parse(shown.as_bytes()));
    assert!(read.is_ok());
    assert!(!any_piece_left(&left, &recovery.0[..]));
}

/// Making a new recovery key leaves no piece of it on the stack.
#[test]
fn a_new_recovery_key_leaves_no_part_of_it_on_the_stack() {
    let expected: [u8; RECOVERY_KEY_LEN] = core::array::from_fn(|i| 0x90 + i as u8);
    let (left, made) = left_after(|| RecoveryKey::generate(rising_source()));
    let made = made.expect("a new key");
    assert_eq!(made.0[..], expected, "FIXTURE: the key of the source");
    assert!(!any_piece_left(&left, &expected));
}

/// Deriving from the master key leaves neither it nor its block combined with ipad or opad on the
/// stack.
#[test]
fn expanding_the_root_leaves_no_key_on_the_stack() {
    let root_bytes = stack_root();
    let root = root_from(root_bytes);
    let mut out = Zeroizing::new([0u8; 32]);
    let (left, expanded) = left_after(|| root.expand_into(AUDIT_HMAC_DOMAIN, &mut out));
    assert!(expanded.is_ok());
    let with_pad = |pad: u8| -> [u8; 32] { core::array::from_fn(|i| root_bytes[i] ^ pad) };
    assert!(!any_piece_left(&left, &root_bytes), "master key");
    assert!(!any_piece_left(&left, &with_pad(0x36)), "ipad");
    assert!(!any_piece_left(&left, &with_pad(0x5c)), "opad");
}

/// Every key path overwrites its whole span, also one that fails: only the overwriting reaches that
/// deep, not the work itself.
#[test]
fn every_key_path_overwrites_its_whole_span() {
    let cleared = KEY_PATH_FRAME * (KEY_PATH_FURTHER_FRAMES + 1);
    let passphrase = stable(ORACLE_PASS);
    let recovery = recovery_fixture();
    let (root, kek) = (root_from(stack_root()), bytes32(ORACLE_KEK_P));
    let slot = Slot::seal(&root, ORACLE_SALT, |_| Ok(kek_holder(kek))).expect("hull");
    let mut wrong = kek;
    wrong[0] ^= 1;
    let depths = [
        (
            "derivation",
            stack_left_by(|| assert!(passphrase_kek(&passphrase, &ORACLE_SALT).is_ok())).depth(),
        ),
        (
            "recovery key",
            stack_left_by(|| assert!(recovery.kek(&ORACLE_SALT).is_ok())).depth(),
        ),
        (
            "opening",
            stack_left_by(|| assert!(slot.open(&kek).is_ok())).depth(),
        ),
        (
            "opening with the wrong key",
            stack_left_by(|| assert!(slot.open(&wrong).is_err())).depth(),
        ),
        (
            "sealing",
            stack_left_by(|| {
                assert!(Slot::seal(&root, ORACLE_SALT, |_| Ok(kek_holder(kek))).is_ok());
            })
            .depth(),
        ),
        (
            "Expand",
            stack_left_by(|| {
                let mut out = Zeroizing::new([0u8; 32]);
                assert!(root.expand_into(AUDIT_HMAC_DOMAIN, &mut out).is_ok());
            })
            .depth(),
        ),
    ];
    let shallow: Vec<_> = depths.iter().filter(|(_, d)| *d < cleared).collect();
    assert!(shallow.is_empty(), "too shallow: {shallow:?}");
}

/// The overwriting writes its whole span and leaves no byte out: whatever a path left there, in
/// whatever form, is gone afterwards.
/// Fixture trap: if it wrote nothing at all, there would be no hole either; only the depth rules
/// that out.
#[test]
fn clearing_the_stack_leaves_no_byte_out() {
    let hole = crate::test_support::largest_hole_of(|| clear_stack_below(KEY_PATH_FURTHER_FRAMES));
    assert_eq!(hole, 0, "bytes in a row that were not written");
    let depth = stack_left_by(|| clear_stack_below(KEY_PATH_FURTHER_FRAMES)).depth();
    let cleared = KEY_PATH_FRAME * (KEY_PATH_FURTHER_FRAMES + 1);
    assert!(depth >= cleared, "depth {depth}");
}

/// Every path writes less stack than is overwritten after it. An update of a library that makes a
/// path deeper fails here; the cell speaks only for the build it runs in.
#[test]
fn the_key_paths_stay_within_the_cleared_stack() {
    let passphrase = stable(ORACLE_PASS);
    let recovery = recovery_fixture();
    let (root, kek) = (root_from(stack_root()), bytes32(ORACLE_KEK_P));
    let slot = Slot::wrap_root(&root, ORACLE_SALT, &kek).expect("hull");
    let depths = [
        (
            "derivation",
            stack_left_by(|| assert!(derive_passphrase_kek(&passphrase, &ORACLE_SALT).is_ok()))
                .depth(),
        ),
        (
            "recovery key",
            stack_left_by(|| assert!(recovery.derive_kek(&ORACLE_SALT).is_ok())).depth(),
        ),
        (
            "opening",
            stack_left_by(|| assert!(slot.unwrap_root(&kek).is_ok())).depth(),
        ),
        (
            "sealing",
            stack_left_by(|| assert!(Slot::wrap_root(&root, ORACLE_SALT, &kek).is_ok())).depth(),
        ),
        (
            "Expand",
            stack_left_by(|| {
                let mut out = Zeroizing::new([0u8; 32]);
                assert!(root.expand_root(AUDIT_HMAC_DOMAIN, &mut out).is_ok());
            })
            .depth(),
        ),
    ];
    let cleared = KEY_PATH_FRAME * (KEY_PATH_FURTHER_FRAMES + 1);
    let outside: Vec<_> = depths
        .iter()
        .filter(|(_, d)| !(1..cleared).contains(d))
        .collect();
    assert!(outside.is_empty(), "outside the span: {outside:?}");
}

/// Without enough memory the derivation ends with its error and does not abort the process.
#[test]
fn a_kek_without_memory_is_a_derivation_error() {
    let passphrase = stable(ORACLE_PASS);
    let outcome = crate::test_support::with_address_space_headroom(
        crate::test_support::LESS_THAN_A_KDF,
        || passphrase_kek(&passphrase, &ORACLE_SALT).map(|_| ()),
    );
    let Err(SecretStoreError::KeyDerivation(detail)) = outcome else {
        panic!("the derivation reports the shortage");
    };
    assert_eq!(detail, "argon2 failed: out of memory");
}

/// A new root takes the master key and both salts from its source, in this order. From a source
/// that counts, the master key gets the bytes 0 to 31, the salt of the hull of the passphrase 32 to
/// 47 and that of the recovery key 48 to 63; and the hull seals exactly this master key.
/// Fixture trap: the source counts over all calls; one that fills every buffer alike would give
/// both salts the same value.
#[test]
fn a_new_root_takes_its_master_key_and_both_salts_from_its_source() {
    use std::sync::atomic::{AtomicU8, Ordering};
    static NEXT: AtomicU8 = AtomicU8::new(0);
    fn counted<const N: usize>(from: u8) -> [u8; N] {
        core::array::from_fn(|i| from + i as u8)
    }
    NEXT.store(0, Ordering::Relaxed);
    let counting = RandomSource::from_fn(|buf| {
        for byte in buf {
            *byte = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    let pass = approved(ORACLE_PASS);
    let (file, root) = RootFile::create(&pass, &recovery_fixture(), counting).expect("a new root");
    assert_eq!(**root.0, counted(0), "master key: bytes 0 to 31");
    assert_eq!(
        file.by_passphrase.salt,
        counted(32),
        "salt of the hull of the passphrase: bytes 32 to 47"
    );
    assert_eq!(
        file.by_recovery_key.salt,
        counted(48),
        "salt of the hull of the key: bytes 48 to 63"
    );
    let opened = file
        .open(pass.stable())
        .expect("the passphrase opens its root");
    assert_eq!(
        **opened.0,
        counted(0),
        "the hull seals the master key of the source"
    );
}

/// A group as the definition says it looks: 11 · v in six digits with leading zeros.
fn group_text(v: u32) -> String {
    format!("{:06}", 11 * v)
}

/// Every value v of a group from 0 to 65 535 is shown as the definition says, and reading gives the
/// same 16 bytes back.
#[test]
fn every_group_value_round_trips() {
    for v in 0..=u32::from(u16::MAX) {
        let pair = u16::try_from(v).expect("v < 2^16").to_be_bytes();
        let bytes: [u8; RECOVERY_KEY_LEN] = pair.repeat(GROUPS).try_into().expect("16 Bytes");
        let key = recovery_from(bytes);
        let expected = vec![group_text(v); GROUPS].join("-");
        assert_eq!(*key.shown(), expected, "v = {v}");
        let read = RecoveryKey::parse(expected.as_bytes()).expect("readable");
        assert_eq!(**read.0, bytes, "v = {v}");
    }
}

/// Every single wrong digit of every group is found: it changes the number by d · 10^k, and 11
/// never divides that.
#[test]
fn every_single_digit_error_is_detected() {
    for v in 0..=u32::from(u16::MAX) {
        let text = group_text(v).into_bytes();
        assert_eq!(group_value(&text), u16::try_from(v).ok(), "control v = {v}");
        for position in 0..PLACES.len() {
            for digit in b'0'..=b'9' {
                if text[position] == digit {
                    continue;
                }
                let mut altered = text.clone();
                altered[position] = digit;
                assert_eq!(
                    group_value(&altered),
                    None,
                    "v = {v}, position {position}, digit {}",
                    char::from(digit)
                );
            }
        }
    }
}

/// Every swap of two different neighbouring digits is found: it changes the number by 9 · d · 10^k,
/// and 11 never divides that.
#[test]
fn every_adjacent_transposition_is_detected() {
    for v in 0..=u32::from(u16::MAX) {
        let text = group_text(v).into_bytes();
        for position in 0..PLACES.len() - 1 {
            if text[position] == text[position + 1] {
                continue;
            }
            let mut swapped = text.clone();
            swapped.swap(position, position + 1);
            assert_eq!(group_value(&swapped), None, "v = {v}, positions {position}");
        }
    }
}

/// At the end of the range: 11 · 65 535 is the largest group, and every multiple of 11 from
/// 11 · 65 536 to 999 999 is refused.
#[test]
fn a_group_above_the_range_is_refused() {
    assert_eq!(group_value(b"720885"), Some(u16::MAX), "11 · 65 535");
    for number in (720_896..=999_999).step_by(11) {
        assert_eq!(
            group_value(format!("{number:06}").as_bytes()),
            None,
            "{number}"
        );
    }
}

/// The form comes first: any other number of groups than eight is `Form`. After that the error
/// names the first group that does not have six digits or fails its check.
/// Fixture trap: "04524>" has a character that is no digit but, computed like one, would give 45
/// 254 = 11 · 4 114: only so the check of the digits shows, and not the one by 11.
#[test]
fn a_recovery_key_of_the_wrong_form_names_its_fault() {
    assert!(RecoveryKey::parse(ORACLE_SHOWN.as_bytes()).is_ok(), "valid");
    let groups: Vec<&str> = ORACLE_SHOWN.split('-').collect();
    let joined = |groups: &[&str]| groups.join("-");
    for text in [
        String::new(),
        groups[0].to_string(),
        joined(&groups[..7]),
        joined(&[&groups[..], &["045243"]].concat()),
        ORACLE_SHOWN.replace('-', " "),
        format!("{ORACLE_SHOWN}-"),
        format!("-{ORACLE_SHOWN}"),
    ] {
        assert_eq!(
            RecoveryKey::parse(text.as_bytes()).err(),
            Some(RecoveryKeyError::Form),
            "{text:?}"
        );
    }
    for number in 1..=GROUPS {
        let mut altered = groups.clone();
        let wrong = format!("{:06}", 11 * 4113 + 1);
        altered[number - 1] = &wrong;
        assert_eq!(
            RecoveryKey::parse(joined(&altered).as_bytes()).err(),
            Some(RecoveryKeyError::Group(number)),
            "group {number}"
        );
    }
    for (number, text) in [
        (1, ORACLE_SHOWN.replacen("045243", "45243", 1)),
        (1, ORACLE_SHOWN.replacen("045243", "0045243", 1)),
        (1, ORACLE_SHOWN.replacen("045243", "04524a", 1)),
        (1, ORACLE_SHOWN.replacen("045243", "04524>", 1)),
        (8, format!("{ORACLE_SHOWN} ")),
        (8, format!("{ORACLE_SHOWN}\r")),
    ] {
        assert_eq!(
            RecoveryKey::parse(text.as_bytes()).err(),
            Some(RecoveryKeyError::Group(number)),
            "{text:?}"
        );
    }
    let mut two = groups.clone();
    let wrong = format!("{:06}", 11 * 4113 + 1);
    two[2] = &wrong;
    two[5] = &wrong;
    assert_eq!(
        RecoveryKey::parse(joined(&two).as_bytes()).err(),
        Some(RecoveryKeyError::Group(3)),
        "of two wrong groups the first"
    );
}

/// The shown form equals that of the external oracle and fills a buffer of exactly its length that
/// never grows.
#[test]
fn the_recovery_key_display_matches_the_oracle_and_fills_its_buffer() {
    let shown = recovery_fixture().shown();
    assert_eq!(*shown, ORACLE_SHOWN);
    assert_eq!(shown.len(), RECOVERY_KEY_SHOWN_LEN);
    assert_eq!(
        shown.capacity(),
        RECOVERY_KEY_SHOWN_LEN,
        "the buffer never grows"
    );
}

/// Reading the shown form of the external oracle gives the bytes of the key in their order: group i
/// carries the bytes 2i and 2i + 1.
/// Fixture trap: all bytes differ, or a wrong order of the groups would not show.
#[test]
fn the_oracle_display_reads_back_to_its_key() {
    let read = RecoveryKey::parse(ORACLE_SHOWN.as_bytes()).expect("readable");
    assert_eq!(*read.0, *recovery_fixture().0);
}

/// Comparing two keys takes every byte: the same key matches, and one with any single byte changed
/// does not.
#[test]
fn matches_compares_every_byte() {
    let key = recovery_fixture();
    assert!(key.matches(&recovery_fixture()), "the same key");
    for index in 0..RECOVERY_KEY_LEN {
        let mut other = **key.0;
        other[index] ^= 0x80;
        assert!(!key.matches(&recovery_from(other)), "Byte {index}");
    }
}

/// Without randomness there is no key; zeros give eight groups 000000.
#[test]
fn a_recovery_key_without_randomness_is_refused() {
    assert!(RecoveryKey::generate(crate::test_support::failing_random()).is_err());
    let zeros = RecoveryKey::generate(RandomSource::from_fn(|buf| {
        buf.fill(0);
        Ok(())
    }))
    .expect("zeros");
    assert_eq!(
        *zeros.shown(),
        "000000-000000-000000-000000-000000-000000-000000-000000"
    );
}
