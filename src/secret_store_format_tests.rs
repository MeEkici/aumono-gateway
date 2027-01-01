//! The format of the store file: header, encryption against an external oracle, randomness, and the
//! plaintext in JSON.
//! Included via `#[path]` in `secret_store_tests.rs` (`mod format`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- Header --

/// Pins MAGIC, FORMAT_VERSION and the size of the header (`SECRET_STORE_SPEC` §5.5) as LITERALS.
/// Most other cells here compare with the constants and would go along with any change, although it
/// makes the program refuse every existing `secrets.gwss`. MAGIC is compared with its content
/// `*b"GWSS"`; guard-26 pins the way it is written.
///
/// ⛔ If this cell fails, NEVER adapt the values: another version makes every existing file
/// unreadable and needs a migration design.
#[test]
fn header_magic_and_version_pinned_literally() {
    assert_eq!(
        MAGIC, *b"GWSS",
        "MAGIC differs from the pinned ASCII literal (every existing file would be rejected)"
    );
    assert_eq!(
        FORMAT_VERSION, 2,
        "FORMAT_VERSION differs from the pinned value (every existing file would be rejected)"
    );
    assert_eq!(
        HEADER_SIZE, 29,
        "the size of the head differs from the pinned value (bytes: magic 4, version 1, salt 16, \
         counter 8)"
    );
}

/// Where the fields stand in the header (`SECRET_STORE_SPEC` §5.5): magic 0..4, version 4, salt
/// 5..21, counter 21..29 in little endian; `from_bytes` reads exactly that back.
#[test]
fn header_roundtrip() {
    let header = SecretFileHeader {
        salt: [0xBB; FILE_SALT_LEN],
        counter: 42,
    };
    let bytes = header.to_bytes();
    assert_eq!(&bytes[0..4], &MAGIC);
    assert_eq!(bytes[4], FORMAT_VERSION);
    assert_eq!(&bytes[5..21], &[0xBB; FILE_SALT_LEN]);
    assert_eq!(&bytes[21..29], &42u64.to_le_bytes());

    let parsed = SecretFileHeader::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.salt, [0xBB; FILE_SALT_LEN]);
    assert_eq!(parsed.counter, 42);
}

/// The IV is 4 zero bytes and then the counter in big endian (SP 800-38D §8.2.1). The eight bytes
/// of the counter all differ, so any other place or order shows.
#[test]
fn the_iv_is_four_zero_bytes_then_the_counter_big_endian() {
    let header = test_header(0x0102_0304_0506_0708);
    assert_eq!(header.iv(), [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn header_bad_magic_rejected() {
    let mut bytes = test_header(1).to_bytes();
    bytes[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    let err = SecretFileHeader::from_bytes(&bytes).unwrap_err();
    // All header parse failures map to Decryption (no oracle — §9.3)
    assert!(matches!(err, SecretStoreError::Decryption));
}

#[test]
fn header_wrong_version_rejected() {
    let mut bytes = test_header(1).to_bytes();
    bytes[4] = 99;
    let err = SecretFileHeader::from_bytes(&bytes).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

/// Header and tag must be complete: less than the header (28 bytes), the header without a tag (29),
/// a tag that lacks one byte (44) and a file without its last byte are `Decryption`, without a
/// panic. The smallest complete file opens.
/// Fixture trap: the chain has the anchor of the file; without it opening ends as a rollback.
#[test]
fn the_reader_needs_head_and_tag_in_full() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(SECRET_STORE_FILE);
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "K",
    )
    .expect("fixture: the anchor");
    write_store_file(dir.path(), &BTreeMap::new(), &test_key(), 1).unwrap();
    let file = std::fs::read(&path).unwrap();
    assert!(
        read_and_decrypt(
            &path,
            &test_key(),
            AnchorSource::Chain(&audit),
            AnchorPolicy::Strict
        )
        .is_ok(),
        "the smallest complete file opens"
    );
    for len in [
        HEADER_SIZE - 1,
        HEADER_SIZE,
        HEADER_SIZE + TAG_LEN - 1,
        file.len() - 1,
    ] {
        std::fs::write(&path, &file[..len]).unwrap();
        assert!(
            matches!(
                read_and_decrypt(
                    &path,
                    &test_key(),
                    AnchorSource::Chain(&audit),
                    AnchorPolicy::Strict
                ),
                Err(SecretStoreError::Decryption)
            ),
            "{len} bytes"
        );
    }
}

/// Every byte of the header is bound: a flipped one is `Decryption`, for magic and version from
/// `from_bytes`, for salt and counter from the AEAD.
/// Fixture trap: the chain has no anchor, and the cell reads with `RecoveryGap`; otherwise a
/// flipped counter would end at the check for a rollback and not at the AEAD.
#[test]
fn every_byte_of_the_head_is_bound() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(SECRET_STORE_FILE);
    let secrets = BTreeMap::from([("K".to_string(), "v".to_string())]);
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    let audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let file = std::fs::read(&path).unwrap();
    assert!(
        read_and_decrypt(
            &path,
            &test_key(),
            AnchorSource::Chain(&audit),
            AnchorPolicy::RecoveryGap
        )
        .is_ok(),
        "FIXTURE: the untouched file opens"
    );
    for i in 0..HEADER_SIZE {
        let mut tampered = file.clone();
        tampered[i] ^= 0x01;
        std::fs::write(&path, &tampered).unwrap();
        assert!(
            matches!(
                read_and_decrypt(
                    &path,
                    &test_key(),
                    AnchorSource::Chain(&audit),
                    AnchorPolicy::RecoveryGap
                ),
                Err(SecretStoreError::Decryption)
            ),
            "byte {i}"
        );
    }
}

/// The reader refuses a file of version 1 even if its tag is right: `from_bytes` checks the
/// version, and not only the AEAD.
/// Fixture trap: the tag is made over the header with the version in question. Otherwise the AEAD
/// would refuse the file, and a reader that accepted version 1 would go unnoticed. Version 2, made
/// in the same way, opens.
#[test]
fn a_file_of_version_1_is_refused_even_with_a_valid_tag() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(SECRET_STORE_FILE);
    let audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let header = test_header(1);
    let key = test_key()
        .file_key(&header.salt)
        .expect("fixture: the file key");
    let read_with_version = |version: u8| {
        let mut head = header.to_bytes();
        head[4] = version;
        let mut aad = head.to_vec();
        aad.extend_from_slice(crate::key_root::DOMAIN_STRING);
        let (ciphertext, tag) =
            encrypt_aead(&key, &header.iv(), &aad, br#"{"secrets":{}}"#).expect("fixture: encrypt");
        let mut file = head.to_vec();
        file.extend_from_slice(&ciphertext);
        file.extend_from_slice(&tag);
        std::fs::write(&path, &file).expect("fixture: write");
        read_and_decrypt(
            &path,
            &test_key(),
            AnchorSource::Chain(&audit),
            AnchorPolicy::RecoveryGap,
        )
    };
    assert!(
        read_with_version(FORMAT_VERSION).is_ok(),
        "FIXTURE: version 2 opens"
    );
    assert!(
        matches!(read_with_version(1), Err(SecretStoreError::Decryption)),
        "version 1 is refused"
    );
}

#[test]
fn header_aad_includes_domain() {
    let header = test_header(1);
    let aad = header.aad();
    assert_eq!(&aad[..HEADER_SIZE], &header.to_bytes());
    assert_eq!(&aad[HEADER_SIZE..], crate::key_root::DOMAIN_STRING);
}

// -- Encryption --

#[test]
fn encrypt_decrypt_roundtrip() {
    let header = test_header(1);
    let key = test_key().file_key(&header.salt).unwrap();
    let aad = header.aad();

    let (ct, tag) = encrypt_aead(&key, &header.iv(), &aad, b"hello secret world").unwrap();
    let pt = decrypt_aead(&key, &header.iv(), &aad, &ct, &tag).unwrap();
    assert_eq!(pt.as_slice(), b"hello secret world");
}

/// The key of the store for the external oracles; a value of its own, so that no change of
/// [`test_key`] moves it.
const ORACLE_STORE_KEY: [u8; 32] = [0x5a; 32];

/// Ascending bytes from `start`, modulo 256.
fn fill_ascending(start: u8, buf: &mut [u8]) {
    let mut next = start;
    for byte in buf {
        *byte = next;
        next = next.wrapping_add(1);
    }
}

/// The randomness of the first oracle file: ascending bytes from 0x10.
fn ascending_from_0x10(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    fill_ascending(0x10, buf);
    Ok(())
}

/// The randomness of the second oracle file: ascending bytes from 0xf0.
fn ascending_from_0xf0(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    fill_ascending(0xf0, buf);
    Ok(())
}

/// A source of randomness for [`RandomSource::from_fn`].
type Fill = fn(&mut [u8]) -> Result<(), getrandom::Error>;

/// The files of the external oracles: the source of the salt, the counter, and the whole file in
/// hex, for [`ORACLE_STORE_KEY`] and the entry `K` with the value `v`.
const ORACLE_FILES: [(Fill, u64, &str); 2] = [
    (
        ascending_from_0x10,
        1,
        "4757535302101112131415161718191a1b1c1d1e1f0100000000000000cf02cc337ccbe34c258f521b5af0527b074e57d10a2cdbf31f4773df5bb0a8abd149bcaeb7",
    ),
    (
        ascending_from_0xf0,
        7,
        "4757535302f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0700000000000000428a38d9875662be46569a14f0c0d83bc5b4083d198e7ad04e0be42a0e107a808461439318",
    ),
];

/// The whole file against external oracles, not against our own output: AES-256-GCM from
/// `cryptography` (OpenSSL), and the key of the file by HKDF-SHA256 written by hand after RFC 5869
/// (Python `hmac` and `hashlib`, checked with the HKDF of `cryptography`), so neither `aes-gcm` nor
/// `hkdf`. The two files differ in salt and counter: a derivation that gives fixed values does not
/// pass.
///
/// ⛔ If this cell fails, NEVER adapt the values: every store file depends on this format. A change
/// needs a migration design and then new values from external oracles.
#[test]
fn a_file_matches_the_external_oracle() {
    let key = StoreKey::for_test(ORACLE_STORE_KEY);
    let secrets = zeroizing_map(&BTreeMap::from([("K".to_string(), "v".to_string())]));
    for (salt, counter, expected) in ORACLE_FILES {
        let file = build_encrypted_file(&secrets, &key, counter, RandomSource::from_fn(salt))
            .expect("the file");
        assert_eq!(
            crate::release::hex_encode(&file),
            expected,
            "counter {counter}"
        );
    }
}

/// The reader opens every oracle file with [`ORACLE_STORE_KEY`] and reads counter and plaintext
/// back: the way back against the external oracle, not against our own writer.
/// Fixture trap: the chain has no anchor, and the cell reads with `RecoveryGap`; otherwise opening
/// would end at the check for a rollback.
#[test]
fn an_oracle_file_opens_with_the_store_key() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join(SECRET_STORE_FILE);
    let audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = StoreKey::for_test(ORACLE_STORE_KEY);
    let expected = zeroizing_map(&BTreeMap::from([("K".to_string(), "v".to_string())]));
    for (_, counter, hex) in ORACLE_FILES {
        let file = crate::release::hex_decode(hex).expect("fixture: hex");
        std::fs::write(&path, file).expect("fixture: write");
        let (secrets, header) = read_and_decrypt(
            &path,
            &key,
            AnchorSource::Chain(&audit),
            AnchorPolicy::RecoveryGap,
        )
        .expect("the oracle file opens");
        assert_eq!(header.counter, counter, "the counter");
        assert_eq!(secrets.inner(), &expected, "the plaintext");
    }
}

/// What the AEAD of the store must give for [`ORACLE_STORE_KEY`], the salt 0x30 to 0x3f and the
/// counter 9: for each length of the plaintext (byte i is `i * 31 + 7` modulo 256) SHA-256 over
/// ciphertext and tag. Computed with `cryptography` (OpenSSL), the key of the file by its HKDF and
/// checked by hand after RFC 5869, so neither with `aes-gcm` nor with `hkdf`.
const ORACLE_AEAD: [(usize, &str); 33] = [
    (
        0,
        "5a9136ceeb392b5be6c4b3ee58df390b628a78f5246e2867b7d72f207ee9bf5d",
    ),
    (
        1,
        "f398895b67a41ce0467bffda7178bdf60aec4d6919ff67441d887061de860c3b",
    ),
    (
        5,
        "5112be2453422a103fda1421855e432ee99e9ef97d4d94e1f6c2d40484b09996",
    ),
    (
        15,
        "c040998010545658d3f51bfcc1f9dca5d312737ef798c078f1b9782c8fd457eb",
    ),
    (
        16,
        "e4136c0df650e0109a9bfc257b34f0120b2a6472669f5d007e1b989727ecc88d",
    ),
    (
        17,
        "6d79f56a177d64e7dad0ec5ad27e1bc329fb3c38b1f10fa0d5152154cd921e28",
    ),
    (
        21,
        "a03bc81e61fc3cbfc8babf700cd64980ec518d369ff1f9e953df4da3bd7032de",
    ),
    (
        63,
        "1fa6906aaf54ff0fa1f7c02815240bbbd4005895262e9cbc5233c218eb41c45c",
    ),
    (
        64,
        "41d99472d43f626d26a61fbddb3fc71050ced9bf73d2261bb6813c337531804b",
    ),
    (
        69,
        "e7c9856ac032c09622840999b8c9bbcbcfa3995e2061a8c6c545e5e6b9ce1df4",
    ),
    (
        80,
        "036f5d5672af42ad0419b2e4777847ce594e79bcbfa75c3d7c98adcd25adceda",
    ),
    (
        85,
        "f416f5e562e06a75d041a9bf6d965750b25667a937a311b8774addd467cb6234",
    ),
    (
        112,
        "6d3a8ca6591c391f5fd05ce1bb93da15c91deca6eefe97f816654df580d4c1c2",
    ),
    (
        127,
        "6ca6446e86dcbe1a07b2b155b5e0589d4ef2036befa6bd76f4cc659b66c7c7df",
    ),
    (
        128,
        "6249cf48dd97056fdb9f1a7d14d9dcbff097888a08706afaec40437c7387a4d9",
    ),
    (
        129,
        "4179b2ab6a36ccbf3edfdb9b60858294d4b8681f96ef4f60178ac3c3a9ea8ed0",
    ),
    (
        133,
        "bf40ac7aa96ed156b01f6ba2a4ba7e40fac6640756d78dced19029f39fd89933",
    ),
    (
        144,
        "b5a84cef9019ae930aee904ab466b8420f4c3ec7881819007646e5c42a9976df",
    ),
    (
        149,
        "eb3b727817423035d1ee0c192063d68bcc5f32a8c6f2ed97b624e6a53e433648",
    ),
    (
        255,
        "9879b6692cfeb3c2b6d415ff95ccc3c0f467b6010f8e754e146ed511597af50e",
    ),
    (
        256,
        "d57e501006981be658fe4ddd1aaac5baec111cba6fb12e24ed37df3927a82598",
    ),
    (
        479,
        "14d48fbbd77adbdccdf4b6f9b4e7904042fcf0a3989e143689e3729babddfff3",
    ),
    (
        480,
        "72faf0daebd1b24b17bde25944b213dadd0d0688a5f947951d4a84aadd4a60a9",
    ),
    (
        485,
        "89558b67673c5c79f173a49262e654173daf67787b26f2a5c737afa3015882d8",
    ),
    (
        496,
        "8e6b0f04815d93550ff0a205008170641f5673abda700c4789d5905cddbd44b0",
    ),
    (
        501,
        "3e7c94a7bef6ef28ec85b3c61e49cfd7660dcba302cd950e2ba7d5ca99062549",
    ),
    (
        1023,
        "d9dff291052f89b6b65a35b7d9797fecc489890d999dd58afa0524873de27095",
    ),
    (
        1024,
        "cda686b9427a90c64322b75b11c537af5c0abe249ba5bac0448411d3d061ca8e",
    ),
    (
        1029,
        "3990eb19610adb17cbf9ee61df82b644849c790babb2f65ddcd7473bdd3eed4e",
    ),
    (
        1040,
        "943ca4ba37953a8c3049428a0a3d9596095a266739be1fae660f6cb93196e083",
    ),
    (
        1045,
        "93d7baa2ea3421fdf11a1cf87efcfcc07be2c4a5815a53f2ff2a884200b6c3ac",
    ),
    (
        2069,
        "de3ab5b44d078b53bfd2175f5ff63144a789f80e450f380c65b87748b25438f3",
    ),
    (
        65549,
        "4b765a879a4faf0ca9ebf52b636aae3efd4fb4e72897d298032fa49ad1b2d949",
    ),
];

/// For every length in [`ORACLE_AEAD`] the AEAD of the store gives the value of the external oracle
/// and decrypts back. For each number of blocks that `aes` handles in parallel (4, 8, 30, 64) the
/// lengths cover: empty, a part of a block, blocks left over, one group, a group with a rest, the
/// most blocks left over, two groups. An error of the key stream that is the same in both
/// directions shows only against the oracle.
///
/// ⛔ If this cell fails, NEVER adapt the values: every store file depends on this AEAD.
#[test]
fn the_aead_matches_the_external_oracle_at_every_branch_length() {
    use sha2::{Digest, Sha256};

    let mut salt = [0u8; FILE_SALT_LEN];
    fill_ascending(0x30, &mut salt);
    let header = SecretFileHeader { salt, counter: 9 };
    let key = StoreKey::for_test(ORACLE_STORE_KEY)
        .file_key(&header.salt)
        .expect("the file key");
    let aad = header.aad();
    let (mut off_oracle, mut not_back) = (Vec::new(), Vec::new());
    for (len, expected) in ORACLE_AEAD {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let (ciphertext, tag) =
            encrypt_aead(&key, &header.iv(), &aad, &plaintext).expect("the encryption");
        let mut digest = Sha256::new();
        digest.update(&ciphertext);
        digest.update(tag);
        if crate::release::hex_encode(&digest.finalize()) != expected {
            off_oracle.push(len);
        }
        match decrypt_aead(&key, &header.iv(), &aad, &ciphertext, &tag) {
            Ok(back) if back.as_slice() == plaintext.as_slice() => {}
            _ => not_back.push(len),
        }
    }
    assert_eq!(
        (off_oracle, not_back),
        (Vec::<usize>::new(), Vec::<usize>::new()),
        "lengths off the oracle, lengths that do not decrypt back"
    );
}

/// Two encryptions of the same secrets draw different salts, so the files differ, but both decrypt
/// to the same secrets.
#[test]
fn determinism_different_ciphertext_same_semantics() {
    let secrets = BTreeMap::from([
        ("API_KEY".to_string(), "sk-secret-123".to_string()),
        ("DB_PASS".to_string(), "hunter2".to_string()),
    ]);
    let key = test_key();

    let secrets = zeroizing_map(&secrets);
    let enc1 = build_encrypted_file(&secrets, &key, 1, RandomSource::os()).unwrap();
    let enc2 = build_encrypted_file(&secrets, &key, 1, RandomSource::os()).unwrap();

    // The salt is random.
    assert_ne!(enc1, enc2, "two encryptions must differ (random salt)");

    // Both decrypt to the same secrets.
    let dir = crate::test_support::tempdir().unwrap();
    // FIXTURE TRAP: without this anchor the reading would end at the check for a rollback.
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "API_KEY",
    )
    .expect("test: unexpected audit error");

    let path1 = dir.path().join("store1.gwss");
    std::fs::write(&path1, &enc1).unwrap();
    let (dec1, _) = read_and_decrypt(
        &path1,
        &key,
        AnchorSource::Chain(&audit),
        AnchorPolicy::Strict,
    )
    .unwrap();

    let path2 = dir.path().join("store2.gwss");
    std::fs::write(&path2, &enc2).unwrap();
    let (dec2, _) = read_and_decrypt(
        &path2,
        &key,
        AnchorSource::Chain(&audit),
        AnchorPolicy::Strict,
    )
    .unwrap();

    assert_eq!(
        dec1.inner(),
        dec2.inner(),
        "both must decrypt to identical BTreeMap"
    );
    assert_eq!(dec1.inner(), &secrets);
}

/// The source of the operating system fills every buffer completely, and with new bytes each time.
#[test]
fn the_os_random_source_fills_each_buffer_anew() {
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    RandomSource::os()
        .fill(&mut first)
        .expect("the os random source");
    RandomSource::os()
        .fill(&mut second)
        .expect("the os random source");
    assert_ne!(first[..16], [0u8; 16], "the first half is drawn");
    assert_ne!(first[16..], [0u8; 16], "the second half is drawn");
    assert_ne!(first, second, "two draws differ");
}

/// Without randomness for the salt there is no file, and the error names the source.
#[test]
fn an_encrypted_file_needs_randomness_for_its_salt() {
    let secrets = zeroizing_map(&BTreeMap::new());
    let err = build_encrypted_file(
        &secrets,
        &test_key(),
        1,
        crate::test_support::failing_random(),
    )
    .expect_err("no file without randomness");
    assert_eq!(
        err.to_string(),
        format!(
            "encryption: random source: {}",
            crate::test_support::random_failure()
        )
    );
}

/// Without randomness `store` writes nothing: no store file, no intent, no record.
#[test]
fn a_store_without_randomness_writes_nothing() {
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore {
        random: crate::test_support::failing_random(),
        ..FileSecretStore::new(dir.path())
    };
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);

    let err = store
        .store(
            "KEY",
            &SecretValue::new("val".to_string()),
            &test_key(),
            &mut audit,
            TEST_SUBJECT_ID,
        )
        .expect_err("no store without randomness");

    assert_eq!(
        err.to_string(),
        format!(
            "encryption: random source: {}",
            crate::test_support::random_failure()
        )
    );
    assert!(!store.file_path.exists(), "no secret file");
    assert!(!store.intent_path.exists(), "no intent");
    assert!(audit.records().is_empty(), "no record");
}

/// Without randomness `delete` leaves the store file as it was: no intent, no new record.
#[test]
fn a_delete_without_randomness_leaves_the_file() {
    let dir = crate::test_support::tempdir().unwrap();
    let mut secrets = BTreeMap::new();
    secrets.insert("KEY".to_string(), "val".to_string());
    write_store_file(dir.path(), &secrets, &test_key(), 1).unwrap();
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    emit_secret_audit(
        &mut audit,
        TEST_SUBJECT_ID,
        EventKind::SecretStoreWrite,
        "ss_counter:1",
        "KEY",
    )
    .expect("test: unexpected audit error");
    audit.save_to_file(&dir.path().join("audit.json")).unwrap();
    let store = FileSecretStore {
        random: crate::test_support::failing_random(),
        ..FileSecretStore::new(dir.path())
    };
    let before = std::fs::read(&store.file_path).expect("fixture: the secret file");

    let err = store
        .delete("KEY", &test_key(), &mut audit, TEST_SUBJECT_ID)
        .expect_err("no delete without randomness");

    assert_eq!(
        err.to_string(),
        format!(
            "encryption: random source: {}",
            crate::test_support::random_failure()
        )
    );
    assert_eq!(
        std::fs::read(&store.file_path).expect("the secret file"),
        before,
        "the secret file stays"
    );
    assert!(!store.intent_path.exists(), "no intent");
    assert_eq!(audit.records().len(), 1, "no new record");
}

#[test]
fn wrong_key_decrypt_fails() {
    let header = test_header(1);
    let aad = header.aad();

    // Two DIFFERENT keys, or the cell would show nothing.
    let key1 = StoreKey::for_test([0x5a; 32])
        .file_key(&header.salt)
        .unwrap();
    let key2 = StoreKey::for_test([0xa5; 32])
        .file_key(&header.salt)
        .unwrap();

    let (ct, tag) = encrypt_aead(&key1, &header.iv(), &aad, b"secret").unwrap();
    let err = decrypt_aead(&key2, &header.iv(), &aad, &ct, &tag).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

#[test]
fn tamper_ciphertext_detected() {
    let header = test_header(1);
    let aad = header.aad();
    let key = test_key().file_key(&header.salt).unwrap();

    let (mut ct, tag) = encrypt_aead(&key, &header.iv(), &aad, b"secret data").unwrap();
    ct[0] ^= 0x01;
    let err = decrypt_aead(&key, &header.iv(), &aad, &ct, &tag).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

/// The counter is in the AAD: one flipped byte of it (21) breaks the tag, with the same key and IV.
#[test]
fn tamper_header_detected() {
    let header = test_header(1);
    let aad = header.aad();
    let key = test_key().file_key(&header.salt).unwrap();

    let (ct, tag) = encrypt_aead(&key, &header.iv(), &aad, b"secret data").unwrap();
    let mut tampered_aad = aad;
    tampered_aad[21] ^= 0x01;
    let err = decrypt_aead(&key, &header.iv(), &tampered_aad, &ct, &tag).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

/// A secret that the CLI stores is in a file of version 2 and opens with the key that comes from
/// the root: the master key out of the hull for the passphrase in `key_root.bin`, HKDF-Expand with
/// `DOMAIN_STRING`, then HKDF with the salt of the file. The cell decrypts with AES-256-GCM
/// straight from the crate, not through the reader of the store, and takes salt, counter and IV
/// itself from the bytes of the file.
#[test]
fn a_secret_set_by_the_cli_opens_with_the_store_key_of_the_root() {
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes256Gcm, KeyInit};

    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(home, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let pass = std::str::from_utf8(TEST_PASS).expect("TEST_PASS is ASCII");
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        home,
        &["secret", "set", "ROOT_PROBE"],
        &format!("{pass}\nroot-probe-value\n"),
    );
    assert_eq!(code, 0, "secret set: {stderr}");

    let data =
        std::fs::read(home.join(SECRET_STORE_FILE)).expect("the file of the secret store is there");
    assert_eq!(&data[..4], b"GWSS", "Magic");
    assert_eq!(data[4], 2, "the secret store is in version 2");
    let head_len = 4 + 1 + crate::key_root::FILE_SALT_LEN + 8;
    assert!(
        data.len() >= head_len + TAG_LEN,
        "head and tag fit into the file"
    );
    let (head, rest) = data.split_at(head_len);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let tag: &[u8; TAG_LEN] = tag.try_into().expect("Tag");
    let file_salt: [u8; crate::key_root::FILE_SALT_LEN] =
        head[5..21].try_into().expect("salt of the file");
    let counter = u64::from_le_bytes(head[21..29].try_into().expect("counter"));
    let mut iv = [0u8; 12];
    iv[4..].copy_from_slice(&counter.to_be_bytes());
    let key = crate::cli::test_helpers::derive_test_root(home, TEST_PASS)
        .store_key()
        .and_then(|store| store.file_key(&file_salt))
        .expect("derivation");
    let mut aad = head.to_vec();
    aad.extend_from_slice(crate::key_root::DOMAIN_STRING);
    let mut buffer = ciphertext.to_vec();
    Aes256Gcm::new(key.bytes().into())
        .decrypt_inout_detached((&iv).into(), &aad, buffer.as_mut_slice().into(), tag.into())
        .expect("the key of the file opens it");
    let text = String::from_utf8(buffer).expect("UTF-8");
    assert!(
        text.contains(r#""ROOT_PROBE":"root-probe-value""#),
        "the plaintext has the secret: {text}"
    );
}

// -- The plaintext in JSON --

/// JSON without "secrets" key → Decryption error (no oracle).
#[test]
fn json_missing_secrets_key() {
    let data = br#"{"other_key": {"A": "1"}}"#;
    let err = json_to_secrets(data).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

/// JSON with non-string value → Decryption error.
#[test]
fn json_non_string_value() {
    let data = br#"{"secrets": {"key": 123}}"#;
    let err = json_to_secrets(data).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // null value
    let data2 = br#"{"secrets": {"key": null}}"#;
    let err2 = json_to_secrets(data2).unwrap_err();
    assert!(matches!(err2, SecretStoreError::Decryption));

    // array value
    let data3 = br#"{"secrets": {"key": [1,2]}}"#;
    let err3 = json_to_secrets(data3).unwrap_err();
    assert!(matches!(err3, SecretStoreError::Decryption));
}

/// Broken JSON, JSON in another form and invalid UTF-8 are never accepted.
#[test]
fn negative_json_roundtrip() {
    // Truncated JSON
    let err = json_to_secrets(b"{\"secrets\":{\"k\":\"v\"").unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // Empty bytes
    let err = json_to_secrets(b"").unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // Invalid UTF-8 (raw bytes, not valid JSON)
    let err = json_to_secrets(&[0xFF, 0xFE, 0x00]).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // Valid JSON but wrong structure (array instead of object)
    let err = json_to_secrets(b"[1,2,3]").unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // "secrets" is a string, not an object
    let err = json_to_secrets(br#"{"secrets": "not-an-object"}"#).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // Nested object as value (not a plain string)
    let err = json_to_secrets(br#"{"secrets": {"key": {"nested": true}}}"#).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));

    // Lone surrogate in a value
    let err = json_to_secrets(br#"{"secrets": {"key": "\ud800"}}"#).unwrap_err();
    assert!(matches!(err, SecretStoreError::Decryption));
}

/// Of two entries with the same name the last one counts, as in the reader through
/// `serde_json::Value`.
#[test]
fn json_to_secrets_takes_the_last_entry_of_a_name() {
    let data = br#"{"secrets":{"k":"first","k":"last"}}"#;
    let read = json_to_secrets(data).expect("the plaintext parses");
    assert_eq!(read.len(), 1);
    assert_eq!(read.get("k").expect("the name is there").as_str(), "last");
    assert_eq!(
        value_reader(data),
        Some(BTreeMap::from([("k".to_string(), "last".to_string())]))
    );
}

/// LIMIT: the reader checks a value that it does not read only for syntax. It accepts a lone
/// surrogate in a foreign field, which the reader through `serde_json::Value` refuses; an error of
/// the syntax there is refused.
#[test]
fn json_to_secrets_checks_an_unread_value_for_syntax_only() {
    let surrogate = br#"{"secrets":{"k":"v"},"x":"\ud800"}"#;
    let read = json_to_secrets(surrogate).expect("an unread value is checked for syntax only");
    assert_eq!(read.get("k").expect("the name is there").as_str(), "v");
    assert_eq!(
        value_reader(surrogate),
        None,
        "fixture: serde_json::Value rejects the field"
    );
    let broken = br#"{"secrets":{"k":"v"},"x":[1,}"#;
    assert!(matches!(
        json_to_secrets(broken),
        Err(SecretStoreError::Decryption)
    ));
}

/// For an ordinary map, an empty one, one with a large value and one with escapes,
/// `secrets_to_json` writes the same bytes as `serde_json` for the tree, in a holder of exactly
/// their length, and `json_to_secrets` reads them back.
#[test]
fn secrets_to_json_writes_the_bytes_of_serde_json() {
    let cases = [
        BTreeMap::from([("key".to_string(), "value".to_string())]),
        BTreeMap::new(),
        BTreeMap::from([("k".to_string(), "x".repeat(1024 * 1024))]),
        BTreeMap::from([(
            "k".to_string(),
            "val\nwith\ttabs\"and\\backslash".to_string(),
        )]),
    ];
    for map in cases {
        let written = secrets_to_json(&zeroizing_map(&map));
        assert_eq!(written.capacity(), written.len());
        let tree = serde_json::json!({ "secrets": map });
        assert_eq!(
            *written,
            serde_json::to_vec(&tree).expect("serde_json writes the tree")
        );
        let parsed = json_to_secrets(&written).expect("the plaintext parses");
        assert_eq!(parsed.len(), map.len());
        for (name, value) in &map {
            assert_eq!(parsed.get(name).expect("the name is there").as_str(), value);
        }
    }
}
