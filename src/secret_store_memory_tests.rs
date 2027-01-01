//! Secrets in memory: holders that zero themselves, no copy in freed memory, and the lock that
//! keeps pages out of the swap (I-8, I-45 (b)).
//! Included via `#[path]` in `secret_store_tests.rs` (`mod memory`). ⛔ PATH TRAP: `super::` is
//! `secret_store::tests` here, NOT `secret_store`; its `use super::*` passes those names on.

use super::*;

// -- Holders that zero themselves --

#[test]
fn zeroizing_secrets_inner_access() {
    let mut map = BTreeMap::new();
    map.insert("key1".to_string(), Zeroizing::new("val1".to_string()));
    let secrets = ZeroizingSecrets::new(map);
    assert_eq!(secrets.inner().get("key1").unwrap().as_str(), "val1");
}

#[test]
fn zeroizing_secrets_inner_mut_modify() {
    let mut map = BTreeMap::new();
    map.insert("key1".to_string(), Zeroizing::new("val1".to_string()));
    let mut secrets = ZeroizingSecrets::new(map);
    secrets
        .inner_mut()
        .insert("key2".to_string(), Zeroizing::new("val2".to_string()));
    assert_eq!(secrets.inner().len(), 2);
}

/// I-8: every holder of a plaintext value in the store is `ZeroizeOnDrop`: the values of the map,
/// what `json_to_secrets` returns, and the JSON plaintext of `secrets_to_json`. The bound is
/// checked when this is compiled: a plain `String` or `Vec<u8>` does not build.
#[test]
fn secret_map_values_and_json_buffers_are_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let mut map = BTreeMap::new();
    map.insert("KEY".to_string(), Zeroizing::new("value-1".to_string()));
    let secrets = ZeroizingSecrets::new(map);
    pin(secrets.inner().get("KEY").expect("value present"));
    let json = secrets_to_json(secrets.inner());
    pin(&json);
    let parsed = json_to_secrets(&json).expect("parse");
    pin(parsed.get("KEY").expect("value present"));
}

/// The mark of a value in the cells that look for copies.
const VALUE_MARK: &[u8] = b"V4LU3-4c-MARK";

/// I-8: writing the plaintext frees no block with a value in it that is not zeroed. The buffer is
/// measured in advance; one that grew would leave its old block behind.
/// ⛔ FIXTURE TRAP: the mark is in the first entry, and the second one is long, so a growing buffer
/// would have to move after the mark is in it. The map is made before the watch and outlives it.
#[test]
fn secrets_to_json_leaves_no_copy_of_a_value_behind() {
    let mark = std::str::from_utf8(VALUE_MARK).expect("fixture: the mark is UTF-8");
    let mut map = BTreeMap::new();
    map.insert("A".to_string(), Zeroizing::new(mark.to_string()));
    map.insert("B".to_string(), Zeroizing::new("v".repeat(3000)));
    let watch = crate::test_support::LeakWatch::start(VALUE_MARK);
    drop(secrets_to_json(&map));
    assert_eq!(watch.finish(), 0);
}

/// I-8: reading a value with an escape frees no block with it that is not zeroed.
#[test]
fn json_to_secrets_leaves_no_copy_of_an_escaped_value_behind() {
    let mark = std::str::from_utf8(VALUE_MARK).expect("fixture: the mark is UTF-8");
    let plaintext = format!(r#"{{"secrets":{{"KEY":"{mark}\"x"}}}}"#);
    let watch = crate::test_support::LeakWatch::start(VALUE_MARK);
    drop(json_to_secrets(plaintext.as_bytes()).expect("parse"));
    assert_eq!(watch.finish(), 0);
}

/// I-8: the same for a value without an escape.
#[test]
fn json_to_secrets_leaves_no_copy_of_a_plain_value_behind() {
    let mark = std::str::from_utf8(VALUE_MARK).expect("fixture: the mark is UTF-8");
    let plaintext = format!(r#"{{"secrets":{{"KEY":"{mark}"}}}}"#);
    let watch = crate::test_support::LeakWatch::start(VALUE_MARK);
    drop(json_to_secrets(plaintext.as_bytes()).expect("parse"));
    assert_eq!(watch.finish(), 0);
}

/// I-8: if a later value fails, every earlier one is zeroed as it falls.
/// ⛔ FIXTURE TRAP: the value with the mark has the smaller name. The reader takes the names in
/// order, so it already holds that value when the second one, which is no string, fails.
#[test]
fn json_to_secrets_leaves_no_copy_behind_when_a_later_value_fails() {
    let mark = std::str::from_utf8(VALUE_MARK).expect("fixture: the mark is UTF-8");
    let plaintext = format!(r#"{{"secrets":{{"A":"{mark}","B":5}}}}"#);
    let watch = crate::test_support::LeakWatch::start(VALUE_MARK);
    assert!(matches!(
        json_to_secrets(plaintext.as_bytes()),
        Err(SecretStoreError::Decryption)
    ));
    assert_eq!(watch.finish(), 0);
}

/// I-8: the same if a value fails after several valid ones.
/// Fixture trap: the mark is in the two values with the smaller names.
#[test]
fn json_to_secrets_leaves_no_copy_behind_when_a_value_fails_after_several() {
    let mark = std::str::from_utf8(VALUE_MARK).expect("fixture: the mark is UTF-8");
    let plaintext = format!(r#"{{"secrets":{{"A":"{mark}","B":"{mark}","C":5}}}}"#);
    let watch = crate::test_support::LeakWatch::start(VALUE_MARK);
    assert!(matches!(
        json_to_secrets(plaintext.as_bytes()),
        Err(SecretStoreError::Decryption)
    ));
    assert_eq!(watch.finish(), 0);
}

#[test]
fn decrypt_aead_returns_zeroizing() {
    // The type of `decrypted` is the check: if `decrypt_aead` returned a plain `Vec<u8>`, which is
    // not zeroed when dropped, this would not compile.
    use zeroize::Zeroizing;

    let header = test_header(1);
    let aad = header.aad();
    let key = test_key().file_key(&header.salt).unwrap();

    let plaintext = b"sensitive-data-here";
    let (ct, tag) = encrypt_aead(&key, &header.iv(), &aad, plaintext).unwrap();

    let decrypted: Zeroizing<Vec<u8>> = decrypt_aead(&key, &header.iv(), &aad, &ct, &tag).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
}

// -- Locking memory --

#[test]
fn mlock_guard_empty_slice_always_locked() {
    let data: &[u8] = &[];
    let guard = MlockGuard::new(data);
    assert!(guard.is_locked(), "empty slice must always report locked");
}

#[test]
fn mlock_integrated_in_encrypt_decrypt_roundtrip() {
    // The guards in `build_encrypted_file` and `decrypt_file_bytes` do not change the value.
    let dir = crate::test_support::tempdir().unwrap();
    let store = FileSecretStore::new(dir.path());
    let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
    let key = test_key();
    let val = crate::secret::SecretValue::new("mlock-test-value".to_string());

    store
        .store("mlock-key", &val, &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    let loaded = store
        .load("mlock-key", &key, &mut audit, TEST_SUBJECT_ID)
        .unwrap();
    assert_eq!(
        loaded.value().expose(),
        "mlock-test-value",
        "roundtrip must preserve secret value with mlock active"
    );
}

/// Runs `run` while the kernel locks no page (`RLIMIT_MEMLOCK` 0), then restores the former limit.
/// Fixture trap: the limit is for the whole process, so this first checks that the cell is alone in
/// its process. It does not bind root ([`skip_if_root`]).
fn with_no_lockable_memory<T>(run: impl FnOnce() -> T) -> T {
    crate::test_support::assert_alone_in_process();
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only into the struct handed in, which is initialized.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut saved) };
    assert_eq!(rc, 0, "fixture: the limit of locked memory reads");
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: saved.rlim_max,
    };
    // SAFETY: setrlimit reads the struct only during the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) };
    assert_eq!(rc, 0, "fixture: the limit of locked memory is lowered");
    let result = run();
    // SAFETY: as above, with the limit that was read.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &saved) };
    assert_eq!(rc, 0, "fixture: the limit of locked memory is restored");
    result
}

/// I-45 (b): if no memory can be locked, the store stores, loads, deletes and books in the same
/// way; guard and probe then say that nothing is locked, and the table has no page.
#[test]
fn the_store_answers_and_books_alike_with_and_without_lockable_memory() {
    if skip_if_root() {
        return;
    }
    /// What guard, probe and table say while a guard lives.
    fn locks() -> (bool, bool, bool) {
        let buf = [0u8; 64];
        let guard = MlockGuard::new(&buf);
        (
            guard.is_locked(),
            probe_mlock(),
            guarded_pages_for_test().is_empty(),
        )
    }
    /// The loaded value, and the records of storing, loading and deleting.
    fn trail() -> (String, Vec<[String; 3]>) {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let store = FileSecretStore::new(dir.path());
        let mut audit = KeyedChain::new(&TEST_CHAIN_KEY);
        let (key, value) = (test_key(), SecretValue::new("api-key-12345".to_string()));
        store
            .store("test-key", &value, &key, &mut audit, TEST_SUBJECT_ID)
            .expect("the value is stored");
        let loaded = store
            .load("test-key", &key, &mut audit, TEST_SUBJECT_ID)
            .expect("the value is loaded");
        store
            .delete("test-key", &key, &mut audit, TEST_SUBJECT_ID)
            .expect("the value is deleted");
        audit.verify_chain().expect("the chain verifies");
        let records = audit
            .records()
            .iter()
            .map(|r| [&r.event_kind, &r.detail, &r.resource_ref].map(String::clone))
            .collect();
        (loaded.value().expose().to_string(), records)
    }

    assert_eq!(locks(), (true, true, false), "fixture: mlock is available");
    let with = trail();
    let (said, without) = with_no_lockable_memory(|| (locks(), trail()));

    assert_eq!(
        said,
        (false, false, true),
        "nothing is locked, and they say so"
    );
    assert_eq!(with, without, "the lock changes neither value nor records");
    let expected = [
        ["SECRET_STORE_WRITE", "ss_counter:1", "test-key"],
        ["SECRET_STORE_READ", "ok", "test-key"],
        ["SECRET_STORE_DELETE", "ss_counter:2", "test-key"],
    ];
    assert_eq!(without.0, "api-key-12345");
    assert_eq!(without.1, expected, "one record per operation, no other");
}

/// I-45 (b): a lock for the lifetime keeps its page when a guard on the same page ends.
/// Fixture trap: the page lies wholly in the buffer of the cell, so lock and guard surely share it.
#[test]
fn a_lock_for_the_lifetime_keeps_its_page_when_a_guard_on_it_ends() {
    let page = crate::test_support::page_size();
    let buf = vec![0u8; 2 * page];
    let one = crate::test_support::whole_pages(&buf, page, 1);
    assert!(
        mlock_for_lifetime(&one[..32]),
        "fixture: mlock is available"
    );
    let guard = MlockGuard::new(&one[64..128]);
    assert!(guard.is_locked(), "fixture: the guard locks");
    drop(guard);
    assert!(
        crate::test_support::page_is_locked(one.as_ptr().addr()),
        "the lock for the lifetime keeps its page"
    );
}

/// I-45 (b): a page stays locked until its last guard ends; then it is released.
#[test]
fn a_page_stays_locked_until_its_last_guard_ends() {
    let page = crate::test_support::page_size();
    let buf = vec![0u8; 2 * page];
    let one = crate::test_support::whole_pages(&buf, page, 1);
    let first = MlockGuard::new(&one[..32]);
    let second = MlockGuard::new(&one[64..128]);
    assert!(
        first.is_locked() && second.is_locked(),
        "fixture: mlock is available"
    );
    drop(first);
    assert!(
        crate::test_support::page_is_locked(one.as_ptr().addr()),
        "the second guard still holds the page"
    );
    drop(second);
    assert!(
        !crate::test_support::page_is_locked(one.as_ptr().addr()),
        "the last guard frees the page"
    );
}

/// I-45 (b): a guard across two pages releases only the page that nobody else holds.
#[test]
fn a_guard_across_two_pages_frees_only_the_page_no_one_else_holds() {
    let page = crate::test_support::page_size();
    let buf = vec![0u8; 3 * page];
    let two = crate::test_support::whole_pages(&buf, page, 2);
    assert!(
        mlock_for_lifetime(&two[..32]),
        "fixture: mlock is available"
    );
    let guard = MlockGuard::new(&two[page - 16..page + 16]);
    assert!(guard.is_locked(), "fixture: the guard locks");
    drop(guard);
    assert!(
        crate::test_support::page_is_locked(two.as_ptr().addr()),
        "the first page keeps the lock for the lifetime"
    );
    assert!(
        !crate::test_support::page_is_locked(two[page..].as_ptr().addr()),
        "the second page is free"
    );
}

/// I-45 (b): after the last guard no page is in the table.
#[test]
fn the_page_table_holds_no_page_after_the_last_guard() {
    let buf = vec![0u8; 3 * crate::test_support::page_size()];
    let first = MlockGuard::new(&buf);
    let second = MlockGuard::new(&buf[..64]);
    assert!(
        first.is_locked() && second.is_locked(),
        "fixture: mlock is available"
    );
    assert!(
        !guarded_pages_for_test().is_empty(),
        "fixture: the guards are in the table"
    );
    drop(first);
    drop(second);
    assert_eq!(guarded_pages_for_test(), Vec::<usize>::new());
}
