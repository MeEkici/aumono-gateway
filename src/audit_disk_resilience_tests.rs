//! The chain holds up against a disk that differs: a corrupted file is archived; the full check
//! after N saves that only append finds tampering of the same size; a file that is cut short,
//! missing or torn at the end is written whole again, with a note in the chain.
//! Included via `#[path]` in `audit_tests.rs` (`mod disk_resilience`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

// ── A corrupted file ─────────────────────────────────────────

/// I-3 (F-4): a broken chain on disk does not stop the daemon: the merge archives the file as
/// `.corrupted.json` and notes it in the chain, and the records in memory are written as a new
/// file.
#[test]
fn f4_chain_corruption_archives_and_survives() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The daemon saves 3 records.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();

    // Break the `record_hash` in line 2: with one character more the JSON stays valid, but the hash
    // is wrong.
    // Fixture trap: the size of the file differs too, or the save would append without reading it.
    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3);
    let line2 = lines[1].to_string();
    // Insert a character right behind "record_hash":"
    let marker = "\"record_hash\":\"";
    let pos = line2.find(marker).expect("record_hash field must exist");
    let insert_at = pos + marker.len();
    let corrupted_line = format!("{}X{}", &line2[..insert_at], &line2[insert_at..]);
    let corrupted = format!("{}\n{}\n{}\n", lines[0], corrupted_line, lines[2]);
    std::fs::write(&path, corrupted).unwrap();

    // The daemon has a new record.
    daemon
        .append_text("D4", "ph")
        .expect("test: unexpected audit error");

    // The save reads the file, and its chain does not verify (RecordHashMismatch).
    daemon.merge_and_save(&path).unwrap();

    // D1 to D4, and the note about the archive.
    assert_eq!(daemon.len(), 5);
    daemon.verify_chain().unwrap();
    // The note stays: that a chain was archived, perhaps after tampering, must not be only a line
    // on stderr.
    let skip_ev = daemon
        .records()
        .iter()
        .find(|r| r.event_kind == "AUDIT_MERGE_SKIPPED")
        .expect("corruption archiving must leave a permanent chain record");
    assert_eq!(
        skip_ev.reason_code, "CORRUPTION_ARCHIVED",
        "an archived corruption is booked as CORRUPTION_ARCHIVED"
    );
    assert_eq!(
        skip_ev.detail,
        format!(
            "corruption archived: {} - record_hash mismatch at seq 1;archive_readonly=ok",
            path.with_extension("corrupted.json").display()
        )
    );
    assert_eq!(
        skip_ev.policy_hash, "none",
        "chain maintenance record carries the placeholder (POLICY_SPEC §6)"
    );

    // The corrupted file is archived.
    let corrupted_path = path.with_extension("corrupted.json");
    assert!(
        corrupted_path.exists(),
        "corrupted file must be archived as .corrupted.json"
    );
    // The archive is read-only.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&corrupted_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400, "corrupted archive must be readonly (0o400)");
    }

    // The new file has the records and the note.
    let reloaded = AuditStore::load_from_file(&path, None).unwrap();
    assert_eq!(reloaded.len(), 5);
    reloaded.verify_chain().unwrap();
}

/// Saves D1 to D3 (signed with `key`), lets `corrupt` change the lines of the file, appends D4 and
/// calls `merge_and_save`: the file is archived, and the new one loads. Returns the `detail` of the
/// note about the archive.
/// Fixture trap: the change must alter the size; at the same size saving appends and does not read
/// the disk.
fn merge_after_corrupting(key: Option<[u8; 32]>, corrupt: impl FnOnce(&mut [String])) -> String {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    if let Some(key) = key {
        daemon.set_hmac_key(key);
    }
    for kind in ["D1", "D2", "D3"] {
        daemon.append_text(kind, "ph").expect("fixture: a record");
    }
    daemon
        .save_to_file(&path)
        .expect("fixture: the chain is saved");
    let text = std::fs::read_to_string(&path).expect("fixture: the file reads");
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    assert_eq!(lines.len(), 3, "fixture: D1-D3");
    corrupt(&mut lines);
    let corrupted = lines.join("\n") + "\n";
    assert_ne!(
        corrupted.len(),
        text.len(),
        "FIXTURE TRAP: the size changes"
    );
    std::fs::write(&path, corrupted).expect("fixture: the file is corrupted");
    daemon.append_text("D4", "ph").expect("fixture: D4");

    daemon
        .merge_and_save(&path)
        .expect("the corrupted file is archived and the merge goes on");

    assert!(
        path.with_extension("corrupted.json").is_file(),
        "the corrupted file is archived"
    );
    let reloaded = AuditStore::load_from_file(&path, key.as_ref()).expect("the new file loads");
    assert_eq!(reloaded.len(), 5, "D1-D4 and the archiving record");
    let skipped = daemon
        .records()
        .iter()
        .find(|r| r.event_kind == "AUDIT_MERGE_SKIPPED")
        .expect("the archiving record");
    assert_eq!(skipped.reason_code, "CORRUPTION_ARCHIVED");
    skipped.detail.clone()
}

/// Inserts `extra` behind the first `marker` of the line.
fn insert_after(line: &mut String, marker: &str, extra: &str) {
    let at = line.find(marker).expect("fixture: the field") + marker.len();
    line.insert_str(at, extra);
}

/// A gap in the numbers on disk: the merge archives the file, and the note names the gap.
#[test]
fn a_merge_archives_a_sequence_gap_on_disk() {
    let detail = merge_after_corrupting(None, |lines| {
        let before = lines[1].clone();
        lines[1] = before.replacen("\"seq\":1,", "\"seq\":17,", 1);
        assert_ne!(lines[1], before, "fixture: D2 carries seq 1");
    });
    let expected = AuditError::SequenceMismatch {
        expected: 1,
        got: 17,
    };
    assert!(
        detail.ends_with(&format!(" - {expected};archive_readonly=ok")),
        "{detail}"
    );
}

/// A wrong `prev_hash` on disk: the merge archives the file, and the note names it.
#[test]
fn a_merge_archives_a_broken_prev_hash_on_disk() {
    let detail = merge_after_corrupting(None, |lines| {
        insert_after(&mut lines[1], "\"prev_hash\":\"", "X");
    });
    let expected = AuditError::PrevHashMismatch { seq: 1 };
    assert!(
        detail.ends_with(&format!(" - {expected};archive_readonly=ok")),
        "{detail}"
    );
}

/// A wrong HMAC on disk, while numbers and hashes fit: the merge archives the file, and the note
/// names it.
#[test]
fn a_merge_archives_a_broken_hmac_on_disk() {
    let detail = merge_after_corrupting(Some(TEST_HMAC_KEY), |lines| {
        insert_after(&mut lines[1], "\"record_hmac\":\"", "X");
    });
    let expected = AuditError::HmacMismatch {
        seq: 1,
        earlier_verified: true,
    };
    assert!(
        detail.ends_with(&format!(" - {expected};archive_readonly=ok")),
        "{detail}"
    );
}

/// Replaces the first hex digit in the first `record_hash` of the file: the chain breaks, but the
/// size stays, so a save that only appends does not see it.
fn flip_first_record_hash_size_preserving(path: &std::path::Path) {
    let content = std::fs::read_to_string(path).unwrap();
    let marker = "\"record_hash\":\"";
    let pos = content.find(marker).expect("record_hash field must exist") + marker.len();
    let mut bytes = content.into_bytes();
    bytes[pos] = if bytes[pos] == b'a' { b'b' } else { b'a' };
    std::fs::write(path, bytes).unwrap();
}

/// How many notes about an archived corruption the store has.
fn corruption_events(store: &AuditStore) -> usize {
    store
        .records()
        .iter()
        .filter(|r| r.event_kind == "AUDIT_MERGE_SKIPPED" && r.reason_code == "CORRUPTION_ARCHIVED")
        .count()
}

/// A save that only appends does NOT see tampering of the same size, but after N of them the next
/// save verifies the whole file and finds it. The boundary: nothing is found after exactly N saves,
/// and the one after them finds it.
#[test]
fn s5_forced_verify_detects_size_preserving_tamper() {
    // The constant of the program, so a change of it moves the boundary here too.
    let n = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY as usize;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon = AuditStore::new();
    daemon.append_text("D0", "ph").unwrap();
    daemon.save_to_file(&path).unwrap();

    // Tampering of the same size, in the record that is already saved.
    flip_first_record_hash_size_preserving(&path);

    // N saves that only append: the file always has the size of the last save, so none of them
    // reads the changed line.
    for i in 0..n {
        daemon.append_text(&format!("F{i}"), "ph").unwrap();
        daemon.merge_and_save(&path).unwrap();
    }
    assert_eq!(
        corruption_events(&daemon),
        0,
        "BVA below: after exactly N fast saves NOTHING may be detected"
    );

    // The next save verifies the whole file.
    daemon.append_text("FN1", "ph").unwrap();
    daemon.merge_and_save(&path).unwrap();
    assert_eq!(
        corruption_events(&daemon),
        1,
        "BVA above: save N+1 MUST catch the break of the same size"
    );
}

/// The full check sets the counter back to 0: a SECOND tampering of the same size right after it
/// stays hidden for exactly N saves again, and the one after them finds it.
#[test]
fn s5_counter_resets_after_forced_verify() {
    let n = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY as usize;
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    let mut daemon = AuditStore::new();
    daemon.append_text("D0", "ph").unwrap();
    daemon.save_to_file(&path).unwrap();
    flip_first_record_hash_size_preserving(&path);
    for i in 0..=n {
        daemon.append_text(&format!("A{i}"), "ph").unwrap();
        daemon.merge_and_save(&path).unwrap();
    }
    assert_eq!(
        corruption_events(&daemon),
        1,
        "fixture: the first detection"
    );

    // As if the operator had cleared the archive away. While it is there, a second corruption is an
    // error instead of a second note.
    std::fs::remove_file(path.with_extension("corrupted.json")).unwrap();

    // The second tampering, in the new file.
    flip_first_record_hash_size_preserving(&path);
    for i in 0..n {
        daemon.append_text(&format!("B{i}"), "ph").unwrap();
        daemon.merge_and_save(&path).unwrap();
    }
    assert_eq!(
        corruption_events(&daemon),
        1,
        "the reset works: after N saves since the detection there is NO second event"
    );
    daemon.append_text("BN1", "ph").unwrap();
    daemon.merge_and_save(&path).unwrap();
    assert_eq!(
        corruption_events(&daemon),
        2,
        "save N+1 after the reset catches the second attack"
    );
}

/// Inode and bytes of a file: writing it whole with `atomic_write` makes a new inode, appending
/// keeps the inode and changes the bytes.
pub(super) fn file_stamp(path: &std::path::Path) -> (u64, Vec<u8>) {
    use std::os::unix::fs::MetadataExt;
    let ino = std::fs::metadata(path).expect("fixture: metadata").ino();
    let bytes = std::fs::read(path).expect("fixture: read");
    (ino, bytes)
}

/// The file at `path` is the same one as in `before`, with the same bytes.
#[track_caller]
pub(super) fn assert_untouched(path: &std::path::Path, before: &(u64, Vec<u8>), what: &str) {
    let (ino, bytes) = file_stamp(path);
    assert_eq!(ino, before.0, "{what}: the same file");
    assert!(bytes == before.1, "{what}: the same bytes");
}

/// Saving without a new record does not count and, at the saved size, writes nothing: chain and
/// anchor stay the same files with the same bytes, also after more such saves than bring on the
/// full check.
#[test]
fn saves_without_a_new_record_neither_count_nor_write() {
    let n = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY as usize;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let anchor = path.with_file_name(AUDIT_ANCHOR_FILE);
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key([0x51u8; 32]);
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the first save");
    let chain = file_stamp(&path);
    let anchored = file_stamp(&anchor);

    for _ in 0..n {
        daemon
            .merge_and_save(&path)
            .expect("a save without a new record succeeds");
    }
    assert_eq!(
        daemon.fast_saves_since_verify, 0,
        "a save without a new record does not count"
    );
    daemon
        .merge_and_save(&path)
        .expect("one more save without a new record succeeds");

    assert_untouched(&path, &chain, "the chain");
    assert_untouched(&anchor, &anchored, "the anchor");
}

/// The full check only reads: once the counter is full, the next save with a new record appends to
/// the same file, and the counter starts again.
#[test]
fn the_forced_verify_reads_and_then_appends() {
    let n = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY as usize;
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.append_text("D0", "ph").expect("fixture: D0");
    daemon.save_to_file(&path).expect("fixture: the first save");
    for i in 0..n {
        daemon
            .append_text(&format!("F{i}"), "ph")
            .expect("fixture: a record");
        daemon.merge_and_save(&path).expect("fixture: a fast save");
    }
    assert_eq!(
        daemon.fast_saves_since_verify as usize, n,
        "fixture: the counter is ripe"
    );
    let (ino, bytes) = file_stamp(&path);

    daemon.append_text("V1", "ph").expect("fixture: V1");
    daemon
        .merge_and_save(&path)
        .expect("the save after the forced verify succeeds");

    let (ino_after, bytes_after) = file_stamp(&path);
    assert_eq!(
        ino_after, ino,
        "the forced verify does not replace the file"
    );
    assert!(
        bytes_after.len() > bytes.len() && bytes_after.starts_with(&bytes),
        "the file keeps its bytes and grows by the new record"
    );
    assert_eq!(
        kinds_on_disk(&path, Some(&key)).last().map(String::as_str),
        Some("V1"),
        "the new record ends the verified chain on disk"
    );
    assert_eq!(
        daemon.fast_saves_since_verify, 0,
        "the counter starts again after the verify"
    );
}

/// A saved chain of `count` records with long texts and a key, whose counter is full: the next save
/// with a new record checks the whole file.
fn chain_before_the_full_check(path: &std::path::Path, count: usize) -> AuditStore {
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key([0x51u8; 32]);
    for i in 0..count {
        daemon
            .append_text(&format!("{i:0>500}"), "ph")
            .expect("fixture: a record");
    }
    daemon.save_to_file(path).expect("fixture: the first save");
    daemon.fast_saves_since_verify = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY;
    daemon.append_text("V1", "ph").expect("fixture: V1");
    daemon
}

/// Saves and returns the result with the size of the largest block that the save took.
fn save_and_largest_block(
    daemon: &mut AuditStore,
    path: &std::path::Path,
) -> (Result<(), SaveError>, u64) {
    let watch = crate::test_support::LargestAllocation::start();
    let saved = daemon.merge_and_save(path);
    let largest = u64::try_from(watch.finish()).expect("fixture: a size fits u64");
    (saved, largest)
}

/// The full check of an unchanged file loads no second chain: no block that the save takes grows
/// with the file. The counterpart: a foreign record makes the merge load the whole file, and the
/// same measurement sees that.
#[test]
fn the_full_check_of_an_unchanged_file_loads_no_second_chain() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = chain_before_the_full_check(&path, 400);
    let file = std::fs::metadata(&path).expect("fixture: metadata").len();

    let (saved, largest) = save_and_largest_block(&mut daemon, &path);

    saved.expect("the save succeeds");
    assert_eq!(daemon.fast_saves_since_verify, 0, "the full check ran");
    assert!(
        largest < file / 4,
        "a block of {largest} bytes for a file of {file}"
    );

    let mut other = AuditStore::load_from_file(&path, Some(&[0x51u8; 32])).expect("fixture: load");
    other.append_text("CLI", "ph").expect("fixture: CLI");
    other.save_to_file(&path).expect("fixture: a foreign save");
    daemon.append_text("V2", "ph").expect("fixture: V2");
    let (saved, largest) = save_and_largest_block(&mut daemon, &path);
    saved.expect("the merge succeeds");
    assert!(
        largest >= file,
        "the measurement sees the loaded file: {largest} of {file}"
    );
}

/// The full check of a chain with new records that is not saved yet: it runs, it loads no second
/// chain, and the new records stand in the file.
#[track_caller]
fn assert_the_full_check_holds(store: &mut AuditStore, path: &std::path::Path) {
    let file = std::fs::metadata(path).expect("fixture: metadata").len();
    store.fast_saves_since_verify = crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY;
    store.append_text("V1", "ph").expect("fixture: V1");
    let (saved, largest) = save_and_largest_block(store, path);
    saved.expect("the save succeeds");
    assert_eq!(store.fast_saves_since_verify, 0, "the full check ran");
    assert!(
        largest < file / 4,
        "a block of {largest} bytes for a file of {file}"
    );
    let on_disk = kinds_on_disk(path, Some(&[0x51u8; 32]));
    assert_eq!(on_disk.last().map(String::as_str), Some("V1"));
}

/// After a restart the chain comes from the file. Each loaded record gives its line again byte for
/// byte, also with the fields of TLS, with characters that JSON escapes and with the largest
/// number; otherwise every full check would load a second chain.
#[test]
fn the_full_check_holds_for_a_chain_loaded_from_the_file() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut written = chain_before_the_full_check(&path, 400);
    let mut event = text_event("TLS", "ph");
    event.detail = "quote \" backslash \\ slash / angle <&>";
    event.token_total = u64::MAX;
    event.tls_info = Some(TlsAuditInfo {
        cert_chain_sha256: "ab",
        tls_version: "TLSv1_3",
        cipher_suite: "TLS13_AES_256_GCM_SHA384",
        sni: "example.com",
        peer_addr: "192.0.2.1:443",
    });
    written
        .append_external_record(&event, now_rfc3339(), std::process::id())
        .expect("fixture: a record with TLS");
    written.save_to_file(&path).expect("fixture: save");
    let text = std::fs::read_to_string(&path).expect("fixture: read");
    assert!(
        text.contains(r#"quote \" backslash \\"#),
        "fixture: escaped"
    );
    assert!(text.contains("tls_info"), "fixture: the fields of TLS");

    let mut store = AuditStore::load_from_file(&path, Some(&[0x51u8; 32])).expect("the restart");

    assert_the_full_check_holds(&mut store, &path);
}

/// After a rotation the file begins with the pivot instead of the genesis record.
#[test]
fn the_full_check_holds_for_a_file_that_begins_with_a_pivot() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut chain = KeyedChain::new(&[0x51u8; 32]);
    chain.store.append_text("D0", "ph").expect("fixture: D0");
    chain.merge_and_save(&path).expect("fixture: save");
    chain
        .rotate_now(&path, &dir.path().join("audit-archive"), "uid:9")
        .expect("fixture: a rotation");
    for i in 0..400 {
        chain
            .store
            .append_text(&format!("{i:0>500}"), "ph")
            .expect("fixture: a record");
    }
    chain.merge_and_save(&path).expect("fixture: save");
    let first = kinds_on_disk(&path, Some(&[0x51u8; 32])).remove(0);
    assert_eq!(first, "AUDIT_ROTATION_PIVOT", "fixture: the first record");

    assert_the_full_check_holds(&mut chain.store, &path);
}

/// The full check finds a change that keeps the size at the first byte, in the last record and at
/// the last byte, and a file it cannot read; each ends as the merge judges it.
#[test]
fn the_full_check_finds_a_change_of_the_same_size_anywhere() {
    use std::os::unix::fs::PermissionsExt;
    const MARKER: &str = "\"record_hash\":\"";
    let changed = |at: fn(&str) -> usize, to: fn(u8) -> u8| {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join("audit.json");
        let mut daemon = chain_before_the_full_check(&path, 3);
        let text = std::fs::read_to_string(&path).expect("fixture: read");
        let at = at(&text);
        let mut bytes = text.into_bytes();
        bytes[at] = to(bytes[at]);
        std::fs::write(&path, &bytes).expect("fixture: change a byte");
        let saved = daemon.merge_and_save(&path);
        (dir, path, daemon, saved)
    };

    let (_dir, _, _, saved) = changed(|_| 0, |_| b'[');
    let error = saved.expect_err("a first line that is no record stops the save");
    assert!(
        matches!(&error, SaveError::Unwritten(AuditError::IoError(why)) if why.contains("line 1")),
        "{error}"
    );

    let (_dir, _, daemon, saved) = changed(
        |text| text.rfind(MARKER).expect("fixture: a record_hash") + MARKER.len(),
        |old| if old == b'a' { b'b' } else { b'a' },
    );
    saved.expect("the memory is written as a new file");
    assert_eq!(corruption_events(&daemon), 1, "a digit in the last record");

    let (_dir, path, daemon, saved) = changed(|text| text.len() - 1, |_| b' ');
    saved.expect("the chain is written whole");
    assert_eq!(corruption_events(&daemon), 0, "only the line end is gone");
    let text = std::fs::read_to_string(&path).expect("fixture: read");
    assert!(text.ends_with("}\n"), "the last line has its end again");
    assert_eq!(kinds_on_disk(&path, Some(&[0x51u8; 32])).len(), 4);

    for (mode, what) in [(0o200, "read failed"), (0o400, "open for append failed")] {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join("audit.json");
        let mut daemon = chain_before_the_full_check(&path, 3);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("fixture: chmod");
        let error = daemon
            .merge_and_save(&path)
            .expect_err("a file that cannot be read or not be written stops the save");
        assert!(
            matches!(&error, SaveError::Unwritten(AuditError::IoError(why)) if why.contains(what)),
            "{mode:o}: {error}"
        );
        assert_eq!(
            daemon.fast_saves_since_verify,
            crate::audit::MAX_FAST_SAVES_BETWEEN_VERIFY,
            "{mode:o}: the next save checks again"
        );
    }
}

/// A reader that fails at once.
struct Unreadable;

impl std::io::Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("unreadable"))
    }
}

/// The full check holds only for exactly the saved records: every other end of the file, another
/// key, records from the middle of a chain and a reader that fails are `false`.
#[test]
fn the_full_check_holds_only_for_exactly_the_saved_records() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let daemon = chain_before_the_full_check(&path, 3);
    let file = std::fs::read(&path).expect("fixture: read");
    let saved = &daemon.records[..3];
    let holds = |file: &[u8], saved: &[AuditRecord], key: Option<&[u8; 32]>| {
        save::holds_verified(file, saved, key)
    };

    assert!(holds(&file, saved, Some(&key)), "exactly the records");
    assert!(holds(b"", &[], Some(&key)), "no record and no byte");

    let longer = [file.as_slice(), b"\n"].concat();
    let mut other = file.clone();
    other[file.len() / 2] ^= 1;
    assert!(!holds(&other, saved, Some(&key)), "another byte");
    assert!(!holds(&longer, saved, Some(&key)), "one byte more");
    assert!(
        !holds(&file[..file.len() - 1], saved, Some(&key)),
        "one byte less"
    );
    assert!(
        !holds(&file, &daemon.records[..2], Some(&key)),
        "a record more in the file"
    );
    assert!(
        !holds(&file, &daemon.records, Some(&key)),
        "a record less in the file"
    );
    assert!(!holds(b"\n", &[], Some(&key)), "a byte without a record");
    assert!(!holds(&file, saved, Some(&[0x52u8; 32])), "another key");
    assert!(!holds(&file, saved, None), "no key");
    let first = file
        .iter()
        .position(|&b| b == b'\n')
        .expect("fixture: a line")
        + 1;
    assert!(
        !holds(&file[first..], &saved[1..], Some(&key)),
        "not from the beginning"
    );
    let failing = || std::io::BufReader::new(Unreadable);
    assert!(
        !save::holds_verified(failing(), saved, Some(&key)),
        "a failing reader"
    );
    assert!(
        !save::holds_verified(failing(), &[], Some(&key)),
        "a failing reader at the end"
    );
}

/// A record that does not verify is found although memory and file agree on it: the full check
/// verifies the chain and does not only compare.
#[test]
fn the_full_check_verifies_records_on_which_memory_and_file_agree() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = chain_before_the_full_check(&path, 3);
    let before = std::fs::read_to_string(&path).expect("fixture: read");
    let old = format!("{:0>500}", 1);
    let new = format!("{:0>500}", 7);
    assert_eq!(before.matches(&old).count(), 1, "fixture: one place");
    std::fs::write(&path, before.replace(&old, &new)).expect("fixture: change the file");
    daemon.records[1].event_kind = new;

    daemon
        .merge_and_save(&path)
        .expect("the memory is written as a new file");

    assert_eq!(corruption_events(&daemon), 1);
}

/// Foreign records and no own new ones: the memory takes them over, and the file of the other
/// writer stays as it is; an own record after that follows them in a verified chain.
#[test]
fn foreign_records_without_own_new_ones_leave_the_file_as_it_is() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon
        .save_to_file(&path)
        .expect("fixture: the daemon save");
    let mut cli = AuditStore::load_from_file(&path, Some(&key)).expect("fixture: the cli load");
    cli.append_text("CLI1", "ph").expect("fixture: CLI1");
    cli.save_to_file(&path).expect("fixture: the cli save");
    let written = file_stamp(&path);

    daemon
        .merge_and_save(&path)
        .expect("the save takes over the foreign record");

    assert_untouched(&path, &written, "the file of the other writer");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon
        .merge_and_save(&path)
        .expect("the next save succeeds");
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "CLI1", "D2"],
        "the own record follows the foreign one in a verified chain"
    );
}

/// The anchor is written only for a higher number: saving the whole chain at the same number leaves
/// the file of the anchor as it is.
#[test]
fn the_anchor_is_written_only_for_a_higher_number() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let anchor = path.with_file_name(AUDIT_ANCHOR_FILE);
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key([0x51u8; 32]);
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the first save");
    let anchored = file_stamp(&anchor);

    daemon
        .save_to_file(&path)
        .expect("a full save at the same number succeeds");
    assert_untouched(&anchor, &anchored, "the anchor at the same number");

    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon
        .save_to_file(&path)
        .expect("a save at a higher number succeeds");
    assert_ne!(
        file_stamp(&anchor).1,
        anchored.1,
        "a higher number rewrites the anchor"
    );
}

/// What the save writes after a merge. If the file is clean and has the saved state: the new
/// records, or nothing if there are none. If it is clean and foreign records were taken over
/// without own new ones: nothing. Otherwise the whole chain.
#[test]
fn persist_after_writes_only_what_the_disk_lacks() {
    use crate::audit::save::{persist_after, MergeOutcome, Persist};
    let verified = |on_disk, clean| MergeOutcome::Verified {
        on_disk,
        saved_bytes: 777,
        clean,
    };
    let merged = |same_as_disk, clean| MergeOutcome::Merged {
        last_on_disk: Some(2),
        same_as_disk,
        saved_bytes: 777,
        clean,
    };
    let cases = [
        (
            verified(2, true),
            3,
            Persist::Append { bytes: 777 },
            "the saved state, a new record",
        ),
        (
            verified(2, true),
            2,
            Persist::Nothing { bytes: 777 },
            "the saved state, no new record",
        ),
        (
            verified(2, false),
            3,
            Persist::Full,
            "a rest behind the last line end",
        ),
        (verified(1, true), 3, Persist::Full, "a disk cut short"),
        (
            verified(3, true),
            3,
            Persist::Full,
            "a disk longer than the saved state",
        ),
        (
            merged(true, true),
            3,
            Persist::Nothing { bytes: 777 },
            "foreign records, the same chain",
        ),
        (
            merged(false, true),
            3,
            Persist::Full,
            "own records at a new place",
        ),
        (
            merged(true, false),
            3,
            Persist::Full,
            "foreign records with a rest behind them",
        ),
        (MergeOutcome::Missing, 3, Persist::Full, "no file"),
        (MergeOutcome::Archived, 3, Persist::Full, "an archived file"),
    ];
    for (outcome, held, expected, case) in cases {
        assert_eq!(persist_after(&outcome, 2, held), expected, "{case}");
    }
}

/// The lines of a collector, in their order.
pub(super) fn collected(lines: &crate::report::Collected) -> Vec<String> {
    lines
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, text)| text.clone())
        .collect()
}

/// A file that was cut off at the end is written whole again by the next save, also without a new
/// record, and that does not stay hidden: a note names the missing records, and one line of output
/// the cut.
#[test]
fn a_disk_cut_short_is_written_whole_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    for kind in ["D1", "D2", "D3"] {
        daemon.append_text(kind, "ph").expect("fixture: a record");
    }
    daemon.save_to_file(&path).expect("fixture: the save");
    let whole = std::fs::read(&path).expect("fixture: read");
    let first_line_end = whole
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("fixture: a line end");
    let first_line = whole
        .get(..=first_line_end)
        .expect("fixture: the first line");
    std::fs::write(&path, first_line).expect("fixture: the disk cut short");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the disk whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "D3", "AUDIT_FILE_RESTORED"],
        "the disk carries every record again and the restore behind them"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_RECORDS_MISSING".to_string(),
            "on_disk:1;saved:3;rest_bytes:0".to_string()
        ),
        "the restore names the records the disk lacked"
    );
    assert_eq!(
        collected(&lines),
        ["CRITICAL: audit file cut short (on disk: 1, saved: 3) - restored from memory"],
        "one line names the cut"
    );
}

/// What stands behind the last line end is not continued: the next save writes the file whole
/// without it, and a note names its bytes; in the output there is only the one line from loading.
#[test]
fn a_rest_behind_the_last_line_end_is_written_whole_without_it() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon.save_to_file(&path).expect("fixture: the save");
    let saved = std::fs::read(&path).expect("fixture: read");
    let mut torn = saved.clone();
    torn.extend_from_slice(b"{\"seq\":2,");
    std::fs::write(&path, &torn).expect("fixture: a rest behind the last line end");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the disk whole");

    assert!(
        std::fs::read(&path)
            .expect("read the chain")
            .starts_with(&saved),
        "the disk keeps the saved records and drops the rest"
    );
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore follows the saved records"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:9".to_string()
        ),
        "the restore names the bytes of the rest"
    );
    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the rest keeps the one line of the load"
    );
}

/// The same for a discarded line of a single byte: the note names that byte.
#[test]
fn a_discarded_line_of_one_byte_is_booked() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.output = crate::report::collector().0;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon.save_to_file(&path).expect("fixture: the save");
    let mut torn = std::fs::read(&path).expect("fixture: read");
    torn.push(b'{');
    std::fs::write(&path, &torn).expect("fixture: one byte behind the last line end");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the disk whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore follows the saved records"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:1".to_string()
        ),
        "the restore names the one byte"
    );
}

/// A discarded last line does not count as saved, not even with its line end: the next save writes
/// the file without it, and a note names its bytes with the line end.
#[test]
fn a_discarded_last_line_with_its_line_end_is_written_away_and_booked() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon.save_to_file(&path).expect("fixture: the save");
    let mut torn = std::fs::read(&path).expect("fixture: read");
    torn.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &torn).expect("fixture: a line that is no record, with its line end");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the disk whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore follows the saved records"
    );
    assert!(
        !std::fs::read(&path)
            .expect("read the chain")
            .windows(b"garbage".len())
            .any(|bytes| bytes == b"garbage"),
        "the discarded line is gone from the disk"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:8".to_string()
        ),
        "the restore names the bytes of the line with its line end"
    );
    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the discarded line keeps the one line of the load"
    );
}

/// A store that loads a chain whose discarded last line has a line end does not count that line as
/// saved: its next save does not append behind the line but writes the file without it.
#[test]
fn a_store_loaded_over_a_discarded_last_line_does_not_append_behind_it() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut writer = AuditStore::new();
    writer.set_hmac_key(key);
    writer.append_text("D1", "ph").expect("fixture: D1");
    writer.append_text("D2", "ph").expect("fixture: D2");
    writer.save_to_file(&path).expect("fixture: the save");
    let saved = std::fs::metadata(&path).expect("fixture: the file").len();
    let mut torn = std::fs::read(&path).expect("fixture: read");
    torn.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &torn).expect("fixture: a line that is no record, with its line end");
    let mut store = AuditStore::load_from_file(&path, Some(&key)).expect("the chain loads");
    store.output = crate::report::collector().0;

    assert_eq!(
        store.last_saved_file_bytes, saved,
        "the discarded line counts as unsaved"
    );
    store.append_text("N1", "ph").expect("fixture: N1");
    store.merge_and_save(&path).expect("the save succeeds");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED"],
        "the chain loads with the new record and the restore behind it"
    );
}

/// A missing file is written whole again by the next save, also without a new record, and that does
/// not stay hidden: a note in the chain and one line of output name it.
#[test]
fn a_missing_file_is_written_whole_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the save");
    std::fs::remove_file(&path).expect("fixture: the file removed");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "AUDIT_FILE_RESTORED"],
        "the file carries the chain again and the restore behind it"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_FILE_MISSING".to_string(),
            "on_disk:0;saved:1;rest_bytes:0".to_string()
        ),
        "the restore names the missing file"
    );
    assert_eq!(
        collected(&lines),
        ["CRITICAL: audit file missing - restored from memory (saved: 1)"],
        "one line names the missing file"
    );
}

/// The first save finds no file and notes nothing: nothing was saved before, so nothing is missing.
#[test]
fn a_first_save_books_no_restore() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");

    daemon
        .merge_and_save(&path)
        .expect("the first save writes the file");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1"],
        "the first save writes the record alone"
    );
    assert!(
        collected(&lines).is_empty(),
        "the first save writes no line"
    );
}

/// If the disk lacks records and a torn line stands behind those that are left, the note names the
/// missing records and the bytes of that line.
#[test]
fn a_disk_cut_short_with_a_rest_books_the_missing_records() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    for kind in ["D1", "D2", "D3"] {
        daemon.append_text(kind, "ph").expect("fixture: a record");
    }
    daemon.save_to_file(&path).expect("fixture: the save");
    let whole = std::fs::read(&path).expect("fixture: read");
    let first_line_end = whole
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("fixture: a line end");
    let mut cut = whole
        .get(..=first_line_end)
        .expect("fixture: the first line")
        .to_vec();
    cut.extend_from_slice(b"{\"seq\":1,");
    std::fs::write(&path, &cut).expect("fixture: the disk cut short with a rest");

    daemon
        .merge_and_save(&path)
        .expect("the save writes the disk whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "D3", "AUDIT_FILE_RESTORED"],
        "the disk carries every record again and the restore behind them"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_RECORDS_MISSING".to_string(),
            "on_disk:1;saved:3;rest_bytes:9".to_string()
        ),
        "the restore names the missing records and the rest"
    );
    assert_eq!(
        collected(&lines),
        [
            "warning: last line of the audit file (line 2) is not valid JSON - discarded",
            "CRITICAL: audit file cut short (on disk: 1, saved: 3) - restored from memory",
        ],
        "the line of the load, then the line of the cut"
    );
}

/// If the note about a missing file cannot be appended, saving fails: the disk stays as it was, the
/// store goes back to its state before, and no line claims a restore.
#[test]
fn a_missing_file_whose_restore_cannot_be_booked_stops_the_save() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the save");
    std::fs::remove_file(&path).expect("fixture: the file removed");
    // Fixture trap: behind the highest number every further append fails.
    daemon.records[0].seq = u64::MAX;

    let err = daemon
        .merge_and_save(&path)
        .expect_err("the save stops when the restore cannot be booked");

    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::SequenceExhausted),
        "the error of the restore comes back"
    );
    assert!(!path.exists(), "the disk stays as it was");
    assert_eq!(daemon.len(), 1, "the store falls back to its state before");
    assert!(
        collected(&lines).is_empty(),
        "no line names a restore that did not happen"
    );
}

/// If the note about a file cut short cannot be appended, saving fails: the file stays cut short,
/// the store goes back to its state before, and no line claims a restore.
#[test]
fn a_cut_disk_whose_restore_cannot_be_booked_stops_the_save() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon.save_to_file(&path).expect("fixture: the save");
    let whole = std::fs::read(&path).expect("fixture: read");
    let first_line_end = whole
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("fixture: a line end");
    let first_line = whole
        .get(..=first_line_end)
        .expect("fixture: the first line")
        .to_vec();
    std::fs::write(&path, &first_line).expect("fixture: the disk cut short");
    // Fixture trap: the next number follows the last record in memory; behind the highest number
    // every further append fails.
    daemon.records[1].seq = u64::MAX;

    let err = daemon
        .merge_and_save(&path)
        .expect_err("the save stops when the restore cannot be booked");

    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::SequenceExhausted),
        "the error of the restore comes back"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        first_line,
        "the disk stays cut short"
    );
    assert_eq!(daemon.len(), 2, "the store falls back to its state before");
    assert!(
        collected(&lines).is_empty(),
        "no line names a restore that did not happen"
    );
}

/// If saving fails without changing the disk, the rollback drops the note, and the next save writes
/// it exactly once.
#[test]
fn a_failed_save_drops_the_restore_and_the_next_books_it_once() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    daemon.output = crate::report::collector().0;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.save_to_file(&path).expect("fixture: the save");
    std::fs::remove_file(&path).expect("fixture: the file removed");

    let failed = crate::test_support::with_file_size_limit(1, || daemon.merge_and_save(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the save fails without touching the disk"
    );
    assert!(!path.exists(), "fixture: the disk stays as it was");
    assert_eq!(daemon.len(), 1, "the rollback drops the restore");

    daemon
        .merge_and_save(&path)
        .expect("the next save writes the file");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "AUDIT_FILE_RESTORED"],
        "the restore is booked once"
    );
}

/// Saves the chain D1, D2 with `key` to `path`, appends `tail` and loads the file, as a command of
/// the CLI does.
pub(super) fn a_store_loaded_over(
    path: &std::path::Path,
    key: &[u8; 32],
    tail: &[u8],
) -> AuditStore {
    let mut writer = AuditStore::new();
    writer.set_hmac_key(*key);
    writer.append_text("D1", "ph").expect("fixture: D1");
    writer.append_text("D2", "ph").expect("fixture: D2");
    writer.save_to_file(path).expect("fixture: the save");
    let mut bytes = std::fs::read(path).expect("fixture: read");
    bytes.extend_from_slice(tail);
    std::fs::write(path, &bytes).expect("fixture: the tail behind the chain");
    let mut store = AuditStore::load_from_file(path, Some(key)).expect("fixture: the chain loads");
    store.output = crate::report::collector().0;
    store
}

/// Whether the file at `path` still has the bytes `needle`.
fn disk_holds(path: &std::path::Path, needle: &[u8]) -> bool {
    std::fs::read(path)
        .expect("read the chain")
        .windows(needle.len())
        .any(|bytes| bytes == needle)
}

/// If loading has discarded the last line with its line end, `save_to_file` notes its bytes and
/// writes the file without it; a second save notes nothing more.
#[test]
fn a_whole_save_books_a_discarded_line_with_its_line_end() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    store.append_text("N1", "ph").expect("fixture: N1");

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED"],
        "the restore follows the records"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:8".to_string()
        ),
        "the restore names the bytes of the line with its line end"
    );
    assert!(
        !disk_holds(&path, b"garbage"),
        "the line is gone from the disk"
    );
    store.save_to_file(&path).expect("the second save");
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED"],
        "the second save books nothing more"
    );
}

/// The same for a torn last line without a line end.
#[test]
fn a_whole_save_books_a_torn_line_without_its_line_end() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"{\"seq\":");

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore follows the records"
    );
    assert_eq!(
        last_reason_and_detail(&path, Some(&key)),
        (
            "AUDIT_REST_DISCARDED".to_string(),
            "on_disk:2;saved:2;rest_bytes:7".to_string()
        ),
        "the restore names the bytes of the torn line"
    );
}

/// If loading has discarded nothing, `save_to_file` notes nothing.
#[test]
fn a_whole_save_without_a_discarded_line_books_nothing() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"");
    store.append_text("N1", "ph").expect("fixture: N1");

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1"],
        "no restore"
    );
}

/// If the file ends with a record without a line end, loading keeps the record, and `save_to_file`
/// notes nothing; it adds the line end.
#[test]
fn a_whole_save_after_a_record_without_line_end_books_nothing() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut writer = AuditStore::new();
    writer.set_hmac_key(key);
    writer.append_text("D1", "ph").expect("fixture: D1");
    writer.append_text("D2", "ph").expect("fixture: D2");
    writer.save_to_file(&path).expect("fixture: the save");
    let mut bytes = std::fs::read(&path).expect("fixture: read");
    assert_eq!(bytes.pop(), Some(b'\n'), "fixture: the last line end");
    std::fs::write(&path, &bytes).expect("fixture: the last record without line end");
    let mut store = AuditStore::load_from_file(&path, Some(&key)).expect("the chain loads");
    store.output = crate::report::collector().0;
    assert_eq!(store.len(), 2, "fixture: the record without line end loads");

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(kinds_on_disk(&path, Some(&key)), ["D1", "D2"], "no restore");
    assert!(
        std::fs::read(&path)
            .expect("read the chain")
            .ends_with(b"\n"),
        "the save sets the line end"
    );
}

/// If a merge has noted the discarded line, a later `save_to_file` does not note it again.
#[test]
fn a_whole_save_after_a_merge_over_the_line_books_nothing_more() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    store.append_text("N1", "ph").expect("fixture: N1");
    store
        .merge_and_save(&path)
        .expect("the merge books the line and writes the file whole");
    store.append_text("N2", "ph").expect("fixture: N2");

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED", "N2"],
        "one restore"
    );
}

/// If a save with a merge fails without changing the disk, the next `save_to_file` notes the
/// discarded line exactly once.
#[test]
fn a_failed_merge_leaves_the_line_to_the_next_whole_save() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    store.append_text("N1", "ph").expect("fixture: N1");
    let failed = crate::test_support::with_file_size_limit(1, || store.merge_and_save(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the merge fails without touching the disk"
    );

    store
        .save_to_file(&path)
        .expect("the save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED"],
        "the restore is booked once"
    );
}

/// If the note cannot be appended, `save_to_file` fails before it writes: the disk keeps the line,
/// and a later save notes it.
#[test]
fn a_whole_save_whose_note_cannot_be_booked_writes_nothing() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    let disk_before = std::fs::read(&path).expect("fixture: read");
    // Fixture trap: behind the highest number every further append fails.
    store.records[1].seq = u64::MAX;

    let err = store
        .save_to_file(&path)
        .expect_err("the save stops when the restore cannot be booked");

    assert_eq!(
        err,
        SaveError::Unwritten(AuditError::SequenceExhausted),
        "the error of the restore comes back"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        disk_before,
        "the disk keeps the line"
    );
    store.records[1].seq = 1;
    store
        .save_to_file(&path)
        .expect("the save writes the file whole");
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "a later save books the line"
    );
}

/// If `save_to_file` fails after it has appended the note, without changing the disk, the next one
/// writes the note exactly once.
#[test]
fn a_failed_whole_save_leaves_the_line_to_the_next() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    let disk_before = std::fs::read(&path).expect("fixture: read");
    let failed = crate::test_support::with_file_size_limit(1, || store.save_to_file(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the save fails without touching the disk"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the disk"),
        disk_before,
        "fixture: the disk keeps the line"
    );

    store
        .save_to_file(&path)
        .expect("the next save writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore is booked once"
    );
}

/// If `save_to_file` fails without changing the disk, a merge after it notes the discarded line
/// exactly once.
#[test]
fn a_failed_whole_save_and_a_merge_after_it_book_the_line_once() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = a_store_loaded_over(&path, &key, b"garbage\n");
    let before = (store.len(), store.total_bytes());
    let failed = crate::test_support::with_file_size_limit(1, || store.save_to_file(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the save fails without touching the disk"
    );
    assert_eq!(
        (store.len(), store.total_bytes()),
        before,
        "the store carries no note of a save that wrote nothing"
    );

    store
        .merge_and_save(&path)
        .expect("the merge writes the file whole");

    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "AUDIT_FILE_RESTORED"],
        "the restore is booked once"
    );
}

/// If `save_to_file` has replaced the file, the note stays in memory, even if the sync of the
/// directory fails after that: only a save that wrote nothing takes it back.
#[test]
fn a_whole_save_that_replaced_the_file_keeps_its_note() {
    let key = [0x51u8; 32];
    for unsynced in [false, true] {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let path = dir.path().join("audit.json");
        let mut store = a_store_loaded_over(&path, &key, b"garbage\n");

        let saved = if unsynced {
            crate::test_support::with_unsyncable_dir(dir.path(), || store.save_to_file(&path))
        } else {
            store.save_to_file(&path)
        };

        match (unsynced, &saved) {
            (false, Ok(())) | (true, Err(SaveError::Unfinished(_))) => {}
            _ => panic!("fixture: the save ends as chosen (unsynced: {unsynced}): {saved:?}"),
        }
        assert_eq!(
            store.len(),
            3,
            "the store keeps the note (unsynced: {unsynced})"
        );
        assert_eq!(
            kinds_on_disk(&path, Some(&key)),
            ["D1", "D2", "AUDIT_FILE_RESTORED"],
            "the disk carries the note (unsynced: {unsynced})"
        );
    }
}

/// If loading has named the discarded line, a merge of the same chain, which reads the disk again,
/// does not name it a second time.
#[test]
fn a_merge_after_the_load_names_the_discarded_line_once() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    drop(a_store_loaded_over(&path, &key, b"garbage\n"));
    let (sink, lines) = crate::report::collector();
    let mut store = AuditStore::load_reporting(&path, Some(AuditKey::new(&key)), &sink, None)
        .expect("the chain loads");
    store.append_text("N1", "ph").expect("fixture: N1");

    store
        .merge_and_save(&path)
        .expect("the merge writes the file whole");

    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the load names the line, the merge does not name it again"
    );
}

/// The same for `last_secret_store_counter_with_disk`, which reads the disk again too.
#[test]
fn the_counter_with_the_disk_names_the_discarded_line_once() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    drop(a_store_loaded_over(&path, &key, b"garbage\n"));
    let (sink, lines) = crate::report::collector();
    let store = AuditStore::load_reporting(&path, Some(AuditKey::new(&key)), &sink, None)
        .expect("the chain loads");
    let mut chain = crate::audit::KeyedChain::from_store_for_test(store);

    chain
        .last_secret_store_counter_with_disk(&path)
        .expect("the counter reads the disk");

    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the load names the line, the counter does not name it again"
    );
}

/// If a merge is the first to name a line and its save fails without changing the disk, the next
/// merge does not name the line again.
#[test]
fn a_line_a_failed_merge_named_is_not_named_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut daemon = AuditStore::new();
    daemon.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    daemon.output = sink;
    daemon.append_text("D1", "ph").expect("fixture: D1");
    daemon.append_text("D2", "ph").expect("fixture: D2");
    daemon.save_to_file(&path).expect("fixture: the save");
    let mut torn = std::fs::read(&path).expect("fixture: read");
    torn.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &torn).expect("fixture: a line that is no record");
    daemon.append_text("N1", "ph").expect("fixture: N1");
    let failed = crate::test_support::with_file_size_limit(1, || daemon.merge_and_save(&path));
    assert!(
        matches!(failed, Err(SaveError::Unwritten(_))),
        "fixture: the merge fails without touching the disk"
    );

    daemon
        .merge_and_save(&path)
        .expect("the merge writes the file whole");

    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the first merge names the line, the next does not name it again"
    );
}

/// If `last_secret_store_counter_with_disk` is the first to name a line, its next reading does not
/// name the line again.
#[test]
fn a_line_the_counter_named_is_not_named_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    let (sink, lines) = crate::report::collector();
    store.output = sink;
    store.append_text("D1", "ph").expect("fixture: D1");
    store.append_text("D2", "ph").expect("fixture: D2");
    store.save_to_file(&path).expect("fixture: the save");
    let mut torn = std::fs::read(&path).expect("fixture: read");
    torn.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &torn).expect("fixture: a line that is no record");
    let mut chain = crate::audit::KeyedChain::from_store_for_test(store);

    for _ in 0..2 {
        chain
            .last_secret_store_counter_with_disk(&path)
            .expect("the counter reads the disk");
    }

    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the first read names the line, the second does not name it again"
    );
}

/// A line that was named is not named again, even if a reading in between did not find it, because
/// the line or the whole file was gone.
/// Fixture trap: the file without the line has an empty line instead, or it would have the saved
/// size and would not be read.
#[test]
fn a_named_line_that_returns_is_not_named_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    drop(a_store_loaded_over(&path, &key, b"garbage\n"));
    let with_line = std::fs::read(&path).expect("fixture: read");
    let line_start = with_line
        .len()
        .checked_sub(b"garbage\n".len())
        .expect("fixture: the line closes the file");
    let mut without_line = with_line
        .get(..line_start)
        .expect("fixture: the records")
        .to_vec();
    without_line.push(b'\n');
    let (sink, lines) = crate::report::collector();
    let store = AuditStore::load_reporting(&path, Some(AuditKey::new(&key)), &sink, None)
        .expect("the chain loads");
    let mut chain = crate::audit::KeyedChain::from_store_for_test(store);

    std::fs::write(&path, &without_line).expect("fixture: the line gone");
    chain
        .last_secret_store_counter_with_disk(&path)
        .expect("the counter reads the disk without the line");
    std::fs::remove_file(&path).expect("fixture: the file gone");
    chain
        .last_secret_store_counter_with_disk(&path)
        .expect("the counter reads no file");
    std::fs::write(&path, &with_line).expect("fixture: the line back");
    chain
        .last_secret_store_counter_with_disk(&path)
        .expect("the counter reads the line again");

    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - discarded"],
        "the load names the line, no later read names it again"
    );
}

/// The same text at another line number is another line: a merge names it again.
#[test]
fn the_same_text_at_another_line_is_named_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    drop(a_store_loaded_over(&path, &key, b"garbage\n"));
    let (sink, lines) = crate::report::collector();
    let mut store = AuditStore::load_reporting(&path, Some(AuditKey::new(&key)), &sink, None)
        .expect("the chain loads");
    store.append_text("N1", "ph").expect("fixture: N1");
    store
        .merge_and_save(&path)
        .expect("fixture: the merge writes the file whole");
    assert_eq!(
        kinds_on_disk(&path, Some(&key)),
        ["D1", "D2", "N1", "AUDIT_FILE_RESTORED"],
        "fixture: four lines before the text comes back"
    );
    let mut bytes = std::fs::read(&path).expect("fixture: read");
    bytes.extend_from_slice(b"garbage\n");
    std::fs::write(&path, &bytes).expect("fixture: the same text at another line");

    store
        .merge_and_save(&path)
        .expect("the merge writes the file whole");

    assert_eq!(
        collected(&lines),
        [
            "warning: last line of the audit file (line 3) is not valid JSON - discarded",
            "warning: last line of the audit file (line 5) is not valid JSON - discarded",
        ],
        "each of the two lines is named"
    );
}

/// Another discarded line, of the same length and at the same place but with other bytes, is named
/// again.
#[test]
fn another_line_after_a_named_one_is_named_again() {
    let key = [0x51u8; 32];
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let path = dir.path().join("audit.json");
    drop(a_store_loaded_over(&path, &key, b"garbage\n"));
    let (sink, lines) = crate::report::collector();
    let mut store = AuditStore::load_reporting(&path, Some(AuditKey::new(&key)), &sink, None)
        .expect("the chain loads");
    let mut bytes = std::fs::read(&path).expect("fixture: read");
    let line_start = bytes
        .len()
        .checked_sub(b"garbage\n".len())
        .expect("fixture: the line closes the file");
    bytes.truncate(line_start);
    bytes.extend_from_slice(b"rubbish\n");
    std::fs::write(&path, &bytes).expect("fixture: another line of the same length");
    store.append_text("N1", "ph").expect("fixture: N1");

    store
        .merge_and_save(&path)
        .expect("the merge writes the file whole");

    assert_eq!(
        collected(&lines),
        [
            "warning: last line of the audit file (line 3) is not valid JSON - discarded",
            "warning: last line of the audit file (line 3) is not valid JSON - discarded",
        ],
        "each of the two lines is named"
    );
}

/// The scan does not count a last line that is not valid JSON; it names the line without claiming a
/// cause, and the file keeps it.
#[test]
fn the_scan_counts_a_last_line_that_is_not_json_not() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let audit_path = dir.path().join("audit.json");
    let store = build_rotation_store(&[], 2, Some(ROT_TEST_KEY));
    let mut data = serialize_records_jsonl(store.records()).expect("fixture: serialize");
    data.push_str("garbage\n");
    std::fs::write(&audit_path, &data).expect("fixture: a line that is no record");
    let (sink, lines) = crate::report::collector();

    let scan = scan_audit_file_streaming(&audit_path, &ROT_TEST_KEY, &sink)
        .expect("the scan tolerates the last line");

    assert_eq!(scan.records_count, 2, "the line is not counted");
    assert_eq!(
        collected(&lines),
        ["warning: last line of the audit file (line 3) is not valid JSON - not counted"],
        "one line names it"
    );
    assert_eq!(
        std::fs::read_to_string(&audit_path).expect("read the file"),
        data,
        "the file keeps the line"
    );
}

/// An I/O error is handed on and does NOT archive the file: only a chain that does not verify
/// counts as corrupted.
#[test]
fn f4_io_error_still_propagates() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // The daemon saves 2 records.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();

    // A directory in place of the file: reading it fails.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    // Whatever size the directory has, the save must merge.
    daemon.last_saved_file_bytes = 999; // Force merge path
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");

    let result = daemon.merge_and_save(&path);
    assert!(
        result.is_err(),
        "IO error must propagate as Err, not be treated as corruption"
    );
    // No archive: an I/O error is no corruption.
    let corrupted_path = path.with_extension("corrupted.json");
    assert!(
        !corrupted_path.exists(),
        "IO error must NOT create .corrupted archive"
    );
}

/// If the file is corrupted again while the archive of the first time is still there, saving fails,
/// instead of going on like this without end.
#[test]
fn f4_repeated_corruption_triggers_shutdown() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("audit.json");

    // Breaks the `record_hash` in the first line: valid JSON, a broken chain, and another size of
    // the file, so the save reads it.
    let corrupt_first_line = |p: &std::path::Path| {
        let content = std::fs::read_to_string(p).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert!(!lines.is_empty());
        let line = lines[0].to_string();
        let marker = "\"record_hash\":\"";
        let pos = line.find(marker).unwrap();
        let insert_at = pos + marker.len();
        let corrupted = format!("{}X{}", &line[..insert_at], &line[insert_at..]);
        let mut result = corrupted;
        for l in &lines[1..] {
            result.push('\n');
            result.push_str(l);
        }
        result.push('\n');
        std::fs::write(p, result).unwrap();
    };

    // The daemon saves 2 records.
    let mut daemon = AuditStore::new();
    daemon
        .append_text("D1", "ph")
        .expect("test: unexpected audit error");
    daemon
        .append_text("D2", "ph")
        .expect("test: unexpected audit error");
    daemon.save_to_file(&path).unwrap();

    // The first time: the file is archived, and the daemon goes on.
    corrupt_first_line(&path);
    daemon
        .append_text("D3", "ph")
        .expect("test: unexpected audit error");
    daemon.merge_and_save(&path).unwrap();

    // The archive is there now.
    let corrupted_path = path.with_extension("corrupted.json");
    assert!(corrupted_path.exists());

    // The second time: an error.
    corrupt_first_line(&path);
    daemon
        .append_text("D4", "ph")
        .expect("test: unexpected audit error");
    let result = daemon.merge_and_save(&path);
    let err = result.expect_err("repeated corruption must fail (the archive already exists)");
    assert_eq!(
        err.to_string(),
        format!(
            "audit chain not written: I/O error: audit file corrupted again: record_hash mismatch \
             at seq 0 - move the previous archive out of the gateway home, then try again: {}",
            corrupted_path.display()
        )
    );
}
