//! `gateway audit reanchor` with the built program: the repair of the tail anchor and the secret
//! store after a reset of the chain, what it shows before the question, everything that fails
//! before or after the question, and the hint of `remove` at it.
//! Included via `#[path]` in `cli_daemon_e2e_tests.rs` (`mod reanchor`). ⛔ PATH TRAP: `super::` is
//! `cli::tests::daemon_e2e` here, NOT `cli`.

use super::*;

/// Switches the kill switch on and off again. The reset deletes its signed state, which the start
/// binds exactly to the chain, and `off` stays blocked until an `on`: one after the other restores
/// the state OFF.
fn switch_on_and_off_after_the_reset(home: &std::path::Path) {
    for toggle in [
        &["kill-switch", "on"][..],
        &["kill-switch", "off", "--confirm"][..],
    ] {
        let (code, _, stderr) = run_cli(home, toggle, "test-passphrase-ok\n");
        assert_eq!(code, 0, "{toggle:?} after the reset: {stderr}");
    }
}

/// The repair after a reset of the chain, with the built program: after `add` (the store has
/// counter 1) the chain is corrupted; the start archives it, begins a new one and ends at the tail
/// anchor. Until the repair `secret list` fails there too, and the new chain has no anchor for the
/// store either. `gateway audit reanchor --confirm` attests BOTH with the passphrase, the tail
/// anchor and the counter of the store, and says so. Then the store can be read again, the chain
/// has `SECRET_STORE_REANCHORED` with the counter, and the daemon starts again once the policy
/// anchor and the state of the kill switch are renewed too; the reset lost these as well, and each
/// has its own command. Without this repair the store could not be used any more.
#[test]
fn e2e_audit_reanchor_heals_the_secret_store_after_a_chain_reset() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-heal-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");

    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "info: CRITICAL: corrupted audit file archived (chain verification failed): {}",
            home.join("audit.corrupted.json").display()
        ),
    );
    assert_line(
        &stderr,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 2)),
    );

    // The state before the repair: the chain is below the tail anchor.
    let (code, _, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "before the remedy the store is blocked: {stderr}");
    assert_line(
        &stderr,
        &format!(
            "error: audit corrupted: {}",
            chain_behind_its_tail_anchor(0, 2)
        ),
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "reanchor: {stderr}");
    assert_eq!(
        stdout,
        "secret store re-anchored at counter 1\naudit tail anchor set to seq 1\n"
    );

    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "after the remedy the store is readable: {stderr}");
    assert_eq!(stdout, "anthropic-api-key\n");

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm after the reset: {stderr}");
    switch_on_and_off_after_the_reset(home);
    let ks_state = std::fs::read_to_string(home.join(KILL_SWITCH_FILE))
        .expect("the signed state is there again");
    assert_eq!(ks_state, r#"{"active":false,"seq":2}"#);
    let (_daemon, reaper) = start_daemon_for_test(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(
        resp.status,
        200,
        "the daemon runs after the remedy: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");

    let chain = stopped_chain(home);
    let reanchored: Vec<_> = chain
        .records()
        .iter()
        .filter(|r| r.event_kind == "SECRET_STORE_REANCHORED")
        .collect();
    assert_eq!(reanchored.len(), 1, "exactly one record of the attestation");
    let (number, writer) = (reanchored[0].detail.split_once(';')).expect("the command is named");
    assert_eq!((number, behind_the_writer(writer)), ("ss_counter:1", ""));
    assert_eq!(reanchored[0].action, "secret_store");
    let uid = unsafe { libc::getuid() };
    assert_eq!(
        reanchored[0].subject_id,
        format!("uid:{uid}"),
        "the operator attests, not the system"
    );
    assert_eq!(reanchored[0].resource_ref, "");
    assert_eq!(
        chain.last_secret_store_counter(),
        Ok(Some(1)),
        "the record is the anchor"
    );
}

/// Creates the chain after the reset as in
/// `e2e_audit_reanchor_heals_the_secret_store_after_a_chain_reset`, with a line behind it that is
/// no record, and runs `audit reanchor --confirm` over it. Returns the exit code, stdout, stderr
/// and the records of the chain afterwards.
fn reanchor_over_a_discarded_line(
    home: &std::path::Path,
) -> (i32, String, String, Vec<serde_json::Value>) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-heal-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "fixture: the start resets the chain and stops at the tail anchor: {stderr}"
    );
    let audit_path = home.join(AUDIT_FILE);
    let mut chain = std::fs::read(&audit_path).expect("fixture: read the new chain");
    chain.extend_from_slice(b"garbage\n");
    std::fs::write(&audit_path, &chain).expect("fixture: a line that is no record");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );

    let records = std::fs::read_to_string(&audit_path)
        .expect("read the chain")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a record"))
        .collect();
    (code, stdout, stderr, records)
}

/// If the load before the repair dropped the last line of the new chain, there is a note behind the
/// anchor of the store; the tail anchor on the disk covers the end of the chain, which is this
/// note, and the output names it.
#[test]
fn e2e_audit_reanchor_over_a_discarded_line_anchors_the_end_of_the_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();

    let (code, stdout, stderr, records) = reanchor_over_a_discarded_line(home);

    assert_eq!(code, 0, "reanchor: {stderr}");
    let last = records.last().expect("the chain carries records");
    assert_eq!(
        last["event_kind"], "AUDIT_FILE_RESTORED",
        "fixture: the restore ends the chain"
    );
    let last_seq = last["seq"].as_u64().expect("the record carries its seq");
    let audit_path = home.join(AUDIT_FILE);
    let anchor = std::fs::read(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .expect("read the tail anchor");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    assert_eq!(
        crate::audit::decode_anchor(&anchor, &key),
        Some(last_seq),
        "the tail anchor on disk covers the end of the chain"
    );
    assert_line(&stdout, &format!("audit tail anchor set to seq {last_seq}"));
}

/// `audit reanchor` names a dropped line once, although it loads the chain a second time after the
/// question. Behind that line come the anchor of the store and the note, so its number is the
/// number of records afterwards minus one.
#[test]
fn e2e_audit_reanchor_names_a_discarded_line_once() {
    let dir = crate::test_support::tempdir().unwrap();

    let (code, _, stderr, records) = reanchor_over_a_discarded_line(dir.path());

    assert_eq!(code, 0, "reanchor: {stderr}");
    let line = records
        .len()
        .checked_sub(1)
        .expect("fixture: anchor and restore follow the line");
    assert_eq!(
        crate::cli::test_helpers::discarded_line_warnings(&stderr),
        [format!(
            "warning: last line of the audit file (line {line}) is not valid JSON - discarded"
        )],
        "the command names the line once: {stderr}"
    );
}

/// Before the question, `audit reanchor` shows the chain that it will write: behind the anchor of
/// the store the note about the dropped line, exactly once.
#[test]
fn e2e_audit_reanchor_over_a_discarded_line_shows_the_chain_it_writes() {
    let dir = crate::test_support::tempdir().unwrap();

    let (code, _, stderr, records) = reanchor_over_a_discarded_line(dir.path());

    assert_eq!(code, 0, "reanchor: {stderr}");
    let kinds: Vec<&str> = records
        .iter()
        .map(|record| {
            record["event_kind"]
                .as_str()
                .expect("a record carries its kind")
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "KILL_SWITCH_RESET_ON_AUDIT_RESET",
            "SECRET_STORE_REANCHORED",
            "AUDIT_FILE_RESTORED"
        ],
        "one restore behind the store anchor"
    );
    assert!(
        stderr.contains("audit chain to be anchored:\n  records:  3\n  last seq: 2\n"),
        "the summary names the chain the command writes: {stderr}"
    );
}

/// If the note about the dropped line cannot be appended, since the anchor of the store takes the
/// last number, `audit reanchor` ends with exit 1 and the reason before it shows anything; the
/// chain and the tail anchor stay as they were.
/// Fixture trap: the chain begins at `u64::MAX - 1`, as behind a pivot, and has no anchor for the
/// store; saving it raises the tail anchor to it.
#[test]
fn e2e_audit_reanchor_ends_before_its_summary_when_the_note_cannot_be_booked() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-edge-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let mut edge = crate::audit::KeyedChain::new(&key);
    edge.start_at_seq_for_test(u64::MAX - 1);
    edge.append_text_for_test("EDGE", "")
        .expect("fixture: a record before the last number");
    edge.save_to_file(&audit_path)
        .expect("fixture: the chain at the edge of its numbers");
    let mut chain = std::fs::read(&audit_path).expect("fixture: read the chain");
    chain.extend_from_slice(b"garbage\n");
    std::fs::write(&audit_path, &chain).expect("fixture: a line that is no record");
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let anchor_before = std::fs::read(&anchor_path).expect("fixture: read the tail anchor");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(
        (code, stderr.lines().last()),
        (
            1,
            Some("error: audit: audit sequence space exhausted (u64::MAX)")
        ),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("audit chain to be anchored:"),
        "no summary of a chain that cannot be written: {stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("read the chain"),
        chain,
        "the chain stays"
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("read the tail anchor"),
        anchor_before,
        "the tail anchor stays"
    );
}

/// If the chain has its anchor for the store and only the tail anchor differs, `audit reanchor`
/// does not write the chain: it shows the chain on the disk, the anchor covers its last record, and
/// the line that the load drops stays for the next save.
#[test]
fn e2e_audit_reanchor_of_the_tail_alone_leaves_a_discarded_line() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-keep-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let text = std::fs::read_to_string(&audit_path).expect("fixture: read the chain");
    let mut lines: Vec<&str> = text.lines().collect();
    let removed = lines.pop().expect("fixture: the chain carries records");
    assert!(
        removed.contains("\"event_kind\":\"POLICY_UPDATED\""),
        "fixture: the record behind the store anchor: {removed}"
    );
    assert!(
        lines.len() == 2 && lines[1].contains("\"event_kind\":\"SECRET_STORE_WRITE\""),
        "fixture: init and the store anchor stay: {lines:?}"
    );
    let chain = format!("{}\ngarbage\n", lines.join("\n"));
    std::fs::write(&audit_path, &chain)
        .expect("fixture: the chain below its tail anchor, a line that is no record");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );

    assert_eq!(code, 0, "reanchor: {stderr}");
    assert!(
        stderr.contains("audit chain to be anchored:\n  records:  2\n  last seq: 1\n"),
        "the summary names the chain on disk: {stderr}"
    );
    assert!(
        !stderr.contains("secret store:"),
        "fixture: the chain carries its store anchor: {stderr}"
    );
    let anchor = std::fs::read(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .expect("read the tail anchor");
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    assert_eq!(
        crate::audit::decode_anchor(&anchor, &key),
        Some(1),
        "the tail anchor on disk covers the last record"
    );
    assert_line(&stdout, "audit tail anchor set to seq 1");
    assert_eq!(
        std::fs::read_to_string(&audit_path).expect("read the chain"),
        chain,
        "the command writes no chain: the line stays for the next save"
    );
}

/// If the chain fits its tail anchor after a reset but has no anchor for the store, `remove` cannot
/// delete the secret, because of the rule against a rollback: the capability is gone from the
/// policy, the key is still there, and the command ends with exit 1. The hint names the way out,
/// `gateway audit reanchor --confirm`, and not only `secret delete`, which fails in the same state.
/// Fixture: the tail anchor is set to the end of the new chain; otherwise every load of a command
/// would fail at it before the store decides.
#[test]
fn e2e_remove_after_a_chain_reset_points_to_reanchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-remove-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let reset_seq = stopped_chain(home)
        .records()
        .last()
        .expect("the new chain has records")
        .seq;
    crate::audit::write_anchor(&audit_path, reset_seq, &key).expect("fixture: tail anchor");
    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm after the reset: {stderr}");

    let (code, _, stderr) = run_cli(
        home,
        &["remove", "anthropic", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(
        code, 1,
        "the key that is still there is a leftover: {stderr}"
    );
    assert_line(&stderr, "provider 'anthropic' removed.");
    assert_line(
        &stderr,
        &format!(
            "error: secret delete failed: {}",
            test_helpers::ROLLBACK_DETECTED
        ),
    );
    assert_line(
        &stderr,
        "hint:  then remove the leftover entry with 'gateway secret delete <name>'",
    );
}

/// `audit reanchor` writes nothing before its question is answered: with `n` the chain and the tail
/// anchor keep every byte and the store stays blocked, although the counter was already shown
/// BEFORE the question. Afterwards the tail anchor blocks every load of a command, and behind it
/// the store does. The cell uses a PTY, since without `--confirm` the question needs a terminal.
#[test]
fn e2e_audit_reanchor_n_leaves_store_and_anchor_untouched() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-keep-me\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) =
        run_cli_pty(home, &["audit", "reanchor"], "test-passphrase-ok\nn\n");
    assert_eq!(code, 1, "`n` aborts: {stdout}\n{stderr}");
    assert!(
        stderr.ends_with(
            "audit chain to be anchored:\n  records:  2\n  last seq: 1\n  secret store: no \
             anchor in the chain — will be re-anchored at counter 1\nAnchor this chain state? \
             [y/N] aborted — anchor unchanged\n"
        ),
        "the counter comes BEFORE the question, the abort after it: {stderr}"
    );
    assert!(
        !stdout.contains("re-anchored"),
        "nothing carried out: {stdout}"
    );

    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before,
        "the chain is byte-identical"
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before,
        "the tail anchor is byte-identical"
    );
    assert_eq!(stopped_chain(home).last_secret_store_counter(), Ok(None));
    // The tail anchor comes before the store: after `n` the chain is still below it, and every load
    // of a command with the key ends there.
    let (code, _, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "the CLI stays blocked at the tail anchor: {stderr}"
    );
    assert_line(
        &stderr,
        &format!(
            "error: audit corrupted: {}",
            chain_behind_its_tail_anchor(0, 2)
        ),
    );
    // Fixture: the tail anchor is at the end of the chain; behind it the store decides, and it is
    // still blocked.
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let reset_seq = stopped_chain(home)
        .records()
        .last()
        .expect("the chain has records")
        .seq;
    crate::audit::write_anchor(&audit_path, reset_seq, &key).expect("fixture: tail anchor");
    let (code, _, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the store stays blocked: {stderr}");
    assert_line(
        &stderr,
        &format!("error: {}", test_helpers::ROLLBACK_DETECTED),
    );
}

/// If the tail anchor already fits and only the anchor of the store is missing, that is not
/// "nothing to do": the store is attested, and the tail anchor moves on to the new record.
/// Fixture: the tail anchor is at the end of the new chain, as when a chain has grown past the old
/// anchor.
/// The fixture checks itself: before that the store is blocked.
#[test]
fn e2e_audit_reanchor_heals_the_store_even_when_the_tail_anchor_matches() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-tail-ok\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let reset_seq = stopped_chain(home)
        .records()
        .last()
        .expect("the new chain has records")
        .seq;
    crate::audit::write_anchor(&audit_path, reset_seq, &key).expect("fixture: tail anchor");
    let (code, _, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "FIXTURE CHECKS ITSELF: the store is blocked: {stderr}"
    );
    assert_line(
        &stderr,
        &format!("error: {}", test_helpers::ROLLBACK_DETECTED),
    );
    // Fixture trap: `secret list` records its failure in the chain, and the tail anchor follows it,
    // so the state is measured AFTER the fixture has checked itself.
    let last_seq = stopped_chain(home)
        .records()
        .last()
        .expect("the chain has records")
        .seq;
    assert_eq!(
        read_anchor_seq(&audit_path),
        last_seq,
        "fixture: the tail anchor matches"
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "reanchor: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "secret store re-anchored at counter 1\naudit tail anchor set to seq {}\n",
            last_seq + 1
        ),
        "a missing store anchor is work to do, and the tail anchor covers the new record"
    );
    assert_eq!(read_anchor_seq(&audit_path), last_seq + 1);
    assert_eq!(stopped_chain(home).last_secret_store_counter(), Ok(Some(1)));
    let (code, stdout, stderr) = run_cli(home, &["secret", "list"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "after the remedy the store is readable: {stderr}");
    assert_eq!(stdout, "anthropic-api-key\n");
}

/// Without a store file, `audit reanchor` repairs only the tail anchor: no record that attests the
/// store and no line about it. The daemon starts again once the policy anchor and the state of the
/// kill switch are renewed too.
#[test]
fn e2e_audit_reanchor_without_a_store_heals_only_the_tail_anchor() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    // Fixture trap: after `init` alone the chain has ONE record, and so has the new chain after the
    // reset; the tail anchor would fit then, and there would be nothing to repair. Switching the
    // kill switch on and off gives three records without a store.
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    assert_line(
        &stderr,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 3)),
    );
    assert!(
        !crate::secret_store::FileSecretStore::new(home).file_exists(),
        "fixture: no store"
    );

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "reanchor: {stderr}");
    assert!(
        stderr.ends_with(&format!(
            "{}\naudit chain to be anchored:\n  records:  1\n  last seq: 0\n",
            chain_behind_its_tail_anchor(0, 3)
        )),
        "the reason comes before the work, and without a store there is no store line: {stderr}"
    );
    let audit_path = home.join(AUDIT_FILE);
    let chain = stopped_chain(home);
    let last_seq = chain.records().last().expect("the chain has records").seq;
    assert_eq!(
        stdout,
        format!("audit tail anchor set to seq {last_seq}\n"),
        "the tail anchor is at the end of the chain, no step for the store"
    );
    assert_eq!(read_anchor_seq(&audit_path), last_seq);
    assert!(
        chain
            .records()
            .iter()
            .all(|r| r.event_kind != "SECRET_STORE_REANCHORED"),
        "no record of an attestation without a store"
    );

    let (code, _, stderr) = run_cli(
        home,
        &["policy", "confirm", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "policy confirm after the reset: {stderr}");
    switch_on_and_off_after_the_reset(home);
    let (_daemon, reaper) = start_daemon_for_test(home);
    let resp = admin_exchange(
        home,
        &crate::test_support::http_request("GET", "/status", &[], b""),
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let (code, _, stderr) = run_cli(home, &["stop"], "");
    assert_eq!(code, 0, "stop: {stderr}");
    reaper.join().expect("reaper join").expect("daemon wait");
}

/// If the tail anchor fits and the store needs nothing (here there is none), there is nothing to
/// do: exit 0, no question, and the chain and the anchor keep every byte.
#[test]
fn e2e_audit_reanchor_with_nothing_to_heal_is_a_no_op() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");
    let last_seq = stopped_chain(home).records().last().expect("Records").seq;

    // Without `--confirm` and without a terminal: the answer comes BEFORE any question, since there
    // is nothing to confirm.
    let (code, stdout, stderr) = run_cli(home, &["audit", "reanchor"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        stdout,
        format!("audit tail anchor already matches the chain (seq {last_seq}) — nothing to do\n")
    );
    assert!(
        !stderr.contains("requires --confirm"),
        "no question: {stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// If there is something to confirm, `audit reanchor` demands the flag `--confirm` without a
/// terminal and writes nothing.
#[test]
fn e2e_audit_reanchor_refuses_without_confirm_when_not_a_terminal() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    // Fixture trap: the chain before the reset has to be longer than the one after it, or there is
    // nothing to confirm.
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    assert_line(
        &stderr,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 3)),
    );
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) = run_cli(home, &["audit", "reanchor"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert_line(
        &stderr,
        "error: audit reanchor requires --confirm flag in non-interactive mode",
    );
    assert!(!stdout.contains("anchor set"), "nothing written: {stdout}");
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// A wrong passphrase does not open the root file. That comes BEFORE the check of the chain, the
/// step for the store and any question: nothing is attested and nothing is written.
#[test]
fn e2e_audit_reanchor_rejects_a_wrong_passphrase_before_touching_anything() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["add", "anthropic", "--confirm"],
        "test-passphrase-ok\nsk-wrong-pass\n",
    );
    assert_eq!(code, 0, "add: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "the start after the damage breaks off: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "wrong-passphrase-of-length\n",
    );
    assert_eq!(
        (code, stderr.as_str()),
        (
            1,
            "error: key_root.bin does not open with this passphrase\n"
        ),
        "{stdout}"
    );
    assert!(stdout.is_empty(), "nothing carried out: {stdout}");
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );

    // A passphrase that is too short already fails when it is read, before any key is derived.
    let (code, stdout, stderr) = run_cli(home, &["audit", "reanchor", "--confirm"], "short\n");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert_line(
        &stderr,
        "error: passphrase: passphrase too short (minimum 15 characters)",
    );
    assert!(stdout.is_empty(), "nothing carried out: {stdout}");
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// If `audit.json` has a chain under a foreign key, `audit reanchor` ends before it shows anything:
/// exit 1 with the diagnosis of the chain, and the chain and the tail anchor unchanged. A foreign
/// chain is never anchored.
/// Fixture trap: the hashes of the foreign chain are intact and only its HMAC differs; the
/// passphrase opens the root file of the home. The foreign chain is created in a second directory,
/// and only its file replaces that of the home, whose tail anchor stays.
#[test]
fn e2e_audit_reanchor_ends_before_it_shows_when_the_chain_is_not_the_chain_of_this_home() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let elsewhere = crate::test_support::tempdir().unwrap();
    let mut foreign = crate::audit::KeyedChain::new(&TEST_CHAIN_KEY);
    crate::cli_util::anchor_policy(test_offline_policy(), &mut foreign, "uid:9999")
        .expect("fixture: a record of the foreign chain");
    foreign
        .save_to_file(&elsewhere.path().join(AUDIT_FILE))
        .expect("fixture: the foreign chain");
    std::fs::copy(elsewhere.path().join(AUDIT_FILE), &audit_path)
        .expect("fixture: the foreign chain in the home");
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    let refusal = test_helpers::changed_chain(
        "audit: INVALID — HMAC mismatch at seq 0 - first record checked, chain hashes are \
         intact: the chain was altered from this record on, or it is not the chain of this home",
    );
    assert_eq!((code, stderr), (1, format!("{refusal}\n")), "{stdout}");
    assert!(stdout.is_empty(), "nothing carried out: {stdout}");
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// A root file that is missing after `init` is a sign of tampering: the command is refused before a
/// passphrase is read.
#[test]
fn e2e_audit_reanchor_refuses_when_the_key_root_file_was_deleted_after_init() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    std::fs::remove_file(home.join(crate::cli_util::KEY_ROOT_FILE))
        .expect("fixture: the key root file");

    let (code, stdout, stderr) = run_cli(home, &["audit", "reanchor", "--confirm"], "");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert_eq!(stderr, key_root_missing(home));
}

/// Brings a home into the state in which `audit reanchor` has something to confirm: switching the
/// kill switch on and off makes the chain longer than the one after the reset, a corrupted last
/// record makes the start reset it, and the tail anchor then stops the start.
fn reset_chain_below_its_tail_anchor(home: &std::path::Path) {
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let (code, _, stderr) = run_cli(home, &["kill-switch", "on"], "test-passphrase-ok\n");
    assert_eq!(code, 0, "kill-switch on: {stderr}");
    let (code, _, stderr) = run_cli(
        home,
        &["kill-switch", "off", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(code, 0, "kill-switch off: {stderr}");
    corrupt_last_audit_record(home);
    let (code, _, stderr) = run_cli(home, &["start"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "fixture: the start after the damage breaks off: {stderr}"
    );
    assert_line(
        &stderr,
        &format!("error: {}", chain_behind_its_tail_anchor(0, 3)),
    );
}

/// Acts as a second writer under the audit lock, without waiting for it: anchors the policy of the
/// home again and saves; returns the chain and the tail anchor afterwards.
fn append_a_confirmation_under_the_lock(
    home: &std::path::Path,
    key: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let audit_path = home.join(AUDIT_FILE);
    let mut lock = AuditLock::try_acquire(&audit_path).map_err(|e| e.to_string())?;
    let mut chain = lock
        .load_without_tail_anchor(key)
        .map_err(|e| e.to_string())?;
    let json = std::fs::read_to_string(home.join(POLICY_FILE)).map_err(|e| e.to_string())?;
    crate::cli_util::anchor_policy(&json, &mut *chain, "uid:9998").map_err(|e| e.to_string())?;
    chain.save_to_file(&audit_path).map_err(|e| e.to_string())?;
    drop(chain);
    drop(lock);
    let chain_bytes = std::fs::read(&audit_path).map_err(|e| e.to_string())?;
    let anchor_bytes = std::fs::read(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .map_err(|e| e.to_string())?;
    Ok((chain_bytes, anchor_bytes))
}

/// While `audit reanchor` waits for the answer, the audit lock is free; after "y" the tail anchor
/// is at the end of the chain.
/// Fixture trap: the probe takes the lock without waiting and frees it at once; if it held the lock
/// past the answer, the command would wait for it.
#[test]
fn e2e_audit_reanchor_leaves_the_audit_lock_free_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    reset_chain_below_its_tail_anchor(home);
    let audit_path = home.join(AUDIT_FILE);
    let mut probe = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["audit", "reanchor"],
        "test-passphrase-ok\n",
        "Anchor this chain state? [y/N] ",
        || {
            probe = Some(
                AuditLock::try_acquire(&audit_path)
                    .map(drop)
                    .map_err(|e| e.to_string()),
            );
        },
        "y\n",
    );
    assert_eq!(
        probe,
        Some(Ok(())),
        "the audit lock must be free while the command asks: {stderr}"
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let last_seq = stopped_chain(home)
        .records()
        .last()
        .expect("the chain has records")
        .seq;
    assert_eq!(read_anchor_seq(&audit_path), last_seq);
}

/// If the chain changes between what is shown and the answer, `audit reanchor` writes nothing: exit
/// 1 with the reason, and the chain and the tail anchor as the other writer left them.
/// Fixture trap: the other writer takes the lock without waiting; if the command held it during the
/// question, that alone would fail.
#[test]
fn e2e_audit_reanchor_writes_nothing_when_the_chain_changes_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    reset_chain_below_its_tail_anchor(home);
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let mut written = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["audit", "reanchor"],
        "test-passphrase-ok\n",
        "Anchor this chain state? [y/N] ",
        || {
            written = Some(append_a_confirmation_under_the_lock(home, &key));
        },
        "y\n",
    );
    let (chain_after, anchor_after) = written
        .expect("fixture: the cell writes while the command asks")
        .expect("fixture: the other writer takes the lock and saves");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(
            "[y/N] error: audit chain changed during confirmation - run 'gateway audit reanchor' \
             again\n"
        ),
        "{stderr}"
    );
    assert!(!stdout.contains("anchor set"), "nothing written: {stdout}");
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_after
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_after
    );
}

/// Acts as another writer that replaces the chain under the audit lock by a new one with one
/// record, the anchor of the policy of the home; returns the chain and the tail anchor afterwards.
fn replace_with_a_one_record_chain(
    home: &std::path::Path,
    key: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let audit_path = home.join(AUDIT_FILE);
    let json = std::fs::read_to_string(home.join(POLICY_FILE)).map_err(|e| e.to_string())?;
    let mut chain = crate::audit::KeyedChain::new(key);
    crate::cli_util::anchor_policy(&json, &mut chain, "uid:9998").map_err(|e| e.to_string())?;
    let mut lock = AuditLock::try_acquire(&audit_path).map_err(|e| e.to_string())?;
    lock.hold(chain)
        .save_to_file(&audit_path)
        .map_err(|e| e.to_string())?;
    drop(lock);
    let chain_bytes = std::fs::read(&audit_path).map_err(|e| e.to_string())?;
    let anchor_bytes = std::fs::read(audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE))
        .map_err(|e| e.to_string())?;
    Ok((chain_bytes, anchor_bytes))
}

/// If another writer replaces the chain by a different one of the same length, `audit reanchor`
/// writes nothing: exit 1 with the reason, and the chain and the tail anchor as the other one left
/// them.
/// Fixture trap: the new chain has as many records as the shown one; only their content differs.
#[test]
fn e2e_audit_reanchor_writes_nothing_when_an_equally_long_chain_replaces_it_while_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    reset_chain_below_its_tail_anchor(home);
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let key = derive_test_hmac_key(home, b"test-passphrase-ok");
    let hashes = |chain: crate::audit::KeyedChain| {
        chain
            .records()
            .iter()
            .map(|r| r.record_hash.clone())
            .collect::<Vec<_>>()
    };
    let shown = hashes(stopped_chain(home));
    let mut written = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["audit", "reanchor"],
        "test-passphrase-ok\n",
        "Anchor this chain state? [y/N] ",
        || {
            written = Some(replace_with_a_one_record_chain(home, &key));
        },
        "y\n",
    );
    let (chain_after, anchor_after) = written
        .expect("fixture: the cell writes while the command asks")
        .expect("fixture: the other writer takes the lock and saves");
    let replaced = hashes(stopped_chain(home));
    assert_eq!(
        replaced.len(),
        shown.len(),
        "fixture: the new chain is as long as the shown one"
    );
    assert_ne!(replaced, shown, "fixture: the new chain differs");
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(
            "[y/N] error: audit chain changed during confirmation - run 'gateway audit reanchor' \
             again\n"
        ),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_after
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_after
    );
}

/// If the audit lock cannot be taken after the answer, `audit reanchor` writes nothing: exit 1 with
/// the reason, and the chain and the tail anchor unchanged.
#[test]
fn e2e_audit_reanchor_writes_nothing_when_the_audit_lock_fails_after_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    reset_chain_below_its_tail_anchor(home);
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["audit", "reanchor"],
        "test-passphrase-ok\n",
        "Anchor this chain state? [y/N] ",
        || make_audit_lock_unopenable(home),
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "[y/N] error: audit lock: I/O error: cannot open audit.json.lock: {}\n",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// If the chain no longer passes the check after the answer, `audit reanchor` writes nothing: exit
/// 1 with the reason, the chain as the other writer left it, and the tail anchor unchanged.
#[test]
fn e2e_audit_reanchor_writes_nothing_when_the_chain_breaks_after_it_asks() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    reset_chain_below_its_tail_anchor(home);
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");
    let mut broken = None;

    let (code, stdout, stderr) = run_cli_pty_staged(
        home,
        &["audit", "reanchor"],
        "test-passphrase-ok\n",
        "Anchor this chain state? [y/N] ",
        || {
            corrupt_last_audit_record(home);
            broken = Some(std::fs::read(&audit_path).expect("audit.json is readable"));
        },
        "y\n",
    );
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(
        stderr.ends_with(&format!(
            "[y/N] {}\n",
            test_helpers::changed_chain("audit: INVALID — record_hash mismatch at seq 0")
        )),
        "{stderr}"
    );
    assert_eq!(
        Some(std::fs::read(&audit_path).expect("audit.json is readable")),
        broken,
        "the command writes nothing"
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// If the audit lock cannot be taken already before anything is shown, `audit reanchor` ends there:
/// exit 1 with the reason, and the chain and the tail anchor unchanged.
/// Fixture trap: `init` writes the chain without the lock, so there is no lock file afterwards, and
/// the directory takes its place.
#[test]
fn e2e_audit_reanchor_ends_before_it_shows_when_the_audit_lock_does_not_open() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");
    let lock_path = audit_path.with_extension("json.lock");
    assert!(
        !lock_path.exists(),
        "FIXTURE CHECKS ITSELF: the lock file is missing after init"
    );
    std::fs::create_dir(&lock_path).expect("fixture: a directory in the place of the lock file");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    let expected = format!(
        "error: audit lock: I/O error: cannot open audit.json.lock: {}",
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (1, Some(expected.as_str())),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("audit chain to be anchored:"),
        "nothing shown: {stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// If the store key of the home does not open the store file, `audit reanchor` ends before it shows
/// anything: exit 1 with the reason, and the chain, the tail anchor and the store file unchanged. A
/// foreign store is never attested.
/// Fixture trap: the store file is created in a second directory with the test key of the cells and
/// not with that of the home; the chain of the home has no anchor for the store, or the command
/// would decrypt nothing.
#[test]
fn e2e_audit_reanchor_ends_before_it_shows_when_the_secret_store_does_not_decrypt() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let elsewhere = crate::test_support::tempdir().unwrap();
    crate::secret_store::FileSecretStore::new(elsewhere.path())
        .store(
            "k",
            &crate::secret::SecretValue::new("v".to_string()),
            &crate::secret_store::tests::test_key(),
            &mut crate::audit::KeyedChain::new(&TEST_CHAIN_KEY),
            "uid:9999",
        )
        .expect("fixture: the store file of a foreign store key");
    let store_path = home.join("secrets.gwss");
    std::fs::copy(elsewhere.path().join("secrets.gwss"), &store_path)
        .expect("fixture: the store file in the home");
    assert_eq!(
        stopped_chain(home).last_secret_store_counter(),
        Ok(None),
        "FIXTURE CHECKS ITSELF: the chain has no store anchor"
    );
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");
    let store_before = std::fs::read(&store_path).expect("secrets.gwss is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (
            1,
            Some(&*format!(
                "error: secret store: {}",
                crate::cli::test_helpers::STORE_DAMAGED
            ))
        ),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("audit chain to be anchored:"),
        "nothing shown: {stderr}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
    assert_eq!(
        std::fs::read(&store_path).expect("secrets.gwss is readable"),
        store_before
    );
}

/// If `audit.json` has no record, `audit reanchor` refuses the chain before it shows anything: exit
/// 1 with the reason, and the chain and the tail anchor unchanged.
#[test]
fn e2e_audit_reanchor_refuses_an_empty_chain() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    std::fs::write(&audit_path, b"").expect("fixture: empty the chain");
    let anchor_before = std::fs::read(&anchor_path).expect("audit.anchor is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (1, Some("error: audit chain is empty — nothing to anchor")),
        "{stdout}\n{stderr}"
    );
    assert!(
        !stderr.contains("audit chain to be anchored:"),
        "nothing shown: {stderr}"
    );
    assert!(
        std::fs::read(&audit_path)
            .expect("audit.json is readable")
            .is_empty(),
        "the chain stays empty"
    );
    assert_eq!(
        std::fs::read(&anchor_path).expect("audit.anchor is readable"),
        anchor_before
    );
}

/// An `audit.json` that was emptied or deleted is refused beside a secret store too: the anchor of
/// the store never fills an empty chain, since nothing would then say what the lost one said, such
/// as that the kill switch was on. Exit 1 with the remedy and the reason, nothing shown, and every
/// file stays as it is.
/// Fixture trap: `add` creates the store; without one the command has nothing that could fill the
/// chain.
#[test]
fn e2e_audit_reanchor_refuses_an_empty_chain_beside_a_secret_store() {
    for deleted in [false, true] {
        let case = format!("deleted {deleted}");
        let dir = crate::test_support::tempdir().unwrap();
        let home = dir.path();
        let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
        assert_eq!(code, 0, "fixture: {case}: init: {stderr}");
        let (code, _, stderr) = run_cli(
            home,
            &["add", "anthropic", "--confirm"],
            "test-passphrase-ok\nsk-stays-here\n",
        );
        assert_eq!(code, 0, "fixture: {case}: add: {stderr}");
        let audit_path = home.join(AUDIT_FILE);
        if deleted {
            std::fs::remove_file(&audit_path).expect("fixture: delete the chain");
        } else {
            std::fs::write(&audit_path, b"").expect("fixture: empty the chain");
        }
        let files = || {
            [AUDIT_FILE, crate::audit::AUDIT_ANCHOR_FILE, "secrets.gwss"]
                .map(|name| std::fs::read(home.join(name)).ok())
        };
        let before = files();

        let (code, stdout, stderr) = run_cli(
            home,
            &["audit", "reanchor", "--confirm"],
            "test-passphrase-ok\n",
        );
        let said: Vec<&str> = stderr.lines().rev().take(2).collect();
        assert_eq!(
            (code, said.first().copied()),
            (1, Some("error: audit chain is empty — nothing to anchor")),
            "{case}: {stdout}\n{stderr}"
        );
        assert!(
            said.last()
                .is_some_and(|line| line.ends_with(crate::cli_util::TAIL_ANCHOR_RESTORE_HINT)),
            "{case}: the line before names the backup: {stderr}"
        );
        assert_eq!(stdout, "", "{case}: nothing is attested");
        assert!(
            !stderr.contains("audit chain to be anchored:"),
            "{case}: nothing shown: {stderr}"
        );
        assert_eq!(files(), before, "{case}: every file stays as it is");
    }
}

/// If the tail anchor cannot be written after the chain was shown, `audit reanchor` ends with exit
/// 1, the place and the reason and reports no success: the chain stays unchanged, and in the place
/// of the anchor there is still what was there.
/// Fixture trap: an empty directory is in the place of the anchor; the command reports the anchor
/// as not readable, and renaming onto it fails.
#[test]
fn e2e_audit_reanchor_ends_when_its_tail_anchor_is_not_written() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init: {stderr}");
    let audit_path = home.join(AUDIT_FILE);
    let anchor_path = audit_path.with_file_name(crate::audit::AUDIT_ANCHOR_FILE);
    std::fs::remove_file(&anchor_path).expect("fixture: remove the tail anchor");
    std::fs::create_dir(&anchor_path).expect("fixture: a directory in the place of the anchor");
    let chain_before = std::fs::read(&audit_path).expect("audit.json is readable");

    let (code, stdout, stderr) = run_cli(
        home,
        &["audit", "reanchor", "--confirm"],
        "test-passphrase-ok\n",
    );
    let expected = format!(
        "error: cannot write audit tail anchor {}: I/O error: audit anchor write: {}",
        anchor_path.display(),
        std::io::Error::from_raw_os_error(libc::EISDIR)
    );
    assert_eq!(
        (code, stderr.lines().last()),
        (1, Some(expected.as_str())),
        "{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("\naudit chain to be anchored:\n  records:  1\n  last seq: 0\nerror: "),
        "the anchor fails after the summary: {stderr}"
    );
    assert!(
        !stdout.contains("audit tail anchor set"),
        "nothing anchored: {stdout}"
    );
    assert_eq!(
        std::fs::read(&audit_path).expect("audit.json is readable"),
        chain_before
    );
    assert!(
        std::fs::read_dir(&anchor_path)
            .expect("there is still a directory in the place of the anchor")
            .next()
            .is_none(),
        "the directory stays empty"
    );
}
