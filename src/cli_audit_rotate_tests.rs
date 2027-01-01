//! The rotation of the chain with the built program: success, the directory for archives, a running
//! daemon, the lock, a missing chain, a wrong passphrase, a chain without a key, a root file under
//! another name and an interrupted rotation; also `audit verify` against the tail anchor and across
//! the archives. Included via `#[path]` in `cli_tests.rs` (`mod audit_rotate`). ⛔ PATH TRAP:
//! `super::` is `cli::tests` here, NOT `cli`.

use super::*;

// -- I-39: `gateway audit rotate` (`PLAN_SPEC` §0.P.5, the cells R.1 to R.6 and R.16) --
//
// The fixtures do without `init`: they write `config.toml` and the root file (0600) themselves and
// take the key from the root file, as `cmd_audit_rotate` does, so the passphrase has to open it.

/// Sets up the home `dir` (`config.toml` and root file) with an audit of 3 records with HMACs;
/// returns the key.
/// Fixture trap: `passphrase` needs at least 15 characters and has to pass the check of a new one,
/// or the fixture fails and not the command.
fn rotate_e2e_signed_fixture(dir: &std::path::Path, passphrase: &str) -> [u8; 32] {
    write_init_marker(dir);
    let pass = crate::passphrase::approve(
        crate::secret_store::stabilize_passphrase(passphrase.as_bytes())
            .expect("fixture: the passphrase passes every rule"),
    )
    .expect("fixture: the passphrase passes the check of a new passphrase");
    let recovery = crate::key_root::RecoveryKey::parse(TEST_RECOVERY_KEY.as_bytes())
        .expect("fixture: the test recovery key passes its check");
    let (file, root) = crate::key_root::RootFile::create(
        &pass,
        &recovery,
        crate::secret_store::RandomSource::from_fn(|buf| {
            buf.fill(11);
            Ok(())
        }),
    )
    .expect("fixture: a new key root");
    crate::cli_util::write_file_0600(&dir.join(KEY_ROOT_FILE), &file.to_bytes())
        .expect("fixture: write the key root file");
    let key = *root.audit_hmac().expect("fixture: derive key");
    let mut store = AuditStore::new();
    store.set_hmac_key(key);
    for _ in 0..3 {
        store
            .append(&test_event_basic(EventKind::PolicyDeny))
            .expect("test: unexpected audit error");
    }
    store
        .save_to_file(&dir.join(AUDIT_FILE))
        .expect("fixture: save audit");
    key
}

/// R.1, at a terminal: exit 0, the path of the archive on stdout, the infos on stderr (§0.M.5), and
/// the live file has only the pivot with seq 3.
#[test]
fn e2e_audit_rotate_happy_path_pty() {
    let dir = private_tempdir();
    let key = rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");

    let (code, stdout, stderr) =
        run_cli_pty(dir.path(), &["audit", "rotate"], "rotate-passphrase\n");
    assert_eq!(code, 0, "R.1: rotate must succeed, stderr: {stderr}");
    assert_line(
        &stderr,
        "info: new audit.json initialized with continuity prev_hash (seq=3)",
    );
    let archive_path = std::path::PathBuf::from(stdout.trim());
    assert!(
        archive_path.is_file(),
        "R.1: stdout is the path of the existing archive (machine-readable), got: {stdout:?}"
    );
    let live = AuditStore::load_from_file(&dir.path().join(AUDIT_FILE), Some(&key))
        .expect("R.1: rotated live must load + verify");
    assert_eq!(live.len(), 1, "R.1: live holds exactly the pivot");
    assert_line(
        &stderr,
        &format!(
            "info: audit rotated -> {} (3 records, last_hash={})",
            archive_path.display(),
            live.records()[0].prev_hash
        ),
    );
    assert_eq!(
        live.records()[0].seq,
        3,
        "R.1: the seq of the pivot is monotonic (3 records: 0..=2)"
    );
    // E19: a rotation by the operator says so and names the operator. ⛔ The cells of the core call
    // `rotate_audit_for_cap` directly and never see `cmd_audit_rotate`.
    let uid = unsafe { libc::getuid() };
    assert_eq!(
        (
            live.records()[0].reason_code.as_str(),
            live.records()[0].subject_id.as_str()
        ),
        ("AUDIT_ROTATION_MANUAL", format!("uid:{uid}").as_str()),
        "R.1: the pivot names the rotation by the operator and the archive"
    );
}

/// The rotation refuses an existing `--archive-dir` that others can read: exit 1, the message with
/// what helps on stderr, nothing on stdout, the mode of the directory and the live file unchanged,
/// and no archive.
/// FIXTURE TRAP: the cell sets the mode 0755 and checks it, since the one of a new directory
/// depends on the umask.
#[test]
fn e2e_audit_rotate_refuses_an_open_archive_dir_and_leaves_it_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let mode_of =
        |p: &std::path::Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    let dir = private_tempdir();
    rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let open = elsewhere.path().join("open");
    std::fs::create_dir(&open).expect("fixture: archive dir");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755))
        .expect("fixture: chmod 0755");
    assert_eq!(
        mode_of(&open),
        0o755,
        "fixture: the archive dir carries 0755"
    );
    let live_before = std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live before");

    let open_arg = open.to_str().expect("fixture: UTF-8 path");
    let (code, stdout, stderr) = run_cli_pty(
        dir.path(),
        &["audit", "rotate", "--archive-dir", open_arg],
        "rotate-passphrase\n",
    );
    assert_eq!(
        code, 1,
        "an open archive dir must be refused, stderr: {stderr}"
    );
    assert_line(
        &stderr,
        &format!(
            "error: archive_dir setup failed: mode 0755, expected 0700 - restrict it to its \
             owner with chmod 700 (path: {open_arg})"
        ),
    );
    assert!(
        stdout.trim().is_empty(),
        "no archive path on stdout, got: {stdout:?}"
    );
    assert_eq!(mode_of(&open), 0o755, "the mode stays unchanged");
    assert_eq!(
        std::fs::read_dir(&open).expect("read archive dir").count(),
        0,
        "no archive created"
    );
    assert_eq!(
        std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live after"),
        live_before,
        "the live file is unchanged byte for byte"
    );
}

/// The rotation creates no archive below a parent directory that another account can change: exit
/// 1, the message with what helps on stderr, nothing on stdout, no directory for archives, and the
/// live file unchanged.
/// FIXTURE TRAP: the cell sets the mode 0777 and checks it, since the one of a new directory
/// depends on the umask.
#[test]
fn e2e_audit_rotate_refuses_an_archive_dir_below_an_open_parent() {
    use std::os::unix::fs::PermissionsExt;
    let dir = private_tempdir();
    rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");
    let elsewhere = crate::test_support::tempdir().expect("fixture: tempdir");
    let open = elsewhere.path().join("open");
    std::fs::create_dir(&open).expect("fixture: open parent");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777))
        .expect("fixture: chmod 0777");
    assert_eq!(
        std::fs::metadata(&open).expect("stat").permissions().mode() & 0o777,
        0o777,
        "fixture: the parent carries 0777"
    );
    let archive = open.join("archive");
    let live_before = std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live before");

    let archive_arg = archive.to_str().expect("fixture: UTF-8 path");
    let (code, stdout, stderr) = run_cli_pty(
        dir.path(),
        &["audit", "rotate", "--archive-dir", archive_arg],
        "rotate-passphrase\n",
    );
    assert_line(
        &stderr,
        &format!(
            "error: archive_dir setup failed: parent directory {} can be changed by other \
             accounts (owner uid {}, mode 0777) - parent directories must belong to root or to \
             you and must not be writable by group or others (chmod go-w)",
            open.display(),
            crate::cli_util::process_uid()
        ),
    );
    assert_eq!(code, 1, "the open parent must be refused, stderr: {stderr}");
    assert!(
        stdout.trim().is_empty(),
        "no archive path on stdout, got: {stdout:?}"
    );
    assert!(!archive.exists(), "no archive directory created");
    assert_eq!(
        std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live after"),
        live_before,
        "the live file is unchanged byte for byte"
    );
}

/// A relative `--archive-dir` is refused: exit 1, the message asks for an absolute path, and the
/// live file is unchanged.
/// FIXTURE TRAP: if `.` were accepted, it would be the working directory of the child, which is the
/// root of the crate; with the mode 0700 and the account of the test as its owner, the rotation
/// would write an archive there.
#[test]
fn e2e_audit_rotate_refuses_a_relative_archive_dir() {
    let dir = private_tempdir();
    rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");
    let live_before = std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live before");

    let (code, _stdout, stderr) = run_cli_pty(
        dir.path(),
        &["audit", "rotate", "--archive-dir", "."],
        "rotate-passphrase\n",
    );
    assert_line(
        &stderr,
        "error: archive_dir setup failed: archive dir must be an absolute path, got '.'",
    );
    assert_eq!(code, 1, "a relative archive dir must be refused: {stderr}");
    assert_eq!(
        std::fs::read(dir.path().join(AUDIT_FILE)).expect("read live after"),
        live_before,
        "the live file is unchanged byte for byte"
    );
}

/// R.2: while a daemon runs (it answers on its socket, and there is a PID file) it is exit 1 with a
/// message.
#[test]
fn e2e_audit_rotate_daemon_running_fails() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    std::fs::write(dir.path().join(AUDIT_FILE), b"").unwrap();
    let _listener =
        std::os::unix::net::UnixListener::bind(dir.path().join(crate::cli_util::SOCKET_FILE))
            .unwrap();
    std::fs::write(dir.path().join(PID_FILE), "4242 1000\n").unwrap();

    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "");
    assert_eq!(code, 1, "R.2: rotate must reject while daemon runs");
    assert_line(
        &stderr,
        "error: gateway daemon is running (pid=4242) - stop daemon before rotation",
    );
}

/// R.3: if somebody else holds the lock of the audit, it is exit 1, and the message says so.
#[test]
fn e2e_audit_rotate_lock_held_fails() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    std::fs::write(dir.path().join(AUDIT_FILE), b"").unwrap();
    // The test process holds the lock (a flock on audit.json.lock).
    let _guard = AuditLock::try_acquire(&dir.path().join(AUDIT_FILE))
        .expect("R.3: test must acquire the lock first");

    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "R.3: rotate must reject while lock held");
    assert!(
        stderr.contains("error: audit lock held by another process - retry later\n"),
        "R.3: LockHeld-Diagnose (§0.M.5), got: {stderr}"
    );
}

/// If the lock of the audit cannot be opened, `gateway audit rotate` ends with the error and does
/// not speak of another process, since there is none.
/// ⛔ Fixture: the path of the lock is a directory.
#[test]
fn e2e_audit_rotate_names_an_audit_lock_that_cannot_be_opened() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    std::fs::write(dir.path().join(AUDIT_FILE), b"").unwrap();
    std::fs::create_dir(dir.path().join(AUDIT_FILE).with_extension("json.lock"))
        .expect("fixture: lock path as directory");

    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "test-passphrase-ok\n");

    assert_eq!(
        code, 1,
        "rotate must stop at a lock it cannot open: {stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "error: I/O error: cannot open audit.json.lock: {}\n",
            std::io::Error::from_raw_os_error(libc::EISDIR)
        )),
        "the line names the cause, got: {stderr}"
    );
}

/// R.4: without an audit.json it is exit 1, and the message says so.
#[test]
fn e2e_audit_rotate_missing_audit_fails() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "test-passphrase-ok\n");
    assert_eq!(code, 1, "R.4: rotate must reject without audit file");
    assert_line(
        &stderr,
        &format!(
            "error: audit file not found at {}",
            dir.path().join(AUDIT_FILE).display()
        ),
    );
}

// -- I-39: `audit verify --with-archives` (39.2) --
//
// Exit, stdout, stderr and the strict grammar; the cells of `audit_tests.rs` and its children cover
// the core.

/// Appends `n` records to the live chain between two rotations, in the test process and with the
/// key of the fixture.
fn extend_audit_records(dir: &std::path::Path, key: &[u8; 32], n: usize) {
    let mut store = AuditStore::load_from_file(&dir.join(AUDIT_FILE), Some(key))
        .expect("extend: load must succeed");
    for _ in 0..n {
        store
            .append(&test_event_basic(EventKind::PolicyDeny))
            .expect("test: unexpected audit error");
    }
    store
        .save_to_file(&dir.join(AUDIT_FILE))
        .expect("extend: save must succeed");
}

/// Removes the last record of the chain on the disk, which has one line for each; what is left is
/// valid by itself.
fn drop_last_record(audit_path: &std::path::Path) {
    let text = std::fs::read_to_string(audit_path).expect("drop: read the chain");
    let mut lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.len() > 1,
        "drop: the chain must keep at least one record"
    );
    lines.pop();
    std::fs::write(audit_path, lines.join("\n") + "\n").expect("drop: write the chain");
}

/// Runs `audit verify` with `args` and names everything that differs from a refusal because of the
/// tail anchor: exit 1, `audit: INVALID — <diagnosis>` on stderr and no "chain valid" on stdout.
/// `None` means it was refused like that.
fn anchor_refusal_fault(
    label: &str,
    home: &std::path::Path,
    args: &[&str],
    passphrase: &str,
    diagnosis: &str,
) -> Option<String> {
    let (code, stdout, stderr) = run_cli(home, args, &format!("{passphrase}\n"));
    let mut faults: Vec<String> = Vec::new();
    if code != 1 {
        faults.push(format!("exit code {code}"));
    }
    let refusal = format!("audit: INVALID — {diagnosis}");
    if !stderr.lines().any(|line| line == refusal) {
        faults.push(format!("missing {diagnosis:?}"));
    }
    if stdout.contains("chain valid") {
        faults.push("claims a valid chain".to_string());
    }
    (!faults.is_empty()).then(|| {
        format!(
            "{label}: {} | stdout: {stdout} | stderr: {stderr}",
            faults.join("; ")
        )
    })
}

/// `audit verify` compares the chain with the tail anchor: a chain that was removed or emptied, a
/// record removed from the end and a removed anchor each end with `audit: INVALID`, the message
/// about the anchor and exit 1.
/// Fixture: each case has a home of its OWN with three records and the anchor at seq 2; the faults
/// of all cases are collected.
#[test]
fn e2e_audit_verify_refuses_a_chain_below_its_tail_anchor() {
    let passphrase = "verify-anchor-passphrase";
    type Case = (&'static str, fn(&std::path::Path), String);
    let cases: [Case; 4] = [
        (
            "chain deleted",
            |home| std::fs::remove_file(home.join(AUDIT_FILE)).expect("fixture: delete the chain"),
            empty_chain_behind_its_tail_anchor(2),
        ),
        (
            "chain emptied",
            |home| std::fs::write(home.join(AUDIT_FILE), b"").expect("fixture: empty the chain"),
            empty_chain_behind_its_tail_anchor(2),
        ),
        (
            "last record removed",
            |home| drop_last_record(&home.join(AUDIT_FILE)),
            chain_behind_its_tail_anchor(1, 2),
        ),
        (
            "tail anchor removed",
            |home| {
                std::fs::remove_file(home.join(crate::audit::AUDIT_ANCHOR_FILE))
                    .expect("fixture: delete the tail anchor")
            },
            format!(
                "audit tail anchor missing - the chain cannot prove its own length; \
                 {TAIL_ANCHOR_HEAL}"
            ),
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (label, alter, diagnosis) in cases {
        let dir = private_tempdir();
        rotate_e2e_signed_fixture(dir.path(), passphrase);
        alter(dir.path());
        failures.extend(anchor_refusal_fault(
            label,
            dir.path(),
            &["audit", "verify"],
            passphrase,
            &diagnosis,
        ));
    }
    assert!(
        failures.is_empty(),
        "audit verify must refuse a chain below its tail anchor:\n{}",
        failures.join("\n")
    );
}

/// 39.2: after 2 rotations with the command `--with-archives` judges the chain across both archives
/// and the live file, with the EXACT stdout. 8 records: archive 1 has 0 to 2, archive 2 the pivot 3
/// and 4 to 5, the live file the pivot 6 and 7.
#[test]
fn e2e_audit_verify_with_archives_full_chain_pty() {
    let dir = private_tempdir();
    let key = rotate_e2e_signed_fixture(dir.path(), "verify-passphrase");
    let (code, _, stderr) = run_cli_pty(dir.path(), &["audit", "rotate"], "verify-passphrase\n");
    assert_eq!(code, 0, "rotation 1 must succeed, stderr: {stderr}");
    extend_audit_records(dir.path(), &key, 2);
    let (code, _, stderr) = run_cli_pty(dir.path(), &["audit", "rotate"], "verify-passphrase\n");
    assert_eq!(code, 0, "rotation 2 must succeed, stderr: {stderr}");
    extend_audit_records(dir.path(), &key, 1);

    let (code, stdout, stderr) = run_cli_pty(
        dir.path(),
        &["audit", "verify", "--with-archives"],
        "verify-passphrase\n",
    );
    assert_eq!(
        code, 0,
        "39.2-E2E: full chain must verify, stderr: {stderr}"
    );
    assert_eq!(
        stdout,
        "audit: full chain valid to genesis across 2 archive(s) + live (8 records total, last \
         seq=7) + HMAC verified\n"
    );
}

/// If an archive does not verify, `audit verify --with-archives` names it, and it does not advise
/// anything about `audit.json`; if the live file does not, the message is about that one.
/// Fixture trap: an archive has the mode 0400, and the cell makes it writable for the change.
#[test]
fn e2e_audit_verify_names_the_file_that_does_not_verify() {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::Permissions::from_mode;
    let reason = |seq: u64| {
        format!(
            "corrupted (chain verification failed): HMAC mismatch at seq {seq} - all earlier \
             records verified with this key: TAMPERING"
        )
    };
    for of_archive in [true, false] {
        let dir = private_tempdir();
        let key = rotate_e2e_signed_fixture(dir.path(), "verify-passphrase");
        let (code, stdout, stderr) =
            run_cli(dir.path(), &["audit", "rotate"], "verify-passphrase\n");
        assert_eq!(code, 0, "fixture: the rotation: {stderr}");
        let archive = std::path::PathBuf::from(stdout.trim_end());
        let expected = if of_archive {
            std::fs::set_permissions(&archive, mode(0o600)).expect("fixture: writable");
            flip_record_hmac_hex_digit(&archive, 1);
            format!(
                "audit: INVALID — archive {} {}\n",
                archive.display(),
                reason(1)
            )
        } else {
            let live = dir.path().join(AUDIT_FILE);
            extend_audit_records(dir.path(), &key, 1);
            flip_record_hmac_hex_digit(&live, 1);
            format!(
                "audit: INVALID — audit file {}\nhint:  'gateway start' archives this chain and \
                 deletes the kill-switch state - back up the gateway home first\n",
                reason(4)
            )
        };

        let (code, stdout, stderr) = run_cli(
            dir.path(),
            &["audit", "verify", "--with-archives"],
            "verify-passphrase\n",
        );

        assert_eq!((code, stdout.as_str()), (1, ""), "{stderr}");
        assert!(stderr.ends_with(&expected), "{expected}\n{stderr}");
    }
}

/// If the oldest archive was deleted, it is exit 1 and INVALID, and the message says that the
/// oldest one left begins with a pivot.
#[test]
fn e2e_audit_verify_with_archives_missing_oldest_archive_fails() {
    let dir = private_tempdir();
    let key = rotate_e2e_signed_fixture(dir.path(), "verify-passphrase");
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "verify-passphrase\n");
    assert_eq!(code, 0, "rotation 1 must succeed, stderr: {stderr}");
    extend_audit_records(dir.path(), &key, 2);
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], "verify-passphrase\n");
    assert_eq!(code, 0, "rotation 2 must succeed, stderr: {stderr}");

    let archive_dir = dir.path().join("audit-archive");
    let names = crate::test_support::entry_names(&archive_dir);
    assert_eq!(names.len(), 2, "fixture: two archives, the older first");
    std::fs::remove_file(archive_dir.join(&names[0])).expect("delete oldest archive");

    let (code, _, stderr) = run_cli(
        dir.path(),
        &["audit", "verify", "--with-archives"],
        "verify-passphrase\n",
    );
    assert_eq!(code, 1, "missing oldest archive must fail closed");
    assert_line(
        &stderr,
        &format!(
            "audit: INVALID — cross-archive chain verification failed: oldest archive {} starts \
             with a rotation pivot (first seq=3) - the preceding archive is missing (deleted or \
             moved); full chain to genesis not provable",
            archive_dir.join(&names[1]).display()
        ),
    );
}

/// A typing error or half a flag is refused and NEVER leads to a verdict about the live file alone,
/// which would look like one about everything. That happens before the command runs, so nothing
/// asks for the passphrase.
#[test]
fn e2e_audit_verify_with_archives_strict_arg_grammar() {
    let dir = crate::test_support::tempdir().unwrap();
    for bad_args in [
        &["audit", "verify", "--with-archive"][..],
        &["audit", "verify", "--with-archives", "--archive-dir"][..],
        &["audit", "verify", "--archive-dir", "/tmp/x"][..],
    ] {
        let (code, stdout, stderr) = run_cli(dir.path(), bad_args, "");
        assert_eq!(code, 1, "strict grammar: {bad_args:?} must be rejected");
        assert_line(
            &stderr,
            "usage: gateway audit verify [--with-archives [--archive-dir <path>]]",
        );
        assert!(
            !stdout.contains("audit:"),
            "NO verdict of verify when the grammar rejects ({bad_args:?}), got: {stdout}"
        );
    }
}

/// If the chain was reset in between (the archive is of era 1 and the live file begins era 2 with
/// seq 0), the verdict is "per era" and NOT "to genesis", with exit 0 and the info that the eras
/// are not linked with each other.
#[test]
fn e2e_audit_verify_with_archives_reset_era_per_era() {
    let dir = private_tempdir();
    // Era 1: 3 records, which a rotation archives.
    let key = rotate_e2e_signed_fixture(dir.path(), "era-reset-passphrase");
    let (code, _, e) = run_cli(dir.path(), &["audit", "rotate"], "era-reset-passphrase\n");
    assert_eq!(code, 0, "rotate must succeed: {e}");
    // Era 2: a new chain that begins with seq 0 replaces the live file, as after
    // `archive_and_reset_audit`; the archive of era 1 stays.
    let mut era2 = AuditStore::new();
    era2.set_hmac_key(key);
    for _ in 0..2 {
        era2.append(&test_event_basic(EventKind::PolicyDeny))
            .expect("test: unexpected audit error");
    }
    era2.save_to_file(&dir.path().join(AUDIT_FILE)).unwrap();
    // The tail anchor goes down, as `gateway audit reanchor` does it, or the new era would be below
    // the anchor of the old one.
    crate::audit::write_anchor(&dir.path().join(AUDIT_FILE), 1, &key)
        .expect("fixture: confirm the reset at the tail anchor");

    let (code, stdout, stderr) = run_cli(
        dir.path(),
        &["audit", "verify", "--with-archives"],
        "era-reset-passphrase\n",
    );
    assert_eq!(code, 0, "reset-era verify must succeed: {stderr}");
    // 3 records are in the archive and 2 in the live file.
    assert_eq!(
        stdout,
        "audit: chain valid per era across 1 archive(s) + live (5 records total, last seq=1) + \
         HMAC verified\n"
    );
    assert!(
        stderr.lines().any(|line| line
            == "info: 2 key era segments (the chain was reset between them) - each era verified \
                in itself, boundaries are not machine-linked"),
        "{stderr}"
    );
}

/// With `--with-archives` `audit verify` compares the live chain with the tail anchor too: an
/// emptied live file without archives and a record removed from the end of the live file after a
/// rotation end with `audit: INVALID`, the message about the anchor and exit 1.
/// Fixture: after the rotation `extend_audit_records` appends two records to the live file, which
/// moves the anchor to seq 5; only then the last record is removed.
#[test]
fn e2e_audit_verify_with_archives_refuses_a_chain_below_its_tail_anchor() {
    let passphrase = "verify-passphrase";
    let mut failures: Vec<String> = Vec::new();

    let dir = private_tempdir();
    rotate_e2e_signed_fixture(dir.path(), passphrase);
    std::fs::write(dir.path().join(AUDIT_FILE), b"").expect("fixture: empty the live chain");
    failures.extend(anchor_refusal_fault(
        "live emptied, no archives",
        dir.path(),
        &["audit", "verify", "--with-archives"],
        passphrase,
        &empty_chain_behind_its_tail_anchor(2),
    ));

    let dir = private_tempdir();
    let key = rotate_e2e_signed_fixture(dir.path(), passphrase);
    let (code, _, stderr) = run_cli(dir.path(), &["audit", "rotate"], &format!("{passphrase}\n"));
    assert_eq!(code, 0, "fixture: rotation must succeed: {stderr}");
    extend_audit_records(dir.path(), &key, 2);
    drop_last_record(&dir.path().join(AUDIT_FILE));
    failures.extend(anchor_refusal_fault(
        "last live record removed after a rotation",
        dir.path(),
        &["audit", "verify", "--with-archives"],
        passphrase,
        &chain_behind_its_tail_anchor(4, 5),
    ));

    assert!(
        failures.is_empty(),
        "audit verify --with-archives must refuse a live chain below its tail anchor:\n{}",
        failures.join("\n")
    );
}

/// R.6, at a terminal: with a wrong passphrase the hull of the root file does not open. It is exit
/// 1 and does NOT speak of a corrupted chain, since the chain is never read, and the live file
/// keeps every byte.
#[test]
fn e2e_audit_rotate_wrong_passphrase_fails_pty() {
    let dir = private_tempdir();
    rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");
    let before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();

    let (code, _, stderr) = run_cli_pty(dir.path(), &["audit", "rotate"], "WRONG-passphrase-x\n");
    assert_eq!(code, 1, "R.6: wrong passphrase must reject");
    assert_line(
        &stderr,
        "error: key_root.bin does not open with this passphrase",
    );
    assert!(
        !stderr.contains("TAMPERING"),
        "R.6: a wrong passphrase ⟹ no word of manipulation; got: {stderr}"
    );
    let after = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();
    assert_eq!(
        before, after,
        "R.6: the live file is unchanged byte for byte (fail-closed)"
    );
}

/// R.5: a rotation does not certify a chain that was made anew without a key. The scan checks with
/// the key from the root file, record 0 fails, there is no archive, and the live file keeps every
/// byte.
#[test]
fn e2e_audit_rotate_refuses_a_keyless_chain() {
    let dir = private_tempdir();
    write_init_files(dir.path());
    let mut store = AuditStore::new();
    for _ in 0..3 {
        store
            .append(&test_event_basic(EventKind::PolicyDeny))
            .expect("test: unexpected audit error");
    }
    store.save_to_file(&dir.path().join(AUDIT_FILE)).unwrap();
    let before = std::fs::read(dir.path().join(AUDIT_FILE)).unwrap();

    let (code, stdout, stderr) = run_cli(dir.path(), &["audit", "rotate"], "test-passphrase-ok\n");
    assert_eq!(
        code, 1,
        "R.5: a keyless chain must not be rotated: {stderr}"
    );
    assert_line(
        &stderr,
        "error: audit file corrupted (chain verification failed): hmac_present mismatch at seq 0 \
         - HMAC key added or removed since last write",
    );
    assert!(
        stdout.trim().is_empty(),
        "R.5: no archive path on stdout, got: {stdout:?}"
    );
    assert!(
        !dir.path().join(crate::cli_util::AUDIT_ARCHIVE_DIR).exists(),
        "R.5: no archive directory may appear"
    );
    assert_eq!(
        std::fs::read(dir.path().join(AUDIT_FILE)).unwrap(),
        before,
        "R.5: live byte-identical"
    );
}

/// A root file under another name does not count: the command refuses as without a root file and
/// leaves the home unchanged.
/// Fixture trap: the name is `audit_hmac.salt` and not `key_root.salt`, since a home with the
/// latter counts as one from before the root file.
#[test]
fn e2e_audit_rotate_treats_a_key_root_file_under_another_name_as_missing() {
    let dir = crate::test_support::tempdir().unwrap();
    let home = dir.path();
    let (code, _, stderr) = run_cli(home, &["init"], &init_stdin());
    assert_eq!(code, 0, "init failed: {stderr}");
    let other_name = home.join("audit_hmac.salt");
    crate::persist::rename(&home.join(KEY_ROOT_FILE), &other_name).unwrap();
    let listing = |p: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let names_before = listing(home);
    let audit_before = std::fs::read(home.join(AUDIT_FILE)).unwrap();
    let salt_before = std::fs::read(&other_name).unwrap();

    let (code, _, stderr) = run_cli(home, &["audit", "rotate"], "");
    assert_eq!(code, 1, "rotate must refuse, got: {stderr}");
    assert_eq!(stderr, key_root_missing(home));
    assert_eq!(listing(home), names_before, "no file may appear or vanish");
    assert_eq!(
        std::fs::read(home.join(AUDIT_FILE)).unwrap(),
        audit_before,
        "the chain stays byte-identical"
    );
    assert_eq!(
        std::fs::read(&other_name).unwrap(),
        salt_before,
        "the file under the other name stays untouched"
    );
}

/// R.16, as 39.13 with the built program: after a crash between phase 2 and 3 the next `rotate`
/// first completes that rotation and then does its own, with an archive of another name.
#[test]
fn e2e_audit_rotate_recovers_incomplete_rotation() {
    let dir = private_tempdir();
    let key = rotate_e2e_signed_fixture(dir.path(), "rotate-passphrase");

    let (code, stdout1, stderr) = run_cli(dir.path(), &["audit", "rotate"], "rotate-passphrase\n");
    assert_eq!(code, 0, "R.16: first rotate must succeed, stderr: {stderr}");
    // Phase 3 is undone, as after the crash: the live file is `.rotate-tmp` again.
    let audit_path = dir.path().join(AUDIT_FILE);
    let tmp = audit_path.with_extension("json.rotate-tmp");
    crate::persist::rename(&audit_path, &tmp).unwrap();

    let (code, stdout2, stderr) = run_cli(dir.path(), &["audit", "rotate"], "rotate-passphrase\n");
    assert_eq!(
        code, 0,
        "R.16: second rotate must recover + rotate, stderr: {stderr}"
    );
    assert_line(
        &stderr,
        "info: completed pending audit rotation (rotate-tmp promoted to live)",
    );
    assert!(!tmp.exists(), "R.16: the tmp is used up");
    assert_ne!(
        stdout1.trim(),
        stdout2.trim(),
        "R.16: the second archive has another name (first_seq is monotonic)"
    );
    let live = AuditStore::load_from_file(&audit_path, Some(&key)).expect("R.16: live load");
    assert_eq!(live.len(), 1, "R.16: live == pivot of the second rotation");
    assert_eq!(
        live.records()[0].seq,
        4,
        "R.16: the seq chain 0,1,2 → pivot 3 (recovered) → pivot 4 (second rotation)"
    );
}
