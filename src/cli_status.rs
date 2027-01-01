//! The command `status`: the state of the home, the daemon, the kill switch, the audit chain and
//! the policy, without the passphrase. What a running gateway says about its kill switch is here
//! too.
//!
//! A child module of `cli`, whose private items it sees through `use super::*`; `pub(super)` is
//! what `cli` needs, `pub(crate)` what `gateway list` shares.

use super::*;

/// A value in the output of `status`, and whether it sets the exit code to 1: only where the start
/// refuses too.
pub(crate) struct StatusValue {
    pub(crate) text: String,
    refuses: bool,
    /// The files of `init` that are missing for it ([`report_missing`]).
    missing: &'static [&'static str],
}

impl StatusValue {
    /// A value that does not stop the start.
    fn fine(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            refuses: false,
            missing: &[],
        }
    }

    /// A value with which the start refuses, although no file is missing for it.
    fn refusing(text: impl Into<String>) -> Self {
        Self {
            refuses: true,
            ..Self::fine(text)
        }
    }

    /// Files of `init` that are missing in a home with content: the start refuses, and `init` does
    /// not help there.
    fn missing(files: &'static [&'static str]) -> Self {
        Self {
            missing: files,
            ..Self::refusing(format!("missing ({})", files.join(", ")))
        }
    }
}

/// The value of a line for a home without an entry; only there `init` helps.
const STATUS_NOT_INITIALIZED: &str = "not initialized (run 'gateway init')";

/// `gateway status` only asks: without the passphrase and without writing. It shows the state of
/// the home, whether its daemon lives, and what can be read without the key, also a full chain on
/// which the start fails ([`status_full`]). It is exit 1 only where the start refuses too; a
/// running daemon does not set it.
///
/// It does not check what only the key shows (HMAC, tail anchor, anchor of the policy, signature of
/// the kill switch) nor the content of `config.toml`; there only the start refuses. A pending
/// rotation is finished by the start, so it stays exit 0.
pub(super) fn cmd_status(home: &crate::cli_util::VerifiedHome<'_>) -> i32 {
    status_within(home, crate::audit::AUDIT_NORMAL_CAP_BYTES)
}

/// [`cmd_status`] with the cap `cap` of the chain in bytes. ⛔ Whether the daemon lives is said in
/// every case, also where something in the home cannot be read: whoever reads the output, such as
/// the user interface, must never take a living daemon for a stopped one.
pub(super) fn status_within(home: &crate::cli_util::VerifiedHome<'_>, cap: u64) -> i32 {
    let daemon = status_daemon(home.absolute());
    status_lines(home, cap, daemon).unwrap_or_else(|code| {
        out!("daemon:        {daemon}");
        code
    })
}

/// The lines of `status` with the value `daemon` of its line, and the exit code. `Err` is the exit
/// code of something that cannot be read: it is reported, and no line is written.
fn status_lines(
    home: &crate::cli_util::VerifiedHome<'_>,
    cap: u64,
    daemon: &str,
) -> Result<i32, i32> {
    let dir = home.path();
    let found = crate::cli_util::examine_initialization(home).map_err(|fault| {
        crate::cli_util::report_home_fault(dir, &fault);
        1
    })?;
    let populated = !found.is_empty();
    let home_state = status_home(dir, found);
    let audit_records = status_audit(dir, populated)?;
    let kill_switch = status_kill_switch(home.absolute(), populated)?;
    let (offline_mode, regime) = status_policy(dir, populated)?;
    let audit_anchor = status_anchor(dir, populated)?;
    let last_abort = status_last_abort(dir)?;
    let values = [
        &home_state,
        &audit_records,
        &audit_anchor,
        &kill_switch,
        &offline_mode,
    ];
    let refused = values.iter().any(|value| value.refuses);
    let missing: Vec<&str> = values
        .iter()
        .flat_map(|value| value.missing)
        .copied()
        .collect();
    report_missing(dir, &missing);
    // Only if nothing else stops the start, or the full chain would hide a reason that points to
    // tampering.
    let full = if refused {
        None
    } else {
        status_full(dir, regime, cap)
    };
    let refuses = refused || full.is_some();
    let audit_records = full.unwrap_or(audit_records.text);
    // Only a probe: `status` runs outside of the daemon and has nothing to lock. So it says
    // "available" and not "active"; the real protection is reported by the start (I2 locks the
    // pages of the key of the secret store).
    let swap_protect = if crate::secret_store::probe_mlock() {
        "available"
    } else {
        "unavailable"
    };

    out!("gateway v{VERSION}");
    out!("home:          {}", home_state.text);
    out!("daemon:        {daemon}");
    out!("offline_mode:  {}", offline_mode.text);
    out!("kill_switch:   {}", kill_switch.text);
    out!("swap_protect:  {swap_protect}");
    out!("audit_records: {audit_records}");
    out!("audit_anchor:  {}", audit_anchor.text);
    if let Some(last_abort) = last_abort {
        out!("last_abort:    {last_abort}");
    }
    Ok(i32::from(refuses))
}

/// Reports on stderr which files `missing` of `init` the home `dir` lacks, in one error, and below
/// it what helps, each once: without the chain only the backup, and without its anchor alone also a
/// new anchor; `on` establishes the kill switch again. Nothing if none is missing.
fn report_missing(dir: &Path, missing: &[&str]) {
    if missing.is_empty() {
        return;
    }
    let lacks = |file: &str| missing.contains(&file);
    diag!(
        "error: gateway home is incomplete (missing: {}): {}",
        missing.join(", "),
        sanitize_path_display(dir)
    );
    if lacks(AUDIT_FILE) {
        diag!("hint:  {}", crate::cli_util::TAIL_ANCHOR_RESTORE_HINT);
    } else if lacks(crate::audit::AUDIT_ANCHOR_FILE) {
        diag!("hint:  {}", crate::cli_util::TAIL_ANCHOR_HINT);
    }
    if lacks(KILL_SWITCH_FILE) || lacks(KILL_SWITCH_SIG_FILE) {
        diag!("hint:  {}", crate::cli_kill_switch::STATE_LOST_HINT);
    }
    if lacks(POLICY_FILE) {
        diag!("hint:  {}", crate::cli::missing_policy_hint(dir));
    }
}

/// The line `home:`: set up, not set up, incomplete with the missing files, or unusable if the root
/// file is there but cannot be used. A fault of the setup is also reported with diagnosis and
/// remedy, in the words of the commands with a key.
fn status_home(dir: &Path, found: crate::cli_util::Initialization<'_>) -> StatusValue {
    if found.is_empty() {
        return StatusValue::fine("not initialized");
    }
    let missing = found.missing();
    match found.into_initialized() {
        Ok(_) => StatusValue::fine("initialized"),
        Err(fault) => {
            crate::cli_util::report_home_fault(dir, &fault);
            // If no file is missing and the proof fails all the same, the root file is there but
            // cannot be used (`Initialization::missing`).
            let text = match missing {
                Some(missing) => format!("incomplete (missing: {missing})"),
                None => format!("unusable ({})", crate::cli_util::KEY_ROOT_FILE),
            };
            StatusValue::refusing(text)
        }
    }
}

/// The line `daemon:`: whether the daemon of the home lives, even without a socket
/// ([`daemon_lives`]; it connects without sending a byte, and the daemon records nothing). A
/// running daemon is no fault, so the line never sets the exit code.
fn status_daemon(home: crate::cli_util::AbsolutePath<'_>) -> &'static str {
    if daemon_lives(home) {
        "running"
    } else {
        "not running"
    }
}

/// Whether a file is there (`file_present_fail_closed`). If that cannot be told, it is reported and
/// is `Err(1)`, never "missing".
fn status_present(path: &Path) -> Result<bool, i32> {
    crate::cli_util::file_present_fail_closed(path).map_err(|e| {
        diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
        1
    })
}

/// The line `audit_records:`. `status` does NOT ask for the passphrase, so it cannot verify the
/// chain.
/// - After `init` every record is bound with an HMAC, so without the key the chain ends in
///   `HmacPresenceMismatch`, which the store tells apart from tampering. That is "there, not
///   verifiable without the passphrase" and NO error.
/// - ⚠ ONLY with `earlier_verified: false`: `verify_chain` stops at the FIRST error, so a chain
///   with an HMAC in every record ALWAYS fails at its first one (seq 0, or the pivot after a
///   rotation). If a record before it passed, the chain is MIXED, which is an error.
/// - A chain that loads without the key is a fault in the home of a gateway, and so is an empty
///   one: the start refuses both.
/// - `Err(1)`: the chain is corrupted or cannot be read, and the message is on stderr with what to
///   do ([`report_chain_remedy`]); if the start archives such a chain, that is the warning of it.
///
/// LIMIT: the text does NOT say that the chain is intact; only `start` and `audit verify` can, with
/// the passphrase.
fn status_audit(dir: &Path, populated: bool) -> Result<StatusValue, i32> {
    let audit_path = dir.join(AUDIT_FILE);
    if !status_present(&audit_path)? {
        if status_present(&crate::audit::rotate_tmp_path(&audit_path))? {
            return Ok(StatusValue::fine(
                "pending rotation (the next 'gateway start' completes it)",
            ));
        }
        return Ok(if populated {
            StatusValue::missing(&[AUDIT_FILE])
        } else {
            StatusValue::fine("0")
        });
    }
    match AuditStore::load_from_file(&audit_path, None) {
        Err(crate::audit::AuditError::HmacPresenceMismatch {
            earlier_verified: false,
            ..
        }) => Ok(StatusValue::fine(
            "present (not verifiable without passphrase)",
        )),
        Ok(store) if store.is_empty() => {
            diag!("error: audit chain is empty - possible tampering");
            diag!("hint:  {}", crate::cli_util::TAIL_ANCHOR_RESTORE_HINT);
            Ok(StatusValue::refusing("0"))
        }
        // With the key, a chain without an HMAC counts as corrupted, and the start archives it
        // (`cli_boot_chain.rs::start_archives_as_corrupted`).
        Ok(store) => {
            diag!(
                "error: audit chain carries no HMAC ({} records) - possible tampering",
                store.len()
            );
            diag!("hint:  {CHAIN_ARCHIVED_REMEDY}");
            Ok(StatusValue::refusing(store.len().to_string()))
        }
        Err(e) => {
            diag!(
                "error: audit chain corrupted: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            Err(1)
        }
    }
}

/// The text of the line `audit_records:` for a full chain on which the start fails: its file has
/// `cap` bytes or more, and the policy says `stop` (`regime`). Every start appends a record that is
/// not exempt (`audit_record.rs::is_cap_exempt`), and that one does not fit any more
/// (`audit_append.rs::cap_verdict`); the message of the start is on stderr then. Otherwise there is
/// none: with `rotate` the start rotates. A file that is not there has no bytes; [`status_audit`]
/// has checked before whether it can be read.
/// LIMIT: just below `cap` a start fails too, and only the start says so.
fn status_full(
    dir: &Path,
    regime: Option<crate::audit::AuditCapRegime>,
    cap: u64,
) -> Option<String> {
    let bytes = std::fs::metadata(dir.join(AUDIT_FILE)).map_or(0, |file| file.len());
    if regime != Some(crate::audit::AuditCapRegime::Stop) || bytes < cap {
        return None;
    }
    diag!("error: {}", crate::audit::AuditError::RuntimeCapReached);
    Some("full (run 'gateway audit rotate')".to_string())
}

/// How long the whole answer of the gateway about its kill switch may take.
/// ⛔ Well below the time that the app gives `gateway status` (`REST_PATIENCE` in
/// `gui/src/watch.rs`, 4 s): beside a gateway that lives and does not answer, the app would
/// otherwise break the command off and not learn that it lives.
const KILL_SWITCH_ANSWER: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether the kill switch of the running gateway of the home `home` is on, as the gateway itself
/// says it after checking; `None` if none answers in time or the answer has another form. It needs
/// no passphrase and books nothing.
///
/// LIMIT: only the own account can create the socket of the home (I-16), so another program of this
/// account could answer in the place of the gateway. What it says is only shown.
fn running_kill_switch(home: crate::cli_util::AbsolutePath<'_>) -> Option<bool> {
    let stream = crate::cli_util::connect_running_daemon(home).ok()?;
    ask_for_kill_switch(stream, KILL_SWITCH_ANSWER)
}

/// Asks the connected gateway for its state (`GET /status`) and returns what it says about the kill
/// switch ([`kill_switch_told`]); the whole answer has to arrive within `answer`.
pub(super) fn ask_for_kill_switch(
    mut stream: std::os::unix::net::UnixStream,
    answer: std::time::Duration,
) -> Option<bool> {
    crate::wire::send_status_query(&mut stream).ok()?;
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets answer (KILL_SWITCH_ANSWER, 2 s), never the gateway"
    )]
    let deadline = std::time::Instant::now() + answer;
    let (_http_status, body) = crate::wire::read_response(&stream, deadline).ok()?;
    kill_switch_told(&body)
}

/// Whether the kill switch is on by the body of an answer to `GET /status`, as
/// `proxy_admin_routes.rs::handle_status` writes it: `status` is `ok`, and `active` in
/// `kill_switch` is a truth value. Any other form says nothing.
pub(super) fn kill_switch_told(body: &[u8]) -> Option<bool> {
    let told: serde_json::Value = serde_json::from_slice(body).ok()?;
    if told.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        return None;
    }
    told.get("body")?
        .get("kill_switch")?
        .get("active")?
        .as_bool()
}

/// The line `kill_switch:`. By I-45 (a) the key for the check follows ONLY from the passphrase, and
/// `status` does not ask for it; the running gateway has checked the state and says it
/// ([`running_kill_switch`]).
/// ⚠ Without its answer the line does NOT show the state unchecked: "inactive" without the check of
/// the signature could deceive an operator, since whoever forges the JSON would get a harmless
/// message while the daemon denies everything. So it only says whether state and signature are
/// there. A missing file is named beside a running gateway too, since the next start refuses.
pub(crate) fn status_kill_switch(
    home: crate::cli_util::AbsolutePath<'_>,
    populated: bool,
) -> Result<StatusValue, i32> {
    let dir = home.as_path();
    let state = status_present(&dir.join(KILL_SWITCH_FILE))?;
    let signature = status_present(&dir.join(KILL_SWITCH_SIG_FILE))?;
    Ok(match (state, signature) {
        (true, true) => StatusValue::fine(match running_kill_switch(home) {
            Some(true) => "ACTIVE (from the running gateway)",
            Some(false) => "inactive (from the running gateway)",
            None => "present (not verifiable without passphrase)",
        }),
        (false, false) if !populated => StatusValue::fine(STATUS_NOT_INITIALIZED),
        (false, false) => StatusValue::missing(&[KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE]),
        (false, true) => StatusValue::missing(&[KILL_SWITCH_FILE]),
        (true, false) => StatusValue::missing(&[KILL_SWITCH_SIG_FILE]),
    })
}

/// The line `offline_mode:` from the REAL policy, parsed as by the start and by a confirmation; a
/// guess could deceive an operator. Every error while reading except "missing", and every policy
/// that is there but invalid, is `Err(1)`. It also returns what counts when the chain is full
/// (`cap_regime`), without a policy nothing.
fn status_policy(
    dir: &Path,
    populated: bool,
) -> Result<(StatusValue, Option<crate::audit::AuditCapRegime>), i32> {
    match crate::cli_util::read_file_bounded_string(
        &dir.join(POLICY_FILE),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(policy_json) => match crate::policy_schema::Policy::parse(&policy_json) {
            Ok(p) => Ok((
                StatusValue::fine(p.network.offline_mode.to_string()),
                Some(crate::cli_util::cap_regime_of(&p)),
            )),
            Err(e) => {
                diag!(
                    "error: policy: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                );
                diag!("hint:  {}", crate::cli::CORRECT_POLICY_HINT);
                Err(1)
            }
        },
        Err(crate::cli_util::ReadError::NotFound) if populated => {
            Ok((StatusValue::missing(&[POLICY_FILE]), None))
        }
        Err(crate::cli_util::ReadError::NotFound) => {
            Ok((StatusValue::fine(STATUS_NOT_INITIALIZED), None))
        }
        Err(e) => {
            crate::cli::report_unread_policy(dir, &e);
            Err(1)
        }
    }
}

/// The line `audit_anchor:`: whether the tail anchor is there. It cannot be checked without the
/// key, and if it is missing, the start refuses.
fn status_anchor(dir: &Path, populated: bool) -> Result<StatusValue, i32> {
    Ok(
        if status_present(&dir.join(crate::audit::AUDIT_ANCHOR_FILE))? {
            StatusValue::fine("present (not verifiable without passphrase)")
        } else if populated {
            StatusValue::missing(&[crate::audit::AUDIT_ANCHOR_FILE])
        } else {
            StatusValue::fine(STATUS_NOT_INITIALIZED)
        },
    )
}

/// The line `last_abort:` while there is the note of an abort (`abort.rs`): place and time of the
/// panic. Without a note, or with a file that is none, there is no line, and the start takes no
/// reason from it either. `Err(1)`: the note cannot be read; the message is on stderr, and the
/// start refuses too.
fn status_last_abort(dir: &Path) -> Result<Option<String>, i32> {
    match crate::abort::read_note(dir) {
        Ok(crate::abort::NoteFile::Valid(note)) => Ok(Some(format!(
            "internal error (at {}), {}",
            note.place(),
            note.time()
        ))),
        Ok(crate::abort::NoteFile::Absent | crate::abort::NoteFile::Unusable) => Ok(None),
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            Err(1)
        }
    }
}
