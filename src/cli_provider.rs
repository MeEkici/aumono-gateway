//! The commands about providers: `add`, `remove`, `pin`, `list`, `stop` and `reload`, a child
//! module for each task; the shared layers `standing` (state and preview) and `write` (the writing
//! core); the door in the child module `door` and the settings of the policy file in the child
//! module `rules`. What more than one child needs stays here: the lock, the entry of the commands,
//! the question, saving the chain, reading the files, the way of a write with the lock of the
//! chain, B1, the messages of the writing core and the network without destinations.

use std::path::Path;

use crate::audit::AuditSink;
use crate::report::{diag, out, prompt};
use crate::sanitize::sanitize_path_display;

#[path = "cli_add.rs"]
mod add;
#[path = "cli_list.rs"]
mod list;
#[path = "cli_pin.rs"]
mod pin;
#[path = "cli_remove.rs"]
mod remove;
#[path = "cli_standing.rs"]
mod standing;
#[path = "cli_stop.rs"]
mod stop;
#[path = "cli_write.rs"]
mod write;

pub(crate) use add::{
    cmd_add, provider_add_prepare, provider_add_write, AddKey, AddRejected, AddSecret,
    CustomDescriptor,
};
pub(crate) use list::{
    cmd_list, keyed_providers, load_listing_files, provider_listing, ListingFiles,
    ListingLoadError, ProviderListing,
};
pub(crate) use pin::{
    cmd_pin, fetch_leaf_fingerprint, missing_pin_entry_message, pin_plan, pin_policy_write,
    CertPin, PinMode, PinOffer, PinRejected, PIN_RULE,
};
pub(crate) use remove::{
    cmd_remove, provider_remove_plan, provider_remove_write, remove_invalid_message,
    RemoveRejected, RemoveStage,
};
pub(crate) use standing::{provider_preview, PROVIDER_NOT_FOUND, PROVIDER_PARTIAL};
pub(crate) use stop::{
    cmd_reload, cmd_stop, daemon_lives, daemon_of_pid_file, report_silent_daemon, write_pid_file,
    DaemonOfPidFile, HeldPidFile,
};
pub(crate) use write::{backup_path, ChangeFailed, ChangeWarning, ChangeWritten};

use add::AddNeed;
#[cfg(test)]
pub(crate) use add::AddPlanRejected;
use pin::verify_command;
use standing::{provider_partial_line, provider_standing, PolicyParts, ProviderIds, ProviderState};
use stop::{shutdown_running_daemon, STOP_DEADLINES};
use write::{policy_change_write, read_limits, ChangeRecord, PolicyChange, SecretStep, WriteOrder};

// -- gateway.lock --

/// The lock `gateway.lock`. A module of its own, so that a [`GatewayLock`] is built only after the
/// lock is taken, in one of two ways: waiting ([`acquire_gateway_lock_blocking`]) or not
/// ([`try_acquire_gateway_lock`]).
mod gateway_lock {
    use std::path::Path;

    /// Opens `{dir}/gateway.lock` (`persist.rs::open_lock_file`), the ONE file by which these keep
    /// each other out:
    /// - the commands `add`, `remove` and `pin`, those of door and tunnel that write,
    ///   `passphrase change`, `passphrase recover`, `recovery-key replace` and `reset`;
    /// - the routes of the daemon that write providers, targets, the check value, the passphrase or
    ///   the recovery key;
    /// - `gateway start` until it stands.
    ///
    /// The drop of [`GatewayLock`] releases it. The home has 0700, so only its owner can create or
    /// open the file or put something else in its place.
    fn open_gateway_lock(dir: &Path) -> Result<std::fs::File, String> {
        crate::persist::open_lock_file(&dir.join(crate::cli_util::GATEWAY_LOCK_FILE))
            .map_err(|e| format!("cannot open gateway.lock: {e}"))
    }

    /// `gateway.lock` while it is held; the drop releases it.
    pub(crate) struct GatewayLock {
        _file: std::fs::File,
    }

    /// The line with which a command says that it waits for `gateway.lock`.
    const LOCK_WAIT_NOTICE: &str =
        "info: gateway.lock is held by another gateway operation - waiting for it to finish";

    /// Takes `gateway.lock` and WAITS for it. ⛔ The commands and the start wait, since a person
    /// sits in front of them: a second `gateway add` waits and does not fail. If someone else holds
    /// the lock, a line on stderr says so first. Whoever has the `Ok` holds the lock; there is no
    /// result "busy" here.
    pub(crate) fn acquire_gateway_lock_blocking(dir: &Path) -> Result<GatewayLock, String> {
        wait_for_gateway_lock(dir, || crate::report::diag!("{LOCK_WAIT_NOTICE}"))
    }

    /// The core of [`acquire_gateway_lock_blocking`]: `held` runs exactly once before the wait, and
    /// only if someone else holds the lock. The try without waiting decides only about this
    /// message; if it does not get the lock, the lock is taken with waiting.
    fn wait_for_gateway_lock(dir: &Path, held: impl FnOnce()) -> Result<GatewayLock, String> {
        let file = open_gateway_lock(dir)?;
        if let Err(refused) = file.try_lock() {
            if matches!(refused, std::fs::TryLockError::WouldBlock) {
                held();
            }
            file.lock()
                .map_err(|e| format!("gateway lock failed: {e}"))?;
        }
        Ok(GatewayLock { _file: file })
    }

    /// [`wait_for_gateway_lock`] for its cells.
    #[cfg(test)]
    pub(super) fn wait_for_gateway_lock_in_a_cell(
        dir: &Path,
        held: impl FnOnce(),
    ) -> Result<GatewayLock, String> {
        wait_for_gateway_lock(dir, held)
    }

    /// Takes `gateway.lock` WITHOUT waiting; `Ok(None)` means that someone else holds it. ⛔ The
    /// daemon does not wait: a request of the administration would hang on another process, and
    /// whoever asked would see a connection that stands still without a reason.
    pub(crate) fn try_acquire_gateway_lock(dir: &Path) -> Result<Option<GatewayLock>, String> {
        let file = open_gateway_lock(dir)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(GatewayLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(e) => Err(format!("gateway lock failed: {e}")),
        }
    }
}
pub(crate) use gateway_lock::{
    acquire_gateway_lock_blocking, try_acquire_gateway_lock, GatewayLock,
};

// -- The entry of the commands --

/// Reports `e` as an error; returns the exit code 1.
fn report_error(e: &str) -> i32 {
    diag!("error: {}", crate::sanitize::sanitize_cli_echo(e));
    1
}

/// Whether stdin is a terminal, asked ONCE per command; it also decides how often the passphrase
/// can be tried. Without a terminal `command` needs the flag `--confirm`: there is no way to ask,
/// since the input comes as lines of stdin. `Err(1)` is a failure that is reported.
fn terminal_or_confirm(command: &str, confirm: bool) -> Result<bool, i32> {
    let is_tty = crate::secret_store::stdin_is_terminal();
    if !confirm && !is_tty {
        diag!("error: {command} requires --confirm in non-interactive mode");
        return Err(1);
    }
    Ok(is_tty)
}

/// The provider from the argument `name`, by the rule for names, the same check as in the route of
/// the preview; every step after it takes only the type. `Err(1)` is a failure that is reported.
fn checked_provider(name: &str) -> Result<crate::config::ProviderName, i32> {
    crate::config::ProviderName::parse(name).map_err(|e| report_error(&e.to_string()))
}

/// Takes `gateway.lock` with waiting ([`acquire_gateway_lock_blocking`]); `Err(1)` is a failure
/// that is reported.
fn take_gateway_lock(dir: &Path) -> Result<GatewayLock, i32> {
    acquire_gateway_lock_blocking(dir).map_err(|e| report_error(&e))
}

/// The id of the operator in the policy and in the chain: `uid:<N>` of the process, from the kernel
/// and in the form that a peer at the socket has too.
pub(crate) fn operator_id() -> String {
    crate::listener::format_peer_uid(crate::cli_util::process_uid())
}

// -- The question to the operator --

/// Reads one line of stdin without reading ahead; "y", "Y", "yes" and "YES" are a yes, and a line
/// that cannot be read is a no. The CALLER writes the question to stderr (`prompt!`).
/// Stdin has to be a terminal here. For `add`, `remove` and the commands of the door that write,
/// [`terminal_or_confirm`] sees to that, since with `--confirm` nobody asks; `pin` checks the
/// terminal itself.
fn confirm_yes() -> bool {
    match crate::secret_store::read_stdin_line().and_then(crate::secret_store::line_text) {
        Ok(input) => matches!(input.trim(), "y" | "Y" | "yes" | "YES"),
        Err(_) => false,
    }
}

/// The consent to a step: with `--confirm` it prints the line `confirmed`, otherwise it asks
/// `question`.
fn agree(confirm: bool, question: &str, confirmed: &str) -> bool {
    if confirm {
        diag!("{confirmed}");
        return true;
    }
    prompt!("{question}");
    confirm_yes()
}

/// The consent to switching the network from offline to online.
fn agree_online(confirm: bool) -> bool {
    agree(
        confirm,
        "Network mode is OFFLINE. Switch to ONLINE? [y/N] ",
        "network mode: switching to ONLINE (--confirm)",
    )
}

/// Drops what was typed at the terminal `fd` and is not read yet, also without Enter: an answer
/// typed ahead or pasted with the passphrase must not answer a later question. It drops only input
/// (`TCIFLUSH`); output that is still to come stays. `Err` if `fd` is no terminal or the call
/// fails.
#[expect(unsafe_code, reason = "std has no way to call tcflush(3)")]
fn discard_typed_ahead(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    // SAFETY: tcflush(3) takes the fd and a constant, no pointer; an invalid fd gives -1, and the
    // result is checked.
    if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// -- Saving the chain in a command --

/// How every command saves: it writes the chain into its file. ⛔ The ONE place for it. The daemon
/// hands in its `merge_and_save` at the same place, and since both fill the same parameter, the
/// writing core cannot mix them up.
fn file_persist(
    audit_path: &Path,
) -> impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError> + '_ {
    move |audit: &mut crate::audit::KeyedChain| audit.save_to_file(audit_path)
}

// -- The files of the home --

/// Why the files of the home are not read ([`read_files`]). `Debug` exists only in a test build.
#[cfg_attr(test, derive(Debug))]
struct FilesUnread {
    /// The cause, sanitized.
    cause: String,
    /// What helps, if a file is missing or does not load.
    hint: Option<String>,
}

/// The config and the policy of the home: the config through `config::load`, the policy as bytes
/// and parsed; the proof of where it comes from takes EXACTLY these bytes.
fn read_files(
    dir: &Path,
) -> Result<
    (
        crate::config::GatewayConfig,
        String,
        crate::policy_schema::Policy,
    ),
    FilesUnread,
> {
    let echo = |e: &dyn std::fmt::Display| crate::sanitize::sanitize_cli_echo(&e.to_string());
    let config =
        crate::config::load(&dir.join(crate::cli_util::CONFIG_FILE)).map_err(|e| FilesUnread {
            cause: format!("config: {}", echo(&e)),
            hint: e.hint().map(str::to_owned),
        })?;
    let policy_json = crate::cli_util::read_file_bounded_string(
        &dir.join(crate::cli_util::POLICY_FILE),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    )
    .map_err(|e| FilesUnread {
        cause: format!("cannot read policy: {}", echo(&e)),
        hint: crate::cli::unread_policy_hint(dir, &e),
    })?;
    let policy = crate::policy_schema::Policy::parse(&policy_json).map_err(|e| FilesUnread {
        cause: format!("policy: {}", echo(&e)),
        hint: Some(crate::cli::CORRECT_POLICY_HINT.to_owned()),
    })?;
    Ok((config, policy_json, policy))
}

/// [`read_files`] for the commands that do nothing without the files: the cause is printed as an
/// error and below it what helps, and `Err` is the exit code.
fn load_files(
    dir: &Path,
) -> Result<
    (
        crate::config::GatewayConfig,
        String,
        crate::policy_schema::Policy,
    ),
    i32,
> {
    read_files(dir).map_err(|unread| {
        diag!("error: {}", unread.cause);
        if let Some(hint) = unread.hint {
            diag!("hint:  {hint}");
        }
        1
    })
}

// -- The binding to roles --

/// The roles that `subject_id` has through an active binding; `add` and the door attach their new
/// capabilities to these roles.
fn active_role_ids(policy: &crate::policy_schema::Policy, subject_id: &str) -> Vec<String> {
    policy
        .bindings
        .iter()
        .filter(|b| b.subject_id == subject_id && b.binding_enabled)
        .flat_map(|b| b.role_ids.iter().cloned())
        .collect()
}

/// The line if `subject_id` has no active binding to a role.
fn no_role_binding(subject_id: &str) -> String {
    format!("no active role binding for {subject_id} in policy")
}

// -- The way of a write --

/// The way on which someone writes through the core, and the proof for it: for a command the stop
/// of the running daemon while `gateway.lock` is held, in the daemon the checked session
/// (`proxy_session.rs::SessionGranted`). A module of its own: in the program only
/// [`write_way::stop_running_daemon`] builds a [`write_way::DaemonStopped`], and a
/// [`write_way::AnchorWriter`] is built only in one of the two ways.
mod write_way {
    use super::{
        daemon_of_pid_file, report_silent_daemon, shutdown_running_daemon, DaemonOfPidFile,
        GatewayLock, STOP_DEADLINES,
    };
    use crate::report::diag;
    use std::marker::PhantomData;

    /// The proof that no daemon goes on with the old state: none accepted at the socket and none
    /// holds the lock of the PID file, or it has ended. It counts as long as the lock is held that
    /// it is bound to, since a start waits for that lock
    /// (`cli_boot.rs::boot_i1_state_dir_and_forensics`).
    pub(crate) struct DaemonStopped<'l> {
        was_running: bool,
        lock: PhantomData<&'l GatewayLock>,
    }

    impl DaemonStopped<'_> {
        /// Whether a daemon ran and has ended.
        pub(crate) fn was_running(&self) -> bool {
            self.was_running
        }

        /// The proof without a stop, for cells without a daemon; `was_running` as given.
        #[cfg(test)]
        pub(super) const fn for_test(was_running: bool) -> DaemonStopped<'static> {
            DaemonStopped {
                was_running,
                lock: PhantomData,
            }
        }
    }

    /// Stops a running daemon before a command writes ([`shutdown_running_daemon`]): it holds the
    /// policy and the chain, and a write next to it would collide at the audit lock. It is not
    /// started again, since the operator decides where the daemon runs.
    ///
    /// `Ok` is the proof, bound to the held `lock`. `Err(1)` is a failure that is reported, before
    /// anything is written; once the request was sent it is open whether the daemon goes on (its
    /// answer cannot be read, or it does not end in time). A daemon that lives and does not accept
    /// at the socket cannot be stopped this way, which is such a failure too
    /// ([`daemon_of_pid_file`]).
    pub(crate) fn stop_running_daemon<'l>(
        _lock: &'l GatewayLock,
        home: crate::cli_util::AbsolutePath<'_>,
    ) -> Result<DaemonStopped<'l>, i32> {
        if !crate::cli_util::is_daemon_running(home) {
            if let DaemonOfPidFile::Runs(pid) = daemon_of_pid_file(home.as_path()) {
                report_silent_daemon(pid, ", then run the command again; nothing was changed");
                return Err(1);
            }
            return Ok(DaemonStopped {
                was_running: false,
                lock: PhantomData,
            });
        }
        if let Err(e) = shutdown_running_daemon(home, STOP_DEADLINES) {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return Err(1);
        }
        diag!("daemon stopped.");
        Ok(DaemonStopped {
            was_running: true,
            lock: PhantomData,
        })
    }

    /// Who writes the anchor and in which way: the id of the operator (`uid:<N>`) and the
    /// `reason_code` of the `POLICY_UPDATED`, which follows from the way: `CLI_UPDATE` only with
    /// the proof of the stop, `SESSION_UPDATE` only with the proof of the session. Both are in the
    /// same record, so they are ONE value.
    pub(crate) struct AnchorWriter<'a> {
        subject_id: &'a str,
        reason_code: crate::audit::AuditReason,
    }

    impl<'a> AnchorWriter<'a> {
        /// The way of a command (`CLI_UPDATE`). It does not live longer than the proof of the stop,
        /// so never beyond the release of the lock.
        pub(super) fn operator(subject_id: &'a str, _stopped: &'a DaemonStopped<'_>) -> Self {
            Self {
                subject_id,
                reason_code: crate::audit::AuditReason::CliUpdate,
            }
        }

        /// The way of the daemon (`SESSION_UPDATE`) for the subject of the checked session.
        pub(crate) fn session(granted: &crate::proxy::SessionGranted<'a>) -> Self {
            Self {
                subject_id: granted.subject_id(),
                reason_code: crate::audit::AuditReason::SessionUpdate,
            }
        }

        /// The id of whoever writes.
        pub(super) fn subject_id(&self) -> &'a str {
            self.subject_id
        }

        /// The `reason_code` of the way.
        pub(super) fn reason_code(&self) -> crate::audit::AuditReason {
            self.reason_code
        }
    }
}
pub(crate) use write_way::{stop_running_daemon, AnchorWriter, DaemonStopped};

/// Takes the audit lock after the daemon was stopped. Only another command can hold it now, and it
/// waits a while for that (`AuditLock::acquire_soon`), since a failure here leaves the daemon
/// stopped. A failure names its reason, if the daemon ran, how to start it again, and, if somebody
/// else holds the lock, what helps.
fn lock_audit(audit_path: &Path, daemon_was_running: bool) -> Result<crate::audit::AuditLock, i32> {
    crate::audit::AuditLock::acquire_soon(audit_path).map_err(|e| {
        let code = report_stopped(&format!("audit lock: {e}"), daemon_was_running);
        crate::cli::report_lock_remedy(&e);
        code
    })
}

/// Loads the chain under `lock` in held mode, with what B1 returned (`reload`); a failure is
/// reported as in [`lock_audit`].
fn load_locked<'l>(
    lock: &'l mut crate::audit::AuditLock,
    reload: &ChainReload,
    daemon_was_running: bool,
) -> Result<crate::audit::LockedChain<'l>, i32> {
    lock.load_after(&reload.hmac_key, reload.named)
        .map_err(|e| report_unloaded(&e, daemon_was_running))
}

/// Reports that the chain does not load after the daemon was stopped, with how to start it again
/// and what to do about the chain; returns the exit code 1.
pub(crate) fn report_unloaded(error: &crate::audit::AuditError, daemon_was_running: bool) -> i32 {
    let code = report_stopped(&format!("audit load: {error}"), daemon_was_running);
    crate::cli::report_chain_remedy(error);
    code
}

/// Reports a failure after the daemon was stopped, with how to start it again; returns the exit
/// code 1.
pub(crate) fn report_stopped(message: &str, daemon_was_running: bool) -> i32 {
    diag!("error: {}", crate::sanitize::sanitize_cli_echo(message));
    if daemon_was_running {
        diag!("hint:  restart daemon with 'gateway start'");
    }
    1
}

/// The outcome of a write after B1.
struct Written {
    daemon_was_running: bool,
    /// The writing core finished and nothing was left over ([`report_change_outcome`]).
    complete: bool,
}

/// The writing phase (G) of the commands: it stops the running daemon while `lock` is held, loads
/// the chain with `reload` under its own lock, which covers ALL of `write`, and reports the
/// outcome. There is no rotation at the cap here: a command has no context for it, and at the cap a
/// record is refused (`Reject`). `Err` is the exit code of a failure that is reported.
fn write_with_daemon_stopped(
    home: &crate::cli_util::InitializedHome<'_>,
    lock: &GatewayLock,
    reload: &ChainReload,
    write: impl FnOnce(
        &mut crate::audit::KeyedChain,
        &DaemonStopped<'_>,
    ) -> Result<ChangeWritten, ChangeFailed>,
) -> Result<Written, i32> {
    let audit_path = home.path().join(crate::cli_util::AUDIT_FILE);
    let stopped = stop_running_daemon(lock, home.absolute())?;
    let daemon_was_running = stopped.was_running();
    let mut audit_lock = lock_audit(&audit_path, daemon_was_running)?;
    let mut audit = load_locked(&mut audit_lock, reload, daemon_was_running)?;
    let outcome = write(&mut audit, &stopped);
    Ok(Written {
        daemon_was_running,
        complete: report_change_outcome(outcome, daemon_was_running)?,
    })
}

/// Names before the consent that the command will stop the daemon if one runs (`daemon_running`):
/// that ends every connection through it.
fn report_stop_ahead(daemon_running: bool) {
    if daemon_running {
        diag!("  daemon:       running - will be stopped");
    }
}

/// How to start the daemon after a write: one that was stopped does not start again by itself.
fn report_way_to_start(daemon_was_running: bool) {
    if daemon_was_running {
        diag!("daemon was stopped. restart with: gateway start");
    } else {
        diag!("start daemon with: gateway start");
    }
}

// -- The messages of the writing core --

/// Reports as an error of the command that saving the anchor in the chain did not finish; the
/// change itself stands. With `Unwritten` the chain on the disk does not have the anchor, and the
/// policy is newer than the chain (the way out is `gateway policy confirm`). With `Unfinished` the
/// anchor is in the file, and only saving it is not finished.
fn report_anchor_save(e: &crate::audit::SaveError) {
    diag!(
        "error: policy anchor: {}",
        crate::sanitize::sanitize_cli_echo(&e.to_string())
    );
    if let crate::audit::SaveError::Unwritten(_) = e {
        diag!("hint:  policy is newer than the audit chain — run 'gateway policy confirm'");
    }
}

/// Reports that the writing core broke off: a warning if saving the records of the secret store did
/// not finish; the stage and the cause; and, if the key is stored already, how to get at it.
fn report_change_failure(failed: &ChangeFailed) {
    if let Some(d) = failed.audit_save_failed() {
        diag!(
            "warning: secret store records: {}",
            crate::sanitize::sanitize_cli_echo(d)
        );
    }
    diag!(
        "error: {}",
        crate::sanitize::sanitize_cli_echo(&failed.message())
    );
    if failed.secret_stored() {
        diag!(
            "hint:  the api key IS stored - 'gateway secret list' shows it; remove it \
             with 'gateway secret delete <name>'"
        );
    }
}

/// Reports the outcome of the writing core in a command: a failure with how to start the daemon
/// again (`Err(1)`), otherwise everything left over as an error of the command. `Ok(true)`: nothing
/// is left over.
fn report_change_outcome(
    outcome: Result<ChangeWritten, ChangeFailed>,
    daemon_was_running: bool,
) -> Result<bool, i32> {
    let written = outcome.map_err(|failed| {
        report_change_failure(&failed);
        if daemon_was_running {
            diag!("hint:  restart daemon with 'gateway start'");
        }
        1
    })?;
    for warning in &written.warnings {
        report_change_rest(warning);
    }
    Ok(written.warnings.is_empty())
}

/// Reports something the writing core left over as an error of the command, with the way out.
fn report_change_rest(warning: &ChangeWarning) {
    match warning {
        ChangeWarning::AuditSave(e) => report_anchor_save(e),
        ChangeWarning::SecretDelete(d) => {
            diag!(
                "error: secret delete failed: {}",
                crate::sanitize::sanitize_cli_echo(d)
            );
            // The hint has no name: only `secret_store::provider_secret_name` builds it, and
            // `gateway secret list` shows the entry that is left under its real name.
            diag!(
                "hint:  'gateway secret list' shows the leftover entry; remove it with \
                 'gateway secret delete <name>'"
            );
        }
        ChangeWarning::SecretDeleteStoreLost(d) => {
            diag!(
                "error: secret delete failed: {}",
                crate::sanitize::sanitize_cli_echo(d)
            );
            // In this state `secret list` and `secret delete` fail too; the error has the way out.
            diag!("hint:  then remove the leftover entry with 'gateway secret delete <name>'");
        }
        ChangeWarning::SecretDeleteAuditIncomplete(d) => diag!(
            "error: secret delete: {}",
            crate::sanitize::sanitize_cli_echo(d)
        ),
        ChangeWarning::AuditSaveAfterDelete(d) => diag!(
            "error: secret store records: {}",
            crate::sanitize::sanitize_cli_echo(d)
        ),
    }
}

// -- B1 of the commands --

/// What B1 returns for `add`, `remove`, `pin` and the door: the master key from the opened hull,
/// what the second load of the chain needs ([`ChainReload`]), and the proof that the policy as read
/// is the one confirmed last (`POLICY_SPEC` §3.4). The key of the secret store is derived only by a
/// command that needs the store (`add` with a key, `remove`).
///
/// `no_connection` is why the kill switch forbids a connection now
/// (`cli_pin.rs::refused_by_kill_switch`), by the same chain; only `pin` makes one.
struct UnlockedChange {
    root: crate::key_root::RootKey,
    reload: ChainReload,
    source: crate::cli_util::AnchoredPolicySource,
    no_connection: Option<String>,
}

/// What the second load of the chain after B1 needs ([`load_locked`]): the HMAC key, and the
/// discarded line that B1 named, so it is not named again.
struct ChainReload {
    hmac_key: zeroize::Zeroizing<[u8; 32]>,
    named: Option<crate::audit::NamedLine>,
}

/// B1 of the commands: reads the passphrase, opens the root file with it and loads the chain, under
/// an audit lock that is released at once, so the operator never types while it is held.
///
/// If the hull does not open, a terminal gets three tries and a pipe one: another try would take
/// the next line of stdin as the passphrase. The proof about the policy comes from the chain loaded
/// here, BEFORE the daemon is stopped; the writing core checks it again against the chain it writes
/// into. `Err(1)` is a failure that is reported.
fn unlock_provider_change(
    home: &crate::cli_util::RootedHome<'_>,
    policy_json: &str,
    audit_path: &Path,
    is_tty: bool,
) -> Result<UnlockedChange, i32> {
    let max_attempts: u8 = if is_tty { 3 } else { 1 };
    let mut attempt: u8 = 0;
    loop {
        attempt = attempt.saturating_add(1);
        let passphrase = match crate::secret_store::read_passphrase() {
            Ok(p) => p,
            // `SECRET_STORE_SPEC` §9.3: a passphrase that breaks a rule can be tried again, like
            // one that does not open the hull below.
            Err(e @ crate::secret_store::SecretStoreError::PassphraseRejected(_)) => {
                let code = report_error(&e.to_string());
                if attempt == max_attempts {
                    return Err(code);
                }
                continue;
            }
            Err(e) => return Err(report_error(&e.to_string())),
        };
        let opened = home.root_file().open(&passphrase);
        drop(passphrase);
        let root = match opened {
            Ok(root) => root,
            Err(crate::key_root::OpenError::DoesNotOpen) => {
                let code = report_error(crate::cli_util::PASSPHRASE_DOES_NOT_OPEN);
                if attempt == max_attempts {
                    return Err(code);
                }
                continue;
            }
            Err(crate::key_root::OpenError::Failed(e)) => {
                return Err(report_error(&format!("key derivation: {e}")))
            }
        };
        let hmac_key = root
            .audit_hmac()
            .map_err(|e| report_error(&format!("key derivation: {e}")))?;
        let chain = load_chain_briefly(audit_path, &hmac_key)?;
        return match crate::cli_util::verify_policy_anchor(policy_json, &chain) {
            Ok(source) => Ok(UnlockedChange {
                root,
                reload: ChainReload {
                    hmac_key,
                    named: chain.named_line(),
                },
                source,
                no_connection: pin::refused_by_kill_switch(&chain),
            }),
            Err(e) => {
                report_error(&e.to_string());
                diag!("hint:  run 'gateway policy confirm' first");
                Err(1)
            }
        };
    }
}

/// Loads the chain under an audit lock that ends here and checks it with `hmac_key`. The daemon can
/// still run and save under that lock, so it waits a while for it (`AuditLock::acquire_soon`). The
/// key comes from the opened hull, so every error of the chain, also one of the HMAC at the first
/// record, is a change of the chain and no wrong passphrase. `Err(1)` is a failure that is reported.
fn load_chain_briefly(
    audit_path: &Path,
    hmac_key: &[u8; 32],
) -> Result<crate::audit::KeyedChain, i32> {
    let mut lock = crate::audit::AuditLock::acquire_soon(audit_path).map_err(|e| {
        let code = report_error(&e.to_string());
        crate::cli::report_lock_remedy(&e);
        code
    })?;
    lock.load(hmac_key)
        .map(crate::audit::LockedChain::into_chain)
        .map_err(|e| {
            diag!(
                "error: audit: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            crate::cli::report_chain_remedy(&e);
            1
        })
}

/// The key of the secret store from the master key `root`, which is dropped here; `Err(1)` is a
/// failure that is reported.
fn store_key_of(root: crate::key_root::RootKey) -> Result<crate::key_root::StoreKey, i32> {
    root.store_key().map_err(|e| {
        diag!(
            "error: key derivation: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        1
    })
}

// -- The network without destinations --

/// The timeouts that `add` enters in a policy without its own.
const ADD_TRANSPORT: crate::policy_schema::Transport = crate::policy_schema::Transport {
    connect_timeout_ms: 5000,
    read_timeout_ms: 30000,
};

/// The last destination is gone: the policy goes offline and loses the timeouts that `add` entered;
/// own values stay.
fn network_without_targets(network: &mut crate::policy_schema::Network) {
    network.offline_mode = true;
    let from_add = network.transport.as_ref().is_some_and(|t| {
        t.connect_timeout_ms == ADD_TRANSPORT.connect_timeout_ms
            && t.read_timeout_ms == ADD_TRANSPORT.read_timeout_ms
    });
    if from_add {
        network.transport = None;
    }
}

// -- The commands of the door --

#[path = "cli_door.rs"]
pub(crate) mod door;

// -- The settings of the policy file --

#[path = "cli_rules.rs"]
pub(crate) mod rules;

// -- Tests --

#[cfg(test)]
#[path = "cli_provider_tests.rs"]
mod tests;
