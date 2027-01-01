//! The run of the daemon: bind, setup and start report (RT1), accepting until the stop, and the end
//! of the run in the chain (RT2).
//!
//! A child module of `cli` (`mod boot_run`), whose private items it sees through `use super::*`;
//! `pub(super)` marks what `cli`, its other children or its cells need.

use super::*;

/// Finds the path and the mode of the socket from `config.socket_group`: without a group the socket
/// is in the home (simple), with a group it is 0660 in the directory next to the home with 0750
/// (hardened). The GID is resolved ONCE and carried along. Every failure saves the chain of the
/// start first. The messages go to `report` (stderr in the program).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn resolve_bind_target(
    home: crate::cli_util::AbsolutePath<'_>,
    config: &crate::config::GatewayConfig,
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> Result<
    (
        crate::cli_util::SocketPath,
        crate::listener::SocketHardening,
    ),
    i32,
> {
    let Some(group) = config.socket_group.as_deref() else {
        return Ok((
            crate::cli_util::SocketPath::simple(home),
            crate::listener::SocketHardening::Simple,
        ));
    };
    hardened_bind_target(home, group).map_err(|cause| {
        report(&format!("error: {cause}"));
        save_boot_chain_before_exit(audit, audit_path, report)
    })
}

/// The path and the mode of the socket in the hardened mode, with its directory created; `Err` is
/// the cause, sanitized.
fn hardened_bind_target(
    home: crate::cli_util::AbsolutePath<'_>,
    group: &str,
) -> Result<
    (
        crate::cli_util::SocketPath,
        crate::listener::SocketHardening,
    ),
    String,
> {
    let echo = |e: &dyn std::fmt::Display| crate::sanitize::sanitize_cli_echo(&e.to_string());
    let gid = crate::listener::resolve_group_gid(group)
        .map_err(|e| format!("socket_group: {}", echo(&e)))?;
    let socket = crate::cli_util::SocketPath::hardened(home)
        .ok_or("hardened socket dir not derivable from the home path (the path has no name)")?;
    crate::listener::ensure_hardened_socket_dir(socket.dir().as_path(), gid)
        .map_err(|e| format!("socket dir: {}", echo(&e)))?;
    Ok((socket, crate::listener::SocketHardening::Hardened { gid }))
}

/// Saves the chain of the start before a failure ends it, as long as the chain is not in the
/// `ProxyState` yet. This is best effort: an error goes to `report` and changes nothing else.
/// Returns the exit code 1.
fn save_boot_chain_before_exit(
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> i32 {
    if let Err(e) = persist_boot_audit(audit, audit_path) {
        report(&format!(
            "CRITICAL: error exit: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    1
}

/// What helps if the rules `policy` deny a bind to `subject_id`: to put the own account in the place
/// of another one that they are for, and otherwise to correct them. `None` for every other error,
/// whose text says it itself.
pub(super) fn denied_remedy(
    policy: &crate::policy_schema::Policy,
    subject_id: &str,
    error: &crate::listener::ListenerError,
) -> Option<String> {
    use crate::listener::ListenerError as E;
    match error {
        E::Denied(_) => Some(
            crate::cli::other_account_remedy(policy, subject_id)
                .unwrap_or_else(|| crate::cli::CORRECT_POLICY_HINT.to_owned()),
        ),
        E::PermissionDenied(_) | E::IoError(_) | E::PortInUse(_) | E::Audit(_) => None,
    }
}

/// Binds a listener, the socket or the door (`bind` goes through the decision), and saves the
/// records of the bind (POLICY_ALLOW, BIND_INTENT, BIND_RESULT) BEFORE the PID file and "ready"
/// show that the service runs; otherwise a crash before the first request would leave no trace of
/// the bind.
///
/// If the save fails, the listener is dropped on return: the socket file is removed
/// (`listener.rs::BoundListener::drop`), or the door closes. The messages go to `report` (stderr in
/// the program); `label` names the listener in the message of a bind that failed
/// (`error: <label>: …`), and `remedy` gives what helps for the subject and the error, right below
/// it.
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn bind_and_persist<T>(
    label: &str,
    bind: impl FnOnce(
        &str,
        &mut dyn crate::audit::AuditSink,
    ) -> Result<T, crate::listener::ListenerError>,
    remedy: &dyn Fn(&str, &crate::listener::ListenerError) -> Option<String>,
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> Result<T, i32> {
    // This assumes that the program is not installed setuid; then getuid would differ from geteuid,
    // and the record would have to name the effective UID.
    let subject_id = crate::cli_provider::operator_id();
    let bound = bind(&subject_id, audit).map_err(|e| {
        report(&format!(
            "error: {label}: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        if let Some(remedy) = remedy(&subject_id, &e) {
            report(&format!("hint:  {remedy}"));
        }
        // The start ends AFTER I11: GATEWAY_STARTED is saved, and NO GATEWAY_STOPPED follows. The
        // next start calls that a crash, which is wrong on purpose, since it errs on the safe side
        // (I-14).
        save_boot_chain_before_exit(audit, audit_path, report)
    })?;
    if let Err(e) = persist_boot_audit(audit, audit_path) {
        report(&format!(
            "error: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        return Err(1);
    }
    Ok(bound)
}

/// Builds the reloader of the kill switch from the verifying key and the state `ks`, both from I6,
/// and from the last number of the kill switch in the chain. ⛔ It does NOT read the files a second
/// time: if they disappeared in between, the daemon would silently go on without the live reload.
/// The messages go to `report` (stderr in the program).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn build_ks_reloader(
    dir: &Path,
    ks_public_key: ed25519_dalek::VerifyingKey,
    ks: &KillSwitch,
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> Result<crate::proxy::KillSwitchReloader, i32> {
    let last_ks_seq = crate::kill_switch::last_kill_switch_seq(audit).map_err(|e| {
        report(&format!(
            "error: kill-switch seq from audit (reloader): {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        save_boot_chain_before_exit(audit, audit_path, report)
    })?;
    Ok(crate::proxy::KillSwitchReloader::new(
        dir.join(KILL_SWITCH_FILE),
        dir.join(KILL_SWITCH_SIG_FILE),
        ks_public_key,
        last_ks_seq,
        ks.is_active(),
    ))
}

/// Arms the abort note for this run (`abort.rs::arm`). It is bound to the `GATEWAY_STARTED` saved
/// in I11, which is the unfinished run of the chain; the note of an earlier run is removed.
///
/// If the chain does not name this run or the earlier note cannot be removed, the start ends. There
/// is nothing to save then, since no record was added after the save in I11. The message goes to
/// `report` (stderr in the program).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn arm_abort_note_fail_closed(
    dir: &Path,
    audit: &KeyedChain,
    report: &mut dyn FnMut(&str),
) -> Result<(), i32> {
    let Some(run) = audit.unfinished_run().ok().flatten() else {
        report("error: abort note: the audit trail does not name the run of this start");
        return Err(1);
    };
    crate::abort::arm(dir, run).map_err(|e| {
        report(&format!(
            "error: cannot remove {}: {}",
            crate::abort::NOTE_FILE,
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        1
    })
}

/// Writes and locks the PID file, fail-closed; `Ok` is the lock ([`HeldPidFile`]), which the daemon
/// holds until its end. If that fails, the chain is saved (`save_chain_before_exit`) and the start
/// ends.
///
/// Without the file no command would notice a daemon whose socket cannot be reached, and the next
/// start would not know the PID and the start time (`boot_i1_state_dir_and_forensics`). The
/// messages go to `report` (stderr in the program).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn write_pid_file_fail_closed(
    dir: &Path,
    state: &crate::proxy::ProxyState,
    report: &mut dyn FnMut(&str),
) -> Result<HeldPidFile, i32> {
    // RT1: O_EXCL, so a file that is there already ends the start.
    write_pid_file(dir).map_err(|e| {
        report(&format!(
            "error: pid file: {}",
            crate::sanitize::sanitize_cli_echo(&e)
        ));
        save_chain_before_exit(state, report);
        1
    })
}

/// Saves the chain in the `ProxyState` to its audit file (`ProxyState::audit_path`) before the
/// start ends because of something after the state was built (PID file, thread of the door). This
/// is best effort: an error of the lock or of the save goes to `report` (stderr in the program) and
/// changes nothing else.
pub(super) fn save_chain_before_exit(
    state: &crate::proxy::ProxyState,
    report: &mut dyn FnMut(&str),
) {
    // The ORDER of the locks: the mutex BEFORE the flock (I-41). Before the accept loop nobody
    // competes for them, but there is only ONE order in the whole process.
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    // Best effort: an error of the lock does not stop the save, which then runs without the lock of
    // the file, but it is reported.
    let saved = 'save: {
        let lock_error = match audit.lock_blocking(&state.audit_path) {
            Ok(mut held) => break 'save held.merge_and_save(&state.audit_path),
            Err(e) => e,
        };
        report(&format!(
            "warning: audit lock failed (continuing best-effort): {}",
            crate::sanitize::sanitize_cli_echo(&lock_error.to_string())
        ));
        audit.merge_and_save_without_lock(&state.audit_path)
    };
    if let Err(ae) = saved {
        report(&format!(
            "CRITICAL: error exit: {}",
            crate::sanitize::sanitize_cli_echo(&ae.to_string())
        ));
    }
}

/// Starts the thread that accepts at the door, fail-closed. If it does not start, the door is
/// dropped with it, the chain is saved (`save_chain_before_exit`), the PID file is removed (a
/// warning if that fails), and the start ends.
///
/// `start` is `door::DoorRun::start` in the program; the messages go to `report` (stderr in the
/// program).
///
/// `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn start_door_fail_closed(
    dir: &Path,
    listener: crate::listener::DoorListener,
    state: &std::sync::Arc<crate::proxy::ProxyState>,
    start: impl FnOnce(
        crate::listener::DoorListener,
        std::sync::Arc<crate::proxy::ProxyState>,
    ) -> std::io::Result<crate::door::DoorRun>,
    report: &mut dyn FnMut(&str),
) -> Result<crate::door::DoorRun, i32> {
    start(listener, std::sync::Arc::clone(state)).map_err(|e| {
        report(&format!(
            "error: door thread: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        save_chain_before_exit(state, report);
        if let Err(e) = remove_pid_file(dir) {
            report(&format!(
                "warning: cannot remove the pid file: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
        }
        1
    })
}

/// Starts the output of the running daemon, fail-closed. If its thread for writing does not start,
/// the chain of the start is saved and the start ends; without it every thread of the daemon that
/// prints would wait for the reader.
///
/// `start` is `report::DaemonOutput::start` in the program; the messages go to `report` (stderr in
/// the program). `Err(code)` is the exit code, which the caller returns unchanged.
pub(super) fn start_output_fail_closed(
    start: impl FnOnce() -> std::io::Result<std::sync::Arc<crate::report::DaemonOutput>>,
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> Result<std::sync::Arc<crate::report::DaemonOutput>, i32> {
    start().map_err(|e| {
        report(&format!(
            "error: output thread: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
        save_boot_chain_before_exit(audit, audit_path, report)
    })
}

/// RT1 sets up the run: it takes the values for the report, arms the abort note
/// (`arm_abort_note_fail_closed`), finds the path of the socket and binds (the socket, then the
/// door if `door_port` is set) with the records of the binds saved. Then it builds the reloader of
/// the kill switch, the output of the daemon and the `ProxyState`, writes the PID file, starts the
/// thread of the door, switches the chain to the output of the daemon and sends the start report.
///
/// `start_door` starts the thread of the door with the rule for the account of the other side,
/// which follows from the mode of the socket (`door::DoorAccounts::of`); in the program it is
/// `door::DoorRun::start`. `start_output` starts the output of the daemon; in the program it is
/// `report::DaemonOutput::start`.
///
/// ⛔ The order in this phase is a promise:
/// - The door comes AFTER the socket; if the door fails, the socket is dropped too.
/// - The memory of the keys is locked AFTER the state is built: the signing key at its final
///   address, then the key of the chain.
/// - The PID file comes AFTER the bind, and the thread of the door AFTER the PID file.
/// - The chain writes into the output of the daemon only AFTER the last point at which the start
///   can fail, so the lines of a failure go out directly and in order.
/// - The start report comes last: "ready" tells of a state that is reached.
///
/// `_gateway_lock` holds `gateway.lock` until this returns, over every failure: a command that
/// takes it, or a second start, checks for this start only when it is up or has failed. RT2 serves
/// without it.
///
/// `Ok` is what is set up ([`Established`]); `Err(code)` is the exit code, which the caller returns
/// unchanged.
#[expect(
    clippy::too_many_arguments,
    reason = "takes the values of the start phases before it, each with a type of its own"
)]
pub(super) fn boot_rt1_runtime(
    home: crate::cli_util::AbsolutePath<'_>,
    checked: crate::cli_util::ConsistentConfigPolicy,
    ks: KillSwitch,
    ks_signing: ed25519_dalek::SigningKey,
    key_root: crate::key_root::RootFile,
    ks_public_key: ed25519_dalek::VerifyingKey,
    store_key: crate::key_root::StoreKey,
    mut audit: KeyedChain,
    audit_path: PathBuf,
    shutdown: &std::sync::Arc<crate::proxy::ShutdownFlag>,
    mlock_ok: bool,
    integrity_status: &SelfIntegrity,
    _gateway_lock: crate::cli_provider::GatewayLock,
    #[cfg(feature = "mock-connector")] allow_mock: bool,
    start_door: impl FnOnce(
        crate::listener::DoorListener,
        std::sync::Arc<crate::proxy::ProxyState>,
        crate::door::DoorAccounts,
    ) -> std::io::Result<crate::door::DoorRun>,
    start_output: impl FnOnce() -> std::io::Result<std::sync::Arc<crate::report::DaemonOutput>>,
) -> Result<Established, i32> {
    let dir = home.as_path();
    // Config and policy borrow from the proof, which is moved only when the state is built. The
    // values for the report are taken here, since nothing changes the kill switch or the policy
    // until then.
    let config = checked.config();
    let policy = checked.policy();
    let ks_active = ks.is_active();
    let offline = policy.network.offline_mode;
    let policy_hash_short: String = checked.checked_policy().hash().chars().take(16).collect();
    let destinations = destinations_label(
        &policy.network.allowlist,
        offline,
        &tunnel_destination_ids(checked.checked_policy()),
    );

    // Every message of this phase goes directly to stderr, also after the output of the daemon is
    // started, so the lines of a failure stay in the order in which they arose.
    let mut report = |line: &str| diag!("{line}");
    arm_abort_note_fail_closed(dir, &audit, &mut report)?;
    let (socket, hardening) =
        resolve_bind_target(home, config, &mut audit, &audit_path, &mut report)?;
    let (bound, door_listener) = bind_listeners(
        &socket,
        hardening,
        config.door_port,
        &|| crate::decision::GatewayCtx::new(checked.checked_policy(), &ks),
        &mut audit,
        &audit_path,
        &mut report,
    )?;
    // What the binds used, from the same config: `GET /admin/policy` compares the config file with
    // it, and `GET /admin/door` and `POST /admin/door/token` read the port from it.
    let bound_at_start = crate::cli_util::Bound::of(config);
    // AFTER the binds, so the report names what is saved.
    let audit_records = audit.len();

    let ks_reloader = build_ks_reloader(
        dir,
        ks_public_key,
        &ks,
        &mut audit,
        &audit_path,
        &mut report,
    )?;
    let output = start_output_fail_closed(start_output, &mut audit, &audit_path, &mut report)?;

    let state = std::sync::Arc::new(crate::proxy::ProxyState {
        // The proof from I5 as ONE unit: config and policy, with the counters of the capabilities
        // and the hash.
        active: crate::proxy::ActiveSlot::new(crate::proxy::ActivePolicy {
            checked,
            // It starts at 0, and every reload that succeeds raises it.
            generation: 0,
        }),
        kill_switch: ks,
        secret_store: crate::secret_store::FileSecretStore::new(dir),
        // The key of the secret store from I2; this moves only the pointer, so the lock from I2
        // still counts.
        store_key,
        audit: std::sync::Mutex::new(audit),
        audit_path,
        ks_reloader,
        shutdown: std::sync::Arc::clone(shutdown),
        output: crate::report::Sink::Daemon(std::sync::Arc::clone(&output)),
        connections: crate::caller::Connections::default(),
        // The signing key, the root file, the lease of the session and what was bound at the start.
        admin: crate::proxy::AdminState::new(
            dir.to_path_buf(),
            ks_signing,
            key_root,
            bound_at_start,
        ),
        // The rule for mock providers (I3) counts for the reload too.
        #[cfg(feature = "mock-connector")]
        allow_mock,
    });

    lock_key_pages_of(&state);
    let pid_file = write_pid_file_fail_closed(dir, &state, &mut report)?;
    let accounts = crate::door::DoorAccounts::of(hardening, crate::cli_util::process_uid());
    let door_addr = door_listener
        .as_ref()
        .map(crate::listener::DoorListener::addr);
    let door = door_listener
        .map(|listener| {
            start_door_fail_closed(
                dir,
                listener,
                &state,
                |listener, state| start_door(listener, state, accounts),
                &mut report,
            )
        })
        .transpose()?;

    // From here on the start cannot fail any more: the chain writes into the output of the daemon,
    // which first takes over the count of the lines that the direct output has lost so far, BEFORE
    // the report reaches it.
    state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_output(state.output.clone());
    output.add_dropped(crate::report::take_direct_dropped());

    let startup = StartupReport {
        home: dir,
        offline,
        ks_active,
        mlock_ok,
        integrity: integrity_status,
        policy_hash_short: &policy_hash_short,
        audit_records,
        destinations: destinations.as_deref(),
        listening: &socket,
        door: door_addr,
    };
    for line in startup_report_lines(&startup) {
        state.output.notice(format_args!("{line}"));
    }

    Ok(Established {
        pid_file,
        bound,
        state,
        door,
        output,
    })
}

/// Binds the socket and then, if `door_port` is set, the door, each with its records on the disk
/// ([`bind_and_persist`]). If the door fails, the socket is dropped on return and removes its file.
///
/// Each bind is decided at the time of its own step: `ctx` builds the context only in the bind,
/// after the records of the previous one are saved.
fn bind_listeners<'p>(
    socket: &crate::cli_util::SocketPath,
    hardening: crate::listener::SocketHardening,
    door_port: Option<std::num::NonZeroU16>,
    ctx: &dyn Fn() -> crate::decision::GatewayCtx<'p>,
    audit: &mut KeyedChain,
    audit_path: &Path,
    report: &mut dyn FnMut(&str),
) -> Result<
    (
        crate::listener::BoundListener,
        Option<crate::listener::DoorListener>,
    ),
    i32,
> {
    let remedy = |subject_id: &str, error: &crate::listener::ListenerError| {
        denied_remedy(ctx().policy().policy(), subject_id, error)
    };
    let bound = bind_and_persist(
        "bind",
        |subject_id, audit| {
            crate::listener::gateway_bind(subject_id, socket, hardening, &ctx(), audit)
        },
        &remedy,
        audit,
        audit_path,
        report,
    )?;
    let door = door_port
        .map(|port| {
            bind_and_persist(
                "door",
                |subject_id, audit| crate::listener::door_bind(subject_id, port, &ctx(), audit),
                &remedy,
                audit,
                audit_path,
                report,
            )
        })
        .transpose()?;
    Ok((bound, door))
}

/// Locks the pages of the signing key and of the key of the chain against swap (I-45 (b)), for the
/// whole run, as I2 does for the key of the secret store. The signing key is locked at its final
/// address in the `Arc` and never at a copy in between, the key of the chain in the allocation that
/// store, chain and the context of the rotation share (`KeyedChain::lock_key_for_lifetime`). This
/// is best effort: a warning, and the start goes on.
fn lock_key_pages_of(state: &crate::proxy::ProxyState) {
    if !crate::secret_store::mlock_for_lifetime(state.admin.ks_signing.as_bytes()) {
        diag!("warning: mlock unavailable - kill-switch signing key pages may swap to disk");
    }
    let chain_key_locked = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .lock_key_for_lifetime();
    if !chain_key_locked {
        diag!("warning: mlock unavailable - audit chain key pages may swap to disk");
    }
}

/// What RT1 hands over: the lock of the PID file, which `cmd_start` holds until the end, and for
/// RT2 the bound socket, the state, the door if it listens, and the output of the daemon, which RT2
/// closes at the stop.
pub(super) struct Established {
    pub(super) pid_file: HeldPidFile,
    pub(super) bound: crate::listener::BoundListener,
    pub(super) state: std::sync::Arc<crate::proxy::ProxyState>,
    pub(super) door: Option<crate::door::DoorRun>,
    pub(super) output: std::sync::Arc<crate::report::DaemonOutput>,
}

/// The values of the start report: taken when the init is done, and the number of records after the
/// binds (RT1).
pub(super) struct StartupReport<'a> {
    pub(super) home: &'a Path,
    pub(super) offline: bool,
    pub(super) ks_active: bool,
    pub(super) mlock_ok: bool,
    pub(super) integrity: &'a SelfIntegrity,
    pub(super) policy_hash_short: &'a str,
    pub(super) audit_records: usize,
    pub(super) destinations: Option<&'a str>,
    pub(super) listening: &'a crate::cli_util::SocketPath,
    pub(super) door: Option<std::net::SocketAddrV4>,
}

/// The lines of the start report, in fixed words and order: the destinations with how they are
/// secured (for tunnels without a promise about TLS), the door only if it listens, and with an
/// active kill switch an empty line and the warning at the end.
pub(super) fn startup_report_lines(report: &StartupReport<'_>) -> Vec<String> {
    let mode = if report.offline { "offline" } else { "online" };
    let ks_status = if report.ks_active {
        "ACTIVE"
    } else {
        "inactive"
    };
    let mlock_status = if report.mlock_ok {
        "active"
    } else {
        "unavailable"
    };
    let integrity_label = match report.integrity {
        SelfIntegrity::Verified => "verified",
        SelfIntegrity::Skipped => "skipped (no binary.sha256)",
    };
    let listening = format!("unix:{}", sanitize_path_display(report.listening.path()));
    let mut lines = vec![
        format!("gateway v{VERSION} ready"),
        format!("  home:           {}", sanitize_path_display(report.home)),
        format!("  mode:           {mode}"),
        format!("  kill_switch:    {ks_status}"),
        format!("  swap_protect:   {mlock_status}"),
        format!("  self_integrity: {integrity_label}"),
        format!("  policy_hash:    {}", report.policy_hash_short),
        format!("  audit_records:  {}", report.audit_records),
    ];
    if let Some(label) = report.destinations {
        lines.push(format!("  destinations:   {label}"));
    }
    lines.push(format!("  listening:      {listening}"));
    if let Some(addr) = report.door {
        lines.push(format!("  door:           {addr}"));
    }
    if report.ks_active {
        lines.push(String::new());
        lines.push("WARNING: kill-switch is ACTIVE — all requests will be denied".to_string());
    }
    lines
}

/// RT2 serves and ends the run. The accept loop runs until the shutdown. Then RT2 waits until the
/// door, which watches the same flag, has ended and drained its connections (`DoorRun::finish`).
/// Only then `GATEWAY_STOPPED` is appended under mutex and flock, the chain is saved for the last
/// time and the PID file is removed.
///
/// It saves first and reports after that: the lines about the end go out after the last save. At
/// the end RT2 closes the output of the daemon (`output`) and waits at most
/// `report::DAEMON_CLOSE_DEADLINE` until it is written.
///
/// The end is ALWAYS reached: `accept_loop` does not end the process but returns, after a graceful
/// and after a forced shutdown.
///
/// `socket` serves the bound socket until the shutdown and returns its reason and whether its drain
/// was forced (in the program `proxy::accept_loop` with the listener from RT1); `GATEWAY_STOPPED`
/// names that reason.
///
/// Returns the exit code of the daemon, which the caller returns unchanged.
pub(super) fn boot_rt2_serve(
    dir: &Path,
    audit_path: &Path,
    socket: impl FnOnce(
        std::sync::Arc<crate::proxy::ProxyState>,
        std::sync::Arc<crate::proxy::ShutdownFlag>,
    ) -> (crate::proxy::ShutdownReason, crate::proxy::DrainEnd),
    state: std::sync::Arc<crate::proxy::ProxyState>,
    shutdown: std::sync::Arc<crate::proxy::ShutdownFlag>,
    door: Option<crate::door::DoorRun>,
    output: std::sync::Arc<crate::report::DaemonOutput>,
) -> i32 {
    let (reason, mut drained) = socket(state.clone(), shutdown);
    if let Some(door) = door {
        drained = drained.and(door.finish());
    }
    let (code, lines) = close_chain(&state, audit_path, reason, drained);
    for line in &lines {
        state.output.diag(format_args!("{line}"));
    }
    if code == 0 {
        // An error is only a warning, and the stop is still a clean one; the next start handles a
        // file that was left behind (I1).
        if let Err(e) = remove_pid_file(dir) {
            state.output.diag(format_args!(
                "warning: cannot remove the pid file: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
        }
        state.output.notice(format_args!("gateway stopped"));
    }
    output.close(crate::report::DAEMON_CLOSE_DEADLINE);
    code
}

/// Ends the chain of the run: appends `GATEWAY_STOPPED` and saves for the last time, under mutex
/// and flock. Returns the exit code and the lines about it, which go out only when both locks are
/// free.
///
/// Without the record the chain would not tell a clean shutdown from a crash. `reason` is why the
/// accept loop of the socket ended; the first cause wins, and others are in
/// GATEWAY_SHUTDOWN_REQUESTED and GATEWAY_AUDIT_FAILURE.
///
/// ⛔ The ORDER of the locks: the mutex BEFORE the flock (I-41). After a forced drain, threads of
/// handlers can still live and call `persist_audit` (mutex, then flock), and the other order could
/// deadlock. The snapshot of the policy is taken before that and holds its lock only for the clone
/// of the `Arc`.
///
/// Best effort: if the flock fails, the chain is saved without it, and a line says so.
fn close_chain(
    state: &crate::proxy::ProxyState,
    audit_path: &Path,
    reason: crate::proxy::ShutdownReason,
    drained: crate::proxy::DrainEnd,
) -> (i32, Vec<String>) {
    let mut lines = Vec::new();
    let detail = match drained {
        crate::proxy::DrainEnd::Graceful => String::from("graceful shutdown"),
        crate::proxy::DrainEnd::Forced => format!(
            "forced shutdown ({}s drain timeout)",
            crate::proxy::DRAIN_TIMEOUT.as_secs()
        ),
    };
    let active = state.active();
    let policy_hash = active.checked.checked_policy().hash();
    let reason_code = AuditReason::from(reason);
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    let (booked, saved) = 'save: {
        let lock_error = match audit.lock_blocking(audit_path) {
            Ok(mut held) => {
                let booked = book_gateway_stopped(&mut held, policy_hash, reason_code, &detail);
                break 'save (booked, held.merge_and_save(audit_path));
            }
            Err(e) => e,
        };
        lines.push(format!(
            "warning: audit lock failed (continuing best-effort): {}",
            crate::sanitize::sanitize_cli_echo(&lock_error.to_string())
        ));
        let booked = book_gateway_stopped(&mut audit, policy_hash, reason_code, &detail);
        (booked, audit.merge_and_save_without_lock(audit_path))
    };
    if let Err(e) = &booked {
        lines.push(format!(
            "error: cannot append GATEWAY_STOPPED to audit chain: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    if let Err(e) = &saved {
        lines.push(format!(
            "error: final audit save: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        ));
    }
    (i32::from(booked.is_err() || saved.is_err()), lines)
}

/// Appends `GATEWAY_STOPPED` to `audit`. If that fails, the caller saves the records before it all
/// the same, and the exit code shows that something is missing; the next start then records a
/// GATEWAY_CRASH_DETECTED, since the chain has no GATEWAY_STOPPED.
fn book_gateway_stopped(
    audit: &mut KeyedChain,
    policy_hash: &str,
    reason_code: AuditReason,
    detail: &str,
) -> Result<(), crate::audit::AuditError> {
    audit.append(&AuditEvent {
        event_kind: EventKind::GatewayStopped,
        policy_hash,
        subject_id: "system",
        action: "stop",
        decision: AuditDecision::Allow,
        reason_code,
        detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    })
}

/// The text of the line about the destinations in the start report. Each allowlist entry has
/// exactly one class: a destination in `tunnel_ids` is `tunnel`, since the gateway only passes its
/// traffic on and the tool encrypts it (`POLICY_SPEC` §11 »TLS-Grenze«); the others are
/// `IP-pinned+TLS` with IP pins and `DNS+TLS` without.
///
/// Only classes that occur are named, in the order DNS+TLS, IP-pinned+TLS, tunnel: `N (class)` for
/// one, `N (a DNS+TLS, c tunnel)` for several, `0` for none. `None` in offline mode, where there is
/// nothing to show.
pub(super) fn destinations_label(
    allowlist: &[crate::policy_schema::AllowlistEntry],
    offline: bool,
    tunnel_ids: &std::collections::HashSet<&str>,
) -> Option<String> {
    if offline {
        return None;
    }
    let (mut dns, mut pinned, mut tunnel) = (0usize, 0usize, 0usize);
    for entry in allowlist {
        if tunnel_ids.contains(entry.id.as_str()) {
            tunnel = tunnel.saturating_add(1);
        } else if entry.ip_pins.is_empty() {
            dns = dns.saturating_add(1);
        } else {
            pinned = pinned.saturating_add(1);
        }
    }
    let classes: Vec<(usize, &str)> = [
        (dns, "DNS+TLS"),
        (pinned, "IP-pinned+TLS"),
        (tunnel, "tunnel"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .collect();
    let total = allowlist.len();
    Some(match classes.as_slice() {
        [] => "0".into(),
        [(_, class)] => format!("{total} ({class})"),
        _ => {
            let parts: Vec<String> = classes
                .iter()
                .map(|(count, class)| format!("{count} {class}"))
                .collect();
            format!("{total} ({})", parts.join(", "))
        }
    })
}

/// The ids that a capability for `net.tunnel` names, bound to a role or not: the start report
/// promises no check of TLS for them. The class depends on the capability and not on the prefix
/// `tunnel_`, since `net.egress.request` and `net.tunnel` name ids of the same allowlist
/// (`policy_schema.rs::validate_semantic`); an entry that both name is in this set too.
pub(super) fn tunnel_destination_ids(
    policy: &crate::policy_schema::CheckedPolicy,
) -> std::collections::HashSet<&str> {
    policy
        .tunnel_destinations()
        .map(|destination| destination.id())
        .collect()
}
