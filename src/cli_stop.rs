//! Stopping and reloading the running daemon through its socket: `gateway stop` and
//! `gateway reload` with their deadlines and the verdict about the answer; and its PID file with
//! the lock that tells the start and the commands whether it lives. A child module of
//! `cli_provider`; the stop before a write is there (`stop_running_daemon`).

use super::*;
use crate::cli_util::{read_pid_file, PID_FILE};

/// Waits until the probe says that the process is gone (`true`) or the deadline has passed while it
/// still lived (`false`). At `now == deadline` it goes on; only `now > deadline` ends it (cell
/// `wait_until_gone_deadline_boundary_exact_runs_over_breaks`).
///
/// Pure: probe, clock and tick are handed in, so a cell needs no real process.
pub(super) fn wait_until_gone(
    mut alive: impl FnMut() -> bool,
    mut now: impl FnMut() -> std::time::Instant,
    deadline: std::time::Instant,
    mut tick: impl FnMut(),
) -> bool {
    while alive() {
        if now() > deadline {
            return false;
        }
        tick();
    }
    true
}

/// The verdict about the answer of the daemon to `gateway.shutdown`, total over its field `status`
/// (`proxy_schema.rs::ProxyResponse`). Only `ok` is a promise, and only after it may the end of the
/// process be awaited. `denied` and every other form end AT ONCE with the detail of the daemon; if
/// one of them went on to the wait, it would end after 35 s with the message about the wait and not
/// with the cause.
///
/// Every form except `ok` and `denied` also names the PID and the remedy ([`stop_anyway_hint`]),
/// since the daemon has not promised to stop. `denied` does not: the daemon refuses the UID of the
/// client (I-14), and without CAP_KILL the kernel refuses a signal of this UID to it as well
/// (kill(2)).
pub(super) fn shutdown_response_verdict(resp: &serde_json::Value, pid: i32) -> Result<(), String> {
    let detail = resp
        .get("detail")
        .and_then(|d| d.as_str())
        .unwrap_or("unknown");
    match resp.get("status").and_then(|s| s.as_str()) {
        Some("ok") => Ok(()),
        Some("denied") => Err(format!("daemon denied shutdown: {detail}")),
        _ => Err(format!(
            "daemon error on shutdown: {detail} (daemon {})",
            stop_anyway_hint(pid)
        )),
    }
}

/// The deadlines of a stop in whole seconds, as the message names them. A deadline of zero cannot
/// be written; with one every stop would fail before it reads or waits.
pub(super) struct StopDeadlines {
    /// For the whole answer to `gateway.shutdown`.
    pub(super) answer_secs: std::num::NonZeroU64,
    /// For the end of the process after `ok`.
    pub(super) exit_secs: std::num::NonZeroU64,
}

/// The deadlines of the program. The one for the end is above `proxy.rs::DRAIN_TIMEOUT`, since the
/// daemon lets running connections finish before it saves for the last time and ends; the check
/// below makes sure of that while building.
pub(super) const STOP_DEADLINES: StopDeadlines = StopDeadlines {
    answer_secs: std::num::NonZeroU64::new(10).expect("non-zero"),
    exit_secs: std::num::NonZeroU64::new(35).expect("non-zero"),
};

const _: () = assert!(STOP_DEADLINES.exit_secs.get() > crate::proxy::DRAIN_TIMEOUT.as_secs());

/// Stops the RUNNING daemon (`gateway.shutdown`) and waits for the REAL end of its process. The
/// command line stops it only this way: [`stop_running_daemon`] for the commands that write, and
/// [`cmd_stop`]. ⛔ Do NOT write it a second time, or the two drift apart.
///
/// What it waits for comes from the KERNEL and not from a file or a guessed time: the PID of the
/// daemon comes with SO_PEERCRED from the stream that is open for the stop anyway
/// (`listener.rs::peer_pid`; the credentials are the ones at listen(2), and the daemon does not
/// fork). A PID file that is deleted or forged can neither prevent the wait nor point it at another
/// process.
/// After `ok` the real UID of the daemon is the one of the client
/// (`proxy.rs::authorize_daemon_uid`), so `kill(pid, 0)` fails only with ESRCH (no process) or
/// EPERM (a process of another UID that got the PID again, so not the daemon). Then the daemon has
/// ended, and the kernel has released all its locks. Whether its last save of the audit chain
/// succeeded (GATEWAY_STOPPED, `cli_boot_run.rs::boot_rt2_serve`) is in the chain.
///
/// LIMITS of the probe; both end in "did not stop" and never in a false "stopped":
/// - A zombie counts as alive for `kill(pid, 0)` until the parent of the daemon (the shell of the
///   operator or init) reaps it; a cell with a daemon as its own child needs a thread that does so.
/// - So does a PID that a process of the same UID gets again within the deadline.
pub(super) fn shutdown_running_daemon(
    home: crate::cli_util::AbsolutePath<'_>,
    deadlines: StopDeadlines,
) -> Result<(), String> {
    // This knows both places of the socket (I-16); a path written out here would not find a
    // hardened daemon.
    shutdown_connected_daemon(crate::cli_util::connect_running_daemon(home)?, deadlines)
}

/// The stop over the connected `stream`, see [`shutdown_running_daemon`]. Every failure after the
/// request is sent names the PID and the remedy, except `denied`
/// ([`shutdown_response_verdict`]).
pub(super) fn shutdown_connected_daemon(
    mut stream: std::os::unix::net::UnixStream,
    deadlines: StopDeadlines,
) -> Result<(), String> {
    // Asked BEFORE the request is sent; after that the other side can be gone.
    let pid = crate::listener::peer_pid(&stream)
        .map_err(|e| format!("cannot determine daemon pid: {e}"))?;

    crate::wire::send_request(&mut stream, br#"{"action":"gateway.shutdown"}"#)
        .map_err(|e| format!("shutdown send: {e}"))?;
    // The `status` in the JSON decides; the HTTP status is not used here.
    let answer = std::time::Duration::from_secs(deadlines.answer_secs.get());
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets answer (STOP_DEADLINES, 10 s), never the daemon"
    )]
    let answer_deadline = std::time::Instant::now() + answer;
    let (_http_status, resp_bytes) = crate::wire::read_response(&stream, answer_deadline)
        .map_err(|e| format!("shutdown response: {e} (daemon {})", stop_anyway_hint(pid)))?;
    let resp: serde_json::Value = serde_json::from_slice(&resp_bytes).map_err(|e| {
        format!(
            "invalid shutdown response: {e} (daemon {})",
            stop_anyway_hint(pid)
        )
    })?;
    shutdown_response_verdict(&resp, pid)?;

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets exit_secs (STOP_DEADLINES, 35 s), never the daemon"
    )]
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(deadlines.exit_secs.get());
    let gone = wait_until_gone(
        // `pid` comes from SO_PEERCRED and is above 0 (`peer_pid`).
        || own_process_lives(pid),
        std::time::Instant::now,
        deadline,
        || std::thread::sleep(std::time::Duration::from_millis(100)),
    );
    if !gone {
        return Err(format!(
            "daemon did not stop within {}s ({})",
            deadlines.exit_secs,
            stop_anyway_hint(pid)
        ));
    }
    Ok(())
}

/// What the operator can do if the daemon does not promise the stop or does not carry it out:
/// SIGTERM to the PID from the kernel, an orderly stop like `gateway.shutdown` (I-14, reason
/// `SIGNAL`). One line of plain ASCII, since the message goes through `sanitize_cli_echo`.
fn stop_anyway_hint(pid: i32) -> String {
    format!("pid {pid}; to stop it anyway: kill -TERM {pid}")
}

/// The verdict about the answer of the daemon to `gateway.reload`, total over its field `status`
/// like [`shutdown_response_verdict`].
///
/// ⛔ The outcome is in `body.reload` (`ProxyResponse::Ok`) and not at the top. If it is MISSING,
/// the answer breaks the protocol and is NO success: the operator would believe the rule is in
/// force.
pub(super) fn reload_response_verdict(resp: &serde_json::Value) -> Result<String, String> {
    let detail = resp
        .get("detail")
        .and_then(|d| d.as_str())
        .unwrap_or("unknown");
    match resp.get("status").and_then(|s| s.as_str()) {
        Some("ok") => resp
            .get("body")
            .and_then(|b| b.get("reload"))
            .and_then(|r| r.as_str())
            .map(std::string::ToString::to_string)
            .ok_or_else(|| "daemon returned ok without a reload outcome".to_string()),
        Some("denied") => Err(format!("daemon denied reload: {detail}")),
        _ => Err(format!("daemon error on reload: {detail}")),
    }
}

/// Lets the RUNNING daemon load its policy again (`gateway.reload`). The daemon goes on, so there
/// is nothing to wait for: the answer IS the result.
pub(super) fn reload_running_daemon(
    home: crate::cli_util::AbsolutePath<'_>,
) -> Result<String, String> {
    // This knows both places of the socket (I-16).
    reload_connected_daemon(
        crate::cli_util::connect_running_daemon(home)?,
        std::time::Duration::from_secs(10),
    )
}

/// The reload over the connected `stream`; the whole answer has to arrive within `answer`.
pub(super) fn reload_connected_daemon(
    mut stream: std::os::unix::net::UnixStream,
    answer: std::time::Duration,
) -> Result<String, String> {
    // The request is always the same, so a literal needs no serializing and has no error case.
    let payload = br#"{"action":"gateway.reload"}"#;
    crate::wire::send_request(&mut stream, payload).map_err(|e| format!("reload send: {e}"))?;
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the caller sets answer (10 s), never the daemon"
    )]
    let answer_deadline = std::time::Instant::now() + answer;
    let (_http_status, resp_bytes) = crate::wire::read_response(&stream, answer_deadline)
        .map_err(|e| format!("reload response: {e}"))?;
    let resp: serde_json::Value =
        serde_json::from_slice(&resp_bytes).map_err(|e| format!("invalid reload response: {e}"))?;
    reload_response_verdict(&resp)
}

/// The remedy for the refusal `refusal` of [`reload_response_verdict`], if a confirmation mends it:
/// the daemon refuses a policy that is not the one confirmed last, or that has no anchor, with these
/// beginnings (`cli_util_policy_anchor.rs::PolicyActivationError`). Every other refusal has another
/// cause.
pub(super) fn confirm_hint(refusal: &str) -> Option<&'static str> {
    const UNCONFIRMED: [&str; 2] = [
        "policy does not match the last confirmed one ",
        "no policy anchor in the audit chain ",
    ];
    let detail = refusal.strip_prefix("daemon denied reload: ")?;
    UNCONFIRMED
        .iter()
        .any(|beginning| detail.starts_with(beginning))
        .then_some("hint:  run 'gateway policy confirm' first")
}

/// `gateway reload` loads the confirmed policy while the gateway runs. It needs NO passphrase: the
/// daemon authorizes by the UID from the kernel, and WHICH policy counts is decided only by the
/// anchor in the audit chain.
///
/// Without a daemon that answers it is exit 1 ([`report_unreachable_daemon`]).
pub(crate) fn cmd_reload(home: crate::cli_util::AbsolutePath<'_>) -> i32 {
    if !crate::cli_util::is_daemon_running(home) {
        report_unreachable_daemon(home.as_path(), ", then start again");
        return 1;
    }
    match reload_running_daemon(home) {
        Ok(outcome) if outcome == "activated" => {
            out!("policy reloaded — the new rules are in effect.");
            0
        }
        Ok(outcome) if outcome == "unchanged" => {
            out!("policy unchanged — nothing to reload.");
            0
        }
        // An unknown outcome breaks the protocol and is no success.
        Ok(other) => {
            diag!(
                "error: unexpected reload outcome: {}",
                crate::sanitize::sanitize_cli_echo(&other)
            );
            1
        }
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            if let Some(hint) = confirm_hint(&e) {
                diag!("{hint}");
            }
            1
        }
    }
}

/// `gateway stop` ends the running daemon in the same way as the commands do before they write
/// ([`shutdown_running_daemon`], I-14). It needs NO passphrase, no terminal and no confirmation:
/// the daemon authorizes by the UID from the kernel, and this UID could send it a SIGTERM anyway.
///
/// Without a daemon that answers it is exit 1 ([`report_unreachable_daemon`]).
pub(crate) fn cmd_stop(home: crate::cli_util::AbsolutePath<'_>) -> i32 {
    if !crate::cli_util::is_daemon_running(home) {
        report_unreachable_daemon(home.as_path(), "");
        return 1;
    }
    if let Err(e) = shutdown_running_daemon(home, STOP_DEADLINES) {
        diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
        return 1;
    }
    out!("daemon stopped.");
    0
}

/// The PID file of the running daemon with the lock on it, held until it ends. The kernel releases
/// the lock with the process, after a crash too, so only the lock says whether it lives
/// ([`daemon_of_pid_file`]). The number does not: after its end another process or thread can get
/// it.
pub(crate) struct HeldPidFile {
    _file: std::fs::File,
}

/// Writes the PID file in `dir` and takes its lock. It is an `Err` if the file is there already
/// (`cli_util.rs::create_file_0600`) or cannot be written or locked. The caller holds
/// `gateway.lock`: the start and the commands that stop the daemon look only under it, so never
/// between the write and the lock. Every other command looks without it and holds the file shared
/// for a moment; so the daemon waits for the lock and does not fail.
pub(crate) fn write_pid_file(dir: &Path) -> Result<HeldPidFile, String> {
    let pid = std::process::id();
    let epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("system clock error: {e}"))?
        .as_secs();
    let content = format!("{pid} {epoch_secs}\n");
    let file = crate::cli_util::create_file_0600(&dir.join(PID_FILE), content.as_bytes())?;
    file.lock().map_err(|e| format!("lock: {e}"))?;
    Ok(HeldPidFile { _file: file })
}

/// The daemon that wrote the PID file, with what can be read in it.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum DaemonOfPidFile {
    /// It lives: the lock on the file is held. Its number.
    Runs(Option<u32>),
    /// It is gone, or the file is missing. Its number and the time it started.
    Gone(Option<(u32, u64)>),
}

/// Whether the daemon lives that wrote the PID file in `dir`: only by the lock on it
/// ([`HeldPidFile`]), never by the number in it. If the file opens and the lock cannot be taken,
/// the daemon counts as alive; if the file does not open, as gone, and the start then removes it or
/// says why it cannot. The probe takes the lock shared, so two of them do not stop each other.
pub(crate) fn daemon_of_pid_file(dir: &Path) -> DaemonOfPidFile {
    let said = read_pid_file(dir).ok();
    let held = crate::cli_util::open_bounded(&dir.join(PID_FILE), u64::MAX)
        .is_ok_and(|file| file.try_lock_shared().is_err());
    if held {
        DaemonOfPidFile::Runs(said.map(|(pid, _)| pid))
    } else {
        DaemonOfPidFile::Gone(said)
    }
}

/// Whether the daemon of the home lives: it accepts at the socket, or it holds the lock on its PID
/// file, even without a socket.
pub(crate) fn daemon_lives(home: crate::cli_util::AbsolutePath<'_>) -> bool {
    crate::cli_util::is_daemon_running(home)
        || matches!(daemon_of_pid_file(home.as_path()), DaemonOfPidFile::Runs(_))
}

/// Reports that the daemon of the home runs and does not answer: its number `pid`, if known, how to
/// end it, and with `after` at the end of the hint what to do then.
pub(crate) fn report_silent_daemon(pid: Option<u32>, after: &str) {
    let (who, how) = match pid {
        Some(pid) => (
            format!(" (process {pid})"),
            format!("end it with 'kill -TERM {pid}'"),
        ),
        None => (String::new(), "end its 'gateway start' process".to_owned()),
    };
    diag!("error: the gateway of this home is still running{who} but does not answer");
    diag!("hint:  {how}{after}");
}

/// Why `stop` and `reload` reach no daemon in the home `dir`: it runs and does not answer
/// ([`report_silent_daemon`], with `after`), or none runs.
fn report_unreachable_daemon(dir: &Path, after: &str) {
    match daemon_of_pid_file(dir) {
        DaemonOfPidFile::Runs(pid) => report_silent_daemon(pid, after),
        DaemonOfPidFile::Gone(_) => diag!("error: no running daemon (socket not reachable)"),
    }
}

/// Whether there is a process `pid` that this account may send a signal to (`kill(pid, 0)`,
/// kill(2)): a process of another account does not count, a zombie does. A `pid` of 0 or below is
/// no single process (0 is the own process group, -1 every process within reach, a lower value the
/// group -`pid`) and is `false` without asking the kernel. This is only for the wait for the end of
/// a daemon that the socket has just named; whether one still lives after a crash is for
/// [`daemon_of_pid_file`].
#[expect(unsafe_code, reason = "std has no way to send kill(2) to any process")]
pub(super) fn own_process_lives(pid: i32) -> bool {
    // SAFETY: kill(2) with signal 0 sends nothing and only checks existence and permission;
    // `pid > 0` allows only a single process.
    pid > 0 && unsafe { libc::kill(pid, 0) } == 0
}
