//! The command line of `gateway`: the entry [`run`], the help, the sources of input and the
//! question to the operator. There is a child module for each task: `command` (grammar and
//! dispatch), `boot`, `boot_chain` and `boot_run` (`gateway start`), `status`, `policy` and
//! `audit`; the other commands are in `cli_*` modules of their own.

use std::path::{Path, PathBuf};

use crate::audit::{
    AuditDecision, AuditEvent, AuditLock, AuditReason, AuditStore, EventKind, KeyedChain,
};
use crate::kill_switch::{self, KillSwitch};

use crate::cli_provider::{daemon_lives, write_pid_file, HeldPidFile};
use crate::cli_util::{
    derive_hmac_key_interactive, is_daemon_running, read_pid_file, remove_pid_file, resolve_home,
    AUDIT_FILE, CONFIG_FILE, KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE, PID_FILE, POLICY_FILE,
    VERSION,
};
use crate::report::{diag, out, prompt};
use crate::sanitize::sanitize_path_display;

#[path = "cli_audit.rs"]
mod audit;
#[path = "cli_boot.rs"]
mod boot;
#[path = "cli_boot_chain.rs"]
mod boot_chain;
#[path = "cli_boot_run.rs"]
mod boot_run;
#[path = "cli_command.rs"]
mod command;
#[path = "cli_policy.rs"]
mod policy;
#[path = "cli_status.rs"]
mod status;

pub(crate) use boot_chain::{chain_fault, report_chain_remedy};
pub(crate) use policy::{
    activation_hint, missing_policy_hint, other_account_remedy, report_unread_policy,
    unread_policy_hint, CORRECT_POLICY_HINT,
};
pub(crate) use status::status_kill_switch;

use audit::{cmd_audit_fingerprint, cmd_audit_reanchor, cmd_audit_rotate, cmd_audit_verify};
use boot::{cmd_start, persist_boot_audit, SelfIntegrity};
use boot_chain::{
    book_root_override, detect_crash_at_boot, load_or_reset_audit, CHAIN_ARCHIVED_REMEDY,
};
use boot_run::{boot_rt1_runtime, boot_rt2_serve, Established};
use command::dispatch_with_io;
#[cfg(test)]
use command::dispatch_with_passphrase;
use policy::{cmd_policy_confirm, cmd_policy_hash, cmd_policy_show, cmd_policy_validate};
use status::cmd_status;

/// The check value of the program, put into the home by the operator; `gateway reset` deletes it.
pub(crate) const BINARY_HASH_FILE: &str = "binary.sha256";

/// Where the passphrase comes from; it is handed in. The `&str` is the text of the prompt: `init`
/// asks TWICE (I-45 (a)), and the two have to be told apart.
///
/// ⛔ Do NOT replace it with a direct read of stdin: the cells that call `dispatch` run inside the
/// test process and share its stdin.
pub(crate) type PassphraseReader =
    fn(
        &str,
    ) -> Result<crate::secret_store::StablePassphrase, crate::secret_store::SecretStoreError>;

/// Where the line with the recovery key comes from; it is handed in for the same reason as
/// [`PassphraseReader`]. The program uses `secret_store::read_secret_line`.
pub(crate) type SecretLineReader =
    fn(&str) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::secret_store::SecretStoreError>;

/// Runs a command and returns the exit code (0 is fine, 1 is an error); `--home` is parsed before
/// the command.
/// - If there is no home, only a command that needs one fails ([`dispatch_with_io`]).
/// - `umask` is the one of the call (`boot.rs::CallerUmask`); only `gateway run` sets it back.
/// - Only this function reads the folder of `~/.bashrc`, `~/.claude` and `~/.config/Code/User` from
///   `HOME` (`cli_util.rs::UserHome`); `bashrc`, `wrapper`, `vscode` and `reset` use it.
pub(crate) fn run(args: &[String], umask: crate::boot::CallerUmask) -> i32 {
    // Parse --home <path> flag (Position 1-2 in args).
    // Syntax: gateway [--home <path>] <subcommand> [subcommand-args...]
    let (dir, effective_args) = match args {
        [program, flag, path, rest @ ..] if flag == "--home" => {
            // Rebuild args without --home <path>: [gateway, subcommand, ...]
            let mut new_args = vec![program.clone()];
            new_args.extend_from_slice(rest);
            (Ok(PathBuf::from(path)), new_args)
        }
        [_, flag] if flag == "--home" => {
            diag!("error: --home requires a path argument");
            return 1;
        }
        _ => (resolve_home(), args.to_vec()),
    };
    // I-36: only here are BOTH sources checked, the argument and the environment. An empty path,
    // only white space, a relative one or a `..` is refused; from here on the home is an
    // `AbsolutePath`.
    let home = match &dir {
        Ok(dir) => crate::cli_util::AbsolutePath::new(dir, "home directory"),
        Err(e) => Err(e.clone()),
    };
    let user_home = crate::cli_util::UserHome::from_value(std::env::var_os("HOME"));
    dispatch_in(&effective_args, home, umask, &user_home)
}

/// The dispatch with an explicit home, or with the reason why there is none, and with the sources
/// of input of the program.
fn dispatch_in(
    args: &[String],
    home: Result<crate::cli_util::AbsolutePath<'_>, String>,
    umask: crate::boot::CallerUmask,
    user_home: &crate::cli_util::UserHome,
) -> i32 {
    dispatch_with_io(
        args,
        home,
        crate::secret_store::read_passphrase_prompted,
        crate::secret_store::read_secret_line,
        umask,
        user_home,
    )
}

/// [`dispatch_in`] for cells inside the process: they start no program, so the umask has no effect;
/// `HOME` points to a place that does not exist.
#[cfg(test)]
fn dispatch(args: &[String], dir: crate::cli_util::AbsolutePath<'_>) -> i32 {
    dispatch_in(
        args,
        Ok(dir),
        crate::boot::CallerUmask::for_test(0o022),
        &crate::cli_util::UserHome::from_value(Some("/nonexistent".into())),
    )
}

fn print_usage() {
    out!("gateway v{VERSION}");
    out!("usage:");
    out!("  gateway init                     Initialize gateway home directory");
    out!("  gateway home restrict            Restrict the gateway home, key_root.bin and audit-archive to the own account");
    out!("  gateway passphrase change [--confirm]  Set a new passphrase (pipe: current, new, new)");
    out!("  gateway passphrase recover [--confirm]  Set a new passphrase with the recovery key (pipe: key, new, new)");
    out!("  gateway recovery-key propose     Show a new recovery key for 'gateway init' or 'gateway recovery-key replace' in a pipe");
    out!("  gateway recovery-key check       Check whether a recovery key opens key_root.bin");
    out!("  gateway recovery-key replace [--confirm]  Replace the recovery key (pipe: passphrase, new key)");
    #[cfg(feature = "mock-connector")]
    out!("  gateway start [--allow-mock]     Boot checks + readiness report");
    #[cfg(not(feature = "mock-connector"))]
    out!("  gateway start                    Boot checks + readiness report");
    out!("  gateway stop                     Stop the running daemon");
    out!("  gateway reload                   Apply the confirmed policy without a restart");
    out!("  gateway status                   Show gateway status");
    out!(
        "  gateway add <provider> [--confirm]  Add provider (anthropic, or any name for guided setup)"
    );
    out!("  gateway remove <provider> [--confirm]  Remove provider");
    out!("  gateway list                     Show providers and configuration");
    out!("  gateway pin <provider> [--replace]  Show the provider's TLS fingerprint and pin it; --replace keeps only this value");
    out!("  gateway door on --port <N> [--keep] [--confirm]  Open the door (HTTP proxy on 127.0.0.1), show its proxy setting once or store it (--keep)");
    out!("  gateway door off [--confirm]     Close the door");
    out!("  gateway door show                Show the door configuration");
    out!("  gateway door new-token [--keep] [--confirm]  Replace the door token, show the proxy setting once or store it (--keep)");
    out!("  gateway door token [--port <N>] [--keep]  Show a new door token and its check value (the GUI or 'gateway door move' sets it); --keep prepares its proxy setting instead of showing it");
    out!("  gateway door move --port <N> [--confirm]  Move the door to port N; reads the check value of 'gateway door token --port <N>' from stdin");
    out!("  gateway door keep                Store the prepared proxy setting if it belongs to the door, drop one that does not");
    out!("  gateway run <program> [<argument>...]  Start a program with the stored proxy setting");
    out!("  gateway bashrc on claude         Add the line to ~/.bashrc that starts claude through the gateway");
    out!("  gateway bashrc off               Remove the lines of this home from ~/.bashrc");
    out!("  gateway bashrc show              Show the programs with a line of this home in ~/.bashrc");
    out!("  gateway wrapper on claude        Start the background processes of claude through the gateway (processWrapper in ~/.claude/settings.json)");
    out!("  gateway wrapper off              Remove the process wrapper of this home from ~/.claude/settings.json");
    out!("  gateway wrapper show             Show whether ~/.claude/settings.json starts claude through this home");
    out!("  gateway vscode on                Start claude in VS Code through the gateway (claudeCode.claudeProcessWrapper in ~/.config/Code/User/settings.json)");
    out!("  gateway vscode off               Remove the process wrapper of this home from ~/.config/Code/User/settings.json");
    out!("  gateway vscode show              Show whether ~/.config/Code/User/settings.json starts claude through this home");
    out!("  gateway tunnel allow <host>:<port> [--confirm]  Let tools reach this target through the door");
    out!("  gateway tunnel remove <host>:<port> [--confirm]  Remove a target of the door");
    out!("  gateway tunnel list              Show the targets of the door");
    out!("  gateway audit verify [--with-archives [--archive-dir <path>]]  Verify audit hash chain (cross-archive full chain)");
    out!("  gateway audit fingerprint [--json]  Export forensic chain fingerprint");
    out!("  gateway audit rotate [--archive-dir <path>]  Archive audit chain, keep continuity");
    out!("  gateway audit reanchor [--confirm]  Re-anchor the audit chain after a chain reset");
    out!("  gateway policy hash <file>       Compute policy hash");
    out!("  gateway policy confirm [--hash <64 hex>] [--confirm]  Confirm a changed policy (re-anchor it); --hash confirms only the file with this hash");
    out!("  gateway policy show [--json]     Show the switches, the targets and the hash of the policy file");
    out!("  gateway policy validate [<file>]  Check a policy file before confirming it");
    out!("  gateway kill-switch on           Block all connections through the gateway (no passphrase while it runs)");
    out!("  gateway kill-switch off [--confirm]  Lift the kill-switch (needs the passphrase)");
    out!("  gateway secret set <name>        Store secret (pipe: line1=passphrase, line2=value)");
    out!("  gateway secret delete <name>     Delete secret");
    out!("  gateway secret list              List secret names");
    out!("  gateway reset [--confirm]        Delete the gateway home, everything in it, its lines in ~/.bashrc and its process wrappers in ~/.claude/settings.json and ~/.config/Code/User/settings.json");
    out!("  gateway --help                   Show this help");
    out!("  gateway --version                Show the version");
    out!("  gateway --home <dir> <command>   Use <dir> as gateway home (overrides GATEWAY_HOME)");
}

/// Whether the operator agrees to `command` ([`operator_agrees_at`]), with stdin as the terminal if
/// it is one. The answer comes from the copy of fd 0, one byte per read, and takes nothing beyond
/// its line. Without a copy of the descriptor there is no answer, and that is a no.
pub(crate) fn operator_agrees(
    confirm_flag: bool,
    command: &str,
    question: &str,
    aborted: &str,
) -> bool {
    if confirm_flag || !crate::secret_store::stdin_is_terminal() {
        return operator_agrees_at(None, confirm_flag, command, question, aborted);
    }
    match crate::secret_store::stdin_unbuffered() {
        Ok(mut source) => operator_agrees_at(Some(&mut source), false, command, question, aborted),
        Err(_) => operator_agrees_at(
            Some(&mut std::io::empty()),
            false,
            command,
            question,
            aborted,
        ),
    }
}

/// Whether the operator agrees to `command`: `--confirm` says so, otherwise the terminal `terminal`
/// is asked `question`. Without a terminal and without the flag it is a no, reported as a demand
/// for the flag. Only y, Y, yes and YES are a yes. [`crate::secret_store::read_line_unbuffered`]
/// reads the line; an error while reading is a no, even after such an answer, and so is a line that
/// is too long or no UTF-8. A no at the question reports `aborted`.
fn operator_agrees_at(
    terminal: Option<&mut dyn std::io::Read>,
    confirm_flag: bool,
    command: &str,
    question: &str,
    aborted: &str,
) -> bool {
    if confirm_flag {
        return true;
    }
    let Some(mut answer) = terminal else {
        diag!("error: {command} requires --confirm flag in non-interactive mode");
        return false;
    };
    prompt!("{question}");
    let agrees = crate::secret_store::read_line_unbuffered(&mut answer)
        .and_then(crate::secret_store::line_text)
        .is_ok_and(|input| matches!(input.trim(), "y" | "Y" | "yes" | "YES"));
    if !agrees {
        diag!("{aborted}");
        return false;
    }
    true
}

/// Reports what helps if somebody else holds the audit lock (`audit.rs::TryLockError::hint`), below
/// the line with the error itself.
pub(crate) fn report_lock_remedy(refused: &crate::audit::TryLockError) {
    if let Some(hint) = refused.hint() {
        diag!("hint:  {hint}");
    }
}

/// Takes the audit lock and waits for it; a failure is reported and returned as the exit code.
fn acquire_audit_lock_reported(audit_path: &Path) -> Result<AuditLock, i32> {
    AuditLock::acquire_blocking(audit_path).map_err(|e| {
        diag!(
            "error: audit lock: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        1
    })
}

#[cfg(test)]
#[path = "cli_test_helpers.rs"]
pub(crate) mod test_helpers;

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
