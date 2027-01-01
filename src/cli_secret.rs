//! The commands of the secret store: `secret set`, `secret delete` and `secret list`.
//!
//! What they share has one place each: the passphrase and the keys in `prepare_secret_context`, the
//! number of tries in `open_secret_context`, the lock and the answer to an error in
//! `run_on_store`.

use std::path::Path;

use crate::audit::{AuditLock, KeyedChain};
use crate::cli_util::AUDIT_FILE;
use crate::key_root::StoreKey;
use crate::report::{diag, out};
use crate::sanitize::sanitize_failed_detail;
use crate::secret::SecretValue;
use crate::secret_store::{FileSecretStore, SecretStoreError};

// -- What the commands share --

/// What a command has after the passphrase: the key of the secret store and the loaded chain.
///
/// ⛔ WITHOUT A LOCK: the audit lock covers ONLY the load and the recovery. If it were held longer,
/// every daemon would be blocked while the operator types the VALUE, for as long as that takes.
///
/// The lock comes back only around the core of the store and only for as long as that runs
/// ([`run_on_store`]). So it is EXPECTED that someone else writes between the load and the save;
/// the save of the store merges and does not overwrite.
struct SecretOpContext {
    store_key: StoreKey,
    audit: KeyedChain,
}

/// Why there is no [`SecretOpContext`].
///
/// ⛔ `Fatal(msg)` contains bytes from elsewhere (paths, texts of `serde_json`), so `Display` AND
/// `Debug` filter them. `Display` goes to the terminal, and the remedy is at the end of the
/// message, so it uses the longer cap of `sanitize_cli_echo`. `Debug` is written by hand and must
/// NOT become `#[derive(Debug)]`, or `{:?}` would go around the filter (I-8).
enum SecretPrepError {
    /// The wrong passphrase: the hull of the root file does not open. It can be tried again at the
    /// terminal.
    WrongPassphrase,
    /// A passphrase that breaks a rule (`PassphraseRejected` from reading it). It can be tried
    /// again and is NOT recorded (`SECRET_STORE_SPEC` §9.3, §8.1). The error inside has the words
    /// of the message.
    Retryable(SecretStoreError),
    /// Any other error; it cannot be tried again.
    Fatal(String),
}

impl std::fmt::Debug for SecretPrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPassphrase => write!(f, "WrongPassphrase"),
            Self::Retryable(inner) => {
                write!(
                    f,
                    "Retryable({:?})",
                    sanitize_failed_detail(&inner.to_string())
                )
            }
            Self::Fatal(msg) => {
                write!(f, "Fatal({:?})", sanitize_failed_detail(msg))
            }
        }
    }
}

impl std::fmt::Display for SecretPrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPassphrase => write!(f, "{}", crate::cli_util::PASSPHRASE_DOES_NOT_OPEN),
            Self::Retryable(inner) => {
                write!(f, "{}", sanitize_failed_detail(&inner.to_string()))
            }
            Self::Fatal(msg) => write!(f, "{}", crate::sanitize::sanitize_cli_echo(msg)),
        }
    }
}

/// Reads the passphrase, opens the root file, derives the HMAC key and the key of the secret store,
/// loads the chain under the audit lock and finishes a pending operation. All three commands start
/// with it.
///
/// The source of the passphrase is handed in; the dispatch passes
/// `secret_store::read_passphrase_prompted`.
///
/// Everything after the keys is fatal: the hull has proved the passphrase, and the chain is
/// verified with its key. So every error of the chain, also one of the HMAC at the first record,
/// and every error of the recovery, also one while decrypting, is a change of the files and no
/// wrong passphrase.
///
/// ⛔ The audit lock is only for the load and the recovery and ends here: `cmd_secret_set` asks for
/// the VALUE only AFTER this, without the lock ([`SecretOpContext`]). Under the lock the chain is
/// in held mode, so the recovery does not take it again. A running gateway saves under it too, so
/// this waits a while for it (`AuditLock::acquire_soon`).
/// ⛔ On stdin line 1 is the passphrase and line 2 the value. Reading the value BEFORE this would
/// turn that around, and a secret would be typed before the passphrase is proved.
fn prepare_secret_context(
    home: &crate::cli_util::RootedHome<'_>,
    store: &FileSecretStore,
    subject_id: &str,
    read_pass: crate::cli::PassphraseReader,
) -> Result<SecretOpContext, SecretPrepError> {
    let (hmac_key, store_key) = keys_by_passphrase(home, read_pass)?;
    let mut audit_lock = AuditLock::acquire_soon(&home.path().join(AUDIT_FILE)).map_err(|e| {
        SecretPrepError::Fatal(match e.hint() {
            Some(hint) => format!("{e} - {hint}"),
            None => e.to_string(),
        })
    })?;
    let mut audit = audit_lock.load(&hmac_key).map_err(|e| {
        SecretPrepError::Fatal(format!("audit corrupted: {}", crate::cli::chain_fault(&e)))
    })?;
    store
        .recover_pending_secret_op(&store_key, &mut audit, subject_id)
        .map_err(|e| SecretPrepError::Fatal(told(&e)))?;
    Ok(SecretOpContext {
        store_key,
        audit: audit.into_chain(),
    })
}

/// The key of the chain and the one of the secret store from opening the root file ONCE; the
/// passphrase and the master key are dropped here. If the hull does not open, the passphrase is
/// wrong. One that breaks a rule (`SECRET_STORE_SPEC` §9.3) stays a [`SecretPrepError::Retryable`];
/// as a text it could not be told apart.
fn keys_by_passphrase(
    home: &crate::cli_util::RootedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
) -> Result<(zeroize::Zeroizing<[u8; 32]>, StoreKey), SecretPrepError> {
    let passphrase = read_pass("Passphrase: ").map_err(|e| match e {
        SecretStoreError::PassphraseRejected(_) => SecretPrepError::Retryable(e),
        e => SecretPrepError::Fatal(format!("{e}")),
    })?;
    let opened = home.root_file().open(&passphrase);
    drop(passphrase);
    let root = opened.map_err(|e| match e {
        crate::key_root::OpenError::DoesNotOpen => SecretPrepError::WrongPassphrase,
        crate::key_root::OpenError::Failed(e) => {
            SecretPrepError::Fatal(format!("key derivation: {e}"))
        }
    })?;
    root.audit_hmac()
        .and_then(|audit| Ok((audit, root.store_key()?)))
        .map_err(|e| SecretPrepError::Fatal(format!("key derivation: {e}")))
}

// -- Secret-Store inner helpers (testable without stdin) --

/// Store a secret. Thin wrapper for testing without stdin.
fn secret_set_inner(
    store: &FileSecretStore,
    name: &str,
    value: &SecretValue,
    store_key: &StoreKey,
    audit: &mut KeyedChain,
    subject_id: &str,
) -> Result<(), SecretStoreError> {
    store.store(name, value, store_key, audit, subject_id)
}

/// Delete a secret. Thin wrapper for testing without stdin.
fn secret_delete_inner(
    store: &FileSecretStore,
    name: &str,
    store_key: &StoreKey,
    audit: &mut KeyedChain,
    subject_id: &str,
) -> Result<(), SecretStoreError> {
    store.delete(name, store_key, audit, subject_id)
}

/// List secret names. Thin wrapper for testing without stdin.
fn secret_list_inner(
    store: &FileSecretStore,
    store_key: &StoreKey,
    audit: &mut KeyedChain,
    subject_id: &str,
) -> Result<Vec<String>, SecretStoreError> {
    store.list_names(store_key, audit, subject_id)
}

/// Reads the value for `secret set` from stdin: at the terminal without echo, from a pipe without a
/// prompt ([`crate::secret_store::read_hidden_line`]). The line becomes the value without a copy,
/// since `std::mem::take` hands over its buffer.
fn read_value() -> Result<SecretValue, SecretStoreError> {
    let mut text = crate::secret_store::read_hidden_line("Value: ")
        .and_then(crate::secret_store::line_text)?;
    Ok(SecretValue::new(std::mem::take(&mut *text)))
}

/// Saves the chain, as far as possible, after an error of the store. It appends nothing: the store
/// has appended its records itself. It MERGES under the audit lock, since the lock of the load has
/// been released and someone else can have written meanwhile; writing the state in memory as it is
/// would delete those records.
fn save_audit_best_effort(audit: &mut KeyedChain, audit_path: &Path) {
    if let Err(ae) = audit.merge_and_save(audit_path) {
        diag!(
            "warning: secret store records: {}",
            crate::sanitize::sanitize_cli_echo(&ae.to_string())
        );
    }
}

/// The cause with which `secret_store.rs::acquire_lock` says that somebody else holds the lock of
/// the store.
const STORE_LOCK_HELD: &str = "secret store lock held by another process";

/// The error `e` of the secret store as the commands tell it; if the store does not fit the chain,
/// does not open, or somebody else holds its lock, with the way out.
/// - `RollbackDetected` does not say whether the file is missing or older, or whether the chain lost
///   its anchor with a reset, so the text has a way for each: `audit reanchor` helps only after a
///   reset and changes nothing in the other cases (`SECRET_STORE_SPEC` §5.6).
/// - `Decryption` is never a wrong passphrase: the key comes from the root file it has opened
///   (`SECRET_STORE_SPEC` §9.3).
/// - `LockFailed` with [`STORE_LOCK_HELD`] passes as soon as the other process is done; a lock that
///   cannot be taken for another reason gets no such advice.
///
/// ⛔ Only for the operator: a record has the text of `e` itself.
pub(crate) fn told(e: &SecretStoreError) -> String {
    match e {
        SecretStoreError::LockFailed(cause) if cause == STORE_LOCK_HELD => {
            format!("{e} - {}", crate::audit::LOCK_HELD_HINT)
        }
        SecretStoreError::RollbackDetected => format!(
            "{e}: secrets.gwss is missing or older than the audit chain says - restore the \
             gateway home from your backup; if the gateway archived a corrupted chain at start, \
             run 'gateway audit reanchor --confirm'"
        ),
        SecretStoreError::Decryption => format!(
            "{e}: secrets.gwss is damaged or was changed - restore the gateway home from your \
             backup"
        ),
        e => e.to_string(),
    }
}

/// Reports `e` as an error; returns the exit code 1.
fn report_error(e: &impl std::fmt::Display) -> i32 {
    diag!(
        "error: {}",
        crate::sanitize::sanitize_cli_echo(&e.to_string())
    );
    1
}

/// The name from the argument of `gateway secret <form>`; `Err(1)` is a failure that is
/// reported.
fn name_argument<'a>(name_arg: Option<&'a String>, form: &str) -> Result<&'a str, i32> {
    name_arg.map(String::as_str).ok_or_else(|| {
        diag!("error: missing name argument");
        diag!("usage: gateway secret {form} <name>");
        1
    })
}

/// [`prepare_secret_context`] with several tries (`SECRET_STORE_SPEC` §9.3): three at the terminal,
/// one in a pipe. A passphrase that breaks a rule or does not open the hull can be tried again; it
/// is reported and not recorded. A fatal error ends at once. `is_tty` and `read_pass` come from the
/// dispatch and are the same for all tries. `Err(1)` is a failure that is reported.
fn open_secret_context(
    home: &crate::cli_util::InitializedHome<'_>,
    store: &FileSecretStore,
    subject_id: &str,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
) -> Result<SecretOpContext, i32> {
    let max_attempts = if is_tty { 3 } else { 1 };
    for _ in 0..max_attempts {
        match prepare_secret_context(home.rooted(), store, subject_id, read_pass) {
            Ok(ctx) => return Ok(ctx),
            Err(e @ (SecretPrepError::WrongPassphrase | SecretPrepError::Retryable(_))) => {
                report_error(&e);
            }
            Err(e @ SecretPrepError::Fatal(_)) => return Err(report_error(&e)),
        }
    }
    Err(1)
}

/// Runs `op` on the secret store under the audit lock.
///
/// ⛔ The lock covers EXACTLY the core.
/// - Not more: input before it is read without the lock, or the terminal would block every daemon;
///   and saving after an error takes the lock itself.
/// - Not less: if the lock fails, the command ends before the core writes anything; and under it
///   the chain is in held mode, so the core does not take it again.
///
/// It WAITS for the lock without a limit, while the load gives up after a while: the daemon holds it
/// only while it saves, and waiting is better for the operator than a failure that can only be
/// repeated. LIMIT: whoever holds the lock for good stops this command too.
///
/// After an error of the core its records are saved first ([`save_audit_best_effort`], I-25 layer
/// 2), or they would be lost with the process, and then the error is reported. None is tried again:
/// the hull has proved the passphrase ([`prepare_secret_context`]), so an error while decrypting is
/// tampering with the store and no typing error. `Err(1)` is a failure that is reported.
fn run_on_store<T>(
    ctx: &mut SecretOpContext,
    audit_path: &Path,
    op: impl FnOnce(&StoreKey, &mut KeyedChain) -> Result<T, SecretStoreError>,
) -> Result<T, i32> {
    let outcome = {
        let mut audit = ctx.audit.lock_blocking(audit_path).map_err(|e| {
            diag!(
                "error: audit lock: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        })?;
        op(&ctx.store_key, &mut audit)
    };
    outcome.map_err(|e| {
        save_audit_best_effort(&mut ctx.audit, audit_path);
        report_error(&told(&e))
    })
}

/// `gateway secret set <name>`. The value is read only AFTER the passphrase
/// ([`prepare_secret_context`]) and without the lock.
pub(crate) fn cmd_secret_set(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
) -> i32 {
    let set = || -> Result<i32, i32> {
        let name = name_argument(name_arg, "set")?;
        let store = FileSecretStore::new(home.path());
        let subject_id = crate::cli_provider::operator_id();
        let mut ctx = open_secret_context(home, &store, &subject_id, read_pass, is_tty)?;
        let value = read_value().map_err(|e| report_error(&e))?;
        let audit_path = home.path().join(AUDIT_FILE);
        run_on_store(&mut ctx, &audit_path, |store_key, audit| {
            secret_set_inner(&store, name, &value, store_key, audit, &subject_id)
        })?;
        out!(
            "secret '{}' stored",
            crate::sanitize::sanitize_cli_echo(name)
        );
        Ok(0)
    };
    set().unwrap_or_else(|code| code)
}

/// `gateway secret delete <name>`.
pub(crate) fn cmd_secret_delete(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
) -> i32 {
    let delete = || -> Result<i32, i32> {
        let name = name_argument(name_arg, "delete")?;
        let store = FileSecretStore::new(home.path());
        let subject_id = crate::cli_provider::operator_id();
        let mut ctx = open_secret_context(home, &store, &subject_id, read_pass, is_tty)?;
        let audit_path = home.path().join(AUDIT_FILE);
        run_on_store(&mut ctx, &audit_path, |store_key, audit| {
            secret_delete_inner(&store, name, store_key, audit, &subject_id)
        })?;
        out!(
            "secret '{}' deleted",
            crate::sanitize::sanitize_cli_echo(name)
        );
        Ok(0)
    };
    delete().unwrap_or_else(|code| code)
}

/// `gateway secret list`: the names, one per line. Listing them writes and saves a record
/// too.
pub(crate) fn cmd_secret_list(
    home: &crate::cli_util::InitializedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
) -> i32 {
    let list = || -> Result<i32, i32> {
        let store = FileSecretStore::new(home.path());
        let subject_id = crate::cli_provider::operator_id();
        let mut ctx = open_secret_context(home, &store, &subject_id, read_pass, is_tty)?;
        let audit_path = home.path().join(AUDIT_FILE);
        let names = run_on_store(&mut ctx, &audit_path, |store_key, audit| {
            secret_list_inner(&store, store_key, audit, &subject_id)
        })?;
        for name in &names {
            out!("{}", crate::sanitize::sanitize_cli_echo(name));
        }
        Ok(0)
    };
    list().unwrap_or_else(|code| code)
}

#[cfg(test)]
#[path = "cli_secret_tests.rs"]
mod tests;
