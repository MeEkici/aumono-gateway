//! The commands that set up a home, change its secrets or delete it:
//! - `gateway init` creates the home with its passphrase.
//! - `gateway passphrase change` and `gateway passphrase recover` replace the passphrase of a home
//!   that is set up.
//! - `gateway recovery-key replace` replaces its recovery key, `gateway recovery-key check` checks
//!   it, and `gateway recovery-key propose` proposes one.
//! - `gateway reset` deletes the home with everything that the gateway creates in it.

use std::path::{Path, PathBuf};

use crate::audit::{AuditDecision, AuditEvent, AuditLock, AuditReason, EventKind, KeyedChain};
use crate::cli_provider::DaemonStopped;
use crate::cli_util::{
    examine_init_target, prepare_init_home, read_passphrase_confirmed, report_home_fault,
    write_file_0600, AUDIT_FILE, CONFIG_FILE, KEY_ROOT_FILE, KILL_SWITCH_FILE,
    KILL_SWITCH_SIG_FILE, POLICY_FILE,
};
use crate::key_root::{CreateError, OpenError, OpenedRootFile, RecoveryKey, RootFile};
use crate::kill_switch;
use crate::persist::WriteError;
use crate::report::{diag, out};
use crate::sanitize::{sanitize_cli_echo, sanitize_path_display};
use crate::secret_store::{SecretStoreError, StablePassphrase};

/// `gateway init` creates the home with the root file, the default policy, the state of the kill
/// switch, the chain with its anchor and, as the LAST file, `config.toml`.
///
/// Only this command creates a home. It accepts a path that does not exist or an empty directory of
/// the own account (`cli_util.rs::examine_init_target`); a directory with content is refused and
/// not touched, and an existing config.toml is NOT overwritten.
///
/// It sets up no API key. [`read_new_passphrase`] reads and checks the new passphrase. At a
/// terminal `init` makes and shows the recovery key itself, in a pipe it reads the key
/// ([`read_new_recovery_key`]).
pub(crate) fn cmd_init(
    home_dir: crate::cli_util::AbsolutePath<'_>,
    read_pass: crate::cli::PassphraseReader,
    read_line: crate::cli::SecretLineReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
) -> i32 {
    let dir = home_dir.as_path();
    // 0. Checks BEFORE any input, which only read. Without them the operator would type the
    //    passphrase twice and learn only then that nothing happens. They INFORM and do not protect:
    //    what counts is the check in step 3 and the `create_new` of the writes.
    let config_path = dir.join(CONFIG_FILE);
    if config_path.exists() {
        diag!(
            "error: {} already exists (will not overwrite)",
            sanitize_path_display(&config_path)
        );
        return 1;
    }
    let uid = crate::cli_util::process_uid();
    if let Err(fault) = examine_init_target(home_dir, uid) {
        report_home_fault(dir, &fault);
        return 1;
    }

    // 1. The passphrase WITH its repetition and the recovery key, BEFORE the first write
    //    (I-45 (a)), so a failure here leaves nothing on the disk. The repetition is required: a
    //    typo would lock the master key with a passphrase that nobody knows.
    let passphrase = match read_new_passphrase(read_pass, &INIT_TEXTS) {
        Ok(p) => p,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };
    let recovery = match read_new_recovery_key(read_line, random, is_tty, &INIT_KEY_TEXTS) {
        Ok(key) => key,
        Err(e) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e));
            return 1;
        }
    };

    // 2. Compute everything before the first file is written: root file, keys, policy with its
    //    hash, and the text of config.toml. So an error in the computation leaves nothing behind,
    //    and the check in step 3 comes right before the first write and not before the Argon2
    //    computation.
    let policy = default_policy(uid, crate::audit::now_rfc3339());
    let plan = match InitPlan::prepare(&passphrase, &recovery, random, &policy) {
        Ok(plan) => plan,
        Err(msg) => {
            diag!("error: {msg}");
            return 1;
        }
    };
    // Both secrets are dropped and zeroed as soon as the plan is made (I-8).
    drop(passphrase);
    drop(recovery);

    // 3. Create the home (0700). This is the check of the target that COUNTS: whatever appeared at
    //    the path during the input is noticed here, right before the first write.
    let home_mode_before = match prepare_init_home(home_dir, uid) {
        Ok(mode_before) => mode_before,
        Err(fault) => {
            report_home_fault(dir, &fault);
            return 1;
        }
    };

    // 4. All files, synced with their directory; config.toml comes LAST and needs the proof of the
    //    others, so if it exists, `init` is complete and on the disk. A failure takes back what was
    //    written, so the next `init` finds an empty home. If the process ends before it can do
    //    that, the home has no config.toml, and every command refuses it as incomplete.
    let mut written = Vec::new();
    let set_up = write_init_files(dir, &plan, &mut written)
        .and_then(|durable| write_config(dir, durable, &plan.config_toml, &mut written));
    if let Err(msg) = set_up {
        diag!("error: {msg}");
        take_back(dir, &written, crate::persist::remove_if_present);
        diag!("hint:  {}", next_try(dir));
        return 1;
    }

    print_init_report(dir, home_mode_before);
    0
}

/// The prompts with which a command asks for a new passphrase.
struct SettingTexts {
    prompt: &'static str,
    repeat_prompt: &'static str,
}

/// The texts of `init`.
const INIT_TEXTS: SettingTexts = SettingTexts {
    prompt: "Passphrase: ",
    repeat_prompt: "Repeat passphrase: ",
};

/// The texts of `passphrase change`, where `Passphrase: ` asks for the current one.
const CHANGE_TEXTS: SettingTexts = SettingTexts {
    prompt: "New passphrase: ",
    repeat_prompt: "Repeat new passphrase: ",
};

/// The note about a new passphrase with characters outside ASCII (NIST SP 800-63B-4 §3.1.1.2): NFC
/// only makes forms the same that are canonically equivalent, and another keyboard can produce
/// other characters.
const NON_ASCII_NOTE: &str = "note: the passphrase contains characters outside ASCII - another \
     keyboard or input method may produce them differently";

/// The new passphrase, read twice with the prompts in `texts` (I-45 (a)) and checked
/// ([`crate::passphrase::approve`]). For a refused one only the reason is named. If an accepted one
/// has characters outside ASCII, [`NON_ASCII_NOTE`] follows.
fn read_new_passphrase(
    read_pass: crate::cli::PassphraseReader,
    texts: &SettingTexts,
) -> Result<crate::passphrase::ApprovedPassphrase, String> {
    let entered = read_passphrase_confirmed(read_pass, texts.prompt, texts.repeat_prompt)?;
    let approved = crate::passphrase::approve(entered).map_err(|weakness| weakness.to_string())?;
    note_outside_ascii(approved.stable().as_bytes());
    Ok(approved)
}

/// Prints [`NON_ASCII_NOTE`] if the new passphrase has characters outside ASCII; the text never
/// contains the input.
fn note_outside_ascii(passphrase: &[u8]) {
    if !passphrase.is_ascii() {
        diag!("{NON_ASCII_NOTE}");
    }
}

/// The texts with which a command sets a new recovery key: the note before it is shown at the
/// terminal, the prompt for its line, and the command itself, which is named if the copy that was
/// typed differs.
struct KeyTexts {
    lead: &'static str,
    prompt: &'static str,
    command: &'static str,
}

/// The texts of `init`.
const INIT_KEY_TEXTS: KeyTexts = KeyTexts {
    lead: "recovery key - write it down on paper, keep it safe and apart from the passphrase:",
    prompt: "Recovery key: ",
    command: "gateway init",
};

/// The texts of `recovery-key replace`. The prompt says that it is the new key, since
/// `Recovery key: ` asks for the current one in `passphrase recover` and `recovery-key check`.
/// [`REPLACE`] uses the command for the hint after a replacement that was not synced.
const REPLACE_KEY_TEXTS: KeyTexts = KeyTexts {
    lead: "new recovery key - write it down on paper, keep it safe and apart from the passphrase:",
    prompt: "New recovery key: ",
    command: "gateway recovery-key replace",
};

/// The new recovery key, with the texts in `texts`. At a terminal the command makes it, shows it
/// once on stderr and accepts only a typed copy that is the same. In a pipe it reads the key from
/// the next line; whoever writes into the pipe has to check the copy.
fn read_new_recovery_key(
    read_line: crate::cli::SecretLineReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
    texts: &KeyTexts,
) -> Result<RecoveryKey, String> {
    let read_entered = || {
        let line = read_line(texts.prompt).map_err(|e| format!("recovery key: {e}"))?;
        RecoveryKey::parse(&line).map_err(|e| format!("recovery key: {e}"))
    };
    if !is_tty {
        return read_entered();
    }
    let key = RecoveryKey::generate(random).map_err(|e| {
        format!(
            "random source: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        )
    })?;
    diag!("{}", texts.lead);
    crate::report::secret_line(crate::report::Stream::Stderr, key.shown().as_bytes());
    if !read_entered()?.matches(&key) {
        return Err(format!(
            "the entered recovery key is not the one shown - nothing written; run '{}' again \
             for a new key",
            texts.command
        ));
    }
    Ok(key)
}

/// `gateway recovery-key propose`: a new recovery key exactly once on stdout, a note on stderr, no
/// file and no question. Whoever calls it shows the key, checks the copy and hands the key to
/// `init` or `recovery-key replace` in a pipe, after the passphrase. Without random bytes it is
/// exit 1.
pub(crate) fn cmd_recovery_key_propose(random: crate::secret_store::RandomSource) -> i32 {
    match RecoveryKey::generate(random) {
        Ok(key) => {
            crate::report::secret_line(crate::report::Stream::Stdout, key.shown().as_bytes());
            diag!("recovery key proposal - 128 bits, shown only now; the gateway keeps no copy");
            0
        }
        Err(e) => {
            diag!(
                "error: random source: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        }
    }
}

/// What `init` writes, computed BEFORE the first file: the random bytes, the derivation,
/// serializing and the check of the own policy can fail without leaving anything on the disk.
struct InitPlan {
    root_file: RootFile,
    keys: crate::key_root::DerivedKeys,
    /// The default policy and its anchor as ONE value.
    policy: crate::policy::HashedPolicyJson<'static>,
    config_toml: String,
}

impl InitPlan {
    fn prepare(
        passphrase: &crate::passphrase::ApprovedPassphrase,
        recovery: &RecoveryKey,
        random: crate::secret_store::RandomSource,
        policy: &crate::policy_schema::Policy,
    ) -> Result<Self, String> {
        let (root_file, root) =
            RootFile::create(passphrase, recovery, random).map_err(create_failure)?;
        // The key of the audit HMAC AND the signing key of the kill switch come from the ONE master
        // key (I-45 (a)), which is dropped after that. The signing key is NOT stored.
        let keys = root.audit_and_ks_keys().map_err(derivation_failure)?;
        drop(root);
        let config_toml = crate::config::to_toml(&default_config());
        let policy_json = serde_json::to_string_pretty(policy).map_err(|e| {
            format!(
                "cannot serialize default policy: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )
        })?;
        // The policy that `init` makes HAS to pass the check of the load.
        crate::policy_schema::Policy::parse(&policy_json).map_err(|e| {
            format!(
                "generated default policy is invalid (BUG): {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )
        })?;
        let policy = crate::policy::HashedPolicyJson::of(policy_json).map_err(|e| {
            format!(
                "cannot hash default policy: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )
        })?;
        Ok(Self {
            root_file,
            keys,
            policy,
            config_toml,
        })
    }
}

/// The message if no root file could be made, since there are no random bytes or a derivation
/// failed; for the commands and for the routes of the daemon.
pub(crate) fn create_failure(e: CreateError) -> String {
    match e {
        CreateError::Random(e) => format!("random source: {}", sanitize_cli_echo(&e.to_string())),
        CreateError::Derivation(e) => derivation_failure(e),
    }
}

/// The message for a derivation that failed.
pub(crate) fn derivation_failure(e: SecretStoreError) -> String {
    format!("key derivation: {}", sanitize_cli_echo(&e.to_string()))
}

/// The default config of `init`.
/// - `socket_group: None`: the simple mode of I-16; the hardened mode is an opt-in.
/// - `door_port: None`: no door; the door is an opt-in.
/// - `providers`: EMPTY. `CORE_CHARTA` §4 allows the use of external providers only after the user
///   has allowed it. Providers come through `gateway add`, which asks for the consent to the host
///   and to going online. A descriptor entered beforehand would also have nothing in the policy
///   that fits it: `cli_util::check_config_policy_consistency` ignores that only while
///   `offline_mode` is on and would block the first `add` or the first start online. An empty list
///   is valid (`config.rs::validate`).
fn default_config() -> crate::config::GatewayConfig {
    crate::config::GatewayConfig {
        socket_group: None,
        door_port: None,
        providers: vec![],
    }
}

use durable::{write_init_files, InitFilesDurable};

/// A module of its own for the proof, so its field is private in the rest of `cli_init` too: only
/// `write_init_files` builds it.
mod durable {
    use std::path::Path;

    use super::{
        kill_switch, write_file_0600, write_initial_chain, InitPlan, AUDIT_FILE, KEY_ROOT_FILE,
        KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE, POLICY_FILE,
    };
    use crate::audit::AUDIT_ANCHOR_FILE;

    /// The proof that the root file, the policy, the chain with its anchor and the state of the
    /// kill switch are written and synced with their directory. Only [`write_init_files`] gives it,
    /// and `config.toml` is written only with it (`write_config`).
    pub(super) struct InitFilesDurable(());

    /// Writes the files of `init` except `config.toml`, each synced with its entry in the
    /// directory. No step reads a file that was written before; the values come from the plan. No
    /// file replaces another one: `write_file_0600` uses `create_new`, and the chain and the kill
    /// switch go through a temp file and a rename in a home that the check before found empty.
    ///
    /// `written` gets the name of each file that this run may have left there, also if it fails
    /// (`take_back`). ⛔ The root file and the policy get in only once they are written: before
    /// that, what is at their place belongs to another `init` or to somebody else. From the root
    /// file on no other `init` writes here, since it fails at that file.
    ///
    /// ⛔ The state of the kill switch comes before the chain: `kill-switch on` loads the chain only
    /// with its tail anchor, so it can write only after `init` has written that state.
    pub(super) fn write_init_files(
        dir: &Path,
        plan: &InitPlan,
        written: &mut Vec<&'static str>,
    ) -> Result<InitFilesDurable, String> {
        write_file_0600(&dir.join(KEY_ROOT_FILE), &plan.root_file.to_bytes()).map_err(|e| {
            format!(
                "cannot write {KEY_ROOT_FILE}: {}",
                crate::sanitize::sanitize_cli_echo(&e)
            )
        })?;
        written.push(KEY_ROOT_FILE);
        write_file_0600(&dir.join(POLICY_FILE), plan.policy.json().as_bytes())
            .map_err(|e| crate::sanitize::sanitize_cli_echo(&e))?;
        written.push(POLICY_FILE);
        // The first state of the kill switch: off, number 0, signed. The signing key comes from the
        // master key and is NOT stored (I-45 (a)). The order of signature and state is explained at
        // `kill_switch::save_signed_state`.
        let sk = ed25519_dalek::SigningKey::from_bytes(&plan.keys.ks_signing);
        written.extend([KILL_SWITCH_SIG_FILE, KILL_SWITCH_FILE]);
        kill_switch::save_signed_state(
            &dir.join(KILL_SWITCH_FILE),
            &dir.join(KILL_SWITCH_SIG_FILE),
            false,
            0,
            &sk,
        )
        .map_err(|e| {
            format!(
                "cannot write initial kill-switch state: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )
        })?;
        written.extend([AUDIT_FILE, AUDIT_ANCHOR_FILE]);
        write_initial_chain(dir, plan)?;
        Ok(InitFilesDurable(()))
    }
}

/// Takes back the files `written` of an `init` that failed, with `remove`. The last one goes first:
/// if the process ends on the way, `config.toml` is never there without the others, and as long as
/// one of them is there, so is the root file, which `gateway reset` needs.
///
/// A file that cannot be removed stays; [`next_try`] names it.
fn take_back(
    dir: &Path,
    written: &[&str],
    mut remove: impl FnMut(&Path) -> Result<(), std::io::Error>,
) {
    for file in written.iter().rev() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "next_try looks at what is left in the home, whatever the cause"
        )]
        let _ = remove(&dir.join(file));
    }
}

/// What to do after an `init` that failed. It looks at what is REALLY left in the home `dir`, since
/// `init` accepts only an empty one: a file that could not be taken back, a temp file, or what
/// somebody else has put there.
fn next_try(dir: &Path) -> String {
    match entries_of(dir) {
        Ok(left) if left.is_empty() => {
            "it left no file behind - once the cause is fixed, run 'gateway init' again".to_owned()
        }
        Ok(left) => {
            let mut paths: Vec<PathBuf> = left.into_iter().map(|entry| entry.path).collect();
            paths.sort_unstable();
            let names: Vec<String> = paths.iter().map(|p| sanitize_path_display(p)).collect();
            format!(
                "move what is left out of the gateway home, then run 'gateway init' again: {}",
                names.join(", ")
            )
        }
        Err(e) => format!("{e} - it has to be empty before 'gateway init' runs again"),
    }
}

/// Creates the audit chain and anchors it AT ONCE (GATEWAY_INIT). The store has the HMAC key from
/// the FIRST record on; without it the first record would have `hmac_present = false` and be
/// unprotected. So the chain is bound to the master key from `init` on: every record verifies only
/// with the key that comes from it.
///
/// Its subject is `system`; who ran `init` stands in the detail, as in every record of a command
/// ([`KeyedChain::of_this_command`]).
fn write_initial_chain(dir: &Path, plan: &InitPlan) -> Result<(), String> {
    let mut audit = KeyedChain::new(&plan.keys.audit_hmac).of_this_command();
    audit
        .append(&AuditEvent {
            event_kind: EventKind::GatewayInit,
            policy_hash: plan.policy.hash(),
            subject_id: "system",
            action: "init",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::InitOk,
            detail: "gateway home initialized",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .map_err(|e| {
            format!(
                "cannot append GATEWAY_INIT: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            )
        })?;
    audit.save_to_file(&dir.join(AUDIT_FILE)).map_err(|e| {
        format!(
            "GATEWAY_INIT: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        )
    })
}

/// Writes `config.toml` as the LAST file of `init`: whole or not at all, since its presence says
/// that `init` is complete, and not over a file that is there (`persist.rs::replace_unchanged`).
/// It needs the proof `InitFilesDurable`, so the type enforces the order. `written` gets its name
/// if it is there although the write failed ([`take_back`]).
fn write_config(
    dir: &Path,
    _durable: InitFilesDurable,
    config_toml: &str,
    written: &mut Vec<&'static str>,
) -> Result<(), String> {
    use crate::persist::{replace_unchanged, ReplaceError};
    let config_path = dir.join(CONFIG_FILE);
    let place = sanitize_path_display(&config_path);
    replace_unchanged(&config_path, config_toml.as_bytes(), 0o600, None).map_err(|e| match e {
        ReplaceError::Changed => format!("{place} already exists (will not overwrite)"),
        ReplaceError::Write(e) => {
            if matches!(e, WriteError::Replaced(_)) {
                written.push(CONFIG_FILE);
            }
            format!(
                "cannot write {place}: {}",
                sanitize_cli_echo(&e.to_string())
            )
        }
    })
}

/// The files of `init`, each with its line in the output at the end; the ONE source: the output
/// names each of them, and exactly these exist after `init`. The tail anchor is written INDIRECTLY,
/// when the audit is saved (`audit_save.rs::persist_tail_anchor`); it is here with the SAME
/// constant as there.
pub(crate) const INIT_FILES: [(&str, &str); 7] = [
    ("config:  ", CONFIG_FILE),
    ("policy:  ", POLICY_FILE),
    ("audit:   ", AUDIT_FILE),
    ("audit-anchor: ", crate::audit::AUDIT_ANCHOR_FILE),
    ("key-root: ", KEY_ROOT_FILE),
    ("kill-switch: ", KILL_SWITCH_FILE),
    ("kill-switch-sig: ", KILL_SWITCH_SIG_FILE),
];

/// What comes after `init`: the way for a finished program through the door, and the vault for own
/// programs. The port is the one that the app proposes.
const NEXT_STEPS: [&str; 8] = [
    "next, for a finished program such as Claude Code:",
    "  gateway door on --port 3128 --keep",
    "  gateway tunnel allow <host>:<port>   (for example api.anthropic.com:443)",
    "  gateway start                        (asks for the passphrase, stays in this terminal)",
    "  gateway run <program>                (in a second terminal, for example claude)",
    "or, for your own programs, with the API key in the vault:",
    "  gateway add <provider>               (template: anthropic)",
    "  gateway start",
];

/// Tells the operator which files to back up, so this list HAS TO name EVERY file that was created:
/// the loss of `audit.anchor` cannot be repaired automatically (`AUDIT_HMAC_SPEC` §7). Below it come
/// the [`NEXT_STEPS`].
fn print_init_report(dir: &Path, home_mode_before: Option<u32>) {
    out!("initialized: {}", sanitize_path_display(dir));
    if let Some(mode) = home_mode_before {
        out!("  home-mode: 0700 (was {mode:04o})");
    }
    for (label, file) in INIT_FILES {
        out!("  {label}{}", sanitize_path_display(&dir.join(file)));
    }
    out!();
    for line in NEXT_STEPS {
        out!("{line}");
    }
}

/// The minimal default policy of `gateway init`: offline, only the capability `gateway.bind`, and
/// the account `uid` as the subject; `created_at` is when it was made (RFC 3339). Pure: the caller
/// reads the account and the clock. The result HAS to pass `Policy::parse` ([`InitPlan::prepare`]
/// checks it).
fn default_policy(uid: u32, created_at: String) -> crate::policy_schema::Policy {
    let subject_id = crate::listener::format_peer_uid(uid);

    crate::policy_schema::Policy {
        policy_version: "1".into(),
        metadata: crate::policy_schema::Metadata { created_at },
        subjects: vec![crate::policy_schema::Subject {
            id: subject_id.clone(),
            is_enabled: true,
        }],
        roles: vec![crate::policy_schema::Role {
            id: "r_owner".into(),
            capability_refs: vec!["cap_bind".into()],
        }],
        capabilities: vec![crate::policy_schema::Capability {
            id: "cap_bind".into(),
            action: "gateway.bind".into(),
            scope: serde_json::json!({ "address": "unix" }),
            limits: crate::policy_schema::Limits {
                max_calls_per_minute: 60,
                max_payload_bytes: None,
                max_runtime_ms: None,
                max_output_bytes: None,
            },
            ttl_seconds: 0,
        }],
        bindings: vec![crate::policy_schema::Binding {
            subject_id,
            role_ids: vec!["r_owner".into()],
            binding_enabled: true,
        }],
        network: crate::policy_schema::Network {
            offline_mode: true,
            transport: None,
            allowlist: vec![],
            require_cert_fingerprints: false,
            allow_non_public_ips: false,
            door: None,
        },
        audit: crate::policy_schema::Audit {
            // I-41: the default regime is written out, so the operator sees the setting in the file
            // and can change it to "stop" there; `validate()` allows only these two values.
            cap_regime: "rotate".into(),
        },
    }
}

/// The question before the change: the old passphrase then opens only earlier copies of the root
/// file.
const CHANGE_QUESTION: &str = "Change the passphrase? The old one then opens only earlier copies \
     of key_root.bin. A running daemon is stopped first. [y/N] ";

/// The message if the operator says no.
const CHANGE_ABORTED: &str = "aborted - passphrase unchanged";

/// The refusal if the new passphrase is the current one, for the command and for the route of the
/// daemon.
pub(crate) const SAME_PASSPHRASE: &str = "the new passphrase is the current one - nothing written";

/// The hull of the root file that a command or a route replaces: the action of its records, and the
/// texts that say what applies after a failure, after a replacement that was not synced, and before
/// the daemon is started again.
pub(crate) struct Hull {
    pub(crate) action: &'static str,
    pub(crate) unchanged: &'static str,
    pub(crate) applies: &'static str,
    restart: &'static str,
}

/// The hull for the passphrase.
const PASSPHRASE_HULL: Hull = Hull {
    action: "passphrase",
    unchanged: "the passphrase is unchanged",
    applies: "the new passphrase applies",
    restart: "next: gateway start   (with the new passphrase)",
};

/// The hull for the recovery key; the passphrase stays.
const RECOVERY_KEY_HULL: Hull = Hull {
    action: "recovery-key",
    unchanged: "the recovery key is unchanged",
    applies: "the new recovery key applies",
    restart: "next: gateway start",
};

/// What a command that replaces a hull of the root file records and reports: the hull, the kind
/// before the replacement, the kind if the file stays unchanged, the message at the end, and the
/// command itself, which the hint names after a replacement that was not synced. The routes of the
/// daemon record the same kinds.
pub(crate) struct ChangeRecord {
    pub(crate) hull: &'static Hull,
    pub(crate) done: EventKind,
    pub(crate) failed: EventKind,
    report: &'static str,
    rerun: &'static str,
}

/// What `passphrase change` records and reports.
pub(crate) const CHANGE: ChangeRecord = ChangeRecord {
    hull: &PASSPHRASE_HULL,
    done: EventKind::PassphraseChanged,
    failed: EventKind::PassphraseChangeFailed,
    report: "passphrase changed - the recovery key stays valid",
    rerun: "gateway passphrase change",
};

/// What `passphrase recover` records and reports.
const RECOVER: ChangeRecord = ChangeRecord {
    hull: &PASSPHRASE_HULL,
    done: EventKind::PassphraseRecovered,
    failed: EventKind::PassphraseRecoveryFailed,
    report: "passphrase set with the recovery key - the recovery key stays valid",
    rerun: "gateway passphrase recover",
};

/// What `recovery-key replace` records and reports.
pub(crate) const REPLACE: ChangeRecord = ChangeRecord {
    hull: &RECOVERY_KEY_HULL,
    done: EventKind::RecoveryKeyReplaced,
    failed: EventKind::RecoveryKeyReplaceFailed,
    report: "recovery key replaced - the old one no longer opens key_root.bin, the passphrase \
             stays valid",
    rerun: REPLACE_KEY_TEXTS.command,
};

/// `gateway passphrase change [--confirm]` replaces the hull for the passphrase in `key_root.bin`:
/// the same master key under the new passphrase; the hull for the recovery key stays.
///
/// Under `gateway.lock` it reads the root file again and checks the current passphrase against
/// that: with a copy read before the lock, a passphrase that was replaced in the meantime would
/// still count. The new one is read and checked as for `init` ([`read_new_passphrase`]); if it is
/// the current one, everything stays as it is. Without a terminal `--confirm` is required before
/// any input; in a pipe the current one and twice the new one come as lines.
///
/// After the question a running daemon is stopped, since it would still accept the old passphrase.
/// The record [`crate::audit::EventKind::PassphraseChanged`] is on the disk before `write_root`
/// replaces the file ([`write_change`]); in the program that is `persist.rs::atomic_write`, and
/// cells hand in one of their own.
pub(crate) fn cmd_passphrase_change(
    home: &crate::cli_util::InitializedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> i32 {
    if !confirm && !is_tty {
        diag!("error: gateway passphrase change requires --confirm in non-interactive mode");
        return 1;
    }
    let dir = home.path();
    let (lock, root_file) = match lock_and_read_root(dir) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let (opened, current) = match open_with_current(&root_file, read_pass, is_tty) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let prepared = match prepare_change(opened, current, read_pass, random) {
        Ok(prepared) => prepared,
        Err(e) => {
            diag!("error: {}", sanitize_cli_echo(&e));
            return 1;
        }
    };
    if !crate::cli::operator_agrees(
        confirm,
        "passphrase change",
        CHANGE_QUESTION,
        CHANGE_ABORTED,
    ) {
        return 1;
    }
    match crate::cli_provider::stop_running_daemon(&lock, home.absolute()) {
        Ok(stopped) => write_change(dir, &prepared, &stopped, write_root, &CHANGE),
        Err(code) => code,
    }
}

/// Opens `root_file` with the current passphrase: three tries at a terminal, one in a pipe, where
/// another try would take the next line. An input that breaks a rule for passphrases counts as a
/// try, like one that does not open the hull. Returns the opened file and the passphrase that
/// opened it; `Err(1)` is a failure that is reported.
fn open_with_current(
    root_file: &RootFile,
    read_pass: crate::cli::PassphraseReader,
    is_tty: bool,
) -> Result<(OpenedRootFile<'_>, StablePassphrase), i32> {
    let attempts = if is_tty { 3 } else { 1 };
    for _ in 0..attempts {
        let current = match read_pass("Passphrase: ") {
            Ok(current) => current,
            Err(e @ SecretStoreError::PassphraseRejected(_)) => {
                diag!("error: {}", sanitize_cli_echo(&e.to_string()));
                continue;
            }
            Err(e) => {
                diag!("error: {}", sanitize_cli_echo(&e.to_string()));
                return Err(1);
            }
        };
        match root_file.open_to_change(&current) {
            Ok(opened) => return Ok((opened, current)),
            Err(OpenError::DoesNotOpen) => {
                diag!("error: {}", crate::cli_util::PASSPHRASE_DOES_NOT_OPEN);
            }
            Err(OpenError::Failed(e)) => {
                diag!("error: {}", derivation_failure(e));
                return Err(1);
            }
        }
    }
    Err(1)
}

/// What the replacement needs, computed before the question: the key of the chain and the new root
/// file.
struct PreparedChange {
    hmac_key: zeroize::Zeroizing<[u8; 32]>,
    replacement: RootFile,
}

/// Derives the key of the chain, reads the new passphrase and locks the master key with it
/// ([`OpenedRootFile::with_passphrase`]); if it is the current one, `current`, there is nothing to
/// change. A failure here leaves daemon, chain and file untouched. The current passphrase is
/// dropped after the comparison, the master key with `opened` at the end.
fn prepare_change(
    opened: OpenedRootFile<'_>,
    current: StablePassphrase,
    read_pass: crate::cli::PassphraseReader,
    random: crate::secret_store::RandomSource,
) -> Result<PreparedChange, String> {
    let hmac_key = opened.root().audit_hmac().map_err(derivation_failure)?;
    let new = read_new_passphrase(read_pass, &CHANGE_TEXTS)?;
    let same = new.stable().as_bytes() == current.as_bytes();
    drop(current);
    if same {
        return Err(SAME_PASSPHRASE.to_string());
    }
    let replacement = opened
        .with_passphrase(&new, random)
        .map_err(create_failure)?;
    Ok(PreparedChange {
        hmac_key,
        replacement,
    })
}

/// Writes the replacement of a hull under the audit lock: first the record `done` of `record` with
/// the chain saved, then the new root file through `write_root`. `stopped` is the proof that no
/// daemon runs with the old state. Returns the exit code.
fn write_change(
    dir: &Path,
    prepared: &PreparedChange,
    stopped: &DaemonStopped<'_>,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    record: &ChangeRecord,
) -> i32 {
    let audit_path = dir.join(AUDIT_FILE);
    let mut audit_lock = match AuditLock::acquire_blocking(&audit_path) {
        Ok(lock) => lock,
        Err(e) => {
            return crate::cli_provider::report_stopped(
                &format!("audit lock: {e}"),
                stopped.was_running(),
            )
        }
    };
    let mut ledger = match audit_lock.load(&prepared.hmac_key) {
        Ok(chain) => ChangeLedger::of(chain, audit_path, record.hull.action),
        Err(e) => {
            return crate::cli_provider::report_unloaded(&e, stopped.was_running());
        }
    };
    if let Err(e) = ledger.book(record.done, "") {
        return crate::cli_provider::report_stopped(
            &format!("{e} - {}", record.hull.unchanged),
            stopped.was_running(),
        );
    }
    match write_root(&dir.join(KEY_ROOT_FILE), &prepared.replacement.to_bytes()) {
        Ok(()) => report_changed(record, stopped),
        Err(WriteError::Unchanged(cause)) => book_unchanged(&mut ledger, record, &cause, stopped),
        Err(WriteError::Replaced(cause)) => report_replaced(&cause, record, stopped),
    }
}

/// The chain for a replacement under the audit lock, with its path; each record has the operator as
/// the subject and the action of the replaced hull.
struct ChangeLedger<'l> {
    chain: crate::audit::LockedChain<'l>,
    path: std::path::PathBuf,
    subject_id: String,
    action: &'static str,
}

impl<'l> ChangeLedger<'l> {
    fn of(
        chain: crate::audit::LockedChain<'l>,
        path: std::path::PathBuf,
        action: &'static str,
    ) -> Self {
        Self {
            chain,
            path,
            subject_id: crate::cli_provider::operator_id(),
            action,
        }
    }

    /// Appends a record of the kind `kind` with `detail` and saves the chain; the error names the
    /// step.
    fn book(&mut self, kind: EventKind, detail: &str) -> Result<(), String> {
        self.chain
            .append(&AuditEvent {
                event_kind: kind,
                policy_hash: crate::audit::POLICY_HASH_NONE,
                subject_id: &self.subject_id,
                action: self.action,
                decision: AuditDecision::None,
                reason_code: AuditReason::None,
                detail,
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .map_err(|e| format!("cannot append {}: {e}", kind.as_str()))?;
        self.chain
            .save_to_file(&self.path)
            .map_err(|e| format!("cannot save {}: {e}", kind.as_str()))
    }
}

/// Reports the replacement with the message of `record`, and how to start the daemon again if one
/// was running.
fn report_changed(record: &ChangeRecord, stopped: &DaemonStopped<'_>) -> i32 {
    out!("{}", record.report);
    if stopped.was_running() {
        out!("{}", record.hull.restart);
    }
    0
}

/// The replacement failed, and the root file is unchanged: appends the kind `failed` of `record`
/// with the cause, behind the record of the replacement. Returns the exit code 1.
fn book_unchanged(
    ledger: &mut ChangeLedger<'_>,
    record: &ChangeRecord,
    cause: &std::io::Error,
    stopped: &DaemonStopped<'_>,
) -> i32 {
    let failure = format!("cannot replace {KEY_ROOT_FILE}: {cause}");
    if let Err(e) = ledger.book(record.failed, &failure) {
        diag!(
            "warning: the audit chain records a change that did not take place: {}",
            sanitize_cli_echo(&e)
        );
    }
    crate::cli_provider::report_stopped(
        &format!("{failure} - {}", record.hull.unchanged),
        stopped.was_running(),
    )
}

/// The root file is replaced, but its directory is not synced: the new hull applies, and after a
/// power failure the old one can come back; running the command of `record` again writes the file
/// once more. Returns the exit code 1.
fn report_replaced(
    cause: &std::io::Error,
    record: &ChangeRecord,
    stopped: &DaemonStopped<'_>,
) -> i32 {
    let code = crate::cli_provider::report_stopped(
        &format!("{KEY_ROOT_FILE} replaced, directory sync failed: {cause}"),
        stopped.was_running(),
    );
    diag!(
        "hint:  {} - after a power loss the old one can apply again, so run '{}' again",
        record.hull.applies,
        record.rerun
    );
    code
}

/// Waits for `gateway.lock` and reads the root file again under it: with a copy read before the
/// lock, a state that was replaced in the meantime would still count. `Err(1)` is a failure that is
/// reported.
fn lock_and_read_root(dir: &Path) -> Result<(crate::cli_provider::GatewayLock, RootFile), i32> {
    let lock = crate::cli_provider::acquire_gateway_lock_blocking(dir).map_err(|e| {
        diag!("error: {}", sanitize_cli_echo(&e));
        1
    })?;
    let root_file = crate::cli_util::read_key_root(&dir.join(KEY_ROOT_FILE)).map_err(|e| {
        diag!("error: {}", sanitize_cli_echo(&e.to_string()));
        1
    })?;
    Ok((lock, root_file))
}

/// The question before the recovery.
const RECOVER_QUESTION: &str =
    "Set a new passphrase with the recovery key? A running daemon is stopped first. [y/N] ";

/// The texts of `passphrase recover`, where `Recovery key: ` asks for the key.
const RECOVER_TEXTS: SettingTexts = SettingTexts {
    prompt: "New passphrase: ",
    repeat_prompt: "Repeat new passphrase: ",
};

/// The message if the recovery key does not open the hull.
const RECOVERY_KEY_DOES_NOT_OPEN: &str = "key_root.bin does not open with this recovery key";

/// `gateway passphrase recover [--confirm]` sets a new passphrase with the recovery key if the old
/// one is forgotten: the same master key under the new one; the hull for the recovery key stays.
///
/// The steps are those of [`cmd_passphrase_change`], with the key in the place of the current
/// passphrase ([`open_with_recovery_key`]); in a pipe the key and twice the new passphrase come as
/// lines. The record is [`crate::audit::EventKind::PassphraseRecovered`].
pub(crate) fn cmd_passphrase_recover(
    home: &crate::cli_util::InitializedHome<'_>,
    read_line: crate::cli::SecretLineReader,
    read_pass: crate::cli::PassphraseReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> i32 {
    if !confirm && !is_tty {
        diag!("error: gateway passphrase recover requires --confirm in non-interactive mode");
        return 1;
    }
    let dir = home.path();
    let (lock, root_file) = match lock_and_read_root(dir) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let opened = match open_with_recovery_key(&root_file, read_line, is_tty) {
        Ok(opened) => opened,
        Err(code) => return code,
    };
    let prepared = match prepare_recovery(opened, read_pass, random) {
        Ok(prepared) => prepared,
        Err(e) => {
            diag!("error: {}", sanitize_cli_echo(&e));
            return 1;
        }
    };
    if !crate::cli::operator_agrees(
        confirm,
        "passphrase recover",
        RECOVER_QUESTION,
        CHANGE_ABORTED,
    ) {
        return 1;
    }
    match crate::cli_provider::stop_running_daemon(&lock, home.absolute()) {
        Ok(stopped) => write_change(dir, &prepared, &stopped, write_root, &RECOVER),
        Err(code) => code,
    }
}

/// Opens `root_file` with the recovery key: three tries at a terminal, one in a pipe, where another
/// try would take the line of the new passphrase. A key in the wrong form counts as a try, like one
/// that does not open the hull. `Err(1)` is a failure that is reported.
fn open_with_recovery_key(
    root_file: &RootFile,
    read_line: crate::cli::SecretLineReader,
    is_tty: bool,
) -> Result<OpenedRootFile<'_>, i32> {
    let attempts = if is_tty { 3 } else { 1 };
    for _ in 0..attempts {
        let line = read_line("Recovery key: ").map_err(|e| {
            diag!("error: recovery key: {}", sanitize_cli_echo(&e.to_string()));
            1
        })?;
        let key = match RecoveryKey::parse(&line) {
            Ok(key) => key,
            Err(e) => {
                diag!("error: recovery key: {e}");
                continue;
            }
        };
        match root_file.open_to_recover(&key) {
            Ok(opened) => return Ok(opened),
            Err(OpenError::DoesNotOpen) => diag!("error: {RECOVERY_KEY_DOES_NOT_OPEN}"),
            Err(OpenError::Failed(e)) => {
                diag!("error: {}", derivation_failure(e));
                return Err(1);
            }
        }
    }
    Err(1)
}

/// Derives the key of the chain, reads the new passphrase and locks the master key with it
/// ([`OpenedRootFile::with_passphrase`]); there is no comparison with the forgotten one. A failure
/// here leaves daemon, chain and file untouched; the master key is dropped with `opened` at the
/// end.
fn prepare_recovery(
    opened: OpenedRootFile<'_>,
    read_pass: crate::cli::PassphraseReader,
    random: crate::secret_store::RandomSource,
) -> Result<PreparedChange, String> {
    let hmac_key = opened.root().audit_hmac().map_err(derivation_failure)?;
    let new = read_new_passphrase(read_pass, &RECOVER_TEXTS)?;
    let replacement = opened
        .with_passphrase(&new, random)
        .map_err(create_failure)?;
    Ok(PreparedChange {
        hmac_key,
        replacement,
    })
}

/// `gateway recovery-key check`: whether the recovery key opens the root file. It reads the key
/// once, writes nothing and records nothing; exit 0 if the key opens it, otherwise 1.
pub(crate) fn cmd_recovery_key_check(
    home: &crate::cli_util::RootedHome<'_>,
    read_line: crate::cli::SecretLineReader,
) -> i32 {
    let line = match read_line("Recovery key: ") {
        Ok(line) => line,
        Err(e) => {
            diag!("error: recovery key: {}", sanitize_cli_echo(&e.to_string()));
            return 1;
        }
    };
    let key = match RecoveryKey::parse(&line) {
        Ok(key) => key,
        Err(e) => {
            diag!("error: recovery key: {e}");
            return 1;
        }
    };
    match home.root_file().open_to_recover(&key) {
        Ok(_) => {
            out!("the recovery key opens {KEY_ROOT_FILE}");
            0
        }
        Err(OpenError::DoesNotOpen) => {
            diag!("error: {RECOVERY_KEY_DOES_NOT_OPEN}");
            1
        }
        Err(OpenError::Failed(e)) => {
            diag!("error: {}", derivation_failure(e));
            1
        }
    }
}

/// The question before the recovery key is replaced: the old one then opens only earlier copies of
/// the root file.
const REPLACE_QUESTION: &str = "Replace the recovery key? The old one then opens only earlier \
     copies of key_root.bin. A running daemon is stopped first. [y/N] ";

/// The message if the operator says no to the replacement.
const REPLACE_ABORTED: &str = "aborted - recovery key unchanged";

/// The refusal if the new recovery key is the current one, for the command and for the route of the
/// daemon.
pub(crate) const SAME_RECOVERY_KEY: &str =
    "the new recovery key is the current one - nothing written";

/// `gateway recovery-key replace [--confirm]` replaces the hull for the recovery key in
/// `key_root.bin`: the same master key under a new key; the hull for the passphrase stays. The old
/// key does not open the file after that.
///
/// The steps are those of [`cmd_passphrase_change`]: the current passphrase is checked against the
/// root file read under the lock, and only then the new key is made ([`prepare_replace`]), so none
/// is shown without the passphrase. In a pipe the passphrase and the key from
/// `gateway recovery-key propose` come as lines. The record is
/// [`crate::audit::EventKind::RecoveryKeyReplaced`].
pub(crate) fn cmd_recovery_key_replace(
    home: &crate::cli_util::InitializedHome<'_>,
    read_pass: crate::cli::PassphraseReader,
    read_line: crate::cli::SecretLineReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
    write_root: fn(&Path, &[u8]) -> Result<(), WriteError>,
    confirm: bool,
) -> i32 {
    if !confirm && !is_tty {
        diag!("error: gateway recovery-key replace requires --confirm in non-interactive mode");
        return 1;
    }
    let dir = home.path();
    let (lock, root_file) = match lock_and_read_root(dir) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let opened = match open_with_current(&root_file, read_pass, is_tty) {
        Ok((opened, current)) => {
            drop(current);
            opened
        }
        Err(code) => return code,
    };
    let prepared = match prepare_replace(&root_file, opened, read_line, random, is_tty) {
        Ok(prepared) => prepared,
        Err(e) => {
            diag!("error: {}", sanitize_cli_echo(&e));
            return 1;
        }
    };
    if !crate::cli::operator_agrees(
        confirm,
        "recovery-key replace",
        REPLACE_QUESTION,
        REPLACE_ABORTED,
    ) {
        return 1;
    }
    match crate::cli_provider::stop_running_daemon(&lock, home.absolute()) {
        Ok(stopped) => write_change(dir, &prepared, &stopped, write_root, &REPLACE),
        Err(code) => code,
    }
}

/// Derives the key of the chain, gets the new recovery key ([`read_new_recovery_key`]) and locks
/// the master key with it ([`OpenedRootFile::with_recovery_key`]). If the new one opens the hull
/// for the recovery key in `root_file`, it is the current one, which would stay valid, so there is
/// nothing to change. A failure here leaves daemon, chain and file untouched; the master key is
/// dropped with `opened` at the end.
fn prepare_replace(
    root_file: &RootFile,
    opened: OpenedRootFile<'_>,
    read_line: crate::cli::SecretLineReader,
    random: crate::secret_store::RandomSource,
    is_tty: bool,
) -> Result<PreparedChange, String> {
    let hmac_key = opened.root().audit_hmac().map_err(derivation_failure)?;
    let new = read_new_recovery_key(read_line, random, is_tty, &REPLACE_KEY_TEXTS)?;
    match root_file.open_to_recover(&new) {
        Ok(_) => Err(SAME_RECOVERY_KEY.to_string()),
        Err(OpenError::DoesNotOpen) => Ok(()),
        Err(OpenError::Failed(e)) => Err(derivation_failure(e)),
    }?;
    let replacement = opened
        .with_recovery_key(&new, random)
        .map_err(create_failure)?;
    Ok(PreparedChange {
        hmac_key,
        replacement,
    })
}

/// The message if the operator says no to the reset.
const RESET_ABORTED: &str = "aborted - nothing was deleted";

/// What the reset does to the disk: [`ResetIo::system`] in the program; with it, cells make a
/// single entry fail.
pub(crate) struct ResetIo {
    /// Removes a file or a socket.
    remove_file: fn(&Path) -> std::io::Result<()>,
    /// Removes an empty directory.
    remove_dir: fn(&Path) -> std::io::Result<()>,
    /// Syncs the directory that contains the path.
    sync_parent: fn(&Path) -> std::io::Result<()>,
}

impl ResetIo {
    /// The real effects; `persist.rs::fsync_dir` syncs.
    pub(crate) fn system() -> Self {
        Self {
            remove_file: |path| std::fs::remove_file(path),
            remove_dir: |path| std::fs::remove_dir(path),
            sync_parent: crate::persist::fsync_dir,
        }
    }
}

/// `gateway reset [--confirm]` deletes the home with everything that the gateway creates in it, its
/// socket directory next to it, the lines of the home in `~/.bashrc`, and its process wrappers in
/// `~/.claude/settings.json` and, if the home has a start file, in
/// `~/.config/Code/User/settings.json`. After that `gateway init` sets up a new one. Copies of the
/// home and archives from `--archive-dir` stay, and the content of deleted files is not
/// overwritten.
///
/// Without a terminal `--confirm` is required before anything else. Nothing is deleted without a
/// usable `HOME`, with a line or a process wrapper that cannot be removed ([`reset_user_files`]),
/// with an entry that the gateway does not create ([`take_inventory`]), or with an entry of the
/// home that gets into a file of the account during the reset ([`remove_user_entries`]).
///
/// Under `gateway.lock` it reads the root file again, asks at the terminal and stops a running
/// daemon; [`reset_stopped`] does the rest, and `io` has the effects in the home.
pub(crate) fn cmd_reset(
    home: &crate::cli_util::RootedHome<'_>,
    is_tty: bool,
    io: &ResetIo,
    confirm: bool,
    user_home: &crate::cli_util::UserHome,
) -> i32 {
    if !confirm && !is_tty {
        diag!("error: gateway reset requires --confirm in non-interactive mode");
        return 1;
    }
    let dir = home.path();
    let files = match reset_user_files(user_home, dir) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let socket_dir = crate::cli_util::SocketPath::hardened(home.absolute())
        .map(|socket| socket.dir().as_path().to_path_buf());
    let uid = crate::cli_util::process_uid();
    let first = match checked_inventory(dir, socket_dir.as_deref(), uid) {
        Ok(plan) => plan,
        Err(code) => return code,
    };
    let (lock, _) = match lock_and_read_root(dir) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let question = reset_question(
        dir,
        first.socket_dir.as_ref().map(|(path, _)| path.as_path()),
        files.lines.then_some(files.rc.as_path()),
        files.starter.then_some(files.settings.as_path()),
        files.vscode_starter.then_some(files.vscode.as_path()),
    );
    if !crate::cli::operator_agrees(confirm, "gateway reset", &question, RESET_ABORTED) {
        return 1;
    }
    match crate::cli_provider::stop_running_daemon(&lock, home.absolute()) {
        Ok(_stopped) => reset_stopped(dir, socket_dir.as_deref(), uid, io, &files),
        Err(code) => code,
    }
}

/// The end of every refusal of the reset before anything is removed.
const NOTHING_DELETED: &str = "nothing was deleted";

/// The end of a refusal at one of the `settings.json` after the reset has removed something from a
/// file of the account before it.
const NOTHING_ELSE_DELETED: &str = "nothing else was deleted";

/// The message of the reset without a usable `HOME`.
const HOME_NOT_ABSOLUTE_FOR_RESET: &str = "error: HOME must be an absolute path without '..' - \
                                           cannot find ~/.bashrc, ~/.claude/settings.json and \
                                           ~/.config/Code/User/settings.json";

/// The files of the account that the reset changes: `~/.bashrc`, `~/.claude/settings.json` and
/// `~/.config/Code/User/settings.json`, each with whether it has entries of the home before the
/// question, which names only these.
struct UserFiles {
    rc: PathBuf,
    lines: bool,
    settings: PathBuf,
    starter: bool,
    vscode: PathBuf,
    vscode_starter: bool,
}

/// The files of the account for the reset of the home `dir`; without a usable `HOME`, or with a
/// line or a process wrapper of the home that cannot be removed, the refusal is reported
/// (`Err(1)`).
fn reset_user_files(user_home: &crate::cli_util::UserHome, dir: &Path) -> Result<UserFiles, i32> {
    let (Some(rc), Some(claude), Some(code)) =
        (user_home.bashrc(), user_home.claude(), user_home.vscode())
    else {
        diag!("{HOME_NOT_ABSOLUTE_FOR_RESET}");
        diag!("hint:  set HOME to your home directory; {NOTHING_DELETED}");
        return Err(1);
    };
    let lines = crate::cli_provider::door::has_removable_lines(&rc, dir, NOTHING_DELETED)?;
    let settings = crate::cli_provider::door::settings_in(&claude);
    let starter =
        crate::cli_provider::door::has_removable_starter(&settings, dir, NOTHING_DELETED)?;
    let vscode = crate::cli_provider::door::settings_in(&code);
    let vscode_starter =
        crate::cli_provider::door::vscode_starter_removal(&vscode, dir, NOTHING_DELETED)?.is_some();
    Ok(UserFiles {
        rc,
        lines,
        settings,
        starter,
        vscode,
        vscode_starter,
    })
}

/// The reset after the stop, under `gateway.lock`: it takes the lock of the chain without waiting,
/// takes the inventory again, removes the entries of the home from the files of the account
/// ([`remove_user_entries`]) and then deletes ([`delete_everything`]). Returns the exit code.
fn reset_stopped(
    dir: &Path,
    socket_dir: Option<&Path>,
    uid: u32,
    io: &ResetIo,
    files: &UserFiles,
) -> i32 {
    let _chain = match lock_chain(dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let plan = match checked_inventory(dir, socket_dir, uid) {
        Ok(plan) => plan,
        Err(code) => return code,
    };
    if let Err(code) = remove_user_entries(files, dir) {
        return code;
    }
    delete_everything(dir, &plan, io)
}

/// Removes the lines of the home `dir` from `~/.bashrc` and its process wrappers from
/// `~/.claude/settings.json` and `~/.config/Code/User/settings.json`, and names what it removes.
///
/// All three files are planned before one is written: if one has an entry of the home that the
/// check before the question did not see ([`UserFiles`]), the refusal is reported. If a file fails
/// after another one was changed, the consequence says so. `Err` is the exit code.
fn remove_user_entries(files: &UserFiles, dir: &Path) -> Result<(), i32> {
    let lines = crate::cli_provider::door::lines_removal(&files.rc, dir, NOTHING_DELETED)?;
    let starter =
        crate::cli_provider::door::starter_removal(&files.settings, dir, NOTHING_DELETED)?;
    let vscode =
        crate::cli_provider::door::vscode_starter_removal(&files.vscode, dir, NOTHING_DELETED)?;
    if lines.is_some() && !files.lines {
        return Err(refuse_added(&files.rc, "lines of this home were"));
    }
    if starter.is_some() && !files.starter {
        return Err(refuse_added(
            &files.settings,
            "the process wrapper of this home was",
        ));
    }
    if vscode.is_some() && !files.vscode_starter {
        return Err(refuse_added(
            &files.vscode,
            "the process wrapper of this home was",
        ));
    }
    let removed_lines = lines.is_some();
    if let Some(found) = lines {
        crate::cli_provider::door::apply_lines_removal(&files.rc, found, NOTHING_DELETED)?;
        out!(
            "removed: lines of this home from {}",
            sanitize_path_display(&files.rc)
        );
    }
    let after = |removed: bool| {
        if removed {
            NOTHING_ELSE_DELETED
        } else {
            NOTHING_DELETED
        }
    };
    let removed_starter = remove_starter_from(&files.settings, starter, after(removed_lines))?;
    remove_starter_from(
        &files.vscode,
        vscode,
        after(removed_lines || removed_starter),
    )?;
    Ok(())
}

/// Removes the process wrapper `found` from `file` and says so; `false` if there is none. A failure
/// is reported with the consequence `consequence`, and `Err` is the exit code.
fn remove_starter_from(
    file: &Path,
    found: Option<crate::cli_provider::door::StarterRemoval>,
    consequence: &str,
) -> Result<bool, i32> {
    let Some(found) = found else {
        return Ok(false);
    };
    crate::cli_provider::door::apply_starter_removal(file, found, consequence)?;
    out!(
        "removed: process wrapper of this home from {}",
        sanitize_path_display(file)
    );
    Ok(true)
}

/// Reports that `what` was added to `file` during the reset; returns the exit code
/// 1.
fn refuse_added(file: &Path, what: &str) -> i32 {
    diag!(
        "error: {what} added to {} while reset was running",
        sanitize_path_display(file)
    );
    diag!("hint:  run 'gateway reset' again; {NOTHING_DELETED}");
    1
}

/// The question before the reset. It also names the socket directory `socket_dir` if it exists,
/// `bashrc` if it has lines of the home, and `settings` and `vscode` if they have its process
/// wrapper.
fn reset_question(
    home: &Path,
    socket_dir: Option<&Path>,
    bashrc: Option<&Path>,
    settings: Option<&Path>,
    vscode: Option<&Path>,
) -> String {
    let also = socket_dir.map_or(String::new(), |dir| {
        format!(", and the socket directory {}", sanitize_path_display(dir))
    });
    let lines = bashrc.map_or(String::new(), |rc| {
        format!(
            ", and the lines of this home in {}",
            sanitize_path_display(rc)
        )
    });
    let starter = |found: Option<&Path>| {
        found.map_or(String::new(), |file| {
            format!(
                ", and the process wrapper of this home in {}",
                sanitize_path_display(file)
            )
        })
    };
    let starters = format!("{}{}", starter(settings), starter(vscode));
    format!(
        "Delete {} and everything in it{also}{lines}{starters}? Copies of this folder and \
         archives stored elsewhere with --archive-dir stay. A running daemon is stopped first. \
         [y/N] ",
        sanitize_path_display(home)
    )
}

/// Takes the lock of the chain without waiting; if somebody else holds it or it cannot be taken,
/// the refusal is reported (`Err(1)`).
fn lock_chain(dir: &Path) -> Result<AuditLock, i32> {
    AuditLock::try_acquire(&dir.join(AUDIT_FILE)).map_err(|e| {
        match e {
            crate::audit::TryLockError::Busy => diag!(
                "error: another gateway process is using the audit log - try again when it has \
                 finished; nothing was deleted"
            ),
            crate::audit::TryLockError::Failed(e) => diag!(
                "error: audit lock: {}; nothing was deleted",
                sanitize_cli_echo(&e.to_string())
            ),
        }
        1
    })
}

/// The kind of an entry, without following a symlink.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
enum EntryKind {
    File,
    Directory,
    Socket,
    /// A symlink or any other kind.
    Other,
}

impl EntryKind {
    fn of(kind: std::fs::FileType) -> Self {
        use std::os::unix::fs::FileTypeExt;
        if kind.is_file() {
            Self::File
        } else if kind.is_dir() {
            Self::Directory
        } else if kind.is_socket() {
            Self::Socket
        } else {
            Self::Other
        }
    }
}

/// What an entry of the home is for the reset.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum HomeEntry {
    /// A file or the socket of the gateway: deleted before the root file.
    Plain,
    /// The archive: deleted after its files and before the root file.
    Archive,
    /// The root file or a lock that the reset holds: deleted last ([`delete_everything`]).
    Last,
    /// Not created by the gateway.
    Foreign,
}

/// The files that the gateway writes in the home with `persist.rs::atomic_write` or
/// `persist.rs::replace_unchanged`: only these have a temp file (`persist.rs::is_tmp_of`). ⛔ A file
/// of the gateway that is missing here would stop the reset as a foreign one.
fn atomic_targets() -> Vec<String> {
    let audit = Path::new(AUDIT_FILE);
    let derived = [
        crate::audit::rotate_tmp_path(audit),
        crate::cli_provider::backup_path(Path::new(CONFIG_FILE)),
        crate::cli_provider::backup_path(Path::new(POLICY_FILE)),
    ];
    [
        AUDIT_FILE,
        crate::audit::AUDIT_ANCHOR_FILE,
        KEY_ROOT_FILE,
        CONFIG_FILE,
        POLICY_FILE,
        KILL_SWITCH_SIG_FILE,
        KILL_SWITCH_FILE,
        kill_switch::INTENT_FILE,
        crate::secret_store::INTENT_FILE,
        crate::secret_store::SECRET_STORE_FILE,
        crate::cli_provider::door::STORED_SETTING_FILE,
        crate::cli_provider::door::PREPARED_SETTING_FILE,
        crate::cli_provider::door::START_FILE,
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(
        derived
            .iter()
            .map(|path| path.to_string_lossy().into_owned()),
    )
    .collect()
}

/// The other files of the gateway in the home that are deleted before the root file: written
/// without a temp file, renamed, created as a lock, or, for the checksum of the program, put there
/// by the operator.
fn other_plain_files() -> Vec<String> {
    let derived = [
        crate::audit::corrupted_audit_path(Path::new(AUDIT_FILE)),
        crate::secret_store::lock_path(Path::new(crate::secret_store::SECRET_STORE_FILE)),
    ];
    [
        crate::cli_util::PID_FILE,
        crate::abort::NOTE_FILE,
        crate::cli::BINARY_HASH_FILE,
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(
        derived
            .iter()
            .map(|path| path.to_string_lossy().into_owned()),
    )
    .collect()
}

/// The two locks that the reset holds: `gateway.lock` and the lock of the chain.
fn held_lock_names() -> [String; 2] {
    [
        crate::cli_util::GATEWAY_LOCK_FILE.to_owned(),
        crate::audit::audit_lock_path(Path::new(AUDIT_FILE))
            .to_string_lossy()
            .into_owned(),
    ]
}

/// What the entry `name` of the kind `kind` in the home is for the reset, only by its name and
/// kind.
fn classify_home_entry(name: &str, kind: EntryKind) -> HomeEntry {
    let targets = atomic_targets();
    let plain_file = targets
        .iter()
        .chain(&other_plain_files())
        .any(|file| file == name)
        || targets
            .iter()
            .any(|target| crate::persist::is_tmp_of(name, target));
    let last = name == KEY_ROOT_FILE || held_lock_names().iter().any(|lock| lock == name);
    match kind {
        EntryKind::File if last => HomeEntry::Last,
        EntryKind::File if plain_file => HomeEntry::Plain,
        EntryKind::Socket if name == crate::cli_util::SOCKET_FILE => HomeEntry::Plain,
        EntryKind::Directory if name == crate::cli_util::AUDIT_ARCHIVE_DIR => HomeEntry::Archive,
        _ => HomeEntry::Foreign,
    }
}

/// Whether the entry `name` of the kind `kind` in the archive comes from the gateway: a file with a
/// name that the rotation writes (`audit_rotation.rs::parse_archive_first_seq`).
fn archive_entry_belongs(name: &str, kind: EntryKind) -> bool {
    kind == EntryKind::File && crate::audit::parse_archive_first_seq(name).is_some()
}

/// Whether the entry `name` of the kind `kind` in the socket directory comes from the gateway: only
/// the socket does.
fn socket_dir_entry_belongs(name: &str, kind: EntryKind) -> bool {
    kind == EntryKind::Socket && name == crate::cli_util::SOCKET_FILE
}

/// An entry of a directory as the inventory sees it.
struct Entry {
    path: PathBuf,
    /// `None` if the name is not UTF-8; then it is none of the gateway.
    name: Option<String>,
    kind: EntryKind,
}

/// The entries of `dir`, without following a symlink. `Err` is the message.
fn entries_of(dir: &Path) -> Result<Vec<Entry>, String> {
    let failed = |e: std::io::Error| format!("cannot read {}: {e}", sanitize_path_display(dir));
    std::fs::read_dir(dir)
        .map_err(failed)?
        .map(|entry| {
            let entry = entry.map_err(failed)?;
            let kind = entry.file_type().map_err(failed)?;
            Ok(Entry {
                path: entry.path(),
                name: entry.file_name().into_string().ok(),
                kind: EntryKind::of(kind),
            })
        })
        .collect()
}

/// The entries of `dir`, split into the ones that come from the gateway according to `belongs` and
/// the foreign ones.
fn split_entries(
    dir: &Path,
    belongs: fn(&str, EntryKind) -> bool,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let (own, foreign): (Vec<Entry>, Vec<Entry>) =
        entries_of(dir)?.into_iter().partition(|entry| {
            entry
                .name
                .as_deref()
                .is_some_and(|name| belongs(name, entry.kind))
        });
    let paths = |entries: Vec<Entry>| -> Vec<PathBuf> {
        entries.into_iter().map(|entry| entry.path).collect()
    };
    Ok((paths(own), paths(foreign)))
}

/// Whether `dir` is a real directory of the account `uid`; `false` if it does not exist.
fn own_directory(dir: &Path, uid: u32) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => Ok(meta.is_dir() && meta.uid() == uid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "cannot inspect {}: {e}",
            sanitize_path_display(dir)
        )),
    }
}

/// What the reset deletes before the root file.
#[derive(Default)]
struct ResetPlan {
    /// The files and the socket in the home.
    plain: Vec<PathBuf>,
    /// The archive with its files, if it exists.
    archive: Option<(PathBuf, Vec<PathBuf>)>,
    /// The socket directory next to the home with the socket, if it belongs to the account.
    socket_dir: Option<(PathBuf, Vec<PathBuf>)>,
}

/// The inventory: the plan and the foreign entries.
#[derive(Default)]
struct Inventory {
    plan: ResetPlan,
    foreign: Vec<PathBuf>,
}

/// Takes the inventory: every entry of the home and of its archive, and the socket directory
/// `socket_dir`, but only if it is a real directory of the account `uid`; otherwise it is left
/// alone. It only reads; `Err` is the message.
fn take_inventory(dir: &Path, socket_dir: Option<&Path>, uid: u32) -> Result<Inventory, String> {
    let mut inventory = Inventory::default();
    for entry in entries_of(dir)? {
        let class = entry.name.as_deref().map_or(HomeEntry::Foreign, |name| {
            classify_home_entry(name, entry.kind)
        });
        match class {
            HomeEntry::Plain => inventory.plan.plain.push(entry.path),
            HomeEntry::Archive => {
                let (files, foreign) = split_entries(&entry.path, archive_entry_belongs)?;
                inventory.foreign.extend(foreign);
                inventory.plan.archive = Some((entry.path, files));
            }
            HomeEntry::Last => {}
            HomeEntry::Foreign => inventory.foreign.push(entry.path),
        }
    }
    if let Some(socket_dir) = socket_dir {
        if own_directory(socket_dir, uid)? {
            let (sockets, foreign) = split_entries(socket_dir, socket_dir_entry_belongs)?;
            inventory.foreign.extend(foreign);
            inventory.plan.socket_dir = Some((socket_dir.to_path_buf(), sockets));
        }
    }
    inventory.plan.plain.sort();
    inventory.foreign.sort();
    Ok(inventory)
}

/// The inventory ([`take_inventory`]) as a plan; a foreign entry or an error while reading is
/// reported (`Err(1)`) before anything is deleted.
fn checked_inventory(dir: &Path, socket_dir: Option<&Path>, uid: u32) -> Result<ResetPlan, i32> {
    let inventory = take_inventory(dir, socket_dir, uid).map_err(|e| {
        diag!("error: {}; nothing was deleted", sanitize_cli_echo(&e));
        1
    })?;
    if inventory.foreign.is_empty() {
        return Ok(inventory.plan);
    }
    for path in &inventory.foreign {
        diag!(
            "error: not created by the gateway: {}",
            sanitize_path_display(path)
        );
    }
    diag!(
        "hint:  move these entries elsewhere, then run 'gateway reset' again; nothing was deleted"
    );
    Err(1)
}

/// An entry that could not be deleted.
struct DeleteFailure {
    path: PathBuf,
    error: std::io::Error,
}

/// What is left to do after an entry could not be deleted.
enum Remedy {
    /// The root file is still there: a second `gateway reset` goes on.
    RunAgain,
    /// The root file is deleted: the directory is no home any more.
    ByHand,
}

/// What became of the home after everything in it was deleted.
enum HomeAfter {
    Removed,
    /// It stays, empty: removing it failed for another reason than an entry in it, for example
    /// because of the parent directory.
    Stays(std::io::Error),
}

/// Removes the entry `path` with `remove`; it is no error if it is gone already.
fn remove_present(
    remove: fn(&Path) -> std::io::Result<()>,
    path: &Path,
) -> Result<(), DeleteFailure> {
    match remove(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(DeleteFailure {
            path: path.to_path_buf(),
            error,
        }),
        _ => Ok(()),
    }
}

/// Deletes what comes before the root file: the files and the socket in the home, the archive after
/// its files, the socket directory after its socket.
fn delete_before_root(plan: &ResetPlan, io: &ResetIo) -> Result<(), DeleteFailure> {
    for path in &plan.plain {
        remove_present(io.remove_file, path)?;
    }
    for (dir, files) in plan.archive.iter().chain(&plan.socket_dir) {
        for path in files {
            remove_present(io.remove_file, path)?;
        }
        remove_present(io.remove_dir, dir)?;
    }
    Ok(())
}

/// Deletes the locks of [`held_lock_names`]. ⛔ Only after the root file: if one were deleted
/// before, another command would create a new file of that name and run at the same time as the
/// reset, on a home that still counts as one.
fn delete_held_locks(dir: &Path, io: &ResetIo) -> Result<(), DeleteFailure> {
    held_lock_names()
        .iter()
        .try_for_each(|name| remove_present(io.remove_file, &dir.join(name)))
}

/// Removes the empty home `dir`. It is an error if there is an entry in it again; if it fails for
/// another reason, the home stays, empty.
fn remove_home(dir: &Path, io: &ResetIo) -> Result<HomeAfter, DeleteFailure> {
    match (io.remove_dir)(dir) {
        Ok(()) => Ok(HomeAfter::Removed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HomeAfter::Removed),
        Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => Err(DeleteFailure {
            path: dir.to_path_buf(),
            error,
        }),
        Err(e) => Ok(HomeAfter::Stays(e)),
    }
}

/// Deletes according to `plan`: everything that comes before the root file
/// ([`delete_before_root`]), the root file and the held locks ([`delete_held_locks`]); then it
/// syncs the home, removes it ([`remove_home`]) and syncs its parent directory. Until the root file
/// is deleted, a second `gateway reset` continues one that was interrupted. Returns the exit code.
fn delete_everything(dir: &Path, plan: &ResetPlan, io: &ResetIo) -> i32 {
    let root = dir.join(KEY_ROOT_FILE);
    if let Err(failure) =
        delete_before_root(plan, io).and_then(|()| remove_present(io.remove_file, &root))
    {
        return report_failure(&failure, Remedy::RunAgain, dir);
    }
    if let Err(failure) = delete_held_locks(dir, io) {
        return report_failure(&failure, Remedy::ByHand, dir);
    }
    sync_reported(io, &root);
    let after = match remove_home(dir, io) {
        Ok(after) => after,
        Err(failure) => return report_failure(&failure, Remedy::ByHand, dir),
    };
    sync_reported(io, dir);
    report_reset(dir, plan, &after)
}

/// Syncs the directory that contained the deleted entry `deleted`. An error is only a warning: the
/// entry is deleted, but after a power failure it can come back.
fn sync_reported(io: &ResetIo, deleted: &Path) {
    if let Err(e) = (io.sync_parent)(deleted) {
        diag!(
            "warning: directory sync failed after deleting {}: {} - after a power loss deleted \
             entries can reappear",
            sanitize_path_display(deleted),
            sanitize_cli_echo(&e.to_string())
        );
    }
}

/// Reports an entry that could not be deleted, with `remedy`; returns the exit code
/// 1.
fn report_failure(failure: &DeleteFailure, remedy: Remedy, home: &Path) -> i32 {
    diag!(
        "error: cannot delete {}: {}",
        sanitize_path_display(&failure.path),
        sanitize_cli_echo(&failure.error.to_string())
    );
    match remedy {
        Remedy::RunAgain => diag!(
            "hint:  fix the cause, then run 'gateway reset' again - it continues where it stopped"
        ),
        Remedy::ByHand => diag!(
            "hint:  the folder is no longer a gateway home - delete what is left in it by hand: {}",
            sanitize_path_display(home)
        ),
    }
    1
}

/// Reports the reset on stdout, one line for each place that was deleted; returns the exit code
/// 0.
fn report_reset(home: &Path, plan: &ResetPlan, after: &HomeAfter) -> i32 {
    match after {
        HomeAfter::Removed => out!("deleted: {}", sanitize_path_display(home)),
        HomeAfter::Stays(e) => out!(
            "deleted everything in {} - the folder stays: {}",
            sanitize_path_display(home),
            sanitize_cli_echo(&e.to_string())
        ),
    }
    if let Some((socket_dir, _)) = &plan.socket_dir {
        out!("deleted: {}", sanitize_path_display(socket_dir));
    }
    out!("next: gateway init");
    0
}

#[cfg(test)]
#[path = "cli_init_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cli_init_failure_tests.rs"]
mod failure_tests;
