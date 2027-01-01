//! The commands `policy show`, `policy validate`, `policy confirm` and `policy hash`.
//!
//! A child module of `cli`, whose private items it sees through `use super::*`; `pub(super)` is
//! what `cli` or its cells need.

use super::*;

/// The remedy for a policy that is there and does not load.
pub(crate) const CORRECT_POLICY_HINT: &str = "correct policy.json or restore it from your backup";

/// The remedy if the rules `policy` are for another account than `own`, as in a copy of the home
/// from a computer where the account has another number: `own` is missing as a subject or in the
/// bindings, and they name exactly one other account (`uid:<number>`). `None` in every other case:
/// with several others nobody can say which one to replace.
///
/// ⛔ The app reads both accounts from this sentence (`other_account` in `gui/src/program.rs`).
pub(crate) fn other_account_remedy(
    policy: &crate::policy_schema::Policy,
    own: &str,
) -> Option<String> {
    let subjects = || policy.subjects.iter().map(|subject| subject.id.as_str());
    let bound = || policy.bindings.iter().map(|b| b.subject_id.as_str());
    if subjects().any(|id| id == own) && bound().any(|id| id == own) {
        return None;
    }
    let is_account = |id: &str| {
        id.strip_prefix("uid:")
            .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut others: Vec<&str> = subjects()
        .chain(bound())
        .filter(|id| *id != own && is_account(id))
        .collect();
    others.sort_unstable();
    others.dedup();
    let [other] = others[..] else {
        return None;
    };
    Some(format!(
        "the rules are for another account - replace {other} with {own} everywhere in \
         {POLICY_FILE}, then run 'gateway policy confirm'"
    ))
}

/// The remedy for a policy that is missing in the home `dir`.
pub(crate) fn missing_policy_hint(dir: &Path) -> String {
    format!(
        "restore {POLICY_FILE} from your backup, or place a valid one in {}",
        sanitize_path_display(dir)
    )
}

/// The remedy for a policy that cannot be read because of `error` in the home `dir`: for a missing
/// one, and for one that is too long or no text; the text of every other error names what is wrong
/// with the file itself, such as its rights.
pub(crate) fn unread_policy_hint(dir: &Path, error: &crate::cli_util::ReadError) -> Option<String> {
    use crate::cli_util::ReadError as E;
    match error {
        E::NotFound => Some(missing_policy_hint(dir)),
        E::TooLarge { .. } | E::InvalidUtf8 | E::NotRegularFile => {
            Some(CORRECT_POLICY_HINT.to_owned())
        }
        E::MagicPath | E::Io(_) => None,
    }
}

/// Reports that the policy of the home `dir` cannot be read because of `error`, and below it what
/// helps ([`unread_policy_hint`]).
pub(crate) fn report_unread_policy(dir: &Path, error: &crate::cli_util::ReadError) {
    diag!(
        "error: cannot read policy: {}",
        crate::sanitize::sanitize_cli_echo(&error.to_string())
    );
    if let Some(hint) = unread_policy_hint(dir, error) {
        diag!("hint:  {hint}");
    }
}

/// The remedy for a policy that is not activated because of `error`, if the file itself is at
/// fault: no JSON, or against the schema.
pub(crate) fn activation_hint(
    error: &crate::cli_util::PolicyActivationError,
) -> Option<&'static str> {
    use crate::cli_util::PolicyActivationError as E;
    matches!(error, E::Hash(_) | E::Invalid(_)).then_some(CORRECT_POLICY_HINT)
}

/// Prints the summary (`cli_util::policy_summary`, the ONE source for `policy show`,
/// `policy validate` and the routes of the daemon): ONLY numbers, booleans and the `cap_regime`
/// checked by the load, so no unchecked text of a policy reaches the terminal.
fn print_policy_summary(summary: &crate::cli_util::PolicySummary) {
    out!("  offline_mode:              {}", summary.offline_mode);
    out!(
        "  allow_non_public_ips:      {}",
        summary.allow_non_public_ips
    );
    out!(
        "  require_cert_fingerprints: {}",
        summary.require_cert_fingerprints
    );
    out!("  audit.cap_regime:          {}", summary.cap_regime);
    out!(
        "  subjects/roles/capabilities/bindings: {}/{}/{}/{}",
        summary.subjects,
        summary.roles,
        summary.capabilities,
        summary.bindings
    );
    out!(
        "  allowlist entries:         {} ({} without cert-pinning)",
        summary.allowlist_total,
        summary.allowlist_unpinned
    );
}

/// `gateway policy show [--json]` only asks, without the passphrase and without writing. It reads
/// the `policy.json` of the home and shows the switches, the numbers, for every destination its id,
/// host, port and NUMBERS of pins, and the hash of the bytes it read: with it
/// `policy confirm --hash` ties the confirmation to exactly the file shown. With `--json`, `hash`
/// and `summary` are in one line, both as in the field `file` of `GET /admin/policy`.
pub(super) fn cmd_policy_show(dir: &Path, json: bool) -> i32 {
    let policy_path = dir.join(POLICY_FILE);
    let policy_json = match crate::cli_util::read_file_bounded_string(
        &policy_path,
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(s) => s,
        Err(e) => {
            report_unread_policy(dir, &e);
            return 1;
        }
    };
    let loaded = crate::policy_schema::Policy::parse(&policy_json)
        .map_err(|e| e.to_string())
        .and_then(|policy| Ok((crate::policy::policy_hash(&policy_json)?, policy)));
    let (hash, summary) = match loaded {
        Ok((hash, policy)) => (hash, crate::cli_util::policy_summary(&policy)),
        Err(e) => {
            diag!("error: policy: {}", crate::sanitize::sanitize_cli_echo(&e));
            diag!("hint:  {}", CORRECT_POLICY_HINT);
            return 1;
        }
    };
    if json {
        out!(
            "{}",
            serde_json::json!({ "hash": hash, "summary": summary })
        );
    } else {
        print_policy_text(&hash, &summary);
    }
    0
}

/// The lines of `policy show` without `--json`. The characters of `id` and `host` are checked by
/// the load (`validate_policy_id`, `CheckedHost`) and are sanitized all the same. Whether the file
/// is the anchored one cannot be verified without the passphrase, and the text says so.
fn print_policy_text(hash: &str, summary: &crate::cli_util::PolicySummary) {
    out!("policy:");
    print_policy_summary(summary);
    if !summary.targets.is_empty() {
        out!("  targets:");
        // Nothing about TLS here: for a destination of the door the gateway checks no TLS.
        for t in &summary.targets {
            out!(
                "    {} {}:{} ip-pins={} cert-pins={}",
                crate::sanitize::sanitize_cli_echo(&t.id),
                crate::sanitize::sanitize_cli_echo(&t.host),
                t.port,
                t.ip_pins,
                t.cert_fingerprints
            );
        }
    }
    out!("  policy_hash:               {hash}");
    out!("  anchor: not verifiable without passphrase (run 'gateway policy confirm' to verify)");
}

/// `gateway policy validate [<file>]` checks the file `path` with EXACTLY `Policy::parse`, schema
/// and meaning; the dispatch chooses the file, the one that is named or else the one of the home.
/// It writes nothing and says "policy: valid" with the summary, or names the reason (exit 1).
pub(super) fn cmd_policy_validate(path: &Path) -> i32 {
    let policy_json = match crate::cli_util::read_file_bounded_string(
        path,
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(s) => s,
        Err(e) => {
            diag!(
                "error: cannot read policy: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };
    match crate::policy_schema::Policy::parse(&policy_json) {
        Ok(policy) => {
            out!("policy: valid");
            print_policy_summary(&crate::cli_util::policy_summary(&policy));
            0
        }
        Err(e) => {
            diag!(
                "error: policy invalid: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        }
    }
}

/// `gateway policy confirm [--hash <64 hex>] [--confirm]` anchors the current `policy.json`
/// (`POLICY_SPEC` §3.4) after the operator has confirmed the change. With the hash `expected` that
/// was shown for the file before, only that file is confirmed: if the file has another one, the
/// command ends before the passphrase, even if the file is anchored already.
///
/// The question is asked without the audit lock, so a running daemon that saves does not wait for
/// the operator. A short lock first finds out how the file stands to the chain
/// ([`policy_awaiting_confirmation`]); after the question only what was shown is anchored, under
/// the lock ([`anchor_shown_policy`]).
///
/// Before the question comes the whole policy ([`policy_in_full_lines`]) and then the numbers and
/// booleans ([`policy_to_confirm_lines`]), so whoever confirms sees every grant and every pin. Both
/// are left out only with `expected` and `confirm_flag` together: the file was shown, it is agreed
/// to, and there is no question.
/// ⛔ Every line of the whole policy goes through `sanitize_cli_echo`: the load checks the
/// characters of `id` (`policy_schema.rs::validate_policy_id`) and `host` (`is_ascii_hostname`),
/// but NOT those of `action`, of references and of keys in a scope, which would reach the terminal
/// raw.
pub(super) fn cmd_policy_confirm(
    home: &crate::cli_util::InitializedHome<'_>,
    expected: Option<&crate::policy::ShownPolicyHash>,
    confirm_flag: bool,
) -> i32 {
    let dir = home.path();
    let policy_path = dir.join(POLICY_FILE);
    let shown = match crate::cli_util::read_file_bounded_string(
        &policy_path,
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(s) => s,
        Err(e) => {
            report_unread_policy(dir, &e);
            return 1;
        }
    };
    if expected.is_some_and(|hash| !hash.is_shown_by(&shown)) {
        diag!(
            "error: {}",
            crate::cli_util::POLICY_CHANGED_DURING_CONFIRMATION
        );
        return 1;
    }
    let hmac_key = match derive_hmac_key_interactive(home.rooted()) {
        Ok(k) => k,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };
    // Anchored is not in force (POLICY_SPEC §3.3): a running daemon works with the old policy until
    // the `reload`, and the hint after anchoring says so, also for a daemon without a socket. The
    // probe comes BEFORE the audit lock: at the end of its connection too, the daemon takes this
    // lock to save (without a record), and it would wait for this process.
    let daemon_running = daemon_lives(home.absolute());
    let audit_path = dir.join(AUDIT_FILE);
    let (policy, named) = match policy_awaiting_confirmation(&audit_path, &hmac_key, &shown) {
        Ok(Some(awaiting)) => awaiting,
        Ok(None) => {
            out!("policy: already anchored — nothing to do");
            return 0;
        }
        Err(code) => return code,
    };
    if expected.is_none() || !confirm_flag {
        print_policy_to_confirm(&policy);
    }
    if !operator_agrees(
        confirm_flag,
        "policy confirm",
        "Confirm this policy? [y/N] ",
        "aborted — policy not confirmed",
    ) {
        return 1;
    }
    anchor_shown_policy(dir, &hmac_key, &shown, daemon_running, named)
}

/// Finds out under a short audit lock how the bytes shown (`json`) stand to the chain. `None`: they
/// are anchored already. Otherwise the difference is reported, and it returns the parsed policy and
/// the discarded line that the load named, so the second load does not name it again. The lock is
/// released before the question. `Err` is the exit code of a failure that is reported.
fn policy_awaiting_confirmation(
    audit_path: &Path,
    hmac_key: &[u8; 32],
    json: &str,
) -> Result<
    Option<(
        crate::policy_schema::Policy,
        Option<crate::audit::NamedLine>,
    )>,
    i32,
> {
    let mut audit_lock = acquire_audit_lock_reported(audit_path)?;
    let audit = match audit_lock.load(hmac_key) {
        Ok(chain) => chain,
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return Err(1);
        }
    };
    match confirmation_state(json, &audit) {
        Ok(ConfirmationState::Anchored) => Ok(None),
        Ok(ConfirmationState::Pending(mismatch)) => {
            diag!(
                "{}",
                crate::sanitize::sanitize_cli_echo(&mismatch.to_string())
            );
            match crate::policy_schema::Policy::parse(json) {
                Ok(policy) => Ok(Some((policy, audit.named_line()))),
                Err(e) => {
                    diag!(
                        "error: policy invalid: {}",
                        crate::sanitize::sanitize_cli_echo(&e.to_string())
                    );
                    diag!("hint:  {}", CORRECT_POLICY_HINT);
                    Err(1)
                }
            }
        }
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            if let Some(hint) = activation_hint(&e) {
                diag!("hint:  {hint}");
            }
            Err(1)
        }
    }
}

/// How the file stands to the chain if it is not refused.
enum ConfirmationState {
    /// The youngest anchor is about this file: nothing to do.
    Anchored,
    /// Another anchor or none: the file waits for a confirmation; the message is for the operator.
    Pending(crate::cli_util::PolicyActivationError),
}

/// Compares `json` with `chain` through the same boundary as the start
/// (`cli_util::activate_policy_verified`); every error except another anchor or a missing one is an
/// `Err`.
fn confirmation_state(
    json: &str,
    chain: &KeyedChain,
) -> Result<ConfirmationState, crate::cli_util::PolicyActivationError> {
    use crate::cli_util::PolicyActivationError as E;
    match crate::cli_util::activate_policy_verified(
        json,
        chain,
        &crate::rate_limiter::RateCounters::new(),
    ) {
        Ok(_) => Ok(ConfirmationState::Anchored),
        Err(e @ (E::AnchorMismatch { .. } | E::NoAnchor)) => Ok(ConfirmationState::Pending(e)),
        Err(e) => Err(e),
    }
}

/// Prints the whole policy that is to be confirmed and then the numbers and booleans
/// ([`cmd_policy_confirm`] says why).
fn print_policy_to_confirm(policy: &crate::policy_schema::Policy) {
    for line in policy_in_full_lines(policy) {
        diag!("{line}");
    }
    for line in policy_to_confirm_lines(policy) {
        diag!("{line}");
    }
}

/// The whole policy in the form for comparing (`cli_util_changes.rs::policy_form`: lists by id, the
/// bindings by subject): every grant with its limits and every entry of the allowlist with its
/// pins; of the check value of the door only that it is `set`. Every line goes through
/// `sanitize_cli_echo` ([`cmd_policy_confirm`] says why).
pub(super) fn policy_in_full_lines(policy: &crate::policy_schema::Policy) -> Vec<String> {
    let mut form = crate::cli_util::policy_form(policy);
    if let Some(door) = form
        .pointer_mut("/network/door")
        .filter(|door| !door.is_null())
    {
        *door = serde_json::Value::from("set");
    }
    std::iter::once("the policy in full:".to_string())
        .chain(
            format!("{form:#}")
                .lines()
                .map(|line| format!("  {}", crate::sanitize::sanitize_cli_echo(line))),
        )
        .collect()
}

/// The lines of [`print_policy_to_confirm`]. The parts of the door count by what they do, whatever
/// their name and whether or not a role has them: the check value `network.door`, every capability
/// `gateway.bind` with the address `listener.rs::DOOR_IP`, and every id that a capability
/// `net.tunnel` names, once. For a loaded policy that is the same set as
/// `cli_boot_run.rs::tunnel_destination_ids`.
pub(super) fn policy_to_confirm_lines(policy: &crate::policy_schema::Policy) -> Vec<String> {
    let network = &policy.network;
    let total = network.allowlist.len();
    let unpinned = policy.unpinned_entries().len();
    let door = if network.door.is_some() {
        "set"
    } else {
        "not set"
    };
    let door_ip = crate::listener::DOOR_IP.to_string();
    let door_binds = policy
        .capabilities
        .iter()
        .filter(|cap| {
            cap.action == "gateway.bind"
                && cap.scope.get("address").and_then(serde_json::Value::as_str)
                    == Some(door_ip.as_str())
        })
        .count();
    let tunnel_destinations: std::collections::HashSet<&str> = policy
        .capabilities
        .iter()
        .filter(|cap| cap.action == "net.tunnel")
        .filter_map(|cap| {
            cap.scope
                .get("destinations")
                .and_then(serde_json::Value::as_array)
        })
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    vec![
        "policy to be confirmed:".to_string(),
        format!("  offline_mode:              {}", network.offline_mode),
        format!(
            "  allow_non_public_ips:      {}",
            network.allow_non_public_ips
        ),
        format!(
            "  require_cert_fingerprints: {}",
            network.require_cert_fingerprints
        ),
        format!("  allowlist entries:         {total} ({unpinned} without cert-pinning)"),
        format!("  network.door:              {door}"),
        format!("  gateway.bind {door_ip}:    {door_binds}"),
        format!("  net.tunnel destinations:   {}", tunnel_destinations.len()),
    ]
}

/// Anchors in the home `dir` under the audit lock what was shown. The file must still have the
/// bytes `shown`, or the command ends without a record. The chain is loaded anew and compared
/// again: if someone else has anchored the same file meanwhile, there is nothing to do. It is saved
/// without a merge, since the chain comes from this lock. A discarded line equal to `named`, which
/// the first load named, is not named again. Returns the exit code.
fn anchor_shown_policy(
    dir: &Path,
    hmac_key: &[u8; 32],
    shown: &str,
    daemon_running: bool,
    named: Option<crate::audit::NamedLine>,
) -> i32 {
    let audit_path = &dir.join(AUDIT_FILE);
    let mut audit_lock = match acquire_audit_lock_reported(audit_path) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    match crate::cli_util::read_file_bounded_string(
        &dir.join(POLICY_FILE),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(current) if current == shown => {}
        Ok(_) => {
            diag!(
                "error: {}",
                crate::cli_util::POLICY_CHANGED_DURING_CONFIRMATION
            );
            return 1;
        }
        Err(e) => {
            report_unread_policy(dir, &e);
            return 1;
        }
    }
    let mut audit = match audit_lock.load_after(hmac_key, named) {
        Ok(chain) => chain,
        Err(e) => {
            diag!(
                "audit: INVALID — {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            report_chain_remedy(&e);
            return 1;
        }
    };
    match confirmation_state(shown, &audit) {
        Ok(ConfirmationState::Pending(_)) => {}
        Ok(ConfirmationState::Anchored) => {
            out!("policy: already anchored — nothing to do");
            return 0;
        }
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    }
    anchor_and_save(&mut audit, audit_path, shown, daemon_running)
}

/// Anchors `shown` in the chain `audit`, which is under the audit lock (the type proves it), and
/// saves it without a merge; returns the exit code. If anchoring fails, nothing is on the disk, not
/// even half of an activation (`cli_util_policy_anchor.rs::emit_policy_activation`).
pub(super) fn anchor_and_save(
    audit: &mut crate::audit::LockedChain<'_>,
    audit_path: &Path,
    shown: &str,
    daemon_running: bool,
) -> i32 {
    let subject_id = crate::cli_provider::operator_id();
    let hash = match crate::cli_util::anchor_policy(shown, &mut **audit, &subject_id) {
        Ok(h) => h,
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };
    if let Err(e) = audit.save_to_file(audit_path) {
        diag!(
            "error: policy anchor: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        return 1;
    }
    out!("policy confirmed and anchored ({hash:.16}…)");
    if daemon_running {
        out!("hint:  a daemon is running — run 'gateway reload' to make it effective");
    }
    0
}

pub(super) fn cmd_policy_hash(file_arg: Option<&String>) -> i32 {
    let path = match file_arg {
        Some(p) => p,
        None => {
            diag!("error: missing file argument");
            diag!("usage: gateway policy hash <file>");
            return 1;
        }
    };

    // I-33: `path` is an argument here and not from the home, so refusing a magic path counts more
    // than elsewhere. A relative path is resolved against the working directory; if that is in
    // /proc, it is refused.
    let json = match crate::cli_util::read_file_bounded_string(
        std::path::Path::new(path),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    ) {
        Ok(data) => data,
        Err(e) => {
            diag!(
                "error: cannot read {}: {}",
                crate::sanitize::sanitize_cli_echo(path),
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return 1;
        }
    };

    match crate::policy::policy_hash(&json) {
        Ok(hash) => {
            out!("policy_hash: {}", crate::sanitize::sanitize_cli_echo(&hash));
            0
        }
        Err(e) => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            1
        }
    }
}
