//! `gateway pin`: the own entry of the provider, the offer at the terminal, the fetch through the
//! egress under the proof, the plan and the write with its anchor. The routes of the daemon about
//! pins use the same plan and the same message. A child module of `cli_provider`.

use super::*;

/// The message for a provider without its own allowlist entry: the missing entry and the way out,
/// the same for `gateway pin` and for the routes. There it goes into a record and an answer, so it
/// is ASCII only (`INVARIANTS` I-26).
pub(crate) fn missing_pin_entry_message(provider: &crate::config::ProviderName) -> String {
    format!(
        "no allowlist entry '{}' - add the provider first: gateway add {}",
        crate::policy_schema::provider_allowlist_id(provider.as_str()),
        provider.as_str()
    )
}

/// How `pin` enters a value: next to the present ones or in their place.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum PinMode {
    /// The value comes next to the present ones, which still count.
    Add,
    /// Only this value counts; the present ones go.
    Replace,
}

impl PinMode {
    /// The word before `=<name>` in the detail of the record (`ChangeRecord::of_provider`).
    fn detail(self) -> &'static str {
        match self {
            Self::Add => "cert_pin_added",
            Self::Replace => "cert_pin_replaced",
        }
    }

    /// The word of the route for a pin that is written.
    pub(crate) fn answer(self) -> &'static str {
        match self {
            Self::Add => "added",
            Self::Replace => "replaced",
        }
    }
}

/// Enters `fingerprint` in the own allowlist entry of the provider `provider`
/// (`policy_schema::provider_allowlist_id`): with `Add` next to the present values, with `Replace`
/// as the only one.
///
/// It only changes the value in memory; the caller serializes, checks as the load does (I-9) and
/// writes. Several fingerprints next to each other are allowed and bridge the renewal of a
/// certificate; `Replace` drops a value that is not to be trusted any more.
/// `http_client.rs::PinningServerCertVerifier` and `egress.rs::cert_fingerprint_matches` both check
/// against the whole list.
///
/// `Ok(false)`: the entry has already what the mode asks for (with `Add` the value, with `Replace`
/// only the value), and the policy is unchanged. The caller then writes nothing, or there would be
/// a new anchor for the same content.
///
/// `Err` with [`missing_pin_entry_message`] if there is no entry: doing nothing silently would look
/// like a success without a pin.
pub(super) fn apply_cert_pin(
    policy: &mut crate::policy_schema::Policy,
    provider: &crate::config::ProviderName,
    fingerprint: &str,
    mode: PinMode,
) -> Result<bool, String> {
    let entry_id = crate::policy_schema::provider_allowlist_id(provider.as_str());
    let entry = policy
        .network
        .allowlist
        .iter_mut()
        .find(|e| e.id == entry_id)
        .ok_or_else(|| missing_pin_entry_message(provider))?;
    let stands = |fp: &String| fp.eq_ignore_ascii_case(fingerprint);
    let unchanged = match mode {
        PinMode::Add => entry.cert_fingerprints.iter().any(stands),
        PinMode::Replace => matches!(entry.cert_fingerprints.as_slice(), [only] if stands(only)),
    };
    if unchanged {
        return Ok(false);
    }
    // One spelling in the file: `policy_schema` accepts both, but with one the values can be
    // compared by eye.
    let value = fingerprint.to_ascii_lowercase();
    match mode {
        PinMode::Add => entry.cert_fingerprints.push(value),
        PinMode::Replace => entry.cert_fingerprints = vec![value],
    }
    Ok(true)
}

/// Fetches the fingerprint of the leaf certificate of the other side through the regular egress
/// (`egress.rs::egress_leaf_fingerprint`).
///
/// ⛔ There is NO way of its own to the network: it takes the same gates and the same call as every
/// other egress, with the allowlist entry, the check of the address and a record. A second way
/// would go around them (I-15).
///
/// ⛔ The connection does NOT check the pin, and that is the point: it needs the CURRENT value. With
/// a pin the handshake would fail after the renewal of a certificate, exactly when the new value is
/// needed. The chain up to the CA is checked as always (`http_client.rs::tls_config`).
///
/// The request itself may fail: a 401 or 404 is to be expected, and only the handshake is needed.
/// An error of the egress gives no value, also a 2xx answer that is larger than the cap for
/// reading.
///
/// The command and the daemon both call THIS, with the buffer of a request and the stamp of their
/// fetch (`egress.rs::EgressStamp`: the state and the subject). `gateway pin` then appends the
/// buffer to its chain, `POST /admin/providers/pin/fetch` merges it into the chain of the daemon.
pub(crate) fn fetch_leaf_fingerprint(
    entry: &crate::policy_schema::CheckedDestination,
    transport: Option<&crate::policy_schema::Transport>,
    allow_non_public_ips: bool,
    audit: &mut crate::audit::RequestBuffer,
    stamp: crate::egress::EgressStamp<'_>,
) -> Result<String, String> {
    let fingerprint = crate::egress::egress_leaf_fingerprint(
        entry,
        transport,
        allow_non_public_ips,
        audit,
        stamp,
    )
    .map_err(|e| format!("connection to {} failed: {e}", entry.host()))?;
    fingerprint.ok_or_else(|| {
        format!(
            "no certificate fingerprint from {} - the connection carried no certificate",
            entry.host()
        )
    })
}

/// Why no connection may be made now, by the verified chain `chain`: the kill switch is on, its
/// state was lost with an earlier chain and nobody has set it again, or it cannot be derived
/// (fail-closed). `None` lets the fetch go on.
///
/// The chain is enough for that: a kill switch that is on is booked there before its state file is
/// written (`kill_switch.rs::apply_toggle`).
pub(super) fn refused_by_kill_switch(chain: &crate::audit::KeyedChain) -> Option<String> {
    use crate::kill_switch::{last_kill_switch_state, unresolved_ks_reset};
    if unresolved_ks_reset(chain).is_some() {
        return Some(format!(
            "kill switch state was lost with the audit chain - {}",
            crate::cli_kill_switch::STATE_LOST_HINT
        ));
    }
    match last_kill_switch_state(chain) {
        Ok(Some((_, true))) => {
            Some("kill switch is active - run 'gateway kill-switch off' first".to_owned())
        }
        Ok(Some((_, false)) | None) => None,
        Err(e) => Some(format!("kill switch state not derivable: {e}")),
    }
}

/// The fetch of `gateway pin` after the daemon is stopped. `target` checks the proof against the
/// chain as it is now (`POLICY_SPEC` §3.4), so there is no connection for a state that another
/// anchor has replaced since B1, and the same chain says whether the kill switch allows one
/// ([`refused_by_kill_switch`]). Then [`fetch_leaf_fingerprint`] gets the fingerprint under the
/// hash of the proof and in the name of the operator (`uid:<UID>`, as in the anchor), with its
/// records in `records`. The inner `Result` is the outcome of the fetch.
pub(super) fn fetch_under_anchor(
    target: crate::cli_util::AnchorTarget<'_>,
    entry: &crate::policy_schema::CheckedDestination,
    network: &crate::policy_schema::Network,
    records: &mut crate::audit::RequestBuffer,
) -> Result<Result<String, String>, crate::cli_util::PolicyActivationError> {
    let mut anchored = target.check()?;
    if let Some(refusal) = refused_by_kill_switch(anchored.chain()) {
        return Ok(Err(refusal));
    }
    let subject_id = operator_id();
    Ok(fetch_leaf_fingerprint(
        entry,
        network.transport.as_ref(),
        network.allow_non_public_ips,
        records,
        crate::egress::EgressStamp {
            policy_hash: anchored.source_hash(),
            subject_id: &subject_id,
        },
    ))
}

/// What the fetch gives and the operator CHECKS before pinning: the command prints its words from
/// it, the daemon sends it as JSON. The value is no secret; `host` is sanitized for being shown.
#[derive(serde::Serialize)]
pub(crate) struct PinOffer {
    host: String,
    port: u16,
    leaf_sha256: String,
    /// The command for the comparison in ONE line; it is independent only over a second path
    /// (another network or device). `openssl` prints capital letters with colons, `leaf_sha256` has
    /// the same bytes in small letters without separators.
    verify_command: String,
}

impl PinOffer {
    pub(crate) fn new(
        entry: &crate::policy_schema::CheckedDestination,
        leaf_sha256: String,
    ) -> Self {
        let host = crate::sanitize::sanitize_cli_echo(entry.host());
        let verify_command = verify_command(&host, entry.port());
        Self {
            host,
            port: entry.port(),
            leaf_sha256,
            verify_command,
        }
    }
}

/// The command with which `openssl` prints the fingerprint of the certificate of `host`:`port`, in
/// ONE line; `host` comes sanitized.
pub(super) fn verify_command(host: &str, port: u16) -> String {
    format!(
        "openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null | openssl x509 -fingerprint -sha256 -noout"
    )
}

/// The rule for the pin of a certificate in the words of the routes and of the command; it names
/// the form and never the value.
pub(crate) const PIN_RULE: &str = "fingerprint must be 64 hex characters (SHA-256)";

pub(crate) use cert_pin::CertPin;

/// A module of its own for the checked pin of a certificate, so its field is private in the rest of
/// `cli_provider` too: only `parse` and `stand_in` build it.
mod cert_pin {
    /// A SHA-256 fingerprint in the spelling that `apply_cert_pin` enters: 64 hex characters in
    /// small letters, checked with `policy_schema::is_sha256_hex`.
    pub(crate) struct CertPin(String);

    impl CertPin {
        /// The value in small letters, if it passes `policy_schema::is_sha256_hex`.
        pub(crate) fn parse(value: &str) -> Option<Self> {
            crate::policy_schema::is_sha256_hex(value).then(|| Self(value.to_ascii_lowercase()))
        }

        /// A value of the same length for the preview if pins are required: the plan judges it like
        /// every value in the right form.
        pub(in crate::cli_provider) fn stand_in() -> Self {
            Self("0".repeat(64))
        }

        pub(in crate::cli_provider) fn as_str(&self) -> &str {
            &self.0
        }
    }
}

/// What `pin` would write: the policy with the new fingerprint and its anchor. The record of the
/// plan names the provider and the change.
pub(crate) struct PinPlan {
    change: PolicyChange,
}

#[cfg(test)]
impl PinPlan {
    /// What the plan changes in the policy.
    pub(super) fn change(&self) -> &PolicyChange {
        &self.change
    }
}

/// Why there is no plan of `pin`.
pub(crate) enum PinRejected {
    /// The provider has no allowlist entry of its own; the message names the entry and the way out
    /// ([`missing_pin_entry_message`]).
    MissingEntry(String),
    /// The changed policy cannot be written, with the stages and the words of `remove`
    /// ([`remove_invalid_message`]).
    Invalid { stage: RemoveStage, detail: String },
}

impl PinRejected {
    /// A plan that failed at its stage.
    fn invalid(stage: RemoveStage, cause: impl std::fmt::Display) -> Self {
        Self::Invalid {
            stage,
            detail: cause.to_string(),
        }
    }

    /// The message of the refusal.
    pub(crate) fn message(&self) -> String {
        match self {
            Self::MissingEntry(cause) => cause.clone(),
            Self::Invalid { stage, detail } => remove_invalid_message(*stage, detail),
        }
    }
}

/// The plan of `pin` for the command and for the daemon, BEFORE any write: `fingerprint` in the own
/// allowlist entry of the provider `provider` according to `mode` ([`apply_cert_pin`]). The policy
/// is parsed again, by which `policy_schema` checks the new value (I-9), hashed and checked against
/// its cap for reading ([`read_limits::plan`]); the record names the mode. `Ok(None)`: the entry
/// has already what the mode asks for, so there is no new anchor for the same content.
pub(crate) fn pin_plan(
    mut policy: crate::policy_schema::Policy,
    provider: &crate::config::ProviderName,
    fingerprint: &str,
    mode: PinMode,
) -> Result<Option<PinPlan>, PinRejected> {
    if !apply_cert_pin(&mut policy, provider, fingerprint, mode)
        .map_err(PinRejected::MissingEntry)?
    {
        return Ok(None);
    }
    let policy_json = serde_json::to_string_pretty(&policy)
        .map_err(|e| PinRejected::invalid(RemoveStage::PolicySerialization, e))?;
    crate::policy_schema::Policy::parse(&policy_json)
        .map_err(|e| PinRejected::invalid(RemoveStage::PolicyRoundtrip, e))?;
    let planned = crate::policy::HashedPolicyJson::of(policy_json)
        .map_err(|e| PinRejected::invalid(RemoveStage::PolicyHash, e))?;
    let change = read_limits::plan(
        None,
        Some(planned),
        WriteOrder::PolicyLast,
        ChangeRecord::of_provider("gateway.pin", mode.detail(), provider.as_str()),
    )
    .map_err(|e| PinRejected::invalid(RemoveStage::FileSize, e))?;
    Ok(Some(PinPlan { change }))
}

/// The part of `pin` that writes, for the command and for the daemon, through
/// [`policy_change_write`]. How the chain is saved comes from the caller (`file_persist`,
/// `merge_and_save`), the `reason_code` with `writer` (`CLI_UPDATE`, `SESSION_UPDATE`).
pub(crate) fn pin_policy_write(
    dir: &Path,
    plan: &PinPlan,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<ChangeWritten, ChangeFailed> {
    policy_change_write(
        dir,
        &plan.change,
        SecretStep::Keep,
        target,
        writer,
        crate::persist::atomic_write,
        persist,
    )
}

/// `gateway pin <provider> [--replace]` pins the certificate of a provider, with `Replace` as the
/// only value ([`apply_cert_pin`]); the question names the mode.
///
/// It fetches the fingerprint through the regular egress, shows it with the data of the connection
/// and how to compare it over a second path, and enters it only after the operator has confirmed it
/// at the terminal. There is no way without the question, and what was typed before it is dropped.
///
/// The order:
/// - The name is checked first, by the rule for `add`, `remove` and the routes
///   (`config.rs::ProviderName`). Without a terminal the command ends right after that, before the
///   lock, policy, chain, passphrase and connection.
/// - The passphrase, the proof of the state and the kill switch come BEFORE the daemon is stopped,
///   so a wrong passphrase, a state that is not confirmed and an active kill switch leave it
///   running.
/// - The stop is named before the passphrase and comes BEFORE the fetch, since the daemon holds the
///   policy and the chain and the fetch writes records. Every end after the fetch saves them; if
///   saving does not finish, with the anchor or without it, that is an error with exit 1 and no
///   rollback.
///
/// ⛔ It never accepts a value by itself: that would be trust on first use and would take away what
/// a pin protects against.
///
/// ⛔ LIMIT, which the text for the operator names too: the gateway shows no content of the
/// certificate (issuer, validity), only the hash. Whoever does not compare it over a second path
/// (another network or device) confirms blindly: on the same computer in the same network the
/// comparison does not detect a third party in between.
///
/// ⛔ LIMIT: the offer and the question go to stderr; whoever redirects it does not see them.
pub(crate) fn cmd_pin(
    home: &crate::cli_util::InitializedHome<'_>,
    name: &str,
    mode: PinMode,
) -> i32 {
    let dir = home.path();
    let provider = match checked_provider(name) {
        Ok(provider) => provider,
        Err(code) => return code,
    };
    let is_tty = crate::secret_store::stdin_is_terminal();
    if !is_tty {
        diag!("error: gateway pin requires a terminal to confirm the fingerprint");
        return 1;
    }
    let lock = match take_gateway_lock(dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let source = match read_pin_source(dir, &provider) {
        Ok(source) => source,
        Err(code) => return code,
    };
    report_stop_ahead(crate::cli_util::is_daemon_running(home.absolute()));
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let UnlockedChange {
        reload,
        source: proof,
        no_connection,
        ..
    } = match unlock_provider_change(home.rooted(), &source.policy_json, &audit_path, is_tty) {
        Ok(unlocked) => unlocked,
        Err(code) => return code,
    };
    if let Some(refusal) = no_connection {
        return report_error(&refusal);
    }
    let stopped = match stop_running_daemon(&lock, home.absolute()) {
        Ok(stopped) => stopped,
        Err(code) => return code,
    };
    let daemon_was_running = stopped.was_running();
    let mut audit_lock = match lock_audit(&audit_path, daemon_was_running) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let mut audit = match load_locked(&mut audit_lock, &reload, daemon_was_running) {
        Ok(audit) => audit,
        Err(code) => return code,
    };
    let fingerprint =
        match fetch_pin_value(&mut audit, &audit_path, &proof, &source, daemon_was_running) {
            Ok(fingerprint) => fingerprint,
            Err(code) => return code,
        };
    print_pin_offer(&PinOffer::new(&source.entry, fingerprint.clone()));
    if let Err(e) = discard_typed_ahead(libc::STDIN_FILENO) {
        persist_after_egress(&mut audit, &audit_path);
        return report_stopped(
            &format!("pending input not discarded: {e}"),
            daemon_was_running,
        );
    }
    let shown = crate::sanitize::sanitize_cli_echo(provider.as_str());
    match mode {
        PinMode::Add => prompt!("Pin this fingerprint for '{shown}'? [y/N] "),
        PinMode::Replace => {
            prompt!("Replace every pinned fingerprint for '{shown}' with this one? [y/N] ")
        }
    }
    if !confirm_yes() {
        persist_after_egress(&mut audit, &audit_path);
        diag!("aborted — no pin written.");
        if daemon_was_running {
            diag!("hint:  restart daemon with 'gateway start'");
        }
        return 1;
    }
    let pin = ConfirmedPin {
        provider: &provider,
        fingerprint: &fingerprint,
        mode,
    };
    write_confirmed_pin(dir, pin, source.policy, &proof, &mut audit, &stopped)
}

/// What the operator has confirmed at the terminal: the value `fingerprint` for the provider
/// `provider`, to be entered according to `mode`.
pub(super) struct ConfirmedPin<'a> {
    pub(super) provider: &'a crate::config::ProviderName,
    pub(super) fingerprint: &'a str,
    pub(super) mode: PinMode,
}

/// Enters the confirmed value in `policy` ([`pin_plan`], [`pin_policy_write`]), reports the outcome
/// and returns the exit code. Every end saves the records of the fetch, which are in `audit`:
/// - a written pin with its anchor;
/// - a state that has already what the mode asks for on their own; if that does not finish, it is
///   the error of the command (exit 1);
/// - every failure with [`persist_after_egress`], also one of the core, which writes no record
///   before it changes something.
pub(super) fn write_confirmed_pin(
    dir: &Path,
    pin: ConfirmedPin<'_>,
    policy: crate::policy_schema::Policy,
    proof: &crate::cli_util::AnchoredPolicySource,
    audit: &mut crate::audit::KeyedChain,
    stopped: &DaemonStopped<'_>,
) -> i32 {
    let ConfirmedPin {
        provider,
        fingerprint,
        mode,
    } = pin;
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let daemon_was_running = stopped.was_running();
    let plan = match pin_plan(policy, provider, fingerprint, mode) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            let saved = audit.save_to_file(&audit_path);
            if let Err(e) = &saved {
                diag!(
                    "error: egress records: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                );
            }
            diag!(
                "fingerprint is already pinned for '{}' — nothing to do.",
                crate::sanitize::sanitize_cli_echo(provider.as_str())
            );
            if daemon_was_running {
                diag!("hint:  restart daemon with 'gateway start'");
            }
            return i32::from(saved.is_err());
        }
        Err(rejected) => {
            persist_after_egress(audit, &audit_path);
            return report_stopped(&rejected.message(), daemon_was_running);
        }
    };
    let subject_id = operator_id();
    let outcome = pin_policy_write(
        dir,
        &plan,
        proof.with_chain(audit),
        AnchorWriter::operator(&subject_id, stopped),
        file_persist(&audit_path),
    );
    if outcome.is_err() {
        persist_after_egress(audit, &audit_path);
    }
    report_pin_outcome(provider.as_str(), mode, outcome, daemon_was_running)
}

/// The bytes of the policy, its parsed form and the checked destination of the provider, from ONE
/// read: proof, fetch and plan use exactly these bytes.
pub(super) struct PinSource {
    policy_json: String,
    policy: crate::policy_schema::Policy,
    pub(super) entry: std::sync::Arc<crate::policy_schema::CheckedDestination>,
}

/// Reads `policy.json` and looks for the own entry of the provider `provider`
/// (`policy_schema::provider_allowlist_id`); without one the message advises `gateway add`.
/// `Err(1)` is a failure that is reported.
pub(super) fn read_pin_source(
    dir: &Path,
    provider: &crate::config::ProviderName,
) -> Result<PinSource, i32> {
    let policy_json = crate::cli_util::read_file_bounded_string(
        &dir.join(crate::cli_util::POLICY_FILE),
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    )
    .map_err(|e| {
        crate::cli::report_unread_policy(dir, &e);
        1
    })?;
    let (policy, destinations) =
        crate::policy_schema::Policy::parse_with_destinations(&policy_json).map_err(|e| {
            diag!(
                "error: policy: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            diag!("hint:  {}", crate::cli::CORRECT_POLICY_HINT);
            1
        })?;
    let allow_id = crate::policy_schema::provider_allowlist_id(provider.as_str());
    let Some(entry) = destinations
        .iter()
        .find(|destination| destination.id() == allow_id)
    else {
        diag!(
            "error: {}",
            crate::sanitize::sanitize_cli_echo(&missing_pin_entry_message(provider))
        );
        return Err(1);
    };
    Ok(PinSource {
        entry: std::sync::Arc::clone(entry),
        policy_json,
        policy,
    })
}

/// Fetches the fingerprint under the proof `proof` ([`fetch_under_anchor`]) and appends the records
/// of the fetch to the chain, after a failure too, since a real access to the network belongs
/// there; without them there is no pin. `Err(1)` is a failure that is reported, with how to start
/// the daemon again.
pub(super) fn fetch_pin_value(
    audit: &mut crate::audit::KeyedChain,
    audit_path: &Path,
    proof: &crate::cli_util::AnchoredPolicySource,
    source: &PinSource,
    daemon_was_running: bool,
) -> Result<String, i32> {
    let mut egress_records = crate::audit::RequestBuffer::new();
    let fetched = fetch_under_anchor(
        proof.with_chain(audit),
        &source.entry,
        &source.policy.network,
        &mut egress_records,
    )
    .map_err(|e| {
        diag!(
            "error: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        diag!("hint:  run 'gateway policy confirm' first");
        if daemon_was_running {
            diag!("hint:  restart daemon with 'gateway start'");
        }
        1
    })?;
    if let Err(e) = audit.append_buffer(egress_records) {
        persist_after_egress(audit, audit_path);
        return Err(report_stopped(
            &format!("egress records: {e}"),
            daemon_was_running,
        ));
    }
    fetched.map_err(|e| {
        persist_after_egress(audit, audit_path);
        report_stopped(&e, daemon_was_running)
    })
}

/// Reports the outcome in the command and returns the exit code. A failure names stage and cause
/// (exit 1). A written pin is reported according to `mode`; if saving the anchor did not finish,
/// the error with the way out comes before that ([`report_anchor_save`]), and it is exit 1.
pub(super) fn report_pin_outcome(
    name: &str,
    mode: PinMode,
    outcome: Result<ChangeWritten, ChangeFailed>,
    daemon_was_running: bool,
) -> i32 {
    let clean = match report_change_outcome(outcome, daemon_was_running) {
        Ok(clean) => clean,
        Err(code) => return code,
    };
    let shown = crate::sanitize::sanitize_cli_echo(name);
    match mode {
        PinMode::Add => diag!("cert pin set for '{shown}'."),
        PinMode::Replace => diag!("cert pin replaced for '{shown}' — only this value is pinned."),
    }
    if daemon_was_running {
        diag!("daemon was stopped. restart with: gateway start");
    }
    i32::from(!clean)
}

/// Saves the chain at a failure after an egress that has records.
///
/// ⛔ An access to the network that took place belongs into the chain, even if the command fails
/// after it. The failure has the error and the exit code; an error while saving is only a warning
/// next to it.
pub(super) fn persist_after_egress(audit: &mut crate::audit::KeyedChain, audit_path: &Path) {
    if let Err(e) = audit.save_to_file(audit_path) {
        diag!(
            "warning: egress records: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
    }
}

/// The lines of the offer in the command: the fingerprint with the data of the connection, and how
/// to compare it over a second path; the command for that is on two lines.
///
/// ⛔ The comparison is independent only over another path: on the same computer in the same network
/// a third party in between gives both fetches the same value.
///
/// ⛔ The line about the format is needed: `openssl` prints `A0:AC:…` in capital letters with
/// colons, and the value in the policy has small letters without separators. Without it an operator
/// would compare two spellings of the same value and conclude that they differ.
pub(super) fn pin_offer_lines(offer: &PinOffer) -> Vec<String> {
    let host = &offer.host;
    let port = offer.port;
    vec![
        format!("host:        {host}:{port}"),
        format!("leaf SHA-256: {}", offer.leaf_sha256),
        String::new(),
        "Before pinning, compare it over a second path, for example from another".to_owned(),
        "network with this command:".to_owned(),
        format!(
            "  openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null \\"
        ),
        "    | openssl x509 -fingerprint -sha256 -noout".to_owned(),
        "openssl prints uppercase with colons (A0:AC:...); the value above is".to_owned(),
        "the same bytes in lowercase without separators.".to_owned(),
        "If the value differs, do not pin it. The cause can also be a different".to_owned(),
        "certificate per provider location or a renewal.".to_owned(),
        String::new(),
        "The gateway shows only this value, not the certificate contents. A".to_owned(),
        "comparison on the same computer in the same network does not detect a".to_owned(),
        "third party in the network path.".to_owned(),
        "Pinning is optional. Even without pinning, the gateway checks the".to_owned(),
        "certificate on every connection. If the provider changes its certificate,".to_owned(),
        "connections fail until the new value is pinned.".to_owned(),
    ]
}

/// Shows the lines of [`pin_offer_lines`] on stderr.
fn print_pin_offer(offer: &PinOffer) {
    for line in pin_offer_lines(offer) {
        diag!("{line}");
    }
}
