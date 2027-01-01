//! The anchor and the activation of the policy (`POLICY_SPEC` §3.4): the proof that a policy is the
//! one confirmed last, its records in the audit chain, and what the operator sees of them. Child
//! module of `cli_util`.

/// Why a policy is not activated (`POLICY_SPEC` §3.4).
#[derive(Debug)]
pub(crate) enum PolicyActivationError {
    /// The canonical form or the hash cannot be computed (no valid JSON, nested too deep).
    Hash(String),
    /// The anchor cannot be READ (a damaged pivot of a rotation, an empty anchor). Kept apart
    /// from `NoAnchor` as in [`super::file_present_fail_closed`]: "cannot tell" is never "not
    /// there".
    AnchorUnreadable(String),
    /// The chain has no anchor: the policy needs a confirmation; no sign of an attack.
    NoAnchor,
    /// The policy is NOT the one confirmed last.
    AnchorMismatch { anchor: String, actual: String },
    /// The schema or the meaning is invalid (`Policy::parse_checked_with`).
    Invalid(crate::policy_schema::PolicyError),
    /// The record of the anchor cannot be appended (only [`anchor_policy`]).
    Audit(crate::audit::AuditError),
}

impl std::fmt::Display for PolicyActivationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyActivationError::Hash(msg) => {
                write!(f, "policy invalid (not canonicalizable): {msg}")
            }
            PolicyActivationError::AnchorUnreadable(msg) => {
                write!(f, "policy anchor not readable: {msg}")
            }
            PolicyActivationError::NoAnchor => write!(
                f,
                "no policy anchor in the audit chain - confirm the current policy once to anchor it"
            ),
            PolicyActivationError::AnchorMismatch { anchor, actual } => write!(
                f,
                "policy does not match the last confirmed one (anchor={anchor}, actual={actual}) \
                 - verify the change was intended, then confirm it"
            ),
            PolicyActivationError::Invalid(e) => write!(f, "policy invalid: {e}"),
            PolicyActivationError::Audit(e) => write!(f, "cannot anchor policy: {e}"),
        }
    }
}

impl PolicyActivationError {
    /// Whether the policy is refused because it is not the one confirmed last: no anchor, or
    /// another one. That is a denied operation with a record; the other cases are faults
    /// without one.
    pub(crate) fn is_unconfirmed_source(&self) -> bool {
        match self {
            Self::NoAnchor | Self::AnchorMismatch { .. } => true,
            Self::Hash(_) | Self::AnchorUnreadable(_) | Self::Invalid(_) | Self::Audit(_) => false,
        }
    }
}

/// Boundary of the activation (`POLICY_SPEC` §3.4): checks where the policy comes from, against
/// the anchor in the audit chain, and hands it out typed only then. The start and the reload
/// activate through it; a confirmation asks it whether the file is already the anchored one.
///
/// ⛔ The hash and the comparison come BEFORE `Policy::parse_checked_with`. Do NOT reorder them:
/// `parse_checked_with` runs `validate` and `validate_semantic` on input nobody has checked.
///
/// The hash is computed ONCE, as one value with the bytes (`policy.rs::HashedPolicyJson`): the
/// comparison reads it, and the checked policy carries it (`CheckedPolicy::hash`) into
/// `GATEWAY_STARTED`, `POLICY_ACTIVATED` and the next anchor.
///
/// Like every reader of an anchor it takes only the chain with the key.
///
/// The counters of the capabilities come from `rate_counters`: the reload hands in the table of the
/// policy in force, so every id keeps its counter; the start and a confirmation hand in a new one.
pub(crate) fn activate_policy_verified(
    policy_json: &str,
    audit: &crate::audit::KeyedChain,
    rate_counters: &crate::rate_limiter::RateCounters,
) -> Result<crate::policy_schema::CheckedPolicy, PolicyActivationError> {
    let hashed =
        crate::policy::HashedPolicyJson::of(policy_json).map_err(PolicyActivationError::Hash)?;
    AnchoredPolicySource::for_hash(hashed.hash().to_owned(), audit)?;
    crate::policy_schema::Policy::parse_checked_with(&hashed, rate_counters)
        .map_err(PolicyActivationError::Invalid)
}

pub(crate) use anchored::{AnchorTarget, AnchoredPolicySource};

/// A module of its own for the proof and its bond to a chain, so the fields are private in the
/// rest of `cli_util` too: only `for_hash` builds the proof, only `AnchorTarget::check` the
/// checked chain.
mod anchored {
    use super::PolicyActivationError;

    /// The proof that a policy that was read is the one confirmed last (`POLICY_SPEC` §3.4). Only
    /// [`AnchoredPolicySource::for_hash`] builds it, for [`super::verify_hashed_policy_anchor`] and
    /// for the boundary of the activation; it carries the hash of the checked bytes.
    ///
    /// The writing core of the commands that set a new anchor (`add`, `remove` and `pin` on the
    /// command line as in the daemon, door and tunnel) writes ONLY on an anchored state: it takes
    /// this proof and the chain it writes into as ONE value ([`AnchorTarget`]), so a caller without
    /// the check does not compile. That its plan follows from the proven bytes is up to the caller.
    pub(crate) struct AnchoredPolicySource {
        hash: String,
    }

    impl AnchoredPolicySource {
        /// The proof for `hash` if it is the youngest anchor of the chain; the only way to build
        /// one.
        pub(super) fn for_hash(
            hash: String,
            audit: &crate::audit::KeyedChain,
        ) -> Result<Self, PolicyActivationError> {
            let source = Self { hash };
            source.still_anchored(audit)?;
            Ok(source)
        }

        /// The hash of the confirmed state the proof is about.
        pub(crate) fn hash(&self) -> &str {
            &self.hash
        }

        /// The proof and the chain to write into as ONE value; only [`AnchorTarget::check`] hands
        /// the chain out.
        pub(crate) fn with_chain<'a>(
            &'a self,
            chain: &'a mut crate::audit::KeyedChain,
        ) -> AnchorTarget<'a> {
            AnchorTarget {
                source: self,
                chain,
            }
        }

        /// Checks the proof against a chain, the ONE place of the comparison: the youngest anchor
        /// MUST be the hash of the proof. `for_hash` calls it when it builds the proof, and
        /// [`AnchorTarget::check`] again for the chain that is written into: if its youngest
        /// anchor is another one, the plan is out of date and is refused.
        fn still_anchored(
            &self,
            audit: &crate::audit::KeyedChain,
        ) -> Result<(), PolicyActivationError> {
            let anchor = crate::audit::last_policy_anchor(audit)
                .map_err(PolicyActivationError::AnchorUnreadable)?
                .ok_or(PolicyActivationError::NoAnchor)?;
            if anchor != self.hash {
                return Err(PolicyActivationError::AnchorMismatch {
                    anchor,
                    actual: self.hash.clone(),
                });
            }
            Ok(())
        }
    }

    /// A proof and the chain a core writes into, as ONE value. The chain comes out only through
    /// [`AnchorTarget::check`], after the proof is checked against it: the chain that is checked
    /// is the chain that is written, and nobody reaches it before.
    pub(crate) struct AnchorTarget<'a> {
        source: &'a AnchoredPolicySource,
        chain: &'a mut crate::audit::KeyedChain,
    }

    impl<'a> AnchorTarget<'a> {
        /// Checks the proof against the chain of this value and then hands the chain out.
        pub(crate) fn check(self) -> Result<AnchoredChain<'a>, PolicyActivationError> {
            self.source.still_anchored(self.chain)?;
            Ok(AnchoredChain {
                source: self.source,
                chain: self.chain,
            })
        }
    }

    /// The chain the proof is checked against, with the proof; only [`AnchorTarget::check`]
    /// builds it.
    pub(crate) struct AnchoredChain<'a> {
        source: &'a AnchoredPolicySource,
        chain: &'a mut crate::audit::KeyedChain,
    }

    impl<'a> AnchoredChain<'a> {
        /// The checked chain, to write into.
        pub(crate) fn chain(&mut self) -> &mut crate::audit::KeyedChain {
            self.chain
        }

        /// The hash of the confirmed state the proof is about.
        pub(crate) fn source_hash(&self) -> &'a str {
            self.source.hash()
        }

        /// Checks the proof against the same chain again, after a step that merges the file into
        /// the chain and before the own anchor is made.
        pub(crate) fn recheck(&self) -> Result<(), PolicyActivationError> {
            self.source.still_anchored(self.chain)
        }
    }
}

/// Checks whether the bytes of a policy are the state confirmed last: their hash
/// (`policy.rs::HashedPolicyJson`) against the youngest anchor of the chain. `Ok` is the proof;
/// the errors are the ones of the boundary of the activation, since both build the proof through
/// [`AnchoredPolicySource::for_hash`].
///
/// The hash and the proof belong to EXACTLY these bytes: whoever parses and plans from them plans
/// the checked state; reading the file again would be another state.
///
/// Like every reader of an anchor it takes only the chain with the key.
pub(crate) fn verify_policy_anchor(
    policy_json: &str,
    audit: &crate::audit::KeyedChain,
) -> Result<AnchoredPolicySource, PolicyActivationError> {
    let hashed =
        crate::policy::HashedPolicyJson::of(policy_json).map_err(PolicyActivationError::Hash)?;
    verify_hashed_policy_anchor(&hashed, audit)
}

/// [`verify_policy_anchor`] for bytes that already come with their hash
/// (`policy.rs::HashedPolicyJson`): the proof takes this hash, and nothing is hashed twice.
pub(crate) fn verify_hashed_policy_anchor(
    policy: &crate::policy::HashedPolicyJson<'_>,
    audit: &crate::audit::KeyedChain,
) -> Result<AnchoredPolicySource, PolicyActivationError> {
    AnchoredPolicySource::for_hash(policy.hash().to_owned(), audit)
}

/// Anchors a policy from its JSON (`POLICY_SPEC` §3.4), for both ways of a confirmation: hashes
/// and loads it as ONE value (`policy.rs::HashedPolicyJson`), shows its destinations with
/// non-public addresses ([`report_non_public_ips`]), records the activation through
/// [`emit_policy_activation`] and returns the hash.
///
/// ⛔ It validates BEFORE it anchors: with an anchor on a policy with an invalid schema the next
/// start would pass the check of the anchor and fail only when it parses. So the order is hash,
/// parse, append, and no append may come before the validation.
///
/// Whoever already holds the checked policy from [`activate_policy_verified`] calls
/// [`emit_policy_activation`] itself.
///
/// Saving the chain is up to the caller, as with every `append`. `subject_id` is the operator who
/// confirms (`uid:<UID>`).
pub(crate) fn anchor_policy(
    policy_json: &str,
    audit: &mut dyn crate::audit::AuditSink,
    subject_id: &str,
) -> Result<String, PolicyActivationError> {
    let hashed =
        crate::policy::HashedPolicyJson::of(policy_json).map_err(PolicyActivationError::Hash)?;
    let policy = crate::policy_schema::Policy::parse_checked_with(
        &hashed,
        &crate::rate_limiter::RateCounters::new(),
    )
    .map_err(PolicyActivationError::Invalid)?;
    report_non_public_ips(&policy, audit.output());
    emit_policy_activation(&policy, audit, subject_id).map_err(PolicyActivationError::Audit)?;
    Ok(policy.hash().to_owned())
}

/// The refusal of a confirmation whose state changed meanwhile: on both ways another file than
/// the one shown, in the daemon also an anchor of someone else on another policy
/// (`POLICY_SPEC` §3.4 »Bestaetigung« · »Gleichzeitige Anker«). Both ways say it in the same words.
pub(crate) const POLICY_CHANGED_DURING_CONFIRMATION: &str =
    "policy changed during confirmation - confirm again";

/// Records the activation of a policy in the audit chain: the anchor (`POLICY_ACTIVATED`,
/// `POLICY_SPEC` §3.4) AND the two kinds of record for transparency of §4.9, in one step that
/// cannot be split.
///
/// ⛔ The only place in the program that writes `POLICY_ACTIVATED`. The start, both ways of a
/// confirmation (through [`anchor_policy`]) and the reload (`proxy_reload.rs::reload_policy`)
/// call it, and so must every further way to activate a policy. An `append` of its own next to it
/// would silently drop the duty of §4.9: §3.4 ties it to the ACTIVATION, not to the caller, and
/// the anchor would stand without saying how much protection it fixes.
///
/// Every record carries the hash of the checked policy (`CheckedPolicy::hash`); no other can be
/// handed in. It only writes records; whoever activates shows the lines
/// ([`report_non_public_ips`]).
///
/// `subject_id` tells the start (`system`) from an operator (`uid:<UID>`), without a new
/// `reason_code` (§3.4 »Bestaetigung«).
///
/// The ORDER anchor, unpinned, non-public is a promise: a chain cut off at the cap or by a crash
/// never shows records for transparency without the anchor they belong to.
///
/// Saving the chain is up to the caller, as with every `append`.
/// ⛔ After an `Err` the activation is INCOMPLETE in the chain, and the caller must never save it.
/// `POLICY_ACTIVATED` is exempt from the cap (`is_cap_exempt` of `audit_record.rs::EventKind`), the
/// two other kinds are NOT, so at the normal cap the anchor can go in and a record after it fail.
pub(crate) fn emit_policy_activation(
    checked: &crate::policy_schema::CheckedPolicy,
    audit: &mut dyn crate::audit::AuditSink,
    subject_id: &str,
) -> Result<(), crate::audit::AuditError> {
    let (policy, policy_hash) = (checked.policy(), checked.hash());
    let unpinned = policy.unpinned_entries();
    let total = policy.network.allowlist.len();
    let pinned = total.saturating_sub(unpinned.len());
    let hash_prefix: String = policy_hash.chars().take(16).collect();
    let detail = format!(
        "policy_hash:{hash_prefix} pinned:{pinned}/{total} unpinned:{}",
        unpinned.len()
    );
    audit.append(&crate::audit::AuditEvent {
        event_kind: crate::audit::EventKind::PolicyActivated,
        policy_hash,
        subject_id,
        action: "policy.activate",
        decision: crate::audit::AuditDecision::Allow,
        reason_code: crate::audit::AuditReason::PolicyLoaded,
        detail: &detail,
        resource_ref: "",
        provider: "",
        provider_model_id: "",
        token_in: 0,
        token_out: 0,
        token_total: 0,
        tls_info: None,
    })?;

    // `POLICY_SPEC` §4.9: one record for every entry without `cert_fingerprints`; it only informs,
    // but it is mandatory.
    for entry in &unpinned {
        let entry_detail = format!("entry_id:{} host:{}", entry.id, entry.host);
        audit.append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyUnpinnedEntry,
            policy_hash,
            subject_id,
            action: "policy.activate",
            decision: crate::audit::AuditDecision::None,
            reason_code: crate::audit::AuditReason::None,
            detail: &entry_detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })?;
    }

    emit_non_public_ips_audits(checked, audit, subject_id)
}

/// Transparency (`POLICY_SPEC` §4.9, `INVARIANTS` I-24): for every checked destination with at
/// least one non-public address (an IP as host, or an IP pin) one `POLICY_NON_PUBLIC_IPS_ALLOWED`
/// with the hash of the policy. It informs and denies nothing. Without `allow_non_public_ips`
/// there is none: loading then rejects a non-public address.
///
/// ⛔ In the program only [`emit_policy_activation`] calls it: a call next to it would make a
/// record without the anchor it belongs to. `pub(crate)` is there for the cells alone.
pub(crate) fn emit_non_public_ips_audits(
    checked: &crate::policy_schema::CheckedPolicy,
    audit: &mut dyn crate::audit::AuditSink,
    subject_id: &str,
) -> Result<(), crate::audit::AuditError> {
    for (destination, addresses) in non_public_ips(checked) {
        let detail = format!(
            "entry_id:{} host:{} non_public:[{}]",
            destination.id(),
            destination.host(),
            addresses.join(",")
        );
        // I-41: the error goes to the caller, which must not save the chain then.
        audit.append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyNonPublicIpsAllowed,
            policy_hash: checked.hash(),
            subject_id,
            action: "policy.activate",
            decision: crate::audit::AuditDecision::None,
            reason_code: crate::audit::AuditReason::None,
            detail: &detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })?;
    }
    Ok(())
}

/// What the operator sees of the records of [`emit_non_public_ips_audits`]: one line to `out` for
/// every checked destination with non-public addresses, id and host sanitized (I-26). Whoever
/// activates a policy shows it BEFORE the activation, so the operator has seen the lines even if
/// that fails.
pub(crate) fn report_non_public_ips(
    checked: &crate::policy_schema::CheckedPolicy,
    out: &crate::report::Sink,
) {
    for (destination, addresses) in non_public_ips(checked) {
        out.diag(format_args!(
            "info: {} ({}) has non-public IPs: {}",
            crate::sanitize::sanitize_cli_echo(destination.id()),
            crate::sanitize::sanitize_cli_echo(destination.host()),
            addresses.join(", ")
        ));
    }
}

/// The checked destinations with non-public addresses, in the order of the policy, each with
/// these addresses: `host:<ip>` for an IP as host, then `pin:<ip>` for every IP pin.
fn non_public_ips(
    checked: &crate::policy_schema::CheckedPolicy,
) -> Vec<(&crate::policy_schema::CheckedDestination, Vec<String>)> {
    checked
        .destinations()
        .filter_map(|destination| {
            let host = destination
                .host()
                .parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| ("host", ip));
            let pins = destination.ip_pins().iter().map(|&ip| ("pin", ip));
            let addresses: Vec<String> = host
                .into_iter()
                .chain(pins)
                .filter(|&(_, ip)| !crate::policy_schema::is_public_routable(ip))
                .map(|(kind, ip)| format!("{kind}:{ip}"))
                .collect();
            (!addresses.is_empty()).then_some((destination, addresses))
        })
        .collect()
}
