//! The decision about every request: [`decide`] checks a request ([`Ask`], one type for each kind)
//! against the policy in force and books it; an allowed one carries what the caller needs next
//! ([`Decision`]).

use std::sync::Arc;
use std::time::SystemTime;

use crate::audit::{AuditDecision, AuditEvent, AuditReason, EventKind, RecordSink};
use crate::policy_schema::{
    AiScope, BindScope, CheckedCapability, CheckedRole, ExecLimits, NetEgress, NetScope, NetTunnel,
};

// -- Kinds of requests --

/// A request to [`decide`]: one kind for each action, with its fields. A foreign action or a
/// request without a required field cannot be written with these types, and the grant of each kind
/// carries what its caller needs next.
pub trait Ask: sealed::Sealed {
    /// The name of the action in the policy and in the audit.
    const ACTION: &'static str;
    /// Whether the kill switch blocks this kind; it blocks every REQUEST. `gateway.bind` is the
    /// start of the daemon itself and stays free (`POLICY_SPEC` §5, §7): with an active kill switch
    /// the daemon starts, listens and refuses every request, and only so can the switch be released
    /// through a session of the daemon. The policy must still allow the bind (capability, default
    /// deny). The kill switch itself knows no actions (`KillSwitch::is_active`).
    const GOVERNED_BY_KILL_SWITCH: bool;
    /// The scope of the capabilities of this action; it owns its data.
    type Scope: 'static;
    /// The execution limits of the capabilities of this action: `ExecLimits` for `ai.request` and
    /// `net.tunnel`, `()` for the others.
    type Limits: 'static;
    /// What a grant of this kind carries.
    type Grant<'p>;
    /// The capabilities of this action in a role, in the order in which the role names them.
    fn capabilities(role: &CheckedRole) -> &[Arc<CheckedCapability<Self::Scope, Self::Limits>>];
    /// The grant by a capability of this action if its scope fits the request; else `None`.
    fn grant<'p>(
        &self,
        capability: &'p CheckedCapability<Self::Scope, Self::Limits>,
        decide_only: DecideOnly,
    ) -> Option<Self::Grant<'p>>;
    /// What a capability that does not fit still says about the request, instead of that none
    /// matches; `None` if it says nothing.
    ///
    /// SECURITY: the client learns this reason (`proxy.rs::client_deny_for_reason`), so it may only
    /// tell the account what it may do itself. `decide` asks only capabilities of its own bindings
    /// that have not expired.
    fn near_miss(
        &self,
        _capability: &CheckedCapability<Self::Scope, Self::Limits>,
    ) -> Option<ReasonCode> {
        None
    }
}

/// The set of kinds is closed: [`Ask`] demands `Sealed`, and only `decision.rs` with its test
/// module can name `Sealed`, so a new kind can be made only here.
mod sealed {
    pub trait Sealed {}

    impl Sealed for super::AiAsk<'_> {}
    impl Sealed for super::EgressAsk<'_> {}
    impl Sealed for super::TunnelAsk<'_> {}
    impl Sealed for super::BindAsk<'_> {}
}

/// `ai.request`: provider and model.
pub struct AiAsk<'r> {
    pub provider: &'r str,
    pub model: &'r str,
}

/// `net.egress.request`: the id of the destination in the allowlist.
pub struct EgressAsk<'r> {
    pub destination_id: &'r str,
}

/// `net.tunnel`: the id of the destination in the allowlist.
pub struct TunnelAsk<'r> {
    pub destination_id: &'r str,
}

/// `gateway.bind`: the address as it stands in a scope.
pub struct BindAsk<'r> {
    pub address: &'r str,
}

impl Ask for AiAsk<'_> {
    const ACTION: &'static str = "ai.request";
    const GOVERNED_BY_KILL_SWITCH: bool = true;
    type Scope = AiScope;
    type Limits = ExecLimits;
    type Grant<'p> = CapabilityGrant<'p, AiScope, ExecLimits>;

    fn capabilities(role: &CheckedRole) -> &[Arc<CheckedCapability<AiScope, ExecLimits>>] {
        role.ai()
    }

    fn grant<'p>(
        &self,
        capability: &'p CheckedCapability<AiScope, ExecLimits>,
        decide_only: DecideOnly,
    ) -> Option<CapabilityGrant<'p, AiScope, ExecLimits>> {
        capability
            .scope
            .matches(self.provider, self.model)
            .then_some(CapabilityGrant::new(capability, decide_only))
    }

    /// The scope names the provider, so it is the model that it does not name.
    fn near_miss(&self, capability: &CheckedCapability<AiScope, ExecLimits>) -> Option<ReasonCode> {
        capability
            .scope
            .names_provider(self.provider)
            .then_some(ReasonCode::ModelNotAllowed)
    }
}

impl Ask for EgressAsk<'_> {
    const ACTION: &'static str = "net.egress.request";
    const GOVERNED_BY_KILL_SWITCH: bool = true;
    type Scope = NetScope<NetEgress>;
    type Limits = ();
    type Grant<'p> = DestinationGrant<'p, NetEgress, ()>;

    fn capabilities(role: &CheckedRole) -> &[Arc<CheckedCapability<NetScope<NetEgress>, ()>>] {
        role.egress()
    }

    fn grant<'p>(
        &self,
        capability: &'p CheckedCapability<NetScope<NetEgress>, ()>,
        decide_only: DecideOnly,
    ) -> Option<DestinationGrant<'p, NetEgress, ()>> {
        destination_grant(self.destination_id, capability, decide_only)
    }
}

/// `net.tunnel` treats its destination like `net.egress.request`: the scope has the same form and
/// so has the grant, each with its own action in the type. It also has the execution limits, which
/// the pump enforces.
impl Ask for TunnelAsk<'_> {
    const ACTION: &'static str = "net.tunnel";
    const GOVERNED_BY_KILL_SWITCH: bool = true;
    type Scope = NetScope<NetTunnel>;
    type Limits = ExecLimits;
    type Grant<'p> = DestinationGrant<'p, NetTunnel, ExecLimits>;

    fn capabilities(
        role: &CheckedRole,
    ) -> &[Arc<CheckedCapability<NetScope<NetTunnel>, ExecLimits>>] {
        role.tunnel()
    }

    fn grant<'p>(
        &self,
        capability: &'p CheckedCapability<NetScope<NetTunnel>, ExecLimits>,
        decide_only: DecideOnly,
    ) -> Option<DestinationGrant<'p, NetTunnel, ExecLimits>> {
        destination_grant(self.destination_id, capability, decide_only)
    }
}

impl Ask for BindAsk<'_> {
    const ACTION: &'static str = "gateway.bind";
    const GOVERNED_BY_KILL_SWITCH: bool = false;
    type Scope = BindScope;
    type Limits = ();
    type Grant<'p> = CapabilityGrant<'p, BindScope, ()>;

    fn capabilities(role: &CheckedRole) -> &[Arc<CheckedCapability<BindScope, ()>>] {
        role.bind()
    }

    fn grant<'p>(
        &self,
        capability: &'p CheckedCapability<BindScope, ()>,
        decide_only: DecideOnly,
    ) -> Option<CapabilityGrant<'p, BindScope, ()>> {
        capability
            .scope
            .matches(self.address)
            .then_some(CapabilityGrant::new(capability, decide_only))
    }
}

// -- Grants --

use grant::{CapabilityGrant, DestinationGrant};

/// A module of its own for the grants, so their fields are private in the rest of `decision` too: a
/// grant is built only with a [`DecideOnly`], and only `decide_recorded` issues one.
mod grant {
    use super::DecideOnly;
    use crate::policy_schema::{CheckedCapability, CheckedDestination, NetScope};

    /// A grant without a destination (`ai.request`, `gateway.bind`): the capability that matched.
    /// Its field is private, and it is built only with a [`DecideOnly`].
    #[cfg_attr(test, derive(Debug))]
    pub struct CapabilityGrant<'p, S, L> {
        capability: &'p CheckedCapability<S, L>,
    }

    impl<'p, S, L> CapabilityGrant<'p, S, L> {
        /// The grant by `capability`; the `DecideOnly` proves that `decide_recorded` asks.
        pub(super) fn new(capability: &'p CheckedCapability<S, L>, _: DecideOnly) -> Self {
            Self { capability }
        }

        /// The capability that matched, with its limits.
        pub fn capability(&self) -> &'p CheckedCapability<S, L> {
            self.capability
        }
    }

    /// A grant for the network (`net.egress.request`, `net.tunnel`): the capability that matched
    /// and the destination that was checked when the policy was loaded. Its fields are private, and
    /// it is built only with a [`DecideOnly`].
    #[cfg_attr(test, derive(Debug))]
    pub struct DestinationGrant<'p, A, L> {
        capability: &'p CheckedCapability<NetScope<A>, L>,
        destination: &'p CheckedDestination,
    }

    impl<'p, A, L> DestinationGrant<'p, A, L> {
        /// The grant by `capability` for `destination`; the `DecideOnly` proves that
        /// `decide_recorded` is asking.
        pub(super) fn new(
            capability: &'p CheckedCapability<NetScope<A>, L>,
            destination: &'p CheckedDestination,
            _: DecideOnly,
        ) -> Self {
            Self {
                capability,
                destination,
            }
        }

        /// The capability that matched, with its limits.
        pub fn capability(&self) -> &'p CheckedCapability<NetScope<A>, L> {
            self.capability
        }

        /// The checked destination of the grant.
        pub fn destination(&self) -> &'p CheckedDestination {
            self.destination
        }
    }
}

/// The grant of both kinds for the network: with the checked destination, if the scope of the
/// capability names it.
fn destination_grant<'p, A, L>(
    destination_id: &str,
    capability: &'p CheckedCapability<NetScope<A>, L>,
    decide_only: DecideOnly,
) -> Option<DestinationGrant<'p, A, L>> {
    capability
        .scope
        .destination(destination_id)
        .map(|destination| DestinationGrant::new(capability, destination, decide_only))
}

// -- Decision --

/// The result of a decision: the grant of its kind, or the reason why it is denied.
#[derive(Debug)]
pub enum Decision<G> {
    Allow(G),
    Deny(ReasonCode),
}

/// The reason of a decision, for the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonCode {
    KillSwitchActive,
    SubjectNotFound,
    SubjectDisabled,
    NoMatchingCapability,
    /// A capability of the account names the provider and has not expired, but none names the model
    /// with it.
    ModelNotAllowed,
    CapabilityMatched,
    BindingDisabled,
    /// The capability that fits has had its `per_minute` calls in this minute.
    RateLimitExceeded {
        per_minute: u32,
    },
    CapabilityTtlExpired,
}

impl ReasonCode {
    /// The reason as text, in the wording of [`AuditReason`], as it stands in the record.
    pub fn as_str(&self) -> &'static str {
        AuditReason::from(*self).as_str()
    }
}

/// The reason of a decision in its record.
impl From<ReasonCode> for AuditReason {
    fn from(reason: ReasonCode) -> Self {
        match reason {
            ReasonCode::KillSwitchActive => Self::KillSwitchActive,
            ReasonCode::SubjectNotFound => Self::SubjectNotFound,
            ReasonCode::SubjectDisabled => Self::SubjectDisabled,
            ReasonCode::NoMatchingCapability => Self::NoMatchingCapability,
            ReasonCode::ModelNotAllowed => Self::ModelNotAllowed,
            ReasonCode::CapabilityMatched => Self::CapabilityMatched,
            ReasonCode::BindingDisabled => Self::BindingDisabled,
            ReasonCode::RateLimitExceeded { .. } => Self::RateLimitExceeded,
            ReasonCode::CapabilityTtlExpired => Self::CapabilityTtlExpired,
        }
    }
}

// -- The context of a decision --

pub use ctx::GatewayCtx;

/// A module of its own for the context of a decision, so its fields are private in the rest of
/// `decision` too: only `new` builds it, and in cells also `at` and `at_instant`.
mod ctx {
    use std::time::{Instant, SystemTime};

    use crate::kill_switch::KillSwitch;
    use crate::policy_schema::CheckedPolicy;

    /// What every decision (`decide`) needs besides the request: the policy, the kill switch and
    /// the time. The audit is handed in separately, as `&mut`. The hash for each record comes from
    /// the policy itself (`CheckedPolicy::hash`).
    pub struct GatewayCtx<'a> {
        policy: &'a CheckedPolicy,
        kill_switch: &'a KillSwitch,
        /// The time of the decision on the wall clock. Only the TTL reads it; the timestamp of a
        /// record is set by the audit when it appends the record. In the program only
        /// `GatewayCtx::new` sets it.
        now: SystemTime,
        /// The same instant on the monotonic clock. Only the window of the counters reads it, so a
        /// wall clock that someone has changed does not reach them. In the program only
        /// `GatewayCtx::new` sets it.
        instant: Instant,
    }

    impl<'a> GatewayCtx<'a> {
        /// The context of a decision now: it takes wall clock and monotonic clock when it is built.
        /// ⛔ The caller builds it anew for each request and each bind and never keeps one. No type
        /// ensures this: a context that was kept would decide with an old time.
        pub fn new(policy: &'a CheckedPolicy, kill_switch: &'a KillSwitch) -> Self {
            Self {
                policy,
                kill_switch,
                now: SystemTime::now(),
                instant: Instant::now(),
            }
        }

        /// Fixture access: a decision at the time `now` on the wall clock; the monotonic clock is
        /// at `test_support::decision_instant`.
        #[cfg(test)]
        pub(crate) fn at(
            policy: &'a CheckedPolicy,
            kill_switch: &'a KillSwitch,
            now: SystemTime,
        ) -> Self {
            Self {
                policy,
                kill_switch,
                now,
                instant: crate::test_support::decision_instant(),
            }
        }

        /// Fixture access: a decision at `instant` on the monotonic clock; the wall clock is at
        /// `test_support::decision_time`.
        #[cfg(test)]
        pub(crate) fn at_instant(
            policy: &'a CheckedPolicy,
            kill_switch: &'a KillSwitch,
            instant: Instant,
        ) -> Self {
            Self {
                policy,
                kill_switch,
                now: crate::test_support::decision_time(),
                instant,
            }
        }

        /// The policy that decides.
        pub fn policy(&self) -> &'a CheckedPolicy {
            self.policy
        }

        /// The kill switch that the decision asks.
        pub(super) fn kill_switch(&self) -> &'a KillSwitch {
            self.kill_switch
        }

        /// The time of the decision on the wall clock.
        pub(super) fn now(&self) -> SystemTime {
            self.now
        }

        /// The instant of the decision on the monotonic clock.
        pub(super) fn instant(&self) -> Instant {
            self.instant
        }
    }
}

// -- decide(): the only way to a decision --

use gate::{decide_recorded, DecideOnly};

/// Decides about a request (`POLICY_SPEC` §5). Fail-closed: whatever is missing denies it
/// (exception: a TTL of `0` never expires, I-4).
///
/// Every decision comes from `decide_recorded`, so it has its record (I-3). The error is that of
/// the sink: the chain can refuse a record (I-41), and then there is no decision, and the caller
/// must not go on; the buffer of a request never fails.
pub fn decide<'p, A: Ask, S: RecordSink + ?Sized>(
    subject_id: &str,
    ask: &A,
    ctx: &GatewayCtx<'p>,
    audit: &mut S,
) -> Result<Decision<A::Grant<'p>>, S::Error> {
    decide_recorded(subject_id, ask, ctx, audit).map(RecordedDecision::into_decision)
}

/// A module of its own for the decision, so the field of [`DecideOnly`] is private in the rest of
/// `decision` too: only `decide_recorded` issues one.
mod gate {
    use super::{
        emit_decision_event, epoch_seconds, record_decision, ttl_expired, Ask, Decision,
        GatewayCtx, ReasonCode, RecordedDecision, Trail,
    };
    use crate::audit::{AuditDecision, AuditReason, EventKind, RecordSink};

    /// Only `decide_recorded` builds this value, since its field is private. Without it nobody can
    /// call [`Ask::grant`], and no grant arises.
    pub struct DecideOnly(());

    /// The core of [`decide`](super::decide): every way out is a [`RecordedDecision`], and only
    /// `record_decision` builds one, after its record is in the sink.
    /// The numbers of the steps in the body are fixed ids that the documents use; a gap in them is
    /// no missing check.
    pub(super) fn decide_recorded<'p, A: Ask, S: RecordSink + ?Sized>(
        subject_id: &str,
        ask: &A,
        ctx: &GatewayCtx<'p>,
        audit: &mut S,
    ) -> Result<RecordedDecision<A::Grant<'p>>, S::Error> {
        let policy = ctx.policy();
        let trail = Trail {
            policy_hash: policy.hash(),
            subject_id,
            action: A::ACTION,
        };

        // Step 1: the kill switch, for every request; the bind of the daemon is exempt
        // (`Ask::GOVERNED_BY_KILL_SWITCH`).
        if A::GOVERNED_BY_KILL_SWITCH && ctx.kill_switch().is_active() {
            return record_decision(
                audit,
                &trail,
                Decision::Deny(ReasonCode::KillSwitchActive),
                "",
            );
        }

        // For the TTL: when the policy was created, and the time of the context, both in seconds of
        // the epoch. Without the latter (a time before the epoch) every TTL above 0 has expired
        // (`ttl_expired`).
        let created_at_epoch = policy.created_at();
        let now_epoch = epoch_seconds(ctx.now());

        // Step 3: the subject exists and is enabled.
        let subject = match policy.policy().subjects.iter().find(|s| s.id == subject_id) {
            Some(s) => s,
            None => {
                return record_decision(
                    audit,
                    &trail,
                    Decision::Deny(ReasonCode::SubjectNotFound),
                    "",
                );
            }
        };

        if !subject.is_enabled {
            return record_decision(
                audit,
                &trail,
                Decision::Deny(ReasonCode::SubjectDisabled),
                "",
            );
        }

        // Step 5: the capabilities of the subject, through its bindings and their roles.
        let enabled_bindings: Vec<_> = policy
            .bindings()
            .iter()
            .filter(|b| b.subject_id() == subject_id && b.enabled())
            .collect();

        if enabled_bindings.is_empty() {
            return record_decision(
                audit,
                &trail,
                Decision::Deny(ReasonCode::BindingDisabled),
                "",
            );
        }

        // The capabilities of the action: the bindings in the order of the policy, then the roles
        // and their capabilities in the order in which they are named.
        let capabilities = enabled_bindings
            .into_iter()
            .flat_map(|binding| binding.roles())
            .flat_map(|role| A::capabilities(role));

        // Step 6: find a capability. The kind has chosen those of its action, and one whose scope
        // fits gives the grant. If none does, the reason is that of the last one that says more
        // (`Ask::near_miss`), but never of one that has expired.
        let mut unmatched = ReasonCode::NoMatchingCapability;
        for cap in capabilities {
            let expired = ttl_expired(cap.ttl_seconds, created_at_epoch, now_epoch);
            let Some(grant) = ask.grant(cap, DecideOnly(())) else {
                if !expired {
                    unmatched = ask.near_miss(cap).unwrap_or(unmatched);
                }
                continue;
            };

            // Step 6a: the TTL (POLICY_SPEC §5 step 5, fail-closed).
            if expired {
                emit_decision_event(
                    audit,
                    &trail,
                    EventKind::PolicyDeny,
                    AuditDecision::Deny,
                    AuditReason::from(ReasonCode::CapabilityTtlExpired),
                    &format!("capability:{};ttl:{}", cap.id, cap.ttl_seconds),
                )?;
                continue; // This one does not count; the next one can still match.
            }

            // Step 6b: the rate (POLICY_SPEC §4.6, fail-closed). The capability counts the call
            // against the limit of its policy.
            // §I-6:step-6b-rate-check
            if let Err(per_minute) = cap.try_count_call(ctx.instant()) {
                return record_decision(
                    audit,
                    &trail,
                    Decision::Deny(ReasonCode::RateLimitExceeded { per_minute }),
                    &format!("capability:{};limit_per_minute:{per_minute}", cap.id),
                );
            }

            // Step 9: allowed.
            return record_decision(
                audit,
                &trail,
                Decision::Allow(grant),
                &format!("capability:{}", cap.id),
            );
        }

        // No capability has matched: default deny.
        record_decision(audit, &trail, Decision::Deny(unmatched), "")
    }
}

/// The time `now` in seconds of the epoch, as [`ttl_expired`] takes it; `None` before the epoch.
pub(crate) fn epoch_seconds(now: SystemTime) -> Option<u64> {
    let since = now.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

/// Whether the TTL of a capability has expired at `now` (`POLICY_SPEC` §4.4). `0` never expires,
/// also without `now`. Any other expires once `ttl_seconds` seconds have passed since `created`,
/// and fail-closed also without `now` (a time before the Unix epoch) and if `now` is before
/// `created`.
pub(crate) fn ttl_expired(ttl_seconds: u64, created: u64, now: Option<u64>) -> bool {
    if ttl_seconds == 0 {
        return false;
    }
    match now {
        Some(now) => now
            .checked_sub(created)
            .is_none_or(|elapsed| elapsed >= ttl_seconds),
        None => true,
    }
}

// -- The records of decide() --

/// The fields that all records of one decision share.
struct Trail<'a> {
    policy_hash: &'a str,
    subject_id: &'a str,
    action: &'static str,
}

/// Books one event of a decision. Only event_kind, decision, reason_code and detail differ within a
/// decision; resource_ref, provider and provider_model_id are always empty, the tokens 0.
fn emit_decision_event<S: RecordSink + ?Sized>(
    audit: &mut S,
    trail: &Trail<'_>,
    event_kind: EventKind,
    decision: AuditDecision,
    reason_code: AuditReason,
    detail: &str,
) -> Result<(), S::Error> {
    audit.append_record(&AuditEvent {
        event_kind,
        policy_hash: trail.policy_hash,
        subject_id: trail.subject_id,
        action: trail.action,
        decision,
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

use recorded::{record_decision, RecordedDecision};

/// A module of its own for the recorded decision, so its field is private in the rest of `decision`
/// too: only [`record_decision`] builds one, after its record is in the sink.
mod recorded {
    use super::{emit_decision_event, Decision, ReasonCode, Trail};
    use crate::audit::{AuditDecision, AuditReason, EventKind, RecordSink};

    /// A decision whose record is in the sink. Its field is private, and only [`record_decision`]
    /// builds one.
    #[must_use]
    pub(super) struct RecordedDecision<G>(Decision<G>);

    impl<G> RecordedDecision<G> {
        /// The decision whose record is in the sink.
        pub(super) fn into_decision(self) -> Decision<G> {
            self.0
        }
    }

    /// Books `decision` and then returns it as a recorded one. Kind, verdict and reason follow from
    /// the decision, and `detail` comes from the caller. If the sink does not take the record, its
    /// error comes back.
    pub(super) fn record_decision<G, S: RecordSink + ?Sized>(
        audit: &mut S,
        trail: &Trail<'_>,
        decision: Decision<G>,
        detail: &str,
    ) -> Result<RecordedDecision<G>, S::Error> {
        let (event_kind, verdict, reason) = match &decision {
            Decision::Allow(_) => (
                EventKind::PolicyAllow,
                AuditDecision::Allow,
                ReasonCode::CapabilityMatched,
            ),
            Decision::Deny(reason) => (EventKind::PolicyDeny, AuditDecision::Deny, *reason),
        };
        emit_decision_event(
            audit,
            trail,
            event_kind,
            verdict,
            AuditReason::from(reason),
            detail,
        )?;
        Ok(RecordedDecision(decision))
    }
}

#[cfg(test)]
#[path = "decision_tests.rs"]
mod tests;
