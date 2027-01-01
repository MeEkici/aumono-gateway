//! Inputs, refusals and plans of the door and of the targets, with their write: every plan is
//! computed only from the config and the policy and is written through
//! `cli_write.rs::policy_change_write`. A child module of `door`.

use super::*;

/// The limits of the capability for tunnels: 600 calls per minute, 10 GB per direction and tunnel,
/// no limit of the run time.
const TUNNEL_LIMITS: crate::policy_schema::Limits = crate::policy_schema::Limits {
    max_calls_per_minute: 600,
    max_payload_bytes: Some(10_000_000_000),
    max_runtime_ms: Some(0),
    max_output_bytes: Some(10_000_000_000),
};

// -- Inputs and refusals --

/// A target of the door in its form (`policy_schema::door_target`): the host in small letters, the
/// port and the id (`policy_schema::door_allowlist_id`). Only [`DoorTarget::parse`] builds it.
pub(crate) struct DoorTarget {
    pub(super) host: String,
    pub(super) port: NonZeroU16,
    pub(super) id: String,
}

impl DoorTarget {
    /// The target in `input`; `None` if `input` does not have the form of a target.
    pub(crate) fn parse(input: &str) -> Option<Self> {
        let (host, port) = crate::policy_schema::door_target(input)?;
        let id = crate::policy_schema::door_allowlist_id(&host, port.get());
        Some(Self {
            host: host.host().to_ascii_lowercase(),
            port,
            id,
        })
    }
}

/// The form of a target, without a value: the commands put the input in front of it, the routes
/// name only the form.
pub(crate) fn target_rule() -> String {
    format!(
        "expected <host>:<port>; host: {}; port: 1-65535 without leading zero",
        crate::policy_schema::hostname_rule()
    )
}

/// A check value of the door in the form that the policy accepts (`policy_schema::is_sha256_hex`).
/// Only [`CheckValue::parse`] builds it.
pub(crate) struct CheckValue(String);

impl CheckValue {
    /// `value` as a check value; `None` if it does not consist of 64 hex characters.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        crate::policy_schema::is_sha256_hex(value).then(|| Self(value.to_owned()))
    }
}

/// The rule for the check value that `door move` reads from stdin, without a value.
pub(super) const CHECK_VALUE_RULE: &str =
    "the check value must be 64 hex digits, as 'gateway door token --port <N>' names it";

/// The lowest port to which the door can move: below it, by the default of the kernel
/// (`ip_unprivileged_port_start`), only a process with the right to do so can bind, and the daemon
/// never acquires it.
const MOVABLE_PORT_MIN: u16 = 1024;

/// The rule for the port of a move, without a value.
pub(crate) const MOVABLE_PORT_RULE: &str = "port must be a number from 1024 to 65535";

/// A port to which the door may move (1024 to 65535). Only [`MovablePort::parse`] builds it;
/// `POST /admin/door/port`, `gateway door token --port` and `gateway door move` take
/// it.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct MovablePort(NonZeroU16);

impl MovablePort {
    /// `raw` as the port of a move; `None` below 1024 and above 65535.
    pub(crate) fn parse(raw: u64) -> Option<Self> {
        let port = NonZeroU16::new(u16::try_from(raw).ok()?)?;
        (port.get() >= MOVABLE_PORT_MIN).then_some(Self(port))
    }

    /// The port.
    pub(crate) fn get(self) -> NonZeroU16 {
        self.0
    }
}

/// The new check value of the door: from a token of this process, whose proxy setting is then shown
/// or stored, or as a value whose token only its maker knows (`gateway door token`). The daemon
/// never has a token.
pub(super) enum NewToken<'t> {
    Generated(&'t DoorToken, Delivery),
    CheckValue(CheckValue),
}

/// Why a planned state does not pass a stage of [`finish_change`], in two kinds: it would break a
/// rule of the load or the consistency, or it would be over the cap for reading (`Refused`); or the
/// computation itself fails (`Failed`). Both have the message of the command. The plans of the door
/// and of the settings (`cli_rules.rs::RuleRejected`) keep the kind.
pub(crate) enum ChangeRejected {
    Refused(String),
    Failed(String),
}

impl ChangeRejected {
    /// A plan that failed at the stage `stage`; `is_rejection` of `cli_remove.rs::RemoveStage`
    /// decides the kind.
    pub(super) fn at(stage: super::RemoveStage, message: String) -> Self {
        if stage.is_rejection() {
            Self::Refused(message)
        } else {
            Self::Failed(message)
        }
    }
}

/// Why there is no plan for the door, in three kinds that the daemon answers differently. Each has
/// the message of the command.
/// - `Refused`: the present state does not allow the operation, also at a stage of
///   [`finish_change`].
/// - `Failed`: the computation itself fails.
/// - `NotPublic`: a target is not public by its form, and the policy allows only public ones
///   (`policy_schema.rs::is_public_by_form`).
pub(crate) enum DoorRejected {
    Refused(String),
    Failed(String),
    NotPublic(String),
}

impl From<ChangeRejected> for DoorRejected {
    /// The kind stays the same.
    fn from(rejected: ChangeRejected) -> Self {
        match rejected {
            ChangeRejected::Refused(message) => Self::Refused(message),
            ChangeRejected::Failed(message) => Self::Failed(message),
        }
    }
}

impl DoorRejected {
    /// The message of the command.
    pub(super) fn into_message(self) -> String {
        match self {
            Self::Refused(message) | Self::Failed(message) | Self::NotPublic(message) => message,
        }
    }
}

// -- Plans --

/// What a command that writes will do: the plan for the writing core, and the lines that name it
/// before the question and after the write.
pub(crate) struct Planned {
    pub(super) change: PolicyChange,
    pub(super) summary: Vec<String>,
    pub(super) switches_online: bool,
    pub(super) question: String,
    pub(super) confirmed: String,
    pub(super) done: Vec<String>,
    /// What happens to the proxy setting and the stored one after the write.
    pub(super) setting: SettingStep,
}

/// How the proxy setting of a new token gets to the operator.
pub(super) enum Delivery {
    /// Exactly once on stdout; the gateway keeps no copy.
    Show,
    /// Stored in the home (`--keep`), where `gateway run` takes it from.
    Store,
}

impl Delivery {
    /// What the switch `--keep` chooses.
    pub(super) fn of(keep: bool) -> Self {
        if keep {
            Self::Store
        } else {
            Self::Show
        }
    }
}

/// What happens to the proxy setting and the stored one after a plan is written.
pub(super) enum SettingStep {
    /// The stored one stays as it is: the targets do not change the token, and the route for the
    /// check value and the move of the port (route and `door move`) know no token; after those,
    /// `gateway door keep` aligns the stored one.
    Untouched,
    /// The new one is shown exactly once; the stored and the prepared one are removed, since they
    /// do not belong to the door any more.
    Shown(Zeroizing<String>),
    /// The new one is stored and not shown; the prepared one is removed, since it does not belong
    /// to the door any more.
    Stored(Zeroizing<String>),
    /// The door closes: the stored and the prepared one are removed.
    Dropped,
}

impl SettingStep {
    /// The step for `setting`, the proxy setting of a new token, as `delivery` says.
    fn of(setting: Zeroizing<String>, delivery: Delivery) -> Self {
        match delivery {
            Delivery::Show => Self::Shown(setting),
            Delivery::Store => Self::Stored(setting),
        }
    }
}

/// Whether a command has something to do; `Nothing` has the message.
pub(super) enum Plan {
    Change(Box<Planned>),
    Nothing(&'static str),
}

/// Checks the changed state as the load does and makes the plan for the writing core. The policy is
/// serialized and parsed again, and config and policy are checked against each other; of the config
/// only `door_port` changes, and its type is its check. Both files have to fit into their cap for
/// reading (in the words of the commands for providers). The anchor is the hash of the bytes that
/// are written.
///
/// [`ChangeRejected::at`] decides the kind of a stage that failed. The plans of the settings
/// (`cli_rules.rs`) use this check too.
pub(in crate::cli_provider) fn finish_change(
    config: &GatewayConfig,
    config_changed: bool,
    policy: &Policy,
    order: WriteOrder,
    record: ChangeRecord,
) -> Result<PolicyChange, ChangeRejected> {
    use super::RemoveStage;
    let json = serde_json::to_string_pretty(policy).map_err(|e| {
        ChangeRejected::at(
            RemoveStage::PolicySerialization,
            format!("policy serialization: {e}"),
        )
    })?;
    Policy::parse(&json)
        .map_err(|e| ChangeRejected::at(RemoveStage::PolicyRoundtrip, format!("policy: {e}")))?;
    crate::cli_util::check_config_policy_consistency(config, policy).map_err(|e| {
        ChangeRejected::at(
            RemoveStage::Consistency,
            format!("config/policy mismatch: {e}"),
        )
    })?;
    let policy = crate::policy::HashedPolicyJson::of(json)
        .map_err(|e| ChangeRejected::at(RemoveStage::PolicyHash, format!("policy hash: {e}")))?;
    super::read_limits::plan(
        config_changed.then(|| crate::config::to_toml(config)),
        Some(policy),
        order,
        record,
    )
    .map_err(|e| {
        ChangeRejected::at(
            RemoveStage::FileSize,
            super::remove_invalid_message(RemoveStage::FileSize, &e.to_string()),
        )
    })
}

/// The plan of `door on`, only if the door is closed. Every role to which `owner` has an active
/// binding gets the capability to bind.
pub(super) fn plan_door_on(
    config: &GatewayConfig,
    policy: &Policy,
    port: NonZeroU16,
    token: &DoorToken,
    delivery: Delivery,
    owner: &str,
) -> Result<Planned, DoorRejected> {
    match door_state(config, policy) {
        DoorState::Off => {}
        DoorState::On(open, _) => {
            return Err(DoorRejected::Refused(format!(
                "the door is already on (port {open}) - 'gateway door new-token' replaces the \
                 token, 'gateway door off' closes it"
            )))
        }
        DoorState::Partial => return Err(DoorRejected::Refused(DOOR_PARTIAL.to_string())),
    }
    let roles = active_role_ids(policy, owner);
    if roles.is_empty() {
        return Err(DoorRejected::Refused(no_role_binding(owner)));
    }
    // As `door.rs::DoorAccounts::of` decides it: with a socket group the AI has its own account.
    let reach = match config.socket_group {
        None => "of this user account",
        Some(_) => "on this computer",
    };
    let mut config = config.clone();
    config.door_port = Some(port);
    let mut policy = policy.clone();
    for role in policy.roles.iter_mut().filter(|r| roles.contains(&r.id)) {
        role.capability_refs.push(BIND_RIGHT.to_string());
    }
    policy.capabilities.push(crate::policy_schema::Capability {
        id: BIND_RIGHT.to_string(),
        action: "gateway.bind".to_string(),
        scope: serde_json::json!({ "address": DOOR_IP.to_string() }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: 60,
            max_payload_bytes: None,
            max_runtime_ms: None,
            max_output_bytes: None,
        },
        ttl_seconds: 0,
    });
    policy.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: token.check_value(port),
    });
    let change = finish_change(
        &config,
        true,
        &policy,
        WriteOrder::PolicyLast,
        ChangeRecord::of_resource("gateway.door", format!("door_opened={port}"), "door"),
    )?;
    Ok(Planned {
        change,
        summary: vec![
            format!("door on {DOOR_IP}:{port}"),
            format!("  config.toml:  door_port = {port}"),
            format!("  policy.json:  {BIND_RIGHT}, network.door (new check value)"),
            "what this trades:".to_string(),
            format!("  - every program {reach} can reach the door"),
            "  - whoever holds the token reaches the allowed targets".to_string(),
            "  - no protection against an AI under your own account".to_string(),
        ],
        switches_online: false,
        question: "Open the door? [y/N] ".to_string(),
        confirmed: "opening the door (--confirm)".to_string(),
        done: vec!["door configured.".to_string()],
        setting: SettingStep::of(token.proxy_setting(port), delivery),
    })
}

/// The plan of `door off`: takes back every part of the door that is there; if there is none, there
/// is nothing to do.
pub(super) fn plan_door_off(config: &GatewayConfig, policy: &Policy) -> Result<Plan, DoorRejected> {
    if matches!(door_state(config, policy), DoorState::Off) {
        return Ok(Plan::Nothing(
            "the door is already off - nothing to change.",
        ));
    }
    let config_changed = config.door_port.is_some();
    let removed: Vec<&str> = [
        (
            BIND_RIGHT,
            policy.capabilities.iter().any(|c| c.id == BIND_RIGHT),
        ),
        ("network.door", policy.network.door.is_some()),
    ]
    .into_iter()
    .filter_map(|(part, present)| present.then_some(part))
    .collect();
    let mut summary = vec!["door off".to_string()];
    if config_changed {
        summary.push("  config.toml:  door_port removed".to_string());
    }
    if !removed.is_empty() {
        summary.push(format!("  policy.json:  {} removed", removed.join(", ")));
    }
    let mut config = config.clone();
    config.door_port = None;
    let mut policy = policy.clone();
    for role in &mut policy.roles {
        role.capability_refs.retain(|r| r != BIND_RIGHT);
    }
    policy.capabilities.retain(|c| c.id != BIND_RIGHT);
    policy.network.door = None;
    let change = finish_change(
        &config,
        config_changed,
        &policy,
        WriteOrder::PolicyFirst,
        ChangeRecord::of_resource("gateway.door", "door_closed".to_string(), "door"),
    )?;
    Ok(Plan::Change(Box::new(Planned {
        change,
        summary,
        switches_online: false,
        question: "Close the door? [y/N] ".to_string(),
        confirmed: "closing the door (--confirm)".to_string(),
        done: vec!["door closed.".to_string()],
        setting: SettingStep::Dropped,
    })))
}

/// The plan of a new check value, for `door new-token` and, through [`plan_door_check_value`], for
/// `POST /admin/door/token`: only if the door is open, and only the check value
/// changes.
pub(super) fn plan_door_new_token(
    config: &GatewayConfig,
    policy: &Policy,
    token: NewToken<'_>,
) -> Result<Planned, DoorRejected> {
    let port = open_door_port(config, policy).map_err(|e| DoorRejected::Refused(e.to_string()))?;
    let (check_value, setting) = match token {
        NewToken::Generated(token, delivery) => (
            token.check_value(port),
            SettingStep::of(token.proxy_setting(port), delivery),
        ),
        NewToken::CheckValue(CheckValue(value)) => (value, SettingStep::Untouched),
    };
    let mut policy = policy.clone();
    policy.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: check_value,
    });
    let change = finish_change(
        config,
        false,
        &policy,
        WriteOrder::PolicyLast,
        ChangeRecord::of_resource("gateway.door", "door_token_renewed".to_string(), "door"),
    )?;
    Ok(Planned {
        change,
        summary: vec![
            format!("door new-token {DOOR_IP}:{port}"),
            "  policy.json:  network.door (new check value) - the old token stops working at \
             the next start"
                .to_string(),
        ],
        switches_online: false,
        question: "Replace the door token? [y/N] ".to_string(),
        confirmed: "replacing the door token (--confirm)".to_string(),
        done: vec!["door token replaced.".to_string()],
        setting,
    })
}

/// The plan of `POST /admin/door/token`: the one of `door new-token` with the check value, but only
/// if the door listens on the port that the files name. That is the port for which
/// `gateway door token` computes the check value without `--port`, and the value counts only at
/// that port (`THREAT_MODEL` §47); otherwise the door would let nobody in from the reload until the
/// next start.
///
/// If the door is not open in the files, the plan of `door new-token` refuses.
pub(crate) fn plan_door_check_value(
    config: &GatewayConfig,
    policy: &Policy,
    bound: Option<NonZeroU16>,
    check: CheckValue,
) -> Result<Planned, DoorRejected> {
    if let Ok(port) = open_door_port(config, policy) {
        let listening = match bound {
            Some(bound) if bound == port => None,
            Some(bound) => Some(format!("the door listens on port {bound}")),
            None => Some("the door does not listen yet".to_string()),
        };
        if let Some(listening) = listening {
            return Err(DoorRejected::Refused(format!(
                "{listening}, config.toml names port {port} - restart the gateway and then renew \
                 the token, or undo the change"
            )));
        }
    }
    plan_door_new_token(config, policy, NewToken::CheckValue(check))
}

/// The plan of a move of the door: only the one for the writing core, since its route asks nothing
/// and shows no proxy setting.
pub(crate) struct PlannedMove {
    pub(super) change: PolicyChange,
}

/// The plan of a move to `port`, for `POST /admin/door/port`: only if the door is open and the port
/// is another one. Port and check value change together. ⛔ The new check value is on the disk
/// before the port, so an interruption in between never leaves the old check value at the new port.
pub(crate) fn plan_door_move(
    config: &GatewayConfig,
    policy: &Policy,
    port: MovablePort,
    check: CheckValue,
) -> Result<PlannedMove, DoorRejected> {
    let open = open_door_port(config, policy).map_err(|e| DoorRejected::Refused(e.to_string()))?;
    let port = other_port(open, port.get()).map_err(DoorRejected::Refused)?;
    let CheckValue(check_value) = check;
    let mut config = config.clone();
    config.door_port = Some(port);
    let mut policy = policy.clone();
    policy.network.door = Some(crate::policy_schema::DoorAccess {
        token_sha256: check_value,
    });
    let change = finish_change(
        &config,
        true,
        &policy,
        WriteOrder::PolicyFirst,
        ChangeRecord::of_resource("gateway.door", format!("door_moved={port}"), "door"),
    )?;
    Ok(PlannedMove { change })
}

/// The plan of `door move`, the move without the daemon. If the door is at `port` with this check
/// value already, there is nothing to do; that is how another try ends after one whose outcome
/// nobody saw. Otherwise it is the plan of [`plan_door_move`] with the lines for the command.
///
/// The stored proxy setting stays until `gateway door keep` aligns it with the door, as after the
/// route.
pub(super) fn plan_door_move_by_operator(
    config: &GatewayConfig,
    policy: &Policy,
    port: MovablePort,
    check: CheckValue,
) -> Result<Plan, DoorRejected> {
    let moved = door_port_and_check_value(config, policy).is_some_and(|(open, current)| {
        open == port.get() && current.eq_ignore_ascii_case(&check.0)
    });
    if moved {
        return Ok(Plan::Nothing(
            "the door is already on this port with this check value - nothing to change.",
        ));
    }
    let PlannedMove { change } = plan_door_move(config, policy, port, check)?;
    let port = port.get();
    Ok(Plan::Change(Box::new(Planned {
        change,
        summary: vec![
            format!("door move {DOOR_IP}:{port}"),
            format!("  config.toml:  door_port = {port}"),
            "  policy.json:  network.door (new check value)".to_string(),
        ],
        switches_online: false,
        question: "Move the door? [y/N] ".to_string(),
        confirmed: "moving the door (--confirm)".to_string(),
        done: vec![
            "door moved.".to_string(),
            "align the stored proxy setting with: gateway door keep".to_string(),
        ],
        setting: SettingStep::Untouched,
    })))
}

/// A target of the door from the input of the operator; the message names the sanitized input and
/// the form.
pub(super) fn target_of(input: &str) -> Result<DoorTarget, String> {
    DoorTarget::parse(input).ok_or_else(|| {
        format!(
            "invalid target '{}' - {}",
            sanitize_cli_echo(input),
            target_rule()
        )
    })
}

/// The plan of `tunnel allow` and of `POST /admin/tunnel/allow`: the first target creates the
/// subject, the role, the binding and the capability, and each further one is added to the
/// destinations of the capability. It refuses, in this order:
/// - every target if the policy requires pins; then no capability for `net.tunnel` would load
///   (`policy_schema.rs::Policy::validate`);
/// - a target that is not public by its form if the policy allows only public ones;
/// - a target that is allowed already;
/// - a setup of the subject that does not have the form that the commands write;
/// - a state that does not pass [`finish_change`].
pub(crate) fn plan_tunnel_allow(
    config: &GatewayConfig,
    policy: &Policy,
    target: &DoorTarget,
) -> Result<Planned, DoorRejected> {
    let DoorTarget { host, port, id } = target;
    if policy.network.require_cert_fingerprints {
        return Err(DoorRejected::Refused(
            "the policy requires certificate pins for every target \
             (require_cert_fingerprints) - a tunnel target carries none: the tool encrypts \
             end to end"
                .to_string(),
        ));
    }
    if !policy.network.allow_non_public_ips && !crate::policy_schema::is_public_by_form(host) {
        return Err(DoorRejected::NotPublic(
            crate::policy_schema::not_public_message(host, port.get()),
        ));
    }
    if policy.network.allowlist.iter().any(|e| e.id == *id) {
        return Err(DoorRejected::Refused(format!(
            "tunnel target {host}:{port} is already allowed"
        )));
    }
    let mut policy = policy.clone();
    let setup_line = match tunnel_setup(&policy) {
        TunnelSetup::Absent => {
            add_tunnel_setup(&mut policy, id);
            format!("{TUNNEL_RIGHT} (with subject {DOOR_SUBJECT_ID}, role {TUNNEL_ROLE}, binding)")
        }
        TunnelSetup::Complete {
            right,
            mut destinations,
        } => {
            destinations.push(id.clone());
            #[expect(
                clippy::indexing_slicing,
                reason = "tunnel_setup found right in this list, which has not changed since"
            )]
            let capability = &mut policy.capabilities[right];
            capability.scope = serde_json::json!({ "destinations": destinations });
            format!("{TUNNEL_RIGHT} destinations")
        }
        TunnelSetup::Foreign => return Err(DoorRejected::Refused(TUNNEL_FOREIGN.to_string())),
    };
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: id.clone(),
            host: host.clone(),
            port: port.get(),
            ip_pins: Vec::new(),
            cert_fingerprints: Vec::new(),
        });
    let switches_online = policy.network.offline_mode;
    policy.network.offline_mode = false;
    let change = finish_change(
        config,
        false,
        &policy,
        WriteOrder::PolicyLast,
        ChangeRecord::of_resource("gateway.tunnel", format!("tunnel_allowed={id}"), id),
    )?;
    Ok(Planned {
        change,
        summary: vec![
            format!("tunnel allow {host}:{port}"),
            format!("  policy.json:  allowlist {id}, {setup_line}"),
        ],
        switches_online,
        question: format!("Allow tunnels to {host}:{port}? [y/N] "),
        confirmed: format!("allowing tunnels to {host}:{port} (--confirm)"),
        done: vec![format!("tunnel target {host}:{port} allowed.")],
        setting: SettingStep::Untouched,
    })
}

/// Creates the subject, the role, the binding and the capability of the door, with `id` as the
/// first target.
fn add_tunnel_setup(policy: &mut Policy, id: &str) {
    policy.subjects.push(crate::policy_schema::Subject {
        id: DOOR_SUBJECT_ID.to_string(),
        is_enabled: true,
    });
    policy.roles.push(crate::policy_schema::Role {
        id: TUNNEL_ROLE.to_string(),
        capability_refs: vec![TUNNEL_RIGHT.to_string()],
    });
    policy.capabilities.push(crate::policy_schema::Capability {
        id: TUNNEL_RIGHT.to_string(),
        action: "net.tunnel".to_string(),
        scope: serde_json::json!({ "destinations": [id] }),
        limits: TUNNEL_LIMITS,
        ttl_seconds: 0,
    });
    policy.bindings.push(crate::policy_schema::Binding {
        subject_id: DOOR_SUBJECT_ID.to_string(),
        role_ids: vec![TUNNEL_ROLE.to_string()],
        binding_enabled: true,
    });
}

/// The plan of `tunnel remove` and of `POST /admin/tunnel/remove`: the entry and its destination
/// go. With the last target the subject, the role, the binding and the capability go too, and an
/// empty allowlist switches the policy to offline.
pub(crate) fn plan_tunnel_remove(
    config: &GatewayConfig,
    policy: &Policy,
    target: &DoorTarget,
) -> Result<Planned, DoorRejected> {
    let DoorTarget { host, port, id } = target;
    let (right, mut destinations) = match tunnel_setup(policy) {
        TunnelSetup::Complete {
            right,
            destinations,
        } if destinations.contains(id) => (right, destinations),
        TunnelSetup::Foreign => return Err(DoorRejected::Refused(TUNNEL_FOREIGN.to_string())),
        _ => {
            return Err(DoorRejected::Refused(format!(
                "tunnel target {host}:{port} is not allowed"
            )))
        }
    };
    let mut policy = policy.clone();
    destinations.retain(|d| d != id);
    policy.network.allowlist.retain(|e| e.id != *id);
    let changed = if destinations.is_empty() {
        policy.subjects.retain(|s| s.id != DOOR_SUBJECT_ID);
        policy.roles.retain(|r| r.id != TUNNEL_ROLE);
        policy.bindings.retain(|b| b.subject_id != DOOR_SUBJECT_ID);
        policy.capabilities.retain(|c| c.id != TUNNEL_RIGHT);
        format!(
            "allowlist {id}, {TUNNEL_RIGHT} with subject {DOOR_SUBJECT_ID}, role {TUNNEL_ROLE}, \
             binding removed"
        )
    } else {
        #[expect(
            clippy::indexing_slicing,
            reason = "tunnel_setup found right in the list that the clone has; only the \
                      other branch changes it"
        )]
        let capability = &mut policy.capabilities[right];
        capability.scope = serde_json::json!({ "destinations": destinations });
        format!("allowlist {id} removed, also from {TUNNEL_RIGHT} destinations")
    };
    let switches_offline = policy.network.allowlist.is_empty();
    if switches_offline {
        super::network_without_targets(&mut policy.network);
    }
    let change = finish_change(
        config,
        false,
        &policy,
        WriteOrder::PolicyFirst,
        ChangeRecord::of_resource("gateway.tunnel", format!("tunnel_removed={id}"), id),
    )?;
    let mut summary = vec![
        format!("tunnel remove {host}:{port}"),
        format!("  policy.json:  {changed}"),
    ];
    let mut done = vec![format!("tunnel target {host}:{port} removed.")];
    if switches_offline {
        summary.push("  network mode: last target - will switch to OFFLINE".to_string());
        done.push("network mode set to OFFLINE.".to_string());
    }
    Ok(Planned {
        change,
        summary,
        switches_online: false,
        question: format!("Remove the tunnel target {host}:{port}? [y/N] "),
        confirmed: format!("removing the tunnel target {host}:{port} (--confirm)"),
        done,
        setting: SettingStep::Untouched,
    })
}

/// Writes a plan of the door, for the commands and for the routes ([`write_change`]).
pub(crate) fn door_change_write(
    dir: &Path,
    planned: &Planned,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: super::AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<super::ChangeWritten, super::ChangeFailed> {
    write_change(dir, &planned.change, target, writer, persist)
}

/// Writes the plan of a move of the door ([`write_change`]).
pub(crate) fn door_move_write(
    dir: &Path,
    planned: &PlannedMove,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: super::AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<super::ChangeWritten, super::ChangeFailed> {
    write_change(dir, &planned.change, target, writer, persist)
}

/// Writes the plan `change` of the door or of a setting (`cli_rules.rs`) through
/// `cli_write.rs::policy_change_write`, without a key. How the chain is saved comes from the caller
/// (`file_persist`, `merge_and_save`), the `reason_code` with `writer` (`CLI_UPDATE`,
/// `SESSION_UPDATE`).
pub(in crate::cli_provider) fn write_change(
    dir: &Path,
    change: &PolicyChange,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: super::AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<super::ChangeWritten, super::ChangeFailed> {
    super::policy_change_write(
        dir,
        change,
        super::SecretStep::Keep,
        target,
        writer,
        crate::persist::atomic_write,
        persist,
    )
}
