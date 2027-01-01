//! The plans for the settings of the policy file (`POST /admin/policy/setting`): for each setting
//! exactly its field in `policy.json`, computed without I/O; the config stays as it is.
//!
//! A child module of `cli_provider` like `cli_door.rs`. The check of a plan and the write are the
//! ones of the door (`cli_door_plans.rs::finish_change`, `cli_door_plans.rs::write_change`), with
//! the same rules of the load, the same messages and the same core. What there is of a provider
//! comes from `cli_standing.rs::provider_standing`, whether the tunnel is set up from
//! `cli_door.rs::tunnel_setup`.

use std::path::Path;

use super::door::{self, ChangeRejected, TunnelSetup};
use super::{ChangeRecord, PolicyChange, ProviderIds, ProviderState, WriteOrder};
use crate::config::{GatewayConfig, ProviderName};
use crate::policy_schema::{Capability, Policy};

/// The message for limits of the tunnel if the subject `proxy` is not set up.
const TUNNEL_ABSENT: &str =
    "the tunnel is not set up - 'gateway tunnel allow <host>:<port>' sets it up";

/// The value of `audit.cap_regime`, read only from its exact words.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(try_from = "String")]
pub(crate) enum CapRegime {
    Rotate,
    Stop,
}

impl CapRegime {
    /// The word in the policy.
    fn as_str(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Stop => "stop",
        }
    }
}

impl TryFrom<String> for CapRegime {
    type Error = &'static str;

    /// The value for the word; any other text is an error.
    fn try_from(text: String) -> Result<Self, Self::Error> {
        [Self::Rotate, Self::Stop]
            .into_iter()
            .find(|regime| regime.as_str() == text)
            .ok_or("cap_regime is rotate or stop")
    }
}

/// A setting as the body has it (`{<name>: <value>}`): exactly one name, each with its form, and
/// every struct only as an object. The name of a provider is not checked yet.
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettingInput {
    AllowNonPublicIps(bool),
    RequireCertFingerprints(bool),
    CapRegime(CapRegime),
    TunnelLimits(crate::object_form::Object<TunnelLimitsInput>),
    ProviderLimits(crate::object_form::Object<ProviderLimitsInput>),
    ProviderModels(crate::object_form::Object<ProviderModelsInput>),
}

/// The value of `tunnel_limits`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TunnelLimitsInput {
    sent_bytes: u64,
    received_bytes: u64,
    calls_per_minute: u64,
}

/// The value of `provider_limits`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderLimitsInput {
    provider: String,
    request_bytes: u64,
    response_bytes: u64,
    runtime_ms: u64,
    calls_per_minute: u64,
}

/// The value of `provider_models`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderModelsInput {
    provider: String,
    models: Vec<String>,
}

impl SettingInput {
    /// The setting with the name of the provider as a `config::ProviderName`; `None` if the name
    /// breaks the rule for names.
    pub(crate) fn into_setting(self) -> Option<Setting> {
        let provider = |raw: &str| ProviderName::parse(raw).ok();
        Some(match self {
            Self::AllowNonPublicIps(on) => Setting::AllowNonPublicIps(on),
            Self::RequireCertFingerprints(on) => Setting::RequireCertFingerprints(on),
            Self::CapRegime(regime) => Setting::CapRegime(regime),
            Self::TunnelLimits(limits) => {
                let TunnelLimitsInput {
                    sent_bytes,
                    received_bytes,
                    calls_per_minute,
                } = limits.into_inner();
                Setting::TunnelLimits {
                    sent_bytes,
                    received_bytes,
                    calls_per_minute,
                }
            }
            Self::ProviderLimits(limits) => {
                let ProviderLimitsInput {
                    provider: raw,
                    request_bytes,
                    response_bytes,
                    runtime_ms,
                    calls_per_minute,
                } = limits.into_inner();
                Setting::ProviderLimits {
                    provider: provider(&raw)?,
                    request_bytes,
                    response_bytes,
                    runtime_ms,
                    calls_per_minute,
                }
            }
            Self::ProviderModels(models) => {
                let ProviderModelsInput {
                    provider: raw,
                    models,
                } = models.into_inner();
                Setting::ProviderModels {
                    provider: provider(&raw)?,
                    models,
                }
            }
        })
    }
}

/// A setting of the policy file with its new value.
pub(crate) enum Setting {
    /// `network.allow_non_public_ips`.
    AllowNonPublicIps(bool),
    /// `network.require_cert_fingerprints`.
    RequireCertFingerprints(bool),
    /// `audit.cap_regime`.
    CapRegime(CapRegime),
    /// The limits of the capability `cap_tunnel_proxy`: sent is `max_payload_bytes` (from the tool
    /// to the target), received is `max_output_bytes`, and the calls are `max_calls_per_minute`.
    TunnelLimits {
        sent_bytes: u64,
        received_bytes: u64,
        calls_per_minute: u64,
    },
    /// The limits of the capability `cap_ai_<name>`: the request is `max_payload_bytes`, the
    /// response `max_output_bytes`, the run time `max_runtime_ms`. The calls are
    /// `max_calls_per_minute` of it AND of `cap_egress_<name>`: a request counts against both, so
    /// the lower one would hold.
    ProviderLimits {
        provider: ProviderName,
        request_bytes: u64,
        response_bytes: u64,
        runtime_ms: u64,
        calls_per_minute: u64,
    },
    /// The models of the capability `cap_ai_<name>` (`scope.models`).
    ProviderModels {
        provider: ProviderName,
        models: Vec<String>,
    },
}

impl Setting {
    /// The name of the setting in the body, the answer and the anchor.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::AllowNonPublicIps(_) => "allow_non_public_ips",
            Self::RequireCertFingerprints(_) => "require_cert_fingerprints",
            Self::CapRegime(_) => "cap_regime",
            Self::TunnelLimits { .. } => "tunnel_limits",
            Self::ProviderLimits { .. } => "provider_limits",
            Self::ProviderModels { .. } => "provider_models",
        }
    }
}

/// Why there is no plan for a setting, in the two kinds of `cli_door_plans.rs::ChangeRejected`: the
/// present state does not allow the setting (`Refused`), also if the planned state would break a
/// rule of the load or the cap for reading; or the computation itself fails (`Failed`). Both have
/// the message.
pub(crate) enum RuleRejected {
    Refused(String),
    Failed(String),
}

impl From<ChangeRejected> for RuleRejected {
    /// The kind stays the same.
    fn from(rejected: ChangeRejected) -> Self {
        match rejected {
            ChangeRejected::Refused(message) => Self::Refused(message),
            ChangeRejected::Failed(message) => Self::Failed(message),
        }
    }
}

/// The plan of a setting for the writing core.
pub(crate) struct PlannedSetting {
    change: PolicyChange,
}

/// The plan of `setting`: the policy with exactly its field changed, the config as it is, checked
/// as by the load. A value equal to the present one is planned like any other.
pub(crate) fn plan_setting(
    config: &GatewayConfig,
    policy: &Policy,
    setting: &Setting,
) -> Result<PlannedSetting, RuleRejected> {
    let mut policy = policy.clone();
    let record = apply(config, &mut policy, setting)?;
    let change = door::finish_change(config, false, &policy, WriteOrder::PolicyLast, record)?;
    Ok(PlannedSetting { change })
}

/// Sets the field of the setting in `policy` and names the change: the action `gateway.policy`, the
/// detail `<name>=<value>` (for a provider its name as the value), and as the resource the setting
/// or the capability of the provider.
fn apply(
    config: &GatewayConfig,
    policy: &mut Policy,
    setting: &Setting,
) -> Result<ChangeRecord, RuleRejected> {
    let name = setting.name();
    let (value, resource) = match setting {
        Setting::AllowNonPublicIps(on) => {
            policy.network.allow_non_public_ips = *on;
            (on.to_string(), name.to_string())
        }
        Setting::RequireCertFingerprints(on) => {
            policy.network.require_cert_fingerprints = *on;
            (on.to_string(), name.to_string())
        }
        Setting::CapRegime(regime) => {
            policy.audit.cap_regime = regime.as_str().to_string();
            (regime.as_str().to_string(), name.to_string())
        }
        Setting::TunnelLimits {
            sent_bytes,
            received_bytes,
            calls_per_minute,
        } => {
            let right = tunnel_right(policy)?;
            right.limits.max_payload_bytes = Some(*sent_bytes);
            right.limits.max_output_bytes = Some(*received_bytes);
            right.limits.max_calls_per_minute = *calls_per_minute;
            (
                format!(
                    "sent:{sent_bytes},received:{received_bytes},per_minute:{calls_per_minute}"
                ),
                name.to_string(),
            )
        }
        Setting::ProviderLimits {
            provider,
            request_bytes,
            response_bytes,
            runtime_ms,
            calls_per_minute,
        } => {
            let egress = provider_right(config, policy, provider, |ids| ids.cap_egress)?;
            egress.limits.max_calls_per_minute = *calls_per_minute;
            let right = provider_right(config, policy, provider, |ids| ids.cap_ai)?;
            right.limits.max_calls_per_minute = *calls_per_minute;
            right.limits.max_payload_bytes = Some(*request_bytes);
            right.limits.max_output_bytes = Some(*response_bytes);
            right.limits.max_runtime_ms = Some(*runtime_ms);
            (provider.as_str().to_string(), right.id.clone())
        }
        Setting::ProviderModels { provider, models } => {
            let right = provider_right(config, policy, provider, |ids| ids.cap_ai)?;
            right.scope = with_models(std::mem::take(&mut right.scope), models);
            (provider.as_str().to_string(), right.id.clone())
        }
    };
    Ok(ChangeRecord::of_resource(
        "gateway.policy",
        format!("{name}={value}"),
        &resource,
    ))
}

/// The capability `cap_tunnel_proxy` in the form that the commands make; if the subject `proxy` is
/// not set up, or in another way, that is refused.
fn tunnel_right(policy: &mut Policy) -> Result<&mut Capability, RuleRejected> {
    match door::tunnel_setup(policy) {
        TunnelSetup::Complete { right, .. } => {
            #[expect(
                clippy::indexing_slicing,
                reason = "tunnel_setup found right in this list, which has not changed since"
            )]
            let capability = &mut policy.capabilities[right];
            Ok(capability)
        }
        TunnelSetup::Absent => Err(RuleRejected::Refused(TUNNEL_ABSENT.to_string())),
        TunnelSetup::Foreign => Err(RuleRejected::Refused(door::TUNNEL_FOREIGN.to_string())),
    }
}

/// The capability of the provider `provider` whose id `of` takes from its ids, if the policy has
/// all three of its entries; none or only a part is refused, in the words of the routes about
/// providers.
fn provider_right<'p>(
    config: &GatewayConfig,
    policy: &'p mut Policy,
    provider: &ProviderName,
    of: fn(ProviderIds) -> String,
) -> Result<&'p mut Capability, RuleRejected> {
    let state = super::provider_standing(config, policy, provider).state;
    let id = of(ProviderIds::of(provider.as_str()));
    match (state, policy.capabilities.iter_mut().find(|c| c.id == id)) {
        (ProviderState::Complete, Some(right)) => Ok(right),
        (ProviderState::Absent, _) => {
            Err(RuleRejected::Refused(super::PROVIDER_NOT_FOUND.to_string()))
        }
        _ => Err(RuleRejected::Refused(super::PROVIDER_PARTIAL.to_string())),
    }
}

/// `scope` with the list `models`; a scope that is no object becomes one with only the models,
/// which the load then rejects.
fn with_models(scope: serde_json::Value, models: &[String]) -> serde_json::Value {
    let mut scope = match scope {
        serde_json::Value::Object(scope) => scope,
        _ => serde_json::Map::new(),
    };
    scope.insert("models".to_string(), serde_json::json!(models));
    serde_json::Value::Object(scope)
}

/// The write of a plan of a setting through `cli_door_plans.rs::write_change`, without a key; how
/// the chain is saved and the `reason_code` come from the caller.
pub(crate) fn setting_write(
    dir: &Path,
    planned: &PlannedSetting,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: super::AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<super::ChangeWritten, super::ChangeFailed> {
    door::write_change(dir, &planned.change, target, writer, persist)
}

#[cfg(test)]
#[path = "cli_rules_tests.rs"]
mod tests;
