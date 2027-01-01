//! What there is of a provider, and its preview: the ONE source for the commands `add` and `remove`
//! and for the route `GET /admin/providers/preview`. Pure, from the parsed files, and for the
//! preview also from the subject that asks; the command prints and the daemon serializes the same
//! values. The load checks the names of providers, the hosts and the ids of the policy, and the
//! command sanitizes every text when it prints it. A child module of `cli_provider`.

use super::*;

pub(super) use policy_parts::PolicyParts;

/// A module of its own for which entries the policy has, so the fields are private in the rest of
/// `cli_provider` too: only `of` and, in a test build, `for_test` build it.
mod policy_parts {
    use super::ProviderIds;

    /// Which of the three entries of a provider the policy has: `cap_ai_<name>`,
    /// `cap_egress_<name>` and `allow_<name>`.
    #[derive(Clone, Copy, serde::Serialize)]
    pub(crate) struct PolicyParts {
        cap_ai: bool,
        cap_egress: bool,
        allowlist: bool,
    }

    impl PolicyParts {
        /// The ONE place that finds out, for the listing, the preview, `add` and `remove`.
        pub(in crate::cli_provider) fn of(
            policy: &crate::policy_schema::Policy,
            ids: &ProviderIds,
        ) -> Self {
            Self {
                cap_ai: policy.capabilities.iter().any(|c| c.id == ids.cap_ai),
                cap_egress: policy.capabilities.iter().any(|c| c.id == ids.cap_egress),
                allowlist: policy.network.allowlist.iter().any(|a| a.id == ids.allow),
            }
        }

        pub(in crate::cli_provider) fn count(self) -> usize {
            [self.cap_ai, self.cap_egress, self.allowlist]
                .into_iter()
                .filter(|&present| present)
                .count()
        }

        /// Which of the three entries there are, as text for the commands; `add`, `remove` and the
        /// listing put it into lines of their own.
        pub(in crate::cli_provider) fn presence(self) -> String {
            format!(
                "cap_ai={} cap_egress={} allowlist={}",
                self.cap_ai, self.cap_egress, self.allowlist
            )
        }

        /// Whether the policy has `cap_ai_<name>`.
        #[cfg(test)]
        pub(in crate::cli_provider) fn cap_ai(self) -> bool {
            self.cap_ai
        }

        /// Whether the policy has `cap_egress_<name>`.
        #[cfg(test)]
        pub(in crate::cli_provider) fn cap_egress(self) -> bool {
            self.cap_egress
        }

        /// Whether the allowlist has `allow_<name>`.
        #[cfg(test)]
        pub(in crate::cli_provider) fn allowlist(self) -> bool {
            self.allowlist
        }

        /// Built from these three values.
        #[cfg(test)]
        pub(in crate::cli_provider) fn for_test(
            cap_ai: bool,
            cap_egress: bool,
            allowlist: bool,
        ) -> Self {
            Self {
                cap_ai,
                cap_egress,
                allowlist,
            }
        }
    }
}

/// The three ids that a provider has in the policy; they follow from its name.
#[derive(serde::Serialize)]
pub(super) struct ProviderIds {
    pub(super) cap_ai: String,
    pub(super) cap_egress: String,
    pub(super) allow: String,
}

impl ProviderIds {
    pub(super) fn of(name: &str) -> Self {
        Self {
            cap_ai: format!("cap_ai_{name}"),
            cap_egress: format!("cap_egress_{name}"),
            allow: crate::policy_schema::provider_allowlist_id(name),
        }
    }
}

/// How many of the three entries the policy has: none, all, or a part, which is inconsistent and
/// has to be repaired by hand.
#[derive(Clone, Copy, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ProviderState {
    Absent,
    Complete,
    Partial,
}

/// The message if a route does not find the provider, the same at every route.
pub(crate) const PROVIDER_NOT_FOUND: &str = "provider not found";

/// The message if the policy has only a part of the three entries of the provider, the same at
/// every route.
pub(crate) const PROVIDER_PARTIAL: &str = "provider is partially configured in policy";

/// The line of the commands if the policy has only a part of the three entries of the provider, the
/// same for `add` and `remove`.
pub(super) fn provider_partial_line(name: &str) -> String {
    format!(
        "provider '{}' is partially configured in policy",
        crate::sanitize::sanitize_cli_echo(name)
    )
}

/// What `gateway add` would do for this provider.
/// - `possible`: the plan would succeed for the subject that asks ([`add_would_succeed`]).
/// - `custom_required`: there is neither a template nor an entry in the config, so the descriptor
///   comes from the guided setup or from the request; destination and auth are unknown then.
/// - `host` and `port`: the destination of the descriptor, which the allowlist entry would get.
/// - `switches_online`: the policy is offline, and `add` would switch it.
/// - `pin_required`: the policy requires a pin for every destination, so `add` needs a
///   fingerprint.
#[derive(serde::Serialize)]
struct AddPreview {
    possible: bool,
    custom_required: bool,
    host: Option<String>,
    port: Option<u16>,
    needs_api_key: Option<bool>,
    switches_online: bool,
    pin_required: bool,
}

/// What `gateway remove` would do for this provider.
/// - `possible`: the plan would succeed ([`provider_remove_plan`], at every stage).
/// - `policy_removed`: the policy loses its entries; `in_config` of the preview says the same of
///   the config.
/// - `switches_offline`: the last destination goes, and the policy goes offline.
#[derive(serde::Serialize)]
struct RemovePreview {
    possible: bool,
    policy_removed: bool,
    switches_offline: bool,
}

/// The preview of a provider (`GET /admin/providers/preview?name=`).
#[derive(serde::Serialize)]
pub(crate) struct ProviderPreview {
    name: String,
    template: Option<String>,
    in_config: bool,
    ids: ProviderIds,
    present: PolicyParts,
    state: ProviderState,
    add: AddPreview,
    remove: RemovePreview,
}

/// The built-in template for a name: only `anthropic` has one; for the others there is the guided
/// setup.
fn template_descriptor(name: &str) -> Option<crate::config::ProviderDescriptor> {
    (name == "anthropic").then(crate::config::anthropic_descriptor)
}

/// The descriptor for `add` and for the preview: the one of the config comes before the template,
/// so an edited one counts. `None`: it is only made in the guided setup. It takes both, so no
/// caller looks for them twice.
fn resolve_descriptor(
    configured: Option<&crate::config::ProviderDescriptor>,
    template: Option<crate::config::ProviderDescriptor>,
) -> Option<crate::config::ProviderDescriptor> {
    configured.cloned().or(template)
}

/// What there is of a provider in config and policy: the ONE analysis from which the plans of `add`
/// and `remove` judge and the preview makes its answer.
pub(super) struct ProviderStanding {
    pub(super) ids: ProviderIds,
    pub(super) present: PolicyParts,
    pub(super) state: ProviderState,
    pub(super) in_config: bool,
    template: Option<String>,
    /// The one of the config before the template ([`resolve_descriptor`]); `None`: it comes from
    /// the guided setup or from the request.
    pub(super) descriptor: Option<crate::config::ProviderDescriptor>,
    /// All three entries of the policy are there, and `remove` would take them.
    pub(super) policy_removed: bool,
    /// `remove` would take the last destination of a policy that is online.
    pub(super) switches_offline: bool,
    /// The policy is offline, and `add` would switch it online.
    pub(super) switches_online: bool,
}

/// Finds out what there is of a provider. Pure.
pub(super) fn provider_standing(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    name: &crate::config::ProviderName,
) -> ProviderStanding {
    let name = name.as_str();
    let ids = ProviderIds::of(name);
    let present = PolicyParts::of(policy, &ids);
    let state = match present.count() {
        0 => ProviderState::Absent,
        3 => ProviderState::Complete,
        _ => ProviderState::Partial,
    };
    let configured = crate::config::find_provider(config, name);
    let template = template_descriptor(name);
    let policy_removed = state == ProviderState::Complete;
    ProviderStanding {
        in_config: configured.is_some(),
        descriptor: resolve_descriptor(configured, template.clone()),
        template: template.map(|d| d.name),
        switches_offline: policy_removed
            && policy.network.allowlist.len() == 1
            && !policy.network.offline_mode,
        switches_online: policy.network.offline_mode,
        ids,
        present,
        state,
        policy_removed,
    }
}

/// The preview for the subject that asks: what there is, and the verdict of the plans. `possible`
/// comes from the same computation as the write.
pub(crate) fn provider_preview(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    name: &crate::config::ProviderName,
    subject_id: &str,
) -> ProviderPreview {
    let add_possible = add_would_succeed(config, policy, name, subject_id);
    let remove_possible = provider_remove_plan(config, policy, name).is_ok();
    let standing = provider_standing(config, policy, name);
    let descriptor = standing.descriptor.as_ref();
    ProviderPreview {
        name: name.as_str().to_string(),
        template: standing.template,
        in_config: standing.in_config,
        present: standing.present,
        state: standing.state,
        add: AddPreview {
            possible: add_possible,
            custom_required: descriptor.is_none(),
            host: descriptor.map(|d| d.host.clone()),
            port: descriptor.map(|d| d.port),
            needs_api_key: descriptor.map(|d| !d.meta.auth_header_name.is_empty()),
            switches_online: standing.switches_online,
            pin_required: policy.network.require_cert_fingerprints,
        },
        remove: RemovePreview {
            possible: remove_possible,
            policy_removed: standing.policy_removed,
            switches_offline: standing.switches_offline,
        },
        ids: standing.ids,
    }
}

/// Whether `add` would succeed for this subject: it makes the plan (`AddDescribed::plan`), without
/// a known descriptor with the smallest valid description ([`stand_in_block`]), and if pins are
/// required with a value in the right form ([`CertPin::stand_in`]).
fn add_would_succeed(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    name: &crate::config::ProviderName,
    subject_id: &str,
) -> bool {
    let Ok(prepared) = provider_add_prepare(config, policy, name) else {
        return false;
    };
    let described = match prepared.need() {
        AddNeed::Known(described) => *described,
        AddNeed::Block(needed) => needed.with_block(stand_in_block()),
    };
    let pin = policy
        .network
        .require_cert_fingerprints
        .then(CertPin::stand_in);
    described.plan(pin.as_ref(), subject_id).is_ok()
}

/// The smallest valid description: every field in the shortest form that
/// `config::validate_descriptor` accepts. Together with what there is, the plan judges a
/// description only by its length (the cap for reading) and by whether its host is public by its
/// form (`policy_schema.rs::is_public_by_form`). So if the plan fails with this one, it fails with
/// every one.
pub(super) fn stand_in_block() -> CustomDescriptor {
    CustomDescriptor {
        host: "a".to_string(),
        port: 1,
        api_path: "/".to_string(),
        auth_header_name: String::new(),
        auth_header_prefix: String::new(),
        version_header_name: String::new(),
        api_version: String::new(),
        model_field_name: "m".to_string(),
    }
}
