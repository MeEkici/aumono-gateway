//! `gateway remove`: the command with its summary, the part that computes (the plan, without I/O)
//! and the part that writes through the writing core. The route `POST /admin/providers/remove` uses
//! the same plan. A child module of `cli_provider`.

use super::*;

/// `gateway remove <provider>`, the inverse of `gateway add`: removes a provider from the config
/// and from the policy (capabilities, allowlist, references in roles), deletes its key and records
/// POLICY_UPDATED.
///
/// The provider can be in the config, in the policy or in both. If the policy has only one or two
/// of its three ids, that is an error, and the operator has to repair the file by hand. If the
/// allowlist is empty afterwards, the policy goes offline.
pub(crate) fn cmd_remove(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    confirm_flag: bool,
) -> i32 {
    remove_provider(home, name_arg, confirm_flag).unwrap_or_else(|code| code)
}

/// The steps of [`cmd_remove`]; `Err` is the exit code of a failure that is reported. ⛔ The order
/// is the promise: the name is checked BEFORE the lock and any file; the plan is made BEFORE the
/// question, so nobody types a passphrase for a state that cannot be written; and the consent comes
/// BEFORE the passphrase.
fn remove_provider(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    confirm: bool,
) -> Result<i32, i32> {
    let is_tty = terminal_or_confirm("gateway remove", confirm)?;
    let Some(name) = name_arg else {
        diag!("usage: gateway remove <provider> [--confirm]");
        return Err(1);
    };
    let provider = checked_provider(name)?;
    let lock = take_gateway_lock(home.path())?;
    let (config, policy_json, policy) = load_files(home.path())?;
    let plan = provider_remove_plan(&config, &policy, &provider)
        .map_err(|e| print_remove_rejection(provider.as_str(), &e))?;
    let daemon_running = crate::cli_util::is_daemon_running(home.absolute());
    if !approve_remove(&plan, daemon_running, confirm) {
        diag!("aborted.");
        return Err(1);
    }
    let written = write_remove(home, &lock, &policy_json, &plan, is_tty)?;
    diag!(
        "provider '{}' removed.",
        crate::sanitize::sanitize_cli_echo(provider.as_str())
    );
    if plan.switches_offline {
        diag!("network mode set to OFFLINE.");
    }
    if written.daemon_was_running {
        diag!("daemon was stopped. restart with: gateway start");
    }
    Ok(i32::from(!written.complete))
}

/// The refusal of the plan as lines for the operator; returns the exit code.
fn print_remove_rejection(name: &str, rejected: &RemoveRejected) -> i32 {
    match rejected {
        RemoveRejected::NotFound => {
            diag!(
                "error: provider '{}' not found",
                crate::sanitize::sanitize_cli_echo(name)
            );
            // A `remove` that ended before its last step has removed the provider but not the key.
            diag!(
                "hint:  'gateway secret list' shows whether its API key is still stored; remove \
                 it with 'gateway secret delete <name>'"
            );
        }
        RemoveRejected::Partial { present } => {
            diag!("error: {}", provider_partial_line(name));
            diag!("  found: {}", present.presence());
            diag!("  fix: repair policy.json manually, then retry");
        }
        RemoveRejected::Invalid { stage, detail } => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&remove_invalid_message(*stage, detail))
            );
        }
    }
    1
}

/// Shows the summary of the plan and asks for the consent.
fn approve_remove(plan: &RemovePlan, daemon_running: bool, confirm: bool) -> bool {
    for line in remove_summary(plan, daemon_running) {
        diag!("{line}");
    }
    diag!();
    let name = crate::sanitize::sanitize_cli_echo(plan.provider.as_str());
    agree(
        confirm,
        &format!("Remove provider '{name}'? [y/N] "),
        &format!("removing provider '{name}' (--confirm)"),
    )
}

/// Asks for the passphrase and proves the state that was read ([`unlock_provider_change`]), derives
/// the key of the secret store for deleting the key of the provider, BEFORE the daemon is stopped,
/// and then writes ([`provider_remove_write`], as the route of the daemon does). The master key is
/// dropped once that key is derived.
fn write_remove(
    home: &crate::cli_util::InitializedHome<'_>,
    lock: &GatewayLock,
    policy_json: &str,
    plan: &RemovePlan,
    is_tty: bool,
) -> Result<Written, i32> {
    let dir = home.path();
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let UnlockedChange {
        root,
        reload,
        source,
        no_connection: _,
    } = unlock_provider_change(home.rooted(), policy_json, &audit_path, is_tty)?;
    let store_key = store_key_of(root)?;
    let subject_id = operator_id();
    write_with_daemon_stopped(home, lock, &reload, |audit, stopped| {
        provider_remove_write(
            dir,
            plan,
            &store_key,
            source.with_chain(audit),
            AnchorWriter::operator(&subject_id, stopped),
            file_persist(&audit_path),
        )
    })
}

/// The lines of the summary before the question: the provider, what the plan changes in config and
/// policy, that the key is deleted, whether a daemon runs (`daemon_running`) and whether the policy
/// goes OFFLINE.
pub(super) fn remove_summary(plan: &RemovePlan, daemon_running: bool) -> Vec<String> {
    let config = if plan.change.changes_config() {
        "  config.toml:   will be removed".to_string()
    } else {
        "  config.toml:   not found (nothing to remove)".to_string()
    };
    let policy = if plan.change.changes_policy() {
        format!(
            "  policy.json:   {}, {}, {}",
            crate::sanitize::sanitize_cli_echo(&plan.ids.cap_ai),
            crate::sanitize::sanitize_cli_echo(&plan.ids.cap_egress),
            crate::sanitize::sanitize_cli_echo(&plan.ids.allow)
        )
    } else {
        "  policy.json:   not found (nothing to remove)".to_string()
    };
    let mut lines = vec![
        format!(
            "Provider '{}':",
            crate::sanitize::sanitize_cli_echo(plan.provider.as_str())
        ),
        config,
        policy,
        "  secret store:  API key will be deleted (if stored)".to_string(),
    ];
    if daemon_running {
        lines.push("  daemon:        running — will be stopped".to_string());
    }
    if plan.switches_offline {
        lines.push("  network mode:  last provider — will switch to OFFLINE".to_string());
    }
    lines
}

// -- The part of `remove` that computes --
//
// The plan WITHOUT I/O: change, serialize, check as the load does, compute the anchor. The ONE
// source for the command and for the route of the daemon, so a mistake in it shows at both.

/// The stage at which a plan fails. ⛔ An enum and no text, so a new stage without a label does not
/// compile.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum RemoveStage {
    PolicySerialization,
    PolicyRoundtrip,
    Consistency,
    PolicyHash,
    /// A file of the plan would be larger than its cap for reading ([`read_limits::plan`]).
    FileSize,
}

impl RemoveStage {
    /// The words before the cause.
    fn label(self) -> &'static str {
        match self {
            Self::PolicySerialization => "policy serialization",
            Self::PolicyRoundtrip => "policy roundtrip failed",
            Self::Consistency => "consistency",
            Self::PolicyHash => "policy hash failed",
            Self::FileSize => "file too large",
        }
    }

    /// Whether a plan that fails at this stage is a refused OPERATION: the planned state would
    /// break a rule of the load (the present state passed it), the consistency of config and
    /// policy, or the cap for reading a file. Then the present state does not allow the operation,
    /// and the operator has to act. At serializing and hashing the computation itself fails.
    pub(crate) fn is_rejection(self) -> bool {
        match self {
            Self::PolicyRoundtrip | Self::Consistency | Self::FileSize => true,
            Self::PolicySerialization | Self::PolicyHash => false,
        }
    }
}

/// Why there is no plan. There are TWO kinds, since the daemon answers them differently: the
/// PRESENT STATE does not allow it, and the operator has to act (`NotFound`, `Partial`), or the
/// change would give an invalid state (`Invalid`). Some of the latter are of the first kind too: if
/// the planned state would break a rule of the load, the consistency or the cap for reading a file
/// ([`RemoveStage::is_rejection`]).
pub(crate) enum RemoveRejected {
    NotFound,
    Partial { present: PolicyParts },
    Invalid { stage: RemoveStage, detail: String },
}

impl RemoveRejected {
    /// A plan that failed at its stage. The cause is sanitized only at the sink, since it contains
    /// no path.
    fn invalid(stage: RemoveStage, cause: impl std::fmt::Display) -> Self {
        Self::Invalid {
            stage,
            detail: cause.to_string(),
        }
    }
}

/// Stage and cause as ONE message. ⛔ The command (with `error: ` before it) and the daemon (in its
/// answer) both build their text here, or the two would drift apart.
pub(crate) fn remove_invalid_message(stage: RemoveStage, detail: &str) -> String {
    format!("{}: {detail}", stage.label())
}

/// What `remove` would write: config and policy with anchor and record as a [`PolicyChange`], and
/// what the command and the daemon make their messages from. If the provider is only in the config,
/// the policy is `None`: it stays as it is, and the anchor has the hash of its confirmed state
/// (`POLICY_SPEC` §3.4 »Bindung«). The plan needs no file, so a cell can check it without a daemon
/// and without a passphrase.
pub(crate) struct RemovePlan {
    /// The provider the plan is FOR. ⛔ It is IN the plan: the part that writes names it in the
    /// anchor and deletes its key. As a parameter of its own, a caller could pair the plan of one
    /// provider with the name of another: the files would lose A, the key of B would be gone, and
    /// the chain would name B as removed. As a field that cannot happen.
    provider: crate::config::ProviderName,
    change: PolicyChange,
    switches_offline: bool,
    /// The three ids of the policy that the summary names. ⛔ They are HERE, so the command needs
    /// only ONE computation; with a second `provider_standing` two places would judge the same
    /// state.
    ids: ProviderIds,
}

#[cfg(test)]
impl RemovePlan {
    /// The provider the plan is for.
    pub(super) fn provider(&self) -> &crate::config::ProviderName {
        &self.provider
    }

    /// What the plan changes in config and policy.
    pub(super) fn change(&self) -> &PolicyChange {
        &self.change
    }

    /// Whether the policy goes OFFLINE.
    pub(super) fn switches_offline(&self) -> bool {
        self.switches_offline
    }
}

/// The plan of `gateway remove`. Pure. What there is of the provider comes from
/// [`provider_standing`], from which the route of the preview makes its answer too; there is no
/// second place that judges it.
pub(crate) fn provider_remove_plan(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    provider: &crate::config::ProviderName,
) -> Result<RemovePlan, RemoveRejected> {
    let standing = provider_standing(config, policy, provider);
    if standing.state == ProviderState::Partial {
        return Err(RemoveRejected::Partial {
            present: standing.present,
        });
    }
    if !standing.in_config && !standing.policy_removed {
        return Err(RemoveRejected::NotFound);
    }
    let name = provider.as_str();
    let config_changed = standing.in_config;
    let policy_changed = standing.policy_removed;
    let switches_offline = standing.switches_offline;

    // The provider goes out of the config if it is there. The config is not checked again: it
    // passed the load, and without one entry the group of the socket, the other descriptors and
    // their uniqueness stay as they were.
    let mut config = config.clone();
    if config_changed {
        config.providers.retain(|p| p.name != name);
    }

    // The policy from the top down, so that no role points at a deleted capability: the references
    // in roles, the capabilities, the allowlist; without a destination there is no network.
    let ids = standing.ids;
    let mut policy = policy.clone();
    if policy_changed {
        for role in &mut policy.roles {
            role.capability_refs
                .retain(|r| r != &ids.cap_ai && r != &ids.cap_egress);
        }
        policy
            .capabilities
            .retain(|c| c.id != ids.cap_ai && c.id != ids.cap_egress);
        policy.network.allowlist.retain(|a| a.id != ids.allow);
        if policy.network.allowlist.is_empty() {
            network_without_targets(&mut policy.network);
        }
    }

    // The same checks as in the load, for the changed state; an unchanged policy is neither written
    // nor computed again.
    let policy_json = if policy_changed {
        let policy_json = serde_json::to_string_pretty(&policy)
            .map_err(|e| RemoveRejected::invalid(RemoveStage::PolicySerialization, e))?;
        crate::policy_schema::Policy::parse(&policy_json)
            .map_err(|e| RemoveRejected::invalid(RemoveStage::PolicyRoundtrip, e))?;
        Some(policy_json)
    } else {
        None
    };
    crate::cli_util::check_config_policy_consistency(&config, &policy)
        .map_err(|e| RemoveRejected::invalid(RemoveStage::Consistency, e))?;

    // The anchor belongs to the part that COMPUTES: it follows only from the bytes, and an error
    // here comes BEFORE any write, so there is nothing to roll back.
    let planned = policy_json
        .map(|json| {
            crate::policy::HashedPolicyJson::of(json)
                .map_err(|e| RemoveRejected::invalid(RemoveStage::PolicyHash, e))
        })
        .transpose()?;

    // The cap for reading is about the bytes that are written: a removal can make a file larger
    // too, if the source was more compact than what is written back.
    let change = read_limits::plan(
        config_changed.then(|| crate::config::to_toml(&config)),
        planned,
        WriteOrder::PolicyFirst,
        ChangeRecord::of_provider("gateway.remove", "provider_removed", name),
    )
    .map_err(|e| RemoveRejected::invalid(RemoveStage::FileSize, e))?;

    Ok(RemovePlan {
        provider: provider.clone(),
        change,
        switches_offline,
        ids,
    })
}

/// The writing phase of `gateway remove`, for the command and for the daemon, through
/// [`policy_change_write`]: the files of the plan, and then the key is deleted, always the one of
/// the provider in the plan ([`RemovePlan`]). How the chain is saved comes from the caller
/// (`file_persist` in a command, `merge_and_save` in the daemon).
pub(crate) fn provider_remove_write(
    dir: &Path,
    plan: &RemovePlan,
    store_key: &crate::key_root::StoreKey,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<ChangeWritten, ChangeFailed> {
    policy_change_write(
        dir,
        &plan.change,
        SecretStep::Delete {
            name: plan.provider.as_str(),
            store_key,
        },
        target,
        writer,
        crate::persist::atomic_write,
        persist,
    )
}
