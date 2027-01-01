//! `gateway add`: the command with the guided setup of an own provider, the part that computes (the
//! plan from the present state and the descriptor) and the part that writes through the writing
//! core. The route `POST /admin/providers/add` uses the same plan. A child module of
//! `cli_provider`.

use super::*;

/// `gateway add <provider>` adds a provider, in this order: the name and the lock, loading the
/// files, the fingerprint if the policy requires pins, the plan, the note that a running daemon
/// will be stopped, the consent, the passphrase (B1) and the key (B2), stopping the daemon and
/// writing (G: backup, key, config, policy, anchor), the report.
///
/// Every failure ends before anything is changed or rolls the files back. If only saving the chain
/// after the change does not finish, the change stands (`POLICY_SPEC` §3.4: no rollback): the
/// message names the error, points to `policy confirm` if the chain on the disk does not have the
/// anchor, and says that the provider was added; that is exit 1.
///
/// Without a terminal the input comes as lines of stdin, as for `secret set`: the answers about an
/// own provider, the fingerprint if pins are required, the passphrase, the key.
pub(crate) fn cmd_add(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    confirm_flag: bool,
) -> i32 {
    add_provider(home, name_arg, confirm_flag).unwrap_or_else(|code| code)
}

/// The steps of [`cmd_add`]; `Err` is the exit code of a failure that is reported. ⛔ The order is
/// the promise: the name is checked BEFORE the lock and any file, the plan is made BEFORE any
/// question about consent, and the consent comes BEFORE any secret.
fn add_provider(
    home: &crate::cli_util::InitializedHome<'_>,
    name_arg: Option<&String>,
    confirm: bool,
) -> Result<i32, i32> {
    let is_tty = terminal_or_confirm("gateway add", confirm)?;
    let Some(name) = name_arg else {
        diag!("usage: gateway add <provider> [--confirm]");
        diag!("  template: anthropic");
        return Err(1);
    };
    let provider = checked_provider(name)?;
    let lock = take_gateway_lock(home.path())?;
    let (config, policy_json, policy) = load_files(home.path())?;
    let subject_id = operator_id();
    let proposal = propose_add(&config, &policy, &provider, &subject_id, is_tty)?;
    report_stop_ahead(crate::cli_util::is_daemon_running(home.absolute()));
    if !approve_add(&proposal, confirm) {
        diag!("aborted.");
        return Err(1);
    }
    let plan = &proposal.plan;
    let written = write_add(home, &lock, &policy_json, plan, &subject_id, is_tty)?;
    diag!(
        "provider '{}' added.",
        crate::sanitize::sanitize_cli_echo(provider.as_str())
    );
    report_way_to_start(written.daemon_was_running);
    Ok(i32::from(!written.complete))
}

/// The plan of `add` as it is put to the operator.
struct AddProposal {
    plan: AddPlan,
    /// The descriptor comes from the dialog and not from a template or the config.
    from_dialog: bool,
}

/// The plan of `add`, made as in the route of the daemon: it checks what there is, finds the
/// descriptor (from the dialog if there is no template and no entry in the config) and computes
/// both files and the anchor. If the policy requires pins for every destination, the operator gives
/// the fingerprint here; otherwise `add` does not ask for it. `Err(1)` is a failure that is
/// reported.
fn propose_add(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    provider: &crate::config::ProviderName,
    subject_id: &str,
    is_tty: bool,
) -> Result<AddProposal, i32> {
    let reject =
        |e: AddPlanRejected| print_add_rejection(provider.as_str(), subject_id, policy, &e);
    let prepared = provider_add_prepare(config, policy, provider).map_err(reject)?;
    let (described, from_dialog) = match prepared.need() {
        AddNeed::Known(described) => (*described, false),
        AddNeed::Block(needed) => (needed.with_block(ask_descriptor(provider, is_tty)?), true),
    };
    let pin = if policy.network.require_cert_fingerprints {
        Some(ask_add_pin(described.target(), is_tty).map_err(|e| report_error(&e))?)
    } else {
        None
    };
    let plan = described.plan(pin.as_ref(), subject_id).map_err(reject)?;
    Ok(AddProposal { plan, from_dialog })
}

/// The description from the dialog ([`prompt_custom_descriptor`]). It reads one byte at a time and
/// never beyond its line, so the lines after it stay for the passphrase and the key. `Err(1)` is a
/// failure that is reported.
fn ask_descriptor(
    provider: &crate::config::ProviderName,
    is_tty: bool,
) -> Result<CustomDescriptor, i32> {
    crate::secret_store::stdin_unbuffered()
        .map_err(|e| format!("read stdin: {e}"))
        .and_then(|source| {
            let mut input = std::io::BufReader::with_capacity(1, source);
            prompt_custom_descriptor(provider, &mut input, is_tty)
        })
        .map_err(|e| report_error(&e))
}

/// Asks for the consent to `add`: to a descriptor from the dialog, with a preview, to going online
/// and to the access to the network. It names only what the plan writes; the allowlist entry has
/// exactly this destination.
fn approve_add(proposal: &AddProposal, confirm: bool) -> bool {
    let descriptor = proposal.plan.descriptor();
    if proposal.from_dialog {
        for line in custom_preview(descriptor) {
            diag!("{line}");
        }
        if !agree(
            confirm,
            "Configure this provider? [y/N] ",
            "configuring this provider (--confirm)",
        ) {
            return false;
        }
    }
    if proposal.plan.switches_online() && !agree_online(confirm) {
        return false;
    }
    let host = crate::sanitize::sanitize_cli_echo(&descriptor.host);
    let port = descriptor.port;
    agree(
        confirm,
        &format!("Allow network access to {host}:{port}? [y/N] "),
        &format!("allowing network access to {host}:{port} (--confirm)"),
    )
}

/// The lines of the preview of a provider from the dialog.
fn custom_preview(descriptor: &crate::config::ProviderDescriptor) -> Vec<String> {
    let echo = crate::sanitize::sanitize_cli_echo;
    let meta = &descriptor.meta;
    let auth = if meta.auth_header_name.is_empty() {
        "none".to_string()
    } else {
        echo(&meta.auth_header_name)
    };
    let mut lines = vec![
        "custom provider preview:".to_string(),
        format!("  name:      {}", echo(&descriptor.name)),
        format!(
            "  host:      {}:{}",
            echo(&descriptor.host),
            descriptor.port
        ),
        format!("  api_path:  {}", echo(&meta.api_path)),
        format!("  auth:      {auth}"),
    ];
    if !meta.version_header_name.is_empty() {
        lines.push(format!(
            "  version:   {}: {}",
            echo(&meta.version_header_name),
            echo(&meta.api_version)
        ));
    }
    lines.push(format!("  model key: {}", echo(&meta.model_field_name)));
    lines
}

/// Asks for the passphrase and proves the state that was read ([`unlock_provider_change`]), asks
/// for the API key if the plan needs one, stops the daemon and writes ([`provider_add_write`], as
/// the route of the daemon does). ⛔ No audit lock is held during any input, and the master key is
/// dropped before the operator types the API key; the key of the secret store is derived only if
/// there is an API key.
fn write_add(
    home: &crate::cli_util::InitializedHome<'_>,
    lock: &GatewayLock,
    policy_json: &str,
    plan: &AddPlan,
    subject_id: &str,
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
    let api_key: crate::secret_store::WriteReadySecret;
    let store_key: crate::key_root::StoreKey;
    let write = match plan.key() {
        AddKey::NotNeeded(write) => {
            drop(root);
            write
        }
        AddKey::Needed(needed) => {
            store_key = store_key_of(root)?;
            api_key = read_api_key(&plan.descriptor().name)?;
            needed.with(AddSecret::new(&api_key, &store_key))
        }
    };
    write_with_daemon_stopped(home, lock, &reload, |audit, stopped| {
        provider_add_write(
            dir,
            write,
            source.with_chain(audit),
            AnchorWriter::operator(subject_id, stopped),
            file_persist(&audit_path),
        )
    })
}

/// B2 of `add`: the API key of the provider `name`, typed at the terminal without echo, or the next
/// line of a pipe (`secret_store::read_hidden_line`). It is checked against the rule of the store
/// for writing (`secret_store::WriteReadySecret`) BEFORE the daemon is stopped and before any file,
/// so a key that is not allowed is a wrong input and needs no rollback. The function takes no key,
/// so no master key is within reach during the input.
/// I-8: the value becomes a `SecretValue` without a copy. `Err(1)` is a failure that is reported.
fn read_api_key(name: &str) -> Result<crate::secret_store::WriteReadySecret, i32> {
    let line = crate::secret_store::read_hidden_line(&format!("API key for {name}: "));
    let mut key = match line.and_then(crate::secret_store::line_text) {
        Ok(k) => k,
        Err(e) => {
            diag!(
                "error: read API key: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            );
            return Err(1);
        }
    };
    if key.is_empty() {
        diag!("error: API key must not be empty");
        return Err(1);
    }
    crate::secret_store::WriteReadySecret::check(crate::secret::SecretValue::new(std::mem::take(
        &mut *key,
    )))
    .map_err(|e| {
        diag!(
            "error: API key: {}",
            crate::sanitize::sanitize_cli_echo(&e.to_string())
        );
        1
    })
}

/// The refusal of the plan as lines for the operator, with the provider and the subject, and what
/// helps if the rules `policy` are for another account; returns the exit code.
fn print_add_rejection(
    name: &str,
    subject_id: &str,
    policy: &crate::policy_schema::Policy,
    rejected: &AddPlanRejected,
) -> i32 {
    match rejected {
        AddPlanRejected::NotAbsent { partial: false, .. } => {
            diag!(
                "error: provider '{}' is already fully configured",
                crate::sanitize::sanitize_cli_echo(name)
            );
        }
        AddPlanRejected::NotAbsent {
            present,
            partial: true,
        } => {
            diag!("error: {}", provider_partial_line(name));
            diag!("  found: {}", present.presence());
            diag!("  fix: remove partial entries from policy.json, then retry");
        }
        AddPlanRejected::NoRoleBinding => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&no_role_binding(subject_id))
            );
            if let Some(remedy) = crate::cli::other_account_remedy(policy, subject_id) {
                diag!("hint:  {remedy}");
            }
        }
        AddPlanRejected::DescriptorInvalid(detail) => {
            diag!("error: {}", crate::sanitize::sanitize_cli_echo(detail));
        }
        AddPlanRejected::NotPublic { .. } => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&rejected.message())
            );
        }
        AddPlanRejected::Invalid { stage, detail } => {
            diag!(
                "error: {}",
                crate::sanitize::sanitize_cli_echo(&remove_invalid_message(*stage, detail))
            );
        }
    }
    1
}

// -- The part of `add` that computes --
//
// As for `remove`: first it computes (pure, without I/O), then it writes, as one unit.

/// The description of a provider without a template and without an entry in the config. All eight
/// fields are required, and unknown fields are refused. The core sets `content_type`; the name is
/// in the body next to it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustomDescriptor {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) api_path: String,
    pub(super) auth_header_name: String,
    pub(super) auth_header_prefix: String,
    pub(super) version_header_name: String,
    pub(super) api_version: String,
    pub(super) model_field_name: String,
}

/// Why there is no plan of `add` although the descriptor fits the provider: all that the command
/// and the preview can get. The command has its own lines for each variant
/// ([`print_add_rejection`]), the route a status.
pub(crate) enum AddPlanRejected {
    /// The provider is in the policy already, in full or in part.
    NotAbsent { present: PolicyParts, partial: bool },
    /// The description does not pass `config::validate_descriptor`.
    DescriptorInvalid(String),
    /// This subject has no active binding to a role.
    NoRoleBinding,
    /// The destination of the descriptor is not public by its form, and the policy allows only
    /// public ones (`policy_schema.rs::is_public_by_form`).
    NotPublic { host: String, port: u16 },
    /// The change would give an invalid state (serializing, the check of the load, consistency,
    /// hash, cap for reading), at the same stages as for `remove`.
    Invalid { stage: RemoveStage, detail: String },
}

/// Why the route gets no plan of `add`: the plan fails, or the request does not fit the provider,
/// with its description or its key.
pub(crate) enum AddRejected {
    /// The plan fails.
    Plan(AddPlanRejected),
    /// A description although there is a template or an entry in the config.
    DescriptorConflict,
    /// No template, no entry in the config and no description.
    DescriptorMissing,
    /// The provider needs an auth header, and the key is missing.
    KeyMissing,
    /// The provider needs none, but a key came all the same; it is refused and not silently
    /// dropped.
    KeyUnexpected,
}

impl From<AddPlanRejected> for AddRejected {
    fn from(rejected: AddPlanRejected) -> Self {
        Self::Plan(rejected)
    }
}

/// What `add` would write: config and policy with anchor and record as a [`PolicyChange`], and what
/// the command and the daemon make their messages from. The key is not in the plan (I-8), only
/// whether one is needed.
pub(crate) struct AddPlan {
    /// The provider the plan is for, in the plan itself as in `cli_remove.rs::RemovePlan`.
    provider: crate::config::ProviderName,
    /// The descriptor that the config has afterwards.
    descriptor: crate::config::ProviderDescriptor,
    change: PolicyChange,
    switches_online: bool,
    needs_key: bool,
}

#[cfg(test)]
impl AddPlan {
    /// What the plan changes in config and policy.
    pub(super) fn change(&self) -> &PolicyChange {
        &self.change
    }

    /// Whether the provider needs a key.
    pub(super) fn needs_key(&self) -> bool {
        self.needs_key
    }
}

impl AddPlan {
    /// The descriptor of this plan; its destination is the one of the allowlist entry.
    fn descriptor(&self) -> &crate::config::ProviderDescriptor {
        &self.descriptor
    }

    /// Whether the policy goes from offline to online.
    fn switches_online(&self) -> bool {
        self.switches_online
    }
}

/// The descriptor of a provider from its description, checked against every rule for descriptors;
/// the one place that builds it, for the dialog and for the route.
pub(super) fn resolve_add_descriptor(
    provider: &crate::config::ProviderName,
    block: CustomDescriptor,
) -> Result<crate::config::ProviderDescriptor, AddPlanRejected> {
    let descriptor = crate::config::ProviderDescriptor {
        name: provider.as_str().to_string(),
        host: block.host,
        port: block.port,
        meta: crate::config::ProviderMeta {
            api_version: block.api_version,
            content_type: "application/json".to_string(),
            api_path: block.api_path,
            auth_header_name: block.auth_header_name,
            auth_header_prefix: block.auth_header_prefix,
            version_header_name: block.version_header_name,
            model_field_name: block.model_field_name,
        },
        #[cfg(feature = "mock-connector")]
        mock: None,
    };
    // The one check of a descriptor: every rule for a field and both rules about two fields.
    crate::config::validate_descriptor(&descriptor)
        .map_err(|e| AddPlanRejected::DescriptorInvalid(e.to_string()))?;
    Ok(descriptor)
}

/// The change of `add`, on copies of config and policy and without I/O; the caller checks the
/// result as the load does. The order is destination, capabilities, roles. The own entry gets `pin`
/// if there is one.
fn mutate_for_add(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    descriptor: &crate::config::ProviderDescriptor,
    ids: &ProviderIds,
    provider_in_config: bool,
    pin: Option<&CertPin>,
    subject_id: &str,
) -> Result<(crate::config::GatewayConfig, crate::policy_schema::Policy), AddPlanRejected> {
    let name = descriptor.name.as_str();

    let mut config = config.clone();
    if !provider_in_config {
        config.providers.push(descriptor.clone());
    }

    let mut policy = policy.clone();
    // A destination means that there is a network.
    policy.network.offline_mode = false;
    if policy.network.transport.is_none() {
        policy.network.transport = Some(ADD_TRANSPORT);
    }
    // The own entry has the destination of the descriptor, host AND port.
    policy
        .network
        .allowlist
        .push(crate::policy_schema::AllowlistEntry {
            id: ids.allow.clone(),
            host: descriptor.host.clone(),
            port: descriptor.port,
            ip_pins: vec![],
            cert_fingerprints: pin.map(|pin| pin.as_str().to_owned()).into_iter().collect(),
        });
    policy.capabilities.push(crate::policy_schema::Capability {
        id: ids.cap_ai.clone(),
        action: "ai.request".into(),
        scope: serde_json::json!({ "providers": [name], "models": ["*"] }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: ADD_CALLS_PER_MINUTE,
            max_payload_bytes: Some(1_000_000),
            max_runtime_ms: Some(ADD_RUNTIME_MS),
            max_output_bytes: Some(10_000_000),
        },
        ttl_seconds: 0,
    });
    policy.capabilities.push(crate::policy_schema::Capability {
        id: ids.cap_egress.clone(),
        action: "net.egress.request".into(),
        scope: serde_json::json!({ "destinations": [&ids.allow] }),
        limits: crate::policy_schema::Limits {
            max_calls_per_minute: ADD_CALLS_PER_MINUTE,
            max_payload_bytes: None,
            max_runtime_ms: None,
            max_output_bytes: None,
        },
        ttl_seconds: 0,
    });

    // Without an active binding no role would point at the new capabilities.
    let owner_role_ids = active_role_ids(&policy, subject_id);
    if owner_role_ids.is_empty() {
        return Err(AddPlanRejected::NoRoleBinding);
    }
    for role in &mut policy.roles {
        if owner_role_ids.contains(&role.id) {
            role.capability_refs.push(ids.cap_ai.clone());
            role.capability_refs.push(ids.cap_egress.clone());
        }
    }
    Ok((config, policy))
}

/// The limit of calls for both capabilities of a new provider; ONE value, so that `ai` and `egress`
/// do not drift apart.
const ADD_CALLS_PER_MINUTE: u64 = 10;

/// How long a stream may take that `add` permits: as long as an answer without streaming, so a
/// long answer arrives either way, and a program that hangs still ends.
const ADD_RUNTIME_MS: u64 = 1_000 * crate::egress::EXCHANGE_DEADLINE.as_secs();

/// The first step of `add`: the present state allows it, and a known descriptor has been looked
/// for. It keeps config, policy and provider for the second step.
pub(crate) struct AddPrepared<'a> {
    config: &'a crate::config::GatewayConfig,
    policy: &'a crate::policy_schema::Policy,
    provider: &'a crate::config::ProviderName,
    ids: ProviderIds,
    in_config: bool,
    switches_online: bool,
    known: Option<crate::config::ProviderDescriptor>,
}

/// Checks with [`provider_standing`] that the policy has no entry of the provider yet, and takes
/// its descriptor (the config before the template).
pub(crate) fn provider_add_prepare<'a>(
    config: &'a crate::config::GatewayConfig,
    policy: &'a crate::policy_schema::Policy,
    provider: &'a crate::config::ProviderName,
) -> Result<AddPrepared<'a>, AddPlanRejected> {
    let standing = provider_standing(config, policy, provider);
    if standing.state != ProviderState::Absent {
        return Err(AddPlanRejected::NotAbsent {
            present: standing.present,
            partial: standing.state == ProviderState::Partial,
        });
    }
    Ok(AddPrepared {
        config,
        policy,
        provider,
        ids: standing.ids,
        in_config: standing.in_config,
        switches_online: standing.switches_online,
        known: standing.descriptor,
    })
}

/// Where the plan of `add` gets its descriptor.
pub(crate) enum AddNeed<'a> {
    /// The template or the config knows the provider.
    Known(Box<AddDescribed<'a>>),
    /// The provider needs a description ([`AddNeedsBlock::with_block`]).
    Block(Box<AddNeedsBlock<'a>>),
}

/// A provider that neither the template nor the config knows: its plan needs the
/// description.
pub(crate) struct AddNeedsBlock<'a>(AddPrepared<'a>);

/// Where the descriptor of a plan comes from.
enum DescriptorSource {
    Known(crate::config::ProviderDescriptor),
    Block(CustomDescriptor),
}

/// A provider with the source of its descriptor; the plan is made from it.
pub(crate) struct AddDescribed<'a> {
    prepared: AddPrepared<'a>,
    source: DescriptorSource,
}

impl<'a> AddPrepared<'a> {
    /// What the plan needs: the known descriptor, or else a description.
    pub(crate) fn need(mut self) -> AddNeed<'a> {
        match self.known.take() {
            Some(known) => AddNeed::Known(Box::new(AddDescribed {
                prepared: self,
                source: DescriptorSource::Known(known),
            })),
            None => AddNeed::Block(Box::new(AddNeedsBlock(self))),
        }
    }

    /// The entry of the route: a description fits only a provider without a known descriptor; then
    /// the plan is made ([`AddDescribed::plan`]).
    pub(crate) fn plan(
        self,
        custom: Option<CustomDescriptor>,
        pin: Option<&CertPin>,
        subject_id: &str,
    ) -> Result<AddPlan, AddRejected> {
        let described = match (self.need(), custom) {
            (AddNeed::Known(described), None) => *described,
            (AddNeed::Block(needed), Some(block)) => needed.with_block(block),
            (AddNeed::Known(_), Some(_)) => return Err(AddRejected::DescriptorConflict),
            (AddNeed::Block(_), None) => return Err(AddRejected::DescriptorMissing),
        };
        described.plan(pin, subject_id).map_err(AddRejected::Plan)
    }
}

impl<'a> AddNeedsBlock<'a> {
    /// Takes the description from which the plan builds the descriptor.
    pub(crate) fn with_block(self, block: CustomDescriptor) -> AddDescribed<'a> {
        AddDescribed {
            prepared: self.0,
            source: DescriptorSource::Block(block),
        }
    }
}

impl AddDescribed<'_> {
    /// The destination of the descriptor: host and port.
    pub(crate) fn target(&self) -> (&str, u16) {
        match &self.source {
            DescriptorSource::Known(known) => (known.host.as_str(), known.port),
            DescriptorSource::Block(block) => (block.host.as_str(), block.port),
        }
    }

    /// The second step: builds the descriptor, checks its destination against the rule about
    /// addresses that are not public, computes and checks both files and makes the anchor. The own
    /// entry gets `pin` if there is one. The key itself does not appear here.
    pub(crate) fn plan(
        self,
        pin: Option<&CertPin>,
        subject_id: &str,
    ) -> Result<AddPlan, AddPlanRejected> {
        let prepared = self.prepared;
        let descriptor = match self.source {
            DescriptorSource::Known(known) => known,
            DescriptorSource::Block(block) => resolve_add_descriptor(prepared.provider, block)?,
        };
        if !prepared.policy.network.allow_non_public_ips
            && !crate::policy_schema::is_public_by_form(&descriptor.host)
        {
            return Err(AddPlanRejected::NotPublic {
                host: descriptor.host,
                port: descriptor.port,
            });
        }
        let needs_key = !descriptor.meta.auth_header_name.is_empty();
        let (config, policy) = mutate_for_add(
            prepared.config,
            prepared.policy,
            &descriptor,
            &prepared.ids,
            prepared.in_config,
            pin,
            subject_id,
        )?;

        // The same checks as in the load, for the changed state. The config is not checked again:
        // it passed the load, and all that is new is a checked descriptor (from the template, the
        // config or through `config::validate_descriptor`) with a name that it does not have yet.
        let policy_json = serde_json::to_string_pretty(&policy)
            .map_err(|e| AddPlanRejected::invalid(RemoveStage::PolicySerialization, e))?;
        crate::policy_schema::Policy::parse(&policy_json)
            .map_err(|e| AddPlanRejected::invalid(RemoveStage::PolicyRoundtrip, e))?;
        crate::cli_util::check_config_policy_consistency(&config, &policy)
            .map_err(|e| AddPlanRejected::invalid(RemoveStage::Consistency, e))?;
        let planned = crate::policy::HashedPolicyJson::of(policy_json)
            .map_err(|e| AddPlanRejected::invalid(RemoveStage::PolicyHash, e))?;
        let change = read_limits::plan(
            (!prepared.in_config).then(|| crate::config::to_toml(&config)),
            Some(planned),
            WriteOrder::PolicyLast,
            ChangeRecord::of_provider("gateway.add", "provider_added", prepared.provider.as_str()),
        )
        .map_err(|e| AddPlanRejected::invalid(RemoveStage::FileSize, e))?;

        Ok(AddPlan {
            provider: prepared.provider.clone(),
            descriptor,
            change,
            switches_online: prepared.switches_online,
            needs_key,
        })
    }
}

impl AddPlanRejected {
    /// A plan that failed at its stage, with the stages and the words of `remove`
    /// (`remove_invalid_message`).
    fn invalid(stage: RemoveStage, cause: impl std::fmt::Display) -> Self {
        Self::Invalid {
            stage,
            detail: cause.to_string(),
        }
    }

    /// The words of the route and of its record; the command prints lines of its own with the
    /// provider and the subject ([`print_add_rejection`]).
    pub(crate) fn message(&self) -> String {
        match self {
            Self::NotAbsent { partial: true, .. } => PROVIDER_PARTIAL.to_string(),
            Self::NotAbsent { .. } => "provider is already fully configured".to_string(),
            Self::DescriptorInvalid(detail) => format!("descriptor: {detail}"),
            Self::NoRoleBinding => "no active role binding for this subject".to_string(),
            Self::NotPublic { host, port } => crate::policy_schema::not_public_message(host, *port),
            Self::Invalid { stage, detail } => remove_invalid_message(*stage, detail),
        }
    }

    /// Whether the request is a bad one (400): its description breaks a rule for descriptors.
    /// Otherwise the present state does not allow the operation (403 and a record), or the computed
    /// state is invalid (`Invalid`; whether that is a refusal or a failure is for
    /// [`RemoveStage::is_rejection`]).
    pub(crate) fn is_bad_request(&self) -> bool {
        match self {
            Self::DescriptorInvalid(_) => true,
            Self::NotAbsent { .. }
            | Self::NoRoleBinding
            | Self::NotPublic { .. }
            | Self::Invalid { .. } => false,
        }
    }
}

impl AddRejected {
    /// The words of the route and of its record.
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Plan(rejected) => rejected.message(),
            Self::DescriptorConflict => {
                "provider is known here - a descriptor must not be supplied".to_string()
            }
            Self::DescriptorMissing => "unknown provider - a descriptor is required".to_string(),
            Self::KeyMissing => "this provider needs an api key".to_string(),
            Self::KeyUnexpected => {
                "this provider takes no api key - none must be supplied".to_string()
            }
        }
    }

    /// Whether the request is a bad one (400): it does not fit the provider, or its description
    /// breaks a rule for descriptors.
    pub(crate) fn is_bad_request(&self) -> bool {
        match self {
            Self::Plan(rejected) => rejected.is_bad_request(),
            Self::DescriptorConflict
            | Self::DescriptorMissing
            | Self::KeyMissing
            | Self::KeyUnexpected => true,
        }
    }

    /// Whether the computation failed at a stage that is no refusal
    /// ([`RemoveStage::is_rejection`]): a failure without a record.
    pub(crate) fn is_failure(&self) -> bool {
        matches!(self, Self::Plan(AddPlanRejected::Invalid { stage, .. }) if !stage.is_rejection())
    }

    /// Whether the destination of the descriptor is not public by its form.
    pub(crate) fn is_not_public(&self) -> bool {
        matches!(self, Self::Plan(AddPlanRejected::NotPublic { .. }))
    }
}

// -- The part of `add` that writes --

/// The key of a provider, CHECKED against the rule of the store for writing
/// (`secret_store::WriteReadySecret`; the core takes no unchecked value), and the key of the secret
/// store under which it is stored; both or none.
pub(crate) struct AddSecret<'a> {
    pub(super) value: &'a crate::secret_store::WriteReadySecret,
    pub(super) store_key: &'a crate::key_root::StoreKey,
}

impl<'a> AddSecret<'a> {
    pub(crate) fn new(
        value: &'a crate::secret_store::WriteReadySecret,
        store_key: &'a crate::key_root::StoreKey,
    ) -> Self {
        Self { value, store_key }
    }
}

/// The write of `add` and its key: there is one exactly if the plan needs one (the provider has an
/// auth header). A module of its own: an [`add_key::AddWrite`] comes only from [`AddPlan::key`],
/// without a key if the plan needs none, and otherwise only through [`add_key::KeyNeeded::with`].
mod add_key {
    use super::{AddPlan, AddSecret};

    /// What a plan needs to be written.
    pub(crate) enum AddKey<'a> {
        /// A key: it is written only with one.
        Needed(KeyNeeded<'a>),
        /// None: the write without a key.
        NotNeeded(AddWrite<'a>),
    }

    /// A plan that needs a key and can be written only with it.
    pub(crate) struct KeyNeeded<'a> {
        plan: &'a AddPlan,
    }

    impl<'a> KeyNeeded<'a> {
        /// The write with the key `secret`.
        pub(crate) fn with(self, secret: AddSecret<'a>) -> AddWrite<'a> {
            AddWrite {
                plan: self.plan,
                secret: Some(secret),
            }
        }
    }

    /// A plan and its key, if it needs one: what [`super::provider_add_write`]
    /// takes.
    pub(crate) struct AddWrite<'a> {
        plan: &'a AddPlan,
        secret: Option<AddSecret<'a>>,
    }

    impl<'a> AddWrite<'a> {
        /// The plan of this write.
        pub(super) fn plan(&self) -> &'a AddPlan {
            self.plan
        }

        /// The key of this write: `Some` exactly if the plan needs one.
        pub(super) fn into_secret(self) -> Option<AddSecret<'a>> {
            self.secret
        }
    }

    impl AddPlan {
        /// What this plan needs to be written: a key exactly if the provider has an auth
        /// header.
        pub(crate) fn key(&self) -> AddKey<'_> {
            if self.needs_key {
                AddKey::Needed(KeyNeeded { plan: self })
            } else {
                AddKey::NotNeeded(AddWrite {
                    plan: self,
                    secret: None,
                })
            }
        }
    }
}
pub(crate) use add_key::AddKey;
pub(super) use add_key::AddWrite;

/// The writing phase of `gateway add`, for the command and for the daemon, through
/// [`policy_change_write`]: the key, if there is one, under the name of the provider in the plan,
/// and then the files. How the chain is saved comes from the caller (`file_persist`,
/// `merge_and_save`).
pub(crate) fn provider_add_write(
    dir: &Path,
    write: AddWrite<'_>,
    target: crate::cli_util::AnchorTarget<'_>,
    writer: AnchorWriter<'_>,
    persist: impl FnMut(&mut crate::audit::KeyedChain) -> Result<(), crate::audit::SaveError>,
) -> Result<ChangeWritten, ChangeFailed> {
    let plan = write.plan();
    let secret = write
        .into_secret()
        .map_or(SecretStep::Keep, |secret| SecretStep::Store {
            name: plan.provider.as_str(),
            secret,
        });
    policy_change_write(
        dir,
        &plan.change,
        secret,
        target,
        writer,
        crate::persist::atomic_write,
        persist,
    )
}

// -- The guided setup of an own provider --

/// Reads ONE line of at most `cap` bytes and returns it without its `\n` or `\r\n`. An I/O error, a
/// line that is too long and the end of the input are an `Err`, and the end of the input breaks off
/// the guided setup. An EMPTY line is `Ok("")` and chooses the default.
pub(super) fn read_input_line(
    input: &mut dyn std::io::BufRead,
    cap: u64,
) -> Result<String, String> {
    let mut line = String::new();
    // Two bytes more than the cap leave room for the `\r\n` of a line with exactly `cap` bytes; the
    // check below judges only the CONTENT.
    let mut limited = std::io::Read::take(&mut *input, cap.saturating_add(2));
    let n = std::io::BufRead::read_line(&mut limited, &mut line)
        .map_err(|e| format!("cannot read input: {e}"))?;
    if n == 0 {
        return Err("custom setup aborted: end of input".to_string());
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    // For EVERY line, with and without a line end: one with a byte too many is refused and NEVER
    // cut off.
    if line.len() as u64 > cap {
        return Err(format!("input line too long (max {cap} bytes)"));
    }
    Ok(line)
}

/// Asks for ONE text of the guided setup and returns the line unchanged once `check` accepts it;
/// tries and errors as in [`ask_value`].
fn ask_field(
    input: &mut dyn std::io::BufRead,
    is_tty: bool,
    prompt_text: &str,
    check: &dyn Fn(&str) -> Result<(), String>,
) -> Result<String, String> {
    ask_value(input, is_tty, prompt_text, &|line| {
        check(line).map(|()| line.to_string())
    })
}

/// Asks for ONE field of the guided setup and returns the value that `parse` makes of the line. At
/// a terminal there is a prompt on stderr and up to three tries; in a pipe there is ONE, since
/// another try would take the next line of stdin. Before another try the rule is printed; the one
/// of the last try is returned, and the caller reports it.
///
/// An error while reading (end of the input, too long, I/O) ends AT ONCE: it is no wrong answer.
fn ask_value<T>(
    input: &mut dyn std::io::BufRead,
    is_tty: bool,
    prompt_text: &str,
    parse: &dyn Fn(&str) -> Result<T, String>,
) -> Result<T, String> {
    let mut attempts_left: u8 = if is_tty { 3 } else { 1 };
    loop {
        if is_tty {
            prompt!("{prompt_text}");
        }
        let line = read_input_line(input, crate::cli_util::MAX_PROMPT_INPUT_BYTES)?;
        attempts_left = attempts_left.saturating_sub(1);
        match parse(&line) {
            Ok(value) => return Ok(value),
            Err(e) if attempts_left == 0 => return Err(e),
            Err(e) => diag!("error: {}", crate::sanitize::sanitize_cli_echo(&e)),
        }
    }
}

/// Asks for the answers of the guided setup. ⛔ The order is a promise, since a pipe relies on it:
/// host; port (empty is 443); API path; auth 1 to 4 (for 3 also the name of the header and the
/// prefix); name of the version header (empty is none; if set, also its value); field for the model
/// (empty is "model").
///
/// Each answer goes through the check in `config.rs` for its field if there is one; the core then
/// builds and checks the whole descriptor (`resolve_add_descriptor`), as for the daemon. The name
/// comes checked (`config::ProviderName`). Nothing is trimmed or corrected: an answer is taken as
/// it is or refused. How often it asks: [`ask_value`].
/// ⛔ I-26, class 3: an answer is unchecked until then and belongs into NO error message; the
/// message names the characters that are allowed.
pub(super) fn prompt_custom_descriptor(
    name: &crate::config::ProviderName,
    input: &mut dyn std::io::BufRead,
    is_tty: bool,
) -> Result<CustomDescriptor, String> {
    let name = name.as_str();
    if is_tty {
        diag!(
            "provider '{}' has no template: guided setup (answers come from your provider's API docs)",
            crate::sanitize::sanitize_cli_echo(name)
        );
    }

    let host = ask_field(input, is_tty, "host (e.g. api.example.com): ", &|s| {
        crate::config::validate_hostname(s, name).map_err(|e| e.to_string())
    })?;

    let default_port = crate::config::HTTPS_PORT;
    let port = ask_value(input, is_tty, &format!("port [{default_port}]: "), &|s| {
        if s.is_empty() {
            return Ok(default_port);
        }
        // The rule for ports is `config::validate_port`; an answer that is no number in the range
        // does not get there.
        match s.parse::<u16>() {
            Ok(port) if crate::config::validate_port(port, name).is_ok() => Ok(port),
            _ => Err(format!(
                "{} (empty line = {default_port})",
                crate::config::PORT_RULE
            )),
        }
    })?;

    let api_path = ask_field(input, is_tty, "API path (e.g. /v1/messages): ", &|s| {
        crate::config::validate_api_path(s, name).map_err(|e| e.to_string())
    })?;

    let auth_choice = ask_field(
        input,
        is_tty,
        "auth header: 1 = Authorization (Bearer), 2 = x-api-key, 3 = own header, 4 = none [1-4]: ",
        &|s| match s {
            "1" | "2" | "3" | "4" => Ok(()),
            _ => Err("auth choice must be 1, 2, 3 or 4".to_string()),
        },
    )?;
    let (mut auth_header_name, mut auth_header_prefix) = match auth_choice.as_str() {
        "1" => ("Authorization".to_string(), "Bearer ".to_string()),
        "2" => ("x-api-key".to_string(), String::new()),
        _ => (String::new(), String::new()),
    };
    if auth_choice == "3" {
        auth_header_name = ask_field(input, is_tty, "auth header name: ", &|s| {
            if s.is_empty() {
                // Choice 3 NEEDS a name; `validate_header_name` leaves the check for an empty one
                // to its caller.
                return Err("auth_header_name must not be empty for choice 3".to_string());
            }
            crate::config::validate_header_name(s, "auth_header_name", name)
                .map_err(|e| e.to_string())
        })?;
        // The prefix, the field for the model and the API version have NO check of their own;
        // `validate_descriptor` judges them at the end.
        auth_header_prefix = ask_field(
            input,
            is_tty,
            "value prefix (e.g. \"Bearer \", empty = none): ",
            &|_| Ok(()),
        )?;
    }

    let version_header_name = ask_field(
        input,
        is_tty,
        "version header name (empty = none): ",
        &|s| {
            if s.is_empty() {
                return Ok(());
            }
            crate::config::validate_header_name(s, "version_header_name", name)
                .map_err(|e| e.to_string())
        },
    )?;
    let api_version = if version_header_name.is_empty() {
        String::new()
    } else {
        ask_field(
            input,
            is_tty,
            "version header value (e.g. 2026-10-21): ",
            &|s| {
                if s.is_empty() {
                    // The rule about both fields, right here; `validate_descriptor` checks it again
                    // at the end.
                    return Err(
                        "api_version must not be empty when a version header is set".to_string()
                    );
                }
                Ok(())
            },
        )?
    };

    let model_line = ask_field(input, is_tty, "model body field [model]: ", &|_| Ok(()))?;
    let model_field_name = if model_line.is_empty() {
        "model".to_string()
    } else {
        model_line
    };

    Ok(CustomDescriptor {
        host,
        port,
        api_path,
        auth_header_name,
        auth_header_prefix,
        version_header_name,
        api_version,
        model_field_name,
    })
}

/// Asks for the fingerprint of the destination `host`:`port` if pins are required: at a terminal
/// with the command for the second path and up to three tries, otherwise ONE line of stdin
/// ([`ask_value`]). It reads byte by byte, so the lines after it stay for the passphrase and the
/// key. A value in the wrong form ends with [`PIN_RULE`] and never with the value.
fn ask_add_pin((host, port): (&str, u16), is_tty: bool) -> Result<CertPin, String> {
    if is_tty {
        let host = crate::sanitize::sanitize_cli_echo(host);
        diag!("the policy requires a pinned certificate for every destination");
        diag!(
            "get the fingerprint of {host}:{port} over a second path, e.g. from another network:"
        );
        diag!("  {}", verify_command(&host, port));
    }
    let source = crate::secret_store::stdin_unbuffered().map_err(|e| format!("read stdin: {e}"))?;
    let mut input = std::io::BufReader::with_capacity(1, source);
    ask_value(
        &mut input,
        is_tty,
        "certificate fingerprint (64 hex characters, without colons): ",
        &|line| CertPin::parse(line).ok_or_else(|| PIN_RULE.to_string()),
    )
}
