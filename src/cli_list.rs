//! `gateway list` and the listing as data, the ONE source for the command and for the route
//! `GET /admin/providers`: pure, from the parsed files; the command prints and the daemon
//! serializes the same values. The load checks the names of providers, the hosts and the ids of the
//! policy, and the command sanitizes every text when it prints it.
//! A child module of `cli_provider`.

use super::*;

/// The state of the system in `gateway list` as data; the command makes its words from it. The kill
/// switch is only in the command, since the daemon has the checked value in `/status`.
#[derive(serde::Serialize)]
struct SystemView {
    offline_mode: bool,
    daemon_running: bool,
}

/// The auth header of a provider: name and prefix from the config.
#[derive(serde::Serialize)]
struct AuthView {
    header: String,
    prefix: String,
}

/// How a provider of the config stands to the policy (`ready`, `config_only`, `incomplete`,
/// `target_mismatch`); the command makes its words from it. `target_mismatch`: all three entries
/// are there, but the own allowlist entry has another destination than the descriptor.
#[derive(PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum ProviderStatus {
    Ready,
    ConfigOnly,
    Incomplete,
    TargetMismatch,
}

/// The destination of a provider from its allowlist entry: ONE field, so host, port and pins are
/// there only together.
#[derive(serde::Serialize)]
struct TargetView {
    host: String,
    port: u16,
    ip_pins: Vec<String>,
}

/// The destination that the descriptor of a provider has.
#[derive(serde::Serialize)]
struct ConfigTargetView {
    host: String,
    port: u16,
}

/// A provider of the config with its entries in the policy. `config_target` is from the descriptor,
/// `target` from the own allowlist entry (`None` without one); `target_differs` says, in every
/// status, that the two are not the same (`cli_util::entry_targets_descriptor`). `ai_models` are
/// the models of its capability `cap_ai_<name>`, unchanged and in their order, `None` without one.
#[derive(serde::Serialize)]
struct ProviderView {
    name: String,
    mock: bool,
    config_target: ConfigTargetView,
    target: Option<TargetView>,
    target_differs: bool,
    auth: Option<AuthView>,
    ai_limits: Option<crate::policy_schema::Limits>,
    ai_models: Option<Vec<String>>,
    egress_limits: Option<crate::policy_schema::Limits>,
    status: ProviderStatus,
    present: PolicyParts,
}

/// The kind of an orphaned entry of the policy: its id has the pattern of a provider, but the
/// config has no provider with this name.
#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum OrphanKind {
    Capability,
    Allowlist { host: String, port: u16 },
}

#[derive(serde::Serialize)]
struct OrphanedEntry {
    id: String,
    provider: String,
    #[serde(flatten)]
    kind: OrphanKind,
}

#[derive(serde::Serialize)]
struct RoleView {
    id: String,
    capability_refs: Vec<String>,
}

#[derive(serde::Serialize)]
struct BindingView {
    subject_id: String,
    role_ids: Vec<String>,
    enabled: bool,
}

/// Why the two files did not load, one variant for each step: the command makes its message from it
/// and the daemon its `state` (`unreadable` or `invalid`).
pub(crate) enum ListingLoadError {
    ConfigRead(crate::cli_util::ReadError),
    ConfigParse(String),
    ConfigValidation(crate::config::ConfigError),
    PolicyRead(crate::cli_util::ReadError),
    PolicyParse(crate::policy_schema::PolicyError),
}

/// Loads `config.toml` and `policy.json` for the listing and the preview (`cmd_list`,
/// `GET /admin/providers`, `GET /admin/providers/preview`). The config takes the same three steps
/// as in `config::load` (bounded read, TOML, `validate`), but each has a variant of its own, so
/// that the command can name the step and the daemon can tell `unreadable` from `invalid`.
///
/// ⛔ `validate` runs for an empty list of providers too, which is allowed. Without it names and
/// hosts would reach the output unchecked (I-26, class 3).
pub(crate) fn load_listing_files(
    config_path: &Path,
    policy_path: &Path,
) -> Result<ListingFiles, ListingLoadError> {
    let config_content = crate::cli_util::read_file_bounded_string(
        config_path,
        crate::cli_util::MAX_CONFIG_TOML_BYTES,
    )
    .map_err(ListingLoadError::ConfigRead)?;
    let config =
        crate::config::parse_toml(&config_content).map_err(ListingLoadError::ConfigParse)?;
    crate::config::validate(&config).map_err(ListingLoadError::ConfigValidation)?;
    let policy_json = crate::cli_util::read_file_bounded_string(
        policy_path,
        crate::cli_util::MAX_POLICY_JSON_BYTES,
    )
    .map_err(ListingLoadError::PolicyRead)?;
    let policy =
        crate::policy_schema::Policy::parse(&policy_json).map_err(ListingLoadError::PolicyParse)?;
    Ok(ListingFiles {
        config,
        policy,
        policy_json,
    })
}

/// Both files, each read ONCE: the parsed config, the parsed policy and the bytes it was parsed
/// from. The bytes are kept since an operation on a provider has to compare EXACTLY these with the
/// anchor; reading the file again would be another state.
pub(crate) struct ListingFiles {
    pub(crate) config: crate::config::GatewayConfig,
    pub(crate) policy: crate::policy_schema::Policy,
    pub(crate) policy_json: String,
}

/// `gateway list` as data (`GET /admin/providers`).
#[derive(serde::Serialize)]
pub(crate) struct ProviderListing {
    system: SystemView,
    transport: Option<crate::policy_schema::Transport>,
    providers: Vec<ProviderView>,
    orphaned: Vec<OrphanedEntry>,
    roles: Vec<RoleView>,
    bindings: Vec<BindingView>,
}

/// The view of a provider of the config: which of its three ids the policy has, the two
/// destinations, auth, limits and status.
fn provider_view(
    policy: &crate::policy_schema::Policy,
    provider: &crate::config::ProviderDescriptor,
) -> ProviderView {
    let ids = ProviderIds::of(&provider.name);
    let present = PolicyParts::of(policy, &ids);
    let cap_ai = policy.capabilities.iter().find(|c| c.id == ids.cap_ai);
    let cap_egress = policy.capabilities.iter().find(|c| c.id == ids.cap_egress);
    let allow_entry = policy.network.allowlist.iter().find(|a| a.id == ids.allow);
    #[cfg(feature = "mock-connector")]
    let mock = crate::config::is_mock_provider(provider);
    #[cfg(not(feature = "mock-connector"))]
    let mock = false;
    // If the own entry has another destination than the descriptor, the listing must not say
    // `ready`, or it would show a destination that the config does not have.
    let target_differs =
        allow_entry.is_some_and(|e| !crate::cli_util::entry_targets_descriptor(e, provider));
    ProviderView {
        name: provider.name.clone(),
        mock,
        config_target: ConfigTargetView {
            host: provider.host.clone(),
            port: provider.port,
        },
        target: allow_entry.map(|e| TargetView {
            host: e.host.clone(),
            port: e.port,
            ip_pins: e.ip_pins.clone(),
        }),
        target_differs,
        auth: takes_key(provider).then(|| AuthView {
            header: provider.meta.auth_header_name.clone(),
            prefix: provider.meta.auth_header_prefix.clone(),
        }),
        ai_limits: cap_ai.map(|c| c.limits.clone()),
        ai_models: cap_ai.and_then(crate::policy_schema::Capability::ai_models),
        egress_limits: cap_egress.map(|c| c.limits.clone()),
        status: match present.count() {
            3 if target_differs => ProviderStatus::TargetMismatch,
            3 => ProviderStatus::Ready,
            0 => ProviderStatus::ConfigOnly,
            _ => ProviderStatus::Incomplete,
        },
        present,
    }
}

/// The orphaned entries of the policy: ids with the pattern of a provider that the config does not
/// have (after an edit by hand or a failed operation), first the capabilities, then the allowlist.
fn orphaned_entries(
    policy: &crate::policy_schema::Policy,
    config_names: &std::collections::BTreeSet<&str>,
) -> Vec<OrphanedEntry> {
    let mut orphaned = Vec::new();
    for cap in &policy.capabilities {
        let name = cap
            .id
            .strip_prefix("cap_ai_")
            .or_else(|| cap.id.strip_prefix("cap_egress_"));
        if let Some(name) = name.filter(|n| !config_names.contains(n)) {
            orphaned.push(OrphanedEntry {
                id: cap.id.clone(),
                provider: name.to_string(),
                kind: OrphanKind::Capability,
            });
        }
    }
    for entry in &policy.network.allowlist {
        if let Some(name) = entry
            .id
            .strip_prefix(crate::policy_schema::PROVIDER_ALLOWLIST_ID_PREFIX)
            .filter(|n| !config_names.contains(n))
        {
            orphaned.push(OrphanedEntry {
                id: entry.id.clone(),
                provider: name.to_string(),
                kind: OrphanKind::Allowlist {
                    host: entry.host.clone(),
                    port: entry.port,
                },
            });
        }
    }
    orphaned
}

/// Builds the listing. Pure: the caller says whether the daemon runs (the command with
/// [`daemon_lives`], the daemon by itself).
pub(crate) fn provider_listing(
    config: &crate::config::GatewayConfig,
    policy: &crate::policy_schema::Policy,
    daemon_running: bool,
) -> ProviderListing {
    let config_names: std::collections::BTreeSet<&str> =
        config.providers.iter().map(|p| p.name.as_str()).collect();

    let providers = config
        .providers
        .iter()
        .map(|provider| provider_view(policy, provider))
        .collect();
    let orphaned = orphaned_entries(policy, &config_names);

    ProviderListing {
        system: SystemView {
            offline_mode: policy.network.offline_mode,
            daemon_running,
        },
        transport: policy.network.transport.clone(),
        providers,
        orphaned,
        roles: policy
            .roles
            .iter()
            .map(|r| RoleView {
                id: r.id.clone(),
                capability_refs: r.capability_refs.clone(),
            })
            .collect(),
        bindings: policy
            .bindings
            .iter()
            .map(|b| BindingView {
                subject_id: b.subject_id.clone(),
                role_ids: b.role_ids.clone(),
                enabled: b.binding_enabled,
            })
            .collect(),
    }
}

/// The names of the providers in `config` that take their key from the secret store
/// ([`takes_key`]), in the order of the config. Pure.
pub(crate) fn keyed_providers(config: &crate::config::GatewayConfig) -> Vec<String> {
    config
        .providers
        .iter()
        .filter(|provider| takes_key(provider))
        .map(|provider| provider.name.clone())
        .collect()
}

/// Whether the provider takes its key from the secret store: its descriptor has an auth header
/// (`config.rs::ProviderMeta`).
fn takes_key(provider: &crate::config::ProviderDescriptor) -> bool {
    !provider.meta.auth_header_name.is_empty()
}

// -- gateway list --

/// A size in SI units: a whole multiple of 10^9 bytes as GB, of 10^6 bytes as MB, else in bytes.
pub(super) fn fmt_bytes(b: u64) -> String {
    if b.is_multiple_of(1_000_000_000) {
        format!("{} GB", b / 1_000_000_000)
    } else if b.is_multiple_of(1_000_000) {
        format!("{} MB", b / 1_000_000)
    } else {
        format!("{b} B")
    }
}

/// Milliseconds for a reader: whole seconds as `s`, anything else as `ms`.
fn fmt_ms(ms: u64) -> String {
    if ms >= 1000 && ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{ms}ms")
    }
}

/// The run time `ms` as a part of [`fmt_limits`]: 0 is no limit. It only breaks off a stream;
/// without one an answer ends at `egress.rs::EXCHANGE_DEADLINE` at the latest.
fn fmt_runtime(ms: u64) -> String {
    let whole = crate::egress::EXCHANGE_DEADLINE;
    let whole_s = whole.as_secs();
    if ms == 0 {
        format!(", no timeout ({whole_s}s without streaming)")
    } else if std::time::Duration::from_millis(ms) > whole {
        format!(", {} timeout ({whole_s}s without streaming)", fmt_ms(ms))
    } else {
        format!(", {} timeout (streaming only)", fmt_ms(ms))
    }
}

/// The limits of a capability of a provider as text: the limit of calls, then every execution limit
/// it has (`ai.request` all three, `net.egress.request` none), as it counts (`POLICY_SPEC` §4.6).
/// The highest number of calls that the policy takes is no limit. Without a stream an answer ends
/// at `egress.rs::MAX_RESPONSE_BYTES_HARD_LIMIT` at the latest.
fn fmt_limits(limits: &crate::policy_schema::Limits) -> String {
    let mut shown = if limits.max_calls_per_minute < u64::from(u32::MAX) {
        format!("{}/min", limits.max_calls_per_minute)
    } else {
        "unlimited/min".to_string()
    };
    if let Some(bytes) = limits.max_payload_bytes {
        shown.push_str(&format!(", {} payload", fmt_bytes(bytes)));
    }
    if let Some(ms) = limits.max_runtime_ms {
        shown.push_str(&fmt_runtime(ms));
    }
    if let Some(bytes) = limits.max_output_bytes {
        shown.push_str(&format!(", {} response", fmt_bytes(bytes)));
        let collected = crate::egress::MAX_RESPONSE_BYTES_HARD_LIMIT as u64;
        if bytes > collected {
            shown.push_str(&format!(" ({} without streaming)", fmt_bytes(collected)));
        }
    }
    shown
}

/// `gateway list` shows the configuration and the state. It only reads, without a lock and without
/// a secret, and asks of the daemon whether it lives ([`daemon_lives`], which sends no byte) and
/// whether its kill switch is on ([`print_system`]).
/// The listing goes to stdout, errors to stderr. The values come from [`provider_listing`], as for
/// `GET /admin/providers`; here and in the sections below they are only printed.
pub(crate) fn cmd_list(home: crate::cli_util::AbsolutePath<'_>) -> i32 {
    let dir = home.as_path();
    let ListingFiles { config, policy, .. } = match load_listing_files(
        &dir.join(crate::cli_util::CONFIG_FILE),
        &dir.join(crate::cli_util::POLICY_FILE),
    ) {
        Ok(files) => files,
        Err(e) => {
            let hint = listing_load_hint(dir, &e);
            let code = report_error(&listing_load_message(e));
            if let Some(hint) = hint {
                diag!("hint:  {hint}");
            }
            return code;
        }
    };
    let listing = provider_listing(&config, &policy, daemon_lives(home));

    out!("gateway v{}", crate::cli_util::VERSION);
    print_system(home, &listing.system);
    if let Some(transport) = &listing.transport {
        print_transport(transport);
    }
    out!();
    out!("── Providers ───────────────────────────────────────");
    if listing.providers.is_empty() && listing.orphaned.is_empty() {
        out!();
        out!("  No providers configured.");
    } else {
        for provider in &listing.providers {
            print_provider(provider);
        }
        print_orphaned(&listing.orphaned);
    }
    print_access(&listing);
    0
}

/// What helps if the files of the home `dir` cannot be listed, as for every command that loads them
/// (`cli_provider.rs::read_files`).
fn listing_load_hint(dir: &Path, e: &ListingLoadError) -> Option<String> {
    match e {
        ListingLoadError::ConfigRead(_) => None,
        ListingLoadError::ConfigParse(_) | ListingLoadError::ConfigValidation(_) => {
            Some(crate::config::CORRECT_HINT.to_owned())
        }
        ListingLoadError::PolicyRead(e) => crate::cli::unread_policy_hint(dir, e),
        ListingLoadError::PolicyParse(_) => Some(crate::cli::CORRECT_POLICY_HINT.to_owned()),
    }
}

/// The line of the error if the files cannot be listed.
fn listing_load_message(e: ListingLoadError) -> String {
    match e {
        ListingLoadError::ConfigRead(e) => format!("cannot read config: {e}"),
        ListingLoadError::ConfigParse(e) => format!("config parse: {e}"),
        // `ConfigError` names the step itself ("config validation: …").
        ListingLoadError::ConfigValidation(e) => e.to_string(),
        ListingLoadError::PolicyRead(e) => format!("cannot read policy: {e}"),
        ListingLoadError::PolicyParse(e) => format!("policy: {e}"),
    }
}

/// The section "System". The line about the kill switch is the one of `gateway status`
/// (`cli_status.rs::status_kill_switch`).
fn print_system(home: crate::cli_util::AbsolutePath<'_>, system: &SystemView) {
    let ks_state = match crate::cli::status_kill_switch(home, true) {
        Ok(value) => value.text,
        Err(_) => "unknown (read error)".to_string(),
    };
    let network = if system.offline_mode {
        "offline"
    } else {
        "online"
    };
    let daemon = if system.daemon_running {
        "running"
    } else {
        "not running"
    };
    out!();
    out!("── System ──────────────────────────────────────────");
    out!("  network:     {network}");
    out!("  daemon:      {daemon}");
    out!("  kill-switch: {ks_state}");
}

/// The section "Transport".
fn print_transport(transport: &crate::policy_schema::Transport) {
    out!();
    out!("── Transport ───────────────────────────────────────");
    out!("  connect:     {}", fmt_ms(transport.connect_timeout_ms));
    out!("  read:        {}", fmt_ms(transport.read_timeout_ms));
}

/// One provider: destination, auth, limits and status.
fn print_provider(provider: &ProviderView) {
    let mock_tag = if provider.mock { " [mock]" } else { "" };
    out!();
    out!(
        "  {}{mock_tag}",
        crate::sanitize::sanitize_cli_echo(&provider.name)
    );
    print_provider_target(provider);
    match &provider.auth {
        Some(auth) => {
            let prefix_info = if auth.prefix.is_empty() {
                String::new()
            } else {
                format!("{} ", auth.prefix.trim())
            };
            out!(
                "    auth:      {}{} (secret required)",
                crate::sanitize::sanitize_cli_echo(&prefix_info),
                crate::sanitize::sanitize_cli_echo(&auth.header)
            );
        }
        None => out!("    auth:      none"),
    }
    if let Some(limits) = &provider.ai_limits {
        out!("    ai:        {}", fmt_limits(limits));
    }
    if let Some(limits) = &provider.egress_limits {
        out!("    egress:    {}", fmt_limits(limits));
    }
    let status = match provider.status {
        ProviderStatus::Ready => "ready",
        ProviderStatus::ConfigOnly => "config only (run 'gateway add' to activate)",
        ProviderStatus::Incomplete => "INCOMPLETE",
        ProviderStatus::TargetMismatch => {
            "TARGET MISMATCH (config and allowlist entry name different targets)"
        }
    };
    out!("    status:    {status}");
    if provider.status == ProviderStatus::Incomplete {
        out!("               {}", provider.present.presence());
    }
}

/// The destination of a provider from its own allowlist entry, or without one from the config. If
/// the two differ, the one of the config is below it, in every status. `tls=required` is always
/// true: a provider is reached only through the egress, and the program does that only with TLS.
fn print_provider_target(provider: &ProviderView) {
    let config_target = format!(
        "{}:{}",
        crate::sanitize::sanitize_cli_echo(&provider.config_target.host),
        provider.config_target.port
    );
    let Some(target) = &provider.target else {
        out!("    host:      {config_target} (config only, no own allowlist entry)");
        return;
    };
    out!(
        "    host:      {}:{} tls=required",
        crate::sanitize::sanitize_cli_echo(&target.host),
        target.port
    );
    if !target.ip_pins.is_empty() {
        out!(
            "    ip-pins:   {}",
            crate::sanitize::sanitize_cli_echo(&target.ip_pins.join(", "))
        );
    }
    if provider.target_differs {
        out!("    config:    {config_target} (differs from the allowlist entry)");
    }
}

/// The section "Warnings": entries of the policy without a provider in the config; without any
/// there is no section.
fn print_orphaned(orphaned: &[OrphanedEntry]) {
    if orphaned.is_empty() {
        return;
    }
    out!();
    out!("── Warnings ────────────────────────────────────────");
    for o in orphaned {
        let line = match &o.kind {
            OrphanKind::Capability => format!(
                "{} (capability - no config provider '{}')",
                o.id, o.provider
            ),
            OrphanKind::Allowlist { host, port } => format!(
                "{} (allowlist {host}:{port} - no config provider '{}')",
                o.id, o.provider
            ),
        };
        out!("  orphaned: {}", crate::sanitize::sanitize_cli_echo(&line));
    }
}

/// The section "Access Control": roles and bindings.
fn print_access(listing: &ProviderListing) {
    out!();
    out!("── Access Control ──────────────────────────────────");
    out!();
    if listing.roles.is_empty() {
        out!("  No roles defined.");
    } else {
        out!("  Roles:");
        for role in &listing.roles {
            out!(
                "    {:<14} {}",
                crate::sanitize::sanitize_cli_echo(&role.id),
                crate::sanitize::sanitize_cli_echo(&role.capability_refs.join(", "))
            );
        }
    }
    out!();
    if listing.bindings.is_empty() {
        out!("  No bindings defined.");
    } else {
        out!("  Bindings:");
        for b in &listing.bindings {
            let status = if b.enabled { "active" } else { "DISABLED" };
            out!(
                "    {} -> {} ({status})",
                crate::sanitize::sanitize_cli_echo(&b.subject_id),
                crate::sanitize::sanitize_cli_echo(&b.role_ids.join(", "))
            );
        }
    }
}
