//! What is shown of the door: `gateway door show`, `gateway tunnel list` and the state for
//! `GET /admin/door`. A child module of `door`.

use super::*;

/// `gateway door show`: the state of the door, never the token. If the door is open, also the
/// stored proxy setting ([`stored_word`]), judged as by the commands that use it
/// ([`stored_for_the_door`]: [`read_setting`], then [`StoredSetting::belongs_to`]). If the setting
/// does not have its form or cannot be read, it says so with exit 1.
pub(crate) fn cmd_door_show(dir: &Path) -> i32 {
    let (config, _, policy) = match load_files(dir) {
        Ok(files) => files,
        Err(code) => return code,
    };
    let state = door_state(&config, &policy);
    out!(
        "door: {}",
        match state {
            DoorState::On(..) => "on",
            DoorState::Off => "off",
            DoorState::Partial => "partially configured",
        }
    );
    let set = |present: bool| if present { "set" } else { "not set" };
    out!(
        "  door_port:          {}",
        config
            .door_port
            .map_or_else(|| "not set".to_string(), |p| p.to_string())
    );
    out!(
        "  network.door:       {}",
        set(policy.network.door.is_some())
    );
    out!(
        "  {BIND_RIGHT}:  {}",
        set(policy.capabilities.iter().any(|c| c.id == BIND_RIGHT))
    );
    match state {
        DoorState::On(port, check) => {
            out!("  proxy setting:      HTTPS_PROXY=http://gateway:<token>@{DOOR_IP}:{port}");
            let stored = match read_setting(dir, STORED_SETTING_FILE) {
                Ok(stored) => stored,
                Err(fault) => return report_setting_fault(&fault),
            };
            out!(
                "  stored setting:     {}",
                stored_word(stored.as_ref(), port, check)
            );
        }
        DoorState::Partial => diag!("hint:  {DOOR_PARTIAL}"),
        DoorState::Off => {}
    }
    0
}

/// What `door show` says about the stored setting `stored` of the open door (`port`, `check`):
/// "yes" if it belongs to the door, "for another door" if not, "no" if there is none.
fn stored_word(stored: Option<&StoredSetting>, port: NonZeroU16, check: &str) -> &'static str {
    match stored {
        None => "no",
        Some(stored) if stored.belongs_to(port, check) => "yes",
        Some(_) => "for another door",
    }
}

/// `gateway tunnel list`: the targets that are allowed through the door.
pub(crate) fn cmd_tunnel_list(dir: &Path) -> i32 {
    let (_, _, policy) = match load_files(dir) {
        Ok(files) => files,
        Err(code) => return code,
    };
    let destinations = match tunnel_setup(&policy) {
        TunnelSetup::Absent => Vec::new(),
        TunnelSetup::Complete { destinations, .. } => destinations,
        TunnelSetup::Foreign => return report_error(TUNNEL_FOREIGN),
    };
    if destinations.is_empty() {
        out!("tunnel targets: none");
        return 0;
    }
    out!("tunnel targets:");
    for entry in tunnel_entries(&policy, &destinations) {
        out!("  {}:{}", entry.host, entry.port);
    }
    0
}

/// The allowlist entries of the destinations `destinations`, in the order of the allowlist.
fn tunnel_entries<'p>(
    policy: &'p Policy,
    destinations: &'p [String],
) -> impl Iterator<Item = &'p crate::policy_schema::AllowlistEntry> {
    policy
        .network
        .allowlist
        .iter()
        .filter(move |e| destinations.contains(&e.id))
}

/// The state of the door as a word of `GET /admin/door`.
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum DoorView {
    On,
    Off,
    Partial,
}

/// The setup of the subject of the door as a word of `GET /admin/door`.
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum SetupView {
    Absent,
    Complete,
    Foreign,
}

/// A target of the door, from its allowlist entry.
#[derive(serde::Serialize)]
struct TunnelTargetView {
    host: String,
    port: u16,
}

/// The state of the door and the targets in the files, as data for `GET /admin/door`: the door, its
/// port in the config, the mode of the network, the setup of the subject, the limits of its
/// capability and the targets that are allowed; never a token and never its check value. There is
/// one set of limits for all targets, and none (`None`) without the setup that the commands write.
/// `proxy_admin_routes.rs::DoorAnswer` adds the bound port.
#[derive(serde::Serialize)]
pub(crate) struct DoorListing {
    door: DoorView,
    door_port: Option<NonZeroU16>,
    offline_mode: bool,
    tunnel_setup: SetupView,
    tunnel_limits: Option<crate::policy_schema::Limits>,
    targets: Vec<TunnelTargetView>,
}

/// The state of the door and the targets from `config` and `policy`, found out as for `door show`
/// and `tunnel list`.
pub(crate) fn door_listing(config: &GatewayConfig, policy: &Policy) -> DoorListing {
    let (setup, limits, destinations) = match tunnel_setup(policy) {
        TunnelSetup::Absent => (SetupView::Absent, None, Vec::new()),
        TunnelSetup::Complete {
            right,
            destinations,
        } => {
            let limits = policy.capabilities.get(right).map(|c| c.limits.clone());
            (SetupView::Complete, limits, destinations)
        }
        TunnelSetup::Foreign => (SetupView::Foreign, None, Vec::new()),
    };
    DoorListing {
        door: match door_state(config, policy) {
            DoorState::On(..) => DoorView::On,
            DoorState::Off => DoorView::Off,
            DoorState::Partial => DoorView::Partial,
        },
        door_port: config.door_port,
        offline_mode: policy.network.offline_mode,
        tunnel_setup: setup,
        tunnel_limits: limits,
        targets: tunnel_entries(policy, &destinations)
            .map(|e| TunnelTargetView {
                host: e.host.clone(),
                port: e.port,
            })
            .collect(),
    }
}
