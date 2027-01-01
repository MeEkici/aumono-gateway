//! The commands of the door: `gateway door on|off|show|new-token|token|keep|move`,
//! `gateway tunnel allow|remove|list`, `gateway run` with the stored proxy setting, and the
//! commands that make other programs start through `run`:
//! - `gateway bashrc on|off|show`: a line in `~/.bashrc` that starts an AI program.
//! - `gateway wrapper on|off|show`: the process wrapper in `~/.claude/settings.json`, with which
//!   Claude Code starts its background parts.
//! - `gateway vscode on|off|show`: the start file in the home and its path in
//!   `~/.config/Code/User/settings.json`, with which the extension Claude Code in VS Code starts
//!   its program.
//!
//! A child module of `cli_provider`: the proof, the stop of the daemon, the writing core and the
//! messages stay private there. The start and the routes of the daemon that write take the same
//! lock.
//!
//! Every command that writes the config or the policy computes its plan only from these two, shows
//! it before it asks for consent and writes through `cli_write.rs::policy_change_write`. Without a
//! plan it writes the stored proxy setting (`persist.rs::atomic_write`; `door keep` renames),
//! `~/.bashrc`, both `settings.json` and the start file (`persist.rs::replace_unchanged`).
//!
//! The routes for the targets and for the check value (`proxy_door_routes.rs`) use the plans of
//! the commands, for the check value with the condition of [`plan_door_check_value`], and the same
//! write ([`door_change_write`]). The route for the port uses the plan that `door move` is built on
//! ([`plan_door_move`]), with the same core. `GET /admin/door` takes the state from
//! [`door_listing`] and adds the bound port (`proxy_admin_routes.rs::DoorAnswer`).
//!
//! Each task has a file of its own:
//! - `cli_door_plans.rs`: inputs, refusals and plans with their write.
//! - `cli_door_token.rs`: the token, the proxy setting and the stored setting.
//! - `cli_door_cmd.rs`: the steps of the commands that write.
//! - `cli_door_run.rs`: `run`.
//! - `cli_door_user_file.rs`: reading and replacing the files of the account.
//! - `cli_door_bashrc.rs`: the line in `~/.bashrc`.
//! - `cli_door_wrapper.rs` and `cli_door_vscode.rs`: the process wrappers for Claude Code and for
//!   VS Code.
//! - `cli_door_show.rs`: what is shown.
//!
//! What several of them need is here.

use std::num::NonZeroU16;
use std::path::Path;

use zeroize::Zeroizing;

use super::{
    active_role_ids, agree, agree_online, file_persist, load_files, network_without_targets,
    no_role_binding, operator_id, policy_change_write, read_limits, remove_invalid_message,
    report_error, report_stop_ahead, report_way_to_start, take_gateway_lock, terminal_or_confirm,
    unlock_provider_change, write_with_daemon_stopped, AnchorWriter, ChangeFailed, ChangeRecord,
    ChangeWritten, GatewayLock, PolicyChange, RemoveStage, SecretStep, UnlockedChange, WriteOrder,
    Written,
};
use crate::config::GatewayConfig;
use crate::listener::DOOR_IP;
use crate::policy_schema::Policy;
use crate::proxy::DOOR_SUBJECT_ID;
use crate::report::{diag, out};
use crate::sanitize::{sanitize_cli_echo, sanitize_path_display};
use crate::secret_store::RandomSource;

#[path = "cli_door_bashrc.rs"]
mod bashrc;
#[path = "cli_door_cmd.rs"]
mod cmd;
#[path = "cli_door_plans.rs"]
mod plans;
#[path = "cli_door_run.rs"]
mod run;
#[path = "cli_door_show.rs"]
mod show;
#[path = "cli_door_token.rs"]
mod token;
#[path = "cli_door_user_file.rs"]
mod user_file;
#[path = "cli_door_vscode.rs"]
mod vscode;
#[path = "cli_door_wrapper.rs"]
mod wrapper;

pub(crate) use bashrc::{
    apply_lines_removal, cmd_bashrc_off, cmd_bashrc_on, cmd_bashrc_show, has_removable_lines,
    lines_removal, AiProgram,
};
pub(crate) use cmd::{
    cmd_door_move, cmd_door_new_token, cmd_door_off, cmd_door_on, cmd_tunnel_allow,
    cmd_tunnel_remove,
};
pub(crate) use plans::{
    door_change_write, door_move_write, plan_door_check_value, plan_door_move, plan_tunnel_allow,
    plan_tunnel_remove, target_rule, ChangeRejected, CheckValue, DoorRejected, DoorTarget,
    MovablePort, Planned, MOVABLE_PORT_RULE,
};
pub(super) use plans::{finish_change, write_change};
pub(crate) use run::cmd_run;
pub(crate) use show::{cmd_door_show, cmd_tunnel_list, door_listing, DoorListing};
pub(crate) use token::{cmd_door_keep, cmd_door_token, PREPARED_SETTING_FILE, STORED_SETTING_FILE};
pub(crate) use user_file::{apply_starter_removal, settings_in, StarterRemoval};
pub(crate) use vscode::{
    cmd_vscode_off, cmd_vscode_on, cmd_vscode_show, vscode_starter_removal, START_FILE,
};
pub(crate) use wrapper::{
    cmd_wrapper_off, cmd_wrapper_on, cmd_wrapper_show, has_removable_starter, starter_removal,
};

use plans::{
    plan_door_move_by_operator, plan_door_new_token, plan_door_off, plan_door_on, target_of,
    Delivery, NewToken, Plan, SettingStep, CHECK_VALUE_RULE,
};
use token::{
    drop_setting, drop_stored_settings, no_proxy_value, read_setting, report_setting_fault,
    show_proxy_setting, store_setting, stored_for_the_door, DoorToken, StoredSetting,
};
use user_file::{
    carries_literally, dense, folder_exists, program_text, read_fault_detail,
    read_settings_for_change, read_settings_to_show, read_user_file, refuse_rc, replace_file,
    replace_settings, report_read_fault, report_write_fault, running_program, settings_bytes,
    settings_removal, within_read_limit, write_user_file, ReadState, Settings, Unchangeable,
};

/// The capability with which the account of the daemon may bind to `DOOR_IP`.
const BIND_RIGHT: &str = "cap_bind_loopback";

/// The role and the capability to which the commands bind the subject of the door.
const TUNNEL_ROLE: &str = "role_proxy";
const TUNNEL_RIGHT: &str = "cap_tunnel_proxy";

/// The message if only a part of the door is set up.
const DOOR_PARTIAL: &str = "the door is partially configured - run 'gateway door off' first";

/// The message if the door is closed where an open one is needed.
const DOOR_OFF: &str = "the door is off - 'gateway door on --port <N>' opens it";

/// The message if the setup of the subject `proxy` does not have the form that the commands write.
pub(super) const TUNNEL_FOREIGN: &str =
    "the tunnel setup in policy.json is not in the form the gateway \
     writes (subject proxy, role role_proxy, its binding, cap_tunnel_proxy) - fix it by hand";

/// The state of the door in config and policy; an open one has its port and its check value.
enum DoorState<'p> {
    On(NonZeroU16, &'p str),
    Off,
    Partial,
}

/// The state of the door: of `door_port`, `network.door` and the capability to bind there are all
/// three, none, or a part.
fn door_state<'p>(config: &GatewayConfig, policy: &'p Policy) -> DoorState<'p> {
    let bind_right = policy.capabilities.iter().any(|c| c.id == BIND_RIGHT);
    match (config.door_port, policy.network.door.as_ref(), bind_right) {
        (Some(port), Some(access), true) => DoorState::On(port, access.token_sha256.as_str()),
        (None, None, false) => DoorState::Off,
        _ => DoorState::Partial,
    }
}

/// The port and the check value of the door in the files; `None` if it is not open.
fn door_port_and_check_value<'p>(
    config: &GatewayConfig,
    policy: &'p Policy,
) -> Option<(NonZeroU16, &'p str)> {
    match door_state(config, policy) {
        DoorState::On(port, check) => Some((port, check)),
        DoorState::Off | DoorState::Partial => None,
    }
}

/// The setup of the subject of the door: none; the form that the commands write, with the position
/// of its capability and the destinations in it; or another one.
pub(super) enum TunnelSetup {
    Absent,
    Complete {
        right: usize,
        destinations: Vec<String>,
    },
    Foreign,
}

/// The setup of the subject of the door in `policy`. The form that the commands write: the subject
/// is enabled; the role has only this capability; exactly one binding names the subject or the
/// role, and it is enabled and binds the one to the other; the capability has `net.tunnel`; and no
/// other role names it. Its limits and `ttl_seconds` do not count.
///
/// The settings for the limits of the tunnel (`cli_rules.rs`) use this too.
pub(super) fn tunnel_setup(policy: &Policy) -> TunnelSetup {
    let subject = policy.subjects.iter().find(|s| s.id == DOOR_SUBJECT_ID);
    let role = policy.roles.iter().find(|r| r.id == TUNNEL_ROLE);
    let bindings: Vec<_> = policy
        .bindings
        .iter()
        .filter(|b| b.subject_id == DOOR_SUBJECT_ID || b.role_ids.iter().any(|r| r == TUNNEL_ROLE))
        .collect();
    let holders = policy
        .roles
        .iter()
        .filter(|r| r.capability_refs.iter().any(|c| c == TUNNEL_RIGHT))
        .count();
    let right = policy
        .capabilities
        .iter()
        .enumerate()
        .find(|(_, c)| c.id == TUNNEL_RIGHT);
    match (subject, role, bindings.as_slice(), right) {
        (None, None, _, None) => TunnelSetup::Absent,
        (Some(subject), Some(role), [binding], Some((right, capability)))
            if subject.is_enabled
                && role.capability_refs == [TUNNEL_RIGHT]
                && holders == 1
                && binding.subject_id == DOOR_SUBJECT_ID
                && binding.role_ids == [TUNNEL_ROLE]
                && binding.binding_enabled
                && capability.action == "net.tunnel" =>
        {
            let destinations = capability
                .scope
                .get("destinations")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|d| d.as_str().map(str::to_owned))
                .collect();
            TunnelSetup::Complete {
                right,
                destinations,
            }
        }
        _ => TunnelSetup::Foreign,
    }
}

/// The port of the open door; if it is closed or only a part of it is set up, the message for
/// that.
fn open_door_port(config: &GatewayConfig, policy: &Policy) -> Result<NonZeroU16, &'static str> {
    match door_state(config, policy) {
        DoorState::On(port, _) => Ok(port),
        DoorState::Off => Err(DOOR_OFF),
        DoorState::Partial => Err(DOOR_PARTIAL),
    }
}

/// `port`, if the door that listens on `open` can move there: it has to be another port, otherwise
/// the message.
fn other_port(open: NonZeroU16, port: NonZeroU16) -> Result<NonZeroU16, String> {
    if open == port {
        return Err(format!("the door already listens on port {port}"));
    }
    Ok(port)
}

#[cfg(test)]
#[path = "cli_door_tests.rs"]
mod tests;
