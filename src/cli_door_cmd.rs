//! The steps of the six commands for the door and the targets that write: the plan, the consent,
//! then the write. A child module of `door`.

use super::*;

/// `gateway door on --port <N> [--keep] [--confirm]`. Without random bytes: exit 1 before the lock
/// and any file.
pub(crate) fn cmd_door_on(
    home: &crate::cli_util::InitializedHome<'_>,
    port: NonZeroU16,
    keep: bool,
    confirm: bool,
    random: RandomSource,
) -> i32 {
    let token = match DoorToken::generate(random) {
        Ok(token) => token,
        Err(msg) => {
            diag!("error: {msg}");
            return 1;
        }
    };
    let owner = operator_id();
    run_change(home, "gateway door on", confirm, |config, policy| {
        to_plan(plan_door_on(
            config,
            policy,
            port,
            &token,
            Delivery::of(keep),
            &owner,
        ))
    })
}

/// `gateway door off [--confirm]`.
pub(crate) fn cmd_door_off(home: &crate::cli_util::InitializedHome<'_>, confirm: bool) -> i32 {
    run_change(home, "gateway door off", confirm, |config, policy| {
        plan_door_off(config, policy).map_err(DoorRejected::into_message)
    })
}

/// `gateway door new-token [--keep] [--confirm]`. Without random bytes: exit 1 before the lock and
/// any file.
pub(crate) fn cmd_door_new_token(
    home: &crate::cli_util::InitializedHome<'_>,
    keep: bool,
    confirm: bool,
    random: RandomSource,
) -> i32 {
    let token = match DoorToken::generate(random) {
        Ok(token) => token,
        Err(msg) => {
            diag!("error: {msg}");
            return 1;
        }
    };
    run_change(home, "gateway door new-token", confirm, |config, policy| {
        to_plan(plan_door_new_token(
            config,
            policy,
            NewToken::Generated(&token, Delivery::of(keep)),
        ))
    })
}

/// `gateway door move --port <N> [--confirm]`: after the lock it reads the check value as a line of
/// stdin ([`read_check_value`]), and the passphrase after that.
pub(crate) fn cmd_door_move(
    home: &crate::cli_util::InitializedHome<'_>,
    port: MovablePort,
    confirm: bool,
) -> i32 {
    run_change(home, "gateway door move", confirm, |config, policy| {
        let check = read_check_value()?;
        plan_door_move_by_operator(config, policy, port, check).map_err(DoorRejected::into_message)
    })
}

/// The check value of a new token as a line of stdin, at a terminal with a prompt and without echo,
/// in a pipe silently (`secret_store::read_secret_line`), so no value of the door is in the
/// arguments of a process.
fn read_check_value() -> Result<CheckValue, String> {
    let line = crate::secret_store::read_secret_line("Check value of the new token: ")
        .map_err(|e| e.to_string())?;
    std::str::from_utf8(&line)
        .ok()
        .and_then(CheckValue::parse)
        .ok_or_else(|| CHECK_VALUE_RULE.to_string())
}

/// `gateway tunnel allow <host>:<port> [--confirm]`.
pub(crate) fn cmd_tunnel_allow(
    home: &crate::cli_util::InitializedHome<'_>,
    target: &str,
    confirm: bool,
) -> i32 {
    run_change(home, "gateway tunnel allow", confirm, |config, policy| {
        to_plan(plan_tunnel_allow(config, policy, &target_of(target)?))
    })
}

/// `gateway tunnel remove <host>:<port> [--confirm]`.
pub(crate) fn cmd_tunnel_remove(
    home: &crate::cli_util::InitializedHome<'_>,
    target: &str,
    confirm: bool,
) -> i32 {
    run_change(home, "gateway tunnel remove", confirm, |config, policy| {
        to_plan(plan_tunnel_remove(config, policy, &target_of(target)?))
    })
}

/// A plan with a change for [`run_change`]; a refusal becomes its message.
fn to_plan(planned: Result<Planned, DoorRejected>) -> Result<Plan, String> {
    planned
        .map(|planned| Plan::Change(Box::new(planned)))
        .map_err(DoorRejected::into_message)
}

/// The steps of the six commands that write: a terminal or `--confirm`, the lock, config and policy
/// from ONE read, the plan, the consent, then the write. If the plan has nothing to change,
/// [`report_nothing`] says so. Returns the exit code.
fn run_change(
    home: &crate::cli_util::InitializedHome<'_>,
    command: &str,
    confirm: bool,
    plan: impl FnOnce(&GatewayConfig, &Policy) -> Result<Plan, String>,
) -> i32 {
    change(home, command, confirm, plan).unwrap_or_else(|code| code)
}

/// The steps of [`run_change`]; `Err` is the exit code of a failure that is reported. If the plan
/// fails and the rules are for another account, the way out follows the reason.
fn change(
    home: &crate::cli_util::InitializedHome<'_>,
    command: &str,
    confirm: bool,
    plan: impl FnOnce(&GatewayConfig, &Policy) -> Result<Plan, String>,
) -> Result<i32, i32> {
    let is_tty = terminal_or_confirm(command, confirm)?;
    let lock = take_gateway_lock(home.path())?;
    let (config, policy_json, policy) = load_files(home.path())?;
    let refused = |e: String| {
        let code = report_error(&e);
        if let Some(remedy) = crate::cli::other_account_remedy(&policy, &operator_id()) {
            diag!("hint:  {remedy}");
        }
        code
    };
    let planned = match plan(&config, &policy).map_err(refused)? {
        Plan::Change(planned) => planned,
        Plan::Nothing(message) => return Ok(report_nothing(home, &policy_json, is_tty, message)),
    };
    let daemon_running = crate::cli_util::is_daemon_running(home.absolute());
    if !approve(&planned, confirm, daemon_running) {
        diag!("aborted.");
        return Err(1);
    }
    let written = write_planned(home, &lock, &policy_json, &planned, is_tty)?;
    Ok(report_done(home.path(), &planned, &written))
}

/// Reports that there is nothing to change, but only after the passphrase and the proof of the
/// state that was read (`unlock_provider_change`); returns the exit code.
fn report_nothing(
    home: &crate::cli_util::InitializedHome<'_>,
    policy_json: &str,
    is_tty: bool,
    message: &str,
) -> i32 {
    let audit_path = home.path().join(crate::cli_util::AUDIT_FILE);
    match unlock_provider_change(home.rooted(), policy_json, &audit_path, is_tty) {
        Ok(_) => {
            diag!("{message}");
            0
        }
        Err(code) => code,
    }
}

/// Shows the plan and that a running daemon will be stopped, and gets the consent: with `--confirm`
/// it prints a line, otherwise it asks. If the plan switches the policy to online, that comes
/// first.
fn approve(planned: &Planned, confirm: bool, daemon_running: bool) -> bool {
    for line in &planned.summary {
        diag!("{line}");
    }
    report_stop_ahead(daemon_running);
    let online = !planned.switches_online || agree_online(confirm);
    online && agree(confirm, &planned.question, &planned.confirmed)
}

/// The passphrase and the proof of the state that was read (`unlock_provider_change`), then the
/// write ([`door_change_write`]) after the daemon is stopped (`write_with_daemon_stopped`); `Err`
/// is the exit code of a failure that is reported.
fn write_planned(
    home: &crate::cli_util::InitializedHome<'_>,
    lock: &GatewayLock,
    policy_json: &str,
    planned: &Planned,
    is_tty: bool,
) -> Result<Written, i32> {
    let dir = home.path();
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let UnlockedChange { reload, source, .. } =
        unlock_provider_change(home.rooted(), policy_json, &audit_path, is_tty)?;
    let subject_id = operator_id();
    write_with_daemon_stopped(home, lock, &reload, |audit, stopped| {
        door_change_write(
            dir,
            planned,
            source.with_chain(audit),
            AnchorWriter::operator(&subject_id, stopped),
            file_persist(&audit_path),
        )
    })
}

/// Reports what was done: the lines of the plan, then the proxy setting, shown exactly once (stdout
/// has only its two lines) or stored, with what that means for the stored one, and how to start the
/// gateway. Exit 1 if saving the anchor or the step for the stored setting did not finish.
fn report_done(dir: &Path, planned: &Planned, written: &Written) -> i32 {
    for line in &planned.done {
        diag!("{line}");
    }
    let setting_done = match &planned.setting {
        SettingStep::Untouched => true,
        SettingStep::Shown(setting) => {
            show_proxy_setting(setting);
            diag!("token lost: gateway door new-token");
            drop_stored_settings(dir)
        }
        SettingStep::Stored(setting) => {
            store_setting(dir, setting) && drop_setting(dir, PREPARED_SETTING_FILE)
        }
        SettingStep::Dropped => drop_stored_settings(dir),
    };
    report_way_to_start(written.daemon_was_running);
    i32::from(!written.complete || !setting_done)
}
