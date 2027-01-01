//! The grammar of the commands of `gateway` and their dispatch: a child module of `cli`, whose
//! private items it sees through `use super::*`.
//!
//! 1. [`parse_command`] (pure, total) turns `args` into a [`Command`]; the class of a form of a
//!    command is its TYPE.
//! 2. Every class with a home gets the check of the home (`cli_util.rs::VerifiedHome`), the classes
//!    that need the root file or the setup also the proof of that (`cli_util.rs::RootedHome`,
//!    `InitializedHome`).
//! 3. The command runs.

use super::*;
use crate::secret_store::RandomSource;

/// The ONE usage line for every error in the grammar of `policy`: `hash`, `confirm`, `show`,
/// `validate` and an unknown word print the same text.
const POLICY_USAGE: &str = "usage: gateway policy hash <file>|confirm [--hash <64 hex>] [--confirm]|show [--json]|validate [<file>]";

/// The usage line for `audit` without a known subcommand.
const AUDIT_USAGE: &str = "usage: gateway audit verify [--with-archives [--archive-dir <path>]]|fingerprint [--json]|rotate [--archive-dir <path>]|reanchor [--confirm]";

/// The ONE usage line for every error in the grammar of `door`.
const DOOR_USAGE: &str = "usage: gateway door on --port <1-65535> [--keep] [--confirm]|off [--confirm]|show|new-token [--keep] [--confirm]|token [--port <1024-65535>] [--keep]|move --port <1024-65535> [--confirm]|keep";

/// The usage line of `run`.
const RUN_USAGE: &str = "usage: gateway run <program> [<argument>...]";

/// The usage line of `bashrc`; it names every program of the list
/// (`cli_door_bashrc.rs::AiProgram`).
const BASHRC_USAGE: &str = "usage: gateway bashrc on claude|off|show";

/// The usage line of `wrapper`; only Claude Code knows a process wrapper.
const WRAPPER_USAGE: &str = "usage: gateway wrapper on claude|off|show";

/// The usage line of `vscode`.
const VSCODE_USAGE: &str = "usage: gateway vscode on|off|show";

/// The ONE usage line for every error in the grammar of `tunnel`.
const TUNNEL_USAGE: &str =
    "usage: gateway tunnel allow <host>:<port> [--confirm]|remove <host>:<port> [--confirm]|list";

/// The ONE usage line for every error in the grammar of `kill-switch`; `on` is last, so that
/// `--confirm` visibly belongs only to `off`.
const KILL_SWITCH_USAGE: &str = "usage: gateway kill-switch off [--confirm]|on";

/// The ONE usage line for every error in the grammar of `secret`.
const SECRET_USAGE: &str = "usage: gateway secret set <name>|delete <name>|list";

/// The usage line of `start`; only the build with the mock connector knows the switch.
#[cfg(feature = "mock-connector")]
const START_USAGE: &str = "usage: gateway start [--allow-mock]";
#[cfg(not(feature = "mock-connector"))]
const START_USAGE: &str = "usage: gateway start";

/// The usage line of `init`.
const INIT_USAGE: &str = "usage: gateway init";

/// The usage line of `home`.
const HOME_USAGE: &str = "usage: gateway home restrict";

/// The usage line of `passphrase`.
const PASSPHRASE_USAGE: &str = "usage: gateway passphrase change [--confirm]|recover [--confirm]";

/// The usage line of `recovery-key`.
const RECOVERY_KEY_USAGE: &str = "usage: gateway recovery-key propose|check|replace [--confirm]";

/// The usage line of `reset`.
const RESET_USAGE: &str = "usage: gateway reset [--confirm]";

/// A command that has nothing to do with the home.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum FreeCommand {
    Usage,
    Version,
    PolicyHash { file: Option<String> },
    PolicyValidateFile { file: String },
    RecoveryKeyPropose,
}

/// The options of `gateway start`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct StartOptions {
    #[cfg(feature = "mock-connector")]
    allow_mock: bool,
}

/// A command that sees to its home itself: `init` makes it (`cli_util.rs::prepare_init_home`),
/// `start` checks it first of all (`cli_boot.rs::boot_i1_state_dir_and_forensics`), and
/// `home restrict` checks it and mends its mode (`cli_home.rs::restrict_home`).
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum SelfGatedCommand {
    Init,
    Start(StartOptions),
    HomeRestrict,
}

/// `<name> [--confirm]` of `add` and `remove`. Whether the name is missing or breaks the rule for
/// names is for the command to say.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct ProviderArgs {
    name: Option<String>,
    confirm: bool,
}

/// A command without a key that runs only on a home that passed its check: [`run_key_free`] asks
/// for the proof. It asks for no proof of the setup:
/// - `stop` has to end a running daemon even if `config.toml` or the root file is missing, and
///   `kill-switch on` has to switch it even then.
/// - `list`, `door show`, `door token`, `door keep`, `tunnel list`, `run`, `bashrc on`,
///   `wrapper on`, `vscode on` and the queries of the policy refuse only an empty home.
/// - `bashrc off` and `bashrc show` read only `~/.bashrc`, `wrapper off` and `wrapper show` only
///   `~/.claude/settings.json`, `vscode off` and `vscode show` only the start file in the home and
///   `~/.config/Code/User/settings.json`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum KeyFreeCommand {
    Stop,
    Reload,
    Status,
    /// `kill-switch on`: through the running gateway; if none answers, with the passphrase, for
    /// which the root file is enough.
    KillSwitchOn,
    /// `policy show`; `json` is in one line (`--json`).
    PolicyShow {
        json: bool,
    },
    PolicyValidate,
    List,
    DoorShow,
    /// `door token`; `port` is the port of a move (`--port`), `keep` prepares the setting and does
    /// not show it (`--keep`).
    DoorToken {
        port: Option<crate::cli_provider::door::MovablePort>,
        keep: bool,
    },
    /// `door keep`: brings the stored setting in line with the door of the files.
    DoorKeep,
    TunnelList,
    /// `run <program> [<argument> ...]`: starts the program with the stored proxy setting.
    Run {
        program: String,
        args: Vec<String>,
    },
    /// `bashrc on <program>`: adds the line to `~/.bashrc`.
    BashrcOn(crate::cli_provider::door::AiProgram),
    /// `bashrc off`: removes the lines of this home from `~/.bashrc`.
    BashrcOff,
    /// `bashrc show`: names the lines of this home in `~/.bashrc`.
    BashrcShow,
    /// `wrapper on claude`: sets the process wrapper in `~/.claude/settings.json`.
    WrapperOn,
    /// `wrapper off`: removes the process wrapper of this home from `~/.claude/settings.json`.
    WrapperOff,
    /// `wrapper show`: names the state of the process wrapper.
    WrapperShow,
    /// `vscode on`: creates the start file and sets its path in
    /// `~/.config/Code/User/settings.json`.
    VscodeOn,
    /// `vscode off`: removes the process wrapper of this home from
    /// `~/.config/Code/User/settings.json`, and then the start file.
    VscodeOff,
    /// `vscode show`: names the state of the process wrapper for VS Code.
    VscodeShow,
}

/// A command for which the root file is enough: [`run_rooted`] asks for the proof that it is read.
/// `recovery-key check` opens only the hull for the recovery key. `reset` needs no `config.toml`:
/// as long as the root file is there, a second reset finishes one that was broken off.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum RootedCommand {
    RecoveryKeyCheck,
    Reset { confirm: bool },
}

/// A command with a key that runs only on a home that is set up: [`run_keyed`] asks for the proof.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum KeyedCommand {
    AuditVerify {
        with_archives: bool,
        archive_dir: Option<String>,
    },
    AuditFingerprint {
        json: bool,
    },
    AuditRotate {
        archive_dir: Option<String>,
    },
    AuditReanchor {
        confirm: bool,
    },
    /// `policy confirm`; `shown` is the hash that was shown for the file before (`--hash`): only
    /// that file is confirmed.
    PolicyConfirm {
        shown: Option<crate::policy::ShownPolicyHash>,
        confirm: bool,
    },
    KillSwitchOff {
        confirm: bool,
    },
    Add(ProviderArgs),
    Remove(ProviderArgs),
    Pin {
        name: String,
        mode: crate::cli_provider::PinMode,
    },
    DoorOn {
        port: std::num::NonZeroU16,
        keep: bool,
        confirm: bool,
    },
    DoorOff {
        confirm: bool,
    },
    DoorNewToken {
        keep: bool,
        confirm: bool,
    },
    /// `door move`: the port and the check value of the door without a daemon; the command reads
    /// the check value from stdin.
    DoorMove {
        port: crate::cli_provider::door::MovablePort,
        confirm: bool,
    },
    TunnelAllow {
        target: String,
        confirm: bool,
    },
    TunnelRemove {
        target: String,
        confirm: bool,
    },
    SecretSet {
        name: Option<String>,
    },
    SecretDelete {
        name: Option<String>,
    },
    SecretList,
    PassphraseChange {
        confirm: bool,
    },
    PassphraseRecover {
        confirm: bool,
    },
    RecoveryKeyReplace {
        confirm: bool,
    },
}

/// A parsed command. The CLASS is the type: every form of a command belongs to exactly one of the
/// five enums, and each of them is run by an exhaustive `match` without a catch-all. So a new form
/// cannot be added without deciding what it needs of home, root file and setup.
///
/// The types of this grammar have comparison and `Debug` only in a test build: the program matches
/// a command, it does not compare or print it.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum Command {
    Free(FreeCommand),
    SelfGated(SelfGatedCommand),
    KeyFree(KeyFreeCommand),
    Rooted(RootedCommand),
    Keyed(KeyedCommand),
}

/// Why `args` are no command.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum SyntaxError {
    /// The usage text of the command. ⛔ It never contains a raw argument: [`report_syntax_error`]
    /// prints it to stderr without a filter.
    Usage(String),
    /// The first word is no command.
    UnknownCommand(String),
}

fn usage_error(text: &str) -> SyntaxError {
    SyntaxError::Usage(text.to_string())
}

/// Turns `args` into a command. Pure and total: it reads only `args` and touches neither the home
/// nor stdin. Errors in the grammar arise HERE, so BEFORE the check of the home and before anything
/// has an effect, even a connect to the socket.
///
/// Help and version are the switches of the GNU convention, only as the single word; behind a
/// command they belong to its grammar.
///
/// ⛔ Every form takes exactly its words (as in I-39 (e)): one word too many or an unknown switch
/// gives the usage text. If it were ignored, the command would do something else than was typed.
/// Only behind `run <program>` everything belongs to the program ([`parse_run`]).
fn parse_command(args: &[String]) -> Result<Command, SyntaxError> {
    let [_, word, rest @ ..] = args else {
        return Ok(Command::Free(FreeCommand::Usage));
    };
    match word.as_str() {
        "--help" | "-h" => parse_without_args(
            rest,
            Command::Free(FreeCommand::Usage),
            "usage: gateway --help",
        ),
        "--version" | "-V" => parse_without_args(
            rest,
            Command::Free(FreeCommand::Version),
            "usage: gateway --version",
        ),
        "init" => parse_init(rest),
        "home" => parse_home(rest),
        "passphrase" => parse_passphrase(rest),
        "recovery-key" => parse_recovery_key(rest),
        "reset" => confirm_only(rest)
            .map(|confirm| Command::Rooted(RootedCommand::Reset { confirm }))
            .ok_or_else(|| usage_error(RESET_USAGE)),
        "start" => parse_start(rest)
            .map(|options| Command::SelfGated(SelfGatedCommand::Start(options)))
            .ok_or_else(|| usage_error(START_USAGE)),
        "stop" => parse_without_args(
            rest,
            Command::KeyFree(KeyFreeCommand::Stop),
            "usage: gateway stop",
        ),
        "reload" => parse_without_args(
            rest,
            Command::KeyFree(KeyFreeCommand::Reload),
            "usage: gateway reload",
        ),
        "status" => parse_without_args(
            rest,
            Command::KeyFree(KeyFreeCommand::Status),
            "usage: gateway status",
        ),
        "audit" => parse_audit(rest).map(Command::Keyed),
        "policy" => parse_policy(rest),
        "kill-switch" => parse_kill_switch(rest).ok_or_else(|| usage_error(KILL_SWITCH_USAGE)),
        "add" => parse_provider_args(rest)
            .map(|args| Command::Keyed(KeyedCommand::Add(args)))
            .ok_or_else(|| usage_error("usage: gateway add <provider> [--confirm]")),
        "remove" => parse_provider_args(rest)
            .map(|args| Command::Keyed(KeyedCommand::Remove(args)))
            .ok_or_else(|| usage_error("usage: gateway remove <provider> [--confirm]")),
        "list" => parse_without_args(
            rest,
            Command::KeyFree(KeyFreeCommand::List),
            "usage: gateway list",
        ),
        "pin" => parse_pin(rest),
        "door" => parse_door(rest).ok_or_else(|| usage_error(DOOR_USAGE)),
        "tunnel" => parse_tunnel(rest).ok_or_else(|| usage_error(TUNNEL_USAGE)),
        "run" => parse_run(rest),
        "bashrc" => parse_bashrc(rest).ok_or_else(|| usage_error(BASHRC_USAGE)),
        "wrapper" => parse_wrapper(rest).ok_or_else(|| usage_error(WRAPPER_USAGE)),
        "vscode" => parse_vscode(rest).ok_or_else(|| usage_error(VSCODE_USAGE)),
        "secret" => parse_secret(rest)
            .map(Command::Keyed)
            .ok_or_else(|| usage_error(SECRET_USAGE)),
        unknown => Err(SyntaxError::UnknownCommand(unknown.to_string())),
    }
}

/// `start` without an argument, in the build with the mock connector at most with `--allow-mock`;
/// anything else is `None`.
fn parse_start(rest: &[String]) -> Option<StartOptions> {
    match rest {
        [] => Some(StartOptions {
            #[cfg(feature = "mock-connector")]
            allow_mock: false,
        }),
        #[cfg(feature = "mock-connector")]
        [flag] if flag == "--allow-mock" => Some(StartOptions { allow_mock: true }),
        _ => None,
    }
}

/// A command of one word: one more gives the usage text.
fn parse_without_args(
    rest: &[String],
    command: Command,
    usage: &str,
) -> Result<Command, SyntaxError> {
    if rest.is_empty() {
        Ok(command)
    } else {
        Err(usage_error(usage))
    }
}

/// `init` takes no argument; with one it does not silently run as `init`.
fn parse_init(rest: &[String]) -> Result<Command, SyntaxError> {
    match rest {
        [] => Ok(Command::SelfGated(SelfGatedCommand::Init)),
        _ => Err(usage_error(INIT_USAGE)),
    }
}

/// `home restrict` takes exactly these two words.
fn parse_home(rest: &[String]) -> Result<Command, SyntaxError> {
    match rest {
        [sub] if sub == "restrict" => Ok(Command::SelfGated(SelfGatedCommand::HomeRestrict)),
        _ => Err(usage_error(HOME_USAGE)),
    }
}

/// `passphrase change` and `passphrase recover` need a home that is set up; each takes at most
/// `--confirm`.
fn parse_passphrase(rest: &[String]) -> Result<Command, SyntaxError> {
    match rest {
        [sub, tail @ ..] if sub == "change" => confirm_only(tail)
            .map(|confirm| Command::Keyed(KeyedCommand::PassphraseChange { confirm })),
        [sub, tail @ ..] if sub == "recover" => confirm_only(tail)
            .map(|confirm| Command::Keyed(KeyedCommand::PassphraseRecover { confirm })),
        _ => None,
    }
    .ok_or_else(|| usage_error(PASSPHRASE_USAGE))
}

/// `recovery-key propose` needs no home, `recovery-key check` the root file, `recovery-key replace`
/// a home that is set up. The first two take no argument, `replace` at most `--confirm`.
fn parse_recovery_key(rest: &[String]) -> Result<Command, SyntaxError> {
    match rest {
        [sub] if sub == "propose" => Some(Command::Free(FreeCommand::RecoveryKeyPropose)),
        [sub] if sub == "check" => Some(Command::Rooted(RootedCommand::RecoveryKeyCheck)),
        [sub, tail @ ..] if sub == "replace" => confirm_only(tail)
            .map(|confirm| Command::Keyed(KeyedCommand::RecoveryKeyReplace { confirm })),
        _ => None,
    }
    .ok_or_else(|| usage_error(RECOVERY_KEY_USAGE))
}

/// The rest of `add` and `remove`: the name, and behind it at most `--confirm`. A missing name is
/// for the command to judge; anything else is `None`.
fn parse_provider_args(rest: &[String]) -> Option<ProviderArgs> {
    let (name, confirm) = match rest {
        [] => (None, false),
        [name, tail @ ..] => (Some(name.clone()), confirm_only(tail)?),
    };
    Some(ProviderArgs { name, confirm })
}

/// `pin <provider> [--replace]`: the name, and behind it only `--replace`. `gateway pin` enters the
/// value it fetched only after the question at the terminal, and there is no flag that answers it.
/// A word that starts with `-` is a flag and no name (the rule for names never allows that); every
/// other form gives the usage text.
fn parse_pin(rest: &[String]) -> Result<Command, SyntaxError> {
    use crate::cli_provider::PinMode;
    let form = match rest {
        [name] if !name.starts_with('-') => Some((name, PinMode::Add)),
        [name, flag] if !name.starts_with('-') && flag == "--replace" => {
            Some((name, PinMode::Replace))
        }
        _ => None,
    };
    let (name, mode) =
        form.ok_or_else(|| usage_error("usage: gateway pin <provider> [--replace]"))?;
    Ok(Command::Keyed(KeyedCommand::Pin {
        name: name.clone(),
        mode,
    }))
}

fn parse_audit(rest: &[String]) -> Result<KeyedCommand, SyntaxError> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(usage_error(AUDIT_USAGE));
    };
    match sub.as_str() {
        // I-39 (e): a typing error ("--with-archive") must NOT silently check only the live chain,
        // or its verdict would look like one about all of it.
        "verify" => match tail {
            [] => Ok(KeyedCommand::AuditVerify {
                with_archives: false,
                archive_dir: None,
            }),
            [wa] if wa == "--with-archives" => Ok(KeyedCommand::AuditVerify {
                with_archives: true,
                archive_dir: None,
            }),
            [wa, ad, p] if wa == "--with-archives" && ad == "--archive-dir" => {
                Ok(KeyedCommand::AuditVerify {
                    with_archives: true,
                    archive_dir: Some(p.clone()),
                })
            }
            _ => Err(usage_error(
                "usage: gateway audit verify [--with-archives [--archive-dir <path>]]",
            )),
        },
        "fingerprint" => match tail {
            [] => Ok(KeyedCommand::AuditFingerprint { json: false }),
            [flag] if flag == "--json" => Ok(KeyedCommand::AuditFingerprint { json: true }),
            _ => Err(usage_error("usage: gateway audit fingerprint [--json]")),
        },
        // I-39: without `--archive-dir <path>` the default of `PLAN_SPEC` §0.M.5 counts; a typing
        // error must NOT silently archive there.
        "rotate" => match tail {
            [] => Ok(KeyedCommand::AuditRotate { archive_dir: None }),
            [flag, path] if flag == "--archive-dir" => Ok(KeyedCommand::AuditRotate {
                archive_dir: Some(path.clone()),
            }),
            _ => Err(usage_error(
                "usage: gateway audit rotate [--archive-dir <path>]",
            )),
        },
        "reanchor" => confirm_only(tail)
            .map(|confirm| KeyedCommand::AuditReanchor { confirm })
            .ok_or_else(|| usage_error("usage: gateway audit reanchor [--confirm]")),
        _ => Err(usage_error(AUDIT_USAGE)),
    }
}

/// `policy hash` and `policy validate <file>` read only the file that is named and need no home;
/// the other forms work on `<home>/policy.json`.
fn parse_policy(rest: &[String]) -> Result<Command, SyntaxError> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(usage_error(POLICY_USAGE));
    };
    match sub.as_str() {
        "hash" => at_most_one(tail)
            .map(|file| Command::Free(FreeCommand::PolicyHash { file }))
            .ok_or_else(|| usage_error(POLICY_USAGE)),
        "confirm" => parse_policy_confirm(tail)
            .map(Command::Keyed)
            .ok_or_else(|| usage_error(POLICY_USAGE)),
        "show" => match tail {
            [] => Ok(Command::KeyFree(KeyFreeCommand::PolicyShow { json: false })),
            [flag] if flag == "--json" => {
                Ok(Command::KeyFree(KeyFreeCommand::PolicyShow { json: true }))
            }
            _ => Err(usage_error(POLICY_USAGE)),
        },
        "validate" => match tail {
            [] => Ok(Command::KeyFree(KeyFreeCommand::PolicyValidate)),
            [file] => Ok(Command::Free(FreeCommand::PolicyValidateFile {
                file: file.clone(),
            })),
            _ => Err(usage_error(POLICY_USAGE)),
        },
        _ => Err(usage_error(POLICY_USAGE)),
    }
}

/// The rest of `policy confirm`: at most `--hash` with a hash in its form
/// (`policy.rs::ShownPolicyHash`), then at most `--confirm`; anything else is `None`.
fn parse_policy_confirm(tail: &[String]) -> Option<KeyedCommand> {
    let (shown, tail) = match tail {
        [flag, hash, tail @ ..] if flag == "--hash" => {
            let shown = crate::policy::ShownPolicyHash::parse(hash.clone())?;
            (Some(shown), tail)
        }
        tail => (None, tail),
    };
    Some(KeyedCommand::PolicyConfirm {
        shown,
        confirm: confirm_only(tail)?,
    })
}

/// `on` needs no key as long as a gateway answers, `off` a home that is set up. `None` is no form
/// of `kill-switch`.
fn parse_kill_switch(rest: &[String]) -> Option<Command> {
    match rest {
        [sub] if sub == "on" => Some(Command::KeyFree(KeyFreeCommand::KillSwitchOn)),
        [sub, tail @ ..] if sub == "off" => Some(Command::Keyed(KeyedCommand::KillSwitchOff {
            confirm: confirm_only(tail)?,
        })),
        _ => None,
    }
}

/// `None` is no form of `secret`. `set` never takes the value as a word: it would stand in the list
/// of processes and in the history of the shell.
fn parse_secret(rest: &[String]) -> Option<KeyedCommand> {
    match rest {
        [sub, tail @ ..] if sub == "set" => Some(KeyedCommand::SecretSet {
            name: at_most_one(tail)?,
        }),
        [sub, tail @ ..] if sub == "delete" => Some(KeyedCommand::SecretDelete {
            name: at_most_one(tail)?,
        }),
        [sub] if sub == "list" => Some(KeyedCommand::SecretList),
        _ => None,
    }
}

/// The forms of `door`; `None` is none of them.
/// - `on` takes `--port <N>`, then at most `--keep` and `--confirm`; `new-token` the same without
///   the port.
/// - `off` takes at most `--confirm`, `show` and `keep` nothing.
/// - `token` takes at most `--port <N>` and then `--keep`.
/// - `move` takes `--port <N>` and then at most `--confirm`.
///
/// A port has the form of the door (`policy_schema::decimal_port`); for `token` and `move` it also
/// has to be a port of a move ([`movable_port`]).
fn parse_door(rest: &[String]) -> Option<Command> {
    match rest {
        [sub] if sub == "show" => Some(Command::KeyFree(KeyFreeCommand::DoorShow)),
        [sub] if sub == "keep" => Some(Command::KeyFree(KeyFreeCommand::DoorKeep)),
        [sub, tail @ ..] if sub == "token" => {
            let (port, keep) = match tail {
                [flag, port, tail @ ..] if flag == "--port" => {
                    (Some(movable_port(port)?), keep_only(tail)?)
                }
                tail => (None, keep_only(tail)?),
            };
            Some(Command::KeyFree(KeyFreeCommand::DoorToken { port, keep }))
        }
        [sub, flag, port, tail @ ..] if sub == "on" && flag == "--port" => {
            let port = crate::policy_schema::decimal_port(port)?;
            let (keep, confirm) = keep_and_confirm(tail)?;
            Some(Command::Keyed(KeyedCommand::DoorOn {
                port,
                keep,
                confirm,
            }))
        }
        [sub, tail @ ..] if sub == "off" => Some(Command::Keyed(KeyedCommand::DoorOff {
            confirm: confirm_only(tail)?,
        })),
        [sub, tail @ ..] if sub == "new-token" => {
            let (keep, confirm) = keep_and_confirm(tail)?;
            Some(Command::Keyed(KeyedCommand::DoorNewToken { keep, confirm }))
        }
        [sub, flag, port, tail @ ..] if sub == "move" && flag == "--port" => {
            Some(Command::Keyed(KeyedCommand::DoorMove {
                port: movable_port(port)?,
                confirm: confirm_only(tail)?,
            }))
        }
        _ => None,
    }
}

/// `text` as the port of a move: in the form of the door (`policy_schema::decimal_port`) and from
/// 1024 to 65535 (`cli_door_plans.rs::MovablePort`); otherwise `None`.
fn movable_port(text: &str) -> Option<crate::cli_provider::door::MovablePort> {
    let port = crate::policy_schema::decimal_port(text)?;
    crate::cli_provider::door::MovablePort::parse(u64::from(port.get()))
}

/// The rest of a form with `--keep`: empty or exactly `--keep`; anything else is `None`.
fn keep_only(tail: &[String]) -> Option<bool> {
    match tail {
        [] => Some(false),
        [flag] if flag == "--keep" => Some(true),
        _ => None,
    }
}

/// The rest of a form with `--keep` and `--confirm`: each at most once, `--keep` first; anything
/// else is `None`.
fn keep_and_confirm(tail: &[String]) -> Option<(bool, bool)> {
    match tail {
        [flag, tail @ ..] if flag == "--keep" => Some((true, confirm_only(tail)?)),
        tail => Some((false, confirm_only(tail)?)),
    }
}

/// `run <program> [<argument> ...]`: everything behind the program belongs to it, unchanged, even
/// what looks like a switch of the gateway. Without a program there is the usage line.
fn parse_run(rest: &[String]) -> Result<Command, SyntaxError> {
    match rest {
        [program, args @ ..] => Ok(Command::KeyFree(KeyFreeCommand::Run {
            program: program.clone(),
            args: args.to_vec(),
        })),
        [] => Err(usage_error(RUN_USAGE)),
    }
}

/// `on` with exactly one program of the list, `off` and `show` without an argument. `None` is no
/// form of `bashrc`.
fn parse_bashrc(rest: &[String]) -> Option<Command> {
    let command = match rest {
        [sub, program] if sub == "on" => {
            KeyFreeCommand::BashrcOn(crate::cli_provider::door::AiProgram::from_command(program)?)
        }
        [sub] if sub == "off" => KeyFreeCommand::BashrcOff,
        [sub] if sub == "show" => KeyFreeCommand::BashrcShow,
        _ => return None,
    };
    Some(Command::KeyFree(command))
}

/// `on claude`, since only Claude Code knows a process wrapper; `off` and `show` without an
/// argument. `None` is no form of `wrapper`.
fn parse_wrapper(rest: &[String]) -> Option<Command> {
    use crate::cli_provider::door::AiProgram;
    let command = match rest {
        [sub, program]
            if sub == "on" && AiProgram::from_command(program) == Some(AiProgram::ClaudeCode) =>
        {
            KeyFreeCommand::WrapperOn
        }
        [sub] if sub == "off" => KeyFreeCommand::WrapperOff,
        [sub] if sub == "show" => KeyFreeCommand::WrapperShow,
        _ => return None,
    };
    Some(Command::KeyFree(command))
}

/// `on`, `off` and `show`, each without an argument. `None` is no form of `vscode`.
fn parse_vscode(rest: &[String]) -> Option<Command> {
    let command = match rest {
        [sub] if sub == "on" => KeyFreeCommand::VscodeOn,
        [sub] if sub == "off" => KeyFreeCommand::VscodeOff,
        [sub] if sub == "show" => KeyFreeCommand::VscodeShow,
        _ => return None,
    };
    Some(Command::KeyFree(command))
}

/// `list` without an argument, `allow` and `remove` with a target and then at most `--confirm`. The
/// target is for the command to judge. `None` is no form of `tunnel`.
fn parse_tunnel(rest: &[String]) -> Option<Command> {
    match rest {
        [sub] if sub == "list" => Some(Command::KeyFree(KeyFreeCommand::TunnelList)),
        [sub, target, tail @ ..] if sub == "allow" => {
            Some(Command::Keyed(KeyedCommand::TunnelAllow {
                target: target.clone(),
                confirm: confirm_only(tail)?,
            }))
        }
        [sub, target, tail @ ..] if sub == "remove" => {
            Some(Command::Keyed(KeyedCommand::TunnelRemove {
                target: target.clone(),
                confirm: confirm_only(tail)?,
            }))
        }
        _ => None,
    }
}

/// The rest of a form with `--confirm`: empty or exactly `--confirm`; anything else is `None`.
fn confirm_only(tail: &[String]) -> Option<bool> {
    match tail {
        [] => Some(false),
        [flag] if flag == "--confirm" => Some(true),
        _ => None,
    }
}

/// The rest of a form with one word: the word or none, and whether it may be missing is for the
/// command to judge; more than one is `None`.
fn at_most_one(tail: &[String]) -> Option<Option<String>> {
    match tail {
        [] => Some(None),
        [word] => Some(Some(word.clone())),
        _ => None,
    }
}

/// Parses `args` and runs the command.
/// - `home` is the home of the call or the reason why there is none; without one every class except
///   [`FreeCommand`] ends.
/// - `read_pass` and `read_line` are the sources of the passphrase and of the line with the
///   recovery key. Only `start` and `init` take the first and only `init` the second, since cells
///   run them inside the process and have no real stdin. The other commands read stdin themselves,
///   and cells run them as a program.
/// - `umask` is the one of the call (`boot.rs::CallerUmask`); only `gateway run` takes it.
/// - `user_home` is the `HOME` of the call (`cli_util.rs::UserHome`); only `bashrc`, `wrapper`,
///   `vscode` and `reset` take it.
///
/// The order is:
/// 1. The grammar ([`parse_command`]).
/// 2. The check of the home, for every class with a home.
/// 3. For [`RootedCommand`] and [`KeyedCommand`] the setup (`cli_util.rs::examine_initialization`)
///    and its proof.
/// 4. The command.
///
/// A fault ends with a diagnosis and a remedy before the command does anything: no file, no lock,
/// no question, no connect to the socket. `kill-switch on` asks the running gateway first and looks
/// at the setup only if none answers (`KeyFreeCommand::KillSwitchOn`).
pub(super) fn dispatch_with_io(
    args: &[String],
    home: Result<crate::cli_util::AbsolutePath<'_>, String>,
    read_pass: PassphraseReader,
    read_line: SecretLineReader,
    umask: crate::boot::CallerUmask,
    user_home: &crate::cli_util::UserHome,
) -> i32 {
    let command = match parse_command(args) {
        Ok(command) => command,
        Err(error) => return report_syntax_error(&error),
    };
    let dir = || home.map_err(|cause| report_no_home(&cause));
    let outcome = match command {
        Command::Free(command) => Ok(run_free(command)),
        Command::SelfGated(command) => {
            dir().map(|dir| run_self_gated(command, dir, read_pass, read_line))
        }
        Command::KeyFree(command) => dir()
            .and_then(check_home)
            .map(|home| run_key_free(command, &home, umask, user_home)),
        Command::Rooted(command) => dir()
            .and_then(|dir| refused_as(dir.as_path(), examine_home(dir)?.into_rooted()))
            .map(|home| run_rooted(command, &home, user_home)),
        Command::Keyed(command) => dir()
            .and_then(|dir| refused_as(dir.as_path(), examine_home(dir)?.into_initialized()))
            .map(|home| run_keyed(command, &home)),
    };
    outcome.unwrap_or_else(|code| code)
}

/// Reports why there is no home for this call, with the remedy; returns the exit code.
fn report_no_home(cause: &str) -> i32 {
    diag!("error: {}", crate::sanitize::sanitize_cli_echo(cause));
    diag!("hint:  set GATEWAY_HOME or --home to an absolute path");
    1
}

/// [`dispatch_with_io`] for cells inside the process: they start no program, so the umask has no
/// effect; `HOME` points to a place that does not exist.
#[cfg(test)]
pub(super) fn dispatch_with_passphrase(
    args: &[String],
    dir: crate::cli_util::AbsolutePath<'_>,
    read_pass: PassphraseReader,
    read_line: SecretLineReader,
) -> i32 {
    dispatch_with_io(
        args,
        Ok(dir),
        read_pass,
        read_line,
        crate::boot::CallerUmask::for_test(0o022),
        &crate::cli_util::UserHome::from_value(Some("/nonexistent".into())),
    )
}

/// The check of the home: the proof, or the exit code of a refusal that is reported.
fn check_home(
    dir: crate::cli_util::AbsolutePath<'_>,
) -> Result<crate::cli_util::VerifiedHome<'_>, i32> {
    crate::cli_util::VerifiedHome::check(dir, crate::cli_util::process_uid()).map_err(|fault| {
        crate::cli_util::report_home_fault(dir.as_path(), &fault);
        1
    })
}

/// The check of the home and what is set up in it, or the exit code of a refusal that is reported.
fn examine_home(
    dir: crate::cli_util::AbsolutePath<'_>,
) -> Result<crate::cli_util::Initialization<'_>, i32> {
    let home = check_home(dir)?;
    refused_as(
        dir.as_path(),
        crate::cli_util::examine_initialization(&home),
    )
}

/// Reports a fault of the setup with diagnosis and remedy and turns it into the exit code.
fn refused_as<T>(dir: &Path, verdict: Result<T, crate::cli_util::InitFault>) -> Result<T, i32> {
    verdict.map_err(|fault| {
        crate::cli_util::report_home_fault(dir, &fault);
        1
    })
}

fn report_syntax_error(error: &SyntaxError) -> i32 {
    match error {
        SyntaxError::Usage(text) => diag!("{text}"),
        SyntaxError::UnknownCommand(word) => {
            diag!(
                "error: unknown command '{}'",
                crate::sanitize::sanitize_cli_echo(word)
            );
            print_usage();
        }
    }
    1
}

/// This class gets no home: `policy hash` and `policy validate <file>` read only the file that the
/// call names, and `recovery-key propose` reads nothing.
fn run_free(command: FreeCommand) -> i32 {
    match command {
        FreeCommand::Usage => {
            print_usage();
            0
        }
        FreeCommand::Version => {
            out!("gateway v{VERSION}");
            0
        }
        FreeCommand::PolicyHash { file } => cmd_policy_hash(file.as_ref()),
        FreeCommand::PolicyValidateFile { file } => cmd_policy_validate(Path::new(&file)),
        FreeCommand::RecoveryKeyPropose => {
            crate::cli_init::cmd_recovery_key_propose(RandomSource::os())
        }
    }
}

fn run_self_gated(
    command: SelfGatedCommand,
    dir: crate::cli_util::AbsolutePath<'_>,
    read_pass: PassphraseReader,
    read_line: SecretLineReader,
) -> i32 {
    match command {
        SelfGatedCommand::Init => crate::cli_init::cmd_init(
            dir,
            read_pass,
            read_line,
            RandomSource::os(),
            crate::secret_store::stdin_is_terminal(),
        ),
        SelfGatedCommand::Start(options) => {
            #[cfg(feature = "mock-connector")]
            let code = cmd_start(dir, options.allow_mock, read_pass);
            #[cfg(not(feature = "mock-connector"))]
            let code = {
                // Taken apart in full: a field that this build has compiles only once it is handled
                // here.
                let StartOptions {} = options;
                cmd_start(dir, read_pass)
            };
            code
        }
        SelfGatedCommand::HomeRestrict => crate::cli_home::cmd_home_restrict(dir),
    }
}

/// The proof `home` is the ticket: nobody can call this without a home that passed its check. The
/// commands with [`refusal_if_not_initialized`] say on a home without `init` that it is not set up,
/// and not that a file cannot be read; on every other home they read what is there. Only the forms
/// of `bashrc`, `wrapper` and `vscode` take `user_home`; `wrapper on`, `wrapper show`, `vscode on`
/// and `vscode show` get the path of the program (`std::env::current_exe`).
fn run_key_free(
    command: KeyFreeCommand,
    home: &crate::cli_util::VerifiedHome<'_>,
    umask: crate::boot::CallerUmask,
    user_home: &crate::cli_util::UserHome,
) -> i32 {
    let dir = home.path();
    match command {
        KeyFreeCommand::Stop => crate::cli_provider::cmd_stop(home.absolute()),
        KeyFreeCommand::Reload => crate::cli_provider::cmd_reload(home.absolute()),
        KeyFreeCommand::Status => cmd_status(home),
        KeyFreeCommand::KillSwitchOn => crate::cli_kill_switch::cmd_kill_switch_on(home),
        KeyFreeCommand::PolicyShow { json } => {
            refusal_if_not_initialized(home).unwrap_or_else(|| cmd_policy_show(dir, json))
        }
        KeyFreeCommand::PolicyValidate => refusal_if_not_initialized(home)
            .unwrap_or_else(|| cmd_policy_validate(&dir.join(POLICY_FILE))),
        KeyFreeCommand::List => refusal_if_not_initialized(home)
            .unwrap_or_else(|| crate::cli_provider::cmd_list(home.absolute())),
        KeyFreeCommand::DoorShow => refusal_if_not_initialized(home)
            .unwrap_or_else(|| crate::cli_provider::door::cmd_door_show(dir)),
        KeyFreeCommand::DoorToken { port, keep } => refusal_if_not_initialized(home)
            .unwrap_or_else(|| {
                crate::cli_provider::door::cmd_door_token(dir, RandomSource::os(), port, keep)
            }),
        KeyFreeCommand::DoorKeep => refusal_if_not_initialized(home)
            .unwrap_or_else(|| crate::cli_provider::door::cmd_door_keep(dir)),
        KeyFreeCommand::TunnelList => refusal_if_not_initialized(home)
            .unwrap_or_else(|| crate::cli_provider::door::cmd_tunnel_list(dir)),
        KeyFreeCommand::Run { program, args } => {
            refusal_if_not_initialized(home).unwrap_or_else(|| {
                crate::cli_provider::door::cmd_run(home.absolute(), &program, &args, umask)
            })
        }
        KeyFreeCommand::BashrcOn(program) => refusal_if_not_initialized(home)
            .unwrap_or_else(|| crate::cli_provider::door::cmd_bashrc_on(dir, user_home, program)),
        KeyFreeCommand::BashrcOff => crate::cli_provider::door::cmd_bashrc_off(dir, user_home),
        KeyFreeCommand::BashrcShow => crate::cli_provider::door::cmd_bashrc_show(dir, user_home),
        KeyFreeCommand::WrapperOn => refusal_if_not_initialized(home).unwrap_or_else(|| {
            crate::cli_provider::door::cmd_wrapper_on(dir, user_home, std::env::current_exe)
        }),
        KeyFreeCommand::WrapperOff => crate::cli_provider::door::cmd_wrapper_off(dir, user_home),
        KeyFreeCommand::WrapperShow => {
            crate::cli_provider::door::cmd_wrapper_show(dir, user_home, std::env::current_exe)
        }
        KeyFreeCommand::VscodeOn => refusal_if_not_initialized(home).unwrap_or_else(|| {
            crate::cli_provider::door::cmd_vscode_on(dir, user_home, std::env::current_exe)
        }),
        KeyFreeCommand::VscodeOff => crate::cli_provider::door::cmd_vscode_off(dir, user_home),
        KeyFreeCommand::VscodeShow => {
            crate::cli_provider::door::cmd_vscode_show(dir, user_home, std::env::current_exe)
        }
    }
}

/// `Some(1)`, with the verdict reported, if the home has no entry or cannot be measured; otherwise
/// `None`, also for an incomplete home, whose files stay readable.
fn refusal_if_not_initialized(home: &crate::cli_util::VerifiedHome<'_>) -> Option<i32> {
    let fault = match crate::cli_util::examine_initialization(home) {
        Ok(found) if !found.is_empty() => return None,
        Ok(_) => crate::cli_util::InitFault::NotInitialized,
        Err(fault) => fault,
    };
    crate::cli_util::report_home_fault(home.path(), &fault);
    Some(1)
}

/// The proof that the root file is read is the ticket; only `reset` takes `user_home`.
fn run_rooted(
    command: RootedCommand,
    home: &crate::cli_util::RootedHome<'_>,
    user_home: &crate::cli_util::UserHome,
) -> i32 {
    match command {
        RootedCommand::RecoveryKeyCheck => {
            crate::cli_init::cmd_recovery_key_check(home, crate::secret_store::read_secret_line)
        }
        RootedCommand::Reset { confirm } => crate::cli_init::cmd_reset(
            home,
            crate::secret_store::stdin_is_terminal(),
            &crate::cli_init::ResetIo::system(),
            confirm,
            user_home,
        ),
    }
}

/// The proof that the home is set up is the ticket: a command with a key never runs on a home
/// without `init`.
fn run_keyed(command: KeyedCommand, home: &crate::cli_util::InitializedHome<'_>) -> i32 {
    match command {
        KeyedCommand::AuditVerify {
            with_archives,
            archive_dir,
        } => cmd_audit_verify(home, with_archives, archive_dir.as_ref()),
        KeyedCommand::AuditFingerprint { json } => cmd_audit_fingerprint(home, json),
        KeyedCommand::AuditRotate { archive_dir } => cmd_audit_rotate(home, archive_dir.as_ref()),
        KeyedCommand::AuditReanchor { confirm } => cmd_audit_reanchor(home, confirm),
        KeyedCommand::PolicyConfirm { shown, confirm } => {
            cmd_policy_confirm(home, shown.as_ref(), confirm)
        }
        KeyedCommand::KillSwitchOff { confirm } => {
            // Lifting the kill switch needs the consent of the operator.
            if operator_agrees(
                confirm,
                "kill-switch off",
                "Really deactivate kill-switch? [y/N] ",
                "kill-switch release aborted.",
            ) {
                crate::cli_kill_switch::cmd_kill_switch(home.rooted(), false)
            } else {
                1
            }
        }
        KeyedCommand::Add(ProviderArgs { name, confirm }) => {
            crate::cli_provider::cmd_add(home, name.as_ref(), confirm)
        }
        KeyedCommand::Remove(ProviderArgs { name, confirm }) => {
            crate::cli_provider::cmd_remove(home, name.as_ref(), confirm)
        }
        KeyedCommand::Pin { name, mode } => crate::cli_provider::cmd_pin(home, &name, mode),
        KeyedCommand::DoorOn {
            port,
            keep,
            confirm,
        } => crate::cli_provider::door::cmd_door_on(home, port, keep, confirm, RandomSource::os()),
        KeyedCommand::DoorOff { confirm } => crate::cli_provider::door::cmd_door_off(home, confirm),
        KeyedCommand::DoorNewToken { keep, confirm } => {
            crate::cli_provider::door::cmd_door_new_token(home, keep, confirm, RandomSource::os())
        }
        KeyedCommand::DoorMove { port, confirm } => {
            crate::cli_provider::door::cmd_door_move(home, port, confirm)
        }
        KeyedCommand::TunnelAllow { target, confirm } => {
            crate::cli_provider::door::cmd_tunnel_allow(home, &target, confirm)
        }
        KeyedCommand::TunnelRemove { target, confirm } => {
            crate::cli_provider::door::cmd_tunnel_remove(home, &target, confirm)
        }
        KeyedCommand::SecretSet { name } => crate::cli_secret::cmd_secret_set(
            home,
            name.as_ref(),
            crate::secret_store::read_passphrase_prompted,
            crate::secret_store::stdin_is_terminal(),
        ),
        KeyedCommand::SecretDelete { name } => crate::cli_secret::cmd_secret_delete(
            home,
            name.as_ref(),
            crate::secret_store::read_passphrase_prompted,
            crate::secret_store::stdin_is_terminal(),
        ),
        KeyedCommand::SecretList => crate::cli_secret::cmd_secret_list(
            home,
            crate::secret_store::read_passphrase_prompted,
            crate::secret_store::stdin_is_terminal(),
        ),
        KeyedCommand::PassphraseChange { confirm } => crate::cli_init::cmd_passphrase_change(
            home,
            crate::secret_store::read_passphrase_prompted,
            RandomSource::os(),
            crate::secret_store::stdin_is_terminal(),
            crate::persist::atomic_write,
            confirm,
        ),
        KeyedCommand::PassphraseRecover { confirm } => crate::cli_init::cmd_passphrase_recover(
            home,
            crate::secret_store::read_secret_line,
            crate::secret_store::read_passphrase_prompted,
            RandomSource::os(),
            crate::secret_store::stdin_is_terminal(),
            crate::persist::atomic_write,
            confirm,
        ),
        KeyedCommand::RecoveryKeyReplace { confirm } => crate::cli_init::cmd_recovery_key_replace(
            home,
            crate::secret_store::read_passphrase_prompted,
            crate::secret_store::read_secret_line,
            RandomSource::os(),
            crate::secret_store::stdin_is_terminal(),
            crate::persist::atomic_write,
            confirm,
        ),
    }
}

#[cfg(test)]
#[path = "cli_command_tests.rs"]
mod tests;
