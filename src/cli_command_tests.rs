//! The tests of the grammar of the commands, included via `#[path]` in `cli_command.rs`
//! (`mod tests`; `super::` = `cli::command`). They are pure: [`parse_command`] reads only `args`,
//! no home, no process and no input. That the program checks the home before every class with a
//! home, and the setup before the classes that need it, is for `cli_home_gate_tests.rs`.

use super::*;
use crate::cli::test_helpers::{args, HOMED_FORMS};

/// `gateway` and the words of a form.
fn argv(form: &[&str]) -> Vec<String> {
    let mut words = vec!["gateway"];
    words.extend_from_slice(form);
    args(&words)
}

fn usage(text: &str) -> Result<Command, SyntaxError> {
    Err(SyntaxError::Usage(text.to_string()))
}

fn key_free(command: KeyFreeCommand) -> Result<Command, SyntaxError> {
    Ok(Command::KeyFree(command))
}

fn keyed(command: KeyedCommand) -> Result<Command, SyntaxError> {
    Ok(Command::Keyed(command))
}

fn provider_args(name: Option<&str>, confirm: bool) -> ProviderArgs {
    ProviderArgs {
        name: name.map(str::to_string),
        confirm,
    }
}

fn passphrase_change(confirm: bool) -> KeyedCommand {
    KeyedCommand::PassphraseChange { confirm }
}

fn start_options(allow_mock: bool) -> StartOptions {
    #[cfg(feature = "mock-connector")]
    {
        StartOptions { allow_mock }
    }
    #[cfg(not(feature = "mock-connector"))]
    {
        let _ = allow_mock;
        StartOptions {}
    }
}

/// The class of a form with a home.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum HomedClass {
    KeyFree,
    Rooted,
    Keyed,
}

/// The class for each row of [`HOMED_FORMS`], as a literal: which form needs the key is a decision
/// and does not follow from the parser.
const HOMED_CLASSES: [HomedClass; 44] = [
    HomedClass::KeyFree, // stop
    HomedClass::KeyFree, // reload
    HomedClass::KeyFree, // status
    HomedClass::Keyed,   // audit verify
    HomedClass::Keyed,   // audit fingerprint
    HomedClass::Keyed,   // audit rotate
    HomedClass::Keyed,   // audit reanchor
    HomedClass::Keyed,   // policy confirm
    HomedClass::KeyFree, // policy show
    HomedClass::KeyFree, // policy validate
    HomedClass::KeyFree, // kill-switch on
    HomedClass::Keyed,   // kill-switch off
    HomedClass::Keyed,   // add
    HomedClass::Keyed,   // remove
    HomedClass::KeyFree, // list
    HomedClass::Keyed,   // pin
    HomedClass::Keyed,   // secret set
    HomedClass::Keyed,   // secret delete
    HomedClass::Keyed,   // secret list
    HomedClass::Keyed,   // door on
    HomedClass::Keyed,   // door off
    HomedClass::KeyFree, // door show
    HomedClass::Keyed,   // door new-token
    HomedClass::Keyed,   // tunnel allow
    HomedClass::Keyed,   // tunnel remove
    HomedClass::KeyFree, // tunnel list
    HomedClass::KeyFree, // door token
    HomedClass::Keyed,   // passphrase change
    HomedClass::Keyed,   // passphrase recover
    HomedClass::Rooted,  // recovery-key check
    HomedClass::Keyed,   // recovery-key replace
    HomedClass::Rooted,  // reset
    HomedClass::KeyFree, // door keep
    HomedClass::KeyFree, // run
    HomedClass::KeyFree, // bashrc on
    HomedClass::KeyFree, // bashrc off
    HomedClass::KeyFree, // bashrc show
    HomedClass::Keyed,   // door move
    HomedClass::KeyFree, // wrapper on
    HomedClass::KeyFree, // wrapper off
    HomedClass::KeyFree, // wrapper show
    HomedClass::KeyFree, // vscode on
    HomedClass::KeyFree, // vscode off
    HomedClass::KeyFree, // vscode show
];

/// The class and the row of a variant in [`HOMED_FORMS`]; `None` for the classes without a home. It
/// is exhaustive and has no catch-all, so a new variant compiles only once it has a row here.
fn homed_row(command: &Command) -> Option<(HomedClass, usize)> {
    match command {
        Command::Free(_) | Command::SelfGated(_) => None,
        Command::KeyFree(command) => Some((
            HomedClass::KeyFree,
            match command {
                KeyFreeCommand::Stop => 0,
                KeyFreeCommand::Reload => 1,
                KeyFreeCommand::Status => 2,
                KeyFreeCommand::KillSwitchOn => 10,
                KeyFreeCommand::PolicyShow { .. } => 8,
                KeyFreeCommand::PolicyValidate => 9,
                KeyFreeCommand::List => 14,
                KeyFreeCommand::DoorShow => 21,
                KeyFreeCommand::TunnelList => 25,
                KeyFreeCommand::DoorToken { .. } => 26,
                KeyFreeCommand::DoorKeep => 32,
                KeyFreeCommand::Run { .. } => 33,
                KeyFreeCommand::BashrcOn(_) => 34,
                KeyFreeCommand::BashrcOff => 35,
                KeyFreeCommand::BashrcShow => 36,
                KeyFreeCommand::WrapperOn => 38,
                KeyFreeCommand::WrapperOff => 39,
                KeyFreeCommand::WrapperShow => 40,
                KeyFreeCommand::VscodeOn => 41,
                KeyFreeCommand::VscodeOff => 42,
                KeyFreeCommand::VscodeShow => 43,
            },
        )),
        Command::Rooted(command) => Some((
            HomedClass::Rooted,
            match command {
                RootedCommand::RecoveryKeyCheck => 29,
                RootedCommand::Reset { .. } => 31,
            },
        )),
        Command::Keyed(command) => Some((
            HomedClass::Keyed,
            match command {
                KeyedCommand::AuditVerify { .. } => 3,
                KeyedCommand::AuditFingerprint { .. } => 4,
                KeyedCommand::AuditRotate { .. } => 5,
                KeyedCommand::AuditReanchor { .. } => 6,
                KeyedCommand::PolicyConfirm { .. } => 7,
                KeyedCommand::KillSwitchOff { .. } => 11,
                KeyedCommand::Add(_) => 12,
                KeyedCommand::Remove(_) => 13,
                KeyedCommand::Pin { .. } => 15,
                KeyedCommand::DoorOn { .. } => 19,
                KeyedCommand::DoorOff { .. } => 20,
                KeyedCommand::DoorNewToken { .. } => 22,
                KeyedCommand::DoorMove { .. } => 37,
                KeyedCommand::TunnelAllow { .. } => 23,
                KeyedCommand::TunnelRemove { .. } => 24,
                KeyedCommand::SecretSet { .. } => 16,
                KeyedCommand::SecretDelete { .. } => 17,
                KeyedCommand::SecretList => 18,
                KeyedCommand::PassphraseChange { .. } => 27,
                KeyedCommand::PassphraseRecover { .. } => 28,
                KeyedCommand::RecoveryKeyReplace { .. } => 30,
            },
        )),
    }
}

/// Every row of [`HOMED_FORMS`] belongs to the class of its row in [`HOMED_CLASSES`] and gives
/// EXACTLY its variant: no two rows give the same one, and no variant is without a row.
#[test]
fn every_homed_form_parses_into_the_class_and_variant_of_its_row() {
    for (row, form) in HOMED_FORMS.iter().enumerate() {
        match parse_command(&argv(form)) {
            Ok(command) => assert_eq!(
                homed_row(&command),
                Some((HOMED_CLASSES[row], row)),
                "{form:?} must parse into the class and variant of its row"
            ),
            Err(error) => panic!("{form:?} must parse, got {error:?}"),
        }
    }
}

/// The class depends on the form and not on the first word: `policy hash` needs no home,
/// `policy validate` only without a file; `kill-switch on` needs no key, `kill-switch off` the
/// setup.
#[test]
fn the_class_follows_the_form_not_the_first_word() {
    let cases: Vec<(&[&str], Result<Command, SyntaxError>)> = vec![
        (&[], Ok(Command::Free(FreeCommand::Usage))),
        (&["--help"], Ok(Command::Free(FreeCommand::Usage))),
        (&["-h"], Ok(Command::Free(FreeCommand::Usage))),
        (&["--version"], Ok(Command::Free(FreeCommand::Version))),
        (&["-V"], Ok(Command::Free(FreeCommand::Version))),
        (&["--help", "door"], usage("usage: gateway --help")),
        (&["-V", "now"], usage("usage: gateway --version")),
        (
            &["run", "--version"],
            key_free(KeyFreeCommand::Run {
                program: "--version".to_string(),
                args: Vec::new(),
            }),
        ),
        (
            &["policy", "hash", "p.json"],
            Ok(Command::Free(FreeCommand::PolicyHash {
                file: Some("p.json".to_string()),
            })),
        ),
        (
            &["policy", "hash"],
            Ok(Command::Free(FreeCommand::PolicyHash { file: None })),
        ),
        (
            &["policy", "validate", "p.json"],
            Ok(Command::Free(FreeCommand::PolicyValidateFile {
                file: "p.json".to_string(),
            })),
        ),
        (
            &["policy", "validate"],
            key_free(KeyFreeCommand::PolicyValidate),
        ),
        (
            &["kill-switch", "on"],
            key_free(KeyFreeCommand::KillSwitchOn),
        ),
        (
            &["kill-switch", "off"],
            keyed(KeyedCommand::KillSwitchOff { confirm: false }),
        ),
        (&["init"], Ok(Command::SelfGated(SelfGatedCommand::Init))),
        (
            &["home", "restrict"],
            Ok(Command::SelfGated(SelfGatedCommand::HomeRestrict)),
        ),
        (&["home"], usage("usage: gateway home restrict")),
        (&["home", "open"], usage("usage: gateway home restrict")),
        (
            &["home", "restrict", "now"],
            usage("usage: gateway home restrict"),
        ),
        (&["passphrase", "change"], keyed(passphrase_change(false))),
        (
            &["start"],
            Ok(Command::SelfGated(SelfGatedCommand::Start(start_options(
                false,
            )))),
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), expected, "{form:?}");
    }
}

/// `start` stands alone or, in the build with the mock connector, with exactly one `--allow-mock`;
/// anything else gives the usage text. The build without the mock connector does not know the
/// switch.
/// Fixture trap: the expected values are literals here, one for each build.
#[test]
fn start_takes_its_switch_alone_and_only_in_the_build_that_knows_it() {
    #[cfg(feature = "mock-connector")]
    const START_USAGE: &str = "usage: gateway start [--allow-mock]";
    #[cfg(not(feature = "mock-connector"))]
    const START_USAGE: &str = "usage: gateway start";

    let with_the_switch = parse_command(&argv(&["start", "--allow-mock"]));
    #[cfg(feature = "mock-connector")]
    assert_eq!(
        with_the_switch,
        Ok(Command::SelfGated(SelfGatedCommand::Start(start_options(
            true
        ))))
    );
    #[cfg(not(feature = "mock-connector"))]
    assert_eq!(with_the_switch, usage(START_USAGE));

    for form in [
        &["start", "now"][..],
        &["start", "anything", "--allow-mock"],
        &["start", "--allow-mock", "now"],
        &["start", "--allow-mock", "--allow-mock"],
        &["start", "--allow-root"],
    ] {
        assert_eq!(parse_command(&argv(form)), usage(START_USAGE), "{form:?}");
    }
}

/// The arguments of a form arrive unchanged in its variant; a missing name stays `None`, and
/// whether it may be missing is for the command to judge.
/// Fixture trap: ` Anthropic ` has white space and capital letters, which shows whether the parser
/// cleans the name; `my-provider` has a `-` inside, which shows whether more than a `-` at the
/// start is refused.
#[test]
fn homed_forms_carry_their_arguments() {
    let cases: Vec<(&[&str], KeyedCommand)> = vec![
        (
            &["audit", "verify"],
            KeyedCommand::AuditVerify {
                with_archives: false,
                archive_dir: None,
            },
        ),
        (
            &["audit", "verify", "--with-archives"],
            KeyedCommand::AuditVerify {
                with_archives: true,
                archive_dir: None,
            },
        ),
        (
            &["audit", "verify", "--with-archives", "--archive-dir", "/a"],
            KeyedCommand::AuditVerify {
                with_archives: true,
                archive_dir: Some("/a".to_string()),
            },
        ),
        (
            &["audit", "fingerprint"],
            KeyedCommand::AuditFingerprint { json: false },
        ),
        (
            &["audit", "fingerprint", "--json"],
            KeyedCommand::AuditFingerprint { json: true },
        ),
        (
            &["audit", "rotate"],
            KeyedCommand::AuditRotate { archive_dir: None },
        ),
        (
            &["audit", "rotate", "--archive-dir", "/a"],
            KeyedCommand::AuditRotate {
                archive_dir: Some("/a".to_string()),
            },
        ),
        (
            &["audit", "reanchor"],
            KeyedCommand::AuditReanchor { confirm: false },
        ),
        (
            &["audit", "reanchor", "--confirm"],
            KeyedCommand::AuditReanchor { confirm: true },
        ),
        (
            &["kill-switch", "off"],
            KeyedCommand::KillSwitchOff { confirm: false },
        ),
        (
            &["kill-switch", "off", "--confirm"],
            KeyedCommand::KillSwitchOff { confirm: true },
        ),
        (&["add"], KeyedCommand::Add(provider_args(None, false))),
        (
            &["add", "anthropic"],
            KeyedCommand::Add(provider_args(Some("anthropic"), false)),
        ),
        (
            &["add", "anthropic", "--confirm"],
            KeyedCommand::Add(provider_args(Some("anthropic"), true)),
        ),
        (
            &["remove", "anthropic", "--confirm"],
            KeyedCommand::Remove(provider_args(Some("anthropic"), true)),
        ),
        (
            &["pin", "anthropic"],
            KeyedCommand::Pin {
                name: "anthropic".to_string(),
                mode: crate::cli_provider::PinMode::Add,
            },
        ),
        (
            &["pin", " Anthropic "],
            KeyedCommand::Pin {
                name: " Anthropic ".to_string(),
                mode: crate::cli_provider::PinMode::Add,
            },
        ),
        (
            &["pin", "my-provider"],
            KeyedCommand::Pin {
                name: "my-provider".to_string(),
                mode: crate::cli_provider::PinMode::Add,
            },
        ),
        (
            &["pin", "anthropic", "--replace"],
            KeyedCommand::Pin {
                name: "anthropic".to_string(),
                mode: crate::cli_provider::PinMode::Replace,
            },
        ),
        (&["secret", "set"], KeyedCommand::SecretSet { name: None }),
        (
            &["secret", "set", "k"],
            KeyedCommand::SecretSet {
                name: Some("k".to_string()),
            },
        ),
        (
            &["secret", "delete"],
            KeyedCommand::SecretDelete { name: None },
        ),
        (
            &["secret", "delete", "k"],
            KeyedCommand::SecretDelete {
                name: Some("k".to_string()),
            },
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), keyed(expected), "{form:?}");
    }
}

/// `policy show` takes at most `--json`, `policy confirm` at most one `--hash` with 64 hex
/// characters and then at most one `--confirm`; anything else gives the usage text of `policy`. The
/// hash arrives unchanged, also in capital letters.
///
/// Fixture trap: the expected values are literals here; the wrong ones miss the form by one place
/// each (63 and 65 characters, one `g`).
#[test]
fn policy_show_and_confirm_are_strict_in_their_words_and_their_order() {
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const UPPER: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const SHORT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde";
    const LONG: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
    const NO_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg";
    const POLICY_USAGE: &str = "usage: gateway policy hash <file>|confirm [--hash <64 hex>] [--confirm]|show [--json]|validate [<file>]";
    let confirm = |shown: Option<&str>, confirm| {
        keyed(KeyedCommand::PolicyConfirm {
            shown: shown.map(|hash| {
                crate::policy::ShownPolicyHash::parse(hash.to_string())
                    .expect("fixture: a hash in its form")
            }),
            confirm,
        })
    };
    let cases: Vec<(&[&str], Result<Command, SyntaxError>)> = vec![
        (
            &["policy", "show"],
            key_free(KeyFreeCommand::PolicyShow { json: false }),
        ),
        (
            &["policy", "show", "--json"],
            key_free(KeyFreeCommand::PolicyShow { json: true }),
        ),
        (&["policy", "confirm"], confirm(None, false)),
        (&["policy", "confirm", "--confirm"], confirm(None, true)),
        (
            &["policy", "confirm", "--hash", HASH],
            confirm(Some(HASH), false),
        ),
        (
            &["policy", "confirm", "--hash", HASH, "--confirm"],
            confirm(Some(HASH), true),
        ),
        (
            &["policy", "confirm", "--hash", UPPER, "--confirm"],
            confirm(Some(UPPER), true),
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), expected, "{form:?}");
    }

    let violations: [&[&str]; 14] = [
        &["policy", "show", "--jsn"],
        &["policy", "show", "--json", "--json"],
        &["policy", "show", "--json", "now"],
        &["policy", "confirm", "--hash"],
        &["policy", "confirm", "--hash", "--confirm"],
        &["policy", "confirm", "--hash", ""],
        &["policy", "confirm", "--hash", SHORT, "--confirm"],
        &["policy", "confirm", "--hash", LONG, "--confirm"],
        &["policy", "confirm", "--hash", NO_HEX, "--confirm"],
        &["policy", "confirm", "--confirm", "--hash", HASH],
        &["policy", "confirm", "--hash", HASH, "--hash", HASH],
        &["policy", "confirm", "--hash", HASH, "--confirm", "now"],
        &["policy", "confirm", "--hash", HASH, "now"],
        &["policy", "confirm", HASH],
    ];
    for form in violations {
        assert_eq!(parse_command(&argv(form)), usage(POLICY_USAGE), "{form:?}");
    }
}

/// A broken grammar gives NO command but the usage text of the command, so the dispatch reaches
/// neither the check of the home nor an effect.
///
/// Fixture trap: the expected values are literals here. Taken from the constants of the module they
/// would compare the parser with itself.
#[test]
fn grammar_errors_carry_the_usage_of_the_violated_command() {
    const AUDIT_USAGE: &str = "usage: gateway audit verify [--with-archives [--archive-dir <path>]]|fingerprint [--json]|rotate [--archive-dir <path>]|reanchor [--confirm]";
    const POLICY_USAGE: &str = "usage: gateway policy hash <file>|confirm [--hash <64 hex>] [--confirm]|show [--json]|validate [<file>]";
    const VERIFY_USAGE: &str =
        "usage: gateway audit verify [--with-archives [--archive-dir <path>]]";
    const KILL_SWITCH_USAGE: &str = "usage: gateway kill-switch off [--confirm]|on";
    const SECRET_USAGE: &str = "usage: gateway secret set <name>|delete <name>|list";
    const INIT_USAGE: &str = "usage: gateway init";
    const PASSPHRASE_USAGE: &str =
        "usage: gateway passphrase change [--confirm]|recover [--confirm]";
    const RESET_USAGE: &str = "usage: gateway reset [--confirm]";
    let cases: Vec<(&[&str], &str)> = vec![
        (&["reset", "--force"], RESET_USAGE),
        (&["reset", "--confirm", "now"], RESET_USAGE),
        (&["stop", "now"], "usage: gateway stop"),
        (&["reload", "now"], "usage: gateway reload"),
        (&["audit"], AUDIT_USAGE),
        (&["audit", "bogus"], AUDIT_USAGE),
        (&["audit", "verify", "--with-archive"], VERIFY_USAGE),
        (
            &["audit", "verify", "--with-archives", "--archive-dir"],
            VERIFY_USAGE,
        ),
        (&["audit", "verify", "--archive-dir", "/a"], VERIFY_USAGE),
        (
            &["audit", "rotate", "--archive-dir"],
            "usage: gateway audit rotate [--archive-dir <path>]",
        ),
        (&["policy"], POLICY_USAGE),
        (&["policy", "bogus"], POLICY_USAGE),
        (&["policy", "show", "now"], POLICY_USAGE),
        (&["policy", "validate", "a.json", "b.json"], POLICY_USAGE),
        (&["kill-switch"], KILL_SWITCH_USAGE),
        (&["kill-switch", "bogus"], KILL_SWITCH_USAGE),
        (&["secret"], SECRET_USAGE),
        (&["secret", "bogus"], SECRET_USAGE),
        (&["init", "now"], INIT_USAGE),
        (&["init", "--own-passphrase"], INIT_USAGE),
        (&["init", "--own-passphrase", "now"], INIT_USAGE),
        (&["init", "--own-passphrse"], INIT_USAGE),
        (&["passphrase"], PASSPHRASE_USAGE),
        (&["passphrase", "bogus"], PASSPHRASE_USAGE),
        (&["passphrase", "propose"], PASSPHRASE_USAGE),
        (&["passphrase", "propose", "now"], PASSPHRASE_USAGE),
    ];
    for (form, text) in cases {
        assert_eq!(parse_command(&argv(form)), usage(text), "{form:?}");
    }

    assert_eq!(
        parse_command(&argv(&["bogus"])),
        Err(SyntaxError::UnknownCommand("bogus".to_string()))
    );
}

/// `passphrase change` takes at most one `--confirm`; anything else gives the usage text of
/// `passphrase`, also `--own-passphrase`.
///
/// Fixture trap: the expected values are literals here.
#[test]
fn passphrase_change_forms_are_strict_in_their_words_and_their_order() {
    let cases: Vec<(&[&str], KeyedCommand)> = vec![
        (&["passphrase", "change"], passphrase_change(false)),
        (
            &["passphrase", "change", "--confirm"],
            passphrase_change(true),
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), keyed(expected), "{form:?}");
    }

    const PASSPHRASE_USAGE: &str =
        "usage: gateway passphrase change [--confirm]|recover [--confirm]";
    let violations: [&[&str]; 8] = [
        &["passphrase", "change", "now"],
        &["passphrase", "change", "--own-passphrase"],
        &["passphrase", "change", "--own-passphrase", "--confirm"],
        &["passphrase", "change", "--confirm", "--own-passphrase"],
        &["passphrase", "change", "--confirm", "--confirm"],
        &["passphrase", "change", "--confirm", "now"],
        &["passphrase", "change", "--own-passphrse"],
        &["passphrase", "change", "--yes"],
    ];
    for form in violations {
        assert_eq!(
            parse_command(&argv(form)),
            usage(PASSPHRASE_USAGE),
            "{form:?}"
        );
    }
}

/// `passphrase recover` takes at most one `--confirm`, like `change`; anything else gives the usage
/// text of `passphrase`, also `--own-passphrase`.
///
/// Fixture trap: the expected values are literals here.
#[test]
fn passphrase_recover_forms_are_strict_in_their_words_and_their_order() {
    let recover = |confirm| KeyedCommand::PassphraseRecover { confirm };
    let cases: Vec<(&[&str], KeyedCommand)> = vec![
        (&["passphrase", "recover"], recover(false)),
        (&["passphrase", "recover", "--confirm"], recover(true)),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), keyed(expected), "{form:?}");
    }

    const PASSPHRASE_USAGE: &str =
        "usage: gateway passphrase change [--confirm]|recover [--confirm]";
    let violations: [&[&str]; 7] = [
        &["passphrase", "recover", "now"],
        &["passphrase", "recover", "--own-passphrase"],
        &["passphrase", "recover", "--own-passphrase", "--confirm"],
        &["passphrase", "recover", "--confirm", "--own-passphrase"],
        &["passphrase", "recover", "--confirm", "--confirm"],
        &["passphrase", "recover", "--confirm", "now"],
        &["passphrase", "recovery"],
    ];
    for form in violations {
        assert_eq!(
            parse_command(&argv(form)),
            usage(PASSPHRASE_USAGE),
            "{form:?}"
        );
    }
}

/// `recovery-key` knows `propose` without a home and `check` with the root file, each without
/// another word, and `replace` with a home that is set up, at most with `--confirm`; anything else
/// gives the usage text of `recovery-key`.
///
/// Fixture trap: the expected values are literals here.
#[test]
fn recovery_key_forms_are_strict_in_their_words() {
    assert_eq!(
        parse_command(&argv(&["recovery-key", "propose"])),
        Ok(Command::Free(FreeCommand::RecoveryKeyPropose))
    );
    assert_eq!(
        parse_command(&argv(&["recovery-key", "check"])),
        Ok(Command::Rooted(RootedCommand::RecoveryKeyCheck))
    );
    assert_eq!(
        parse_command(&argv(&["recovery-key", "replace"])),
        keyed(KeyedCommand::RecoveryKeyReplace { confirm: false })
    );
    assert_eq!(
        parse_command(&argv(&["recovery-key", "replace", "--confirm"])),
        keyed(KeyedCommand::RecoveryKeyReplace { confirm: true })
    );
    const RECOVERY_KEY_USAGE: &str =
        "usage: gateway recovery-key propose|check|replace [--confirm]";
    let violations: [&[&str]; 9] = [
        &["recovery-key"],
        &["recovery-key", "check", "now"],
        &["recovery-key", "check", "--confirm"],
        &["recovery-key", "propose", "--confirm"],
        &["recovery-key", "verify"],
        &["recovery-key", "replace", "now"],
        &["recovery-key", "replace", "--confirm", "--confirm"],
        &["recovery-key", "replace", "--confirm", "now"],
        &["recovery-key", "replace", "--yes"],
    ];
    for form in violations {
        assert_eq!(
            parse_command(&argv(form)),
            usage(RECOVERY_KEY_USAGE),
            "{form:?}"
        );
    }
}

/// The forms of a usage line, each with its command before it; the range of a port becomes `<N>` as
/// in the help.
fn forms_of(usage: &str) -> Vec<String> {
    let text = usage
        .strip_prefix("usage: gateway ")
        .expect("fixture: a usage line")
        .replace("<1-65535>", "<N>")
        .replace("<1024-65535>", "<N>");
    match text.split_once(' ') {
        Some((word, forms)) => forms
            .split('|')
            .map(|form| format!("{word} {form}"))
            .collect(),
        None => vec![text],
    }
}

/// The help and the grammar name the same forms. Every description in the help starts in the same
/// column, or two spaces behind a longer form. Only `--home` is in the help alone, since it comes
/// before every command.
/// Fixture trap: two words that no grammar knows give the usage text of a command; behind `run`
/// every word belongs to the program, so there are none. The commands are a list here: taken from
/// the help, a command without a line would be missing on both sides.
#[test]
fn the_help_and_the_grammar_name_the_same_forms() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    let mut told = std::collections::BTreeSet::new();
    let mut words: std::collections::BTreeSet<&str> = HOMED_FORMS
        .iter()
        .map(|form| form[0])
        .chain(["init", "start", "--help", "--version"])
        .collect();
    for (_, line) in &lines {
        let Some(text) = line.strip_prefix("  gateway ") else {
            continue;
        };
        let (form, description) = text.split_once("  ").expect("a form and its description");
        let gap = text.len() - form.len() - description.trim_start().len();
        assert_eq!(gap, 25_usize.saturating_sub(form.len()).max(2), "{line}");
        if !form.starts_with("--home ") {
            words.insert(form.split(' ').next().expect("the first word"));
            told.insert(form.to_string());
        }
    }
    let mut known = std::collections::BTreeSet::new();
    for word in words {
        let surplus: &[&str] = if word == "run" { &[] } else { &["-x", "-x"] };
        match parse_command(&argv(&[&[word], surplus].concat())) {
            Err(SyntaxError::Usage(usage)) => known.extend(forms_of(&usage)),
            other => panic!("{word}: {other:?}"),
        }
    }
    assert_eq!(told, known);
}

/// The help names `init` and every form of `passphrase` and `recovery-key`; `change`, `recover` and
/// `replace` with their switches and the lines of a pipe.
/// Fixture trap: the expected values are literals here.
#[test]
fn the_usage_names_every_form_of_passphrase_and_recovery_key() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    for line in [
        "  gateway init                     Initialize gateway home directory",
        "  gateway passphrase change [--confirm]  Set a new passphrase (pipe: current, new, new)",
        "  gateway passphrase recover [--confirm]  Set a new passphrase with the recovery key \
         (pipe: key, new, new)",
        "  gateway recovery-key propose     Show a new recovery key for 'gateway init' or \
         'gateway recovery-key replace' in a pipe",
        "  gateway recovery-key check       Check whether a recovery key opens key_root.bin",
        "  gateway recovery-key replace [--confirm]  Replace the recovery key (pipe: passphrase, \
         new key)",
    ] {
        assert!(
            lines
                .iter()
                .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
            "{line:?}: {lines:?}"
        );
    }
}

/// The help names `reset` with its switch, the lines in `~/.bashrc` and the process wrappers in
/// `~/.claude/settings.json` and `~/.config/Code/User/settings.json`.
/// Fixture trap: the expected value is a literal here.
#[test]
fn the_usage_names_reset() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    let line = "  gateway reset [--confirm]        Delete the gateway home, everything in it, its \
                lines in ~/.bashrc and its process wrappers in ~/.claude/settings.json and \
                ~/.config/Code/User/settings.json";
    assert!(
        lines
            .iter()
            .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
        "{line:?}: {lines:?}"
    );
}

/// The help names the three forms of `bashrc`.
/// Fixture trap: the expected values are literals here.
#[test]
fn the_usage_names_every_form_of_bashrc() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    for line in [
        "  gateway bashrc on claude         Add the line to ~/.bashrc that starts claude through \
         the gateway",
        "  gateway bashrc off               Remove the lines of this home from ~/.bashrc",
        "  gateway bashrc show              Show the programs with a line of this home in \
         ~/.bashrc",
    ] {
        assert!(
            lines
                .iter()
                .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
            "{line:?}: {lines:?}"
        );
    }
}

/// The help names the three forms of `wrapper`.
/// Fixture trap: the expected values are literals here.
#[test]
fn the_usage_names_every_form_of_wrapper() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    for line in [
        "  gateway wrapper on claude        Start the background processes of claude through \
         the gateway (processWrapper in ~/.claude/settings.json)",
        "  gateway wrapper off              Remove the process wrapper of this home from \
         ~/.claude/settings.json",
        "  gateway wrapper show             Show whether ~/.claude/settings.json starts claude \
         through this home",
    ] {
        assert!(
            lines
                .iter()
                .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
            "{line:?}: {lines:?}"
        );
    }
}

/// The help names the three forms of `vscode`.
/// Fixture trap: the expected values are literals here.
#[test]
fn the_usage_names_every_form_of_vscode() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    for line in [
        "  gateway vscode on                Start claude in VS Code through the gateway \
         (claudeCode.claudeProcessWrapper in ~/.config/Code/User/settings.json)",
        "  gateway vscode off               Remove the process wrapper of this home from \
         ~/.config/Code/User/settings.json",
        "  gateway vscode show              Show whether ~/.config/Code/User/settings.json \
         starts claude through this home",
    ] {
        assert!(
            lines
                .iter()
                .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
            "{line:?}: {lines:?}"
        );
    }
}

/// The help names `pin` with the switch `--replace` and what it does.
/// Fixture trap: the expected value is a literal here.
#[test]
fn the_usage_names_pin_with_replace() {
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    let line = "  gateway pin <provider> [--replace]  Show the provider's TLS fingerprint and pin \
                it; --replace keeps only this value";
    assert!(
        lines
            .iter()
            .any(|(stream, text)| *stream == crate::report::Stream::Stdout && text == line),
        "{line:?}: {lines:?}"
    );
}

/// `vscode` knows `on`, `off` and `show`, each without an argument; every other form ends with the
/// usage line.
#[test]
fn vscode_parses_on_off_and_show_and_nothing_else() {
    for (args, command) in [
        (&["vscode", "on"][..], KeyFreeCommand::VscodeOn),
        (&["vscode", "off"], KeyFreeCommand::VscodeOff),
        (&["vscode", "show"], KeyFreeCommand::VscodeShow),
    ] {
        assert_eq!(parse_command(&argv(args)), key_free(command), "{args:?}");
    }
    for args in [
        &["vscode"][..],
        &["vscode", "on", "claude"],
        &["vscode", "off", "now"],
        &["vscode", "show", "all"],
        &["vscode", "ON"],
    ] {
        assert_eq!(parse_command(&argv(args)), usage(VSCODE_USAGE), "{args:?}");
    }
}

/// `bashrc` knows `on` with a program of the list, `off` and `show`; every other form ends with the
/// usage line.
#[test]
fn bashrc_parses_on_off_and_show_and_nothing_else() {
    use crate::cli_provider::door::AiProgram;
    assert_eq!(
        parse_command(&argv(&["bashrc", "on", "claude"])),
        Ok(Command::KeyFree(KeyFreeCommand::BashrcOn(
            AiProgram::ClaudeCode
        )))
    );
    assert_eq!(
        parse_command(&argv(&["bashrc", "off"])),
        Ok(Command::KeyFree(KeyFreeCommand::BashrcOff))
    );
    assert_eq!(
        parse_command(&argv(&["bashrc", "show"])),
        Ok(Command::KeyFree(KeyFreeCommand::BashrcShow))
    );
    for form in [
        &["bashrc"][..],
        &["bashrc", "on"],
        &["bashrc", "on", "vim"],
        &["bashrc", "on", "claude", "--confirm"],
        &["bashrc", "off", "--confirm"],
        &["bashrc", "show", "claude"],
        &["bashrc", "list"],
    ] {
        assert_eq!(parse_command(&argv(form)), usage(BASHRC_USAGE), "{form:?}");
    }
}

/// `wrapper` knows `on claude`, `off` and `show`; every other form ends with the usage line.
#[test]
fn wrapper_parses_on_off_and_show_and_nothing_else() {
    assert_eq!(
        parse_command(&argv(&["wrapper", "on", "claude"])),
        key_free(KeyFreeCommand::WrapperOn)
    );
    assert_eq!(
        parse_command(&argv(&["wrapper", "off"])),
        key_free(KeyFreeCommand::WrapperOff)
    );
    assert_eq!(
        parse_command(&argv(&["wrapper", "show"])),
        key_free(KeyFreeCommand::WrapperShow)
    );
    for form in [
        &["wrapper"][..],
        &["wrapper", "on"],
        &["wrapper", "on", "vim"],
        &["wrapper", "on", "Claude"],
        &["wrapper", "on", "claude", "--confirm"],
        &["wrapper", "off", "--confirm"],
        &["wrapper", "show", "claude"],
        &["wrapper", "list"],
    ] {
        assert_eq!(parse_command(&argv(form)), usage(WRAPPER_USAGE), "{form:?}");
    }
}

/// `reset` alone and `reset --confirm` are commands with the root file; the switch is in the
/// variant.
#[test]
fn reset_parses_with_and_without_confirm() {
    assert_eq!(
        parse_command(&argv(&["reset"])),
        Ok(Command::Rooted(RootedCommand::Reset { confirm: false }))
    );
    assert_eq!(
        parse_command(&argv(&["reset", "--confirm"])),
        Ok(Command::Rooted(RootedCommand::Reset { confirm: true }))
    );
}

/// `pin` has only the forms `pin <provider>` and `pin <provider> --replace`. Every other one gives
/// the usage text: without a name, a word with `-` at the start for the name, also before
/// `--replace`, `--confirm` next to the name, `--replace` before the name, twice, spelled
/// differently, with a value, longer or with a flag next to it, another word. There is no way that
/// enters the fetched value without a question.
///
/// Fixture trap: the expected value is a literal here; `-` alone is the shortest case of a `-` at
/// the start.
#[test]
fn a_pin_form_other_than_the_name_alone_or_with_replace_is_a_grammar_error() {
    let forms: [&[&str]; 14] = [
        &["pin"],
        &["pin", "--confirm"],
        &["pin", "-"],
        &["pin", "anthropic", "--confirm"],
        &["pin", "--confirm", "anthropic"],
        &["pin", "--confirm", "--replace"],
        &["pin", "anthropic", "now"],
        &["pin", "--replace"],
        &["pin", "--replace", "anthropic"],
        &["pin", "anthropic", "--replace", "--replace"],
        &["pin", "anthropic", "--replace", "--confirm"],
        &["pin", "anthropic", "--Replace"],
        &["pin", "anthropic", "--replace=false"],
        &["pin", "anthropic", "--replaced"],
    ];
    let expected = usage("usage: gateway pin <provider> [--replace]");
    let failures: Vec<String> = forms
        .iter()
        .filter_map(|form| {
            let got = parse_command(&argv(form));
            (got != expected).then(|| format!("{form:?}: {got:?}"))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "every pin form other than the name alone or with --replace must be a grammar error:\n{}",
        failures.join("\n")
    );
}

/// Every form with a home refuses one word too many, with the usage text of its command. The
/// exceptions are the two that take the word: behind `run <program>` it goes to the program, and
/// `policy validate` takes it as a file.
#[test]
fn every_homed_form_refuses_a_surplus_word() {
    for form in HOMED_FORMS {
        let parsed = parse_command(&argv(&[form, &["now"][..]].concat()));
        if matches!(form, ["run", ..] | ["policy", "validate"]) {
            assert!(parsed.is_ok(), "{form:?} now: {parsed:?}");
            continue;
        }
        let of_the_command = format!("usage: gateway {}", form[0]);
        assert!(
            matches!(&parsed, Err(SyntaxError::Usage(text)) if text.starts_with(&of_the_command)),
            "{form:?} now: {parsed:?}"
        );
    }
}

/// One word too many or a mistyped switch gives the usage text of the command. If it were ignored,
/// the command would do something else than was typed: `audit rotate --archive-dri /a` would
/// archive at the default place, and `secret delete a b` would delete only `a`.
/// Fixture trap: the expected values are literals here.
#[test]
fn a_surplus_word_carries_the_usage_of_its_command() {
    const ADD_USAGE: &str = "usage: gateway add <provider> [--confirm]";
    const REMOVE_USAGE: &str = "usage: gateway remove <provider> [--confirm]";
    const KILL_SWITCH_USAGE: &str = "usage: gateway kill-switch off [--confirm]|on";
    const FINGERPRINT_USAGE: &str = "usage: gateway audit fingerprint [--json]";
    const ROTATE_USAGE: &str = "usage: gateway audit rotate [--archive-dir <path>]";
    const REANCHOR_USAGE: &str = "usage: gateway audit reanchor [--confirm]";
    const POLICY_USAGE: &str = "usage: gateway policy hash <file>|confirm [--hash <64 hex>] [--confirm]|show [--json]|validate [<file>]";
    const SECRET_USAGE: &str = "usage: gateway secret set <name>|delete <name>|list";
    let cases: [(&[&str], &str); 23] = [
        (&["status", "--json"], "usage: gateway status"),
        (&["list", "now"], "usage: gateway list"),
        (&["add", "anthropic", "now"], ADD_USAGE),
        (&["add", "anthropic", "--confirm", "now"], ADD_USAGE),
        (&["add", "--confirm", "anthropic"], ADD_USAGE),
        (&["remove", "anthropic", "openai"], REMOVE_USAGE),
        (&["remove", "anthropic", "--confrim"], REMOVE_USAGE),
        (&["kill-switch", "on", "--confirm"], KILL_SWITCH_USAGE),
        (&["kill-switch", "on", "--home", "/b"], KILL_SWITCH_USAGE),
        (&["kill-switch", "off", "--confrim"], KILL_SWITCH_USAGE),
        (
            &["kill-switch", "off", "--confirm", "now"],
            KILL_SWITCH_USAGE,
        ),
        (&["audit", "fingerprint", "--jsn"], FINGERPRINT_USAGE),
        (
            &["audit", "fingerprint", "now", "--json"],
            FINGERPRINT_USAGE,
        ),
        (&["audit", "rotate", "--archive-dri", "/a"], ROTATE_USAGE),
        (&["audit", "rotate", "now"], ROTATE_USAGE),
        (
            &["audit", "rotate", "--archive-dir", "/a", "/b"],
            ROTATE_USAGE,
        ),
        (&["audit", "reanchor", "--confrim"], REANCHOR_USAGE),
        (&["policy", "hash", "a.json", "b.json"], POLICY_USAGE),
        (&["policy", "confirm", "--confrim"], POLICY_USAGE),
        (&["policy", "confirm", "--confirm", "now"], POLICY_USAGE),
        (&["secret", "set", "k", "a-value"], SECRET_USAGE),
        (&["secret", "delete", "a", "b"], SECRET_USAGE),
        (&["secret", "list", "k"], SECRET_USAGE),
    ];
    for (form, text) in cases {
        assert_eq!(parse_command(&argv(form)), usage(text), "{form:?}");
    }
}

/// The help names `start` in one line, with `--allow-mock` only in the build that knows the switch.
/// Fixture trap: the expected values are literals here, one for each build.
#[test]
fn the_usage_names_the_mock_switch_only_in_the_build_that_knows_it() {
    #[cfg(feature = "mock-connector")]
    const START: &str = "  gateway start [--allow-mock]     Boot checks + readiness report";
    #[cfg(not(feature = "mock-connector"))]
    const START: &str = "  gateway start                    Boot checks + readiness report";
    let ((), lines) = crate::report::capture_direct(crate::cli::print_usage);
    let of_start: Vec<&str> = lines
        .iter()
        .filter(|(stream, text)| {
            *stream == crate::report::Stream::Stdout && text.starts_with("  gateway start")
        })
        .map(|(_, text)| text.as_str())
        .collect();
    assert_eq!(of_start, [START]);
}

/// `egress-lock` is no command: every form of it is an unknown word like any other.
#[test]
fn egress_lock_is_an_unknown_word() {
    let forms: [&[&str]; 3] = [
        &["egress-lock"],
        &["egress-lock", "show", "--block-uid", "1200"],
        &["egress-lock", "write", "--block-uid", "1200"],
    ];
    let expected: Result<Command, SyntaxError> =
        Err(SyntaxError::UnknownCommand("egress-lock".to_string()));
    let failures: Vec<String> = forms
        .iter()
        .filter_map(|form| {
            let got = parse_command(&argv(form));
            (got != expected).then(|| format!("{form:?}: {got:?}"))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "every form of egress-lock must be an unknown word:\n{}",
        failures.join("\n")
    );
}

/// `door` and `tunnel` are strict about places: every form has its words in their order, and a port
/// is decimal without a leading zero, from 1 to 65535 for `on` and from 1024 on for `token` and
/// `move`. Anything else gives the usage text of the command. The target arrives unchanged.
///
/// Fixture trap: the expected values are literals here.
#[test]
fn door_and_tunnel_forms_are_strict_in_their_words_and_their_order() {
    const CHECK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let port = |n: u16| std::num::NonZeroU16::new(n).expect("fixture: a port");
    let movable = |n: u64| {
        crate::cli_provider::door::MovablePort::parse(n).expect("fixture: a port of a move")
    };
    let target = |text: &str| text.to_string();
    let cases: Vec<(&[&str], Result<Command, SyntaxError>)> = vec![
        (&["door", "show"], key_free(KeyFreeCommand::DoorShow)),
        (&["door", "keep"], key_free(KeyFreeCommand::DoorKeep)),
        (
            &["door", "token"],
            key_free(KeyFreeCommand::DoorToken {
                port: None,
                keep: false,
            }),
        ),
        (
            &["door", "token", "--keep"],
            key_free(KeyFreeCommand::DoorToken {
                port: None,
                keep: true,
            }),
        ),
        (
            &["door", "token", "--port", "1024"],
            key_free(KeyFreeCommand::DoorToken {
                port: Some(movable(1024)),
                keep: false,
            }),
        ),
        (
            &["door", "token", "--port", "65535", "--keep"],
            key_free(KeyFreeCommand::DoorToken {
                port: Some(movable(65535)),
                keep: true,
            }),
        ),
        (&["tunnel", "list"], key_free(KeyFreeCommand::TunnelList)),
        (
            &["door", "on", "--port", "1"],
            keyed(KeyedCommand::DoorOn {
                port: port(1),
                keep: false,
                confirm: false,
            }),
        ),
        (
            &["door", "on", "--port", "65535", "--confirm"],
            keyed(KeyedCommand::DoorOn {
                port: port(65535),
                keep: false,
                confirm: true,
            }),
        ),
        (
            &["door", "on", "--port", "18080", "--keep"],
            keyed(KeyedCommand::DoorOn {
                port: port(18080),
                keep: true,
                confirm: false,
            }),
        ),
        (
            &["door", "on", "--port", "18080", "--keep", "--confirm"],
            keyed(KeyedCommand::DoorOn {
                port: port(18080),
                keep: true,
                confirm: true,
            }),
        ),
        (
            &["door", "off"],
            keyed(KeyedCommand::DoorOff { confirm: false }),
        ),
        (
            &["door", "off", "--confirm"],
            keyed(KeyedCommand::DoorOff { confirm: true }),
        ),
        (
            &["door", "new-token"],
            keyed(KeyedCommand::DoorNewToken {
                keep: false,
                confirm: false,
            }),
        ),
        (
            &["door", "new-token", "--confirm"],
            keyed(KeyedCommand::DoorNewToken {
                keep: false,
                confirm: true,
            }),
        ),
        (
            &["door", "new-token", "--keep"],
            keyed(KeyedCommand::DoorNewToken {
                keep: true,
                confirm: false,
            }),
        ),
        (
            &["door", "new-token", "--keep", "--confirm"],
            keyed(KeyedCommand::DoorNewToken {
                keep: true,
                confirm: true,
            }),
        ),
        (
            &["door", "move", "--port", "1024"],
            keyed(KeyedCommand::DoorMove {
                port: movable(1024),
                confirm: false,
            }),
        ),
        (
            &["door", "move", "--port", "65535", "--confirm"],
            keyed(KeyedCommand::DoorMove {
                port: movable(65535),
                confirm: true,
            }),
        ),
        (
            &["tunnel", "allow", "API.Example.com:443"],
            keyed(KeyedCommand::TunnelAllow {
                target: target("API.Example.com:443"),
                confirm: false,
            }),
        ),
        (
            &["tunnel", "allow", "a.example:1", "--confirm"],
            keyed(KeyedCommand::TunnelAllow {
                target: target("a.example:1"),
                confirm: true,
            }),
        ),
        (
            &["tunnel", "remove", "a.example:1"],
            keyed(KeyedCommand::TunnelRemove {
                target: target("a.example:1"),
                confirm: false,
            }),
        ),
        (
            &["tunnel", "remove", "a.example:1", "--confirm"],
            keyed(KeyedCommand::TunnelRemove {
                target: target("a.example:1"),
                confirm: true,
            }),
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(parse_command(&argv(form)), expected, "{form:?}");
    }

    const DOOR_USAGE: &str = "usage: gateway door on --port <1-65535> [--keep] [--confirm]|off [--confirm]|show|new-token [--keep] [--confirm]|token [--port <1024-65535>] [--keep]|move --port <1024-65535> [--confirm]|keep";
    const TUNNEL_USAGE: &str =
        "usage: gateway tunnel allow <host>:<port> [--confirm]|remove <host>:<port> [--confirm]|list";
    let violations: Vec<(&[&str], &str)> = vec![
        (&["door"], DOOR_USAGE),
        (&["door", "bogus"], DOOR_USAGE),
        (&["door", "on"], DOOR_USAGE),
        (&["door", "on", "--port"], DOOR_USAGE),
        (&["door", "on", "--port", "0"], DOOR_USAGE),
        (&["door", "on", "--port", "65536"], DOOR_USAGE),
        (&["door", "on", "--port", "0443"], DOOR_USAGE),
        (&["door", "on", "--port", "+443"], DOOR_USAGE),
        (&["door", "on", "--port", ""], DOOR_USAGE),
        (&["door", "on", "--confirm", "--port", "443"], DOOR_USAGE),
        (&["door", "on", "--port", "443", "--yes"], DOOR_USAGE),
        (
            &["door", "on", "--port", "443", "--confirm", "now"],
            DOOR_USAGE,
        ),
        (&["door", "off", "now"], DOOR_USAGE),
        (&["door", "show", "now"], DOOR_USAGE),
        (&["door", "show", "--confirm"], DOOR_USAGE),
        (&["door", "token", "now"], DOOR_USAGE),
        (&["door", "token", "--confirm"], DOOR_USAGE),
        (&["door", "token", "--port"], DOOR_USAGE),
        (&["door", "token", "--port", "1023"], DOOR_USAGE),
        (&["door", "token", "--port", "0"], DOOR_USAGE),
        (&["door", "token", "--port", "65536"], DOOR_USAGE),
        (&["door", "token", "--port", "04000"], DOOR_USAGE),
        (&["door", "token", "--port", "+4000"], DOOR_USAGE),
        (
            &["door", "token", "--port", "4000", "--confirm"],
            DOOR_USAGE,
        ),
        (&["door", "token", "4000"], DOOR_USAGE),
        (
            &["door", "token", "--confirm", "--port", "4000"],
            DOOR_USAGE,
        ),
        (&["door", "off", "--port", "443", "--confirm"], DOOR_USAGE),
        (&["door", "new-token", "--port", "443"], DOOR_USAGE),
        (&["door", "on", "--confirm", "443"], DOOR_USAGE),
        (&["door", "new-token", "--confirm", "now"], DOOR_USAGE),
        (&["door", "keep", "now"], DOOR_USAGE),
        (&["door", "keep", "--keep"], DOOR_USAGE),
        (&["door", "token", "--keep", "--keep"], DOOR_USAGE),
        (&["door", "token", "--keep", "--port", "4000"], DOOR_USAGE),
        (
            &["door", "on", "--port", "18080", "--confirm", "--keep"],
            DOOR_USAGE,
        ),
        (
            &["door", "on", "--port", "18080", "--keep", "--keep"],
            DOOR_USAGE,
        ),
        (&["door", "new-token", "--confirm", "--keep"], DOOR_USAGE),
        (&["door", "new-token", "--keep", "now"], DOOR_USAGE),
        (&["door", "off", "--keep"], DOOR_USAGE),
        (&["door", "move"], DOOR_USAGE),
        (&["door", "move", "--port"], DOOR_USAGE),
        (&["door", "move", "4000"], DOOR_USAGE),
        (&["door", "mov", "--port", "4000"], DOOR_USAGE),
        (&["door", "move", "--prt", "4000"], DOOR_USAGE),
        (&["door", "move", "--port", "1023"], DOOR_USAGE),
        (&["door", "move", "--port", "0"], DOOR_USAGE),
        (&["door", "move", "--port", "65536"], DOOR_USAGE),
        (&["door", "move", "--port", "04000"], DOOR_USAGE),
        (&["door", "move", "--port", "+4000"], DOOR_USAGE),
        (&["door", "move", "--confirm", "--port", "4000"], DOOR_USAGE),
        (&["door", "move", "--port", "4000", "--keep"], DOOR_USAGE),
        (
            &["door", "move", "--port", "4000", "--confirm", "now"],
            DOOR_USAGE,
        ),
        (
            &["door", "move", "--port", "4000", "--token-sha256", CHECK],
            DOOR_USAGE,
        ),
        (&["tunnel"], TUNNEL_USAGE),
        (&["tunnel", "bogus"], TUNNEL_USAGE),
        (&["tunnel", "allow"], TUNNEL_USAGE),
        (
            &["tunnel", "allow", "--confirm", "a.example:1"],
            TUNNEL_USAGE,
        ),
        (&["tunnel", "allow", "a.example:1", "now"], TUNNEL_USAGE),
        (&["tunnel", "remove"], TUNNEL_USAGE),
        (
            &["tunnel", "remove", "a.example:1", "--confirm", "now"],
            TUNNEL_USAGE,
        ),
        (&["tunnel", "list", "now"], TUNNEL_USAGE),
        (&["tunnel", "list", "--confirm"], TUNNEL_USAGE),
    ];
    for (form, text) in violations {
        assert_eq!(parse_command(&argv(form)), usage(text), "{form:?}");
    }
}

/// `door token` takes the port the door is to move to: `--port` and a number from 1024 to
/// 65535.
#[test]
fn door_token_takes_the_port_the_door_moves_to() {
    assert_eq!(
        parse_command(&argv(&["door", "token", "--port", "4000"])),
        key_free(KeyFreeCommand::DoorToken {
            port: Some(
                crate::cli_provider::door::MovablePort::parse(4000)
                    .expect("fixture: a port of a move")
            ),
            keep: false,
        })
    );
}

/// `run` needs a program; everything behind it belongs to the program, unchanged, even what looks
/// like a switch or a command of the gateway.
#[test]
fn run_takes_a_program_and_hands_on_everything_behind_it() {
    assert_eq!(
        parse_command(&argv(&["run"])),
        usage("usage: gateway run <program> [<argument>...]")
    );
    assert_eq!(
        parse_command(&argv(&["run", "claude", "--confirm", "-p", ""])),
        key_free(KeyFreeCommand::Run {
            program: "claude".to_string(),
            args: vec!["--confirm".to_string(), "-p".to_string(), String::new()],
        })
    );
    assert_eq!(
        parse_command(&argv(&["run", "door", "off"])),
        key_free(KeyFreeCommand::Run {
            program: "door".to_string(),
            args: vec!["off".to_string()],
        })
    );
}
