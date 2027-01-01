//! What `status` and `start` say about a file of the home that is missing, empty, damaged or open to
//! others: the reason, and below it the way out that helps in exactly this state; and that the way
//! out leads out.
//! Included via `#[path]` in `cli_tests.rs` (`mod damage`). ⛔ PATH TRAP: `super::` is
//! `cli::tests` here, NOT `cli`.

use super::*;
use std::os::unix::fs::PermissionsExt as _;
use test_helpers::{CORRECT_CONFIG, CORRECT_POLICY};

/// The way out if the chain is lost.
const RESTORE: &str = "do not delete the gateway home, restore it from your backup";
/// The way out if only the tail anchor is lost.
const ANCHOR: &str = "if you know the cause and trust the current chain (for example after the \
                      gateway archived a corrupted chain at start), accept it with 'gateway audit \
                      reanchor --confirm' - otherwise do not delete the gateway home, restore it \
                      from your backup";
/// The way out if the state of the kill switch is lost.
const SWITCH: &str = "run 'gateway kill-switch on' to re-establish it";
/// The way out if the root file has another mode.
const ROOT_MODE: &str = "restrict key_root.bin to its owner with chmod 600";

/// A home that is set up.
fn initialized() -> tempfile::TempDir {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let (code, _, stderr) = run_cli(dir.path(), &["init"], &init_stdin());
    assert_eq!(code, 0, "fixture: init: {stderr}");
    dir
}

/// The error `error`, and below it each of `ways` in a line.
fn told(error: &str, ways: &[&str]) -> String {
    let ways: String = ways.iter().map(|way| format!("hint:  {way}\n")).collect();
    format!("error: {error}\n{ways}")
}

/// `status` names all missing files in one error and below it each way out once, in the order chain,
/// kill switch, policy; the lines on stdout stay as they are. If the chain and its anchor are both
/// gone, only the backup helps.
#[test]
fn e2e_status_names_the_way_out_for_every_missing_file() {
    let anchor = crate::audit::AUDIT_ANCHOR_FILE;
    let policy_in = |home: &Path| {
        format!(
            "restore policy.json from your backup, or place a valid one in {}",
            home.display()
        )
    };
    let cases: [(&[&str], &[&str], bool); 9] = [
        (&[AUDIT_FILE], &[RESTORE], false),
        (&[anchor], &[ANCHOR], false),
        (&[AUDIT_FILE, anchor], &[RESTORE], false),
        (&[KILL_SWITCH_FILE], &[SWITCH], false),
        (&[KILL_SWITCH_SIG_FILE], &[SWITCH], false),
        (&[KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE], &[SWITCH], false),
        (&[POLICY_FILE], &[], true),
        (&[anchor, POLICY_FILE], &[ANCHOR], true),
        (
            &[
                AUDIT_FILE,
                anchor,
                KILL_SWITCH_FILE,
                KILL_SWITCH_SIG_FILE,
                POLICY_FILE,
            ],
            &[RESTORE, SWITCH],
            true,
        ),
    ];
    for (files, ways, policy) in cases {
        let dir = initialized();
        let home = dir.path();
        for file in files {
            std::fs::remove_file(home.join(file)).expect("fixture: init wrote the file");
        }
        let place = policy_in(home);
        let mut ways = ways.to_vec();
        if policy {
            ways.push(&place);
        }
        let error = format!(
            "gateway home is incomplete (missing: {}): {}",
            files.join(", "),
            home.display()
        );
        let (code, stdout, stderr) = run_cli(home, &["status"], "");
        assert_eq!((code, stderr), (1, told(&error, &ways)), "{files:?}");
        for file in files {
            let named = |line: &str| line.contains(" missing (") && line.contains(file);
            assert!(stdout.lines().any(named), "{file} on stdout: {stdout}");
        }
    }
}

/// An empty chain, a policy that is no JSON and a root file open to others: `status` names the
/// reason and the way out. In a whole home it names nothing.
#[test]
fn e2e_status_names_the_way_out_for_an_unusable_file() {
    let no_policy = crate::policy_schema::Policy::parse("x").expect_err("fixture: no JSON");
    let dir = initialized();
    let home = dir.path();
    let status = |what: &str, expected: (i32, String)| {
        let (code, _, stderr) = run_cli(home, &["status"], "");
        assert_eq!((code, stderr), expected, "{what}");
    };
    let with = |file: &str, bytes: &[u8], what: &str, expected: String| {
        let whole = std::fs::read(home.join(file)).expect("fixture: init wrote the file");
        std::fs::write(home.join(file), bytes).expect("fixture: the file is damaged");
        status(what, (1, expected));
        std::fs::write(home.join(file), whole).expect("fixture: the file is whole again");
    };
    status("whole", (0, String::new()));
    let empty = "audit chain is empty - possible tampering";
    with(AUDIT_FILE, b"", "empty chain", told(empty, &[RESTORE]));
    let policy = format!("policy: {no_policy}");
    with(
        POLICY_FILE,
        b"x",
        "policy",
        told(&policy, &[CORRECT_POLICY]),
    );
    let limit = crate::cli_util::MAX_POLICY_JSON_BYTES;
    let long = vec![b' '; limit as usize + 1];
    let policy = format!("cannot read policy: file exceeds limit of {limit} bytes");
    with(
        POLICY_FILE,
        &long,
        "too long",
        told(&policy, &[CORRECT_POLICY]),
    );

    let root = home.join(KEY_ROOT_FILE);
    let mode = |mode| {
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode))
            .expect("fixture: the mode of the root file");
    };
    mode(0o644);
    let fault = format!(
        "key_root.bin file has permissions 0644, expected 0600: {}",
        home.display()
    );
    status("root file", (1, told(&fault, &[ROOT_MODE])));
    mode(0o600);
    status("whole again", (0, String::new()));
}

/// The start names the same ways out: for a policy that is missing, no JSON, too long or against
/// the schema, for a config that is no TOML or has a provider without its fields, and for a root
/// file open to others. Fixture trap: the policy against the schema is anchored by hand, or the
/// start would end at the anchor before.
#[test]
fn e2e_start_names_the_way_out_for_an_unusable_file() {
    let start = |home: &Path| {
        let (code, _, stderr) = start_within_deadline(home);
        (code, stderr)
    };
    let dir = initialized();
    let home = dir.path();
    let policy = std::fs::read(home.join(POLICY_FILE)).expect("fixture: the policy");
    std::fs::remove_file(home.join(POLICY_FILE)).expect("fixture: no policy");
    let place = format!(
        "restore policy.json from your backup, or place a valid one in {}",
        home.display()
    );
    let missing = told("cannot read policy: file not found", &[&place]);
    assert_eq!(start(home), (1, missing), "missing");

    let no_json = crate::policy::policy_hash("x").expect_err("fixture: no JSON");
    std::fs::write(home.join(POLICY_FILE), "x").expect("fixture: no JSON");
    let no_json = format!("policy invalid (not canonicalizable): {no_json}");
    let expected = (1, told(&no_json, &[CORRECT_POLICY]));
    assert_eq!(start(home), expected, "no JSON");

    let limit = crate::cli_util::MAX_POLICY_JSON_BYTES;
    std::fs::write(home.join(POLICY_FILE), vec![b' '; limit as usize + 1])
        .expect("fixture: too long");
    let long = format!("cannot read policy: file exceeds limit of {limit} bytes");
    let expected = (1, told(&long, &[CORRECT_POLICY]));
    assert_eq!(start(home), expected, "too long");
    std::fs::write(home.join(POLICY_FILE), policy).expect("fixture: the policy is back");

    let config = std::fs::read(home.join(CONFIG_FILE)).expect("fixture: the config");
    for (toml, what) in [("x", "no TOML"), ("[[providers]]\n", "without its fields")] {
        std::fs::write(home.join(CONFIG_FILE), toml).expect("fixture: the config");
        let cause = crate::config::parse_toml(toml).expect_err("fixture: it does not load");
        let error = format!("config: config parse: {cause}");
        let expected = (1, told(&error, &[CORRECT_CONFIG]));
        assert_eq!(start(home), expected, "{what}");
    }
    std::fs::write(home.join(CONFIG_FILE), config).expect("fixture: the config is back");

    std::fs::set_permissions(
        home.join(KEY_ROOT_FILE),
        std::fs::Permissions::from_mode(0o640),
    )
    .expect("fixture: the mode of the root file");
    let fault = format!(
        "key_root.bin file has permissions 0640, expected 0600: {}",
        home.display()
    );
    assert_eq!(start(home), (1, told(&fault, &[ROOT_MODE])), "root file");

    let dir = initialized();
    let home = dir.path();
    let schema = "{}";
    std::fs::write(home.join(POLICY_FILE), schema).expect("fixture: against the schema");
    let mut audit = load_test_audit(home);
    audit
        .append(&AuditEvent {
            event_kind: EventKind::PolicyActivated,
            policy_hash: &hash_of(schema),
            subject_id: "uid:9999",
            action: "policy.activate",
            decision: AuditDecision::Allow,
            reason_code: AuditReason::PolicyLoaded,
            detail: "",
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("fixture: the raw anchor");
    audit
        .save_to_file(&home.join(AUDIT_FILE))
        .expect("fixture: the chain is saved");
    let cause = crate::policy_schema::Policy::parse(schema).expect_err("fixture: no policy");
    let error = format!("policy invalid: {cause}");
    let expected = (1, told(&error, &[CORRECT_POLICY]));
    assert_eq!(start(home), expected, "against the schema");
}

/// Each way out leads out: after it `status` is content and the gateway starts. The kill switch is
/// established again with the command and then released.
#[test]
fn e2e_the_named_ways_out_lead_out() {
    type Hand = fn(&Path, &Path);
    let missing: [(&str, &[&str], Hand); 4] = [
        ("the chain", &[AUDIT_FILE], |home, backup| {
            copy_back(home, backup, &[AUDIT_FILE]);
        }),
        (
            "the kill switch",
            &[KILL_SWITCH_FILE, KILL_SWITCH_SIG_FILE],
            establish,
        ),
        ("its signature", &[KILL_SWITCH_SIG_FILE], establish),
        ("the policy", &[POLICY_FILE], |home, backup| {
            copy_back(home, backup, &[POLICY_FILE]);
        }),
    ];
    for (what, files, hand) in missing {
        let dir = initialized();
        let home = dir.path();
        let backup = crate::test_support::tempdir().expect("fixture: tempdir");
        for file in files {
            std::fs::copy(home.join(file), backup.path().join(file)).expect("fixture: the backup");
            std::fs::remove_file(home.join(file)).expect("fixture: the file goes");
        }
        assert_eq!(run_cli(home, &["status"], "").0, 1, "{what}: fixture");
        hand(home, backup.path());
        content_and_starts(home, what);
    }
    let dir = initialized();
    let root = dir.path().join(KEY_ROOT_FILE);
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o644))
        .expect("fixture: open to others");
    assert_eq!(
        run_cli(dir.path(), &["status"], "").0,
        1,
        "fixture: refused"
    );
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    content_and_starts(dir.path(), "the mode of the root file");
}

/// Copies `files` from `backup` into `home`.
fn copy_back(home: &Path, backup: &Path, files: &[&str]) {
    for file in files {
        std::fs::copy(backup.join(file), home.join(file)).expect("the file comes back");
    }
}

/// `gateway kill-switch on` and `off` with the passphrase.
fn establish(home: &Path, _backup: &Path) {
    let pass = format!("{}\n", test_pass_text());
    for args in [
        &["kill-switch", "on"][..],
        &["kill-switch", "off", "--confirm"],
    ] {
        let (code, _, stderr) = run_cli(home, args, &pass);
        assert_eq!(code, 0, "{args:?}: {stderr}");
    }
}

/// `status` ends with exit 0 and without a word on stderr, and the gateway starts: it writes its PID
/// file, which the helper waits for.
fn content_and_starts(home: &Path, what: &str) {
    let (code, _, stderr) = run_cli(home, &["status"], "");
    assert_eq!((code, stderr.as_str()), (0, ""), "{what}: status");
    let (child, stdout, stderr) = spawn_daemon_capturing_output(home);
    child.kill().expect("the daemon is killed");
    drop(child);
    for reader in [stdout, stderr] {
        reader.join().expect("the output is read to its end");
    }
}

/// `gateway remove` at a damaged secret store takes the provider out and says that its key is left,
/// with the way out: first the store, then the key.
#[test]
fn e2e_remove_at_a_damaged_secret_store_names_the_way_out() {
    let dir = initialized();
    let home = dir.path();
    let input = format!("{}\nval\n", test_pass_text());
    let (code, _, stderr) = run_cli(home, &["add", "anthropic", "--confirm"], &input);
    assert_eq!(code, 0, "fixture: add: {stderr}");
    let store = home.join(crate::secret_store::SECRET_STORE_FILE);
    let mut bytes = std::fs::read(&store).expect("fixture: the store");
    let last = bytes.last_mut().expect("fixture: the store has bytes");
    *last ^= 1;
    std::fs::write(&store, bytes).expect("fixture: the store is damaged");

    let (code, _, stderr) = run_cli(home, &["remove", "anthropic", "--confirm"], &input);
    assert_eq!(code, 1, "{stderr}");
    let expected = told(
        &format!("secret delete failed: {}", test_helpers::STORE_DAMAGED),
        &["then remove the leftover entry with 'gateway secret delete <name>'"],
    );
    assert!(stderr.contains(&expected), "{stderr}");
}

/// Every command that loads the policy or the config of the home names the way out below its error:
/// for a policy that is missing, no JSON or against the schema, and for a config that is no TOML,
/// has a provider without its fields or a value that is not allowed. A command that does not need
/// the config says nothing about it. `gateway pin` asks only at a terminal; its reading has a cell
/// of its own (`read_pin_source_names_a_missing_an_oversized_and_an_invalid_policy`).
#[test]
fn e2e_every_command_that_loads_the_files_names_the_way_out() {
    let dir = initialized();
    let home = dir.path();
    let input = format!("{}\nval\n", test_pass_text());
    let (code, _, stderr) = run_cli(home, &["add", "anthropic", "--confirm"], &input);
    assert_eq!(code, 0, "fixture: add: {stderr}");
    let policy = std::fs::read(home.join(POLICY_FILE)).expect("fixture: the policy");
    let config = std::fs::read(home.join(CONFIG_FILE)).expect("fixture: the config");
    let of_both: [&[&str]; 4] = [
        &["list"],
        &["add", "openai", "--confirm"],
        &["remove", "anthropic", "--confirm"],
        &["door", "show"],
    ];
    let of_policy: [&[&str]; 2] = [&["policy", "show"], &["policy", "confirm", "--confirm"]];
    let names = |command: &[&str], error: &str, way: &str, what: &str| {
        let (code, _, stderr) = run_cli(home, command, &input);
        assert_eq!(code, 1, "{what}: {command:?}: {stderr}");
        assert!(
            stderr.contains(&told(error, &[way])),
            "{what}: {command:?}: {stderr}"
        );
    };

    let place = format!(
        "restore policy.json from your backup, or place a valid one in {}",
        home.display()
    );
    std::fs::remove_file(home.join(POLICY_FILE)).expect("fixture: no policy");
    for command in of_both.into_iter().chain(of_policy) {
        let error = "cannot read policy: file not found";
        names(command, error, &place, "missing");
    }
    for json in ["x", "{}"] {
        std::fs::write(home.join(POLICY_FILE), json).expect("fixture: the policy");
        let cause = crate::policy_schema::Policy::parse(json).expect_err("fixture: no policy");
        for command in of_both.into_iter().chain(of_policy) {
            let error = match (command[1..].first(), json) {
                (Some(&"confirm"), "x") => {
                    let cause = crate::policy::policy_hash(json).expect_err("fixture: no JSON");
                    format!("policy invalid (not canonicalizable): {cause}")
                }
                (Some(&"confirm"), _) => format!("policy invalid: {cause}"),
                _ => format!("policy: {cause}"),
            };
            names(command, &error, CORRECT_POLICY, json);
        }
    }
    std::fs::write(home.join(POLICY_FILE), policy).expect("fixture: the policy is back");

    let not_allowed = "socket_group = \"Bad\"\nproviders = []\n";
    for toml in ["x", "[[providers]]\n", not_allowed] {
        std::fs::write(home.join(CONFIG_FILE), toml).expect("fixture: the config");
        let cause = match crate::config::parse_toml(toml) {
            Err(cause) => format!("config parse: {cause}"),
            Ok(config) => crate::config::validate(&config)
                .expect_err("fixture: a value that is not allowed")
                .to_string(),
        };
        names(
            &["start"],
            &format!("config: {cause}"),
            CORRECT_CONFIG,
            toml,
        );
        for command in of_both {
            let error = match command[0] {
                "list" => cause.clone(),
                _ => format!("config: {cause}"),
            };
            names(command, &error, CORRECT_CONFIG, toml);
        }
        let (code, _, stderr) = run_cli(home, &["policy", "show"], "");
        assert_eq!((code, stderr.as_str()), (0, ""), "without the config");
    }
    std::fs::write(home.join(CONFIG_FILE), config).expect("fixture: the config is back");
    assert_eq!(run_cli(home, &["list"], "").0, 0, "whole again");
}

/// What helps follows the kind of the error: a policy that is missing comes back or gets a valid
/// one, and one that is too long, no text or no file is to be corrected; if the system refuses to
/// read a file, the message names the reason and no way out, for the policy as for the config.
#[test]
fn the_way_out_follows_the_kind_of_the_error() {
    use crate::cli_util::ReadError;
    use crate::config::ConfigError;
    let home = Path::new("/h");
    let place = "restore policy.json from your backup, or place a valid one in /h";
    let refused = || crate::sanitize::SafeDetail::new("x".to_owned());
    for (error, way) in [
        (ReadError::NotFound, Some(place)),
        (ReadError::TooLarge { limit: 1 }, Some(CORRECT_POLICY)),
        (ReadError::InvalidUtf8, Some(CORRECT_POLICY)),
        (ReadError::NotRegularFile, Some(CORRECT_POLICY)),
        (ReadError::MagicPath, None),
        (ReadError::Io(refused()), None),
    ] {
        let hint = crate::cli::unread_policy_hint(home, &error);
        assert_eq!(hint.as_deref(), way, "{error:?}");
    }
    let text = || "x".to_owned();
    for (error, way) in [
        (ConfigError::Parse(text()), Some(CORRECT_CONFIG)),
        (ConfigError::Validation(text()), Some(CORRECT_CONFIG)),
        (ConfigError::Io(text()), None),
    ] {
        assert_eq!(error.hint(), way, "{error:?}");
    }
}
