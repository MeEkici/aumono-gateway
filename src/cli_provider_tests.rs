//! The tests of `cli_provider`: only the helpers that several child modules call; the cells are in
//! the child modules. Included via `#[path]` in `cli_provider.rs` (`mod tests`; `super::` =
//! `cli_provider`).
//! ⛔ `use super::*` brings the names of the program into the child modules, where `super::…` goes
//! through this module. What a child module of the program opens only for cells comes with
//! `use super::<mod>::*`.

use super::*;
use super::{add::*, list::*, pin::*, remove::*, standing::*, stop::*, write::*};
use crate::cli::test_helpers::{anchor_mismatch, assert_line, unloadable_policy, TOO_SHORT};

// -- The child modules --

#[path = "cli_provider_add_tests.rs"]
mod add;

#[path = "cli_provider_remove_tests.rs"]
mod remove;

#[path = "cli_provider_unlock_tests.rs"]
mod unlock;

#[path = "cli_provider_secrets_tests.rs"]
mod secrets;

#[path = "cli_provider_plans_tests.rs"]
mod plans;

#[path = "cli_provider_write_core_tests.rs"]
mod write_core;

#[path = "cli_provider_messages_tests.rs"]
mod messages;

#[path = "cli_provider_pin_tests.rs"]
mod pin;

#[path = "cli_provider_pin_cmd_tests.rs"]
mod pin_cmd;

#[path = "cli_provider_door_core_tests.rs"]
mod door_core;

#[path = "cli_provider_rollback_tests.rs"]
mod rollback;

#[path = "cli_provider_daemon_tests.rs"]
mod daemon;

#[path = "cli_provider_list_tests.rs"]
mod list;

#[path = "cli_provider_custom_dialog_tests.rs"]
mod custom_dialog;

// -- Helpers that several child modules call --

/// Runs `gateway init` for the home `dir` with the passphrase TEST_PASS; the HMACs of its chain
/// need that passphrase too (I-45 (a)).
fn run_init(dir: &std::path::Path) {
    let (code, _, stderr) =
        crate::cli::test_helpers::run_cli(dir, &["init"], &crate::cli::test_helpers::init_stdin());
    assert_eq!(code, 0, "gateway init must succeed: {stderr}");
}

/// The answers in the guided setup that describe [`crate::config::tests::bearer_provider`].
fn bearer_block() -> super::CustomDescriptor {
    let own = crate::config::tests::bearer_provider();
    super::CustomDescriptor {
        host: own.host,
        port: own.port,
        api_path: own.meta.api_path,
        auth_header_name: own.meta.auth_header_name,
        auth_header_prefix: own.meta.auth_header_prefix,
        version_header_name: own.meta.version_header_name,
        api_version: own.meta.api_version,
        model_field_name: own.meta.model_field_name,
    }
}

/// The plan of `add` for the files of a home. It reads them as the command does
/// ([`super::read_files`]) and then calls the function of the program, for a template or an entry
/// in the config, or for `openai` without an entry with its block ([`bearer_block`]).
/// ⛔ Nothing is rebuilt here, so every cell with this plan notices a change in the
/// program.
fn plan_add_from_dir(dir: &std::path::Path, name: &str) -> AddPlan {
    let (config, _, policy) = super::read_files(dir).expect("fixture: load config and policy");
    let provider = crate::config::ProviderName::parse(name).expect("fixture: the name is valid");
    let subject_id = format!("uid:{}", unsafe { libc::getuid() });
    // ⛔ `match` and not `expect`, which would need a `Debug` for the error type of the program only
    // for this call.
    let prepared = match super::provider_add_prepare(&config, &policy, &provider) {
        Ok(prepared) => prepared,
        Err(rejected) => panic!("add must be possible: {}", rejected.message()),
    };
    let asked = name == "openai" && crate::config::find_provider(&config, name).is_none();
    match prepared.plan(asked.then(bearer_block), None, &subject_id) {
        Ok(plan) => plan,
        Err(rejected) => panic!("the add plan must exist: {}", rejected.message()),
    }
}

/// The new policy in a plan of `add`, which always has one.
fn add_plan_policy(plan: &AddPlan) -> &str {
    plan.change()
        .policy()
        .expect("fixture: add writes the policy")
        .json()
}

/// Config and policy as `add` would write them, read back from the bytes of the plan
/// (`plan_add_from_dir`), and the ids of the two capabilities, `ai` first.
fn apply_add_mutations(
    dir: &std::path::Path,
    name: &str,
) -> (
    crate::config::GatewayConfig,
    crate::policy_schema::Policy,
    String,
    String,
) {
    let plan = plan_add_from_dir(dir, name);
    let config: crate::config::GatewayConfig = match plan.change().config_toml() {
        Some(toml) => toml::from_str(toml).expect("the planned config parses"),
        // Without a change the config stays as it is in the home.
        None => crate::config::load(&dir.join(crate::cli_util::CONFIG_FILE))
            .expect("fixture: the config loads"),
    };
    let policy = crate::policy_schema::Policy::parse(add_plan_policy(&plan))
        .expect("the planned policy parses");
    let ids = super::ProviderIds::of(name);
    (config, policy, ids.cap_ai, ids.cap_egress)
}

/// Writes `policy` into the home `dir`.
fn write_policy(dir: &std::path::Path, policy: &crate::policy_schema::Policy) {
    let policy_path = dir.join(crate::cli_util::POLICY_FILE);
    let json = serde_json::to_string_pretty(policy).unwrap();
    crate::persist::atomic_write(&policy_path, json.as_bytes()).unwrap();
}

/// Enters the provider `name` into the config of a home that is set up, and asserts that it is
/// there.
///
/// ⛔ `init` leaves the list of providers EMPTY (`CORE_CHARTA` §4: an external provider is only used
/// after the user has allowed it), so a cell that NEEDS one in the config has to say so here. A
/// cell that expects a success would otherwise stay green and be about something else.
fn seed_provider(dir: &std::path::Path, name: &str) {
    let config_path = dir.join(crate::cli_util::CONFIG_FILE);
    let mut config = crate::config::load(&config_path).expect("seed: config must load");
    config.providers.push(match name {
        "anthropic" => crate::config::anthropic_descriptor(),
        "openai" => crate::config::tests::bearer_provider(),
        other => panic!("unknown provider in test seed: {other}"),
    });
    write_config(dir, &config);
    let reloaded = crate::config::load(&config_path).expect("seed: config must reload");
    assert!(
        crate::config::find_provider(&reloaded, name).is_some(),
        "seed: provider '{name}' MUST be in the config after the seed"
    );
}

/// Loads the chain of a test home with its key and the tail anchor ([`reload_test_audit`]); returns
/// both chain and key.
fn load_test_audit(dir: &std::path::Path) -> (crate::audit::KeyedChain, [u8; 32]) {
    let key =
        crate::cli::test_helpers::derive_test_hmac_key(dir, crate::secret_store::tests::TEST_PASS);
    let audit =
        reload_test_audit(dir, &key).expect("audit must load in a freshly initialised test home");
    (audit, key)
}

/// Loads the chain of a test home with `key` and the tail anchor under the lock of the audit
/// (`AuditLock::load`) and returns it without the lock.
fn reload_test_audit(
    dir: &std::path::Path,
    key: &[u8; 32],
) -> Result<crate::audit::KeyedChain, String> {
    let mut lock =
        crate::audit::AuditLock::acquire_blocking(&dir.join(crate::cli_util::AUDIT_FILE))
            .map_err(|e| e.to_string())?;
    let chain = lock.load(key).map_err(|e| e.to_string())?.into_chain();
    Ok(chain)
}

/// Writes `policy` to the disk, anchors it in `audit` with the function of
/// `gateway policy confirm`, saves the chain and returns the proof that the writing core asks for.
///
/// There is a proof only if the newest anchor is the hash of the file, or the fixture fails
/// here.
fn anchored_source(
    dir: &std::path::Path,
    policy: &crate::policy_schema::Policy,
    audit: &mut crate::audit::KeyedChain,
) -> crate::cli_util::AnchoredPolicySource {
    write_policy(dir, policy);
    let json =
        std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    crate::cli_util::anchor_policy(&json, audit, "uid:test")
        .expect("fixture: the source state can be anchored");
    audit
        .save_to_file(&dir.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the chain can be saved");
    crate::cli_util::verify_policy_anchor(&json, audit)
        .expect("FIXTURE CHECKS ITSELF: the source state is anchored")
}

/// The proof for the cells that call the core without a daemon: none was running.
const NO_DAEMON: super::DaemonStopped<'static> = super::DaemonStopped::for_test(false);

/// The operator as the one who writes, with a subject for tests and `CLI_UPDATE`.
fn cli_writer() -> super::AnchorWriter<'static> {
    super::AnchorWriter::operator("uid:test", &NO_DAEMON)
}

/// Confirms the `policy.json` on the disk with the command, as an operator has to after every
/// change by hand, and asserts exit 0.
fn confirm_policy(dir: &std::path::Path) {
    let pass = std::str::from_utf8(crate::secret_store::tests::TEST_PASS).unwrap();
    let (code, _, stderr) = crate::cli::test_helpers::run_cli(
        dir,
        &["policy", "confirm", "--confirm"],
        &format!("{pass}\n"),
    );
    assert_eq!(code, 0, "fixture: policy confirm: {stderr}");
}

/// Changes `policy.json` into another valid one (a limit of the first capability is higher by one),
/// as somebody without the passphrase can, and asserts that its hash differs. Returns the new text.
fn tamper_policy_file(dir: &std::path::Path) -> String {
    let path = dir.join(crate::cli_util::POLICY_FILE);
    let before = std::fs::read_to_string(&path).expect("policy.json is readable");
    let mut policy = crate::policy_schema::Policy::parse(&before).expect("policy.json is valid");
    policy
        .capabilities
        .first_mut()
        .expect("fixture: the policy has a capability")
        .limits
        .max_calls_per_minute += 1;
    write_policy(dir, &policy);
    let after = std::fs::read_to_string(&path).expect("policy.json is readable");
    assert_ne!(
        crate::policy::policy_hash(&before).expect("can be hashed before"),
        crate::policy::policy_hash(&after).expect("can be hashed after"),
        "FIXTURE CHECKS ITSELF: the change MUST turn the hash of the file"
    );
    after
}

/// The plan of `remove` for the files of a home: it loads them as the command does and then calls
/// the function of the program.
/// ⛔ Nothing is rebuilt here, so every cell with this plan notices a change in the
/// program.
fn remove_plan_from_dir(dir: &std::path::Path, name: &str) -> RemovePlan {
    let config = crate::config::load(&dir.join(crate::cli_util::CONFIG_FILE))
        .expect("fixture: the config loads");
    let policy_json = std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json is readable");
    let policy =
        crate::policy_schema::Policy::parse(&policy_json).expect("fixture: the policy is valid");
    let provider = crate::config::ProviderName::parse(name).expect("fixture: the name is valid");
    // ⛔ `match` and not `expect`, which would need a `Debug` for the error type of the program only
    // for this call.
    match super::provider_remove_plan(&config, &policy, &provider) {
        Ok(plan) => plan,
        Err(_) => panic!("there must be a plan"),
    }
}

/// Config and policy as they WOULD BE on the disk after the plan: the bytes go into a directory of
/// their own and are loaded as by the command; a config that does not change comes from the home
/// `dir`.
fn plan_state(
    dir: &std::path::Path,
    plan: &RemovePlan,
) -> (crate::config::GatewayConfig, crate::policy_schema::Policy) {
    let tmp = crate::test_support::tempdir().expect("fixture: tempdir");
    let config_path = match plan.change().config_toml() {
        Some(toml) => {
            let path = tmp.path().join(crate::cli_util::CONFIG_FILE);
            std::fs::write(&path, toml.as_bytes()).expect("fixture: config.toml");
            path
        }
        None => dir.join(crate::cli_util::CONFIG_FILE),
    };
    let config = crate::config::load(&config_path).expect("the planned config loads");
    let policy = crate::policy_schema::Policy::parse(
        plan.change()
            .policy()
            .expect("fixture: the policy changes")
            .json(),
    )
    .expect("the planned policy parses");
    (config, policy)
}

/// Writes `config` into the home `dir`.
fn write_config(dir: &std::path::Path, config: &crate::config::GatewayConfig) {
    let config_path = dir.join(crate::cli_util::CONFIG_FILE);
    let toml = crate::config::to_toml(config);
    crate::persist::atomic_write(&config_path, toml.as_bytes()).unwrap();
}

/// The checked name; the dialog takes only a `ProviderName`.
fn pname(name: &str) -> crate::config::ProviderName {
    crate::config::ProviderName::parse(name).expect(name)
}

/// The chain of a home that is set up, loaded with its HMAC key but without the check of the tail
/// anchor.
fn loaded_audit_with_key(dir: &std::path::Path) -> crate::audit::KeyedChain {
    let hmac_key =
        crate::cli::test_helpers::derive_test_hmac_key(dir, crate::secret_store::tests::TEST_PASS);
    crate::audit::KeyedChain::load_without_tail_anchor(
        &dir.join(crate::cli_util::AUDIT_FILE),
        &hmac_key,
    )
    .expect("the audit loads")
}

/// The block of a provider WITHOUT an auth header as it comes over the socket: eight fields, all of
/// them required.
fn custom_without_auth(host: &str) -> super::CustomDescriptor {
    serde_json::from_str(&format!(
        r#"{{"host":"{host}","port":443,"api_path":"/v1/chat","auth_header_name":"",
            "auth_header_prefix":"","version_header_name":"","api_version":"","model_field_name":"model"}}"#
    ))
    .expect("fixture: the block is valid")
}

/// Makes the chain of a home longer by `records` records of a kind that touches no anchor and no
/// state, and saves it with its tail anchor.
fn pad_chain(dir: &std::path::Path, records: usize) {
    let mut chain = loaded_audit_with_key(dir);
    for _ in 0..records {
        chain
            .append(&crate::audit::AuditEvent {
                event_kind: crate::audit::EventKind::ProxyRequestDeny,
                policy_hash: "none",
                subject_id: "fixture",
                action: "",
                decision: crate::audit::AuditDecision::Deny,
                reason_code: crate::audit::AuditReason::UidMismatch,
                detail: "fixture padding",
                resource_ref: "",
                provider: "",
                provider_model_id: "",
                token_in: 0,
                token_out: 0,
                token_total: 0,
                tls_info: None,
            })
            .expect("fixture: the chain takes the padding");
    }
    chain
        .save_to_file(&dir.join(crate::cli_util::AUDIT_FILE))
        .expect("fixture: the padded chain is saved");
}

/// The last `count` lines of `text`.
fn last_lines(text: &str, count: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(count)..].to_vec()
}

/// Config, policy and chain of the home as bytes.
fn config_policy_and_chain(d: &std::path::Path) -> [Vec<u8>; 3] {
    [
        crate::cli_util::CONFIG_FILE,
        crate::cli_util::POLICY_FILE,
        crate::cli_util::AUDIT_FILE,
    ]
    .map(|name| std::fs::read(d.join(name)).expect("fixture: a file of the home reads"))
}

/// The message of a plan whose policy would be above the cap for reading.
fn policy_over_the_read_limit() -> String {
    format!(
        "file too large: {} exceeds the read limit of {} bytes",
        crate::cli_util::POLICY_FILE,
        crate::cli_util::MAX_POLICY_JSON_BYTES
    )
}

/// The cap for reading the policy, in bytes.
fn policy_read_limit() -> usize {
    usize::try_from(crate::cli_util::MAX_POLICY_JSON_BYTES).expect("fixture: the limit fits")
}

/// The policy in the home.
fn home_policy(dir: &std::path::Path) -> crate::policy_schema::Policy {
    let json = std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE))
        .expect("fixture: policy.json");
    crate::policy_schema::Policy::parse(&json).expect("fixture: the policy loads")
}

/// ANOTHER policy than `base` as JSON, whose first capability allows one more call per minute; a
/// second operator confirms it.
fn a_different_policy_json(base: &crate::policy_schema::Policy) -> String {
    let mut moved = base.clone();
    moved
        .capabilities
        .first_mut()
        .expect("fixture: the policy has a capability")
        .limits
        .max_calls_per_minute += 1;
    serde_json::to_string_pretty(&moved).expect("fixture: it serializes")
}

/// Anchors ANOTHER policy than `base` in `audit`, as a second operator does with `policy confirm`
/// while the operation is still running. After that the proof of the operation is about a policy
/// that is not the newest any more.
fn anchor_a_different_policy(
    base: &crate::policy_schema::Policy,
    audit: &mut dyn crate::audit::AuditSink,
) {
    crate::cli_util::anchor_policy(&a_different_policy_json(base), audit, "uid:other")
        .expect("fixture: the other state can be anchored");
}

/// The refusal of the writing core in `dir` if the chain has confirmed another policy than `base`
/// since the proof was made ([`anchor_a_different_policy`]).
fn moved_anchor_refusal(dir: &std::path::Path, base: &crate::policy_schema::Policy) -> String {
    let file =
        std::fs::read_to_string(dir.join(crate::cli_util::POLICY_FILE)).expect("policy.json");
    format!(
        "policy anchor: {}",
        anchor_mismatch(&a_different_policy_json(base), &file)
    )
}

/// The second operator on the DISK: loads the chain, anchors another policy
/// (`anchor_a_different_policy`) and saves it under the lock of the audit, as `policy confirm` does
/// while a core is between its check and its save. Returns the hash of that anchor.
fn anchor_a_different_policy_on_disk(
    dir: &std::path::Path,
    base: &crate::policy_schema::Policy,
) -> String {
    let audit_path = dir.join(crate::cli_util::AUDIT_FILE);
    let mut foreign = loaded_audit_with_key(dir);
    anchor_a_different_policy(base, &mut foreign);
    let mut lock =
        crate::audit::AuditLock::acquire_blocking(&audit_path).expect("fixture: audit lock");
    let mut foreign = lock.hold(foreign);
    foreign
        .save_to_file(&audit_path)
        .expect("fixture: the other confirmation is saved");
    crate::audit::last_policy_anchor(&foreign)
        .expect("fixture: the anchor is readable")
        .expect("fixture: the anchor is present")
}

/// Asserts what is on the disk and in memory after an anchor was refused: the anchor of the other
/// operator is still the newest, the last record is the rollback of the operation with
/// `ANCHOR_FAILED`, and the own anchor (`own_detail`) is neither in memory nor on the disk.
fn assert_own_anchor_discarded_behind_a_foreign_one(
    dir: &std::path::Path,
    audit: &crate::audit::KeyedChain,
    foreign_hash: &str,
    action: &str,
    own_detail: &str,
) {
    let disk = loaded_audit_with_key(dir);
    assert_eq!(
        crate::audit::last_policy_anchor(&disk)
            .expect("the anchor is readable")
            .as_deref(),
        Some(foreign_hash),
        "the foreign anchor stays the youngest"
    );
    let last = disk.records().last().expect("the chain carries records");
    assert_eq!(
        (
            last.event_kind.as_str(),
            last.action.as_str(),
            last.decision.as_str(),
            last.reason_code.as_str(),
        ),
        ("PROVIDER_ROLLBACK", action, "error", "ANCHOR_FAILED"),
        "the rolled back operation is the last record"
    );
    for (chain, place) in [(&disk, "disk"), (audit, "memory")] {
        assert!(
            !chain
                .records()
                .iter()
                .any(|r| r.event_kind == "POLICY_UPDATED" && r.detail == own_detail),
            "the own anchor is discarded ({place})"
        );
    }
}
