//! The routes of the administration that read (status, chain, policy, providers, door), the three
//! that confirm the policy, rotate the chain and switch the kill switch, and those that check the
//! chain and list its archives. Secrets, providers, destinations and settings are written by
//! `proxy_secret_routes.rs` and its child modules.
//!
//! A child module of `proxy` (`mod admin_routes`), whose private items it sees through
//! `use super::*`; `pub(super)` is what `proxy`, its other children or its cells need. The gate for
//! the UID stands before it, in `process_request`.

use super::*;
use crate::audit::{ChainSnapshot, Verified};

/// When a tool last used the door, as `GET /status` names it ([`door_use`]).
#[derive(serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum DoorUse {
    /// At the time `ts`.
    Used { ts: String },
    /// Never since the setup.
    Never,
    /// The chain has no use of the door and does not go back to the setup.
    NotInChain,
}

/// The last use of the door in the live chain `records`: the youngest `TUNNEL_OPEN` under
/// [`DOOR_SUBJECT_ID`], allowed or denied; the door books it only after the login. Without one it
/// is `Never` only if the first record is the setup: after a rotation and after a reset the chain
/// begins with another.
///
/// Only the time is filtered, since nobody checks its format when it is written.
fn door_use(records: &[crate::audit::AuditRecord]) -> DoorUse {
    let used = records.iter().rev().find(|record| {
        record.event_kind == EventKind::TunnelOpen.as_str() && record.subject_id == DOOR_SUBJECT_ID
    });
    match (used, records.first()) {
        (Some(record), _) => DoorUse::Used {
            ts: crate::sanitize::sanitize_cli_echo(&record.ts),
        },
        (None, Some(first)) if first.event_kind == EventKind::GatewayInit.as_str() => {
            DoorUse::Never
        }
        (None, _) => DoorUse::NotInChain,
    }
}

/// `GET /status`: the checked state in memory. It names the anchor of the policy, the kill switch,
/// the chain with how full it is (the counter by which the cap decides, and the normal cap), the
/// last use of the door ([`door_use`]), and whether a session is open.
///
/// 1. The chain is brought up to the state on disk, so records of the CLI are visible (with a busy
///    flock it stays at the state in memory, see `merge_chain_from_disk`). If that does not
///    complete: 503, and the kill switch is not touched.
/// 2. The kill switch is reloaded from its file ([`reload_kill_switch`]), so the answer names the
///    state that the next decision will apply.
///
/// It books only a change of the kill switch and nothing else, since requests could flood the
/// audit. An anchor that cannot be derived is an error and never a guess, as in
/// `cli_status.rs::cmd_status`.
pub(super) fn handle_status(state: &ProxyState, active: &ActivePolicy) -> ProxyResponse {
    let merged = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        merge_chain_from_disk(&mut audit, &state.audit_path, &state.output)
    };
    if merged.is_err() {
        return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
    }
    reload_kill_switch(state);
    let (anchor, ks_seq, records, last_seq, total_bytes, door_use) = {
        let audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        // An anchor that cannot be derived (the pivot of a rotation or a record of the kill switch
        // with a broken format): the cause goes to the output, the fixed sentence to the client.
        let anchor = match crate::audit::last_policy_anchor(&audit) {
            Ok(a) => a,
            Err(e) => {
                state.output.diag(format_args!(
                    "error: status: policy anchor: {}",
                    crate::sanitize::sanitize_cli_echo(&e)
                ));
                return ProxyResponse::error(ErrorCode::InternalError, "policy anchor unreadable");
            }
        };
        let ks_seq = match kill_switch::last_kill_switch_seq(&audit) {
            Ok(s) => s,
            Err(e) => {
                state.output.diag(format_args!(
                    "error: status: kill-switch anchor: {}",
                    crate::sanitize::sanitize_cli_echo(&e.to_string())
                ));
                return ProxyResponse::error(
                    ErrorCode::InternalError,
                    "kill-switch anchor unreadable",
                );
            }
        };
        (
            anchor,
            ks_seq,
            audit.len() as u64,
            audit.records().last().map(|r| r.seq),
            audit.total_bytes(),
            door_use(audit.records()),
        )
    };
    let active_hash = active.checked.checked_policy().hash();
    ProxyResponse::ok(
        200,
        serde_json::json!({
            "pid": std::process::id(),
            "policy": {
                "hash": active_hash,
                "generation": active.generation,
                "offline_mode": active.checked.policy().network.offline_mode,
                "cap_regime": active.checked.policy().audit.cap_regime,
                "anchor_matches": anchor.as_deref() == Some(active_hash),
            },
            "kill_switch": {
                "active": state.kill_switch.is_active(),
                "ks_seq": ks_seq,
            },
            "audit": {
                "records": records,
                "last_seq": last_seq,
                "verified": true,
                "total_bytes": total_bytes,
                "normal_cap_bytes": crate::audit::AUDIT_NORMAL_CAP_BYTES,
                "door_use": door_use,
            },
            "session": { "unlocked": state.admin.unlocked() },
        }),
    )
}

/// `GET /audit/query?from=&limit=`: the records from `from` on, at most `limit`; `next` is the seq
/// of the first one not delivered, or `null`.
///
/// It only reads and books nothing. The records come from the chain in memory after the merge (with
/// a busy flock without it, see `merge_chain_from_disk`).
pub(super) fn handle_audit_query(from: u64, limit: u32, state: &ProxyState) -> ProxyResponse {
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if merge_chain_from_disk(&mut audit, &state.audit_path, &state.output).is_err() {
        return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
    }
    let mut page = Vec::with_capacity(limit as usize);
    let mut next = None;
    for record in audit.records().iter().filter(|r| r.seq >= from) {
        if page.len() == limit as usize {
            next = Some(record.seq);
            break;
        }
        // There is no arm for an error: it could never be reached.
        #[expect(
            clippy::expect_used,
            reason = "an `AuditRecord` is plain data: serializing it never fails"
        )]
        page.push(
            serde_json::to_value(record)
                .expect("AuditRecord is plain data: serialization cannot fail"),
        );
    }
    ProxyResponse::ok(200, serde_json::json!({ "records": page, "next": next }))
}

// -- The routes that read --
//
// They only read: the route itself books nothing (I-3 (i); requests could flood the audit, as with
// `/status`), and the save at the end of the connection (`persist_audit`) stays. The files lie next
// to that of the audit. The cores and checks are THE SAME as in the CLI
// (`cli_util::policy_summary`, `Policy::parse`, `policy::policy_hash`,
// `cli_provider::provider_listing`, `cli_provider::provider_preview` from the plans of the CLI):
// nothing is made in a second place.

/// What `GET /admin/policy` says about the FILE of the policy. `valid` has the hash, the summary
/// and whether the youngest policy anchor of the chain means THIS file (the question of
/// `policy confirm`); `invalid` and `unreadable` have the filtered reason, and the other fields are
/// null.
#[derive(serde::Serialize)]
struct PolicyFileView {
    state: &'static str,
    detail: Option<String>,
    hash: Option<String>,
    summary: Option<crate::cli_util::PolicySummary>,
    anchor_matches: Option<bool>,
}

fn policy_file_view(
    loaded: &Result<PolicyFile, PolicyFileError>,
    anchor: Option<&str>,
) -> PolicyFileView {
    match loaded {
        Ok(file) => PolicyFileView {
            state: "valid",
            detail: None,
            anchor_matches: Some(anchor == Some(file.json.hash())),
            summary: Some(crate::cli_util::policy_summary(&file.policy)),
            hash: Some(file.json.hash().to_owned()),
        },
        Err(e) => PolicyFileView {
            state: e.state,
            detail: Some(crate::sanitize::sanitize_cli_echo(&e.detail)),
            hash: None,
            summary: None,
            anchor_matches: None,
        },
    }
}

/// What `GET /admin/policy` says about the FILE of the config, with the loader of the reload:
/// `valid`, `unreadable` if it cannot be read, `invalid` if parsing or checking it fails; the last
/// two with the filtered reason.
#[derive(serde::Serialize)]
struct ConfigFileView {
    state: &'static str,
    detail: Option<crate::sanitize::SafeDetail>,
}

fn config_file_view(
    loaded: &Result<crate::config::CheckedConfig, crate::config::ConfigError>,
) -> ConfigFileView {
    use crate::config::ConfigError;
    let (state, detail) = match loaded {
        Ok(_) => ("valid", None),
        Err(ConfigError::Io(detail)) => ("unreadable", Some(detail)),
        Err(ConfigError::Parse(detail) | ConfigError::Validation(detail)) => {
            ("invalid", Some(detail))
        }
    };
    ConfigFileView {
        state,
        detail: detail.map(crate::sanitize::SafeDetail::new),
    }
}

/// The FILE of the policy as a whole. Bytes, hash and parsed policy belong together, since the hash
/// names the state under which the policy holds: the records of the egress have it when a pin is
/// fetched, and the route that reads compares it with the anchor.
pub(super) struct PolicyFile {
    /// The bytes that were read and their hash as ONE value: an operation on a provider compares
    /// EXACTLY these with the anchor, without reading or computing a second time.
    pub(super) json: crate::policy::HashedPolicyJson<'static>,
    pub(super) policy: crate::policy_schema::Policy,
    /// The checked entries of the allowlist from the same load; fetching a fingerprint takes its
    /// destination from here.
    pub(super) destinations: Vec<std::sync::Arc<crate::policy_schema::CheckedDestination>>,
}

/// Why the file of the policy could not be loaded: `state` is `unreadable` or `invalid`, as the
/// routes that read say it, and `detail` is the RAW cause. Whoever takes it words it and filters
/// it.
pub(super) struct PolicyFileError {
    state: &'static str,
    pub(super) detail: String,
}

/// Reads, hashes and parses `policy.json` with the checked entries of its allowlist, for
/// `GET /admin/policy` and the two routes for pins.
///
/// The hash comes BEFORE the schema, as in `policy hash`: what is no JSON fails there. After that
/// nothing about the hash can fail: every depth that `Policy::parse_with_destinations` lets through
/// (the same check as `Policy::parse`) is far below the limit of the canonical form.
pub(super) fn load_policy_file(path: &std::path::Path) -> Result<PolicyFile, PolicyFileError> {
    let bytes =
        crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_POLICY_JSON_BYTES)
            .map_err(|e| PolicyFileError {
                state: "unreadable",
                detail: e.to_string(),
            })?;
    let json = crate::policy::HashedPolicyJson::of(bytes).map_err(|detail| PolicyFileError {
        state: "invalid",
        detail,
    })?;
    let (policy, destinations) = crate::policy_schema::Policy::parse_with_destinations(json.json())
        .map_err(|e| PolicyFileError {
            state: "invalid",
            detail: e.to_string(),
        })?;
    Ok(PolicyFile {
        json,
        policy,
        destinations,
    })
}

/// The confirmation of the policy of the youngest anchor, as `GET /admin/policy` names it: the kind,
/// time and subject of its record, or that this lies in an archive.
#[derive(serde::Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
enum ConfirmationView {
    Recorded {
        kind: String,
        ts: String,
        subject_id: String,
    },
    Archived,
}

/// `confirmation` as the route names it.
///
/// Only the time is filtered, since nobody checks its format when it is written. The subject is
/// cleaned when it is written (`push_record`), and the kind is one of the constants that the reader
/// accepts.
fn confirmation_view(confirmation: &crate::audit::Confirmation<'_>) -> ConfirmationView {
    match confirmation {
        crate::audit::Confirmation::Recorded(record) => ConfirmationView::Recorded {
            kind: record.event_kind.clone(),
            ts: crate::sanitize::sanitize_cli_echo(&record.ts),
            subject_id: record.subject_id.clone(),
        },
        crate::audit::Confirmation::Archived => ConfirmationView::Archived,
    }
}

/// `GET /admin/policy`: the FILE of the policy (state, hash, summary, whether the anchor means it)
/// and that of the config (state), next to what is in force (hash, generation, summary). Besides:
/// - `confirmation`: who confirmed the policy of the youngest anchor and when, never a start or a
///   reload (`audit_anchor.rs::policy_confirmation`); `null` without an anchor.
/// - `changes`: every place where the two files differ from what is in force and what is bound;
///   `null` if one of them does not load.
///
/// The merge and the anchor come FIRST, whatever the state of the files, as with `/status`: 503 if
/// the merge does not complete, 500 if the anchor cannot be derived. So it never judges by a state
/// in memory that contradicts the disk.
pub(super) fn handle_policy_show(state: &ProxyState, active: &ActivePolicy) -> ProxyResponse {
    let (anchor, confirmation) = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        if merge_chain_from_disk(&mut audit, &state.audit_path, &state.output).is_err() {
            return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
        }
        let read = crate::audit::last_policy_anchor(&audit).and_then(|anchor| {
            let confirmation = crate::audit::policy_confirmation(&audit)?;
            Ok((anchor, confirmation.as_ref().map(confirmation_view)))
        });
        match read {
            Ok(seen) => seen,
            Err(e) => {
                state.output.diag(format_args!(
                    "error: policy show: policy anchor: {}",
                    crate::sanitize::sanitize_cli_echo(&e)
                ));
                return ProxyResponse::error(ErrorCode::InternalError, "policy anchor unreadable");
            }
        }
    };
    let policy_file = load_policy_file(&policy_file_path(state));
    let config_file = crate::config::load_checked(&config_file_path(state));
    let changes = match (&policy_file, &config_file) {
        (Ok(policy), Ok(config)) => Some(crate::cli_util::config_policy_changes(
            &active.checked,
            &state.admin.bound(),
            &policy.policy,
            policy.json.hash(),
            config.config(),
        )),
        _ => None,
    };
    // There is no arm for an error: the views are plain data (strings, numbers, booleans, Option,
    // Vec), which always serialize, as `json!` demands of its values.
    let active_hash = active.checked.checked_policy().hash();
    ProxyResponse::ok(
        200,
        serde_json::json!({
            "file": policy_file_view(&policy_file, anchor.as_deref()),
            "config": config_file_view(&config_file),
            "active": {
                "hash": active_hash,
                "generation": active.generation,
                "summary": crate::cli_util::policy_summary(active.checked.policy()),
            },
            "confirmation": confirmation,
            "changes": changes,
        }),
    )
}

/// `{ "valid": false, "detail": <filtered> }`: the verdict about a candidate that validate or hash
/// refuses. It goes out with 200, since it is a verdict about the candidate and not a wrong
/// request.
fn candidate_rejected(detail: &str) -> serde_json::Value {
    serde_json::json!({
        "valid": false,
        "detail": crate::sanitize::sanitize_cli_echo(detail),
    })
}

/// `POST /admin/policy/validate`: puts the candidate in the body through EXACTLY `Policy::parse`
/// (schema and meaning, as `policy validate` does). Valid: `valid: true` and the summary; otherwise
/// `valid: false` and the reason, also if it is no UTF-8.
pub(super) fn handle_policy_validate(body: &[u8]) -> ProxyResponse {
    let verdict = std::str::from_utf8(body)
        .map_err(|_| "invalid UTF-8".to_string())
        .and_then(|text| crate::policy_schema::Policy::parse(text).map_err(|e| e.to_string()));
    ProxyResponse::ok(
        200,
        match verdict {
            Ok(policy) => serde_json::json!({
                "valid": true,
                "summary": crate::cli_util::policy_summary(&policy),
            }),
            Err(detail) => candidate_rejected(&detail),
        },
    )
}

/// `POST /admin/policy/hash`: the hash of the candidate, made as in `policy hash`
/// (`policy::policy_hash`: the canonical JSON; it need not fit the schema of a policy). If it is no
/// JSON: `valid: false`.
pub(super) fn handle_policy_hash(body: &[u8]) -> ProxyResponse {
    let hash = std::str::from_utf8(body)
        .map_err(|_| "invalid UTF-8".to_string())
        .and_then(crate::policy::policy_hash);
    ProxyResponse::ok(
        200,
        match hash {
            Ok(policy_hash) => serde_json::json!({ "policy_hash": policy_hash }),
            Err(detail) => candidate_rejected(&detail),
        },
    )
}

/// The verdict that the files of the administration do not load: `state` is `unreadable` or
/// `invalid`, `detail` is filtered and names the file first. The routes that read send it as the
/// body (200), `{"state": …, "detail": …}`; list and door add what is in force
/// ([`ProvidersUnread`], [`DoorUnread`]). The routes that write take `detail` as the reason of
/// their failure.
///
/// ⛔ It is a type and not a JSON value: nobody has to look a field up or keep a text ready for the
/// case that it is missing. It cannot be missing.
#[derive(serde::Serialize)]
pub(super) struct AdminFileVerdict {
    state: &'static str,
    pub(super) detail: String,
}

/// `config.toml` and `policy.json` as `gateway list` reads them
/// (`cli_provider::load_listing_files`, with the bytes of the policy that were read); if they do
/// not load, an [`AdminFileVerdict`].
pub(super) fn admin_listing_files(
    state: &ProxyState,
) -> Result<crate::cli_provider::ListingFiles, AdminFileVerdict> {
    use crate::cli_provider::ListingLoadError;
    crate::cli_provider::load_listing_files(&config_file_path(state), &policy_file_path(state))
        .map_err(|e| {
            let (file_state, detail) = match e {
                ListingLoadError::ConfigRead(e) => ("unreadable", format!("config: {e}")),
                ListingLoadError::ConfigParse(e) => ("invalid", format!("config: {e}")),
                // `ConfigError` names the step itself ("config validation: …").
                ListingLoadError::ConfigValidation(e) => ("invalid", e.to_string()),
                ListingLoadError::PolicyRead(e) => ("unreadable", format!("policy: {e}")),
                ListingLoadError::PolicyParse(e) => ("invalid", format!("policy: {e}")),
            };
            AdminFileVerdict {
                state: file_state,
                detail: crate::sanitize::sanitize_cli_echo(&detail),
            }
        })
}

/// The answer of `GET /admin/providers`: what the files say, and the providers with a note. About a
/// certificate: those with one under the hash in force
/// ([`AdminState::certificates_changed_under`]). About a key: only providers of the files that take
/// theirs from the secret store ([`AdminState::key_fails`]), in the order of the config.
#[derive(serde::Serialize)]
struct ProvidersAnswer {
    #[serde(flatten)]
    listing: crate::cli_provider::ProviderListing,
    certificate_changed: Vec<String>,
    key_failed: Vec<String>,
}

/// The answer of `GET /admin/providers` if the files do not load: the verdict, and the providers in
/// force that take their key from the secret store (`cli_provider::keyed_providers`), which depend
/// on no file.
#[derive(serde::Serialize)]
struct ProvidersUnread {
    #[serde(flatten)]
    verdict: AdminFileVerdict,
    active_keyed: Vec<String>,
}

/// `GET /admin/providers`: `gateway list` as JSON, from THE SAME files and made in the same way
/// (`cli_provider::provider_listing`). The daemon reports itself as running and adds the providers
/// with a note about a failure at the pin or at the key. If the files do not load, the answer names
/// next to the verdict which providers in force take their key from the secret store
/// ([`ProvidersUnread`]).
pub(super) fn handle_provider_list(state: &ProxyState) -> ProxyResponse {
    ProxyResponse::ok(
        200,
        // There is no arm for an error: the answer is plain data, as in `handle_policy_show`.
        match admin_listing_files(state) {
            Ok(files) => serde_json::json!(ProvidersAnswer {
                listing: crate::cli_provider::provider_listing(&files.config, &files.policy, true),
                certificate_changed: state
                    .admin
                    .certificates_changed_under(state.active().checked.checked_policy().hash()),
                key_failed: crate::cli_provider::keyed_providers(&files.config)
                    .into_iter()
                    .filter(|name| state.admin.key_fails(name))
                    .collect(),
            }),
            Err(verdict) => serde_json::json!(ProvidersUnread {
                verdict,
                active_keyed: crate::cli_provider::keyed_providers(state.active().checked.config()),
            }),
        },
    )
}

/// The answer of `GET /admin/door`: what the files say, and the port on which the door listens. The
/// files can name another one, which holds only from the next start on.
#[derive(serde::Serialize)]
struct DoorAnswer {
    #[serde(flatten)]
    listing: crate::cli_provider::door::DoorListing,
    bound_port: Option<std::num::NonZeroU16>,
}

/// The answer of `GET /admin/door` if the files do not load: the verdict, and the port on which the
/// door listens, which depends on no file.
#[derive(serde::Serialize)]
struct DoorUnread {
    #[serde(flatten)]
    verdict: AdminFileVerdict,
    bound_port: Option<std::num::NonZeroU16>,
}

/// `GET /admin/door`: the state of door and destinations, from THE SAME files as
/// `GET /admin/providers` and analysed as in `gateway door show` and `gateway tunnel list`
/// (`cli_door_show.rs::door_listing`), and the bound port, also next to the verdict if the files do
/// not load. ⛔ Never a token and never its check value.
pub(super) fn handle_door_show(state: &ProxyState) -> ProxyResponse {
    let bound_port = state.admin.bound().door_port();
    ProxyResponse::ok(
        200,
        // There is no arm for an error: the answer is plain data, as in `handle_policy_show`.
        match admin_listing_files(state) {
            Ok(files) => serde_json::json!(DoorAnswer {
                listing: crate::cli_provider::door::door_listing(&files.config, &files.policy),
                bound_port,
            }),
            Err(verdict) => serde_json::json!(DoorUnread {
                verdict,
                bound_port
            }),
        },
    )
}

/// `GET /admin/providers/preview?name=`: what is there, and what the plans of `add` and `remove`
/// say (`cli_provider::provider_preview`), for this name and the subject that asks. The name was
/// checked with the head of the request; the type `config::ProviderName` carries that.
pub(super) fn handle_provider_preview(
    name: &crate::config::ProviderName,
    subject_id: &str,
    state: &ProxyState,
) -> ProxyResponse {
    ProxyResponse::ok(
        200,
        match admin_listing_files(state) {
            Ok(files) => {
                serde_json::json!(crate::cli_provider::provider_preview(
                    &files.config,
                    &files.policy,
                    name,
                    subject_id
                ))
            }
            Err(verdict) => serde_json::json!(verdict),
        },
    )
}

/// `GET /admin/audit/fingerprint`: the LAST record of the chain after the merge (503 as with
/// `/status`) with its seq, record_hash and ts, and the number of records. For an empty chain
/// `records` is 0 and the fields of the record are null.
///
/// There is no field for the HMAC: the daemon always checks with its key, since it cannot start
/// without a root file (`cli_boot.rs::boot_i1_state_dir_and_forensics` demands a home that is set
/// up), and the check of the chain does not read the stored `hmac_present`
/// (`audit_hash.rs::verify_record_step`).
///
/// Only the time is filtered, since nobody checks its format when it is written. The chain computes
/// the hash itself when it writes a record, and checks it again when it is loaded.
pub(super) fn handle_audit_fingerprint(state: &ProxyState) -> ProxyResponse {
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    if merge_chain_from_disk(&mut audit, &state.audit_path, &state.output).is_err() {
        return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
    }
    let last = audit.records().last();
    ProxyResponse::ok(
        200,
        serde_json::json!({
            "seq": last.map(|r| r.seq),
            "record_hash": last.map(|r| r.record_hash.clone()),
            "ts": last.map(|r| crate::sanitize::sanitize_cli_echo(&r.ts)),
            "records": audit.len(),
        }),
    )
}

// -- Confirming, rotating, checking --
//
// Three routes behind the gates for the UID and for the session. The locks: `merge_and_save` and
// `rotate_now` take the flock themselves, waiting; the check of the chain holds it for the merge
// and for fixing the state that it then scans without any lock. Events that are not exempt from the
// cap are appended under the mutex WITHOUT the flock. A denial is booked and stage 4 of I-3 is
// started AFTER the mutex is released, since both helpers take it themselves.

/// How a confirmation ended ([`handle_policy_confirm`]): decided under the mutex, booked OUTSIDE
/// it.
enum ConfirmOutcome {
    /// The youngest anchor means this file already: there is nothing to do and no record
    /// (`POLICY_SPEC` §3.3).
    AlreadyAnchored,
    /// Anchored and saved, with the hash of the file.
    Anchored(String),
    /// It cannot be anchored (because of the file, the hash, the anchor or the schema), or it is
    /// not the state that was shown: 403 and a record.
    Rejected(String),
    /// Stage 4 of I-3 (the anchor could not be appended or saved): 503 with the sentence of the
    /// cause, and the daemon stops. `context` is for the line and the record.
    AuditFailure {
        context: &'static str,
        cause: StopCause,
    },
}

/// The hash that was shown, from the body `{"policy_hash": "<64 hex>"}`. `None` if it is no JSON,
/// an array, if a field is missing, unknown or there twice, or if the value has another form.
fn shown_hash_of(body: &[u8]) -> Option<ShownPolicyHash> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfirmBody {
        policy_hash: String,
    }
    let body = serde_json::from_slice::<crate::object_form::Object<ConfirmBody>>(body).ok()?;
    ShownPolicyHash::parse(body.into_inner().policy_hash)
}

/// The refusal if the bytes that were read are not the state that was shown, with the same sentence
/// as for an anchor that was overtaken. `None`: they are that state (`is_shown_by` of the hash that
/// was shown).
fn shown_state_refusal(json: &str, shown: &ShownPolicyHash) -> Option<ConfirmOutcome> {
    (!shown.is_shown_by(json)).then(|| {
        ConfirmOutcome::Rejected(crate::cli_util::POLICY_CHANGED_DURING_CONFIRMATION.to_string())
    })
}

/// `POST /admin/policy/confirm`: anchors the FILE of the policy through THE SAME core as
/// `policy confirm` (`cli_util::anchor_policy`: hash, parse, then `POLICY_ACTIVATED` and the events
/// of `POLICY_SPEC` §4.9), with the id of the operator.
///
/// The body names the hash that the client has shown (`file.hash` from `GET /admin/policy`). The
/// file is anchored only if its hash is the same; otherwise the handler refuses with the sentence
/// for an anchor that was overtaken (`POLICY_SPEC` §3.4 »Bestaetigung«). A body in another form is
/// a wrong request (400, `INVALID_JSON`), checked after the gate for the session.
///
/// ⛔ Anchored does not mean in force (`POLICY_SPEC` §3.3): the GUI calls `gateway.reload` after it.
/// The answer has no note about that.
///
/// Under the mutex, in this order:
/// 1. Read the file. The routes that change providers and door write and anchor it under this
///    mutex; a state read before it could overtake such a change.
/// 2. Compare it with the hash that was shown.
/// 3. The merge, under the flock.
/// 4. `activate_policy_verified`: if it is anchored already, there is nothing to do.
/// 5. Append WITHOUT the flock: the events of §4.9 are not exempt from the cap, and a rotation at
///    the cap takes the flock itself (as in `reload_policy`).
/// 6. Save, under the flock.
///
/// LIMIT (declared): `policy confirm` of the CLI and this handler on the same file at the same time
/// anchor the same hash twice. The two anchors are the same, so that changes nothing.
///
/// ⛔ If someone else confirms ANOTHER policy meanwhile, the save refuses the anchor, or the merge
/// of a rotation at the cap does so while appending (`AuditError::AnchorConflict`): it is discarded
/// and refused, and the daemon goes on (`POLICY_SPEC` §3.4 »Gleichzeitige Anker«). If appending
/// fails for another reason, the handler discards the incomplete state and stops the daemon (stage
/// 4 of I-3).
pub(super) fn handle_policy_confirm(
    subject_id: &str,
    action: &str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    handle_policy_confirm_with(
        subject_id,
        action,
        bearer,
        body,
        state,
        |path| {
            crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_POLICY_JSON_BYTES)
        },
        |json, audit, subject| crate::cli_util::anchor_policy(json, audit, subject),
        |audit, path| audit.merge_and_save(path),
    )
}

/// [`handle_policy_confirm`] with the reading of the file, the anchoring and the save handed in: in
/// the program `cli_util::read_file_bounded_string`, `cli_util::anchor_policy` and the merge under
/// the flock of the audit. A cell hands in a read that checks whether it runs under the mutex, or
/// an anchoring and a save that store an anchor of someone else first.
#[expect(
    clippy::too_many_arguments,
    reason = "the route with the reading, the anchoring and the save handed in; cells hand in their own"
)]
pub(super) fn handle_policy_confirm_with(
    subject_id: &str,
    action: &str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
    read: impl FnOnce(&std::path::Path) -> Result<String, crate::cli_util::ReadError>,
    anchor: impl FnOnce(
        &str,
        &mut KeyedChain,
        &str,
    ) -> Result<String, crate::cli_util::PolicyActivationError>,
    persist: impl FnOnce(&mut KeyedChain, &std::path::Path) -> Result<(), crate::audit::SaveError>,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    const BODY_SHAPE: &str = "confirm body must be {\"policy_hash\": \"<64 hex>\"}";
    let Some(shown) = shown_hash_of(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let outcome = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        let json = match read(&policy_file_path(state)) {
            Ok(s) => s,
            Err(e) => {
                // Booking the refusal takes the mutex itself.
                drop(audit);
                let outcome = ConfirmOutcome::Rejected(format!("cannot read policy: {e}"));
                return confirm_response(state, subject_id, action, outcome);
            }
        };
        if let Some(refusal) = shown_state_refusal(&json, &shown) {
            drop(audit);
            return confirm_response(state, subject_id, action, refusal);
        }
        // This merge writes no record of the confirmation. If it fails, that is no reason for the
        // stop of stage 4 of I-3, even if it has changed the disk already
        // (`SaveError::Unfinished`): the memory follows the disk, and no record is lost. Only a
        // failure AFTER the anchor was appended would leave a record that is not on disk
        // (AuditFailure below).
        if let Err(e) = audit.merge_and_save(&state.audit_path) {
            report_refusal_cause(&state.output, PREMERGE_NOT_COMPLETED, &e);
            return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
        }
        use crate::cli_util::PolicyActivationError as E;
        match crate::cli_util::activate_policy_verified(&json, &audit, &RateCounters::new()) {
            Ok(_) => ConfirmOutcome::AlreadyAnchored,
            Err(E::AnchorMismatch { .. } | E::NoAnchor) => {
                let mark = audit.mark();
                match anchor(&json, &mut audit, subject_id) {
                    Ok(hash) => match persist(&mut audit, state.audit_path.as_path()) {
                        Ok(()) => ConfirmOutcome::Anchored(hash),
                        // An anchor of someone else for another policy since the merge: discard the
                        // own one from the mark on and refuse; the daemon goes on.
                        Err(crate::audit::SaveError::Unwritten(
                            crate::audit::AuditError::AnchorConflict,
                        )) => {
                            audit.discard_unsaved_from(mark);
                            ConfirmOutcome::Rejected(
                                crate::cli_util::POLICY_CHANGED_DURING_CONFIRMATION.to_string(),
                            )
                        }
                        Err(e) => ConfirmOutcome::AuditFailure {
                            context: "POLICY_ACTIVATED save",
                            cause: StopCause::Persist(e),
                        },
                    },
                    // Appending failed: discard the incomplete state from the mark on. If the merge
                    // of a rotation at the cap has found the anchor of someone else, refuse as at
                    // the save.
                    Err(E::Audit(e)) => {
                        audit.discard_unsaved_from(mark);
                        if matches!(e, crate::audit::AuditError::AnchorConflict) {
                            ConfirmOutcome::Rejected(
                                crate::cli_util::POLICY_CHANGED_DURING_CONFIRMATION.to_string(),
                            )
                        } else {
                            ConfirmOutcome::AuditFailure {
                                context: "POLICY_ACTIVATED append",
                                cause: StopCause::Append(e),
                            }
                        }
                    }
                    Err(e) => ConfirmOutcome::Rejected(e.to_string()),
                }
            }
            Err(e) => ConfirmOutcome::Rejected(e.to_string()),
        }
    };
    confirm_response(state, subject_id, action, outcome)
}

/// The answer and the booking for each end of a confirmation, AFTER the mutex.
fn confirm_response(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    outcome: ConfirmOutcome,
) -> ProxyResponse {
    match outcome {
        ConfirmOutcome::AlreadyAnchored => {
            ProxyResponse::ok(200, serde_json::json!({ "confirm": "already_anchored" }))
        }
        ConfirmOutcome::Anchored(policy_hash) => ProxyResponse::ok(
            200,
            serde_json::json!({ "confirm": "anchored", "policy_hash": policy_hash }),
        ),
        ConfirmOutcome::Rejected(msg) => {
            book_proxy_deny(
                state,
                subject_id,
                action,
                AuditReason::PolicyConfirmRejected,
                &msg,
            );
            ProxyResponse::denied(
                DeniedCode::ConfirmRejected,
                crate::sanitize::sanitize_cli_echo(&msg),
            )
        }
        ConfirmOutcome::AuditFailure { context, cause } => {
            audit_failure_stop(state, context, &cause);
            ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
        }
    }
}

/// `POST /admin/audit/rotate`: the operator rotates the chain inside the daemon, into the fixed
/// folder of the archives (`KeyedChain::rotate_now`, which takes the flock itself, merges the
/// records of the CLI first and then rotates). The answer names the archive, the number of its
/// records and the seq of the pivot.
///
/// If it fails: 503 `AuditFailure` without a record, as with 503 at `/status`; the cause goes to
/// the output, the fixed sentence to the client. A failure AFTER the archive got its name leaves
/// the chain wedged, and the save at the end of the connection then starts stage 4 of I-3.
pub(super) fn handle_audit_rotate(
    subject_id: &str,
    action: &str,
    bearer: Bearer<'_>,
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    let result = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        audit.rotate_now(&state.audit_path, &audit_archive_dir(state), subject_id)
    };
    match result {
        Ok(report) => ProxyResponse::ok(
            200,
            serde_json::json!({
                "archive": crate::sanitize::sanitize_path_display(&report.archive_path),
                "records_archived": report.records_archived,
                "pivot_seq": report.pivot_seq,
            }),
        ),
        Err(e) => {
            state.output.diag(format_args!(
                "error: audit rotate: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            ProxyResponse::error(ErrorCode::AuditFailure, "audit rotation failed")
        }
    }
}

/// The body of `POST /admin/audit/verify`: exactly the field `with_archives`. An unknown field is
/// an error of the schema, as in every other request.
fn parse_verify_body(body: &[u8]) -> Option<bool> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VerifyBody {
        with_archives: bool,
    }
    serde_json::from_slice::<crate::object_form::Object<VerifyBody>>(body)
        .ok()
        .map(crate::object_form::Object::into_inner)
        .map(|b| b.with_archives)
}

/// `POST /admin/audit/verify`: checks the chain ON DISK, the live file alone or the whole chain
/// with its archives.
///
/// Only the merge and fixing the state (`snapshot` of `audit_chain.rs::HeldChain`) run under the
/// mutex of the chain and the flock. The scan after that holds neither, so the kill switch, records
/// and connections do not wait for it. At most one check reads at a time
/// ([`AdminState::one_check`]).
///
/// An invalid chain is a verdict: 200 with `verdict:"invalid"`. An unknown field in the body is a
/// wrong request (400 and `INVALID_JSON`).
pub(super) fn handle_audit_verify(
    subject_id: &str,
    action: &str,
    bearer: Bearer<'_>,
    body: &[u8],
    state: &ProxyState,
) -> ProxyResponse {
    if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
        return resp;
    }
    const BODY_SHAPE: &str = "verify body must be {\"with_archives\": bool}";
    let Some(with_archives) = parse_verify_body(body) else {
        book_proxy_deny(
            state,
            subject_id,
            action,
            AuditReason::InvalidJson,
            BODY_SHAPE,
        );
        return ProxyResponse::error(ErrorCode::InvalidRequest, BODY_SHAPE);
    };
    let _one = state.admin.one_check();
    let snapshot = {
        let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
        let mut audit = match audit.lock_blocking(&state.audit_path) {
            Ok(held) => held,
            Err(e) => {
                report_refusal_cause(&state.output, LOCK_FAILED_SENTENCE, &e);
                return ProxyResponse::error(ErrorCode::AuditFailure, LOCK_FAILED_SENTENCE);
            }
        };
        // As when confirming: if this merge fails, that is no reason for the stop of stage 4 of
        // I-3.
        if let Err(e) = audit.merge_and_save(&state.audit_path) {
            report_refusal_cause(&state.output, PREMERGE_NOT_COMPLETED, &e);
            return ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED);
        }
        let archives = with_archives.then(|| audit_archive_dir(state));
        audit.snapshot(&state.audit_path, archives.as_deref())
    };
    ProxyResponse::ok(
        200,
        match snapshot.and_then(ChainSnapshot::verify) {
            Ok(verified) => verified_body(&verified),
            Err(e) => serde_json::json!({ "verdict": "invalid", "detail": e.to_string() }),
        },
    )
}

/// The body of the answer of `POST /admin/audit/verify` for a chain that is valid.
fn verified_body(verified: &Verified) -> serde_json::Value {
    match verified {
        Verified::Live { records, last_seq } => serde_json::json!({
            "verdict": "valid",
            "records": records,
            "last_seq": last_seq,
        }),
        Verified::WithArchives(r) => serde_json::json!({
            "verdict": "valid",
            "archives_verified": r.archives_verified,
            "empty_archives": r.empty_archives,
            "era_segments": r.era_segments,
            "total_records": r.total_records,
            "live_last_seq": r.live_last_seq,
        }),
    }
}

/// `GET /admin/audit/archives`: the archives of the fixed folder (`list_archives` of
/// `audit_chain.rs::ChainReader`), read without the mutex of the chain and without the flock, at
/// most one check at a time ([`AdminState::one_check`]).
///
/// An archive that is not valid stands in the list with its reason. A folder that cannot be read is
/// a verdict (200 with `state`).
pub(super) fn handle_audit_archives(state: &ProxyState) -> ProxyResponse {
    let _one = state.admin.one_check();
    let reader = state
        .audit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .reader();
    let body = match reader.list_archives(&audit_archive_dir(state)) {
        Ok(archives) => serde_json::json!({
            "archives": archives.iter().map(archive_entry).collect::<Vec<_>>(),
        }),
        Err(e) => serde_json::json!({ "state": "unreadable", "detail": e.to_string() }),
    };
    ProxyResponse::ok(200, body)
}

/// One archive of the list: the values from its content only if the scan finds it valid, otherwise
/// the reason.
fn archive_entry(archive: &crate::audit::ListedArchive) -> serde_json::Value {
    match &archive.content {
        Ok(content) => serde_json::json!({
            "name": archive.name,
            "timestamp": archive.timestamp,
            "first_seq": archive.first_seq,
            "last_seq": content.last_seq,
            "records": content.records,
            "size_bytes": archive.size_bytes,
            "state": "valid",
        }),
        Err(e) => serde_json::json!({
            "name": archive.name,
            "timestamp": archive.timestamp,
            "first_seq": archive.first_seq,
            "size_bytes": archive.size_bytes,
            "state": "invalid",
            "detail": e.to_string(),
        }),
    }
}

/// Switches the kill switch on or off through the daemon, by the same steps as the CLI
/// (`kill_switch::apply_toggle`). ON needs no session, OFF only works with a valid lease. The core
/// runs in [`toggle_under_lock`], under the mutex of the chain and the flock of the audit, for
/// which it WAITS.
///
/// - If appending, saving or signing fails: stage 4 of I-3 and 503 `AuditFailure`. After the commit
///   point the intent stays, and the recovery completes the switching by the state of the chain;
///   the kill switch is on then.
/// - Switching on that the daemon cannot book (the lock, the merge, a gate, `Seq`, `Intent`) takes
///   effect all the same and stops the daemon ([`trigger_not_recorded`]).
/// - Switching off gets an answer in those cases and does not stop it, except when the lock fails.
///
/// The record of switching ON names the program that asks, by `bearer`. Whoever switches OFF has a
/// session, and the record of its unlocking names the program.
pub(super) fn handle_kill_switch_toggle(
    subject_id: &str,
    action: &str,
    activate: bool,
    bearer: Bearer<'_>,
    state: &ProxyState,
    active: &ActivePolicy,
) -> ProxyResponse {
    let who = if activate {
        (bearer.who)().fields()
    } else {
        if let Err(resp) = authorize_session(subject_id, action, bearer, state) {
            return resp;
        }
        String::new()
    };
    let operator = kill_switch::Operator {
        id: subject_id,
        who: &who,
    };
    match toggle_under_lock(state, active, activate, operator) {
        Toggled::Done(Ok(ks_seq)) => ProxyResponse::ok(
            200,
            serde_json::json!({ "active": activate, "ks_seq": ks_seq }),
        ),
        Toggled::Done(Err(error)) => toggle_failure(state, subject_id, action, activate, error),
        Toggled::Lock(e) if activate => trigger_not_recorded(
            state,
            subject_id,
            action,
            AuditReason::FlockFailed,
            "kill-switch flock",
            &StopCause::Lock(e),
        ),
        Toggled::Lock(e) => {
            let cause = StopCause::Lock(e);
            audit_failure_stop(state, "kill-switch flock", &cause);
            ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
        }
        Toggled::Premerge(e) if activate => trigger_not_recorded(
            state,
            subject_id,
            action,
            AuditReason::AuditPersistFailed,
            TRIGGER_NOT_RECORDED,
            &StopCause::Persist(e),
        ),
        Toggled::Premerge(e) => {
            report_refusal_cause(&state.output, PREMERGE_NOT_COMPLETED, &e);
            ProxyResponse::error(ErrorCode::AuditFailure, PREMERGE_NOT_COMPLETED)
        }
    }
}

/// What [`toggle_under_lock`] gave.
enum Toggled {
    /// The core ran; its result.
    Done(Result<u64, kill_switch::KsToggleError>),
    /// The lock of the audit could not be taken before the core.
    Lock(crate::audit::LockError),
    /// The merge before the core did not complete.
    Premerge(crate::audit::SaveError),
}

/// The core of the kill switch under the mutex of the chain and the flock of the audit, for which
/// it WAITS (mutex, then flock, I-41): it lets a running command of the CLI finish and never
/// overtakes it. The flock covers the merge, the number, the intent, the chain and the state, so
/// the number comes from a chain that nobody else can change any more.
///
/// Both locks end with this fn: whoever books or stops after it takes the mutex itself
/// (`book_proxy_deny`, `audit_failure_stop`).
fn toggle_under_lock(
    state: &ProxyState,
    active: &ActivePolicy,
    activate: bool,
    operator: kill_switch::Operator<'_>,
) -> Toggled {
    let mut audit = state.audit.lock().unwrap_or_else(|e| e.into_inner());
    // Held mode until this fn ends: the merge and the save inside the core do not take the lock a
    // second time.
    let mut audit = match audit.lock_blocking(&state.audit_path) {
        Ok(held) => held,
        Err(e) => return Toggled::Lock(e),
    };
    if audit.merge_required(&state.audit_path) {
        if let Err(e) = audit.merge_and_save(&state.audit_path) {
            return Toggled::Premerge(e);
        }
    }
    // Held while the signed file is written AND the anchor follows: a `reload_kill_switch` at the
    // same time waits here and then sees the anchor already moved (`Unchanged`). Otherwise it would
    // book the OWN switching as a change by someone else.
    let ack = state.ks_reloader.begin_own_toggle();
    let result = kill_switch::apply_toggle(
        &state.admin.state_dir,
        &mut audit,
        &state.kill_switch,
        &state.admin.ks_signing,
        activate,
        operator,
        active.checked.checked_policy().hash(),
        |store| store.merge_and_save(&state.audit_path),
    );
    match &result {
        Ok(ks_seq) => ack.acknowledge(*ks_seq, activate),
        Err(_) => drop(ack),
    }
    // Failures of stage 4 of I-3, AFTER the gates: the daemon stops in a moment, and until then
    // everything is denied (the safe direction). For switching off this takes nothing back: the
    // core switches OFF only after the chain AND the state are written.
    if matches!(
        result,
        Err(kill_switch::KsToggleError::Audit(_)
            | kill_switch::KsToggleError::Persist(_)
            | kill_switch::KsToggleError::Sign(_))
    ) {
        state.kill_switch.force_active(true);
    }
    Toggled::Done(result)
}

/// The context of the line when switching on is not booked.
const TRIGGER_NOT_RECORDED: &str = "kill-switch trigger";

/// Switching on that the daemon cannot book: the kill switch is on at once (the safe direction),
/// the refusal names the account, then stage 4 of I-3 runs; 503 `AuditFailure` with the sentence of
/// the cause.
///
/// The kill switch is then on only in memory, neither booked nor signed; stopping the daemon keeps
/// it from going on in that state.
fn trigger_not_recorded(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    reason: AuditReason,
    context: &str,
    cause: &StopCause,
) -> ProxyResponse {
    state.kill_switch.force_active(true);
    book_proxy_deny(state, subject_id, action, reason, &cause.cause());
    audit_failure_stop(state, context, cause);
    ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
}

/// A switching that failed.
/// - BEFORE the commit point (a gate, `Seq`, `Intent`): switching on is not booked, so
///   [`trigger_not_recorded`]. Switching off gets an answer without a stop, and the kill switch
///   stays as it was.
/// - After it (`Audit`, `Persist`, `Sign`): stage 4 of I-3 for both directions;
///   [`toggle_under_lock`] has set the kill switch already.
fn toggle_failure(
    state: &ProxyState,
    subject_id: &str,
    action: &str,
    activate: bool,
    error: kill_switch::KsToggleError,
) -> ProxyResponse {
    match error {
        kill_switch::KsToggleError::Blocked { gate, detail } => {
            if activate {
                return trigger_not_recorded(
                    state,
                    subject_id,
                    action,
                    AuditReason::KillSwitchBlocked,
                    TRIGGER_NOT_RECORDED,
                    &StopCause::KillSwitchUnbooked(detail),
                );
            }
            let detail = match gate {
                kill_switch::KsGate::ResetUnresolved => format!(
                    "kill-switch state was reset with the audit chain (previous state: {detail}) - deactivation is blocked"
                ),
                kill_switch::KsGate::IntentPending
                | kill_switch::KsGate::ChainGap
                | kill_switch::KsGate::StateGap => detail,
            };
            book_proxy_deny(
                state,
                subject_id,
                action,
                AuditReason::KillSwitchBlocked,
                &detail,
            );
            ProxyResponse::error(ErrorCode::KillSwitchBlocked, detail)
        }
        kill_switch::KsToggleError::Seq(e) => {
            if activate {
                return trigger_not_recorded(
                    state,
                    subject_id,
                    action,
                    AuditReason::KillSwitchStatePersistFailed,
                    TRIGGER_NOT_RECORDED,
                    &StopCause::KillSwitchState(e),
                );
            }
            // The cause goes to the output, the fixed sentence to the client.
            state.output.diag(format_args!(
                "error: kill-switch {action}: {}",
                crate::sanitize::sanitize_cli_echo(&e.to_string())
            ));
            ProxyResponse::error(ErrorCode::InternalError, "kill-switch state not writable")
        }
        kill_switch::KsToggleError::Intent(e) => {
            if activate {
                return trigger_not_recorded(
                    state,
                    subject_id,
                    action,
                    AuditReason::KillSwitchStatePersistFailed,
                    TRIGGER_NOT_RECORDED,
                    &StopCause::KillSwitchUnbooked(e),
                );
            }
            state.output.diag(format_args!(
                "error: kill-switch {action}: {}",
                crate::sanitize::sanitize_cli_echo(&e)
            ));
            ProxyResponse::error(ErrorCode::InternalError, "kill-switch intent not writable")
        }
        kill_switch::KsToggleError::Audit(e) => {
            let cause = StopCause::Append(e);
            audit_failure_stop(state, "kill-switch append", &cause);
            ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
        }
        kill_switch::KsToggleError::Persist(e) => {
            let cause = StopCause::Persist(e);
            audit_failure_stop(state, "kill-switch persist", &cause);
            ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
        }
        kill_switch::KsToggleError::Sign(e) => {
            // The chain is saved, the state is not: the daemon must not go on with the two apart.
            // Stage 4 of I-3, as when the save fails.
            let cause = StopCause::KillSwitchState(e);
            audit_failure_stop(state, "kill-switch sign", &cause);
            ProxyResponse::error(ErrorCode::AuditFailure, cause.sentence())
        }
    }
}
