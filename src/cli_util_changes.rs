//! Where the files differ from the state in force: the places of `policy.json` and `config.toml`
//! against the set in force and against what is bound. Child module of `cli_util`.

use super::ConsistentConfigPolicy;
use crate::sanitize::SafeDetail;

/// What is bound: the group of the socket since the start, and the port of the door since the start
/// or the last move (`POST /admin/door/port`). The reload binds nothing anew, so
/// [`config_policy_changes`] compares the file with these two values and not with the set in force.
/// `GET /admin/door` and `POST /admin/door/token` take the port from [`Bound::door_port`].
#[derive(Clone)]
pub(crate) struct Bound {
    socket_group: Option<String>,
    door_port: Option<std::num::NonZeroU16>,
}

impl Bound {
    /// The two values from `config`, the config of the start.
    pub(crate) fn of(config: &crate::config::GatewayConfig) -> Self {
        Self {
            socket_group: config.socket_group.clone(),
            door_port: config.door_port,
        }
    }

    /// After the door has moved to `port`.
    pub(crate) fn door_moved(&mut self, port: std::num::NonZeroU16) {
        self.door_port = Some(port);
    }

    /// The port the door listens on; `None` if it is not bound.
    pub(crate) fn door_port(&self) -> Option<std::num::NonZeroU16> {
        self.door_port
    }
}

/// The kind of a change.
#[derive(PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum ChangeKind {
    Added,
    Removed,
    Changed,
}

/// What brings a change into force: the reload, or only a restart.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum ChangeEffect {
    Reload,
    Restart,
}

/// One changed place (`GET /admin/policy`, field `changes`): its kind, the place as steps, the old
/// and the new value as JSON text, and what brings it into force. Every text is sanitized.
#[derive(serde::Serialize)]
pub(crate) struct Change {
    kind: ChangeKind,
    path: Vec<SafeDetail>,
    old: Option<SafeDetail>,
    new: Option<SafeDetail>,
    effect: ChangeEffect,
}

/// A changed place before it is sanitized; the order of the fields is the order of the sorting.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct RawChange {
    path: Vec<String>,
    kind: ChangeKind,
    old: Option<String>,
    new: Option<String>,
    effect: ChangeEffect,
}

impl RawChange {
    /// A leaf under `path`; the values as compact JSON text.
    fn leaf(
        path: &[String],
        kind: ChangeKind,
        old: Option<&serde_json::Value>,
        new: Option<&serde_json::Value>,
        effect: ChangeEffect,
    ) -> Self {
        Self {
            path: path.to_vec(),
            kind,
            old: old.map(serde_json::Value::to_string),
            new: new.map(serde_json::Value::to_string),
            effect,
        }
    }

    /// What goes out, with every text sanitized.
    fn into_view(self) -> Change {
        Change {
            kind: self.kind,
            path: self.path.into_iter().map(SafeDetail::new).collect(),
            old: self.old.map(SafeDetail::new),
            new: self.new.map(SafeDetail::new),
            effect: self.effect,
        }
    }
}

/// Where the check value of the door stands: no change under it carries a value.
const DOOR_PATH: [&str; 3] = ["policy", "network", "door"];

/// The places where the policy file and `config.toml` differ from the set in force (`active`) and
/// from what is bound (`bound`), sorted by place, kind and value (`GET /admin/policy`, field
/// `changes`). A change of the policy comes into force with the reload. One of the providers does
/// so only if the policy changes too (`file_hash`); otherwise it needs the restart, like the group
/// of the socket and the port of the door.
pub(crate) fn config_policy_changes(
    active: &ConsistentConfigPolicy,
    bound: &Bound,
    file_policy: &crate::policy_schema::Policy,
    file_hash: &str,
    file_config: &crate::config::GatewayConfig,
) -> Vec<Change> {
    let mut found = Vec::new();
    policy_changes(active.policy(), file_policy, &mut found);
    let providers_effect = if file_hash == active.checked_policy().hash() {
        ChangeEffect::Restart
    } else {
        ChangeEffect::Reload
    };
    config_changes(
        active.config(),
        bound,
        file_config,
        providers_effect,
        &mut found,
    );
    found.sort();
    found.into_iter().map(RawChange::into_view).collect()
}

/// Whether one of the two files differs from the set in force (`active`) or from what is bound
/// (`bound`). It looks at the same places as [`config_policy_changes`]; what brings a change into
/// force does not matter here.
pub(crate) fn files_differ(
    active: &ConsistentConfigPolicy,
    bound: &Bound,
    file_policy: &crate::policy_schema::Policy,
    file_config: &crate::config::GatewayConfig,
) -> bool {
    let mut found = Vec::new();
    policy_changes(active.policy(), file_policy, &mut found);
    config_changes(
        active.config(),
        bound,
        file_config,
        ChangeEffect::Restart,
        &mut found,
    );
    !found.is_empty()
}

/// The places of the policy, all in force with the reload; under [`DOOR_PATH`] without a value.
fn policy_changes(
    active: &crate::policy_schema::Policy,
    file: &crate::policy_schema::Policy,
    found: &mut Vec<RawChange>,
) {
    let (active, file) = (policy_form(active), policy_form(file));
    let mut path = vec!["policy".to_owned()];
    diff(
        &mut path,
        Some(&active),
        Some(&file),
        ChangeEffect::Reload,
        found,
    );
    for change in found.iter_mut() {
        if change
            .path
            .iter()
            .map(String::as_str)
            .take(DOOR_PATH.len())
            .eq(DOOR_PATH)
        {
            change.old = None;
            change.new = None;
        }
    }
}

/// The policy in the form for comparing. A list with ids becomes an object by id: it is read only
/// by id, and its order has no effect. The bindings become an object by subject, each with its
/// list in the order of the policy: the decision takes the first capability that fits in this
/// order (`decision.rs::decide_recorded`). Every other field stays as it is serialized. A new
/// field of `Policy` or `Network` compiles only once it has a place here.
pub(crate) fn policy_form(policy: &crate::policy_schema::Policy) -> serde_json::Value {
    let crate::policy_schema::Policy {
        policy_version,
        metadata,
        subjects,
        roles,
        capabilities,
        bindings,
        network,
        audit,
    } = policy;
    let crate::policy_schema::Network {
        offline_mode,
        transport,
        allowlist,
        require_cert_fingerprints,
        allow_non_public_ips,
        door,
    } = network;
    // No error arm: every field is plain data (strings, numbers, booleans, options, lists, objects
    // with text as keys), which is what `json!` expects.
    serde_json::json!({
        "policy_version": policy_version,
        "metadata": metadata,
        "subjects": by_key(subjects, |subject| subject.id.as_str()),
        "roles": by_key(roles, |role| role.id.as_str()),
        "capabilities": by_key(capabilities, |capability| capability.id.as_str()),
        "bindings": by_subject(bindings),
        "network": {
            "offline_mode": offline_mode,
            "transport": transport,
            "allowlist": by_key(allowlist, |entry| entry.id.as_str()),
            "require_cert_fingerprints": require_cert_fingerprints,
            "allow_non_public_ips": allow_non_public_ips,
            "door": door,
        },
        "audit": audit,
    })
}

/// A list with ids as an object by `key`. The ids are unique once loaded (`check_unique` of
/// `policy_schema.rs::Policy`, the names of the providers in `config.rs::checked_requests`).
fn by_key<'a, T>(
    items: &'a [T],
    key: impl Fn(&'a T) -> &'a str,
) -> std::collections::BTreeMap<&'a str, &'a T> {
    items.iter().map(|item| (key(item), item)).collect()
}

/// The bindings as an object by subject, each with its list in the order of the policy.
fn by_subject(
    bindings: &[crate::policy_schema::Binding],
) -> std::collections::BTreeMap<&str, Vec<&crate::policy_schema::Binding>> {
    let mut grouped = std::collections::BTreeMap::<&str, Vec<_>>::new();
    for binding in bindings {
        grouped
            .entry(binding.subject_id.as_str())
            .or_default()
            .push(binding);
    }
    grouped
}

/// The places of the config: the providers against the set in force, with `providers_effect`; the
/// group of the socket and the port of the door against what is bound, always with the restart. A
/// new field of `GatewayConfig` compiles only once it has a place here.
fn config_changes(
    active: &crate::config::GatewayConfig,
    bound: &Bound,
    file: &crate::config::GatewayConfig,
    providers_effect: ChangeEffect,
    found: &mut Vec<RawChange>,
) {
    let crate::config::GatewayConfig {
        socket_group,
        door_port,
        providers,
    } = file;
    // No error arm: plain data with text as keys, as in `policy_form`.
    let active_providers =
        serde_json::json!(by_key(&active.providers, |provider| provider.name.as_str()));
    let file_providers = serde_json::json!(by_key(providers, |provider| provider.name.as_str()));
    let mut path = vec!["config".to_owned(), "providers".to_owned()];
    diff(
        &mut path,
        Some(&active_providers),
        Some(&file_providers),
        providers_effect,
        found,
    );
    let started =
        serde_json::json!({ "socket_group": bound.socket_group, "door_port": bound.door_port });
    let wanted = serde_json::json!({ "socket_group": socket_group, "door_port": door_port });
    let mut path = vec!["config".to_owned()];
    diff(
        &mut path,
        Some(&started),
        Some(&wanted),
        ChangeEffect::Restart,
        found,
    );
}

/// The places under `path` where `old` and `new` differ, down to the leaves: an object is a node,
/// `null` counts as missing, and every other value is a leaf, a list with its order too.
fn diff(
    path: &mut Vec<String>,
    old: Option<&serde_json::Value>,
    new: Option<&serde_json::Value>,
    effect: ChangeEffect,
    found: &mut Vec<RawChange>,
) {
    use serde_json::Value;
    let (old, new) = (old.filter(|v| !v.is_null()), new.filter(|v| !v.is_null()));
    match (old, new) {
        (None | Some(Value::Object(_)), None | Some(Value::Object(_))) => {
            let (old, new) = (
                old.and_then(Value::as_object),
                new.and_then(Value::as_object),
            );
            diff_members(path, old, new, effect, found);
        }
        (Some(old), None) => found.push(RawChange::leaf(
            path,
            ChangeKind::Removed,
            Some(old),
            None,
            effect,
        )),
        (None, Some(new)) => found.push(RawChange::leaf(
            path,
            ChangeKind::Added,
            None,
            Some(new),
            effect,
        )),
        (Some(old), Some(new)) => {
            if old != new {
                found.push(RawChange::leaf(
                    path,
                    ChangeKind::Changed,
                    Some(old),
                    Some(new),
                    effect,
                ));
            }
        }
    }
}

/// The members of two nodes, every key of both in sorted order; a missing node has no member.
fn diff_members(
    path: &mut Vec<String>,
    old: Option<&serde_json::Map<String, serde_json::Value>>,
    new: Option<&serde_json::Map<String, serde_json::Value>>,
    effect: ChangeEffect,
    found: &mut Vec<RawChange>,
) {
    let keys: std::collections::BTreeSet<&String> = old
        .into_iter()
        .chain(new)
        .flat_map(serde_json::Map::keys)
        .collect();
    for key in keys {
        path.push(key.clone());
        let (old, new) = (old.and_then(|m| m.get(key)), new.and_then(|m| m.get(key)));
        diff(path, old, new, effect, found);
        path.pop();
    }
}
