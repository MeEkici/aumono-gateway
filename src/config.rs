// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
//
// The configuration of the gateway (`config.toml`): which providers there are and how to reach
// them.
//
// The config says what is possible, the policy what is allowed. The config holds NO secrets, NO
// decisions of the policy and NO rules for the egress.

use serde::{Deserialize, Serialize};
use std::path::Path;

// -- Errors --

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    Parse(String),
    Validation(String),
}

/// The remedy for a `config.toml` that is there and does not load.
pub(crate) const CORRECT_HINT: &str = "correct config.toml or restore it from your backup";

impl ConfigError {
    /// The remedy of the operator: none if the file cannot be read, since that text names what is
    /// wrong with the file itself.
    pub(crate) fn hint(&self) -> Option<&'static str> {
        match self {
            Self::Parse(_) | Self::Validation(_) => Some(CORRECT_HINT),
            Self::Io(_) => None,
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "config io: {msg}"),
            Self::Parse(msg) => write!(f, "config parse: {msg}"),
            Self::Validation(msg) => write!(f, "config validation: {msg}"),
        }
    }
}

// -- ProviderMeta --

/// How a request to a provider looks: its path and its headers. No secrets, no decisions of the
/// policy.
///
/// The auth header is `{auth_header_name}: {auth_header_prefix}{api_key}`:
/// - Anthropic: `x-api-key: sk-...`
/// - OpenAI: `Authorization: Bearer sk-...`
///
/// The version header, if there is one, is `{version_header_name}: {api_version}`:
/// - Anthropic: `anthropic-version: 2026-10-21`
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderMeta {
    /// The value of the version header, such as "2026-10-21"; empty means there is none. It goes
    /// TOGETHER with `version_header_name`: both are set or both are empty.
    #[serde(default)]
    pub api_version: String,
    /// The Content-Type of a request; "application/json" if the file does not name one.
    #[serde(default = "default_content_type")]
    pub content_type: String,
    /// The path of a request, such as "/v1/messages". It must start with '/'.
    pub api_path: String,
    /// The name of the header for the key, such as "x-api-key" or "Authorization"; empty means
    /// there is none, and no secret is needed.
    #[serde(default)]
    pub auth_header_name: String,
    /// What comes before the key: "" for `x-api-key`, "Bearer " for `Authorization`. If
    /// `auth_header_name` is empty, this must be empty too.
    #[serde(default)]
    pub auth_header_prefix: String,
    /// The name of the version header, such as "anthropic-version"; it goes TOGETHER with
    /// `api_version`.
    #[serde(default)]
    pub version_header_name: String,
    /// The field in the JSON body of a request that names the model; it is in the config, so that
    /// the code knows no provider. The gate for the model (`proxy_schema.rs::verify_body_model`)
    /// binds this field to the field `model` of the protocol, fail-closed.
    ///
    /// Without an entry it is "model"; the templates write the value out.
    #[serde(default = "default_model_field_name")]
    pub model_field_name: String,
}

fn default_content_type() -> String {
    "application/json".to_string()
}

fn default_model_field_name() -> String {
    "model".to_string()
}

// -- MockConfig --

/// The settings of a mock provider, which needs `--allow-mock` at `gateway start`.
///
/// It exists only with the feature `mock-connector`. The build that ships has no field `mock`, and
/// `deny_unknown_fields` refuses a config with `[providers.mock]`.
#[cfg(feature = "mock-connector")]
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MockConfig {
    /// What the mock does.
    pub mode: MockMode,
    /// The HTTP status of the answer with `ok` and of the error with `error`; 200 without an entry.
    #[serde(default = "default_mock_status_code")]
    pub status_code: u16,
    /// How long `timeout` waits in ms before the request ends as timed out; there it must be
    /// above 0. The other modes do not use it. It is a `u32`, so every value fits into TOML, whose
    /// integers are `i64` ([`to_toml`]).
    #[serde(default)]
    pub latency_ms: u32,
}

#[cfg(feature = "mock-connector")]
fn default_mock_status_code() -> u16 {
    200
}

/// What a mock provider does: `ok`, `error`, `timeout` or `panic`, and nothing else. It is read
/// from its name in the config; another name does not load, and the message gives the allowed names
/// and never the value that was read (I-26 class 3).
#[cfg(feature = "mock-connector")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockMode {
    /// An answer with the fixed body and the status.
    Ok,
    /// An error with the status.
    Error,
    /// A timeout after the latency.
    Timeout,
    /// A panic in the thread of the request, for the cells that check how the daemon ends then
    /// (`abort.rs`).
    Panic,
}

#[cfg(feature = "mock-connector")]
impl MockMode {
    /// The mode with this name in the config; `None` for another name.
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "ok" => Some(Self::Ok),
            "error" => Some(Self::Error),
            "timeout" => Some(Self::Timeout),
            "panic" => Some(Self::Panic),
            _ => None,
        }
    }

    /// The name of the mode in the config, the same that is read.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Panic => "panic",
        }
    }
}

#[cfg(feature = "mock-connector")]
impl<'de> Deserialize<'de> for MockMode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::from_name(&name).ok_or_else(|| serde::de::Error::custom(MOCK_MODE_INVALID))
    }
}

/// Writes the name that is read ([`MockMode::name`]).
#[cfg(feature = "mock-connector")]
impl Serialize for MockMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// The message for a mode that does not exist ([`MockMode`]).
#[cfg(feature = "mock-connector")]
const MOCK_MODE_INVALID: &str = "mock mode invalid (allowed: ok, error, timeout, panic)";

// -- ProviderDescriptor --

/// HOW to reach a provider, not WHETHER it is allowed: that is for the policy (`AllowlistEntry`).
///
/// A new provider is an entry in the config and no branch in the code. Only
/// `cli_standing.rs::template_descriptor` looks at the name, to choose a built-in template.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderDescriptor {
    /// The name, unique in the config ([`validate_provider_name`]).
    pub name: String,
    /// The host. Online its own entry in the allowlist (`policy_schema.rs::provider_allowlist_id`)
    /// MUST name the same host, except for a mock provider;
    /// `cli_util.rs::check_config_policy_consistency` checks that.
    pub host: String,
    /// The port; the same rule as for the host.
    pub port: u16,
    /// How a request looks.
    #[serde(deserialize_with = "crate::object_form::object")]
    pub meta: ProviderMeta,
    /// The settings of a mock; `None` for a real provider.
    #[cfg(feature = "mock-connector")]
    #[serde(default, deserialize_with = "crate::object_form::optional_object")]
    pub mock: Option<MockConfig>,
}

/// Whether this is a mock provider.
#[cfg(feature = "mock-connector")]
pub(crate) fn is_mock_provider(provider: &ProviderDescriptor) -> bool {
    provider.mock.is_some()
}

// -- GatewayConfig --

/// The whole config, from `config.toml`.
///
/// A missing `Option` field is `None`, without a `default`, as the config is the root of the TOML
/// document. [`to_toml`] writes no line for `None`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// The name of the socket group, for the hardened mode (`INVARIANTS` I-16, THREAT_MODEL §0).
    /// - `None`: the simple mode, with the socket (0600) in the home.
    /// - `Some`: the socket (0660) is in the directory `<home>.sock.d/` next to the home, which has
    ///   mode 0750 and this group. So the group reaches ONLY the socket and never the home.
    pub socket_group: Option<String>,
    /// The port of the door on 127.0.0.1; `None` means there is no door.
    pub door_port: Option<std::num::NonZeroU16>,
    /// Each element is read only as a table (`object_form.rs`); the root of a TOML document always
    /// is one.
    #[serde(deserialize_with = "crate::object_form::objects")]
    pub providers: Vec<ProviderDescriptor>,
}

// -- The built-in template --

/// The port of HTTPS: that of the built-in template, and the default when the CLI asks for a
/// provider of one's own.
pub(crate) const HTTPS_PORT: u16 = 443;

/// The descriptor for Anthropic, the one built-in template.
pub(crate) fn anthropic_descriptor() -> ProviderDescriptor {
    ProviderDescriptor {
        name: "anthropic".to_string(),
        host: "api.anthropic.com".to_string(),
        port: HTTPS_PORT,
        meta: ProviderMeta {
            api_version: "2026-10-21".to_string(),
            content_type: "application/json".to_string(),
            api_path: "/v1/messages".to_string(),
            auth_header_name: "x-api-key".to_string(),
            auth_header_prefix: String::new(),
            version_header_name: "anthropic-version".to_string(),
            model_field_name: "model".to_string(),
        },
        #[cfg(feature = "mock-connector")]
        mock: None,
    }
}

// -- The rules --

/// The longest name of a provider in bytes. The limit for a name in the secret store
/// (`secret_store.rs::MAX_SECRET_NAME_LEN`) is bound to it: the name of the secret of a provider is
/// this name with a suffix, and it must fit there.
pub(crate) const MAX_PROVIDER_NAME_LEN: usize = 64;

/// The rule for the name of a provider: a-z, 0-9 and '-', from 1 to [`MAX_PROVIDER_NAME_LEN`]
/// characters, no hyphen at either end.
pub(crate) fn validate_provider_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::Validation("provider name empty".into()));
    }
    if name.len() > MAX_PROVIDER_NAME_LEN {
        return Err(ConfigError::Validation(format!(
            "provider name too long: {} > {MAX_PROVIDER_NAME_LEN}",
            name.len()
        )));
    }
    // ⛔ The NAME does not belong in the message, as it is not checked yet (`POLICY_SPEC` §3.2, I-26
    // class 3). The message gives the allowed characters.
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(ConfigError::Validation(
            "provider name has invalid chars (allowed: a-z, 0-9, '-')".into(),
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(ConfigError::Validation(format!(
            "provider name leading/trailing hyphen: {name}"
        )));
    }
    Ok(())
}

pub(crate) use provider_name::ProviderName;

/// A module of its own for the name of a provider, so its field is private in the rest of `config`
/// too: only `parse` builds it.
mod provider_name {
    use super::{validate_provider_name, ConfigError};

    /// The name of a provider that passed [`validate_provider_name`]. Whoever takes this type does
    /// not have to check it again.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ProviderName(String);

    impl ProviderName {
        /// The check IS [`validate_provider_name`], and the message is the same.
        pub(crate) fn parse(name: &str) -> Result<Self, ConfigError> {
            validate_provider_name(name)?;
            Ok(Self(name.to_string()))
        }

        pub(crate) fn as_str(&self) -> &str {
            &self.0
        }
    }
}

/// The rule for a port in words, for the message of [`validate_port`] and for the question of
/// `cli_add.rs::prompt_custom_descriptor`, which adds the default.
pub(crate) const PORT_RULE: &str = "port must be a number from 1 to 65535";

/// The rule for a port: not 0, as for an entry of the allowlist (`POLICY_SPEC` §4.9); the type sets
/// the upper limit. `provider` says which entry it is; the caller has checked it already
/// ([`validate_provider_name`]).
pub(crate) fn validate_port(port: u16, provider: &str) -> Result<(), ConfigError> {
    if port == 0 {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': {PORT_RULE}"
        )));
    }
    Ok(())
}

/// The rule for a host, which is that of the policy (`policy_schema.rs::CheckedHost::checked`).
///
/// ⛔ Do not add a check of the characters here and no words for the rule: the CALL is the rule, and
/// `policy_schema.rs::hostname_rule` gives its words. `is_ascii()` would not do; it lets control
/// bytes such as ESC through.
/// ⛔ The HOST does not belong in the message, as it is not checked yet (`POLICY_SPEC` §3.2, I-26
/// class 3).
///
/// `provider` says which entry it is; the caller has checked it already
/// ([`validate_provider_name`]).
pub(crate) fn validate_hostname(host: &str, provider: &str) -> Result<(), ConfigError> {
    if host.is_empty() {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': hostname empty"
        )));
    }
    if host.len() > crate::policy_schema::MAX_HOSTNAME_LEN {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': hostname too long: {} > {}",
            host.len(),
            crate::policy_schema::MAX_HOSTNAME_LEN
        )));
    }
    if crate::policy_schema::CheckedHost::checked(host).is_none() {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': hostname invalid: {}",
            crate::policy_schema::hostname_rule()
        )));
    }
    Ok(())
}

/// The names of headers that the gateway writes itself (`Host`, `Content-Length`, `Connection`,
/// `Content-Type`) or that control the framing and the connection. No header from the config may
/// have one of them, in any case (RFC 9110 §5.1).
const RESERVED_HEADER_NAMES: [&str; 11] = [
    "Host",
    "Content-Length",
    "Connection",
    "Content-Type",
    "Transfer-Encoding",
    "TE",
    "Trailer",
    "Upgrade",
    "Keep-Alive",
    "Proxy-Connection",
    "Expect",
];

/// The special characters of an HTTP token (`tchar` without the letters and digits,
/// RFC 9110 §5.6.2).
const TOKEN_SPECIALS: &str = "!#$%&'*+-.^_`|~";

/// Whether this is a character of an HTTP token: a letter, a digit or one of [`TOKEN_SPECIALS`].
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || TOKEN_SPECIALS.as_bytes().contains(&b)
}

/// The rule for the name of a header: an HTTP token (RFC 9110 §5.6.2), and none of the
/// [`RESERVED_HEADER_NAMES`]. A token has no control character, no space and no `:`. On the wire
/// (`http_client.rs::build_request`) a CR or LF would end the header line and smuggle in another
/// header.
///
/// An empty name is for the caller: it means that there is no header.
pub(crate) fn validate_header_name(
    name: &str,
    field: &str,
    provider: &str,
) -> Result<(), ConfigError> {
    // ⛔ The NAME of the header does not belong in the message, as it is not checked yet (I-26 class
    // 3). `provider` is: `validate_provider_name` runs first.
    if !name.bytes().all(is_token_char) {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': {field} must be an HTTP token: letters, digits and {TOKEN_SPECIALS}"
        )));
    }
    if RESERVED_HEADER_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': {field} must not be one of {} (in any case) - the gateway \
             writes these itself or they control the connection",
            RESERVED_HEADER_NAMES.join(", ")
        )));
    }
    Ok(())
}

/// The rule for a path: not empty, a '/' at the start, ASCII, no `..` and no `%`, no control
/// characters and no spaces.
///
/// It is the only check of the path: `http_client.rs::build_request` writes it into the request
/// line as it is. A space would break that line, and a CR or LF would end it and smuggle in a
/// header.
///
/// ⛔ The PATH does not belong in ANY of the messages: it is unchecked up to the last step, and ESC
/// IS ASCII (I-26 class 3, `POLICY_SPEC` §3.2). `provider` says which entry it is; the caller has
/// checked it already ([`validate_provider_name`]).
pub(crate) fn validate_api_path(api_path: &str, provider: &str) -> Result<(), ConfigError> {
    if api_path.is_empty() {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': api_path empty"
        )));
    }
    if !api_path.starts_with('/') {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': api_path must start with /"
        )));
    }
    if !api_path.is_ascii() {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': api_path must be ASCII (no Unicode)"
        )));
    }
    if api_path.contains("..") || api_path.contains('%') {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': api_path must not contain .. or percent-encoding"
        )));
    }
    if api_path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': api_path contains control characters or spaces"
        )));
    }
    Ok(())
}

/// The rule for `model_field_name`: at most 64 bytes, ASCII without control characters, and not
/// empty. The gate for the model (`proxy_schema.rs::verify_body_model`) would have no field to
/// compare.
///
/// ⛔ The VALUE does not belong in the message, as it is not checked yet (I-26 class 3).
fn validate_model_field_name(name: &str, provider: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': model_field_name empty (the body-model gate needs a field name)"
        )));
    }
    if name.len() > 64 {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': model_field_name too long: {} > 64",
            name.len()
        )));
    }
    if !name.is_ascii() || name.bytes().any(|b| b.is_ascii_control()) {
        return Err(ConfigError::Validation(format!(
            "provider '{provider}': model_field_name must be ASCII without control characters"
        )));
    }
    Ok(())
}

/// Checks one provider and returns what a request takes from it ([`ProviderRequest`]): the path and
/// the headers, each built by its own rule.
pub(crate) fn validate_descriptor(
    desc: &ProviderDescriptor,
) -> Result<ProviderRequest, ConfigError> {
    validate_provider_name(&desc.name)?;
    validate_hostname(&desc.host, &desc.name)?;
    validate_port(desc.port, &desc.name)?;
    let content_type = HeaderValue::content_type(&desc.meta.content_type, &desc.name)?;
    let path = ApiPath::parse(&desc.meta.api_path, &desc.name)?;
    let auth = AuthHeader::parse(
        &desc.meta.auth_header_name,
        &desc.meta.auth_header_prefix,
        &desc.name,
    )?;
    let version = version_header(
        &desc.meta.version_header_name,
        &desc.meta.api_version,
        &desc.name,
    )?;
    validate_model_field_name(&desc.meta.model_field_name, &desc.name)?;
    // The mode of a mock is checked when it is read ([`MockMode`]).
    #[cfg(feature = "mock-connector")]
    if let Some(ref mock) = desc.mock {
        if mock.status_code < 100 || mock.status_code > 599 {
            return Err(ConfigError::Validation(format!(
                "provider '{}': mock status_code {} out of range 100-599",
                desc.name, mock.status_code
            )));
        }
        if mock.mode == MockMode::Timeout && mock.latency_ms == 0 {
            return Err(ConfigError::Validation(format!(
                "provider '{}': mock mode=timeout requires latency_ms > 0",
                desc.name
            )));
        }
    }
    ProviderRequest::new(path, content_type, version, auth, &desc.name)
}

/// The rule for the name of the socket group (I-16): `[a-z_][a-z0-9_-]*`, from 1 to 32 characters.
///
/// ⛔ The VALUE does not belong in ANY message, as it is not checked yet (I-26 class 3).
fn validate_socket_group(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::Validation(
            "socket_group empty (omit the field for the simple mode)".into(),
        ));
    }
    if name.len() > 32 {
        return Err(ConfigError::Validation(format!(
            "socket_group too long: {} > 32",
            name.len()
        )));
    }
    let mut bytes = name.bytes();
    // The name is not empty here (see above); the fallback `-` would be refused.
    let first = bytes.next().unwrap_or(b'-');
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(ConfigError::Validation(
            "socket_group must start with a-z or '_' (allowed: a-z, 0-9, '-', '_')".into(),
        ));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(ConfigError::Validation(
            "socket_group has invalid chars (allowed: a-z, 0-9, '-', '_')".into(),
        ));
    }
    Ok(())
}

/// Checks the whole config: the socket group, every provider, and no name twice.
///
/// ⛔ An EMPTY list of providers is valid, and it must stay so: a gateway with tunnels alone
/// (POLICY_SPEC §11) needs no provider. A request to a provider that is not there fails in
/// `proxy_ai_routes.rs::lookup_provider`.
pub(crate) fn validate(config: &GatewayConfig) -> Result<(), ConfigError> {
    checked_requests(config).map(drop)
}

/// The one pass over the whole config behind [`validate`] and [`CheckedConfig::check`]. It returns
/// the [`ProviderRequest`] of each provider, in the order of `config.providers`.
fn checked_requests(config: &GatewayConfig) -> Result<Vec<ProviderRequest>, ConfigError> {
    if let Some(group) = &config.socket_group {
        validate_socket_group(group)?;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut requests = Vec::with_capacity(config.providers.len());
    for desc in &config.providers {
        requests.push(validate_descriptor(desc)?);
        if !seen.insert(&desc.name) {
            return Err(ConfigError::Validation(format!(
                "duplicate provider name: {}",
                desc.name
            )));
        }
    }
    Ok(requests)
}

// -- What passed the check --

#[cfg(test)]
pub(crate) use checked::header_for_test;
use checked::{version_header, AuthHeader};
pub(crate) use checked::{ApiPath, CheckedConfig, HeaderName, HeaderValue, ProviderRequest};

/// A module of its own for the checked parts of the config, so their fields are private in the rest
/// of `config` too: only the constructors here build them.
mod checked {
    use super::{
        checked_requests, validate_api_path, validate_header_name, ConfigError, GatewayConfig,
        ProviderDescriptor,
    };

    /// The path of a request to a provider: it passed [`validate_api_path`], or it is the root
    /// ([`ApiPath::root`]).
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct ApiPath(String);

    impl ApiPath {
        /// The check IS [`validate_api_path`], and the message is the same.
        pub(crate) fn parse(api_path: &str, provider: &str) -> Result<Self, ConfigError> {
            validate_api_path(api_path, provider)?;
            Ok(Self(api_path.to_string()))
        }

        /// The root `/`, the path with which a pin is fetched
        /// (`egress.rs::egress_leaf_fingerprint`). It passes [`validate_api_path`] too.
        pub(crate) fn root() -> Self {
            Self("/".to_string())
        }

        pub(crate) fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// The name of a header: it passed [`validate_header_name`], or it is `Content-Type`; it is
    /// never empty.
    #[derive(Clone)]
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct HeaderName(String);

    impl HeaderName {
        /// An empty name means that there is no header. Otherwise the check IS
        /// [`validate_header_name`], and the message is the same.
        fn optional(name: &str, field: &str, provider: &str) -> Result<Option<Self>, ConfigError> {
            if name.is_empty() {
                return Ok(None);
            }
            validate_header_name(name, field, provider)?;
            Ok(Some(Self(name.to_string())))
        }

        fn content_type() -> Self {
            Self("Content-Type".to_string())
        }

        pub(crate) fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// The value of a header, without control characters: from the config (the rules for
    /// `content_type` and `api_version`), or the auth value from the checked prefix and the loaded
    /// key ([`AuthHeader::value`]).
    ///
    /// The auth value carries the key. So every value is zeroed when dropped (I-8), and only test
    /// builds have `Debug`; in the program `{:?}` of a value does not compile.
    #[derive(Clone)]
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct HeaderValue(zeroize::Zeroizing<String>);

    impl HeaderValue {
        /// The rule for `content_type`: not empty, ASCII, no control characters. The value goes
        /// onto the wire without a further check (`http_client.rs::build_request`), where a CR or
        /// LF would end the header line and smuggle in another header.
        pub(super) fn content_type(value: &str, provider: &str) -> Result<Self, ConfigError> {
            if value.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': content_type empty"
                )));
            }
            if !value.is_ascii() {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': content_type must be ASCII"
                )));
            }
            if value.bytes().any(|b| b.is_ascii_control()) {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': content_type contains control characters"
                )));
            }
            Ok(Self(zeroize::Zeroizing::new(value.to_string())))
        }

        /// The rule for `api_version`: ASCII, no control characters, for the same reason as at
        /// `content_type`. Whether it must be set is for [`version_header`].
        fn api_version(value: &str, provider: &str) -> Result<Self, ConfigError> {
            if !value.is_ascii() {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': api_version must be ASCII"
                )));
            }
            if value.bytes().any(|b| b.is_ascii_control()) {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': api_version contains control characters"
                )));
            }
            Ok(Self(zeroize::Zeroizing::new(value.to_string())))
        }

        /// The value. The auth value carries the key, so no value belongs in a log or in the audit
        /// chain (I-8).
        pub(crate) fn expose(&self) -> &str {
            &self.0
        }

        /// Fixture access: the buffer, for the cell that pins its type (I-8).
        #[cfg(test)]
        pub(crate) fn buffer(&self) -> &zeroize::Zeroizing<String> {
            &self.0
        }
    }

    /// Fixture access: a header by the real rules, the name by [`validate_header_name`] and the
    /// value by that of `content_type`.
    ///
    /// Fixture trap: a header that a rule refuses fails the cell.
    #[cfg(test)]
    pub(crate) fn header_for_test(name: &str, value: &str) -> (HeaderName, HeaderValue) {
        let name = HeaderName::optional(name, "header", "test")
            .expect("fixture: the name passes the rule")
            .expect("fixture: the name is not empty");
        let value =
            HeaderValue::content_type(value, "test").expect("fixture: the value passes the rule");
        (name, value)
    }

    /// The auth header of a provider: its name and its prefix. For each request the loaded key
    /// completes the value ([`Self::value`]).
    #[cfg_attr(test, derive(Debug))]
    pub(super) struct AuthHeader {
        name: HeaderName,
        prefix: String,
    }

    impl AuthHeader {
        /// The name by [`HeaderName::optional`], the prefix in ASCII and without control
        /// characters. An empty name means that there is no auth header, and then a prefix would
        /// have no effect, so it is refused. A name without a prefix is fine (`x-api-key: sk-...`).
        pub(super) fn parse(
            name: &str,
            prefix: &str,
            provider: &str,
        ) -> Result<Option<Self>, ConfigError> {
            let name = HeaderName::optional(name, "auth_header_name", provider)?;
            if !prefix.is_ascii() {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': auth_header_prefix must be ASCII"
                )));
            }
            if prefix.bytes().any(|b| b.is_ascii_control()) {
                return Err(ConfigError::Validation(format!(
                    "provider '{provider}': auth_header_prefix contains control characters"
                )));
            }
            match name {
                Some(name) => Ok(Some(Self {
                    name,
                    prefix: prefix.to_string(),
                })),
                None if prefix.is_empty() => Ok(None),
                None => Err(ConfigError::Validation(format!(
                    "provider '{provider}': auth_header_prefix set but auth_header_name is empty \
                     (prefix without header name is dead config)"
                ))),
            }
        }

        /// The auth value: the prefix and the key, both without control characters. The buffer has
        /// the exact size from the start and never grows, so nothing leaves behind a copy that is
        /// not zeroed (I-8).
        fn value(&self, key: &crate::secret_store::LoadedSecret) -> HeaderValue {
            let key = key.value().expose();
            let capacity = self.prefix.len().saturating_add(key.len());
            let mut value = zeroize::Zeroizing::new(String::with_capacity(capacity));
            value.push_str(&self.prefix);
            value.push_str(key);
            HeaderValue(value)
        }
    }

    /// The version header: the name and the value are both set or both empty. A value without a
    /// name would never be sent, in silence, and a name without a value would send an empty header.
    /// The name goes by [`HeaderName::optional`], the value by [`HeaderValue::api_version`].
    pub(super) fn version_header(
        name: &str,
        value: &str,
        provider: &str,
    ) -> Result<Option<(HeaderName, HeaderValue)>, ConfigError> {
        let checked_name = HeaderName::optional(name, "version_header_name", provider)?;
        let has_version = !value.is_empty();
        if has_version != checked_name.is_some() {
            return Err(ConfigError::Validation(format!(
                "provider '{provider}': api_version and version_header_name must both be set or both be empty"
            )));
        }
        let checked_value = if has_version {
            Some(HeaderValue::api_version(value, provider)?)
        } else {
            None
        };
        Ok(checked_name.zip(checked_value))
    }

    /// What a request to a provider takes from its checked config: the path, `Content-Type`, the
    /// version header and the auth header.
    #[cfg_attr(test, derive(Debug))]
    pub(crate) struct ProviderRequest {
        path: ApiPath,
        content_type: HeaderValue,
        version: Option<(HeaderName, HeaderValue)>,
        auth: Option<AuthHeader>,
    }

    impl ProviderRequest {
        /// The parts of a request. The auth header and the version header must have different
        /// names, in any case (RFC 9110 §5.1): with two header lines of the same name nobody could
        /// say which one counts.
        pub(super) fn new(
            path: ApiPath,
            content_type: HeaderValue,
            version: Option<(HeaderName, HeaderValue)>,
            auth: Option<AuthHeader>,
            provider: &str,
        ) -> Result<Self, ConfigError> {
            if let (Some(auth), Some((version_name, _))) = (&auth, &version) {
                if auth
                    .name
                    .as_str()
                    .eq_ignore_ascii_case(version_name.as_str())
                {
                    return Err(ConfigError::Validation(format!(
                        "provider '{provider}': auth_header_name and version_header_name must \
                         differ (in any case)"
                    )));
                }
            }
            Ok(Self {
                path,
                content_type,
                version,
                auth,
            })
        }

        pub(crate) fn path(&self) -> &ApiPath {
            &self.path
        }

        /// Whether a request carries a key: there is an auth header.
        pub(crate) fn needs_key(&self) -> bool {
            self.auth.is_some()
        }

        /// The headers of a request, in this order: auth (only with an auth header AND a key),
        /// `Content-Type`, the version if there is one. Each value is zeroed when dropped
        /// (I-8).
        pub(crate) fn headers(
            &self,
            key: Option<&crate::secret_store::LoadedSecret>,
        ) -> Vec<(HeaderName, HeaderValue)> {
            let mut headers = Vec::new();
            if let (Some(auth), Some(key)) = (&self.auth, key) {
                headers.push((auth.name.clone(), auth.value(key)));
            }
            headers.push((HeaderName::content_type(), self.content_type.clone()));
            if let Some((name, value)) = &self.version {
                headers.push((name.clone(), value.clone()));
            }
            headers
        }
    }

    /// A config that passed the check, with the [`ProviderRequest`] of each provider in the same
    /// order; both come from ONE pass ([`checked_requests`]).
    pub(crate) struct CheckedConfig {
        config: GatewayConfig,
        requests: Vec<ProviderRequest>,
    }

    impl CheckedConfig {
        /// The check IS [`checked_requests`], as in [`super::validate`].
        pub(crate) fn check(config: GatewayConfig) -> Result<Self, ConfigError> {
            let requests = checked_requests(&config)?;
            Ok(Self { config, requests })
        }

        /// The checked config as it was read.
        pub(crate) fn config(&self) -> &GatewayConfig {
            &self.config
        }

        pub(super) fn into_config(self) -> GatewayConfig {
            self.config
        }

        /// The descriptor of the provider `name` and the parts of its request. It goes through the
        /// whole list without stopping at the match, so the time does not depend on the place of
        /// the match. The check has ruled out that a name is there twice.
        pub(crate) fn provider(
            &self,
            name: &str,
        ) -> Option<(&ProviderDescriptor, &ProviderRequest)> {
            let mut found = None;
            for (descriptor, request) in self.config.providers.iter().zip(&self.requests) {
                if descriptor.name == name {
                    found = Some((descriptor, request));
                }
            }
            found
        }
    }
}

// -- Load and write --

/// Loads and checks the config from a TOML file ([`load_checked`] without the checked parts).
pub fn load(path: &Path) -> Result<GatewayConfig, ConfigError> {
    load_checked(path).map(CheckedConfig::into_config)
}

/// Loads and checks the config from a TOML file and keeps the checked parts of a request for each
/// provider; the start and the reload take this way.
pub(crate) fn load_checked(path: &Path) -> Result<CheckedConfig, ConfigError> {
    // At most 64 KiB, and only a regular file outside /proc, /sys and /dev (I-33).
    let content =
        crate::cli_util::read_file_bounded_string(path, crate::cli_util::MAX_CONFIG_TOML_BYTES)
            .map_err(|e| ConfigError::Io(e.to_string()))?;
    let config = parse_toml(&content).map_err(ConfigError::Parse)?;
    CheckedConfig::check(config)
}

/// Parses the content of a `config.toml`. A TOML error becomes ONE line,
/// `TOML parse error at line L, column C: <message>`, or `TOML parse error: <message>` if the place
/// is not known. It leaves out the source line that the `toml` crate prints with it.
///
/// A line break (LF, CR) inside the message becomes a space: the quoted name of a key can have one,
/// and the message must stay one line even where nothing filters it.
pub(crate) fn parse_toml(content: &str) -> Result<GatewayConfig, String> {
    toml::from_str(content).map_err(|e| toml_error_line(content, &e))
}

/// The one line for a TOML error in `content` ([`parse_toml`]).
fn toml_error_line(content: &str, error: &toml::de::Error) -> String {
    let message = error.message().replace(['\n', '\r'], " ");
    match error.span() {
        Some(span) => {
            let TextPosition { line, column } = line_and_column(content, span.start);
            format!("TOML parse error at line {line}, column {column}: {message}")
        }
        None => format!("TOML parse error: {message}"),
    }
}

/// A place in the text, counted from 1; the column counts characters and not bytes.
struct TextPosition {
    line: usize,
    column: usize,
}

/// The line and the column of the byte `offset` in `content`. Every character that lies wholly
/// before it counts: an offset inside a character points to this one, and an offset at or beyond
/// the end points behind the last one.
fn line_and_column(content: &str, offset: usize) -> TextPosition {
    let mut line: usize = 1;
    let mut column: usize = 1;
    for (index, ch) in content.char_indices() {
        if offset.saturating_sub(index) < ch.len_utf8() {
            break;
        }
        if ch == '\n' {
            line = line.saturating_add(1);
            column = 1;
        } else {
            column = column.saturating_add(1);
        }
    }
    TextPosition { line, column }
}

/// The config as TOML: first the single values (no line for a `None`), then for each provider
/// `[[providers]]` with `[providers.meta]` and, with the feature, `[providers.mock]`; without a
/// provider `providers = []`.
///
/// Every string is a basic string ([`toml_basic_string`]), so the text exists for any config, and
/// there is no error. The structs are taken apart without `..`: a new field that is missing here
/// does not compile.
pub(crate) fn to_toml(config: &GatewayConfig) -> String {
    let GatewayConfig {
        socket_group,
        door_port,
        providers,
    } = config;
    let mut out = String::new();
    if let Some(group) = socket_group {
        out.push_str(&format!("socket_group = {}\n", toml_basic_string(group)));
    }
    if let Some(port) = door_port {
        out.push_str(&format!("door_port = {port}\n"));
    }
    if providers.is_empty() {
        out.push_str("providers = []\n");
    }
    for provider in providers {
        push_provider_tables(&mut out, provider);
    }
    out
}

/// Appends the tables of a provider to `out` ([`to_toml`]).
fn push_provider_tables(out: &mut String, provider: &ProviderDescriptor) {
    let ProviderDescriptor {
        name,
        host,
        port,
        meta,
        #[cfg(feature = "mock-connector")]
        mock,
    } = provider;
    let ProviderMeta {
        api_version,
        content_type,
        api_path,
        auth_header_name,
        auth_header_prefix,
        version_header_name,
        model_field_name,
    } = meta;
    out.push_str(&format!(
        "\n[[providers]]\nname = {}\nhost = {}\nport = {port}\n",
        toml_basic_string(name),
        toml_basic_string(host),
    ));
    out.push_str(&format!(
        "\n[providers.meta]\napi_version = {}\ncontent_type = {}\napi_path = {}\n\
         auth_header_name = {}\nauth_header_prefix = {}\nversion_header_name = {}\n\
         model_field_name = {}\n",
        toml_basic_string(api_version),
        toml_basic_string(content_type),
        toml_basic_string(api_path),
        toml_basic_string(auth_header_name),
        toml_basic_string(auth_header_prefix),
        toml_basic_string(version_header_name),
        toml_basic_string(model_field_name),
    ));
    #[cfg(feature = "mock-connector")]
    if let Some(MockConfig {
        mode,
        status_code,
        latency_ms,
    }) = mock
    {
        out.push_str(&format!(
            "\n[providers.mock]\nmode = {}\nstatus_code = {status_code}\nlatency_ms = {latency_ms}\n",
            toml_basic_string(mode.name()),
        ));
    }
}

/// A string as a TOML basic string (TOML 1.0, "String"): `"` and `\` with a backslash, the control
/// characters U+0000 to U+001F and U+007F as an escape (the short one where TOML has one, otherwise
/// four hex digits); every other character as it is.
fn toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The descriptor of the provider `name`.
pub(crate) fn find_provider<'a>(
    config: &'a GatewayConfig,
    name: &str,
) -> Option<&'a ProviderDescriptor> {
    config.providers.iter().find(|p| p.name == name)
}

// -- Tests --

#[cfg(test)]
#[path = "config_tests.rs"]
pub(crate) mod tests;
