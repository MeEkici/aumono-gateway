//! The records of the audit chain and their vocabulary: the record ([`AuditRecord`]) with its TLS
//! metadata, kind, reason and decision ([`EventKind`], [`AuditReason`], [`AuditDecision`]), the
//! new event ([`AuditEvent`]) and the fields as text ([`EventText`]), from which hash, filter and
//! merge compute. Child module of `audit`.

use serde::{Deserialize, Serialize};

/// TLS metadata of a connection, for forensics: the stored form, nested in
/// [`AuditRecord`]. If the TLS library turns out to be compromised, it shows after
/// the fact which connections had unusual certificates (by their hash). The order
/// of the fields in the hash is set by `compute_record_hash`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsAuditRecord {
    /// SHA-256 over the whole certificate chain of the peer (DER, concatenated).
    pub cert_chain_sha256: String,
    /// TLS protocol version, such as "TLSv1_3".
    pub tls_version: String,
    /// Negotiated cipher suite, such as "TLS13_AES_256_GCM_SHA384".
    pub cipher_suite: String,
    /// Server name indication from the ClientHello.
    pub sni: String,
    /// Target address (host:port) of the outgoing connection.
    pub peer_addr: String,
}

/// One entry of the audit chain, as it stands in the file. The mandatory fields
/// follow POLICY_SPEC §6.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: u64,
    pub ts: String,
    pub event_kind: String,
    pub policy_hash: String,
    pub subject_id: String,
    /// PID of the process that wrote the record, for forensics.
    pub process_pid: u32,
    pub action: String,
    pub decision: String,
    pub reason_code: String,
    pub detail: String,
    // Mandatory fields (POLICY_SPEC §6)
    pub resource_ref: String,
    pub provider: String,
    pub provider_model_id: String,
    pub token_in: u64,
    pub token_out: u64,
    pub token_total: u64,
    // Chain
    pub prev_hash: String,
    pub record_hash: String,
    /// HMAC-SHA256 over `record_hash`; empty if there was no HMAC key.
    pub record_hmac: String,
    /// True if there was an HMAC key when the record was written; it goes into
    /// `record_hash`. Against HMAC stripping: an attacker cannot empty the HMACs
    /// without breaking the hash chain, as long as the verification has the key.
    pub hmac_present: bool,
    /// TLS metadata, for forensics; read only as an object (`object_form.rs`). Without TLS the
    /// field is missing in the JSONL line (`skip_serializing_if`), and `default` reads that as
    /// None.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::object_form::optional_object")]
    pub tls_info: Option<TlsAuditRecord>,
}

/// TLS metadata of a connection for a new event, borrowed; `egress.rs` fills it.
/// None in [`AuditEvent`] means that the event has no TLS context. `Copy`, so that
/// several events of one connection can carry it.
#[derive(Clone, Copy)]
pub struct TlsAuditInfo<'a> {
    /// SHA-256 over the whole certificate chain of the peer (DER, concatenated).
    pub cert_chain_sha256: &'a str,
    /// TLS protocol version, such as "TLSv1_3".
    pub tls_version: &'a str,
    /// Negotiated cipher suite, such as "TLS13_AES_256_GCM_SHA384".
    pub cipher_suite: &'a str,
    /// Server name indication from the ClientHello.
    pub sni: &'a str,
    /// Target address (host:port) of the outgoing connection.
    pub peer_addr: &'a str,
}

/// Placeholder in the field `policy_hash` for records WITHOUT a policy
/// (`POLICY_SPEC` §6, I-44 class V): the start (crash detection, root override,
/// integrity, reset, a start rejected without a confirmed policy), the upkeep of
/// the chain (cap warning, notes of a merge, rotation pivot), the events of the
/// secret store, the traces of recovery and rollback, a kill switch toggle without
/// an anchor, the change of the passphrase or the recovery key.
/// EXACTLY ONE word from ONE source: every placeholder takes this constant, and the
/// tests pin the literal. An EMPTY value is no placeholder: on the kinds that carry
/// an anchor it violates the format (`policy_anchor_from_record`), on the others no
/// code evaluates it. The snapshot in the DETAIL of a pivot (`policy_hash=none`,
/// `rotation::parse_pivot_anchors`) is a format of its own with its own literal and
/// does not take this constant.
pub(crate) const POLICY_HASH_NONE: &str = "none";

/// Kind of a record: the closed set of kinds the gateway writes. The wording
/// ([`EventKind::as_str`]) stands like this on disk and in the hash and never
/// changes. A chain read from disk can carry kinds that are missing here (old
/// names, other versions) — the reader takes them as text.
#[derive(Clone, Copy)]
pub enum EventKind {
    GatewayInit,
    GatewayStarted,
    GatewayStopped,
    GatewayCrashDetected,
    GatewayAuditFailure,
    GatewayShutdownRequested,
    GatewayStartRejected,
    GatewayRootOverride,
    ShutdownDenied,
    SelfIntegrityFailed,
    #[cfg(feature = "mock-connector")]
    MockProviderActive,
    PolicyActivated,
    PolicyUpdated,
    PolicyAllow,
    PolicyDeny,
    PolicyUnpinnedEntry,
    PolicyNonPublicIpsAllowed,
    ProviderRollback,
    KillSwitchArmed,
    KillSwitchTriggered,
    KillSwitchReleased,
    KillSwitchReload,
    /// Reset note: the start has archived a corrupted or tampered chain and begun a
    /// new one (`cli_boot_chain.rs::archive_and_reset_audit`); read by
    /// `audit_anchor.rs::ks_reset_from_record`.
    KillSwitchResetOnAuditReset,
    RecoveryFailed,
    RecoveryDiscarded,
    /// Written by `gateway passphrase change` and by the route of the daemon before
    /// the root file is replaced (`cli_init.rs::cmd_passphrase_change` ·
    /// `proxy_key_root_routes.rs::handle_passphrase_change`).
    PassphraseChanged,
    /// The replacing after [`Self::PassphraseChanged`] failed, the root file stayed
    /// as it was; `detail` names the cause.
    PassphraseChangeFailed,
    /// Written by `gateway passphrase recover` before the root file is replaced
    /// (`cli_init.rs::cmd_passphrase_recover`): a new passphrase by way of the
    /// recovery key.
    PassphraseRecovered,
    /// The replacing after [`Self::PassphraseRecovered`] failed, the root file stayed
    /// as it was; `detail` names the cause.
    PassphraseRecoveryFailed,
    /// Written by `gateway recovery-key replace` and by the route of the daemon
    /// before the root file is replaced (`cli_init.rs::cmd_recovery_key_replace` ·
    /// `proxy_key_root_routes.rs::handle_recovery_key_replace`): a new recovery key;
    /// after that the old one no longer opens the file.
    RecoveryKeyReplaced,
    /// The replacing after [`Self::RecoveryKeyReplaced`] failed, the root file stayed
    /// as it was; `detail` names the cause.
    RecoveryKeyReplaceFailed,
    SecretStoreRead,
    SecretStoreWrite,
    SecretStoreDelete,
    SecretStoreFailed,
    SecretStoreRejected,
    SecretStoreDecryptFail,
    SecretStoreLoadRejected,
    SecretStoreRollbackDetected,
    SecretStoreRecoveryGap,
    SecretStoreReanchored,
    /// I-39: the pivot of a rotation (`PLAN_SPEC` §0.M.4), the ONLY legitimate record 0 whose
    /// `prev_hash` is not the genesis hash (head truncation brake in
    /// `verify_record_step`). Written by `rotation::build_and_persist_rotation`; read
    /// by the brake, by the readers of the anchors and by
    /// `rotation::pivot_ks_seq_from_record` — all through this variant, and the cells
    /// pin the literal.
    AuditRotationPivot,
    AuditCapWarn,
    AuditMergeSkipped,
    /// Compared with the saved state, the file was missing on disk or records at its
    /// end were, or loading discarded its last line; the save writes it whole
    /// (`AuditStore::note_restore`).
    AuditFileRestored,
    /// The tail anchor knows records that neither the disk nor the memory has
    /// (`AuditStore::note_lost_records`).
    AuditRecordsLost,
    ProxyRequestDeny,
    AiRequestIntent,
    AiRequestResult,
    AiRequestDeny,
    PayloadTooLarge,
    RuntimeExceeded,
    NetEgressAllow,
    NetEgressDeny,
    TunnelOpen,
    TunnelClose,
    BindIntent,
    BindResult,
    BindDeny,
    SessionUnlocked,
    SessionLocked,
    #[cfg(feature = "mock-connector")]
    MockRequestIntent,
    #[cfg(feature = "mock-connector")]
    MockRequestResult,
    #[cfg(feature = "mock-connector")]
    MockRequestDeny,
}

impl EventKind {
    /// The wording of the kind on disk and in the hash.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayInit => "GATEWAY_INIT",
            Self::GatewayStarted => "GATEWAY_STARTED",
            Self::GatewayStopped => "GATEWAY_STOPPED",
            Self::GatewayCrashDetected => "GATEWAY_CRASH_DETECTED",
            Self::GatewayAuditFailure => "GATEWAY_AUDIT_FAILURE",
            Self::GatewayShutdownRequested => "GATEWAY_SHUTDOWN_REQUESTED",
            Self::GatewayStartRejected => "GATEWAY_START_REJECTED",
            Self::GatewayRootOverride => "GATEWAY_ROOT_OVERRIDE",
            Self::ShutdownDenied => "SHUTDOWN_DENIED",
            Self::SelfIntegrityFailed => "SELF_INTEGRITY_FAILED",
            #[cfg(feature = "mock-connector")]
            Self::MockProviderActive => "MOCK_PROVIDER_ACTIVE",
            Self::PolicyActivated => "POLICY_ACTIVATED",
            Self::PolicyUpdated => "POLICY_UPDATED",
            Self::PolicyAllow => "POLICY_ALLOW",
            Self::PolicyDeny => "POLICY_DENY",
            Self::PolicyUnpinnedEntry => "POLICY_UNPINNED_ENTRY",
            Self::PolicyNonPublicIpsAllowed => "POLICY_NON_PUBLIC_IPS_ALLOWED",
            Self::ProviderRollback => "PROVIDER_ROLLBACK",
            Self::KillSwitchArmed => "KILL_SWITCH_ARMED",
            Self::KillSwitchTriggered => "KILL_SWITCH_TRIGGERED",
            Self::KillSwitchReleased => "KILL_SWITCH_RELEASED",
            Self::KillSwitchReload => "KILL_SWITCH_RELOAD",
            Self::KillSwitchResetOnAuditReset => "KILL_SWITCH_RESET_ON_AUDIT_RESET",
            Self::RecoveryFailed => "RECOVERY_FAILED",
            Self::RecoveryDiscarded => "RECOVERY_DISCARDED",
            Self::PassphraseChanged => "PASSPHRASE_CHANGED",
            Self::PassphraseChangeFailed => "PASSPHRASE_CHANGE_FAILED",
            Self::PassphraseRecovered => "PASSPHRASE_RECOVERED",
            Self::PassphraseRecoveryFailed => "PASSPHRASE_RECOVERY_FAILED",
            Self::RecoveryKeyReplaced => "RECOVERY_KEY_REPLACED",
            Self::RecoveryKeyReplaceFailed => "RECOVERY_KEY_REPLACE_FAILED",
            Self::SecretStoreRead => "SECRET_STORE_READ",
            Self::SecretStoreWrite => "SECRET_STORE_WRITE",
            Self::SecretStoreDelete => "SECRET_STORE_DELETE",
            Self::SecretStoreFailed => "SECRET_STORE_FAILED",
            Self::SecretStoreRejected => "SECRET_STORE_REJECTED",
            Self::SecretStoreDecryptFail => "SECRET_STORE_DECRYPT_FAIL",
            Self::SecretStoreLoadRejected => "SECRET_STORE_LOAD_REJECTED",
            Self::SecretStoreRollbackDetected => "SECRET_STORE_ROLLBACK_DETECTED",
            Self::SecretStoreRecoveryGap => "SECRET_STORE_RECOVERY_GAP",
            Self::SecretStoreReanchored => "SECRET_STORE_REANCHORED",
            Self::AuditRotationPivot => "AUDIT_ROTATION_PIVOT",
            Self::AuditCapWarn => "AUDIT_CAP_WARN",
            Self::AuditMergeSkipped => "AUDIT_MERGE_SKIPPED",
            Self::AuditFileRestored => "AUDIT_FILE_RESTORED",
            Self::AuditRecordsLost => "AUDIT_RECORDS_LOST",
            Self::ProxyRequestDeny => "PROXY_REQUEST_DENY",
            Self::AiRequestIntent => "AI_REQUEST_INTENT",
            Self::AiRequestResult => "AI_REQUEST_RESULT",
            Self::AiRequestDeny => "AI_REQUEST_DENY",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::RuntimeExceeded => "RUNTIME_EXCEEDED",
            Self::NetEgressAllow => "NET_EGRESS_ALLOW",
            Self::NetEgressDeny => "NET_EGRESS_DENY",
            Self::TunnelOpen => "TUNNEL_OPEN",
            Self::TunnelClose => "TUNNEL_CLOSE",
            Self::BindIntent => "BIND_INTENT",
            Self::BindResult => "BIND_RESULT",
            Self::BindDeny => "BIND_DENY",
            Self::SessionUnlocked => "SESSION_UNLOCKED",
            Self::SessionLocked => "SESSION_LOCKED",
            #[cfg(feature = "mock-connector")]
            Self::MockRequestIntent => "MOCK_REQUEST_INTENT",
            #[cfg(feature = "mock-connector")]
            Self::MockRequestResult => "MOCK_REQUEST_RESULT",
            #[cfg(feature = "mock-connector")]
            Self::MockRequestDeny => "MOCK_REQUEST_DENY",
        }
    }

    /// I-41: whether the kind is exempt from the normal cap, in either regime.
    /// Criterion: the system, the lifecycle or the operator causes it, and requests
    /// cannot flood it. An exempt kind may write into the terminal reserve, up to MAX;
    /// the kinds that requests cause (`POLICY_DENY`, AI_*, PROXY_*) and
    /// SHUTDOWN_DENIED, which can be flooded, stay under the normal cap. Apart from
    /// that, the buffer of a request goes into the chain whole, and the normal cap
    /// applies after it (`audit_append.rs::CapClass::Buffered`).
    ///
    /// ⚠ `POLICY_*` is NOT uniform: `POLICY_ACTIVATED` and `POLICY_UPDATED` carry an
    /// anchor (`POLICY_SPEC` §3.4) and no request causes them; `POLICY_DENY` and
    /// `POLICY_ALLOW` come from requests and are NOT exempt.
    /// `GATEWAY_INIT` needs no exemption — at `init` the chain is empty.
    ///
    /// The four kill switch events ARMED, TRIGGERED, RELEASED and RESET_ON_AUDIT_RESET come from
    /// the operator or from a reset. KILL_SWITCH_RELOAD is NOT exempt, on purpose: a request that
    /// finds the state file changed writes it (`proxy_reload.rs::emit_ks_reload_audit`), so
    /// requests set its rate. AUDIT_FILE_RESTORED and AUDIT_RECORDS_LOST stay under the normal cap:
    /// each note follows an intervention on the disk, not the lifecycle of the process.
    /// SECRET_STORE_RECOVERY_GAP and SECRET_STORE_REANCHORED are exempt
    /// (SECRET_STORE_SPEC §6.2 point 3 / §5.6: they carry an anchor, ONE event per gap or
    /// attestation). GATEWAY_START_REJECTED is exempt: ONE record per rejected start, at the origin
    /// gate (I5) even before the cap regime is set (`cli_boot.rs::boot_i5_policy`); every start
    /// needs the passphrase and a verified chain. PASSPHRASE_CHANGED and PASSPHRASE_CHANGE_FAILED
    /// are exempt: only the change of the passphrase writes them (`gateway passphrase change` and
    /// the route of the daemon), each at most once per run or request and only after the current
    /// passphrase was proven — changing a passphrase that became known must not depend on the cap.
    /// PASSPHRASE_RECOVERED and PASSPHRASE_RECOVERY_FAILED likewise: only
    /// `gateway passphrase recover` writes them, each at most once per run and only after the
    /// recovery key was proven. RECOVERY_KEY_REPLACED and RECOVERY_KEY_REPLACE_FAILED likewise:
    /// only the replacing of the recovery key writes them (`gateway recovery-key replace` and the
    /// route of the daemon), each at most once per run or request and only after the current
    /// passphrase was proven — replacing a key that became known must not depend on the cap.
    /// ⛔ An event that carries an anchor and fails at the cap leaves a file state
    /// without its anchor and blocks the next start (`POLICY_SPEC` §3.4).
    /// Every kind stands in exactly one arm: a new kind compiles only once it is
    /// placed.
    pub(super) fn is_cap_exempt(self) -> bool {
        match self {
            Self::GatewayStarted
            | Self::GatewayStopped
            | Self::GatewayCrashDetected
            | Self::GatewayAuditFailure
            | Self::GatewayShutdownRequested
            | Self::SelfIntegrityFailed
            | Self::GatewayStartRejected
            | Self::GatewayRootOverride
            | Self::KillSwitchArmed
            | Self::KillSwitchTriggered
            | Self::KillSwitchReleased
            | Self::KillSwitchResetOnAuditReset
            | Self::SecretStoreRecoveryGap
            | Self::SecretStoreReanchored
            | Self::PolicyActivated
            | Self::PolicyUpdated
            | Self::PassphraseChanged
            | Self::PassphraseChangeFailed
            | Self::PassphraseRecovered
            | Self::PassphraseRecoveryFailed
            | Self::RecoveryKeyReplaced
            | Self::RecoveryKeyReplaceFailed => true,
            Self::GatewayInit
            | Self::ShutdownDenied
            | Self::PolicyAllow
            | Self::PolicyDeny
            | Self::PolicyUnpinnedEntry
            | Self::PolicyNonPublicIpsAllowed
            | Self::ProviderRollback
            | Self::KillSwitchReload
            | Self::RecoveryFailed
            | Self::RecoveryDiscarded
            | Self::SecretStoreRead
            | Self::SecretStoreWrite
            | Self::SecretStoreDelete
            | Self::SecretStoreFailed
            | Self::SecretStoreRejected
            | Self::SecretStoreDecryptFail
            | Self::SecretStoreLoadRejected
            | Self::SecretStoreRollbackDetected
            | Self::AuditRotationPivot
            | Self::AuditCapWarn
            | Self::AuditMergeSkipped
            | Self::AuditFileRestored
            | Self::AuditRecordsLost
            | Self::ProxyRequestDeny
            | Self::AiRequestIntent
            | Self::AiRequestResult
            | Self::AiRequestDeny
            | Self::PayloadTooLarge
            | Self::RuntimeExceeded
            | Self::NetEgressAllow
            | Self::NetEgressDeny
            | Self::TunnelOpen
            | Self::TunnelClose
            | Self::BindIntent
            | Self::BindResult
            | Self::BindDeny
            | Self::SessionUnlocked
            | Self::SessionLocked => false,
            #[cfg(feature = "mock-connector")]
            Self::MockProviderActive
            | Self::MockRequestIntent
            | Self::MockRequestResult
            | Self::MockRequestDeny => false,
        }
    }
}

/// Reason of a record: the closed set of `reason_code`s the gateway writes;
/// [`AuditReason::None`] is the empty field. The wording ([`AuditReason::as_str`])
/// stands like this on disk and in the hash and never changes; a chain read from
/// disk can carry reasons that are missing here.
#[derive(Clone, Copy)]
pub enum AuditReason {
    None,
    KillSwitchActive,
    SubjectNotFound,
    SubjectDisabled,
    NoMatchingCapability,
    CapabilityMatched,
    BindingDisabled,
    RateLimitExceeded,
    CapabilityTtlExpired,
    ModelNotAllowed,
    BootOk,
    InitOk,
    PolicyLoaded,
    UngracefulShutdown,
    AllowRootFlag,
    PolicyNotConfirmed,
    ConfigPolicyMismatch,
    IntegrityMismatch,
    #[cfg(feature = "mock-connector")]
    MockActive,
    CorruptionArchived,
    /// The file of the chain was missing although it had been saved before.
    AuditFileMissing,
    /// Records at the end of the saved state were missing in the file.
    AuditRecordsMissing,
    /// Loading discarded the last line of the file.
    AuditRestDiscarded,
    Signal,
    WireShutdown,
    AuditFailure,
    AuditAppendFailed,
    /// Reading something from the chain failed, such as the anchor of the secret store.
    AuditReadFailed,
    AuditPersistFailed,
    FlockFailed,
    KillSwitchStatePersistFailed,
    UidMatch,
    UidMismatch,
    ThreadSpawnFailed,
    TimeoutSetupFailed,
    PeerIdentityFailed,
    InvalidHttpHead,
    InvalidJson,
    EmptyField,
    EmptyMessage,
    MessageTooLarge,
    WireReadError,
    MemoryLimit,
    UnsupportedRoute,
    UnsupportedAction,
    SessionRequired,
    SessionActive,
    KillSwitchBlocked,
    PolicyConfirmRejected,
    PolicyReloadRejected,
    ProviderUnavailable,
    ModelFieldRejected,
    PassphraseRejected,
    ProviderOpRejected,
    DoorOpRejected,
    KeyRootOpRejected,
    PolicySettingRejected,
    GatewayLockHeld,
    CliUpdate,
    SessionUpdate,
    IntentCorrupt,
    IntentClearedNoRecovery,
    StoreFailed,
    PolicyWriteFailed,
    ConfigWriteFailed,
    AnchorFailed,
    /// Denies an AI request because loading its key failed at an error of the store
    /// (step `secret_load`).
    SecretLoadFailed,
    PayloadTooLarge,
    RuntimeExceeded,
    CertPinMismatch,
    CertInvalid,
    TlsHandshakeError,
    TlsConfigError,
    TransportError,
    NonPublicIp,
    ResponseTooLarge,
    BodyTruncated,
    ResolveFailed,
    ConnectFailed,
    ClientClosed,
    TargetClosed,
    LimitBytesIn,
    LimitBytesOut,
    LimitRuntime,
    GatewayShutdown,
    IoError,
    IdleTimeout,
    PolicyChanged,
    FileActivated,
    FileDeactivated,
    FailClosed,
    /// The permissions at the place of the socket deny a bind BEFORE the decision —
    /// the only such reason; the decision brings its own.
    PermissionDenied,
    AuditRotationCap,
    AuditRotationManual,
    AuditCapWarn80,
    AuditCapWarn90,
}

impl AuditReason {
    /// The wording of the reason on disk and in the hash.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::KillSwitchActive => "KILL_SWITCH_ACTIVE",
            Self::SubjectNotFound => "SUBJECT_NOT_FOUND",
            Self::SubjectDisabled => "SUBJECT_DISABLED",
            Self::NoMatchingCapability => "NO_MATCHING_CAPABILITY",
            Self::CapabilityMatched => "CAPABILITY_MATCHED",
            Self::BindingDisabled => "BINDING_DISABLED",
            Self::RateLimitExceeded => "RATE_LIMIT_EXCEEDED",
            Self::CapabilityTtlExpired => "CAPABILITY_TTL_EXPIRED",
            Self::ModelNotAllowed => "MODEL_NOT_ALLOWED",
            Self::BootOk => "BOOT_OK",
            Self::InitOk => "INIT_OK",
            Self::PolicyLoaded => "POLICY_LOADED",
            Self::UngracefulShutdown => "UNGRACEFUL_SHUTDOWN",
            Self::AllowRootFlag => "ALLOW_ROOT_FLAG",
            Self::PolicyNotConfirmed => "POLICY_NOT_CONFIRMED",
            Self::ConfigPolicyMismatch => "CONFIG_POLICY_MISMATCH",
            Self::IntegrityMismatch => "INTEGRITY_MISMATCH",
            #[cfg(feature = "mock-connector")]
            Self::MockActive => "MOCK_ACTIVE",
            Self::CorruptionArchived => "CORRUPTION_ARCHIVED",
            Self::AuditFileMissing => "AUDIT_FILE_MISSING",
            Self::AuditRecordsMissing => "AUDIT_RECORDS_MISSING",
            Self::AuditRestDiscarded => "AUDIT_REST_DISCARDED",
            Self::Signal => "SIGNAL",
            Self::WireShutdown => "WIRE_SHUTDOWN",
            Self::AuditFailure => "AUDIT_FAILURE",
            Self::AuditAppendFailed => "AUDIT_APPEND_FAILED",
            Self::AuditReadFailed => "AUDIT_READ_FAILED",
            Self::AuditPersistFailed => "AUDIT_PERSIST_FAILED",
            Self::FlockFailed => "FLOCK_FAILED",
            Self::KillSwitchStatePersistFailed => "KILL_SWITCH_STATE_PERSIST_FAILED",
            Self::UidMatch => "UID_MATCH",
            Self::UidMismatch => "UID_MISMATCH",
            Self::ThreadSpawnFailed => "THREAD_SPAWN_FAILED",
            Self::TimeoutSetupFailed => "TIMEOUT_SETUP_FAILED",
            Self::PeerIdentityFailed => "PEER_IDENTITY_FAILED",
            Self::InvalidHttpHead => "INVALID_HTTP_HEAD",
            Self::InvalidJson => "INVALID_JSON",
            Self::EmptyField => "EMPTY_FIELD",
            Self::EmptyMessage => "EMPTY_MESSAGE",
            Self::MessageTooLarge => "MESSAGE_TOO_LARGE",
            Self::WireReadError => "WIRE_READ_ERROR",
            Self::MemoryLimit => "MEMORY_LIMIT",
            Self::UnsupportedRoute => "UNSUPPORTED_ROUTE",
            Self::UnsupportedAction => "UNSUPPORTED_ACTION",
            Self::SessionRequired => "SESSION_REQUIRED",
            Self::SessionActive => "SESSION_ACTIVE",
            Self::KillSwitchBlocked => "KILL_SWITCH_BLOCKED",
            Self::PolicyConfirmRejected => "POLICY_CONFIRM_REJECTED",
            Self::PolicyReloadRejected => "POLICY_RELOAD_REJECTED",
            Self::ProviderUnavailable => "PROVIDER_UNAVAILABLE",
            Self::ModelFieldRejected => "MODEL_FIELD_REJECTED",
            Self::PassphraseRejected => "PASSPHRASE_REJECTED",
            Self::ProviderOpRejected => "PROVIDER_OP_REJECTED",
            Self::DoorOpRejected => "DOOR_OP_REJECTED",
            Self::KeyRootOpRejected => "KEY_ROOT_OP_REJECTED",
            Self::PolicySettingRejected => "POLICY_SETTING_REJECTED",
            Self::GatewayLockHeld => "GATEWAY_LOCK_HELD",
            Self::CliUpdate => "CLI_UPDATE",
            Self::SessionUpdate => "SESSION_UPDATE",
            Self::IntentCorrupt => "INTENT_CORRUPT",
            Self::IntentClearedNoRecovery => "INTENT_CLEARED_NO_RECOVERY",
            Self::StoreFailed => "STORE_FAILED",
            Self::PolicyWriteFailed => "POLICY_WRITE_FAILED",
            Self::ConfigWriteFailed => "CONFIG_WRITE_FAILED",
            Self::AnchorFailed => "ANCHOR_FAILED",
            Self::SecretLoadFailed => "SECRET_LOAD_FAILED",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::RuntimeExceeded => "RUNTIME_EXCEEDED",
            Self::CertPinMismatch => "CERT_PIN_MISMATCH",
            Self::CertInvalid => "CERT_INVALID",
            Self::TlsHandshakeError => "TLS_HANDSHAKE_ERROR",
            Self::TlsConfigError => "TLS_CONFIG_ERROR",
            Self::TransportError => "TRANSPORT_ERROR",
            Self::NonPublicIp => "NON_PUBLIC_IP",
            Self::ResponseTooLarge => "RESPONSE_TOO_LARGE",
            Self::BodyTruncated => "BODY_TRUNCATED",
            Self::ResolveFailed => "RESOLVE_FAILED",
            Self::ConnectFailed => "CONNECT_FAILED",
            Self::ClientClosed => "CLIENT_CLOSED",
            Self::TargetClosed => "TARGET_CLOSED",
            Self::LimitBytesIn => "LIMIT_BYTES_IN",
            Self::LimitBytesOut => "LIMIT_BYTES_OUT",
            Self::LimitRuntime => "LIMIT_RUNTIME",
            Self::GatewayShutdown => "GATEWAY_SHUTDOWN",
            Self::IoError => "IO_ERROR",
            Self::IdleTimeout => "IDLE_TIMEOUT",
            Self::PolicyChanged => "POLICY_CHANGED",
            Self::FileActivated => "FILE_ACTIVATED",
            Self::FileDeactivated => "FILE_DEACTIVATED",
            Self::FailClosed => "FAIL_CLOSED",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::AuditRotationCap => "AUDIT_ROTATION_CAP",
            Self::AuditRotationManual => "AUDIT_ROTATION_MANUAL",
            Self::AuditCapWarn80 => "AUDIT_CAP_WARN_80",
            Self::AuditCapWarn90 => "AUDIT_CAP_WARN_90",
        }
    }
}

/// Decision of a record; [`AuditDecision::None`] is the empty field of the
/// informative records. The wording ([`AuditDecision::as_str`]) stands like this on
/// disk and in the hash and never changes.
#[derive(Clone, Copy)]
pub enum AuditDecision {
    Allow,
    Deny,
    Error,
    None,
}

impl AuditDecision {
    /// The wording of the decision on disk and in the hash.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
            Self::None => "",
        }
    }
}

/// A new event, the input of `append`. The fields follow POLICY_SPEC §6.
pub struct AuditEvent<'a> {
    pub event_kind: EventKind,
    pub policy_hash: &'a str,
    pub subject_id: &'a str,
    pub action: &'a str,
    pub decision: AuditDecision,
    pub reason_code: AuditReason,
    pub detail: &'a str,
    pub resource_ref: &'a str,
    pub provider: &'a str,
    pub provider_model_id: &'a str,
    pub token_in: u64,
    pub token_out: u64,
    pub token_total: u64,
    /// TLS metadata, for forensics; None for an event without TLS.
    pub tls_info: Option<TlsAuditInfo<'a>>,
}

/// The stored TLS metadata as the borrowed form. The record is destructured without
/// `..`: a new field in `TlsAuditRecord` is a compile error here, never silently
/// lost and never silently outside the hash; a new field in `TlsAuditInfo` makes the
/// literal incomplete.
///
/// Limit: a `TlsAuditInfo` can also be built as a literal elsewhere — its fields are
/// open, and the egress ways build it like that.
impl<'a> From<&'a TlsAuditRecord> for TlsAuditInfo<'a> {
    fn from(record: &'a TlsAuditRecord) -> Self {
        let TlsAuditRecord {
            cert_chain_sha256,
            tls_version,
            cipher_suite,
            sni,
            peer_addr,
        } = record;
        TlsAuditInfo {
            cert_chain_sha256,
            tls_version,
            cipher_suite,
            sni,
            peer_addr,
        }
    }
}

/// The fields of a record as text, for filter, hash and record. A new event comes
/// through [`AuditEvent`] (kind, reason and decision as types), a record read from
/// disk comes as text — such a chain can carry kinds and reasons that the types do
/// not know.
pub(super) struct EventText<'a> {
    pub(super) event_kind: &'a str,
    pub(super) policy_hash: &'a str,
    pub(super) subject_id: &'a str,
    pub(super) action: &'a str,
    pub(super) decision: &'a str,
    pub(super) reason_code: &'a str,
    pub(super) detail: &'a str,
    pub(super) resource_ref: &'a str,
    pub(super) provider: &'a str,
    pub(super) provider_model_id: &'a str,
    pub(super) token_in: u64,
    pub(super) token_out: u64,
    pub(super) token_total: u64,
    pub(super) tls_info: Option<TlsAuditInfo<'a>>,
}

/// A new event as text: kind, reason and decision in their fixed wording. The event
/// is destructured without `..`: a new field is a compile error here and never gets
/// lost silently.
impl<'a> From<&'a AuditEvent<'a>> for EventText<'a> {
    fn from(event: &'a AuditEvent<'a>) -> Self {
        let AuditEvent {
            event_kind,
            policy_hash,
            subject_id,
            action,
            decision,
            reason_code,
            detail,
            resource_ref,
            provider,
            provider_model_id,
            token_in,
            token_out,
            token_total,
            tls_info,
        } = event;
        EventText {
            event_kind: event_kind.as_str(),
            policy_hash,
            subject_id,
            action,
            decision: decision.as_str(),
            reason_code: reason_code.as_str(),
            detail,
            resource_ref,
            provider,
            provider_model_id,
            token_in: *token_in,
            token_out: *token_out,
            token_total: *token_total,
            tls_info: *tls_info,
        }
    }
}

/// A record as text, for the merge (`merge_from_disk`) and for the check of a record
/// (`verify_record_step`). The record is destructured without `..`: a new field in
/// the record is a compile error here, taken over or left out on purpose and never
/// silently lost in the merge; a new field in the text makes the literal incomplete.
/// `compute_record_hash` destructures the text the same way.
impl<'a> From<&'a AuditRecord> for EventText<'a> {
    fn from(record: &'a AuditRecord) -> Self {
        let AuditRecord {
            seq: _,
            ts: _,
            event_kind,
            policy_hash,
            subject_id,
            process_pid: _,
            action,
            decision,
            reason_code,
            detail,
            resource_ref,
            provider,
            provider_model_id,
            token_in,
            token_out,
            token_total,
            prev_hash: _,
            record_hash: _,
            record_hmac: _,
            hmac_present: _,
            tls_info,
        } = record;
        EventText {
            event_kind,
            policy_hash,
            subject_id,
            action,
            decision,
            reason_code,
            detail,
            resource_ref,
            provider,
            provider_model_id,
            token_in: *token_in,
            token_out: *token_out,
            token_total: *token_total,
            tls_info: tls_info.as_ref().map(TlsAuditInfo::from),
        }
    }
}
