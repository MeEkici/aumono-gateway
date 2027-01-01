//! The wording of every kind, every reason and every decision, as the chain carries it: variant by
//! variant, each exactly once. The list of all kinds and their index are in `audit_tests.rs`,
//! because `mod cap` reads them too.
//! Included via `#[path]` in `audit_tests.rs` (`mod record_types`). ⛔ PATH TRAP: `super::` is
//! `audit::tests` here, NOT `audit`.

use super::*;

/// The wordings of the kinds in the chain, in the order of [`every_event_kind`].
fn event_kind_wordings() -> Vec<&'static str> {
    [
        &[
            "GATEWAY_INIT",
            "GATEWAY_STARTED",
            "GATEWAY_STOPPED",
            "GATEWAY_CRASH_DETECTED",
            "GATEWAY_AUDIT_FAILURE",
            "GATEWAY_SHUTDOWN_REQUESTED",
            "GATEWAY_START_REJECTED",
            "GATEWAY_ROOT_OVERRIDE",
            "SHUTDOWN_DENIED",
            "SELF_INTEGRITY_FAILED",
            "POLICY_ACTIVATED",
            "POLICY_UPDATED",
            "POLICY_ALLOW",
            "POLICY_DENY",
            "POLICY_UNPINNED_ENTRY",
            "POLICY_NON_PUBLIC_IPS_ALLOWED",
            "PROVIDER_ROLLBACK",
            "KILL_SWITCH_ARMED",
            "KILL_SWITCH_TRIGGERED",
            "KILL_SWITCH_RELEASED",
            "KILL_SWITCH_RELOAD",
            "KILL_SWITCH_RESET_ON_AUDIT_RESET",
            "RECOVERY_FAILED",
            "RECOVERY_DISCARDED",
            "PASSPHRASE_CHANGED",
            "PASSPHRASE_CHANGE_FAILED",
            "PASSPHRASE_RECOVERED",
            "PASSPHRASE_RECOVERY_FAILED",
            "RECOVERY_KEY_REPLACED",
            "RECOVERY_KEY_REPLACE_FAILED",
            "SECRET_STORE_READ",
            "SECRET_STORE_WRITE",
            "SECRET_STORE_DELETE",
            "SECRET_STORE_FAILED",
            "SECRET_STORE_REJECTED",
            "SECRET_STORE_DECRYPT_FAIL",
            "SECRET_STORE_LOAD_REJECTED",
            "SECRET_STORE_ROLLBACK_DETECTED",
            "SECRET_STORE_RECOVERY_GAP",
            "SECRET_STORE_REANCHORED",
            "AUDIT_ROTATION_PIVOT",
            "AUDIT_CAP_WARN",
            "AUDIT_MERGE_SKIPPED",
            "PROXY_REQUEST_DENY",
            "AI_REQUEST_INTENT",
            "AI_REQUEST_RESULT",
            "AI_REQUEST_DENY",
            "PAYLOAD_TOO_LARGE",
            "RUNTIME_EXCEEDED",
            "NET_EGRESS_ALLOW",
            "NET_EGRESS_DENY",
            "TUNNEL_OPEN",
            "TUNNEL_CLOSE",
            "BIND_INTENT",
            "BIND_RESULT",
            "BIND_DENY",
            "SESSION_UNLOCKED",
            "SESSION_LOCKED",
            "AUDIT_FILE_RESTORED",
            "AUDIT_RECORDS_LOST",
        ][..],
        #[cfg(feature = "mock-connector")]
        &[
            "MOCK_PROVIDER_ACTIVE",
            "MOCK_REQUEST_INTENT",
            "MOCK_REQUEST_RESULT",
            "MOCK_REQUEST_DENY",
        ][..],
    ]
    .concat()
}

/// Every kind writes the wording that the chain carries, variant by variant.
#[test]
fn every_event_kind_keeps_the_wording_of_the_chain() {
    let every = every_event_kind();
    let mut indices: Vec<usize> = every.iter().map(|kind| event_kind_index(*kind)).collect();
    indices.sort_unstable();
    assert_eq!(
        indices,
        (0..every.len()).collect::<Vec<_>>(),
        "every variant exactly once"
    );
    let wire: Vec<&str> = every.iter().map(|kind| kind.as_str()).collect();
    assert_eq!(wire, event_kind_wordings());
}

/// Every reason exactly once, that of the feature last; same rule as [`every_event_kind`].
fn every_audit_reason() -> Vec<AuditReason> {
    [
        &[
            AuditReason::None,
            AuditReason::KillSwitchActive,
            AuditReason::SubjectNotFound,
            AuditReason::SubjectDisabled,
            AuditReason::NoMatchingCapability,
            AuditReason::CapabilityMatched,
            AuditReason::BindingDisabled,
            AuditReason::RateLimitExceeded,
            AuditReason::CapabilityTtlExpired,
            AuditReason::BootOk,
            AuditReason::InitOk,
            AuditReason::PolicyLoaded,
            AuditReason::UngracefulShutdown,
            AuditReason::AllowRootFlag,
            AuditReason::PolicyNotConfirmed,
            AuditReason::ConfigPolicyMismatch,
            AuditReason::IntegrityMismatch,
            AuditReason::CorruptionArchived,
            AuditReason::Signal,
            AuditReason::WireShutdown,
            AuditReason::AuditFailure,
            AuditReason::AuditAppendFailed,
            AuditReason::AuditPersistFailed,
            AuditReason::FlockFailed,
            AuditReason::KillSwitchStatePersistFailed,
            AuditReason::UidMatch,
            AuditReason::UidMismatch,
            AuditReason::ThreadSpawnFailed,
            AuditReason::TimeoutSetupFailed,
            AuditReason::PeerIdentityFailed,
            AuditReason::InvalidHttpHead,
            AuditReason::InvalidJson,
            AuditReason::EmptyField,
            AuditReason::EmptyMessage,
            AuditReason::MessageTooLarge,
            AuditReason::WireReadError,
            AuditReason::UnsupportedRoute,
            AuditReason::UnsupportedAction,
            AuditReason::SessionRequired,
            AuditReason::SessionActive,
            AuditReason::KillSwitchBlocked,
            AuditReason::PolicyConfirmRejected,
            AuditReason::PolicyReloadRejected,
            AuditReason::ProviderUnavailable,
            AuditReason::ModelFieldRejected,
            AuditReason::PassphraseRejected,
            AuditReason::ProviderOpRejected,
            AuditReason::DoorOpRejected,
            AuditReason::KeyRootOpRejected,
            AuditReason::GatewayLockHeld,
            AuditReason::CliUpdate,
            AuditReason::SessionUpdate,
            AuditReason::IntentCorrupt,
            AuditReason::IntentClearedNoRecovery,
            AuditReason::StoreFailed,
            AuditReason::PolicyWriteFailed,
            AuditReason::ConfigWriteFailed,
            AuditReason::AnchorFailed,
            AuditReason::SecretLoadFailed,
            AuditReason::PayloadTooLarge,
            AuditReason::RuntimeExceeded,
            AuditReason::CertPinMismatch,
            AuditReason::CertInvalid,
            AuditReason::TlsHandshakeError,
            AuditReason::TlsConfigError,
            AuditReason::TransportError,
            AuditReason::NonPublicIp,
            AuditReason::ResponseTooLarge,
            AuditReason::BodyTruncated,
            AuditReason::ResolveFailed,
            AuditReason::ConnectFailed,
            AuditReason::ClientClosed,
            AuditReason::TargetClosed,
            AuditReason::LimitBytesIn,
            AuditReason::LimitBytesOut,
            AuditReason::LimitRuntime,
            AuditReason::GatewayShutdown,
            AuditReason::IoError,
            AuditReason::IdleTimeout,
            AuditReason::PolicyChanged,
            AuditReason::FileActivated,
            AuditReason::FileDeactivated,
            AuditReason::FailClosed,
            AuditReason::PermissionDenied,
            AuditReason::AuditRotationCap,
            AuditReason::AuditRotationManual,
            AuditReason::AuditCapWarn80,
            AuditReason::AuditCapWarn90,
            AuditReason::PolicySettingRejected,
            AuditReason::AuditReadFailed,
            AuditReason::AuditFileMissing,
            AuditReason::AuditRecordsMissing,
            AuditReason::AuditRestDiscarded,
            AuditReason::MemoryLimit,
            AuditReason::ModelNotAllowed,
        ][..],
        #[cfg(feature = "mock-connector")]
        &[AuditReason::MockActive][..],
    ]
    .concat()
}

fn audit_reason_index(reason: AuditReason) -> usize {
    match reason {
        AuditReason::None => 0,
        AuditReason::KillSwitchActive => 1,
        AuditReason::SubjectNotFound => 2,
        AuditReason::SubjectDisabled => 3,
        AuditReason::NoMatchingCapability => 4,
        AuditReason::CapabilityMatched => 5,
        AuditReason::BindingDisabled => 6,
        AuditReason::RateLimitExceeded => 7,
        AuditReason::CapabilityTtlExpired => 8,
        AuditReason::BootOk => 9,
        AuditReason::InitOk => 10,
        AuditReason::PolicyLoaded => 11,
        AuditReason::UngracefulShutdown => 12,
        AuditReason::AllowRootFlag => 13,
        AuditReason::PolicyNotConfirmed => 14,
        AuditReason::ConfigPolicyMismatch => 15,
        AuditReason::IntegrityMismatch => 16,
        AuditReason::CorruptionArchived => 17,
        AuditReason::Signal => 18,
        AuditReason::WireShutdown => 19,
        AuditReason::AuditFailure => 20,
        AuditReason::AuditAppendFailed => 21,
        AuditReason::AuditPersistFailed => 22,
        AuditReason::FlockFailed => 23,
        AuditReason::KillSwitchStatePersistFailed => 24,
        AuditReason::UidMatch => 25,
        AuditReason::UidMismatch => 26,
        AuditReason::ThreadSpawnFailed => 27,
        AuditReason::TimeoutSetupFailed => 28,
        AuditReason::PeerIdentityFailed => 29,
        AuditReason::InvalidHttpHead => 30,
        AuditReason::InvalidJson => 31,
        AuditReason::EmptyField => 32,
        AuditReason::EmptyMessage => 33,
        AuditReason::MessageTooLarge => 34,
        AuditReason::WireReadError => 35,
        AuditReason::UnsupportedRoute => 36,
        AuditReason::UnsupportedAction => 37,
        AuditReason::SessionRequired => 38,
        AuditReason::SessionActive => 39,
        AuditReason::KillSwitchBlocked => 40,
        AuditReason::PolicyConfirmRejected => 41,
        AuditReason::PolicyReloadRejected => 42,
        AuditReason::ProviderUnavailable => 43,
        AuditReason::ModelFieldRejected => 44,
        AuditReason::PassphraseRejected => 45,
        AuditReason::ProviderOpRejected => 46,
        AuditReason::DoorOpRejected => 47,
        AuditReason::KeyRootOpRejected => 48,
        AuditReason::GatewayLockHeld => 49,
        AuditReason::CliUpdate => 50,
        AuditReason::SessionUpdate => 51,
        AuditReason::IntentCorrupt => 52,
        AuditReason::IntentClearedNoRecovery => 53,
        AuditReason::StoreFailed => 54,
        AuditReason::PolicyWriteFailed => 55,
        AuditReason::ConfigWriteFailed => 56,
        AuditReason::AnchorFailed => 57,
        AuditReason::SecretLoadFailed => 58,
        AuditReason::PayloadTooLarge => 59,
        AuditReason::RuntimeExceeded => 60,
        AuditReason::CertPinMismatch => 61,
        AuditReason::CertInvalid => 62,
        AuditReason::TlsHandshakeError => 63,
        AuditReason::TlsConfigError => 64,
        AuditReason::TransportError => 65,
        AuditReason::NonPublicIp => 66,
        AuditReason::ResponseTooLarge => 67,
        AuditReason::BodyTruncated => 68,
        AuditReason::ResolveFailed => 69,
        AuditReason::ConnectFailed => 70,
        AuditReason::ClientClosed => 71,
        AuditReason::TargetClosed => 72,
        AuditReason::LimitBytesIn => 73,
        AuditReason::LimitBytesOut => 74,
        AuditReason::LimitRuntime => 75,
        AuditReason::GatewayShutdown => 76,
        AuditReason::IoError => 77,
        AuditReason::IdleTimeout => 78,
        AuditReason::PolicyChanged => 79,
        AuditReason::FileActivated => 80,
        AuditReason::FileDeactivated => 81,
        AuditReason::FailClosed => 82,
        AuditReason::PermissionDenied => 83,
        AuditReason::AuditRotationCap => 84,
        AuditReason::AuditRotationManual => 85,
        AuditReason::AuditCapWarn80 => 86,
        AuditReason::AuditCapWarn90 => 87,
        AuditReason::PolicySettingRejected => 88,
        AuditReason::AuditReadFailed => 89,
        AuditReason::AuditFileMissing => 90,
        AuditReason::AuditRecordsMissing => 91,
        AuditReason::AuditRestDiscarded => 92,
        AuditReason::MemoryLimit => 93,
        AuditReason::ModelNotAllowed => 94,
        #[cfg(feature = "mock-connector")]
        AuditReason::MockActive => 95,
    }
}

/// The wordings of the reasons in the chain, `""` for no reason, in the order of
/// [`every_audit_reason`].
fn audit_reason_wordings() -> Vec<&'static str> {
    [
        &[
            "",
            "KILL_SWITCH_ACTIVE",
            "SUBJECT_NOT_FOUND",
            "SUBJECT_DISABLED",
            "NO_MATCHING_CAPABILITY",
            "CAPABILITY_MATCHED",
            "BINDING_DISABLED",
            "RATE_LIMIT_EXCEEDED",
            "CAPABILITY_TTL_EXPIRED",
            "BOOT_OK",
            "INIT_OK",
            "POLICY_LOADED",
            "UNGRACEFUL_SHUTDOWN",
            "ALLOW_ROOT_FLAG",
            "POLICY_NOT_CONFIRMED",
            "CONFIG_POLICY_MISMATCH",
            "INTEGRITY_MISMATCH",
            "CORRUPTION_ARCHIVED",
            "SIGNAL",
            "WIRE_SHUTDOWN",
            "AUDIT_FAILURE",
            "AUDIT_APPEND_FAILED",
            "AUDIT_PERSIST_FAILED",
            "FLOCK_FAILED",
            "KILL_SWITCH_STATE_PERSIST_FAILED",
            "UID_MATCH",
            "UID_MISMATCH",
            "THREAD_SPAWN_FAILED",
            "TIMEOUT_SETUP_FAILED",
            "PEER_IDENTITY_FAILED",
            "INVALID_HTTP_HEAD",
            "INVALID_JSON",
            "EMPTY_FIELD",
            "EMPTY_MESSAGE",
            "MESSAGE_TOO_LARGE",
            "WIRE_READ_ERROR",
            "UNSUPPORTED_ROUTE",
            "UNSUPPORTED_ACTION",
            "SESSION_REQUIRED",
            "SESSION_ACTIVE",
            "KILL_SWITCH_BLOCKED",
            "POLICY_CONFIRM_REJECTED",
            "POLICY_RELOAD_REJECTED",
            "PROVIDER_UNAVAILABLE",
            "MODEL_FIELD_REJECTED",
            "PASSPHRASE_REJECTED",
            "PROVIDER_OP_REJECTED",
            "DOOR_OP_REJECTED",
            "KEY_ROOT_OP_REJECTED",
            "GATEWAY_LOCK_HELD",
            "CLI_UPDATE",
            "SESSION_UPDATE",
            "INTENT_CORRUPT",
            "INTENT_CLEARED_NO_RECOVERY",
            "STORE_FAILED",
            "POLICY_WRITE_FAILED",
            "CONFIG_WRITE_FAILED",
            "ANCHOR_FAILED",
            "SECRET_LOAD_FAILED",
            "PAYLOAD_TOO_LARGE",
            "RUNTIME_EXCEEDED",
            "CERT_PIN_MISMATCH",
            "CERT_INVALID",
            "TLS_HANDSHAKE_ERROR",
            "TLS_CONFIG_ERROR",
            "TRANSPORT_ERROR",
            "NON_PUBLIC_IP",
            "RESPONSE_TOO_LARGE",
            "BODY_TRUNCATED",
            "RESOLVE_FAILED",
            "CONNECT_FAILED",
            "CLIENT_CLOSED",
            "TARGET_CLOSED",
            "LIMIT_BYTES_IN",
            "LIMIT_BYTES_OUT",
            "LIMIT_RUNTIME",
            "GATEWAY_SHUTDOWN",
            "IO_ERROR",
            "IDLE_TIMEOUT",
            "POLICY_CHANGED",
            "FILE_ACTIVATED",
            "FILE_DEACTIVATED",
            "FAIL_CLOSED",
            "PERMISSION_DENIED",
            "AUDIT_ROTATION_CAP",
            "AUDIT_ROTATION_MANUAL",
            "AUDIT_CAP_WARN_80",
            "AUDIT_CAP_WARN_90",
            "POLICY_SETTING_REJECTED",
            "AUDIT_READ_FAILED",
            "AUDIT_FILE_MISSING",
            "AUDIT_RECORDS_MISSING",
            "AUDIT_REST_DISCARDED",
            "MEMORY_LIMIT",
            "MODEL_NOT_ALLOWED",
        ][..],
        #[cfg(feature = "mock-connector")]
        &["MOCK_ACTIVE"][..],
    ]
    .concat()
}

/// Every reason writes the wording that the chain carries.
#[test]
fn every_audit_reason_keeps_the_wording_of_the_chain() {
    let every = every_audit_reason();
    let mut indices: Vec<usize> = every
        .iter()
        .map(|reason| audit_reason_index(*reason))
        .collect();
    indices.sort_unstable();
    assert_eq!(
        indices,
        (0..every.len()).collect::<Vec<_>>(),
        "every variant exactly once"
    );
    let wire: Vec<&str> = every.iter().map(|reason| reason.as_str()).collect();
    assert_eq!(wire, audit_reason_wordings());
}

/// Every decision exactly once; same rule as [`every_event_kind`].
const EVERY_AUDIT_DECISION: [AuditDecision; 4] = [
    AuditDecision::Allow,
    AuditDecision::Deny,
    AuditDecision::Error,
    AuditDecision::None,
];

fn audit_decision_index(decision: AuditDecision) -> usize {
    match decision {
        AuditDecision::Allow => 0,
        AuditDecision::Deny => 1,
        AuditDecision::Error => 2,
        AuditDecision::None => 3,
    }
}

/// Every decision writes the wording that the chain carries, `""` for the informative records.
#[test]
fn every_audit_decision_keeps_the_wording_of_the_chain() {
    let mut indices: Vec<usize> = EVERY_AUDIT_DECISION
        .iter()
        .map(|decision| audit_decision_index(*decision))
        .collect();
    indices.sort_unstable();
    assert_eq!(
        indices,
        (0..EVERY_AUDIT_DECISION.len()).collect::<Vec<_>>(),
        "every variant exactly once"
    );
    let wire: Vec<&str> = EVERY_AUDIT_DECISION
        .iter()
        .map(|decision| decision.as_str())
        .collect();
    assert_eq!(wire, vec!["allow", "deny", "error", ""]);
}
