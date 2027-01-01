//! The ways the gateway writes its records: the sinks ([`AuditSink`], [`RecordSink`]) and the
//! buffer of a request ([`RequestBuffer`]). Child module of `audit`.

use super::*;

/// Target of a record that only appends: in the program the chain ([`KeyedChain`]), in the cells
/// also a store ([`AuditStore`]). Reading and saving are not part of it; the sink for notices
/// (`output`) is — for those of the store itself and those of the callers that take this target
/// (anchoring a policy, recovery of the secret store, rollback of the provider files).
pub(crate) trait AuditSink {
    fn append(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError>;
    fn output(&self) -> &crate::report::Sink;
}

/// Fixture access: a fresh store as the sink of the cells; in the program the sink
/// MUST be the chain ([`KeyedChain`]).
#[cfg(test)]
impl AuditSink for AuditStore {
    fn append(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError> {
        AuditStore::append(self, event)
    }

    fn output(&self) -> &crate::report::Sink {
        &self.output
    }
}

impl AuditSink for KeyedChain {
    fn append(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError> {
        KeyedChain::append(self, event)
    }

    fn output(&self) -> &crate::report::Sink {
        &self.store.output
    }
}

/// Target of a record with an error type of its own — for the ways that take both
/// the chain and the buffer of a request (`decision.rs::decide`, the events of the
/// secret store): every [`AuditSink`] fails with [`AuditError`], the
/// [`RequestBuffer`] never fails.
pub(crate) trait RecordSink {
    type Error;
    fn append_record(&mut self, event: &AuditEvent<'_>) -> Result<(), Self::Error>;
}

impl<S: AuditSink + ?Sized> RecordSink for S {
    type Error = AuditError;

    fn append_record(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError> {
        self.append(event)
    }
}

impl RecordSink for RequestBuffer {
    type Error = std::convert::Infallible;

    fn append_record(&mut self, event: &AuditEvent<'_>) -> Result<(), Self::Error> {
        self.push(event);
        Ok(())
    }
}

/// Buffer of a request: collects its events with the time they were appended and
/// hands them to the chain at the end (`proxy_booking.rs::merge_temp_audit`,
/// [`KeyedChain::append_buffer`]). Appending never fails; sanitizing, sequence,
/// hash and HMAC happen only in the chain.
pub(crate) struct RequestBuffer {
    events: Vec<BufferedEvent>,
}

impl RequestBuffer {
    pub(crate) fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Appends an event with the current time.
    pub(crate) fn push(&mut self, event: &AuditEvent<'_>) {
        self.events.push(BufferedEvent::new(event, now_rfc3339()));
    }

    pub(crate) fn events(&self) -> &[BufferedEvent] {
        &self.events
    }

    /// Fixture access: appends an event with a given timestamp. Timestamps count in
    /// whole seconds — without this one, a timestamp that was taken over cannot be
    /// told from a new one.
    #[cfg(test)]
    pub(crate) fn push_at_for_test(&mut self, event: &AuditEvent<'_>, ts: &str) {
        self.events.push(BufferedEvent::new(event, ts.to_string()));
    }
}

/// An event in the [`RequestBuffer`]: the fields of the [`AuditEvent`] and the time
/// it was appended.
pub(crate) struct BufferedEvent {
    pub(crate) ts: String,
    pub(crate) event_kind: EventKind,
    pub(crate) policy_hash: String,
    pub(crate) subject_id: String,
    pub(crate) action: String,
    pub(crate) decision: AuditDecision,
    pub(crate) reason_code: AuditReason,
    pub(crate) detail: String,
    pub(crate) resource_ref: String,
    pub(crate) provider: String,
    pub(crate) provider_model_id: String,
    pub(crate) token_in: u64,
    pub(crate) token_out: u64,
    pub(crate) token_total: u64,
    pub(crate) tls_info: Option<TlsAuditRecord>,
}

impl BufferedEvent {
    /// The event is destructured without `..`: a new field is a compile error here
    /// and never gets lost silently.
    fn new(event: &AuditEvent<'_>, ts: String) -> Self {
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
        Self {
            ts,
            event_kind: *event_kind,
            policy_hash: policy_hash.to_string(),
            subject_id: subject_id.to_string(),
            action: action.to_string(),
            decision: *decision,
            reason_code: *reason_code,
            detail: detail.to_string(),
            resource_ref: resource_ref.to_string(),
            provider: provider.to_string(),
            provider_model_id: provider_model_id.to_string(),
            token_in: *token_in,
            token_out: *token_out,
            token_total: *token_total,
            tls_info: tls_info.as_ref().map(TlsAuditRecord::from),
        }
    }
}

/// The event of a buffer as an [`AuditEvent`], to append it to the chain;
/// destructured without `..` like the constructor.
impl<'a> From<&'a BufferedEvent> for AuditEvent<'a> {
    fn from(event: &'a BufferedEvent) -> Self {
        let BufferedEvent {
            ts: _,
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
        AuditEvent {
            event_kind: *event_kind,
            policy_hash,
            subject_id,
            action,
            decision: *decision,
            reason_code: *reason_code,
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

/// TLS metadata of an event as an owned value — for the record of the chain and the
/// event of a buffer; destructured without `..`.
impl From<&TlsAuditInfo<'_>> for TlsAuditRecord {
    fn from(tls: &TlsAuditInfo<'_>) -> Self {
        let TlsAuditInfo {
            cert_chain_sha256,
            tls_version,
            cipher_suite,
            sni,
            peer_addr,
        } = tls;
        TlsAuditRecord {
            cert_chain_sha256: cert_chain_sha256.to_string(),
            tls_version: tls_version.to_string(),
            cipher_suite: cipher_suite.to_string(),
            sni: sni.to_string(),
            peer_addr: peer_addr.to_string(),
        }
    }
}
