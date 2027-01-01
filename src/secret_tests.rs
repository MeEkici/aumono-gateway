//! The tests of `secret`, included via `#[path]` in `secret.rs` (`mod tests`; `super::` =
//! `secret`).

use super::*;
const DUMMY_SECRET: &str = "dummy-api-key-12345";

#[test]
fn debug_shows_redacted() {
    let s = SecretValue::new(DUMMY_SECRET.to_string());
    let debug_output = format!("{s:?}");
    assert_eq!(debug_output, "[REDACTED]");
    assert!(!debug_output.contains(DUMMY_SECRET));
}

#[test]
fn expose_returns_raw_value() {
    let s = SecretValue::new(DUMMY_SECRET.to_string());
    assert_eq!(s.expose(), DUMMY_SECRET);
}

#[test]
fn secret_not_in_audit_record() {
    // A record of the audit that is about a secret.
    let s = SecretValue::new(DUMMY_SECRET.to_string());
    let mut store = crate::audit::AuditStore::new();
    let key_hash = crate::audit::KeyedChain::new(&[7u8; 32]).key_hash(&s);

    // Only the `key_hash` goes into the audit, never the raw value.
    store
        .append(&crate::audit::AuditEvent {
            event_kind: crate::audit::EventKind::PolicyActivated,
            policy_hash: key_hash.as_str(),
            subject_id: "system",
            action: "",
            decision: crate::audit::AuditDecision::None,
            reason_code: crate::audit::AuditReason::None,
            detail: key_hash.as_str(),
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        })
        .expect("test: unexpected audit error");

    // The whole record, as `audit_save.rs::serialize_records_jsonl` writes it: every field is
    // searched, also one that is added later.
    let record_str = serde_json::to_string(&store.records()[0]).expect("record serializes");
    assert!(!record_str.contains(DUMMY_SECRET));
}

// ── Zeroizing (I-8): the type, and what the crate does ───────────────────

/// I-8: the buffer of the raw value is `ZeroizeOnDrop`: with a plain `String` in its place this
/// cell does not compile.
#[test]
fn secret_value_buffer_is_zeroize_on_drop() {
    fn pin<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let s = SecretValue::new(DUMMY_SECRET.to_string());
    pin(&s.inner);
    assert_eq!(s.expose(), DUMMY_SECRET);
}

/// `Zeroizing<Z>` calls `Z::zeroize` when it is dropped: every `Zeroizing` in the project relies on
/// this, so an update of the crate must not change it. A type whose `zeroize` sets a flag shows it
/// without `unsafe`.
#[test]
fn zeroizing_drop_invokes_zeroize() {
    use std::cell::Cell;
    struct Flag<'a>(&'a Cell<bool>);
    impl zeroize::Zeroize for Flag<'_> {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }
    let seen = Cell::new(false);
    let holder = zeroize::Zeroizing::new(Flag(&seen));
    assert!(
        !seen.get(),
        "FIXTURE TRAP: the flag must be clear while the holder lives"
    );
    drop(holder);
    assert!(seen.get(), "Zeroizing must call zeroize when it is dropped");
}

/// `String::zeroize` zeroes the WHOLE capacity in place (same pointer, same capacity, length 0):
/// `SecretValue` and the values of the secret store (`Zeroizing<String>`) rely on it.
/// Fixture trap: the cell looks at the raw buffer, since `as_bytes()` is empty after the zeroing
/// and would show nothing.
#[test]
fn string_zeroize_erases_the_whole_capacity_in_place() {
    use zeroize::Zeroize;
    let mut s = String::with_capacity(64);
    s.push_str(DUMMY_SECRET);
    let (ptr, cap, len) = (s.as_ptr(), s.capacity(), s.len());
    assert!(
        len > 0 && len < cap,
        "FIXTURE TRAP: the value must be shorter than the capacity"
    );
    assert!(s.as_bytes().iter().any(|&b| b != 0));

    s.zeroize();

    assert_eq!(s.as_ptr(), ptr, "zeroize must work in place");
    assert_eq!(s.capacity(), cap, "zeroize must not reallocate");
    assert_eq!(s.len(), 0);
    // SAFETY: `s` lives to the end of the cell, `ptr` points to its buffer of `cap` bytes, and each
    // of these bytes is initialized: `Vec::zeroize` writes zeros to the elements and to the spare
    // capacity.
    let raw = unsafe { std::slice::from_raw_parts(ptr, cap) };
    assert!(
        raw.iter().all(|&b| b == 0),
        "the whole capacity must be zero, non-zero at: {:?}",
        raw.iter()
            .enumerate()
            .filter(|(_, &b)| b != 0)
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    );
}
