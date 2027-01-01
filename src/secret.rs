//! A secret value ([`SecretValue`]) that lives only in memory: it cannot be displayed or
//! serialized, and it is zeroed when dropped.

use zeroize::Zeroizing;

/// A secret value, only in memory; it never gets into logs, audit or output.
/// - No `Debug` in the program (`{:?}` does not compile there); under `cfg(test)` it is
///   `"[REDACTED]"`.
/// - No `Display`.
/// - No `Serialize`.
/// - The buffer is zeroed when dropped (I-8): `Zeroizing<String>` promises it in the type, pinned
///   by `secret_tests.rs::secret_value_buffer_is_zeroize_on_drop`.
pub struct SecretValue {
    inner: Zeroizing<String>,
}

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self {
            inner: Zeroizing::new(value),
        }
    }

    /// The raw value. It must NEVER get into logs, audit or output (I-8).
    pub fn expose(&self) -> &str {
        &self.inner
    }
}

#[cfg(test)]
impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED]")
    }
}

#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;
