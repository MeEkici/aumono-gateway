//! The limits of a call: a counter per fixed time window ([`RateLimiter`], [`RateCounters`]) and
//! the limits of payload and runtime ([`payload_exceeds_limit`], [`runtime_exceeds_limit`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::policy_schema::{CallLimit, ExecLimits};

// ── RateLimiter — Fixed-Window Counter ─────────────────────

/// Thread-safe rate limiter using a fixed-window counter.
/// Window granularity: 60 seconds of the monotonic clock, counted from the
/// first call (`origin`) — the wall clock reaches no counter.
///
/// Window (upper 32 bits) and counter (lower 32 bits) share one `AtomicU64`:
/// one atomic update rotates the window AND resets the counter, so no thread
/// sees one without the other.
///
/// The limiter holds nothing but its count; every call names the limit itself —
/// that of the policy it is decided under (`POLICY_SPEC` §3.3).
#[cfg_attr(test, derive(Debug))]
pub(crate) struct RateLimiter {
    /// Packed: [window_id:32 | counter:32], always updated together.
    state: AtomicU64,
    /// The instant of the first call: window `n` runs from `n` minutes after it
    /// up to, but not including, `n + 1` minutes.
    origin: OnceLock<Instant>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            origin: OnceLock::new(),
        }
    }

    /// Counts a call at the instant `now` of the monotonic clock if it does not
    /// exceed `limit`; `false` means: the limit is reached, the count stays. The
    /// first call sets the origin of the windows; an instant before it counts in
    /// window 0. In the program only `CallLimit::of` builds a limit (called in
    /// `Policy::checked_kind` in `policy_schema.rs`).
    #[must_use]
    pub(crate) fn try_increment(&self, now: Instant, limit: CallLimit) -> bool {
        let origin = *self.origin.get_or_init(|| now);
        let elapsed = now.saturating_duration_since(origin);
        self.try_increment_at(elapsed.as_secs(), limit.per_minute())
    }

    /// Core of `try_increment` over the seconds since the origin: the window is
    /// the minute `elapsed_secs / 60`; beyond the last minute a `u32` can hold
    /// (over 8000 years) it stays the last one, and counting goes on there.
    ///
    /// `fetch_update` repeats the transition until no other thread has changed
    /// the state in between; the transition reads no other shared state.
    fn try_increment_at(&self, elapsed_secs: u64, max_per_minute: u32) -> bool {
        let current_window = u32::try_from(elapsed_secs / 60).unwrap_or(u32::MAX);

        self.state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |packed| {
                let stored = WindowCount::unpack(packed);

                // An instant below the stored window — from a caller that read
                // its instant before another one — counts in the stored window,
                // on top of its count; only a higher window rotates.
                let effective_window = stored.window.max(current_window);

                let counted = if effective_window == stored.window {
                    stored.counter
                } else {
                    0 // a new window starts at zero
                };

                // The check comes before the increment: counted < max_per_minute
                // <= u32::MAX, so the increment does not overflow.
                if counted >= max_per_minute {
                    return None;
                }
                let next = WindowCount {
                    window: effective_window,
                    counter: counted.saturating_add(1),
                };
                Some(next.pack())
            })
            .is_ok()
    }
}

/// The state of a limiter: the window and the calls counted in it.
struct WindowCount {
    window: u32,
    counter: u32,
}

impl WindowCount {
    fn pack(self) -> u64 {
        ((self.window as u64) << 32) | (self.counter as u64)
    }

    fn unpack(packed: u64) -> Self {
        Self {
            window: (packed >> 32) as u32,
            counter: packed as u32,
        }
    }
}

// ── RateCounters — the counters per capability id ──────────

/// The counters per capability id. Every policy that passed loading carries its
/// table (`policy_schema.rs::CheckedPolicy`); a successor loads with a clone of
/// the table of the policy in force — a clone shares the counters, the same
/// `Arc` per id.
///
/// ⛔ That is how an id keeps its counter across every reload. A new table would
/// start at zero: repeated reloading would be a way around the call limits
/// without changing the policy, and therefore without the passphrase.
///
/// The table of a loaded policy no longer changes; a load that is rejected or
/// finds the policy unchanged drops its clone. Counters of an id that no policy
/// lists any more are carried along unused: counting goes only through the
/// capabilities of the policy a call is decided under — cleaning up would be
/// code without protective effect.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub(crate) struct RateCounters {
    counters: HashMap<String, Arc<RateLimiter>>,
}

impl RateCounters {
    /// An empty table: every counter starts at zero.
    pub(crate) fn new() -> Self {
        Self {
            counters: HashMap::new(),
        }
    }

    /// The counter of the id; if there is none yet, it starts at zero. An
    /// existing one is not changed by the call.
    pub(crate) fn counter_for(&mut self, capability_id: &str) -> Arc<RateLimiter> {
        Arc::clone(
            self.counters
                .entry(capability_id.to_string())
                .or_insert_with(|| Arc::new(RateLimiter::new())),
        )
    }
}

// ── Limit checks (`POLICY_SPEC` §4.6) ──────────────────────

/// Is the payload over `max_payload_bytes`? The limit itself is allowed.
pub(crate) fn payload_exceeds_limit(payload_bytes: usize, limits: &ExecLimits) -> bool {
    payload_bytes as u64 > limits.max_payload_bytes
}

/// Is the runtime over `max_runtime_ms`? `0` means: no threshold (`POLICY_SPEC` §4.6); the limit
/// itself is allowed. The caller measures with the monotonic clock (`Instant`), never with
/// `SystemTime`.
pub(crate) fn runtime_exceeds_limit(elapsed_ms: u64, limits: &ExecLimits) -> bool {
    limits.max_runtime_ms != 0 && elapsed_ms > limits.max_runtime_ms
}

// ── Tests ──────────────────────────────────────────────────

#[cfg(test)]
#[path = "rate_limiter_tests.rs"]
mod tests;
