//! Module tests of `rate_limiter`, included via `#[path]` in `rate_limiter.rs` (`mod tests`;
//! `super::` = `rate_limiter`).

use super::*;

/// A fixed distance from the origin, in window 1 (60 / 60): the counting cells
/// depend on no clock, and no window boundary falls into the middle of a cell.
const T_WINDOW_1: u64 = 60;

#[test]
fn rate_limiter_allows_within_limit() {
    let rl = RateLimiter::new();
    for i in 1..=5 {
        assert!(
            rl.try_increment_at(T_WINDOW_1, 5),
            "call {i} of 5 must pass"
        );
    }
}

#[test]
fn rate_limiter_denies_over_limit() {
    let rl = RateLimiter::new();
    assert!(rl.try_increment_at(T_WINDOW_1, 3));
    assert!(rl.try_increment_at(T_WINDOW_1, 3));
    assert!(rl.try_increment_at(T_WINDOW_1, 3));
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 3),
        "the fourth call must exceed the limit 3"
    );
}

#[test]
fn rate_limiter_zero_limit_always_denies() {
    let rl = RateLimiter::new();
    assert!(!rl.try_increment_at(T_WINDOW_1, 0));
}

/// The lowest loadable limit 1 admits exactly one call.
#[test]
fn the_lowest_limit_admits_one_call() {
    let rl = RateLimiter::new();
    assert!(
        rl.try_increment_at(T_WINDOW_1, 1),
        "call 1 must pass the limit 1"
    );
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 1),
        "call 2 must exceed the limit 1"
    );
}

/// A denied call does not count, and each call names the limit itself: after two
/// calls under the limit 2, the limit 3 admits exactly one more, and a limit
/// below the count denies.
#[test]
fn a_denied_call_leaves_the_count_and_each_call_names_its_limit() {
    let rl = RateLimiter::new();
    assert!(rl.try_increment_at(T_WINDOW_1, 2));
    assert!(rl.try_increment_at(T_WINDOW_1, 2));
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 2),
        "the third call must exceed the limit 2"
    );
    assert!(
        rl.try_increment_at(T_WINDOW_1, 3),
        "the denied call must not count: under the limit 3 the count is still 2"
    );
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 3),
        "after three counted calls the limit 3 is reached"
    );
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 2),
        "the count 3 lies over the limit 2: the call must be denied"
    );
}

/// The table hands out exactly one counter per id; a clone shares it, an id that
/// only the clone carries stays out of the original, and a new table starts
/// every counter anew.
#[test]
fn the_counters_hand_out_one_counter_per_id_and_a_clone_shares_it() {
    let mut counters = RateCounters::new();
    let first = counters.counter_for("cap_a");
    assert!(
        Arc::ptr_eq(&first, &counters.counter_for("cap_a")),
        "the same id must get the same counter"
    );
    assert!(
        !Arc::ptr_eq(&first, &counters.counter_for("cap_b")),
        "another id must get its own counter"
    );

    let mut successor = counters.clone();
    assert!(
        Arc::ptr_eq(&first, &successor.counter_for("cap_a")),
        "a clone must share the counter of each id"
    );
    let new_in_successor = successor.counter_for("cap_new");
    assert!(
        !Arc::ptr_eq(&new_in_successor, &counters.counter_for("cap_new")),
        "an id new to the clone must stay out of the original"
    );

    assert!(
        !Arc::ptr_eq(&first, &RateCounters::new().counter_for("cap_a")),
        "a new table must start every counter anew"
    );
}

#[test]
fn payload_size_within_limit() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 2000,
        max_output_bytes: 2048,
    };
    assert!(!payload_exceeds_limit(512, &limits));
    assert!(!payload_exceeds_limit(1024, &limits));
}

#[test]
fn payload_size_over_limit() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 2000,
        max_output_bytes: 2048,
    };
    assert!(payload_exceeds_limit(1025, &limits));
}

#[test]
fn runtime_within_limit() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 2000,
        max_output_bytes: 1024,
    };
    assert!(!runtime_exceeds_limit(500, &limits));
}

#[test]
fn runtime_at_limit_is_ok() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 2000,
        max_output_bytes: 1024,
    };
    // Boundary: elapsed == limit → allowed (inclusive)
    assert!(!runtime_exceeds_limit(2000, &limits));
}

#[test]
fn runtime_over_limit() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 2000,
        max_output_bytes: 1024,
    };
    assert!(runtime_exceeds_limit(2001, &limits));
}

#[test]
fn runtime_zero_means_unlimited() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 0,
        max_output_bytes: 1024,
    };
    assert!(!runtime_exceeds_limit(100, &limits));
}

#[test]
fn runtime_zero_unlimited_even_for_max_elapsed() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 0,
        max_output_bytes: 1024,
    };
    assert!(!runtime_exceeds_limit(u64::MAX, &limits));
}

/// The lowest runtime limit 1 is a threshold, unlike 0: 1 ms is allowed, 2 ms
/// are over it.
#[test]
fn runtime_limit_one_is_a_threshold() {
    let limits = ExecLimits {
        max_payload_bytes: 1024,
        max_runtime_ms: 1,
        max_output_bytes: 2048,
    };
    assert!(!runtime_exceeds_limit(1, &limits));
    assert!(runtime_exceeds_limit(2, &limits));
}

// ── Property tests ─────────────────────────────────────────

use proptest::prelude::*;

proptest! {
    /// Property over the limits 1 to 1000: exactly `max` calls pass, the next one is
    /// denied — the boundary lies EXACTLY at max, not off by one.
    #[test]
    fn prop_rate_limiter_exact_boundary(max in 1u32..=1000u32) {
        let rl = RateLimiter::new();
        for i in 1..=max {
            prop_assert!(rl.try_increment_at(T_WINDOW_1, max), "call {} of {} should succeed", i, max);
        }
        prop_assert!(
            !rl.try_increment_at(T_WINDOW_1, max),
            "call {} should fail (limit={})", max + 1, max
        );
    }

    /// Property over the limits 1 to 100_000: the boundary of payload_exceeds_limit
    /// lies exactly at the limit (> not >=): a value AT the limit is allowed, a value
    /// 1 to 100 above it exceeds it.
    #[test]
    fn prop_payload_size_boundary(
        limit in 1u64..=100_000u64,
        extra in 1u64..=100u64,
    ) {
        let limits = ExecLimits {
            max_payload_bytes: limit,
            max_runtime_ms: 2000,
            max_output_bytes: 1024,
        };
        // Exactly at the limit → allowed
        prop_assert!(!payload_exceeds_limit(limit as usize, &limits),
            "at limit {} should pass", limit);
        // Over the limit → exceeded
        prop_assert!(payload_exceeds_limit((limit + extra) as usize, &limits),
            "over limit {} + {} should exceed", limit, extra);
    }
}

// Contention in one window: 8 threads × 20 attempts, limit 100. The counting in
// `decide` (`policy_schema.rs::CheckedCapability::try_count_call`) reaches exactly
// this atomic update without a mutex.
//
// try_increment_at(60, 100) keeps all threads in the same window →
// deterministic, no flake at a minute boundary.
#[test]
fn thread_safety_rate_limiter() {
    use std::sync::Arc;

    let rl = Arc::new(RateLimiter::new());
    let barrier = Arc::new(std::sync::Barrier::new(8));

    let mut handles = vec![];
    for _ in 0..8 {
        let r = Arc::clone(&rl);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            let mut ok = 0u64;
            let mut err = 0u64;
            for _ in 0..20 {
                if r.try_increment_at(60, 100) {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        }));
    }

    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    for h in handles {
        let (ok, err) = h.join().unwrap();
        total_ok += ok;
        total_err += err;
    }

    // 8 threads × 20 = 160 attempts, limit 100.
    // EXACTLY 100: the increments are atomic, so none overshoots the limit
    // and none is denied below it.
    assert_eq!(total_ok, 100, "total_ok={total_ok}, expected exactly 100");
    assert_eq!(total_ok + total_err, 160);
}

// ── Window rotation ──────────────────────────────────────
//
// Window id (upper 32 bits) and counter (lower 32 bits) are updated in ONE
// atomic word: there is NO state in which the window has rotated but the counter
// has not been reset. The cells show that the behaviour under contention agrees
// with that; what carries it is the atomicity of the update.
//
// try_increment_at(seconds, max) takes the seconds since the origin instead of
// reading a clock.

#[test]
fn window_rotation_race_proof() {
    use std::sync::Arc;

    let rl = Arc::new(RateLimiter::new());

    // Window 1 (60/60 = 1): take 8 of 10 slots
    for _ in 0..8 {
        assert!(rl.try_increment_at(60, 10));
    }

    // 16 threads, 5 attempts each in window 2 (120/60 = 2)
    // = 80 attempts, at most 10 allowed
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let mut handles = vec![];
    for _ in 0..16 {
        let r = Arc::clone(&rl);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait(); // all start together
            let mut ok = 0u64;
            for _ in 0..5 {
                if r.try_increment_at(120, 10) {
                    ok += 1;
                }
            }
            ok
        }));
    }

    let total_ok: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();

    // EXACTLY max: not more (no race leak from the old window),
    // not fewer (no false deny from a stale counter).
    assert_eq!(
        total_ok, 10,
        "the window rotates under load: exactly max=10 calls allowed, got {total_ok}"
    );
}

#[test]
fn window_rotation_full_reset() {
    // One thread: the window rotation resets the counter
    // (no carry-over from the old window).
    let rl = RateLimiter::new();

    // Use up window 1
    for _ in 0..5 {
        assert!(rl.try_increment_at(60, 5));
    }
    assert!(!rl.try_increment_at(60, 5));

    // Window 2: all 5 calls MUST be available again
    for i in 1..=5 {
        assert!(
            rl.try_increment_at(120, 5),
            "call {i} in the new window must be allowed"
        );
    }
    assert!(!rl.try_increment_at(120, 5));
}

/// A window keeps its count up to its last second, and an earlier instant
/// (second 0) does not reset it.
///
/// Fixture trap: deliberately without the seconds 59 and 120 — there a fixed and
/// a sliding window differ; the cell pins only what every window model fulfils.
#[test]
fn a_window_keeps_its_count_to_its_last_second_and_against_an_earlier_instant() {
    let rl = RateLimiter::new();
    for i in 1..=3 {
        assert!(
            rl.try_increment_at(60, 3),
            "call {i} of 3 at second 60 must pass"
        );
    }
    assert!(
        !rl.try_increment_at(119, 3),
        "second 119 lies in the minute from second 60: the fourth call must exceed the limit 3"
    );
    assert!(
        !rl.try_increment_at(0, 3),
        "an earlier instant at second 0 must not reset the count"
    );
}

// ── An earlier instant ───────────────────────────────────
//
// An instant below the stored window — from a caller that read its instant
// before another one — does NOT reset the counter.
// Mechanism: stored.window.max(current_window) → the stored window stays.
// Without `max` the earlier instant would start a new window at 1, and the
// sixth call would pass.

#[test]
fn an_earlier_instant_counts_in_the_stored_window() {
    let rl = RateLimiter::new();

    // Window 100 (6000/60 = 100): use 4 of 5 slots
    for i in 1..=4 {
        assert!(rl.try_increment_at(6000, 5), "call {i} in window 100");
    }

    // An earlier instant in window 50 (3000/60 = 50).
    // Rule: effective_window = max(100, 50) = 100 → the fifth call counts there
    assert!(
        rl.try_increment_at(3000, 5),
        "an earlier time: the fifth call must count in the stored window"
    );

    // The count 5 reaches the limit 5 → deny, at the earlier instant too.
    assert!(
        !rl.try_increment_at(3000, 5),
        "once the limit is used up, an earlier time must get a denial too"
    );

    // Back in window 100: the count there is 5.
    assert!(
        !rl.try_increment_at(6000, 5),
        "back in window 100 the count 5 must still reach the limit 5"
    );
}

#[test]
fn a_higher_window_after_an_earlier_instant_rotates() {
    let rl = RateLimiter::new();

    // Window 100: use up the limit
    for _ in 0..3 {
        assert!(rl.try_increment_at(6000, 3));
    }
    assert!(!rl.try_increment_at(6000, 3));

    // An earlier instant in window 50: no reset, still deny
    assert!(
        !rl.try_increment_at(3000, 3),
        "at the earlier time the limit must still take hold"
    );

    // A later instant in window 200 (12000/60 = 200).
    // effective_window = max(100, 200) = 200 > stored(100) → rotation
    for i in 1..=3 {
        assert!(
            rl.try_increment_at(12000, 3),
            "after the rotation call {i} must succeed"
        );
    }
    assert!(
        !rl.try_increment_at(12000, 3),
        "the limit must take hold in the new window"
    );
}

/// Beyond the last minute a `u32` can hold, the window stays the last one instead
/// of wrapping to a low one: counting goes on there. Fixture trap: the first call
/// lies beyond the last minute, the second exactly on it — a window that wraps
/// beyond it would rotate at the second call.
#[test]
fn a_window_beyond_the_last_minute_stays_the_last_window() {
    let rl = RateLimiter::new();
    let minute = |m: u64| m * 60;
    assert!(
        rl.try_increment_at(minute((1 << 32) + 3), 1),
        "the first call beyond the last minute must pass the limit 1"
    );
    assert!(
        !rl.try_increment_at(minute(u64::from(u32::MAX)), 1),
        "the last minute must hold the count of the call beyond it"
    );
    assert!(
        !rl.try_increment_at(minute((1 << 32) + 10), 1),
        "a later minute beyond the last must count in the last window"
    );
}

/// An instant before the origin — the first call — counts in window 0, the stored
/// one: no reset. Fixture trap: the earlier instant lies 120 s before the origin —
/// a distance taken in the wrong direction would rotate into window 2.
#[test]
fn an_instant_before_the_origin_counts_in_window_zero() {
    let earlier = Instant::now();
    let origin = earlier + std::time::Duration::from_secs(120);
    let rl = RateLimiter::new();

    assert!(
        rl.try_increment(origin, CallLimit::for_test(2)),
        "the first call sets the origin and counts in window 0"
    );
    assert!(
        rl.try_increment(earlier, CallLimit::for_test(2)),
        "an instant before the origin must count in window 0"
    );
    assert!(
        !rl.try_increment(earlier, CallLimit::for_test(2)),
        "window 0 must keep its count 2 against the limit 2"
    );
    assert!(
        !rl.try_increment(origin, CallLimit::for_test(2)),
        "the origin must still lie in window 0 with the count 2"
    );
}

// ── A count at the top of its range ───────────────────────
//
// The check comes before the increment: a count at or above the limit denies, so
// a count of u32::MAX is never incremented. An increment before the check would
// wrap to 0 there and let the call through.

#[test]
fn a_count_at_the_top_of_its_range_denies_without_overflow() {
    let rl = RateLimiter::new();

    // Fixture trap: the state is set directly (window=100, counter=u32::MAX);
    // by counting, only the limit u32::MAX reaches it.
    let full = WindowCount {
        window: 100,
        counter: u32::MAX,
    };
    rl.state.store(full.pack(), Ordering::SeqCst);

    assert!(
        !rl.try_increment_at(6000, 100), // 6000/60 = 100
        "a count of u32::MAX must deny under the limit 100 without wrapping to 0"
    );
}

/// At the highest loadable limit the last call still passes, the next one exceeds
/// the limit.
#[test]
fn the_top_limit_admits_its_last_call_and_denies_the_next() {
    let rl = RateLimiter::new();
    let one_below = WindowCount {
        window: 1,
        counter: 4_294_967_294,
    };
    rl.state.store(one_below.pack(), Ordering::SeqCst);
    assert!(
        rl.try_increment_at(T_WINDOW_1, 4_294_967_295),
        "call 4294967295 must pass the limit 4294967295"
    );
    assert!(
        !rl.try_increment_at(T_WINDOW_1, 4_294_967_295),
        "call 4294967296 must exceed the limit 4294967295"
    );
}
