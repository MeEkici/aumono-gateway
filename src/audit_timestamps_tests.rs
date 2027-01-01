//! The timestamps of the records: `parse_rfc3339_to_epoch` takes only the form with 20 bytes, a
//! day of its month and a time of its day, checked against expected values of a second
//! calculation, and `now_rfc3339` writes exactly this form.
//! Included via `#[path]` in `audit_tests.rs` (`mod timestamps`). ⛔ PATH TRAP: `super::` points
//! to `audit::tests` here, NOT to `audit`.

use super::*;
use std::time::SystemTime;

// ── parse_rfc3339_to_epoch tests ────────────────────────────

#[test]
fn parse_rfc3339_epoch_zero() {
    assert_eq!(parse_rfc3339_to_epoch("1970-01-01T00:00:00Z"), Some(0));
}

#[test]
fn parse_rfc3339_known_date() {
    let epoch = parse_rfc3339_to_epoch("2026-01-28T00:00:00Z").unwrap();
    assert!(epoch > 1_700_000_000, "should be after 2023");
    assert!(epoch < 1_900_000_000, "should be before 2030");
}

#[test]
fn parse_rfc3339_time_component() {
    let base = parse_rfc3339_to_epoch("2026-01-28T00:00:00Z").unwrap();
    let plus_1h = parse_rfc3339_to_epoch("2026-01-28T01:00:00Z").unwrap();
    assert_eq!(plus_1h - base, 3600);
}

#[test]
fn parse_rfc3339_rejects_malformed() {
    assert_eq!(parse_rfc3339_to_epoch("not-a-date"), None);
    assert_eq!(parse_rfc3339_to_epoch(""), None);
    assert_eq!(parse_rfc3339_to_epoch("2026-01-28T00:00:00+01:00"), None);
    assert_eq!(parse_rfc3339_to_epoch("2026-13-28T00:00:00Z"), None);
    assert_eq!(parse_rfc3339_to_epoch("2026-01-28 00:00:00Z"), None);
}

#[test]
fn parse_rfc3339_rejects_pre_epoch() {
    assert_eq!(parse_rfc3339_to_epoch("1969-12-31T23:59:59Z"), None);
}

/// A timestamp has exactly 20 bytes: 19 or 21 are none, not even with a valid
/// timestamp in front, and neither are 20 characters in 21 bytes.
#[test]
fn parse_rfc3339_takes_exactly_twenty_bytes() {
    for s in [
        "2026-01-28T00:00:0Z",
        "2026-01-28T00:00:00ZZ",
        "2026-01-28T00:00:0\u{e9}Z",
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), None, "{s}");
    }
}

/// The five separators and the `Z` are in their places: another character at one of
/// them — a lower-case `t` or `z` too — is no timestamp.
#[test]
fn parse_rfc3339_takes_only_its_separators_and_the_z() {
    for s in [
        "2026/01-28T00:00:00Z",
        "2026-01/28T00:00:00Z",
        "2026-01-28t00:00:00Z",
        "2026-01-28T00-00:00Z",
        "2026-01-28T00:00-00Z",
        "2026-01-28T00:00:00z",
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), None, "{s}");
    }
}

/// At the 14 digit places the parser takes only ASCII digits: a sign or a blank at
/// the first place of a field, and `:`, the character after `9`, at the other places
/// of the year and the second place of every other field are no timestamp. Fixture
/// trap: read as a digit, `:` would have the value 10 — at the second place a valid
/// month, day, hour, minute and second, in the year a year from 1970 on.
#[test]
fn parse_rfc3339_takes_only_digits_at_the_digit_places() {
    for s in [
        "+026-01-01T00:00:00Z",
        "2026-+1-01T00:00:00Z",
        "2026-01-+1T00:00:00Z",
        "2026-01-01T+1:00:00Z",
        "2026-01-01T00:+1:00Z",
        "2026-01-01T00:00:+1Z",
        "2026- 1-01T00:00:00Z",
        "2:26-01-01T00:00:00Z",
        "20:6-01-01T00:00:00Z",
        "202:-01-01T00:00:00Z",
        "2026-0:-01T00:00:00Z",
        "2026-01-0:T00:00:00Z",
        "2026-01-01T0::00:00Z",
        "2026-01-01T00:0::00Z",
        "2026-01-01T00:00:0:Z",
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), None, "{s}");
    }
}

/// The day lies in the calendar of its month: 29 February only in a leap year —
/// divisible by 4, a century only by 400 —, 30 February never, the 31st only in a
/// month with 31 days, the 32nd in none; month 0 and 13 and day 0 do not exist.
#[test]
fn parse_rfc3339_takes_only_a_day_of_its_month() {
    for s in [
        "2026-02-29T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-06-31T00:00:00Z",
        "2026-09-31T00:00:00Z",
        "2026-11-31T00:00:00Z",
        "2026-01-32T00:00:00Z",
        "2026-03-32T00:00:00Z",
        "2026-05-32T00:00:00Z",
        "2026-07-32T00:00:00Z",
        "2026-08-32T00:00:00Z",
        "2026-10-32T00:00:00Z",
        "2026-12-32T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), None, "{s}");
    }
}

/// The time lies in the day: hour 24, minute 60 and second 60 are no timestamp.
#[test]
fn parse_rfc3339_takes_only_a_time_of_its_day() {
    for s in [
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), None, "{s}");
    }
}

/// Timestamps at the edges of calendar and clock: the start of the epoch, 29
/// February of a century divisible by 400 and of a leap year, the last day of every
/// month of one year — of December in its last second — and the last second of the
/// form. Fixture trap: the expected values come from a second calculation (days since
/// 1970-01-01 times 86400), never from the parser — taken from it, the cell would
/// compare the parser with itself.
#[test]
fn parse_rfc3339_reads_the_edges_of_the_calendar() {
    for (s, epoch) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("2024-02-29T00:00:00Z", 1_709_164_800),
        ("2026-01-31T00:00:00Z", 1_769_817_600),
        ("2026-02-28T00:00:00Z", 1_772_236_800),
        ("2026-03-31T00:00:00Z", 1_774_915_200),
        ("2026-04-30T00:00:00Z", 1_777_507_200),
        ("2026-05-31T00:00:00Z", 1_780_185_600),
        ("2026-06-30T00:00:00Z", 1_782_777_600),
        ("2026-07-31T00:00:00Z", 1_785_456_000),
        ("2026-08-31T00:00:00Z", 1_788_134_400),
        ("2026-09-30T00:00:00Z", 1_790_726_400),
        ("2026-10-31T00:00:00Z", 1_793_404_800),
        ("2026-11-30T00:00:00Z", 1_795_996_800),
        ("2026-12-31T23:59:59Z", 1_798_761_599),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ] {
        assert_eq!(parse_rfc3339_to_epoch(s), Some(epoch), "{s}");
    }
}

#[test]
fn parse_rfc3339_roundtrip_with_now() {
    let ts = now_rfc3339();
    let parsed = parse_rfc3339_to_epoch(&ts).expect("own format must parse");
    let now_sys = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let diff = now_sys.abs_diff(parsed);
    assert!(diff <= 2, "roundtrip drift too large: {diff}s");
}

/// With a clock that is set, `now_rfc3339` gives the time of the wall clock (year
/// 2024 or later), not its fallback to the epoch. The cell does not reach the
/// fallback itself: it cannot set the clock before the epoch.
#[test]
fn now_rfc3339_never_epoch() {
    let ts = now_rfc3339();
    assert!(
        !ts.starts_with("1970-"),
        "now_rfc3339 must never produce epoch timestamp, got: {ts}"
    );
    // The year must be 2024 or later (a realistic wall clock)
    let year: u64 = ts[0..4].parse().expect("year must be numeric");
    assert!(
        year >= 2024,
        "now_rfc3339 year must be >= 2024, got: {year}"
    );
}

#[test]
fn now_rfc3339_format_invariant() {
    let ts = now_rfc3339();
    assert_eq!(ts.len(), 20, "must be exactly 20 chars");
    assert!(ts.ends_with('Z'), "must end with Z");
    let b = ts.as_bytes();
    assert_eq!(b[4], b'-');
    assert_eq!(b[7], b'-');
    assert_eq!(b[10], b'T');
    assert_eq!(b[13], b':');
    assert_eq!(b[16], b':');
}
