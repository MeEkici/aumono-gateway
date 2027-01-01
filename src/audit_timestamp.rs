//! The timestamp of a record: now as RFC 3339 in UTC, and reading such a timestamp as seconds
//! since 1970. Child module of `audit`.

use std::time::{Duration, SystemTime};

/// The current time as an RFC 3339 timestamp in UTC.
pub(crate) fn now_rfc3339() -> String {
    // No panic at a wrong system clock: a clock before the epoch gives 1970-01-01.
    // Both would be noticed, but a crash would lose the record altogether.
    let dur = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0));
    let secs = dur.as_secs();
    let days = secs / 86400;
    let time_secs = secs % 86400;
    let h = time_secs / 3600;
    let m = (time_secs % 3600) / 60;
    let s = time_secs % 60;

    let (yr, mo, d) = civil_from_days(days);

    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Year, month and day of the day `days` since 1970-01-01 (algorithm
/// `civil_from_days` by Howard Hinnant). The only caller passes `secs / 86400`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "days <= u64::MAX / 86400: every intermediate value is small, and by the algorithm no difference is negative"
)]
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1461 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    (yr, mo, d)
}

/// Reads a UTC timestamp "YYYY-MM-DDTHH:MM:SSZ" as seconds since the Unix epoch:
/// ASCII digits at the 14 digit places, a day of its month (Gregorian), a time up
/// to 23:59:59, from 1970-01-01T00:00:00Z on; anything else is None (fail-closed).
pub(crate) fn parse_rfc3339_to_epoch(s: &str) -> Option<u64> {
    // Strict format: exactly 20 bytes, "YYYY-MM-DDTHH:MM:SSZ" — separators and
    // `Z` in their places, only ASCII digits at the 14 digit places
    let b: &[u8; 20] = s.as_bytes().try_into().ok()?;
    if !has_utc_timestamp_separators(b) {
        return None;
    }
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "two pairs of digits: yr <= 9999"
    )]
    let yr = two_digits(b[0], b[1])? * 100 + two_digits(b[2], b[3])?;
    let mo = two_digits(b[5], b[6])?;
    let d = two_digits(b[8], b[9])?;
    let h = two_digits(b[11], b[12])?;
    let m = two_digits(b[14], b[15])?;
    let sec = two_digits(b[17], b[18])?;

    // The day lies in the calendar of its month (a month outside 1–12 has no
    // days), the timestamp not before the epoch
    let month_days = days_in_month(yr, mo)?;
    if yr < 1970 || !(1..=month_days).contains(&d) || h > 23 || m > 59 || sec > 59 {
        return None;
    }

    let days = days_from_civil(yr, mo, d);

    // From 1970-01-01T00:00:00Z on (`yr < 1970` gives None) neither a day nor a
    // second is negative: the sum is not negative and fits into u64 without loss
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "days <= 3 million (yr <= 9999), h <= 23, m <= 59, sec <= 59: the sum fits into i64"
    )]
    let total_secs = days * 86400 + h * 3600 + m * 60 + sec;
    Some(total_secs as u64)
}

/// The days from 1970-01-01 to the date `yr`-`mo`-`d` (inverse algorithm
/// `days_from_civil` by Howard Hinnant). The only caller checks before that
/// `1970 <= yr`, that the month is 1–12 and that the day belongs to it.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "1970 <= yr <= 9999, 1 <= mo <= 12, 1 <= d <= 31: every intermediate value is small, the result is not negative"
)]
fn days_from_civil(yr: i64, mo: i64, d: i64) -> i64 {
    let (yr_adj, mo_adj) = if mo <= 2 {
        (yr - 1, mo + 9)
    } else {
        (yr, mo - 3)
    };

    let era = yr_adj / 400;
    let yoe = yr_adj - era * 400;
    let doy = (153 * mo_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Whether the five separators and the `Z` of a timestamp "YYYY-MM-DDTHH:MM:SSZ"
/// are in their places.
fn has_utc_timestamp_separators(b: &[u8; 20]) -> bool {
    [b[4], b[7], b[10], b[13], b[16], b[19]] == *b"--T::Z"
}

/// The value of two ASCII digits, 0 to 99; any other byte — a sign or a blank
/// too — gives None.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "digits are checked (is_ascii_digit): the value is in 0..=99"
)]
fn two_digits(tens: u8, ones: u8) -> Option<i64> {
    (tens.is_ascii_digit() && ones.is_ascii_digit())
        .then(|| i64::from(tens - b'0') * 10 + i64::from(ones - b'0'))
}

/// The number of days of the month `month` in the year `year`, Gregorian: February
/// has 29 days in every year divisible by 4, except the centuries not divisible by
/// 400; a month outside 1–12 has none (None).
fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap => Some(29),
        2 => Some(28),
        _ => None,
    }
}
