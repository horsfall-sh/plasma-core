// SPDX-License-Identifier: AGPL-3.0-only

//! Times: seconds since 1970 inside the desk, and one written form, `2026-12-23T19:00:00Z`.
//!
//! The device list carries two dates in that form and no other is read. The day count is the
//! usual one for the Gregorian calendar (eras of 400 years, the year starting in March).

use std::time::{SystemTime, UNIX_EPOCH};

pub const DAY: i64 = 86_400;

/// The time now. A clock before 1970 reads as 0.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in(y: i64, m: i64) -> i64 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if leap(y) => 29,
        2 => 28,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given day.
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Read `YYYY-MM-DDTHH:MM:SSZ`. `None` for any other form and for a date that does not exist.
pub fn parse(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let part = &b[from..to];
        if !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, min, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if y < 1970 || !(1..=12).contains(&m) || d < 1 || d > days_in(y, m) || h > 23 || min > 59 || s > 59 {
        return None;
    }
    Some(days(y, m, d) * DAY + h * 3600 + min * 60 + s)
}

/// Write a time in the one form [`parse`] reads.
pub fn text(at: i64) -> String {
    let (day, rest) = (at.div_euclid(DAY), at.rem_euclid(DAY));
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_days() {
        assert_eq!(parse("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(parse("2026-12-23T19:00:00Z"), Some(1_798_052_400));
        assert_eq!(parse("2027-01-22T19:00:00Z"), Some(1_798_052_400 + 30 * DAY));
        assert_eq!(parse("2028-02-29T23:59:59Z"), Some(1_835_481_599));
        assert_eq!(text(0), "1970-01-01T00:00:00Z");
        assert_eq!(text(1_798_052_400), "2026-12-23T19:00:00Z");
        assert_eq!(text(1_835_481_599), "2028-02-29T23:59:59Z");
    }

    #[test]
    fn every_day_goes_there_and_back() {
        // One time in each of 30,000 days from 1970, at a moving time of day.
        for n in 0..30_000i64 {
            let at = n * DAY + (n * 7919) % DAY;
            assert_eq!(parse(&text(at)), Some(at), "{}", text(at));
        }
    }

    #[test]
    fn only_the_one_form() {
        for bad in [
            "",
            "2026-12-23T19:00:00",
            "2026-12-23T19:00:00+00:00",
            "2026-12-23 19:00:00Z",
            "2026-12-23T19:00:00z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-23T24:00:00Z",
            "2026-12-23T19:60:00Z",
            "2026-12-23T19:00:60Z",
            "1969-12-31T23:59:59Z",
            "2026-12-2ÄT19:00:00Z",
            "+026-12-23T19:00:00Z",
            " 2026-12-23T19:00:00Z",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
