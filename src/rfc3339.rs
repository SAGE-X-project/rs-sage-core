//! RFC 3339 times: `YYYY-MM-DDThh:mm:ss`, an optional fraction, and `Z` or an
//! offset `+hh:mm`.
//!
//! `jiff` knows the calendar. Only this file uses it, and none of its types
//! leaves the file.

use crate::clock;
use crate::error::{Error, Result};
use jiff::{civil, SignedDuration};
use std::time::Duration;

/// 1970-01-01T00:00:00 UTC.
const EPOCH: civil::DateTime = civil::date(1970, 1, 1).at(0, 0, 0, 0);
/// The nanoseconds of a second.
pub(crate) const NANOS: i128 = 1_000_000_000;

/// The nanoseconds from the Unix epoch to the time in `text`, negative for a
/// time before 1970.
///
/// It takes what RFC 3339 allows: `t` and `z` in either case, a fraction of any
/// length, of which nine digits count, and a leap second, which is the same as
/// the second after it.
pub(crate) fn parse(text: &str) -> Option<i128> {
    let (time, rest) = text.split_at_checked("0000-00-00T00:00:00".len())?;
    let shaped = time.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => matches!(b, b'T' | b't'),
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return None;
    }
    let (fraction, zone) = split_fraction(rest)?;
    let second: i8 = time[17..].parse().ok()?;
    let leap = second == 60;
    // `new` refuses a day that the month does not have, and the like.
    let local = civil::DateTime::new(
        time[..4].parse().ok()?,
        time[5..7].parse().ok()?,
        time[8..10].parse().ok()?,
        time[11..13].parse().ok()?,
        time[14..16].parse().ok()?,
        if leap { 59 } else { second },
        format!("{fraction:0<9.9}").parse().ok()?,
    )
    .ok()?;
    let seconds = i128::from(leap) - i128::from(offset(zone)?);
    Some(local.duration_since(EPOCH).as_nanos() + seconds * NANOS)
}

/// The digits after the point, if there is one, and the rest.
fn split_fraction(text: &str) -> Option<(&str, &str)> {
    let Some(text) = text.strip_prefix('.') else {
        return Some(("", text));
    };
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0).then(|| text.split_at(digits))
}

/// The offset in seconds.
fn offset(zone: &str) -> Option<i32> {
    if matches!(zone, "Z" | "z") {
        return Some(0);
    }
    let two = |text: &str, below: i32| -> Option<i32> {
        let digits = text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit());
        let number = text.parse().ok()?;
        (digits && number < below).then_some(number)
    };
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (hours, minutes) = zone[1..].split_once(':')?;
    Some(sign * (two(hours, 24)? * 3600 + two(minutes, 60)? * 60))
}

/// The time `unix` in Unix seconds, such as `2026-09-01T12:00:00Z`. `None` when
/// its year does not have four digits.
pub(crate) fn from_seconds(unix: i64) -> Option<String> {
    write(SignedDuration::from_secs(unix), 0)
}

/// A time with nine digits of a second, such as
/// `2026-09-01T12:00:00.000000000Z`. `None` after the year 9999.
fn from_duration(since_epoch: Duration) -> Option<String> {
    write(SignedDuration::try_from(since_epoch).ok()?, 9)
}

fn write(since_epoch: SignedDuration, digits: usize) -> Option<String> {
    let time = EPOCH.checked_add(since_epoch).ok()?;
    (time.year() >= 0).then(|| format!("{time:.digits$}Z"))
}

/// The present, with nine digits of a second.
pub(crate) fn now() -> Result<String> {
    from_duration(clock::since_epoch()?).ok_or_else(|| Error::Other("system time error".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(text: &str) -> Option<i128> {
        let nanos = parse(text)?;
        assert_eq!(nanos % NANOS, 0, "{text}");
        Some(nanos / NANOS)
    }

    #[test]
    fn reads_the_first_and_the_last_year() {
        for (text, want) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-09-01T12:00:00Z", 1_788_264_000),
            ("0000-01-01T00:00:00Z", -62_167_219_200),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
            ("2000-02-29T00:00:00Z", 951_782_400),
        ] {
            assert_eq!(seconds(text), Some(want), "{text}");
        }
    }

    #[test]
    fn an_offset_names_the_same_moment() {
        for text in [
            "2026-09-01T12:00:00Z",
            "2026-09-01t12:00:00z",
            "2026-09-01T12:00:00+00:00",
            "2026-09-01T12:00:00-00:00",
            "2026-09-01T21:00:00+09:00",
            "2026-09-01T02:30:00-09:30",
            "2026-09-02T11:59:00+23:59",
        ] {
            assert_eq!(seconds(text), Some(1_788_264_000), "{text}");
        }
        assert_eq!(
            seconds("0000-01-01T00:00:00+23:59"),
            Some(-62_167_219_200 - 86_340)
        );
        assert_eq!(
            seconds("9999-12-31T23:59:59-23:59"),
            Some(253_402_300_799 + 86_340)
        );
    }

    #[test]
    fn nine_digits_of_a_fraction_count() {
        for (fraction, nanos) in [
            ("0", 0),
            ("5", 500_000_000),
            ("05", 50_000_000),
            ("000000001", 1),
            ("123456789", 123_456_789),
            ("9999999999", 999_999_999),
            ("00000000099999999999", 0),
        ] {
            let text = format!("1970-01-01T00:00:01.{fraction}Z");
            assert_eq!(parse(&text), Some(NANOS + nanos), "{text}");
            let text = format!("1969-12-31T23:59:59.{fraction}Z");
            assert_eq!(parse(&text), Some(nanos - NANOS), "{text}");
        }
    }

    #[test]
    fn a_leap_second_is_the_second_after_it() {
        for text in [
            "2016-12-31T23:59:60Z",
            "2017-01-01T08:59:60+09:00",
            "2017-01-01T00:00:00Z",
        ] {
            assert_eq!(seconds(text), Some(1_483_228_800), "{text}");
        }
        assert_eq!(
            parse("2016-12-31T23:59:60.25Z"),
            Some(1_483_228_800 * NANOS + 250_000_000)
        );
    }

    #[test]
    fn other_text_is_not_a_time() {
        for text in [
            "",
            "Z",
            "2026-09-01",
            "2026-09-01T12:00Z",
            "2026-09-01T12:00:00",
            "2026-09-01 12:00:00Z",
            " 2026-09-01T12:00:00Z",
            "2026-09-01T12:00:00Z ",
            "2026-09-01T12:00:00 Z",
            "+2026-09-01T12:00:00Z",
            "-001-09-01T12:00:00Z",
            "12026-09-01T12:00:00Z",
            "2026-9-01T12:00:00Z",
            "2026/09/01T12:00:00Z",
            "2026-09-01T12.00.00Z",
            "2026-00-01T12:00:00Z",
            "2026-13-01T12:00:00Z",
            "2026-09-00T12:00:00Z",
            "2026-09-31T12:00:00Z",
            "2026-02-29T12:00:00Z",
            "1900-02-29T12:00:00Z",
            "2026-09-01T24:00:00Z",
            "2026-09-01T12:60:00Z",
            "2026-09-01T12:00:61Z",
            "2026-09-01T12:00:00.Z",
            "2026-09-01T12:00:00,5Z",
            "2026-09-01T12:00:00.5",
            "2026-09-01T12:00:00.+5Z",
            "2026-09-01T12:00:00+0900",
            "2026-09-01T12:00:00+09",
            "2026-09-01T12:00:00+9:00",
            "2026-09-01T12:00:00+24:00",
            "2026-09-01T12:00:00+09:60",
            "2026-09-01T12:00:00+09:00Z",
            "2026-09-01T12:00:00++9:00",
            "2026-09-01T12:00:00+09:+1",
            "2026-09-01T12:00:00\u{2212}09:00",
            "2026-09-01T12:00:00Z[UTC]",
            "２026-09-01T12:00:00Z",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn writes_whole_seconds_or_nine_digits() {
        for (unix, want) in [
            (0, Some("1970-01-01T00:00:00Z")),
            (1_788_264_000, Some("2026-09-01T12:00:00Z")),
            (-62_167_219_200, Some("0000-01-01T00:00:00Z")),
            (-62_167_219_201, None),
            (253_402_300_799, Some("9999-12-31T23:59:59Z")),
            (253_402_300_800, None),
            (i64::MAX, None),
            (i64::MIN, None),
        ] {
            assert_eq!(from_seconds(unix).as_deref(), want, "{unix}");
        }
        for (seconds, nanos, want) in [
            (0, 0, Some("1970-01-01T00:00:00.000000000Z")),
            (1_788_264_000, 1, Some("2026-09-01T12:00:00.000000001Z")),
            (
                253_402_300_799,
                999_999_999,
                Some("9999-12-31T23:59:59.999999999Z"),
            ),
            (253_402_300_800, 0, None),
            (u64::MAX, 0, None),
        ] {
            let time = Duration::new(seconds, nanos);
            assert_eq!(from_duration(time).as_deref(), want, "{time:?}");
        }
    }

    #[test]
    fn the_present_reads_as_written() {
        let before = clock::since_epoch().unwrap().as_nanos() as i128;
        let text = now().unwrap();
        let after = clock::since_epoch().unwrap().as_nanos() as i128;
        assert_eq!(text.len(), "2026-09-01T12:00:00.000000000Z".len());
        assert!((before..=after).contains(&parse(&text).unwrap()), "{text}");
    }
}
