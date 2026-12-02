// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Number, date, duration and size formats of the app (English, 24-hour time).
//!
//! Times are Unix seconds; the user's local time is `unix + offset` where `offset` is the
//! local UTC offset in seconds (the front end passes it). Calendar arithmetic uses the civil
//! (proleptic Gregorian) calendar.

/// `1,284`.
#[must_use]
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len().saturating_add(digits.len() / 3));
    let len = digits.len();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (len.saturating_sub(i)) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `1 file`, `1,284 files`.
#[must_use]
pub fn files(n: u64) -> String {
    if n == 1 {
        "1 file".to_owned()
    } else {
        format!("{} files", count(n))
    }
}

/// `12 s`, `3 min`, `2 h 5 min`.
#[must_use]
pub fn duration(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", s / 60)
    } else {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        if m == 0 {
            format!("{h} h")
        } else {
            format!("{h} h {m} min")
        }
    }
}

/// `68 bytes`, `12.4 KB`, `1.2 MB`, `3.0 GB`.
#[must_use]
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return if bytes == 1 {
            "1 byte".to_owned()
        } else {
            format!("{bytes} bytes")
        };
    }
    let mut value = bytes;
    let mut tenths = 0u64;
    let mut unit = 0usize;
    while value >= 1000 && unit < UNITS.len() {
        tenths = (value % 1000) / 100;
        value /= 1000;
        unit = unit.saturating_add(1);
    }
    let name = UNITS.get(unit.saturating_sub(1)).copied().unwrap_or("TB");
    format!("{value}.{tenths} {name}")
}

/// Days since 1970-01-01 → (year, month 1–12, day 1–31) (H. Hinnant's civil algorithm),
/// for days within ±100 million (years about ±270,000; larger values are clamped).
#[must_use]
// The input is clamped to ±1e8 days, so every intermediate value stays below 1e11: no
// operation below can overflow an i64.
#[allow(clippy::arithmetic_side_effects)]
pub fn civil(days: i64) -> (i64, u32, u32) {
    let days = days.clamp(-100_000_000, 100_000_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The local day number and the seconds into it.
fn local(unix: i64, offset: i64) -> (i64, i64) {
    let t = unix.saturating_add(offset);
    (t.div_euclid(86_400), t.rem_euclid(86_400))
}

/// `14:22`.
#[must_use]
pub fn clock(unix: i64, offset: i64) -> String {
    let (_, s) = local(unix, offset);
    format!("{:02}:{:02}", s / 3600, (s % 3600) / 60)
}

/// The Unix seconds at which the local day containing `now` started.
#[must_use]
pub fn day_start(now: i64, offset: i64) -> i64 {
    let (day, _) = local(now, offset);
    day.saturating_mul(86_400).saturating_sub(offset)
}

/// `28 Nov`, or `28 Nov 2025` when it is not this year.
#[must_use]
pub fn date(unix: i64, now: i64, offset: i64) -> String {
    let (day, _) = local(unix, offset);
    let (today, _) = local(now, offset);
    let (y, m, d) = civil(day);
    let (ty, _, _) = civil(today);
    let month = MONTHS
        .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    if y == ty {
        format!("{d} {month}")
    } else {
        format!("{d} {month} {y}")
    }
}

/// A date in a list: `Today 14:20`, `Yesterday 09:41`, `28 Nov`, `28 Nov 2025`.
#[must_use]
pub fn stamp(unix: i64, now: i64, offset: i64) -> String {
    let (day, _) = local(unix, offset);
    let (today, _) = local(now, offset);
    if day == today {
        format!("Today {}", clock(unix, offset))
    } else if day == today.saturating_sub(1) {
        format!("Yesterday {}", clock(unix, offset))
    } else {
        date(unix, now, offset)
    }
}

/// A recent time: `Just now`, `40 min ago`, `3 h ago`, `Yesterday 09:41`, `3 days ago` (within
/// a week), then like [`date`]. A time in the future (a skewed clock) reads as `Just now`.
#[must_use]
pub fn ago(unix: i64, now: i64, offset: i64) -> String {
    let d = now.saturating_sub(unix);
    if d < 60 {
        return "Just now".to_owned();
    }
    if d < 3600 {
        return format!("{} min ago", d / 60);
    }
    let (day, _) = local(unix, offset);
    let (today, _) = local(now, offset);
    if day == today {
        return format!("{} h ago", d / 3600);
    }
    if day == today.saturating_sub(1) {
        return format!("Yesterday {}", clock(unix, offset));
    }
    let days = today.saturating_sub(day);
    if days < 7 {
        return format!("{days} days ago");
    }
    date(unix, now, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-01 14:20:00 UTC.
    const NOW: i64 = 1_796_134_800;

    #[test]
    fn numbers_sizes_and_durations() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1284), "1,284");
        assert_eq!(count(1_000_000), "1,000,000");
        assert_eq!(files(1), "1 file");
        assert_eq!(files(1890), "1,890 files");
        assert_eq!(duration(12), "12 s");
        assert_eq!(duration(180), "3 min");
        assert_eq!(duration(-5), "0 s");
        assert_eq!(duration(7500), "2 h 5 min");
        assert_eq!(size(68), "68 bytes");
        assert_eq!(size(1), "1 byte");
        assert_eq!(size(12_400), "12.4 KB");
        assert_eq!(size(1_234_567), "1.2 MB");
        assert_eq!(size(u64::MAX), "18446744.0 TB");
    }

    #[test]
    fn calendar() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_788), (2026, 12, 1));
        assert_eq!(civil(-1), (1969, 12, 31));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }

    #[test]
    fn dates_in_lists() {
        assert_eq!(clock(NOW, 0), "14:20");
        assert_eq!(clock(NOW, 3 * 3600), "17:20");
        assert_eq!(stamp(NOW - 60, NOW, 0), "Today 14:19");
        assert_eq!(stamp(NOW - 86_400 + 600, NOW, 0), "Yesterday 14:30");
        assert_eq!(stamp(NOW - 3 * 86_400, NOW, 0), "28 Nov");
        assert_eq!(stamp(NOW - 400 * 86_400, NOW, 0), "27 Oct 2025");
        // Local midnight decides "today", not UTC: 23:30 UTC is tomorrow at UTC+3.
        let late = NOW + 9 * 3600 + 600;
        assert_eq!(stamp(late, late, 3 * 3600), "Today 02:30");
        assert_eq!(stamp(NOW, late, 3 * 3600), "Yesterday 17:20");
        assert_eq!(day_start(NOW, 0), NOW - (14 * 3600 + 20 * 60));
        assert_eq!(day_start(NOW, 3 * 3600), NOW - (17 * 3600 + 20 * 60));
    }

    #[test]
    fn recent_times() {
        assert_eq!(ago(NOW, NOW, 0), "Just now");
        assert_eq!(ago(NOW + 100, NOW, 0), "Just now");
        assert_eq!(ago(NOW - 40 * 60, NOW, 0), "40 min ago");
        assert_eq!(ago(NOW - 3 * 3600, NOW, 0), "3 h ago");
        assert_eq!(ago(NOW - 86_400, NOW, 0), "Yesterday 14:20");
        assert_eq!(ago(NOW - 3 * 86_400, NOW, 0), "3 days ago");
        assert_eq!(ago(NOW - 10 * 86_400, NOW, 0), "21 Nov");
    }
}
