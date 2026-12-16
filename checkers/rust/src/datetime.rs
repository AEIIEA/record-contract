//! Real days and times (contract §4.2, §5.1, §6.4 check 6).

fn digits(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u32;
    for c in b {
        v = v * 10 + (c - b'0') as u32;
    }
    Some(v)
}

fn leap(year: u32) -> bool {
    // the proleptic Gregorian calendar; year 0000 is a leap year
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// A day that exists: month 01 to 12, a day of that month, 29 February only in a leap year.
pub fn real_day(year: u32, month: u32, day: u32) -> bool {
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let len = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap(year) {
                29
            } else {
                28
            }
        }
    };
    day <= len
}

/// Hour 00 to 23, minute and second 00 to 59: so 24:00:00 and a leap second are not real times.
pub fn real_time(hour: u32, minute: u32, second: u32) -> bool {
    hour <= 23 && minute <= 59 && second <= 59
}

/// `YYYY-MM-DDTHH:MM:SS` exactly nineteen bytes, a real day and time.
fn real_nineteen(b: &[u8]) -> bool {
    if b.len() != 19 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let (y, mo, d, h, mi, s) = match (
        digits(&b[0..4]),
        digits(&b[5..7]),
        digits(&b[8..10]),
        digits(&b[11..13]),
        digits(&b[14..16]),
        digits(&b[17..19]),
    ) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => (y, mo, d, h, mi, s),
        _ => return false,
    };
    real_day(y, mo, d) && real_time(h, mi, s)
}

/// §5.1 (decided strict on 22 Nov): an index line's timestamp names a real day only when the whole
/// of it has the line schema's form,
/// `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`, and its first nineteen
/// characters, `YYYY-MM-DDTHH:MM:SS`, are a real day and time. Otherwise it names no day.
pub fn timestamp_names_real_day(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() < 20 || !real_nineteen(&b[..19]) {
        return false;
    }
    // what follows the nineteen: an optional fraction of one digit or more, then `Z`, and nothing after
    let rest = &b[19..];
    match rest {
        [b'Z'] => true,
        [b'.', middle @ .., b'Z'] => !middle.is_empty() && middle.iter().all(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// §4.2: a real instant in exact form, `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn real_instant_exact(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() != 24 {
        return false;
    }
    if b[19] != b'.' || b[23] != b'Z' || digits(&b[20..23]).is_none() {
        return false;
    }
    real_nineteen(&b[..19])
}

/// §6.4 check 6: `generatedAt` in the ECMAScript date-time string format with a time and an
/// offset, `^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{3})?)?(?:Z|[+-](\d{2}):(\d{2}))$`,
/// naming a real day and time (seconds 00 when absent), the offset at most 23:59.
pub fn generated_at_valid(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() < 16 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return false;
    }
    let (y, mo, d, h, mi) = match (digits(&b[0..4]), digits(&b[5..7]), digits(&b[8..10]), digits(&b[11..13]), digits(&b[14..16])) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi)) => (y, mo, d, h, mi),
        _ => return false,
    };
    let mut i = 16;
    let mut sec = 0;
    if i < b.len() && b[i] == b':' {
        if b.len() < i + 3 {
            return false;
        }
        sec = match digits(&b[i + 1..i + 3]) {
            Some(s) => s,
            None => return false,
        };
        i += 3;
        if i < b.len() && b[i] == b'.' {
            if b.len() < i + 4 || digits(&b[i + 1..i + 4]).is_none() {
                return false;
            }
            i += 4;
        }
    }
    if i >= b.len() {
        return false;
    }
    match b[i] {
        b'Z' => {
            if i + 1 != b.len() {
                return false;
            }
        }
        b'+' | b'-' => {
            if b.len() != i + 6 || b[i + 3] != b':' {
                return false;
            }
            let (oh, om) = match (digits(&b[i + 1..i + 3]), digits(&b[i + 4..i + 6])) {
                (Some(oh), Some(om)) => (oh, om),
                _ => return false,
            };
            if oh > 23 || om > 59 {
                return false;
            }
        }
        _ => return false,
    }
    real_day(y, mo, d) && real_time(h, mi, sec)
}

/// Seconds since 1970-01-01T00:00:00Z for `YYYY-MM-DDTHH:MM:SSZ` (the witness vectors' `attime`).
pub fn epoch_seconds(v: &str) -> Option<i64> {
    let b = v.as_bytes();
    if b.len() != 20 || b[19] != b'Z' || !real_nineteen(&b[..19]) {
        return None;
    }
    let y = digits(&b[0..4])? as i64;
    let mo = digits(&b[5..7])? as i64;
    let d = digits(&b[8..10])? as i64;
    let h = digits(&b[11..13])? as i64;
    let mi = digits(&b[14..16])? as i64;
    let s = digits(&b[17..19])? as i64;
    // days from the civil date (the proleptic Gregorian calendar)
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + s)
}
