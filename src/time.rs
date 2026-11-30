//! Durations, timestamps and UTC formatting without external crates.

use crate::client::{Error, Result};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `90`, `90s`, `30m`, `6h`, `2d`, `1w`.
pub fn parse_duration(s: &str) -> Result<i64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        Some('w') => (&s[..s.len() - 1], 604800),
        _ => (s, 1),
    };
    num.parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .map(|n| n * mult)
        .ok_or_else(|| Error::Config(format!("invalid duration '{s}' (examples: 30m, 6h, 2d)")))
}

/// Start of a window: a duration back from now (`6h`), or an absolute time.
pub fn parse_since(s: &str) -> Result<i64> {
    if s.len() >= 10 && s.chars().all(|c| c.is_ascii_digit()) {
        return s
            .parse()
            .map_err(|_| Error::Config(format!("invalid timestamp '{s}'")));
    }
    if s.contains('-') {
        return parse_iso_utc(s);
    }
    Ok(now() - parse_duration(s)?)
}

/// `now`, `+30m`, a Unix timestamp, or `YYYY-MM-DDTHH:MM[:SS]Z`.
pub fn parse_start(s: &str) -> Result<i64> {
    match s {
        "now" => Ok(now()),
        _ if s.starts_with('+') => Ok(now() + parse_duration(&s[1..])?),
        _ if s.chars().all(|c| c.is_ascii_digit()) => s
            .parse()
            .map_err(|_| Error::Config(format!("invalid timestamp '{s}'"))),
        _ => parse_iso_utc(s),
    }
}

/// `YYYY-MM-DDTHH:MM[:SS]Z`; the trailing `Z` is required so the zone is never guessed.
pub fn parse_iso_utc(s: &str) -> Result<i64> {
    let bad = || {
        Error::Config(format!(
            "invalid time '{s}' (expected YYYY-MM-DDTHH:MMZ, UTC)"
        ))
    };
    let body = s.strip_suffix('Z').ok_or_else(bad)?;
    let (date, time) = body.split_once('T').ok_or_else(bad)?;
    let d: Vec<i64> = date
        .split('-')
        .map(|x| x.parse().map_err(|_| bad()))
        .collect::<Result<_>>()?;
    let t: Vec<i64> = time
        .split(':')
        .map(|x| x.parse().map_err(|_| bad()))
        .collect::<Result<_>>()?;
    if d.len() != 3 || !(2..=3).contains(&t.len()) {
        return Err(bad());
    }
    let (y, mo, da) = (d[0], d[1], d[2]);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || t[0] > 23 || t[1] > 59 {
        return Err(bad());
    }
    let sec = t.get(2).copied().unwrap_or(0);
    Ok(days_from_civil(y, mo, da) * 86400 + t[0] * 3600 + t[1] * 60 + sec)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

/// `2026-11-30T21:06:53Z`. Zero or invalid gives an empty string.
pub fn fmt_ts(ts: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let (y, m, d) = civil_from_days(ts.div_euclid(86400));
    let r = ts.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        r / 3600,
        r % 3600 / 60,
        r % 60
    )
}

pub fn fmt_ts_str(ts: &str) -> String {
    fmt_ts(ts.parse().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("6h").unwrap(), 21600);
        assert_eq!(parse_duration("1w").unwrap(), 604800);
        assert!(parse_duration("0h").is_err());
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn utc_round_trip() {
        assert_eq!(fmt_ts(0), "");
        assert_eq!(fmt_ts(1_796_159_213), "2026-12-01T21:06:53Z");
        assert_eq!(
            parse_iso_utc("2026-12-01T21:06:53Z").unwrap(),
            1_796_159_213
        );
        assert_eq!(parse_iso_utc("2024-02-29T00:00Z").unwrap(), 1_709_164_800);
        assert!(parse_iso_utc("2026-12-01T21:06").is_err());
    }

    #[test]
    fn starts() {
        assert_eq!(parse_start("1796159213").unwrap(), 1_796_159_213);
        assert!(parse_start("+2h").unwrap() > now());
    }
}
