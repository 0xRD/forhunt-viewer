//! Times as devices write them. What a line does not say (the year, the time
//! zone) is recorded as missing, never guessed here.

/// A wall-clock time and what is known about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Seconds since 1970-01-01 of the wall clock, as if it were UTC.
    pub secs: i64,
    pub nanos: u32,
    /// Seconds east of UTC; `None` when the line does not say.
    pub offset: Option<i32>,
    /// False for `Mar  1 12:00:00`: `secs` is then in 1972 (a leap year).
    pub year: bool,
}

/// The year `secs` is in when the line has none.
const NO_YEAR: i64 = 1972;

impl Stamp {
    /// Seconds since the epoch in UTC (the wall clock when no zone is known).
    pub fn utc(&self) -> i64 {
        self.secs - i64::from(self.offset.unwrap_or(0))
    }

    /// The time with its missing year set to the latest one that does not
    /// put it after `latest` (a UTC time: when the file was last written).
    /// Two days of slack cover time zones and clock drift.
    pub fn with_year(self, latest: i64) -> Stamp {
        if self.year {
            return self;
        }
        let (_, m, d) = civil(self.secs.div_euclid(86_400));
        let tod = self.secs.rem_euclid(86_400);
        let (y, ..) = civil((latest + 2 * 86_400).div_euclid(86_400));
        // Feb 29 needs a leap year: up to 8 years back (1900 rule).
        for y in (y - 8..=y).rev() {
            if m == 2 && d == 29 && !leap(y) {
                continue;
            }
            let secs = days(y, m, d) * 86_400 + tod;
            if secs - i64::from(self.offset.unwrap_or(0)) <= latest + 2 * 86_400 {
                return Stamp {
                    secs,
                    year: true,
                    ..self
                };
            }
        }
        self
    }

    /// `2024-03-01 12:00:00.123`, in UTC when the zone is known.
    pub fn text(&self) -> String {
        let t = self.utc();
        let (y, m, d) = civil(t.div_euclid(86_400));
        let s = t.rem_euclid(86_400);
        let mut out = format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
            s / 3600,
            s / 60 % 60,
            s % 60
        );
        if self.nanos > 0 {
            let f = format!(".{:09}", self.nanos);
            out.push_str(f.trim_end_matches('0'));
        }
        out
    }
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days since 1970-01-01 (proleptic Gregorian).
fn days(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn stamp(y: Option<i64>, m: u32, d: u32, tod: (i64, u32)) -> Option<Stamp> {
    let last = match m {
        2 if leap(y.unwrap_or(NO_YEAR)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if d == 0 || d > last {
        return None;
    }
    Some(Stamp {
        secs: days(y.unwrap_or(NO_YEAR), m, d) * 86_400 + tod.0,
        nanos: tod.1,
        offset: None,
        year: y.is_some(),
    })
}

/// Reads fixed pieces from the front of a line.
struct Cur<'a>(&'a str);

impl<'a> Cur<'a> {
    /// `min..=max` digits, not followed by another one.
    fn num(&mut self, min: usize, max: usize) -> Option<i64> {
        let n = self.0.bytes().take_while(u8::is_ascii_digit).count();
        if n < min || n > max {
            return None;
        }
        let v = self.0[..n].parse().ok()?;
        self.0 = &self.0[n..];
        Some(v)
    }

    fn any(&mut self, set: &[char]) -> Option<char> {
        let c = self.0.chars().next().filter(|c| set.contains(c))?;
        self.0 = &self.0[c.len_utf8()..];
        Some(c)
    }

    fn spaces(&mut self) -> bool {
        let t = self.0.trim_start_matches(' ');
        let some = t.len() < self.0.len();
        self.0 = t;
        some
    }

    fn month(&mut self) -> Option<u32> {
        const M: [&str; 12] = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        let w = self.0.get(..3)?.to_ascii_lowercase();
        let i = M.iter().position(|m| *m == w)?;
        self.0 = &self.0[3..];
        Some(i as u32 + 1)
    }

    /// `hh:mm:ss` with an optional fraction.
    fn tod(&mut self) -> Option<(i64, u32)> {
        let h = self.num(1, 2)?;
        self.any(&[':'])?;
        let m = self.num(2, 2)?;
        self.any(&[':'])?;
        let s = self.num(2, 2)?;
        if h > 23 || m > 59 || s > 60 {
            return None;
        }
        let mut nanos = 0;
        let b = self.0.as_bytes();
        if matches!(b.first(), Some(b'.' | b',')) && b.get(1).is_some_and(u8::is_ascii_digit) {
            let digits = b[1..].iter().take_while(|c| c.is_ascii_digit()).count();
            for i in 0..9 {
                let c = if i < digits { b[1 + i] - b'0' } else { 0 };
                nanos = nanos * 10 + u32::from(c);
            }
            self.0 = &self.0[1 + digits..];
        }
        Some((h * 3600 + m * 60 + s.min(59), nanos))
    }

    /// A zone right after the time, with or without a space.
    fn zone(&mut self) -> Option<i32> {
        let t = self.0.trim_start_matches(' ');
        let end = t
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | ':')))
            .unwrap_or(t.len());
        let w = t[..end].trim_end_matches(':');
        // `10:15:30+01`, but not `10:15:30 -12 items`.
        if w.len() == 3 && !w.starts_with(char::is_alphabetic) && t.len() < self.0.len() {
            return None;
        }
        let o = zone(w)?;
        self.0 = &t[w.len()..];
        Some(o)
    }
}

/// A zone name whose offset is not resolved ([`zone`]): not a host.
pub fn is_zone_name(w: &str) -> bool {
    matches!(
        w,
        "BST"
            | "IST"
            | "CST"
            | "JST"
            | "KST"
            | "WET"
            | "WEST"
            | "EET"
            | "EEST"
            | "MSK"
            | "SGT"
            | "HKT"
            | "AST"
            | "ADT"
            | "AKST"
            | "AKDT"
            | "HST"
            | "NST"
            | "NDT"
            | "BRT"
            | "ART"
            | "SAST"
            | "GST"
            | "PKT"
            | "TRT"
            | "AEST"
            | "AEDT"
            | "ACST"
            | "ACDT"
            | "AWST"
            | "NZST"
            | "NZDT"
    )
}

/// The offset of `Z`, `+02:00`, `-0600`, or of a zone name that means one
/// thing only: `IST`, `BST` or `CST` name several and are not resolved.
pub fn zone(z: &str) -> Option<i32> {
    let h = 3600;
    Some(match z {
        "Z" | "UTC" | "GMT" => 0,
        "CET" => h,
        "CEST" => 2 * h,
        "EDT" => -4 * h,
        "EST" | "CDT" => -5 * h,
        "MDT" => -6 * h,
        "MST" | "PDT" => -7 * h,
        "PST" => -8 * h,
        _ => {
            let sign = match z.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let mut d: String = z[1..].chars().filter(|c| *c != ':').collect();
            if d.len() == 2 {
                d.push_str("00");
            }
            if d.len() != 4 || !d.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (hh, mm): (i32, i32) = (d[..2].parse().ok()?, d[2..].parse().ok()?);
            if hh > 14 || mm > 59 {
                return None;
            }
            sign * (hh * h + mm * 60)
        }
    })
}

/// `2024-03-01T12:00:00.123+01:00` and its relatives (`/` or `:` in the
/// date, a space or `-` before the time): the time and what follows it.
pub fn iso(s: &str) -> Option<(Stamp, &str)> {
    let mut c = Cur(s);
    let y = c.num(4, 4)?;
    let sep = c.any(&['-', '/', ':'])?;
    let m = c.num(2, 2)? as u32;
    c.any(&[sep])?;
    let d = c.num(2, 2)? as u32;
    c.any(&['T', ' ', '-', ':'])?;
    c.spaces();
    let tod = c.tod()?;
    let mut st = stamp(Some(y), m, d, tod)?;
    st.offset = c.zone();
    Some((st, c.0))
}

/// `Mar  1 12:00:00`, `Mar 01 2024 12:00:00`, `Mar 1 12:00:00 2024`,
/// `2024 Mar 01 12:00:00 UTC`, each after an optional day name.
pub fn month_first(s: &str) -> Option<(Stamp, &str)> {
    let mut c = Cur(s);
    let mut y = None;
    if let Some(v) = c.num(4, 4) {
        y = Some(v);
        c.any(&[' '])?;
    } else if c.0.as_bytes().get(3) == Some(&b' ') && Cur(c.0).month().is_none() {
        // `Tue Aug 12 ...`
        if !c.0.as_bytes()[..3].iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        c.0 = &c.0[4..];
    }
    let m = c.month()?;
    if !c.spaces() {
        return None;
    }
    let d = c.num(1, 2)? as u32;
    c.any(&[',']);
    if !c.spaces() {
        return None;
    }
    if y.is_none() && c.0.as_bytes().get(4) == Some(&b' ') {
        y = Some(c.num(4, 4)?);
        c.spaces();
    }
    let tod = c.tod()?;
    let offset = c.zone();
    if y.is_none() {
        let mut t = Cur(c.0);
        if t.spaces()
            && let Some(v) = t.num(4, 4).filter(|v| (1980..2100).contains(v))
            && (t.0.is_empty() || t.0.starts_with([' ', ':', ']']))
        {
            y = Some(v);
            c = t;
        }
    }
    let mut st = stamp(y, m, d, tod)?;
    st.offset = offset;
    Some((st, c.0))
}

/// `02/Mar/2026:10:15:30 +0100`, as web servers write it, with an optional
/// fraction.
pub fn clf(s: &str) -> Option<(Stamp, &str)> {
    let mut c = Cur(s);
    let d = c.num(2, 2)? as u32;
    c.any(&['/'])?;
    let m = c.month()?;
    c.any(&['/'])?;
    let y = c.num(4, 4)?;
    c.any(&[':'])?;
    let tod = c.tod()?;
    let mut st = stamp(Some(y), m, d, tod)?;
    st.offset = c.zone();
    Some((st, c.0))
}

/// ISO or month first.
pub fn any(s: &str) -> Option<(Stamp, &str)> {
    iso(s).or_else(|| month_first(s))
}

/// `s`, when `AM` or `PM` follows its time, on 24 hours.
pub fn half_day(mut s: Stamp, rest: &str) -> Stamp {
    let mut words = rest.split_whitespace();
    let pm = match words.next() {
        Some(w) if w.eq_ignore_ascii_case("pm") => 12,
        Some(w) if w.eq_ignore_ascii_case("am") => 0,
        _ => return s,
    };
    let h = s.secs.rem_euclid(86_400) / 3600;
    if (1..=12).contains(&h) {
        s.secs += (h % 12 + pm - h) * 3600;
    }
    s.offset = s.offset.or_else(|| zone(words.next()?));
    s
}

/// `03/01/2024:12:00:00`: month first unless that is impossible or
/// `month` (from the syslog header) says otherwise.
pub fn slashed(s: &str, month: Option<u32>) -> Option<(Stamp, &str)> {
    let mut c = Cur(s);
    let a = c.num(2, 2)? as u32;
    c.any(&['/'])?;
    let b = c.num(2, 2)? as u32;
    c.any(&['/'])?;
    let y = c.num(4, 4)?;
    c.any(&[':', ' '])?;
    let tod = c.tod()?;
    let day_first = a > 12 || (b <= 12 && a != b && month == Some(b));
    let (m, d) = if day_first { (b, a) } else { (a, b) };
    let mut st = stamp(Some(y), m, d, tod)?;
    st.offset = c.zone();
    Some((st, c.0))
}

/// `3/25/2021 12:36:42 PM` or `25/03/2021 12:36:42`; the caller knows the
/// order.
pub fn short(s: &str, day_first: bool) -> Option<Stamp> {
    let mut c = Cur(s);
    let a = c.num(1, 2)? as u32;
    let sep = c.any(&['/', '.', '-'])?;
    let b = c.num(1, 2)? as u32;
    c.any(&[sep])?;
    let y = c.num(4, 4)?;
    c.any(&[',']);
    c.spaces();
    let (mut tod, nanos) = c.tod()?;
    // Newer versions of Windows put a narrow space before AM.
    match c.0.trim().to_ascii_uppercase().as_str() {
        "" => {}
        half @ ("AM" | "PM") => {
            let h = tod / 3600;
            if !(1..=12).contains(&h) {
                return None;
            }
            tod += (h % 12 - h) * 3600 + if half == "PM" { 12 * 3600 } else { 0 };
        }
        _ => return None,
    }
    let (m, d) = if day_first { (b, a) } else { (a, b) };
    stamp(Some(y), m, d, (tod, nanos))
}

/// Seconds, milliseconds, microseconds or nanoseconds since 1970, by their
/// number of digits, with an optional fraction. 18 digits are a Windows
/// FILETIME (100 ns since 1601): as nanoseconds they would all be in the
/// 1970s.
pub fn epoch(s: &str) -> Option<Stamp> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if !(9..=19).contains(&int.len())
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let v: i64 = int.parse().ok()?;
    let unit: i64 = match int.len() {
        9..=10 => 1,
        12..=13 => 1_000,
        15..=16 => 1_000_000,
        // To 2057, when it gets one more digit.
        18 => {
            let v = v - 116_444_736_000_000_000;
            return (v >= 0).then(|| Stamp {
                secs: v / 10_000_000,
                nanos: (v % 10_000_000) as u32 * 100,
                offset: Some(0),
                year: true,
            });
        }
        19 => 1_000_000_000,
        _ => return None,
    };
    let mut nanos = (v % unit) * (1_000_000_000 / unit);
    if unit == 1 && !frac.is_empty() {
        let f: String = frac.chars().chain("000000000".chars()).take(9).collect();
        nanos = f.parse().ok()?;
    }
    Some(Stamp {
        secs: v / unit,
        nanos: nanos as u32,
        offset: Some(0),
        year: true,
    })
}

/// The month of a time.
pub fn month_of(s: &Stamp) -> u32 {
    civil(s.secs.div_euclid(86_400)).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let t = |s: &str| any(s).unwrap().0;
        assert_eq!(
            t("2024-03-01T12:00:00.5+01:00").text(),
            "2024-03-01 11:00:00.5"
        );
        assert_eq!(t("2024/03/01 12:00:00").offset, None);
        assert_eq!(t("Mar  1 2024 12:00:00").text(), "2024-03-01 12:00:00");
        assert_eq!(t("Tue Aug 12 08:26:30 2025").text(), "2025-08-12 08:26:30");
        assert_eq!(
            t("2024 Aug 07 10:29:42 UTC").text(),
            t("Aug 07 2024 10:29:42 UTC").text()
        );
        // The host after the time is not a year.
        let (s, rest) = any("Mar  1 12:00:00 fw01 x").unwrap();
        assert!(!s.year && rest == " fw01 x");
        assert!(any("Feb 30 12:00:00").is_none());
        assert!(any("hello").is_none());
        assert!(any("é").is_none());
        assert_eq!(epoch("1709294400").unwrap().text(), "2024-03-01 12:00:00");
        assert_eq!(
            epoch("1709294400123456789").unwrap().text(),
            "2024-03-01 12:00:00.123456789"
        );
        assert_eq!(epoch("1709294400.5").unwrap().nanos, 500_000_000);
        assert_eq!(
            epoch("134168816000000000").unwrap().text(),
            "2026-03-01 23:33:20"
        );
        assert_eq!(epoch("100000000000000000"), None);
        // Ambiguous zone names stay unknown.
        assert_eq!(zone("IST"), None);
        assert_eq!(zone("-0600"), Some(-21_600));
    }

    #[test]
    fn slashed_dates() {
        let t = |s: &str, m| slashed(s, m).unwrap().0.text();
        assert_eq!(
            t("10/06/2024:14:03:23 GMT", Some(10)),
            "2024-10-06 14:03:23"
        );
        assert_eq!(t("10/06/2024:14:03:23 GMT", Some(6)), "2024-06-10 14:03:23");
        assert_eq!(t("28/01/2026:14:14:14", None), "2026-01-28 14:14:14");
    }

    #[test]
    fn short_dates() {
        let t = |s: &str, day| short(s, day).map(|t| t.text());
        let is = |s: &str| Some(s.to_string());
        assert_eq!(t("3/2/2026 12:05:06 PM", false), is("2026-03-02 12:05:06"));
        assert_eq!(
            t("3/2/2026 12:05:06\u{202f}AM", false),
            is("2026-03-02 00:05:06")
        );
        assert_eq!(t("02/03/2026 15:05:06", true), is("2026-03-02 15:05:06"));
        for s in [
            "3/25/2026 13:05:06 PM",
            "3/2/26 1:05:06",
            "3/2/2026 1:05:06 x",
        ] {
            assert_eq!(t(s, false), None, "{s}");
        }
        assert_eq!(t("3/25/2026 1:05:06 PM", true), None);
    }

    #[test]
    fn missing_year() {
        // Written 2024-03-02: December is last year's.
        let latest = days(2024, 3, 2) * 86_400;
        let y = |s: &str| any(s).unwrap().0.with_year(latest).text();
        assert_eq!(y("Mar  1 12:00:00"), "2024-03-01 12:00:00");
        assert_eq!(y("Dec 31 12:00:00"), "2023-12-31 12:00:00");
        assert_eq!(y("Feb 29 12:00:00"), "2024-02-29 12:00:00");
        let latest = days(2023, 6, 1) * 86_400;
        let f = any("Feb 29 12:00:00").unwrap().0.with_year(latest);
        assert_eq!(f.text(), "2020-02-29 12:00:00");
    }

    #[test]
    fn calendar_round_trip() {
        for z in (-200_000..200_000).step_by(37) {
            let (y, m, d) = civil(z);
            assert_eq!(days(y, m, d), z);
        }
    }
}
