//! Logs in JSON: any file as a table with its own members as columns, and
//! Microsoft 365, Entra ID and AWS CloudTrail records as one timeline with
//! common columns.
//!
//! - [`sniff`] tells what a file is from its start.
//! - [`split::Splitter`] gives its records, piece by piece.
//! - [`cloud::event`] reads a cloud record, [`table::Names`] and
//!   [`table::Columns`] any other.

pub mod cloud;
pub mod split;
pub mod table;
pub mod value;

use fhv_netlog::time::{self, Stamp};
use split::{Shape, Splitter};
use value::Value;

/// What a file is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kind {
    pub shape: Shape,
    /// Half of its first records or more are of a cloud service we know.
    pub cloud: bool,
    /// Several records, most with a time: a log, not a configuration.
    pub log: bool,
    /// False if its first record is longer than what was looked at, and
    /// more of it could change the answer.
    pub sure: bool,
}

/// Records looked at to tell what a file is.
const FIRST: usize = 50;

/// `head` is the start of the file, `whole` says it is all of it.
pub fn sniff(head: &[u8], whole: bool) -> Option<Kind> {
    let (shape, sure) = split::shape(head, whole)?;
    let (mut n, mut read, mut cloud, mut timed) = (0, 0, 0, 0);
    let mut s = Splitter::new(shape.clone());
    while n < FIRST
        && let Some(r) = s.next(head, whole)
    {
        n += 1;
        let text = String::from_utf8_lossy(&head[r]);
        let text = audit(&shape, &text);
        let Some(v) = value::parse(record(&text)) else {
            continue;
        };
        read += 1;
        cloud += usize::from(cloud::inner(&v).is_some());
        let mut names = table::Names::default();
        names.add(&v);
        timed += usize::from(names.columns().time().is_some());
    }
    // Brackets around something else, or no audit export.
    if (n > 0 && read == 0) || (matches!(shape, Shape::Csv(..)) && cloud == 0) {
        return None;
    }
    Some(Kind {
        // An audit export is one, however many of its cells were cut.
        cloud: cloud > 0 && (cloud * 2 >= n || matches!(shape, Shape::Csv(..))),
        log: n > 1 && timed * 2 >= n,
        shape,
        sure,
    })
}

/// The record of a row of an audit export, or the text as it is.
pub fn audit<'a>(shape: &Shape, text: &'a str) -> std::borrow::Cow<'a, str> {
    if let Shape::Csv(sep, names) = shape
        && let Some(i) = names.iter().position(|n| split::is_audit(n))
    {
        let mut cells = split::cells(text, *sep);
        // Without its record a row is shown whole.
        if cells.get(i).is_some_and(|c| !c.trim().is_empty()) {
            return cells.swap_remove(i).into();
        }
    }
    text.into()
}

/// The columns of a row of an audit export that say more than its record
/// `v`, as a JSON object; all of them if the record could not be read.
pub fn beside(names: &[String], cells: &[String], v: Option<&Value>) -> Option<String> {
    let known = |name: &str, cell: &str| {
        let Some(v) = v else { return false };
        let of = |n: &str| {
            v.get(n)
                .is_some_and(|x| x.text().trim().eq_ignore_ascii_case(cell))
        };
        match &*name.to_ascii_lowercase() {
            // Written in another way in the record.
            "creationdate" | "creationtime" | "recordtype" => true,
            "userids" | "userid" => of("UserId"),
            "operations" | "operation" => of("Operation"),
            "identity" | "recordid" => of("Id"),
            _ => false,
        }
    };
    let mut out: value::Members = Vec::new();
    for (i, c) in cells.iter().enumerate() {
        let name = names.get(i).map_or("", |n| n.trim());
        let cell = c.trim();
        if cell.is_empty() || (split::is_audit(name) && v.is_some()) || known(name, cell) {
            continue;
        }
        let name = match name {
            "" => format!("column {}", i + 1).into(),
            n => n.into(),
        };
        out.push((name, Value::Str(cell.into())));
    }
    (!out.is_empty()).then(|| Value::Obj(out).json())
}

/// How an audit export writes the dates of its own columns: `3/4/2021
/// 5:06:07 PM` is April or March depending on who exported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dates {
    MonthFirst,
    DayFirst,
}

/// The order of the dates in the column `date`, from rows that also have
/// the same time in their record, in UTC. `None` if they do not tell or do
/// not agree.
pub fn dates(shape: &Shape, head: &[u8], date: usize) -> Option<Dates> {
    let Shape::Csv(sep, names) = shape else {
        return None;
    };
    let audit = names.iter().position(|n| split::is_audit(n))?;
    let mut s = Splitter::new(shape.clone());
    let (mut found, mut n) = (None, 0);
    while let Some(r) = s.next(head, false) {
        n += 1;
        if found.is_some() && n > 1000 {
            break;
        }
        let cells = split::cells(&String::from_utf8_lossy(&head[r]), *sep);
        let (Some(d), Some(a)) = (cells.get(date), cells.get(audit)) else {
            continue;
        };
        if when(d).is_some() {
            return None;
        }
        let Some(at) = value::parse(a).and_then(|v| when(v.get("CreationTime")?.text())) else {
            continue;
        };
        let is = |o| short(d, o).is_some_and(|t| t.secs == at.utc());
        let order = match (is(Dates::MonthFirst), is(Dates::DayFirst)) {
            (true, false) => Dates::MonthFirst,
            (false, true) => Dates::DayFirst,
            // The third of March, or not a date like that.
            (true, true) => continue,
            (false, false) if short(d, Dates::MonthFirst).is_none() => continue,
            (false, false) => return None,
        };
        if found.is_some_and(|f| f != order) {
            return None;
        }
        found = Some(order);
    }
    found
}

/// `3/25/2021 12:36:42 PM` or `25/03/2021 12:36:42`, as UTC.
pub fn short(s: &str, order: Dates) -> Option<Stamp> {
    let mut t = time::short(s.trim(), order == Dates::DayFirst)?;
    t.offset = Some(0);
    Some(t)
}

/// A line without the comma some exports leave at its end.
pub fn record(text: &str) -> &str {
    let t = text.trim_start_matches('\u{feff}').trim();
    t.strip_suffix(',').unwrap_or(t)
}

/// A time as logs in JSON write it: ISO 8601, seconds or milliseconds since
/// 1970, or `/Date(1700000000000)/` (Windows PowerShell). `07/10/2023` is
/// not read: it is October in one country and July in another.
pub fn when(s: &str) -> Option<Stamp> {
    let s = s.trim();
    let first = s.as_bytes().first()?;
    if let Some(ms) = s.strip_prefix("/Date(") {
        let digits = ms.split(|c: char| !c.is_ascii_digit()).next()?;
        return time::epoch(digits);
    }
    if !first.is_ascii_alphanumeric() || s.len() > 40 {
        return None;
    }
    if let Some(t) = time::epoch(s) {
        return Some(t);
    }
    let (t, rest) = time::any(s)?;
    (rest.trim().is_empty() && t.year).then_some(t)
}

/// One line of the "supported logs" lists (README, start page).
pub struct Supported {
    pub vendor: &'static str,
    pub logs: &'static str,
    /// The exports read.
    pub formats: &'static str,
}

pub const SUPPORTED: &[Supported] = &[
    Supported {
        vendor: "Microsoft 365",
        logs: "Unified Audit Log",
        formats: "Purview and PowerShell CSV (AuditData), Management Activity API and other JSON",
    },
    Supported {
        vendor: "Microsoft Entra ID",
        logs: "sign-in and audit logs",
        formats: "JSON of the portal, Microsoft Graph, Azure Monitor and Log Analytics",
    },
    Supported {
        vendor: "AWS",
        logs: "CloudTrail",
        formats: "S3 files (.json.gz), lookup-events, JSON Lines",
    },
    Supported {
        vendor: "Any other",
        logs: "JSON and JSON Lines",
        formats: "one column per field: Suricata eve.json, Zeek, Elasticsearch, Splunk and EDR exports",
    },
];

#[cfg(test)]
mod tests;
