//! Any JSON as a table: the members of the records are the columns, those
//! of a member in a member as `a.b`.

use std::borrow::Cow;
use std::collections::HashMap;

use fhv_netlog::time::Stamp;

use crate::value::{Members, Value};

/// Members with a time, best first, by the last part of their name.
const TIMES: &[&str] = &[
    "@timestamp",
    "timecreated",
    "timestamp",
    "eventtime",
    "event_time",
    "creationtime",
    "createddatetime",
    "activitydatetime",
    "timegenerated",
    "time",
    "ts",
    "_time",
    "datetime",
    "date",
    "event_simplename_time",
    "contexttimestamp",
    "eventcreationtime",
    "created",
    "created_at",
    "createdat",
    "starttime",
    "start_time",
    "start",
    "published",
    "lastmodified",
    "t",
    "msg_time",
    "logtime",
    "log_time",
    "utctime",
    "systemtime",
];

/// How good a name is for the time of the record; lower is better.
fn rank(name: &str) -> Option<usize> {
    let depth = name.matches('.').count();
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    let i = TIMES.iter().position(|t| *t == last)?;
    // At the top before inside.
    Some(depth * TIMES.len() + i)
}

/// The members of a record, by their path. What Elasticsearch
/// (`_source`) and Splunk (`result`) put around it is taken off the names.
pub fn flat<'x>(v: &'x Value<'_>) -> Vec<(Cow<'x, str>, Cow<'x, str>)> {
    let mut out = Vec::new();
    let Value::Obj(m) = v else {
        out.push(("value".into(), v.cell()));
        return out;
    };
    let around = m.iter().find(|(k, v)| {
        matches!(v, Value::Obj(_))
            && ((k == "_source" && m.iter().any(|(k, _)| k == "_index"))
                || (k == "result" && m.iter().any(|(k, _)| k == "preview")))
    });
    if let Some((name, Value::Obj(inner))) = around {
        members(inner, "", &mut out);
        let beside = m.iter().filter(|(k, _)| k != name);
        for (k, v) in beside {
            member(k.as_ref().into(), v, &mut out);
        }
    } else {
        members(m, "", &mut out);
    }
    out
}

fn members<'x>(m: &'x Members, path: &str, out: &mut Vec<(Cow<'x, str>, Cow<'x, str>)>) {
    for (k, v) in m {
        let name: Cow<str> = if path.is_empty() {
            k.as_ref().into()
        } else {
            format!("{path}.{k}").into()
        };
        member(name, v, out);
    }
}

fn member<'x>(name: Cow<'x, str>, v: &'x Value, out: &mut Vec<(Cow<'x, str>, Cow<'x, str>)>) {
    match v {
        Value::Obj(m) if !m.is_empty() => members(m, &name, out),
        _ => out.push((name, v.cell())),
    }
}

/// Columns shown; the rarer members of a file with more go to `Fields`.
pub const MAX: usize = 250;
/// Names counted: a file with keys that are data (ids) has no end of them.
const NAMES: usize = 100_000;
/// Names of times tried on each record.
const TRIED: usize = 20;

/// What the columns are, learned from every record.
#[derive(Default)]
pub struct Names {
    /// Name to number of records with a value, of times, and its place.
    seen: HashMap<String, (u64, u64, u64)>,
    records: u64,
    /// There are more names than are counted.
    full: bool,
}

impl Names {
    pub fn add(&mut self, v: &Value) {
        self.records += 1;
        for (k, v) in flat(v) {
            if v.trim().is_empty() {
                continue;
            }
            let time = u64::from(rank(&k).is_some() && crate::when(&v).is_some());
            if let Some(c) = self.seen.get_mut(&*k) {
                c.0 += 1;
                c.1 += time;
            } else if self.seen.len() < NAMES {
                let place = self.seen.len() as u64;
                self.seen.insert(k.into_owned(), (1, time, place));
            } else {
                self.full = true;
            }
        }
    }

    /// Adds what a later part of the file has.
    pub fn merge(&mut self, o: Names) {
        self.records += o.records;
        self.full |= o.full;
        let mut new: Vec<_> = o.seen.into_iter().collect();
        new.sort_by_key(|(_, c)| c.2);
        for (k, (n, t, _)) in new {
            let place = self.seen.len() as u64;
            if let Some(c) = self.seen.get_mut(&k) {
                c.0 += n;
                c.1 += t;
            } else if self.seen.len() < NAMES {
                self.seen.insert(k, (n, t, place));
            } else {
                self.full = true;
            }
        }
    }

    pub fn columns(self) -> Columns {
        let mut times: Vec<(String, u64)> = self
            .seen
            .iter()
            .filter(|(_, c)| c.1 > 0)
            .map(|(k, c)| (k.clone(), c.1))
            .collect();
        // The best name, unless few records have it: one record without its
        // `timestamp` does not move all the others to `created`.
        let most = times.iter().map(|(_, n)| *n).max().unwrap_or(0);
        times.sort_by_key(|(k, n)| (*n * 2 < most, rank(k), std::cmp::Reverse(*n)));
        times.truncate(TRIED);
        let mut all: Vec<_> = self.seen.into_iter().collect();
        let total = all.len();
        all.sort_by_key(|(_, c)| (std::cmp::Reverse(c.0), c.2));
        all.truncate(MAX);
        all.sort_by_key(|(_, c)| c.2);
        let names: Vec<String> = all.into_iter().map(|(k, _)| k).collect();
        Columns {
            index: names.iter().cloned().zip(0..).collect(),
            names,
            times: times.into_iter().map(|(k, _)| k).collect(),
            more: total.saturating_sub(MAX),
            full: self.full,
        }
    }
}

pub struct Columns {
    pub names: Vec<String>,
    index: HashMap<String, usize>,
    /// Where the time of a record is, best first.
    times: Vec<String>,
    /// Members without a column.
    pub more: usize,
    /// There are more than that: they were not all counted.
    pub full: bool,
}

pub struct Row {
    pub stamp: Option<Stamp>,
    /// The member the time is from, if not [`Columns::time`].
    pub other: Option<String>,
    pub cells: Vec<String>,
    /// Members without a column, as JSON.
    pub fields: String,
}

impl Columns {
    /// Where most records have their time.
    pub fn time(&self) -> Option<&str> {
        self.times.first().map(|t| &**t)
    }

    pub fn row(&self, v: &Value) -> Row {
        let mut cells = vec![String::new(); self.names.len()];
        let mut more: Members = Vec::new();
        let flat = flat(v);
        for (k, v) in &flat {
            if v.trim().is_empty() {
                continue;
            }
            match self.index.get(&**k) {
                Some(i) if cells[*i].is_empty() => cells[*i].push_str(v),
                // Without a column, or given twice.
                _ => more.push((k.clone(), Value::Str(v.clone()))),
            }
        }
        let time = self.times.iter().enumerate().find_map(|(i, t)| {
            let (_, v) = flat.iter().find(|(k, _)| k == t)?;
            Some((i, t, crate::when(v)?))
        });
        Row {
            stamp: time.map(|(_, _, s)| s),
            other: time.filter(|(i, ..)| *i > 0).map(|(_, t, _)| t.clone()),
            cells,
            fields: if more.is_empty() {
                String::new()
            } else {
                Value::Obj(more).json()
            },
        }
    }
}
