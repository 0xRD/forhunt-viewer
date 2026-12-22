//! Opening logs in JSON (D-128): `fhv-jsonlog` finds and reads the records,
//! which go to a CSV in the cache that opens as a normal tab. Microsoft
//! 365, Entra ID and CloudTrail get common columns; any other JSON one
//! column per field. Every record is a row, also a damaged one.

use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fhv_jsonlog::cloud::{self, C, Event};
use fhv_jsonlog::split::{Shape, Splitter};
use fhv_jsonlog::table::{Columns, MAX, Names};
use fhv_jsonlog::{Dates, Kind, record, sniff, split, value};
use fhv_netlog::time::Stamp;
use rayon::prelude::*;

use crate::convert::{Converted, Job, Reader};
use crate::netlog::{Counted, cell, decode, mtime, text_of};

/// Part of the cache key: raise it when the reading or the columns change.
const VERSION: &str = "2";

/// Bytes read at once, and the most one record may have.
const BLOCK: usize = 8 << 20;
const RECORD_MAX: usize = 256 << 20;

/// How much of a file tells what it is; the second when its first record
/// is longer than that.
const HEADS: [usize; 2] = [256 << 10, 16 << 20];

/// What a file is, if it is JSON or a Microsoft 365 audit export.
pub fn kind(path: &Path) -> Option<Kind> {
    if !may_be(path) {
        return None;
    }
    let mut found = None;
    for size in HEADS {
        let head = start(path, size);
        let whole = head.len() < size;
        found = sniff(&head, whole);
        let sure = found.as_ref().is_none_or(|k| k.sure && (k.cloud || k.log));
        if whole || sure {
            break;
        }
    }
    found
}

/// The first `size` bytes of a file.
fn start(path: &Path, size: usize) -> Vec<u8> {
    let mut head = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        // An error after some bytes (a truncated .gz) still leaves a start.
        let _ = text_of(BufReader::with_capacity(size.min(1 << 16), f), path)
            .take(size as u64)
            .read_to_end(&mut head);
    }
    head
}

/// A cheap look first: folders of evidence hold thousands of other files.
fn may_be(path: &Path) -> bool {
    let head = start(path, 4096);
    let text = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&head);
    matches!(text.trim_ascii_start().first(), Some(b'{' | b'['))
        || text
            .windows(9)
            .any(|w| w.eq_ignore_ascii_case(b"AuditData"))
}

/// The logs inside folders, sorted by path: the cloud ones, and those of
/// other JSON files that have records with a time.
pub fn find(dirs: &[PathBuf], cancel: &AtomicBool) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut logs: Vec<(PathBuf, bool)> = crate::netlog::files(dirs)
        .into_par_iter()
        .filter(|_| !cancel.load(Ordering::Relaxed))
        .filter_map(|p| {
            let k = kind(&p)?;
            (k.cloud || k.log).then_some((p, k.cloud))
        })
        .collect();
    logs.sort();
    let (cloud, json): (Vec<_>, Vec<_>) = logs.into_iter().partition(|(_, cloud)| *cloud);
    let paths = |v: Vec<(PathBuf, bool)>| v.into_iter().map(|(p, _)| p).collect();
    (paths(cloud), paths(json))
}

/// What the conversion learned, kept with the CSV for the next opening.
#[derive(Default)]
struct Stats {
    rows: u64,
    unread: u64,
    unknown: u64,
    no_zone: u64,
    no_time: u64,
    /// Their time is not from the field most records have it in.
    other_time: u64,
    /// Rows of a CSV with more cells than its header.
    long: u64,
    products: HashMap<&'static str, u64>,
}

impl Stats {
    fn add(&mut self, o: Stats) {
        self.rows += o.rows;
        self.unread += o.unread;
        self.unknown += o.unknown;
        self.no_zone += o.no_zone;
        self.no_time += o.no_time;
        self.other_time += o.other_time;
        self.long += o.long;
        for (p, n) in o.products {
            *self.products.entry(p).or_default() += n;
        }
    }

    fn time(&mut self, out: &mut Vec<u8>, stamp: Option<Stamp>) -> &'static str {
        let Some(s) = stamp else {
            self.no_time += 1;
            return "";
        };
        cell(out, &s.text());
        if s.offset.is_some() {
            return "";
        }
        self.no_zone += 1;
        "no time zone"
    }

    fn warnings(&self) -> Vec<String> {
        let all = self.rows;
        let mut out = Vec::new();
        if self.unread > 0 {
            out.push(format!(
                "{} of {all} records are damaged or empty JSON: they are kept, in the Raw column",
                self.unread
            ));
        }
        if self.unknown > 0 {
            out.push(format!(
                "{} of {all} records are of no known cloud service: they are kept, with an empty \
                 Product and their fields in Fields",
                self.unknown
            ));
        }
        if self.no_zone > 0 {
            out.push(format!(
                "{} of {all} records give no time zone: their time is as written, maybe not UTC \
                 (TimeNote column)",
                self.no_zone
            ));
        }
        if self.no_time > 0 {
            out.push(format!("{} of {all} records have no time", self.no_time));
        }
        if self.other_time > 0 {
            out.push(format!(
                "{} of {all} records have their time from another field than the others \
                 (TimeNote column)",
                self.other_time
            ));
        }
        if self.long > 0 {
            out.push(format!(
                "{} of {all} rows have more cells than the header: a quote or a separator is \
                 where it should not be, check them in the original file",
                self.long
            ));
        }
        out
    }
}

pub fn run(
    inputs: &[PathBuf],
    cloud: bool,
    dir: &Path,
    label: &str,
    (done, total, cancel): Job,
) -> Result<Converted, String> {
    let reader = if cloud { Reader::Cloud } else { Reader::Json };
    let mut h = blake3::Hasher::new();
    h.update(VERSION.as_bytes());
    h.update(&[u8::from(cloud)]);
    let mut bytes = 0;
    for p in inputs {
        let m = std::fs::metadata(p).map_err(|e| at(p, e))?;
        bytes += m.len();
        // The same relative path names other files in another folder.
        let full = std::path::absolute(p).unwrap_or_else(|_| p.clone());
        h.update(full.as_os_str().as_encoded_bytes());
        h.update(&[0]);
        h.update(&m.len().to_le_bytes());
        h.update(&mtime(&m).as_nanos().to_le_bytes());
        // Both can be those of an older version put back.
        h.update(&crate::netlog::content(p)?);
    }
    let key = h.finalize().to_hex();
    let out_dir = dir.join(&key.as_str()[..16]);
    let csv = out_dir.join(format!("{}.csv", crate::convert::file_safe(label)));
    // First line: the summary; then one warning per line.
    let notes = out_dir.join("notes.txt");
    if csv.is_file()
        && let Ok(kept) = std::fs::read_to_string(&notes)
    {
        let mut kept = kept.lines().map(String::from);
        return Ok(Converted {
            reader,
            csv,
            events: 0,
            summary: kept.next().unwrap_or_default(),
            warnings: kept.collect(),
            cached: true,
        });
    }
    std::fs::create_dir_all(&out_dir).map_err(|e| at(&out_dir, e))?;
    done.store(0, Ordering::Relaxed);
    // The columns of other JSON are known only after reading all of it.
    let passes = if cloud { 1 } else { 2 };
    total.store((bytes * passes).max(1), Ordering::Relaxed);
    let tmp = crate::convert::partial(&out_dir);
    let written = if cloud {
        write_cloud(inputs, &tmp, done, cancel)
    } else {
        write_table(inputs, &tmp, done, cancel)
    };
    let (events, summary, warnings) = match written {
        Ok(w) => w,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_dir(&out_dir);
            return Err(e);
        }
    };
    let kept = std::iter::once(&summary).chain(&warnings);
    let kept = kept
        .map(|l| l.replace(['\r', '\n'], " "))
        .collect::<Vec<_>>();
    std::fs::write(&notes, kept.join("\n")).map_err(|e| at(&notes, e))?;
    if csv.is_file() {
        // Another conversion of the same files finished first.
        let _ = std::fs::remove_file(&tmp);
    } else {
        std::fs::rename(&tmp, &csv).map_err(|e| at(&csv, e))?;
    }
    Ok(Converted {
        reader,
        csv,
        events,
        summary,
        warnings,
        cached: false,
    })
}

fn at(p: &Path, e: std::io::Error) -> String {
    format!("{}: {e}", p.display())
}

/// Events, summary, warnings.
type Written = (u64, String, Vec<String>);

/// A record and the line it starts on.
type Found<'a> = (&'a [u8], u64);

/// Reads a file block by block and hands over the records of each; what
/// went wrong is added to `warnings`.
fn records(
    p: &Path,
    shape: &Shape,
    done: &AtomicU64,
    cancel: &AtomicBool,
    warnings: &mut Vec<String>,
    mut each: impl FnMut(&[Found]) -> Result<(), String>,
) -> Result<(), String> {
    let f = std::fs::File::open(p).map_err(|e| at(p, e))?;
    let mut r = text_of(BufReader::with_capacity(1 << 20, Counted(f, done)), p);
    let mut s = Splitter::new(shape.clone());
    let (mut buf, mut line, mut end) = (Vec::new(), 1, false);
    let mut damaged = false;
    while !end {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let had = buf.len();
        if let Err(e) = r.by_ref().take(BLOCK as u64).read_to_end(&mut buf) {
            // A damaged end (a cut .gz): what came before is good.
            warnings.push(format!("{}: {e}, read up to there", p.display()));
            (end, damaged) = (true, true);
        }
        end |= buf.len() == had;
        let mut found = Vec::new();
        let mut counted = 0;
        while let Some(r) = s.next(&buf, end) {
            line += breaks(&buf[counted..r.start]);
            counted = r.start;
            found.push((r, line));
        }
        let slices: Vec<Found> = found.iter().map(|(r, l)| (&buf[r.clone()], *l)).collect();
        each(&slices)?;
        let used = s.used();
        line += breaks(&buf[counted..used.max(counted)]);
        buf.drain(..used);
        if buf.len() > RECORD_MAX {
            return Err(format!(
                "{}: a record of more than {} MB at line {line}. File > Open as > Plain text \
                 opens the file as it is",
                p.display(),
                RECORD_MAX >> 20
            ));
        }
    }
    let beside = s.beside();
    if !beside.is_empty() {
        warnings.push(format!(
            "{}: the records are those of a list; what stands beside it in the file is not \
             shown: {}",
            p.display(),
            beside.join(", ")
        ));
    }
    if !damaged && !s.closed() {
        warnings.push(format!(
            "{}: the file stops before its end, or a record is damaged: what follows it is in \
             the last row",
            p.display()
        ));
    }
    Ok(())
}

fn breaks(b: &[u8]) -> u64 {
    b.iter().filter(|c| **c == b'\n').count() as u64
}

/// The shape of each file; one not recognised was opened on request.
fn shapes(inputs: &[PathBuf]) -> Vec<Shape> {
    inputs
        .par_iter()
        .map(|p| kind(p).map_or(Shape::Lines, |k| k.shape))
        .collect()
}

fn create(out: &Path, head: &[&str]) -> Result<BufWriter<std::fs::File>, String> {
    let f = std::fs::File::create(out).map_err(|e| at(out, e))?;
    let mut w = BufWriter::with_capacity(1 << 20, f);
    let mut line = Vec::new();
    for (i, h) in head.iter().enumerate() {
        if i > 0 {
            line.push(b',');
        }
        cell(&mut line, h);
    }
    line.push(b'\n');
    w.write_all(&line).map_err(|e| at(out, e))?;
    Ok(w)
}

/// Writes the rows of some records, in order and on every core.
fn rows(
    w: &mut impl Write,
    out: &Path,
    found: &[Found],
    stats: &mut Stats,
    row: impl Fn(&mut Vec<u8>, &str, u64, &mut Stats) + Sync,
) -> Result<(), String> {
    let parts: Vec<(Vec<u8>, Stats)> = found
        .par_chunks(1024)
        .map(|part| {
            let (mut out, mut stats) = (Vec::new(), Stats::default());
            for (b, line) in part {
                stats.rows += 1;
                row(&mut out, &decode(b), *line, &mut stats);
            }
            (out, stats)
        })
        .collect();
    for (b, s) in parts {
        w.write_all(&b).map_err(|e| at(out, e))?;
        stats.add(s);
    }
    Ok(())
}

/// The columns every row ends with. A `damaged` record is given as it is:
/// where its strings end is not known.
fn tail(
    out: &mut Vec<u8>,
    (fields, note): (&str, &str),
    (file, line): (&str, u64),
    raw: &str,
    damaged: bool,
) {
    cell(out, fields);
    out.push(b',');
    cell(out, note);
    out.push(b',');
    cell(out, file);
    let _ = write!(out, ",{line},");
    if damaged {
        cell(out, raw);
    } else {
        cell(out, &value::one_line(raw));
    }
    out.push(b'\n');
}

fn write_cloud(
    inputs: &[PathBuf],
    out: &Path,
    done: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<Written, String> {
    let mut head = vec!["TimeCreated", "Product"];
    head.extend(C::NAMES);
    head.extend(["Fields", "TimeNote", "File", "Line", "Raw"]);
    let mut w = create(out, &head)?;
    let (mut stats, mut warnings) = (Stats::default(), Vec::new());
    for (p, shape) in inputs.iter().zip(&shapes(inputs)) {
        let file = p.display().to_string();
        let export = Export::new(p, shape);
        records(p, shape, done, cancel, &mut warnings, |found| {
            rows(&mut w, out, found, &mut stats, |out, text, line, stats| {
                cloud_row(out, export.as_ref(), text, (&file, line), stats)
            })
        })?;
    }
    w.flush().map_err(|e| at(out, e))?;
    let mut products: Vec<_> = stats.products.iter().collect();
    products.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let products: Vec<String> = products.iter().map(|(p, n)| format!("{p} ({n})")).collect();
    warnings.extend(stats.warnings());
    Ok((stats.rows, products.join(", "), warnings))
}

fn cloud_row(
    out: &mut Vec<u8>,
    export: Option<&Export>,
    text: &str,
    at: (&str, u64),
    stats: &mut Stats,
) {
    let cells = export.map(|e| e.cells(text));
    let own = cells.as_ref().zip(export).and_then(|(c, e)| c.get(e.audit));
    // Without its record a row is shown whole.
    let raw = own.filter(|c| !c.trim().is_empty()).map_or(text, |c| c);
    let v = value::parse(record(raw));
    let e = v.as_ref().and_then(cloud::event);
    if v.is_none() {
        stats.unread += 1;
    } else if e.is_none() {
        stats.unknown += 1;
    }
    let mut stamp = e.as_ref().and_then(|e| e.stamp);
    // Excel cuts long cells: the other columns still say the most.
    let said = export.zip(cells.as_ref()).filter(|_| v.is_none());
    if let Some((x, cells)) = said {
        stamp = x.time(cells);
    }
    let mut fields = String::new();
    match (&e, &v) {
        (Some(e), _) => fields.clone_from(&e.fields),
        (None, Some(v)) => {
            let mut names = Names::default();
            names.add(v);
            stamp = names.columns().row(v).stamp;
            fields = v.json();
        }
        _ => {}
    }
    if let (Some(x), Some(cells)) = (export, &cells) {
        stats.long += u64::from(cells.len() > x.names.len());
        if let Some(more) = fhv_jsonlog::beside(&x.names, cells, v.as_ref()) {
            // One JSON object in the cell.
            fields = match fields.strip_suffix('}') {
                Some(f) if f.len() > 1 => format!("{f},\"(other columns)\":{more}}}"),
                _ => format!("{{\"(other columns)\":{more}}}"),
            };
        }
    }
    let note = stats.time(out, stamp);
    out.push(b',');
    if let Some(Event { source, .. }) = &e {
        cell(out, source.name());
        *stats.products.entry(source.name()).or_default() += 1;
    }
    for c in C::ALL {
        out.push(b',');
        match (&e, &said) {
            (Some(e), _) => cell(out, e.get(*c)),
            (None, Some((x, cells))) if *c == C::User => cell(out, x.get(cells, x.user)),
            (None, Some((x, cells))) if *c == C::Action => cell(out, x.get(cells, x.action)),
            _ => {}
        }
    }
    out.push(b',');
    tail(out, (&fields, note), at, raw, v.is_none());
}

/// The other columns of an audit export.
struct Export {
    sep: u8,
    names: Vec<String>,
    audit: usize,
    date: Option<usize>,
    user: Option<usize>,
    action: Option<usize>,
    order: Option<Dates>,
}

impl Export {
    fn new(p: &Path, shape: &Shape) -> Option<Export> {
        let Shape::Csv(sep, names) = shape else {
            return None;
        };
        let of = |wanted: [&str; 2]| {
            let is = |n: &String| wanted.iter().any(|w| n.trim().eq_ignore_ascii_case(w));
            names.iter().position(is)
        };
        let date = of(["CreationDate", "CreationTime"]);
        Some(Export {
            sep: *sep,
            audit: names.iter().position(|n| split::is_audit(n))?,
            date,
            user: of(["UserIds", "UserId"]),
            action: of(["Operations", "Operation"]),
            order: date.and_then(|d| fhv_jsonlog::dates(shape, &start(p, HEADS[1]), d)),
            names: names.clone(),
        })
    }

    fn cells(&self, text: &str) -> Vec<String> {
        split::cells(text, self.sep)
    }

    fn get<'a>(&self, cells: &'a [String], i: Option<usize>) -> &'a str {
        i.and_then(|i| cells.get(i)).map_or("", |c| c.trim())
    }

    fn time(&self, cells: &[String]) -> Option<Stamp> {
        let t = self.get(cells, self.date);
        fhv_jsonlog::when(t).or_else(|| fhv_jsonlog::short(t, self.order?))
    }
}

/// Column names of ours: a field with the same name is shown as `(log)`.
const OURS: &[&str] = &["TimeCreated", "Fields", "TimeNote", "File", "Line", "Raw"];

fn write_table(
    inputs: &[PathBuf],
    out: &Path,
    done: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<Written, String> {
    let mut warnings = Vec::new();
    let shapes = shapes(inputs);
    let mut names = Names::default();
    for (p, shape) in inputs.iter().zip(&shapes) {
        // The second reading says the same again.
        records(p, shape, done, cancel, &mut Vec::new(), |found| {
            let parts: Vec<Names> = found
                .par_chunks(1024)
                .map(|part| {
                    let mut names = Names::default();
                    for (b, _) in part {
                        if let Some(v) = value::parse(record(&decode(b))) {
                            names.add(&v);
                        }
                    }
                    names
                })
                .collect();
            for n in parts {
                names.merge(n);
            }
            Ok(())
        })?;
    }
    let columns = names.columns();
    let taken = |n: &str| OURS.iter().any(|o| o.eq_ignore_ascii_case(n));
    let mut shown: Vec<String> = columns.names.clone();
    for i in 0..shown.len() {
        if taken(&shown[i]) {
            let mut n = format!("{} (log)", shown[i]);
            while shown.contains(&n) {
                n.push('\'');
            }
            shown[i] = n;
        }
    }
    let mut head = vec!["TimeCreated"];
    head.extend(shown.iter().map(|n| &**n));
    head.extend(&OURS[1..]);
    let mut w = create(out, &head)?;
    let mut stats = Stats::default();
    for (p, shape) in inputs.iter().zip(&shapes) {
        let file = p.display().to_string();
        records(p, shape, done, cancel, &mut warnings, |found| {
            rows(&mut w, out, found, &mut stats, |out, text, line, stats| {
                table_row(out, &columns, text, (&file, line), stats)
            })
        })?;
    }
    w.flush().map_err(|e| at(out, e))?;
    let more_than = if columns.full { "more than " } else { "" };
    if columns.more > 0 {
        warnings.push(format!(
            "{more_than}{} rarer fields have no column of their own (the {MAX} most common do): they are in \
             the Fields column",
            columns.more
        ));
    }
    warnings.extend(stats.warnings());
    let mut summary = format!(
        "{}, {more_than}{} fields",
        shapes[0].name(),
        shown.len() + columns.more
    );
    if let Some(t) = columns.time() {
        summary.push_str(&format!(", time from \"{t}\""));
    }
    Ok((stats.rows, summary, warnings))
}

fn table_row(out: &mut Vec<u8>, columns: &Columns, raw: &str, at: (&str, u64), stats: &mut Stats) {
    let row = value::parse(record(raw)).map(|v| columns.row(&v));
    stats.unread += u64::from(row.is_none());
    let mut note = stats
        .time(out, row.as_ref().and_then(|r| r.stamp))
        .to_string();
    if let Some(other) = row.as_ref().and_then(|r| r.other.as_deref()) {
        stats.other_time += 1;
        let sep = if note.is_empty() { "" } else { "; " };
        note.push_str(&format!("{sep}time from \"{other}\""));
    }
    for i in 0..columns.names.len() {
        out.push(b',');
        if let Some(r) = &row {
            cell(out, &r.cells[i]);
        }
    }
    out.push(b',');
    let fields = row.as_ref().map_or("", |r| &r.fields);
    tail(out, (fields, &note), at, raw, row.is_none());
}

#[cfg(test)]
mod tests;
