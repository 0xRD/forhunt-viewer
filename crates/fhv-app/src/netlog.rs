//! Opening firewall, VPN, web server and proxy logs (D-124, D-131): `fhv-netlog` reads the lines, the
//! events go to a CSV in the cache with the same columns for every vendor,
//! and the CSV opens as a normal tab. Every line of the file is a row, also
//! those no parser recognises.

use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fhv_engine::dialect::{Encoding, transcode};
use fhv_netlog::{Conn, F, Layout, Record};
use rayon::prelude::*;

use crate::convert::{Converted, Reader};

/// Part of the cache key: raise it when the parsers or the columns change.
const VERSION: &str = "4";

/// Bytes parsed at once; a line longer than `LINE_MAX` is cut.
const BLOCK: usize = 8 << 20;
const LINE_MAX: usize = 64 << 20;

/// How much of a file tells what it is.
const HEAD: usize = 64 << 10;

/// True if the file starts like a log `fhv-netlog` reads (also gzipped).
pub fn is_log(path: &Path) -> bool {
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    let head = head(f, path);
    match without_nuls(&head) {
        Some(text) => fhv_netlog::sniff(&decode_head(&text)),
        None => false,
    }
}

/// The start of a file without its NULs: a power cut leaves a run of them
/// in a log, IIS keeps some ready at its end. `None` if there are more, as
/// in a binary file.
fn without_nuls(head: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !head.contains(&0) {
        return Some(head.into());
    }
    let runs = head
        .iter()
        .enumerate()
        .filter(|&(i, b)| *b == 0 && (i == 0 || head[i - 1] != 0))
        .count();
    (runs <= 2 + head.len() / 4096).then(|| head.iter().copied().filter(|b| *b != 0).collect())
}

/// A line of the header of a W3C log: about the lines, not one of them.
fn is_directive(line: &str) -> bool {
    const NAMES: [&str; 9] = [
        "Software",
        "Version",
        "Date",
        "Start-Date",
        "End-Date",
        "Fields",
        "Remark",
        "Time Format",
        "Log-type",
    ];
    line.trim_start_matches('\u{feff}')
        .strip_prefix('#')
        .and_then(|l| l.split_once(':'))
        .is_some_and(|(name, _)| NAMES.contains(&name))
}

/// The first bytes of a file, unzipped and as UTF-8 if they were UTF-16.
fn head(f: std::fs::File, path: &Path) -> Vec<u8> {
    let mut head = Vec::with_capacity(HEAD);
    // An error after some bytes (a truncated .gz) still leaves a start.
    let _ = text_of(BufReader::new(f), path)
        .take(HEAD as u64)
        .read_to_end(&mut head);
    head
}

/// The time of the first line that has one, to read rotated files
/// (`asa.log.1`, `asa.log`) in the order they were written.
fn first_time(path: &Path) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    let latest = latest(&f);
    let mut layout = Layout::default();
    decode_head(&head(f, path))
        .lines()
        .take(100)
        .find_map(|l| {
            if l.starts_with('#') {
                layout.directive(l);
            }
            fhv_netlog::parse_in(&layout, l)?.stamp
        })
        .map(|s| s.with_year(latest).text())
}

/// The latest year a time without one can be in: that of the file.
fn latest(f: &std::fs::File) -> i64 {
    match f.metadata().map_or(0, |m| mtime(&m).as_secs() as i64) {
        0 => now(),
        t => t,
    }
}

/// The logs inside folders, sorted by path (links are not followed).
pub fn find(dirs: &[PathBuf], cancel: &AtomicBool) -> Vec<PathBuf> {
    let mut logs: Vec<PathBuf> = files(dirs)
        .into_par_iter()
        .filter(|p| !cancel.load(Ordering::Relaxed) && is_log(p))
        .collect();
    logs.sort();
    logs
}

/// Every file inside folders.
pub(crate) fn files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut stack: Vec<PathBuf> = dirs.iter().filter(|p| p.is_dir()).cloned().collect();
    let mut files = Vec::new();
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(t) if t.is_file() => files.push(e.path()),
                _ => {}
            }
        }
    }
    files
}

fn is_gz(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
}

fn unzipped<'a>(r: impl Read + 'a, path: &Path) -> Box<dyn Read + 'a> {
    if is_gz(path) {
        Box::new(flate2::read::MultiGzDecoder::new(r))
    } else {
        Box::new(r)
    }
}

/// The text of a file: unzipped, and UTF-16 with a byte order mark (saved
/// by Windows tools) as UTF-8.
pub(crate) fn text_of<'a>(r: impl Read + 'a, path: &Path) -> Box<dyn Read + 'a> {
    let mut r = unzipped(r, path);
    let mut mark = Vec::new();
    let failed = r.by_ref().take(2).read_to_end(&mut mark).err();
    let enc = match mark[..] {
        [0xFF, 0xFE] => Encoding::Utf16Le,
        [0xFE, 0xFF] => Encoding::Utf16Be,
        _ => {
            let start = std::io::Cursor::new(mark);
            return match failed {
                Some(e) => Box::new(start.chain(Failed(Some(e)))),
                None => Box::new(start.chain(r)),
            };
        }
    };
    Box::new(Utf16 {
        r,
        enc,
        rest: Vec::new(),
        out: std::io::Cursor::default(),
    })
}

/// An error met too early, given again where the text stops.
struct Failed(Option<std::io::Error>);

impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        self.0.take().map_or(Ok(0), Err)
    }
}

struct Utf16<R> {
    r: R,
    enc: Encoding,
    /// Bytes of a character cut by the end of a block.
    rest: Vec<u8>,
    out: std::io::Cursor<Vec<u8>>,
}

impl<R: Read> Read for Utf16<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.out.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            let had = self.rest.len();
            self.r.by_ref().take(64 << 10).read_to_end(&mut self.rest)?;
            if self.rest.len() == had {
                return Ok(0);
            }
            let mut out = Vec::new();
            let used = transcode(self.enc, &self.rest, &mut out);
            self.rest.drain(..used);
            self.out = std::io::Cursor::new(out);
        }
    }
}

/// A line: UTF-8, and what is not as Windows-1252 (older devices). One bad
/// byte leaves the rest of the line as it was.
pub(crate) fn decode(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) => s.into(),
        Err(_) => {
            let mut out = Vec::with_capacity(b.len() + 16);
            for part in b.utf8_chunks() {
                out.extend_from_slice(part.valid().as_bytes());
                transcode(Encoding::Windows1252, part.invalid(), &mut out);
            }
            String::from_utf8_lossy(&out).into_owned().into()
        }
    }
}

/// The start of a file: its end may cut a character.
fn decode_head(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Err(e) if e.error_len().is_none() => decode(&b[..e.valid_up_to()]),
        _ => decode(b),
    }
}

/// Counts what is read, for the progress bar.
pub(crate) struct Counted<'a, R>(pub R, pub &'a AtomicU64);

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// What the conversion learned, kept with the CSV for the next opening.
#[derive(Default)]
struct Stats {
    events: u64,
    lines: u64,
    unknown: u64,
    no_zone: u64,
    no_year: u64,
    no_time: u64,
    /// Lines with NUL bytes.
    nul: u64,
    products: HashMap<String, u64>,
}

impl Stats {
    fn add(&mut self, o: Stats) {
        self.events += o.events;
        self.lines += o.lines;
        self.unknown += o.unknown;
        self.no_zone += o.no_zone;
        self.no_year += o.no_year;
        self.no_time += o.no_time;
        self.nul += o.nul;
        for (p, n) in o.products {
            *self.products.entry(p).or_default() += n;
        }
    }

    /// `Cisco ASA (1200), OpenVPN (3)`, most events first.
    fn summary(&self) -> String {
        let mut v: Vec<_> = self.products.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let more = v.len().saturating_sub(5);
        let mut out: Vec<String> = v
            .iter()
            .take(5)
            .map(|(p, n)| format!("{p} ({n})"))
            .collect();
        if more > 0 {
            out.push(format!("{more} more"));
        }
        out.join(", ")
    }

    fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let all = self.events + self.unknown;
        if self.unknown > 0 {
            out.push(format!(
                "{} of {all} lines were not recognised: they are kept, with an empty Product",
                self.unknown
            ));
        }
        if self.no_zone > 0 {
            out.push(format!(
                "{} of {all} lines give no time zone: their time is the device's clock, not UTC \
                 (TimeNote column)",
                self.no_zone
            ));
        }
        if self.no_year > 0 {
            out.push(format!(
                "{} of {all} lines give no year: taken from the date of the file (TimeNote column)",
                self.no_year
            ));
        }
        if self.nul > 0 {
            out.push(format!(
                "{} of {all} lines held NUL bytes (as after a power cut): they are left out of \
                 the rows, also in Raw",
                self.nul
            ));
        }
        if self.no_time > 0 {
            out.push(format!("{} of {all} lines have no time", self.no_time));
        }
        out
    }
}

pub fn run(
    inputs: &[PathBuf],
    dir: &Path,
    label: &str,
    done: &AtomicU64,
    total: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<Converted, String> {
    let mut h = blake3::Hasher::new();
    h.update(VERSION.as_bytes());
    let mut bytes = 0;
    for p in inputs {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        bytes += m.len();
        // The same relative path names other files in another folder.
        let full = std::path::absolute(p).unwrap_or_else(|_| p.clone());
        h.update(full.as_os_str().as_encoded_bytes());
        h.update(&[0]);
        h.update(&m.len().to_le_bytes());
        h.update(&mtime(&m).as_nanos().to_le_bytes());
        // Both can be those of an older version put back.
        h.update(&content(p)?);
    }
    let key = h.finalize().to_hex();
    let out_dir = dir.join(&key.as_str()[..16]);
    let csv = out_dir.join(format!("{}.csv", crate::convert::file_safe(label)));
    // First line: the products; then one warning per line.
    let notes = out_dir.join("notes.txt");
    if csv.is_file()
        && let Ok(kept) = std::fs::read_to_string(&notes)
    {
        let mut kept = kept.lines().map(String::from);
        return Ok(Converted {
            reader: Reader::Netlog,
            csv,
            events: 0,
            summary: kept.next().unwrap_or_default(),
            warnings: kept.collect(),
            cached: true,
        });
    }
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    done.store(0, Ordering::Relaxed);
    total.store(bytes.max(1), Ordering::Relaxed);
    let tmp = crate::convert::partial(&out_dir);
    let r = write_csv(inputs, &tmp, done, cancel);
    let (stats, mut warnings) = match r {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_dir(&out_dir);
            return Err(e);
        }
    };
    warnings.extend(stats.warnings());
    let summary = stats.summary();
    let kept = std::iter::once(&summary).chain(&warnings);
    let kept = kept
        .map(|l| l.replace(['\r', '\n'], " "))
        .collect::<Vec<_>>();
    std::fs::write(&notes, kept.join("\n")).map_err(|e| format!("{}: {e}", notes.display()))?;
    if csv.is_file() {
        // Another conversion of the same files finished first.
        let _ = std::fs::remove_file(&tmp);
    } else {
        std::fs::rename(&tmp, &csv).map_err(|e| format!("{}: {e}", csv.display()))?;
    }
    Ok(Converted {
        reader: Reader::Netlog,
        csv,
        events: stats.events,
        summary,
        warnings,
        cached: false,
    })
}

/// What a sample of the content adds to the cache key.
pub(crate) fn content(p: &Path) -> Result<Vec<u8>, String> {
    fhv_engine::table::file_key(p)
        .map(String::into_bytes)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Since the epoch; zero when the system does not know.
pub(crate) fn mtime(m: &std::fs::Metadata) -> std::time::Duration {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .unwrap_or_default()
}

fn write_csv(
    inputs: &[PathBuf],
    out: &Path,
    done: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<(Stats, Vec<String>), String> {
    let at = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    let f = std::fs::File::create(out).map_err(|e| at(out, e))?;
    let mut w = BufWriter::with_capacity(1 << 20, f);
    let mut head: Vec<&str> = vec!["TimeCreated", "Product"];
    head.extend(F::NAMES);
    head.extend(["Fields", "TimeNote", "File", "Line", "Raw"]);
    w.write_all((head.join(",") + "\n").as_bytes())
        .map_err(|e| at(out, e))?;
    let mut stats = Stats::default();
    let mut warnings = Vec::new();
    let mut open = Connections::default();
    let mut inputs: Vec<(Option<String>, &PathBuf)> =
        inputs.par_iter().map(|p| (first_time(p), p)).collect();
    inputs.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, p) in inputs {
        let f = std::fs::File::open(p).map_err(|e| at(p, e))?;
        let latest = latest(&f);
        let mut long = 0;
        let mut r = text_of(BufReader::with_capacity(1 << 20, Counted(f, done)), p);
        let name = p.display().to_string();
        let mut layout = Arc::default();
        let (mut buf, mut line, mut end) = (Vec::new(), 1, false);
        while !end {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let had = buf.len();
            if let Err(e) = r.by_ref().take(BLOCK as u64).read_to_end(&mut buf) {
                // A damaged end (a cut .gz): what came before is good.
                warnings.push(format!("{name}: {e}, read up to there"));
                end = true;
            }
            end |= buf.len() == had;
            let cut = match buf.iter().rposition(|b| *b == b'\n') {
                Some(i) if !end => i + 1,
                _ if end || buf.len() >= LINE_MAX => buf.len(),
                _ => continue,
            };
            let rest = buf.split_off(cut);
            let (rows, s) = block(&buf, (&name, line, latest), &mut layout, &mut open);
            line += s.lines;
            if !end && !buf.ends_with(b"\n") {
                // The rest of the line has the same number.
                line -= 1;
                long += 1;
            }
            stats.add(s);
            for r in rows {
                w.write_all(&r).map_err(|e| at(out, e))?;
            }
            buf = rest;
        }
        if long > 0 {
            warnings.push(format!(
                "{name}: lines over {} MB were cut into several rows",
                LINE_MAX >> 20
            ));
        }
    }
    w.flush().map_err(|e| at(out, e))?;
    Ok((stats, warnings))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Open connections of Cisco ASA, by device and number: their ends, the one
/// that opened it first. The closing lines do not say who started it, and
/// name the ends in the order of the interfaces.
///
/// Numbers come back after a restart, and devices without a name share
/// theirs, so the ends must be the same too.
#[derive(Default)]
struct Connections(HashMap<(String, u64), Vec<[String; 4]>>);

/// Connections kept for one number.
const SAME_NUMBER: usize = 8;

impl Connections {
    fn direct(&mut self, r: &mut Record) {
        let Some(c) = r.conn else { return };
        let host = r.get(F::Computer).to_string();
        let [a, b, c1, d] =
            [F::SrcIp, F::SrcPort, F::DstIp, F::DstPort].map(|f| r.get(f).to_string());
        let ends = [a, b, c1, d];
        match c {
            Conn::Built(id, _) => {
                let v = self.0.entry((host, id)).or_default();
                if v.len() == SAME_NUMBER {
                    v.remove(0);
                }
                v.push(ends);
            }
            Conn::Teardown(id) => {
                let turned = [&ends[2], &ends[3], &ends[0], &ends[1]];
                if let Some(v) = self.0.get_mut(&(host.clone(), id))
                    && let Some(i) = v
                        .iter()
                        .rposition(|e| *e == ends || e.iter().eq(turned.iter().copied()))
                {
                    let turn = v.remove(i) != ends;
                    if v.is_empty() {
                        self.0.remove(&(host, id));
                    }
                    if turn {
                        r.swap_ends();
                    }
                    return;
                }
                let why = if id == u64::MAX {
                    "not known (this line does not say who started it)"
                } else {
                    "not in this log (opened before it starts)"
                };
                r.extra.push(("Direction".into(), why.into()));
            }
        }
    }
}

/// Parses whole lines and returns their rows, in order.
fn block(
    buf: &[u8],
    (file, first, latest): (&str, u64, i64),
    layout: &mut Arc<Layout>,
    open: &mut Connections,
) -> (Vec<Vec<u8>>, Stats) {
    let mut lines: Vec<&[u8]> = buf.split(|b| *b == b'\n').collect();
    if buf.ends_with(b"\n") || buf.is_empty() {
        lines.pop();
    }
    // The columns the `#` lines of IIS announce, for the lines after them:
    // read first, as the lines are then parsed in any order.
    let mut layouts = vec![(0, layout.clone())];
    for (i, l) in lines.iter().enumerate() {
        if l.starts_with(b"#") || i == 0 && l.starts_with(b"\xEF\xBB\xBF#") {
            let mut new = Layout::clone(layout);
            new.directive(&decode(l));
            if new != **layout {
                *layout = Arc::new(new);
                layouts.push((i, layout.clone()));
            }
        }
    }
    // Decoded, and parsed. Blank lines and `#Fields:` headers are no events.
    let mut parsed: Vec<_> = lines
        .par_iter()
        .enumerate()
        .map(|(i, l)| {
            let mut text = decode(l.strip_suffix(b"\r").unwrap_or(l));
            let nul = l.contains(&0);
            if nul {
                text = text.replace('\0', "").into();
            }
            let skip = text.trim().is_empty() || is_directive(&text);
            let r = if skip {
                None
            } else {
                let at = layouts.partition_point(|(from, _)| *from <= i);
                fhv_netlog::parse_in(&layouts[at - 1].1, &text)
            };
            (text, skip, nul, r)
        })
        .collect();
    for (.., r) in &mut parsed {
        if let Some(r) = r {
            open.direct(r);
        }
    }
    let n = parsed.len();
    let (rows, parts): (Vec<_>, Vec<_>) = parsed
        .par_chunks(4096)
        .enumerate()
        .map(|(c, part)| {
            let (mut out, mut stats) = (Vec::with_capacity(part.len() * 700), Stats::default());
            for (i, (text, skip, nul, r)) in part.iter().enumerate() {
                if !skip {
                    let line = first + (c * 4096 + i) as u64;
                    stats.nul += u64::from(*nul);
                    row(&mut out, text, r.as_ref(), (file, line, latest), &mut stats);
                }
            }
            (out, stats)
        })
        .unzip();
    let mut stats = Stats::default();
    for s in parts {
        stats.add(s);
    }
    stats.lines = n as u64;
    (rows, stats)
}

fn row(
    out: &mut Vec<u8>,
    raw: &str,
    r: Option<&Record>,
    (file, line, latest): (&str, u64, i64),
    stats: &mut Stats,
) {
    let header;
    let stamp = match r {
        Some(r) => {
            stats.events += 1;
            match stats.products.get_mut(r.product_name()) {
                Some(n) => *n += 1,
                None => {
                    stats.products.insert(r.product_name().to_string(), 1);
                }
            }
            header = None;
            r.stamp
        }
        None => {
            stats.unknown += 1;
            let h = fhv_netlog::text::header(raw);
            header = Some(h);
            h.stamp
        }
    };
    let mut note = "";
    if let Some(s) = stamp {
        note = match (s.year, s.offset.is_some()) {
            (true, true) => "",
            (true, false) => "no time zone",
            (false, true) => "year assumed",
            (false, false) => "year assumed, no time zone",
        };
        stats.no_year += u64::from(!s.year);
        stats.no_zone += u64::from(s.offset.is_none());
        cell(out, &s.with_year(latest).text());
    } else {
        stats.no_time += 1;
    }
    out.push(b',');
    cell(out, r.map_or("", |r| r.product_name()));
    for f in F::ALL {
        out.push(b',');
        match (r, &header) {
            (Some(r), _) => cell(out, r.get(*f)),
            (None, Some(h)) if *f == F::Computer => cell(out, h.host),
            (None, Some(h)) if *f == F::Message => cell(out, h.body),
            _ => {}
        }
    }
    out.push(b',');
    if let Some(r) = r {
        cell(out, &json(&r.extra));
    }
    out.push(b',');
    cell(out, note);
    out.push(b',');
    cell(out, file);
    out.push(b',');
    let _ = write!(out, "{line},");
    cell(out, raw);
    out.push(b'\n');
}

/// The remaining fields as a JSON object, in the order of the line; a name
/// seen again gets a number, nothing is dropped.
fn json(extra: &[(String, String)]) -> String {
    if extra.is_empty() {
        return String::new();
    }
    let mut out = String::from("{");
    let mut seen: HashMap<&str, usize> = HashMap::with_capacity(extra.len());
    for (i, (k, v)) in extra.iter().enumerate() {
        let n = seen.entry(k).or_default();
        *n += 1;
        let k = match *n {
            1 => serde_json::json!(k),
            n => serde_json::json!(format!("{k} ({n})")),
        };
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("{k}:{}", serde_json::json!(v)));
    }
    out.push('}');
    out
}

pub(crate) fn cell(out: &mut Vec<u8>, s: &str) {
    if s.bytes().any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n')) {
        out.push(b'"');
        for (i, part) in s.split('"').enumerate() {
            if i > 0 {
                out.extend_from_slice(b"\"\"");
            }
            out.extend_from_slice(part.as_bytes());
        }
        out.push(b'"');
    } else {
        out.extend_from_slice(s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::Conversion;

    const DENY: &str = "Mar 02 2026 10:15:31 fw: %ASA-4-106023: Deny tcp src outside:203.0.113.99/40000 dst inside:192.0.2.20/3389 by access-group \"outside_in\" [0x0, 0x0]";

    fn wait(c: &Conversion) -> Result<Vec<Converted>, String> {
        let t = std::time::Instant::now();
        loop {
            if let Some(r) = c.poll() {
                return r;
            }
            assert!(t.elapsed().as_secs() < 30, "conversion timed out");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The rows as name to value.
    fn rows(csv: &Path) -> Vec<HashMap<String, String>> {
        let s = std::fs::read_to_string(csv).unwrap();
        let mut l = s.lines();
        let names = fhv_netlog::text::csv(l.next().unwrap());
        l.map(|l| {
            let v = fhv_netlog::text::csv(l);
            assert_eq!(v.len(), names.len(), "{l}");
            let own = |c: &std::borrow::Cow<str>| c.to_string();
            names.iter().map(own).zip(v.iter().map(own)).collect()
        })
        .collect()
    }

    #[test]
    fn every_line_is_a_row() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("asa.log");
        std::fs::write(
            &log,
            format!("{DENY}\r\n\r\nMar  2 10:15:32 web sshd[1]: a, \"b\"\n{DENY}\n{DENY}"),
        )
        .unwrap();
        assert!(is_log(&log));
        let c = Conversion::netlog(vec![log.clone()], d.path());
        let done = wait(&c).unwrap().remove(0);
        assert_eq!((done.events, &*done.summary), (3, "Cisco ASA (3)"));
        assert!(
            done.warnings[0].starts_with("1 of 4 lines were not"),
            "{:?}",
            done.warnings
        );
        assert!(done.warnings[1].starts_with("4 of 4 lines give no time zone"));
        let r = rows(&done.csv);
        assert_eq!(r.len(), 4);
        assert_eq!(r[0]["TimeCreated"], "2026-03-02 10:15:31");
        assert_eq!(
            (&*r[0]["SrcIp"], &*r[0]["Outcome"]),
            ("203.0.113.99", "blocked")
        );
        assert_eq!((&*r[0]["Raw"], &*r[0]["TimeNote"]), (DENY, "no time zone"));
        // The other daemon's line is kept as it is.
        assert_eq!((&*r[1]["Product"], &*r[1]["Computer"]), ("", "web"));
        assert_eq!((&*r[1]["Message"], &*r[1]["Line"]), ("a, \"b\"", "3"));
        assert_eq!(r[1]["TimeNote"], "year assumed, no time zone");
        assert_eq!(r[3]["Line"], "5");
        // Again: from the cache, with the same notes.
        let again = wait(&Conversion::netlog(vec![log], d.path()))
            .unwrap()
            .remove(0);
        assert!(again.cached);
        assert_eq!(
            (again.warnings, again.summary),
            (done.warnings, done.summary)
        );
    }

    /// IIS writes its `#` lines again when it restarts, with other columns
    /// if they were changed: also when a block ends in between.
    #[test]
    fn iis_columns_follow_the_header() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("u_ex260302.log");
        let head = "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-03-02 00:00:00\r\n";
        let a = "2026-03-02 10:15:30 192.0.2.20 GET /a 200\r\n";
        let n = BLOCK / a.len() + 10;
        let s = format!(
            "\u{feff}{head}#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n{}{head}#Fields: date time cs-method cs-uri-stem c-ip sc-status\r\n2026-03-02 11:00:00 POST /b 192.0.2.21 500\r\n2026-03-02 11:00:01 POST /cut\r\n",
            a.repeat(n)
        );
        std::fs::write(&log, s).unwrap();
        assert!(is_log(&log));
        let done = wait(&Conversion::netlog(vec![log], d.path()))
            .unwrap()
            .remove(0);
        assert_eq!(done.events, n as u64 + 1);
        // The time of the cut line, read without the header, has no zone.
        assert_eq!(done.warnings.len(), 2, "{:?}", done.warnings);
        assert!(done.warnings[0].starts_with(&format!("1 of {} lines", n + 2)));
        let r = rows(&done.csv);
        assert_eq!(r.len(), n + 2);
        for r in &r[..n] {
            assert_eq!((&*r["SrcIp"], &*r["Url"]), ("192.0.2.20", "/a"));
        }
        let b = &r[n];
        assert_eq!((&*b["SrcIp"], &*b["Url"]), ("192.0.2.21", "/b"));
        assert_eq!((&*b["Status"], &*b["Product"]), ("500", "Microsoft IIS"));
        // Cut: kept as it is, no value in a wrong column.
        assert_eq!((&*r[n + 1]["Product"], &*r[n + 1]["SrcIp"]), ("", ""));
        assert_eq!(r[n + 1]["Raw"], "2026-03-02 11:00:01 POST /cut");
    }

    #[test]
    fn closing_lines_get_the_direction_of_their_connection() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("asa.log");
        let end = |n: u32| {
            format!(
                "%ASA-6-302014: Teardown TCP connection {n} for outside:198.51.100.7/443 to inside:192.0.2.10/51000 duration 0:01:00 bytes 10 TCP FINs\n"
            )
        };
        std::fs::write(
            &log,
            format!("%ASA-6-302013: Built outbound TCP connection 1 for outside:198.51.100.7/443 (198.51.100.7/443) to inside:192.0.2.10/51000 (192.0.2.10/51000)\n{}{}", end(1), end(2)),
        )
        .unwrap();
        let done = wait(&Conversion::netlog(vec![log], d.path()))
            .unwrap()
            .remove(0);
        let r = rows(&done.csv);
        assert_eq!(
            (&*r[0]["SrcIp"], &*r[1]["SrcIp"]),
            ("192.0.2.10", "192.0.2.10")
        );
        assert_eq!(r[1]["DstPort"], "443");
        assert!(r[2]["Fields"].contains("not in this log"), "{:?}", r[2]);
    }

    #[test]
    fn gzipped_and_latin_1() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fw.log.1.gz");
        let mut z = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        let line = b"date=2026-03-02 time=10:15:30 tz=\"+0100\" devname=\"FW\" devid=\"F1\" logid=\"1\" type=\"event\" subtype=\"vpn\" vd=\"root\" user=\"Andr\xe9\"\n";
        for _ in 0..3 {
            z.write_all(line).unwrap();
        }
        let whole = z.finish().unwrap();
        std::fs::write(&p, &whole).unwrap();
        assert!(is_log(&p));
        let done = wait(&Conversion::netlog(vec![p.clone()], d.path()))
            .unwrap()
            .remove(0);
        assert_eq!((done.events, done.warnings.len()), (3, 0));
        let r = rows(&done.csv);
        assert_eq!(
            (&*r[2]["User"], &*r[2]["TimeCreated"]),
            ("André", "2026-03-02 09:15:30")
        );
        // Cut short: said, not hidden.
        std::fs::write(&p, &whole[..whole.len() - 6]).unwrap();
        let done = wait(&Conversion::netlog(vec![p], d.path()))
            .unwrap()
            .remove(0);
        assert!(
            done.warnings[0].contains("read up to there"),
            "{:?}",
            done.warnings
        );
    }

    /// Lines across the edges of the blocks, checked against one big parse.
    #[test]
    fn blocks_keep_lines_whole_and_in_order() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("big.log");
        let n = 2 * BLOCK / DENY.len() + 7;
        let mut s = String::new();
        for i in 0..n {
            s.push_str(&DENY.replace("/3389", &format!("/{}", i % 60_000)));
            s.push('\n');
        }
        std::fs::write(&log, s).unwrap();
        let done = wait(&Conversion::netlog(vec![log], d.path()))
            .unwrap()
            .remove(0);
        assert_eq!(done.events, n as u64);
        let text = std::fs::read_to_string(&done.csv).unwrap();
        for (i, l) in text.lines().skip(1).enumerate() {
            if i % 997 == 0 || i + 1 == n {
                let v = fhv_netlog::text::csv(l);
                assert_eq!(v[2 + F::DstPort as usize], (i % 60_000).to_string());
                assert_eq!(v[v.len() - 2], (i + 1).to_string());
            }
        }
        assert_eq!(text.lines().count(), n + 1);
    }

    #[test]
    fn folders_open_their_logs_too() {
        let d = tempfile::tempdir().unwrap();
        let case = d.path().join("case/fw/old");
        std::fs::create_dir_all(&case).unwrap();
        std::fs::write(case.join("asa.log.1"), format!("{DENY}\n")).unwrap();
        std::fs::write(case.join("../asa.log"), format!("{DENY}\n")).unwrap();
        std::fs::write(case.join("notes.txt"), "plain text\n").unwrap();
        let dir = d.path().join("case");
        // Only logs.
        let done = wait(&Conversion::start(vec![dir.clone()], d.path())).unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!((done[0].reader, done[0].events), (Reader::Netlog, 2));
        // With Windows evidence: both.
        let evtx = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/PowerShell.evtx");
        std::fs::copy(evtx, dir.join("PowerShell.evtx")).unwrap();
        let done = wait(&Conversion::start(vec![dir], d.path())).unwrap();
        let readers: Vec<_> = done.iter().map(|c| c.reader).collect();
        assert_eq!(readers, [Reader::Forhunt, Reader::Netlog]);
    }

    /// Two devices without a name use the same number, and a file that was
    /// rotated is given after the current one.
    #[test]
    fn directions_need_the_same_ends() {
        let d = tempfile::tempdir().unwrap();
        let line = |h: u32, t: &str| format!("Mar 02 2026 {h:02}:00:00: %ASA-6-{t}\n");
        let built = "302013: Built outbound TCP connection 7 for outside:198.51.100.7/443 (198.51.100.7/443) to inside:192.0.2.10/51000 (192.0.2.10/51000)";
        let end = "302014: Teardown TCP connection 7 for outside:198.51.100.7/443 to inside:192.0.2.10/51000 duration 0:01:00 bytes 10 TCP FINs";
        let other = "302014: Teardown TCP connection 7 for outside:203.0.113.99/40000 to inside:192.0.2.50/3389 duration 0:01:00 bytes 10 TCP FINs";
        let files: Vec<PathBuf> = [
            ("asa.log", line(12, end)),
            ("asa.log.1", line(10, built)),
            ("b.log", line(11, other)),
        ]
        .map(|(n, s)| {
            std::fs::write(d.path().join(n), s).unwrap();
            d.path().join(n)
        })
        .to_vec();
        let done = wait(&Conversion::netlog(files, d.path()))
            .unwrap()
            .remove(0);
        let r = rows(&done.csv);
        let src: Vec<&str> = r.iter().map(|r| &*r["SrcIp"]).collect();
        assert_eq!(src, ["192.0.2.10", "203.0.113.99", "192.0.2.10"]);
        assert!(r[1]["Fields"].contains("not in this log"));
        assert!(!r[2]["Fields"].contains("Direction"));
    }

    #[test]
    fn utf_16_and_a_last_accent() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("w.log");
        let mut b = vec![0xFF, 0xFE];
        let n = 5000;
        for u in format!("{DENY} é😀\r\n").repeat(n).encode_utf16() {
            b.extend(u.to_le_bytes());
        }
        std::fs::write(&log, b).unwrap();
        assert!(is_log(&log));
        let done = wait(&Conversion::netlog(vec![log.clone()], d.path()))
            .unwrap()
            .remove(0);
        assert_eq!(done.events, n as u64);
        for r in rows(&done.csv) {
            assert_eq!(r["Raw"], format!("{DENY} é😀"));
        }
        // Latin-1, the last byte of a line.
        let mut b = DENY.as_bytes().to_vec();
        b.extend(b" Andr\xe9\n");
        std::fs::write(&log, b).unwrap();
        let done = wait(&Conversion::netlog(vec![log], d.path()))
            .unwrap()
            .remove(0);
        assert!(rows(&done.csv)[0]["Raw"].ends_with(" André"));
    }

    /// Evidence that cannot be read does not hide the logs beside it.
    #[test]
    fn a_folder_with_a_damaged_file_opens_its_logs() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("case");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("asa.log"), format!("{DENY}\n")).unwrap();
        std::fs::write(dir.join("x.evtx"), b"broken").unwrap();
        let done = wait(&Conversion::start(vec![dir], d.path())).unwrap();
        assert_eq!((done.len(), done[0].reader), (1, Reader::Netlog));
        assert!(
            done[0].warnings.iter().any(|w| w.contains("x.evtx")),
            "{:?}",
            done[0].warnings
        );
        // The copies are counted and cleared with the rest of the cache.
        assert!(crate::settings::cache_size(d.path()) > 0);
        crate::settings::evict_cache(d.path(), 0);
        assert!(!done[0].csv.exists());
    }

    #[test]
    fn other_files_are_not_logs() {
        let d = tempfile::tempdir().unwrap();
        let binary = b"%ASA-4-106023: Deny\n\0\x01".repeat(4);
        for (n, b) in [
            (
                "a.csv",
                &b"Time,Message\n2026-03-02,%ASA-4-106023: Deny tcp\n"[..],
            ),
            ("b.txt", b"hello\nworld\n"),
            // Text here and there in a binary file.
            ("c.bin", &binary),
            ("d.gz", b"not gzip"),
            ("e", b""),
        ] {
            let p = d.path().join(n);
            std::fs::write(&p, b).unwrap();
            assert!(!is_log(&p), "{n}");
        }
        assert!(!is_log(&d.path().join("missing")));
    }
}
