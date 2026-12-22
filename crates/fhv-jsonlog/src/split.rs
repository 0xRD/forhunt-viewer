//! Finds the records of a file without reading it whole: one per line, one
//! after the other, or the elements of a list, at the top or in a member
//! (`{"Records":[...]}`). Also the rows of a Microsoft 365 audit export, a
//! CSV with the record in its `AuditData` column.

use std::ops::Range;

use crate::value::parse;

/// How the records are laid out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// JSON Lines: a damaged line does not hide the next.
    Lines,
    /// Values one after the other, on several lines each.
    Values,
    /// The elements of the list found by these names from the top.
    List(Vec<String>),
    /// CSV rows; the separator, and the header.
    Csv(u8, Vec<String>),
}

impl Shape {
    pub fn name(&self) -> &'static str {
        match self {
            Shape::Lines => "JSON Lines",
            Shape::Values | Shape::List(_) => "JSON",
            Shape::Csv(..) => "CSV",
        }
    }
}

/// Lists of records by these names are opened even in a file of several
/// values (AWS, Azure Monitor).
const RECORDS: &[&str] = &["records", "cloudtrailevents"];
/// These, only when they are in the one value of the file: an event may
/// have a list of that name too.
const LISTS: &[&str] = &[
    "value",
    "events",
    "data",
    "items",
    "logs",
    "results",
    "entries",
    "rows",
    "alerts",
    "resources",
    "hits",
];

/// The shape of a file from its start; `whole` if that is all of it. The
/// other value is false if more of the file could change the answer.
pub fn shape(head: &[u8], whole: bool) -> Option<(Shape, bool)> {
    let head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let at = skip(head, 0);
    match head.get(at)? {
        b'[' => {
            // `[{main}] INFO` is a log in text.
            let at = skip(head, at + 1);
            let first = head.get(at).zip(head.get(skip(head, at + 1)));
            matches!(first, Some((b'{', b'"' | b'}'))).then(|| (Shape::List(Vec::new()), true))
        }
        b'{' => object(head, at, whole),
        _ => Some((csv_shape(head)?, true)),
    }
}

fn skip(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        i += 1;
    }
    i
}

fn object(head: &[u8], at: usize, whole: bool) -> Option<(Shape, bool)> {
    let o = outline(head, at, true)?;
    let named = |names: &[&str]| {
        let mut l = o.lists.iter();
        l.find(|p| names.contains(&&*p[0].to_ascii_lowercase()))
            .cloned()
    };
    let records = named(RECORDS);
    let Some(end) = o.end else {
        // Longer than the head, or a file cut before its end: the records
        // before the cut are good.
        let sure = records.is_some() && o.members == 1;
        let shape = match records.or_else(|| named(LISTS)) {
            Some(p) => Shape::List(p),
            None if head[at..].contains(&b'\n') => Shape::Values,
            None => Shape::Lines,
        };
        return Some((shape, sure));
    };
    let first = &head[at..end];
    let text = String::from_utf8_lossy(first);
    let value = parse(&text)?;
    let mut next = end;
    if head.get(next) == Some(&b',') {
        next += 1;
    }
    while matches!(head.get(next), Some(b' ' | b'\t' | b'\r')) {
        next += 1;
    }
    let alone = whole && skip(head, next) == head.len();
    // A CloudTrail event has a list `resources` of its own.
    let list = if crate::cloud::source(&value).is_some() {
        None
    } else if alone {
        records.or_else(|| named(LISTS))
    } else {
        // An event may have a list `records` beside its other members: only
        // an object with nothing else is there for its list.
        records.filter(|_| o.members == 1)
    };
    let shape = match head.get(next) {
        None | Some(b'\n' | b'{') if list.is_some() => Shape::List(list?),
        None | Some(b'\n') if !alone && !first.contains(&b'\n') => Shape::Lines,
        None | Some(b'\n' | b'{') => Shape::Values,
        _ => return None,
    };
    Some((shape, true))
}

/// What an object has, as far as the head goes.
#[derive(Default)]
struct Outline {
    /// The members that are lists of objects, by their names.
    lists: Vec<Vec<String>>,
    members: usize,
    /// Where the object ends, if the head has all of it.
    end: Option<usize>,
}

/// The outline of the object at `at`; `inside`: also of its member `hits`.
fn outline(b: &[u8], at: usize, inside: bool) -> Option<Outline> {
    let mut out = Outline::default();
    let mut i = skip(b, at + 1);
    if b.get(i) == Some(&b'}') {
        out.end = Some(i + 1);
        return Some(out);
    }
    loop {
        i = skip(b, i);
        let Some(q) = b.get(i) else {
            return Some(out);
        };
        if *q != b'"' {
            return None;
        }
        let Some(end) = past(b, i) else {
            return Some(out);
        };
        let key = String::from_utf8_lossy(&b[i + 1..end - 1]).into_owned();
        i = skip(b, end);
        match b.get(i) {
            Some(b':') => i = skip(b, i + 1),
            Some(_) => return None,
            None => return Some(out),
        }
        out.members += 1;
        match b.get(i) {
            Some(b'[') if b.get(skip(b, i + 1)) == Some(&b'{') => out.lists.push(vec![key]),
            // An answer of Elasticsearch: {"hits":{"hits":[...]}}.
            Some(b'{') if inside && key == "hits" => {
                if let Some(o) = outline(b, i, false)
                    && o.lists.iter().any(|p| p[..] == ["hits"])
                {
                    out.lists.push(vec![key.clone(), key]);
                }
            }
            _ => {}
        }
        let Some(end) = past(b, i) else {
            return Some(out);
        };
        i = skip(b, end);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => {
                out.end = Some(i + 1);
                return Some(out);
            }
            Some(_) => return None,
            None => return Some(out),
        }
    }
}

/// The end of the value that starts at `i`, if it is there.
fn past(b: &[u8], i: usize) -> Option<usize> {
    let mut w = Walk::default();
    b[i..].iter().position(|c| w.ends(*c)).map(|n| {
        let open = matches!(b[i], b'{' | b'[' | b'"');
        i + n + usize::from(open)
    })
}

/// Follows one value byte by byte.
#[derive(Clone, Copy, Default)]
struct Walk {
    depth: u32,
    string: bool,
    escaped: bool,
}

impl Walk {
    /// True at the last byte of a value in brackets or quotes, and at the
    /// first byte after any other.
    fn ends(&mut self, c: u8) -> bool {
        if self.string {
            if self.escaped {
                self.escaped = false;
            } else if c == b'\\' {
                self.escaped = true;
            } else if c == b'"' {
                self.string = false;
                return self.depth == 0;
            }
            return false;
        }
        match c {
            b'"' => self.string = true,
            b'{' | b'[' => self.depth += 1,
            b'}' | b']' => {
                // Also after a number: `1]`.
                self.depth = self.depth.saturating_sub(1);
                return self.depth == 0;
            }
            b',' | b' ' | b'\t' | b'\r' | b'\n' => return self.depth == 0,
            _ => {}
        }
        false
    }
}

/// The header of an audit export; Windows PowerShell may write a `#TYPE`
/// line before it.
fn csv_shape(head: &[u8]) -> Option<Shape> {
    let mut lines = head.splitn(3, |b| *b == b'\n');
    let mut line = lines.next()?;
    if line.starts_with(b"#TYPE") {
        line = lines.next()?;
    }
    let line = std::str::from_utf8(line).ok()?.trim_end();
    if !line.to_ascii_lowercase().contains("auditdata") {
        return None;
    }
    b",;\t".iter().copied().find_map(|sep| {
        let names: Vec<String> = cells(line, sep);
        names
            .iter()
            .any(|n| is_audit(n))
            .then_some(Shape::Csv(sep, names))
    })
}

pub fn is_audit(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("AuditData")
}

/// Where a CSV reader is in a row. A quote opens a cell only as its first
/// character: `5" disk` hides nothing of what follows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    /// At the start of a cell.
    Start,
    No,
    Open,
    /// After a quote in a quoted cell: its end, or the first of `""`.
    Seen,
}

impl Quote {
    fn next(self, c: u8, sep: u8) -> Quote {
        match (self, c) {
            (Quote::Open, b'"') => Quote::Seen,
            (Quote::Open, _) | (Quote::Start | Quote::Seen, b'"') => Quote::Open,
            _ if c == sep => Quote::Start,
            _ => Quote::No,
        }
    }
}

/// The cells of a CSV row.
pub fn cells(row: &str, sep: u8) -> Vec<String> {
    let mut out = Vec::new();
    let mut cell = String::new();
    let mut at = Quote::Start;
    // Up to here is in `cell`. Quotes and separators are ASCII, so the cuts
    // are at character boundaries.
    let mut copied = 0;
    for (i, c) in row.bytes().enumerate() {
        let next = at.next(c, sep);
        match (at, next) {
            // The quote that opens a cell or may close it.
            (Quote::Start, Quote::Open) | (Quote::Open, Quote::Seen) => {
                cell.push_str(&row[copied..i]);
                copied = i + 1;
            }
            (_, Quote::Start) => {
                cell.push_str(&row[copied..i]);
                copied = i + 1;
                out.push(std::mem::take(&mut cell));
            }
            _ => {}
        }
        at = next;
    }
    cell.push_str(&row[copied..]);
    out.push(cell);
    out
}

/// Gives the records of a file read piece by piece.
pub struct Splitter {
    shape: Shape,
    /// Next byte to look at, and where the record being read starts.
    i: usize,
    start: Option<usize>,
    walk: Walk,
    /// The open brackets around the list of records.
    open: Vec<u8>,
    /// In an object around the list.
    part: Part,
    /// The outermost of them starts here, until its list is found: without
    /// one it is a record itself.
    object: Option<usize>,
    /// How many names `beside` had then.
    before: usize,
    /// Names of what stands beside the list.
    beside: Vec<String>,
    /// CSV.
    quote: Quote,
    /// CSV: the header is still to come.
    header: bool,
    /// The file ended inside a record.
    cut: bool,
}

/// What is read of an object around the list.
#[derive(Clone, PartialEq, Eq)]
enum Part {
    /// The next name.
    Name,
    /// The name that starts here.
    Named(usize),
    /// The value of this member.
    Value(String),
    /// A value to pass over; true if it ends with a bracket or quote.
    Beside(bool),
}

/// Names kept of what stands beside the lists.
const BESIDE: usize = 6;

impl Splitter {
    pub fn new(shape: Shape) -> Splitter {
        Splitter {
            header: matches!(shape, Shape::Csv(..)),
            shape,
            i: 0,
            start: None,
            walk: Walk::default(),
            open: Vec::new(),
            part: Part::Name,
            object: None,
            before: 0,
            beside: Vec::new(),
            quote: Quote::Start,
            cut: false,
        }
    }

    /// The next record in `b`; at the `end` of the file also one that is
    /// cut. `None`: more bytes are needed.
    pub fn next(&mut self, b: &[u8], end: bool) -> Option<Range<usize>> {
        match self.shape {
            Shape::Lines => self.line(b, end),
            Shape::Csv(..) => loop {
                let r = self.row(b, end)?;
                if self.header {
                    let row = &b[r.clone()];
                    self.header =
                        row.starts_with(b"#TYPE") || row.starts_with(b"\xEF\xBB\xBF#TYPE");
                    continue;
                }
                return Some(r);
            },
            _ => self.value(b, end),
        }
    }

    /// The bytes no longer needed. The caller drops them from the front of
    /// its buffer.
    pub fn used(&mut self) -> usize {
        let name = match self.part {
            Part::Named(i) => Some(i),
            _ => None,
        };
        let n = self.object.or(self.start).or(name).unwrap_or(self.i);
        self.i -= n;
        self.start = self.start.map(|i| i - n);
        self.object = self.object.map(|i| i - n);
        if let Part::Named(i) = &mut self.part {
            *i -= n;
        }
        n
    }

    fn line(&mut self, b: &[u8], end: bool) -> Option<Range<usize>> {
        loop {
            let from = *self.start.get_or_insert(self.i);
            let to = match b[self.i..].iter().position(|c| *c == b'\n') {
                Some(n) => {
                    self.i += n + 1;
                    self.i - 1
                }
                None if end && from < b.len() => {
                    self.i = b.len();
                    self.i
                }
                None => {
                    self.i = b.len();
                    return None;
                }
            };
            self.start = None;
            if let Some(r) = trimmed(b, from..to) {
                return Some(r);
            }
        }
    }

    fn row(&mut self, b: &[u8], end: bool) -> Option<Range<usize>> {
        let Shape::Csv(sep, _) = self.shape else {
            return None;
        };
        loop {
            let from = *self.start.get_or_insert(self.i);
            let mut to = None;
            while to.is_none() && self.i < b.len() {
                if b[self.i] == b'\n' && self.quote != Quote::Open {
                    to = Some(self.i);
                    self.quote = Quote::Start;
                } else {
                    self.quote = self.quote.next(b[self.i], sep);
                }
                self.i += 1;
            }
            let to = match to {
                Some(t) => t,
                None if end && from < b.len() => {
                    self.cut = self.quote == Quote::Open;
                    b.len()
                }
                None => return None,
            };
            self.start = None;
            if let Some(r) = trimmed(b, from..to) {
                return Some(r);
            }
        }
    }

    fn value(&mut self, b: &[u8], end: bool) -> Option<Range<usize>> {
        while self.i < b.len() {
            let c = b[self.i];
            if let Some(from) = self.start {
                if self.walk.ends(c) {
                    self.i += usize::from(matches!(b[from], b'{' | b'[' | b'"'));
                    self.start = None;
                    return Some(from..self.i);
                }
            } else if self.open.last() == Some(&b'{') {
                if let Some(r) = self.around(b, c) {
                    return Some(r);
                }
                continue;
            } else if self.open.is_empty() && self.opens(c) {
                self.open.push(c);
                self.object = (c == b'{').then_some(self.i);
                self.before = self.beside.len();
                self.part = Part::Name;
            } else if c == b']' && !self.open.is_empty() {
                self.open.pop();
                self.part = Part::Name;
            } else if c != b',' && !c.is_ascii_whitespace() && !matches!(c, 0xEF | 0xBB | 0xBF) {
                // Whatever it is: nothing here is left out.
                self.start = Some(self.i);
                self.walk = Walk::default();
                self.walk.ends(c);
            }
            self.i += 1;
        }
        if !end {
            return None;
        }
        self.cut |= self.start.is_some() && (self.walk.depth > 0 || self.walk.string);
        // An object that never came to its list, or a cut record.
        let from = self.object.take().or(self.start.take())?;
        trimmed(b, from..b.len())
    }

    /// True if this byte, outside everything, opens what holds the records.
    fn opens(&self, c: u8) -> bool {
        match &self.shape {
            Shape::List(p) => c == if p.is_empty() { b'[' } else { b'{' },
            _ => false,
        }
    }

    /// One byte of an object around the list; the object itself, if it ends
    /// without one.
    fn around(&mut self, b: &[u8], c: u8) -> Option<Range<usize>> {
        let Shape::List(path) = &self.shape else {
            return None;
        };
        let depth = self.open.len();
        match &self.part {
            Part::Named(from) => {
                if self.walk.ends(c) {
                    let name = String::from_utf8_lossy(&b[from + 1..self.i]).into_owned();
                    self.part = Part::Value(name);
                }
            }
            Part::Beside(closes) => {
                if self.walk.ends(c) {
                    let closes = *closes;
                    self.part = Part::Name;
                    if !closes {
                        // This byte is not of the value.
                        return None;
                    }
                }
            }
            _ if c.is_ascii_whitespace() || matches!(c, b',' | b':') => {}
            _ if c == b'}' => {
                self.i += 1;
                self.open.pop();
                self.part = Part::Name;
                let whole = self.object.filter(|_| self.open.is_empty())?;
                self.object = None;
                self.beside.truncate(self.before);
                return Some(whole..self.i);
            }
            Part::Name if c == b'"' => {
                self.part = Part::Named(self.i);
                self.walk = Walk::default();
                self.walk.ends(c);
            }
            Part::Value(name)
                if path[depth - 1].eq_ignore_ascii_case(name)
                    && c == if depth == path.len() { b'[' } else { b'{' } =>
            {
                self.open.push(c);
                self.part = Part::Name;
                if c == b'[' {
                    self.object = None;
                }
            }
            part => {
                let name = match part {
                    Part::Value(name) => [&path[..depth - 1], std::slice::from_ref(name)]
                        .concat()
                        .join("."),
                    _ => "(damaged)".into(),
                };
                if self.beside.len() < BESIDE && !self.beside.contains(&name) {
                    self.beside.push(name);
                }
                self.part = Part::Beside(matches!(c, b'{' | b'[' | b'"'));
                self.walk = Walk::default();
                self.walk.ends(c);
            }
        }
        self.i += 1;
        None
    }

    /// The names of what stands beside the records in the file; the last is
    /// `...` if there is more.
    pub fn beside(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.beside.iter().map(|n| &**n).collect();
        if out.len() == BESIDE {
            out[BESIDE - 1] = "...";
        }
        out
    }

    /// True if the file ended where its brackets close.
    pub fn closed(&self) -> bool {
        self.open.is_empty() && !self.cut
    }
}

fn trimmed(b: &[u8], mut r: Range<usize>) -> Option<Range<usize>> {
    while r.start < r.end && b[r.start].is_ascii_whitespace() {
        r.start += 1;
    }
    while r.start < r.end && b[r.end - 1].is_ascii_whitespace() {
        r.end -= 1;
    }
    (!r.is_empty()).then_some(r)
}
