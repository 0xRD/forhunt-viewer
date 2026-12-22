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
    /// A list found by a name that says little: what stands beside it may
    /// matter.
    pub fn loose(&self) -> Option<&str> {
        match self {
            Shape::List(p) => p
                .first()
                .filter(|n| !RECORDS.contains(&&*n.to_ascii_lowercase()))
                .map(|n| &**n),
            _ => None,
        }
    }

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

/// The shape of a file from its start; `whole` if that is all of it.
pub fn shape(head: &[u8], whole: bool) -> Option<Shape> {
    let head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let at = skip(head, 0);
    match head.get(at)? {
        b'[' => match head.get(skip(head, at + 1)) {
            Some(b'{') => Some(Shape::List(Vec::new())),
            _ => None,
        },
        b'{' => object(head, at, whole),
        _ => csv_shape(head),
    }
}

fn skip(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        i += 1;
    }
    i
}

fn object(head: &[u8], at: usize, whole: bool) -> Option<Shape> {
    let (lists, end) = lists(head, at)?;
    let named = |names: &[&str]| {
        let mut l = lists.iter();
        l.find(|p| names.contains(&&*p[0].to_ascii_lowercase()))
            .cloned()
    };
    if let Some(p) = named(RECORDS) {
        return Some(Shape::List(p));
    }
    let Some(end) = end else {
        // Longer than the head.
        if whole {
            return None;
        }
        return Some(match named(LISTS) {
            Some(p) => Shape::List(p),
            None if head[at..].contains(&b'\n') => Shape::Values,
            None => Shape::Lines,
        });
    };
    let first = &head[at..end];
    let value = parse(std::str::from_utf8(first).ok()?)?;
    // A CloudTrail event has a list `resources` of its own.
    let named = |names| named(names).filter(|_| crate::cloud::source(&value).is_none());
    let mut next = end;
    if head.get(next) == Some(&b',') {
        next += 1;
    }
    while matches!(head.get(next), Some(b' ' | b'\t' | b'\r')) {
        next += 1;
    }
    match head.get(next) {
        None | Some(b'\n') if skip(head, next) == head.len() && whole => Some(match named(LISTS) {
            Some(p) => Shape::List(p),
            None => Shape::Values,
        }),
        None | Some(b'\n') if !first.contains(&b'\n') => Some(Shape::Lines),
        None | Some(b'\n' | b'{') => Some(Shape::Values),
        _ => None,
    }
}

/// The members of the object at `at` that are lists of objects, by their
/// names, and where it ends if the head has all of it.
#[allow(clippy::type_complexity)]
fn lists(b: &[u8], at: usize) -> Option<(Vec<Vec<String>>, Option<usize>)> {
    let mut out = Vec::new();
    let mut i = skip(b, at + 1);
    if b.get(i) == Some(&b'}') {
        return Some((out, Some(i + 1)));
    }
    loop {
        i = skip(b, i);
        let Some(q) = b.get(i) else {
            return Some((out, None));
        };
        if *q != b'"' {
            return None;
        }
        let Some(end) = past(b, i) else {
            return Some((out, None));
        };
        let key = String::from_utf8_lossy(&b[i + 1..end - 1]).into_owned();
        i = skip(b, end);
        match b.get(i) {
            Some(b':') => i = skip(b, i + 1),
            Some(_) => return None,
            None => return Some((out, None)),
        }
        match b.get(i) {
            Some(b'[') if b.get(skip(b, i + 1)) == Some(&b'{') => out.push(vec![key]),
            // An answer of Elasticsearch: {"hits":{"hits":[...]}}.
            Some(b'{') if key == "hits" => {
                if let Some((inner, _)) = lists(b, i)
                    && inner.iter().any(|p| p[..] == ["hits"])
                {
                    out.push(vec![key.clone(), key]);
                }
            }
            _ => {}
        }
        let Some(end) = past(b, i) else {
            return Some((out, None));
        };
        i = skip(b, end);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => return Some((out, Some(i + 1))),
            Some(_) => return None,
            None => return Some((out, None)),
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

/// The cells of a CSV row.
pub fn cells(row: &str, sep: u8) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    let mut chars = row.chars().peekable();
    while let Some(c) = chars.next() {
        let last = out.last_mut().expect("never empty");
        if quoted {
            if c != '"' {
                last.push(c);
            } else if chars.peek() == Some(&'"') {
                chars.next();
                last.push('"');
            } else {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if c == sep as char {
            out.push(String::new());
        } else {
            last.push(c);
        }
    }
    out
}

/// Gives the records of a file read piece by piece.
pub struct Splitter {
    shape: Shape,
    /// Next byte to look at, and where the record being read starts.
    i: usize,
    start: Option<usize>,
    walk: Walk,
    /// Outside the records: the open brackets, and the last name read in
    /// each open object.
    open: Vec<(u8, String)>,
    /// The string being read outside the records starts here.
    name: Option<usize>,
    /// A CSV cell is open.
    quoted: bool,
    /// CSV: the header is still to come.
    header: bool,
    /// The file ended inside a record.
    cut: bool,
}

impl Splitter {
    pub fn new(shape: Shape) -> Splitter {
        Splitter {
            header: matches!(shape, Shape::Csv(..)),
            shape,
            i: 0,
            start: None,
            walk: Walk::default(),
            open: Vec::new(),
            name: None,
            quoted: false,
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
        let n = self.start.or(self.name).unwrap_or(self.i);
        self.i -= n;
        self.start = self.start.map(|_| 0);
        self.name = self.name.map(|_| 0);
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
        loop {
            let from = *self.start.get_or_insert(self.i);
            let mut to = None;
            while to.is_none() && self.i < b.len() {
                match b[self.i] {
                    b'"' => self.quoted = !self.quoted,
                    b'\n' if !self.quoted => to = Some(self.i),
                    _ => {}
                }
                self.i += 1;
            }
            let to = match to {
                Some(t) => t,
                None if end && from < b.len() => b.len(),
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
                    let whole = matches!(b[from], b'{' | b'[' | b'"');
                    self.i += usize::from(whole);
                    self.start = None;
                    return Some(from..self.i);
                }
            } else if let Some(from) = self.name {
                if self.walk.ends(c) {
                    self.name = None;
                    if let Some((b'{', name)) = self.open.last_mut()
                        && b.get(from) == Some(&b'"')
                    {
                        *name = String::from_utf8_lossy(&b[from + 1..self.i]).into_owned();
                    }
                }
            } else if self.inside()
                && !matches!(c, b']' | b'}' | b',' | b':')
                && !c.is_ascii_whitespace()
                && !matches!(c, 0xEF | 0xBB | 0xBF)
            {
                self.start = Some(self.i);
                self.walk = Walk::default();
                self.walk.ends(c);
            } else {
                match c {
                    b'{' | b'[' => self.open.push((c, String::new())),
                    b'}' | b']' => {
                        self.open.pop();
                    }
                    b'"' => {
                        self.name = Some(self.i);
                        self.walk = Walk::default();
                        self.walk.ends(c);
                    }
                    _ => {}
                }
            }
            self.i += 1;
        }
        let from = self.start.filter(|_| end)?;
        self.start = None;
        self.cut = self.walk.depth > 0 || self.walk.string;
        trimmed(b, from..b.len())
    }

    /// True where a record may start.
    fn inside(&self) -> bool {
        match &self.shape {
            Shape::List(path) => {
                self.open.len() == path.len() + 1
                    && self.open.last().is_some_and(|(c, _)| *c == b'[')
                    && path
                        .iter()
                        .zip(&self.open)
                        .all(|(p, (c, name))| *c == b'{' && p == name)
            }
            _ => self.open.is_empty(),
        }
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
