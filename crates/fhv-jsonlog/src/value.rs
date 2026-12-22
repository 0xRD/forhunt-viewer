//! A JSON value as it is written: the order of the members, members given
//! twice and the digits of the numbers are kept, which general parsers do
//! not all do. A lone surrogate becomes U+FFFD instead of an error.

use std::borrow::Cow;

#[derive(Clone, Debug, PartialEq)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    /// The digits as written.
    Num(Cow<'a, str>),
    Str(Cow<'a, str>),
    Arr(Vec<Value<'a>>),
    Obj(Members<'a>),
}

pub type Members<'a> = Vec<(Cow<'a, str>, Value<'a>)>;

/// Nesting beyond this is refused: the parser calls itself.
const DEPTH: usize = 128;

/// Reads one value and nothing else around it but blanks.
pub fn parse(s: &str) -> Option<Value<'_>> {
    let mut p = Parser { s, i: 0 };
    let v = p.value(0)?;
    p.blanks();
    (p.i == s.len()).then_some(v)
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, b: u8) -> Option<()> {
        (self.peek()? == b).then(|| self.i += 1)
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        if depth > DEPTH {
            return None;
        }
        self.blanks();
        match self.peek()? {
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                self.blanks();
                if self.eat(b'}').is_some() {
                    return Some(Value::Obj(out));
                }
                loop {
                    self.blanks();
                    let k = self.string()?;
                    self.blanks();
                    self.eat(b':')?;
                    out.push((k, self.value(depth + 1)?));
                    self.blanks();
                    if self.eat(b',').is_none() {
                        self.eat(b'}')?;
                        return Some(Value::Obj(out));
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut out = Vec::new();
                self.blanks();
                if self.eat(b']').is_some() {
                    return Some(Value::Arr(out));
                }
                loop {
                    out.push(self.value(depth + 1)?);
                    self.blanks();
                    if self.eat(b',').is_none() {
                        self.eat(b']')?;
                        return Some(Value::Arr(out));
                    }
                }
            }
            b'"' => self.string().map(Value::Str),
            _ => {
                let rest = &self.s[self.i..];
                let n = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                    .count();
                self.i += n;
                match &rest[..n] {
                    "null" => Some(Value::Null),
                    "true" => Some(Value::Bool(true)),
                    "false" => Some(Value::Bool(false)),
                    w => (w.parse::<f64>().is_ok()).then(|| Value::Num(w.into())),
                }
            }
        }
    }

    fn string(&mut self) -> Option<Cow<'a, str>> {
        self.eat(b'"')?;
        let from = self.i;
        let b = self.s.as_bytes();
        let mut out = String::new();
        // Up to here is in `out`; quotes and backslashes are ASCII, so the
        // cuts are at character boundaries.
        let mut copied = from;
        loop {
            match *b.get(self.i)? {
                b'"' => {
                    let part = &self.s[copied..self.i];
                    self.i += 1;
                    return Some(if copied == from {
                        Cow::Borrowed(part)
                    } else {
                        out.push_str(part);
                        Cow::Owned(out)
                    });
                }
                b'\\' => {
                    out.push_str(&self.s[copied..self.i]);
                    self.i += 2;
                    match *b.get(self.i - 1)? {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        c @ (b'"' | b'\\' | b'/') => out.push(c as char),
                        b'u' => out.push(self.escaped()?),
                        _ => return None,
                    }
                    copied = self.i;
                }
                _ => self.i += 1,
            }
        }
    }

    fn hex(&mut self) -> Option<u32> {
        let h = self.s.as_bytes().get(self.i..self.i + 4)?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let v = u32::from_str_radix(&self.s[self.i..self.i + 4], 16).ok()?;
        self.i += 4;
        Some(v)
    }

    /// After `\u`: one character, of two escapes if need be.
    fn escaped(&mut self) -> Option<char> {
        let a = self.hex()?;
        if (0xD800..0xDC00).contains(&a) && self.s.as_bytes()[self.i..].starts_with(b"\\u") {
            let back = self.i;
            self.i += 2;
            let b = self.hex()?;
            if (0xDC00..0xE000).contains(&b) {
                return char::from_u32(0x10000 + ((a - 0xD800) << 10) + (b - 0xDC00));
            }
            self.i = back;
        }
        Some(char::from_u32(a).unwrap_or('\u{FFFD}'))
    }
}

impl<'a> Value<'a> {
    /// A member, whatever the case of its name: the same log comes as
    /// `userPrincipalName` and `UserPrincipalName`.
    pub fn get(&self, name: &str) -> Option<&Value<'a>> {
        match self {
            Value::Obj(m) => m
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// `status.errorCode`: a member of a member.
    pub fn at(&self, path: &str) -> Option<&Value<'a>> {
        path.split('.').try_fold(self, |v, k| v.get(k))
    }

    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// The elements of an array.
    pub fn items(&self) -> &[Value<'a>] {
        match self {
            Value::Arr(v) => v,
            _ => &[],
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Value::Null => true,
            Value::Str(s) => s.trim().is_empty(),
            Value::Arr(v) => v.is_empty(),
            Value::Obj(m) => m.is_empty(),
            _ => false,
        }
    }

    /// A string, number or boolean as text; `""` for the rest.
    pub fn text(&self) -> &str {
        match self {
            Value::Str(s) => s,
            Value::Num(n) => n,
            Value::Bool(true) => "true",
            Value::Bool(false) => "false",
            _ => "",
        }
    }

    /// As one cell: text as it is, a list of texts separated by commas,
    /// the rest as JSON.
    pub fn cell(&self) -> Cow<'_, str> {
        match self {
            Value::Arr(v)
                if v.iter()
                    .all(|v| !matches!(v, Value::Arr(_) | Value::Obj(_))) =>
            {
                match &v[..] {
                    [one] => one.text().into(),
                    v => v
                        .iter()
                        .map(Value::text)
                        .collect::<Vec<_>>()
                        .join(", ")
                        .into(),
                }
            }
            Value::Arr(_) | Value::Obj(_) if !self.is_empty() => self.json().into(),
            _ => self.text().into(),
        }
    }

    pub fn json(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(_) | Value::Num(_) => out.push_str(self.text()),
            Value::Str(s) => quote(s, out),
            Value::Arr(v) => {
                out.push('[');
                for (i, v) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Value::Obj(m) => {
                out.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    quote(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The same JSON on one line: line breaks and the blanks around them are
/// dropped, outside strings only.
pub fn one_line(s: &str) -> Cow<'_, str> {
    if !s.contains(['\n', '\r']) {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let (mut string, mut escaped) = (false, false);
    for c in s.chars() {
        if string {
            string = escaped || c != '"';
            escaped = c == '\\' && !escaped;
        } else if c.is_ascii_whitespace() {
            continue;
        } else {
            string = c == '"';
        }
        out.push(c);
    }
    out.into()
}
