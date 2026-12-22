//! The containers firewall logs come in: syslog headers, `key=value` lists,
//! CEF, LEEF and quoted CSV.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::time::{self, Stamp};

/// What a syslog relay wrote before the message.
#[derive(Default, Clone, Copy)]
pub struct Header<'a> {
    pub stamp: Option<Stamp>,
    pub host: &'a str,
    /// `filterlog` in `filterlog[123]:`.
    pub prog: &'a str,
    /// The rest of the line.
    pub body: &'a str,
}

/// Splits off a syslog header (RFC 3164, RFC 5424, or just a date). A line
/// without one is all body.
pub fn header(line: &str) -> Header<'_> {
    let h = one_header(line);
    // `Mar  1 12:00:05 relay Mar 01 2024 17:00:00 fw1 : text`: the device's
    // own header behind the relay's. Its time is the event's, unless only the
    // relay's names its zone.
    if h.prog.is_empty()
        && !h.host.is_empty()
        && time::any(h.body).is_some()
        && let inner = one_header(h.body)
        && let (Some(own), Some(relay)) = (inner.stamp, h.stamp)
        && !(inner.host.is_empty() && inner.prog.is_empty())
    {
        let known = own.offset.is_some() || relay.offset.is_none();
        return Header {
            stamp: Some(if known { own } else { relay }),
            ..inner
        };
    }
    h
}

fn one_header(line: &str) -> Header<'_> {
    let line = line.trim_start_matches('\u{feff}').trim();
    let mut s = line;
    if let Some(t) = s.strip_prefix('<')
        && let Some(i) = t.find('>')
        && (1..=3).contains(&i)
        && t.as_bytes()[..i].iter().all(u8::is_ascii_digit)
    {
        s = t[i + 1..].trim_start_matches([' ', ':']);
    }
    let v5424 = s.strip_prefix("1 ").map(str::trim_start);
    if let Some(t) = v5424
        && let Some((st, rest)) = time::iso(t)
        && rest.starts_with(' ')
    {
        let mut it = rest[1..].splitn(5, ' ');
        let mut next = || it.next().unwrap_or("");
        let (host, app, _, _, body) = (next(), next(), next(), next(), next());
        return Header {
            stamp: Some(st),
            host: nil(host),
            prog: nil(app).trim_end_matches(':'),
            body: structured_data(body),
        };
    }
    let Some((st, rest)) = time::any(s) else {
        return Header {
            body: s,
            ..Header::default()
        };
    };
    let mut h = Header {
        stamp: Some(st),
        body: rest.trim_start_matches([' ', ':']),
        ..Header::default()
    };
    // `10:15:30 BST: text`
    let (zone, after) = word(h.body);
    if time::is_zone_name(zone.trim_end_matches(':')) {
        h.body = after.trim_start_matches([' ', ':']);
    }
    // `host prog[pid]: body`, `host: body`, `prog: body`, `host body`.
    let (a, after) = word(h.body);
    if let Some(p) = program(a) {
        (h.prog, h.body) = (p, after);
    } else if is_host(a) {
        (h.host, h.body) = (a, after);
        let (b, after) = word(h.body);
        if let Some(p) = program(b) {
            (h.prog, h.body) = (p, after);
        }
    }
    h
}

/// What follows the structured data of an RFC 5424 line: `-`, or elements
/// like `[meta sequenceId="1"]` (OPNsense). Devices that write their whole
/// message as such an element keep it.
fn structured_data(s: &str) -> &str {
    if let Some(t) = s.strip_prefix("- ") {
        return t;
    }
    let b = s.as_bytes();
    let mut i = 0;
    while b.get(i) == Some(&b'[') {
        let (mut quoted, mut pair, mut j) = (false, false, i + 1);
        loop {
            match b.get(j) {
                Some(b'\\') if quoted => j += 1,
                Some(b'"') => {
                    pair |= !quoted && b[j - 1] == b'=';
                    quoted = !quoted;
                }
                Some(b']') if !quoted => break,
                Some(_) => {}
                None => return s,
            }
            j += 1;
        }
        // `[alice] Peer Connection Initiated`: text.
        if !pair {
            break;
        }
        i = j + 1;
    }
    let rest = s[i..].trim_start().trim_start_matches('\u{feff}');
    if rest.is_empty() { s } else { rest }
}

/// True if a format's own mark (`CEF:0|`, `%ASA-6-302013`) at byte `at` of
/// `line` is the device's, not text inside a value: a user name or a URL
/// must not pass for a line of another firewall.
pub(crate) fn leads(line: &str, at: usize) -> bool {
    let plain = |before: &str| {
        !before.contains(['"', '\''])
            && before.bytes().filter(|c| *c == b',').count() < 4
            && !before
                .as_bytes()
                .split(|c| matches!(c, b' ' | b',' | b'\t'))
                .any(at_key)
    };
    let before = &line[..at];
    let touches = before.bytes().next_back().is_none_or(|c| {
        matches!(c, b' ' | b'\t' | b',' | b':' | b'>' | b']' | b'-') || !c.is_ascii()
    });
    // The header itself can hold pairs (RFC 5424 structured data).
    touches
        && (plain(before) || {
            let body = header(line).body;
            let from = (body.as_ptr() as usize).saturating_sub(line.as_ptr() as usize);
            line.get(from..at).is_none_or(plain)
        })
}

/// [`leads`], and at most `words` words of the message come before: free
/// text without quotes can hold another vendor's mark as well.
pub(crate) fn early(line: &str, at: usize, words: usize) -> bool {
    let body = header(line).body;
    let from = (body.as_ptr() as usize).saturating_sub(line.as_ptr() as usize);
    // In the header itself: nobody else's words.
    let Some(before) = line.get(from..at) else {
        return true;
    };
    leads(line, at) && before.split_whitespace().count() <= words
}

fn nil(s: &str) -> &str {
    if s == "-" { "" } else { s }
}

fn word(s: &str) -> (&str, &str) {
    let (a, b) = s.split_once(' ').unwrap_or((s, ""));
    (a, b.trim_start())
}

/// `name[123]:`, `name:` or `/path/name:`.
fn program(w: &str) -> Option<&str> {
    let w = w.strip_suffix(':')?;
    let name = w.split('[').next().unwrap_or("");
    (!name.is_empty() && !w.contains(['=', ',', '"', '%', '|', '<'])).then_some(name)
}

fn is_host(w: &str) -> bool {
    !w.is_empty()
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/'))
}

pub type Pairs<'a> = Vec<(&'a str, Cow<'a, str>)>;

fn is_key(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'(' | b')' | b'/')
}

/// True if `s` starts with `name=`.
fn at_key(s: &[u8]) -> bool {
    let n = s.iter().take_while(|b| is_key(**b)).count();
    n > 0 && s.get(n) == Some(&b'=') && s[0].is_ascii_alphabetic()
}

/// `a=1 b="two words" c=three words d=` (or separated by commas): an
/// unquoted value runs up to the next `name=`. Text that is not a pair is
/// skipped.
pub fn pairs(s: &str) -> Pairs<'_> {
    read_pairs(s, false)
}

/// [`pairs`] of a device that escapes the quotes inside its values: `\"`
/// never ends one, so what a user typed cannot add fields.
pub fn escaped_pairs(s: &str) -> Pairs<'_> {
    read_pairs(s, true)
}

fn read_pairs(s: &str, escaped: bool) -> Pairs<'_> {
    // For `"` and `'`: no quote from here on closes a value.
    let mut open = [false; 2];
    let b = s.as_bytes();
    let mut out = Pairs::new();
    // `<134>date=2026-03-02 time=...`: the priority touches the first pair.
    let mut i = match b.iter().position(|c| *c == b'>') {
        Some(n @ 2..=4) if b[0] == b'<' && b[1..n].iter().all(u8::is_ascii_digit) => n + 1,
        _ => 0,
    };
    let sep = |c: u8| c == b' ' || c == b',' || c == b'\t';
    while i < b.len() {
        if sep(b[i]) {
            i += 1;
            continue;
        }
        if !at_key(&b[i..]) {
            // Not a pair: on to the next word.
            while i < b.len() && !sep(b[i]) {
                i += 1;
            }
            continue;
        }
        let eq = i + b[i..].iter().position(|c| *c == b'=').unwrap_or(0);
        let key = &s[i..eq];
        i = eq + 1;
        match b.get(i) {
            Some(&q @ (b'"' | b'\'')) => {
                let end = escaped
                    .then(|| escaped_end(b, i, q))
                    .flatten()
                    .unwrap_or_else(|| quoted_end(b, i, q, &mut open[usize::from(q == b'"')]));
                let v = &s[i + 1..end];
                out.push((key, unescape(v)));
                i = (end + 1).min(b.len());
            }
            _ => {
                let mut e = i;
                while e < b.len() {
                    if sep(b[e]) {
                        let mut n = e;
                        while n < b.len() && sep(b[n]) {
                            n += 1;
                        }
                        if n >= b.len() || at_key(&b[n..]) {
                            break;
                        }
                        e = n;
                    } else {
                        e += 1;
                    }
                }
                out.push((key, Cow::Borrowed(s[i..e].trim())));
                i = e;
            }
        }
    }
    out
}

/// The closing quote of the value opened at `i`: the first one followed by
/// a separator and a key, or by the end; else the first before a separator.
/// (Devices do not all escape the quotes inside their values.) `open` is set
/// once a search reached the end of the line for nothing: later ones would
/// too, and a line full of quotes would take quadratic time.
fn quoted_end(b: &[u8], i: usize, q: u8, open: &mut bool) -> usize {
    let mut fallback = None;
    let mut j = i + 1;
    while j < b.len() {
        if b[j] == b'\\' && b.get(j + 1) == Some(&q) && !closes(b, j + 1) {
            j += 2;
            continue;
        }
        if b[j] == q {
            if closes(b, j) {
                return j;
            }
            if fallback.is_none() && matches!(b.get(j + 1), Some(b' ' | b',' | b'\t')) {
                fallback = Some(j);
                if *open {
                    break;
                }
            }
        }
        j += 1;
    }
    *open = true;
    fallback.unwrap_or(b.len())
}

/// The first quote after `i` that no backslash escapes, if a value can end
/// there.
fn escaped_end(b: &[u8], i: usize, q: u8) -> Option<usize> {
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 1,
            c if c == q => return closes(b, j).then_some(j),
            _ => {}
        }
        j += 1;
    }
    None
}

fn closes(b: &[u8], j: usize) -> bool {
    let rest = &b[j + 1..];
    let n = rest
        .iter()
        .take_while(|c| matches!(c, b' ' | b',' | b'\t' | b';'))
        .count();
    n == rest.len() || (n > 0 && at_key(&rest[n..]))
}

/// `\"`, `\\` and `\=` unescaped; other backslashes (Windows paths) stay.
fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('\\') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (c, it.peek()) {
            ('\\', Some(&n @ ('"' | '\\' | '\'' | '=' | '|'))) => {
                out.push(n);
                it.next();
            }
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// A CEF or LEEF message: its header fields and its extension.
pub struct Event<'a> {
    pub vendor: Cow<'a, str>,
    pub product: Cow<'a, str>,
    /// Signature / event id.
    pub id: Cow<'a, str>,
    pub name: Cow<'a, str>,
    pub severity: &'a str,
    pub ext: Pairs<'a>,
}

/// Splits `n` header fields at unescaped `|`; the last item is the rest.
fn header_fields(s: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let b = s.as_bytes();
    let (mut out, mut from, mut i) = (Vec::with_capacity(n), 0, 0);
    while i < b.len() && out.len() < n {
        match b[i] {
            b'\\' => i += 1,
            b'|' => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    (out.len() == n).then(|| (out, &s[from..]))
}

/// What follows `tag`. Some relays take `CEF:` for the program's name and
/// drop it: the message then starts with the version.
fn start<'a>(line: &'a str, tag: &str, versions: &[&str]) -> Option<&'a str> {
    if let Some(i) = line.find(tag)
        && leads(line, i)
    {
        return Some(&line[i + tag.len()..]);
    }
    if !line.contains('|') {
        return None;
    }
    let b = header(line).body;
    versions.iter().any(|v| b.starts_with(v)).then_some(b)
}

/// The CEF message in a line (`CEF:0|vendor|product|version|id|name|sev|k=v`).
pub fn cef(line: &str) -> Option<Event<'_>> {
    let (h, ext) = header_fields(start(line, "CEF:", &["0|", "1|"])?, 7)?;
    if !h[0].trim().bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Event {
        vendor: unescape(h[1].trim()),
        product: unescape(h[2].trim()),
        id: unescape(h[4]),
        name: unescape(h[5]),
        severity: h[6],
        ext: labelled(cef_ext(ext)),
    })
}

/// Extension pairs: a value runs up to the next ` key=`; `\=` is escaped.
fn cef_ext(s: &str) -> Pairs<'_> {
    let b = s.as_bytes();
    let mut keys: Vec<(usize, usize)> = Vec::new();
    for (eq, _) in s.match_indices('=') {
        let from = b[..eq]
            .iter()
            .rposition(|c| !is_key(*c))
            .map_or(0, |i| i + 1);
        let start = from == 0 || b[from - 1] == b' ' || b[from - 1] == b'\t';
        if start && from < eq && at_key(&b[from..]) {
            keys.push((from, eq));
        }
    }
    let mut out = Pairs::with_capacity(keys.len());
    for (i, &(k, eq)) in keys.iter().enumerate() {
        let end = keys.get(i + 1).map_or(s.len(), |n| n.0);
        let mut v = s[eq + 1..end].trim();
        // SonicWall quotes its values.
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            v = &v[1..v.len() - 1];
        }
        out.push((&s[k..eq], unescape(v)));
    }
    out
}

/// `cs1Label=Rule Name cs1=web`: the pair `Rule Name` = `web`. Labels
/// without a value, and values without a label, stay as they are.
fn labelled(p: Pairs<'_>) -> Pairs<'_> {
    if !p.iter().any(|(k, _)| k.ends_with("Label")) {
        return p;
    }
    let keys: HashSet<&str> = p.iter().map(|(k, _)| *k).collect();
    let mut labels: HashMap<&str, &str> = HashMap::new();
    for (k, l) in &p {
        if let Some(base) = k.strip_suffix("Label")
            && !l.is_empty()
        {
            labels.entry(base).or_insert(l);
        }
    }
    let mut out = Pairs::with_capacity(p.len());
    for (k, v) in &p {
        if k.strip_suffix("Label").is_some_and(|b| keys.contains(b)) {
            continue;
        }
        match labels.get(k) {
            // The value carries its label; the caller sees "label\u{1f}value".
            Some(l) => out.push((k, Cow::Owned(format!("{l}\u{1f}{v}")))),
            None => out.push((k, v.clone())),
        }
    }
    out
}

/// The LEEF message in a line. Attributes are separated by tabs, by the
/// character LEEF 2.0 names, or by the `#011` rsyslog writes for a tab.
pub fn leef(line: &str) -> Option<Event<'_>> {
    let s = start(line, "LEEF:", &["1.0|", "2.0|"])?;
    let two = s.starts_with('2');
    let (h, mut ext) = header_fields(s, 5)?;
    let mut sep = String::from("\t");
    if two && let Some((d, rest)) = ext.split_once('|') {
        // `^`, `x09`, `0x7c` or nothing.
        let hex = d.trim_start_matches("0x").trim_start_matches('x');
        if d.is_empty() || d.chars().count() == 1 || hex.len() < d.len() {
            ext = rest;
            if d.chars().count() == 1 {
                sep = d.to_string();
            } else if let Some(c) = u8::from_str_radix(hex, 16).ok().filter(u8::is_ascii) {
                sep = char::from(c).to_string();
            }
        }
    }
    let sep = sep.as_str();
    let sep = if !ext.contains(sep) && ext.contains("#011") {
        "#011"
    } else {
        sep
    };
    let ext: Pairs =
        if !two && !ext.contains(sep) && ext.split('|').skip(1).any(|p| at_key(p.as_bytes())) {
            // Palo Alto documents `|` between attributes; a value may hold one.
            let mut out = Pairs::new();
            for part in ext.split('|') {
                match part.split_once('=') {
                    Some((k, v)) if at_key(part.as_bytes()) => {
                        out.push((k, Cow::Borrowed(v.trim())));
                    }
                    _ => {
                        if let Some((_, v)) = out.last_mut() {
                            let v = v.to_mut();
                            v.push('|');
                            v.push_str(part);
                        }
                    }
                }
            }
            out
        } else if ext.contains(sep) {
            ext.split(sep)
                .filter_map(|p| p.split_once('='))
                .map(|(k, v)| (k.trim(), Cow::Borrowed(v.trim())))
                .collect()
        } else {
            pairs(ext)
        };
    Some(Event {
        vendor: unescape(h[1].trim()),
        product: unescape(h[2].trim()),
        id: unescape(h[4]),
        name: Cow::Borrowed(""),
        severity: "",
        ext,
    })
}

/// Fields of a comma-separated line with `"` quotes (`""` for a quote).
pub fn csv(s: &str) -> Vec<Cow<'_, str>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(64);
    let mut i = 0;
    loop {
        if b.get(i) == Some(&b'"') {
            let mut j = i + 1;
            let mut doubled = false;
            while j < b.len() {
                if b[j] == b'"' {
                    if b.get(j + 1) == Some(&b'"') {
                        doubled = true;
                        j += 1;
                    } else {
                        break;
                    }
                }
                j += 1;
            }
            let v = &s[i + 1..j.min(b.len())];
            // Anything between the closing quote and the comma is kept.
            let end = b[j.min(b.len())..]
                .iter()
                .position(|c| *c == b',')
                .map_or(b.len(), |n| j + n);
            let tail = s.get(j + 1..end).unwrap_or("");
            let v = if doubled {
                Cow::Owned(v.replace("\"\"", "\""))
            } else {
                Cow::Borrowed(v)
            };
            out.push(if tail.is_empty() {
                v
            } else {
                Cow::Owned(format!("{v}{tail}"))
            });
            i = end;
        } else {
            let end = b[i..]
                .iter()
                .position(|c| *c == b',')
                .map_or(b.len(), |n| i + n);
            out.push(Cow::Borrowed(&s[i..end]));
            i = end;
        }
        if i >= b.len() {
            return out;
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(s: &str) -> Vec<(String, String)> {
        pairs(s)
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into_owned()))
            .collect()
    }

    fn p(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn key_values() {
        assert_eq!(
            kv(r#"a=1 b="two words" c=Default Network d= e="" f='x y'"#),
            [
                p("a", "1"),
                p("b", "two words"),
                p("c", "Default Network"),
                p("d", ""),
                p("e", ""),
                p("f", "x y")
            ]
        );
        assert_eq!(
            kv(r#"date=2024-03-01,time=12:00:00,vd="root",n=3"#),
            [
                p("date", "2024-03-01"),
                p("time", "12:00:00"),
                p("vd", "root"),
                p("n", "3")
            ]
        );
        // Quotes inside a value, escaped or not; a path before the quote.
        assert_eq!(
            kv(r#"m="say "hi" now" u="DOM\" z=1"#),
            [p("m", "say \"hi\" now"), p("u", "DOM\\"), p("z", "1")]
        );
        assert_eq!(kv(r#"m="a \" b" n=1"#), [p("m", "a \" b"), p("n", "1")]);
        // Cut short.
        assert_eq!(kv(r#"a=1 m="cut he"#), [p("a", "1"), p("m", "cut he")]);
        // A URL's own `=` is no key.
        assert_eq!(
            kv("url=http://x/?a=b&c=d n=1"),
            [p("url", "http://x/?a=b&c=d"), p("n", "1")]
        );
    }

    #[test]
    fn syslog_headers() {
        let h = header("<134>Jul  3 19:10:30 fw01 filterlog[72237]: 1,2,3");
        assert_eq!((h.host, h.prog, h.body), ("fw01", "filterlog", "1,2,3"));
        let h = header("<134>1 2021-07-03T19:10:14.5-05:00 fw01 filterlog 72 - - 1,2,3");
        assert_eq!((h.host, h.prog, h.body), ("fw01", "filterlog", "1,2,3"));
        let h = header("Jul  3 19:10:30 openvpn[1]: hello");
        assert_eq!((h.host, h.prog, h.body), ("", "openvpn", "hello"));
        let h = header("Oct 30 09:46:12 1,2012/10/30 09:46:12,x");
        assert_eq!((h.host, h.prog), ("", ""));
        assert_eq!(header("plain text").body, "plain text");
        assert!(header("").stamp.is_none());
    }

    #[test]
    fn cef_and_leef() {
        let e = cef(r"x CEF:0|A\|B|P|1|42|na\\me|5|src=192.0.2.1 msg=a\=b c=d cs1=web cs1Label=Rule Name request=http://x/?q\=1").unwrap();
        assert_eq!((&*e.vendor, &*e.name, &*e.id), ("A|B", "na\\me", "42"));
        assert_eq!(e.ext[1], ("msg", "a=b".into()));
        assert_eq!(e.ext[3], ("cs1", "Rule Name\u{1f}web".into()));
        assert_eq!(e.ext[4].1, "http://x/?q=1");
        let e = leef("LEEF:1.0|V|P|1|7|src=192.0.2.1\tpolicy=Any From\tdisp=Allow").unwrap();
        assert_eq!(e.ext[1], ("policy", "Any From".into()));
        let e = leef("LEEF:2.0|V|P|1|7|^|a=1^b=2").unwrap();
        assert_eq!(e.ext.len(), 2);
        assert!(cef("CEF:0|a|b").is_none());
    }

    #[test]
    fn csv_fields() {
        assert_eq!(
            csv(r#"1,"a,b","say ""x""",,z"#),
            ["1", "a,b", "say \"x\"", "", "z"]
        );
        assert_eq!(csv(""), [""]);
        assert_eq!(csv("\"open"), ["open"]);
        assert_eq!(csv("a,"), ["a", ""]);
    }
}
