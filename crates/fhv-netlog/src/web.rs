//! Web servers (IIS, Apache, Nginx) and proxies (HAProxy, Squid).
//!
//! Much of these lines is written by the client: the URL, the user agent,
//! the referrer, even the user name. Every format is therefore read from the
//! start of the line, and what looks like another format inside a value is
//! left there.

use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Header};
use crate::time::{self, Stamp};
use crate::{F, Product, Record, blank, is_ip};

macro_rules! re {
    ($($n:ident = $r:expr;)*) => {
        $(static $n: LazyLock<Regex> = LazyLock::new(|| Regex::new($r).unwrap());)*
    };
}

re! {
    // Client, accept date, the rest.
    HAPROXY = r"^(\S+):(\d+) \[(\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d(?:\.\d+)?)\] (\S.*)$";
    // Frontend, backend/server, timers, status, bytes, two cookies, state,
    // connections, queues, captured headers, request, TLS details.
    HAPROXY_HTTP = r#"^(\S+) (\S+)/(\S+) ([-+\d]+(?:/[-+\d]+){4}) (-1|\d{3}) \+?(\d+) (\S+) (\S+) (\S{4}) (\d+(?:/\+?\d+){4}) (\d+/\d+)((?: \{[^}]*\}){0,2}) "([^"]*)"?(.*)$"#;
    HAPROXY_TCP = r"^(\S+) (\S+)/(\S+) ([-+\d]+/[-+\d]+/[-+\d]+) \+?(\d+) (\S{2}) (\d+(?:/\+?\d+){4}) (\d+/\d+)(.*)$";
    HAPROXY_ERROR = r"^([^\s/]+)/(\S+): (.+)$";
    HAPROXY_CONNECT = r"^Connect from (\S+):(\d+) to (\S+):(\d+) \(([^/)]*)/(\w+)\)";
    // Time, ms, client, result/status, bytes, method, URL, user,
    // hierarchy/peer, content type, what a custom format adds.
    SQUID = r"^(\d{9,10}\.\d{3}) +(-?\d+) (\S+) ([A-Z][A-Z_]+)/(\d{3}) (\d+) (\S+) (\S+) (\S+) ([A-Z][A-Z_0-9]*)/(\S+) (\S+)(.*)$";
    SQUID_CACHE = r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(?: (kid\d+))?\| ?(.*)$";
    SQUID_RESULT = r"^([A-Z][A-Z_]+):([A-Z][A-Z_0-9]*)$";
    NGINX_ERROR = r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(debug|info|notice|warn|error|crit|alert|emerg)\] (\d+)#\d+: (?:\*(\d+) )?(.*)$";
    // What nginx adds at the end of a message.
    NGINX_CONTEXT = r#"^, client: ([^,\s]+)(?:, server: ([^,]*))?(?:, request: "([^"]*)")?(?:, subrequest: "([^"]*)")?(?:, upstream: "([^"]*)")?(?:, host: "([^"]*)")?(?:, referrer: "([^"]*)")?$"#;
    NGINX_USER = r#"^user "(.*?)"(?:: password mismatch| was not found in )"#;
    APACHE_LEVEL = r"^\[(?:([a-z0-9_]*):)?(emerg|alert|crit|error|warn|notice|info|debug|trace[1-8])\] ?";
    APACHE_CONTEXT = r"^\[(pid|client|remote) (\[[^\]]*\](?::\d+)?|[^\]]*)\] ?";
    APACHE_USER = r"^(?:Digest: |auth_ldap authenticate: )?user [`']?(.*?)'?(?:: auth(?:entication|orization) failure for |: password mismatch| in realm .* not found| not found: | authentication failed; )";
    MODSEC_TAG = r#"\[(id|msg|severity|uri|hostname|unique_id|file|line|data) "((?:[^"\\]|\\.)*)"\]"#;
}

/// The columns a W3C extended log announces in its `#` lines. IIS writes
/// them again each time it starts, and they can change within a file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    software: String,
    /// `2026-03-02` of the `#Date:` line, for logs whose lines have a time
    /// only.
    date: String,
    fields: Vec<String>,
}

impl Layout {
    /// Reads a line starting with `#`.
    pub fn directive(&mut self, line: &str) {
        let line = line.trim_start_matches('\u{feff}').trim();
        if let Some(s) = line.strip_prefix("#Software:") {
            // A new header: its own `#Fields:` follows.
            *self = Layout {
                software: s.trim().to_string(),
                ..Layout::default()
            };
        } else if let Some(d) = line.strip_prefix("#Date:") {
            self.date = d.split_whitespace().next().unwrap_or("").to_string();
        } else if let Some(f) = line.strip_prefix("#Fields:") {
            self.fields = f.split_whitespace().map(str::to_string).collect();
            // The Windows firewall has its own reader; Exchange writes CSV.
            let known = |n: &str| self.fields.iter().any(|f| f == n);
            if !known("time") || !(known("c-ip") || known("cs-method") || known("sc-status")) {
                self.fields.clear();
            }
        }
    }

    /// One line in this layout; `None` if it does not have its columns (a
    /// cut line must not give shifted values).
    pub fn parse(&self, line: &str) -> Option<Record> {
        if self.fields.is_empty() {
            return None;
        }
        // An empty column between tabs is one too, so tabs come first.
        let line = line.trim_matches([' ', '\r', '\n']);
        let mut v: Vec<&str> = line.split('\t').collect();
        if v.len() != self.fields.len() && v.len() * 2 > self.fields.len() {
            // Tabs between columns, and one is missing.
            return None;
        }
        let line = line.trim();
        if v.len() != self.fields.len() {
            v = line.split_whitespace().collect();
        }
        if v.len() != self.fields.len() {
            v = Tokens(line).map(|t| t.text()).collect();
        }
        (v.len() == self.fields.len())
            .then(|| self.record(&v))
            .flatten()
    }

    fn record(&self, v: &[&str]) -> Option<Record> {
        let get = |n: &str| {
            let i = self.fields.iter().position(|f| f == n)?;
            Some(v[i]).filter(|v| !blank(v))
        };
        let date = get("date");
        let at = format!("{} {}", date.unwrap_or(&self.date), get("time")?);
        let (mut stamp, _) = time::iso(&at)?;
        // The format is defined in UTC, and IIS keeps to it.
        stamp.offset = Some(0);
        let iis = self.software.starts_with("Microsoft Internet Information");
        let http_sys = self.software.starts_with("Microsoft HTTP API");
        let product = if iis || http_sys {
            Product::Iis
        } else {
            Product::Other
        };
        let mut r = Record::new(product, &Header::default());
        if product == Product::Other {
            r.other = match &*self.software {
                "" => "W3C log".into(),
                s => s.into(),
            };
        }
        r.stamp = Some(stamp);
        r.set(F::Category, "web");
        if http_sys {
            r.set(F::LogType, "HTTPERR");
        }
        let (mut path, mut query, mut scheme, mut port) = ("", "", "", "");
        for (name, v) in self.fields.iter().zip(v) {
            if blank(v) {
                continue;
            }
            let f = match name.as_str() {
                "date" | "time" => continue,
                "c-ip" => F::SrcIp,
                "c-port" => F::SrcPort,
                "s-ip" | "r-ip" => F::DstIp,
                "s-port" | "r-port" => F::DstPort,
                "cs-username" => F::User,
                "cs-method" | "verb" => F::Method,
                "sc-status" => F::Status,
                "cs-host" | "cs(Host)" => F::Host,
                "cs(Referer)" => F::Referer,
                "s-computername" => F::Computer,
                "sc-bytes" => F::BytesReceived,
                "cs-bytes" => F::BytesSent,
                "s-action" => F::Action,
                "s-reason" => F::Message,
                "cs-uri" => F::Url,
                "cs(User-Agent)" => {
                    if iis {
                        r.set(F::UserAgent, &spaces(v));
                    } else {
                        r.set(F::UserAgent, v);
                    }
                    continue;
                }
                "time-taken" => {
                    r.set(F::Duration, &seconds(v));
                    continue;
                }
                "cs-uri-stem" | "cs-uri-path" => {
                    path = v;
                    continue;
                }
                "cs-uri-query" => {
                    query = v.trim_start_matches('?');
                    continue;
                }
                "cs-uri-scheme" => {
                    scheme = v;
                    continue;
                }
                "cs-uri-port" => {
                    port = v;
                    continue;
                }
                _ => {
                    r.more(name, v);
                    continue;
                }
            };
            // `s-ip` and `r-ip` in one log: the first stays.
            if r.has(f) {
                r.more(name, v);
            } else {
                r.set(f, v);
            }
        }
        if !r.has(F::Url) && !(path.is_empty() && query.is_empty()) {
            let mut url = String::new();
            if !scheme.is_empty() && r.has(F::Host) {
                url = format!("{scheme}://{}", r.get(F::Host));
                if !port.is_empty() && !matches!((scheme, port), ("http", "80") | ("https", "443"))
                {
                    url = format!("{url}:{port}");
                }
            }
            url.push_str(path);
            if !query.is_empty() {
                url.push('?');
                url.push_str(query);
            }
            r.set(F::Url, &url);
        }
        // IIS's FTP service logs its commands the same way.
        if self.fields.iter().any(|f| f == "x-session") {
            r.set(F::LogType, "FTP");
            let logged = match r.get(F::Status) {
                "230" => "success",
                "530" => "failure",
                _ => "",
            };
            if r.get(F::Method) == "PASS" && !logged.is_empty() {
                r.set(F::Category, "auth");
                r.set(F::Outcome, logged);
            }
        }
        verdict(&mut r);
        Some(r)
    }
}

/// IIS writes the spaces of a header as `+`; a real `+` after one stays.
fn spaces(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut after = false;
    for c in v.chars() {
        after = c == '+' && !after;
        out.push(if after { ' ' } else { c });
    }
    out
}

/// Milliseconds as seconds; a value with a fraction is in seconds already.
fn seconds(ms: &str) -> String {
    match ms.trim_start_matches('+').parse::<u64>() {
        Ok(n) if n % 1000 == 0 => (n / 1000).to_string(),
        Ok(n) => format!("{}.{:03}", n / 1000, n % 1000)
            .trim_end_matches('0')
            .to_string(),
        Err(_) if ms.starts_with('-') => String::new(),
        Err(_) => ms.to_string(),
    }
}

/// What the status says about the request. A 401 without a user is how
/// every login starts: no failure.
fn verdict(r: &mut Record) {
    if r.has(F::Outcome) {
        return;
    }
    let o = match r.get(F::Status).parse::<u16>() {
        Ok(100..=399) => "allowed",
        Ok(403) => "blocked",
        Ok(401 | 407) if r.has(F::User) => "failure",
        _ => "",
    };
    r.set(F::Outcome, o);
}

/// `GET /path HTTP/1.1` into its columns; anything else (a TLS handshake on
/// a plain port, a scan) goes to `Message` as it is.
fn request(r: &mut Record, req: &str) {
    let req = req.trim();
    if let Some((m, rest)) = req.split_once(' ')
        && m.len() <= 32
        && m.bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'_' | b'-'))
    {
        r.set(F::Method, m);
        let mut url = rest;
        if let Some((u, v)) = rest.rsplit_once(' ')
            && v.starts_with("HTTP/")
        {
            url = u;
            r.more("HttpVersion", &v[5..]);
        }
        target(r, url.trim());
    } else if !matches!(req, "<BADREQ>") {
        r.or(F::Message, req);
    }
}

/// The URL, and the site and port it names when it is a whole one (through
/// a proxy).
fn target(r: &mut Record, url: &str) {
    r.set(F::Url, url);
    let site = match url.split_once("://") {
        Some((s, rest)) if s.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let site = &rest[..end];
            // `user:password@host`
            site.rsplit_once('@').map_or(site, |(_, h)| h)
        }
        _ if r.get(F::Method) == "CONNECT" => url,
        _ => return,
    };
    if r.product == Product::Squid || r.get(F::Method) == "CONNECT" {
        host(r, site);
    } else {
        // On a web server, the port is only what the client wrote.
        r.set(F::Host, site);
    }
}

/// The site and port connected to.
fn host(r: &mut Record, site: &str) {
    let (h, p) = match site.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !is_ip(site) => {
            (h, p)
        }
        _ => (site, ""),
    };
    r.set(F::Host, h.trim_matches(['[', ']']));
    r.or(F::DstPort, p);
}

/// The client: an address, or a name when the server looks them up.
fn client(r: &mut Record, c: &str) {
    if blank(c) {
        return;
    }
    let (a, p) = crate::split_addr(c);
    if is_ip(a) {
        r.set(
            F::SrcIp,
            a.strip_prefix("::ffff:").filter(|v| is_ip(v)).unwrap_or(a),
        );
        r.set(F::SrcPort, p);
    } else {
        r.more("SrcHost", c);
    }
}

/// The line's own time, unless only the syslog relay's names its zone.
fn pick(own: Stamp, relay: Option<Stamp>) -> Stamp {
    relay
        .filter(|s| own.offset.is_none() && s.offset.is_some() && s.year)
        .unwrap_or(own)
}

/// HAProxy writes a line at the end of a session, which can last hours, with
/// the time it began and no zone. The end and the length of the session
/// give the zone, if the relay names its own.
fn began(own: Stamp, relay: Option<Stamp>, length: i64) -> Stamp {
    const STEP: i64 = 15 * 60;
    let Some(end) = relay.filter(|s| own.offset.is_none() && s.offset.is_some() && s.year) else {
        return own;
    };
    let off = own.secs - (end.utc() - length);
    let zone = (off + STEP / 2).div_euclid(STEP) * STEP;
    Stamp {
        // Clocks a minute apart are common; more is not a zone.
        offset: ((off - zone).abs() <= 60 && zone.abs() <= 14 * 3600).then_some(zone as i32),
        ..own
    }
}

/// Any line of this module's formats.
pub fn parse(line: &str) -> Option<Record> {
    let none = Header::default();
    // The formats with a mark of their own come first: their messages quote
    // what clients send, which may look like an access log.
    if let Some(r) = marked(line, &none) {
        return Some(r);
    }
    if is_ip(line.split(' ').next()?.trim_end_matches(',')) {
        return access(line, &none);
    }
    // Neither `<13>`, a date nor a month: no syslog header to look for.
    let dated =
        line.starts_with(|c: char| c == '<' || c.is_ascii_digit() || c.is_ascii_uppercase());
    let h = if dated {
        text::header(line)
    } else {
        Header::default()
    };
    if h.stamp.is_none() {
        return access(line, &none);
    }
    marked(h.body, &h)
        .or_else(|| access(h.body, &h))
        .or_else(|| {
            // Starts, stops and health checks.
            h.prog.starts_with("haproxy").then(|| {
                let mut r = Record::new(Product::HaProxy, &h);
                r.set(F::Category, "system");
                r.set(F::Message, h.body);
                r
            })
        })
}

fn marked(s: &str, h: &Header) -> Option<Record> {
    match s.as_bytes().first()? {
        b'[' => apache_error(s, h),
        b'0'..=b'9' => squid(s, h).or_else(|| nginx_error(s, h)).or_else(|| iis(s)),
        _ => None,
    }
    .or_else(|| haproxy(s, h))
}

/// Pieces of a line: words, and quoted texts with `\"` inside.
struct Tokens<'a>(&'a str);

#[derive(Clone, Copy)]
enum Token<'a> {
    Word(&'a str),
    Quoted(&'a str),
}

impl<'a> Token<'a> {
    fn text(self) -> &'a str {
        match self {
            Token::Word(s) | Token::Quoted(s) => s,
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        let s = self.0.trim_start();
        if let Some(t) = s.strip_prefix('"') {
            let (b, mut i) = (t.as_bytes(), 0);
            while i < b.len() && b[i] != b'"' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            // No closing quote: a line cut by a relay.
            let end = if i < b.len() { i } else { b.len() };
            self.0 = t.get(end + 1..).unwrap_or("");
            return Some(Token::Quoted(&t[..end]));
        }
        if s.is_empty() {
            return None;
        }
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        self.0 = &s[end..];
        Some(Token::Word(&s[..end]))
    }
}

/// Common and combined access logs, with the site first (`vhost_combined`),
/// or in the place of the identity (lighttpd), and whatever follows.
fn access(s: &str, h: &Header) -> Option<Record> {
    // A user name can hold `[...]` too, but not the quote after it: servers
    // escape it.
    let (at, stamp, rest) = s.match_indices(" [").find_map(|(i, _)| {
        let t = &s[i + 2..];
        let (stamp, rest) = time::clf(t).or_else(|| time::iso(t))?;
        Some((i, stamp, rest.strip_prefix("] \"")?))
    })?;
    // From the opening quote on.
    let rest = &s[s.len() - rest.len() - 1..];
    let mut t = Tokens(rest);
    let req = t.next()?.text();
    let status = t.next()?.text();
    if status != "-" && !(status.len() == 3 && status.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let who: Vec<&str> = s[..at].split_whitespace().collect();
    // `203.0.113.99, 10.0.0.1 - -`: a forwarded-for header for client.
    let hops = who.iter().take_while(|w| w.ends_with(',')).count();
    let vhost = hops == 0
        && who.len() >= 4
        && !is_ip(who[0])
        && (is_ip(who[1]) || who[0].contains(':') && who[2] == "-");
    let first = hops + usize::from(vhost);
    if who.len() < first + 2 || who.len() > first + 12 {
        return None;
    }
    let from = who[first];
    let name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':');
    if !from.bytes().all(name) {
        return None;
    }

    let product = match h.prog {
        p if p.starts_with("nginx") => Product::Nginx,
        p if p.starts_with("httpd") || p.starts_with("apache") => Product::Apache,
        p if p.starts_with("haproxy") => Product::HaProxy,
        p if p.contains("squid") => Product::Squid,
        _ => Product::WebAccess,
    };
    let mut r = Record::new(product, h);
    r.stamp = Some(pick(stamp, h.stamp));
    r.set(F::Category, "web");
    r.set(F::LogType, "access");
    if vhost {
        host(&mut r, who[0]);
    }
    client(&mut r, from);
    if hops > 0 {
        r.more("X-Forwarded-For", &who[..=hops].join(" "));
    }
    let ident = who[first + 1];
    // The user can hold spaces; the identity cannot.
    r.set(F::User, &who[(first + 2).min(who.len())..].join(" "));
    if !blank(ident) {
        if ident.contains('.') && !r.has(F::Host) {
            host(&mut r, ident);
        } else {
            r.more("Ident", ident);
        }
    }
    let site = r.get(F::Host).to_string();
    request(&mut r, req);
    if !site.is_empty() && r.get(F::Method) != "CONNECT" {
        r.set(F::Host, &site);
    }
    r.set(F::Status, status);
    let mut quoted = 0;
    let mut more: Vec<&str> = Vec::new();
    for (i, tok) in t.enumerate() {
        match tok {
            Token::Word(w) if i == 0 && (w == "-" || w.bytes().all(|b| b.is_ascii_digit())) => {
                // Sent to the client.
                r.set(F::BytesReceived, w);
            }
            Token::Word(w) => {
                if let Some(c) = SQUID_RESULT.captures(w) {
                    r.product = Product::Squid;
                    squid_result(&mut r, &c[1]);
                    r.more("Hierarchy", &c[2]);
                } else if w != "-" {
                    more.push(w);
                }
            }
            Token::Quoted(q) => {
                quoted += 1;
                match quoted {
                    1 => r.set(F::Referer, q),
                    2 => r.set(F::UserAgent, q),
                    _ if blank(q) => {}
                    // The third one of the `main` format nginx ships with.
                    3 if q.split(',').all(|a| is_ip(a.trim())) => r.more("X-Forwarded-For", q),
                    _ => more.push(q),
                }
            }
        }
    }
    r.more("Rest", &more.join(" "));
    verdict(&mut r);
    Some(r)
}

fn haproxy(s: &str, h: &Header) -> Option<Record> {
    if let Some(c) = HAPROXY_CONNECT.captures(s) {
        let mut r = Record::new(Product::HaProxy, h);
        r.set(F::Category, "traffic");
        client(&mut r, &format!("{}:{}", &c[1], &c[2]));
        r.set(F::DstIp, &c[3]);
        r.set(F::DstPort, &c[4]);
        r.more("Frontend", &c[5]);
        r.more("Mode", &c[6]);
        return Some(r);
    }
    let c = HAPROXY.captures(s)?;
    let (from, port, date, rest) = (&c[1], &c[2], &c[3], c.get(4)?.as_str());
    if !is_ip(from) && from != "unix" {
        return None;
    }
    let own = time::clf(date)?.0;
    let mut r = Record::new(Product::HaProxy, h);
    let mut length = 0;
    let more = |r: &mut Record, name: &str, v: &str| {
        if v != "-" {
            r.more(name, v);
        }
    };
    if let Some(c) = HAPROXY_HTTP.captures(rest) {
        r.set(F::Category, "web");
        r.set(F::LogType, "http");
        request(&mut r, &c[13]);
        if &c[5] != "-1" {
            r.set(F::Status, &c[5]);
        }
        r.set(F::BytesReceived, &c[6]);
        let total = c[4].rsplit('/').next().unwrap_or("");
        r.set(F::Duration, &seconds(total));
        length = total.trim_start_matches('+').parse().unwrap_or(0);
        for (name, i) in [
            ("Frontend", 1),
            ("Backend", 2),
            ("Server", 3),
            ("Timers", 4),
            ("RequestCookie", 7),
            ("ResponseCookie", 8),
            ("TerminationState", 9),
            ("Connections", 10),
            ("Queues", 11),
            ("Rest", 14),
        ] {
            more(&mut r, name, &c[i]);
        }
        // `{a|b} {c}`: request headers, then response headers. Their names
        // are in HAProxy's configuration only.
        let caught: Vec<&str> = c[12]
            .split('}')
            .filter_map(|v| v.trim_start().strip_prefix('{'))
            .collect();
        for v in caught.first().into_iter().flat_map(|v| v.split('|')) {
            if v.starts_with("Mozilla/") {
                r.or(F::UserAgent, v);
            }
        }
        for (name, v) in ["RequestHeaders", "ResponseHeaders"].iter().zip(&caught) {
            more(&mut r, name, v);
        }
        verdict(&mut r);
    } else if let Some(c) = HAPROXY_TCP.captures(rest) {
        r.set(F::Category, "traffic");
        r.set(F::LogType, "tcp");
        r.set(F::BytesReceived, &c[5]);
        let total = c[4].rsplit('/').next().unwrap_or("");
        r.set(F::Duration, &seconds(total));
        length = total.trim_start_matches('+').parse().unwrap_or(0);
        if &c[6] == "--" {
            r.set(F::Outcome, "allowed");
        }
        for (name, i) in [
            ("Frontend", 1),
            ("Backend", 2),
            ("Server", 3),
            ("Timers", 4),
            ("TerminationState", 6),
            ("Connections", 7),
            ("Queues", 8),
            ("Rest", 9),
        ] {
            more(&mut r, name, &c[i]);
        }
    } else {
        let c = HAPROXY_ERROR.captures(rest)?;
        r.set(F::Category, "traffic");
        r.set(F::LogType, "error");
        r.more("Frontend", &c[1]);
        r.more("Bind", &c[2]);
        r.set(F::Message, &c[3]);
        r.set(F::Outcome, "failure");
    }
    r.stamp = Some(began(own, h.stamp, length / 1000));
    client(&mut r, from);
    r.set(F::SrcPort, port);
    Some(r)
}

fn squid_result(r: &mut Record, result: &str) {
    r.set(F::Action, result);
    if result.contains("DENIED") {
        r.set(F::Outcome, "blocked");
    }
}

fn squid(s: &str, h: &Header) -> Option<Record> {
    if let Some(c) = SQUID_CACHE.captures(s) {
        let mut r = Record::new(Product::Squid, h);
        r.stamp = Some(pick(time::iso(&c[1])?.0, h.stamp));
        r.set(F::Category, "system");
        r.set(F::LogType, "cache.log");
        r.more("Process", c.get(2).map_or("", |m| m.as_str()));
        r.set(F::Message, &c[3]);
        return Some(r);
    }
    let c = SQUID.captures(s)?;
    let mut r = Record::new(Product::Squid, h);
    // Written when the request ends.
    r.stamp = time::epoch(&c[1]);
    r.set(F::Category, "web");
    r.set(F::LogType, "access");
    r.set(F::Duration, &seconds(&c[2]));
    client(&mut r, &c[3]);
    squid_result(&mut r, &c[4]);
    if &c[5] != "000" {
        r.set(F::Status, &c[5]);
    }
    r.set(F::BytesReceived, &c[6]);
    r.set(F::Method, &c[7]);
    target(&mut r, &c[8]);
    r.set(F::User, &c[9]);
    r.more("Hierarchy", &c[10]);
    if c[10].ends_with("DIRECT") && is_ip(&c[11]) {
        // The site itself; otherwise another proxy.
        r.set(F::DstIp, &c[11]);
    } else if &c[11] != "-" {
        r.more("Peer", &c[11]);
    }
    if &c[12] != "-" {
        r.more("ContentType", &c[12]);
    }
    r.more("Rest", &c[13]);
    verdict(&mut r);
    Some(r)
}

fn nginx_error(s: &str, h: &Header) -> Option<Record> {
    let c = NGINX_ERROR.captures(s)?;
    let mut r = Record::new(Product::Nginx, h);
    r.stamp = Some(pick(time::iso(&c[1])?.0, h.stamp));
    r.set(F::Category, "web");
    r.set(F::LogType, "error");
    r.set(F::Severity, &c[2]);
    r.more("Pid", &c[3]);
    r.more("Connection", c.get(4).map_or("", |m| m.as_str()));
    let text = c.get(5)?.as_str();
    // The context ends the line, but a user name or a header can hold a
    // false one: the first that explains the rest of the line is taken.
    let marks: Vec<usize> = text.match_indices(", client: ").map(|(i, _)| i).collect();
    let found = marks
        .iter()
        .take(16)
        .find_map(|i| Some((*i, NGINX_CONTEXT.captures(&text[*i..])?)));
    let msg = match (&found, marks.first()) {
        (Some((i, x)), _) => {
            let x = |n: usize| x.get(n).map_or("", |m| m.as_str());
            client(&mut r, x(1));
            request(&mut r, x(3));
            r.more("Server", x(2));
            r.more("Subrequest", x(4));
            r.more("Upstream", x(5));
            r.set(F::Host, x(6));
            r.set(F::Referer, x(7));
            &text[..*i]
        }
        (None, Some(i)) => {
            // Quotes inside the request: only the address is sure.
            let a = text[i + ", client: ".len()..].split(',').next();
            client(&mut r, a.unwrap_or(""));
            text
        }
        (None, None) => text,
    };
    if marks.len() > 1 {
        r.more(
            "ClientNote",
            "the line names several clients: one may be forged, check Raw",
        );
    }
    r.set(F::Message, msg);
    if let Some(c) = NGINX_USER.captures(msg) {
        r.set(F::Category, "auth");
        r.set(F::User, &c[1]);
        r.set(F::Outcome, "failure");
    } else if msg.starts_with("access forbidden by rule") || msg.starts_with("limiting ") {
        r.set(F::Outcome, "blocked");
    } else if msg.contains("ModSecurity: ") {
        modsecurity(&mut r, msg);
    }
    Some(r)
}

fn apache_error(s: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::Apache, h);
    let mut rest = s;
    if let Some((st, t)) = time::month_first(&s[1..])
        && let Some(t) = t.strip_prefix("] ")
    {
        r.stamp = Some(pick(st, h.stamp));
        rest = t;
    } else if !h.prog.starts_with("httpd") && !h.prog.starts_with("apache") {
        return None;
    }
    let c = APACHE_LEVEL.captures(rest)?;
    r.set(F::Category, "web");
    r.set(F::LogType, "error");
    r.more("Module", c.get(1).map_or("", |m| m.as_str()));
    r.set(F::Severity, &c[2]);
    rest = &rest[c[0].len()..];
    while let Some(c) = APACHE_CONTEXT.captures(rest) {
        rest = &rest[c[0].len()..];
        match &c[1] {
            "pid" => r.more("Pid", c[2].split(':').next().unwrap_or("")),
            // ModSecurity repeats it, without the port.
            _ if r.has(F::SrcIp) => {}
            _ => client(&mut r, &c[2]),
        }
    }
    if let Some((id, t)) = rest.split_once(": ")
        && id.len() == 7
        && id.starts_with("AH")
        && id[2..].bytes().all(|b| b.is_ascii_digit())
    {
        r.set(F::MsgId, id);
        rest = t;
    }
    if let Some((m, from)) = rest.rsplit_once(", referer: ") {
        r.set(F::Referer, from);
        rest = m;
    }
    r.set(F::Message, rest);
    if let Some(c) = APACHE_USER.captures(rest) {
        r.set(F::Category, "auth");
        r.set(F::User, &c[1]);
        r.set(F::Outcome, "failure");
    } else if rest.starts_with("client denied by server configuration") {
        r.set(F::Outcome, "blocked");
    } else if rest.starts_with("ModSecurity: ") {
        modsecurity(&mut r, rest);
    }
    Some(r)
}

/// `ModSecurity: Access denied with code 403 (phase 2). ... [id "949110"]`.
fn modsecurity(r: &mut Record, msg: &str) {
    let mut any = false;
    for c in MODSEC_TAG.captures_iter(msg) {
        any = true;
        let v = &c[2];
        match &c[1] {
            "id" => r.or(F::Rule, v),
            "msg" => r.or(F::Threat, v),
            "severity" => r.set(F::Severity, v),
            "uri" => r.or(F::Url, v),
            "hostname" => r.or(F::Host, v),
            name => r.more(name, v),
        }
    }
    // Without a rule: the module's own messages.
    if !any {
        return;
    }
    r.set(F::Category, "threat");
    let text = &msg[..msg.find(" [").unwrap_or(msg.len())];
    if text.contains("Access denied") || msg.contains("] Access denied with ") {
        r.set(F::Outcome, "blocked");
    } else {
        r.set(F::Outcome, "allowed");
    }
}

/// The columns IIS has by default, for lines cut out of their file (a grep,
/// a syslog agent), where nothing names them.
static IIS_DEFAULT: LazyLock<[Layout; 2]> = LazyLock::new(|| {
    let layout = |referer: &str| Layout {
        software: "Microsoft Internet Information Services".into(),
        date: String::new(),
        fields: format!(
            "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip \
             cs(User-Agent) {referer} sc-status sc-substatus sc-win32-status time-taken"
        )
        .split_whitespace()
        .map(str::to_string)
        .collect(),
    };
    [layout("cs(Referer)"), layout("")]
});

fn iis(s: &str) -> Option<Record> {
    let v: Vec<&str> = s.split_whitespace().take(16).collect();
    // `fe80::1%12`
    let address = |s: &str| is_ip(s.split('%').next().unwrap_or(""));
    let num = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !matches!(v.len(), 14 | 15)
        || !address(v[2])
        || !address(v[8])
        || !v[3].bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        || !v[4].starts_with(['/', '*'])
        || !num(v[6])
        || !v[v.len() - 4..].iter().all(|n| num(n))
    {
        return None;
    }
    IIS_DEFAULT.iter().find_map(|l| l.parse(s))
}
