//! Indicators of compromise in a table: IP addresses, domains, URLs, file
//! hashes and e-mail addresses, with the rows holding each one.
//!
//! [`Extractor`] reads one decoded cell; [`scan`] runs it over a table in
//! parallel, with bounded memory. A row counts once per indicator, and the
//! rows are kept with it, so "the events of this IOC" is the same set the
//! count was made from.
//!
//! Logs are full of look-alikes, so the rules lean on context: version
//! numbers (`Version=4.0.0.0`, `Chrome/120.0.0.0`, `C:\app\1.2.3.4\`),
//! file names and namespaces (`cmd.exe`, `System.Net`), GUIDs, SIDs, times
//! and hex strings of other lengths are left out. The values were written
//! by an attacker as likely as not: they are only ever compared and copied.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use memchr::{memchr, memchr3, memmem};
use roaring::RoaringBitmap;
use rustc_hash::FxHashMap;

use crate::table::{Table, decode_field};
use crate::{Error, Result, tld};

/// What an indicator is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Md5,
    Sha1,
    Sha256,
    Email,
}

impl Kind {
    pub const ALL: [Kind; 8] = [
        Kind::Ipv4,
        Kind::Ipv6,
        Kind::Domain,
        Kind::Url,
        Kind::Md5,
        Kind::Sha1,
        Kind::Sha256,
        Kind::Email,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Ipv4 => "IPv4",
            Kind::Ipv6 => "IPv6",
            Kind::Domain => "Domain",
            Kind::Url => "URL",
            Kind::Md5 => "MD5",
            Kind::Sha1 => "SHA1",
            Kind::Sha256 => "SHA256",
            Kind::Email => "E-mail",
        }
    }

    pub fn is_ip(self) -> bool {
        matches!(self, Kind::Ipv4 | Kind::Ipv6)
    }

    pub fn is_hash(self) -> bool {
        matches!(self, Kind::Md5 | Kind::Sha1 | Kind::Sha256)
    }
}

// ------------------------------------------------------- public or internal

fn v4_scope(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (0, ..) => "reserved address",
        (10, ..) | (172, 16..=31, _) | (192, 168, _) => "private address",
        (127, ..) => "loopback address",
        (169, 254, _) => "link-local address",
        (100, 64..=127, _) => "shared address (carrier NAT)",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "documentation address",
        (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _) | (240.., ..) => "reserved address",
        (224..=239, ..) => "multicast address",
        _ => return None,
    })
}

fn v6_scope(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    // Forms that carry an IPv4 address say as much as that address.
    let v4 = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        v4_scope(Ipv4Addr::new(a, b, c, d))
    };
    if ip.is_loopback() {
        return Some("loopback address");
    }
    match s {
        [0, 0, 0, 0, 0, 0xffff, hi, lo] | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => v4(hi, lo),
        [0x2002, hi, lo, ..] => v4(hi, lo),
        [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => Some("documentation address"),
        [0x2001, b, ..] if b < 0x200 && b != 0 => Some("reserved address"),
        [a, ..] if a & 0xfe00 == 0xfc00 => Some("private address"),
        [a, ..] if a & 0xffc0 == 0xfe80 => Some("link-local address"),
        [a, ..] if a & 0xff00 == 0xff00 => Some("multicast address"),
        [a, ..] if a & 0xe000 == 0x2000 => None,
        _ => Some("reserved address"),
    }
}

/// Why an address is not a public one (`None`: it is).
pub fn ip_scope(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(ip) => v4_scope(ip),
        IpAddr::V6(ip) => v6_scope(ip),
    }
}

fn host_scope(host: &str) -> Option<&'static str> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip_scope(ip);
    }
    let host = host.to_ascii_lowercase();
    match host.rsplit_once('.') {
        None => Some("single name, not a public host"),
        Some((_, t)) if tld::internal(t) => Some("internal name"),
        Some((_, t)) if !tld::delegated(t) => Some("not a known public suffix"),
        Some(_) => None,
    }
}

/// Host of a URL as this module writes them (`scheme://[user@]host...`).
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host = auth.rsplit_once('@').map_or(auth, |x| x.1);
    Some(match host.strip_prefix('[') {
        Some(h) => h.split_once(']')?.0,
        None => host.split_once(':').map_or(host, |x| x.0),
    })
}

/// Why an indicator belongs to the inside of a network (`None`: public).
/// Hashes and e-mail addresses are neither: `None`.
pub fn internal(kind: Kind, value: &str) -> Option<&'static str> {
    match kind {
        Kind::Ipv4 | Kind::Ipv6 => match value.parse() {
            Ok(ip) => ip_scope(ip),
            Err(_) => Some("not an address"),
        },
        Kind::Domain => host_scope(value),
        Kind::Url => url_host(value).map_or(Some("no host"), host_scope),
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 | Kind::Email => None,
    }
}

/// Whether the value may be shown to a third party at all: checked again
/// from its text, whatever the list says about it.
pub fn sendable(kind: Kind, value: &str) -> std::result::Result<(), &'static str> {
    if let Some(why) = internal(kind, value) {
        return Err(why);
    }
    let hex = |n: usize| value.len() == n && value.bytes().all(|b| b.is_ascii_hexdigit());
    match kind {
        Kind::Email => Err("e-mail addresses are never sent"),
        Kind::Url if value.contains('@') || value.to_ascii_lowercase().contains("%40") => {
            Err("the URL holds a user name or an e-mail address")
        }
        Kind::Domain if !name_ok(value) => Err("not a domain name"),
        Kind::Md5 if !hex(32) => Err("not a hash"),
        Kind::Sha1 if !hex(40) => Err("not a hash"),
        Kind::Sha256 if !hex(64) => Err("not a hash"),
        _ => Ok(()),
    }
}

/// The value in the usual defanged form: `1[.]1[.]1[.]1`,
/// `hxxps://evil[.]com/a.b`, `user[@]evil[.]com`. Hashes are unchanged.
pub fn defang(kind: Kind, value: &str) -> String {
    match kind {
        Kind::Ipv4 | Kind::Domain => value.replace('.', "[.]"),
        Kind::Ipv6 => value.replace(':', "[:]"),
        Kind::Email => value.replace('@', "[@]").replace('.', "[.]"),
        Kind::Url => {
            let Some((scheme, rest)) = value.split_once("://") else {
                return value.to_string();
            };
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            format!(
                "{}://{}{}",
                scheme.replacen("tt", "xx", 1).replacen("ftp", "fxp", 1),
                rest[..end].replace('.', "[.]"),
                &rest[end..]
            )
        }
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => value.to_string(),
    }
}

// -------------------------------------------------------------- extraction

/// What the name of a field says about its value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hint {
    #[default]
    None,
    /// Hosts, domains, URLs.
    Host,
    /// Version numbers.
    Version,
    /// Account names (`first.last`).
    User,
    /// Holds no indicator (forhunt's own row ids).
    Skip,
}

/// Reads a hint from a column or field name.
pub fn hint(name: &str) -> Hint {
    let n = name.to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|w| n.contains(w));
    if n == "forhuntid" {
        Hint::Skip
    } else if has(&["version", "revision"]) || ["ver", "v", "build", "release"].contains(&&*n) {
        Hint::Version
    } else if has(&[
        "host",
        "domain",
        "dns",
        "query",
        "url",
        "uri",
        "server",
        "fqdn",
        "sni",
        "site",
        "remote",
        "destination",
        "address",
        "referer",
        "referrer",
    ]) {
        Hint::Host
    } else if has(&["user", "account", "logon"]) {
        Hint::User
    } else {
        Hint::None
    }
}

/// Longest URL listed; of a longer one only the host is.
const MAX_URL: usize = 4096;
/// URLs read inside another one.
const NESTED: usize = 16;

/// Programs of Windows called `something.com`.
const COM_PROGRAMS: [&str; 13] = [
    "chcp", "command", "diskcomp", "diskcopy", "edit", "format", "graftabl", "kb16", "loadfix",
    "mode", "more", "tree", "win",
];

/// Second levels under which registries sell names (`site.com.pl`).
const SECOND: [&str; 12] = [
    "com", "co", "net", "org", "gov", "go", "edu", "ac", "or", "web", "gob", "gouv",
];

const fn class(set: &[u8]) -> [bool; 256] {
    let mut t = [false; 256];
    let mut c = 0;
    while c < 256 {
        let b = c as u8;
        t[c] = b.is_ascii_alphanumeric();
        c += 1;
    }
    let mut i = 0;
    while i < set.len() {
        t[set[i] as usize] = true;
        i += 1;
    }
    t
}
static ALNUM: [bool; 256] = class(b"");
static ATOM: [bool; 256] = class(b"._-");
static LOCAL: [bool; 256] = class(b"._-+%'");

/// Labels of a host name: lengths and characters.
fn name_ok(s: &str) -> bool {
    let labels = s.split('.').count();
    s.len() <= 253
        && s.split('.').enumerate().all(|(i, l)| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' && i + 2 < labels)
        })
        && s.rsplit('.')
            .next()
            .is_some_and(|t| t.len() >= 2 && t.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Finds indicators in cells. Keeps its buffers between calls.
#[derive(Default)]
pub struct Extractor {
    json: String,
    fanged: String,
    /// Byte ranges of the URLs of the cell.
    urls: Vec<(usize, usize)>,
    low: String,
}

type Emit<'a> = &'a mut dyn FnMut(Kind, &str);

impl Extractor {
    /// Calls `emit` for every indicator of `text`, in canonical form
    /// (lower case hosts and hashes, defanged forms restored); the same
    /// one can come more than once. `column` is the hint of its column.
    pub fn cell(&mut self, column: Hint, text: &str, emit: Emit<'_>) {
        if text.len() < 3 || column == Hint::Skip {
            return;
        }
        let mut json = std::mem::take(&mut self.json);
        let mut fanged = std::mem::take(&mut self.fanged);
        let mut t = text;
        if memchr(b'\\', text.as_bytes()).is_some() && is_json(text) {
            json.clear();
            unescape(text, &mut json);
            t = &json;
        }
        let defanged = refang(t, &mut fanged);
        if defanged {
            t = &fanged;
        }
        let column = if defanged && column != Hint::Version {
            Hint::Host
        } else {
            column
        };
        self.urls.clear();
        hashes(t, &mut self.low, emit);
        if memchr(b':', t.as_bytes()).is_some() {
            self.find_urls(t, emit);
            self.find_v6(t, emit);
        }
        if memchr(b'@', t.as_bytes()).is_some() {
            self.find_mail(t, emit);
        }
        self.find_dotted(t, column, defanged, emit);
        self.json = json;
        self.fanged = fanged;
    }

    fn lower(&mut self, s: &str) -> &str {
        self.low.clear();
        self.low.push_str(s);
        self.low.make_ascii_lowercase();
        &self.low
    }

    fn in_url(&self, p: usize) -> Option<usize> {
        self.urls
            .iter()
            .find(|&&(a, b)| a <= p && p < b)
            .map(|x| x.1)
    }

    fn find_urls(&mut self, t: &str, emit: Emit<'_>) {
        let b = t.as_bytes();
        let mut from = 0;
        // URLs inside another one (`?next=http://...`), up to `NESTED`: a
        // value made of `ws://ws://...` would be read again from each.
        let (mut outer, mut nested) = (0, 0);
        while let Some(p) = memmem::find(&b[from..], b"://").map(|p| p + from) {
            from = p + 3;
            if p < outer {
                nested += 1;
                if nested > NESTED {
                    continue;
                }
            }
            let mut s = p;
            while s > 0 && b[s - 1].is_ascii_alphabetic() && p - s < 8 {
                s -= 1;
            }
            // Text can touch it (`urlhttp://`): the longest known scheme
            // that ends here.
            let run = t[s..p].to_ascii_lowercase();
            let Some((written, scheme)) = [
                ("https", "https"),
                ("hxxps", "https"),
                ("http", "http"),
                ("hxxp", "http"),
                ("sftp", "sftp"),
                ("ftps", "ftps"),
                ("ftp", "ftp"),
                ("fxp", "ftp"),
                ("wss", "wss"),
                ("ws", "ws"),
                ("ldaps", "ldaps"),
                ("ldap", "ldap"),
                ("rmi", "rmi"),
                ("smb", "smb"),
            ]
            .into_iter()
            .find(|(w, _)| run.ends_with(w)) else {
                continue;
            };
            let start = p - written.len();
            let rest = &t[p + 3..];
            let mut end = rest
                .char_indices()
                .find(|&(i, c)| {
                    i > MAX_URL
                        || c.is_ascii_control()
                        || " \"'<>|\\^`{}".contains(c)
                        || !c.is_ascii() && !c.is_alphanumeric()
                        || matches!(c, ',' | ';')
                            && rest[i + 1..]
                                .get(..4)
                                .is_some_and(|n| n.eq_ignore_ascii_case("http"))
                })
                .map_or(rest.len(), |x| x.0);
            if p >= outer {
                (outer, nested) = (p + 3 + end, 0);
            }
            // Punctuation of the sentence around it, and a bracket it does
            // not open.
            let count = |c| rest[..end].matches(c).count();
            let (opened, mut closed) = (count('['), count(']'));
            let paren = rest[..end].contains('(');
            loop {
                let u = &rest[..end];
                let Some(c) = u.chars().next_back() else {
                    break;
                };
                let cut = match c {
                    '.' | ',' | ';' | ':' | '!' | '?' | '*' => true,
                    ')' => !paren,
                    ']' if opened < closed => {
                        closed -= 1;
                        true
                    }
                    _ => false,
                };
                if !cut {
                    break;
                }
                end -= c.len_utf8();
            }
            let u = &rest[..end];
            let cut = u.find(['/', '?', '#']).unwrap_or(u.len());
            let (auth, tail) = u.split_at(cut);
            let (user, hostport) = match auth.rfind('@') {
                Some(i) => auth.split_at(i + 1),
                None => ("", auth),
            };
            let v6 = hostport.strip_prefix('[').and_then(|h| h.split_once(']'));
            let (host, port) = match v6 {
                Some((h, port)) => (h, port),
                None => hostport.split_at(hostport.find(':').unwrap_or(hostport.len())),
            };
            let port_ok = port.is_empty()
                || port.strip_prefix(':').is_some_and(|p| {
                    p.is_empty() || p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
                });
            let host = host.trim_end_matches('.').to_lowercase();
            let host = puny_host(&host).unwrap_or(host);
            let ip: Option<IpAddr> = match v6 {
                Some(_) => host.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
                None => host.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
            };
            if !port_ok || ip.is_none() && !(name_ok(&host) || single(&host)) {
                continue;
            }
            self.urls.push((start, p + 3 + end));
            if end <= MAX_URL {
                let tail = if tail == "/" { "" } else { tail };
                let port = if port == ":" { "" } else { port };
                let host = match ip {
                    Some(IpAddr::V6(ip)) => format!("[{ip}]"),
                    _ => host.clone(),
                };
                emit(Kind::Url, &format!("{scheme}://{user}{host}{port}{tail}"));
            }
            match ip {
                Some(ip) => emit_ip(ip, emit),
                None if host.contains('.') => emit(Kind::Domain, &host),
                None => {}
            }
        }
    }

    fn find_v6(&mut self, t: &str, emit: Emit<'_>) {
        let b = t.as_bytes();
        let v6 = |c: u8| c.is_ascii_hexdigit() || c == b':' || c == b'.';
        let mut from = 0;
        while let Some(p) = memchr(b':', &b[from..]).map(|p| p + from) {
            let mut l = p;
            while l > from && v6(b[l - 1]) {
                l -= 1;
            }
            let mut r = p + 1;
            while r < b.len() && v6(b[r]) {
                r += 1;
            }
            from = r;
            let colons = b[l..r].iter().filter(|&&c| c == b':').count();
            if colons < 2 || r < b.len() && glued(t, r, true) {
                continue;
            }
            let mut s = &t[l..r];
            // `IPv6:fe80::1`, `addr:2001:db8::1`: the label is not part.
            if l > 0 && glued(t, l, false) {
                s = &s[s.find(':').map_or(0, |i| i + 1)..];
            } else if s.starts_with(':') && !s.starts_with("::") {
                s = &s[1..];
            }
            let s = s.trim_end_matches('.');
            let s = match s.strip_suffix(':') {
                Some(x) if !x.ends_with(':') => x,
                _ => s,
            };
            if self.in_url(l).is_some() || memmem::find(s.as_bytes(), b"::").is_none() && colons < 7
            {
                continue;
            }
            let Ok(ip) = s.parse::<Ipv6Addr>() else {
                continue;
            };
            // Times, MAC addresses and `a::b` of code parse too: only the
            // ranges in use (the mapped IPv4 is found as such).
            let seg = ip.segments();
            let real = ip.is_loopback()
                || seg[0] & 0xe000 == 0x2000
                || seg[0] >= 0xfc00
                || seg[..2] == [0x64, 0xff9b];
            if real {
                emit(Kind::Ipv6, &ip.to_string());
            }
        }
    }

    fn find_mail(&mut self, t: &str, emit: Emit<'_>) {
        let b = t.as_bytes();
        let mut from = 0;
        while let Some(p) = memchr(b'@', &b[from..]).map(|p| p + from) {
            from = p + 1;
            let mut l = p;
            while l > 0 && LOCAL[b[l - 1] as usize] && p - l < 65 {
                l -= 1;
            }
            let mut r = p + 1;
            while r < b.len() && ATOM[b[r] as usize] {
                r += 1;
            }
            let local = t[l..p].trim_start_matches(['.', '\'', '-', '%']);
            let host = t[p + 1..r].trim_end_matches(['.', '-']);
            if local.is_empty()
                || local.len() > 64
                || l > 0 && glued(t, l, false)
                || self.in_url(p).is_some()
                || !name_ok(host)
                || host_scope(host).is_some()
            {
                continue;
            }
            let m = format!("{local}@{host}");
            emit(Kind::Email, self.lower(&m));
        }
    }

    /// IPv4 addresses and domains: every run of host characters that holds
    /// a dot.
    fn find_dotted(&mut self, t: &str, column: Hint, defanged: bool, emit: Emit<'_>) {
        let b = t.as_bytes();
        let mut from = 0;
        while let Some(p) = memchr(b'.', &b[from..]).map(|p| p + from) {
            if let Some(end) = self.in_url(p) {
                from = end.max(p + 1);
                continue;
            }
            let mut l = p;
            while l > from && ATOM[b[l - 1] as usize] {
                l -= 1;
            }
            let mut r = p + 1;
            while r < b.len() && ATOM[b[r] as usize] {
                r += 1;
            }
            from = r;
            if l > 0 && glued(t, l, false) || r < b.len() && glued(t, r, true) {
                continue;
            }
            let raw = &t[l..r];
            let s = raw.trim_matches(['.', '-']);
            if s.len() < 4 {
                continue;
            }
            l += raw.len() - raw.trim_start_matches(['.', '-']).len();
            let last = s.as_bytes()[s.len() - 1];
            if s.as_bytes()[0].is_ascii_digit() && last.is_ascii_digit() {
                let one = s.parse::<Ipv4Addr>().ok();
                // `1.2.3.4-1.2.3.9`
                let two = s
                    .split_once('-')
                    .and_then(|(x, y)| Some((x.parse().ok()?, y.parse().ok()?)));
                let ips: [Option<Ipv4Addr>; 2] = match (one, two) {
                    (Some(a), _) => [Some(a), None],
                    (_, Some((a, c))) => [Some(a), Some(c)],
                    _ => continue,
                };
                let h = context(&b[..l], column);
                // `host/1.2.3.4:443` is how Java writes an address,
                // `outside/1.2.3.4(443)` how a Cisco ASA does.
                let port = matches!(b.get(r), Some(b':' | b'('))
                    && b.get(r + 1).is_some_and(u8::is_ascii_digit);
                if h == Hint::Version || component(b, l) && !(port && b[l - 1] == b'/') {
                    continue;
                }
                for ip in ips.into_iter().flatten() {
                    // `16.0.0.0` is a version or a network, not a host.
                    let network = ip.octets()[1..] == [0, 0, 0] && ip.octets()[0] != 0;
                    if !network || h == Hint::Host || b.get(r) == Some(&b'/') {
                        emit_ip(IpAddr::V4(ip), emit);
                    }
                }
                continue;
            }
            if last.is_ascii_alphanumeric() && self.domain(t, l, r, s, column, defanged) {
                emit(Kind::Domain, &self.low);
            }
        }
    }

    /// Is `s` (at `l..r` of `t`) a domain? Its lower case is left in `low`.
    fn domain(
        &mut self,
        t: &str,
        l: usize,
        r: usize,
        s: &str,
        column: Hint,
        defanged: bool,
    ) -> bool {
        let b = t.as_bytes();
        let Some((_, suffix)) = s.rsplit_once('.') else {
            return false;
        };
        let before = l.checked_sub(1).map(|i| b[i]);
        let mail = before == Some(b'@');
        // A host by its place: a host column, an address, a defanged name.
        let sure = mail || defanged || column == Hint::Host;
        // `System.Net`, `Microsoft.PowerShell.Security`: namespaces.
        let caps = suffix.bytes().filter(u8::is_ascii_uppercase).count();
        if !sure && caps != 0 && caps != suffix.len() || !name_ok(s) {
            return false;
        }
        // `$item.name`, `obj.id(...)`, the local part of an address.
        if matches!(before, Some(b'$' | b'%')) || matches!(b.get(r), Some(b'(' | b'@')) {
            return false;
        }
        if matches!(b.get(r), Some(b'+' | b'%' | b'\''))
            && b[r..].iter().find(|&&c| !LOCAL[c as usize]) == Some(&b'@')
        {
            return false;
        }
        if component(b, l) {
            return false;
        }
        let h = if mail || defanged {
            Hint::Host
        } else {
            context(&b[..l], column)
        };
        let s = self.lower(s);
        let suffix = s.rsplit('.').next().unwrap_or("");
        let labels = s.split('.').count();
        let first = s.split('.').next().unwrap_or("");
        if h == Hint::Host {
            // `dc01.contoso.priv`, a new public suffix: listed, and marked
            // as not known to be public. Files keep their extension.
            return tld::delegated(suffix)
                || tld::internal(suffix)
                || (sure || labels > 2) && !EXTENSIONS.contains(&suffix) && suffix.len() <= 24;
        }
        if tld::internal(suffix) {
            return labels > 2 || !matches!(suffix, "test" | "example" | "invalid" | "home");
        }
        if !tld::known(suffix) || h == Hint::User && labels == 2 {
            return false;
        }
        // `com.apple.news`: a package, not a host.
        if ["com", "org", "net", "io"].contains(&first) && !["com", "org", "net"].contains(&suffix)
        {
            return false;
        }
        if suffix == "com" && labels == 2 && COM_PROGRAMS.contains(&first) {
            return false;
        }
        let registry = || labels > 2 && s.rsplit('.').nth(1).is_some_and(|x| SECOND.contains(&x));
        if tld::file_like(suffix) {
            return registry();
        }
        !tld::soft(suffix) || labels > 2
    }
}

/// Extensions a host field also holds (`ServerDll: foo.bar.dll`).
const EXTENSIONS: [&str; 16] = [
    "exe", "dll", "sys", "log", "txt", "json", "xml", "html", "php", "aspx", "js", "css", "png",
    "ini", "config", "tmp",
];

/// `пример.рф` as the DNS has it, `xn--e1afmkfd.xn--p1ai`: how lists and
/// lookups name it. `None` when the host is ASCII.
fn puny_host(host: &str) -> Option<String> {
    if host.is_ascii() || host.len() > 253 {
        return None;
    }
    let labels: Vec<String> = host
        .split(['.', '\u{3002}'])
        .map(|l| {
            if l.is_ascii() {
                l.to_string()
            } else {
                format!("xn--{}", punycode(l))
            }
        })
        .collect();
    Some(labels.join("."))
}

/// RFC 3492, for one label.
fn punycode(label: &str) -> String {
    let chars: Vec<u32> = label.chars().map(u32::from).collect();
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len();
    if basic > 0 {
        out.push('-');
    }
    let digit = |d: u32| {
        char::from(if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        })
    };
    let (mut n, mut delta, mut bias, mut done) = (128, 0u32, 72, basic);
    while done < chars.len() {
        let Some(m) = chars.iter().copied().filter(|c| *c >= n).min() else {
            break;
        };
        // A label is at most 253 bytes: no overflow.
        delta += (m - n) * (done as u32 + 1);
        n = m;
        for &c in &chars {
            if c < n {
                delta += 1;
            }
            if c != n {
                continue;
            }
            let (mut q, mut k) = (delta, 36);
            loop {
                let t = k.max(bias + 1).min(bias + 26) - bias;
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (36 - t)));
                q = (q - t) / (36 - t);
                k += 36;
            }
            out.push(digit(q));
            // Adapt the bias.
            let mut d = if done == basic {
                delta / 700
            } else {
                delta / 2
            };
            d += d / (done as u32 + 1);
            let mut k = 0;
            while d > 455 {
                d /= 35;
                k += 36;
            }
            bias = k + 36 * d / (d + 38);
            delta = 0;
            done += 1;
        }
        delta += 1;
        n += 1;
    }
    out
}

fn single(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 63
        && host.bytes().any(|b| b.is_ascii_alphabetic())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn emit_ip(ip: IpAddr, emit: Emit<'_>) {
    match ip.to_canonical() {
        IpAddr::V4(ip) => emit(Kind::Ipv4, &ip.to_string()),
        IpAddr::V6(ip) => emit(Kind::Ipv6, &ip.to_string()),
    }
}

/// A letter or digit touches position `i` of `t` from the right (`after`)
/// or the left, in any alphabet.
fn glued(t: &str, i: usize, after: bool) -> bool {
    let c = if after {
        t[i..].chars().next()
    } else {
        t[..i].chars().next_back()
    };
    c.is_some_and(char::is_alphanumeric)
}

/// The value at `l` is a part of a path (`C:\app\1.2.3.4`, `/tmp/a.com`,
/// `Chrome/120.0.0.0`), not a host (`\\host`, `//host`, `=/1.2.3.4:80`).
fn component(b: &[u8], l: usize) -> bool {
    let Some(&c) = l.checked_sub(1).and_then(|i| b.get(i)) else {
        return false;
    };
    if c != b'/' && c != b'\\' {
        return false;
    }
    let run = b[..l].iter().rev().take_while(|&&x| x == c).count();
    let prev = b[..l - run].last();
    let open = prev.is_none_or(|p| p.is_ascii_whitespace() || b"\"'=(<>[,;|".contains(p));
    match c {
        // `\??\UNC\host\share`, `\\?\UNC\host\share`
        b'\\' if run == 1 && l >= 5 && b[l - 5..l - 1].eq_ignore_ascii_case(b"\\UNC") => false,
        b'\\' => run < 2 || !open,
        _ => !(open || run == 2 && prev == Some(&b':')),
    }
}

/// The hint of the field a value at the end of `before` is in: `key: `,
/// `"key":"`, `key=`, EvtxECmd's `"@Name":"key","#text":"`, else that of
/// the column.
fn context(before: &[u8], column: Hint) -> Hint {
    let trim = |b: &[u8]| -> usize {
        b.iter()
            .rposition(|c| !b" \t\"'([".contains(c))
            .map_or(0, |i| i + 1)
    };
    let word = |b: &[u8]| -> usize {
        b.iter()
            .rposition(|c| !(c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-'))
            .map_or(0, |i| i + 1)
    };
    let text = |b: &[u8]| hint(std::str::from_utf8(b).unwrap_or(""));
    let from = before.len().saturating_sub(160);
    let b = &before[from..];
    let e = trim(b);
    let Some(&sep) = b[..e].last() else {
        return column;
    };
    if sep != b':' && sep != b'=' {
        // `version 1.2.3.4`
        return match text(&b[word(&b[..e])..e]) {
            Hint::Version => Hint::Version,
            _ => column,
        };
    }
    let mut key = &b[..trim(&b[..e - 1])];
    if key.ends_with(b"#text")
        && let Some(p) = memmem::rfind(key, b"\"@Name\":\"")
    {
        let v = &key[p + 9..];
        key = &v[..memchr(b'"', v).unwrap_or(v.len())];
    }
    match &key[word(key)..] {
        [] => column,
        k => text(k),
    }
}

/// MD5, SHA-1 and SHA-256 by length: runs of hex digits of one case that
/// nothing touches. Every such run covers a multiple of 32, so most of the
/// text is skipped.
fn hashes(t: &str, low: &mut String, emit: Emit<'_>) {
    let b = t.as_bytes();
    let (mut p, mut done) = (31, 0);
    while p < b.len() {
        if !b[p].is_ascii_hexdigit() {
            p += 32;
            continue;
        }
        let mut l = p;
        while l > done && ALNUM[b[l - 1] as usize] {
            l -= 1;
        }
        let mut r = p + 1;
        while r < b.len() && ALNUM[b[r] as usize] {
            r += 1;
        }
        done = r;
        p = r + 32;
        let kind = match r - l {
            32 => Kind::Md5,
            40 => Kind::Sha1,
            64 => Kind::Sha256,
            _ => continue,
        };
        let run = &b[l..r];
        let has = |f: fn(&u8) -> bool| run.iter().any(f);
        let mut seen = [false; 256];
        run.iter().for_each(|&c| seen[c as usize] = true);
        let distinct = seen.iter().filter(|x| **x).count();
        if !run.iter().all(u8::is_ascii_hexdigit)
            || !has(u8::is_ascii_alphabetic)
            || !has(u8::is_ascii_digit)
            || has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase)
            || distinct < 8
        {
            continue;
        }
        // An import hash is the MD5 of a list of names, not of a file.
        let key = &b[l.saturating_sub(12)..l];
        let imp = key.windows(7).any(|w| w.eq_ignore_ascii_case(b"imphash"));
        if imp && kind == Kind::Md5 {
            continue;
        }
        low.clear();
        low.push_str(&t[l..r]);
        low.make_ascii_lowercase();
        emit(kind, low);
    }
}

/// Is the cell JSON, whole or cut short? `[INFO] AzureAD\bob` is not: its
/// backslashes are plain ones.
fn is_json(t: &str) -> bool {
    let mut chars = t.chars().filter(|c| !c.is_ascii_whitespace());
    match (chars.next(), chars.next()) {
        (Some('{'), Some('"')) | (Some('['), Some('{' | '[' | '"')) => true,
        (Some('['), _) => serde_json::from_str::<serde::de::IgnoredAny>(t).is_ok(),
        _ => false,
    }
}

/// JSON escapes undone over a whole cell (paths have single backslashes
/// again, `\u0026` is `&`); anything malformed stays as it is.
fn unescape(t: &str, out: &mut String) {
    let mut rest = t;
    while let Some(p) = memchr(b'\\', rest.as_bytes()) {
        out.push_str(&rest[..p]);
        let next = rest.as_bytes().get(p + 1);
        let (c, n) = match next {
            Some(b'n') => ('\n', 2),
            Some(b'r') => ('\r', 2),
            Some(b't') => ('\t', 2),
            Some(b'b' | b'f') => (' ', 2),
            Some(&c @ (b'"' | b'\\' | b'/')) => (c as char, 2),
            Some(b'u') => match rest
                .get(p + 2..p + 6)
                .and_then(|h| u32::from_str_radix(h, 16).ok())
            {
                Some(u) => (char::from_u32(u).unwrap_or('\u{fffd}'), 6),
                None => ('\\', 1),
            },
            _ => ('\\', 1),
        };
        out.push(c);
        rest = &rest[p + n..];
    }
    out.push_str(rest);
}

/// Writes `t` with its defanged separators restored (`1[.]1`, `evil(dot)com`,
/// `a[@]b`, `http[:]//`, `http[://]`). False when it has none.
fn refang(t: &str, out: &mut String) -> bool {
    let b = t.as_bytes();
    let (mut from, mut kept) = (0, 0);
    let mut any = false;
    while let Some(p) = memchr3(b'[', b'(', b'{', &b[from..]).map(|p| p + from) {
        from = p + 1;
        let close = match b[p] {
            b'[' => b']',
            b'(' => b')',
            _ => b'}',
        };
        let Some(e) = memchr(close, &b[p + 1..(p + 6).min(b.len())]).map(|e| p + 1 + e) else {
            continue;
        };
        let plain = match b[p + 1..e].to_ascii_lowercase().as_slice() {
            b"." | b"dot" => ".",
            b"@" | b"at" => "@",
            b":" => ":",
            b"://" => "://",
            _ => continue,
        };
        // `see [at] noon` is a sentence.
        let word = |i: Option<&u8>| i.is_some_and(|c| c.is_ascii_alphanumeric());
        let left = word(p.checked_sub(1).and_then(|i| b.get(i))) || plain == ":";
        let right = word(b.get(e + 1)) || plain == ":";
        if !left || !right {
            continue;
        }
        if !any {
            out.clear();
            any = true;
        }
        out.push_str(&t[kept..p]);
        out.push_str(plain);
        kept = e + 1;
        from = kept;
    }
    if any {
        out.push_str(&t[kept..]);
    }
    any
}

// -------------------------------------------------------------------- scan

/// Distinct indicators kept at most.
pub const MAX_ITEMS: usize = 500_000;
/// Bytes of row lists kept at most.
pub const MAX_ROWS_BYTES: usize = 512 << 20;

/// Rows of an indicator, in order: byte-packed distances, then a bitmap
/// once that is smaller.
#[derive(Clone, Debug, Default)]
struct RowList {
    packed: Vec<u8>,
    /// First row not covered yet (the last one plus one).
    next: u32,
    count: u32,
    bitmap: Option<RoaringBitmap>,
}

const PACKED_MAX: usize = 4096;

impl RowList {
    /// Adds rows after those present. Returns the change in bytes.
    fn extend(&mut self, rows: &[u32]) -> isize {
        let before = self.bytes() as isize;
        self.count += rows.len() as u32;
        if let Some(b) = &mut self.bitmap {
            let _ = b.append(rows.iter().copied());
            return self.bytes() as isize - before;
        }
        for &r in rows {
            let mut d = r - self.next;
            while d >= 0x80 {
                self.packed.push(d as u8 | 0x80);
                d >>= 7;
            }
            self.packed.push(d as u8);
            self.next = r + 1;
        }
        if self.packed.len() > PACKED_MAX {
            self.bitmap = Some(self.to_bitmap());
            self.packed = Vec::new();
        }
        self.bytes() as isize - before
    }

    /// Memory in use, estimated for a bitmap from its row count (a
    /// container of 65,536 rows never takes more than 8 KiB).
    fn bytes(&self) -> usize {
        match &self.bitmap {
            None => self.packed.capacity(),
            Some(_) => self.count as usize * 2,
        }
    }

    fn to_bitmap(&self) -> RoaringBitmap {
        if let Some(b) = &self.bitmap {
            return b.clone();
        }
        let mut out = RoaringBitmap::new();
        let (mut next, mut d, mut shift) = (0u32, 0u32, 0);
        for &b in &self.packed {
            d |= ((b & 0x7f) as u32) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                out.insert(next + d);
                next += d + 1;
                (d, shift) = (0, 0);
            }
        }
        out
    }
}

/// One indicator of a table.
#[derive(Clone, Debug)]
pub struct Item {
    pub kind: Kind,
    pub value: Box<str>,
    /// Earliest and latest time of its rows (ticks of the table's main
    /// time column), when some row has one.
    pub seen: Option<(i64, i64)>,
    /// Why it is internal (`None`: public, or a hash or address).
    pub internal: Option<&'static str>,
    rows: RowList,
}

impl Item {
    /// Rows holding it.
    pub fn count(&self) -> u32 {
        self.rows.count
    }

    /// The rows themselves.
    pub fn rows(&self) -> RoaringBitmap {
        self.rows.to_bitmap()
    }
}

/// The indicators of a table, ordered by kind, then value (addresses by
/// number).
#[derive(Clone, Debug, Default)]
pub struct List {
    pub items: Vec<Item>,
    /// Rows read, and rows that were to be read (they differ when the row
    /// lists reached their limit).
    pub read: u64,
    pub total: u64,
    /// Occurrences of further values, once `MAX_ITEMS` were listed.
    pub unlisted: u64,
    /// The time column of `seen`.
    pub time_column: Option<usize>,
    pub ms: f64,
}

/// Limits of a scan (tests lower them).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub items: usize,
    pub rows_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            items: MAX_ITEMS,
            rows_bytes: MAX_ROWS_BYTES,
        }
    }
}

/// Domains of the machines the evidence comes from (`corp.contoso.com` for
/// `ws06.corp.contoso.com`), from the values of its computer columns: they
/// name the victim, whatever their suffix.
fn own_domains(table: &Table) -> Vec<String> {
    let Some(ci) = table.column_index() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (c, name) in table.columns.iter().enumerate() {
        let n = name.to_ascii_lowercase();
        if !["computer", "computername", "machinename"].contains(&n.as_str()) {
            continue;
        }
        for (v, _) in crate::filter::value_counts(&ci, c, None).unwrap_or_default() {
            let v = v.trim().to_ascii_lowercase();
            let own = match v.split_once('.') {
                Some((_, d)) if d.contains('.') => d.to_string(),
                Some(_) => v,
                None => continue,
            };
            if name_ok(&own) && !out.contains(&own) && out.len() < 1000 {
                out.push(own);
            }
        }
    }
    out
}

fn is_own(own: &[String], host: &str) -> bool {
    own.iter().any(|d| {
        host.strip_suffix(d.as_str())
            .is_some_and(|h| h.is_empty() || h.ends_with('.'))
    })
}

/// Finds the indicators of `table`, in all its rows or in those of `only`.
/// `done` counts the rows read; `stop` ends the scan with `Cancelled`.
pub fn scan(
    table: &Table,
    only: Option<&RoaringBitmap>,
    limits: Limits,
    done: &AtomicU64,
    stop: &(dyn Fn() -> bool + Sync),
) -> Result<List> {
    const BLOCK: u64 = 4096;
    struct Hit {
        rows: Vec<u32>,
        seen: (i64, i64),
    }
    type Part = (Vec<FxHashMap<Box<str>, Hit>>, u64);

    let started = Instant::now();
    let n = table.row_count();
    let blocks = match only {
        Some(s) => table.par_blocks_of(s, BLOCK),
        None => {
            let mut all = RoaringBitmap::new();
            all.insert_range(0..n.min(u32::MAX as u64) as u32);
            table.par_blocks_of(&all, BLOCK)
        }
    };
    let hints: Vec<Hint> = table.columns.iter().map(|c| hint(c)).collect();
    let ci = table.column_index();
    let time_column = ci.as_ref().and_then(|ci| ci.primary_time);
    let ticks: Option<&[i64]> = ci
        .as_ref()
        .zip(time_column)
        .and_then(|(ci, c)| ci.cols.get(c)?.time.as_ref())
        .map(|t| t.ticks.as_slice());
    let own = own_domains(table);
    let (tables, quote) = (table.tables(), table.dialect.quote);

    let map = |b: &crate::table::Block<'_>| -> Part {
        let mut found: Vec<FxHashMap<Box<str>, Hit>> =
            Kind::ALL.iter().map(|_| FxHashMap::default()).collect();
        let mut read = 0;
        if stop() {
            return (found, read);
        }
        let mut x = Extractor::default();
        let (mut spans, mut tmp) = (Vec::new(), Vec::new());
        for k in 0..b.len() {
            let row = (b.first + k as u64) as u32;
            if only.is_some_and(|s| !s.contains(row)) {
                continue;
            }
            read += 1;
            let raw = b.row(k);
            let tick = ticks
                .and_then(|t| t.get(row as usize).copied())
                .filter(|&t| t != i64::MIN);
            let mut emit = |kind: Kind, v: &str| {
                let m = &mut found[kind as usize];
                if let Some(h) = m.get_mut(v) {
                    if h.rows.last() != Some(&row) {
                        h.rows.push(row);
                        if let Some(t) = tick {
                            h.seen = (h.seen.0.min(t), h.seen.1.max(t));
                        }
                    }
                    return;
                }
                let seen = tick.map_or((i64::MAX, i64::MIN), |t| (t, t));
                m.insert(
                    v.into(),
                    Hit {
                        rows: vec![row],
                        seen,
                    },
                );
            };
            crate::scan::split_row(tables, raw, &mut spans);
            for (c, s) in spans.iter().enumerate() {
                if s.end - s.start < 3 {
                    continue;
                }
                let text = decode_field(raw, s, quote, &mut tmp);
                x.cell(hints.get(c).copied().unwrap_or_default(), &text, &mut emit);
            }
        }
        done.fetch_add(read, Ordering::Relaxed);
        (found, read)
    };

    let mut index: Vec<FxHashMap<Box<str>, u32>> =
        Kind::ALL.iter().map(|_| FxHashMap::default()).collect();
    let mut out = List {
        total: only.map_or(n, |s| s.len().min(n)),
        time_column: ticks.and(time_column),
        ..List::default()
    };
    let mut bytes = 0isize;
    let mut full = false;
    let r = table.par_block_list_until(&blocks, stop, map, |_, (part, read)| {
        if stop() {
            return Err(Error::Cancelled);
        }
        for (kind, found) in Kind::ALL.into_iter().zip(part) {
            let index = &mut index[kind as usize];
            for (value, hit) in found {
                let i = match index.get(&value) {
                    Some(&i) => i as usize,
                    None if out.items.len() >= limits.items => {
                        out.unlisted += hit.rows.len() as u64;
                        continue;
                    }
                    None => {
                        let i = out.items.len();
                        index.insert(value.clone(), i as u32);
                        out.items.push(Item {
                            kind,
                            internal: None,
                            value,
                            seen: None,
                            rows: RowList::default(),
                        });
                        i
                    }
                };
                let it = &mut out.items[i];
                bytes += it.rows.extend(&hit.rows);
                if hit.seen.0 <= hit.seen.1 {
                    it.seen = Some(
                        it.seen
                            .map_or(hit.seen, |s| (s.0.min(hit.seen.0), s.1.max(hit.seen.1))),
                    );
                }
            }
        }
        out.read += read;
        if bytes > limits.rows_bytes as isize {
            full = true;
            return Err(Error::Cancelled);
        }
        Ok(())
    });
    match r {
        Err(Error::Cancelled) if full => {}
        r => r?,
    }
    drop(index);
    for it in &mut out.items {
        it.internal = internal(it.kind, &it.value).or_else(|| {
            let host = match it.kind {
                Kind::Domain => &*it.value,
                Kind::Url => url_host(&it.value)?,
                _ => return None,
            };
            is_own(&own, host).then_some("domain of a computer in this file")
        });
    }
    {
        use rayon::prelude::*;
        out.items.par_sort_unstable_by(|a, b| {
            a.kind.cmp(&b.kind).then_with(|| match a.kind {
                Kind::Ipv4 | Kind::Ipv6 => {
                    let ip = |i: &Item| i.value.parse::<IpAddr>().ok();
                    ip(a).cmp(&ip(b))
                }
                _ => a.value.cmp(&b.value),
            })
        });
    }
    out.ms = started.elapsed().as_secs_f64() * 1e3;
    Ok(out)
}

#[cfg(test)]
#[path = "ioc_tests.rs"]
mod tests;
