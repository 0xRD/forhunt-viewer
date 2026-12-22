//! Firewall, VPN, web server and proxy logs: one line of a log in, one record with
//! common field names out.
//!
//! - [`sniff`] tells whether the start of a file is such a log.
//! - [`parse`] reads one line; the product is detected per line, so files a
//!   syslog server filled from several devices work.
//!
//! Every field a line holds comes out: the common ones in [`Record::get`],
//! the others in [`Record::extra`] under the vendor's own names. Values are
//! never invented: a time without year or zone says so (see
//! [`time::Stamp`]).

mod adc;
mod cisco;
mod kvlogs;
mod open;
mod paloalto;
mod syslogs;
pub mod text;
pub mod time;
mod web;

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use text::{Header, Pairs};
use time::Stamp;
pub use web::Layout;

macro_rules! fields {
    ($($(#[$m:meta])* $v:ident => $n:literal,)*) => {
        /// The common fields, in display order: what an analyst reads first.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum F { $($(#[$m])* $v,)* }
        impl F {
            pub const ALL: &[F] = &[$(F::$v,)*];
            pub const NAMES: &[&str] = &[$($n,)*];
            pub fn name(self) -> &'static str { Self::NAMES[self as usize] }
        }
    };
}

fields! {
    /// The device that wrote the line.
    Computer => "Computer",
    /// traffic, threat, web, dns, vpn, auth, admin or system.
    Category => "Category",
    /// allowed, blocked, success or failure, when the line says so.
    Outcome => "Outcome",
    SrcIp => "SrcIp",
    SrcPort => "SrcPort",
    DstIp => "DstIp",
    DstPort => "DstPort",
    User => "User",
    /// The vendor's word.
    Action => "Action",
    Protocol => "Protocol",
    Application => "Application",
    Rule => "Rule",
    Message => "Message",
    Threat => "Threat",
    /// Of an HTTP request, like the next five.
    Method => "Method",
    /// The status code of the answer.
    Status => "Status",
    /// The site asked for.
    Host => "Host",
    Url => "Url",
    UserAgent => "UserAgent",
    Referer => "Referer",
    /// Sent by `SrcIp`.
    BytesSent => "BytesSent",
    /// Received by `SrcIp`.
    BytesReceived => "BytesReceived",
    /// Both ways.
    Bytes => "Bytes",
    /// As written (seconds, or h:mm:ss).
    Duration => "Duration",
    /// Zone, else interface.
    SrcZone => "SrcZone",
    DstZone => "DstZone",
    NatSrcIp => "NatSrcIp",
    NatSrcPort => "NatSrcPort",
    NatDstIp => "NatDstIp",
    NatDstPort => "NatDstPort",
    /// The vendor's own type of log.
    LogType => "LogType",
    /// The vendor's message number.
    MsgId => "MsgId",
    Severity => "Severity",
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Product {
    FortiGate,
    PanOs,
    CiscoAsa,
    CiscoFtd,
    Meraki,
    CheckPoint,
    JuniperSrx,
    SonicWall,
    SophosFirewall,
    SophosUtm,
    Stormshield,
    WatchGuard,
    Forcepoint,
    Ivanti,
    F5BigIp,
    NetScaler,
    PfSense,
    OpenVpn,
    StrongSwan,
    Netfilter,
    WindowsFirewall,
    Iis,
    /// An access log in the format Apache and Nginx share.
    WebAccess,
    Apache,
    Nginx,
    HaProxy,
    Squid,
    /// CEF or LEEF of another vendor, or a W3C log of another program.
    Other,
}

/// One line of the "supported devices" lists (README, start page).
pub struct Supported {
    pub vendor: &'static str,
    pub products: &'static str,
    /// The formats read.
    pub formats: &'static str,
    pub vpn: &'static str,
}

/// What is read, largest vendors first.
pub const SUPPORTED: &[Supported] = &[
    Supported {
        vendor: "Palo Alto Networks",
        products: "PAN-OS firewalls, Panorama",
        formats: "syslog CSV, CEF, LEEF",
        vpn: "GlobalProtect",
    },
    Supported {
        vendor: "Fortinet",
        products: "FortiGate",
        formats: "key=value, CSV, CEF",
        vpn: "IPsec, SSL VPN",
    },
    Supported {
        vendor: "Cisco",
        products: "ASA, Firepower / FTD, Meraki MX",
        formats: "syslog",
        vpn: "AnyConnect / Secure Client, IPsec",
    },
    Supported {
        vendor: "Check Point",
        products: "Quantum gateways",
        formats: "Log Exporter syslog, CEF, LEEF",
        vpn: "Mobile Access, IPsec",
    },
    Supported {
        vendor: "Juniper",
        products: "SRX",
        formats: "structured and plain syslog",
        vpn: "IPsec",
    },
    Supported {
        vendor: "Sophos",
        products: "Firewall (XG / XGS), UTM",
        formats: "key=value",
        vpn: "SSL VPN, IPsec",
    },
    Supported {
        vendor: "SonicWall",
        products: "SonicOS firewalls, SMA 100",
        formats: "key=value, CEF",
        vpn: "SSL VPN, IPsec",
    },
    Supported {
        vendor: "Stormshield",
        products: "SNS",
        formats: "key=value (syslog or the appliance's own files)",
        vpn: "SSL VPN, IPsec",
    },
    Supported {
        vendor: "WatchGuard",
        products: "Firebox",
        formats: "syslog, LEEF",
        vpn: "SSL VPN, IPsec",
    },
    Supported {
        vendor: "Forcepoint",
        products: "NGFW",
        formats: "CEF, LEEF",
        vpn: "",
    },
    Supported {
        vendor: "Ivanti / Pulse Secure",
        products: "Connect Secure",
        formats: "standard, WELF",
        vpn: "SSL VPN",
    },
    Supported {
        vendor: "F5",
        products: "BIG-IP (APM, AFM, ASM)",
        formats: "syslog, key=value, CEF",
        vpn: "APM",
    },
    Supported {
        vendor: "Citrix",
        products: "NetScaler ADC / Gateway",
        formats: "syslog, CEF",
        vpn: "Gateway SSL VPN",
    },
    Supported {
        vendor: "Netgate / OPNsense",
        products: "pfSense, OPNsense",
        formats: "filterlog",
        vpn: "OpenVPN, IPsec (strongSwan)",
    },
    Supported {
        vendor: "Linux",
        products: "netfilter (iptables, nftables, UFW, UniFi)",
        formats: "kernel log",
        vpn: "OpenVPN, strongSwan",
    },
    Supported {
        vendor: "Microsoft",
        products: "Windows Defender Firewall",
        formats: "pfirewall.log",
        vpn: "",
    },
];

/// Web servers and proxies: the program, its logs and their formats.
pub const SUPPORTED_WEB: &[(&str, &str)] = &[
    (
        "Microsoft IIS",
        "W3C logs with any choice of fields, HTTPERR, FTP",
    ),
    (
        "Apache",
        "access logs (common, combined, vhost), error log, ModSecurity",
    ),
    ("Nginx", "access logs (combined, main), error log"),
    ("HAProxy", "HTTP, HTTPS, TCP and CLF formats, events"),
    ("Squid", "access.log (native, common, combined), cache.log"),
];

impl Product {
    /// Vendor and product, as shown in the `Product` column.
    pub fn name(self) -> &'static str {
        match self {
            Product::FortiGate => "Fortinet FortiGate",
            Product::PanOs => "Palo Alto PAN-OS",
            Product::CiscoAsa => "Cisco ASA",
            Product::CiscoFtd => "Cisco FTD",
            Product::Meraki => "Cisco Meraki",
            Product::CheckPoint => "Check Point",
            Product::JuniperSrx => "Juniper SRX",
            Product::SonicWall => "SonicWall",
            Product::SophosFirewall => "Sophos Firewall",
            Product::SophosUtm => "Sophos UTM",
            Product::Stormshield => "Stormshield SNS",
            Product::WatchGuard => "WatchGuard Firebox",
            Product::Forcepoint => "Forcepoint NGFW",
            Product::Ivanti => "Ivanti Connect Secure",
            Product::F5BigIp => "F5 BIG-IP",
            Product::NetScaler => "Citrix NetScaler",
            Product::PfSense => "pfSense / OPNsense",
            Product::OpenVpn => "OpenVPN",
            Product::StrongSwan => "strongSwan",
            Product::Netfilter => "Linux netfilter",
            Product::WindowsFirewall => "Windows Firewall",
            Product::Iis => "Microsoft IIS",
            Product::WebAccess => "Apache / Nginx",
            Product::Apache => "Apache",
            Product::Nginx => "Nginx",
            Product::HaProxy => "HAProxy",
            Product::Squid => "Squid",
            Product::Other => "CEF / LEEF",
        }
    }
}

/// Which connection a line opens or closes, for devices whose closing
/// lines do not say who started it (Cisco ASA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conn {
    /// Opened; `true` if by the second address named (outbound).
    Built(u64, bool),
    /// Closed: source and destination are in the order written.
    Teardown(u64),
}

#[derive(Clone, Debug)]
pub struct Record {
    pub product: Product,
    /// For [`Product::Other`]: the vendor and product of the CEF / LEEF
    /// header, or the software a W3C log names.
    pub other: String,
    pub stamp: Option<Stamp>,
    pub conn: Option<Conn>,
    fields: Vec<String>,
    /// The remaining fields, by the vendor's names.
    pub extra: Vec<(String, String)>,
}

impl Record {
    fn new(product: Product, h: &Header) -> Record {
        let mut r = Record {
            product,
            other: String::new(),
            stamp: h.stamp,
            conn: None,
            fields: vec![String::new(); F::ALL.len()],
            extra: Vec::new(),
        };
        r.set(F::Computer, h.host.trim_end_matches(':'));
        r
    }

    pub fn product_name(&self) -> &str {
        if self.other.is_empty() {
            self.product.name()
        } else {
            &self.other
        }
    }

    pub fn get(&self, f: F) -> &str {
        &self.fields[f as usize]
    }

    fn has(&self, f: F) -> bool {
        !self.get(f).is_empty()
    }

    /// Sets a field; blank and "not available" values leave it alone.
    fn set(&mut self, f: F, v: &str) {
        let v = v.trim();
        if !blank(v) {
            self.fields[f as usize].clear();
            self.fields[f as usize].push_str(v);
        }
    }

    /// Sets a field that has no value yet.
    fn or(&mut self, f: F, v: &str) {
        if !self.has(f) {
            self.set(f, v);
        }
    }

    fn more(&mut self, name: &str, v: &str) {
        if !v.trim().is_empty() {
            self.extra.push((name.to_string(), v.trim().to_string()));
        }
    }

    /// Swaps source and destination (addresses, ports, zones, NAT).
    pub fn swap_ends(&mut self) {
        for (a, b) in [
            (F::SrcIp, F::DstIp),
            (F::SrcPort, F::DstPort),
            (F::SrcZone, F::DstZone),
            (F::NatSrcIp, F::NatDstIp),
            (F::NatSrcPort, F::NatDstPort),
        ] {
            self.fields.swap(a as usize, b as usize);
        }
    }

    /// `ip`, `ip:port`, `ip/port` or `[ip]:port` into two fields.
    fn addr(&mut self, ip: F, port: F, s: &str) {
        let (a, p) = split_addr(s);
        self.set(ip, a);
        self.set(port, p);
    }

    /// Fills each field from the first of its keys with a value; the used
    /// pair is taken out of `kv`.
    fn map(&mut self, kv: &mut Pairs, table: &[(F, &[&str])]) {
        for (f, keys) in table {
            if self.has(*f) && *f != F::Computer {
                continue;
            }
            for k in *keys {
                if let Some(i) = kv.iter().position(|(n, v)| n == k && !blank(bare(v))) {
                    let (_, v) = kv.remove(i);
                    self.set(*f, bare(&v));
                    break;
                }
            }
        }
    }

    /// The pairs `map` left, under their own names (or CEF labels).
    fn rest(&mut self, kv: Pairs) {
        for (k, v) in kv {
            match v.split_once('\u{1f}') {
                Some((label, v)) => self.more(label, v),
                None => self.more(k, &v),
            }
        }
    }

    /// Last touches common to every vendor.
    fn finish(mut self) -> Record {
        if let Some(p) = protocol(self.get(F::Protocol)) {
            self.set(F::Protocol, p);
        } else {
            let p = self.get(F::Protocol).to_ascii_lowercase();
            self.set(F::Protocol, &p);
        }
        if !self.has(F::Outcome) {
            let o = outcome(self.get(F::Action));
            self.set(F::Outcome, o);
        }
        if !self.has(F::Bytes)
            && let (Ok(a), Ok(b)) = (
                self.get(F::BytesSent).parse::<u64>(),
                self.get(F::BytesReceived).parse::<u64>(),
            )
        {
            self.set(F::Bytes, &a.saturating_add(b).to_string());
        }
        self
    }
}

/// Takes the value of `key` out of the pairs.
fn take<'a>(kv: &mut Pairs<'a>, key: &str) -> Option<Cow<'a, str>> {
    let i = kv.iter().position(|(k, _)| *k == key)?;
    Some(kv.remove(i).1)
}

fn peek<'b>(kv: &'b Pairs<'_>, key: &str) -> &'b str {
    kv.iter()
        .find(|(k, _)| *k == key)
        .map_or("", |(_, v)| bare(v))
}

/// A value without the CEF label it carries.
fn bare(v: &str) -> &str {
    v.split_once('\u{1f}').map_or(v, |(_, v)| v)
}

fn blank(v: &str) -> bool {
    matches!(v.trim(), "" | "-" | "N/A" | "n/a" | "(null)" | "\"\"")
}

/// Address and port (or `""`).
fn split_addr(s: &str) -> (&str, &str) {
    let s = s.trim();
    if s.parse::<std::net::IpAddr>().is_ok() {
        return (s, "");
    }
    if let Some(t) = s.strip_prefix('[')
        && let Some((a, p)) = t.split_once(']')
    {
        return (a, p.trim_start_matches(':'));
    }
    let port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    for sep in ['/', ':', '.'] {
        if let Some((a, p)) = s.rsplit_once(sep)
            && port(p)
            && (sep == '/'
                || a.parse::<std::net::IpAddr>().is_ok()
                || (sep == ':' && !a.contains(':')))
        {
            return (a, p);
        }
    }
    (s, "")
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// The name of an IP protocol number.
fn protocol(p: &str) -> Option<&'static str> {
    Some(match p {
        "1" => "icmp",
        "2" => "igmp",
        "6" => "tcp",
        "17" => "udp",
        "41" => "ipv6",
        "47" => "gre",
        "50" => "esp",
        "51" => "ah",
        "58" => "ipv6-icmp",
        "88" => "eigrp",
        "89" => "ospf",
        "103" => "pim",
        "112" => "vrrp",
        "132" => "sctp",
        _ => return None,
    })
}

/// Vendors' action words, as one of four outcomes. Words that do not say
/// what became of the traffic or login give `""`. Logged-only detections
/// ("alert", "detect") went through: allowed.
pub fn outcome(action: &str) -> &'static str {
    let a = action.trim().to_ascii_lowercase();
    let a = a.trim_matches('"');
    match a {
        "accept" | "accepted" | "allow" | "allowed" | "permit" | "permitted" | "pass"
        | "passed" | "passthrough" | "forward" | "forwarded" | "close" | "closed"
        | "client-rst" | "server-rst" | "timeout" | "trust" | "fastpath" | "bypass" | "alert"
        | "detect" | "detected" | "monitor" | "monitored" | "continue" | "est-allowed"
        | "allowed by policy" | "proxyallow" | "log" | "logged" | "alarm-without-drop"
        | "not blocked" | "open" => "allowed",
        "deny" | "denied" | "drop" | "dropped" | "block" | "blocked" | "reject" | "rejected"
        | "discard" | "discarded" | "reset" | "reset-both" | "reset-client" | "reset-server"
        | "reset-drop" | "reset_client" | "reset_server" | "drop_session" | "clear_session"
        | "drop-icmp" | "drop-all-packets" | "block-url" | "block-ip" | "block-continue"
        | "block-override" | "random-drop" | "syncookie-sent" | "sinkhole" | "prevent"
        | "prevented" | "quarantine" | "quarantined" | "blocked by policy" | "block with reset"
        | "interactive block" | "close-client" | "close-server" => "blocked",
        "success" | "successful" | "succeeded" | "succeed" | "log in" | "ssl-login"
        | "auth-success" => "success",
        "fail" | "failed" | "failure" | "failed log in" | "ssl-login-fail" | "auth-fail"
        | "auth-failure" | "login failed" => "failure",
        _ => "",
    }
}

/// What a message says once the names in it are gone, in lower case: a user
/// called `jfaillard` is no failure. `user` is the one already read.
/// `LoginFailed` is given as two words.
fn said(text: &str, user: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    // Taking out `failed` would hide the verdict instead.
    let known = [
        "fail",
        "success",
        "succeeded",
        "denied",
        "reject",
        "invalid",
    ];
    let user = Some(user).filter(|u| {
        let low = u.to_ascii_lowercase();
        !u.is_empty()
            && !u.contains(char::is_whitespace)
            && !known.iter().any(|w| {
                low.strip_prefix(w)
                    .is_some_and(|t| matches!(t, "" | "ed" | "ful" | "ure"))
            })
    });
    let mut last: Option<char> = None;
    let mut i = 0;
    // The end of the last quoted text looked for: none follows it.
    let mut unquoted = false;
    while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        if let Some(u) = user
            && edge(last)
            && let Some(t) = rest.strip_prefix(u)
            && edge(t.chars().next())
        {
            i += u.len();
            last = Some(' ');
            out.push(' ');
            continue;
        }
        if c == '\'' && !unquoted && edge(last) {
            match rest[1..].find('\'') {
                Some(n) => {
                    i += n + 2;
                    last = Some(' ');
                    out.push(' ');
                    continue;
                }
                None => unquoted = true,
            }
        }
        if c.is_uppercase() && last.is_some_and(char::is_lowercase) {
            out.push(' ');
        }
        out.push(c.to_ascii_lowercase());
        last = Some(c);
        i += c.len_utf8();
    }
    // `was not successful`, `without success`: a failure, said otherwise.
    if ["not", "n't", "without", "never"]
        .iter()
        .any(|w| out.contains(w))
    {
        return NEGATED.replace_all(&out, "failed").into_owned();
    }
    out
}

static NEGATED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\b(?:not|cannot|without|never)|n't)(?: (?:be|been|yet|fully|any|a|was|were))* (?:succe\w*|accepted|allowed|permitted|authori[sz]ed|authenticated|established|logged in)\b").unwrap()
});

/// True if one of `words` starts a word of `text` (as [`said`] gives it).
fn has_word(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| {
        text.match_indices(w)
            .any(|(i, _)| !text[..i].ends_with(char::is_alphanumeric))
    })
}

/// Which product wrote this line; `None` for anything else.
pub fn detect(line: &str) -> Option<Product> {
    match web(line) {
        Some(r) => Some(r.product),
        None => detect_network(line),
    }
}

/// Reads a line of a web server or proxy. An event in CEF or LEEF is not
/// one, even if its message quotes one.
fn web(line: &str) -> Option<Record> {
    let events = |s: &str| s.starts_with("CEF:") || s.starts_with("LEEF:");
    if (line.contains("CEF:") || line.contains("LEEF:"))
        && (events(line)
            || line.split_once(' ').is_some_and(|(_, s)| events(s))
            || events(text::header(line).body))
        && (text::cef(line).is_some() || text::leef(line).is_some())
    {
        return None;
    }
    web::parse(line)
}

/// Firewalls and VPNs.
fn detect_network(line: &str) -> Option<Product> {
    let has = |s: &str| line.contains(s);
    if has("|") && (text::cef(line).is_some() || text::leef(line).is_some()) {
        return Some(syslogs::cef_product(line));
    }
    // The program that speaks names itself: whatever a user name in its
    // message looks like.
    if (has("openvpn") || has("charon"))
        && let Some(p @ (Product::OpenVpn | Product::StrongSwan)) = open::by_program(line)
    {
        return Some(p);
    }
    if let Some(p) = cisco::detect(line) {
        return Some(p);
    }
    if has("=") {
        if let Some(p) = kvlogs::detect(line) {
            return Some(p);
        }
        if open::is_netfilter(line) {
            return Some(Product::Netfilter);
        }
    }
    if paloalto::detect(line) {
        return Some(Product::PanOs);
    }
    if syslogs::is_checkpoint(line) {
        return Some(Product::CheckPoint);
    }
    if syslogs::is_juniper(line) {
        return Some(Product::JuniperSrx);
    }
    if syslogs::is_watchguard(line) {
        return Some(Product::WatchGuard);
    }
    if let Some(p) = adc::detect(line) {
        return Some(p);
    }
    open::detect(line)
}

/// Parses one line. `None` when no product recognises it, or for a line
/// that is no event (the `#Fields:` lines of Windows Firewall).
pub fn parse(line: &str) -> Option<Record> {
    let line = line.trim_start_matches('\u{feff}').trim();
    // First: these are read from the start of the line, and a URL may hold
    // anything.
    if let Some(r) = web(line) {
        return Some(r.finish());
    }
    let p = detect_network(line)?;
    let h = text::header(line);
    let r = if line.contains('|') {
        syslogs::cef(p, line, &h)
    } else {
        None
    };
    let r = r.or_else(|| match p {
        Product::PanOs => paloalto::parse(line, &h),
        Product::CiscoAsa | Product::CiscoFtd => cisco::asa(p, line, &h),
        Product::Meraki => cisco::meraki(line, &h),
        Product::CheckPoint => syslogs::checkpoint(line, &h),
        Product::JuniperSrx => syslogs::juniper(line, &h),
        Product::WatchGuard => syslogs::watchguard(line, &h),
        Product::FortiGate
        | Product::SonicWall
        | Product::SophosFirewall
        | Product::SophosUtm
        | Product::Stormshield => kvlogs::parse(p, line, &h),
        Product::Ivanti => kvlogs::ivanti(line, &h),
        Product::F5BigIp => adc::f5(line, &h),
        Product::NetScaler => adc::netscaler(line, &h),
        Product::PfSense => open::pfsense(&h),
        Product::OpenVpn => open::openvpn(&h),
        Product::StrongSwan => open::strongswan(&h),
        Product::Netfilter => open::netfilter(line, &h),
        Product::WindowsFirewall => open::windows(line, &h),
        Product::Forcepoint
        | Product::Other
        | Product::Iis
        | Product::WebAccess
        | Product::Apache
        | Product::Nginx
        | Product::HaProxy
        | Product::Squid => None,
    })?;
    Some(r.finish())
}

/// [`parse`] for a line of a file whose `#` lines were given to `layout`.
pub fn parse_in(layout: &Layout, line: &str) -> Option<Record> {
    match layout.parse(line) {
        Some(r) => Some(r.finish()),
        None => parse(line),
    }
}

/// True if a file starting with `head` is a log this crate reads: at least
/// half of its first lines are recognised. A CSV with a header row whose
/// cells hold such messages is not one: it already has its columns.
pub fn sniff(head: &str) -> bool {
    let mut layout = Layout::default();
    // Each line, and whether it is recognised.
    let mut lines: Vec<(&str, bool)> = Vec::new();
    for l in head.split('\n') {
        let l = l.trim_start_matches('\u{feff}').trim();
        // `sep=;`: a CSV written for Excel.
        if l.is_empty() || is_separator_line(l) {
            continue;
        }
        // IIS and the Windows firewall start with a few `#Name: value`
        // lines.
        // (`#,Time,Message` is the header of a table.)
        if l.starts_with('#') && !(is_table_header(l) && !l.starts_with("# ")) {
            layout.directive(l);
            if !l.starts_with("#Software:") || detect(l).is_none() {
                continue;
            }
        }
        lines.push((l, layout.parse(l).is_some() || detect(l).is_some()));
        if lines.len() == 101 {
            break;
        }
    }
    // The last line may be cut by the end of `head`.
    if lines.len() > 1 {
        lines.pop();
    }
    let Some((first, seen)) = lines.first() else {
        return false;
    };
    if first.starts_with('{') || !seen && is_table_header(first) {
        return false;
    }
    let known = lines.iter().filter(|(_, k)| *k).count();
    known > 0 && known * 2 >= lines.len()
}

fn is_separator_line(l: &str) -> bool {
    l.len() <= 6 && l.starts_with("sep=")
}

/// True if a file starts like a table or JSON made by another tool, whose
/// cells may quote the lines of a firewall.
pub fn is_export(head: &str) -> bool {
    head.lines()
        .map(|l| l.trim_start_matches('\u{feff}').trim())
        .find(|l| !l.is_empty() && !is_separator_line(l))
        .is_some_and(|l| l.starts_with('{') || is_table_header(l) && detect(l).is_none())
}

/// `Time,Host,Message`: names, no values.
fn is_table_header(l: &str) -> bool {
    let sep = [',', ';', '\t', '|'].into_iter().find(|c| l.contains(*c));
    let name = |s: &str| {
        let s = s.trim().trim_matches('"');
        // `Time (UTC+01:00)`
        let s = match s.split_once(" (") {
            Some((n, unit)) if unit.ends_with(')') => n,
            _ => s,
        };
        s.len() <= 64
            && s.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '@' | '#'))
            && !s.contains(['=', ':', '<', '{'])
    };
    match sep {
        // An index without a name, a comma too many: one empty cell.
        Some(c) => {
            let cells: Vec<&str> = l.split(c).map(str::trim).collect();
            let empty = cells
                .iter()
                .filter(|s| s.trim_matches('"').is_empty())
                .count();
            cells.len() > empty + 1
                && empty <= 1
                && cells
                    .iter()
                    .all(|s| s.trim_matches('"').is_empty() || name(s))
        }
        None => name(l) && !l.contains(' '),
    }
}

#[cfg(test)]
mod tests;
