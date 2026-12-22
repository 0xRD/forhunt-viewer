//! Open-source firewalls and VPNs (pfSense / OPNsense, netfilter, OpenVPN,
//! strongSwan) and the Windows firewall.

use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Header};
use crate::{F, Product, Record, is_ip};

macro_rules! re {
    ($($n:ident = $r:expr;)*) => {
        $(static $n: LazyLock<Regex> = LazyLock::new(|| Regex::new($r).unwrap());)*
    };
}

re! {
    WINDOWS = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d (ALLOW|DROP|OPEN|CLOSE|OPEN-INBOUND|INFO-EVENTS-LOST) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+)";
    // OpenVPN's own log file has no program name: its set phrases instead,
    // whole enough to be nobody else's...
    OVPN = r"(?:Peer Connection Initiated with|MULTI: (?:multi_|Learn: |primary virtual|new |bad |Outgoing|TCP |Connection from)|MULTI_sva: |TLS: (?:Initial packet from|Username/Password|new session|soft reset|tls_)|TLS Error: (?:TLS |cannot locate|incoming packet|Unroutable|reading acknowledge|local/remote|client->client)|TLS Auth Error: |VERIFY (?:OK: depth|ERROR: depth|(?:EKU|KU) (?:OK|ERROR))|peer info: IV_|Control Channel(?::|MTU| Authentication:) |Data Channel(?:: (?:using|cipher)| (?:Encrypt|Decrypt|MTU))|PUSH: Received control message|SENT CONTROL \[|OPTIONS IMPORT: |Initialization Sequence Completed|AUTH: Received control message|SIG(?:TERM|USR1|HUP|INT)\[(?:soft|hard)|OpenVPN \d\.\d\S* \S*(?:-linux|-w64|-pc|-freebsd|Windows|\[)|Inactivity timeout \(--|Connection reset, restarting \[|PLUGIN_(?:AUTH|CALL|INIT|CLOSE)|IFCONFIG POOL|ROUTE_GATEWAY |net_(?:route|addr|iface)_|Socket Buffers: R=|Timers: ping|(?:TCP|UDP)v[46]\S* link (?:local|remote)|\[AF_INET6?\])";
    // ... or a weaker one after the address of the peer.
    OVPN_WEAK = r"(?:^| )(?:[^\s/]+/)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+?):\d+ (?:MULTI: |TLS: |TLS Error|TLS Auth Error|VERIFY |peer info: |Control Channel|Data Channel|PUSH: |AUTH_FAILED|Inactivity timeout|Connection reset|SIG[A-Z0-9]+\[)";
    // (what is quick to look for in it)
    OVPN_WORD = r"MULTI: |TLS|VERIFY |peer info: |Control Channel|Data Channel|PUSH: |AUTH_FAILED|Inactivity timeout|Connection reset|SIG[A-Z0-9]+\[";
    OVPN_PEER = r"^(?:us=\d+ )?(?:([^\s/]+)/)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]+?):(\d+) (.*)$";
    OVPN_AF = r"\[AF_INET6?\](?:::ffff:)?([0-9a-fA-F.:]+):(\d+)";
    OVPN_USER = r"(?:[Uu]sername '([^']+)'|authentication succeeded for username '([^']+)'|user '([^']+)'|^\[([^\]]+)\] Peer Connection Initiated)";
    OVPN_POOL = r"(?:MULTI: Learn: |primary virtual IP for \S+: |MULTI_sva: pool returned IPv4=)([0-9.]+)";
    OVPN_ADDRESS = r"\baddress '([0-9a-fA-F.:\[\]]+)'";
    SWAN_USER = r"\bauthentication of '([^']+)'( \(myself\))?";
    SWAN = r"(?:from|between|===?|\.\.\.) ?([0-9a-fA-F.:]+)\[(\d+)\] (?:to|and) ([0-9a-fA-F.:]+)\[(\d+)\]";
    SWAN_PEER = r"established between ([0-9a-fA-F.:]+)\[([^\]]*)\]\.\.\.([0-9a-fA-F.:]+)\[([^\]]*)\]";
    WEB_LOGIN = r"(?i)(success|fail|error).*?user '(.*)' from:? ([0-9a-fA-F.:]+)";
    // `with EAP`, `with RSA_EMSA_PKCS1_SHA2_256`, `with pre-shared key`
    SWAN_EAP = r"^EAP method \S+ failed for peer ([0-9a-fA-F.:]+[0-9a-fA-F])";
}

/// Netfilter's packet description, whatever its prefix.
pub fn is_netfilter(line: &str) -> bool {
    let Some(at) = line.find("IN=") else {
        return false;
    };
    // Only the rule's prefix (29 characters at most) and the kernel's uptime
    // come before; not another device's message, whose user name says all this.
    let body = text::header(line).body;
    let from = (body.as_ptr() as usize).saturating_sub(line.as_ptr() as usize);
    let prefix = line.get(from..at).unwrap_or("");
    prefix.len() <= 128
        && !prefix.contains(['"', '\''])
        && prefix.bytes().filter(|c| *c == b',').count() < 4
        && line.contains(" OUT=")
        && line.contains("SRC=")
        && line.contains("DST=")
        && line.contains("PROTO=")
}

/// OpenVPN and strongSwan, by the program's name in the syslog header.
pub fn by_program(line: &str) -> Option<Product> {
    let prog = text::header(line).prog;
    if prog.starts_with("openvpn") || prog.starts_with("ovpn") {
        Some(Product::OpenVpn)
    } else if prog.starts_with("charon") || prog == "ipsec" {
        Some(Product::StrongSwan)
    } else {
        None
    }
}

pub fn detect(line: &str) -> Option<Product> {
    if line.starts_with("#Software: Microsoft Windows Firewall") || WINDOWS.is_match(line) {
        return Some(Product::WindowsFirewall);
    }
    let h = text::header(line);
    if h.prog == "filterlog" || h.prog == "pf" {
        return h.body.contains(",match,").then_some(Product::PfSense);
    }
    if h.prog.ends_with("php-fpm") && WEB_LOGIN.is_match(h.body) {
        return Some(Product::PfSense);
    }
    if let Some(p) = by_program(line) {
        return Some(p);
    }
    (h.stamp.is_some() && (OVPN.is_match(line) || weak(line))).then_some(Product::OpenVpn)
}

fn weak(line: &str) -> bool {
    // `08:00:00` looks like an address and a port.
    OVPN_WORD.is_match(line) && OVPN_WEAK.captures(line).is_some_and(|c| is_ip(&c[1]))
}

/// pfSense and OPNsense `filterlog`: values by position.
pub fn pfsense(h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::PfSense, h);
    if let Some(c) = WEB_LOGIN.captures(h.body)
        && !h.body.contains(",match,")
    {
        r.set(F::Category, "auth");
        r.set(F::LogType, "webConfigurator");
        r.set(F::User, &c[2]);
        r.set(F::SrcIp, &c[3]);
        let ok = c[1].eq_ignore_ascii_case("success");
        r.set(F::Outcome, if ok { "success" } else { "failure" });
        r.set(F::Message, h.body);
        return Some(r);
    }
    let v: Vec<&str> = h.body.split(',').map(str::trim).collect();
    let g = |i: usize| v.get(i).copied().unwrap_or("");
    r.set(F::Category, "traffic");
    r.set(F::LogType, "filterlog");
    // The rule's stable number (its label in OPNsense).
    r.set(F::Rule, g(3));
    r.more("rulenr", g(0));
    r.more("anchor", g(2));
    r.set(F::SrcZone, g(4));
    r.set(F::Action, g(6));
    r.more("direction", g(7));
    let at = match g(8) {
        "4" => {
            r.set(F::Protocol, g(16));
            r.more("ttl", g(11));
            18
        }
        "6" => {
            r.set(F::Protocol, g(12));
            r.more("hoplimit", g(11));
            15
        }
        _ => return Some(r),
    };
    r.set(F::SrcIp, g(at));
    r.set(F::DstIp, g(at + 1));
    r.more("length", g(at - 1));
    let p = r.get(F::Protocol).to_ascii_lowercase();
    if p == "tcp" || p == "udp" {
        r.set(F::SrcPort, g(at + 2));
        r.set(F::DstPort, g(at + 3));
        if p == "tcp" {
            r.more("tcpflags", g(at + 5));
        }
    } else {
        let rest = v.get(at + 2..).unwrap_or(&[]).join(",");
        r.more("detail", &rest);
    }
    // An outgoing packet leaves by the interface.
    if g(7) == "out" {
        let i = r.get(F::SrcZone).to_string();
        r.fields[F::SrcZone as usize].clear();
        r.set(F::DstZone, &i);
    }
    Some(r)
}

/// Kernel log of iptables / nftables rules, UFW and UniFi gateways.
pub fn netfilter(line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::Netfilter, h);
    r.set(F::Category, "traffic");
    let at = line.find("IN=")?;
    // The rule's prefix: what is between the header and `IN=`.
    let from = line.len() - h.body.len().min(line.len());
    let mut prefix = line.get(from.min(at)..at).unwrap_or("").trim();
    // `[12345.678901]`, the kernel's uptime.
    if let Some(t) = prefix.strip_prefix('[')
        && let Some((n, rest)) = t.split_once(']')
        && n.trim().bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        prefix = rest.trim();
    }
    let prefix = prefix.trim_end_matches(':');
    let name = prefix.trim_matches(|c| matches!(c, '[' | ']'));
    r.set(F::Rule, name);
    let up = name.to_ascii_uppercase();
    let word = |list: &[&str]| {
        up.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| list.contains(&w))
    };
    let action = if word(&["DROP", "DROPPED", "BLOCK", "BLOCKED"]) {
        "drop"
    } else if word(&["REJECT", "REJECTED"]) {
        "reject"
    } else if word(&["DENY", "DENIED"]) {
        "deny"
    } else if word(&["ACCEPT", "ALLOW", "ACCEPTED", "ALLOWED", "PASS"]) {
        "accept"
    } else {
        // EdgeOS / UniFi: `WAN_IN-default-D`.
        match up.rsplit_once('-').map(|(_, s)| s) {
            Some("D") => "drop",
            Some("R") => "reject",
            Some("A") => "accept",
            _ => "",
        }
    };
    r.set(F::Action, action);
    let mut flags = Vec::new();
    // An ICMP error quotes the packet it is about, with its own addresses and
    // ports, in brackets.
    let (packet, quoted) = line[at..].split_once(" [").unwrap_or((&line[at..], ""));
    r.more("Quoted", quoted.trim_end().trim_end_matches(']'));
    for w in packet.split_whitespace() {
        let Some((k, v)) = w.split_once('=') else {
            flags.push(w);
            continue;
        };
        match k {
            "IN" => r.set(F::SrcZone, v),
            "OUT" => r.set(F::DstZone, v),
            "SRC" => r.or(F::SrcIp, v),
            "DST" => r.or(F::DstIp, v),
            "PROTO" => r.or(F::Protocol, v),
            "SPT" => r.or(F::SrcPort, v),
            "DPT" => r.or(F::DstPort, v),
            _ => r.more(k, v),
        }
    }
    r.more("Flags", &flags.join(" "));
    Some(r)
}

pub fn openvpn(h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::OpenVpn, h);
    r.set(F::Category, "vpn");
    let mut msg = h.body;
    // Its own log file: `user/192.0.2.1:1194 text` is no syslog host.
    if !h.prog.starts_with("openvpn") && !h.prog.starts_with("ovpn") {
        r.fields[F::Computer as usize].clear();
    }
    let whole;
    if h.prog.is_empty() && !h.host.is_empty() {
        whole = format!("{} {}", h.host, h.body);
        msg = &whole;
    } else if !h.prog.is_empty() && !h.prog.starts_with("openvpn") && !h.prog.starts_with("ovpn") {
        whole = format!("{} {}: {}", h.host, h.prog, h.body);
        msg = whole.trim();
    }
    let mut text = msg.to_string();
    if let Some(c) = OVPN_PEER.captures(msg)
        && is_ip(&c[2])
    {
        r.set(F::User, c.get(1).map_or("", |m| m.as_str()));
        r.set(F::SrcIp, &c[2]);
        r.set(F::SrcPort, &c[3]);
        text = c[4].to_string();
    }
    r.set(F::Message, &text);
    if let Some(c) = OVPN_USER.captures(&text) {
        let u = (1..=4).filter_map(|i| c.get(i)).next();
        r.or(F::User, u.map_or("", |m| m.as_str()));
    }
    if !r.has(F::SrcIp)
        && let Some(c) = OVPN_AF.captures(&text)
        && is_ip(&c[1])
    {
        r.set(F::SrcIp, &c[1]);
        r.set(F::SrcPort, &c[2]);
    }
    if let Some(c) = OVPN_POOL.captures(&text) {
        r.more("AssignedIp", &c[1]);
    }
    // pfSense: `openvpn server 'a' user 'bob' address '192.0.2.1:5' - connected`.
    if !r.has(F::SrcIp)
        && let Some(c) = OVPN_ADDRESS.captures(&text)
        && let (a, p) = crate::split_addr(&c[1])
        && is_ip(a)
    {
        r.set(F::SrcIp, a);
        r.set(F::SrcPort, p);
    }
    let has = |w: &[&str]| w.iter().any(|w| text.contains(w));
    if has(&[
        "' could not authenticate",
        "AUTH_FAILED",
        "TLS Auth Error",
        "VERIFY ERROR",
        "authentication failed",
        "TLS Error",
        "bind failed",
    ]) {
        r.set(F::Outcome, "failure");
    } else if has(&[
        "Peer Connection Initiated",
        "authentication succeeded",
        "Initialization Sequence Completed",
        "' - connected",
    ]) || text.starts_with("user '")
        && text.trim_end_matches('.').ends_with("' authenticated")
    {
        r.set(F::Outcome, "success");
    }
    Some(r)
}

pub fn strongswan(h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::StrongSwan, h);
    r.set(F::Category, "vpn");
    // `08[IKE] <con1|42> text`
    let mut msg = h.body;
    if let Some((n, t)) = msg.split_once('[')
        && n.trim().bytes().all(|b| b.is_ascii_digit())
        && let Some((group, t)) = t.split_once(']')
    {
        r.set(F::LogType, group);
        msg = t.trim();
    }
    if let Some(t) = msg.strip_prefix('<')
        && let Some((con, t)) = t.split_once('>')
    {
        r.set(F::Rule, con.split('|').next().unwrap_or(""));
        msg = t.trim();
    }
    r.set(F::Message, msg);
    if let Some(c) = SWAN_PEER.captures(msg) {
        // Local first, then the peer.
        r.set(F::DstIp, &c[1]);
        r.set(F::SrcIp, &c[3]);
        r.set(F::User, &c[4]);
    } else if let Some(c) = SWAN.captures(msg) {
        for (f, i) in [
            (F::SrcIp, 1),
            (F::SrcPort, 2),
            (F::DstIp, 3),
            (F::DstPort, 4),
        ] {
            r.set(f, &c[i]);
        }
    }
    if let Some(c) = SWAN_USER.captures(msg).filter(|c| c.get(2).is_none()) {
        r.or(F::User, &c[1]);
    }
    let auth = msg.contains("authentication of") && !msg.contains("' (myself)");
    let said = crate::said(msg, r.get(F::User));
    if let Some(c) = SWAN_EAP.captures(msg) {
        r.set(F::SrcIp, &c[1]);
        r.set(F::Outcome, "failure");
    } else if msg.contains(" established ")
        || auth && said.trim_end().ends_with(" successful") && !said.contains("fail")
    {
        r.set(F::Outcome, "success");
    } else if msg.contains("AUTH_FAILED")
        || msg.contains("AUTHENTICATION_FAILED")
        || msg.contains("authentication of") && crate::has_word(&said, &["failed"])
    {
        r.set(F::Outcome, "failure");
    }
    Some(r)
}

/// `pfirewall.log`: values by position, `-` when empty.
pub fn windows(line: &str, h: &Header) -> Option<Record> {
    if line.starts_with('#') {
        return None;
    }
    let mut r = Record::new(Product::WindowsFirewall, h);
    r.fields[F::Computer as usize].clear();
    r.set(F::Category, "traffic");
    let v: Vec<&str> = line.split_whitespace().collect();
    const NAMES: [&str; 12] = [
        "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path",
        "pid", "", "",
    ];
    for (i, f) in [
        (2, F::Action),
        (3, F::Protocol),
        (4, F::SrcIp),
        (5, F::DstIp),
        (6, F::SrcPort),
        (7, F::DstPort),
    ] {
        r.set(f, v.get(i).unwrap_or(&""));
    }
    for (n, x) in NAMES.iter().zip(v.iter().skip(8)) {
        if *x != "-" && !n.is_empty() {
            r.more(n, x);
        }
    }
    if r.get(F::Action).starts_with("OPEN") {
        r.set(F::Outcome, "allowed");
    }
    Some(r)
}
