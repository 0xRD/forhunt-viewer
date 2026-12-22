//! Cisco ASA and FTD (Firepower) syslog messages, and Meraki MX.
//!
//! ASA messages are sentences, one per message number. The ones that carry
//! connections, denials and VPN sessions have their own pattern; the others
//! go through patterns for the usual ways to name a user or two addresses.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::text::{self, Header};
use crate::time;
use crate::{Conn, F, Product, Record, is_ip, take};

macro_rules! re {
    ($($n:ident = $r:expr;)*) => {
        $(static $n: LazyLock<Regex> = LazyLock::new(|| Regex::new($r).unwrap());)*
    };
}

re! {
    // The number may miss in broken relays; `ASA-session-3-106102` has a class.
    TAG = r"%(ASA|FTD|PIX|FWSM|NGIPS)-(?:-|[a-z]+-)?(?:(\d)-)?(\d{6})\b:? ?";
    MERAKI = r"(?:^|[\s>])(\d{10}\.\d+) (\S+) (flows|urls|events|firewall|vpn_firewall|cellular_firewall|bridge_anyconnect_client_vpn_firewall|ids-alerts|security_event|ip_flow_start|ip_flow_end|airmarshal_events|security_filtering_file_scanned|security_filtering_disposition_change|cli)\s";

    BUILT = r"^Built (?:(inbound|outbound) )?(\S+) (?:state-bypass )?connection (\d+) (?:for|from) ([^\s(]+)(?: ?\(([^)]*)\))?(?:\((.*?)\))? to ([^\s(]+)(?: ?\(([^)]*)\))?(?:\((.*?)\))?(?: \((.*)\))?\s*$";
    TEARDOWN = r"^Teardown (\S+) (?:state-bypass )?connection (\d+) (?:for|from) ([^\s(]+)(?:\((.*?)\))?(?: (\S+))? to ([^\s(]+)(?:\((.*?)\))?(?: (\S+))? duration\s+(\S+)(?: bytes (\d+))?(?: (.*))?$";
    ICMP = r"^(Built|Teardown) (?:(inbound|outbound) )?ICMP connection (?:\d+ )?for faddr ([^\s(]+)(?:\((.*?)\))? gaddr ([^\s(]+) laddr ([^\s(]+)";
    ICMP_ID = r"ICMP connection (\d+) for";
    SHUNNED = r"^Shunned packet: ([^\s(]+) ==> ([^\s(]+)(?: on interface (\S+))?";
    SHUN_LIST = r"\bhost ([0-9a-fA-F.:]+)";
    ACL = r"access-list (.+?) (permitted|denied|est-allowed) (\S+) (?:for user '?(.+?)'? )?([^\s(]+)\((\d+)\)(?:\((.*?)\))? -> ([^\s(]+)\((\d+)\)";
    DENY = r"(?i)\bDeny (?:(?:inbound|outbound) )?(?:protocol )?(\S+) (?:connection )?src ([^\s(]+)(?:\(([^)]*)\))? dst ([^\s(]+)(?:\(([^)]*)\))?";
    BY_ACL = r#"access-group "([^"]*)""#;
    XLATE = r"^(Built|Teardown) (?:dynamic|static|portmap)? ?(\S+)? ?translation from ([^\s(]+)(?:\((.*?)\))? to ([^\s(]+)(?:.*duration (\S+))?";
    PORTMAP = r"translation creation failed for (?:protocol )?(\S+) src ([^\s(]+)(?: ?\([^)]*\))? dst ([^\s(]+)";
    URL = r"^(?:(\S+)@)?(\S+) Accessed (?:JAVA )?URL (\S+?):((?:[a-z]+://|/).*)$";
    URL_DENIED = r"^Access denied URL (\S+) SRC (\S+) DEST (\S+)";
    TO_BOX = r"^(TCP|UDP|ICMP|\S+) (?:access (permitted|denied)(?: by ACL)?|request (discarded)) from (\S+) to (\S+)";
    FROM_TO = r"(?i)(?:\bfrom|\bclient|\bfor|\bsrc|\bbetween) (?:laddr )?\(?([^\s(),]+)\)?(?: ?\([^)]*\))?(?: on interface \S+)? (?:to|dst|dest|and) ([^\s(),]+)";
    AUTH_USER = r"for (?:admin )?user (\S+) from ([0-9a-fA-F.:]+[0-9a-fA-F])";
    FROM = r"(?i)(?:\bfrom|\bUser IP ?=|\blocal-host|^Begin configuration:|\bIP address:|\bsrc) \(?([^\s(),]+)";
    PROTO = r"(?i)\b(tcp|udp|icmp|gre|esp|igmp|ospf|sctp)\b";
    ON_IF = r"on interface (\S+)";

    GROUP = r"(?i)\bGroup (?:= ([^,]*),|<([^>]*)>|(\S+) User\b)";
    USER = r#"(?i)\b(?:user(?:name)? ?= ?([^,:)]+?)(?: ?[,:)]|\s*$)|user <([^>]*)>|user(?:name)? '([^']+)'|user "([^"]*)"|uname: ?([^\s,]+)|username:(\S+)|^Group [^<\s]\S* User ([^<\s]\S*) IP|user (\S+) did not|client user ([^\s,]+), IP|^DAP: User (.+?), Addr|, user (\S+) (?:Retrieved|Stored) |request for user (\S+) :|^User (\S+) executed)"#;
    PEER = r"(?i)\b(?:IP = |IP <|IP |Addr |Remote:)(\S+)";
    // `inside:192.0.2.1(DOMAIN\user)`
    PAREN_USER = r"\(([^()\s\\]+\\[^()\s,]+)";
    SERVER = r"\bserver = ([^\s:,]+)";
    LOCAL = r"\bLocal:(\S+)";
    ASSIGNED = r"(?i)\bIPv4 Address(?: <|=)([0-9.]+)";
    SESSION_END = r"Session Type: ([^,]*), Duration: (.*?), Bytes xmt: (\d+), Bytes rcv: (\d+), Reason: (.*)$";
}

/// The message tag, unless it is text inside another device's value.
fn tag(line: &str) -> Option<Captures<'_>> {
    let c = TAG.captures(line)?;
    text::leads(line, c.get(0)?.start()).then_some(c)
}

pub fn detect(line: &str) -> Option<Product> {
    if line.contains('%')
        && let Some(c) = tag(line)
    {
        return Some(match &c[1] {
            "FTD" | "NGIPS" => Product::CiscoFtd,
            _ => Product::CiscoAsa,
        });
    }
    let digit = line
        .trim_start_matches(['<', '>', ' '])
        .starts_with(|c: char| c.is_ascii_digit() || c.is_ascii_uppercase());
    // Not in a user agent, which can hold all of this.
    (digit
        && MERAKI
            .captures(line)
            .and_then(|c| c.get(1))
            .is_some_and(|m| text::early(line, m.start(), 4)))
    .then_some(Product::Meraki)
}

/// `outside:192.0.2.1/443`, `inside/192.0.2.1`, `192.0.2.1`, a host name:
/// interface, address and port.
fn endpoint(s: &str) -> (&str, &str, &str) {
    let s = s.trim_matches(|c| matches!(c, '<' | '>' | ',' | ';'));
    let (s, port) = match s.rsplit_once('/') {
        Some((a, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() => (a, p),
        // `outside:192.0.2.1/https`
        Some((a, p))
            if p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !p.is_empty()
                && (is_ip(a) || a.match_indices(':').any(|(i, _)| is_ip(&a[i + 1..]))) =>
        {
            (a, p)
        }
        _ => (s, ""),
    };
    if is_ip(s) {
        return ("", s, port);
    }
    // The longest suffix that is an address; the interface is before it.
    for (i, _) in s.match_indices([':', '/']) {
        let a = &s[i + 1..];
        if is_ip(a) {
            return (&s[..i], a, port);
        }
        // `192.0.2.1:500`
        if is_ip(&s[..i]) && a.bytes().all(|b| b.is_ascii_digit()) {
            return ("", &s[..i], a);
        }
    }
    match s.rsplit_once([':', '/']) {
        Some((i, a)) if !a.bytes().all(|b| b.is_ascii_digit()) => (i, a, port),
        Some((a, p)) if port.is_empty() => ("", a, p),
        _ => ("", s, port),
    }
}

impl Record {
    fn src(&mut self, s: &str) {
        let (i, a, p) = endpoint(s);
        self.set(F::SrcZone, i);
        self.set(F::SrcIp, a);
        self.set(F::SrcPort, p);
    }

    fn dst(&mut self, s: &str) {
        let (i, a, p) = endpoint(s);
        self.set(F::DstZone, i);
        self.set(F::DstIp, a);
        self.set(F::DstPort, p);
    }

    /// NAT address, when it differs from the address itself.
    fn nat(&mut self, ip: F, port: F, s: &str, same: (F, F)) {
        let (_, a, p) = endpoint(s);
        if a != self.get(same.0) || p != self.get(same.1) {
            self.set(ip, a);
            self.set(port, p);
        }
    }
}

fn m<'a>(c: &Captures<'a>, i: usize) -> &'a str {
    c.get(i).map_or("", |m| m.as_str())
}

/// The user of `(LOCAL\user)` or `(LOCAL\user, 9999:tag)`; a bare
/// `9999:tag` is a security group tag, not a user.
fn identity(s: &str) -> &str {
    let u = s.split(", ").next().unwrap_or("");
    let u = u.strip_prefix("LOCAL\\").unwrap_or(u);
    match u.split_once(':') {
        Some((n, _)) if n.bytes().all(|b| b.is_ascii_digit()) => "",
        _ => u,
    }
}

pub fn asa(p: Product, line: &str, h: &Header) -> Option<Record> {
    let c = tag(line)?;
    let mut r = Record::new(p, h);
    // `May  5 17:51:17 dev01: %FTD-...`: a host, not a program.
    if !r.has(F::Computer) {
        r.set(F::Computer, h.prog);
    }
    if r.stamp.is_none() {
        // `notice[2026-11-15T03:46:11+01:00]`
        let before = &line[..c.get(0)?.start()];
        r.stamp = before
            .split('[')
            .skip(1)
            .find_map(|s| time::iso(s))
            .map(|(s, _)| s);
    }
    r.set(F::Severity, m(&c, 2));
    let id: u32 = c[3].parse().ok()?;
    r.set(F::MsgId, &c[3]);
    let msg = line[c.get(0)?.end()..].trim();
    if (430_001..=430_005).contains(&id) {
        firepower(&mut r, id, msg);
        return Some(r);
    }
    r.set(F::Message, msg);
    sentence(&mut r, id, msg);
    let (cat, out) = class(id);
    r.or(F::Category, cat);
    r.or(F::Outcome, out);
    Some(r)
}

/// Category and outcome of a message number.
fn class(id: u32) -> (&'static str, &'static str) {
    let out = match id {
        106_001 | 106_002 | 106_006..=106_007 | 106_010..=106_018 | 106_020..=106_023 => "blocked",
        313_001 | 313_004 | 313_005 | 313_008 | 313_009 | 710_003 | 710_005 | 304_002 => "blocked",
        315_001 | 419_001 => "blocked",
        338_005..=338_008 | 401_004 | 338_203 | 338_204 | 322_001 | 402_117 => "blocked",
        338_001..=338_004 | 338_201 | 338_202 => "allowed",
        302_013..=302_016 | 302_020 | 302_021 | 302_303 | 302_304 | 304_001 | 710_002 => "allowed",
        113_004 | 113_008 | 113_012 | 113_039 | 605_005 | 611_101 | 716_001 | 716_038 => "success",
        722_022 | 722_051 | 713_119 | 713_120 | 751_025 | 750_006 | 725_002 => "success",
        113_005..=113_007 | 113_015 | 113_016 | 113_017 | 113_021 | 113_029..=113_038 => "failure",
        605_004 | 611_102 | 716_039 | 308_001 | 725_014 | 750_003 | 751_011 | 109_006 => "failure",
        109_005 | 109_007 => "success",
        109_008 | 109_025 | 109_033 | 109_034 | 713_167 => "failure",
        _ => "",
    };
    let cat = match id {
        304_000..=304_999 => "web",
        106_000..=106_999 | 302_000..=303_999 | 305_000..=305_999 | 313_000..=313_999 => "traffic",
        607_000..=609_999 | 710_000..=710_999 | 500_000..=500_999 | 419_000..=419_999 => "traffic",
        113_019 | 113_029..=113_042 | 316_000..=316_999 | 402_000..=402_999 => "vpn",
        602_000..=603_999 | 702_000..=702_999 | 713_000..=722_999 | 734_000..=734_999 => "vpn",
        725_000..=725_999 | 737_000..=737_999 | 750_000..=753_999 | 746_012 | 746_013 => "vpn",
        109_000..=109_999 | 113_000..=113_999 | 308_000..=308_999 => "auth",
        605_000..=606_999 | 611_000..=611_999 | 315_000..=315_999 => "auth",
        111_000..=112_999 | 502_000..=502_999 | 504_000..=505_999 => "admin",
        338_000..=338_999 | 400_000..=401_999 | 733_000..=733_999 | 322_000..=322_999 => "threat",
        _ => "system",
    };
    (cat, out)
}

fn sentence(r: &mut Record, id: u32, msg: &str) {
    match id {
        302_013 | 302_015 | 302_303 => {
            if let Some(c) = BUILT.captures(msg) {
                let conn = c[3].parse().unwrap_or(0);
                r.set(F::Action, "built");
                r.set(F::Protocol, &c[2]);
                r.src(&c[4]);
                r.dst(&c[7]);
                let (s, d) = ((F::SrcIp, F::SrcPort), (F::DstIp, F::DstPort));
                r.nat(F::NatSrcIp, F::NatSrcPort, m(&c, 5), s);
                r.nat(F::NatDstIp, F::NatDstPort, m(&c, 8), d);
                r.more("Connection", &c[3]);
                r.more("Direction", m(&c, 1));
                // Outbound: the second address opened the connection.
                let out = m(&c, 1) == "outbound";
                if out {
                    r.swap_ends();
                }
                let users = [m(&c, 6), m(&c, 9), m(&c, 10)].map(identity);
                let order = if out { [1, 0, 2] } else { [0, 1, 2] };
                for i in order {
                    r.or(F::User, users[i]);
                }
                r.conn = Some(Conn::Built(conn, out));
                return;
            }
        }
        302_014 | 302_016 | 302_304 => {
            if let Some(c) = TEARDOWN.captures(msg) {
                r.set(F::Action, "teardown");
                r.set(F::Protocol, &c[1]);
                r.src(&c[3]);
                r.dst(&c[6]);
                r.set(F::Duration, &c[9]);
                r.set(F::Bytes, m(&c, 10));
                r.more("Connection", &c[2]);
                for i in [4, 7, 5, 8] {
                    r.or(F::User, identity(m(&c, i)));
                }
                // `TCP FINs from inside (user)`
                let why = m(&c, 11);
                match why.rsplit_once('(').filter(|(_, u)| u.ends_with(')')) {
                    Some((w, u)) => {
                        r.more("Reason", w);
                        r.or(F::User, identity(&u[..u.len() - 1]));
                    }
                    None => r.more("Reason", why),
                }
                r.conn = Some(Conn::Teardown(c[2].parse().unwrap_or(0)));
                return;
            }
        }
        302_020 | 302_021 => {
            if let Some(c) = ICMP.captures(msg) {
                r.set(F::Action, &c[1].to_ascii_lowercase());
                r.set(F::Protocol, "icmp");
                // The number after the address is the ICMP id, no port.
                r.set(F::SrcIp, endpoint(&c[3]).1);
                r.set(F::DstIp, endpoint(&c[6]).1);
                let g = endpoint(&c[5]).1;
                if g != r.get(F::DstIp) {
                    r.set(F::NatDstIp, g);
                }
                r.or(F::User, identity(m(&c, 4)));
                r.more("Direction", m(&c, 2));
                if m(&c, 2) == "outbound" {
                    r.swap_ends();
                }
                // Closing lines name no direction, and few have a number:
                // the ends are then in the order written.
                let conn = ICMP_ID.captures(msg).and_then(|c| c[1].parse().ok());
                r.conn = match (id, m(&c, 2), conn) {
                    (302_020, way @ ("inbound" | "outbound"), Some(n)) => {
                        Some(Conn::Built(n, way == "outbound"))
                    }
                    (302_021, "", n) => Some(Conn::Teardown(n.unwrap_or(u64::MAX))),
                    _ => None,
                };
                return;
            }
        }
        401_004 => {
            if let Some(c) = SHUNNED.captures(msg) {
                r.set(F::Action, "shunned");
                r.src(&c[1]);
                r.dst(&c[2]);
                r.set(F::SrcZone, m(&c, 3));
                return;
            }
        }
        733_102 | 733_103 => {
            if let Some(c) = SHUN_LIST.captures(msg) {
                r.set(F::SrcIp, &c[1]);
                return;
            }
        }
        109_033 | 109_034 => {
            if let Some(c) = AUTH_USER.captures(msg) {
                r.set(F::User, &c[1]);
                r.src(&c[2]);
                return;
            }
        }
        106_100 | 106_102 | 106_103 => {
            if let Some(c) = ACL.captures(msg) {
                r.set(F::Rule, &c[1]);
                r.set(F::Action, &c[2]);
                r.set(F::Protocol, &c[3]);
                r.src(&c[5]);
                r.dst(&c[8]);
                r.set(F::SrcPort, &c[6]);
                r.set(F::DstPort, &c[9]);
                r.or(F::User, identity(m(&c, 7)));
                r.or(F::User, m(&c, 4));
                return;
            }
        }
        305_009..=305_012 => {
            if let Some(c) = XLATE.captures(msg) {
                r.set(
                    F::Action,
                    &format!("{} translation", c[1].to_ascii_lowercase()),
                );
                r.set(F::Protocol, m(&c, 2));
                r.src(&c[3]);
                r.set(F::User, identity(m(&c, 4)));
                let (i, a, p) = endpoint(&c[5]);
                r.set(F::DstZone, i);
                r.set(F::NatSrcIp, a);
                r.set(F::NatSrcPort, p);
                r.set(F::Duration, m(&c, 6));
                return;
            }
        }
        305_005 | 305_006 => {
            if let Some(c) = PORTMAP.captures(msg) {
                r.set(F::Action, "translation failed");
                r.set(F::Protocol, &c[1]);
                r.src(&c[2]);
                r.dst(&c[3]);
                return;
            }
        }
        304_001 => {
            if let Some(c) = URL.captures(msg) {
                r.set(F::Action, "accessed");
                r.or(F::User, m(&c, 1));
                r.src(&c[2]);
                r.dst(&c[3]);
                r.set(F::Url, &c[4]);
                return;
            }
        }
        304_002 => {
            if let Some(c) = URL_DENIED.captures(msg) {
                r.set(F::Action, "denied");
                r.set(F::Url, &c[1]);
                r.src(&c[2]);
                r.dst(&c[3]);
                return;
            }
        }
        710_002 | 710_003 | 710_005 => {
            if let Some(c) = TO_BOX.captures(msg) {
                r.set(F::Protocol, &c[1]);
                r.set(F::Action, m(&c, 2));
                r.or(F::Action, m(&c, 3));
                r.src(&c[4]);
                r.dst(&c[5]);
                return;
            }
        }
        _ => {}
    }
    if let Some(c) = DENY.captures(msg) {
        r.set(F::Action, "deny");
        r.set(F::Protocol, &c[1]);
        r.src(&c[2]);
        r.dst(&c[4]);
        r.or(F::User, identity(m(&c, 3)));
        r.or(F::User, identity(m(&c, 5)));
        if let Some(c) = BY_ACL.captures(msg) {
            r.set(F::Rule, &c[1]);
        }
        return;
    }
    generic(r, msg);
}

/// Users, groups and addresses the way most messages name them.
fn generic(r: &mut Record, msg: &str) {
    if let Some(c) = GROUP.captures(msg) {
        r.more("Group", [1, 2, 3].map(|i| m(&c, i)).concat().trim());
    }
    if let Some(c) = USER.captures(msg) {
        let u = (1..=13).map(|i| m(&c, i)).find(|u| !u.is_empty());
        r.set(F::User, identity(u.unwrap_or("")));
    }
    let vpn = r.has(F::User)
        || msg.contains("Group")
        || msg.contains("Remote:")
        || msg.starts_with("IP = ");
    if vpn && let Some(c) = PEER.captures(msg) {
        let (_, a, p) = endpoint(&c[1]);
        if is_ip(a) {
            r.set(F::SrcIp, a);
            r.set(F::SrcPort, p);
        }
    }
    if let Some(c) = LOCAL.captures(msg) {
        let (_, a, p) = endpoint(&c[1]);
        r.set(F::DstIp, a);
        r.set(F::DstPort, p);
    }
    if let Some(c) = ASSIGNED.captures(msg) {
        r.more("AssignedIp", &c[1]);
    }
    if let Some(c) = SESSION_END.captures(msg) {
        r.set(F::Action, "session disconnected");
        r.more("SessionType", &c[1]);
        r.set(F::Duration, &c[2]);
        // Counted by the firewall: what it transmitted, the client received.
        r.set(F::BytesReceived, &c[3]);
        r.set(F::BytesSent, &c[4]);
        r.more("Reason", &c[5]);
    }
    let end = |s: &str| {
        let (_, a, p) = endpoint(s);
        is_ip(a) || !p.is_empty()
    };
    if !r.has(F::SrcIp) {
        if let Some(c) = FROM_TO
            .captures(msg)
            .filter(|c| end(&c[1]) && end(c[2].trim_end_matches('.')))
        {
            r.src(&c[1]);
            r.dst(c[2].trim_end_matches('.'));
            if let Some(p) = PROTO.captures(msg) {
                r.set(F::Protocol, &p[1]);
            }
        } else if let Some(c) = FROM.captures(msg).filter(|c| is_ip(endpoint(&c[1]).1)) {
            r.src(&c[1]);
        }
    }
    if let Some(c) = PAREN_USER.captures(msg) {
        r.or(F::User, identity(&c[1]));
    }
    if let Some(c) = SERVER.captures(msg) {
        r.more("Server", &c[1]);
    }
    if let Some(c) = ON_IF.captures(msg) {
        r.or(F::SrcZone, c[1].trim_end_matches('.'));
    }
    let low = msg.to_ascii_lowercase();
    if low.starts_with("deny") || low.contains(" denied") {
        r.or(F::Action, "deny");
    }
}

const FTD: &[(F, &[&str])] = &[
    (
        F::Action,
        &["AccessControlRuleAction", "FileAction", "InlineResult"],
    ),
    (F::SrcIp, &["SrcIP"]),
    (F::SrcPort, &["SrcPort"]),
    (F::DstIp, &["DstIP"]),
    (F::DstPort, &["DstPort"]),
    (F::Protocol, &["Protocol"]),
    (
        F::Application,
        &["WebApplication", "ApplicationProtocol", "Client"],
    ),
    (F::User, &["User"]),
    (
        F::Rule,
        &["AccessControlRuleName", "IntrusionPolicy", "FilePolicy"],
    ),
    (F::SrcZone, &["IngressZone", "IngressInterface"]),
    (F::DstZone, &["EgressZone", "EgressInterface"]),
    (F::NatSrcIp, &["NAT_InitiatorIP"]),
    (F::NatSrcPort, &["NAT_InitiatorPort"]),
    (F::NatDstIp, &["NAT_ResponderIP"]),
    (F::NatDstPort, &["NAT_ResponderPort"]),
    (F::BytesSent, &["InitiatorBytes"]),
    (F::BytesReceived, &["ResponderBytes"]),
    (F::Duration, &["ConnectionDuration"]),
    (F::Url, &["URL", "URI", "DNSQuery"]),
    (F::Threat, &["ThreatName", "Message"]),
];

/// FTD connection, intrusion, file and malware events: `Name: value, ...`.
fn firepower(r: &mut Record, id: u32, msg: &str) {
    let mut kv = text::Pairs::new();
    let b = msg.as_bytes();
    // A pair starts after ", " with a capitalised name and ": ".
    let key_at = |i: usize| -> Option<usize> {
        let n = b[i..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b' ' | b'-'))
            .count();
        (n > 0 && n < 48 && b[i].is_ascii_uppercase() && b.get(i + n) == Some(&b':'))
            .then_some(i + n)
    };
    let mut starts: Vec<(usize, usize)> = key_at(0).map(|e| (0, e)).into_iter().collect();
    for (i, _) in msg.match_indices(", ") {
        if let Some(e) = key_at(i + 2) {
            starts.push((i + 2, e));
        }
    }
    for (n, &(s, e)) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map_or(msg.len(), |x| x.0 - 2);
        kv.push((&msg[s..e], msg[e + 1..end].trim().into()));
    }
    let start = take(&mut kv, "FirstPacketSecond");
    if let Some(s) = &start {
        if r.stamp.is_none() {
            r.stamp = time::iso(s).map(|(s, _)| s);
        }
        r.more("FirstPacketSecond", s);
    }
    kv.retain(|(k, v)| !(*k == "User" && v.starts_with("No Authentication")));
    r.map(&mut kv, FTD);
    let (kind, cat) = match id {
        430_001 => ("intrusion", "threat"),
        430_002 => ("connection start", "traffic"),
        430_003 => ("connection end", "traffic"),
        430_004 => ("file", "threat"),
        _ => ("malware", "threat"),
    };
    r.set(F::LogType, kind);
    r.set(F::Category, cat);
    if id == 430_001 {
        // `InlineResult` is absent when the packet went through.
        r.or(F::Action, "alert");
    }
    let a = r.get(F::Action).to_ascii_lowercase();
    if a.starts_with("block") || a == "blocked" || a.contains("reset") {
        r.set(F::Outcome, "blocked");
    }
    r.rest(kv);
}

/// Meraki: `<134>1 epoch device type key=value ...`.
pub fn meraki(line: &str, h: &Header) -> Option<Record> {
    let c = MERAKI.captures(line)?;
    let mut r = Record::new(Product::Meraki, h);
    r.stamp = time::epoch(&c[1]).or(r.stamp);
    r.set(F::Computer, &c[2]);
    let kind = c.get(3)?.as_str();
    r.set(F::LogType, kind);
    let body = line[c.get(0)?.end()..].trim();
    // `message: text`, `request: GET url` and `pattern: ...` end the pairs.
    let mut cut = body.len();
    for k in ["request: ", "message: ", "pattern: "] {
        if let Some(i) = body.find(k) {
            cut = cut.min(i);
        }
    }
    let (head, tail) = body.split_at(cut);
    let mut kv = text::pairs(head);
    let first = head.split(' ').next().unwrap_or("");
    if !first.contains('=') && !first.is_empty() {
        r.set(F::Action, first);
    }
    if let Some(t) = tail.strip_prefix("request: ") {
        let (method, url) = t.split_once(' ').unwrap_or(("", t));
        r.more("method", method);
        r.set(F::Url, url);
    } else if let Some(t) = tail.strip_prefix("message: ") {
        r.set(F::Message, t);
    }
    // `pattern: allow all`, or `pattern="deny (dst ...)"` since MX 18.101.
    let quoted = take(&mut kv, "pattern");
    if let Some(t) = tail.strip_prefix("pattern: ").or(quoted.as_deref()) {
        r.set(F::Rule, t);
        // `1 all`, `0 tcp && ...`: what the digit means is not documented,
        // so these give no outcome.
        if let Some(v @ ("allow" | "deny")) = t.split(' ').next() {
            r.or(F::Action, v);
        }
    }
    for (ip, port, k) in [(F::SrcIp, F::SrcPort, "src"), (F::DstIp, F::DstPort, "dst")] {
        if let Some(v) = take(&mut kv, k) {
            r.addr(ip, port, &v);
        }
    }
    // One port, of the address that was translated.
    if let Some(p) = take(&mut kv, "translated_port") {
        let dst = !crate::peek(&kv, "translated_dst_ip").is_empty();
        r.set(if dst { F::NatDstPort } else { F::NatSrcPort }, &p);
    }
    r.map(
        &mut kv,
        &[
            (F::SrcPort, &["sport"]),
            (F::DstPort, &["dport"]),
            (F::Protocol, &["protocol"]),
            (F::NatSrcIp, &["translated_src_ip"]),
            (F::NatDstIp, &["translated_dst_ip"]),
            (F::Threat, &["signature", "name"]),
            (F::Url, &["url"]),
            (F::User, &["user_id", "user", "identity"]),
            (F::SrcIp, &["ip_src", "client_ip"]),
        ],
    );
    // The server a filtered page was on.
    if let Some(s) = take(&mut kv, "server") {
        r.addr(F::DstIp, F::DstPort, &s);
    }
    let proto = r.get(F::Protocol).trim_end_matches("/ip").to_string();
    r.set(F::Protocol, &proto);
    let cat = match kind {
        "urls" => "web",
        "ids-alerts" | "security_event" | "airmarshal_events" => "threat",
        "security_filtering_file_scanned" | "security_filtering_disposition_change" => "threat",
        "events" | "cli" => "system",
        _ => "traffic",
    };
    r.set(F::Category, cat);
    match kind {
        "events" => events(&mut r, head, peek_type(&kv).to_string()),
        "security_event" | "ids-alerts" | "security_filtering_file_scanned" => {
            if let Some(d) = take(&mut kv, "decision").or_else(|| take(&mut kv, "action")) {
                r.set(F::Outcome, crate::outcome(&d));
                r.set(F::Action, &d);
            }
        }
        "ip_flow_start" | "ip_flow_end" => r.set(F::Outcome, "allowed"),
        _ => {}
    }
    r.rest(kv);
    Some(r)
}

fn peek_type<'b>(kv: &'b text::Pairs<'_>) -> &'b str {
    crate::peek(kv, "type")
}

re! {
    M_USER = r"user id '([^']+)'";
    M_LOCAL = r"local ip ([0-9a-fA-F.:]+)";
    M_FROM = r"connected from ([0-9a-fA-F.:]+)";
    M_PEER = r"Peer IP=([0-9a-fA-F.:]+)(?: Peer port=(\d+))?";
    M_SERVER = r"Server IP=([0-9a-fA-F.:]+) Server port=(\d+)";
    M_ANY_USER = r"\bUser(?:=|\[)([^\s\]:]+)";
}

/// Meraki `events`: client VPN connections are sentences.
fn events(r: &mut Record, body: &str, kind: String) {
    let word = body.split(' ').next().unwrap_or("");
    let word = if word.contains('=') { &kind } else { word };
    r.set(F::Action, word);
    r.set(F::Message, body);
    if word.contains("vpn") {
        r.set(F::Category, "vpn");
        if let Some(c) = M_USER.captures(body) {
            r.set(F::User, &c[1]);
        }
        if let Some(c) = M_FROM.captures(body) {
            r.set(F::SrcIp, &c[1]);
        }
        if let Some(c) = M_LOCAL.captures(body) {
            r.more("AssignedIp", &c[1]);
        }
        // AnyConnect: `RADIUS[1] Server IP=... Peer IP=... User=...`.
        for (re, ip, port) in [
            (&M_PEER, F::SrcIp, F::SrcPort),
            (&M_SERVER, F::DstIp, F::DstPort),
        ] {
            if let Some(c) = re.captures(body) {
                r.set(ip, &c[1]);
                r.set(port, m(&c, 2));
            }
        }
        if let Some(c) = M_ANY_USER.captures(body) {
            r.or(F::User, &c[1]);
        }
        if word.ends_with("auth_failure") {
            r.set(F::Outcome, "failure");
        } else if word.ends_with("_connect") || word.ends_with("auth_success") {
            r.set(F::Outcome, "success");
        }
    }
}
