//! Remote access on load balancers: F5 BIG-IP (APM, plus AFM / ASM pairs)
//! and Citrix NetScaler (ADC and Gateway).

use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Header};
use crate::{F, Product, Record, kvlogs, outcome, take, time};

macro_rules! re {
    ($($n:ident = $r:expr;)*) => {
        $(static $n: LazyLock<Regex> = LazyLock::new(|| Regex::new($r).unwrap());)*
    };
}

re! {
    APM = r"\b(01[0-9a-f]{6}):(\d): (?:(/\S+?):([^:\s]+):([0-9a-f]+): )?(.*)$";
    F5_CLIENT = r"client IP ([0-9a-fA-F.:]+)(?: \(([^)]*)\))? at VIP ([0-9a-fA-F.:]+)";
    F5_IP = r"session\.user\.clientip is ([0-9a-fA-F.:]+)";
    F5_USER = r"(?:Username|authenticate with|logon attempt.*?with|[Uu]ser) '([^']+)'";
    F5_BYTES = r"bytes in: (\d+), bytes out: (\d+)";

    F5_FLOW = r"(?:\b(tcp|udp|icmp) )?([0-9a-fA-F.:]+)[:.](\d+) -> ([0-9a-fA-F.:]+)[:.](\d+)";

    F5_NAMES = r"source ip: ([^,\s]+)(?:.*?source port: (\d+))?(?:.*?destination ip: ([^,\s]+))?(?:.*?destination port: (\d+))?";
    F5_AUDIT = r"^AUDIT - .*?\buser=(\S+)";

    NS = r"(\d\d/\d\d/\d{4}|\d{4}/\d\d/\d\d):(\d\d:\d\d:\d\d)(?: (GMT))?\s+(?:(\S+)\s+)?\d+-PPE-\d+ : (?:(?:default|\S+-\S+) )?([A-Za-z_]+) (\S+(?: \S+)??) (\d+) \d+ :\s*(.*)$";
    NS_CTX = r"(?i)\b(?:User:? |rejected for )<?([^\s:<>,]+)";
    // `Srcip: 192.0.2.1, Dstip: 192.0.2.2`, `(client ip : 192.0.2.1`.
    NS_SRC = r"(?i)\b(?:src_?ip|client ?ip|source_ip) ?:? ([0-9a-fA-F.:]+)";
    NS_DST = r"(?i)\b(?:dst_?ip|vserver ip|destination_ip) ?:? ([0-9a-fA-F.:]+)";
}

pub fn detect(line: &str) -> Option<Product> {
    let number = [": 01", " 01"].iter().any(|s| line.contains(s)) || line.starts_with("01");
    if number && APM.is_match(line) {
        return Some(Product::F5BigIp);
    }
    if line.contains("bigip_mgmt_ip=") || is_asm(line) {
        return Some(Product::F5BigIp);
    }
    if line.contains("-PPE-") && NS.is_match(line) {
        return Some(Product::NetScaler);
    }
    if line.contains("PulseSecure") || kvlogs::is_pulse(line) {
        return kvlogs::is_pulse(line).then_some(Product::Ivanti);
    }
    None
}

/// The web application firewall's own pairs: `ASM:unit_hostname="a",...`.
fn is_asm(line: &str) -> bool {
    line.contains("ASM:")
        && (line.contains("management_ip_address=") || line.contains("attack_type="))
}

const F5: &[(F, &[&str])] = &[
    (F::Computer, &["hostname", "unit_hostname"]),
    (F::Action, &["action", "request_status"]),
    (F::SrcIp, &["source_ip", "src_ip", "ip_client", "client_ip"]),
    (F::SrcPort, &["source_port", "src_port", "client_port"]),
    (F::DstIp, &["dest_ip"]),
    (F::DstPort, &["dest_port"]),
    (F::Protocol, &["ip_protocol", "protocol"]),
    (F::User, &["source_user", "username"]),
    (F::Rule, &["acl_rule_name", "policy_name"]),
    (F::SrcZone, &["vlan"]),
    (F::NatSrcIp, &["translated_source_ip"]),
    (F::NatSrcPort, &["translated_source_port"]),
    (F::NatDstIp, &["translated_dest_ip"]),
    (F::NatDstPort, &["translated_dest_port"]),
    (F::Severity, &["severity"]),
    (F::Url, &["uri", "client_request_uri"]),
    (F::Threat, &["attack_type", "violations", "drop_reason"]),
    (F::Message, &["errdefs_msg_name"]),
];

pub fn f5(line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::F5BigIp, h);
    if line.contains("bigip_mgmt_ip=") || is_asm(line) {
        let mut kv = text::pairs(line.split_once("ASM:").map_or(line, |(_, l)| l));
        if let Some((s, _)) = take(&mut kv, "date_time").as_deref().and_then(time::any) {
            r.stamp = Some(s);
        }
        r.map(&mut kv, F5);
        r.set(
            F::Category,
            if r.has(F::Threat) {
                "threat"
            } else {
                "traffic"
            },
        );
        r.rest(kv);
        return Some(r);
    }
    let c = APM.captures(line)?;
    let g = |i: usize| c.get(i).map_or("", |m| m.as_str());
    r.set(F::MsgId, g(1));
    r.set(F::Severity, g(2));
    r.set(F::Rule, g(3));
    r.more("Partition", g(4));
    r.more("Session", g(5));
    // 0149: APM; 0158: its access lists; the others are the balancer's own.
    let apm = g(1).starts_with("0149") || g(1).starts_with("0158");
    r.set(F::LogType, if apm { "APM" } else { "" });
    r.set(F::Category, if apm { "vpn" } else { "system" });
    let msg = g(6);
    r.set(F::Message, msg);
    if let Some(c) = F5_CLIENT.captures(msg) {
        r.set(F::SrcIp, &c[1]);
        r.set(F::DstIp, &c[3]);
        r.more("Location", c.get(2).map_or("", |m| m.as_str()));
    }
    if let Some(c) = F5_IP.captures(msg) {
        r.set(F::SrcIp, &c[1]);
    }
    if let Some(c) = F5_FLOW.captures(msg) {
        r.set(F::Protocol, c.get(1).map_or("", |m| m.as_str()));
        for (f, i) in [
            (F::SrcIp, 2),
            (F::SrcPort, 3),
            (F::DstIp, 4),
            (F::DstPort, 5),
        ] {
            r.set(f, &c[i]);
        }
        // `allow ACL: ... packet: tcp a -> b`
        match msg.split(' ').next() {
            Some("discard" | "reject" | "deny") => r.set(F::Outcome, "blocked"),
            Some("allow") => r.set(F::Outcome, "allowed"),
            _ => {}
        }
    }
    // `[SECEV] Request violations: ..., source ip: 192.0.2.1, ...`
    if let Some(c) = F5_NAMES.captures(msg) {
        for (f, i) in [
            (F::SrcIp, 1),
            (F::SrcPort, 2),
            (F::DstIp, 3),
            (F::DstPort, 4),
        ] {
            r.set(f, c.get(i).map_or("", |m| m.as_str()));
        }
        r.set(F::Category, "threat");
    }
    if let Some(c) = F5_AUDIT.captures(msg) {
        r.set(F::User, &c[1]);
        r.set(F::Category, "admin");
    }
    if let Some(c) = F5_USER.captures(msg) {
        r.set(F::User, &c[1]);
    }
    if let Some(c) = F5_BYTES.captures(msg) {
        r.set(F::BytesSent, &c[1]);
        r.set(F::BytesReceived, &c[2]);
    }
    let low = crate::said(msg, r.get(F::User));
    let auth = low.contains("authenticate") || low.contains("logon");
    if low.contains("access policy result: logon_deny")
        || auth && crate::has_word(&low, &["fail", "unsucce"])
    {
        r.set(F::Outcome, "failure");
    } else if auth && crate::has_word(&low, &["success"]) || low.contains("access policy result: ")
    {
        r.set(F::Outcome, "success");
    }
    Some(r)
}

/// The parts between ` - ` or ` --> `, but not those inside quotes.
fn unquoted_parts(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let (mut out, mut from, mut i, mut quoted) = (Vec::new(), 0, 0, false);
    while i < b.len() {
        quoted ^= b[i] == b'"';
        let sep = [" - ", " --> "]
            .iter()
            .find(|p| b[i..].starts_with(p.as_bytes()));
        if let Some(p) = sep.filter(|_| !quoted) {
            out.push(&s[from..i]);
            i += p.len();
            from = i;
        } else {
            i += 1;
        }
    }
    out.push(&s[from..]);
    out
}

/// `date host 0-PPE-0 : default FEATURE EVENT id 0 : Name value - Name value`.
pub fn netscaler(line: &str, h: &Header) -> Option<Record> {
    let c = NS.captures(line)?;
    let mut r = Record::new(Product::NetScaler, h);
    let date = format!("{}:{}", &c[1], &c[2]);
    let month = h.stamp.as_ref().map(time::month_of);
    if let Some((mut s, _)) = time::iso(&date).or_else(|| time::slashed(&date, month)) {
        if c.get(3).is_some() {
            s.offset = Some(0);
        }
        r.stamp = Some(s);
    }
    r.set(F::Computer, c.get(4).map_or("", |m| m.as_str()));
    let (feature, event) = (&c[5], &c[6]);
    r.set(F::LogType, feature);
    r.set(F::MsgId, event);
    r.set(F::Action, event);
    let body = c[8].trim();
    let body = body
        .strip_prefix('"')
        .and_then(|b| b.strip_suffix('"'))
        .filter(|b| !b.contains('"'))
        .unwrap_or(body);
    r.set(F::Message, body);
    // What the client sent (its browser) comes last: of a name given twice,
    // the first value counts.
    let mut seen: Vec<&str> = Vec::new();
    // The user name comes before the address and can hold ` - Client_ip x`.
    // The context (`name@address`) tells; else the last one before the
    // virtual server.
    let session = body.split(" - SessionId").next().unwrap_or("");
    let context = body.find("Context ").and_then(|i| {
        let (_, a) = session.get(i..)?.rsplit_once('@')?;
        crate::is_ip(a.trim()).then(|| a.trim())
    });
    let mut clients: Vec<&str> = Vec::new();
    let mut server = false;
    for part in unquoted_parts(body) {
        let part = part.trim();
        let mut words = part.splitn(2, ' ');
        let (mut k, mut v) = (
            words.next().unwrap_or(""),
            words.next().unwrap_or("").trim(),
        );
        // `[TECHSUPPORT][...] Source 192.0.2.1:1`
        if k.starts_with('[')
            && let Some((a, b)) = v.split_once(' ')
        {
            (k, v) = (a, b.trim());
        }
        let v = v.trim_matches('"').trim();
        server |= k == "Vserver";
        if matches!(k, "Client_ip" | "ClientIP") && !server && crate::is_ip(v) {
            clients.push(v);
        }
        if matches!(
            k,
            "Client_ip" | "ClientIP" | "Remote_ip" | "ClientPort" | "Source" | "Destination"
        ) {
            if seen.contains(&k) {
                continue;
            }
            seen.push(k);
        }
        match k {
            "User" => r.or(
                F::User,
                v.split(' ')
                    .next()
                    .unwrap_or("")
                    .trim_matches(['<', '>', ',']),
            ),
            "username:domainname" => {
                let (u, d) = v
                    .split(' ')
                    .next()
                    .unwrap_or("")
                    .split_once(':')
                    .unwrap_or((v, ""));
                r.or(F::User, u);
                r.more("Domain", d);
            }
            "Client_ip" | "ClientIP" | "Remote_ip" => r.set(F::SrcIp, v),
            "ClientPort" => r.set(F::SrcPort, v),
            "Source" => r.addr(F::SrcIp, F::SrcPort, v),
            "Destination" => {
                let d = v.split(' ').next().unwrap_or("");
                r.addr(F::DstIp, F::DstPort, d);
            }
            "Vserver" => {
                let (a, p) = crate::split_addr(v);
                r.or(F::DstIp, a);
                r.or(F::DstPort, p);
                r.more(k, v);
            }
            "VserverServiceIP" => r.or(F::DstIp, v),
            "VserverServicePort" => r.or(F::DstPort, v),
            "Nat_ip" | "NatIP" if v.starts_with(|c: char| c.is_ascii_digit()) => {
                r.addr(F::NatSrcIp, F::NatSrcPort, v);
            }
            "Total_bytes_send" => r.set(F::BytesSent, v),
            "Total_bytes_recv" => r.set(F::BytesReceived, v),
            "Duration" => r.set(F::Duration, v),
            "Denied_by_policy" => {
                r.set(F::Rule, v);
                r.set(F::Outcome, "blocked");
            }
            "Status" => {
                r.set(F::Outcome, outcome(v));
                r.more(k, v);
            }
            _ if k.ends_with(':') || k.is_empty() || k.contains(['{', '=']) => {}
            _ if k.starts_with(|c: char| c.is_ascii_uppercase()) => r.more(k, v),
            _ => {}
        }
    }
    if clients.iter().any(|c| *c != clients[0]) {
        let a = context.or(clients.last().copied()).unwrap_or("");
        r.set(F::SrcIp, a);
        r.more(
            "ClientNote",
            "several client addresses in this line: see Raw",
        );
    }
    if !r.has(F::User)
        && let Some(c) = NS_CTX.captures(body)
    {
        r.set(F::User, &c[1]);
    }
    for (f, re) in [(F::SrcIp, &NS_SRC), (F::DstIp, &NS_DST)] {
        if !r.has(f)
            && let Some(c) = re.captures(body)
            && crate::is_ip(&c[1])
        {
            r.set(f, &c[1]);
        }
    }
    let cat = match feature {
        "SSLVPN" | "ICA" => "vpn",
        "AAA" | "AAATM" => "auth",
        "TCP" | "UDP" | "SSLLOG" | "ACL" => "traffic",
        "APPFW" | "BOT" => "threat",
        "URLFILT" => "web",
        "GUI" | "CLI" | "API" => "admin",
        _ => "system",
    };
    r.set(F::Category, cat);
    let e = event.to_ascii_uppercase();
    if e.contains("DENIED") {
        r.or(F::Outcome, "blocked");
    } else if e.contains("FAIL") {
        r.or(F::Outcome, "failure");
    } else if e == "LOGIN" {
        r.or(F::Outcome, "success");
    }
    Some(r)
}
