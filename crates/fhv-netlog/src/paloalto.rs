//! Palo Alto Networks PAN-OS: comma-separated values by position, one
//! layout per log type (PAN-OS "Syslog Field Descriptions").

use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Header};
use crate::{F, Product, Record, is_ip, time};

/// Future-use field, receive time, serial number, type.
static START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[\s:])(\d*,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,\w*,(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|HIPMATCH|HIP-MATCH|AUTHENTICATION|AUTH|DECRYPTION|CORRELATION|GTP|SCTP|IPTAG|START|END|URL|DATA|WILDFIRE|TUNNEL|AUDIT|audit),)",
    )
    .unwrap()
});

pub fn detect(line: &str) -> bool {
    // Cheap test first: two commas around a date.
    line.contains(',')
        && START
            .captures(line)
            .and_then(|c| c.get(1))
            .is_some_and(|m| text::early(line, m.start(), 4))
}

/// Fields 7 to 30, shared by the session logs.
const SESSION: &[&str] = &[
    "src",
    "dst",
    "natsrc",
    "natdst",
    "rule",
    "srcuser",
    "dstuser",
    "app",
    "vsys",
    "from",
    "to",
    "inbound_if",
    "outbound_if",
    "logset",
    "",
    "sessionid",
    "repeatcnt",
    "sport",
    "dport",
    "natsport",
    "natdport",
    "flags",
    "proto",
    "action",
];
const TRAFFIC: &[&str] = &[
    "bytes",
    "bytes_sent",
    "bytes_received",
    "packets",
    "start",
    "elapsed",
    "category",
    "",
    "seqno",
    "actionflags",
    "srcloc",
    "dstloc",
    "",
    "pkts_sent",
    "pkts_received",
    "session_end_reason",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
    "action_source",
];
const THREAT: &[&str] = &[
    "misc",
    "threatid",
    "category",
    "severity",
    "direction",
    "seqno",
    "actionflags",
    "srcloc",
    "dstloc",
    "",
    "contenttype",
    "pcap_id",
    "filedigest",
    "cloud",
    "url_idx",
    "user_agent",
    "filetype",
    "xff",
    "referer",
    "sender",
    "subject",
    "recipient",
    "reportid",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
const SYSTEM: &[&str] = &[
    "vsys",
    "eventid",
    "object",
    "",
    "",
    "module",
    "severity",
    "opaque",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
const CONFIG: &[&str] = &[
    "src",
    "vsys",
    "cmd",
    "admin",
    "client",
    "result",
    "path",
    "before_change",
    "after_change",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
/// Without the two columns of the change itself: the default format.
const CONFIG_SHORT: &[&str] = &[
    "src",
    "vsys",
    "cmd",
    "admin",
    "client",
    "result",
    "path",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
const GLOBALPROTECT: &[&str] = &[
    "vsys",
    "eventid",
    "stage",
    "auth_method",
    "tunnel_type",
    "srcuser",
    "srcregion",
    "machinename",
    "public_ip",
    "public_ipv6",
    "private_ip",
    "private_ipv6",
    "hostid",
    "serialnumber",
    "client_ver",
    "client_os",
    "client_os_ver",
    "repeatcnt",
    "reason",
    "error",
    "opaque",
    "status",
    "location",
    "login_duration",
    "connect_method",
    "error_code",
    "portal",
    "seqno",
    "actionflags",
];
const USERID: &[&str] = &[
    "vsys",
    "src",
    "srcuser",
    "datasourcename",
    "eventid",
    "repeatcnt",
    "timeout",
    "beginport",
    "endport",
    "datasource",
    "datasourcetype",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
const HIPMATCH: &[&str] = &[
    "srcuser",
    "vsys",
    "machinename",
    "os",
    "src",
    "matchname",
    "repeatcnt",
    "matchtype",
    "",
    "",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];
const AUTH: &[&str] = &[
    "vsys",
    "src",
    "srcuser",
    "normalize_user",
    "object",
    "authpolicy",
    "repeatcnt",
    "authid",
    "vendor",
    "logset",
    "serverprofile",
    "opaque",
    "clienttype",
    "event",
    "factorno",
    "seqno",
    "actionflags",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
];

const CORRELATION: &[&str] = &[
    "src",
    "srcuser",
    "vsys",
    "category",
    "severity",
    "",
    "",
    "",
    "",
    "vsys_name",
    "device_name",
    "",
    "object",
    "object_id",
    "opaque",
];
const AUDIT: &[&str] = &["eventid", "admin", "cmd", "result"];

const MAP: &[(F, &[&str])] = &[
    (F::Computer, &["device_name"]),
    (F::SrcIp, &["src", "public_ip", "public_ipv6"]),
    (F::DstIp, &["dst"]),
    (F::SrcPort, &["sport"]),
    (F::DstPort, &["dport"]),
    (F::Protocol, &["proto"]),
    (F::Application, &["app"]),
    (F::User, &["srcuser", "admin"]),
    (F::Rule, &["rule"]),
    (F::SrcZone, &["from", "inbound_if"]),
    (F::DstZone, &["to", "outbound_if"]),
    (F::Bytes, &["bytes"]),
    (F::BytesSent, &["bytes_sent"]),
    (F::BytesReceived, &["bytes_received"]),
    (F::Duration, &["elapsed", "login_duration"]),
    (F::Severity, &["severity"]),
    (F::Action, &["action", "cmd", "status"]),
];

pub fn parse(line: &str, h: &Header) -> Option<Record> {
    let at = START.captures(line)?.get(1)?;
    let v = text::csv(&line[at.start()..]);
    let g = |i: usize| v.get(i).map_or("", |c| c.trim());
    let mut r = Record::new(Product::PanOs, h);
    let kind = g(3);
    let sub = g(4);
    r.set(F::LogType, &format!("{kind}/{sub}"));
    // The device's clock, not the relay's; with its zone in PAN-OS 10+. A
    // file name or a URL can look like a time: the real one is close to the
    // time the log was generated.
    let generated = time::iso(g(6)).or_else(|| time::iso(g(1))).map(|(s, _)| s);
    let precise = v
        .iter()
        .skip(8)
        .rev()
        .filter(|f| f.len() >= 25 && f.as_bytes()[10] == b'T' && !f.starts_with("1970"))
        .filter_map(|f| time::iso(f).map(|(s, _)| s))
        .find(|s| {
            s.offset.is_some() && generated.is_none_or(|g| (s.secs - g.secs).abs() <= 86_400)
        });
    r.stamp = precise.or(generated).or(r.stamp);

    let (session, names): (bool, &[&str]) = match kind {
        "TRAFFIC" => (true, TRAFFIC),
        "THREAT" | "URL" | "DATA" | "WILDFIRE" => (true, THREAT),
        "DECRYPTION" | "GTP" | "SCTP" | "START" | "END" | "TUNNEL" => (true, &[]),
        "SYSTEM" => (false, SYSTEM),
        "CONFIG" => {
            let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let short = number(g(14)) && g(15).starts_with("0x") && !g(17).starts_with("0x");
            (false, if short { CONFIG_SHORT } else { CONFIG })
        }
        "GLOBALPROTECT" => (false, GLOBALPROTECT),
        "USERID" => (false, USERID),
        "HIPMATCH" | "HIP-MATCH" => (false, HIPMATCH),
        "AUTHENTICATION" | "AUTH" => (false, AUTH),
        "CORRELATION" => (false, CORRELATION),
        "AUDIT" | "audit" => (false, AUDIT),
        _ => (false, &[]),
    };
    let mut kv: text::Pairs = Vec::with_capacity(48);
    kv.push(("serial", v.get(2)?.clone()));
    let mut from = 7;
    for part in [if session { SESSION } else { &[] }, names] {
        for (i, n) in part.iter().enumerate() {
            if let Some(x) = v.get(from + i)
                && !n.is_empty()
            {
                kv.push((n, x.clone()));
            }
        }
        from += part.len();
    }
    for (ip, port, a, p) in [
        (F::NatSrcIp, F::NatSrcPort, "natsrc", "natsport"),
        (F::NatDstIp, F::NatDstPort, "natdst", "natdport"),
    ] {
        let (a, p) = (crate::take(&mut kv, a), crate::take(&mut kv, p));
        if let Some(a) = a.filter(|a| !matches!(&**a, "0.0.0.0" | "::")) {
            r.set(ip, &a);
            r.set(port, p.as_deref().filter(|p| *p != "0").unwrap_or(""));
        }
    }
    let cat = match (kind, sub) {
        ("THREAT", "url") | ("URL", _) => "web",
        ("THREAT" | "WILDFIRE" | "DATA" | "CORRELATION", _) => "threat",
        ("GLOBALPROTECT" | "HIPMATCH" | "HIP-MATCH", _) => "vpn",
        ("AUTHENTICATION" | "AUTH" | "USERID", _) | ("SYSTEM", "auth") => "auth",
        ("SYSTEM", "globalprotect" | "vpn") => "vpn",
        ("CONFIG" | "AUDIT" | "audit", _) => "admin",
        ("SYSTEM", _) => "system",
        _ => "traffic",
    };
    r.set(F::Category, cat);
    if kind == "THREAT" || kind == "URL" {
        let misc = crate::take(&mut kv, "misc").unwrap_or_default();
        if cat == "web" {
            r.set(F::Url, &misc);
        } else {
            kv.push(("filename", misc));
            if let Some(t) = crate::take(&mut kv, "threatid") {
                r.set(F::Threat, &t);
            }
        }
    }
    let event = crate::take(&mut kv, "eventid").unwrap_or_default();
    r.map(&mut kv, MAP);
    r.set(F::MsgId, &event);
    match kind {
        "SYSTEM" => {
            let msg = crate::take(&mut kv, "opaque").unwrap_or_default();
            system(&mut r, &event, &msg);
        }
        "CONFIG" | "AUDIT" | "audit" => {
            if let Some(res) = crate::take(&mut kv, "result") {
                let refused = res.trim().eq_ignore_ascii_case("unauthorized");
                let out = if refused {
                    "failure"
                } else {
                    crate::outcome(&res)
                };
                r.set(F::Outcome, out);
                kv.push(("result", res));
            }
            if let Some(p) = crate::take(&mut kv, "path") {
                r.set(F::Message, &p);
            }
        }
        "GLOBALPROTECT" | "AUTHENTICATION" | "AUTH" | "CORRELATION" => {
            for k in ["opaque", "error", "reason"] {
                if !r.has(F::Message)
                    && let Some(m) = crate::take(&mut kv, k)
                {
                    r.set(F::Message, &m);
                }
            }
            if kind.starts_with("AUTH")
                && let Some(e) = crate::take(&mut kv, "event")
            {
                r.set(F::Action, &e);
            }
        }
        _ => {}
    }
    r.rest(kv);
    // Types without a layout here keep their values by position.
    if from == 7 {
        for (i, x) in v.iter().enumerate().skip(7) {
            if !x.trim().is_empty() {
                r.more(&format!("field{}", i + 1), x);
            }
        }
    }
    Some(r)
}

static USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\buser(?:name)?:? (?:'([^']+)'|<([^>]+)>)|\buser:? ?(\S+?) (?:logged|failed)|\bUser:(\S+?)\.?(?:\s|$)|(?:authentication|authenticated) for user ([^\s']+?)[.,]?(?:\s|$)").unwrap()
});
static USER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\buser name: ([^,]+)").unwrap());
/// Administrators, in the general events of the device.
static ADMIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^user \S+ logged (in|out) (?:via|from)\b").unwrap());
static FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:from|login from|source|initiated by):? ([0-9a-f.:]+[0-9a-f])").unwrap()
});

/// Users and addresses of system messages are in their text.
fn system(r: &mut Record, event: &str, msg: &str) {
    r.set(F::Message, msg);
    let user = USER_NAME
        .captures(msg)
        .map(|c| c[1].to_string())
        .or_else(|| {
            // "user authentication failed" names nobody.
            USER.captures_iter(msg)
                .filter_map(|c| (1..=5).find_map(|i| c.get(i)))
                .map(|m| m.as_str().to_string())
                .find(|u| !u.eq_ignore_ascii_case("authentication"))
        });
    r.set(F::User, user.as_deref().unwrap_or(""));
    // `From: address` ends the message: a user name before it can hold the
    // same words.
    let ends = |c: &regex::Captures| {
        c[0].get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("from:"))
    };
    let from = || FROM.captures_iter(msg).filter(|c| is_ip(&c[1]));
    if let Some(c) = from().filter(ends).last().or_else(|| from().next()) {
        r.set(F::SrcIp, &c[1]);
    }
    let e = event.to_ascii_lowercase();
    if e.contains("succ") {
        r.set(F::Outcome, "success");
    } else if e.contains("fail") {
        r.set(F::Outcome, "failure");
    } else if let Some(c) = ADMIN.captures(msg) {
        r.set(F::Category, "auth");
        if c[1].eq_ignore_ascii_case("in") {
            r.set(F::Outcome, "success");
        }
    }
}
