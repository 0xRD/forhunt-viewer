//! Vendors that write `key=value` pairs: Fortinet FortiGate, SonicWall,
//! Sophos, Stormshield, and Ivanti / Pulse Secure.

use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Header, Pairs};
use crate::{F, Product, Record, is_ip, outcome, peek, take, time};

/// `node | time | number | severity | address | type | client | user | realm |
/// ... | message`.
static PULSE_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\S+) \| (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \| ([A-Z]{3}\d+) \| (\w+) \| ([^|]*) \| ([^|]*) \| ([^|]*) \| ([^|]*) \| ([^|]*) \|.*\| (.*)$").unwrap()
});

static PULSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"- (?:(\S+) - )?\[([0-9a-fA-F.:]+)\] (.*?)\(([^)]*)\)\[([^\]]*)\] - (.*)$").unwrap()
});

/// True if `mark` (`devid=`) is one of the line's own pairs, not text inside
/// a quoted value or a URL.
fn is_top(line: &str, mark: &str) -> bool {
    let b = line.as_bytes();
    let (mut quoted, mut at) = (false, 0);
    line.match_indices(mark).any(|(i, _)| {
        quoted ^= b[at..i].iter().filter(|c| **c == b'"').count() % 2 == 1;
        at = i;
        match i.checked_sub(1).map(|p| b[p]) {
            None => true,
            Some(b' ' | b',' | b'\t' | b'>' | b':' | b']' | b';') => !quoted,
            // FortiAnalyzer quotes whole pairs: `"devid=FG100","..."`.
            Some(b'"') => i < 2 || matches!(b[i - 2], b',' | b' '),
            _ => false,
        }
    })
}

pub fn detect(line: &str) -> Option<Product> {
    let has = |s: &str| is_top(line, s);
    // Always the first pair of these devices.
    let first = |s: &str| line.find(s).is_some_and(|i| text::leads(line, i));
    if first("id=firewall") || first("id=sslvpn") {
        if has("vpn=") && (has("realm=") || has("ivs=") || has("roles=")) {
            return Some(Product::Ivanti);
        }
        if has("startime=") || has("logtype=") || has("stormshield") {
            return Some(Product::Stormshield);
        }
        if has("sn=") {
            return Some(Product::SonicWall);
        }
    }
    if has("logtype=\"") && has("fw=\"") {
        return Some(Product::Stormshield);
    }
    if has("log_type=") && has("log_component=") {
        return Some(Product::SophosFirewall);
    }
    if (has("sys=\"Secure") || has("sys=\"System\"")) && has("sub=\"") && has("severity=\"") {
        return Some(Product::SophosUtm);
    }
    if (has("logid=") || has("log_id="))
        && has("type=")
        && (has("devname=") || has("devid=") || has("subtype=") && has("vd="))
        || has("subtype=") && has("vd=") && has("logdesc=")
    {
        return Some(Product::FortiGate);
    }
    // SonicWall with another `id`.
    if has("sn=") && has("fw=") && has("m=") && has("pri=") {
        return Some(Product::SonicWall);
    }
    None
}

pub fn parse(p: Product, line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(p, h);
    // FortiAnalyzer quotes each pair of its CSV: "srcip=192.0.2.1","...".
    let unquoted;
    let line = if line.contains("\",\"") && line.trim_start().starts_with('"') {
        unquoted = text::csv(line)
            .iter()
            .filter_map(|c| {
                c.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .map(|(k, v)| format!("{k}=\"{}\"", v.trim_matches('"')))
            .collect::<Vec<_>>()
            .join(" ");
        unquoted.as_str()
    } else {
        line
    };
    let mut kv = match p {
        Product::FortiGate => text::escaped_pairs(line),
        _ => text::pairs(line),
    };
    match p {
        Product::FortiGate => fortigate(&mut r, &mut kv),
        Product::SonicWall => sonicwall(&mut r, &mut kv),
        Product::SophosFirewall => sophos(&mut r, &mut kv),
        Product::SophosUtm => sophos_utm(&mut r, &mut kv, h),
        _ => stormshield(&mut r, &mut kv),
    }
    r.rest(kv);
    Some(r)
}

/// `date` + `time` + a zone into the record's time.
fn date_time(r: &mut Record, kv: &mut Pairs, zone: &str) {
    if let (Some(d), Some(t)) = (take(kv, "date"), take(kv, "time"))
        && let Some((mut s, _)) = time::iso(&format!("{d} {t}"))
    {
        s.offset = s.offset.or_else(|| time::zone(zone));
        r.stamp = Some(s);
    }
}

const FORTI: &[(F, &[&str])] = &[
    (F::Computer, &["devname", "devid"]),
    (F::MsgId, &["logid", "log_id"]),
    (F::Severity, &["level"]),
    (F::Action, &["action"]),
    (F::SrcIp, &["srcip", "remip", "src", "userip", "ip"]),
    (F::SrcPort, &["srcport", "remport", "src_port"]),
    (F::DstIp, &["dstip", "locip", "dst"]),
    (F::DstPort, &["dstport", "locport", "dst_port"]),
    (F::Protocol, &["proto"]),
    (F::Application, &["app", "service"]),
    (F::User, &["user", "xauthuser", "unauthuser", "login"]),
    (F::Rule, &["policyname", "policyid", "policy_id"]),
    (F::SrcZone, &["srcintf", "vpntunnel"]),
    (F::DstZone, &["dstintf"]),
    (F::BytesSent, &["sentbyte"]),
    (F::BytesReceived, &["rcvdbyte"]),
    (F::Duration, &["duration"]),
    (F::Url, &["url", "qname"]),
    (F::Threat, &["attack", "virus", "threattype"]),
    (F::Message, &["msg", "logdesc"]),
];

fn fortigate(r: &mut Record, kv: &mut Pairs) {
    // `eventtime` is UTC and precise; its unit follows the version.
    let event = time::epoch(peek(kv, "eventtime"));
    let tz = peek(kv, "tz").to_string();
    date_time(r, kv, &tz);
    r.stamp = event
        .or(r.stamp)
        .or_else(|| time::epoch(peek(kv, "timestamp")));
    forti_fields(r, kv);
}

/// Shared with FortiGate's CEF, whose keys lose their prefix first.
pub fn forti_fields(r: &mut Record, kv: &mut Pairs) {
    let (kind, sub) = (
        peek(kv, "type").to_ascii_lowercase(),
        peek(kv, "subtype").to_ascii_lowercase(),
    );
    r.or(F::LogType, format!("{kind}/{sub}").trim_matches('/'));
    let action = peek(kv, "action").to_ascii_lowercase();
    let cat = match (&*kind, &*sub) {
        ("traffic", _) => "traffic",
        (_, "webfilter") => "web",
        ("dns", _) | (_, "dns") => "dns",
        ("event", "vpn") => "vpn",
        ("event", "user") => "auth",
        ("event", _) if action == "login" || action == "logout" => "auth",
        ("event", _) if !peek(kv, "cfgpath").is_empty() => "admin",
        ("event", _) => "system",
        ("utm" | "anomaly" | "virus" | "ips", _) => "threat",
        _ => "",
    };
    r.or(F::Category, cat);
    // `transip` is the source's or the destination's, per `trandisp`.
    let disp = peek(kv, "trandisp").to_string();
    if disp.contains("snat") {
        r.map(
            kv,
            &[(F::NatSrcIp, &["transip"]), (F::NatSrcPort, &["transport"])],
        );
    }
    if disp.contains("dnat") {
        r.map(
            kv,
            &[(F::NatDstIp, &["tranip"]), (F::NatDstPort, &["tranport"])],
        );
    }
    let host = peek(kv, "hostname").to_string();
    // Tunnel counters are the FortiGate's; the source is the remote end.
    if sub == "vpn" && !peek(kv, "remip").is_empty() {
        r.map(
            kv,
            &[
                (F::BytesSent, &["rcvdbyte"]),
                (F::BytesReceived, &["sentbyte"]),
            ],
        );
    }
    r.map(kv, FORTI);
    // `/path` alone says little: add the host the filter saw.
    if r.get(F::Url).starts_with('/') && !host.is_empty() {
        let u = format!("{host}{}", r.get(F::Url));
        r.set(F::Url, &u);
    }
    // `https(192.0.2.1)`: where an administrator came from.
    if let Some((_, ip)) = peek(kv, "ui").split_once('(')
        && let ip = ip.trim_end_matches(')')
        && is_ip(ip)
    {
        let ip = ip.to_string();
        r.or(F::SrcIp, &ip);
    }
    let result = match peek(kv, "status") {
        "" => peek(kv, "result").to_ascii_lowercase(),
        s => s.to_ascii_lowercase(),
    };
    let out = match &*result {
        "success" | "failed" | "failure" => outcome(&result),
        "negotiate_error" => "failure",
        _ if action.ends_with("-fail") || action == "negotiate_error" => "failure",
        _ if action == "tunnel-up" => "success",
        // Traffic let through whose content a security profile stopped.
        _ if matches!(
            peek(kv, "utmaction"),
            "block" | "blocked" | "reset" | "dropped"
        ) =>
        {
            "blocked"
        }
        // FortiOS 5.0 and before: `status=deny`, no action.
        _ => match outcome(&action) {
            "" => outcome(&result),
            o => o,
        },
    };
    r.or(F::Outcome, out);
}

const SONIC: &[(F, &[&str])] = &[
    (F::Computer, &["fw", "sn"]),
    (F::MsgId, &["m"]),
    (F::Severity, &["pri"]),
    (F::Action, &["fw_action", "action"]),
    (F::Protocol, &["proto"]),
    (F::Application, &["appName", "app"]),
    (F::User, &["usr", "user", "susr", "duser"]),
    (F::Rule, &["rule"]),
    (F::SrcZone, &["srcZone"]),
    (F::DstZone, &["dstZone"]),
    (F::BytesSent, &["sent"]),
    (F::BytesReceived, &["rcvd"]),
    (F::Threat, &["ipscat", "spycat", "virusname"]),
    (F::Message, &["msg", "note"]),
];

fn sonicwall(r: &mut Record, kv: &mut Pairs) {
    let host = std::mem::take(&mut r.fields[F::Computer as usize]);
    let id = take(kv, "id").unwrap_or_default();
    // SMA appliances give the UTC time apart.
    let t = take(kv, "time");
    if let Some((s, _)) =
        time::iso(peek(kv, "vp_time")).or_else(|| t.as_deref().and_then(time::iso))
    {
        r.stamp = Some(s);
    }
    // `address:port:interface[:name]`; IPv6 has its own keys.
    for (ip, port, zone, keys) in [
        (F::SrcIp, F::SrcPort, F::SrcZone, ["src", "srcV6"]),
        (F::DstIp, F::DstPort, F::DstZone, ["dst", "dstV6"]),
        (
            F::NatSrcIp,
            F::NatSrcPort,
            F::NatSrcIp,
            ["natSrc", "natSrcV6"],
        ),
        (
            F::NatDstIp,
            F::NatDstPort,
            F::NatDstIp,
            ["natDst", "natDstV6"],
        ),
    ] {
        for k in keys {
            let Some(v) = take(kv, k) else { continue };
            if is_ip(&v) {
                r.or(ip, &v);
                continue;
            }
            let (a, rest) = match v.strip_prefix('[').and_then(|t| t.split_once(']')) {
                Some((a, rest)) => (a, rest.trim_start_matches(':')),
                None => v.split_once(':').unwrap_or((&v, "")),
            };
            let (p, i) = rest.split_once(':').unwrap_or((rest, ""));
            r.or(ip, a);
            // Port 0 fills the place of a missing one.
            r.or(port, p);
            if zone != ip {
                r.or(zone, i.split(':').next().unwrap_or(""));
            }
        }
    }
    // The zone names win over the interfaces.
    for (z, k) in [(F::SrcZone, "srcZone"), (F::DstZone, "dstZone")] {
        if let Some(v) = take(kv, k) {
            r.set(z, &v);
        }
    }
    if let Some(name) = take(kv, "dstname") {
        r.set(
            F::Url,
            &format!("{name}{}", take(kv, "arg").unwrap_or_default()),
        );
    }
    r.map(kv, SONIC);
    r.or(F::Computer, &host);
    sonic_proto(r);
    let msg = r.get(F::Message).to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|w| msg.contains(w));
    let login = has(&["login", "logged", "authentication"]);
    // Not the words of a user name.
    let said = crate::said(r.get(F::Message), r.get(F::User));
    let has_word = |w: &[&str]| crate::has_word(&said, w);
    let out = match (r.get(F::MsgId), login) {
        // Connection opened, closed.
        ("98" | "537", _) => "allowed",
        (_, true) if has_word(&["denied", "fail", "incorrect", "invalid", "unsucce"]) => "failure",
        (_, true) if has_word(&["success", "allowed", "logged in"]) => "success",
        _ if has_word(&["dropped", "blocked", "denied", "rejected"]) => "blocked",
        _ => "",
    };
    r.or(F::Outcome, outcome(r.get(F::Action)).to_string().as_str());
    r.or(F::Outcome, out);
    let vpn = id == "sslvpn" || has(&["vpn", "ike", "ipsec", "netextender", "sslvpn"]);
    let cat = if vpn {
        "vpn"
    } else if login {
        "auth"
    } else if has(&[
        "ips ",
        "virus",
        "spyware",
        "attack",
        "flood",
        "scan",
        "botnet",
        "intrusion",
    ]) {
        "threat"
    } else if r.has(F::Url) {
        "web"
    } else if r.has(F::SrcIp) && r.has(F::DstIp) {
        "traffic"
    } else {
        "system"
    };
    r.set(F::Category, cat);
}

/// `tcp/https`: the protocol, and the service as application.
pub fn sonic_proto(r: &mut Record) {
    let p = r.get(F::Protocol).to_string();
    if let Some((p, service)) = p.split_once('/') {
        r.set(F::Protocol, p);
        if !service.bytes().all(|b| b.is_ascii_digit()) {
            r.or(F::Application, service);
        }
    }
}

const SOPHOS: &[(F, &[&str])] = &[
    (F::Computer, &["device_name", "device"]),
    (F::MsgId, &["log_id"]),
    (F::Severity, &["priority", "severity"]),
    (
        F::SrcIp,
        &[
            "src_ip",
            "sourceip",
            "reported_ip",
            "ipaddress",
            "remoteinterfaceip",
        ],
    ),
    (F::SrcPort, &["src_port"]),
    (F::DstIp, &["dst_ip", "destinationip", "localinterfaceip"]),
    (F::DstPort, &["dst_port"]),
    (F::Protocol, &["protocol"]),
    (
        F::Application,
        &["application", "app_name", "application_name"],
    ),
    (F::User, &["user_name", "user", "name"]),
    (F::Rule, &["fw_rule_name", "fw_rule_id"]),
    (F::SrcZone, &["src_zone", "srczone", "in_interface"]),
    (F::DstZone, &["dst_zone", "dstzone", "out_interface"]),
    (F::NatSrcIp, &["tran_src_ip", "src_trans_ip"]),
    (F::NatSrcPort, &["tran_src_port", "src_trans_port"]),
    (F::NatDstIp, &["tran_dst_ip", "dst_trans_ip"]),
    (F::NatDstPort, &["tran_dst_port", "dst_trans_port"]),
    (F::BytesSent, &["sent_bytes", "bytes_sent", "bytessent"]),
    (
        F::BytesReceived,
        &["recv_bytes", "bytes_received", "bytesreceived"],
    ),
    (F::Duration, &["duration", "con_duration"]),
    (F::Url, &["url", "domainname", "domain"]),
    (
        F::Threat,
        &["virus", "threatname", "signature_msg", "threat"],
    ),
    (F::Message, &["message", "reason"]),
];

fn sophos(r: &mut Record, kv: &mut Pairs) {
    let zone = take(kv, "timezone").unwrap_or_default();
    date_time(r, kv, &zone);
    if let Some((s, _)) = time::iso(peek(kv, "timestamp")) {
        r.stamp = Some(s);
        take(kv, "timestamp");
    } else if time::zone(&zone).is_none() && !zone.is_empty() {
        r.more("timezone", &zone);
    }
    let g = |k: &str| peek(kv, k).to_string();
    let (kind, comp, sub, status) = (
        g("log_type"),
        g("log_component"),
        g("log_subtype"),
        g("status"),
    );
    r.set(F::LogType, &format!("{kind}/{comp}"));
    // Firewall components that are VPN or login services.
    let low = comp.to_ascii_lowercase();
    let vpn = ["vpn", "ipsec", "l2tp", "pptp"]
        .iter()
        .any(|w| low.contains(w));
    let cat = match &*kind {
        _ if vpn => "vpn",
        "Firewall" => "traffic",
        "Content Filtering" => "web",
        "IDP" | "IPS" | "Anti-Virus" | "ATP" | "Sandbox" | "Sandstorm" | "Heartbeat"
        | "Anti-Spam" | "WAF" => "threat",
        "Event" if sub == "Authentication" => "auth",
        "Event" if sub == "Admin" => "admin",
        _ => "system",
    };
    r.set(F::Category, cat);
    r.set(
        F::Action,
        if sub == "Authentication" || sub == "Admin" {
            &status
        } else {
            &sub
        },
    );
    let out = match outcome(&status) {
        "" => outcome(&sub),
        o => o,
    };
    r.set(F::Outcome, out);
    r.map(kv, SOPHOS);
}

const UTM: &[(F, &[&str])] = &[
    (F::MsgId, &["id"]),
    (F::Severity, &["severity"]),
    (F::Action, &["action"]),
    (F::SrcIp, &["srcip"]),
    (F::SrcPort, &["srcport"]),
    (F::DstIp, &["dstip"]),
    (F::DstPort, &["dstport"]),
    (F::Protocol, &["proto"]),
    (F::Application, &["app"]),
    (F::User, &["user", "username"]),
    (F::Rule, &["fwrule", "profile"]),
    (F::SrcZone, &["initf"]),
    (F::DstZone, &["outitf"]),
    (F::Url, &["url"]),
    (F::Threat, &["virus", "reason"]),
    (F::Message, &["name"]),
];

fn sophos_utm(r: &mut Record, kv: &mut Pairs, h: &Header) {
    let (sys, sub) = (peek(kv, "sys").to_string(), peek(kv, "sub").to_string());
    r.set(F::LogType, &format!("{sys}/{sub}"));
    // Of a login: why it failed, no threat.
    let reason = (sub == "auth").then(|| take(kv, "reason")).flatten();
    r.map(kv, UTM);
    if let Some(v) = reason {
        r.more("reason", &v);
    }
    let cat = match (&*sys, &*sub) {
        (_, "packetfilter") => "traffic",
        (_, "vpn") => "vpn",
        ("SecureWeb", _) => "web",
        (_, "ips") => "threat",
        (_, "auth") => "auth",
        _ => "system",
    };
    r.set(F::Category, cat);
    r.more("process", h.prog);
    if r.get(F::Message).contains("Connection started") {
        r.or(F::Outcome, "success");
    }
    if sub == "auth" {
        // By number, or as the name says.
        let name = r.get(F::Message).to_ascii_lowercase();
        let out = match r.get(F::MsgId) {
            "3004" => "success",
            "3005" => "failure",
            _ if name.contains("fail") => "failure",
            _ if name.contains("success") => "success",
            _ => "",
        };
        r.or(F::Outcome, out);
    }
}

const STORM: &[(F, &[&str])] = &[
    (F::Computer, &["fw"]),
    (F::LogType, &["logtype", "type"]),
    (F::MsgId, &["alarmid"]),
    (F::Severity, &["pri"]),
    (F::Action, &["action"]),
    (F::SrcIp, &["src", "address"]),
    (F::SrcPort, &["srcport", "sport"]),
    (F::DstIp, &["dst"]),
    (F::DstPort, &["dstport", "dport"]),
    (F::Protocol, &["ipproto"]),
    (F::Application, &["proto", "service"]),
    (F::User, &["user"]),
    (F::Rule, &["rulename", "ruleid"]),
    (F::SrcZone, &["srcifname", "srcif"]),
    (F::DstZone, &["dstifname", "dstif"]),
    (F::NatSrcIp, &["modsrc"]),
    (F::NatSrcPort, &["modsrcport"]),
    (F::BytesSent, &["sent"]),
    (F::BytesReceived, &["rcvd"]),
    (F::Duration, &["duration"]),
    (F::Threat, &["virusname"]),
    (F::Message, &["msg"]),
];

fn stormshield(r: &mut Record, kv: &mut Pairs) {
    take(kv, "id");
    let zone = peek(kv, "tz").to_string();
    if let Some((mut s, _)) = take(kv, "time").as_deref().and_then(time::iso) {
        s.offset = s.offset.or_else(|| time::zone(&zone));
        r.stamp = Some(s);
    }
    let kind = match peek(kv, "logtype") {
        "" => peek(kv, "type").to_string(),
        k => k.to_string(),
    };
    // The destination asked for, before the firewall's own translation.
    let (orig, port) = (take(kv, "origdst"), take(kv, "origdstport"));
    if let Some(o) = orig.filter(|o| is_ip(o) && *o != peek(kv, "dst")) {
        let real = take(kv, "dst").unwrap_or_default();
        r.set(F::NatDstIp, &real);
        r.set(F::DstIp, &o);
        if let Some(p) = port {
            r.set(F::NatDstPort, &take(kv, "dstport").unwrap_or_default());
            r.set(F::DstPort, &p);
        }
    }
    let (host, arg) = (peek(kv, "dstname").to_string(), peek(kv, "arg").to_string());
    if kind == "web" || peek(kv, "proto") == "http" && !arg.is_empty() {
        take(kv, "arg");
        r.set(F::Url, &format!("{host}{arg}"));
    }
    r.map(kv, STORM);
    // Untranslated addresses are repeated as such.
    if r.get(F::NatSrcIp) == r.get(F::SrcIp) && r.get(F::NatSrcPort) == r.get(F::SrcPort) {
        r.fields[F::NatSrcIp as usize].clear();
        r.fields[F::NatSrcPort as usize].clear();
    }
    let cat = match &*kind {
        "filter" | "connection" | "count" | "filterstat" => "traffic",
        "plugin" | "ssl" => "traffic",
        "web" => "web",
        "alarm" | "sandboxing" | "pvm" => "threat",
        "vpn" | "xvpn" => "vpn",
        "auth" => "auth",
        "server" => "admin",
        "" if r.has(F::SrcIp) && r.has(F::DstIp) => "traffic",
        _ => "system",
    };
    r.set(F::Category, cat);
    let msg = crate::said(r.get(F::Message), r.get(F::User));
    let has = |w: &[&str]| crate::has_word(&msg, w);
    if matches!(&*kind, "auth" | "xvpn" | "vpn" | "server") {
        // `error=0` is success; the message says so otherwise.
        let err = peek(kv, "error");
        let bad = ["fail", "invalid", "refused", "denied", "error", "bad "];
        if (!err.is_empty() && err != "0") || has(&bad) {
            r.or(F::Outcome, "failure");
        } else if err == "0" || has(&["success", "established"]) {
            r.or(F::Outcome, "success");
        }
    }
}

const IVANTI: &[(F, &[&str])] = &[
    (F::Computer, &["vpn", "fw"]),
    (F::Severity, &["pri"]),
    (F::LogType, &["type"]),
    (F::SrcIp, &["src"]),
    (F::DstIp, &["dst"]),
    (F::User, &["user"]),
    (F::BytesSent, &["sent"]),
    (F::BytesReceived, &["rcvd"]),
    (F::Duration, &["duration"]),
    (F::Action, &["op", "result"]),
    (F::Url, &["dstname", "arg"]),
    (F::Message, &["msg"]),
];

/// Pulse / Ivanti Connect Secure: WELF pairs, or the standard format
/// `time - node - [address] user(realm)[roles] - message`.
pub fn ivanti(line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::Ivanti, h);
    r.set(F::Category, "vpn");
    if line.contains("id=firewall") {
        let mut kv = text::pairs(line);
        take(&mut kv, "id");
        if let Some((s, _)) = take(&mut kv, "time").as_deref().and_then(time::iso) {
            r.stamp = Some(s);
        }
        r.map(&mut kv, IVANTI);
        r.rest(kv);
    } else if let Some(c) = PULSE_TABLE.captures(line) {
        r.stamp = time::iso(&c[2]).map(|(s, _)| s).or(r.stamp);
        r.set(F::Computer, &c[1]);
        r.set(F::MsgId, &c[3]);
        r.set(F::Severity, &c[4]);
        r.more("node", &c[5]);
        r.set(F::LogType, &c[6]);
        r.set(F::SrcIp, &c[7]);
        r.set(F::User, &c[8]);
        r.more("realm", &c[9]);
        r.set(F::Message, &c[10]);
    } else {
        let c = PULSE.captures(line)?;
        // The appliance's local time, when the relay gave no offset.
        if r.stamp.is_none_or(|s| s.offset.is_none())
            && let Some((s, _)) = line[..c.get(0)?.start()]
                .rsplit(" - ")
                .find_map(|p| time::iso(p.trim()))
        {
            r.stamp = Some(s);
        }
        if let Some(n) = c.get(1) {
            r.set(F::Computer, n.as_str());
        }
        r.set(F::SrcIp, &c[2]);
        r.set(F::User, &c[3]);
        r.more("realm", &c[4]);
        r.more("roles", &c[5]);
        r.set(F::Message, &c[6]);
    }
    // `AUT24414: text`: the message number.
    let msg = r.get(F::Message).to_string();
    if let Some((id, rest)) = msg.split_once(": ")
        && is_msg_id(id)
    {
        r.set(F::MsgId, id);
        r.set(F::Message, rest);
    }
    let low = msg.to_ascii_lowercase();
    let said = crate::said(&msg, r.get(F::User));
    let has = |w: &[&str]| crate::has_word(&said, w);
    if has(&["fail", "denied", "rejected", "not authenticated", "unsucce"]) {
        r.set(F::Outcome, "failure");
    } else if has(&["succe", "session started", "passed on host"]) {
        r.set(F::Outcome, "success");
    }
    if ["authentication ", "login ", "realm restrictions", "logout"]
        .iter()
        .any(|w| low.contains(w))
    {
        r.set(F::Category, "auth");
    }
    Some(r)
}

/// `AUT24414`
fn is_msg_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b[..3].iter().all(u8::is_ascii_uppercase)
        && b[3..].iter().all(u8::is_ascii_digit)
}

pub fn is_pulse(line: &str) -> bool {
    // Other programs write `- [address] name(x)[y] - text` too: the node or
    // the message number tells.
    line.contains(")[")
        && PULSE.captures(line).is_some_and(|c| {
            c.get(1).is_some() || c[6].split_once(": ").is_some_and(|(id, _)| is_msg_id(id))
        })
        || line.contains("PulseSecure: ") && PULSE_TABLE.is_match(line)
}
