//! CEF and LEEF of any vendor, and the syslog formats of Check Point,
//! Juniper SRX and WatchGuard.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use crate::text::{self, Event, Header, Pairs};
use crate::{F, Product, Record, kvlogs, outcome, peek, take, time};

macro_rules! re {
    ($($n:ident = $r:expr;)*) => {
        $(static $n: LazyLock<Regex> = LazyLock::new(|| Regex::new($r).unwrap());)*
    };
}

re! {
    // Not after a dash: `%SEC_LOGIN-5-LOGIN_SUCCESS` is Cisco IOS.
    JUNOS_TAG = r"(?:^|[^-\w])((?:RT_FLOW|RT_IDS|RT_IDP|RT_UTM|RT_SCREEN|RT_AAMW|RT_SECINTEL|APPTRACK|IDP|WEBFILTER|ANTISPAM|ANTIVIRUS|CONTENT_FILTERING|SECINTEL|AAMW|SRX_AAMW|KMD|IKE|DYNAMIC_VPN|JSRPD|UI|LOGIN|SSHD|FWAUTH|NSD)_[A-Z0-9_]+)\b(?::| \[)";
    // `RT_FLOW - RT_FLOW_SESSION_CLOSE`, as an application name.
    JUNOS_APP = r"\b(RT_FLOW|RT_IDS|RT_IDP|RT_UTM|RT_AAMW|RT_SECINTEL)\b";
    J_PAIR = r#"([A-Za-z][A-Za-z0-9._-]*)=["”]([^"”]*)["”]"#;
    J_FLOW = r"(\S+)/(\d+)->(\S+)/(\d+)(?:,(\d+))?(?: 0x[0-9a-f]+)? (\S+)(?: (\S+)/(\d+)->(\S+)/(\d+))?";
    J_RULES = r"(?:0x[0-9a-f]+ )?(\S+(?: rule)?) (\S+) (\S+(?: rule)?) (\S+) (\d+) (\S+) (\S+) (\S+) (\d+)";
    // `192.0.2.1(5000)->192.0.2.2(80)`, `<192.0.2.1/5000->192.0.2.2/80>`.
    J_ENDS = r"([0-9a-fA-F.:]+)[(/](\d+)\)?->([0-9a-fA-F.:]+)[(/](\d+)";
    // `action=DROP, threat-severity=HIGH`, `URL=example.com OBJ=/`.
    J_BARE = r#"\b(URL|action|threat-severity|name)=(?:"([^"]*)"|([^\s,"]+))"#;
    // `src-nat dst-nat 6 policy zone zone session`, before Junos 12.
    J_OLD_RULES = r"^ (\S+) (\S+) (\d+) (\S+) (\S+) (\S+) (\d+)\b";
    J_WHY = r"session (created|closed|denied)(?: ([^:]*):)?";
    J_BYTES = r"(\d+)\((\d+)\) (\d+)\((\d+)\) (\d+)";
    J_USER = r"(?i)\buser '?([^' ,]+)'?";
    J_SSH = r"ssh-connection '(\S+) (\d+) (\S+) (\d+)'";
    J_FROM = r"\bfrom (?:host )?'?([0-9a-fA-F.:]+[0-9a-fA-F])\b";

    WG_ID = r#"msg_id="([0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4})"\s*"#;
    WG_HEAD = r"(?:(\S+) )?\((\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)\) ([A-Za-z_-]+)(?:\[\d+\])?:";
    WG_FLOW = r"^((?:[a-z_]+=\S+ )*)(Allow|Deny|Drop|Block|[A-Z][a-z]+) (\S+) (\S+) (?:(\d+) )?([a-z0-9/]+) (?:(\d+) (\d+) )?([0-9a-fA-F.:]+) ([0-9a-fA-F.:]+)(?: (\d+) (\d+))?(?: |$)";
    WG_POLICY = r"\(([^()]+)\)\s*$";
    WG_USER = r"(?i)\b(?:user|for) '?([^\s']+@[^\s']+|[^\s']+)'?";
    WG_FROM = r"\bfrom (?:client )?([0-9a-fA-F.:]*[0-9a-fA-F](?:::)?)(?:[\s,.]|$)(?:.*?\bto ([0-9a-fA-F.:]*[0-9a-fA-F](?:::)?)(?:[\s,.]|$))?";
    WG_NAMES = r"Source IP Address: (\S+)(?: Source Port: (\d+))?(?: Destination IP Address: (\S+))?(?: Destination Port: (\d+))?";
    WG_AGAINST = r"\bagainst (?:server )?([0-9a-fA-F.:]*[0-9a-fA-F](?:::)?)(?:[\s,.]|$)";
    // Any message may name `alice@Firebox-DB`.
    WG_NAMED = r"(?i)\buser (?:'([^']+)'|\[?([^\s'\[\]]+@[^\s'\[\]]+))";
}

pub fn cef_product(line: &str) -> Product {
    let Some(e) = text::cef(line).or_else(|| text::leef(line)) else {
        return Product::Other;
    };
    let v = e.vendor.to_ascii_lowercase();
    let p = e.product.to_ascii_lowercase();
    let is = |s: &str| v.contains(s);
    if is("fortinet") && p.contains("fortigate") {
        Product::FortiGate
    } else if is("palo alto") && (p.contains("pan-os") || p.contains("lf")) {
        Product::PanOs
    } else if is("check point") || is("checkpoint") {
        Product::CheckPoint
    } else if is("sonicwall") {
        Product::SonicWall
    } else if is("watchguard") {
        Product::WatchGuard
    } else if is("forcepoint") || is("stonesoft") {
        Product::Forcepoint
    } else if is("citrix") || is("netscaler") {
        Product::NetScaler
    } else if v == "f5" || is("f5 ") {
        Product::F5BigIp
    } else if is("juniper") {
        Product::JuniperSrx
    } else if is("cisco") && p.contains("asa") {
        Product::CiscoAsa
    } else if is("cisco") && (p.contains("firepower") || p.contains("ftd")) {
        Product::CiscoFtd
    } else {
        Product::Other
    }
}

const CEF: &[(F, &[&str])] = &[
    (
        F::Computer,
        &[
            "dvchost",
            "sender",
            "origin",
            "dvc",
            "deviceExternalId",
            "devname",
            "serial",
        ],
    ),
    (F::SrcIp, &["src", "c6a2"]),
    (F::SrcPort, &["spt", "srcPort"]),
    (F::DstIp, &["dst", "c6a3"]),
    (F::DstPort, &["dpt", "dstPort"]),
    (F::Protocol, &["proto"]),
    (
        F::User,
        &["suser", "duser", "usrName", "susr", "src_user", "user"],
    ),
    (
        F::SrcZone,
        &[
            "inzone",
            "SourceZone",
            "srcZone",
            "from",
            "deviceInboundInterface",
            "in_if",
        ],
    ),
    (
        F::DstZone,
        &[
            "outzone",
            "DestinationZone",
            "dstZone",
            "to",
            "deviceOutboundInterface",
            "out_if",
        ],
    ),
    (
        F::NatSrcIp,
        &["sourceTranslatedAddress", "srcPostNAT", "xlatesrc"],
    ),
    (
        F::NatSrcPort,
        &["sourceTranslatedPort", "srcPostNATPort", "xlatesport"],
    ),
    (
        F::NatDstIp,
        &["destinationTranslatedAddress", "dstPostNAT", "xlatedst"],
    ),
    (
        F::NatDstPort,
        &["destinationTranslatedPort", "dstPostNATPort", "xlatedport"],
    ),
    (F::BytesSent, &["out", "srcBytes", "sent_bytes", "BytesOut"]),
    (
        F::BytesReceived,
        &["in", "dstBytes", "rcvd_bytes", "BytesIn"],
    ),
    (F::Bytes, &["flexNumber1Total", "totalBytes"]),
    (F::Duration, &["elapsed_time", "duration", "ElapsedTime"]),
    (F::Url, &["request", "url", "resource"]),
    (
        F::Rule,
        &[
            "rule_name",
            "policy",
            "RuleName",
            "ruleName",
            "policyname",
            "policyid",
        ],
    ),
    (
        F::Application,
        &[
            "appi_name",
            "appName",
            "app_name",
            "app",
            "service_id",
            "Application",
        ],
    ),
    (
        F::Action,
        &["act", "disp", "action", "fw_action", "rule_action"],
    ),
    (F::Message, &["msg", "description", "reason"]),
];

/// The value of the CEF field labelled `label` (`cs1Label=Rule Name`).
fn labelled(kv: &mut Pairs, labels: &[&str]) -> Option<String> {
    for l in labels {
        if let Some(i) = kv.iter().position(|(_, v)| {
            v.split_once('\u{1f}')
                .is_some_and(|(n, v)| n.eq_ignore_ascii_case(l) && !crate::blank(v))
        }) {
            let v = kv.remove(i).1;
            return v.split_once('\u{1f}').map(|(_, v)| v.to_string());
        }
    }
    None
}

/// No NAT: the address family's zero address.
fn untranslated(r: &mut Record) {
    for (ip, port) in [(F::NatSrcIp, F::NatSrcPort), (F::NatDstIp, F::NatDstPort)] {
        if matches!(r.get(ip), "0.0.0.0" | "::") {
            r.fields[ip as usize].clear();
            r.fields[port as usize].clear();
        }
    }
}

pub fn cef(p: Product, line: &str, h: &Header) -> Option<Record> {
    let e: Event = text::cef(line).or_else(|| text::leef(line))?;
    let mut r = Record::new(p, h);
    if p == Product::Other {
        r.other = format!("{} {}", e.vendor, e.product);
    }
    let mut kv = e.ext;
    r.set(F::MsgId, &e.id);
    r.set(F::Severity, e.severity);
    r.set(F::LogType, &e.name);
    // The event's own time; `start` only when nothing else is there.
    let at = ["rt", "devTime", "end", "start", "deviceCustomDate1"];
    for k in at {
        let v = peek(&kv, k);
        if let Some(s) = time::epoch(v).or_else(|| time::any(v).map(|(s, t)| time::half_day(s, t)))
        {
            // Without a zone, no better than a syslog header with one.
            if r.stamp
                .is_none_or(|h| h.offset.is_none() || s.offset.is_some())
            {
                r.stamp = Some(s);
            }
            break;
        }
    }
    match p {
        Product::FortiGate => {
            // `FTNTFGTsubtype`, `FortinetFortiGatesubtype`, `ad.subtype`.
            for (k, _) in &mut kv {
                for pre in ["FTNTFGT", "FortinetFortiGate", "ad."] {
                    if let Some(s) = k.strip_prefix(pre) {
                        *k = s;
                    }
                }
            }
            if let Some(s) = time::epoch(peek(&kv, "eventtime")) {
                r.stamp = Some(s);
            }
            let cat = peek(&kv, "cat").to_string();
            if peek(&kv, "type").is_empty()
                && let Some((t, _)) = cat.split_once(':').or(Some((&cat, "")))
                && !t.is_empty()
            {
                kv.push(("type", Cow::Owned(t.to_string())));
            }
            if let Some(a) = take(&mut kv, "act") {
                kv.push(("action", a));
            }
            for (ours, theirs) in [("src", "remip"), ("dst", "locip")] {
                if peek(&kv, ours).is_empty()
                    && let Some(v) = take(&mut kv, theirs)
                {
                    kv.push((ours, v));
                }
            }
            r.fields[F::LogType as usize].clear();
            r.map(&mut kv, CEF);
            kvlogs::forti_fields(&mut r, &mut kv);
            r.or(F::LogType, &e.name);
        }
        Product::PanOs => {
            // PAN-OS's own CEF counts from the firewall: `in=$bytes_sent
            // out=$bytes_received`. (Strata Logging Service, another
            // product name, does the reverse.)
            if e.product.eq_ignore_ascii_case("PAN-OS") && !e.name.is_empty() {
                r.map(
                    &mut kv,
                    &[(F::BytesSent, &["in"]), (F::BytesReceived, &["out"])],
                );
            }
            if let Some(u) = labelled(&mut kv, &["Rule", "Rule Name"]) {
                r.set(F::Rule, &u);
            }
            for (f, l) in [
                (F::SrcZone, "Source Zone"),
                (F::DstZone, "Destination Zone"),
            ] {
                if let Some(z) = labelled(&mut kv, &[l]) {
                    r.set(f, &z);
                }
            }
            if let Some(b) = labelled(&mut kv, &["Total bytes"]) {
                r.set(F::Bytes, &b);
            }
            if let Some(s) = labelled(&mut kv, &["Elapsed time in seconds"]) {
                r.set(F::Duration, &s);
            }
            // LEEF has no name: its `cat`.
            let kind = match &*e.name {
                "" => peek(&kv, "cat").to_string(),
                n => n.to_string(),
            };
            r.or(F::LogType, &kind);
            let cat = match &*kind.to_ascii_uppercase() {
                "TRAFFIC" => "traffic",
                "THREAT" if e.id.contains("url") => "web",
                "THREAT" | "WILDFIRE" => "threat",
                "GLOBALPROTECT" | "HIPMATCH" => "vpn",
                "SYSTEM" => "system",
                "CONFIG" => "admin",
                "USERID" | "AUTHENTICATION" => "auth",
                _ => "",
            };
            r.set(F::Category, cat);
        }
        Product::CheckPoint => checkpoint_fields(&mut r, &mut kv, &e.product),
        Product::Forcepoint => {
            r.set(F::LogType, peek(&kv, "deviceFacility"));
            r.set(F::MsgId, if e.name.is_empty() { &e.id } else { &e.name });
        }
        _ => {}
    }
    if let Some(u) = labelled(
        &mut kv,
        &["Rule Name", "RuleID", "acl_rule_name", "policy_name"],
    ) {
        r.or(F::Rule, &u);
    }
    if let Some(u) = labelled(
        &mut kv,
        &["Threat Name", "Virus", "Protection Name", "attack_type"],
    ) {
        r.or(F::Threat, &u);
    }
    r.map(&mut kv, CEF);
    untranslated(&mut r);
    if p == Product::WatchGuard && !r.has(F::SrcIp) && r.has(F::Message) {
        let msg = r.get(F::Message).to_string();
        sentence(&mut r, &msg);
    }
    kvlogs::sonic_proto(&mut r);
    r.or(F::Message, &e.name);
    // SonicWall: connection opened, closed.
    if p == Product::SonicWall && matches!(&*e.id, "98" | "537") {
        r.or(F::Outcome, "allowed");
    }
    // CEF's own key for it: `outcome=failure`.
    r.or(
        F::Outcome,
        outcome(peek(&kv, "outcome").trim_start_matches('/')),
    );
    let words = format!("{} {} {}", e.name, e.id, r.get(F::Message)).to_ascii_lowercase();
    let login = ["login", "authentication", "logged in"]
        .iter()
        .any(|w| words.contains(w));
    let said = crate::said(
        &format!("{} {} {}", e.name, e.id, r.get(F::Message)),
        r.get(F::User),
    );
    let has = |w: &[&str]| crate::has_word(&said, w);
    if login && !r.has(F::Outcome) {
        if has(&["denied", "fail", "reject", "unknown user", "unsucce"]) {
            r.set(F::Outcome, "failure");
        } else if has(&["success", "allowed", "accepted"]) {
            r.set(F::Outcome, "success");
        }
    } else if p == Product::SonicWall && has(&["dropped", "blocked", "denied", "rejected"]) {
        r.or(F::Outcome, "blocked");
    }
    let vpn = ["vpn", "ipsec", "globalprotect", "ike"]
        .iter()
        .any(|w| words.contains(w));
    let cat = if vpn {
        "vpn"
    } else if login {
        "auth"
    } else if r.has(F::Threat) || p == Product::F5BigIp && e.product.contains("ASM") {
        "threat"
    } else if r.has(F::Url) {
        "web"
    } else if r.has(F::SrcIp) && r.has(F::DstIp) {
        "traffic"
    } else {
        "system"
    };
    r.or(F::Category, cat);
    r.rest(kv);
    Some(r)
}

// ---------------------------------------------------------------- Check Point

/// Check Point's enterprise number, on RFC 5424 structured data; relays
/// shorten it.
const CP_OID: [&str; 2] = ["@1.3.6.1.4.1.2620 ", "@2620 "];

/// Log Exporter's Splunk format: `time=1|hostname=a|product=b|...`.
fn is_checkpoint_pipes(line: &str) -> bool {
    line.contains("|product=") && line.contains("|origin=") && line.contains("|ifdir=")
}

/// The pairs of that format; values may hold a `|`.
fn pipes(line: &str) -> Pairs<'_> {
    let mut kv = Pairs::new();
    let start = line.find("time=").unwrap_or(0);
    for part in line[start..].split('|') {
        match part.split_once('=') {
            Some((k, v))
                if !k.is_empty()
                    && !k.ends_with('\\')
                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
            {
                kv.push((k, Cow::Owned(v.replace("\\=", "="))));
            }
            _ => {
                if let Some((_, v)) = kv.last_mut() {
                    v.to_mut().push('|');
                    v.to_mut().push_str(part);
                }
            }
        }
    }
    kv
}

/// True if `mark` is in the name of a structured data element (`[name@2620 `)
/// at the start of the message.
fn structured(line: &str, mark: &str) -> bool {
    line.find(mark).is_some_and(|i| {
        line[..i]
            .rfind(['[', ' ', '"'])
            // (a whole RFC 5424 header, if its time could not be read)
            .is_some_and(|o| line.as_bytes()[o] == b'[' && text::early(line, o, 6))
    })
}

pub fn is_checkpoint(line: &str) -> bool {
    ["CheckPoint ", "CheckPoint[", "Check Point "]
        .iter()
        .any(|s| line.contains(s))
        && line.contains(":\"")
        || line.contains("loguid:\"") && line.contains("origin:\"")
        || CP_OID.iter().any(|s| structured(line, s))
        || is_checkpoint_pipes(line)
}

const CHECKPOINT: &[(F, &[&str])] = &[
    (F::Computer, &["hostname", "origin"]),
    (F::Action, &["action", "act"]),
    (F::SrcIp, &["src", "client_ip"]),
    (F::SrcPort, &["s_port", "spt"]),
    (F::DstIp, &["dst"]),
    (F::DstPort, &["service", "dpt"]),
    (F::Protocol, &["proto"]),
    (F::Application, &["appi_name", "service_id"]),
    (
        F::User,
        &["user", "src_user_name", "administrator", "suser", "duser"],
    ),
    (F::Rule, &["rule_name", "rule"]),
    (F::SrcZone, &["inzone"]),
    (F::DstZone, &["outzone"]),
    (F::NatSrcIp, &["xlatesrc"]),
    (F::NatSrcPort, &["xlatesport"]),
    (F::NatDstIp, &["xlatedst"]),
    (F::NatDstPort, &["xlatedport"]),
    (F::BytesSent, &["client_outbound_bytes", "sent_bytes"]),
    (
        F::BytesReceived,
        &["client_inbound_bytes", "received_bytes"],
    ),
    (F::Bytes, &["bytes"]),
    (F::Duration, &["elapsed", "duration"]),
    (F::Url, &["resource"]),
    (F::Severity, &["severity", "cp_severity"]),
    (
        F::Threat,
        &["protection_name", "attack", "malware_family", "threat_name"],
    ),
    (
        F::Message,
        &[
            "msg",
            "message_info",
            "sys_message",
            "additional_info",
            "description",
            "reason",
            "information",
        ],
    ),
];

/// `[action:"Accept"; src:"192.0.2.1"; ...]`.
pub fn checkpoint(line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::CheckPoint, h);
    let mut kv = Pairs::new();
    let mut s = "";
    if is_checkpoint_pipes(line) {
        kv = pipes(line);
    } else if let Some(i) = CP_OID.iter().find_map(|s| Some(line.find(s)? + s.len())) {
        kv = text::pairs(line[i..].trim_end().trim_end_matches(']'));
    } else {
        // No bracket before the first pair in some relays' output.
        let first = line.find(":\"")?;
        s = &line[line[..first].rfind(['[', ' ']).map_or(0, |i| i + 1)..];
    }
    while let Some(i) = s.find(":\"") {
        let key = s[..i].trim_matches(|c: char| matches!(c, ';' | ' ' | ':' | '[' | ']'));
        let v = &s[i + 2..];
        // The end: `"; ` or `"]`; values may hold quotes of their own.
        let end = v
            .match_indices("\"; ")
            .map(|(i, _)| i)
            .find(|i| !escaped(v, *i))
            .or_else(|| v.rfind("\"]"))
            .or_else(|| v.rfind('"'))
            .unwrap_or(v.len());
        kv.push((key, plain(&v[..end])));
        s = v.get(end + 1..).unwrap_or("");
    }
    if let Some(s) = time::epoch(peek(&kv, "time")) {
        r.stamp = Some(s);
        take(&mut kv, "time");
    }
    let host = r.get(F::Computer).to_string();
    let product = peek(&kv, "product").to_string();
    checkpoint_fields(&mut r, &mut kv, &product);
    // The name in the header reads better than the gateway's address.
    if !host.is_empty() && !crate::is_ip(&host) {
        let origin = r.get(F::Computer).to_string();
        if origin != host {
            r.more("origin", &origin);
        }
        r.set(F::Computer, &host);
    }
    r.rest(kv);
    Some(r)
}

/// True if the quote at `at` belongs to the value: Log Exporter writes `"` as
/// `\"`. A path that ends in a backslash, from a gateway that escapes
/// nothing, is followed by the next `name:"`.
fn escaped(v: &str, at: usize) -> bool {
    let slashes = v[..at].bytes().rev().take_while(|c| *c == b'\\').count();
    let next = v[at + 3..].trim_start();
    let name = next
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        .count();
    slashes % 2 == 1
        && !(name > 0 && next[name..].starts_with(":\"") && !next[name + 2..].starts_with(';'))
}

/// A value without Log Exporter's escapes (`\"`, `\\`, `\]`). With any other
/// backslash in it (`\\server\share`), it was not escaped.
fn plain(v: &str) -> Cow<'_, str> {
    if !v.contains('\\') {
        return Cow::Borrowed(v);
    }
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some(n @ ('"' | '\\' | ']')) => out.push(n),
                _ => return Cow::Borrowed(v),
            },
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn checkpoint_fields(r: &mut Record, kv: &mut Pairs, product: &str) {
    r.set(F::LogType, product);
    if let Some(u) = labelled(kv, &["Rule Name", "Threat Prevention Rule Name"]) {
        r.set(F::Rule, &u);
    }
    if let Some(u) = labelled(kv, &["Protection Name", "Protection name"]) {
        r.set(F::Threat, &u);
    }
    r.map(kv, CHECKPOINT);
    untranslated(r);
    let p = product.to_ascii_lowercase();
    let op = peek(kv, "operation").to_ascii_lowercase();
    let login =
        op.starts_with("log ") || p.contains("identity") || r.get(F::Action).contains("Log In");
    let has = |w: &[&str]| w.iter().any(|w| p.contains(w));
    let cat = if login {
        "auth"
    } else if !op.is_empty() || has(&["smartconsole", "web_api", "smartdashboard"]) {
        "admin"
    } else if has(&[
        "mobile access",
        "connectra",
        "endpoint",
        "vpn client",
        "remote access",
    ]) || matches!(r.get(F::Action), "Encrypt" | "Decrypt" | "Key Install")
    {
        "vpn"
    } else if has(&["url filtering", "application control"]) {
        "web"
    } else if has(&["ips", "smartdefense", "anti", "threat", "ddos"]) {
        "threat"
    } else if r.has(F::SrcIp) && r.has(F::DstIp) {
        "traffic"
    } else {
        "system"
    };
    r.set(F::Category, cat);
    if matches!(r.get(F::Action), "Encrypt" | "Decrypt") {
        r.set(F::Outcome, "allowed");
    }
    if login {
        // `action` is always Accept for these: the result is elsewhere.
        // The status decides before the text, which can hold any name.
        let status = format!("{} {}", peek(kv, "audit_status"), peek(kv, "auth_status"));
        let user = r.get(F::User).to_string();
        let verdict = [&*status, r.get(F::Action), r.get(F::Message)]
            .iter()
            .map(|t| crate::said(t, &user))
            .find_map(|t| {
                if crate::has_word(&t, &["fail", "unsucce"]) {
                    Some("failure")
                } else if crate::has_word(&t, &["success", "log in"]) {
                    Some("success")
                } else {
                    None
                }
            });
        let out = verdict.unwrap_or(if op == "log in" { "success" } else { "" });
        r.fields[F::Outcome as usize].clear();
        r.set(F::Outcome, out);
    }
}

// ---------------------------------------------------------------- Juniper SRX

pub fn is_juniper(line: &str) -> bool {
    if structured(line, "junos@") {
        return true;
    }
    if !line.contains('_') {
        return false;
    }
    // Where a device puts it, not in a user name.
    let early = |m: Option<regex::Match>| m.is_some_and(|m| text::early(line, m.start(), 4));
    let Some(c) = JUNOS_TAG.captures(line).filter(|c| early(c.get(1))) else {
        return early(JUNOS_APP.find(line));
    };
    // `LOGIN_SUCCESS: `, `UI_THEME: `: anyone's words, unless one of the
    // system's own programs says them.
    let common = ["UI_", "LOGIN_", "IKE_", "SSHD_", "NSD_"];
    if !common.iter().any(|p| c[1].starts_with(p)) {
        return true;
    }
    // `mgd[12]: `, also on lines whose header was taken off.
    let before = line[..c.get(1).map_or(0, |m| m.start())].trim_end_matches([':', ' ']);
    let word = before.rsplit(' ').next().unwrap_or("");
    let prog = word.split('[').next().unwrap_or("");
    let ours = |p| {
        matches!(
            p,
            "mgd" | "sshd" | "login" | "kmd" | "iked" | "ikemd" | "nsd" | "jsd" | "cli" | "pkid"
        )
    };
    ours(prog) || ours(text::header(line).prog)
}

const JUNIPER: &[(F, &[&str])] = &[
    (F::SrcIp, &["source-address", "remote-address"]),
    (F::SrcPort, &["source-port"]),
    (F::DstIp, &["destination-address", "local-address"]),
    (F::DstPort, &["destination-port"]),
    (F::Protocol, &["protocol-id", "protocol-name", "protocol"]),
    (F::User, &["username", "user-name"]),
    (F::Rule, &["policy-name", "rule-name"]),
    (
        F::SrcZone,
        &[
            "source-zone-name",
            "source-zone",
            "source-interface-name",
            "interface-name",
        ],
    ),
    (
        F::DstZone,
        &[
            "destination-zone-name",
            "destination-zone",
            "destination-interface-name",
        ],
    ),
    (F::BytesSent, &["bytes-from-client", "inbound-bytes"]),
    (F::BytesReceived, &["bytes-from-server", "outbound-bytes"]),
    (F::Duration, &["elapsed-time"]),
    (F::Url, &["url", "http-host"]),
    (F::Severity, &["threat-severity", "severity"]),
    (
        F::Threat,
        &[
            "attack-name",
            "malware-info",
            "name",
            "ddos-application-name",
            "feed-name",
        ],
    ),
    (F::Action, &["action"]),
    (F::Message, &["reason", "argument1", "error-message"]),
];

/// RFC 5424 with structured data, or the plain sentences of the same
/// events.
pub fn juniper(line: &str, h: &Header) -> Option<Record> {
    let mut r = Record::new(Product::JuniperSrx, h);
    let tag = JUNOS_TAG.captures(line).map(|c| c.get(1));
    let tag = tag.flatten();
    let name = tag.map_or(h.prog, |t| t.as_str()).to_string();
    r.set(F::MsgId, &name);
    r.set(F::LogType, h.prog);
    if line.contains("=\"") {
        let mut kv: Pairs = J_PAIR
            .captures_iter(line)
            .filter_map(|c| Some((c.get(1)?.as_str(), Cow::Borrowed(c.get(2)?.as_str()))))
            .collect();
        for (ip, port, a, p, plain) in [
            (
                F::NatSrcIp,
                F::NatSrcPort,
                "nat-source-address",
                "nat-source-port",
                "source",
            ),
            (
                F::NatDstIp,
                F::NatDstPort,
                "nat-destination-address",
                "nat-destination-port",
                "destination",
            ),
        ] {
            let (a, p) = (
                take(&mut kv, a).unwrap_or_default(),
                take(&mut kv, p).unwrap_or_default(),
            );
            if a != peek(&kv, &format!("{plain}-address"))
                || p != peek(&kv, &format!("{plain}-port"))
            {
                r.set(ip, &a);
                r.set(port, &p);
            }
        }
        // The most precise name of the application.
        for k in [
            "nested-application",
            "application",
            "application-name",
            "service-name",
        ] {
            let v = peek(&kv, k);
            if !matches!(v, "UNKNOWN" | "None") {
                let v = v.to_string();
                r.or(F::Application, &v);
            }
        }
        kv.retain(|(_, v)| !matches!(&**v, "N/A" | "UNKNOWN"));
        r.map(&mut kv, JUNIPER);
        r.rest(kv);
    } else {
        let msg = tag.map_or(h.body, |t| line[t.end()..].trim_start_matches(':').trim());
        r.set(F::Message, msg);
        plain_flow(&mut r, msg);
    }
    if !r.has(F::SrcIp) {
        plain_ends(&mut r, line);
    }
    let action = match &*name {
        n if n.contains("SESSION_CREATE") => "create",
        n if n.contains("SESSION_CLOSE") => "close",
        n if n.contains("SESSION_DENY") => "deny",
        n if n.contains("URL_BLOCKED") || n.contains("VIRUS_DETECTED") => "blocked",
        n if n.contains("URL_PERMITTED") => "permitted",
        _ => "",
    };
    r.or(F::Action, action);
    let low = r.get(F::Action).to_ascii_lowercase();
    let out = if name.starts_with("IDP_") && (low.starts_with("close") || low.starts_with("drop")) {
        // The attack's connection was reset.
        "blocked"
    } else if action == "create" {
        "allowed"
    } else {
        outcome(r.get(F::Action))
    };
    r.set(F::Outcome, out);
    let starts = |p: &[&str]| p.iter().any(|p| name.starts_with(p));
    let cat = if starts(&["RT_FLOW", "APPTRACK"]) {
        "traffic"
    } else if starts(&["WEBFILTER", "CONTENT_FILTERING"]) {
        "web"
    } else if starts(&["RT_", "IDP", "ANTI", "AV_", "SECINTEL", "AAMW", "SRX_AAMW"]) {
        "threat"
    } else if starts(&["KMD", "IKE", "DYNAMIC_VPN"]) || matches!(h.prog, "kmd" | "iked") {
        "vpn"
    } else if starts(&["UI_LOGIN", "UI_AUTH", "LOGIN", "SSHD", "FWAUTH"]) || h.prog == "sshd" {
        "auth"
    } else if starts(&["UI_"]) {
        "admin"
    } else {
        "system"
    };
    r.set(F::Category, cat);
    if cat == "auth" && !r.has(F::Outcome) {
        // Not the header: a host can be called `failover-srx`.
        let msg = tag.map_or(h.body, |t| &line[t.start()..]);
        let l = crate::said(msg, r.get(F::User));
        if crate::has_word(&l, &["fail", "invalid"]) {
            r.set(F::Outcome, "failure");
        } else if starts(&["UI_LOGIN_EVENT", "UI_AUTH_EVENT"]) || crate::has_word(&l, &["accepted"])
        {
            r.set(F::Outcome, "success");
        }
    }
    Some(r)
}

/// Web filter and IDP events written as text.
fn plain_ends(r: &mut Record, line: &str) {
    let Some(c) = J_ENDS
        .captures(line)
        .filter(|c| crate::is_ip(&c[1]) && crate::is_ip(&c[3]))
    else {
        return;
    };
    for (f, i) in [
        (F::SrcIp, 1),
        (F::SrcPort, 2),
        (F::DstIp, 3),
        (F::DstPort, 4),
    ] {
        r.set(f, &c[i]);
    }
    for c in J_BARE.captures_iter(line) {
        let f = match &c[1] {
            "action" => F::Action,
            "URL" => F::Url,
            "threat-severity" => F::Severity,
            _ => F::Threat,
        };
        r.or(f, c.get(2).or(c.get(3)).map_or("", |m| m.as_str()));
    }
}

fn plain_flow(r: &mut Record, msg: &str) {
    if let Some(c) = J_FLOW.captures(msg) {
        for (f, i) in [
            (F::SrcIp, 1),
            (F::SrcPort, 2),
            (F::DstIp, 3),
            (F::DstPort, 4),
        ] {
            r.set(f, &c[i]);
        }
        let g = |i: usize| c.get(i).map_or("", |m| m.as_str());
        r.set(F::Application, g(6));
        if (g(7), g(8)) != (g(1), g(2)) {
            r.set(F::NatSrcIp, g(7));
            r.set(F::NatSrcPort, g(8));
        }
        if (g(9), g(10)) != (g(3), g(4)) {
            r.set(F::NatDstIp, g(9));
            r.set(F::NatDstPort, g(10));
        }
        let rest = &msg[c.get(0).map_or(0, |m| m.end())..];
        if let Some(c) = J_RULES.captures(rest) {
            r.set(F::Protocol, &c[5]);
            r.set(F::Rule, &c[6]);
            r.set(F::SrcZone, &c[7]);
            r.set(F::DstZone, &c[8]);
            r.more("session-id", &c[9]);
        } else if let Some(c) = J_OLD_RULES.captures(rest) {
            r.set(F::Protocol, &c[3]);
            r.set(F::Rule, &c[4]);
            r.set(F::SrcZone, &c[5]);
            r.set(F::DstZone, &c[6]);
            r.more("session-id", &c[7]);
        } else if let Some(p) = rest.trim().split([' ', '(']).next() {
            // `session denied a/1->b/2 junos-ssh 6(0) policy zone zone`
            r.set(F::Protocol, p);
            let mut w = rest.split_whitespace().skip(1);
            r.set(F::Rule, w.next().unwrap_or(""));
            r.set(F::SrcZone, w.next().unwrap_or(""));
            r.set(F::DstZone, w.next().unwrap_or(""));
        }
        if msg.contains("session closed")
            && let Some(c) = J_BYTES.captures(rest)
        {
            r.set(F::BytesSent, &c[2]);
            r.set(F::BytesReceived, &c[4]);
            r.set(F::Duration, &c[5]);
        }
        if let Some(c) = J_WHY.captures(msg) {
            r.more("reason", c.get(2).map_or("", |m| m.as_str()));
        }
        return;
    }
    if let Some(c) = J_USER.captures(msg) {
        r.set(F::User, &c[1]);
    }
    if let Some(c) = J_SSH.captures(msg) {
        for (f, i) in [
            (F::SrcIp, 1),
            (F::SrcPort, 2),
            (F::DstIp, 3),
            (F::DstPort, 4),
        ] {
            r.set(f, &c[i]);
        }
    } else if let Some(c) = J_FROM
        .captures_iter(msg)
        // The last one: the user name comes before.
        .filter(|c| crate::is_ip(&c[1]))
        .last()
    {
        r.set(F::SrcIp, &c[1]);
    }
}

// ----------------------------------------------------------------- WatchGuard

pub fn is_watchguard(line: &str) -> bool {
    line.contains("msg_id=\"") && WG_ID.is_match(line)
}

/// `<142>date host serial (UTC time) process: msg_id="3000-0148" Allow ...`.
pub fn watchguard(line: &str, h: &Header) -> Option<Record> {
    let id = WG_ID.captures(line)?;
    let mut r = Record::new(Product::WatchGuard, h);
    r.set(F::MsgId, &id[1]);
    let head = &line[..id.get(0)?.start()];
    if let Some(c) = WG_HEAD.captures(head) {
        r.more("serial", c.get(1).map_or("", |m| m.as_str()));
        r.set(F::LogType, &c[3]);
        // The time in parentheses is UTC.
        if let Some((mut s, _)) = time::iso(&c[2]) {
            s.offset = Some(0);
            r.stamp = Some(s);
        }
    }
    let mut msg = line[id.get(0)?.end()..].trim();
    r.set(F::Message, msg);
    let Some(c) = WG_FLOW.captures(msg) else {
        sentence(&mut r, msg);
        return Some(r);
    };
    let g = |i: usize| c.get(i).map_or("", |m| m.as_str());
    for (f, i) in [
        (F::Action, 2),
        (F::SrcZone, 3),
        (F::DstZone, 4),
        (F::Protocol, 6),
        (F::SrcIp, 9),
        (F::DstIp, 10),
        (F::SrcPort, 11),
        (F::DstPort, 12),
    ] {
        r.set(f, g(i));
    }
    r.more("length", g(5));
    r.more("ttl", g(8));
    let mut kv = text::pairs(g(1));
    msg = &msg[c.get(0)?.end()..];
    if let Some(p) = WG_POLICY.captures(msg) {
        r.set(F::Rule, &p[1]);
        msg = msg[..p.get(0)?.start()].trim();
    }
    kv.extend(text::pairs(msg));
    if let Some(m) = take(&mut kv, "msg") {
        r.set(F::Message, &m);
    } else if kv.is_empty() || !msg.contains("=\"") {
        r.set(F::Message, msg);
    }
    let path = take(&mut kv, "path").or_else(|| take(&mut kv, "arg"));
    if let Some(host) = take(&mut kv, "dstname").or_else(|| take(&mut kv, "host")) {
        r.set(F::Url, &format!("{host}{}", path.unwrap_or_default()));
    } else if let Some(p) = path {
        kv.push(("path", p));
    }
    r.map(
        &mut kv,
        &[
            (F::User, &["src_user", "user"]),
            (F::Application, &["app_name", "app"]),
            (
                F::Threat,
                &["signature_name", "virus", "threat_name", "botnet"],
            ),
            (F::Severity, &["severity"]),
            (F::BytesSent, &["sent_bytes"]),
            (F::BytesReceived, &["rcvd_bytes"]),
            (F::Duration, &["elapsed_time", "duration"]),
            (F::NatSrcIp, &["src_ip_nat"]),
            (F::NatSrcPort, &["src_port_nat"]),
            (F::NatDstIp, &["dst_ip_nat"]),
            (F::NatDstPort, &["dst_port_nat"]),
        ],
    );
    let cat = if r.has(F::Threat) {
        "threat"
    } else if r.has(F::Url) {
        "web"
    } else {
        "traffic"
    };
    r.set(F::Category, cat);
    r.rest(kv);
    Some(r)
}

/// WatchGuard events that are not about a connection.
fn sentence(r: &mut Record, msg: &str) {
    let low = msg.to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|w| low.contains(w));
    let vpn = has(&["vpn", "ike", "ipsec", "tunnel"]);
    let login = has(&["logged", "login", "log in", "authenticat"]);
    if login && let Some(c) = WG_USER.captures(msg) {
        r.set(F::User, c[1].trim_matches(|c| matches!(c, '[' | ']')));
    }
    if !r.has(F::User)
        && let Some(c) = WG_NAMED.captures(msg)
        && let Some(u) = c.get(1).or(c.get(2))
    {
        r.set(F::User, u.as_str());
    }
    if let Some(c) = WG_AGAINST.captures(msg).filter(|c| crate::is_ip(&c[1])) {
        r.set(F::DstIp, &c[1]);
    }
    if let Some(c) = WG_FROM.captures(msg) {
        for (m, ip, port) in [
            (c.get(1), F::SrcIp, F::SrcPort),
            (c.get(2), F::DstIp, F::DstPort),
        ] {
            let (a, p) = crate::split_addr(m.map_or("", |m| m.as_str()));
            if !crate::is_ip(a) {
                break;
            }
            r.set(ip, a);
            r.set(port, p);
        }
    }
    if let Some(c) = WG_NAMES.captures(msg) {
        for (f, i) in [
            (F::SrcIp, 1),
            (F::SrcPort, 2),
            (F::DstIp, 3),
            (F::DstPort, 4),
        ] {
            r.set(f, c.get(i).map_or("", |m| m.as_str()));
        }
    }
    let said = crate::said(msg, r.get(F::User));
    let attack = has(&["attack", "flood", "scan", "botnet", "virus", "spoof"]);
    let cat = if vpn {
        "vpn"
    } else if login {
        "auth"
    } else if attack {
        "threat"
    } else {
        "system"
    };
    r.set(F::Category, cat);
    if login || vpn {
        let has = |w: &[&str]| crate::has_word(&said, w);
        if has(&["fail", "reject", "denied", "locked", "unsucce"]) {
            r.set(F::Outcome, "failure");
        } else if has(&[
            "logged in",
            "logged out",
            "succe",
            "accepted",
            "established",
        ]) {
            r.set(F::Outcome, "success");
        }
    }
}
