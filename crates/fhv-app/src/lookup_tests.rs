//! Lookups against a mock server on 127.0.0.1: no test reaches the real
//! services, nor the credential store of the OS.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::secrets::{Keys, MemoryStore, Secret};

pub const KEY: &str = "test-key-0123456789abcdef";

#[derive(Clone, Debug)]
pub struct Request {
    pub line: String,
    pub head: String,
}

type Reply = dyn Fn(&str, usize) -> String + Send + Sync;

/// A server that answers `reply(path, n)`, n counting requests from 0. An
/// empty reply is never sent: the client times out.
pub struct Mock {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Request>>>,
}

impl Mock {
    pub fn new(reply: impl Fn(&str, usize) -> String + Send + Sync + 'static) -> Mock {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Request>>> = Default::default();
        let (s, reply) = (seen.clone(), Arc::new(reply) as Arc<Reply>);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let (s, reply) = (s.clone(), reply.clone());
                std::thread::spawn(move || serve(c, &s, &*reply));
            }
        });
        Mock { port, seen }
    }

    pub fn lines(&self) -> Vec<String> {
        let v = self.seen.lock().unwrap();
        v.iter().map(|r| r.line.clone()).collect()
    }
}

fn serve(mut c: std::net::TcpStream, seen: &Mutex<Vec<Request>>, reply: &Reply) {
    let (mut buf, mut b) = (Vec::new(), [0u8; 1024]);
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut b) {
            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
            _ => return,
        }
    }
    let head = String::from_utf8(buf).unwrap();
    let line = head.lines().next().unwrap().to_string();
    let n = {
        let mut s = seen.lock().unwrap();
        s.push(Request {
            line: line.clone(),
            head,
        });
        s.len() - 1
    };
    let r = reply(line.split(' ').nth(1).unwrap(), n);
    if r.is_empty() {
        std::thread::sleep(Duration::from_secs(2));
    }
    let _ = c.write_all(r.as_bytes());
}

pub fn http(status: u16, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    )
}

pub fn abuse(ip: &str, score: u32) -> String {
    http(
        200,
        "",
        &format!(
            r#"{{"data":{{"ipAddress":"{ip}","isPublic":true,"ipVersion":4,"isWhitelisted":null,
            "abuseConfidenceScore":{score},"countryCode":"NL","usageType":"Data Center","isp":"Example\u202e BV",
            "domain":"example.com","hostnames":[],"isTor":true,"totalReports":{},"numDistinctUsers":3,
            "lastReportedAt":"2026-12-01T00:00:00+00:00"}}}}"#,
            score * 2
        ),
    )
}

pub fn vt(kind: &str, id: &str, malicious: u32, extra: &str) -> String {
    http(
        200,
        "",
        &format!(
            r#"{{"data":{{"type":"{kind}","id":"{id}","links":{{}},"attributes":{{{extra}
            "last_analysis_stats":{{"malicious":{malicious},"suspicious":1,"harmless":60,"undetected":9,"timeout":0}},
            "last_analysis_date":1760000000}}}}}}"#
        ),
    )
}

fn vt_error(status: u16, code: &str) -> String {
    let body = format!(r#"{{"error":{{"code":"{code}","message":"x"}}}}"#);
    http(status, "", &body)
}

pub fn keys() -> Keys {
    let store = Arc::new(MemoryStore::default());
    for s in Service::ALL {
        use crate::secrets::KeyStore;
        store.set(s, &Secret::new(KEY).unwrap()).unwrap();
    }
    Keys::with(store, [true; 2])
}

/// The address asked about in an AbuseIPDB request path.
pub fn asked_ip(path: &str) -> String {
    let v = path.split("ipAddress=").nth(1).unwrap();
    v.split('&').next().unwrap().replace("%3A", ":")
}

fn run(m: &Mock, s: Service, items: &[(Kind, &str)]) -> Lookups {
    let q = items
        .iter()
        .map(|(k, v)| Query::new(s, *k, v).unwrap())
        .collect();
    let mut l = Lookups {
        net: Net::mock(m.port),
        ..Lookups::default()
    };
    l.start(s, q, keys().source(), 4);
    finish(&mut l);
    l
}

fn finish(l: &mut Lookups) {
    let t0 = Instant::now();
    while l.poll() {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn last(l: &Lookups, s: Service) -> Summary {
    l.last[s as usize].clone().unwrap()
}

const IP: Kind = Kind::Ipv4;
use Service::{AbuseIpdb, VirusTotal};

#[test]
fn abuseipdb_answers_are_read() {
    let m = Mock::new(|p, _| abuse(&asked_ip(p), 87));
    let l = run(
        &m,
        AbuseIpdb,
        &[(IP, "8.8.8.8"), (Kind::Ipv6, "2606:4700::1111")],
    );
    for v in ["8.8.8.8", "2606:4700::1111"] {
        let Outcome::Abuse(a) = &l.get(AbuseIpdb, v).unwrap().outcome else {
            panic!("{v}: {:?}", l.get(AbuseIpdb, v))
        };
        assert_eq!((a.score, a.reports, a.users, a.tor), (87, 174, 3, true));
        // The mark that reorders text is gone.
        assert_eq!(a.isp, "Example BV");
    }
    assert_eq!(last(&l, AbuseIpdb).text, "2 checked");
    let seen = m.seen.lock().unwrap();
    let r = &seen[0];
    assert_eq!(
        r.line,
        "GET /api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90 HTTP/1.1"
    );
    let head = r.head.to_lowercase();
    assert!(head.contains(&format!("key: {KEY}")));
    assert!(head.contains(concat!(
        "user-agent: forhunt-viewer/",
        env!("CARGO_PKG_VERSION"),
        "\r\n"
    )));
    assert!(!r.line.contains(KEY));
}

#[test]
fn virustotal_reads_reports_and_submits_nothing() {
    const MD5: &str = "44d88612fea8a8f36de82e1278abb02f";
    let m = Mock::new(|p, _| {
        let id = p.rsplit('/').next().unwrap().to_string();
        if p.contains("/files/") {
            vt(
                "file",
                "aa",
                61,
                &format!(r#""md5":"{MD5}","meaningful_name":"eicar.com","#),
            )
        } else if p.contains("/domains/") {
            vt("domain", &id, 0, "")
        } else if p.contains("/urls/") {
            vt("url", "bb", 3, "")
        } else {
            vt_error(404, "NotFoundError")
        }
    });
    let url = "http://evil.com/a?b=c";
    let l = run(
        &m,
        VirusTotal,
        &[
            (Kind::Md5, MD5),
            (Kind::Domain, "evil.com"),
            (Kind::Url, url),
            (IP, "8.8.8.8"),
        ],
    );
    let get = |v: &str| l.get(VirusTotal, v).unwrap().outcome.clone();
    let Outcome::Vt(f) = get(MD5) else { panic!() };
    assert_eq!((f.malicious, f.suspicious, f.engines), (61, 1, 131));
    assert_eq!((f.name.as_str(), f.date), ("eicar.com", Some(1760000000)));
    assert!(matches!(get("evil.com"), Outcome::Vt(v) if v.malicious == 0));
    assert!(matches!(get(url), Outcome::Vt(v) if v.malicious == 3));
    assert_eq!(get("8.8.8.8"), Outcome::NotFound);
    let lines = m.lines();
    assert!(
        lines.iter().all(|l| l.starts_with("GET /api/v3/")),
        "{lines:?}"
    );
    // base64url("http://evil.com/a?b=c"), no padding.
    assert_eq!(
        lines[2],
        "GET /api/v3/urls/aHR0cDovL2V2aWwuY29tL2E_Yj1j HTTP/1.1"
    );
}

#[test]
fn a_refused_key_stops_at_the_first_answer() {
    for code in [401, 403] {
        let m =
            Mock::new(move |_, _| http(code, "", r#"{"errors":[{"detail":"no","status":401}]}"#));
        let l = run(
            &m,
            AbuseIpdb,
            &[(IP, "8.8.8.8"), (IP, "8.8.4.4"), (IP, "1.1.1.1")],
        );
        assert_eq!(m.lines().len(), 1);
        let s = last(&l, AbuseIpdb);
        assert!(s.short);
        assert_eq!(s.text, "AbuseIPDB refused the key: 3 of 3 not checked");
        assert!(!s.text.contains(KEY));
    }
}

#[test]
fn a_short_retry_after_is_waited_for() {
    let m = Mock::new(|p, n| match n {
        1 => http(429, "Retry-After: 1\r\n", "{}"),
        _ => abuse(&asked_ip(p), 1),
    });
    let t0 = Instant::now();
    let l = run(&m, AbuseIpdb, &[(IP, "8.8.8.8"), (IP, "8.8.4.4")]);
    assert!(t0.elapsed() >= Duration::from_secs(1));
    assert_eq!(m.lines().len(), 3);
    assert_eq!(last(&l, AbuseIpdb).text, "2 checked");
}

#[test]
fn a_used_up_quota_stops_and_says_how_many_are_left() {
    // AbuseIPDB: hours to wait.
    let m = Mock::new(|p, n| match n {
        0 => abuse(&asked_ip(p), 1),
        _ => http(429, "Retry-After: 29241\r\n", "{}"),
    });
    let ips = [(IP, "8.8.8.8"), (IP, "8.8.4.4"), (IP, "1.1.1.1")];
    let l = run(&m, AbuseIpdb, &ips);
    assert_eq!(m.lines().len(), 2);
    assert_eq!(
        last(&l, AbuseIpdb).text,
        "The AbuseIPDB quota of this key is used up (free again in about 8 h 07 min): \
         2 of 3 not checked"
    );
    // VirusTotal gives no time: a minute later, still refused.
    let m = Mock::new(|_, _| vt_error(429, "QuotaExceededError"));
    let l = run(&m, VirusTotal, &ips);
    assert_eq!(m.lines().len(), 2);
    assert!(last(&l, VirusTotal).text.ends_with("3 of 3 not checked"));
    // Refused once: the rate per minute.
    let m = Mock::new(|p, n| match n {
        0 => vt_error(429, "QuotaExceededError"),
        _ => vt("ip_address", p.rsplit('/').next().unwrap(), 0, ""),
    });
    let l = run(&m, VirusTotal, &ips);
    assert_eq!(last(&l, VirusTotal).text, "3 checked");
}

#[test]
fn malformed_and_wrong_answers_are_not_results() {
    let answers = [
        "not json".to_string(),
        "{}".into(),
        r#"{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":"high","totalReports":1}}"#.into(),
        r#"{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":101,"totalReports":1}}"#.into(),
        r#"{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":-1,"totalReports":1}}"#.into(),
        // The answer for another address.
        r#"{"data":{"ipAddress":"9.9.9.9","abuseConfidenceScore":1,"totalReports":1}}"#.into(),
        "[".repeat(200_000),
    ];
    for a in answers {
        let m = Mock::new(move |_, _| http(200, "", &a));
        let l = run(&m, AbuseIpdb, &[(IP, "8.8.8.8")]);
        assert_eq!(
            l.get(AbuseIpdb, "8.8.8.8").unwrap().outcome,
            Outcome::Failed("the answer cannot be read".into())
        );
        // A failure is asked again by the next check.
        assert!(!l.known(AbuseIpdb, "8.8.8.8"));
    }
    let m = Mock::new(|_, _| vt("domain", "other.com", 0, ""));
    let l = run(&m, VirusTotal, &[(Kind::Domain, "evil.com")]);
    assert!(matches!(
        l.get(VirusTotal, "evil.com").unwrap().outcome,
        Outcome::Failed(_)
    ));
    // A 404 page that is not VirusTotal's is not "not found".
    let m = Mock::new(|_, _| http(404, "", "<html>"));
    let l = run(&m, VirusTotal, &[(Kind::Domain, "evil.com")]);
    assert!(matches!(
        l.get(VirusTotal, "evil.com").unwrap().outcome,
        Outcome::Failed(_)
    ));
}

#[test]
fn timeouts_are_retried_then_the_check_stops() {
    let m = Mock::new(|_, _| String::new());
    let items = [
        (IP, "8.8.8.8"),
        (IP, "8.8.4.4"),
        (IP, "1.1.1.1"),
        (IP, "1.0.0.1"),
    ];
    let l = run(&m, AbuseIpdb, &items);
    // Three tries each, and no more after three addresses.
    assert_eq!(m.lines().len(), 9);
    assert_eq!(
        last(&l, AbuseIpdb).text,
        "AbuseIPDB does not answer (no answer in time): 2 of 4 not checked"
    );
}

#[test]
fn redirects_are_not_followed() {
    let other = Mock::new(|_, _| http(200, "", "{}"));
    let to = format!("Location: http://127.0.0.1:{}/x\r\n", other.port);
    let m = Mock::new(move |_, _| http(302, &to, ""));
    let l = run(&m, VirusTotal, &[(IP, "8.8.8.8")]);
    assert!(other.lines().is_empty());
    assert!(last(&l, VirusTotal).text.contains("redirect"));
}

#[test]
fn stop_ends_the_requests() {
    let m = Mock::new(|p, _| abuse(&asked_ip(p), 1));
    let q = (1..=200)
        .map(|i| Query::new(AbuseIpdb, IP, &format!("8.8.8.{i}")).unwrap())
        .collect();
    let mut l = Lookups {
        net: Net {
            pace: [Duration::from_millis(20); 2],
            ..Net::mock(m.port)
        },
        ..Lookups::default()
    };
    l.start(AbuseIpdb, q, keys().source(), 4);
    while l.runs[0].as_ref().is_some_and(|r| r.done < 3) {
        l.poll();
        std::thread::sleep(Duration::from_millis(2));
    }
    l.stop(AbuseIpdb);
    assert!(last(&l, AbuseIpdb).text.starts_with("Stopped: "));
    std::thread::sleep(Duration::from_millis(150));
    let n = m.lines().len();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(m.lines().len(), n);
    assert!(n < 20, "{n}");
}

#[test]
fn what_must_not_leave_is_refused() {
    for (k, v) in [
        (IP, "10.0.0.1"),
        (IP, "127.0.0.1"),
        (IP, "169.254.1.1"),
        (IP, "100.64.0.1"),
        (IP, "224.0.0.1"),
        (Kind::Ipv6, "fe80::1"),
        (Kind::Ipv6, "fd00::1"),
        (Kind::Ipv6, "::ffff:10.0.0.1"),
        (Kind::Domain, "dc01"),
        (Kind::Domain, "dc01.corp"),
        (Kind::Domain, "files.contoso.local"),
        (Kind::Url, "http://intranet/x"),
        (Kind::Url, "https://10.1.2.3/x"),
        (Kind::Url, "http://user:pw@evil.com/"),
        (Kind::Email, "a@evil.com"),
    ] {
        for s in Service::ALL {
            assert!(Query::new(s, k, v).is_err(), "{v}");
        }
    }
    assert!(Query::new(AbuseIpdb, Kind::Domain, "evil.com").is_err());
}

#[test]
fn times_are_said_in_words() {
    let s = |n| about(Duration::from_secs(n));
    assert_eq!(s(0), "about 1 s");
    assert_eq!(s(61), "about 2 min");
    assert_eq!(s(7500), "about 2 h 05 min");
    assert_eq!(vt_pace(4), Duration::from_secs(15));
}

fn settle(k: &mut Keys) {
    let t0 = Instant::now();
    while k.busy() {
        k.poll();
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn keys_live_in_the_store_or_in_this_session() {
    use crate::secrets::Status;
    let store = Arc::new(MemoryStore::default());
    let mut k = Keys::with(store.clone(), [false; 2]);
    assert!(!k.has(VirusTotal));
    k.save(VirusTotal, Secret::new(&format!(" {KEY}\n")).unwrap());
    settle(&mut k);
    assert_eq!(k.status, [Status::None, Status::Saved]);
    let got = k.source().get(VirusTotal).unwrap().unwrap();
    assert_eq!(got.expose(), KEY);
    assert!(!format!("{got:?}").contains(KEY));
    // Another run of the app reads it from the store.
    let mut k = Keys::with(store.clone(), [false, true]);
    assert!(k.source().get(VirusTotal).unwrap().is_some());
    k.remove(VirusTotal);
    settle(&mut k);
    assert_eq!(k.status[1], Status::None);
    assert!(k.source().get(VirusTotal).unwrap().is_none());
    // Removed in the OS meanwhile: known once asked.
    let mut k = Keys::with(store, [false, true]);
    assert!(k.source().get(VirusTotal).unwrap().is_none());
    assert!(k.poll());
    assert!(!k.has(VirusTotal));
    // No store: this session only, and why.
    let mut broken = MemoryStore::default();
    broken.broken = Some("no keyring here".into());
    let mut k = Keys::with(Arc::new(broken), [false; 2]);
    k.save(AbuseIpdb, Secret::new(KEY).unwrap());
    settle(&mut k);
    assert_eq!(k.status[0], Status::Session("no keyring here".into()));
    assert!(k.source().get(AbuseIpdb).unwrap().is_some());
    k.remove(AbuseIpdb);
    settle(&mut k);
    assert!(!k.has(AbuseIpdb));
    // What cannot be a header value is refused, without repeating it.
    for bad in ["", "a b", "a\r\nX: y", "é"] {
        assert!(Secret::new(bad).is_err());
    }
}
