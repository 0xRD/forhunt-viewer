//! Reputation lookups of indicators at AbuseIPDB and VirusTotal, started by
//! a click and never otherwise.
//!
//! Only reports are read (GET): nothing is uploaded or submitted for
//! analysis. What may leave is decided in one place, [`Query::new`], from
//! the value itself: no internal address or host name, no e-mail address.
//! Answers are untrusted: size-capped, read into fixed fields, checked
//! against what was asked, and shown as plain text.
//!
//! API references (read December 2026): docs.abuseipdb.com (check endpoint,
//! daily limits, `Retry-After`), docs.virustotal.com/reference (ip-info,
//! domain-info, file-info, url-info, url, errors, public-vs-premium-api).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fhv_engine::ioc::{self, Kind};
use serde::{Deserialize, Serialize};

use crate::secrets::Source;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    AbuseIpdb,
    VirusTotal,
}

impl Service {
    pub const ALL: [Service; 2] = [Service::AbuseIpdb, Service::VirusTotal];

    pub fn name(self) -> &'static str {
        match self {
            Service::AbuseIpdb => "AbuseIPDB",
            Service::VirusTotal => "VirusTotal",
        }
    }

    pub fn takes(self, kind: Kind) -> bool {
        match self {
            Service::AbuseIpdb => kind.is_ip(),
            Service::VirusTotal => kind != Kind::Email,
        }
    }
}

/// Checks per day of the free keys, as the documentation gives them.
pub const FREE_PER_DAY: [u64; 2] = [1000, 500];
/// Requests per minute of VirusTotal's free key.
pub const VT_FREE_PER_MINUTE: u32 = 4;
/// Reports of the last days AbuseIPDB counts.
const MAX_AGE_DAYS: &str = "90";
/// Largest answer read. Reports of common files are long.
const MAX_ANSWER: u64 = 16 << 20;

/// Settings of the lookups. The keys are not here: only whether the OS
/// store holds one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LookupSettings {
    pub key_saved: [bool; 2],
    /// "Send these to <service>" was accepted.
    pub agreed: [bool; 2],
    pub vt_per_minute: u32,
}

impl Default for LookupSettings {
    fn default() -> Self {
        LookupSettings {
            key_saved: [false; 2],
            agreed: [false; 2],
            vt_per_minute: VT_FREE_PER_MINUTE,
        }
    }
}

/// One question that may be sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Query {
    kind: Kind,
    value: Box<str>,
}

impl Query {
    /// The only way to make one: refuses what must not leave, and why.
    pub fn new(service: Service, kind: Kind, value: &str) -> Result<Query, &'static str> {
        ioc::sendable(kind, value)?;
        if !service.takes(kind) {
            return Err("AbuseIPDB knows IP addresses only");
        }
        Ok(Query {
            kind,
            value: value.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Abuse(Abuse),
    Vt(Vt),
    NotFound,
    Failed(String),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Abuse {
    /// Confidence of abuse, 0 to 100.
    pub score: u8,
    pub reports: u64,
    pub users: u64,
    pub country: String,
    pub isp: String,
    pub usage: String,
    pub last: String,
    pub tor: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Vt {
    pub malicious: u32,
    pub suspicious: u32,
    /// Engines that gave a verdict, "undetected" included.
    pub engines: u32,
    /// Unix time of the analysis.
    pub date: Option<i64>,
    pub name: String,
}

impl Outcome {
    /// How bad it is, for sorting (unknown and failed: -1).
    pub fn rank(&self) -> i32 {
        match self {
            Outcome::Abuse(a) => a.score as i32,
            Outcome::Vt(v) => (v.malicious.min(10_000) * 2 + v.suspicious.min(10_000)) as i32,
            Outcome::NotFound | Outcome::Failed(_) => -1,
        }
    }
}

/// An outcome and when it was received (Unix seconds).
#[derive(Clone, Debug)]
pub struct Checked {
    pub outcome: Outcome,
    pub at: i64,
}

/// Where and how fast. Only tests change it.
#[derive(Clone)]
pub(crate) struct Net {
    base: [String; 2],
    https_only: bool,
    timeout: Duration,
    /// Least time between two requests.
    pace: [Duration; 2],
    /// Wait after "too many requests" without a time.
    minute: Duration,
    retry: Duration,
}

impl Net {
    fn new() -> Net {
        let base = if cfg!(test) {
            // No test reaches the services, whatever it forgets.
            ["http://127.0.0.1:9".into(), "http://127.0.0.1:9".into()]
        } else {
            [
                "https://api.abuseipdb.com".into(),
                "https://www.virustotal.com".into(),
            ]
        };
        Net {
            base,
            https_only: !cfg!(test),
            timeout: Duration::from_secs(20),
            pace: [Duration::from_millis(100), Duration::from_secs(15)],
            minute: Duration::from_secs(61),
            retry: Duration::from_secs(3),
        }
    }

    #[cfg(test)]
    pub(crate) fn mock(port: u16) -> Net {
        let base = format!("http://127.0.0.1:{port}");
        Net {
            base: [base.clone(), base],
            https_only: false,
            timeout: Duration::from_millis(400),
            pace: [Duration::from_millis(1); 2],
            minute: Duration::from_millis(80),
            retry: Duration::from_millis(5),
        }
    }

    fn agent(&self) -> ureq::Agent {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        // The OS certificate store, as for the Sigma rules (D-105).
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(self.https_only)
            .http_status_as_error(false)
            // The key would go to wherever a redirect points.
            .max_redirects(0)
            .user_agent(concat!("forhunt-viewer/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(self.timeout))
            .timeout_global(Some(self.timeout))
            .build()
            .into()
    }
}

enum Event {
    Answer(Box<str>, Outcome),
    /// Paused until then, and why.
    Wait(Instant, &'static str),
    /// Over; the reason when it stopped before the end.
    End(Option<String>),
}

/// A running check.
pub struct Run {
    pub total: usize,
    pub done: usize,
    pub waiting: Option<(Instant, &'static str)>,
    queued: HashSet<Box<str>>,
    started: Instant,
    rx: Receiver<Event>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl Run {
    /// Time left at the speed so far.
    pub fn left(&self) -> Option<Duration> {
        (self.done >= 3).then(|| {
            let per = self.started.elapsed().as_secs_f64() / self.done as f64;
            Duration::from_secs_f64(per * (self.total - self.done) as f64)
        })
    }
}

/// How the last check of a service ended.
#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub text: String,
    /// It stopped before the end.
    pub short: bool,
}

/// Checks of both services, shared by every tab, and their answers for
/// this session.
pub struct Lookups {
    cache: [HashMap<Box<str>, Checked>; 2],
    pub runs: [Option<Run>; 2],
    pub last: [Option<Summary>; 2],
    /// Changes when a check ends (result columns are sorted again).
    pub generation: u64,
    pub(crate) net: Net,
    /// When each service may be asked next, whatever run asks.
    next: [Arc<Mutex<Instant>>; 2],
}

impl Default for Lookups {
    fn default() -> Self {
        Lookups {
            cache: Default::default(),
            runs: [None, None],
            last: [None, None],
            generation: 0,
            net: Net::new(),
            next: std::array::from_fn(|_| Arc::new(Mutex::new(Instant::now()))),
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Least time between two VirusTotal requests at `per_minute`.
pub fn vt_pace(per_minute: u32) -> Duration {
    Duration::from_secs(60) / per_minute.clamp(1, 10_000)
}

/// "about 1 h 25 min", "about 40 s".
pub fn about(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("about {} s", s.max(1)),
        60..=3599 => format!("about {} min", s.div_ceil(60)),
        _ => format!("about {} h {:02} min", s / 3600, s % 3600 / 60),
    }
}

impl Lookups {
    pub fn get(&self, s: Service, value: &str) -> Option<&Checked> {
        self.cache[s as usize].get(value)
    }

    pub fn queued(&self, s: Service, value: &str) -> bool {
        self.runs[s as usize]
            .as_ref()
            .is_some_and(|r| r.queued.contains(value))
    }

    /// Answered in this session (a failure is not an answer).
    pub fn known(&self, s: Service, value: &str) -> bool {
        self.get(s, value)
            .is_some_and(|c| !matches!(c.outcome, Outcome::Failed(_)))
    }

    /// Starts a check. One runs per service.
    pub fn start(&mut self, s: Service, items: Vec<Query>, keys: Source, per_minute: u32) {
        if items.is_empty() || self.runs[s as usize].is_some() {
            return;
        }
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut net = self.net.clone();
        if s == Service::VirusTotal && !cfg!(test) {
            net.pace[1] = vt_pace(per_minute);
        }
        let next = self.next[s as usize].clone();
        self.last[s as usize] = None;
        self.runs[s as usize] = Some(Run {
            total: items.len(),
            done: 0,
            waiting: None,
            queued: items.iter().map(|q| q.value.clone()).collect(),
            started: Instant::now(),
            rx,
            cancel: cancel.clone(),
        });
        let _ = std::thread::Builder::new()
            .name("fhv-lookup".into())
            .spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    work(s, &items, &keys, &net, &next, &cancel, &tx)
                }))
                .unwrap_or_else(|_| Some("internal error (panic)".into()));
                let _ = tx.send(Event::End(r));
            });
    }

    pub fn stop(&mut self, s: Service) {
        if let Some(r) = self.runs[s as usize].take() {
            self.end(s, r.done, r.total, Some("Stopped".into()));
        }
    }

    fn end(&mut self, s: Service, done: usize, total: usize, why: Option<String>) {
        let n = |n: usize| crate::app::fmt_n(n as u64);
        self.generation += 1;
        self.last[s as usize] = Some(match why {
            None => Summary {
                text: format!("{} checked", n(done)),
                short: false,
            },
            Some(w) => Summary {
                text: format!("{w}: {} of {} not checked", n(total - done), n(total)),
                short: true,
            },
        });
    }

    /// Collects answers; true while a check runs.
    pub fn poll(&mut self) -> bool {
        for s in Service::ALL {
            while let Some(r) = &mut self.runs[s as usize] {
                match r.rx.try_recv() {
                    Ok(Event::Answer(value, outcome)) => {
                        r.done += 1;
                        r.waiting = None;
                        r.queued.remove(&value);
                        self.cache[s as usize].insert(value, Checked { outcome, at: now() });
                    }
                    Ok(Event::Wait(until, why)) => r.waiting = Some((until, why)),
                    Ok(Event::End(why)) => {
                        let (done, total) = (r.done, r.total);
                        self.runs[s as usize] = None;
                        self.end(s, done, total, why);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        let (done, total) = (r.done, r.total);
                        self.runs[s as usize] = None;
                        self.end(s, done, total, Some("Stopped unexpectedly".into()));
                    }
                }
            }
        }
        self.runs.iter().any(Option::is_some)
    }
}

// ------------------------------------------------------------------ worker

/// Sleeps until `t`; false when cancelled.
fn sleep_until(t: Instant, cancel: &AtomicBool) -> bool {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let left = t.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// Runs the queue. Returns why it stopped before the end, if it did.
fn work(
    s: Service,
    items: &[Query],
    keys: &Source,
    net: &Net,
    pace: &Mutex<Instant>,
    cancel: &AtomicBool,
    tx: &Sender<Event>,
) -> Option<String> {
    let key = match keys.get(s) {
        Ok(Some(k)) => k,
        Ok(None) => return Some(format!("No {} key is saved (Settings)", s.name())),
        Err(e) => return Some(format!("The key cannot be read, {e}")),
    };
    let agent = net.agent();
    let set = |t: Instant| *pace.lock().unwrap_or_else(|e| e.into_inner()) = t;
    let mut next = *pace.lock().unwrap_or_else(|e| e.into_inner());
    let mut failures = 0;
    for q in items {
        let (mut limited, mut tries) = (false, 0);
        let outcome = loop {
            if !sleep_until(next, cancel) {
                return Some("Stopped".into());
            }
            next = Instant::now() + net.pace[s as usize];
            set(next);
            match ask(&agent, net, s, q, &key) {
                Answer::Is(o) => {
                    failures = 0;
                    break o;
                }
                Answer::Stop(why) => return Some(why),
                Answer::Limit(after) => {
                    // A short wait is the rate per minute; a long one, or a
                    // second refusal after a minute, is the day's quota.
                    let wait = after.unwrap_or(net.minute);
                    if limited
                        || wait > Duration::from_secs(120)
                        || s == Service::AbuseIpdb && after.is_none()
                    {
                        return Some(quota(s, after));
                    }
                    limited = true;
                    next = Instant::now() + wait;
                    set(next);
                    let _ = tx.send(Event::Wait(next, "too many requests"));
                }
                Answer::Again(why) => {
                    tries += 1;
                    if tries > 2 {
                        failures += 1;
                        if failures >= 3 {
                            return Some(format!("{} does not answer ({why})", s.name()));
                        }
                        break Outcome::Failed(why);
                    }
                    next = next.max(Instant::now() + net.retry * tries);
                }
            }
        };
        if cancel.load(Ordering::Relaxed)
            || tx.send(Event::Answer(q.value.clone(), outcome)).is_err()
        {
            return Some("Stopped".into());
        }
    }
    None
}

fn quota(s: Service, after: Option<Duration>) -> String {
    match (s, after) {
        (_, Some(d)) => format!(
            "The {} quota of this key is used up (free again in {})",
            s.name(),
            about(d)
        ),
        (Service::AbuseIpdb, None) => {
            "The AbuseIPDB quota of this key is used up (free again at 00:00 UTC)".into()
        }
        (Service::VirusTotal, None) => {
            "The VirusTotal quota of this key is used up (the daily one is free again at 00:00 UTC)"
                .into()
        }
    }
}

enum Answer {
    Is(Outcome),
    /// No use going on (key refused).
    Stop(String),
    /// Too many requests, and the wait asked for.
    Limit(Option<Duration>),
    /// A failure that may pass.
    Again(String),
}

/// RFC 4648 URL-safe base64 without padding: VirusTotal's id of a URL.
fn base64url(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let v = (c[0] as u32) << 16
            | (c.get(1).copied().unwrap_or(0) as u32) << 8
            | c.get(2).copied().unwrap_or(0) as u32;
        for i in 0..=c.len() {
            out.push(T[(v >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

fn ask(
    agent: &ureq::Agent,
    net: &Net,
    s: Service,
    q: &Query,
    key: &crate::secrets::Secret,
) -> Answer {
    let base = &net.base[s as usize];
    let req = match s {
        Service::AbuseIpdb => agent
            .get(format!("{base}/api/v2/check"))
            .query("ipAddress", &*q.value)
            .query("maxAgeInDays", MAX_AGE_DAYS)
            .header("Key", key.expose()),
        Service::VirusTotal => {
            let path = match q.kind {
                Kind::Ipv4 | Kind::Ipv6 => format!("ip_addresses/{}", q.value),
                Kind::Domain => format!("domains/{}", q.value),
                Kind::Url => format!("urls/{}", base64url(q.value.as_bytes())),
                _ => format!("files/{}", q.value),
            };
            agent
                .get(format!("{base}/api/v3/{path}"))
                .header("x-apikey", key.expose())
        }
    };
    let resp = match req.header("Accept", "application/json").call() {
        Ok(r) => r,
        Err(e) => return Answer::Again(net_error(&e)),
    };
    let status = resp.status().as_u16();
    let retry = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok()?.trim().parse().ok())
        .map(Duration::from_secs);
    let body = match resp
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER)
        .read_to_vec()
    {
        Ok(b) => b,
        Err(e) => return Answer::Again(net_error(&e)),
    };
    match status {
        200 => match s {
            Service::AbuseIpdb => read_abuse(&body, q),
            Service::VirusTotal => read_vt(&body, q),
        }
        .map_or_else(
            || Answer::Is(Outcome::Failed("the answer cannot be read".into())),
            Answer::Is,
        ),
        300..=399 => Answer::Stop(format!(
            "{} answered with a redirect, which is not followed",
            s.name()
        )),
        401 | 403 => Answer::Stop(format!("{} refused the key", s.name())),
        404 if vt_code(&body).as_deref() == Some("NotFoundError") => Answer::Is(Outcome::NotFound),
        429 => Answer::Limit(retry),
        500..=599 => Answer::Again(format!("server error {status}")),
        _ => Answer::Is(Outcome::Failed(format!("refused (HTTP {status})"))),
    }
}

/// A network failure in words, without the request.
fn net_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => "no answer in time".into(),
        ureq::Error::HostNotFound => "host not found: no network?".into(),
        ureq::Error::ConnectionFailed => "no connection".into(),
        ureq::Error::BodyExceedsLimit(_) => "the answer is too large".into(),
        ureq::Error::Io(e) => format!("network error: {}", e.kind()),
        ureq::Error::Tls(_) => "the secure connection failed".into(),
        _ => "network error".into(),
    }
}

/// Text of an answer, fit for one line: short, no control characters, no
/// marks that reorder the text around them.
fn clean(s: Option<String>) -> String {
    s.unwrap_or_default()
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(120)
        .collect()
}

fn read_abuse(body: &[u8], q: &Query) -> Option<Outcome> {
    #[derive(Deserialize)]
    struct Top {
        data: Data,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Data {
        ip_address: String,
        abuse_confidence_score: u8,
        total_reports: u64,
        #[serde(default)]
        num_distinct_users: u64,
        country_code: Option<String>,
        isp: Option<String>,
        usage_type: Option<String>,
        last_reported_at: Option<String>,
        is_tor: Option<bool>,
    }
    let d = serde_json::from_slice::<Top>(body).ok()?.data;
    let ip = |s: &str| s.parse::<std::net::IpAddr>().ok();
    if d.abuse_confidence_score > 100 || ip(&d.ip_address)? != ip(&q.value)? {
        return None;
    }
    Some(Outcome::Abuse(Abuse {
        score: d.abuse_confidence_score,
        reports: d.total_reports,
        users: d.num_distinct_users,
        country: clean(d.country_code),
        isp: clean(d.isp),
        usage: clean(d.usage_type),
        last: clean(d.last_reported_at),
        tor: d.is_tor.unwrap_or(false),
    }))
}

fn vt_code(body: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Top {
        error: Code,
    }
    #[derive(Deserialize)]
    struct Code {
        code: String,
    }
    Some(serde_json::from_slice::<Top>(body).ok()?.error.code)
}

fn read_vt(body: &[u8], q: &Query) -> Option<Outcome> {
    #[derive(Deserialize)]
    struct Top {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        #[serde(rename = "type")]
        kind: String,
        id: String,
        attributes: Attributes,
    }
    #[derive(Deserialize)]
    struct Attributes {
        #[serde(default)]
        last_analysis_stats: Stats,
        last_analysis_date: Option<i64>,
        meaningful_name: Option<String>,
        as_owner: Option<String>,
        md5: Option<String>,
        sha1: Option<String>,
        sha256: Option<String>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Stats {
        malicious: u32,
        suspicious: u32,
        harmless: u32,
        undetected: u32,
    }
    let d = serde_json::from_slice::<Top>(body).ok()?.data;
    let a = d.attributes;
    let is = |s: &Option<String>| {
        s.as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(&q.value))
    };
    // The report of something else is not an answer. (The id of a URL is a
    // hash of VirusTotal's own form of it: only the type is checked.)
    let same = match q.kind {
        Kind::Ipv4 | Kind::Ipv6 => {
            let ip = |s: &str| s.parse::<std::net::IpAddr>().ok();
            d.kind == "ip_address" && ip(&d.id).is_some() && ip(&d.id) == ip(&q.value)
        }
        Kind::Domain => d.kind == "domain" && d.id.eq_ignore_ascii_case(&q.value),
        Kind::Url => d.kind == "url",
        Kind::Md5 => d.kind == "file" && is(&a.md5),
        Kind::Sha1 => d.kind == "file" && is(&a.sha1),
        Kind::Sha256 => d.kind == "file" && (is(&a.sha256) || is(&Some(d.id))),
        Kind::Email => false,
    };
    let s = a.last_analysis_stats;
    let engines = [s.malicious, s.suspicious, s.harmless, s.undetected]
        .into_iter()
        .try_fold(0u32, u32::checked_add)?;
    same.then(|| {
        Outcome::Vt(Vt {
            malicious: s.malicious,
            suspicious: s.suspicious,
            engines,
            date: a
                .last_analysis_date
                .filter(|d| (0..=253_402_300_799).contains(d)),
            name: clean(a.meaningful_name.or(a.as_owner)),
        })
    })
}

#[cfg(test)]
#[path = "lookup_tests.rs"]
pub(crate) mod tests;
