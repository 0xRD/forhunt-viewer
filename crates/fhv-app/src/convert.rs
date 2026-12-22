//! Opening forhunt evidence (EVTX, `$MFT`, `$UsnJrnl:$J`, prefetch, registry
//! hives, mailboxes, or a folder of them): forhunt's own libraries write the events to a CSV in the cache,
//! byte-identical to `forhunt parse -F csv`, and the CSV opens as a normal
//! tab (D-033). Nothing is written next to the evidence.

use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Instant;

use forhunt_core::artifact::ParseOptions;
use serde::{Deserialize, Serialize};

/// forhunt version linked in (part of the cache key: a new parser rewrites).
pub const FORHUNT_VERSION: &str = "0.8.1";

/// True if `path` is something forhunt parses rather than a CSV: a
/// directory, or a file an artifact recognises by content or name.
pub fn is_evidence(path: &Path) -> bool {
    if path.is_dir() {
        return true;
    }
    let mut head = [0u8; 8192];
    let n = match std::fs::File::open(path) {
        Ok(mut f) => f.read(&mut head).unwrap_or(0),
        Err(_) => return false,
    };
    let head = &head[..n];
    // A name alone is not enough: a CSV may be called SYSTEM or usnjrnl.
    // Sparse `$J` extracts have no signature, but they are binary.
    forhunt_core::artifact::registry()
        .iter()
        .any(|a| a.sniff(head) || (a.matches_name(path) && head.contains(&0)))
}

/// Who read the files of a conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reader {
    /// Windows evidence.
    Forhunt,
    /// Firewall, VPN, web server and proxy logs (`netlog.rs`).
    Netlog,
    /// Microsoft 365, Entra ID, CloudTrail (`jsonlog.rs`).
    Cloud,
    /// Any other JSON.
    Json,
}

pub struct Converted {
    pub reader: Reader,
    pub csv: PathBuf,
    pub events: u64,
    /// What was found, for logs: the products, or the fields.
    pub summary: String,
    pub warnings: Vec<String>,
    pub cached: bool,
}

/// One background conversion.
pub struct Conversion {
    pub label: String,
    pub reader: Reader,
    /// The evidence, for `forhunt show <id> -p <evidence>`.
    pub evidence: String,
    /// The files and folders being parsed.
    pub inputs: Vec<PathBuf>,
    pub done: Arc<AtomicU64>,
    pub total: Arc<AtomicU64>,
    pub cancel: Arc<AtomicBool>,
    pub started: Instant,
    /// A session waiting for the CSV, which was no longer in the cache.
    pub session: Option<Box<crate::session::Session>>,
    rx: Receiver<Result<Vec<Converted>, String>>,
}

impl Conversion {
    /// Starts converting `inputs` (files and folders, opened together as
    /// one timeline) into a CSV under `cache/forhunt/`. Firewall and web
    /// logs inside the folders become a second one.
    pub fn start(inputs: Vec<PathBuf>, cache: &Path) -> Conversion {
        Conversion::spawn(Reader::Forhunt, inputs, cache)
    }

    /// Starts converting firewall, VPN, web and proxy logs into one CSV under
    /// `cache/netlog/`.
    pub fn netlog(inputs: Vec<PathBuf>, cache: &Path) -> Conversion {
        Conversion::spawn(Reader::Netlog, inputs, cache)
    }

    /// Starts converting logs in JSON into one CSV under `cache/jsonlog/`:
    /// `cloud` with the common columns, else one column per field.
    pub fn json(inputs: Vec<PathBuf>, cloud: bool, cache: &Path) -> Conversion {
        let reader = if cloud { Reader::Cloud } else { Reader::Json };
        Conversion::spawn(reader, inputs, cache)
    }

    pub fn spawn(reader: Reader, inputs: Vec<PathBuf>, cache: &Path) -> Conversion {
        let inputs = once(inputs);
        let label = label(&inputs);
        let evidence = evidence_arg(&inputs);
        let done = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let cache = cache.to_path_buf();
        let kept = inputs.clone();
        let job = {
            let (done, total, cancel) = (done.clone(), total.clone(), cancel.clone());
            let label = label.clone();
            move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let job = (&*done, &*total, &*cancel);
                    match reader {
                        Reader::Forhunt => run_evidence(&inputs, &cache, &label, job),
                        Reader::Netlog => run_netlog(&inputs, &cache, &label, job).map(|c| vec![c]),
                        Reader::Cloud | Reader::Json => {
                            let cloud = reader == Reader::Cloud;
                            run_json(&inputs, cloud, &cache, &label, job).map(|c| vec![c])
                        }
                    }
                }));
                let _ = tx.send(match r {
                    Ok(r) => r,
                    Err(_) => Err("internal error while parsing (panic)".into()),
                });
            }
        };
        // If the thread cannot start, the sender is dropped and `poll`
        // reports it.
        let _ = std::thread::Builder::new()
            .name("fhv-forhunt".into())
            .spawn(job);
        Conversion {
            label,
            reader,
            evidence,
            inputs: kept,
            done,
            total,
            cancel,
            started: Instant::now(),
            session: None,
            rx,
        }
    }

    /// The result once finished (never an empty list).
    pub fn poll(&self) -> Option<Result<Vec<Converted>, String>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("the parser stopped unexpectedly".into())),
        }
    }

    /// Progress in 0..=1 (`None` while the inputs are being opened).
    pub fn fraction(&self) -> Option<f32> {
        let t = self.total.load(Ordering::Relaxed);
        (t > 0).then(|| (self.done.load(Ordering::Relaxed) as f64 / t as f64).min(1.0) as f32)
    }
}

/// The inputs without those given twice, or inside a folder also given:
/// their events would be there twice.
fn once(inputs: Vec<PathBuf>) -> Vec<PathBuf> {
    let real: Vec<PathBuf> = inputs
        .iter()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let again = |i: usize| {
        let p = &real[i];
        real[..i].contains(p) || real.iter().any(|d| d != p && p.starts_with(d))
    };
    let keep: Vec<bool> = (0..inputs.len()).map(|i| !again(i)).collect();
    let mut keep = keep.into_iter();
    inputs
        .into_iter()
        .filter(|_| keep.next().unwrap_or(true))
        .collect()
}

/// Progress so far, its end, and whether to stop.
pub type Job<'a> = (&'a AtomicU64, &'a AtomicU64, &'a AtomicBool);

fn run_netlog(
    inputs: &[PathBuf],
    cache: &Path,
    label: &str,
    (done, total, cancel): Job,
) -> Result<Converted, String> {
    crate::netlog::run(inputs, &cache.join("netlog"), label, done, total, cancel)
}

fn run_json(
    inputs: &[PathBuf],
    cloud: bool,
    cache: &Path,
    label: &str,
    job: Job,
) -> Result<Converted, String> {
    crate::jsonlog::run(inputs, cloud, &cache.join("jsonlog"), label, job)
}

/// forhunt's evidence, then the firewall, web, cloud and JSON logs of the
/// folders. A folder holding only one of them is no error.
fn run_evidence(
    inputs: &[PathBuf],
    cache: &Path,
    label: &str,
    job: Job,
) -> Result<Vec<Converted>, String> {
    let (cloud, json) = crate::jsonlog::find(inputs, job.2);
    let mut logs = crate::netlog::find(inputs, job.2);
    logs.retain(|p| !cloud.contains(p) && !json.contains(p));
    let first = run(inputs, &cache.join("forhunt"), label, job.0, job.1, job.2);
    if (logs.is_empty() && cloud.is_empty() && json.is_empty()) || job.2.load(Ordering::Relaxed) {
        return first.map(|c| vec![c]);
    }
    // What one reader could not read must not hide what the others did.
    let mut all = vec![first];
    if !logs.is_empty() {
        all.push(run_netlog(&logs, cache, label, job));
    }
    for (files, is_cloud) in [(cloud, true), (json, false)] {
        if !files.is_empty() {
            all.push(run_json(&files, is_cloud, cache, label, job));
        }
    }
    let (mut out, mut failed) = (Vec::new(), Vec::new());
    for r in all {
        match r {
            Ok(c) => out.push(c),
            Err(e) if e == "cancelled" => return Err(e),
            Err(e) if e == NOTHING => {}
            Err(e) => failed.push(e),
        }
    }
    match out.first_mut() {
        Some(c) => c.warnings.extend(failed),
        None => return Err(failed.join("\n")),
    }
    Ok(out)
}

const NOTHING: &str =
    "no event log, NTFS, prefetch, registry, mail file, firewall, web or cloud log found";

/// A file of this conversion alone, inside `dir`: the same evidence may be
/// converting twice at once (dropped again while the first parse runs).
pub fn partial(dir: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        ".partial-{}-{}.csv",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn run(
    inputs: &[PathBuf],
    dir: &Path,
    label: &str,
    done: &AtomicU64,
    total: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<Converted, String> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let pool = forhunt_core::engine::build_pool(0, cores).map_err(|e| e.to_string())?;
    let args: Vec<String> = inputs.iter().map(|p| p.display().to_string()).collect();
    let o = forhunt_core::input::open_all(&args, &ParseOptions::default(), &pool)
        .map_err(|e| format!("{e:#}"))?;
    if o.sources.is_empty() {
        // Folders holding nothing come back as "no input matched".
        let why = if o.warnings.iter().all(|w| w.starts_with("no input matched")) {
            NOTHING.to_string()
        } else {
            o.warnings.join("\n")
        };
        return Err(why);
    }
    // Same files (by forhunt's content key, path, size and modification
    // time), same forhunt: same CSV.
    let mut h = blake3::Hasher::new();
    h.update(FORHUNT_VERSION.as_bytes());
    for s in &o.sources {
        h.update(s.key().to_string().as_bytes());
        h.update(s.path().as_os_str().as_encoded_bytes());
        h.update(&[0]);
        let (len, mtime) = std::fs::metadata(s.path()).map_or((0, 0), |m| {
            let t = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            (m.len(), t)
        });
        h.update(&len.to_le_bytes());
        h.update(&mtime.to_le_bytes());
        // Its host name comes from a SYSTEM hive that may not be an input.
        let host = forhunt_core::registry::computer_for(s.path());
        h.update(host.unwrap_or_default().as_bytes());
        h.update(&[0]);
    }
    let key = h.finalize().to_hex();
    let out_dir = dir.join(&key.as_str()[..16]);
    let csv = out_dir.join(format!("{}.csv", file_safe(label)));
    // What only the parse learns, kept for the next time the CSV is reused.
    let notes = out_dir.join("warnings.txt");
    if csv.is_file() {
        let mut warnings = o.warnings;
        let kept = std::fs::read_to_string(&notes).unwrap_or_default();
        warnings.extend(kept.lines().map(String::from));
        return Ok(Converted {
            reader: Reader::Forhunt,
            csv,
            events: 0,
            summary: String::new(),
            warnings,
            cached: true,
        });
    }
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    total.store(o.bytes.max(1), Ordering::Relaxed);
    let tmp = partial(&out_dir);
    let f = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut w = BufWriter::with_capacity(1 << 20, f);
    let map = forhunt_core::normalize::FieldMap::default_map();
    let writer = forhunt_output::Writer::new(forhunt_output::Format::Csv, Default::default(), map);
    let r =
        forhunt_output::export::write_all(&o.sources, &pool, &writer, &mut w, cancel, &mut |d| {
            done.store(d, Ordering::Relaxed)
        });
    drop(w);
    let stats = match r {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_dir(&out_dir);
            return Err(if e.kind() == std::io::ErrorKind::Interrupted {
                "cancelled".into()
            } else {
                e.to_string()
            });
        }
    };
    if csv.is_file() {
        // Another conversion of the same inputs finished first: its CSV is
        // the same bytes and may already be open; keep it.
        let _ = std::fs::remove_file(&tmp);
    } else {
        std::fs::rename(&tmp, &csv).map_err(|e| format!("{}: {e}", csv.display()))?;
    }
    let mut warnings = o.warnings;
    if stats.bad_units > 0 || stats.bad_records > 0 {
        let damage = format!(
            "{} damaged chunks, {} damaged records skipped",
            stats.bad_units, stats.bad_records
        );
        let _ = std::fs::write(&notes, &damage);
        warnings.push(damage);
    }
    Ok(Converted {
        reader: Reader::Forhunt,
        csv,
        events: stats.events,
        summary: String::new(),
        warnings,
        cached: false,
    })
}

/// Tab name: the file or folder name, or "<parent> (N files)".
fn label(inputs: &[PathBuf]) -> String {
    let name = |p: &Path| {
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string())
    };
    match inputs {
        [one] => name(one),
        many => {
            let parent = common_parent(many)
                .map(|p| name(&p))
                .unwrap_or_else(|| "evidence".into());
            let dirs = many.iter().filter(|p| p.is_dir()).count();
            let what = match dirs {
                0 => "files",
                d if d == many.len() => "folders",
                _ => "items",
            };
            format!("{parent} ({} {what})", many.len())
        }
    }
}

/// The path to pass to `forhunt show -p`: the input, or the folder that
/// holds them all.
fn evidence_arg(inputs: &[PathBuf]) -> String {
    match inputs {
        [one] => one.display().to_string(),
        many => common_parent(many)
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
    }
}

fn common_parent(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut base = paths.first()?.parent()?.to_path_buf();
    for p in &paths[1..] {
        while !p.starts_with(&base) {
            if !base.pop() {
                return None;
            }
        }
    }
    Some(base)
}

pub fn file_safe(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c => c,
        })
        .collect();
    let out = out.trim_matches(['.', ' ']).to_string();
    if out.is_empty() { "events".into() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forhunt_version_matches_the_lock_file() {
        // Part of the cache key: it must follow the linked forhunt release.
        let lock = include_str!("../../../Cargo.lock");
        let i = lock.find("name = \"forhunt-core\"").unwrap();
        let ver = lock[i..].lines().nth(1).unwrap();
        assert_eq!(ver, format!("version = \"{FORHUNT_VERSION}\""));
    }

    #[test]
    fn labels_and_evidence() {
        let a = PathBuf::from("/case/AD01/Security.evtx");
        let b = PathBuf::from("/case/PC01/System.evtx");
        assert_eq!(label(std::slice::from_ref(&a)), "Security.evtx");
        assert_eq!(label(&[a.clone(), b.clone()]), "case (2 files)");
        let d = tempfile::tempdir().unwrap();
        let (h1, h2) = (d.path().join("AD01"), d.path().join("PC01"));
        std::fs::create_dir_all(&h1).unwrap();
        std::fs::create_dir_all(&h2).unwrap();
        assert!(label(&[h1, h2]).ends_with(" (2 folders)"));
        assert_eq!(evidence_arg(&[a, b]), "/case");
        assert_eq!(file_safe("a/b:c"), "a_b_c");
    }

    /// Synthetic log from forhunt's evtx-gen (forensic-hunter fixtures).
    const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/PowerShell.evtx");

    /// A log with one chunk damaged.
    fn d_corrupt() -> PathBuf {
        let mut b = std::fs::read(FIXTURE).unwrap();
        let chunk = 4096 + 65536 * (b.len().saturating_sub(4096) / 65536 / 2);
        b[chunk..chunk + 4096].fill(0xAB);
        let p = std::env::temp_dir().join(format!("fhv-corrupt-{}.evtx", std::process::id()));
        std::fs::write(&p, b).unwrap();
        p
    }

    fn wait(c: &Conversion) -> Result<Converted, String> {
        let t = Instant::now();
        loop {
            if let Some(r) = c.poll() {
                return r.map(|mut v| v.remove(0));
            }
            assert!(t.elapsed().as_secs() < 30, "conversion timed out");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn prefetch_opens_as_a_timeline() {
        let pf: PathBuf =
            concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/CMD.EXE-0BD30981.pf").into();
        assert!(is_evidence(&pf));
        let cache = tempfile::tempdir().unwrap();
        let done = wait(&Conversion::start(vec![pf], cache.path())).unwrap();
        // One row per stored run time.
        assert_eq!(done.events, 3);
        let csv = std::fs::read_to_string(&done.csv).unwrap();
        assert!(csv.contains("Program executed"));
        assert!(csv.contains("WINDOWS\\SYSTEM32\\CMD.EXE"));
    }

    #[test]
    fn a_csv_named_like_evidence_stays_a_csv() {
        let d = tempfile::tempdir().unwrap();
        for name in ["SYSTEM", "SAM", "usnjrnl.csv", "USNJRNL-J.txt"] {
            let p = d.path().join(name);
            std::fs::write(&p, "Time,Name\n1,a\n").unwrap();
            assert!(!is_evidence(&p), "{name}");
        }
        let sparse = d.path().join("$J");
        std::fs::write(&sparse, [0u8; 4096]).unwrap();
        assert!(is_evidence(&sparse));
    }

    #[test]
    fn damage_is_still_reported_on_a_cache_hit() {
        let log = d_corrupt();
        let cache = tempfile::tempdir().unwrap();
        let first = wait(&Conversion::start(vec![log.clone()], cache.path())).unwrap();
        assert!(first.warnings.iter().any(|w| w.contains("damaged")));
        let again = wait(&Conversion::start(vec![log], cache.path())).unwrap();
        assert!(again.cached);
        assert_eq!(first.warnings, again.warnings);
    }

    #[test]
    fn a_folder_without_evidence_says_so() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), "x").unwrap();
        let cache = tempfile::tempdir().unwrap();
        let c = Conversion::start(vec![d.path().into()], cache.path());
        let err = wait(&c).err().unwrap();
        assert!(err.contains("no event log"), "{err}");
    }

    #[test]
    fn mailbox_opens_as_a_timeline() {
        let pst: PathBuf = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/archive.pst").into();
        assert!(is_evidence(&pst));
        let cache = tempfile::tempdir().unwrap();
        let done = wait(&Conversion::start(vec![pst], cache.path())).unwrap();
        assert_eq!(done.events, 5);
        let csv = std::fs::read_to_string(&done.csv).unwrap();
        assert!(csv.contains("Mail message"));
        assert!(csv.contains("MemberCard.tiff.exe"));
    }

    #[test]
    fn registry_hive_opens_as_a_timeline() {
        let hive: PathBuf = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/SAM").into();
        assert!(is_evidence(&hive));
        let cache = tempfile::tempdir().unwrap();
        let done = wait(&Conversion::start(vec![hive], cache.path())).unwrap();
        assert_eq!(done.events, 1);
        let csv = std::fs::read_to_string(&done.csv).unwrap();
        assert!(csv.contains("Registry"));
        assert!(csv.contains("jdoe"));
    }

    #[test]
    fn converts_then_reuses_the_cache() {
        let cache = tempfile::tempdir().unwrap();
        let c = Conversion::start(vec![FIXTURE.into()], cache.path());
        assert_eq!(c.label, "PowerShell.evtx");
        let done = wait(&c).unwrap();
        assert!(!done.cached);
        assert!(done.events > 0);
        let csv = std::fs::read_to_string(&done.csv).unwrap();
        assert!(csv.starts_with("RecordNumber,EventRecordId,TimeCreated,"));
        assert!(csv.lines().next().unwrap().ends_with(",ForhuntId"));
        assert!(done.csv.starts_with(cache.path().join("forhunt")));
        assert_eq!(c.fraction(), Some(1.0));
        // Same input again: the CSV is reused, not rewritten.
        let again = wait(&Conversion::start(vec![FIXTURE.into()], cache.path())).unwrap();
        assert!(again.cached);
        assert_eq!(again.csv, done.csv);
    }

    /// The same evidence opened twice at once (dropped again, Open recent
    /// while the first parse runs): every conversion succeeds with the
    /// complete CSV. They used to share one `.partial.csv`: the later ones
    /// truncated the file the first had just published, then failed to
    /// rename it.
    #[test]
    fn concurrent_conversions_of_the_same_input() {
        let cache = tempfile::tempdir().unwrap();
        let want = {
            let solo = tempfile::tempdir().unwrap();
            let d = wait(&Conversion::start(vec![FIXTURE.into()], solo.path())).unwrap();
            std::fs::read(d.csv).unwrap()
        };
        for _ in 0..5 {
            let _ = std::fs::remove_dir_all(cache.path().join("forhunt"));
            let cs: Vec<Conversion> = (0..4)
                .map(|_| Conversion::start(vec![FIXTURE.into()], cache.path()))
                .collect();
            for c in &cs {
                let d = wait(c).unwrap();
                assert_eq!(std::fs::read(&d.csv).unwrap(), want);
            }
        }
        // No temporary file left behind.
        let dir = std::fs::read_dir(cache.path().join("forhunt"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["PowerShell.evtx.csv"]);
    }

    /// The conversion cache key includes each file's size and modification
    /// time, not only forhunt's sampled content key: an evidence file
    /// replaced in place (same sampled head and tail) is parsed again.
    #[test]
    fn conversion_cache_follows_size_and_mtime() {
        let d = tempfile::tempdir().unwrap();
        let evtx = d.path().join("PowerShell.evtx");
        std::fs::copy(FIXTURE, &evtx).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let first = wait(&Conversion::start(vec![evtx.clone()], cache.path())).unwrap();
        assert!(!first.cached);
        assert!(
            wait(&Conversion::start(vec![evtx.clone()], cache.path()))
                .unwrap()
                .cached
        );
        let f = std::fs::File::options().write(true).open(&evtx).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600))
            .unwrap();
        drop(f);
        let again = wait(&Conversion::start(vec![evtx], cache.path())).unwrap();
        assert!(!again.cached, "same content key, new mtime: parsed again");
        assert_ne!(again.csv, first.csv);
    }

    #[test]
    fn reports_nothing_to_parse() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("notes.txt"), "x").unwrap();
        let cache = tempfile::tempdir().unwrap();
        let r = wait(&Conversion::start(vec![d.path().into()], cache.path()));
        assert!(r.is_err());
    }

    #[test]
    fn detects_evidence() {
        let d = tempfile::tempdir().unwrap();
        let csv = d.path().join("t.csv");
        std::fs::write(&csv, "a,b\n1,2\n").unwrap();
        let evtx = d.path().join("x.evtx");
        std::fs::write(&evtx, b"ElfFile\0rest").unwrap();
        assert!(!is_evidence(&csv));
        assert!(is_evidence(&evtx));
        assert!(is_evidence(d.path()));
    }
}
