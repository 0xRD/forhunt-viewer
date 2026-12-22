use super::*;
use crate::convert::Conversion;

const LOGIN: &str = r#"{"CreationTime":"2026-03-02T10:15:30","Operation":"UserLoggedIn","RecordType":15,"Workload":"AzureActiveDirectory","ClientIP":"203.0.113.9","UserId":"bob@example.com"}"#;
const TRAIL: &str = r#"{"eventVersion":"1.08","eventTime":"2026-03-02T09:00:00Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"x","userIdentity":{"type":"Root"}}"#;

fn wait(c: &Conversion) -> Result<Vec<Converted>, String> {
    let t = std::time::Instant::now();
    loop {
        if let Some(r) = c.poll() {
            return r;
        }
        assert!(t.elapsed().as_secs() < 30, "conversion timed out");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn open(files: Vec<PathBuf>, cloud: bool, cache: &Path) -> Converted {
    wait(&Conversion::json(files, cloud, cache))
        .unwrap()
        .remove(0)
}

/// The rows as name to value.
fn rows(csv: &Path) -> Vec<HashMap<String, String>> {
    let s = std::fs::read_to_string(csv).unwrap();
    let mut l = s.lines();
    let names = fhv_netlog::text::csv(l.next().unwrap());
    l.map(|l| {
        let v = fhv_netlog::text::csv(l);
        assert_eq!(v.len(), names.len(), "{l}");
        let own = |c: &std::borrow::Cow<str>| c.to_string();
        names.iter().map(own).zip(v.iter().map(own)).collect()
    })
    .collect()
}

#[test]
fn every_record_is_a_row() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("ual.jsonl");
    std::fs::write(
        &log,
        format!("{LOGIN}\n\n{{\"cut\":\"\n{{\"time\":\"2026-03-02 11:00:00\",\"x\":1}}\n{LOGIN}\n"),
    )
    .unwrap();
    assert!(kind(&log).unwrap().cloud);
    let done = open(vec![log.clone()], true, d.path());
    assert_eq!((done.events, &*done.summary), (4, "Microsoft 365 (2)"));
    assert_eq!(done.warnings.len(), 4, "{:?}", done.warnings);
    let r = rows(&done.csv);
    assert_eq!(r[0]["TimeCreated"], "2026-03-02 10:15:30");
    assert_eq!((&*r[0]["Raw"], &*r[0]["Line"]), (LOGIN, "1"));
    assert_eq!((&*r[1]["Raw"], &*r[1]["Line"]), ("{\"cut\":\"", "3"));
    assert_eq!(
        (&*r[2]["Product"], &*r[2]["TimeNote"]),
        ("", "no time zone")
    );
    assert_eq!(r[2]["Fields"], r#"{"time":"2026-03-02 11:00:00","x":1}"#);
    assert_eq!(r[3]["Line"], "5");
    // Again: from the cache, with the same notes.
    let again = open(vec![log], true, d.path());
    assert!(again.cached);
    assert_eq!(
        (again.warnings, again.summary),
        (done.warnings, done.summary)
    );
}

#[test]
fn an_audit_export_with_cut_cells() {
    let d = tempfile::tempdir().unwrap();
    let csv = d.path().join("export.csv");
    let cell = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    std::fs::write(
        &csv,
        format!(
            "\u{feff}CreationDate,UserIds,Operations,AuditData\r\n2026-03-02T10:15:30Z,bob,UserLoggedIn,{}\r\n2026-03-02T10:16:00Z,eve,Send,{}\r\n2026-03-02T10:17:00Z,dan,Send,\r\n",
            cell(LOGIN),
            cell(&LOGIN[..60]),
        ),
    )
    .unwrap();
    assert!(kind(&csv).unwrap().cloud);
    let done = open(vec![csv], true, d.path());
    let r = rows(&done.csv);
    assert_eq!(r.len(), 3);
    assert_eq!((&*r[0]["User"], &*r[0]["Raw"]), ("bob@example.com", LOGIN));
    // What the other columns say.
    assert_eq!((&*r[1]["User"], &*r[1]["Action"]), ("eve", "Send"));
    assert_eq!(r[1]["TimeCreated"], "2026-03-02 10:16:00");
    assert!(r[2]["Raw"].starts_with("2026-03-02T10:17:00Z,dan"));
}

#[test]
fn zipped_and_utf_16() {
    let d = tempfile::tempdir().unwrap();
    let gz = d.path().join("trail.json.gz");
    let mut z = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    write!(z, "{{\"Records\":[{TRAIL},{TRAIL}]}}").unwrap();
    std::fs::write(&gz, z.finish().unwrap()).unwrap();
    // PowerShell 5: ConvertTo-Json > file.
    let wide = d.path().join("ual.json");
    let mut b = vec![0xFF, 0xFE];
    for u in format!("[\r\n  {LOGIN}\r\n]\r\n").encode_utf16() {
        b.extend(u.to_le_bytes());
    }
    std::fs::write(&wide, b).unwrap();
    assert!(kind(&gz).unwrap().cloud && kind(&wide).unwrap().cloud);
    let done = open(vec![gz, wide], true, d.path());
    assert_eq!(done.summary, "AWS CloudTrail (2), Microsoft 365 (1)");
    assert!(done.warnings.is_empty(), "{:?}", done.warnings);
}

#[test]
fn any_json_has_its_own_columns() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("eve.json");
    std::fs::write(
        &log,
        "{\"timestamp\":\"2026-03-02T10:15:30+0100\",\"dns\":{\"rrname\":\"example.com\"},\"File\":\"a, \\\"b\\\"\"}\n{\"timestamp\":\"2026-03-02T10:15:31+0100\"}\n",
    )
    .unwrap();
    let k = kind(&log).unwrap();
    assert!(!k.cloud && k.log);
    let done = open(vec![log.clone()], false, d.path());
    assert_eq!(
        done.summary,
        "JSON Lines, 3 fields, time from \"timestamp\""
    );
    let r = rows(&done.csv);
    assert_eq!(r[0]["TimeCreated"], "2026-03-02 09:15:30");
    assert_eq!(r[0]["dns.rrname"], "example.com");
    // Its name is one of ours.
    assert_eq!(r[0]["File (log)"], "a, \"b\"");
    assert_eq!(r[0]["File"], log.display().to_string());
}

/// Records across the edges of the blocks, one of them longer than a block.
#[test]
fn blocks_keep_records_whole_and_in_order() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("big.json");
    let long = "x".repeat(BLOCK + 10);
    let n = 40_000;
    let mut s = String::from("[\n");
    for i in 0..n {
        let pad = if i == n / 2 { &long } else { "}{" };
        s.push_str(&format!(
            "{{\"i\":{i},\"p\":\"{pad}\",\"q\":\"{TRAILING}\"}},\n"
        ));
    }
    s.push_str("{\"i\":-1}]");
    std::fs::write(&log, s).unwrap();
    let done = open(vec![log], false, d.path());
    assert_eq!(done.events, n + 1);
    let text = std::fs::read_to_string(&done.csv).unwrap();
    for (i, l) in text.lines().skip(1).enumerate().step_by(997) {
        let v = fhv_netlog::text::csv(l);
        assert_eq!(v[1], i.to_string());
        assert_eq!(v[v.len() - 2], (i + 2).to_string());
    }
}
const TRAILING: &str = "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789";

#[test]
fn folders_open_their_json_logs_too() {
    let d = tempfile::tempdir().unwrap();
    let case = d.path().join("case");
    std::fs::create_dir_all(case.join("aws")).unwrap();
    std::fs::write(
        case.join("aws/a.json"),
        format!("{{\"Records\":[{TRAIL}]}}"),
    )
    .unwrap();
    std::fs::write(case.join("ual.jsonl"), format!("{LOGIN}\n")).unwrap();
    std::fs::write(case.join("package.json"), "{\"name\":\"x\"}\n").unwrap();
    let c = Conversion::start(vec![case.clone()], d.path());
    let done = wait(&c).unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!((done[0].reader, done[0].events), (Reader::Cloud, 2));
    let line = "{\"ts\":1772446530.5,\"uid\":\"C1\"}\n";
    std::fs::write(case.join("conn.log"), line.repeat(2)).unwrap();
    let done = wait(&Conversion::start(vec![case], d.path())).unwrap();
    let readers: Vec<_> = done.iter().map(|c| c.reader).collect();
    assert_eq!(readers, [Reader::Cloud, Reader::Json]);
}
