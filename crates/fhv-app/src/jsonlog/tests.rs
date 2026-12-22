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

struct Read {
    rows: Vec<HashMap<String, String>>,
    warnings: Vec<String>,
    columns: Vec<String>,
}

impl Read {
    /// Some row has this text.
    fn has(&self, s: &str) -> bool {
        self.rows.iter().any(|r| r.values().any(|v| v.contains(s)))
    }

    fn warns(&self, s: &str) -> bool {
        self.warnings.iter().any(|w| w.contains(s))
    }
}

/// Opens a file by its content, as the interface does.
fn read(name: &str, text: impl AsRef<[u8]>) -> Read {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    std::fs::write(&p, text).unwrap();
    let cloud = kind(&p).expect("not taken as JSON").cloud;
    let done = open(vec![p], cloud, d.path());
    let mut opts = fhv_engine::table::OpenOptions::new(d.path().join("index"));
    opts.dialect = Some(fhv_engine::Dialect::default());
    let t = fhv_engine::table::Table::open(&done.csv, opts).unwrap();
    t.build().unwrap();
    let row = |i| {
        let cells = t.row_fields(i).unwrap();
        assert_eq!(cells.len(), t.columns.len());
        t.columns.iter().cloned().zip(cells).collect()
    };
    Read {
        rows: (0..t.row_count()).map(row).collect(),
        warnings: done.warnings,
        columns: t.columns.clone(),
    }
}

/// `{"timestamp":..., <more>}` at second `s`.
fn at_second(s: u32, more: &str) -> String {
    format!("{{\"timestamp\":\"2026-03-02T10:15:{s:02}Z\",{more}}}\n")
}

/// A list `records` in an event, or beside one, never hides the rest.
#[test]
fn what_is_beside_a_list_is_kept_or_named() {
    let events =
        at_second(1, r#""user":"alice","records":[{"id":1}]"#) + &at_second(2, r#""user":"eve""#);
    let r = read("a.jsonl", events);
    assert_eq!(r.rows.len(), 2);
    assert!(r.has("alice") && r.has("eve"));
    let r = read(
        "a.json",
        r#"{"Records":[{"a":1}],"errors":[{"why":"x"}],"n":{"m":1}}"#,
    );
    assert_eq!(r.rows.len(), 1);
    assert!(r.warns("not shown: errors, n"), "{:?}", r.warnings);
    // Nothing beside it, nothing to say.
    let r = read("a.json", "{\"value\":[{\"a\":1},{\"a\":2}]}\n");
    assert!(!r.warns("not shown"), "{:?}", r.warnings);
    // What follows the list, or a second document.
    for (text, n) in [
        ("[{\"a\":1}]\n{\"a\":\"eve\"}\n", 2),
        ("[{\"a\":1}]\nand eve\n", 3),
        ("[{\"a\":1}]\n[{\"a\":\"eve\"}]\n", 2),
        (
            "{\"Records\":[{\"a\":1}]}\n{\"records\":[{\"a\":\"eve\"}]}\n",
            2,
        ),
        (
            "{\"Records\":[{\"a\":1}]}\n{\"b\":\"eve\",\"c\":2}\n{\"Records\":[{\"a\":3}]}\n",
            3,
        ),
        ("{\"Records\":[{\"a\":1}]}\n{\"b\":\"eve\",\"c", 2),
    ] {
        let r = read("a.json", text);
        assert_eq!(r.rows.len(), n, "{text}");
        assert!(r.has("eve"), "{text}");
    }
}

/// The first event may be longer than what tells the layout.
#[test]
fn a_long_first_event_with_a_list() {
    let items = vec!["{\"timestamp\":\"2026-03-02T10:15:01Z\",\"k\":1}"; 9000].join(",");
    for list in ["data", "records"] {
        let first = at_second(1, &format!("\"{list}\":[{items}]"));
        assert!(first.len() > HEADS[0]);
        let r = read("a.jsonl", first + &at_second(2, "\"user\":\"eve\""));
        assert_eq!(r.rows.len(), 2, "{list}");
        assert!(r.has("eve"));
    }
    let r = read("a.json", format!("{{\"records\":[{items}]}}\n"));
    assert_eq!(r.rows.len(), 9000);
}

#[test]
fn a_text_log_that_starts_with_a_bracket() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a.log");
    for text in [
        "[{main}] INFO started\nsecond line\n",
        "[{\"main\"}] INFO started\nsecond line\n",
    ] {
        std::fs::write(&p, text).unwrap();
        assert_eq!(kind(&p), None, "{text}");
    }
    // Hostile: lists inside each other without end.
    std::fs::write(&p, "{\"hits\":".repeat(100_000)).unwrap();
    assert_eq!(kind(&p), None);
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// A quote inside a cell opens nothing.
#[test]
fn an_audit_export_with_stray_quotes() {
    let row = |user: &str, note: &str| {
        let r = LOGIN.replace("bob", user);
        format!("2026-03-02T10:15:30Z,{},{note}\r\n", quoted(&r))
    };
    let head = "CreationDate,AuditData,Note\r\n";
    let text = format!(
        "{head}{}{}{}",
        row("a", "5\" disk"),
        row("eve", ""),
        row("c", "\"x\"y\"")
    );
    let r = read("a.csv", &text);
    assert_eq!(r.rows.len(), 3);
    assert_eq!(r.rows[1]["User"], "eve@example.com");
    // Columns the record does not repeat.
    assert_eq!(
        r.rows[0]["Fields"],
        r#"{"(other columns)":{"Note":"5\" disk"}}"#
    );
    assert_eq!(r.rows[1]["Fields"], "");
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // One that never closes, and a separator too many: said.
    let r = read(
        "a.csv",
        format!("{text}{}", row("d", "\"open") + &row("e", "z")),
    );
    assert!(r.has("e@example.com") && r.warns("more cells than the header"));
    let r = read("a.csv", format!("{text}{}", row("d", "\"open")));
    assert!(r.has("d@example.com") && r.warns("stops before its end"));
    let r = read("a.csv", format!("{head}{}", row("a", "b,c")));
    assert!(r.has("\"column 4\":\"c\"") && r.warns("more cells than the header"));
}

/// The rows that can be read tell the order of the day and the month.
#[test]
fn an_audit_export_with_dates_of_its_country() {
    let row = |date: &str, record: &str| format!("\"{date}\",eve,Send,{}\r\n", quoted(record));
    let head = "CreationDate,UserIds,Operations,AuditData\r\n";
    let cut = &LOGIN[..60];
    let time = |good: &str, bad: &str| {
        let r = read(
            "a.csv",
            format!("{head}{}{}", row(good, LOGIN), row(bad, cut)),
        );
        assert_eq!(r.rows[1]["User"], "eve");
        // As written, whatever is made of it.
        assert!(r.rows[1]["Fields"].contains(bad));
        r.rows[1]["TimeCreated"].clone()
    };
    assert_eq!(
        time("3/2/2026 10:15:30 AM", "3/4/2026 1:02:03 PM"),
        "2026-03-04 13:02:03"
    );
    assert_eq!(
        time("02/03/2026 10:15:30", "04/03/2026 13:02:03"),
        "2026-03-04 13:02:03"
    );
    // Local time, not that of the record: not known.
    assert_eq!(time("3/2/2026 11:15:30 AM", "3/4/2026 1:02:03 PM"), "");
}

#[test]
fn names_that_look_like_something_else() {
    let r = read(
        "a.jsonl",
        at_second(1, "\"1\":\"x\"") + &at_second(2, "\"1\":\"y\""),
    );
    assert_eq!(r.columns[..3], ["TimeCreated", "timestamp", "1"]);
    assert_eq!(r.rows.len(), 2);
    let r = read(
        "a.jsonl",
        at_second(1, "\"Fields\":\"x\",\"Fields (log)\":\"y\""),
    );
    let mut names = r.columns.clone();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), r.columns.len(), "{:?}", r.columns);
    assert!(r.has("x") && r.has("y"));
}

#[test]
fn a_time_from_another_field_is_said() {
    let old = "\"created\":\"2020-01-01T00:00:00Z\"";
    let all = at_second(1, old) + &at_second(2, old) + &format!("{{\"timestamp\":\"\",{old}}}\n");
    let r = read("a.jsonl", all);
    assert_eq!(r.rows[0]["TimeCreated"], "2026-03-02 10:15:01");
    assert_eq!(r.rows[0]["TimeNote"], "");
    assert_eq!(r.rows[2]["TimeCreated"], "2020-01-01 00:00:00");
    assert_eq!(r.rows[2]["TimeNote"], "time from \"created\"");
    assert!(r.warns("1 of 3 records have their time from another field"));
}

#[test]
fn raw_of_a_damaged_record_is_as_written() {
    let r = read(
        "a.json",
        "[{\"a\":1},\n{\"cmd\": rm -rf /tmp x,\n \"b\": 1}]",
    );
    assert_eq!(r.rows[1]["Raw"], "{\"cmd\": rm -rf /tmp x,\n \"b\": 1}");
    // One bad byte does not spoil the other characters.
    let r = read(
        "a.jsonl",
        b"{\"user\":\"Ren\xc3\xa9\",\"x\":\"\xe9t\xe9\"}\n",
    );
    assert_eq!((&*r.rows[0]["user"], &*r.rows[0]["x"]), ("René", "été"));
}
