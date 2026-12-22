//! Review of 0.13.0: logs, JSON and Sigma, kept from coming back.
use crate::convert::{Conversion, Converted};
use crate::tab::Tab;
use forhunt_core::sigma::{LoadOptions, load_str};
use std::path::{Path, PathBuf};

const DENY: &str = "Mar 02 2026 10:15:31 fw: %ASA-4-106023: Deny tcp src outside:203.0.113.99/40000 dst inside:192.0.2.20/3389 by access-group \"outside_in\" [0x0, 0x0]";
const LOGIN: &str = r#"{"CreationTime":"2026-03-02T10:15:30","Operation":"UserLoggedIn","RecordType":15,"Workload":"AzureActiveDirectory","ClientIP":"203.0.113.9","UserId":"bob@example.com"}"#;

fn wait(c: &Conversion) -> Result<Vec<Converted>, String> {
    let t = std::time::Instant::now();
    loop {
        if let Some(r) = c.poll() {
            return r;
        }
        assert!(t.elapsed().as_secs() < 60);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
fn lines(p: &Path) -> usize {
    std::fs::read_to_string(p).unwrap().lines().count() - 1
}
fn wait_index(t: &Tab) {
    let s = std::time::Instant::now();
    while t.table.column_index().is_none() {
        assert!(s.elapsed().as_secs() < 30);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn overlapping_folders_are_read_once() {
    let d = tempfile::tempdir().unwrap();
    let case = d.path().join("case");
    std::fs::create_dir_all(case.join("fw")).unwrap();
    std::fs::write(case.join("fw/asa.log"), format!("{DENY}\n")).unwrap();
    std::fs::write(case.join("fw/ual.json"), format!("{LOGIN}\n{LOGIN}\n")).unwrap();
    let done = wait(&Conversion::start(
        vec![case.clone(), case.join("fw")],
        d.path(),
    ))
    .unwrap();
    let n: Vec<_> = done
        .iter()
        .map(|c| (format!("{:?}", c.reader), lines(&c.csv)))
        .collect();
    assert_eq!(n.iter().map(|x| x.1).sum::<usize>(), 3);
}
#[test]
fn the_same_file_twice() {
    let d = tempfile::tempdir().unwrap();
    let l = d.path().join("asa.log");
    std::fs::write(&l, format!("{DENY}\n")).unwrap();
    let done = wait(&Conversion::netlog(vec![l.clone(), l], d.path())).unwrap();
    assert_eq!(lines(&done[0].csv), 1);
}
#[test]
fn netlog_csv_opens_as_written() {
    let d = tempfile::tempdir().unwrap();
    for (n, tail) in [
        ("semi", ";".repeat(40)),
        ("tab", "\t".repeat(40)),
        ("pipe", "|".repeat(40)),
        ("nul", "\0a".repeat(40)),
        ("quote", "\"".repeat(7)),
        ("cr", "a\rb".into()),
        ("uni", "\u{2028}é".into()),
    ] {
        for count in [1usize, 50] {
            let l = d.path().join(format!("{n}{count}.log"));
            std::fs::write(
                &l,
                format!("{DENY}\n").to_string()
                    + &format!("Mar  2 10:15:32 h app: x{tail}\n").repeat(count),
            )
            .unwrap();
            let done = wait(&Conversion::netlog(vec![l], d.path())).unwrap();
            let t = Tab::open(&done[0].csv, d.path(), None)
                .unwrap_or_else(|e| panic!("{n} {count}: {e}"));
            let s0 = std::time::Instant::now();
            while !t.table.column_index().is_some() && s0.elapsed().as_secs() < 20 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let head = std::fs::read_to_string(&done[0].csv)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .split(',')
                .count();
            assert_eq!(
                (
                    t.table.columns.len(),
                    t.table.row_count(),
                    &*t.table.columns[0]
                ),
                (head, 1 + count as u64, "TimeCreated"),
                "{n} {count}"
            );
        }
    }
}
#[test]
fn nul_padded_log_is_recognised() {
    let d = tempfile::tempdir().unwrap();
    let l = d.path().join("u_ex.log");
    let mut b = b"#Software: Microsoft Internet Information Services 10.0\r\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n2026-03-02 09:15:30 192.0.2.20 GET /a - 443 - 203.0.113.99 curl/8 - 200 0 0 15\r\n".to_vec();
    b.resize(65536, 0);
    std::fs::write(&l, b).unwrap();
    assert!(crate::netlog::is_log(&l));
}

fn detect(csv: &str, rule: &str) -> Vec<String> {
    let d = tempfile::tempdir().unwrap();
    let f: PathBuf = d.path().join("e.csv");
    std::fs::write(&f, csv).unwrap();
    let mut t = Tab::open(&f, d.path(), None).unwrap();
    wait_index(&t);
    let s = std::time::Instant::now();
    while !t.ready() && s.elapsed().as_secs() < 20 {
        t.poll("UTC");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let (set, rep) = load_str(rule, &LoadOptions::default());
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    crate::sigma::start(&mut t, std::sync::Arc::new(set), 1);
    while t.sigma.result.is_none() {
        crate::sigma::poll(&mut t);
        assert!(s.elapsed().as_secs() < 40, "no result");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let r = t.sigma.result.clone().unwrap();
    r.all.iter().map(|x| x.to_string()).collect()
}
const RULE: &str = "title: t\nid: 1\nlevel: high\nlogsource: {product: windows, service: security}\ndetection:\n  s: {EventID: 4624}\n  condition: s\n";

#[test]
fn event_ids_written_two_ways() {
    let mut csv = String::from("TimeCreated,Channel,EventId,Payload\n");
    for i in 0..40 {
        let e = ["4624", "04624", "4625"][i % 3];
        csv += &format!("2026-03-02 10:15:{i:02},Security,{e},\"{{\"\"a\"\":{i}}}\"\n");
    }
    assert_eq!(detect(&csv, RULE).len(), 27);
}

fn hit(field: &str, value: &str, det: &str) -> Result<bool, String> {
    let rule = format!("title: t\nid: 1\nlevel: high\ndetection:\n{det}");
    let (set, rep) = load_str(&rule, &LoadOptions::default());
    if set.is_empty() {
        return Err(format!("{:?} {:?}", rep.errors, rep.skipped));
    }
    let cols = crate::sigma::Cols::detect(&["Channel".to_string(), "EventId".into(), field.into()]);
    let cell = |c: usize| Some(["Security", "4688", value][c].to_string());
    let ev = crate::sigma::row_event(&cols, &cell);
    let mut out = Vec::new();
    set.matcher().matches(&ev, &mut out);
    let gated = !out.is_empty();
    set.matcher().matches_ungated(&ev, &mut out);
    if gated != !out.is_empty() {
        return Err("gate differs".into());
    }
    Ok(gated)
}
/// Semantics of the Sigma specification.
#[test]
fn sigma_semantics() {
    let one = |f: &str, v: &str, m: &str, x: &str| {
        hit(f, v, &format!("  s:\n    {f}{m}: {x}\n  condition: s\n"))
    };
    let cases: Vec<(&str, Result<bool, String>, Option<bool>)> = vec![
        ("escaped star", one("C", "a*b", "", r"'a\*b'"), Some(true)),
        (
            "escaped star no wild",
            one("C", "axb", "", r"'a\*b'"),
            Some(false),
        ),
        (
            "double backslash star",
            one("C", r"C:\Windows\x", "", r"'C:\\Windows\\*'"),
            Some(true),
        ),
        (
            "single backslashes",
            one("C", r"C:\Windows\x.exe", "|endswith", r"'\x.exe'"),
            Some(true),
        ),
        (
            "unc",
            one("C", r"\\srv\s", "|startswith", r"'\\\\srv'"),
            Some(true),
        ),
        ("question", one("C", "abc", "", "'a?c'"), Some(true)),
        (
            "contains all",
            one("C", "x foo y BAR", "|contains|all", "[foo, bar]"),
            Some(true),
        ),
        (
            "contains all miss",
            one("C", "x foo", "|contains|all", "[foo, bar]"),
            Some(false),
        ),
        ("cased", one("C", "Foo", "|cased", "foo"), Some(false)),
        ("re", one("C", "Foo", "|re", "'fo+'"), Some(false)),
        ("re i", one("C", "Foo", "|re|i", "'fo+'"), Some(true)),
        ("re partial", one("C", "xfoox", "|re", "'fo+'"), Some(true)),
        (
            "re dot newline",
            one("C", "a\nb", "|re", "'a.b'"),
            Some(false),
        ),
        (
            "re dot newline s",
            one("C", "a\nb", "|re|s", "'a.b'"),
            Some(true),
        ),
        ("re lookahead", one("C", "ab", "|re", "'a(?!c)'"), None),
        (
            "cidr",
            one("C", "192.0.2.77", "|cidr", "192.0.2.0/24"),
            Some(true),
        ),
        (
            "cidr6",
            one("C", "2001:db8::1", "|cidr", "'2001:db8::/32'"),
            Some(true),
        ),
        (
            "cidr no",
            one("C", "192.0.3.77", "|cidr", "192.0.2.0/24"),
            Some(false),
        ),
        ("gt", one("C", "10", "|gt", "9"), Some(true)),
        ("lte", one("C", "10", "|lte", "9"), Some(false)),
        (
            "windash",
            one("C", "cmd /enc x", "|contains|windash", "' -enc '"),
            Some(true),
        ),
        (
            "windash all",
            one("C", "cmd /a –b", "|windash|contains|all", "[' -a', ' -b']"),
            Some(true),
        ),
        (
            "b64offset",
            one("C", "eGh0dHA6Ly8=", "|base64offset|contains", "'http://'"),
            Some(true),
        ),
        (
            "wide b64",
            one("C", "aAB0AHQAcAA=", "|wide|base64offset|contains", "'http'"),
            Some(true),
        ),
        ("null empty", one("C", "", "", "null"), None),
        ("empty string", one("C", "", "", "''"), Some(true)),
        (
            "null missing",
            hit("C", "x", "  s:\n    D: null\n  condition: s\n"),
            Some(true),
        ),
        (
            "exists false",
            hit("C", "x", "  s:\n    D|exists: false\n  condition: s\n"),
            Some(true),
        ),
        (
            "exists true",
            hit("C", "x", "  s:\n    C|exists: true\n  condition: s\n"),
            Some(true),
        ),
        (
            "not missing",
            hit(
                "C",
                "x",
                "  s:\n    C: x\n  f:\n    D: y\n  condition: s and not f\n",
            ),
            Some(true),
        ),
        (
            "1 of",
            hit(
                "C",
                "x",
                "  sel_a:\n    C: y\n  sel_b:\n    C: x\n  condition: 1 of sel_*\n",
            ),
            Some(true),
        ),
        (
            "all of",
            hit(
                "C",
                "x",
                "  sel_a:\n    C: y\n  sel_b:\n    C: x\n  condition: all of sel_*\n",
            ),
            Some(false),
        ),
        (
            "not 1 of",
            hit(
                "C",
                "x",
                "  s:\n    C: x\n  fil_a:\n    C: y\n  condition: s and not 1 of fil_*\n",
            ),
            Some(true),
        ),
        (
            "1 of them underscore",
            hit(
                "C",
                "x",
                "  _h:\n    C: x\n  s:\n    C: y\n  condition: 1 of them\n",
            ),
            Some(false),
        ),
        (
            "precedence",
            hit(
                "C",
                "x",
                "  a:\n    C: x\n  b:\n    C: y\n  c:\n    C: z\n  condition: a or b and c\n",
            ),
            Some(true),
        ),
        (
            "not precedence",
            hit(
                "C",
                "x",
                "  a:\n    C: y\n  b:\n    C: x\n  condition: not a and b\n",
            ),
            Some(true),
        ),
        (
            "upper ops",
            hit(
                "C",
                "x",
                "  a:\n    C: x\n  b:\n    C: y\n  condition: a AND NOT b\n",
            ),
            Some(true),
        ),
        (
            "keywords",
            hit(
                "C",
                "hello World",
                "  k:\n    - world\n    - zz\n  condition: k\n",
            ),
            Some(true),
        ),
        (
            "keywords all",
            hit(
                "C",
                "hello World",
                "  k:\n    '|all':\n      - world\n      - zz\n  condition: k\n",
            ),
            Some(false),
        ),
        (
            "list of maps",
            hit("C", "x", "  s:\n    - C: y\n    - C: x\n  condition: s\n"),
            Some(true),
        ),
        (
            "condition list",
            hit(
                "C",
                "x",
                "  s:\n    C: x\n  t:\n    C: y\n  condition:\n    - t\n    - s\n",
            ),
            Some(true),
        ),
        ("unknown modifier", one("C", "x", "|frob", "x"), None),
        ("neq", one("C", "x", "|neq", "y"), None),
        (
            "near agg",
            hit("C", "x", "  s:\n    C: x\n  condition: s | near s\n"),
            None,
        ),
        (
            "eid num str",
            hit("C", "x", "  s:\n    EventID: '4688'\n  condition: s\n"),
            Some(true),
        ),
        (
            "eid contains",
            hit(
                "C",
                "x",
                "  s:\n    EventID|startswith: '46'\n  condition: s\n",
            ),
            Some(true),
        ),
        (
            "field case",
            hit(
                "CommandLine",
                "x",
                "  s:\n    commandline: x\n  condition: s\n",
            ),
            None,
        ),
        (
            "startswith wildcard",
            one("C", "abcd", "|startswith", "'a*c'"),
            Some(true),
        ),
        (
            "fieldref",
            one("C", "Security", "|fieldref", "Channel"),
            None,
        ),
        ("accent", one("C", "É", "", "é"), None),
    ];
    let mut bad = Vec::new();
    for (n, got, want) in cases {
        if let Some(w) = want
            && got != Ok(w)
        {
            bad.push(n);
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// JSON log whose cells hold NULs, tabs, `;`.
#[test]
fn json_csv_opens_as_written() {
    let d = tempfile::tempdir().unwrap();
    let l = d.path().join("a.jsonl");
    let mut b = String::new();
    for i in 0..50 {
        b += &format!(
            "{{\"time\":\"2026-03-02T10:15:{i:02}Z\",\"m\":\"\\u0000a\\u0000b;;;;\\t\\t\\t\\n|||\",\"n\":{i}}}\n"
        );
    }
    std::fs::write(&l, b).unwrap();
    let done = wait(&Conversion::json(vec![l], false, d.path())).unwrap();
    let t = Tab::open(&done[0].csv, d.path(), Some(fhv_engine::Dialect::default())).unwrap();
    wait_index(&t);
    assert_eq!(
        (t.table.row_count(), &*t.table.columns[0]),
        (50, "TimeCreated")
    );
}

fn column(p: &Path, name: &str) -> Vec<String> {
    let t = Tab::open(p, p.parent().unwrap(), Some(fhv_engine::Dialect::default())).unwrap();
    wait_index(&t);
    let c = t.table.columns.iter().position(|n| n == name).unwrap();
    (0..t.table.row_count())
        .map(|r| t.table.row_fields(r).unwrap()[c].clone())
        .collect()
}

/// NULs left by a power cut, and lines that start with `#` but are not the
/// header of a W3C log.
#[test]
fn odd_lines_are_kept() {
    let d = tempfile::tempdir().unwrap();
    let l = d.path().join("fw.log");
    let text = format!("{DENY}\n\0\0\0{DENY}\n# rotated by hand\n#Version: 1.0\n{DENY}\n\0\0");
    std::fs::write(&l, text).unwrap();
    assert!(crate::netlog::is_log(&l));
    let done = &wait(&Conversion::netlog(vec![l], d.path())).unwrap()[0];
    let raw = column(&done.csv, "Raw");
    assert_eq!(raw, [DENY, DENY, "# rotated by hand", DENY]);
    assert_eq!(column(&done.csv, "SrcIp")[1], "203.0.113.99");
    assert!(done.warnings.iter().any(|w| w.contains("NUL")));
}

/// Another content with the size and the date of the first is read again.
#[test]
fn a_replaced_log_is_not_taken_from_the_cache() {
    let d = tempfile::tempdir().unwrap();
    let (l, j) = (d.path().join("fw.log"), d.path().join("a.jsonl"));
    std::fs::write(&l, format!("{DENY}\n")).unwrap();
    std::fs::write(&j, format!("{LOGIN}\n{LOGIN}\n")).unwrap();
    let read = || {
        let a = wait(&Conversion::netlog(vec![l.clone()], d.path())).unwrap();
        let b = wait(&Conversion::json(vec![j.clone()], true, d.path())).unwrap();
        [
            column(&a[0].csv, "SrcIp")[0].clone(),
            column(&b[0].csv, "SrcIp")[0].clone(),
        ]
    };
    assert_eq!(read(), ["203.0.113.99", "203.0.113.9"]);
    for p in [&l, &j] {
        let date = std::fs::metadata(p).unwrap().modified().unwrap();
        let text = std::fs::read_to_string(p).unwrap();
        std::fs::write(p, text.replace("203.0.113.9", "198.51.77.8")).unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.set_modified(date).unwrap();
    }
    assert_eq!(read(), ["198.51.77.89", "198.51.77.8"]);
}

/// The events before the cut are there, also from a folder.
#[test]
fn a_cut_json_file_keeps_its_records() {
    let d = tempfile::tempdir().unwrap();
    let case = d.path().join("case");
    std::fs::create_dir(&case).unwrap();
    let event = |n: u8| {
        format!(
            "{{\"eventVersion\":\"1.08\",\"eventTime\":\"2026-03-02T10:15:3{n}Z\",\
             \"eventSource\":\"iam.amazonaws.com\",\"eventName\":\"E{n}\",\"awsRegion\":\"x\"}}"
        )
    };
    let all: Vec<String> = (0..4).map(event).collect();
    let text = format!("{{\"Records\":[{}", all.join(","));
    std::fs::write(case.join("trail.json"), &text[..text.len() - 40]).unwrap();
    let done = wait(&Conversion::start(vec![case], d.path())).unwrap();
    assert_eq!(done[0].reader, crate::convert::Reader::Cloud);
    let actions = column(&done[0].csv, "Raw");
    assert_eq!(actions.len(), 4);
    assert_eq!(actions[..3], all[..3]);
    let notes = done[0].warnings.join("\n");
    assert!(notes.contains("stops before its end"), "{notes}");
}
