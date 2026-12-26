//! Sigma detection in the UI (D-101..D-106): rules from a folder, run on a
//! forhunt-layout CSV, gutter levels, the panel filter and its chip, the
//! detail pane, and the CSV of any other layout.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::app::App;
use crate::settings::Settings;

const RULES: &[(&str, &str)] = &[
    (
        "enc.yml",
        "title: Encoded PowerShell\nid: t-enc\nlevel: high\nstatus: test\nauthor: Test Author\n\
         description: encoded command line\ntags: [attack.t1059.001]\n\
         detection:\n  sel:\n    Channel: Security\n    EventID: 4688\n    CommandLine|contains|windash: ' -enc'\n  condition: sel\n",
    ),
    (
        "logon.yml",
        "title: Network Logon\nid: t-logon\nlevel: low\nstatus: test\nauthor: Someone\n\
         detection:\n  sel:\n    Channel: Security\n    EventID: 4624\n    LogonType: 3\n  condition: sel\n",
    ),
    (
        "any.yml",
        "title: Image Anywhere\nid: t-img\nlevel: medium\nstatus: test\nauthor: Someone\n\
         detection:\n  sel:\n    Image|endswith: '\\evil.exe'\n  condition: sel\n",
    ),
];

fn rules_dir(dir: &Path) -> PathBuf {
    let d = dir.join("myrules");
    std::fs::create_dir_all(&d).unwrap();
    for (n, t) in RULES {
        std::fs::write(d.join(n), t).unwrap();
    }
    d
}

/// forhunt CSV layout (header of `forhunt parse -F csv`) with JSON payloads.
fn forhunt_csv(dir: &Path) -> PathBuf {
    let p = dir.join("timeline.csv");
    let mut s = String::from(
        "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,UserId,MapDescription,UserName,RemoteHost,PayloadData1,PayloadData2,PayloadData3,PayloadData4,PayloadData5,PayloadData6,ExecutableInfo,HiddenRecord,SourceFile,Keywords,Payload,ForhuntId\n",
    );
    for i in 0..300u32 {
        let (eid, payload, pd1) = match i % 3 {
            0 => (
                4688,
                format!(
                    "{{\"\"CommandLine\"\":\"\"powershell.exe {} AAAA\"\",\"\"NewProcessName\"\":\"\"x\"\"}}",
                    if i % 30 == 0 { "/Enc" } else { "-nop" }
                ),
                "CommandLine: powershell.exe",
            ),
            1 => (
                4624,
                format!(
                    "{{\"\"TargetUserName\"\":\"\"bob\"\",\"\"LogonType\"\":{}}}",
                    if i % 2 == 0 { 3 } else { 2 }
                ),
                "TargetUserName: bob",
            ),
            _ => (
                4634,
                "{\"\"TargetUserName\"\":\"\"bob\"\"}".to_string(),
                "TargetUserName: bob",
            ),
        };
        s.push_str(&format!(
            "{i},{i},2024-03-11 10:00:{:02}.0000000,{eid},Info,Microsoft-Windows-Security-Auditing,Security,4,8,WS-07,,T,bob,,{pd1},,,,,,,False,Security.evtx,0x8020000000000000,\"{payload}\",abcd1234:{i}\n",
            i % 60
        ));
    }
    std::fs::write(&p, s).unwrap();
    p
}

fn harness_with(dir: &Path, file: &Path, settings: Settings) -> Harness<'static, App> {
    let file = file.to_path_buf();
    let cache = dir.join("cache");
    Harness::builder()
        .with_size([1500.0, 800.0])
        .build_eframe(move |cc| App::with(cc, vec![file.clone()], settings.clone(), cache.clone()))
}

fn wait(h: &mut Harness<'static, App>, what: &str, done: impl Fn(&App) -> bool) {
    let t0 = Instant::now();
    while !done(h.state()) {
        assert!(t0.elapsed() < Duration::from_secs(30), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.step();
}

fn settings_with(rules: &Path) -> Settings {
    let mut s = Settings::default();
    s.sigma.folders = vec![rules.to_path_buf()];
    s.sigma.min_level = 1;
    s
}

#[test]
fn detect_mark_filter_and_explain() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "index and rules", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    assert_eq!(h.state().sigma.ready().unwrap().0.len(), 3);
    // Run from the toolbar.
    h.get_by_label("Detect").click();
    h.step();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    // 4688 rows with "/Enc" (i % 30 == 0): 10; 4624 with LogonType 3: 50.
    let count = |id: &str| {
        let i = res.set.rules().iter().position(|r| r.id == id).unwrap() as u32;
        res.hits
            .iter()
            .find(|(r, _)| *r == i)
            .map_or(0, |(_, b)| b.len())
    };
    assert_eq!(count("t-enc"), 10);
    assert_eq!(count("t-logon"), 50);
    assert_eq!(count("t-img"), 0);
    assert_eq!(res.all.len(), 60);
    // Only 4688 and 4624 rows were read (dictionary candidates): the
    // Image rule names no channel, so every row is a candidate for it.
    assert_eq!(res.read, 300);
    // The panel lists the rules; clicking one filters the view to it.
    h.get_by_label_contains("Encoded PowerShell (10)").click();
    h.step();
    wait(&mut h, "rule filter", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 10
    });
    assert!(
        h.query_by_label_contains("Sigma: Encoded PowerShell")
            .is_some(),
        "chip shown"
    );
    // Select the first row: the detail pane names the rule and its author.
    {
        let t = &mut h.state_mut().tabs[0];
        t.grid.selected = Some(0);
    }
    h.step();
    h.step();
    assert!(h.query_by_label_contains("by Test Author").is_some());
    // The level of the visible rows is painted (gutter marker).
    assert_eq!(h.state().tabs[0].sigma.paint.level(0), 4);
    // Invert the chip: rows without that detection.
    h.get_by_label_contains("Sigma: Encoded PowerShell").click();
    h.step();
    wait(&mut h, "inverted", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 290
    });
    // Clear filters removes it.
    h.get_by_label("Clear filters").click();
    h.step();
    wait(&mut h, "cleared", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 300
    });
    assert!(h.state().tabs[0].sigma.focus.is_none());
    // Levels: "high+" keeps the 10 high rows.
    h.get_by_label_contains("High+ (10)").click();
    h.step();
    wait(&mut h, "level filter", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 10
    });
}

#[test]
fn any_csv_columns_are_fields_and_settings_reload() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = dir.path().join("edr.csv");
    let mut s = String::from("Time,Host,Image,CommandLine\n");
    for i in 0..50 {
        s.push_str(&format!(
            "2024-03-11T10:00:{:02}Z,ws1,C:\\x\\{}.exe,run {i}\n",
            i % 60,
            if i % 10 == 0 { "evil" } else { "good" }
        ));
    }
    std::fs::write(&file, s).unwrap();
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "ready", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    h.state_mut().run_sigma();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    assert_eq!(
        res.all.len(),
        5,
        "the Image column is the event's Image field"
    );
    assert!(
        res.note
            .as_deref()
            .unwrap()
            .contains("No Channel / EventId column")
    );
    // A tested field's cell is marked: column Image (2) of a detected row.
    wait(&mut h, "view", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 50
    });
    let first = res.all.min().unwrap();
    let pos = h.state().tabs[0].view.position_of(first).unwrap();
    {
        let t = &mut h.state_mut().tabs[0];
        t.grid.top = pos as f64;
        t.repaint_cells();
    }
    h.step();
    h.step();
    assert!(h.state().tabs[0].sigma.paint.tested(pos, 2));
    // Raising the minimum level reloads the rules: results become stale.
    let generation = h.state().sigma.generation;
    h.state_mut().settings.sigma.min_level = 4;
    wait(&mut h, "reload", |a| {
        a.sigma.generation > generation && !a.sigma.loading()
    });
    assert_eq!(h.state().sigma.ready().unwrap().0.len(), 1);
    assert!(h.state().tabs[0].sigma.stale(h.state().sigma.generation));
    assert!(
        h.query_by_label("The rules changed since this run.")
            .is_some()
    );
}

#[test]
fn detect_needs_rules() {
    let dir = tempfile::tempdir().unwrap();
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, Settings::default());
    wait(&mut h, "ready", |a| {
        a.tabs[0].ready() && a.tabs[0].job.is_none()
    });
    assert!(h.state().sigma.ready().is_none());
    // Detect without rules opens Settings at the rules section.
    h.get_by_label("Detect").click();
    h.step();
    assert!(h.state().appearance.settings_open);
    h.step();
    // Every catalog set offers a download.
    assert_eq!(
        h.query_all_by_label("Download").count(),
        crate::sigma::CATALOG.len()
    );
}

/// A SigmaHQ-style rule (logsource, no Channel) on a forhunt CSV: scoped to
/// its log under Auto, everywhere under As written; a correlation over it.
#[test]
fn logsource_profiles_and_correlations() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("generic");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("r.yml"),
        "title: Network Logon Generic\nname: netlogon\nid: g1\nlevel: low\nauthor: A\nlogsource:\n  product: windows\n  service: security\ndetection:\n  sel:\n    LogonType: 3\n  condition: sel\n---\ntitle: Many Network Logons\nid: g2\nlevel: high\nauthor: A\ncorrelation:\n  type: event_count\n  rules: [netlogon]\n  group-by: [Computer]\n  timespan: 1h\n  condition:\n    gte: 10\n",
    )
    .unwrap();
    let file = forhunt_csv(dir.path());
    let mut s = settings_with(&rules);
    s.sigma.sets.clear();
    let mut h = harness_with(dir.path(), &file, s);
    wait(&mut h, "ready", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    h.state_mut().run_sigma();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    // The base rule is hidden (used by the correlation only); the
    // correlation holds the 50 network logons (all within the hour).
    let rule = |id: &str| res.set.rules().iter().position(|r| r.id == id).unwrap() as u32;
    assert!(!res.hits.iter().any(|(r, _)| *r == rule("g1")));
    let rows = res
        .hits
        .iter()
        .find(|(r, _)| *r == rule("g2"))
        .map(|(_, b)| b.len());
    assert_eq!(rows, Some(50));
    assert_eq!(res.bursts.get(&rule("g2")), Some(&1));
    assert_eq!(res.row_level(res.all.min().unwrap()), 4);
}

/// Opt-in: the viewer and `forhunt sigma` give the same detections on the
/// same logs (`forhunt parse -F csv` of them). FHV_SIGMA_CSV=<csv>,
/// FHV_SIGMA_RULES=<hayabusa-rules>, FHV_SIGMA_CLI=<forhunt sigma -F jsonl -n 0 output>.
#[test]
#[ignore]
fn same_detections_as_forhunt_cli() {
    let (Ok(csv), Ok(rules)) = (
        std::env::var("FHV_SIGMA_CSV"),
        std::env::var("FHV_SIGMA_RULES"),
    ) else {
        return;
    };
    let cli = std::env::var("FHV_SIGMA_CLI").ok();
    let dir = tempfile::tempdir().unwrap();
    let mut s = Settings::default();
    s.sigma.folders = vec![PathBuf::from(&rules)];
    s.sigma.min_level = 2;
    let mut h = harness_with(dir.path(), Path::new(&csv), s);
    let t0 = Instant::now();
    while !(h.state().tabs[0].ready()
        && h.state().tabs[0].job.is_none()
        && h.state().sigma.ready().is_some())
    {
        assert!(t0.elapsed() < Duration::from_secs(300));
        std::thread::sleep(Duration::from_millis(20));
        h.step();
    }
    h.state_mut().run_sigma();
    while !(h.state().tabs[0].sigma.result.is_some() && !h.state().tabs[0].sigma.running()) {
        assert!(t0.elapsed() < Duration::from_secs(600));
        std::thread::sleep(Duration::from_millis(20));
        h.step();
    }
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    eprintln!(
        "viewer: {} rows, {} rows detected, {} rows read, {:.0} ms",
        h.state().tabs[0].table.row_count(),
        res.all.len(),
        res.read,
        res.ms
    );
    let Some(cli) = cli else {
        return;
    };
    // (ForhuntId, rule id) pairs on both sides.
    let t = &h.state().tabs[0];
    let idc = t
        .table
        .columns
        .iter()
        .position(|c| c == "ForhuntId")
        .unwrap();
    // Rules testing System values the CSV does not hold (Version...) are
    // left out: the panel says they cannot match a CSV.
    let blind: std::collections::BTreeSet<String> = res
        .set
        .rules()
        .iter()
        .filter(|r| {
            r.fields
                .iter()
                .any(|f| matches!(f.as_str(), "Version" | "Task" | "Opcode"))
        })
        .map(|r| r.path.display().to_string() + "|" + &r.title)
        .collect();
    eprintln!(
        "left out: {} rules testing Version / Task / Opcode",
        blind.len()
    );
    let mut mine = std::collections::BTreeSet::new();
    for (r, rows) in &res.hits {
        // Correlations are compared as bursts, not (event, rule) pairs.
        if res.set.rules()[*r as usize].corr.is_some() {
            continue;
        }
        // Rules are named by file and title: some public rules have no id.
        let rule = &res.set.rules()[*r as usize];
        let rid = format!("{}|{}", rule.path.display(), rule.title);
        if blind.contains(&rid) {
            continue;
        }
        for row in rows {
            let f = t.table.row_fields(row as u64).unwrap();
            mine.insert((f[idc].clone(), rid.clone()));
        }
    }
    let mut theirs = std::collections::BTreeSet::new();
    for l in std::fs::read_to_string(&cli).unwrap().lines() {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let key = format!(
            "{}|{}",
            v["rule_path"].as_str().unwrap_or(""),
            v["rule"].as_str().unwrap_or("")
        );
        if blind.contains(&key) {
            continue;
        }
        if let Some(id) = v["event"]["id"].as_str() {
            theirs.insert((id.to_string(), key));
        }
    }
    let only_mine: Vec<_> = mine.difference(&theirs).take(10).collect();
    let only_theirs: Vec<_> = theirs.difference(&mine).take(10).collect();
    eprintln!("viewer {} pairs, cli {} pairs", mine.len(), theirs.len());
    assert!(
        only_mine.is_empty() && only_theirs.is_empty(),
        "viewer only: {only_mine:?}\ncli only: {only_theirs:?}"
    );
}

/// Without a time column, correlations are not run (every match would be
/// "at the same instant") and the panel says so.
#[test]
fn correlations_need_a_time_column() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("r");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("r.yml"),
        "title: Evil Image\nname: evil\nid: e1\nlevel: medium\nauthor: A\n\
         detection:\n  sel:\n    Image|endswith: '\\evil.exe'\n  condition: sel\n---\n\
         title: Many Evil\nid: e2\nlevel: high\nauthor: A\n\
         correlation:\n  type: event_count\n  rules: [evil]\n  timespan: 1h\n  condition:\n    gte: 2\n",
    )
    .unwrap();
    let file = dir.path().join("edr.csv");
    let mut s = String::from("Host,Image\n");
    for i in 0..20 {
        s.push_str(&format!(
            "ws1,C:\\x\\{}.exe\n",
            if i % 5 == 0 { "evil" } else { "good" }
        ));
    }
    std::fs::write(&file, s).unwrap();
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "ready", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    h.state_mut().run_sigma();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    let rule = |id: &str| res.set.rules().iter().position(|r| r.id == id).unwrap() as u32;
    // The correlation did not run; its base rule stays hidden (it only
    // feeds the correlation, as in forhunt).
    assert!(!res.hits.iter().any(|(r, _)| *r == rule("e2")));
    assert_eq!(res.all.len(), 0);
    assert!(res.note.as_deref().unwrap().contains("No time column"));
}

/// A table job cancelled while detection runs does not stop it, and a
/// re-run keeps the rule the view is focused on.
#[test]
fn detection_survives_table_cancel_and_rerun_keeps_focus() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "ready", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    // The table's own cancel flag is raised (a superseded filter job).
    h.state().tabs[0].table.progress.cancel();
    h.state_mut().run_sigma();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    h.state().tabs[0].table.progress.reset_cancel();
    assert_eq!(
        h.state().tabs[0].sigma.result.as_ref().unwrap().all.len(),
        60
    );
    h.get_by_label_contains("Encoded PowerShell (10)").click();
    h.step();
    wait(&mut h, "rule filter", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 10
    });
    let focus = h.state().tabs[0].sigma.focus.clone();
    assert!(focus.is_some());
    h.state_mut().run_sigma();
    wait(&mut h, "re-run", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    assert_eq!(h.state().tabs[0].sigma.focus, focus);
    wait(&mut h, "view kept", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 10
    });
}

/// #44: after detection the grid ends with the Sigma level and rules
/// columns, filtered from their own fields, cleared with the others, and
/// copied like any column.
#[test]
fn sigma_columns_show_filter_and_copy() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "index and rules", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    let before = h.state().tabs[0].display_count();
    assert!(h.query_by_label("filter Sigma rules").is_none());
    h.get_by_label("Detect").click();
    h.step();
    wait(&mut h, "detection", |a| {
        a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running()
    });
    h.run_steps(2);
    let t = &h.state().tabs[0];
    assert_eq!(t.display_count(), before + 2);
    assert_eq!(t.sigma_col(before), Some(0));
    assert_eq!(t.sigma_col(before + 1), Some(1));
    assert_eq!(t.sigma_col(before - 1), None);
    // Row 0 (4688 with /Enc) is high; row 1 (4624, LogonType 2) has none.
    assert_eq!(t.sigma.paint.col(0, 0), "high");
    assert_eq!(t.sigma.paint.col(0, 1), "Encoded PowerShell");
    assert_eq!(t.sigma.paint.col(1, 0), "");
    assert_eq!(t.sigma.paint.col(1, 1), "");
    // Filter by rule title (case ignored), then by level as well. The
    // columns come last: scroll to them.
    crate::grid::reveal(&mut h.state_mut().tabs[0].grid, before + 1);
    h.run_steps(3);
    h.get_by_label("filter Sigma rules").focus();
    h.step();
    h.get_by_label("filter Sigma rules").type_text("network");
    h.step();
    wait(&mut h, "rule text", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 50
    });
    h.get_by_label("filter Sigma level").focus();
    h.step();
    h.get_by_label("filter Sigma level").type_text("hi");
    h.step();
    wait(&mut h, "both", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.is_empty()
    });
    h.get_by_label("Clear filters").click();
    h.step();
    wait(&mut h, "cleared", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 300
    });
    assert_eq!(
        h.state().tabs[0].sigma.col_text,
        [String::new(), String::new()]
    );
    // Copied text of the columns.
    let res = h.state().tabs[0].sigma.result.clone().unwrap();
    assert_eq!(crate::sigma::col_text(&res, 1, 0), "Encoded PowerShell");
    assert_eq!(crate::sigma::col_text(&res, 0, 4), "low");
}

/// #44 follow-up: the global search also finds the Sigma columns' text, and
/// a click on the Sigma level header sorts by level (most severe first, the
/// reverse, off).
#[test]
fn sigma_columns_in_search_and_sort() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "index and rules", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    let before = h.state().tabs[0].display_count();
    // Searched before detection: no row holds "network logon".
    h.get_by_label("Search").focus();
    h.step();
    h.get_by_label("Search").type_text("network logon");
    h.step();
    wait(&mut h, "no hit", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].search_hits.as_ref().is_some_and(|b| b.is_empty())
    });
    // Detection: the search runs again and finds the rule's 50 rows; "only
    // matches" (on by default) keeps them.
    h.get_by_label("Detect").click();
    h.step();
    wait(&mut h, "search over the new columns", |a| {
        let t = &a.tabs[0];
        t.sigma.result.is_some()
            && t.job.is_none()
            && t.search_hits.as_ref().is_some_and(|b| b.len() == 50)
            && t.view.len() == 50
    });
    // A level name is found too.
    h.get_by_label("Search").focus();
    h.step();
    // (Set directly: the search box requeries on a change.)
    h.state_mut().tabs[0].search = "high".into();
    h.state_mut().tabs[0].requery();
    h.step();
    wait(&mut h, "level", |a| {
        a.tabs[0].job.is_none()
            && a.tabs[0]
                .search_hits
                .as_ref()
                .is_some_and(|b| b.len() == 10)
            && a.tabs[0].view.len() == 10
    });
    h.state_mut().tabs[0].search.clear();
    h.state_mut().tabs[0].requery();
    h.step();
    wait(&mut h, "all rows", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 300
    });
    // Sort: click the Sigma level header.
    crate::grid::reveal(&mut h.state_mut().tabs[0].grid, before + 1);
    h.run_steps(3);
    let click_header = |h: &mut Harness<'static, App>| {
        let (x0, x1) = h.state().tabs[0].grid.col_x[before];
        let p = egui::pos2((x0 + x1) / 2.0, h.state().tabs[0].grid.header_y);
        for e in [
            egui::Event::PointerMoved(p),
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ] {
            h.input_mut().events.push(e);
            h.step();
        }
    };
    let levels = |a: &App| -> Vec<u8> {
        let t = &a.tabs[0];
        let res = t.sigma.result.as_ref().unwrap();
        (0..t.view.len())
            .map(|p| res.row_level(t.view.row_at(p).unwrap()))
            .collect()
    };
    click_header(&mut h);
    wait(&mut h, "most severe first", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.order.is_some()
    });
    assert_eq!(h.state().tabs[0].sigma_sort, Some(true));
    let l = levels(h.state());
    assert!(l[..10].iter().all(|&x| x == 4), "{:?}", &l[..12]);
    assert!(l[10..60].iter().all(|&x| x == 2));
    assert!(l[60..].iter().all(|&x| x == 0));
    // File order within a level.
    let t = &h.state().tabs[0];
    let first: Vec<u32> = (0..10).map(|p| t.view.row_at(p).unwrap()).collect();
    assert!(first.windows(2).all(|w| w[0] < w[1]));
    click_header(&mut h);
    wait(&mut h, "reverse", |a| {
        a.tabs[0].job.is_none() && a.tabs[0].sigma_sort == Some(false) && levels(a)[299] == 4
    });
    assert_eq!(levels(h.state())[0], 0);
    // A column sort replaces it.
    h.state_mut().tabs[0].sort = vec![fhv_engine::SortKey { col: 0, desc: true }];
    h.state_mut().tabs[0].requery();
    wait(&mut h, "column sort", |a| {
        a.tabs[0].job.is_none()
            && a.tabs[0].sigma_sort.is_none()
            && a.tabs[0].view.row_at(0) == Some(299)
    });
}

/// Events around a detected row: every row, then the detections filter,
/// the text under a Sigma column and the sort by level come back, also
/// after another run.
#[test]
fn around_a_detection_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_dir(dir.path());
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules));
    wait(&mut h, "index and rules", |a| {
        a.tabs[0].ready()
            && a.tabs[0].job.is_none()
            && !a.tabs[0].view.is_empty()
            && a.sigma.ready().is_some()
    });
    h.state_mut().run_sigma();
    let detected = |a: &App| a.tabs[0].sigma.result.is_some() && !a.tabs[0].sigma.running();
    wait(&mut h, "detection", detected);
    let t = &mut h.state_mut().tabs[0];
    let res = t.sigma.result.clone().unwrap();
    let rule = res.set.rules().iter().position(|r| r.id == "t-enc");
    t.sigma
        .set_focus(Some(crate::sigma::Focus::Rule(rule.unwrap() as u32)));
    t.sigma.focus_not = true;
    t.sigma.set_col_text(1, "logon".into());
    t.sigma_sort = Some(true);
    t.requery();
    let settled = |a: &App| {
        let t = &a.tabs[0];
        t.job.is_none() && !t.pending && t.place.is_none()
    };
    wait(&mut h, "filtered", settled);
    let state = |h: &Harness<'static, App>| {
        let t = &h.state().tabs[0];
        (
            t.view.iter().collect::<Vec<u32>>(),
            t.sigma.focus.clone(),
            t.sigma.focus_not,
            t.sigma.col_text.clone(),
            t.sigma_sort,
        )
    };
    let before = state(&h);
    assert_eq!(before.0.len(), 50);
    for rerun in [false, true] {
        let t = &mut h.state_mut().tabs[0];
        let m = crate::around::moment(&t.engine, true, Some(before.0[7]), None).unwrap();
        let pick = crate::around::Pick {
            minutes: 30,
            keep: false,
        };
        crate::around::enter(t, m, pick);
        wait(&mut h, "around", settled);
        assert_eq!(h.state().tabs[0].view.len(), 300, "nothing filtered");
        // Every row is in the window: those of the view before.
        crate::around::apply(
            &mut h.state_mut().tabs[0],
            crate::around::Action::Keep(true),
        );
        wait(&mut h, "kept", settled);
        let kept = |h: &Harness<'static, App>| {
            let mut v: Vec<u32> = h.state().tabs[0].view.iter().collect();
            v.sort();
            v
        };
        let mut want = before.0.clone();
        want.sort();
        assert_eq!(kept(&h), want);
        if rerun {
            h.state_mut().run_sigma();
            wait(&mut h, "second run", detected);
            wait(&mut h, "kept again", settled);
            assert_eq!(kept(&h), want);
        }
        crate::around::back(&mut h.state_mut().tabs[0]);
        wait(&mut h, "back", settled);
        assert_eq!(state(&h), before);
    }
}

thread_local! {
    static OPENED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(vec![]) };
}

fn record(url: &str) -> std::io::Result<()> {
    OPENED.with_borrow_mut(|o| o.push(url.into()));
    Ok(())
}

/// eframe itself opens none here.
#[test]
fn links_of_the_rule_sources_open_the_browser() {
    let dir = tempfile::tempdir().unwrap();
    let file = forhunt_csv(dir.path());
    let mut h = harness_with(dir.path(), &file, settings_with(&rules_dir(dir.path())));
    h.state_mut().browse = record;
    wait(&mut h, "rules", |a| a.sigma.ready().is_some());
    h.state_mut().open_rules_settings();
    h.run_steps(4);
    let source = &crate::sigma::CATALOG[0];
    h.get_by_label(source.name).click();
    h.run_steps(3);
    assert_eq!(OPENED.take(), [source.home]);
}

#[test]
fn the_start_page_link_opens_and_a_failure_gives_the_address() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let mut h = Harness::builder()
        .with_size([1400.0, 1600.0])
        .build_eframe(move |cc| App::with(cc, vec![], Settings::default(), cache.clone()));
    h.state_mut().browse = record;
    h.run_steps(3);
    h.get_by_label("Open an issue").click();
    h.run_steps(3);
    let page = "https://github.com/0xRD/forhunt-viewer/issues/new";
    assert_eq!(OPENED.take(), [page], "once");

    h.state_mut().browse = |_| Err(std::io::Error::other("no browser"));
    h.get_by_label("Open an issue").click();
    h.run_steps(3);
    h.get_by_label_contains(&format!("(no browser). The page is:\n{page}"));
}
