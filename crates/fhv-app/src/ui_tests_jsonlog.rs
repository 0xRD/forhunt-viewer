//! Logs in JSON in the interface: opened by content, "Open as", and the
//! list of what is supported.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::app::App;
use crate::settings::Settings;

const TRAIL: &str = r#"{"Records":[{"eventVersion":"1.08","eventTime":"2026-03-02T10:15:30Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","awsRegion":"x","userIdentity":{"type":"Root"},"sourceIPAddress":"203.0.113.9"},{"eventVersion":"1.08","eventTime":"2026-03-02T09:00:00Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"x","userIdentity":{"type":"Root"}}]}"#;

fn harness(dir: &Path, files: Vec<PathBuf>, h: f32) -> Harness<'static, App> {
    let cache = dir.join("cache");
    Harness::builder()
        .with_size([1400.0, h])
        .build_eframe(move |cc| App::with(cc, files.clone(), Settings::default(), cache.clone()))
}

fn wait(h: &mut Harness<'static, App>, n: usize) {
    let t0 = Instant::now();
    let shown = |a: &App| {
        a.tabs.len() == n
            && a.tabs
                .iter()
                .all(|t| t.ready() && t.job.is_none() && !t.view.is_empty())
    };
    while !shown(h.state()) {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.step();
}

/// Files dropped together: the cloud logs as one timeline, other JSON as
/// a table, a CSV as before.
#[test]
fn each_kind_of_json_opens_in_its_tab() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, text).unwrap();
        p
    };
    let files = vec![
        file("trail.json", TRAIL),
        file("eve.json", "{\"timestamp\":1772446530,\"proto\":\"TCP\"}\n"),
        file("a.csv", "a,b\n1,2\n"),
    ];
    let mut h = harness(dir.path(), files, 800.0);
    wait(&mut h, 3);
    let tab = |n: &str| {
        let t = h.state().tabs.iter().find(|t| t.title() == n);
        t.unwrap_or_else(|| panic!("no tab {n}"))
    };
    let t = tab("trail.json");
    let col = |n: &str| t.table.columns.iter().position(|c| c == n).unwrap();
    assert_eq!(t.sort[0].col, col("TimeCreated"));
    assert_eq!(t.table.row_fields(1).unwrap()[col("Action")], "ListUsers");
    let status = t.status.clone().unwrap();
    assert!(status.contains("AWS CloudTrail (2)"), "{status}");
    let t = tab("eve.json");
    assert_eq!(t.table.columns[..3], ["TimeCreated", "timestamp", "proto"]);
    // Not evidence of forhunt's.
    assert_eq!(h.state().settings.evidence, "");
}

/// A file that does not look like JSON opens as such on request.
#[test]
fn open_as_json() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("cut.log");
    std::fs::write(&p, "ut\":1}\n{\"a\":2}\n").unwrap();
    let mut h = harness(dir.path(), vec![], 800.0);
    h.state_mut().open_json(vec![p]);
    wait(&mut h, 1);
    let t = &h.state().tabs[0];
    assert_eq!((t.view.len(), &*t.table.columns[1]), (2, "a"));
}

#[test]
fn the_start_page_and_the_readme_name_what_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = harness(dir.path(), vec![], 1700.0);
    h.step();
    h.get_by_label("Supported JSON and cloud logs (beta)");
    let readme = include_str!("../../../README.md");
    for s in fhv_jsonlog::SUPPORTED {
        h.get_by_label(s.vendor);
        h.get_by_label(s.logs);
        let row = format!("| {} | {} | {} |", s.vendor, s.logs, s.formats);
        assert!(readme.contains(&row), "missing in README.md:\n{row}");
    }
}
