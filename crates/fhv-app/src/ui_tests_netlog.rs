//! Firewall and VPN logs in the interface: opened by content, both ways of
//! "Open as", and the list of supported vendors.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::app::App;
use crate::settings::Settings;

const LOG: &str = "\
date=2026-03-02 time=10:15:32 devname=\"FW-PARIS\" devid=\"FG1\" tz=\"+0100\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" srcip=192.0.2.10 srcport=51000 dstip=198.51.100.7 dstport=443 proto=6 action=\"close\" service=\"HTTPS\"
date=2026-03-02 time=10:15:31 devname=\"FW-PARIS\" devid=\"FG1\" tz=\"+0100\" logid=\"0101039426\" type=\"event\" subtype=\"vpn\" level=\"alert\" vd=\"root\" action=\"ssl-login-fail\" remip=203.0.113.99 user=\"bob\" msg=\"SSL user failed to logged in\"
";

fn harness(dir: &Path, files: Vec<PathBuf>, h: f32) -> Harness<'static, App> {
    let cache = dir.join("cache");
    Harness::builder()
        .with_size([1400.0, h])
        .build_eframe(move |cc| App::with(cc, files.clone(), Settings::default(), cache.clone()))
}

fn wait(h: &mut Harness<'static, App>, done: impl Fn(&App) -> bool) {
    let t0 = Instant::now();
    while !done(h.state()) {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.step();
}

fn shown(a: &App, n: usize) -> bool {
    a.tabs.len() == n
        && a.tabs
            .iter()
            .all(|t| t.ready() && t.job.is_none() && !t.view.is_empty())
}

#[test]
fn a_firewall_log_opens_as_a_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("fortigate.log");
    std::fs::write(&log, LOG).unwrap();
    let mut h = harness(dir.path(), vec![log.clone()], 800.0);
    wait(&mut h, |a| shown(a, 1) && a.tabs[0].view.order.is_some());
    let t = &h.state().tabs[0];
    assert_eq!(t.title(), "fortigate.log");
    assert_eq!(t.inputs, [log]);
    let col = |n: &str| t.table.columns.iter().position(|c| c == n).unwrap();
    assert_eq!(t.sort[0].col, col("TimeCreated"));
    // The second line is the older one.
    // Row 1 of the file comes first.
    assert_eq!(t.view.order.as_ref().unwrap()[0], 1);
    let first = t.table.row_fields(1).unwrap();
    assert_eq!(first[col("User")], "bob");
    assert_eq!(first[col("Outcome")], "failure");
    assert_eq!(first[col("TimeCreated")], "2026-03-02 09:15:31");
    let status = t.status.clone().unwrap();
    assert!(status.contains("Fortinet FortiGate (2)"), "{status}");
    // Not evidence of forhunt's.
    assert_eq!(h.state().settings.evidence, "");
}

/// "Open as plain text" shows the lines, "as firewall log" takes files no
/// parser recognises.
#[test]
fn open_as_does_what_it_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("fortigate.log");
    std::fs::write(&log, LOG).unwrap();
    let text = dir.path().join("notes.txt");
    std::fs::write(&text, "one\ntwo\n").unwrap();
    let mut h = harness(dir.path(), vec![], 800.0);
    h.state_mut().open_as(vec![log.clone()], false);
    wait(&mut h, |a| shown(a, 1));
    assert_eq!(h.state().tabs[0].path, log);
    h.state_mut().open_as(vec![text], true);
    wait(&mut h, |a| shown(a, 2));
    let t = &h.state().tabs[1];
    assert_eq!((t.title(), t.view.len()), ("notes.txt".into(), 2));
}

/// Sessions of 0.11 hold logs opened as text: the same table comes back,
/// with its tags.
#[test]
fn a_session_of_a_log_opened_as_text_keeps_its_tags() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("fortigate.log");
    std::fs::write(&log, LOG).unwrap();
    let mut h = harness(dir.path(), vec![], 800.0);
    h.state_mut().open_as(vec![log.clone()], false);
    wait(&mut h, |a| shown(a, 1));
    h.state_mut().tabs[0].toggle_tag(0);
    let session = crate::session::capture(&h.state().tabs[0]);
    let mut h = harness(dir.path(), vec![], 800.0);
    h.state_mut().apply_session(&session);
    wait(&mut h, |a| shown(a, 1));
    let t = &h.state().tabs[0];
    assert_eq!((&t.path, t.tags.len()), (&log, 1));
}

#[test]
fn the_start_page_names_every_vendor() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = harness(dir.path(), vec![], 1400.0);
    h.step();
    h.get_by_label("Supported firewalls and VPNs (beta)");
    h.get_by_label("Open an issue");
    for s in fhv_netlog::SUPPORTED {
        h.get_by_label(s.vendor);
        h.get_by_label(s.products);
    }
    h.get_by_label("Supported web servers and proxies (beta)");
    for (name, logs) in fhv_netlog::SUPPORTED_WEB {
        h.get_by_label(name);
        h.get_by_label(logs);
    }
}

/// The README's table is the same list.
#[test]
fn the_readme_names_every_vendor() {
    let readme = include_str!("../../../README.md");
    for s in fhv_netlog::SUPPORTED {
        let vpn = if s.vpn.is_empty() { "-" } else { s.vpn };
        let row = format!(
            "| {} | {} | {} | {} |",
            s.vendor, s.products, s.formats, vpn
        );
        assert!(readme.contains(&row), "missing in README.md:\n{row}");
    }
    for (name, logs) in fhv_netlog::SUPPORTED_WEB {
        let row = format!("| {name} | {logs} |");
        assert!(readme.contains(&row), "missing in README.md:\n{row}");
    }
}
