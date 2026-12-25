//! The IOCs tab: list, way back to the events, lookups, keys.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use fhv_engine::ioc::Kind;

use crate::app::App;
use crate::iocs::{self, Col};
use crate::lookup::tests::{KEY, Mock, abuse, asked_ip, keys, vt};
use crate::lookup::{Net, Outcome, Service};
use crate::settings::Settings;

const SAMPLE: &str = "\
Time,Host,Details\n\
2024-03-11 10:00:00,ws1,connect 1.1.1.1:443\n\
2024-03-11 10:00:01,ws1,connect 11.1.1.10:443\n\
2024-03-11 10:00:02,ws1,seen 1.1.1[.]1 and 1.1.1.1 twice\n\
2024-03-11 10:00:03,ws1,connect 10.0.0.5:445\n\
2024-03-11 10:00:04,ws2,GET hxxp://evil[.]com/a.php?x=1\n\
2024-03-11 10:00:05,ws2,mail from bob@evil.com\n\
2024-03-11 10:00:06,ws2,MD5=44D88612FEA8A8F36DE82E1278ABB02F\n\
2024-03-11 10:00:07,ws2,version 10.0.19041.1 of cmd.exe\n\
2024-03-11 10:00:08,ws2,dns files.contoso.local\n\
2024-03-11 10:00:09,ws2,connect 1.1.1.1 again\n";

fn open_with(dir: &Path, text: &str, settings: Settings) -> Harness<'static, App> {
    let p = dir.join("a.csv");
    std::fs::write(&p, text).unwrap();
    let (files, cache): (Vec<PathBuf>, PathBuf) = (vec![p], dir.join("cache"));
    let mut h = Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, files.clone(), settings.clone(), cache.clone()));
    wait(&mut h, |a| a.tabs[0].ready() && a.tabs[0].shown());
    h
}

fn open(dir: &Path) -> Harness<'static, App> {
    open_with(dir, SAMPLE, Settings::default())
}

fn listed(dir: &Path, settings: Settings) -> Harness<'static, App> {
    let mut h = open_with(dir, SAMPLE, settings);
    h.state_mut().open_iocs();
    wait(&mut h, |a| a.tabs[0].iocs.list.is_some());
    h
}

fn wait(h: &mut Harness<'static, App>, done: impl Fn(&App) -> bool) {
    let t0 = Instant::now();
    // What was just asked for starts in the next frame.
    h.run_steps(2);
    while !done(h.state()) {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.run_steps(3);
}

fn click(h: &mut Harness<'static, App>, label: &str) {
    h.get_by_label(label).click();
    h.run_steps(4);
}

fn key(h: &mut Harness<'static, App>, m: Modifiers, k: Key) {
    h.key_press_modifiers(m, k);
    h.run_steps(3);
}

fn at(a: &App, value: &str) -> u32 {
    let l = a.tabs[0].iocs.list.as_ref().unwrap();
    let p = l.items.iter().position(|i| &*i.value == value);
    p.unwrap_or_else(|| panic!("{value} is not listed")) as u32
}

fn shown(a: &App) -> Vec<String> {
    let s = &a.tabs[0].iocs;
    let l = s.list.as_ref().unwrap();
    let v = s
        .order
        .iter()
        .map(|&i| l.items[i as usize].value.to_string());
    v.collect()
}

/// Center of a table cell.
fn cell(h: &Harness<'static, App>, row: u64, col: Col) -> egui::Pos2 {
    let g = &h.state().tabs[0].iocs.grid;
    let (x0, x1) = g.col_x[col as usize];
    let row_h = h.state().style_row_h();
    egui::pos2((x0 + x1) / 2.0, g.body.min.y + row_h * (row as f32 + 0.5))
}

fn button(h: &mut Harness<'static, App>, at: egui::Pos2, b: egui::PointerButton) {
    h.hover_at(at);
    h.run_steps(1);
    for pressed in [true, false] {
        h.event(egui::Event::PointerButton {
            pos: at,
            button: b,
            pressed,
            modifiers: Modifiers::NONE,
        });
        h.run_steps(1);
    }
    h.run_steps(2);
}

#[test]
fn the_menu_opens_a_tab_that_closes_and_keeps_its_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path());
    let p = h.get_by_label("Detection").rect().center();
    button(&mut h, p, egui::PointerButton::Primary);
    click(&mut h, "List IOCs");
    wait(&mut h, |a| a.tabs[0].iocs.list.is_some());
    assert!(h.state().iocs_front());
    h.get_by_label("IOCs: a.csv");
    // Most events first (evil.com: the URL and the address). Internal ones
    // are hidden, and counted.
    let hash = "44d88612fea8a8f36de82e1278abb02f";
    let want = "1.1.1.1 evil.com 11.1.1.10 http://evil.com/a.php?x=1";
    let mut want: Vec<_> = want.split(' ').collect();
    want.extend([hash, "bob@evil.com"]);
    assert_eq!(shown(h.state()), want);
    h.get_by_label("Hide internal (2)");
    h.state_mut().tabs[0].iocs.search = "EVIL".into();
    h.run_steps(2);
    assert_eq!(shown(h.state()).len(), 3);
    // Several words: any of them.
    h.state_mut().tabs[0].iocs.search = "44d8 11.1".into();
    h.run_steps(2);
    assert_eq!(shown(h.state()).len(), 2);
    let ctrl = Modifiers::CTRL;
    key(&mut h, ctrl, Key::Tab);
    assert!(!h.state().iocs_front());
    key(&mut h, ctrl, Key::Tab);
    assert!(h.state().iocs_front());
    assert_eq!(shown(h.state()).len(), 2);
    // Ctrl+W closes the IOCs, not the file.
    key(&mut h, Modifiers::COMMAND, Key::W);
    assert!(!h.state().iocs_front());
    assert_eq!(h.state().tabs.len(), 1);
    assert!(h.query_by_label("IOCs: a.csv").is_none());
}

/// With the IOCs tab in front, the menus and shortcuts do nothing to the
/// file out of sight behind it.
#[test]
fn the_menus_act_on_the_tab_in_front() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let detail = h.state().settings_for_test().detail_pane;
    key(&mut h, Modifiers::COMMAND, Key::D);
    assert_eq!(h.state().settings_for_test().detail_pane, detail);
    // Copy means the IOCs selected here.
    h.state_mut().tabs[0].iocs.grid.selected = Some(0);
    click(&mut h, "Edit");
    h.get_by_label_contains("Copy values").click();
    h.run_steps(2);
    let note = h.state().tabs[0].iocs.note.clone();
    assert_eq!(note.as_deref(), Some("Copied 1 value"));
    click(&mut h, "File");
    for name in ["Reopen with options…", "Export rows…"] {
        assert!(
            h.query_by(|n| n.label().is_some_and(|l| l == name) && n.is_disabled())
                .is_some(),
            "{name}"
        );
    }
    h.get_by_label_contains("Close tab").click();
    h.run_steps(2);
    assert_eq!(h.state().tabs.len(), 1, "the file stays");
    assert!(h.query_by_label("IOCs: a.csv").is_none());
    // The file is in front now: the same entry closes it.
    click(&mut h, "File");
    h.get_by_label_contains("Close tab").click();
    h.run_steps(2);
    assert!(h.state().tabs.is_empty());
}

/// Nothing left to check is said in words, not by a dead button.
#[test]
fn nothing_to_check_is_not_a_button() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    h.state_mut().iocs.keys = keys();
    h.state_mut().tabs[0].iocs.search = "bob@".into();
    h.run_steps(2);
    h.get_by_label("AbuseIPDB: nothing to check");
    h.get_by_label("VirusTotal: nothing to check");
    assert!(h.query_by_label_contains("Check ").is_none());
}

#[test]
fn the_events_of_an_ioc_are_as_many_as_the_list_says() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let n = h.state().tabs[0].iocs.list.as_ref().unwrap().items.len();
    for i in 0..n as u32 {
        let l = h.state().tabs[0].iocs.list.clone().unwrap();
        let it = &l.items[i as usize];
        // Something hides rows of the file already.
        h.state_mut().tabs[0].filters[1].quick = "ws1".into();
        h.state_mut().tabs[0].requery();
        h.state_mut().iocs_events(&[i]);
        println!("{}: {}", it.value, it.count());
        wait(&mut h, |a| {
            a.tabs[0].job.is_none() && a.tabs[0].view.len() == it.count() as u64
        });
        assert!(h.state().tabs[0].filters[1].quick.is_empty());
    }
    let one = at(h.state(), "1.1.1.1");
    h.state_mut().iocs_events(&[one]);
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 3
    });
    let t = &h.state().tabs[0];
    let rows: Vec<_> = (0..3).map(|p| t.view.row_at(p).unwrap()).collect();
    // Neither 11.1.1.10; the row that holds it twice counts once.
    assert_eq!(rows, [0, 2, 9]);
    // The other filter is in the history.
    let past = &h.state().settings_for_test().query_history;
    assert!(past[0].contains("ws1"), "{past:?}");
    // The chip: inverted, then gone.
    click(&mut h, "IOC: 1.1.1.1");
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 7
    });
    h.get_by_label("not IOC: 1.1.1.1");
    click(&mut h, "Clear filters");
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 10
    });
}

#[test]
fn a_double_click_shows_the_events_and_the_list_stays() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    h.state_mut().tabs[0].iocs.search = "evil".into();
    h.run_steps(2);
    let p = cell(&h, 0, Col::Value);
    h.hover_at(p);
    h.run_steps(1);
    for pressed in [true, false, true, false] {
        h.input_mut().events.push(egui::Event::PointerButton {
            pos: p,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        });
    }
    h.run_steps(4);
    assert!(!h.state().iocs_front());
    assert!(h.state().tabs[0].iocs.focus.is_some());
    click(&mut h, "IOCs: a.csv");
    assert!(h.state().iocs_front());
    assert_eq!(shown(h.state()).len(), 3);
}

#[test]
fn the_context_menu_tags_and_copies() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let p = cell(&h, 0, Col::Value);
    button(&mut h, p, egui::PointerButton::Secondary);
    click(&mut h, "Tag its 3 events");
    let t = &h.state().tabs[0];
    assert_eq!(t.tags.keys().copied().collect::<Vec<_>>(), [0, 2, 9]);
    assert!(t.unsaved_tags());
    let l = t.iocs.list.clone().unwrap();
    let one = at(h.state(), "1.1.1.1");
    let url = at(h.state(), "http://evil.com/a.php?x=1");
    assert_eq!(
        iocs::values(&l, &[one, url], true),
        "1[.]1[.]1[.]1\nhxxp://evil[.]com/a.php?x=1"
    );
    // No key: checks say so, and open the settings.
    button(&mut h, p, egui::PointerButton::Secondary);
    click(&mut h, "Check at AbuseIPDB");
    assert!(h.state().appearance.settings_open);
    h.get_by_label("Requests per minute");
}

#[test]
fn a_cell_leads_to_its_iocs() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path());
    h.state_mut()
        .iocs_of(2, "connect 10.0.0.5:445 from 1.1.1.1");
    wait(&mut h, |a| a.tabs[0].iocs.list.is_some());
    // Those asked for are shown, internal or not.
    let mut v = shown(h.state());
    v.sort();
    assert_eq!(v, ["1.1.1.1", "10.0.0.5"]);
    h.get_by_label("IOCs of one cell (2)");
    h.state_mut().iocs.front = false;
    h.state_mut().iocs_of(1, "ws1");
    h.run_steps(2);
    assert!(!h.state().iocs_front());
}

#[test]
fn a_scan_can_be_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from("a\n");
    for i in 0..400_000u32 {
        s.push_str(&format!(
            "x {}.{}.{}.7 y\n",
            20 + i % 90,
            i % 250,
            i / 250 % 250
        ));
    }
    let mut h = open_with(dir.path(), &s, Settings::default());
    let t = &mut h.state_mut().tabs[0];
    t.iocs.open = true;
    iocs::start(t, false);
    assert!(t.iocs.running());
    t.iocs.cancel();
    h.state_mut().iocs.front = true;
    h.run_steps(3);
    let t = &h.state().tabs[0];
    assert!(!t.iocs.running() && t.iocs.list.is_none());
    // It says so, and offers to start again.
    click(&mut h, "Scan the whole file");
    wait(&mut h, |a| a.tabs[0].iocs.list.is_some());
    h.get_by_label_contains("in 400,000 rows");
}

#[test]
fn only_the_rows_shown_can_be_scanned() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    h.state_mut().tabs[0].filters[1].quick = "ws1".into();
    h.state_mut().tabs[0].requery();
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 4
    });
    click(&mut h, "Scan again");
    click(&mut h, "The 4 rows shown in the file tab");
    wait(&mut h, |a| !a.tabs[0].iocs.running());
    assert_eq!(shown(h.state()), ["1.1.1.1", "11.1.1.10"]);
    h.get_by_label_contains("in 4 of 10 rows");
}

#[test]
fn a_check_asks_once_and_sends_no_internal_value() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let m = Mock::new(|p, _| {
        if p.starts_with("/api/v2") {
            return abuse(&asked_ip(p), 90);
        }
        let id = p.rsplit('/').next().unwrap();
        if p.contains("ip_addresses") {
            vt("ip_address", id, 0, "")
        } else if p.contains("domains") {
            vt("domain", id, 7, "")
        } else if p.contains("urls") {
            vt("url", "x", 1, "")
        } else {
            vt("file", "x", 60, &format!(r#""md5":"{id}","#))
        }
    });
    let a = h.state_mut();
    a.iocs.look.net = Net::mock(m.port);
    a.iocs.keys = keys();
    // Internal values listed too: they still do not leave.
    a.tabs[0].iocs.hide_internal = false;
    h.run_steps(2);
    assert_eq!(h.state().tabs[0].iocs.order.len(), 8);
    click(&mut h, "Check 2 IPs at AbuseIPDB");
    // The question comes first; nothing left yet.
    assert!(m.lines().is_empty());
    click(&mut h, "Cancel");
    assert!(m.lines().is_empty());
    click(&mut h, "Check 2 IPs at AbuseIPDB");
    click(&mut h, "Send 2 values to AbuseIPDB");
    wait(&mut h, |a| a.iocs.look.runs[0].is_none());
    assert_eq!(h.state().settings.lookups.agreed, [true, false]);
    click(&mut h, "Check 5 values at VirusTotal");
    click(&mut h, "Send 5 values to VirusTotal");
    wait(&mut h, |a| a.iocs.look.runs[1].is_none());
    let lines = m.lines();
    assert_eq!(lines.len(), 7, "{lines:?}");
    for no in ["10.0.0.5", "contoso", "bob", "%40", "ws1", "a.csv", KEY] {
        assert!(!lines.iter().any(|l| l.contains(no)), "{no}: {lines:?}");
    }
    let look = &h.state().iocs.look;
    let r = look.get(Service::AbuseIpdb, "1.1.1.1").unwrap();
    assert!(matches!(&r.outcome, Outcome::Abuse(a) if a.score == 90));
    // Nothing is asked twice, unless one says so.
    assert_eq!(h.state().tabs[0].iocs.ready, [0, 0]);
    h.state_mut().tabs[0].iocs.search = "11.1".into();
    h.run_steps(2);
    let p = cell(&h, 0, Col::Value);
    button(&mut h, p, egui::PointerButton::Secondary);
    click(&mut h, "Check again at AbuseIPDB");
    wait(&mut h, |a| a.iocs.look.runs[0].is_none());
    assert_eq!(m.lines().len(), 8);
}

#[test]
fn a_key_is_saved_from_the_settings_and_written_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    click(&mut h, "Add VirusTotal key…");
    let field = h.get_all_by_label("API key").last().unwrap();
    field.focus();
    h.run_steps(2);
    h.event(egui::Event::Text(KEY.into()));
    h.run_steps(2);
    // Masked on screen.
    assert!(h.query_by_label_contains(KEY).is_none());
    assert!(h.query_by_value(KEY).is_none());
    key(&mut h, Modifiers::NONE, Key::Enter);
    wait(&mut h, |a| !a.iocs.keys.busy());
    h.get_by_label("A key is saved.");
    let a = h.state();
    assert_eq!(a.settings.lookups.key_saved, [false, true]);
    let json = serde_json::to_string(&a.settings).unwrap();
    assert!(!json.contains(KEY));
    let session = serde_json::to_string(&crate::session::capture(&a.tabs[0])).unwrap();
    assert!(!session.contains(KEY) && !session.contains("1.1.1.1"));
    let source = a.iocs.keys.source();
    let k = source.get(Service::VirusTotal).unwrap().unwrap();
    assert_eq!(k.expose(), KEY);
}

#[test]
fn columns_sort_both_ways() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let first = |h: &Harness<'static, App>| shown(h.state())[0].clone();
    for (col, desc, want) in [
        (Col::Value, false, "1.1.1.1"),
        (Col::Kind, true, "bob@evil.com"),
        (Col::Events, true, "1.1.1.1"),
        (Col::First, false, "1.1.1.1"),
        (Col::First, true, "44d88612fea8a8f36de82e1278abb02f"),
        (Col::Last, true, "1.1.1.1"),
        (Col::Abuse, true, "1.1.1.1"),
        (Col::Note, true, "1.1.1.1"),
    ] {
        h.state_mut().tabs[0].iocs.sort = (col, desc);
        h.run_steps(2);
        assert_eq!(first(&h), want, "{col:?} {desc}");
    }
    // A header click.
    let g = &h.state().tabs[0].iocs.grid;
    let (x0, x1) = g.col_x[Col::Value as usize];
    let p = egui::pos2((x0 + x1) / 2.0, g.header_y);
    button(&mut h, p, egui::PointerButton::Primary);
    assert_eq!(h.state().tabs[0].iocs.sort, (Col::Value, false));
    let l = h.state().tabs[0].iocs.list.clone().unwrap();
    assert!(l.items.iter().any(|i| i.kind == Kind::Email));
}

/// Looking around a time sets the IOC filter aside like any other, and the
/// events of an IOC are all of them, not those of the window.
#[test]
fn around_a_time_and_back_with_an_ioc_filter() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = listed(dir.path(), Settings::default());
    let ip = at(h.state(), "1.1.1.1");
    let events = h.state().tabs[0].iocs.list.as_ref().unwrap().items[ip as usize].count() as usize;
    h.state_mut().iocs_events(&[ip]);
    wait(&mut h, |a| a.tabs[0].view.len() as usize == events);
    // Every row of the sample is within a minute.
    h.state_mut().tabs[0].grid.selected = Some(0);
    key(&mut h, Modifiers::COMMAND, Key::E);
    wait(&mut h, |a| a.tabs[0].view.len() == 10);
    assert!(h.state().tabs[0].iocs.focus.is_none());
    h.get_by_label(crate::around::KEEP).click();
    wait(&mut h, |a| a.tabs[0].view.len() as usize == events);
    key(&mut h, Modifiers::COMMAND | Modifiers::SHIFT, Key::E);
    wait(&mut h, |a| a.tabs[0].view.len() as usize == events);
    assert!(h.state().tabs[0].iocs.focus.is_some(), "the filter is back");
    // From inside the window: all the events of another one.
    key(&mut h, Modifiers::COMMAND, Key::E);
    wait(&mut h, |a| a.tabs[0].around.is_some());
    // In front of the grid, the list has no time to look around.
    h.state_mut().open_iocs();
    h.run_steps(2);
    key(&mut h, Modifiers::COMMAND | Modifiers::SHIFT, Key::E);
    assert!(h.state().tabs[0].around.is_some(), "not from the list");
    let evil = at(h.state(), "evil.com");
    let n = h.state().tabs[0].iocs.list.as_ref().unwrap().items[evil as usize].count() as usize;
    h.state_mut().iocs_events(&[evil]);
    wait(&mut h, |a| a.tabs[0].view.len() as usize == n);
    assert!(h.state().tabs[0].around.is_none());
}
