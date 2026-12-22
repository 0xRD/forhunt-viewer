//! Bugs found by the review of 0.13.0, kept from coming back.

use std::path::Path;
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::{By, NodeT, Queryable};
use fhv_engine::filter::Op;
use fhv_engine::time::Order;

use crate::app::App;
use crate::rules::{self, Rule};
use crate::settings::Settings;
use crate::tab::Tab;

type H = Harness<'static, App>;

fn open_with(dir: &Path, csv: &[u8], settings: Settings) -> H {
    let p = dir.join("t.csv");
    std::fs::write(&p, csv).unwrap();
    let cache = dir.join("cache");
    let mut h = Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, vec![p.clone()], settings.clone(), cache.clone()));
    idle(&mut h);
    h
}

fn open(dir: &Path, csv: &[u8]) -> H {
    open_with(dir, csv, Settings::default())
}

fn idle(h: &mut H) {
    let t0 = Instant::now();
    loop {
        h.step();
        let t = &h.state().tabs[0];
        if t.ready() && t.job.is_none() && !t.pending && t.changed_at.elapsed().as_millis() > 300 {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    h.run_steps(3);
}

fn tab(h: &mut H) -> &mut Tab {
    &mut h.state_mut().tabs[0]
}

/// Rows a rule colors on screen, and rows the engine gives the condition.
fn colored(csv: &str, when: &str, n: u64) -> (Vec<u64>, Vec<u64>) {
    let d = tempfile::tempdir().unwrap();
    let s = Settings {
        coloring_rules: vec![Rule {
            when: when.into(),
            ..Rule::default()
        }],
        ..Settings::default()
    };
    let h = open_with(d.path(), csv.as_bytes(), s);
    let t = &h.state().tabs[0];
    assert!(t.colors.errors().iter().all(Option::is_none));
    let e = rules::rule_expr(t, when).unwrap().unwrap();
    let want = t.engine.eval(&e).unwrap().iter().map(u64::from).collect();
    (
        (0..n)
            .filter(|&r| rules::row_color(t, r).is_some())
            .collect(),
        want,
    )
}

#[test]
fn rules_see_the_whole_cell() {
    let long = "x".repeat(5000);
    let csv = format!("Id,Payload\n1,{long} mimikatz\n2,{long} calm\n3,mimikatz\n4,calm\n");
    let mut bad = Vec::new();
    for w in [
        "Payload contains mimikatz",
        "Payload not contains mimikatz",
        "Payload endswith calm",
    ] {
        let (got, want) = colored(&csv, w, 4);
        if got != want {
            bad.push(w);
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn negative_rules_on_any_column_match_the_filter() {
    let csv = "Id,User,Msg\n1,bob,hello\n2,alice,bob logged on\n3,,x\n4,carol,y\n";
    let mut bad = Vec::new();
    for w in [
        "* not contains bob",
        "* != bob",
        "* not in (bob, x)",
        "* is not blank",
        "* is blank",
        "* contains bob",
    ] {
        let (got, want) = colored(csv, w, 4);
        if got != want {
            bad.push(w);
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn date_order_set_while_a_sort_ends_is_applied() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,Date\n");
    for i in 0..500 {
        s.push_str(&format!(
            "{i},{:02}/{:02}/2024 10:00:00\n",
            1 + i % 12,
            1 + (i * 5) % 12
        ));
    }
    let mut h = open(d.path(), s.as_bytes());
    let t = tab(&mut h);
    t.sort = vec![fhv_engine::SortKey {
        col: 1,
        desc: false,
    }];
    t.requery();
    std::thread::sleep(Duration::from_millis(300));
    t.poll("UTC");
    assert!(t.job.is_some());
    std::thread::sleep(Duration::from_millis(500)); // the sort has ended, its result waits
    t.set_date_order(1, Some(Order::Dmy));
    idle(&mut h);
    let t = tab(&mut h);
    let got: Vec<u32> = t.view.iter().collect();
    let want: Vec<u32> = fhv_engine::view::run(&t.engine, &t.query())
        .unwrap()
        .iter()
        .collect();
    assert!(got == want, "sorted with the day/month order of before");
}

#[test]
fn copy_works_after_a_cancelled_job() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User\n1,a\n2,b\n3,c\n");
    let t = tab(&mut h);
    t.search = "b".into();
    t.poll("UTC");
    std::thread::sleep(Duration::from_millis(300));
    t.poll("UTC");
    assert!(t.job.is_some());
    t.cancel_job(); // Esc
    let t0 = Instant::now();
    while t.job.is_some() && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(5));
        t.poll("UTC");
    }
    t.grid.cells.set((0, crate::tab::DC_FIRST));
    t.grid.cells.extend((2, crate::tab::DC_FIRST + 1));
    let look = crate::copyfmt::Look::default();
    let c = crate::copyfmt::copy(t, None, crate::copyfmt::Format::Tsv, ',', true, &look);
    assert!(c.is_some(), "{:?}", t.status);
}

#[test]
fn a_cancelled_search_shows_no_hits_of_another_text() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,User\n");
    for i in 0..400_000 {
        s.push_str(&format!("{i},user{} some text to read {i}\n", i % 7));
    }
    let mut h = open(d.path(), s.as_bytes());
    tab(&mut h).search = "user1".into();
    idle(&mut h);
    let t = tab(&mut h);
    t.search = "zzz-not-there".into();
    t.poll("UTC");
    t.changed_at = Instant::now() - Duration::from_secs(1);
    t.poll("UTC");
    assert!(t.job.is_some());
    t.cancel_job(); // Esc
    idle(&mut h);
    let t = tab(&mut h);
    assert_eq!(t.find_hit(true), None);
    assert!(
        t.hits_in_view.is_none() || t.hits_in_view == Some(0),
        "hits of user1 shown for zzz-not-there"
    );
}

#[test]
fn a_session_says_which_filters_it_could_not_restore() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User,Msg\n1,a,x\n2,b,y\n3,c,z\n");
    let t = tab(&mut h);
    t.filters[1].conds.push(Op::Equals("a".into()));
    t.order = vec![0, 2]; // User hidden
    t.requery();
    idle(&mut h);
    assert_eq!(tab(&mut h).view.len(), 1);
    let s = crate::session::capture(tab(&mut h));
    let d2 = tempfile::tempdir().unwrap();
    // Same length, another header.
    let mut h2 = open(d2.path(), b"Id,Uzer,Msg\n1,a,x\n2,b,y\n3,c,z\n");
    let w = crate::session::apply(tab(&mut h2), &s);
    idle(&mut h2);
    assert!(
        !w.is_empty(),
        "the filter on User is dropped without a word"
    );
}

#[test]
fn a_session_keeps_the_header_choice_its_tags_depend_on() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User\n1,a\n2,b\n3,c\n");
    h.state_mut().reopen_with(0, false, b',');
    idle(&mut h);
    let t = tab(&mut h);
    assert_eq!(t.table.row_fields(2).unwrap()[1], "b");
    t.toggle_tag(2);
    let s = crate::session::capture(t);
    let json = serde_json::to_string(&s).unwrap();
    let s: crate::session::Session = serde_json::from_str(&json).unwrap();
    h.state_mut().tabs.clear();
    h.state_mut().apply_session(&s);
    idle(&mut h);
    let t = tab(&mut h);
    let r = *t.tags.keys().next().unwrap();
    let f = t.table.row_fields(r as u64).unwrap();
    assert_eq!(f[1], "b", "the tag moved to another row");
}

#[test]
fn sessions_tell_columns_of_the_same_name_apart() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User,User\n1,a,x\n2,b,a\n3,a,y\n");
    let t = tab(&mut h);
    t.filters[2].conds.push(Op::Equals("a".into()));
    t.requery();
    idle(&mut h);
    let want: Vec<u32> = tab(&mut h).view.iter().collect();
    let s = crate::session::capture(tab(&mut h));
    crate::session::apply(tab(&mut h), &s);
    idle(&mut h);
    let got: Vec<u32> = tab(&mut h).view.iter().collect();
    assert_eq!(got, want);
}

#[test]
fn any_column_times_are_read_in_the_display_zone() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Time,Empty\n");
    for i in 0..24 {
        s.push_str(&format!("2024-01-10 {i:02}:00:00,\n"));
    }
    let mut h = open(d.path(), s.as_bytes());
    h.state_mut().set_tz("America/New_York");
    idle(&mut h);
    let mut got = Vec::new();
    for q in [
        "Time >= \"2024-01-10 10:00:00\"",
        "* >= \"2024-01-10 10:00:00\"",
    ] {
        let r = crate::querybar::apply(tab(&mut h), q, false);
        idle(&mut h);
        got.push((r.is_ok(), tab(&mut h).view.len()));
    }
    assert_eq!(got[0], got[1]);
}

#[test]
fn detail_pane_follows_a_new_delimiter() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"A;B,C;D\n1;2,3;4\n5;6,7;8\n");
    h.state_mut().settings.detail_pane = true;
    let values = |h: &H| -> Vec<String> {
        // Each field is in the tree twice (the field and its text).
        let mut v: Vec<String> = h
            .query_all(By::new().predicate(|n| n.value().is_some()))
            .filter_map(|n| n.accesskit_node().value())
            .filter(|v| ["1;2", "3;4", "1", "2,3", "4"].contains(&v.as_str()))
            .collect();
        v.dedup();
        v
    };
    h.state_mut().reopen_with(0, true, b',');
    idle(&mut h);
    tab(&mut h).grid.selected = Some(0);
    h.run_steps(5);
    let a = values(&h);
    h.state_mut().reopen_with(0, true, b';');
    idle(&mut h);
    tab(&mut h).grid.selected = Some(0);
    h.run_steps(5);
    let b = values(&h);
    let row = h.state().tabs[0].table.row_fields(0).unwrap();
    assert_eq!(a, ["1;2", "3;4"]);
    assert_eq!(b, row, "the pane shows the fields of the old split");
}

#[test]
fn grid_does_not_show_other_rows_after_a_read_error() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,Text\n");
    for i in 0..5000 {
        s.push_str(&format!("{i},text number {i}\n"));
    }
    let mut h = open(d.path(), s.as_bytes());
    let shown = |h: &H| {
        let t = &h.state().tabs[0];
        {
            let top = t.grid.top as u64;
            (
                top,
                Some((top + 1).to_string()),
                t.rows.cell(top, 0).to_string(),
            )
        }
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(d.path().join("t.csv"))
        .unwrap()
        .set_len(2000)
        .unwrap();
    tab(&mut h).grid.top = 3000.0;
    h.run_steps(5);
    let (_, num, id) = shown(&h);
    assert!(
        id.is_empty() || Some((id.parse::<u64>().unwrap() + 1).to_string()) == num,
        "row {num:?} shows Id {id}"
    );
}

#[test]
fn copy_column_says_when_it_stops_at_a_million() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id\n");
    for i in 0..1_000_010 {
        s.push_str(&format!("{i}\n"));
    }
    let mut h = open(d.path(), s.as_bytes());
    tab(&mut h).start_copy_column(0);
    while h.state().tabs[0].job.is_some() {
        std::thread::sleep(Duration::from_millis(20));
        tab(&mut h).poll("UTC");
    }
    let st = tab(&mut h).status.clone().unwrap();
    assert!(
        st.contains("1,000,010") || st.contains("of") || st.contains("first"),
        "{st}"
    );
}

#[test]
fn csv_copy_of_one_column_keeps_blank_rows() {
    let mut out = String::new();
    for v in ["a", "", "b"] {
        crate::copyfmt::delimited(&mut out, ',', &[v.to_string()], "\n");
    }
    assert!(
        !out.contains("\n\n"),
        "a blank line is not a record: {out:?}"
    );
}

#[test]
fn a_cancelled_export_leaves_the_file_it_was_replacing() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,Msg\n");
    for i in 0..600_000 {
        s.push_str(&format!("{i},some text to write to the export {i}\n"));
    }
    let mut h = open(d.path(), s.as_bytes());
    let out = d.path().join("previous.csv");
    std::fs::write(&out, "earlier export").unwrap();
    let t = tab(&mut h);
    t.start_export(
        out.clone(),
        false,
        vec![0, 1],
        fhv_engine::export::Format::Csv,
    );
    t.cancel_job();
    while h.state().tabs[0].job.is_some() {
        std::thread::sleep(Duration::from_millis(5));
        tab(&mut h).poll("UTC");
    }
    let left = std::fs::read_to_string(&out);
    assert_eq!(left.ok().as_deref(), Some("earlier export"));
}

#[test]
fn a_range_in_an_or_reports_the_unreadable_cells() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Time,User\n");
    for i in 0..200 {
        s.push_str(&if i % 50 == 0 {
            "garbage,a\n".into()
        } else {
            format!("2024-01-10 10:{:02}:00,a\n", i % 60)
        });
    }
    let mut h = open(d.path(), s.as_bytes());
    let mut notes = Vec::new();
    for q in [
        "Time > \"2024-01-09\"",
        "(Time > \"2024-01-09\" OR User = zz)",
    ] {
        crate::querybar::apply(tab(&mut h), q, false).unwrap();
        idle(&mut h);
        notes.push((
            tab(&mut h).view.len(),
            h.query_all_by_label_contains("excluded").count(),
        ));
    }
    assert_eq!(notes[0], notes[1]);
}

const EVTX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/PowerShell.evtx");

fn app(cache: &Path, files: Vec<std::path::PathBuf>) -> H {
    let cache = cache.to_path_buf();
    Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, files.clone(), Settings::default(), cache.clone()))
}

fn wait(h: &mut H, done: impl Fn(&H) -> bool) {
    let t0 = Instant::now();
    while !done(h) {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.run_steps(3);
}

fn says(h: &H, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn saved(t: &Tab) -> crate::session::Session {
    let json = serde_json::to_string(&crate::session::capture(t)).unwrap();
    serde_json::from_str(&json).unwrap()
}

/// The session names the evidence: it is refused as a target as when it was
/// opened, and read again when the cache was emptied.
#[test]
fn a_session_of_evidence_still_knows_it() {
    use crate::app::refuse_target;
    let d = tempfile::tempdir().unwrap();
    let evtx = d.path().join("ev.evtx");
    std::fs::copy(EVTX, &evtx).unwrap();
    let cache = d.path().join("cache");
    let mut h = app(&cache, vec![evtx.clone()]);
    wait(&mut h, |h| h.state().tabs.len() == 1);
    idle(&mut h);
    tab(&mut h).set_note(3, "bad".into());
    let s = saved(tab(&mut h));
    let title = tab(&mut h).title();
    for emptied in [false, true] {
        if emptied {
            std::fs::remove_dir_all(&cache).unwrap();
        }
        let mut h = app(&cache, vec![]);
        h.state_mut().apply_session(&s);
        wait(&mut h, |h| h.state().tabs.len() == 1);
        idle(&mut h);
        let tabs = &h.state().tabs;
        assert!(refuse_target(tabs, &evtx).is_some(), "emptied: {emptied}");
        assert_eq!(tabs[0].title(), title);
        assert_eq!(tabs[0].tags.get(&3).map(String::as_str), Some("bad"));
        assert!(!says(&h, "tagged rows do not hold"));
    }
    // Without the evidence, it says which one is missing.
    std::fs::remove_dir_all(&cache).unwrap();
    std::fs::remove_file(&evtx).unwrap();
    let mut h = app(&cache, vec![]);
    h.state_mut().apply_session(&s);
    h.run_steps(3);
    assert!(h.state().tabs.is_empty());
    assert!(says(&h, "ev.evtx: not found"));
}

#[test]
fn a_session_says_when_tagged_rows_have_changed() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User\n1,a\n2,b\n3,c\n");
    tab(&mut h).toggle_tag(0);
    let s = saved(tab(&mut h));
    // Same size, the first two rows swapped.
    let mut h = open(d.path(), b"Id,User\n2,b\n1,a\n3,c\n");
    h.state_mut().apply_session(&s);
    idle(&mut h);
    assert!(says(&h, "1 of 1 tagged rows do not hold"));
}

#[test]
fn a_file_changed_while_open_says_so() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("t.csv");
    let look = crate::copyfmt::Look::default();
    let copy = |h: &mut H| {
        let t = tab(h);
        t.grid.cells.set((0, crate::tab::DC_FIRST));
        t.grid.cells.extend((1, crate::tab::DC_FIRST));
        crate::copyfmt::copy(t, None, crate::copyfmt::Format::Tsv, ',', false, &look)
    };
    let mut h = open(d.path(), b"Id,User\n1,a\n2,b\n");
    assert!(copy(&mut h).is_some());
    // More rows at the end.
    std::fs::write(&p, "Id,User\n1,a\n2,b\n3,c\n").unwrap();
    assert!(copy(&mut h).is_some());
    h.run_steps(2);
    assert!(says(&h, "has grown"));
    h.get_by_label("Reopen").click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(tab(&mut h).view.len(), 3);
    assert!(!says(&h, "has grown"));
    // Written over.
    std::fs::write(&p, "Id,User\n11,administrator\n22,b\n").unwrap();
    assert!(copy(&mut h).is_none(), "cells of rows that are not there");
    h.run_steps(2);
    assert!(says(&h, "was changed after it was opened"));
    let out = d.path().join("out.csv");
    tab(&mut h).start_export(out.clone(), false, vec![0], fhv_engine::export::Format::Csv);
    assert!(!out.exists() && tab(&mut h).job.is_none());
    // Opening it again reads it again.
    h.state_mut().open(&p);
    idle(&mut h);
    let t = tab(&mut h);
    assert_eq!(t.table.row_fields(0).unwrap(), ["11", "administrator"]);
}

#[test]
fn tagging_a_selection_twice_untags_it() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"Id,User\n1,a\n2,b\n3,c\n4,d\n");
    let t = tab(&mut h);
    t.grid.cells.set((0, crate::tab::DC_FIRST));
    t.grid.cells.extend((2, crate::tab::DC_FIRST));
    (t.grid.selected, t.grid.selected_col) = (Some(0), crate::tab::DC_FIRST);
    let press = |h: &mut H| {
        h.key_press_modifiers(eframe::egui::Modifiers::COMMAND, eframe::egui::Key::T);
        h.run_steps(2);
        tab(h).tags.keys().copied().collect::<Vec<_>>()
    };
    assert_eq!(press(&mut h), [0, 1, 2]);
    assert!(press(&mut h).is_empty());
    press(&mut h);
    tab(&mut h).set_note(1, "seen".into());
    assert_eq!(press(&mut h), [1], "the note is not lost");
}

#[test]
fn every_file_that_does_not_open_is_named() {
    let d = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    for n in ["a.zip", "b.zip"] {
        files.push(d.path().join(n));
        std::fs::write(d.path().join(n), b"PK\x03\x04 not a table").unwrap();
    }
    let mut h = app(&d.path().join("cache"), files);
    h.run_steps(3);
    assert!(says(&h, "a.zip") && says(&h, "b.zip"));
}

#[test]
fn times_with_an_offset_are_shown_in_utc() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(
        d.path(),
        b"Id,EventTime\n1,2024-03-31T19:21:00+02:00\n2,2024-03-31T18:00:00Z\n",
    );
    h.run_steps(2);
    let t = tab(&mut h);
    assert!(t.rows.cell(0, 1).starts_with("2024-03-31 17:21:00"));
    assert_eq!(t.rows.cell(1, 1), "2024-03-31T18:00:00Z");
}

#[test]
fn an_export_says_what_it_leaves_out() {
    let d = tempfile::tempdir().unwrap();
    let mut h = open(d.path(), b"a,b\n1,2\n3,4,hidden\n5\n");
    let out = d.path().join("out.csv");
    tab(&mut h).start_export(out, false, vec![0, 1], fhv_engine::export::Format::Csv);
    wait(&mut h, |h| h.state().tabs[0].job.is_none());
    let status = tab(&mut h).status.clone().unwrap();
    assert!(
        status.starts_with("Exported 3 rows") && status.contains("1 row with more fields"),
        "{status}"
    );
}
