//! "Show events around this time": the window, what it sets aside, and the
//! way back.

use std::path::Path;
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers, PointerButton, pos2};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use fhv_engine::SortKey;
use fhv_engine::filter::Op;
use fhv_engine::time;

use crate::app::App;
use crate::around::{self, Action, Pick};
use crate::settings::Settings;
use crate::tab::{DC_FIRST, Tab};

type H = Harness<'static, App>;

fn open_with(dir: &Path, csv: &str, settings: Settings) -> H {
    let p = dir.join("t.csv");
    std::fs::write(&p, csv).unwrap();
    let cache = dir.join("cache");
    let mut h = Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, vec![p.clone()], settings.clone(), cache.clone()));
    idle(&mut h);
    h
}

fn open(dir: &Path, csv: &str) -> H {
    open_with(dir, csv, Settings::default())
}

/// Until the rows shown are the answer to the query.
fn idle(h: &mut H) {
    let t0 = Instant::now();
    loop {
        h.step();
        let t = &h.state().tabs[0];
        if t.ready() && t.job.is_none() && !t.pending && t.shown() && t.place.is_none() {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    h.run_steps(2);
}

fn tab(h: &mut H) -> &mut Tab {
    &mut h.state_mut().tabs[0]
}

fn rows(h: &H) -> Vec<u32> {
    h.state().tabs[0].view.iter().collect()
}

fn go(h: &mut H, row: u32, col: usize, minutes: i64) {
    enter(h, row, col, minutes, false);
}

fn enter(h: &mut H, row: u32, col: usize, minutes: i64, keep: bool) {
    let t = tab(h);
    let m = around::moment(&t.engine, true, Some(row), Some(col)).unwrap();
    around::enter(t, m, Pick { minutes, keep });
    idle(h);
}

fn act(h: &mut H, a: Action) {
    around::apply(tab(h), a);
    idle(h);
}

fn selected_row(h: &H) -> Option<u32> {
    let t = &h.state().tabs[0];
    t.grid.selected.and_then(|l| t.row_at(l))
}

fn key(h: &mut H, m: Modifiers, k: Key) {
    h.key_press_modifiers(m, k);
    idle(h);
}

fn click_at(h: &mut H, p: egui::Pos2, button: PointerButton) {
    h.hover_at(p);
    h.run_steps(2);
    for pressed in [true, false] {
        h.event(egui::Event::PointerButton {
            pos: p,
            button,
            pressed,
            modifiers: Modifiers::NONE,
        });
        h.run_steps(2);
    }
    h.run_steps(3);
}

fn cell(h: &H, line: u64, col: usize) -> egui::Pos2 {
    let a = h.state();
    let g = &a.tabs[0].grid;
    let (x0, x1) = g.col_x[DC_FIRST + col];
    pos2(
        (x0 + x1) / 2.0,
        g.body.min.y + ((line as f64 - g.top) as f32 + 0.5) * a.style.row_h,
    )
}

fn hover_label(h: &mut H, label: &str) {
    let p = h.get_by_label_contains(label).rect().center();
    h.hover_at(p);
    // Tooltips and submenus open after a moment.
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(40));
        h.step();
    }
}

/// Two hours of events, one per 30 s, on two computers, not in time order.
fn events() -> String {
    let mut s = String::from("TimeCreated,EventId,Computer,User\n");
    for i in 0..240i64 {
        let k = i * 7 % 240;
        let ticks = 1_709_251_200 * time::TICKS_PER_SEC + k * 30 * time::TICKS_PER_SEC;
        s.push_str(&format!(
            "{},{},WS-0{},user{}\n",
            time::format(ticks, 0),
            4624 + k % 3,
            1 + k % 2,
            k % 5
        ));
    }
    s
}

/// Rows of [`events`] within `minutes` of row `r`, in time order.
fn expected(r: u32, minutes: i64) -> Vec<u32> {
    let k = |r: u32| r as i64 * 7 % 240;
    let mut v: Vec<u32> = (0..240)
        .filter(|&x| (k(x) - k(r)).abs() * 30 <= minutes * 60)
        .collect();
    v.sort_by_key(|&x| k(x));
    v
}

#[test]
fn bounds_are_included_to_the_last_decimal() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(
        dir.path(),
        "TimeCreated,What\n\
         2024-03-01 00:18:42.1234567,center\n\
         2024-03-01 00:23:42.1234568,100 ns late\n\
         2024-03-01 00:23:42.1234567,at +5 min\n\
         2024-03-01 00:13:42.1234567,at -5 min\n\
         2024-03-01 00:13:42.1234566,100 ns early\n\
         2024-03-01 00:18:42.1234567,same time later in the file\n",
    );
    go(&mut h, 0, 0, 5);
    assert_eq!(rows(&h), [3, 0, 5, 2], "ties keep the file order");
    assert_eq!(selected_row(&h), Some(0));
    // The other row of that time: same rows, its own selection.
    go(&mut h, 5, 0, 5);
    assert_eq!(rows(&h), [3, 0, 5, 2]);
    assert_eq!(selected_row(&h), Some(5));
}

#[test]
fn any_date_format_and_declared_zone() {
    let filetime = |t: i64| (t + 11_644_473_600 * time::TICKS_PER_SEC).to_string();
    let t0 = 1_709_251_200 * time::TICKS_PER_SEC;
    let m = 60 * time::TICKS_PER_SEC;
    let near = [t0 - 5 * m - 1, t0 - 5 * m, t0, t0 + 5 * m, t0 + 5 * m + 1];
    let ft: Vec<String> = near.iter().map(|&t| filetime(t)).collect();
    // (cells, format set by hand, rows in the window around row 2)
    let cases: Vec<(Vec<String>, Option<&str>, Vec<u32>)> = vec![
        (ft, None, vec![1, 2, 3]),
        // Offsets: the instants count, not the clocks.
        (
            [
                "2024-03-01T01:54:59+02:00",
                "2024-03-01T01:55:00+02:00",
                "2024-03-01T00:00:00Z",
                "2024-02-29T19:05:00-05:00",
                "2024-03-01T00:04:00+01:00",
            ]
            .map(String::from)
            .to_vec(),
            None,
            vec![1, 2, 3],
        ),
        // Unix milliseconds.
        (
            [
                "1709250899999",
                "1709250900000",
                "1709251200000",
                "1709251500000",
                "1709251500001",
            ]
            .map(String::from)
            .to_vec(),
            None,
            vec![1, 2, 3],
        ),
        // Day first, set by hand: month first, row 3 would be months away.
        (
            [
                "02/03/2024 11:54:59",
                "02/03/2024 11:55:00",
                "02/03/2024 12:00:00",
                "02/03/2024 12:05:00",
                "03/02/2024 12:00:00",
            ]
            .map(String::from)
            .to_vec(),
            Some("text;order=dmy"),
            vec![1, 2, 3],
        ),
        // Written in Paris over the end of summer time: 02:58 is CEST (the
        // earlier instant), 03:03 CET is 65 minutes after it.
        (
            [
                "2025-10-26 02:52:59",
                "2025-10-26 02:53:00",
                "2025-10-26 02:58:00",
                "2025-10-26 02:59:59",
                "2025-10-26 03:03:00",
            ]
            .map(String::from)
            .to_vec(),
            Some("text;tz=Europe/Paris"),
            vec![1, 2, 3],
        ),
    ];
    for (cells, format, want) in cases {
        let dir = tempfile::tempdir().unwrap();
        let csv = format!(
            "When_time,N\n{}",
            cells
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{c},{i}\n"))
                .collect::<String>()
        );
        let mut h = open(dir.path(), &csv);
        if let Some(f) = format {
            let kind = crate::session::kind_from_spec(f).unwrap();
            tab(&mut h).set_kind(0, Some(kind));
            idle(&mut h);
        }
        go(&mut h, 2, 0, 5);
        assert_eq!(rows(&h), want, "{cells:?}");
    }
}

#[test]
fn clock_changes_of_the_display_zone_do_not_move_the_window() {
    let dir = tempfile::tempdir().unwrap();
    // 02:00 to 03:00 happens twice in Paris that night.
    let mut s = String::from("TimeCreated,N\n");
    for i in 0..19 {
        let t = 1_761_433_200 + i * 600; // 2025-10-25 23:00 UTC
        s.push_str(&format!(
            "{},{i}\n",
            time::format(t * time::TICKS_PER_SEC, 0)
        ));
    }
    let settings = Settings {
        tz: "Europe/Paris".into(),
        ..Settings::default()
    };
    let mut h = open_with(dir.path(), &s, settings);
    // 00:40 UTC is 02:40 CEST, 20 minutes before the clocks go back.
    go(&mut h, 10, 0, 30);
    assert_eq!(rows(&h), (7..=13).collect::<Vec<u32>>());
    h.get_by_label_contains("Around 2025-10-26 02:40:00 +02:00");
    // The same instants in another zone.
    h.state_mut().set_tz("UTC");
    idle(&mut h);
    assert_eq!(rows(&h), (7..=13).collect::<Vec<u32>>());
    h.get_by_label_contains("Around 2025-10-26 00:40:00 UTC");
}

#[test]
fn times_that_do_not_read_are_left_out_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from("TimeCreated,EventId\n");
    for i in 0..60 {
        s.push_str(&format!("2024-03-01 00:{i:02}:00,{i}\n"));
    }
    s.push_str(",60\nnot a date,61\n");
    let mut h = open(dir.path(), &s);
    go(&mut h, 30, 1, 5);
    assert_eq!(rows(&h), (25..=35).collect::<Vec<u32>>());
    h.get_by_label_contains("[1 cells not dates, 1 blank: excluded]");

    // Those rows have no time to look around: the menu says why.
    act(&mut h, Action::Back);
    let engine = h.state().tabs[0].engine.clone();
    let why = |r, c| around::moment(&engine, true, Some(r), Some(c)).unwrap_err();
    assert_eq!(why(60, 1), "TimeCreated is blank in this row");
    assert!(why(61, 0).contains("cannot be read as a time: not a date"));
    let t = tab(&mut h);
    t.grid.top = 61.0;
    h.run_steps(3);
    let p = cell(&h, 60, 1);
    click_at(&mut h, p, PointerButton::Secondary);
    let e = h.get_by_label_contains(around::MENU);
    assert!(e.accesskit_node().is_disabled());
    hover_label(&mut h, around::MENU);
    h.get_by_label_contains("TimeCreated is blank in this row");
    // And the shortcut says it in the status bar.
    key(&mut h, Modifiers::NONE, Key::Escape);
    key(&mut h, Modifiers::COMMAND, around::KEY);
    assert!(h.state().tabs[0].around.is_none());
    let status = h.state().tabs[0].status.clone().unwrap();
    assert!(status.contains("TimeCreated is blank"), "{status}");
}

#[test]
fn a_file_without_times_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), "User,Note\nann,a\nbob,b\n");
    let p = cell(&h, 0, 0);
    click_at(&mut h, p, PointerButton::Secondary);
    hover_label(&mut h, around::MENU);
    h.get_by_label_contains("no column of this file is read as times");
}

#[test]
fn never_as_a_filetime_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from("LastLogonTime,User\n");
    for i in 0..300 {
        s.push_str(&format!("{},u{i}\n", 133_537_700_961_234_567i64 + i));
    }
    s.push_str("9223372036854775807,never\n");
    let h = open(dir.path(), &s);
    let engine = &h.state().tabs[0].engine;
    assert!(matches!(engine.kind(0), fhv_engine::columns::Kind::Time(_)));
    assert!(around::moment(engine, true, Some(300), None).is_err());
}

#[test]
fn back_restores_everything() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    t.toggle_tag(11);
    t.filters[3].quick = "user".into();
    t.filters[1].conds.push(Op::NotEquals("4625".into()));
    t.sort = vec![
        SortKey { col: 1, desc: true },
        SortKey {
            col: 3,
            desc: false,
        },
    ];
    crate::querybar::apply(
        t,
        "EventId != 4625 AND User contains user AND (Computer = WS-01 OR User = user2)",
        false,
    )
    .unwrap();
    t.search = "ws-0".into();
    t.search_filter = true;
    idle(&mut h);
    let t = tab(&mut h);
    t.grid.selected = Some(70);
    t.grid.selected_col = DC_FIRST + 3;
    t.grid.clear_ranges();
    t.grid.top = 41.0;
    t.query.text = "User = half typed".into();
    t.query.dirty = true;
    h.run_steps(2);
    let keep = |h: &H| {
        let t = &h.state().tabs[0];
        (
            serde_json::to_string(&crate::session::capture(t)).unwrap(),
            rows(h),
            (t.grid.top, t.grid.selected, t.grid.selected_col),
            t.grid.cells.clone(),
            (t.query.text.clone(), t.query.dirty),
            t.excluded.clone(),
        )
    };
    let before = keep(&h);
    let r = selected_row(&h).unwrap();

    go(&mut h, r, 3, 5);
    assert_eq!(rows(&h), expected(r, 5), "no filter hides anything");
    assert_eq!(selected_row(&h), Some(r));
    let t = &h.state().tabs[0];
    assert_eq!(t.search, "ws-0", "still highlighted");
    assert!(!t.search_filter);
    assert!(t.query.text.is_empty(), "{}", t.query.text);

    // Things change in there; none of it leaks out.
    let t = tab(&mut h);
    t.filters[2].filter_value("WS-01".into(), false);
    t.sort.clear();
    t.search = "other".into();
    t.requery();
    idle(&mut h);
    act(&mut h, Action::Width(30));
    let generation = h.state().tabs[0].view_gen();
    act(&mut h, Action::Back);
    assert_eq!(keep(&h), before);
    assert_eq!(
        h.state().tabs[0].view_gen(),
        generation + 1,
        "the rows of before are shown at once, not computed again"
    );
}

#[test]
fn back_to_a_grouped_view() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    t.grid.frozen = DC_FIRST + 2;
    t.groups.hide_cols = true;
    crate::groups::apply(t, crate::groups::Action::Add(1));
    idle(&mut h);
    let t = tab(&mut h);
    let line = t.reveal_pos(100);
    t.grid.selected = Some(line);
    t.grid.clear_ranges();
    h.run_steps(2);
    let keep = |h: &H| {
        let t = &h.state().tabs[0];
        (
            (t.order.clone(), t.grid.frozen, t.grid.top, t.grid.selected),
            t.line_count(),
            t.groups.flipped.clone(),
            t.groups.levels.clone(),
        )
    };
    let before = keep(&h);
    let r = selected_row(&h).unwrap();
    go(&mut h, r, 0, 5);
    let t = &h.state().tabs[0];
    assert!(t.groups.lines.is_none(), "a flat timeline");
    assert_eq!(t.order, [0, 1, 2, 3], "the grouped column is back");
    assert_eq!(rows(&h), expected(r, 5));
    act(&mut h, Action::Back);
    assert_eq!(keep(&h), before);
}

#[test]
fn back_after_the_tags_changed() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    for r in [3, 40, 90] {
        t.toggle_tag(r);
    }
    t.tagged_only = true;
    t.requery();
    idle(&mut h);
    tab(&mut h).grid.selected = Some(2);
    go(&mut h, 90, 0, 1);
    assert_eq!(rows(&h), expected(90, 1));
    // Tagged while looking around: part of the tagged rows on return.
    let other = expected(90, 1)[0];
    tab(&mut h).toggle_tag(other);
    act(&mut h, Action::Back);
    let mut want = vec![3, 40, 90, other];
    want.sort();
    assert_eq!(rows(&h), want);
    assert_eq!(selected_row(&h), Some(90), "by row, not by position");
}

#[test]
fn again_from_inside_and_added_filters() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), false);
    t.requery();
    idle(&mut h);
    let before = rows(&h);
    let r = before[20];
    go(&mut h, r, 0, 30);
    // An added filter combines with the window.
    let t = tab(&mut h);
    t.filters[2].filter_value("WS-01".into(), true);
    t.requery();
    idle(&mut h);
    let ws2 =
        |v: Vec<u32>| -> Vec<u32> { v.into_iter().filter(|r| r * 7 % 240 % 2 == 1).collect() };
    assert_eq!(rows(&h), ws2(expected(r, 30)));
    // From there around another row: the filter stays, the window moves.
    let r2 = *rows(&h).last().unwrap();
    go(&mut h, r2, 0, 5);
    assert_eq!(rows(&h), ws2(expected(r2, 5)));
    // Clear filters removes what was added, not the window.
    h.get_by_label("Clear filters").click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), expected(r2, 5));
    assert!(h.query_by_label("Clear filters").is_none());
    // Back is the view before the first one.
    h.get_by_label(around::BACK).click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), before);
    assert!(h.state().tabs[0].around.is_none());
}

/// Rows of `v` with EventId 4624 in [`events`].
fn id_4624(v: Vec<u32>) -> Vec<u32> {
    v.into_iter().filter(|r| r * 7 % 240 % 3 == 0).collect()
}

/// The filters in force can apply in the window too (#50).
#[test]
fn the_filters_can_be_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), false);
    t.sort = vec![SortKey { col: 3, desc: true }];
    t.requery();
    idle(&mut h);
    let keep = |h: &H| {
        let t = &h.state().tabs[0];
        let s = serde_json::to_string(&crate::session::capture(t)).unwrap();
        (s, rows(h), t.grid.selected, t.grid.top)
    };
    let r = rows(&h)[20];
    tab(&mut h).grid.selected = Some(20);
    h.run_steps(2);
    let before = keep(&h);

    enter(&mut h, r, 0, 30, true);
    assert_eq!(rows(&h), id_4624(expected(r, 30)), "in time order");
    assert_eq!(selected_row(&h), Some(r));
    // They are not filters of this view: no chip, nothing to clear.
    assert!(h.query_by_label("Clear filters").is_none());
    // The marker says it, names them, and switches.
    hover_label(&mut h, around::KEEP);
    h.get_by_label_contains("EventId in (4624)");
    h.get_by_label(around::KEEP).click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), expected(r, 30));
    h.get_by_label(around::KEEP).click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), id_4624(expected(r, 30)));

    // With filters added here, a width and another row.
    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), true);
    t.requery();
    idle(&mut h);
    assert!(rows(&h).is_empty(), "both apply");
    h.get_by_label("Clear the filters added here").click();
    h.run_steps(2);
    idle(&mut h);
    act(&mut h, Action::Width(5));
    assert_eq!(rows(&h), id_4624(expected(r, 5)));
    let r2 = *rows(&h).last().unwrap();
    let line = rows(&h).len() as u64 - 1;
    tab(&mut h).grid.selected = Some(line);
    key(&mut h, Modifiers::COMMAND, around::KEY);
    assert_eq!(rows(&h), id_4624(expected(r2, 5)), "still kept");
    act(&mut h, Action::Back);
    assert_eq!(keep(&h), before);
}

#[test]
fn kept_filters_follow_tags_and_time_zone() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let near = expected(90, 5);
    let t = tab(&mut h);
    t.toggle_tag(90);
    t.toggle_tag(near[0]);
    t.tagged_only = true;
    t.requery();
    idle(&mut h);
    enter(&mut h, 90, 0, 5, true);
    assert_eq!(rows(&h), [near[0], 90]);
    tab(&mut h).toggle_tag(near[1]);
    idle(&mut h);
    assert_eq!(rows(&h), [near[0], near[1], 90]);
    act(&mut h, Action::Back);

    // The search and a time as written in the display zone.
    let t = tab(&mut h);
    t.tagged_only = false;
    t.search = "ws-01".into();
    t.search_filter = true;
    t.filters[0].conds = vec![Op::Ge("2024-03-01 01:00:00".into())];
    t.requery();
    idle(&mut h);
    let all = expected(0, 240);
    let from = |k: usize| -> Vec<u32> { all[k..].iter().copied().step_by(2).collect() };
    let center = all[120];
    enter(&mut h, center, 0, 30, true);
    assert_eq!(rows(&h), from(120)[..=30]);
    // 01:00 in Paris is 00:00 UTC, before the window.
    h.state_mut().set_tz("Europe/Paris");
    idle(&mut h);
    assert_eq!(rows(&h), from(60)[..=60]);
}

/// A row the kept filters leave out, alone: the way out is not "clear".
#[test]
fn nothing_matches_the_kept_filters() {
    let dir = tempfile::tempdir().unwrap();
    let csv = "TimeCreated,User\n2024-03-01 00:00:00,ann\n2024-03-01 09:00:00,bob\n";
    let mut h = open(dir.path(), csv);
    let t = tab(&mut h);
    t.filters[1].filter_value("ann".into(), false);
    t.requery();
    idle(&mut h);
    enter(&mut h, 1, 0, 5, true);
    assert!(rows(&h).is_empty());
    h.get_by_label("Show every event of this time").click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), [1]);
    act(&mut h, Action::Back);
    assert_eq!(rows(&h), [0]);
}

#[test]
fn the_menu_offers_to_keep_filters_when_there_are() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let menu = |h: &mut H| {
        let p = cell(h, 6, 3);
        click_at(h, p, PointerButton::Secondary);
        hover_label(h, around::MENU);
    };
    menu(&mut h);
    h.get_by_label_contains("± 5 minutes");
    assert!(h.query_by_label_contains("my filters kept").is_none());
    key(&mut h, Modifiers::NONE, Key::Escape);
    key(&mut h, Modifiers::NONE, Key::Escape);
    // Nothing to keep: no box, even if asked for.
    enter(&mut h, 6, 0, 5, true);
    assert!(h.query_by_label(around::KEEP).is_none());
    assert!(!h.state().tabs[0].around.as_ref().unwrap().keep);
    act(&mut h, Action::Back);

    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), false);
    t.grid.top = 0.0;
    t.requery();
    idle(&mut h);
    let r = rows(&h)[6];
    menu(&mut h);
    let p = h
        .get_by_label_contains("± 1 minute, my filters kept")
        .rect();
    click_at(&mut h, p.center(), PointerButton::Primary);
    idle(&mut h);
    assert_eq!(rows(&h), id_4624(expected(r, 1)));
    act(&mut h, Action::Back);
    // The shortcut shows every event, unless the view shown does not.
    key(&mut h, Modifiers::COMMAND, around::KEY);
    assert_eq!(rows(&h), expected(r, 5));
}

/// Types `text` in the dialog of another width and presses Enter.
fn type_width(h: &mut H, text: &str) {
    h.run_steps(3);
    // The text there is selected: typing replaces it.
    h.event(egui::Event::Text(text.into()));
    h.run_steps(2);
    h.key_press(Key::Enter);
    h.run_steps(3);
    idle(h);
}

#[test]
fn another_duration() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), false);
    t.requery();
    idle(&mut h);
    let before = rows(&h);
    let r = before[6];
    let p = cell(&h, 6, 3);
    click_at(&mut h, p, PointerButton::Secondary);
    hover_label(&mut h, around::MENU);
    let p = h.get_by_label_contains(around::OTHER).rect().center();
    click_at(&mut h, p, PointerButton::Primary);
    h.run_steps(3);
    assert_eq!(rows(&h), before, "nothing before it is typed");
    // An hour is what it offers.
    h.key_press(Key::Enter);
    h.run_steps(3);
    idle(&mut h);
    assert_eq!(rows(&h), expected(r, 60));
    assert_eq!(selected_row(&h), Some(r));
    h.get_by_label("± 1 h");

    // From the marker; what cannot be read says so and stays open.
    h.get_by_label("Other…").click();
    type_width(&mut h, "soon");
    h.get_by_label_contains("Type minutes, hours or days");
    assert_eq!(rows(&h), expected(r, 60));
    h.key_press(Key::Escape);
    h.run_steps(3);
    assert!(h.state().tabs[0].around_ask.is_none());
    h.get_by_label("Other…").click();
    type_width(&mut h, "0h12");
    assert_eq!(rows(&h), expected(r, 12));
    h.get_by_label("± 12 min");
    assert!(h.query_by_label("± 1 h").is_none());
    act(&mut h, Action::Keep(true));
    assert_eq!(rows(&h), id_4624(expected(r, 12)));
    // The shortcut and a session keep the width.
    let json = serde_json::to_string(&crate::session::capture(&h.state().tabs[0])).unwrap();
    key(&mut h, Modifiers::COMMAND, around::KEY);
    assert_eq!(rows(&h), id_4624(expected(r, 12)));
    act(&mut h, Action::Back);
    assert_eq!(rows(&h), before);
    let s: crate::session::Session = serde_json::from_str(&json).unwrap();
    crate::session::apply(tab(&mut h), &s);
    idle(&mut h);
    idle(&mut h);
    assert_eq!(rows(&h), id_4624(expected(r, 12)));

    // The box of the dialog keeps the filters.
    act(&mut h, Action::Back);
    let t = tab(&mut h);
    let m = around::moment(&t.engine, true, Some(r), None).unwrap();
    around::open(t, m, around::Choice::Other);
    h.run_steps(3);
    h.get_by_label(around::KEEP).click();
    h.run_steps(2);
    h.get_by_label("Show").click();
    h.run_steps(3);
    idle(&mut h);
    assert_eq!(rows(&h), id_4624(expected(r, 60)));
}

#[test]
fn only_the_same_computer() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    go(&mut h, 10, 0, 5);
    h.get_by_label("Only WS-01").click();
    h.run_steps(2);
    idle(&mut h);
    let even =
        |v: Vec<u32>| -> Vec<u32> { v.into_iter().filter(|r| r * 7 % 240 % 2 == 0).collect() };
    assert_eq!(rows(&h), even(expected(10, 5)));
    act(&mut h, Action::Width(30));
    assert_eq!(rows(&h), even(expected(10, 30)), "kept when widened");
    act(&mut h, Action::Host(false));
    assert_eq!(rows(&h), expected(10, 30));

    // Nothing to choose in the file of one computer.
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(
        dir.path(),
        "TimeCreated,Computer\n2024-03-01 00:00:00,A\n2024-03-01 00:01:00,A\n",
    );
    go(&mut h, 0, 0, 1);
    assert!(h.query_by_label_contains("only A").is_none());
}

#[test]
fn a_changed_date_format_moves_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from("TimeCreated,N\n");
    for d in 1..=12 {
        for m in [0, 4, 9] {
            s.push_str(&format!("0{}/02/2024 10:0{m}:00,{d}\n", d % 9 + 1));
        }
    }
    let mut h = open(dir.path(), &s);
    go(&mut h, 3, 0, 5);
    let month_first = h.state().tabs[0].around.as_ref().unwrap().center;
    tab(&mut h).set_date_order(0, Some(time::Order::Dmy));
    idle(&mut h);
    let a = h.state().tabs[0].around.as_ref().unwrap();
    assert_eq!(time::format(a.center, 0), "2024-02-03 10:00:00.0000000");
    assert_eq!(time::format(month_first, 0), "2024-03-02 10:00:00.0000000");
    assert_eq!(selected_row(&h), Some(3));
    // No longer dates: nothing to be around of.
    tab(&mut h).set_kind(0, Some(fhv_engine::columns::Kind::Text));
    idle(&mut h);
    let t = &h.state().tabs[0];
    assert!(t.around.is_none());
    assert_eq!(t.view.len(), 36);
    assert!(t.status.as_deref().unwrap().contains("not read as times"));
}

#[test]
fn sessions_keep_both_views() {
    let dir = tempfile::tempdir().unwrap();
    let csv = events();
    let mut h = open(dir.path(), &csv);
    let t = tab(&mut h);
    t.filters[1].filter_value("4624".into(), false);
    t.sort = vec![SortKey { col: 3, desc: true }];
    t.requery();
    idle(&mut h);
    let before = rows(&h);
    let r = before[20];
    go(&mut h, r, 0, 30);
    let t = tab(&mut h);
    t.filters[3].quick = format!("user{}", r * 7 % 240 % 5);
    t.requery();
    idle(&mut h);
    act(&mut h, Action::Host(true));
    let inside = rows(&h);
    let json = serde_json::to_string(&crate::session::capture(&h.state().tabs[0])).unwrap();

    // Loaded into a tab still being indexed, as Load session does.
    let load = |json: &str, csv: &str| -> H {
        let d = tempfile::tempdir().unwrap();
        let mut s: crate::session::Session = serde_json::from_str(json).unwrap();
        s.file = d.path().join("t.csv");
        std::fs::write(&s.file, csv).unwrap();
        let cache = d.path().join("cache");
        let mut h = Harness::builder()
            .with_size([1400.0, 800.0])
            .build_eframe(move |cc| App::with(cc, Vec::new(), Settings::default(), cache.clone()));
        h.state_mut().apply_session(&s);
        idle(&mut h);
        idle(&mut h);
        // The directory lives as long as the test needs the file.
        std::mem::forget(d);
        h
    };
    let mut h = load(&json, &csv);
    assert_eq!(rows(&h), inside);
    assert_eq!(selected_row(&h), Some(r));
    // The choice to keep the filters too; without it, every event.
    act(&mut h, Action::Keep(true));
    let kept = rows(&h);
    assert_eq!(kept, id_4624(inside.clone()));
    assert!(kept.len() < inside.len());
    let json2 = serde_json::to_string(&crate::session::capture(&h.state().tabs[0])).unwrap();
    assert!(!json.contains("keep_filters") && json2.contains("keep_filters"));
    let mut h = load(&json2, &csv);
    assert_eq!(rows(&h), kept);
    act(&mut h, Action::Back);
    assert_eq!(rows(&h), before);

    // Older versions read the fields they know: the view before.
    let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(old.as_object_mut().unwrap().remove("around").is_some());
    let h = load(&old.to_string(), &csv);
    assert_eq!(rows(&h), before);
    assert!(h.state().tabs[0].around.is_none());

    // The row has another time: not shown around a wrong moment.
    let line = csv.lines().nth(r as usize + 1).unwrap();
    let moved = csv.replace(line, &line.replacen("2024", "2023", 1));
    let h = load(&json, &moved);
    let t = &h.state().tabs[0];
    assert!(t.around.is_none());
    assert_eq!(rows(&h), before);
    let s = t.status.clone().unwrap_or_default();
    assert!(s.contains("was not restored"), "{s}");
}

#[test]
fn from_the_menus_and_the_keyboard() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &events());
    // Right click on a cell that is not a time: the row's main time.
    let p = cell(&h, 6, 3);
    click_at(&mut h, p, PointerButton::Secondary);
    hover_label(&mut h, around::MENU);
    h.get_by_label_contains("TimeCreated: 2024-03-01 00:21:00 UTC");
    let p = h.get_by_label_contains("± 1 minute").rect().center();
    click_at(&mut h, p, PointerButton::Primary);
    idle(&mut h);
    assert_eq!(rows(&h), expected(6, 1));
    h.get_by_label_contains("Around 2024-03-01 00:21:00 UTC");
    assert!(h.query_by_label("No filter, file order").is_none());

    // The marker's widths, and the keyboard there and back.
    h.get_by_label("± 30 min").click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(rows(&h), expected(6, 30));
    key(&mut h, Modifiers::COMMAND | Modifiers::SHIFT, around::KEY);
    assert_eq!(rows(&h), (0..240).collect::<Vec<u32>>());
    assert_eq!(selected_row(&h), Some(6));
    key(&mut h, Modifiers::COMMAND, around::KEY);
    assert_eq!(rows(&h), expected(6, 5), "± 5 minutes");
    h.get_by_label("Edit").click();
    h.run_steps(3);
    h.get_by_label_contains(around::MENU);
    let back = h.get_all_by_label_contains(around::BACK).last().unwrap();
    back.click();
    h.run_steps(2);
    idle(&mut h);
    assert!(h.state().tabs[0].around.is_none());

    // The detail pane's values have it too.
    let v = h.get_all_by_value("user2").last().unwrap().rect().center();
    click_at(&mut h, v, PointerButton::Secondary);
    hover_label(&mut h, around::MENU);
    let p = h.get_by_label_contains("± 5 minutes").rect().center();
    click_at(&mut h, p, PointerButton::Primary);
    idle(&mut h);
    assert_eq!(rows(&h), expected(6, 5));
}

#[test]
fn the_row_is_in_the_middle() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from("TimeCreated,N\n");
    for i in 0..3000 {
        let t = 1_709_251_200 + i;
        s.push_str(&format!(
            "{},{i}\n",
            time::format(t * time::TICKS_PER_SEC, 0)
        ));
    }
    let mut h = open(dir.path(), &s);
    go(&mut h, 1500, 0, 5);
    let mid = |h: &H| {
        let g = &h.state().tabs[0].grid;
        let off = g.selected.unwrap() as f64 - g.top;
        assert!(
            (off - g.page_rows as f64 / 2.0).abs() <= 1.0,
            "{off} of {}",
            g.page_rows
        );
    };
    assert_eq!(h.state().tabs[0].view.len(), 601);
    mid(&h);
    act(&mut h, Action::Width(30));
    mid(&h);
    // Elsewhere, then back to the row by the marker's text.
    let t = tab(&mut h);
    t.grid.selected = Some(3);
    t.grid.top = 0.0;
    h.get_by_label_contains("Around 2024-03-01 00:25:00 UTC")
        .click();
    h.run_steps(2);
    idle(&mut h);
    assert_eq!(selected_row(&h), Some(1500));
    mid(&h);
}
