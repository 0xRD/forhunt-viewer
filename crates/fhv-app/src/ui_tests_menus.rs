//! Menus, dialogs and the questions asked before work is lost.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

use crate::app::App;
use crate::settings::Settings;

fn sample(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    let mut s = String::from("Time,EventId,User\n");
    for i in 0..500u32 {
        let id = if i == 77 { 1102 } else { 4624 + i % 2 };
        s.push_str(&format!(
            "2024-03-11 10:00:{:02},{id},user{}\n",
            i % 60,
            i % 7
        ));
    }
    std::fs::write(&p, s).unwrap();
    p
}

fn open(dir: &Path, names: &[&str]) -> Harness<'static, App> {
    let files: Vec<PathBuf> = names.iter().map(|n| sample(dir, n)).collect();
    let cache = dir.join("cache");
    let mut h = Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, files.clone(), Settings::default(), cache.clone()));
    wait(&mut h, |a| {
        a.tabs
            .iter()
            .all(|t| t.ready() && t.job.is_none() && !t.view.is_empty())
    });
    h
}

fn wait(h: &mut Harness<'static, App>, done: impl Fn(&App) -> bool) {
    let t0 = Instant::now();
    while !done(h.state()) {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.run_steps(2);
}

fn click(h: &mut Harness<'static, App>, label: &str) {
    h.get_by_label(label).click();
    h.run_steps(3);
}

/// A real pointer click: `click` goes through accessibility and does not
/// show what a press outside or inside a popup does.
fn press(h: &mut Harness<'static, App>, label: &str) {
    let at = h.get_by_label(label).rect().center();
    h.hover_at(at);
    h.run_steps(2);
    for pressed in [true, false] {
        h.event(egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        });
        h.run_steps(2);
    }
}

fn key(h: &mut Harness<'static, App>, m: Modifiers, k: Key) {
    h.key_press_modifiers(m, k);
    h.run_steps(3);
}

#[test]
fn escape_closes_a_dialog_and_not_the_pane_behind() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    for (menu, item, inside) in [
        ("View", "Columns…", "Reset order"),
        ("File", "Reopen with options…", "First row is a header"),
        ("File", "Settings…", "Reset appearance"),
        ("Help", "Keyboard shortcuts", "Move and select"),
    ] {
        click(&mut h, menu);
        h.get_by_label_contains(item).click();
        h.run_steps(3);
        assert!(h.query_by_label(inside).is_some(), "{item} opens");
        key(&mut h, Modifiers::NONE, Key::Escape);
        assert!(h.query_by_label(inside).is_none(), "Esc closes {item}");
        assert!(h.query_by_label("Close detail pane").is_some());
    }
}

#[test]
fn a_checkbox_in_a_submenu_leaves_it_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    h.state_mut().tabs[0].grid.selected = Some(3);
    h.run_steps(2);
    press(&mut h, "Edit");
    let at = h.get_by_label_contains("Copy as").rect().center();
    h.hover_at(at);
    h.run_steps(4);
    press(&mut h, "With headers");
    assert!(
        h.query_by_label("With headers").is_some(),
        "the menu waits for the format"
    );
}

#[test]
fn a_note_goes_to_its_file_and_cancel_tags_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv", "b.csv"]);
    click(&mut h, "a.csv");
    h.state_mut().tabs[0].grid.selected = Some(4);
    h.run_steps(3);
    click(&mut h, "Note…");
    click(&mut h, "Cancel");
    assert!(h.state().tabs[0].tags.is_empty(), "cancel tags nothing");

    click(&mut h, "Note…");
    h.event(egui::Event::Text("first logon".into()));
    h.run_steps(2);
    // Another tab comes to the front while the note is being written.
    click(&mut h, "b.csv");
    h.run_steps(2);
    click(&mut h, "Save");
    let a = h.state();
    assert_eq!(
        a.tabs[0].tags.get(&4).map(String::as_str),
        Some("first logon")
    );
    assert!(a.tabs[1].tags.is_empty(), "the file in front is untouched");
}

#[test]
fn tags_not_saved_are_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv", "b.csv"]);
    click(&mut h, "a.csv");
    // Nothing to lose: closes at once.
    h.run_steps(2);
    h.state_mut().tabs[0].toggle_tag(7);
    h.run_steps(2);
    click(&mut h, "Close a.csv");
    assert_eq!(h.state().tabs.len(), 2, "asks first");
    h.get_by_label("1 tagged row");
    click(&mut h, "Cancel");
    assert_eq!(h.state().tabs.len(), 2);
    assert_eq!(h.state().tabs[0].tags.len(), 1);
    click(&mut h, "Close b.csv");
    assert_eq!(h.state().tabs.len(), 1, "no tag, no question");
    click(&mut h, "Close a.csv");
    click(&mut h, "Close without saving");
    assert!(h.state().tabs.is_empty());
}

#[test]
fn the_wheel_scrolls_while_a_field_has_the_focus() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    press(&mut h, "filter User");
    assert!(h.ctx.text_edit_focused());
    h.hover_at(egui::pos2(300.0, 500.0));
    h.run_steps(2);
    h.event(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, -400.0),
        phase: egui::TouchPhase::Move,
        source: egui::MouseWheelSource::Unknown,
        modifiers: Modifiers::NONE,
    });
    h.run_steps(20);
    assert!(
        h.state().tabs[0].grid.top > 5.0,
        "{}",
        h.state().tabs[0].grid.top
    );
}

#[test]
fn enter_adds_a_condition_and_an_empty_one_cannot_be_added() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    click(&mut h, "Conditions and values of User");
    assert!(h.get_by_label("Add").accesskit_node().is_disabled());
    h.event(egui::Event::Text("user3".into()));
    h.run_steps(2);
    key(&mut h, Modifiers::NONE, Key::Enter);
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() < 500
    });
    assert_eq!(h.state().tabs[0].filters[2].conds.len(), 1);
    // The counts follow the view: the other users have no row left.
    h.run_steps(3);
    assert!(h.query_by_label_contains("user1   (0)").is_some());
}

#[test]
fn rare_values_come_first_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    click(&mut h, "Conditions and values of EventId");
    let y = |h: &Harness<'static, App>, l: &str| h.get_by_label_contains(l).rect().top();
    assert!(y(&h, "1102   (1)") > y(&h, "4624   ("), "most common first");
    click(&mut h, "Rarest");
    assert!(
        y(&h, "1102   (1)") < y(&h, "4624   ("),
        "what stands out first"
    );
}

#[test]
fn reset_order_keeps_hidden_columns_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    h.state_mut().tabs[0].order = vec![2, 0];
    click(&mut h, "View");
    click(&mut h, "Columns…");
    click(&mut h, "Reset order");
    assert_eq!(h.state().tabs[0].order, [0, 2]);
}

#[test]
fn go_to_row_says_what_is_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    key(&mut h, Modifiers::COMMAND, Key::G);
    h.event(egui::Event::Text("9999".into()));
    h.run_steps(2);
    click(&mut h, "Go");
    h.get_by_label_contains("Row 9999 is not in the current view");
    key(&mut h, Modifiers::COMMAND, Key::A);
    h.event(egui::Event::Text("120".into()));
    h.run_steps(2);
    key(&mut h, Modifiers::NONE, Key::Enter);
    assert_eq!(h.state().tabs[0].grid.selected, Some(119));
    assert!(h.query_by_label("Go").is_none(), "closed");
}

#[test]
fn filter_from_the_detail_pane() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    h.state_mut().tabs[0].grid.selected = Some(77);
    h.run_steps(3);
    let r = h.get_all_by_value("1102").last().unwrap().rect().center();
    h.hover_at(r);
    h.run_steps(2);
    for pressed in [true, false] {
        h.event(egui::Event::PointerButton {
            pos: r,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Modifiers::NONE,
        });
        h.run_steps(2);
    }
    h.run_steps(4);
    click(&mut h, "Filter to this value");
    wait(&mut h, |a| {
        a.tabs[0].job.is_none() && a.tabs[0].view.len() == 1
    });
}

#[test]
fn a_time_column_opens_as_wide_as_its_values() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("t.csv");
    std::fs::write(
        &p,
        "Timestamp,Short time,Id\n2024-03-01 00:00:00.194 +00:00,10:00,7\n",
    )
    .unwrap();
    let cache = dir.path().join("cache");
    let mut h = Harness::builder()
        .with_size([1400.0, 800.0])
        .build_eframe(move |cc| App::with(cc, vec![p.clone()], Settings::default(), cache.clone()));
    wait(&mut h, |a| a.tabs[0].ready() && !a.tabs[0].view.is_empty());
    let w = &h.state().tabs[0].widths;
    assert!(w[&0] > 236.0, "30 characters: {}", w[&0]);
    assert_eq!(w[&1], 150.0);
    // Another zone adds decimals and an offset: still whole, and back.
    let utc = w[&0];
    h.state_mut().set_tz("Europe/Paris");
    h.run_steps(3);
    let paris = h.state().tabs[0].widths[&0];
    assert!(paris > 34.0 * 7.5 + 10.0, "34 characters: {paris}");
    h.state_mut().set_tz("UTC");
    h.run_steps(3);
    assert_eq!(h.state().tabs[0].widths[&0], utc);
    // A width set by hand stays.
    h.state_mut().tabs[0].widths.insert(0, 100.0);
    h.state_mut().set_tz("Europe/Paris");
    h.run_steps(3);
    assert_eq!(h.state().tabs[0].widths[&0], 100.0);
}

/// "Selection" can be picked only when there is one, a single cell
/// included, and never turns into the whole view by itself.
#[test]
fn export_offers_the_selection_only_when_there_is_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    click(&mut h, "File");
    click(&mut h, "Export rows…");
    assert!(h.get_by_label("Selection").accesskit_node().is_disabled());
    let g = &mut h.state_mut().tabs[0].grid;
    (g.selected, g.selected_col) = (Some(3), 2);
    g.cells.set((3, 2));
    h.run_steps(2);
    click(&mut h, "Selection");
    assert_eq!(h.state().export_choice_for_test(), Some((false, true)));
    h.state_mut().tabs[0].grid.clear_ranges();
    h.run_steps(2);
    assert_eq!(h.state().export_choice_for_test(), Some((false, true)));
}

/// In a low window the buttons of a tall dialog stay on screen.
#[test]
fn the_date_dialog_keeps_its_buttons_in_a_small_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    h.set_size(egui::vec2(900.0, 600.0));
    h.state_mut().open_date_format(0);
    h.state_mut().datefmt.as_mut().unwrap().mode = crate::datefmt::Mode::Custom;
    h.run_steps(3);
    h.get_by_label_contains("Cheat sheet and examples").click();
    h.run_steps(30);
    let r = h.get_by_label("Apply format").rect();
    assert!(r.max.y < 600.0, "{r:?}");
}

#[test]
fn long_names_keep_their_start_and_end() {
    let f = crate::app::shorten_for_test;
    assert_eq!(f("Security.csv", 20), "Security.csv");
    let long = f("20240301_EvtxECmd_Output_WORKSTATION-0042.csv", 20);
    assert_eq!(long, "20240301_Evtx…42.csv");
    assert!(f("éééééééééé", 6).chars().count() <= 6);
}

/// "Count rows" says how many rows of the view each rule matches.
#[test]
fn count_rows_counts_the_rows_of_the_view() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = open(dir.path(), &["a.csv"]);
    let rule = |when: &str| crate::rules::Rule {
        when: when.into(),
        ..Default::default()
    };
    h.state_mut().settings.coloring_rules = vec![rule("EventId = 1102"), rule("User = user3")];
    h.state_mut().rules_dlg = Some(Default::default());
    h.run_steps(3);
    click(&mut h, "Count rows");
    let t0 = Instant::now();
    while h.query_by_label("1 row").is_none() {
        let seen: Vec<_> = h
            .query_all_by(|n| n.label().is_some_and(|l| l.ends_with(" rows")))
            .map(|n| n.accesskit_node().label())
            .collect();
        assert!(t0.elapsed() < Duration::from_secs(5), "{seen:?}");
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.get_by_label("71 rows");
    // Another condition, then another view: the numbers are not about them.
    h.get_by_label("rule 1 condition").focus();
    h.run_steps(2);
    h.event(egui::Event::Text("2".into()));
    h.run_steps(2);
    assert!(h.query_by_label("71 rows").is_none());
    click(&mut h, "Count rows");
    let t0 = Instant::now();
    while h.query_by_label("71 rows").is_none() {
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
        h.step();
    }
    h.state_mut().tabs[0].filters[1].filter_value("1102".into(), false);
    h.state_mut().tabs[0].requery();
    wait(&mut h, |a| a.tabs[0].view.len() == 1);
    assert!(h.query_by_label("71 rows").is_none());
}
