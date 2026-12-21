//! "Show events around this time": every row of the file whose time is
//! within some minutes of one row's, whatever filters are in force. Those
//! are set aside whole and come back with *Back to previous view*.
//!
//! The window is a pair of instants (100 ns ticks, UTC), never displayed
//! text: the column's format, its declared zone and the display zone only
//! matter when the row's own cell is read. It is one more AND term of the
//! tab's query, next to the filters added while looking around.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Key, Modifiers, RichText, Ui};
use fhv_engine::columns::Kind;
use fhv_engine::filter::{Engine, Expr, Op, Pred, Target};
use fhv_engine::group::{Groups, Level};
use fhv_engine::sort::SortKey;
use fhv_engine::time::{self, Fmt, TICKS_PER_SEC};
use fhv_engine::view::{Query, View};

use crate::sigma::Focus;
use crate::tab::{ColFilter, DC_FIRST, JobKind, Tab};
use crate::tz::Display;
use crate::widgets::{self, Icon};

/// Minutes offered on each side of the row's time.
pub const WIDTHS: [i64; 3] = [1, 5, 30];
/// What the shortcut opens.
const DEFAULT_WIDTH: i64 = 5;
/// Name of the menu entry.
pub const MENU: &str = "Show events around this time";
pub const BACK: &str = "Back to previous view";
/// Ctrl+E / Cmd+E looks around the selected row, with Shift goes back.
pub const KEY: Key = Key::E;

/// The view around a time a tab is in.
pub struct Around {
    /// The row it is about, its time column and its time (UTC ticks).
    pub row: u32,
    pub col: usize,
    pub center: i64,
    pub minutes: i64,
    /// The row's computer, when the file names several.
    pub host: Option<Host>,
    /// The view to go back to.
    pub back: Box<Back>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Host {
    pub col: usize,
    pub value: String,
    /// Only this computer's rows are shown.
    pub on: bool,
}

/// A row and the time to look around.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moment {
    pub row: u32,
    pub col: usize,
    pub center: i64,
}

impl Around {
    /// First and last tick shown (both included).
    pub fn bounds(&self) -> (i64, i64) {
        bounds(self.center, self.minutes)
    }

    /// The window as a term of the tab's query.
    pub fn expr(&self) -> Expr {
        let (lo, hi) = self.bounds();
        let pred = |c, op| {
            Expr::Pred(Pred {
                target: Target::Column(c),
                op,
                case_sensitive: false,
            })
        };
        let window = pred(self.col, Op::Between(operand(lo), operand(hi)));
        match &self.host {
            // Windows computer names ignore case.
            Some(h) if h.on => Expr::And(vec![window, pred(h.col, Op::Equals(h.value.clone()))]),
            _ => window,
        }
    }
}

fn bounds(center: i64, minutes: i64) -> (i64, i64) {
    let half = minutes * 60 * TICKS_PER_SEC;
    (center.saturating_sub(half), center.saturating_add(half))
}

/// An instant as a filter operand: UTC with its offset and all 7 decimals,
/// so the engine reads back exactly this tick on any time column.
fn operand(ticks: i64) -> String {
    format!("{}Z", time::format(ticks, 0))
}

/// `2024-03-01 00:18:42.1234567 UTC`, or in the display zone with its
/// offset.
fn full_text(tz: &Display, ticks: i64) -> String {
    tz.convert(&operand(ticks), Fmt::default())
        .unwrap_or_else(|| format!("{} UTC", time::format(ticks, 0)))
}

/// The same without decimals.
fn short_text(tz: &Display, ticks: i64) -> String {
    let mut s = full_text(tz, ticks);
    if let (Some(dot), Some(end)) = (s.find('.'), s.rfind(' ')) {
        s.replace_range(dot..end, "");
    }
    s
}

/// The file's main time column: the indexed one, else the first.
fn main_col(engine: &Engine) -> Option<usize> {
    let is_time = |c: &usize| matches!(engine.kind(*c), Kind::Time(_));
    engine
        .table()
        .column_index()
        .and_then(|ci| ci.primary_time)
        .filter(is_time)
        .or_else(|| (0..engine.table().columns.len()).find(is_time))
}

/// The time to look around for a cell: its own when its column holds
/// times, else the row's main one. Else why there is none.
pub fn moment(
    engine: &Engine,
    ready: bool,
    row: Option<u32>,
    clicked: Option<usize>,
) -> Result<Moment, String> {
    if !ready {
        return Err("wait until the file is indexed".into());
    }
    let row = row.ok_or("select a row first")?;
    let own = clicked.filter(|&c| matches!(engine.kind(c), Kind::Time(_)));
    let col = own.or_else(|| main_col(engine)).ok_or(
        "no column of this file is read as times (right-click a column header > Date format… \
         to set one)",
    )?;
    read(engine, row, col)
}

/// The time in column `col` of data row `row`.
fn read(engine: &Engine, row: u32, col: usize) -> Result<Moment, String> {
    let table = engine.table();
    let name = table.columns.get(col).ok_or("no such column")?;
    let Kind::Time(f) = engine.kind(col) else {
        return Err(format!("{name} is not read as times"));
    };
    let fields = table.row_fields(row as u64).map_err(|e| e.to_string())?;
    let cell = fields.get(col).map_or("", String::as_str);
    if cell.trim().is_empty() {
        return Err(format!("{name} is blank in this row"));
    }
    let center = time::parse(cell.as_bytes(), f).ok_or_else(|| {
        let v: String = cell.chars().take(60).collect();
        format!("{name} of this row cannot be read as a time: {v}")
    })?;
    // "Never" as a FILETIME is in the year 30828: no operand can say it.
    let widest = WIDTHS.iter().copied().max().unwrap_or(0);
    let (lo, hi) = bounds(center, widest);
    let exact = |t: i64| time::parse_operand(operand(t).as_bytes(), f) == Some((t, 1, true));
    if !exact(lo) || !exact(hi) {
        return Err(format!("{name} of this row is outside the years 0 to 9999"));
    }
    Ok(Moment { row, col, center })
}

/// Columns that name the computer an event comes from, best first
/// (letters and digits only, any case).
const HOSTS: [&str; 9] = [
    "computer",
    "computername",
    "hostname",
    "host",
    "machinename",
    "machine",
    "devicename",
    "agenthostname",
    "fqdn",
];

/// The computer of `row`, unless the whole file is about one.
fn host_of(t: &Tab, row: u32, on: bool) -> Option<Host> {
    let names: Vec<String> = t
        .table
        .columns
        .iter()
        .map(|c| {
            c.chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect()
        })
        .collect();
    let col = HOSTS
        .iter()
        .find_map(|h| names.iter().position(|n| n == h))?;
    let one = t.table.column_index().is_some_and(|ci| {
        ci.cols[col]
            .dict
            .as_ref()
            .is_some_and(|d| d.values.len() < 2)
    });
    let value = t.table.row_fields(row as u64).ok()?.get(col)?.clone();
    (!one && !value.trim().is_empty()).then_some(Host { col, value, on })
}

/// Everything that picks and orders the rows of a view.
#[derive(Clone)]
pub struct State {
    pub filters: Vec<ColFilter>,
    pub residual: Option<Expr>,
    pub search: String,
    pub search_filter: bool,
    pub tagged_only: bool,
    pub bad_only: bool,
    pub sort: Vec<SortKey>,
    sigma_sort: Option<bool>,
    /// Detections filter, with the rule's id: indexes change when the
    /// rules reload.
    focus: Option<(Focus, Option<String>)>,
    focus_not: bool,
    /// Rows of the IOCs picked in the IOCs tab.
    ioc: Option<crate::iocs::Focus>,
    col_text: [String; 2],
    pub levels: Vec<Level>,
    pub collapsed: bool,
    pub hide_cols: bool,
    flipped: HashSet<u64>,
}

impl State {
    pub fn of(t: &Tab) -> State {
        State {
            filters: t.filters.clone(),
            residual: t.query.residual.clone(),
            search: t.search.clone(),
            search_filter: t.search_filter,
            tagged_only: t.tagged_only,
            bad_only: t.bad_only,
            sort: t.sort.clone(),
            sigma_sort: t.sigma_sort,
            focus: t.sigma.focus.clone().map(|f| {
                let id = match (&f, &t.sigma.result) {
                    (Focus::Rule(r), Some(res)) => {
                        res.set.rules().get(*r as usize).map(|x| x.id.clone())
                    }
                    _ => None,
                };
                (f, id)
            }),
            focus_not: t.sigma.focus_not,
            ioc: t.iocs.focus.clone(),
            col_text: t.sigma.col_text.clone(),
            levels: t.groups.levels.clone(),
            collapsed: t.groups.collapsed,
            hide_cols: t.groups.hide_cols,
            flipped: t.groups.flipped.clone(),
        }
    }

    /// Nothing hidden, not grouped. The search text stays, as a highlight
    /// only: what was searched for stands out among the events around it.
    fn all_rows(t: &Tab) -> State {
        State {
            search: t.search.clone(),
            hide_cols: t.groups.hide_cols,
            ..State::default_for(t.table.columns.len())
        }
    }

    pub fn default_for(columns: usize) -> State {
        State {
            filters: vec![ColFilter::default(); columns],
            residual: None,
            search: String::new(),
            search_filter: false,
            tagged_only: false,
            bad_only: false,
            sort: Vec::new(),
            sigma_sort: None,
            focus: None,
            focus_not: false,
            ioc: None,
            col_text: Default::default(),
            levels: Vec::new(),
            collapsed: false,
            hide_cols: false,
            flipped: HashSet::new(),
        }
    }

    fn put(self, t: &mut Tab) {
        t.filters = self.filters;
        crate::querybar::set_residual(t, self.residual);
        t.search = self.search;
        t.sigma.update_find(&t.search);
        t.search_filter = self.search_filter;
        t.tagged_only = self.tagged_only;
        t.bad_only = self.bad_only;
        t.sort = self.sort;
        t.sigma_sort = self.sigma_sort;
        let focus = self.focus.and_then(|(f, id)| match (f, &t.sigma.result) {
            (Focus::Rule(_), Some(res)) => id
                .and_then(|id| res.set.rules().iter().position(|x| x.id == id))
                .map(|k| Focus::Rule(k as u32)),
            (f, _) => Some(f),
        });
        t.sigma.set_focus(focus);
        t.sigma.focus_not = self.focus_not && t.sigma.focus.is_some();
        t.iocs.focus = self.ioc;
        for (i, text) in self.col_text.into_iter().enumerate() {
            t.sigma.set_col_text(i, text);
        }
        t.groups.levels = self.levels;
        t.groups.collapsed = self.collapsed;
        t.groups.hide_cols = self.hide_cols;
        t.groups.flipped = self.flipped;
        t.groups.warning = None;
    }
}

/// The view left by [`enter`], restored by [`back`].
pub struct Back {
    pub state: State,
    /// Text typed in the query bar and not applied yet.
    typed: Option<String>,
    /// Column order, columns hidden as group levels and frozen count, and
    /// the order and frozen count once ungrouped: columns moved while
    /// looking around stay moved.
    layout: (Vec<usize>, HashMap<usize, Vec<usize>>, usize),
    flat: (Vec<usize>, usize),
    /// Selection and scroll position, in the lines of `shown`.
    grid: Spot,
    shown: Shown,
}

struct Spot {
    top: f64,
    scroll_x: f32,
    selected: Option<u64>,
    selected_col: usize,
    cells: crate::selection::CellSel,
    rows: crate::selection::RowSel,
    rows_active: bool,
    /// The selected data row and the first one on screen, should the rows
    /// have to be computed again.
    selected_row: Option<u32>,
    top_row: Option<u32>,
}

/// The rows on screen when the view was left: shown again at once when
/// they still are the answer.
struct Shown {
    view: View,
    query: Option<Query>,
    kinds: HashMap<usize, Kind>,
    sigma_sorted: Option<(bool, usize)>,
    applied: Vec<Level>,
    tree: Option<Arc<Groups>>,
    warning: Option<String>,
    base: Option<(Query, View)>,
    excluded: HashMap<usize, (u64, u64)>,
    last_ms: Option<f64>,
}

impl Back {
    fn of(t: &Tab) -> Back {
        let g = &t.grid;
        Back {
            state: State::of(t),
            typed: t.query.dirty.then(|| t.query.text.clone()),
            layout: (t.order.clone(), t.group_hidden.clone(), g.frozen),
            flat: (Vec::new(), 0),
            grid: Spot {
                top: g.top,
                scroll_x: g.scroll_x,
                selected: g.selected,
                selected_col: g.selected_col,
                cells: g.cells.clone(),
                rows: g.rows.clone(),
                rows_active: g.rows_active,
                selected_row: g.selected.and_then(|l| t.row_at(l)),
                top_row: t.row_at(g.top.floor() as u64),
            },
            shown: Shown {
                view: t.view.clone(),
                query: t.last_query.clone(),
                kinds: t.engine.kind_overrides(),
                sigma_sorted: t.sigma_sorted,
                applied: t.groups.applied.clone(),
                tree: t.groups.tree.clone(),
                warning: t.groups.warning.clone(),
                base: t.groups.base.clone(),
                excluded: t.excluded.clone(),
                last_ms: t.last_ms,
            },
        }
    }
}

/// What to select and scroll to once the rows asked for are shown.
pub enum Place {
    /// The first of these data rows still shown, in the middle.
    Middle(Vec<u32>),
    /// The selected row and the first one on screen, with its offset.
    Exact {
        selected: Option<u32>,
        top: Option<u32>,
        offset: f64,
        line: f64,
    },
}

/// Shows the events around `m`. From a view that already is around a time
/// only the moment changes: the filters added there stay, and *Back* still
/// goes to the view before the first one.
pub fn enter(t: &mut Tab, m: Moment, minutes: i64) {
    let on = t
        .around
        .as_ref()
        .and_then(|a| a.host.as_ref())
        .is_some_and(|h| h.on);
    let host = host_of(t, m.row, on);
    let active = t.file_col(t.grid.selected_col);
    let mut back = match t.around.take() {
        Some(a) => {
            t.groups.levels.clear();
            a.back
        }
        None => {
            let b = Box::new(Back::of(t));
            State::all_rows(t).put(t);
            t.query.dirty = false;
            t.query.error = None;
            b
        }
    };
    t.sync_grouped_cols();
    if back.flat.0.is_empty() {
        back.flat = (t.order.clone(), t.grid.frozen);
    }
    // Columns hidden as group levels are back: the active cell follows.
    if let Some(i) = active.and_then(|c| t.order.iter().position(|&x| x == c)) {
        t.grid.selected_col = DC_FIRST + i;
    }
    t.sort = vec![SortKey {
        col: m.col,
        desc: false,
    }];
    t.sigma_sort = None;
    t.around = Some(Around {
        row: m.row,
        col: m.col,
        center: m.center,
        minutes,
        host,
        back,
    });
    run(t, Place::Middle(vec![m.row]));
}

/// Runs the query at once (no typing to wait for), then places the grid.
fn run(t: &mut Tab, place: Place) {
    t.place = Some(place);
    t.requery();
    if let Some(past) = t.changed_at.checked_sub(Duration::from_secs(1)) {
        t.changed_at = past;
    }
    // The rows asked for may be those shown (another row, same time).
    placed(t);
}

/// Called when new rows are shown: selects and scrolls as [`run`] asked,
/// once the rows are the answer to the current query.
pub fn placed(t: &mut Tab) {
    if t.place.is_none()
        || t.last_query.as_ref() != Some(&t.query())
        || t.groups.applied != t.groups.levels
        || t.sigma_sorted != t.sigma_sort_key()
    {
        return;
    }
    let find = |t: &Tab, r: u32| t.view.position_of(r);
    match t.place.take() {
        Some(Place::Middle(rows)) => {
            let Some(p) = rows.iter().find_map(|&r| find(t, r)) else {
                return;
            };
            let line = t.reveal_pos(p);
            t.grid.selected = Some(line);
            t.grid.clear_ranges();
            t.grid.top = (line as f64 - (t.grid.page_rows / 2) as f64).max(0.0);
        }
        Some(Place::Exact {
            selected,
            top,
            offset,
            line,
        }) => {
            t.grid.selected = selected.and_then(|r| t.line_of_row(r));
            t.grid.clear_ranges();
            t.grid.top = top
                .and_then(|r| t.line_of_row(r))
                .map_or(line, |l| l as f64 + offset);
        }
        None => {}
    }
}

/// Puts the view from before back: filters, query, search, sort, grouping,
/// selection and scroll position.
pub fn back(t: &mut Tab) {
    let Some(a) = t.around.take() else { return };
    let b = *a.back;
    t.groups.levels.clear();
    t.sync_grouped_cols();
    b.state.put(t);
    if (&t.order, t.grid.frozen) == (&b.flat.0, b.flat.1) {
        (t.order, t.group_hidden, t.grid.frozen) = b.layout;
    }
    t.requery();
    if let Some(text) = b.typed {
        t.query.text = text;
        t.query.dirty = true;
        t.query.stale = false;
    }
    t.query.error = None;
    let (g, s) = (b.grid, b.shown);
    t.grid.scroll_x = g.scroll_x;
    t.grid.selected_col = g.selected_col;
    let running = t
        .job
        .as_ref()
        .is_some_and(|j| matches!(j.kind, JobKind::Query));
    let same = !running
        && s.query.as_ref() == Some(&t.query())
        && s.kinds == t.engine.kind_overrides()
        && s.applied == t.groups.levels
        && s.sigma_sorted == t.sigma_sort_key();
    if !same {
        // Tags, a date format or the time zone changed, or the rows were
        // still being computed: ask again.
        run(
            t,
            Place::Exact {
                selected: g.selected_row,
                top: g.top_row,
                offset: g.top.fract(),
                line: g.top,
            },
        );
        return;
    }
    t.place = None;
    t.pending = false;
    t.show_again(s.view, s.query, s.sigma_sorted);
    t.groups.applied = s.applied;
    t.groups.set_tree(s.tree);
    t.groups.warning = s.warning;
    t.groups.base = s.base;
    t.excluded = s.excluded;
    t.last_ms = s.last_ms;
    t.grid.top = g.top;
    t.grid.selected = g.selected;
    t.grid.clear_ranges();
    t.grid.cells = g.cells;
    t.grid.rows = g.rows;
    t.grid.rows_active = g.rows_active;
}

/// The analyst changed how column `c` is read: the same row, at the time
/// it now has.
pub fn kind_changed(t: &mut Tab, c: usize) {
    let Some(a) = t.around.as_mut().filter(|a| a.col == c) else {
        return;
    };
    match read(&t.engine, a.row, c) {
        Ok(m) => {
            a.center = m.center;
            let row = a.row;
            run(t, Place::Middle(vec![row]));
        }
        Err(e) => {
            back(t);
            t.status = Some(format!("Back to the previous view: {e}"));
        }
    }
}

/// A picked entry of the marker.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Width(i64),
    Host(bool),
    /// Back to the row in the middle.
    Go,
    Back,
}

pub fn apply(t: &mut Tab, act: Action) {
    let here = t.grid.selected.and_then(|l| t.row_at(l));
    let Some(a) = t.around.as_mut() else { return };
    // The row being read stays in sight, else the one it is about.
    let keep = here.into_iter().chain([a.row]).collect();
    match act {
        Action::Width(m) => {
            a.minutes = m;
            run(t, Place::Middle(keep));
        }
        Action::Host(on) => {
            if let Some(h) = &mut a.host {
                h.on = on;
            }
            run(t, Place::Middle(keep));
        }
        Action::Go => {
            let row = a.row;
            if t.view.position_of(row).is_some() {
                run(t, Place::Middle(vec![row]));
            } else {
                t.status = Some("The row is hidden by the filters added in this view".into());
            }
        }
        Action::Back => back(t),
    }
}

/// Width the shortcut uses: the current one, else ± 5 minutes.
pub fn width(t: Option<&Tab>) -> i64 {
    t.and_then(|t| t.around.as_ref())
        .map_or(DEFAULT_WIDTH, |a| a.minutes)
}

/// The submenu. It names the column and time used, and is disabled with
/// the reason on hover when there is none. Returns the minutes picked.
pub fn menu(
    ui: &mut Ui,
    m: &Result<Moment, String>,
    engine: &Engine,
    tz: &Display,
    default: i64,
) -> Option<i64> {
    let m = match m {
        Ok(m) => m,
        Err(why) => {
            widgets::entry(ui, false, MENU, "", why);
            return None;
        }
    };
    let mut out = None;
    widgets::menu_button(ui, MENU, |ui| {
        let name = engine.table().columns.get(m.col).map_or("", String::as_str);
        widgets::menu_title(ui, &format!("{name}: {}", short_text(tz, m.center)));
        for w in WIDTHS {
            let key = if w == default {
                widgets::cmd(ui.ctx(), KEY)
            } else {
                String::new()
            };
            let (lo, hi) = bounds(m.center, w);
            let tip = format!(
                "every event from {} to {}, whatever the filters; \"{BACK}\" brings them back",
                full_text(tz, lo),
                full_text(tz, hi)
            );
            let s = if w == 1 { "" } else { "s" };
            if widgets::entry(ui, true, &format!("± {w} minute{s}"), &key, &tip) {
                out = Some(w);
            }
        }
    });
    out
}

/// The disabled entry when no file is open.
pub fn menu_off(ui: &mut Ui, m: &Result<Moment, String>) -> Option<i64> {
    if let Err(why) = m {
        widgets::entry(ui, false, MENU, "", why);
    }
    None
}

/// The marker at the start of the chip row: what the view is about, its
/// width, the way back, the computer, and the rows without a time.
pub fn marker(ui: &mut Ui, t: &Tab, excluded: &str) -> Option<Action> {
    let a = t.around.as_ref()?;
    let th = crate::theme::current(ui.ctx());
    let tz = t.tz_display();
    let name = t.table.columns.get(a.col).map_or("", String::as_str);
    let mut act = None;
    let frame = egui::Frame::NONE
        .fill(th.chip.bg.0)
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(8, 0));
    frame.show(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let v = ui.visuals_mut();
        v.widgets.inactive.fg_stroke.color = th.chip.fg.0;
        let (lo, hi) = a.bounds();
        // A long name must not push the way back out of a small window.
        let short: String = match name.char_indices().nth(32) {
            Some((i, _)) => format!("{}…", &name[..i]),
            None => name.to_string(),
        };
        let text = format!("Around {} ({short})", short_text(tz, a.center));
        let r = ui
            .add(
                egui::Label::new(RichText::new(text).strong().color(th.chip.fg.0))
                    .sense(egui::Sense::click()),
            )
            .on_hover_text(format!(
                "Every event from {} to {} (both included) in {name}. Your filters are set \
                 aside. Click: go to the row this view is about",
                full_text(tz, lo),
                full_text(tz, hi)
            ));
        if r.clicked() {
            act = Some(Action::Go);
        }
        for w in WIDTHS {
            let on = a.minutes == w;
            let tip = format!("show {w} min before and after");
            if ui
                .selectable_label(on, format!("± {w} min"))
                .on_hover_text(tip)
                .clicked()
            {
                act = Some(Action::Width(w));
            }
        }
    });
    let keys = widgets::keys(ui.ctx(), Modifiers::COMMAND | Modifiers::SHIFT, KEY);
    let r = widgets::primary_icon(ui, Icon::Left, BACK).on_hover_text(format!(
        "the filters, query, search, sort, grouping, selection and position from before ({keys})"
    ));
    if r.clicked() {
        act = Some(Action::Back);
    }
    if let Some(h) = &a.host {
        let col = &t.table.columns[h.col];
        let mut on = h.on;
        if ui
            .checkbox(&mut on, format!("Only {}", h.value))
            .on_hover_text(format!("hide the rows whose {col} is not {}", h.value))
            .changed()
        {
            act = Some(Action::Host(on));
        }
    }
    if !excluded.is_empty() {
        let text = RichText::new(excluded.trim()).color(ui.visuals().warn_fg_color);
        // Whole on the next line when it does not fit.
        ui.add(egui::Label::new(text).extend())
            .on_hover_text(format!(
                "rows of the whole file whose {name} is blank or cannot be read as a time: \
                 they may belong here, but nothing says when they happened"
            ));
    }
    act
}

/// The around-view of a session, waiting for the file to be indexed.
pub struct Wanted {
    pub col: usize,
    pub row: u32,
    /// Time of the row when saved ([`saved_time`]).
    pub time: String,
    pub minutes: i64,
    pub same_computer: bool,
    pub state: State,
}

pub fn saved_time(a: &Around) -> String {
    operand(a.center)
}

/// Opens the around-view of a loaded session, unless the row no longer has
/// the time it had: another file would be shown around the wrong moment.
pub fn restore(t: &mut Tab) {
    let Some(w) = t.around_wanted.take() else {
        return;
    };
    let m = if (w.row as u64) < t.table.row_count() {
        read(&t.engine, w.row, w.col)
    } else {
        Err("the file has fewer rows".to_string())
    };
    let m = m.and_then(|m| {
        let now = operand(m.center);
        if now == w.time {
            Ok(m)
        } else {
            Err(format!("the row is now at {now}, it was at {}", w.time))
        }
    });
    match m {
        Ok(m) => {
            let minutes = if WIDTHS.contains(&w.minutes) {
                w.minutes
            } else {
                DEFAULT_WIDTH
            };
            enter(t, m, minutes);
            if let Some(h) = t.around.as_mut().and_then(|a| a.host.as_mut()) {
                h.on = w.same_computer;
            }
            w.state.put(t);
            run(t, Place::Middle(vec![m.row]));
        }
        Err(e) => {
            t.status = Some(format!(
                "The view around a time was not restored, the one before it is shown: {e}"
            ));
        }
    }
}
