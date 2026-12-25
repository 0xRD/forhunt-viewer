//! "Show events around this time": every row of the file whose time is
//! within some minutes of one row's, whatever filters are in force, or only
//! those the filters match ([`Around::keep`]). The view before is set aside
//! whole and comes back with *Back to previous view*.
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
/// The widest that can be typed: a year.
pub const MAX_WIDTH: i64 = 366 * 24 * 60;
/// Opens [`ask_dialog`].
pub const OTHER: &str = "Other duration…";
/// What the shortcut opens.
const DEFAULT_WIDTH: i64 = 5;
/// The choice to keep the filters in force, in the marker.
pub const KEEP: &str = "Keep my filters";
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
    /// The filters of the view before apply in the window too. They stay in
    /// [`Back::state`]: what is added or cleared here does not change them.
    pub keep: bool,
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

/// What a menu entry or the shortcut opens.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pick {
    pub minutes: i64,
    /// Only the events that match the filters in force.
    pub keep: bool,
}

/// A picked entry of the menu.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Choice {
    Open(Pick),
    /// Another width: [`ask_dialog`] asks for it.
    Other,
}

/// What the menu offers on a tab.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Offer {
    /// What the shortcut opens: as the view around a time shown, else every
    /// event of ± 5 minutes.
    pub usual: Pick,
    /// There are filters to keep.
    pub filtered: bool,
}

impl Offer {
    pub fn of(t: &Tab) -> Offer {
        match &t.around {
            Some(a) => Offer {
                usual: Pick {
                    minutes: a.minutes,
                    keep: a.keep,
                },
                filtered: a.back.state.filtered(),
            },
            None => Offer {
                usual: Pick {
                    minutes: DEFAULT_WIDTH,
                    keep: false,
                },
                filtered: crate::app::filtered(t),
            },
        }
    }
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
    // An operand has a year from 0 to 9999: a wide window stops there.
    let year = |y| time::days_from_civil(y, 1, 1) * 86_400 * TICKS_PER_SEC;
    (
        center.saturating_sub(half).max(year(0)),
        center.saturating_add(half).min(year(10_000) - 1),
    )
}

/// A width in minutes as typed: `90`, `90 min`, `1h`, `1h30`, `1.5 h`,
/// `2 days`.
fn parse_width(text: &str) -> Result<i64, String> {
    const HOW: &str = "Type minutes, hours or days, like 90, 1h30 or 2d.";
    let text = text.trim().to_lowercase();
    let mut rest = text.trim_start_matches('±').trim_start();
    if rest.is_empty() {
        return Err(HOW.into());
    }
    let mut total = 0.0;
    // Units go down (`1h30`), each once.
    let mut last = f64::INFINITY;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.' && c != ',')
            .unwrap_or(rest.len());
        let n: f64 = rest[..digits].replace(',', ".").parse().map_err(|_| HOW)?;
        rest = rest[digits..].trim_start();
        let letters = rest
            .find(|c: char| !c.is_alphabetic())
            .unwrap_or(rest.len());
        let unit = match &rest[..letters] {
            // Alone or after hours, minutes: 90 is not 90 days.
            "" if last.is_infinite() || last == 60.0 => 1.0,
            "m" | "min" | "mins" | "minute" | "minutes" => 1.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 60.0,
            "d" | "day" | "days" => 1440.0,
            _ => return Err(HOW.into()),
        };
        if unit >= last {
            return Err(HOW.into());
        }
        last = unit;
        total += n * unit;
        rest = rest[letters..].trim_start();
    }
    if total > MAX_WIDTH as f64 {
        return Err(format!("At most {} days.", MAX_WIDTH / 1440));
    }
    let minutes = total.round();
    if (total - minutes).abs() > 1e-6 || minutes < 1.0 {
        return Err("Whole minutes, 1 at least.".into());
    }
    Ok(minutes as i64)
}

/// `45 min`, `1 h`, `1 h 30 min`, `2 d`.
fn width_text(minutes: i64) -> String {
    let parts = [
        (minutes / 1440, "d"),
        (minutes / 60 % 24, "h"),
        (minutes % 60, "min"),
    ];
    let parts = parts.iter().filter(|(n, _)| *n > 0);
    parts
        .map(|(n, u)| format!("{n} {u}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The widths to choose from: the usual ones, and `now` if it is another.
fn widths(now: i64) -> impl Iterator<Item = i64> {
    let other = (!WIDTHS.contains(&now)).then_some(now);
    WIDTHS.into_iter().chain(other)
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
    let widest = WIDTHS.iter().copied().max().unwrap_or(0) * 60 * TICKS_PER_SEC;
    let lo = center.saturating_sub(widest);
    let hi = center.saturating_add(widest);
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

    /// Something in it hides rows ([`crate::app::filtered`] of a tab).
    pub fn filtered(&self) -> bool {
        self.filters.iter().any(ColFilter::is_active)
            || self.residual.is_some()
            || self.focus.is_some()
            || self.ioc.is_some()
            || self.col_text.iter().any(|x| !x.trim().is_empty())
            || self.tagged_only
            || self.bad_only
            || (self.search_filter && !self.search.is_empty())
    }

    /// Its detections filter among the results the tab has now.
    fn focus_now(&self, t: &Tab) -> Option<Focus> {
        let res = t.sigma.result.as_ref()?;
        match self.focus.as_ref()? {
            (Focus::Rule(_), id) => {
                let id = id.as_ref()?;
                let k = res.set.rules().iter().position(|x| x.id == *id)?;
                Some(Focus::Rule(k as u32))
            }
            (f, _) => Some(f.clone()),
        }
    }

    /// Its filters as a term of the tab's query, with the tags, detections,
    /// column formats and display zone of now, as going back would give.
    pub fn expr(&self, t: &Tab) -> Option<Expr> {
        let mut all = t.terms_of(&self.filters, true);
        all.extend(self.residual.clone().map(|q| crate::querybar::to_utc(t, q)));
        let res = t.sigma.result.as_ref();
        if self.search_filter && !self.search.is_empty() {
            let sigma = res.and_then(|r| r.found_rows(&self.search));
            all.push(crate::tab::search_term(&self.search, sigma.map(Arc::new)));
        }
        if self.tagged_only {
            all.push(Expr::Rows(Arc::new(t.tag_set())));
        }
        if let Some(rows) = res.and_then(|r| r.col_text_rows(&self.col_text)) {
            all.push(Expr::Rows(Arc::new(rows)));
        }
        if let (Some(res), Some(f)) = (res, self.focus_now(t)) {
            let rows = Expr::Rows(Arc::new(res.focus_rows(&f)));
            all.push(if self.focus_not {
                Expr::Not(Box::new(rows))
            } else {
                rows
            });
        }
        all.extend(self.ioc.as_ref().map(crate::iocs::Focus::expr));
        if self.bad_only {
            all.push(t.bad_term());
        }
        (!all.is_empty()).then_some(Expr::And(all))
    }

    /// Its filters in words, one per line.
    fn describe(&self, t: &Tab) -> String {
        let mut out = Vec::new();
        let mut terms = t.terms_of(&self.filters, false);
        terms.extend(self.residual.clone());
        for x in terms {
            out.extend(fhv_engine::query::print(&x, &t.table.columns, false));
        }
        if self.search_filter && !self.search.is_empty() {
            out.push(format!("search: {}", self.search));
        }
        if self.tagged_only {
            out.push("tagged rows".into());
        }
        for (name, text) in crate::sigma::COLUMNS.iter().zip(&self.col_text) {
            if !text.trim().is_empty() {
                out.push(format!("{name} contains {}", text.trim()));
            }
        }
        if let (Some(res), Some(f)) = (&t.sigma.result, self.focus_now(t)) {
            let not = if self.focus_not { "not " } else { "" };
            out.push(format!("{not}{}", res.focus_label(&f)));
        }
        out.extend(self.ioc.as_ref().map(crate::iocs::Focus::chip_text));
        if self.bad_only {
            out.push("bad rows".into());
        }
        // A list of values can be very long.
        for line in &mut out {
            if let Some((i, _)) = line.char_indices().nth(200) {
                line.truncate(i);
                line.push('…');
            }
        }
        out.join("\n")
    }

    fn put(self, t: &mut Tab) {
        let focus = self.focus_now(t);
        t.filters = self.filters;
        crate::querybar::set_residual(t, self.residual);
        t.search = self.search;
        t.sigma.update_find(&t.search);
        t.search_filter = self.search_filter;
        t.tagged_only = self.tagged_only;
        t.bad_only = self.bad_only;
        t.sort = self.sort;
        t.sigma_sort = self.sigma_sort;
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

/// Does what was picked in the menu for `m`.
pub fn open(t: &mut Tab, m: Moment, choice: Choice) {
    match choice {
        Choice::Open(pick) => enter(t, m, pick),
        Choice::Other => t.around_ask = Some(Ask::new(t, Some(m))),
    }
}

/// Shows the events around `m`. From a view that already is around a time
/// only the moment changes: the filters added there stay, and *Back* still
/// goes to the view before the first one. The filters kept are those of
/// that view.
pub fn enter(t: &mut Tab, m: Moment, pick: Pick) {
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
    t.around_ask = None;
    t.around = Some(Around {
        row: m.row,
        col: m.col,
        center: m.center,
        minutes: pick.minutes,
        keep: pick.keep && back.state.filtered(),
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
    t.around_ask = None;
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
    // It is about a time read the old way.
    t.around_ask = None;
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
    /// Asks for another width.
    Other,
    Host(bool),
    /// Only the events that match the filters of the view before, or all.
    Keep(bool),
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
        Action::Other => t.around_ask = Some(Ask::new(t, None)),
        Action::Host(on) => {
            if let Some(h) = &mut a.host {
                h.on = on;
            }
            run(t, Place::Middle(keep));
        }
        Action::Keep(on) => {
            a.keep = on && a.back.state.filtered();
            run(t, Place::Middle(keep));
        }
        Action::Go => {
            let row = a.row;
            if t.view.position_of(row).is_some() {
                run(t, Place::Middle(vec![row]));
            } else {
                t.status = Some("The row is hidden by the filters".into());
            }
        }
        Action::Back => back(t),
    }
}

/// The dialog that asks for a width.
pub struct Ask {
    /// The row to look around; None: the view shown gets the width.
    moment: Option<Moment>,
    text: String,
    keep: bool,
    /// There are filters to keep.
    filtered: bool,
    focused: bool,
}

impl Ask {
    fn new(t: &Tab, moment: Option<Moment>) -> Ask {
        let Offer { usual, filtered } = Offer::of(t);
        let now = usual.minutes;
        Ask {
            moment,
            text: width_text(if WIDTHS.contains(&now) { 60 } else { now }),
            keep: usual.keep,
            filtered,
            focused: false,
        }
    }
}

pub fn ask_dialog(ctx: &egui::Context, t: &mut Tab) {
    let Some(mut q) = t.around_ask.take() else {
        return;
    };
    let center = match (q.moment, &t.around) {
        (Some(m), _) => m.center,
        (None, Some(a)) => a.center,
        // The view it was about is gone.
        (None, None) => return,
    };
    let tz = t.tz_display().clone();
    let (mut go, mut cancel) = (false, false);
    let mut width = parse_width(&q.text);
    let open = widgets::Dialog::new("Events around this time", 340.0).show(ctx, |ui| {
        ui.label("Before and after:");
        let mut r = egui::TextEdit::singleline(&mut q.text)
            .hint_text("1h, 90, 2d")
            .desired_width(f32::INFINITY)
            .show(ui);
        if !std::mem::replace(&mut q.focused, true) {
            r.response.request_focus();
            // Typing replaces it.
            let end = egui::text::CCursor::new(q.text.chars().count());
            let all = egui::text::CCursorRange::two(egui::text::CCursor::new(0), end);
            r.state.cursor.set_char_range(Some(all));
            r.state.store(ui.ctx(), r.response.id);
        }
        let enter = widgets::enter(ui, &r.response);
        width = parse_width(&q.text);
        match &width {
            Ok(w) => {
                let (lo, hi) = bounds(center, *w);
                widgets::hint(
                    ui,
                    format!("from {}\nto {}", full_text(&tz, lo), full_text(&tz, hi)),
                );
            }
            Err(why) => {
                ui.colored_label(ui.visuals().warn_fg_color, why);
            }
        }
        // The view shown has its own box.
        if q.filtered && q.moment.is_some() {
            ui.checkbox(&mut q.keep, KEEP)
                .on_hover_text("show only the events that match them");
        }
        (go, cancel) = widgets::buttons(ui, "Show", width.is_ok());
        go |= enter;
        if enter && width.is_err() {
            // Type again at once.
            q.focused = false;
        }
    });
    match width {
        Ok(minutes) if go => match q.moment {
            Some(m) => enter(
                t,
                m,
                Pick {
                    minutes,
                    keep: q.keep,
                },
            ),
            None => apply(t, Action::Width(minutes)),
        },
        _ if !open || cancel => {}
        _ => t.around_ask = Some(q),
    }
}

/// The submenu. It names the column and time used, and is disabled with
/// the reason on hover when there is none. With filters in force, each
/// width is there twice: every event, or those that match.
pub fn menu(
    ui: &mut Ui,
    m: &Result<Moment, String>,
    engine: &Engine,
    tz: &Display,
    offer: Offer,
) -> Option<Choice> {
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
        for keep in [false, true] {
            if keep && !offer.filtered {
                break;
            }
            if keep {
                ui.separator();
            }
            for minutes in widths(offer.usual.minutes) {
                let pick = Pick { minutes, keep };
                let key = if pick == offer.usual {
                    widgets::cmd(ui.ctx(), KEY)
                } else {
                    String::new()
                };
                let (lo, hi) = bounds(m.center, minutes);
                let (lo, hi) = (full_text(tz, lo), full_text(tz, hi));
                let w = match minutes {
                    1 => "1 minute".into(),
                    m if WIDTHS.contains(&m) => format!("{m} minutes"),
                    m => width_text(m),
                };
                let (label, tip) = if keep {
                    (
                        format!("± {w}, my filters kept"),
                        format!("only the events that match your filters, from {lo} to {hi}"),
                    )
                } else {
                    (
                        format!("± {w}"),
                        format!(
                            "every event from {lo} to {hi}, whatever the filters; \"{BACK}\" \
                             brings them back"
                        ),
                    )
                };
                if widgets::entry(ui, true, &label, &key, &tip) {
                    out = Some(Choice::Open(pick));
                }
            }
        }
        ui.separator();
        if widgets::entry(ui, true, OTHER, "", "type how long before and after") {
            out = Some(Choice::Other);
        }
    });
    out
}

/// The disabled entry when no file is open.
pub fn menu_off(ui: &mut Ui, m: &Result<Moment, String>) -> Option<Choice> {
    if let Err(why) = m {
        widgets::entry(ui, false, MENU, "", why);
    }
    None
}

/// The marker at the start of the chip row: what the view is about, its
/// width, the way back, whether the filters are kept, the computer, and the
/// rows without a time.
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
                "{} from {} to {} (both included) in {name}. Your filters are {}. \
                 Click: go to the row this view is about",
                if a.keep { "Events" } else { "Every event" },
                full_text(tz, lo),
                full_text(tz, hi),
                if a.keep { "kept" } else { "set aside" }
            ));
        if r.clicked() {
            act = Some(Action::Go);
        }
        for w in widths(a.minutes) {
            let on = a.minutes == w;
            let text = width_text(w);
            let tip = format!("show {text} before and after");
            if ui
                .selectable_label(on, format!("± {text}"))
                .on_hover_text(tip)
                .clicked()
            {
                act = Some(Action::Width(w));
            }
        }
        if ui
            .selectable_label(false, "Other…")
            .on_hover_text("type how long before and after")
            .clicked()
        {
            act = Some(Action::Other);
        }
    });
    let keys = widgets::keys(ui.ctx(), Modifiers::COMMAND | Modifiers::SHIFT, KEY);
    let r = widgets::primary_icon(ui, Icon::Left, BACK).on_hover_text(format!(
        "the filters, query, search, sort, grouping, selection and position from before ({keys})"
    ));
    if r.clicked() {
        act = Some(Action::Back);
    }
    if a.back.state.filtered() {
        let mut on = a.keep;
        let r = ui.checkbox(&mut on, KEEP).on_hover_ui(|ui| {
            ui.label(format!(
                "show only the events that match the filters of the previous view:\n{}",
                a.back.state.describe(t)
            ));
        });
        if r.changed() {
            act = Some(Action::Keep(on));
        }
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
    pub keep_filters: bool,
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
            let minutes = if (1..=MAX_WIDTH).contains(&w.minutes) {
                w.minutes
            } else {
                DEFAULT_WIDTH
            };
            let keep = w.keep_filters;
            enter(t, m, Pick { minutes, keep });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_as_typed() {
        for (text, want) in [
            ("90", 90),
            (" 90 min ", 90),
            ("1h", 60),
            ("± 1 hour", 60),
            ("1h30", 90),
            ("1 h 30 min", 90),
            ("1.5 h", 90),
            ("0,5h", 30),
            ("2 Days", 2880),
            ("1d 2h 3m", 1563),
            ("0h45", 45),
            ("366d", MAX_WIDTH),
        ] {
            assert_eq!(parse_width(text), Ok(want), "{text}");
        }
        for text in [
            "",
            "±",
            "h",
            "0",
            "-5",
            "0.5",
            "30s",
            "1d2",
            "30 1h",
            "5 5",
            "1h1h",
            "1..5h",
            "367d",
            "99999999999999999999",
            "1h é",
            "1e3",
            "nan",
            "inf",
        ] {
            assert!(parse_width(text).is_err(), "{text}");
        }
        for m in [1, 59, 60, 61, 1440, 1441, 1500, MAX_WIDTH] {
            assert_eq!(parse_width(&width_text(m)), Ok(m), "{}", width_text(m));
        }
        assert_eq!(width_text(90), "1 h 30 min");
    }

    /// The widest window at both ends of what a date can be is still one
    /// the engine reads back exactly.
    #[test]
    fn a_wide_window_stops_at_the_first_and_last_year() {
        let f = Fmt::default();
        for text in [
            "0000-01-01 01:00:00",
            "9999-12-31 23:00:00",
            "1601-01-01 00:00:00",
        ] {
            let c = time::parse(text.as_bytes(), f).unwrap();
            let (lo, hi) = bounds(c, MAX_WIDTH);
            assert!(lo <= c && c <= hi);
            for t in [lo, hi] {
                let read = time::parse_operand(operand(t).as_bytes(), f);
                assert_eq!(read, Some((t, 1, true)), "{}", operand(t));
            }
        }
    }
}
