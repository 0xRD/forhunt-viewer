//! The IOCs of a file: the scan (fhv_engine::ioc), and its tab with the
//! list, the filters, the way back to the events and the lookups.
//!
//! The rows of an indicator are the ones it was counted from, so its filter
//! chip in the file tab shows exactly as many rows as the list says. Nothing
//! here is saved: the list is made again on demand.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use eframe::egui::{self, Color32, Key, RichText, Ui};
use fhv_engine::ioc::{self, Extractor, Item, Kind, Limits, List};
use roaring::RoaringBitmap;

use crate::app::{fmt_n, plural};
use crate::grid::{self, Callbacks, CellStyle, GridSource, GridState, Style};
use crate::lookup::{self, FREE_PER_DAY, LookupSettings, Lookups, Outcome, Query, Service};
use crate::secrets::{Keys, STORE, Secret, Status};
use crate::tab::Tab;
use crate::tz;
use crate::widgets::{self, Dialog};

/// More events than this are tagged only after a question.
const TAG_ASK: u64 = 1_000;
/// Events tagged in one go at most (as the grid's "Tag / untag selected rows").
const TAG_MAX: u64 = 1_000_000;

/// Kinds as the page filters them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Ip,
    Domain,
    Url,
    Hash,
    Email,
}

const GROUPS: [(Group, &str); 5] = [
    (Group::Ip, "IPs"),
    (Group::Domain, "Domains"),
    (Group::Url, "URLs"),
    (Group::Hash, "Hashes"),
    (Group::Email, "E-mails"),
];

fn group(k: Kind) -> Group {
    match k {
        Kind::Ipv4 | Kind::Ipv6 => Group::Ip,
        Kind::Domain => Group::Domain,
        Kind::Url => Group::Url,
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => Group::Hash,
        Kind::Email => Group::Email,
    }
}

/// Columns of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Col {
    Kind,
    Value,
    Events,
    First,
    Last,
    Abuse,
    Vt,
    Note,
}

const COLS: [(Col, &str, f32); 8] = [
    (Col::Kind, "Type", 66.0),
    (Col::Value, "Value", 330.0),
    (Col::Events, "Events", 76.0),
    (Col::First, "First seen", 218.0),
    (Col::Last, "Last seen", 218.0),
    (Col::Abuse, "AbuseIPDB", 170.0),
    (Col::Vt, "VirusTotal", 178.0),
    (Col::Note, "Note", 240.0),
];

/// The rows of some indicators as a filter of the file tab.
#[derive(Clone)]
pub struct Focus {
    pub label: String,
    /// The value, when it is one: marked in the cells.
    pub value: Option<String>,
    pub rows: Arc<RoaringBitmap>,
    /// Inverted: the rows without them.
    pub not: bool,
}

impl Focus {
    /// Its rows as a filter term.
    pub fn expr(&self) -> fhv_engine::Expr {
        use fhv_engine::Expr;
        let rows = Expr::Rows(self.rows.clone());
        if self.not {
            Expr::Not(Box::new(rows))
        } else {
            rows
        }
    }

    pub fn chip_text(&self) -> String {
        format!("{}IOC: {}", if self.not { "not " } else { "" }, self.label)
    }
}

struct Job {
    rx: Receiver<Result<(List, Vec<u8>), String>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicU64>,
    total: u64,
    partial: bool,
    started: Instant,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// A question the page asks before it acts.
enum Ask {
    /// First check at a service.
    Send(Service, Vec<Query>),
    /// Tag this many events.
    Tag(RoaringBitmap),
}

/// What the order of the table was made for.
#[derive(Clone, PartialEq)]
struct View {
    list: usize,
    search: String,
    group: Option<Group>,
    hide_internal: bool,
    sort: (Col, bool),
    only: usize,
    /// Changes of the results, when sorted by them.
    results: u64,
}

pub struct TabIocs {
    /// The IOCs tab of the file is open.
    pub open: bool,
    pub list: Option<Arc<List>>,
    /// The list covers only the rows that were shown in the file tab.
    pub partial: bool,
    pub error: Option<String>,
    job: Option<Job>,
    generation: usize,
    /// Filter of the file tab.
    pub focus: Option<Focus>,
    /// Text of the search field: words are alternatives.
    pub search: String,
    pub group: Option<Group>,
    pub hide_internal: bool,
    pub sort: (Col, bool),
    /// Only these ("Look up in IOCs" on a cell).
    pub only: Option<HashSet<(Kind, Box<str>)>>,
    only_gen: usize,
    pub grid: GridState,
    /// Indicators shown, as indexes in the list.
    pub order: Vec<u32>,
    made_for: Option<View>,
    /// Per group, those the search and "Hide internal" keep.
    counts: [usize; 5],
    pub hidden: usize,
    /// Listed ones each service can still be asked about, and what that
    /// was counted for.
    pub ready: [usize; 2],
    ready_for: Option<(usize, u64)>,
    order_gen: usize,
    /// Tagged events of the indicators seen since the tags changed.
    tagged: HashMap<u32, u32>,
    /// Tagged rows, and the pass they were last used in: tags change only
    /// where this page is not shown, or by its own menu.
    tags: Option<(u64, Arc<RoaringBitmap>)>,
    /// Per indicator: bit of each service it may be sent to.
    can: Vec<u8>,
    ask: Option<Ask>,
    /// Last message of the page.
    pub note: Option<String>,
}

impl Default for TabIocs {
    fn default() -> Self {
        let mut grid = GridState::default();
        grid.widths = COLS.iter().map(|c| c.2).collect();
        grid.frozen = 2;
        TabIocs {
            open: false,
            list: None,
            partial: false,
            error: None,
            job: None,
            generation: 0,
            focus: None,
            search: String::new(),
            group: None,
            hide_internal: true,
            sort: (Col::Events, true),
            only: None,
            only_gen: 0,
            grid,
            order: Vec::new(),
            made_for: None,
            counts: [0; 5],
            hidden: 0,
            ready: [0; 2],
            ready_for: None,
            order_gen: 0,
            tagged: Default::default(),
            tags: None,
            can: Vec::new(),
            ask: None,
            note: None,
        }
    }
}

impl TabIocs {
    pub fn running(&self) -> bool {
        self.job.is_some()
    }

    pub fn cancel(&mut self) {
        if self.job.take().is_some() && self.list.is_none() {
            self.error = Some("The scan was cancelled.".into());
        }
    }

    /// Rows of the filter chip, as a term of the tab's query.
    pub fn filter(&self) -> Option<fhv_engine::Expr> {
        self.focus.as_ref().map(Focus::expr)
    }

    /// Shows only these indicators.
    pub fn set_only(&mut self, only: Option<HashSet<(Kind, Box<str>)>>) {
        if only.is_some() {
            self.search.clear();
            self.group = None;
        }
        self.only = only;
        self.only_gen += 1;
    }

    /// Indicators of the selected table rows, in table order.
    pub fn selected(&self) -> Vec<u32> {
        let n = self.order.len() as u64;
        let mut set = crate::selection::RowSet::default();
        if self.grid.rows_active && !self.grid.rows.set.is_empty() {
            for r in self.grid.rows.set.ranges() {
                set.insert(r.clone());
            }
        } else {
            for b in self.grid.cells.blocks() {
                set.insert(b.r0..b.r1 + 1);
            }
        }
        set.ranges()
            .iter()
            .flat_map(|r| r.start.min(n)..r.end.min(n))
            .map(|p| self.order[p as usize])
            .collect()
    }
}

/// Starts the scan: all rows, or those the file tab shows.
pub fn start(t: &mut Tab, shown_only: bool) {
    if !t.ready() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let only = shown_only.then(|| t.view.rows.clone());
    let total = only.as_ref().map_or(t.table.row_count(), |r| r.len());
    let (table, c, d) = (t.table.clone(), cancel.clone(), done.clone());
    let _ = std::thread::Builder::new()
        .name("fhv-iocs".into())
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let stop = || c.load(Ordering::Relaxed);
                let l = ioc::scan(&table, only.as_deref(), Limits::default(), &d, &stop)
                    .map_err(|e| e.to_string())?;
                let can = l.items.iter().map(sendable).collect();
                Ok((l, can))
            }))
            .unwrap_or_else(|_| Err("internal error (panic)".into()));
            let _ = tx.send(r);
        });
    t.iocs.error = None;
    t.iocs.note = None;
    t.iocs.job = Some(Job {
        rx,
        cancel,
        done,
        total,
        partial: shown_only,
        started: Instant::now(),
    });
}

/// Collects a finished scan. Returns true while one runs.
pub fn poll(t: &mut Tab) -> bool {
    let s = &mut t.iocs;
    // Asked for while the file was being indexed.
    if s.open && s.list.is_none() && s.job.is_none() && s.error.is_none() {
        start(t, false);
        return t.iocs.job.is_some();
    }
    let Some(j) = &s.job else { return false };
    let r = match j.rx.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return true,
        Err(TryRecvError::Disconnected) => Err("the scan stopped unexpectedly".into()),
    };
    let partial = j.partial;
    s.job = None;
    match r {
        Ok((l, can)) => {
            s.list = Some(Arc::new(l));
            s.can = can;
            s.partial = partial;
            s.generation += 1;
            s.tagged.clear();
        }
        Err(e) if e == "cancelled" => {}
        Err(e) => s.error = Some(e),
    }
    false
}

/// Indicators of a cell of file column `c`.
pub fn in_cell(t: &Tab, c: usize, text: &str) -> HashSet<(Kind, Box<str>)> {
    let hint = t.table.columns.get(c).map(|n| ioc::hint(n));
    let mut out = HashSet::new();
    Extractor::default().cell(hint.unwrap_or_default(), text, &mut |k, v| {
        out.insert((k, v.into()));
    });
    out
}

// -------------------------------------------------------------------- order

fn result<'a>(l: &'a Lookups, s: Service, it: &Item) -> Option<&'a lookup::Checked> {
    if !s.takes(it.kind) {
        return None;
    }
    l.get(s, &it.value)
}

/// Remakes the rows of the table when something they depend on changed.
fn refresh(s: &mut TabIocs, look: &Lookups) {
    let Some(list) = s.list.clone() else {
        s.order.clear();
        return;
    };
    let by_result = matches!(s.sort.0, Col::Abuse | Col::Vt);
    let want = View {
        list: s.generation,
        search: s.search.clone(),
        group: s.group,
        hide_internal: s.hide_internal,
        sort: s.sort,
        only: s.only_gen,
        results: if by_result { look.generation } else { 0 },
    };
    if s.made_for.as_ref() != Some(&want) {
        let keep = s
            .grid
            .selected
            .and_then(|p| s.order.get(p as usize).copied())
            .filter(|_| s.made_for.as_ref().is_some_and(|m| m.list == want.list));
        let low = s.search.to_lowercase();
        let words: Vec<&str> = low.split_whitespace().collect();
        s.order.clear();
        s.counts = [0; 5];
        s.hidden = 0;
        for (i, it) in list.items.iter().enumerate() {
            let only = match &s.only {
                Some(o) if !o.contains(&(it.kind, it.value.clone())) => continue,
                o => o.is_some(),
            };
            if !words.is_empty() {
                // URLs keep their case; the rest is lower case already.
                let folded = (it.kind == Kind::Url).then(|| it.value.to_ascii_lowercase());
                let v = folded.as_deref().unwrap_or(&it.value);
                if !words.iter().any(|w| v.contains(w)) {
                    continue;
                }
            }
            if s.hide_internal && !only && it.internal.is_some() {
                s.hidden += 1;
                continue;
            }
            let g = group(it.kind);
            s.counts[g as usize] += 1;
            if s.group.is_none_or(|x| x == g) {
                s.order.push(i as u32);
            }
        }
        sort(&mut s.order, &list, s.sort, look);
        s.grid.selected = keep
            .and_then(|k| s.order.iter().position(|&i| i == k))
            .map(|p| p as u64);
        s.grid.clear_ranges();
        match s.grid.selected {
            Some(p) => grid::scroll_to(&mut s.grid, p),
            None => s.grid.top = 0.0,
        }
        s.made_for = Some(want);
        s.order_gen += 1;
    }
    if s.ready_for != Some((s.order_gen, look.generation)) {
        s.ready_for = Some((s.order_gen, look.generation));
        for sv in Service::ALL {
            s.ready[sv as usize] = s
                .order
                .iter()
                .filter(|&&i| {
                    s.can[i as usize] & (1 << sv as u8) != 0
                        && !look.known(sv, &list.items[i as usize].value)
                })
                .count();
        }
    }
}

/// Bit of each service that may be asked about it.
fn sendable(it: &Item) -> u8 {
    let ok = |s| it.internal.is_none() && Query::new(s, it.kind, &it.value).is_ok();
    Service::ALL
        .into_iter()
        .filter(|&s| ok(s))
        .fold(0, |b, s| b | 1 << s as u8)
}

/// The question for one indicator, unless it must not or need not be sent.
fn askable(it: &Item, s: Service, look: &Lookups, again: bool) -> Option<Query> {
    if it.internal.is_some() || !again && look.known(s, &it.value) {
        return None;
    }
    Query::new(s, it.kind, &it.value).ok()
}

/// The list is ordered by type and value: an index is that sort's key, and
/// breaks the ties of the others.
fn sort(order: &mut [u32], l: &List, (col, desc): (Col, bool), look: &Lookups) {
    let it = |i: u32| &l.items[i as usize];
    let by = |order: &mut [u32], f: &dyn Fn(u32) -> i64| {
        order.sort_by_cached_key(|&i| (if desc { -f(i) } else { f(i) }, i));
    };
    match col {
        Col::Kind => {
            // Values stay ascending inside a type.
            by(order, &|i| it(i).kind as i64);
        }
        Col::Value => {
            if desc {
                order.reverse();
            }
        }
        Col::Events => by(order, &|i| it(i).count() as i64),
        // Without a time: last, both ways.
        Col::First | Col::Last => order.sort_by_cached_key(|&i| {
            let t = it(i)
                .seen
                .map(|s| if col == Col::First { s.0 } else { s.1 });
            (t.is_none(), t.map(|t| if desc { !t } else { t }), i)
        }),
        Col::Abuse | Col::Vt => {
            let s = if col == Col::Abuse {
                Service::AbuseIpdb
            } else {
                Service::VirusTotal
            };
            // Not checked: last, both ways.
            order.sort_by_cached_key(|&i| {
                let r = result(look, s, it(i)).map(|c| c.outcome.rank());
                (r.is_none(), r.map(|r| if desc { -r } else { r }), i)
            });
        }
        Col::Note => order.sort_by_cached_key(|&i| {
            let n = it(i).internal;
            (n.is_none() != desc, n, i)
        }),
    }
}

// ------------------------------------------------------------------- cells

fn abuse_text(o: &Outcome) -> String {
    match o {
        Outcome::Abuse(a) if a.reports == 0 => format!("{} % · no report", a.score),
        Outcome::Abuse(a) => format!("{} % · {}", a.score, plural(a.reports, "report")),
        o => vt_text(o),
    }
}

fn vt_text(o: &Outcome) -> String {
    match o {
        Outcome::Vt(v) if v.engines == 0 => "never analysed".into(),
        Outcome::Vt(v) if v.malicious == 0 && v.suspicious > 0 => {
            format!("0 / {} · {} suspicious", v.engines, v.suspicious)
        }
        Outcome::Vt(v) => format!("{} / {}", v.malicious, v.engines),
        Outcome::NotFound => "not found".into(),
        Outcome::Failed(e) => format!("failed: {e}"),
        Outcome::Abuse(_) => String::new(),
    }
}

/// Palette color of a result, from the worst down; the text says it too.
fn severity(o: &Outcome) -> Option<&'static str> {
    match o {
        Outcome::Abuse(a) => match a.score {
            75.. => Some("red"),
            25.. => Some("orange"),
            1.. => Some("yellow"),
            0 => None,
        },
        Outcome::Vt(v) => match (v.malicious, v.suspicious) {
            (5.., _) => Some("red"),
            (1.., _) => Some("orange"),
            (0, 1..) => Some("yellow"),
            _ => None,
        },
        Outcome::NotFound | Outcome::Failed(_) => None,
    }
}

fn unix(tz: &tz::Display, secs: i64) -> String {
    let t = tz.instant(secs.saturating_mul(fhv_engine::time::TICKS_PER_SEC));
    match t.split_once('.') {
        // Whole seconds; the offset stays.
        Some((a, b)) => format!("{a}{} {}", &b[7.min(b.len())..], tz.name),
        None => t,
    }
}

fn outcome_tip(c: &lookup::Checked, tz: &tz::Display) -> String {
    let mut v: Vec<String> = Vec::new();
    let mut add = |name: &str, x: &str| {
        if !x.is_empty() {
            v.push(format!("{name}: {x}"));
        }
    };
    match &c.outcome {
        Outcome::Abuse(a) => {
            add("Confidence of abuse", &format!("{} %", a.score));
            add(
                "Reports in the last 90 days",
                &format!("{} by {}", fmt_n(a.reports), plural(a.users, "user")),
            );
            add("Last report", &a.last);
            add("Country", &a.country);
            add("Provider", &a.isp);
            add("Use", &a.usage);
            add("Tor exit", if a.tor { "yes" } else { "" });
        }
        Outcome::Vt(r) => {
            add(
                "Verdicts",
                &format!(
                    "{} malicious, {} suspicious, of {} engines",
                    r.malicious, r.suspicious, r.engines
                ),
            );
            add("Analysed", &r.date.map(|d| unix(tz, d)).unwrap_or_default());
            add("Name", &r.name);
        }
        Outcome::NotFound => add(
            "VirusTotal",
            "has no report on it. That is not a clean result",
        ),
        Outcome::Failed(e) => add("Failed", e),
    }
    v.push(format!("Checked {}", unix(tz, c.at)));
    v.join("\n")
}

struct Cells {
    text: [String; COLS.len()],
    style: [CellStyle; COLS.len()],
}

struct Source<'a> {
    list: &'a List,
    order: &'a [u32],
    look: &'a Lookups,
    tz: &'a tz::Display,
    sort: (Col, bool),
    tags: &'a RoaringBitmap,
    tagged: &'a mut HashMap<u32, u32>,
    time_column: Option<&'a str>,
    theme: Arc<crate::theme::Theme>,
    rows: Vec<Cells>,
    first: u64,
}

fn cells(
    it: &Item,
    look: &Lookups,
    tz: &tz::Display,
    tagged: u32,
    theme: &crate::theme::Theme,
) -> Cells {
    let seen = |t: Option<i64>| t.map(|t| tz.instant(t)).unwrap_or_default();
    let fg = |c: Color32| CellStyle {
        fg: Some(c),
        ..CellStyle::default()
    };
    let weak = fg(theme.text_weak.0);
    let mut style = [CellStyle::default(); COLS.len()];
    let mut of = |s: Service, col: Col| {
        let c = result(look, s, it);
        if look.queued(s, &it.value) {
            style[col as usize] = weak;
            return "queued".to_string();
        }
        let Some(c) = c else {
            return String::new();
        };
        style[col as usize] = match &c.outcome {
            Outcome::Failed(_) => fg(theme.warning.0),
            Outcome::NotFound => weak,
            o => severity(o).map_or_else(CellStyle::default, |c| CellStyle {
                bg: Some(crate::rules::palette_bg(theme, c)),
                ..fg(crate::rules::palette_fg(theme, c))
            }),
        };
        match s {
            Service::AbuseIpdb => abuse_text(&c.outcome),
            Service::VirusTotal => vt_text(&c.outcome),
        }
    };
    let (abuse, vt) = (
        of(Service::AbuseIpdb, Col::Abuse),
        of(Service::VirusTotal, Col::Vt),
    );
    let mut note = Vec::new();
    if tagged > 0 {
        note.push(format!("★ {} tagged", fmt_n(tagged as u64)));
    }
    if let Some(why) = it.internal {
        note.push(why.to_string());
    }
    style[Col::Kind as usize] = weak;
    Cells {
        text: [
            it.kind.label().to_string(),
            grid::display_text(&it.value).into_owned(),
            fmt_n(it.count() as u64),
            seen(it.seen.map(|s| s.0)),
            seen(it.seen.map(|s| s.1)),
            abuse,
            vt,
            note.join(" · "),
        ],
        style,
    }
}

impl Source<'_> {
    fn item(&self, row: u64) -> Option<&Item> {
        self.list.items.get(*self.order.get(row as usize)? as usize)
    }

    fn at(&self, row: u64) -> Option<&Cells> {
        self.rows.get(row.checked_sub(self.first)? as usize)
    }
}

impl GridSource for Source<'_> {
    fn row_count(&self) -> u64 {
        self.order.len() as u64
    }

    fn column_count(&self) -> usize {
        COLS.len()
    }

    fn column_name(&self, col: usize) -> &str {
        COLS[col].1
    }

    fn header_suffix(&self, col: usize) -> String {
        match self.sort {
            (c, desc) if c == COLS[col].0 => if desc { " ↓" } else { " ↑" }.into(),
            _ => String::new(),
        }
    }

    fn header_tip(&self, col: usize) -> Option<String> {
        Some(match COLS[col].0 {
            Col::Kind => "type of the value".into(),
            Col::Value => "in its usual form: lower case, defanged values restored".into(),
            Col::Events => "rows of the file that hold it (a row counts once)".into(),
            Col::First | Col::Last => match self.time_column {
                Some(c) => format!("time in {c}, shown in {}", self.tz.name),
                None => "this file has no time column".into(),
            },
            Col::Abuse => "confidence of abuse (0 to 100 %) and reports of the last 90 days".into(),
            Col::Vt => "engines that call it malicious / engines with a verdict".into(),
            Col::Note => "tagged events, and why a value is internal".into(),
        })
    }

    fn prepare(&mut self, rows: std::ops::Range<u64>) {
        self.first = rows.start;
        for row in rows {
            let Some(&i) = self.order.get(row as usize) else {
                break;
            };
            let it = &self.list.items[i as usize];
            let n = if self.tags.is_empty() {
                0
            } else {
                *self
                    .tagged
                    .entry(i)
                    .or_insert_with(|| it.rows().intersection_len(self.tags) as u32)
            };
            self.rows
                .push(cells(it, self.look, self.tz, n, &self.theme));
        }
    }

    fn cell(&self, row: u64, col: usize) -> &str {
        self.at(row).map_or("", |c| &c.text[col])
    }

    fn cell_style(&self, row: u64, col: usize) -> CellStyle {
        self.at(row)
            .map_or_else(CellStyle::default, |c| c.style[col])
    }

    fn cell_tip(&self, row: u64, col: usize) -> Option<String> {
        let it = self.item(row)?;
        let s = match COLS[col].0 {
            Col::Abuse => Service::AbuseIpdb,
            Col::Vt => Service::VirusTotal,
            Col::Value | Col::Events => {
                return Some("double-click: show its events in the file".into());
            }
            _ => return None,
        };
        if let Some(c) = result(self.look, s, it) {
            return Some(outcome_tip(c, self.tz));
        }
        Some(match (it.internal, Query::new(s, it.kind, &it.value)) {
            (Some(why), _) | (_, Err(why)) => format!("Never sent: {why}"),
            _ => "Not checked yet".into(),
        })
    }

    fn has_detail(&self) -> bool {
        false
    }
}

// -------------------------------------------------------------------- page

/// What the page needs from the app.
pub struct Env<'a> {
    pub look: &'a mut Lookups,
    pub keys: &'a Keys,
    pub settings: &'a mut LookupSettings,
    pub tz: &'a tz::Display,
    pub style: &'a Style,
}

/// What the page asks the app to do.
#[derive(Default)]
pub struct Asked {
    /// Show the events of these in the file tab.
    pub events: Option<Vec<u32>>,
    /// Open Settings at the lookups page.
    pub key: bool,
    /// The settings changed.
    pub save: bool,
}

/// Starts a check of `items`, after the question the first time.
fn check(t: &mut Tab, env: &mut Env<'_>, s: Service, items: &[u32], again: bool, out: &mut Asked) {
    if !env.keys.has(s) {
        out.key = true;
        return;
    }
    let Some(list) = t.iocs.list.clone() else {
        return;
    };
    let q: Vec<Query> = items
        .iter()
        .filter_map(|&i| askable(&list.items[i as usize], s, env.look, again))
        .collect();
    if q.is_empty() {
        t.iocs.note = Some(format!("Nothing here to check at {}", s.name()));
    } else if env.settings.agreed[s as usize] {
        env.look
            .start(s, q, env.keys.source(), env.settings.vt_per_minute);
    } else {
        t.iocs.ask = Some(Ask::Send(s, q));
    }
}

/// Search, filters and checks, above the table.
pub fn tools(ui: &mut Ui, t: &mut Tab, env: &mut Env<'_>, focus: bool, out: &mut Asked) {
    refresh(&mut t.iocs, env.look);
    let has = t.iocs.list.is_some();
    let mut rescan = None;
    ui.horizontal_wrapped(|ui| {
        let s = &mut t.iocs;
        let lbl = widgets::field_name(ui, "Search");
        let key = widgets::cmd(ui.ctx(), Key::F);
        let r = ui
            .add(
                egui::TextEdit::singleline(&mut s.search)
                    .hint_text(format!("part of a value ({key})"))
                    .desired_width(200.0),
            )
            .labelled_by(lbl.id)
            .on_hover_text("several, separated by spaces: any of them");
        if focus {
            r.request_focus();
        }
        ui.separator();
        ui.spacing_mut().item_spacing.x = 3.0;
        let all: usize = s.counts.iter().sum();
        if ui
            .selectable_label(s.group.is_none(), format!("All ({})", fmt_n(all as u64)))
            .clicked()
        {
            s.group = None;
        }
        for (g, name) in GROUPS {
            let n = s.counts[g as usize];
            let on = s.group == Some(g);
            let label = match n {
                0 => name.to_string(),
                n => format!("{name} ({})", fmt_n(n as u64)),
            };
            let r = ui.add_enabled(n > 0 || on, egui::Button::selectable(on, label));
            if r.on_disabled_hover_text("none in this list").clicked() {
                s.group = if on { None } else { Some(g) };
            }
        }
        ui.separator();
        ui.checkbox(
            &mut s.hide_internal,
            match s.hidden {
                0 => "Hide internal".to_string(),
                n => format!("Hide internal ({})", fmt_n(n as u64)),
            },
        )
        .on_hover_text(
            "private, loopback, link-local and reserved addresses, host names of private \
             networks, and the domain of the computers in this file",
        );
    });
    if !has {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        for s in Service::ALL {
            service(ui, t, env, s, out);
            ui.separator();
        }
        ui.add_enabled_ui(t.ready() && !t.iocs.running(), |ui| {
            let shown = t.view.len();
            let part = shown < t.table.row_count();
            widgets::menu_button(ui, "Scan again", |ui| {
                if widgets::item(ui, "The whole file") {
                    rescan = Some(false);
                }
                let (label, tip) = if part {
                    (
                        format!("The {} shown in the file tab", plural(shown, "row")),
                        "the rows left by the filters of the file tab",
                    )
                } else {
                    (
                        "The rows shown in the file tab".into(),
                        "the file tab shows every row: filter it first",
                    )
                };
                if widgets::entry(ui, part, &label, "", tip) {
                    rescan = Some(true);
                }
            });
        });
    });
    if let Some(shown) = rescan {
        start(t, shown);
        return;
    }
    if t.iocs.only.is_some() {
        ui.horizontal(|ui| {
            let th = crate::theme::current(ui.ctx());
            let n = t.iocs.only.as_ref().map_or(0, HashSet::len);
            let text = format!("IOCs of one cell ({n})");
            let (_, x) = widgets::chip(
                ui,
                &text,
                th.chip.fg.0,
                th.chip.fg.0,
                th.chip.bg.0,
                false,
                "only the values found in the cell you came from",
            );
            if x {
                t.iocs.set_only(None);
            }
        });
    }
    let list = t.iocs.list.clone().unwrap_or_default();
    let warn = |ui: &mut Ui, text: String| {
        ui.colored_label(ui.visuals().warn_fg_color, text);
    };
    if list.unlisted > 0 {
        warn(
            ui,
            format!(
                "The list stops at {} values: the file has others, in {} more places. Filter the \
                 file, then scan the rows shown.",
                fmt_n(list.items.len() as u64),
                fmt_n(list.unlisted)
            ),
        );
    }
    if list.read < list.total {
        warn(
            ui,
            format!(
                "Memory limit reached: only the first {} of {} rows were read. Filter the file, \
                 then scan the rows shown.",
                fmt_n(list.read),
                fmt_n(list.total)
            ),
        );
    }
}

/// Button, progress and last result of a service.
fn service(ui: &mut Ui, t: &mut Tab, env: &mut Env<'_>, s: Service, out: &mut Asked) {
    let k = s as usize;
    if let Some(r) = &env.look.runs[k] {
        let mut text = format!(
            "{}: {} of {}",
            s.name(),
            fmt_n(r.done as u64),
            fmt_n(r.total as u64)
        );
        if let Some((until, why)) = r.waiting {
            let left = until.saturating_duration_since(Instant::now());
            text.push_str(&format!(" · {why}, waiting {} s", left.as_secs() + 1));
        } else if let Some(d) = r.left() {
            text.push_str(&format!(" · {} left", lookup::about(d)));
        }
        ui.label(text);
        if ui
            .button("Stop")
            .on_hover_text(format!("stop asking {} (Esc)", s.name()))
            .clicked()
        {
            env.look.stop(s);
        }
        return;
    }
    let n = t.iocs.ready[k];
    let what = match s {
        Service::AbuseIpdb => plural(n as u64, "IP"),
        Service::VirusTotal => plural(n as u64, "value"),
    };
    if !env.keys.has(s) {
        if ui
            .button(format!("Add {} key…", s.name()))
            .on_hover_text(format!(
                "to check {what} at {}: an API key is needed (Settings > Lookups)",
                s.name()
            ))
            .clicked()
        {
            out.key = true;
        }
        return;
    }
    let tip = match s {
        Service::AbuseIpdb => {
            "Asks AbuseIPDB about every public address listed below that was not checked yet"
        }
        Service::VirusTotal => {
            "Reads VirusTotal's reports on every address, domain, URL and hash listed below that \
             was not checked yet. Nothing is uploaded or submitted for analysis"
        }
    };
    let last = env.look.last[k].as_ref();
    if n == 0 {
        // Said in words: a button that does nothing reads as broken.
        let text = match last {
            Some(l) => format!("{}: {}", s.name(), l.text),
            None => format!("{}: nothing to check", s.name()),
        };
        let color = match last {
            Some(l) if l.short => ui.visuals().warn_fg_color,
            _ => ui.visuals().weak_text_color(),
        };
        ui.colored_label(color, text).on_hover_text(
            "nothing left to check in the list below: public values only, each one once \
             (right-click one to check it again)",
        );
        return;
    }
    let r = ui
        .button(format!("Check {what} at {}", s.name()))
        .on_hover_text(tip);
    if r.clicked() {
        let all = std::mem::take(&mut t.iocs.order);
        check(t, env, s, &all, false, out);
        t.iocs.order = all;
    }
    if let Some(l) = &env.look.last[k] {
        let color = if l.short {
            ui.visuals().warn_fg_color
        } else {
            ui.visuals().weak_text_color()
        };
        ui.colored_label(color, &l.text);
    } else if n > 1
        && let Some(e) = estimate(s, n, env.settings)
    {
        ui.label(RichText::new(e).weak())
            .on_hover_text(FREE_TERMS[k]);
    }
}

/// What the documentation of each service says of its free key.
const FREE_TERMS: [&str; 2] = [
    "AbuseIPDB's free key: 1,000 checks a day, not for commercial use",
    "VirusTotal's free key: 4 requests a minute, 500 a day, not for commercial products or \
     services, nor for business workflows that do not contribute new files",
];

/// How long `n` checks take, when the pace is what decides it, and whether
/// a free key covers them.
fn estimate(s: Service, n: usize, set: &LookupSettings) -> Option<String> {
    let day = FREE_PER_DAY[s as usize];
    let over = n as u64 > day;
    match s {
        Service::AbuseIpdb => over.then(|| format!("a free key stops at {} a day", fmt_n(day))),
        Service::VirusTotal => {
            let free = set.vt_per_minute <= lookup::VT_FREE_PER_MINUTE;
            let d = lookup::vt_pace(set.vt_per_minute).as_secs_f64() * (n - 1) as f64;
            let t = lookup::about(std::time::Duration::from_secs_f64(d));
            let per = set.vt_per_minute;
            Some(if over && free {
                format!("{t} at {per} a minute; a free key stops at {day} a day")
            } else {
                format!("{t} at {per} a minute")
            })
        }
    }
}

/// The table, or the progress of the scan.
pub fn table(ui: &mut Ui, t: &mut Tab, env: &mut Env<'_>, out: &mut Asked) {
    if let Some(j) = &t.iocs.job {
        let done = j.done.load(Ordering::Relaxed);
        let mut cancel = false;
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.28).clamp(12.0, 160.0));
            ui.label(RichText::new("Looking for IOCs").strong());
            ui.label(format!(
                "{} of {} rows ({:.1} s)",
                fmt_n(done),
                fmt_n(j.total),
                j.started.elapsed().as_secs_f64()
            ));
            let frac = done as f32 / j.total.max(1) as f32;
            ui.add(egui::ProgressBar::new(frac).desired_width(260.0));
            cancel = ui
                .button("Cancel")
                .on_hover_text("stop the scan (Esc)")
                .clicked();
        });
        if cancel {
            t.iocs.cancel();
        }
        return;
    }
    let Some(list) = t.iocs.list.clone() else {
        match &t.iocs.error {
            Some(e) => {
                widgets::placeholder(ui, "No list", e);
                if ui
                    .vertical_centered(|ui| ui.button("Scan the whole file").clicked())
                    .inner
                {
                    start(t, false);
                }
            }
            None => widgets::placeholder(ui, "Waiting for the file to be indexed", ""),
        }
        return;
    };
    refresh(&mut t.iocs, env.look);
    let pass = ui.ctx().cumulative_pass_nr();
    let tags = match t.iocs.tags.take() {
        Some((n, tags)) if n + 1 >= pass => tags,
        _ => {
            t.iocs.tagged.clear();
            Arc::new(t.tag_set())
        }
    };
    t.iocs.tags = Some((pass, tags.clone()));
    let time_column = list
        .time_column
        .and_then(|c| t.table.columns.get(c).cloned());
    let highlight = match t.iocs.search.trim() {
        s if s.contains(char::is_whitespace) => "",
        s => s,
    }
    .to_string();
    let mut gs = std::mem::take(&mut t.iocs.grid);
    let mut act = None;
    let resp = {
        let s = &mut t.iocs;
        let mut tagged = std::mem::take(&mut s.tagged);
        let mut src = Source {
            list: &list,
            order: &s.order,
            look: env.look,
            tz: env.tz,
            sort: s.sort,
            tags: &tags,
            tagged: &mut tagged,
            time_column: time_column.as_deref(),
            theme: crate::theme::current(ui.ctx()),
            rows: Vec::new(),
            first: 0,
        };
        let st = Style {
            row_h: env.style.row_h,
            font: env.style.font.clone(),
            filter_h: 0.0,
            ..Style::default()
        };
        // The grid shows the selection: read as it was drawn.
        let sel: HashSet<u32> = {
            let g = std::mem::replace(&mut s.grid, gs);
            let v = s.selected();
            gs = std::mem::replace(&mut s.grid, g);
            v.into_iter().collect()
        };
        let mut menu = |ui: &mut Ui, row: u64, _: usize| {
            let Some(&at) = s.order.get(row as usize) else {
                return;
            };
            let one = [at];
            let many: Vec<u32> = if sel.contains(&at) && sel.len() > 1 {
                s.order
                    .iter()
                    .copied()
                    .filter(|i| sel.contains(i))
                    .collect()
            } else {
                one.to_vec()
            };
            if let Some(a) = row_menu(ui, &list, &many, env.look, env.keys) {
                act = Some((a, many));
            }
        };
        let r = grid::show(
            ui,
            egui::Id::unique("fhv-iocs"),
            &mut gs,
            &mut src,
            &st,
            &highlight,
            Callbacks {
                filter_cell: &mut |_, _, _| {},
                header_menu: &mut |_, _| {},
                cell_menu: &mut menu,
            },
        );
        s.tagged = tagged;
        r
    };
    t.iocs.grid = gs;
    if t.iocs.order.is_empty() {
        empty(ui, t, &list);
    }
    if let Some((c, _)) = resp.header_clicked {
        let col = COLS[c].0;
        let s = &mut t.iocs;
        // Numbers and results: the largest first; the rest from the start.
        let first = !matches!(col, Col::Kind | Col::Value | Col::First);
        s.sort = if s.sort.0 == col {
            (col, !s.sort.1)
        } else {
            (col, first)
        };
    }
    if let Some(row) = resp.double_clicked {
        out.events = t.iocs.order.get(row as usize).map(|&i| vec![i]);
    }
    let typing = ui.ctx().text_edit_focused() || widgets::dialog_open(ui.ctx());
    if !typing && ui.input(|i| i.key_pressed(Key::Enter)) {
        let v = t.iocs.selected();
        out.events = (!v.is_empty()).then_some(v);
    }
    if let Some((a, items)) = act {
        run(ui, t, env, a, &items, out);
    }
}

/// Nothing to list: why, and the way out.
fn empty(ui: &mut Ui, t: &mut Tab, list: &List) {
    let s = &mut t.iocs;
    let body = s.grid.body;
    ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
        if list.items.is_empty() {
            let text = format!(
                "No address, domain, URL, hash or e-mail address in {}.",
                plural(list.read, "row")
            );
            widgets::placeholder(ui, "No IOC found", &text);
            return;
        }
        if s.search.is_empty() && s.only.is_none() && s.group.is_none() {
            widgets::placeholder(ui, "Internal values only", "");
        } else {
            widgets::placeholder(ui, "No IOC matches", "");
        }
        if ui
            .vertical_centered(|ui| ui.button("Show all IOCs").clicked())
            .inner
        {
            s.search.clear();
            s.group = None;
            s.hide_internal = false;
            s.set_only(None);
        }
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Act {
    Events,
    Copy(bool),
    Csv,
    CsvAll,
    Tag,
    Check(Service, bool),
}

/// Rows holding one of `items`.
pub fn rows_of(list: &List, items: &[u32]) -> RoaringBitmap {
    let mut out = RoaringBitmap::new();
    for &i in items {
        out |= list.items[i as usize].rows();
    }
    out
}

fn row_menu(ui: &mut Ui, list: &List, items: &[u32], look: &Lookups, keys: &Keys) -> Option<Act> {
    let mut act = None;
    let n = items.len();
    let first = &list.items[items[0] as usize];
    let one = n == 1;
    let title = if one {
        first.value.chars().take(60).collect()
    } else {
        format!("{} IOCs selected", fmt_n(n as u64))
    };
    widgets::menu_title(ui, &title);
    // The rows of several overlap: their number is known once added up.
    let events = if one {
        plural(first.count() as u64, "event")
    } else {
        "events".into()
    };
    let (show, tag) = if one {
        (format!("Show its {events}"), format!("Tag its {events}"))
    } else {
        (
            format!("Show their {events}"),
            format!("Tag their {events}"),
        )
    };
    let tip = "filters the file tab to the rows that hold it";
    if widgets::entry(ui, true, &show, "Enter", tip) {
        act = Some(Act::Events);
    }
    if widgets::entry(ui, true, &tag, "", "") {
        act = Some(Act::Tag);
    }
    ui.separator();
    let key = widgets::cmd(ui.ctx(), Key::C);
    let s = if one { "" } else { "s" };
    if widgets::entry(ui, true, &format!("Copy value{s}"), &key, "") {
        act = Some(Act::Copy(false));
    }
    let tip = "1[.]1[.]1[.]1, hxxp://evil[.]com: safe to paste in a report";
    if widgets::entry(ui, true, &format!("Copy value{s} defanged"), "", tip) {
        act = Some(Act::Copy(true));
    }
    let tip = "with the counts, times and results";
    let label = if one {
        "Copy line as CSV".to_string()
    } else {
        format!("Copy {} lines as CSV", fmt_n(n as u64))
    };
    if widgets::entry(ui, true, &label, "", tip) {
        act = Some(Act::Csv);
    }
    if widgets::entry(
        ui,
        true,
        "Copy the whole table as CSV",
        "",
        "every line listed",
    ) {
        act = Some(Act::CsvAll);
    }
    ui.separator();
    for sv in Service::ALL {
        let sendable = |i: &&u32| {
            let it = &list.items[**i as usize];
            it.internal.is_none() && Query::new(sv, it.kind, &it.value).is_ok()
        };
        let can = items.iter().filter(sendable).count();
        let known = one && look.known(sv, &first.value);
        let why = if look.runs[sv as usize].is_some() {
            "a check is running".to_string()
        } else if can > 0 && !keys.has(sv) {
            "needs an API key: opens Settings".into()
        } else if can > 0 {
            String::new()
        } else if one {
            let why = Query::new(sv, first.kind, &first.value).err();
            format!("never sent: {}", first.internal.or(why).unwrap_or(""))
        } else {
            "none of them can be sent".into()
        };
        let verb = if known { "Check again" } else { "Check" };
        let what = if one {
            String::new()
        } else {
            format!(" {}", fmt_n(can as u64))
        };
        let label = format!("{verb}{what} at {}", sv.name());
        let ok = can > 0 && look.runs[sv as usize].is_none();
        if widgets::entry(ui, ok, &label, "", &why) {
            act = Some(Act::Check(sv, known));
        }
    }
    act
}

/// Values, one per line.
pub fn values(list: &List, items: &[u32], defanged: bool) -> String {
    items
        .iter()
        .map(|&i| {
            let it = &list.items[i as usize];
            if defanged {
                ioc::defang(it.kind, &it.value)
            } else {
                it.value.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn csv(ctx: &egui::Context, t: &Tab, env: &Env<'_>, items: &[u32]) -> String {
    let Some(list) = &t.iocs.list else {
        return String::new();
    };
    let theme = crate::theme::current(ctx);
    let tags = t.tag_set();
    let mut head: Vec<String> = COLS.iter().map(|c| c.1.to_string()).collect();
    for c in [Col::First, Col::Last] {
        head[c as usize] += &format!(" ({})", env.tz.name);
    }
    let mut out = String::new();
    crate::copyfmt::delimited(&mut out, ',', &head, "\n");
    for &i in items {
        let it = &list.items[i as usize];
        let n = match tags.is_empty() {
            true => 0,
            false => it.rows().intersection_len(&tags) as u32,
        };
        let mut c = cells(it, env.look, env.tz, n, &theme).text;
        // The number itself, and the whole value.
        c[Col::Events as usize] = it.count().to_string();
        c[Col::Value as usize] = it.value.to_string();
        crate::copyfmt::delimited(&mut out, ',', &c, "\n");
    }
    out
}

fn run(ui: &Ui, t: &mut Tab, env: &mut Env<'_>, a: Act, items: &[u32], out: &mut Asked) {
    let Some(list) = t.iocs.list.clone() else {
        return;
    };
    match a {
        Act::Events => out.events = Some(items.to_vec()),
        Act::Copy(d) => {
            ui.ctx().copy_text(values(&list, items, d));
            t.iocs.note = Some(format!("Copied {}", plural(items.len() as u64, "value")));
        }
        Act::Csv | Act::CsvAll => {
            let all = std::mem::take(&mut t.iocs.order);
            let which = if a == Act::Csv { items } else { &all };
            ui.ctx().copy_text(csv(ui.ctx(), t, env, which));
            t.iocs.note = Some(format!(
                "Copied {} as CSV",
                plural(which.len() as u64, "line")
            ));
            t.iocs.order = all;
        }
        Act::Tag => {
            let rows = rows_of(&list, items);
            if rows.len() > TAG_MAX {
                t.iocs.note = Some(format!(
                    "Not tagged: {} events, more than {}",
                    fmt_n(rows.len()),
                    fmt_n(TAG_MAX)
                ));
            } else if rows.len() > TAG_ASK {
                t.iocs.ask = Some(Ask::Tag(rows));
            } else {
                tag(t, &rows);
            }
        }
        Act::Check(s, again) => check(t, env, s, items, again, out),
    }
}

/// Tags rows; the notes of those tagged already stay.
fn tag(t: &mut Tab, rows: &RoaringBitmap) {
    let before = t.tags.len();
    for r in rows {
        t.tags.entry(r).or_default();
    }
    let new = (t.tags.len() - before) as u64;
    t.tags_unsaved |= new > 0;
    t.iocs.tags = None;
    t.repaint_cells();
    if t.filters_on_tags() {
        t.requery();
    }
    t.iocs.note = Some(match rows.len() - new {
        0 => format!("Tagged {}", plural(new, "event")),
        old => format!(
            "Tagged {} ({} already were)",
            plural(new, "event"),
            fmt_n(old)
        ),
    });
}

/// Copy shortcut of the page.
pub fn copy(ctx: &egui::Context, t: &mut Tab) {
    let sel = t.iocs.selected();
    if let Some(list) = &t.iocs.list
        && !sel.is_empty()
    {
        ctx.copy_text(values(list, &sel, false));
        t.iocs.note = Some(format!("Copied {}", plural(sel.len() as u64, "value")));
    }
}

/// The status line of the page.
pub fn status(ui: &mut Ui, t: &Tab, tz: &tz::Display) {
    ui.horizontal(|ui| {
        if let Some(l) = &t.iocs.list {
            ui.label(format!(
                "{}{}",
                match t.iocs.order.len() {
                    n if n == l.items.len() => String::new(),
                    n => format!("{} of ", fmt_n(n as u64)),
                },
                plural(l.items.len() as u64, "IOC")
            ));
            let what = if t.iocs.partial {
                format!(
                    "in {} of {} rows",
                    fmt_n(l.read),
                    fmt_n(t.table.row_count())
                )
            } else {
                format!("in {}", plural(l.read, "row"))
            };
            ui.label(RichText::new(format!("{what} ({:.0} ms)", l.ms)).weak())
                .on_hover_text("rows read by the scan");
            let n = t.iocs.selected().len();
            if n > 1 {
                ui.separator();
                ui.label(format!("{} selected", fmt_n(n as u64)));
            }
        }
        if let Some(n) = &t.iocs.note {
            ui.separator();
            ui.add(egui::Label::new(n).truncate());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(&tz.name).weak())
                .on_hover_text("time zone of the times shown (View > Time zone)");
        });
    });
}

/// Questions of the page.
pub fn dialogs(ctx: &egui::Context, t: &mut Tab, env: &mut Env<'_>, out: &mut Asked) {
    let Some(ask) = t.iocs.ask.take() else { return };
    let (mut yes, mut no) = (false, false);
    let open = match &ask {
        Ask::Tag(rows) => {
            let n = plural(rows.len(), "event");
            Dialog::new("Tag events", 380.0).show(ctx, |ui| {
                ui.label(format!("Tag {n}? Events tagged already keep their notes."));
                (yes, no) = widgets::buttons(ui, &format!("Tag {n}"), true);
            })
        }
        Ask::Send(s, q) => {
            let (n, name) = (plural(q.len() as u64, "value"), s.name());
            Dialog::new(&format!("Check at {name}"), 480.0).show(ctx, |ui| {
                send_text(ui, *s, &n);
                (yes, no) = widgets::buttons(ui, &format!("Send {n} to {name}"), true);
            })
        }
    };
    if yes {
        match ask {
            Ask::Tag(rows) => tag(t, &rows),
            Ask::Send(s, q) => {
                env.settings.agreed[s as usize] = true;
                out.save = true;
                env.look
                    .start(s, q, env.keys.source(), env.settings.vt_per_minute);
            }
        }
    } else if open && !no {
        t.iocs.ask = Some(ask);
    }
}

fn send_text(ui: &mut Ui, s: Service, n: &str) {
    let (host, what) = match s {
        Service::AbuseIpdb => ("api.abuseipdb.com", "public IP addresses"),
        Service::VirusTotal => (
            "www.virustotal.com",
            "public IP addresses, domains, URLs and hashes",
        ),
    };
    ui.label(format!(
        "{n} ({what}) will be sent to {host}, one at a time, with your API key. Nothing else \
         is: no event, no file, no file name. Internal addresses and names, and e-mail \
         addresses, are never sent."
    ));
    ui.add_space(4.0);
    ui.label(
        RichText::new(format!(
            "{} is a third party: what you ask it can reveal the investigation.",
            s.name()
        ))
        .color(ui.visuals().warn_fg_color),
    );
    if s == Service::VirusTotal {
        ui.label(
            RichText::new(
                "Its documentation says that values asked about are scanned, added to its dataset \
                 and visible to its community. URLs are sent whole, with what follows the \"?\". \
                 Do not send sensitive or personal data.",
            )
            .color(ui.visuals().warn_fg_color),
        );
    }
    ui.add_space(4.0);
    widgets::hint(ui, format!("{}.", FREE_TERMS[s as usize]));
    widgets::hint(ui, format!("Asked once for {}.", s.name()));
}

// ---------------------------------------------------------------- settings

/// Text of the key fields, wiped once saved.
#[derive(Default)]
pub struct KeyFields {
    text: [zeroize::Zeroizing<String>; 2],
    error: [Option<&'static str>; 2],
}

/// Settings > Lookups. Returns true when a setting changed.
pub fn settings(
    ui: &mut Ui,
    set: &mut LookupSettings,
    keys: &mut Keys,
    fields: &mut KeyFields,
) -> bool {
    let mut changed = false;
    ui.label(
        "The IOCs tab (Detection > List IOCs) can ask these services about the values it lists. \
         Nothing is sent until you click a check there.",
    );
    widgets::hint(
        ui,
        format!(
            "Keys are kept in {STORE}, never in the settings, sessions or logs of this app. A \
             saved key is not shown again."
        ),
    );
    for s in Service::ALL {
        let k = s as usize;
        ui.separator();
        widgets::section(ui, s.name());
        ui.push_id(s.name(), |ui| {
            let busy = keys.busy();
            match keys.status[k].clone() {
                Status::None => {}
                Status::Busy => {
                    ui.horizontal(|ui| {
                        crate::appearance::spinner(ui);
                        ui.label(format!("waiting for {STORE}…"));
                    });
                }
                st => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(match &st {
                            Status::Session(_) => "A key is set until you close the app.",
                            _ => "A key is saved.",
                        });
                        if ui
                            .add_enabled(!busy, egui::Button::new("Remove key"))
                            .on_hover_text(format!("delete it from {STORE}"))
                            .clicked()
                        {
                            keys.remove(s);
                        }
                    });
                    if let Status::Session(why) = &st {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            format!("It is in memory only: {why}."),
                        );
                    }
                }
            }
            ui.horizontal(|ui| {
                let label = if keys.has(s) { "New key" } else { "API key" };
                let l = ui.label(label);
                let id = ui.make_persistent_id("key");
                let r = ui
                    .add(
                        egui::TextEdit::singleline(&mut *fields.text[k])
                            .id(id)
                            .password(true)
                            .hint_text("paste it here")
                            .desired_width(260.0),
                    )
                    .labelled_by(l.id);
                let full = !fields.text[k].trim().is_empty();
                let save = ui
                    .add_enabled(full && !busy, egui::Button::new("Save key"))
                    .on_disabled_hover_text("paste a key first")
                    .clicked();
                if save || full && !busy && widgets::enter(ui, &r) {
                    match Secret::new(&fields.text[k]) {
                        Ok(key) => {
                            keys.save(s, key);
                            fields.error[k] = None;
                        }
                        Err(e) => fields.error[k] = Some(e),
                    }
                    fields.text[k] = Default::default();
                    // The field's undo history holds the key too.
                    ui.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
                }
            });
            let error = fields.error[k].map(str::to_string);
            if let Some(e) = error.or_else(|| keys.error[k].clone()) {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            widgets::hint(ui, format!("{}.", FREE_TERMS[k]));
            if s == Service::VirusTotal {
                ui.horizontal(|ui| {
                    let l = ui.label("Requests per minute");
                    changed |= ui
                        .add(egui::DragValue::new(&mut set.vt_per_minute).range(1..=1000))
                        .labelled_by(l.id)
                        .on_hover_text("4 with a free key; more only if your plan allows it")
                        .changed();
                });
                widgets::hint(
                    ui,
                    "Reports are read, nothing is uploaded or submitted. VirusTotal keeps the \
                     values it is asked about.",
                );
            }
            if set.agreed[k] {
                ui.horizontal(|ui| {
                    ui.label(format!("Checks at {} start without asking.", s.name()));
                    if ui.button("Ask again").clicked() {
                        set.agreed[k] = false;
                        changed = true;
                    }
                });
            }
        });
    }
    changed
}
