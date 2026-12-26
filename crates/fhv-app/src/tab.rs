//! One open file: table, background jobs, filters, sort, tags, column
//! layout and the grid source adapter.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use eframe::egui::Color32;
use fhv_engine::columns::Kind;
use fhv_engine::filter::{Engine, Expr, Op, Pred, Target};
use fhv_engine::sort::SortKey;
use fhv_engine::view::{Query, View};
use fhv_engine::{OnDisk, OpenOptions, Phase, Rows, Table};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};

use crate::convert::Reader;
use crate::grid::{GridSource, GridState};
use crate::settings::RowNumMode;
use crate::tz;

/// Display columns before the file columns.
pub const DC_TAG: usize = 0;
pub const DC_NUM: usize = 1;
pub const DC_FIRST: usize = 2;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ColFilter {
    /// Quick "contains" text from the filter row.
    pub quick: String,
    /// The quick text is inverted (does not contain).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quick_not: bool,
    /// Further conditions on the column.
    pub conds: Vec<Op>,
    /// Conditions combine with OR instead of AND.
    pub any: bool,
    pub case_sensitive: bool,
    /// Value-list selection (`in` / `not in` of dictionary values, or
    /// "= / ≠ this value" from a cell). Matched exactly (case and spaces
    /// count) whatever `case_sensitive` says: the list names values that
    /// differ only by case separately. ANDed with the other conditions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Op>,
}

impl ColFilter {
    pub fn is_active(&self) -> bool {
        !self.quick.is_empty() || !self.conds.is_empty() || self.values.is_some()
    }

    /// Inverts one chip: the quick text (`None`), the value selection
    /// (`Some(usize::MAX)`) or condition `i`. Natural opposites swap
    /// (`contains` / `not contains`...), other operators get a NOT.
    pub fn invert(&mut self, i: Option<usize>) {
        match i {
            None => self.quick_not = !self.quick_not,
            Some(usize::MAX) => self.values = self.values.take().map(|o| o.negated()),
            Some(i) => {
                if let Some(o) = self.conds.get_mut(i) {
                    *o = o.negated();
                }
            }
        }
    }

    /// Whether the value-list selection keeps value `v`.
    pub fn keeps_value(&self, v: &str) -> bool {
        match &self.values {
            Some(Op::In(vs)) => vs.iter().any(|x| x == v),
            Some(Op::NotIn(vs)) => !vs.iter().any(|x| x == v),
            _ => true,
        }
    }

    /// Value-list selection from the ticked values of the full list (the
    /// shorter of `in` / `not in`; none when everything is ticked).
    pub fn set_values<'a>(&mut self, all: impl IntoIterator<Item = (&'a str, bool)>) {
        let (mut on, mut off) = (Vec::new(), Vec::new());
        for (v, keep) in all {
            if keep { &mut on } else { &mut off }.push(v.to_string());
        }
        self.values = if off.is_empty() {
            None
        } else if on.len() <= off.len() {
            Some(Op::In(on))
        } else {
            Some(Op::NotIn(off))
        };
    }

    /// "= this value" (keep only `v`) or "≠ this value" (drop `v`), on top
    /// of the current value selection.
    pub fn filter_value(&mut self, v: String, exclude: bool) {
        let kept = self.keeps_value(&v);
        self.values = Some(match (exclude, self.values.take()) {
            (false, _) => Op::In(if kept { vec![v] } else { Vec::new() }),
            (true, Some(Op::In(mut vs))) => {
                vs.retain(|x| *x != v);
                Op::In(vs)
            }
            (true, Some(Op::NotIn(mut vs))) => {
                if kept {
                    vs.push(v);
                }
                Op::NotIn(vs)
            }
            (true, _) => Op::NotIn(vec![v]),
        });
    }
}

pub enum JobKind {
    Query,
    CopyColumn,
    CopyCells,
    Search,
    Export(PathBuf),
}

pub enum JobResult {
    /// The view, and the (blank, unparsable) cell counts of the columns
    /// with an active range condition (rows those conditions exclude).
    View(
        View,
        Vec<(usize, (u64, u64))>,
        Option<crate::groups::Outcome>,
    ),
    Hits(RoaringBitmap),
    /// Rows written, and how many of them have more fields than the header.
    Exported(u64, u64),
    /// Text, values in it, and values there were.
    Text(String, u64, u64),
    /// A copy of the selection, and its status line.
    Clip(crate::copyfmt::Clip, String),
}

pub struct Job {
    pub kind: JobKind,
    pub started: Instant,
    rx: Receiver<Result<JobResult, String>>,
    /// The query that produced this job (to tell stale results).
    pub query: Option<Query>,
    /// Group levels of a query job.
    pub groups: Vec<fhv_engine::group::Level>,
    /// Sigma sort of a query job.
    sigma_sort: Option<(bool, usize)>,
    /// [`Tab::kind_gen`] when it started.
    kind_gen: u64,
}

/// (data row, number column) and the number shown.
type NumCache = ((u32, Option<usize>), String);

pub struct Tab {
    pub path: PathBuf,
    /// For a CSV written by forhunt: (tab name, evidence path) (D-033).
    pub origin: Option<(String, String)>,
    /// For a CSV written by forhunt: the evidence files and folders it was
    /// parsed from. Nothing is ever written to them or inside them.
    pub inputs: Vec<PathBuf>,
    /// Who converted `inputs`, and who wrote this CSV (a folder can give
    /// several): what a session needs to convert them again.
    pub readers: Option<(Reader, Reader)>,
    /// The file on disk compared with the one that was opened, and when it
    /// was last looked at.
    pub disk: OnDisk,
    disk_seen: Instant,
    /// Something the app must tell in its warning box.
    pub notice: Option<String>,
    /// Tagged rows of a loaded session with the hash of what they held,
    /// compared once the file is indexed.
    pub tag_check: Vec<(u32, String)>,
    /// Changes when a column is read another way.
    kind_gen: u64,
    pub table: Arc<Table>,
    pub engine: Arc<Engine>,
    /// Column kinds were set by the analyst since the app last saved them
    /// in the per-file settings cache.
    pub formats_changed: bool,
    loader: Option<Receiver<Result<(), String>>>,
    pub load_error: Option<String>,
    pub filters: Vec<ColFilter>,
    pub search: String,
    /// The global search also filters rows (else it only highlights).
    pub search_filter: bool,
    pub search_hits: Option<Arc<RoaringBitmap>>,
    pub(crate) hits_for: String,
    pub tagged_only: bool,
    pub bad_only: bool,
    pub tags: BTreeMap<u32, String>,
    /// Changed since the last session save or load.
    pub tags_unsaved: bool,
    pub sort: Vec<SortKey>,
    /// Sort by Sigma level (true: most severe first), alone (#44).
    pub sigma_sort: Option<bool>,
    /// The Sigma sort of the view shown, with the results it used.
    pub(crate) sigma_sorted: Option<(bool, usize)>,
    pub view: View,
    view_gen: u64,
    pub job: Option<Job>,
    pub(crate) pending: bool,
    /// Last edit of a filter / the search text (queries wait for a pause).
    pub(crate) changed_at: Instant,
    search_seen: String,
    pub last_ms: Option<f64>,
    pub status: Option<String>,
    /// File columns in display order (hidden ones are absent).
    pub order: Vec<usize>,
    pub widths: HashMap<usize, f32>,
    /// Widths time columns got from their first value (None: not yet).
    times_fitted: Option<HashMap<usize, f32>>,
    /// Hidden column -> the visible column it followed (D-070).
    pub hidden_after: HashMap<usize, Option<usize>>,
    /// Columns taken out of `order` because they are group levels and
    /// "Hide grouped columns" is on, with the columns before them in the
    /// layout at that time (#29): they go back after the last one shown.
    pub group_hidden: HashMap<usize, Vec<usize>>,
    pub grid: GridState,
    pub(crate) rows: Rows,
    rows_key: Option<(u64, Range<u64>)>,
    /// Display zone: time-column range operands are read in it (D-038).
    tz: tz::Display,
    pub(crate) last_query: Option<Query>,
    /// Text the app should put on the clipboard (from a background job).
    pub clipboard: Option<crate::copyfmt::Clip>,
    bad: Option<Arc<RoaringBitmap>>,
    /// Search hits within the current view (recomputed when either changes).
    pub hits_in_view: Option<u64>,
    /// Per column with an active range condition: (blank, unparsable)
    /// cells, which that condition excludes (shown on its chip).
    pub excluded: HashMap<usize, (u64, u64)>,
    /// Last `row_number` answer ((row, column), number): the status bar and
    /// detail pane ask every frame, a file column costs a row read.
    num_cache: std::cell::RefCell<Option<NumCache>>,
    /// Texts of the # column for the prepared rows.
    nums: Vec<String>,
    nums_first: u64,
    /// The file's own row-number column, once detected after indexing
    /// (D-042).
    detected: Arc<OnceLock<Option<usize>>>,
    pub rownum_mode: RowNumMode,
    /// Query bar text, and the part of the last applied query that the
    /// column filters cannot hold (D-045).
    pub query: crate::querybar::QueryState,
    /// Coloring rules and their results for the prepared rows (D-065).
    pub colors: crate::rules::TabRules,
    /// Duplicate / unique highlighting per column (D-066).
    pub dupes: crate::dupes::Dupes,
    /// Sigma detections: results, run, filter (D-101).
    pub sigma: crate::sigma::TabSigma,
    /// The IOCs of the file: list, its tab, filter.
    pub iocs: crate::iocs::TabIocs,
    /// Grouping: levels, tree and grid lines (D-075).
    pub groups: crate::groups::GroupState,
    /// Grouped grid: index in `rows` of each prepared line (None for a
    /// group header), from line `slots_first`.
    slots: Vec<Option<u64>>,
    slots_first: u64,
    /// Status-bar count / sum of the cell selection it was computed for.
    #[allow(clippy::type_complexity)]
    pub sel_stats: Option<(
        (crate::selection::CellSel, crate::selection::RowSet, bool),
        Option<(u64, f64)>,
    )>,
    /// The view is every event around a row's time.
    pub around: Option<crate::around::Around>,
    /// The width being typed for one.
    pub around_ask: Option<crate::around::Ask>,
    /// The one a loaded session had, until the file is indexed.
    pub around_wanted: Option<Box<crate::around::Wanted>>,
    /// What to select and scroll to when the rows asked for are shown.
    pub(crate) place: Option<crate::around::Place>,
}

/// Rows that hold the search text, in a cell or (`sigma`) in the Sigma
/// columns (#44).
pub(crate) fn search_term(text: &str, sigma: Option<Arc<RoaringBitmap>>) -> Expr {
    let pred = Expr::Pred(Pred {
        target: Target::Any,
        op: Op::Contains(text.to_string()),
        case_sensitive: false,
    });
    match sigma {
        Some(rows) => Expr::Or(vec![pred, Expr::Rows(rows)]),
        None => pred,
    }
}

/// Width a time column opens with, until its first value is read.
const TIME_WIDTH: f32 = 216.0;

fn initial_width(name: &str) -> f32 {
    match name.to_ascii_lowercase().as_str() {
        n if n.contains("payload") && !n.contains("data") => 420.0,
        n if n.contains("time")
            || n.contains("date")
            || n.contains("created")
            || n.contains("modified") =>
        {
            TIME_WIDTH
        }
        n if n.contains("id") && n.len() <= 9 => 80.0,
        _ => 150.0,
    }
}

impl Tab {
    /// Opens with a given dialect (header on/off, delimiter) instead of the
    /// detected one.
    pub fn open(
        path: &Path,
        cache: &Path,
        dialect: Option<fhv_engine::Dialect>,
    ) -> anyhow::Result<Tab> {
        let mut opts = OpenOptions::new(cache);
        opts.dialect = dialect;
        let table = Arc::new(Table::open(path, opts)?);
        let (tx, rx) = channel();
        let detected = Arc::new(OnceLock::new());
        {
            let t = table.clone();
            let det = detected.clone();
            std::thread::Builder::new()
                .name("fhv-index".into())
                .spawn(move || {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        t.build()?;
                        let _ = det.set(fhv_engine::rownum::detect_table(&t));
                        Ok::<(), fhv_engine::Error>(())
                    }));
                    let _ = tx.send(match r {
                        Ok(r) => r.map_err(|e| e.to_string()),
                        Err(_) => Err("internal error while indexing (panic)".into()),
                    });
                })?;
        }
        let ncols = table.columns.len();
        let widths = table
            .columns
            .iter()
            .enumerate()
            .map(|(i, n)| (i, initial_width(n)))
            .collect();
        Ok(Tab {
            path: path.to_path_buf(),
            origin: None,
            inputs: Vec::new(),
            readers: None,
            disk: OnDisk::Same,
            disk_seen: Instant::now(),
            notice: None,
            tag_check: Vec::new(),
            kind_gen: 0,
            engine: Arc::new(Engine::new(table.clone())),
            table,
            loader: Some(rx),
            load_error: None,
            filters: vec![ColFilter::default(); ncols],
            search: String::new(),
            search_filter: true,
            search_hits: None,
            hits_for: String::new(),
            tagged_only: false,
            bad_only: false,
            tags: BTreeMap::new(),
            tags_unsaved: false,
            sort: Vec::new(),
            sigma_sort: None,
            sigma_sorted: None,
            view: View::default(),
            view_gen: 0,
            job: None,
            pending: false,
            changed_at: Instant::now(),
            search_seen: String::new(),
            last_ms: None,
            status: None,
            order: (0..ncols).collect(),
            widths,
            times_fitted: None,
            hidden_after: HashMap::new(),
            group_hidden: HashMap::new(),
            grid: GridState::default(),
            // The grid shows at most a few hundred characters of a cell.
            rows: {
                let mut r = Rows::default();
                r.max_cell = 4096;
                r
            },
            rows_key: None,
            tz: tz::Display::new("UTC"),
            last_query: None,
            formats_changed: false,
            nums: Vec::new(),
            nums_first: 0,
            detected,
            rownum_mode: RowNumMode::Auto,
            query: Default::default(),
            colors: Default::default(),
            dupes: Default::default(),
            sigma: Default::default(),
            iocs: Default::default(),
            groups: Default::default(),
            slots: Vec::new(),
            slots_first: 0,
            clipboard: None,
            sel_stats: None,
            bad: None,
            hits_in_view: None,
            excluded: HashMap::new(),
            num_cache: Default::default(),
            around: None,
            around_ask: None,
            around_wanted: None,
            place: None,
        })
    }

    pub fn title(&self) -> String {
        if let Some((name, _)) = &self.origin {
            return name.clone();
        }
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// What the tab shows: the evidence for forhunt tabs, else the file.
    pub fn shown_path(&self) -> String {
        match &self.origin {
            Some((_, ev)) => ev.clone(),
            None => self.path.display().to_string(),
        }
    }

    pub fn loading(&self) -> bool {
        self.loader.is_some()
    }

    /// Ready for filters and sorts (index and column indexes done).
    pub fn ready(&self) -> bool {
        self.loader.is_none() && self.load_error.is_none()
    }

    /// Structural and ragged bad rows (computed once the index is done).
    pub fn bad_rows(&mut self) -> Arc<RoaringBitmap> {
        if let Some(b) = &self.bad {
            return b.clone();
        }
        let b = Arc::new(self.compute_bad_rows());
        if self.ready() {
            self.bad = Some(b.clone());
        }
        b
    }

    fn compute_bad_rows(&self) -> RoaringBitmap {
        let mut b = self.table.structural_bad_rows();
        if let Some(ci) = self.table.column_index() {
            b |= &ci.ragged;
        }
        b
    }

    /// Kind of file column `c` as filters, sorts and display use it.
    pub fn kind(&self, c: usize) -> Kind {
        self.engine.kind(c)
    }

    /// Kind of column `c` as profiled (before any override).
    pub fn detected_kind(&self, c: usize) -> Kind {
        self.table
            .column_index()
            .and_then(|ci| ci.cols.get(c).map(|x| x.kind))
            .unwrap_or(Kind::Text)
    }

    /// Sets the day/month order of the dates of column `c` (None: as
    /// detected). Filters, sorts and display follow it.
    pub fn set_date_order(&mut self, c: usize, order: Option<fhv_engine::time::Order>) {
        let base = match self.detected_kind(c) {
            Kind::Time(f) if f.shape == fhv_engine::time::Shape::Text => f,
            _ => fhv_engine::time::Fmt::default(),
        };
        self.set_kind(
            c,
            order.map(|order| Kind::Time(fhv_engine::time::Fmt { order, ..base })),
        );
    }

    /// Sets how column `c` is read (a date format, or not a date; None: as
    /// detected). Filters, sorts and display follow it.
    pub fn set_kind(&mut self, c: usize, kind: Option<Kind>) {
        self.engine.set_kind(c, kind);
        self.kind_gen += 1;
        self.rows_key = None;
        self.colors.invalidate();
        self.formats_changed = true;
        // Same query, different meaning: run it again.
        self.last_query = None;
        self.requery();
        crate::around::kind_changed(self, c);
    }

    /// Analyst-set kinds by column name, as spec strings (sessions and the
    /// per-file settings cache).
    pub fn kind_specs(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self
            .engine
            .kind_overrides()
            .into_iter()
            .map(|(c, k)| (self.table.columns[c].clone(), crate::session::kind_spec(k)))
            .collect();
        v.sort();
        v
    }

    /// Applies kinds saved by name; returns the names not in this file or
    /// with a spec that no longer reads.
    pub fn apply_kind_specs(&mut self, specs: &[(String, String)]) -> Vec<String> {
        let mut bad = Vec::new();
        for (n, spec) in specs {
            match (
                self.table.columns.iter().position(|c| c == n),
                crate::session::kind_from_spec(spec),
            ) {
                (Some(c), Some(k)) => self.set_kind(c, Some(k)),
                _ => bad.push(n.clone()),
            }
        }
        bad
    }

    /// Time / number columns with a range condition.
    fn range_columns(&self) -> Vec<usize> {
        let in_query = self.query_range_columns();
        (0..self.filters.len())
            .filter(|&c| {
                if in_query.contains(&c) {
                    return true;
                }
                if self.around.as_ref().is_some_and(|a| a.col == c) {
                    return true;
                }
                !matches!(self.kind(c), Kind::Text) && self.filters[c].conds.iter().any(is_range)
            })
            .collect()
    }

    /// Those of the part of the query no column filter holds.
    pub fn query_range_columns(&self) -> Vec<usize> {
        fn walk(e: &Expr, out: &mut Vec<usize>) {
            match e {
                Expr::And(xs) | Expr::Or(xs) => xs.iter().for_each(|x| walk(x, out)),
                Expr::Not(x) => walk(x, out),
                Expr::Pred(Pred {
                    target: Target::Column(c),
                    op,
                    ..
                }) if is_range(op) => out.push(*c),
                _ => {}
            }
        }
        let mut out = Vec::new();
        if let Some(e) = &self.query.residual {
            walk(e, &mut out);
        }
        out.retain(|&c| !matches!(self.kind(c), Kind::Text));
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn tag_set(&self) -> RoaringBitmap {
        self.tags.keys().copied().collect()
    }

    /// The filter expression of the current UI state (None = all rows).
    pub fn expr(&self) -> Option<Expr> {
        let mut all = self.column_terms(true);
        if let Some(a) = &self.around {
            all.push(a.expr());
            if a.keep {
                all.extend(a.back.state.expr(self));
            }
        }
        if let Some(q) = &self.query.residual {
            all.push(crate::querybar::to_utc(self, q.clone()));
        }
        if self.search_filter && !self.search.is_empty() {
            all.push(search_term(
                &self.search,
                self.sigma.find_rows(&self.search),
            ));
        }
        if self.tagged_only {
            all.push(Expr::Rows(Arc::new(self.tag_set())));
        }
        if let Some(rows) = self.sigma.col_filter_rows() {
            all.push(Expr::Rows(rows));
        }
        if let Some(rows) = self.sigma.filter_rows() {
            all.push(if self.sigma.focus_not {
                Expr::Not(Box::new(Expr::Rows(rows)))
            } else {
                Expr::Rows(rows)
            });
        }
        all.extend(self.iocs.filter());
        if self.bad_only {
            all.push(self.bad_term());
        }
        (!all.is_empty()).then_some(Expr::And(all))
    }

    /// Rows that do not parse. Not cached yet (e.g. "bad rows only"
    /// restored by a session before the toolbar asked): computed, never
    /// dropped.
    pub(crate) fn bad_term(&self) -> Expr {
        Expr::Rows(match &self.bad {
            Some(b) => b.clone(),
            None => Arc::new(self.compute_bad_rows()),
        })
    }

    /// The rows shown depend on the tags: ask again when they change.
    pub fn filters_on_tags(&self) -> bool {
        let kept = self.around.as_ref().filter(|a| a.keep);
        self.tagged_only || kept.is_some_and(|a| a.back.state.tagged_only)
    }

    /// The column filters as ANDed terms, time operands rewritten to UTC
    /// when `utc` (D-038), else as the analyst wrote them.
    pub fn column_terms(&self, utc: bool) -> Vec<Expr> {
        self.terms_of(&self.filters, utc)
    }

    /// The same for other column filters of this file.
    pub fn terms_of(&self, filters: &[ColFilter], utc: bool) -> Vec<Expr> {
        let mut all = Vec::new();
        for (c, f) in filters.iter().enumerate() {
            let time_order = match self.kind(c) {
                Kind::Time(o) => Some(o),
                _ => None,
            };
            let pred = |op: Op| {
                Expr::Pred(Pred {
                    target: Target::Column(c),
                    op: match time_order {
                        Some(o) if utc => self.tz.op_to_utc(&op, o),
                        _ => op,
                    },
                    case_sensitive: f.case_sensitive,
                })
            };
            if !f.quick.is_empty() {
                let q = Op::Contains(f.quick.clone());
                all.push(pred(if f.quick_not { q.negated() } else { q }));
            }
            if !f.conds.is_empty() {
                let xs: Vec<Expr> = f.conds.iter().cloned().map(pred).collect();
                all.push(if f.any { Expr::Or(xs) } else { Expr::And(xs) });
            }
            if let Some(op) = &f.values {
                all.push(Expr::Pred(Pred {
                    target: Target::Column(c),
                    op: op.clone(),
                    case_sensitive: true,
                }));
            }
        }
        all
    }

    #[cfg(test)]
    pub fn view_query_for_test(&self) -> Option<&Query> {
        self.last_query.as_ref()
    }

    /// Display zone name, and whether it differs from UTC.
    pub fn tz_display(&self) -> &tz::Display {
        &self.tz
    }

    pub fn query(&self) -> Query {
        Query {
            filter: self.expr(),
            sort: self.sort.clone(),
        }
    }

    /// Re-runs the query (after any filter/sort/tag change).
    pub fn requery(&mut self) {
        self.query.stale = true;
        self.pending = true;
        self.changed_at = Instant::now();
    }

    pub(crate) fn spawn<F>(&mut self, kind: JobKind, query: Option<Query>, f: F)
    where
        F: FnOnce() -> Result<JobResult, String> + Send + 'static,
    {
        self.table.progress.reset_cancel();
        let (tx, rx) = channel();
        let _ = std::thread::Builder::new()
            .name("fhv-job".into())
            .spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                    .unwrap_or_else(|_| Err("internal error (panic)".into()));
                let _ = tx.send(r);
            });
        self.job = Some(Job {
            kind,
            started: Instant::now(),
            rx,
            query,
            groups: Vec::new(),
            sigma_sort: None,
            kind_gen: self.kind_gen,
        });
    }

    /// Cancels the running job, or the indexing while the file loads.
    pub fn cancel_job(&mut self) {
        if self.job.is_some() || self.loader.is_some() {
            self.table.progress.cancel();
        }
    }

    /// Exports the view (or its tagged rows) in display order, in the
    /// background (row selection included).
    pub fn start_export(
        &mut self,
        path: PathBuf,
        tagged: bool,
        cols: Vec<usize>,
        fmt: fhv_engine::export::Format,
    ) {
        let tags = Arc::new(self.tag_set());
        self.export_rows(path, cols, fmt, move |view| {
            if tagged {
                match &view.order {
                    Some(o) => o.iter().copied().filter(|r| tags.contains(*r)).collect(),
                    None => (&*view.rows & &*tags).iter().collect(),
                }
            } else {
                view.iter().collect()
            }
        });
    }

    /// Exports the rows at the given display positions (the selection).
    pub fn start_export_positions(
        &mut self,
        path: PathBuf,
        positions: Vec<Range<u64>>,
        cols: Vec<usize>,
        fmt: fhv_engine::export::Format,
    ) {
        let lines = self.groups.lines.clone();
        self.export_rows(path, cols, fmt, move |view| {
            positions
                .iter()
                .flat_map(|r| r.clone())
                .filter_map(|l| crate::groups::pos_at(lines.as_deref(), l))
                .map_while(|p| view.row_at(p))
                .collect()
        });
    }

    fn export_rows(
        &mut self,
        path: PathBuf,
        cols: Vec<usize>,
        fmt: fhv_engine::export::Format,
        pick: impl FnOnce(&View) -> Vec<u32> + Send + 'static,
    ) {
        if self.job.is_some() || !self.ready() {
            self.status = Some("Busy: wait for the current operation".into());
            return;
        }
        if !self.view_is_current("Not exported") {
            return;
        }
        let t = self.table.clone();
        let p = path.clone();
        let view = self.view.clone();
        self.spawn(JobKind::Export(path), None, move || {
            let rows = pick(&view);
            let (n, longer) = write_whole(&p, |w| {
                fhv_engine::export::export_counted(&t, &rows, &cols, fmt, w)
                    .map_err(|e| e.to_string())
            })?;
            Ok(JobResult::Exported(n, longer))
        });
    }

    /// True when the rows shown are the result of the filter and sort
    /// shown (not a typing pause, not a failed or cancelled query); else
    /// says why `what` did not happen.
    fn view_is_current(&mut self, what: &str) -> bool {
        if !self.disk_allows(what) {
            return false;
        }
        if self.pending
            || self.last_query.as_ref() != Some(&self.query())
            || self.sigma_sorted != self.sigma_sort_key()
            || self.groups.levels != self.groups.applied
        {
            self.status = Some(format!(
                "{what}: the current filter / sort is not applied yet or failed; \
                 wait for it (or fix it), then try again"
            ));
            return false;
        }
        true
    }

    /// Looks at the file again. False, and says so, when it was written
    /// over since it was opened: what is read now is not what was indexed.
    pub fn disk_allows(&mut self, what: &str) -> bool {
        self.look_at_disk();
        if self.disk == OnDisk::Changed {
            self.status = Some(format!(
                "{what}: the file was changed after it was opened; reopen it first"
            ));
        }
        self.disk != OnDisk::Changed
    }

    fn look_at_disk(&mut self) {
        self.disk_seen = Instant::now();
        // What happened to it stays true until it is opened again.
        self.disk = self.disk.max(self.table.on_disk());
    }

    /// Copies the values of file column `c` in the view (first 1 M rows),
    /// one per line, in the background.
    pub fn start_copy_column(&mut self, c: usize) {
        if self.job.is_some() || !self.ready() {
            self.status = Some("Busy: wait for the current operation".into());
            return;
        }
        if !self.view_is_current("Not copied") {
            return;
        }
        const MAX: usize = 1_000_000;
        let rows: Vec<u32> = self.view.iter().take(MAX).collect();
        let all = self.view.len();
        let t = self.table.clone();
        self.spawn(JobKind::CopyColumn, None, move || {
            let mut out = String::new();
            let mut buf = fhv_engine::Rows::default();
            for (k, ch) in rows.chunks(4096).enumerate() {
                if t.progress.cancelled() {
                    return Err("cancelled".into());
                }
                t.read_row_list((k * 4096) as u64, ch, &mut buf)
                    .map_err(|e| e.to_string())?;
                for i in 0..ch.len() {
                    out.push_str(buf.cell((k * 4096 + i) as u64, c));
                    out.push('\n');
                }
            }
            Ok(JobResult::Text(out, rows.len() as u64, all))
        });
    }

    fn start_search(&mut self) {
        let engine = self.engine.clone();
        let needle = self.search.clone();
        self.hits_for = needle.clone();
        // Those of another text say nothing about this one.
        self.search_hits = None;
        self.update_hits();
        self.sigma.update_find(&needle);
        let sigma = self.sigma.find_rows(&needle);
        self.spawn(JobKind::Search, None, move || {
            let mut b = engine
                .eval(&Expr::Pred(Pred {
                    target: Target::Any,
                    op: Op::Contains(needle),
                    case_sensitive: false,
                }))
                .map_err(|e| e.to_string())?;
            if let Some(rows) = sigma {
                b |= &*rows;
            }
            Ok(JobResult::Hits(b))
        });
    }

    /// Advances background work; call every frame. Returns true while
    /// something is running or about to start (to keep repainting).
    pub fn poll(&mut self, tz_name: &str) -> bool {
        if self.tz.name != tz_name {
            self.tz = tz::Display::new(tz_name);
            self.rows_key = None;
            self.colors.invalidate();
            self.fit_times(true);
            // Time filters are read in the display zone.
            self.requery();
        }
        self.fit_times(false);
        if self.disk_seen.elapsed().as_secs() >= 2 {
            self.look_at_disk();
        }
        if let Some(rx) = &self.loader {
            match rx.try_recv() {
                Ok(r) => {
                    self.loader = None;
                    match r {
                        Ok(()) => {
                            self.pending = true;
                            // Column kinds are known now.
                            self.fit_times(true);
                            self.colors.invalidate();
                            self.rows_key = None;
                            let n = self.table.row_count();
                            self.tags.retain(|r, _| (*r as u64) < n);
                        }
                        Err(e) => self.load_error = Some(e),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.loader = None;
                    self.load_error = Some("indexing stopped".into());
                }
                Err(_) => {
                    // While indexing: all rows found so far, in file order.
                    let n = self.table.row_count();
                    if self.view.len() != n {
                        self.view = View::all(n);
                        self.view_gen += 1;
                    }
                }
            }
        }
        if let Some(job) = &self.job {
            match job.rx.try_recv() {
                Ok(r) => {
                    let job = self.job.take();
                    let ms = job
                        .as_ref()
                        .map(|j| j.started.elapsed().as_secs_f64() * 1e3);
                    // Esc was for this job: what reads the table next must
                    // not stop at once.
                    self.table.progress.reset_cancel();
                    // Computed while a column was read another way: the
                    // query waiting gives the right rows.
                    let stale = job.as_ref().is_some_and(|j| {
                        matches!(j.kind, JobKind::Query) && j.kind_gen != self.kind_gen
                    });
                    let r = if stale { Err("cancelled".into()) } else { r };
                    match r {
                        Ok(JobResult::View(v, counts, grouped)) => {
                            self.excluded = counts.into_iter().collect();
                            let sel_row = self.grid.selected.and_then(|p| self.row_at(p));
                            let (q, levels, sigma_sorted) = job
                                .map_or((None, Vec::new(), None), |j| {
                                    (j.query, j.groups, j.sigma_sort)
                                });
                            self.sigma_sorted = sigma_sorted;
                            let mut tree = None;
                            self.groups.warning = None;
                            self.view = match grouped {
                                None => {
                                    if let Some(q) = &q {
                                        self.groups.base = Some((q.clone(), v.clone()));
                                    }
                                    v
                                }
                                Some(o) => {
                                    if let Some(q) = &q {
                                        self.groups.base = Some((q.clone(), o.base.clone()));
                                    }
                                    match o.result {
                                        Ok((gv, g)) => {
                                            tree = Some(g);
                                            gv
                                        }
                                        Err(e) => {
                                            self.groups.warning = Some(e);
                                            o.base
                                        }
                                    }
                                }
                            };
                            self.groups.applied = levels;
                            self.groups.set_tree(tree);
                            self.update_hits();
                            self.view_gen += 1;
                            self.last_ms = ms;
                            self.last_query = q;
                            // Keep the selected row selected if still shown.
                            self.grid.selected = sel_row.and_then(|r| self.line_of_row(r));
                            // Ranges are display positions (D-060).
                            self.grid.clear_ranges();
                            if let Some(p) = self.grid.selected {
                                crate::grid::scroll_to(&mut self.grid, p);
                            } else {
                                self.grid.top = self.grid.top.min(self.line_count() as f64);
                            }
                            crate::around::placed(self);
                        }
                        Ok(JobResult::Hits(b)) => {
                            self.search_hits = Some(Arc::new(b));
                            self.update_hits();
                            self.status = None;
                        }
                        Ok(JobResult::Text(text, n, all)) => {
                            self.status = Some(if n < all {
                                format!(
                                    "Copied only the first {} of {}: export the column for the rest",
                                    crate::app::fmt_n(n),
                                    crate::app::plural(all, "value")
                                )
                            } else {
                                format!("Copied {}", crate::app::plural(n, "value"))
                            });
                            self.clipboard = Some(crate::copyfmt::Clip::text(text));
                        }
                        Ok(JobResult::Clip(clip, status)) => {
                            self.status = Some(status);
                            self.clipboard = Some(clip);
                        }
                        Ok(JobResult::Exported(n, longer)) => {
                            self.status = Some(format!(
                                "Exported {} in {:.1} s{}",
                                crate::app::plural(n, "row"),
                                ms.unwrap_or(0.0) / 1e3,
                                left_out(longer)
                            ));
                        }
                        // Superseded by newer input: nothing to report.
                        Err(e) if e == "cancelled" => {
                            let query = !self.pending && self.hits_for == self.search;
                            self.status = match job.map(|j| j.kind) {
                                Some(JobKind::Query) if query => {
                                    self.place = None;
                                    Some(
                                        "Cancelled: the rows shown are those of the previous \
                                         filter / sort"
                                            .into(),
                                    )
                                }
                                Some(JobKind::Search) if self.hits_for == self.search => {
                                    Some("Search cancelled: its matches are not counted".into())
                                }
                                Some(JobKind::Export(p)) => {
                                    Some(format!("Export cancelled: {} not written", p.display()))
                                }
                                Some(JobKind::CopyCells | JobKind::CopyColumn) => {
                                    Some("Copy cancelled: the clipboard has not changed".into())
                                }
                                _ => self.status.take(),
                            };
                        }
                        Err(e) => self.status = Some(format!("Error: {e}")),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.job = None,
                Err(_) => {}
            }
        }
        if self.ready() && !self.tag_check.is_empty() {
            let check = std::mem::take(&mut self.tag_check);
            self.notice = crate::session::check_tags(self, &check);
        }
        if self.ready() && self.around_wanted.is_some() {
            crate::around::restore(self);
        }
        // Typing: wait for a pause, and stop work the new input supersedes.
        if self.search != self.search_seen {
            self.search_seen = self.search.clone();
            self.sigma.update_find(&self.search);
            self.changed_at = Instant::now();
        }
        let settled = self.changed_at.elapsed() >= std::time::Duration::from_millis(250);
        if let Some(job) = &self.job {
            let superseded = match job.kind {
                JobKind::Query => self.pending,
                JobKind::Search => self.hits_for != self.search,
                JobKind::Export(_) | JobKind::CopyColumn | JobKind::CopyCells => false,
            };
            if superseded && !self.table.progress.cancelled() {
                self.table.progress.cancel();
            }
        }
        if self.ready() && self.job.is_none() && settled {
            if self.pending {
                self.pending = false;
                // A sort by columns replaces the Sigma sort.
                if !self.sort.is_empty() {
                    self.sigma_sort = None;
                }
                let q = self.query();
                let levels = self.groups.levels.clone();
                let sigma_sort = self.sigma_sort_key();
                let sigma_res = self.sigma.result.clone().filter(|_| sigma_sort.is_some());
                if self.last_query.as_ref() != Some(&q)
                    || self.groups.applied != levels
                    || self.sigma_sorted != sigma_sort
                    || self.view.is_empty() && self.table.row_count() > 0
                {
                    let engine = self.engine.clone();
                    let q2 = q.clone();
                    let ranged = self.range_columns();
                    // Only the grouping changed: group the last view again.
                    let base = self
                        .groups
                        .base
                        .as_ref()
                        .filter(|(bq, _)| {
                            *bq == q
                                && self.last_query.as_ref() == Some(&q)
                                && self.sigma_sorted == sigma_sort
                        })
                        .map(|(_, v)| v.clone());
                    let done = self.groups.done.clone();
                    done.store(0, std::sync::atomic::Ordering::Relaxed);
                    let lv = levels.clone();
                    self.spawn(JobKind::Query, Some(q), move || {
                        let v = match base {
                            Some(v) => v,
                            None => {
                                let v = fhv_engine::view::run(&engine, &q2)
                                    .map_err(|e| e.to_string())?;
                                match (&sigma_res, sigma_sort) {
                                    (Some(res), Some((desc, _))) => {
                                        crate::sigma::order_by_level(&v, res, desc)
                                    }
                                    _ => v,
                                }
                            }
                        };
                        let mut counts = Vec::new();
                        for c in ranged {
                            counts.push((c, engine.unparsable(c).map_err(|e| e.to_string())?));
                        }
                        if lv.is_empty() {
                            return Ok(JobResult::View(v, counts, None));
                        }
                        let result = match fhv_engine::group::group(&engine, &v, &lv, &done) {
                            Ok((gv, g)) => Ok((gv, Arc::new(g))),
                            Err(fhv_engine::Error::Cancelled) => return Err("cancelled".into()),
                            Err(e) => Err(e.to_string()),
                        };
                        Ok(JobResult::View(
                            v.clone(),
                            counts,
                            Some(crate::groups::Outcome { base: v, result }),
                        ))
                    });
                    if let Some(j) = &mut self.job {
                        j.groups = levels;
                        j.sigma_sort = sigma_sort;
                    }
                }
            } else if !self.search.is_empty() && self.hits_for != self.search {
                self.start_search();
            } else if self.search.is_empty() && self.search_hits.is_some() {
                self.search_hits = None;
                self.hits_for.clear();
                self.update_hits();
            }
        }
        // Also while input waits for its pause: the query starts on a later
        // frame, and nothing else would cause one (D-055).
        self.job.is_some() || self.loader.is_some() || !settled
    }

    /// Shows rows computed earlier, the answer to `query`.
    pub(crate) fn show_again(
        &mut self,
        view: View,
        query: Option<Query>,
        sigma_sorted: Option<(bool, usize)>,
    ) {
        self.view = view;
        self.last_query = query;
        self.sigma_sorted = sigma_sorted;
        self.view_gen += 1;
        self.rows_key = None;
        self.update_hits();
    }

    fn update_hits(&mut self) {
        self.hits_in_view = self
            .search_hits
            .as_ref()
            .map(|h| self.view.rows.intersection_len(h));
    }

    /// Progress text of the running work.
    pub fn progress_text(&self) -> Option<(String, f32)> {
        let p = &self.table.progress;
        if self.loading() {
            let what = match p.phase() {
                Phase::Transcoding => "converting to UTF-8",
                Phase::Indexing => "indexing rows",
                Phase::Columns => "indexing columns",
                _ => "opening",
            };
            let frac = if p.phase() == Phase::Columns {
                let n = self.table.row_count().max(1);
                (p.bytes.load(std::sync::atomic::Ordering::Relaxed) as f32 / n as f32).min(1.0)
            } else {
                p.fraction()
            };
            return Some((what.into(), frac));
        }
        self.job.as_ref().map(|j| {
            let what = match &j.kind {
                JobKind::Query if !self.groups.levels.is_empty() => format!(
                    "filtering / sorting / grouping ({} rows grouped, Esc cancels)",
                    crate::app::fmt_n(self.groups.done.load(std::sync::atomic::Ordering::Relaxed))
                ),
                JobKind::Query => "filtering / sorting".to_string(),
                JobKind::Search => "searching".to_string(),
                JobKind::CopyColumn => "copying column values".to_string(),
                JobKind::CopyCells => "copying the selection".to_string(),
                JobKind::Export(p) => format!(
                    "exporting to {} ({} rows)",
                    p.display(),
                    self.table
                        .progress
                        .rows
                        .load(std::sync::atomic::Ordering::Relaxed)
                ),
            };
            (
                format!("{what} ({:.1} s)", j.started.elapsed().as_secs_f64()),
                -1.0,
            )
        })
    }

    /// File column of a display column (None for the tag and # columns).
    pub fn file_col(&self, dc: usize) -> Option<usize> {
        dc.checked_sub(DC_FIRST)
            .and_then(|i| self.order.get(i).copied())
    }

    pub fn display_count(&self) -> usize {
        DC_FIRST + self.order.len() + self.sigma_cols()
    }

    /// Sigma columns shown after the file's: both once detection has run
    /// (#44).
    pub fn sigma_cols(&self) -> usize {
        if self.sigma.result.is_some() {
            crate::sigma::COLUMNS.len()
        } else {
            0
        }
    }

    /// The Sigma sort wanted, with the results it sorts by (their address).
    pub fn sigma_sort_key(&self) -> Option<(bool, usize)> {
        let res = self.sigma.result.as_ref()?;
        self.sigma_sort.map(|d| (d, Arc::as_ptr(res) as usize))
    }

    /// Index in [`crate::sigma::COLUMNS`] of display column `dc`.
    pub fn sigma_col(&self, dc: usize) -> Option<usize> {
        let i = dc.checked_sub(DC_FIRST + self.order.len())?;
        (i < self.sigma_cols()).then_some(i)
    }

    /// The file column used as the row number: the detected one, unless
    /// the mode says to show the viewer's own `#` (D-042).
    pub fn num_col(&self) -> Option<usize> {
        match self.rownum_mode {
            RowNumMode::Always => None,
            _ => self.detected_col(),
        }
    }

    /// The detected row-number column (whatever the mode).
    pub fn detected_col(&self) -> Option<usize> {
        self.detected.get().copied().flatten()
    }

    /// Whether the viewer's own `#` column is shown.
    pub fn show_hash(&self) -> bool {
        match self.rownum_mode {
            RowNumMode::Always => true,
            RowNumMode::Auto => self.num_col().is_none(),
            RowNumMode::Never => false,
        }
    }

    /// Row number of data row `r` as shown: the file's value when a column
    /// is used, else its position in the file.
    pub fn row_number(&self, r: u32) -> String {
        let key = (r, self.num_col());
        if let Some((k, v)) = &*self.num_cache.borrow()
            && *k == key
        {
            return v.clone();
        }
        let mut n = (r as u64 + 1).to_string();
        if let Some(c) = key.1
            && let Ok(f) = self.table.row_fields(r as u64)
            && let Some(v) = f.get(c)
        {
            n = v.clone();
        }
        *self.num_cache.borrow_mut() = Some((key, n.clone()));
        n
    }

    /// Data row for the number `n` typed in "go to row".
    pub fn row_of_number(&self, n: u64) -> Option<u32> {
        let r = match self.num_col() {
            Some(c) => fhv_engine::rownum::find_in_table(&self.table, c, n)?,
            None => n.checked_sub(1)?,
        };
        u32::try_from(r)
            .ok()
            .filter(|&r| (r as u64) < self.table.row_count())
    }

    /// Takes the group-level columns out of the display while "Hide
    /// grouped columns" is on, and puts back the others at their place
    /// (#29). Not the hidden-columns list: ungrouping shows them again.
    pub fn sync_grouped_cols(&mut self) {
        let want: Vec<usize> = if self.groups.hide_cols {
            self.groups.levels.iter().map(|l| l.col).collect()
        } else {
            Vec::new()
        };
        let back: Vec<usize> = self
            .group_hidden
            .keys()
            .copied()
            .filter(|c| !want.contains(c))
            .collect();
        for c in back {
            self.put_back(c);
        }
        for c in want {
            if let Some(i) = self.order.iter().position(|&x| x == c) {
                if DC_FIRST + i < self.grid.frozen {
                    self.grid.frozen -= 1;
                }
                let layout = self.layout_order();
                let at = layout.iter().position(|&x| x == c).unwrap_or(0);
                self.group_hidden.insert(c, layout[..at].to_vec());
                self.order.remove(i);
            }
        }
    }

    fn put_back(&mut self, c: usize) {
        if let Some(before) = self.group_hidden.remove(&c) {
            insert_after(&mut self.order, c, &before);
        }
    }

    /// Display order with the columns hidden as group levels put back:
    /// what sessions save.
    pub fn layout_order(&self) -> Vec<usize> {
        let mut order = self.order.clone();
        let mut hidden: Vec<(&usize, &Vec<usize>)> = self.group_hidden.iter().collect();
        hidden.sort_by_key(|(c, before)| (before.len(), **c));
        for (&c, before) in hidden {
            insert_after(&mut order, c, before);
        }
        order
    }

    /// Time columns open wide enough for a whole timestamp, decimals and
    /// offset included, once the first row is there; `again` once their
    /// format is known or another time zone is shown. A width set by hand
    /// or by a session stays.
    fn fit_times(&mut self, again: bool) {
        if (self.times_fitted.is_some() && !again) || self.table.row_count() == 0 {
            return;
        }
        let before = self.times_fitted.take().unwrap_or_default();
        let mut fitted = HashMap::new();
        for (c, v) in self
            .table
            .row_fields(0)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let last = before.get(&c).copied().unwrap_or(TIME_WIDTH);
            if v.is_empty() || self.widths.get(&c) != Some(&last) {
                continue;
            }
            let shown = match self.kind(c) {
                Kind::Time(f) => self.tz.convert(v, f),
                _ => None,
            };
            // About 7.5 px a character at the default grid font.
            let n = shown.as_ref().unwrap_or(v).chars().count();
            let w = (n as f32 * 7.6 + 14.0).clamp(150.0, 274.0);
            self.widths.insert(c, w);
            fitted.insert(c, w);
        }
        self.times_fitted = Some(fitted);
    }

    /// Syncs grid widths from the per-column widths.
    pub fn sync_widths(&mut self) {
        self.sync_grouped_cols();
        if self.grid.sel_cols != self.order {
            self.grid.sel_cols = self.order.clone();
            self.grid.clear_ranges();
        }
        let mut w = vec![26.0, if self.show_hash() { 70.0 } else { 0.0 }];
        w.extend(
            self.order
                .iter()
                .map(|c| *self.widths.get(c).unwrap_or(&150.0)),
        );
        for i in 0..self.sigma_cols() {
            if self.sigma.widths[i] <= 0.0 {
                self.sigma.widths[i] = crate::sigma::COL_WIDTHS[i];
            }
            w.push(self.sigma.widths[i]);
        }
        self.grid.widths = w;
    }

    pub fn store_widths(&mut self) {
        for (i, &c) in self.order.iter().enumerate() {
            if let Some(&w) = self.grid.widths.get(DC_FIRST + i) {
                self.widths.insert(c, w);
            }
        }
        for i in 0..self.sigma_cols() {
            if let Some(&w) = self.grid.widths.get(DC_FIRST + self.order.len() + i) {
                self.sigma.widths[i] = w;
            }
        }
    }

    /// Uses `rules` (the app's ruleset) for coloring.
    pub fn set_rules(&mut self, rules: std::sync::Arc<Vec<crate::rules::Rule>>) {
        if self.colors.set(rules) {
            self.rows_key = None;
        }
    }

    /// Prepared rows are read and colored again on the next frame.
    pub fn repaint_cells(&mut self) {
        self.rows_key = None;
    }

    /// Tags set since the last saved or loaded session (D-118).
    pub fn unsaved_tags(&self) -> bool {
        self.tags_unsaved && !self.tags.is_empty()
    }

    /// Tags `row` with a note.
    pub fn set_note(&mut self, row: u32, text: String) {
        self.tags.insert(row, text);
        self.tags_unsaved = true;
        self.rows_key = None;
        if self.filters_on_tags() {
            self.requery();
        }
    }

    /// Changes each time the rows on screen do.
    pub fn view_gen(&self) -> u64 {
        self.view_gen
    }

    /// The rows were read and filtered at least once.
    pub fn shown(&self) -> bool {
        self.view_gen > 0
    }

    pub fn toggle_tag(&mut self, row: u32) {
        self.tags_unsaved = true;
        if self.tags.remove(&row).is_none() {
            self.tags.insert(row, String::new());
        }
        self.rows_key = None;
        if self.filters_on_tags() {
            self.requery();
        }
    }

    /// Tags the rows at the given display positions (at most 1 M), or
    /// untags them when they all are.
    pub fn tag_positions(&mut self, positions: &[Range<u64>]) {
        const MAX: usize = 1_000_000;
        let lines = self.groups.lines.clone();
        let rows: Vec<u32> = positions
            .iter()
            .flat_map(|r| r.clone())
            .filter_map(|l| crate::groups::pos_at(lines.as_deref(), l))
            .map_while(|p| self.view.row_at(p))
            .take(MAX + 1)
            .collect();
        if rows.len() > MAX {
            self.status = Some("Not tagged: more than 1,000,000 rows selected".into());
            return;
        }
        self.tags_unsaved = true;
        // All tagged: the same key takes the tags off. A note is not
        // dropped with others, only on its own row.
        if !rows.is_empty() && rows.iter().all(|r| self.tags.contains_key(r)) {
            let had = self.tags.len();
            if let [r] = rows[..] {
                self.tags.remove(&r);
            } else {
                let rows: RoaringBitmap = rows.iter().copied().collect();
                self.tags
                    .retain(|r, note| !note.is_empty() || !rows.contains(*r));
            }
            let gone = had - self.tags.len();
            let kept = rows.len().saturating_sub(gone);
            let mut s = format!("Untagged {}", crate::app::plural(gone as u64, "row"));
            if rows.len() > 1 && kept > 0 {
                s += &format!(
                    "; {} with a note kept: untag them one by one",
                    crate::app::fmt_n(kept as u64)
                );
            }
            self.status = Some(s);
        } else {
            for &r in &rows {
                self.tags.entry(r).or_default();
            }
            self.status = Some(format!(
                "Tagged {}",
                crate::app::plural(rows.len() as u64, "row")
            ));
        }
        self.rows_key = None;
        if self.filters_on_tags() {
            self.requery();
        }
    }

    /// Text marked in the cells: the search, else the IOC filtered to.
    pub fn find_text(&self) -> String {
        match &self.iocs.focus {
            Some(f) if self.search.is_empty() && !f.not => f.value.clone().unwrap_or_default(),
            _ => self.search.clone(),
        }
    }

    /// Next / previous display position holding a search hit.
    /// Grid line of the next / previous search hit (its group is opened).
    pub fn find_hit(&mut self, forward: bool) -> Option<u64> {
        let p = self.find_hit_pos(forward)?;
        Some(self.reveal_pos(p))
    }

    fn find_hit_pos(&self, forward: bool) -> Option<u64> {
        let hits = self.search_hits.as_ref()?;
        let n = self.view.len();
        if n == 0 || hits.is_empty() {
            return None;
        }
        let cur = self.grid.selected.and_then(|l| self.pos_near(l));
        match &self.view.order {
            None => {
                let shown = &*self.view.rows & &**hits;
                let cur_row = cur.and_then(|p| self.view.row_at(p));
                let r = if forward {
                    let from = cur_row.map_or(0, |r| r + 1);
                    shown.range(from..).next().or_else(|| shown.min())
                } else {
                    let to = cur_row.unwrap_or(u32::MAX);
                    shown.range(..to).next_back().or_else(|| shown.max())
                }?;
                self.view.position_of(r)
            }
            Some(order) => {
                use rayon::prelude::*;
                let len = order.len();
                let hit = |p: &usize| hits.contains(order[*p]);
                // Search after (before) the selection, then wrap around up
                // to and including it; without a selection, the whole view.
                let found = match (cur.map(|p| (p as usize).min(len - 1)), forward) {
                    (None, true) => (0..len).into_par_iter().find_first(hit),
                    (None, false) => (0..len).into_par_iter().find_last(hit),
                    (Some(s), true) => (s + 1..len)
                        .into_par_iter()
                        .find_first(hit)
                        .or_else(|| (0..=s).into_par_iter().find_first(hit)),
                    (Some(s), false) => (0..s)
                        .into_par_iter()
                        .find_last(hit)
                        .or_else(|| (s..len).into_par_iter().find_last(hit)),
                };
                found.map(|p| p as u64)
            }
        }
    }

    /// Grid lines: data rows, plus group headers when grouped.
    pub fn line_count(&self) -> u64 {
        match &self.groups.lines {
            Some(l) => l.len(),
            None => self.view.len(),
        }
    }

    /// Display position of the data row at grid line `line` (None: a
    /// group header, or past the end).
    pub fn pos_at(&self, line: u64) -> Option<u64> {
        crate::groups::pos_at(self.groups.lines.as_deref(), line)
    }

    /// Data row at grid line `line`.
    pub fn row_at(&self, line: u64) -> Option<u32> {
        self.view.row_at(self.pos_at(line)?)
    }

    /// Display position at or after line `line` (a header: its first row).
    fn pos_near(&self, line: u64) -> Option<u64> {
        match (self.groups.lines.as_deref(), &self.groups.tree) {
            (Some(l), Some(g)) => match l.at(line)? {
                crate::groups::Line::Data(p) => Some(p),
                crate::groups::Line::Header(n) => Some(g.nodes[n].start),
            },
            _ => Some(line),
        }
    }

    /// Grid line of data row `r`, if shown (its group open).
    pub fn line_of_row(&self, r: u32) -> Option<u64> {
        let p = self.view.position_of(r)?;
        match &self.groups.lines {
            Some(l) => l.line_of_pos(p),
            None => Some(p),
        }
    }

    /// Grid line of display position `pos`, opening its groups if needed.
    pub fn reveal_pos(&mut self, pos: u64) -> u64 {
        if self.groups.reveal(pos) {
            self.lines_changed();
        }
        match &self.groups.lines {
            Some(l) => l.line_of_pos(pos).unwrap_or(0),
            None => pos,
        }
    }

    /// Opens / closes the group header at line `line` (None: toggles).
    pub fn toggle_group(&mut self, line: u64, open: Option<bool>) {
        let Some(crate::groups::Line::Header(n)) =
            self.groups.lines.as_deref().and_then(|l| l.at(line))
        else {
            return;
        };
        if self.groups.set_open(n, open) {
            self.groups.rebuild();
            self.lines_changed();
            // The header keeps the selection.
            if let Some(l) = self.groups.lines.as_deref().and_then(|l| l.line_of_node(n)) {
                self.grid.selected = Some(l);
                self.grid.clear_ranges();
            }
        }
    }

    /// The grid lines changed (groups opened / closed): ranges are lines.
    pub fn lines_changed(&mut self) {
        self.rows_key = None;
        self.view_gen += 1;
        self.grid.clear_ranges();
        self.grid.top = self.grid.top.min(self.line_count() as f64);
    }

    /// Adapter for the grid.
    pub fn source<'a>(
        &'a mut self,
        tz: &'a tz::Display,
        tagged: Color32,
        sigma_tint: u8,
    ) -> TabSource<'a> {
        TabSource {
            tab: self,
            tz,
            tagged,
            sigma_tint,
        }
    }
}

pub struct TabSource<'a> {
    pub tab: &'a mut Tab,
    tz: &'a tz::Display,
    tagged: Color32,
    /// Rows at or above this Sigma level get its fill (0: none).
    sigma_tint: u8,
}

impl GridSource for TabSource<'_> {
    fn row_count(&self) -> u64 {
        self.tab.line_count()
    }

    fn column_count(&self) -> usize {
        self.tab.display_count()
    }

    fn column_name(&self, col: usize) -> &str {
        match col {
            DC_TAG => "★",
            DC_NUM => "#",
            _ if self.tab.sigma_col(col).is_some() => {
                crate::sigma::COLUMNS[self.tab.sigma_col(col).unwrap_or(0)]
            }
            _ => self
                .tab
                .file_col(col)
                .and_then(|c| self.tab.table.columns.get(c))
                .map_or("", String::as_str),
        }
    }

    fn header_suffix(&self, col: usize) -> String {
        if col == DC_NUM {
            return match self.tab.sort.first() {
                Some(k) if k.is_row() => if k.desc { " ↓" } else { " ↑" }.into(),
                _ => String::new(),
            };
        }
        if let Some(i) = self.tab.sigma_col(col) {
            let mut s = String::new();
            if i == crate::sigma::COL_LEVEL
                && let Some(desc) = self.tab.sigma_sort
            {
                s.push_str(if desc { " ↓" } else { " ↑" });
            }
            if !self.tab.sigma.col_text[i].trim().is_empty() {
                s.push_str(" ≡");
            }
            return s;
        }
        let Some(c) = self.tab.file_col(col) else {
            return String::new();
        };
        let mut s = String::new();
        if let Some(i) = self.tab.sort.iter().position(|k| k.col == c) {
            s.push_str(if self.tab.sort[i].desc {
                " ↓"
            } else {
                " ↑"
            });
            if self.tab.sort.len() > 1 {
                s.push_str(&(i + 1).to_string());
            }
        }
        if self.tab.filters.get(c).is_some_and(ColFilter::is_active) {
            s.push_str(" ≡");
        }
        if let Kind::Time(f) = self.tab.kind(c)
            && f.year_assumed()
        {
            s.push_str(" (year?)");
        }
        s.push_str(&self.tab.dupes.header_mark(c));
        s
    }

    fn movable(&self, col: usize) -> bool {
        self.tab.file_col(col).is_some()
    }

    fn header_tip(&self, col: usize) -> Option<String> {
        if let Some(i) = self.tab.sigma_col(col) {
            return Some(
                match i {
                    crate::sigma::COL_LEVEL => {
                        "most severe level of the Sigma rules matching the row; click to sort by it"
                    }
                    _ => "Sigma rules matching the row, most severe first",
                }
                .to_string()
                    + " (empty: no detection); type in the field below to filter",
            );
        }
        let c = self.tab.file_col(col)?;
        let tips: Vec<String> = [
            match self.tab.kind(c) {
                Kind::Time(f) => Some(format!("dates: {}", f.describe())),
                _ => None,
            },
            self.tab.dupes.header_tip(c),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!tips.is_empty()).then(|| tips.join("\n"))
    }

    fn prepare(&mut self, rows: Range<u64>) {
        self.tab.nums_first = rows.start;
        self.tab.nums = if self.tab.show_hash() {
            rows.clone()
                .map(|p| {
                    self.tab
                        .row_at(p)
                        .map_or(String::new(), |r| (r as u64 + 1).to_string())
                })
                .collect()
        } else {
            Vec::new()
        };
        let key = (self.tab.view_gen, rows.clone());
        if self.tab.rows_key.as_ref() == Some(&key) {
            return;
        }
        let tab = &mut *self.tab;
        // Grouped: header lines have no row; `rows` holds the data lines
        // at slots 0.. (D-075).
        let grouped = tab.groups.lines.is_some();
        tab.slots.clear();
        tab.slots_first = rows.start;
        let mut ids: Vec<u32> = Vec::new();
        for l in rows.clone() {
            match tab.row_at(l) {
                Some(r) => {
                    tab.slots.push(Some(ids.len() as u64));
                    ids.push(r);
                }
                None => tab.slots.push(None),
            }
        }
        let first = if grouped { 0 } else { rows.start };
        let contiguous = ids.windows(2).all(|w| w[1] == w[0] + 1);
        let r = if contiguous
            && !grouped
            && !ids.is_empty()
            && ids[0] as u64 == rows.start
            && tab.view.order.is_none()
        {
            tab.table.read_rows(rows.clone(), &mut tab.rows)
        } else {
            tab.table.read_row_list(first, &ids, &mut tab.rows)
        };
        if let Err(e) = r {
            // Their cells are empty, not those of other rows.
            tab.status = Some(format!("Error: these rows cannot be read: {e}"));
            crate::rules::paint(tab, first..first);
            crate::sigma::paint(tab, first, &[]);
            return;
        }
        let rows = first..first + ids.len() as u64;
        // Rules and duplicate counts look at the file's text.
        crate::rules::paint(tab, rows.clone());
        crate::sigma::paint(tab, first, &ids);
        // Display time zone for time columns, and parsed times of cells
        // that are not the UTC time as written (epoch numbers, offsets).
        if tab.table.column_index().is_some() {
            for c in 0..tab.table.columns.len() {
                if let Kind::Time(f) = tab.engine.kind(c) {
                    for p in rows.clone() {
                        if let Some(cell) = tab.rows.cell_mut(p, c)
                            && let Some(v) = self.tz.convert(cell, f)
                        {
                            *cell = v;
                        }
                    }
                }
            }
        }
        tab.rows_key = Some(key);
    }

    fn cell(&self, row: u64, col: usize) -> &str {
        match col {
            DC_TAG => {
                let r = self.tab.row_at(row);
                if r.is_some_and(|r| self.tab.tags.contains_key(&r)) {
                    "★"
                } else {
                    ""
                }
            }
            DC_NUM => self
                .tab
                .nums
                .get(row.wrapping_sub(self.tab.nums_first) as usize)
                .map_or("", String::as_str),
            _ => match (self.tab.file_col(col), self.slot(row)) {
                (Some(c), Some(k)) => self.tab.rows.cell(k, c),
                (None, Some(k)) => match self.tab.sigma_col(col) {
                    Some(i) => self.tab.sigma.paint.col(k, i),
                    None => "",
                },
                _ => "",
            },
        }
    }

    fn row_color(&self, row: u64) -> Option<Color32> {
        // A row rule wins over the tagged color (the star stays).
        let k = self.slot(row)?;
        if let Some(c) = crate::rules::row_color(self.tab, k) {
            return Some(c);
        }
        let r = self.tab.row_at(row)?;
        if self.tab.tags.contains_key(&r) {
            return Some(self.tagged);
        }
        // Detections below rules and tags; the gutter marker stays.
        let lvl = self.tab.sigma.paint.level(k);
        if self.sigma_tint > 0 && lvl >= self.sigma_tint {
            let th = self.tab.colors.theme.as_ref()?;
            return Some(crate::rules::palette_bg(th, crate::sigma::level_color(lvl)));
        }
        None
    }

    fn row_marker(&self, row: u64) -> Option<Color32> {
        let lvl = self.tab.sigma.paint.level(self.slot(row)?);
        let th = self.tab.colors.theme.as_ref()?;
        (lvl > 0).then(|| crate::rules::palette_fg(th, crate::sigma::level_color(lvl)))
    }

    fn row_marker_tip(&self, row: u64) -> Option<String> {
        self.tab
            .sigma
            .paint
            .titles(self.slot(row)?)
            .map(str::to_string)
    }

    fn cell_style(&self, row: u64, col: usize) -> crate::grid::CellStyle {
        // The level in its color.
        if self.tab.sigma_col(col) == Some(crate::sigma::COL_LEVEL)
            && let Some(k) = self.slot(row)
            && let Some(th) = self.tab.colors.theme.as_ref()
        {
            let lvl = self.tab.sigma.paint.level(k);
            return crate::grid::CellStyle {
                fg: (lvl > 0).then(|| crate::rules::palette_fg(th, crate::sigma::level_color(lvl))),
                bold: lvl >= 4,
                ..Default::default()
            };
        }
        match (self.tab.file_col(col), self.slot(row)) {
            (Some(c), Some(k)) => {
                let mut st = crate::rules::cell_style(self.tab, k, c);
                // A field a matching Sigma rule tests: level marker, bold.
                if self.tab.sigma.paint.tested(k, c)
                    && let Some(th) = self.tab.colors.theme.as_ref()
                {
                    let lvl = self.tab.sigma.paint.level(k);
                    st.marker.get_or_insert(crate::rules::palette_fg(
                        th,
                        crate::sigma::level_color(lvl),
                    ));
                    st.bold = true;
                }
                st
            }
            _ => Default::default(),
        }
    }

    fn cell_tip(&self, row: u64, col: usize) -> Option<String> {
        let (k, c) = (self.slot(row)?, self.tab.file_col(col)?);
        let rule = crate::rules::cell_tip(self.tab, k, c);
        let sigma = self
            .tab
            .sigma
            .paint
            .titles(k)
            .filter(|_| self.tab.sigma.paint.tested(k, c));
        match (rule, sigma) {
            (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
            (a, b) => a.or(b.map(str::to_string)),
        }
    }

    fn group_row(&self, row: u64) -> Option<crate::grid::GroupRow> {
        let g = &self.tab.groups;
        match g.lines.as_deref()?.at(row)? {
            crate::groups::Line::Header(n) => Some(crate::grid::GroupRow {
                depth: g.tree.as_ref()?.nodes[n].depth as usize,
                text: g.label(self.tab, n),
                expanded: g.is_open(n),
            }),
            crate::groups::Line::Data(_) => None,
        }
    }
}

impl TabSource<'_> {
    /// Index in the prepared rows of grid line `line`.
    fn slot(&self, line: u64) -> Option<u64> {
        if self.tab.groups.lines.is_none() {
            return Some(line);
        }
        *self
            .tab
            .slots
            .get(line.checked_sub(self.tab.slots_first)? as usize)?
    }
}

fn is_range(o: &Op) -> bool {
    match o {
        Op::Not(x) => is_range(x),
        o => matches!(
            o,
            Op::Gt(_) | Op::Ge(_) | Op::Lt(_) | Op::Le(_) | Op::Between(..)
        ),
    }
}

/// End of the status line of a copy or an export: rows with more fields
/// than the header have some no column shows.
pub fn left_out(longer: u64) -> String {
    match longer {
        0 => String::new(),
        n => format!(
            "; {} with more fields than the header: the extra ones are left out",
            crate::app::plural(n, "row")
        ),
    }
}

/// Writes a file under another name beside it, then gives it its name: a
/// cancel or an error leaves what was there.
fn write_whole<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn std::io::Write) -> Result<T, String>,
) -> Result<T, String> {
    use std::io::Write;
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    // Through a link: the file it names.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let f = std::fs::File::create(&tmp).map_err(at)?;
    let mut w = std::io::BufWriter::with_capacity(4 << 20, f);
    let done = write(&mut w).and_then(|n| w.flush().map_err(at).map(|()| n));
    drop(w);
    done.and_then(|n| std::fs::rename(&tmp, &path).map_err(at).map(|()| n))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// Inserts `c` after the last of `before` in `order` (first if none).
fn insert_after(order: &mut Vec<usize>, c: usize, before: &[usize]) {
    if order.contains(&c) {
        return;
    }
    let at = before
        .iter()
        .rev()
        .find_map(|p| order.iter().position(|x| x == p))
        .map_or(0, |i| i + 1);
    order.insert(at, c);
}
