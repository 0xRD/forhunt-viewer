//! Sessions: filters, columns, sort and tags saved as JSON and restored.
//! Columns are referenced by name so a session survives column reordering
//! in a re-exported file; tags by data row number (same file only: the
//! session records the size of the file, a hash of parts of it and of the
//! tagged rows, to warn when they are not the same).

use std::path::{Path, PathBuf};

use fhv_engine::SortKey;
use fhv_engine::filter::{Expr, Op};
use fhv_engine::group::Level;
use serde::{Deserialize, Serialize};

use crate::around::{Around, State, Wanted};
use crate::convert::Reader;
use crate::tab::{ColFilter, Tab};

pub const VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub version: u32,
    pub file: PathBuf,
    pub file_len: u64,
    /// Visible columns in display order, with widths.
    pub columns: Vec<(String, f32)>,
    pub frozen: usize,
    pub sort: Vec<(String, bool)>,
    pub filters: Vec<(String, ColFilterSer)>,
    pub search: String,
    pub search_filter: bool,
    pub tagged_only: bool,
    /// Absent in sessions of 0.2.1 and older.
    #[serde(default)]
    pub bad_only: bool,
    pub tags: Vec<(u32, String)>,
    /// Day/month order set on date columns by 0.3.x (read only: newer
    /// sessions write `date_formats`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub date_orders: Vec<(String, fhv_engine::time::Order)>,
    /// Date formats set on columns ([`kind_spec`]; absent before 0.4).
    #[serde(default)]
    pub date_formats: Vec<(String, String)>,
    /// Applied query terms the column filters cannot hold, as query text
    /// with explicit cs (absent before 0.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Coloring rules when the session was saved (absent before 0.4);
    /// loading the session makes them the app's rules (D-065).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<crate::rules::Rule>>,
    /// Duplicate / unique highlighting by column name (absent before 0.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub highlights: Vec<(String, crate::dupes::Mode, crate::dupes::Scope)>,
    /// Group levels by column name, outermost first, with the order of
    /// their groups (absent before 0.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<(String, fhv_engine::group::GroupSort)>,
    /// Groups start collapsed ("Collapse all").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub groups_collapsed: bool,
    /// Rule set the rules came from (absent before 0.5.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<String>,
    /// Sorted by the `#` column: descending or not (absent before 0.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_by_row: Option<bool>,
    /// "Hide grouped columns" (absent before 0.5).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_grouped: bool,
    /// The tab was showing the events around a time. The fields above then
    /// hold the view to go back to (the one older versions restore).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub around: Option<AroundSer>,
    /// How the file was split: row numbers and columns depend on it
    /// (absent in sessions of 0.13.0 and older, as the next three).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<fhv_engine::Dialect>,
    /// Hash of the start, middle and end of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<String>,
    /// Hashes of the tagged rows, in the order of `tags` (the first
    /// [`TAGS_CHECKED`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tagged: Vec<String>,
    /// The evidence `file` was made from, when it is a CSV of the cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
}

/// Evidence converted to a CSV: what the tab shows as its file, what must
/// not be written to, and how to convert it again.
#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    pub name: String,
    pub evidence: String,
    pub inputs: Vec<PathBuf>,
    pub opened_by: Reader,
    pub reader: Reader,
}

/// Tagged rows whose content is remembered.
const TAGS_CHECKED: usize = 100_000;

fn row_hash(fields: &[String]) -> String {
    let mut h = blake3::Hasher::new();
    for f in fields {
        h.update(&(f.len() as u64).to_le_bytes());
        h.update(f.as_bytes());
    }
    h.finalize().to_hex()[..16].to_string()
}

fn tag_hashes(tab: &Tab) -> Vec<String> {
    // Read now, they would be those of the new content.
    if tab.disk == fhv_engine::OnDisk::Changed {
        return Vec::new();
    }
    let rows = tab.tags.keys().take(TAGS_CHECKED);
    rows.map(|&r| tab.table.row_fields(r as u64).map(|f| row_hash(&f)))
        .collect::<Result<_, _>>()
        .unwrap_or_default()
}

/// Compares the tagged rows of a loaded session with what they held when
/// it was saved.
pub fn check_tags(tab: &Tab, check: &[(u32, String)]) -> Option<String> {
    let n = tab.table.row_count();
    let same = |r: u32, hash: &str| {
        (r as u64) < n
            && tab
                .table
                .row_fields(r as u64)
                .is_ok_and(|f| row_hash(&f) == hash)
    };
    let other = check.iter().filter(|(r, h)| !same(*r, h)).count();
    (other > 0).then(|| {
        format!(
            "{}: {other} of {} tagged rows do not hold what they did when the session was \
             saved. The file has changed: tags and notes may be on other rows, and those past \
             its end are gone.",
            tab.title(),
            check.len()
        )
    })
}

/// Is `file` one this program made from evidence?
pub fn in_cache(file: &Path, cache: &Path) -> bool {
    ["forhunt", "netlog", "jsonlog"]
        .iter()
        .any(|d| file.starts_with(cache.join(d)))
}

/// The events around a row's time (`around.rs`), with what was set in that
/// view.
#[derive(Clone, Serialize, Deserialize)]
pub struct AroundSer {
    pub column: String,
    /// Data row, and its time (UTC): checked when the session is loaded.
    pub row: u32,
    pub time: String,
    pub minutes: i64,
    #[serde(default)]
    pub same_computer: bool,
    /// The filters of the view before apply too (absent before 0.14.0).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_filters: bool,
    #[serde(default)]
    pub sort: Vec<(String, bool)>,
    #[serde(default)]
    pub sort_by_row: Option<bool>,
    #[serde(default)]
    pub filters: Vec<(String, ColFilterSer)>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub search: String,
    #[serde(default)]
    pub search_filter: bool,
    #[serde(default)]
    pub tagged_only: bool,
    #[serde(default)]
    pub bad_only: bool,
    #[serde(default)]
    pub group_by: Vec<(String, fhv_engine::group::GroupSort)>,
    #[serde(default)]
    pub groups_collapsed: bool,
    #[serde(default)]
    pub hide_grouped: bool,
}

/// A column kind set by the analyst as text: a date format spec
/// (`time::Fmt::spec`), or `not-a-date` / `not-a-date:number`.
pub fn kind_spec(k: fhv_engine::columns::Kind) -> String {
    use fhv_engine::columns::Kind;
    match k {
        Kind::Time(f) => f.spec(),
        Kind::Number => "not-a-date:number".into(),
        Kind::Text => "not-a-date".into(),
    }
}

pub fn kind_from_spec(s: &str) -> Option<fhv_engine::columns::Kind> {
    use fhv_engine::columns::Kind;
    match s {
        "not-a-date" => Some(Kind::Text),
        "not-a-date:number" => Some(Kind::Number),
        s => fhv_engine::time::Fmt::from_spec(s).ok().map(Kind::Time),
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ColFilterSer {
    pub quick: String,
    /// Absent in sessions of 0.3.1 and older.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quick_not: bool,
    pub conds: Vec<Op>,
    pub any: bool,
    pub case_sensitive: bool,
    /// Exact value-list selection (absent in sessions of 0.2.1 and older).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Op>,
}

fn sort_ser(sort: &[SortKey], cols: &[String]) -> Vec<(String, bool)> {
    sort.iter()
        .filter(|k| !k.is_row())
        .map(|k| (cols[k.col].clone(), k.desc))
        .collect()
}

fn filters_ser(filters: &[ColFilter], cols: &[String]) -> Vec<(String, ColFilterSer)> {
    filters
        .iter()
        .zip(cols)
        .filter(|(f, _)| f.is_active())
        .map(|(f, name)| {
            (
                name.clone(),
                ColFilterSer {
                    quick: f.quick.clone(),
                    quick_not: f.quick_not,
                    conds: f.conds.clone(),
                    any: f.any,
                    case_sensitive: f.case_sensitive,
                    values: f.values.clone(),
                },
            )
        })
        .collect()
}

fn sort_de(
    sort: &[(String, bool)],
    by_row: Option<bool>,
    find: impl Fn(&str) -> Option<usize>,
) -> Vec<SortKey> {
    match by_row {
        Some(desc) => vec![SortKey::row(desc)],
        None => sort
            .iter()
            .filter_map(|(n, d)| find(n).map(|col| SortKey { col, desc: *d }))
            .collect(),
    }
}

fn filter_de(f: &ColFilterSer) -> ColFilter {
    ColFilter {
        quick: f.quick.clone(),
        quick_not: f.quick_not,
        conds: f.conds.clone(),
        any: f.any,
        case_sensitive: f.case_sensitive,
        values: f.values.clone(),
    }
}

fn query_ser(residual: Option<&Expr>, cols: &[String]) -> Option<String> {
    residual
        .and_then(|r| fhv_engine::query::print(r, cols, false))
        .filter(|q| !q.is_empty())
}

fn around_ser(a: &Around, tab: &Tab) -> AroundSer {
    let cols = &tab.table.columns;
    let s = State::of(tab);
    AroundSer {
        column: cols[a.col].clone(),
        row: a.row,
        time: crate::around::saved_time(a),
        minutes: a.minutes,
        same_computer: a.host.as_ref().is_some_and(|h| h.on),
        keep_filters: a.keep,
        sort: sort_ser(&s.sort, cols),
        sort_by_row: s.sort.first().filter(|k| k.is_row()).map(|k| k.desc),
        filters: filters_ser(&s.filters, cols),
        query: query_ser(s.residual.as_ref(), cols),
        search: s.search,
        search_filter: s.search_filter,
        tagged_only: s.tagged_only,
        bad_only: s.bad_only,
        group_by: s
            .levels
            .iter()
            .map(|l| (cols[l.col].clone(), l.sort))
            .collect(),
        groups_collapsed: s.collapsed,
        hide_grouped: s.hide_cols,
    }
}

/// What a missing column leaves out of the view: `(what, column)`.
fn lost<'a>(
    filters: &'a [(String, ColFilterSer)],
    sort: &'a [(String, bool)],
    cols: &'a [String],
) -> impl Iterator<Item = String> + 'a {
    let filters = filters.iter().map(|(n, _)| ("filter", n));
    let sort = sort.iter().map(|(n, _)| ("sort", n));
    filters
        .chain(sort)
        .filter(|(_, n)| !cols.contains(n))
        .map(|(what, n)| format!("{what} not restored: column {n} not in this file"))
}

/// What [`crate::around::restore`] needs once the file is indexed.
fn around_de(a: &AroundSer, cols: &[String]) -> Result<Wanted, String> {
    let find = |n: &str| cols.iter().position(|c| c == n);
    let col = find(&a.column).ok_or(format!("column {} not in this file", a.column))?;
    let mut state = State::default_for(cols.len());
    for (n, f) in &a.filters {
        if let Some(c) = find(n) {
            state.filters[c] = filter_de(f);
        }
    }
    if let Some(q) = &a.query {
        state.residual =
            fhv_engine::query::parse(q, cols, false).map_err(|e| format!("query {q:?}: {e}"))?;
    }
    state.sort = sort_de(&a.sort, a.sort_by_row, find);
    state.search = a.search.clone();
    state.search_filter = a.search_filter;
    state.tagged_only = a.tagged_only;
    state.bad_only = a.bad_only;
    state.levels = a
        .group_by
        .iter()
        .filter_map(|(n, sort)| find(n).map(|col| Level { col, sort: *sort }))
        .collect();
    state.collapsed = a.groups_collapsed;
    state.hide_cols = a.hide_grouped;
    Ok(Wanted {
        col,
        row: a.row,
        time: a.time.clone(),
        minutes: a.minutes,
        same_computer: a.same_computer,
        keep_filters: a.keep_filters,
        state,
    })
}

pub fn capture(tab: &Tab) -> Session {
    let name = |c: usize| tab.table.columns[c].clone();
    let cols = &tab.table.columns;
    // Around a time: the view to go back to, then this one in `around`.
    let view = match &tab.around {
        Some(a) => a.back.state.clone(),
        None => State::of(tab),
    };
    Session {
        version: VERSION,
        file: tab.path.clone(),
        file_len: tab.table.file_len,
        columns: tab
            .layout_order()
            .iter()
            .map(|&c| (name(c), *tab.widths.get(&c).unwrap_or(&150.0)))
            .collect(),
        frozen: tab.grid.frozen,
        sort: sort_ser(&view.sort, cols),
        sort_by_row: view.sort.first().filter(|k| k.is_row()).map(|k| k.desc),
        rule_set: None,
        filters: filters_ser(&view.filters, cols),
        search: view.search,
        search_filter: view.search_filter,
        tagged_only: view.tagged_only,
        bad_only: view.bad_only,
        tags: tab.tags.iter().map(|(r, n)| (*r, n.clone())).collect(),
        date_orders: Vec::new(),
        date_formats: tab.kind_specs(),
        query: query_ser(view.residual.as_ref(), cols),
        rules: Some((*tab.colors.rules).clone()),
        highlights: tab
            .dupes
            .cols
            .iter()
            .map(|(&c, x)| (name(c), x.mode, x.scope))
            .collect(),
        group_by: view.levels.iter().map(|l| (name(l.col), l.sort)).collect(),
        groups_collapsed: view.collapsed,
        hide_grouped: view.hide_cols,
        around: tab.around.as_ref().map(|a| around_ser(a, tab)),
        dialect: Some(tab.table.dialect),
        sample: Some(tab.table.sample().to_string()),
        tagged: tag_hashes(tab),
        source: tab.origin.as_ref().zip(tab.readers).map(
            |((name, evidence), (opened_by, reader))| Source {
                name: name.clone(),
                evidence: evidence.clone(),
                inputs: tab.inputs.clone(),
                opened_by,
                reader,
            },
        ),
    }
}

/// Applies a session to an open tab. Returns warnings (unknown columns,
/// different file size).
pub fn apply(tab: &mut Tab, s: &Session) -> Vec<String> {
    let mut warn = Vec::new();
    (tab.around, tab.place, tab.around_wanted) = (None, None, None);
    tab.around_ask = None;
    if s.file_len != tab.table.file_len {
        warn.push(format!(
            "the session was saved for a file of {} bytes, this one has {}: tags may point at other rows",
            s.file_len, tab.table.file_len
        ));
    } else if s.sample.as_deref().is_some_and(|x| x != tab.table.sample()) {
        warn.push(
            "the file has changed since the session was saved: tags may point at other rows".into(),
        );
    }
    let find = |n: &str| tab.table.columns.iter().position(|c| c == n);
    let mut order = Vec::new();
    for (n, w) in &s.columns {
        match find(n) {
            Some(c) => {
                order.push(c);
                tab.widths.insert(c, *w);
            }
            None => warn.push(format!("column {n} not in this file")),
        }
    }
    if !order.is_empty() {
        tab.order = order;
        tab.group_hidden.clear();
    }
    tab.grid.frozen = s.frozen.min(tab.display_count());
    warn.extend(lost(&s.filters, &s.sort, &tab.table.columns));
    tab.sort = sort_de(&s.sort, s.sort_by_row, find);
    for f in tab.filters.iter_mut() {
        *f = ColFilter::default();
    }
    for (n, f) in &s.filters {
        if let Some(c) = find(n) {
            tab.filters[c] = filter_de(f);
        }
    }
    let n = tab.table.row_count() as u32;
    tab.tags = s
        .tags
        .iter()
        .filter(|(r, _)| *r < n || !tab.ready())
        .cloned()
        .collect();
    tab.tags_unsaved = false;
    let rows = s.tags.iter().map(|(r, _)| *r);
    tab.tag_check = rows.zip(s.tagged.iter().cloned()).collect();
    tab.search = s.search.clone();
    tab.search_filter = s.search_filter;
    tab.tagged_only = s.tagged_only;
    tab.bad_only = s.bad_only;
    for c in 0..tab.table.columns.len() {
        if tab.engine.kind_override(c).is_some() {
            tab.set_kind(c, None);
        }
    }
    for n in tab.apply_kind_specs(&s.date_formats) {
        warn.push(format!("column {n} not in this file (or its date format)"));
    }
    for (n, o) in &s.date_orders {
        match tab.table.columns.iter().position(|c| c == n) {
            Some(c) => tab.set_date_order(c, Some(*o)),
            None => warn.push(format!("column {n} not in this file")),
        }
    }
    let residual = match &s.query {
        None => None,
        Some(q) => match fhv_engine::query::parse(q, &tab.table.columns, false) {
            Ok(e) => e,
            Err(e) => {
                warn.push(format!("query {q:?} not restored: {e}"));
                None
            }
        },
    };
    crate::querybar::set_residual(tab, residual);
    tab.dupes = Default::default();
    for (n, m, sc) in &s.highlights {
        match tab.table.columns.iter().position(|c| c == n) {
            Some(c) => tab.dupes.set(c, *m, *sc),
            None => warn.push(format!("column {n} not in this file")),
        }
    }
    tab.groups.levels.clear();
    for (n, sort) in &s.group_by {
        match tab.table.columns.iter().position(|c| c == n) {
            Some(col) if tab.groups.level_of(col).is_none() => tab
                .groups
                .levels
                .push(fhv_engine::group::Level { col, sort: *sort }),
            Some(_) => {}
            None => warn.push(format!("column {n} not in this file (grouping)")),
        }
    }
    tab.groups.collapsed = s.groups_collapsed;
    tab.groups.hide_cols = s.hide_grouped;
    tab.groups.flipped.clear();
    if let Some(a) = &s.around {
        match around_de(a, &tab.table.columns) {
            Ok(w) => {
                let left = lost(&a.filters, &a.sort, &tab.table.columns);
                warn.extend(left.map(|e| format!("view around a time: {e}")));
                tab.around_wanted = Some(Box::new(w));
            }
            Err(e) => warn.push(format!("the view around a time is not restored: {e}")),
        }
    }
    tab.repaint_cells();
    tab.requery();
    warn
}
