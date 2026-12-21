//! Virtual grid: draws only the visible rows of a table with any number of
//! rows (tested to 1e9).
//!
//! egui coordinates are `f32`: 100 M rows x 20 px = 2e9 px, far past f32's
//! exact range, so a regular `ScrollArea` would jitter and lose rows. The
//! grid keeps its vertical position as a fractional row index (`f64`), paints
//! rows relative to the viewport, and has its own vertical scrollbar.
//! Horizontal scrolling is in pixels. The first `frozen` columns do not
//! scroll horizontally.

use std::ops::Range;

use eframe::egui::{
    Align2, Color32, CursorIcon, FontId, Id, Key, KeyboardShortcut, Modifiers, PointerButton, Pos2,
    Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

use crate::selection::{CellSel, RowSel};

/// Rows the grid displays. Row indices are display positions (after filter
/// and sort), columns are display columns; mapping them to file rows and
/// file columns is the source's business.
pub trait GridSource {
    fn row_count(&self) -> u64;
    fn column_count(&self) -> usize;
    fn column_name(&self, col: usize) -> &str;
    /// Text appended to the header (sort arrow, filter mark).
    fn header_suffix(&self, _col: usize) -> String {
        String::new()
    }
    /// Tooltip of a header (e.g. the date format of the column).
    fn header_tip(&self, _col: usize) -> Option<String> {
        None
    }
    /// Called once per frame with the rows about to be drawn, before any
    /// `cell` call, so the source can fetch them in one go.
    fn prepare(&mut self, rows: Range<u64>);
    /// Text of a cell of a prepared row. Must be cheap.
    fn cell(&self, row: u64, col: usize) -> &str;
    /// The column can be dragged to another place (and dropped before it).
    fn movable(&self, _col: usize) -> bool {
        false
    }
    /// Optional per-row background (tagged rows, bad rows).
    fn row_color(&self, _row: u64) -> Option<Color32> {
        None
    }
    /// Optional mark in the row gutter (Sigma detection level).
    fn row_marker(&self, _row: u64) -> Option<Color32> {
        None
    }
    /// Tooltip of the gutter mark.
    fn row_marker_tip(&self, _row: u64) -> Option<String> {
        None
    }
    /// Optional per-cell style (coloring rules, duplicate / unique values)
    /// of a prepared row. Not applied on the selected row.
    fn cell_style(&self, _row: u64, _col: usize) -> CellStyle {
        CellStyle::default()
    }
    /// Tooltip of a cell of a prepared row.
    fn cell_tip(&self, _row: u64, _col: usize) -> Option<String> {
        None
    }
    /// The detail pane shows whole values (the hover of a cut cell says so).
    fn has_detail(&self) -> bool {
        true
    }
    /// The row is a group header (grouping, D-075): drawn across the
    /// whole width instead of cells.
    fn group_row(&self, _row: u64) -> Option<GroupRow> {
        None
    }
}

/// A group header row: nesting level, label, open or collapsed.
pub struct GroupRow {
    pub depth: usize,
    pub text: String,
    pub expanded: bool,
}

/// Width of one nesting level of group headers, and of their arrow.
const GROUP_INDENT: f32 = 16.0;

/// Look of one cell drawn over the row background.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CellStyle {
    pub bg: Option<Color32>,
    pub fg: Option<Color32>,
    pub bold: bool,
    /// Small bar at the left edge (a cue that does not rely on the fill).
    pub marker: Option<Color32>,
}

pub struct GridState {
    /// Fractional index of the top visible row.
    pub top: f64,
    pub scroll_x: f32,
    pub widths: Vec<f32>,
    pub selected: Option<u64>,
    pub selected_col: usize,
    /// Columns that stay at the left when scrolling horizontally.
    pub frozen: usize,
    /// Rows that fit in the viewport at the last frame.
    pub page_rows: u64,
    /// Rows area at the last frame (tests).
    pub body: Rect,
    /// x extents of the display columns and y of the header's middle, at
    /// the last frame (tests aim the pointer with them).
    pub col_x: Vec<(f32, f32)>,
    pub header_y: f32,
    drag_thumb: Option<(f32, f64)>,
    /// Selected cells (their active cell is `selected` / `selected_col`)
    /// and rows (row gutter), in display positions (D-060).
    pub cells: CellSel,
    pub rows: RowSel,
    /// The row gutter was used last: copies take the rows.
    pub rows_active: bool,
    /// Column order the ranges were made in (the tab clears them when it
    /// changes).
    pub sel_cols: Vec<usize>,
    drag: Option<Drag>,
    hdr_drag: Option<HdrDrag>,
}

/// Selection drag: over the row gutter or the cells, from which cell, and
/// whether the pointer left it.
#[derive(Clone, Copy)]
struct Drag {
    rows: bool,
    from: (u64, usize),
    moved: bool,
}

/// A cell selection takes over: the selected rows go (#24). Macros, not
/// methods: closures of the grid hold other fields of the state.
macro_rules! cells_mode {
    ($s:expr) => {{
        $s.rows.clear();
        $s.rows_active = false;
    }};
}

/// A row selection takes over: the cells shrink to the active cell, and
/// rows selected earlier go unless rows were the last selection.
macro_rules! rows_mode {
    ($s:expr) => {{
        if !$s.rows_active {
            $s.rows.clear();
        }
        $s.rows_active = true;
        match $s.selected {
            Some(r) => $s.cells.set((r, $s.selected_col)),
            None => $s.cells.clear(),
        }
    }};
}

impl GridState {
    /// Drops the ranges and row selection, keeping the active cell.
    pub fn clear_ranges(&mut self) {
        self.rows.clear();
        self.rows_active = false;
        self.drag = None;
        match self.selected {
            Some(r) => self.cells.set((r, self.selected_col)),
            None => self.cells.clear(),
        }
    }
}

/// A header press that may turn into a column drag.
#[derive(Clone, Copy)]
struct HdrDrag {
    col: usize,
    origin: Pos2,
    /// Moved past the threshold: a drag, not a click.
    active: bool,
    /// Esc pressed: ignore the rest of the gesture.
    cancelled: bool,
}

/// Pointer travel before a header press becomes a drag (a click sorts).
const DRAG_THRESHOLD: f32 = 4.0;

impl Default for GridState {
    fn default() -> Self {
        GridState {
            top: 0.0,
            scroll_x: 0.0,
            widths: Vec::new(),
            selected: None,
            selected_col: 0,
            frozen: 0,
            page_rows: 1,
            body: Rect::NOTHING,
            col_x: Vec::new(),
            header_y: 0.0,
            drag_thumb: None,
            cells: CellSel::default(),
            rows: RowSel::default(),
            rows_active: false,
            sel_cols: Vec::new(),
            drag: None,
            hdr_drag: None,
        }
    }
}

pub struct Style {
    pub row_h: f32,
    pub header_h: f32,
    /// Height of the filter row under the header (0 = none).
    pub filter_h: f32,
    pub font: FontId,
    pub pad: f32,
    pub scrollbar_w: f32,
    /// Row selector gutter at the left of the rows.
    pub gutter_w: f32,
}

impl Default for Style {
    fn default() -> Self {
        Style {
            row_h: 20.0,
            header_h: 24.0,
            filter_h: 0.0,
            font: FontId::monospace(12.5),
            pad: 5.0,
            scrollbar_w: 12.0,
            gutter_w: 10.0,
        }
    }
}

/// Characters drawn per cell at most; the detail pane shows full values.
const MAX_CELL_CHARS: usize = 400;

/// Single-line, bounded version of a cell for the grid.
pub fn display_text(s: &str) -> std::borrow::Cow<'_, str> {
    let long = s.len() > MAX_CELL_CHARS;
    if !long && !s.bytes().any(|b| b < 0x20) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len().min(MAX_CELL_CHARS + 4));
    for (n, c) in s.chars().enumerate() {
        if n == MAX_CELL_CHARS {
            out.push('…');
            break;
        }
        out.push(match c {
            '\n' => '⏎',
            '\r' | '\t' => ' ',
            c if (c as u32) < 0x20 => '·',
            c => c,
        });
    }
    std::borrow::Cow::Owned(out)
}

/// Byte ranges of case-insensitive (ASCII folding) matches of `needle`.
pub fn find_all(hay: &str, needle: &str) -> Vec<Range<usize>> {
    // Simple per-character case folding (the search matches with Unicode
    // case folding, so non-ASCII hits must highlight too).
    fn fold(c: char) -> char {
        let mut l = c.to_lowercase();
        match (l.next(), l.next()) {
            (Some(x), None) => x,
            _ => c,
        }
    }
    if needle.is_empty() {
        return Vec::new();
    }
    if hay.is_ascii() && needle.is_ascii() {
        let (lower, n) = (hay.to_ascii_lowercase(), needle.to_ascii_lowercase());
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(p) = lower[from..].find(&n) {
            out.push(from + p..from + p + n.len());
            from += p + n.len();
        }
        return out;
    }
    let n: Vec<char> = needle.chars().map(fold).collect();
    let h: Vec<(usize, char)> = hay.char_indices().map(|(i, c)| (i, fold(c))).collect();
    let end = |k: usize| h.get(k).map_or(hay.len(), |x| x.0);
    let mut out = Vec::new();
    let mut k = 0;
    while k + n.len() <= h.len() {
        if h[k..k + n.len()].iter().map(|x| x.1).eq(n.iter().copied()) {
            out.push(h[k].0..end(k + n.len()));
            k += n.len();
        } else {
            k += 1;
        }
    }
    out
}

#[derive(Default)]
pub struct GridResponse {
    pub selection_changed: bool,
    pub clicked_cell: Option<(u64, usize)>,
    pub double_clicked: Option<u64>,
    /// Header click: (display column, shift held).
    pub header_clicked: Option<(usize, bool)>,
    /// Header dragged: (display column, slot = gap before that display
    /// column, dropped in the frozen zone).
    pub header_moved: Option<(usize, usize, bool)>,
    /// Double-click on a header's right edge: display column to auto-size.
    pub autosize: Option<usize>,
    /// A group header to open / close: (row, Some(open) or None = toggle).
    pub group_toggle: Option<(u64, Option<bool>)>,
    /// The … of a cut cell was clicked: show the detail pane (#36).
    pub open_detail: bool,
}

pub struct Callbacks<'a> {
    /// Draws the filter widget of a display column in its filter-row rect.
    pub filter_cell: &'a mut dyn FnMut(&mut Ui, usize, Rect),
    /// Context menu of a header.
    pub header_menu: &'a mut dyn FnMut(&mut Ui, usize),
    /// Context menu of a cell (display row, display column).
    pub cell_menu: &'a mut dyn FnMut(&mut Ui, u64, usize),
}

/// x extents of the display columns: (frozen part end, per-column [x0, x1)).
fn layout(state: &GridState, body: Rect) -> (f32, Vec<(f32, f32)>) {
    let frozen = state.frozen.min(state.widths.len());
    let mut xs = Vec::with_capacity(state.widths.len());
    let mut x = body.min.x;
    for w in &state.widths[..frozen] {
        xs.push((x, x + w));
        x += w;
    }
    let frozen_end = x;
    let mut x = frozen_end - state.scroll_x;
    for w in &state.widths[frozen..] {
        xs.push((x, x + w));
        x += w;
    }
    (frozen_end, xs)
}

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    id: Id,
    state: &mut GridState,
    src: &mut dyn GridSource,
    st: &Style,
    highlight: &str,
    cb: Callbacks<'_>,
) -> GridResponse {
    let mut resp = GridResponse::default();
    let ncols = src.column_count();
    if state.widths.len() != ncols {
        state.widths.resize(ncols, 140.0);
    }
    state.selected_col = state.selected_col.min(ncols.saturating_sub(1));
    let n = src.row_count();
    // The active cell moved from outside (search, go to row): one cell.
    if state.cells.anchor != state.selected.map(|r| (r, state.selected_col)) {
        match state.selected {
            Some(r) => state.cells.set((r, state.selected_col)),
            None => state.cells.clear(),
        }
    }
    let full = ui.available_rect_before_wrap();
    let outer = ui.allocate_rect(full, Sense::click_and_drag());
    let visuals = ui.visuals().clone();
    let painter = ui.painter_at(full);

    let top_h = st.header_h + st.filter_h;
    // A horizontal scrollbar when the columns are wider than the view (#35).
    let frozen_w0: f32 = state.widths[..state.frozen.min(ncols)].iter().sum();
    let scroll_w0: f32 = state.widths[state.frozen.min(ncols)..].iter().sum();
    let hbar_h = if scroll_w0 > full.width() - st.gutter_w - st.scrollbar_w - frozen_w0 {
        st.scrollbar_w
    } else {
        0.0
    };
    let body = Rect::from_min_max(
        pos2(full.min.x + st.gutter_w, full.min.y + top_h),
        pos2(full.max.x - st.scrollbar_w, full.max.y - hbar_h),
    );
    let gutter = Rect::from_min_max(pos2(full.min.x, body.min.y), pos2(body.min.x, body.max.y));
    let page = ((body.height() / st.row_h).floor() as u64).max(1);
    state.page_rows = page;
    state.body = body;
    let max_top = n.saturating_sub(page) as f64;

    // The grid uses the arrow keys itself: while it has focus, egui must
    // not also move the focus to the next widget with them (the following
    // presses would go to that widget instead of the selection).
    if outer.has_focus() {
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                outer.id,
                eframe::egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
    }
    // The wheel scrolls what is under the pointer, also while a filter or
    // the search field has the focus.
    if outer.hovered() {
        let d = ui.input(|i| i.smooth_scroll_delta);
        state.top -= d.y as f64 / st.row_h as f64;
        state.scroll_x -= d.x;
    }
    // Middle-button drag pans the grid: the content follows the pointer.
    if outer.dragged_by(PointerButton::Middle) {
        let d = outer.drag_delta();
        state.scroll_x -= d.x;
        state.top -= d.y as f64 / st.row_h as f64;
        ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
    }
    // Keyboard, unless a text field has focus.
    let typing = ui
        .ctx()
        .memory(|m| m.focused().is_some_and(|f| f != outer.id));
    if !typing {
        let all = ui
            .input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::A)));
        if all && n > 0 {
            cells_mode!(state);
            state.cells.select_all(n, ncols);
            if let Some((r, c)) = state.cells.anchor {
                resp.selection_changed |= state.selected != Some(r);
                (state.selected, state.selected_col) = (Some(r), c);
            }
        }
        let (keys, shift) = ui.input(|i| {
            (
                [
                    i.key_pressed(Key::ArrowDown),
                    i.key_pressed(Key::ArrowUp),
                    i.key_pressed(Key::PageDown),
                    i.key_pressed(Key::PageUp),
                    i.key_pressed(Key::Home) && i.modifiers.command,
                    i.key_pressed(Key::End) && i.modifiers.command,
                    i.key_pressed(Key::ArrowLeft),
                    i.key_pressed(Key::ArrowRight),
                ],
                i.modifiers.shift,
            )
        });
        let [down, up, pgdn, pgup, home, end, mut left, mut right] = keys;
        // Left / right close / open the selected group header.
        if (left || right)
            && !shift
            && let Some(r) = state.selected
            && src.group_row(r).is_some()
        {
            resp.group_toggle = Some((r, Some(right)));
            (left, right) = (false, false);
        }
        let last = n as i64 - 1;
        // Shift moves the far corner of the range, else the active cell.
        let from = if shift {
            state.cells.focus()
        } else {
            state.selected.map(|r| (r, state.selected_col))
        };
        let from_col = from.map_or(state.selected_col, |p| p.1);
        let mut col = from_col;
        let mut sel = from.map(|p| p.0 as i64);
        let mut step = |d: i64| {
            sel = Some(match sel {
                Some(s) => (s + d).clamp(0, last.max(0)),
                None => 0,
            })
        };
        if n > 0 {
            if down {
                step(1);
            }
            if up {
                step(-1);
            }
            if pgdn {
                step(page as i64);
            }
            if pgup {
                step(-(page as i64));
            }
            if home {
                sel = Some(0);
            }
            if end {
                sel = Some(last);
            }
        }
        // Hidden (zero-width) columns are skipped.
        if left && let Some(c) = (0..col).rev().find(|&c| state.widths[c] > 0.0) {
            col = c;
        }
        if right && let Some(c) = (col + 1..ncols).find(|&c| state.widths[c] > 0.0) {
            col = c;
        }
        let new = sel.map(|s| s as u64);
        match new {
            Some(r) if new != from.map(|p| p.0) || col != from_col => {
                let rows_mode = state.rows_active && !state.rows.set.is_empty();
                if shift && rows_mode {
                    // Shift+arrows extend the kind of selection in use.
                    state.rows.press(r, false, true);
                    resp.selection_changed |= new != state.selected;
                    (state.selected, state.selected_col) = (new, col);
                    state.cells.set((r, col));
                } else if shift && state.selected.is_some() {
                    cells_mode!(state);
                    state.cells.extend((r, col));
                } else {
                    cells_mode!(state);
                    resp.selection_changed |= new != state.selected;
                    (state.selected, state.selected_col) = (new, col);
                    state.cells.set((r, col));
                }
                scroll_to(state, r);
            }
            None => state.selected_col = col,
            _ => {}
        }
        if left || right {
            reveal_col(state, body, col);
        }
    }

    // Selection drags scroll when the pointer nears or leaves the edges.
    let (pressed, down, mods, pointer, dt) = ui.input(|i| {
        (
            i.pointer.primary_pressed(),
            i.pointer.primary_down(),
            i.modifiers,
            i.pointer.latest_pos(),
            i.stable_dt.min(0.1),
        )
    });
    if !down {
        state.drag = None;
    }
    if let (Some(d), Some(p)) = (state.drag, pointer) {
        const EDGE: f32 = 8.0;
        let beyond = |v: f32, lo: f32, hi: f32| {
            if v < lo + EDGE {
                -(lo + EDGE - v)
            } else if v > hi - EDGE {
                v - (hi - EDGE)
            } else {
                0.0
            }
        };
        let dy = beyond(p.y, body.min.y, body.max.y);
        let dx = if d.rows {
            0.0
        } else {
            beyond(p.x, body.min.x, body.max.x)
        };
        if dy != 0.0 {
            state.top += (dy.signum() * (4.0 + dy.abs() * 0.8) * dt) as f64;
        }
        if dx != 0.0 {
            state.scroll_x += dx.signum() * (200.0 + dx.abs() * 20.0) * dt;
        }
        if dx != 0.0 || dy != 0.0 {
            ui.ctx().request_repaint();
        }
    }

    // Vertical scrollbar.
    let bar = Rect::from_min_max(pos2(body.max.x, body.min.y), pos2(full.max.x, body.max.y));
    let bar_resp = ui.interact(bar, id.with("vbar"), Sense::click_and_drag());
    let thumb_h = if n == 0 {
        bar.height()
    } else {
        (bar.height() * page as f32 / n as f32).clamp(24.0_f32.min(bar.height()), bar.height())
    };
    let track = (bar.height() - thumb_h).max(1.0);
    if bar_resp.drag_started()
        && let Some(p) = bar_resp.interact_pointer_pos()
    {
        let thumb_y = bar.min.y + track * frac(state.top, max_top);
        if p.y < thumb_y || p.y > thumb_y + thumb_h {
            // Jump: centre the thumb on the click.
            let f = ((p.y - bar.min.y - thumb_h / 2.0) / track).clamp(0.0, 1.0) as f64;
            state.top = f * max_top;
        }
        state.drag_thumb = Some((p.y, state.top));
    }
    if bar_resp.dragged()
        && let (Some((y0, top0)), Some(p)) = (state.drag_thumb, bar_resp.interact_pointer_pos())
    {
        state.top = top0 + (p.y - y0) as f64 / track as f64 * max_top;
    }
    if bar_resp.drag_stopped() {
        state.drag_thumb = None;
    }
    state.top = state.top.clamp(0.0, max_top);

    // Horizontal extent (scrollable part).
    let frozen_w: f32 = state.widths[..state.frozen.min(ncols)].iter().sum();
    let scroll_w: f32 = state.widths[state.frozen.min(ncols)..].iter().sum();
    let view_w = (body.width() - frozen_w).max(0.0);
    state.scroll_x = state.scroll_x.clamp(0.0, (scroll_w - view_w).max(0.0));
    let (frozen_end, xs) = layout(state, body);
    state.col_x = xs.clone();
    state.header_y = full.min.y + st.header_h / 2.0;
    // Clip of a column: frozen columns over the left part, others right of it.
    let frozen = state.frozen;
    let clip_for = |c: usize, r: Rect| -> Rect {
        let area = if c < frozen {
            Rect::from_min_max(pos2(body.min.x, r.min.y), pos2(body.max.x, r.max.y))
        } else {
            Rect::from_min_max(pos2(frozen_end, r.min.y), pos2(body.max.x, r.max.y))
        };
        r.intersect(area)
    };

    // Header with resize handles, sort clicks and menus.
    let header = Rect::from_min_max(full.min, pos2(body.max.x, full.min.y + st.header_h));
    painter.rect_filled(header, 0.0, visuals.widgets.noninteractive.bg_fill);
    let th = crate::theme::current(ui.ctx());
    {
        let hg = Rect::from_min_max(full.min, pos2(body.min.x, header.max.y));
        let ha = ui
            .interact(hg, id.with("select_all_rows"), Sense::click())
            .on_hover_text("select / deselect all rows");
        if ha.clicked() {
            rows_mode!(state);
            state.rows.toggle_all(n);
        }
        let bx = Rect::from_center_size(hg.center(), vec2(7.0, 7.0));
        let some = !state.rows.set.is_empty();
        if some && state.rows.set.len() == n {
            painter.rect_filled(bx, 1.0, th.range_outline.0);
        } else {
            if some {
                painter.rect_filled(bx.shrink(2.0), 0.0, th.range_outline.0);
            }
            painter.rect_stroke(
                bx,
                1.0,
                Stroke::new(1.0, visuals.weak_text_color()),
                StrokeKind::Inside,
            );
        }
    }
    let sep = Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color);
    // Header drag in progress: threshold, Esc, drop. A drag that ends this
    // frame also suppresses the click it ends with.
    let mut drag_seen = false;
    let mut handles = Vec::new();
    if let Some(mut d) = state.hdr_drag {
        let (pos, down) = ui.input(|i| (i.pointer.interact_pos(), i.pointer.primary_down()));
        if d.active && !d.cancelled && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
        {
            d.cancelled = true;
        }
        if !d.active && pos.is_some_and(|p| p.distance(d.origin) >= DRAG_THRESHOLD) {
            d.active = true;
        }
        if down {
            state.hdr_drag = Some(d);
        } else {
            state.hdr_drag = None;
            drag_seen = d.active;
            if d.active
                && !d.cancelled
                && let Some(p) = pos
            {
                let (slot, frozen) = drop_slot(state, &xs, frozen_end, src, p.x);
                if slot != d.col && slot != d.col + 1 || frozen != (d.col < state.frozen) {
                    resp.header_moved = Some((d.col, slot, frozen));
                }
            }
        }
    }
    for (c, &(x0, x1)) in xs.iter().enumerate() {
        let r = Rect::from_min_max(pos2(x0, header.min.y), pos2(x1, header.max.y));
        let clip = clip_for(c, r);
        if clip.width() <= 0.0 {
            continue;
        }
        let mut hr = ui.interact(clip, id.with(("hdr", c)), Sense::click_and_drag());
        if hr.is_pointer_button_down_on()
            && state.hdr_drag.is_none()
            && src.movable(c)
            && let Some(origin) = ui.input(|i| i.pointer.press_origin())
        {
            state.hdr_drag = Some(HdrDrag {
                col: c,
                origin,
                active: false,
                cancelled: false,
            });
        }
        if hr.hovered()
            && let Some(tip) = src.header_tip(c)
        {
            hr = hr.on_hover_text(tip);
        }
        if hr.hovered() {
            painter.rect_filled(clip, 0.0, visuals.widgets.hovered.weak_bg_fill);
        }
        // Marks (sort arrow, filter...) stay visible: in a narrow column
        // they sit at the right edge and the name is cut (#22).
        let font = FontId::proportional(13.0);
        let color = visuals.strong_text_color();
        let suffix = src.header_suffix(c);
        let marks = painter.layout_no_wrap(suffix, font.clone(), color);
        let room = (r.width() - 2.0 * st.pad - marks.size().x).max(0.0);
        let mut job = eframe::egui::text::LayoutJob::simple_singleline(
            src.column_name(c).to_string(),
            font,
            color,
        );
        job.wrap = eframe::egui::text::TextWrapping::truncate_at_width(room);
        let name = ui.fonts_mut(|f| f.layout_job(job));
        let y = r.center().y - marks.size().y / 2.0;
        let mx = (r.min.x + st.pad + name.size().x).min(r.max.x - st.pad - marks.size().x);
        let p = painter.with_clip_rect(clip.shrink2(vec2(2.0, 0.0)));
        p.galley(pos2(mx, y), marks, color);
        p.galley(pos2(r.min.x + st.pad, y), name, color);
        painter.line_segment(
            [pos2(x1 - 0.5, r.min.y + 3.0), pos2(x1 - 0.5, r.max.y - 3.0)],
            sep,
        );
        if hr.clicked() && !drag_seen {
            let shift = ui.input(|i| i.modifiers.shift);
            resp.header_clicked = Some((c, shift));
        }
        crate::widgets::context_menu(&hr, |ui| (cb.header_menu)(ui, c));
        handles.push((
            c,
            Rect::from_center_size(pos2(x1, r.center().y), vec2(8.0, st.header_h))
                .intersect(header),
        ));
    }
    // Resize handles are made after every header so they win the pointer.
    for (c, handle) in handles {
        if handle.width() > 0.0 {
            let h = ui.interact(handle, id.with(("resize", c)), Sense::click_and_drag());
            if h.double_clicked() {
                resp.autosize = Some(c);
            }
            if h.hovered() || h.dragged() {
                ui.ctx().set_cursor_icon(CursorIcon::ResizeHorizontal);
            }
            if h.dragged() {
                state.widths[c] = (state.widths[c] + h.drag_delta().x).max(24.0);
                // Past the right edge the grid scrolls and the column keeps
                // growing, so it can be made wider than the screen (#35).
                if c >= state.frozen
                    && let Some(p) = h.interact_pointer_pos()
                    && p.x > body.max.x - 16.0
                {
                    let dt = ui.input(|i| i.stable_dt).min(0.1);
                    let step = (200.0 + (p.x - (body.max.x - 16.0)) * 20.0) * dt;
                    state.widths[c] += step;
                    state.scroll_x += step;
                    ui.ctx().request_repaint();
                }
            }
        }
    }
    // Filter row.
    if st.filter_h > 0.0 {
        let fr = Rect::from_min_max(pos2(full.min.x, header.max.y), pos2(body.max.x, body.min.y));
        painter.rect_filled(fr, 0.0, visuals.extreme_bg_color);
        for (c, &(x0, x1)) in xs.iter().enumerate() {
            let r = Rect::from_min_max(pos2(x0, fr.min.y), pos2(x1, fr.max.y));
            // Egui widgets do not clip: the field takes the visible part of
            // the column, so it stays while any of it is on screen (#41).
            let clip = clip_for(c, r);
            if clip.width() > 30.0 {
                (cb.filter_cell)(ui, c, clip.shrink(1.5));
            }
        }
    }

    // Cell under a point; a press selects, a drag extends (D-060).
    let row_at = |y: f32| (state.top + ((y - body.min.y) / st.row_h) as f64).floor() as u64;
    let col_at = |x: f32| {
        xs.iter().enumerate().position(|(c, &(x0, x1))| {
            let r = clip_for(
                c,
                Rect::from_min_max(pos2(x0, body.min.y), pos2(x1, body.max.y)),
            );
            r.width() > 0.0 && x >= r.min.x && x < r.max.x
        })
    };
    let hit = |p: Pos2| -> Option<(u64, usize)> {
        if !body.contains(p) {
            return None;
        }
        let row = row_at(p.y);
        (row < n).then_some((row, col_at(p.x)?))
    };
    let gutter_resp = ui.interact(gutter, id.with("row_gutter"), Sense::click_and_drag());
    if pressed && let Some(p) = pointer {
        if outer.hovered()
            && let Some(cell) = hit(p)
        {
            // Modifiers combine within one kind of selection only.
            let was_rows = state.rows_active && !state.rows.set.is_empty();
            cells_mode!(state);
            if mods.shift && state.selected.is_some() && !was_rows {
                state.cells.extend(cell);
            } else {
                if mods.command && !was_rows {
                    state.cells.toggle(cell);
                } else {
                    state.cells.set(cell);
                }
                resp.selection_changed |= state.selected != Some(cell.0);
                (state.selected, state.selected_col) = (Some(cell.0), cell.1);
            }
            state.drag = Some(Drag {
                rows: false,
                from: cell,
                moved: false,
            });
            outer.request_focus();
            ui.ctx().request_repaint();
        } else if gutter_resp.hovered() && gutter.contains(p) && row_at(p.y) < n {
            let row = row_at(p.y);
            rows_mode!(state);
            state.rows.press(row, mods.command, mods.shift);
            state.drag = Some(Drag {
                rows: true,
                from: (row, 0),
                moved: false,
            });
            outer.request_focus();
            ui.ctx().request_repaint();
        }
    } else if let (Some(d), Some(p), true) = (&mut state.drag, pointer, n > 0) {
        let p = pos2(
            p.x.clamp(body.min.x, body.max.x - 1.0),
            p.y.clamp(body.min.y, body.max.y - 1.0),
        );
        let row = row_at(p.y).min(n - 1);
        if d.rows {
            state.rows.drag_to(row);
        } else {
            let col = col_at(p.x).unwrap_or(d.from.1);
            if (row, col) != d.from || d.moved {
                d.moved = true;
                state.cells.extend((row, col));
            }
        }
    }

    // Rows.
    let first = state.top.floor() as u64;
    let offset = (state.top - first as f64) as f32 * st.row_h;
    let count = (page + 2).min(n.saturating_sub(first));
    src.prepare(first..first + count);
    let body_p = painter.with_clip_rect(body);
    let text_color = visuals.text_color();
    let weak_color = visuals.weak_text_color();
    // Cut cells of this frame: (row, column, … hit area, text clip).
    let mut cut_cells: Vec<(u64, usize, Rect, Rect)> = Vec::new();
    let stripe = visuals.faint_bg_color;
    let sel_fill = visuals.selection.bg_fill;
    let hl_fill = th.search_hit.0;
    let grid_line = Stroke::new(1.0, th.grid_line.0);
    let needle = highlight;
    let multi = state.cells.is_multi();
    let (range_fill, range_line) = (th.range_fill.0, th.range_outline.0);
    let gutter_p = painter.with_clip_rect(gutter);
    let gutter_hover = gutter_resp.hover_pos().map(|p| row_at(p.y));
    // Vertical spans of data rows: column lines skip group headers (#17).
    let mut spans: Vec<(f32, f32)> = Vec::new();
    for k in 0..count {
        let row = first + k;
        let y = body.min.y - offset + k as f32 * st.row_h;
        if src.group_row(row).is_none() {
            match spans.last_mut() {
                Some(s) if s.1 >= y - 0.01 => s.1 = y + st.row_h,
                _ => spans.push((y, y + st.row_h)),
            }
        }
        let rr = Rect::from_min_size(pos2(body.min.x, y), vec2(body.width(), st.row_h));
        let row_sel = state.rows.set.contains(row);
        let gr = Rect::from_min_max(pos2(gutter.min.x, y), pos2(gutter.max.x, y + st.row_h));
        if row_sel {
            gutter_p.rect_filled(gr.shrink2(vec2(2.0, 0.5)), 1.0, range_line);
        } else if gutter_hover == Some(row) {
            gutter_p.rect_filled(
                gr.shrink2(vec2(2.0, 0.5)),
                1.0,
                visuals.widgets.hovered.bg_fill,
            );
        }
        if let Some(m) = src.row_marker(row) {
            let bar = Rect::from_min_size(
                pos2(gr.min.x + 1.0, gr.min.y + 1.0),
                vec2(4.0, st.row_h - 2.0),
            );
            gutter_p.rect_filled(bar, 1.0, m);
        }
        if let Some(g) = src.group_row(row) {
            let pair = th.group_header.unwrap_or(th.chip);
            body_p.rect_filled(rr, 0.0, pair.bg.0);
            if row_sel || state.selected == Some(row) {
                body_p.rect_filled(rr, 0.0, range_fill);
            }
            if state.selected == Some(row) {
                body_p.rect_stroke(
                    rr,
                    0.0,
                    Stroke::new(1.5, th.active_cell.0),
                    StrokeKind::Inside,
                );
            }
            body_p.line_segment([rr.left_bottom(), rr.right_bottom()], grid_line);
            let x = body.min.x + st.pad + g.depth as f32 * GROUP_INDENT;
            body_p.text(
                pos2(x, rr.center().y),
                Align2::LEFT_CENTER,
                if g.expanded { "▼" } else { "▶" },
                st.font.clone(),
                pair.fg.0,
            );
            body_p.text(
                pos2(x + GROUP_INDENT, rr.center().y),
                Align2::LEFT_CENTER,
                display_text(&g.text),
                st.font.clone(),
                pair.fg.0,
            );
            continue;
        }
        if state.selected == Some(row) && !multi {
            body_p.rect_filled(rr, 0.0, sel_fill);
        } else if let Some(c) = src.row_color(row) {
            body_p.rect_filled(rr, 0.0, c);
        } else if row % 2 == 1 {
            body_p.rect_filled(rr, 0.0, stripe);
        }
        for (c, &(x0, x1)) in xs.iter().enumerate() {
            let cell = Rect::from_min_max(pos2(x0, y), pos2(x1, y + st.row_h));
            let clip = clip_for(c, cell.shrink2(vec2(st.pad, 0.0)));
            if clip.width() <= 0.0 || clip.height() <= 0.0 {
                continue;
            }
            // Rule / duplicate fill, except on the selected row's own fill.
            let cs = src.cell_style(row, c);
            let selected = state.selected == Some(row) && !multi;
            if let Some(bg) = cs.bg.filter(|_| !selected) {
                body_p.rect_filled(clip_for(c, cell), 0.0, bg);
            }
            // Selection over any cell background.
            if row_sel || (multi && state.cells.contains((row, c))) {
                body_p.rect_filled(clip_for(c, cell), 0.0, range_fill);
            }
            if state.selected == Some(row) && state.selected_col == c {
                body_p.rect_stroke(
                    clip_for(c, cell),
                    0.0,
                    Stroke::new(1.5, th.active_cell.0),
                    StrokeKind::Inside,
                );
            }
            if let Some(m) = cs.marker {
                let bar = Rect::from_min_size(cell.min + vec2(1.0, 2.0), vec2(3.0, st.row_h - 4.0));
                body_p.rect_filled(clip_for(c, bar), 1.0, m);
            }
            let text = display_text(src.cell(row, c));
            if text.is_empty() {
                continue;
            }
            let text_color = cs.fg.filter(|_| !selected).unwrap_or(text_color);
            let galley = body_p.layout_no_wrap(text.to_string(), st.font.clone(), text_color);
            // Text wider than its column: cut before an … (#36), which
            // opens the detail pane; the full value shows on hover.
            let room = cell.width() - 2.0 * st.pad;
            let cut = galley.size().x > room + 0.5 || text.len() < src.cell(row, c).len();
            let clip = if cut {
                let ell = body_p.layout_no_wrap("…".into(), st.font.clone(), weak_color);
                let ex = cell.max.x - st.pad - ell.size().x;
                let er =
                    Rect::from_min_size(pos2(ex, cell.center().y - ell.size().y / 2.0), ell.size());
                body_p
                    .with_clip_rect(clip_for(c, cell))
                    .galley(er.min, ell, weak_color);
                cut_cells.push((row, c, clip_for(c, er.expand2(vec2(st.pad, 0.0))), clip));
                Rect::from_min_max(clip.min, pos2(clip.max.x.min(ex - 1.0), clip.max.y))
            } else {
                clip
            };
            let p = body_p.with_clip_rect(clip);
            let origin = Pos2::new(cell.min.x + st.pad, cell.center().y - galley.size().y / 2.0);
            if !needle.is_empty() {
                for m in find_all(&text, needle) {
                    let a = galley.pos_from_cursor(eframe::egui::text::CCursor::new(
                        text[..m.start].chars().count(),
                    ));
                    let b = galley.pos_from_cursor(eframe::egui::text::CCursor::new(
                        text[..m.end].chars().count(),
                    ));
                    p.rect_filled(
                        Rect::from_min_max(
                            origin + vec2(a.min.x, 0.0),
                            origin + vec2(b.min.x, galley.size().y),
                        ),
                        2.0,
                        hl_fill,
                    );
                }
            }
            if cs.bold {
                // No bold face for every grid font: draw twice, offset.
                p.galley(origin + vec2(0.6, 0.0), galley.clone(), text_color);
            }
            p.galley(origin, galley, text_color);
        }
    }
    // Outline of each range.
    if multi {
        let y_of = |r: u64| body.min.y + ((r as f64 - state.top) as f32) * st.row_h;
        for b in state.cells.blocks() {
            let (y0, y1) = (
                y_of(b.r0).max(body.min.y - 2.0),
                y_of(b.r1 + 1).min(body.max.y + 2.0),
            );
            if let (true, Some(&(x0, _)), Some(&(_, x1))) = (
                y0 < body.max.y && y1 > body.min.y,
                xs.get(b.c0),
                xs.get(b.c1),
            ) {
                body_p.rect_stroke(
                    Rect::from_min_max(pos2(x0, y0), pos2(x1, y1)),
                    0.0,
                    Stroke::new(1.5, range_line),
                    StrokeKind::Inside,
                );
            }
        }
    }
    // Column separators over the data rows (not across group headers, #17),
    // and the frozen edge.
    // Below the last row the empty area keeps its lines; with no row at all
    // a message is there.
    let end = body.min.y - offset + count as f32 * st.row_h;
    if n > 0 && end < body.max.y {
        spans.push((end, body.max.y));
    }
    for (c, &(_, x1)) in xs.iter().enumerate() {
        let clip = clip_for(
            c,
            Rect::from_min_max(pos2(x1 - 1.0, body.min.y), pos2(x1, body.max.y)),
        );
        if clip.width() > 0.0 {
            for &(y0, y1) in &spans {
                body_p.line_segment([pos2(x1 - 0.5, y0), pos2(x1 - 0.5, y1)], grid_line);
            }
        }
    }
    if state.frozen > 0 {
        let edge = Stroke::new(2.0, th.accent.0);
        body_p.line_segment(
            [pos2(frozen_end, full.min.y), pos2(frozen_end, body.min.y)],
            edge,
        );
        for &(y0, y1) in &spans {
            body_p.line_segment([pos2(frozen_end, y0), pos2(frozen_end, y1)], edge);
        }
    }

    // Column drag: drop indicator, ghost of the header, edge auto-scroll.
    if let Some(d) = state.hdr_drag.filter(|d| d.active && !d.cancelled)
        && let Some(p) = ui.input(|i| i.pointer.interact_pos())
    {
        let th = crate::theme::current(ui.ctx());
        let (slot, _) = drop_slot(state, &xs, frozen_end, src, p.x);
        let x = match xs.get(slot) {
            Some(r) => r.0,
            None => xs.last().map_or(body.min.x, |r| r.1),
        }
        .clamp(body.min.x, body.max.x);
        painter.line_segment(
            [pos2(x, header.min.y), pos2(x, body.max.y)],
            Stroke::new(2.0, th.accent.0),
        );
        if let Some(&(x0, x1)) = xs.get(d.col) {
            let src_hdr = clip_for(
                d.col,
                Rect::from_min_max(pos2(x0, header.min.y), pos2(x1, header.max.y)),
            );
            painter.rect_filled(src_hdr, 0.0, th.hover.0.gamma_multiply(0.5));
        }
        let w = state.widths.get(d.col).copied().unwrap_or(100.0).min(220.0);
        let ghost = Rect::from_center_size(pos2(p.x, header.center().y), vec2(w, st.header_h));
        painter.rect_filled(ghost, 3.0, th.bg_window.0.gamma_multiply(0.9));
        painter.rect_stroke(
            ghost,
            3.0,
            Stroke::new(1.0, th.accent.0),
            StrokeKind::Inside,
        );
        painter.with_clip_rect(ghost.shrink2(vec2(2.0, 0.0))).text(
            pos2(ghost.min.x + st.pad, ghost.center().y),
            Align2::LEFT_CENTER,
            src.column_name(d.col),
            FontId::proportional(13.0),
            th.text_strong.0,
        );
        ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
        // Auto-scroll near the edges of the scrolling part.
        const EDGE: f32 = 40.0;
        let dt = ui.input(|i| i.stable_dt).min(0.1);
        let left = (frozen_end + EDGE - p.x) / EDGE;
        let right = (p.x - (body.max.x - EDGE)) / EDGE;
        if left > 0.0 && p.x >= body.min.x {
            state.scroll_x -= left.min(1.5) * 700.0 * dt;
        } else if right > 0.0 {
            state.scroll_x += right.min(1.5) * 700.0 * dt;
        }
        ui.ctx().request_repaint();
    }

    // Scrollbar paint.
    painter.rect_filled(bar, 0.0, visuals.extreme_bg_color);
    let thumb = Rect::from_min_size(
        pos2(
            bar.min.x + 2.0,
            bar.min.y + track * frac(state.top, max_top),
        ),
        vec2(bar.width() - 4.0, thumb_h),
    );
    let thumb_col = if bar_resp.dragged() || bar_resp.hovered() {
        visuals.widgets.hovered.bg_fill
    } else {
        visuals.widgets.inactive.bg_fill
    };
    // Nothing to scroll: no thumb.
    if max_top > 0.0 {
        painter.rect_filled(thumb, 3.0, thumb_col);
    }

    // Horizontal scrollbar (#35): drag the thumb, click the track to page.
    if hbar_h > 0.0 {
        let hbar = Rect::from_min_max(pos2(frozen_end, body.max.y), pos2(body.max.x, full.max.y));
        let range = (scroll_w - view_w).max(0.0);
        let track = hbar.width() - 4.0;
        let thumb_w = if scroll_w > 0.0 {
            (track * view_w / scroll_w).clamp(24.0_f32.min(track), track)
        } else {
            track
        };
        let free = (track - thumb_w).max(1.0);
        let hx = |sx: f32| hbar.min.x + 2.0 + if range > 0.0 { free * sx / range } else { 0.0 };
        let hthumb = Rect::from_min_size(
            pos2(hx(state.scroll_x), hbar.min.y + 2.0),
            vec2(thumb_w, hbar.height() - 4.0),
        );
        let hr = ui.interact(hbar, id.with("hbar"), Sense::click_and_drag());
        if hr.dragged() {
            state.scroll_x += hr.drag_delta().x * range / free;
        } else if hr.clicked()
            && let Some(p) = hr.interact_pointer_pos()
            && !hthumb.contains(p)
        {
            let page = (view_w * 0.9).max(40.0);
            state.scroll_x += if p.x < hthumb.min.x { -page } else { page };
        }
        state.scroll_x = state.scroll_x.clamp(0.0, range);
        if hr.dragged() || hr.clicked() {
            ui.ctx().request_repaint();
        }
        painter.rect_filled(hbar, 0.0, visuals.extreme_bg_color);
        let col = if hr.dragged() || hr.hovered() {
            visuals.widgets.hovered.bg_fill
        } else {
            visuals.widgets.inactive.bg_fill
        };
        painter.rect_filled(hthumb, 3.0, col);
    }
    painter.rect_stroke(
        full,
        0.0,
        visuals.widgets.noninteractive.bg_stroke,
        StrokeKind::Inside,
    );

    // A press selected already; a right click outside the selection
    // selects its cell, then opens the cell menu.
    if (outer.clicked() || outer.double_clicked() || outer.secondary_clicked())
        && let Some(p) = outer.interact_pointer_pos()
        && let Some((row, col)) = hit(p)
    {
        if outer.secondary_clicked() && !(state.rows_active && state.rows.set.contains(row)) {
            cells_mode!(state);
            if !state.cells.contains((row, col)) {
                state.cells.set((row, col));
                resp.selection_changed |= state.selected != Some(row);
                (state.selected, state.selected_col) = (Some(row), col);
            }
        }
        if outer.clicked() && !mods.shift && !mods.command {
            resp.clicked_cell = Some((row, col));
        }
        if outer.double_clicked() {
            resp.double_clicked = Some(row);
        }
        // A click on a group header's arrow, or a double click on it,
        // opens / closes it.
        if let Some(g) = src.group_row(row) {
            let arrow_end = body.min.x + st.pad + (g.depth + 1) as f32 * GROUP_INDENT;
            if outer.double_clicked() || outer.clicked() && p.x < arrow_end {
                resp.group_toggle = Some((row, None));
            }
        }
        outer.request_focus();
    }
    if outer.hovered()
        && let Some(p) = ui.input(|i| i.pointer.hover_pos())
        && let Some((row, col)) = hit(p)
    {
        let cut = cut_cells.iter().find(|x| x.0 == row && x.1 == col);
        let on_ell = cut.is_some_and(|x| x.2.contains(p));
        if on_ell {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let full = cut.map(|_| {
            // The whole value, bounded (very long cells: the detail pane).
            let v = src.cell(row, col);
            let mut t: String = v.chars().take(3000).collect();
            if t.len() < v.len() {
                t.push('…');
            }
            t
        });
        let tip = src.cell_tip(row, col);
        if full.is_some() || tip.is_some() {
            outer.clone().on_hover_ui_at_pointer(|ui| {
                ui.set_max_width(600.0);
                if let Some(f) = &full {
                    ui.label(RichText::new(f).font(st.font.clone()));
                    if src.has_detail() {
                        ui.label(
                            RichText::new("click … to see it in the detail pane")
                                .small()
                                .weak(),
                        );
                    }
                }
                if let Some(t) = &tip {
                    if full.is_some() {
                        ui.separator();
                    }
                    ui.label(t);
                }
            });
        }
        if on_ell && outer.clicked() {
            resp.open_detail = true;
        }
    }
    if let Some(row) = gutter_hover
        && row < n
        && let Some(tip) = src.row_marker_tip(row)
    {
        gutter_resp.clone().on_hover_text_at_pointer(tip);
    }
    let sel = state.selected;
    let sel_col = state.selected_col;
    context_menu(&outer, |ui| {
        if let Some(r) = sel {
            (cb.cell_menu)(ui, r, sel_col);
        }
    });
    resp
}

/// Where a header dropped at `x` lands: (slot, in the frozen zone).
fn drop_slot(
    state: &GridState,
    xs: &[(f32, f32)],
    frozen_end: f32,
    src: &dyn GridSource,
    x: f32,
) -> (usize, bool) {
    let n = xs.len();
    let in_frozen = state.frozen > 0 && x < frozen_end;
    let zone = if in_frozen {
        0..state.frozen.min(n)
    } else {
        state.frozen.min(n)..n
    };
    let end = zone.end;
    let mut slot = zone
        .clone()
        .find(|&c| src.movable(c) && x < (xs[c].0 + xs[c].1) / 2.0)
        .unwrap_or(end);
    let lo = (0..n).find(|&c| src.movable(c)).unwrap_or(0);
    let hi = (0..n).rev().find(|&c| src.movable(c)).map_or(0, |c| c + 1);
    slot = slot.clamp(lo, hi.max(lo));
    (slot, in_frozen)
}

fn context_menu(r: &Response, add: impl FnOnce(&mut Ui)) {
    crate::widgets::context_menu(r, add);
}

fn frac(top: f64, max_top: f64) -> f32 {
    if max_top <= 0.0 {
        0.0
    } else {
        (top / max_top) as f32
    }
}

/// Makes `row` visible with minimal movement.
pub fn scroll_to(state: &mut GridState, row: u64) {
    let r = row as f64;
    if r < state.top {
        state.top = r;
    } else if r + 1.0 > state.top + state.page_rows as f64 {
        state.top = r + 1.0 - state.page_rows as f64;
    }
}

/// Scrolls horizontally so column `c` is visible (as of the last frame).
pub fn reveal(state: &mut GridState, c: usize) {
    let body = state.body;
    reveal_col(state, body, c);
}

/// Scrolls horizontally so column `c` is visible.
fn reveal_col(state: &mut GridState, body: Rect, c: usize) {
    if c < state.frozen || c >= state.widths.len() {
        return;
    }
    let frozen_w: f32 = state.widths[..state.frozen].iter().sum();
    let x0: f32 = state.widths[state.frozen..c].iter().sum();
    let x1 = x0 + state.widths[c];
    let view = (body.width() - frozen_w).max(1.0);
    if x1 - x0 > view {
        // Wider than the view: its start (stepping into a very wide cell
        // used to jump to its end).
        state.scroll_x = x0;
    } else if x0 < state.scroll_x {
        state.scroll_x = x0;
    } else if x1 > state.scroll_x + view {
        state.scroll_x = x1 - view;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_text_bounds_and_flattens() {
        assert_eq!(display_text("abc"), "abc");
        assert_eq!(display_text("a\nb\tc\0"), "a⏎b c·");
        let long = "x".repeat(10_000);
        assert_eq!(display_text(&long).chars().count(), MAX_CELL_CHARS + 1);
    }

    #[test]
    fn scroll_to_keeps_row_visible() {
        let mut s = GridState {
            page_rows: 10,
            ..Default::default()
        };
        scroll_to(&mut s, 50);
        assert_eq!(s.top, 41.0);
        scroll_to(&mut s, 3);
        assert_eq!(s.top, 3.0);
    }

    #[test]
    fn find_all_case_insensitive() {
        assert_eq!(find_all("Abc abc", "abc"), vec![0..3, 4..7]);
        assert!(find_all("x", "").is_empty());
        // Non-ASCII letters fold too, like the search itself (the row was a
        // hit but nothing was highlighted).
        assert_eq!(find_all("AUTORITÉ NT\\Système", "autorité"), vec![0..9]);
        assert_eq!(find_all("SYSTÈME", "Système"), vec![0..8]);
        assert_eq!(find_all("ÉCHEC échec", "ÉCHEC"), vec![0..6, 7..13]);
    }
}
