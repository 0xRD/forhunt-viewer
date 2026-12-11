//! The application window: menus, tabs, toolbar, grid, detail pane, status
//! bar and dialogs.

use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, RichText, Ui};
use fhv_engine::export::Format;
use fhv_engine::filter::{Op, value_counts};
use fhv_engine::sort::SortKey;
use std::path::{Path, PathBuf};

use crate::grid::{self, Callbacks, Style};
use crate::session;
use crate::settings::RowNumMode;
use crate::settings::{Settings, dirs};
use crate::tab::{ColFilter, DC_FIRST, DC_TAG, Tab};
use crate::tz;

/// Index caches and converted copies above this are evicted at start-up.
const CACHE_MAX: u64 = 20 << 30;

/// Operators offered in the column filter editor.
const OPS: &[&str] = &[
    "equals",
    "not equals",
    "contains",
    "not contains",
    "begins with",
    "ends with",
    "is blank",
    "is not blank",
    "in list",
    "not in list",
    "regex",
    ">",
    ">=",
    "<",
    "<=",
    "between",
];

fn make_op(name: &str, a: &str, b: &str) -> Op {
    let (a, b) = (a.to_string(), b.to_string());
    match name {
        "equals" => Op::Equals(a),
        "not equals" => Op::NotEquals(a),
        "not contains" => Op::NotContains(a),
        "begins with" => Op::BeginsWith(a),
        "ends with" => Op::EndsWith(a),
        "is blank" => Op::IsBlank,
        "is not blank" => Op::IsNotBlank,
        "regex" => Op::Regex(a),
        ">" => Op::Gt(a),
        ">=" => Op::Ge(a),
        "<" => Op::Lt(a),
        "<=" => Op::Le(a),
        "between" => Op::Between(a, b),
        _ => Op::Contains(a),
    }
}

pub fn op_text(op: &Op) -> String {
    match op {
        Op::IsBlank | Op::IsNotBlank => op.label().to_string(),
        Op::In(v) | Op::NotIn(v) => {
            let shown: Vec<&str> = v.iter().take(3).map(String::as_str).collect();
            let more = if v.len() > 3 {
                format!(" +{}", v.len() - 3)
            } else {
                String::new()
            };
            format!("{} [{}{}]", op.label(), shown.join(", "), more)
        }
        Op::Between(a, b) => format!("between {a} and {b}"),
        Op::Not(x) => format!("NOT ({})", op_text(x)),
        Op::NotEquals(v) => format!("≠ {v:?}"),
        Op::Equals(v)
        | Op::Contains(v)
        | Op::NotContains(v)
        | Op::BeginsWith(v)
        | Op::EndsWith(v)
        | Op::Regex(v)
        | Op::Gt(v)
        | Op::Ge(v)
        | Op::Lt(v)
        | Op::Le(v) => format!("{} {v:?}", op.label()),
    }
}

/// Column filter editor state (bound to one file).
struct FilterEdit {
    path: PathBuf,
    col: usize,
    op: String,
    a: String,
    b: String,
    /// Values of "in list" / "not in list", one per line.
    list: String,
    value_search: String,
    /// Dictionary values with counts in the view (None until available).
    values: Option<Vec<(String, u64)>>,
    /// Checked state per value.
    checked: Vec<bool>,
    /// Indexes of values matching `value_search`, for `shown_for`.
    shown: Vec<usize>,
    shown_for: Option<String>,
    /// Where it was opened from (the window starts there).
    at: Option<egui::Pos2>,
}

struct ExportDlg {
    tagged: bool,
    /// The selected rows / cells (D-061).
    selection: bool,
    jsonl: bool,
}

/// State of the hidden FHV_AUTO_DETECT hook (D-106).
#[derive(Clone, Copy)]
struct AutoDetect {
    started: bool,
    /// `FHV_AUTO_DETECT=settings`: open the rules settings at the end.
    settings: bool,
}

pub struct App {
    pub(crate) tabs: Vec<Tab>,
    active: usize,
    pub(crate) settings: Settings,
    tz: tz::Display,
    cache_dir: PathBuf,
    error: Option<String>,
    filter_edit: Option<FilterEdit>,
    pub(crate) datefmt: Option<crate::datefmt::DateFmtDlg>,
    pub(crate) columns_dlg: bool,
    export_dlg: Option<ExportDlg>,
    goto: Option<String>,
    note_edit: Option<(u32, String)>,
    evidence_dlg: Option<String>,
    /// Reopen with options: (tab path, first row is header, delimiter).
    reopen_dlg: Option<(PathBuf, bool, String)>,
    /// Text of the status bar's "other" delimiter field.
    delim_custom: String,
    /// Evidence being parsed by forhunt into a CSV (D-033).
    conversions: Vec<crate::convert::Conversion>,
    pub(crate) help: bool,
    /// System clipboard for HTML copies (egui only puts text), created on
    /// first use and kept: on X11 the owner serves the paste.
    html_clip: Option<arboard::Clipboard>,
    /// "with headers" in the Copy as menus.
    copy_as_headers: bool,
    focus_search: bool,
    pub(crate) style: Style,
    /// Fields of the row shown in the detail pane (read once per row, not
    /// per frame): (file, data row, raw values, displayed values).
    detail: Option<(PathBuf, u32, Vec<String>, Vec<String>)>,
    /// Field picked in the detail pane for a column hidden in the grid,
    /// with the active cell it was picked at.
    detail_pick: Option<((Option<u64>, usize), usize)>,
    /// Highlighted field of the detail pane: (data row, file column).
    pub(crate) detail_hl: Option<(u32, usize)>,
    /// Hidden scroll benchmark (env FHV_BENCH_SCROLL=frames): frame times.
    bench: Option<(usize, Vec<f64>, Vec<f64>)>,
    /// Hidden frame counter (env FHV_FPS): frames per second on stderr.
    fps: Option<(std::time::Instant, u32)>,
    pub(crate) appearance: crate::appearance::State,
    /// Window title last sent (a viewport command repaints: D-055).
    title: String,
    /// Coloring rules editor, and the rules the tabs use (D-065).
    pub(crate) rules_dlg: Option<crate::rules::Editor>,
    pub(crate) rules: std::sync::Arc<Vec<crate::rules::Rule>>,
    /// Sigma rules (loaded once for every tab) and their download (D-101).
    pub(crate) sigma: crate::sigma::Library,
    /// Hidden (env FHV_AUTO_DETECT, `=settings` also opens the rules
    /// settings): run detection on the first tab once it
    /// is ready and select its first detected row (screenshots, timing).
    auto_detect: Option<AutoDetect>,
    /// Hidden (env FHV_QUERY): query text typed into the first tab's bar,
    /// not applied (screenshots of the syntax colors).
    preset_query: Option<String>,
    /// Settings opened for the rules: show their section (scrolled to, open).
    pub(crate) sigma_scroll: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, files: Vec<PathBuf>) -> App {
        App::with(cc, files, Settings::load(), dirs().cache)
    }

    /// With explicit settings and cache directory (tests).
    pub fn with(
        cc: &eframe::CreationContext<'_>,
        files: Vec<PathBuf>,
        settings: Settings,
        cache_dir: PathBuf,
    ) -> App {
        crate::fonts::install(&cc.egui_ctx, &Default::default(), None);
        // Ctrl+= / Ctrl+- / Ctrl+0 size the grid font (appearance.rs).
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = false);
        let rules_root = if cfg!(test) {
            cache_dir.join("rules")
        } else {
            crate::sigma::default_root()
        };
        let mut app = App {
            tabs: Vec::new(),
            active: 0,
            tz: tz::Display::new(&settings.tz),
            settings,
            cache_dir,
            error: None,
            filter_edit: None,
            datefmt: None,
            columns_dlg: false,
            export_dlg: None,
            goto: None,
            note_edit: None,
            evidence_dlg: None,
            reopen_dlg: None,
            delim_custom: String::new(),
            conversions: Vec::new(),
            help: false,
            html_clip: None,
            copy_as_headers: true,
            focus_search: false,
            detail: None,
            detail_pick: None,
            detail_hl: None,
            bench: std::env::var("FHV_BENCH_SCROLL")
                .ok()
                .and_then(|v| v.parse().ok())
                .map(|n| (n, Vec::new(), Vec::new())),
            fps: std::env::var_os("FHV_FPS").map(|_| (std::time::Instant::now(), 0)),
            appearance: crate::appearance::State::new(&dirs().config),
            title: String::new(),
            rules_dlg: None,
            rules: Default::default(),
            sigma: crate::sigma::Library::new(rules_root),
            auto_detect: std::env::var("FHV_AUTO_DETECT").ok().map(|v| AutoDetect {
                started: false,
                settings: v == "settings",
            }),
            preset_query: std::env::var("FHV_QUERY").ok(),
            sigma_scroll: false,
            style: Style {
                filter_h: 24.0,
                ..Style::default()
            },
        };
        app.rules = std::sync::Arc::new(app.settings.coloring_rules.clone());
        // Keep the cache bounded (oldest files first).
        let cache = app.cache_dir.clone();
        let _ = std::thread::Builder::new()
            .name("fhv-cache-evict".into())
            .spawn(move || crate::settings::evict_cache(&cache, CACHE_MAX));
        app.open_many(files);
        app
    }

    /// Opens a CSV in a new tab (or switches to it if already open); event
    /// logs and NTFS files are parsed by forhunt first.
    pub fn open(&mut self, path: &Path) {
        self.open_many(vec![path.to_path_buf()]);
    }

    /// Opens files picked or dropped together: CSVs each in a tab, all the
    /// forhunt evidence (EVTX, $MFT, $J, prefetch, hives, mailboxes, folders) as one timeline.
    pub fn open_many(&mut self, paths: Vec<PathBuf>) {
        let (evidence, csvs): (Vec<PathBuf>, Vec<PathBuf>) = paths
            .into_iter()
            .partition(|p| crate::convert::is_evidence(p));
        for p in csvs {
            if self.open_table(&p) {
                self.settings.add_recent(p);
                self.settings.save();
            }
        }
        if !evidence.is_empty() {
            for p in &evidence {
                self.settings.add_recent(p.clone());
            }
            self.settings.save();
            self.conversions
                .push(crate::convert::Conversion::start(evidence, &self.cache_dir));
        }
    }

    fn open_table(&mut self, path: &Path) -> bool {
        if let Some(i) = self.tabs.iter().position(|t| t.path == path) {
            self.active = i;
            return true;
        }
        match Tab::open(path, &self.cache_dir) {
            Ok(mut t) => {
                self.apply_prefs(&mut t);
                self.tabs.push(t);
                self.active = self.tabs.len() - 1;
                true
            }
            Err(e) => {
                self.error = Some(format!("{}: {e}", path.display()));
                false
            }
        }
    }

    /// Opens the CSVs of finished conversions; true while any is running.
    fn poll_conversions(&mut self) -> bool {
        let mut i = 0;
        while i < self.conversions.len() {
            let Some(r) = self.conversions[i].poll() else {
                i += 1;
                continue;
            };
            let c = self.conversions.remove(i);
            match r {
                Ok(done) => {
                    if self.open_table(&done.csv) {
                        if let Some(t) = self.tabs.get_mut(self.active) {
                            t.origin = Some((c.label.clone(), c.evidence.clone()));
                            t.inputs = c.inputs.clone();
                            // forhunt writes in input order (file by file):
                            // show one timeline, oldest first.
                            if t.sort.is_empty()
                                && let Some(col) =
                                    t.table.columns.iter().position(|n| n == "TimeCreated")
                            {
                                t.sort.push(SortKey { col, desc: false });
                                t.requery();
                            }
                            t.status = Some(if done.cached {
                                format!("{}: parsed earlier by forhunt (cache)", c.label)
                            } else {
                                format!(
                                    "{}: {} events parsed by forhunt {} in {:.1} s",
                                    c.label,
                                    fmt_n(done.events),
                                    crate::convert::FORHUNT_VERSION,
                                    c.started.elapsed().as_secs_f64()
                                )
                            });
                        }
                        // `forhunt show <id> -p <evidence>` points at these inputs.
                        self.settings.evidence = c.evidence.clone();
                        self.settings.save();
                    }
                    if !done.warnings.is_empty() {
                        self.error = Some(format!(
                            "forhunt warnings for {}:\n{}",
                            c.label,
                            done.warnings.join("\n")
                        ));
                    }
                }
                Err(e) if e == "cancelled" => {}
                Err(e) => self.error = Some(format!("{}: {e}", c.label)),
            }
        }
        !self.conversions.is_empty()
    }

    /// One line per running conversion: progress and Cancel.
    fn conversions_ui(&mut self, ui: &mut Ui) {
        for c in &self.conversions {
            ui.horizontal(|ui| {
                let text = format!("forhunt: parsing {}", c.label);
                match c.fraction() {
                    Some(f) => {
                        ui.add(
                            egui::ProgressBar::new(f)
                                .desired_width(320.0)
                                .text(format!("{text} {:.0}%", f * 100.0)),
                        );
                    }
                    None => {
                        crate::appearance::spinner(ui);
                        ui.label(format!("{text}: opening…"));
                    }
                }
                if ui.button("Cancel").clicked() {
                    c.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    }

    fn open_dialog(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .add_filter(
                "CSV and evidence",
                &[
                    "csv", "tsv", "txt", "tab", "psv", "evtx", "pf", "hve", "dat", "ost", "pst",
                ],
            )
            .add_filter("All files", &["*"])
            .pick_files()
        {
            self.open_many(files);
        }
    }

    fn open_folder_dialog(&mut self) {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            self.open_many(vec![dir]);
        }
    }

    fn tab(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.active)
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let cmd = |k| KeyboardShortcut::new(Modifiers::COMMAND, k);
        let cmd_shift = |k| KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, k);
        let query = ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::L)));
        // Before Ctrl+D (detail pane), which it would also match.
        if ctx.input_mut(|i| i.consume_shortcut(&cmd_shift(Key::D))) {
            self.run_sigma();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::D))) {
            self.settings.detail_pane = !self.settings.detail_pane;
            self.settings.save();
        }
        if query && let Some(t) = self.tab() {
            t.query.focus = true;
        }
        let (open, close, find, goto, copy_row, copy, f3, sf3, esc) = ctx.input_mut(|i| {
            (
                i.consume_shortcut(&cmd(Key::O)),
                i.consume_shortcut(&cmd(Key::W)),
                i.consume_shortcut(&cmd(Key::F)),
                i.consume_shortcut(&cmd(Key::G)),
                i.consume_shortcut(&cmd_shift(Key::C)),
                i.events.iter().any(|e| matches!(e, egui::Event::Copy)),
                i.consume_shortcut(&KeyboardShortcut::new(Modifiers::NONE, Key::F3)),
                i.consume_shortcut(&KeyboardShortcut::new(Modifiers::SHIFT, Key::F3)),
                i.key_pressed(Key::Escape),
            )
        });
        // The grid takes focus when clicked: only a text field means typing.
        let typing = ctx.text_edit_focused();
        if open {
            self.open_dialog();
        }
        if close && !self.tabs.is_empty() {
            self.close_tab(self.active);
        }
        if find {
            self.focus_search = true;
        }
        if goto {
            self.goto = Some(String::new());
        }
        if copy_row && let Some(t) = self.tab() {
            copy_selected_row(ctx, t, false);
        }
        let copy_values = ctx.input_mut(|i| {
            i.consume_shortcut(&KeyboardShortcut::new(
                Modifiers::COMMAND | Modifiers::ALT,
                Key::C,
            ))
        });
        // Ctrl+C: with the column names; Ctrl+Alt+C: values only.
        if copy && !copy_row && !typing {
            self.copy_selection(ctx, None, true);
        } else if copy_values && !typing {
            self.copy_selection(ctx, None, false);
        }
        if (f3 || sf3)
            && let Some(t) = self.tab()
            && let Some(p) = t.find_hit(f3)
        {
            t.grid.selected = Some(p);
            grid::scroll_to(&mut t.grid, p);
        }
        if esc && let Some(t) = self.tab() {
            t.cancel_job();
            t.sigma.cancel();
        }
    }

    /// Opens Settings at the Detection rules section.
    pub(crate) fn open_rules_settings(&mut self) {
        self.appearance.settings_open = true;
        self.sigma_scroll = true;
    }

    /// Runs the Sigma rules over the active tab (toolbar, menu, Ctrl+Shift+D).
    pub(crate) fn run_sigma(&mut self) {
        let Some((set, generation)) = self.sigma.ready() else {
            self.open_rules_settings();
            return;
        };
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        match crate::sigma_ui::blocked(t, &self.sigma) {
            None => {
                crate::sigma::start(t, set, generation);
                // The first run shows the panel; later runs leave it as is.
                t.sigma.panel |= t.sigma.result.is_none();
            }
            // Ctrl+Shift+D says why nothing happens.
            Some(why) => t.status = Some(format!("Detection not started: {why}")),
        }
    }

    /// The coloring rules or sets were edited: tabs repaint, settings saved.
    fn rules_changed(&mut self) {
        if *self.rules != self.settings.coloring_rules {
            self.rules = std::sync::Arc::new(self.settings.coloring_rules.clone());
        }
        self.settings.save();
    }

    /// Grid colors and font for an HTML copy (#25).
    fn look(settings: &Settings, ctx: &egui::Context) -> crate::copyfmt::Look {
        let th = crate::theme::current(ctx);
        let font = match &settings.grid_font {
            crate::settings::GridFont::Bundled(n) | crate::settings::GridFont::System(n) => {
                n.clone()
            }
            crate::settings::GridFont::File(p) => p
                .file_stem()
                .map_or_else(|| "monospace".into(), |s| s.to_string_lossy().into_owned()),
        };
        crate::copyfmt::Look {
            bg: th.bg.0,
            stripe: th.bg_stripe.0,
            fg: th.text.0,
            header_bg: th.bg_header.0,
            header_fg: th.text_strong.0,
            border: th.grid_line.0,
            font,
            size_pt: settings.grid_font_size,
        }
    }

    /// Copies the active tab's selection (`fmt` None: the default format).
    fn copy_selection(
        &mut self,
        ctx: &egui::Context,
        fmt: Option<crate::copyfmt::Format>,
        headers: bool,
    ) {
        let look = Self::look(&self.settings, ctx);
        let (def, delim) = (self.settings.copy_format, self.settings.copy_csv_delim);
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        if let Some(clip) = crate::copyfmt::copy(t, fmt, def, delim, headers, &look) {
            Self::put_clip(&mut self.html_clip, ctx, clip);
        }
    }

    /// Puts a copy on the clipboard: HTML with its plain-text fallback
    /// through the system clipboard, text through egui.
    fn put_clip(
        html_clip: &mut Option<arboard::Clipboard>,
        ctx: &egui::Context,
        clip: crate::copyfmt::Clip,
    ) {
        if let Some(html) = &clip.html
            && !cfg!(test)
        {
            if html_clip.is_none() {
                *html_clip = arboard::Clipboard::new().ok();
            }
            if let Some(cb) = html_clip
                && cb.set_html(html, Some(&clip.text)).is_ok()
            {
                return;
            }
        }
        ctx.copy_text(clip.text);
    }

    /// Settings a new tab starts with: the remembered "only matches" choice
    /// (D-040) and the row-number mode of this file (D-042).
    fn apply_prefs(&self, t: &mut Tab) {
        t.search_filter = self.settings.search_only_matches;
        t.groups.hide_cols = self.settings.hide_grouped_cols;
        t.rownum_mode = self
            .settings
            .row_num
            .get(&t.path.to_string_lossy().into_owned())
            .copied()
            .unwrap_or_default();
        if let Some(v) = self
            .settings
            .date_formats
            .get(&t.path.to_string_lossy().into_owned())
        {
            t.apply_kind_specs(v);
            t.formats_changed = false;
        }
    }

    /// Reopens tab `i` with the given header / delimiter (state of the old
    /// tab is dropped: the columns may differ). Errors go to the error box.
    pub fn reopen_with(&mut self, i: usize, header: bool, delim: u8) {
        let Some(old) = self.tabs.get(i) else { return };
        let mut d = old.table.dialect;
        d.header = header;
        d.delim = delim;
        match Tab::open_with(&old.path.clone(), &self.cache_dir, Some(d)) {
            Ok(mut t) => {
                t.origin = old.origin.clone();
                t.inputs = old.inputs.clone();
                self.apply_prefs(&mut t);
                self.tabs[i].cancel_job();
                self.tabs[i] = t;
                self.active = i;
            }
            Err(e) => self.error = Some(format!("{}: {e}", old.path.display())),
        }
    }

    fn close_tab(&mut self, i: usize) {
        if i < self.tabs.len() {
            self.tabs[i].cancel_job();
            self.tabs.remove(i);
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
        }
    }

    fn menu(&mut self, ui: &mut Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Open…   Ctrl+O").clicked() {
                    ui.close();
                    self.open_dialog();
                }
                if ui
                    .button("Open evidence folder…")
                    .on_hover_text("every .evtx / $MFT / $J / .pf / registry hive / .ost / .pst inside, parsed by forhunt into one timeline")
                    .clicked()
                {
                    ui.close();
                    self.open_folder_dialog();
                }
                if ui
                    .add_enabled(!self.tabs.is_empty(), egui::Button::new("Reopen with options…"))
                    .on_hover_text("first row is header on/off, delimiter")
                    .clicked()
                {
                    ui.close();
                    if let Some(t) = self.tabs.get(self.active) {
                        let d = t.table.dialect;
                        let delim = match d.delim {
                            b'\t' => "tab".to_string(),
                            c => (c as char).to_string(),
                        };
                        self.reopen_dlg = Some((t.path.clone(), d.header, delim));
                    }
                }
                ui.menu_button("Open recent", |ui| {
                    let recent = self.settings.recent.clone();
                    if recent.is_empty() {
                        ui.label("(none)");
                    }
                    for r in recent {
                        if ui.button(r.display().to_string()).clicked() {
                            ui.close();
                            self.open(&r);
                        }
                    }
                });
                ui.separator();
                let has = !self.tabs.is_empty();
                if ui
                    .add_enabled(has, egui::Button::new("Export rows…"))
                    .clicked()
                {
                    ui.close();
                    self.export_dlg = Some(ExportDlg {
                        tagged: false,
                        selection: false,
                        jsonl: false,
                    });
                }
                if ui
                    .add_enabled(has, egui::Button::new("Save session…"))
                    .clicked()
                {
                    ui.close();
                    self.save_session();
                }
                if ui.button("Load session…").clicked() {
                    ui.close();
                    self.load_session();
                }
                ui.separator();
                if ui
                    .button("Settings…")
                    .on_hover_text("theme, grid font and size, UI scale, copy format, grouping")
                    .clicked()
                {
                    ui.close();
                    self.appearance.settings_open = true;
                }
                ui.separator();
                if ui
                    .add_enabled(has, egui::Button::new("Close tab   Ctrl+W"))
                    .clicked()
                {
                    ui.close();
                    self.close_tab(self.active);
                }
                if ui.button("Quit").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("Edit", |ui| {
                let def = self.settings.copy_format;
                let mut hdr = self.copy_as_headers;
                let pick = copy_menu(ui, def, &mut hdr);
                self.copy_as_headers = hdr;
                if let Some((fmt, headers)) = pick {
                    self.copy_selection(ui.ctx(), fmt, headers);
                }
            });
            ui.menu_button("View", |ui| {
                ui.menu_button("Theme", |ui| {
                    self.appearance.theme_picker(ui, &mut self.settings)
                });
                let key = ui
                    .ctx()
                    .format_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::D));
                if ui
                    .checkbox(&mut self.settings.detail_pane, format!("Detail pane ({key})"))
                    .changed()
                {
                    self.settings.save();
                }
                if let Some(t) = self.tabs.get_mut(self.active) {
                    let label = match t.detected_col() {
                        Some(c) => format!("Row numbers: file column {}", t.table.columns[c]),
                        None => "Row numbers: viewer's #".to_string(),
                    };
                    ui.menu_button(label, |ui| {
                        for (m, name, tip) in [
                            (
                                RowNumMode::Auto,
                                "Auto",
                                "hide # when the file has its own row-number column",
                            ),
                            (
                                RowNumMode::Always,
                                "Always show #",
                                "the viewer's # (file position); Go to row uses it",
                            ),
                            (RowNumMode::Never, "Never show #", "no # column"),
                        ] {
                            if ui
                                .selectable_label(t.rownum_mode == m, name)
                                .on_hover_text(tip)
                                .clicked()
                            {
                                ui.close();
                                t.rownum_mode = m;
                                t.sync_widths();
                                let key = t.path.to_string_lossy().into_owned();
                                if m == RowNumMode::Auto {
                                    self.settings.row_num.remove(&key);
                                } else {
                                    self.settings.row_num.insert(key, m);
                                }
                                self.settings.save();
                            }
                        }
                    });
                }
                if ui
                    .button("Coloring rules…")
                    .on_hover_text("color rows or cells that match conditions")
                    .clicked()
                {
                    ui.close();
                    self.rules_dlg.get_or_insert_with(Default::default);
                }
                if !self.settings.rule_sets.is_empty() {
                    ui.menu_button("Rule set", |ui| {
                        let names: Vec<String> = self.settings.rule_sets.keys().cloned().collect();
                        for n in names {
                            let on = self.settings.rule_set.as_ref() == Some(&n);
                            if ui
                                .radio(on, &n)
                                .on_hover_text("use these coloring rules")
                                .clicked()
                            {
                                self.settings.coloring_rules = self.settings.rule_sets[&n].clone();
                                self.settings.rule_set = Some(n);
                                self.rules_changed();
                                ui.close();
                            }
                        }
                    });
                }
                if ui.button("Columns…").clicked() {
                    ui.close();
                    self.columns_dlg = true;
                }
                if ui
                    .button("Clear index cache")
                    .on_hover_text(format!(
                        "{} in {} (indexes and converted UTF-16 / Windows-1252 copies; rebuilt when needed)",
                        fmt_bytes(crate::settings::cache_size(&self.cache_dir)),
                        self.cache_dir.display()
                    ))
                    .clicked()
                {
                    ui.close();
                    let freed = crate::settings::evict_cache(&self.cache_dir, 0);
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        t.status = Some(format!("cleared {} of cache", fmt_bytes(freed)));
                    }
                }
                ui.menu_button(format!("Time zone: {}", self.tz.name), |ui| {
                    ui.label("Display only; the data is not changed.");
                    for z in tz::COMMON {
                        if ui.selectable_label(self.tz.name == *z, *z).clicked() {
                            ui.close();
                            self.settings.tz = z.to_string();
                            self.tz = tz::Display::new(z);
                            self.settings.save();
                        }
                    }
                });
            });
            ui.menu_button("Detection", |ui| {
                let blocked = self
                    .tab_ref()
                    .map_or(Some("open a file first"), |t| crate::sigma_ui::blocked(t, &self.sigma));
                let r = ui
                    .add_enabled(blocked.is_none(), egui::Button::new("Run Sigma detection").shortcut_text("Ctrl+Shift+D"));
                let r = match blocked {
                    Some(w) => r.on_disabled_hover_text(w),
                    None => r,
                };
                if r.clicked() {
                    ui.close();
                    self.run_sigma();
                }
                let has = self.tab_ref().is_some_and(|t| t.sigma.result.is_some() || t.sigma.running());
                if let Some(t) = self.tabs.get_mut(self.active) {
                    let mut on = t.sigma.panel;
                    if ui.add_enabled(has, egui::Checkbox::new(&mut on, "Detections panel")).changed() {
                        t.sigma.panel = on;
                    }
                }
                if ui.button("Detection rules…").on_hover_text("download rules, add your own (Settings)").clicked() {
                    ui.close();
                    self.open_rules_settings();
                }
            });
            ui.menu_button("forhunt", |ui| {
                if ui.button("Evidence path for commands…").clicked() {
                    ui.close();
                    self.evidence_dlg = Some(self.settings.evidence.clone());
                }
                let has_id = self.tab_ref().is_some_and(|t| forhunt_col(t).is_some());
                if ui
                    .add_enabled(has_id, egui::Button::new("Export tagged ForhuntIds…"))
                    .on_disabled_hover_text("needs a ForhuntId column and tagged rows")
                    .clicked()
                {
                    ui.close();
                    self.export_forhunt_ids();
                }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("Keyboard shortcuts").clicked() {
                    ui.close();
                    self.help = true;
                }
            });
        });
    }

    #[cfg(test)]
    pub fn settings_for_test(&self) -> &Settings {
        &self.settings
    }

    fn tab_ref(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    fn tabs_bar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            let mut close = None;
            for (i, t) in self.tabs.iter().enumerate() {
                let label = if t.loading() {
                    format!("● {}", t.title())
                } else {
                    t.title()
                };
                if ui
                    .selectable_label(i == self.active, label)
                    .on_hover_text(t.shown_path())
                    .clicked()
                {
                    self.active = i;
                }
                if ui.small_button("×").on_hover_text("close").clicked() {
                    close = Some(i);
                }
                ui.separator();
            }
            if ui.button("+ Open").clicked() {
                self.open_dialog();
            }
            if let Some(i) = close {
                self.close_tab(i);
            }
        });
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        let focus = std::mem::take(&mut self.focus_search);
        let mut sigma_run = false;
        self.toolbar_inner(ui, focus, &mut sigma_run);
        if sigma_run {
            self.run_sigma();
        }
    }

    fn toolbar_inner(&mut self, ui: &mut Ui, focus: bool, sigma_run: &mut bool) {
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        ui.horizontal(|ui| {
            let lbl = ui.label("Search");
            let r = ui
                .add(
                    egui::TextEdit::singleline(&mut t.search)
                        .hint_text("any column (Ctrl+F)")
                        .desired_width(260.0),
                )
                .labelled_by(lbl.id);
            if focus {
                r.request_focus();
            }
            if r.changed() && t.search_filter {
                t.requery();
            }
            let hits = t.hits_in_view;
            if !t.search.is_empty() {
                ui.label(match hits {
                    Some(h) => format!("{h} rows"),
                    None => "…".into(),
                });
                let has_time = t.table.column_index().is_some_and(|ci| {
                    ci.cols
                        .iter()
                        .any(|c| matches!(c.kind, fhv_engine::columns::Kind::Time(_)))
                });
                if has_time && !t.tz_display().is_utc() {
                    ui.label(
                        RichText::new("time columns: UTC file values")
                            .color(ui.visuals().warn_fg_color),
                    )
                    .on_hover_text(format!(
                        "The search matches the values in the file (UTC), not the {} times shown",
                        t.tz_display().name
                    ));
                }
            }
            if ui
                .button("◀")
                .on_hover_text("previous match (Shift+F3)")
                .clicked()
                && let Some(p) = t.find_hit(false)
            {
                t.grid.selected = Some(p);
                grid::scroll_to(&mut t.grid, p);
            }
            if ui.button("▶").on_hover_text("next match (F3)").clicked()
                && let Some(p) = t.find_hit(true)
            {
                t.grid.selected = Some(p);
                grid::scroll_to(&mut t.grid, p);
            }
            if ui
                .checkbox(&mut t.search_filter, "only matches")
                .on_hover_text(
                    "hide the rows that do not contain the search text (your choice is remembered)",
                )
                .changed()
            {
                self.settings.search_only_matches = t.search_filter;
                self.settings.save();
                t.requery();
            }
            ui.separator();
            let ntags = t.tags.len();
            if ui
                .toggle_value(&mut t.tagged_only, format!("★ tagged ({ntags})"))
                .on_hover_text("show tagged rows only")
                .changed()
            {
                t.requery();
            }
            let nbad = if t.ready() { t.bad_rows().len() } else { 0 }; // cached
            if nbad > 0
                && ui
                    .toggle_value(
                        &mut t.bad_only,
                        RichText::new(format!("⚠ bad rows ({nbad})"))
                            .color(ui.visuals().warn_fg_color),
                    )
                    .on_hover_text("rows with a wrong number of fields or a broken quote")
                    .changed()
            {
                t.requery();
            }
            ui.separator();
            if crate::sigma_ui::toolbar(ui, t, &self.sigma) == Some(crate::sigma_ui::Action::Run) {
                *sigma_run = true;
            }
            ui.separator();
            let any = t.filters.iter().any(ColFilter::is_active)
                || t.query.residual.is_some()
                || t.sigma.focus.is_some()
                || t.sigma.col_filter_rows().is_some()
                || t.tagged_only
                || t.bad_only
                || (t.search_filter && !t.search.is_empty());
            if ui
                .add_enabled(any, egui::Button::new("Clear filters"))
                .clicked()
            {
                for f in &mut t.filters {
                    *f = ColFilter::default();
                }
                crate::querybar::set_residual(t, None);
                t.tagged_only = false;
                t.bad_only = false;
                t.sigma.set_focus(None);
                t.sigma.clear_col_text();
                // The search text is a filter too; the "only matches" box
                // keeps the user's choice (D-040).
                if t.search_filter {
                    t.search.clear();
                }
                t.requery();
            }
            if ui
                .add_enabled(
                    !t.sort.is_empty() || t.sigma_sort.is_some(),
                    egui::Button::new("Clear sort"),
                )
                .clicked()
            {
                t.sort.clear();
                t.sigma_sort = None;
                t.requery();
            }
            ui.separator();
            let tip = "number of columns pinned at the left while scrolling sideways \
                       (also: right-click a column header > Freeze up to here)";
            ui.label("Freeze").on_hover_text(tip);
            let max = t.display_count();
            ui.add(
                egui::DragValue::new(&mut t.grid.frozen)
                    .range(0..=max)
                    .suffix(" cols"),
            )
            .on_hover_text(tip);
        });
        crate::querybar::ui(ui, t, &mut self.settings);
        // Filter chips. Clicking one inverts it (NOT), its x removes it.
        let mut remove: Option<(usize, Option<usize>)> = None;
        let mut invert: Option<(usize, Option<usize>)> = None;
        let mut remove_query = false;
        let mut invert_query = false;
        let has_chips = t.filters.iter().any(ColFilter::is_active)
            || t.query.residual.is_some()
            || t.sigma.focus.is_some()
            || !t.sort.is_empty();
        let mut sigma_chip = Chip::None;
        // Always one line (even empty) so the grid does not jump when the
        // first filter or sort appears.
        ui.horizontal_wrapped(|ui| {
            if !has_chips {
                ui.label(RichText::new("no filter, file order").weak());
            }
            {
                for (c, f) in t.filters.iter().enumerate() {
                    let name = &t.table.columns[c];
                    // Text matching on a time column sees the file's UTC
                    // values, not the converted times on screen (D-038).
                    let utc = utc_text_note(t, c);
                    let note = |op: Option<&Op>| -> &'static str {
                        match op {
                            _ if !utc => "",
                            Some(o) if !is_text_op(o) => "",
                            _ => " [UTC file values]",
                        }
                    };
                    let tip = |extra: &str| -> String {
                        if extra.is_empty() {
                            CHIP_TIP.into()
                        } else {
                            format!(
                                "{CHIP_TIP}. Matches the UTC values in the file, not the {} times shown",
                                t.tz_display().name
                            )
                        }
                    };
                    if !f.quick.is_empty() {
                        let n = note(None);
                        let text = if f.quick_not {
                            format!("{name} does not contain {:?}{n}", f.quick)
                        } else {
                            format!("{name} contains {:?}{n}", f.quick)
                        };
                        match chip(ui, text, n, f.quick_not, &tip(n)) {
                            Chip::Invert => invert = Some((c, None)),
                            Chip::Remove => remove = Some((c, None)),
                            Chip::None => {}
                        }
                    }
                    for (i, op) in f.conds.iter().enumerate() {
                        let joiner = if i > 0 {
                            if f.any { "or " } else { "and " }
                        } else {
                            ""
                        };
                        let n = note(Some(op));
                        let x = if is_text_op(op) || matches!(op, Op::IsBlank | Op::IsNotBlank) {
                            String::new()
                        } else {
                            excluded_note(t, c)
                        };
                        let hover = if x.is_empty() {
                            tip(n)
                        } else {
                            format!(
                                "{CHIP_TIP}. Cells that are blank or cannot be read as this column's \
                                 type cannot be compared and are left out by this condition"
                            )
                        };
                        let text = format!("{joiner}{name} {}{n}{x}", op_text(op));
                        match chip(
                            ui,
                            text,
                            if x.is_empty() { n } else { &x },
                            is_negated(op),
                            &hover,
                        ) {
                            Chip::Invert => invert = Some((c, Some(i))),
                            Chip::Remove => remove = Some((c, Some(i))),
                            Chip::None => {}
                        }
                    }
                    if let Some(op) = &f.values {
                        let n = note(Some(op));
                        let text = format!("{name} {}{n}", op_text(op));
                        match chip(
                            ui,
                            text,
                            n,
                            is_negated(op),
                            &format!("{} (exact values)", tip(n)),
                        ) {
                            Chip::Invert => invert = Some((c, Some(usize::MAX))),
                            Chip::Remove => remove = Some((c, Some(usize::MAX))),
                            Chip::None => {}
                        }
                    }
                }
                if let Some(r) = &t.query.residual {
                    let negated = matches!(r, fhv_engine::Expr::Not(_));
                    match chip(
                        ui,
                        format!("query: {}", t.query.residual_text),
                        "",
                        negated,
                        "terms of the applied query that no single column's filter can \
                         hold (edit them in the query bar). Click: invert (NOT), x: remove",
                    ) {
                        Chip::Invert => invert_query = true,
                        Chip::Remove => remove_query = true,
                        Chip::None => {}
                    }
                }
                if let Some(label) = t.sigma.focus_label() {
                    sigma_chip = chip(
                        ui,
                        if t.sigma.focus_not { format!("not {label}") } else { label },
                        "",
                        t.sigma.focus_not,
                        "rows of the Sigma detections picked in the Detections panel. \
                         Click: invert (rows without them), x: remove",
                    );
                }
                if !t.sort.is_empty() {
                    let s: Vec<String> = t
                        .sort
                        .iter()
                        .map(|k| {
                            format!(
                                "{}{}",
                                t.table.columns.get(k.col).map_or("#", String::as_str),
                                if k.desc { " ↓" } else { " ↑" }
                            )
                        })
                        .collect();
                    ui.label(RichText::new(format!("sorted by {}", s.join(", "))).weak());
                } else if let Some(desc) = t.sigma_sort {
                    ui.label(
                        RichText::new(format!(
                            "sorted by Sigma level {}",
                            if desc { "↓" } else { "↑" }
                        ))
                        .weak(),
                    );
                }
            }
        });
        match sigma_chip {
            Chip::Invert => {
                t.sigma.focus_not = !t.sigma.focus_not;
                t.requery();
            }
            Chip::Remove => {
                t.sigma.set_focus(None);
                t.requery();
            }
            Chip::None => {}
        }
        if remove_query || invert_query {
            let r = t
                .query
                .residual
                .take()
                .filter(|_| !remove_query)
                .map(|r| match r {
                    fhv_engine::Expr::Not(x) => *x,
                    x => fhv_engine::Expr::Not(Box::new(x)),
                });
            crate::querybar::set_residual(t, r);
            t.requery();
        }
        if let Some((c, i)) = invert {
            t.filters[c].invert(i);
            t.requery();
        }
        if let Some((c, i)) = remove {
            match i {
                None => t.filters[c].quick.clear(),
                Some(usize::MAX) => t.filters[c].values = None,
                Some(i) => {
                    t.filters[c].conds.remove(i);
                }
            }
            t.requery();
        }
        crate::groups::bar(ui, t);
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        self.conversions_ui(ui);
        let Some(t) = self.tabs.get_mut(self.active) else {
            if self.conversions.is_empty() {
                ui.label(
                    "Open a CSV, event logs (.evtx), prefetch (.pf), registry hives, Outlook mailboxes or an evidence folder: File > Open, drag and drop, or forhunt-viewer PATH",
                );
            }
            return;
        };
        let mut reparse = None;
        ui.horizontal(|ui| {
            let total = t.table.row_count();
            ui.label(format!(
                "showing {} of {} rows",
                fmt_n(t.view.len()),
                fmt_n(total)
            ));
            if let Some(ms) = t.last_ms {
                ui.label(RichText::new(format!("({ms:.0} ms)")).weak());
            }
            if let Some(r) = t.grid.selected.and_then(|p| t.row_at(p)) {
                let col = t.num_col().map(|c| t.table.columns[c].clone());
                ui.separator();
                ui.label(format!("row {}", t.row_number(r)))
                    .on_hover_text(format!(
                        "{}; file row {}",
                        col.map_or("viewer's row number".to_string(), |c| format!("column {c}")),
                        fmt_n(r as u64 + 1)
                    ));
            }
            if let Some(sel) = crate::copyfmt::summary(t) {
                ui.separator();
                ui.label(sel).on_hover_text(
                    "Ctrl+C copies this selection (the last one used: cells or rows)",
                );
            }
            ui.separator();
            if let Some((what, frac)) = t.progress_text() {
                if frac >= 0.0 {
                    ui.add(egui::ProgressBar::new(frac).desired_width(140.0).text(what));
                } else {
                    crate::appearance::spinner(ui);
                    ui.label(what);
                }
                if (t.job.is_some() || t.loading()) && ui.small_button("cancel (Esc)").clicked() {
                    t.cancel_job();
                }
                ui.separator();
            }
            if let Some(e) = &t.load_error {
                ui.colored_label(ui.visuals().error_fg_color, format!("error: {e}"));
            }
            if let Some(s) = &t.status {
                ui.label(s);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if t.table.header_guessed {
                    ui.label(
                        RichText::new("first row taken as header (a guess)")
                            .color(ui.visuals().warn_fg_color),
                    )
                    .on_hover_text(
                        "No cell looks like a number or a date, so the first row was \
                             taken as column names. If it is data, File > Reopen with \
                             options… and untick \"First row is a header\".",
                    );
                }
                let d = t.table.dialect;
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.label(
                    RichText::new(format!(
                        " | {} | {}{}",
                        if d.header { "header" } else { "no header" },
                        fmt_bytes(t.table.file_len),
                        if t.table
                            .from_cache
                            .load(std::sync::atomic::Ordering::Relaxed)
                        {
                            " | cached index"
                        } else {
                            ""
                        }
                    ))
                    .weak(),
                );
                // The delimiter, changed in place (#42). Evidence tabs are
                // forhunt's own CSV: nothing to choose.
                if t.inputs.is_empty() {
                    reparse = delim_menu(ui, d.delim, &mut self.delim_custom);
                } else {
                    ui.label(RichText::new(delim_name(d.delim)).weak());
                }
                ui.label(RichText::new(format!("{} | ", t.table.encoding.name())).weak());
            });
        });
        if let Some(delim) = reparse {
            let header = self.tabs[self.active].table.dialect.header;
            self.reopen_with(self.active, header, delim);
        }
    }

    fn detail_pane(&mut self, ui: &mut Ui) {
        // Esc with the pointer over the pane closes it, unless Esc is
        // needed to cancel a running operation.
        if ui.input(|i| i.key_pressed(Key::Escape))
            && ui.ui_contains_pointer()
            && self.tab_ref().is_none_or(|t| t.job.is_none())
        {
            self.settings.detail_pane = false;
            self.settings.save();
            return;
        }
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        let Some(row) = t.grid.selected.and_then(|p| t.row_at(p)) else {
            ui.label(RichText::new("Select a row").weak());
            return;
        };
        let cached = self
            .detail
            .as_ref()
            .is_some_and(|d| d.0 == t.path && d.1 == row);
        if !cached {
            match t.table.row_fields(row as u64) {
                Ok(f) => {
                    let shown = f
                        .iter()
                        .map(|v| pretty_json(v).unwrap_or_else(|| v.clone()))
                        .collect();
                    self.detail = Some((t.path.clone(), row, f, shown));
                }
                Err(e) => {
                    ui.colored_label(ui.visuals().error_fg_color, e.to_string());
                    return;
                }
            }
        }
        let Some((_, _, fields, shown_all)) = &self.detail else {
            return;
        };
        let mut close = false;
        // The title and buttons wrap in the width left of the close button
        // (in a narrow pane × used to sit over them).
        ui.horizontal_top(|ui| {
            let close_w = ui.spacing().interact_size.y + ui.spacing().item_spacing.x + 8.0;
            let w = (ui.available_width() - close_w).max(0.0);
            ui.allocate_ui_with_layout(
                egui::vec2(w, ui.spacing().interact_size.y),
                egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
                |ui| {
                    let num = t.row_number(row);
                    if t.num_col().is_some() {
                        ui.heading(format!("Row {num}"))
                            .on_hover_text(format!("file row {}", fmt_n(row as u64 + 1)));
                    } else {
                        ui.heading(format!("Row {}", row as u64 + 1));
                    }
                    let tagged = t.tags.contains_key(&row);
                    if ui
                        .button(if tagged { "★ untag" } else { "☆ tag" })
                        .clicked()
                    {
                        t.toggle_tag(row);
                    }
                    if tagged && ui.button("note…").clicked() {
                        self.note_edit = Some((row, t.tags.get(&row).cloned().unwrap_or_default()));
                    }
                    if ui.button("copy row").clicked() {
                        ui.ctx().copy_text(row_tsv(t, fields));
                    }
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                let r = ui.button("×");
                r.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::Button, true, "Close detail pane")
                });
                if r.on_hover_text("close the detail pane (Ctrl+D)").clicked() {
                    close = true;
                }
            });
        });
        if close {
            self.settings.detail_pane = false;
            self.settings.save();
        }
        if let Some(note) = t.tags.get(&row).filter(|n| !n.is_empty()) {
            ui.label(RichText::new(format!("note: {note}")).italics());
        }
        crate::sigma_ui::detail(ui, t, row);
        let kinds = t.table.column_index();
        // The field of the active cell, or the one picked here (D-062).
        let at = (t.grid.selected, t.grid.selected_col);
        let hl = match self.detail_pick {
            Some((k, f)) if k == at => Some(f),
            _ => t.file_col(t.grid.selected_col),
        };
        let reveal = self.detail_hl != hl.map(|f| (row, f));
        self.detail_hl = hl.map(|f| (row, f));
        let th = crate::theme::current(ui.ctx());
        let (dh, fh) = (th.detail_highlight, th.find_hit());
        // Ctrl+F matches in their own color, also over the highlighted
        // field's (#43).
        let needle = t.search.clone();
        let mut picked = None;
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                egui::Grid::new("detail")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (i, v) in fields.iter().enumerate() {
                            let name = t
                                .table
                                .columns
                                .get(i)
                                .cloned()
                                .unwrap_or_else(|| format!("(extra field {})", i + 1));
                            let here = hl == Some(i);
                            let bg = ui.painter().add(egui::Shape::Noop);
                            let name_color = if here {
                                dh.fg.0
                            } else {
                                ui.visuals().strong_text_color()
                            };
                            let font = egui::TextStyle::Body.resolve(ui.style());
                            let name =
                                find_job(&name, &needle, font, name_color, fh, f32::INFINITY);
                            let r = ui
                                .add(egui::Label::new(name).sense(egui::Sense::click()))
                                .on_hover_text("click: select this cell in the grid");
                            if r.clicked() {
                                picked = Some(i);
                            }
                            r.context_menu(|ui| {
                                if ui.button("Copy value").clicked() {
                                    ui.ctx().copy_text(v.clone());
                                    ui.close();
                                }
                            });
                            let vr = ui.vertical(|ui| {
                                let mut text = shown_all[i].as_str();
                                let color = if here {
                                    dh.fg.0
                                } else {
                                    ui.visuals().text_color()
                                };
                                let mut layouter =
                                    |ui: &Ui, buf: &dyn egui::TextBuffer, wrap: f32| {
                                        let font = egui::TextStyle::Monospace.resolve(ui.style());
                                        let job =
                                            find_job(buf.as_str(), &needle, font, color, fh, wrap);
                                        ui.fonts_mut(|f| f.layout_job(job))
                                    };
                                let mut te = egui::TextEdit::multiline(&mut text)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_rows(1)
                                    .desired_width(f32::INFINITY)
                                    .layouter(&mut layouter);
                                if here {
                                    te = te.background_color(dh.bg.0).text_color(dh.fg.0);
                                }
                                ui.add(te);
                                if kinds.is_some()
                                    && i < t.table.columns.len()
                                    && let fhv_engine::columns::Kind::Time(o) = t.kind(i)
                                    && let Some(c) = self.tz.convert(v, o)
                                {
                                    ui.label(
                                        RichText::new(format!("{c} ({})", self.tz.name)).weak(),
                                    );
                                }
                            });
                            if here {
                                let rect = r.rect.union(vr.response.rect).expand(2.0);
                                ui.painter()
                                    .set(bg, egui::Shape::rect_filled(rect, 3.0, dh.bg.0));
                                if reveal {
                                    r.scroll_to_me(Some(egui::Align::Center));
                                }
                            }
                            ui.end_row();
                        }
                    });
            });
        if let Some(f) = picked {
            match t.order.iter().position(|&c| c == f) {
                Some(i) => {
                    self.detail_pick = None;
                    t.grid.selected_col = DC_FIRST + i;
                    grid::reveal(&mut t.grid, DC_FIRST + i);
                }
                None => self.detail_pick = Some((at, f)),
            }
        }
    }

    fn grid(&mut self, ui: &mut Ui) {
        let theme = crate::theme::current(ui.ctx());
        let tagged = theme.tagged.0;
        let evidence = self.settings.evidence.clone();
        let Some(t) = self.tabs.get_mut(self.active) else {
            // Empty window: what can be opened, and how files combine.
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() / 2.0 - 90.0).max(16.0));
                ui.label(
                    RichText::new("Drop files or a folder here, or File > Open (Ctrl+O)")
                        .size(18.0)
                        .weak(),
                );
                ui.add_space(14.0);
                for (what, how) in [
                    (
                        "CSV / TSV",
                        "timelines from forhunt, EvtxECmd, MFTECmd, Hayabusa, plaso...",
                    ),
                    (
                        "Event logs (.evtx)",
                        "parsed by forhunt, nothing to install",
                    ),
                    (
                        "NTFS $MFT and $J",
                        "file system timeline, parsed by forhunt",
                    ),
                    ("Prefetch (.pf)", "programs run, one row per run time"),
                    (
                        "Registry hives",
                        "SYSTEM, SOFTWARE, SAM, NTUSER.DAT, Amcache.hve: autoruns, services, execution",
                    ),
                    (
                        "Outlook mailboxes (.ost, .pst)",
                        "messages, attachments and contacts",
                    ),
                    (
                        "Evidence folder",
                        "every .evtx / $MFT / $J / .pf / hive / mailbox inside it",
                    ),
                ] {
                    ui.label(RichText::new(format!("{what}: {how}")).size(14.0).weak());
                }
                ui.add_space(14.0);
                ui.label(
                    RichText::new(
                        "Evidence files dropped together are merged into one \
                         timeline, sorted by time. CSV files open in their own tabs.",
                    )
                    .size(13.0)
                    .italics()
                    .weak(),
                );
            });
            return;
        };
        if let Some(e) = &t.load_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("Cannot open {}: {e}", t.path.display()),
            );
            return;
        }
        t.sync_widths();
        let ready = t.ready();
        let highlight = t.search.clone();
        // Filter row and menus need the tab mutably while the grid holds the
        // source; collect their actions and apply after.
        let mut quick_edits: Vec<(usize, String)> = Vec::new();
        let mut sigma_edits: Vec<(usize, String)> = Vec::new();
        let sigma_text = t.sigma.col_text.clone();
        let sigma_base = DC_FIRST + t.order.len();
        let sigma_n = t.sigma_cols();
        let open_editor: std::cell::Cell<Option<usize>> = std::cell::Cell::new(None);
        let mut header_action: Option<HeaderAction> = None;
        let mut open_datefmt: Option<usize> = None;
        let mut cell_action: Option<CellAction> = None;
        let filters: Vec<ColFilter> = t.filters.clone();
        let col_kinds: Vec<fhv_engine::columns::Kind> =
            (0..t.table.columns.len()).map(|c| t.kind(c)).collect();
        let utc_cols: Vec<bool> = (0..t.table.columns.len())
            .map(|c| utc_text_note(t, c))
            .collect();
        let col_names = t.table.columns.clone();
        let order = t.order.clone();
        let file_col = |dc: usize| dc.checked_sub(DC_FIRST).and_then(|i| order.get(i).copied());
        let has_forhunt = forhunt_col(t).is_some();
        let dup_modes: Vec<_> = (0..t.table.columns.len()).map(|c| t.dupes.get(c)).collect();
        let group_levels = t.groups.levels.clone();
        let group_lines = t.groups.lines.clone();
        let group_action: std::cell::Cell<Option<crate::groups::Action>> = Default::default();
        t.colors.theme = Some(theme.clone());

        let copy_default = self.settings.copy_format;
        let mut copy_as_headers = self.copy_as_headers;
        let resp = {
            let mut filter_cell = |ui: &mut Ui, dc: usize, rect: egui::Rect| {
                // Under the Sigma columns: a "contains" on their text (#44).
                if let Some(i) = dc.checked_sub(sigma_base).filter(|&i| i < sigma_n) {
                    let mut q = sigma_text[i].clone();
                    let r = ui.put(
                        rect,
                        egui::TextEdit::singleline(&mut q)
                            .id_salt(("fhv-sigma-filter", i))
                            .hint_text("contains…")
                            .margin(egui::vec2(4.0, 2.0))
                            .interactive(ready),
                    );
                    let label = format!("filter {}", crate::sigma::COLUMNS[i]);
                    ui.ctx()
                        .accesskit_node_builder(r.id, |n| n.set_label(label));
                    if r.changed() {
                        sigma_edits.push((i, q));
                    }
                    return;
                }
                let Some(c) = file_col(dc) else { return };
                let mut q = filters[c].quick.clone();
                let bw = 18.0;
                let te = egui::Rect::from_min_max(
                    rect.min,
                    egui::pos2(rect.max.x - bw - 2.0, rect.max.y),
                );
                let utc = utc_cols.get(c).copied().unwrap_or(false);
                let r = ui.put(
                    te,
                    egui::TextEdit::singleline(&mut q)
                        // Keeps focus while other fields come and go with
                        // horizontal scrolling.
                        .id_salt(("fhv-filter", c))
                        .hint_text(if utc {
                            "contains (UTC)…"
                        } else {
                            "contains…"
                        })
                        .margin(egui::vec2(4.0, 2.0))
                        .interactive(ready),
                );
                let r = if utc {
                    r.on_hover_text(
                        "matches the UTC values in the file, not the converted times shown",
                    )
                } else {
                    r
                };
                // Screen readers (and UI tests) see "filter <column>".
                let label = format!("filter {}", col_names[c]);
                ui.ctx()
                    .accesskit_node_builder(r.id, |n| n.set_label(label));
                if r.changed() {
                    quick_edits.push((c, q));
                }
                let br =
                    egui::Rect::from_min_max(egui::pos2(rect.max.x - bw, rect.min.y), rect.max);
                let active = !filters[c].conds.is_empty();
                let b = ui.put(
                    br,
                    egui::Button::new(if active { "▼" } else { "▾" })
                        .small()
                        .selected(active),
                );
                if b.on_hover_text("filter conditions and value list")
                    .clicked()
                {
                    open_editor.set(Some(c));
                }
            };
            let mut header_menu = |ui: &mut Ui, dc: usize| {
                let Some(c) = file_col(dc) else {
                    ui.label("(virtual column)");
                    return;
                };
                ui.label(RichText::new(&col_names[c]).strong());
                if ui.button("Sort ascending").clicked() {
                    header_action = Some(HeaderAction::Sort(c, false));
                    ui.close();
                }
                if ui.button("Sort descending").clicked() {
                    header_action = Some(HeaderAction::Sort(c, true));
                    ui.close();
                }
                if ui.button("Filter…").clicked() {
                    open_editor.set(Some(c));
                    ui.close();
                }
                if ui.button("Hide column").clicked() {
                    header_action = Some(HeaderAction::Hide(c));
                    ui.close();
                }
                if ui.button("Freeze up to here").clicked() {
                    header_action = Some(HeaderAction::Freeze(dc + 1));
                    ui.close();
                }
                if ui
                    .button("Auto-size column")
                    .on_hover_text("fit the width to the widest sampled value")
                    .clicked()
                {
                    header_action = Some(HeaderAction::AutoSize(c));
                    ui.close();
                }
                if ui.button("Auto-size all columns").clicked() {
                    header_action = Some(HeaderAction::AutoSizeAll);
                    ui.close();
                }
                if ui.button("Copy column values (view)").clicked() {
                    header_action = Some(HeaderAction::CopyColumn(c));
                    ui.close();
                }
                if let Some((m, s)) = crate::dupes::menu(ui, dup_modes[c]) {
                    header_action = Some(HeaderAction::Dupes(c, m, s));
                }
                if ready && let Some(a) = crate::groups::header_menu(ui, &group_levels, c) {
                    group_action.set(Some(a));
                }
                ui.separator();
                match col_kinds[c] {
                    fhv_engine::columns::Kind::Time(f) => {
                        let text = RichText::new(format!("Dates: {}", f.describe())).weak();
                        ui.label(if f.year_assumed() {
                            text.color(ui.visuals().warn_fg_color)
                        } else {
                            text
                        });
                    }
                    _ => {
                        ui.label(RichText::new("Not read as dates").weak());
                    }
                }
                if ui.button("Date format…").clicked() {
                    header_action = Some(HeaderAction::DateFormat(c));
                    ui.close();
                }
            };
            let rows_mode = t.grid.rows_active && !t.grid.rows.set.is_empty();
            let mut cell_menu = |ui: &mut Ui, row: u64, dc: usize| {
                if let Some(crate::groups::Line::Header(n)) =
                    group_lines.as_deref().and_then(|l| l.at(row))
                {
                    if let Some(a) = crate::groups::row_menu(ui, n) {
                        group_action.set(Some(a));
                    }
                    return;
                }
                if let Some((fmt, headers)) = copy_menu(ui, copy_default, &mut copy_as_headers) {
                    cell_action = Some(CellAction::Copy(fmt, headers));
                }
                if rows_mode && ui.button("Tag selected rows").clicked() {
                    cell_action = Some(CellAction::TagSelected);
                    ui.close();
                }
                if ui.button("Export selection…").clicked() {
                    cell_action = Some(CellAction::ExportSelection);
                    ui.close();
                }
                ui.separator();
                if ui.button("Copy row as JSON   Ctrl+Shift+C").clicked() {
                    cell_action = Some(CellAction::CopyRow(row, false));
                    ui.close();
                }
                if ui
                    .button("Copy row (tab-separated)")
                    .on_hover_text("one line, for pasting into a spreadsheet")
                    .clicked()
                {
                    cell_action = Some(CellAction::CopyRow(row, true));
                    ui.close();
                }
                if ui.button("Tag / untag").clicked() {
                    cell_action = Some(CellAction::Tag(row));
                    ui.close();
                }
                if ui.button("Tag note…").clicked() {
                    cell_action = Some(CellAction::Note(row));
                    ui.close();
                }
                if let Some(c) = file_col(dc) {
                    if ui
                        .button(format!("Filter {} = this value", col_names[c]))
                        .clicked()
                    {
                        cell_action = Some(CellAction::FilterEq(row, c, false));
                        ui.close();
                    }
                    if ui
                        .button(format!("Filter {} ≠ this value", col_names[c]))
                        .clicked()
                    {
                        cell_action = Some(CellAction::FilterEq(row, c, true));
                        ui.close();
                    }
                }
                if let Some(c) = file_col(dc)
                    && ui
                        .button("Color rows like this…")
                        .on_hover_text("new coloring rule: this column equals this value")
                        .clicked()
                {
                    cell_action = Some(CellAction::ColorLike(row, c));
                    ui.close();
                }
                if has_forhunt {
                    ui.separator();
                    if ui.button("Copy `forhunt show` command").clicked() {
                        cell_action = Some(CellAction::ForhuntShow(row));
                        ui.close();
                    }
                }
            };
            let tz = &self.tz;
            // The grid state lives in the tab, which the source borrows.
            let mut gs = std::mem::take(&mut t.grid);
            let mut src = t.source(tz, tagged, self.settings.sigma.tint_level);
            let r = grid::show(
                ui,
                egui::Id::unique(("grid", self.active)),
                &mut gs,
                &mut src,
                &self.style,
                &highlight,
                Callbacks {
                    filter_cell: &mut filter_cell,
                    header_menu: &mut header_menu,
                    cell_menu: &mut cell_menu,
                },
            );
            t.grid = gs;
            r
        };
        t.store_widths();
        for (c, q) in quick_edits {
            t.filters[c].quick = q;
            t.requery();
        }
        for (i, q) in sigma_edits {
            t.sigma.set_col_text(i, q);
            t.requery();
        }
        if let Some((dc, _)) = resp.header_clicked
            && dc == crate::tab::DC_NUM
            && ready
        {
            // The # column: file order, reversed, off (#23), alone.
            t.sort = match t.sort.first() {
                Some(k) if k.is_row() && k.desc => Vec::new(),
                Some(k) if k.is_row() => vec![SortKey::row(true)],
                _ => vec![SortKey::row(false)],
            };
            t.requery();
        }
        // The Sigma level column: most severe first, the reverse, off
        // (#44), alone like the # column.
        if let Some((dc, _)) = resp.header_clicked
            && t.sigma_col(dc) == Some(crate::sigma::COL_LEVEL)
            && ready
        {
            t.sigma_sort = match t.sigma_sort {
                None => Some(true),
                Some(true) => Some(false),
                Some(false) => None,
            };
            t.sort.clear();
            t.requery();
        }
        if let Some((dc, shift)) = resp.header_clicked
            && let Some(c) = t.file_col(dc)
            && ready
        {
            // A row-number sort does not combine with columns.
            t.sort.retain(|k| !k.is_row());
            match t.sort.iter().position(|k| k.col == c) {
                Some(i) if shift => t.sort[i].desc = !t.sort[i].desc,
                Some(i) if t.sort.len() == 1 => {
                    if t.sort[i].desc {
                        t.sort.clear();
                    } else {
                        t.sort[i].desc = true;
                    }
                }
                _ if shift => t.sort.push(SortKey {
                    col: c,
                    desc: false,
                }),
                _ => {
                    t.sort = vec![SortKey {
                        col: c,
                        desc: false,
                    }]
                }
            }
            t.requery();
        }
        if let Some((dc, slot, frozen)) = resp.header_moved {
            let grid = &mut t.grid;
            crate::colorder::move_column(&mut t.order, &mut grid.frozen, dc, slot, frozen);
        }
        if let Some((line, open)) = resp.group_toggle {
            t.toggle_group(line, open);
        }
        if let Some(a) = group_action.take() {
            crate::groups::apply(t, a);
        }
        if resp.open_detail && !self.settings.detail_pane {
            // The … of a cut cell: its row in the detail pane (#36).
            self.settings.detail_pane = true;
            self.settings.save();
        }
        if let Some(dc) = resp.autosize
            && let Some(c) = t.file_col(dc)
        {
            crate::autosize::run(ui, t, &self.style, &[c]);
        }
        if let Some((row, dc)) = resp.clicked_cell
            && dc == DC_TAG
            && let Some(r) = t.row_at(row)
        {
            t.toggle_tag(r);
        }
        if let Some(a) = header_action {
            match a {
                HeaderAction::Sort(c, desc) => {
                    t.sort = vec![SortKey { col: c, desc }];
                    t.requery();
                }
                HeaderAction::Hide(c) => {
                    crate::colorder::hide(&mut t.order, &mut t.hidden_after, c)
                }
                HeaderAction::AutoSize(c) => crate::autosize::run(ui, t, &self.style, &[c]),
                HeaderAction::AutoSizeAll => {
                    let all = t.order.clone();
                    crate::autosize::run(ui, t, &self.style, &all)
                }
                HeaderAction::Freeze(n) => t.grid.frozen = n,
                HeaderAction::CopyColumn(c) => t.start_copy_column(c),
                HeaderAction::DateFormat(c) => open_datefmt = Some(c),
                HeaderAction::Dupes(c, m, s) => {
                    t.dupes.set(c, m, s);
                    t.repaint_cells();
                }
            }
        }
        self.copy_as_headers = copy_as_headers;
        if let Some(a) = cell_action {
            match a {
                CellAction::Copy(fmt, headers) => {
                    let look = Self::look(&self.settings, ui.ctx());
                    let (def, delim) = (self.settings.copy_format, self.settings.copy_csv_delim);
                    if let Some(clip) = crate::copyfmt::copy(t, fmt, def, delim, headers, &look) {
                        Self::put_clip(&mut self.html_clip, ui.ctx(), clip);
                    }
                }
                CellAction::TagSelected => {
                    let rows = t.grid.rows.set.ranges().to_vec();
                    t.tag_positions(&rows);
                }
                CellAction::ExportSelection => {
                    self.export_dlg = Some(ExportDlg {
                        tagged: false,
                        selection: true,
                        jsonl: false,
                    });
                }
                CellAction::CopyRow(row, tsv) => {
                    t.grid.selected = Some(row);
                    copy_selected_row(ui.ctx(), t, tsv);
                }
                CellAction::Tag(row) => {
                    if let Some(r) = t.row_at(row) {
                        t.toggle_tag(r);
                    }
                }
                CellAction::Note(row) => {
                    if let Some(r) = t.row_at(row) {
                        t.tags.entry(r).or_default();
                        self.note_edit = Some((r, t.tags.get(&r).cloned().unwrap_or_default()));
                    }
                }
                CellAction::FilterEq(row, c, neg) => {
                    if let Some(r) = t.row_at(row)
                        && let Ok(f) = t.table.row_fields(r as u64)
                    {
                        // Exactly this value (not its case variants).
                        let v = f.get(c).cloned().unwrap_or_default();
                        t.filters[c].filter_value(v, neg);
                        t.requery();
                    }
                }
                CellAction::ColorLike(row, c) => {
                    if let Some(r) = t.row_at(row)
                        && let Ok(f) = t.table.row_fields(r as u64)
                    {
                        let p = fhv_engine::filter::Pred {
                            target: fhv_engine::filter::Target::Column(c),
                            op: Op::Equals(f.get(c).cloned().unwrap_or_default()),
                            case_sensitive: true,
                        };
                        let when = fhv_engine::query::print_pred(&p, &t.table.columns, false)
                            .unwrap_or_default();
                        self.rules_dlg = Some(crate::rules::Editor::with_draft(when));
                    }
                }
                CellAction::ForhuntShow(row) => {
                    if let Some(r) = t.row_at(row) {
                        match forhunt_show_command(t, r, &evidence) {
                            Some(Ok(cmd)) => {
                                ui.ctx().copy_text(cmd);
                                t.status = Some("copied forhunt command".into());
                            }
                            Some(Err(e)) => t.status = Some(e),
                            None => {}
                        }
                    }
                }
            }
        }
        if let Some(c) = open_editor.get() {
            self.open_filter_editor(c);
        }
        if let Some(c) = open_datefmt {
            self.open_date_format(c);
        }
    }

    pub(crate) fn open_date_format(&mut self, c: usize) {
        let Some(t) = self.tabs.get(self.active) else {
            return;
        };
        if c < t.table.columns.len() {
            self.datefmt = Some(crate::datefmt::DateFmtDlg::new(t, c));
        }
    }

    fn date_format_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.datefmt else { return };
        // Bound to one file, like the filter editor.
        let Some(t) = self.tabs.get_mut(self.active).filter(|t| t.path == d.path) else {
            self.datefmt = None;
            return;
        };
        if !crate::datefmt::show(d, t, ctx) {
            self.datefmt = None;
        }
    }

    pub(crate) fn open_filter_editor(&mut self, c: usize) {
        let Some(t) = self.tab() else { return };
        let path = t.path.clone();
        self.filter_edit = Some(FilterEdit {
            path,
            col: c,
            op: "contains".into(),
            a: String::new(),
            b: String::new(),
            list: String::new(),
            value_search: String::new(),
            values: None,
            checked: Vec::new(),
            shown: Vec::new(),
            shown_for: None,
            at: None,
        });
    }

    fn filter_editor(&mut self, ctx: &egui::Context) {
        let Some(fe) = &mut self.filter_edit else {
            return;
        };
        // The editor belongs to one file: close it when that tab is no
        // longer the active one (closed, switched, another file opened).
        let Some(t) = self.tabs.get_mut(self.active).filter(|t| t.path == fe.path) else {
            self.filter_edit = None;
            return;
        };
        let c = fe.col;
        if c >= t.table.columns.len() {
            self.filter_edit = None;
            return;
        }
        // Value list: built once the column index exists (it may not when
        // the editor is opened during indexing), counts within the view.
        if fe.values.is_none()
            && t.ready()
            && let Some(ci) = t.table.column_index()
        {
            if let Some(v) = value_counts(&ci, c, Some(&t.view.rows)) {
                let f = &t.filters[c];
                fe.checked = v.iter().map(|(val, _)| f.keeps_value(val)).collect();
                fe.values = Some(v);
            } else {
                fe.values = Some(Vec::new());
            }
        }
        if fe.at.is_none() {
            fe.at = ctx.pointer_latest_pos().or(Some(egui::pos2(200.0, 150.0)));
        }
        let tz_note = (!self.tz.is_utc()).then(|| self.tz.name.clone());
        let mut open = true;
        let mut changed = false;
        egui::Window::new(format!("Filter: {}", t.table.columns[c]))
            .id(egui::Id::unique(("filter-edit", c)))
            .default_pos(fe.at.unwrap_or_default())
            .open(&mut open)
            .default_width(400.0)
            .show(ctx, |ui| {
                let f = &mut t.filters[c];
                if let Some(op) = &f.values {
                    let mut del = false;
                    ui.horizontal(|ui| {
                        ui.label(format!("values {}", op_text(op)));
                        del = ui.small_button("×").clicked();
                    });
                    if del {
                        f.values = None;
                        fe.values = None;
                        changed = true;
                    }
                }
                if !f.conds.is_empty() {
                    let mut del = None;
                    for (i, op) in f.conds.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(op_text(op));
                            if ui.small_button("×").clicked() {
                                del = Some(i);
                            }
                        });
                    }
                    if let Some(i) = del {
                        f.conds.remove(i);
                        changed = true;
                    }
                    ui.horizontal(|ui| {
                        changed |= ui.radio_value(&mut f.any, false, "match all").changed();
                        changed |= ui.radio_value(&mut f.any, true, "match any").changed();
                    });
                    ui.separator();
                }
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("op")
                        .selected_text(fe.op.clone())
                        .show_ui(ui, |ui| {
                            for o in OPS {
                                ui.selectable_value(&mut fe.op, o.to_string(), *o);
                            }
                        });
                    let list_op = matches!(fe.op.as_str(), "in list" | "not in list");
                    if !list_op && !matches!(fe.op.as_str(), "is blank" | "is not blank") {
                        ui.add(egui::TextEdit::singleline(&mut fe.a).desired_width(150.0));
                    }
                    if fe.op == "between" {
                        ui.label("and");
                        ui.add(egui::TextEdit::singleline(&mut fe.b).desired_width(150.0));
                    }
                    if ui.button("Add").clicked() {
                        let op = if list_op {
                            let vals: Vec<String> = fe
                                .list
                                .lines()
                                .map(|l| l.trim().to_string())
                                .filter(|l| !l.is_empty())
                                .collect();
                            if fe.op == "in list" { Op::In(vals) } else { Op::NotIn(vals) }
                        } else {
                            make_op(&fe.op, &fe.a, &fe.b)
                        };
                        f.conds.push(op);
                        fe.a.clear();
                        fe.b.clear();
                        fe.list.clear();
                        changed = true;
                    }
                });
                if matches!(fe.op.as_str(), "in list" | "not in list") {
                    ui.label(RichText::new("One value per line (paste a list):").small());
                    ui.add(egui::TextEdit::multiline(&mut fe.list).desired_rows(4).desired_width(f32::INFINITY));
                }
                changed |= ui.checkbox(&mut f.case_sensitive, "case sensitive").changed();
                let mut hint = String::from(
                    "Dates: 2024-03-11 10:00:00, ISO 8601 or the column's own format; <= and between include the whole day / minute / second written. Numbers compare numerically.",
                );
                if let Some(z) = &tz_note {
                    hint.push_str(&format!(
                        " Times without an offset (>, <, between) are read in {z}, like the times shown. Text operators (contains, equals, regex, lists) match the UTC values in the file."
                    ));
                }
                ui.label(RichText::new(hint).weak().small());
                match &fe.values {
                    Some(values) if !values.is_empty() => {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(format!("Values ({}, counts in view)", values.len()));
                            ui.add(
                                egui::TextEdit::singleline(&mut fe.value_search)
                                    .hint_text("search values")
                                    .desired_width(140.0),
                            );
                        });
                        if fe.shown_for.as_deref() != Some(fe.value_search.as_str()) {
                            let needle = fe.value_search.to_lowercase();
                            fe.shown = (0..values.len())
                                .filter(|&i| needle.is_empty() || values[i].0.to_lowercase().contains(&needle))
                                .collect();
                            fe.shown_for = Some(fe.value_search.clone());
                        }
                        ui.horizontal(|ui| {
                            if ui.small_button("all").clicked() {
                                for &i in &fe.shown {
                                    fe.checked[i] = true;
                                }
                            }
                            if ui.small_button("none").clicked() {
                                for &i in &fe.shown {
                                    fe.checked[i] = false;
                                }
                            }
                        });
                        // Only the visible part of the list is laid out.
                        let row_h = ui.spacing().interact_size.y;
                        egui::ScrollArea::vertical().max_height(260.0).show_rows(ui, row_h, fe.shown.len(), |ui, range| {
                            for &i in &fe.shown[range] {
                                let (v, n) = &values[i];
                                let label = if v.is_empty() {
                                    "(blank)".to_string()
                                } else {
                                    grid::display_text(v).into_owned()
                                };
                                ui.checkbox(&mut fe.checked[i], format!("{label}   ({})", fmt_n(*n)));
                            }
                        });
                        if ui.button("Apply value selection").clicked() {
                            // Exact values: the shorter list selects the same rows.
                            f.set_values(values.iter().zip(&fe.checked).map(|(v, c)| (v.0.as_str(), *c)));
                            changed = true;
                        }
                    }
                    Some(_) => {
                        ui.label(RichText::new("No value list: too many distinct values.").weak().small());
                    }
                    None => {
                        ui.label(RichText::new("Value list available once indexing finishes.").weak().small());
                    }
                }
            });
        if changed {
            t.requery();
        }
        if !open {
            self.filter_edit = None;
        }
    }

    fn columns_window(&mut self, ctx: &egui::Context) {
        if !self.columns_dlg {
            return;
        }
        let Some(t) = self.tabs.get_mut(self.active) else {
            self.columns_dlg = false;
            return;
        };
        let mut open = true;
        egui::Window::new("Columns")
            .open(&mut open)
            .default_height(500.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Checked columns are shown; drag ↕ to reorder.").weak());
                ui.horizontal(|ui| {
                    if ui.button("Show all").clicked() {
                        for c in 0..t.table.columns.len() {
                            crate::colorder::show(&mut t.order, &mut t.hidden_after, c);
                        }
                    }
                    if ui.button("Reset order").clicked() {
                        t.order = (0..t.table.columns.len()).collect();
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // Visible columns in order (draggable), then hidden ones.
                    let mut moved: Option<(usize, usize)> = None;
                    let mut hide: Option<usize> = None;
                    for (i, &c) in t.order.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let h = ui.add(egui::Label::new("↕").sense(egui::Sense::drag()));
                            if h.dragged()
                                && let Some(p) = ui.ctx().pointer_interact_pos()
                            {
                                let dy = p.y - h.rect.center().y;
                                let steps = (dy / h.rect.height().max(1.0)).round() as i64;
                                if steps != 0 {
                                    let to = (i as i64 + steps).clamp(0, t.order.len() as i64 - 1)
                                        as usize;
                                    moved = Some((i, to));
                                }
                            }
                            let mut on = true;
                            if ui.checkbox(&mut on, &t.table.columns[c]).changed() && !on {
                                hide = Some(c);
                            }
                            if ui.small_button("↑").clicked() && i > 0 {
                                moved = Some((i, i - 1));
                            }
                            if ui.small_button("↓").clicked() {
                                moved = Some((i, (i + 1).min(t.order.len() - 1)));
                            }
                        });
                    }
                    if let Some((a, b)) = moved {
                        let c = t.order.remove(a);
                        t.order.insert(b, c);
                    }
                    if let Some(c) = hide {
                        crate::colorder::hide(&mut t.order, &mut t.hidden_after, c);
                    }
                    ui.separator();
                    for c in 0..t.table.columns.len() {
                        if t.group_hidden.contains_key(&c) {
                            ui.add_enabled(
                                false,
                                egui::Checkbox::new(
                                    &mut false,
                                    format!("{} (shown as a group level)", t.table.columns[c]),
                                ),
                            );
                        } else if !t.order.contains(&c) {
                            let mut on = false;
                            if ui.checkbox(&mut on, &t.table.columns[c]).changed() && on {
                                crate::colorder::show(&mut t.order, &mut t.hidden_after, c);
                            }
                        }
                    }
                });
            });
        self.columns_dlg = open;
    }

    fn export_window(&mut self, ctx: &egui::Context) {
        let Some(dlg) = &mut self.export_dlg else {
            return;
        };
        let mut open = true;
        let mut go = false;
        egui::Window::new("Export rows")
            .open(&mut open)
            .show(ctx, |ui| {
                let mut which = (dlg.tagged, dlg.selection);
                ui.radio_value(
                    &mut which,
                    (false, false),
                    "Rows in the current view (filter + sort)",
                );
                ui.radio_value(&mut which, (true, false), "Tagged rows only");
                ui.radio_value(&mut which, (false, true), "Selection")
                    .on_hover_text("the selected rows, or the rows and columns of the selected cells");
                (dlg.tagged, dlg.selection) = which;
                ui.horizontal(|ui| {
                    ui.radio_value(&mut dlg.jsonl, false, "CSV");
                    ui.radio_value(&mut dlg.jsonl, true, "JSONL");
                });
                ui.label(
                    RichText::new(
                    "Visible columns, in display order. UTF-8, LF line ends; bytes that are not valid UTF-8 become U+FFFD.",
                )
                .weak(),
                );
                go = ui.button("Export…").clicked();
            });
        if go {
            let (tagged, selection, jsonl) = (dlg.tagged, dlg.selection, dlg.jsonl);
            self.export_dlg = None;
            let Some(t) = self.tabs.get_mut(self.active) else {
                return;
            };
            let ext = if jsonl { "jsonl" } else { "csv" };
            let stem = t
                .path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(p) = rfd::FileDialog::new()
                .set_file_name(format!("{stem}-export.{ext}"))
                .add_filter(ext, &[ext])
                .save_file()
            {
                if let Some(e) = refuse_target(&self.tabs, &p) {
                    self.error = Some(e);
                    return;
                }
                let Some(t) = self.tabs.get_mut(self.active) else {
                    return;
                };
                let fmt = if jsonl { Format::Jsonl } else { Format::Csv };
                if selection {
                    match crate::copyfmt::selection_rows(t) {
                        Some((rows, cols)) if !cols.is_empty() => {
                            t.start_export_positions(p, rows, cols, fmt)
                        }
                        _ => t.status = Some("not exported: nothing selected".into()),
                    }
                } else {
                    let cols = t.order.clone();
                    t.start_export(p, tagged, cols, fmt);
                }
            }
        } else if !open {
            self.export_dlg = None;
        }
    }

    fn small_dialogs(&mut self, ctx: &egui::Context) {
        if let Some((path, header, delim)) = &mut self.reopen_dlg {
            let mut open = true;
            let mut go = false;
            egui::Window::new("Reopen with options")
                .open(&mut open)
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.label(path.display().to_string());
                    ui.checkbox(header, "First row is a header");
                    ui.horizontal(|ui| {
                        ui.label("Delimiter");
                        for d in [",", ";", "tab", "|"] {
                            ui.selectable_value(delim, d.to_string(), d);
                        }
                        ui.add(egui::TextEdit::singleline(delim).desired_width(30.0));
                    });
                    go = ui.button("Reopen").clicked();
                });
            if go {
                let d = match delim.as_str() {
                    "tab" | "\\t" => Some(b'\t'),
                    s if s.len() == 1 => s.bytes().next(),
                    _ => None,
                };
                let (path, header) = (path.clone(), *header);
                match d {
                    Some(d) => {
                        self.reopen_dlg = None;
                        if let Some(i) = self.tabs.iter().position(|t| t.path == path) {
                            self.reopen_with(i, header, d);
                        }
                    }
                    None => self.error = Some("delimiter: one character, or tab".into()),
                }
            } else if !open {
                self.reopen_dlg = None;
            }
        }
        let goto_hint = match self.tabs.get(self.active) {
            Some(t) => match t.num_col() {
                Some(c) => format!("row number ({} column)", t.table.columns[c]),
                None if t.show_hash() => "row number (# column)".to_string(),
                None => "row number (file row)".to_string(),
            },
            None => String::new(),
        };
        if let Some(text) = &mut self.goto {
            let mut done = false;
            let mut open = true;
            egui::Window::new("Go to row")
                .open(&mut open)
                .collapsible(false)
                .show(ctx, |ui| {
                    let r = ui.add(egui::TextEdit::singleline(text).hint_text(goto_hint));
                    r.request_focus();
                    if ui.input(|i| i.key_pressed(Key::Enter)) {
                        done = true;
                    }
                });
            if done {
                if let (Ok(n), Some(t)) = (
                    text.trim().replace(['_', ','], "").parse::<u64>(),
                    self.tabs.get_mut(self.active),
                ) {
                    match t
                        .row_of_number(n)
                        .and_then(|r| t.view.position_of(r))
                        .map(|p| t.reveal_pos(p))
                    {
                        Some(p) => {
                            t.grid.selected = Some(p);
                            grid::scroll_to(&mut t.grid, p);
                            t.status = None;
                        }
                        None => t.status = Some(format!("row {n} is not in the current view")),
                    }
                }
                self.goto = None;
            } else if !open {
                self.goto = None;
            }
        }
        if let Some((row, text)) = &mut self.note_edit {
            let mut open = true;
            let mut save = false;
            egui::Window::new(format!("Note for row {}", *row as u64 + 1))
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.add(egui::TextEdit::multiline(text).desired_rows(3));
                    save = ui.button("Save").clicked();
                });
            if save {
                if let Some(t) = self.tabs.get_mut(self.active) {
                    t.tags.insert(*row, text.clone());
                }
                self.note_edit = None;
            } else if !open {
                self.note_edit = None;
            }
        }
        if let Some(text) = &mut self.evidence_dlg {
            let mut open = true;
            let mut save = false;
            egui::Window::new("forhunt evidence path")
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.label("Used in copied `forhunt show <id> -p <evidence>` commands.");
                    ui.add(egui::TextEdit::singleline(text).desired_width(360.0));
                    save = ui.button("Save").clicked();
                });
            if save {
                self.settings.evidence = text.clone();
                self.settings.save();
                self.evidence_dlg = None;
            } else if !open {
                self.evidence_dlg = None;
            }
        }
        if self.help {
            egui::Window::new("Keyboard shortcuts")
                .open(&mut self.help)
                .show(ctx, |ui| {
                    egui::Grid::new("keys").striped(true).show(ui, |ui| {
                        for (k, v) in [
                            ("Ctrl+O", "open files"),
                            ("Ctrl+W", "close tab"),
                            ("Ctrl+F", "global search"),
                            ("Ctrl+L", "query bar"),
                            ("Ctrl+D", "show / hide the detail pane"),
                            ("F3 / Shift+F3", "next / previous match"),
                            ("Ctrl+G", "go to row"),
                            ("Arrows, PgUp/PgDn", "move selection"),
                            ("Ctrl+Home / Ctrl+End", "first / last row"),
                            ("Click / drag", "select a cell / a range of cells"),
                            ("Shift+click, Shift+arrows", "extend the range"),
                            ("Ctrl+click / Ctrl+drag", "add or remove cells and ranges"),
                            ("Ctrl+A", "select all cells"),
                            (
                                "Row gutter (left edge)",
                                "select rows: click, Shift, Ctrl, drag",
                            ),
                            (
                                "Ctrl+C",
                                "copy the selection with its column names (default format: Markdown; one cell: its value; Edit or right-click: Copy as)",
                            ),
                            ("Ctrl+Alt+C", "copy the selected values only, no column names"),
                            (
                                "Ctrl+Shift+C",
                                "copy row as JSON (right-click: tab-separated)",
                            ),
                            ("Click header", "sort (again: descending, then off)"),
                            ("Shift+click header", "add a sort column"),
                            ("Right click", "header and cell menus"),
                            ("Esc", "cancel the running operation"),
                            ("Ctrl+= / Ctrl+-", "larger / smaller grid font"),
                            ("Ctrl+0", "default grid font size"),
                            ("Ctrl+wheel", "grid font size"),
                        ] {
                            ui.label(RichText::new(k).monospace());
                            ui.label(v);
                            ui.end_row();
                        }
                    });
                });
        }
        if let Some(e) = self.error.clone() {
            let mut open = true;
            egui::Window::new("Error").open(&mut open).show(ctx, |ui| {
                ui.label(e);
            });
            if !open {
                self.error = None;
            }
        }
    }

    fn save_session(&mut self) {
        let Some(t) = self.tab_ref() else { return };
        let mut s = session::capture(t);
        s.rule_set = self
            .settings
            .rule_set
            .clone()
            .filter(|n| self.settings.rule_sets.contains_key(n));
        let stem = t
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Some(p) = rfd::FileDialog::new()
            .set_file_name(format!("{stem}.fhv-session.json"))
            .add_filter("session", &["json"])
            .save_file()
        {
            if let Some(e) = refuse_target(&self.tabs, &p) {
                self.error = Some(e);
                return;
            }
            let r = serde_json::to_vec_pretty(&s)
                .map_err(|e| e.to_string())
                .and_then(|b| crate::settings::write_atomic(&p, &b).map_err(|e| e.to_string()));
            if let Err(e) = r {
                self.error = Some(format!("{}: {e}", p.display()));
            }
        }
    }

    fn load_session(&mut self) {
        let Some(p) = rfd::FileDialog::new()
            .add_filter("session", &["json"])
            .pick_file()
        else {
            return;
        };
        let s: session::Session = match std::fs::read(&p)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(format!("{}: {e}", p.display()));
                return;
            }
        };
        self.apply_session(&s);
    }

    /// Opens the session's file and applies the session to it.
    pub(crate) fn apply_session(&mut self, s: &session::Session) {
        self.open(&s.file);
        if let Some(t) = self.tabs.iter_mut().find(|t| t.path == s.file) {
            let warn = session::apply(t, s);
            if let Some(r) = &s.rules {
                self.settings.coloring_rules = r.clone();
                self.rules = std::sync::Arc::new(r.clone());
                t.set_rules(self.rules.clone());
                // The set the session used becomes the active one; a set
                // missing here is added from the session's rules.
                self.settings.rule_set = s.rule_set.clone();
                if let Some(n) = &s.rule_set {
                    self.settings
                        .rule_sets
                        .entry(n.clone())
                        .or_insert_with(|| r.clone());
                }
                self.settings.save();
            }
            if !warn.is_empty() {
                self.error = Some(warn.join("\n"));
            }
        }
    }

    fn export_forhunt_ids(&mut self) {
        let Some(t) = self.tab_ref() else { return };
        let Some(c) = forhunt_col(t) else { return };
        if t.tags.is_empty() {
            self.error = Some("no tagged rows".into());
            return;
        }
        let mut out = String::new();
        for (&r, note) in &t.tags {
            if let Ok(f) = t.table.row_fields(r as u64) {
                let id = f.get(c).cloned().unwrap_or_default();
                if note.is_empty() {
                    out.push_str(&format!("{id}\n"));
                } else {
                    out.push_str(&format!("{id}\t{}\n", note.replace(['\n', '\t'], " ")));
                }
            }
        }
        if let Some(p) = rfd::FileDialog::new()
            .set_file_name("forhunt-tagged-ids.txt")
            .save_file()
        {
            if let Some(e) = refuse_target(&self.tabs, &p) {
                self.error = Some(e);
            } else if let Err(e) = crate::settings::write_atomic(&p, out.as_bytes()) {
                self.error = Some(format!("{}: {e}", p.display()));
            }
        }
    }
}

enum HeaderAction {
    Sort(usize, bool),
    DateFormat(usize),
    Hide(usize),
    Freeze(usize),
    CopyColumn(usize),
    AutoSize(usize),
    AutoSizeAll,
    Dupes(usize, crate::dupes::Mode, crate::dupes::Scope),
}

/// Copy entries of the Edit and cell menus (#28): values only, with
/// headers, or in another format. Returns (format, headers).
fn copy_menu(
    ui: &mut Ui,
    default: crate::copyfmt::Format,
    as_headers: &mut bool,
) -> Option<(Option<crate::copyfmt::Format>, bool)> {
    let mut pick = None;
    let key = |m| ui.ctx().format_shortcut(&KeyboardShortcut::new(m, Key::C));
    let (k, kh) = (
        key(Modifiers::COMMAND),
        key(Modifiers::COMMAND | Modifiers::ALT),
    );
    if ui
        .add(egui::Button::new("Copy with headers").shortcut_text(k))
        .on_hover_text(format!(
            "the column names, then the selected cells, as {}",
            default.label()
        ))
        .clicked()
    {
        pick = Some((None, true));
        ui.close();
    }
    if ui
        .add(egui::Button::new("Copy values").shortcut_text(kh))
        .on_hover_text("the selected cells without the column names")
        .clicked()
    {
        pick = Some((None, false));
        ui.close();
    }
    ui.menu_button("Copy as", |ui| {
        ui.checkbox(as_headers, "with headers");
        ui.separator();
        for f in crate::copyfmt::Format::ALL {
            let label = if f == default {
                format!("{}  (default)", f.label())
            } else {
                f.label().to_string()
            };
            if ui.radio(f == default, label).clicked() {
                pick = Some((Some(f), *as_headers));
                ui.close();
            }
        }
    });
    pick
}

enum CellAction {
    /// The selection: format (None: the default), with headers.
    Copy(Option<crate::copyfmt::Format>, bool),
    TagSelected,
    ExportSelection,
    /// Row, as tab-separated text (else indented JSON).
    CopyRow(u64, bool),
    Tag(u64),
    Note(u64),
    FilterEq(u64, usize, bool),
    ForhuntShow(u64),
    ColorLike(u64, usize),
}

/// `forhunt show <id> -p <evidence>` for data row `r`: the evidence this
/// tab was parsed from (a forhunt tab), else the path set in the forhunt
/// menu (the last evidence parsed), else a placeholder. None without a
/// ForhuntId column.
fn forhunt_show_command(t: &Tab, r: u32, evidence: &str) -> Option<Result<String, String>> {
    let c = forhunt_col(t)?;
    let f = t.table.row_fields(r as u64).ok()?;
    let id = f.get(c).cloned().unwrap_or_default();
    // The id comes from the file: only a well-formed forhunt id goes into a
    // shell command.
    if !valid_forhunt_id(&id) {
        return Some(Err(format!(
            "not a forhunt id: {:?}",
            grid::display_text(&id)
        )));
    }
    let ev = match &t.origin {
        Some((_, ev)) if !ev.is_empty() => ev.as_str(),
        _ if !evidence.is_empty() => evidence,
        _ => "<evidence>",
    };
    Some(Ok(format!("forhunt show {id} -p {}", shell_quote(ev))))
}

#[cfg(test)]
pub fn forhunt_show_command_for_test(
    t: &Tab,
    r: u32,
    evidence: &str,
) -> Option<Result<String, String>> {
    forhunt_show_command(t, r, evidence)
}

/// Column `c` is a time column shown in a zone other than UTC: text
/// matching on it sees the file's UTC values (D-038).
/// Also true for a column shown as parsed times (epoch numbers, assumed
/// zone or year, D-051): text matching sees the file's cells.
fn utc_text_note(t: &Tab, c: usize) -> bool {
    t.table.column_index().is_some()
        && matches!(t.kind(c), fhv_engine::columns::Kind::Time(f)
            if !t.tz_display().is_utc() || f.rewrites())
}

/// Chip note of a range condition on column `c`: the cells it cannot
/// compare (not dates / numbers, or blank), which it leaves out.
fn excluded_note(t: &Tab, c: usize) -> String {
    let Some(&(blank, bad)) = t.excluded.get(&c) else {
        return String::new();
    };
    let what = match t.kind(c) {
        fhv_engine::columns::Kind::Time(_) => "not dates",
        _ => "not numbers",
    };
    match (bad, blank) {
        (0, 0) => String::new(),
        (b, 0) => format!(" [{} cells {what}: excluded]", fmt_n(b)),
        (0, k) => format!(" [{} blank cells: excluded]", fmt_n(k)),
        (b, k) => format!(" [{} cells {what}, {} blank: excluded]", fmt_n(b), fmt_n(k)),
    }
}

/// Operators that match text (not ranges or blanks).
fn is_text_op(op: &Op) -> bool {
    if let Op::Not(x) = op {
        return is_text_op(x);
    }
    !matches!(
        op,
        Op::Gt(_)
            | Op::Ge(_)
            | Op::Lt(_)
            | Op::Le(_)
            | Op::Between(..)
            | Op::IsBlank
            | Op::IsNotBlank
    )
}

const CHIP_TIP: &str = "Click to invert, x to remove";

/// Operators that exclude what their positive form matches.
fn is_negated(op: &Op) -> bool {
    matches!(
        op,
        Op::NotEquals(_) | Op::NotContains(_) | Op::NotIn(_) | Op::IsNotBlank | Op::Not(_)
    )
}

enum Chip {
    None,
    Invert,
    Remove,
}

/// A filter chip: the label inverts it when clicked, the x removes it. An
/// inverted chip has its own tint.
fn chip(ui: &mut Ui, text: String, note: &str, negated: bool, tip: &str) -> Chip {
    let th = crate::theme::current(ui.ctx());
    let colors = if negated { th.chip_negated } else { th.chip };
    let mut rt = chip_text(text, note, th.warning.0);
    let b = |label: RichText| egui::Button::new(label.color(colors.fg.0)).fill(colors.bg.0);
    if negated {
        rt = rt.italics();
    }
    let mut out = Chip::None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.x = 1.0;
        if ui.add(b(rt)).on_hover_text(tip).clicked() {
            out = Chip::Invert;
        }
        if ui.add(b(RichText::new("×"))).on_hover_text(tip).clicked() {
            out = Chip::Remove;
        }
    });
    out
}

/// Chip label, in the warning colour when it carries a note.
fn chip_text(text: String, note: &str, warn: egui::Color32) -> RichText {
    if note.is_empty() {
        RichText::new(text)
    } else {
        RichText::new(text).color(warn)
    }
}

fn forhunt_col(t: &Tab) -> Option<usize> {
    t.table
        .columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case("ForhuntId"))
}

/// Single-quotes a value for POSIX shells and PowerShell (a single quote
/// inside is closed, escaped and reopened: POSIX style).
fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-:\\".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// `<8 hex>:<digits>`, as forhunt writes ids.
fn valid_forhunt_id(id: &str) -> bool {
    match id.split_once(':') {
        Some((k, r)) => {
            k.len() == 8
                && k.bytes().all(|b| b.is_ascii_hexdigit())
                && !r.is_empty()
                && r.len() <= 20
                && r.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// Refuses writing to a file that is open as an input (also through a
/// symlink, a relative path or a hard link), and for a tab parsed by
/// forhunt, to the evidence it was parsed from or anywhere inside an
/// evidence folder: evidence is never modified or added to.
pub fn refuse_target(tabs: &[Tab], target: &Path) -> Option<String> {
    let canon = |p: &Path| std::fs::canonicalize(p).ok();
    let t = canon(target);
    // The target may not exist yet: resolved as far as it does.
    let future = resolve_future(target);
    for tab in tabs {
        let same = match (&t, canon(&tab.path)) {
            (Some(a), Some(b)) => *a == b || same_inode(a, &b),
            _ => target == tab.path,
        };
        if same {
            return Some(format!(
                "refusing to write to {}: it is an open input file",
                target.display()
            ));
        }
        for input in &tab.inputs {
            let Some(real) = canon(input) else { continue };
            let inside = if real.is_dir() {
                future.starts_with(&real)
            } else {
                future == real || t.as_ref().is_some_and(|a| same_inode(a, &real))
            };
            if inside {
                return Some(format!(
                    "refusing to write to {}: it is inside the evidence ({}); choose a place outside it",
                    target.display(),
                    input.display()
                ));
            }
        }
    }
    None
}

/// `p` as an absolute path with links followed as far as the path exists;
/// what does not exist yet is appended as is.
fn resolve_future(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => {
                out.push(c);
                if let Ok(real) = out.canonicalize() {
                    out = real;
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn same_inode(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_inode(_: &Path, _: &Path) -> bool {
    false
}

fn row_tsv(t: &Tab, fields: &[String]) -> String {
    t.order
        .iter()
        .map(|&c| {
            fields
                .get(c)
                .map_or("", String::as_str)
                .replace(['\t', '\n', '\r'], " ")
        })
        .collect::<Vec<_>>()
        .join("\t")
}

fn copy_selected_row(ctx: &egui::Context, t: &mut Tab, tsv: bool) {
    let Some(r) = t.grid.selected.and_then(|p| t.row_at(p)) else {
        return;
    };
    if let Ok(f) = t.table.row_fields(r as u64) {
        ctx.copy_text(if tsv { row_tsv(t, &f) } else { row_json(t, &f) });
    }
}

/// The row as an indented JSON object for pasting into notes or a ticket:
/// visible columns in display order, empty cells left out; a cell that is
/// itself a JSON object or array (`Payload`) is embedded as JSON, not as
/// an escaped string. Values are not otherwise changed.
fn row_json(t: &Tab, fields: &[String]) -> String {
    let mut s = String::from("{");
    let mut first = true;
    for &c in &t.order {
        let v = fields.get(c).map_or("", String::as_str);
        if v.trim().is_empty() {
            continue;
        }
        if !first {
            s.push(',');
        }
        first = false;
        let name = t.table.columns.get(c).map_or("", String::as_str);
        s.push_str(&serde_json::to_string(name).unwrap_or_default());
        s.push(':');
        if pretty_json(v).is_some() {
            s.push_str(v.trim());
        } else {
            s.push_str(&serde_json::to_string(v).unwrap_or_default());
        }
    }
    s.push('}');
    pretty_json(&s).unwrap_or(s)
}

/// Re-indents a JSON object/array for reading without changing it: keys
/// keep their order, duplicates stay, numbers keep their spelling (only
/// whitespace outside strings changes). None if it is not valid JSON.
fn pretty_json(v: &str) -> Option<String> {
    let s = v.trim();
    if !(s.starts_with('{') || s.starts_with('[')) || v.len() > 2_000_000 {
        return None;
    }
    serde_json::from_str::<serde::de::IgnoredAny>(s).ok()?;
    let mut out = String::with_capacity(s.len() * 2);
    let mut depth = 0usize;
    let (mut in_str, mut esc) = (false, false);
    let nl = |out: &mut String, d: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", d));
    };
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                out.push(c);
                // Empty container stays on one line.
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
                if matches!(chars.peek(), Some('}') | Some(']')) {
                    out.push(chars.next().unwrap_or(' '));
                } else {
                    depth += 1;
                    nl(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                nl(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                nl(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    Some(out)
}

pub fn fmt_n(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn fmt_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.2} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n => format!("{:.1} KiB", n as f64 / 1024.0),
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let t_frame = std::time::Instant::now();
        self.bench_step(&ctx, frame);
        if let Some((t0, n)) = &mut self.fps {
            *n += 1;
            if t0.elapsed().as_secs_f64() >= 1.0 {
                eprintln!("fps {:.1}", *n as f64 / t0.elapsed().as_secs_f64());
                (*t0, *n) = (std::time::Instant::now(), 0);
            }
        }
        // Files dropped on the window.
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.open_many(dropped);
        }
        #[cfg(target_os = "macos")]
        {
            let opened = crate::macos::take_opened();
            if !opened.is_empty() {
                self.open_many(opened);
            }
        }
        // Date formats set by the analyst: remembered per file (D-051).
        let mut formats_saved = false;
        for t in &mut self.tabs {
            if std::mem::take(&mut t.formats_changed) {
                let key = t.path.to_string_lossy().into_owned();
                let specs = t.kind_specs();
                if specs.is_empty() {
                    self.settings.date_formats.remove(&key);
                } else {
                    self.settings.date_formats.insert(key, specs);
                }
                formats_saved = true;
            }
        }
        if formats_saved {
            self.settings.save();
        }
        let tz = self.tz.name.clone();
        let mut running = self.poll_conversions();
        running |= self.sigma.poll(&self.settings.sigma);
        let mut clips = Vec::new();
        for t in &mut self.tabs {
            running |= t.poll(&tz);
            running |= crate::sigma::poll(t);
            t.set_rules(self.rules.clone());
            t.groups.new_collapsed = self.settings.group_collapsed;
            t.groups.new_sort = self.settings.group_sort;
            running |= crate::dupes::poll(t, self.settings.query_case_sensitive);
            clips.extend(t.clipboard.take());
        }
        for clip in clips {
            Self::put_clip(&mut self.html_clip, &ctx, clip);
        }
        if running {
            // Progress refresh only, throttled (D-055).
            ctx.request_repaint_after(crate::appearance::busy_repaint(&ctx));
        }
        self.appearance
            .frame(&ctx, &mut self.settings, &mut self.style);
        self.appearance.shortcuts(&ctx, &mut self.settings);
        self.shortcuts(&ctx);
        let title = match self.tab_ref() {
            Some(t) => format!("{} — forhunt-viewer", t.shown_path()),
            None => "forhunt-viewer".into(),
        };
        if title != self.title {
            self.title = title.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }

        self.auto_detect_step();
        if self.preset_query.is_some()
            && let Some(t) = self.tabs.first_mut()
            && let Some(q) = self.preset_query.take()
        {
            t.query.text = q;
            t.query.dirty = true;
            t.query.stale = false;
            t.query.focus = true;
        }
        egui::Panel::top("menu").show(ui, |ui| self.menu(ui));
        if !self.tabs.is_empty() {
            egui::Panel::top("tabs").show(ui, |ui| self.tabs_bar(ui));
            egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        }
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        let show_sigma = self.tab_ref().is_some_and(|t| t.sigma.panel);
        if show_sigma {
            egui::Panel::left("sigma")
                .resizable(true)
                .default_size(320.0)
                .min_size(220.0)
                .show(ui, |ui| {
                    if let Some(t) = self.tabs.get_mut(self.active) {
                        let (act, changed) = crate::sigma_ui::panel(ui, t, &self.sigma);
                        if changed {
                            t.requery();
                        }
                        if act == Some(crate::sigma_ui::Action::Run) {
                            self.run_sigma();
                        }
                    }
                });
        }
        if self.settings.detail_pane && !self.tabs.is_empty() {
            egui::Panel::right("detail")
                .resizable(true)
                .default_size(380.0)
                .min_size(240.0)
                .show(ui, |ui| self.detail_pane(ui));
        } else if !self.tabs.is_empty() {
            // Closed: a strip at the right edge reopens it (#33).
            egui::Panel::right("detail_closed")
                .resizable(false)
                .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(4.0))
                .exact_size(34.0)
                .show(ui, |ui| {
                    let key = if cfg!(target_os = "macos") {
                        "Cmd"
                    } else {
                        "Ctrl"
                    };
                    let b = ui
                        .add(egui::Button::new("◀").min_size(egui::vec2(24.0, 28.0)))
                        .on_hover_text(format!("show the detail pane ({key}+D)"));
                    b.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Button, true, "Show detail pane")
                    });
                    if b.clicked() {
                        self.settings.detail_pane = true;
                        self.settings.save();
                    }
                });
        }
        egui::CentralPanel::default().show(ui, |ui| self.grid(ui));
        self.filter_editor(&ctx);
        self.date_format_dialog(&ctx);
        self.columns_window(&ctx);
        self.export_window(&ctx);
        self.small_dialogs(&ctx);
        if crate::rules::window(
            &ctx,
            &mut self.rules_dlg,
            &mut self.settings,
            self.tabs.get(self.active),
            &self.tabs,
        ) {
            self.rules_changed();
        }

        if self.sigma_scroll {
            self.appearance.settings_open = true;
        }
        let lib = &mut self.sigma;
        let mut sigma_changed = false;
        let scroll = &mut self.sigma_scroll;
        self.appearance
            .settings_window(&ctx, &mut self.settings, &mut |ui, s| {
                let jump = std::mem::take(scroll);
                let r =
                    egui::CollapsingHeader::new(RichText::new("Detection rules (Sigma)").strong())
                        .default_open(true)
                        .open(jump.then_some(true))
                        .show(ui, |ui| {
                            sigma_changed |= crate::sigma_ui::settings(ui, &mut s.sigma, lib);
                        });
                if jump {
                    r.header_response.scroll_to_me(Some(egui::Align::TOP));
                }
            });
        if sigma_changed {
            self.settings.save();
        }
        if let Some((_, ui_ms, _)) = &mut self.bench
            && self
                .tabs
                .first()
                .is_some_and(|t| t.ready() && t.job.is_none())
        {
            ui_ms.push(t_frame.elapsed().as_secs_f64() * 1e3);
        }
    }
}

impl App {
    fn auto_detect_step(&mut self) {
        let Some(AutoDetect { started, settings }) = self.auto_detect else {
            return;
        };
        let Some(t) = self.tabs.first() else {
            return;
        };
        if !started {
            if t.ready() && t.job.is_none() && self.sigma.ready().is_some() {
                self.active = 0;
                self.run_sigma();
                self.auto_detect = Some(AutoDetect {
                    started: true,
                    settings,
                });
            }
            return;
        }
        if t.sigma.running() {
            return;
        }
        let t = &mut self.tabs[0];
        if let Some(res) = &t.sigma.result {
            eprintln!(
                "detection: {} rows detected, {} rows read, {:.0} ms",
                res.all.len(),
                res.read,
                res.ms
            );
            let row = (1..=5u8).rev().find_map(|l| res.level[l as usize].min());
            if let Some(p) = row.and_then(|r| t.view.position_of(r)) {
                t.grid.selected = Some(p);
                t.grid.top = (p as f64 - 5.0).max(0.0);
            }
        }
        if settings {
            self.open_rules_settings();
        }
        self.auto_detect = None;
    }

    /// 40 frames of smooth scrolling (3 rows/frame), then 10 jumps, once the
    /// first tab is ready.
    fn bench_step(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let Some((total, ui_ms, cpu_ms)) = &mut self.bench else {
            return;
        };
        let Some(t) = self.tabs.first_mut() else {
            return;
        };
        if !(t.ready() && t.job.is_none()) {
            return;
        }
        let k = ui_ms.len();
        if k > 10
            && let Some(c) = frame.info().cpu_usage
        {
            cpu_ms.push(c as f64 * 1e3);
        }
        let n = t.line_count().max(1) as f64;
        if k % 50 < 40 {
            t.grid.top += 3.0;
        } else {
            t.grid.top = (k as f64 * 7_919_993.0) % n;
        }
        ctx.request_repaint();
        if k == *total {
            let pct = |v: &mut Vec<f64>, p: f64| {
                v.sort_by(f64::total_cmp);
                v.get(((v.len().max(1) - 1) as f64 * p) as usize)
                    .copied()
                    .unwrap_or(0.0)
            };
            let mut u = ui_ms[10..].to_vec();
            println!(
                "frames={} rows={} ui_ms p50={:.3} p99={:.3} max={:.3} | cpu_usage_ms p50={:.3} p99={:.3} max={:.3}",
                u.len(),
                t.view.len(),
                pct(&mut u, 0.5),
                pct(&mut u, 0.99),
                pct(&mut u, 1.0),
                pct(cpu_ms, 0.5),
                pct(cpu_ms, 0.99),
                pct(cpu_ms, 1.0)
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

#[cfg(test)]
pub fn row_json_for_test(t: &Tab, fields: &[String]) -> String {
    row_json(t, fields)
}

#[cfg(test)]
pub fn pretty_json_for_test(v: &str) -> Option<String> {
    pretty_json(v)
}
#[cfg(test)]
pub fn valid_forhunt_id_for_test(v: &str) -> bool {
    valid_forhunt_id(v)
}
#[cfg(test)]
pub fn shell_quote_for_test(v: &str) -> String {
    shell_quote(v)
}

#[cfg(test)]
impl App {
    pub fn style_row_h(&self) -> f32 {
        self.style.row_h
    }
}

/// A delimiter as the status bar shows it.
fn delim_name(d: u8) -> String {
    match d {
        b'\t' => "tab".into(),
        c => format!("'{}'", c as char),
    }
}

/// Delimiters offered in the status bar, and how they are named there.
pub const DELIMS: [(u8, &str); 4] = [
    (b',', "comma ,"),
    (b';', "semicolon ;"),
    (b'\t', "tab"),
    (b'|', "pipe |"),
];

/// The status bar's delimiter button; returns the delimiter picked or typed.
fn delim_menu(ui: &mut Ui, cur: u8, custom: &mut String) -> Option<u8> {
    let mut out = None;
    let b = ui.menu_button(RichText::new(delim_name(cur)).weak(), |ui| {
        ui.label(RichText::new("Split columns on").weak());
        for (d, label) in DELIMS {
            if ui.selectable_label(cur == d, label).clicked() {
                out = Some(d);
                ui.close();
            }
        }
        ui.horizontal(|ui| {
            ui.label("other:");
            let r = ui.add(
                egui::TextEdit::singleline(custom)
                    .desired_width(28.0)
                    .char_limit(2),
            );
            let go = ui.button("apply").clicked()
                || (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)));
            let one = match custom.as_str() {
                "\\t" => Some(b'\t'),
                s if s.len() == 1 && s != "\"" && s != "\n" && s != "\r" => s.bytes().next(),
                _ => None,
            };
            if go && let Some(d) = one {
                out = Some(d);
                ui.close();
            }
        });
    });
    b.response
        .on_hover_text("delimiter: click to split the columns on another character");
    out.filter(|&d| d != cur)
}

/// `text` in `color`, with the global search's matches in the find-hit
/// colors (detail pane, #43).
pub(crate) fn find_job(
    text: &str,
    needle: &str,
    font: egui::FontId,
    color: egui::Color32,
    hit: crate::theme::Pair,
    wrap: f32,
) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let mut job = LayoutJob::default();
    job.wrap.max_width = wrap;
    let plain = TextFormat::simple(font.clone(), color);
    let found = TextFormat {
        background: hit.bg.0,
        ..TextFormat::simple(font, hit.fg.0)
    };
    let mut at = 0;
    if !needle.is_empty() {
        for m in grid::find_all(text, needle) {
            job.append(&text[at..m.start], 0.0, plain.clone());
            job.append(&text[m.start..m.end], 0.0, found.clone());
            at = m.end;
        }
    }
    job.append(&text[at..], 0.0, plain);
    job
}
