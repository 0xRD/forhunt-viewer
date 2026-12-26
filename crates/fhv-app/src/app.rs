//! The application window: menus, tabs, toolbar, grid, detail pane, status
//! bar and dialogs.

use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, RichText, Ui};
use fhv_engine::OnDisk;
use fhv_engine::export::Format;
use fhv_engine::filter::{Op, value_counts};
use fhv_engine::sort::SortKey;
use std::path::{Path, PathBuf};

use crate::around;
use crate::convert::{Conversion, Converted, Reader};
use crate::grid::{self, Callbacks, Style};
use crate::session;
use crate::settings::RowNumMode;
use crate::settings::{Settings, dirs};
use crate::tab::{ColFilter, DC_FIRST, DC_TAG, Tab};
use crate::tz;
use crate::widgets::{self, Dialog, Icon};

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

/// Where to report a log that is read wrong.
const ISSUES: &str = "https://github.com/0xRD/forhunt-viewer/issues/new";

/// Start page: what can be opened.
const FORMATS: [(&str, &str); 9] = [
    (
        "CSV / TSV",
        "timelines from forhunt, EvtxECmd, MFTECmd, Hayabusa, plaso…",
    ),
    (
        "Event logs (.evtx)",
        "parsed by forhunt, nothing to install",
    ),
    ("NTFS $MFT and $J", "file system timeline"),
    ("Prefetch (.pf)", "programs run, one row per run time"),
    (
        "Registry hives",
        "SYSTEM, SOFTWARE, SAM, NTUSER.DAT, Amcache.hve",
    ),
    ("Outlook (.ost, .pst)", "messages, attachments and contacts"),
    (
        "Firewall, VPN, web and proxy logs",
        "one timeline with the same columns for every vendor below",
    ),
    (
        "JSON and cloud logs",
        "Microsoft 365, Entra ID, CloudTrail as one timeline; any other JSON as a table",
    ),
    ("Evidence folder", "all of the above found inside it"),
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
    /// Checked state per value, and whether it differs from the filter.
    checked: Vec<bool>,
    touched: bool,
    /// View the counts were taken in.
    counted: u64,
    order: ValueOrder,
    /// Indexes of values matching `value_search`, for `shown_for`.
    shown: Vec<usize>,
    shown_for: Option<(String, ValueOrder)>,
    /// The value field takes the focus once.
    focus: bool,
    /// Where it was opened from (the window starts there).
    at: Option<egui::Pos2>,
}

/// Order of the filter editor's value list.
#[derive(Clone, Copy, PartialEq)]
enum ValueOrder {
    Common,
    Rare,
    Name,
}

/// What waits for an answer because tagged rows would be lost (D-118).
#[derive(Clone)]
enum Leave {
    Close(PathBuf),
    Reopen(PathBuf, bool, u8),
    Quit,
}

struct NoteEdit {
    /// The file the row is in: the tab may change while the dialog is open.
    path: PathBuf,
    row: u32,
    text: String,
    focus: bool,
}

#[derive(Default)]
struct GoTo {
    text: String,
    /// Why the last try found nothing.
    error: Option<String>,
    focused: bool,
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
    pub(crate) active: usize,
    pub(crate) settings: Settings,
    pub(crate) tz: tz::Display,
    cache_dir: PathBuf,
    /// Size of the index cache, read when Settings shows it.
    cache_size: Option<u64>,
    error: Option<String>,
    /// Problems that did not stop the work (forhunt, sessions).
    warning: Option<String>,
    leave: Option<Leave>,
    /// "Quit without saving" was chosen.
    quitting: bool,
    filter_edit: Option<FilterEdit>,
    pub(crate) datefmt: Option<crate::datefmt::DateFmtDlg>,
    pub(crate) columns_dlg: bool,
    export_dlg: Option<ExportDlg>,
    /// Search box, and the column being dragged, of the Columns dialog.
    columns_search: String,
    columns_drag: Option<usize>,
    goto: Option<GoTo>,
    note_edit: Option<NoteEdit>,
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
    pub(crate) focus_search: bool,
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
    /// IOCs tabs: which is in front, lookups, keys.
    pub(crate) iocs: crate::iocs_app::State,
    /// Newer release, looked for on a click or at start (D-139).
    pub(crate) updates: crate::update::State,
    /// Opens a web page (tests: records it).
    pub(crate) browse: fn(&str) -> std::io::Result<()>,
    /// Hidden (env FHV_AUTO_DETECT, `=settings` also opens the rules
    /// settings): run detection on the first tab once it
    /// is ready and select its first detected row (screenshots, timing).
    auto_detect: Option<AutoDetect>,
    /// Hidden (env FHV_QUERY): query text typed into the first tab's bar,
    /// not applied (screenshots of the syntax colors).
    preset_query: Option<String>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, files: Vec<PathBuf>) -> App {
        let mut app = App::with(cc, files, Settings::load(), dirs().cache);
        if app.settings.check_updates {
            app.updates.check(&cc.egui_ctx);
        }
        app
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
            iocs: crate::iocs_app::State::new(&settings.lookups),
            updates: crate::update::State::new(),
            browse: crate::browser::open,
            settings,
            cache_dir,
            cache_size: None,
            error: None,
            warning: None,
            leave: None,
            quitting: false,
            filter_edit: None,
            datefmt: None,
            columns_dlg: false,
            export_dlg: None,
            columns_search: String::new(),
            columns_drag: None,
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
    /// logs and NTFS files are parsed by forhunt first, firewall, VPN
    /// and web logs by `netlog`.
    pub fn open(&mut self, path: &Path) {
        self.open_many(vec![path.to_path_buf()]);
    }

    /// Opens files picked or dropped together: CSVs each in a tab, all the
    /// forhunt evidence (EVTX, $MFT, $J, prefetch, hives, mailboxes, folders) as one timeline,
    /// all the firewall, VPN, web and proxy logs as another, and so for the
    /// cloud logs and for other JSON.
    pub fn open_many(&mut self, paths: Vec<PathBuf>) {
        let (evidence, csvs): (Vec<PathBuf>, Vec<PathBuf>) = paths
            .into_iter()
            .partition(|p| crate::convert::is_evidence(p));
        // JSON first: some of its lines hold what a firewall log has.
        let (json, csvs): (Vec<PathBuf>, Vec<PathBuf>) = csvs
            .into_iter()
            .partition(|p| crate::jsonlog::kind(p).is_some());
        let (logs, csvs): (Vec<PathBuf>, Vec<PathBuf>) =
            csvs.into_iter().partition(|p| crate::netlog::is_log(p));
        for p in csvs {
            self.open_plain(p);
        }
        self.open_logs(logs);
        self.open_json(json);
        if !evidence.is_empty() {
            for p in &evidence {
                self.settings.add_recent(p.clone());
            }
            self.settings.save();
            self.conversions
                .push(crate::convert::Conversion::start(evidence, &self.cache_dir));
        }
    }

    /// Opens a file as the table it is, whatever it looks like.
    fn open_plain(&mut self, p: PathBuf) {
        if self.open_table(&p, None) {
            self.settings.add_recent(p);
            self.settings.save();
        }
    }

    /// Opens firewall, VPN, web and proxy logs together as one timeline.
    fn open_logs(&mut self, logs: Vec<PathBuf>) {
        if logs.is_empty() {
            return;
        }
        for p in &logs {
            self.settings.add_recent(p.clone());
        }
        self.settings.save();
        self.conversions
            .push(crate::convert::Conversion::netlog(logs, &self.cache_dir));
    }

    /// Opens logs in JSON: the cloud ones together as one timeline, the
    /// others together as one table.
    pub fn open_json(&mut self, files: Vec<PathBuf>) {
        if files.is_empty() {
            return;
        }
        for p in &files {
            self.settings.add_recent(p.clone());
        }
        self.settings.save();
        let (cloud, other): (Vec<PathBuf>, Vec<PathBuf>) = files
            .into_iter()
            .partition(|p| crate::jsonlog::kind(p).is_some_and(|k| k.cloud));
        for (files, cloud) in [(cloud, true), (other, false)] {
            if !files.is_empty() {
                let c = crate::convert::Conversion::json(files, cloud, &self.cache_dir);
                self.conversions.push(c);
            }
        }
    }

    /// Adds to the error box: one message must not hide another.
    fn say_error(&mut self, text: String) {
        add_text(&mut self.error, text);
    }

    fn say_warning(&mut self, text: String) {
        add_text(&mut self.warning, text);
    }

    /// `dialect`: how to split it (None: as detected).
    fn open_table(&mut self, path: &Path, dialect: Option<fhv_engine::Dialect>) -> bool {
        if let Some(i) = self.tabs.iter().position(|t| t.path == path) {
            (self.active, self.iocs.front) = (i, false);
            // Opened again because it has changed.
            self.tabs[i].disk_allows("Not up to date");
            if self.tabs[i].disk != OnDisk::Same {
                self.reopen_changed(i);
            }
            return true;
        }
        // Written by us, also when a session opens it again. A field of a log
        // can have a number for a name, which looks like a row of data.
        let ours = path.starts_with(self.cache_dir.join("jsonlog"));
        let dialect = dialect.or_else(|| ours.then(fhv_engine::Dialect::default));
        match Tab::open(path, &self.cache_dir, dialect) {
            Ok(mut t) => {
                self.apply_prefs(&mut t);
                self.tabs.push(t);
                (self.active, self.iocs.front) = (self.tabs.len() - 1, false);
                true
            }
            Err(e) => {
                self.say_error(format!("{}: {e}", path.display()));
                false
            }
        }
    }

    /// Reads a file that changed on disk again, split as it was.
    fn reopen_changed(&mut self, i: usize) {
        if let Some(d) = self.tabs.get(i).map(|t| t.table.dialect) {
            self.ask_reopen(i, d.header, d.delim);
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
                Ok(all) if c.session.is_some() => self.restore_converted(&c, all),
                Ok(all) => {
                    let n = all.len();
                    for done in all {
                        self.open_converted(&c, done, n > 1);
                    }
                }
                Err(e) if e == "cancelled" => {}
                Err(e) => self.say_error(format!("{}: {e}", c.label)),
            }
        }
        !self.conversions.is_empty()
    }

    /// Opens the CSV of a conversion; `both` when the folder gave one of
    /// each kind.
    fn open_converted(&mut self, c: &Conversion, done: Converted, both: bool) {
        let logs = done.reader != Reader::Forhunt;
        let label = match done.reader {
            Reader::Netlog if both => format!("{} (firewall / web)", c.label),
            Reader::Cloud if both => format!("{} (cloud)", c.label),
            Reader::Json if both => format!("{} (JSON)", c.label),
            _ => c.label.clone(),
        };
        if self.open_table(&done.csv, None) {
            if let Some(t) = self.tabs.get_mut(self.active) {
                t.origin = Some((label.clone(), c.evidence.clone()));
                t.inputs = c.inputs.clone();
                t.readers = Some((c.reader, done.reader));
                // Written in input order (file by file): show one timeline,
                // oldest first.
                if t.sort.is_empty()
                    && let Some(col) = t.table.columns.iter().position(|n| n == "TimeCreated")
                {
                    t.sort.push(SortKey { col, desc: false });
                    t.requery();
                }
                t.status = Some(match (logs, done.cached) {
                    (true, true) => format!("{label}: {}, parsed earlier (cache)", done.summary),
                    (true, false) => format!(
                        "{label}: {} events in {:.1} s: {}",
                        fmt_n(done.events),
                        c.started.elapsed().as_secs_f64(),
                        done.summary
                    ),
                    (false, true) => format!("{label}: parsed earlier by forhunt (cache)"),
                    (false, false) => format!(
                        "{label}: {} events parsed by forhunt {} in {:.1} s",
                        fmt_n(done.events),
                        crate::convert::FORHUNT_VERSION,
                        c.started.elapsed().as_secs_f64()
                    ),
                });
            }
            if !logs {
                // `forhunt show <id> -p <evidence>` points at these inputs.
                self.settings.evidence = c.evidence.clone();
                self.settings.save();
            }
        }
        if !done.warnings.is_empty() {
            let who = if logs {
                "Notes on"
            } else {
                "forhunt warnings for"
            };
            self.say_warning(format!("{who} {label}:\n{}", done.warnings.join("\n")));
        }
    }

    /// One line per running conversion: progress and Cancel.
    fn conversions_ui(&mut self, ui: &mut Ui) {
        for c in &self.conversions {
            ui.horizontal(|ui| {
                let text = match c.reader {
                    Reader::Forhunt => format!("forhunt: parsing {}", c.label),
                    Reader::Netlog => format!("Firewall / web log: reading {}", c.label),
                    Reader::Cloud => format!("Cloud log: reading {}", c.label),
                    Reader::Json => format!("JSON: reading {}", c.label),
                };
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
                "CSV, logs and evidence",
                &[
                    "csv", "tsv", "txt", "tab", "psv", "log", "json", "jsonl", "ndjson", "gz",
                    "evtx", "pf", "hve", "dat", "ost", "pst",
                ],
            )
            .add_filter("All files", &["*"])
            .pick_files()
        {
            self.open_many(files);
        }
    }

    /// Opens files as what the user says they are.
    fn open_as_dialog(&mut self, logs: bool) {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            self.open_as(files, logs);
        }
    }

    /// As firewall, VPN, web and proxy logs, or as plain tables.
    pub fn open_as(&mut self, files: Vec<PathBuf>, logs: bool) {
        if logs {
            self.open_logs(files);
        } else {
            for p in files {
                self.open_plain(p);
            }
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
        self.iocs_shortcuts(ctx);
        let cmd = |k| KeyboardShortcut::new(Modifiers::COMMAND, k);
        let cmd_shift = |k| KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, k);
        let query = ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::L)));
        // Esc belongs to an open dialog or menu before anything else.
        let esc_taken = widgets::dialog_open(ctx) || egui::Popup::is_any_open(ctx);
        if ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::Comma))) {
            self.appearance.settings_open = true;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::T))) {
            self.tag_selection();
        }
        // Ctrl+Tab on every system (Cmd+Tab is macOS's own).
        let tab = |m| KeyboardShortcut::new(m, Key::Tab);
        if !self.tabs.is_empty() {
            if ctx.input_mut(|i| i.consume_shortcut(&tab(Modifiers::CTRL | Modifiers::SHIFT))) {
                self.cycle_tabs(true);
            } else if ctx.input_mut(|i| i.consume_shortcut(&tab(Modifiers::CTRL))) {
                self.cycle_tabs(false);
            }
        }
        // Shift first: Ctrl+E would also match it.
        if ctx.input_mut(|i| i.consume_shortcut(&cmd_shift(around::KEY))) {
            if let Some(t) = self.tab() {
                around::back(t);
            }
        } else if ctx.input_mut(|i| i.consume_shortcut(&cmd(around::KEY))) {
            self.around_selected(None);
        }
        // Before Ctrl+D (detail pane), which it would also match.
        if ctx.input_mut(|i| i.consume_shortcut(&cmd_shift(Key::D))) {
            self.run_sigma();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&cmd(Key::D))) && !self.iocs_front() {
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
        if goto && !self.tabs.is_empty() {
            self.goto = Some(GoTo::default());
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
        if esc
            && !esc_taken
            && let Some(t) = self.tab()
        {
            t.cancel_job();
            t.sigma.cancel();
        }
    }

    /// Opens Settings at the Detection rules page.
    pub(crate) fn open_rules_settings(&mut self) {
        self.appearance.settings_open = true;
        self.appearance.page = crate::appearance::Page::Rules;
    }

    /// The time of the active cell (or of its row) to look around.
    fn selected_moment(&self) -> Result<around::Moment, String> {
        let t = self.tab_ref().ok_or("open a file first")?;
        if self.iocs_front() {
            return Err(IOCS_IN_FRONT.into());
        }
        let row = t.grid.selected.and_then(|l| t.row_at(l));
        around::moment(&t.engine, t.ready(), row, t.file_col(t.grid.selected_col))
    }

    /// Shows the events around the selected row (None: as the shortcut
    /// does), or says why it cannot.
    fn around_selected(&mut self, choice: Option<around::Choice>) {
        let m = self.selected_moment();
        let Some(t) = self.tab() else { return };
        match m {
            Ok(m) => {
                let usual = around::Choice::Open(around::Offer::of(t).usual);
                around::open(t, m, choice.unwrap_or(usual));
            }
            Err(why) => t.status = Some(format!("No events around this time: {why}")),
        }
    }

    /// Tags (or untags) the selected row; tags all the rows selected in
    /// the gutter.
    fn tag_selection(&mut self) {
        let Some(t) = self.tab() else { return };
        let several = t.grid.rows_active && !t.grid.rows.set.is_empty() || t.grid.cells.is_multi();
        if let Some((rows, _)) = crate::copyfmt::selection_rows(t).filter(|_| several) {
            t.tag_positions(&rows);
        } else if let Some(r) = t.grid.selected.and_then(|p| t.row_at(p)) {
            t.toggle_tag(r);
        }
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
        self.iocs.front = false;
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
        self.reopen_as(i, d);
    }

    fn reopen_as(&mut self, i: usize, d: fhv_engine::Dialect) {
        let Some(old) = self.tabs.get(i) else { return };
        // Fields of a row as it was split until now.
        self.detail = None;
        match Tab::open(&old.path.clone(), &self.cache_dir, Some(d)) {
            Ok(mut t) => {
                t.origin = old.origin.clone();
                t.inputs = old.inputs.clone();
                t.readers = old.readers;
                self.apply_prefs(&mut t);
                self.tabs[i].cancel_job();
                self.tabs[i] = t;
                (self.active, self.iocs.front) = (i, false);
            }
            Err(e) => self.error = Some(format!("{}: {e}", old.path.display())),
        }
    }

    /// Closes a tab; asks first when its tags are in no saved session.
    fn close_tab(&mut self, i: usize) {
        match self.tabs.get(i) {
            Some(t) if t.unsaved_tags() => self.leave = Some(Leave::Close(t.path.clone())),
            _ => self.drop_tab(i),
        }
    }

    fn drop_tab(&mut self, i: usize) {
        if i < self.tabs.len() {
            self.tabs[i].cancel_job();
            self.tabs.remove(i);
            // The tab that was in front stays in front.
            self.iocs.front &= i != self.active;
            if i < self.active {
                self.active -= 1;
            }
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
        }
    }

    /// Reopens a tab split another way; asks first when tags would go.
    fn ask_reopen(&mut self, i: usize, header: bool, delim: u8) {
        match self.tabs.get(i) {
            Some(t) if t.unsaved_tags() => {
                self.leave = Some(Leave::Reopen(t.path.clone(), header, delim))
            }
            _ => self.reopen_with(i, header, delim),
        }
    }

    /// Closing the window with unsaved tags: stay, and ask.
    fn guard_quit(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && self.tabs.iter().any(Tab::unsaved_tags)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.leave = Some(Leave::Quit);
        }
    }

    /// "Tagged rows not saved" (D-118).
    fn leave_dialog(&mut self, ctx: &egui::Context) {
        let Some(leave) = self.leave.clone() else {
            return;
        };
        let at_risk: Vec<usize> = (0..self.tabs.len())
            .filter(|&i| {
                self.tabs[i].unsaved_tags()
                    && match &leave {
                        Leave::Quit => true,
                        Leave::Close(p) | Leave::Reopen(p, ..) => self.tabs[i].path == *p,
                    }
            })
            .collect();
        let (mut save, mut go, mut cancel) = (None, false, false);
        let open = Dialog::new("Tagged rows not saved", 460.0).show(ctx, |ui| {
            ui.label(match leave {
                Leave::Reopen(..) => {
                    "Reading the file again drops its tags and notes. A session keeps them:"
                }
                _ => "Tags and notes are kept only in a saved session:",
            });
            for &i in &at_risk {
                let t = &self.tabs[i];
                let notes = t.tags.values().filter(|n| !n.is_empty()).count();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t.title()).strong());
                    let mut what = plural(t.tags.len() as u64, "tagged row");
                    if notes > 0 {
                        what += &format!(", {}", plural(notes as u64, "note"));
                    }
                    ui.label(RichText::new(what).weak());
                    if ui.button("Save session…").clicked() {
                        save = Some(i);
                    }
                });
            }
            ui.add_space(6.0);
            widgets::right(ui, |ui| {
                go = ui
                    .button(match leave {
                        Leave::Quit => "Quit without saving",
                        Leave::Close(_) => "Close without saving",
                        Leave::Reopen(..) => "Reopen without saving",
                    })
                    .clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        // Saved the last one: nothing holds the action back any more.
        if let Some(i) = save {
            go = self.save_session(i) && at_risk.len() == 1;
        }
        if go {
            self.leave = None;
            let at = |p: &PathBuf| self.tabs.iter().position(|t| t.path == *p);
            match leave {
                Leave::Close(p) => {
                    if let Some(i) = at(&p) {
                        self.drop_tab(i);
                    }
                }
                Leave::Reopen(p, header, delim) => {
                    if let Some(i) = at(&p) {
                        self.reopen_with(i, header, delim);
                    }
                }
                Leave::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        } else if !open || cancel || at_risk.is_empty() {
            self.leave = None;
        }
    }

    fn menu(&mut self, ui: &mut Ui) {
        widgets::menu_bar(ui, |ui| {
            widgets::menu_button(ui, "File", |ui| self.file_menu(ui));
            widgets::menu_button(ui, "Edit", |ui| self.edit_menu(ui));
            widgets::menu_button(ui, "View", |ui| self.view_menu(ui));
            widgets::menu_button(ui, "Detection", |ui| self.detection_menu(ui));
            widgets::menu_button(ui, "forhunt", |ui| self.forhunt_menu(ui));
            widgets::menu_button(ui, "Help", |ui| {
                if widgets::item(ui, "Keyboard shortcuts") {
                    self.help = true;
                }
                let tip = "asks GitHub for the latest release; nothing is installed";
                if widgets::entry(ui, true, "Check for updates…", "", tip) {
                    self.updates.open = true;
                    self.updates.check(ui.ctx());
                }
            });
            if let Some(v) = self.updates.newer().map(|r| r.version) {
                let b = ui.button(format!("Version {v} available"));
                self.updates.open |= b
                    .on_hover_text("what is new, and where to get it")
                    .clicked();
            }
        });
    }

    fn file_menu(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let key = |k| widgets::cmd(&ctx, k);
        let has = !self.tabs.is_empty();
        // With the IOCs tab in front, the file is out of sight: nothing
        // here acts on it.
        let file = has && !self.iocs_front();
        if widgets::entry(ui, true, "Open…", &key(Key::O), "") {
            self.open_dialog();
        }
        if widgets::entry(
            ui,
            true,
            "Open evidence folder…",
            "",
            "every .evtx / $MFT / $J / .pf / registry hive / .ost / .pst inside, parsed by \
             forhunt into one timeline; its firewall, VPN, web and proxy logs in another, its \
             cloud logs and JSON logs too",
        ) {
            self.open_folder_dialog();
        }
        widgets::menu_button(ui, "Open as", |ui| {
            let tip = "for a log that opened as plain text; lines no parser knows are kept";
            if widgets::entry(ui, true, "Firewall / VPN / web log (beta)…", "", tip) {
                self.open_as_dialog(true);
            }
            let tip = "one row per record: Microsoft 365, Entra ID and CloudTrail with common \
                       columns, any other with one column per field";
            if widgets::entry(ui, true, "JSON or cloud log (beta)…", "", tip)
                && let Some(files) = rfd::FileDialog::new().pick_files()
            {
                self.open_json(files);
            }
            let tip = "the lines as they are, without looking for a known log format";
            if widgets::entry(ui, true, "Plain text or CSV…", "", tip) {
                self.open_as_dialog(false);
            }
        });
        let recent = self.settings.recent.clone();
        ui.add_enabled_ui(!recent.is_empty(), |ui| {
            widgets::menu_button(ui, "Open recent", |ui| {
                for r in recent {
                    let name = egui::Button::new(shorten(&file_label(&r), 64)).truncate();
                    if ui
                        .add(name)
                        .on_hover_text(r.display().to_string())
                        .clicked()
                    {
                        self.open(&r);
                        ui.close();
                    }
                }
            });
        });
        if widgets::entry(
            ui,
            file,
            "Reopen with options…",
            "",
            if self.iocs_front() {
                IOCS_IN_FRONT
            } else {
                "first row is header on/off, delimiter"
            },
        ) && let Some(t) = self.tabs.get(self.active)
        {
            let d = t.table.dialect;
            let delim = match d.delim {
                b'\t' => "tab".to_string(),
                c => (c as char).to_string(),
            };
            self.reopen_dlg = Some((t.path.clone(), d.header, delim));
        }
        ui.separator();
        if widgets::entry(ui, true, "Load session…", "", "") {
            self.load_session();
        }
        if widgets::entry(
            ui,
            has,
            "Save session…",
            "",
            "tags, notes, filters, sort and columns of this tab",
        ) {
            self.save_session(self.active);
        }
        let tip = if self.iocs_front() { IOCS_IN_FRONT } else { "" };
        if widgets::entry(ui, file, "Export rows…", "", tip) {
            self.open_export(false);
        }
        ui.separator();
        if widgets::entry(
            ui,
            true,
            "Settings…",
            &key(Key::Comma),
            "theme, grid font and size, UI scale, copy format, grouping, detection rules",
        ) {
            self.appearance.settings_open = true;
        }
        ui.separator();
        if widgets::entry(ui, has, "Close tab", &key(Key::W), "") {
            // The tab in front, as the shortcut does.
            if self.iocs_front() {
                self.close_iocs(self.active);
            } else {
                self.close_tab(self.active);
            }
        }
        if widgets::entry(ui, true, "Quit", "", "") {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn edit_menu(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let key = |k| widgets::cmd(&ctx, k);
        let has = !self.tabs.is_empty();
        let file = has && !self.iocs_front();
        let sel = file && self.tab_ref().is_some_and(|t| t.grid.selected.is_some());
        if self.iocs_front() {
            // What the shortcut copies in the IOCs tab.
            let t = &mut self.tabs[self.active];
            let some = !t.iocs.selected().is_empty();
            if widgets::entry(ui, some, "Copy values", &key(Key::C), "") {
                crate::iocs::copy(&ctx, t);
            }
        } else {
            let mut headers = self.copy_as_headers;
            let pick = copy_menu(ui, sel, self.settings.copy_format, &mut headers);
            self.copy_as_headers = headers;
            if let Some((fmt, headers)) = pick {
                self.copy_selection(&ctx, fmt, headers);
            }
        }
        ui.separator();
        if widgets::entry(ui, sel, "Tag / untag selected rows", &key(Key::T), "") {
            self.tag_selection();
        }
        ui.separator();
        if widgets::entry(ui, has, "Search", &key(Key::F), "text in any column") {
            self.focus_search = true;
        }
        if widgets::entry(
            ui,
            file,
            "Query",
            &key(Key::L),
            "conditions joined by AND, OR, NOT",
        ) && let Some(t) = self.tab()
        {
            t.query.focus = true;
        }
        if widgets::entry(ui, file, "Go to row…", &key(Key::G), "") {
            self.goto = Some(GoTo::default());
        }
        let m = self.selected_moment();
        let picked = match self.tab_ref() {
            Some(t) => around::menu(ui, &m, &t.engine, &self.tz, around::Offer::of(t)),
            None => around::menu_off(ui, &m),
        };
        if picked.is_some() {
            self.around_selected(picked);
        }
        let inside = file && self.tab_ref().is_some_and(|t| t.around.is_some());
        let shortcut = widgets::keys(&ctx, Modifiers::COMMAND | Modifiers::SHIFT, around::KEY);
        if widgets::entry(ui, inside, around::BACK, &shortcut, "")
            && let Some(t) = self.tab()
        {
            around::back(t);
        }
    }

    fn view_menu(&mut self, ui: &mut Ui) {
        let file = !self.tabs.is_empty() && !self.iocs_front();
        let key = widgets::cmd(ui.ctx(), Key::D);
        let label = if self.settings.detail_pane {
            "Hide detail pane"
        } else {
            "Show detail pane"
        };
        if widgets::entry(ui, file, label, &key, "") {
            self.settings.detail_pane = !self.settings.detail_pane;
            self.settings.save();
        }
        self.detections_check(ui);
        ui.separator();
        if widgets::entry(
            ui,
            file,
            "Columns…",
            "",
            "show, hide and reorder the columns",
        ) {
            self.columns_dlg = true;
        }
        if file && let Some(t) = self.tabs.get_mut(self.active) {
            if widgets::entry(
                ui,
                t.grid.frozen > 0,
                "Unfreeze columns",
                "",
                "frozen columns stay at the left while the grid scrolls sideways \
                 (right-click a column header > Freeze up to here)",
            ) {
                t.grid.frozen = 0;
            }
            let label = match t.detected_col() {
                Some(c) => format!("Row numbers: file column {}", t.table.columns[c]),
                None => "Row numbers: viewer's #".to_string(),
            };
            widgets::menu_button(ui, label, |ui| {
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
                        .radio(t.rownum_mode == m, name)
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
        ui.separator();
        if widgets::entry(
            ui,
            true,
            "Coloring rules…",
            "",
            "color rows or cells that match conditions",
        ) {
            self.rules_dlg.get_or_insert_with(Default::default);
        }
        if !self.settings.rule_sets.is_empty() {
            widgets::menu_button(ui, "Rule set", |ui| {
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
        ui.separator();
        widgets::menu_button(ui, format!("Time zone: {}", self.tz.name), |ui| {
            if let Some(z) = tz_entries(ui, &self.tz.name) {
                self.set_tz(z);
            }
        });
        widgets::menu_button(ui, "Theme", |ui| {
            self.appearance.theme_picker(ui, &mut self.settings)
        });
    }

    pub(crate) fn set_tz(&mut self, z: &str) {
        self.settings.tz = z.to_string();
        self.tz = tz::Display::new(z);
        self.settings.save();
    }

    fn detections_check(&mut self, ui: &mut Ui) {
        let has = self
            .tab_ref()
            .is_some_and(|t| t.sigma.result.is_some() || t.sigma.running());
        let front = self.iocs_front();
        if let Some(t) = self.tabs.get_mut(self.active) {
            let label = if t.sigma.panel && has {
                "Hide detections panel"
            } else {
                "Show detections panel"
            };
            let tip = match (front, has) {
                (true, _) => IOCS_IN_FRONT,
                (_, false) => "run the detection first",
                _ => "",
            };
            let has = has && !front;
            if widgets::entry(ui, has, label, "", tip) {
                t.sigma.panel = !t.sigma.panel;
            }
        }
    }

    fn detection_menu(&mut self, ui: &mut Ui) {
        let blocked = self.tab_ref().map_or(Some("open a file first"), |t| {
            crate::sigma_ui::blocked(t, &self.sigma)
        });
        let key = widgets::keys(ui.ctx(), Modifiers::COMMAND | Modifiers::SHIFT, Key::D);
        if widgets::entry(
            ui,
            blocked.is_none(),
            "Run Sigma detection",
            &key,
            blocked.unwrap_or(""),
        ) {
            self.run_sigma();
        }
        self.detections_check(ui);
        ui.separator();
        let ready = self.tab_ref().is_some_and(Tab::ready);
        let tip = if ready {
            "addresses, domains, URLs, hashes and e-mail addresses in the file, in a tab of their own"
        } else {
            "open a file first (a file being indexed: wait for its end)"
        };
        if widgets::entry(ui, ready, "List IOCs", "", tip) {
            self.open_iocs();
        }
        ui.separator();
        if widgets::entry(
            ui,
            true,
            "Detection rules…",
            "",
            "download rules, add your own (Settings)",
        ) {
            self.open_rules_settings();
        }
    }

    fn forhunt_menu(&mut self, ui: &mut Ui) {
        if widgets::item(ui, "Evidence path for commands…") {
            self.evidence_dlg = Some(self.settings.evidence.clone());
        }
        let has_id = self
            .tab_ref()
            .is_some_and(|t| forhunt_col(t).is_some() && !t.tags.is_empty());
        if widgets::entry(
            ui,
            has_id,
            "Export tagged ForhuntIds…",
            "",
            if has_id {
                ""
            } else {
                "needs a ForhuntId column and tagged rows"
            },
        ) {
            self.export_forhunt_ids();
        }
    }

    #[cfg(test)]
    pub fn export_choice_for_test(&self) -> Option<(bool, bool)> {
        self.export_dlg.as_ref().map(|d| (d.tagged, d.selection))
    }

    fn open_export(&mut self, selection: bool) {
        self.export_dlg = Some(ExportDlg {
            tagged: false,
            selection,
            jsonl: false,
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
            ui.spacing_mut().item_spacing.x = 3.0;
            let front = self.iocs_front();
            let (mut close, mut close_iocs, mut to_front) = (None, None, front);
            for (i, t) in self.tabs.iter().enumerate() {
                let (pick, x) = widgets::tab(
                    ui,
                    &t.title(),
                    &t.shown_path(),
                    i == self.active && !front,
                    t.loading(),
                );
                if pick {
                    (self.active, to_front) = (i, false);
                }
                if x {
                    close = Some(i);
                }
                if t.iocs.open {
                    let (pick, x) = widgets::tab(
                        ui,
                        &format!("IOCs: {}", t.title()),
                        &format!("IOCs found in {}", t.shown_path()),
                        i == self.active && front,
                        t.iocs.running(),
                    );
                    if pick {
                        (self.active, to_front) = (i, true);
                    }
                    if x {
                        close_iocs = Some(i);
                    }
                }
            }
            self.iocs.front = to_front;
            if let Some(i) = close_iocs {
                self.close_iocs(i);
            }
            let tip = format!("open files ({})", widgets::cmd(ui.ctx(), Key::O));
            if widgets::icon_button(ui, Icon::Plus, "Open files", &tip).clicked() {
                self.open_dialog();
            }
            if let Some(i) = close {
                self.close_tab(i);
            }
        });
    }

    /// Under the toolbar when the file is no longer the one that was opened.
    fn changed_bar(&mut self, ui: &mut Ui) {
        let text = match self.tab_ref().map(|t| t.disk) {
            Some(OnDisk::Grown) => {
                "The file has grown since it was opened: the rows added are not shown, and the \
                 last one shown may be cut."
            }
            Some(OnDisk::Replaced) => {
                "Another file has taken this name since it was opened: the rows shown are those \
                 of the file as it was opened."
            }
            Some(OnDisk::Changed) => {
                "The file was changed after it was opened: rows, filters and counts may be \
                 wrong. Nothing can be copied or exported until it is reopened."
            }
            _ => return,
        };
        let mut reopen = false;
        egui::Panel::top("changed").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(ui.visuals().warn_fg_color, text);
                reopen = ui.button("Reopen").clicked();
            });
        });
        if reopen {
            self.reopen_changed(self.active);
        }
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
            let lbl = widgets::field_name(ui, "Search");
            let key = widgets::cmd(ui.ctx(), Key::F);
            let r = ui
                .add(
                    egui::TextEdit::singleline(&mut t.search)
                        .hint_text(format!("any column ({key})"))
                        .desired_width(260.0),
                )
                .labelled_by(lbl.id);
            if focus {
                r.request_focus();
            }
            if r.changed() && t.search_filter {
                t.requery();
            }
            if !t.search.is_empty() {
                // The count sits in the field: the controls after it stay
                // where they are while it changes.
                let text = match t.hits_in_view {
                    Some(h) => plural(h, "row"),
                    None => "…".into(),
                };
                let font = egui::TextStyle::Small.resolve(ui.style());
                let color = ui.visuals().weak_text_color();
                let g = ui.painter().layout_no_wrap(text, font, color);
                let used = ui
                    .painter()
                    .layout_no_wrap(
                        t.search.clone(),
                        egui::TextStyle::Body.resolve(ui.style()),
                        color,
                    )
                    .size()
                    .x;
                if used + g.size().x + 24.0 < r.rect.width() {
                    let at = egui::pos2(
                        r.rect.max.x - g.size().x - 8.0,
                        r.rect.center().y - g.size().y / 2.0,
                    );
                    ui.painter().galley(at, g, color);
                }
            }
            for (icon, label, tip, forward) in [
                (
                    Icon::Up,
                    "Previous match",
                    "previous match (Shift+F3)",
                    false,
                ),
                (Icon::Down, "Next match", "next match (F3)", true),
            ] {
                let hit = ui
                    .add_enabled_ui(!t.search.is_empty() && t.hits_in_view != Some(0), |ui| {
                        widgets::icon_button(ui, icon, label, tip).clicked()
                    })
                    .inner;
                if hit && let Some(p) = t.find_hit(forward) {
                    t.grid.selected = Some(p);
                    grid::scroll_to(&mut t.grid, p);
                }
            }
            if ui
                .checkbox(&mut t.search_filter, "Only matches")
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
            let label = match ntags {
                0 => "★ Tagged".to_string(),
                n => format!("★ Tagged ({})", fmt_n(n as u64)),
            };
            let on = ntags > 0 || t.tagged_only;
            if ui
                .add_enabled_ui(on, |ui| ui.toggle_value(&mut t.tagged_only, label))
                .inner
                .on_hover_text("show tagged rows only")
                .on_disabled_hover_text(format!(
                    "no tagged row yet ({} tags the selected one)",
                    widgets::cmd(ui.ctx(), Key::T)
                ))
                .changed()
            {
                t.requery();
            }
            let nbad = if t.ready() { t.bad_rows().len() } else { 0 }; // cached
            if nbad > 0
                && ui
                    .toggle_value(
                        &mut t.bad_only,
                        RichText::new(format!("⚠ Bad rows ({})", fmt_n(nbad)))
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
            // Last in the line: it comes and goes while a search is typed.
            let has_time = !t.search.is_empty()
                && !t.tz_display().is_utc()
                && t.table.column_index().is_some_and(|ci| {
                    ci.cols
                        .iter()
                        .any(|c| matches!(c.kind, fhv_engine::columns::Kind::Time(_)))
                });
            if has_time {
                ui.separator();
                let text = RichText::new("Search uses UTC times").color(ui.visuals().warn_fg_color);
                ui.add(egui::Label::new(text).truncate())
                    .on_hover_text(format!(
                        "The search matches the values in the file (UTC), not the {} times shown",
                        t.tz_display().name
                    ));
            }
        });
        crate::querybar::ui(ui, t, &mut self.settings);
        // Filter chips. Clicking one inverts it (NOT), its x removes it.
        let mut remove: Option<(usize, Option<usize>)> = None;
        let mut invert: Option<(usize, Option<usize>)> = None;
        let mut remove_query = false;
        let mut invert_query = false;
        let any = filtered(t);
        let sorted = !t.sort.is_empty() || t.sigma_sort.is_some();
        let (mut clear, mut clear_sort) = (false, false);
        let (mut sigma_chip, mut ioc_chip) = (Chip::None, Chip::None);
        let mut around_act = None;
        // Always one line (even empty) so the grid does not jump when the
        // first filter or sort appears.
        ui.horizontal_wrapped(|ui| {
            if let Some(a) = &t.around {
                around_act = around::marker(ui, t, &excluded_note(t, a.col));
            } else if !any && !sorted {
                ui.label(RichText::new("No filter, file order").weak());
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
                    let ranges = t.query_range_columns();
                    let query_note: String = ranges.iter().map(|&c| excluded_note(t, c)).collect();
                    match chip(
                        ui,
                        format!("Query: {}{query_note}", t.query.residual_text),
                        &query_note,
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
                if let Some(f) = &t.iocs.focus {
                    ioc_chip = chip(
                        ui,
                        f.chip_text(),
                        "",
                        f.not,
                        "rows that hold the IOCs picked in the IOCs tab. \
                         Click: invert (rows without them), x: remove",
                    );
                }
                if any {
                    clear = ui
                        .button("Clear filters")
                        .on_hover_text(if t.around.is_some() {
                            "remove the filters added in this view (the time window stays)"
                        } else {
                            "show every row again"
                        })
                        .clicked();
                }
                let by = if t.sort.is_empty() {
                    t.sigma_sort
                        .map(|desc| format!("Sigma level {}", if desc { "↓" } else { "↑" }))
                } else {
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
                    Some(s.join(", "))
                };
                if let Some(by) = by {
                    if any {
                        ui.separator();
                    }
                    let text = RichText::new(format!("Sorted by {by}")).weak();
                    ui.add(egui::Label::new(text).extend());
                    clear_sort = widgets::icon_button(
                        ui,
                        Icon::Close,
                        "Clear sort",
                        "back to file order",
                    )
                    .clicked();
                }
            }
        });
        if let Some(a) = around_act {
            around::apply(t, a);
        }
        if clear {
            clear_filters(t);
        }
        if clear_sort {
            t.sort.clear();
            t.sigma_sort = None;
            t.requery();
        }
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
        match ioc_chip {
            Chip::Invert => {
                if let Some(f) = &mut t.iocs.focus {
                    f.not = !f.not;
                }
                t.requery();
            }
            Chip::Remove => {
                t.iocs.focus = None;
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
                ui.label(RichText::new("No file open").weak());
            }
            return;
        };
        let mut reparse = None;
        let mut zone = None;
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // The right end first: what is left of it is cut, never drawn over.
                // Right to left: the zone of the times shown is always at
                // the same place, the edge of the window.
                ui.spacing_mut().item_spacing.x = 5.0;
                let dot = |ui: &mut Ui| {
                    ui.label(RichText::new("·").weak());
                };
                quiet_menu(
                    ui,
                    &self.tz.name,
                    "time zone of the times shown (display only)",
                    |ui| zone = tz_entries(ui, &self.tz.name),
                );
                dot(ui);
                let d = t.table.dialect;
                let cached = t
                    .table
                    .from_cache
                    .load(std::sync::atomic::Ordering::Relaxed);
                ui.label(RichText::new(fmt_bytes(t.table.file_len)).weak())
                    .on_hover_text(if cached {
                        "size of the file; its index came from the cache"
                    } else {
                        "size of the file"
                    });
                dot(ui);
                ui.label(RichText::new(if d.header { "header" } else { "no header" }).weak());
                dot(ui);
                // The delimiter, changed in place (#42). Evidence tabs are
                // forhunt's own CSV: nothing to choose.
                if t.inputs.is_empty() {
                    reparse = delim_menu(ui, d.delim, &mut self.delim_custom);
                } else {
                    ui.label(RichText::new(delim_name(d.delim)).weak());
                }
                dot(ui);
                ui.label(RichText::new(t.table.encoding.name()).weak());
                if t.table.header_guessed {
                    ui.separator();
                    ui.label(
                        RichText::new("First row taken as header (a guess)")
                            .color(ui.visuals().warn_fg_color),
                    )
                    .on_hover_text(
                        "No cell looks like a number or a date, so the first row was \
                             taken as column names. If it is data, File > Reopen with \
                             options… and untick \"First row is a header\".",
                    );
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    let total = t.table.row_count();
                    let shown = t.view.len();
                    // Until the first view is made, 0 rows would read as a result.
                    ui.label(if !t.shown() && t.load_error.is_none() {
                        "Opening…".into()
                    } else if shown == total {
                        plural(total, "row")
                    } else {
                        format!("{} of {}", fmt_n(shown), plural(total, "row"))
                    });
                    if let Some(ms) = t.last_ms {
                        ui.label(RichText::new(format!("({ms:.0} ms)")).weak())
                            .on_hover_text("time taken by the last filter or sort");
                    }
                    if let Some(r) = t.grid.selected.and_then(|p| t.row_at(p)) {
                        let col = t.num_col().map(|c| t.table.columns[c].clone());
                        ui.separator();
                        ui.label(format!("Row {}", t.row_number(r)))
                            .on_hover_text(format!(
                                "{}; file row {}",
                                col.map_or("viewer's row number".to_string(), |c| format!(
                                    "column {c}"
                                )),
                                fmt_n(r as u64 + 1)
                            ));
                    }
                    if let Some(sel) = crate::copyfmt::summary(t) {
                        ui.separator();
                        ui.add(egui::Label::new(sel).truncate())
                            .on_hover_text(format!(
                                "{} copies this selection (the last one used: cells or rows)",
                                widgets::cmd(ui.ctx(), Key::C)
                            ));
                    }
                    if let Some((what, frac)) = t.progress_text() {
                        ui.separator();
                        if frac >= 0.0 {
                            ui.add(egui::ProgressBar::new(frac).desired_width(140.0).text(what));
                        } else {
                            crate::appearance::spinner(ui);
                            ui.label(what);
                        }
                        if (t.job.is_some() || t.loading())
                            && ui
                                .small_button("Cancel")
                                .on_hover_text("cancel (Esc)")
                                .clicked()
                        {
                            t.cancel_job();
                        }
                    }
                    if let Some(e) = &t.load_error {
                        ui.separator();
                        ui.colored_label(ui.visuals().error_fg_color, format!("Error: {e}"));
                    }
                    // The last message takes what is left.
                    if let Some(s) = &t.status {
                        ui.separator();
                        ui.add(egui::Label::new(s).truncate()).on_hover_text(s);
                    }
                });
            });
        });
        if let Some(z) = zone {
            self.set_tz(z);
        }
        if let Some(delim) = reparse {
            let header = self.tabs[self.active].table.dialect.header;
            self.ask_reopen(self.active, header, delim);
        }
    }

    fn detail_pane(&mut self, ui: &mut Ui) {
        // Esc with the pointer over the pane closes it, unless Esc is
        // needed to cancel a running operation.
        if ui.input(|i| i.key_pressed(Key::Escape))
            && !widgets::dialog_open(ui.ctx())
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
            let tip = format!("close the detail pane ({})", widgets::cmd(ui.ctx(), Key::D));
            let close = widgets::right(ui, |ui| {
                widgets::icon_button(ui, Icon::Close, "Close detail pane", &tip).clicked()
            });
            widgets::placeholder(
                ui,
                "No row selected",
                "Click a row to read all its fields here.",
            );
            if close {
                self.settings.detail_pane = false;
                self.settings.save();
            }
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
                    let key = widgets::cmd(ui.ctx(), Key::T);
                    if ui
                        .button(if tagged { "★ Untag" } else { "☆ Tag" })
                        .on_hover_text(format!("mark this row ({key})"))
                        .clicked()
                    {
                        t.toggle_tag(row);
                    }
                    if ui
                        .button("Note…")
                        .on_hover_text("tag this row with a note")
                        .clicked()
                    {
                        self.note_edit = Some(NoteEdit::new(t, row));
                    }
                    if ui
                        .button("Copy row")
                        .on_hover_text("all the fields, tab-separated")
                        .clicked()
                    {
                        ui.ctx().copy_text(row_tsv(t, fields));
                    }
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                let tip = format!("close the detail pane ({})", widgets::cmd(ui.ctx(), Key::D));
                close = widgets::icon_button(ui, Icon::Close, "Close detail pane", &tip).clicked();
            });
        });
        if close {
            self.settings.detail_pane = false;
            self.settings.save();
        }
        if let Some(note) = t.tags.get(&row).filter(|n| !n.is_empty()) {
            ui.label(RichText::new(format!("Note: {note}")).italics());
        }
        crate::sigma_ui::detail(ui, t, row);
        let blank = fields.iter().filter(|v| v.trim().is_empty()).count();
        if blank > 0
            && ui
                .checkbox(
                    &mut self.settings.detail_hide_empty,
                    format!("Hide empty fields ({blank})"),
                )
                .changed()
        {
            self.settings.save();
        }
        let hide_empty = self.settings.detail_hide_empty;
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
        let needle = t.find_text();
        let mut picked = None;
        let mut filter_to: Option<(usize, bool)> = None;
        let mut look_up = None;
        let mut look_around = None;
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                egui::Grid::new("detail")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (i, v) in fields.iter().enumerate() {
                            if hide_empty && v.trim().is_empty() {
                                continue;
                            }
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
                                ui.visuals().text_color()
                            };
                            let font = egui::TextStyle::Body.resolve(ui.style());
                            let name =
                                find_job(&name, &needle, font, name_color, fh, f32::INFINITY);
                            // On the first line of its value, however long.
                            let r = ui
                                .vertical(|ui| {
                                    ui.add_space(2.0);
                                    ui.add(
                                        egui::Label::new(name)
                                            .extend()
                                            .sense(egui::Sense::click()),
                                    )
                                })
                                .inner
                                .on_hover_text("click: select this cell in the grid; right click: filter, copy");
                            if r.clicked() {
                                picked = Some(i);
                            }
                            let mut menu = |ui: &mut Ui| {
                                if i < t.table.columns.len() {
                                    if widgets::item(ui, "Filter to this value") {
                                        filter_to = Some((i, false));
                                    }
                                    if widgets::item(ui, "Exclude this value") {
                                        filter_to = Some((i, true));
                                    }
                                }
                                let m = around::moment(&t.engine, t.ready(), Some(row), Some(i));
                                let o = around::Offer::of(t);
                                if let Some(p) = around::menu(ui, &m, &t.engine, &self.tz, o) {
                                    look_around = m.ok().map(|m| (m, p));
                                }
                                ui.separator();
                                if widgets::item(ui, "Copy value") {
                                    ui.ctx().copy_text(v.clone());
                                }
                                if widgets::item(ui, "Look up in IOCs") {
                                    look_up = Some(i);
                                }
                            };
                            widgets::context_menu(&r, &mut menu);
                            let vr = ui.vertical(|ui| {
                                let mut text = shown_all[i].as_str();
                                let color = if here {
                                    dh.fg.0
                                } else {
                                    ui.visuals().strong_text_color()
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
                                    // Text to read, not a field to fill.
                                    .frame(
                                        egui::Frame::NONE
                                            .inner_margin(egui::Margin::symmetric(2, 2)),
                                    )
                                    .layouter(&mut layouter);
                                if here {
                                    te = te.background_color(dh.bg.0).text_color(dh.fg.0);
                                }
                                // The value is where the pointer is: same menu.
                                widgets::context_menu(&ui.add(te), &mut menu);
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
        if let Some((c, not)) = filter_to {
            let v = fields[c].clone();
            t.filters[c].filter_value(v, not);
            t.requery();
        }
        if let Some((m, choice)) = look_around {
            around::open(t, m, choice);
        }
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
        if let Some(i) = look_up
            && let Some(v) = self.detail.as_ref().and_then(|d| d.2.get(i).cloned())
        {
            self.iocs_of(i, &v);
        }
    }

    /// Empty window: open something, recent files, what can be opened.
    fn start_page(&mut self, ui: &mut Ui) {
        let (mut files, mut folder, mut session) = (false, false, false);
        let mut recent = None;
        let key = widgets::cmd(ui.ctx(), Key::O);
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.set_max_width(720.0);
                    ui.add_space((ui.ctx().content_rect().height() * 0.12).max(12.0));
                    ui.label(
                        RichText::new("Drop files or an evidence folder here")
                            .size(20.0)
                            .strong(),
                    );
                    ui.label(RichText::new("Files are opened read-only and never changed.").weak());
                    ui.add_space(10.0);
                    // Centered row of buttons: one cell as wide as they are.
                    ui.horizontal(|ui| {
                        let names = ["Open files…", "Open evidence folder…", "Load session…"];
                        let w: f32 = names.iter().map(|n| widgets::button_width(ui, n)).sum();
                        let w = w + 2.0 * ui.spacing().item_spacing.x;
                        ui.add_space((ui.available_width() - w).max(0.0) / 2.0);
                        files = ui
                            .add(widgets::primary(ui, names[0]))
                            .on_hover_text(&key)
                            .clicked();
                        folder = ui.button(names[1]).clicked();
                        session = ui.button(names[2]).clicked();
                    });
                    ui.add_space(16.0);
                });
                ui.horizontal_top(|ui| {
                    // About as wide as its text: centered like the buttons.
                    let w = ui.available_width().min(540.0);
                    ui.add_space((ui.available_width() - w) / 2.0);
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        if !self.settings.recent.is_empty() {
                            widgets::section(ui, "Recent");
                            for p in self.settings.recent.iter().take(8) {
                                let name = p.file_name().map_or_else(
                                    || p.display().to_string(),
                                    |n| n.to_string_lossy().into_owned(),
                                );
                                let dir = p
                                    .parent()
                                    .map(|d| d.display().to_string())
                                    .unwrap_or_default();
                                ui.horizontal(|ui| {
                                    // A long name leaves room for its folder.
                                    let short = shorten(&name, 48);
                                    let tip = p.display().to_string();
                                    if ui.link(short).on_hover_text(tip).clicked() {
                                        recent = Some(p.clone());
                                    }
                                    ui.add(
                                        egui::Label::new(RichText::new(dir).small().weak())
                                            .truncate(),
                                    );
                                });
                            }
                            ui.add_space(8.0);
                        }
                        widgets::section(ui, "What it opens");
                        egui::Grid::new("formats")
                            .num_columns(2)
                            .spacing([16.0, 5.0])
                            .show(ui, |ui| {
                                for (what, how) in FORMATS {
                                    ui.label(what);
                                    ui.label(RichText::new(how).weak());
                                    ui.end_row();
                                }
                            });
                        ui.add_space(8.0);
                        widgets::section(ui, "Supported firewalls and VPNs (beta)");
                        egui::Grid::new("vendors")
                            .num_columns(2)
                            .min_row_height(14.0)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                for s in fhv_netlog::SUPPORTED {
                                    let tip = if s.vpn.is_empty() {
                                        s.formats.to_string()
                                    } else {
                                        format!("{}\nVPN: {}", s.formats, s.vpn)
                                    };
                                    ui.label(s.vendor).on_hover_text(&tip);
                                    ui.label(RichText::new(s.products).weak())
                                        .on_hover_text(tip);
                                    ui.end_row();
                                }
                            });
                        ui.add_space(6.0);
                        widgets::hint(ui, "Other vendors: CEF and LEEF messages are read too.");
                        ui.add_space(8.0);
                        widgets::section(ui, "Supported web servers and proxies (beta)");
                        egui::Grid::new("web servers")
                            .num_columns(2)
                            .min_row_height(14.0)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                for (name, logs) in fhv_netlog::SUPPORTED_WEB {
                                    ui.label(*name);
                                    ui.label(RichText::new(*logs).weak());
                                    ui.end_row();
                                }
                            });
                        ui.add_space(6.0);
                        widgets::hint(
                            ui,
                            "Other programs: W3C logs with a #Fields line are read too.",
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            widgets::hint(ui, "A log is read wrong, or not at all?");
                            ui.hyperlink_to(RichText::new("Open an issue").small(), ISSUES)
                                .on_hover_text(
                                    "Give the product, its version and an anonymised line: \
                                     no real address, name or user.",
                                );
                        });
                        ui.add_space(8.0);
                        widgets::section(ui, "Supported JSON and cloud logs (beta)");
                        egui::Grid::new("json")
                            .num_columns(2)
                            .min_row_height(14.0)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                for s in fhv_jsonlog::SUPPORTED {
                                    ui.label(s.vendor).on_hover_text(s.formats);
                                    ui.label(RichText::new(s.logs).weak())
                                        .on_hover_text(s.formats);
                                    ui.end_row();
                                }
                            });
                        ui.add_space(6.0);
                        widgets::hint(
                            ui,
                            "Evidence files opened together become one timeline, sorted by time. \
                             CSV files each get a tab.",
                        );
                    });
                });
            });
        if files {
            self.open_dialog();
        }
        if folder {
            self.open_folder_dialog();
        }
        if session {
            self.load_session();
        }
        if let Some(p) = recent {
            self.open(&p);
        }
    }

    fn grid(&mut self, ui: &mut Ui) {
        let theme = crate::theme::current(ui.ctx());
        let tagged = theme.tagged.0;
        let evidence = self.settings.evidence.clone();
        let Some(t) = self.tabs.get_mut(self.active) else {
            self.start_page(ui);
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
        let highlight = t.find_text();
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
        let frozen = t.grid.frozen;
        let group_levels = t.groups.levels.clone();
        let group_lines = t.groups.lines.clone();
        let group_action: std::cell::Cell<Option<crate::groups::Action>> = Default::default();
        t.colors.theme = Some(theme.clone());

        let copy_default = self.settings.copy_format;
        let mut copy_as_headers = self.copy_as_headers;
        let (engine, view, tz) = (t.engine.clone(), t.view.clone(), &self.tz);
        let around_offer = around::Offer::of(t);
        let resp = {
            let mut filter_cell = |ui: &mut Ui, dc: usize, rect: egui::Rect| {
                // Under the Sigma columns: a "contains" on their text (#44).
                if let Some(i) = dc.checked_sub(sigma_base).filter(|&i| i < sigma_n) {
                    let mut q = sigma_text[i].clone();
                    let field = filter_field(ui, rect);
                    let r = ui.put(
                        rect,
                        egui::TextEdit::singleline(&mut q)
                            .id_salt(("fhv-sigma-filter", i))
                            .hint_text("contains…")
                            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(5, 3)))
                            .interactive(ready),
                    );
                    field(ui, r.has_focus());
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
                let utc = utc_cols.get(c).copied().unwrap_or(false);
                let (field, bw) = (filter_field(ui, rect), 19.0);
                let te =
                    egui::Rect::from_min_max(rect.min, egui::pos2(rect.max.x - bw, rect.max.y));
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
                        .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(5, 3)))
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
                field(ui, r.has_focus());
                if r.changed() {
                    quick_edits.push((c, q));
                }
                let br =
                    egui::Rect::from_min_max(egui::pos2(rect.max.x - bw, rect.min.y), rect.max)
                        .shrink(1.5);
                // Lit for a value list too, not only for conditions.
                let active = !filters[c].conds.is_empty() || filters[c].values.is_some();
                if widgets::icon_button_at(
                    ui,
                    br,
                    egui::Id::unique(("fhv-funnel", c)),
                    Icon::Funnel,
                    &format!("Conditions and values of {}", col_names[c]),
                    "filter conditions and value list",
                    active,
                )
                .clicked()
                {
                    open_editor.set(Some(c));
                }
            };
            let mut header_menu = |ui: &mut Ui, dc: usize| {
                let Some(c) = file_col(dc) else {
                    // ★, # and the Sigma columns: what applies to them.
                    let level = dc == sigma_base + crate::sigma::COL_LEVEL && sigma_n > 0;
                    let (name, up, down) = match dc {
                        crate::tab::DC_NUM => ("Row number", "File order", "Reverse file order"),
                        DC_TAG => ("Tagged rows", "", ""),
                        _ if level => ("Sigma level", "Least severe first", "Most severe first"),
                        _ => ("Sigma rules", "", ""),
                    };
                    widgets::menu_title(ui, name);
                    for (label, desc) in [(up, false), (down, true)] {
                        if !label.is_empty() && widgets::entry(ui, ready, label, "", "") {
                            header_action = Some(if level {
                                HeaderAction::SortSigma(desc)
                            } else {
                                HeaderAction::SortRows(desc)
                            });
                        }
                    }
                    if dc == DC_TAG && widgets::entry(ui, ready, "Show tagged rows only", "", "") {
                        header_action = Some(HeaderAction::TaggedOnly);
                    }
                    ui.separator();
                    if widgets::item(ui, "Freeze up to here") {
                        header_action = Some(HeaderAction::Freeze(dc + 1));
                    }
                    if widgets::item(ui, "Columns…") {
                        header_action = Some(HeaderAction::Columns);
                    }
                    return;
                };
                widgets::menu_title(ui, &col_names[c]);
                if widgets::entry(ui, ready, "Sort ascending", "", "") {
                    header_action = Some(HeaderAction::Sort(c, false));
                }
                if widgets::entry(ui, ready, "Sort descending", "", "") {
                    header_action = Some(HeaderAction::Sort(c, true));
                }
                if widgets::item(ui, "Filter…") {
                    open_editor.set(Some(c));
                }
                if ready && let Some(a) = crate::groups::header_menu(ui, &group_levels, c) {
                    group_action.set(Some(a));
                }
                ui.separator();
                if widgets::item(ui, "Hide column") {
                    header_action = Some(HeaderAction::Hide(c));
                }
                if widgets::item(ui, "Freeze up to here") {
                    header_action = Some(HeaderAction::Freeze(dc + 1));
                }
                if frozen > 0 && widgets::item(ui, "Unfreeze columns") {
                    header_action = Some(HeaderAction::Freeze(0));
                }
                if widgets::entry(
                    ui,
                    true,
                    "Auto-size column",
                    "",
                    "fit the width to the widest value (double-click the column's edge)",
                ) {
                    header_action = Some(HeaderAction::AutoSize(c));
                }
                if widgets::item(ui, "Auto-size all columns") {
                    header_action = Some(HeaderAction::AutoSizeAll);
                }
                if widgets::item(ui, "Columns…") {
                    header_action = Some(HeaderAction::Columns);
                }
                ui.separator();
                if let Some((m, s)) = crate::dupes::menu(ui, dup_modes[c]) {
                    header_action = Some(HeaderAction::Dupes(c, m, s));
                }
                if widgets::entry(
                    ui,
                    ready,
                    "Copy column values",
                    "",
                    "the values of this column in the rows of the view",
                ) {
                    header_action = Some(HeaderAction::CopyColumn(c));
                }
                let read_as = match col_kinds[c] {
                    fhv_engine::columns::Kind::Time(f) => format!("read as {}", f.describe()),
                    _ => "not read as dates".to_string(),
                };
                if widgets::entry(ui, true, "Date format…", "", &read_as) {
                    header_action = Some(HeaderAction::DateFormat(c));
                }
                if let fhv_engine::columns::Kind::Time(f) = col_kinds[c]
                    && f.year_assumed()
                {
                    ui.label(
                        RichText::new(format!("Dates: {}", f.describe()))
                            .small()
                            .color(ui.visuals().warn_fg_color),
                    );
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
                // What an analyst does most with a cell comes first.
                if let Some(c) = file_col(dc) {
                    widgets::menu_title(ui, &col_names[c]);
                    if widgets::item(ui, "Filter to this value") {
                        cell_action = Some(CellAction::FilterEq(row, c, false));
                    }
                    if widgets::item(ui, "Exclude this value") {
                        cell_action = Some(CellAction::FilterEq(row, c, true));
                    }
                    if widgets::entry(
                        ui,
                        true,
                        "Color rows like this…",
                        "",
                        "new coloring rule: this column equals this value",
                    ) {
                        cell_action = Some(CellAction::ColorLike(row, c));
                    }
                    let tip = "lists the addresses, domains, URLs and hashes of this cell";
                    if widgets::entry(ui, true, "Look up in IOCs", "", tip) {
                        cell_action = Some(CellAction::Iocs(row, c));
                    }
                }
                let data_row =
                    crate::groups::pos_at(group_lines.as_deref(), row).and_then(|p| view.row_at(p));
                let m = around::moment(&engine, ready, data_row, file_col(dc));
                if let Some(p) = around::menu(ui, &m, &engine, tz, around_offer) {
                    cell_action = m.ok().map(|m| CellAction::Around(m, p));
                }
                ui.separator();
                if let Some((fmt, headers)) =
                    copy_menu(ui, true, copy_default, &mut copy_as_headers)
                {
                    cell_action = Some(CellAction::Copy(fmt, headers));
                }
                let (mods, key) = (Modifiers::COMMAND | Modifiers::SHIFT, Key::C);
                let shortcut = widgets::keys(ui.ctx(), mods, key);
                if widgets::entry(ui, true, "Copy row as JSON", &shortcut, "") {
                    cell_action = Some(CellAction::CopyRow(row, false));
                }
                if widgets::entry(
                    ui,
                    true,
                    "Copy row (tab-separated)",
                    "",
                    "one line, for pasting into a spreadsheet",
                ) {
                    cell_action = Some(CellAction::CopyRow(row, true));
                }
                if has_forhunt
                    && widgets::entry(
                        ui,
                        true,
                        "Copy `forhunt show` command",
                        "",
                        "prints this event from the evidence in a terminal",
                    )
                {
                    cell_action = Some(CellAction::ForhuntShow(row));
                }
                ui.separator();
                let shortcut = widgets::cmd(ui.ctx(), Key::T);
                if rows_mode {
                    if widgets::entry(ui, true, "Tag / untag selected rows", &shortcut, "") {
                        cell_action = Some(CellAction::TagSelected);
                    }
                } else if widgets::entry(ui, true, "Tag / untag row", &shortcut, "") {
                    cell_action = Some(CellAction::Tag(row));
                }
                if widgets::entry(ui, true, "Note…", "", "tag this row with a note") {
                    cell_action = Some(CellAction::Note(row));
                }
                ui.separator();
                if widgets::item(ui, "Export selection…") {
                    cell_action = Some(CellAction::ExportSelection);
                }
            };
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
        if t.view.is_empty() && t.shown() && t.job.is_none() {
            let body = t.grid.body;
            let mut clear = false;
            // Nothing to clear here: the filters from before hide the rows.
            let only_kept = t.around.as_ref().is_some_and(|a| a.keep) && !filtered(t);
            ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                if t.table.row_count() == 0 {
                    widgets::placeholder(ui, "No rows", "The file has column names only.");
                } else {
                    widgets::placeholder(ui, "No row matches the filters", "");
                    let label = if only_kept {
                        "Show every event of this time"
                    } else if t.around.is_some() {
                        "Clear the filters added here"
                    } else {
                        "Show all rows"
                    };
                    ui.vertical_centered(|ui| clear = ui.button(label).clicked());
                }
            });
            if clear && only_kept {
                around::apply(t, around::Action::Keep(false));
            } else if clear {
                clear_filters(t);
            }
        }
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
                HeaderAction::SortRows(desc) => {
                    t.sort = vec![SortKey::row(desc)];
                    t.requery();
                }
                HeaderAction::SortSigma(desc) => {
                    t.sort.clear();
                    t.sigma_sort = Some(desc);
                    t.requery();
                }
                HeaderAction::TaggedOnly => {
                    t.tagged_only = true;
                    t.requery();
                }
                HeaderAction::Columns => self.columns_dlg = true,
                HeaderAction::CopyColumn(c) => t.start_copy_column(c),
                HeaderAction::DateFormat(c) => open_datefmt = Some(c),
                HeaderAction::Dupes(c, m, s) => {
                    t.dupes.set(c, m, s);
                    t.repaint_cells();
                }
            }
        }
        self.copy_as_headers = copy_as_headers;
        let mut look_up = None;
        if let Some(a) = cell_action {
            match a {
                CellAction::Around(m, choice) => around::open(t, m, choice),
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
                        // Cancel leaves the row as it was: tagged on Save.
                        self.note_edit = Some(NoteEdit::new(t, r));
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
                CellAction::Iocs(row, c) => {
                    if let Some(r) = t.row_at(row)
                        && let Ok(f) = t.table.row_fields(r as u64)
                    {
                        look_up = f.get(c).map(|v| (c, v.clone()));
                    }
                }
                CellAction::ForhuntShow(row) => {
                    if let Some(r) = t.row_at(row) {
                        match forhunt_show_command(t, r, &evidence) {
                            Some(Ok(cmd)) => {
                                ui.ctx().copy_text(cmd);
                                t.status = Some("Copied forhunt command".into());
                            }
                            Some(Err(e)) => t.status = Some(e),
                            None => {}
                        }
                    }
                }
            }
        }
        if let Some((c, v)) = look_up {
            self.iocs_of(c, &v);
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
        let Some(t) = self.tab_ref() else { return };
        let path = t.path.clone();
        // Typed text and ticks survive a second click on the same funnel.
        if self
            .filter_edit
            .as_ref()
            .is_some_and(|f| f.path == path && f.col == c)
        {
            return;
        }
        // On a time column the question is a period.
        let time = t.ready() && matches!(t.kind(c), fhv_engine::columns::Kind::Time(_));
        self.filter_edit = Some(FilterEdit {
            path,
            col: c,
            op: if time { "between" } else { "contains" }.into(),
            a: String::new(),
            b: String::new(),
            list: String::new(),
            value_search: String::new(),
            values: None,
            checked: Vec::new(),
            touched: false,
            counted: 0,
            order: ValueOrder::Common,
            focus: true,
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
        // Value list, once the column index exists (it may not when the
        // editor is opened during indexing). Counts are those of the view,
        // taken again when it changes; ticks not applied yet are kept.
        if (fe.values.is_none() || fe.counted != t.view_gen())
            && t.ready()
            && t.job.is_none()
            && let Some(ci) = t.table.column_index()
        {
            let v = value_counts(&ci, c, Some(&t.view.rows)).unwrap_or_default();
            if !fe.touched {
                let f = &t.filters[c];
                fe.checked = v.iter().map(|(val, _)| f.keeps_value(val)).collect();
            }
            fe.values = Some(v);
            fe.counted = t.view_gen();
            fe.shown_for = None;
        }
        if fe.at.is_none() {
            fe.at = ctx
                .pointer_latest_pos()
                .map(|p| p + egui::vec2(-24.0, 14.0))
                .or(Some(egui::pos2(200.0, 150.0)));
        }
        let tz_note = (!self.tz.is_utc()).then(|| self.tz.name.clone());
        let mut changed = false;
        let title = format!("Filter: {}", t.table.columns[c]);
        let open = Dialog::new(&title, 400.0)
            .id(egui::Id::unique(("filter-edit", c)))
            .at(fe.at)
            .show(ctx, |ui| {
                ui.set_width(400.0);
                let f = &mut t.filters[c];
                changed |= filter_conditions(ui, f, fe);
                changed |= filter_add(ui, f, fe);
                let mut hint = String::from(
                    "Dates: 2024-03-11 10:00:00, ISO 8601 or the column's own format; <= and \
                     between include the whole day / minute / second written. Numbers compare \
                     numerically.",
                );
                if let Some(z) = &tz_note {
                    hint.push_str(&format!(
                        " Times without an offset (>, <, between) are read in {z}, like the \
                         times shown. Text operators (contains, equals, regex, lists) match the \
                         UTC values in the file."
                    ));
                }
                if matches!(fe.op.as_str(), ">" | ">=" | "<" | "<=" | "between")
                    || tz_note.is_some()
                {
                    widgets::hint(ui, hint);
                }
                ui.separator();
                changed |= filter_values(ui, f, fe);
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
        let (search, drag) = (&mut self.columns_search, &mut self.columns_drag);
        let open = Dialog::new("Columns", 360.0).height(520.0).show(ctx, |ui| {
            ui.add(
                egui::TextEdit::singleline(search)
                    .hint_text("find a column")
                    .desired_width(f32::INFINITY),
            );
            let hidden: Vec<usize> = (0..t.table.columns.len())
                .filter(|c| !t.order.contains(c))
                .collect();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!hidden.is_empty(), egui::Button::new("Show all"))
                    .clicked()
                {
                    for c in 0..t.table.columns.len() {
                        if !t.group_hidden.contains_key(&c) {
                            crate::colorder::show(&mut t.order, &mut t.hidden_after, c);
                        }
                    }
                }
                if ui
                    .add_enabled(!t.order.is_sorted(), egui::Button::new("Reset order"))
                    .on_hover_text("back to the order of the file; hidden columns stay hidden")
                    .clicked()
                {
                    t.order.sort_unstable();
                }
                ui.label(
                    RichText::new(match hidden.len() {
                        0 => plural(t.order.len() as u64, "column"),
                        n => format!("{} shown, {n} hidden", t.order.len()),
                    })
                    .weak(),
                );
            });
            ui.separator();
            let needle = search.trim().to_lowercase();
            let found = |name: &str| needle.is_empty() || name.to_lowercase().contains(&needle);
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    // Visible columns in order, then the hidden ones.
                    let mut moved: Option<(usize, usize)> = None;
                    let mut hide: Option<usize> = None;
                    let n = t.order.len();
                    let row_h = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
                    for (i, &c) in t.order.iter().enumerate() {
                        let name = &t.table.columns[c];
                        if !found(name) {
                            continue;
                        }
                        // Named by column, not by place: a drag keeps its row.
                        let row = ui.push_id(("col", c), |ui| {
                            ui.horizontal(|ui| {
                                let side = ui.spacing().interact_size.y;
                                let (rect, h) = ui.allocate_exact_size(
                                    egui::vec2(16.0, side),
                                    egui::Sense::drag(),
                                );
                                widgets::draw_icon(
                                    ui.painter(),
                                    Icon::Grip,
                                    rect.center(),
                                    11.0,
                                    ui.visuals().weak_text_color(),
                                );
                                widgets::grab_cursor(ui, &h);
                                let h = h.on_hover_text("drag to move");
                                if h.drag_started() {
                                    *drag = Some(c);
                                }
                                if h.dragged()
                                    && needle.is_empty()
                                    && let Some(p) = h.interact_pointer_pos()
                                {
                                    let steps = ((p.y - rect.center().y) / row_h).round() as i64;
                                    let to = (i as i64 + steps).clamp(0, n as i64 - 1) as usize;
                                    if to != i {
                                        moved = Some((i, to));
                                    }
                                }
                                if h.drag_stopped() {
                                    *drag = None;
                                }
                                let mut on = true;
                                let w = (ui.available_width() - 2.0 * side - 20.0).max(40.0);
                                let shown = ui
                                    .scope(|ui| {
                                        ui.set_max_width(w);
                                        ui.checkbox(&mut on, name)
                                    })
                                    .inner;
                                if shown.changed() && !on {
                                    hide = Some(c);
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 0.0;
                                        let mut arrow = |ui: &mut Ui, icon, label: &str, to| {
                                            ui.add_enabled_ui(to != i, |ui| {
                                                if widgets::icon_button(ui, icon, label, "")
                                                    .clicked()
                                                {
                                                    moved = Some((i, to));
                                                }
                                            });
                                        };
                                        let down = (i + 1).min(n - 1);
                                        arrow(ui, Icon::Down, "Move down", down);
                                        arrow(ui, Icon::Up, "Move up", i.saturating_sub(1));
                                    },
                                );
                            })
                            .response
                            .rect
                        });
                        if *drag == Some(c) {
                            ui.painter().rect_stroke(
                                row.inner.expand2(egui::vec2(2.0, 1.0)),
                                3.0,
                                ui.visuals().widgets.hovered.bg_stroke,
                                egui::StrokeKind::Inside,
                            );
                        }
                    }
                    if let Some((a, b)) = moved {
                        let c = t.order.remove(a);
                        t.order.insert(b, c);
                    }
                    if let Some(c) = hide {
                        crate::colorder::hide(&mut t.order, &mut t.hidden_after, c);
                    }
                    if hidden.iter().any(|&c| found(&t.table.columns[c])) {
                        widgets::section(ui, "Hidden");
                    }
                    for c in hidden {
                        let name = &t.table.columns[c];
                        if !found(name) {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            ui.add_space(16.0 + ui.spacing().item_spacing.x);
                            let mut on = false;
                            if t.group_hidden.contains_key(&c) {
                                let text = format!("{name} (shown as a group level)");
                                ui.add_enabled(false, egui::Checkbox::new(&mut on, text));
                            } else if ui.checkbox(&mut on, name).changed() && on {
                                crate::colorder::show(&mut t.order, &mut t.hidden_after, c);
                            }
                        });
                    }
                });
        });
        if !open {
            self.columns_dlg = false;
            self.columns_search.clear();
            self.columns_drag = None;
        }
    }

    fn export_window(&mut self, ctx: &egui::Context) {
        let Some(dlg) = &mut self.export_dlg else {
            return;
        };
        let Some(t) = self.tabs.get_mut(self.active) else {
            self.export_dlg = None;
            return;
        };
        let (ntags, ncols) = (t.tags.len() as u64, t.order.len() as u64);
        let selected = crate::copyfmt::summary(t);
        // A choice that has no rows (any more) falls back to the view.
        dlg.tagged &= ntags > 0;
        // One cell is a selection too; none cannot be picked.
        let can_select = dlg.selection || crate::copyfmt::selection_rows(t).is_some();
        let (mut go, mut cancel) = (false, false);
        let open = Dialog::new("Export rows", 420.0).show(ctx, |ui| {
            let mut which = (dlg.tagged, dlg.selection);
            widgets::section(ui, "Rows");
            ui.radio_value(
                &mut which,
                (false, false),
                format!("Rows in the current view ({})", fmt_n(t.view.len())),
            )
            .on_hover_text("filtered and sorted as on screen");
            ui.add_enabled_ui(ntags > 0, |ui| {
                ui.radio_value(
                    &mut which,
                    (true, false),
                    match ntags {
                        0 => "Tagged rows only".to_string(),
                        n => format!("Tagged rows only ({})", fmt_n(n)),
                    },
                )
                .on_hover_text("the tagged rows of the current view")
                .on_disabled_hover_text("no row is tagged");
            });
            let label = match &selected {
                Some(s) => format!("Selection ({})", s.to_lowercase()),
                None => "Selection".into(),
            };
            ui.add_enabled_ui(can_select, |ui| {
                ui.radio_value(&mut which, (false, true), label)
                    .on_hover_text(
                        "the selected rows, or the rows and columns of the selected cells",
                    )
                    .on_disabled_hover_text("select cells or rows in the grid first");
            });
            (dlg.tagged, dlg.selection) = which;
            widgets::section(ui, "Format");
            ui.horizontal(|ui| {
                ui.radio_value(&mut dlg.jsonl, false, "CSV");
                ui.radio_value(&mut dlg.jsonl, true, "JSONL");
            });
            ui.add_space(4.0);
            widgets::hint(
                ui,
                format!(
                    "Visible columns ({}), in display order. UTF-8, LF line ends; bytes that \
                     are not valid UTF-8 become U+FFFD.",
                    fmt_n(ncols)
                ),
            );
            (go, cancel) = widgets::buttons(ui, "Export…", true);
        });
        let open = open && !cancel;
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
                        _ => t.status = Some("Not exported: nothing selected".into()),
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
            let (mut go, mut cancel) = (false, false);
            let d = delim_of(delim);
            let open = Dialog::new("Reopen with options", 420.0).show(ctx, |ui| {
                let name = path.file_name().unwrap_or(path.as_os_str());
                ui.add(egui::Label::new(name.to_string_lossy()).truncate())
                    .on_hover_text(path.display().to_string());
                ui.add_space(4.0);
                ui.checkbox(header, "First row is a header");
                ui.horizontal(|ui| {
                    ui.label("Delimiter");
                    for (v, name) in [
                        (",", "Comma"),
                        (";", "Semicolon"),
                        ("tab", "Tab"),
                        ("|", "Pipe"),
                    ] {
                        ui.selectable_value(delim, v.to_string(), name);
                    }
                    ui.label("Other");
                    ui.add(egui::TextEdit::singleline(delim).desired_width(34.0));
                });
                if d.is_none() {
                    ui.colored_label(ui.visuals().warn_fg_color, "One character, or tab.");
                }
                (go, cancel) = widgets::buttons(ui, "Reopen", d.is_some());
            });
            if go && let Some(d) = d {
                let (path, header) = (path.clone(), *header);
                self.reopen_dlg = None;
                if let Some(i) = self.tabs.iter().position(|t| t.path == path) {
                    self.ask_reopen(i, header, d);
                }
            } else if !open || cancel {
                self.reopen_dlg = None;
            }
        }
        self.goto_dialog(ctx);
        if let Some(t) = self.tab() {
            around::ask_dialog(ctx, t);
        }
        self.note_dialog(ctx);
        if let Some(text) = &mut self.evidence_dlg {
            let (mut save, mut cancel) = (false, false);
            let open = Dialog::new("forhunt evidence path", 440.0).show(ctx, |ui| {
                ui.label("Used in copied `forhunt show <id> -p <evidence>` commands.");
                let r = ui.add(
                    egui::TextEdit::singleline(text)
                        .hint_text("folder or file given to forhunt")
                        .desired_width(f32::INFINITY),
                );
                let enter = widgets::enter(ui, &r);
                (save, cancel) = widgets::buttons(ui, "Save", true);
                save |= enter;
            });
            if save {
                self.settings.evidence = text.clone();
                self.settings.save();
            }
            if save || cancel || !open {
                self.evidence_dlg = None;
            }
        }
        if self.help {
            self.help = shortcuts_dialog(ctx);
        }
        for (title, text) in [("Error", &mut self.error), ("Warning", &mut self.warning)] {
            let Some(e) = text else { continue };
            let mut ok = false;
            let open = Dialog::new(title, 480.0).show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(360.0)
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(e.as_str()).selectable(true).wrap());
                    });
                ui.add_space(6.0);
                widgets::right(ui, |ui| {
                    ok = ui.add(widgets::primary(ui, "OK")).clicked();
                    if ui.button("Copy text").clicked() {
                        ui.ctx().copy_text(e.clone());
                    }
                });
            });
            if ok || !open {
                *text = None;
            }
        }
    }

    fn goto_dialog(&mut self, ctx: &egui::Context) {
        let Some(g) = &mut self.goto else { return };
        let Some(t) = self.tabs.get_mut(self.active) else {
            self.goto = None;
            return;
        };
        let what = match t.num_col() {
            Some(c) => format!("row number ({} column)", t.table.columns[c]),
            None if t.show_hash() => "row number (# column)".to_string(),
            None => "row number (file row)".to_string(),
        };
        let (mut go, mut cancel) = (false, false);
        let open = Dialog::new("Go to row", 300.0).show(ctx, |ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut g.text)
                    .hint_text(what)
                    .desired_width(f32::INFINITY),
            );
            if !std::mem::replace(&mut g.focused, true) {
                r.request_focus();
            }
            if r.changed() {
                g.error = None;
            }
            let enter = widgets::enter(ui, &r);
            if let Some(e) = &g.error {
                ui.colored_label(ui.visuals().warn_fg_color, e);
            }
            (go, cancel) = widgets::buttons(ui, "Go", !g.text.trim().is_empty());
            go |= enter;
        });
        if go {
            match g.text.trim().replace(['_', ',', ' '], "").parse::<u64>() {
                Err(_) => g.error = Some("A row number, like 1200.".into()),
                Ok(n) => match t
                    .row_of_number(n)
                    .and_then(|r| t.view.position_of(r))
                    .map(|p| t.reveal_pos(p))
                {
                    Some(p) => {
                        t.grid.selected = Some(p);
                        grid::scroll_to(&mut t.grid, p);
                        t.status = None;
                        self.goto = None;
                        return;
                    }
                    None => g.error = Some(format!("Row {n} is not in the current view")),
                },
            }
            // Type again at once.
            g.focused = false;
        } else if !open || cancel {
            self.goto = None;
        }
    }

    fn note_dialog(&mut self, ctx: &egui::Context) {
        let Some(n) = &mut self.note_edit else { return };
        // The tab the row is in, whichever one is in front now.
        let Some(t) = self.tabs.iter_mut().find(|t| t.path == n.path) else {
            self.note_edit = None;
            return;
        };
        let title = format!("Note for row {}", t.row_number(n.row));
        let (mut save, mut cancel) = (false, false);
        let key = widgets::cmd(ctx, Key::Enter);
        let open = Dialog::new(&title, 400.0)
            .id(egui::Id::unique("fhv-note"))
            .show(ctx, |ui| {
                ui.label(RichText::new(t.title()).weak());
                let r = ui.add(
                    egui::TextEdit::multiline(&mut n.text)
                        .hint_text("why this row matters")
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                if std::mem::take(&mut n.focus) {
                    r.request_focus();
                }
                widgets::hint(ui, format!("Saving tags the row. {key} saves."));
                (save, cancel) = widgets::buttons(ui, "Save", true);
                save |= ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Enter));
            });
        if save {
            t.set_note(n.row, n.text.trim_end().to_string());
        }
        if save || cancel || !open {
            self.note_edit = None;
        }
    }

    /// Saves tab `i`'s session to a file the user picks; true once written.
    fn save_session(&mut self, i: usize) -> bool {
        let Some(t) = self.tabs.get(i) else {
            return false;
        };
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
                return false;
            }
            let r = serde_json::to_vec_pretty(&s)
                .map_err(|e| e.to_string())
                .and_then(|b| crate::settings::write_atomic(&p, &b).map_err(|e| e.to_string()));
            match r {
                Ok(()) => {
                    let t = &mut self.tabs[i];
                    t.tags_unsaved = false;
                    t.status = Some(format!("Session saved to {}", p.display()));
                    return true;
                }
                Err(e) => self.error = Some(format!("{}: {e}", p.display())),
            }
        }
        false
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
        let cached = session::in_cache(&s.file, &self.cache_dir);
        match &s.source {
            Some(src) if !s.file.is_file() => return self.convert_again(s, src),
            None if cached && !s.file.is_file() => {
                return self.say_error(format!(
                    "{}: this copy of the evidence is no longer in the cache, and the session was \
                     saved by a version that did not note which evidence it is. Open the evidence, \
                     then load the session again.",
                    s.file.display()
                ));
            }
            _ => {}
        }
        // The session is of a table: a log that was opened as text must not
        // become a new timeline without its tags.
        if !self.open_table(&s.file, s.dialect) {
            return;
        }
        match &s.source {
            Some(src) => {
                for p in &src.inputs {
                    self.settings.add_recent(p.clone());
                }
            }
            None => self.settings.add_recent(s.file.clone()),
        }
        self.settings.save();
        // Open already, and split another way.
        if let Some(d) = s.dialect
            && let Some(t) = self.tabs.get(self.active)
            && (t.table.dialect.header, t.table.dialect.delim) != (d.header, d.delim)
        {
            self.reopen_as(self.active, d);
        }
        if cached && s.source.is_none() && self.tabs[self.active].inputs.is_empty() {
            self.say_warning(
                "This session was saved by a version that did not note which evidence the file \
                 comes from: exports into the evidence are not refused. Open the evidence, then \
                 load the session and save it again."
                    .into(),
            );
        }
        self.restore(s, &s.file);
    }

    /// The CSV of the session is gone from the cache: makes it again.
    fn convert_again(&mut self, s: &session::Session, src: &session::Source) {
        if let Some(p) = src.inputs.iter().find(|p| !p.exists()) {
            return self.say_error(format!(
                "{}: not found. The session is of this evidence, which has to be read again: put \
                 it back at this place, then load the session.",
                p.display()
            ));
        }
        let mut c = Conversion::spawn(src.opened_by, src.inputs.clone(), &self.cache_dir);
        c.session = Some(Box::new(s.clone()));
        self.conversions.push(c);
    }

    fn restore_converted(&mut self, c: &Conversion, all: Vec<Converted>) {
        let Some((s, src)) = c
            .session
            .as_ref()
            .and_then(|s| Some((s, s.source.as_ref()?)))
        else {
            return;
        };
        let both = all.len() > 1;
        match all.into_iter().find(|d| d.reader == src.reader) {
            Some(done) => {
                let csv = done.csv.clone();
                self.open_converted(c, done, both);
                self.restore(s, &csv);
            }
            None => self.say_error(format!(
                "{}: the evidence no longer holds what the session is of",
                src.evidence
            )),
        }
    }

    /// Applies a session to the tab of `path`.
    fn restore(&mut self, s: &session::Session, path: &Path) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.path == path) {
            if let Some(src) = &s.source {
                t.origin = Some((src.name.clone(), src.evidence.clone()));
                t.inputs = src.inputs.clone();
                t.readers = Some((src.opened_by, src.reader));
            }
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
                self.say_warning(format!(
                    "Session of {}:\n{}",
                    file_label(path),
                    warn.join("\n")
                ));
            }
        }
    }

    fn export_forhunt_ids(&mut self) {
        let Some(t) = self.tab() else { return };
        if !t.disk_allows("Not exported") {
            return;
        }
        let Some(c) = forhunt_col(t) else { return };
        if t.tags.is_empty() {
            self.error = Some("No tagged rows".into());
            return;
        }
        let mut out = String::new();
        for (&r, note) in &t.tags {
            let f = match t.table.row_fields(r as u64) {
                Ok(f) => f,
                Err(e) => {
                    self.error = Some(format!(
                        "Nothing exported: row {} cannot be read: {e}",
                        fmt_n(r as u64 + 1)
                    ));
                    return;
                }
            };
            let id = f.get(c).cloned().unwrap_or_default();
            if note.is_empty() {
                out.push_str(&format!("{id}\n"));
            } else {
                out.push_str(&format!("{id}\t{}\n", note.replace(['\n', '\t'], " ")));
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
    /// By file position / by Sigma level: true = descending.
    SortRows(bool),
    SortSigma(bool),
    TaggedOnly,
    Columns,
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
    enabled: bool,
    default: crate::copyfmt::Format,
    as_headers: &mut bool,
) -> Option<(Option<crate::copyfmt::Format>, bool)> {
    let mut pick = None;
    let ctx = ui.ctx().clone();
    let key = |m| widgets::keys(&ctx, m, Key::C);
    let tip = format!(
        "the column names, then the selected cells, as {}",
        default.label()
    );
    let copy = key(Modifiers::COMMAND);
    if widgets::entry(ui, enabled, "Copy with headers", &copy, &tip) {
        pick = Some((None, true));
    }
    let values = key(Modifiers::COMMAND | Modifiers::ALT);
    let tip = "the selected cells without the column names";
    if widgets::entry(ui, enabled, "Copy values", &values, tip) {
        pick = Some((None, false));
    }
    ui.add_enabled_ui(enabled, |ui| {
        widgets::menu_button(ui, "Copy as", |ui| {
            for f in crate::copyfmt::Format::ALL {
                let label = if f == default {
                    format!("{}  (default)", f.label())
                } else {
                    f.label().to_string()
                };
                if widgets::item(ui, &label) {
                    pick = Some((Some(f), *as_headers));
                }
            }
            ui.separator();
            ui.checkbox(as_headers, "With headers")
                .on_hover_text("start with the column names");
        });
    });
    pick
}

/// Box of a filter-row field, drawn around the text and its button. The
/// closure lights its outline once the focus is known.
fn filter_field(ui: &Ui, rect: egui::Rect) -> impl Fn(&Ui, bool) + use<> {
    let v = ui.visuals();
    let (rest, focus) = (v.widgets.inactive.bg_stroke, v.widgets.hovered.bg_stroke);
    ui.painter().rect(
        rect,
        3.0,
        v.text_edit_bg_color(),
        rest,
        egui::StrokeKind::Inside,
    );
    move |ui: &Ui, on: bool| {
        if on {
            ui.painter()
                .rect_stroke(rect, 3.0, focus, egui::StrokeKind::Inside);
        }
    }
}

/// Conditions of a column, each with its ×; and / or between them.
fn filter_conditions(ui: &mut Ui, f: &mut ColFilter, fe: &mut FilterEdit) -> bool {
    let mut changed = false;
    let line = |ui: &mut Ui, text: String| {
        ui.horizontal(|ui| {
            let del = widgets::icon_button(ui, Icon::Close, "Remove condition", "remove").clicked();
            ui.add(egui::Label::new(text).truncate());
            del
        })
        .inner
    };
    if let Some(op) = &f.values
        && line(ui, format!("values {}", op_text(op)))
    {
        f.values = None;
        fe.values = None;
        fe.touched = false;
        changed = true;
    }
    let mut del = None;
    for (i, op) in f.conds.iter().enumerate() {
        if line(ui, op_text(op)) {
            del = Some(i);
        }
    }
    if let Some(i) = del {
        f.conds.remove(i);
        changed = true;
    }
    if f.conds.len() > 1 {
        ui.horizontal(|ui| {
            changed |= ui
                .radio_value(&mut f.any, false, "Match all")
                .on_hover_text("rows meeting every condition")
                .changed();
            changed |= ui
                .radio_value(&mut f.any, true, "Match any")
                .on_hover_text("rows meeting at least one")
                .changed();
        });
    }
    if !f.conds.is_empty() || f.values.is_some() {
        ui.separator();
    }
    changed
}

/// "Add a condition": operator, value(s), Add (or Enter).
fn filter_add(ui: &mut Ui, f: &mut ColFilter, fe: &mut FilterEdit) -> bool {
    let mut changed = false;
    let list_op = matches!(fe.op.as_str(), "in list" | "not in list");
    let blank_op = matches!(fe.op.as_str(), "is blank" | "is not blank");
    let list: Vec<String> = fe
        .list
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    // An empty value would match everything, or nothing.
    let ready = blank_op
        || if list_op {
            !list.is_empty()
        } else {
            !fe.a.is_empty() && (fe.op != "between" || !fe.b.is_empty())
        };
    let mut add = false;
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("op")
            .width(104.0)
            .selected_text(fe.op.clone())
            .show_ui(ui, |ui| {
                for o in OPS {
                    ui.selectable_value(&mut fe.op, o.to_string(), *o);
                }
            });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            add = ui.add_enabled(ready, egui::Button::new("Add")).clicked();
            if list_op || blank_op {
                return;
            }
            let two = fe.op == "between";
            let w = if two {
                (ui.available_width() - 40.0) / 2.0
            } else {
                ui.available_width()
            };
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let a = ui.add(
                    egui::TextEdit::singleline(&mut fe.a)
                        .hint_text(if two { "from" } else { "value" })
                        .desired_width(w - 10.0),
                );
                if std::mem::take(&mut fe.focus) {
                    a.request_focus();
                }
                add |= widgets::enter(ui, &a);
                if two {
                    ui.label("and");
                    let b = ui.add(
                        egui::TextEdit::singleline(&mut fe.b)
                            .hint_text("to")
                            .desired_width(w - 10.0),
                    );
                    add |= widgets::enter(ui, &b);
                }
            });
        });
    });
    if list_op {
        ui.add(
            egui::TextEdit::multiline(&mut fe.list)
                .hint_text("one value per line (paste a list)")
                .desired_rows(4)
                .desired_width(f32::INFINITY),
        );
    }
    if add && ready {
        f.conds.push(match fe.op.as_str() {
            "in list" => Op::In(list),
            "not in list" => Op::NotIn(list),
            op => make_op(op, &fe.a, &fe.b),
        });
        fe.a.clear();
        fe.b.clear();
        fe.list.clear();
        fe.focus = true;
        changed = true;
    }
    changed |= ui
        .checkbox(&mut f.case_sensitive, "Case sensitive")
        .changed();
    changed
}

/// The column's values with their counts, to tick.
fn filter_values(ui: &mut Ui, f: &mut ColFilter, fe: &mut FilterEdit) -> bool {
    let values = match &fe.values {
        Some(v) if !v.is_empty() => v,
        Some(_) => {
            widgets::hint(ui, "No value list: too many distinct values.");
            return false;
        }
        None => {
            widgets::hint(ui, "Value list available once indexing finishes.");
            return false;
        }
    };
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(format!(
            "Values ({}, counts in view)",
            fmt_n(values.len() as u64)
        ));
        ui.add(
            egui::TextEdit::singleline(&mut fe.value_search)
                .hint_text("search values")
                .desired_width(f32::INFINITY),
        );
    });
    ui.horizontal(|ui| {
        for (label, on) in [("All", true), ("None", false)] {
            if ui
                .small_button(label)
                .on_hover_text("tick / untick the values listed")
                .clicked()
            {
                for &i in &fe.shown {
                    fe.checked[i] = on;
                }
                fe.touched = true;
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.selectable_value(&mut fe.order, ValueOrder::Name, "A→Z");
            ui.selectable_value(&mut fe.order, ValueOrder::Rare, "Rarest")
                .on_hover_text("values seen the least first: what stands out");
            ui.selectable_value(&mut fe.order, ValueOrder::Common, "Most common");
        });
    });
    let want = (fe.value_search.clone(), fe.order);
    if fe.shown_for.as_ref() != Some(&want) {
        let needle = fe.value_search.to_lowercase();
        fe.shown = (0..values.len())
            .filter(|&i| needle.is_empty() || values[i].0.to_lowercase().contains(&needle))
            .collect();
        // Values absent from the view stay last: they are not "rare" in it.
        fe.shown.sort_by(|&a, &b| {
            let ((va, na), (vb, nb)) = (&values[a], &values[b]);
            let by_name = || va.to_lowercase().cmp(&vb.to_lowercase());
            match fe.order {
                ValueOrder::Name => by_name(),
                ValueOrder::Common => nb.cmp(na).then_with(by_name),
                ValueOrder::Rare => (*na == 0, na).cmp(&(*nb == 0, nb)).then_with(by_name),
            }
        });
        fe.shown_for = Some(want);
    }
    // Only the visible part of the list is laid out. In a low window it
    // leaves room for the conditions above it and the button below.
    let row_h = ui.spacing().interact_size.y;
    let above = 330.0 + f.conds.len() as f32 * (row_h + ui.spacing().item_spacing.y);
    let room = ui.ctx().content_rect().height() - above;
    egui::ScrollArea::vertical()
        .max_height(room.clamp(80.0, 260.0))
        .auto_shrink([false, true])
        .show_rows(ui, row_h, fe.shown.len(), |ui, range| {
            for &i in &fe.shown[range] {
                let (v, n) = &values[i];
                let label = if v.is_empty() {
                    "(blank)".to_string()
                } else {
                    grid::display_text(v).into_owned()
                };
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(fmt_n(*n)).weak());
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            // A row extends by default: over the count, and the
                            // window would widen to fit the value.
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                            let mut r = ui.add(egui::Checkbox::new(
                                &mut fe.checked[i],
                                egui::AtomExt::atom_shrink(label.as_str(), true),
                            ));
                            if r.intrinsic_size()
                                .is_some_and(|s| s.x > r.rect.width() + 0.5)
                            {
                                r = r.on_hover_text(label.as_str());
                            }
                            fe.touched |= r.changed();
                            let name = format!("{label}   ({})", fmt_n(*n));
                            ui.ctx().accesskit_node_builder(r.id, |n| n.set_label(name));
                        });
                    });
                });
            }
        });
    ui.add_space(4.0);
    widgets::right(ui, |ui| {
        if ui
            .add_enabled(fe.touched, widgets::primary(ui, "Apply value selection"))
            .on_disabled_hover_text("tick or untick values first")
            .clicked()
        {
            // Exact values: the shorter list selects the same rows.
            f.set_values(
                values
                    .iter()
                    .zip(&fe.checked)
                    .map(|(v, c)| (v.0.as_str(), *c)),
            );
            fe.touched = false;
            changed = true;
        }
        let ticked = fe.checked.iter().filter(|c| **c).count();
        ui.label(
            RichText::new(format!(
                "{} of {} ticked",
                fmt_n(ticked as u64),
                fmt_n(values.len() as u64)
            ))
            .weak(),
        );
    });
    changed
}

/// Keyboard shortcuts by task, in two columns.
fn shortcuts_dialog(ctx: &egui::Context) -> bool {
    let c = |k| widgets::cmd(ctx, k);
    let m = |m, k| widgets::keys(ctx, Modifiers::COMMAND | m, k);
    let mac = ctx.os() == egui::os::OperatingSystem::Mac;
    let held = if mac { "Cmd" } else { "Ctrl" };
    let s = |x: &str| x.to_string();
    let groups: [(&str, Vec<(String, &str)>); 5] = [
        (
            "Files",
            vec![
                (c(Key::O), "open files"),
                (c(Key::W), "close tab"),
                (s("Ctrl+Tab"), "next tab (Shift: previous)"),
                (c(Key::Comma), "settings"),
            ],
        ),
        (
            "Find",
            vec![
                (c(Key::F), "search every column"),
                (s("F3 / Shift+F3"), "next / previous match"),
                (c(Key::L), "query bar"),
                (c(Key::G), "go to row"),
                (
                    c(around::KEY),
                    "events around the selected row's time (Shift: back)",
                ),
                (s("Click header"), "sort (again: descending, then off)"),
                (s("Shift+click header"), "add a sort column"),
            ],
        ),
        (
            "Move and select",
            vec![
                (s("Arrows, PgUp/PgDn"), "move selection"),
                (format!("{held}+Home / End"), "first / last row"),
                (s("Click / drag"), "select a cell / a range of cells"),
                (s("Shift+click, arrows"), "extend the range"),
                (
                    format!("{held}+click / drag"),
                    "add or remove cells and ranges",
                ),
                (c(Key::A), "select all cells"),
                (
                    s("Row gutter (left edge)"),
                    "select rows: click, Shift, drag",
                ),
            ],
        ),
        (
            "Tag and copy",
            vec![
                (c(Key::T), "tag / untag the selected rows"),
                (
                    c(Key::C),
                    "copy the selection with its column names (one cell: its value)",
                ),
                (m(Modifiers::ALT, Key::C), "copy the values only"),
                (m(Modifiers::SHIFT, Key::C), "copy the row as JSON"),
                (s("Right click"), "header, cell and field menus"),
                (s("Enter"), "IOCs tab: show the events of the selected IOCs"),
            ],
        ),
        (
            "View",
            vec![
                (c(Key::D), "show / hide the detail pane"),
                (m(Modifiers::SHIFT, Key::D), "run Sigma detection"),
                (
                    format!("{} / {}", c(Key::Equals), c(Key::Minus)),
                    "larger / smaller grid font",
                ),
                (c(Key::Num0), "default grid font size"),
                (format!("{held}+wheel"), "grid font size"),
                (s("Esc"), "close the dialog, or cancel what is running"),
            ],
        ),
    ];
    Dialog::new("Keyboard shortcuts", 820.0).show(ctx, |ui| {
        let col = |ui: &mut Ui, groups: &[(&str, Vec<(String, &str)>)]| {
            for (title, keys) in groups {
                widgets::section(ui, title);
                egui::Grid::new(("keys", *title))
                    .num_columns(2)
                    .min_col_width(130.0)
                    .max_col_width(240.0)
                    .spacing([12.0, 5.0])
                    .show(ui, |ui| {
                        for (k, v) in keys {
                            // The same width in every group: one column.
                            ui.horizontal(|ui| {
                                ui.set_min_width(140.0);
                                ui.label(RichText::new(k).color(ui.visuals().hyperlink_color));
                            });
                            ui.label(*v);
                            ui.end_row();
                        }
                    });
                ui.add_space(6.0);
            }
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            if ui.available_width() < 700.0 {
                col(ui, &groups);
                return;
            }
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(395.0);
                    col(ui, &groups[..3]);
                });
                ui.vertical(|ui| {
                    ui.set_width(395.0);
                    col(ui, &groups[3..]);
                });
            });
        });
    })
}

impl NoteEdit {
    fn new(t: &Tab, row: u32) -> NoteEdit {
        NoteEdit {
            path: t.path.clone(),
            row,
            text: t.tags.get(&row).cloned().unwrap_or_default(),
            focus: true,
        }
    }
}

enum CellAction {
    /// Events around a time.
    Around(around::Moment, around::Choice),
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
    /// The IOCs of a cell, in the IOCs tab.
    Iocs(u64, usize),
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
            "Not a forhunt id: {:?}",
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

/// Something hides rows of the file.
pub(crate) fn filtered(t: &Tab) -> bool {
    t.filters.iter().any(ColFilter::is_active)
        || t.query.residual.is_some()
        || t.sigma.focus.is_some()
        || t.iocs.focus.is_some()
        || t.sigma.col_filter_rows().is_some()
        || t.tagged_only
        || t.bad_only
        || (t.search_filter && !t.search.is_empty())
}

pub(crate) fn clear_filters(t: &mut Tab) {
    for f in &mut t.filters {
        *f = ColFilter::default();
    }
    crate::querybar::set_residual(t, None);
    t.tagged_only = false;
    t.bad_only = false;
    t.sigma.set_focus(None);
    t.iocs.focus = None;
    t.sigma.clear_col_text();
    // The search text is a filter too; the "only matches" box keeps the
    // user's choice (D-040).
    if t.search_filter {
        t.search.clear();
    }
    t.requery();
}

/// `3 notes`, `1 note`.
pub fn plural(n: u64, what: &str) -> String {
    format!("{} {what}{}", fmt_n(n), if n == 1 { "" } else { "s" })
}

/// Adds a message to a box, unless it is there already.
fn add_text(to: &mut Option<String>, text: String) {
    match to {
        Some(t) if t.contains(&text) => {}
        Some(t) => *t = format!("{t}\n\n{text}"),
        None => *to = Some(text),
    }
}

/// File name, then its folder: recent files are told apart by both.
fn file_label(p: &Path) -> String {
    match (p.file_name(), p.parent().and_then(Path::file_name)) {
        (Some(f), Some(d)) => format!("{}  ({})", f.to_string_lossy(), d.to_string_lossy()),
        _ => p.display().to_string(),
    }
}

/// Entries of the display time zone menus.
fn tz_entries(ui: &mut Ui, cur: &str) -> Option<&'static str> {
    let mut out = None;
    widgets::menu_title(ui, "Display only: the data is not changed");
    for z in tz::COMMON {
        if ui.radio(cur == *z, *z).clicked() {
            out = Some(*z);
            ui.close();
        }
    }
    out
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
    let fg = if note.is_empty() {
        colors.fg.0
    } else {
        th.warning.0
    };
    match widgets::chip(ui, &text, fg, colors.fg.0, colors.bg.0, negated, tip) {
        (_, true) => Chip::Remove,
        (true, _) => Chip::Invert,
        _ => Chip::None,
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

/// A long name with its middle left out: its start and its end (date,
/// extension) tell files apart.
fn shorten(name: &str, max: usize) -> String {
    let n = name.chars().count();
    if n <= max {
        return name.to_string();
    }
    let end = max / 3;
    let head: String = name.chars().take(max - end - 1).collect();
    let tail: String = name.chars().skip(n - end).collect();
    format!("{head}…{tail}")
}

fn fmt_bytes(n: u64) -> String {
    match n {
        n if n < 1 << 10 => plural(n, "byte"),
        n if n >= 1 << 30 => format!("{:.2} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n => format!("{:.1} KiB", n as f64 / 1024.0),
    }
}

/// While files are dragged over the window: what dropping them does.
fn drop_overlay(ctx: &egui::Context) {
    let n = ctx.input(|i| i.raw.hovered_files.len());
    if n == 0 {
        return;
    }
    let rect = ctx.content_rect();
    let v = ctx.global_style().visuals.clone();
    let p = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("fhv-drop"),
    ));
    p.rect_filled(rect, 0.0, v.panel_fill.gamma_multiply(0.85));
    p.rect_stroke(
        rect.shrink(12.0),
        8.0,
        egui::Stroke::new(2.0, v.hyperlink_color),
        egui::StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        format!("Drop to open {}", plural(n as u64, "item")),
        egui::FontId::proportional(20.0),
        v.strong_text_color(),
    );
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
        running |= self.poll_iocs();
        self.updates.poll();
        let mut clips = Vec::new();
        for t in &mut self.tabs {
            running |= t.poll(&tz);
            running |= crate::sigma::poll(t);
            t.set_rules(self.rules.clone());
            t.groups.new_collapsed = self.settings.group_collapsed;
            t.groups.new_sort = self.settings.group_sort;
            running |= crate::dupes::poll(t, self.settings.query_case_sensitive);
            clips.extend(t.clipboard.take());
            if let Some(n) = t.notice.take() {
                add_text(&mut self.warning, n);
            }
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
        self.guard_quit(&ctx);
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
            let front = self.iocs_front();
            if !front {
                egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
                self.changed_bar(ui);
            }
        }
        let front = self.iocs_front();
        if !front {
            egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        }
        let show_sigma = !front && self.tab_ref().is_some_and(|t| t.sigma.panel);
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
        if front {
            self.iocs_page(ui);
        } else if self.settings.detail_pane && !self.tabs.is_empty() {
            egui::Panel::right("detail")
                .resizable(true)
                .default_size((ui.available_width() * 0.36).clamp(260.0, 380.0))
                .min_size(240.0)
                .show(ui, |ui| {
                    // Keeps its width whatever it shows (an empty pane
                    // shrank to its minimum).
                    ui.set_min_width(ui.available_width());
                    self.detail_pane(ui)
                });
        } else if !self.tabs.is_empty() {
            // Closed: a strip at the right edge reopens it (#33).
            egui::Panel::right("detail_closed")
                .resizable(false)
                .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(4.0))
                .exact_size(34.0)
                .show(ui, |ui| {
                    let tip = format!("show the detail pane ({})", widgets::cmd(ui.ctx(), Key::D));
                    if widgets::icon_button(ui, Icon::Left, "Show detail pane", &tip).clicked() {
                        self.settings.detail_pane = true;
                        self.settings.save();
                    }
                });
        }
        if !front {
            egui::CentralPanel::default().show(ui, |ui| self.grid(ui));
        }
        self.filter_editor(&ctx);
        self.date_format_dialog(&ctx);
        self.columns_window(&ctx);
        self.export_window(&ctx);
        self.small_dialogs(&ctx);
        self.leave_dialog(&ctx);
        if self.updates.window(&ctx, &mut self.settings) {
            self.settings.save();
        }
        if crate::rules::window(
            &ctx,
            &mut self.rules_dlg,
            &mut self.settings,
            self.tabs.get(self.active),
            &self.tabs,
        ) {
            self.rules_changed();
        }

        drop_overlay(&ctx);

        let lib = &mut self.sigma;
        let (keys, fields) = (&mut self.iocs.keys, &mut self.iocs.fields);
        let mut settings_changed = false;
        let mut clear_cache = false;
        let (cache_dir, cache_size) = (&self.cache_dir, &mut self.cache_size);
        if !self.appearance.settings_open {
            *cache_size = None;
        }
        self.appearance
            .settings_window(&ctx, &mut self.settings, &mut |ui, s, page| match page {
                crate::appearance::Page::Rules => {
                    settings_changed |= crate::sigma_ui::settings(ui, &mut s.sigma, lib);
                }
                crate::appearance::Page::Lookups => {
                    settings_changed |= crate::iocs::settings(ui, &mut s.lookups, keys, fields);
                }
                _ => {
                    widgets::section(ui, "Index cache");
                    // Walked once per visit, not per frame.
                    let n =
                        *cache_size.get_or_insert_with(|| crate::settings::cache_size(cache_dir));
                    ui.label(format!("{} in {}", fmt_bytes(n), cache_dir.display()));
                    widgets::hint(
                        ui,
                        "Indexes, and converted UTF-16 / Windows-1252 copies, so a file opens \
                         faster the next time. Rebuilt when needed.",
                    );
                    if ui
                        .add_enabled(n > 0, egui::Button::new("Clear index cache"))
                        .clicked()
                    {
                        clear_cache = true;
                    }
                    ui.separator();
                    widgets::section(ui, "Updates");
                    settings_changed |= crate::update::at_start(ui, s);
                }
            });
        if clear_cache {
            let freed = crate::settings::evict_cache(&self.cache_dir, 0);
            self.cache_size = None;
            if let Some(t) = self.tabs.get_mut(self.active) {
                t.status = Some(format!("Cleared {} of cache", fmt_bytes(freed)));
            }
        }
        if settings_changed {
            self.settings.save();
        }
        for url in crate::browser::asked(&ctx) {
            if let Err(e) = (self.browse)(&url) {
                self.say_error(format!(
                    "The browser did not open ({e}). The page is:\n{url}"
                ));
                ctx.request_repaint();
            }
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

/// Why an entry about the file is off while its IOCs tab is in front.
const IOCS_IN_FRONT: &str = "go to the tab of the file first";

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
pub fn shorten_for_test(name: &str, max: usize) -> String {
    shorten(name, max)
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
        b',' => "comma".into(),
        b';' => "semicolon".into(),
        b'\t' => "tab".into(),
        b'|' => "pipe".into(),
        c => format!("'{}'", c as char),
    }
}

/// A status bar value that opens a menu: text at rest, a button under the
/// pointer.
fn quiet_menu(ui: &mut Ui, label: &str, tip: &str, add: impl FnOnce(&mut Ui)) {
    ui.scope(|ui| {
        egui::containers::menu::menu_style(ui.style_mut());
        ui.spacing_mut().button_padding.x = 1.0;
        widgets::menu_button(ui, RichText::new(label).weak().underline(), add).on_hover_text(tip);
    });
}

/// Delimiters offered in the status bar, and how they are named there.
pub const DELIMS: [(u8, &str); 4] = [
    (b',', "Comma ,"),
    (b';', "Semicolon ;"),
    (b'\t', "Tab"),
    (b'|', "Pipe |"),
];

/// The status bar's delimiter button; returns the delimiter picked or typed.
fn delim_menu(ui: &mut Ui, cur: u8, custom: &mut String) -> Option<u8> {
    let mut out = None;
    let tip = "delimiter: click to split the columns on another character";
    quiet_menu(ui, &delim_name(cur), tip, |ui| {
        widgets::menu_title(ui, "Split columns on");
        for (d, label) in DELIMS {
            if ui.radio(cur == d, label).clicked() {
                out = Some(d);
                ui.close();
            }
        }
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            ui.label("Other");
            let r = ui.add(
                egui::TextEdit::singleline(custom)
                    .desired_width(28.0)
                    .char_limit(2),
            );
            let one = delim_of(custom);
            let go = ui
                .add_enabled(one.is_some(), egui::Button::new("Apply"))
                .clicked()
                || widgets::enter(ui, &r);
            if go && one.is_some() {
                out = one;
                ui.close();
            }
        });
    });
    out.filter(|&d| d != cur)
}

/// The delimiter written in a text field.
fn delim_of(s: &str) -> Option<u8> {
    match s {
        "tab" | "\\t" => Some(b'\t'),
        s if s.len() == 1 && s != "\"" && s != "\n" && s != "\r" => s.bytes().next(),
        _ => None,
    }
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
