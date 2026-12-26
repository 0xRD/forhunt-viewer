//! User settings (theme, fonts, display time zone, recent files, forhunt evidence
//! path), stored as JSON in the OS config directory.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dark: bool,
    /// IANA time zone for display ("UTC" = no conversion).
    pub tz: String,
    pub recent: Vec<PathBuf>,
    /// Evidence path used in copied `forhunt show` commands.
    pub evidence: String,
    pub detail_pane: bool,
    /// The detail pane leaves out the row's empty fields.
    pub detail_hide_empty: bool,
    /// Recently applied queries, newest first.
    pub query_history: Vec<String>,
    /// Query conditions without `cs` / `ci` match case.
    pub query_case_sensitive: bool,
    /// Last choice of the global search's "only matches" box (D-040).
    pub search_only_matches: bool,
    /// Row-number column mode per file path (D-042); absent = Auto.
    pub row_num: std::collections::BTreeMap<String, RowNumMode>,
    /// Date formats set on columns, per file path: (column, spec) as in
    /// sessions (D-051).
    pub date_formats: std::collections::BTreeMap<String, Vec<(String, String)>>,
    /// Theme name or "System" (D-056); None: from `dark` (older settings).
    pub theme: Option<String>,
    /// Grid font, its size in points, monospace-only font list (D-057).
    pub grid_font: GridFont,
    pub grid_font_size: f32,
    pub mono_only: bool,
    /// Scale of the whole UI (egui zoom factor).
    pub ui_scale: f32,
    /// Coloring rules, in order (D-065).
    pub coloring_rules: Vec<crate::rules::Rule>,
    /// Named rule sets (#20), and the one the rules were loaded from or
    /// saved to last.
    pub rule_sets: std::collections::BTreeMap<String, Vec<crate::rules::Rule>>,
    pub rule_set: Option<String>,
    /// Ctrl+C format of the selection and CSV delimiter (D-061).
    pub copy_format: crate::copyfmt::Format,
    pub copy_csv_delim: char,
    /// New tabs start with "Hide grouped columns" on (#29).
    pub hide_grouped_cols: bool,
    /// A new group level starts collapsed, its groups in this order (#18).
    pub group_collapsed: bool,
    pub group_sort: fhv_engine::group::GroupSort,
    /// Sigma detection rules (D-101).
    pub sigma: crate::sigma::SigmaSettings,
    /// Lookups of IOCs (never the keys: those are in the OS store).
    pub lookups: crate::lookup::LookupSettings,
    /// Ask GitHub for a newer release at start (D-139).
    pub check_updates: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum GridFont {
    Bundled(String),
    /// An installed family.
    System(String),
    File(PathBuf),
}

impl Default for GridFont {
    fn default() -> Self {
        GridFont::Bundled("JetBrains Mono".into())
    }
}

pub const FONT_SIZE: f32 = 12.5;
pub const FONT_MIN: f32 = 8.0;
pub const FONT_MAX: f32 = 32.0;

/// What to do with the viewer's own `#` column when the file has a
/// row-number column of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RowNumMode {
    /// Hide `#` when the file's column is detected.
    #[default]
    Auto,
    /// Always show `#`, numbering file rows.
    Always,
    /// Never show `#`.
    Never,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            dark: true,
            tz: "UTC".into(),
            recent: Vec::new(),
            evidence: String::new(),
            detail_pane: true,
            detail_hide_empty: false,
            query_history: Vec::new(),
            query_case_sensitive: false,
            search_only_matches: true,
            row_num: Default::default(),
            date_formats: Default::default(),
            theme: None,
            grid_font: GridFont::default(),
            grid_font_size: FONT_SIZE,
            mono_only: true,
            ui_scale: 1.0,
            coloring_rules: Vec::new(),
            rule_sets: Default::default(),
            rule_set: None,
            copy_format: Default::default(),
            copy_csv_delim: ',',
            hide_grouped_cols: false,
            group_collapsed: true,
            group_sort: fhv_engine::group::GroupSort::CountDesc,
            sigma: Default::default(),
            lookups: Default::default(),
            check_updates: false,
        }
    }
}

pub struct Dirs {
    pub config: PathBuf,
    pub cache: PathBuf,
}

/// OS config and cache directories (never next to the evidence), following
/// each platform's convention (XDG on Linux, ~/Library on macOS,
/// %APPDATA% / %LOCALAPPDATA% on Windows). Written by hand: the usual crate
/// pulls in an MPL-2.0 dependency (docs/DECISIONS.md D-019).
pub fn dirs() -> Dirs {
    const APP: &str = "forhunt-viewer";
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = env("HOME").or_else(|| env("USERPROFILE"));
    let fallback = || std::env::temp_dir().join(APP);
    if cfg!(windows) {
        let roaming = env("APPDATA").unwrap_or_else(fallback);
        let local = env("LOCALAPPDATA").unwrap_or_else(fallback);
        Dirs {
            config: roaming.join(APP),
            cache: local.join(APP).join("cache"),
        }
    } else if cfg!(target_os = "macos") {
        let lib = home.map(|h| h.join("Library")).unwrap_or_else(fallback);
        Dirs {
            config: lib.join("Application Support").join(APP),
            cache: lib.join("Caches").join(APP),
        }
    } else {
        let config = env("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
        let cache = env("XDG_CACHE_HOME").or_else(|| home.as_ref().map(|h| h.join(".cache")));
        Dirs {
            config: config
                .map(|c| c.join(APP))
                .unwrap_or_else(|| fallback().join("config")),
            cache: cache
                .map(|c| c.join(APP))
                .unwrap_or_else(|| fallback().join("cache")),
        }
    }
}

impl Settings {
    pub fn path() -> PathBuf {
        dirs().config.join("settings.json")
    }

    pub fn load() -> Settings {
        let path = Self::path();
        let mut s = match std::fs::read(&path) {
            Ok(b) => {
                let (s, intact) = Self::from_json(&b);
                if !intact {
                    // The next save rewrites the file: keep what it held.
                    let _ = std::fs::write(path.with_extension("json.bad"), b);
                }
                s
            }
            Err(_) => Settings::default(),
        };
        s.grid_font_size = clamp_size(s.grid_font_size);
        s.ui_scale = clamp_scale(s.ui_scale);
        s
    }

    /// One unreadable value (a newer version's enum, say) drops that setting
    /// only. The flag says whether everything was read.
    fn from_json(bytes: &[u8]) -> (Settings, bool) {
        if let Ok(s) = serde_json::from_slice(bytes) {
            return (s, true);
        }
        let Ok(serde_json::Value::Object(saved)) = serde_json::from_slice(bytes) else {
            return (Settings::default(), false);
        };
        let mut kept = serde_json::Map::new();
        for (k, v) in saved {
            let mut one = serde_json::Map::new();
            one.insert(k.clone(), v.clone());
            if serde_json::from_value::<Settings>(one.into()).is_ok() {
                kept.insert(k, v);
            }
        }
        let s = serde_json::from_value(kept.into()).unwrap_or_default();
        (s, false)
    }

    pub fn theme_name(&self) -> String {
        self.theme
            .clone()
            .unwrap_or_else(|| if self.dark { "Dark" } else { "Light" }.into())
    }

    pub fn save(&self) {
        if cfg!(test) {
            return;
        }
        let p = Self::path();
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Ok(b) = serde_json::to_vec_pretty(self) {
            let _ = write_atomic(&p, &b);
        }
    }

    pub fn add_recent(&mut self, p: PathBuf) {
        self.recent.retain(|r| r != &p);
        self.recent.insert(0, p);
        self.recent.truncate(12);
    }
}

pub fn clamp_size(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(FONT_MIN, FONT_MAX)
    } else {
        FONT_SIZE
    }
}

pub fn clamp_scale(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.5, 3.0)
    } else {
        1.0
    }
}

/// Writes a file via a temporary file and a rename, so a crash never
/// leaves it truncated.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Files under the cache directory with size and modification time.
fn cache_files(dir: &std::path::Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    fn files_in(d: &std::path::Path, out: &mut Vec<(PathBuf, u64, std::time::SystemTime)>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata()
                    && m.is_file()
                {
                    out.push((
                        e.path(),
                        m.len(),
                        m.modified().unwrap_or(std::time::UNIX_EPOCH),
                    ));
                }
            }
        }
    }
    for sub in ["index", "transcoded"] {
        files_in(&dir.join(sub), &mut out);
    }
    // Converted evidence and logs: <sub>/<key>/<name>.csv (D-033, D-124,
    // D-128).
    for sub in ["forhunt", "netlog", "jsonlog"] {
        for e in std::fs::read_dir(dir.join(sub))
            .into_iter()
            .flatten()
            .flatten()
        {
            files_in(&e.path(), &mut out);
        }
    }
    out
}

/// Total size of the index cache and converted copies.
pub fn cache_size(dir: &std::path::Path) -> u64 {
    cache_files(dir).iter().map(|f| f.1).sum()
}

/// Deletes the oldest cache files until the cache is under `max_bytes`
/// (`0` = delete everything). Files of open tabs are rebuilt if needed.
pub fn evict_cache(dir: &std::path::Path, max_bytes: u64) -> u64 {
    let mut files = cache_files(dir);
    files.sort_by_key(|f| f.2);
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    let mut freed = 0;
    let now = std::time::SystemTime::now();
    for (p, len, modified) in files {
        if total <= max_bytes {
            break;
        }
        // A parse is writing it. One left by a crash ages out.
        let partial = p
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(".partial-"));
        let active = now
            .duration_since(modified)
            .is_ok_and(|d| d.as_secs() < 600);
        if partial && active {
            continue;
        }
        if std::fs::remove_file(&p).is_ok() {
            total -= len;
            freed += len;
        }
    }
    freed
}

#[cfg(test)]
mod load_tests {
    use super::*;

    #[test]
    fn one_bad_value_keeps_the_other_settings() {
        let (s, intact) = Settings::from_json(br#"{"dark": false, "ui_scale": "huge"}"#);
        assert!(!intact);
        assert!(!s.dark);
        assert!(Settings::from_json(br#"{"dark": false}"#).1);
        assert!(!Settings::from_json(b"not json").1);
    }

    #[test]
    fn clearing_the_cache_spares_a_running_parse() {
        let d = tempfile::tempdir().unwrap();
        let job = d.path().join("forhunt/abc");
        std::fs::create_dir_all(&job).unwrap();
        std::fs::write(job.join(".partial-1-0.csv"), "x").unwrap();
        std::fs::write(job.join("done.csv"), "y").unwrap();
        evict_cache(d.path(), 0);
        assert!(job.join(".partial-1-0.csv").exists());
        assert!(!job.join("done.csv").exists());
    }
}
