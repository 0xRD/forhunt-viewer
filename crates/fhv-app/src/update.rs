//! Is there a newer release? Asked to GitHub on a click (Help > Check for
//! updates…), or at start if the user turned that on (D-139). Nothing is
//! downloaded or installed: the release page opens in the browser.

use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use serde::Deserialize;

use crate::settings::Settings;
use crate::{net, widgets};

/// Pre-releases and drafts are never the latest.
const LATEST: &str = "https://api.github.com/repos/0xRD/forhunt-viewer/releases/latest";
/// Pages are built from the version, not taken from the answer.
const PAGE: &str = "https://github.com/0xRD/forhunt-viewer/releases/tag/v";
const MAX_ANSWER: u64 = 2 << 20;
const MAX_NOTES: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    /// `1.2.3` or `v1.2.3`, nothing else.
    fn parse(s: &str) -> Option<Version> {
        let mut n = s.strip_prefix('v').unwrap_or(s).split('.').map(|p| {
            p.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| p.parse().ok())?
        });
        let v = Version(n.next()??, n.next()??, n.next()??);
        n.next().is_none().then_some(v)
    }

    fn current() -> Version {
        let n = |s: &str| s.parse().unwrap_or(0);
        Version(
            n(env!("CARGO_PKG_VERSION_MAJOR")),
            n(env!("CARGO_PKG_VERSION_MINOR")),
            n(env!("CARGO_PKG_VERSION_PATCH")),
        )
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    pub version: Version,
    pub notes: String,
}

type Answer = Result<Release, String>;

pub struct State {
    /// Where to ask (tests: a server on 127.0.0.1).
    pub(crate) url: String,
    rx: Option<Receiver<Answer>>,
    pub(crate) answer: Option<Answer>,
    pub(crate) open: bool,
}

impl State {
    pub fn new() -> State {
        State {
            // A test that forgets its server reaches nothing.
            url: if cfg!(test) {
                "http://127.0.0.1:1"
            } else {
                LATEST
            }
            .into(),
            rx: None,
            answer: None,
            open: false,
        }
    }

    pub fn running(&self) -> bool {
        self.rx.is_some()
    }

    /// Asks, off the UI thread.
    pub fn check(&mut self, ctx: &egui::Context) {
        if self.running() {
            return;
        }
        self.answer = None;
        let (tx, rx) = channel();
        let (url, ctx) = (self.url.clone(), ctx.clone());
        let spawned = std::thread::Builder::new()
            .name("fhv-update".into())
            .spawn(move || {
                let _ = tx.send(ask(&url));
                ctx.request_repaint();
            });
        match spawned {
            Ok(_) => self.rx = Some(rx),
            Err(e) => self.answer = Some(Err(e.to_string())),
        }
    }

    pub fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        self.answer = match rx.try_recv() {
            Ok(a) => Some(a),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Some(Err("the check stopped".into())),
        };
        self.rx = None;
    }

    /// The release found, if newer than this build.
    pub fn newer(&self) -> Option<&Release> {
        let r = self.answer.as_ref()?.as_ref().ok()?;
        (r.version > Version::current()).then_some(r)
    }

    /// The dialog. Returns true when a setting changed.
    pub fn window(&mut self, ctx: &egui::Context, s: &mut Settings) -> bool {
        if !self.open {
            return false;
        }
        let (mut changed, mut again, mut close) = (false, false, false);
        let open = widgets::Dialog::new("Updates", 480.0).show(ctx, |ui| {
            let mut page = None;
            match &self.answer {
                _ if self.running() => {
                    ui.horizontal(|ui| {
                        crate::appearance::spinner(ui);
                        ui.label("Asking GitHub…");
                    });
                }
                Some(Ok(r)) if self.newer().is_some() => {
                    ui.label(
                        RichText::new(format!("forhunt-viewer {} is available.", r.version))
                            .strong(),
                    );
                    ui.label(format!("You have {}.", Version::current()));
                    if !r.notes.is_empty() {
                        widgets::section(ui, "What is new");
                        egui::ScrollArea::vertical()
                            .max_height(300.0)
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(&r.notes).selectable(true).wrap());
                            });
                    }
                    page = Some(format!("{PAGE}{}", r.version));
                }
                Some(Ok(_)) => {
                    ui.label(format!(
                        "You have {}: there is no newer version.",
                        Version::current()
                    ));
                }
                Some(Err(e)) => {
                    ui.colored_label(ui.visuals().warn_fg_color, format!("Not checked: {e}."));
                }
                None => {}
            }
            ui.add_space(6.0);
            changed = at_start(ui, s);
            ui.add_space(6.0);
            widgets::right(ui, |ui| {
                if let Some(url) = page {
                    let b = ui.add(widgets::primary(ui, "Open download page"));
                    let copy = ui.button("Copy link");
                    if copy
                        .on_hover_text("to download it on another computer")
                        .clicked()
                    {
                        ui.ctx().copy_text(url.clone());
                    }
                    if b.on_hover_text(&url).clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                    }
                }
                close = ui.button("Close").clicked();
                if matches!(self.answer, Some(Err(_))) {
                    again = ui.button("Try again").clicked();
                }
            });
        });
        if again {
            self.check(ctx);
        }
        self.open = open && !close;
        changed
    }
}

/// The setting, with what it sends. Returns true when it changed.
pub fn at_start(ui: &mut Ui, s: &mut Settings) -> bool {
    let changed = ui
        .checkbox(&mut s.check_updates, "Check for updates at start")
        .changed();
    widgets::hint(
        ui,
        "Asks api.github.com for the latest release: GitHub sees your IP address and the \
         version you have, nothing about your files. Nothing is installed by itself.",
    );
    changed
}

fn ask(url: &str) -> Answer {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(net::tls())
        .https_only(!cfg!(test))
        .http_status_as_error(false)
        .user_agent(net::USER_AGENT)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into();
    let resp = agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| net::error(&e))?;
    match resp.status().as_u16() {
        200 => {}
        403 | 429 => {
            return Err("GitHub takes no more requests from this address for now".into());
        }
        n => return Err(format!("GitHub answered with HTTP {n}")),
    }
    let body = resp
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER)
        .read_to_vec()
        .map_err(|e| net::error(&e))?;
    read(&body).ok_or_else(|| "the answer cannot be read".into())
}

fn read(body: &[u8]) -> Option<Release> {
    #[derive(Deserialize)]
    struct Latest {
        tag_name: String,
        body: Option<String>,
    }
    let r: Latest = serde_json::from_slice(body).ok()?;
    // Shown as plain text: without the marks of bold.
    let notes: String = r
        .body
        .unwrap_or_default()
        .replace("**", "")
        .chars()
        .filter(|&c| c == '\n' || net::printable(c))
        .take(MAX_NOTES)
        .collect();
    Some(Release {
        version: Version::parse(&r.tag_name)?,
        notes: notes.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::app::App;
    use crate::lookup::tests::{Mock, http};

    thread_local! {
        static OPENED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(vec![]) };
    }

    fn release(tag: &str) -> String {
        let body = serde_json::json!({
            "tag_name": tag,
            "body": "- **Faster** sort\r\n- fix\u{202e} of a filter\n",
            "html_url": "https://evil.example/",
        });
        http(200, "", &body.to_string())
    }

    fn app(dir: &Path, m: &Mock) -> Harness<'static, App> {
        let cache = dir.join("cache");
        let mut h = Harness::builder()
            .with_size([1400.0, 800.0])
            .build_eframe(move |cc| App::with(cc, vec![], Settings::default(), cache.clone()));
        h.state_mut().updates.url = format!("http://127.0.0.1:{}/latest", m.port);
        h.run_steps(2);
        h
    }

    fn answered(h: &mut Harness<'static, App>) {
        let t0 = Instant::now();
        while h.state().updates.answer.is_none() {
            assert!(t0.elapsed() < Duration::from_secs(20), "timed out");
            std::thread::sleep(Duration::from_millis(5));
            h.step();
        }
        h.run_steps(3);
    }

    fn click(h: &mut Harness<'static, App>, label: &str) {
        h.get_by_label(label).click();
        h.run_steps(3);
    }

    #[test]
    fn versions_compare_by_number() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("v0.13.10") > v("0.13.9") && v("1.0.0") > v("0.99.99"));
        assert_eq!(v(env!("CARGO_PKG_VERSION")), Version::current());
        for bad in [
            "",
            "v",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "1.+2.3",
            "1..3",
            "x1.2.3",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_answer_is_read_or_refused() {
        let r = read(br#"{"tag_name":"v9.1.0","body":null}"#).unwrap();
        assert_eq!((r.version, r.notes.as_str()), (Version(9, 1, 0), ""));
        assert_eq!(read(br#"{"tag_name":"v9.1.0/../../x"}"#), None);
        assert_eq!(read(b"<html>a captive portal</html>"), None);
    }

    #[test]
    fn a_click_checks_and_shows_the_newer_version() {
        let dir = tempfile::tempdir().unwrap();
        let m = Mock::new(|_, _| release("v99.0.1"));
        let mut h = app(dir.path(), &m);
        assert!(!h.state().settings.check_updates, "off unless asked for");
        assert!(m.lines().is_empty(), "nothing is sent before a click");

        click(&mut h, "Help");
        click(&mut h, "Check for updates…");
        answered(&mut h);
        h.get_by_label("forhunt-viewer 99.0.1 is available.");
        h.get_by_label("- Faster sort\n- fix of a filter");
        assert_eq!(m.lines(), ["GET /latest HTTP/1.1"]);

        h.state_mut().browse = |url| {
            OPENED.with_borrow_mut(|o| o.push(url.into()));
            Ok(())
        };
        click(&mut h, "Open download page");
        // From the version, not the address in the answer.
        let page = "https://github.com/0xRD/forhunt-viewer/releases/tag/v99.0.1";
        assert_eq!(OPENED.take(), [page]);

        click(&mut h, "Check for updates at start");
        assert!(h.state().settings.check_updates);
        click(&mut h, "Close");
        // The menu bar keeps it at hand.
        click(&mut h, "Version 99.0.1 available");
        assert!(h.state().updates.open);
        assert_eq!(m.lines().len(), 1, "without asking again");
    }

    #[test]
    fn the_check_at_start_only_speaks_of_a_newer_version() {
        let dir = tempfile::tempdir().unwrap();
        for (reply, shown) in [
            (release("v99.0.1"), true),
            (release(env!("CARGO_PKG_VERSION")), false),
            (http(403, "", "{}"), false),
        ] {
            let m = Mock::new(move |_, _| reply.clone());
            let mut h = app(dir.path(), &m);
            let ctx = h.ctx.clone();
            h.state_mut().updates.check(&ctx);
            answered(&mut h);
            assert!(!h.state().updates.open, "no dialog comes up");
            assert_eq!(
                h.query_by_label("Version 99.0.1 available").is_some(),
                shown
            );
        }
    }

    #[test]
    fn a_failed_check_says_why_and_can_be_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let m = Mock::new(|_, n| match n {
            0 => http(403, "", "{}"),
            _ => release(env!("CARGO_PKG_VERSION")),
        });
        let mut h = app(dir.path(), &m);
        click(&mut h, "Help");
        click(&mut h, "Check for updates…");
        answered(&mut h);
        h.get_by_label_contains("Not checked: GitHub takes no more requests");
        click(&mut h, "Try again");
        answered(&mut h);
        h.get_by_label_contains("there is no newer version");
    }
}
