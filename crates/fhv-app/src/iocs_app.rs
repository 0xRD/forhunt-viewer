//! The IOCs tab in the window: where it opens and closes, its shortcuts,
//! and the way back to the events. The page itself is iocs.rs.

use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, Ui};

use crate::app::{App, clear_filters, filtered, plural};
use crate::iocs::{self, Asked, Env, Focus};
use crate::lookup::{Lookups, Service};
use crate::secrets::{Keys, Status};
use crate::widgets;

/// What the IOCs tabs of all files share.
pub struct State {
    /// The IOCs tab of the active file is in front, not the file.
    pub front: bool,
    pub look: Lookups,
    pub keys: Keys,
    pub fields: iocs::KeyFields,
}

impl State {
    pub fn new(set: &crate::lookup::LookupSettings) -> State {
        State {
            front: false,
            look: Lookups::default(),
            keys: Keys::new(set.key_saved),
            fields: Default::default(),
        }
    }
}

impl App {
    pub(crate) fn iocs_front(&self) -> bool {
        self.iocs.front && self.tabs.get(self.active).is_some_and(|t| t.iocs.open)
    }

    /// Opens the IOCs tab of the active file, and lists them the first
    /// time.
    pub(crate) fn open_iocs(&mut self) {
        if let Some(t) = self.tabs.get_mut(self.active) {
            t.iocs.open = true;
            self.iocs.front = true;
        }
    }

    pub(crate) fn close_iocs(&mut self, i: usize) {
        if let Some(t) = self.tabs.get_mut(i) {
            t.iocs.cancel();
            t.iocs.open = false;
            t.iocs.error = None;
            if i == self.active {
                self.iocs.front = false;
            }
        }
    }

    /// Goes one tab to the right or left, the IOCs tabs included.
    pub(crate) fn cycle_tabs(&mut self, back: bool) {
        let mut stops = Vec::new();
        for (i, t) in self.tabs.iter().enumerate() {
            stops.push((i, false));
            if t.iocs.open {
                stops.push((i, true));
            }
        }
        let now = (self.active, self.iocs_front());
        let n = stops.len();
        if let Some(at) = stops.iter().position(|s| *s == now) {
            (self.active, self.iocs.front) = stops[(at + if back { n - 1 } else { 1 }) % n];
        }
    }

    /// Lists the IOCs of one value of the active file (cell, detail).
    pub(crate) fn iocs_of(&mut self, col: usize, text: &str) {
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        let found = iocs::in_cell(t, col, text);
        if found.is_empty() {
            t.status = Some("No IOC in this value".into());
            return;
        }
        t.iocs.set_only(Some(found));
        self.open_iocs();
    }

    /// Shortcuts of the IOCs tab: those of the grid behind it do nothing.
    pub(crate) fn iocs_shortcuts(&mut self, ctx: &egui::Context) {
        if !self.iocs_front() {
            return;
        }
        let key = |m, k| KeyboardShortcut::new(Modifiers::COMMAND | m, k);
        let none = Modifiers::NONE;
        let esc_free = !widgets::dialog_open(ctx) && !egui::Popup::is_any_open(ctx);
        let typing = ctx.text_edit_focused();
        let (close, copy, esc) = ctx.input_mut(|i| {
            for (m, k) in [
                (Modifiers::SHIFT, Key::C),
                (Modifiers::ALT, Key::C),
                (none, Key::L),
                (none, Key::T),
                (none, Key::G),
                (Modifiers::SHIFT, crate::around::KEY),
                (none, crate::around::KEY),
                (none, Key::F3),
            ] {
                i.consume_shortcut(&key(m, k));
            }
            for m in [Modifiers::SHIFT, none] {
                i.consume_shortcut(&KeyboardShortcut::new(m, Key::F3));
            }
            let copy = !typing && i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            if copy {
                i.events.retain(|e| !matches!(e, egui::Event::Copy));
            }
            (
                i.consume_shortcut(&key(none, Key::W)),
                copy,
                esc_free && i.consume_key(none, Key::Escape),
            )
        });
        if close {
            self.close_iocs(self.active);
            return;
        }
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        if copy {
            iocs::copy(ctx, t);
        }
        if esc {
            if t.iocs.running() {
                t.iocs.cancel();
            } else {
                for s in Service::ALL {
                    self.iocs.look.stop(s);
                }
            }
        }
    }

    /// Scans, lookups and key jobs; true while something runs.
    pub(crate) fn poll_iocs(&mut self) -> bool {
        let mut running = self.iocs.look.poll();
        for t in &mut self.tabs {
            running |= iocs::poll(t);
        }
        // A check nobody can see or stop does not go on.
        if !self.tabs.iter().any(|t| t.iocs.open) {
            for s in Service::ALL {
                self.iocs.look.stop(s);
            }
        }
        if self.iocs.keys.poll() {
            for s in Service::ALL {
                let st = &self.iocs.keys.status[s as usize];
                self.settings.lookups.key_saved[s as usize] = *st == Status::Saved;
            }
            self.settings.save();
        }
        if !self.appearance.settings_open {
            self.iocs.fields = Default::default();
        }
        running || self.iocs.keys.busy()
    }

    /// The panels of the IOCs tab, in place of the file's.
    pub(crate) fn iocs_page(&mut self, ui: &mut Ui) {
        let focus = std::mem::take(&mut self.focus_search);
        let ctx = ui.ctx().clone();
        let mut out = Asked::default();
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        let mut env = Env {
            look: &mut self.iocs.look,
            keys: &self.iocs.keys,
            settings: &mut self.settings.lookups,
            tz: &self.tz,
            style: &self.style,
        };
        egui::Panel::top("iocs_tools").show(ui, |ui| {
            iocs::tools(ui, t, &mut env, focus, &mut out);
        });
        egui::Panel::bottom("iocs_status").show(ui, |ui| iocs::status(ui, t, env.tz));
        egui::CentralPanel::default().show(ui, |ui| iocs::table(ui, t, &mut env, &mut out));
        iocs::dialogs(&ctx, t, &mut env, &mut out);
        if out.save {
            self.settings.save();
        }
        if out.key {
            self.appearance.settings_open = true;
            self.appearance.page = crate::appearance::Page::Lookups;
        }
        if let Some(items) = out.events {
            self.iocs_events(&items);
        }
    }

    /// Goes to the file, filtered to the events of these indicators only,
    /// so that it shows as many rows as the list says.
    pub(crate) fn iocs_events(&mut self, items: &[u32]) {
        let Some(t) = self.tabs.get_mut(self.active) else {
            return;
        };
        let Some(list) = t.iocs.list.clone() else {
            return;
        };
        let (label, value) = match items {
            [] => return,
            [i] => {
                let it = &list.items[*i as usize];
                let v = crate::grid::display_text(&it.value).into_owned();
                (v, Some(it.value.to_string()))
            }
            _ => (plural(items.len() as u64, "IOC"), None),
        };
        let rows = iocs::rows_of(&list, items);
        // All their events, not those within some minutes of a row.
        crate::around::back(t);
        if filtered(t) {
            // The filters are put away, not lost.
            let q = crate::querybar::state_text(t, self.settings.query_case_sensitive);
            let kept = !q.is_empty();
            if kept {
                crate::querybar::remember(&mut self.settings, q);
                self.settings.save();
            }
            clear_filters(t);
            t.status = Some(if kept {
                "The other filters were cleared: they are in the query history".into()
            } else {
                "The other filters were cleared".into()
            });
        }
        t.iocs.focus = Some(Focus {
            label,
            value,
            rows: std::sync::Arc::new(rows),
            not: false,
        });
        t.requery();
        self.iocs.front = false;
    }
}
