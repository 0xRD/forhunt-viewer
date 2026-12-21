//! Shared look of the UI (D-117): spacing and text sizes, drawn icons,
//! menus, dialogs and shortcut names, so every screen uses the same ones.

use eframe::egui::{
    self, Align2, Color32, CursorIcon, FontId, Id, InnerResponse, Key, KeyboardShortcut, Modifiers,
    Pos2, Rect, Response, RichText, Sense, Shape, Stroke, TextStyle, Ui, pos2, vec2,
};

/// Spacing, text sizes and corners shared by every theme.
pub fn style(s: &mut egui::Style) {
    // 9 px notes and 18 px titles read as two different programs.
    s.text_styles
        .insert(TextStyle::Small, FontId::proportional(11.5));
    s.text_styles
        .insert(TextStyle::Heading, FontId::proportional(15.0));
    let sp = &mut s.spacing;
    sp.item_spacing = vec2(7.0, 4.0);
    sp.button_padding = vec2(8.0, 2.0);
    sp.window_margin = egui::Margin::symmetric(14, 9);
    sp.menu_margin = egui::Margin::same(5);
    sp.interact_size = vec2(28.0, 21.0);
    sp.combo_height = 320.0;
    sp.tooltip_width = 420.0;
    let v = &mut s.visuals;
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = 4.into();
        w.expansion = 0.0;
    }
    v.window_corner_radius = 8.into();
    v.menu_corner_radius = 6.into();
}

/// Name of a shortcut on this system (`⌘F`, `Ctrl+F`).
pub fn keys(ctx: &egui::Context, m: Modifiers, k: Key) -> String {
    // egui spells these keys out ("Ctrl+Comma").
    ctx.format_shortcut(&KeyboardShortcut::new(m, k))
        .replace("Comma", ",")
        .replace("Equals", "=")
        .replace("Minus", "-")
}

/// The same with the platform's command key.
pub fn cmd(ctx: &egui::Context, k: Key) -> String {
    keys(ctx, Modifiers::COMMAND, k)
}

/// Icons drawn with lines: the bundled fonts have few symbols, and a drawn
/// one stays centered and sharp at any scale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Icon {
    Close,
    Up,
    Down,
    Left,
    Funnel,
    Plus,
    Grip,
}

/// Draws `icon` centered on `c`, `s` pixels wide.
pub fn draw_icon(p: &egui::Painter, icon: Icon, c: Pos2, s: f32, color: Color32) {
    let h = s / 2.0;
    let st = Stroke::new(1.5, color);
    let line = |pts: &[(f32, f32)]| {
        p.add(Shape::line(
            pts.iter().map(|&(x, y)| c + vec2(x * h, y * h)).collect(),
            st,
        ));
    };
    match icon {
        Icon::Close => {
            line(&[(-0.7, -0.7), (0.7, 0.7)]);
            line(&[(-0.7, 0.7), (0.7, -0.7)]);
        }
        Icon::Up => line(&[(-0.8, 0.4), (0.0, -0.4), (0.8, 0.4)]),
        Icon::Down => line(&[(-0.8, -0.4), (0.0, 0.4), (0.8, -0.4)]),
        Icon::Left => line(&[(0.4, -0.8), (-0.4, 0.0), (0.4, 0.8)]),
        Icon::Plus => {
            line(&[(-0.8, 0.0), (0.8, 0.0)]);
            line(&[(0.0, -0.8), (0.0, 0.8)]);
        }
        Icon::Funnel => {
            // Two convex parts: the cone and the stem.
            let q = |x: f32, y: f32| c + vec2(x * h, y * h);
            p.add(Shape::convex_polygon(
                vec![q(-0.95, -0.8), q(0.95, -0.8), q(0.22, 0.15), q(-0.22, 0.15)],
                color,
                Stroke::NONE,
            ));
            p.rect_filled(Rect::from_min_max(q(-0.22, 0.1), q(0.22, 0.95)), 0.0, color);
        }
        Icon::Grip => {
            for x in [-0.35, 0.35] {
                for y in [-0.7, 0.0, 0.7] {
                    p.circle_filled(c + vec2(x * h, y * h), 1.1, color);
                }
            }
        }
    }
}

/// Paints an icon button over `rect` (made by `r`): a fill when hovered or
/// `on`, and the focus ring of the keyboard.
fn paint_button(ui: &Ui, r: &Response, rect: Rect, icon: Icon, on: bool) {
    let v = ui.visuals();
    let color = if !r.enabled() {
        v.weak_text_color().gamma_multiply(0.6)
    } else if on {
        v.selection.stroke.color
    } else if r.hovered() || r.has_focus() {
        v.strong_text_color()
    } else {
        v.text_color()
    };
    if on {
        ui.painter().rect_filled(rect, 4.0, v.selection.bg_fill);
    } else if r.hovered() && r.enabled() {
        ui.painter()
            .rect_filled(rect, 4.0, v.widgets.hovered.weak_bg_fill);
    }
    if r.has_focus() {
        ui.painter().rect_stroke(
            rect,
            4.0,
            v.widgets.hovered.bg_stroke,
            egui::StrokeKind::Inside,
        );
    }
    let s = (rect.height() * 0.45).clamp(7.0, 10.0);
    draw_icon(ui.painter(), icon, rect.center(), s, color);
}

/// A square button with only an icon; `label` names it for screen readers
/// (and is the tooltip when `tip` is empty).
pub fn icon_button(ui: &mut Ui, icon: Icon, label: &str, tip: &str) -> Response {
    let side = ui.spacing().interact_size.y;
    let (rect, r) = ui.allocate_exact_size(vec2(side, side), Sense::click());
    finish_icon(ui, r, rect, icon, label, tip, false)
}

/// The same in a given place (grid filter row, tabs).
pub fn icon_button_at(
    ui: &mut Ui,
    rect: Rect,
    id: Id,
    icon: Icon,
    label: &str,
    tip: &str,
    on: bool,
) -> Response {
    let r = ui.interact(rect, id, Sense::click());
    finish_icon(ui, r, rect, icon, label, tip, on)
}

fn finish_icon(
    ui: &Ui,
    r: Response,
    rect: Rect,
    icon: Icon,
    label: &str,
    tip: &str,
    on: bool,
) -> Response {
    let enabled = r.enabled();
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    if ui.is_rect_visible(rect) {
        paint_button(ui, &r, rect, icon, on);
    }
    r.on_hover_text(if tip.is_empty() { label } else { tip })
}

/// Entries of menus: roomier than egui's, no outlines, the whole line lit
/// under the pointer.
fn menu_look(s: &mut egui::Style) {
    egui::containers::menu::menu_style(s);
    s.spacing.button_padding = vec2(8.0, 2.0);
    s.spacing.item_spacing.y = 1.0;
    s.visuals.widgets.hovered.corner_radius = 4.into();
}

fn config() -> egui::containers::menu::MenuConfig {
    egui::containers::menu::MenuConfig::new().style(menu_look)
}

/// The window's menu bar.
pub fn menu_bar<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    egui::MenuBar::new()
        .config(config())
        .style(|s: &mut egui::Style| {
            egui::containers::menu::menu_style(s);
            s.spacing.button_padding = vec2(7.0, 1.0);
            s.spacing.item_spacing.x = 1.0;
        })
        .ui(ui, add)
}

/// A button opening a menu that stays open while its fields and boxes are
/// used (it closes on an entry, a click outside or Esc).
pub fn menu_button<'a>(
    ui: &mut Ui,
    label: impl egui::IntoAtoms<'a>,
    add: impl FnOnce(&mut Ui),
) -> Response {
    use egui::containers::menu::{MenuButton, SubMenuButton, is_in_menu};
    let c = config().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    if is_in_menu(ui) {
        SubMenuButton::new(label).config(c).ui(ui, add).0
    } else {
        MenuButton::new(label).config(c).ui(ui, add).0
    }
}

/// Context menu of `r` with the shared look.
pub fn context_menu(r: &Response, add: impl FnOnce(&mut Ui)) {
    let c = config().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    egui::Popup::context_menu(r)
        .style(menu_look)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .info(
            egui::UiStackInfo::new(egui::UiKind::Menu)
                .with_tag_value(egui::containers::menu::MenuConfig::MENU_CONFIG_TAG, c),
        )
        .show(|ui| {
            // Long names (columns, files) do not make a menu as wide as
            // the window; a short menu stays as narrow as its entries.
            ui.set_max_width(ui.available_width().min(360.0));
            add(ui)
        });
}

/// A menu entry: closes the menu and returns true when picked.
pub fn item(ui: &mut Ui, label: &str) -> bool {
    entry(ui, true, label, "", "")
}

/// A menu entry with its shortcut, a tooltip, and whether it applies now.
pub fn entry(ui: &mut Ui, enabled: bool, label: &str, shortcut: &str, tip: &str) -> bool {
    let mut b = egui::Button::new(label);
    if !shortcut.is_empty() {
        b = b.shortcut_text(shortcut);
    }
    let mut r = ui.add_enabled(enabled, b);
    if !tip.is_empty() {
        r = r.on_hover_text(tip).on_disabled_hover_text(tip);
    }
    let picked = r.clicked();
    if picked {
        ui.close();
    }
    picked
}

/// Small title of a group of menu entries.
pub fn menu_title(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new(text).small().weak());
    });
}

/// Name of a field in the lines above the grid, all as wide as the longest
/// ("Search"): the fields start at the same place.
pub fn field_name(ui: &mut Ui, text: &str) -> Response {
    let size = vec2(44.0, ui.spacing().interact_size.y);
    let layout = egui::Layout::left_to_right(egui::Align::Center);
    ui.allocate_ui_with_layout(size, layout, |ui| {
        ui.set_min_width(size.x);
        ui.label(text)
    })
    .inner
}

/// Width of a button with this text.
pub fn button_width(ui: &Ui, text: &str) -> f32 {
    let font = TextStyle::Button.resolve(ui.style());
    let g = ui
        .painter()
        .layout_no_wrap(text.into(), font, Color32::PLACEHOLDER);
    g.size().x + 2.0 * ui.spacing().button_padding.x
}

/// Title of a section in a dialog.
pub fn section(ui: &mut Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).strong());
}

/// Explanation under a control.
pub fn hint(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).small().weak());
}

const DIALOGS: &str = "fhv-dialogs";

/// Frame number a dialog was last shown in.
fn last_dialog(ctx: &egui::Context) -> Option<u64> {
    ctx.data(|d| d.get_temp(Id::unique(DIALOGS)))
}

/// A dialog was on screen in this frame or the last one: Esc is its key.
pub fn dialog_open(ctx: &egui::Context) -> bool {
    last_dialog(ctx).is_some_and(|n| n + 1 >= ctx.cumulative_pass_nr())
}

/// How a dialog opens.
pub struct Dialog<'a> {
    pub id: Id,
    pub title: &'a str,
    pub width: f32,
    /// Resizable, with this height at first (else it fits its content).
    pub height: Option<f32>,
    /// Opens here instead of the middle of the window.
    pub at: Option<Pos2>,
}

impl<'a> Dialog<'a> {
    pub fn new(title: &'a str, width: f32) -> Dialog<'a> {
        Dialog {
            id: Id::unique(("fhv-dialog", title)),
            title,
            width,
            height: None,
            at: None,
        }
    }

    pub fn id(mut self, id: Id) -> Self {
        self.id = id;
        self
    }

    pub fn height(mut self, h: f32) -> Self {
        self.height = Some(h);
        self
    }

    pub fn at(mut self, p: Option<Pos2>) -> Self {
        self.at = p;
        self
    }

    /// Shows it below the menu bar, inside the window. False once it is
    /// closed: its ×, or Esc while it is the front dialog.
    pub fn show(self, ctx: &egui::Context, add: impl FnOnce(&mut Ui)) -> bool {
        let screen = ctx.content_rect();
        // The menu bar and tabs stay reachable.
        let area = Rect::from_min_max(
            pos2(screen.min.x + 8.0, screen.min.y + 30.0),
            screen.max - vec2(8.0, 8.0),
        );
        let w = self.width.min(area.width() - 40.0);
        let mut open = true;
        let mut win = egui::Window::new(RichText::new(self.title).size(14.0).strong())
            .id(self.id)
            .open(&mut open)
            .collapsible(false)
            .constrain_to(area)
            .default_width(w)
            .max_width((area.width() - 30.0).max(w))
            .max_height((area.height() - 60.0).max(80.0));
        win = match self.at {
            Some(p) => win.default_pos(p),
            None => win.pivot(Align2::CENTER_TOP).default_pos(pos2(
                area.center().x,
                area.min.y + (area.height() * 0.12).min(90.0),
            )),
        };
        win = match self.height {
            Some(h) => win
                .resizable(true)
                .default_height(h.min(area.height() - 60.0)),
            None => win.resizable(false).default_height(area.height() - 60.0),
        };
        let shown = win.show(ctx, add);
        // Read before the lock: `data_mut` holds the context.
        let now = ctx.cumulative_pass_nr();
        ctx.data_mut(|d| d.insert_temp(Id::unique(DIALOGS), now));
        let front = shown.is_some_and(|r| {
            ctx.memory(|m| m.areas().top_layer_id(egui::Order::Middle)) == Some(r.response.layer_id)
        });
        // A list or menu open over the dialog takes Esc first.
        if front
            && !egui::Popup::is_any_open(ctx)
            && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
        {
            open = false;
        }
        open
    }
}

/// The last line of a dialog: the main action at the right, Cancel left of
/// it. Returns (main, cancel). Enter in a one-line field also means main:
/// the caller checks [`enter`].
pub fn buttons(ui: &mut Ui, main: &str, enabled: bool) -> (bool, bool) {
    ui.add_space(6.0);
    right(ui, |ui| {
        let ok = ui.add_enabled(enabled, primary(ui, main)).clicked();
        let cancel = ui.button("Cancel").clicked();
        (ok, cancel)
    })
}

/// One line laid out from the right edge. (`with_layout` alone would take
/// all the height left in a dialog.)
pub fn right<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(size, layout, add).inner
}

/// A filled button: the one action a dialog is for.
pub fn primary(ui: &Ui, label: &str) -> egui::Button<'static> {
    let v = ui.visuals();
    egui::Button::new(RichText::new(label).color(v.selection.stroke.color))
        .fill(v.selection.bg_fill)
        .min_size(vec2(64.0, 0.0))
}

/// The same with an icon before its text.
pub fn primary_icon(ui: &mut Ui, icon: Icon, label: &str) -> Response {
    let v = ui.visuals();
    let (fg, bg) = (v.selection.stroke.color, v.selection.bg_fill);
    let at = egui::IdSalt::new("icon");
    let text = RichText::new(label).color(fg);
    let r = egui::Button::new((egui::Atom::custom(at, vec2(8.0, 8.0)), text))
        .fill(bg)
        .atom_ui(ui);
    if let Some(rect) = r.rect(at) {
        draw_icon(ui.painter(), icon, rect.center(), 9.0, fg);
    }
    r.response
}

/// Enter was pressed in the text field `r`.
pub fn enter(ui: &Ui, r: &Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

/// A message in the middle of an area (no rows, nothing selected).
pub fn placeholder(ui: &mut Ui, title: &str, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.28).clamp(12.0, 160.0));
        ui.label(RichText::new(title).strong());
        if !text.is_empty() {
            ui.label(RichText::new(text).weak());
        }
    });
}

/// One file tab: its name and a close button in one shape. Returns
/// (picked, close); a middle click closes too.
pub fn tab(ui: &mut Ui, title: &str, tip: &str, active: bool, busy: bool) -> (bool, bool) {
    let font = TextStyle::Button.resolve(ui.style());
    let v = ui.visuals().clone();
    let color = if active {
        v.strong_text_color()
    } else {
        v.text_color()
    };
    let mut job = egui::text::LayoutJob::simple_singleline(title.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(260.0);
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    let h = ui.spacing().interact_size.y + 3.0;
    let left = if busy { 20.0 } else { 10.0 };
    let (rect, r) = ui.allocate_exact_size(vec2(left + galley.size().x + 26.0, h), Sense::click());
    r.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), active, title)
    });
    let r = r.on_hover_text(tip);
    let x = Rect::from_center_size(pos2(rect.max.x - 13.0, rect.center().y), vec2(17.0, 17.0));
    let p = ui.painter();
    let fill = if active {
        v.widgets.active.weak_bg_fill
    } else if r.hovered() {
        v.widgets.hovered.weak_bg_fill
    } else {
        Color32::TRANSPARENT
    };
    p.rect_filled(rect, 4.0, fill);
    if active {
        let line = Rect::from_min_max(
            pos2(rect.min.x + 4.0, rect.max.y - 2.0),
            pos2(rect.max.x - 4.0, rect.max.y),
        );
        p.rect_filled(line, 1.0, v.hyperlink_color);
    }
    if busy {
        p.circle_filled(
            pos2(rect.min.x + 11.0, rect.center().y),
            3.0,
            v.hyperlink_color,
        );
    }
    p.galley(
        pos2(rect.min.x + left, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    let c = icon_button_at(
        ui,
        x,
        r.id.with("close"),
        Icon::Close,
        &format!("Close {title}"),
        "close (or middle click)",
        false,
    );
    (r.clicked(), c.clicked() || r.middle_clicked())
}

/// Sets the grab cursor over a draggable handle.
pub fn grab_cursor(ui: &Ui, r: &Response) {
    if r.dragged() {
        ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
    } else if r.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::Grab);
    }
}

/// A filter chip: text and × in one colored shape. Returns (picked, remove).
pub fn chip(
    ui: &mut Ui,
    text: &str,
    fg: Color32,
    x_color: Color32,
    bg: Color32,
    italics: bool,
    tip: &str,
) -> (bool, bool) {
    let font = TextStyle::Body.resolve(ui.style());
    let mut f = egui::text::TextFormat::simple(font, fg);
    f.italics = italics;
    let mut job = egui::text::LayoutJob::single_section(text.to_string(), f);
    // A long list or pattern is cut (whole on hover): one line per chip.
    job.wrap = egui::text::TextWrapping::truncate_at_width(520.0);
    let g = ui.fonts_mut(|f| f.layout_job(job));
    let h = ui.spacing().interact_size.y;
    let (rect, _) = ui.allocate_exact_size(vec2(g.size().x + 32.0, h), Sense::hover());
    let split = rect.max.x - 23.0;
    let id = ui.next_auto_id();
    ui.skip_ahead_auto_ids(1);
    let part = |a: f32, b: f32| Rect::from_min_max(pos2(a, rect.min.y), pos2(b, rect.max.y));
    let (tr, xr) = (part(rect.min.x, split), part(split, rect.max.x));
    let r = ui.interact(tr, id.with("chip"), Sense::click());
    let x = ui.interact(xr, id.with("chip x"), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    x.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, "Remove filter"));
    let ring = ui.visuals().widgets.hovered.bg_stroke;
    let p = ui.painter();
    p.rect_filled(rect, 4.0, bg);
    for (r, area) in [(&r, tr), (&x, xr)] {
        if r.hovered() || r.has_focus() {
            p.rect_stroke(area, 4.0, ring, egui::StrokeKind::Inside);
        }
    }
    let cut = g.elided;
    p.galley(
        pos2(rect.min.x + 8.0, rect.center().y - g.size().y / 2.0),
        g,
        fg,
    );
    draw_icon(p, Icon::Close, xr.center(), 8.0, x_color);
    let tip = if cut {
        format!("{text}\n{tip}")
    } else {
        tip.to_string()
    };
    let picked = r.on_hover_text(tip).clicked();
    (picked, x.on_hover_text("remove this filter").clicked())
}
