use crate::models::{PeCapability, Severity};
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, RichText, Sense, Stroke, Vec2};
use std::fs;
use std::sync::Arc;

// Calm, high-contrast modern security dashboard palette
pub const BG_CANVAS: Color32 = Color32::from_rgb(11, 15, 23);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(15, 21, 33);
pub const BG_CARD: Color32 = Color32::from_rgb(20, 28, 43);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(24, 34, 52);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(35, 47, 70);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(176, 190, 210);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(120, 138, 165);

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const SAFE_GREEN: Color32 = Color32::from_rgb(34, 197, 94);
pub const SAFE_BG: Color32 = Color32::from_rgb(15, 46, 32);
pub const SAFE_FG: Color32 = Color32::from_rgb(134, 239, 172);

pub const WARN_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const WARN_BG: Color32 = Color32::from_rgb(56, 39, 13);
pub const WARN_FG: Color32 = Color32::from_rgb(253, 224, 71);

pub const DANGER_RED: Color32 = Color32::from_rgb(239, 68, 68);
pub const DANGER_BG: Color32 = Color32::from_rgb(64, 20, 26);
pub const DANGER_FG: Color32 = Color32::from_rgb(254, 202, 202);

pub const INFO_BG: Color32 = Color32::from_rgb(20, 44, 74);
pub const INFO_FG: Color32 = Color32::from_rgb(147, 197, 253);

pub const PURPLE_BG: Color32 = Color32::from_rgb(59, 25, 92);
pub const PURPLE_FG: Color32 = Color32::from_rgb(233, 213, 255);

pub fn install_vietnamese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::empty();
    let mut loaded_primary = false;
    for path in [
        "C:\\Windows\\Fonts\\segoeui.ttf",
        "C:\\Windows\\Fonts\\tahoma.ttf",
        "C:\\Windows\\Fonts\\arial.ttf",
        "C:\\Windows\\Fonts\\calibri.ttf",
    ] {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("vietnamese_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("vietnamese_ui".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("vietnamese_ui".to_owned());
            loaded_primary = true;
            break;
        }
    }
    if let Ok(mono_bytes) = fs::read("C:\\Windows\\Fonts\\consola.ttf") {
        fonts
            .font_data
            .insert("consola_mono".to_owned(), Arc::new(FontData::from_owned(mono_bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consola_mono".to_owned());
    }
    if let Ok(sym_bytes) = fs::read("C:\\Windows\\Fonts\\seguisym.ttf") {
        fonts
            .font_data
            .insert("segoe_sym".to_owned(), Arc::new(FontData::from_owned(sym_bytes)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .push("segoe_sym".to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("segoe_sym".to_owned());
    }
    if loaded_primary {
        ctx.set_fonts(fonts);
    }
}

pub fn apply_modern_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 7.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(12);

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(13, 18, 29);
    visuals.faint_bg_color = Color32::from_rgb(18, 25, 39);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = Color32::from_rgb(28, 39, 59);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(30, 42, 64);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(48, 64, 94));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 53, 80);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(42, 59, 89);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = ACCENT_BLUE;
    visuals.widgets.active.weak_bg_fill = ACCENT_BLUE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(147, 197, 253));
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.selection.bg_fill = Color32::from_rgb(30, 64, 138);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);

    style.visuals = visuals;
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style);
}

/// Clean plain-Vietnamese label for PE capabilities (easy for any gamer or referee to understand!)
pub fn capability_vi_short(cap: PeCapability) -> &'static str {
    match cap {
        PeCapability::MemoryWrite => "SỬA RAM",
        PeCapability::MemoryRead => "ĐỌC RAM",
        PeCapability::ProcessInjection => "TIÊM CODE/DLL",
        PeCapability::ThreadHijack => "CHIẾM LUỒNG",
        PeCapability::DirectSyscall => "ẨN API (SYSCALL)",
        PeCapability::InputHookMacro => "MACRO / AUTO AIM",
        PeCapability::OverlayStreamProof => "CHỐNG QUAY / ESP",
        PeCapability::DriverLoadByovd => "NẠP DRIVER HACK",
        PeCapability::AntiDebugEvasion => "CHỐNG SOI",
        PeCapability::GameHackStrings => "DẤU HIỆU HACK",
        PeCapability::PackedHighEntropy => "MÃ HÓA / NÉN",
        PeCapability::RwxSection => "VÙNG NHỚ RWX",
        PeCapability::SuspiciousExports => "HÀM HOOK",
        PeCapability::ColorbotScreenCapture => "COLORBOT",
    }
}

pub fn severity_badge_colors(sev: Severity) -> (Color32, Color32) {
    match sev {
        Severity::Critical => (Color32::from_rgb(153, 27, 27), Color32::WHITE),
        Severity::High => (Color32::from_rgb(154, 52, 18), Color32::from_rgb(255, 237, 213)),
        Severity::Medium => (WARN_BG, WARN_FG),
        Severity::Info => (INFO_BG, INFO_FG),
        Severity::Clean => (SAFE_BG, SAFE_FG),
    }
}

pub fn severity_friendly_vi(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "Nguy hiểm",
        Severity::High => "Nghi vấn cao",
        Severity::Medium => "Cần xem kỹ",
        Severity::Info => "Chạy ngầm",
        Severity::Clean => "An toàn",
    }
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    egui::Frame::default()
        .fill(bg)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong().size(11.0));
        });
}

pub fn card_frame(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let inner_w = (ui.available_width() - 30.0).max(120.0);
    egui::Frame::default()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(inner_w);
            add_contents(ui);
        });
}

pub fn titled_card(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: Option<&str>,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    card_frame(ui, |ui| {
        ui.label(RichText::new(title).strong().size(14.0).color(TEXT_PRIMARY));
        if let Some(sub) = subtitle {
            ui.label(RichText::new(sub).size(12.0).color(TEXT_MUTED));
        }
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        add_contents(ui);
    });
}

/// Modern clean toggle switch with clear label & optional description (0 animation overhead!)
pub fn toggle_row(ui: &mut egui::Ui, on: &mut bool, title: &str, description: Option<&str>) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if toggle_switch(ui, on).changed() {
            changed = true;
        }
        ui.add_space(4.0);
        ui.vertical(|ui| {
            let lbl = ui.add(
                egui::Label::new(RichText::new(title).size(13.0).color(TEXT_PRIMARY))
                    .sense(Sense::click()),
            );
            if lbl.clicked() {
                *on = !*on;
                changed = true;
            }
            if let Some(desc) = description {
                ui.label(RichText::new(desc).size(11.5).color(TEXT_MUTED));
            }
        });
    });
    changed
}

pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired_size = Vec2::new(38.0, 21.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let radius = 0.5 * rect.height();
        let bg = if *on {
            SAFE_GREEN
        } else {
            Color32::from_rgb(51, 65, 85)
        };
        ui.painter().rect_filled(rect, radius, bg);
        let circle_x = if *on {
            rect.right() - radius
        } else {
            rect.left() + radius
        };
        let center = egui::pos2(circle_x, rect.center().y);
        ui.painter().circle_filled(center, radius - 3.0, Color32::WHITE);
    }
    response
}

/// Clean Sidebar Navigation Item with painted accent dot & right-aligned count badge (0 missing emoji glyphs!)
pub fn sidebar_nav_item(
    ui: &mut egui::Ui,
    selected: bool,
    dot_color: Option<Color32>,
    label: &str,
    badge_count: Option<(usize, bool)>,
) -> bool {
    let width = ui.available_width();
    let height = 36.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());

    if ui.is_rect_visible(rect) {
        let fill = if selected {
            Color32::from_rgb(27, 54, 108)
        } else if response.hovered() {
            Color32::from_rgb(23, 33, 51)
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.0_f32, ACCENT_BLUE)
        } else {
            Stroke::NONE
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(8),
            fill,
            stroke,
            egui::StrokeKind::Inside,
        );

        // Left active bar or live status dot
        let indicator_col = dot_color.unwrap_or(if selected {
            ACCENT_BLUE
        } else {
            Color32::from_rgb(75, 92, 120)
        });
        ui.painter().circle_filled(
            egui::pos2(rect.left() + 14.0, rect.center().y),
            if dot_color.is_some() || selected { 4.2 } else { 3.0 },
            indicator_col,
        );

        let text_color = if selected { Color32::WHITE } else { TEXT_SECONDARY };
        ui.painter().text(
            egui::pos2(rect.left() + 27.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(13.5),
            text_color,
        );

        if let Some((count, is_alert)) = badge_count {
            if count > 0 {
                let txt = if count > 99 { "99+".to_string() } else { count.to_string() };
                let (b_bg, b_fg) = if is_alert {
                    (DANGER_RED, Color32::WHITE)
                } else {
                    (Color32::from_rgb(42, 56, 82), TEXT_PRIMARY)
                };
                let pill_w = if txt.len() >= 3 { 32.0 } else { 24.0 };
                let pill_rect = egui::Rect::from_center_size(
                    egui::pos2(rect.right() - 18.0, rect.center().y),
                    Vec2::new(pill_w, 19.0),
                );
                ui.painter().rect_filled(pill_rect, CornerRadius::same(9), b_bg);
                ui.painter().text(
                    pill_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    txt,
                    egui::FontId::proportional(11.0),
                    b_fg,
                );
            }
        }
    }

    response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

pub fn filter_pill(ui: &mut egui::Ui, selected: bool, label: &str) -> bool {
    let fill = if selected {
        ACCENT_BLUE
    } else {
        Color32::from_rgb(24, 34, 52)
    };
    let fg = if selected { Color32::WHITE } else { TEXT_SECONDARY };
    ui.add(
        egui::Button::new(RichText::new(label).color(fg).size(12.5))
            .fill(fill)
            .corner_radius(CornerRadius::same(16)),
    )
    .clicked()
}

pub fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).strong().size(19.5).color(TEXT_PRIMARY));
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).size(12.0).color(TEXT_MUTED));
    }
    ui.add_space(8.0);
}

/// Clean segmented sub-tab pill inside a main page (reduces clutter by splitting long pages into 2-3 calm views)
pub fn subtab_pill(
    ui: &mut egui::Ui,
    selected: bool,
    label: &str,
    badge: Option<(usize, bool)>,
) -> bool {
    let text = match badge {
        Some((n, _)) if n > 0 => format!("{} ({})", label, n),
        _ => label.to_string(),
    };
    let (fill, fg, stroke) = if selected {
        (
            Color32::from_rgb(29, 63, 128),
            Color32::WHITE,
            Stroke::new(1.0_f32, ACCENT_BLUE),
        )
    } else if matches!(badge, Some((n, true)) if n > 0) {
        (
            Color32::from_rgb(48, 22, 28),
            DANGER_FG,
            Stroke::new(1.0_f32, Color32::from_rgb(127, 29, 29)),
        )
    } else {
        (
            Color32::from_rgb(20, 28, 43),
            TEXT_SECONDARY,
            Stroke::new(1.0_f32, BORDER_SUBTLE),
        )
    };
    ui.add(
        egui::Button::new(RichText::new(text).color(fg).strong().size(12.5))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 31.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

pub fn primary_button(ui: &mut egui::Ui, text: &str, color: Color32, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).color(Color32::WHITE).strong().size(13.0))
            .fill(color)
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 34.0)),
    )
    .clicked()
}
