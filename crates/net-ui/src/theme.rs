//! Matte dark industrial theme: flat fills, 1px hairlines, 2px radius, no shadows.

use eframe::egui::{
    self, epaint::Shadow, Color32, FontData, FontDefinitions, FontFamily, FontId, Rounding, Stroke, TextStyle,
};

pub const CANVAS: Color32 = Color32::from_rgb(0x0E, 0x0E, 0x10);
pub const SURFACE: Color32 = Color32::from_rgb(0x14, 0x14, 0x17);
pub const ELEVATED: Color32 = Color32::from_rgb(0x1C, 0x1C, 0x21);
pub const BORDER: Color32 = Color32::from_rgb(0x24, 0x24, 0x28);
pub const BORDER_HOT: Color32 = Color32::from_rgb(0x3A, 0x3A, 0x42);
pub const TEXT: Color32 = Color32::from_rgb(0xE4, 0xE4, 0xE7);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0x8E, 0x8E, 0x98);
pub const TEXT_FAINT: Color32 = Color32::from_rgb(0x5C, 0x5C, 0x66);

/// Slot 0 / Wi-Fi.
pub const CYAN: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);
/// Slot 1 / USB tether.
pub const AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
/// Slot 2 / Secondary Ethernet.
pub const EMERALD: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
/// Slot 3 / Fourth link.
pub const VIOLET: Color32 = Color32::from_rgb(0xA7, 0x8B, 0xFA);
/// Healthy / connected.
pub const GREEN: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
/// Degraded / loss / alert.
pub const RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);

pub const NIC_PALETTE: [Color32; 4] = [CYAN, AMBER, EMERALD, VIOLET];
pub const NIC_PALETTE_NAMES: [&str; 4] = ["Cyan", "Amber", "Emerald", "Violet"];

pub const RADIUS: f32 = 2.0;

pub fn rounding() -> Rounding {
    Rounding::same(RADIUS)
}

pub fn hairline() -> Stroke {
    Stroke::new(1.0_f32, BORDER)
}

pub fn nic_color(slot: usize) -> Color32 {
    NIC_PALETTE[slot % NIC_PALETTE.len()]
}

pub fn nic_color_name(slot: usize) -> &'static str {
    NIC_PALETTE_NAMES[slot % NIC_PALETTE_NAMES.len()]
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

static EMBEDDED_FONT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/jbmono.ttf"));

fn looks_like_font(b: &[u8]) -> bool {
    b.len() > 4096 && (b.starts_with(&[0, 1, 0, 0]) || b.starts_with(b"OTTO") || b.starts_with(b"true"))
}

/// JetBrains Mono (monospaced, therefore every numeral is tabular-width) with a
/// runtime fallback to Windows Consolas, then to egui's built-in fonts.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let primary: Option<(&str, Vec<u8>)> = if looks_like_font(EMBEDDED_FONT) {
        Some(("jetbrains-mono", EMBEDDED_FONT.to_vec()))
    } else {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        std::fs::read(format!(r"{windir}\Fonts\consola.ttf"))
            .ok()
            .filter(|b| looks_like_font(b))
            .map(|b| ("consolas", b))
    };
    if let Some((name, bytes)) = primary {
        fonts.font_data.insert(name.to_owned(), FontData::from_owned(bytes).into());
        for fam in [FontFamily::Monospace, FontFamily::Proportional] {
            fonts.families.entry(fam).or_default().insert(0, name.to_owned());
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Dark);

    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.override_text_color = Some(TEXT);
    v.panel_fill = CANVAS;
    v.window_fill = SURFACE;
    v.window_stroke = hairline();
    v.window_rounding = rounding();
    v.menu_rounding = rounding();
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;
    v.extreme_bg_color = CANVAS;
    v.faint_bg_color = SURFACE;
    v.code_bg_color = CANVAS;
    v.hyperlink_color = CYAN;
    v.selection.bg_fill = CYAN.gamma_multiply(0.30);
    v.selection.stroke = Stroke::new(1.0_f32, CYAN);
    v.striped = false;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = SURFACE;
    w.noninteractive.weak_bg_fill = SURFACE;
    w.noninteractive.bg_stroke = hairline();
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_DIM);
    w.inactive.bg_fill = ELEVATED;
    w.inactive.weak_bg_fill = SURFACE;
    w.inactive.bg_stroke = hairline();
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.bg_fill = ELEVATED;
    w.hovered.weak_bg_fill = ELEVATED;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_HOT);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.active.bg_fill = ELEVATED;
    w.active.weak_bg_fill = ELEVATED;
    w.active.bg_stroke = Stroke::new(1.0_f32, CYAN);
    w.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.open.bg_fill = ELEVATED;
    w.open.weak_bg_fill = ELEVATED;
    w.open.bg_stroke = Stroke::new(1.0_f32, BORDER_HOT);
    for s in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        s.rounding = rounding();
        s.expansion = 0.0;
    }
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(8.0, 3.0);
        s.spacing.interact_size.y = 22.0;
        s.spacing.scroll.bar_width = 6.0;
        s.spacing.scroll.floating = true;
        s.text_styles = [
            (TextStyle::Small, mono(10.0)),
            (TextStyle::Body, mono(12.0)),
            (TextStyle::Monospace, mono(12.0)),
            (TextStyle::Button, mono(11.5)),
            (TextStyle::Heading, mono(15.0)),
        ]
        .into();
    });
}
