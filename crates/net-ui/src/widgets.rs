//! Small custom-painted widgets in the industrial style.

use crate::theme::{self, AMBER, BORDER, ELEVATED, GREEN, SURFACE, TEXT_DIM, TEXT_FAINT};
use eframe::egui::{self, vec2, Align2, Color32, CursorIcon, Pos2, Response, Sense, Stroke, Ui};
use shared_proto::telemetry::ConnState;

pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), theme::mono(10.0), color);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + vec2(10.0, 4.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, theme::rounding(), color.gamma_multiply(0.12));
    p.rect_stroke(rect, theme::rounding(), Stroke::new(1.0_f32, color.gamma_multiply(0.55)));
    p.galley(rect.center() - galley.size() / 2.0, galley, color);
    resp
}

/// Filter pill; returns the click response.
pub fn pill(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let color = if selected { theme::CYAN } else { TEXT_DIM };
    let galley = ui.painter().layout_no_wrap(text.to_owned(), theme::mono(10.5), color);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + vec2(14.0, 6.0), Sense::click());
    let p = ui.painter();
    let fill = if selected {
        theme::CYAN.gamma_multiply(0.14)
    } else if resp.hovered() {
        ELEVATED
    } else {
        SURFACE
    };
    p.rect_filled(rect, theme::rounding(), fill);
    p.rect_stroke(rect, theme::rounding(), Stroke::new(1.0_f32, if selected { theme::CYAN.gamma_multiply(0.6) } else { BORDER }));
    p.galley(rect.center() - galley.size() / 2.0, galley, color);
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Section caption with trailing hairline.
pub fn section(ui: &mut Ui, title: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(title).size(10.0).color(TEXT_FAINT));
        let y = ui.cursor().center().y;
        let x0 = ui.cursor().left() + 2.0;
        let x1 = ui.max_rect().right();
        if x1 > x0 {
            ui.painter().line_segment([Pos2::new(x0, y), Pos2::new(x1, y)], theme::hairline());
        }
    });
    ui.add_space(2.0);
}

pub fn conn_color(s: ConnState) -> Color32 {
    match s {
        ConnState::Connected => GREEN,
        ConnState::Connecting | ConnState::Disconnecting => AMBER,
        ConnState::Disconnected => TEXT_DIM,
    }
}

pub fn conn_label(s: ConnState) -> &'static str {
    match s {
        ConnState::Disconnected => "DISCONNECTED",
        ConnState::Connecting => "CONNECTING",
        ConnState::Connected => "CONNECTED",
        ConnState::Disconnecting => "DISCONNECTING",
    }
}

/// Tactile 4-state master switch. `locked` blocks input (transition in flight).
pub fn master_toggle(ui: &mut Ui, state: ConnState, locked: bool) -> Response {
    let size = vec2(72.0, 30.0);
    let sense = if locked { Sense::hover() } else { Sense::click() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let target = match state {
        ConnState::Disconnected => 0.0,
        ConnState::Connecting | ConnState::Disconnecting => 0.5,
        ConnState::Connected => 1.0,
    };
    let t = ui.ctx().animate_value_with_time(resp.id, target, 0.18);
    let transitioning = state.is_transitioning();
    let pulse = if transitioning {
        ui.ctx().request_repaint();
        0.55 + 0.45 * ((ui.input(|i| i.time) * 5.0).sin() as f32 * 0.5 + 0.5)
    } else {
        1.0
    };
    let accent = conn_color(state);
    let p = ui.painter();
    p.rect_filled(rect, theme::rounding(), if state == ConnState::Connected { GREEN.gamma_multiply(0.18) } else { SURFACE });
    p.rect_stroke(rect, theme::rounding(), Stroke::new(1.0_f32, accent.gamma_multiply(if state == ConnState::Disconnected { 0.4 } else { 0.8 * pulse })));
    let knob_w = 28.0;
    let x = rect.left() + 3.0 + t * (rect.width() - knob_w - 6.0);
    let knob = egui::Rect::from_min_size(Pos2::new(x, rect.top() + 3.0), vec2(knob_w, rect.height() - 6.0));
    p.rect_filled(knob, theme::rounding(), accent.gamma_multiply(if state == ConnState::Disconnected { 0.5 } else { pulse }));
    let hint = match state {
        ConnState::Disconnected => ("OFF", rect.right() - 18.0),
        ConnState::Connected => ("ON", rect.left() + 18.0),
        _ => ("···", rect.center().x),
    };
    let txt_col = if state == ConnState::Connected { GREEN } else { TEXT_FAINT };
    p.text(Pos2::new(hint.1, rect.center().y), Align2::CENTER_CENTER, hint.0, theme::mono(9.5), txt_col);
    if locked {
        ui.output_mut(|o| o.cursor_icon = CursorIcon::NotAllowed);
        resp.on_hover_text("Locked while the data plane is changing state")
    } else {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    }
}
