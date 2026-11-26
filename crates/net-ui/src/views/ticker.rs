//! Bottom 24px flight-recorder ticker.

use super::Cx;
use crate::model::LinkState;
use crate::theme::{self, BORDER, GREEN, RED, SURFACE, TEXT, TEXT_DIM, TEXT_FAINT};
use crate::util::fmt_clock;
use eframe::egui::{self, vec2, Align, Frame, Layout, Margin, RichText, Sense};
use shared_proto::telemetry::LogLevel;
use std::time::Duration;

pub const HEIGHT: f32 = 24.0;

pub fn show(ctx: &egui::Context, cx: &mut Cx) {
    if cx.st.status_msg.as_ref().is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(6)) {
        cx.st.status_msg = None;
    }
    egui::TopBottomPanel::bottom("flight_recorder")
        .exact_height(HEIGHT)
        .resizable(false)
        .frame(Frame::none().fill(SURFACE).stroke(egui::Stroke::new(1.0_f32, BORDER)).inner_margin(Margin::symmetric(10.0, 0.0)))
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(RichText::new("FLIGHT REC").size(9.5).color(TEXT_FAINT));
                let (text, color) = if let Some((m, _)) = &cx.st.status_msg {
                    (m.clone(), TEXT)
                } else if let Some(e) = cx.model.logs.back() {
                    let c = match e.level {
                        LogLevel::Info => TEXT_DIM,
                        _ => RED,
                    };
                    (format!("{} [{}] {} {} — {}", fmt_clock(e.unix_ms, cx.tz), e.category.label(), e.process, e.remote, e.decision), c)
                } else {
                    ("no events yet".into(), TEXT_FAINT)
                };
                ui.add(egui::Label::new(RichText::new(text).size(10.5).color(color)).truncate());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let age = cx.model.daemon_age_ms();
                    let (dot, label) = match (&cx.model.link, age) {
                        (LinkState::Up, Some(a)) if a < 1500 => (GREEN, format!("DAEMON OK · tick {a} ms ago · {} ticks", cx.model.ticks)),
                        (LinkState::Up, Some(a)) => (RED, format!("DAEMON STALE · {a} ms")),
                        (LinkState::Up, None) => (theme::AMBER, "DAEMON LINKED · awaiting telemetry".to_owned()),
                        (LinkState::Connecting, _) => (theme::AMBER, "DAEMON CONNECTING…".to_owned()),
                        (LinkState::Down(r), _) => (RED, format!("DAEMON OFFLINE · {r}")),
                    };
                    ui.label(RichText::new(label).size(10.0).color(TEXT_DIM));
                    let (r, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.5, dot);
                });
            });
        });
}
